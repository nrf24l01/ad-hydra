"""Runner for a networkless Hydra request checker."""
import ast
from collections import namedtuple, OrderedDict
import ctypes
import errno
import os
import resource
import json
import types
import sys

resource.setrlimit(resource.RLIMIT_AS, (64 * 1024 * 1024,) * 2)
resource.setrlimit(resource.RLIMIT_FSIZE, (2 * 1024 * 1024,) * 2)
resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))


def confine():
    """Disallow starting other processes or opening network sockets."""
    seccomp = ctypes.CDLL("libseccomp.so.2")
    seccomp.seccomp_init.argtypes = [ctypes.c_uint32]
    seccomp.seccomp_init.restype = ctypes.c_void_p
    seccomp.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    seccomp.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    seccomp.seccomp_load.argtypes = [ctypes.c_void_p]
    seccomp.seccomp_release.argtypes = [ctypes.c_void_p]
    seccomp.seccomp_release.restype = None
    rules = seccomp.seccomp_init(0x7FFF0000)  # SCMP_ACT_ALLOW
    if not rules:
        raise RuntimeError("could not initialize seccomp")
    try:
        for name in (b"clone", b"clone3", b"fork", b"vfork", b"execve", b"execveat",
                     b"socket", b"socketpair", b"io_uring_setup"):
            number = seccomp.seccomp_syscall_resolve_name(name)
            if number >= 0 and seccomp.seccomp_rule_add(rules, 0x00050000 | errno.EPERM, number, 0) != 0:
                raise RuntimeError("could not configure seccomp")
        if seccomp.seccomp_load(rules) != 0:
            raise RuntimeError("could not enable seccomp")
    finally:
        seccomp.seccomp_release(rules)


confine()
source = sys.stdin.buffer
result = os.fdopen(os.dup(1), "wb")
os.dup2(2, 1)
sys.stdout = sys.stderr
os.umask(0o077)

RawPacket = namedtuple("RawPacket", "data direction is_input transport truncated")
cache = OrderedDict()
handlers = ("raw_filter", "http_filter", "history_filter")


class Invalid(Exception):
    pass


def load(rule):
    if not (1 <= len(rule) <= 128 and rule.isascii()
            and all(c.isalnum() or c in "_-" for c in rule)):
        raise Invalid("invalid_rule_id")
    path = "/programs/" + rule + ".py"
    info = os.stat(path, follow_symlinks=False)
    key = info.st_ino, info.st_mtime_ns, info.st_ctime_ns
    if rule in cache and cache[rule][0] == key:
        cache.move_to_end(rule)
        return cache[rule][1]
    with open(path, "rb", opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW)) as f:
        code = f.read(65537)
    if len(code) > 65536:
        raise Invalid("oversize")
    tree = ast.parse(code.decode("utf-8"), filename=path)
    found = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in handlers:
            if node.name in found:
                raise Invalid("duplicate_handler")
            found[node.name] = node
    raw = found.get("raw_filter")
    if not isinstance(raw, ast.FunctionDef):
        raise Invalid("no_handler")
    if (len(raw.args.posonlyargs) + len(raw.args.args) != 1
            or raw.args.kwonlyargs or raw.args.vararg or raw.args.kwarg):
        raise Invalid("bad_signature")
    # Avoid invoking a handler with fabricated traffic at save time.
    for statement in raw.body:
        if isinstance(statement, ast.Return) and (statement.value is None or (
                isinstance(statement.value, ast.Constant)
                and statement.value.value not in ("accept", "drop"))):
            raise Invalid("bad_return")
    api = types.ModuleType("hydra_filters")
    api.RawPacket, api.ACCEPT, api.DROP = RawPacket, "accept", "drop"
    sys.modules["hydra_filters"] = api
    namespace = {"__name__": rule}
    exec(compile(tree, path, "exec"), namespace)
    handler = namespace.get("raw_filter")
    if not callable(handler):
        raise Invalid("no_handler")
    cache[rule] = key, handler
    cache.move_to_end(rule)
    if len(cache) > 16:
        cache.popitem(last=False)
    return handler


def failure(reason):
    encoded = reason.encode()[:512]
    return b"\x02" + len(encoded).to_bytes(2, "big") + encoded


def decide(frame):
    envelope, sep, payload = frame.partition(b"\0")
    if not sep or len(envelope) > 4096 or len(payload) > 1024 * 1024:
        raise ValueError("invalid envelope")
    meta = json.loads(envelope)
    if meta["v"] != 1 or meta["kind"] not in ("raw", "validate"):
        raise ValueError("invalid protocol")
    try:
        handler = load(meta["rule_id"])
    except Invalid as error:
        return failure(str(error))
    except FileNotFoundError:
        return failure("no_program")
    except Exception:
        return failure("syntax_error")
    if meta["kind"] == "validate":
        return b"\x01"
    direction = meta["direction"]
    packet = RawPacket(payload, direction, None if direction is None else
                       direction == "client_to_server", meta["transport"], meta["truncated"])
    verdict = handler(packet)
    if type(verdict) is not str or verdict not in ("drop", "accept"):
        return failure("bad_return")
    return b"\x01" if verdict == "drop" else b"\x00"


while header := source.read(4):
    if len(header) != 4:
        raise ValueError("incomplete request header")
    size = int.from_bytes(header, "big")
    if size > 1024 * 1024 + 4097:
        raise ValueError("request too large")
    request = source.read(size)
    if len(request) != size:
        raise ValueError("incomplete request")
    result.write(decide(request))
    result.flush()

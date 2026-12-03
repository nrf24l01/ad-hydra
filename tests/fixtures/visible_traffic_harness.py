"""Shared real-process loopback fixture for the visible-traffic capture gates.

There are no mocks in this module.  Every exchange goes through a real
``hydra-core`` + ``hydra-proxy`` pair and a real loopback backend.  Only
``127.0.0.1`` is bound; no external host, VM or service is contacted.

The module is intentionally dependency-free (Python stdlib only) so a release
engineer can run it on a fresh checkout after building the two binaries.

Two harnesses consume it:

* ``tests/performance/visible_traffic.py`` -- matrix + mixed-load sweep.
* ``tests/e2e/visible_traffic_release.py`` -- fast functional release gate.

Both are real-process tests.  A missing capture capability or a stale binary is
reported as ``blocked`` (exit 2), never as a pass or a skip.
"""

from __future__ import annotations

import functools
import hashlib
from collections import OrderedDict
import http.client
import json
import os
import pathlib
import re
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

HOST = "127.0.0.1"
ROOT = pathlib.Path(__file__).resolve().parents[2]
MAX_MESSAGE_BYTES = 8 * 1024 * 1024
MAX_BODY_LIMIT = 262_144
DEFAULT_PREVIEW_BYTES = 4096
#: Documented default body page (spec §13). The route accepts up to
#: ``MAX_BODY_LIMIT``; paging uses the default so a page is never at the edge of
#: a transport limit.
DEFAULT_BODY_LIMIT = 65_536
CLK_TCK = os.sysconf("SC_CLK_TCK")
SNAPSHOT_MAX = 256 * 1024


# ---------------------------------------------------------------------------
# deterministic payloads and HTTP message builders
# ---------------------------------------------------------------------------


@functools.lru_cache(maxsize=16)
def pattern_bytes(length: int, seed: int = 0) -> bytes:
    """Deterministic binary payload covering the whole byte range."""
    if length < 0:
        raise ValueError("length must be non-negative")
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(f"{seed}:{counter}".encode()).digest()
        counter += 1
    return bytes(out[:length])


def h2_token(preface: bytes) -> str:
    """Backend key for the cleartext HTTP/2 preface fixture."""
    return hashlib.sha256(preface).hexdigest()[:16]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def preview_fits(preview: str) -> bool:
    """The projected row preview is a lossy UTF-8 view of at most 4 KiB."""
    return len(preview) <= DEFAULT_PREVIEW_BYTES


def classify_capture_length(total: int) -> dict:
    """Expected cap semantics for one exact on-the-wire message length."""
    if total <= MAX_MESSAGE_BYTES:
        return {
            "state": "final",
            "reason": "",
            "prefix_len": total,
            "entire_parse": True,
            "capped": False,
        }
    return {
        "state": "incomplete",
        "reason": "message_cap",
        "prefix_len": MAX_MESSAGE_BYTES,
        "entire_parse": False,
        "capped": True,
    }


def fixed_response(total: int, *, fill: int = 0, chunk: int = 65_536) -> tuple[bytes, bytes]:
    """Build a close-delimited HTTP/1.1 response whose *exact* wire length is ``total``.

    Returns ``(header, body)``.  The body is deterministic binary data.  A
    Content-Length response lets both the relay and the capture pipeline see an
    unambiguous message boundary, so ``len(header) + len(body) == total`` is the
    number a matrix cell reports.
    """

    def header_for(body_len: int) -> bytes:
        return (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Cache-Control: no-store\r\n"
            b"Content-Length: "
            + str(body_len).encode()
            + b"\r\nConnection: close\r\n\r\n"
        )

    body_len = max(1, total)
    for _ in range(8):
        header = header_for(body_len)
        wanted = total - len(header)
        if wanted == body_len:
            break
        body_len = wanted
    else:  # pragma: no cover - deterministic convergence
        raise AssertionError("fixed response length did not converge")
    if body_len < 1:
        raise ValueError(f"total {total} is too small for response headers")
    return header, pattern_bytes(body_len, fill)


def fixed_message(total: int, *, fill: int = 0) -> bytes:
    header, body = fixed_response(total, fill=fill)
    message = header + body
    assert len(message) == total, (len(message), total)
    return message


def chunked_response(body: bytes, chunk: int = 16_384) -> bytes:
    """Build a Transfer-Encoding: chunked HTTP/1.1 response."""
    head = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Connection: close\r\n\r\n"
    )
    parts = [head]
    step = max(1, chunk)
    for offset in range(0, len(body), step):
        piece = body[offset : offset + step]
        parts.append(f"{len(piece):x}\r\n".encode() + piece + b"\r\n")
    parts.append(b"0\r\n\r\n")
    return b"".join(parts)


def request_bytes(
    method: str,
    path: str,
    body: bytes = b"",
    headers: tuple[tuple[str, str], ...] = (),
    *,
    chunked: bool = False,
    chunk: int = 16_384,
    host: str = HOST,
) -> bytes:
    """Build one raw HTTP/1.1 request."""
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}"]
    lowered = {name.lower() for name, _ in headers}
    if chunked:
        lines.append("Transfer-Encoding: chunked")
    elif body or "content-length" not in lowered:
        lines.append(f"Content-Length: {len(body)}")
    for name, value in headers:
        lines.append(f"{name}: {value}")
    if "connection" not in lowered:
        lines.append("Connection: close")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode()
    if not chunked:
        return head + body
    parts = [head]
    step = max(1, chunk)
    for offset in range(0, len(body), step):
        piece = body[offset : offset + step]
        parts.append(f"{len(piece):x}\r\n".encode() + piece + b"\r\n")
    parts.append(b"0\r\n\r\n")
    return b"".join(parts)


def page_ranges(total: int, limit: int = MAX_BODY_LIMIT) -> list[tuple[int, int]]:
    """Bounded body-fetch pages.  The last page may be shorter, never larger."""
    if limit < 1 or limit > MAX_BODY_LIMIT:
        raise ValueError("body page limit must be 1..262144")
    return [(offset, min(limit, total - offset)) for offset in range(0, total, limit)]


# ---------------------------------------------------------------------------
# host limits and process accounting
# ---------------------------------------------------------------------------


def cgroup_files() -> dict:
    """Read the caller's cgroup v2 limits without inventing a value."""
    info = {"available": False, "path": "", "memory_max": None, "cpu_max": None}
    try:
        line = next(
            row
            for row in pathlib.Path("/proc/self/cgroup").read_text().splitlines()
            if row.startswith("0::")
        )
        group = line.split(":", 2)[2]
        base = pathlib.Path("/sys/fs/cgroup") / group.lstrip("/")
        info["available"] = True
        info["path"] = str(base)
        for key in ("memory.max", "cpu.max"):
            path = base / key
            if path.is_file():
                info[key.replace(".", "_")] = path.read_text().strip()
    except (OSError, StopIteration, IndexError):
        pass
    return info


def host_limits() -> dict:
    meminfo = pathlib.Path("/proc/meminfo").read_text().splitlines()
    total_kib = next(
        int(row.split()[1]) for row in meminfo if row.startswith("MemTotal:")
    )
    return {
        "host": HOST,
        "cpu_affinity_allowed": sorted(os.sched_getaffinity(0)),
        "host_cpu_count": os.cpu_count(),
        "host_memory_total_bytes": total_kib * 1024,
        "cgroup": cgroup_files(),
        "python": sys.version.split()[0],
        "platform": sys.platform,
    }


_LIMIT_WRAPPER = r"""
import os, resource, sys
rss = int(sys.argv[1])
cpus = [int(x) for x in sys.argv[2].split(',') if x]
if rss > 0:
    resource.setrlimit(resource.RLIMIT_AS, (rss, rss))
if cpus:
    os.sched_setaffinity(0, set(cpus))
os.execv(sys.argv[3], sys.argv[3:])
"""


def limited_command(command: list[str], cpus: list[int], rss_bytes: int | None) -> list[str]:
    """Return a command that applies real RLIMIT_AS/CPU-affinity, not a label."""
    if not cpus and rss_bytes is None:
        return command
    return [
        sys.executable,
        "-c",
        _LIMIT_WRAPPER,
        str(rss_bytes if rss_bytes is not None else 0),
        ",".join(str(cpu) for cpu in cpus),
        *command,
    ]


def read_process(pid: int) -> dict | None:
    """RSS/CPU/threads/IO for one PID; ``None`` once the process exits."""
    try:
        status = pathlib.Path(f"/proc/{pid}/status").read_text().splitlines()
        fields = {
            row.split(":", 1)[0]: row.split(":", 1)[1].strip()
            for row in status
            if ":" in row
        }
        stat = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        utime, stime = int(stat[11]), int(stat[12])
        io = {}
        io_path = pathlib.Path(f"/proc/{pid}/io")
        if io_path.is_file():
            for row in io_path.read_text().splitlines():
                if ":" in row:
                    key, value = row.split(":", 1)
                    io[key.strip()] = int(value.strip())
        limits = {}
        limits_path = pathlib.Path(f"/proc/{pid}/limits")
        if limits_path.is_file():
            for row in limits_path.read_text().splitlines()[1:]:
                parts = row.split()
                if len(parts) >= 5:
                    limits[" ".join(parts[:-3])] = parts[-3]
        return {
            "pid": pid,
            "rss_bytes": int(fields.get("VmRSS", "0 kB").split()[0]) * 1024,
            "vm_peak_bytes": int(fields.get("VmPeak", "0 kB").split()[0]) * 1024,
            "vm_size_bytes": int(fields.get("VmSize", "0 kB").split()[0]) * 1024,
            "threads": int(fields.get("Threads", "0")),
            "cpu_ticks": utime + stime,
            "cpus_allowed": fields.get("Cpus_allowed_list", ""),
            "max_address_space": limits.get("Max address space", ""),
            "io_read_bytes": io.get("read_bytes", 0),
            "io_write_bytes": io.get("write_bytes", 0),
        }
    except (OSError, IndexError, ValueError, StopIteration):
        return None


def cpu_percent(before: dict, after: dict, seconds: float) -> float:
    if seconds <= 0:
        return 0.0
    return (after["cpu_ticks"] - before["cpu_ticks"]) / CLK_TCK / seconds * 100.0


# ---------------------------------------------------------------------------
# binary provenance and build commands
# ---------------------------------------------------------------------------


def binary_path(profile: str) -> pathlib.Path:
    return ROOT / "target" / profile


def _hash_paths(paths: list[pathlib.Path]) -> str:
    digest = hashlib.sha256()
    for path in paths:
        try:
            stat = path.stat()
            digest.update(str(path.relative_to(ROOT)).encode())
            digest.update(str(stat.st_size).encode())
            digest.update(str(int(stat.st_mtime_ns)).encode())
            digest.update(path.read_bytes())
        except OSError:
            continue
    return digest.hexdigest()


def source_fingerprint() -> dict:
    """Hash the sources the two binaries are built from.

    ``cargo`` rebuilds on mtime, so the fingerprint includes mtimes.  Comparing
    the fingerprint before and after a run is how a mid-run edit is detected
    instead of being silently reported as release evidence.
    """
    paths: list[pathlib.Path] = []
    for relative in ("apps/hydra-core", "apps/hydra-proxy", "crates"):
        base = ROOT / relative
        if base.is_dir():
            paths.extend(sorted(base.rglob("*.rs")))
    for relative in (
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "contracts/hydra/proxy/v1/proxy.proto",
        "contracts/openapi.yaml",
        "config/proxy.example.json",
    ):
        path = ROOT / relative
        if path.is_file():
            paths.append(path)
    migrations = ROOT / "migrations"
    if migrations.is_dir():
        paths.extend(sorted(migrations.glob("*.sql")))
    return {
        "files": len(paths),
        "hash": _hash_paths(paths),
        "head": subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip(),
        "dirty": subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        ).stdout.count("\n"),
    }


def binary_hashes(profile: str) -> dict:
    out = {}
    for name in ("hydra-core", "hydra-proxy"):
        path = binary_path(profile) / name
        try:
            out[name] = {
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "mtime": path.stat().st_mtime,
            }
        except OSError:
            out[name] = {"sha256": None, "mtime": None}
    return out


def stamp_path(profile: str) -> pathlib.Path:
    return binary_path(profile) / ".hydra-build-stamp.json"


def write_build_stamp(profile: str) -> dict:
    """Record that the binaries were just built from this exact source tree.

    Run this immediately after a successful `cargo build`.  It is the only
    accepted proof of provenance: mtime comparison alone flaps while other
    agents edit the tree, and a guessed stamp would be a false claim.

    The stamp refuses to record a build whose binaries are older than the
    newest source file: that is the shape of "the build failed but the stamp
    still ran", which would attach a fresh source fingerprint to stale
    binaries and turn every later run into a false release claim.
    """
    binaries = binary_hashes(profile)
    source = source_fingerprint()
    stale = []
    for name, record in binaries.items():
        newest_mtime, newest_path = _newest_source(name)
        if record["mtime"] is None or record["mtime"] < newest_mtime:
            stale.append(f"{name} is older than {newest_path}")
    if stale:
        raise SystemExit(
            "refusing to stamp: "
            + "; ".join(stale)
            + " -- the build did not succeed or did not include that change"
        )
    stamp = {
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "profile": profile,
        "source": source,
        "binaries": binaries,
        "build_command": (
            f"cargo build --locked {'--release ' if profile == 'release' else ''}"
            "-p hydra-core -p hydra-proxy"
        ),
    }
    path = stamp_path(profile)
    path.write_text(json.dumps(stamp, indent=2, sort_keys=True) + "\n")
    return stamp


def load_build_stamp(profile: str) -> dict | None:
    try:
        return json.loads(stamp_path(profile).read_text())
    except (OSError, ValueError):
        return None


#: Each binary is rebuilt only from its own dependency set. Comparing
#: `hydra-core` against a newer `apps/hydra-proxy` file would report a false
#: staleness (and a false stamp refusal) whenever a Proxy-only file changes.
BINARY_SOURCE_ROOTS: dict[str, tuple[str, ...]] = {
    "hydra-core": ("apps/hydra-core/src", "crates", "migrations"),
    "hydra-proxy": ("apps/hydra-proxy/src", "crates"),
}
SHARED_SOURCE_FILES = (
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "contracts/hydra/proxy/v1/proxy.proto",
    "contracts/openapi.yaml",
    "config/proxy.example.json",
)


def _source_paths_for(binary: str) -> list[pathlib.Path]:
    roots = BINARY_SOURCE_ROOTS.get(binary, ())
    paths: list[pathlib.Path] = []
    for relative in roots:
        base = ROOT / relative
        if base.is_dir():
            paths.extend(base.rglob("*.rs"))
            if relative == "migrations":
                paths.extend(base.glob("*.sql"))
    for relative in SHARED_SOURCE_FILES:
        path = ROOT / relative
        if path.is_file():
            paths.append(path)
    return paths


def _newest_source(binary: str | None = None) -> tuple[float, str]:
    """Newest source that can actually affect `binary` (all sources if None)."""
    if binary is None:
        paths: list[pathlib.Path] = []
        for name in BINARY_SOURCE_ROOTS:
            paths.extend(_source_paths_for(name))
        paths = list(dict.fromkeys(paths))
    else:
        paths = _source_paths_for(binary)
    newest = (0.0, "<none>")
    for path in paths:
        try:
            mtime = path.stat().st_mtime
        except OSError:
            continue
        if mtime > newest[0]:
            newest = (mtime, str(path.relative_to(ROOT)))
    return newest


def binary_provenance(profile: str) -> dict:
    """Honest per-binary freshness check against its own dependency set."""
    binaries = binary_path(profile)
    newest_mtime, newest_path = _newest_source()
    result = {
        "profile": profile,
        "directory": str(binaries),
        "newest_source": newest_path,
        "newest_source_mtime": newest_mtime,
        "binaries": {},
        "fresh": True,
    }
    for name in ("hydra-core", "hydra-proxy"):
        path = binaries / name
        scoped_mtime, scoped_path = _newest_source(name)
        record = {
            "path": str(path),
            "exists": path.is_file(),
            "mtime": None,
            "newest_dependency": scoped_path,
            "newest_dependency_mtime": scoped_mtime,
            "stale_vs_source": None,
        }
        if path.is_file():
            mtime = path.stat().st_mtime
            record["mtime"] = mtime
            record["stale_vs_source"] = mtime < scoped_mtime
            result["fresh"] = result["fresh"] and not record["stale_vs_source"]
        else:
            result["fresh"] = False
        result["binaries"][name] = record
    result["build_command"] = (
        f"cargo build {'--release ' if profile == 'release' else ''}"
        "-p hydra-core -p hydra-proxy"
    )
    return result


class Blocked(RuntimeError):
    """A precondition (fresh binary, capture negotiated) is not met."""

    def __init__(self, code: str, detail: str, evidence: dict | None = None):
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.evidence = evidence or {}

    def as_dict(self) -> dict:
        return {"status": "blocked", "code": self.code, "detail": self.detail, **self.evidence}


class CaptureMismatch(AssertionError):
    """A real capture/relay assertion failed."""


class _BodyPending(Exception):
    """The bounded body route returned 409 pending; retry within a deadline."""


class _BodyBusy(Exception):
    """The bounded body route returned 503 (single-flight diagnostics permit)."""


# ---------------------------------------------------------------------------
# loopback backend: one real HTTP/1.1 server with exact sent/received records
# ---------------------------------------------------------------------------


class _Reader:
    def __init__(self, sock: socket.socket, initial: bytes):
        self.sock = sock
        self.buf = bytearray(initial)

    def _fill(self) -> bool:
        data = self.sock.recv(65_536)
        if not data:
            return False
        self.buf.extend(data)
        return True

    def read_exact(self, count: int) -> bytes:
        while len(self.buf) < count:
            if not self._fill():
                raise EOFError(f"EOF after {len(self.buf)}/{count} bytes")
        out = bytes(self.buf[:count])
        del self.buf[:count]
        return out

    def read_line(self) -> bytes:
        while b"\r\n" not in self.buf:
            if not self._fill():
                raise EOFError("EOF in line")
        index = self.buf.index(b"\r\n")
        out = bytes(self.buf[:index])
        del self.buf[: index + 2]
        return out

    def read_to_eof(self) -> bytes:
        while self._fill():
            pass
        out = bytes(self.buf)
        self.buf.clear()
        return out

    def read_chunked(self) -> tuple[bytes, bytes]:
        raw = bytearray()
        decoded = bytearray()
        while True:
            line = self.read_line()
            raw += line + b"\r\n"
            size_text = line.split(b";", 1)[0].strip()
            size = int(size_text, 16)
            if size == 0:
                while True:
                    trailer = self.read_line()
                    raw += trailer + b"\r\n"
                    if trailer == b"":
                        break
                return bytes(raw), bytes(decoded)
            piece = self.read_exact(size)
            crlf = self.read_exact(2)
            if crlf != b"\r\n":
                raise ValueError("chunk not terminated by CRLF")
            raw += piece + crlf
            decoded += piece


class _BackendServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 512

    #: Bound on retained per-request records. A load run issues tens of
    #: thousands of requests; keeping every response body would make the
    #: *harness* the memory bottleneck and silently distort the measurement.
    RECORD_LIMIT = 2048

    def __init__(self):
        super().__init__((HOST, 0), _BackendHandler)
        self.records: "OrderedDict[str, dict]" = OrderedDict()
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.record_evictions = 0

    def record(self, token: str, **values):
        with self.lock:
            entry = self.records.setdefault(token, {})
            entry.update(values)
            self.records.move_to_end(token)
            while len(self.records) > self.RECORD_LIMIT:
                self.records.popitem(last=False)
                self.record_evictions += 1

    def get(self, token: str) -> dict:
        with self.lock:
            return dict(self.records.get(token, {}))

    def take_record(self, token: str) -> dict:
        """Read a record once and drop it, so a load run stays bounded."""
        with self.lock:
            return self.records.pop(token, None) or {}


def _query(target: bytes) -> tuple[str, dict[str, list[str]]]:
    parsed = urllib.parse.urlsplit(target.decode("latin1"))
    return parsed.path, urllib.parse.parse_qs(parsed.query)


class _BackendHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(30)
        try:
            self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self._serve()
        except (OSError, EOFError, ValueError, TimeoutError):
            pass

    def _send(self, payload: bytes, chunk: int = 65_536):
        step = max(1, chunk)
        for offset in range(0, len(payload), step):
            self.request.sendall(payload[offset : offset + step])

    def _serve(self):
        sock = self.request
        data = bytearray()
        while b"\r\n\r\n" not in data:
            part = sock.recv(65_536)
            if not part:
                return
            data.extend(part)

        # Cleartext HTTP/2 preface: a valid HTTP/1 request line followed by a
        # second CRLF block.  Keep every byte for the relay/storage comparison.
        if bytes(data).startswith(b"PRI * HTTP/2.0"):
            while b"SM\r\n\r\n" not in data:
                part = sock.recv(65_536)
                if not part:
                    break
                data.extend(part)
            raw = bytes(data)
            token = hashlib.sha256(raw).hexdigest()[:16]
            self.server.record(token, request=raw, kind="h2_preface")
            reply = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            self.server.record(token, sent=reply)
            self._send(reply)
            return

        split = bytes(data).index(b"\r\n\r\n")
        head = bytes(data[:split])
        rest = bytes(data[split + 4 :])
        lines = head.split(b"\r\n")
        try:
            method, target, version = lines[0].split(b" ", 2)
        except ValueError:
            return
        headers: list[tuple[bytes, bytes]] = []
        for line in lines[1:]:
            if b":" not in line:
                continue
            name, value = line.split(b":", 1)
            headers.append((name.strip(), value.strip()))
        hmap: dict[str, bytes] = {}
        for name, value in headers:
            hmap[name.decode("latin1").lower()] = value

        path, query = _query(target)
        match = re.fullmatch(r"/p/([A-Za-z0-9_-]+)/([a-z_]+)", path)
        if not match:
            token = hashlib.sha256(head + rest).hexdigest()[:16]
            self.server.record(token, request=head + b"\r\n\r\n" + rest)
            reply = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            self.server.record(token, sent=reply)
            self._send(reply)
            return
        token, kind = match.group(1), match.group(2)

        def int_query(name: str, default: int) -> int:
            try:
                return int(query.get(name, [str(default)])[0])
            except (TypeError, ValueError):
                return default

        if kind == "upgrade":
            head101 = (
                b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Upgrade: websocket\r\n"
                b"Connection: Upgrade\r\n\r\n"
            )
            # 101 is sent before any tunnel payload, then every following byte is
            # echoed unchanged.  A real client can send its first frame after
            # reading the 101, so this exercises upgrade passthrough rather than
            # a store-and-forward fixture.
            self._send(head101)
            sent = bytearray(head101)
            tunnel = bytearray()
            pending = rest
            sock.settimeout(10)
            while True:
                if pending:
                    chunk = pending
                    pending = b""
                else:
                    chunk = sock.recv(65_536)
                if not chunk:
                    break
                tunnel.extend(chunk)
                self._send(chunk)
                sent.extend(chunk)
            self.server.record(
                token,
                request=head + b"\r\n\r\n" + rest,
                tunnel_bytes=len(tunnel),
                kind=kind,
                sent=bytes(sent),
            )
            return

        reader = _Reader(sock, rest)
        if kind in ("drain", "halfclose"):
            body_raw = reader.read_to_eof()
            request = head + b"\r\n\r\n" + body_raw
            self.server.record(token, request=request, kind=kind)
            reply_head = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n"
            reply = reply_head + b"ok"
            self.server.record(token, sent=reply)
            self._send(reply)
            return

        if hmap.get("expect", b"").lower().find(b"100-continue") >= 0:
            sock.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")

        if hmap.get("transfer-encoding", b"").lower().find(b"chunked") >= 0:
            body_raw, body = reader.read_chunked()
        elif "content-length" in hmap:
            length = int(hmap["content-length"].decode())
            body_raw = reader.read_exact(length)
            body = body_raw
        else:
            body_raw, body = b"", b""
        request = head + b"\r\n\r\n" + body_raw
        self.server.record(token, request=request, body=body, kind=kind)

        chunk = max(1, int_query("w", 65_536))
        if kind == "fixed":
            total = int_query("n", 1024)
            fill = int_query("fill", 0)
            sent = fixed_message(total, fill=fill)
        elif kind == "binary":
            total = int_query("n", 1024)
            sent = fixed_message(total, fill=int_query("fill", 7))
        elif kind == "close_delimited":
            total = int_query("n", 4096)
            body_data = pattern_bytes(total, int_query("fill", 3))
            sent = (
                b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                b"Connection: close\r\n\r\n" + body_data
            )
        elif kind == "chunked":
            body_data = pattern_bytes(int_query("n", 65_536), int_query("fill", 5))
            sent = chunked_response(body_data, chunk)
        elif kind == "echo":
            sent = (
                b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                + b"Content-Length: "
                + str(len(body)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )
        elif kind == "malformed":
            sent = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Length : 5\r\n"
                b"Bad Header Without Colon\r\n\r\nhello"
            )
        elif kind == "slow":
            time.sleep(int_query("ms", 500) / 1000.0)
            sent = fixed_message(int_query("n", 64 * 1024), fill=int_query("fill", 9))
        elif kind == "reset":
            sock.close()
            return
        else:
            sent = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        self.server.record(token, sent=sent)
        self._send(sent, chunk)


class LoopbackBackend:
    """Owns the HTTP fixture plus optional raw TCP/UDP echo endpoints."""

    def __init__(self):
        self.http = _BackendServer()
        self.http_thread = threading.Thread(
            target=self.http.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.http_thread.start()
        self.raw = socket.socket()
        self.raw.bind((HOST, 0))
        self.raw.listen(256)
        self.raw.settimeout(0.2)
        self.udp = socket.socket(type=socket.SOCK_DGRAM)
        self.udp.bind((HOST, 0))
        self.udp.settimeout(0.2)
        self.stop = threading.Event()
        self.raw_threads = [
            threading.Thread(target=self._raw_accept, daemon=True),
            threading.Thread(target=self._udp_echo, daemon=True),
        ]
        for thread in self.raw_threads:
            thread.start()

    @property
    def http_port(self) -> int:
        return self.http.server_address[1]

    @property
    def raw_port(self) -> int:
        return self.raw.getsockname()[1]

    @property
    def udp_port(self) -> int:
        return self.udp.getsockname()[1]

    def _raw_accept(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.raw.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._raw_echo, args=(conn,), daemon=True).start()

    def _raw_echo(self, conn):
        with conn:
            try:
                while data := conn.recv(65_536):
                    conn.sendall(data)
            except OSError:
                pass

    def _udp_echo(self):
        while not self.stop.is_set():
            try:
                data, address = self.udp.recvfrom(65_507)
                self.udp.sendto(data, address)
            except socket.timeout:
                continue
            except OSError:
                return

    def record(self, token: str) -> dict:
        return self.http.get(token)

    def take_record(self, token: str) -> dict:
        """Read-once variant used by the load path, so records stay bounded."""
        return self.http.take_record(token)

    def close(self):
        self.stop.set()
        try:
            self.http.shutdown()
            self.http.server_close()
        except OSError:
            pass
        try:
            self.raw.close()
        except OSError:
            pass
        try:
            self.udp.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# raw client exchanges
# ---------------------------------------------------------------------------

class ClientPort(int):
    """An int-compatible port carrying same-host connection-open bounds."""

    def __new__(cls, port, connection):
        value = super().__new__(cls, port)
        value.connection = connection
        return value


def verify_probe_identity(flow_id: str, target: str, response: dict, rows: list[dict]) -> None:
    """Association check after metadata lookup, never part of the metadata SLO.

    Fixed backend responses are tag-independent. Matching bytes alone cannot
    identify a probe. No latency/integrity result is valid without this check.
    """
    ordinal = response.get("ordinal")
    generation = response.get("generation")
    reference = response.get("body_ref") or {}
    if (
        response.get("flow_id") != flow_id
        or response.get("direction") != 2
        or not isinstance(ordinal, int)
        or response.get("message_id") != f"{flow_id}:2:{ordinal}"
        or not isinstance(generation, int) or generation <= 0
        or generation != response.get("prefix_len")
        or not isinstance(response.get("revision"), int) or response["revision"] <= 0
        or reference.get("message_id") != response["message_id"]
        or reference.get("generation") != generation
    ):
        raise CaptureMismatch("probe response identity/generation/revision does not match")
    if not any(
        row.get("flow_id") == flow_id and row.get("direction") == 1
        and ((row.get("fields") or {}).get("http.path") or {}).get("value") == target
        for row in rows
    ):
        raise CaptureMismatch("probe request URI was not associated with the selected flow")


def _identified_connection(port: int, timeout: float):
    # Reserve the exact local endpoint before taking the lower bound. No older
    # connection can subsequently open on this tuple while we own the socket.
    # Cross one epoch-ms boundary *before* connect so Core's rounded timestamp
    # cannot confuse an earlier same-ms open with this connection. This is used
    # only by verification exchanges; the load generator is unchanged.
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.bind((HOST, 0))
        reserved_ms = time.time_ns() // 1_000_000
        time.sleep(0.001)
        started_ms = time.time_ns() // 1_000_000
        if started_ms <= reserved_ms:
            raise CaptureMismatch("wall clock did not advance across connection reservation")
        sock.connect((HOST, port))
        client_ip, client_port = sock.getsockname()
        return sock, ClientPort(client_port, {
            "client_ip": client_ip,
            "reserved_ms": reserved_ms,
            "started_ms": started_ms,
            "ended_ms": None,
            "listener_port": port,
        })
    except BaseException:
        sock.close()
        raise


def exchange(
    port: int,
    request: bytes,
    *,
    write_chunk: int = 65_536,
    half_close: bool = True,
    timeout: float = 120.0,
    settle: float = 0.0,
) -> tuple[bytes, int]:
    """Send raw bytes through the proxy and read until close.

    Returns ``(received, client_port)``. The port remains int-compatible but
    carries reserved-endpoint/open-time bounds for identity-safe metadata lookup.
    """
    sock, client_port = _identified_connection(port, timeout)
    sock.settimeout(timeout)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        step = max(1, write_chunk)
        for offset in range(0, len(request), step):
            sock.sendall(request[offset : offset + step])
        if settle:
            time.sleep(settle)
        if half_close:
            sock.shutdown(socket.SHUT_WR)
        received = bytearray()
        while True:
            try:
                part = sock.recv(65_536)
            except ConnectionResetError:
                break
            if not part:
                break
            received.extend(part)
        client_port.connection["ended_ms"] = time.time_ns() // 1_000_000
        return bytes(received), client_port
    finally:
        sock.close()


def expect_continue(
    port: int, head: bytes, body: bytes, *, timeout: float = 30.0
) -> tuple[bytes, int, bytes]:
    """Send an Expect: 100-continue request in two phases."""
    sock, client_port = _identified_connection(port, timeout)
    try:
        sock.sendall(head)
        interim = bytearray()
        while b"\r\n\r\n" not in interim:
            part = sock.recv(4096)
            if not part:
                break
            interim.extend(part)
        sock.sendall(body)
        sock.shutdown(socket.SHUT_WR)
        received = bytearray()
        while True:
            part = sock.recv(65_536)
            if not part:
                break
            received.extend(part)
        client_port.connection["ended_ms"] = time.time_ns() // 1_000_000
        return bytes(interim), client_port, bytes(received)
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Core/Proxy fixture
# ---------------------------------------------------------------------------


class CoreApi:
    """Minimal Core HTTP client.

    The access token lives 60 s (spec: short-lived access, rotating refresh).
    A long harness run therefore re-authenticates itself instead of failing a
    measurement with a spurious 401; the credentials are the disposable
    loopback fixture account created by `Fixture`.
    """

    def __init__(self, port: int, origin: str, credentials: dict | None = None):
        self.port = port
        self.origin = origin
        self.credentials = credentials
        self.token: str | None = None
        self.relogins = 0

    def authenticate(self) -> str:
        if not self.credentials:
            raise CaptureMismatch("Core API has no fixture credentials to re-authenticate")
        body = self.good("POST", "/auth/login", self.credentials)
        self.token = body["access_token"]
        self.relogins += 1
        return self.token

    def request(
        self,
        method: str,
        path: str,
        payload=None,
        token: str | None = None,
        *,
        timeout: float = 15.0,
        raw: bool = False,
        _retried: bool = False,
    ):
        connection = http.client.HTTPConnection(HOST, self.port, timeout=timeout)
        headers = {"Origin": self.origin}
        if token:
            headers["Authorization"] = "Bearer " + token
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload)
        try:
            connection.request(method, "/api/v1" + path, body, headers)
            response = connection.getresponse()
            data = response.read(64 * 1024 * 1024)
            status = response.status
            response_headers = {
                name.lower(): value for name, value in response.getheaders()
            }
        finally:
            connection.close()
        if status == 401 and token and self.credentials and not _retried:
            # Access tokens live 60 s; re-authenticate once and replay the call.
            # `Fixture.token` reads `self.token`, so later calls use the new one.
            fresh = self.authenticate()
            return self.request(
                method,
                path,
                payload,
                fresh,
                timeout=timeout,
                raw=raw,
                _retried=True,
            )
        if raw:
            return status, response_headers, data
        parsed = json.loads(data) if data else None
        return status, response_headers, parsed

    def good(self, method: str, path: str, payload=None, token=None, *, timeout=15.0):
        status, headers, body = self.request(
            method, path, payload, token, timeout=timeout
        )
        if status not in (200, 201, 202, 204):
            raise CaptureMismatch(
                f"Core API {method} {path} returned {status}: "
                f"{body if not isinstance(body, dict) else body.get('error')}"
            )
        return body

    def login(self, username: str, password: str) -> str:
        body = self.good("POST", "/auth/login", {"username": username, "password": password})
        return body["access_token"]

    def flows(
        self, service_id: str, token: str, *,
        connection: dict | None = None, transport: int | None = None,
        destination_ip: str | None = None, deadline: float | None = None,
        diagnostics: dict | None = None,
    ) -> list[dict]:
        # Default aggregate callers retain their newest 1000-ingestion-row window.
        # Connection lookup narrows the SQL scope BEFORE pagination; newest seq
        # alone does not exclude old-event-time backfill ahead of a real probe.
        params = {"service_id": service_id, "newest_first": "true", "limit": 100}
        if connection is not None:
            params.update(
                since_ms=connection["started_ms"], until_ms=connection["ended_ms"],
                source_ip=connection["client_ip"], transport=transport,
                destination_ip=destination_ip,
            )
        if diagnostics is not None:
            diagnostics["last_query_complete"] = False
        items: list[dict] = []
        after = None
        seen = set()
        for _ in range(10):
            started = time.monotonic()
            remaining = 15.0 if deadline is None else min(15.0, deadline - started)
            if remaining <= 0:
                if diagnostics is not None:
                    diagnostics["stop_reason"] = "deadline"
                return items
            query = dict(params)
            if after is not None:
                query["after"] = after
            path = "/traffic/flows?" + urllib.parse.urlencode(query)
            sample = {"after": after, "returned": 0, "next_cursor": None}
            try:
                body = self.good("GET", path, token=token, timeout=remaining)
                page = body.get("items", [])
                if not isinstance(page, list) or len(page) > 100:
                    raise CaptureMismatch("invalid bounded flow-list page")
                next_cursor = body.get("next_cursor")
                if next_cursor is not None and not isinstance(next_cursor, int):
                    raise CaptureMismatch("invalid flow-list cursor")
                sample.update(returned=len(page), next_cursor=next_cursor)
            except (OSError, http.client.HTTPException, CaptureMismatch) as error:
                sample["error"] = type(error).__name__
                if diagnostics is not None:
                    diagnostics["stop_reason"] = "query_error"
                raise
            finally:
                duration = time.monotonic() - started
                if diagnostics is not None:
                    diagnostics["page_count"] += 1
                    diagnostics["returned_rows"] += sample["returned"]
                    diagnostics["query_seconds"] += duration
                    sample.update(poll=diagnostics["poll_count"], seconds=round(duration, 6))
                    if len(diagnostics["pages"]) < 32:
                        diagnostics["pages"].append(sample)
                    else:
                        diagnostics["page_samples_dropped"] += 1
            page = body.get("items", [])
            items.extend(page)
            after = next_cursor
            if after is None:
                if diagnostics is not None:
                    diagnostics["last_query_complete"] = True
                    diagnostics["stop_reason"] = "end"
                return items
            if not page or after in seen:
                if diagnostics is not None:
                    diagnostics["stop_reason"] = "invalid_pagination"
                return items
            seen.add(after)
        if diagnostics is not None:
            diagnostics["stop_reason"] = "page_cap"
        return items

    def messages(self, flow_id: str, token: str) -> list[dict]:
        items: list[dict] = []
        after = None
        while True:
            path = (
                f"/traffic/flows/{urllib.parse.quote(flow_id)}/messages?limit=100"
                + (f"&after={after}" if after is not None else "")
            )
            body = self.good("GET", path, token=token)
            page = body.get("items", [])
            items.extend(page)
            after = body.get("next_cursor")
            if after is None or not page:
                return items

    def body(
        self,
        message_id: str,
        token: str,
        *,
        offset: int = 0,
        limit: int = MAX_BODY_LIMIT,
        generation: int | None = None,
    ) -> tuple[int, dict, bytes]:
        path = (
            f"/traffic/messages/{urllib.parse.quote(message_id)}/body"
            f"?offset={offset}&limit={limit}"
            + (f"&generation={generation}" if generation is not None else "")
        )
        return self.request("GET", path, token=token, raw=True)

    def system_proxy(self, token: str) -> dict:
        return self.good("GET", "/system/proxy", token=token)


def _wait_for(predicate, timeout: float, interval: float = 0.05):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
        except (OSError, http.client.HTTPException, CaptureMismatch):
            value = None
        if value:
            return value
        last = value
        time.sleep(interval)
    return last


class Fixture:
    """A real two-process Core+Proxy pair on a private loopback fixture."""

    def __init__(
        self,
        *,
        profile: str = "release",
        workdir: pathlib.Path | None = None,
        cpus: list[int] | None = None,
        rss_bytes: int | None = 2 * 1024**3,
        capture: bool = True,
        capture_overrides: dict | None = None,
        extra_services: bool = True,
        username: str = "release-gate",
        password: str = "loopback-only-release-password",
        verbose: bool = False,
    ):
        self.binaries = binary_path(profile)
        pathlib.Path("/tmp/opencode").mkdir(parents=True, exist_ok=True)
        self.workdir = workdir or pathlib.Path(
            tempfile.mkdtemp(prefix="hydra-visible-traffic-", dir="/tmp/opencode")
        )
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.cpus = cpus
        self.rss_bytes = rss_bytes
        self.capture = capture
        self.capture_overrides = capture_overrides or {}
        self.extra_services = extra_services
        self.username = username
        self.password = password
        self.verbose = verbose
        self.profile = profile
        self.provenance = binary_provenance(profile)
        self.source_before = source_fingerprint()
        self.binary_hashes_before = binary_hashes(profile)
        self.build_stamp: dict | None = None
        self.binaries_match_stamp = False
        self.limits = host_limits()
        self.backend = LoopbackBackend()
        self.processes: list[subprocess.Popen] = []
        self.log_path = self.workdir / "process.log"
        self.log = self.log_path.open("w+")
        self.socket_path = self.workdir / "proxy.sock"
        self.api_port = port()
        self.origin = "https://hydra-visible-traffic.test"
        self.http_service = "visible-http"
        self.raw_service = "visible-raw"
        self.udp_service = "visible-udp"
        self.utf8_service = "visible-utf8"
        self._token: str | None = None
        self.api: CoreApi | None = None
        self.started = False
        self.status_before: dict | None = None
        self.status_after: dict | None = None
        self.samples: list[dict] = []

    # -- lifecycle ---------------------------------------------------------

    def _base_args(self, binary: str, args: list[str]) -> list[str]:
        command = [str(self.binaries / binary), *args]
        if self.cpus is None and self.rss_bytes is None:
            return command
        return limited_command(command, self.cpus or [], self.rss_bytes)

    def _spawn(self, binary: str, args: list[str]) -> subprocess.Popen:
        command = self._base_args(binary, args)
        child = subprocess.Popen(
            command, stdout=self.log, stderr=self.log, start_new_session=True
        )
        self.processes.append(child)
        return child

    def start(self):
        core = self.binaries / "hydra-core"
        proxy = self.binaries / "hydra-proxy"
        missing = [str(path) for path in (core, proxy) if not path.is_file()]
        if missing:
            raise Blocked(
                "missing_binaries",
                f"build the {self.profile} binaries first: "
                f"{self.provenance['build_command']}",
                {"provenance": self.provenance, "missing": missing},
            )
        if not self.provenance["fresh"]:
            # mtime-only staleness is reported, not fatal: other agents edit this
            # tree while a run happens. The build stamp below is the real proof.
            self.provenance["mtime_note"] = (
                "a source file is newer than a binary; the build stamp decides "
                "whether this run has real provenance"
            )
        stamp = load_build_stamp(self.profile)
        current = binary_hashes(self.profile)
        if stamp is None:
            raise Blocked(
                "no_build_stamp",
                f"no build stamp for {self.profile}; build the binaries and record "
                f"their provenance with "
                f"`python3 tests/fixtures/visible_traffic_harness.py stamp {self.profile}`",
                {"provenance": self.provenance, "binaries": current},
            )
        mismatched = [
            name
            for name in ("hydra-core", "hydra-proxy")
            if (stamp.get("binaries", {}).get(name) or {}).get("sha256")
            != (current.get(name) or {}).get("sha256")
        ]
        if mismatched:
            raise Blocked(
                "binary_stamp_mismatch",
                "the binaries on disk are not the ones the build stamp recorded "
                f"({', '.join(mismatched)}); rebuild and re-stamp",
                {"stamp": stamp, "binaries": current},
            )
        self.build_stamp = stamp
        self.binaries_match_stamp = True

        capture = {
            "enabled": self.capture,
            "path": str(self.workdir / "capture-store"),
            "spool_path": str(self.workdir / "capture-spool"),
            "spool_quota_bytes": 64 * 1024 * 1024,
            "quota_bytes": 256 * 1024 * 1024,
            "ttl_ms": 3_600_000,
            "ram_bytes": 64 * 1024 * 1024,
            "ram_threshold": 256 * 1024,
            "append_chunks": 256,
            "append_bytes": 8 * 1024 * 1024,
            "workers": 2,
            "jobs": 64,
            "metadata_bytes": 8 * 1024 * 1024,
            "gate_ms": 250,
        }
        capture.update(self.capture_overrides)

        services = [
            {
                "id": self.http_service,
                "transport": "tcp",
                "listen_address": f"{HOST}:{port()}",
                "upstream_address": f"{HOST}:{self.backend.http_port}",
                "protocol_id": "http",
                "enabled": True,
                "retain_history": False,
            }
        ]
        if self.extra_services:
            services.extend(
                [
                    {
                        "id": self.raw_service,
                        "transport": "tcp",
                        "listen_address": f"{HOST}:{port()}",
                        "upstream_address": f"{HOST}:{self.backend.raw_port}",
                        "protocol_id": "raw",
                        "enabled": True,
                        "retain_history": False,
                    },
                    {
                        "id": self.utf8_service,
                        "transport": "tcp",
                        "listen_address": f"{HOST}:{port()}",
                        "upstream_address": f"{HOST}:{self.backend.http_port}",
                        "protocol_id": "utf8",
                        "enabled": True,
                        "retain_history": False,
                    },
                    {
                        "id": self.udp_service,
                        "transport": "udp",
                        "listen_address": f"{HOST}:{port(socket.SOCK_DGRAM)}",
                        "upstream_address": f"{HOST}:{self.backend.udp_port}",
                        "protocol_id": "raw",
                        "enabled": True,
                        "retain_history": False,
                    },
                ]
            )
        self.services = services
        self.ports = {service["id"]: int(service["listen_address"].rsplit(":", 1)[1]) for service in services}
        snapshot = {"revision": 1, "services": services}
        snapshot_path = self.workdir / "snapshot.json"
        snapshot_path.write_text(json.dumps(snapshot))
        if snapshot_path.stat().st_size > SNAPSHOT_MAX:
            raise Blocked("snapshot_too_large", "fixture snapshot exceeds 256 KiB")
        (self.workdir / "proxy.json").write_text(
            json.dumps(
                {
                    "socket": str(self.socket_path),
                    "state_file": str(self.workdir / "last-good.json"),
                    "limits": {
                        "max_flows": 1024,
                        "udp_idle_ms": 5_000,
                        "tcp_idle_ms": 300_000,
                        "connect_timeout_ms": 3_000,
                    },
                    "capture": capture,
                    "snapshot": snapshot,
                }
            )
        )
        core_args = [
            "--socket",
            str(self.socket_path),
            "--database",
            str(self.workdir / "core.db"),
            "--key",
            str(self.workdir / "jwt.pem"),
        ]
        subprocess.run(
            [str(core), *core_args, "create", "user", self.username, self.password],
            check=True,
            stdout=self.log,
            stderr=self.log,
            timeout=30,
        )
        self.proxy = self._spawn("hydra-proxy", ["--config", str(self.workdir / "proxy.json")])
        self.core = self._spawn(
            "hydra-core",
            [
                *core_args,
                "serve",
                "--listen",
                f"{HOST}:{self.api_port}",
                "--origin",
                self.origin,
                "--snapshot",
                str(snapshot_path),
            ],
        )
        self.api = CoreApi(
            self.api_port,
            self.origin,
            {"username": self.username, "password": self.password},
        )
        self._wait_ready()
        self._token = self.api.login(self.username, self.password)
        applied = _wait_for(
            lambda: self.api.system_proxy(self.token).get("applied_services_revision") == 1,
            timeout=20,
        )
        if not applied:
            raise Blocked(
                "services_not_applied",
                "Proxy did not apply the fixture service snapshot",
                {"system_proxy": self.api.system_proxy(self.token)},
            )
        self.started = True
        self.status_before = self.api.system_proxy(self.token)
        self._record_process_identity()
        return self

    def _wait_ready(self):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            for child, name in ((self.proxy, "hydra-proxy"), (self.core, "hydra-core")):
                if child.poll() is not None:
                    raise Blocked(
                        "process_exited",
                        f"{name} exited with {child.returncode}; see {self.log_path}",
                    )
            try:
                status, _, _ = self.api.request("GET", "/services")
                if status == 401:
                    return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.05)
        raise Blocked(
            "not_ready",
            f"Core HTTP did not become ready; see {self.log_path}",
        )

    def _record_process_identity(self):
        self.process_identity = {}
        for name, child in (("core", self.core), ("proxy", self.proxy)):
            record = read_process(child.pid) or {}
            record["argv0"] = str(self.binaries / f"hydra-{name}")
            self.process_identity[name] = record
        cores = self.process_identity.get("core", {}).get("cpus_allowed")
        procs = self.process_identity.get("proxy", {}).get("cpus_allowed")
        self.limits["enforced_cpus"] = self.cpus
        self.limits["enforced_rss_bytes"] = self.rss_bytes
        self.limits["core_cpus_allowed"] = cores
        self.limits["proxy_cpus_allowed"] = procs
        self.limits["core_max_address_space"] = self.process_identity.get("core", {}).get(
            "max_address_space"
        )
        self.limits["proxy_max_address_space"] = self.process_identity.get("proxy", {}).get(
            "max_address_space"
        )

    def stop(self):
        # Keep Core-first order: changing it would hide independent Core shutdown
        # behavior. Persist bounded per-child outcomes so a missing trace can be
        # distinguished from a forced kill, clean empty flush, or earlier error.
        self.shutdown_outcomes = []
        for child in reversed(self.processes):
            outcome = {
                "name": "core" if child is getattr(self, "core", None) else "proxy",
                "pid": child.pid,
                "started_monotonic": time.monotonic(),
                "forced_kill": False,
            }
            if child.poll() is None:
                try:
                    child.terminate()
                except OSError:
                    pass
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                outcome["forced_kill"] = True
                outcome["kill_monotonic"] = time.monotonic()
                child.kill()
                child.wait(timeout=10)
            outcome["returncode"] = child.returncode
            outcome["finished_monotonic"] = time.monotonic()
            self.shutdown_outcomes.append(outcome)
        (self.workdir / "shutdown.json").write_text(json.dumps(self.shutdown_outcomes, indent=2))
        self.backend.close()
        try:
            self.log.close()
        except OSError:
            pass

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.stop()

    # -- process control (owned children only) -----------------------------

    def restart_proxy(self):
        self.proxy.terminate()
        try:
            self.proxy.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proxy.kill()
            self.proxy.wait(timeout=10)
        self.proxy = self._spawn(
            "hydra-proxy", ["--config", str(self.workdir / "proxy.json")]
        )
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if self.proxy.poll() is not None:
                raise Blocked("proxy_restart_failed", "Proxy exited during restart")
            try:
                status, _, _ = self.api.request("GET", "/system/proxy", token=self.token)
                if status == 200:
                    return True
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.05)
        raise Blocked("proxy_restart_failed", "Proxy did not become ready after restart")

    def kill_proxy(self, sig=signal.SIGKILL):
        self.proxy.send_signal(sig)
        self.proxy.wait(timeout=10)

    # -- queries -----------------------------------------------------------

    @property
    def token(self) -> str:
        """Always the current access token (Core re-authenticates on 401)."""
        if self.api is not None and self.api.token:
            return self.api.token
        return self._token or ""

    def status(self) -> dict:
        if not self.api or not self.token:
            return {}
        return self.api.system_proxy(self.token)

    def flow(
        self, service_id: str, client_port: int, timeout: float = 20.0, *,
        diagnostics: dict | None = None,
    ) -> dict:
        service = next(item for item in self.services if item["id"] == service_id)
        upstream_ip, upstream_port = service["upstream_address"].rsplit(":", 1)
        transport = {"tcp": 1, "udp": 2}[service["transport"]]
        connection = getattr(client_port, "connection", None)
        started = time.monotonic()
        deadline = started + timeout
        debug = diagnostics if diagnostics is not None else {}
        debug.update(
            budget_seconds=timeout, poll_count=0, page_count=0, returned_rows=0,
            query_seconds=0.0, pages=[], page_samples_dropped=0, rejections={},
            page_limit=100, max_pages_per_poll=10, page_sample_limit=32,
            selected_flow_id=None, last_query_complete=False,
            scope={"service_id": service_id, "newest_first": True,
                   "since_ms": connection["started_ms"] if connection else None,
                   "until_ms": connection["ended_ms"] if connection else None},
        )

        def reject(reason):
            debug["rejections"][reason] = debug["rejections"].get(reason, 0) + 1

        if connection:
            if connection["ended_ms"] is None or connection["ended_ms"] < connection["started_ms"]:
                raise CaptureMismatch("invalid or backwards connection wall clock bounds")
            if connection.get("listener_port", self.ports.get(service_id)) != self.ports.get(service_id):
                raise CaptureMismatch("connection listener does not match the requested service")

        def find():
            debug["poll_count"] += 1
            matches = []
            try:
                rows = self.api.flows(
                    service_id, self.token, connection=connection, transport=transport,
                    destination_ip=upstream_ip, deadline=deadline, diagnostics=debug,
                )
            except (OSError, http.client.HTTPException, CaptureMismatch):
                reject("query_error")
                raise
            for row in rows:
                client = row.get("client") or {}
                upstream = row.get("upstream") or {}
                if row.get("service_id") != service_id:
                    reject("service_id")
                    continue
                if row.get("transport") != transport:
                    reject("transport")
                    continue
                if client.get("port") != client_port:
                    reject("client_port")
                    continue
                if upstream != {"ip": upstream_ip, "port": int(upstream_port)}:
                    reject("upstream")
                    continue
                if row.get("synthetic") or row.get("metadata_missing"):
                    reject("metadata_stub")
                    continue
                if connection:
                    if client.get("ip") != connection["client_ip"]:
                        reject("client_ip")
                        continue
                    opened = row.get("occurred_ms")
                    if (
                        not isinstance(opened, int)
                        # The reservation precedes connect by a full timestamp
                        # boundary. Equal/earlier ms are unambiguously old.
                        or opened <= connection.get("reserved_ms", connection["started_ms"] - 1)
                        or opened < connection["started_ms"]
                        or opened > connection["ended_ms"]
                    ):
                        reject("open_time_bounds")
                        continue
                matches.append(row)
            if connection and not debug["last_query_complete"]:
                reject("incomplete_listing")
                return None
            if time.monotonic() >= deadline:
                reject("deadline")
                return None
            if len(matches) > 1:
                reject("ambiguous")
            elif not matches:
                reject("no_match")
            # Never choose first/latest among unresolved or capped connections.
            return matches[0] if len(matches) == 1 else None

        row = _wait_for(find, timeout, interval=0.1)
        debug["elapsed_seconds"] = round(time.monotonic() - started, 6)
        debug["query_seconds"] = round(debug["query_seconds"], 6)
        if not row:
            debug["status"] = "not_found_in_bounded_listing"
            raise CaptureMismatch(
                f"bounded flow listing did not yield one qualifying {service_id} "
                f"connection for client port {client_port}"
            )
        debug["status"] = "selected"
        debug["selected_flow_id"] = row["flow_id"]
        return row

    def saturation_probe(self, *, limit: int = 600, timeout: float = 120.0) -> dict:
        """Send small requests until capture stops, and report the boundary.

        Visible traffic means every message's raw bytes are readable. This probe
        measures how many messages one Proxy process can capture before new
        messages stop being stored, which is the honest capacity limit of the
        running build.
        """
        captured = 0
        boundary = None
        sent = 0
        started = time.monotonic()
        for index in range(1, limit + 1):
            if time.monotonic() - started > timeout:
                break
            tag = "sat" + os.urandom(6).hex()
            request = request_bytes("GET", f"/p/{tag}/fixed?n=1024&fill={index % 5}&w=4096")
            received, client_port = exchange(self.ports[self.http_service], request, timeout=30)
            sent += 1
            expected = self.backend.record(tag).get("sent")
            if expected is not None and received != expected:
                raise CaptureMismatch("saturation probe relay mismatch")
            flow = self.flow(self.http_service, client_port, timeout=15)
            rows = self.capture_rows(flow["flow_id"], wait=4.0)
            live = [row for row in rows if int(row.get("prefix_len") or 0) > 0]
            captured += len(live)
            if not live and boundary is None:
                boundary = {
                    "request_index": index,
                    "captured_messages_before": captured,
                    "rows": [
                        {
                            "direction": row.get("direction"),
                            "state": row.get("parse_state"),
                            "reason": row.get("reason"),
                            "prefix_len": row.get("prefix_len"),
                        }
                        for row in rows
                    ],
                    "row_count": len(rows),
                }
                break
        return {
            "requests_sent": sent,
            "captured_messages": captured,
            "first_failure": boundary,
            "seconds": round(time.monotonic() - started, 2),
        }

    def capture_rows(self, flow_id: str, *, wait: float = 0.0) -> list[dict]:
        """Only capture rows, optionally waiting up to `wait` for the first one.

        Capture reaches Core on its own durable path, so a row is not present
        the instant the flow is indexed. Callers that assert absence must use
        `wait` (or the explicit saturation probe) so a delivery delay is never
        mistaken for a capture failure.
        """
        if wait > 0:
            deadline = time.monotonic() + wait
            while True:
                rows = self._capture_rows_once(flow_id)
                if rows or time.monotonic() >= deadline:
                    return rows
                time.sleep(0.05)
        return self._capture_rows_once(flow_id)

    def _capture_rows_once(self, flow_id: str) -> list[dict]:
        """Only capture rows.

        Core also writes one legacy `transfer`/`byte_summary` message per
        direction (the pre-capture byte summary). Those rows have no `ordinal`,
        `generation` or `prefix_len`; they are a different contract and must
        never be counted as captured messages.
        """
        return [
            row
            for row in self.api.messages(flow_id, self.token)
            if row.get("message_id")
            and row.get("flow_id") == flow_id
            and row.get("ordinal") is not None
            and row.get("generation") is not None
        ]

    def wait_message(
        self,
        flow_id: str,
        direction: int,
        *,
        ordinal: int | None = 0,
        terminal: bool = True,
        timeout: float = 30.0,
    ) -> dict:
        def find():
            candidates = [
                row
                for row in self.capture_rows(flow_id, wait=0.0)
                if row.get("direction") == direction
                and (ordinal is None or row.get("ordinal") == ordinal)
                and (
                    not terminal
                    or (row.get("parse_state") or row.get("producer_state"))
                    in ("final", "opaque", "incomplete", "aborted")
                )
            ]
            if not candidates:
                return None
            # `ordinal=None` means "the last message in this direction": a 1xx
            # interim response has its own ordinal, so a response lookup must
            # never assume ordinal 0 is the final response.
            return max(candidates, key=lambda row: row.get("ordinal", 0))

        row = _wait_for(find, timeout, interval=0.05)
        if not row:
            raise CaptureMismatch(
                f"no terminal capture row for flow {flow_id} direction {direction}"
            )
        return row

    def read_body(
        self,
        row: dict,
        *,
        page_limit: int = DEFAULT_BODY_LIMIT,
        timeout: float = 30.0,
    ) -> tuple[bytes, dict]:
        """Fetch every page with the Task 8 client shape and check each header.

        Two documented transient answers are retried with a bounded deadline:

        * ``409 pending`` while the message is still waiting for its durable
          fence;
        * ``503 unavailable`` while the Proxy's single diagnostics permit is
          held by another body read (it fails fast by design).

        A persistent 503 is a real failure: it is reported with the last status
        and body, never converted into a pass.
        """
        message_id = row["message_id"]
        generation = int(row["generation"])
        deadline = time.monotonic() + timeout
        attempt = 0
        last_error = ""
        while True:
            try:
                body, info = self._read_body_once(
                    row, message_id, generation, page_limit=page_limit
                )
                info["attempts"] = attempt + 1
                return body, info
            except (_BodyPending, _BodyBusy) as transient:
                last_error = str(transient) or type(transient).__name__
                attempt += 1
                if time.monotonic() >= deadline:
                    raise CaptureMismatch(
                        f"body fetch for {message_id} did not succeed within "
                        f"{timeout}s after {attempt} attempts: {last_error}"
                    )
                time.sleep(min(0.5, 0.05 * attempt))

    def _read_body_once(
        self,
        row: dict,
        message_id: str,
        generation: int,
        *,
        page_limit: int,
    ) -> tuple[bytes, dict]:
        data = bytearray()
        pages = []
        offset = 0
        total_len = None
        while True:
            status, headers, chunk = self.api.body(
                message_id,
                self.token,
                offset=offset,
                limit=page_limit,
                generation=generation,
            )
            if status == 409:
                # A terminal row may still be waiting for its durable fence.
                raise _BodyPending(chunk[:200])
            if status == 503:
                # The Proxy's diagnostics permit is single-flight and fails fast.
                raise _BodyBusy(chunk[:200])
            if status != 200:
                raise CaptureMismatch(
                    f"body fetch {message_id} offset {offset} returned {status}: "
                    f"{chunk[:64]!r}"
                )
            if len(chunk) > page_limit:
                raise CaptureMismatch(
                    f"body page returned {len(chunk)} > limit {page_limit}"
                )
            if headers.get("x-hydra-generation") != str(generation):
                raise CaptureMismatch("body generation header does not match the row")
            total_len = int(headers["x-hydra-total-len"])
            eof = headers.get("x-hydra-eof") == "true"
            pages.append(
                {
                    "offset": offset,
                    "length": len(chunk),
                    "total_len": total_len,
                    "generation": int(headers["x-hydra-generation"]),
                    "eof": eof,
                }
            )
            data.extend(chunk)
            offset += len(chunk)
            if eof:
                break
            if not chunk:
                raise CaptureMismatch("empty body page before EOF")
            if offset >= total_len:
                raise CaptureMismatch("body page reached total without EOF")
        if total_len != int(row["prefix_len"]):
            raise CaptureMismatch(
                f"body total_len {total_len} != row prefix_len {row['prefix_len']}"
            )
        return bytes(data), {"pages": pages, "total_len": total_len}

    def assert_preview_not_raw(self, row: dict, raw_len: int):
        """The row preview is a display hint, never the raw message and never the
        body route's limit.

        A message with no successful parse (raw protocol, UTF-8, header-level
        failure) legitimately has an empty preview; the raw bytes are only
        available through the bounded body route, which this harness fetches and
        compares separately.
        """
        preview = row.get("preview") or ""
        if len(preview) > DEFAULT_PREVIEW_BYTES:
            raise CaptureMismatch(
                f"preview is {len(preview)} chars, above the 4 KiB display cap"
            )
        if raw_len > DEFAULT_PREVIEW_BYTES:
            if preview and len(preview) >= raw_len:
                raise CaptureMismatch(
                    "preview is the whole raw message, not a bounded preview"
                )
            if preview and row.get("preview_truncated") is not True:
                raise CaptureMismatch(
                    "a non-empty preview of a large message is not marked preview_truncated"
                )

    # -- assertions --------------------------------------------------------

    def verify_exchange(
        self,
        *,
        service_id: str,
        request: bytes,
        received: bytes,
        client_port: int,
        expected_sent: bytes | None = None,
        direction: int = 2,
        ordinal: int | None = None,
        expect_state: str | None = None,
        expect_reason: str | None = None,
        expect_prefix: int | None = None,
        fetch_body: bool = True,
        timeout: float = 30.0,
    ) -> dict:
        """One complete path-integrity assertion: relay, row, body, hash."""
        if expected_sent is not None and received != expected_sent:
            raise CaptureMismatch(
                f"relay bytes changed: received {len(received)} bytes, "
                f"backend sent {len(expected_sent)}"
            )
        flow = self.flow(service_id, client_port)
        row = self.wait_message(
            flow["flow_id"],
            direction,
            ordinal=ordinal,
            timeout=timeout,
        )
        state = row.get("parse_state") or row.get("producer_state")
        if expect_state is not None and state != expect_state:
            raise CaptureMismatch(
                f"state {state!r} != expected {expect_state!r} "
                f"(reason={row.get('reason')!r})"
            )
        if expect_reason is not None and row.get("reason") != expect_reason:
            raise CaptureMismatch(
                f"reason {row.get('reason')!r} != expected {expect_reason!r}"
            )
        if expect_prefix is not None and int(row.get("prefix_len", -1)) != expect_prefix:
            raise CaptureMismatch(
                f"prefix_len {row.get('prefix_len')} != expected {expect_prefix}"
            )
        raw_expected = (
            expected_sent
            if direction == 2
            else request
        )
        if raw_expected is None:
            raw_expected = received
        prefix_len = int(row["prefix_len"])
        if prefix_len == 0 and len(raw_expected) > 0:
            raise CaptureMismatch(
                "capture admitted no bytes for this message "
                f"(state={state!r} reason={row.get('reason')!r}): the store "
                "refused every append, so the raw bytes are not visible"
            )
        expected_prefix_bytes = raw_expected[:prefix_len]
        if len(expected_prefix_bytes) != prefix_len:
            raise CaptureMismatch(
                f"expected raw prefix has {len(expected_prefix_bytes)} bytes, "
                f"row says {prefix_len}"
            )
        body_hash = None
        placement = None
        if fetch_body:
            body, page_info = self.read_body(row)
            if body != expected_prefix_bytes:
                raise CaptureMismatch(
                    f"fetched body differs from the exact raw prefix: "
                    f"fetched {len(body)}, expected {len(expected_prefix_bytes)}"
                )
            body_hash = sha256_hex(body)
            self.assert_preview_not_raw(row, prefix_len)
        else:
            page_info = {}
        if row.get("body_ref"):
            reference = row["body_ref"]
            placement = reference.get("placement")
            if reference.get("message_id") != row["message_id"]:
                raise CaptureMismatch("body_ref message_id differs from the row")
            if int(reference.get("generation", -1)) != int(row["generation"]):
                raise CaptureMismatch("body_ref generation differs from the row")
        if not row.get("entire_parse") and state == "final":
            raise CaptureMismatch("final row claims no entire_parse")
        if row.get("bytes_reparsed", 0) > 3 * prefix_len + 4096:
            raise CaptureMismatch(
                f"bytes_reparsed {row.get('bytes_reparsed')} exceeds <3n for n={prefix_len}"
            )
        return {
            "flow_id": flow["flow_id"],
            "message_id": row["message_id"],
            "direction": direction,
            "ordinal": row.get("ordinal"),
            "state": state,
            "reason": row.get("reason"),
            "revision": row.get("revision"),
            "producer_revision": row.get("producer_revision"),
            "generation": row.get("generation"),
            "prefix_len": prefix_len,
            "entire_parse": row.get("entire_parse"),
            "entire_parse_supported": row.get("entire_parse_supported"),
            "placement": placement,
            "preview_chars": len(row.get("preview") or ""),
            "preview_truncated": row.get("preview_truncated"),
            "bytes_reparsed": row.get("bytes_reparsed"),
            "amplification": row.get("amplification"),
            "relay_bytes_exact": True,
            "raw_sha256": sha256_hex(expected_prefix_bytes),
            "body_sha256": body_hash,
            "body_pages": page_info.get("pages", []),
            "client_port": client_port,
        }

    def verify_no_duplicate_rows(self, flow_id: str, *, settle: float = 1.0) -> dict:
        """The latest-only row contract: one row per message id, monotonic revision."""
        seen: dict[str, int] = {}
        snapshots = []
        deadline = time.monotonic() + settle
        while True:
            rows = self.capture_rows(flow_id)
            ids = [row["message_id"] for row in rows]
            if len(ids) != len(set(ids)):
                raise CaptureMismatch("duplicate capture rows for one message_id")
            for row in rows:
                revision = int(row.get("revision", 0))
                if row["message_id"] in seen and revision < seen[row["message_id"]]:
                    raise CaptureMismatch("capture revision moved backwards")
                seen[row["message_id"]] = max(seen.get(row["message_id"], 0), revision)
            snapshots.append({"rows": len(rows), "at_ms": int(time.time() * 1000)})
            if time.monotonic() >= deadline:
                break
            time.sleep(0.1)
        return {"message_ids": len(seen), "rows": len(seen), "snapshots": len(snapshots)}

    # -- resources ---------------------------------------------------------

    def provenance_after(self) -> dict:
        """Re-check source and binaries; a mid-run edit invalidates evidence."""
        after = source_fingerprint()
        binaries = binary_hashes(self.profile)
        stamp_source = (self.build_stamp or {}).get("source", {})
        source_changed_mid_run = (
            after["hash"] != self.source_before["hash"]
            or after["head"] != self.source_before["head"]
            or binaries != self.binary_hashes_before
        )
        source_moved_since_build = stamp_source.get("hash") != after["hash"]
        return {
            "build_stamp": {
                "created_at": (self.build_stamp or {}).get("created_at"),
                "build_command": (self.build_stamp or {}).get("build_command"),
                "source_hash": stamp_source.get("hash"),
                "head": stamp_source.get("head"),
            },
            "binaries_match_stamp": self.binaries_match_stamp,
            "source_at_start": self.source_before,
            "source_at_end": after,
            "binaries_at_start": self.binary_hashes_before,
            "binaries_at_end": binaries,
            "source_changed_mid_run": source_changed_mid_run,
            "source_moved_since_build": source_moved_since_build,
            "release_evidence": (not source_changed_mid_run) and not source_moved_since_build,
            "note": (
                "source or binaries changed after the build stamp: these results "
                "belong to that exact stamped source, not to the current tree, and "
                "must not be reported as release proof for HEAD"
                if source_changed_mid_run or source_moved_since_build
                else "the stamped build and the tree were unchanged for the whole run"
            ),
        }

    def sample(self, label: str = "") -> dict:
        record = {
            "at_ms": int(time.time() * 1000),
            "label": label,
            "processes": {},
        }
        for name, child in (("core", self.core), ("proxy", self.proxy)):
            value = read_process(child.pid)
            if value is not None:
                record["processes"][name] = value
        self.samples.append(record)
        return record

    def resource_summary(self) -> dict:
        per_process = {}
        for name in ("core", "proxy"):
            values = [
                {"at_ms": sample["at_ms"], **sample["processes"][name]}
                for sample in self.samples
                if name in sample["processes"]
            ]
            if not values:
                per_process[name] = {"samples": 0}
                continue
            cpu = 0.0
            previous = values[0]
            for value in values[1:]:
                seconds = max(0.001, (value["at_ms"] - previous["at_ms"]) / 1000.0)
                cpu = max(cpu, cpu_percent(previous, value, seconds))
                previous = value
            per_process[name] = {
                "samples": len(values),
                "rss_first_bytes": values[0]["rss_bytes"],
                "rss_peak_bytes": max(value["rss_bytes"] for value in values),
                "vm_peak_bytes": max(value["vm_peak_bytes"] for value in values),
                "rss_last_bytes": values[-1]["rss_bytes"],
                "threads_peak": max(value["threads"] for value in values),
                "cpu_percent_one_core_peak": round(cpu, 2),
                "io_write_bytes": max(value["io_write_bytes"] for value in values)
                - values[0]["io_write_bytes"],
                "io_read_bytes": max(value["io_read_bytes"] for value in values)
                - values[0]["io_read_bytes"],
                "cpus_allowed": values[-1].get("cpus_allowed"),
                "max_address_space": values[-1].get("max_address_space"),
            }
        combined = [
            sample["processes"]["core"]["rss_bytes"]
            + sample["processes"]["proxy"]["rss_bytes"]
            for sample in self.samples
            if "core" in sample["processes"] and "proxy" in sample["processes"]
        ]
        return {
            "per_process": per_process,
            "combined_rss_peak_bytes": max(combined) if combined else 0,
            "under_500_mib_spec_target": (max(combined) if combined else 0)
            < 500 * 1024 * 1024,
            "limits": self.limits,
        }


def port(kind=socket.SOCK_STREAM) -> int:
    with socket.socket(type=kind) as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


# ---------------------------------------------------------------------------
# preflight: the capture capability must be real before any cell is claimed
# ---------------------------------------------------------------------------


def preflight_capture(fixture: Fixture) -> dict:
    """Send one real request and require a real Core capture row.

    This is deliberately not a skip: if the Proxy/Core do not negotiate capture,
    the harness reports ``blocked``.  A source-level feature that is disabled or
    not wired is not a passing gate.
    """
    token = "preflight" + os.urandom(6).hex()
    path = f"/p/{token}/fixed?n=1024&w=65536"
    request = request_bytes("GET", path)
    received, client_port = exchange(fixture.ports[fixture.http_service], request)
    record = fixture.backend.record(token)
    sent = record.get("sent")
    if sent is None:
        raise Blocked(
            "backend_record_missing",
            "loopback backend did not record the preflight response",
        )
    if received != sent:
        raise CaptureMismatch("preflight relay bytes changed")
    flow = fixture.flow(fixture.http_service, client_port, timeout=20)
    rows = _wait_for(
        lambda: fixture.capture_rows(flow["flow_id"]) or None,
        timeout=20,
        interval=0.1,
    )
    status = fixture.status()
    # Core serialises the additive capture counters as a nested `capture`
    # object, present only when the Proxy advertises capture protocol v1.
    capture_status = status.get("capture")
    if not rows:
        raise Blocked(
            "capture_not_negotiated",
            "no Core capture row appeared for a real HTTP flow after 20 s; "
            "the Proxy emits capture events only to a telemetry subscriber that "
            "declares capture_protocol_version>=1 and Core persists them only "
            "when its capture consumer is wired",
            {
                "capture": capture_status,
                "connected": status.get("connected"),
                "events_received": status.get("events_received"),
                "flow_id": flow["flow_id"],
            },
        )
    return {
        "flow_id": flow["flow_id"],
        "rows": len(rows),
        "capture_status": capture_status,
        "capture_status_present": isinstance(capture_status, dict),
        "capture_protocol_version": (
            capture_status.get("protocol_version") if isinstance(capture_status, dict) else None
        ),
    }


def write_report(path: pathlib.Path, report: dict) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return path


def default_output_dir(name: str) -> pathlib.Path:
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    return pathlib.Path("/tmp/opencode/visible-traffic") / f"{stamp}-{name}"

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Visible-traffic fixture utilities")
    parser.add_argument("command", choices=["stamp", "provenance"])
    parser.add_argument("profile", nargs="?", default="release")
    options = parser.parse_args()
    if options.command == "stamp":
        print(json.dumps(write_build_stamp(options.profile), indent=2, sort_keys=True))
    else:
        print(
            json.dumps(
                {
                    "provenance": binary_provenance(options.profile),
                    "source": source_fingerprint(),
                    "binaries": binary_hashes(options.profile),
                    "stamp": load_build_stamp(options.profile),
                },
                indent=2,
                sort_keys=True,
            )
        )

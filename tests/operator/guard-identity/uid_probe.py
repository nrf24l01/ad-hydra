#!/usr/bin/env python3
"""Pure observation parsers for the distinct-UID Guard lab.

Nothing here opens a socket, starts a process or writes outside the evidence
directory.  The driver feeds it raw ``/proc`` status, ``stat`` data, Core SQLite
queries and the real Core probe rows; the verifier and the pure tests consume
the same parsers.  This is deliberate: a gate must be computed from a measured
value, never from a shell variable that mirrors itself.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import posixpath
import re
import sqlite3
import stat as stat_module
import sys
from pathlib import Path
from typing import Iterable

CAP_NET_ADMIN = 12
CAP_BPF = 39
# DECISIONS047: the kernel verifier needs `allow_ptr_leaks` (CAP_PERFMON) for the
# reviewed object's map-value pointer arithmetic.  Guard's contract is the
# triple; Core/fixture stay at zero.
CAP_PERFMON = 38
FORBIDDEN_CAPS = (2, 19, 21)  # CAP_DAC_READ_SEARCH, CAP_SYS_PTRACE, CAP_SYS_ADMIN
CAP_KEYS = ("CapInh", "CapPrm", "CapEff", "CapAmb", "CapBnd")

_CAP_NAMES = {
    0: "CAP_CHOWN",
    1: "CAP_DAC_OVERRIDE",
    2: "CAP_DAC_READ_SEARCH",
    3: "CAP_FOWNER",
    4: "CAP_FSETID",
    5: "CAP_KILL",
    6: "CAP_SETGID",
    7: "CAP_SETUID",
    8: "CAP_SETPCAP",
    9: "CAP_LINUX_IMMUTABLE",
    10: "CAP_NET_BIND_SERVICE",
    11: "CAP_NET_BROADCAST",
    12: "CAP_NET_ADMIN",
    13: "CAP_NET_RAW",
    14: "CAP_IPC_LOCK",
    15: "CAP_IPC_OWNER",
    16: "CAP_SYS_MODULE",
    17: "CAP_SYS_RAWIO",
    18: "CAP_SYS_CHROOT",
    19: "CAP_SYS_PTRACE",
    20: "CAP_SYS_PACCT",
    21: "CAP_SYS_ADMIN",
    22: "CAP_SYS_BOOT",
    23: "CAP_SYS_NICE",
    24: "CAP_SYS_RESOURCE",
    25: "CAP_SYS_TIME",
    26: "CAP_SYS_TTY_CONFIG",
    27: "CAP_MKNOD",
    28: "CAP_LEASE",
    29: "CAP_AUDIT_WRITE",
    30: "CAP_AUDIT_CONTROL",
    31: "CAP_SETFCAP",
    32: "CAP_MAC_OVERRIDE",
    33: "CAP_MAC_ADMIN",
    34: "CAP_SYSLOG",
    35: "CAP_WAKE_ALARM",
    36: "CAP_BLOCK_SUSPEND",
    37: "CAP_AUDIT_READ",
    38: "CAP_PERFMON",
    39: "CAP_BPF",
    40: "CAP_CHECKPOINT_RESTORE",
}


def cap_mask(indexes: Iterable[int]) -> int:
    value = 0
    for index in indexes:
        if not 0 <= index < 64:
            raise ValueError(f"capability index out of range: {index}")
        value |= 1 << index
    return value


GUARD_CAP_MASK = cap_mask((CAP_NET_ADMIN, CAP_BPF, CAP_PERFMON))
CORE_CAP_MASK = 0


def cap_names(value: int) -> list[str]:
    return [_CAP_NAMES[index] for index in range(64) if value & (1 << index)]


def cap_indexes(value: int) -> list[int]:
    return [index for index in range(64) if value & (1 << index)]


def parse_proc_status(text: str) -> dict:
    """Parse the fields this lab measures.  Missing fields stay absent."""
    result: dict = {"caps": {}, "caps_int": {}}
    for line in text.splitlines():
        key, sep, rest = line.partition(":")
        if not sep:
            continue
        value = rest.strip()
        if key in ("Uid", "Gid"):
            result[key.lower()] = [int(item) for item in value.split()]
        elif key == "Groups":
            result["groups"] = [int(item) for item in value.split()] if value else []
        elif key in CAP_KEYS:
            result["caps"][key] = value
            result["caps_int"][key] = int(value, 16)
        elif key in ("Name", "State", "Pid", "PPid"):
            result[key.lower()] = value
    return result


def cap_problems(status: dict, allowed_mask: int, *, require_bounding: bool = True) -> list[str]:
    problems: list[str] = []
    caps = status.get("caps_int") or {}
    for key in CAP_KEYS:
        if key not in caps:
            problems.append(f"{key} missing")
            continue
        if key == "CapBnd" and not require_bounding:
            continue
        if caps[key] != allowed_mask:
            problems.append(
                f"{key}={caps[key]:#x} ({','.join(cap_names(caps[key])) or 'none'}) "
                f"!= allowed {allowed_mask:#x} ({','.join(cap_names(allowed_mask)) or 'none'})"
            )
    return problems


def forbidden_caps_present(status: dict, allowed_mask: int) -> list[str]:
    present: list[str] = []
    for key in CAP_KEYS:
        value = (status.get("caps_int") or {}).get(key, 0)
        extra = value & ~allowed_mask
        for index in cap_indexes(extra):
            name = _CAP_NAMES.get(index, f"CAP_{index}")
            if name not in present:
                present.append(name)
    return present


def parse_uid_line(status: dict) -> list[int]:
    return list(status.get("uid") or [])


def self_identity_report(status_text: str | None = None) -> dict:
    """Report **this** process's own uid/gid/groups/capabilities.

    The preflight numeric-launch probe starts this helper through ``setpriv`` as
    a bare numeric uid/gid (no passwd entry), so the reported values are the
    kernel's view after ``execve`` — never the expected argv echoed back.  Read
    only: one ``/proc/self/status`` read, no account lookup.
    """
    if status_text is None:
        try:
            status_text = Path("/proc/self/status").read_text(encoding="utf-8")
        except OSError as error:
            return {"ok": False, "error": f"cannot read /proc/self/status: {error}"}
    status = parse_proc_status(status_text)
    uid = status.get("uid") or []
    gid = status.get("gid") or []
    if len(uid) != 4 or len(gid) != 4:
        return {"ok": False, "error": "Uid/Gid missing or malformed in /proc status"}
    caps_int = status.get("caps_int") or {}
    missing = [key for key in CAP_KEYS if key not in caps_int]
    if missing:
        return {"ok": False, "error": f"capability vectors missing: {missing}"}
    return {
        "ok": True,
        "pid": os.getpid(),
        "uid": uid,
        "gid": gid,
        "groups": list(status.get("groups") or []),
        "caps": status.get("caps") or {},
        "caps_int": caps_int,
        "source": "/proc/self/status",
    }


def verify_numeric_identity(
    measured: dict | None,
    uid: int,
    gid: int,
    groups: Iterable[int] = (),
) -> list[str]:
    """Strict comparison of a measured child identity against the expectation.

    ``measured`` is :func:`self_identity_report` output.  Every numeric field
    must be present and exact; a missing field, a short/long list, a mismatched
    id, an unexpected or missing supplementary group, or a non-zero capability
    vector is a problem.  The capability check is about *this probe child*
    (launched with every capability dropped); it is not a Guard/Core case gate.
    """
    problems: list[str] = []
    if not isinstance(measured, dict):
        return ["no measured identity recorded"]
    if measured.get("ok") is not True:
        return [f"probe child did not report an identity: {measured.get('error')!r}"]
    want_uid = [uid] * 4
    want_gid = [gid] * 4
    got_uid = measured.get("uid")
    got_gid = measured.get("gid")
    if not isinstance(got_uid, list) or len(got_uid) != 4:
        problems.append(f"Uid fields missing or not 4 values: {got_uid!r}")
    elif got_uid != want_uid:
        problems.append(f"Uid {got_uid} != expected {want_uid}")
    if not isinstance(got_gid, list) or len(got_gid) != 4:
        problems.append(f"Gid fields missing or not 4 values: {got_gid!r}")
    elif got_gid != want_gid:
        problems.append(f"Gid {got_gid} != expected {want_gid}")
    got_groups = measured.get("groups")
    want_groups = sorted(int(group) for group in groups)
    if not isinstance(got_groups, list):
        problems.append(f"Groups missing: {got_groups!r}")
    elif sorted(got_groups) != want_groups:
        problems.append(f"Groups {sorted(got_groups)} != expected {want_groups}")
    caps_int = measured.get("caps_int")
    if not isinstance(caps_int, dict):
        problems.append("capability vectors missing")
        return problems
    for key in CAP_KEYS:
        value = caps_int.get(key)
        if not isinstance(value, int):
            problems.append(f"{key} missing or non-numeric: {value!r}")
        elif value != 0:
            problems.append(f"{key}={value:#x} is not zero for the unprivileged probe child")
    return problems


def drop_cap_problems(caps_int: dict | None) -> list[str]:
    """An in-process privilege drop must leave no exec-capable credential.

    ``capabilities(7)``: a uid transition away from 0 clears the permitted and
    effective sets unless ``SECBIT_KEEP_CAPS`` is set.  Nothing in this harness
    sets that securebit, so a non-empty permitted/effective set means the drop
    did not take effect the way the gate assumes.  The caller must abort rather
    than report an access/denial result computed with those credentials.
    """
    if not isinstance(caps_int, dict):
        return ["the drop did not report its capability vectors"]
    problems: list[str] = []
    for key in ("CapPrm", "CapEff"):
        value = caps_int.get(key)
        if not isinstance(value, int):
            problems.append(f"{key} was not measured")
        elif value != 0:
            problems.append(
                f"{key}={value:#x} ({','.join(cap_names(value)) or 'none'}) "
                "survived the privilege drop"
            )
    return problems


def authorize(peer_uid: int | None, allowed: int | None, process_uid: int) -> str:
    """Mirror the product's explicit uid comparison (no root exception).

    Source of truth: ``apps/hydra-guard/src/security/mod.rs::authorize``.  Group
    membership is not an input here because it does not affect the check.
    """
    if peer_uid is None:
        return "reject_unknown"
    if allowed is None:
        return "accept" if peer_uid == process_uid else f"reject_uid:{peer_uid}"
    if peer_uid == allowed:
        return "accept"
    return f"reject_uid:{peer_uid}"


def classify_probe(row: dict | None) -> str:
    """Classify the real Core producer row, with connect vs status separated.

    The product persists exactly two shapes
    (``guard_client/reconcile.rs:252-292``):

    * ``"guard backend is not connected"`` — the **bare** string, written to the
      row when ``super::connect(socket)`` fails.  The ``": {error}"`` detail is
      written only to the in-memory ``GuardTick`` error, **never** to the row;
    * ``"guard status failed: <rpc error>"`` — ``connect()`` succeeded and the
      status RPC then failed.

    Which of the two lands in the row is a **race** for a peer the Guard accepts
    and then drops (the drop can land before or after the client channel/h2
    handshake completes), so neither string alone identifies the security
    outcome.  ``classify_probe`` therefore only classifies the text; the gate
    decides accept-then-drop from the OS connect evidence (see
    ``verify_uid._negative_refusal``).

    Anything that does not match is ``inconclusive`` and must not be promoted to
    PASS.
    """
    if row is None:
        return "no_attempt"
    if row.get("connected") is True:
        return "authorized"
    error = str(row.get("last_error") or "").strip().lower()
    if not error:
        return "inconclusive"
    if "permission denied" in error or "eacces" in error:
        return "refused_connect_eacces"
    if error.startswith("guard status failed") or "status failed" in error:
        return "refused_status"
    if "not connected" in error:
        if (
            "connection closed" in error
            or "connection reset" in error
            or "unexpected eof" in error
            or "broken pipe" in error
            or "transport error" in error
        ):
            return "refused_status"
        return "refused_connect"
    if "connection refused" in error:
        return "refused_connect"
    return "inconclusive"


# The exact bare string the product writes to the row on a connect() failure.
# `reconcile.rs` formats `"guard backend is not connected: {error}"` only into the
# in-memory tick error; the persisted row carries this prefix with no detail.
BARE_CONNECT_FAILURE = "guard backend is not connected"


def bare_connect_failure(row: dict | None) -> bool:
    """True when the persisted row is the detail-free connect-failure string.

    Distinguishes the bare shape (``connect()`` failed before any channel
    existed) from a connect failure that carries detail.  It says nothing about
    whether the peer was authorized -- that is the OS evidence's job.
    """
    if not isinstance(row, dict):
        return False
    if row.get("connected") is True:
        return False
    error = str(row.get("last_error") or "").strip()
    return error == BARE_CONNECT_FAILURE


def parse_accounts(passwd_text: str, group_text: str) -> tuple[dict[int, str], dict[int, str]]:
    """Parse ``getent passwd`` / ``getent group`` text into uid/gid -> name."""
    users: dict[int, str] = {}
    groups: dict[int, str] = {}
    for line in passwd_text.splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2].isdigit():
            users[int(parts[2])] = parts[0]
    for line in group_text.splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2].isdigit():
            groups[int(parts[2])] = parts[0]
    return users, groups


def parse_proc_owners(text: str) -> dict[int, list[dict]]:
    """Parse ``uid pid comm`` lines (one owner per live process)."""
    owners: dict[int, list[dict]] = {}
    for line in text.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 2 or not parts[0].isdigit():
            continue
        uid = int(parts[0])
        owners.setdefault(uid, []).append({
            "pid": int(parts[1]) if parts[1].isdigit() else None,
            "comm": parts[2] if len(parts) > 2 else "",
        })
    return owners


def uid_collision_report(
    passwd_text: str,
    group_text: str,
    proc_text: str,
    uids: list[int] | tuple[int, ...],
    gids: list[int] | tuple[int, ...],
    proc_gid_text: str = "",
) -> dict:
    """Pure collision decision over real ``getent``/``/proc`` producer text."""
    users, groups = parse_accounts(passwd_text, group_text)
    owners = parse_proc_owners(proc_text)
    gid_owners = parse_proc_owners(proc_gid_text)
    colliding_uids = [uid for uid in uids if uid in users]
    colliding_gids = [gid for gid in gids if gid in groups]
    process_uids = [uid for uid in uids if uid in owners]
    process_gids = [gid for gid in gids if gid in gid_owners]
    return {
        "ok": not (colliding_uids or colliding_gids or process_uids or process_gids),
        "colliding_uids": colliding_uids,
        "colliding_gids": colliding_gids,
        "process_uids": process_uids,
        "process_gids": process_gids,
        "user_names": {uid: users[uid] for uid in colliding_uids},
        "group_names": {gid: groups[gid] for gid in colliding_gids},
        "uids_checked": list(uids),
        "gids_checked": list(gids),
    }


def classify_access(check: dict | None) -> str:
    """Classify a bounded ``test -r``/``test -x`` access probe."""
    if check is None:
        return "not_run"
    if check.get("readable") is True or check.get("traversable") is True:
        return "allowed"
    if check.get("readable") is False or check.get("traversable") is False:
        return "denied"
    return "not_run"


def stat_json(path: str) -> dict:
    """Stat one path without following a final symlink."""
    try:
        meta = os.lstat(path)
    except OSError as error:
        return {"path": path, "exists": False, "error": str(error)}
    return {
        "path": path,
        "exists": True,
        "uid": meta.st_uid,
        "gid": meta.st_gid,
        "mode": stat_module.S_IMODE(meta.st_mode),
        "mode_octal": oct(stat_module.S_IMODE(meta.st_mode)),
        "type": (
            "socket"
            if stat_module.S_ISSOCK(meta.st_mode)
            else "dir"
            if stat_module.S_ISDIR(meta.st_mode)
            else "file"
            if stat_module.S_ISREG(meta.st_mode)
            else "other"
        ),
        "symlink": stat_module.S_ISLNK(meta.st_mode),
        "inode": meta.st_ino,
        "dev": meta.st_dev,
        "size": meta.st_size,
    }


def _read_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError:
        return b""


def scan_text(canary: str, text: str, label: str) -> list[str]:
    if not canary:
        return []
    hits: list[str] = []
    needle = canary.encode()
    if needle in text.encode():
        hits.append(label)
    return hits


def scan_paths(canary: str, paths: Iterable[str]) -> list[str]:
    hits: list[str] = []
    needle = canary.encode()
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and needle in _read_bytes(child):
                    hits.append(str(child))
        elif path.is_file() and needle in _read_bytes(path):
            hits.append(str(path))
    return hits


def scan_proc(canary: str, pid: int) -> dict:
    needle = canary.encode()
    result = {"pid": pid, "argv": False, "env": False}
    for field, name in (("cmdline", "argv"), ("environ", "env")):
        try:
            data = Path(f"/proc/{pid}/{field}").read_bytes()
        except OSError:
            continue
        result[name] = needle in data
    return result


def _open_readonly(database: str) -> sqlite3.Connection:
    uri = f"file:{database}?mode=ro"
    return sqlite3.connect(uri, uri=True)


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1", (table,)
    ).fetchone()
    return row is not None


# Where the product actually stores decoded traffic, in preference order.
#
# `migrations/0025_decoded_service_zstd.sql` **drops** `traffic_flows` and
# `traffic_messages` and recreates those names as read-only VIEWS over the zstd
# tables, and `modules/traffic/repository.rs` inserts only into
# `traffic_flows_zstd` / `traffic_messages_zstd`.  A probe that required
# `type='table'` on the legacy names therefore found nothing against a real Core
# database and reported 0 rows even when Core had ACKed 40 capture records
# (Team2 run 9).  Both layouts are supported; exactly one is read, so the counts
# are never summed.
#
# `service_id` is a plain column on every variant, so no decompression is needed
# for the counts/services this snapshot reports; the `data` JSON is never read.
TRAFFIC_STORAGE: tuple[tuple[str, str, str], ...] = (
    ("zstd", "traffic_flows_zstd", "traffic_messages_zstd"),
    ("legacy", "traffic_flows", "traffic_messages"),
)


def traffic_storage(conn: sqlite3.Connection) -> tuple[str, str, str] | None:
    """The populated layout this connection should be read through.

    Deterministic and single-valued: the product layout wins when both exist, so
    a migrated database that still carries the pre-0025 tables is read once.
    """
    for name, flows, messages in TRAFFIC_STORAGE:
        if _table_exists(conn, flows) and _table_exists(conn, messages):
            return name, flows, messages
    return None


def db_snapshot(database: str, service_id: str) -> dict:
    """Read-only evidence query.  Never copies the Core DB (it contains secrets)."""
    result: dict = {
        "database": database,
        "service_id": service_id,
        "ok": False,
        "read_transaction": None,
        "capture_source": [],
        "capture_ack": [],
        "traffic_services": [],
        "traffic_counts": {},
        "audit_users_list": None,
        "backend_guard": None,
        "guard_source_rows": 0,
        "traffic_rows": 0,
        # Which storage layout was read ("zstd" | "legacy"), or None when the
        # database has neither pair.  Recorded so the evidence is auditable.
        "traffic_storage": None,
    }
    if not Path(database).is_file():
        result["error"] = "database missing"
        return result
    try:
        conn = _open_readonly(database)
    except sqlite3.Error as error:
        result["error"] = str(error)
        return result
    try:
        # One read transaction for the whole snapshot: epoch/source/ACK/rows are
        # mutually consistent instead of five independent reads.
        conn.isolation_level = None
        conn.execute("BEGIN")
        result["read_transaction"] = "BEGIN/ROLLBACK"
        if _table_exists(conn, "capture_source"):
            result["capture_source"] = [
                {
                    "epoch": row[0],
                    "backend_kind": row[1],
                    "instance_id": row[2],
                    "first_seen_ms": row[3],
                    "last_seen_ms": row[4],
                }
                for row in conn.execute(
                    "SELECT epoch,backend_kind,instance_id,first_seen_ms,last_seen_ms "
                    "FROM capture_source ORDER BY epoch"
                )
            ]
            result["guard_source_rows"] = conn.execute(
                "SELECT count(*) FROM capture_source WHERE backend_kind='guard'"
            ).fetchone()[0]
        if _table_exists(conn, "capture_ack"):
            # The real schema is migrations/0028: (spool_epoch_id,
            # last_committed_sequence, updated_ms).  `through_sequence` belongs
            # to critical_receipts and must never be substituted here.
            result["capture_ack"] = [
                {
                    "spool_epoch_id": row[0],
                    "last_committed_sequence": row[1],
                    "updated_ms": row[2],
                }
                for row in conn.execute(
                    "SELECT spool_epoch_id,last_committed_sequence,updated_ms "
                    "FROM capture_ack ORDER BY spool_epoch_id"
                )
            ]
        storage = traffic_storage(conn)
        if storage is not None:
            layout, flows_table, messages_table = storage
            result["traffic_storage"] = layout
            # Table names come from the module-level constant, never from input.
            result["traffic_services"] = [
                row[0]
                for row in conn.execute(
                    f"SELECT DISTINCT service_id FROM {flows_table} "
                    "ORDER BY service_id"
                )
            ]
            result["traffic_counts"]["flows"] = conn.execute(
                f"SELECT count(*) FROM {flows_table} WHERE service_id=?1",
                (service_id,),
            ).fetchone()[0]
            result["traffic_rows"] = conn.execute(
                f"SELECT count(*) FROM {flows_table}"
            ).fetchone()[0]
            result["traffic_counts"]["messages"] = conn.execute(
                f"SELECT count(*) FROM {messages_table} WHERE service_id=?1",
                (service_id,),
            ).fetchone()[0]
        if _table_exists(conn, "audit"):
            row = conn.execute(
                "SELECT actor_kind,actor_id,action,target,success FROM audit "
                "WHERE action='users.list' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if row:
                result["audit_users_list"] = {
                    "actor_kind": row[0],
                    "actor_id": row[1],
                    "action": row[2],
                    "target": row[3],
                    "success": bool(row[4]),
                }
        if _table_exists(conn, "backend_instances"):
            row = conn.execute(
                "SELECT kind,desired_revision,applied_revision,connected,last_error "
                "FROM backend_instances WHERE kind='guard' ORDER BY updated_ms DESC LIMIT 1"
            ).fetchone()
            if row:
                result["backend_guard"] = {
                    "kind": row[0],
                    "desired_revision": row[1],
                    "applied_revision": row[2],
                    "connected": bool(row[3]),
                    "last_error": row[4],
                }
        result["ok"] = True
        conn.execute("ROLLBACK")
    except sqlite3.Error as error:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        result["error"] = str(error)
    finally:
        conn.close()
    return result


def access_report(specs: list[str]) -> dict:
    """Measure what the *current* process can read/traverse.

    ``spec`` is ``<key>=<path>[:read|:traverse]``.  The measurement is the real
    ``os.access`` of the setpriv-dropped process, not a mode calculation.
    """
    result: dict = {}
    for spec in specs:
        key, _, rest = spec.partition("=")
        if not key or not rest:
            raise SystemExit(f"access: bad spec {spec!r}")
        path, _, kind = rest.partition(":")
        if kind not in ("read", "traverse"):
            kind = "read"
        try:
            if kind == "traverse":
                ok = os.access(path, os.X_OK) and os.path.isdir(path)
            else:
                ok = os.access(path, os.R_OK)
        except OSError:
            ok = False
        result[key] = bool(ok)
    return result


def copies_report(root: str) -> dict:
    """Find any SQLite/JWT copy under the evidence root with group/world access."""
    world: list[dict] = []
    checked = 0
    for path in sorted(Path(root).rglob("*")):
        if not path.is_file():
            continue
        name = path.name.lower()
        if not (
            name.endswith((".sqlite3", ".sqlite", ".db", ".pem", ".key"))
            or "jwt" in name
            or "hydra.sqlite3" in name
        ):
            continue
        checked += 1
        mode = stat_module.S_IMODE(path.lstat().st_mode)
        if mode & 0o077:
            world.append({"path": str(path), "mode": oct(mode)})
    return {"root": root, "checked": checked, "world_readable": world}


# Host snapshot capture contract, derived from the real producer
# (`evidence/host-snapshot.sh`).  The 14 files it hashes, in the order its
# `sha256sum` line lists them (`facts.txt` is LAST — see :132-136), plus
# `digests.txt`.
#
# Content is guaranteed only for the files the producer always writes:
# `facts.txt` (header block), `routes.txt` (`ip route show table all` always has
# a default route on a live host), `qdisc.txt` (per-device lines),
# `mounts.txt` (header plus the mount table) and `passwd.sha256` /
# `group.sha256` (a hash or the `unavailable` marker).  Every other observation
# can legitimately be **zero bytes** when the query succeeded and found nothing:
# `ss -H` prints no header, `docker ps --format` prints no header,
# `bpftool prog show` prints nothing with no programs, and an empty bpffs, no BPF
# links, no Hydra process and an empty firewall ruleset are all healthy.  A
# *tool failure* is different: the producer writes an explicit marker line,
# which `compare` maps to NOT RUN.  Existence plus a verified digest (the empty
# file hashes to `e3b0…`) still proves the observation was recorded.
HOST_CAPTURE_MANIFEST = "digests.txt"
HOST_CAPTURE_ENTRIES: tuple[str, ...] = (
    "facts.txt",
    "listeners.txt",
    "containers.txt",
    "routes.txt",
    "bpf-progs.txt",
    "bpf-links.txt",
    "bpf-pins.txt",
    "qdisc.txt",
    "iptables.txt",
    "nft.txt",
    "mounts.txt",
    "production-pids.txt",
    "passwd.sha256",
    "group.sha256",
)
# The producer's real `sha256sum` order (facts LAST).  Used for the evidence
# summary only; the verifier does not require any particular order.
HOST_CAPTURE_PRODUCER_ORDER: tuple[str, ...] = (
    "listeners.txt",
    "containers.txt",
    "routes.txt",
    "bpf-progs.txt",
    "bpf-links.txt",
    "bpf-pins.txt",
    "qdisc.txt",
    "iptables.txt",
    "nft.txt",
    "mounts.txt",
    "production-pids.txt",
    "passwd.sha256",
    "group.sha256",
    "facts.txt",
)
# Observations that may be zero bytes on a healthy host (query ran, found
# nothing).  Only the six files with guaranteed content are excluded.
HOST_CAPTURE_MAY_BE_EMPTY: tuple[str, ...] = (
    "listeners.txt",
    "containers.txt",
    "bpf-progs.txt",
    "bpf-links.txt",
    "bpf-pins.txt",
    "iptables.txt",
    "nft.txt",
    "production-pids.txt",
)
# Raw intermediates the producer also writes in the same directory.
HOST_CAPTURE_INTERMEDIATES: tuple[str, ...] = (
    "iptables.raw.txt",
    "nft.raw.txt",
)
# Exact marker lines the producer writes when a tool is unavailable or fails.
# They are recorded as typed metadata; `compare` already treats them as NOT RUN.
HOST_CAPTURE_MARKERS: tuple[str, ...] = (
    "ss failed",
    "ss unavailable",
    "docker ps failed",
    "docker unavailable",
    "ip route failed",
    "ip unavailable",
    "bpftool prog failed",
    "bpftool link failed",
    "bpftool unavailable",
    "bpf pins unreadable",
    "/sys/fs/bpf unavailable",
    "tc failed",
    "tc unavailable",
    "iptables-save failed",
    "iptables-save unavailable",
    "nft failed",
    "nft unavailable",
    "mounts unavailable",
    "mounts unverified (host namespace not readable)",
    "pgrep unavailable",
    "unavailable",
)

_SHA_LINE = re.compile(r"^([0-9a-f]{64})[ \t]+\*?(.+)$")


def host_capture_report(directory: str) -> dict:
    """Verify one `host-snapshot.sh capture` tree and report its semantics.

    Fails closed on anything that is not a complete, self-consistent capture:
    a missing or symlinked file, a short/duplicated/stray/path-traversing
    manifest entry, a digest that does not match the file's real bytes, an
    unexpected file, or an empty file whose content the producer guarantees.
    Manifest **order is not constrained**: any permutation of the 14 whitelisted
    basenames is accepted, because the digest set — not the order `sha256sum`
    happened to write — identifies the capture.  Empty files that the producer
    may legitimately emit are accepted **only** when their digest is the SHA-256
    of zero bytes, so "present but empty" is still proven captured.  All hashing
    is done here in Python over whitelisted basenames; no shell `sha256sum` ever
    sees a manifest-supplied name.
    """
    root = Path(directory)
    report: dict = {
        "directory": str(root),
        "ok": False,
        "problems": [],
        "entries": list(HOST_CAPTURE_ENTRIES),
        "may_be_empty": list(HOST_CAPTURE_MAY_BE_EMPTY),
        "manifest": HOST_CAPTURE_MANIFEST,
        "files": {},
        "empty_files": [],
        "marker_files": [],
        "content_files_verified": 0,
        "manifest_entries": 0,
    }
    problems: list[str] = report["problems"]

    try:
        meta = os.lstat(root)
    except OSError as error:
        problems.append(f"capture directory is unreadable: {error}")
        return report
    if stat_module.S_ISLNK(meta.st_mode):
        problems.append("capture directory is a symlink")
        return report
    if not stat_module.S_ISDIR(meta.st_mode):
        problems.append("capture path is not a directory")
        return report

    allowed = set(HOST_CAPTURE_ENTRIES) | {HOST_CAPTURE_MANIFEST} | set(
        HOST_CAPTURE_INTERMEDIATES
    )
    try:
        present = set(os.listdir(root))
    except OSError as error:
        problems.append(f"capture directory cannot be listed: {error}")
        return report
    unknown = sorted(present - allowed)
    if unknown:
        problems.append(f"unexpected file(s) in capture: {unknown}")

    digests: dict[str, str] = {}
    empty_sha = hashlib.sha256(b"").hexdigest()
    for name in HOST_CAPTURE_ENTRIES:
        path = root / name
        try:
            meta = os.lstat(path)
        except OSError:
            problems.append(f"missing capture file: {name}")
            continue
        if stat_module.S_ISLNK(meta.st_mode):
            problems.append(f"capture file is a symlink: {name}")
            continue
        if not stat_module.S_ISREG(meta.st_mode):
            problems.append(f"capture entry is not a regular file: {name}")
            continue
        try:
            data = path.read_bytes()
        except OSError as error:
            problems.append(f"capture file is unreadable: {name} ({error})")
            continue
        digest = hashlib.sha256(data).hexdigest()
        text = data.decode("utf-8", "replace").strip()
        entry = {
            "bytes": len(data),
            "sha256": digest,
            "empty": len(data) == 0,
            "required_content": name not in HOST_CAPTURE_MAY_BE_EMPTY,
            "marker": text in HOST_CAPTURE_MARKERS,
        }
        report["files"][name] = entry
        if entry["empty"]:
            report["empty_files"].append(name)
            if entry["required_content"]:
                problems.append(f"capture file must not be empty: {name}")
        else:
            report["content_files_verified"] += 1
        if entry["marker"]:
            report["marker_files"].append(name)
        digests[name] = digest

    manifest_path = root / HOST_CAPTURE_MANIFEST
    try:
        manifest_meta = os.lstat(manifest_path)
    except OSError:
        problems.append(f"missing capture manifest: {HOST_CAPTURE_MANIFEST}")
        return report
    if stat_module.S_ISLNK(manifest_meta.st_mode):
        problems.append("capture manifest is a symlink")
        return report
    if not stat_module.S_ISREG(manifest_meta.st_mode):
        problems.append("capture manifest is not a regular file")
        return report
    try:
        manifest_text = manifest_path.read_text(encoding="utf-8")
    except OSError as error:
        problems.append(f"capture manifest is unreadable: {error}")
        return report

    seen: dict[str, str] = {}
    order: list[str] = []
    for line in manifest_text.splitlines():
        if not line.strip():
            continue
        match = _SHA_LINE.match(line.rstrip())
        if match is None:
            problems.append(f"malformed manifest line: {line[:80]!r}")
            continue
        digest, name = match.group(1), match.group(2).strip()
        if "/" in name or name in ("", ".", "..") or name.startswith("-"):
            problems.append(f"manifest entry is not a plain basename: {name!r}")
            continue
        if name not in HOST_CAPTURE_ENTRIES:
            problems.append(f"manifest entry is not a captured file: {name!r}")
            continue
        if name in seen:
            problems.append(f"duplicate manifest entry: {name}")
            continue
        seen[name] = digest
        order.append(name)

    report["manifest_entries"] = len(seen)
    # The exact set matters; the order does not.  `sha256sum` writes the order
    # the producer lists, but the digest set is what identifies the capture, so
    # any permutation of the 14 whitelisted basenames is accepted.
    report["manifest_order"] = order
    report["producer_order_matched"] = order == list(HOST_CAPTURE_PRODUCER_ORDER)
    if len(seen) != len(HOST_CAPTURE_ENTRIES):
        missing = sorted(set(HOST_CAPTURE_ENTRIES) - set(seen))
        problems.append(
            f"manifest has {len(seen)} entries, expected {len(HOST_CAPTURE_ENTRIES)}"
            + (f"; missing {missing}" if missing else "")
        )
    for name, expected in seen.items():
        actual = digests.get(name)
        if actual is None:
            problems.append(f"manifest lists an unavailable file: {name}")
        elif actual != expected:
            problems.append(f"manifest digest does not match the file bytes: {name}")
    for name in HOST_CAPTURE_ENTRIES:
        if name in digests and name not in seen:
            problems.append(f"capture file is not covered by the manifest: {name}")

    # An empty file is only valid when its recorded digest is the empty hash.
    for name in report["empty_files"]:
        if seen.get(name) not in (None, empty_sha):
            problems.append(f"empty file has a non-empty digest recorded: {name}")

    report["ok"] = not problems
    return report


def _git(repo: str, *args: str) -> str | None:
    import subprocess
    try:
        result = subprocess.run(
            ["git", "-C", repo, *args],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip()


def manifest_report(
    base: str,
    files: Iterable[str],
    *,
    repo: str | None = None,
    git_head: str | None = None,
) -> dict:
    import hashlib

    out: dict[str, str] = {}
    base_path = Path(base)
    for relative in files:
        path = base_path / relative
        try:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            digest = ""
        out[relative] = digest
    report: dict = {"base": base, "files": out}
    if repo:
        # Provenance is an annotation only.  It never turns a content hash into
        # a HEAD claim: an untracked or modified file is recorded, not hidden.
        head = git_head or _git(repo, "rev-parse", "HEAD")
        tracked = 0
        head_matches = 0
        per_file: dict[str, dict] = {}
        for relative in files:
            if not _git(repo, "ls-files", "--error-unmatch", "--", relative):
                per_file[relative] = {"tracked": False}
                continue
            tracked += 1
            head_blob = _git(repo, "rev-parse", f"HEAD:{relative}")
            work_blob = _git(repo, "hash-object", "--", relative)
            matches = bool(head_blob and work_blob and head_blob == work_blob)
            if matches:
                head_matches += 1
            per_file[relative] = {
                "tracked": True,
                "head_blob": head_blob,
                "worktree_blob": work_blob,
                "head_matches": matches,
            }
        report["git"] = {
            "head": head or None,
            "tracked": tracked,
            "untracked": len(out) - tracked,
            "head_matches": head_matches,
            "files": per_file,
        }
    else:
        report["git"] = {"head": git_head or None, "tracked": None,
                         "untracked": len(out)}
    return report

# ---------------------------------------------------------------------------
# Exec-stage decisions (TB-05 round 7).
#
# The private data/socket/evidence/control tree stays under `/run`, but Team2
# mounts `/run` `noexec`, so the reviewed binaries are executed from a separate
# strict, root-owned `/opt` prefix.  These functions are pure: the driver feeds
# the real `/proc/self/mountinfo` text and the real per-role child return codes,
# and the verifier/tests consume the same decisions.  Nothing here infers
# "exec is allowed" from the absence of a `noexec` token: the covering mount is
# resolved by longest mount-point prefix and its option field must explicitly
# carry `rw`/`ro` and not `noexec`.
# ---------------------------------------------------------------------------

EXEC_STAGE_ROLES: tuple[tuple[str, str, str], ...] = (
    ("root", "main", "allowed"),
    ("guard", "main", "allowed"),
    ("core", "main", "allowed"),
    ("wrong-uid", "main", "denied"),
    ("wrong-uid", "client", "allowed"),
)

# Every dropped-privilege role must reach its execve with an empty
# permitted/effective set -- the exact property that Team2 run 6 failed (uid
# 61003 executed a 0750 root:61000 stage because setpriv restored the effective
# set it captured while root).  See uid_exec.py for the mechanism.
EXEC_STAGE_CAP_MASK = 0

# The one role that is *recorded*, not stripped.  uid 0 cannot be stripped by the
# kernel, so the shim writes its measured vectors and the gate's only claim for
# that row is "root may execute the main stage".  These three vectors are
# therefore not required to be zero for the root role; CapBnd and CapAmb still
# are, because the shim always empties them and a non-empty one means the
# mechanism did not run.
EXEC_STAGE_ROOT_ROLE = "root"
EXEC_STAGE_ROOT_RECORDED_ONLY = ("CapInh", "CapPrm", "CapEff")

# A filesystem refusal, not a timeout, a signal or a harness error.
EXEC_STAGE_DENIED_ERRNOS = (errno.EACCES, errno.EPERM)

_MOUNT_ESCAPE = re.compile(r"\\([0-7]{3})")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

def _unescape_mountinfo(value: str) -> str:
    return _MOUNT_ESCAPE.sub(lambda match: chr(int(match.group(1), 8)), value)

def _mountinfo_records(text: str) -> list[dict]:
    records: list[dict] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split()
        try:
            separator = fields.index("-")
        except ValueError:
            continue
        if separator < 6 or len(fields) < separator + 2:
            continue
        records.append({
            "mount_point": _unescape_mountinfo(fields[4]),
            "options": fields[5].split(","),
            "fstype": fields[separator + 1],
            "source": fields[separator + 2] if len(fields) > separator + 2 else "",
        })
    return records

def _mount_covers(mount_point: str, path: str) -> bool:
    if mount_point == "/":
        return path.startswith("/")
    return path == mount_point or path.startswith(mount_point + "/")

def exec_mount_decision(mountinfo_text: str, path: str) -> dict:
    """Resolve the mount that backs `path` and decide whether exec is permitted.

    A longest-prefix match is required: a nested `noexec` mount must win over a
    broader exec mount.  An empty/unknown option field is `unknown`, never `ok`.
    """
    normalized = posixpath.normpath(path)
    matches = [record for record in _mountinfo_records(mountinfo_text)
               if _mount_covers(record["mount_point"], normalized)]
    if not matches:
        return {
            "result": "unknown",
            "path": normalized,
            "reason": "no mount in mountinfo covers the path",
        }
    record = max(matches, key=lambda item: len(item["mount_point"]))
    options = record["options"]
    base = {
        "path": normalized,
        "mount": record["mount_point"],
        "options": ",".join(options),
        "fstype": record["fstype"],
        "source": record["source"],
    }
    if "noexec" in options:
        base.update({"result": "noexec",
                     "reason": "the covering mount carries noexec"})
        return base
    if "rw" not in options and "ro" not in options:
        base.update({"result": "unknown",
                     "reason": "the covering mount has no explicit rw/ro exec state"})
        return base
    base.update({"result": "ok",
                 "reason": "the covering mount permits exec"})
    return base

def _is_sha256(value: object) -> bool:
    return isinstance(value, str) and bool(_SHA256_RE.match(value))

def pre_exec_problems(row: dict) -> list[str]:
    """The exec decision must be proven by the shim's own record.

    The record is written by ``uid_exec.py drop-exec`` *before* its execve and
    after it re-read its own ``/proc/self/status``, so it describes the exact
    credentials the kernel used for the exec permission check.  A missing or
    unverified record is a failure: the gate never falls back to trusting the
    argv, and never turns an unverifiable mechanism into a permission.

    The expectation is derived from the **reviewed role**, never from the
    record's own ``expect``/``expect_mask`` field: a record cannot relax its own
    judgement.  For every non-root row all five vectors must be exactly zero.
    For the reviewed uid-0 ``root`` row ``CapInh``/``CapPrm``/``CapEff`` are
    recorded but not judged (the kernel cannot strip uid 0); ``CapBnd`` and
    ``CapAmb`` must still be empty, and the row must still be verified with the
    requested uid/gid in all four slots.
    """
    label = f"{row.get('role')}/{row.get('stage')}"
    record = row.get("pre_exec")
    if not isinstance(record, dict):
        return [f"{label} has no verified pre-exec capability record"]
    problems: list[str] = []
    if record.get("mode") != "drop-exec":
        problems.append(f"{label} pre-exec record was not produced by drop-exec")
    if record.get("ok") is not True or record.get("verified") is not True:
        detail = "; ".join(record.get("problems") or ["not verified"])
        problems.append(f"{label} pre-exec capability verification failed: {detail}")
    # The relaxed treatment belongs to the reviewed uid-0 peer only: the role
    # name alone is not enough, because a row that claims `role: "root"` with a
    # non-zero uid must not inherit it.
    root_role = (row.get("role") == EXEC_STAGE_ROOT_ROLE
                 and row.get("uid") == 0
                 and isinstance(row.get("uid"), int)
                 and not isinstance(row.get("uid"), bool))
    caps = record.get("caps_int")
    if not isinstance(caps, dict):
        problems.append(f"{label} pre-exec record carries no capability vectors")
    else:
        for key in CAP_KEYS:
            if key not in caps:
                problems.append(f"{label} pre-exec record is missing {key}")
                continue
            value = caps[key]
            if not isinstance(value, int) or isinstance(value, bool):
                problems.append(f"{label} pre-exec {key} is not numeric: {value!r}")
                continue
            if root_role and key in EXEC_STAGE_ROOT_RECORDED_ONLY:
                continue
            if value != EXEC_STAGE_CAP_MASK:
                problems.append(
                    f"{label} pre-exec {key}={value:#x} "
                    f"({','.join(cap_names(value)) or 'none'}) is not empty"
                )
    for key in ("uid", "gid"):
        want = row.get(key)
        measured = record.get(key)
        if (not isinstance(measured, list) or len(measured) != 4
                or any(value != want for value in measured)):
            problems.append(
                f"{label} pre-exec {key} {measured!r} != [{want}, {want}, {want}, {want}]"
            )
    return problems


def exec_stage_verdict(spec: dict) -> dict:
    """Judge the measured per-role exec results, never the expected argv.

    `allowed` means the child exec'd and exited 0.  `denied` means the shim's
    execve was refused by the filesystem (rc 126 with ``EACCES``/``EPERM``); a
    timeout (124), a signal, a verification failure (125) or a missing
    pre-exec record is a failure, never a denial.
    """
    problems: list[str] = []
    if not isinstance(spec, dict):
        return {"ok": False, "problems": ["exec stage specification is not an object"],
                "roles": []}
    mount = spec.get("mount")
    if not isinstance(mount, dict) or mount.get("result") != "ok":
        problems.append("the exec stage mount does not permit exec")
    helper = spec.get("helper")
    if not isinstance(helper, dict):
        problems.append("the trusted helper provenance is missing")
    else:
        source = helper.get("source_sha256")
        staged = helper.get("staged_sha256")
        if not _is_sha256(source) or not _is_sha256(staged):
            problems.append("the trusted helper digest is missing or malformed")
        elif source != staged:
            problems.append("the staged trusted helper bytes differ from the source")
        client_staged = helper.get("client_staged_sha256")
        if client_staged is not None:
            if not _is_sha256(client_staged):
                problems.append("the 61003 client helper digest is missing or malformed")
            elif client_staged != source:
                problems.append(
                    "the staged 61003 client helper bytes differ from the source"
                )
    cleanup = spec.get("cleanup")
    if not isinstance(cleanup, dict):
        problems.append("the exec stage cleanup result is missing")
    else:
        for key in ("exec_root_gone", "client_root_gone"):
            if cleanup.get(key) is not True:
                problems.append(f"{key} is not true")
    rows = spec.get("roles")
    if not isinstance(rows, list):
        problems.append("the exec role results are missing")
        rows = []
    expected = {(role, stage): outcome for role, stage, outcome in EXEC_STAGE_ROLES}
    seen: set[tuple[str, str]] = set()
    for row in rows:
        if not isinstance(row, dict):
            problems.append("a role result is not an object")
            continue
        key = (row.get("role"), row.get("stage"))
        if key not in expected:
            problems.append(f"unexpected exec role {key[0]!r}/{key[1]!r}")
            continue
        if key in seen:
            problems.append(f"duplicate exec role {key[0]!r}/{key[1]!r}")
            continue
        seen.add(key)
        label = f"{key[0]}/{key[1]}"
        rc = row.get("rc")
        if not isinstance(rc, int) or isinstance(rc, bool):
            problems.append(f"{label} has no integer rc")
            continue
        problems.extend(pre_exec_problems(row))
        outcome = expected[key]
        if outcome == "allowed":
            if rc != 0:
                problems.append(f"{label} was expected to execute but rc={rc}")
        else:
            if rc != 126:
                problems.append(
                    f"{label} was expected to be denied by the filesystem "
                    f"(rc=126) but rc={rc}"
                )
            record = row.get("pre_exec")
            exec_errno = record.get("exec_errno") if isinstance(record, dict) else None
            if exec_errno not in EXEC_STAGE_DENIED_ERRNOS:
                problems.append(
                    f"{label} denial errno {exec_errno!r} is not EACCES/EPERM"
                )
    for key in expected:
        if key not in seen:
            problems.append(f"missing exec role {key[0]}/{key[1]}")
    return {"ok": not problems, "problems": problems, "roles": rows}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    access = sub.add_parser("access")
    access.add_argument("--key", action="append", default=[])
    access.add_argument("--out", required=True)
    access.add_argument("--drop-uid", type=int, default=None)
    access.add_argument("--drop-gid", type=int, default=None)
    access.add_argument("--drop-groups", default="")

    copies = sub.add_parser("copies")
    copies.add_argument("--root", required=True)
    copies.add_argument("--out", required=True)

    manifest = sub.add_parser("manifest")
    manifest.add_argument("--base", required=True)
    manifest.add_argument("--file", action="append", default=[])
    manifest.add_argument("--repo", default="")
    manifest.add_argument("--git-head", default="")
    manifest.add_argument("--out", required=True)

    collision = sub.add_parser("collision")
    collision.add_argument("--passwd-file", required=True)
    collision.add_argument("--group-file", required=True)
    collision.add_argument("--proc-uid-file", required=True)
    collision.add_argument("--proc-gid-file", required=True)
    collision.add_argument("--uid", action="append", type=int, default=[])
    collision.add_argument("--gid", action="append", type=int, default=[])
    collision.add_argument("--out", required=True)

    status = sub.add_parser("status")
    status.add_argument("--file", required=True)
    status.add_argument("--out", required=True)

    hostcap = sub.add_parser("host-capture-verify")
    hostcap.add_argument("--dir", required=True)
    hostcap.add_argument("--out", default="-")

    stat = sub.add_parser("stat")
    stat.add_argument("--path", required=True)
    stat.add_argument("--out", required=True)

    scan = sub.add_parser("scan")
    scan.add_argument("--canary-stdin", action="store_true", required=True)
    scan.add_argument("--path", action="append", default=[])
    scan.add_argument("--proc", action="append", type=int, default=[])
    scan.add_argument("--out", required=True)

    db = sub.add_parser("db")
    db.add_argument("--database", required=True)
    db.add_argument("--service", required=True)
    db.add_argument("--out", required=True)

    classify = sub.add_parser("classify")
    classify.add_argument("--row", required=True, help="JSON object or 'null'")
    classify.add_argument("--out", required=True)

    identity = sub.add_parser("self-identity")
    identity.add_argument("--status-file", default="",
                          help="read this file instead of /proc/self/status (tests)")
    identity.add_argument("--out", default="-")

    verify = sub.add_parser("verify-numeric")
    verify.add_argument("--file", required=True,
                        help="JSON from 'self-identity'")
    verify.add_argument("--uid", type=int, required=True)
    verify.add_argument("--gid", type=int, required=True)
    verify.add_argument("--group", action="append", type=int, default=[])
    verify.add_argument("--out", default="-")

    exec_mount = sub.add_parser("exec-mount")
    exec_mount.add_argument("--path", required=True)
    exec_mount.add_argument("--mountinfo", default="/proc/self/mountinfo")
    exec_mount.add_argument("--out", default="-")

    exec_verdict = sub.add_parser("exec-stage-verdict")
    exec_verdict.add_argument("--file", required=True,
                              help="JSON exec-stage specification")
    exec_verdict.add_argument("--out", default="-")

    args = parser.parse_args(argv)
    if args.command == "access":
        identity = None
        if args.drop_uid is not None:
            if args.drop_gid is None:
                parser.error("--drop-uid requires --drop-gid")
            groups = tuple(int(item) for item in args.drop_groups.split(",") if item)
            if os.geteuid() != 0:
                raise SystemExit("drop requested but the helper is not root")
            os.setgroups(sorted(set(groups)))
            os.setresgid(args.drop_gid, args.drop_gid, args.drop_gid)
            os.setresuid(args.drop_uid, args.drop_uid, args.drop_uid)
            # The uid transition away from 0 clears permitted+effective.  Read
            # the result instead of assuming it: an unverified capability state
            # must not be turned into an access result.
            caps = {}
            try:
                for line in Path("/proc/self/status").read_text(
                        encoding="utf-8").splitlines():
                    key, sep, rest = line.partition(":")
                    if sep and key in CAP_KEYS:
                        caps[key] = int(rest.strip(), 16)
            except (OSError, ValueError) as error:
                raise SystemExit(f"cannot read the capability vectors: {error}")
            drop_problems = drop_cap_problems(caps)
            if drop_problems:
                raise SystemExit(
                    "refusing to report an access result from an unverified "
                    f"drop: {'; '.join(drop_problems)}"
                )
            identity = {
                "uid": os.getuid(), "euid": os.geteuid(),
                "gid": os.getgid(), "egid": os.getegid(),
                "groups": list(os.getgroups()), "via": "in-process setresuid",
                "caps_int": caps, "caps_source": "/proc/self/status",
            }
        data = access_report(args.key)
        if identity is not None:
            data["identity"] = identity
        if args.out == "-":
            json.dump(data, sys.stdout, sort_keys=True, indent=2)
            sys.stdout.write("\n")
        else:
            Path(args.out).write_text(
                json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8"
            )
        return 0
    if args.command == "copies":
        data = copies_report(args.root)
        Path(args.out).write_text(
            json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )
        return 0
    if args.command == "collision":
        def read(path: str) -> str:
            try:
                return Path(path).read_text(encoding="utf-8")
            except OSError:
                return ""

        data = uid_collision_report(
            read(args.passwd_file), read(args.group_file),
            read(args.proc_uid_file), args.uid, args.gid,
            proc_gid_text=read(args.proc_gid_file),
        )
        data["source"] = "getent+passwd+group+proc"
        Path(args.out).write_text(
            json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )
        return 0
    if args.command == "manifest":
        data = manifest_report(
            args.base, args.file,
            repo=args.repo or None,
            git_head=args.git_head or None,
        )
        Path(args.out).write_text(
            json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )
        return 0
    if args.command == "status":
        text = Path(args.file).read_text(encoding="utf-8")
        data = parse_proc_status(text)
        Path(args.out).write_text(json.dumps(data, sort_keys=True, indent=2) + "\n",
                                  encoding="utf-8")
        return 0
    if args.command == "host-capture-verify":
        data = host_capture_report(args.dir)
        payload = json.dumps(data, sort_keys=True, indent=2) + "\n"
        if args.out in ("", "-"):
            sys.stdout.write(payload)
        else:
            Path(args.out).write_text(payload, encoding="utf-8")
        return 0 if data["ok"] else 1
    if args.command == "stat":
        data = stat_json(args.path)
        Path(args.out).write_text(json.dumps(data, sort_keys=True, indent=2) + "\n",
                                  encoding="utf-8")
        return 0
    if args.command == "scan":
        canary = sys.stdin.readline().rstrip("\n")
        hits = scan_paths(canary, args.path)
        proc = [scan_proc(canary, pid) for pid in args.proc]
        data = {
            "canary_sha256": __import__("hashlib").sha256(canary.encode()).hexdigest()
            if canary else None,
            "file_hits": hits,
            "proc": proc,
            "found": bool(hits) or any(item["argv"] or item["env"] for item in proc),
        }
        Path(args.out).write_text(json.dumps(data, sort_keys=True, indent=2) + "\n",
                                  encoding="utf-8")
        return 0
    if args.command == "db":
        data = db_snapshot(args.database, args.service)
        Path(args.out).write_text(json.dumps(data, sort_keys=True, indent=2) + "\n",
                                  encoding="utf-8")
        return 0
    if args.command == "classify":
        row = None if args.row == "null" else json.loads(args.row)
        data = {"decision": classify_probe(row)}
        Path(args.out).write_text(json.dumps(data, sort_keys=True, indent=2) + "\n",
                                  encoding="utf-8")
        return 0
    if args.command == "self-identity":
        text = None
        if args.status_file:
            try:
                text = Path(args.status_file).read_text(encoding="utf-8")
            except OSError as error:
                data = {"ok": False, "error": f"cannot read {args.status_file}: {error}"}
                sys.stdout.write(json.dumps(data, sort_keys=True) + "\n")
                return 1
        data = self_identity_report(text)
        payload = json.dumps(data, sort_keys=True, indent=2) + "\n"
        if args.out in ("", "-"):
            sys.stdout.write(payload)
        else:
            Path(args.out).write_text(payload, encoding="utf-8")
        return 0 if data.get("ok") else 1
    if args.command == "verify-numeric":
        try:
            measured = json.loads(Path(args.file).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            measured = {"ok": False, "error": f"unreadable measurement: {error}"}
        problems = verify_numeric_identity(measured, args.uid, args.gid, args.group)
        data = {"ok": not problems, "problems": problems}
        payload = json.dumps(data, sort_keys=True, indent=2) + "\n"
        if args.out in ("", "-"):
            sys.stdout.write(payload)
        else:
            Path(args.out).write_text(payload, encoding="utf-8")
        return 0 if not problems else 1
    if args.command == "exec-mount":
        try:
            text = Path(args.mountinfo).read_text(encoding="utf-8")
        except OSError as error:
            data = {"result": "unknown", "path": args.path,
                    "reason": f"cannot read mountinfo: {error}"}
        else:
            data = exec_mount_decision(text, args.path)
        payload = json.dumps(data, sort_keys=True, indent=2) + "\n"
        if args.out in ("", "-"):
            sys.stdout.write(payload)
        else:
            Path(args.out).write_text(payload, encoding="utf-8")
        return 0 if data.get("result") == "ok" else 1
    if args.command == "exec-stage-verdict":
        try:
            spec = json.loads(Path(args.file).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            data = {"ok": False, "problems": [f"unreadable specification: {error}"],
                    "roles": []}
        else:
            data = exec_stage_verdict(spec)
        payload = json.dumps(data, sort_keys=True, indent=2) + "\n"
        if args.out in ("", "-"):
            sys.stdout.write(payload)
        else:
            Path(args.out).write_text(payload, encoding="utf-8")
        return 0 if data.get("ok") else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

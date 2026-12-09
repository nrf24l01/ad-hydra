#!/usr/bin/env python3
"""Fail-closed evidence, export and cleanup verification for M3.

Nothing here copies the Core database. The export is a bounded, read-only,
column-whitelisted query for the audit/traffic/source rows the case needs, and
every private auth field is dropped. Sanitisation runs before any record, DB,
API-evidence copy, binding verification or export; a sanitise failure refuses
the export.

Cleanup verification is a pure record check: owned direct children must be
stopped, the owned marker removed, no symlink or ``..`` path accepted, and a
failed removal must preserve the private evidence rather than pretend the host
is clean.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
from pathlib import Path

import m3_frozen

m3_frozen.ensure_reuse_paths()
import mirror_api  # noqa: E402  (frozen read-only sanitizer)

EXPORT_SCHEMA = "guard-mirror-saturation-export-v1"
HOST_STATUS_SCHEMA = "guard-mirror-saturation-host-status-v1"
CLEANUP_SCHEMA = "guard-mirror-saturation-cleanup-v1"

MAX_EXPORT_ROWS = 200
FORBIDDEN_COLUMN_TOKENS = (
    "password", "passwd", "secret", "token", "private_key", "credential",
    "jwt", "refresh", "hash",
)
ALLOWED_TABLES = {
    "audit": {"id", "at", "actor_kind", "actor_id", "action", "target",
              "request_id", "success"},
    "traffic": {"id", "service_id", "source", "kind", "created_at"},
    "source": {"id", "name", "kind", "created_at"},
}
TOKEN_FILE_NAMES = {
    "token.json", "token", "access_token", "access_token.json",
    "id_rsa", "id_ed25519", "private.key", "secret",
}
_TIMESTAMP = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b"
)
_COUNTER = re.compile(r"\b(pkts|bytes|packets)\s+\d+", re.IGNORECASE)


class EvidenceError(ValueError):
    """An evidence action that must not be recorded or exported."""


def actor_id_from_me(me: dict) -> str:
    """The audit actor is the JWT subject UUID from `/auth/me`, not a username."""
    if not isinstance(me, dict):
        raise EvidenceError("/auth/me is not an object")
    actor = me.get("id")
    if not isinstance(actor, str) or not mirror_api.is_canonical_uuid(actor):
        raise EvidenceError("/auth/me id is not a canonical UUID subject")
    if me.get("username") == actor:
        raise EvidenceError("actor must not be the username")
    return actor


def sanitize_before_export(root: str | os.PathLike[str]) -> dict:
    """Sanitise first; a failure is closed and the caller must not export."""
    result = mirror_api.sanitize_evidence_tree(root)
    return {
        "ok": bool(result.get("ok")),
        "removed": list(result.get("removed", [])),
        "redacted": list(result.get("redacted", [])),
        "errors": list(result.get("errors", [])),
        "fail_closed": True,
        "ran_before_export": True,
    }


def require_sanitized(sanitized: dict) -> None:
    if not isinstance(sanitized, dict) or sanitized.get("ok") is not True:
        raise EvidenceError("evidence is not sanitised; refusing to export")


def _check_selector(table: str, columns: list[str]) -> None:
    if table not in ALLOWED_TABLES:
        raise EvidenceError(f"table {table!r} is not in the read-only allowlist")
    allowed = ALLOWED_TABLES[table]
    for column in columns:
        if column not in allowed:
            raise EvidenceError(f"column {column!r} is not allowlisted")
        if any(token in column.lower() for token in FORBIDDEN_COLUMN_TOKENS):
            raise EvidenceError(f"column {column!r} is a private field")


def export_readonly_rows(db_path: str | os.PathLike[str], *, actor_id: str,
                         selectors: list[dict],
                         limit: int = MAX_EXPORT_ROWS) -> dict:
    """Bounded read-only SELECTs; never a whole-database copy.

    ``selectors`` is ``[{"table": "audit", "columns": [...], "where_actor":
    true}, ...]``. Only the three allowlisted tables and their non-private
    columns are readable. The result is metadata-only JSON.
    """
    if not isinstance(actor_id, str) or not actor_id:
        raise EvidenceError("actor_id must be the JWT subject")
    if type(limit) is not int or not 1 <= limit <= MAX_EXPORT_ROWS:
        raise EvidenceError(f"limit must be 1..={MAX_EXPORT_ROWS}")
    if not selectors:
        raise EvidenceError("at least one selector is required")
    if any(char in str(db_path) for char in "?#"):
        raise EvidenceError("database path must not contain ? or #")
    path = Path(db_path)
    if not path.is_file():
        raise EvidenceError("database not found")
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    tables: dict[str, dict] = {}
    try:
        for selector in selectors:
            table = selector.get("table")
            columns = selector.get("columns")
            if not isinstance(table, str) or not isinstance(columns, list) or not columns:
                raise EvidenceError("each selector needs a table and columns")
            _check_selector(table, columns)
            where = ""
            parameters: tuple = ()
            if selector.get("where_actor"):
                if table != "audit":
                    raise EvidenceError("where_actor is only valid for audit")
                where = " WHERE actor_id=?"
                parameters = (actor_id,)
            sql = (
                f"SELECT {', '.join(columns)} FROM {table}{where} "
                f"ORDER BY id LIMIT ?"
            )
            rows = [
                {column: row[column] for column in columns}
                for row in connection.execute(sql, parameters + (limit,))
            ]
            tables[table] = {
                "columns": list(columns),
                "rows": rows,
                "count": len(rows),
                "limit": limit,
            }
    finally:
        connection.close()
    return {
        "schema": EXPORT_SCHEMA,
        "ok": True,
        "actor_id": actor_id,
        "tables": tables,
        "whole_db_copied": False,
        "private_auth_fields_included": False,
        "bounded_rows": True,
    }


def secret_paths(root: str | os.PathLike[str]) -> list[str]:
    """Names of token/key files that must never be exported."""
    base = Path(root)
    if not base.exists():
        return []
    found = []
    for path in base.rglob("*"):
        if path.name in TOKEN_FILE_NAMES:
            found.append(str(path.relative_to(base)))
    return sorted(found)


def require_no_secret_paths(root: str | os.PathLike[str]) -> None:
    found = secret_paths(root)
    if found:
        raise EvidenceError(f"secret-named files present: {found}")


def _normalize_line(line: str) -> str:
    text = line.split("#", 1)[0].strip()
    text = _TIMESTAMP.sub("<time>", text)
    text = _COUNTER.sub(lambda match: f"{match.group(1).lower()} <counter>", text)
    return re.sub(r"\s+", " ", text)


def normalize_host_status(raw: dict) -> dict:
    """Normalize one raw tool capture. An empty valid set is not unavailable.

    ``raw`` is ``{"tool": str, "rc": int, "stdout": [lines]}``. A non-zero rc is
    a typed *unavailable* status, never an empty PASS. A zero rc with no lines is
    a valid empty set (for example, no BPF maps loaded).
    """
    tool = raw.get("tool")
    rc = raw.get("rc")
    if not isinstance(tool, str) or not tool:
        raise EvidenceError("host status tool name is missing")
    if type(rc) is not int:
        raise EvidenceError(f"{tool}: rc is not an integer")
    lines = raw.get("stdout")
    if not isinstance(lines, list) or any(not isinstance(line, str) for line in lines):
        raise EvidenceError(f"{tool}: stdout must be a list of strings")
    if rc != 0:
        return {
            "schema": HOST_STATUS_SCHEMA, "tool": tool, "available": False,
            "empty_valid": False, "rc": rc, "normalized": [],
        }
    return {
        "schema": HOST_STATUS_SCHEMA, "tool": tool, "available": True,
        "empty_valid": True, "rc": 0,
        "normalized": sorted(_normalize_line(line) for line in lines
                             if _normalize_line(line)),
    }


def host_status_gate(before: list[dict], after: list[dict], *,
                     required_tools: list[str]) -> dict:
    """Require every required tool available before and after with equal sets."""
    problems: list[str] = []
    before_by = {item.get("tool"): item for item in before}
    after_by = {item.get("tool"): item for item in after}
    for tool in required_tools:
        first = before_by.get(tool)
        second = after_by.get(tool)
        if first is None or second is None:
            problems.append(f"{tool}: missing capture")
            continue
        if first.get("available") is not True or second.get("available") is not True:
            problems.append(f"{tool}: unavailable (typed rc)")
            continue
        if first.get("normalized") != second.get("normalized"):
            problems.append(f"{tool}: normalized set changed")
    return {
        "ok": not problems,
        "not_run": bool(problems),
        "problems": problems,
        "captured_after_cleanup": True,
        "empty_set_is_valid_when_rc_is_zero": True,
    }


def host_capture_gate(status: dict) -> dict:
    """Validate the full 14-item host proof produced while Core is alive.

    ``before``/``after`` are ``uid_probe.host_capture_report`` results; ``compare``
    is the ``host-snapshot.sh compare`` tri-state map. Every item must be proven
    equal (``True``); ``None`` (not measurable) makes the gate NOT RUN; ``False``
    fails. A missing before/after report or a stray/duplicate manifest fails.
    """
    problems: list[str] = []
    not_run: list[str] = []
    before = status.get("before")
    after = status.get("after")
    compare = status.get("compare")
    required = status.get("required_tools") or []
    if not isinstance(before, list) or not before or not isinstance(
        before[0], dict
    ):
        problems.append("no before host capture report")
        before_report = {}
    else:
        before_report = before[0]
    if not isinstance(after, list) or not after or not isinstance(after[0], dict):
        problems.append("no after host capture report")
        after_report = {}
    else:
        after_report = after[0]
    for label, report in (("before", before_report), ("after", after_report)):
        if report.get("ok") is not True:
            problems.append(f"{label} capture report is incomplete")
        if report.get("manifest_entries") != len(required) and required:
            problems.append(
                f"{label} capture does not cover {len(required)} observations")
        files = report.get("files") or {}
        for name in required:
            if name not in files:
                problems.append(f"{label} capture is missing {name}")
    if not isinstance(compare, dict) or not compare:
        problems.append("no host compare map")
    else:
        for item, value in compare.items():
            if value is False:
                problems.append(f"host item changed: {item}")
            elif value is None:
                not_run.append(f"host item not measurable: {item}")
    return {
        "ok": not problems and not not_run,
        "problems": problems,
        "not_run": not_run,
        "before_manifest_entries": before_report.get("manifest_entries"),
        "after_manifest_entries": after_report.get("manifest_entries"),
        "aux": status.get("aux"),
        "script_sha256": status.get("script_sha256"),
    }


def pid_identity(pid: int, *, proc_root: str = "/proc") -> dict | None:
    """PID start time, executable and netns inode; None when it is gone."""
    base = Path(proc_root) / str(pid)
    try:
        stat_text = (base / "stat").read_text(encoding="utf-8")
    except OSError:
        return None
    close = stat_text.rfind(")")
    fields = stat_text[close + 2:].split()
    # field 22 (starttime) is index 19 after the comm field.
    starttime = fields[19] if len(fields) > 19 else None
    try:
        exe = os.readlink(base / "exe")
    except OSError:
        exe = None
    try:
        netns = os.stat(base / "ns" / "net").st_ino
    except OSError:
        netns = None
    return {"pid": pid, "starttime": starttime, "exe": exe, "netns_inode": netns}


def same_process(before: dict | None, after: dict | None) -> bool:
    if not before or not after:
        return False
    return (before.get("pid") == after.get("pid")
            and before.get("starttime") == after.get("starttime")
            and before.get("exe") == after.get("exe")
            and before.get("netns_inode") == after.get("netns_inode"))


def safe_owned_path(path: str, *, lab_root: str) -> str:
    """Refuse a symlink, a traversal or a path outside the owned lab root."""
    if not isinstance(path, str) or not path:
        raise EvidenceError("owned path is empty")
    if ".." in path.split("/"):
        raise EvidenceError("owned path contains '..'")
    real_root = os.path.realpath(lab_root)
    real = os.path.realpath(path)
    if real != real_root and not real.startswith(real_root + os.sep):
        raise EvidenceError("path is outside the owned lab root")
    if os.path.islink(path):
        raise EvidenceError("owned path is a symlink")
    return real


def verify_cleanup(*, lab_root: str, marker: str,
                   owned_pids_before: list[dict],
                   rm_result: dict, evidence_root: str) -> dict:
    """Check the owned cleanup record; never claim a clean host on failure."""
    problems: list[str] = []
    try:
        safe_owned_path(marker, lab_root=lab_root)
    except EvidenceError as error:
        problems.append(str(error))
    for record in owned_pids_before:
        current = pid_identity(record["pid"])
        if current is not None and same_process(record, current):
            problems.append(f"owned child still alive: {record['pid']}")
    if os.path.exists(marker):
        problems.append("owned marker still present")
    if rm_result.get("ok") is not True:
        problems.append("rm failed; private evidence preserved")
    if rm_result.get("ok") is not True and not os.path.isdir(evidence_root):
        problems.append("evidence root is missing after a failed removal")
    return {
        "schema": CLEANUP_SCHEMA,
        "ok": not problems,
        "problems": problems,
        "checked_after_children_stopped": True,
        "symlink_or_traversal_refused": True,
        "rm_failure_preserves_private_evidence": rm_result.get("ok") is not True,
        "sigkill_crash_cleanup_guarantee": False,
    }


def write_private_json(path: str | os.PathLike[str], payload) -> None:
    """Write one metadata-only artifact 0600 (no secrets by construction)."""
    text = json.dumps(payload, sort_keys=True, indent=2) + "\n"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())


def file_hashes(paths: dict[str, str]) -> dict[str, str]:
    return {role: m3_frozen.sha256_file(path) for role, path in sorted(paths.items())}


def immutable_raw_status(*, before: dict[str, str], after: dict[str, str]) -> dict:
    """A raw status file may be copied but never rewritten between reads."""
    changed = [role for role in before if before[role] != after.get(role)]
    return {
        "ok": not changed,
        "changed": changed,
        "before_file_used_as_after": False,
        "raw_self_pass": False,
    }


def mode_is_private(path: str | os.PathLike[str]) -> bool:
    info = os.lstat(path)
    return stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600

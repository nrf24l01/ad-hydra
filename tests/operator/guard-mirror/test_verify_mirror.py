#!/usr/bin/env python3
"""Pure tests for the gate evaluator and the acceptance contract.

Every fixture is built in a temporary directory from the real renderers
(``mirror_config``) and hand-encoded archive bytes; no socket, lab, netns, BPF
or Hydra process is involved.

Run: python3 tests/operator/guard-mirror/test_verify_mirror.py
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import mirror_config as mc  # noqa: E402
import mirror_acceptance as acceptance  # noqa: E402
import verify_mirror as verify  # noqa: E402
from test_mirror_archive import (  # noqa: E402
    ARCHIVE_ID,
    build_archive_bytes,
    build_record_bytes,
    frame,
)

FAILS = 0
CHECKS = 0

OBJECT_SHA = "013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410"
TOKEN = "abcd1234"
USER = "lab-admin"
# The audit actor is the JWT subject: the users.id UUID, not the username.
ACTOR_ID = "5c1f0d2e-8a4b-4c3d-9e2f-0a1b2c3d4e5f"
INSTANCE = f"guard-mirror-{TOKEN}"
SERVICE = {"mirror-archive-tcp": ("guard-tcp", 21080, "tcp"),
           "mirror-archive-udp": ("guard-udp", 21090, "udp")}
TCP_LENGTHS = (127, 128, 129, 200)
UDP_LENGTHS = (0, 4, 127, 128, 129, 200)
OUT_OF_SCOPE_PORT = 21999


def ok(_label: str) -> None:
    global CHECKS
    CHECKS += 1


def bad(label: str, detail: str = "") -> None:
    global FAILS
    FAILS += 1
    print(f"FAIL {label}{(': ' + detail) if detail else ''}")


def expect(condition: bool, label: str, detail: str = "") -> None:
    if condition:
        ok(label)
    else:
        bad(label, detail)


def expect_eq(actual, want, label: str) -> None:
    expect(actual == want, label, f"got {actual!r}, want {want!r}")


def sha(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def payload(length: int) -> bytes:
    return bytes([length % 251]) * length


def expected_binary_sha() -> str:
    """SHA-256 of the fixture's deterministic 200-byte binary payload.

    Mirrors `guard-team1/fixture.py::payload(200, binary=True)` exactly:
    `bytes((index * 31 + 7 + seed) % 256 for index in range(200))` with seed 0.
    """
    blob = bytes((index * 31 + 7) % 256 for index in range(200))
    return sha(blob)


# ---------------------------------------------------------------------------
# Lab fixture builder.
# ---------------------------------------------------------------------------

def write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, sort_keys=True, indent=2) + "\n",
                    encoding="utf-8")


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
                    encoding="utf-8")


def fixture_pair(transport: str, lengths: tuple[int, ...]) -> tuple[list[dict], list[dict]]:
    client = []
    server = []
    for length in lengths:
        blob = payload(length)
        client.append({"event": "exchange", "transport": transport, "scope": "in_scope",
                       "len": length, "sha256": sha(blob), "ok": True})
        server.append({"event": "recv", "transport": transport, "scope": "in_scope",
                       "len": length, "sha256": sha(blob)})
    return client, server


def out_of_scope() -> tuple[list[dict], list[dict]]:
    blob = b"OUT-OF-SCOPE!!!"
    client = [
        {"event": "sent", "transport": "udp", "scope": "out_of_scope",
         "port": OUT_OF_SCOPE_PORT, "len": len(blob), "sha256": sha(blob)},
        {"event": "exchange", "transport": "udp", "scope": "out_of_scope",
         "port": OUT_OF_SCOPE_PORT, "len": len(blob), "sha256": sha(blob), "ok": True},
    ]
    server = [{"event": "recv", "transport": "udp", "scope": "out_of_scope",
               "port": OUT_OF_SCOPE_PORT, "len": len(blob), "sha256": sha(blob)}]
    return client, server


PREVIEW_BOUND = 128


def expected_axes(length: int) -> tuple[int, bool]:
    """The product's two-axis truth for one fixture length.

    Returns `(completeness_code, truncated)`:

    * capture-scope completeness is `complete` when every observed byte fits the
      128-byte preview (no gap, no truncation) and `partial` when the source was
      truncated to the preview;
    * `truncated` is the SOURCE truncation flag that `MetadataOnly` preserves
      (`record.rs:167-176`), not mirror-side truncation.

    This mirrors `Coverage::CompleteForScope -> MirrorCompleteness::Complete`
    plus the defensive `truncated` downgrade, and the approved capture
    acceptance (a short TCP payload is `complete_for_scope`).
    """
    truncated = length > PREVIEW_BOUND
    return (2 if truncated else 1), truncated


def archive_records(transport: str, service: str, port: int) -> list[bytes]:
    # TCP sends 127/128/129/200 (ASCII) plus the extra 200-byte binary exchange.
    lengths = (127, 128, 129, 200, 200) if transport == "tcp" else UDP_LENGTHS
    records = []
    for direction in (1, 2):
        for index, length in enumerate(lengths):
            completeness, truncated = expected_axes(length)
            records.append(
                build_record_bytes(
                    policy=b"pol-1",
                    service=service.encode(),
                    instance=INSTANCE.encode(),
                    local=f"10.213.77.1:{port}".encode(),
                    remote=f"10.213.77.2:{40000 + index + direction * 100}".encode(),
                    direction=direction,
                    transport=1 if transport == "tcp" else 2,
                    completeness=completeness,
                    redaction=1,
                    flags=0b0000_0010 if truncated else 0,
                    timestamp=1765000000000 + index,
                    epoch=7,
                    observation=index + direction * 10,
                    original_len=length,
                    captured_len=0,
                    payload=b"",
                )
            )
    return records


def build_lab(root: Path, case: str, *, archive_override: dict | None = None) -> Path:
    """Create one complete, valid lab artifact tree for `case`."""
    lab = root / case
    (lab / "artifacts").mkdir(parents=True, exist_ok=True)
    (lab / "guard").mkdir(parents=True, exist_ok=True)
    (lab / "core").mkdir(parents=True, exist_ok=True)
    (lab / "fixture").mkdir(parents=True, exist_ok=True)

    guard_text, core_text = mc.render(
        case, lab_root=str(lab), lab_uid=0, token=TOKEN, object_sha=OBJECT_SHA,
        veth="vm-abcd1234s", subnet="10.213.77",
    )
    (lab / "guard/guard.toml").write_text(guard_text, encoding="utf-8")
    (lab / "core/snapshot.json").write_text(core_text, encoding="utf-8")
    gates, detail = mc.check(case, guard_text, core_text)
    write_json(lab / "artifacts/guard-config-check.json",
               {"ok": all(gates.values()), "gates": gates, "detail": detail})
    (lab / "artifacts/guard-check.rc").write_text("0\n", encoding="utf-8")
    write_json(lab / "artifacts/host-compare.json",
               {item: True for item in verify.HOST_ITEMS})
    write_json(lab / "artifacts/lab.json",
               {"removed": True, "pgrep_empty": True,
                "netns_matches_baseline": True, "marker_removed": True})

    if case == "mirror-off":
        write_json(lab / "artifacts/guard-status-off.json",
                   {"connected": True, "installed": True, "mirror_enabled": False})
        write_json(lab / "artifacts/status-off.json",
                   {"desired_revision": 0, "applied_revision": 0,
                    "has_enabled_policy": False, "policies": [], "destinations": []})
        write_json(lab / "artifacts/archive.json",
                   {"root": str(lab / "guard/mirror"), "exists": False,
                    "root_mode": None, "dirs": [], "files": [], "symlinks": [],
                    "others": [], "archives": [], "header": None, "magic": None,
                    "records": [], "record_count": 0, "total_bytes": 0,
                    "parse_error": None})
        for transport in ("tcp", "udp"):
            lengths = TCP_LENGTHS if transport == "tcp" else UDP_LENGTHS
            client, server = fixture_pair(transport, lengths)
            write_jsonl(lab / f"fixture/client-off-{transport}.jsonl", client)
            write_jsonl(lab / f"fixture/server-{transport}.jsonl", server)
        return lab

    service, port, transport = SERVICE[case]
    write_json(lab / "artifacts/actor.json", {"kind": "user", "id": ACTOR_ID})
    write_json(lab / "artifacts/status-baseline.json",
               {"desired_revision": 0, "applied_revision": 0,
                "has_enabled_policy": False, "policies": [], "destinations": []})
    write_json(lab / "artifacts/destination.json",
               {"id": "dest-1", "name": "M1 lab managed archive",
                "kind": "managed_archive", "target_id": ARCHIVE_ID,
                "enabled": True, "credential_configured": False,
                "owner": ACTOR_ID, "created_at_ms": 1, "updated_at_ms": 1})
    # The real POST /policies response is built from the local domain object, whose
    # applied_revision is None until a Guard ACKs the snapshot.
    policy_row = {
        "id": "pol-1", "name": "M1 metadata", "enabled": False,
        "destination_id": "dest-1", "desired_revision": 1,
        "applied_revision": 1, "raw_content_approved": False,
        "created_by": ACTOR_ID, "updated_by": ACTOR_ID,
        "capture_level": "metadata_only",
        "redaction": {"kind": "metadata_only", "max_bytes": None},
        "selection": {"service_ids": [service], "directions":
                      ["client_to_server", "server_to_client"],
                      "transport": transport, "local_ports": [port],
                      "remote_ports": []},
        "limits": dict(mc.POLICY_LIMITS),
    }
    write_json(lab / "artifacts/policy-create.json",
               {**policy_row, "applied_revision": None})
    # The post-ACK read model: the full MirrorStatusView carries the policies.
    # There is deliberately no synthetic policy.json; the driver never writes it.
    write_json(lab / "artifacts/status-disabled.json",
               {"desired_revision": 1, "applied_revision": 1,
                "has_enabled_policy": False, "policies": [policy_row],
                "destinations": []})
    write_json(lab / "artifacts/archive-before.json",
               {"root": str(lab / "guard/mirror"), "exists": False,
                "root_mode": None, "dirs": [], "files": [], "symlinks": [],
                "others": [], "archives": [], "header": None, "magic": None,
                "records": [], "record_count": 0, "total_bytes": 0,
                "parse_error": None})
    # Post-off-traffic inspection: the disabled engine must have recorded nothing.
    write_json(lab / "artifacts/archive-off.json",
               {"root": str(lab / "guard/mirror"), "exists": False,
                "root_mode": None, "dirs": [], "files": [], "symlinks": [],
                "others": [], "archives": [], "header": None, "magic": None,
                "records": [], "record_count": 0, "total_bytes": 0,
                "parse_error": None})
    write_json(lab / "artifacts/toggle-on.json",
               {"id": "pol-1", "enabled": True, "desired_revision": 2,
                "applied_revision": 2})
    write_json(lab / "artifacts/status-enabled.json",
               {"desired_revision": 2, "applied_revision": 2,
                "has_enabled_policy": True, "policies": [], "destinations": []})
    write_json(lab / "artifacts/guard-status-on.json",
               {"connected": True, "installed": True, "mirror_enabled": True})
    write_json(lab / "artifacts/toggle-off.json",
               {"id": "pol-1", "enabled": False, "desired_revision": 3,
                "applied_revision": 3})
    write_json(lab / "artifacts/status-disabled-2.json",
               {"desired_revision": 3, "applied_revision": 3,
                "has_enabled_policy": False, "policies": [], "destinations": []})
    identity = {"pid": 4242, "start": "1000", "exe": "/lab/hydra-guard",
                "netns": "net:[4026533000]", "alive": True}
    write_json(lab / "artifacts/guard-pid.json",
               {"before": dict(identity), "after": dict(identity),
                "identity_match": True})
    write_json(lab / "artifacts/archive-counts.json",
               {"drain_seconds": 2.0, "quiet_seconds": 2.5,
                "before": {"record_count": 12, "total_bytes": 4096},
                "after": {"record_count": 12, "total_bytes": 4096}})
    write_json(lab / "artifacts/audit.json",
               {"actor_id": ACTOR_ID, "count": 4,
                "rows": [{"action": action, "actor_kind": "user",
                          "actor_id": ACTOR_ID, "success": 1}
                         for action in verify.AUDIT_ACTIONS]})

    # Real archive bytes under a private root.
    mirror_root = lab / "guard/mirror"
    archive_dir = mirror_root / ARCHIVE_ID
    archive_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(mirror_root, 0o700)
    os.chmod(archive_dir, 0o700)
    records = archive_records(transport, service, port)
    body = b"".join(frame(record) for record in records)
    archive_file = archive_dir / "mirror-1765000000000-1-12.hym"
    archive_file.write_bytes(build_archive_bytes(body, created_ms=1765000000000))
    os.chmod(archive_file, 0o600)
    summary = verify.mirror_archive.inspect_root(mirror_root)
    if archive_override:
        summary.update(archive_override)
    write_json(lab / "artifacts/archive.json", summary)

    lengths = TCP_LENGTHS if transport == "tcp" else UDP_LENGTHS
    client_off, server_off = fixture_pair(transport, lengths)
    client_on, server_on = fixture_pair(transport, lengths)
    client_after, server_after = fixture_pair(transport, lengths)
    if transport == "tcp":
        # The fixture sends an extra 200-byte binary payload. Bind it by its
        # expected pattern digest so the gate cannot pass on the ASCII 200 alone.
        binary_sha = expected_binary_sha()
        for rows in (client_off, client_on, client_after):
            rows.append({"event": "exchange", "transport": "tcp", "scope": "in_scope",
                         "len": 200, "sha256": binary_sha, "ok": True,
                         "binary": True})
        for rows in (server_off, server_on, server_after):
            rows.append({"event": "recv", "transport": "tcp", "scope": "in_scope",
                         "len": 200, "sha256": binary_sha})
    out_client, out_server = out_of_scope()
    write_jsonl(lab / "fixture/client-off.jsonl", client_off)
    write_jsonl(lab / "fixture/client-on.jsonl", client_on)
    write_jsonl(lab / "fixture/client-after.jsonl", client_after)
    write_jsonl(lab / "fixture/client-out.jsonl", out_client)
    write_jsonl(lab / "fixture/server.jsonl", server_off + server_on + server_after + out_server)
    return lab


def run_verify(lab: Path, case: str, *, status: Path | None = None,
               user: str = USER, actor_id: str = ACTOR_ID) -> tuple[dict, int]:
    return verify.evaluate(
        phase="archive",
        case=case,
        lab=str(lab),
        user=user,
        actor_id=actor_id,
        status_path=str(status) if status else None,
    )


# ---------------------------------------------------------------------------
# Evaluator tests.
# ---------------------------------------------------------------------------

def test_valid_labs_pass() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        for case in mc.ACCEPTANCE_CASES:
            lab = build_lab(Path(tmp), case)
            result, code = run_verify(lab, case)
            expect_eq(code, 0, f"{case}: exit code 0")
            expect(result["ok"] is True, f"{case}: overall ok")
            failed = {name: gate for name, gate in result["gates"].items()
                      if gate["result"] != "PASS"}
            expect_eq(failed, {}, f"{case}: every gate PASS")
            expect_eq(set(result["gates"]), set(verify.expected_gates(case)),
                      f"{case}: gate set matches the contract")


def test_missing_artifact_is_not_run() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp), "mirror-archive-tcp")
        (lab / "artifacts/archive.json").unlink()
        result, code = run_verify(lab, "mirror-archive-tcp")
        expect_eq(code, 3, "missing archive artifact exits 3")
        expect(result["gates"]["mirror_archive_records_parse"]["result"] == "NOT RUN",
               "missing archive artifact is NOT RUN, never PASS")
        expect(result["gates"]["mirror_destination_created"]["result"] == "PASS",
               "unrelated gates still evaluate")

        lab = build_lab(Path(tmp), "mirror-off")
        (lab / "artifacts/status-off.json").unlink()
        result, code = run_verify(lab, "mirror-off")
        expect_eq(code, 3, "missing status artifact exits 3")
        expect(result["gates"]["mirror_status_not_applied"]["result"] == "NOT RUN",
               "missing status is NOT RUN")


def test_off_case_mutations() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp), "mirror-off")
        # Engine reported on while the config says off.
        write_json(lab / "artifacts/guard-status-off.json",
                   {"connected": True, "mirror_enabled": True})
        result, code = run_verify(lab, "mirror-off")
        expect_eq(result["gates"]["mirror_no_engine"]["result"], "FAIL",
                  "off: engine on is a failure")
        expect_eq(code, 1, "off: failure exits 1")

        lab = build_lab(Path(tmp) / "two", "mirror-off")
        write_json(lab / "artifacts/status-off.json",
                   {"desired_revision": 0, "applied_revision": 1,
                    "has_enabled_policy": False, "policies": [], "destinations": []})
        result, _ = run_verify(lab, "mirror-off")
        expect_eq(result["gates"]["mirror_status_not_applied"]["result"], "FAIL",
                  "off: an applied revision is a failure")

        lab = build_lab(Path(tmp) / "three", "mirror-off")
        write_jsonl(lab / "fixture/client-off-udp.jsonl",
                    [{"event": "exchange", "transport": "udp", "scope": "in_scope",
                      "len": 0, "sha256": sha(b""), "ok": False}])
        result, _ = run_verify(lab, "mirror-off")
        expect_eq(result["gates"]["mirror_service_bytes_identical"]["result"], "FAIL",
                  "off: a failed UDP round-trip is a failure")

        lab = build_lab(Path(tmp) / "four", "mirror-off")
        # An archive file exists although the engine is off.
        stray = lab / "guard/mirror" / ARCHIVE_ID
        stray.mkdir(parents=True)
        (stray / "mirror-1-1-1.hym").write_bytes(b"HYMARCH1")
        write_json(lab / "artifacts/archive.json",
                   verify.mirror_archive.inspect_root(lab / "guard/mirror"))
        result, _ = run_verify(lab, "mirror-off")
        expect_eq(result["gates"]["mirror_no_archive_root"]["result"], "FAIL",
                  "off: any archive file is a failure")


def test_capture_completeness_two_axes() -> None:
    """C5: `complete` is capture-scope completeness, not L7 message completeness.

    The fixture emits one segment per exchange. A record fits the 128-byte
    preview -> `complete` and `truncated=false`; a longer record was truncated to
    the preview -> `partial` and source-`truncated=true` even under MetadataOnly.
    """
    with tempfile.TemporaryDirectory() as tmp:
        for case, lengths in (("mirror-archive-tcp", TCP_LENGTHS),
                              ("mirror-archive-udp", UDP_LENGTHS)):
            lab = build_lab(Path(tmp), case)
            summary = json.loads((lab / "artifacts/archive.json").read_text())
            for length in lengths:
                code, truncated = expected_axes(length)
                expected = {1: "complete", 2: "partial"}[code]
                rows = [row for row in summary["records"]
                        if row["original_len"] == length]
                expect(rows, f"{case}: records exist for length {length}")
                expect(all(row["completeness"] == expected for row in rows),
                       f"{case}: length {length} is {expected}")
                expect(all(row["truncated"] is truncated for row in rows),
                       f"{case}: length {length} truncated={truncated}")
                expect(all(row["captured_len"] == 0 for row in rows),
                       f"{case}: length {length} stores no payload")
            result, code = run_verify(lab, case)
            expect_eq(result["gates"]["mirror_completeness_truthful"]["result"], "PASS",
                      f"{case}: completeness truth passes")
            expect_eq(result["gates"]["mirror_metadata_only_no_payload"]["result"],
                      "PASS", f"{case}: metadata-only source truncation accepted")
            expect_eq(code, 0, f"{case}: two-axis fixture is green")


def test_off_gate_uses_post_traffic_inspection() -> None:
    """D1: the off gate must use the archive inspected AFTER the off traffic.

    A pre-traffic empty snapshot proves nothing about records the disabled engine
    might have written during the off traffic. Only the post-traffic snapshot is
    the real evidence.
    """
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp) / "a", "mirror-archive-tcp")
        # Pre-traffic empty, post-traffic has records -> the off gate must FAIL.
        write_json(lab / "artifacts/archive-before.json",
                   {"exists": True, "record_count": 0, "dirs": [], "files": [],
                    "symlinks": [], "others": [], "archives": [], "parse_error": None})
        write_json(lab / "artifacts/archive-off.json",
                   {"exists": True, "record_count": 3,
                    "dirs": [{"name": "x"}], "files": [{"name": "y"}],
                    "symlinks": [], "others": [], "archives": [],
                    "parse_error": None})
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_off_bytes_identical"]["result"], "FAIL",
                  "post-traffic records make the off gate fail")

        # Pre-traffic non-empty but post-traffic empty: the off gate itself is
        # driven by the post-traffic snapshot, so it passes; the empty-before
        # check belongs to the create gate.
        lab = build_lab(Path(tmp) / "b", "mirror-archive-tcp")
        write_json(lab / "artifacts/archive-before.json",
                   {"exists": True, "record_count": 2, "dirs": [], "files": [],
                    "symlinks": [], "others": [], "archives": [], "parse_error": None})
        write_json(lab / "artifacts/archive-off.json",
                   {"exists": False, "record_count": 0, "dirs": [], "files": [],
                    "symlinks": [], "others": [], "archives": [], "parse_error": None})
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_off_bytes_identical"]["result"], "PASS",
                  "the off gate reads the post-traffic snapshot, not the pre one")

        # A missing post-traffic snapshot is NOT RUN (never a silent pass).
        lab = build_lab(Path(tmp) / "c", "mirror-archive-tcp")
        (lab / "artifacts/archive-off.json").unlink()
        result, code = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_off_bytes_identical"]["result"], "NOT RUN",
                  "a missing post-traffic snapshot is NOT RUN")
        expect_eq(code, 3, "a missing post-traffic snapshot exits 3")


def test_metadata_only_rejects_false_truncation() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        # A short record may not claim source truncation.
        lab = build_lab(Path(tmp) / "a", "mirror-archive-tcp")
        summary = json.loads((lab / "artifacts/archive.json").read_text())
        short = next(row for row in summary["records"] if row["original_len"] == 127)
        short["truncated"] = True
        write_json(lab / "artifacts/archive.json", summary)
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_metadata_only_no_payload"]["result"], "FAIL",
                  "metadata-only: a short record claiming truncation is a failure")

        # A payload-bearing record is still rejected under metadata-only.
        lab = build_lab(Path(tmp) / "b", "mirror-archive-tcp")
        summary = json.loads((lab / "artifacts/archive.json").read_text())
        summary["records"][0]["payload_included"] = True
        write_json(lab / "artifacts/archive.json", summary)
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_metadata_only_no_payload"]["result"], "FAIL",
                  "metadata-only: a stored payload is a failure")


def test_apply_acked_run2_lagging_projection() -> None:
    """Run-2 shape: authoritative ACK true, the guard projection lags.

    The gate must read the **post-readiness** snapshot the driver captured after
    the bounded poll, and must fail on the stale projection the old driver wrote.
    """
    with tempfile.TemporaryDirectory() as tmp:
        # (a) The stale run-2 artifact set: gate must FAIL, never pass.
        lab = build_lab(Path(tmp) / "stale", "mirror-archive-tcp")
        write_json(lab / "artifacts/status-enabled.json",
                   {"desired_revision": 4, "applied_revision": 4,
                    "has_enabled_policy": True, "samples": 5})
        write_json(lab / "artifacts/guard-status-on.json",
                   {"connected": True, "installed": True, "mirror_enabled": False,
                    "instance_id": "guard-mirror-3d7f3667",
                    "applied_revision": 1, "desired_revision": 1})
        result, code = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_apply_acked"]["result"], "FAIL",
                  "a lagging projection is still a FAIL")
        expect_eq(code, 1, "the stale run-2 shape exits 1")

        # (b) The readiness snapshot (poll caught up): gate must PASS.
        lab = build_lab(Path(tmp) / "ready", "mirror-archive-tcp")
        write_json(lab / "artifacts/status-enabled.json",
                   {"ready": True, "expect_enabled": True, "expect_revision": 4,
                    "samples": 3, "waited_seconds": 2.1,
                    "desired_revision": 4, "applied_revision": 4,
                    "has_enabled_policy": True,
                    "status": {"desired_revision": 4, "applied_revision": 4,
                               "has_enabled_policy": True},
                    "guard": {"connected": True, "installed": True,
                              "mirror_enabled": True,
                              "instance_id": "guard-mirror-3d7f3667"}})
        write_json(lab / "artifacts/guard-status-on.json",
                   {"connected": True, "installed": True, "mirror_enabled": True,
                    "instance_id": "guard-mirror-3d7f3667"})
        # Keep the disable progression ahead of the enabled revision (4 -> 5).
        write_json(lab / "artifacts/status-disabled-2.json",
                   {"desired_revision": 5, "applied_revision": 5,
                    "has_enabled_policy": False, "policies": [], "destinations": []})
        result, code = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_apply_acked"]["result"], "PASS",
                  "the readiness snapshot passes")
        expect_eq(code, 0, "the ready shape is green")

        # (c) Not ready / timeout is NOT RUN, never PASS.
        lab = build_lab(Path(tmp) / "timeout", "mirror-archive-tcp")
        write_json(lab / "artifacts/status-enabled.json",
                   {"ready": False, "reason": "timeout",
                    "detail": "backend_view_not_updated", "samples": 40,
                    "desired_revision": 4, "applied_revision": 4,
                    "has_enabled_policy": True,
                    "status": {"desired_revision": 4, "applied_revision": 4,
                               "has_enabled_policy": True},
                    "guard": {"connected": True, "mirror_enabled": False}})
        write_json(lab / "artifacts/status-disabled-2.json",
                   {"desired_revision": 5, "applied_revision": 5,
                    "has_enabled_policy": False, "policies": [], "destinations": []})
        result, code = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_apply_acked"]["result"], "NOT RUN",
                  "a readiness timeout is NOT RUN")
        expect_eq(code, 3, "a readiness timeout exits 3")

        # (d) A non-boolean mirror_enabled is never accepted as true.
        for label, value in (("string", "true"), ("int", 1), ("missing", None)):
            lab = build_lab(Path(tmp) / f"bool-{label}", "mirror-archive-tcp")
            guard = {"connected": True, "installed": True,
                     "instance_id": "guard-mirror-3d7f3667"}
            if value is not None:
                guard["mirror_enabled"] = value
            write_json(lab / "artifacts/status-enabled.json",
                       {"ready": True, "expect_enabled": True,
                        "desired_revision": 4, "applied_revision": 4,
                        "has_enabled_policy": True,
                        "status": {"desired_revision": 4, "applied_revision": 4,
                                   "has_enabled_policy": True},
                        "guard": guard})
            write_json(lab / "artifacts/guard-status-on.json", guard)
            result, _ = run_verify(lab, "mirror-archive-tcp")
            expect_eq(result["gates"]["mirror_apply_acked"]["result"], "FAIL",
                      f"a non-boolean mirror_enabled is a failure: {label}")


def test_archive_case_mutations() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        # Config drift: mirror disabled in the Guard TOML.
        lab = build_lab(Path(tmp) / "a", "mirror-archive-tcp")
        text = (lab / "guard/guard.toml").read_text(encoding="utf-8")
        (lab / "guard/guard.toml").write_text(
            text.replace("enabled = true\narchive_root", "enabled = false\narchive_root"),
            encoding="utf-8",
        )
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_config_enabled_archive"]["result"], "FAIL",
                  "archive: disabled config is a failure")

        # Destination kind drift.
        lab = build_lab(Path(tmp) / "b", "mirror-archive-tcp")
        write_json(lab / "artifacts/destination.json",
                   {"id": "dest-1", "kind": "approved_collector",
                    "target_id": ARCHIVE_ID, "enabled": True})
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_destination_created"]["result"], "FAIL",
                  "archive: collector destination is a failure")

        # Policy created enabled (create response and post-ACK view).
        lab = build_lab(Path(tmp) / "c", "mirror-archive-tcp")
        row = json.loads((lab / "artifacts/policy-create.json").read_text())
        row["enabled"] = True
        write_json(lab / "artifacts/policy-create.json", row)
        status = json.loads((lab / "artifacts/status-disabled.json").read_text())
        status["policies"][0]["enabled"] = True
        write_json(lab / "artifacts/status-disabled.json", status)
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_policy_created_disabled"]["result"], "FAIL",
                  "archive: enabled policy at create is a failure")

        lab = build_lab(Path(tmp) / "d", "mirror-archive-tcp")
        write_json(lab / "artifacts/archive-before.json",
                   {"exists": True, "record_count": 1, "files": [{"name": "x.hym"}],
                    "dirs": [], "symlinks": [], "others": [], "parse_error": None})
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_policy_created_disabled"]["result"], "FAIL",
                  "archive: records before enable are a failure")

        # The create response legitimately has applied_revision=null; the gate
        # must read the post-ACK status instead. A missing post-ACK applied
        # revision is a failure, and the create null alone must not fail.
        lab = build_lab(Path(tmp) / "c2", "mirror-archive-tcp")
        result, code = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_policy_created_disabled"]["result"], "PASS",
                  "archive: create null + post-ACK applied passes")
        expect_eq(code, 0, "archive: create null fixture is green")

        lab = build_lab(Path(tmp) / "c3", "mirror-archive-tcp")
        status = json.loads((lab / "artifacts/status-disabled.json").read_text())
        status["policies"][0]["applied_revision"] = None
        write_json(lab / "artifacts/status-disabled.json", status)
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_policy_created_disabled"]["result"], "FAIL",
                  "archive: post-ACK null applied is a failure")

        lab = build_lab(Path(tmp) / "c4", "mirror-archive-tcp")
        write_json(lab / "artifacts/status-baseline.json",
                   {"desired_revision": 5, "applied_revision": 5,
                    "has_enabled_policy": False, "policies": [], "destinations": []})
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_policy_created_disabled"]["result"], "FAIL",
                  "archive: a stale higher baseline breaks monotonic advance")

        # Applied revision did not catch up.
        lab = build_lab(Path(tmp) / "e", "mirror-archive-tcp")
        write_json(lab / "artifacts/status-enabled.json",
                   {"desired_revision": 2, "applied_revision": 1,
                    "has_enabled_policy": True})
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_apply_acked"]["result"], "FAIL",
                  "archive: unacked revision is a failure")

        # File permissions.
        lab = build_lab(Path(tmp) / "f", "mirror-archive-tcp")
        archive_file = next((lab / "guard/mirror" / ARCHIVE_ID).iterdir())
        os.chmod(archive_file, 0o644)
        write_json(lab / "artifacts/archive.json",
                   verify.mirror_archive.inspect_root(lab / "guard/mirror"))
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_archive_files_private"]["result"], "FAIL",
                  "archive: 0644 file is a failure")

        # Header archive id mismatch.
        lab = build_lab(Path(tmp) / "g", "mirror-archive-tcp")
        write_json(lab / "artifacts/archive.json",
                   {"exists": True, "root_mode": 0o700,
                    "dirs": [{"name": ARCHIVE_ID, "mode": 0o700, "file_count": 1,
                              "files": [{"name": "a.hym", "mode": 0o600}]}],
                    "files": [{"name": "a.hym", "mode": 0o600, "size": 1}],
                    "symlinks": [], "others": [], "parse_error": None,
                    "header": {"archive_id": "00000000-0000-4000-8000-000000000000",
                               "version": 1, "created_ms": 1},
                    "magic": "HYMARCH1", "archives": [], "records": [],
                    "record_count": 1, "total_bytes": 1})
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_archive_header_valid"]["result"], "FAIL",
                  "archive: header uuid mismatch is a failure")

        # Metadata-only violated: a payload was stored.
        lab = build_lab(Path(tmp) / "h", "mirror-archive-tcp")
        summary = json.loads((lab / "artifacts/archive.json").read_text())
        summary["records"][0]["payload_included"] = True
        summary["records"][0]["captured_len"] = 8
        write_json(lab / "artifacts/archive.json", summary)
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_metadata_only_no_payload"]["result"], "FAIL",
                  "archive: stored payload is a failure")

        # TCP capture-scope completeness: a clean short record is `complete`;
        # a source-truncated long record must stay `partial`.
        lab = build_lab(Path(tmp) / "i", "mirror-archive-tcp")
        summary = json.loads((lab / "artifacts/archive.json").read_text())
        long_record = next(row for row in summary["records"]
                           if row["original_len"] == 200)
        long_record["completeness"] = "complete"
        write_json(lab / "artifacts/archive.json", summary)
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_completeness_truthful"]["result"], "FAIL",
                  "archive: a truncated 200-byte record claiming complete is a failure")

        lab = build_lab(Path(tmp) / "i2", "mirror-archive-tcp")
        summary = json.loads((lab / "artifacts/archive.json").read_text())
        long_record = next(row for row in summary["records"]
                           if row["original_len"] == 200)
        long_record["truncated"] = False
        write_json(lab / "artifacts/archive.json", summary)
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_completeness_truthful"]["result"], "FAIL",
                  "archive: a 200-byte record hiding source truncation is a failure")

        lab = build_lab(Path(tmp) / "i3", "mirror-archive-tcp")
        summary = json.loads((lab / "artifacts/archive.json").read_text())
        short_record = next(row for row in summary["records"]
                            if row["original_len"] == 127)
        short_record["completeness"] = "partial"
        write_json(lab / "artifacts/archive.json", summary)
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_completeness_truthful"]["result"], "FAIL",
                  "archive: a clean 127-byte record coerced to partial is a failure")

        # Disable did not stop writes.
        lab = build_lab(Path(tmp) / "j", "mirror-archive-tcp")
        write_json(lab / "artifacts/archive-counts.json",
                   {"drain_seconds": 2.0, "quiet_seconds": 2.5,
                    "before": {"record_count": 12, "total_bytes": 4096},
                    "after": {"record_count": 13, "total_bytes": 4200}})
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_disable_stops_new_copies"]["result"], "FAIL",
                  "archive: growth after disable is a failure")

        # Disable did not advance the global revision.
        lab = build_lab(Path(tmp) / "j2", "mirror-archive-tcp")
        write_json(lab / "artifacts/status-disabled-2.json",
                   {"desired_revision": 2, "applied_revision": 2,
                    "has_enabled_policy": False, "policies": [], "destinations": []})
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_disable_stops_new_copies"]["result"], "FAIL",
                  "archive: disable that did not advance is a failure")

        # Records beyond the policy's own retention budget.
        lab = build_lab(Path(tmp) / "s", "mirror-archive-udp")
        row = json.loads((lab / "artifacts/policy-create.json").read_text())
        row["limits"]["retention_records"] = 4
        write_json(lab / "artifacts/policy-create.json", row)
        status = json.loads((lab / "artifacts/status-disabled.json").read_text())
        status["policies"][0]["limits"]["retention_records"] = 4
        write_json(lab / "artifacts/status-disabled.json", status)
        result, _ = run_verify(lab, "mirror-archive-udp")
        expect_eq(result["gates"]["mirror_archive_records_parse"]["result"], "FAIL",
                  "archive: more records than the policy budget is a failure")

        # Guard restarted (new pid / start time / netns).
        lab = build_lab(Path(tmp) / "k", "mirror-archive-tcp")
        pid = json.loads((lab / "artifacts/guard-pid.json").read_text())
        pid["after"] = {**pid["after"], "pid": 4343, "start": "2000"}
        pid["identity_match"] = False
        write_json(lab / "artifacts/guard-pid.json", pid)
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_disable_stops_new_copies"]["result"], "FAIL",
                  "archive: a restarted Guard is a failure")

        # Guard died (not alive after disable).
        lab = build_lab(Path(tmp) / "k2", "mirror-archive-tcp")
        pid = json.loads((lab / "artifacts/guard-pid.json").read_text())
        pid["after"] = {**pid["after"], "alive": False}
        write_json(lab / "artifacts/guard-pid.json", pid)
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_disable_stops_new_copies"]["result"], "FAIL",
                  "archive: a dead Guard after disable is a failure")

        # Audit actor drift (the JWT subject, not the username).
        lab = build_lab(Path(tmp) / "l", "mirror-archive-tcp")
        foreign = "11111111-1111-4111-8111-111111111111"
        write_json(lab / "artifacts/audit.json",
                   {"actor_id": foreign, "count": 4,
                    "rows": [{"action": action, "actor_kind": "user",
                              "actor_id": foreign, "success": 1}
                             for action in verify.AUDIT_ACTIONS]})
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_actor_audited"]["result"], "FAIL",
                  "archive: foreign actor is a failure")

        # The username is not the actor id: a row keyed by the username must fail.
        lab = build_lab(Path(tmp) / "l2", "mirror-archive-tcp")
        write_json(lab / "artifacts/audit.json",
                   {"actor_id": USER, "count": 4,
                    "rows": [{"action": action, "actor_kind": "user",
                              "actor_id": USER, "success": 1}
                             for action in verify.AUDIT_ACTIONS]})
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_actor_audited"]["result"], "FAIL",
                  "archive: a username-keyed audit row is not the JWT actor")

        # A non-user actor kind is a failure.
        lab = build_lab(Path(tmp) / "l3", "mirror-archive-tcp")
        audit = json.loads((lab / "artifacts/audit.json").read_text())
        audit["rows"][0]["actor_kind"] = "system"
        write_json(lab / "artifacts/audit.json", audit)
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_actor_audited"]["result"], "FAIL",
                  "archive: a non-user actor kind is a failure")

        # Missing one audit action.
        lab = build_lab(Path(tmp) / "m", "mirror-archive-tcp")
        write_json(lab / "artifacts/audit.json",
                   {"actor_id": ACTOR_ID, "count": 3,
                    "rows": [{"action": action, "actor_kind": "user",
                              "actor_id": ACTOR_ID, "success": 1}
                             for action in verify.AUDIT_ACTIONS[:3]]})
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_actor_audited"]["result"], "FAIL",
                  "archive: missing disable audit is a failure")

        # An out-of-scope record.
        lab = build_lab(Path(tmp) / "n", "mirror-archive-tcp")
        summary = json.loads((lab / "artifacts/archive.json").read_text())
        summary["records"].append(
            {"service_id": "guard-tcp", "transport": "tcp", "local_port": OUT_OF_SCOPE_PORT,
             "direction": "client_to_server", "original_len": 16,
             "payload_included": False, "captured_len": 0,
             "redaction": "metadata_only", "completeness": "partial",
             "instance_id": INSTANCE, "policy_id": "pol-1"})
        write_json(lab / "artifacts/archive.json", summary)
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_no_out_of_scope_records"]["result"], "FAIL",
                  "archive: out-of-scope record is a failure")

        # Binary / length-matrix records missing.
        lab = build_lab(Path(tmp) / "o", "mirror-archive-tcp")
        summary = json.loads((lab / "artifacts/archive.json").read_text())
        summary["records"] = [row for row in summary["records"]
                              if not (row["transport"] == "tcp" and row["original_len"] == 200)]
        write_json(lab / "artifacts/archive.json", summary)
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_binary_tcp_record"]["result"], "FAIL",
                  "archive: missing binary record is a failure")
        expect_eq(result["gates"]["mirror_tcp_length_matrix"]["result"], "FAIL",
                  "archive: missing 200-byte matrix row is a failure")

        # Binary exchange not proven: the fixture's binary row is absent.
        lab = build_lab(Path(tmp) / "o2", "mirror-archive-tcp")
        rows = [row for row in (lab / "fixture/client-on.jsonl").read_text().splitlines()
                if row.strip()]
        kept = [row for row in rows if '"binary": true' not in row]
        (lab / "fixture/client-on.jsonl").write_text("\n".join(kept) + "\n")
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_binary_tcp_record"]["result"], "FAIL",
                  "archive: a 200-byte record alone does not prove the binary exchange")

        # Zero-length UDP record missing.
        lab = build_lab(Path(tmp) / "p", "mirror-archive-udp")
        summary = json.loads((lab / "artifacts/archive.json").read_text())
        summary["records"] = [row for row in summary["records"]
                              if not (row["transport"] == "udp" and row["original_len"] == 0)]
        write_json(lab / "artifacts/archive.json", summary)
        result, _ = run_verify(lab, "mirror-archive-udp")
        expect_eq(result["gates"]["mirror_zero_length_udp_record"]["result"], "FAIL",
                  "udp: missing empty datagram record is a failure")
        expect_eq(result["gates"]["mirror_udp_length_matrix"]["result"], "FAIL",
                  "udp: missing 0-byte matrix row is a failure")

        # Host drift.
        lab = build_lab(Path(tmp) / "q", "mirror-archive-tcp")
        compare = json.loads((lab / "artifacts/host-compare.json").read_text())
        compare["routes"] = False
        write_json(lab / "artifacts/host-compare.json", compare)
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_host_unchanged"]["result"], "FAIL",
                  "archive: host route drift is a failure")

        # An unavailable tool is NOT RUN, never FAIL.
        lab = build_lab(Path(tmp) / "q2", "mirror-archive-tcp")
        compare = json.loads((lab / "artifacts/host-compare.json").read_text())
        compare["nft"] = None
        write_json(lab / "artifacts/host-compare.json", compare)
        result, code = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_host_unchanged"]["result"], "NOT RUN",
                  "archive: an unavailable host tool is NOT RUN")
        expect_eq(result["gates"]["host_nft_unchanged"]["result"], "NOT RUN",
                  "archive: the per-item gate is NOT RUN")
        expect_eq(code, 3, "archive: NOT RUN exits 3")

        # Lab not removed.
        lab = build_lab(Path(tmp) / "r", "mirror-archive-tcp")
        write_json(lab / "artifacts/lab.json",
                   {"removed": False, "pgrep_empty": True,
                    "netns_matches_baseline": True, "marker_removed": True})
        result, _ = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_lab_removed"]["result"], "FAIL",
                  "archive: a kept lab is a failure")


def test_missing_actor_is_not_run() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp), "mirror-archive-tcp")
        (lab / "artifacts/actor.json").unlink()
        result, code = run_verify(lab, "mirror-archive-tcp")
        expect_eq(result["gates"]["mirror_actor_audited"]["result"], "NOT RUN",
                  "a missing actor identity is NOT RUN")
        expect_eq(code, 3, "a missing actor identity exits 3")


def test_status_append_refuses_duplicates() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp), "mirror-off")
        status = lab / "status.tsv"
        status.write_text("phase\tgate\tresult\treason\n"
                          "mirror-off\tmirror_no_engine\tPASS\tpre-existing\n",
                          encoding="utf-8")
        result, code = run_verify(lab, "mirror-off", status=status)
        expect_eq(code, 2, "the evaluator refuses to append a duplicate gate")
        expect(result.get("error", "").startswith("status already contains"),
               "the refusal names the duplicate gate", str(result)[:200])


def test_wrong_case_is_refused() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp), "mirror-archive-tcp")
        result, code = run_verify(lab, "mirror-archive-udp")
        expect_eq(code, 3, "a lab for another case is not evaluable")
        expect(all(gate["result"] != "PASS" for gate in result["gates"].values()),
               "a mismatched case never passes a gate")


def test_status_rows_are_written() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp), "mirror-off")
        status = lab / "status.tsv"
        result, code = run_verify(lab, "mirror-off", status=status)
        expect_eq(code, 0, "status run exits 0")
        lines = [line.split("\t") for line in status.read_text().splitlines() if line.strip()]
        expect_eq(lines[0], ["phase", "gate", "result", "reason"], "status header")
        rows = lines[1:]
        expect_eq(len(rows), len(verify.expected_gates("mirror-off")),
                  "one status row per gate")
        phases = {row[0] for row in rows}
        expect_eq(phases, {"mirror-off", "postflight"},
                  "rows carry the case phase and postflight")
        gates_json = lab / "artifacts/gates.json"
        expect(gates_json.is_file(), "gates.json written")
        payload = json.loads(gates_json.read_text())
        expect_eq(payload["case"], "mirror-off", "gates.json records the case")
        expect_eq(set(payload["gates"]), set(verify.expected_gates("mirror-off")),
                  "gates.json records every gate")


def test_contract_self_consistency() -> None:
    # Gates are unique inside a phase, and each case's contract is exactly its
    # own phase followed by postflight.
    for phase, gates in verify.GATES_BY_PHASE.items():
        seen: set[str] = set()
        for alternatives in gates:
            for name in alternatives:
                expect(name not in seen, f"{phase}: gate {name} is defined once")
                seen.add(name)
    for case in mc.ACCEPTANCE_CASES:
        expected = verify.expected_gates(case)
        flat: list[str] = []
        for phase in (case, "postflight"):
            for alternatives in verify.GATES_BY_PHASE[phase]:
                flat.extend(alternatives)
        expect_eq(expected, flat, f"{case}: contract is case phase plus postflight")
        expect_eq(len(expected), len(set(expected)), f"{case}: no duplicate gate")
    expect_eq(tuple(verify.AUDIT_ACTIONS), acceptance.AUDIT_ACTIONS,
              "audit actions match between evaluator and acceptance")


# ---------------------------------------------------------------------------
# Acceptance tests.
# ---------------------------------------------------------------------------

def green_status_files(root: Path) -> list[Path]:
    paths = []
    for case in mc.ACCEPTANCE_CASES:
        lab = build_lab(root, case)
        status = lab / "status.tsv"
        result, code = run_verify(lab, case, status=status)
        expect_eq(code, 0, f"{case}: green status produced")
        paths.append(status)
    return paths


def test_acceptance_green() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        paths = green_status_files(Path(tmp))
        gates, detail = acceptance.acceptance(paths, phase="archive")
        expect(all(gates.values()), "three green reports are accepted",
               json.dumps(detail)[:600])
        expect_eq(acceptance.exit_code(gates), 0, "green acceptance exits 0")


def test_acceptance_missing_report() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        paths = green_status_files(Path(tmp))
        gates, detail = acceptance.acceptance(paths[:2], phase="archive")
        expect(gates["all_cases_present"] is False, "two reports are not acceptance")
        expect_eq(acceptance.exit_code(gates), 3, "missing report exits 3")

        gates, _ = acceptance.acceptance([], phase="archive")
        expect_eq(acceptance.exit_code(gates), 3, "no report exits 3")


def test_acceptance_duplicate_gate() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        paths = green_status_files(Path(tmp))
        with paths[1].open("a", encoding="utf-8") as handle:
            handle.write("mirror-archive-tcp\tmirror_policy_enabled\tPASS\tduplicate\n")
        gates, detail = acceptance.acceptance(paths, phase="archive")
        expect(gates["required_gates_present"] is False, "duplicate gate is rejected")
        expect_eq(acceptance.exit_code(gates), 1, "duplicate gate exits 1")
        expect("recorded 2 times" in json.dumps(detail),
               "duplicate detail names the gate")


def test_acceptance_misphased_gate() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        paths = green_status_files(Path(tmp))
        text = paths[2].read_text().replace(
            "mirror-archive-udp\tmirror_policy_enabled\tPASS",
            "mirror-off\tmirror_policy_enabled\tPASS",
        )
        paths[2].write_text(text)
        gates, _ = acceptance.acceptance(paths, phase="archive")
        expect(gates["required_gates_present"] is False, "mis-phased gate is rejected")
        expect_eq(acceptance.exit_code(gates), 1, "mis-phased gate exits 1")


def test_acceptance_stray_phase() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        paths = green_status_files(Path(tmp))
        with paths[0].open("a", encoding="utf-8") as handle:
            handle.write("mirror\tmirror_off_on_metadata_archive_collector\tNOT RUN\tstub\n")
        gates, _ = acceptance.acceptance(paths, phase="archive")
        expect(gates["required_gates_present"] is False, "stray phase is rejected")
        expect_eq(acceptance.exit_code(gates), 1, "stray phase exits 1")


def test_acceptance_fail_and_notrun() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        paths = green_status_files(Path(tmp))
        text = paths[0].read_text().replace(
            "mirror-off\tmirror_no_engine\tPASS", "mirror-off\tmirror_no_engine\tFAIL")
        paths[0].write_text(text)
        gates, _ = acceptance.acceptance(paths, phase="archive")
        expect(gates["required_gates_pass"] is False, "FAIL row is rejected")
        expect_eq(acceptance.exit_code(gates), 1, "FAIL row exits 1")

    with tempfile.TemporaryDirectory() as tmp:
        paths = green_status_files(Path(tmp))
        text = paths[1].read_text().replace(
            "mirror-archive-tcp\tmirror_apply_acked\tPASS",
            "mirror-archive-tcp\tmirror_apply_acked\tNOT RUN")
        paths[1].write_text(text)
        gates, _ = acceptance.acceptance(paths, phase="archive")
        expect(gates["required_gates_pass"] is False, "NOT RUN row is rejected")
        expect_eq(acceptance.exit_code(gates), 3, "NOT RUN row exits 3")


def test_acceptance_case_identity() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        paths = green_status_files(Path(tmp))
        # Two reports claiming the same case.
        paths[2].write_text(paths[1].read_text())
        gates, _ = acceptance.acceptance(paths, phase="archive")
        expect(gates["no_duplicate_cases"] is False, "duplicate case is rejected")
        expect_eq(acceptance.exit_code(gates), 1, "duplicate case exits 1")

    with tempfile.TemporaryDirectory() as tmp:
        paths = green_status_files(Path(tmp))
        text = paths[0].read_text().replace(
            "case=mirror-off", "case=mirror-archive-udp")
        paths[0].write_text(text)
        gates, _ = acceptance.acceptance(paths, phase="archive")
        expect(gates["all_cases_present"] is False, "wrong case identity is rejected")


def test_acceptance_rejects_unknown_phase() -> None:
    try:
        acceptance.acceptance([], phase="collector")
    except ValueError:
        ok("unsupported acceptance phase is refused")
    else:
        bad("unsupported acceptance phase is refused")


def main() -> int:
    for name, function in sorted(globals().items()):
        if name.startswith("test_") and callable(function):
            try:
                function()
            except Exception as error:
                bad(name, f"raised {type(error).__name__}: {error}")
    print(f"checks={CHECKS} failures={FAILS}")
    if FAILS:
        print("RESULT: FAIL")
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

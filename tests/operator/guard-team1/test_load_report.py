#!/usr/bin/env python3
"""Pure tests for the `guard-load-only` report protocol (`load_report.py`).

No helper is built or executed, no BPF syscall is made, and no network or mount
is touched. Each case feeds a synthetic report and asserts the gate outcome.

Run: python3 tests/operator/guard-team1/test_load_report.py
"""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import load_report  # noqa: E402

OBJECT_SHA = "013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410"
PROGRAMS = ("guard_ingress", "guard_egress")

FAILS = 0


def ok(name: str) -> None:
    print(f"ok   {name}")


def bad(name: str, detail: str = "") -> None:
    global FAILS
    FAILS += 1
    print(f"FAIL {name}{(' — ' + detail) if detail else ''}")


def check(condition: bool, name: str, detail: str = "") -> None:
    if condition:
        ok(name)
    else:
        bad(name, detail)


def report(**overrides) -> dict:
    base = {
        "protocol": "guard-load-only/1",
        "object_sha256": OBJECT_SHA,
        "expected_sha256": OBJECT_SHA,
        "stage": "ok",
        "maps_created": 4,
        "programs": [
            {"name": "guard_ingress", "loaded": True, "error": None},
            {"name": "guard_egress", "loaded": True, "error": None},
        ],
        "attached": False,
        "pinned": False,
    }
    base.update(overrides)
    return base


def evaluate(payload, *, helper_rc=0, expected_sha=OBJECT_SHA):
    return load_report.evaluate(
        payload,
        object_sha256=OBJECT_SHA,
        expected_sha256=expected_sha,
        helper_rc=helper_rc,
    )


def test_success_is_non_vacuous() -> None:
    gates, detail = evaluate(report())
    check(gates.get("load_report_protocol") == "PASS", "success: protocol accepted")
    check(gates.get("load_only_contract") == "PASS", "success: no attach/pin")
    check(
        gates.get("loader_opens_both_programs") == "PASS",
        "success: loader opened the object and created maps",
    )
    check(
        gates.get("verifier_accepts_both_programs") == "PASS",
        "success: both programs actually loaded",
    )
    check(detail.get("programs_loaded") == 2, "success: two programs counted")
    check(detail.get("maps_created") == 4, "success: four maps counted")


def test_protocol_is_required() -> None:
    gates, _ = evaluate(report(protocol="something-else/9"))
    check(
        gates.get("load_report_protocol") == "FAIL",
        "protocol: a foreign protocol is rejected",
    )
    check(
        gates.get("verifier_accepts_both_programs") == "NOT RUN",
        "protocol: no verifier claim without a valid report",
    )

    gates, _ = evaluate(report(protocol=None))
    check(gates.get("load_report_protocol") == "FAIL", "protocol: a missing protocol is rejected")


def test_unparseable_report_is_not_run() -> None:
    gates, detail = evaluate("{not json")
    check(
        gates.get("load_report_protocol") == "NOT RUN",
        "parse: unparseable output is NOT RUN",
    )
    check(
        gates.get("verifier_accepts_both_programs") == "NOT RUN",
        "parse: unparseable output makes no verifier claim",
    )
    check(detail.get("stage") == "unparseable", "parse: stage is reported")


def test_object_sha_mismatch_blocks_load() -> None:
    gates, _ = evaluate(
        report(stage="sha_mismatch", object_sha256="0" * 64, maps_created=0, programs=[])
    )
    check(
        gates.get("loader_opens_both_programs") == "FAIL",
        "sha: a mismatch fails the loader gate",
    )
    check(
        gates.get("verifier_accepts_both_programs") == "NOT RUN",
        "sha: a mismatch never claims a verifier result",
    )


def test_object_load_stage() -> None:
    for stage in ("object_load", "map_create"):
        gates, detail = evaluate(report(stage=stage, maps_created=0, programs=[]))
        check(
            gates.get("loader_opens_both_programs") == "FAIL",
            f"stage {stage}: loader gate fails",
        )
        check(
            gates.get("verifier_accepts_both_programs") == "NOT RUN",
            f"stage {stage}: verifier is NOT RUN",
        )
        check(detail.get("stage") == stage, f"stage {stage}: reported verbatim")


def test_program_load_failure() -> None:
    gates, detail = evaluate(
        report(
            stage="program_load",
            programs=[
                {"name": "guard_ingress", "loaded": True, "error": None},
                {"name": "guard_egress", "loaded": False, "error": "verifier log: R2 invalid"},
            ],
        )
    )
    check(
        gates.get("loader_opens_both_programs") == "PASS",
        "program_load: maps were created, so the loader gate passes",
    )
    check(
        gates.get("verifier_accepts_both_programs") == "FAIL",
        "program_load: a real verifier failure fails the verifier gate",
    )
    check(detail.get("programs_loaded") == 1, "program_load: one of two loaded")


def test_missing_program_is_not_a_verifier_result() -> None:
    # Real helper shape: the required-program presence check runs BEFORE map
    # creation, so a pre-load `program_missing` reports maps_created=0.
    gates, _ = evaluate(report(stage="program_missing", maps_created=0, programs=[]))
    check(
        gates.get("loader_opens_both_programs") == "FAIL",
        "program_missing (pre-load): no maps were created, so the loader gate fails",
    )
    check(
        gates.get("verifier_accepts_both_programs") == "NOT RUN",
        "program_missing (pre-load): no verifier result is claimed",
    )
    # A post-load `program_type` failure happens after map creation.
    gates, _ = evaluate(report(stage="program_type", maps_created=4, programs=[]))
    check(
        gates.get("loader_opens_both_programs") == "PASS",
        "program_type (post-load): maps were created",
    )
    check(
        gates.get("verifier_accepts_both_programs") == "NOT RUN",
        "program_type (post-load): no verifier result is claimed",
    )


def test_attach_or_pin_violates_the_contract() -> None:
    for field in ("attached", "pinned"):
        gates, _ = evaluate(report(**{field: True}))
        check(
            gates.get("load_only_contract") == "FAIL",
            f"contract: {field}=true is a failure",
        )
        check(
            gates.get("verifier_accepts_both_programs") == "NOT RUN",
            f"contract: {field}=true makes no verifier claim",
        )


def test_helper_rc_must_agree_with_success() -> None:
    gates, _ = evaluate(report(), helper_rc=1)
    check(
        gates.get("load_report_protocol") == "FAIL",
        "rc: a non-zero helper exit contradicts a success report",
    )


def test_expected_sha_must_match_the_pin() -> None:
    gates, _ = evaluate(report(), expected_sha="1" * 64)
    check(
        gates.get("load_report_protocol") == "FAIL",
        "sha: a report for a different pin is rejected",
    )


def test_maps_count_is_non_vacuous() -> None:
    gates, _ = evaluate(report(maps_created=0))
    check(
        gates.get("loader_opens_both_programs") == "FAIL",
        "maps: zero maps cannot be a successful object load",
    )


def test_cli_renders_unparseable_report() -> None:
    """The driver consumes the CLI TSV, so it must never crash on a bad report."""
    import contextlib
    import io
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "report.json"
        path.write_text("", encoding="utf-8")
        args = type(
            "Args",
            (),
            {
                "report": str(path),
                "object_sha": OBJECT_SHA,
                "expected_sha": OBJECT_SHA,
                "helper_rc": 2,
            },
        )()
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            rc = load_report._evaluate_command(args)
        text = buffer.getvalue()
        check(rc == 0, "cli: an empty report is handled without crashing")
        check(
            "load_report_protocol\tNOT RUN" in text,
            "cli: an empty report yields NOT RUN",
        )
        check(
            "verifier_accepts_both_programs\tNOT RUN" in text,
            "cli: an empty report makes no verifier claim",
        )


def test_program_names_are_exact() -> None:
    gates, _ = evaluate(
        report(
            programs=[
                {"name": "guard_ingress", "loaded": True, "error": None},
                {"name": "not_guard_egress", "loaded": True, "error": None},
            ]
        )
    )
    check(
        gates.get("verifier_accepts_both_programs") == "FAIL",
        "names: both exact program names are required",
    )


def test_arch_reader() -> None:
    def elf(machine: int) -> bytes:
        header = bytearray(64)
        header[0:4] = b"\x7fELF"
        header[4] = 2  # ELFCLASS64
        header[5] = 1  # little endian
        struct.pack_into("<H", header, 0x12, machine)
        return bytes(header)

    check(load_report.elf_arch(elf(62)) == "x86_64", "arch: EM_X86_64 is x86_64")
    check(load_report.elf_arch(elf(183)) == "aarch64", "arch: EM_AARCH64 is aarch64")
    check(load_report.elf_arch(elf(247)) == "bpf", "arch: EM_BPF is bpf")
    check(load_report.elf_arch(b"not an elf") == "unknown", "arch: non-ELF is unknown")


def test_max_glibc_reader() -> None:
    blob = b"\x00GLIBC_2.34\x00GLIBC_2.39\x00GLIBC_2.2.5\x00GLIBC_2.4\x00"
    check(load_report.max_glibc_requirement(blob) == (2, 39), "glibc: max version is 2.39")
    check(load_report.max_glibc_requirement(b"no versions here") is None, "glibc: none found")
    check(
        load_report.glibc_at_least((2, 39), "glibc 2.39"),
        "glibc: 2.39 satisfies a 2.39 requirement",
    )
    check(
        not load_report.glibc_at_least((2, 39), "glibc 2.35"),
        "glibc: 2.35 does not satisfy a 2.39 requirement",
    )
    check(
        not load_report.glibc_at_least((2, 39), "unavailable"),
        "glibc: an unreadable host version is not a pass",
    )


FIXTURE_OBJECT_SHA = "a1100e3aa721c0399b569ce96f3d628c1d8dd01af2b0113fbac7ab8ec97397e5"
FIXTURE_EXPECTED = {
    "sha-mismatch": OBJECT_SHA,
}
FIXTURE_GATES = {
    "ok": ("PASS", "PASS"),
    "object-load": ("FAIL", "NOT RUN"),
    "map-create": ("FAIL", "NOT RUN"),
    "program-load": ("PASS", "FAIL"),
    "program-missing": ("FAIL", "NOT RUN"),
    "sha-mismatch": ("FAIL", "NOT RUN"),
}


def fixture_dir() -> Path | None:
    """Real helper fixtures, when the artifact is present (not required)."""
    import os

    candidate = os.environ.get(
        "GUARD_LOAD_FIXTURES",
        str(
            Path.home()
            / ".guard-build/artifact/capture-fixes-20261205/guard-load-only/fixtures"
        ),
    )
    path = Path(candidate)
    return path if path.is_dir() else None


def test_real_helper_fixtures() -> None:
    """Evaluate the helper's actual emitted reports, when they are available.

    Skipped (not failed) on a machine without the artifact, so the committed
    suite stays hermetic. This is the C6 confirmation the operator can re-run.
    """
    directory = fixture_dir()
    if directory is None:
        print("skip real-helper fixtures (artifact not present)")
        return
    for name, (loader_want, verifier_want) in FIXTURE_GATES.items():
        path = directory / f"report-{name}.json"
        if not path.is_file():
            bad(f"fixtures: {path.name} is missing")
            continue
        payload = path.read_text(encoding="utf-8")
        expected = FIXTURE_EXPECTED.get(name, FIXTURE_OBJECT_SHA)
        gates, detail = load_report.evaluate(
            payload,
            object_sha256=FIXTURE_OBJECT_SHA,
            expected_sha256=expected,
            helper_rc=0 if name == "ok" else 1,
        )
        check(
            gates.get("load_report_protocol") == "PASS",
            f"fixtures {name}: protocol accepted",
        )
        check(
            gates.get("loader_opens_both_programs") == loader_want,
            f"fixtures {name}: loader gate {loader_want}",
            str(gates.get("loader_opens_both_programs")),
        )
        check(
            gates.get("verifier_accepts_both_programs") == verifier_want,
            f"fixtures {name}: verifier gate {verifier_want}",
            str(gates.get("verifier_accepts_both_programs")),
        )
        if name == "ok":
            check(detail.get("programs_loaded") == 2, "fixtures ok: both programs loaded")
            check(detail.get("maps_created") == 4, "fixtures ok: four maps created")


def main() -> int:
    tests = [
        test_success_is_non_vacuous,
        test_protocol_is_required,
        test_unparseable_report_is_not_run,
        test_object_sha_mismatch_blocks_load,
        test_object_load_stage,
        test_program_load_failure,
        test_missing_program_is_not_a_verifier_result,
        test_attach_or_pin_violates_the_contract,
        test_helper_rc_must_agree_with_success,
        test_expected_sha_must_match_the_pin,
        test_maps_count_is_non_vacuous,
        test_cli_renders_unparseable_report,
        test_program_names_are_exact,
        test_arch_reader,
        test_max_glibc_reader,
        test_real_helper_fixtures,
    ]
    for test in tests:
        test()
    if FAILS:
        print(f"load-report tests: {FAILS} failed")
        return 1
    print(f"load-report tests: {len(tests)} passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

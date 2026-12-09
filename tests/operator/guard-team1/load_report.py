#!/usr/bin/env python3
"""`guard-load-only` report protocol — strict parser and pure gate evaluator.

The load-only gate runs a **test-only** helper that uses the *same* Aya 0.16
loader the product uses (`Ebpf::load` + `SchedClassifier::load`), because the
approved kernel object carries legacy `maps` definitions that libbpf v1.0+
refuses to open (`docs/guard-loader-compatibility.md`). `bpftool` is no longer
part of the load gate.

The helper is written by the integration owner. This module defines the report
the driver consumes, and evaluates it without ever executing the helper:

    {
      "protocol": "guard-load-only/1",
      "object_sha256": "<64 hex>",
      "expected_sha256": "<64 hex>",
      "stage": "ok" | "sha_mismatch" | "object_load" | "map_create"
               | "program_missing" | "program_type" | "program_load" | "internal",
      "maps_created": <int>,
      "programs": [
        {"name": "guard_ingress", "loaded": true|false, "error": null|"..."},
        {"name": "guard_egress",  "loaded": true|false, "error": null|"..."}
      ],
      "attached": false,
      "pinned": false
    }

`stage` is the typed failure point, so a userspace object/map failure is never
reported as a kernel-verifier verdict. The report is treated as **untrusted**:
a foreign/missing protocol, a pin mismatch, a zero map count, or a helper exit
status that contradicts the report fails closed.

NOTE (coordination): the exact key names are the proposed contract in
`docs/guard-loader-compatibility.md` §5b and are **pending confirmation against
the helper's source** when it lands. If the helper emits different keys, the
strict parser fails closed (`NOT RUN`/`FAIL`) and this module is reconciled from
the helper source — it never guesses a pass.

Subcommands:
  evaluate  --report F --object-sha S --expected-sha S --helper-rc N
            -> TSV lines "gate<TAB>result<TAB>reason"
  arch      --path F   -> x86_64|aarch64|bpf|unknown
  max-glibc --path F   -> "2.34"|"none"

Run: python3 tests/operator/guard-team1/load_report.py --help
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

PROTOCOL = "guard-load-only/1"
REQUIRED_PROGRAMS = ("guard_ingress", "guard_egress")

# Typed stages the helper may report.
STAGES = {
    "ok",
    "sha_mismatch",
    "object_load",
    "map_create",
    "program_missing",
    "program_type",
    "program_load",
    "internal",
}

EM_MACHINES = {62: "x86_64", 183: "aarch64", 247: "bpf"}

PASS = "PASS"
FAIL = "FAIL"
NOT_RUN = "NOT RUN"


def _hex(value) -> str:
    return value.lower() if isinstance(value, str) else ""


def elf_arch(data: bytes) -> str:
    """Static ELF machine name; never executes the file."""
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return "unknown"
    if data[4] != 2 or data[5] != 1:  # ELFCLASS64, little endian only
        return "unknown"
    machine = struct.unpack_from("<H", data, 0x12)[0]
    return EM_MACHINES.get(machine, "unknown")


def max_glibc_requirement(data: bytes) -> tuple[int, int] | None:
    """Highest `GLIBC_x.y` version string in the binary, or None.

    This is a static string scan of the dynamic symbol version table. It is a
    compatibility screen, not a substitute for the loader itself.
    """
    best: tuple[int, int] | None = None
    marker = b"GLIBC_"
    index = data.find(marker)
    while index >= 0:
        end = index + len(marker)
        digits = b""
        while end < len(data) and (data[end:end + 1].isdigit() or data[end:end + 1] == b"."):
            digits += data[end:end + 1]
            end += 1
        text = digits.decode("ascii", "ignore")
        parts = [part for part in text.split(".") if part.isdigit()]
        if len(parts) >= 2:
            candidate = (int(parts[0]), int(parts[1]))
            if best is None or candidate > best:
                best = candidate
        index = data.find(marker, index + len(marker))
    return best


def parse_host_glibc(raw: str) -> tuple[int, int] | None:
    parts = raw.split()
    if len(parts) < 2:
        return None
    version = parts[-1].split(".")
    if len(version) < 2 or not all(p.isdigit() for p in version[:2]):
        return None
    return (int(version[0]), int(version[1]))


def glibc_at_least(required: tuple[int, int], raw: str) -> bool:
    host = parse_host_glibc(raw)
    return host is not None and host >= required


def _programs(payload: dict) -> dict[str, bool]:
    loaded: dict[str, bool] = {}
    entries = payload.get("programs")
    if not isinstance(entries, list):
        return loaded
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        if isinstance(name, str):
            loaded[name] = entry.get("loaded") is True
    return loaded


def evaluate(
    payload,
    *,
    object_sha256: str,
    expected_sha256: str,
    helper_rc: int,
) -> tuple[dict[str, str], dict]:
    """Pure gate evaluation. Returns (gates, detail)."""
    detail: dict = {"stage": "unparseable", "helper_rc": helper_rc}

    if isinstance(payload, (str, bytes)):
        try:
            payload = json.loads(payload)
        except (ValueError, TypeError):
            return (
                {
                    "load_report_protocol": NOT_RUN,
                    "load_only_contract": NOT_RUN,
                    "loader_opens_both_programs": NOT_RUN,
                    "verifier_accepts_both_programs": NOT_RUN,
                },
                detail,
            )
    if not isinstance(payload, dict):
        return (
            {
                "load_report_protocol": NOT_RUN,
                "load_only_contract": NOT_RUN,
                "loader_opens_both_programs": NOT_RUN,
                "verifier_accepts_both_programs": NOT_RUN,
            },
            detail,
        )

    stage = payload.get("stage")
    detail["stage"] = stage if isinstance(stage, str) else "missing"
    maps_created = payload.get("maps_created")
    detail["maps_created"] = maps_created if isinstance(maps_created, int) else 0
    programs = _programs(payload)
    detail["programs_loaded"] = sum(1 for loaded in programs.values() if loaded)

    # --- protocol / pin identity -------------------------------------------
    protocol_ok = payload.get("protocol") == PROTOCOL
    pin_ok = _hex(payload.get("expected_sha256")) == _hex(expected_sha256)
    reported_object = _hex(payload.get("object_sha256"))
    object_ok = reported_object == _hex(object_sha256)
    stage_known = isinstance(stage, str) and stage in STAGES

    # A non-zero helper exit must not accompany a success report.
    rc_consistent = not (helper_rc != 0 and stage == "ok")
    # The report may not name an object different from the one that was hashed,
    # except when it is explicitly reporting the mismatch.
    object_consistent = object_ok or stage == "sha_mismatch"

    gates: dict[str, str] = {}
    if not (protocol_ok and pin_ok and stage_known and rc_consistent and object_consistent):
        gates["load_report_protocol"] = FAIL
        gates["load_only_contract"] = NOT_RUN
        gates["loader_opens_both_programs"] = NOT_RUN
        gates["verifier_accepts_both_programs"] = NOT_RUN
        return gates, detail
    gates["load_report_protocol"] = PASS

    # --- no attach, no pin -------------------------------------------------
    attached = payload.get("attached")
    pinned = payload.get("pinned")
    if attached is False and pinned is False:
        gates["load_only_contract"] = PASS
    else:
        gates["load_only_contract"] = FAIL
        gates["loader_opens_both_programs"] = NOT_RUN
        gates["verifier_accepts_both_programs"] = NOT_RUN
        return gates, detail

    # --- loader: the Aya object/map load actually happened -----------------
    maps_ok = isinstance(maps_created, int) and maps_created >= 1
    if stage in {"sha_mismatch", "object_load", "map_create"}:
        gates["loader_opens_both_programs"] = FAIL
        gates["verifier_accepts_both_programs"] = NOT_RUN
        return gates, detail
    if stage in {"ok", "program_load", "program_missing", "program_type"}:
        gates["loader_opens_both_programs"] = PASS if maps_ok else FAIL
    else:  # internal / anything unexpected
        gates["loader_opens_both_programs"] = FAIL
        gates["verifier_accepts_both_programs"] = NOT_RUN
        return gates, detail

    # --- verifier: both programs actually loaded ---------------------------
    if stage == "ok" and helper_rc == 0 and gates["loader_opens_both_programs"] == PASS:
        both = all(programs.get(name) is True for name in REQUIRED_PROGRAMS)
        gates["verifier_accepts_both_programs"] = PASS if both else FAIL
    elif stage == "program_load":
        gates["verifier_accepts_both_programs"] = FAIL
    else:
        gates["verifier_accepts_both_programs"] = NOT_RUN
    return gates, detail


def _evaluate_command(args: argparse.Namespace) -> int:
    path = Path(args.report)
    try:
        payload = path.read_text(encoding="utf-8")
    except OSError:
        payload = ""
    gates, detail = evaluate(
        payload,
        object_sha256=args.object_sha,
        expected_sha256=args.expected_sha,
        helper_rc=args.helper_rc,
    )
    # An unparseable report has no maps/programs fields: the reason must still
    # render, because the driver reads this TSV and must fail closed, not crash.
    reasons = {
        "load_report_protocol": f"protocol={PROTOCOL} stage={detail.get('stage', 'unparseable')}",
        "load_only_contract": "attached=false pinned=false",
        "loader_opens_both_programs": f"aya maps_created={detail.get('maps_created', 0)}",
        "verifier_accepts_both_programs": f"programs_loaded={detail.get('programs_loaded', 0)}/2",
    }
    for gate in (
        "load_report_protocol",
        "load_only_contract",
        "loader_opens_both_programs",
        "verifier_accepts_both_programs",
    ):
        print(f"{gate}\t{gates[gate]}\t{reasons[gate]}")
    print(f"#stage\t{detail.get('stage', 'unparseable')}\thelper_rc={detail.get('helper_rc', -1)}")
    return 0


def _arch_command(args: argparse.Namespace) -> int:
    try:
        data = Path(args.path).read_bytes()
    except OSError:
        print("unknown")
        return 1
    print(elf_arch(data))
    return 0


def _glibc_check_command(args: argparse.Namespace) -> int:
    if args.required == "none":
        print("ok")
        return 0
    try:
        required = tuple(int(part) for part in args.required.split(".")[:2])
    except ValueError:
        print("fail")
        return 1
    if len(required) != 2:
        print("fail")
        return 1
    print("ok" if glibc_at_least(required, args.host) else "fail")
    return 0


def _max_glibc_command(args: argparse.Namespace) -> int:
    try:
        data = Path(args.path).read_bytes()
    except OSError:
        print("none")
        return 1
    required = max_glibc_requirement(data)
    print(f"{required[0]}.{required[1]}" if required else "none")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    ev = sub.add_parser("evaluate", help="evaluate a helper report")
    ev.add_argument("--report", required=True)
    ev.add_argument("--object-sha", required=True)
    ev.add_argument("--expected-sha", required=True)
    ev.add_argument("--helper-rc", type=int, required=True)
    ev.set_defaults(func=_evaluate_command)

    ar = sub.add_parser("arch", help="print the ELF machine name")
    ar.add_argument("--path", required=True)
    ar.set_defaults(func=_arch_command)

    mg = sub.add_parser("max-glibc", help="print the highest GLIBC_x.y string")
    mg.add_argument("--path", required=True)
    mg.set_defaults(func=_max_glibc_command)

    gc = sub.add_parser("glibc-check", help="compare a requirement with the host")
    gc.add_argument("--required", required=True)
    gc.add_argument("--host", required=True)
    gc.set_defaults(func=_glibc_check_command)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

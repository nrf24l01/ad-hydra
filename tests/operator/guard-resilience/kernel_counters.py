#!/usr/bin/env python3
"""Read-only Guard ``COUNTERS`` sampler for the kernel-ring case (SAT-2).

The Guard's kernel counters are a per-CPU ``percpu_array`` named ``COUNTERS``
with exactly 8 u64 slots (``crates/hydra-ebpf-common/src/lib.rs``). Slot 5 is
``COUNTER_RESERVE_FAILED``. This module only reads that map through
``bpftool``; it never loads, attaches, pins, updates or deletes anything.

Ownership, not name matching: a global map that merely shares the name
``COUNTERS`` is not accepted. The sampler resolves the Guard programs
(``guard_ingress``/``guard_egress``) and only considers a ``COUNTERS`` map whose
id appears in their ``map_ids``. The map shape is pinned (``percpu_array``,
``max_entries == 8``, ``bytes_value == 8``) so a definition drift is a hard
refusal, not a silent wrong slot.

A bad parse is a non-zero failure, never a quiet zero: the caller must be able
to distinguish "reserve_failed stayed 0" (a real measurement) from "the dump was
unreadable" (NOT RUN).
"""

from __future__ import annotations

import argparse
import json
import signal
import subprocess
import sys
import time
from pathlib import Path

COUNTER_NAMES = [
    "packets_seen",
    "scope_matched",
    "scope_miss",
    "unsupported_shape",
    "config_invalid",
    "reserve_failed",
    "preview_truncated",
    "payload_read_failed",
]
COUNTER_SLOTS = 8
COUNTER_RESERVE_FAILED = 5
GUARD_PROGRAM_NAMES = ("guard_ingress", "guard_egress")


class CounterParseError(ValueError):
    """A bpftool dump was malformed; this is a hard, non-zero failure."""


def decode_value(value) -> int:
    """Decode one per-CPU u64 value (little-endian byte list or integer)."""
    if isinstance(value, dict):
        return decode_value(value.get("value"))
    if isinstance(value, list):
        total = 0
        for index, item in enumerate(value):
            if isinstance(item, str):
                total |= int(item, 16) << (8 * index)
            elif isinstance(item, bool):
                raise CounterParseError("boolean byte in a per-CPU value")
            elif isinstance(item, int):
                total |= item << (8 * index)
            else:
                raise CounterParseError(f"unexpected per-CPU byte: {item!r}")
        return total
    if isinstance(value, str):
        return int(value, 16)
    if isinstance(value, bool):
        raise CounterParseError("boolean value is not a counter")
    if isinstance(value, int):
        return value
    raise CounterParseError(f"unexpected counter value: {value!r}")


def _entry_slot_total(entry: dict) -> int:
    values = entry.get("values", entry.get("value"))
    if values is None:
        raise CounterParseError("map entry has no values")
    if isinstance(values, list) and values and isinstance(values[0], list):
        return sum(decode_value(per_cpu) for per_cpu in values)
    return decode_value(values)


def parse_map_dump(dump) -> list[int]:
    """Parse a ``bpftool -j map dump`` result into 8 per-slot sums.

    Raises ``CounterParseError`` for a non-list, a missing key, a duplicate key
    or an incomplete 0..7 slot set. Never returns a partial list.
    """
    if not isinstance(dump, list) or not dump:
        raise CounterParseError("map dump is not a non-empty list")
    slots: dict[int, int] = {}
    for entry in dump:
        if not isinstance(entry, dict) or "key" not in entry:
            raise CounterParseError(f"malformed map entry: {entry!r}")
        key = decode_value(entry["key"])
        if key in slots:
            raise CounterParseError(f"duplicate slot key {key}")
        slots[key] = _entry_slot_total(entry)
    missing = [key for key in range(COUNTER_SLOTS) if key not in slots]
    if missing:
        raise CounterParseError(f"map dump is missing slots {missing}")
    extra = sorted(key for key in slots if key not in range(COUNTER_SLOTS))
    if extra:
        raise CounterParseError(f"map dump has unexpected slots {extra}")
    return [slots[key] for key in range(COUNTER_SLOTS)]


def select_counter_map(
    maps, *, guard_map_ids: set[str], baseline_ids: set[str] | None = None
) -> str | None:
    """Choose the Guard-owned COUNTERS map, or None.

    ``guard_map_ids`` is the union of the ``map_ids`` of the Guard programs.
    A same-name map outside that set is refused. The shape is pinned.
    """
    del baseline_ids  # kept for call compatibility; ownership is the selector
    if not isinstance(maps, list):
        return None
    owned = {str(value) for value in guard_map_ids}
    for entry in maps:
        if not isinstance(entry, dict):
            continue
        if entry.get("name") != "COUNTERS":
            continue
        map_id = str(entry.get("id"))
        if map_id not in owned:
            continue
        if "percpu_array" not in str(entry.get("type", "")):
            continue
        if int(entry.get("max_entries") or 0) != COUNTER_SLOTS:
            continue
        if int(entry.get("bytes_value") or 0) != 8:
            continue
        return map_id
    return None


def _bpftool_json(*args: str):
    try:
        completed = subprocess.run(
            ["bpftool", "-j", *args], capture_output=True, text=True, timeout=10
        )
    except Exception:  # noqa: BLE001 - bpftool absent or failed
        return None
    if completed.returncode != 0 or not completed.stdout.strip():
        return None
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError:
        return None


def guard_map_ids_from_programs(programs) -> set[str]:
    """Union of ``map_ids`` for the Guard programs; empty when absent."""
    ids: set[str] = set()
    if not isinstance(programs, list):
        return ids
    for program in programs:
        if not isinstance(program, dict):
            continue
        if program.get("name") not in GUARD_PROGRAM_NAMES:
            continue
        for value in program.get("map_ids") or []:
            ids.add(str(value))
    return ids


def read_slots(map_id: str) -> list[int] | None:
    """Read all 8 slots once; None when the read failed."""
    dump = _bpftool_json("map", "dump", "id", str(map_id))
    if dump is not None:
        try:
            return parse_map_dump(dump)
        except CounterParseError:
            return None
    return None


def sample_once(guard_pid: str | None = None) -> dict:
    """One read-only sample. ``available`` is false when no owned map is found."""
    programs = _bpftool_json("prog", "show")
    guard_map_ids = guard_map_ids_from_programs(programs)
    maps = _bpftool_json("map", "show")
    map_id = select_counter_map(maps or [], guard_map_ids=guard_map_ids)
    if map_id is None:
        return {
            "available": False,
            "reason": "no Guard-owned COUNTERS map (percpu_array, 8x8) found",
            "guard_pid": guard_pid,
            "guard_map_ids": sorted(guard_map_ids),
        }
    slots = read_slots(map_id)
    if slots is None:
        return {
            "available": False,
            "reason": f"COUNTERS map {map_id} could not be read",
            "map_id": map_id,
            "guard_pid": guard_pid,
        }
    return {
        "available": True,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "map_id": map_id,
        "guard_pid": guard_pid,
        "slots": dict(zip(COUNTER_NAMES, slots)),
        "reserve_failed": slots[COUNTER_RESERVE_FAILED],
    }


def run_sample(args: argparse.Namespace) -> int:
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    stop = {"stop": False}

    def _stop(_signum, _frame):
        stop["stop"] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    start = time.monotonic()
    first: dict | None = None
    samples = 0
    available = False
    with out.open("w", encoding="utf-8") as handle:
        while not stop["stop"] and (time.monotonic() - start) < args.duration:
            record = sample_once(args.guard_pid)
            record["at_s"] = round(time.monotonic() - start, 3)
            if first is None:
                first = record
            if record.get("available"):
                available = True
            handle.write(json.dumps(record, sort_keys=True) + "\n")
            handle.flush()
            samples += 1
            time.sleep(args.interval)
    if not available:
        print(
            json.dumps(
                {"available": False, "samples": samples, "first": first},
                sort_keys=True,
            )
        )
        return 3
    print(json.dumps({"available": True, "samples": samples, "out": str(out)}, sort_keys=True))
    return 0


def run_parse(args: argparse.Namespace) -> int:
    try:
        dump = json.loads(Path(args.dump).read_text(encoding="utf-8"))
        slots = parse_map_dump(dump)
    except (OSError, json.JSONDecodeError, CounterParseError) as error:
        print(f"kernel_counters: {error}", file=sys.stderr)
        return 2
    record = {
        "slots": dict(zip(COUNTER_NAMES, slots)),
        "reserve_failed": slots[COUNTER_RESERVE_FAILED],
    }
    if args.out:
        Path(args.out).write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(record, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    sample = sub.add_parser("sample")
    sample.add_argument("--out", required=True)
    sample.add_argument("--duration", type=int, default=120)
    sample.add_argument("--interval", type=float, default=0.2)
    sample.add_argument("--guard-pid")
    sample.set_defaults(func=run_sample)
    parse = sub.add_parser("parse")
    parse.add_argument("--dump", required=True)
    parse.add_argument("--out")
    parse.set_defaults(func=run_parse)
    return parser


def main(argv: list[str]) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

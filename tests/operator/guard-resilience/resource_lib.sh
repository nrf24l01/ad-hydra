#!/usr/bin/env bash
# Shared helpers for the Core+Guard resource measurement (TB-RES).
#
# Sourced by driver.sh; never executed on its own. It reuses the reviewed Team1
# lab primitives (bounds, snapshots, PID identity, cleanup) read-only and adds
# only the measurement-window orchestration. Sampling and report generation live
# in guard_pair.py; this file never duplicates them.
#
# The pure decisions here (sample-count and exclusivity refusal) are exercised by
# test_shell.sh without a runtime.

# shellcheck shell=bash

readonly RES_WINDOWS="idle load soak"
readonly RES_IDLE_SECONDS=30
readonly RES_LOAD_SECONDS=30
readonly RES_SOAK_SECONDS=60
readonly RES_SETTLE_SECONDS=5
readonly RES_LOAD_PPS=200
readonly RES_LOAD_PAYLOAD=128

# Pure: expected 1 Hz sample count for a window.
res_expected_samples() {
  case "${1:-}" in
    idle) printf '%s\n' "$RES_IDLE_SECONDS" ;;
    load) printf '%s\n' "$RES_LOAD_SECONDS" ;;
    soak) printf '%s\n' "$RES_SOAK_SECONDS" ;;
    *) return 1 ;;
  esac
}

# Pure: refuse a non-exclusive host. `others` is the count of foreign Hydra
# processes and `labs` the count of other live lab roots; any non-zero value
# makes the measurement unattributable.
res_exclusive_ok() {
  local others="${1:-}" labs="${2:-}"
  case "$others" in ''|*[!0-9]*) return 1 ;; esac
  case "$labs" in ''|*[!0-9]*) return 1 ;; esac
  [ "$others" -eq 0 ] && [ "$labs" -eq 0 ]
}

# Count Hydra processes that are not this lab's two expected PIDs.
res_foreign_hydra_count() {
  local core_pid="$1" guard_pid="$2" pid count=0
  for pid in $(pgrep -x hydra-core 2>/dev/null; pgrep -x hydra-guard 2>/dev/null); do
    [ "$pid" = "$core_pid" ] && continue
    [ "$pid" = "$guard_pid" ] && continue
    count=$((count + 1))
  done
  printf '%s\n' "$count"
}

# Count live lab roots under our own prefix, excluding this run.
res_other_lab_count() {
  local mine="$1" dir count=0
  for dir in "$SAT_LAB_PATTERN_PREFIX"*; do
    [ -e "$dir" ] || continue
    [ "$dir" = "$mine" ] && continue
    count=$((count + 1))
  done
  printf '%s\n' "$count"
}

# Write the environment record guard_pair.py needs. No secret, no token.
res_write_environment() {
  local out="$1" core_sha="$2" guard_sha="$3"
  python3 - "$out" "$core_sha" "$guard_sha" <<'PYEOF'
import json, platform, sys
out, core_sha, guard_sha = sys.argv[1:]
def first(path, prefix):
    try:
        for line in open(path):
            if line.startswith(prefix):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return None
try:
    glibc = platform.libc_ver()[1] or "unavailable"
except Exception:
    glibc = "unavailable"
data = {
    "kernel": platform.release(),
    "glibc": glibc,
    "cpu_model": first("/proc/cpuinfo", "model name") or "unavailable",
    "cpu_count": len(__import__("os").sched_getaffinity(0)),
    "mem_total_kib": int(first("/proc/meminfo", "MemTotal").split()[0]) if first("/proc/meminfo", "MemTotal") else 0,
    "build_profile": "release,thin-lto,codegen-units=1,strip",
    "core_sha256": core_sha,
    "guard_sha256": guard_sha,
    "exclusive": True,
}
json.dump(data, open(out, "w", encoding="utf-8"), indent=2, sort_keys=True)
PYEOF
}

# Identity record for guard_pair.py: starttime + exe of the two expected PIDs.
res_write_identity() {
  local out="$1" core_pid="$2" guard_pid="$3" core_exe="$4" guard_exe="$5"
  python3 - "$out" "$core_pid" "$guard_pid" "$core_exe" "$guard_exe" <<'PYEOF'
import json, os, sys
out, core_pid, guard_pid, core_exe, guard_exe = sys.argv[1:]
def starttime(pid):
    stat = open(f"/proc/{pid}/stat").read()
    return int(stat.rsplit(")", 1)[1].split()[19])
def exe(pid):
    return os.readlink(f"/proc/{pid}/exe")
data = {
    "core": {"pid": int(core_pid), "starttime": starttime(core_pid), "exe": exe(core_pid)},
    "guard": {"pid": int(guard_pid), "starttime": starttime(guard_pid), "exe": exe(guard_pid)},
}
json.dump(data, open(out, "w", encoding="utf-8"), indent=2, sort_keys=True)
PYEOF
}

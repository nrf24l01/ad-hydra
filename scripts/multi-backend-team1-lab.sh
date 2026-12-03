#!/usr/bin/env bash
# Bounded synthetic runtime lab for team1. Runs ON team1 only.
#
# Executes the existing e2e harnesses plus the M1 mixed-backend acceptance test
# against COPIES of approved binaries, inside one fresh private directory, under
# a transient cgroup2 scope capped at 2 GiB / 200% CPU.
#
# Hard guarantees:
#   * never stops, restarts, replaces or reconfigures hydra-core/hydra-proxy
#   * never touches firewall, routing, qdiscs, namespaces or game containers
#   * never restores the lost production interception (recorded as a finding)
#   * all listeners are ephemeral loopback ports chosen by the harnesses
#   * logs stay private; only sanitized counts/hashes leave the host
#
# The cgroup cap bounds THIS LAB, not the whole VM. The machine has ~4 GiB; the
# cap proves the test workload stayed under 2 GiB / 2 vCPU, not that the VM is
# 2 GiB.
#
# Usage (on team1):
#   HYDRA_MB_TEAM1_CONFIRM=yes scripts/multi-backend-team1-lab.sh \
#     --stage-dir /root/hydra-mb-stage-<ts> \
#     --run-dir   /root/hydra-mb-run-<ts> \
#     [--pre-m1-proxy /usr/local/bin/hydra-proxy] \
#     [--suites relay,capture_relay,udp_accounting,utf8_dense_telemetry,m1_mixed] \
#     [--phase baseline|performance] [--dry-run]
#
# Exit: 0 all selected suites passed; 1 a suite failed or was skipped; 2 refused.

set -uo pipefail

readonly TEAM1_ADDR="10.58.57.1"
readonly MARKER_NAME=".hydra-mb-lab"
readonly MARKER_VALUE="hydra-mb-lab-runner"
readonly ALLOWED_SUITES=(relay capture_relay udp_accounting utf8_dense_telemetry m1_mixed)
readonly STAGED_FILES=(relay.py utf8_telemetry.py capture_relay.py udp_accounting.py utf8_dense_telemetry.py m1_mixed.py)
readonly PERF_FILE="visible_traffic.py"
readonly PERF_FIXTURE="visible_traffic_harness.py"
readonly ALLOWED_PHASES=(startup baseline performance)
readonly MEM_MAX="2G"
readonly CPU_QUOTA="200%"
readonly SUITE_TIMEOUT=600
readonly TOTAL_TIMEOUT=3600

STAGE_DIR=""
RUN_DIR=""
PRE_M1_PROXY=""
HARNESS_SRC=""
SUITES_RAW=""
PHASE="baseline"
DRY_RUN=0

die() { printf 'REFUSED: %s\n' "$*" >&2; exit 2; }
say() { printf '%s\n' "$*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --stage-dir) STAGE_DIR="${2:-}"; shift 2 ;;
    --run-dir) RUN_DIR="${2:-}"; shift 2 ;;
    --pre-m1-proxy) PRE_M1_PROXY="${2:-}"; shift 2 ;;
    --harness-src) HARNESS_SRC="${2:-}"; shift 2 ;;
    --suites) SUITES_RAW="${2:-}"; shift 2 ;;
    --phase) PHASE="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[ "${HYDRA_MB_TEAM1_CONFIRM:-}" = "yes" ] || \
  die "set HYDRA_MB_TEAM1_CONFIRM=yes only on the authorized team1 VM"
[ -n "$STAGE_DIR" ] && [ -n "$RUN_DIR" ] || die "--stage-dir and --run-dir are required"
[ -n "$HARNESS_SRC" ] || die "--harness-src is required (directory with the e2e files)"

# --phase is validated first: it is pure argument checking and it selects what
# actually runs, it is not decorative.
phase_ok=0
for p in "${ALLOWED_PHASES[@]}"; do [ "$p" = "$PHASE" ] && phase_ok=1; done
[ "$phase_ok" -eq 1 ] || die "unknown --phase '$PHASE'; allowed: ${ALLOWED_PHASES[*]}"

[ -n "$SUITES_RAW" ] || SUITES_RAW="$(IFS=,; echo "${ALLOWED_SUITES[*]}")"
SELECTED=()
IFS=',' read -r -a _req <<< "$SUITES_RAW"
for s in "${_req[@]}"; do
  [ -n "$s" ] || die "empty suite name"
  ok=0
  for a in "${ALLOWED_SUITES[@]}"; do [ "$a" = "$s" ] && ok=1; done
  [ "$ok" -eq 1 ] || die "unknown suite '$s'"
  SELECTED+=("$s")
done

STAGE_DIR="$(realpath -m -- "$STAGE_DIR")"
RUN_DIR="$(realpath -m -- "$RUN_DIR")"
HARNESS_SRC="$(realpath -m -- "$HARNESS_SRC")"

# Staging and harness sources must be the approved private locations, not an
# arbitrary directory that merely happens to hold files with the right names.
case "$STAGE_DIR" in
  /root/hydra-mb-stage-*) ;;
  *) die "stage dir must be under /root/hydra-mb-stage-*: $STAGE_DIR" ;;
esac
case "$HARNESS_SRC" in
  /root/hydra-mb-stage-*|/root/hydra-mb-run-*) ;;
  *) die "harness src must be under /root/hydra-mb-stage-* or /root/hydra-mb-run-*: $HARNESS_SRC" ;;
esac
# Fresh run dir only; never adopt or overwrite. Pattern check precedes the
# existence check so a bad path is reported as a bad path.
case "$RUN_DIR" in
  /root/hydra-mb-run-*) ;;
  *) die "run dir must be under /root/hydra-mb-run-*: $RUN_DIR" ;;
esac

[ -d "$STAGE_DIR" ] || die "stage dir missing: $STAGE_DIR"
[ -d "$HARNESS_SRC" ] || die "harness src missing: $HARNESS_SRC"

if [ -e "$RUN_DIR" ] || [ -L "$RUN_DIR" ]; then
  die "run dir already exists; use a fresh path: $RUN_DIR"
fi
[ -d "$(dirname "$RUN_DIR")" ] || die "run dir parent missing"

# Team1 identity (attestation + local sanity).
command -v ip >/dev/null || die "ip(8) missing"
ip -o -4 addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -Fxq -- "$TEAM1_ADDR" || \
  die "host does not own $TEAM1_ADDR"

# Prerequisites.
command -v pgrep >/dev/null || die "pgrep missing; orphan detection required"
command -v systemd-run >/dev/null || die "systemd-run missing; cannot bound the lab"
stat -fc %T /sys/fs/cgroup 2>/dev/null | grep -qx cgroup2fs || \
  die "cgroup v2 required for MemoryMax/CPUQuota bounds"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' || \
  die "python3 >= 3.10 required"

for b in hydra-core hydra-proxy; do
  [ -f "$STAGE_DIR/$b" ] || die "staged binary missing: $STAGE_DIR/$b"
  [ -L "$STAGE_DIR/$b" ] && die "refusing symlinked binary: $STAGE_DIR/$b"
done

if [ -n "$PRE_M1_PROXY" ]; then
  [ -f "$PRE_M1_PROXY" ] || die "pre-M1 proxy missing: $PRE_M1_PROXY"
  say "pre-M1 proxy: $PRE_M1_PROXY ($(sha256sum -- "$PRE_M1_PROXY" | cut -d' ' -f1))"
fi


# Phases are mutually exclusive and each runs only its own workload.
# baseline: the e2e suites. performance: the 128-flow load gate.
if [ "$PHASE" = "performance" ]; then
  [ -f "$HARNESS_SRC/$PERF_FILE" ] || \
    die "performance phase needs $HARNESS_SRC/$PERF_FILE"
  [ -f "$HARNESS_SRC/$PERF_FIXTURE" ] || \
    die "performance phase needs $HARNESS_SRC/$PERF_FIXTURE"
fi

# Phases are mutually exclusive and each runs only its own workload.
# baseline: the e2e suites. performance: the 128-flow load gate.
if [ "$PHASE" = "performance" ]; then
  [ -f "$HARNESS_SRC/$PERF_FILE" ] || \
    die "performance phase needs $HARNESS_SRC/$PERF_FILE"
  [ -f "$HARNESS_SRC/$PERF_FIXTURE" ] || \
    die "performance phase needs $HARNESS_SRC/$PERF_FIXTURE"
fi

say "## preflight"
say "host:      $(hostname)"
say "team1:     $TEAM1_ADDR (local interface)"
say "stage:     $STAGE_DIR"
say "run:       $RUN_DIR"
say "phase:     $PHASE"
say "suites:    ${SELECTED[*]}"
say "bounds:    MemoryMax=$MEM_MAX CPUQuota=$CPU_QUOTA (this lab scope only)"
say "core:      $(sha256sum -- "$STAGE_DIR/hydra-core" | cut -d' ' -f1)"
say "proxy:     $(sha256sum -- "$STAGE_DIR/hydra-proxy" | cut -d' ' -f1)"
say "mem-avail: $(awk '/MemAvailable/{print int($2/1024)" MiB"}' /proc/meminfo)"
say "free:      $(df -hP "$(dirname "$RUN_DIR")" | awk 'NR==2{print $4" on "$6}')"

if [ "$DRY_RUN" -eq 1 ]; then
  say ""
  say "## dry run (nothing created)"
  say "would create $RUN_DIR/{lab,tests/e2e,target/release,logs,artifacts} + marker"
  say "would copy binaries (never symlink) and run under:"
  say "  systemd-run --scope --quiet -p MemoryMax=$MEM_MAX -p CPUQuota=$CPU_QUOTA ..."
  if [ "$PHASE" = "performance" ]; then
    say "would run the 128-flow load gate: $PERF_FILE (duration 60s, concurrency sweep)"
  else
    say "would run suites: ${SELECTED[*]}"
    say "NOT RUN in this phase: the 128-flow load gate ($PERF_FILE)"
  fi
  exit 0
fi

# --- Create lab -------------------------------------------------------------
umask 077
CREATED=0
CURRENT_PGID=""
group_alive() { [ -n "${1:-}" ] && kill -0 -- "-$1" 2>/dev/null; }
stop_group() {
  local pg="$1" w=0
  [ -n "$pg" ] || return 0
  group_alive "$pg" || return 0
  kill -TERM -- "-$pg" 2>/dev/null || true
  while group_alive "$pg" && [ "$w" -lt 10 ]; do sleep 1; w=$((w+1)); done
  group_alive "$pg" && { printf 'ORPHAN: group %s survived TERM\n' "$pg" >&2; return 1; }
  return 0
}
report_stragglers() {
  command -v pgrep >/dev/null || { printf 'ORPHAN-DETECTOR UNAVAILABLE\n' >&2; return 2; }
  local pid found=0 listing rc=0
  listing="$(pgrep -f -- "$RUN_DIR/target" 2>/dev/null)" || rc=$?
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ]; then return 2; fi
  while read -r pid; do
    [ -n "$pid" ] || continue
    [ "$pid" = "$$" ] && continue
    printf 'ORPHAN: pid %s\n' "$pid" >&2; found=1
  done <<< "$listing"
  return "$found"
}
on_exit() {
  local rc=$? stragglers=0 drc=0
  trap - EXIT INT TERM
  if [ "$CREATED" -eq 1 ]; then
    stop_group "$CURRENT_PGID" || true
    report_stragglers || drc=$?
    [ "$drc" -ne 0 ] && stragglers=1
    if [ "$stragglers" -eq 1 ]; then
      printf 'REFUSING to remove lab: orphan present or detector unavailable\n' >&2
      say "lab kept: $RUN_DIR"
      [ "$rc" -eq 0 ] && rc=1
    else
      say "lab kept: $RUN_DIR (logs private; remove manually after review)"
    fi
  fi
  exit "$rc"
}
trap on_exit EXIT INT TERM

mkdir -m 700 -- "$RUN_DIR" 2>/dev/null || die "cannot create run dir"
CREATED=1
mkdir -m 700 -- "$RUN_DIR/lab" "$RUN_DIR/tests" "$RUN_DIR/tests/e2e" \
                 "$RUN_DIR/target" "$RUN_DIR/target/release" \
                 "$RUN_DIR/logs" "$RUN_DIR/artifacts" || die "cannot create subdirs"
printf '%s %s pid=%s\n' "$MARKER_VALUE" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$$" \
  > "$RUN_DIR/$MARKER_NAME"

# Copies, never symlinks; hash-verified; test binaries never replace production.
for b in hydra-core hydra-proxy; do
  cp -- "$STAGE_DIR/$b" "$RUN_DIR/target/release/$b" || die "copy $b failed"
  chmod 500 -- "$RUN_DIR/target/release/$b"
  [ "$(sha256sum -- "$STAGE_DIR/$b" | cut -d' ' -f1)" = \
    "$(sha256sum -- "$RUN_DIR/target/release/$b" | cut -d' ' -f1)" ] || die "hash mismatch $b"
done
# Pre-M1 proxy compatibility copy (read-only source; copy only).
if [ -n "$PRE_M1_PROXY" ]; then
  cp -- "$PRE_M1_PROXY" "$RUN_DIR/target/release/hydra-proxy-pre-m1" || die "copy pre-m1 failed"
  chmod 500 -- "$RUN_DIR/target/release/hydra-proxy-pre-m1"
  sha256sum -- "$RUN_DIR/target/release/hydra-proxy-pre-m1" > "$RUN_DIR/artifacts/pre-m1-proxy.sha256"
fi
for f in "${STAGED_FILES[@]}"; do
  [ -f "$HARNESS_SRC/$f" ] || die "harness source missing: $HARNESS_SRC/$f"
  cp -- "$HARNESS_SRC/$f" "$RUN_DIR/tests/e2e/$f" || die "copy harness $f failed"
done

# Performance phase stages the load harness where its own parents[2] expects it.
if [ "$PHASE" = "performance" ]; then
  mkdir -m 700 -- "$RUN_DIR/tests/performance" "$RUN_DIR/tests/fixtures" || \
    die "cannot create performance dirs"
  cp -- "$HARNESS_SRC/$PERF_FILE" "$RUN_DIR/tests/performance/$PERF_FILE" || \
    die "copy $PERF_FILE failed"
  cp -- "$HARNESS_SRC/$PERF_FIXTURE" "$RUN_DIR/tests/fixtures/$PERF_FIXTURE" || \
    die "copy $PERF_FIXTURE failed"
fi

summary="$RUN_DIR/artifacts/summary.tsv"
printf 'suite\texit\tseconds\tgate\n' > "$summary"
gate_of() {
  case "$1" in
    relay) echo "two-process smoke" ;;
    capture_relay) echo "capture path" ;;
    udp_accounting) echo "D5 UDP accounting" ;;
    utf8_dense_telemetry) echo "UTF-8 telemetry density" ;;
    m1_mixed) echo "M1 mixed backend acceptance" ;;
    *) echo "unknown" ;;
  esac
}

unset HYDRA_MB_TEAM1_CONFIRM
export TMPDIR="$RUN_DIR/lab" HYDRA_BUILD_PROFILE=release
export PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ulimit -c 0 2>/dev/null || true

# --- Profile guard -----------------------------------------------------------
# The suites resolve binaries as <run>/target/<HYDRA_BUILD_PROFILE>/hydra-*.
# A missing export silently falls back to target/debug and every suite fails
# with a confusing FileNotFoundError. Fail loudly instead, and make sure a
# debug tree can never exist next to the staged release one.
[ "${HYDRA_BUILD_PROFILE:-}" = "release" ] || \
  die "HYDRA_BUILD_PROFILE must be release (got '${HYDRA_BUILD_PROFILE:-unset}')"
if [ -e "$RUN_DIR/target/debug" ]; then
  die "a target/debug tree exists in the lab; remove it so suites cannot resolve there"
fi
[ -x "$RUN_DIR/target/release/hydra-core" ] || die "staged core missing under target/release"
[ -x "$RUN_DIR/target/release/hydra-proxy" ] || die "staged proxy missing under target/release"

# --- Startup probe -----------------------------------------------------------
# Runs BEFORE any gate. A binary that cannot print --help cannot run a suite, and
# an ELF/startup defect must be reported as such rather than as a gate failure.
#
# Flag outcome classes:
#   ok           exit 0
#   unsupported  exit 2 (clap usage error: the flag is not defined)
#   crash:<rc>   anything else, including 139/134 signal deaths
#
# --help is required to be ok. --version is only required NOT to crash: clap
# derive exposes --version only when `#[command(version)]` is present, so an
# absent version flag is a capability note, not an artifact defect.
probe_flag() {
  local path="$1" flag="$2" rc=0
  systemd-run --scope --quiet -p MemoryMax="$MEM_MAX" -p CPUQuota="$CPU_QUOTA" \
    -p MemorySwapMax=0 \
    timeout --signal=TERM --kill-after=10s 60s "$path" "$flag" >/dev/null 2>&1 || rc=$?
  case "$rc" in
    0) printf 'ok' ;;
    2) printf 'unsupported' ;;
    *) printf 'crash:%s' "$rc" ;;
  esac
}

run_startup_probe() {
  local name="$1" path="$2" out="$RUN_DIR/artifacts/startup-$1.txt"
  local help_state version_state
  {
    printf 'binary=%s\n' "$name"
    printf 'sha256=%s\n' "$(sha256sum -- "$path" | cut -d' ' -f1)"
    printf 'bytes=%s\n' "$(stat -c '%s' "$path")"
    # e_type at offset 16, little-endian: 2=EXEC (non-PIE), 3=DYN (PIE).
    # Recorded as evidence, never used as the sole acceptance criterion.
    printf 'e_type=%s\n' "$(od -An -tu2 -j16 -N2 "$path" | tr -d ' ')"
    printf 'elfdesc=%s\n' "$(file -b "$path" 2>/dev/null || echo unavailable)"
  } > "$out"

  help_state=$(probe_flag "$path" "--help")
  version_state=$(probe_flag "$path" "--version")
  printf 'help=%s\n' "$help_state" >> "$out"
  printf 'version=%s\n' "$version_state" >> "$out"
  chmod 600 "$out"
  say "  $name --help    -> $help_state"
  say "  $name --version -> $version_state"

  # Failure is: --help not ok, or any flag crashing.
  case "$help_state" in
    ok) ;;
    *) PROBE_FAILED=1 ;;
  esac
  case "$version_state" in
    ok|unsupported) ;;
    *) PROBE_FAILED=1 ;;
  esac
}

PROBE_FAILED=0
if [ "$PHASE" = "startup" ]; then
  say ""
  say "## startup probe (phase=startup, no gate executed)"
  run_startup_probe hydra-core "$RUN_DIR/target/release/hydra-core"
  run_startup_probe hydra-proxy "$RUN_DIR/target/release/hydra-proxy"
  say ""
  say "evidence: $RUN_DIR/artifacts/startup-*.txt"
  if [ "$PROBE_FAILED" -ne 0 ]; then
    say "STARTUP FAILED: a staged binary cannot execute --help, or a probed flag crashed"
    say "do not run gates against this artifact"
    exit 1
  fi
  say "STARTUP OK: both staged binaries execute --help"
  exit 0
fi

deadline=$(( $(date +%s) + TOTAL_TIMEOUT ))
FAILURES=0; SKIPPED=0

# Record one result row. A suite that reports skipped cases is a SKIP, never a
# PASS: "NOT RUN is never PASS" has to hold at the summary level too.
record() {
  local name="$1" rc="$2" elapsed="$3" gate="$4" log="$5"
  local skip_count=0
  if [ -f "$log" ]; then
    skip_count=$(grep -oE 'skipped=[0-9]+' "$log" | head -1 | cut -d= -f2)
    [ -n "$skip_count" ] || skip_count=0
  fi
  if [ "$rc" -eq 0 ] && [ "$skip_count" -gt 0 ]; then
    printf '%s\tskipped\t%s\t%s\n' "$name" "$elapsed" "$gate" >> "$summary"
    say "  SKIP    $name (${elapsed}s, ${skip_count} skipped case(s), $gate)"
    SKIPPED=$((SKIPPED+1))
    return
  fi
  printf '%s\t%s\t%s\t%s\n' "$name" "$rc" "$elapsed" "$gate" >> "$summary"
  if [ "$rc" -eq 0 ]; then say "  PASS    $name (${elapsed}s, $gate)"
  elif [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then say "  TIMEOUT $name (${elapsed}s)"; FAILURES=$((FAILURES+1))
  else say "  FAIL    $name (exit $rc, ${elapsed}s)"; FAILURES=$((FAILURES+1)); fi
}

# Run one command under the bounded scope, in its own process group.
run_bounded() {
  local name="$1" limit="$2" cmd="$3"
  local log="$RUN_DIR/logs/$name.log" start rc
  start=$(date +%s)
  set -m
  ( cd "$RUN_DIR" && exec systemd-run --scope --quiet \
      -p MemoryMax="$MEM_MAX" -p CPUQuota="$CPU_QUOTA" \
      -p MemorySwapMax=0 \
      timeout --signal=TERM --kill-after=30s "${limit}s" \
      bash -c "$cmd" ) >"$log" 2>&1 &
  CURRENT_PGID=$!
  set +m
  wait "$CURRENT_PGID"; rc=$?
  stop_group "$CURRENT_PGID" || true
  CURRENT_PGID=""
  LAST_RC=$rc
  LAST_ELAPSED=$(( $(date +%s) - start ))
  LAST_LOG="$log"
}

if [ "$PHASE" = "performance" ]; then
  say ""
  say "## performance phase: 128-flow load gate (sequential, bounded)"
  now=$(date +%s); remaining=$(( deadline - now ))
  [ "$remaining" -ge 60 ] || die "not enough total budget for the load gate"
  limit=$SUITE_TIMEOUT; [ "$remaining" -lt "$limit" ] && limit=$remaining
  # The harness enforces its own RLIMIT_AS/affinity; the scope bounds it again.
  run_bounded "visible_traffic" "$limit" \
    "python3 '$RUN_DIR/tests/performance/$PERF_FILE' --duration 60 --output '$RUN_DIR/artifacts/visible_traffic.json'"
  record "visible_traffic" "$LAST_RC" "$LAST_ELAPSED" "128-flow load gate" "$LAST_LOG"
  cp -f -- "$RUN_DIR/artifacts/visible_traffic.json" \
        "$RUN_DIR/artifacts/visible_traffic.raw.json" 2>/dev/null || true
else
  say ""
  say "## baseline phase: functional suites (sequential, bounded)"
  for s in "${SELECTED[@]}"; do
    now=$(date +%s); remaining=$(( deadline - now ))
    if [ "$remaining" -lt 30 ]; then
      printf '%s\tskipped\t0\t%s\n' "$s" "$(gate_of "$s")" >> "$summary"
      say "  SKIP    $s (total budget exhausted)"
      SKIPPED=$((SKIPPED+1)); continue
    fi
    limit=$SUITE_TIMEOUT; [ "$remaining" -lt "$limit" ] && limit=$remaining
    run_bounded "$s" "$limit" "python3 '$RUN_DIR/tests/e2e/$s.py'"
    record "$s" "$LAST_RC" "$LAST_ELAPSED" "$(gate_of "$s")" "$LAST_LOG"
  done
fi

say ""
say "## summary: $summary"
say "logs: $RUN_DIR/logs (0700, never printed)"
if [ "$PHASE" = "performance" ]; then
  say "this phase ran the 128-flow load gate only; functional suites were not run"
else
  say "this phase ran functional suites only; the 128-flow load gate was NOT run"
  say "run it separately with --phase performance and the load harness staged"
fi
say "no production service, listener, firewall, qdisc or config was modified"

[ "$FAILURES" -eq 0 ] || exit 1
[ "$SKIPPED" -eq 0 ] || exit 1
exit 0

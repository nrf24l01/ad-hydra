#!/usr/bin/env bash
# Scoped multi-backend remote runner: run the existing e2e harnesses against a
# prebuilt Core+Proxy pair, inside one fresh private directory, on the
# authorized team1 VM only.
#
# Reuses tests/e2e/*.py unmodified. Their only workspace assumption is
# the harness: BIN = <repo>/target/<HYDRA_BUILD_PROFILE>. Copying it
# files into <lab>/tests/e2e and placing the binaries at <lab>/target/<profile>
# satisfies it without editing any test source.
#
# GATE SEMANTICS
#   The team1 check is an *operator attestation plus a local-address sanity
#   check*. It is NOT cryptographic remote attestation: a host that configures
#   10.58.57.1 locally will pass. The fixed address is deliberately not
#   env-overridable, so loopback cannot be substituted by accident.
#
# NETWORK TOOLING
#   No mutating network tooling is ever run: no sudo, systemctl, iptables, nft,
#   tc, or package manager. The only `ip` invocation is the read-only
#   `ip -o -4 addr show` used by the team1 identity gate.
#
# SCOPE OF EVIDENCE
#   This runs four functional suites: two-process smoke, capture, D5 UDP
#   accounting and UTF-8 telemetry density. It does NOT run the 128-flow stress
#   / load gate: it never existed for the Guard plane and says nothing about
#   throughput or latency. Do not record a green run as a performance result.
#
# Usage:
#   HYDRA_MB_TEAM1_CONFIRM=yes scripts/multi-backend-team1-run.sh \
#     --lab /root/hydra-mb-20261201-a \
#     --bin-dir /root/hydra-mb-20261201/bin \
#     [--profile release] [--suites guard_pair,flags_controls] \
#     [--timeout 600] [--total-timeout 2400] [--dry-run] [--remove-lab]
#
# Exit: 0 all selected suites passed; 1 a suite failed or was skipped;
#       2 precondition refused.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"

# Fixed authorized target. Intentionally not overridable by environment.
readonly TEAM1_ADDR="10.58.57.1"
readonly MARKER_NAME=".hydra-mb-lab"
readonly MARKER_VALUE="hydra-multi-backend-runner"
# The proxy-pair suites were removed with the plane; the surviving e2e set is
# the Core+Guard pair smoke plus the Core-only feature suites.
readonly STAGED_FILES=(guard_pair.py flags_controls.py operations.py python_submitter.py farm_host.py)
# Names map 1:1 to STAGED_FILES entries without the .py suffix.
readonly ALLOWED_SUITES=(guard_pair flags_controls operations python_submitter farm_host)
readonly MIN_MEM_AVAILABLE_KB=$((512 * 1024))
readonly MIN_FREE_KB=$((2 * 1024 * 1024))

LAB_RAW=""
BIN_DIR_RAW=""
PROFILE="release"
SUITES_RAW=""
SUITE_TIMEOUT=600
TOTAL_TIMEOUT=2400
DRY_RUN=0
REMOVE_LAB=0

LAB=""
BIN_DIR=""
SELECTED=()
FAILURES=0
SKIPPED=0
CREATED_LAB=0

die() { printf 'REFUSED: %s\n' "$*" >&2; exit 2; }
say() { printf '%s\n' "$*"; }

usage() { sed -n '2,40p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --lab) [ $# -ge 2 ] || die "--lab needs a value"; LAB_RAW="$2"; shift 2 ;;
    --bin-dir) [ $# -ge 2 ] || die "--bin-dir needs a value"; BIN_DIR_RAW="$2"; shift 2 ;;
    --profile) [ $# -ge 2 ] || die "--profile needs a value"; PROFILE="$2"; shift 2 ;;
    --suites) [ $# -ge 2 ] || die "--suites needs a value"; SUITES_RAW="$2"; shift 2 ;;
    --timeout) [ $# -ge 2 ] || die "--timeout needs a value"; SUITE_TIMEOUT="$2"; shift 2 ;;
    --total-timeout) [ $# -ge 2 ] || die "--total-timeout needs a value"; TOTAL_TIMEOUT="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --keep-lab) REMOVE_LAB=0; shift ;;
    --remove-lab) REMOVE_LAB=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

# --- 1. Explicit remote-context gate -----------------------------------------
[ "${HYDRA_MB_TEAM1_CONFIRM:-}" = "yes" ] || \
  die "set HYDRA_MB_TEAM1_CONFIRM=yes only on the authorized team1 VM"
[ -n "$LAB_RAW" ] && [ -n "$BIN_DIR_RAW" ] || die "--lab and --bin-dir are required"

# --- 2. Canonicalize before any safety check (nonexistent paths included) ----
LAB="$(realpath -m -- "$LAB_RAW")" || die "cannot canonicalize --lab: $LAB_RAW"
BIN_DIR="$(realpath -- "$BIN_DIR_RAW" 2>/dev/null)" || \
  die "--bin-dir does not exist: $BIN_DIR_RAW"

# Hard containment check against the actual checkout.
case "$LAB" in
  "$REPO_ROOT"|"$REPO_ROOT"/*) die "lab is inside the checkout: $LAB" ;;
esac
# Secondary heuristic only; the containment check above is the real guard.
case "$LAB" in
  *vscodeprojects*) die "lab looks like a developer checkout path: $LAB" ;;
esac
[ "$LAB" != "/" ] || die "refusing to use / as the lab"

# Fresh-directory policy: never adopt, chmod, overwrite or unlink a preexisting
# directory or its contents.
if [ -e "$LAB" ] || [ -L "$LAB" ]; then
  die "lab already exists; use a fresh path (nothing was modified): $LAB"
fi
LAB_PARENT="$(dirname "$LAB")"
[ -d "$LAB_PARENT" ] || die "lab parent does not exist: $LAB_PARENT"
[ -w "$LAB_PARENT" ] || die "lab parent is not writable: $LAB_PARENT"

# --- 3. Argument validation --------------------------------------------------
[[ "$PROFILE" =~ ^[A-Za-z0-9._-]+$ ]] && [ "$PROFILE" != "." ] && [ "$PROFILE" != ".." ] || \
  die "invalid --profile: $PROFILE"
[[ "$SUITE_TIMEOUT" =~ ^[0-9]+$ ]] && [ "$SUITE_TIMEOUT" -ge 30 ] && [ "$SUITE_TIMEOUT" -le 3600 ] || \
  die "--timeout must be an integer 30..3600 seconds"
[[ "$TOTAL_TIMEOUT" =~ ^[0-9]+$ ]] && [ "$TOTAL_TIMEOUT" -ge 60 ] && [ "$TOTAL_TIMEOUT" -le 14400 ] || \
  die "--total-timeout must be an integer 60..14400 seconds"
[ "$TOTAL_TIMEOUT" -ge "$SUITE_TIMEOUT" ] || die "--total-timeout must be >= --timeout"

suite_allowed() {
  local s
  for s in "${ALLOWED_SUITES[@]}"; do [ "$s" = "$1" ] && return 0; done
  return 1
}

[ -n "$SUITES_RAW" ] || SUITES_RAW="$(IFS=,; echo "${ALLOWED_SUITES[*]}")"

IFS=',' read -r -a _requested <<< "$SUITES_RAW"
for s in "${_requested[@]}"; do
  [ -n "$s" ] || die "empty suite name in --suites"
  suite_allowed "$s" || die "unknown suite '$s'; allowed: ${ALLOWED_SUITES[*]}"
  SELECTED+=("$s")
done
[ "${#SELECTED[@]}" -gt 0 ] || die "no suites selected"

# --- 4. Binary preconditions: canonical, regular, not symlinked --------------
[ -d "$BIN_DIR" ] || die "--bin-dir is not a directory: $BIN_DIR"
for b in hydra-core hydra-guard; do
  [ -L "$BIN_DIR/$b" ] && die "refusing symlinked binary (no symlink traversal): $BIN_DIR/$b"
  [ -e "$BIN_DIR/$b" ] || die "missing binary: $BIN_DIR/$b"
  [ -f "$BIN_DIR/$b" ] || die "not a regular file: $BIN_DIR/$b"
  [ -x "$BIN_DIR/$b" ] || die "not executable: $BIN_DIR/$b"
done

python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' || \
  die "python3 >= 3.10 required"
# The orphan detector must exist before anything is staged: teardown relies on
# it to prove the lab is idle before removal. Team1's package inventory was
# never collected, so this is checked rather than assumed.
command -v pgrep >/dev/null 2>&1 || \
  die "pgrep (procps) not found; orphan detection is required to run this lab safely"
for f in "${STAGED_FILES[@]}"; do
  [ -f "$REPO_ROOT/tests/e2e/$f" ] || die "harness source missing: tests/e2e/$f"
done

# --- 5. Team1 identity (attestation + local address sanity) ------------------
command -v ip >/dev/null 2>&1 || die "ip(8) not found; cannot check team1 context"
local_addrs="$(ip -o -4 addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1)"
if ! printf '%s\n' "$local_addrs" | grep -Fxq -- "$TEAM1_ADDR"; then
  die "host does not own $TEAM1_ADDR; refusing to treat this as team1"
fi

# --- 6. Resource gates (cheap, read-only) ------------------------------------
mem_avail_kb="$(awk '/^MemAvailable:/{print $2}' /proc/meminfo 2>/dev/null)"
[[ "$mem_avail_kb" =~ ^[0-9]+$ ]] || die "cannot read MemAvailable from /proc/meminfo"
[ "$mem_avail_kb" -ge "$MIN_MEM_AVAILABLE_KB" ] || \
  die "MemAvailable ${mem_avail_kb} KiB is below the 512 MiB floor"

free_kb="$(df -Pk -- "$LAB_PARENT" 2>/dev/null | awk 'NR==2{print $4}')"
[[ "$free_kb" =~ ^[0-9]+$ ]] || die "cannot read free space for $LAB_PARENT"
[ "$free_kb" -ge "$MIN_FREE_KB" ] || \
  die "only ${free_kb} KiB free on $LAB_PARENT; need 2 GiB"

# --- 7. Report ---------------------------------------------------------------
say "## preflight"
say "host:        $(hostname 2>/dev/null || echo unknown)"
say "team1:       $TEAM1_ADDR present on a local interface (operator attestation, not remote attestation)"
say "lab:         $LAB"
say "bin-dir:     $BIN_DIR"
say "profile:     $PROFILE"
say "suites:      ${SELECTED[*]}"
say "python:      $(python3 -V 2>&1)"
say "mem-avail:   $((mem_avail_kb / 1024)) MiB"
say "free:        $((free_kb / 1024)) MiB on $LAB_PARENT"
say "core sha256: $(sha256sum -- "$BIN_DIR/hydra-core" | cut -d' ' -f1)"
say "guard sha256:$(sha256sum -- "$BIN_DIR/hydra-guard" | cut -d' ' -f1)"
say "bounds:      ${SUITE_TIMEOUT}s per suite, ${TOTAL_TIMEOUT}s total"

if [ "$DRY_RUN" -eq 1 ]; then
  say ""
  say "## dry run: would create (nothing was created)"
  say "  $LAB/{tests/e2e,target/$PROFILE,tmp,logs,artifacts} + $MARKER_NAME"
  say "  copy (not symlink) $BIN_DIR/hydra-{core,guard} -> $LAB/target/$PROFILE/"
  say "  copy ${STAGED_FILES[*]}"
  say "## dry run: would run"
  for s in "${SELECTED[@]}"; do
    say "  (cd $LAB && TMPDIR=$LAB/tmp HYDRA_BUILD_PROFILE=$PROFILE timeout ${SUITE_TIMEOUT}s python3 $LAB/tests/e2e/$s.py)"
  done
  say ""
  say "NOT RUN by this runner: 128-flow stress / performance gate"
  say "  (no load-gate harness exists for the Guard plane); a green run is not a performance result"
  exit 0
fi

# --- 8. Owned-process teardown (defined and armed before any staging) --------
# Each suite runs as its own process group (job control), so descendants are
# bounded by the group and never by a global pattern. Nothing here can reach an
# installed service, another user's process, or the invoking shell.
#
# The trap is installed here, before the lab is created, so a failure during
# staging still cleans up. It acts only when CREATED_LAB=1, so an unowned or
# pre-existing directory is never touched.
CURRENT_PGID=""

group_alive() {
  [ -n "$1" ] || return 1
  kill -0 -- "-$1" 2>/dev/null
}

stop_group() {
  local pgid="$1" waited=0
  [ -n "$pgid" ] || return 0
  group_alive "$pgid" || return 0
  kill -TERM -- "-$pgid" 2>/dev/null || true
  while group_alive "$pgid" && [ "$waited" -lt 10 ]; do
    sleep 1
    waited=$((waited + 1))
  done
  if group_alive "$pgid"; then
    printf 'ORPHAN: process group %s survived TERM; left running for inspection\n' "$pgid" >&2
    return 1
  fi
  return 0
}

# Report only: anything still referencing the staged lab binaries. Never kills.
#
# Returns:
#   0  no straggler found; the lab may be removed
#   1  a live straggler was found; preserve the lab
#   2  the detector is unavailable; preserve the lab (fail closed)
#
# A missing `pgrep` must never read as "no stragglers". The process inventory
# on team1 was never collected, so `procps` is not assumed present.
# The pattern is the staged target directory (no trailing slash, so a process
# whose argument is exactly "<lab>/target" also matches). It cannot match the
# invoking shell, whose command line carries "--lab <lab>" but not "/target".
report_stragglers() {
  local pid found=0 listing pgrep_rc=0
  if ! command -v pgrep >/dev/null 2>&1; then
    printf 'ORPHAN-DETECTOR UNAVAILABLE: pgrep not found; cannot prove the lab is idle\n' >&2
    return 2
  fi
  listing="$(pgrep -f -- "$LAB/target" 2>/dev/null)" || pgrep_rc=$?
  # pgrep exits 1 for "no match", which is a legitimate empty result. Any other
  # non-zero status means the inventory could not be taken: fail closed.
  if [ "$pgrep_rc" -ne 0 ] && [ "$pgrep_rc" -ne 1 ]; then
    printf 'ORPHAN-DETECTOR FAILED: pgrep exit %s; cannot prove the lab is idle\n' \
      "$pgrep_rc" >&2
    return 2
  fi
  while read -r pid; do
    [ -n "$pid" ] || continue
    [ "$pid" = "$$" ] && continue
    printf 'ORPHAN: pid %s references %s/target\n' "$pid" "$LAB" >&2
    found=1
  done <<< "$listing"
  return "$found"
}

on_exit() {
  local rc=$? stragglers=0 detector_rc=0
  trap - EXIT INT TERM
  if [ "$CREATED_LAB" -eq 1 ]; then
    stop_group "$CURRENT_PGID" || true
    report_stragglers || detector_rc=$?
    [ "$detector_rc" -ne 0 ] && stragglers=1
    if [ "$stragglers" -eq 1 ]; then
      # Never delete the lab while a live owned process may still reference it,
      # and never delete it when we cannot tell.
      if [ "$detector_rc" -eq 2 ]; then
        printf 'REFUSING to remove lab: orphan detector unavailable\n' >&2
        say "lab kept:    $LAB  (orphan detector unavailable; inspect before removing)"
      else
        printf 'REFUSING to remove lab: live owned process(es) still reference it\n' >&2
        say "lab kept:    $LAB  (live orphan present; inspect before removing)"
      fi
      [ "$rc" -eq 0 ] && rc=1
    elif [ "$REMOVE_LAB" -eq 1 ] && [ -f "$LAB/$MARKER_NAME" ] && \
         grep -Fq -- "$MARKER_VALUE" "$LAB/$MARKER_NAME"; then
      rm -rf -- "$LAB" && say "lab removed: $LAB"
    else
      say "lab kept:    $LAB  (remove: rm -rf -- '$LAB')"
    fi
  fi
  exit "$rc"
}
trap on_exit EXIT INT TERM

# --- 9. Create the private lab (atomic; fails if anything exists) ------------
umask 077
mkdir -m 700 -- "$LAB" 2>/dev/null || die "cannot create lab atomically (exists?): $LAB"
CREATED_LAB=1
mkdir -m 700 -- "$LAB/tests" "$LAB/tests/e2e" "$LAB/target" \
                 "$LAB/target/$PROFILE" "$LAB/tmp" "$LAB/logs" "$LAB/artifacts" || \
  die "cannot create lab subdirectories under $LAB"
printf '%s %s pid=%s\n' "$MARKER_VALUE" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$$" > "$LAB/$MARKER_NAME"

for b in hydra-core hydra-guard; do
  cp -- "$BIN_DIR/$b" "$LAB/target/$PROFILE/$b" || die "cannot stage binary $b"
  chmod 500 -- "$LAB/target/$PROFILE/$b"
  [ "$(sha256sum -- "$BIN_DIR/$b" | cut -d' ' -f1)" = \
    "$(sha256sum -- "$LAB/target/$PROFILE/$b" | cut -d' ' -f1)" ] || \
    die "staged binary hash mismatch: $b"
done
for f in "${STAGED_FILES[@]}"; do
  cp -- "$REPO_ROOT/tests/e2e/$f" "$LAB/tests/e2e/$f" || die "cannot stage harness $f"
done

# --- 10. Run suites ----------------------------------------------------------
summary="$LAB/artifacts/summary.tsv"
printf 'suite\texit\tseconds\tgate\n' > "$summary"
gate_of() {
  case "$1" in
    guard_pair) echo "Core+Guard pair contract" ;;
    flags_controls) echo "flag controls" ;;
    operations) echo "operations" ;;
    python_submitter) echo "python submitter" ;;
    farm_host) echo "farm host" ;;
    *) echo "unknown" ;;
  esac
}

# Do not leak the gate token into the suite environments.
unset HYDRA_MB_TEAM1_CONFIRM
export TMPDIR="$LAB/tmp" HYDRA_BUILD_PROFILE="$PROFILE"
export PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ulimit -c 0 2>/dev/null || true

deadline=$(( $(date +%s) + TOTAL_TIMEOUT ))

say ""
say "## suites"
for s in "${SELECTED[@]}"; do
  now=$(date +%s)
  remaining=$(( deadline - now ))
  if [ "$remaining" -lt 30 ]; then
    printf '%s\t%s\t%s\t%s\n' "$s" "skipped" "0" "$(gate_of "$s")" >> "$summary"
    say "  SKIP  $s  (total budget ${TOTAL_TIMEOUT}s exhausted; <30s left)"
    SKIPPED=$((SKIPPED + 1))
    continue
  fi
  limit=$SUITE_TIMEOUT
  [ "$remaining" -lt "$limit" ] && limit=$remaining

  log="$LAB/logs/$s.log"
  start=$(date +%s)
  # Job control gives this suite its own process group so the whole descendant
  # tree can be bounded and reaped without any global pattern.
  set -m
  ( cd "$LAB" && exec timeout --signal=TERM --kill-after=30s "${limit}s" \
      python3 "$LAB/tests/e2e/$s.py" ) >"$log" 2>&1 &
  CURRENT_PGID=$!
  set +m
  wait "$CURRENT_PGID"
  rc=$?
  elapsed=$(( $(date +%s) - start ))
  stop_group "$CURRENT_PGID" || true
  CURRENT_PGID=""
  printf '%s\t%s\t%s\t%s\n' "$s" "$rc" "$elapsed" "$(gate_of "$s")" >> "$summary"
  if [ "$rc" -eq 0 ]; then
    say "  PASS    $s  (${elapsed}s, $(gate_of "$s"))"
  elif [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    say "  TIMEOUT $s  (${elapsed}s, limit ${limit}s)"
    FAILURES=$((FAILURES + 1))
  else
    say "  FAIL    $s  (exit $rc, ${elapsed}s)"
    FAILURES=$((FAILURES + 1))
  fi
done

say ""
say "## summary: $summary"
say "logs kept in $LAB/logs (0700, never printed; inspect only on failure)"
say "NOT RUN: 128-flow stress / performance gate (no Guard-plane harness exists; removed with the proxy plane)"
say "no service, listener, firewall, qdisc or config was modified"

[ "$FAILURES" -eq 0 ] || exit 1
[ "$SKIPPED" -eq 0 ] || exit 1
exit 0

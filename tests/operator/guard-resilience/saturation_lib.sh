#!/usr/bin/env bash
# Shared helpers for the Guard resilience harness (TB-04 SAT-1).
#
# Sourced by driver.sh; never executed on its own.
#
# Fix round 2 (independent re-review):
#   * NO stub mode, no environment lab-prefix override, no artifact override.
#     The executed binary path is the identity path; `/proc/<pid>/exe` must match.
#   * the pre-Consumer GuardStatus probe is a typed JSON input; without a
#     measurement the monotonic gate is NOT RUN (never a synthesized zero).
#   * cgroup path/inode/max/swap are recorded at every point.
#   * the spool peak sampler is bound to the burst window with timestamps/gaps.
#   * diagnostics go to their own file.
#
# It reuses the reviewed Team1 lab primitives read-only:
#   * tests/operator/guard-team1/lib.sh
#   * tests/operator/guard-lifecycle/lifecycle_lib.sh

# shellcheck shell=bash

SAT_LIB_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SAT_TEAM1_DIR="$(cd -- "$SAT_LIB_DIR/../guard-team1" && pwd)"
SAT_LIFECYCLE_DIR="$(cd -- "$SAT_LIB_DIR/../guard-lifecycle" && pwd)"

# shellcheck source=../guard-team1/lib.sh
source "$SAT_TEAM1_DIR/lib.sh"
# shellcheck source=../guard-lifecycle/lifecycle_lib.sh
source "$SAT_LIFECYCLE_DIR/lifecycle_lib.sh"

readonly SAT_LAB_PATTERN_PREFIX="/root/hydra-guard-resilience-"
readonly SAT_MARKER_NAME=".hydra-guard-resilience-lab"
readonly SAT_MARKER_VALUE="hydra-guard-resilience"
readonly SAT_MOUNTNS_ENV="_HYDRA_GUARD_RESILIENCE_PRIVATE_MNTNS"
readonly SAT_CONFIRM_ENV="HYDRA_GUARD_RESILIENCE_CONFIRM"

readonly SAT_GUARD_SHA="6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd"
readonly SAT_CORE_SHA="89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd"
readonly SAT_OBJECT_SHA="013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410"
readonly SAT_PROBE_SHA="6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2"
readonly SAT_CONFIG_SHA="705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33"

# Parent-approved identity list for SAT-1 (explicitly NOT the run-8 integration
# manifest). The manifest file bytes are pinned to this constant.
# Baseline identity record (round 5). The old pair manifest 3e1a… is MISSING and
# is never a fallback; this measured record is the trust input.
readonly SAT_TRUSTED_MANIFEST_SHA="e73ff88197ba6039c90bf64d7777024283778c7c02196688077079442a2f4903"
readonly SAT_TRUSTED_MANIFEST_SIZE=15725
readonly SAT_IDENTITY_REVIEW_SHA="813db99a8a5a67759e232ffba8f137e0206639e013a636bf61844c26b29ba989"

readonly SAT_QUOTA_BYTES=8388608
readonly SAT_HISTORY_BYTES=1048576
readonly SAT_SEGMENT_MAX=8388608
readonly SAT_SPOOL_BOUND=$((SAT_QUOTA_BYTES + SAT_SEGMENT_MAX + 1024 * 1024))
readonly SAT_GUARD_SERVICE="guard-udp"

readonly HOST_GATE="host_attestation_operator"
readonly HOST_PENDING_MARKER="pending external operator attestation"

SAT_CASE=""
SAT_LAB_ROOT=""
SAT_TOKEN=""
SAT_TRANSPORT="udp"
SAT_DIAG_FILE=""
SAT_PROBE_STAGED=0
# Round 11 D5: case-abort bookkeeping, so postflight can distinguish "the case
# aborted before finalize" (executed identity legitimately never written) from
# "a completed run lost its identity" (a real FAIL).
SAT_CASE_REACHED_FINALIZE=0
SAT_ABORT_STAGE=""
CORE_RUNNING=0
# Round 11 D5: the real error text from the last failed bootstrap attempt.
BOOTSTRAP_ERROR=""

# ---------------------------------------------------------------------------
# Diagnostics go to their own file, never to the contract status.
# ---------------------------------------------------------------------------

# Sub-second wall clock for event ordering (I3). `date +%s.%N` avoids the
# second-granularity flakiness that made a correct run FAIL near a boundary.
sat_now_epoch() { date +%s.%N; }

sat_diag() {
  local gate="$1" result="$2" reason="${3:-}"
  [ -n "${SAT_DIAG_FILE:-}" ] || return 0
  printf '%s\t%s\t%s\n' "$gate" "$result" "$reason" >> "$SAT_DIAG_FILE"
  say "  DIAG     $gate $result${reason:+ ($reason)}"
}

# ---------------------------------------------------------------------------
# Pure cap / loss / path decisions.
# ---------------------------------------------------------------------------

sat_burst_caps_ok() {
  local packets="${1:-}" payload="${2:-}" rate="${3:-}" seconds="${4:-}" bytes="${5:-}"
  local hp=30000 hpay=512 hrate=750 hsec=60 hbytes=20971520
  local value
  for value in "$packets" "$payload" "$rate" "$seconds" "$bytes"; do
    case "$value" in ''|*[!0-9]*) return 1 ;; esac
  done
  [ "$packets" -gt 0 ] && [ "$packets" -le "$hp" ] || return 1
  [ "$payload" -gt 0 ] && [ "$payload" -le "$hpay" ] || return 1
  [ "$rate" -gt 0 ] && [ "$rate" -le "$hrate" ] || return 1
  [ "$seconds" -gt 0 ] && [ "$seconds" -le "$hsec" ] || return 1
  [ "$bytes" -gt 0 ] && [ "$bytes" -le "$hbytes" ] || return 1
  return 0
}

sat_loss_reason() {
  local quota="${1:-}" queue="${2:-}"
  case "$quota" in ''|*[!0-9]*) quota=0 ;; esac
  case "$queue" in ''|*[!0-9]*) queue=0 ;; esac
  if [ "$quota" -gt 0 ]; then printf 'quota_full\n'
  elif [ "$queue" -gt 0 ]; then printf 'queue_full\n'
  else printf 'none\n'
  fi
}

sat_ack_ok() {
  local ack="${1:-}" durable="${2:-}"
  case "$ack" in ''|*[!0-9]*) return 1 ;; esac
  case "$durable" in ''|*[!0-9]*) return 1 ;; esac
  [ "$ack" -le "$durable" ]
}

sat_spool_pressure() {
  local quota="${1:-}" bytes="${2:-}" threshold
  case "$quota" in ''|*[!0-9]*) quota=0 ;; esac
  case "$bytes" in ''|*[!0-9]*) bytes=0 ;; esac
  threshold=$(( SAT_QUOTA_BYTES * 9 / 10 ))
  if [ "$quota" -gt 0 ] || [ "$bytes" -ge "$threshold" ]; then
    printf 'observed\n'
  else
    printf 'not\n'
  fi
}

sat_case_phases() {
  case "${1:-}" in
    spool_cap) printf 'preflight saturation postflight\n' ;;
    kernel_ring) printf 'preflight kernel-ring postflight\n' ;;
    resource) printf 'preflight idle load soak postflight\n' ;;
    *) return 1 ;;
  esac
}

sat_required_gates() {
  local case="$1" phase="$2"
  python3 "$SAT_LIB_DIR/verify_saturation.py" gate-names --case "$case" 2>/dev/null \
    | awk -F'|' -v p="$phase" '$1==p {print $2}'
}

sat_default_caps() {
  case "${1:-}" in
    spool_cap)
      printf 'max_packets=30000 payload=512 max_rate=750 max_seconds=60 max_bytes=20971520\n' ;;
    kernel_ring)
      printf 'max_packets=8000 payload=64 max_rate=5000 max_seconds=3 max_bytes=1048576\n' ;;
    resource)
      printf 'max_packets=60000 payload=128 max_rate=200 max_seconds=60 max_bytes=8388608\n' ;;
    *) return 1 ;;
  esac
}

sat_owned_lab_root_ok() {
  local path="${1:-}" prefix="${2:-}"
  case "$path" in
    *"/../"*|*"/.."|*"/./"*|*"/.") printf 'traversal\n'; return 0 ;;
  esac
  case "$path" in
    "$prefix"*) ;;
    *) printf 'outside\n'; return 0 ;;
  esac
  local rest="${path#"$prefix"}"
  case "$rest" in
    ''|*/*) printf 'outside\n'; return 0 ;;
  esac
  printf 'ok\n'
}

sat_lab_removal_decision() {
  local path="$1" prefix="$2" normalised="$3" owner_uid="$4" current_uid="$5" marker="$6"
  local shape
  shape="$(sat_owned_lab_root_ok "$path" "$prefix")"
  if [ "$shape" != "ok" ]; then printf '%s\n' "$shape"; return 0; fi
  if [ "$normalised" != "$path" ]; then printf 'not-normalised\n'; return 0; fi
  if [ "$owner_uid" != "$current_uid" ]; then printf 'not-owned\n'; return 0; fi
  if [ "$marker" != "yes" ]; then printf 'no-marker\n'; return 0; fi
  printf 'ok\n'
}

# Pure: the executed binary must be a regular file, not a symlink, and (when the
# run is root) root-owned and not group/world writable. When `require_exec` is 1
# (the default, used for the file that is actually executed) it must also have an
# execute bit. A 0400 staged file is refused as `not-executable`. Output:
# ok|symlink|missing|bad-mode|not-executable|not-root-owned|group-writable|world-writable.
sat_staged_file_decision() {
  local regular="$1" symlink="$2" owner_uid="$3" mode="$4" current_uid="$5" require_exec="${6:-1}"
  [ "$symlink" = "1" ] && { printf 'symlink\n'; return 0; }
  [ "$regular" = "1" ] || { printf 'missing\n'; return 0; }
  case "$mode" in ''|*[!0-7]*) printf 'bad-mode\n'; return 0 ;; esac
  if [ "$require_exec" = "1" ]; then
    [ $(( 0$mode & 0111 )) -ne 0 ] || { printf 'not-executable\n'; return 0; }
  fi
  if [ "$current_uid" = "0" ]; then
    [ "$owner_uid" = "0" ] || { printf 'not-root-owned\n'; return 0; }
    [ $(( 0$mode & 020 )) -eq 0 ] || { printf 'group-writable\n'; return 0; }
    [ $(( 0$mode & 002 )) -eq 0 ] || { printf 'world-writable\n'; return 0; }
  fi
  printf 'ok\n'
}

# Pure: the `artifacts_unchanged_after` verdict and reason. A missing
# executed-identity.json is a distinct, honest reason (the specific artifact is
# named), not the generic "an artifact changed". Output: "<RESULT> <reason>".
#   sat_artifacts_verdict <artifacts_changed:0|1> <identity_path> <present:0|1> \
#                         <ok:0|1> [reached_finalize:0|1] [abort_stage]
#
# `executed-identity.json` is only written once a run has actually committed to
# running (Core started AND the lab admin user exists). A case that aborts before
# finalize therefore never wrote it, and FAIL ("missing") would be a false claim
# about the run; that case is NOT RUN, naming the abort stage. A run that reached
# finalize and still has no identity file is a real FAIL. The default
# `reached_finalize=1` keeps every existing caller strict.
sat_artifacts_verdict() {
  local changed="$1" identity_path="$2" present="$3" ok="$4"
  local reached="${5:-1}" stage="${6:-}"
  if [ "$changed" = "1" ]; then printf 'FAIL an artifact changed\n'; return 0; fi
  if [ "$present" != "1" ]; then
    if [ "$reached" = "1" ]; then
      printf 'FAIL executed identity artifact is missing: %s\n' "$identity_path"; return 0
    fi
    if [ -n "$stage" ]; then
      printf 'NOT RUN case aborted before finalize (stage: %s); executed identity was never written\n' \
        "$stage"
    else
      printf 'NOT RUN case aborted before finalize; executed identity was never written\n'
    fi
    return 0
  fi
  if [ "$ok" != "1" ]; then
    printf 'FAIL executed identity does not match the executed binary\n'; return 0
  fi
  printf 'PASS executed binaries re-hashed and /proc identity matched\n'
}

# The explicit RUST_LOG the Core child must see. The readiness wait depends on
# Core logging `core management API ready` at info level (app.rs:304), so an
# inherited RUST_LOG=warn in the operator shell would abort every run at
# core_start. The harness therefore sets its own level for the Core child only; it
# never modifies the operator's environment, and product logging is unchanged.
# SAT_CORE_RUST_LOG overrides the harness default if an operator wants more detail.
sat_core_rust_log() { printf '%s\n' "${SAT_CORE_RUST_LOG:-info}"; }

# Start Core and wait for genuine readiness.
#
# `lifecycle_start_core` proves the child identity, the lab uid and that the API
# port listens. The port listens at app.rs:247, before the app.rs:304
# startup-complete log, so that alone does not mean Core finished starting; the
# bounded `sat_wait_core_startup_complete` closes that gap. Bootstrap is NOT part
# of Core start: a bootstrap failure must never be reported as "Core did not
# start" (round-11 D5).
sat_start_core() {
  API_PORT="$(free_loopback_port)" || return 1
  # O1: an explicit level for the Core child only. The assignment-prefix form sets
  # RUST_LOG for the duration of the function call (so the Core grandchild inherits
  # it) and restores the caller's value afterwards.
  RUST_LOG="$(sat_core_rust_log)" lifecycle_start_core "$API_PORT" || return 1
  sat_wait_core_startup_complete "$SAT_LAB_ROOT/logs/core.log" 20 || return 1
  CORE_RUNNING=1
  return 0
}

# Create the lab admin user and attribute any failure to `bootstrap_user`. Core is
# already known to be running here, so `sat_start_attribution` names the bootstrap
# stage and the diagnostic never claims "Core did not start".
sat_bootstrap_lab_user() {
  local attribution suffix=""
  if sat_bootstrap_user; then
    return 0
  fi
  attribution="$(sat_start_attribution "${CORE_RUNNING:-0}" bootstrap_user)"
  # Only claim Core is running when it actually is.
  [ "${CORE_RUNNING:-0}" = "1" ] && suffix=" (Core is running)"
  sat_diag "$attribution" FAIL \
    "lab admin user was not created: ${BOOTSTRAP_ERROR:-bootstrap failed}${suffix}"
  return 1
}

# Precise Core-start failure attribution: distinguish "the process never came up"
# from "the process is up but never logged startup-complete". Never claims Core
# did not start when it did (round-11 D5).
sat_core_start_failure_reason() {
  if [ -n "${CORE_PID:-}" ] && [ -d "/proc/$CORE_PID" ]; then
    printf 'Core process is running (pid %s) but never logged its startup-complete line\n' \
      "$CORE_PID"
  else
    printf 'Core process did not start\n'
  fi
}

# Pure: why the saturation gates have no producer result. When the case aborted,
# the stage is named, so status.tsv distinguishes a Core start failure from a lab
# admin user bootstrap failure instead of reporting one generic reason.
sat_not_run_reason() {
  if [ "${SAT_CASE_REACHED_FINALIZE:-0}" = "1" ]; then
    printf 'the producer recorded no result for this gate\n'
  elif [ -n "${SAT_ABORT_STAGE:-}" ]; then
    printf 'case aborted before finalize (stage: %s); the producer recorded no result for this gate\n' \
      "$SAT_ABORT_STAGE"
  else
    printf 'case aborted before finalize; the producer recorded no result for this gate\n'
  fi
}

# Emit the `artifacts_unchanged_after` postflight row.
#
# `sat_artifacts_verdict` returns a space-separated "<RESULT> <reason>" string and
# NOT RUN is TWO words. A naive `${verdict%% *}` would emit result `NOT` and reason
# `RUN case aborted…`, which every consumer (`read_status`, `_acceptance_impl`,
# `record`, `result_count`) treats as an unknown result. Split on the two-word
# prefix explicitly so the result column is exactly PASS / FAIL / NOT RUN and the
# reason is the remainder (round-12 B1).
# sat_record_artifacts_verdict <verdict-string>
sat_record_artifacts_verdict() {
  local verdict="$1"
  case "$verdict" in
    "NOT RUN "*) record postflight "artifacts_unchanged_after" "NOT RUN" "${verdict#NOT RUN }" ;;
    "PASS "*)    record postflight "artifacts_unchanged_after" "PASS" "${verdict#PASS }" ;;
    "FAIL "*)    record postflight "artifacts_unchanged_after" "FAIL" "${verdict#FAIL }" ;;
    *)           record postflight "artifacts_unchanged_after" "$verdict" "" ;;
  esac
}

# The `artifacts_unchanged_after` postflight gate: re-hash the executed artifacts,
# read the executed identity, and record the verdict. Kept here (not in driver.sh)
# so the tests exercise the real recording path, including the row it emits.
sat_postflight_artifacts() {
  local artifacts_changed=0 identity identity_present=0 identity_ok=0 verdict
  [ "$(sha256_of "$(realpath -- "$CORE_BIN" 2>/dev/null)" 2>/dev/null || echo "")" = "$SAT_CORE_SHA" ] || artifacts_changed=1
  [ "$(sha256_of "$(realpath -- "$GUARD_BIN" 2>/dev/null)" 2>/dev/null || echo "")" = "$SAT_GUARD_SHA" ] || artifacts_changed=1
  [ "$(sha256_of "$OBJECT" 2>/dev/null || echo "")" = "$SAT_OBJECT_SHA" ] || artifacts_changed=1
  [ "$(sha256_of "$PROBE" 2>/dev/null || echo "")" = "$SAT_PROBE_SHA" ] || artifacts_changed=1
  [ "$(sha256_of "$GUARD_CONFIG_FILE" 2>/dev/null || echo "")" = "$SAT_CONFIG_SHA" ] || artifacts_changed=1
  identity="$SAT_LAB_ROOT/artifacts/executed-identity.json"
  if [ -e "$identity" ]; then
    identity_present=1
    if python3 - "$identity" <<'PYEOF'
import json, sys
try:
    data = json.load(open(sys.argv[1]))
except Exception:
    raise SystemExit(1)
raise SystemExit(0 if data.get("exe_matches") is True else 1)
PYEOF
    then
      identity_ok=1
    fi
  fi
  verdict="$(sat_artifacts_verdict "$artifacts_changed" "$identity" "$identity_present" \
    "$identity_ok" "${SAT_CASE_REACHED_FINALIZE:-0}" "${SAT_ABORT_STAGE:-}")"
  sat_record_artifacts_verdict "$verdict"
}

# Pure: which diagnostic owns a startup failure. A Core that is not running is a
# `core_start` failure; a Core that is running (startup-complete) whose lab admin
# user could not be created is a `bootstrap_user` failure. They are never merged
# into one "Core did not start" message.
#   sat_start_attribution <core_running:0|1> <stage>
sat_start_attribution() {
  local core_running="$1" stage="$2"
  case "$stage" in
    bootstrap_user)
      [ "$core_running" = "1" ] && { printf 'bootstrap_user\n'; return 0; }
      printf 'core_start\n'; return 0
      ;;
  esac
  printf 'core_start\n'
}

# ---------------------------------------------------------------------------
# Confirm, root, scope, bounds.
# ---------------------------------------------------------------------------

sat_require_confirm() {
  [ "${HYDRA_GUARD_RESILIENCE_CONFIRM:-}" = "yes" ] || \
    die "set $SAT_CONFIRM_ENV=yes only on the authorized team1 VM after review"
}

sat_scope_check() {
  local file="$1" meta uid mode
  [ -n "$file" ] || die "approved scope path is empty"
  case "$file" in
    /root/*) ;;
    *) die "approved scope file must live under /root (got $file)" ;;
  esac
  [ -e "$file" ] || die "approved scope file missing: $file"
  [ ! -L "$file" ] || die "approved scope file must not be a symlink: $file"
  [ -f "$file" ] || die "approved scope must be a regular file: $file"
  meta="$(stat -c '%u %a' -- "$file" 2>/dev/null)" || die "cannot stat $file"
  uid="${meta%% *}"
  mode="${meta##* }"
  scope_file_permissions_ok "$mode" "$uid" || \
    die "approved scope must be private root-owned (mode 0600/0400, owner root); got mode=$mode uid=$uid"
  grep -Fxq "scope=guard-resilience" "$file" || \
    die "approved scope must declare scope=guard-resilience"
  grep -Fxq "address=$TEAM1_ADDRESS" "$file" || \
    die "approved scope must declare address=$TEAM1_ADDRESS"
  grep -Fxq "authorized=yes" "$file" || die "approved scope must declare authorized=yes"
  grep -Eq '^operator=[^[:space:]].*$' "$file" || die "approved scope must name the operator"
  say "scope:     explicit private root-owned guard-resilience attestation accepted ($file)"
}

sat_check_bounds() {
  local cg memory_max cpu_max swap_max quota period
  if ! cg="$(cgroup_path_for_self)"; then
    record preflight "sat_bounds_scope" FAIL "not on a cgroup v2 host"
    return 1
  fi
  memory_max="$(cat "$cg/memory.max" 2>/dev/null || echo "")"
  cpu_max="$(cat "$cg/cpu.max" 2>/dev/null || echo "")"
  swap_max="$(cat "$cg/memory.swap.max" 2>/dev/null || echo "absent")"
  case "$memory_max" in
    ''|*[!0-9]*) record preflight "sat_bounds_scope" FAIL "memory.max is not bounded ($memory_max)"; return 1 ;;
  esac
  [ "$memory_max" -le $((2 * 1024 * 1024 * 1024)) ] || {
    record preflight "sat_bounds_scope" FAIL "memory.max $memory_max exceeds 2 GiB"; return 1; }
  quota="${cpu_max%% *}"
  period="${cpu_max##* }"
  case "$quota" in ''|*[!0-9]*) record preflight "sat_bounds_scope" FAIL "cpu.max is not bounded ($cpu_max)"; return 1 ;; esac
  case "$period" in ''|*[!0-9]*) record preflight "sat_bounds_scope" FAIL "cpu.max period invalid ($cpu_max)"; return 1 ;; esac
  [ "$period" -gt 0 ] || { record preflight "sat_bounds_scope" FAIL "cpu.max period is zero"; return 1; }
  [ "$quota" -le $((2 * period)) ] || {
    record preflight "sat_bounds_scope" FAIL "cpu.max $cpu_max exceeds 200%"; return 1; }
  if [ "$swap_max" = "absent" ] || [ "$swap_max" != "0" ]; then
    record preflight "sat_bounds_scope" FAIL \
      "memory.swap.max must be 0 for the bounded lab (got $swap_max)"
    return 1
  fi
  record preflight "sat_bounds_scope" PASS \
    "memory.max=$memory_max memory.swap.max=$swap_max cpu.max=$cpu_max"
  return 0
}

# ---------------------------------------------------------------------------
# Artifact identity: the executed binary IS the identity file (Critical 3).
# ---------------------------------------------------------------------------

# sat_verify_artifacts <core> <guard> <object> <probe> <config> <identity-record> <review> <out-json>
#
# Hashes the actual executed binaries and the three support artifacts, rejects
# symlinks/non-root ownership/writable modes when root, pins the identity record
# and binds its external review.
#
# Writes the bounded verification JSON to <out-json>. The caller decides where
# that is: during the read-only preflight it is a private buffer, never the
# not-yet-created lab (C1).
sat_verify_artifacts() {
  local out="$8"
  python3 - "$SAT_LIB_DIR" "$1" "$2" "$3" "$4" "$5" "$6" "${7:-}" "$out" "$(id -u)" <<'PYEOF'
import json, os, sys
(lib, core, guard, obj, probe, config, manifest, review, out, uid) = sys.argv[1:]
sys.path.insert(0, lib)
import verify_saturation as vs

problems = []
def staged(label, path):
    if os.path.islink(path):
        problems.append(f"{label}: symlink refused")
        return None
    if not os.path.isfile(path):
        problems.append(f"{label}: missing or not a regular file")
        return None
    real = os.path.realpath(path)
    st = os.stat(real)
    if uid == "0":
        if st.st_uid != 0:
            problems.append(f"{label}: not root-owned")
        if st.st_mode & 0o022:
            problems.append(f"{label}: group/world writable")
    return real

paths = {}
for label, path in (("core", core), ("guard", guard), ("object", obj),
                    ("probe", probe), ("config", config)):
    real = staged(label, path)
    if real:
        paths[label] = real
ok_hashes, observed, hash_problems = vs.verify_artifacts(paths)
problems.extend(hash_problems)
trusted, manifest_sha, trust_reason = vs.manifest_trust(manifest)
if not trusted:
    problems.append(trust_reason)
try:
    record = json.load(open(manifest))
except Exception:
    record = None
bound, bind_problems = vs.manifest_binding(record) if record is not None else (False, [])
problems.extend(bind_problems)
review_ok, review_reason = vs.identity_review_verdict(review)
if not review_ok:
    problems.append(review_reason)
embedded = vs.embedded_object_digest(guard)
if embedded is not None and embedded != vs.APPROVED["object"]:
    problems.append(f"embedded object {embedded} != approved {vs.APPROVED['object']}")
# The executed binaries must be exactly the identity files.
if paths.get("core") != os.path.realpath(core) or paths.get("guard") != os.path.realpath(guard):
    problems.append("executed binary is not the identity file")
result = {
    "ok": ok_hashes and trusted and bound and review_ok and not problems,
    "observed": observed,
    "realpaths": paths,
    "manifest_sha256": manifest_sha,
    "manifest_trusted": trusted,
    "identity_record_bound": bound,
    "identity_review_sha256": vs.IDENTITY_REVIEW_SHA,
    "identity_review_ok": review_ok,
    "embedded_object_sha256": embedded,
    "embedded_checked": embedded is not None,
    "problems": problems,
}
json.dump(result, open(out, "w"), indent=2, sort_keys=True)
raise SystemExit(0 if result["ok"] else 1)
PYEOF
}

# ---------------------------------------------------------------------------
# Read-only preflight, run BEFORE any owned lab exists (C1 / I1).
#
# The verification JSON is buffered in a private 0700 temporary directory; the
# lab is never written before `sat_prepare_lab_root`. A supplied-but-invalid
# probe tool is a hard stop (SAT_PREFLIGHT_EXIT=2) before any probe or Guard/Core
# execution — it is never swallowed.
# ---------------------------------------------------------------------------

sat_preflight_buffer_dir() {
  local base="${TMPDIR:-/tmp}"
  local dir
  dir="$(mktemp -d "$base/hydra-guard-resilience-preflight.XXXXXX" 2>/dev/null)" || return 1
  chmod 0700 -- "$dir" 2>/dev/null || { rm -rf -- "$dir"; return 1; }
  printf '%s\n' "$dir"
}

# Pure: may this exact path be removed? Output: ok|outside|symlink|not-dir|
# not-owned|bad-mode|not-normalised. The buffer is only ever a private 0700
# directory this process created under the derived prefix.
sat_preflight_buffer_removable() {
  local path="$1" prefix="$2" real="$3" owner="$4" mode="$5" uid="$6" is_dir="$7" link="$8"
  [ -n "$path" ] && [ -n "$prefix" ] || { printf 'outside\n'; return 0; }
  case "$path" in
    "$prefix"*) ;;
    *) printf 'outside\n'; return 0 ;;
  esac
  case "${path#"$prefix"}" in
    ''|*/*) printf 'outside\n'; return 0 ;;
  esac
  [ "$link" = "1" ] && { printf 'symlink\n'; return 0; }
  [ "$is_dir" = "1" ] || { printf 'not-dir\n'; return 0; }
  [ "$real" = "$path" ] || { printf 'not-normalised\n'; return 0; }
  [ "$owner" = "$uid" ] || { printf 'not-owned\n'; return 0; }
  [ "$mode" = "700" ] || { printf 'bad-mode\n'; return 0; }
  printf 'ok\n'
}

sat_preflight_buffer_prefix() {
  printf '%s/hydra-guard-resilience-preflight.\n' "${TMPDIR:-/tmp}"
}

sat_preflight_buffer_cleanup() {
  local dir="${SAT_PREFLIGHT_TMPDIR:-}"
  if [ -n "$dir" ]; then
    local decision
    decision="$(sat_preflight_buffer_removable "$dir" "$(sat_preflight_buffer_prefix)" \
      "$(realpath -m -- "$dir" 2>/dev/null)" \
      "$(stat -c '%u' -- "$dir" 2>/dev/null)" \
      "$(stat -c '%a' -- "$dir" 2>/dev/null)" \
      "$(id -u)" \
      "$([ -d "$dir" ] && echo 1 || echo 0)" \
      "$([ -L "$dir" ] && echo 1 || echo 0)")"
    if [ "$decision" = "ok" ]; then
      rm -rf --one-file-system -- "$dir" 2>/dev/null || true
    elif [ -e "$dir" ]; then
      # Never unlink an unproven path; keep it as evidence and report it.
      warn "refusing to remove the preflight buffer ($decision): $dir"
    fi
  fi
  SAT_PREFLIGHT_TMPDIR=""
  SAT_ARTIFACT_VERIFY_BUFFER=""
}

sat_preflight_readonly() {
  SAT_PREFLIGHT_OK=1
  SAT_PREFLIGHT_EXIT=1
  SAT_ARTIFACTS_OK=0; SAT_BOUNDS_OK=0; SAT_PROBE_TOOL_OK=0
  SAT_ARTIFACT_VERIFY_BUFFER=""
  SAT_PREFLIGHT_TMPDIR="$(sat_preflight_buffer_dir)" || {
    say "preflight: cannot create a private buffer directory"
    SAT_PREFLIGHT_OK=0
    SAT_PREFLIGHT_EXIT=1
    return 1
  }
  SAT_ARTIFACT_VERIFY_BUFFER="$SAT_PREFLIGHT_TMPDIR/artifact-verify.json"
  sat_verify_artifacts "$CORE_BIN" "$GUARD_BIN" "$OBJECT" "$PROBE" \
    "$GUARD_CONFIG_FILE" "$MANIFEST" "$IDENTITY_REVIEW" \
    "$SAT_ARTIFACT_VERIFY_BUFFER" && SAT_ARTIFACTS_OK=1
  sat_check_bounds && SAT_BOUNDS_OK=1
  # A supplied probe tool must verify. A missing tool is simply absent (the
  # monotonic gate becomes NOT RUN); an invalid one is a refusal, not a skip.
  if [ -n "${PROBE_TOOL:-}" ]; then
    if sat_probe_tool_check "$PROBE_TOOL" "$PROBE_APPROVAL"; then
      SAT_PROBE_TOOL_OK=1
    else
      SAT_PREFLIGHT_OK=0
      SAT_PREFLIGHT_EXIT=2
    fi
  fi
  [ "$SAT_ARTIFACTS_OK" -eq 1 ] && [ "$SAT_BOUNDS_OK" -eq 1 ] || SAT_PREFLIGHT_OK=0
  if [ "$SAT_PREFLIGHT_OK" -ne 1 ]; then
    # A failed preflight leaves no buffer behind (and no lab, since none exists).
    sat_preflight_buffer_cleanup
    return 1
  fi
  return 0
}

# Persist the buffered verification into the lab and replay the verdicts. Called
# only after `sat_prepare_lab_root`, so the lab exists.
sat_preflight_record() {
  local ok=1
  local persist_ok=1
  mkdir -p -- "$SAT_LAB_ROOT/artifacts" 2>/dev/null || persist_ok=0
  if [ -n "${SAT_ARTIFACT_VERIFY_BUFFER:-}" ] && [ -s "$SAT_ARTIFACT_VERIFY_BUFFER" ]; then
    cp -- "$SAT_ARTIFACT_VERIFY_BUFFER" "$SAT_LAB_ROOT/artifacts/artifact-verify.json" \
      2>/dev/null || persist_ok=0
  else
    persist_ok=0
  fi
  sat_preflight_buffer_cleanup
  if [ "${SAT_ARTIFACTS_OK:-0}" -eq 1 ] && [ "$persist_ok" -eq 1 ]; then
    record preflight "sat_artifacts_unchanged" PASS \
      "executed Core/Guard + object/probe/config hashed; identity record pinned to $SAT_TRUSTED_MANIFEST_SHA and bound to the approved review"
  else
    if [ "${SAT_ARTIFACTS_OK:-0}" -eq 1 ]; then
      record preflight "sat_artifacts_unchanged" FAIL \
        "the verification JSON could not be persisted into the lab"
    else
      record preflight "sat_artifacts_unchanged" FAIL \
        "an artifact, the embedded object, ownership/mode, the identity record or its review failed"
    fi
    ok=0
  fi
  if [ "${SAT_BOUNDS_OK:-0}" -eq 1 ]; then
    record preflight "sat_bounds_scope" PASS "2 GiB / 0-swap / 200% cgroup scope verified"
  else
    record preflight "sat_bounds_scope" FAIL "the 2 GiB / 0-swap / 200% scope was not proven"
    ok=0
  fi
  sat_write_source_manifest || ok=0
  record preflight "sat_case_id" PASS "case=$CASE"
  record preflight "sat_scope_attestation" PASS \
    "private root-owned guard-resilience attestation accepted"
  [ "$ok" -eq 1 ]
}

# Write the complete harness source manifest (I-4).
sat_write_source_manifest() {
  local out="$SAT_LAB_ROOT/artifacts/source-manifest.txt"
  python3 - "$SAT_LIB_DIR" "$out" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
from verify_saturation import write_source_manifest
write_source_manifest(sys.argv[1], sys.argv[2])
PYEOF
}

# Record the executed identity: the realpath + sha of each binary, the PID and
# starttime, and the hash of /proc/<pid>/exe while the process is running.
sat_executed_identity() {
  local out="$1" core_pid="$2" guard_pid="$3"
  python3 - "$out" "$core_pid" "$guard_pid" "$CORE_BIN" "$GUARD_BIN" <<'PYEOF'
import hashlib, json, os, sys
out, core_pid, guard_pid, core_bin, guard_bin = sys.argv[1:]
core_pid, guard_pid = int(core_pid), int(guard_pid)

def starttime(pid):
    stat = open(f"/proc/{pid}/stat").read()
    return int(stat.rsplit(")", 1)[1].split()[19])

def exe_hash(pid):
    h = hashlib.sha256()
    with open(f"/proc/{pid}/exe", "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def exe_path(pid):
    return os.readlink(f"/proc/{pid}/exe")

core_real = os.path.realpath(core_bin)
guard_real = os.path.realpath(guard_bin)
data = {
    "core_path": os.path.abspath(core_bin),
    "core_realpath": core_real,
    "core_sha256": hashlib.sha256(open(core_real, "rb").read()).hexdigest(),
    "core_pid": core_pid,
    "core_starttime": starttime(core_pid),
    "core_proc_exe": exe_path(core_pid),
    "core_proc_exe_sha256": exe_hash(core_pid),
    "guard_path": os.path.abspath(guard_bin),
    "guard_realpath": guard_real,
    "guard_sha256": hashlib.sha256(open(guard_real, "rb").read()).hexdigest(),
    "guard_pid": guard_pid,
    "guard_starttime": starttime(guard_pid),
    "guard_proc_exe": exe_path(guard_pid),
    "guard_proc_exe_sha256": exe_hash(guard_pid),
}
# `/proc/<pid>/exe` must resolve to the same file that was hashed.
data["exe_matches"] = (
    data["core_proc_exe"] == core_real and data["guard_proc_exe"] == guard_real
)
json.dump(data, open(out, "w"), indent=2, sort_keys=True)
raise SystemExit(0 if data["exe_matches"] else 1)
PYEOF
}

# ---------------------------------------------------------------------------
# Status recording and diagnostics separation.
# ---------------------------------------------------------------------------

sat_fill_missing_not_run() {
  local case="$1" phase="$2" reason="$3" gate
  while IFS= read -r gate; do
    [ -n "$gate" ] || continue
    if grep -Fq $'\t'"$gate"$'\t' "$RESULTS_FILE" 2>/dev/null; then
      continue
    fi
    record "$phase" "$gate" "NOT RUN" "$reason"
  done < <(sat_required_gates "$case" "$phase")
}

# ---------------------------------------------------------------------------
# Lab lifecycle.
# ---------------------------------------------------------------------------

sat_ensure_private_mount_namespace() {
  local private=0 marker=0 action
  if lifecycle_mount_namespace_is_private; then private=1; fi
  if [ "${!SAT_MOUNTNS_ENV:-}" = "1" ]; then marker=1; fi
  action="$(mountns_reexec_action "$private" "$marker")"
  case "$action" in
    proceed) return 0 ;;
    fail) die "not in a private mount namespace after re-exec; refusing to touch $NETNS_DIR" ;;
    reexec)
      command -v unshare >/dev/null 2>&1 || die "unshare is required for the private mount namespace"
      export "$SAT_MOUNTNS_ENV=1"
      exec unshare --mount --propagation private -- "$0" "$@"
      die "exec unshare --mount failed"
      ;;
  esac
}

sat_prepare_lab_root() {
  local decision
  decision="$(sat_owned_lab_root_ok "$SAT_LAB_ROOT" "$SAT_LAB_PATTERN_PREFIX")"
  [ "$decision" = "ok" ] || die "lab root must be a strict direct child of $SAT_LAB_PATTERN_PREFIX (got $decision)"
  [ ! -L "$SAT_LAB_ROOT" ] || die "lab root must not be a symlink"
  [ ! -e "$SAT_LAB_ROOT" ] || die "lab root already exists: $SAT_LAB_ROOT"
  sat_apply_lab_layout "$SAT_LAB_ROOT" || \
    die "cannot create the lab layout (Core needs an owned private 0700 core/)"
  printf '%s %s pid=%s\n' "$SAT_MARKER_VALUE" "$(now_utc)" "$$" > "$SAT_LAB_ROOT/$SAT_MARKER_NAME"
  OWNED_LAB_CREATED=1
  LAB_ROOT="$SAT_LAB_ROOT"
  SAT_DIAG_FILE="$SAT_LAB_ROOT/artifacts/diagnostics.tsv"
  : > "$SAT_DIAG_FILE"
  say "lab:       $SAT_LAB_ROOT"
}

# Create the lab subdirectories and set the private modes their children require.
# Core refuses a database parent that it does not own or that has any group/world
# bit (apps/hydra-core/src/infrastructure/db/mod.rs protect_storage: uid == euid
# and mode & 0o077 == 0). The Guard socket parent (`run/`) and `artifacts/` are
# 0700 for the probe. `mkdir` creates each directory owned by the running uid;
# the explicit chmod makes the mode independent of the ambient umask, so a
# too-permissive default umask can never leave `core/` at 0755.
sat_apply_lab_layout() {
  local root="$1" uid
  [ -n "$root" ] || return 1
  mkdir -p -- "$root"/{run,guard,core,logs,fixture,artifacts,preflight/baseline,preflight/postflight} || \
    return 1
  chmod 0700 -- "$root" "$root/run" "$root/guard" "$root/core" "$root/artifacts" || return 1
  uid="$(id -u)"
  # Core's exact predicate: owned by the running uid and no group/world bits.
  [ "$(stat -c '%u' -- "$root/core" 2>/dev/null)" = "$uid" ] || return 1
  [ "$(stat -c '%a' -- "$root/core" 2>/dev/null)" = "700" ] || return 1
  return 0
}

sat_create_netns() {
  local gate="$1"
  capture_netns_baseline
  if ! ip netns add "$NS_SRV" 2>/dev/null; then
    record preflight "$gate" FAIL "netns add failed"
    return 1
  fi
  track_netns "$NS_SRV"
  # `ip netns add` mounts a tmpfs at /run/netns when no mount existed. Record
  # exactly what this run created (including the absent-baseline case) so
  # cleanup_netns_mount can prove ownership and remove only our mount.
  if ! record_netns_ownership; then
    record preflight "$gate" FAIL \
      "cannot attribute the $NETNS_DIR mount created by ip netns add"
    return 1
  fi
  if ! ip netns add "$NS_CLI" 2>/dev/null; then
    record preflight "$gate" FAIL "client netns add failed"
    return 1
  fi
  track_netns "$NS_CLI"
  if ! ip -n "$NS_SRV" link add "$VETH_SRV" type veth peer name "$VETH_CLI" 2>/dev/null; then
    record preflight "$gate" FAIL "veth add failed"
    return 1
  fi
  if ! ip -n "$NS_SRV" link set "$VETH_CLI" netns "$NS_CLI" 2>/dev/null; then
    record preflight "$gate" FAIL "veth move failed"
    return 1
  fi
  ip -n "$NS_SRV" addr add "${SUBNET}.1/30" dev "$VETH_SRV" 2>/dev/null || {
    record preflight "$gate" FAIL "server address failed"; return 1; }
  ip -n "$NS_CLI" addr add "${SUBNET}.2/30" dev "$VETH_CLI" 2>/dev/null || {
    record preflight "$gate" FAIL "client address failed"; return 1; }
  ip -n "$NS_SRV" link set lo up 2>/dev/null
  ip -n "$NS_CLI" link set lo up 2>/dev/null
  ip -n "$NS_SRV" link set "$VETH_SRV" up 2>/dev/null
  ip -n "$NS_CLI" link set "$VETH_CLI" up 2>/dev/null
  record preflight "$gate" PASS "$NS_SRV/$NS_CLI on ${SUBNET}.0/30"
  return 0
}

# ---------------------------------------------------------------------------
# Config + Core snapshot rendering.
# ---------------------------------------------------------------------------

sat_write_config() {
  python3 - "$SAT_LIB_DIR" "$SAT_LAB_ROOT" "$LAB_UID" "$SAT_TOKEN" "$SAT_OBJECT_SHA" \
    "$VETH_SRV" "$SUBNET" "$SAT_LAB_ROOT/guard/guard.toml" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
from verify_saturation import render_config
_, lib_dir, lab_root, uid, token, obj, veth, subnet, out = sys.argv
text = render_config(
    lab_root=lab_root, lab_uid=int(uid), token=token, object_sha=obj,
    veth=veth, subnet=subnet, transport="udp",
)
open(out, "w", encoding="utf-8").write(text)
PYEOF
}

sat_write_core_snapshot() {
  python3 - "$SAT_LIB_DIR" "$VETH_SRV" "$SUBNET" "$SAT_LAB_ROOT/core/snapshot.json" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
from verify_saturation import render_core_snapshot
_, lib_dir, veth, subnet, out = sys.argv
open(out, "w", encoding="utf-8").write(render_core_snapshot(veth=veth, subnet=subnet))
PYEOF
}

sat_config_check() {
  local rc=0 config_ok=0 snapshot_ok=0
  python3 "$SAT_LIB_DIR/verify_saturation.py" check-config \
    --config "$SAT_LAB_ROOT/guard/guard.toml" --lab-uid "$LAB_UID" \
    > "$SAT_LAB_ROOT/artifacts/config-shape.json" 2>&1 && config_ok=1 || rc=1
  python3 "$SAT_LIB_DIR/verify_saturation.py" check-snapshot \
    --snapshot "$SAT_LAB_ROOT/core/snapshot.json" \
    > "$SAT_LAB_ROOT/artifacts/snapshot-shape.json" 2>&1 && snapshot_ok=1 || rc=1
  "$GUARD_BIN" --config "$SAT_LAB_ROOT/guard/guard.toml" --check \
    > "$SAT_LAB_ROOT/artifacts/config-check.txt" 2>&1 || rc=1
  python3 - "$SAT_LAB_ROOT/artifacts/config-result.json" "$config_ok" "$snapshot_ok" "$rc" \
    "$LAB_UID" "$SAT_LAB_ROOT/guard/guard.toml" <<'PYEOF'
import json, sys, tomllib
out, config_ok, snapshot_ok, rc, lab_uid, config_path = sys.argv[1:]
try:
    allowed = tomllib.load(open(config_path, "rb")).get("allowed_core_uid")
except Exception:
    allowed = None
json.dump({"config_ok": config_ok == "1", "snapshot_ok": snapshot_ok == "1",
           "guard_check_ok": rc == "0",
           "allowed_core_uid": allowed, "lab_uid": int(lab_uid),
           "allowed_core_uid_matches": allowed == int(lab_uid)},
          open(out, "w"), indent=2, sort_keys=True)
PYEOF
  return "$rc"
}

# ---------------------------------------------------------------------------
# Guard / Core start.
# ---------------------------------------------------------------------------

sat_start_guard() {
  if ! lifecycle_start_guard "$GUARD_BIN" "$SAT_LAB_ROOT/guard/guard.toml"; then
    sat_diag sat_guard_launcher FAIL "guard launcher failed or child identity unproven"
    return 1
  fi
  wait_for_socket "$SAT_LAB_ROOT/run/guard.sock" 15
}

sat_guard_attachment_evidence() {
  local out="$1"
  python3 - "$SAT_LIB_DIR" "$GUARD_PID" "$out" <<'PYEOF'
import json, sys
lib, guard_pid, out = sys.argv[1:]
sys.path.insert(0, lib)
import kernel_counters as kc

programs = kc._bpftool_json("prog", "show")
if not isinstance(programs, list):
    json.dump({"available": False, "reason": "bpftool prog show failed or bpftool is absent"},
              open(out, "w"), indent=2, sort_keys=True)
    raise SystemExit(0)
guard_programs = [p for p in programs if isinstance(p, dict)
                  and p.get("name") in kc.GUARD_PROGRAM_NAMES]
if not guard_programs:
    json.dump({"available": False, "reason": "no guard_ingress/guard_egress program is loaded"},
              open(out, "w"), indent=2, sort_keys=True)
    raise SystemExit(0)
links = kc._bpftool_json("link", "show")
attached = set()
if isinstance(links, list):
    for link in links:
        if isinstance(link, dict) and "tcx" in str(link.get("attach_type", "")):
            attached.add(str(link.get("prog_id")))
ingress = "attached" if any(
    p.get("name") == "guard_ingress" and str(p.get("id")) in attached for p in guard_programs
) else "detached"
egress = "attached" if any(
    p.get("name") == "guard_egress" and str(p.get("id")) in attached for p in guard_programs
) else "detached"
json.dump({
    "available": True, "ingress": ingress, "egress": egress,
    "capture_enabled": True, "kernel_object_sha256": None, "guard_pid": guard_pid,
    "programs": [p.get("name") for p in guard_programs],
}, open(out, "w"), indent=2, sort_keys=True)
PYEOF
}

sat_start_fixture() {
  lifecycle_start_in_netns "$NS_SRV" "$SAT_LAB_ROOT/fixture/server.pid" \
    "$SAT_LAB_ROOT/logs/fixture-server.log" "$(command -v python3)" "$NS_SRV" \
    python3 "$SAT_TEAM1_DIR/fixture.py" server \
      --bind "${SUBNET}.1" --tcp-port "$TCP_PORT" --udp-port "$UDP_PORT" \
      --extra-udp-port "$OUT_OF_SCOPE_PORT" \
      --log "$SAT_LAB_ROOT/fixture/server.jsonl" --ready "$SAT_LAB_ROOT/fixture/ready" \
      --max-seconds 900 || return 1
  FIXTURE_PID="$STARTED_PID"
  wait_for_file "$SAT_LAB_ROOT/fixture/ready" 10
}

# ---------------------------------------------------------------------------
# Core startup readiness (D5).
#
# Source evidence (apps/hydra-core/src/app.rs):
#   :235  control.seed_snapshot(snapshot)          startup seeding
#   :247  tokio::net::TcpListener::bind(listen)    the port `ss` sees
#   :268  proxy::spawn_capture_consumer            background writer starts
#   :285  guard_client::spawn_capture_consumer
#   :304  tracing::info!(%listen, "core management API ready")
#   :317  diagnostics.resume_favorites             periodic writer starts
#   :353  axum_server::from_tcp(listener)          server actually serves
#
# The port listens at :247, BEFORE the :304 startup-complete log, so
# `lifecycle_wait_api_ready` (an `ss` check) can return while Core has not yet
# finished starting. The :304 line is emitted after `Database::open` migrations,
# every module open, `control.seed_snapshot` and the background task spawns, so it
# is a genuine "Core finished starting" signal.
#
# There is NO unauthenticated readiness endpoint: `/api/v1/system/proxy`
# (api/mod.rs:187) and `/api/v1/system/guard` (:258) both require a Bearer token,
# and no user exists before this bootstrap, so an endpoint cannot be the
# pre-bootstrap readiness signal.
#
# The only true "database quiescent" check is acquiring the SQLite write lock.
# That is deliberately NOT the readiness gate: after :304 the capture consumer
# drains the spool and `resume_favorites` writes every 2 s, so quiescence is not a
# stable state here. Quiescence is instead demanded exactly where it is needed —
# by the bounded write-lock retry inside `sat_bootstrap_user`.
readonly SAT_CORE_READY_MARKER="core management API ready"

# Pure: the readiness marker string (single source of truth for the log check).
sat_core_startup_marker() { printf '%s\n' "$SAT_CORE_READY_MARKER"; }

# Pure: does this core.log show that Core finished starting?
# sat_core_startup_complete <core.log> -> 0 ready, 1 not ready
sat_core_startup_complete() {
  local log="${1:-}"
  [ -n "$log" ] && [ -f "$log" ] || return 1
  grep -Fq -- "$SAT_CORE_READY_MARKER" "$log" 2>/dev/null
}

# Bounded wait for the startup-complete marker. Fails closed (never hangs) and
# fails fast if the Core process has already exited.
# sat_wait_core_startup_complete [core.log] [seconds]
sat_wait_core_startup_complete() {
  local log="${1:-${SAT_LAB_ROOT:-}/logs/core.log}" seconds="${2:-20}" waited=0
  while [ "$waited" -lt $((seconds * 10)) ]; do
    if sat_core_startup_complete "$log"; then return 0; fi
    # A vanished /proc entry means Core died; waiting longer cannot help. This is
    # a file test, not a signal to the process.
    if [ -n "${CORE_PID:-}" ] && [ ! -d "/proc/$CORE_PID" ]; then return 1; fi
    sleep 0.1
    waited=$((waited + 1))
  done
  return 1
}

# ---------------------------------------------------------------------------
# Lab admin user bootstrap (D5).
#
# `hydra-core create user` re-opens the same database and runs every migration
# inside one write transaction (apps/hydra-core/src/app.rs:96-104 ->
# infrastructure/db/mod.rs:28-60) with a per-connection `busy_timeout(3 s)`. While
# the live Core drains the capture spool the write lock is contended, and that
# single 3 s window can be exceeded. The harness therefore retries the SAME
# reviewed CLI invocation a bounded number of times with real backoff. Core's busy
# timeout, WAL mode and the user-creation path are untouched: no direct SQL, no
# pre-created user.
# ---------------------------------------------------------------------------

# Bounded attempt count (finite, small).
sat_bootstrap_attempts() { printf '5\n'; }

# Real, growing backoff between attempts (seconds). Attempt 1 never sleeps.
sat_bootstrap_backoff_seconds() {
  local attempt="${1:-1}"
  case "$attempt" in
    1) printf '1\n' ;;
    2) printf '2\n' ;;
    3) printf '4\n' ;;
    4) printf '8\n' ;;
    *) printf '16\n' ;;
  esac
}

# Pure: is this bootstrap output a lock-contention (retryable) error?
# sat_is_busy_error <text> -> busy|not-busy
sat_is_busy_error() {
  local text="${1:-}"
  case "$text" in
    *"database is locked"*|*"database table is locked"*|*"SQLITE_BUSY"*|*"Error code 5"*)
      printf 'busy\n' ;;
    *) printf 'not-busy\n' ;;
  esac
}

# The real error text from a bootstrap log: the last non-empty line, which is
# what the CLI printed (e.g. `Error code 5: database is locked`).
sat_bootstrap_error_line() {
  local log="${1:-}"
  [ -n "$log" ] && [ -f "$log" ] || { printf '\n'; return 0; }
  awk 'NF { last = $0 } END { print last }' "$log" 2>/dev/null
}

# One bootstrap attempt. A seam so offline tests can exercise the retry loop
# without a Core binary; production always calls the reviewed helper.
sat_bootstrap_invoke() {
  local log="$1"
  printf '%s\n' "$LAB_PASSWORD" | python3 "$SAT_TEAM1_DIR/bootstrap_user.py" \
    --core "$CORE_BIN" --database "$SAT_LAB_ROOT/core/core.sqlite3" \
    --key "$SAT_LAB_ROOT/core/jwt.pem" --username "$LAB_USER" \
    > "$log" 2>&1
}

# Create the lab admin user with a bounded retry on SQLITE_BUSY. Fails closed with
# the real error text in BOOTSTRAP_ERROR; never retries unboundedly and never
# retries a non-busy error.
sat_bootstrap_user() {
  LAB_USER="lab-admin-$SAT_TOKEN"
  LAB_PASSWORD="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  BOOTSTRAP_ERROR=""
  local attempts attempt=1 log rc=0 sleep_s
  attempts="$(sat_bootstrap_attempts)"
  while : ; do
    if [ "$attempt" -eq 1 ]; then
      log="$SAT_LAB_ROOT/logs/bootstrap-user.log"
    else
      log="$SAT_LAB_ROOT/logs/bootstrap-user-attempt-$attempt.log"
    fi
    sat_bootstrap_invoke "$log"; rc=$?
    [ "$rc" -eq 0 ] && break
    # Retry only genuine lock contention, and only within the bound.
    [ "$(sat_is_busy_error "$(cat "$log" 2>/dev/null)")" = "busy" ] || break
    [ "$attempt" -lt "$attempts" ] || break
    sleep_s="${SAT_BOOTSTRAP_SLEEP:-$(sat_bootstrap_backoff_seconds "$attempt")}"
    [ "$sleep_s" -gt 0 ] 2>/dev/null && sleep "$sleep_s"
    attempt=$((attempt + 1))
  done
  if [ "$rc" -ne 0 ]; then
    BOOTSTRAP_ERROR="$(sat_bootstrap_error_line "$log")"
    [ -n "$BOOTSTRAP_ERROR" ] || BOOTSTRAP_ERROR="bootstrap failed (exit $rc)"
    unset LAB_PASSWORD
    LAB_PASSWORD=""
  fi
  return "$rc"
}

# ---------------------------------------------------------------------------
# Pre-Consumer GuardStatus probe (ACTUAL tool CLI + schema; C5 / PJ-1..PJ-8).
#
# The probe lives in tests/operator/guard-status-probe and is reviewed
# separately. Its contract (READ-ONLY, do not invent aliases):
#   guard-status-probe --point t0|t1|t2 --socket <approved UDS>
#                      [--expect-instance ID --expect-epoch UUID]
#                      --timeout-ms <=5000 --output <file under the same lab>
# t0 learns instance/epoch; t1/t2 require both pins.
# ---------------------------------------------------------------------------

readonly SAT_PROBE_TIMEOUT_MS=2000
readonly SAT_PROBE_MAX_TIMEOUT_MS=5000
# Outer wrapper bound; the probe's own deadline is 2 s.
readonly SAT_PROBE_WRAPPER_SECONDS=15

# Verify the probe executable as a sixth reviewed artifact: root-owned, regular
# file, not a symlink, not group/world writable, and its SHA-256 must equal the
# SHA approved by the parent handoff. A caller flag cannot override this.
# sat_probe_tool_check <tool-path> <approval-file> -> 0 ok, 1 refuse
sat_probe_tool_check() {
  local tool="$1" approval="$2" verdict sha
  if [ -z "$tool" ]; then
    sat_diag sat_probe_tool NOT_RUN \
      "no --probe-tool; the pre-Consumer GuardStatus probe is not available"
    return 1
  fi
  if [ -L "$tool" ]; then
    sat_diag sat_probe_tool FAIL "probe tool is a symlink"
    return 1
  fi
  if [ ! -f "$tool" ]; then
    sat_diag sat_probe_tool FAIL "probe tool is missing or not a regular file"
    return 1
  fi
  # The operator-supplied source need not be executable: the harness stages a
  # 0700 copy into the private lab and executes that copy (sat_probe_stage_tool).
  # The staged copy is what must be executable (sat_probe_tool_reverify). The
  # source is still refused if it is a symlink, foreign-owned or group/world
  # writable.
  verdict="$(sat_staged_file_decision 1 0 \
    "$(stat -c '%u' -- "$tool" 2>/dev/null || echo unknown)" \
    "$(stat -c '%a' -- "$tool" 2>/dev/null || echo unknown)" "$(id -u)" 0)"
  if [ "$verdict" != "ok" ]; then
    sat_diag sat_probe_tool FAIL "probe tool is not a safe staged file ($verdict)"
    return 1
  fi
  sha="$(sha256_of "$tool")"
  size="$(stat -c '%s' -- "$tool" 2>/dev/null || echo 0)"
  if ! python3 - "$SAT_LIB_DIR" "$approval" "$sha" "$size" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
import verify_saturation as vs
approval, sha, size = sys.argv[2], sys.argv[3], int(sys.argv[4] or 0)
if sha in vs.PROBE_SUPERSEDED_SHAS:
    print(f"probe tool {sha} is a superseded/unapproved historical binary")
    raise SystemExit(1)
if sha != vs.PROBE_CANDIDATE_SHA:
    print(f"probe tool sha {sha} != pinned binary {vs.PROBE_CANDIDATE_SHA}")
    raise SystemExit(1)
if size != vs.PROBE_CANDIDATE_SIZE:
    print(f"probe tool size {size} != pinned {vs.PROBE_CANDIDATE_SIZE}")
    raise SystemExit(1)
verdict = vs.probe_approval_verdict(approval, actual_sha=sha)
print(verdict["reason"])
raise SystemExit(0 if verdict["approved"] else 1)
PYEOF
  then
    sat_diag sat_probe_tool NOT_RUN \
      "probe approval/hash handoff is pending; no runtime probe will be executed"
    return 1
  fi
  sat_diag sat_probe_tool PASS "probe tool verified (sha256=$sha, approved handoff)"
  return 0
}

# The probe requires the immediate socket parent to be 0700 and the lab root to
# be private; the driver owns that layout. It also stages the verified probe into
# the private lab at 0700 so the executed file's mode never depends on how the
# operator staged the source.
sat_probe_prepare_layout() {
  mkdir -p -- "$SAT_LAB_ROOT/artifacts" "$SAT_LAB_ROOT/run" "$SAT_LAB_ROOT/guard" || return 1
  # The probe requires the immediate socket parent (run/) and artifacts/ to be
  # root-owned 0700. mkdir -p uses the ambient umask, so set it explicitly.
  chmod 0700 -- "$SAT_LAB_ROOT" "$SAT_LAB_ROOT/run" "$SAT_LAB_ROOT/artifacts" \
    "$SAT_LAB_ROOT/guard" || return 1
  sat_probe_stage_tool || return 1
  return 0
}

# Copy a source file to <dest> and force mode 0700, independent of the ambient
# umask and of the source mode. This is the harness staging step: a 0400 source
# still yields a 0700 executable. Returns 0 only when the copy exists at 0700.
sat_stage_probe() {
  local src="$1" dest="$2"
  [ -n "$src" ] && [ -n "$dest" ] || return 1
  [ -f "$src" ] && [ ! -L "$src" ] || return 1
  cp -f -- "$src" "$dest" || return 1
  chmod 0700 -- "$dest" || return 1
  [ "$(stat -c '%a' -- "$dest" 2>/dev/null)" = "700" ] || return 1
  return 0
}

# Stage the verified probe into the private lab (run/) at 0700 and switch
# PROBE_TOOL to that copy. Staged once per run. A no-op when no verified probe is
# configured, so the layout step still works for runs without a probe.
sat_probe_stage_tool() {
  [ "${SAT_PROBE_TOOL_OK:-0}" -eq 1 ] || return 0
  [ -n "${PROBE_TOOL:-}" ] || return 0
  [ "${SAT_PROBE_STAGED:-0}" -eq 1 ] && return 0
  local dest="$SAT_LAB_ROOT/run/guard-status-probe"
  sat_stage_probe "$PROBE_TOOL" "$dest" || return 1
  # The staged copy must still be the pinned, executable probe bytes.
  sat_probe_tool_reverify "$dest" || return 1
  PROBE_TOOL="$dest"
  SAT_PROBE_STAGED=1
  return 0
}

# Re-verify the staged probe tool immediately before each execution (M-TOC):
# still a regular, non-symlink, root-owned, non-group/world-writable, executable
# file with the pinned size and SHA-256. A mutated or non-executable tool must
# never be executed. This is a root-controlled directory, so this narrows the
# race window; it is not an adversarial TOCTOU proof.
# sat_probe_tool_reverify [tool-path] -> 0 ok, 1 refuse
sat_probe_tool_reverify() {
  local tool="${1:-${PROBE_TOOL:-}}" verdict sha size
  [ -n "$tool" ] || return 1
  [ -L "$tool" ] && return 1
  [ -f "$tool" ] || return 1
  verdict="$(sat_staged_file_decision 1 0 \
    "$(stat -c '%u' -- "$tool" 2>/dev/null || echo unknown)" \
    "$(stat -c '%a' -- "$tool" 2>/dev/null || echo unknown)" "$(id -u)" 1)"
  [ "$verdict" = "ok" ] || return 1
  sha="$(sha256_of "$tool")"
  size="$(stat -c '%s' -- "$tool" 2>/dev/null || echo 0)"
  if ! python3 - "$SAT_LIB_DIR" "$sha" "$size" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
import verify_saturation as vs
sha, size = sys.argv[2], int(sys.argv[3] or 0)
if sha in vs.PROBE_SUPERSEDED_SHAS:
    raise SystemExit(1)
if sha != vs.PROBE_CANDIDATE_SHA or size != vs.PROBE_CANDIDATE_SIZE:
    raise SystemExit(1)
PYEOF
  then
    return 1
  fi
  return 0
}

# sat_probe_call <point> <output> [expect-instance] [expect-epoch]
sat_probe_call() {
  local point="$1" out="$2" instance="${3:-}" epoch="${4:-}"
  # Hard precondition (I1): the probe is executed only when the tool and handoff
  # verified in preflight. An absent/invalid tool never reaches this point.
  if [ "${SAT_PROBE_TOOL_OK:-0}" -ne 1 ] || [ -z "${PROBE_TOOL:-}" ]; then
    sat_diag "sat_probe_$point" "NOT RUN" \
      "the probe tool was not verified; no probe is executed"
    return 1
  fi
  # Re-check the actual staged bytes/owner/mode immediately before execution.
  if ! sat_probe_tool_reverify; then
    sat_diag "sat_probe_$point" FAIL \
      "the staged probe tool changed after preflight; refusing to execute it"
    return 1
  fi
  local -a args=(--point "$point" --socket "$SAT_LAB_ROOT/run/guard.sock"
                 --timeout-ms "$SAT_PROBE_TIMEOUT_MS" --output "$out")
  if [ -n "$instance" ] && [ -n "$epoch" ]; then
    args+=(--expect-instance "$instance" --expect-epoch "$epoch")
  fi
  # Never overwrite an existing measurement from this run.
  if [ -e "$out" ]; then
    sat_diag "sat_probe_$point" FAIL "refusing to overwrite an existing output file"
    return 1
  fi
  # Capture the real exit status before any `if`/`!` negation: `$?` after `if !`
  # is the status of the negation (0 on failure), which previously masked a real
  # exec failure as "exit 0".
  local probe_rc=0
  timeout "$SAT_PROBE_WRAPPER_SECONDS" "$PROBE_TOOL" "${args[@]}" \
       > "$SAT_LAB_ROOT/logs/probe-$point.stdout" 2> "$SAT_LAB_ROOT/logs/probe-$point.stderr" \
    || probe_rc=$?
  if [ "$probe_rc" -ne 0 ]; then
    sat_diag "sat_probe_$point" FAIL "probe invocation failed (exit $probe_rc)"
    return 1
  fi
  if [ ! -s "$out" ]; then
    sat_diag "sat_probe_$point" FAIL "probe wrote no measurement"
    return 1
  fi
  return 0
}

# One probe point. The probe only writes `<lab>/artifacts/<bounded>.json` and
# refuses to clobber an existing file, so every path is per-run unique.
sat_probe_point_path() {
  printf '%s/artifacts/status-%s-%s.json\n' "$SAT_LAB_ROOT" "$SAT_TOKEN" "$1"
}

# T0: before the burst, no Core consumer, no pins (instance/epoch are learned).
sat_probe_t0() {
  local out; out="$(sat_probe_point_path t0)"
  sat_probe_prepare_layout || { sat_diag sat_probe_layout FAIL "cannot set the lab layout"; return 1; }
  sat_probe_call t0 "$out" || return 1
  if ! python3 - "$SAT_LIB_DIR" "$out" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
from verify_saturation import read_probe_measurement
m = read_probe_measurement(sys.argv[2], expected_point="t0")
open(sys.argv[2] + ".pins", "w", encoding="utf-8").write(m["instance_id"] + "\n" + m["epoch_id"] + "\n")
PYEOF
  then
    sat_diag sat_probe_t0 FAIL "T0 measurement does not match the probe schema"
    return 1
  fi
  PROBE_INSTANCE="$(sed -n 1p "$out.pins")"
  PROBE_EPOCH="$(sed -n 2p "$out.pins")"
  rm -f -- "$out.pins"
  sat_diag sat_probe_t0 PASS "t0 measured (instance=$PROBE_INSTANCE epoch=$PROBE_EPOCH)"
  return 0
}

# T1/T2: both require the instance and epoch pins learned at T0, so a later
# sample cannot silently describe a different Guard or a different epoch.
sat_probe_pinned_point() {
  local point="$1" out; out="$(sat_probe_point_path "$point")"
  if [ -z "${PROBE_INSTANCE:-}" ] || [ -z "${PROBE_EPOCH:-}" ]; then
    sat_diag "sat_probe_$point" "NOT RUN" "no T0 pins; the pinned measurement is unavailable"
    return 1
  fi
  sat_probe_prepare_layout || return 1
  sat_probe_call "$point" "$out" "$PROBE_INSTANCE" "$PROBE_EPOCH" || return 1
  if ! python3 - "$SAT_LIB_DIR" "$out" "$point" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
from verify_saturation import read_probe_measurement
read_probe_measurement(sys.argv[2], expected_point=sys.argv[3])
PYEOF
  then
    sat_diag "sat_probe_$point" FAIL "$point measurement does not match the probe schema"
    return 1
  fi
  sat_diag "sat_probe_$point" PASS "$point measured with the T0 pins"
  return 0
}

# Merge the three validated points into one series record. Any schema, pin,
# identity, socket or truncation problem means the series is not usable.
sat_probe_finalize() {
  local t0 t1 t2 merged
  t0="$(sat_probe_point_path t0)"; t1="$(sat_probe_point_path t1)"
  t2="$(sat_probe_point_path t2)"; merged="$SAT_LAB_ROOT/artifacts/probe-$SAT_TOKEN.json"
  if [ ! -s "$t0" ] || [ ! -s "$t1" ] || [ ! -s "$t2" ]; then
    sat_diag sat_probe_join "NOT RUN" "a probe point measurement is missing"
    return 1
  fi
  if ! python3 - "$SAT_LIB_DIR" "$t0" "$t1" "$t2" "$merged" <<'PYEOF'
import json, sys
sys.path.insert(0, sys.argv[1])
import verify_saturation as vs
points = {
    name: vs.read_probe_measurement(path, expected_point=name)
    for name, path in (("t0", sys.argv[2]), ("t1", sys.argv[3]), ("t2", sys.argv[4]))
}
json.dump(vs.merge_probe_measurements(points), open(sys.argv[5], "w"),
          indent=2, sort_keys=True)
PYEOF
  then
    sat_diag sat_probe_join "NOT RUN" \
      "the three probe points do not form one measured series (schema/pins/identity/truncation)"
    return 1
  fi
  sat_diag sat_probe_join PASS "t0/t1/t2 measured, pinned and merged"
  return 0
}

# ---------------------------------------------------------------------------
# Evidence readers (read-only).
# ---------------------------------------------------------------------------

sat_api_status() {
  local out="$1"
  printf '%s\n' "$LAB_PASSWORD" | python3 "$SAT_LIB_DIR/verify_saturation.py" status \
    --base "http://127.0.0.1:$API_PORT" --origin "https://localhost:$API_PORT" \
    --api-port "$API_PORT" --user "$LAB_USER" --out "$out" > "$SAT_LAB_ROOT/logs/status.log" 2>&1
}

# D6: the durable-sequence bound for the out-of-scope scan. The Core messages
# endpoint exposes no message count, so one flow's message total is bounded by the
# observed durable sequence. Use the larger of the supplied spool-state files so
# the bound is conservative; an unreadable state contributes nothing and the scan
# then keeps its conservative fixed floor (fail-closed).
# sat_scan_durable_bound <state-file>...
sat_scan_durable_bound() {
  python3 - "$@" <<'PYEOF'
import json, sys
best = 0
for path in sys.argv[1:]:
    try:
        value = json.load(open(path)).get("durable_seq", 0)
    except Exception:
        continue
    if isinstance(value, int) and not isinstance(value, bool):
        best = max(best, value)
print(best)
PYEOF
}

# sat_flows_scan [durable-seq]
sat_flows_scan() {
  local out="$SAT_LAB_ROOT/artifacts/flows.json" durable="${1:-}"
  local -a extra=()
  case "$durable" in
    ''|*[!0-9]*) ;;                 # no observed sequence -> fixed floor
    *) [ "$durable" -gt 0 ] && extra=(--durable-seq "$durable") ;;
  esac
  printf '%s\n' "$LAB_PASSWORD" | python3 "$SAT_LIB_DIR/verify_saturation.py" flows \
    --base "http://127.0.0.1:$API_PORT" --origin "https://localhost:$API_PORT" \
    --api-port "$API_PORT" --user "$LAB_USER" --out-of-scope-port "$OUT_OF_SCOPE_PORT" \
    "${extra[@]}" \
    --out "$out" > "$SAT_LAB_ROOT/logs/flows.log" 2>&1
}

sat_spool_state() {
  local out="$1" mode="${2:-}" attempt
  for attempt in 1 2 3 4 5; do
    if python3 - "$SAT_LIB_DIR" "$SAT_LAB_ROOT/guard/spool" "$out" "$mode" <<'PYEOF'
import json, sys
sys.path.insert(0, sys.argv[1])
from verify_saturation import read_spool_state
path, out, mode = sys.argv[2], sys.argv[3], sys.argv[4]
state = read_spool_state(path + "/state.json", verify_checksum=(mode != "--no-checksum"))
json.dump(state, open(out, "w", encoding="utf-8"), indent=2, sort_keys=True)
PYEOF
    then
      return 0
    fi
    sleep 0.2
  done
  return 1
}

sat_db_evidence() {
  local epoch="$1" out="$2"
  python3 "$SAT_LIB_DIR/verify_saturation.py" db \
    --db "$SAT_LAB_ROOT/core/core.sqlite3" --service "$SAT_GUARD_SERVICE" --epoch "$epoch" > "$out" 2>&1
}

# cgroup identity + events + swap at one point (I-2).
sat_cgroup_sample() {
  local out="$1" cg
  cg="$(cgroup_path_for_self)" || return 1
  python3 - "$cg" "$out" <<'PYEOF'
import json, os, sys
cg, out = sys.argv[1], sys.argv[2]
events = {}
try:
    for line in open(cg + "/memory.events"):
        parts = line.split()
        if len(parts) == 2:
            events[parts[0]] = int(parts[1])
except OSError:
    events = {}
try:
    peak = int(open(cg + "/memory.peak").read().strip())
except (OSError, ValueError):
    peak = None
try:
    swap_max = open(cg + "/memory.swap.max").read().strip()
except OSError:
    swap_max = "absent"
try:
    memory_max = open(cg + "/memory.max").read().strip()
except OSError:
    memory_max = None
try:
    inode = os.stat(cg).st_ino
except OSError:
    inode = None
json.dump({"memory_events": events, "memory_peak": peak,
           "memory_swap_max": swap_max, "memory_max": memory_max,
           "cgroup_path": cg, "cgroup_inode": inode},
          open(out, "w"), indent=2, sort_keys=True)
PYEOF
}

# Spool peak sampler bound to the burst window (I-3). Records timestamps, the
# burst-start binding, sample count and the maximum gap between samples.
# Current on-disk spool size, in bytes.
sat_spool_bytes_now() {
  python3 - "$SAT_LAB_ROOT/guard/spool" <<'PYEOF'
import os, sys
total = 0
for dirpath, _dirs, files in os.walk(sys.argv[1]):
    for name in files:
        try:
            total += os.path.getsize(os.path.join(dirpath, name))
        except OSError:
            pass
print(total)
PYEOF
}

# sat_spool_peak_sampler <out> <seconds> <burst_file> <interval> <baseline> <ready_file>
#
# Starts BEFORE the traffic burst so the pre-burst baseline is genuinely sampled.
# It writes <ready_file> after recording `started_at` and taking the first
# sample; the driver then records `burst_start` and writes <burst_file>. At the
# end the sampler reads <burst_file> and reports its window, per-sample coverage
# (samples before/after the burst) and the maximum inter-sample gap. There is no
# claim that the peak covers bytes before the sampler started.
sat_spool_peak_sampler() {
  local out="$1" seconds="$2" burst_file="$3" interval="${4:-0.25}" baseline="${5:-0}" ready="$6"
  python3 - "$SAT_LAB_ROOT/guard/spool" "$out" "$seconds" "$interval" "$baseline" \
    "$burst_file" "$ready" "$BASHPID" <<'PYEOF'
import json, os, sys, time
(root, out, seconds, interval, baseline, burst_file, ready, pid) = sys.argv[1:]
seconds, interval, baseline = float(seconds), float(interval), int(baseline)
def size():
    total = 0
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(dirpath, name))
            except OSError:
                pass
    return total
def starttime(p):
    try:
        stat = open(f"/proc/{p}/stat").read()
        return int(stat.rsplit(")", 1)[1].split()[19])
    except Exception:
        return None
started = time.time()
# Publish readiness only after the first sample, so the driver's burst_start is
# strictly after real pre-burst sampling has begun.
first = size()
stamps = [started]
peak = first
with open(ready, "w") as handle:
    handle.write("ready\n")
deadline = started + seconds
last = started
max_gap = 0.0
while time.time() < deadline:
    time.sleep(interval)
    now = time.time()
    current = size()
    peak = max(peak, current)
    stamps.append(now)
    max_gap = max(max_gap, now - last)
    last = now
ended = time.time()
burst = None
try:
    raw = open(burst_file).read().strip()
    if raw:
        burst = float(raw)
except OSError:
    burst = None
if burst is None:
    samples_before = 0
    samples_after = len(stamps)
    burst_seen = False
else:
    samples_before = sum(1 for t in stamps if t < burst)
    samples_after = sum(1 for t in stamps if t >= burst)
    burst_seen = samples_after > 0
json.dump({"bytes": peak, "samples": len(stamps), "interval_s": interval,
           "started_at": started, "ended_at": ended,
           "burst_start_epoch": burst, "burst_start_seen": burst_seen,
           "samples_before_burst": samples_before,
           "samples_after_burst": samples_after,
           "sampler_pid": int(pid), "sampler_starttime": starttime(pid),
           "max_gap_s": max_gap, "baseline_bytes": baseline,
           "growth_bytes": max(0, peak - baseline)},
          open(out, "w"), indent=2, sort_keys=True)
PYEOF
}

# ---------------------------------------------------------------------------
# Cleanup.
# ---------------------------------------------------------------------------

sat_on_exit() {
  local rc="$1" marker_ok="no" decision hits normalised owner_uid current_uid
  trap - EXIT INT TERM
  say ""
  say "## cleanup"
  sat_preflight_buffer_cleanup || true
  cleanup_owned || true
  current_uid="$(id -u)"
  if [ "${OWNED_LAB_CREATED:-0}" -eq 1 ] && [ -f "$SAT_LAB_ROOT/$SAT_MARKER_NAME" ] && \
     grep -Fq -- "$SAT_MARKER_VALUE" "$SAT_LAB_ROOT/$SAT_MARKER_NAME"; then
    marker_ok="yes"
  fi
  decision="$(should_remove_lab "${REMOVE_LAB:-0}" "${KEEP_LAB:-0}" "$rc" "$marker_ok")"
  if [ "$decision" = "yes" ]; then
    hits="$(pgrep -f -- "$SAT_LAB_ROOT/" 2>/dev/null | grep -vx -e "$$" -e "${PPID:-0}" || true)"
    if [ -n "$hits" ]; then
      warn "refusing to remove lab: process(es) still reference $SAT_LAB_ROOT/"
      say "lab kept:  $SAT_LAB_ROOT"
    else
      normalised="$(realpath -m -- "$SAT_LAB_ROOT" 2>/dev/null)" || normalised=""
      owner_uid="$(stat -c '%u' -- "$SAT_LAB_ROOT" 2>/dev/null || echo unknown)"
      decision="$(sat_lab_removal_decision "$SAT_LAB_ROOT" "$SAT_LAB_PATTERN_PREFIX" \
        "$normalised" "$owner_uid" "$current_uid" "$marker_ok")"
      if [ "$decision" != "ok" ]; then
        warn "refusing to remove lab at deletion time: $decision"
      else
        rm -rf --one-file-system -- "$SAT_LAB_ROOT" && say "lab removed: $SAT_LAB_ROOT"
      fi
    fi
  else
    say "lab kept:  $SAT_LAB_ROOT (evidence; pass --remove-lab on a green run to delete)"
  fi
  exit "$rc"
}

sat_install_cleanup_trap() {
  trap 'sat_on_exit $?' EXIT INT TERM
}
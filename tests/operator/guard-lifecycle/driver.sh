#!/usr/bin/env bash
# TB-02b Guard/Core restart lifecycle driver — bounded, VM-only, fresh lab.
#
# This is NOT run on the build host. It is intended for the authorized team1 VM
# inside a transient cgroup scope, after independent review and after the
# separate `scope=guard-lifecycle` operator attestation exists:
#
#   HYDRA_GUARD_LIFECYCLE_CONFIRM=yes systemd-run --scope --quiet \
#     --unit=hydra-guard-lifecycle-$(date +%s) \
#     -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% \
#     /root/hydra-guard-lifecycle-driver/driver.sh \
#       --case guard_restart_same_epoch --transport tcp \
#       --approved-scope /root/guard-lifecycle-scope.txt \
#       --lab-root /root/hydra-guard-lifecycle-$(date -u +%Y%m%dT%H%M%SZ)-token \
#       --core-bin /root/hydra-guard-lifecycle-artifact/bin/hydra-core \
#       --guard-bin /root/hydra-guard-lifecycle-artifact/bin/hydra-guard \
#       --load-helper /root/hydra-guard-lifecycle-driver/guard-load-only \
#       --load-helper-sha256 6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2 \
#       --load-helper-glibc 2.34 --keep-lab
#
# One case per invocation; there is no `all`. Exit: 0 all selected gates PASS;
# 1 a gate FAILed; 2 refused; 3 a required gate is NOT RUN.
#
# Safety contract:
#   * refuses a host that does not own 10.58.57.1, lacks a private root-owned
#     `scope=guard-lifecycle` attestation, is outside the 2 GiB/200% scope, or
#     has an existing/out-of-pattern lab root;
#   * refuses the known pre-fix Guard 4438e6f0 as the serving build for the
#     epoch-reset cases 2/3 and as the new side of an upgrade; it is allowed only
#     as the old starting binary of an approved old→new pair;
#   * never performs a same-artifact "upgrade"; without a distinct approved
#     old/new pair the upgrade case is explicitly NOT RUN (exit 3);
#   * signals only PIDs recorded by track_pid, after a start-time/executable
#     re-check; no pkill and no production PID;
#   * creates one fresh private lab root and a private mount namespace; removes
#     only resources it created, and the lab only with --remove-lab on green;
#   * reads SQLite `mode=ro`; never seeds rows or invents Core events;
#   * never enables STRICT_RESPONSE/SHADOW/FAST; no UDP and no gRPC probe.
#
# `--dry-run` performs read-only preflight and prints the pure plan; it creates
# nothing and starts no process.

set -uo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TEAM1_DIR="$(cd -- "$SCRIPT_DIR/../guard-team1" && pwd)"

# shellcheck source=../guard-team1/lib.sh
source "$TEAM1_DIR/lib.sh"
# shellcheck source=lifecycle_lib.sh
source "$SCRIPT_DIR/lifecycle_lib.sh"
# shellcheck source=cases.sh
source "$SCRIPT_DIR/cases.sh"

readonly DEFAULT_CORE_BIN="${HOME}/.guard-build/artifact/udp-epoch-20261205/bin/hydra-core"
readonly DEFAULT_GUARD_BIN="${HOME}/.guard-build/artifact/udp-epoch-20261205/bin/hydra-guard"
readonly APPROVED_CORE_SHA="89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd"
# The current TEST pin is built from the reviewed UDP datagram-boundary and
# stale-epoch fixes; it is a bounded-validation artifact, not a release.
readonly DEFAULT_GUARD_SHA="6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd"
readonly OLD_GUARD_SHA="4438e6f0e9835f8c61fe57c8a070b0b0e6bb81f1c0c22451d76512e9664e556f"
readonly APPROVED_OBJECT_SHA="013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410"
readonly APPROVED_GUARD_CONFIG_SHA="705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33"
readonly APPROVED_PROBE_SHA="6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2"

CASE=""
TRANSPORT=""
LAB_ROOT=""
APPROVED_SCOPE=""
CORE_BIN="$DEFAULT_CORE_BIN"
GUARD_BIN="$DEFAULT_GUARD_BIN"
GUARD_NEW_BIN=""
CORE_SHA="$APPROVED_CORE_SHA"
GUARD_SHA="$DEFAULT_GUARD_SHA"
GUARD_NEW_SHA=""
OBJECT_SHA="$APPROVED_OBJECT_SHA"
GUARD_CONFIG_SHA="$APPROVED_GUARD_CONFIG_SHA"
LOAD_HELPER=""
LOAD_HELPER_SHA=""
LOAD_HELPER_GLIBC=""
GUARD_MANIFEST=""
GUARD_EXAMPLE=""
DRY_RUN=0
CASE_SUPPORTED=1
CASE_SUPPORT_REASON=""

TOKEN=""
NS_SRV=""
NS_CLI=""
VETH_SRV=""
VETH_CLI=""
ZERO_SRC_PORT=""
RESULTS_FILE=""
PREFLIGHT_FILE=""
ORIGINAL_ARGS=()

usage() {
  sed -n '2,36p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  cat <<'EOF'

Options:
  --case <guard_restart_same_epoch|guard_restart_new_epoch|
          guard_restart_new_epoch_empty_spool|core_restart|upgrade_in_place>
  --transport tcp              mandatory; UDP is out of scope
  --approved-scope <file>      private root-owned scope=guard-lifecycle attestation
  --lab-root <path>            fresh private root under /root/hydra-guard-lifecycle-*
  --core-bin <path>            default: $HOME/.guard-build/artifact/udp-epoch-20261205/bin/hydra-core
  --core-sha256 <hex>          default: 89f41a8c… (approved Core)
  --guard-bin <path>           default: $HOME/.guard-build/artifact/udp-epoch-20261205/bin/hydra-guard
  --guard-sha256 <hex>         default: 6f835ffa… (current TEST pin; not a release)
  --guard-new-bin <path>       only for upgrade_in_place; must be distinct from --guard-bin
  --guard-new-sha256 <hex>     required with --guard-new-bin; never defaulted
  --guard-manifest <path>      approved artifact manifest (proves the new Guard build)
  --object-sha256 <hex>        default: 013e95e4… (approved kernel object)
  --guard-config-sha256 <hex>  default: 705c8eda… (fixed example config)
  --load-helper <path>         default: <dir of --guard-bin>/guard-load-only
  --load-helper-sha256 <hex>   approved helper SHA-256 (required to run)
  --load-helper-glibc <x.y>    helper GLIBC requirement if the manifest states it
  (host hygiene is a separate post-run step: run `lifecycle.py finalize`
   after owned cleanup with the operator's before/after host evidence files)
  --keep-lab                   keep the lab even on a green run
  --remove-lab                 delete the lab only on a fully green run
  --dry-run                    read-only preflight/plan; create nothing
  -h, --help                   this help
EOF
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --case) CASE="${2:-}"; shift 2 ;;
      --transport) TRANSPORT="${2:-}"; shift 2 ;;
      --lab-root) LAB_ROOT="${2:-}"; shift 2 ;;
      --approved-scope) APPROVED_SCOPE="${2:-}"; shift 2 ;;
      --core-bin) CORE_BIN="${2:-}"; shift 2 ;;
      --core-sha256) CORE_SHA="${2:-}"; shift 2 ;;
      --guard-bin) GUARD_BIN="${2:-}"; shift 2 ;;
      --guard-sha256) GUARD_SHA="${2:-}"; shift 2 ;;
      --guard-new-bin) GUARD_NEW_BIN="${2:-}"; shift 2 ;;
      --guard-new-sha256) GUARD_NEW_SHA="${2:-}"; shift 2 ;;
      --guard-manifest) GUARD_MANIFEST="${2:-}"; shift 2 ;;
      --object-sha256) OBJECT_SHA="${2:-}"; shift 2 ;;
      --guard-config-sha256) GUARD_CONFIG_SHA="${2:-}"; shift 2 ;;
      --load-helper) LOAD_HELPER="${2:-}"; shift 2 ;;
      --load-helper-sha256) LOAD_HELPER_SHA="${2:-}"; shift 2 ;;
      --load-helper-glibc) LOAD_HELPER_GLIBC="${2:-}"; shift 2 ;;
      --keep-lab) KEEP_LAB=1; shift ;;
      --remove-lab) REMOVE_LAB=1; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown argument: $1" ;;
    esac
  done
  if [ -n "$GUARD_NEW_BIN" ] && [ -z "$GUARD_NEW_SHA" ]; then
    die "--guard-new-bin requires --guard-new-sha256 (the new hash is never defaulted)"
  fi
  if [ -n "$GUARD_NEW_SHA" ] && [ -z "$GUARD_NEW_BIN" ]; then
    die "--guard-new-sha256 requires --guard-new-bin"
  fi
  if [ -n "$GUARD_MANIFEST" ]; then
    [ ! -L "$GUARD_MANIFEST" ] || die "--guard-manifest must not be a symlink"
    [ -f "$GUARD_MANIFEST" ] || die "--guard-manifest is not a regular file: $GUARD_MANIFEST"
  fi
}

make_token() {
  od -An -N4 -tx1 /dev/urandom | tr -d ' \n'
}

name_resources() {
  NS_SRV="hydra-gl-${TOKEN}-s"
  NS_CLI="hydra-gl-${TOKEN}-c"
  VETH_SRV="vgl${TOKEN}s"
  VETH_CLI="vgl${TOKEN}c"
}

resolve_load_helper() {
  if [ -z "$LOAD_HELPER" ]; then
    LOAD_HELPER="$(dirname -- "$GUARD_BIN")/$LIFECYCLE_LOAD_HELPER_NAME"
  fi
}

lifecycle_plan_json() {
  local -a args=(
    plan --case "$CASE" --guard-sha "$GUARD_SHA"
  )
  [ -n "$GUARD_NEW_SHA" ] && args+=(--guard-new-sha "$GUARD_NEW_SHA")
  [ -n "$GUARD_MANIFEST" ] && args+=(--guard-manifest "$GUARD_MANIFEST")
  python3 "$SCRIPT_DIR/lifecycle.py" "${args[@]}"
}

# Refuse an unapproved artifact / an old pre-fix Guard for the epoch-reset cases.
# The upgrade case is different: without a distinct approved pair it is NOT RUN,
# so the harness still writes an explicit status file and exits non-zero.
validate_case_support() {
  local plan supported reason
  plan="$(lifecycle_plan_json)" || die "cannot evaluate the case plan"
  supported="$(printf '%s' "$plan" | python3 -c \
    'import json,sys; print("yes" if json.load(sys.stdin).get("supported") else "no")' 2>/dev/null)" || \
    die "cannot parse the case plan"
  reason="$(printf '%s' "$plan" | python3 -c \
    'import json,sys; print(json.load(sys.stdin).get("reason",""))' 2>/dev/null)"
  CASE_SUPPORT_REASON="$reason"
  if [ "$supported" = "yes" ]; then
    CASE_SUPPORTED=1
    return 0
  fi
  CASE_SUPPORTED=0
  if [ "$CASE" = "upgrade_in_place" ]; then
    say "NOT RUN: $reason"
    return 0
  fi
  die "$reason"
}

verify_guard_new_preflight() {
  [ "$CASE" = "upgrade_in_place" ] || return 0
  [ "$CASE_SUPPORTED" = "1" ] || return 0
  local actual
  [ ! -L "$GUARD_NEW_BIN" ] || die "new Guard binary must not be a symlink: $GUARD_NEW_BIN"
  [ -f "$GUARD_NEW_BIN" ] || die "new Guard binary missing: $GUARD_NEW_BIN"
  actual="$(sha256_of "$GUARD_NEW_BIN")"
  [ "$actual" = "$GUARD_NEW_SHA" ] || \
    die "new Guard sha256 $actual != supplied $GUARD_NEW_SHA"
  say "  guard-new: sha256=$actual"
}

preflight_checks() {
  if glibc_check; then
    preflight_record "glibc_2_39_or_newer" PASS "$(getconf GNU_LIBC_VERSION)"
  else
    preflight_record "glibc_2_39_or_newer" FAIL \
      "$(getconf GNU_LIBC_VERSION 2>/dev/null || echo unavailable)"
  fi
  if kernel_check; then
    preflight_record "kernel_6_6_or_newer" PASS "$(uname -r)"
  else
    preflight_record "kernel_6_6_or_newer" FAIL "$(uname -r)"
  fi
  if command -v bpftool >/dev/null 2>&1; then
    preflight_record "bpftool_present" PASS "$(bpftool version 2>/dev/null | head -1)"
  else
    preflight_record "bpftool_present" "NOT RUN" "bpftool missing; production BPF baseline cannot be read"
  fi
  if command -v unshare >/dev/null 2>&1; then
    preflight_record "unshare_present" PASS "$(command -v unshare)"
  else
    preflight_record "unshare_present" "NOT RUN" "unshare missing; no private mount namespace"
  fi
  if command -v zstd >/dev/null 2>&1; then
    preflight_record "zstd_present" PASS "$(command -v zstd)"
  else
    preflight_record "zstd_present" "NOT RUN" \
      "zstd CLI missing; the read-only _zstd table decoder cannot run"
  fi
  lifecycle_verify_binary "core" "$CORE_BIN" "$CORE_SHA"
  lifecycle_verify_binary "guard" "$GUARD_BIN" "$GUARD_SHA"
  lifecycle_verify_guard_example
  lifecycle_verify_load_helper
  lifecycle_check_route_conflict
}

create_lab() {
  umask 077
  mkdir -m 700 -- "$LAB_ROOT" 2>/dev/null || die "cannot create lab atomically (exists?): $LAB_ROOT"
  OWNED_LAB_CREATED=1
  mkdir -m 700 -- "$LAB_ROOT/preflight" "$LAB_ROOT/run" "$LAB_ROOT/guard" \
                   "$LAB_ROOT/core" "$LAB_ROOT/fixture" "$LAB_ROOT/logs" \
                   "$LAB_ROOT/artifacts" "$LAB_ROOT/bin" || die "cannot create lab subdirs"
  printf '%s %s pid=%s\n' "$LIFECYCLE_MARKER_VALUE" "$(now_utc)" "$$" \
    > "$LAB_ROOT/$LIFECYCLE_MARKER_NAME"
  RESULTS_FILE="$LAB_ROOT/status.tsv"
  PREFLIGHT_FILE="$LAB_ROOT/preflight/status.tsv"
  printf 'phase\tgate\tresult\treason\n' > "$RESULTS_FILE"
  : > "$PREFLIGHT_FILE"
  {
    printf '%s driver:' "$(now_utc)"
    printf ' %q' "$0" "${ORIGINAL_ARGS[@]}"
    printf '\n'
  } > "$LAB_ROOT/logs/commands.log"
}

dry_run_plan() {
  say ""
  say "## dry run (nothing created, no process started)"
  say "lab root:  $LAB_ROOT"
  say "case:      $CASE (transport=$TRANSPORT)"
  say "core:      $CORE_BIN sha256=$( [ -f "$CORE_BIN" ] && sha256_of "$CORE_BIN" || echo missing )"
  say "guard:     $GUARD_BIN sha256=$( [ -f "$GUARD_BIN" ] && sha256_of "$GUARD_BIN" || echo missing )"
  if [ -n "$GUARD_NEW_BIN" ]; then
    say "guard-new: $GUARD_NEW_BIN sha256=$( [ -f "$GUARD_NEW_BIN" ] && sha256_of "$GUARD_NEW_BIN" || echo missing )"
  fi
  say "helper:    $LOAD_HELPER sha256=$( [ -f "$LOAD_HELPER" ] && sha256_of "$LOAD_HELPER" || echo missing )"
  say "helper pin:${LOAD_HELPER_SHA:- <none supplied; preflight will refuse>}"
  say ""
  lifecycle_plan_json
  exit 0
}

record_staged_identity_before() {
  local before="$LAB_ROOT/artifacts/staged-before.json"
  lifecycle_staged_identity "$before"
  record lifecycle "staged_identity_before" PASS \
    "staged hashes recorded; see artifacts/staged-before.json"
}

record_staged_identity_after() {
  local before="$LAB_ROOT/artifacts/staged-before.json"
  local after="$LAB_ROOT/artifacts/staged-after.json"
  local verdict
  lifecycle_staged_identity "$after"
  record lifecycle "staged_identity_after" PASS \
    "staged hashes recorded; see artifacts/staged-after.json"
  verdict="$(lifecycle_staged_unchanged "$before" "$after")"
  case "$verdict" in
    equal)
      record lifecycle "staged_identity_unchanged" PASS \
        "staged Core/Guard/object/config/helper hashes are unchanged"
      ;;
    different)
      record lifecycle "staged_identity_unchanged" FAIL \
        "a staged artifact changed during the run"
      ;;
    *)
      record lifecycle "staged_identity_unchanged" "NOT RUN" \
        "staged identity cannot be proven (missing or unreadable digest)"
      ;;
  esac
}

# Finalize the postflight phase in the one order that records each gate once:
# release owned resources, prove no lab process survives, compare the host
# baseline, and only then fill any postflight gate that is still missing.
#
# `lifecycle_no_unowned_lab_process` is a POSTFLIGHT producer: it can only be
# truthful after `cleanup_owned`, and it must run before the postflight fill.
# Recording it in the lifecycle phase (as an earlier revision did) made the
# lifecycle filler write a NOT RUN row first and the producer add a second row.
lifecycle_finalize_postflight() {
  if cleanup_owned; then
    record postflight "owned_resources_released" PASS "all recorded PIDs and netns released"
  else
    record postflight "owned_resources_released" FAIL "an owned PID survived or changed identity"
  fi
  lifecycle_no_unowned_lab_process
  compare_baseline || true
  lifecycle_fill_missing_not_run "postflight" "postflight check did not record a result"
}

main() {
  ORIGINAL_ARGS=("$@")
  parse_args "$@"
  lifecycle_validate_case
  lifecycle_validate_transport
  lifecycle_check_confirm
  require_root
  require_cmd ip ss pgrep python3 getconf sha256sum timeout realpath \
    readlink od tr awk grep sed cut find seq stat cmp
  check_bounds
  team1_identity_check
  [ -n "$APPROVED_SCOPE" ] || die "--approved-scope is required (explicit operator attestation)"
  lifecycle_approved_scope_check "$APPROVED_SCOPE"

  LAB_UID="$(id -u)"
  TOKEN="$(make_token)"
  name_resources
  resolve_load_helper
  ZERO_SRC_PORT=$((30000 + (16#$TOKEN % 20000)))
  if [ -z "$LAB_ROOT" ]; then
    LAB_ROOT="${LIFECYCLE_LAB_PATTERN_PREFIX}$(date -u +%Y%m%dT%H%M%SZ)-$TOKEN"
  fi
  LAB_ROOT="$(realpath -m -- "$LAB_ROOT")"
  local lab_exists=0 lab_symlink=0 decision
  [ -e "$LAB_ROOT" ] && lab_exists=1
  [ -L "$LAB_ROOT" ] && lab_symlink=1
  decision="$(lifecycle_lab_root_decision "$LAB_ROOT" "$lab_exists" "$lab_symlink")"
  case "$decision" in
    ok) ;;
    outside) die "lab root must be under ${LIFECYCLE_LAB_PATTERN_PREFIX}*: $LAB_ROOT" ;;
    symlink) die "lab root must not be a symlink: $LAB_ROOT" ;;
    exists) die "lab root already exists; use a fresh path: $LAB_ROOT" ;;
    *) die "cannot validate lab root: $LAB_ROOT" ;;
  esac

  say "## preflight"
  say "host:      $(hostname 2>/dev/null || echo unknown)"
  say "lab:       $LAB_ROOT"
  say "case:      $CASE (transport=$TRANSPORT)"
  say "core uid:  $LAB_UID (derived; allowed_core_uid will be this value)"

  validate_case_support
  verify_guard_new_preflight
  if [ "$DRY_RUN" -eq 1 ]; then
    glibc_check || true
    kernel_check || true
    dry_run_plan
  fi

  lifecycle_ensure_private_mount_namespace "$@"
  create_lab
  lifecycle_install_cleanup_trap
  capture_netns_baseline
  capture_baseline
  preflight_checks

  local verdict
  verdict="$(preflight_verdict "$PREFLIGHT_FILE")"
  case "$verdict" in
    ok) record preflight "preflight_gate" PASS "all required checks passed" ;;
    fail) record preflight "preflight_gate" FAIL "a required preflight check failed" ;;
    *) record preflight "preflight_gate" "NOT RUN" "a required preflight check is unproven" ;;
  esac
  lifecycle_fill_missing_not_run "preflight" "preflight check did not record a result"

  record lifecycle "case_selected" PASS "case=$CASE transport=$TRANSPORT"
  record_staged_identity_before
  lifecycle_record_host_hygiene_pending

  local not_run_reason=""
  if [ "$CASE_SUPPORTED" -ne 1 ]; then
    not_run_reason="case is NOT RUN: $CASE_SUPPORT_REASON"
  elif [ "$verdict" != "ok" ]; then
    not_run_reason="preflight verdict is $verdict; case not started"
  else
    run_lifecycle_case "$CASE" || true
    not_run_reason="case did not reach this gate"
  fi
  record_staged_identity_after
  lifecycle_fill_missing_not_run "lifecycle" "$not_run_reason"

  lifecycle_finalize_postflight

  say ""
  say "## summary: $RESULTS_FILE"
  say "PASS=$(result_count PASS) FAIL=$(result_count FAIL) NOT_RUN=$(result_count 'NOT RUN') SKIP=$(result_count SKIP)"
  say "NOT RUN is not PASS; a green subset does not imply the whole case passed."
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
  rc=0
  final_exit_code || rc=$?
  exit "$rc"
fi

#!/usr/bin/env bash
# Team1 Guard acceptance driver — staged, bounded, VM-only.
#
# This driver is NOT run on the build host. It is intended for the authorized
# team1 VM, inside a transient cgroup scope, after independent review:
#
#   HYDRA_GUARD_TEAM1_CONFIRM=yes systemd-run --scope --quiet \
#     --unit=hydra-guard-team1-$(date +%s) \
#     -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% \
#     /root/hydra-guard-team1-driver/driver.sh \
#       --approved-scope /root/guard-team1-scope.txt \
#       --phase crash --transport tcp --keep-lab
#
# Phases are explicit and cumulative: load-only, then the isolated capture
# chain, then the SIGKILL detach gate. The mirror stage is intentionally
# reported NOT RUN until a later driver adds it; it is never a fake PASS.
#
# Safety contract:
#   * refuses a host that does not own 10.58.57.1 or lacks an approved scope
#   * refuses to run outside the 2 GiB / 200% cgroup scope
#   * any preflight FAIL or unproven prerequisite blocks every phase
#   * creates one fresh private lab root; never adopts or overwrites one
#   * signals only recorded PIDs whose start time and executable still match
#   * removes only recorded netns and the lab root, and only with --remove-lab
#   * the load-only gate runs the test-only Aya helper in a private network
#     namespace; it never mounts bpffs, pins, attaches or changes netlink
#   * never touches production units, host addresses/routes/firewall/qdisc,
#     the production DB, or the host bpffs
#   * a skipped gate is NOT RUN, never PASS
#
# Exit: 0 every selected gate PASS; 1 a gate FAILed; 2 refused; 3 NOT RUN.

set -uo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

readonly DEFAULT_CORE_BIN="${HOME}/.guard-build/artifact/capture-fixes-20261205/bin/hydra-core"
# The `udp-epoch-20261205` directory is the consolidated TEST staging tree for
# the Team1 TCP/UDP crash validation: bin/ (Guard, Core, helper) plus
# config/guard.example.toml. Its Guard (6f835ffa…) is built from the reviewed
# UDP datagram-boundary fix (flows) and the reviewed Guard stale-epoch fix
# (grpc); it still embeds the review-#5 object 013e95e4… (unchanged). Core
# (89f41a8c…) and the helper (6c1d94da…) are byte-identical unchanged copies.
# This is an APPROVED BOUNDED VALIDATION TEST pin, NOT a production release
# approval (production release stays blocked on TB-02b runtime). The
# capture-fixes tree (Guard 4438e6f0…) and the obsolete FINAL tarball
# (bin/hydra-guard 16ca775f…, which embeds the rejected 56585906… object) are
# historical and must never be the default.
readonly DEFAULT_GUARD_BIN="${HOME}/.guard-build/artifact/udp-epoch-20261205/bin/hydra-guard"
readonly APPROVED_CORE_SHA="89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd"
readonly APPROVED_GUARD_SHA="6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd"
readonly APPROVED_OBJECT_SHA="013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410"
readonly APPROVED_GUARD_CONFIG_SHA="705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33"
readonly LOAD_HELPER_NAME="guard-load-only"
readonly MARKER="OUT-OF-SCOPE!!!"
# The documented first Guard slice attaches exactly one service. The harness
# therefore runs two sequential single-service cases (TCP then UDP); the case
# plan is resolved from the tested helper and never defaults silently.
readonly MOUNTNS_ENV="_HYDRA_GUARD_TEAM1_PRIVATE_MNTNS"

PHASE="all"
TRANSPORT=""
CASE_SERVICE=""
CASE_PORT=""
CASE_TRANSPORT=""
LAB_ROOT=""
APPROVED_SCOPE=""
CORE_BIN="$DEFAULT_CORE_BIN"
GUARD_BIN="$DEFAULT_GUARD_BIN"
CORE_SHA="$APPROVED_CORE_SHA"
GUARD_SHA="$APPROVED_GUARD_SHA"
OBJECT_SHA="$APPROVED_OBJECT_SHA"
GUARD_CONFIG_SHA="$APPROVED_GUARD_CONFIG_SHA"
DRY_RUN=0

# Load-only helper. The hash has no default: it is supplied by the approved
# handoff. Until then the helper is UNKNOWN and every phase is refused.
LOAD_HELPER=""
LOAD_HELPER_SHA=""
LOAD_HELPER_GLIBC=""
HOST_ARCH=""

TOKEN=""
NS_SRV=""
NS_CLI=""
VETH_SRV=""
VETH_CLI=""
API_PORT=""
ZERO_SRC_PORT=""
RESULTS_FILE=""
PREFLIGHT_FILE=""
LAB_UID=""
CORE_PID=""
GUARD_PID=""
FIXTURE_PID=""
LAUNCHER_PID=""

usage() {
  sed -n '2,45p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  cat <<'EOF'

Options:
  --phase <preflight|load-only|capture-chain|crash|mirror|all>  (default: all)
  --transport <tcp|udp>      required for capture-chain/crash/mirror/all;
                             selects the one-service case (guard-tcp:21080 or
                             guard-udp:21090). Never defaults silently.
  --lab-root <path>          fresh private root under /root/hydra-guard-team1-*
  --approved-scope <file>    private root-owned operator attestation
  --core-bin <path>          default: $HOME/.guard-build/artifact/capture-fixes-20261205/bin/hydra-core
  --guard-bin <path>         default: $HOME/.guard-build/artifact/udp-epoch-20261205/bin/hydra-guard
                             (TEST pin built from the reviewed UDP+stale-epoch fixes;
                             embeds the review-#5 object 013e95e4…; not a release)
  --core-sha256 <hex>        default: the approved release hash
  --guard-sha256 <hex>       default: the approved release hash
  --object-sha256 <hex>      default: the approved kernel object hash
  --guard-config-sha256 <hex> default: the fixed example config hash
  --load-helper <path>       test-only Aya load-only helper
                             (default: <dir of --guard-bin>/guard-load-only)
  --load-helper-sha256 <hex> approved helper SHA-256 (required to run; no guess)
  --load-helper-glibc <x.y>  helper's required GLIBC if the manifest states it
                             (otherwise derived statically from the helper)
  --keep-lab                 keep the lab even on a green run
  --remove-lab               delete the lab only on a fully green run
  --dry-run                  read-only preflight and plan; create nothing
  -h, --help                 this help
EOF
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --phase) PHASE="${2:-}"; shift 2 ;;
      --transport) TRANSPORT="${2:-}"; shift 2 ;;
      --lab-root) LAB_ROOT="${2:-}"; shift 2 ;;
      --approved-scope) APPROVED_SCOPE="${2:-}"; shift 2 ;;
      --core-bin) CORE_BIN="${2:-}"; shift 2 ;;
      --guard-bin) GUARD_BIN="${2:-}"; shift 2 ;;
      --core-sha256) CORE_SHA="${2:-}"; shift 2 ;;
      --guard-sha256) GUARD_SHA="${2:-}"; shift 2 ;;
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
}

validate_phase() {
  case "$PHASE" in
    preflight|load-only|capture-chain|crash|mirror|all) ;;
    *) die "unknown --phase '$PHASE'" ;;
  esac
}

# The capture chain creates netns and therefore needs an explicit transport.
# load-only and preflight never create a netns, so they do not need one.
transport_required() {
  case "$PHASE" in
    preflight|load-only) return 1 ;;
    *) return 0 ;;
  esac
}

validate_transport() {
  if [ -n "$TRANSPORT" ]; then
    case "$TRANSPORT" in
      tcp|udp) ;;
      *) die "unknown --transport '$TRANSPORT' (expected tcp or udp)" ;;
    esac
  fi
  if transport_required; then
    [ -n "$TRANSPORT" ] || die "--transport tcp|udp is required for --phase $PHASE"
  fi
}

# Resolve the one-service case from the tested helper. The helper owns the
# service id/port mapping, so the driver cannot drift from the tests.
load_case_plan() {
  [ -n "$TRANSPORT" ] || return 0
  local plan
  plan="$(python3 "$SCRIPT_DIR/case_config.py" plan --transport "$TRANSPORT" --format tsv 2>/dev/null)" || \
    die "cannot resolve the case plan for transport '$TRANSPORT'"
  IFS=$'\t' read -r CASE_SERVICE CASE_PORT CASE_TRANSPORT <<< "$plan"
  if [ -z "$CASE_SERVICE" ] || [ -z "$CASE_PORT" ] || [ -z "$CASE_TRANSPORT" ]; then
    die "case_config.py returned an incomplete case plan"
  fi
}

# A private mount namespace is required for every phase that creates a netns.
# `ip netns add` self-bind-mounts /run/netns; isolating it means the host mount
# table is never touched and a driver SIGKILL cannot leave host residue.
needs_private_mount_namespace() {
  case "$PHASE" in
    capture-chain|crash|mirror|all) return 0 ;;
    *) return 1 ;;
  esac
}

mount_namespace_is_private() {
  local self pid1
  self="$(readlink /proc/self/ns/mnt 2>/dev/null)" || return 1
  pid1="$(readlink /proc/1/ns/mnt 2>/dev/null)" || return 1
  [ -n "$self" ] && [ -n "$pid1" ] || return 1
  [ "$self" != "$pid1" ] || return 1
  # A shared mount could propagate into the host even from a separate
  # namespace. `unshare --propagation private` removes these; refuse otherwise.
  if grep -Eq ' shared:[0-9]+' /proc/self/mountinfo 2>/dev/null; then
    return 1
  fi
  return 0
}

# Re-exec exactly once, preserving the original argv. The marker can only make
# the driver refuse; it can never prove isolation or skip the private check.
ensure_private_mount_namespace() {
  local private=0 marker=0 action
  if mount_namespace_is_private; then
    private=1
  fi
  if [ "${!MOUNTNS_ENV:-}" = "1" ]; then
    marker=1
  fi
  action="$(mountns_reexec_action "$private" "$marker")"
  case "$action" in
    proceed) return 0 ;;
    fail)
      die "not in a private mount namespace after re-exec; refusing to touch $NETNS_DIR"
      ;;
    reexec)
      command -v unshare >/dev/null 2>&1 || \
        die "unshare is required for the private mount namespace"
      export "$MOUNTNS_ENV=1"
      exec unshare --mount --propagation private -- "$0" "$@"
      die "exec unshare --mount failed"
      ;;
  esac
}

phase_rank() {
  case "$1" in
    preflight) echo 0 ;;
    load-only) echo 1 ;;
    capture-chain) echo 2 ;;
    crash) echo 3 ;;
    mirror|all) echo 4 ;;
    *) echo -1 ;;
  esac
}

# The phases a selected --phase runs, in order. Cumulative by design.
selected_phases() {
  case "$PHASE" in
    preflight) echo "" ;;
    load-only) echo "load-only" ;;
    capture-chain) echo "load-only capture-chain" ;;
    crash) echo "load-only capture-chain crash" ;;
    mirror|all) echo "load-only capture-chain crash mirror" ;;
  esac
}

make_token() {
  od -An -N4 -tx1 /dev/urandom | tr -d ' \n'
}

name_resources() {
  NS_SRV="hydra-g1-${TOKEN}-s"
  NS_CLI="hydra-g1-${TOKEN}-c"
  VETH_SRV="vg${TOKEN}s"
  VETH_CLI="vg${TOKEN}c"
}

# ---------------------------------------------------------------------------
# Preflight checks. Each records into PREFLIGHT_FILE, and the verdict gates
# every phase. Nothing here executes an approved binary or mutates the host.
# ---------------------------------------------------------------------------

verify_binary() {
  local label="$1" path="$2" expected="$3" actual
  if [ -L "$path" ]; then
    preflight_record "${label}_binary" FAIL "symlinked binary refused"
    return 1
  fi
  if [ ! -f "$path" ]; then
    preflight_record "${label}_binary" FAIL "missing: $path"
    return 1
  fi
  actual="$(sha256_of "$path")"
  say "  ${label}: sha256=$actual"
  if [ "$actual" = "$expected" ]; then
    preflight_record "${label}_binary" PASS "sha256=$actual"
    return 0
  fi
  preflight_record "${label}_binary" FAIL "sha256 $actual != approved $expected"
  return 1
}

verify_guard_example() {
  local example actual
  example="$(dirname -- "$GUARD_BIN")/../config/guard.example.toml"
  if [ ! -f "$example" ]; then
    preflight_record "guard_example_config" "NOT RUN" "bundle config/guard.example.toml missing"
    return 0
  fi
  actual="$(sha256_of "$example")"
  if [ "$actual" = "$GUARD_CONFIG_SHA" ]; then
    preflight_record "guard_example_config" PASS "sha256=$actual"
  else
    preflight_record "guard_example_config" FAIL "sha256 $actual != expected $GUARD_CONFIG_SHA"
  fi
}

check_route_conflict() {
  local label="$1" mode="${2:-preflight}" hit=0
  if ip route show 2>/dev/null | grep -Fq "${SUBNET}.0/30"; then
    hit=1
  fi
  if ip -o -4 addr show 2>/dev/null | awk '{print $4}' | grep -Fq "${SUBNET}."; then
    hit=1
  fi
  if [ "$hit" -eq 1 ]; then
    if [ "$mode" = "preflight" ]; then
      preflight_record "$label" FAIL "${SUBNET}.0/30 is already in use on the host"
    else
      record preflight "$label" FAIL "${SUBNET}.0/30 is already in use on the host"
    fi
    return 1
  fi
  if [ "$mode" = "preflight" ]; then
    preflight_record "$label" PASS "${SUBNET}.0/30 unused"
  else
    record preflight "$label" PASS "${SUBNET}.0/30 unused"
  fi
  return 0
}

# Resolve the helper path once: explicit flag wins, else beside the Guard binary.
resolve_load_helper() {
  if [ -z "$LOAD_HELPER" ]; then
    LOAD_HELPER="$(dirname -- "$GUARD_BIN")/$LOAD_HELPER_NAME"
  fi
}

# Verify the load-only helper before anything executes it. Every failure mode is
# recorded truthfully; an unpinned hash is UNKNOWN (not PASS) and refuses.
verify_load_helper() {
  local actual arch required host_glibc verdict
  HOST_ARCH="$(host_arch)"

  if [ -L "$LOAD_HELPER" ]; then
    preflight_record "load_helper_present" FAIL "symlinked helper refused: $LOAD_HELPER"
    return 1
  fi
  if [ ! -e "$LOAD_HELPER" ]; then
    preflight_record "load_helper_present" "NOT RUN" \
      "helper not staged yet (pending handoff): $LOAD_HELPER"
    return 1
  fi
  if [ ! -f "$LOAD_HELPER" ] || [ ! -x "$LOAD_HELPER" ]; then
    preflight_record "load_helper_present" FAIL "helper is not an executable regular file"
    return 1
  fi
  preflight_record "load_helper_present" PASS "$LOAD_HELPER"

  actual="$(sha256_of "$LOAD_HELPER")"
  verdict="$(helper_hash_verdict "$LOAD_HELPER_SHA" "$actual")"
  case "$verdict" in
    match)
      preflight_record "load_helper_binary" PASS "sha256=$actual"
      ;;
    unpinned)
      preflight_record "load_helper_binary" "NOT RUN" \
        "no approved helper SHA-256 supplied (observed $actual); refusing to execute"
      ;;
    *)
      preflight_record "load_helper_binary" FAIL \
        "sha256 $actual != approved ${LOAD_HELPER_SHA}"
      ;;
  esac

  arch="$(python3 "$SCRIPT_DIR/load_report.py" arch --path "$LOAD_HELPER" 2>/dev/null || echo unknown)"
  if arch_matches "$arch" "$HOST_ARCH"; then
    preflight_record "load_helper_arch" PASS "helper=$arch host=$HOST_ARCH"
  elif [ "$arch" = "unknown" ]; then
    preflight_record "load_helper_arch" "NOT RUN" "cannot read the helper ELF machine"
  else
    preflight_record "load_helper_arch" FAIL "helper=$arch host=$HOST_ARCH"
  fi

  host_glibc="$(getconf GNU_LIBC_VERSION 2>/dev/null || echo unavailable)"
  required="$LOAD_HELPER_GLIBC"
  if [ -z "$required" ]; then
    required="$(python3 "$SCRIPT_DIR/load_report.py" max-glibc --path "$LOAD_HELPER" 2>/dev/null || echo none)"
  fi
  if [ "$required" = "none" ]; then
    preflight_record "load_helper_glibc" PASS "helper declares no GLIBC_x.y requirement"
  elif [ "$(python3 "$SCRIPT_DIR/load_report.py" glibc-check \
             --required "$required" --host "$host_glibc" 2>/dev/null)" = "ok" ]; then
    preflight_record "load_helper_glibc" PASS "requires $required; host $host_glibc"
  else
    preflight_record "load_helper_glibc" FAIL "requires $required; host $host_glibc"
  fi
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
    preflight_record "bpftool_present" "NOT RUN" "bpftool missing; load-only cannot run"
  fi
  if command -v unshare >/dev/null 2>&1; then
    preflight_record "unshare_present" PASS "$(command -v unshare)"
  else
    preflight_record "unshare_present" "NOT RUN" "unshare missing; no private netns for the loader"
  fi
  # Each helper records PASS/FAIL/NOT RUN into PREFLIGHT_FILE; the verdict below
  # is the single gate, so no individual return value is discarded here.
  verify_binary "core" "$CORE_BIN" "$CORE_SHA"
  verify_binary "guard" "$GUARD_BIN" "$GUARD_SHA"
  verify_guard_example
  verify_load_helper
  check_route_conflict "lab_subnet_free" preflight
}

# ---------------------------------------------------------------------------
# Config generation.
# ---------------------------------------------------------------------------

# Render exactly one Guard service and one matching Core service for the case.
# The tested helper owns the shape and the one-service self-check.
write_case_configs() {
  python3 "$SCRIPT_DIR/case_config.py" render \
    --transport "$CASE_TRANSPORT" \
    --lab-root "$LAB_ROOT" \
    --lab-uid "$LAB_UID" \
    --token "$TOKEN" \
    --object-sha "$OBJECT_SHA" \
    --veth "$VETH_SRV" \
    --subnet "$SUBNET" \
    --guard-out "$LAB_ROOT/guard/guard.toml" \
    --core-out "$LAB_ROOT/core/snapshot.json" \
    > "$LAB_ROOT/logs/case-config.log" 2>&1
}

create_lab() {
  umask 077
  mkdir -m 700 -- "$LAB_ROOT" 2>/dev/null || die "cannot create lab atomically (exists?): $LAB_ROOT"
  OWNED_LAB_CREATED=1
  mkdir -m 700 -- "$LAB_ROOT/preflight" "$LAB_ROOT/load-only" "$LAB_ROOT/run" \
                   "$LAB_ROOT/guard" "$LAB_ROOT/core" "$LAB_ROOT/fixture" \
                   "$LAB_ROOT/logs" "$LAB_ROOT/artifacts" || die "cannot create lab subdirs"
  printf '%s %s pid=%s\n' "$LAB_MARKER_VALUE" "$(now_utc)" "$$" > "$LAB_ROOT/$LAB_MARKER_NAME"
  RESULTS_FILE="$LAB_ROOT/status.tsv"
  PREFLIGHT_FILE="$LAB_ROOT/preflight/status.tsv"
  printf 'phase\tgate\tresult\treason\n' > "$RESULTS_FILE"
  : > "$PREFLIGHT_FILE"
}

# ---------------------------------------------------------------------------
# Phase: load-only.
#
# The gate runs the test-only Aya 0.16 helper (`guard-load-only`) in a private
# network namespace. It does NOT mount bpffs, pin, attach, or change netlink:
# the helper creates maps and loads both programs with the same loader the
# product uses, then drops them on exit. Residual programs/maps are counted
# before and after so a leak cannot pass silently.
# ---------------------------------------------------------------------------

guard_program_count() {
  bpftool prog show 2>/dev/null | grep -cE 'name (guard_ingress|guard_egress)' || true
}

bpf_map_count() {
  bpftool map show 2>/dev/null | grep -c '^[0-9]' || true
}

run_load_only() {
  local obj="$LAB_ROOT/load-only/guard-ebpf.o" rc=0
  local progs_before="" maps_before="" progs_after="" maps_after="" have_bpftool=0
  say ""
  say "## load-only"
  if ! python3 "$SCRIPT_DIR/embed_object.py" extract "$GUARD_BIN" \
        --out "$obj" --expected "$OBJECT_SHA" > "$LAB_ROOT/logs/extract.log" 2>&1; then
    record load-only "embedded_object_identity" FAIL "extract/digest failed; see logs/extract.log"
    return 0
  fi
  record load-only "embedded_object_identity" PASS "sha256=$OBJECT_SHA"

  if [ ! -x "$LOAD_HELPER" ]; then
    record load-only "loader_opens_both_programs" "NOT RUN" "load-only helper is not executable"
    record load-only "verifier_accepts_both_programs" "NOT RUN" "no helper ran"
    return 0
  fi
  if ! command -v unshare >/dev/null 2>&1; then
    record load-only "loader_opens_both_programs" "NOT RUN" "unshare missing; no private netns"
    record load-only "verifier_accepts_both_programs" "NOT RUN" "no helper ran"
    return 0
  fi

  # Residual baseline. BPF program/map ids are host-global, so a private netns
  # does not hide a leak from this count.
  if command -v bpftool >/dev/null 2>&1; then
    have_bpftool=1
    progs_before="$(guard_program_count)"
    maps_before="$(bpf_map_count)"
    case "$progs_before" in ''|*[!0-9]*) progs_before=0 ;; esac
    case "$maps_before" in ''|*[!0-9]*) maps_before=0 ;; esac
  fi

  # Private network namespace only: containment, no mount, no pin, no attach.
  unshare -n bash "$SCRIPT_DIR/load_only_inner.sh" \
    "$LOAD_HELPER" "$obj" "$OBJECT_SHA" "$LAB_ROOT/logs" || rc=$?

  if [ "$have_bpftool" -eq 1 ]; then
    progs_after="$(guard_program_count)"
    maps_after="$(bpf_map_count)"
    case "$progs_after" in ''|*[!0-9]*) progs_after=0 ;; esac
    case "$maps_after" in ''|*[!0-9]*) maps_after=0 ;; esac
  fi

  case "$rc" in
    0)
      # The helper ran; its own exit status and typed report are authoritative.
      local helper_rc=0
      [ -f "$LAB_ROOT/logs/load-helper.rc" ] && \
        helper_rc="$(cat "$LAB_ROOT/logs/load-helper.rc" 2>/dev/null || echo 1)"
      # Shared with the pure regression: the same parser, the same TSV writer.
      record_load_report_gates "$SCRIPT_DIR/load_report.py" \
        "$LAB_ROOT/logs/load-report.json" "$OBJECT_SHA" "${helper_rc:-1}"
      ;;
    31)
      record load-only "loader_opens_both_programs" "NOT RUN" "helper missing or not executable"
      record load-only "verifier_accepts_both_programs" "NOT RUN" "no helper ran"
      ;;
    32)
      record load-only "loader_opens_both_programs" "NOT RUN" "helper invocation arguments rejected"
      record load-only "verifier_accepts_both_programs" "NOT RUN" "no helper ran"
      ;;
    33)
      # No typed report: classify the bounded helper log as a fallback, but never
      # claim a verifier result from a log alone.
      local fallback_stage
      fallback_stage="$(classify_load_failure "$LAB_ROOT/logs/load-helper.log")"
      record load-only "loader_opens_both_programs" FAIL \
        "helper produced no report (log stage=$fallback_stage); see logs/load-helper.log"
      record load-only "verifier_accepts_both_programs" "NOT RUN" \
        "no typed report, so no verifier result is claimed"
      ;;
    *)
      record load-only "loader_opens_both_programs" "NOT RUN" \
        "cannot enter a private network namespace (rc=$rc)"
      record load-only "verifier_accepts_both_programs" "NOT RUN" \
        "cannot enter a private network namespace (rc=$rc)"
      ;;
  esac

  # Residual checks: the helper must leave no program and no map behind.
  if [ "$have_bpftool" -eq 1 ]; then
    if [ "$progs_after" -eq 0 ] && [ "$progs_after" -le "$progs_before" ]; then
      record load-only "load_only_no_residual_programs" PASS \
        "guard programs before=$progs_before after=$progs_after"
    else
      record load-only "load_only_no_residual_programs" FAIL \
        "guard programs before=$progs_before after=$progs_after"
    fi
    if [ "$maps_after" -eq "$maps_before" ]; then
      record load-only "load_only_no_residual_maps" PASS \
        "maps before=$maps_before after=$maps_after"
    else
      record load-only "load_only_no_residual_maps" FAIL \
        "maps before=$maps_before after=$maps_after"
    fi
  else
    record load-only "load_only_no_residual_programs" "NOT RUN" "bpftool missing"
    record load-only "load_only_no_residual_maps" "NOT RUN" "bpftool missing"
  fi

  # Record the phase verdict from the real status rows. `load_phase_verdict`
  # reads column 1 (phase) and column 3 (result) and requires every gate to be
  # present, so a failed or absent load can never look like a pass.
  local load_verdict record_result record_reason
  load_verdict="$(load_phase_verdict)"
  IFS=$'\t' read -r record_result record_reason <<< "$(phase_verdict_record "$load_verdict")"
  record load-only "load_only_gate" "$record_result" "$record_reason (verdict=$load_verdict)"
  return 0
}

# ---------------------------------------------------------------------------
# Phase: isolated capture chain.
# ---------------------------------------------------------------------------

create_netns() {
  ip netns add "$NS_SRV" || { record capture-chain "isolated_netns" FAIL "netns add failed"; return 1; }
  track_netns "$NS_SRV"
  if ! record_netns_ownership_gates; then
    return 1
  fi
  ip netns add "$NS_CLI" || { record capture-chain "isolated_netns" FAIL "client netns add failed"; return 1; }
  track_netns "$NS_CLI"

  ip -n "$NS_SRV" link add "$VETH_SRV" type veth peer name "$VETH_CLI" || \
    { record capture-chain "isolated_netns" FAIL "veth add failed"; return 1; }
  ip -n "$NS_SRV" link set "$VETH_CLI" netns "$NS_CLI" || \
    { record capture-chain "isolated_netns" FAIL "veth move failed"; return 1; }
  ip -n "$NS_SRV" addr add "${SUBNET}.1/30" dev "$VETH_SRV" || \
    { record capture-chain "isolated_netns" FAIL "server address failed"; return 1; }
  ip -n "$NS_CLI" addr add "${SUBNET}.2/30" dev "$VETH_CLI" || \
    { record capture-chain "isolated_netns" FAIL "client address failed"; return 1; }
  ip -n "$NS_SRV" link set lo up || return 1
  ip -n "$NS_CLI" link set lo up || return 1
  ip -n "$NS_SRV" link set "$VETH_SRV" up || return 1
  ip -n "$NS_CLI" link set "$VETH_CLI" up || return 1
  record capture-chain "isolated_netns" PASS "$NS_SRV/$NS_CLI on ${SUBNET}.0/30"
  return 0
}

# Start a command inside a netns and set STARTED_PID to the *real* PID, not the
# `ip` launcher. `sh -c 'echo $$; exec ...'` keeps the PID across exec. This
# mutates globals in the parent, so it must never be called in a subshell.
STARTED_PID=""
start_in_netns() {
  local ns="$1" pidfile="$2" outlog="$3"
  shift 3
  ip netns exec "$ns" sh -c 'echo $$ > "$0"; exec "$@"' "$pidfile" "$@" \
    > "$outlog" 2>&1 &
  LAUNCHER_PID=$!
  track_pid "$LAUNCHER_PID"
  wait_for_file "$pidfile" 10 || return 1
  STARTED_PID="$(cat "$pidfile")"
  track_pid "$STARTED_PID"
  return 0
}

start_fixture() {
  local pidfile="$LAB_ROOT/fixture/server.pid"
  start_in_netns "$NS_SRV" "$pidfile" "$LAB_ROOT/logs/fixture-server.log" \
    python3 "$SCRIPT_DIR/fixture.py" server \
      --bind "${SUBNET}.1" --tcp-port "$TCP_PORT" --udp-port "$UDP_PORT" \
      --extra-udp-port "$OUT_OF_SCOPE_PORT" \
      --log "$LAB_ROOT/fixture/server.jsonl" --ready "$LAB_ROOT/fixture/ready" \
      --max-seconds 600 || { record capture-chain "fixture_server_ready" FAIL "launcher failed"; return 1; }
  FIXTURE_PID="$STARTED_PID"
  if wait_for_file "$LAB_ROOT/fixture/ready" 10; then
    refresh_exe "$FIXTURE_PID"
    record capture-chain "fixture_server_ready" PASS "tcp=$TCP_PORT udp=$UDP_PORT extra=$OUT_OF_SCOPE_PORT"
    return 0
  fi
  record capture-chain "fixture_server_ready" FAIL "fixture did not become ready"
  return 1
}

start_guard() {
  local pidfile="$LAB_ROOT/run/guard.pid"
  start_in_netns "$NS_SRV" "$pidfile" "$LAB_ROOT/logs/guard.log" \
    "$GUARD_BIN" --config "$LAB_ROOT/guard/guard.toml" || \
    { record capture-chain "guard_socket_ready" FAIL "launcher failed"; return 1; }
  GUARD_PID="$STARTED_PID"
  if wait_for_socket "$LAB_ROOT/run/guard.sock" 15; then
    refresh_exe "$GUARD_PID"
    record capture-chain "guard_socket_ready" PASS "uid=$(id -u) mode=0600"
    return 0
  fi
  record capture-chain "guard_socket_ready" FAIL "guard socket did not appear"
  return 1
}

start_core() {
  "$CORE_BIN" --socket "$LAB_ROOT/run/proxy.sock" \
    --guard-socket "$LAB_ROOT/run/guard.sock" \
    --database "$LAB_ROOT/core/core.sqlite3" \
    --key "$LAB_ROOT/core/jwt.pem" \
    serve --snapshot "$LAB_ROOT/core/snapshot.json" \
      --listen "127.0.0.1:$API_PORT" \
      --origin "https://localhost:$API_PORT" \
    > "$LAB_ROOT/logs/core.log" 2>&1 &
  CORE_PID=$!
  track_pid "$CORE_PID"
  local waited=0
  while [ "$waited" -lt 200 ]; do
    if ss -H -ltn "sport = :$API_PORT" 2>/dev/null | grep -q .; then
      break
    fi
    sleep 0.1
    waited=$((waited + 1))
  done
  if ! ss -H -ltn "sport = :$API_PORT" 2>/dev/null | grep -q .; then
    record capture-chain "core_api_ready" FAIL "core did not listen on 127.0.0.1:$API_PORT"
    return 1
  fi
  local core_uid
  core_uid="$(awk '/^Uid:/{print $2}' "/proc/$CORE_PID/status" 2>/dev/null)"
  if [ -z "$core_uid" ]; then
    record capture-chain "core_uid_matches_allowed" FAIL "cannot read /proc/$CORE_PID/status"
    return 1
  fi
  if [ "$core_uid" = "$LAB_UID" ]; then
    record capture-chain "core_uid_matches_allowed" PASS "uid=$core_uid (allowed_core_uid=$LAB_UID)"
  else
    record capture-chain "core_uid_matches_allowed" FAIL "core uid $core_uid != allowed $LAB_UID"
    return 1
  fi
  refresh_exe "$CORE_PID"
  record capture-chain "core_api_ready" PASS "127.0.0.1:$API_PORT"
  return 0
}

db_total() {
  local table="$1"
  python3 - "$LAB_ROOT/core/core.sqlite3" "$table" "$CASE_SERVICE" <<'PYEOF' 2>/dev/null || echo 0
import sqlite3, sys
path, table, service = sys.argv[1:]
if table not in {"traffic_flows_zstd", "traffic_messages_zstd", "traffic_events_zstd"}:
    raise SystemExit(2)
con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
try:
    print(con.execute(
        f"SELECT COUNT(*) FROM {table} WHERE service_id=?", (service,)
    ).fetchone()[0])
finally:
    con.close()
PYEOF
}

# Wait until two consecutive reads are equal, so a late flush cannot be read as
# a baseline or as new capture.
stable_count() {
  local table="$1" prev="" cur="" i
  for i in $(seq 1 100); do
    cur="$(db_total "$table")"
    if [ -n "$prev" ] && [ "$cur" = "$prev" ]; then
      printf '%s\n' "$cur"
      return 0
    fi
    prev="$cur"
    sleep 0.2
  done
  printf '%s\n' "$cur"
  return 1
}

wait_for_rows() {
  local seconds="${1:-30}" waited=0
  while [ "$waited" -lt $((seconds * 4)) ]; do
    if [ -f "$LAB_ROOT/core/core.sqlite3" ]; then
      [ "$(db_total traffic_messages_zstd)" -gt 0 ] && return 0
    fi
    sleep 0.25
    waited=$((waited + 1))
  done
  return 1
}

add_counter() {
  local ns="$1" dev="$2"
  ip netns exec "$ns" tc qdisc add dev "$dev" clsact 2>/dev/null || return 1
  ip netns exec "$ns" tc filter add dev "$dev" ingress matchall action pass 2>/dev/null || return 1
  ip netns exec "$ns" tc filter add dev "$dev" egress matchall action pass 2>/dev/null || return 1
  return 0
}

remove_counter() {
  local ns="$1" dev="$2"
  ip netns exec "$ns" tc qdisc del dev "$dev" clsact 2>/dev/null || return 1
  return 0
}

run_client() {
  local scope="$1" log="$2"
  ip netns exec "$NS_CLI" timeout 60s python3 "$SCRIPT_DIR/fixture.py" client \
    --connect "${SUBNET}.1" --tcp-port "$TCP_PORT" --udp-port "$UDP_PORT" \
    --scope "$scope" --transport "$CASE_TRANSPORT" \
    --out-of-scope-port "$OUT_OF_SCOPE_PORT" \
    --zero-src-port "$ZERO_SRC_PORT" \
    --log "$log" --max-seconds 30 > "$LAB_ROOT/logs/client-$scope.log" 2>&1
}

run_capture_chain() {
  say ""
  say "## capture-chain ($CASE_TRANSPORT case: $CASE_SERVICE:$CASE_PORT)"
  # Defence in depth: dispatch_phase already recorded the refusal. Never run the
  # chain on an unproven load.
  if ! phase_may_run_after_load "$(load_phase_verdict)"; then
    return 0
  fi
  record capture-chain "case_transport" PASS \
    "transport=$CASE_TRANSPORT service=$CASE_SERVICE port=$CASE_PORT"
  if mount_namespace_is_private; then
    record capture-chain "mount_namespace_private" PASS \
      "mnt=$(readlink /proc/self/ns/mnt) differs from pid1; no shared mounts"
  else
    record capture-chain "mount_namespace_private" FAIL \
      "driver is not in a private mount namespace; refusing to create netns"
    return 0
  fi
  check_route_conflict "lab_subnet_free_at_capture" runtime || return 0
  create_netns || return 0

  API_PORT="$(free_loopback_port)" || { record capture-chain "core_api_ready" FAIL "no free loopback port"; return 0; }
  if ! write_case_configs; then
    record capture-chain "case_config_render" FAIL "see logs/case-config.log"
    return 0
  fi
  record capture-chain "case_config_render" PASS \
    "one $CASE_TRANSPORT service in Guard config and Core snapshot"

  # The harness's own one-service check runs before Guard starts. It parses the
  # real TOML/JSON, so a run-4-style two-service config can never reach Guard.
  if python3 "$SCRIPT_DIR/case_config.py" check \
        --guard "$LAB_ROOT/guard/guard.toml" \
        --core "$LAB_ROOT/core/snapshot.json" \
        --transport "$CASE_TRANSPORT" \
        > "$LAB_ROOT/artifacts/guard-config-check.json" 2> "$LAB_ROOT/logs/guard-config-check.log"; then
    record capture-chain "guard_config_single_service" PASS \
      "exactly one $CASE_TRANSPORT service in both desired snapshots"
  else
    record capture-chain "guard_config_single_service" FAIL \
      "see artifacts/guard-config-check.json"
    return 0
  fi

  if "$GUARD_BIN" --config "$LAB_ROOT/guard/guard.toml" --check \
        > "$LAB_ROOT/logs/guard-check.log" 2>&1; then
    record capture-chain "guard_config_check" PASS "real --check accepted the generated config"
  else
    record capture-chain "guard_config_check" FAIL "see logs/guard-check.log"
    return 0
  fi

  start_fixture || return 0
  start_guard || return 0
  start_core || return 0
  sleep 2

  if add_counter "$NS_SRV" "$VETH_SRV"; then
    record capture-chain "tcx_chain_counter_installed" PASS "isolated clsact on $VETH_SRV"
  else
    record capture-chain "tcx_chain_counter_installed" FAIL "could not install isolated clsact"
  fi

  # Out-of-scope exchange: the classic counter must advance in BOTH directions
  # (client->server and the server's echo), proving Guard returned TCX_NEXT.
  local o_in_before o_in_after o_eg_before o_eg_after
  o_in_before="$(tc_counter_sum "$NS_SRV" "$VETH_SRV" ingress)"
  o_eg_before="$(tc_counter_sum "$NS_SRV" "$VETH_SRV" egress)"
  if run_client out-of-scope "$LAB_ROOT/fixture/client-out.jsonl"; then
    record capture-chain "out_of_scope_client" PASS "sent to port $OUT_OF_SCOPE_PORT and echoed"
  else
    record capture-chain "out_of_scope_client" FAIL "out-of-scope client failed"
  fi
  sleep 1
  o_in_after="$(tc_counter_sum "$NS_SRV" "$VETH_SRV" ingress)"
  o_eg_after="$(tc_counter_sum "$NS_SRV" "$VETH_SRV" egress)"
  if [ "$o_in_after" -gt "$o_in_before" ]; then
    record capture-chain "tcx_chain_out_of_scope_ingress" PASS "ingress $o_in_before -> $o_in_after"
  else
    record capture-chain "tcx_chain_out_of_scope_ingress" FAIL "ingress counter did not advance"
  fi
  if [ "$o_eg_after" -gt "$o_eg_before" ]; then
    record capture-chain "tcx_chain_out_of_scope_egress" PASS "egress $o_eg_before -> $o_eg_after"
  else
    record capture-chain "tcx_chain_out_of_scope_egress" FAIL "egress counter did not advance"
  fi

  # In-scope matrix.
  local i_in_before i_in_after i_eg_before i_eg_after
  i_in_before="$(tc_counter_sum "$NS_SRV" "$VETH_SRV" ingress)"
  i_eg_before="$(tc_counter_sum "$NS_SRV" "$VETH_SRV" egress)"
  if run_client in-scope "$LAB_ROOT/fixture/client-in.jsonl"; then
    record capture-chain "in_scope_client" PASS "preview matrix + binary payload"
  else
    record capture-chain "in_scope_client" FAIL "in-scope client did not round-trip"
  fi
  if wait_for_rows 30; then
    record capture-chain "core_persisted_rows" PASS "messages visible in the lab DB"
  else
    record capture-chain "core_persisted_rows" FAIL "no Core rows within 30 s"
  fi
  i_in_after="$(tc_counter_sum "$NS_SRV" "$VETH_SRV" ingress)"
  i_eg_after="$(tc_counter_sum "$NS_SRV" "$VETH_SRV" egress)"
  if [ "$i_in_after" -gt "$i_in_before" ]; then
    record capture-chain "tcx_chain_ingress_in_scope" PASS "ingress $i_in_before -> $i_in_after"
  else
    record capture-chain "tcx_chain_ingress_in_scope" FAIL "ingress counter did not advance"
  fi
  if [ "$i_eg_after" -gt "$i_eg_before" ]; then
    record capture-chain "tcx_chain_egress_in_scope" PASS "egress $i_eg_before -> $i_eg_after"
  else
    record capture-chain "tcx_chain_egress_in_scope" FAIL "egress counter did not advance"
  fi

  if python3 "$SCRIPT_DIR/verify.py" fixture \
        --server-log "$LAB_ROOT/fixture/server.jsonl" \
        --client-log "$LAB_ROOT/fixture/client-in.jsonl" \
        --out-of-scope-log "$LAB_ROOT/fixture/client-out.jsonl" \
        --transport "$CASE_TRANSPORT" \
        --marker "$MARKER" \
        > "$LAB_ROOT/artifacts/fixture.json" 2> "$LAB_ROOT/logs/fixture-verify.log"; then
    record capture-chain "fixture_round_trip" PASS "exact bytes unchanged; out-of-scope exercised"
  else
    record capture-chain "fixture_round_trip" FAIL "fixture evidence failed; see artifacts/fixture.json"
  fi

  if remove_counter "$NS_SRV" "$VETH_SRV"; then
    record capture-chain "tcx_chain_counter_removed" PASS "isolated clsact removed"
  else
    record capture-chain "tcx_chain_counter_removed" FAIL "could not remove isolated clsact"
  fi

  # Capture must not depend on the classic filter. Wait for a stable count, then
  # require new rows after a second exchange.
  local baseline_count after_count
  baseline_count="$(stable_count traffic_messages_zstd)" || \
    record capture-chain "capture_after_counter_removal_baseline" "NOT RUN" \
      "message count never stabilised"
  case "$baseline_count" in ''|*[!0-9]*) baseline_count=0 ;; esac
  if run_client in-scope "$LAB_ROOT/fixture/client-after.jsonl"; then
    local poll
    after_count="$baseline_count"
    for poll in $(seq 1 75); do
      after_count="$(db_total traffic_messages_zstd)"
      [ "$after_count" -gt "$baseline_count" ] && break
      sleep 0.2
    done
    if [ "$after_count" -gt "$baseline_count" ]; then
      record capture-chain "capture_after_counter_removal" PASS \
        "messages $baseline_count -> $after_count"
    else
      record capture-chain "capture_after_counter_removal" FAIL \
        "no new rows after clsact removal ($baseline_count -> $after_count)"
    fi
  else
    record capture-chain "capture_after_counter_removal" FAIL "second in-scope client failed"
  fi

  # DB gates and the guard epoch for the API identity check.
  if python3 "$SCRIPT_DIR/verify.py" db --db "$LAB_ROOT/core/core.sqlite3" \
        --service "$CASE_SERVICE" \
        > "$LAB_ROOT/artifacts/db.json" 2> "$LAB_ROOT/logs/db-verify.log"; then
    record capture-chain "core_capture_source_and_ack" PASS "guard epoch + ACK watermark + rows"
  else
    record capture-chain "core_capture_source_and_ack" FAIL "see artifacts/db.json"
  fi
  local epoch=""
  epoch="$(python3 - "$LAB_ROOT/artifacts/db.json" <<'PYEOF' 2>/dev/null || true
import json, sys
try:
    data = json.load(open(sys.argv[1]))
    sources = data["detail"]["sources"]
    print(sources[0]["epoch"] if sources else "")
except Exception:
    print("")
PYEOF
)"

  local password user="lab-admin-$TOKEN"
  password="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  if printf '%s\n' "$password" | python3 "$SCRIPT_DIR/bootstrap_user.py" \
        --core "$CORE_BIN" --database "$LAB_ROOT/core/core.sqlite3" \
        --key "$LAB_ROOT/core/jwt.pem" --username "$user" \
        > "$LAB_ROOT/logs/bootstrap-user.log" 2>&1; then
    if printf '%s\n' "$password" | python3 "$SCRIPT_DIR/verify.py" api \
          --base "http://127.0.0.1:$API_PORT" --origin "https://localhost:$API_PORT" \
          --user "$user" --service "$CASE_SERVICE" --transport "$CASE_TRANSPORT" \
          --epoch "$epoch" --zero-src-port "$ZERO_SRC_PORT" \
          --udp-port "$UDP_PORT" --tcp-port "$TCP_PORT" \
          --client-ip "${SUBNET}.2" --out-of-scope-port "$OUT_OF_SCOPE_PORT" \
          --marker "$MARKER" \
          > "$LAB_ROOT/artifacts/api.json" 2> "$LAB_ROOT/logs/api-verify.log"; then
      record capture-chain "decoded_preview_and_coverage" PASS \
        "exact lengths/directions/ports/epoch; out-of-scope absent"
    else
      record capture-chain "decoded_preview_and_coverage" FAIL "see artifacts/api.json"
    fi
  else
    record capture-chain "decoded_preview_and_coverage" "NOT RUN" \
      "lab admin user could not be created"
  fi
  unset password
  return 0
}

# ---------------------------------------------------------------------------
# Phase: SIGKILL detach. All inspection runs inside the target netns; the host
# netns never shows Guard's TCX links.
# ---------------------------------------------------------------------------

prog_id_by_name() {
  awk -v name="$2" 'index($0, "name " name) {sub(":", "", $1); print $1; exit}' <<< "$1"
}

run_crash() {
  say ""
  say "## crash"
  if [ -z "$GUARD_PID" ] || ! pid_alive "$GUARD_PID"; then
    record crash "sigkill_auto_detach" "NOT RUN" "no live Guard process to kill"
    return 0
  fi
  if ! command -v bpftool >/dev/null 2>&1; then
    record crash "sigkill_auto_detach" "NOT RUN" "bpftool missing; cannot inspect TCX links"
    return 0
  fi

  local before_progs before_net ingress_id egress_id pins_before pins_after
  local ifindex net_before_seen=0
  ifindex="$(ip -n "$NS_SRV" -o link show dev "$VETH_SRV" 2>/dev/null | awk -F: '{print $1}')"
  before_progs="$(ip netns exec "$NS_SRV" bpftool prog show 2>/dev/null || true)"
  ingress_id="$(prog_id_by_name "$before_progs" guard_ingress)"
  egress_id="$(prog_id_by_name "$before_progs" guard_egress)"
  before_net="$(ip netns exec "$NS_SRV" bpftool net show 2>/dev/null || true)"
  printf '%s' "$before_net" | grep -qF "$VETH_SRV" && net_before_seen=1
  pins_before="$(find /sys/fs/bpf -mindepth 1 2>/dev/null | sort | sha256sum | cut -d' ' -f1)"

  if [ -z "$ingress_id" ] || [ -z "$egress_id" ]; then
    record crash "sigkill_auto_detach" "NOT RUN" \
      "no guard_ingress/guard_egress TCX attachment observed before SIGKILL"
    record crash "tcx_attachment_baseline" "NOT RUN" "cannot identify both directions"
    return 0
  fi
  record crash "tcx_attachment_baseline" PASS \
    "ingress id=$ingress_id egress id=$egress_id ifindex=${ifindex:-unknown} net_seen=$net_before_seen"

  if ! signal_pid_checked "$GUARD_PID" KILL; then
    record crash "sigkill_auto_detach" FAIL "refused to signal: Guard identity changed"
    return 0
  fi
  local waited=0
  while pid_alive "$GUARD_PID" && [ "$waited" -lt 50 ]; do
    sleep 0.1
    waited=$((waited + 1))
  done
  if pid_alive "$GUARD_PID"; then
    record crash "sigkill_auto_detach" FAIL "Guard process survived SIGKILL"
    return 0
  fi
  sleep 1

  local after_net ingress_gone=1 egress_gone=1
  after_net="$(ip netns exec "$NS_SRV" bpftool net show 2>/dev/null || true)"
  ip netns exec "$NS_SRV" bpftool prog show id "$ingress_id" >/dev/null 2>&1 && ingress_gone=0
  ip netns exec "$NS_SRV" bpftool prog show id "$egress_id" >/dev/null 2>&1 && egress_gone=0
  pins_after="$(find /sys/fs/bpf -mindepth 1 2>/dev/null | sort | sha256sum | cut -d' ' -f1)"

  local net_after_seen=0
  printf '%s' "$after_net" | grep -qF "$VETH_SRV" && net_after_seen=1
  # The program ids are the authoritative signal. When `bpftool net show`
  # named the veth before the kill, it must no longer name it afterwards.
  if [ "$ingress_gone" -eq 1 ] && [ "$egress_gone" -eq 1 ] && \
     { [ "$net_before_seen" -eq 0 ] || [ "$net_after_seen" -eq 0 ]; }; then
    record crash "sigkill_auto_detach" PASS \
      "ingress id=$ingress_id egress id=$egress_id released; net_seen $net_before_seen->$net_after_seen"
  else
    record crash "sigkill_auto_detach" FAIL \
      "ingress_gone=$ingress_gone egress_gone=$egress_gone net_seen $net_before_seen->$net_after_seen"
  fi

  if [ "$pins_before" = "$pins_after" ]; then
    record crash "no_bpf_pin_created" PASS "host /sys/fs/bpf unchanged"
  else
    record crash "no_bpf_pin_created" FAIL "host /sys/fs/bpf changed"
  fi
  if pid_alive "$CORE_PID"; then
    record crash "core_survives_guard_crash" PASS "Core pid $CORE_PID still alive"
  else
    record crash "core_survives_guard_crash" FAIL "Core died with Guard"
  fi
  GUARD_PID=""
  return 0
}

# ---------------------------------------------------------------------------
# Phase: mirror (intentionally pending).
# ---------------------------------------------------------------------------

run_mirror() {
  say ""
  say "## mirror"
  record mirror "mirror_off_on_metadata_archive_collector" "NOT RUN" \
    "extended stage not implemented in this driver; no collector/archive was exercised"
}

# ---------------------------------------------------------------------------
# Dispatch and main.
# ---------------------------------------------------------------------------

dispatch_phase() {
  case "$1" in
    load-only) run_load_only ;;
    capture-chain)
      # The single sequencing gate: a failed, unproven or unrecorded load must
      # never reach the capture chain.
      if ! phase_may_run_after_load "$(load_phase_verdict)"; then
        record capture-chain "load_only_prerequisite" "NOT RUN" \
          "load-only verdict is $(load_phase_verdict); capture chain not started"
        return 0
      fi
      run_capture_chain
      ;;
    crash) run_crash ;;
    mirror) run_mirror ;;
  esac
  return 0
}

dry_run_plan() {
  say ""
  say "## dry run (nothing created)"
  say "lab root:  $LAB_ROOT"
  say "phase:     $PHASE"
  if [ -n "$CASE_SERVICE" ]; then
    say "case:      $CASE_TRANSPORT service=$CASE_SERVICE port=$CASE_PORT"
  fi
  say "core:      $CORE_BIN sha256=$( [ -f "$CORE_BIN" ] && sha256_of "$CORE_BIN" || echo missing )"
  say "guard:     $GUARD_BIN sha256=$( [ -f "$GUARD_BIN" ] && sha256_of "$GUARD_BIN" || echo missing )"
  say "helper:    $LOAD_HELPER sha256=$( [ -f "$LOAD_HELPER" ] && sha256_of "$LOAD_HELPER" || echo missing )"
  say "helper pin:${LOAD_HELPER_SHA:- <none supplied; phases will refuse>}"
  say "would extract the embedded object and run guard-load-only under 'unshare -n' (no mount, no pin)"
  say "would create netns $NS_SRV/$NS_CLI and veth $VETH_SRV/$VETH_CLI on ${SUBNET}.0/30"
  say "would run the fixture server, Guard (in $NS_SRV), and Core (loopback API)"
  say "would exercise the TCX chain, SIGKILL detach, and mirror=NOT RUN"
  exit 0
}

main() {
  parse_args "$@"
  validate_phase
  validate_transport
  load_case_plan

  [ "${HYDRA_GUARD_TEAM1_CONFIRM:-}" = "yes" ] || \
    die "set HYDRA_GUARD_TEAM1_CONFIRM=yes only on the authorized team1 VM"
  require_root
  # The private mount namespace must exist before any netns/mount work. The
  # re-exec preserves this process's PID, argv, cgroup scope and signals.
  if [ "$DRY_RUN" -ne 1 ] && needs_private_mount_namespace; then
    ensure_private_mount_namespace "$@"
  fi
  require_cmd ip tc ss pgrep python3 getconf sha256sum timeout \
    realpath readlink od tr awk grep sed cut find seq
  check_bounds
  team1_identity_check
  [ -n "$APPROVED_SCOPE" ] || die "--approved-scope is required (explicit operator attestation)"
  approved_scope_check "$APPROVED_SCOPE"

  LAB_UID="$(id -u)"
  TOKEN="$(make_token)"
  name_resources
  resolve_load_helper
  ZERO_SRC_PORT=$((30000 + (16#$TOKEN % 20000)))
  if [ -z "$LAB_ROOT" ]; then
    LAB_ROOT="${LAB_PATTERN_PREFIX}$(date -u +%Y%m%dT%H%M%SZ)-$TOKEN"
  fi
  LAB_ROOT="$(realpath -m -- "$LAB_ROOT")"
  case "$LAB_ROOT" in
    "${LAB_PATTERN_PREFIX}"*) ;;
    *) die "lab root must be under ${LAB_PATTERN_PREFIX}*: $LAB_ROOT" ;;
  esac
  if [ -e "$LAB_ROOT" ] || [ -L "$LAB_ROOT" ]; then
    die "lab root already exists; use a fresh path: $LAB_ROOT"
  fi

  say "## preflight"
  say "host:      $(hostname 2>/dev/null || echo unknown)"
  say "lab:       $LAB_ROOT"
  say "phase:     $PHASE"
  if [ -n "$CASE_SERVICE" ]; then
    say "case:      $CASE_TRANSPORT service=$CASE_SERVICE port=$CASE_PORT"
  fi
  say "core uid:  $LAB_UID (derived; allowed_core_uid will be this value)"
  if [ "$DRY_RUN" -eq 1 ]; then
    glibc_check || true
    kernel_check || true
    dry_run_plan
  fi

  create_lab
  install_cleanup_trap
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

  local -a phases=()
  read -r -a phases <<< "$(selected_phases)"
  if [ "$verdict" = "ok" ]; then
    run_phases ok dispatch_phase "${phases[@]}"
  else
    local p
    for p in "${phases[@]}"; do
      record "$p" "phase_not_started" "NOT RUN" "preflight verdict: $verdict"
    done
  fi

  if cleanup_owned; then
    record postflight "owned_resources_released" PASS "all recorded PIDs and netns released"
  else
    record postflight "owned_resources_released" FAIL "an owned PID survived or changed identity"
  fi
  compare_baseline || true

  say ""
  say "## summary: $RESULTS_FILE"
  say "PASS=$(result_count PASS) FAIL=$(result_count FAIL) NOT_RUN=$(result_count 'NOT RUN') SKIP=$(result_count SKIP)"
  say "NOT RUN is not PASS; a green subset does not imply the whole gate passed."
}

main "$@"
rc=0
final_exit_code || rc=$?
exit "$rc"

#!/usr/bin/env bash
# Distinct-UID Guard socket-path stage (TB-05), Team2 only.
#
# Proves the product's *existing* `0660` + `allowed_core_uid` path with Core and
# Guard as different non-root numeric uids:
#
#   positive   Core 61002 (supplementary shared gid 61000) is authorized,
#              captures, ACKs and writes scoped rows/audit;
#   negative   uid 61003 (no shared group), uid 61004 (shared group) and root 0
#              are all refused by the explicit peer-uid check;
#   boundary   Core/Guard/child cannot read each other's DB/key/state, the
#              child has no capabilities, no BPF pin appears, no global account
#              changes, and neither the password nor the JWT reaches argv, the
#              environment, the logs or the artifacts.
#
# No product source, contract, pin or config is modified.  Nothing is built.
# The harness runs only on the authorized Team2 VM under an operator scope, in a
# private mount namespace, with an owned netns/veth pair.
#
# Usage:
#   driver.sh --phase preflight --approved-scope /root/guard-identity.scope \
#     --guard-bin /root/hydra-identity-artifact/bin/hydra-guard \
#     --core-bin  /root/hydra-identity-artifact/bin/hydra-core \
#     --config-example /root/hydra-identity-artifact/config/guard.example.toml \
#     --load-helper /root/hydra-identity-artifact/guard-load-only/guard-load-only-v4-6c1d94da3b30
#   driver.sh --phase distinct-uid --transport tcp ...
#   driver.sh --phase all --transport tcp ...
#   driver.sh --dry-run
#
# `HYDRA_GUARD_IDENTITY_CONFIRM=yes` is mandatory for any non-dry run.
#
# shellcheck shell=bash

set -uo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=uid_lib.sh
source "$SCRIPT_DIR/uid_lib.sh"

readonly CONFIRM_ENV="HYDRA_GUARD_IDENTITY_CONFIRM"
readonly TEAM1_ADDRESS_FORBIDDEN="10.58.57.1"
readonly FIXTURE_SCRIPT_REL="../guard-team1/fixture.py"
readonly BOOTSTRAP_SCRIPT_REL="../guard-team1/bootstrap_user.py"
readonly EMBED_SCRIPT_REL="../guard-team1/embed_object.py"

PHASE=""
TRANSPORT=""
LAB_ROOT=""
EVIDENCE_ROOT=""
APPROVED_SCOPE=""
GUARD_BIN=""
CORE_BIN=""
CONFIG_EXAMPLE=""
LOAD_HELPER=""
VMID="$IDENTITY_TEAM2_VMID"
SUBNET="$DEFAULT_SUBNET"
API_PORT=""
TOKEN=""
DRY_RUN=0
KEEP_LAB=0
PREFLIGHT_FILE=""
GUARD_SHA=""
CORE_SHA=""
OBJECT_SHA=""
CONFIG_SHA=""
PROBE_SHA=""
GUARD_PID=""
CORE_PID=""
FIXTURE_PID=""
NS_SRV=""
NS_CLI=""
VETH_SRV=""
VETH_CLI=""
LAB_PASSWORD=""
GUARD_RUN_BIN=""
CORE_RUN_BIN=""
BOOTSTRAP_TOOL=""
PROBE_TOOL=""
FIXTURE_TOOL=""
LAB_USER_NAME=""
SERVICE_ID=""
GIT_HEAD=""
IDENTITY_PAIR_MANIFEST=""
CONNECT_PROBE_TOOL=""
MOUNTS_BEFORE=""
MOUNTS_AFTER=""
PROBE_61003_ROOT=""
EXEC_STAGE_ROOT=""
EXEC_CLIENT_ROOT=""
# The reviewed `uid_exec.py` shim, staged per phase: the preflight uses the
# world-private copy under /run/hydra-guard-uid-probe-<token>, the case uses
# <lab>/tools/uid_exec.py.  It is never read from the source tree at runtime.
EXEC_SHIM=""
PROBE_61003_CORE=""
OPT_RESIDUE_BEFORE=""

usage() {
  cat <<'EOF'
Distinct-UID Guard socket-path stage (Team2, TB-05).

  --phase preflight|distinct-uid|postflight|all
  --transport tcp|udp              required for distinct-uid/all
  --guard-bin <path>               hydra-guard TEST artifact (copy-only)
  --core-bin <path>                hydra-core TEST artifact (copy-only)
  --config-example <path>          approved guard.example.toml (pin only)
  --load-helper <path>             approved guard-load-only v4 helper
  --approved-scope <path>          private root-owned 0400/0600 attestation
  --lab-root <path>                default /run/hydra-guard-uid-<token>
  --evidence-root <path>           default /root/hydra-guard-uid-evidence-<token>
  --vmid <id>                      expected Team2 vmid (default 722)
  --subnet <10.x.y>                /30 base for the owned veth (default 10.213.76)
  --api-port <20000..39999>        optional fixed loopback API port
  --git-head <40-hex>              source commit if the staged tree has no .git
  --identity-pair-manifest <path>  optional approved identity-pair manifest
                                   (SHA 3e1a6c0f…; cross-check only)
  --keep-lab                       keep the owned lab for failure evidence
  --dry-run                        print the plan; create nothing

Exit: 0 all gates PASS; 1 a gate FAILed; 2 refused; 3 NOT RUN (unproven).
EOF
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --phase) PHASE="${2:-}"; shift 2 ;;
      --transport) TRANSPORT="${2:-}"; shift 2 ;;
      --guard-bin) GUARD_BIN="${2:-}"; shift 2 ;;
      --core-bin) CORE_BIN="${2:-}"; shift 2 ;;
      --config-example) CONFIG_EXAMPLE="${2:-}"; shift 2 ;;
      --load-helper) LOAD_HELPER="${2:-}"; shift 2 ;;
      --approved-scope) APPROVED_SCOPE="${2:-}"; shift 2 ;;
      --lab-root) LAB_ROOT="${2:-}"; shift 2 ;;
      --evidence-root) EVIDENCE_ROOT="${2:-}"; shift 2 ;;
      --vmid) VMID="${2:-}"; shift 2 ;;
      --subnet) SUBNET="${2:-}"; shift 2 ;;
      --api-port) API_PORT="${2:-}"; shift 2 ;;
      --git-head) GIT_HEAD="${2:-}"; shift 2 ;;
      --identity-pair-manifest) IDENTITY_PAIR_MANIFEST="${2:-}"; shift 2 ;;
      --keep-lab) KEEP_LAB=1; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown argument: $1" ;;
    esac
  done
}

validate_phase() {
  case "$PHASE" in
    preflight|distinct-uid|postflight|all) ;;
    "") die "--phase is required (preflight|distinct-uid|postflight|all)" ;;
    *) die "unknown --phase '$PHASE'" ;;
  esac
  case "$PHASE" in
    distinct-uid|all)
      case "$TRANSPORT" in
        tcp|udp) ;;
        "") die "--transport tcp|udp is required for $PHASE" ;;
        *) die "unknown --transport '$TRANSPORT'" ;;
      esac
      ;;
  esac
}

validate_subnet() {
  printf '%s\n' "$SUBNET" | grep -Eq '^10\.[0-9]{1,3}\.[0-9]{1,3}$' || \
    die "--subnet must be a /30 base such as 10.213.76 (got '$SUBNET')"
  local second third
  second="$(printf '%s' "$SUBNET" | cut -d. -f2)"
  third="$(printf '%s' "$SUBNET" | cut -d. -f3)"
  [ "$second" -le 255 ] && [ "$third" -le 255 ] || die "--subnet octets out of range"
  [ $((third % 4)) -eq 0 ] || die "--subnet third octet must be a multiple of 4 for a /30"
}

api_port_valid() {
  local port="$1"
  case "$port" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ "$port" -ge 20000 ] && [ "$port" -le 39999 ]
}

validate_reviewed_pins() {
  local label path want actual
  for label in guard core config load-helper; do
    case "$label" in
      guard) path="$GUARD_BIN" ;;
      core) path="$CORE_BIN" ;;
      config) path="$CONFIG_EXAMPLE" ;;
      load-helper) path="$LOAD_HELPER" ;;
    esac
    [ -n "$path" ] || die "--$label path is required"
    [ -f "$path" ] || die "--$label is not a file: $path"
    [ ! -L "$path" ] || die "--$label must not be a symlink: $path"
  done
  GUARD_SHA="$(sha256_of "$GUARD_BIN")"
  CORE_SHA="$(sha256_of "$CORE_BIN")"
  CONFIG_SHA="$(sha256_of "$CONFIG_EXAMPLE")"
  PROBE_SHA="$(sha256_of "$LOAD_HELPER")"
  [ "$GUARD_SHA" = "$APPROVED_GUARD_SHA" ] || \
    die "Guard sha256 $GUARD_SHA != approved $APPROVED_GUARD_SHA"
  [ "$CORE_SHA" = "$APPROVED_CORE_SHA" ] || \
    die "Core sha256 $CORE_SHA != approved $APPROVED_CORE_SHA"
  [ "$CONFIG_SHA" = "$APPROVED_CONFIG_SHA" ] || \
    die "config sha256 $CONFIG_SHA != approved $APPROVED_CONFIG_SHA"
  [ "$PROBE_SHA" = "$APPROVED_PROBE_SHA" ] || \
    die "load helper sha256 $PROBE_SHA != approved $APPROVED_PROBE_SHA"
  OBJECT_SHA="$APPROVED_OBJECT_SHA"
  if [ -n "$IDENTITY_PAIR_MANIFEST" ]; then
    [ -f "$IDENTITY_PAIR_MANIFEST" ] || die "identity-pair manifest missing: $IDENTITY_PAIR_MANIFEST"
    [ ! -L "$IDENTITY_PAIR_MANIFEST" ] || die "identity-pair manifest must not be a symlink"
    python3 - "$IDENTITY_PAIR_MANIFEST" "$APPROVED_GUARD_SHA" "$APPROVED_CORE_SHA" \
      "$APPROVED_OBJECT_SHA" "$APPROVED_CONFIG_SHA" "$APPROVED_PROBE_SHA" <<'PYEOF' \
      || die "identity-pair manifest does not match the approved identity"
import hashlib, json, sys
path, guard, core, obj, config, probe = sys.argv[1:]
digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
if digest != "3e1a6c0f08253c9f1829b4fc576a64cd225f5191b70656e38b92723f0e7b168f":
    print(f"identity-pair manifest sha256 {digest} is not the approved identity", file=sys.stderr)
    sys.exit(1)
data = json.load(open(path, encoding="utf-8"))
art = data.get("artifacts") or {}
want = {"guard_new": guard, "core": core, "kernel_object": obj,
        "example_config": config, "probe_v4": probe}
for key, expected in want.items():
    actual = (art.get(key) or {}).get("sha256")
    if actual != expected:
        print(f"{key} {actual!r} != {expected}", file=sys.stderr)
        sys.exit(1)
PYEOF
  fi
}

make_token() {
  python3 - <<'PY'
import secrets
print(secrets.token_hex(4))
PY
}

name_resources() {
  NS_SRV="hid${TOKEN}s"
  NS_CLI="hid${TOKEN}c"
  VETH_SRV="vhid${TOKEN}s"
  VETH_CLI="vhid${TOKEN}c"
  # 61003 cannot traverse the 0750 lab root, so its private Core/probe DATA root
  # lives directly under the traversable /run with owner-only 0700.
  PROBE_61003_ROOT="/run/hydra-guard-uid-p61003-${TOKEN}"
  # Executables never live under /run: Team2 mounts /run noexec.  The main stage
  # is 0750 root:61000; 61003 (no shared group) gets its own 0750 exec root.
  EXEC_STAGE_ROOT="${IDENTITY_EXEC_PREFIX}${TOKEN}"
  EXEC_CLIENT_ROOT="${IDENTITY_EXEC_CLIENT_PREFIX}${TOKEN}"
  PROBE_61003_CORE="${EXEC_CLIENT_ROOT}/hydra-core"
}

dry_run_plan() {
  say "## dry run (nothing is created)"
  say "host role: Team2 $IDENTITY_TEAM2_ADDRESS (vmid $VMID); Team1 $TEAM1_ADDRESS_FORBIDDEN must be absent"
  say "phase:     $PHASE${TRANSPORT:+ transport=$TRANSPORT}"
  say "lab:       $LAB_ROOT"
  say "evidence:  $EVIDENCE_ROOT"
  say "guard:     $GUARD_BIN sha256=$GUARD_SHA (approved)"
  say "core:      $CORE_BIN sha256=$CORE_SHA (approved)"
  say "config:    $CONFIG_EXAMPLE sha256=$CONFIG_SHA (pin only; the harness renders its own lab config)"
  say "helper:    $LOAD_HELPER sha256=$PROBE_SHA (inventory only; never executed as a load)"
  say "scope:     ${APPROVED_SCOPE:-<none>} (private root-owned Team2 attestation)"
  say "uids:      guard=$GUARD_UID/$GUARD_GID core=$CORE_UID/$CORE_GID shared=$SHARED_GID"
  say "           wrong=$WRONG_UID/$WRONG_GID wrong-group=$WRONG_GROUP_UID/$WRONG_GROUP_GID"
  say "           untrusted=$UNTRUSTED_UID fixture=$FIXTURE_UID"
  say "would refuse unless the host owns $IDENTITY_TEAM2_ADDRESS and not $TEAM1_ADDRESS_FORBIDDEN"
  say "would refuse unless inside a cgroup v2 scope with MemoryMax<=2G and CPUQuota<=200%"
  say "would refuse unless /run is traversable by the non-root service uids"
  say "would keep data/sockets/evidence under /run (noexec is fine) and execute"
  say "           reviewed binaries from the ephemeral /opt exec stage:"
  say "           $EXEC_STAGE_ROOT (0750 root:$SHARED_GID) and"
  say "           $EXEC_CLIENT_ROOT (0750 root:$WRONG_GID for 61003)"
  say "would refuse unless the /opt mount permits exec and /opt is root-owned, not a symlink"
  say "would create one private mount namespace, netns $NS_SRV/$NS_CLI and veth $VETH_SRV/$VETH_CLI on ${SUBNET}.0/30"
  say "would launch the numeric UID/GID preflight probe for 6 roles as bare numeric ids"
  say "           (verified uid_exec.py drop-exec: kernel clears permitted/effective at the"
  say "            uid transition, then the shim re-reads /proc/self/status before exec;"
  say "            no passwd/NSS lookup, no capability left live at the exec decision)"
  say "would run: fixture server (uid $FIXTURE_UID, in $NS_SRV)"
  say "           Guard (uid $GUARD_UID, in $NS_SRV, CapBnd/CapEff exactly CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON)"
  say "           Core  (uid $CORE_UID, supplementary gid $SHARED_GID, loopback API only)"
  say "would exercise: positive capture/ACK/audit, then wrong-uid / wrong-group / root refusals,"
  say "                then a second positive round trip; secrets, permissions and host digests"
  say "would write evidence under $EVIDENCE_ROOT and never delete evidence"
  say "acceptance is not this command: verify_uid.py acceptance --require-both --require-bindings ..."
  return 0
}

# ---------------------------------------------------------------------------
# Preflight.
# ---------------------------------------------------------------------------

# The reviewed preflight row contract: exactly these gates, in this order, once
# each.  `preflight_row` refuses an unknown or repeated name so a stray or
# duplicated row is a harness bug, and `preflight_require_complete` refuses a
# missing one.  A preflight report is 16 rows; the non-fatal tool probes and the
# cgroup bounds are each exactly one row.  `exec_stage_permitted` sits after the
# bounds/collision checks and before any case resource: it proves the actual
# /opt exec filesystem and the per-role exec permission before the case starts.
readonly -a PREFLIGHT_GATES=(
  required_tools
  capsh_available
  bpftool_inventory
  kernel_tcx
  glibc_core
  cgroup_swap_bound
  cgroup_memory_bound
  cgroup_cpu_bound
  host_is_team2
  host_not_team1
  lab_ids_available
  numeric_uid_launch
  run_traversable
  approved_scope
  exec_stage_permitted
  guard_embeds_object
)
PREFLIGHT_RECORDED=()

preflight_row() {
  local gate="$1" name
  case " ${PREFLIGHT_GATES[*]} " in
    *" $gate "*) ;;
    *) die "preflight gate '$gate' is not in the reviewed row contract" ;;
  esac
  for name in "${PREFLIGHT_RECORDED[@]}"; do
    [ "$name" = "$gate" ] && die "preflight gate '$gate' was recorded twice"
  done
  PREFLIGHT_RECORDED+=("$gate")
  preflight_record "$@"
}

preflight_missing_gates() {
  local gate recorded found
  local -a missing=()
  for gate in "${PREFLIGHT_GATES[@]}"; do
    found=0
    for recorded in "${PREFLIGHT_RECORDED[@]}"; do
      [ "$recorded" = "$gate" ] && found=1 && break
    done
    [ "$found" -eq 1 ] || missing+=("$gate")
  done
  printf '%s\n' "${missing[*]}"
}

preflight_require_complete() {
  local missing
  missing="$(preflight_missing_gates)"
  [ -z "$missing" ] || die "preflight row contract incomplete: missing $missing"
}

# Pure cgroup decisions (unit-tested without a cgroup).
cgroup_path_for_self() {
  local line
  line="$(awk -F: '$1=="0" {print $3}' /proc/self/cgroup 2>/dev/null | head -1)"
  [ -n "$line" ] || return 1
  printf '/sys/fs/cgroup%s\n' "$line"
}

memory_bound_ok() {
  local value="$1"
  if [ "$value" = "max" ]; then printf 'unbounded\n'; return 0; fi
  case "$value" in ''|*[!0-9]*) printf 'invalid\n'; return 0 ;; esac
  if [ "$value" -le 2147483648 ]; then printf 'ok\n'; else printf 'over\n'; fi
}

cpu_bound_ok() {
  local value="$1" quota period
  if [ "$value" = "max" ]; then printf 'unbounded\n'; return 0; fi
  quota="${value%% *}"
  period="${value##* }"
  if [ "$quota" = "max" ]; then printf 'unbounded\n'; return 0; fi
  case "$quota" in ''|*[!0-9]*) printf 'invalid\n'; return 0 ;; esac
  case "$period" in ''|*[!0-9]*) printf 'invalid\n'; return 0 ;; esac
  [ "$period" -gt 0 ] || { printf 'invalid\n'; return 0; }
  if [ "$quota" -le $((2 * period)) ]; then printf 'ok\n'; else printf 'over\n'; fi
}

check_bounds() {
  local cgroup memory_max cpu_max memory_swap_max memory_verdict cpu_verdict
  cgroup="$(cgroup_path_for_self)" || cgroup=""
  if [ -z "$cgroup" ] || [ ! -r "$cgroup/memory.max" ] || [ ! -r "$cgroup/cpu.max" ]; then
    # One row per bound, all FAIL: a missing cgroup v2 scope proves nothing.
    preflight_row "cgroup_swap_bound" FAIL \
      "no readable cgroup v2 scope; cannot prove MemorySwapMax=0"
    preflight_row "cgroup_memory_bound" FAIL \
      "no readable cgroup v2 scope; cannot prove MemoryMax"
    preflight_row "cgroup_cpu_bound" FAIL \
      "no readable cgroup v2 scope; cannot prove CPUQuota"
    return 0
  fi
  memory_max="$(cat "$cgroup/memory.max")"
  cpu_max="$(cat "$cgroup/cpu.max")"

  if [ ! -r "$cgroup/memory.swap.max" ]; then
    preflight_row "cgroup_swap_bound" FAIL "cannot read memory.swap.max"
  else
    memory_swap_max="$(cat "$cgroup/memory.swap.max")"
    if [ "$memory_swap_max" = "0" ]; then
      preflight_row "cgroup_swap_bound" PASS "MemorySwapMax=0"
    else
      preflight_row "cgroup_swap_bound" FAIL \
        "memory.swap.max=$memory_swap_max (run with MemorySwapMax=0)"
    fi
  fi

  memory_verdict="$(memory_bound_ok "$memory_max")"
  case "$memory_verdict" in
    ok) preflight_row "cgroup_memory_bound" PASS "MemoryMax=$memory_max" ;;
    unbounded) preflight_row "cgroup_memory_bound" FAIL "scope has no MemoryMax (use systemd-run --scope -p MemoryMax=2G)" ;;
    over) preflight_row "cgroup_memory_bound" FAIL "MemoryMax=$memory_max exceeds 2 GiB" ;;
    *) preflight_row "cgroup_memory_bound" FAIL "unexpected memory.max: $memory_max" ;;
  esac
  cpu_verdict="$(cpu_bound_ok "$cpu_max")"
  case "$cpu_verdict" in
    ok) preflight_row "cgroup_cpu_bound" PASS "cpu.max=$cpu_max" ;;
    unbounded) preflight_row "cgroup_cpu_bound" FAIL "scope has no CPUQuota (use CPUQuota=200%)" ;;
    over) preflight_row "cgroup_cpu_bound" FAIL "cpu.max=$cpu_max exceeds 200%" ;;
    *) preflight_row "cgroup_cpu_bound" FAIL "unexpected cpu.max: $cpu_max" ;;
  esac
}

team2_identity_check() {
  local addrs
  require_cmd ip
  addrs="$(ip -o -4 addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1)"
  if printf '%s\n' "$addrs" | grep -Fxq -- "$IDENTITY_TEAM2_ADDRESS"; then
    preflight_row "host_is_team2" PASS "$IDENTITY_TEAM2_ADDRESS present"
  else
    preflight_row "host_is_team2" FAIL "host does not own $IDENTITY_TEAM2_ADDRESS"
  fi
  if printf '%s\n' "$addrs" | grep -Fxq -- "$TEAM1_ADDRESS_FORBIDDEN"; then
    preflight_row "host_not_team1" FAIL "host also owns $TEAM1_ADDRESS_FORBIDDEN"
  else
    preflight_row "host_not_team1" PASS "Team1 address absent"
  fi
}

# ---------------------------------------------------------------------------
# Numeric UID/GID launch probe (preflight).
#
# The lab ids deliberately have **no** passwd/group entry, so `id -u <num>` can
# never resolve them; that probe was unsatisfiable next to the collision gate.
# This probe instead performs the thing the case phases actually do: launch a
# fixed, trusted, read-only helper through the reviewed `uid_exec.py drop-exec`
# shim as the bare numeric uid/gid, and read back the kernel's own view from the
# child's `/proc/self/status`.  The recorded evidence is the measured identity,
# never the expected argv.
# ---------------------------------------------------------------------------

# Per-child wall-clock bound; six children, so the total bound is 12 s.
readonly NUMERIC_LAUNCH_TIMEOUT_SECONDS=2

# Bounded confirmation window for capture durability (round 13).
#
# A single Guard /status read can legitimately report `durable=false` for a
# freshly created spool epoch: apps/hydra-guard/src/grpc/control.rs:57-70 sets
# `durable` to `spool.status().durable_seq > 0`, so a valid epoch reports
# non-durable until its first records drain.  Team2 run 10 sampled exactly one
# such instant and failed a run whose Core DB already held the projected rows.
# This polls under real backoff, bounded, and records every sample.
readonly CAPTURE_DURABLE_BOUND_MS=15000
# Backoff schedule in milliseconds; the sum is 15 000, the reviewed bound.
readonly -a CAPTURE_DURABLE_BACKOFF_MS=(0 250 500 1000 1500 2000 2500 2500 2500 2250)

# role:uid:gid:supplementary-gid (empty = clear groups).  The list is fixed and
# reviewed; it is not accepted from arguments and it never includes uid 0 (root
# is the negative peer, and it is by definition an existing account).
readonly -a NUMERIC_LAUNCH_SPECS=(
  "guard:${GUARD_UID}:${GUARD_GID}:"
  "core:${CORE_UID}:${CORE_GID}:${SHARED_GID}"
  "wrong-uid:${WRONG_UID}:${WRONG_GID}:"
  "wrong-group:${WRONG_GROUP_UID}:${WRONG_GROUP_GID}:${SHARED_GID}"
  "untrusted:${UNTRUSTED_UID}:${UNTRUSTED_GID}:"
  "fixture:${FIXTURE_UID}:${FIXTURE_GID}:${SHARED_GID}"
)

# Pure argv builder.  Mirrors the case-phase launch scope: the reviewed
# `uid_exec.py drop-exec` shim drops supplementary groups, gid and uid in
# process, after emptying the capability bounding and ambient sets.  The kernel
# clears the permitted/effective sets on the uid transition, so the helper is
# exec'd with no capability at all -- `setpriv`'s capability options cannot
# prove that (they restore the effective set captured while root).
numeric_launch_argv() {
  local uid="$1" gid="$2" groups="$3" helper="$4"
  [ -n "${EXEC_SHIM:-}" ] || return 1
  local -a argv=(python3 "$EXEC_SHIM" drop-exec
    --uid "$uid" --gid "$gid" --groups "$groups" --
    python3 "$helper" self-identity)
  printf '%s\0' "${argv[@]}"
}

# Production runner: one bounded child, JSON on stdout, no application bytes,
# nothing written by the dropped uid.
numeric_launch_runner() {
  local uid="$1" gid="$2" groups="$3" helper="$4" out="$5"
  local -a argv=()
  mapfile -d '' -t argv < <(numeric_launch_argv "$uid" "$gid" "$groups" "$helper")
  [ "${#argv[@]}" -gt 0 ] || return 2
  rm -f -- "$out"
  timeout --kill-after=1s "${NUMERIC_LAUNCH_TIMEOUT_SECONDS}s" \
    "${argv[@]}" >"$out" 2>"${out%.json}.stderr"
  local rc=$?
  # A timed-out, failed or empty child never leaves a partial measurement.
  if [ "$rc" -ne 0 ] || [ ! -s "$out" ]; then
    rm -f -- "$out"
    return "$rc"
  fi
  return 0
}

numeric_launch_check() {
  local evidence="$EVIDENCE_ROOT/artifacts/identity"
  local helper="${NUMERIC_LAUNCH_HELPER:-}"
  local spec role uid gid groups out reason runner rc
  local -a measured=() group_args=() grp_array=()
  mkdir -p -- "$evidence" || die "cannot create identity evidence dir"
  [ -n "$helper" ] || die "numeric launch helper path is not set"
  case "$helper" in
    /*) ;;
    *) die "numeric launch helper path must be absolute: $helper" ;;
  esac
  runner="${NUMERIC_LAUNCH_RUNNER:-numeric_launch_runner}"

  # Collision evidence must exist and be clean BEFORE any uid is launched.
  local collision="$evidence/collision.json"
  if [ ! -s "$collision" ]; then
    preflight_row "numeric_uid_launch" FAIL "collision evidence missing; refusing to launch"
    return 0
  fi
  if ! python3 - "$collision" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(2)
sys.exit(0 if data.get("ok") is True else 1)
PY
  then
    preflight_row "numeric_uid_launch" FAIL \
      "candidate lab ids are already owned; refusing to launch"
    return 0
  fi

  : > "$evidence/numeric-launch.jsonl"
  for spec in "${NUMERIC_LAUNCH_SPECS[@]}"; do
    IFS=: read -r role uid gid groups <<<"$spec"
    out="$evidence/numeric-launch-$role.json"
    group_args=()
    grp_array=()
    IFS=, read -r -a grp_array <<<"$groups"
    local group
    for group in "${grp_array[@]}"; do
      [ -n "$group" ] && group_args+=(--group "$group")
    done

    rc=0
    "$runner" "$uid" "$gid" "$groups" "$helper" "$out" || rc=$?
    if [ "$rc" -ne 0 ]; then
      reason="probe child for $role did not complete (rc=$rc)"
      numeric_launch_record "$evidence/numeric-launch.jsonl" "$role" "$uid" \
        "$gid" "$groups" FAIL "$reason"
      preflight_row "numeric_uid_launch" FAIL "$reason"
      return 0
    fi

    rc=0
    reason="$(python3 "$helper" verify-numeric --file "$out" \
      --uid "$uid" --gid "$gid" "${group_args[@]}" 2>&1)" || rc=$?
    if [ "$rc" -ne 0 ]; then
      numeric_launch_record "$evidence/numeric-launch.jsonl" "$role" "$uid" \
        "$gid" "$groups" FAIL "$reason"
      preflight_row "numeric_uid_launch" FAIL \
        "measured identity for $role does not match: $(printf '%s' "$reason" | tr '\n' ' ' | cut -c1-200)"
      return 0
    fi
    measured+=("$role=$(numeric_launch_summary "$out")")
    numeric_launch_record "$evidence/numeric-launch.jsonl" "$role" "$uid" \
      "$gid" "$groups" PASS "" "$out"
  done

  # Every probe child has now been waited for; re-running the collision probe
  # proves the transient children left no process behind under a lab uid.
  local after="$evidence/collision-after-launch.json"
  if ! capture_uid_collision "$after"; then
    preflight_row "numeric_uid_launch" FAIL "post-launch collision probe could not run"
    return 0
  fi
  if ! python3 - "$after" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(2)
sys.exit(0 if data.get("ok") is True else 1)
PY
  then
    preflight_row "numeric_uid_launch" FAIL \
      "a probe child outlived the launch (lab uid still owns a process)"
    return 0
  fi
  preflight_row "numeric_uid_launch" PASS \
    "measured from /proc/self/status after the verified privilege drop: ${measured[*]}"
}

# Append one row to the numeric-launch evidence ledger.  The measured values are
# copied from the child's own report, never derived from the expected argv.
numeric_launch_record() {
  local ledger="$1" role="$2" uid="$3" gid="$4" groups="$5" result="$6"
  local reason="${7:-}" measured="${8:-}"
  python3 - "$ledger" "$role" "$uid" "$gid" "$groups" "$result" "$reason" \
    "$measured" <<'PY'
import json, sys
ledger, role, uid, gid, groups, result, reason, measured_path = sys.argv[1:]
row = {
    "role": role,
    "expected_uid": int(uid),
    "expected_gid": int(gid),
    "expected_groups": [int(g) for g in groups.split(",") if g],
    "result": result,
}
if reason:
    row["reason"] = reason.strip()
if measured_path:
    try:
        measured = json.load(open(measured_path, encoding="utf-8"))
    except Exception as error:
        row["result"] = "FAIL"
        row["reason"] = f"unreadable measurement: {error}"
    else:
        row["measured_uid"] = measured.get("uid")
        row["measured_gid"] = measured.get("gid")
        row["measured_groups"] = measured.get("groups")
        row["caps_int"] = measured.get("caps_int")
        row["source"] = measured.get("source")
with open(ledger, "a", encoding="utf-8") as handle:
    handle.write(json.dumps(row, sort_keys=True) + "\n")
PY
}

numeric_launch_summary() {
  python3 - "$1" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
groups = ",".join(str(g) for g in sorted(data.get("groups") or [])) or "none"
print(f"{data['uid'][0]}:{data['gid'][0]}+{groups}")
PY
}

numeric_uid_check() {
  local out="$EVIDENCE_ROOT/artifacts/identity/collision.json"
  mkdir -p -- "$EVIDENCE_ROOT/artifacts/identity" || die "cannot create identity evidence dir"
  if ! capture_uid_collision "$out"; then
    preflight_row "lab_ids_available" FAIL "collision probe could not run"
    return 0
  fi
  if python3 - "$out" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(2)
sys.exit(0 if data.get("ok") is True else 1)
PY
  then
    preflight_row "lab_ids_available" PASS \
      "61001..61006 / 61000..61006 unowned by accounts, groups and live processes"
  else
    preflight_row "lab_ids_available" FAIL \
      "candidate lab uid/gid is already owned (see artifacts/identity/collision.json)"
  fi
  # The actual numeric launch probe.  It is NOT an NSS/`id -u` check: the lab
  # uids must have no account, and the probe proves the kernel accepts the bare
  # numeric ids by measuring the child's own identity after execve.
  numeric_launch_check
}

# Measure the /opt parent: a real, root-owned directory that is neither group-
# nor world-writable, whose resolved path is itself.  A writable or foreign
# parent could replace a staged binary between the hash check and execve.
opt_parent_check() {
  local path="$1" exists=0 symlink=0 isdir=0 uid="" mode="" real=""
  [ -e "$path" ] && exists=1
  [ -L "$path" ] && symlink=1
  [ -d "$path" ] && isdir=1
  if [ "$exists" = "1" ]; then
    uid="$(stat -c '%u' -- "$path" 2>/dev/null || true)"
    mode="$(stat -c '%a' -- "$path" 2>/dev/null || true)"
    real="$(realpath -e -- "$path" 2>/dev/null || true)"
  fi
  opt_parent_decision "$exists" "$symlink" "$isdir" "$uid" "$mode" "$real" "$path"
}

exec_stage_path_decision() {
  local path="$1" pattern="$2" marker="$3"
  local exists=0 symlink=0 marker_ok=0
  [ -e "$path" ] && exists=1
  [ -L "$path" ] && symlink=1
  if [ -f "$path/$marker" ] && \
     [ "$(cat "$path/$marker" 2>/dev/null)" = "$IDENTITY_EXEC_MARKER_VALUE:$TOKEN" ]; then
    marker_ok=1
  fi
  if [ "$pattern" = "$IDENTITY_EXEC_PATTERN" ]; then
    identity_exec_root_decision "$path" "$exists" "$symlink" "$marker_ok"
  else
    identity_exec_client_root_decision "$path" "$exists" "$symlink" "$marker_ok"
  fi
}

# Resolve the covering mount from the real /proc/self/mountinfo and print its
# decision.  Returns 0 only for an explicit exec-capable mount; an absent
# noexec token is not enough (the helper requires rw/ro and no noexec).
exec_stage_mount_decision() {
  local path="$1" out="$2" result
  python3 "$SCRIPT_DIR/uid_probe.py" exec-mount --path "$path" \
    --mountinfo /proc/self/mountinfo --out "$out" >/dev/null 2>&1 || true
  result="$(python3 - "$out" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    print("unknown")
else:
    print(data.get("result", "unknown"))
PY
)"
  printf '%s\n' "$result"
  [ "$result" = "ok" ]
}

exec_stage_probe_cleanup() {
  remove_owned_exec_stage || true
  remove_owned_exec_client || true
}

# The 16th reviewed preflight row.  It proves, before any case resource exists,
# that the canonical /opt exec prefix is on an exec-capable mount and that each
# reviewed role can (or cannot) execute the fixed trusted helper copy there:
# root, 61001:61000 and 61002:61002+61000 succeed on the main stage; 61003:61003
# is denied there and succeeds only on its own 0750 client stage.  It never
# launches Guard/Core, binds a socket or changes a mount.
exec_stage_preflight_check() {
  local evidence="$EVIDENCE_ROOT/artifacts/identity"
  local mount_out="$evidence/exec-mount.json"
  local spec="$evidence/exec-stage-spec.json"
  local roles="$evidence/exec-stage-roles.json"
  local verdict="$evidence/exec-stage.json"
  local helper_source="$IDENTITY_TRUSTED_HELPER"
  local runner="${EXEC_STAGE_RUNNER:-exec_stage_runner}"
  local source_sha staged_sha client_staged_sha
  local exec_decision client_decision opt_decision mount_result
  local exec_gone=false client_gone=false rc=0
  mkdir -p -- "$evidence" || die "cannot create identity evidence dir"

  exec_decision="$(exec_stage_path_decision "$EXEC_STAGE_ROOT" \
    "$IDENTITY_EXEC_PATTERN" "$IDENTITY_EXEC_MARKER_NAME")"
  case "$exec_decision" in
    ok) ;;
    *)
      preflight_row "exec_stage_permitted" FAIL \
        "exec stage path: $exec_decision ($EXEC_STAGE_ROOT)"
      return 0
      ;;
  esac
  client_decision="$(exec_stage_path_decision "$EXEC_CLIENT_ROOT" \
    "$IDENTITY_EXEC_CLIENT_PATTERN" "$IDENTITY_EXEC_MARKER_NAME")"
  case "$client_decision" in
    ok) ;;
    *)
      preflight_row "exec_stage_permitted" FAIL \
        "61003 client exec stage path: $client_decision ($EXEC_CLIENT_ROOT)"
      return 0
      ;;
  esac

  opt_decision="$(opt_parent_check "$IDENTITY_OPT_ROOT")"
  case "$opt_decision" in
    ok) ;;
    *)
      preflight_row "exec_stage_permitted" FAIL "/opt parent: $opt_decision"
      return 0
      ;;
  esac

  mount_result="$(exec_stage_mount_decision "$EXEC_STAGE_ROOT" "$mount_out")"
  if [ "$mount_result" != "ok" ]; then
    preflight_row "exec_stage_permitted" FAIL \
      "exec mount for $EXEC_STAGE_ROOT: $mount_result"
    return 0
  fi

  if [ ! -f "$helper_source" ] || [ -L "$helper_source" ]; then
    preflight_row "exec_stage_permitted" FAIL \
      "trusted OS helper is missing or a symlink: $helper_source"
    return 0
  fi
  source_sha="$(sha256_of "$helper_source")"

  # The verifying shim is what makes the 61003 denial real; without it the role
  # matrix would exec with setpriv's restored effective set and the gate would
  # have to FAIL rather than pass on unproven behaviour.
  if [ -z "$EXEC_SHIM" ] || [ ! -f "$EXEC_SHIM" ] || [ -L "$EXEC_SHIM" ]; then
    preflight_row "exec_stage_permitted" FAIL \
      "the reviewed exec shim is not staged: ${EXEC_SHIM:-unset}"
    return 0
  fi
  if [ "$(sha256_of "$EXEC_SHIM")" != "$(sha256_of "$SCRIPT_DIR/uid_exec.py")" ]; then
    preflight_row "exec_stage_permitted" FAIL \
      "the staged exec shim bytes differ from the reviewed source"
    return 0
  fi

  if ! install -d -m 0750 -o 0 -g "$SHARED_GID" -- "$EXEC_STAGE_ROOT" 2>/dev/null; then
    preflight_row "exec_stage_permitted" FAIL "cannot create the exec stage"
    return 0
  fi
  printf '%s\n' "$IDENTITY_EXEC_MARKER_VALUE:$TOKEN" \
    > "$EXEC_STAGE_ROOT/$IDENTITY_EXEC_MARKER_NAME"
  chmod 0600 -- "$EXEC_STAGE_ROOT/$IDENTITY_EXEC_MARKER_NAME"
  if ! install -m 0750 -o 0 -g "$SHARED_GID" -- "$helper_source" \
      "$EXEC_STAGE_ROOT/exec-probe" 2>/dev/null; then
    exec_stage_probe_cleanup
    preflight_row "exec_stage_permitted" FAIL "cannot stage the trusted helper"
    return 0
  fi
  if ! install -d -m 0750 -o 0 -g "$WRONG_GID" -- "$EXEC_CLIENT_ROOT" 2>/dev/null; then
    exec_stage_probe_cleanup
    preflight_row "exec_stage_permitted" FAIL "cannot create the 61003 client exec stage"
    return 0
  fi
  printf '%s\n' "$IDENTITY_EXEC_MARKER_VALUE:$TOKEN" \
    > "$EXEC_CLIENT_ROOT/$IDENTITY_EXEC_MARKER_NAME"
  chmod 0600 -- "$EXEC_CLIENT_ROOT/$IDENTITY_EXEC_MARKER_NAME"
  if ! install -m 0750 -o 0 -g "$WRONG_GID" -- "$helper_source" \
      "$EXEC_CLIENT_ROOT/exec-probe" 2>/dev/null; then
    exec_stage_probe_cleanup
    preflight_row "exec_stage_permitted" FAIL "cannot stage the 61003 client helper"
    return 0
  fi

  # Creation is not proof: read the actual metadata back before any execve.
  for check in \
      "$EXEC_STAGE_ROOT:0:$SHARED_GID:stage" \
      "$EXEC_STAGE_ROOT/exec-probe:0:$SHARED_GID:stage helper" \
      "$EXEC_CLIENT_ROOT:0:$WRONG_GID:client stage" \
      "$EXEC_CLIENT_ROOT/exec-probe:0:$WRONG_GID:client helper"; do
    local path="${check%%:*}" rest="${check#*:}"
    local want_uid="${rest%%:*}" rest2="${rest#*:}"
    local want_gid="${rest2%%:*}" label="${rest2#*:}"
    if ! exec_stage_owner_ok "$path" "$want_uid" "$want_gid"; then
      exec_stage_probe_cleanup
      preflight_row "exec_stage_permitted" FAIL \
        "the $label is not 0750 $want_uid:$want_gid"
      return 0
    fi
  done

  staged_sha="$(sha256_of "$EXEC_STAGE_ROOT/exec-probe")"
  client_staged_sha="$(sha256_of "$EXEC_CLIENT_ROOT/exec-probe")"

  exec_stage_run_probe "$EXEC_STAGE_ROOT" "$EXEC_CLIENT_ROOT" "$runner" "$roles" \
    || rc=$?
  exec_stage_probe_cleanup
  [ ! -e "$EXEC_STAGE_ROOT" ] && exec_gone=true
  [ ! -e "$EXEC_CLIENT_ROOT" ] && client_gone=true

  python3 - "$spec" "$mount_out" "$helper_source" "$source_sha" \
    "$staged_sha" "$client_staged_sha" "$roles" "$exec_gone" "$client_gone" <<'PY'
import json
import sys

(spec_path, mount_path, helper_source, source_sha, staged_sha,
 client_staged_sha, roles_path, exec_gone, client_gone) = sys.argv[1:]
try:
    mount = json.load(open(mount_path, encoding="utf-8"))
except Exception:
    mount = {"result": "unknown"}
try:
    roles = json.load(open(roles_path, encoding="utf-8")).get("roles", [])
except Exception:
    roles = []
data = {
    "mount": mount,
    "helper": {
        "source": helper_source,
        "source_sha256": source_sha,
        "staged_sha256": staged_sha,
        "client_staged_sha256": client_staged_sha,
    },
    "cleanup": {
        "exec_root_gone": exec_gone == "true",
        "client_root_gone": client_gone == "true",
    },
    "roles": roles,
}
with open(spec_path, "w", encoding="utf-8") as handle:
    json.dump(data, handle, sort_keys=True, indent=2)
    handle.write("\n")
PY

  rc=0
  python3 "$SCRIPT_DIR/uid_probe.py" exec-stage-verdict --file "$spec" \
    --out "$verdict" >/dev/null 2>&1 || rc=$?
  if [ "$rc" -eq 0 ]; then
    preflight_row "exec_stage_permitted" PASS \
      "/opt exec mount; root/61001/61002 execute the trusted helper; 61003 denied on main (EACCES), allowed on its own client stage; every role's pre-exec record is verified with empty CapBnd+CapAmb, and every non-root role additionally has empty CapInh/CapPrm/CapEff at the execve (uid 0 is recorded, not stripped); both stages removed"
  else
    local problems
    problems="$(python3 - "$verdict" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    print("unreadable verdict")
else:
    print("; ".join(data.get("problems") or ["unknown"]))
PY
)"
    preflight_row "exec_stage_permitted" FAIL \
      "$(printf '%s' "$problems" | tr '\n' ' ' | cut -c1-300)"
  fi
}

# The lab root must be traversable by the non-root service uids: /run is 0755 on
# a stock host, /root is 0700 and would block them.  This is measured, not
# assumed.
run_traversable_check() {
  local dir mode uid
  dir="$(dirname -- "$LAB_ROOT")"
  uid="$(stat -c '%u' -- "$dir" 2>/dev/null || echo unknown)"
  mode="$(stat -c '%a' -- "$dir" 2>/dev/null || echo unknown)"
  if [ "$uid" = "unknown" ]; then
    preflight_row "run_traversable" "NOT RUN" "cannot stat $dir"
    return 0
  fi
  if [ "$((8#$mode & 8#001))" -ne 0 ]; then
    preflight_row "run_traversable" PASS "$dir mode $mode has the other-execute bit"
  else
    preflight_row "run_traversable" FAIL "$dir mode $mode is not traversable by a non-root uid"
  fi
}

approved_scope_preflight() {
  if [ -z "$APPROVED_SCOPE" ]; then
    preflight_row "approved_scope" FAIL "--approved-scope is required"
    return 0
  fi
  local meta uid mode
  meta="$(stat -c '%u %a' -- "$APPROVED_SCOPE" 2>/dev/null)" || {
    preflight_row "approved_scope" FAIL "cannot stat $APPROVED_SCOPE"
    return 0
  }
  uid="${meta%% *}"
  mode="${meta##* }"
  if ! identity_scope_file_permissions_ok "$mode" "$uid"; then
    preflight_row "approved_scope" FAIL "scope must be root-owned 0400/0600 (mode=$mode uid=$uid)"
    return 0
  fi
  if ! grep -Fxq "scope=$IDENTITY_SCOPE" "$APPROVED_SCOPE" 2>/dev/null; then
    preflight_row "approved_scope" FAIL "scope file does not declare scope=$IDENTITY_SCOPE"
    return 0
  fi
  if ! grep -Fxq "vmid=$VMID" "$APPROVED_SCOPE" 2>/dev/null; then
    preflight_row "approved_scope" FAIL "scope file does not declare vmid=$VMID"
    return 0
  fi
  preflight_row "approved_scope" PASS "private root-owned $IDENTITY_SCOPE attestation"
}

tool_preflight() {
  local name missing=()
  for name in ip ss python3 setpriv getconf sha256sum timeout realpath readlink \
              awk grep sed cut find seq stat chmod install unshare ps getent; do
    command -v "$name" >/dev/null 2>&1 || missing+=("$name")
  done
  if [ "${#missing[@]}" -eq 0 ]; then
    preflight_row "required_tools" PASS "ip ss python3 setpriv getconf sha256sum timeout realpath unshare"
  else
    preflight_row "required_tools" FAIL "missing: ${missing[*]}"
  fi
  if command -v capsh >/dev/null 2>&1; then
    preflight_row "capsh_available" PASS "capsh present (manual cross-check only)"
  else
    preflight_row "capsh_available" PASS "capsh absent; /proc capability vectors are read directly (diagnostic only)"
  fi
  if command -v bpftool >/dev/null 2>&1; then
    preflight_row "bpftool_inventory" PASS "bpftool present (inventory only, never a load)"
  else
    preflight_row "bpftool_inventory" PASS "bpftool absent; the BPF-pin gate will be NOT RUN (diagnostic only)"
  fi
}

kernel_preflight() {
  local release major minor
  release="$(uname -r)"
  major="$(printf '%s' "$release" | cut -d. -f1)"
  minor="$(printf '%s' "$release" | cut -d. -f2)"
  if [ "$major" -gt 6 ] || { [ "$major" -eq 6 ] && [ "$minor" -ge 6 ]; }; then
    preflight_row "kernel_tcx" PASS "kernel $release >= 6.6"
  else
    preflight_row "kernel_tcx" FAIL "kernel $release < 6.6 (no TCX)"
  fi
  if command -v getconf >/dev/null 2>&1; then
    local glibc major_g minor_g
    glibc="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}')"
    major_g="$(printf '%s' "$glibc" | cut -d. -f1)"
    minor_g="$(printf '%s' "$glibc" | cut -d. -f2)"
    if [ -z "$major_g" ] || [ -z "$minor_g" ]; then
      preflight_row "glibc_core" "NOT RUN" "getconf returned no version"
    elif [ "$major_g" -gt 2 ] || { [ "$major_g" -eq 2 ] && [ "$minor_g" -ge 39 ]; }; then
      preflight_row "glibc_core" PASS "glibc $glibc >= 2.39 (hydra-core boundary)"
    else
      preflight_row "glibc_core" FAIL "glibc $glibc < 2.39; hydra-core cannot start"
    fi
  else
    preflight_row "glibc_core" "NOT RUN" "getconf unavailable"
  fi
}

embedded_object_check() {
  local out
  out="$EVIDENCE_ROOT/artifacts/embedded-object.sha256"
  if python3 "$SCRIPT_DIR/$EMBED_SCRIPT_REL" extract "$GUARD_BIN" \
      --out "$EVIDENCE_ROOT/artifacts/embedded-guard-ebpf.o" --expected "$OBJECT_SHA" \
      > "$EVIDENCE_ROOT/logs/embed-object.log" 2>&1; then
    sha256sum "$EVIDENCE_ROOT/artifacts/embedded-guard-ebpf.o" | cut -d' ' -f1 > "$out"
    preflight_row "guard_embeds_object" PASS "embedded object sha256=$OBJECT_SHA"
  else
    preflight_row "guard_embeds_object" FAIL "embedded object missing or not $OBJECT_SHA"
  fi
}

# Stage a root-owned, traversable copy of the trusted probe helper so the
# dropped uid can execute it.  The directory is private to root (not group- or
# world-writable); only the file is world-readable/executable.  Refuses a
# pre-existing path or symlink, and is removed on exit.
readonly PROBE_HELPER_PREFIX="/run/hydra-guard-uid-probe-"
PROBE_HELPER_DIR=""

stage_preflight_probe_helper() {
  [ -n "$TOKEN" ] || die "probe helper staging requires the lab token"
  PROBE_HELPER_DIR="${PROBE_HELPER_PREFIX}${TOKEN}"
  if [ -e "$PROBE_HELPER_DIR" ] || [ -L "$PROBE_HELPER_DIR" ]; then
    die "probe helper path already exists: $PROBE_HELPER_DIR"
  fi
  install -d -m 0755 -o 0 -g 0 -- "$PROBE_HELPER_DIR" \
    || die "cannot create the probe helper directory"
  printf '%s\n' "hydra-guard-uid-probe:$TOKEN" > "$PROBE_HELPER_DIR/.owned" \
    || die "cannot mark the probe helper directory"
  chmod 0600 -- "$PROBE_HELPER_DIR/.owned" || die "cannot protect the probe marker"
  install -m 0755 -o 0 -g 0 -- "$SCRIPT_DIR/uid_probe.py" \
    "$PROBE_HELPER_DIR/uid_probe.py" || die "cannot stage the probe helper"
  # The exec shim runs as root first (it drops the id itself), so it only has to
  # be readable by root; it is still pinned to the reviewed bytes below.
  install -m 0600 -o 0 -g 0 -- "$SCRIPT_DIR/uid_exec.py" \
    "$PROBE_HELPER_DIR/uid_exec.py" || die "cannot stage the exec shim"
  NUMERIC_LAUNCH_HELPER="$PROBE_HELPER_DIR/uid_probe.py"
  EXEC_SHIM="$PROBE_HELPER_DIR/uid_exec.py"
}

remove_preflight_probe_helper() {
  local root="${PROBE_HELPER_DIR:-}"
  [ -n "$root" ] || return 0
  case "$root" in
    "${PROBE_HELPER_PREFIX}"*) ;;
    *) return 1 ;;
  esac
  [ -d "$root" ] && [ ! -L "$root" ] || return 0
  [ "$(cat "$root/.owned" 2>/dev/null)" = "hydra-guard-uid-probe:$TOKEN" ] || return 1
  rm -rf --one-file-system -- "$root"
}

preflight_on_exit() {
  local rc="$1"
  trap - EXIT INT TERM
  remove_preflight_probe_helper || rc=1
  remove_owned_exec_client || rc=1
  remove_owned_exec_stage || rc=1
  exit "$rc"
}

run_preflight() {
  say "## preflight"
  say "host:      $(hostname 2>/dev/null || echo unknown)"
  say "kernel:    $(uname -r)"
  say "lab:       $LAB_ROOT"
  say "evidence:  $EVIDENCE_ROOT"
  say "phase:     $PHASE${TRANSPORT:+ transport=$TRANSPORT}"
  say "guard:     sha256=$GUARD_SHA"
  say "core:      sha256=$CORE_SHA"

  create_evidence_layout
  PREFLIGHT_FILE="$EVIDENCE_ROOT/preflight/status.tsv"
  : > "$PREFLIGHT_FILE"
  PREFLIGHT_RECORDED=()

  # Only after confirmation, root, host and scope checks have passed (main).
  trap 'preflight_on_exit $?' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  stage_preflight_probe_helper

  tool_preflight
  kernel_preflight
  check_bounds
  team2_identity_check
  numeric_uid_check
  run_traversable_check
  approved_scope_preflight
  exec_stage_preflight_check
  embedded_object_check

  # A missing row is a harness defect, not a PASS.
  preflight_require_complete

  local verdict
  verdict="$(preflight_verdict "$PREFLIGHT_FILE")"
  say ""
  say "preflight: $verdict"
  case "$verdict" in
    ok) return 0 ;;
    fail) return 1 ;;
    *) return 3 ;;
  esac
}

# ---------------------------------------------------------------------------
# Distinct-UID phase.
# ---------------------------------------------------------------------------

# Stage the reviewed binaries on the exec-capable /opt prefix.  The same
# mount/parent/path decisions that the preflight gate measured are re-checked
# immediately before creation (defense in depth), the stage is marked with the
# token, and each staged file is re-hashed against the reviewed pin BEFORE any
# process executes it.  The executed path is therefore the reviewed artifact,
# not a differently-sourced file.
stage_exec_stage() {
  local opt_decision mount_result staged
  opt_decision="$(opt_parent_check "$IDENTITY_OPT_ROOT")"
  [ "$opt_decision" = "ok" ] || die "/opt parent is not exec-safe: $opt_decision"
  mount_result="$(exec_stage_mount_decision "$EXEC_STAGE_ROOT" \
    "$EVIDENCE_ROOT/artifacts/identity/exec-mount-case.json")"
  [ "$mount_result" = "ok" ] || die "the exec stage mount is not exec-capable: $mount_result"
  [ "$(exec_stage_path_decision "$EXEC_STAGE_ROOT" "$IDENTITY_EXEC_PATTERN" \
      "$IDENTITY_EXEC_MARKER_NAME")" = "ok" ] \
    || die "the exec stage path is not usable: $EXEC_STAGE_ROOT"
  [ "$(exec_stage_path_decision "$EXEC_CLIENT_ROOT" "$IDENTITY_EXEC_CLIENT_PATTERN" \
      "$IDENTITY_EXEC_MARKER_NAME")" = "ok" ] \
    || die "the 61003 client exec path is not usable: $EXEC_CLIENT_ROOT"

  install -d -m 0750 -o 0 -g "$SHARED_GID" -- "$EXEC_STAGE_ROOT" \
    || die "cannot create the exec stage"
  printf '%s\n' "$IDENTITY_EXEC_MARKER_VALUE:$TOKEN" \
    > "$EXEC_STAGE_ROOT/$IDENTITY_EXEC_MARKER_NAME"
  chmod 0600 -- "$EXEC_STAGE_ROOT/$IDENTITY_EXEC_MARKER_NAME"
  install -m 0750 -o 0 -g "$SHARED_GID" -- "$GUARD_BIN" \
    "$EXEC_STAGE_ROOT/hydra-guard" || die "cannot stage hydra-guard on /opt"
  install -m 0750 -o 0 -g "$SHARED_GID" -- "$CORE_BIN" \
    "$EXEC_STAGE_ROOT/hydra-core" || die "cannot stage hydra-core on /opt"

  install -d -m 0750 -o 0 -g "$WRONG_GID" -- "$EXEC_CLIENT_ROOT" \
    || die "cannot create the 61003 client exec stage"
  printf '%s\n' "$IDENTITY_EXEC_MARKER_VALUE:$TOKEN" \
    > "$EXEC_CLIENT_ROOT/$IDENTITY_EXEC_MARKER_NAME"
  chmod 0600 -- "$EXEC_CLIENT_ROOT/$IDENTITY_EXEC_MARKER_NAME"
  install -m 0750 -o 0 -g "$WRONG_GID" -- "$CORE_BIN" \
    "$EXEC_CLIENT_ROOT/hydra-core" || die "cannot stage the wrong-uid Core copy on /opt"

  # Audit the actual metadata before the case runs, using the same reviewed
  # constants that created each path.
  for check in \
      "$EXEC_STAGE_ROOT:0:$SHARED_GID:stage" \
      "$EXEC_STAGE_ROOT/hydra-guard:0:$SHARED_GID:guard" \
      "$EXEC_STAGE_ROOT/hydra-core:0:$SHARED_GID:core" \
      "$EXEC_CLIENT_ROOT:0:$WRONG_GID:client stage" \
      "$EXEC_CLIENT_ROOT/hydra-core:0:$WRONG_GID:client core"; do
    local path="${check%%:*}" rest="${check#*:}"
    local want_uid="${rest%%:*}" rest2="${rest#*:}"
    local want_gid="${rest2%%:*}" label="${rest2#*:}"
    exec_stage_owner_ok "$path" "$want_uid" "$want_gid" || \
      die "the $label is not 0750 $want_uid:$want_gid: $path"
  done

  for staged in "$EXEC_STAGE_ROOT/hydra-guard:$GUARD_SHA" \
                 "$EXEC_STAGE_ROOT/hydra-core:$CORE_SHA" \
                 "$EXEC_CLIENT_ROOT/hydra-core:$CORE_SHA"; do
    local path="${staged%%:*}" want="${staged##*:}" actual
    actual="$(sha256_of "$path")"
    exec_stage_pin_ok "$path" "$want" || \
      die "staged executable $path sha256 $actual != reviewed $want"
  done
}

# Bind every script the non-root roles read from /run to the reviewed source
# bytes and to the exact staged owner/group/mode.  The interpreter is a host
# tool; the script it reads is the reviewed artifact.  A mismatch refuses the
# case rather than running a differently-sourced helper.
capture_runtime_bindings() {
  local out="$EVIDENCE_ROOT/artifacts/runtime-bindings.json"
  python3 - "$out" \
    "bootstrap_user.py|$SCRIPT_DIR/$BOOTSTRAP_SCRIPT_REL|$LAB_ROOT/tools/bootstrap_user.py|0|$SHARED_GID|640|" \
    "uid_probe.py|$SCRIPT_DIR/uid_probe.py|$LAB_ROOT/tools/uid_probe.py|0|$SHARED_GID|640|tests/operator/guard-identity/uid_probe.py" \
    "uid_connect.py|$SCRIPT_DIR/uid_connect.py|$LAB_ROOT/tools/uid_connect.py|0|$SHARED_GID|640|tests/operator/guard-identity/uid_connect.py" \
    "uid_exec.py|$SCRIPT_DIR/uid_exec.py|$LAB_ROOT/tools/uid_exec.py|0|$SHARED_GID|640|tests/operator/guard-identity/uid_exec.py" \
    "fixture.py|$SCRIPT_DIR/$FIXTURE_SCRIPT_REL|$LAB_ROOT/fixture/fixture.py|$FIXTURE_UID|$FIXTURE_GID|700|" <<'PY'
import hashlib
import json
import os
import stat
import sys

out = sys.argv[1]
entries = []
problems = []

def sha256(path):
    try:
        with open(path, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    except OSError as error:
        return f"error:{error}"

for spec in sys.argv[2:]:
    label, source, staged, uid, gid, mode, rel = spec.split("|", 6)
    source_sha = sha256(source)
    staged_sha = sha256(staged)
    try:
        info = os.lstat(staged)
    except OSError as error:
        problems.append(f"{label}: cannot stat staged {staged}: {error}")
        entries.append({"label": label, "source": source, "staged": staged,
                        "source_rel": rel or None, "source_sha256": source_sha,
                        "staged_sha256": staged_sha})
        continue
    actual = {
        "uid": info.st_uid,
        "gid": info.st_gid,
        "mode": format(stat.S_IMODE(info.st_mode), "o"),
        "symlink": stat.S_ISLNK(info.st_mode),
    }
    entry = {
        "label": label,
        "source": source,
        "staged": staged,
        "source_rel": rel or None,
        "source_sha256": source_sha,
        "staged_sha256": staged_sha,
        "staged_uid": actual["uid"],
        "staged_gid": actual["gid"],
        "staged_mode": actual["mode"],
        "symlink": actual["symlink"],
        "expected_uid": int(uid),
        "expected_gid": int(gid),
        "expected_mode": mode,
    }
    if source_sha != staged_sha:
        problems.append(f"{label}: staged bytes differ from source")
    if actual["symlink"]:
        problems.append(f"{label}: staged path is a symlink")
    if actual["uid"] != int(uid) or actual["gid"] != int(gid) or actual["mode"] != mode:
        problems.append(
            f"{label}: staged mode {actual['uid']}:{actual['gid']}:{actual['mode']} "
            f"!= {uid}:{gid}:{mode}"
        )
    entries.append(entry)

data = {"ok": not problems, "entries": entries, "problems": problems}
with open(out, "w", encoding="utf-8") as handle:
    json.dump(data, handle, sort_keys=True, indent=2)
    handle.write("\n")
sys.exit(0 if not problems else 1)
PY
}

# Non-root services cannot traverse the root-only evidence root or a root-owned
# artifact directory.  Data/read-only helpers are staged inside the traversable
# /run lab root; executables are staged on /opt because /run is noexec.  Neither
# location is world-accessible.
stage_runtime_tools() {
  install -m 0640 -o 0 -g "$SHARED_GID" -- "$SCRIPT_DIR/$BOOTSTRAP_SCRIPT_REL" \
    "$LAB_ROOT/tools/bootstrap_user.py" || die "cannot stage bootstrap_user.py"
  install -m 0640 -o 0 -g "$SHARED_GID" -- "$SCRIPT_DIR/uid_probe.py" \
    "$LAB_ROOT/tools/uid_probe.py" || die "cannot stage uid_probe.py"
  install -m 0640 -o 0 -g "$SHARED_GID" -- "$SCRIPT_DIR/uid_connect.py" \
    "$LAB_ROOT/tools/uid_connect.py" || die "cannot stage uid_connect.py"
  # The exec shim is the only privileged launcher: it starts as root, empties the
  # capability sets and drops the id, then verifies the measured state before the
  # execve.  Guard reads it as a member of the shared group; every other role is
  # started by root, so 0640 root:61000 is enough for both.
  install -m 0640 -o 0 -g "$SHARED_GID" -- "$SCRIPT_DIR/uid_exec.py" \
    "$LAB_ROOT/tools/uid_exec.py" || die "cannot stage uid_exec.py"
  install -m 0700 -o "$FIXTURE_UID" -g "$FIXTURE_GID" -- \
    "$SCRIPT_DIR/$FIXTURE_SCRIPT_REL" "$LAB_ROOT/fixture/fixture.py" \
    || die "cannot stage fixture.py"
  # The wrong-uid peer is not in the shared group and cannot traverse the
  # 0750 lab root.  Its private data root is directly under /run; its executable
  # is the separately-owned /opt client copy created above.  It reads no script
  # from this root: the connect probe is started as root, validates the exact
  # socket path, and drops to 61003 before any path access, so nothing writable
  # by 61003 is ever executed or read as a helper.
  stage_exec_stage
  GUARD_RUN_BIN="$EXEC_STAGE_ROOT/hydra-guard"
  CORE_RUN_BIN="$EXEC_STAGE_ROOT/hydra-core"
  BOOTSTRAP_TOOL="$LAB_ROOT/tools/bootstrap_user.py"
  PROBE_TOOL="$LAB_ROOT/tools/uid_probe.py"
  CONNECT_PROBE_TOOL="$LAB_ROOT/tools/uid_connect.py"
  EXEC_SHIM="$LAB_ROOT/tools/uid_exec.py"
  FIXTURE_TOOL="$LAB_ROOT/fixture/fixture.py"
  capture_runtime_bindings || die "a staged runtime script does not match its reviewed source"
}

render_configs() {
  local guard_dir core_dir
  guard_dir="$EVIDENCE_ROOT/guard"
  core_dir="$EVIDENCE_ROOT/core"
  python3 "$SCRIPT_DIR/uid_config.py" render \
    --transport "$TRANSPORT" --lab-root "$LAB_ROOT" --token "$TOKEN" \
    --object-sha "$OBJECT_SHA" --veth "$VETH_SRV" --subnet "$SUBNET" \
    --guard-out "$guard_dir/guard.toml" --core-out "$core_dir/snapshot.json" \
    > "$EVIDENCE_ROOT/logs/render.log" 2>&1 || die "config render failed"
  # The services are non-root: they cannot traverse the root-only evidence root.
  # The runnable copies therefore live inside their own private lab directories;
  # the evidence copies stay root-owned for the record.
  install -m 0400 -o "$GUARD_UID" -g "$GUARD_GID" -- \
    "$guard_dir/guard.toml" "$LAB_ROOT/guard/guard.toml"
  install -m 0444 -o "$CORE_UID" -g "$CORE_GID" -- \
    "$core_dir/snapshot.json" "$LAB_ROOT/core/snapshot.json"
  python3 "$SCRIPT_DIR/uid_config.py" check --transport "$TRANSPORT" \
    --guard "$LAB_ROOT/guard/guard.toml" --core "$LAB_ROOT/core/snapshot.json" \
    > "$EVIDENCE_ROOT/logs/config-check.log" 2>&1 || die "rendered config failed validation"
}

start_fixture() {
  # The fixture keeps its own primary gid (61006) and gets the shared group as a
  # supplementary group, exactly like the authorized Core: the `0750
  # root:61000` lab root is traversable by group only.  The argv comes from the
  # single reviewed builder so the flags cannot drift from the preflight
  # measurement.
  local -a argv=()
  mapfile -d '' -t argv < <(python3 "$SCRIPT_DIR/uid_config.py" fixture-argv \
    --script "$FIXTURE_TOOL" --lab-root "$LAB_ROOT" --subnet "$SUBNET" \
    --tcp-port "$TCP_PORT" \
    --udp-port "$UDP_PORT" --out-of-scope-port "$OUT_OF_SCOPE_PORT" \
    --log "$LAB_ROOT/fixture/server.jsonl" --ready "$LAB_ROOT/fixture/ready" \
    --max-seconds 900) || die "cannot build the fixture launch argv"
  [ "${#argv[@]}" -gt 0 ] || die "the fixture launch argv is empty"
  start_in_netns "$NS_SRV" "$LAB_ROOT/fixture/server.pid" \
    "$EVIDENCE_ROOT/logs/fixture-server.log" "$LAB_ROOT/ready/fixture.json" \
    "${argv[@]}" \
    || die "fixture server launcher failed"
  FIXTURE_PID="$STARTED_PID"
  wait_for_file "$LAB_ROOT/fixture/ready" 15 || die "fixture server did not become ready"
  # Readiness is not "a file exists": the pid must be alive and the ready
  # document must name the ports this case configured.
  identity_pid_alive "$FIXTURE_PID" "$(identity_proc_starttime "$FIXTURE_PID")" \
    || die "fixture server exited before becoming ready"
  python3 - "$LAB_ROOT/fixture/ready" "$TCP_PORT" "$UDP_PORT" \
    "$OUT_OF_SCOPE_PORT" <<'PY' || die "fixture readiness document is not the expected case"
import json, sys
path, tcp, udp, extra = sys.argv[1:]
try:
    data = json.load(open(path, encoding="utf-8"))
except Exception as error:
    print(f"unreadable readiness document: {error}", file=sys.stderr)
    sys.exit(1)
expected = {"tcp_port": int(tcp), "udp_port": int(udp), "extra_udp_port": int(extra)}
if data != expected:
    print(f"readiness {data!r} != expected {expected!r}", file=sys.stderr)
    sys.exit(1)
PY
  capture_proc_identity "fixture" "$FIXTURE_PID"
}

start_guard() {
  local -a argv=()
  mapfile -d '' -t argv < <(python3 "$SCRIPT_DIR/uid_config.py" setpriv \
    --role guard --binary "$GUARD_RUN_BIN" --lab-root "$LAB_ROOT")
  [ "${#argv[@]}" -gt 0 ] || die "cannot build the Guard launch argv"
  start_in_netns "$NS_SRV" "$LAB_ROOT/run/guard.pid" "$EVIDENCE_ROOT/logs/guard.log" \
    "$LAB_ROOT/guard/ready.json" "${argv[@]}" || die "Guard launcher failed"
  GUARD_PID="$STARTED_PID"
  wait_for_socket "$LAB_ROOT/run/guard.sock" 20 || die "Guard socket did not appear"
  capture_proc_status "guard" "$GUARD_PID"
  capture_proc_identity "guard" "$GUARD_PID"
}

bootstrap_admin() {
  # The Core CLI reads the password from /dev/tty, so the reviewed Team1 helper
  # allocates a pty with echo disabled.  The helper runs as the Core uid; the
  # password reaches it on stdin only and never enters argv or the environment.
  local -a argv=()
  mapfile -d '' -t argv < <(python3 "$SCRIPT_DIR/uid_config.py" setpriv \
    --role core --binary "$CORE_RUN_BIN" --lab-root "$LAB_ROOT" \
    --listen "127.0.0.1:$API_PORT" --origin "https://localhost:$API_PORT")
  local -a prefix=()
  local index token
  for index in "${!argv[@]}"; do
    token="${argv[$index]}"
    prefix+=("$token")
    [ "$token" = "--" ] && break
  done
  local -a create=("${prefix[@]}" python3 "$BOOTSTRAP_TOOL"
    --core "$CORE_RUN_BIN"
    --database "$LAB_ROOT/core/core.sqlite3" --key "$LAB_ROOT/core/jwt.pem"
    --username "$LAB_USER_NAME")
  printf '%s\n' "$LAB_PASSWORD" | "${create[@]}" \
    > "$EVIDENCE_ROOT/logs/bootstrap.log" 2>&1 || die "lab admin bootstrap failed"
}

start_core() {
  local -a argv=()
  mapfile -d '' -t argv < <(python3 "$SCRIPT_DIR/uid_config.py" setpriv \
    --role core --binary "$CORE_RUN_BIN" --lab-root "$LAB_ROOT" \
    --listen "127.0.0.1:$API_PORT" --origin "https://localhost:$API_PORT")
  [ "${#argv[@]}" -gt 0 ] || die "cannot build the Core launch argv"
  start_host "$LAB_ROOT/core/core.pid" "$EVIDENCE_ROOT/logs/core.log" \
    "$LAB_ROOT/ready/core.json" "${argv[@]}" || die "Core launcher failed"
  CORE_PID="$STARTED_PID"
  wait_for_port "$API_PORT" 25 || die "Core did not bind 127.0.0.1:$API_PORT"
  capture_proc_status "core" "$CORE_PID"
  capture_proc_identity "core" "$CORE_PID"
}

run_api_session() {
  local name="$1"
  printf '%s\n' "$LAB_PASSWORD" | python3 "$SCRIPT_DIR/uid_api.py" session \
    --url "http://127.0.0.1:$API_PORT" --origin "https://localhost:$API_PORT" \
    --username "$LAB_USER_NAME" --scan-path "$EVIDENCE_ROOT/logs" \
    --scan-path "$EVIDENCE_ROOT/artifacts" \
    --out "$EVIDENCE_ROOT/artifacts/api/$name.json" \
    > "$EVIDENCE_ROOT/logs/api-$name.log" 2>&1
  local rc=$?
  return "$rc"
}

run_guard_status() {
  local name="$1"
  printf '%s\n' "$LAB_PASSWORD" | python3 "$SCRIPT_DIR/uid_api.py" guard \
    --url "http://127.0.0.1:$API_PORT" --origin "https://localhost:$API_PORT" \
    --username "$LAB_USER_NAME" \
    --out "$EVIDENCE_ROOT/artifacts/api/$name.json" \
    > "$EVIDENCE_ROOT/logs/api-$name.log" 2>&1
}

# Poll the Guard status into one bounded confirmation series.
#
# Writes `artifacts/api/positive-durable-series.json` with every sample (raw
# Guard view + wall-clock and elapsed timestamps) and the pinned identity, so the
# gate can require one stable instance/epoch/spool and can *record* a transient
# instead of it being invisible.  Stops early once a sample proves durable
# capture; never runs past CAPTURE_DURABLE_BOUND_MS.
#
# Every sample is written even on failure: the reader must be able to see a
# persistent zero, not an absence of evidence.
# Optional arguments exist only so the pure tests can drive the real function
# with a tiny schedule; production calls it with none and therefore always uses
# the reviewed constants above.
capture_durable_series() {
  local bound_ms="${1:-$CAPTURE_DURABLE_BOUND_MS}"
  local -a schedule=("${CAPTURE_DURABLE_BACKOFF_MS[@]}")
  if [ "$#" -gt 1 ]; then
    schedule=("${@:2}")
  fi
  local out="$EVIDENCE_ROOT/artifacts/api/positive-durable-series.json"
  local tmpdir="$EVIDENCE_ROOT/artifacts/api/durable-series"
  mkdir -p -- "$tmpdir" || return 1
  rm -f -- "$out"
  local -a elapsed_list=() file_list=()
  local index=0 elapsed=0 backoff started_ms now_ms
  started_ms="$(date +%s%3N)"
  for backoff in "${schedule[@]}"; do
    if [ "$backoff" -gt 0 ]; then
      sleep "$(awk -v ms="$backoff" 'BEGIN { printf "%.3f", ms / 1000 }')"
    fi
    now_ms="$(date +%s%3N)"
    elapsed=$((now_ms - started_ms))
    if [ "$elapsed" -gt "$bound_ms" ]; then
      break
    fi
    index=$((index + 1))
    local sample_file="$tmpdir/sample-$index.json"
    # A failed status read is recorded as `ok:false`, never as a durable sample.
    run_guard_status "durable-sample-$index" || true
    if [ -s "$EVIDENCE_ROOT/artifacts/api/durable-sample-$index.json" ]; then
      cp -- "$EVIDENCE_ROOT/artifacts/api/durable-sample-$index.json" "$sample_file"
    else
      printf '{"ok": false, "guard": null, "status": null}\n' > "$sample_file"
    fi
    elapsed_list+=("$elapsed")
    file_list+=("$sample_file")
    # Stop as soon as this sample proves durable capture.
    if python3 - "$sample_file" <<'PY'
import json
import sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(1)
guard = data.get("guard")
if not isinstance(guard, dict):
    sys.exit(1)
capture = guard.get("capture") or {}
ok = (capture.get("durable") is True
      and isinstance(capture.get("durable_sequence"), int)
      and capture["durable_sequence"] > 0
      and isinstance(capture.get("acked_floor"), int)
      and capture["acked_floor"] > 0
      and isinstance(capture.get("spool_bytes"), int)
      and capture["spool_bytes"] > 0)
sys.exit(0 if ok else 1)
PY
    then
      break
    fi
  done
  now_ms="$(date +%s%3N)"
  python3 - "$out" "$bound_ms" "$((now_ms - started_ms))" \
    "${elapsed_list[@]}" -- "${file_list[@]}" <<'PY'
import json
import sys

out, bound_ms, total_elapsed = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
rest = sys.argv[4:]
split = rest.index("--")
elapsed = [int(value) for value in rest[:split]]
paths = rest[split + 1:]
samples = []
for offset, path in zip(elapsed, paths):
    try:
        data = json.load(open(path, encoding="utf-8"))
    except Exception:
        data = {"ok": False, "guard": None}
    guard = data.get("guard") if isinstance(data, dict) else None
    samples.append({
        "elapsed_ms": offset,
        "ok": bool(isinstance(data, dict) and data.get("ok")),
        "guard": guard if isinstance(guard, dict) else None,
    })
document = {
    "ok": True,
    "bound_ms": bound_ms,
    "attempts": len(samples),
    "elapsed_ms": total_elapsed,
    "samples": samples,
}
with open(out, "w", encoding="utf-8") as handle:
    json.dump(document, handle, sort_keys=True, indent=2)
    handle.write("\n")
PY
  # The per-sample scratch is superseded by the series document; the individual
  # `durable-sample-*` API files stay as raw evidence.
  rm -rf -- "$tmpdir"
  [ -s "$out" ]
}

run_fixture_client() {
  local scope="$1" log="$2"
  # The client runs the same staged `$LAB_ROOT/fixture/fixture.py`, and
  # `$LAB_ROOT` is `0750 root:61000`.  61006 is neither its owner nor a member of
  # group 61000 without the supplementary shared group, so an empty group list
  # makes the script unreachable and the positive round trip never starts.  The
  # server launch already carries the shared group; this is the same rule.
  # The fixture's own `fixture/` directory stays `0700 61006:61006` -- the group
  # grants traversal of the lab root only, never read access to Core/Guard state.
  ip netns exec "$NS_CLI" python3 "$EXEC_SHIM" drop-exec \
    --uid "$FIXTURE_UID" --gid "$FIXTURE_GID" --groups "$SHARED_GID" -- \
    timeout 60s python3 "$FIXTURE_TOOL" client \
      --connect "${SUBNET}.1" --bind-client "${SUBNET}.2" \
      --tcp-port "$TCP_PORT" --udp-port "$UDP_PORT" \
      --scope "$scope" --transport "$TRANSPORT" \
      --out-of-scope-port "$OUT_OF_SCOPE_PORT" \
      --log "$LAB_ROOT/fixture/$log" --max-seconds 30 \
    > "$EVIDENCE_ROOT/logs/client-$(basename "$log" .jsonl).log" 2>&1
}

# Bounded wait for Core to commit captured rows and a capture ACK.  The wait is
# measured from the Core database, never assumed from a sleep.
wait_for_capture() {
  local database="$1" service="$2" seconds="${3:-30}" waited=0 tmp
  tmp="$(mktemp)"
  while [ "$waited" -lt $((seconds * 2)) ]; do
    python3 "$PROBE_TOOL" db --database "$database" --service "$service" \
      --out "$tmp" >/dev/null 2>&1 || true
    if python3 - "$tmp" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(1)
counts = data.get("traffic_counts") or {}
ack = data.get("capture_ack") or []
ok = (counts.get("flows", 0) > 0 and counts.get("messages", 0) > 0
      and any(int(row.get("last_committed_sequence", 0)) > 0 for row in ack))
sys.exit(0 if ok else 1)
PY
    then
      rm -f -- "$tmp"
      return 0
    fi
    sleep 0.5
    waited=$((waited + 1))
  done
  rm -f -- "$tmp"
  return 1
}

# Copy the fixture's lab-owned JSONL logs into the root-owned evidence tree
# before the lab is removed.  The fixture runs as a non-root uid and therefore
# cannot write into the root-only evidence root itself.
collect_fixture_logs() {
  local source="$LAB_ROOT/fixture"
  [ -d "$source" ] || return 0
  local file
  for file in "$source"/*.jsonl; do
    [ -f "$file" ] || continue
    cp -- "$file" "$EVIDENCE_ROOT/fixture/$(basename -- "$file")" || return 1
  done
}

run_connect_probe() {
  # The narrow, owned-lab-only OS connect check.  It sends no application
  # bytes and validates the exact lab socket path before connecting.
  #
  # `role` is the reviewed negative-peer name ("probe-root", "probe-wrong-uid",
  # "probe-wrong-group").  It is passed to the shim policy because the uid-0
  # root peer is the only connect probe that must declare `--allow-uid-zero`;
  # without it the round-9 shim refuses uid 0 by design (rc=125) and the
  # `uid_root_not_authorized` gate can never obtain its connect evidence.
  local role="$1" uid="$2" gid="$3" groups="$4" tag="$5"
  mkdir -p -- "$EVIDENCE_ROOT/artifacts/connect" || return 1
  local -a cmd=()
  if [ "$uid" = "$WRONG_UID" ]; then
    # 61003 cannot read the tools copy through the 0750 lab root.  Start the
    # helper as root, let the interpreter read its own root-owned script, then
    # drop to 61003 BEFORE any path access.  The record carries the measured
    # uid/gid after the drop.
    cmd=(python3 "$SCRIPT_DIR/uid_connect.py" \
      --drop-uid "$uid" --drop-gid "$gid" --drop-groups "")
  else
    local tool="$CONNECT_PROBE_TOOL"
    # Root starts the reviewed shim, which drops to the exact lab id and verifies
    # the measured capability state before exec'ing the probe.
    cmd=(python3 "$EXEC_SHIM" drop-exec
      --uid "$uid" --gid "$gid" --groups "$groups")
    if reviewed_uid_zero_peer "$role" "$uid"; then
      cmd+=(--allow-uid-zero)
    fi
    cmd+=(-- python3 "$tool")
  fi
  cmd+=(--socket "$LAB_ROOT/run/guard.sock" --lab-root "$LAB_ROOT" \
    --timeout-ms 2000)
  # stdout is redirected by the root driver: the dropped uid never writes into
  # the root-only evidence tree.
  "${cmd[@]}" > "$EVIDENCE_ROOT/artifacts/connect/$tag.json" \
    2> "$EVIDENCE_ROOT/logs/connect-$tag.log"
  return $?
}

run_negative_probe() {
  local uid="$1" gid="$2" groups="$3" role="$4" tag="$5"
  local dir="$LAB_ROOT/probe-$uid"
  if [ "$uid" = "$WRONG_UID" ]; then
    dir="$PROBE_61003_ROOT"
  fi
  local snap="$dir/snapshot.json"
  install -m 0444 -o "$uid" -g "$gid" -- "$LAB_ROOT/core/snapshot.json" "$snap" \
    || die "cannot stage the $tag snapshot"

  run_guard_status "$tag-before"
  run_connect_probe "$role" "$uid" "$gid" "$groups" "$tag" \
    || warn "$tag connect probe did not complete"

  local probe_port
  probe_port="$(allocate_api_port)" || die "could not allocate a free probe API port"
  api_port_valid "$probe_port" || die "probe API port is invalid: '$probe_port'"

  local probe_bin="$CORE_RUN_BIN"
  if [ "$role" = "probe-wrong-uid" ]; then
    # 61003's executable lives in its own /opt client root; its data stays in
    # the private 0700 /run probe root.
    probe_bin="$PROBE_61003_CORE"
  fi

  local -a argv=()
  mapfile -d '' -t argv < <(python3 "$SCRIPT_DIR/uid_config.py" setpriv \
    --role "$role" --binary "$probe_bin" --lab-root "$LAB_ROOT" \
    --probe-root "$dir" \
    --listen "127.0.0.1:$probe_port" --origin "https://localhost:$probe_port")
  [ "${#argv[@]}" -gt 0 ] || die "cannot build the $tag probe argv"

  # A real Core process is the peer: no hand-written socket client and no raw
  # gRPC frame is produced by this harness.
  local probe_marker="$LAB_ROOT/ready/probe-$uid.json"
  clear_exec_shim_marker "$probe_marker"
  sh -c 'echo $$ > "$0"; exec "$@"' "$dir/probe.pid" "${argv[@]}" \
    > "$EVIDENCE_ROOT/logs/probe-$tag.log" 2>&1 &
  local launcher=$!
  track_pid "$launcher"
  wait_for_file "$dir/probe.pid" 10 || die "$tag probe did not start"
  local pid
  pid="$(cat "$dir/probe.pid")"
  track_pid "$pid"
  # The launcher is the reviewed shim until it execs the Core copy.  Wait for the
  # shim's own readiness marker (pid + start time checked) before measuring,
  # otherwise /proc would describe the shim.
  wait_for_exec_shim_done "$pid" "$(identity_proc_starttime "$pid")" \
    "$probe_marker" 10 \
    || die "$tag probe shim did not exec the reviewed Core copy"
  capture_proc_status "probe-$tag" "$pid" 2>/dev/null || true
  # The negative peer is a real Core process.  Bind the bytes the kernel
  # executed, not the path this script intended to run.
  capture_proc_identity "probe-$tag" "$pid" 2>/dev/null || true

  # Two reconcile ticks (2 s each) plus connection timeouts (2 s) and a margin.
  sleep 9

  stop_pid "$pid" "$(identity_proc_starttime "$pid")" "$(identity_proc_exe "$pid")" || true

  run_guard_status "$tag-guard"
  capture_db "$tag" "$dir/core.sqlite3" "$SERVICE_ID"
}

SERVICE_ID=""

write_startup_attestation() {
  local out="$EVIDENCE_ROOT/artifacts/startup-attestation.json" head="$GIT_HEAD"
  local before="$EVIDENCE_ROOT/artifacts/host/before"
  local complete="$EVIDENCE_ROOT/artifacts/host/before.capture.json"
  # Never attest a baseline that was not captured and verified.
  [ -s "$before/digests.txt" ] && [ -s "$before/facts.txt" ] || {
    warn "refusing to write a startup attestation without a host baseline"
    return 1
  }
  [ -s "$complete" ] || {
    warn "refusing to write a startup attestation without a capture verification"
    return 1
  }
  python3 - "$out" "$head" "$GUARD_SHA" "$CORE_SHA" "$OBJECT_SHA" \
    "$CONFIG_SHA" "$PROBE_SHA" "$LAB_ROOT" "$EVIDENCE_ROOT" \
    "$before/digests.txt" "$before/facts.txt" "$complete" <<'PYEOF'
import hashlib
import json
import sys
import time
from pathlib import Path

(out, head, guard, core, obj, config, probe, lab, evidence,
 digests, facts_path, complete_path) = sys.argv[1:]

def sha(path):
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None

def facts(path):
    out = {}
    try:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            if key:
                out[key] = value
    except OSError:
        return {}
    return out

facts_info = facts(facts_path)
if not facts_info:
    print("host baseline facts are missing", file=sys.stderr)
    sys.exit(1)
digest = sha(digests)
if not digest:
    print("host baseline digest manifest is missing", file=sys.stderr)
    sys.exit(1)
try:
    capture = json.loads(Path(complete_path).read_text(encoding="utf-8"))
except Exception as error:
    print(f"capture verification is unreadable: {error}", file=sys.stderr)
    sys.exit(1)
if capture.get("ok") is not True:
    print("capture verification did not pass", file=sys.stderr)
    sys.exit(1)
with open(out, "w", encoding="utf-8") as handle:
    json.dump({
        "phase": "startup",
        "git_head": head,
        "pins": {"guard": guard, "core": core, "object": obj,
                 "config": config, "probe": probe},
        "lab_root": lab,
        "evidence_root": evidence,
        "host_before_digests_sha256": digest,
        "host_before_capture_complete": True,
        "host_before_capture_sha256": sha(complete_path),
        "host_before_manifest_entries": capture.get("manifest_entries"),
        "host_before_empty_files": capture.get("empty_files"),
        "host_before_marker_files": capture.get("marker_files"),
        "host_before_collected": facts_info.get("collected"),
        "host_before_host": facts_info.get("host"),
        "build_performed": False,
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }, handle, sort_keys=True, indent=2)
    handle.write("\n")
PYEOF
}

run_distinct_uid() {
  say ""
  say "## distinct-uid ($TRANSPORT)"
  case "$TRANSPORT" in
    tcp) SERVICE_ID="guard-tcp" ;;
    udp) SERVICE_ID="guard-udp" ;;
    *) die "unknown transport '$TRANSPORT'" ;;
  esac
  # Host digests and the startup attestation are captured before any lab
  # resource exists, so "before" cannot be contaminated by the harness.  A
  # failed or incomplete capture is fatal: no startup attestation is written
  # with an empty digest.
  capture_host "$EVIDENCE_ROOT/artifacts/host/before" \
    || die "cannot capture the host baseline"
  write_startup_attestation || die "cannot write the startup attestation"
  # Prove no owned exec root exists under /opt before this case creates one.
  # A stale/foreign root is refused rather than reused.
  OPT_RESIDUE_BEFORE="$EVIDENCE_ROOT/artifacts/exec/opt-residue-before.json"
  capture_opt_residue "$OPT_RESIDUE_BEFORE" before
  python3 - "$OPT_RESIDUE_BEFORE" <<'PY' || die "an owned /opt exec root already exists"
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(1)
sys.exit(0 if data.get("clean") is True else 1)
PY
  create_lab_layout
  install -d -m 0700 -o "$WRONG_UID" -g "$WRONG_GID" -- "$PROBE_61003_ROOT" \
    || die "cannot create the 61003 probe root"
  printf '%s\n' "hydra-guard-uid-p61003:$TOKEN" > "$PROBE_61003_ROOT/.owned"
  chmod 0600 "$PROBE_61003_ROOT/.owned"
  install_cleanup_trap
  stage_runtime_tools
  render_configs
  # Private-namespace mount baseline, before any owned mount/namespace exists.
  mkdir -p -- "$EVIDENCE_ROOT/artifacts/mounts" || true
  MOUNTS_BEFORE="$EVIDENCE_ROOT/artifacts/mounts/lab-before.txt"
  MOUNTS_AFTER="$EVIDENCE_ROOT/artifacts/mounts/lab-after.txt"
  capture_private_mounts "$MOUNTS_BEFORE"

  create_netns_pair "$NS_SRV" "$NS_CLI" "$VETH_SRV" "$VETH_CLI" "$SUBNET"

  start_fixture
  start_guard
  capture_stat "lab-root" "$LAB_ROOT"
  capture_stat "run" "$LAB_ROOT/run"
  capture_stat "socket" "$LAB_ROOT/run/guard.sock"
  capture_stat "guard-dir" "$LAB_ROOT/guard"
  capture_stat "guard-spool" "$LAB_ROOT/guard/spool"
  capture_stat "core-dir" "$LAB_ROOT/core"
  capture_stat "logs-dir" "$LAB_ROOT/logs"
  capture_stat "fixture-dir" "$LAB_ROOT/fixture"
  capture_stat "probe-61003-root" "$PROBE_61003_ROOT"
  capture_stat "exec-stage" "$EXEC_STAGE_ROOT"
  capture_stat "exec-client" "$EXEC_CLIENT_ROOT"

  LAB_USER_NAME="lab-admin"
  LAB_PASSWORD="$(python3 - <<'PY'
import secrets
print("lab-" + secrets.token_urlsafe(24))
PY
)"
  bootstrap_admin
  start_core

  # Positive round trip.
  run_fixture_client in-scope "positive.jsonl" || warn "positive fixture client exited non-zero"
  run_fixture_client out-of-scope "positive-out-of-scope.jsonl" || true
  wait_for_capture "$LAB_ROOT/core/core.sqlite3" "$SERVICE_ID" 30 \
    || warn "Core did not commit captured rows/ACK within 30 s"
  # Bounded durability confirmation: a single /status read can legitimately show
  # a fresh epoch before its first records drain, so sample under backoff and
  # record every sample (round 13).
  capture_durable_series \
    || warn "capture durability confirmation series could not be recorded"
  wait_for_file "$LAB_ROOT/guard/last-good.json" 10 \
    || warn "Guard did not persist last-known-good state"
  run_api_session positive-after || warn "positive API session did not fully pass"
  capture_db "positive" "$LAB_ROOT/core/core.sqlite3" "$SERVICE_ID"
  capture_stat "core-key" "$LAB_ROOT/core/jwt.pem"
  capture_stat "core-db" "$LAB_ROOT/core/core.sqlite3"
  capture_stat "guard-state-file" "$LAB_ROOT/guard/last-good.json"

  # Boundary probes as real dropped processes.
  capture_access "core-traverse" "$CORE_UID" "$CORE_GID" "$SHARED_GID" \
    "$EVIDENCE_ROOT/artifacts/access/core-traverse.json" \
    "lab_root=$LAB_ROOT:traverse" "run=$LAB_ROOT/run:traverse"
  capture_access "guard-core" "$GUARD_UID" "$GUARD_GID" "" \
    "$EVIDENCE_ROOT/artifacts/access/guard-core.json" \
    "database=$LAB_ROOT/core/core.sqlite3:read" "key=$LAB_ROOT/core/jwt.pem:read"
  capture_access "core-guard" "$CORE_UID" "$CORE_GID" "$SHARED_GID" \
    "$EVIDENCE_ROOT/artifacts/access/core-guard.json" \
    "state=$LAB_ROOT/guard/last-good.json:read" "spool=$LAB_ROOT/guard/spool:read"
  capture_access "untrusted" "$UNTRUSTED_UID" "$UNTRUSTED_GID" "" \
    "$EVIDENCE_ROOT/artifacts/access/untrusted.json" \
    "core_database=$LAB_ROOT/core/core.sqlite3:read" \
    "guard_state=$LAB_ROOT/guard/last-good.json:read" \
    "guard_spool=$LAB_ROOT/guard/spool:read"
  # The untrusted child's own /proc status proves it holds no capabilities.
  # It goes through the same reviewed shim as every other role, so its /proc
  # sample must wait for the shim's readiness marker: sampling inside the shim
  # window would describe the *root* shim and fail `gate_child_caps`.
  local child_marker="$LAB_ROOT/ready/untrusted.json"
  clear_exec_shim_marker "$child_marker"
  sh -c 'echo $$ > "$0"; exec "$@"' "$LAB_ROOT/probe-$UNTRUSTED_UID/child.pid" \
    python3 "$EXEC_SHIM" drop-exec --uid "$UNTRUSTED_UID" \
      --gid "$UNTRUSTED_GID" --groups "" --ready "$child_marker" -- sleep 5 &
  local child_launcher=$!
  track_pid "$child_launcher"
  wait_for_file "$LAB_ROOT/probe-$UNTRUSTED_UID/child.pid" 10 || warn "untrusted child did not start"
  local child_pid
  child_pid="$(cat "$LAB_ROOT/probe-$UNTRUSTED_UID/child.pid" 2>/dev/null || echo '')"
  if [ -n "$child_pid" ]; then
    track_pid "$child_pid"
    if ! wait_for_exec_shim_done "$child_pid" \
         "$(identity_proc_starttime "$child_pid")" "$child_marker" 10; then
      # Never sample the root shim and call it the child: an unproven sample is
      # a missing measurement, not a passing one.
      warn "untrusted child shim did not reach its verified exec; no capability sample taken"
    else
      capture_proc_status "untrusted" "$child_pid"
    fi
    stop_pid "$child_pid" "$(identity_proc_starttime "$child_pid")" \
      "$(identity_proc_exe "$child_pid")" || true
  fi

  # Negative peers: wrong uid, wrong group, root.
  run_negative_probe "$WRONG_UID" "$WRONG_GID" "" "probe-wrong-uid" "negative-$WRONG_UID"
  run_negative_probe "$WRONG_GROUP_UID" "$WRONG_GROUP_GID" "$SHARED_GID" \
    "probe-wrong-group" "negative-$WRONG_GROUP_UID"
  run_negative_probe 0 0 "$SHARED_GID" "probe-root" "negative-0"

  # The authorized Core must still work after every refusal.
  run_fixture_client in-scope "positive-continues.jsonl" \
    || warn "post-negative fixture client exited non-zero"
  wait_for_capture "$LAB_ROOT/core/core.sqlite3" "$SERVICE_ID" 30 \
    || warn "Core did not commit post-negative rows/ACK within 30 s"
  run_api_session positive-continues || warn "post-negative API session did not fully pass"
  capture_db "positive-continues" "$LAB_ROOT/core/core.sqlite3" "$SERVICE_ID"

  # Secrets.
  collect_fixture_logs || warn "could not copy fixture logs into evidence"
  capture_secret_scan "$LAB_PASSWORD" "$EVIDENCE_ROOT/artifacts/secrets/scan.json" \
    "$EVIDENCE_ROOT/logs" "$EVIDENCE_ROOT/artifacts" "$EVIDENCE_ROOT/preflight" \
    "$EVIDENCE_ROOT/fixture" "$LAB_ROOT/logs" || warn "secret scan reported a problem"
  capture_db_copy_scan "$EVIDENCE_ROOT" "$EVIDENCE_ROOT/artifacts/secrets/db-copies.json"
  # The password is dropped as soon as it is no longer needed.
  LAB_PASSWORD=""

  # World-access sweep over the lab and both /opt exec stages.  A failed `find`
  # is recorded, never silently treated as "no world bits".
  find "$LAB_ROOT" "$EXEC_STAGE_ROOT" "$EXEC_CLIENT_ROOT" -perm -0007 \
    2> "$EVIDENCE_ROOT/artifacts/stat/world-access.err" \
    | sort > "$EVIDENCE_ROOT/artifacts/stat/world-access.txt"
  printf '%s\n' "${PIPESTATUS[0]}" > "$EVIDENCE_ROOT/artifacts/stat/world-access.rc"

  # Source + artifact manifests.
  python3 - "$EVIDENCE_ROOT/artifacts/case.json" "$TRANSPORT" "$SERVICE_ID" \
    "$LAB_ROOT" "$TOKEN" <<'PYEOF'
import json, sys
out, transport, service, lab, token = sys.argv[1:]
with open(out, "w", encoding="utf-8") as handle:
    json.dump({"case": "distinct-uid", "transport": transport,
               "service_id": service, "lab_root": lab, "token": token},
              handle, sort_keys=True, indent=2)
    handle.write("\n")
PYEOF
  printf '%s\n' "$GIT_HEAD" > "$EVIDENCE_ROOT/artifacts/git-head.txt" \
    || die "cannot write git head"
  # Explicit full content-hash binding.  HEAD is context only; every file below
  # is hashed by content, including the product files this harness reads.
  capture_source_manifest \
    "$EVIDENCE_ROOT/artifacts/source-manifest.json" "$REPO_ROOT" "$REPO_ROOT" "$GIT_HEAD" \
    "tests/operator/guard-identity/README.md" \
    "tests/operator/guard-identity/driver.sh" \
    "tests/operator/guard-identity/uid_lib.sh" \
    "tests/operator/guard-identity/uid_config.py" \
    "tests/operator/guard-identity/uid_probe.py" \
    "tests/operator/guard-identity/uid_connect.py" \
    "tests/operator/guard-identity/uid_exec.py" \
    "tests/operator/guard-identity/uid_api.py" \
    "tests/operator/guard-identity/verify_uid.py" \
    "tests/operator/guard-identity/evidence/host-snapshot.sh" \
    "tests/operator/guard-identity/test_uid.py" \
    "tests/operator/guard-identity/test_shell.sh" \
    "apps/hydra-guard/src/security/mod.rs" \
    "apps/hydra-guard/src/config/mod.rs" \
    "crates/hydra-capture/src/spool/segments.rs" \
    "apps/hydra-core/src/infrastructure/db/mod.rs" \
    "apps/hydra-core/src/infrastructure/crypto/mod.rs" \
    "apps/hydra-core/src/infrastructure/guard_client/reconcile.rs" \
    "apps/hydra-core/src/modules/traffic/repository.rs" \
    "apps/hydra-core/src/modules/users/mod.rs" \
    "apps/hydra-core/src/modules/auth/http.rs" \
    "migrations/0028_capture_spool_state.sql" \
    "migrations/0031_capture_source.sql" \
    "contracts/hydra/guard/v1/guard.proto" \
    "deploy/systemd/hydra-guard.service" \
    "config/guard.example.toml" \
    || die "source manifest failed"
  python3 - "$EVIDENCE_ROOT/artifacts/artifact-manifest.json" \
    "$GUARD_SHA" "$CORE_SHA" "$OBJECT_SHA" "$CONFIG_SHA" "$PROBE_SHA" \
    "$GUARD_BIN" "$CORE_BIN" "$CONFIG_EXAMPLE" "$LOAD_HELPER" \
    "$IDENTITY_PAIR_MANIFEST" <<'PYEOF'
import hashlib, json, sys
(out, guard, core, obj, config, probe,
 guard_path, core_path, config_path, probe_path, pair_path) = sys.argv[1:]
def size(path):
    try:
        return __import__("os").path.getsize(path)
    except OSError:
        return 0
def sha(path):
    try:
        return hashlib.sha256(open(path, "rb").read()).hexdigest()
    except OSError:
        return None
actual = {
    "guard": {"sha256": guard, "bytes": size(guard_path), "path": guard_path},
    "core": {"sha256": core, "bytes": size(core_path), "path": core_path},
    "object": {"sha256": obj, "bytes": 182368, "source": "embedded in hydra-guard"},
    "config": {"sha256": config, "bytes": size(config_path), "path": config_path},
    "probe": {"sha256": probe, "bytes": size(probe_path), "path": probe_path},
}
approval = {"source": "reviewed constants + actual file hashes on this host"}
if pair_path:
    approval["identity_pair_manifest"] = {
        "path": pair_path,
        "sha256": sha(pair_path),
        "verified": True,
        "values": {"guard": guard, "core": core, "object": obj,
                   "config": config, "probe": probe},
    }
with open(out, "w", encoding="utf-8") as handle:
    json.dump({
        "build_performed": False,
        "pins": {"guard": guard, "core": core, "object": obj,
                 "config": config, "probe": probe},
        "actual": actual,
        "approval": approval,
    }, handle, sort_keys=True, indent=2)
    handle.write("\n")
PYEOF

  # Teardown and post-cleanup evidence are handled by finish_lab: physical
  # cleanup first, then private-namespace mount evidence, then the external
  # host capture and attestation.
  stop_core_and_guard
  finish_lab
}

stop_core_and_guard() {
  local index pid
  if [ -n "$CORE_PID" ]; then
    stop_pid "$CORE_PID" "$(identity_proc_starttime "$CORE_PID")" \
      "$(identity_proc_exe "$CORE_PID")" || warn "Core did not stop cleanly"
  fi
  if [ -n "$GUARD_PID" ]; then
    stop_pid "$GUARD_PID" "$(identity_proc_starttime "$GUARD_PID")" \
      "$(identity_proc_exe "$GUARD_PID")" || warn "Guard did not stop cleanly"
  fi
  if [ -n "$FIXTURE_PID" ]; then
    stop_pid "$FIXTURE_PID" "$(identity_proc_starttime "$FIXTURE_PID")" \
      "$(identity_proc_exe "$FIXTURE_PID")" || warn "fixture server did not stop cleanly"
  fi
  # Any remaining tracked helper.
  for ((index = ${#STARTED_PIDS[@]} - 1; index >= 0; index--)); do
    pid="${STARTED_PIDS[$index]}"
    stop_pid "$pid" "${STARTED_STARTS[$index]}" "${STARTED_EXES[$index]}" || true
  done
}

finish_lab() {
  local live_refs netns_removed=false marker_removed=false removed=false
  local mounts_ok=false after_ok=false private_clean=false
  local exec_removed=false exec_client_removed=false

  # 1. Owned physical teardown first: stop is already done, now the netns, the
  #    private probe roots and both /opt exec stages.
  delete_owned_netns || warn "netns removal reported a problem"
  if netns_all_removed; then netns_removed=true; fi
  remove_owned_probe_61003 || warn "61003 probe root removal reported a problem"
  remove_owned_exec_client || warn "61003 client exec root removal reported a problem"
  remove_owned_exec_stage || warn "exec stage removal reported a problem"
  [ ! -e "$EXEC_CLIENT_ROOT" ] && exec_client_removed=true
  [ ! -e "$EXEC_STAGE_ROOT" ] && exec_removed=true
  if [ "$KEEP_LAB" -eq 1 ]; then
    warn "lab kept by --keep-lab: $LAB_ROOT"
  else
    live_refs="$(lab_live_references)"
    if [ "$live_refs" != "0" ]; then
      warn "refusing to remove the lab: $live_refs live reference(s)"
    elif remove_owned_lab; then
      removed=true
    else
      warn "the owned lab could not be removed; preserving it"
    fi
    [ ! -e "$LAB_ROOT" ] && removed=true
    [ ! -e "$LAB_ROOT/$IDENTITY_MARKER_NAME" ] && marker_removed=true
  fi
  CLEANUP_DONE=1

  # 2. Private-namespace mount evidence, recorded inside this namespace after
  #    teardown and before the namespace exits.
  mkdir -p -- "$EVIDENCE_ROOT/artifacts/mounts" || true
  capture_private_mounts "$MOUNTS_AFTER"
  compare_private_mounts "$MOUNTS_BEFORE" "$MOUNTS_AFTER" \
    "$EVIDENCE_ROOT/artifacts/mounts/lab-compare.json" \
    "$LAB_ROOT" "$NS_SRV" "$NS_CLI" || warn "private mount comparison failed"
  if python3 - "$EVIDENCE_ROOT/artifacts/mounts/lab-compare.json" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(1)
sys.exit(0 if data.get("clean") is True else 1)
PY
  then private_clean=true; mounts_ok=true; fi

  # 3. External host capture AFTER physical teardown.  A missing capture leaves
  #    `uid_host_unchanged` NOT RUN (never a green attestation); the attestation
  #    itself refuses to be written without real facts on both sides.
  if capture_host "$EVIDENCE_ROOT/artifacts/host/after"; then
    if bash "$SCRIPT_DIR/evidence/host-snapshot.sh" compare \
        "$EVIDENCE_ROOT/artifacts/host/before" "$EVIDENCE_ROOT/artifacts/host/after" \
        "$EVIDENCE_ROOT/artifacts/host/compare.json" --lab-root "$LAB_ROOT" \
        --harness-pid "$$" \
        --harness-path "$SCRIPT_DIR/evidence/host-snapshot.sh" \
        > "$EVIDENCE_ROOT/logs/host-compare.log" 2>&1; then
      after_ok=true
    else
      warn "host comparison incomplete"
    fi
  else
    warn "host-after capture failed; uid_host_unchanged will be NOT RUN"
  fi

  # 4. Prove the owned /opt exec roots are gone after teardown.  This is the
  #    host-side residue check: only the two canonical prefixes are listed, and
  #    an unreadable /opt is a problem, never "clean".
  local residue_after="$EVIDENCE_ROOT/artifacts/exec/opt-residue-after.json"
  capture_opt_residue "$residue_after" after
  python3 - "$OPT_RESIDUE_BEFORE" "$residue_after" \
    "$EVIDENCE_ROOT/artifacts/exec/opt-residue.json" <<'PY' \
    || warn "could not combine the /opt residue evidence"
import json
import sys

before_path, after_path, out = sys.argv[1:]
def load(path):
    try:
        return json.load(open(path, encoding="utf-8"))
    except Exception:
        return {"clean": False, "entries": [], "problems": ["unreadable"]}
before = load(before_path)
after = load(after_path)
data = {
    "before": before,
    "after": after,
    "clean": (before.get("clean") is True and after.get("clean") is True
              and not after.get("entries")),
}
with open(out, "w", encoding="utf-8") as handle:
    json.dump(data, handle, sort_keys=True, indent=2)
    handle.write("\n")
PY

  # 5. State + two-phase attestation (startup was written before the lab).
  local probe_removed=false
  [ ! -e "$PROBE_61003_ROOT" ] && probe_removed=true
  write_lab_state "$removed" "$marker_removed" "$(lab_live_references)" \
    "$netns_removed" "$private_clean" "$after_ok" "$probe_removed" \
    "$exec_removed" "$exec_client_removed"
  if ! write_host_attestation "$EVIDENCE_ROOT/artifacts/host/attestation.json" \
      "$LAB_ROOT" "$EVIDENCE_ROOT"; then
    warn "host attestation was not written; uid_host_unchanged will be NOT RUN"
  fi

  # 6. Gates + bindings over the finished evidence.
  local rc=0
  python3 "$SCRIPT_DIR/verify_uid.py" gates --lab "$EVIDENCE_ROOT" \
    --transport "$TRANSPORT" \
    --status "$EVIDENCE_ROOT/status.tsv" \
    --gates-json "$EVIDENCE_ROOT/artifacts/gates.json" \
    > "$EVIDENCE_ROOT/logs/verify.log" 2>&1 || rc=$?
  say ""
  say "## gates ($TRANSPORT)"
  if [ -f "$EVIDENCE_ROOT/artifacts/gates.json" ]; then
    python3 - "$EVIDENCE_ROOT/artifacts/gates.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
for name, gate in data["gates"].items():
    print(f"  {gate['result']:<8} {name} ({gate['reason']})")
print("  diagnostics (never counted as PASS):")
for name, gate in data["diagnostics"].items():
    print(f"  {gate['result']:<8} {name} ({gate['reason']})")
PY
  fi

  local -a binding_args=(python3 "$SCRIPT_DIR/verify_uid.py" bindings
    --lab "$EVIDENCE_ROOT" --transport "$TRANSPORT"
    --status "$EVIDENCE_ROOT/status.tsv"
    --out "$EVIDENCE_ROOT/artifacts/run-bindings.json"
    --guard-sha "$GUARD_SHA" --core-sha "$CORE_SHA")
  if [ -n "$GIT_HEAD" ]; then
    binding_args+=(--git-head "$GIT_HEAD")
  fi
  "${binding_args[@]}" || warn "could not write run-bindings.json"
  return "$rc"
}

# ---------------------------------------------------------------------------
# Postflight (no lab is created; evaluates the captured evidence only).
# ---------------------------------------------------------------------------

run_postflight() {
  say ""
  say "## postflight ($TRANSPORT) — read-only re-check"
  # Do not overwrite the bound status.tsv: the case phase already wrote the
  # postflight rows and run-bindings.json hashes that exact file.
  local status="$EVIDENCE_ROOT/status.recheck.tsv"
  local gates="$EVIDENCE_ROOT/artifacts/gates.recheck.json"
  local rc=0
  python3 "$SCRIPT_DIR/verify_uid.py" gates --lab "$EVIDENCE_ROOT" \
    --transport "$TRANSPORT" --status "$status" --gates-json "$gates" \
    > "$EVIDENCE_ROOT/logs/verify-postflight.log" 2>&1 || rc=$?
  python3 - "$gates" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
for name, gate in data["gates"].items():
    print(f"  {gate['result']:<8} {name} ({gate['reason']})")
PY
  return "$rc"
}

# ---------------------------------------------------------------------------
# Main.
# ---------------------------------------------------------------------------

REPO_ROOT="$(cd -- "$SCRIPT_DIR/../../.." && pwd)"

main() {
  parse_args "$@"
  validate_phase
  validate_subnet
  validate_reviewed_pins

  # A private-mount-namespace re-exec carries the already-chosen paths and
  # token through the environment so the child never generates a second lab.
  [ -n "$LAB_ROOT" ] || LAB_ROOT="${HYDRA_GUARD_IDENTITY_LAB_ROOT:-}"
  [ -n "$EVIDENCE_ROOT" ] || EVIDENCE_ROOT="${HYDRA_GUARD_IDENTITY_EVIDENCE_ROOT:-}"
  [ -n "$TOKEN" ] || TOKEN="${HYDRA_GUARD_IDENTITY_TOKEN:-}"

  if [ -z "$LAB_ROOT" ] || [ -z "$EVIDENCE_ROOT" ]; then
    local base
    base="$(make_token)"
    if [ -z "$LAB_ROOT" ]; then
      LAB_ROOT="${IDENTITY_LAB_PREFIX}${base}"
    fi
    if [ -z "$EVIDENCE_ROOT" ]; then
      EVIDENCE_ROOT="${IDENTITY_EVIDENCE_PREFIX}${base}"
    fi
    TOKEN="$base"
  fi
  LAB_ROOT="$(realpath -m -- "$LAB_ROOT")"
  EVIDENCE_ROOT="$(realpath -m -- "$EVIDENCE_ROOT")"
  [ -n "$TOKEN" ] || TOKEN="$(basename -- "$LAB_ROOT" | sed 's/^.*-//')"

  if [ "$DRY_RUN" -eq 1 ]; then
    name_resources
    dry_run_plan
    exit 0
  fi

  [ "${!CONFIRM_ENV:-}" = "yes" ] || \
    die "set $CONFIRM_ENV=yes only on the authorized Team2 host"
  require_root
  require_cmd ip ss pgrep python3 getconf sha256sum timeout realpath readlink \
    awk grep sed cut find seq stat chmod install unshare setpriv ps getent

  local marker_ok=0
  if [ -f "$LAB_ROOT/$IDENTITY_MARKER_NAME" ] && \
     [ "$(cat "$LAB_ROOT/$IDENTITY_MARKER_NAME" 2>/dev/null)" = "$IDENTITY_MARKER_VALUE:$TOKEN" ]; then
    marker_ok=1
  fi
  case "$(identity_lab_root_decision "$LAB_ROOT" \
      "$([ -e "$LAB_ROOT" ] && echo 1 || echo 0)" \
      "$([ -L "$LAB_ROOT" ] && echo 1 || echo 0)" "$marker_ok")" in
    outside) die "lab root must match $IDENTITY_LAB_PATTERN (got $LAB_ROOT)" ;;
    symlink) die "lab root must not be a symlink: $LAB_ROOT" ;;
    existing-owned) die "lab root already exists: $LAB_ROOT" ;;
    unmarked) die "existing lab root is not owned by this harness: $LAB_ROOT" ;;
  esac
  case "$(identity_evidence_root_decision "$EVIDENCE_ROOT" \
      "$([ -e "$EVIDENCE_ROOT" ] && echo 1 || echo 0)" \
      "$([ -L "$EVIDENCE_ROOT" ] && echo 1 || echo 0)")" in
    outside) die "evidence root must match $IDENTITY_EVIDENCE_PATTERN (got $EVIDENCE_ROOT)" ;;
    symlink) die "evidence root must not be a symlink: $EVIDENCE_ROOT" ;;
    exists) die "evidence root already exists: $EVIDENCE_ROOT" ;;
  esac

  identity_check_confirm
  # git HEAD is optional context, not provenance.  Resolve it when the staged
  # tree has one; otherwise leave it empty and let the evidence say so.
  if [ -z "$GIT_HEAD" ] && [ -d "$REPO_ROOT/.git" ]; then
    GIT_HEAD="$(cd "$REPO_ROOT" && git rev-parse HEAD 2>/dev/null || true)"
  fi
  if [ -n "$GIT_HEAD" ] && ! printf '%s\n' "$GIT_HEAD" | grep -Eq '^[0-9a-f]{40}$'; then
    die "--git-head must be a 40-hex commit or omitted"
  fi
  identity_approved_scope_check "$APPROVED_SCOPE"

  ensure_private_mount_namespace "$@"
  name_resources
  if [ -e "$PROBE_61003_ROOT" ] || [ -L "$PROBE_61003_ROOT" ]; then
    die "61003 probe root already exists: $PROBE_61003_ROOT"
  fi
  if [ -z "$API_PORT" ]; then
    API_PORT="$(allocate_api_port)" || die "could not allocate a free loopback API port"
  fi
  api_port_valid "$API_PORT" || die "API port is not 20000..39999: '$API_PORT'"

  local rc=0
  case "$PHASE" in
    preflight)
      run_preflight || rc=$?
      remove_preflight_probe_helper || true
      trap - EXIT INT TERM
      ;;
    distinct-uid)
      # The same reviewed preflight contract, not a second copy of the checks.
      run_preflight || rc=$?
      remove_preflight_probe_helper || rc=$((rc == 0 ? 1 : rc))
      trap - EXIT INT TERM
      if [ "$rc" -ne 0 ]; then
        say "preflight: failed (rc=$rc); the distinct-uid phase will not start"
        exit "$rc"
      fi
      run_distinct_uid || rc=$?
      ;;
    postflight)
      run_postflight || rc=$?
      ;;
    all)
      run_preflight || rc=$?
      remove_preflight_probe_helper || rc=$((rc == 0 ? 1 : rc))
      trap - EXIT INT TERM
      if [ "$rc" -ne 0 ]; then
        say "preflight did not pass; the distinct-uid phase will not start"
        exit "$rc"
      fi
      run_distinct_uid || rc=$?
      ;;
  esac
  exit "$rc"
}

# ---------------------------------------------------------------------------
# Private mount namespace (so /run/netns is never the host's).
# ---------------------------------------------------------------------------

ensure_private_mount_namespace() {
  if [ "${!IDENTITY_MOUNTNS_ENV:-}" = "1" ]; then
    return 0
  fi
  if unshare --mount --propagation private true 2>/dev/null; then
    exec env "${IDENTITY_MOUNTNS_ENV}=1" \
      HYDRA_GUARD_IDENTITY_LAB_ROOT="$LAB_ROOT" \
      HYDRA_GUARD_IDENTITY_EVIDENCE_ROOT="$EVIDENCE_ROOT" \
      HYDRA_GUARD_IDENTITY_TOKEN="$TOKEN" \
      unshare --mount --propagation private -- bash "$SCRIPT_DIR/driver.sh" "$@"
  fi
  die "cannot create a private mount namespace (unshare --mount failed)"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
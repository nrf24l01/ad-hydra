#!/usr/bin/env bash
# M2 approved Unix collector runtime gate for Team2.
#
# This driver is the production procedure for the supported collector cases. It
# does not import the M1 driver's executable; it sources only the read-only M1
# lab helpers and uses its own case contract, lab prefix and evidence layout.
#
# A case that cannot be fully executed is left NOT RUN by the verifier (missing
# artifact), never marked PASS. M3 counters are deliberately outside this
# contract (Core HTTP exposes none; see README.md).

set -euo pipefail

# The stage must not accumulate __pycache__ during a run; the harness launches
# `python3` many times and bytecode caches are pure noise on a read-only stage.
export PYTHONDONTWRITEBYTECODE=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DRIVER_PATH="$SCRIPT_DIR/driver.sh"
# shellcheck source=collector_lab.sh
source "$SCRIPT_DIR/collector_lab.sh"

PHASE=""
DRY_RUN=0
KEEP_LAB=0
REMOVE_LAB=1
LAB_ROOT=""
EVIDENCE_ROOT=""
APPROVED_SCOPE=""
SUBNET="10.213.77"
GUARD_BIN=""
CORE_BIN=""
GUARD_SHA=""
CORE_SHA=""
OBJECT_SHA=""
API_PORT=""
USER_NAME="labuser"
TOKEN=""
LAB_UID=0
GUARD_UID=0
TRANSIENT_UID=""
TRANSIENT_GID=""
CASE_STARTED=0
COLLECTOR_FINALIZED=0
CURRENT_CASE=""
COLLECTOR_PID=""
COLLECTOR_STATS_SNAPSHOT=0
FIXTURE_PID=""
GUARD_PID=""
CORE_PID=""
API_BASE=""
ORIGIN=""
ACTOR_ID=""
RELOGIN_PASSWORD=""
MIRROR_API="$SCRIPT_DIR/../guard-mirror/mirror_api.py"
COLLECTOR_API="$SCRIPT_DIR/collector_api.py"

usage() {
  cat <<'EOF'
Usage: driver.sh --phase <preflight|collector-off|collector-on-tcp|collector-on-udp|collector-peer-uid-mismatch|collector-negatives|all>
                 --lab-root <fresh /root/hydra-mirror-collector-...>
                 [--approved-scope <private scope file>]
                 [--guard-bin <path> --guard-sha256 <hex>]
                 [--core-bin <path> --core-sha256 <hex>]
                 [--object-sha256 <hex>]
                 [--subnet 10.213.77] [--guard-uid 0] [--user labuser]
                 [--keep-lab|--remove-lab] [--dry-run]
EOF
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --phase) PHASE="${2:-}"; shift 2 ;;
      --lab-root) LAB_ROOT="${2:-}"; shift 2 ;;
      --approved-scope) APPROVED_SCOPE="${2:-}"; shift 2 ;;
      --guard-bin) GUARD_BIN="${2:-}"; shift 2 ;;
      --guard-sha256) GUARD_SHA="${2:-}"; shift 2 ;;
      --core-bin) CORE_BIN="${2:-}"; shift 2 ;;
      --core-sha256) CORE_SHA="${2:-}"; shift 2 ;;
      --object-sha256) OBJECT_SHA="${2:-}"; shift 2 ;;
      --subnet) SUBNET="${2:-}"; shift 2 ;;
      --guard-uid) GUARD_UID="${2:-}"; shift 2 ;;
      --user) USER_NAME="${2:-}"; shift 2 ;;
      --api-port) API_PORT="${2:-}"; shift 2 ;;
      --keep-lab) KEEP_LAB=1; REMOVE_LAB=0; shift ;;
      --remove-lab) REMOVE_LAB=1; KEEP_LAB=0; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown argument: $1" ;;
    esac
  done
  [ -n "$PHASE" ] || die "--phase is required"
  case "$PHASE" in
    preflight|collector-off|collector-on-tcp|collector-on-udp|collector-peer-uid-mismatch|collector-negatives|all) ;;
    *) die "unsupported phase: $PHASE" ;;
  esac
  if [ -z "$LAB_ROOT" ]; then
    LAB_ROOT="/root/hydra-mirror-collector-$(date -u +%Y%m%dT%H%M%SZ)-$(printf '%08x' $((RANDOM * RANDOM)))"
  fi
  TOKEN="$(printf '%s' "$LAB_ROOT" | sed -E 's/.*-([0-9a-f]{8})$/\1/')"
  case "$TOKEN" in
    [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
    *) die "lab root must end in an 8-hex token: $LAB_ROOT" ;;
  esac
  decision="$(collector_lab_root_decision "$LAB_ROOT" 0 0)"
  [ "$decision" = "ok" ] || die "lab root must be a fresh path under $COLLECTOR_LAB_PREFIX ($decision): $LAB_ROOT"
  # This lab starts Guard as the invoking (root) uid; a non-zero --guard-uid
  # would make the fixture reject Guard's own peer uid (a false negative).
  [ "$GUARD_UID" = "0" ] || die "--guard-uid must be 0 in this same-uid lab (got $GUARD_UID)"
  EVIDENCE_ROOT="${COLLECTOR_EVIDENCE_PREFIX}${LAB_ROOT##*/}"
  BASE_LAB_ROOT="$LAB_ROOT"
  TRANSIENT_UID=$((60000 + 16#${TOKEN:0:4} % 1000))
  TRANSIENT_GID="$TRANSIENT_UID"
}

case_lab_suffix() {
  case "$1" in
    collector-off) printf 'off\n' ;;
    collector-on-tcp) printf 'tcp\n' ;;
    collector-on-udp) printf 'udp\n' ;;
    collector-peer-uid-mismatch) printf 'uid\n' ;;
    collector-negatives) printf 'neg\n' ;;
    *) return 1 ;;
  esac
}
case_lab_root() { printf '%s-%s\n' "$BASE_LAB_ROOT" "$(case_lab_suffix "$1")"; }
case_evidence_root() { printf '%s%s\n' "$COLLECTOR_EVIDENCE_PREFIX" "${1##*/}"; }

validate_pins() {
  local expected_guard expected_core expected_object actual
  expected_guard="$(collector_pin guard)"
  expected_core="$(collector_pin core)"
  expected_object="$(collector_pin object)"
  if [ -n "$GUARD_SHA" ] && [ "$GUARD_SHA" != "$expected_guard" ]; then
    die "guard sha is not the reviewed pin"
  fi
  if [ -n "$CORE_SHA" ] && [ "$CORE_SHA" != "$expected_core" ]; then
    die "core sha is not the reviewed pin"
  fi
  if [ -n "$OBJECT_SHA" ] && [ "$OBJECT_SHA" != "$expected_object" ]; then
    die "object sha is not the reviewed pin"
  fi
  OBJECT_SHA="$expected_object"
  if [ -n "$GUARD_BIN" ]; then
    actual="$(collector_binary_pin_check "$GUARD_BIN" "$expected_guard")" || exit 2
    GUARD_SHA="$actual"
  else
    GUARD_SHA="$expected_guard"
  fi
  if [ -n "$CORE_BIN" ]; then
    actual="$(collector_binary_pin_check "$CORE_BIN" "$expected_core")" || exit 2
    CORE_SHA="$actual"
  else
    CORE_SHA="$expected_core"
  fi
}

plan_case() {
  local case="$1" lab_root="$2" service port transport collector expected_uid socket_path operations evidence
  read -r service port transport <<EOF
$(python3 - "$SCRIPT_DIR/collector_config.py" "$case" <<'PY'
import importlib.util, sys
spec=importlib.util.spec_from_file_location("cc", sys.argv[1]); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); s=m.case_spec(sys.argv[2]); print(s["service"], s["port"], s["transport"])
PY
)
EOF
  collector="$( [ "$case" = "collector-off" ] && echo no || echo yes )"
  expected_uid="$GUARD_UID"
  socket_path="$lab_root/collector.sock"
  evidence="$(case_evidence_root "$lab_root")"
  operations="$evidence/core/operations.json"
  printf 'case=%s service=%s port=%s transport=%s mirror=%s collector=%s collector_id=%s expected_uid=%s socket=%s operations=%s lab=%s evidence=%s\n' \
    "$case" "$service" "$port" "$transport" \
    "$( [ "$case" = "collector-off" ] && echo disabled || echo enabled )" \
    "$collector" "$COLLECTOR_ID" "$expected_uid" "$socket_path" "$operations" \
    "$lab_root" "$evidence"
}

print_plan() {
  local case
  printf 'driver: %s\n' "$DRIVER_PATH"
  printf 'phase:  %s\n' "$PHASE"
  printf 'lab:    %s\n' "$LAB_ROOT"
  printf 'evidence: %s\n' "$EVIDENCE_ROOT"
  printf 'pins: guard=%s core=%s object=%s\n' "$GUARD_SHA" "$CORE_SHA" "$OBJECT_SHA"
  printf 'bounds: MemoryMax=2G MemorySwapMax=0 CPUQuota=200%%\n'
  printf 'subnet: %s.0/30 (free-/30 check runs at real preflight)\n' "$SUBNET"
  printf 'collector: Unix socket only; expected_uid=%s; transient uid=%s\n' \
    "$GUARD_UID" "$TRANSIENT_UID"
  printf 'M3 counters: NOT RUN (Core HTTP exposes no mirror counters)\n'
  if [ "$PHASE" = "preflight" ]; then
    printf 'cases: preflight only\n'
  else
    printf 'cases:\n'
    while IFS= read -r case; do
      printf '  '
      plan_case "$case" "$(case_lab_root "$case")"
    done < <(collector_case_sequence "$PHASE")
  fi
  printf 'acceptance: python3 %s/collector_acceptance.py --phase collector --require-bindings --bindings <each>/artifacts/run-bindings.json <each>/status.tsv\n' "$SCRIPT_DIR"
}

# ---------------------------------------------------------------------------
# Lab lifecycle.
# ---------------------------------------------------------------------------

create_roots() {
  local decision
  decision="$(collector_lab_root_decision "$LAB_ROOT" "$( [ -e "$LAB_ROOT" ] && echo 1 || echo 0 )" "$( [ -L "$LAB_ROOT" ] && echo 1 || echo 0 )")"
  [ "$decision" = "ok" ] || die "refusing lab root ($decision): $LAB_ROOT"
  decision="$(collector_evidence_root_decision "$EVIDENCE_ROOT" "$( [ -e "$EVIDENCE_ROOT" ] && echo 1 || echo 0 )" "$( [ -L "$EVIDENCE_ROOT" ] && echo 1 || echo 0 )")"
  [ "$decision" = "ok" ] || die "refusing evidence root ($decision): $EVIDENCE_ROOT"
  collector_create_roots "$LAB_ROOT" "$EVIDENCE_ROOT" \
    || die "cannot create the owned lab/evidence tree (including $LAB_ROOT/run)"
  ARTIFACTS_DIR="$EVIDENCE_ROOT/artifacts"
  collector_marker_write
}

baseline_dir() { printf '%s/preflight/baseline\n' "$EVIDENCE_ROOT"; }
postflight_dir() { printf '%s/preflight/postflight\n' "$EVIDENCE_ROOT"; }

check_route_conflict() {
  local subnet="$1"
  if ip route show 2>/dev/null | grep -Fq "${subnet}.0/30"; then return 1; fi
  if ip -o -4 addr show 2>/dev/null | awk '{print $4}' | grep -Fq "${subnet}."; then return 1; fi
  return 0
}

setup_netns() {
  NS_SRV="hmc-srv-${TOKEN}"
  NS_CLI="hmc-cli-${TOKEN}"
  VETH_SRV="hmcv${TOKEN:0:4}"
  VETH_CLI="hmcc${TOKEN:0:4}"
  capture_netns_baseline
  if [ -e "/run/netns/$NS_SRV" ] || [ -e "/run/netns/$NS_CLI" ]; then
    die "netns name already exists"
  fi
  ip netns add "$NS_SRV"
  track_netns "$NS_SRV"
  if [ "$NETNS_BASELINE_PRESENT" = "1" ]; then
    NETNS_CREATED_MOUNT_ID="$NETNS_BASELINE_MOUNT_ID"
    NETNS_CREATED_FSTYPE="$NETNS_BASELINE_FSTYPE"
  else
    NETNS_CREATED_MOUNT_ID="$(netns_mount_id)"
    NETNS_CREATED_FSTYPE="$(netns_mount_fstype)"
  fi
  ip netns add "$NS_CLI"
  track_netns "$NS_CLI"
  ip link add "$VETH_SRV" type veth peer name "$VETH_CLI"
  ip link set "$VETH_SRV" netns "$NS_SRV"
  ip link set "$VETH_CLI" netns "$NS_CLI"
  ip -n "$NS_SRV" addr add "${SUBNET}.1/30" dev "$VETH_SRV"
  ip -n "$NS_CLI" addr add "${SUBNET}.2/30" dev "$VETH_CLI"
  ip -n "$NS_SRV" link set lo up
  ip -n "$NS_CLI" link set lo up
  ip -n "$NS_SRV" link set "$VETH_SRV" up
  ip -n "$NS_CLI" link set "$VETH_CLI" up
}

STARTED_PID=""
collector_start_in_netns() {
  local ns="$1" pidfile="$2" outlog="$3"
  shift 3
  ip netns exec "$ns" sh -c 'echo $$ > "$0"; exec "$@"' "$pidfile" "$@" > "$outlog" 2>&1 &
  local launcher=$!
  track_pid "$launcher"
  wait_for_file "$pidfile" 10 || return 1
  STARTED_PID="$(cat "$pidfile")"
  track_pid "$STARTED_PID"
  return 0
}

start_fixture_server() {
  collector_start_in_netns "$NS_SRV" "$LAB_ROOT/fixture/server.pid" \
    "$EVIDENCE_ROOT/logs/fixture-server.log" \
    python3 "$SCRIPT_DIR/$COLLECTOR_FIXTURE_SCRIPT_REL" server \
      --bind "${SUBNET}.1" --tcp-port 21080 --udp-port 21090 \
      --extra-udp-port "$COLLECTOR_OUT_OF_SCOPE_PORT" \
      --log "$EVIDENCE_ROOT/fixture/server.jsonl" \
      --ready "$LAB_ROOT/fixture/ready" --max-seconds 900 \
    || die "fixture server launcher failed"
  FIXTURE_PID="$STARTED_PID"
  wait_for_file "$LAB_ROOT/fixture/ready" 10 || die "fixture server did not become ready"
  refresh_exe "$FIXTURE_PID"
}

start_guard() {
  collector_start_in_netns "$NS_SRV" "$LAB_ROOT/run/guard.pid" \
    "$EVIDENCE_ROOT/logs/guard.log" \
    "$GUARD_BIN" --config "$EVIDENCE_ROOT/guard/guard.toml" \
    || die "Guard launcher failed"
  GUARD_PID="$STARTED_PID"
  wait_for_socket "$LAB_ROOT/run/guard.sock" 15 || die "Guard socket did not appear"
  refresh_exe "$GUARD_PID"
  # Measured identity from /proc: uid, start time and executable. No `id -u` on
  # a numeric PID (that treats it as a user name) and no `|| echo 0` fallback.
  local guard_uid guard_start guard_exe guard_ns
  guard_uid="$(collector_proc_uid "$GUARD_PID")" \
    || die "cannot read Guard effective uid from /proc/$GUARD_PID/status"
  guard_start="$(proc_starttime "$GUARD_PID" 2>/dev/null)" || guard_start=""
  [ -n "$guard_start" ] && [ "$guard_start" != "unknown" ] \
    || die "cannot read Guard start time for pid $GUARD_PID"
  guard_exe="$(proc_exe "$GUARD_PID")"
  [ -n "$guard_exe" ] || die "cannot read Guard executable for pid $GUARD_PID"
  guard_ns="$(readlink "/proc/$GUARD_PID/ns/net" 2>/dev/null || true)"
  [ -n "$guard_ns" ] || die "cannot read Guard network namespace for pid $GUARD_PID"
  [ "$(collector_peer_uid_decision "$GUARD_UID" "$guard_uid")" = "accept" ] \
    || die "Guard uid $guard_uid does not match the approved expected uid $GUARD_UID"
  if [ -n "${ARTIFACTS_DIR:-}" ] && [ -d "${ARTIFACTS_DIR:-}" ]; then
    python3 - "$ARTIFACTS_DIR/guard-process-identity.json" "$GUARD_PID" "$guard_uid" \
      "$guard_start" "$guard_exe" "$guard_ns" "$GUARD_UID" <<'PY'
import json, sys
out, pid, uid, start, exe, netns, expected = sys.argv[1:]
payload = {
    "schema": "guard-mirror-collector-guard-process-identity-v1",
    "source": "proc-status-stat-exe-netns",
    "pid": int(pid),
    "uid": int(uid),
    "start": start,
    "exe": exe,
    "netns": netns,
    "expected_uid": int(expected),
    "uid_matches_expected": int(uid) == int(expected),
}
with open(out, "w", encoding="utf-8") as handle:
    handle.write(json.dumps(payload, sort_keys=True, indent=2) + "\n")
PY
  fi
}

start_core() {
  local operations=""
  [ -f "$EVIDENCE_ROOT/core/operations.json" ] && operations="$EVIDENCE_ROOT/core/operations.json"
  api_port_valid "$API_PORT" || die "API_PORT is not a valid 20000..39999 port"
  local -a argv=()
  mapfile -d '' -t argv < <(collector_core_serve_argv "$CORE_BIN" \
    "$LAB_ROOT/run/guard-plane.sock" "$LAB_ROOT/run/guard.sock" \
    "$LAB_ROOT/core/core.sqlite3" "$LAB_ROOT/core/jwt.pem" \
    "$EVIDENCE_ROOT/core/snapshot.json" "$API_PORT" "$operations") \
    || die "cannot build the Core serve argv"
  "${argv[@]}" > "$EVIDENCE_ROOT/logs/core.log" 2>&1 &
  CORE_PID=$!
  track_pid "$CORE_PID"
  local waited=0
  while [ "$waited" -lt 200 ]; do
    ss -H -ltn "sport = :$API_PORT" 2>/dev/null | grep -q . && break
    sleep 0.1
    waited=$((waited + 1))
  done
  ss -H -ltn "sport = :$API_PORT" 2>/dev/null | grep -q . \
    || die "Core did not bind 127.0.0.1:$API_PORT"
  refresh_exe "$CORE_PID"
}

render_configs() {
  local case="$1" collector_path="$2" expected_uid="$3"
  python3 "$SCRIPT_DIR/collector_config.py" render \
    --case "$case" --lab-root "$LAB_ROOT" --lab-uid "$LAB_UID" --token "$TOKEN" \
    --object-sha "$OBJECT_SHA" --veth "$VETH_SRV" --subnet "$SUBNET" \
    --collector-path "$collector_path" --expected-uid "$expected_uid" \
    --guard-out "$EVIDENCE_ROOT/guard/guard.toml" \
    --core-out "$EVIDENCE_ROOT/core/snapshot.json" \
    --operations-out "$EVIDENCE_ROOT/core/operations.json" \
    > "$EVIDENCE_ROOT/logs/render.log" 2>&1 || die "config render failed"
  if [ ! -s "$EVIDENCE_ROOT/core/operations.json" ]; then
    rm -f -- "$EVIDENCE_ROOT/core/operations.json"
  fi
}

check_configs() {
  local case="$1" collector_path="$2" expected_uid="$3"
  local operations=""
  [ -f "$EVIDENCE_ROOT/core/operations.json" ] && operations="$EVIDENCE_ROOT/core/operations.json"
  python3 "$SCRIPT_DIR/collector_config.py" check \
    --case "$case" --guard "$EVIDENCE_ROOT/guard/guard.toml" \
    --core "$EVIDENCE_ROOT/core/snapshot.json" \
    --operations "$operations" --collector-path "$collector_path" \
    --expected-uid "$expected_uid" \
    > "$ARTIFACTS_DIR/guard-config-check.json" 2> "$EVIDENCE_ROOT/logs/config-check.log" \
    || die "collector_config.py check failed"
  if "$GUARD_BIN" --config "$EVIDENCE_ROOT/guard/guard.toml" --check \
      > "$EVIDENCE_ROOT/logs/guard-check.log" 2>&1; then
    printf '0\n' > "$ARTIFACTS_DIR/guard-check.rc"
  else
    printf '%s\n' "$?" > "$ARTIFACTS_DIR/guard-check.rc"
    die "hydra-guard --check failed"
  fi
  if [ -n "$operations" ]; then
    python3 "$SCRIPT_DIR/collector_config.py" check-operations --operations "$operations" \
      --collector-path "$collector_path" --expected-uid "$expected_uid" \
      > "$ARTIFACTS_DIR/operations-check.json" 2> "$EVIDENCE_ROOT/logs/operations-check.log" \
      || die "operations allowlist check failed"
  else
    printf '{"present": false}\n' > "$ARTIFACTS_DIR/operations-check.json"
  fi
}

# ---------------------------------------------------------------------------
# Core API.
# ---------------------------------------------------------------------------

api_login() {
  local password="$RELOGIN_PASSWORD"
  [ -n "$password" ] || die "no lab password was bootstrapped"
  printf '%s\n' "$password" | python3 "$MIRROR_API" login \
    --base "$API_BASE" --origin "$ORIGIN" --user "$USER_NAME" \
    --token-out "$EVIDENCE_ROOT/token.json" > "$EVIDENCE_ROOT/logs/login.log" 2>&1 \
    || die "Core login failed"
  python3 "$MIRROR_API" me --base "$API_BASE" --origin "$ORIGIN" \
    --token-file "$EVIDENCE_ROOT/token.json" --out "$ARTIFACTS_DIR/actor.json" \
    > "$EVIDENCE_ROOT/logs/me.log" 2>&1 || die "GET /auth/me failed"
  ACTOR_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' \
    "$ARTIFACTS_DIR/actor.json")"
}

bootstrap_user() {
  [ -n "$RELOGIN_PASSWORD" ] || \
    RELOGIN_PASSWORD="$(head -c 32 /dev/urandom | base64 | tr -d '\n')"
  printf '%s\n' "$RELOGIN_PASSWORD" | python3 "$SCRIPT_DIR/$COLLECTOR_BOOTSTRAP_SCRIPT_REL" \
    --core "$CORE_BIN" --database "$LAB_ROOT/core/core.sqlite3" \
    --key "$LAB_ROOT/core/jwt.pem" --username "$USER_NAME" \
    > "$EVIDENCE_ROOT/logs/bootstrap.log" 2>&1 || die "bootstrap user failed"
}

api_status() { collector_api_with_reauth python3 "$MIRROR_API" status --base "$API_BASE" --origin "$ORIGIN" \
  --token-file "$EVIDENCE_ROOT/token.json" --out "$1"; }
api_guard_status() { collector_api_with_reauth python3 "$MIRROR_API" guard-status --base "$API_BASE" --origin "$ORIGIN" \
  --token-file "$EVIDENCE_ROOT/token.json" --out "$1"; }
api_wait_guard_connected() {
  local out="$1" waited=0
  while [ "$waited" -lt 200 ]; do
    if api_guard_status "$out" && python3 -c \
        'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("connected") is True else 1)' \
        "$out"; then
      return 0
    fi
    sleep 0.1
    waited=$((waited + 1))
  done
  return 1
}

# The expected instance id is read from the rendered Guard TOML (the reviewed
# operator pin), never invented in the shell.
collector_toml_instance_id() {
  python3 - "$1" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as handle:
    data = tomllib.load(handle)
print(data.get("instance_id", ""))
PY
}

# Persist the approved capture identity metadata: the instance id observed in the
# typed `/system/guard` response, cross-checked against the TOML pin. The M1
# process-identity JSON (`guard-identity.json`) stays process-only.
collector_write_observed_identity() {
  local status="$1" toml="$2" out="$3" expected observed
  expected="$(collector_toml_instance_id "$toml")"
  observed="$(python3 -c 'import json,sys; print((json.load(open(sys.argv[1])).get("guard") or {}).get("instance_id",""))' "$status")"
  python3 - "$out" "$observed" "$expected" <<'PY'
import json, sys, time
out, observed, expected = sys.argv[1:]
payload = {
    "schema": "guard-mirror-collector-observed-identity-v1",
    "source": "system_guard_typed_response",
    "observed_instance_id": observed,
    "expected_instance_id": expected,
    "captured_at_ms": int(time.time() * 1000),
}
with open(out, "w", encoding="utf-8") as handle:
    handle.write(json.dumps(payload, sort_keys=True, indent=2) + "\n")
PY
}

# Turn the real lstat/pgrep observation into the evidence artifact the gates
# require. `source` is a fixed provenance marker so a driver-authored literal
# cannot be mistaken for an observation.
collector_write_socket_observation() {
  local path="$1" out="$2" collector_pid="${3:-}"
  local obs alive=false refs_json lab_count
  obs="$(collector_socket_observe "$path")"
  if [ -n "$collector_pid" ] && pid_alive "$collector_pid"; then alive=true; fi
  # Collector-specific live refs (never the lab-wide Core/fixture count).
  refs_json="$(collector_fixture_live_refs "$path")"
  # Diagnostic only: how many processes name the lab (Core/Guard/fixture). This
  # is NOT used to claim "no lab process"; it exists so a reviewer can see why a
  # lab-wide count would be non-zero.
  if [ -n "${LAB_ROOT:-}" ]; then
    lab_count="$(pgrep -f -- "$LAB_ROOT/" 2>/dev/null | grep -vx -- "$$" | wc -l)"
  else
    lab_count=0
  fi
  python3 - "$out" "$obs" "$alive" "$refs_json" "$lab_count" <<'PY'
import json, sys, time
out, obs, alive, refs_json, lab_count = sys.argv[1:]
refs = json.loads(refs_json)
data = {
    "schema": "guard-mirror-collector-socket-observe-v1",
    "source": "lstat+pgrep",
    "collector_pid_alive": alive == "true",
    "collector_live_refs": refs.get("count"),
    "collector_live_refs_error": refs.get("error"),
    "collector_live_refs_pids": refs.get("pids"),
    "lab_process_count": int(lab_count),
    "observed_at_ms": int(time.time() * 1000),
}
for line in obs.splitlines():
    key, _, value = line.partition("=")
    if key in ("parent_is_dir", "parent_is_symlink", "socket_exists", "socket_is_symlink"):
        data[key] = value == "1"
    elif key in ("path", "parent", "parent_mode", "socket_mode"):
        data[key] = value
with open(out, "w", encoding="utf-8") as handle:
    handle.write(json.dumps(data, sort_keys=True, indent=2) + "\n")
PY
}

# Apply the real path/mode decision to the observation artifact. This is the
# runtime use of `collector_socket_path_decision`, so the helper is not dead code.
collector_assert_socket_safe() {
  local observation="$1" path parent_mode socket_mode parent_is_dir parent_is_symlink
  local socket_is_symlink verdict
  read -r path parent_mode socket_mode parent_is_dir parent_is_symlink socket_is_symlink \
    < <(python3 - "$observation" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))

def flag(value):
    return "1" if value is True else "0"

print(
    data.get("path", ""),
    data.get("parent_mode", "000"),
    data.get("socket_mode", "000"),
    flag(data.get("parent_is_dir")),
    flag(data.get("parent_is_symlink")),
    flag(data.get("socket_is_symlink")),
)
PY
)
  verdict="$(collector_socket_path_decision "$path" "$parent_mode" "$socket_mode" \
    "$parent_is_dir" "$parent_is_symlink" "$socket_is_symlink")"
  [ "$verdict" = "ok" ] || die "collector socket safety check failed: $verdict ($path)"
}

# Refuse a transient numeric uid/gid that already exists or is in use. The
# caller derives one deterministic value and stops if it is taken (no fallback).
collector_require_transient_uid() {
  local out="$1" verdict
  verdict="$(collector_transient_uid_available "$TRANSIENT_UID" "$TRANSIENT_GID")"
  printf '{"uid":%s,"gid":%s,"verdict":"%s","source":"getent+pgrep"}\n' \
    "$TRANSIENT_UID" "$TRANSIENT_GID" "$verdict" > "$out"
  [ "$verdict" = "ok" ] || die "transient uid/gid $TRANSIENT_UID/$TRANSIENT_GID is not free ($verdict)"
}

# Bounded poll for the post-connect peercred fixture to record a connection.
# Resets the sink by toggling the policy off then on (a new sink has
# next_attempt=0), then generates short traffic bursts until the fixture reports
# at least one connection or the deadline passes. No fixed sleep.
collector_peercred_attempt() {
  local transport="$1" deadline_seconds="${2:-12}" started elapsed stats_file
  stats_file="$ARTIFACTS_DIR/collector-mismatch-peercred-stats.json"
  started="$(date +%s)"
  while :; do
    run_client "$transport" in-scope "$EVIDENCE_ROOT/fixture/client-mismatch-peercred.jsonl"
    # Same measured-freshness helper as every other snapshot: a stale read of a
    # previous document can never satisfy this poll.
    if collector_request_fresh_stats "$stats_file" "$COLLECTOR_PID" >/dev/null 2>&1 \
       && python3 -c \
        'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if int(d.get("connections",0))>=1 else 1)' \
        "$stats_file" 2>/dev/null; then
      return 0
    fi
    elapsed=$(( $(date +%s) - started ))
    if [ "$elapsed" -ge "$deadline_seconds" ]; then
      return 1
    fi
  done
}
api_wait_applied() { collector_api_with_reauth python3 "$MIRROR_API" wait-applied --base "$API_BASE" --origin "$ORIGIN" \
  --token-file "$EVIDENCE_ROOT/token.json" --timeout 15 --out "$1"; }
api_wait_ready() { collector_api_with_reauth python3 "$MIRROR_API" wait-mirror-ready --base "$API_BASE" --origin "$ORIGIN" \
  --token-file "$EVIDENCE_ROOT/token.json" --expect-enabled --expect-revision "$2" \
  --expect-instance-id "guard-collector-$TOKEN" --timeout 20 --interval 0.25 --out "$1"; }
api_toggle() { collector_api_with_reauth python3 "$MIRROR_API" toggle --base "$API_BASE" --origin "$ORIGIN" \
  --token-file "$EVIDENCE_ROOT/token.json" --policy-id "$1" --expected-revision "$2" \
  --enabled --out "$3"; }
api_toggle_off() { collector_api_with_reauth python3 "$MIRROR_API" toggle --base "$API_BASE" --origin "$ORIGIN" \
  --token-file "$EVIDENCE_ROOT/token.json" --policy-id "$1" --expected-revision "$2" \
  --out "$3"; }
api_audit() { python3 "$COLLECTOR_API" audit --db "$LAB_ROOT/core/core.sqlite3" \
  --actor-id "$ACTOR_ID" --out "$1"; }
policy_revision() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["desired_revision"])' "$1"; }

collector_relogin_lab_user() {
  [ -n "${RELOGIN_PASSWORD:-}" ] || { warn "no in-memory lab password for re-login"; return 1; }
  local before="${ACTOR_ID:-}" after=""
  if ! printf '%s\n' "$RELOGIN_PASSWORD" | python3 "$MIRROR_API" login \
      --base "$API_BASE" --origin "$ORIGIN" --user "$USER_NAME" \
      --token-out "$EVIDENCE_ROOT/token.json" \
      > "$EVIDENCE_ROOT/logs/relogin.log" 2>&1; then
    return 1
  fi
  if python3 "$MIRROR_API" me --base "$API_BASE" --origin "$ORIGIN" \
      --token-file "$EVIDENCE_ROOT/token.json" \
      --out "$ARTIFACTS_DIR/actor.json" > "$EVIDENCE_ROOT/logs/me.log" 2>&1; then
    after="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("id",""))' \
      "$ARTIFACTS_DIR/actor.json" 2>/dev/null)"
  fi
  if [ -z "$after" ]; then return 1; fi
  if [ -n "$before" ] && [ "$before" != "$after" ]; then
    warn "the JWT subject changed across re-login; failing closed"
    return 1
  fi
  ACTOR_ID="$after"
  return 0
}

collector_api_with_reauth() {
  local rc=0
  "$@" || rc=$?
  case "$(api_retry_decision "$rc" 0)" in
    ok) return 0 ;;
    retry)
      collector_relogin_lab_user || return 1
      rc=0
      "$@" || rc=$?
      case "$(api_retry_decision "$rc" 1)" in
        ok) return 0 ;;
        *) return "$rc" ;;
      esac
      ;;
    *) return "$rc" ;;
  esac
}

# ---------------------------------------------------------------------------
# Traffic / collector.
# ---------------------------------------------------------------------------

run_client() {
  local transport="$1" scope="$2" log="$3"
  ip netns exec "$NS_CLI" timeout 60s python3 "$SCRIPT_DIR/$COLLECTOR_FIXTURE_SCRIPT_REL" client \
    --connect "${SUBNET}.1" --bind-client "${SUBNET}.2" \
    --tcp-port 21080 --udp-port 21090 \
    --scope "$scope" --transport "$transport" \
    --out-of-scope-port "$COLLECTOR_OUT_OF_SCOPE_PORT" \
    --log "$log" --max-seconds 30 \
    > "$EVIDENCE_ROOT/logs/client-$(basename "$log" .jsonl).log" 2>&1
}

collector_socket_path() { printf '%s\n' "$LAB_ROOT/collector.sock"; }

start_collector() {
  local stats="$1" mode="$2"
  local socket_path; socket_path="$(collector_socket_path)"
  rm -f -- "$socket_path" "$LAB_ROOT/collector.ready"
  local -a args=(
    python3 "$SCRIPT_DIR/collector_fixture.py"
    --socket "$socket_path"
    --expected-peer-uid "$GUARD_UID"
    --parent-owner-uid 0
    --ready "$LAB_ROOT/collector.ready"
    --max-seconds 300
    --max-connections 4
    --max-bytes 8388608
    --max-records 4096
  )
  case "$mode" in
    normal) args+=(--stats "$ARTIFACTS_DIR/$stats" --capture "$ARTIFACTS_DIR/collector-stream.bin") ;;
    slow) args+=(--stats "$ARTIFACTS_DIR/$stats" --read-delay-ms 250) ;;
    sentinel) args+=(--stats "$ARTIFACTS_DIR/$stats" --sentinel "NOT-A-SERVICE-ANSWER" --sentinel-delay-ms 50) ;;
    owner-mismatch) args+=(--stats "$ARTIFACTS_DIR/$stats" --socket-owner-uid "$TRANSIENT_UID") ;;
    peercred-mismatch) args+=(--stats "$ARTIFACTS_DIR/$stats" --drop-to-uid "$TRANSIENT_UID" --drop-to-gid "$TRANSIENT_GID") ;;
    *) die "unknown collector mode: $mode" ;;
  esac
  "${args[@]}" > "$EVIDENCE_ROOT/logs/collector-$mode.log" 2>&1 &
  COLLECTOR_PID=$!
  track_pid "$COLLECTOR_PID"
  collector_wait_ready "$LAB_ROOT/collector.ready" 10 \
    || die "collector fixture did not become ready (no listen_uid JSON)"
  refresh_exe "$COLLECTOR_PID"
  collector_write_socket_observation "$socket_path" \
    "$ARTIFACTS_DIR/collector-socket.json" "$COLLECTOR_PID"
  collector_assert_socket_safe "$ARTIFACTS_DIR/collector-socket.json"
}

# The stats path is opened **once** by the fixture as root before the privilege
# drop and every snapshot is written through that inherited descriptor. The
# driver must therefore never unlink, rename or replace the path: doing so
# orphans the inode the fixture still holds and the file never reappears.
#
# Freshness is measured, not assumed:
#   * the pre-request state (same inode/device, size, mtime_ns, current
#     generation) is recorded;
#   * the fixture is asked for a snapshot;
#   * the helper waits for the same inode to hold **complete** JSON whose
#     `stats_snapshot_generation` is strictly greater than the measured one and
#     whose `stats_observed_ns` is at or after the request clock.
# Size and mtime are diagnostics and a swap guard; the generation decides, so a
# same-length payload or a coarse mtime cannot produce a stale read.
COLLECTOR_STATS_TIMEOUT_SECONDS="${COLLECTOR_STATS_TIMEOUT_SECONDS:-8}"
COLLECTOR_STATS_INTERVAL_SECONDS="${COLLECTOR_STATS_INTERVAL_SECONDS:-0.1}"

collector_stats_before() {
  python3 "$SCRIPT_DIR/collector_stats.py" before --path "$1"
}

collector_stats_wait_fresh() {
  local path="$1" before="$2" timeout="$3" expect_uid="${4:-}"
  local -a argv=(python3 "$SCRIPT_DIR/collector_stats.py" wait
    --path "$path" --before "$before"
    --timeout "$timeout" --interval "$COLLECTOR_STATS_INTERVAL_SECONDS")
  if [ -n "$expect_uid" ]; then
    argv+=(--expect-process-uid "$expect_uid")
  fi
  "${argv[@]}"
}

# The single request path: measure, signal, wait for a measured-fresh snapshot.
# Returns non-zero on timeout or on any provenance failure (missing path,
# changed inode, torn JSON, unadvanced generation, wrong uid). There is no
# fallback to a previous snapshot and no synthesized zero.
collector_request_fresh_stats() {
  local path="$1" pid="$2" expect_uid="${3:-}" before
  before="$(collector_stats_before "$path")" \
    || die "cannot measure the stats path before the request: $path"
  collector_stats_signal "$pid" || die "cannot signal collector for stats"
  collector_stats_wait_fresh "$path" "$before" \
    "$COLLECTOR_STATS_TIMEOUT_SECONDS" "$expect_uid"
}

# Overridable seam for the pure suite: the default is the identity-checked
# SIGUSR1 to the owned fixture.
collector_stats_signal() {
  signal_pid_checked "$1" USR1
}

snapshot_collector_stats() {
  local out="$1" name
  [ -n "$COLLECTOR_PID" ] || die "no collector pid for stats snapshot"
  name="$(basename -- "$out" .json)"
  if [ -n "${EVIDENCE_ROOT:-}" ] && [ -d "${EVIDENCE_ROOT}/logs" ]; then
    collector_request_fresh_stats "$out" "$COLLECTOR_PID" \
      > "${EVIDENCE_ROOT}/logs/stats-${name}.freshness.json" 2>&1 \
      || die "collector stats snapshot was not fresh: $out"
  else
    collector_request_fresh_stats "$out" "$COLLECTOR_PID" \
      || die "collector stats snapshot was not fresh: $out"
  fi
}

stop_collector() {
  local mode="$1"
  [ -n "$COLLECTOR_PID" ] || return 0
  # The fixture writes its final stats to a pre-opened fd on SIGTERM, so the
  # stats file is current after the process exits; no stdout scraping.
  stop_pid "$COLLECTOR_PID" || true
  COLLECTOR_PID=""
  rm -f -- "$(collector_socket_path)"
}

# ---------------------------------------------------------------------------
# Case bodies.
# ---------------------------------------------------------------------------

begin_case() {
  local case="$1"
  CURRENT_CASE="$case"
  CASE_STARTED=0
  COLLECTOR_FINALIZED=0
  COLLECTOR_CLEANED=0
  COLLECTOR_PID=""
  FIXTURE_PID=""
  GUARD_PID=""
  CORE_PID=""
  EVIDENCE_ROOT="${COLLECTOR_EVIDENCE_PREFIX}${LAB_ROOT##*/}"
  ARTIFACTS_DIR="$EVIDENCE_ROOT/artifacts"
  create_roots
  printf '{"collector_id":"%s","expected_uid":%s,"lab_uid":%s,"socket_path":"%s"}\n' \
    "$COLLECTOR_ID" "$GUARD_UID" "$LAB_UID" "$(collector_socket_path)" \
    > "$ARTIFACTS_DIR/collector.json"
  capture_snapshot "$(baseline_dir)"
  setup_netns
  CASE_STARTED=1
  say "case: $case"
}

case_off() {
  local case="collector-off"
  local socket_path="$LAB_ROOT/collector.sock"
  begin_case "$case"
  start_fixture_server
  render_configs "$case" "$socket_path" 0
  check_configs "$case" "$socket_path" 0
  start_guard
  bootstrap_user
  start_core
  API_BASE="http://127.0.0.1:$API_PORT"; ORIGIN="https://localhost:$API_PORT"
  api_login
  run_client tcp in-scope "$EVIDENCE_ROOT/fixture/client-off-tcp.jsonl"
  run_client udp in-scope "$EVIDENCE_ROOT/fixture/client-off-udp.jsonl"
  api_status "$ARTIFACTS_DIR/status-baseline.json"
  api_wait_guard_connected "$ARTIFACTS_DIR/guard-status-off.json" \
    || die "Guard did not become connected in the off case"
  # Real observation, not a literal: lstat the socket path and pgrep the lab.
  collector_write_socket_observation "$socket_path" \
    "$ARTIFACTS_DIR/collector-socket-observe.json" ""
  finalize_case
}

case_on() {
  local case="$1" transport="$2" socket_path="$LAB_ROOT/collector.sock"
  begin_case "$case"
  start_fixture_server
  render_configs "$case" "$socket_path" "$GUARD_UID"
  check_configs "$case" "$socket_path" "$GUARD_UID"
  start_guard
  bootstrap_user
  start_core
  API_BASE="http://127.0.0.1:$API_PORT"; ORIGIN="https://localhost:$API_PORT"
  api_login
  api_status "$ARTIFACTS_DIR/status-baseline.json"
  run_client "$transport" in-scope "$EVIDENCE_ROOT/fixture/client-off.jsonl"
  collector_api_with_reauth python3 "$COLLECTOR_API" dest-create-collector --base "$API_BASE" --origin "$ORIGIN" \
    --token-file "$EVIDENCE_ROOT/token.json" --collector-id "$COLLECTOR_ID" \
    --out "$ARTIFACTS_DIR/destination.json" || die "destination create failed"
  collector_api_with_reauth python3 "$COLLECTOR_API" policy-create --base "$API_BASE" --origin "$ORIGIN" \
    --token-file "$EVIDENCE_ROOT/token.json" --service-id "$(python3 - "$SCRIPT_DIR/collector_config.py" "$case" <<'PY'
import importlib.util, sys
spec=importlib.util.spec_from_file_location("cc", sys.argv[1]); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); print(m.case_spec(sys.argv[2])["service"])
PY
)" --transport "$transport" --port "$(python3 - "$SCRIPT_DIR/collector_config.py" "$case" <<'PY'
import importlib.util, sys
spec=importlib.util.spec_from_file_location("cc", sys.argv[1]); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); print(m.case_spec(sys.argv[2])["port"])
PY
)" --destination-id "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$ARTIFACTS_DIR/destination.json")" \
    --out "$ARTIFACTS_DIR/policy-create.json" || die "policy create failed"
  api_wait_applied "$EVIDENCE_ROOT/logs/apply-disabled.json" || true
  api_status "$ARTIFACTS_DIR/status-disabled.json"
  start_collector collector-stats.json normal
  run_client "$transport" in-scope "$EVIDENCE_ROOT/fixture/client-off-policy.jsonl"
  # Observe AFTER the disabled-policy traffic so a late connect is visible.
  snapshot_collector_stats "$ARTIFACTS_DIR/collector-stats.json"
  cp -f -- "$ARTIFACTS_DIR/collector-stats.json" "$ARTIFACTS_DIR/collector-before-enable.json"
  local policy_id expected_revision
  policy_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$ARTIFACTS_DIR/policy-create.json")"
  expected_revision="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["desired_revision"])' "$ARTIFACTS_DIR/policy-create.json")"
  api_toggle "$policy_id" "$expected_revision" "$ARTIFACTS_DIR/toggle-on.json"
  api_wait_applied "$EVIDENCE_ROOT/logs/apply-on.json"
  api_wait_ready "$ARTIFACTS_DIR/status-enabled.json" "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["applied_revision"])' "$EVIDENCE_ROOT/logs/apply-on.json")"
  collector_write_observed_identity "$ARTIFACTS_DIR/status-enabled.json" \
    "$EVIDENCE_ROOT/guard/guard.toml" "$ARTIFACTS_DIR/guard-observed-identity.json"
  guard_identity_snapshot "$GUARD_PID" "$ARTIFACTS_DIR/guard-identity.json"
  run_client "$transport" in-scope "$EVIDENCE_ROOT/fixture/client-on.jsonl"
  run_client udp out-of-scope "$EVIDENCE_ROOT/fixture/client-out.jsonl"
  snapshot_collector_stats "$ARTIFACTS_DIR/collector-stats.json"
  cp -f -- "$ARTIFACTS_DIR/collector-stats.json" "$ARTIFACTS_DIR/collector-stats-before-disable.json"
  guard_identity_snapshot "$GUARD_PID" "$ARTIFACTS_DIR/guard-identity-before.json"
  expected_revision="$(policy_revision "$ARTIFACTS_DIR/toggle-on.json")"
  api_toggle_off "$policy_id" "$expected_revision" "$ARTIFACTS_DIR/toggle-off.json"
  api_wait_applied "$EVIDENCE_ROOT/logs/apply-off.json" \
    || die "disable was not ACKed within the bounded wait"
  run_client "$transport" in-scope "$EVIDENCE_ROOT/fixture/client-disabled.jsonl"
  sleep 2.5
  snapshot_collector_stats "$ARTIFACTS_DIR/collector-stats.json"
  cp -f -- "$ARTIFACTS_DIR/collector-stats.json" "$ARTIFACTS_DIR/collector-stats-after-quiet.json"
  guard_identity_snapshot "$GUARD_PID" "$ARTIFACTS_DIR/guard-identity-after.json"
  stop_collector normal
  # Resilience: slow, sentinel, unavailable. Each enable rebuilds the sink; the
  # service bytes must remain exact.
  start_collector collector-slow-stats.json slow
  expected_revision="$(policy_revision "$ARTIFACTS_DIR/toggle-off.json")"
  api_toggle "$policy_id" "$expected_revision" "$ARTIFACTS_DIR/toggle-on-slow.json"
  api_wait_applied "$EVIDENCE_ROOT/logs/apply-slow.json"
  run_client "$transport" in-scope "$EVIDENCE_ROOT/fixture/client-slow.jsonl"
  stop_collector slow
  expected_revision="$(policy_revision "$ARTIFACTS_DIR/toggle-on-slow.json")"
  api_toggle_off "$policy_id" "$expected_revision" "$ARTIFACTS_DIR/toggle-off-slow.json"
  api_wait_applied "$EVIDENCE_ROOT/logs/apply-off-slow.json" || true
  start_collector collector-sentinel-stats.json sentinel
  expected_revision="$(policy_revision "$ARTIFACTS_DIR/toggle-off-slow.json")"
  api_toggle "$policy_id" "$expected_revision" "$ARTIFACTS_DIR/toggle-on-sentinel.json"
  api_wait_applied "$EVIDENCE_ROOT/logs/apply-sentinel.json"
  run_client "$transport" in-scope "$EVIDENCE_ROOT/fixture/client-sentinel.jsonl"
  stop_collector sentinel
  expected_revision="$(policy_revision "$ARTIFACTS_DIR/toggle-on-sentinel.json")"
  api_toggle_off "$policy_id" "$expected_revision" "$ARTIFACTS_DIR/toggle-off-sentinel.json"
  api_wait_applied "$EVIDENCE_ROOT/logs/apply-off-sentinel.json" || true
  rm -f -- "$socket_path"
  expected_revision="$(policy_revision "$ARTIFACTS_DIR/toggle-off-sentinel.json")"
  api_toggle "$policy_id" "$expected_revision" "$ARTIFACTS_DIR/toggle-on-unavailable.json"
  api_wait_applied "$EVIDENCE_ROOT/logs/apply-unavailable.json"
  run_client "$transport" in-scope "$EVIDENCE_ROOT/fixture/client-unavailable.jsonl"
  collector_write_socket_observation "$socket_path" \
    "$ARTIFACTS_DIR/collector-unavailable.json" ""
  expected_revision="$(policy_revision "$ARTIFACTS_DIR/toggle-on-unavailable.json")"
  api_toggle_off "$policy_id" "$expected_revision" "$ARTIFACTS_DIR/toggle-off-unavailable.json"
  api_wait_applied "$EVIDENCE_ROOT/logs/apply-off-unavailable.json" \
    || die "the final unavailable disable was not ACKed"
  api_status "$ARTIFACTS_DIR/status-final.json"
  api_audit "$ARTIFACTS_DIR/audit.json"
  finalize_case
}

case_mismatch() {
  local case="collector-peer-uid-mismatch" transport="tcp"
  local socket_path="$LAB_ROOT/collector.sock"
  begin_case "$case"
  collector_require_transient_uid "$ARTIFACTS_DIR/transient-uid.json"
  start_fixture_server
  render_configs "$case" "$socket_path" "$GUARD_UID"
  check_configs "$case" "$socket_path" "$GUARD_UID"
  start_guard
  bootstrap_user
  start_core
  API_BASE="http://127.0.0.1:$API_PORT"; ORIGIN="https://localhost:$API_PORT"
  api_login
  collector_api_with_reauth python3 "$COLLECTOR_API" dest-create-collector --base "$API_BASE" --origin "$ORIGIN" \
    --token-file "$EVIDENCE_ROOT/token.json" --collector-id "$COLLECTOR_ID" \
    --out "$ARTIFACTS_DIR/destination.json" || die "destination create failed"
  collector_api_with_reauth python3 "$COLLECTOR_API" policy-create --base "$API_BASE" --origin "$ORIGIN" \
    --token-file "$EVIDENCE_ROOT/token.json" --service-id guard-tcp --transport tcp \
    --port 21080 --destination-id "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$ARTIFACTS_DIR/destination.json")" \
    --out "$ARTIFACTS_DIR/policy-create.json" || die "policy create failed"
  api_wait_applied "$EVIDENCE_ROOT/logs/apply-disabled.json" || true
  api_status "$ARTIFACTS_DIR/status-disabled.json"
  local policy_id expected_revision
  policy_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$ARTIFACTS_DIR/policy-create.json")"
  start_collector collector-mismatch-owner-stats.json owner-mismatch
  run_client "$transport" in-scope "$EVIDENCE_ROOT/fixture/client-off-policy.jsonl"
  snapshot_collector_stats "$ARTIFACTS_DIR/collector-mismatch-owner-stats.json"
  cp -f -- "$ARTIFACTS_DIR/collector-mismatch-owner-stats.json" "$ARTIFACTS_DIR/collector-before-enable.json"
  expected_revision="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["desired_revision"])' "$ARTIFACTS_DIR/policy-create.json")"
  api_toggle "$policy_id" "$expected_revision" "$ARTIFACTS_DIR/toggle-on.json"
  api_wait_applied "$EVIDENCE_ROOT/logs/apply-on.json"
  api_wait_ready "$ARTIFACTS_DIR/status-enabled.json" "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["applied_revision"])' "$EVIDENCE_ROOT/logs/apply-on.json")"
  collector_write_observed_identity "$ARTIFACTS_DIR/status-enabled.json" \
    "$EVIDENCE_ROOT/guard/guard.toml" "$ARTIFACTS_DIR/guard-observed-identity.json"
  guard_identity_snapshot "$GUARD_PID" "$ARTIFACTS_DIR/guard-identity.json"
  run_client "$transport" in-scope "$EVIDENCE_ROOT/fixture/client-mismatch.jsonl"
  stop_collector owner-mismatch
  # I3: reset the sink (toggle off then on) and poll for the peercred fixture to
  # record a connection, bounded by a deadline longer than the sink backoff.
  expected_revision="$(policy_revision "$ARTIFACTS_DIR/toggle-on.json")"
  api_toggle_off "$policy_id" "$expected_revision" "$ARTIFACTS_DIR/toggle-off-owner.json"
  api_wait_applied "$EVIDENCE_ROOT/logs/apply-off-owner.json" \
    || die "owner-mismatch disable was not ACKed"
  start_collector collector-mismatch-peercred-stats.json peercred-mismatch
  expected_revision="$(policy_revision "$ARTIFACTS_DIR/toggle-off-owner.json")"
  api_toggle "$policy_id" "$expected_revision" "$ARTIFACTS_DIR/toggle-on-peercred.json"
  api_wait_applied "$EVIDENCE_ROOT/logs/apply-on-peercred.json" \
    || die "peercred enable was not ACKed"
  collector_peercred_attempt "$transport" 12 \
    || die "the peercred fixture recorded no connection within the bounded poll"
  stop_collector peercred-mismatch
  expected_revision="$(policy_revision "$ARTIFACTS_DIR/toggle-on-peercred.json")"
  api_toggle_off "$policy_id" "$expected_revision" "$ARTIFACTS_DIR/toggle-off.json"
  api_wait_applied "$EVIDENCE_ROOT/logs/apply-off.json" \
    || die "final disable was not ACKed"
  api_audit "$ARTIFACTS_DIR/audit.json"
  finalize_case
}

case_negatives() {
  local case="collector-negatives"
  local socket_path="$LAB_ROOT/collector.sock"
  begin_case "$case"
  render_configs "$case" "$socket_path" "$GUARD_UID"
  check_configs "$case" "$socket_path" "$GUARD_UID"
  start_guard
  bootstrap_user
  start_core
  API_BASE="http://127.0.0.1:$API_PORT"; ORIGIN="https://localhost:$API_PORT"
  api_login
  python3 "$COLLECTOR_API" negative-unauthenticated --base "$API_BASE" --origin "$ORIGIN" \
    --out "$ARTIFACTS_DIR/negative-unauthenticated.json" \
    || die "unauthenticated probe did not return 401"
  collector_api_with_reauth python3 "$COLLECTOR_API" negative-approved --base "$API_BASE" --origin "$ORIGIN" \
    --token-file "$EVIDENCE_ROOT/token.json" --collector-id "$COLLECTOR_ID" \
    --service-id guard-tcp --transport tcp --port 21080 \
    --out "$ARTIFACTS_DIR/negative-approved.json" || die "approved negative setup failed"
  collector_api_with_reauth python3 "$COLLECTOR_API" negative-unapproved --base "$API_BASE" --origin "$ORIGIN" \
    --token-file "$EVIDENCE_ROOT/token.json" --collector-id unapproved-collector \
    --service-id guard-tcp --transport tcp --port 21080 \
    --out "$ARTIFACTS_DIR/negative-unapproved.json" \
    || die "unapproved policy was not rejected with collector_not_approved"
  api_status "$ARTIFACTS_DIR/negative-status.json"
  api_audit "$ARTIFACTS_DIR/audit.json"
  finalize_case
}

# ---------------------------------------------------------------------------
# Finalize / verification.
# ---------------------------------------------------------------------------

finalize_case() {
  local case="$CURRENT_CASE" rc=0 sanitize_rc=0
  stop_collector normal || true
  [ -n "$FIXTURE_PID" ] && stop_pid "$FIXTURE_PID" || true
  [ -n "$GUARD_PID" ] && stop_pid "$GUARD_PID" || true
  [ -n "$CORE_PID" ] && stop_pid "$CORE_PID" || true
  collector_cleanup_owned || true
  compare_baseline || true
  python3 "$MIRROR_API" sanitize-evidence --root "$EVIDENCE_ROOT" \
    --out "$ARTIFACTS_DIR/sanitize.json" > "$EVIDENCE_ROOT/logs/sanitize.log" 2>&1 \
    || sanitize_rc=$?
  if [ "$sanitize_rc" != "0" ]; then
    # Fail closed: a secret may remain. Keep the lab/evidence, do not verify,
    # bind or export; the case is unproven.
    collector_finalize_lab_state keep
    COLLECTOR_FINALIZED=1
    warn "evidence sanitisation failed; refusing verification/bindings"
    return 3
  fi
  collector_finalize_lab_state success
  collector_run_verification || rc=$?
  write_run_bindings || rc=1
  COLLECTOR_FINALIZED=1
  return "$rc"
}

collector_run_verification() {
  # Every artifact the verifier reads lives under $EVIDENCE_ROOT; $LAB_ROOT is
  # removed after the case. Passing the lab root would make every gate NOT RUN.
  python3 "$SCRIPT_DIR/verify_collector.py" --case "$CURRENT_CASE" --lab "$EVIDENCE_ROOT" \
    --user "$USER_NAME" --out "$ARTIFACTS_DIR/gates.json" --status "$EVIDENCE_ROOT/status.tsv"
}

write_run_bindings() {
  local case="$CURRENT_CASE" status_sha artifact_json probe_sha config_sha
  probe_sha="$(collector_pin probe)"
  config_sha="$(collector_pin config)"
  status_sha="$(sha256sum "$EVIDENCE_ROOT/status.tsv" | cut -d' ' -f1)"
  artifact_json="$(python3 - "$ARTIFACTS_DIR" <<'PY'
import hashlib, json, sys
from pathlib import Path
root=Path(sys.argv[1])
out={}
for name in ("gates.json", "guard-config-check.json", "operations-check.json",
             "destination.json", "policy-create.json", "toggle-on.json",
             "toggle-off.json", "status-enabled.json", "status-disabled.json",
             "status-final.json", "guard-observed-identity.json",
             "guard-process-identity.json", "collector-stats.json",
             "collector-stream.bin", "collector-mismatch-owner-stats.json",
             "collector-mismatch-peercred-stats.json", "audit.json",
             "host-compare.json", "lab.json"):
    path=root/name
    if path.is_file():
        out[name]=hashlib.sha256(path.read_bytes()).hexdigest()
print(json.dumps(out, sort_keys=True))
PY
)"
  python3 - "$ARTIFACTS_DIR/run-bindings.json" "$case" "$GUARD_SHA" "$CORE_SHA" \
    "$OBJECT_SHA" "$probe_sha" "$config_sha" "$ACTOR_ID" "$status_sha" "$artifact_json" <<'PY'
import json, sys
(out, case, guard, core, obj, probe, config, actor, status_sha, artifacts) = sys.argv[1:]
payload={
  "schema": "guard-mirror-collector-bindings-v1",
  "case": case,
  "pins": {"guard": guard, "core": core, "object": obj, "probe": probe,
           "config": config},
  "actual": {"guard": guard, "core": core, "object": obj},
  "actor_id": actor,
  "status_sha256": status_sha,
  "artifacts": json.loads(artifacts),
}
with open(out, "w", encoding="utf-8") as handle:
    handle.write(json.dumps(payload, indent=2, sort_keys=True)+"\n")
PY
}

# ---------------------------------------------------------------------------
# Preflight and main.
# ---------------------------------------------------------------------------

preflight() {
  local mem_kb
  require_root
  [ -n "$GUARD_BIN" ] || die "a real run requires --guard-bin"
  [ -n "$CORE_BIN" ] || die "a real run requires --core-bin"
  require_cmd unshare ip ss pgrep bpftool tc python3 systemd-run
  collector_team2_identity_check
  collector_approved_scope_check "$APPROVED_SCOPE" "$COLLECTOR_TEAM2_VMID"
  check_bounds
  glibc_version_ok "$(getconf GNU_LIBC_VERSION 2>/dev/null || echo unavailable)" \
    || die "glibc must be >= 2.39"
  kernel_version_ok "$(uname -r)" || die "kernel must be >= 6.6"
  mem_kb="$(awk '/MemAvailable/ {print $2}' /proc/meminfo)"
  [ -n "$mem_kb" ] && [ "$mem_kb" -ge 1048576 ] || die "MemAvailable is below 1 GiB"
  check_route_conflict "$SUBNET" || die "subnet ${SUBNET}.0/30 is not free"
  [ -n "$GUARD_BIN" ] && collector_binary_pin_check "$GUARD_BIN" "$(collector_pin guard)" >/dev/null
  [ -n "$CORE_BIN" ] && collector_binary_pin_check "$CORE_BIN" "$(collector_pin core)" >/dev/null
  say "preflight: PASS (Team2 identity, scope, bounds, pins, free /30)"
}

run_case() {
  local case="$1"
  LAB_ROOT="$(case_lab_root "$case")"
  EVIDENCE_ROOT="$(case_evidence_root "$LAB_ROOT")"
  case "$case" in
    collector-off) case_off ;;
    collector-on-tcp) case_on collector-on-tcp tcp ;;
    collector-on-udp) case_on collector-on-udp udp ;;
    collector-peer-uid-mismatch) case_mismatch ;;
    collector-negatives) case_negatives ;;
    *) die "unknown case: $case" ;;
  esac
}

main() {
  local case rc=0
  parse_args "$@"
  validate_pins
  if [ "$DRY_RUN" = "1" ]; then
    print_plan
    exit 0
  fi
  if [ "$PHASE" = "preflight" ]; then
    preflight
    exit 0
  fi
  preflight
  ensure_private_mount_namespace "$@"
  API_PORT="${API_PORT:-$(allocate_api_port)}"
  collector_install_cleanup_trap
  while IFS= read -r case; do
    local case_rc=0
    run_case "$case" || case_rc=$?
    if [ "$case_rc" != 0 ]; then
      if [ "$case_rc" = 3 ]; then rc=3; else rc=1; fi
    fi
  done < <(collector_case_sequence "$PHASE")
  exit "$rc"
}

# Allow the pure shell suite to source this file and exercise individual
# functions (e.g. `create_roots`) without running the privileged entry point.
# Executing the file directly still runs `main`.
if [ "${BASH_SOURCE[0]:-}" = "${0}" ]; then
  main "$@"
fi
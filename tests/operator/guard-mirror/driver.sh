#!/usr/bin/env bash
# Team2 Guard mirroring M1 archive gate — bounded, VM-only, fresh lab.
#
# NOT run on the build host. Intended for the authorized Team2 host
# (10.58.57.3 / vmid 722) inside a transient cgroup scope, after independent
# review and with a private root-owned `scope=guard-mirror` attestation:
#
#   HYDRA_GUARD_MIRROR_CONFIRM=yes systemd-run --scope --quiet \
#     --unit=hydra-guard-mirror-$(date +%s) \
#     -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% \
#     /root/hydra-mirror-driver/driver.sh \
#       --phase mirror-archive-tcp \
#       --approved-scope /root/guard-mirror-scope.txt \
#       --lab-root /root/hydra-mirror-$(date -u +%Y%m%dT%H%M%SZ)-abcd1234 \
#       --guard-bin /root/hydra-mirror-artifact/bin/hydra-guard \
#       --guard-sha256 6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd \
#       --core-bin /root/hydra-mirror-artifact/bin/hydra-core \
#       --core-sha256 89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd \
#       --object-sha256 013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410 \
#       --remove-lab
#
# Mirroring is diagnostics only: this driver never forwards, substitutes a
# flag, selects a response or enables STRICT_RESPONSE/SHADOW/FAST.
#
# Safety contract:
#   * refuses any host that does not own 10.58.57.3, that also owns Team1's
#     10.58.57.1, that lacks a private Team2 attestation, or that is outside the
#     2 GiB / 200% cgroup scope;
#   * refuses a lab or evidence path outside its own prefix, an existing path, a
#     symlinked path, or a binary hash that differs from the supplied pin;
#   * creates one fresh private mount namespace, one owned netns pair and veth on
#     a free /30, and only ever touches resources it created;
#   * signals only PIDs recorded with a start time and executable, after a
#     re-check; never signals a production process;
#   * never changes routes, firewall, qdisc, Docker or production units;
#   * removes only its own lab and never unmounts a pre-existing /run/netns;
#   * a gate that cannot be evaluated is NOT RUN, never PASS.
#
# Exit: 0 every gate PASS; 1 a gate FAILed; 2 refused; 3 a gate is NOT RUN.
# `--phase all` is not an acceptance phase: acceptance is
#   python3 mirror_acceptance.py --phase archive <evidence>/status.tsv ...

set -uo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=mirror_lab.sh
source "$SCRIPT_DIR/mirror_lab.sh"

readonly APPROVED_GUARD_SHA="6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd"
readonly APPROVED_CORE_SHA="89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd"
readonly APPROVED_OBJECT_SHA="013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410"
# The only binary/object identities this harness may run. A new pin requires a
# reviewed manifest bound into the operator attestation; an ad-hoc `--*-sha256`
# value is refused rather than silently treated as approved.
readonly REVIEWED_GUARD_SHA="$APPROVED_GUARD_SHA"
readonly REVIEWED_CORE_SHA="$APPROVED_CORE_SHA"
readonly REVIEWED_OBJECT_SHA="$APPROVED_OBJECT_SHA"

PHASE=""
LAB_ROOT=""
EVIDENCE_ROOT=""
APPROVED_SCOPE=""
GUARD_BIN=""
CORE_BIN=""
GUARD_SHA="$REVIEWED_GUARD_SHA"
CORE_SHA="$REVIEWED_CORE_SHA"
OBJECT_SHA="$REVIEWED_OBJECT_SHA"
DRIVER_PATH="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/$(basename -- "${BASH_SOURCE[0]}")"
RELOGIN_PASSWORD=""
ACTOR_ID=""
VMID="$MIRROR_TEAM2_VMID"
SUBNET="10.213.77"
DRY_RUN=0
KEEP_LAB=0
REMOVE_LAB=0

TOKEN=""
NS_SRV=""
NS_CLI=""
VETH_SRV=""
VETH_CLI=""
API_PORT=""
ZERO_SRC_PORT=""
RESULTS_FILE=""
PREFLIGHT_FILE=""
ARTIFACTS_DIR=""
LAB_UID=""
CORE_PID=""
GUARD_PID=""
FIXTURE_PID=""
LAUNCHER_PID=""
FINALIZED=0
CASE_STARTED=0
CLEANED=0
OWNED_LAB_CREATED=0
OWNED_EVIDENCE_CREATED=0
OWNED_PIDS=()
OWNED_STARTS=()
OWNED_EXES=()
OWNED_NETNS=()
NETNS_BASELINE_PRESENT=0
NETNS_BASELINE_MOUNT_ID=""
NETNS_BASELINE_FSTYPE=""
NETNS_BASELINE_DIR_PRESENT=0
NETNS_CREATED_MOUNT_ID=""
NETNS_CREATED_FSTYPE=""
NETNS_OWNED_MOUNT_REMOVED=0
USER_NAME=""
CASE_SERVICE=""
CASE_PORT=""
CASE_TRANSPORT=""
MIRROR_ARCHIVE_ID=""

usage() {
  cat <<'EOF'
Options:
  --phase <preflight|mirror-off|mirror-archive-tcp|mirror-archive-udp|all>
  --lab-root <path>        fresh runtime lab under /root/hydra-mirror-*
  --evidence-root <path>   evidence dir under /root/hydra-mirror-evidence-*
                           (default: /root/hydra-mirror-evidence-<utc>-<token>)
  --approved-scope <file>  private root-owned Team2 attestation
  --guard-bin <path>       hydra-guard artifact (copy-only; never rebuilt)
  --guard-sha256 <hex>     default: the reviewed TEST pin 6f835ffa…
  --core-bin <path>        hydra-core artifact (copy-only; never rebuilt)
  --core-sha256 <hex>      default: the reviewed TEST pin 89f41a8c…
  --object-sha256 <hex>    default: the reviewed kernel object 013e95e4…
  --vmid <id>              expected Team2 vmid (default: 722)
  --subnet <a.b.c>         /30 base for the lab veth (default: 10.213.77)
  --keep-lab               keep the runtime lab (debug only: the
                           mirror_lab_removed gate will FAIL)
  --remove-lab             explicit confirmation of the default (the runtime
                           lab is removed after evidence is captured)
  --dry-run                print the plan and create nothing (no root needed)
  -h, --help               this help
EOF
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --phase) PHASE="${2:-}"; shift 2 ;;
      --lab-root) LAB_ROOT="${2:-}"; shift 2 ;;
      --evidence-root) EVIDENCE_ROOT="${2:-}"; shift 2 ;;
      --approved-scope) APPROVED_SCOPE="${2:-}"; shift 2 ;;
      --guard-bin) GUARD_BIN="${2:-}"; shift 2 ;;
      --core-bin) CORE_BIN="${2:-}"; shift 2 ;;
      --guard-sha256) GUARD_SHA="${2:-}"; shift 2 ;;
      --core-sha256) CORE_SHA="${2:-}"; shift 2 ;;
      --object-sha256) OBJECT_SHA="${2:-}"; shift 2 ;;
      --vmid) VMID="${2:-}"; shift 2 ;;
      --subnet) SUBNET="${2:-}"; shift 2 ;;
      --keep-lab) KEEP_LAB=1; shift ;;
      --remove-lab) REMOVE_LAB=1; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown argument: $1" ;;
    esac
  done
}

# Pure: a supplied hash is accepted only when it equals the reviewed pin. The
# attestation may bind the same value; nothing else widens the set.
reviewed_pin_verdict() {
  local expected="$1" actual="$2"
  if [ -z "$actual" ]; then printf 'missing\n'; return 0; fi
  if [ "$actual" = "$expected" ]; then printf 'match\n'; else printf 'mismatch\n'; fi
}

validate_reviewed_pins() {
  local label expected actual verdict
  for label in guard core object; do
    case "$label" in
      guard) expected="$REVIEWED_GUARD_SHA"; actual="$GUARD_SHA" ;;
      core) expected="$REVIEWED_CORE_SHA"; actual="$CORE_SHA" ;;
      object) expected="$REVIEWED_OBJECT_SHA"; actual="$OBJECT_SHA" ;;
    esac
    verdict="$(reviewed_pin_verdict "$expected" "$actual")"
    case "$verdict" in
      match) ;;
      missing) die "--${label}-sha256 is empty; the reviewed pin is required" ;;
      *) die "--${label}-sha256 $actual is not the reviewed pin $expected; a new pin requires a reviewed manifest bound into the attestation" ;;
    esac
  done
}

validate_phase() {
  case "$PHASE" in
    preflight|mirror-off|mirror-archive-tcp|mirror-archive-udp|all) ;;
    *) die "unknown --phase '$PHASE'" ;;
  esac
}

validate_subnet() {
  if ! printf '%s\n' "$SUBNET" | grep -Eq '^10\.[0-9]{1,3}\.[0-9]{1,3}$'; then
    die "--subnet must look like 10.a.b (got '$SUBNET')"
  fi
}

make_token() { od -An -N4 -tx1 /dev/urandom | tr -d ' \n'; }

name_resources() {
  NS_SRV="hydra-mirror-${TOKEN}-s"
  NS_CLI="hydra-mirror-${TOKEN}-c"
  VETH_SRV="vm${TOKEN}s"
  VETH_CLI="vm${TOKEN}c"
  USER_NAME="lab-admin-${TOKEN}"
  MIRROR_ARCHIVE_ID="$(python3 - "$TOKEN" <<'PYEOF'
import sys
import uuid

# Deterministic per-run UUID v4-shaped canonical lowercase archive id. It is an
# identifier, not a secret; the Guard sink requires a managed UUID.
token = sys.argv[1]
value = uuid.uuid5(uuid.NAMESPACE_URL, f"hydra-mirror-lab:{token}")
print(str(value))
PYEOF
)"
}

# ---------------------------------------------------------------------------
# Read-only observations.
# ---------------------------------------------------------------------------

mem_available_kib() {
  awk '/^MemAvailable:/ {print $2}' /proc/meminfo 2>/dev/null
}

mem_available_ok() {
  local kib="$1"
  case "$kib" in ''|*[!0-9]*) return 1 ;; esac
  [ "$kib" -ge 1048576 ]
}

check_route_conflict() {
  local label="$1" mode="${2:-preflight}" hit=0
  if ip route show 2>/dev/null | grep -Fq "${SUBNET}.0/30"; then hit=1; fi
  if ip -o -4 addr show 2>/dev/null | awk '{print $4}' | grep -Fq "${SUBNET}."; then hit=1; fi
  if [ "$hit" -eq 1 ]; then
    if [ "$mode" = "preflight" ]; then
      preflight_record "$label" FAIL "${SUBNET}.0/30 is already in use on the host"
    else
      die "${SUBNET}.0/30 is already in use on the host"
    fi
    return 1
  fi
  if [ "$mode" = "preflight" ]; then
    preflight_record "$label" PASS "${SUBNET}.0/30 unused"
  fi
  return 0
}

verify_binary() {
  local label="$1" path="$2" expected="$3" actual
  if [ -z "$path" ]; then
    preflight_record "${label}_binary" FAIL "no --${label}-bin supplied"
    return 1
  fi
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

preflight_checks() {
  if glibc_version_ok "$(getconf GNU_LIBC_VERSION 2>/dev/null || echo unavailable)"; then
    preflight_record "glibc_2_39_or_newer" PASS "$(getconf GNU_LIBC_VERSION)"
  else
    preflight_record "glibc_2_39_or_newer" FAIL "$(getconf GNU_LIBC_VERSION 2>/dev/null || echo unavailable)"
  fi
  if kernel_version_ok "$(uname -r)"; then
    preflight_record "kernel_6_6_or_newer" PASS "$(uname -r)"
  else
    preflight_record "kernel_6_6_or_newer" FAIL "$(uname -r)"
  fi
  if command -v bpftool >/dev/null 2>&1; then
    preflight_record "bpftool_present" PASS "$(bpftool version 2>/dev/null | head -1)"
  else
    preflight_record "bpftool_present" "NOT RUN" "bpftool missing; host digests cannot prove BPF state"
  fi
  if command -v unshare >/dev/null 2>&1; then
    preflight_record "unshare_present" PASS "$(command -v unshare)"
  else
    preflight_record "unshare_present" FAIL "unshare missing; no private mount namespace"
  fi
  verify_binary "core" "$CORE_BIN" "$CORE_SHA"
  verify_binary "guard" "$GUARD_BIN" "$GUARD_SHA"
  if printf '%s\n' "$OBJECT_SHA" | grep -Eq '^[0-9a-f]{64}$'; then
    preflight_record "object_sha_format" PASS "$OBJECT_SHA"
  else
    preflight_record "object_sha_format" FAIL "object sha is not 64 lowercase hex characters"
  fi
  if mem_available_ok "$(mem_available_kib)"; then
    preflight_record "mem_available_1gib" PASS "$(mem_available_kib) KiB available"
  else
    preflight_record "mem_available_1gib" FAIL "MemAvailable $(mem_available_kib) KiB < 1 GiB"
  fi
  check_route_conflict "lab_subnet_free" preflight
}

# ---------------------------------------------------------------------------
# Lab and evidence creation.
# ---------------------------------------------------------------------------

create_lab() {
  local exists=0 symlink=0 decision
  [ -e "$LAB_ROOT" ] && exists=1
  [ -L "$LAB_ROOT" ] && symlink=1
  decision="$(mirror_lab_root_decision "$LAB_ROOT" "$exists" "$symlink")"
  case "$decision" in
    ok) ;;
    outside) die "lab root must be under ${MIRROR_LAB_PREFIX}*: $LAB_ROOT" ;;
    exists) die "lab root already exists; use a fresh path: $LAB_ROOT" ;;
    symlink) die "lab root is a symlink; refusing: $LAB_ROOT" ;;
    *) die "unexpected lab root decision: $decision" ;;
  esac

  exists=0; symlink=0
  [ -e "$EVIDENCE_ROOT" ] && exists=1
  [ -L "$EVIDENCE_ROOT" ] && symlink=1
  decision="$(mirror_evidence_root_decision "$EVIDENCE_ROOT" "$exists" "$symlink")"
  case "$decision" in
    ok) ;;
    outside) die "evidence root must be under ${MIRROR_EVIDENCE_PREFIX}*: $EVIDENCE_ROOT" ;;
    exists) die "evidence root already exists: $EVIDENCE_ROOT" ;;
    symlink) die "evidence root is a symlink: $EVIDENCE_ROOT" ;;
    *) die "unexpected evidence root decision: $decision" ;;
  esac

  umask 077
  mkdir -m 700 -- "$LAB_ROOT" 2>/dev/null || die "cannot create lab atomically: $LAB_ROOT"
  OWNED_LAB_CREATED=1
  mkdir -m 700 -- "$LAB_ROOT/run" "$LAB_ROOT/guard" "$LAB_ROOT/core" "$LAB_ROOT/fixture" \
    "$LAB_ROOT/logs" || die "cannot create lab subdirs"
  mkdir -m 700 -- "$EVIDENCE_ROOT" 2>/dev/null || die "cannot create evidence root"
  OWNED_EVIDENCE_CREATED=1
  mkdir -m 700 -- "$EVIDENCE_ROOT/artifacts" "$EVIDENCE_ROOT/guard" "$EVIDENCE_ROOT/core" \
    "$EVIDENCE_ROOT/fixture" "$EVIDENCE_ROOT/logs" "$EVIDENCE_ROOT/preflight" \
    || die "cannot create evidence subdirs"
  ARTIFACTS_DIR="$EVIDENCE_ROOT/artifacts"
  RESULTS_FILE="$EVIDENCE_ROOT/status.tsv"
  PREFLIGHT_FILE="$EVIDENCE_ROOT/preflight/status.tsv"
  printf 'phase\tgate\tresult\treason\n' > "$RESULTS_FILE"
  : > "$PREFLIGHT_FILE"
  printf '%s %s pid=%s\n' "$MIRROR_MARKER_VALUE" "$(now_utc)" "$$" \
    > "$LAB_ROOT/$MIRROR_MARKER_NAME"
}

# ---------------------------------------------------------------------------
# Network namespace and veth (owned only).
# ---------------------------------------------------------------------------

create_netns() {
  ip netns add "$NS_SRV" || die "ip netns add $NS_SRV failed"
  track_netns "$NS_SRV"
  if [ "$NETNS_BASELINE_PRESENT" = "1" ]; then
    NETNS_CREATED_MOUNT_ID="$NETNS_BASELINE_MOUNT_ID"
    NETNS_CREATED_FSTYPE="$NETNS_BASELINE_FSTYPE"
  else
    NETNS_CREATED_MOUNT_ID="$(netns_mount_id)"
    NETNS_CREATED_FSTYPE="$(netns_mount_fstype)"
  fi
  ip netns add "$NS_CLI" || die "ip netns add $NS_CLI failed"
  track_netns "$NS_CLI"
  ip -n "$NS_SRV" link add "$VETH_SRV" type veth peer name "$VETH_CLI" || die "veth add failed"
  ip -n "$NS_SRV" link set "$VETH_CLI" netns "$NS_CLI" || die "veth move failed"
  ip -n "$NS_SRV" addr add "${SUBNET}.1/30" dev "$VETH_SRV" || die "server address failed"
  ip -n "$NS_CLI" addr add "${SUBNET}.2/30" dev "$VETH_CLI" || die "client address failed"
  ip -n "$NS_SRV" link set lo up || die "server lo up failed"
  ip -n "$NS_CLI" link set lo up || die "client lo up failed"
  ip -n "$NS_SRV" link set "$VETH_SRV" up || die "server veth up failed"
  ip -n "$NS_CLI" link set "$VETH_CLI" up || die "client veth up failed"
}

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
  start_in_netns "$NS_SRV" "$LAB_ROOT/fixture/server.pid" "$EVIDENCE_ROOT/logs/fixture-server.log" \
    python3 "$SCRIPT_DIR/$FIXTURE_SCRIPT_REL" server \
      --bind "${SUBNET}.1" --tcp-port 21080 --udp-port 21090 \
      --extra-udp-port "$OUT_OF_SCOPE_PORT" \
      --log "$EVIDENCE_ROOT/fixture/server.jsonl" \
      --ready "$LAB_ROOT/fixture/ready" \
      --max-seconds 600 || die "fixture server launcher failed"
  FIXTURE_PID="$STARTED_PID"
  wait_for_file "$LAB_ROOT/fixture/ready" 10 || die "fixture server did not become ready"
  refresh_exe "$FIXTURE_PID"
}

start_guard() {
  start_in_netns "$NS_SRV" "$LAB_ROOT/run/guard.pid" "$EVIDENCE_ROOT/logs/guard.log" \
    "$GUARD_BIN" --config "$EVIDENCE_ROOT/guard/guard.toml" \
    || die "Guard launcher failed"
  GUARD_PID="$STARTED_PID"
  wait_for_socket "$LAB_ROOT/run/guard.sock" 15 || die "Guard socket did not appear"
  refresh_exe "$GUARD_PID"
}

start_core() {
  api_port_valid "$API_PORT" || die "API_PORT is not a valid 20000..39999 port: '$API_PORT'"
  local -a argv=()
  mapfile -d '' -t argv < <(core_serve_argv "$CORE_BIN" "$LAB_ROOT/run/guard-plane.sock" \
    "$LAB_ROOT/run/guard.sock" "$LAB_ROOT/core/core.sqlite3" "$LAB_ROOT/core/jwt.pem" \
    "$EVIDENCE_ROOT/core/snapshot.json" "$API_PORT") \
    || die "cannot build the Core serve argv"
  if [ "${#argv[@]}" -eq 0 ]; then
    die "the Core serve argv is empty"
  fi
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

run_client() {
  local transport="$1" scope="$2" log="$3"
  ip netns exec "$NS_CLI" timeout 60s python3 "$SCRIPT_DIR/$FIXTURE_SCRIPT_REL" client \
    --connect "${SUBNET}.1" --bind-client "${SUBNET}.2" \
    --tcp-port 21080 --udp-port 21090 \
    --scope "$scope" --transport "$transport" \
    --out-of-scope-port "$OUT_OF_SCOPE_PORT" \
    --zero-src-port "$ZERO_SRC_PORT" \
    --log "$log" --max-seconds 30 \
    > "$EVIDENCE_ROOT/logs/client-$(basename "$log" .jsonl).log" 2>&1
}

# ---------------------------------------------------------------------------
# Case phases.
# ---------------------------------------------------------------------------

render_configs() {
  python3 "$SCRIPT_DIR/mirror_config.py" render \
    --case "$PHASE" --lab-root "$LAB_ROOT" --lab-uid "$LAB_UID" --token "$TOKEN" \
    --object-sha "$OBJECT_SHA" --veth "$VETH_SRV" --subnet "$SUBNET" \
    --guard-out "$EVIDENCE_ROOT/guard/guard.toml" \
    --core-out "$EVIDENCE_ROOT/core/snapshot.json" \
    > "$EVIDENCE_ROOT/logs/render.log" 2>&1 || die "config render failed"
}

check_configs() {
  python3 "$SCRIPT_DIR/mirror_config.py" check \
    --case "$PHASE" \
    --guard "$EVIDENCE_ROOT/guard/guard.toml" \
    --core "$EVIDENCE_ROOT/core/snapshot.json" \
    > "$ARTIFACTS_DIR/guard-config-check.json" 2> "$EVIDENCE_ROOT/logs/config-check.log"
  local rc=$?
  if "$GUARD_BIN" --config "$EVIDENCE_ROOT/guard/guard.toml" --check \
      > "$EVIDENCE_ROOT/logs/guard-check.log" 2>&1; then
    printf '0\n' > "$ARTIFACTS_DIR/guard-check.rc"
  else
    printf '1\n' > "$ARTIFACTS_DIR/guard-check.rc"
    die "hydra-guard --check rejected the generated config; see logs/guard-check.log"
  fi
  return "$rc"
}

bootstrap_and_login() {
  local password
  password="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  if ! printf '%s\n' "$password" | python3 "$SCRIPT_DIR/$BOOTSTRAP_SCRIPT_REL" \
        --core "$CORE_BIN" --database "$LAB_ROOT/core/core.sqlite3" \
        --key "$LAB_ROOT/core/jwt.pem" --username "$USER_NAME" \
        > "$EVIDENCE_ROOT/logs/bootstrap-user.log" 2>&1; then
    unset password
    die "lab Core user could not be created"
  fi
  # Keep the password in memory only: it is used for a bounded re-login if the
  # 60 s access token expires mid-case. It is never written to argv, env, a file
  # or a log.
  RELOGIN_PASSWORD="$password"
  unset password
  relogin_lab_user || die "Core login failed"
  chmod 600 "$EVIDENCE_ROOT/token.json"
  [ -n "$ACTOR_ID" ] || die "the JWT subject (actor id) could not be read from /auth/me"
}

# One API call with a single bounded re-login on 401. Every later API call in a
# case goes through this wrapper so a 60 s access-token expiry cannot flake the
# run and cannot silently lose the actor identity.
api() {
  local rc=0
  api_with_reauth python3 "$SCRIPT_DIR/mirror_api.py" "$@" || rc=$?
  return "$rc"
}

inspect_archive() {
  local out="$1"
  python3 "$SCRIPT_DIR/mirror_archive.py" inspect \
    --root "$LAB_ROOT/guard/mirror" --json-out "$out" \
    > "$EVIDENCE_ROOT/logs/archive-inspect.log" 2>&1 || true
}

wait_guard_connected() {
  local attempt tmp="$LAB_ROOT/guard/status-probe.json"
  for attempt in $(seq 1 50); do
    api guard-status --base "http://127.0.0.1:$API_PORT" \
      --origin "https://localhost:$API_PORT" \
      --token-file "$EVIDENCE_ROOT/token.json" --out "$tmp" \
      > "$EVIDENCE_ROOT/logs/guard-probe.log" 2>&1 || true
    if [ -f "$tmp" ] && python3 -c \
        'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("connected") is True else 1)' \
        "$tmp" 2>/dev/null; then
      return 0
    fi
    sleep 0.2
  done
  return 1
}

write_counts() {
  local out="$1" before_json="$2" after_json="$3" drain="$4" quiet="$5"
  python3 - "$out" "$before_json" "$after_json" "$drain" "$quiet" <<'PYEOF'
import json
import sys

out, before_path, after_path, drain, quiet = sys.argv[1:]

def load(path):
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    return {"record_count": data.get("record_count", 0),
            "total_bytes": data.get("total_bytes", 0)}

with open(out, "w", encoding="utf-8") as handle:
    handle.write(json.dumps({
        "drain_seconds": float(drain),
        "quiet_seconds": float(quiet),
        "before": load(before_path),
        "after": load(after_path),
    }, sort_keys=True, indent=2) + "\n")
PYEOF
}

run_mirror_off() {
  say ""
  say "## mirror-off (engine disabled; no Core mirror resources)"
  CASE_STARTED=1
  render_configs
  check_configs || die "generated mirror-off config did not validate"
  create_netns
  start_fixture
  start_guard
  start_core
  bootstrap_and_login
  sleep 1
  wait_guard_connected || warn "Guard did not report connected within 10 s"

  run_client tcp in-scope "$EVIDENCE_ROOT/fixture/client-off-tcp.jsonl" \
    || die "TCP round-trip failed with mirroring off"
  run_client udp in-scope "$EVIDENCE_ROOT/fixture/client-off-udp.jsonl" \
    || die "UDP round-trip failed with mirroring off"

  api status --base "http://127.0.0.1:$API_PORT" --origin "https://localhost:$API_PORT" \
    --token-file "$EVIDENCE_ROOT/token.json" --out "$ARTIFACTS_DIR/status-off.json" \
    > "$EVIDENCE_ROOT/logs/status-off.log" 2>&1 || die "status read failed"
  api guard-status --base "http://127.0.0.1:$API_PORT" \
    --origin "https://localhost:$API_PORT" \
    --token-file "$EVIDENCE_ROOT/token.json" --out "$ARTIFACTS_DIR/guard-status-off.json" \
    > "$EVIDENCE_ROOT/logs/guard-status-off.log" 2>&1 || die "guard status read failed"
  inspect_archive "$ARTIFACTS_DIR/archive.json"
}

run_archive_case() {
  local transport="$1" drain_seconds=2 quiet_seconds=2.5
  say ""
  say "## $PHASE (engine on, one $transport service, off -> on -> disable)"
  CASE_STARTED=1
  render_configs
  check_configs || die "generated archive config did not validate"
  create_netns
  start_fixture
  start_guard
  start_core
  bootstrap_and_login
  sleep 1

  local base="http://127.0.0.1:$API_PORT" origin="https://localhost:$API_PORT"
  local token_file="$EVIDENCE_ROOT/token.json"
  wait_guard_connected || warn "Guard did not report connected within 10 s"
  # Pin the Guard instance for the readiness wait so a different Guard's view can
  # never satisfy the enabled transition.
  local guard_instance_id=""
  guard_instance_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("instance_id",""))' \
    "$LAB_ROOT/guard/status-probe.json" 2>/dev/null || true)"

  # Pre-create baseline: the global revision must strictly advance from here.
  api status --base "$base" --origin "$origin" --token-file "$token_file" \
    --out "$ARTIFACTS_DIR/status-baseline.json" \
    > "$EVIDENCE_ROOT/logs/status-baseline.log" 2>&1 || die "baseline status read failed"

  api dest-create --base "$base" --origin "$origin" --token-file "$token_file" \
    --archive-id "$MIRROR_ARCHIVE_ID" --out "$ARTIFACTS_DIR/destination.json" \
    > "$EVIDENCE_ROOT/logs/dest-create.log" 2>&1 || die "destination create failed"
  local destination_id
  destination_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' \
    "$ARTIFACTS_DIR/destination.json")"

  # The create response is captured verbatim: its applied_revision is null until
  # a Guard ACKs. The ACK proof comes from the post-ACK status view below.
  api policy-create --base "$base" --origin "$origin" --token-file "$token_file" \
    --case "$PHASE" --destination-id "$destination_id" \
    --out "$ARTIFACTS_DIR/policy-create.json" \
    > "$EVIDENCE_ROOT/logs/policy-create.log" 2>&1 || die "policy create failed"
  local policy_id
  policy_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' \
    "$ARTIFACTS_DIR/policy-create.json")"

  # The disabled policy is still sent and ACKed; wait for the global applied
  # revision, then capture the FULL status view that carries the policy row.
  api wait-applied --base "$base" --origin "$origin" --token-file "$token_file" \
    --timeout 15 --out "$EVIDENCE_ROOT/logs/apply-disabled.json" \
    > "$EVIDENCE_ROOT/logs/status-disabled.log" 2>&1 \
    || die "disabled snapshot was not ACKed"
  api status --base "$base" --origin "$origin" --token-file "$token_file" \
    --out "$ARTIFACTS_DIR/status-disabled.json" \
    > "$EVIDENCE_ROOT/logs/status-disabled-full.log" 2>&1 \
    || die "post-ACK status read failed"
  inspect_archive "$ARTIFACTS_DIR/archive-before.json"

  run_client "$transport" in-scope "$EVIDENCE_ROOT/fixture/client-off.jsonl" \
    || die "round-trip failed before enabling mirroring"
  # Post-off-traffic inspection: the disabled policy must have recorded nothing.
  # This is distinct from the pre-traffic `archive-before.json`, which only proves
  # the archive was empty before the traffic.
  inspect_archive "$ARTIFACTS_DIR/archive-off.json"

  # The toggle's expected_revision is the PER-POLICY desired revision (the
  # optimistic-concurrency token), not the global snapshot revision.
  local revision
  revision="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["desired_revision"])' \
    "$ARTIFACTS_DIR/policy-create.json")"
  api toggle --base "$base" --origin "$origin" --token-file "$token_file" \
    --policy-id "$policy_id" --expected-revision "$revision" --enabled \
    --out "$ARTIFACTS_DIR/toggle-on.json" \
    > "$EVIDENCE_ROOT/logs/toggle-on.log" 2>&1 || die "policy enable failed"
  # 1) The authoritative ACK: /mirroring/status only advances on a real Guard ACK.
  api wait-applied --base "$base" --origin "$origin" --token-file "$token_file" \
    --timeout 15 --require-enabled --out "$EVIDENCE_ROOT/logs/apply-on-ack.json" \
    > "$EVIDENCE_ROOT/logs/apply-on.log" 2>&1 || die "enabled snapshot was not ACKed"
  # 2) The backend view is a projection refreshed on the next reconcile tick
  #    (~2 s). Poll it with a bounded deadline AFTER the ACK, before capturing
  #    guard-status-on evidence or sending on-traffic. This does not weaken the
  #    gate: a timeout still fails the case.
  local ack_revision
  ack_revision="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["desired_revision"])' \
    "$EVIDENCE_ROOT/logs/apply-on-ack.json")"
  local ready_args=(
    wait-mirror-ready --base "$base" --origin "$origin" --token-file "$token_file"
    --expect-enabled --expect-revision "$ack_revision"
    --timeout 20 --interval 0.25 --out "$ARTIFACTS_DIR/status-enabled.json"
  )
  if [ -n "$guard_instance_id" ]; then
    ready_args+=(--expect-instance-id "$guard_instance_id")
  fi
  api "${ready_args[@]}" \
    > "$EVIDENCE_ROOT/logs/wait-ready-on.log" 2>&1 \
    || die "backend did not report mirroring enabled within the bounded deadline"
  # The caught-up guard view is the same record's `guard` object, so the gate and
  # this artifact cannot disagree.
  python3 - "$ARTIFACTS_DIR/status-enabled.json" \
    "$ARTIFACTS_DIR/guard-status-on.json" <<'PYEOF'
import json
import sys

ready, out = sys.argv[1:]
with open(ready, encoding="utf-8") as handle:
    data = json.load(handle)
with open(out, "w", encoding="utf-8") as handle:
    handle.write(json.dumps(data.get("guard") or {}, sort_keys=True, indent=2) + "\n")
PYEOF
  api guard-status --base "$base" --origin "$origin" --token-file "$token_file" \
    --out "$EVIDENCE_ROOT/logs/guard-status-on-live.json" \
    > "$EVIDENCE_ROOT/logs/guard-status-on.log" 2>&1 \
    || warn "a live guard status read failed after readiness (diagnostic only)"

  run_client "$transport" in-scope "$EVIDENCE_ROOT/fixture/client-on.jsonl" \
    || die "round-trip failed while mirroring"
  run_client udp out-of-scope "$EVIDENCE_ROOT/fixture/client-out.jsonl" \
    || die "out-of-scope exchange failed"
  sleep 1
  inspect_archive "$ARTIFACTS_DIR/archive.json"

  # Real Guard identity BEFORE disable, measured from the live process.
  guard_identity_snapshot "$GUARD_PID" "$ARTIFACTS_DIR/guard-before.json" \
    || die "cannot snapshot the Guard identity before disable"
  revision="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["desired_revision"])' \
    "$ARTIFACTS_DIR/toggle-on.json")"
  api toggle --base "$base" --origin "$origin" --token-file "$token_file" \
    --policy-id "$policy_id" --expected-revision "$revision" \
    --out "$ARTIFACTS_DIR/toggle-off.json" \
    > "$EVIDENCE_ROOT/logs/toggle-off.log" 2>&1 || die "policy disable failed"
  api wait-applied --base "$base" --origin "$origin" --token-file "$token_file" \
    --timeout 15 --out "$EVIDENCE_ROOT/logs/apply-off.json" \
    > "$EVIDENCE_ROOT/logs/apply-off-wait.log" 2>&1 || die "disabled snapshot was not ACKed"
  api status --base "$base" --origin "$origin" --token-file "$token_file" \
    --out "$ARTIFACTS_DIR/status-disabled-2.json" \
    > "$EVIDENCE_ROOT/logs/status-disabled-2.log" 2>&1 \
    || die "post-disable status read failed"

  # Documented bounded drain: after the ACK, allow in-flight records to land,
  # then take the "before" snapshot. Anything written after that is a failure.
  sleep "$drain_seconds"
  inspect_archive "$ARTIFACTS_DIR/archive-drained.json"
  run_client "$transport" in-scope "$EVIDENCE_ROOT/fixture/client-after.jsonl" \
    || die "round-trip failed after disabling mirroring"
  sleep "$quiet_seconds"
  inspect_archive "$ARTIFACTS_DIR/archive-after.json"
  write_counts "$ARTIFACTS_DIR/archive-counts.json" \
    "$ARTIFACTS_DIR/archive-drained.json" "$ARTIFACTS_DIR/archive-after.json" \
    "$drain_seconds" "$quiet_seconds"

  # Real Guard identity AFTER disable: re-read the live process, then compare the
  # two measured tuples. This is not a self-comparison of one shell variable.
  guard_identity_snapshot "$GUARD_PID" "$ARTIFACTS_DIR/guard-after.json" \
    || die "cannot snapshot the Guard identity after disable"
  write_guard_identity "$ARTIFACTS_DIR/guard-pid.json" \
    "$ARTIFACTS_DIR/guard-before.json" "$ARTIFACTS_DIR/guard-after.json"

  api audit --db "$LAB_ROOT/core/core.sqlite3" --actor-id "$ACTOR_ID" \
    --out "$ARTIFACTS_DIR/audit.json" \
    > "$EVIDENCE_ROOT/logs/audit.log" 2>&1 || die "audit read failed"
  api history --base "$base" --origin "$origin" --token-file "$token_file" \
    --out "$ARTIFACTS_DIR/history.json" \
    > "$EVIDENCE_ROOT/logs/history.log" 2>&1 || true
}

# Combine the two measured Guard identity snapshots into the artifact the
# evaluator reads. `identity_match` is computed from the tuples, never asserted.
write_guard_identity() {
  local out="$1" before="$2" after="$3"
  python3 - "$out" "$before" "$after" <<'PYEOF'
import json
import sys

out, before_path, after_path = sys.argv[1:]
with open(before_path, encoding="utf-8") as handle:
    before = json.load(handle)
with open(after_path, encoding="utf-8") as handle:
    after = json.load(handle)

keys = ("pid", "start", "exe", "netns")
def identity(value):
    return tuple(value.get(key) for key in keys)

match = identity(before) == identity(after) and before.get("alive") is True and after.get("alive") is True
with open(out, "w", encoding="utf-8") as handle:
    handle.write(json.dumps({"before": before, "after": after,
                             "identity_match": match},
                            sort_keys=True, indent=2) + "\n")
PYEOF
}

# ---------------------------------------------------------------------------
# Finalization and verification.
# ---------------------------------------------------------------------------

copy_archive_evidence() {
  local source="$LAB_ROOT/guard/mirror" target="$ARTIFACTS_DIR/archive-raw"
  local bytes cap=4259840 links
  [ -d "$source" ] || return 0
  if [ -n "$(find "$source" -type l 2>/dev/null)" ]; then
    warn "archive root contains a symlink; refusing to copy it as evidence"
    return 0
  fi
  bytes="$(find "$source" -type f -printf '%s\n' 2>/dev/null | awk '{s+=$1} END {print s+0}')"
  case "$bytes" in ''|*[!0-9]*) bytes=0 ;; esac
  if [ "$bytes" -gt "$cap" ]; then
    warn "archive evidence is ${bytes} bytes (> ${cap}); not copying raw bytes"
    return 0
  fi
  # The copy is a RAW copy, not a stripped one. It is payload-free only because
  # M1 forces metadata-only; refuse to copy if any record stored bytes.
  if ! python3 "$SCRIPT_DIR/mirror_archive.py" inspect --root "$source" \
        > "$EVIDENCE_ROOT/logs/archive-copy-check.json" 2>/dev/null; then
    warn "archive could not be parsed for a payload check; not copying raw bytes"
    return 0
  fi
  if ! python3 - "$EVIDENCE_ROOT/logs/archive-copy-check.json" <<'PYEOF'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    data = json.load(handle)
with_payload = [row for row in data.get("records", []) if row.get("payload_included")]
sys.exit(3 if with_payload else 0)
PYEOF
  then
    warn "archive contains a payload-bearing record; refusing a raw evidence copy"
    return 0
  fi
  cp -a -- "$source" "$target" 2>/dev/null || warn "could not copy archive bytes"
}

# Run the evidence sanitiser. Non-zero means a secret could not be removed or
# redacted, or an owned log could not be inspected. The report file holds only
# safe relative paths and categories.
sanitize_evidence() {
  python3 "$SCRIPT_DIR/mirror_api.py" sanitize-evidence --root "$EVIDENCE_ROOT" \
    --out "$ARTIFACTS_DIR/sanitize-evidence.json" \
    > "$EVIDENCE_ROOT/logs/sanitize.log" 2>&1
}

finalize_lab_state() {
  local mode="${1:-success}"
  local current_present=0 current_id="" current_fstype="" netns_match live_refs marker
  marker="false"
  marker_ok && marker="true"
  live_refs="$(lab_has_live_refs)"
  netns_mount_present && current_present=1
  current_id="$(netns_mount_id)"
  current_fstype="$(netns_mount_fstype)"
  netns_match="$(netns_state_matches_baseline "$NETNS_BASELINE_PRESENT" \
    "$NETNS_BASELINE_MOUNT_ID" "$NETNS_BASELINE_FSTYPE" "$current_present" \
    "$current_id" "$current_fstype" "${NETNS_OWNED_MOUNT_REMOVED:-0}")"
  [ "$netns_match" = "match" ] && netns_match="true" || netns_match="false"
  # Fail closed BEFORE any archive copy or export. If a token file cannot be
  # removed, or an owned log cannot be read/redacted, the evidence may still
  # contain a secret: keep everything in place and report a safe category.
  if ! sanitize_evidence; then
    warn "evidence sanitisation FAILED; refusing archive copy/verify/bindings/export"
    say "evidence retained in place: $EVIDENCE_ROOT (run sanitize-evidence manually)"
    write_lab_state false "$marker" \
      "$([ "$live_refs" = "0" ] && echo true || echo false)" "$netns_match"
    return 2
  fi
  copy_archive_evidence
  if [ "$mode" != "success" ]; then
    say "lab kept for failure evidence: $LAB_ROOT"
    write_lab_state false "$marker" "$([ "$live_refs" = "0" ] && echo true || echo false)" \
      "$netns_match"
    return 0
  fi
  if [ "$KEEP_LAB" -eq 1 ]; then
    say "lab kept:  $LAB_ROOT (--keep-lab; mirror_lab_removed will fail)"
    write_lab_state false "$marker" "$([ "$live_refs" = "0" ] && echo true || echo false)" \
      "$netns_match"
    return 0
  fi
  if [ "$live_refs" != "0" ]; then
    warn "refusing to remove the lab: a process still references $LAB_ROOT/"
    write_lab_state false "$marker" false "$netns_match"
    return 0
  fi
  if ! marker_ok; then
    warn "refusing to remove a lab without its marker"
    write_lab_state false false true "$netns_match"
    return 0
  fi
  if ! remove_owned_lab; then
    warn "the owned lab could not be removed; preserving it"
    write_lab_state false "$marker" "$([ "$live_refs" = "0" ] && echo true || echo false)" \
      "$netns_match"
    return 1
  fi
  say "lab removed: $LAB_ROOT (evidence kept in $EVIDENCE_ROOT)"
  # `removed` and `marker_removed` are measured after the removal, not asserted.
  local removed=false marker_gone=false
  [ ! -e "$LAB_ROOT" ] && removed=true
  [ ! -e "$LAB_ROOT/$MIRROR_MARKER_NAME" ] && marker_gone=true
  write_lab_state "$removed" "$marker_gone" \
    "$([ "$live_refs" = "0" ] && echo true || echo false)" "$netns_match"
  [ "$removed" = "true" ] && [ "$marker_gone" = "true" ]
}

# Post-cleanup host attestation. It records WHERE the host measurements were
# taken (the host init mount namespace is read through /proc/1/mounts) and binds
# the evidence to its own digests. It is written after cleanup, never at startup.
write_host_attestation() {
  local out="$1"
  python3 - "$out" "$(host_mounts_source)" "$LAB_ROOT" "$EVIDENCE_ROOT" \
    "$(now_utc)" <<'PYEOF'
import json
import sys

out, namespace, lab, evidence, at = sys.argv[1:]
with open(out, "w", encoding="utf-8") as handle:
    handle.write(json.dumps({
        "phase": "post-cleanup",
        "measurement_namespace": namespace,
        "mounts_from_host_namespace": namespace == "host-init-namespace",
        "lab_root": lab,
        "evidence_root": evidence,
        "at": at,
    }, sort_keys=True, indent=2) + "\n")
PYEOF
}

# Bind the run to the reviewed pins, the case, the evidence paths and the exact
# artifact bytes. Written after verification; acceptance re-hashes the status file
# and refuses a bindings file that does not match.
write_run_bindings() {
  local out="$1"
  python3 - "$out" "$PHASE" "${ACTOR_ID:-}" "$USER_NAME" \
    "$GUARD_SHA" "$CORE_SHA" "$OBJECT_SHA" \
    "$(sha256_of "$GUARD_BIN")" "$(sha256_of "$CORE_BIN")" \
    "$LAB_ROOT" "$EVIDENCE_ROOT" "$ARTIFACTS_DIR" "$RESULTS_FILE" <<'PYEOF'
import hashlib
import json
import os
import sys

(out, case, actor_id, user, guard_pin, core_pin, object_pin,
 guard_actual, core_actual, lab, evidence, artifacts_dir, status_path) = sys.argv[1:]

def sha(path):
    try:
        with open(path, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    except OSError:
        return None

artifacts = {}
if os.path.isdir(artifacts_dir):
    for name in sorted(os.listdir(artifacts_dir)):
        path = os.path.join(artifacts_dir, name)
        if os.path.isfile(path) and not name.startswith("run-bindings"):
            artifacts[name] = sha(path)

data = {
    "case": case,
    "actor_id": actor_id,
    "user": user,
    "pins": {"guard": guard_pin, "core": core_pin, "object": object_pin},
    "actual": {"guard": guard_actual, "core": core_actual},
    "lab_root": lab,
    "evidence_root": evidence,
    "status_sha256": sha(status_path),
    "artifacts": artifacts,
}
with open(out, "w", encoding="utf-8") as handle:
    handle.write(json.dumps(data, sort_keys=True, indent=2) + "\n")
PYEOF
}

run_verification() {
  local rc=0
  if [ ! -f "$RESULTS_FILE" ]; then
    warn "no status file; verification cannot run"
    return 3
  fi
  python3 "$SCRIPT_DIR/verify_mirror.py" --phase archive --case "$PHASE" \
    --lab "$EVIDENCE_ROOT" --user "$USER_NAME" --actor-id "${ACTOR_ID:-}" \
    --status "$RESULTS_FILE" --gates-json "$ARTIFACTS_DIR/gates.json" \
    > "$EVIDENCE_ROOT/logs/verify.log" 2>&1 || rc=$?
  say ""
  say "## gates ($PHASE)"
  if [ -f "$ARTIFACTS_DIR/gates.json" ]; then
    python3 - "$ARTIFACTS_DIR/gates.json" <<'PYEOF'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    data = json.load(handle)
for name, gate in data["gates"].items():
    print(f"  {gate['result']:<8} {name} ({gate['reason']})")
PYEOF
  fi
  return "$rc"
}

# ---------------------------------------------------------------------------
# Dispatch.
# ---------------------------------------------------------------------------

phase_suffix() {
  case "$1" in
    mirror-off) printf 'off\n' ;;
    mirror-archive-tcp) printf 'tcp\n' ;;
    mirror-archive-udp) printf 'udp\n' ;;
    *) printf 'case\n' ;;
  esac
}

run_all() {
  local case rc worst=0
  for case in mirror-off mirror-archive-tcp mirror-archive-udp; do
    local suffix
    suffix="$(phase_suffix "$case")"
    say ""
    say "## all: $case"
    bash -- "$DRIVER_PATH" --phase "$case" \
      --lab-root "${LAB_ROOT}-${suffix}" \
      --evidence-root "${EVIDENCE_ROOT}-${suffix}" \
      --approved-scope "$APPROVED_SCOPE" \
      --guard-bin "$GUARD_BIN" --guard-sha256 "$GUARD_SHA" \
      --core-bin "$CORE_BIN" --core-sha256 "$CORE_SHA" \
      --object-sha256 "$OBJECT_SHA" --vmid "$VMID" --subnet "$SUBNET" \
      $([ "$KEEP_LAB" -eq 1 ] && echo --keep-lab)
    rc=$?
    case "$rc" in
      2) worst=2 ;;
      1) [ "$worst" -ne 2 ] && worst=1 ;;
      3) [ "$worst" -eq 0 ] && worst=3 ;;
    esac
  done
  return "$worst"
}

dry_run_plan() {
  say ""
  say "## dry run (nothing created, no root required)"
  say "phase:     $PHASE"
  say "api port:  ${API_PORT:-<would allocate a free loopback port>}"
  say "lab root:  ${LAB_ROOT:-<derived at run time>}"
  say "evidence:  ${EVIDENCE_ROOT:-<derived at run time>}"
  say "guard:     ${GUARD_BIN:-<none>} sha256=$( [ -n "$GUARD_BIN" ] && [ -f "$GUARD_BIN" ] && sha256_of "$GUARD_BIN" || echo missing )"
  say "core:      ${CORE_BIN:-<none>} sha256=$( [ -n "$CORE_BIN" ] && [ -f "$CORE_BIN" ] && sha256_of "$CORE_BIN" || echo missing )"
  say "object:    $OBJECT_SHA"
  say "scope:     ${APPROVED_SCOPE:-<none>} (private root-owned Team2 attestation)"
  say "would refuse unless the host owns $MIRROR_TEAM2_ADDRESS (and not $MIRROR_TEAM1_ADDRESS)"
  say "would refuse unless inside a cgroup v2 scope with MemoryMax<=2G and CPUQuota<=200%"
  say "would create one private mount namespace, netns $NS_SRV/$NS_CLI and veth $VETH_SRV/$VETH_CLI on ${SUBNET}.0/30"
  say "would run the fixture server, Guard (mirror config for $PHASE) and Core (loopback API)"
  say "would exercise: $(case "$PHASE" in
    mirror-off) echo 'TCP+UDP round-trips, no mirror resources' ;;
    mirror-archive-tcp) echo 'one TCP service, managed archive, off -> on -> disable' ;;
    mirror-archive-udp) echo 'one UDP service, managed archive, off -> on -> disable' ;;
    all) echo 'the three cases sequentially, each in its own lab' ;;
    preflight) echo 'read-only preflight checks only' ;;
  esac)"
  say "would write evidence under the evidence root and never delete evidence"
  say "acceptance is not this command: mirror_acceptance.py --phase archive <evidence>/status.tsv ..."
  return 0
}

main() {
  parse_args "$@"
  validate_phase
  validate_subnet
  validate_reviewed_pins

  if [ -z "$LAB_ROOT" ] || [ -z "$EVIDENCE_ROOT" ]; then
    local base_token
    base_token="$(make_token)"
    if [ -z "$LAB_ROOT" ]; then
      LAB_ROOT="${MIRROR_LAB_PREFIX}$(date -u +%Y%m%dT%H%M%SZ)-${base_token}"
    fi
    if [ -z "$EVIDENCE_ROOT" ]; then
      EVIDENCE_ROOT="${MIRROR_EVIDENCE_PREFIX}$(date -u +%Y%m%dT%H%M%SZ)-${base_token}"
    fi
  fi
  LAB_ROOT="$(realpath -m -- "$LAB_ROOT")"
  EVIDENCE_ROOT="$(realpath -m -- "$EVIDENCE_ROOT")"

  if [ "$DRY_RUN" -eq 1 ]; then
    TOKEN="dryrun00"
    name_resources
    API_PORT="$(allocate_api_port 2>/dev/null || true)"
    dry_run_plan
    exit 0
  fi

  [ "${!MIRROR_CONFIRM_ENV:-}" = "yes" ] || \
    die "set $MIRROR_CONFIRM_ENV=yes only on the authorized Team2 host"
  require_root
  require_cmd ip ss pgrep python3 getconf sha256sum timeout realpath readlink od tr awk grep sed cut find seq stat chmod

  if [ "$PHASE" = "all" ]; then
    run_all
    exit $?
  fi

  ensure_private_mount_namespace "$@"
  check_bounds
  mirror_team2_identity_check
  [ -n "$APPROVED_SCOPE" ] || die "--approved-scope is required (explicit operator attestation)"
  mirror_approved_scope_check "$APPROVED_SCOPE" "$VMID"

  LAB_UID="$(id -u)"
  TOKEN="$(make_token)"
  name_resources
  ZERO_SRC_PORT=$((30000 + (16#$TOKEN % 20000)))
  API_PORT="$(allocate_api_port)" || \
    die "could not allocate a free loopback API port"
  api_port_valid "$API_PORT" || die "allocated API port is invalid: '$API_PORT'"

  say "## preflight"
  say "host:      $(hostname 2>/dev/null || echo unknown)"
  say "lab:       $LAB_ROOT"
  say "evidence:  $EVIDENCE_ROOT"
  say "phase:     $PHASE"
  say "core uid:  $LAB_UID (allowed_core_uid will be this value)"

  create_lab
  install_cleanup_trap
  capture_netns_baseline
  capture_snapshot "$(baseline_dir)"
  preflight_checks

  local verdict
  verdict="$(preflight_verdict "$PREFLIGHT_FILE")"
  case "$verdict" in
    ok) preflight_record "preflight_gate" PASS "all required checks passed" ;;
    fail) preflight_record "preflight_gate" FAIL "a required preflight check failed" ;;
    *) preflight_record "preflight_gate" "NOT RUN" "a required preflight check is unproven" ;;
  esac

  if [ "$verdict" != "ok" ]; then
    warn "preflight verdict is $verdict; the case phase did not run"
  elif [ "$PHASE" = "preflight" ]; then
    say "preflight only; no case phase selected"
  else
    case "$PHASE" in
      mirror-off) run_mirror_off ;;
      mirror-archive-tcp) run_archive_case tcp ;;
      mirror-archive-udp) run_archive_case udp ;;
    esac
  fi

  cleanup_owned || warn "an owned resource survived or changed identity"
  compare_baseline || true
  write_host_attestation "$ARTIFACTS_DIR/host-attestation.json"
  # A failed/unproven preflight keeps the lab for inspection; a completed case
  # removes the runtime lab after the evidence has been captured.
  local finalize_rc=0 sanitize_failed=0
  if [ "$verdict" = "ok" ]; then
    finalize_lab_state success || finalize_rc=$?
  else
    finalize_lab_state keep || finalize_rc=$?
  fi
  # 2 is the fail-closed sanitisation result: never copy, verify, bind or export.
  [ "$finalize_rc" = "2" ] && sanitize_failed=1
  local verify_rc=0
  if [ "$verdict" = "ok" ] && [ "$PHASE" != "preflight" ] && [ "$sanitize_failed" -eq 0 ]; then
    run_verification || verify_rc=$?
    write_run_bindings "$ARTIFACTS_DIR/run-bindings.json" || \
      warn "could not write run bindings"
  fi
  FINALIZED=1

  say ""
  say "## summary"
  say "status:    $RESULTS_FILE"
  say "evidence:  $EVIDENCE_ROOT"
  if [ -f "$RESULTS_FILE" ]; then
    say "PASS=$(result_count PASS) FAIL=$(result_count FAIL) NOT_RUN=$(result_count 'NOT RUN') SKIP=$(result_count SKIP)"
  fi
  say "NOT RUN is not PASS; a green subset is not acceptance."
  if [ "$verdict" != "ok" ]; then
    # A required preflight check failed (1) or is unproven (3); the case phase
    # never ran, so no gate may be reported PASS.
    case "$verdict" in
      fail) exit 1 ;;
      *) exit 3 ;;
    esac
  fi
  if [ "$PHASE" = "preflight" ]; then
    exit 0
  fi
  if [ "$sanitize_failed" -eq 1 ]; then
    say "RESULT: evidence sanitisation failed; nothing was verified, bound or exported."
    exit 1
  fi
  case "$verify_rc" in
    0) exit 0 ;;
    3) exit 3 ;;
    *) exit 1 ;;
  esac
}

baseline_dir() { printf '%s/preflight/baseline\n' "$EVIDENCE_ROOT"; }
postflight_dir() { printf '%s/preflight/postflight\n' "$EVIDENCE_ROOT"; }

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi

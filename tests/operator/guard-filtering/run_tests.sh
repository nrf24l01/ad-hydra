#!/bin/sh
# Guard content-filtering operator harness (Task 10, 2026-12-10 plan).
#
# Starts a lab-only Core+Guard pair with two synthetic echo fixtures, runs the
# scenario, failure and measurement suites, and tears everything down. The lab
# owns its own nft table and state directory; it never touches pre-existing
# services, Docker configuration or firewall rules outside its own table.
#
# Requirements (checked, not assumed):
#   - root (NFQUEUE INLINE verdicts need CAP_NET_ADMIN)
#   - HYDRA_GF_CONFIRM=yes (explicit operator confirmation, like the team1 drivers)
#   - a Rust toolchain (dev build) or prebuilt binaries via HYDRA_GF_BIN_DIR
#   - bash, python3
#
# Usage:
#   HYDRA_GF_CONFIRM=yes sudo sh tests/operator/guard-filtering/run_tests.sh
#
# Result semantics: every scenario prints PASS/FAIL/SKIP with its evidence.
# Anything skipped or unmeasured is recorded as such — a green summary line
# without a matching evidence file is a harness bug, not a product result.

# `pipefail` so a failing suite is not hidden by `tee`'s exit status; without
# it the harness can report status 0 while evidence holds FAIL lines.
set -eu
set -o pipefail

REPO_ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO_ROOT"
LAB_ROOT=${HYDRA_GF_LAB_ROOT:-/tmp/hydra-guard-filtering-lab-$$}
EVIDENCE="$LAB_ROOT/evidence"
LOG_DIR="$LAB_ROOT/logs"
BIN_DIR=${HYDRA_GF_BIN_DIR:-$REPO_ROOT/target/debug}
PROFILE=${HYDRA_GF_BUILD_PROFILE:-debug}

die() { echo "guard-filtering harness: $*" >&2; exit 2; }

[ "$(id -u)" = "0" ] || die "must run as root (NFQUEUE requires CAP_NET_ADMIN); report NOT RUN instead"
[ "${HYDRA_GF_CONFIRM:-}" = "yes" ] || die "set HYDRA_GF_CONFIRM=yes to run"

mkdir -p "$EVIDENCE" "$LOG_DIR"
trap 'cleanup' EXIT INT TERM

PIDS=""
cleanup() {
  for pid in $PIDS; do kill "$pid" 2>/dev/null || true; done
  for pid in $PIDS; do wait "$pid" 2>/dev/null || true; done
  [ "${HYDRA_GF_KEEP:-}" = "yes" ] || rm -rf "$LAB_ROOT"
}

# Core refuses a database whose parent is not an owned private directory.
chmod 700 "$LAB_ROOT"

say() { echo "[harness] $*"; }

# ---------------------------------------------------------------------------
# Build (unless prebuilt binaries were supplied).
# ---------------------------------------------------------------------------
if [ ! -x "$BIN_DIR/hydra-core" ] || [ ! -x "$BIN_DIR/hydra-guard" ]; then
  say "building hydra-core and hydra-guard (features=inline) …"
  (cd "$REPO_ROOT" && cargo build -p hydra-core -p hydra-guard --features hydra-guard/inline)
fi
[ -x "$BIN_DIR/hydra-core" ] || die "hydra-core binary not found at $BIN_DIR"
[ -x "$BIN_DIR/hydra-guard" ] || die "hydra-guard binary not found at $BIN_DIR"

# ---------------------------------------------------------------------------
# Topology: interface + local address + free ports, all read-only probes.
# ---------------------------------------------------------------------------
INTERFACE=$(ip -o -4 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)
[ -n "$INTERFACE" ] || die "no default IPv4 route to derive the capture interface"
LOCAL_ADDR=$(ip -o -4 addr show dev "$INTERFACE" | sed -n 's/.* inet \([^ /]*\).*/\1/p' | head -1)
[ -n "$LOCAL_ADDR" ] || die "no IPv4 address on $INTERFACE"
say "capture interface $INTERFACE ($LOCAL_ADDR)"

pick_port() {
  python3 - "$1" <<'EOF'
import socket, sys
family = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if family == 0 else socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 0))
print(s.getsockname()[1])
s.close()
EOF
}
TCP_PORT=$(pick_port 0)
UDP_PORT=$(pick_port 1)
API_PORT=$(pick_port 0)
say "ports: tcp=$TCP_PORT udp=$UDP_PORT api=$API_PORT"

INSTANCE_ID="gf-lab-$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
GUARD_SOCKET="$LAB_ROOT/run/guard.sock"
mkdir -p "$LAB_ROOT/run" "$LAB_ROOT/guard"

# ---------------------------------------------------------------------------
# Configs: guard.toml (INLINE on) + Core seed snapshot + Core/Proxy env.
# ---------------------------------------------------------------------------
python3 - "$LAB_ROOT" "$INSTANCE_ID" "$INTERFACE" "$LOCAL_ADDR" "$TCP_PORT" "$UDP_PORT" "$GUARD_SOCKET" <<'EOF'
import json, pathlib, sys
sys.path.insert(0, "tests/operator/guard-filtering")
import harness_lib as lib
lab, instance, interface, addr, tcp_port, udp_port, guard_socket = sys.argv[1:]
root = pathlib.Path(lab)
(root / "guard").mkdir(parents=True, exist_ok=True)
(root / "run").mkdir(parents=True, exist_ok=True)
guard_toml = lib.render_guard_config(
    socket_path=guard_socket,
    state_file=str(root / "guard" / "last-good.json"),
    spool_path=str(root / "guard" / "spool"),
    instance_id=instance,
    interface=interface,
    local_address=addr,
    tcp_port=int(tcp_port),
    udp_port=int(udp_port),
    inline_enabled=True,
    queue_start=21000,
)
(root / "guard" / "guard.toml").write_text(guard_toml)
snapshot = json.loads(lib.render_core_snapshot(1, interface, addr, int(tcp_port), int(udp_port)))
(root / "seed.json").write_text(json.dumps(snapshot))
EOF
[ -f "$LAB_ROOT/guard/guard.toml" ] || die "guard config rendering failed"

# Core API needs HTTPS per deployment contract; use plain HTTP listen for the lab.
# Idempotent: a reused LAB_ROOT already has the user; only "already exists" is
# an acceptable create failure.
CREATE_OUT=$("$BIN_DIR/hydra-core" create user operator "${HYDRA_GF_PASSWORD:-guard-filter-lab-passw0rd}" \
  --database "$LAB_ROOT/db" --key "$LAB_ROOT/key" 2>&1) || {
  printf '%s\n' "$CREATE_OUT" >"$LOG_DIR/core-cli.log"
  printf '%s' "$CREATE_OUT" | grep -q "already exists" || die "lab user create failed: $CREATE_OUT"
}
printf '%s\n' "$CREATE_OUT" >"$LOG_DIR/core-cli.log"

say "starting fixture echo services …"
python3 "$REPO_ROOT/tests/operator/guard-filtering/fixture_service.py" \
  --log "$LAB_ROOT/received.jsonl" --tcp-port "$TCP_PORT" --udp-port "$UDP_PORT" \
  >"$LOG_DIR/fixture.log" 2>&1 &
FIXTURE_PID=$!
PIDS="$PIDS $FIXTURE_PID"

say "starting Core …"
"$BIN_DIR/hydra-core" --guard-socket "$GUARD_SOCKET" serve --listen "127.0.0.1:$API_PORT" --origin "https://hydra.gf-lab.test" \
  --snapshot "$LAB_ROOT/seed.json" --database "$LAB_ROOT/db" --key "$LAB_ROOT/key" >"$LOG_DIR/core.log" 2>&1 &
CORE_PID=$!
PIDS="$PIDS $CORE_PID"

wait_http() {
  # Core exposes no /health; any well-formed HTTP response (even 401/404)
  # proves the management API is serving.
  for _ in $(seq 1 200); do
    python3 - "$1" <<'PYEOF' && return 0
import http.client, sys
try:
    c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=1)
    c.request("GET", "/api/v1/traffic/flows")
    c.getresponse().read()
except OSError:
    raise SystemExit(1)
PYEOF
    sleep 0.1
  done
  return 1
}
wait_http "$API_PORT" || die "Core API did not become reachable; see $LOG_DIR/core.log"

say "starting Guard (INLINE enabled) …"
"$BIN_DIR/hydra-guard" --config "$LAB_ROOT/guard/guard.toml" >"$LOG_DIR/guard.log" 2>&1 &
GUARD_PID=$!
PIDS="$PIDS $GUARD_PID"
sleep 2
kill -0 "$GUARD_PID" 2>/dev/null || die "Guard exited during startup; see $LOG_DIR/guard.log"

# ---------------------------------------------------------------------------
# Run the suites.
# ---------------------------------------------------------------------------
export HYDRA_GF_API_PORT="$API_PORT"
export HYDRA_GF_TCP_PORT="$TCP_PORT"
export HYDRA_GF_UDP_PORT="$UDP_PORT"
export HYDRA_GF_RECEIVED_LOG="$LAB_ROOT/received.jsonl"
export HYDRA_GF_GUARD_PID="$GUARD_PID"
export HYDRA_GF_INSTANCE_ID="$INSTANCE_ID"
export HYDRA_GF_GUARD_CONFIG="$LAB_ROOT/guard/guard.toml"
export HYDRA_GF_EVIDENCE="$EVIDENCE"
export HYDRA_GF_PASSWORD="${HYDRA_GF_PASSWORD:-guard-filter-lab-passw0rd}"
export HYDRA_GF_FILTERS_REVISION="1"

STATUS=0
python3 "$REPO_ROOT/tests/operator/guard-filtering/test_filtering.py" | tee "$EVIDENCE/test_filtering.log" || STATUS=1
python3 "$REPO_ROOT/tests/operator/guard-filtering/test_failures.py" | tee "$EVIDENCE/test_failures.log" || STATUS=1
python3 "$REPO_ROOT/tests/operator/guard-filtering/measure.py" | tee "$EVIDENCE/measure.log" || STATUS=1

say "done; evidence in $EVIDENCE (status $STATUS)"
exit "$STATUS"

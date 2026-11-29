#!/bin/sh
# Two-process smoke for the Task 8 bounded capture body route.
#
# Starts a real Proxy (capture enabled) and a real Core, then drives the public
# HTTP route. It asserts the *wiring* (auth, audit, Proxy UDS client, error
# vocabulary). It can only assert real bytes once capture rows reach Core, which
# requires the durable consumer wiring (Task 11) to set
# `StreamTelemetryRequest.capture_protocol_version` on the live path.
#
# Usage: scripts/smoke-capture-body.sh
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
work=${SMOKE_DIR:-/tmp/hydra-smoke}
port=${SMOKE_PORT:-18080}
upstream_port=19011
proxy_port=19010

# Ignore any user curlrc (write-out/timing blocks corrupt JSON assertions).
curl() { command curl -q "$@"; }

rm -rf "$work"
mkdir -p "$work/proxy" "$work/core"
chmod 700 "$work" "$work/proxy" "$work/core"

cleanup() {
    [ -n "${proxy_pid:-}" ] && kill "$proxy_pid" 2>/dev/null || true
    [ -n "${core_pid:-}" ] && kill "$core_pid" 2>/dev/null || true
    [ -n "${upstream_pid:-}" ] && kill "$upstream_pid" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# 1. Origin server with a known 1 KiB body.
python3 - "$upstream_port" <<'PY' &
import http.server, sys, threading
body = bytes((i % 251) for i in range(1024))
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
upstream_pid=$!

cat >"$work/proxy.json" <<JSON
{
  "flag_pattern": null,
  "socket": "$work/proxy/proxy.sock",
  "state_file": "$work/proxy/last-good.json",
  "limits": { "max_flows": 256, "udp_idle_ms": 30000, "tcp_idle_ms": 300000, "connect_timeout_ms": 3000 },
  "capture": {
    "enabled": true,
    "path": "$work/proxy/capture-store",
    "quota_bytes": 33554432,
    "ttl_ms": 600000,
    "ram_bytes": 4194304,
    "ram_threshold": 262144,
    "append_chunks": 64,
    "append_bytes": 1048576,
    "workers": 1,
    "jobs": 16,
    "metadata_bytes": 1048576,
    "gate_ms": 50
  },
  "snapshot": {
    "revision": 1,
    "services": [
      {
        "id": "smoke-http",
        "transport": "tcp",
        "listen_address": "127.0.0.1:$proxy_port",
        "upstream_address": "127.0.0.1:$upstream_port",
        "protocol_id": "http",
        "enabled": true
      }
    ]
  }
}
JSON

"$root/target/debug/hydra-proxy" --config "$work/proxy.json" >"$work/proxy.log" 2>&1 &
proxy_pid=$!

# 2. Core.
for _ in $(seq 1 100); do [ -S "$work/proxy/proxy.sock" ] && break; sleep 0.1; done
"$root/target/debug/hydra-core" \
    --socket "$work/proxy/proxy.sock" \
    --database "$work/core/hydra.sqlite3" \
    --key "$work/core/jwt.pem" \
    serve --listen "127.0.0.1:$port" --origin "https://127.0.0.1:$port" \
    >"$work/core.log" 2>&1 &
core_pid=$!

for _ in $(seq 1 200); do
    curl -fsS "http://127.0.0.1:$port/openapi.yaml" >/dev/null 2>&1 && break
    sleep 0.1
done

# 3. Bootstrap an operator and log in.
"$root/target/debug/hydra-core" --database "$work/core/hydra.sqlite3" \
    --key "$work/core/jwt.pem" create user smoke-owner "correct horse battery" >/dev/null 2>&1 || true
token=$(curl -fsS -X POST "http://127.0.0.1:$port/api/v1/auth/login" \
    -H 'content-type: application/json' \
    -H "origin: https://127.0.0.1:$port" \
    -d '{"username":"smoke-owner","password":"correct horse battery"}' |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
[ -n "$token" ] || { echo "FAIL: no access token"; exit 1; }

# 4. Real traffic through the Proxy so the capture store has a message.
curl -fsS "http://127.0.0.1:$proxy_port/smoke" -o "$work/origin.bin" >/dev/null
sleep 1

# 5. Route assertions.
code=$(curl -s -o "$work/anon.json" -w '%{http_code}' \
    "http://127.0.0.1:$port/api/v1/traffic/messages/nope/body")
[ "$code" = "401" ] || { echo "FAIL: anonymous body read => $code"; exit 1; }

code=$(curl -s -o "$work/unknown.json" -w '%{http_code}' \
    -H "authorization: Bearer $token" \
    "http://127.0.0.1:$port/api/v1/traffic/messages/nope/body")
[ "$code" = "404" ] || { echo "FAIL: unknown message => $code"; exit 1; }
grep -q '"not_found"' "$work/unknown.json" || { echo "FAIL: wrong 404 code"; exit 1; }

code=$(curl -s -o "$work/badlimit.json" -w '%{http_code}' \
    -H "authorization: Bearer $token" \
    "http://127.0.0.1:$port/api/v1/traffic/messages/nope/body?limit=262145")
[ "$code" = "400" ] || { echo "FAIL: oversized limit => $code"; exit 1; }

# 6. Byte path: only reachable once capture rows reach Core (Task 11 wiring).
flows=$(curl -fsS -H "authorization: Bearer $token" \
    "http://127.0.0.1:$port/api/v1/traffic/flows" || true)
if printf '%s' "$flows" | grep -q '"items":\[\]'; then
    echo "PARTIAL: no capture rows in Core yet (durable consumer not wired); route wiring verified"
    exit 0
fi
flow=$(printf '%s' "$flows" | python3 -c 'import json,sys; print(json.load(sys.stdin)["items"][0]["flow_id"])')
msgs=$(curl -fsS -H "authorization: Bearer $token" \
    "http://127.0.0.1:$port/api/v1/traffic/flows/$flow/messages")
message=$(printf '%s' "$msgs" | python3 -c 'import json,sys; d=json.load(sys.stdin)["items"]; print(d[0]["message_id"] if d else "")')
[ -n "$message" ] || { echo "PARTIAL: flow has no captured messages yet"; exit 0; }
enc=$(python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$message")
code=$(curl -sS -D "$work/body.headers" -H "authorization: Bearer $token" \
    "http://127.0.0.1:$port/api/v1/traffic/messages/$enc/body?offset=0&limit=65536" \
    -o "$work/body.bin" -w '%{http_code}')
if [ "$code" = "404" ]; then
    # A row with no raw reference is a legacy parsed message: 404 is the
    # correct "no captured bytes" answer, and 503 would be a lie.
    grep -q '"not_found"' "$work/body.bin" || { echo "FAIL: 404 body code"; exit 1; }
    echo "PARTIAL: Core rows are legacy (no body_ref); route answered not_found correctly"
    exit 0
fi
if [ "$code" != "200" ]; then
    echo "FAIL: body route => $code: $(cat "$work/body.bin")"
    exit 1
fi
[ -s "$work/body.bin" ] || { echo "FAIL: empty body"; exit 1; }
grep -qi 'content-type: application/octet-stream' "$work/body.headers" || { echo "FAIL: content type"; exit 1; }
grep -qi 'x-hydra-total-len:' "$work/body.headers" || { echo "FAIL: total-len header"; exit 1; }
grep -qi 'x-hydra-generation:' "$work/body.headers" || { echo "FAIL: generation header"; exit 1; }
grep -qi 'x-hydra-eof:' "$work/body.headers" || { echo "FAIL: eof header"; exit 1; }
echo "PASS: body route served $(wc -c <"$work/body.bin") bytes for $message"

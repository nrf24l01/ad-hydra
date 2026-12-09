#!/usr/bin/env bash
# Guard resilience driver — TB-04 SAT-1 `spool_cap` (production; VM only).
#
# Fix round 2 (independent re-review Critical 2): there is **no stub mode**, no
# stub-dir and no environment lab-prefix override. Every confirmation, scope,
# root, Team1, bounds and private-mount-namespace gate always runs before any
# child process starts or any owned lab is mutated. Unknown flags are refused by
# the parser with exit 2 and no side effect.
#
# Real run (after independent review and a separate runtime authorization):
#
#   HYDRA_GUARD_RESILIENCE_CONFIRM=yes systemd-run --scope --quiet \
#     --unit=hydra-guard-resilience-$(date +%s) \
#     -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% \
#     /root/hydra-guard-resilience-driver/guard-resilience/driver.sh \
#       --case spool_cap \
#       --approved-scope /root/guard-resilience-scope.txt \
#       --lab-root /root/hydra-guard-resilience-$(date -u +%Y%m%dT%H%M%SZ)-token \
#       --core-bin <staged>/bin/hydra-core \
#       --guard-bin <staged>/bin/hydra-guard \
#       --object <staged>/guard-ebpf.o \
#       --probe <staged>/bin/guard-load-only \
#       --config <staged>/config/guard.example.toml \
#       --manifest <staged>/identity-list.json \
#       --identity-review <staged>/identity-review-report.md \
#       --probe-tool <staged>/bin/guard-status-probe \
#       --probe-approval <staged>/approved-tool-handoff.json \
#       --keep-lab
#
# Exit: 0 every required gate PASS; 1 a gate FAILed; 2 refused; 3 a required gate
# is NOT RUN (including the pre-Consumer probe gate) or the case is UNAVAILABLE.
#
# The executed binary path IS the identity path (Critical 3): `--core-bin` and
# `--guard-bin` are hashed, `/proc/<pid>/exe` is verified to resolve to the same
# file, and the postflight re-hashes the same files.
#
# The pre-Consumer GuardStatus measurement is supplied by the separately approved
# tool (`--probe-tool` + `--probe-approval`). Without it, or without the tool
# handoff, `sat_loss_counters_monotonic` is NOT RUN and SAT-1 is INCONCLUSIVE; no
# zero is synthesized. The tool approval is not SAT-1 runtime approval.
#
# `--dry-run` prints the plan and creates nothing.

set -uo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=saturation_lib.sh
source "$SCRIPT_DIR/saturation_lib.sh"
# shellcheck source=resource_lib.sh
source "$SCRIPT_DIR/resource_lib.sh"

readonly DEFAULT_CORE_BIN="${HOME}/.guard-build/artifact/udp-epoch-20261205/bin/hydra-core"
readonly DEFAULT_GUARD_BIN="${HOME}/.guard-build/artifact/udp-epoch-20261205/bin/hydra-guard"
readonly DEFAULT_OBJECT="${HOME}/.guard-build/artifact/udp-epoch-20261205/guard-ebpf.o"
readonly DEFAULT_PROBE="${HOME}/.guard-build/artifact/udp-epoch-20261205/bin/guard-load-only"
readonly DEFAULT_CONFIG="${HOME}/.guard-build/artifact/udp-epoch-20261205/config/guard.example.toml"
# Durable pinned store (round 8). /tmp was cleared twice, so the pinned inputs
# live in /var/tmp/hydra-pinned-20261208 and the defaults point there. The
# original pair manifest 3e1a… is MISSING and is never a fallback.
readonly DURABLE_STORE="/var/tmp/hydra-pinned-20261208"
readonly DEFAULT_MANIFEST="$DURABLE_STORE/artifacts/identity-list.json"
readonly DEFAULT_IDENTITY_REVIEW="$DURABLE_STORE/reviews/guard-baseline-identity-review.md"
readonly DEFAULT_PROBE_APPROVAL="$DURABLE_STORE/approved-tool-handoff.json"

CASE=""
DRY_RUN=0
APPROVED_SCOPE=""
CORE_BIN="$DEFAULT_CORE_BIN"
GUARD_BIN="$DEFAULT_GUARD_BIN"
OBJECT="$DEFAULT_OBJECT"
PROBE="$DEFAULT_PROBE"
GUARD_CONFIG_FILE="$DEFAULT_CONFIG"
MANIFEST="$DEFAULT_MANIFEST"
IDENTITY_REVIEW="$DEFAULT_IDENTITY_REVIEW"
PROBE_TOOL=""
PROBE_APPROVAL=""
TOKEN=""
LAB_UID=""
API_PORT=""
LAB_USER=""
LAB_PASSWORD=""

readonly CASE_SERVICE="guard-udp"
readonly CASE_PORT=21090
ZERO_SRC_PORT=""

usage() {
  cat <<'EOF'
Usage: driver.sh --case spool_cap [options]

  --case NAME             spool_cap (kernel_ring/resource are UNAVAILABLE)
  --dry-run               print the plan; create and start nothing
  --approved-scope PATH   private root-owned scope=guard-resilience attestation
  --lab-root PATH         fresh lab root under /root/hydra-guard-resilience-
  --core-bin PATH         executed hydra-core (also the identity file)
  --guard-bin PATH        executed hydra-guard (also the identity file)
  --object PATH           guard-ebpf.o identity file
  --probe PATH            guard-load-only identity file
  --config PATH           config/guard.example.toml identity file
  --manifest PATH         baseline identity record (bytes pinned to the constant)
  --identity-review PATH  external identity-review report (bytes pinned)
  --probe-tool PATH       reviewed GuardStatus probe executable (6th artifact)
  --probe-approval PATH   approval handoff naming the approved sha
                          (durable path: /var/tmp/hydra-pinned-20261208/approved-tool-handoff.json)
  --keep-lab / --remove-lab
EOF
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --case) CASE="${2:-}"; shift 2 ;;
      --dry-run) DRY_RUN=1; shift ;;
      --approved-scope) APPROVED_SCOPE="${2:-}"; shift 2 ;;
      --lab-root) SAT_LAB_ROOT="${2:-}"; shift 2 ;;
      --core-bin) CORE_BIN="${2:-}"; shift 2 ;;
      --guard-bin) GUARD_BIN="${2:-}"; shift 2 ;;
      --object) OBJECT="${2:-}"; shift 2 ;;
      --probe) PROBE="${2:-}"; shift 2 ;;
      --config) GUARD_CONFIG_FILE="${2:-}"; shift 2 ;;
      --manifest) MANIFEST="${2:-}"; shift 2 ;;
      --identity-review) IDENTITY_REVIEW="${2:-}"; shift 2 ;;
      --probe-tool) PROBE_TOOL="${2:-}"; shift 2 ;;
      --probe-approval) PROBE_APPROVAL="${2:-}"; shift 2 ;;
      --keep-lab) KEEP_LAB=1; shift ;;
      --remove-lab) REMOVE_LAB=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown argument: $1" ;;
    esac
  done
  case "$CASE" in
    spool_cap) ;;
    kernel_ring|resource)
      printf '%s\n' "$(python3 - "$SAT_LIB_DIR" "$CASE" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
import verify_saturation as vs
print(vs.UNAVAILABLE_CASES[sys.argv[2]])
PYEOF
)"
      printf 'exit 3: no root mutation, no lab, no gate claimed\n'
      exit 3
      ;;
    "") die "--case is required" ;;
    *) die "unsupported case: $CASE" ;;
  esac
  if [ -n "$PROBE_TOOL" ] && [ -z "$PROBE_APPROVAL" ]; then
    die "--probe-tool requires --probe-approval (the probe hash is approved by the parent handoff)"
  fi
  if [ -n "$PROBE_APPROVAL" ] && [ ! -f "$PROBE_APPROVAL" ]; then
    die "probe approval file not found: $PROBE_APPROVAL"
  fi
}

print_plan() {
  local caps phases phase gates probe_state
  caps="$(sat_default_caps "$CASE" 2>/dev/null || true)"
  phases="$(sat_case_phases "$CASE")"
  probe_state="absent (sat_loss_counters_monotonic will be NOT RUN)"
  [ -n "$PROBE_TOOL" ] && probe_state="$PROBE_TOOL (approval ${PROBE_APPROVAL:-missing}; hash pinned by the handoff)"
  say "plan (dry-run; nothing is created, started or signalled)"
  say "  case:      $CASE"
  say "  phases:    $phases"
  [ -n "$caps" ] && say "  caps:      $caps"
  say "  transport: udp (service $CASE_SERVICE:$CASE_PORT)"
  say "  executed:  core=$CORE_BIN guard=$GUARD_BIN (same path is the identity)"
  say "  artifacts: object=$OBJECT probe=$PROBE config=$GUARD_CONFIG_FILE"
  say "  identity:  $MANIFEST (bytes pinned to $SAT_TRUSTED_MANIFEST_SHA)"
  say "  review:    $IDENTITY_REVIEW (bytes pinned to $SAT_IDENTITY_REVIEW_SHA)"
  say "  probe:     $probe_state"
  for phase in $phases; do
    gates="$(sat_required_gates "$CASE" "$phase" 2>/dev/null | tr '\n' ' ')"
    [ -n "$gates" ] || continue
    say "  $phase: $gates"
  done
  say "  would run under: systemd-run --scope -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200%"
}

# ---------------------------------------------------------------------------
# Preflight (read-only until the lab root exists; the lab is created after every
# gate below has passed).
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Fixture matrix.
# ---------------------------------------------------------------------------

sat_fixture_matrix() {
  local label="$1" out="$2"
  local tcp_log="$SAT_LAB_ROOT/fixture/client-$label-tcp.jsonl"
  local udp_log="$SAT_LAB_ROOT/fixture/client-$label-udp.jsonl"
  local oos_log="$SAT_LAB_ROOT/fixture/client-$label-oos.jsonl"
  local server_log="$SAT_LAB_ROOT/fixture/server-$label.jsonl"
  sat_start_fixture || return 1
  ip netns exec "$NS_CLI" timeout 60s python3 "$SAT_TEAM1_DIR/fixture.py" client \
    --connect "${SUBNET}.1" --tcp-port "$TCP_PORT" --udp-port "$UDP_PORT" \
    --scope in-scope --transport tcp --out-of-scope-port "$OUT_OF_SCOPE_PORT" \
    --zero-src-port "$ZERO_SRC_PORT" --log "$tcp_log" --max-seconds 30 \
    > "$SAT_LAB_ROOT/logs/client-$label-tcp.log" 2>&1 || true
  ip netns exec "$NS_CLI" timeout 60s python3 "$SAT_TEAM1_DIR/fixture.py" client \
    --connect "${SUBNET}.1" --tcp-port "$TCP_PORT" --udp-port "$UDP_PORT" \
    --scope in-scope --transport udp --out-of-scope-port "$OUT_OF_SCOPE_PORT" \
    --zero-src-port "$ZERO_SRC_PORT" --log "$udp_log" --max-seconds 30 \
    > "$SAT_LAB_ROOT/logs/client-$label-udp.log" 2>&1 || true
  ip netns exec "$NS_CLI" timeout 60s python3 "$SAT_TEAM1_DIR/fixture.py" client \
    --connect "${SUBNET}.1" --tcp-port "$TCP_PORT" --udp-port "$UDP_PORT" \
    --scope out-of-scope --transport udp --out-of-scope-port "$OUT_OF_SCOPE_PORT" \
    --zero-src-port "$ZERO_SRC_PORT" --log "$oos_log" --max-seconds 30 \
    > "$SAT_LAB_ROOT/logs/client-$label-oos.log" 2>&1 || true
  lifecycle_stop "$FIXTURE_PID" || true
  FIXTURE_PID=""
  cp -- "$SAT_LAB_ROOT/fixture/server.jsonl" "$server_log" 2>/dev/null || : > "$server_log"
  python3 - "$SAT_TEAM1_DIR" "$server_log" "$tcp_log" "$udp_log" "$oos_log" "$out" <<'PYEOF'
import hashlib, json, sys
team1, server_p, tcp_p, udp_p, oos_p, out = sys.argv[1:]
sys.path.insert(0, team1)
import verify

def read(path):
    try:
        return [json.loads(line) for line in open(path) if line.strip()]
    except OSError:
        return []

server = read(server_p)
tcp_gates, _ = verify.evaluate_fixture(server, read(tcp_p), read(oos_p), transport="tcp")
udp_gates, _ = verify.evaluate_fixture(server, read(udp_p), read(oos_p), transport="udp")
gates = {}
for source in (tcp_gates, udp_gates):
    for key, value in source.items():
        gates[key] = bool(gates.get(key, True) and value)
recv = sorted({r.get("sha256") for r in server if r.get("event") == "recv" and r.get("sha256")})
json.dump({"ok": bool(gates) and all(gates.values()), "gates": gates,
           "received_digest": hashlib.sha256("".join(recv).encode()).hexdigest()},
          open(out, "w"), indent=2, sort_keys=True)
PYEOF
}

# ---------------------------------------------------------------------------
# Core start.
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# SAT-1 spool_cap.
# ---------------------------------------------------------------------------

sat_run_spool_cap() {
  local artifacts="$SAT_LAB_ROOT/artifacts" config_ok=0
  local t0="$artifacts/spool-t0.json" t1="$artifacts/spool-t1.json" t2="$artifacts/spool-t2.json"
  local pre="$artifacts/fixture-pre.json" post="$artifacts/fixture-post.json"
  local send_out="$artifacts/send.json" sink_out="$artifacts/sink.json"
  local peak_out="$artifacts/spool-peak.json"
  local cg_t0="$artifacts/cgroup-t0.json" cg_t1="$artifacts/cgroup-t1.json" cg_t2="$artifacts/cgroup-t2.json"

  sat_create_netns "sat_network_isolated" || { SAT_ABORT_STAGE=netns; return 0; }
  sat_write_config || { SAT_ABORT_STAGE=config_render; sat_diag config_render FAIL "cannot render the Guard config"; return 0; }
  sat_write_core_snapshot || { SAT_ABORT_STAGE=snapshot_render; sat_diag snapshot_render FAIL "cannot render the Core snapshot"; return 0; }

  sat_config_check && config_ok=1 || config_ok=0
  sat_diag sat_config_check "$( [ "$config_ok" -eq 1 ] && echo PASS || echo FAIL )" \
    "config + snapshot shape validated and hydra-guard --check"

  sat_start_guard || { SAT_ABORT_STAGE=guard_start; return 0; }
  sat_guard_attachment_evidence "$artifacts/guard-attachment.json" || true

  # T0: pre-burst, no Core consumer. The probe measures the Guard's own counters
  # here and learns the instance/epoch pins for t1/t2.
  sat_spool_state "$t0" || { SAT_ABORT_STAGE=spool_t0; sat_diag spool_t0 FAIL "spool state unreadable"; return 0; }
  sat_cgroup_sample "$cg_t0" || sat_diag cgroup_t0 FAIL "T0 cgroup sample unavailable"
  sat_probe_t0 || true

  sat_fixture_matrix pre "$pre" || sat_diag fixture_pre FAIL "pre-burst fixture failed"

  # C2: start the peak sampler BEFORE the traffic burst and wait for it to be
  # ready, so the pre-burst baseline is genuinely sampled. The burst start is
  # recorded only after readiness (sub-second clock, I3).
  local stop_file="$SAT_LAB_ROOT/run/sink.stop"
  local burst_file="$SAT_LAB_ROOT/run/burst-start.epoch"
  local peak_ready="$SAT_LAB_ROOT/run/peak-ready"
  rm -f -- "$stop_file" "$burst_file" "$peak_ready"
  sat_spool_peak_sampler "$peak_out" 65 "$burst_file" 0.25 \
    "$(sat_spool_bytes_now)" "$peak_ready" &
  local peak_pid=$!
  track_pid "$peak_pid"
  local ready_waited=0
  while [ ! -e "$peak_ready" ] && [ "$ready_waited" -lt 200 ]; do
    sleep 0.05
    ready_waited=$((ready_waited + 1))
  done
  if [ ! -e "$peak_ready" ]; then
    sat_diag sat_peak_ready FAIL "the spool peak sampler did not become ready"
  fi

  local burst_start
  burst_start="$(sat_now_epoch)"
  BURST_START_EPOCH="$burst_start"
  printf '%s\n' "$burst_start" > "$burst_file"
  python3 - "$artifacts/pre-burst.json" "${CORE_PID:-}" "$config_ok" "$burst_start" <<'PYEOF'
import json, sys
out, core_pid, config_ok, burst_start = sys.argv[1:]
json.dump({"core_pid": core_pid, "core_absent": core_pid == "",
           "config_ok": config_ok == "1", "burst_start_epoch": float(burst_start),
           "burst_start_rfc3339": None},
          open(out, "w"), indent=2, sort_keys=True)
PYEOF

  ip netns exec "$NS_SRV" timeout 90s python3 "$SAT_LIB_DIR/saturate.py" sink \
    --bind "${SUBNET}.1" --port "$UDP_PORT" --max-seconds 60 \
    --max-bytes 20971520 --stop-file "$stop_file" --out "$sink_out" \
    > "$SAT_LAB_ROOT/logs/sink.log" 2>&1 &
  local sink_pid=$!
  track_pid "$sink_pid"
  sleep 1
  ip netns exec "$NS_CLI" timeout 90s python3 "$SAT_LIB_DIR/saturate.py" send \
    --case spool_cap --connect "${SUBNET}.1" --port "$UDP_PORT" \
    --max-packets 30000 --payload 512 --max-rate 750 --max-seconds 60 \
    --max-bytes 20971520 --out "$send_out" \
    > "$SAT_LAB_ROOT/logs/send.log" 2>&1 || true
  # Record the real traffic end immediately, before the sink is stopped and the
  # sampler drains, so `burst_end` is the load end and not the drain end.
  BURST_END_EPOCH="$(sat_now_epoch)"
  touch "$stop_file"
  stop_pid "$sink_pid" || true
  wait "$peak_pid" 2>/dev/null || true

  # T1: post-burst, still pre-Core. `BURST_END_EPOCH` was recorded at the real
  # traffic end above, so the ordering proof uses the load end, not the drain.
  sat_spool_state "$t1" || true
  sat_cgroup_sample "$cg_t1" || sat_diag cgroup_t1 FAIL "T1 cgroup sample unavailable"
  sat_probe_pinned_point t1 || true

  RECOVERY_BASELINE="$(lifecycle_db_total traffic_messages_zstd 2>/dev/null || echo 0)"

  CORE_START_EPOCH="$(sat_now_epoch)"
  if ! sat_start_core; then
    SAT_ABORT_STAGE=core_start
    sat_diag core_start FAIL "$(sat_core_start_failure_reason)"
    return 0
  fi
  sat_diag core_start PASS "Core management API ready; startup seeding complete"
  # The lab admin user is a separate step with its own attribution. A lock
  # contention here is NOT a Core start failure.
  if ! sat_bootstrap_lab_user; then
    SAT_ABORT_STAGE=bootstrap_user
    return 0
  fi
  sat_diag bootstrap_user PASS "lab admin user created"
  sat_executed_identity "$artifacts/executed-identity.json" "$CORE_PID" "$GUARD_PID" \
    || sat_diag executed_identity FAIL "an executed binary does not match its identity file"

  local epoch durable
  epoch="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("epoch",""))' "$t1" 2>/dev/null || true)"
  durable="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("durable_seq",0))' "$t1" 2>/dev/null || true)"
  if [ -z "$epoch" ]; then
    SAT_ABORT_STAGE=spool_epoch
    sat_diag spool_epoch FAIL "spool epoch is unreadable"
    return 0
  fi
  lifecycle_wait_ack "$epoch" "$durable" 120 || true

  sat_spool_state "$t2" || true
  sat_cgroup_sample "$cg_t2" || sat_diag cgroup_t2 FAIL "T2 cgroup sample unavailable"
  # T2 is the probe's own post-drain GuardStatus (not Core's cached projection).
  sat_probe_pinned_point t2 || true
  sat_probe_finalize || true
  sat_db_evidence "$epoch" "$artifacts/db.json" || true
  sat_api_status "$artifacts/api-t2.json" || sat_diag api_t2 "NOT RUN" \
    "Core cached view is diagnostic only; t2 comes from the probe"
  # D6: bound the per-flow message pagination by the observed durable sequence,
  # so a legitimate burst flow can be exhausted. The larger of T1/T2 is used as a
  # conservative upper bound; the scan still fails closed on any cap.
  sat_flows_scan "$(sat_scan_durable_bound "$t1" "$t2")" \
    || sat_diag flows_scan FAIL "out-of-scope scan unavailable"

  local baseline current waited=0
  baseline="${RECOVERY_BASELINE:-0}"
  sat_fixture_matrix post "$post" || sat_diag fixture_post FAIL "post-burst fixture failed"
  current="$baseline"
  while [ "$waited" -lt 60 ]; do
    current="$(lifecycle_db_total traffic_messages_zstd 2>/dev/null || echo 0)"
    [ "$current" -gt "$baseline" ] && break
    sleep 0.5
    waited=$((waited + 1))
  done
  python3 - "$artifacts/recovery.json" "$baseline" "$current" "$waited" <<'PYEOF'
import json, sys
out, baseline, current, waited = sys.argv[1:]
observed = int(current) > int(baseline)
json.dump({"observed": observed, "baseline": int(baseline), "current": int(current),
           "waited_s": int(waited) / 2,
           "reason": "" if observed else "no new Core rows appeared within the bounded wait"},
          open(out, "w"), indent=2, sort_keys=True)
PYEOF

  SAT_CASE_REACHED_FINALIZE=1
  sat_collect_spool_evidence
}

sat_collect_spool_evidence() {
  local artifacts="$SAT_LAB_ROOT/artifacts"
  python3 - "$SAT_LIB_DIR" "$artifacts" "$LAB_UID" "$SAT_TOKEN" "$GUARD_PID" \
    "$SAT_LAB_ROOT/run/guard.sock" "${BURST_START_EPOCH:-}" \
    "${BURST_END_EPOCH:-}" "${CORE_START_EPOCH:-}" <<'PYEOF'
import json, os, sys
(lib, artifacts, lab_uid, token, guard_pid, probe_socket,
 burst_start_epoch, burst_end_epoch, core_start_epoch) = sys.argv[1:]
sys.path.insert(0, lib)


def load(path, default=None):
    try:
        return json.load(open(path))
    except Exception:
        return default


def starttime(pid):
    try:
        stat = open(f"/proc/{pid}/stat").read()
        return int(stat.rsplit(")", 1)[1].split()[19])
    except Exception:
        return None


t0 = load(os.path.join(artifacts, "spool-t0.json"), {})
t1 = load(os.path.join(artifacts, "spool-t1.json"), {})
t2 = load(os.path.join(artifacts, "spool-t2.json"), {})
pre = load(os.path.join(artifacts, "fixture-pre.json"), {})
post = load(os.path.join(artifacts, "fixture-post.json"), {})
send = load(os.path.join(artifacts, "send.json"), {})
sink = load(os.path.join(artifacts, "sink.json"), {})
peak = load(os.path.join(artifacts, "spool-peak.json"), {})
db = load(os.path.join(artifacts, "db.json"), {})
api = load(os.path.join(artifacts, "api-t2.json"), {})
flows = load(os.path.join(artifacts, "flows.json"), {})
attachment = load(os.path.join(artifacts, "guard-attachment.json"), {})
recovery = load(os.path.join(artifacts, "recovery.json"), {})
config_result = load(os.path.join(artifacts, "config-result.json"), {})
pre_burst = load(os.path.join(artifacts, "pre-burst.json"), {})
executed = load(os.path.join(artifacts, "executed-identity.json"), {})
probe = load(os.path.join(artifacts, "probe-" + token + ".json"), None)
if not isinstance(probe, dict):
    probe = None

cgroup_samples = []
for point, name in (("T0", "cgroup-t0.json"), ("T1", "cgroup-t1.json"), ("T2", "cgroup-t2.json")):
    sample = load(os.path.join(artifacts, name))
    if isinstance(sample, dict):
        sample = dict(sample)
        sample["point"] = point
        cgroup_samples.append(sample)

def with_growth(peak):
    """Annotate the sampler record with the burst growth (peak - baseline)."""
    if not isinstance(peak, dict):
        return peak
    peak = dict(peak)
    base = peak.get("baseline_bytes")
    if type(base) is int and type(peak.get("bytes")) is int:
        peak["growth_bytes"] = max(0, peak["bytes"] - base)
    return peak


evidence = {
    "transport": "udp",
    "config": {
        "spool_quota_bytes": 8388608,
        "history_bytes": 1048576,
        "max_flows": 256,
        "preview_bytes": 128,
        "mirror_enabled": False,
        "socket_mode": 384,
        "allowed_core_uid": config_result.get("allowed_core_uid"),
        "allowed_core_uid_matches": bool(config_result.get("allowed_core_uid_matches")),
        "inspection_mode": "observe",
        "service_port": 21090,
    },
    "config_check_ok": bool(config_result.get("config_ok"))
    and bool(config_result.get("guard_check_ok")),
    "core_snapshot_ok": bool(config_result.get("snapshot_ok")),
    "guard_attachment": attachment,
    "core_absent_during_burst": pre_burst.get("core_absent") is True,
    "burst_start_epoch": float(burst_start_epoch) if burst_start_epoch else None,
    "burst_end_epoch": float(burst_end_epoch) if burst_end_epoch else None,
    "core_start_epoch": float(core_start_epoch) if core_start_epoch else None,
    "probe_socket_path": probe_socket,
    "burst": {
        "packets": send.get("packets", 0),
        "payload": send.get("payload", 0),
        "bytes": send.get("bytes", 0),
        "elapsed_s": send.get("elapsed_s", 0.0),
        "rate_pps": send.get("rate_pps", 0.0),
    },
    "sender": {"packets": send.get("packets", 0), "bytes": send.get("bytes", 0),
               "digest": send.get("digest", "")},
    "sink": {"packets": sink.get("packets", 0), "bytes": sink.get("bytes", 0),
             "digest": sink.get("digest", "")},
    "fixture": {
        "pre_ok": bool(pre.get("ok")),
        "post_ok": bool(post.get("ok")),
        "digests_equal": bool(pre.get("received_digest"))
        and pre.get("received_digest") == post.get("received_digest"),
        "zero_byte": bool((pre.get("gates") or {}).get("udp_zero_byte_received")),
        "out_of_scope": bool((pre.get("gates") or {}).get("out_of_scope_exercised")),
    },
    "spool_t0": t0,
    "spool_t1": t1,
    "spool_t2": t2,
    "spool_peak": with_growth(peak),
    "cgroup_samples": cgroup_samples,
    "db": db,
    "api_t2": api,
    "probe": probe,
    "recovery": recovery,
    "out_of_scope_scan": flows,
    "out_of_scope_port": 21999,
    "expected_instance_id": "guard-resilience-" + token,
    "executed_identity": executed,
    "guard_starttime": starttime(guard_pid),
}
json.dump(evidence, open(os.path.join(artifacts, "evidence.json"), "w"),
          indent=2, sort_keys=True)
PYEOF
  sat_evaluate "$CASE" "$artifacts/evidence.json" saturation
}

# ---------------------------------------------------------------------------
# Evaluation / postflight.
# ---------------------------------------------------------------------------

sat_evaluate() {
  local case="$1" evidence="$2" phase="$3"
  local gates="$SAT_LAB_ROOT/artifacts/gates.tsv"
  local diag="$SAT_LAB_ROOT/artifacts/diagnostics.tsv"
  python3 "$SAT_LIB_DIR/verify_saturation.py" evaluate --case "$case" \
    --evidence "$evidence" --out "$gates" --diagnostics "$diag" \
    > "$SAT_LAB_ROOT/logs/evaluate.log" 2>&1 || true
  local gate result reason
  while IFS=$'\t' read -r gate result reason; do
    [ -n "$gate" ] || continue
    case "$gate" in gate|'# '*) continue ;; esac
    reason="${reason//$'\t'/ }"
    record "$phase" "$gate" "$result" "$reason"
  done < "$gates"
  sat_fill_missing_not_run "$case" "$phase" "the producer recorded no result for this gate"
}

sat_postflight() {
  # The artifact gate re-hashes the executed files, reads the executed identity and
  # records the verdict. `sat_postflight_artifacts` owns the PASS/FAIL/NOT RUN split
  # (round-12 B1), so the emitted result column is exactly one of those tokens.
  sat_postflight_artifacts
  local pins
  pins="$(find /sys/fs/bpf -mindepth 1 2>/dev/null | wc -l | tr -d ' ')"
  if [ "${SAT_BPF_PINS_BEFORE:-0}" = "$pins" ]; then
    record postflight "no_bpf_pin_created" PASS "/sys/fs/bpf pin count unchanged ($pins)"
  else
    record postflight "no_bpf_pin_created" FAIL \
      "/sys/fs/bpf pin count changed ${SAT_BPF_PINS_BEFORE:-0} -> $pins"
  fi
  if grep -Fq -- "$SAT_LAB_ROOT" /proc/self/mounts 2>/dev/null; then
    record postflight "no_stale_lab_mount" FAIL "a lab path is still mounted"
  else
    record postflight "no_stale_lab_mount" PASS "no lab path in the mount table"
  fi
  if cleanup_owned; then
    record postflight "owned_resources_released" PASS "all recorded PIDs and netns released"
  else
    record postflight "owned_resources_released" FAIL "an owned process or netns survived"
  fi
  sat_fill_missing_not_run "$CASE" preflight "the producer recorded no preflight result for this gate"
  record postflight "$HOST_GATE" "NOT RUN" "$HOST_PENDING_MARKER; run finalize after an independent host measurement"
  local phase notrun_reason
  notrun_reason="$(sat_not_run_reason)"
  for phase in $(sat_case_phases "$CASE"); do
    [ "$phase" = "preflight" ] && continue
    sat_fill_missing_not_run "$CASE" "$phase" "$notrun_reason"
  done
}

sat_finalize_hint() {
  say ""
  say "## evidence"
  say "raw status: $SAT_LAB_ROOT/status.tsv"
  say "diagnostics: $SAT_LAB_ROOT/artifacts/diagnostics.tsv"
  say "executed identity: $SAT_LAB_ROOT/artifacts/executed-identity.json"
  say "next: verify_saturation.py finalize --case $CASE --status $SAT_LAB_ROOT/status.tsv \\"
  say "        --host-before <before> --host-after <after> \\"
  say "        --source-manifest $SAT_LAB_ROOT/artifacts/source-manifest.txt \\"
  say "        --artifact-manifest $MANIFEST --git-head <HEAD> \\"
  say "        --executed-identity $SAT_LAB_ROOT/artifacts/executed-identity.json \\"
  say "        --out $SAT_LAB_ROOT/attestation.json"
  say "then: verify_saturation.py acceptance --case $CASE --status $SAT_LAB_ROOT/status.tsv \\"
  say "        --attestation $SAT_LAB_ROOT/attestation.json"
}

main() {
  parse_args "$@"
  if [ "$DRY_RUN" -eq 1 ]; then
    print_plan
    exit 0
  fi
  # Every gate below always runs, before any child process or owned lab.
  sat_require_confirm
  require_root
  team1_identity_check
  sat_scope_check "$APPROVED_SCOPE"
  sat_ensure_private_mount_namespace "$@"

  TOKEN="$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
  export SAT_TOKEN="$TOKEN"
  LAB_UID="$(id -u)"
  ZERO_SRC_PORT=$((30000 + (16#$TOKEN % 20000)))
  NS_SRV="vr${TOKEN}-s"
  NS_CLI="vr${TOKEN}-c"
  VETH_SRV="vr${TOKEN}s"
  VETH_CLI="vr${TOKEN}c"
  SAT_CASE="$CASE"

  say ""
  say "## preflight (read-only, before any owned lab)"
  # Install the cleanup trap BEFORE the buffer is created so a later
  # `sat_prepare_lab_root` failure cannot leak the private temp directory.
  sat_install_cleanup_trap
  if ! sat_preflight_readonly; then
    say "read-only preflight failed; no lab was created"
    sat_preflight_buffer_cleanup
    sat_finalize_hint
    # A supplied-but-invalid probe is a refusal (2); any other preflight failure
    # is a FAIL (1). Never a silent skip.
    exit "${SAT_PREFLIGHT_EXIT:-1}"
  fi

  sat_prepare_lab_root
  RESULTS_FILE="$SAT_LAB_ROOT/status.tsv"
  PREFLIGHT_FILE="$SAT_LAB_ROOT/preflight/preflight.tsv"
  printf 'phase\tgate\tresult\treason\n' > "$RESULTS_FILE"

  SAT_BPF_PINS_BEFORE="$(find /sys/fs/bpf -mindepth 1 2>/dev/null | wc -l | tr -d ' ')"

  if ! sat_preflight_record; then
    say "preflight recording failed; refusing to start the case"
    sat_finalize_hint
    final_exit_code
    exit $?
  fi

  sat_run_spool_cap
  sat_postflight
  sat_finalize_hint
  final_exit_code
}

main "$@"
#!/usr/bin/env bash
# The five TB-02b lifecycle cases. Sourced by driver.sh; never executed alone.
#
# Each case runs in one fresh lab, records its shell-owned gates exactly once,
# then calls the Python evaluator for its Python-owned gates. A missing gate is
# filled NOT RUN by driver.sh; it is never silently omitted or called PASS.
#
# shellcheck shell=bash

E1=""
E2=""
ACK_BEFORE=""
DURABLE_BEFORE=""
INSTANCE_BEFORE=""
APPLIED_BEFORE=""
MESSAGES_BEFORE=0
SPOOL_DURABLE_BEFORE=""

lifecycle_json_get() {
  local file="$1" path="$2"
  python3 - "$file" "$path" <<'PYEOF' 2>/dev/null || true
import json, sys
try:
    data = json.load(open(sys.argv[1], "r", encoding="utf-8"))
except Exception:
    raise SystemExit(0)
cur = data
for part in sys.argv[2].split("."):
    if not part:
        continue
    if isinstance(cur, dict):
        cur = cur.get(part)
    else:
        cur = None
        break
if cur is None:
    print("")
elif isinstance(cur, bool):
    print("true" if cur else "false")
else:
    print(cur)
PYEOF
}

lifecycle_guard_alive() {
  [ -n "${GUARD_PID:-}" ] && pid_alive "$GUARD_PID"
}

lifecycle_core_alive() {
  [ -n "${CORE_PID:-}" ] && pid_alive "$CORE_PID"
}

lifecycle_record_core_survives() {
  if lifecycle_core_alive; then
    record lifecycle "core_survives_guard_restart" PASS "Core pid $CORE_PID still alive"
  else
    record lifecycle "core_survives_guard_restart" FAIL "Core died with Guard"
  fi
}

lifecycle_stop_guard_checked() {
  if [ -z "${GUARD_PID:-}" ] || ! pid_alive "$GUARD_PID"; then
    record lifecycle "guard_stopped_clean" FAIL "no live owned Guard process to stop"
    return 1
  fi
  if ! lifecycle_stop "$GUARD_PID"; then
    record lifecycle "guard_stopped_clean" FAIL "stop_pid refused or failed for pid $GUARD_PID"
    return 1
  fi
  if lifecycle_wait_pid_exit "$GUARD_PID" 5; then
    record lifecycle "guard_stopped_clean" PASS "owned Guard pid $GUARD_PID exited after TERM"
    GUARD_PID=""
    return 0
  fi
  record lifecycle "guard_stopped_clean" FAIL "Guard pid $GUARD_PID survived TERM"
  return 1
}

lifecycle_start_guard_checked() {
  local bin="$1" config="$2" gate="$3"
  if lifecycle_start_guard "$bin" "$config"; then
    record lifecycle "new_guard_pid_owned" PASS \
      "pid $GUARD_PID tracked with start time and executable"
    return 0
  fi
  record lifecycle "$gate" FAIL "Guard launcher failed"
  return 1
}

lifecycle_stop_core_checked() {
  local old_pid="$CORE_PID"
  if [ -z "${CORE_PID:-}" ] || ! pid_alive "$CORE_PID"; then
    record lifecycle "core_stopped_clean" FAIL "no live owned Core process to stop"
    return 1
  fi
  if ! lifecycle_stop "$CORE_PID"; then
    record lifecycle "core_stopped_clean" FAIL "stop_pid refused or failed for pid $CORE_PID"
    return 1
  fi
  if ! lifecycle_wait_pid_exit "$CORE_PID" 5; then
    record lifecycle "core_stopped_clean" FAIL "Core pid $CORE_PID survived TERM"
    return 1
  fi
  if ! lifecycle_wait_api_closed "$API_PORT" 10; then
    record lifecycle "core_stopped_clean" FAIL "Core API port $API_PORT stayed open"
    return 1
  fi
  record lifecycle "core_stopped_clean" PASS \
    "owned Core pid $CORE_PID exited and API port $API_PORT closed"
  CORE_PID=""
  OLD_CORE_PID="$old_pid"
  return 0
}

lifecycle_start_core_checked() {
  local gate="$1" old_pid="${2:-}"
  if lifecycle_start_core "$API_PORT"; then
    if [ -n "$old_pid" ] && [ "$CORE_PID" = "$old_pid" ]; then
      record lifecycle "$gate" FAIL "Core PID was not replaced (still $CORE_PID)"
      return 1
    fi
    if [ -n "$old_pid" ]; then
      record lifecycle "core_pid_replaced_owned" PASS \
        "old pid $old_pid -> new pid $CORE_PID (both tracked)"
    fi
    return 0
  fi
  record lifecycle "$gate" FAIL "Core did not start or its API did not become ready"
  return 1
}

lifecycle_reset_lab_spool() {
  local spool="$LAB_ROOT/guard/spool"
  case "$spool" in
    "$LAB_ROOT/"*) ;;
    *)
      record lifecycle "spool_reset_lab_owned" FAIL \
        "refusing to remove a spool outside the lab root: $spool"
      return 1
      ;;
  esac
  if [ ! -e "$spool" ]; then
    record lifecycle "spool_reset_lab_owned" FAIL "expected lab spool is absent: $spool"
    return 1
  fi
  if ! rm -rf -- "$spool"; then
    record lifecycle "spool_reset_lab_owned" FAIL "could not remove lab-owned spool: $spool"
    return 1
  fi
  record lifecycle "spool_reset_lab_owned" PASS "removed lab-owned spool $spool"
  return 0
}

lifecycle_common_setup() {
  if lifecycle_mount_namespace_is_private; then
    record lifecycle "mount_namespace_private" PASS \
      "mnt=$(readlink /proc/self/ns/mnt) differs from pid1; no shared mounts"
  else
    record lifecycle "mount_namespace_private" FAIL \
      "driver is not in a private mount namespace; refusing to create netns"
    return 1
  fi

  lifecycle_create_netns || return 1

  API_PORT="$(free_loopback_port)" || {
    record lifecycle "core_api_ready" FAIL "no free loopback port"
    return 1
  }

  if python3 "$TEAM1_DIR/case_config.py" render \
        --transport "$TRANSPORT" --lab-root "$LAB_ROOT" --lab-uid "$LAB_UID" \
        --token "$TOKEN" --object-sha "$OBJECT_SHA" --veth "$VETH_SRV" \
        --subnet "$SUBNET" \
        --guard-out "$LAB_ROOT/guard/guard.toml" \
        --core-out "$LAB_ROOT/core/snapshot.json" \
        > "$LAB_ROOT/logs/case-config.log" 2>&1; then
    record lifecycle "case_config_render" PASS \
      "one $TRANSPORT service in Guard config and Core snapshot"
  else
    record lifecycle "case_config_render" FAIL "see logs/case-config.log"
    return 1
  fi

  if python3 "$TEAM1_DIR/case_config.py" check \
        --guard "$LAB_ROOT/guard/guard.toml" \
        --core "$LAB_ROOT/core/snapshot.json" \
        --transport "$TRANSPORT" \
        > "$LAB_ROOT/artifacts/guard-config-check.json" \
        2> "$LAB_ROOT/logs/guard-config-check.log"; then
    record lifecycle "guard_config_single_service" PASS \
      "exactly one $TRANSPORT service in both desired snapshots"
  else
    record lifecycle "guard_config_single_service" FAIL \
      "see artifacts/guard-config-check.json"
    return 1
  fi

  if "$GUARD_BIN" --config "$LAB_ROOT/guard/guard.toml" --check \
        > "$LAB_ROOT/logs/guard-check.log" 2>&1; then
    record lifecycle "guard_config_check" PASS "real --check accepted the generated config"
  else
    record lifecycle "guard_config_check" FAIL "see logs/guard-check.log"
    return 1
  fi

  lifecycle_start_fixture || return 1
  if ! lifecycle_start_guard "$GUARD_BIN" "$LAB_ROOT/guard/guard.toml"; then
    record lifecycle "guard_connected_ready" FAIL "Guard launcher failed"
    return 1
  fi
  # The initial start is in a fresh lab, so waiting for the socket file is safe.
  # Restarts never use this check: the stale socket may still exist.
  if ! wait_for_socket "$LAB_ROOT/run/guard.sock" 15; then
    record lifecycle "guard_connected_ready" FAIL "Guard socket did not appear"
    return 1
  fi
  if ! lifecycle_start_core_checked "core_api_ready"; then
    record lifecycle "core_uid_matches_allowed" FAIL "Core did not start with the lab UID"
    return 1
  fi
  record lifecycle "core_api_ready" PASS "Core API ready on 127.0.0.1:$API_PORT (pid $CORE_PID)"
  record lifecycle "core_uid_matches_allowed" PASS \
    "uid=$LAB_UID (allowed_core_uid=$LAB_UID)"

  lifecycle_bootstrap_user || return 1

  if lifecycle_wait_guard "$LAB_ROOT/artifacts/wait-initial.json" \
        --deadline 60 --require-snapshot-ready; then
    record lifecycle "guard_connected_ready" PASS \
      "Core reports Guard connected with an applied snapshot"
  else
    record lifecycle "guard_connected_ready" FAIL \
      "Guard did not become connected; see logs/wait-guard.log"
    return 1
  fi

  # One out-of-scope exchange is exercised once; the fixture verifier uses it
  # for every case's byte-exact round-trip gate.
  lifecycle_run_client out-of-scope "$LAB_ROOT/fixture/client-out.jsonl" || true
  lifecycle_run_client in-scope "$LAB_ROOT/fixture/client-before.jsonl" || true

  if lifecycle_wait_rows 0 60; then
    record lifecycle "setup_capture_rows" PASS "Core persisted the baseline capture rows"
  else
    record lifecycle "setup_capture_rows" FAIL "no Core rows within 60 s"
    return 1
  fi

  if ! lifecycle_api_status "$LAB_ROOT/artifacts/before-api.json"; then
    record lifecycle "epoch_before_recorded" FAIL "cannot read the Guard status view"
    return 1
  fi
  E1="$(lifecycle_json_get "$LAB_ROOT/artifacts/before-api.json" epoch_id)"
  INSTANCE_BEFORE="$(lifecycle_json_get "$LAB_ROOT/artifacts/before-api.json" instance_id)"
  DURABLE_BEFORE="$(lifecycle_json_get \
    "$LAB_ROOT/artifacts/before-api.json" capture.durable_sequence)"
  APPLIED_BEFORE="$(lifecycle_json_get \
    "$LAB_ROOT/artifacts/before-api.json" applied_revision)"
  if [ -z "$E1" ] || [ -z "$INSTANCE_BEFORE" ]; then
    record lifecycle "epoch_before_recorded" FAIL "Guard status has no epoch/instance"
    return 1
  fi

  if lifecycle_wait_ack "$E1" 1 60; then
    record lifecycle "setup_ack_advanced" PASS "capture_ack($E1) > 0"
  else
    record lifecycle "setup_ack_advanced" FAIL "capture_ack($E1) did not advance within 60 s"
    return 1
  fi

  MESSAGES_BEFORE="$(lifecycle_db_total traffic_messages_zstd)"
  case "$MESSAGES_BEFORE" in ''|*[!0-9]*) MESSAGES_BEFORE=0 ;; esac
  ACK_BEFORE="$(lifecycle_ack_value "$E1")"
  case "$ACK_BEFORE" in ''|*[!0-9]*) ACK_BEFORE=0 ;; esac

  if ! lifecycle_snapshot "$LAB_ROOT/artifacts/before-db.json" "$E1"; then
    record lifecycle "epoch_before_recorded" FAIL "cannot snapshot the lab DB read-only"
    return 1
  fi
  record lifecycle "epoch_before_recorded" PASS \
    "epoch=$E1 instance=$INSTANCE_BEFORE durable=$DURABLE_BEFORE acked=$ACK_BEFORE applied=$APPLIED_BEFORE"
  return 0
}

lifecycle_finish_after_restart() {
  local expected_epoch="$1"
  if ! lifecycle_api_status "$LAB_ROOT/artifacts/after-api.json"; then
    return 1
  fi
  if ! lifecycle_snapshot "$LAB_ROOT/artifacts/after-db.json" "$expected_epoch"; then
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Case 1 — same-epoch Guard restart (build-independent).
# ---------------------------------------------------------------------------

case_guard_restart_same_epoch() {
  lifecycle_common_setup || return 1

  lifecycle_stop_guard_checked || return 1
  lifecycle_start_guard_checked "$GUARD_BIN" "$LAB_ROOT/guard/guard.toml" \
    "guard_restarted" || return 1

  if ! lifecycle_wait_guard "$LAB_ROOT/artifacts/wait-same-epoch.json" \
        --deadline 60 --expect-epoch "$E1" --require-snapshot-ready; then
    record lifecycle "guard_restarted" FAIL \
      "Guard did not report connected with epoch $E1; see logs/wait-guard.log"
    return 1
  fi
  record lifecycle "guard_restarted" PASS \
    "Guard reconnected with epoch $E1 (pid $GUARD_PID)"
  lifecycle_record_core_survives

  # Bounded idle observation: the restart must not spontaneously replay rows.
  lifecycle_idle_window "$LAB_ROOT/artifacts/idle.json" \
    --epoch "$E1" --seconds 5 --step 0.5 \
    --expect-epoch "$E1" --expect-stable-messages "$MESSAGES_BEFORE" || true

  lifecycle_run_client in-scope "$LAB_ROOT/fixture/client-after.jsonl" || true
  lifecycle_wait_rows "$MESSAGES_BEFORE" 60 || true
  lifecycle_fixture_round_trip "fixture_round_trip_after_restart" \
    "$LAB_ROOT/fixture/client-after.jsonl" "$LAB_ROOT/fixture/client-out.jsonl"

  lifecycle_finish_after_restart "$E1" || return 1
  lifecycle_gates "$LAB_ROOT/artifacts/gates.tsv" \
    --idle "$LAB_ROOT/artifacts/idle.json" || return 1
  return 0
}

# ---------------------------------------------------------------------------
# Case 2 — new-epoch Guard restart (requires the reviewed post-fix Guard).
# ---------------------------------------------------------------------------

case_guard_restart_new_epoch() {
  lifecycle_common_setup || return 1
  record lifecycle "guard_build_supports_new_epoch" PASS "$CASE_SUPPORT_REASON"

  lifecycle_stop_guard_checked || return 1
  lifecycle_reset_lab_spool || return 1
  lifecycle_start_guard_checked "$GUARD_BIN" "$LAB_ROOT/guard/guard.toml" \
    "guard_restarted" || return 1

  if ! lifecycle_wait_guard "$LAB_ROOT/artifacts/wait-new-epoch.json" \
        --deadline 60 --expect-epoch-changed-from "$E1" --require-snapshot-ready; then
    record lifecycle "guard_restarted" FAIL \
      "Guard did not report a new epoch; see logs/wait-guard.log"
    return 1
  fi
  record lifecycle "guard_restarted" PASS \
    "Guard reconnected with a new epoch (pid $GUARD_PID)"
  if ! lifecycle_api_status "$LAB_ROOT/artifacts/after-api.json"; then
    return 1
  fi
  E2="$(lifecycle_json_get "$LAB_ROOT/artifacts/after-api.json" epoch_id)"
  lifecycle_record_core_survives

  lifecycle_run_client in-scope "$LAB_ROOT/fixture/client-after.jsonl" || true
  lifecycle_wait_rows "$MESSAGES_BEFORE" 60 || true
  lifecycle_fixture_round_trip "fixture_round_trip_new_epoch" \
    "$LAB_ROOT/fixture/client-after.jsonl" "$LAB_ROOT/fixture/client-out.jsonl"

  lifecycle_snapshot "$LAB_ROOT/artifacts/after-db.json" "${E2:-$E1}" || return 1
  lifecycle_gates "$LAB_ROOT/artifacts/gates.tsv" || return 1
  return 0
}

# ---------------------------------------------------------------------------
# Case 3 — new-epoch Guard restart with an empty spool (mandatory edge).
# ---------------------------------------------------------------------------

case_guard_restart_new_epoch_empty_spool() {
  lifecycle_common_setup || return 1
  record lifecycle "guard_build_supports_new_epoch" PASS "$CASE_SUPPORT_REASON"

  lifecycle_stop_guard_checked || return 1
  lifecycle_reset_lab_spool || return 1
  lifecycle_start_guard_checked "$GUARD_BIN" "$LAB_ROOT/guard/guard.toml" \
    "guard_restarted" || return 1

  if ! lifecycle_wait_guard "$LAB_ROOT/artifacts/wait-empty-spool.json" \
        --deadline 60 --expect-epoch-changed-from "$E1" \
        --expect-durable 0 --expect-acked 0 --require-snapshot-ready; then
    record lifecycle "guard_restarted" FAIL \
      "Guard did not report a new empty epoch; see logs/wait-guard.log"
    return 1
  fi
  record lifecycle "guard_restarted" PASS \
    "Guard reconnected with a new empty epoch (pid $GUARD_PID)"
  if ! lifecycle_api_status "$LAB_ROOT/artifacts/after-api.json"; then
    return 1
  fi
  E2="$(lifecycle_json_get "$LAB_ROOT/artifacts/after-api.json" epoch_id)"
  lifecycle_record_core_survives

  # Bounded observation window, not a proof of "never".
  lifecycle_idle_window "$LAB_ROOT/artifacts/idle.json" \
    --epoch "${E2:-$E1}" --seconds 10 --step 0.5 \
    --expect-epoch "${E2:-$E1}" --expect-durable 0 --expect-acked 0 \
    --expect-no-source --expect-no-reset --expect-no-premature-ack \
    --expect-stable-messages "$MESSAGES_BEFORE" || true

  lifecycle_run_client in-scope "$LAB_ROOT/fixture/client-after.jsonl" || true
  lifecycle_wait_rows "$MESSAGES_BEFORE" 60 || true
  lifecycle_fixture_round_trip "fixture_round_trip_empty_spool" \
    "$LAB_ROOT/fixture/client-after.jsonl" "$LAB_ROOT/fixture/client-out.jsonl"

  lifecycle_snapshot "$LAB_ROOT/artifacts/after-db.json" "${E2:-$E1}" || return 1
  lifecycle_gates "$LAB_ROOT/artifacts/gates.tsv" \
    --idle "$LAB_ROOT/artifacts/idle.json" || return 1
  return 0
}

# ---------------------------------------------------------------------------
# Case 4 — Core restart with Guard running (build-independent).
# ---------------------------------------------------------------------------

case_core_restart() {
  lifecycle_common_setup || return 1

  # The baseline must be a real reading: a failed read must not degrade the
  # advance predicate to "> 0", which would pass without any new capture.
  if ! SPOOL_DURABLE_BEFORE="$(lifecycle_spool_durable "$LAB_ROOT/guard/spool")"; then
    record lifecycle "core_restarted" FAIL \
      "cannot read the spool durable_seq baseline before stopping Core"
    return 1
  fi
  case "$SPOOL_DURABLE_BEFORE" in
    ''|*[!0-9]*)
      record lifecycle "core_restarted" FAIL \
        "spool durable_seq baseline is not numeric: '$SPOOL_DURABLE_BEFORE'"
      return 1
      ;;
  esac

  local old_core_pid="$CORE_PID"
  lifecycle_stop_core_checked || return 1

  # Guard must keep capturing while Core is down.
  lifecycle_run_client in-scope "$LAB_ROOT/fixture/client-during-core-down.jsonl" || true
  if ! lifecycle_wait_spool_durable "$LAB_ROOT/guard/spool" \
        "$SPOOL_DURABLE_BEFORE" 60; then
    record lifecycle "core_restarted" FAIL \
      "Guard durable_sequence did not advance while Core was down"
    return 1
  fi
  lifecycle_snapshot "$LAB_ROOT/artifacts/during-db.json" "$E1" || true

  if ! lifecycle_start_core_checked "core_restarted" "$old_core_pid"; then
    return 1
  fi
  if ! lifecycle_wait_guard "$LAB_ROOT/artifacts/wait-after-core.json" \
        --deadline 60 --expect-epoch "$E1" --require-snapshot-ready; then
    record lifecycle "core_restarted" FAIL \
      "Guard did not reattach with epoch $E1 after Core restart"
    return 1
  fi
  record lifecycle "core_restarted" PASS \
    "Core API ready on 127.0.0.1:$API_PORT and Guard reattached with epoch $E1"

  lifecycle_run_client in-scope "$LAB_ROOT/fixture/client-after.jsonl" || true
  lifecycle_wait_rows "$MESSAGES_BEFORE" 60 || true
  lifecycle_fixture_round_trip "fixture_round_trip_after_core_restart" \
    "$LAB_ROOT/fixture/client-after.jsonl" "$LAB_ROOT/fixture/client-out.jsonl"

  if lifecycle_guard_alive; then
    record lifecycle "guard_survives_core_restart" PASS "Guard pid $GUARD_PID still alive"
  else
    record lifecycle "guard_survives_core_restart" FAIL "Guard died with Core"
  fi

  lifecycle_finish_after_restart "$E1" || return 1
  lifecycle_gates "$LAB_ROOT/artifacts/gates.tsv" \
    --during-db "$LAB_ROOT/artifacts/during-db.json" || return 1
  return 0
}

# ---------------------------------------------------------------------------
# Case 5 — in-place upgrade with a distinct approved old/new pair.
# ---------------------------------------------------------------------------

lifecycle_write_bad_config() {
  local good="$1" bad="$2"
  python3 - "$good" "$bad" <<'PYEOF' > "$LAB_ROOT/logs/bad-config.log" 2>&1
import sys
source, target = sys.argv[1:]
text = open(source, "r", encoding="utf-8").read()
# The Guard config validates 8 MiB..512 MiB; 1024 is deliberately invalid.
if "spool_quota_bytes" not in text:
    raise SystemExit("generated config has no spool_quota_bytes")
lines = []
for line in text.splitlines():
    if line.strip().startswith("spool_quota_bytes"):
        lines.append("spool_quota_bytes = 1024")
    else:
        lines.append(line)
open(target, "w", encoding="utf-8").write("\n".join(lines) + "\n")
PYEOF
}

case_upgrade_in_place() {
  lifecycle_common_setup || return 1
  record lifecycle "guard_build_supports_new_epoch" PASS "$CASE_SUPPORT_REASON"

  local lab_guard="$LAB_ROOT/bin/hydra-guard-new"
  cp -- "$GUARD_NEW_BIN" "$lab_guard" || {
    record lifecycle "guard_new_binary_verified" FAIL "cannot copy the new Guard into the lab"
    return 1
  }
  chmod 700 -- "$lab_guard"
  if [ "$(sha256_of "$lab_guard")" = "$GUARD_NEW_SHA" ]; then
    record lifecycle "guard_new_binary_verified" PASS "sha256=$GUARD_NEW_SHA"
  else
    record lifecycle "guard_new_binary_verified" FAIL \
      "lab copy sha256 does not match the approved new Guard"
    return 1
  fi

  lifecycle_stop_guard_checked || return 1
  lifecycle_start_guard_checked "$lab_guard" "$LAB_ROOT/guard/guard.toml" \
    "guard_restarted" || return 1
  if ! lifecycle_wait_guard "$LAB_ROOT/artifacts/wait-upgrade.json" \
        --deadline 60 --expect-epoch "$E1" --require-snapshot-ready; then
    record lifecycle "guard_restarted" FAIL \
      "new Guard did not report connected with the preserved epoch"
    return 1
  fi
  record lifecycle "guard_restarted" PASS \
    "new Guard reconnected with the preserved epoch $E1 (pid $GUARD_PID)"
  lifecycle_record_core_survives

  lifecycle_run_client in-scope "$LAB_ROOT/fixture/client-after.jsonl" || true
  lifecycle_wait_rows "$MESSAGES_BEFORE" 60 || true
  # The upgrade must commit the post-restart capture. Wait (bounded) for the ACK
  # to advance past the pre-upgrade floor; the Python gate below evaluates the
  # truthful result, so a timeout here is not silently treated as success.
  lifecycle_wait_ack "$E1" $((ACK_BEFORE + 1)) 60 || true
  lifecycle_fixture_round_trip "fixture_round_trip_upgrade" \
    "$LAB_ROOT/fixture/client-after.jsonl" "$LAB_ROOT/fixture/client-out.jsonl"

  # Bad config: --check must fail, the run must fail, and the live socket/state
  # must survive. This is "refuse to start and keep last-known-good", not an
  # automatic rollback feature.
  local bad="$LAB_ROOT/guard/bad.toml"
  lifecycle_write_bad_config "$LAB_ROOT/guard/guard.toml" "$bad" || {
    record lifecycle "guard_restarted" FAIL "cannot write the lab bad config"
    return 1
  }
  local socket_before socket_after check_rc run_rc socket_preserved=0
  local live_alive=0 state_preserved=0 after_epoch after_instance after_applied
  socket_before="$(stat -c '%i %Y' "$LAB_ROOT/run/guard.sock" 2>/dev/null || echo missing)"
  if "$lab_guard" --config "$bad" --check \
        > "$LAB_ROOT/logs/bad-config-check.log" 2>&1; then
    check_rc=0
  else
    check_rc=$?
  fi
  timeout 10s "$lab_guard" --config "$bad" \
    > "$LAB_ROOT/logs/bad-config-run.log" 2>&1
  run_rc=$?
  socket_after="$(stat -c '%i %Y' "$LAB_ROOT/run/guard.sock" 2>/dev/null || echo missing)"
  [ "$socket_before" = "$socket_after" ] && socket_preserved=1
  lifecycle_guard_alive && live_alive=1
  if lifecycle_api_status "$LAB_ROOT/artifacts/bad-config-status.json"; then
    after_epoch="$(lifecycle_json_get "$LAB_ROOT/artifacts/bad-config-status.json" epoch_id)"
    after_instance="$(lifecycle_json_get \
      "$LAB_ROOT/artifacts/bad-config-status.json" instance_id)"
    after_applied="$(lifecycle_json_get \
      "$LAB_ROOT/artifacts/bad-config-status.json" applied_revision)"
    if [ "$after_epoch" = "$E1" ] && [ "$after_instance" = "$INSTANCE_BEFORE" ] \
       && [ "$after_applied" = "$APPLIED_BEFORE" ]; then
      state_preserved=1
    fi
  fi
  python3 - "$LAB_ROOT/artifacts/bad-config.json" "$check_rc" "$run_rc" \
    "$socket_preserved" "$live_alive" "$state_preserved" <<'PYEOF'
import json, sys
path, check_rc, run_rc, socket_preserved, live_alive, state_preserved = sys.argv[1:]
json.dump({
    "check_rc": int(check_rc),
    "run_rc": int(run_rc),
    "socket_preserved": socket_preserved == "1",
    "live_guard_alive": live_alive == "1",
    "state_preserved": state_preserved == "1",
}, open(path, "w", encoding="utf-8"), indent=2, sort_keys=True)
PYEOF

  lifecycle_staged_identity "$LAB_ROOT/artifacts/staged-after.json"
  lifecycle_finish_after_restart "$E1" || return 1
  lifecycle_gates "$LAB_ROOT/artifacts/gates.tsv" \
    --staged-before "$LAB_ROOT/artifacts/staged-before.json" \
    --staged-after "$LAB_ROOT/artifacts/staged-after.json" \
    --bad-config "$LAB_ROOT/artifacts/bad-config.json" || return 1
  return 0
}

run_lifecycle_case() {
  case "$1" in
    guard_restart_same_epoch) case_guard_restart_same_epoch ;;
    guard_restart_new_epoch) case_guard_restart_new_epoch ;;
    guard_restart_new_epoch_empty_spool) case_guard_restart_new_epoch_empty_spool ;;
    core_restart) case_core_restart ;;
    upgrade_in_place) case_upgrade_in_place ;;
    *) die "unknown lifecycle case: $1" ;;
  esac
}

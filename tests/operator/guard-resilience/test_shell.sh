#!/usr/bin/env bash
# Pure shell tests for the Guard resilience harness helpers.
#
# No network, no socket, no mount, no BPF, no signal to a real process. The
# driver is never run for a real case: only its refusal path and its read-only
# `--dry-run` plan are exercised, and neither may mutate the host.
#
# Run: bash tests/operator/guard-resilience/test_shell.sh

set -uo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=saturation_lib.sh
source "$HERE/saturation_lib.sh"

FAILS=0
ok() { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; FAILS=$((FAILS + 1)); }
expect_eq() {
  if [ "$1" = "$2" ]; then ok "$3"; else bad "$3 (got '$1', want '$2')"; fi
}

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

# ---------------------------------------------------------------------------
# Pure burst cap decisions.
# ---------------------------------------------------------------------------

if sat_burst_caps_ok 30000 512 750 60 $((20 * 1024 * 1024)); then
  ok "caps: the SAT-1 burst is within the hard caps"
else
  bad "caps: the SAT-1 burst was refused"
fi
if sat_burst_caps_ok 30001 512 750 60 $((20 * 1024 * 1024)); then
  bad "caps: an over-cap packet count was accepted"
else
  ok "caps: an over-cap packet count is refused"
fi
if sat_burst_caps_ok 30000 513 750 60 $((20 * 1024 * 1024)); then
  bad "caps: an over-cap payload was accepted"
else
  ok "caps: an over-cap payload is refused"
fi
if sat_burst_caps_ok 30000 512 751 60 $((20 * 1024 * 1024)); then
  bad "caps: an over-cap rate was accepted"
else
  ok "caps: an over-cap rate is refused"
fi
if sat_burst_caps_ok 30000 512 750 61 $((20 * 1024 * 1024)); then
  bad "caps: an over-cap duration was accepted"
else
  ok "caps: an over-cap duration is refused"
fi
if sat_burst_caps_ok 30000 512 750 60 $((20 * 1024 * 1024 + 1)); then
  bad "caps: an over-cap byte budget was accepted"
else
  ok "caps: an over-cap byte budget is refused"
fi
if sat_burst_caps_ok 0 512 750 60 $((20 * 1024 * 1024)); then
  bad "caps: an unbounded zero count was accepted"
else
  ok "caps: an unbounded zero count is refused"
fi
if sat_burst_caps_ok 30000 512 750 60 ""; then
  bad "caps: a missing byte budget was accepted"
else
  ok "caps: a missing byte budget is refused"
fi

# ---------------------------------------------------------------------------
# Loss reason, ACK and pressure decisions.
# ---------------------------------------------------------------------------

expect_eq "$(sat_loss_reason 5 0)" "quota_full" "loss: quota full is classified"
expect_eq "$(sat_loss_reason 0 5)" "queue_full" "loss: queue full is classified"
expect_eq "$(sat_loss_reason 0 0)" "none" "loss: no admission loss is none"
expect_eq "$(sat_loss_reason 1 2)" "quota_full" "loss: quota is preferred over queue"

if sat_ack_ok 5 10; then ok "ack: ack below durable is within"; else bad "ack: ack below durable was refused"; fi
if sat_ack_ok 10 10; then ok "ack: ack equal durable is within"; else bad "ack: ack equal durable was refused"; fi
if sat_ack_ok 11 10; then bad "ack: ack above durable was accepted"; else ok "ack: ack above durable is refused"; fi
if sat_ack_ok "" 10; then bad "ack: a missing ack was accepted"; else ok "ack: a missing ack is refused"; fi

expect_eq "$(sat_spool_pressure 1 0)" "observed" "pressure: quota full observes pressure"
expect_eq "$(sat_spool_pressure 0 8388608)" "observed" "pressure: full spool observes pressure"
expect_eq "$(sat_spool_pressure 0 1024)" "not" "pressure: low spool without quota is not pressure"

# ---------------------------------------------------------------------------
# nft counter normalization: counters are volatile, rules are not (I-5).
# ---------------------------------------------------------------------------

normalize_nft() {
  sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter packets 0 bytes 0/g' | sort
}
a="$(printf 'table inet x {\n chain c { counter packets 10 bytes 20 accept }\n}\n' | normalize_nft)"
b="$(printf 'table inet x {\n chain c { counter packets 99 bytes 200 accept }\n}\n' | normalize_nft)"
c="$(printf 'table inet x {\n chain c { counter packets 10 bytes 20 drop }\n}\n' | normalize_nft)"
if [ "$a" = "$b" ]; then ok "nft: counter-only changes normalize equal"; else
  bad "nft: counter-only changes did not normalize"; fi
if [ "$a" != "$c" ]; then ok "nft: a rule change is still visible"; else
  bad "nft: a rule change was hidden by normalization"; fi

# ---------------------------------------------------------------------------
# Case phases and required gate lists.
# ---------------------------------------------------------------------------

expect_eq "$(sat_case_phases spool_cap)" "preflight saturation postflight" "phases: spool_cap"
expect_eq "$(sat_case_phases kernel_ring)" "preflight kernel-ring postflight" "phases: kernel_ring"
expect_eq "$(sat_case_phases resource)" "preflight idle load soak postflight" "phases: resource"

for gate in sat_case_transport_udp sat_config_tiny_budget sat_guard_ready \
            sat_core_not_consuming_during_burst sat_fixture_bounded \
            sat_service_bytes_unchanged sat_guard_capturing_without_core \
            sat_spool_pressure_observed sat_loss_reported sat_spool_bytes_bounded \
            sat_no_oom sat_core_drains_after_burst sat_ack_within_durable \
            sat_no_semantic_hole sat_no_duplicate_rows sat_capture_source_identity \
            sat_loss_counters_monotonic sat_recovery_capture sat_out_of_scope_untouched \
            sat_no_forward_loss_in_observe; do
  if sat_required_gates spool_cap saturation | grep -Fxq -- "$gate"; then
    ok "contract: spool_cap requires $gate"
  else
    bad "contract: spool_cap is missing $gate"
  fi
done
for gate in kr_case_transport_udp kr_fixture_bounded kr_guard_ready \
            kr_kernel_counters_available kr_reserve_failed_observed \
            kr_counter_monotonic kr_no_semantic_hole kr_service_bytes_unchanged \
            kr_recovery_capture kr_ack_within_durable kr_no_duplicate_rows kr_no_oom; do
  if sat_required_gates kernel_ring kernel-ring | grep -Fxq -- "$gate"; then
    ok "contract: kernel_ring requires $gate"
  else
    bad "contract: kernel_ring is missing $gate"
  fi
done

# ---------------------------------------------------------------------------
# Strict owned-lab-root path decisions.
# ---------------------------------------------------------------------------

expect_eq "$(sat_owned_lab_root_ok "/root/hydra-guard-resilience-abc" "/root/hydra-guard-resilience-")" "ok" \
  "path: a direct child of the owned prefix is removable"
expect_eq "$(sat_owned_lab_root_ok "/root/hydra-guard-resilience-abc/.." "/root/hydra-guard-resilience-")" "traversal" \
  "path: a traversal path is refused"
expect_eq "$(sat_owned_lab_root_ok "/root/other" "/root/hydra-guard-resilience-")" "outside" \
  "path: a path outside the prefix is refused"
expect_eq "$(sat_owned_lab_root_ok "/root/hydra-guard-resilience-" "/root/hydra-guard-resilience-")" "outside" \
  "path: the bare prefix is refused"

# Critical 3: staged-file decisions.
expect_eq "$(sat_staged_file_decision 1 0 0 0755 0)" "ok" \
  "staged: a root-owned non-writable regular file is ok"
expect_eq "$(sat_staged_file_decision 1 1 0 0755 0)" "symlink" \
  "staged: a symlink is refused"
expect_eq "$(sat_staged_file_decision 0 0 0 0755 0)" "missing" \
  "staged: a missing file is refused"
expect_eq "$(sat_staged_file_decision 1 0 1000 0755 0)" "not-root-owned" \
  "staged: a non-root-owned file is refused when root"
expect_eq "$(sat_staged_file_decision 1 0 0 0775 0)" "group-writable" \
  "staged: a group-writable file is refused when root"
expect_eq "$(sat_staged_file_decision 1 0 0 0757 0)" "world-writable" \
  "staged: a world-writable file is refused when root"
# Round 9 D3: the checker must reject a staged file without the execute bit.
expect_eq "$(sat_staged_file_decision 1 0 0 0400 0)" "not-executable" \
  "staged: a root-owned 0400 non-executable file is refused"
expect_eq "$(sat_staged_file_decision 1 0 0 0644 0)" "not-executable" \
  "staged: a 0644 non-executable file is refused"
expect_eq "$(sat_staged_file_decision 1 0 0 0700 0)" "ok" \
  "staged: a root-owned 0700 executable is ok"
# The operator-supplied source need not be executable: the harness stages a 0700
# copy and the staged copy is what must be executable. `require_exec=0` is the
# source check only.
expect_eq "$(sat_staged_file_decision 1 0 0 0400 0 0)" "ok" \
  "staged: a source is accepted without the exec bit (harness stages 0700)"
expect_eq "$(sat_staged_file_decision 1 0 0 0400 0 1)" "not-executable" \
  "staged: a staged file is refused without the exec bit"

# ---------------------------------------------------------------------------
# Round 9 D4: a missing executed-identity.json must be reported as a missing
# artifact, not as "an artifact or executed identity changed".
# ---------------------------------------------------------------------------
expect_eq "$(sat_artifacts_verdict 0 /lab/artifacts/executed-identity.json 0 0)" \
  "FAIL executed identity artifact is missing: /lab/artifacts/executed-identity.json" \
  "D4: a missing executed-identity.json is reported as missing (not changed)"
expect_eq "$(sat_artifacts_verdict 0 /lab/artifacts/executed-identity.json 1 1)" \
  "PASS executed binaries re-hashed and /proc identity matched" \
  "D4: a present, matching identity is a PASS"
expect_eq "$(sat_artifacts_verdict 0 /lab/artifacts/executed-identity.json 1 0)" \
  "FAIL executed identity does not match the executed binary" \
  "D4: a present, mismatching identity is a FAIL"
expect_eq "$(sat_artifacts_verdict 1 /lab/artifacts/executed-identity.json 1 1)" \
  "FAIL an artifact changed" \
  "D4: a changed artifact is still reported as changed"

# ---------------------------------------------------------------------------
# Default caps are present and finite.
# ---------------------------------------------------------------------------

caps="$(sat_default_caps spool_cap)"
case "$caps" in
  *"max_packets=30000"*"payload=512"*"max_rate=750"*"max_seconds=60"*"max_bytes=20971520"*)
    ok "caps: the spool_cap defaults are present and finite" ;;
  *) bad "caps: the spool_cap defaults are incomplete ($caps)" ;;
esac
caps="$(sat_default_caps kernel_ring)"
case "$caps" in
  *"max_packets=8000"*"payload=64"*"max_rate=5000"*"max_seconds=3"*"max_bytes=1048576"*)
    ok "caps: the kernel_ring defaults are present and finite" ;;
  *) bad "caps: the kernel_ring defaults are incomplete ($caps)" ;;
esac

# ---------------------------------------------------------------------------
# Static safety assertions on the harness source (never on this test file).
# ---------------------------------------------------------------------------

for file in driver.sh saturation_lib.sh resource_lib.sh saturate.py \
            kernel_counters.py verify_saturation.py guard_pair.py \
            evidence/host-snapshot.sh; do
  [ -f "$HERE/$file" ] || continue
  if grep -Eq 'chmod[[:space:]]+777|chmod[[:space:]]+0777|\b0777\b' "$HERE/$file"; then
    bad "static: $file contains a world-writable chmod"
  else
    ok "static: $file has no world-writable chmod"
  fi
  if grep -Eq 'allowed_core_uid[[:space:]]*=[[:space:]]*0([^0-9]|$)' "$HERE/$file"; then
    bad "static: $file pins allowed_core_uid = 0"
  else
    ok "static: $file does not pin allowed_core_uid = 0"
  fi
  if grep -Eq '(^|[[:space:]])useradd([[:space:]]|$)' "$HERE/$file"; then
    bad "static: $file creates a global account"
  else
    ok "static: $file does not create a global account"
  fi
done

# ---------------------------------------------------------------------------
# Driver refusal and dry-run: no confirm -> refuse; dry-run -> no mutation.
# ---------------------------------------------------------------------------

lab="$tmp/lab-root"
out="$(HYDRA_GUARD_RESILIENCE_CONFIRM= bash "$HERE/driver.sh" --case spool_cap \
        --lab-root "$lab" --approved-scope /nonexistent 2>&1)"
rc=$?
if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qi 'CONFIRM'; then
  ok "driver: a real run without the confirm variable is refused"
else
  bad "driver: a real run without the confirm variable was not refused (rc=$rc)"
fi
if [ -e "$lab" ]; then bad "driver: the refusal created the lab root"; else
  ok "driver: the refusal did not create the lab root"; fi

out="$(bash "$HERE/driver.sh" --case spool_cap --dry-run --lab-root "$lab" 2>&1)"
rc=$?
if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -qi 'dry-run'; then
  ok "driver: --dry-run prints a plan and exits 0"
else
  bad "driver: --dry-run failed (rc=$rc)"
fi
if [ -e "$lab" ]; then bad "driver: --dry-run created the lab root"; else
  ok "driver: --dry-run created nothing"; fi

out="$(bash "$HERE/driver.sh" --case unsupported --dry-run --lab-root "$lab" 2>&1)"
rc=$?
if [ "$rc" -ne 0 ]; then ok "driver: an unsupported case is refused"; else
  bad "driver: an unsupported case was accepted"; fi

# Critical 2: the removed stub/override flags are refused by the real parser.
for badflag in "--stub-mode" "--stub-dir /tmp/x" "--stub-fault holes" \
               "--artifact-core /tmp/x" "--artifact-guard /tmp/y"; do
  out="$(bash "$HERE/driver.sh" --case spool_cap $badflag --lab-root "$lab" 2>&1)"
  rc=$?
  if [ "$rc" -eq 2 ] && printf '%s' "$out" | grep -qi 'unknown argument'; then
    ok "driver: '$badflag' is refused by the parser (exit 2)"
  else
    bad "driver: '$badflag' was not refused (rc=$rc)"
  fi
  if [ -e "$lab" ]; then bad "driver: '$badflag' created a lab"; fi
done

# The environment cannot relocate the lab prefix.
if grep -rq 'SAT_STUB_LAB_PREFIX' "$HERE/driver.sh" "$HERE/saturation_lib.sh"; then
  bad "static: an environment lab-prefix override still exists"
else
  ok "static: no environment lab-prefix override exists"
fi

for unavailable in kernel_ring resource; do
  out="$(bash "$HERE/driver.sh" --case "$unavailable" --lab-root "$lab" 2>&1)"
  rc=$?
  if [ "$rc" -eq 3 ] && printf '%s' "$out" | grep -q UNAVAILABLE; then
    ok "driver: $unavailable is UNAVAILABLE (exit 3)"
  else
    bad "driver: $unavailable did not return UNAVAILABLE/exit 3 (rc=$rc)"
  fi
  if [ -e "$lab" ]; then bad "driver: $unavailable created a lab"; fi
done

# Fix round 1: deletion-time lab decision is strict.
expect_eq "$(sat_lab_removal_decision "/root/hydra-guard-resilience-a" "/root/hydra-guard-resilience-" \
  "/root/hydra-guard-resilience-a" 1000 1000 yes)" "ok" \
  "cleanup: an owned, normalised, marked lab is removable"
expect_eq "$(sat_lab_removal_decision "/root/hydra-guard-resilience-a" "/root/hydra-guard-resilience-" \
  "/root/hydra-guard-resilience-a" 1000 0 yes)" "not-owned" \
  "cleanup: a foreign-owned lab is refused at deletion time"
expect_eq "$(sat_lab_removal_decision "/root/hydra-guard-resilience-a/.." "/root/hydra-guard-resilience-" \
  "/root/hydra-guard-resilience-a/.." 1000 1000 yes)" "traversal" \
  "cleanup: a traversal path is refused at deletion time"
expect_eq "$(sat_lab_removal_decision "/root/hydra-guard-resilience-a" "/root/hydra-guard-resilience-" \
  "/root/other" 1000 1000 yes)" "not-normalised" \
  "cleanup: a non-normalised path is refused at deletion time"
expect_eq "$(sat_lab_removal_decision "/root/hydra-guard-resilience-a" "/root/hydra-guard-resilience-" \
  "/root/hydra-guard-resilience-a" 1000 1000 no)" "no-marker" \
  "cleanup: an unmarked lab is refused at deletion time"

out="$(HYDRA_GUARD_RESILIENCE_CONFIRM=yes bash "$HERE/driver.sh" --case spool_cap \
        --lab-root "$lab" --approved-scope /nonexistent 2>&1)"
rc=$?
if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qi 'scope'; then
  ok "driver: a missing approved scope is refused"
else
  bad "driver: a missing approved scope was not refused (rc=$rc)"
fi
if [ -e "$lab" ]; then bad "driver: the scope refusal created the lab root"; else
  ok "driver: the scope refusal did not create the lab root"; fi

out="$(HYDRA_GUARD_RESILIENCE_CONFIRM=yes bash "$HERE/driver.sh" --case spool_cap \
        --lab-root /tmp/not-owned --approved-scope /nonexistent 2>&1)"
rc=$?
if [ "$rc" -ne 0 ]; then ok "driver: a lab root outside the owned prefix is refused"; else
  bad "driver: a lab root outside the owned prefix was accepted"; fi

# ---------------------------------------------------------------------------
# No source file references a forbidden production path or product API.
# ---------------------------------------------------------------------------

for file in driver.sh saturation_lib.sh resource_lib.sh evidence/host-snapshot.sh; do
  [ -f "$HERE/$file" ] || continue
  if grep -Eq 'pkill|killall' "$HERE/$file"; then
    bad "static: $file uses an unowned pkill/killall"
  else
    ok "static: $file does not use pkill/killall"
  fi
done

# ---------------------------------------------------------------------------
# Round 11 D5: Core readiness, bounded bootstrap retry, correct attribution and
# aborted-before-finalize postflight semantics.
#
# Readiness source evidence (apps/hydra-core/src/app.rs):
#   :235  control.seed_snapshot(snapshot)        <- startup seeding
#   :247  TcpListener::bind(listen)              <- what `ss` sees today
#   :268  proxy::spawn_capture_consumer          <- background writer starts
#   :285  guard_client::spawn_capture_consumer
#   :304  tracing::info!("core management API ready")
#   :317  diagnostics.resume_favorites           <- periodic writer starts
#   :353  axum_server::from_tcp(listener)        <- server actually serves
# The port is listening at :247, i.e. before the :304 startup-complete log, so
# port-listening alone is not "Core finished starting". `/api/v1/system/proxy`
# (api/mod.rs:187) and `/api/v1/system/guard` (:258) both require a Bearer token,
# so no unauthenticated readiness endpoint exists, and we cannot authenticate
# before the admin user exists.
# ---------------------------------------------------------------------------
expect_eq "$(sat_core_startup_marker)" "core management API ready" \
  "D5: the readiness marker is the source-verified startup-complete log line"

d5_ready_log="$tmp/d5-core-ready.log"
d5_partial_log="$tmp/d5-core-partial.log"
printf '%s\n' \
  '{"timestamp":"t","level":"INFO","fields":{"message":"core management API ready","listen":"127.0.0.1:31029"}}' \
  > "$d5_ready_log"
printf '%s\n' \
  '{"timestamp":"t","level":"WARN","fields":{"message":"proxy disconnected; retrying","error":"connect to Proxy UDS"}}' \
  > "$d5_partial_log"
: > "$tmp/d5-core-empty.log"
if sat_core_startup_complete "$d5_ready_log"; then
  ok "D5: a core.log with the startup-complete line is ready"
else
  bad "D5: a core.log with the startup-complete line was not ready"
fi
if sat_core_startup_complete "$d5_partial_log"; then
  bad "D5: a core.log without the startup-complete line was accepted as ready"
else
  ok "D5: a core.log without the startup-complete line is not ready (port-listening alone is insufficient)"
fi
if sat_core_startup_complete "$tmp/d5-core-empty.log"; then
  bad "D5: an empty core.log was accepted as ready"
else
  ok "D5: an empty core.log is not ready"
fi
if sat_core_startup_complete "$tmp/d5-no-such-core.log"; then
  bad "D5: a missing core.log was accepted as ready"
else
  ok "D5: a missing core.log is not ready"
fi

# The bounded readiness wait must give up rather than hang.
start_ns="$(date +%s%N)"
if sat_wait_core_startup_complete "$d5_partial_log" 1; then
  bad "D5: the bounded readiness wait accepted a log that never becomes ready"
else
  ok "D5: the bounded readiness wait fails closed when the marker never appears"
fi
elapsed_ms=$(( ($(date +%s%N) - start_ns) / 1000000 ))
if [ "$elapsed_ms" -lt 5000 ]; then
  ok "D5: the bounded readiness wait honours its window (${elapsed_ms} ms)"
else
  bad "D5: the bounded readiness wait overran its window (${elapsed_ms} ms)"
fi
if sat_wait_core_startup_complete "$d5_ready_log" 1; then
  ok "D5: the bounded readiness wait returns immediately for a ready log"
else
  bad "D5: the bounded readiness wait did not accept an already-ready log"
fi

# Busy-error classification (drives the bounded retry).
expect_eq "$(sat_is_busy_error 'Error code 5: database is locked')" "busy" \
  "D5: 'Error code 5: database is locked' is a busy error"
expect_eq "$(sat_is_busy_error 'database table is locked')" "busy" \
  "D5: 'database table is locked' is a busy error"
expect_eq "$(sat_is_busy_error 'SQLITE_BUSY: database is locked')" "busy" \
  "D5: 'SQLITE_BUSY' is a busy error"
expect_eq "$(sat_is_busy_error 'Error code 1: no such table')" "not-busy" \
  "D5: a non-busy SQL error is not retried"
expect_eq "$(sat_is_busy_error '')" "not-busy" \
  "D5: empty output is not a busy error"

# Bounded retry shape: a small finite attempt count and real, growing backoff.
attempts="$(sat_bootstrap_attempts)"
case "$attempts" in
  ''|*[!0-9]*) bad "D5: the bootstrap attempt count is not a positive integer ($attempts)" ;;
  *) if [ "$attempts" -ge 2 ] && [ "$attempts" -le 10 ]; then
       ok "D5: the bootstrap retry is bounded ($attempts attempts)"
     else
       bad "D5: the bootstrap attempt count is not a sane bound ($attempts)"
     fi ;;
esac
# Round 12 O4: describe the REAL loop. `sat_bootstrap_user` sleeps the backoff for
# attempt N only when it is about to make attempt N+1, so it sleeps
# backoff(1)..backoff(attempts-1) — the last attempt breaks at the bound without
# sleeping. Summing all `attempts` values overstates the real wait.
prev=0
backoff_ok=1
actual_sleep=0
declared_total=0
n=1
while [ "$n" -le "$attempts" ]; do
  b="$(sat_bootstrap_backoff_seconds "$n")"
  case "$b" in ''|*[!0-9]*) backoff_ok=0; break ;; esac
  [ "$n" -gt 1 ] && [ "$b" -le "$prev" ] && backoff_ok=0
  prev="$b"
  declared_total=$((declared_total + b))
  # The loop sleeps only before a further attempt exists.
  [ "$n" -lt "$attempts" ] && actual_sleep=$((actual_sleep + b))
  n=$((n + 1))
done
if [ "$backoff_ok" -eq 1 ] && [ "$actual_sleep" -le 120 ]; then
  ok "D5: the bootstrap backoff grows and the real wait is bounded (${actual_sleep}s over $((attempts - 1)) sleeps)"
else
  bad "D5: the bootstrap backoff is not bounded/growing (sleep=${actual_sleep}s declared=${declared_total}s ok=$backoff_ok)"
fi
# The test's number must match the loop: attempts-1 sleeps, and the real total is
# strictly less than the sum of every declared value.
if [ "$actual_sleep" -eq $((declared_total - $(sat_bootstrap_backoff_seconds "$attempts"))) ]; then
  ok "D5: the measured backoff total equals the loop's actual sleeps (declared ${declared_total}s, slept ${actual_sleep}s)"
else
  bad "D5: the backoff total does not describe the loop (declared=${declared_total}s slept=${actual_sleep}s)"
fi

# Round 12 O1: the readiness wait depends on Core logging its startup line at
# info level. An inherited RUST_LOG=warn in the operator shell would make every
# run abort at core_start, so the start helper must set an explicit level for the
# Core child without touching the operator's environment.
d5_rustlog="$tmp/d5-rustlog.sh"
cat > "$d5_rustlog" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
say() { :; }
SAT_LAB_ROOT="$tmp/d5-rustlog-lab"; mkdir -p "\$SAT_LAB_ROOT"/logs; chmod 0700 "\$SAT_LAB_ROOT"
# Record what the Core child would inherit.
free_loopback_port() { echo 31029; }
lifecycle_start_core() { printf 'CHILD_RUST_LOG=[%s]\n' "\${RUST_LOG:-<unset>}" > "$tmp/d5-child-env"; return 0; }
sat_wait_core_startup_complete() { return 0; }
RUST_LOG=warn   # an inherited warn must not leak into the Core child
if sat_start_core; then echo "START_OK"; else echo "START_FAIL"; fi
echo "OPERATOR_RUST_LOG=[\${RUST_LOG:-<unset>}]"
EOF
out="$(bash "$d5_rustlog" 2>/dev/null)"
child_env="$(sed -n 's/^CHILD_RUST_LOG=\[//p' "$tmp/d5-child-env" 2>/dev/null | tr -d ']')"
if printf '%s' "$out" | grep -qx 'START_OK' \
   && printf '%s' "$child_env" | grep -q 'info'; then
  ok "O1: the Core start helper sets an explicit RUST_LOG for the Core child (got '$child_env')"
else
  bad "O1: the Core child did not get an explicit RUST_LOG (got '$child_env'; $(printf '%s' "$out" | tr '\n' ' '))"
fi
if printf '%s' "$out" | grep -qx 'OPERATOR_RUST_LOG=\[warn\]'; then
  ok "O1: the operator's inherited RUST_LOG is left untouched"
else
  bad "O1: the harness modified the inherited RUST_LOG ($(printf '%s' "$out" | tr '\n' ' '))"
fi

# The real error text is surfaced, never a generic message.
d5_busy_log="$tmp/d5-busy.log"
printf 'prompt noise\n\nError code 5: database is locked\n' > "$d5_busy_log"
expect_eq "$(sat_bootstrap_error_line "$d5_busy_log")" "Error code 5: database is locked" \
  "D5: the bootstrap failure surfaces the real error line"

# Attribution: the two failures are separate diagnostics, never one message.
expect_eq "$(sat_start_attribution 0 core_start)" "core_start" \
  "D5: Core not running is attributed to core_start"
expect_eq "$(sat_start_attribution 1 bootstrap_user)" "bootstrap_user" \
  "D5: Core running but user creation failed is attributed to bootstrap_user, not core_start"
expect_eq "$(sat_start_attribution 1 core_start)" "core_start" \
  "D5: a Core-side failure while Core runs is still attributed to core_start"

# Postflight semantics: an abort before finalize is NOT RUN, a completed run that
# lost its identity is still a FAIL.
expect_eq "$(sat_artifacts_verdict 0 /lab/artifacts/executed-identity.json 0 0 0 bootstrap_user)" \
  "NOT RUN case aborted before finalize (stage: bootstrap_user); executed identity was never written" \
  "D5: an abort before finalize is NOT RUN, not FAIL"
expect_eq "$(sat_artifacts_verdict 0 /lab/artifacts/executed-identity.json 0 0 1 '')" \
  "FAIL executed identity artifact is missing: /lab/artifacts/executed-identity.json" \
  "D5: a completed run missing its identity is still FAIL"

# The status.tsv NOT RUN reason names the abort stage, so a Core start failure and
# a bootstrap failure are separable in the gate contract as well as in the report.
d5_reason_stage="$(SAT_CASE_REACHED_FINALIZE=0 SAT_ABORT_STAGE=core_start sat_not_run_reason)"
case "$d5_reason_stage" in
  *"stage: core_start"*) ok "D5: status.tsv NOT RUN names the core_start abort stage" ;;
  *) bad "D5: status.tsv NOT RUN did not name the core_start stage ($d5_reason_stage)" ;;
esac
d5_reason_boot="$(SAT_CASE_REACHED_FINALIZE=0 SAT_ABORT_STAGE=bootstrap_user sat_not_run_reason)"
case "$d5_reason_boot" in
  *"stage: bootstrap_user"*) ok "D5: status.tsv NOT RUN names the bootstrap_user abort stage" ;;
  *) bad "D5: status.tsv NOT RUN did not name the bootstrap_user stage ($d5_reason_boot)" ;;
esac
expect_eq "$(SAT_CASE_REACHED_FINALIZE=1 SAT_ABORT_STAGE=core_start sat_not_run_reason)" \
  "the producer recorded no result for this gate" \
  "D5: a completed run keeps the original NOT RUN reason (no stage noise)"
if [ "$d5_reason_stage" != "$d5_reason_boot" ]; then
  ok "D5: the two abort stages produce different status.tsv reasons"
else
  bad "D5: the two abort stages share one status.tsv reason"
fi

# A Core-start failure never claims "did not start" when the process is up.
d5_no_pid="$(CORE_PID= sat_core_start_failure_reason)"
expect_eq "$d5_no_pid" "Core process did not start" \
  "D5: a Core start failure with no process says Core did not start"
d5_alive="$(CORE_PID=$$ sat_core_start_failure_reason)"
case "$d5_alive" in
  *"is running"*"never logged its startup-complete line"*)
    ok "D5: a Core process that is up but not ready is not reported as 'did not start'" ;;
  *) bad "D5: a live-but-unready Core was misreported ($d5_alive)" ;;
esac

# ---------------------------------------------------------------------------
# Round 13 D6: the out-of-scope scan's durable-sequence wiring.
# ---------------------------------------------------------------------------
d6_t1="$tmp/d6-t1.json"; d6_t2="$tmp/d6-t2.json"
printf '{"durable_seq": 15446}\n' > "$d6_t1"
printf '{"durable_seq": 15446}\n' > "$d6_t2"
expect_eq "$(sat_scan_durable_bound "$d6_t1" "$d6_t2")" "15446" \
  "D6: the scan durable bound is the observed durable sequence"
printf '{"durable_seq": 15500}\n' > "$d6_t2"
expect_eq "$(sat_scan_durable_bound "$d6_t1" "$d6_t2")" "15500" \
  "D6: the scan durable bound takes the larger of T1/T2"
expect_eq "$(sat_scan_durable_bound "$tmp/absent.json")" "0" \
  "D6: an unreadable spool state yields no bound (scan keeps its fixed floor)"
expect_eq "$(sat_scan_durable_bound)" "0" \
  "D6: no spool state yields no bound"

# The real scan helper must forward the bound to the CLI, and must not invent one.
# The library is already sourced at the top of this file, so the child must not
# re-source it (that re-declares readonly globals and floods stderr).
d6_scan() {  # d6_scan <durable-arg> -> prints the argv the CLI receives
  (
    set -uo pipefail
    say() { :; }
    SAT_LAB_ROOT="$tmp/d6-lab"; mkdir -p "$SAT_LAB_ROOT"/{logs,artifacts}; chmod 0700 "$SAT_LAB_ROOT"
    LAB_PASSWORD=pw; LAB_USER=u; API_PORT=31029
    # `sat_flows_scan` redirects the CLI output into logs/flows.log, so capture
    # the argv from there; the stub never touches the network.
    python3() { printf '%s\n' "$*"; }
    sat_flows_scan "$1"
    cat "$SAT_LAB_ROOT/logs/flows.log" 2>/dev/null
  )
}
d6_args="$(d6_scan 15446)"
case "$d6_args" in
  *"--durable-seq 15446"*) ok "D6: sat_flows_scan forwards the observed durable sequence" ;;
  *) bad "D6: sat_flows_scan did not forward --durable-seq ($d6_args)" ;;
esac
# A vacuous match must not pass: require the real CLI invocation to be present.
case "$d6_args" in
  *"/api/v1"*|*"flows"*) ok "D6: the forwarded argv is the real flows invocation" ;;
  *) bad "D6: the stub captured no CLI invocation ($d6_args)" ;;
esac
d6_args="$(d6_scan "")"
case "$d6_args" in
  *"flows"*) : ;;
  *) bad "D6: the no-bound case captured no CLI invocation ($d6_args)" ;;
esac
case "$d6_args" in
  *"--durable-seq"*) bad "D6: sat_flows_scan invented a durable sequence ($d6_args)" ;;
  *) ok "D6: sat_flows_scan sends no --durable-seq when none was observed" ;;
esac
d6_args="$(d6_scan 0)"
case "$d6_args" in
  *"--durable-seq"*) bad "D6: sat_flows_scan forwarded a zero bound ($d6_args)" ;;
  *) ok "D6: sat_flows_scan does not forward a zero bound" ;;
esac

echo
if [ "$FAILS" -ne 0 ]; then
  echo "$FAILS failure(s)"
  exit 1
fi
echo "all pure shell tests passed"

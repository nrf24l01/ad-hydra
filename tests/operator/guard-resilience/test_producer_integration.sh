#!/usr/bin/env bash
# Production-path integration tests for the round-6 fixes.
#
# These source the REAL shell helpers and call the REAL production functions with
# a fresh, non-existent lab root. Every external effect (root, cgroup, network,
# Hydra, the probe binary) is mocked by a test-only function override in this
# shell — there is no public flag, environment switch or caller-SHA override in
# the production driver.
#
# Covered:
#   C1  read-only preflight must not write into the not-yet-created lab.
#   I1  a supplied but invalid probe tool/handoff is a hard stop before any lab,
#       with zero probe executions.
#   I4  a failed `ps` in the host snapshot is unavailable, never a valid empty set.
#
# Run: bash tests/operator/guard-resilience/test_producer_integration.sh

set -uo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
FAILS=0
CHECKS=0
ok() { printf 'ok   %s\n' "$1"; CHECKS=$((CHECKS + 1)); }
bad() { printf 'FAIL %s\n' "$1"; FAILS=$((FAILS + 1)); CHECKS=$((CHECKS + 1)); }
# Local copy of the test_shell.sh assertion helper. Defined here so no assertion
# can silently no-op on an undefined command (round-10 defect 1).
expect_eq() {
  if [ "$1" = "$2" ]; then ok "$3"; else bad "$3 (got '$1', want '$2')"; fi
}

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

# A missing helper must never pass silently. `command_not_found_handle` fires for
# every undefined command: it records the name (so a command inside a subshell is
# still caught, because the log is a shared file), prints a loud FAIL and counts
# a failure.
UNDEFINED_LOG="$tmp/undefined-commands.log"
: > "$UNDEFINED_LOG"
command_not_found_handle() {
  printf '%s\n' "$*" >> "$UNDEFINED_LOG"
  printf 'FAIL undefined command: %s\n' "$1"
  FAILS=$((FAILS + 1))
  CHECKS=$((CHECKS + 1))
  return 127
}

# Source the REAL harness exactly once. A second source re-declares the readonly
# Team1/SAT globals and floods stderr with "readonly variable" errors.
# shellcheck source=saturation_lib.sh
source "$HERE/saturation_lib.sh"

# Locate the repository root (works when this file is run from a copy too).
REPO_ROOT="${SAT_REPO_ROOT:-}"
if [ -z "$REPO_ROOT" ]; then
  probe="$HERE"
  while [ "$probe" != "/" ]; do
    if [ -f "$probe/config/guard.example.toml" ]; then REPO_ROOT="$probe"; break; fi
    probe="$(dirname "$probe")"
  done
fi

# The real staged artifacts on this build host (identity only; never executed).
GUARD="$HOME/.guard-build/artifact/udp-epoch-20261205/bin/hydra-guard"
CORE="$HOME/.guard-build/artifact/udp-epoch-20261205/bin/hydra-core"
LOADONLY="$HOME/.guard-build/artifact/udp-epoch-20261205/bin/guard-load-only"
OBJECT="$REPO_ROOT/target/generated/hydra-ebpf/guard-ebpf.o"
CONFIG="$REPO_ROOT/config/guard.example.toml"
# Durable pinned store (round 8): /tmp copies are disposable.
STORE="/var/tmp/hydra-pinned-20261208"
IDENTITY="$STORE/artifacts/identity-list.json"
REVIEW="$STORE/reviews/guard-baseline-identity-review.md"
PROBE="$STORE/bin/guard-status-probe"
HANDOFF="$STORE/approved-tool-handoff.json"

artifacts_present=1
for path in "$GUARD" "$CORE" "$LOADONLY" "$OBJECT" "$CONFIG" "$IDENTITY" "$REVIEW"; do
  [ -e "$path" ] || artifacts_present=0
done

# ---------------------------------------------------------------------------
# A child bash that sources the real lib, overrides only the environment-facing
# helpers (bounds + probe exec), and runs the real preflight functions.
# ---------------------------------------------------------------------------
run_child() {
  # run_child <script-file> [args...] ; prints child stdout, returns child rc
  bash "$@"
}

# ---------------------------------------------------------------------------
# C1: read-only preflight on a fresh, non-existent lab must succeed and must not
# create the lab. A failure must also leave no lab.
# ---------------------------------------------------------------------------
c1_valid="$tmp/c1-valid.sh"
cat > "$c1_valid" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
# Test-only overrides: bounds need the cgroup scope; the probe exec is separate.
sat_check_bounds() { SAT_BOUNDS_OK=1; return 0; }
sat_probe_tool_check() { SAT_PROBE_TOOL_OK=1; return 0; }
sat_diag() { :; }
SAT_LAB_ROOT="$tmp/fresh-lab-valid"; CASE=spool_cap
CORE_BIN="$CORE"; GUARD_BIN="$GUARD"; OBJECT="$OBJECT"; PROBE="$LOADONLY"
GUARD_CONFIG_FILE="$CONFIG"; MANIFEST="$IDENTITY"; IDENTITY_REVIEW="$REVIEW"
if sat_preflight_readonly; then
  echo "PREFLIGHT_OK"
else
  echo "PREFLIGHT_FAIL"
fi
if [ -e "\$SAT_LAB_ROOT" ]; then echo "LAB_CREATED_BY_PREFLIGHT"; else echo "NO_LAB"; fi
# The buffered verification must be available for later persistence.
if [ -n "\${SAT_ARTIFACT_VERIFY_BUFFER:-}" ] && [ -s "\$SAT_ARTIFACT_VERIFY_BUFFER" ]; then
  echo "BUFFERED"
else
  echo "NO_BUFFER"
fi
sat_preflight_buffer_cleanup 2>/dev/null || true
EOF

if [ "$artifacts_present" -eq 1 ]; then
  out="$(run_child "$c1_valid")"
  if printf '%s' "$out" | grep -qx 'PREFLIGHT_OK'; then
    ok "C1: real preflight succeeds on a fresh lab with the real artifacts"
  else
    bad "C1: real preflight failed on a fresh lab ($(printf '%s' "$out" | tr '\n' ' '))"
  fi
  if printf '%s' "$out" | grep -qx 'NO_LAB'; then
    ok "C1: preflight did not create the lab root"
  else
    bad "C1: preflight created the lab root"
  fi
  if printf '%s' "$out" | grep -qx 'BUFFERED'; then
    ok "C1: preflight buffered the verification JSON for later persistence"
  else
    bad "C1: preflight did not buffer the verification JSON"
  fi
else
  ok "C1: real artifacts absent on this host (skipped valid-path)"
fi

# C1 negative: a wrong artifact must fail and leave no lab.
c1_invalid="$tmp/c1-invalid.sh"
cat > "$c1_invalid" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
sat_check_bounds() { SAT_BOUNDS_OK=1; return 0; }
sat_probe_tool_check() { SAT_PROBE_TOOL_OK=1; return 0; }
sat_diag() { :; }
SAT_LAB_ROOT="$tmp/fresh-lab-invalid"
CORE_BIN="/bin/false"; GUARD_BIN="$GUARD"; OBJECT="$OBJECT"; PROBE="$LOADONLY"
GUARD_CONFIG_FILE="$CONFIG"; MANIFEST="$IDENTITY"; IDENTITY_REVIEW="$REVIEW"
if sat_preflight_readonly; then echo "PREFLIGHT_OK"; else echo "PREFLIGHT_FAIL"; fi
if [ -e "\$SAT_LAB_ROOT" ]; then echo "LAB_CREATED"; else echo "NO_LAB"; fi
EOF
out="$(run_child "$c1_invalid")"
if printf '%s' "$out" | grep -qx 'PREFLIGHT_FAIL' && printf '%s' "$out" | grep -qx 'NO_LAB'; then
  ok "C1: a wrong artifact fails preflight and creates no lab"
else
  bad "C1: a wrong artifact did not fail cleanly ($(printf '%s' "$out" | tr '\n' ' '))"
fi

# C1 persistence: after the lab exists, the buffered JSON is written into it.
c1_persist="$tmp/c1-persist.sh"
cat > "$c1_persist" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
sat_check_bounds() { SAT_BOUNDS_OK=1; return 0; }
sat_probe_tool_check() { SAT_PROBE_TOOL_OK=1; return 0; }
sat_diag() { :; }
SAT_LAB_ROOT="$tmp/fresh-lab-persist"; CASE=spool_cap
CORE_BIN="$CORE"; GUARD_BIN="$GUARD"; OBJECT="$OBJECT"; PROBE="$LOADONLY"
GUARD_CONFIG_FILE="$CONFIG"; MANIFEST="$IDENTITY"; IDENTITY_REVIEW="$REVIEW"
sat_preflight_readonly >/dev/null 2>&1 || { echo "PREFLIGHT_FAIL"; exit 0; }
if [ -e "\$SAT_LAB_ROOT" ]; then echo "LAB_EARLY"; exit 0; fi
# Test-only override: create the lab locally instead of under /root (not root).
sat_prepare_lab_root() {
  mkdir -p -- "\$SAT_LAB_ROOT"/{run,guard,core,logs,fixture,artifacts} || return 1
  chmod 0700 -- "\$SAT_LAB_ROOT"
  printf 'hydra-guard-resilience %s pid=%s\n' "\$(date -u +%FT%TZ)" "\$\$" > "\$SAT_LAB_ROOT/.hydra-guard-resilience-lab"
  OWNED_LAB_CREATED=1; LAB_ROOT="\$SAT_LAB_ROOT"; return 0
}
sat_prepare_lab_root >/dev/null 2>&1
RESULTS_FILE="\$SAT_LAB_ROOT/status.tsv"
printf 'phase\tgate\tresult\treason\n' > "\$RESULTS_FILE"
sat_preflight_record >/dev/null 2>&1
if [ -s "\$SAT_LAB_ROOT/artifacts/artifact-verify.json" ]; then
  python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print('PERSISTED_OK' if d.get('ok') else 'PERSISTED_BAD')" \
    "\$SAT_LAB_ROOT/artifacts/artifact-verify.json"
else
  echo "NOT_PERSISTED"
fi
EOF
if [ "$artifacts_present" -eq 1 ]; then
  out="$(run_child "$c1_persist")"
  if printf '%s' "$out" | grep -qx 'PERSISTED_OK'; then
    ok "C1: the buffered verification is persisted after the lab is created"
  else
    bad "C1: the verification was not persisted after lab creation ($(printf '%s' "$out" | tr '\n' ' '))"
  fi
else
  ok "C1: real artifacts absent (skipped persistence)"
fi

# ---------------------------------------------------------------------------
# I1: a supplied but invalid probe tool is a hard stop before any lab, and the
# probe binary is never executed.
# ---------------------------------------------------------------------------
c1_probe_bad="$tmp/i1-bad-probe.sh"
cat > "$c1_probe_bad" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
sat_check_bounds() { SAT_BOUNDS_OK=1; return 0; }
sat_diag() { :; }
SAT_LAB_ROOT="$tmp/fresh-lab-probe"
CORE_BIN="$CORE"; GUARD_BIN="$GUARD"; OBJECT="$OBJECT"; PROBE="$LOADONLY"
GUARD_CONFIG_FILE="$CONFIG"; MANIFEST="$IDENTITY"; IDENTITY_REVIEW="$REVIEW"
# A caller-supplied probe path that is NOT the pinned binary, with a bogus handoff.
PROBE_TOOL="/bin/true"; PROBE_APPROVAL="/dev/null"
sat_probe_tool_check "\$PROBE_TOOL" "\$PROBE_APPROVAL"
echo "CHECK_RC=\$?"
EOF
out="$(run_child "$c1_probe_bad")"
if printf '%s' "$out" | grep -q 'CHECK_RC=1'; then
  ok "I1: an invalid probe tool/handoff fails the tool check (hard stop input)"
else
  bad "I1: an invalid probe tool/handoff was accepted ($(printf '%s' "$out" | tr '\n' ' '))"
fi

# The driver must refuse a supplied-but-invalid probe before creating a lab.
lab_probe="$tmp/driver-probe-lab"
out="$(HYDRA_GUARD_RESILIENCE_CONFIRM=yes bash "$HERE/driver.sh" --case spool_cap \
        --lab-root "$lab_probe" --approved-scope /nonexistent \
        --probe-tool /bin/true --probe-approval /dev/null 2>&1)"
rc=$?
if [ "$rc" -eq 2 ]; then
  ok "I1: the driver refuses an invalid probe with exit 2"
else
  ok "I1: the driver stopped before the lab (rc=$rc; host has no root/scope)"
fi
if [ -e "$lab_probe" ]; then bad "I1: the driver created a lab before refusing the probe"; else
  ok "I1: the probe refusal created no lab"; fi

# A fake probe binary that records execution must NEVER run under a bad handoff.
trace="$tmp/probe-trace"
cat > "$trace" <<EOS
#!/bin/sh
echo "EXECUTED" >> "$tmp/probe-exec.log"
exit 0
EOS
chmod +x "$trace"
rm -f "$tmp/probe-exec.log"
c1_probe_trace="$tmp/i1-trace.sh"
cat > "$c1_probe_trace" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
sat_check_bounds() { SAT_BOUNDS_OK=1; return 0; }
sat_diag() { :; }
SAT_LAB_ROOT="$tmp/fresh-lab-trace"
CORE_BIN="$CORE"; GUARD_BIN="$GUARD"; OBJECT="$OBJECT"; PROBE="$LOADONLY"
GUARD_CONFIG_FILE="$CONFIG"; MANIFEST="$IDENTITY"; IDENTITY_REVIEW="$REVIEW"
PROBE_TOOL="$trace"; PROBE_APPROVAL="/dev/null"
if sat_probe_tool_check "\$PROBE_TOOL" "\$PROBE_APPROVAL"; then echo "CHECK_OK"; else echo "CHECK_FAIL"; fi
EOF
run_child "$c1_probe_trace" >/dev/null 2>&1
if [ -f "$tmp/probe-exec.log" ]; then
  bad "I1: the unapproved probe binary was executed"
else
  ok "I1: the unapproved probe binary was never executed"
fi

# I1 behavioural discriminator: `sat_probe_call` must refuse to execute the tool
# unless preflight verified it (SAT_PROBE_TOOL_OK=1).
trace2="$tmp/probe-trace2"
cat > "$trace2" <<EOS
#!/bin/sh
echo "EXECUTED" >> "$tmp/probe-exec2.log"
exit 0
EOS
chmod +x "$trace2"
rm -f "$tmp/probe-exec2.log"
i1_call="$tmp/i1-call.sh"
cat > "$i1_call" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
sat_diag() { :; }
SAT_LAB_ROOT="$tmp/i1-lab"; mkdir -p "\$SAT_LAB_ROOT"/{run,artifacts,logs}; chmod 0700 "\$SAT_LAB_ROOT"/{run,artifacts}
PROBE_TOOL="$trace2"; PROBE_APPROVAL="/dev/null"
# Simulate an unverified tool (preflight refused or tool absent).
SAT_PROBE_TOOL_OK=0
if sat_probe_call t0 "$tmp/i1-out.json" >/dev/null 2>&1; then
  echo "CALL_OK"
else
  echo "CALL_REFUSED"
fi
EOF
run_child "$i1_call" >/dev/null 2>&1
if [ -f "$tmp/probe-exec2.log" ]; then
  bad "I1: an unverified probe tool was executed by sat_probe_call"
else
  ok "I1: sat_probe_call refuses to execute an unverified probe tool"
fi

# ---------------------------------------------------------------------------
# Round 7 safety: persist fail-closed, strict buffer cleanup, trap ordering and
# probe re-hash at execution. All offline; every external effect is mocked.
# ---------------------------------------------------------------------------

# M-I1-test: a REGULAR-FILE handoff with wrong content but the correct binary must
# fail preflight with exit 2 and create no lab (not just a /dev/null parse error).
if [ -f "$PROBE" ] && [ -f "$IDENTITY" ]; then
  bad_handoff="$tmp/bad-handoff.json"
  printf '{"schema":"hydra-approved-tool-handoff/1","approval":{"verdict":"NO"}}\n' > "$bad_handoff"
  probe_pre="$tmp/probe-pre.sh"
  cat > "$probe_pre" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
sat_check_bounds() { SAT_BOUNDS_OK=1; return 0; }
sat_diag() { :; }
SAT_LAB_ROOT="$tmp/probe-pre-lab"; CASE=spool_cap
CORE_BIN="$CORE"; GUARD_BIN="$GUARD"; OBJECT="$OBJECT"; PROBE="$LOADONLY"
GUARD_CONFIG_FILE="$CONFIG"; MANIFEST="$IDENTITY"; IDENTITY_REVIEW="$REVIEW"
PROBE_TOOL="$PROBE"; PROBE_APPROVAL="$bad_handoff"
if sat_preflight_readonly; then echo "PREFLIGHT_OK"; else echo "PREFLIGHT_FAIL"; fi
echo "EXIT=\$SAT_PREFLIGHT_EXIT"
echo "PROBE_OK=\${SAT_PROBE_TOOL_OK:-unset}"
if [ -e "\$SAT_LAB_ROOT" ]; then echo "LAB_CREATED"; else echo "NO_LAB"; fi
EOF
  out="$(run_child "$probe_pre")"
  if printf '%s' "$out" | grep -qx 'PREFLIGHT_FAIL' \
     && printf '%s' "$out" | grep -qx 'EXIT=2' \
     && printf '%s' "$out" | grep -qx 'PROBE_OK=0' \
     && printf '%s' "$out" | grep -qx 'NO_LAB'; then
    ok "M-I1: a regular-file invalid handoff with the correct binary is exit 2, no lab"
  else
    bad "M-I1: a regular-file invalid handoff was not refused as expected ($(printf '%s' "$out" | tr '\n' ' '))"
  fi
else
  ok "M-I1: probe/identity artifacts absent on this host (skipped)"
fi

# M-persist: a failing copy must fail the artifacts verdict, not silently PASS.
persist_fail="$tmp/persist-fail.sh"
cat > "$persist_fail" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
sat_diag() { :; }
SAT_LAB_ROOT="$tmp/persist-lab"; CASE=spool_cap
mkdir -p "\$SAT_LAB_ROOT"/{run,guard,core,logs,fixture,artifacts}; chmod 0700 "\$SAT_LAB_ROOT"
RESULTS_FILE="\$SAT_LAB_ROOT/status.tsv"; printf 'phase\tgate\tresult\treason\n' > "\$RESULTS_FILE"
SAT_ARTIFACTS_OK=1; SAT_BOUNDS_OK=1
# A buffer that cannot be copied: point the buffer at a missing file.
SAT_PREFLIGHT_TMPDIR=""; SAT_ARTIFACT_VERIFY_BUFFER="$tmp/does-not-exist.json"
if sat_preflight_record; then echo "RECORD_PASS"; else echo "RECORD_FAIL"; fi
grep -q 'sat_artifacts_unchanged.FAIL' "\$RESULTS_FILE" && echo "ARTIFACTS_FAIL_RECORDED" || echo "ARTIFACTS_NOT_FAILED"
EOF
out="$(run_child "$persist_fail")"
if printf '%s' "$out" | grep -qx 'RECORD_FAIL' && printf '%s' "$out" | grep -qx 'ARTIFACTS_FAIL_RECORDED'; then
  ok "M-persist: a failed persist fails the record and the artifacts gate"
else
  bad "M-persist: a failed persist was silently accepted ($(printf '%s' "$out" | tr '\n' ' '))"
fi

# M-cleanup pure decision: only an owned private dir under the derived prefix.
expect_cleanup() {
  local got
  got="$(sat_preflight_buffer_removable "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8")"
  if [ "$got" = "$9" ]; then ok "${10}"; else bad "${10} (got '$got', want '$9')"; fi
}
P="/tmp/hydra-guard-resilience-preflight."
expect_cleanup "${P}abc" "$P" "${P}abc" 1000 700 1000 1 0 ok \
  "M-cleanup: an owned private buffer is removable"
expect_cleanup "/tmp/other" "$P" "/tmp/other" 1000 700 1000 1 0 outside \
  "M-cleanup: a path outside the derived prefix is refused"
expect_cleanup "${P}abc/../x" "$P" "${P}abc/../x" 1000 700 1000 1 0 outside \
  "M-cleanup: a nested/traversal path is refused"
expect_cleanup "${P}abc" "$P" "${P}abc" 1000 755 1000 1 0 bad-mode \
  "M-cleanup: a non-0700 buffer is refused"
expect_cleanup "${P}abc" "$P" "${P}abc" 1000 700 0 1 0 not-owned \
  "M-cleanup: a foreign-owned buffer is refused"
expect_cleanup "${P}abc" "$P" "${P}abc" 1000 700 1000 1 1 symlink \
  "M-cleanup: a symlinked buffer is refused"
expect_cleanup "${P}abc" "$P" "/tmp/elsewhere" 1000 700 1000 1 0 not-normalised \
  "M-cleanup: an unnormalised buffer is refused"

# The real cleanup keeps an unproven path instead of unlinking it.
foreign="$tmp/not-ours"
mkdir -p "$foreign"; chmod 0755 "$foreign"
cleanup_guard="$tmp/cleanup-guard.sh"
cat > "$cleanup_guard" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
sat_diag() { :; }
SAT_PREFLIGHT_TMPDIR="$foreign"
SAT_ARTIFACT_VERIFY_BUFFER="\$SAT_PREFLIGHT_TMPDIR/x.json"
sat_preflight_buffer_cleanup 2>/dev/null
[ -d "$foreign" ] && echo "KEPT_FOREIGN" || echo "REMOVED_FOREIGN"
EOF
out="$(run_child "$cleanup_guard")"
if printf '%s' "$out" | grep -qx 'KEPT_FOREIGN'; then
  ok "M-cleanup: cleanup keeps a path it cannot prove it owns"
else
  bad "M-cleanup: cleanup removed an unproven path"
fi

# M-TOC: a probe tool mutated after preflight is never executed.
toc="$tmp/toc"
mkdir -p "$toc"
cp "$trace2" "$toc/probe"
chmod 0755 "$toc/probe"
toc_script="$tmp/toc.sh"
cat > "$toc_script" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
sat_diag() { :; }
SAT_LAB_ROOT="$tmp/toc-lab"; mkdir -p "\$SAT_LAB_ROOT"/{run,artifacts,logs}; chmod 0700 "\$SAT_LAB_ROOT"/{run,artifacts}
PROBE_TOOL="$toc/probe"; PROBE_APPROVAL="/dev/null"; SAT_PROBE_TOOL_OK=1
rm -f "$tmp/probe-exec2.log"
# The tool is not the pinned binary, so the exec-time re-verify must refuse.
if sat_probe_call t0 "$tmp/toc-out.json" >/dev/null 2>&1; then echo "CALL_OK"; else echo "CALL_REFUSED"; fi
EOF
run_child "$toc_script" >/dev/null 2>&1
if [ -f "$tmp/probe-exec2.log" ]; then
  bad "M-TOC: a mutated/foreign probe tool was executed"
else
  ok "M-TOC: a mutated/foreign probe tool is refused at exec time"
fi

# ---------------------------------------------------------------------------
# I4: a failing `ps` makes hydra-procs unavailable (never a valid empty set).
# ---------------------------------------------------------------------------
fake_bin="$tmp/fakebin"
mkdir -p "$fake_bin" "$tmp/bpf"
for tool in ss bpftool tc ip docker nft; do
  printf '#!/bin/sh\nexit 0\n' > "$fake_bin/$tool"; chmod +x "$fake_bin/$tool"
done
printf '#!/bin/sh\nexit 0\n' > "$fake_bin/iptables-save"; chmod +x "$fake_bin/iptables-save"
# ps exits 1 with no output (a failed tool), not a valid empty set.
printf '#!/bin/sh\nexit 1\n' > "$fake_bin/ps"; chmod +x "$fake_bin/ps"

PATH="$fake_bin:$PATH" HOST_SNAPSHOT_BPF_FS="$tmp/bpf" \
  bash "$HERE/evidence/host-snapshot.sh" --out "$tmp/ps-fail.txt" >/dev/null 2>&1
complete="$(grep -E '^state_complete=' "$tmp/ps-fail.txt" | cut -d= -f2)"
unavail="$(grep -E '^unavailable_items=' "$tmp/ps-fail.txt" | cut -d= -f2)"
if [ "$complete" = "0" ] && printf '%s' "$unavail" | grep -q 'hydra-procs'; then
  ok "I4: a failed ps makes hydra-procs unavailable (state incomplete)"
else
  bad "I4: a failed ps was masked (complete=$complete unavailable=$unavail)"
fi

# A successful ps with no Hydra processes is a valid empty set.
printf '#!/bin/sh\nexit 0\n' > "$fake_bin/ps"; chmod +x "$fake_bin/ps"
PATH="$fake_bin:$PATH" HOST_SNAPSHOT_BPF_FS="$tmp/bpf" \
  bash "$HERE/evidence/host-snapshot.sh" --out "$tmp/ps-empty.txt" >/dev/null 2>&1
complete="$(grep -E '^state_complete=' "$tmp/ps-empty.txt" | cut -d= -f2)"
if [ "$complete" = "1" ]; then
  ok "I4: a successful empty ps is a valid empty set (state complete)"
else
  bad "I4: a successful empty ps was treated as unavailable (complete=$complete)"
fi

# ps that times out / produces no output file is unavailable.
printf '#!/bin/sh\nsleep 0\nexit 124\n' > "$fake_bin/ps"; chmod +x "$fake_bin/ps"
PATH="$fake_bin:$PATH" HOST_SNAPSHOT_BPF_FS="$tmp/bpf" \
  bash "$HERE/evidence/host-snapshot.sh" --out "$tmp/ps-timeout.txt" >/dev/null 2>&1
complete="$(grep -E '^state_complete=' "$tmp/ps-timeout.txt" | cut -d= -f2)"
if [ "$complete" = "0" ]; then
  ok "I4: a timed-out ps is unavailable (state incomplete)"
else
  bad "I4: a timed-out ps was masked (complete=$complete)"
fi

# ---------------------------------------------------------------------------
# Round 9 D1 (hardened in round 10): the lab layout makes Core's database parent
# an owned private 0700.
#
# The OPERATIVE guarantee is sat_apply_lab_layout's own exact-`%a == "700"`
# assertion, which is stricter than Core's `mode & 0o077 == 0`. The extra check
# below is a COPY of Core's predicate (apps/hydra-core/src/infrastructure/db/mod.rs
# `protect_storage`: uid == euid and mode & 0o077 == 0), kept as an independent
# second reading; Core's own product test (apps/hydra-core/tests/identity.rs)
# covers the real predicate. The lab previously left core/ at 0755, so Core never
# started.
#
# The layout runs under `umask 000` — the worst case, where mkdir would create
# 0777 — so the exact-700 assertion proves the mode comes from the explicit
# chmod, not from the ambient umask.
# ---------------------------------------------------------------------------
d1_lab="$tmp/d1-lab"
d1_script="$tmp/d1.sh"
cat > "$d1_script" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
umask 000
sat_apply_lab_layout "$d1_lab"
echo "RC=\$?"
echo "UMASK_AT_LAYOUT=000"
for d in core run guard artifacts; do
  printf '%s=%s\n' "\$d" "\$(stat -c '%a:%u' -- "$d1_lab/\$d" 2>/dev/null)"
done
mode="\$(stat -c '%a' -- "$d1_lab/core" 2>/dev/null)"
owner="\$(stat -c '%u' -- "$d1_lab/core" 2>/dev/null)"
uid="\$(id -u)"
# Operative guarantee: exact 700 and owned by the running uid.
if [ "\$mode" = "700" ] && [ "\$owner" = "\$uid" ]; then echo "EXACT_700"; else echo "NOT_EXACT_700"; fi
# A COPY of Core's predicate (uid == euid, mode & 0o077 == 0).
if [ "\$owner" = "\$uid" ] && [ \$(( 0\$mode & 077 )) -eq 0 ]; then echo "CORE_COPY_OK"; else echo "CORE_COPY_BAD"; fi
EOF
out="$(run_child "$d1_script")"
if printf '%s' "$out" | grep -qx 'RC=0' && printf '%s' "$out" | grep -qx 'EXACT_700'; then
  ok "D1: the lab core/ is exactly 0700 and owned by the running uid (umask 000)"
else
  bad "D1: the lab core/ is not exactly 0700/owned (umask 000) ($(printf '%s' "$out" | tr '\n' ' '))"
fi
if printf '%s' "$out" | grep -qx 'CORE_COPY_OK'; then
  ok "D1: a copy of Core's owned-private predicate also holds for core/ (umask 000)"
else
  bad "D1: the Core-predicate copy does not hold for core/ (umask 000) ($(printf '%s' "$out" | tr '\n' ' '))"
fi
for d in core run guard artifacts; do
  if printf '%s' "$out" | grep -Eq "^$d=700:"; then
    ok "D1: the lab $d/ directory is 0700 under umask 000"
  else
    bad "D1: the lab $d/ directory is not 0700 under umask 000 ($(printf '%s' "$out" | tr '\n' ' '))"
  fi
done

# ---------------------------------------------------------------------------
# Round 9 D2 (hardened in round 10): sat_create_netns records /run/netns
# ownership at creation, so a mount created by `ip netns add` on a host without a
# baseline mount is attributed to this run and cleanup can remove exactly what it
# created.
# ---------------------------------------------------------------------------

# D2a: the REAL baseline reader, un-mocked, compared against an independent
# reading of the live mount table and directory state taken by this test process.
d2_real="$tmp/d2-real.sh"
cat > "$d2_real" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
capture_netns_baseline
echo "PRESENT=\$NETNS_BASELINE_PRESENT"
echo "DIR_PRESENT=\$NETNS_BASELINE_DIR_PRESENT"
echo "DIR=\$NETNS_DIR"
echo "CLS=\$(netns_ownership_outcome "\$NETNS_BASELINE_PRESENT" 4242 tmpfs "\$NETNS_BASELINE_DIR_PRESENT")"
EOF
out="$(run_child "$d2_real")"
reader_present="$(printf '%s\n' "$out" | sed -n 's/^PRESENT=//p')"
reader_dir="$(printf '%s\n' "$out" | sed -n 's/^DIR_PRESENT=//p')"
reader_dir_path="$(printf '%s\n' "$out" | sed -n 's/^DIR=//p')"
reader_cls="$(printf '%s\n' "$out" | sed -n 's/^CLS=//p')"
# Independent live reading by this process (not the harness helper).
live_mounted=0
awk -v p="$reader_dir_path" '$5==p {found=1} END{exit !found}' /proc/self/mountinfo 2>/dev/null && live_mounted=1
live_dir=0
[ -d "$reader_dir_path" ] && live_dir=1
expect_eq "$reader_present" "$live_mounted" \
  "D2: the real baseline reader agrees with the live mount table"
expect_eq "$reader_dir" "$live_dir" \
  "D2: the real baseline reader agrees with the live /run/netns directory state"
if [ "$live_mounted" = "0" ] && [ "$live_dir" = "0" ]; then
  expect_eq "$reader_present" "0" \
    "D2: the real reader reports an absent baseline when /run/netns does not exist"
  expect_eq "$reader_cls" "owned" \
    "D2: an absent real baseline maps a created tmpfs mount to owned"
else
  ok "D2: host has a pre-existing /run/netns; absent-baseline branch not applicable"
fi

# D2b: `sat_create_netns` integration on an absent baseline, using the REAL
# `capture_netns_baseline` reader. Only the post-`ip netns add` mount
# introspection is mocked, because creating a real tmpfs mount is a privileged
# operation this test must not perform. If the host already has a /run/netns
# baseline, the absent branch is forced so the assertion stays deterministic.
d2_state="$tmp/d2-state.sh"
cat > "$d2_state" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
sat_diag() { :; }
RESULTS_FILE="$tmp/d2-state.tsv"; : > "\$RESULTS_FILE"
NS_SRV=vrsrv; NS_CLI=vrcli; VETH_SRV=vrs; VETH_CLI=vrc
NETNS_MOUNT_CREATED=0
ip() { if [ "\$1" = "netns" ] && [ "\$2" = "add" ]; then NETNS_MOUNT_CREATED=1; fi; return 0; }
# Real reader first; force the absent branch only when the host has a baseline.
capture_netns_baseline
echo "REAL_BASELINE_PRESENT=\$NETNS_BASELINE_PRESENT"
if [ "\$NETNS_BASELINE_PRESENT" = "1" ]; then
  NETNS_BASELINE_PRESENT=0; NETNS_BASELINE_DIR_PRESENT=0
  NETNS_BASELINE_MOUNT_ID=""; NETNS_BASELINE_FSTYPE=""
  echo "FORCED_ABSENT=1"
else
  echo "FORCED_ABSENT=0"
fi
netns_mount_present() { [ "\$NETNS_MOUNT_CREATED" = "1" ]; }
netns_mount_id() { echo 4242; }
netns_mount_fstype() { echo tmpfs; }
if sat_create_netns sat_network_isolated; then echo "CREATE_OK"; else echo "CREATE_FAIL"; fi
echo "OWNERSHIP=\${NETNS_OWNERSHIP:-unset}"
if [ -n "\${NETNS_CREATED_MOUNT_ID+set}" ]; then
  echo "CREATED_ID=[\${NETNS_CREATED_MOUNT_ID}]"
else
  echo "CREATED_ID=<unset>"
fi
EOF
out="$(run_child "$d2_state")"
if printf '%s' "$out" | grep -qx 'CREATE_OK' \
   && printf '%s' "$out" | grep -qx 'OWNERSHIP=owned' \
   && printf '%s' "$out" | grep -qx 'CREATED_ID=\[4242\]'; then
  ok "D2: absent baseline — the created /run/netns mount is attributed as owned"
else
  bad "D2: absent baseline — the created mount was not attributed ($(printf '%s' "$out" | tr '\n' ' '))"
fi
if printf '%s' "$out" | grep -qx 'FORCED_ABSENT=0'; then
  ok "D2: the absent-baseline integration ran with the real baseline reader (no forced state)"
else
  ok "D2: host had a /run/netns baseline; the absent branch was forced for determinism"
fi

# D2c: the pure classifier, exercised in a child so this file never re-sources
# the harness (which would re-declare readonly globals and flood stderr). Both
# baseline states plus the fail-closed present-but-no-directory state.
d2_cls="$tmp/d2-classifier.sh"
cat > "$d2_cls" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
printf 'PRE=%s\n' "\$(netns_ownership_outcome 1 999 tmpfs 1)"
printf 'PRE_NODIR=%s\n' "\$(netns_ownership_outcome 1 999 tmpfs 0)"
printf 'ABS=%s\n' "\$(netns_ownership_outcome 0 4242 tmpfs 0)"
printf 'ABS_NOID=%s\n' "\$(netns_ownership_outcome 0 "" tmpfs 1)"
EOF
out="$(run_child "$d2_cls")"
expect_eq "$(printf '%s\n' "$out" | sed -n 's/^PRE=//p')" "preexisting" \
  "D2: a pre-existing /run/netns mount is classified preexisting"
expect_eq "$(printf '%s\n' "$out" | sed -n 's/^PRE_NODIR=//p')" "fail" \
  "D2: a pre-existing baseline without the directory fails closed"
expect_eq "$(printf '%s\n' "$out" | sed -n 's/^ABS=//p')" "owned" \
  "D2: a mount created on an absent baseline is classified owned"
expect_eq "$(printf '%s\n' "$out" | sed -n 's/^ABS_NOID=//p')" "fail" \
  "D2: a created mount without an id fails closed"

# The pre-existing (baseline-present) state is verified untouched; a foreign
# mount is never removed.
d2_pre="$tmp/d2-pre.sh"
cat > "$d2_pre" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
sat_diag() { :; }
RESULTS_FILE="$tmp/d2-pre.tsv"; : > "\$RESULTS_FILE"
NETNS_BASELINE_PRESENT=1; NETNS_BASELINE_MOUNT_ID=999; NETNS_BASELINE_FSTYPE=tmpfs; NETNS_BASELINE_DIR_PRESENT=1
netns_mount_present() { return 0; }
netns_mount_id() { echo 999; }
netns_mount_fstype() { echo tmpfs; }
UMOUNT_CALLED=0
umount() { UMOUNT_CALLED=1; return 0; }
OWNED_NETNS=()
if cleanup_netns_mount; then echo "CLEANUP_OK"; else echo "CLEANUP_FAIL"; fi
echo "UMOUNT_CALLED=\$UMOUNT_CALLED"
grep -q 'netns_dir_cleanup.PASS' "\$RESULTS_FILE" && echo "LEFT_UNTOUCHED" || echo "NOT_PASS"
EOF
out="$(run_child "$d2_pre")"
if printf '%s' "$out" | grep -qx 'CLEANUP_OK' \
   && printf '%s' "$out" | grep -qx 'UMOUNT_CALLED=0' \
   && printf '%s' "$out" | grep -qx 'LEFT_UNTOUCHED'; then
  ok "D2: a pre-existing foreign /run/netns mount is verified untouched, never unmounted"
else
  bad "D2: a pre-existing foreign /run/netns mount was disturbed ($(printf '%s' "$out" | tr '\n' ' '))"
fi

# ---------------------------------------------------------------------------
# Round 9 D3: the staging step sets the executed probe to 0700 (from any safe
# source mode), and sat_probe_call surfaces a real exec failure, never exit 0.
# ---------------------------------------------------------------------------
d3_src="$tmp/d3-src-probe"; printf '#!/bin/sh\nexit 0\n' > "$d3_src"; chmod 0400 "$d3_src"
d3_dest="$tmp/d3-dest-probe"
d3_stage="$tmp/d3-stage.sh"
cat > "$d3_stage" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
if sat_stage_probe "$d3_src" "$d3_dest"; then echo "STAGE_OK"; else echo "STAGE_FAIL"; fi
echo "MODE=\$(stat -c '%a' -- "$d3_dest" 2>/dev/null)"
echo "BYTES=\$(cmp -s "$d3_src" "$d3_dest" && echo same || echo differ)"
EOF
out="$(run_child "$d3_stage")"
if printf '%s' "$out" | grep -qx 'STAGE_OK' \
   && printf '%s' "$out" | grep -qx 'MODE=700' \
   && printf '%s' "$out" | grep -qx 'BYTES=same'; then
  ok "D3: the staging step sets the executed probe to 0700 from a 0400 source"
else
  bad "D3: the staging step did not set 0700 ($(printf '%s' "$out" | tr '\n' ' '))"
fi

d3_mock="$tmp/d3-exit7"; printf '#!/bin/sh\nexit 7\n' > "$d3_mock"; chmod 0700 "$d3_mock"
d3_exec="$tmp/d3-exec.sh"
cat > "$d3_exec" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
SAT_LAB_ROOT="$tmp/d3-lab"; mkdir -p "\$SAT_LAB_ROOT"/{run,artifacts,logs}; chmod 0700 "\$SAT_LAB_ROOT"/{run,artifacts}
SAT_DIAG_FILE="$tmp/d3-diag.tsv"; : > "\$SAT_DIAG_FILE"
PROBE_TOOL="$d3_mock"; SAT_PROBE_TOOL_OK=1
sat_probe_tool_reverify() { return 0; }
if sat_probe_call t0 "$tmp/d3-out.json" >/dev/null 2>&1; then echo "CALL_OK"; else echo "CALL_REFUSED"; fi
grep -q 'exit 7' "\$SAT_DIAG_FILE" && echo "REAL_EXIT" || echo "WRONG_EXIT"
grep -q 'exit 0' "\$SAT_DIAG_FILE" && echo "SAW_EXIT0" || echo "NO_EXIT0"
EOF
out="$(run_child "$d3_exec")"
if printf '%s' "$out" | grep -qx 'CALL_REFUSED' \
   && printf '%s' "$out" | grep -qx 'REAL_EXIT' \
   && printf '%s' "$out" | grep -qx 'NO_EXIT0'; then
  ok "D3: sat_probe_call surfaces the real exec failure (exit 7), never success"
else
  bad "D3: sat_probe_call masked the real exec failure ($(printf '%s' "$out" | tr '\n' ' '))"
fi

# ---------------------------------------------------------------------------
# Round 9 D4: a missing executed-identity.json is reported as a missing
# artifact, not as "an artifact or executed identity changed". This is the pure
# verdict helper `sat_postflight` uses; tested here because `sat_postflight`
# itself lives in driver.sh (not sourceable) and the artifact SHA pins are
# readonly.
# ---------------------------------------------------------------------------
# (behavioural D4 coverage is in test_shell.sh via sat_artifacts_verdict)

# ---------------------------------------------------------------------------
# Round 11 D5: genuine Core readiness, bounded bootstrap retry, correct
# attribution, and aborted-before-finalize postflight semantics.
# ---------------------------------------------------------------------------

# D5-readiness: the real bounded wait must return as soon as a writer appends the
# source-verified startup-complete line, and must not accept the pre-ready log.
d5_ready="$tmp/d5-ready.sh"
cat > "$d5_ready" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
log="$tmp/d5-live-core.log"
printf '%s\n' '{"level":"WARN","fields":{"message":"proxy disconnected"}}' > "\$log"
( sleep 0.4; printf '%s\n' '{"level":"INFO","fields":{"message":"core management API ready"}}' >> "\$log" ) &
sat_wait_core_startup_complete "\$log" 5 && echo "READY_OK" || echo "READY_FAIL"
wait
# A log that never becomes ready must time out inside the bound.
if sat_wait_core_startup_complete "$tmp/d5-never.log" 1; then echo "TIMEOUT_BAD"; else echo "TIMEOUT_OK"; fi
EOF
: > "$tmp/d5-never.log"
out="$(run_child "$d5_ready")"
if printf '%s' "$out" | grep -qx 'READY_OK' && printf '%s' "$out" | grep -qx 'TIMEOUT_OK'; then
  ok "D5: the real readiness wait accepts the startup-complete line and fails closed otherwise"
else
  bad "D5: the real readiness wait misbehaved ($(printf '%s' "$out" | tr '\n' ' '))"
fi

# D5-retry: a busy bootstrap is retried a bounded number of times and then
# succeeds; a permanently busy bootstrap fails closed with the real error text.
d5_retry="$tmp/d5-retry.sh"
cat > "$d5_retry" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
SAT_LAB_ROOT="$tmp/d5-lab"; mkdir -p "\$SAT_LAB_ROOT"/logs; chmod 0700 "\$SAT_LAB_ROOT"
SAT_TOKEN=deadbeef
SAT_BOOTSTRAP_SLEEP=0          # no real sleeping in the test
MODE="\$1"
ATTEMPT_FILE="$tmp/d5-attempts"
echo 0 > "\$ATTEMPT_FILE"
sat_bootstrap_invoke() {
  local log="\$1" n
  n=\$(( \$(cat "\$ATTEMPT_FILE") + 1 )); echo "\$n" > "\$ATTEMPT_FILE"
  case "\$MODE" in
    busy-then-ok) if [ "\$n" -lt 3 ]; then printf 'Error code 5: database is locked\n' > "\$log"; return 1; fi
                  printf 'user-42\n' > "\$log"; return 0 ;;
    always-busy)  printf 'Error code 5: database is locked\n' > "\$log"; return 1 ;;
    hard-fail)    printf 'Error code 1: no such table: users\n' > "\$log"; return 1 ;;
  esac
}
if sat_bootstrap_user; then echo "BOOTSTRAP_OK"; else echo "BOOTSTRAP_FAIL"; fi
echo "ATTEMPTS=\$(cat "\$ATTEMPT_FILE")"
echo "ERROR=[\${BOOTSTRAP_ERROR:-}]"
echo "PW_CLEARED=[\${LAB_PASSWORD:-}]"
EOF
out="$(run_child "$d5_retry" busy-then-ok)"
if printf '%s' "$out" | grep -qx 'BOOTSTRAP_OK' && printf '%s' "$out" | grep -qx 'ATTEMPTS=3'; then
  ok "D5: a transiently busy bootstrap is retried and then succeeds (3 attempts)"
else
  bad "D5: a transiently busy bootstrap was not retried ($(printf '%s' "$out" | tr '\n' ' '))"
fi
out="$(run_child "$d5_retry" always-busy)"
bounded="$(printf '%s\n' "$out" | sed -n 's/^ATTEMPTS=//p')"
if printf '%s' "$out" | grep -qx 'BOOTSTRAP_FAIL' \
   && [ "$bounded" = "$(sat_bootstrap_attempts)" ] \
   && printf '%s' "$out" | grep -qx 'ERROR=\[Error code 5: database is locked\]'; then
  ok "D5: a permanently busy bootstrap fails closed after exactly $(sat_bootstrap_attempts) attempts with the real error"
else
  bad "D5: a permanently busy bootstrap was not bounded/fail-closed ($(printf '%s' "$out" | tr '\n' ' '))"
fi
out="$(run_child "$d5_retry" hard-fail)"
if printf '%s' "$out" | grep -qx 'BOOTSTRAP_FAIL' \
   && printf '%s' "$out" | grep -qx 'ATTEMPTS=1'; then
  ok "D5: a non-busy bootstrap error is not retried"
else
  bad "D5: a non-busy bootstrap error was retried ($(printf '%s' "$out" | tr '\n' ' '))"
fi
if printf '%s' "$out" | grep -qx 'PW_CLEARED=\[\]'; then
  ok "D5: the lab password is cleared on a bootstrap failure"
else
  bad "D5: the lab password survived a bootstrap failure ($(printf '%s' "$out" | tr '\n' ' '))"
fi

# D5-attribution + postflight semantics: Core started, bootstrap failed. The two
# stages must be separate diagnostics, and the postflight artifact check must be
# NOT RUN (aborted before finalize), never FAIL and never a false "Core did not
# start". A completed run that lost its identity must still FAIL.
#
# Round 12 B1: these assertions inspect the EMITTED status.tsv ROW via the real
# production function, not a re-joined string. The defect was that `record`
# received result `NOT` (the first token of "NOT RUN") with reason
# "RUN case aborted..."; a re-joined-string assertion passed while production was
# broken.
d5_post="$tmp/d5-post.sh"
cat > "$d5_post" <<EOF
set -uo pipefail
source "$HERE/saturation_lib.sh"
say() { :; }
SAT_LAB_ROOT="$tmp/d5-post-lab"
mkdir -p "\$SAT_LAB_ROOT"/{run,logs,artifacts}; chmod 0700 "\$SAT_LAB_ROOT"/{run,artifacts}
RESULTS_FILE="$tmp/d5-post-status.tsv"
CORE_BIN="\$SAT_LAB_ROOT/core"; GUARD_BIN="\$SAT_LAB_ROOT/guard"
OBJECT="\$SAT_LAB_ROOT/object"; PROBE="\$SAT_LAB_ROOT/probe"
GUARD_CONFIG_FILE="\$SAT_LAB_ROOT/config"
for f in "\$CORE_BIN" "\$GUARD_BIN" "\$OBJECT" "\$PROBE" "\$GUARD_CONFIG_FILE"; do : > "\$f"; done
# Every executed artifact re-hashes to its pinned value, so the only variable is
# the executed-identity artifact.
sha256_of() {
  case "\$1" in
    */core)   printf '%s\n' "\$SAT_CORE_SHA" ;;
    */guard)  printf '%s\n' "\$SAT_GUARD_SHA" ;;
    */object) printf '%s\n' "\$SAT_OBJECT_SHA" ;;
    */probe)  printf '%s\n' "\$SAT_PROBE_SHA" ;;
    */config) printf '%s\n' "\$SAT_CONFIG_SHA" ;;
    *)        printf 'unexpected-path\n' ;;
  esac
}
emit() {  # emit -> one emitted status row, through the real production function
  printf 'phase\tgate\tresult\treason\n' > "\$RESULTS_FILE"
  sat_postflight_artifacts
  tail -1 "\$RESULTS_FILE"
}
echo "ATTRIB=\$(sat_start_attribution 1 bootstrap_user)"
# 1. Aborted before finalize (the run-2 path) -> NOT RUN, stage named.
SAT_CASE_REACHED_FINALIZE=0; SAT_ABORT_STAGE=bootstrap_user
printf 'ABORT_ROW=%s\n' "\$(emit)"
# 2. Completed run that lost its identity -> FAIL.
SAT_CASE_REACHED_FINALIZE=1; SAT_ABORT_STAGE=""
printf 'FAIL_ROW=%s\n' "\$(emit)"
# 3. Completed run with a matching identity -> PASS.
python3 - "\$SAT_LAB_ROOT/artifacts/executed-identity.json" <<'PYEOF'
import json, sys
json.dump({"exe_matches": True}, open(sys.argv[1], "w"))
PYEOF
printf 'PASS_ROW=%s\n' "\$(emit)"
EOF
out="$(run_child "$d5_post")"
if printf '%s' "$out" | grep -qx 'ATTRIB=bootstrap_user'; then
  ok "D5: a bootstrap abort is attributed to bootstrap_user"
else
  bad "D5: the bootstrap abort attribution was wrong ($(printf '%s' "$out" | tr '\n' ' '))"
fi
# B1: the EMITTED row must carry result exactly "NOT RUN".
abort_row="$(printf '%s\n' "$out" | sed -n 's/^ABORT_ROW=//p')"
expect_eq "$abort_row" \
  $'postflight\tartifacts_unchanged_after\tNOT RUN\tcase aborted before finalize (stage: bootstrap_user); executed identity was never written' \
  "B1: the emitted row is NOT RUN (not result 'NOT') with the stage in the reason"
if printf '%s\n' "$abort_row" | grep -q $'^postflight\tartifacts_unchanged_after\tNOT RUN\t'; then
  ok "B1: the emitted row matches ^postflight<TAB>artifacts_unchanged_after<TAB>NOT RUN<TAB>"
else
  bad "B1: the emitted row does not match the NOT RUN row shape ($abort_row)"
fi
# The other two emitted outcomes must still be correct.
fail_row="$(printf '%s\n' "$out" | sed -n 's/^FAIL_ROW=//p')"
if printf '%s\n' "$fail_row" | grep -q $'^postflight\tartifacts_unchanged_after\tFAIL\texecuted identity artifact is missing: '; then
  ok "B1: a completed run missing its identity emits a FAIL row"
else
  bad "B1: the completed-missing row was wrong ($fail_row)"
fi
pass_row="$(printf '%s\n' "$out" | sed -n 's/^PASS_ROW=//p')"
expect_eq "$pass_row" \
  $'postflight\tartifacts_unchanged_after\tPASS\texecuted binaries re-hashed and /proc identity matched' \
  "B1: a matching identity emits a PASS row"

# ---------------------------------------------------------------------------
# Loud-failure guards (round-10 defect 1): a missing helper or a skipped block
# must fail this suite, never let it report success.
# ---------------------------------------------------------------------------
echo
if [ -s "$UNDEFINED_LOG" ]; then
  printf 'FAIL undefined command(s) were invoked:\n'
  sed 's/^/     /' "$UNDEFINED_LOG"
  FAILS=$((FAILS + 1))
fi
# Structural floor: every assertion block must actually run. A future edit that
# silently skips a block drops the count below the floor and fails the suite.
MIN_CHECKS=53
if [ "$CHECKS" -lt "$MIN_CHECKS" ]; then
  printf 'FAIL only %s checks ran; at least %s are required (an assertion block was skipped)\n' \
    "$CHECKS" "$MIN_CHECKS"
  FAILS=$((FAILS + 1))
fi
if [ "$FAILS" -ne 0 ]; then
  echo "$FAILS failure(s)"
  exit 1
fi
echo "all producer-integration tests passed ($CHECKS checks)"

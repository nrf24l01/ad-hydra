#!/usr/bin/env bash
# Pure shell tests for the guard-lifecycle harness. No network, mount, BPF,
# signal, listener or Hydra process is used. driver.sh is sourced only; its
# `main` runs only when it is executed, so these tests never start a lab.
#
# Run: bash tests/operator/guard-lifecycle/test_shell.sh

set -uo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=driver.sh
source "$HERE/driver.sh"

FAILS=0
ok() { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; FAILS=$((FAILS + 1)); }
expect_eq() {
  if [ "$1" = "$2" ]; then ok "$3"; else bad "$3 (got '$1', want '$2')"; fi
}

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

# ---------------------------------------------------------------------------
# Syntax and optional lint.
# ---------------------------------------------------------------------------

for script in driver.sh lifecycle_lib.sh cases.sh test_shell.sh; do
  if bash -n "$HERE/$script"; then ok "bash -n $script"; else bad "bash -n $script"; fi
done

if command -v shellcheck >/dev/null 2>&1; then
  for script in driver.sh lifecycle_lib.sh cases.sh test_shell.sh; do
    if shellcheck -S warning "$HERE/$script" >/dev/null 2>&1; then
      ok "shellcheck $script"
    else
      printf 'warn shellcheck %s reported warnings (not fatal)\n' "$script"
    fi
  done
else
  printf 'warn shellcheck not installed; skipped (not fatal)\n'
fi

# ---------------------------------------------------------------------------
# Pure lab-root decisions.
# ---------------------------------------------------------------------------

expect_eq "$(lifecycle_lab_root_decision /root/hydra-guard-lifecycle-abc 0 0)" \
  ok "lab root under the lifecycle prefix is accepted"
expect_eq "$(lifecycle_lab_root_decision /tmp/hydra-guard-lifecycle-abc 0 0)" \
  outside "lab root outside the lifecycle prefix is refused"
expect_eq "$(lifecycle_lab_root_decision /root/hydra-guard-team1-abc 0 0)" \
  outside "team1 lab prefix is not accepted for lifecycle"
expect_eq "$(lifecycle_lab_root_decision /root/hydra-guard-lifecycle-abc 1 0)" \
  exists "existing lab root is refused"
expect_eq "$(lifecycle_lab_root_decision /root/hydra-guard-lifecycle-abc 0 1)" \
  symlink "symlinked lab root is refused"

# ---------------------------------------------------------------------------
# Refusal paths (each runs in a subshell because die exits 2).
# ---------------------------------------------------------------------------

expect_refused() {
  local label="$1" needle="$2"
  shift 2
  local out rc
  out="$("$@" 2>&1)"
  rc=$?
  if [ "$rc" -ne 2 ]; then
    bad "$label (exit $rc, expected 2): $out"
    return
  fi
  case "$out" in
    *"$needle"*) ok "$label" ;;
    *) bad "$label (missing '$needle'): $out" ;;
  esac
}

expect_refused "unknown case is refused" "unknown --case" \
  bash -c 'source "$1"; parse_args --case nope; lifecycle_validate_case' _ "$HERE/driver.sh"
expect_refused "missing case is refused" "--case is required" \
  bash -c 'source "$1"; parse_args --transport tcp; lifecycle_validate_case' _ "$HERE/driver.sh"
expect_refused "UDP is out of scope" "UDP is out of scope" \
  bash -c 'source "$1"; parse_args --case core_restart --transport udp; lifecycle_validate_transport' _ "$HERE/driver.sh"
expect_refused "missing transport is refused" "--transport tcp is required" \
  bash -c 'source "$1"; parse_args --case core_restart; lifecycle_validate_transport' _ "$HERE/driver.sh"
expect_refused "missing confirm is refused" "HYDRA_GUARD_LIFECYCLE_CONFIRM" \
  bash -c 'source "$1"; unset HYDRA_GUARD_LIFECYCLE_CONFIRM; lifecycle_check_confirm' _ "$HERE/driver.sh"
expect_refused "new Guard without a hash is refused" "requires --guard-new-sha256" \
  bash -c 'source "$1"; parse_args --case upgrade_in_place --guard-new-bin /tmp/x' _ "$HERE/driver.sh"
expect_refused "new hash without a binary is refused" "requires --guard-new-bin" \
  bash -c 'source "$1"; parse_args --case upgrade_in_place --guard-new-sha256 deadbeef' _ "$HERE/driver.sh"

# ---------------------------------------------------------------------------
# Artifact/case support is decided by the pure Python planner.
# ---------------------------------------------------------------------------

plan_supported() {
  local case="$1" guard="$2" new="${3:-}" manifest="${4:-}"
  local -a args=(plan --case "$case" --guard-sha "$guard")
  [ -n "$new" ] && args+=(--guard-new-sha "$new")
  [ -n "$manifest" ] && args+=(--guard-manifest "$manifest")
  python3 "$HERE/lifecycle.py" "${args[@]}" | python3 -c \
    'import json,sys; print("yes" if json.load(sys.stdin).get("supported") else "no")'
}

plan_reason() {
  local case="$1" guard="$2" new="${3:-}" manifest="${4:-}"
  local -a args=(plan --case "$case" --guard-sha "$guard")
  [ -n "$new" ] && args+=(--guard-new-sha "$new")
  [ -n "$manifest" ] && args+=(--guard-manifest "$manifest")
  python3 "$HERE/lifecycle.py" "${args[@]}" | python3 -c \
    'import json,sys; print(json.load(sys.stdin).get("reason",""))'
}

CURRENT_GUARD="6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd"
OLD_GUARD="4438e6f0e9835f8c61fe57c8a070b0b0e6bb81f1c0c22451d76512e9664e556f"

expect_eq "$(plan_supported guard_restart_same_epoch "$OLD_GUARD")" yes \
  "same-epoch restart is build-independent on the old Guard"
expect_eq "$(plan_supported core_restart "$OLD_GUARD")" yes \
  "Core restart is build-independent on the old Guard"
expect_eq "$(plan_supported guard_restart_new_epoch "$OLD_GUARD")" no \
  "old pre-fix Guard is refused for the new-epoch case"
case "$(plan_reason guard_restart_new_epoch "$OLD_GUARD")" in
  *predates*) ok "old Guard refusal says it predates the fix" ;;
  *) bad "old Guard refusal reason is not explicit" ;;
esac
expect_eq "$(plan_supported guard_restart_new_epoch "$CURRENT_GUARD")" yes \
  "current post-fix Guard is accepted for the new-epoch case"
expect_eq "$(plan_supported upgrade_in_place "$CURRENT_GUARD")" no \
  "upgrade without a distinct pair is NOT RUN"
case "$(plan_reason upgrade_in_place "$CURRENT_GUARD")" in
  *"NOT RUN"*) ok "upgrade without a pair is explicitly NOT RUN" ;;
  *) bad "upgrade without a pair is not explicit" ;;
esac
expect_eq "$(plan_supported upgrade_in_place "$CURRENT_GUARD" "$CURRENT_GUARD")" no \
  "same-artifact restart is not an upgrade"

# ---------------------------------------------------------------------------
# Gate-name drift: every shell-owned gate must be emitted literally.
# ---------------------------------------------------------------------------

shell_gates="$(python3 - "$HERE" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import lifecycle
print("\n".join(lifecycle.SHELL_GATE_NAMES))
PY
)"
while IFS= read -r gate; do
  [ -n "$gate" ] || continue
  if grep -Rq -- "$gate" "$HERE/driver.sh" "$HERE/lifecycle_lib.sh" "$HERE/cases.sh"; then
    ok "shell gate $gate is emitted by the harness"
  else
    bad "shell gate $gate is in lifecycle.py but not in the shell source"
  fi
done <<< "$shell_gates"

# ---------------------------------------------------------------------------
# Dry-run ordering is static: the plan must be printed before any lab creation.
# ---------------------------------------------------------------------------

dry_line="$(grep -n '^dry_run_plan$' "$HERE/driver.sh" | head -1 | cut -d: -f1)"
lab_line="$(grep -n '^create_lab$' "$HERE/driver.sh" | head -1 | cut -d: -f1)"
call_dry="$(grep -n 'dry_run_plan$' "$HERE/driver.sh" | tail -1 | cut -d: -f1)"
call_lab="$(grep -n '^  create_lab$' "$HERE/driver.sh" | tail -1 | cut -d: -f1)"
if [ -n "$call_dry" ] && [ -n "$call_lab" ] && [ "$call_dry" -lt "$call_lab" ]; then
  ok "dry-run plan is called before create_lab"
else
  bad "dry-run plan is not ordered before create_lab"
fi

# ---------------------------------------------------------------------------
# Staged identity comparison (regression: timestamp must not force a mismatch;
# an unreadable digest must be NOT RUN, not a false PASS/FAIL).
# ---------------------------------------------------------------------------

staged_dir="$tmp/staged"
mkdir -p "$staged_dir"
python3 - "$staged_dir" <<'PY'
import json, sys
d = sys.argv[1]
h = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
base = {"core": h, "guard": h, "guard_new": "", "object": h,
        "config": h, "helper": h,
        "manifest_sha256": h, "manifest_guard_new_sha256": "",
        "manifest_guard_new_bytes": "6075760",
        "manifest_old_guard_sha256": h,
        "manifest_embedded_object_sha256": h,
        "manifest_new_guard_path": "/root/art/bin/hydra-guard",
        "manifest_old_guard_path": "historical/guard/hydra-guard",
        "manifest_source_hashes": "src=a"}
json.dump(dict(base, generated_at="A"), open(f"{d}/before.json", "w"))
json.dump(dict(base, generated_at="B"), open(f"{d}/after.json", "w"))
json.dump(dict(base, generated_at="B", helper="unavailable"),
          open(f"{d}/after-unproven.json", "w"))
json.dump(dict(base, generated_at="B", helper="f" * 64),
          open(f"{d}/after-different.json", "w"))
json.dump(dict(base, generated_at="B", manifest_guard_new_bytes="1"),
          open(f"{d}/after-different-manifest.json", "w"))
PY
expect_eq "$(lifecycle_staged_unchanged "$staged_dir/before.json" "$staged_dir/after.json")" \
  equal "staged identity ignores the timestamp and matches equal hashes"
expect_eq "$(lifecycle_staged_unchanged "$staged_dir/before.json" "$staged_dir/after-unproven.json")" \
  unproven "staged identity is unproven when a digest is unreadable"
expect_eq "$(lifecycle_staged_unchanged "$staged_dir/before.json" "$staged_dir/after-different.json")" \
  different "staged identity detects a changed digest"
expect_eq "$(lifecycle_staged_unchanged "$staged_dir/before.json" "$staged_dir/after-different-manifest.json")" \
  different "staged identity compares the manifest size field"

# ---------------------------------------------------------------------------
# C1: owned pidfile + fresh live child resolution.
# ---------------------------------------------------------------------------

c1_lab="$tmp/c1-lab"
mkdir -p "$c1_lab/run"
LAB_ROOT="$c1_lab"

# A pidfile outside the lab root is never touched.
if lifecycle_prepare_owned_pidfile "$tmp/outside.pid" >/dev/null 2>&1; then
  bad "C1 prepare removed a pidfile outside the lab root"
else
  ok "C1 prepare refuses a pidfile outside the lab root"
fi

# A symlinked pidfile is never removed.
ln -s "$tmp/outside.pid" "$c1_lab/run/link.pid"
if lifecycle_prepare_owned_pidfile "$c1_lab/run/link.pid" >/dev/null 2>&1; then
  bad "C1 prepare followed a symlinked pidfile"
else
  ok "C1 prepare refuses a symlinked pidfile"
fi

# An owned stale pidfile is removed before a spawn.
printf '999999\n' > "$c1_lab/run/guard.pid"
lifecycle_prepare_owned_pidfile "$c1_lab/run/guard.pid"
if [ -e "$c1_lab/run/guard.pid" ]; then
  bad "C1 owned stale pidfile was not removed"
else
  ok "C1 owned stale pidfile is removed before spawn"
fi

# A stale, dead pid already in the file is never accepted: a delayed writer
# replaces it, and the resolver must return the fresh live child instead.
printf '999999\n' > "$c1_lab/run/guard.pid"
( sh -c 'sleep 0.2; echo $$ > "$0"; exec sleep 20' "$c1_lab/run/guard.pid" ) &
writer_pid=$!
fresh_pid="$(lifecycle_resolve_started_pid "$c1_lab/run/guard.pid" "$writer_pid" \
  "$(command -v sleep)" "" 50)"
if [ -n "$fresh_pid" ] && [ "$fresh_pid" != "999999" ] && pid_alive "$fresh_pid"; then
  ok "C1 stale pid 999999 is rejected; fresh live child is accepted"
else
  bad "C1 stale pid was accepted or no fresh child resolved (got '$fresh_pid')"
fi
if [ -n "$fresh_pid" ]; then
  track_pid "$fresh_pid"
  stop_pid "$fresh_pid" 2>/dev/null || true
fi
wait "$writer_pid" 2>/dev/null || true

# A live foreign pid (pid 1) is refused rather than registered.
printf '1\n' > "$c1_lab/run/guard.pid"
sleep 20 &
foreign_launcher=$!
if lifecycle_resolve_started_pid "$c1_lab/run/guard.pid" "$foreign_launcher" \
     "$(command -v sleep)" "" 10 >/dev/null 2>&1; then
  bad "C1 resolver accepted the foreign pid 1"
else
  ok "C1 resolver refuses a live foreign pid"
fi
track_pid "$foreign_launcher"
stop_pid "$foreign_launcher" 2>/dev/null || true

# The parent/descendant walk is what proves the child belongs to this launcher.
sleep 20 &
desc_child=$!
if lifecycle_pid_descends_from "$desc_child" "$$"; then
  ok "C1 a direct child descends from the test shell"
else
  bad "C1 a direct child did not descend from the test shell"
fi
if lifecycle_pid_descends_from 1 "$$"; then
  bad "C1 pid 1 was accepted as a descendant"
else
  ok "C1 pid 1 is not a descendant"
fi
track_pid "$desc_child"
stop_pid "$desc_child" 2>/dev/null || true

# A directly-executed child is accepted only with the expected binary; a
# mismatched binary is refused (the fork/exec window is bounded).
sleep 20 &
own_child=$!
if lifecycle_wait_own_child "$own_child" "$(command -v sleep)" 20; then
  ok "C1 direct child with the expected binary is accepted"
else
  bad "C1 direct child with the expected binary was refused"
fi
if lifecycle_wait_own_child "$own_child" "$(command -v true)" 5; then
  bad "C1 direct child with a mismatched binary was accepted"
else
  ok "C1 direct child with a mismatched binary is refused"
fi
track_pid "$own_child"
stop_pid "$own_child" 2>/dev/null || true

# ---------------------------------------------------------------------------
# C1 netns identity (fix round 2): a named netns is a bind-mount REGULAR FILE,
# not a symlink. The production readers must report the nsfs inode number via
# `stat -L`, and the resolver must compare numeric inodes, failing closed on an
# empty/unproven side.
# ---------------------------------------------------------------------------

netns_dir="$tmp/netns"
mkdir -p "$netns_dir"
: > "$netns_dir/regular-ns"          # regular file: bind-mount stand-in
: > "$netns_dir/other-ns"            # a different regular file (different inode)
regular_inode="$(stat -L -c '%i' "$netns_dir/regular-ns")"
other_inode="$(stat -L -c '%i' "$netns_dir/other-ns")"

named_inode="$(lifecycle_named_netns_inode regular-ns "$netns_dir")"
case "$named_inode" in
  ''|*[!0-9]*) bad "C1 named netns reader returned no numeric inode ('$named_inode')" ;;
  *) ok "C1 named netns reader returns a numeric inode on a regular file" ;;
esac
expect_eq "$named_inode" "$regular_inode" \
  "C1 named netns reader matches stat -L on the regular-file stand-in"

expect_eq "$(lifecycle_named_netns_inode missing-ns "$netns_dir")" "" \
  "C1 named netns reader is empty for a missing entry"

sleep 20 &
ns_child=$!
proc_inode="$(lifecycle_proc_netns_inode "$ns_child")"
case "$proc_inode" in
  ''|*[!0-9]*) bad "C1 /proc/<pid>/ns/net reader returned no numeric inode ('$proc_inode')" ;;
  *) ok "C1 /proc/<pid>/ns/net reader returns a numeric inode" ;;
esac

expect_eq "$(lifecycle_netns_inode_matches "$regular_inode" "$regular_inode")" match \
  "C1 identical inodes match"
expect_eq "$(lifecycle_netns_inode_matches "$regular_inode" "$other_inode")" mismatch \
  "C1 different inodes mismatch"
expect_eq "$(lifecycle_netns_inode_matches "" "$proc_inode")" unproven \
  "C1 an empty expected inode is unproven, never a match"
expect_eq "$(lifecycle_netns_inode_matches "$regular_inode" "")" unproven \
  "C1 an empty actual inode is unproven, never a match"

# A live positive comparison: the child is in this host netns, and a test-only
# symlink stand-in points at the same nsfs inode. This exercises the production
# comparison path end to end without creating a namespace or mount. The
# regular-file test above separately proves the non-symlink bind-mount shape.
ln -sfn "/proc/$$/ns/net" "$netns_dir/live-ns"
printf '%s\n' "$ns_child" > "$c1_lab/run/guard.pid"
if ( LIFECYCLE_NETNS_DIR="$netns_dir"
     lifecycle_resolve_started_pid "$c1_lab/run/guard.pid" "$ns_child" \
       "$(command -v sleep)" "live-ns" 20 ) | grep -qx "$ns_child"; then
  ok "C1 resolver accepts a child whose netns inode matches the named entry"
else
  bad "C1 resolver rejected a matching netns identity"
fi

# A different named inode (the regular-file stand-in) must not match.
if ( LIFECYCLE_NETNS_DIR="$netns_dir"
     lifecycle_resolve_started_pid "$c1_lab/run/guard.pid" "$ns_child" \
       "$(command -v sleep)" "other-ns" 10 ) >/dev/null 2>&1; then
  bad "C1 resolver accepted a mismatched netns inode"
else
  ok "C1 resolver refuses a mismatched netns inode"
fi

# A missing named entry is unproven and refused.
if ( LIFECYCLE_NETNS_DIR="$netns_dir"
     lifecycle_resolve_started_pid "$c1_lab/run/guard.pid" "$ns_child" \
       "$(command -v sleep)" "definitely-missing-ns" 5 ) >/dev/null 2>&1; then
  bad "C1 resolver accepted a child without the required netns"
else
  ok "C1 resolver refuses a child whose required netns is unproven"
fi

track_pid "$ns_child"
stop_pid "$ns_child" 2>/dev/null || true

# Source contract: the production readers use stat, not readlink, and the
# production resolver uses the inode comparison (not just a new untested helper).
if awk '/^lifecycle_named_netns_inode\(\)/,/^}/' "$HERE/lifecycle_lib.sh" | grep -q 'stat -L'; then
  ok "C1 production named-netns reader uses stat -L"
else
  bad "C1 production named-netns reader does not use stat -L"
fi
if awk '/^lifecycle_proc_netns_inode\(\)/,/^}/' "$HERE/lifecycle_lib.sh" | grep -q 'stat -L'; then
  ok "C1 production /proc netns reader uses stat -L"
else
  bad "C1 production /proc netns reader does not use stat -L"
fi
if awk '/^lifecycle_resolve_started_pid\(\)/,/^}/' "$HERE/lifecycle_lib.sh" | grep -q 'lifecycle_netns_inode_matches'; then
  ok "C1 production resolver uses the netns inode comparison"
else
  bad "C1 production resolver does not use the netns inode comparison"
fi
if awk '/^lifecycle_named_netns_inode\(\)/,/^}/' "$HERE/lifecycle_lib.sh" | grep -q 'readlink'; then
  bad "C1 production named-netns reader still uses readlink"
else
  ok "C1 production named-netns reader no longer uses readlink"
fi

# Description heredoc on one line to keep the stub readable in shell tests.
ip() {
  if [ "$1" = "netns" ] && [ "$2" = "exec" ]; then
    shift 3
    "$@"
    return $?
  fi
  command ip "$@"
}

# The real start helper removes a stale pidfile and registers only the fresh
# child, with a NON-EMPTY expected netns, using the stubbed `ip` so no netns,
# mount or privileged fixture runs.
printf '999999\n' > "$c1_lab/run/guard.pid"
start_out="$tmp/start-helper.out"
( LIFECYCLE_NETNS_DIR="$netns_dir"
  if lifecycle_start_in_netns "stub-ns" "$c1_lab/run/guard.pid" "$c1_lab/guard.log" \
       "$(command -v sleep)" "live-ns" sleep 20; then
    printf '%s\n' "$STARTED_PID"
    stop_pid "$STARTED_PID" 2>/dev/null || true
  fi
) > "$start_out" 2>/dev/null
start_pid="$(cat "$start_out" 2>/dev/null || true)"
if [ -n "$start_pid" ] && [ "$start_pid" != "999999" ]; then
  ok "C1 start helper rejects the stale pidfile and registers the fresh child (non-empty netns)"
else
  bad "C1 start helper did not resolve a fresh child with a non-empty netns"
fi
unset -f ip

# An empty pidfile is a hard bounded failure, never a registered PID.
ip() {
  if [ "$1" = "netns" ] && [ "$2" = "exec" ]; then
    return 0
  fi
  command ip "$@"
}
rm -f "$c1_lab/run/guard.pid"
LIFECYCLE_PID_RESOLVE_DECISECONDS=10
if ( LIFECYCLE_NETNS_DIR="$netns_dir"
     lifecycle_start_in_netns "stub-ns" "$c1_lab/run/guard.pid" "$c1_lab/guard.log" \
       "$(command -v sleep)" "live-ns" sleep 1 ); then
  bad "C1 start helper accepted an empty pidfile"
else
  ok "C1 start helper fails hard on an empty pidfile"
fi

# ---------------------------------------------------------------------------
# F1: postflight finalizer records each postflight gate exactly once.
#
# Runs the REAL `lifecycle_finalize_postflight` from driver.sh with the
# destructive producers stubbed (cleanup_owned, compare_baseline). The two gate
# producers under test (`lifecycle_no_unowned_lab_process` and the missing-gate
# filler) are the real ones. No privilege, no Hydra, no mount.
# ---------------------------------------------------------------------------

f1_lab="$tmp/f1-lab"
mkdir -p "$f1_lab"
f1_results="$tmp/f1-status.tsv"
printf 'phase\tgate\tresult\treason\n' > "$f1_results"

(
  LAB_ROOT="$f1_lab"
  RESULTS_FILE="$f1_results"
  cleanup_owned() { return 0; }
  compare_baseline() { return 0; }
  lifecycle_finalize_postflight
) > "$tmp/f1-finalizer.out" 2>&1

f1_rows="$(awk -F'\t' '$2=="no_unowned_lab_process"' "$f1_results")"
f1_count="$(printf '%s\n' "$f1_rows" | grep -c . || true)"
expect_eq "$f1_count" "1" "F1 finalizer records no_unowned_lab_process exactly once"
if printf '%s\n' "$f1_rows" | awk -F'\t' '$1=="postflight" && $3=="PASS"{found=1} END{exit !found}'; then
  ok "F1 finalizer records it under postflight with PASS"
else
  bad "F1 finalizer did not record it under postflight with PASS: $f1_rows"
fi

# The lifecycle-phase filler must not emit the gate at all (the old order did,
# which is what produced the run-1 duplicate).
f1_lifecycle="$tmp/f1-lifecycle.tsv"
printf 'phase\tgate\tresult\treason\n' > "$f1_lifecycle"
(
  CASE=guard_restart_same_epoch
  RESULTS_FILE="$f1_lifecycle"
  lifecycle_fill_missing_not_run "lifecycle" "synthetic"
) > /dev/null 2>&1
if grep -q $'\t'"no_unowned_lab_process"$'\t' "$f1_lifecycle"; then
  bad "F1 the lifecycle filler still emits no_unowned_lab_process"
else
  ok "F1 the lifecycle filler does not emit no_unowned_lab_process"
fi

# The postflight filler still fails closed for a gate that never ran.
f1_missing="$tmp/f1-missing.tsv"
printf 'phase\tgate\tresult\treason\n' > "$f1_missing"
(
  CASE=core_restart
  RESULTS_FILE="$f1_missing"
  lifecycle_fill_missing_not_run "postflight" "synthetic"
) > /dev/null 2>&1
if grep -q $'\t'no_unowned_lab_process$'\t'"NOT RUN" "$f1_missing"; then
  ok "F1 the postflight filler records a missing gate as NOT RUN (fail closed)"
else
  bad "F1 the postflight filler did not fail closed for a missing gate"
fi

# Source contract: the producer is postflight, and the finalizer order is
# cleanup -> producer -> fill.
if awk '/^lifecycle_no_unowned_lab_process\(\)/,/^}/' "$HERE/lifecycle_lib.sh" | grep -q 'record postflight "no_unowned_lab_process"'; then
  ok "F1 the production producer records the postflight phase"
else
  bad "F1 the production producer does not record the postflight phase"
fi
if awk '/^lifecycle_finalize_postflight\(\)/,/^}/' "$HERE/driver.sh" | grep -n 'cleanup_owned\|lifecycle_no_unowned_lab_process\|lifecycle_fill_missing_not_run' >/dev/null; then
  finalizer_order="$(awk '/^lifecycle_finalize_postflight\(\)/,/^}/' "$HERE/driver.sh" | grep -n 'cleanup_owned\|lifecycle_no_unowned_lab_process\|lifecycle_fill_missing_not_run' | cut -d: -f1 | tr '\n' ' ')"
  cleanup_pos="$(printf '%s\n' "$finalizer_order" | awk '{print $1}')"
  producer_pos="$(printf '%s\n' "$finalizer_order" | awk '{print $2}')"
  fill_pos="$(printf '%s\n' "$finalizer_order" | awk '{print $3}')"
  if [ -n "$cleanup_pos" ] && [ -n "$producer_pos" ] && [ -n "$fill_pos" ] && \
     [ "$cleanup_pos" -lt "$producer_pos" ] && [ "$producer_pos" -lt "$fill_pos" ]; then
    ok "F1 finalizer order is cleanup -> producer -> fill"
  else
    bad "F1 finalizer order is wrong ($finalizer_order)"
  fi
else
  bad "F1 the finalizer function is missing"
fi

# ---------------------------------------------------------------------------
# F2: host hygiene is a pending external gate, not an argv comparison.
# ---------------------------------------------------------------------------

if grep -q -- '--host-after-digest' "$HERE/driver.sh"; then
  bad "F2 driver still accepts --host-after-digest at argv time"
else
  ok "F2 driver no longer accepts --host-after-digest"
fi
if grep -q 'lifecycle_record_host_hygiene_pending' "$HERE/driver.sh"; then
  ok "F2 driver records the pending external host gate"
else
  bad "F2 driver does not record the pending external host gate"
fi

f2_results="$tmp/f2-status.tsv"
printf 'phase\tgate\tresult\treason\n' > "$f2_results"
(
  RESULTS_FILE="$f2_results"
  lifecycle_record_host_hygiene_pending
) > /dev/null 2>&1
f2_rows="$(awk -F'\t' '$2=="host_hygiene_operator"' "$f2_results")"
expect_eq "$(printf '%s\n' "$f2_rows" | grep -c . || true)" "1" \
  "F2 pending host gate is recorded exactly once"
if printf '%s\n' "$f2_rows" | awk -F'\t' '$1=="lifecycle" && $3=="NOT RUN" && $4 ~ /pending external operator attestation/{found=1} END{exit !found}'; then
  ok "F2 pending host gate is lifecycle/NOT RUN with the pending marker"
else
  bad "F2 pending host gate row is wrong: $f2_rows"
fi

expect_refused "F2 a host after-digest argv flag is refused" "unknown argument" \
  bash -c 'source "$1"; parse_args --case core_restart --transport tcp --host-after-digest abc' _ "$HERE/driver.sh"

# ---------------------------------------------------------------------------
# F4: spool state reader (the run-2 case-4 defect).
#
# The real `guard/spool/state.json` is a checksummed envelope:
#   {"version":2,"checksum":N,"state":{"version":2,...,"durable_seq":40,...}}
# The pre-fix shell helper read `durable_seq` at the TOP level, so it always
# returned 0 and `lifecycle_wait_spool_durable` could never pass. The reader must
# now read `state.durable_seq` with schema validation and fail closed on
# malformed / unsupported / boolean / negative / oversize input instead of
# silently returning 0.
# ---------------------------------------------------------------------------

f4_dir="$tmp/f4-spool"
mkdir -p "$f4_dir"

# Real-shaped fixture copied from the actual run-2 case-4 capture (read-only).
f4_real="/tmp/opencode/guard-lifecycle-harness-20261205/fix-round4/pre/run2-case4-spool-state.json"

write_envelope() {
  # write_envelope <path> <inner-state-json>
  printf '{"version":2,"checksum":2528535258,"state":%s}\n' "$2" > "$1"
}

f4_state='{"version":2,"epoch":"e03d427d-1609-46ca-9f23-cd6905b01cb6","spool_path":"/root/lab/guard/spool","durable_seq":40,"resolved_through":40,"next_seq":41,"acked_floor":20,"segment_index":1,"holes":[],"holes_complete":true,"updated_ms":1796483267141}'

# 1) The exact captured real file: 40, not 0 (the run-2 regression).
if [ -f "$f4_real" ]; then
  cp -- "$f4_real" "$f4_dir/state.json"
  expect_eq "$(lifecycle_spool_durable "$f4_dir")" "40" \
    "F4 captured real run-2 state.json yields durable_seq 40 (was 0)"
else
  bad "F4 captured run-2 state.json fixture is missing"
fi

# 2) A freshly written real-shaped envelope.
write_envelope "$f4_dir/state.json" "$f4_state"
expect_eq "$(lifecycle_spool_durable "$f4_dir")" "40" \
  "F4 real-shaped envelope yields durable_seq 40"
if lifecycle_spool_durable "$f4_dir" >/dev/null 2>&1; then
  ok "F4 a valid state file exits 0"
else
  bad "F4 a valid state file exits non-zero"
fi

# 3) durable_seq 0 is a valid value, not an error.
write_envelope "$f4_dir/state.json" \
  '{"version":2,"epoch":"e","spool_path":"/p","durable_seq":0,"resolved_through":0,"next_seq":1,"acked_floor":0,"segment_index":1,"holes":[],"holes_complete":true,"updated_ms":1}'
expect_eq "$(lifecycle_spool_durable "$f4_dir")" "0" \
  "F4 durable_seq 0 is a valid value"

expect_fail_closed() {
  local label="$1" path="$2"
  local out rc
  out="$(lifecycle_spool_durable "$path" 2>/dev/null)"
  rc=$?
  if [ -n "$out" ]; then
    bad "F4 $label printed '$out' instead of failing closed"
    return
  fi
  if [ "$rc" -eq 0 ]; then
    bad "F4 $label exited 0 instead of failing closed"
    return
  fi
  ok "F4 $label fails closed (no value, non-zero exit)"
}

# 4) Missing state.json.
rm -f "$f4_dir/state.json"
expect_fail_closed "a missing state.json" "$f4_dir"

# 5) Malformed JSON.
printf '{"version":2,"state":' > "$f4_dir/state.json"
expect_fail_closed "malformed JSON" "$f4_dir"

# 6) Unsupported envelope version (v1 is refused by the product, not trusted).
write_envelope_v() {
  printf '{"version":%s,"checksum":1,"state":%s}\n' "$2" "$3" > "$1"
}
write_envelope_v "$f4_dir/state.json" 1 "$f4_state"
expect_fail_closed "an unsupported envelope version 1" "$f4_dir"
write_envelope_v "$f4_dir/state.json" 3 "$f4_state"
expect_fail_closed "an unsupported envelope version 3" "$f4_dir"

# 7) A legacy top-level durable_seq (no nested state) is not the product schema.
printf '{"durable_seq":40}\n' > "$f4_dir/state.json"
expect_fail_closed "a legacy top-level durable_seq" "$f4_dir"

# 8) state is not an object.
printf '{"version":2,"checksum":1,"state":40}\n' > "$f4_dir/state.json"
expect_fail_closed "a non-object state" "$f4_dir"

# 9) durable_seq of the wrong type / range.
for bad_value in 'true' '"40"' '40.0' '-1' '18446744073709551616' 'null'; do
  write_envelope "$f4_dir/state.json" \
    "{\"version\":2,\"epoch\":\"e\",\"spool_path\":\"/p\",\"durable_seq\":$bad_value,\"acked_floor\":0,\"updated_ms\":1}"
  expect_fail_closed "durable_seq=$bad_value" "$f4_dir"
done

# 10) The maximum u64 is accepted (matches the Rust u64 field).
write_envelope "$f4_dir/state.json" \
  '{"version":2,"epoch":"e","spool_path":"/p","durable_seq":18446744073709551615,"acked_floor":0,"updated_ms":1}'
expect_eq "$(lifecycle_spool_durable "$f4_dir")" "18446744073709551615" \
  "F4 the maximum u64 durable_seq is accepted"

# 11) An oversize file is refused before parsing.
python3 - "$f4_dir/state.json" <<'PY'
import sys
Path = __import__("pathlib").Path
Path(sys.argv[1]).write_text("{" + " " * (17 * 1024) + "}", encoding="utf-8")
PY
expect_fail_closed "an oversize state.json" "$f4_dir"

# 12) The wait helper advances on the REAL nested shape (not a mock return).
write_envelope "$f4_dir/state.json" "$f4_state"       # durable_seq 40
(
  sleep 0.4
  write_envelope "$f4_dir/state.json" \
    '{"version":2,"epoch":"e","spool_path":"/p","durable_seq":41,"resolved_through":41,"next_seq":42,"acked_floor":20,"segment_index":1,"holes":[],"holes_complete":true,"updated_ms":1796483268000}'
) &
advance_pid=$!
if lifecycle_wait_spool_durable "$f4_dir" 40 20; then
  ok "F4 the wait helper observes durable 40 -> 41 and succeeds"
else
  bad "F4 the wait helper did not observe the advance from 40 to 41"
fi
wait "$advance_pid" 2>/dev/null || true

# 13) No advance: the wait times out (bounded) rather than passing.
write_envelope "$f4_dir/state.json" "$f4_state"
if lifecycle_wait_spool_durable "$f4_dir" 40 1; then
  bad "F4 the wait helper passed without an advance"
else
  ok "F4 the wait helper fails (bounded) when durable does not advance"
fi

# 14) Malformed during the wait: bounded failure, never a quiet zero pass.
printf '{"version":2,"state":' > "$f4_dir/state.json"
if lifecycle_wait_spool_durable "$f4_dir" 0 1; then
  bad "F4 the wait helper passed on a malformed state file"
else
  ok "F4 the wait helper fails on a malformed state file"
fi

# 15) Source contract: the production helper reads state.durable_seq, not the
# top level, and the caller no longer degrades a failed baseline to 0.
if awk '/^lifecycle_spool_durable\(\)/,/^}/' "$HERE/lifecycle_lib.sh" | grep -q 'state"; \|\["state"\]\|get("state")'; then
  ok "F4 the production shell helper reads the nested state object"
else
  bad "F4 the production shell helper does not read the nested state object"
fi
if awk '/^lifecycle_spool_durable\(\)/,/^}/' "$HERE/lifecycle_lib.sh" | grep -q 'STATE_VERSION\|STATE_MAX'; then
  ok "F4 the production shell helper validates the envelope version/bound"
else
  bad "F4 the production shell helper does not validate the envelope"
fi
if grep -q 'SPOOL_DURABLE_BEFORE=0' "$HERE/cases.sh"; then
  bad "F4 the core_restart baseline still degrades to 0 on a failed read"
else
  ok "F4 the core_restart baseline fails closed instead of degrading to 0"
fi

# ---------------------------------------------------------------------------
# Secret hygiene in the shell sources.
# ---------------------------------------------------------------------------

for script in driver.sh lifecycle_lib.sh cases.sh; do
  if grep -Eq -- '--password([^-]|$)' "$HERE/$script"; then
    bad "$script contains a --password argument"
  else
    ok "$script has no --password argument"
  fi
  if grep -Eq 'echo[[:space:]]+"?\$password' "$HERE/$script"; then
    bad "$script echoes the password"
  else
    ok "$script does not echo the password"
  fi
done

if grep -Rq 'Authorization: Bearer' "$HERE/driver.sh" "$HERE/lifecycle_lib.sh" \
     "$HERE/cases.sh"; then
  bad "a shell file contains a literal Authorization header"
else
  ok "no shell file contains a literal Authorization header"
fi

# ---------------------------------------------------------------------------
# Summary.
# ---------------------------------------------------------------------------

printf '\n%s checks failed\n' "$FAILS"
[ "$FAILS" -eq 0 ]

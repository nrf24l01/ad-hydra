#!/usr/bin/env bash
# Pure shell tests for the M2 collector harness.
#
# No root, no socket, no listener, no Guard/Core, no VM. It sources the lab
# helpers (read-only) and exercises the pure decisions plus `driver.sh
# --dry-run`, which must create nothing and refuse a wrong pin.

set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=collector_lab.sh
source "$HERE/collector_lab.sh"

PASS=0
FAIL=0
TMP="$(mktemp -d /tmp/opencode/collector-shell.XXXXXX)"
trap 'rm -rf -- "$TMP"' EXIT

check() {
  local name="$1" expected="$2" actual="$3"
  if [ "$expected" = "$actual" ]; then
    PASS=$((PASS + 1))
    printf 'ok   %s\n' "$name"
  else
    FAIL=$((FAIL + 1))
    printf 'FAIL %s: expected %q, got %q\n' "$name" "$expected" "$actual"
  fi
}

check_rc() {
  local name="$1" expected="$2" rc="$3"
  if [ "$expected" = "$rc" ]; then
    PASS=$((PASS + 1))
    printf 'ok   %s\n' "$name"
  else
    FAIL=$((FAIL + 1))
    printf 'FAIL %s: expected rc %s, got %s\n' "$name" "$expected" "$rc"
  fi
}

# --- syntax ---------------------------------------------------------------
for script in "$HERE"/*.sh; do
  if bash -n "$script"; then
    PASS=$((PASS + 1))
    printf 'ok   bash -n %s\n' "$(basename "$script")"
  else
    FAIL=$((FAIL + 1))
    printf 'FAIL bash -n %s\n' "$(basename "$script")"
  fi
done
for py in "$HERE"/*.py; do
  if python3 -m py_compile "$py"; then
    PASS=$((PASS + 1))
    printf 'ok   py_compile %s\n' "$(basename "$py")"
  else
    FAIL=$((FAIL + 1))
    printf 'FAIL py_compile %s\n' "$(basename "$py")"
  fi
done

# --- lab root decisions ---------------------------------------------------
check "lab root ok" "ok" \
  "$(collector_lab_root_decision "/root/hydra-mirror-collector-20261205T000000Z-abcd1234" 0 0)"
check "lab root exists" "exists" \
  "$(collector_lab_root_decision "/root/hydra-mirror-collector-x" 1 0)"
check "lab root symlink" "symlink" \
  "$(collector_lab_root_decision "/root/hydra-mirror-collector-x" 0 1)"
check "lab root outside" "outside" \
  "$(collector_lab_root_decision "/root/hydra-mirror-other-x" 0 0)"
check "lab root traversal" "traversal" \
  "$(collector_lab_root_decision "/root/hydra-mirror-collector-x/../etc" 0 0)"
check "lab root relative" "outside" \
  "$(collector_lab_root_decision "hydra-mirror-collector-x" 0 0)"
check "evidence root ok" "ok" \
  "$(collector_evidence_root_decision "/root/hydra-mirror-collector-evidence-x" 0 0)"
check "evidence root outside" "outside" \
  "$(collector_evidence_root_decision "/root/other-x" 0 0)"
check "removable ok" "ok" \
  "$(collector_lab_root_removable "/root/hydra-mirror-collector-x" 1 0)"
check "removable missing" "missing" \
  "$(collector_lab_root_removable "/root/hydra-mirror-collector-x" 0 0)"
check "remove allowed" "yes" \
  "$(collector_remove_lab_allowed 1 0 0 yes 0)"
check "remove refused live refs" "no" \
  "$(collector_remove_lab_allowed 1 0 0 yes 1)"
check "remove refused keep" "no" \
  "$(collector_remove_lab_allowed 1 1 0 yes 0)"
check "remove refused marker" "no" \
  "$(collector_remove_lab_allowed 1 0 0 no 0)"

# --- socket / peer decisions ---------------------------------------------
check "socket ok" "ok" \
  "$(collector_socket_path_decision "/root/lab/run/collector/c.sock" 700 600 1 0 0)"
check "socket too long" "too_long" \
  "$(collector_socket_path_decision "/$(printf 'a%.0s' {1..100})" 700 600 1 0 0)"
check "socket traversal" "traversal" \
  "$(collector_socket_path_decision "/root/../c.sock" 700 600 1 0 0)"
check "socket parent mode" "parent_mode" \
  "$(collector_socket_path_decision "/root/lab/c.sock" 755 600 1 0 0)"
check "socket parent symlink" "parent_symlink" \
  "$(collector_socket_path_decision "/root/lab/c.sock" 700 600 1 1 0)"
check "socket mode" "socket_mode" \
  "$(collector_socket_path_decision "/root/lab/c.sock" 700 666 1 0 0)"
check "socket symlink" "socket_symlink" \
  "$(collector_socket_path_decision "/root/lab/c.sock" 700 600 1 0 1)"
check "peer uid accept" "accept" "$(collector_peer_uid_decision 0 0)"
check "peer uid refuse" "refuse" "$(collector_peer_uid_decision 0 1000)"
check "peer uid empty expected" "refuse" "$(collector_peer_uid_decision '' 0)"
check "peer uid empty actual" "refuse" "$(collector_peer_uid_decision 0 '')"

# --- case ordering --------------------------------------------------------
check "all sequence" "collector-off collector-on-tcp collector-on-udp collector-peer-uid-mismatch collector-negatives" \
  "$(collector_case_sequence all | tr '\n' ' ' | sed 's/ $//')"
check "single case" "collector-on-tcp" "$(collector_case_sequence collector-on-tcp)"
check_rc "unknown case refused" 1 "$(collector_case_sequence nope >/dev/null 2>&1; echo $?)"
check_rc "collector is acceptance" 0 "$(collector_is_acceptance_phase collector; echo $?)"
check_rc "archive is not acceptance" 1 "$(collector_is_acceptance_phase archive; echo $?)"

# --- reused M1 identity helpers ------------------------------------------
check "identity matches" "yes" \
  "$([ "$(identity_matches 1 100 /bin/x 100 /bin/x && echo yes || echo no)" = yes ] && echo yes || echo no)"
check "identity refuses changed start" "refuse" "$(decide_signal 100 101)"
check "identity accepts same start" "send" "$(decide_signal 100 100)"
check "identity refuses missing start" "refuse" "$(decide_signal unknown 100)"
check "netns owned" "owned" "$(netns_ownership_outcome 0 "4026" tmpfs 1)"
check "netns preexisting" "preexisting" "$(netns_ownership_outcome 1 "4026" tmpfs 1)"

# --- marker ---------------------------------------------------------------
LAB_ROOT="$TMP/lab"
mkdir -p "$LAB_ROOT"
collector_marker_write
check "marker ok" "yes" "$(collector_marker_ok && echo yes || echo no)"
rm -f "$LAB_ROOT/$COLLECTOR_MARKER_NAME"
check "marker absent" "no" "$(collector_marker_ok && echo yes || echo no)"

# --- core argv ------------------------------------------------------------
argv="$(collector_core_serve_argv /bin/core /tmp/p.sock /tmp/g.sock /tmp/db /tmp/key /tmp/snap 20000 /tmp/ops | tr '\0' ' ')"
case "$argv" in
  *"--operations /tmp/ops"*) PASS=$((PASS + 1)); printf 'ok   core argv includes --operations\n' ;;
  *) FAIL=$((FAIL + 1)); printf 'FAIL core argv missing --operations: %s\n' "$argv" ;;
esac
argv="$(collector_core_serve_argv /bin/core /tmp/p.sock /tmp/g.sock /tmp/db /tmp/key /tmp/snap 20000 '' | tr '\0' ' ')"
case "$argv" in
  *"--operations"*) FAIL=$((FAIL + 1)); printf 'FAIL core argv unexpectedly includes --operations\n' ;;
  *) PASS=$((PASS + 1)); printf 'ok   core argv omits empty --operations\n' ;;
esac

# --- pins match the Python module ----------------------------------------
for name in guard core object; do
  py="$(python3 - "$HERE/collector_config.py" "$name" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("cc", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
print(module.REVIEWED_PINS[sys.argv[2]])
PY
)"
  check "pin $name readable" "$py" "$(collector_pin "$name")"
done

# --- dry-run creates nothing and refuses a wrong pin ---------------------
DRY_LAB="/root/hydra-mirror-collector-dryrun-test-abcd1234"
rm -rf -- "$DRY_LAB" 2>/dev/null || true
out="$(bash "$HERE/driver.sh" --dry-run --phase all --lab-root "$DRY_LAB" 2>&1)"
rc=$?
check_rc "dry-run all rc" 0 "$rc"
case "$out" in
  *"collector-off"*"collector-on-tcp"*"collector-on-udp"*"collector-peer-uid-mismatch"*"collector-negatives"*)
    PASS=$((PASS + 1)); printf 'ok   dry-run prints the five-case plan\n' ;;
  *) FAIL=$((FAIL + 1)); printf 'FAIL dry-run plan incomplete\n' ;;
esac
if [ -e "$DRY_LAB" ]; then
  FAIL=$((FAIL + 1)); printf 'FAIL dry-run created the lab root\n'
else
  PASS=$((PASS + 1)); printf 'ok   dry-run created no lab root\n'
fi
if bash "$HERE/driver.sh" --dry-run --phase collector-on-tcp --lab-root "$DRY_LAB" \
    --guard-bin /nonexistent/hydra-guard --guard-sha256 deadbeef >/dev/null 2>&1; then
  FAIL=$((FAIL + 1)); printf 'FAIL dry-run accepted a wrong pin\n'
else
  PASS=$((PASS + 1)); printf 'ok   dry-run refuses a wrong pin\n'
fi
if [ -e "$DRY_LAB" ]; then
  FAIL=$((FAIL + 1)); printf 'FAIL refused dry-run created the lab root\n'
else
  PASS=$((PASS + 1)); printf 'ok   refused dry-run created no lab root\n'
fi

# --- refusal for a non-Team2-looking lab path ----------------------------
if bash "$HERE/driver.sh" --dry-run --phase collector-off --lab-root "/root/not-a-collector-lab-abcd1234" >/dev/null 2>&1; then
  FAIL=$((FAIL + 1)); printf 'FAIL dry-run accepted an out-of-prefix lab\n'
else
  PASS=$((PASS + 1)); printf 'ok   dry-run refuses an out-of-prefix lab\n'
fi

# --- C1: create_roots must create the run directory 0700 -------------------
C1_LAB="$TMP/hydra-mirror-collector-c1"
C1_EV="$TMP/hydra-mirror-collector-evidence-c1"
if collector_create_roots "$C1_LAB" "$C1_EV"; then
  PASS=$((PASS + 1)); printf 'ok   collector_create_roots rc 0\n'
else
  FAIL=$((FAIL + 1)); printf 'FAIL collector_create_roots rc\n'
fi
check "create_roots run exists" "yes" "$([ -d "$C1_LAB/run" ] && echo yes || echo no)"
check "create_roots run mode" "700" "$(stat -c '%a' "$C1_LAB/run" 2>/dev/null || echo missing)"

# --- I5: transient uid availability (fake getent/pgrep, no host mutation) --
FAKE_BIN="$TMP/fakebin"; mkdir -p "$FAKE_BIN"
cat > "$FAKE_BIN/getent" <<'SH'
#!/bin/sh
exit 2
SH
cat > "$FAKE_BIN/pgrep" <<'SH'
#!/bin/sh
exit 1
SH
chmod +x "$FAKE_BIN/getent" "$FAKE_BIN/pgrep"
check "transient uid free" "ok" \
  "$(PATH="$FAKE_BIN:$PATH" collector_transient_uid_available 61000 61000)"
check "transient uid invalid" "invalid" "$(collector_transient_uid_available notanumber 61000)"
cat > "$FAKE_BIN/getent" <<'SH'
#!/bin/sh
if [ "$1" = passwd ]; then printf 'x:x:%s:65534::/:/bin/false\n' "$2"; exit 0; fi
if [ "$1" = group ]; then exit 2; fi
exit 2
SH
chmod +x "$FAKE_BIN/getent"
check "transient uid exists" "uid_exists" \
  "$(PATH="$FAKE_BIN:$PATH" collector_transient_uid_available 61000 61000)"
cat > "$FAKE_BIN/getent" <<'SH'
#!/bin/sh
exit 2
SH
cat > "$FAKE_BIN/pgrep" <<'SH'
#!/bin/sh
exit 0
SH
chmod +x "$FAKE_BIN/getent" "$FAKE_BIN/pgrep"
check "transient uid in use" "uid_in_use" \
  "$(PATH="$FAKE_BIN:$PATH" collector_transient_uid_available 61000 61000)"
cat > "$FAKE_BIN/getent" <<'SH'
#!/bin/sh
exit 1
SH
cat > "$FAKE_BIN/pgrep" <<'SH'
#!/bin/sh
exit 1
SH
chmod +x "$FAKE_BIN/getent" "$FAKE_BIN/pgrep"
check "transient uid getent error unknown" "unknown" \
  "$(PATH="$FAKE_BIN:$PATH" collector_transient_uid_available 61000 61000)"
cat > "$FAKE_BIN/getent" <<'SH'
#!/bin/sh
exit 2
SH
cat > "$FAKE_BIN/pgrep" <<'SH'
#!/bin/sh
exit 3
SH
chmod +x "$FAKE_BIN/getent" "$FAKE_BIN/pgrep"
check "transient uid pgrep error unknown" "unknown" \
  "$(PATH="$FAKE_BIN:$PATH" collector_transient_uid_available 61000 61000)"

# --- I8b: real /proc uid; no `id -u <pid>` username confusion --------------
check "proc uid of current shell" "$(id -u)" "$(collector_proc_uid $$)"
missing_rc=0
collector_proc_uid 999999 >/dev/null 2>&1 || missing_rc=$?
if [ "$missing_rc" -ne 0 ]; then
  PASS=$((PASS + 1)); printf 'ok   proc uid missing pid fails\n'
else
  FAIL=$((FAIL + 1)); printf 'FAIL proc uid missing pid did not fail\n'
fi

# --- C7: collector-specific live-ref scanner reports a count ---------------
scan="$(collector_fixture_live_refs "$TMP/does-not-exist.sock")"
case "$scan" in
  *'"count": 0'*) PASS=$((PASS + 1)); printf 'ok   collector live-ref scan count 0\n' ;;
  *) FAIL=$((FAIL + 1)); printf 'FAIL collector live-ref scan: %s\n' "$scan" ;;
esac

# --- I4: no undefined netns spelling is called -----------------------------
if grep -q "netns_matlse" "$HERE/collector_lab.sh"; then
  FAIL=$((FAIL + 1)); printf 'FAIL undefined netns_matlse call present\n'
else
  PASS=$((PASS + 1)); printf 'ok   no undefined netns_matlse call\n'
fi

# --- fix round 3: measured stats freshness, no unlink ----------------------
STATS_MISSING="$TMP/no-such-stats.json"
before_json="$(python3 "$HERE/collector_stats.py" before --path "$STATS_MISSING")"
case "$before_json" in
  *'"exists": false'*) PASS=$((PASS + 1)); printf 'ok   stats before: missing path reported\n' ;;
  *) FAIL=$((FAIL + 1)); printf 'FAIL stats before: %s\n' "$before_json" ;;
esac
rc=0
python3 "$HERE/collector_stats.py" wait --path "$STATS_MISSING" \
  --before "$before_json" --timeout 0.3 --interval 0.1 >/dev/null 2>&1 || rc=$?
if [ "$rc" -ne 0 ]; then
  PASS=$((PASS + 1)); printf 'ok   stats wait: missing path is nonzero\n'
else
  FAIL=$((FAIL + 1)); printf 'FAIL stats wait accepted a missing path\n'
fi
# The driver must never unlink the stats path the fixture still holds.
if awk '/^snapshot_collector_stats\(\)/,/^}/' "$HERE/driver.sh" | grep -q 'rm -f'; then
  FAIL=$((FAIL + 1)); printf 'FAIL snapshot_collector_stats still removes the stats path\n'
else
  PASS=$((PASS + 1)); printf 'ok   snapshot_collector_stats does not unlink the stats path\n'
fi

printf '\n%s/%s passed\n' "$PASS" "$((PASS + FAIL))"
[ "$FAIL" -eq 0 ]

#!/usr/bin/env bash
# Pure shell tests for the distinct-UID Guard harness.
#
# No socket, netns, mount, BPF, signal, listener, Hydra process or VM is used.
# driver.sh is sourced only; its `main` runs only when it is executed.  `--dry-run`
# is executed because it creates nothing and works without root.
#
# Run: bash tests/operator/guard-identity/test_shell.sh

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
expect_status() {
  local want="$1" label="$2"
  shift 2
  if "$@" >/dev/null 2>&1; then
    [ "$want" = "0" ] && ok "$label" || bad "$label (returned 0)"
  else
    [ "$want" = "1" ] && ok "$label" || bad "$label (returned non-zero)"
  fi
}

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

# ---------------------------------------------------------------------------
# Syntax and optional lint.
# ---------------------------------------------------------------------------

for script in driver.sh uid_lib.sh test_shell.sh evidence/host-snapshot.sh; do
  if bash -n "$HERE/$script"; then ok "bash -n $script"; else bad "bash -n $script"; fi
done

if command -v shellcheck >/dev/null 2>&1; then
  for script in driver.sh uid_lib.sh test_shell.sh evidence/host-snapshot.sh; do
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
# Forbidden shortcuts must not appear in the executable harness.
# ---------------------------------------------------------------------------

FILES=(
  "$HERE/driver.sh" "$HERE/uid_lib.sh" "$HERE/uid_config.py"
  "$HERE/uid_probe.py" "$HERE/uid_connect.py" "$HERE/uid_exec.py"
  "$HERE/uid_api.py" "$HERE/verify_uid.py"
  "$HERE/evidence/host-snapshot.sh"
)

forbidden() {
  local pattern="$1" label="$2" file hit=0
  for file in "${FILES[@]}"; do
    if grep -Fq -- "$pattern" "$file"; then
      bad "$label (found in ${file##*/})"
      hit=1
    fi
  done
  [ "$hit" -eq 0 ] && ok "$label"
}

forbidden "chmod 777" "no chmod 777"
forbidden "chmod -R 777" "no recursive chmod 777"
forbidden "useradd" "no useradd"
forbidden "groupadd" "no groupadd"
forbidden "usermod" "no usermod"
forbidden "setcap " "no setcap"
forbidden "cap_sys_admin" "no cap_sys_admin grant"
forbidden "sudo " "no sudo"
forbidden "systemctl " "no systemctl mutation"
forbidden "iptables -A" "no iptables append"
forbidden "nft add" "no nft add"
forbidden "tc qdisc add" "no qdisc add"
forbidden "mount --bind" "no bind mount"
forbidden "mount -t" "no typed mount"
forbidden "mount -o remount" "no remount escape"
forbidden "remount" "no remount token at all"
forbidden "ld-linux" "no dynamic-loader exec bypass"
forbidden "/lib64/ld-" "no dynamic-loader exec bypass by path"
forbidden "umount " "no umount command"
forbidden "LAB_ROOT/bin" "no executable staged under /run"
forbidden "chown /opt" "no chown of /opt itself"
forbidden "rm -rf /opt" "no broad /opt removal"
forbidden "--exec-root" "no arbitrary exec-root argument"
forbidden "chmod 0755 /opt" "no world/exec permission change on /opt"
forbidden "chmod 755 /opt" "no world/exec permission change on /opt"

# ---------------------------------------------------------------------------
# Pure lab/evidence path decisions.
# ---------------------------------------------------------------------------

expect_eq "$(identity_lab_root_decision "/run/hydra-guard-uid-aaaaaaaa" 0 0 0)" \
  "ok" "new lab root accepted"
expect_eq "$(identity_lab_root_decision "/root/hydra-guard-uid-aaaaaaaa" 0 0 0)" \
  "outside" "lab root outside /run refused"
expect_eq "$(identity_lab_root_decision "/run/hydra-guard-uid-aaaaaaaa" 1 1 1)" \
  "symlink" "symlinked lab root refused"
expect_eq "$(identity_lab_root_decision "/run/hydra-guard-uid-aaaaaaaa" 1 0 0)" \
  "unmarked" "existing unmarked lab refused"
expect_eq "$(identity_lab_root_decision "/run/hydra-guard-uid-aaaaaaaa" 1 0 1)" \
  "existing-owned" "existing marked lab recognised"
expect_eq "$(identity_lab_root_decision "/run/hydra-guard-uid-A" 0 0 0)" \
  "outside" "uppercase/short token refused"

expect_eq "$(identity_evidence_root_decision "/root/hydra-guard-uid-evidence-aaaaaaaa" 0 0)" \
  "ok" "new evidence root accepted"
expect_eq "$(identity_evidence_root_decision "/tmp/hydra-guard-uid-evidence-aaaaaaaa" 0 0)" \
  "outside" "evidence root outside /root refused"
expect_eq "$(identity_evidence_root_decision "/root/hydra-guard-uid-evidence-aaaaaaaa" 1 1)" \
  "symlink" "symlinked evidence root refused"
expect_eq "$(identity_evidence_root_decision "/root/hydra-guard-uid-evidence-aaaaaaaa" 1 0)" \
  "exists" "existing evidence root refused"

# ---------------------------------------------------------------------------
# Mode and identity helpers.
# ---------------------------------------------------------------------------

expect_status 0 "lab root 0750 root:shared accepted" \
  identity_lab_mode_ok 0 "$SHARED_GID" 750
expect_status 1 "lab root 0770 refused" \
  identity_lab_mode_ok 0 "$SHARED_GID" 770
expect_status 0 "run dir guard:shared 0750 accepted" \
  identity_run_mode_ok "$GUARD_UID" "$SHARED_GID" 750
expect_status 1 "run dir group-writable 0770 refused" \
  identity_run_mode_ok "$GUARD_UID" "$SHARED_GID" 770
expect_status 0 "private dir 0700 accepted" \
  identity_private_mode_ok "$GUARD_UID" "$GUARD_GID" 700 "$GUARD_UID" "$GUARD_GID"
expect_status 1 "private dir 0750 refused" \
  identity_private_mode_ok "$GUARD_UID" "$GUARD_GID" 750 "$GUARD_UID" "$GUARD_GID"
expect_status 0 "socket 0660 guard:shared accepted" \
  identity_socket_mode_ok "$GUARD_UID" "$SHARED_GID" 660
expect_status 1 "socket 0666 refused" \
  identity_socket_mode_ok "$GUARD_UID" "$SHARED_GID" 666
expect_status 0 "root-owned 0600 scope accepted" \
  identity_scope_file_permissions_ok 600 0
expect_status 0 "root-owned 0400 scope accepted" \
  identity_scope_file_permissions_ok 400 0
expect_status 1 "non-root scope refused" \
  identity_scope_file_permissions_ok 600 "$CORE_UID"
expect_status 1 "group-readable scope refused" \
  identity_scope_file_permissions_ok 640 0
expect_status 0 "Guard uid is non-root" identity_uid_is_nonroot "$GUARD_UID"
expect_status 1 "root is not a lab service uid" identity_uid_is_nonroot 0

# ---------------------------------------------------------------------------
# Cgroup and port decisions.
# ---------------------------------------------------------------------------

expect_eq "$(memory_bound_ok 2147483648)" "ok" "2 GiB memory accepted"
expect_eq "$(memory_bound_ok 2147483649)" "over" "2 GiB + 1 refused"
expect_eq "$(memory_bound_ok max)" "unbounded" "unbounded memory refused"
expect_eq "$(memory_bound_ok nope)" "invalid" "invalid memory refused"
expect_eq "$(cpu_bound_ok "200000 100000")" "ok" "200% CPU accepted"
expect_eq "$(cpu_bound_ok "400000 100000")" "over" "400% CPU refused"
expect_eq "$(cpu_bound_ok "max 100000")" "unbounded" "unbounded CPU refused"

for port in 20000 28080 39999; do
  if api_port_valid "$port"; then ok "api port $port accepted"; else bad "api port $port accepted"; fi
done
for port in "" 0 19999 40000 abc -1; do
  if api_port_valid "$port"; then bad "api port '$port' refused"; else ok "api port '$port' refused"; fi
done

if ( SUBNET="10.213.76"; validate_subnet ); then
  ok "subnet /30 base accepted"
else
  bad "subnet /30 base accepted"
fi
if ( SUBNET="10.213.79"; validate_subnet ) >/dev/null 2>&1; then
  bad "non-/30 third octet refused"
else
  ok "non-/30 third octet refused"
fi

# ---------------------------------------------------------------------------
# Launch argv semantics (real Python builder, no exec).
# ---------------------------------------------------------------------------

argv_guard=()
mapfile -d '' -t argv_guard < <(python3 "$HERE/uid_config.py" setpriv \
  --role guard --binary /lab/bin/hydra-guard --lab-root /run/hydra-guard-uid-aaaaaaaa)
guard_line=" ${argv_guard[*]} "
case "$guard_line" in
  *" --reuid $GUARD_UID "*) ok "Guard argv reuid=$GUARD_UID" ;;
  *) bad "Guard argv reuid=$GUARD_UID" ;;
esac
case "$guard_line" in
  *" --regid $GUARD_GID "*) ok "Guard argv regid=$GUARD_GID" ;;
  *) bad "Guard argv regid=$GUARD_GID" ;;
esac
# DECISIONS047: the recorded attachment contract is the triple
# CAP_BPF + CAP_NET_ADMIN + CAP_PERFMON.  Exact, not a subset.
case "$guard_line" in
  *" --bounding-set=-all,+bpf,+net_admin,+perfmon "*) ok "Guard bounding set exact" ;;
  *) bad "Guard bounding set exact (got '$guard_line')" ;;
esac
case "$guard_line" in
  *" --inh-caps=+bpf,+net_admin,+perfmon "*) ok "Guard inheritable exact" ;;
  *) bad "Guard inheritable exact (got '$guard_line')" ;;
esac
case "$guard_line" in
  *" --ambient-caps=+bpf,+net_admin,+perfmon "*) ok "Guard ambient exact" ;;
  *) bad "Guard ambient exact (got '$guard_line')" ;;
esac
case "$guard_line" in
  *"+bpf,+net_admin "*|*"+net_admin,+bpf "*) \
    bad "Guard capability options carry CAP_PERFMON, not just the old pair" ;;
  *) ok "Guard capability options carry CAP_PERFMON, not just the old pair" ;;
esac
case "$guard_line" in
  *" --nnp "*) ok "Guard no_new_privs" ;;
  *) bad "Guard no_new_privs" ;;
esac
case "$guard_line" in
  *" --groups "*) bad "Guard has no supplementary groups" ;;
  *) ok "Guard has no supplementary groups" ;;
esac
case "$guard_line" in
  *"cap_sys_admin"*) bad "Guard argv has no cap_sys_admin" ;;
  *) ok "Guard argv has no cap_sys_admin" ;;
esac
case "$guard_line" in
  *" --config /run/hydra-guard-uid-aaaaaaaa/guard/guard.toml "*) \
    ok "Guard reads its config from the traversable lab root" ;;
  *) bad "Guard reads its config from the traversable lab root" ;;
esac

argv_core=()
mapfile -d '' -t argv_core < <(python3 "$HERE/uid_config.py" setpriv \
  --role core --binary /lab/bin/hydra-core --lab-root /run/hydra-guard-uid-aaaaaaaa \
  --listen 127.0.0.1:28080 --origin https://localhost:28080)
core_line=" ${argv_core[*]} "
case "$core_line" in
  *" python3 /run/hydra-guard-uid-aaaaaaaa/tools/uid_exec.py drop-exec "*) \
    ok "Core is started by the reviewed privilege-drop shim" ;;
  *) bad "Core is started by the reviewed privilege-drop shim (got '$core_line')" ;;
esac
case "$core_line" in
  *" --uid $CORE_UID --gid $CORE_GID "*) ok "Core drop uid/gid is 61002:61002" ;;
  *) bad "Core drop uid/gid is 61002:61002" ;;
esac
case "$core_line" in
  *" --groups $SHARED_GID --ready /run/hydra-guard-uid-aaaaaaaa/ready/core.json -- "*) \
    ok "Core drop carries the shared supplementary group" ;;
  *) bad "Core drop carries the shared supplementary group (got '$core_line')" ;;
esac
case "$core_line" in
  *"setpriv"*) bad "Core argv never relies on setpriv capability rewriting" ;;
  *) ok "Core argv never relies on setpriv capability rewriting" ;;
esac
case "$core_line" in
  *"--bounding-set"*|*"--inh-caps"*|*"--ambient-caps"*) \
    bad "Core argv carries no setpriv capability options" ;;
  *) ok "Core argv carries no setpriv capability options" ;;
esac
case "$core_line" in
  *"+bpf"*|*"+net_admin"*) bad "Core argv never grants kernel caps" ;;
  *) ok "Core argv never grants kernel caps" ;;
esac
case "$core_line" in
  *" --guard-socket /run/hydra-guard-uid-aaaaaaaa/run/guard.sock "*) \
    ok "Core argv points at the lab Guard socket" ;;
  *) bad "Core argv points at the lab Guard socket" ;;
esac

argv_wrong=()
mapfile -d '' -t argv_wrong < <(python3 "$HERE/uid_config.py" setpriv \
  --role probe-wrong-uid --binary /lab/bin/hydra-core \
  --lab-root /run/hydra-guard-uid-aaaaaaaa --listen 127.0.0.1:28081 \
  --origin https://localhost:28081)
wrong_line=" ${argv_wrong[*]} "
case "$wrong_line" in
  *" --uid $WRONG_UID --gid $WRONG_GID "*) ok "wrong-uid probe drops to 61003:61003" ;;
  *) bad "wrong-uid probe drops to 61003:61003" ;;
esac
case "$wrong_line" in
  *" --groups  --ready "*) ok "wrong-uid probe has no supplementary group" ;;
  *) bad "wrong-uid probe has no supplementary group (got '$wrong_line')" ;;
esac

argv_wrong_group=()
mapfile -d '' -t argv_wrong_group < <(python3 "$HERE/uid_config.py" setpriv \
  --role probe-wrong-group --binary /lab/bin/hydra-core \
  --lab-root /run/hydra-guard-uid-aaaaaaaa --listen 127.0.0.1:28081 \
  --origin https://localhost:28081)
wrong_group_line=" ${argv_wrong_group[*]} "
case "$wrong_group_line" in
  *" --groups $SHARED_GID --ready "*) ok "wrong-group probe has the shared group" ;;
  *) bad "wrong-group probe has the shared group (got '$wrong_group_line')" ;;
esac

argv_root=()
mapfile -d '' -t argv_root < <(python3 "$HERE/uid_config.py" setpriv \
  --role probe-root --binary /lab/bin/hydra-core \
  --lab-root /run/hydra-guard-uid-aaaaaaaa --listen 127.0.0.1:28081 \
  --origin https://localhost:28081)
root_line=" ${argv_root[*]} "
case "$root_line" in
  *" --uid 0 --gid 0 "*) ok "root probe is uid 0" ;;
  *) bad "root probe is uid 0" ;;
esac

# The narrow connect probe argv: exact lab socket, no bytes, bounded timeout.
argv_connect=()
mapfile -d '' -t argv_connect < <(python3 "$HERE/uid_config.py" setpriv \
  --role connect-wrong-uid --binary /lab/bin/hydra-core \
  --connect-script /lab/tools/uid_connect.py \
  --lab-root /run/hydra-guard-uid-aaaaaaaa)
connect_line=" ${argv_connect[*]} "
case "$connect_line" in
  *" --uid $WRONG_UID --gid $WRONG_GID "*) ok "connect probe drops to 61003:61003" ;;
  *) bad "connect probe drops to 61003:61003" ;;
esac
case "$connect_line" in
  *" --groups  -- "*) ok "connect probe wrong-uid has no supplementary group" ;;
  *) bad "connect probe wrong-uid has no supplementary group" ;;
esac
case "$connect_line" in
  *"/lab/tools/uid_connect.py"*) ok "connect probe runs uid_connect.py" ;;
  *) bad "connect probe runs uid_connect.py" ;;
esac
case "$connect_line" in
  *" --socket /run/hydra-guard-uid-aaaaaaaa/run/guard.sock "*) \
    ok "connect probe targets the exact lab Guard socket" ;;
  *) bad "connect probe targets the exact lab Guard socket" ;;
esac
case "$connect_line" in
  *" --timeout-ms 2000 "*) ok "connect probe is bounded" ;;
  *) bad "connect probe is bounded" ;;
esac

# The bootstrap splice: the reviewed prefix up to the program separator is
# reused to run the password helper as the Core uid, so it must also be the
# verified shim rather than a setpriv capability rewrite.
bootstrap_prefix="$(python3 - "$HERE" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import uid_config
argv = uid_config.core_launch_argv(
    "/lab/bin/hydra-core", lab_root="/run/hydra-guard-uid-aaaaaaaa",
    socket="/lab/run/guard-plane.sock", guard_socket="/lab/run/guard.sock",
    database="/lab/core/core.sqlite3", key="/lab/core/jwt.pem",
    snapshot="/lab/core/snapshot.json", listen="127.0.0.1:28080",
    origin="https://localhost:28080")
prefix = []
for token in argv:
    prefix.append(token)
    if token == "--":
        break
print(" ".join(prefix))
PY
) "
case " $bootstrap_prefix " in
  *" python3 /run/hydra-guard-uid-aaaaaaaa/tools/uid_exec.py drop-exec --uid 61002 --gid 61002 --groups 61000 --ready "*) \
    ok "the bootstrap prefix is the verified drop shim, not a setpriv shape" ;;
  *) bad "the bootstrap prefix is the verified drop shim, not a setpriv shape (got '$bootstrap_prefix')" ;;
esac
case " $bootstrap_prefix " in
  *"setpriv"*) bad "the bootstrap prefix never relies on setpriv capability rewriting" ;;
  *) ok "the bootstrap prefix never relies on setpriv capability rewriting" ;;
esac
core_none_line=" $(python3 - "$HERE" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import uid_config
print(" ".join(uid_config.core_launch_argv(
    "/lab/bin/hydra-core", lab_root="/run/hydra-guard-uid-aaaaaaaa",
    socket="/lab/run/guard-plane.sock",
    guard_socket="/lab/run/guard.sock", database="/lab/core/core.sqlite3",
    key="/lab/core/jwt.pem", snapshot="/lab/core/snapshot.json",
    listen="127.0.0.1:28080", origin="https://localhost:28080",
    supplementary=())))
PY
) "
case "$core_none_line" in
  *" --groups  --ready "*) ok "Core argv renders an empty group list when none are set" ;;
  *) bad "Core argv renders an empty group list when none are set" ;;
esac
case "$core_none_line" in
  *"--clear-groups"*) bad "Core argv never emits --clear-groups" ;;
  *) ok "Core argv never emits --clear-groups" ;;
esac

# ---------------------------------------------------------------------------
# Config render/check and refusal modes.
# ---------------------------------------------------------------------------

python3 "$HERE/uid_config.py" render --transport tcp \
  --lab-root /run/hydra-guard-uid-aaaaaaaa --token aaaaaaaa \
  --object-sha "$APPROVED_OBJECT_SHA" --veth vhidaaaaaaaas --subnet 10.213.76 \
  --guard-out "$tmp/guard.toml" --core-out "$tmp/snapshot.json" \
  >/dev/null 2>&1 && ok "config render" || bad "config render"
python3 "$HERE/uid_config.py" check --transport tcp \
  --guard "$tmp/guard.toml" --core "$tmp/snapshot.json" \
  >/dev/null 2>&1 && ok "config check" || bad "config check"
if grep -q '^allowed_core_uid = 61002$' "$tmp/guard.toml" \
    && ! grep -q '^allowed_core_uid = 0$' "$tmp/guard.toml"; then
  ok "rendered config uses the exact non-root Core uid"
else
  bad "rendered config uses the exact non-root Core uid"
fi
if grep -q '^socket_mode = 0o660$' "$tmp/guard.toml"; then
  ok "rendered config uses 0660"
else
  bad "rendered config uses 0660"
fi

sed 's/socket_mode = 0o660/socket_mode = 0o600/' "$tmp/guard.toml" > "$tmp/guard-0600.toml"
if python3 "$HERE/uid_config.py" check --transport tcp \
    --guard "$tmp/guard-0600.toml" --core "$tmp/snapshot.json" >/dev/null 2>&1; then
  bad "0600 config refused by TB-05"
else
  ok "0600 config refused by TB-05"
fi
sed 's/allowed_core_uid = 61002/allowed_core_uid = 0/' "$tmp/guard.toml" > "$tmp/guard-uid0.toml"
if python3 "$HERE/uid_config.py" check --transport tcp \
    --guard "$tmp/guard-uid0.toml" --core "$tmp/snapshot.json" >/dev/null 2>&1; then
  bad "allowed_core_uid = 0 refused"
else
  ok "allowed_core_uid = 0 refused"
fi
sed 's/socket_mode = 0o660/socket_mode = 0o666/' "$tmp/guard.toml" > "$tmp/guard-0666.toml"
if python3 "$HERE/uid_config.py" check --transport tcp \
    --guard "$tmp/guard-0666.toml" --core "$tmp/snapshot.json" >/dev/null 2>&1; then
  bad "0666 config refused"
else
  ok "0666 config refused"
fi

# ---------------------------------------------------------------------------
# Lab-id collision probe (real producer CLI, empty/used inputs).
# ---------------------------------------------------------------------------

: > "$tmp/passwd-empty"
: > "$tmp/group-empty"
: > "$tmp/proc-uid"
: > "$tmp/proc-gid"
python3 "$HERE/uid_probe.py" collision \
  --passwd-file "$tmp/passwd-empty" --group-file "$tmp/group-empty" \
  --proc-uid-file "$tmp/proc-uid" --proc-gid-file "$tmp/proc-gid" \
  --uid "$GUARD_UID" --uid "$CORE_UID" --gid "$SHARED_GID" \
  --out "$tmp/collision-clean.json" >/dev/null 2>&1 \
  && ok "collision probe runs" || bad "collision probe runs"
python3 - "$tmp/collision-clean.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
sys.exit(0 if data.get("ok") is True and data.get("source") == "getent+passwd+group+proc" else 1)
PY
[ "$?" -eq 0 ] && ok "clean lab ids accepted" || bad "clean lab ids accepted"

printf 'guard:x:%s:%s::/:/bin/false\n' "$GUARD_UID" "$SHARED_GID" > "$tmp/passwd-used"
python3 "$HERE/uid_probe.py" collision \
  --passwd-file "$tmp/passwd-used" --group-file "$tmp/group-empty" \
  --proc-uid-file "$tmp/proc-uid" --proc-gid-file "$tmp/proc-gid" \
  --uid "$GUARD_UID" --gid "$SHARED_GID" \
  --out "$tmp/collision-used.json" >/dev/null 2>&1 || true
python3 - "$tmp/collision-used.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
ok = data.get("ok") is False and 61001 in (data.get("colliding_uids") or [])
sys.exit(0 if ok else 1)
PY
[ "$?" -eq 0 ] && ok "existing account uid is a collision" || bad "existing account uid is a collision"

printf '%s 4242 hydra-core\n' "$CORE_UID" > "$tmp/proc-used"
python3 "$HERE/uid_probe.py" collision \
  --passwd-file "$tmp/passwd-empty" --group-file "$tmp/group-empty" \
  --proc-uid-file "$tmp/proc-used" --proc-gid-file "$tmp/proc-gid" \
  --uid "$CORE_UID" --gid "$SHARED_GID" \
  --out "$tmp/collision-proc.json" >/dev/null 2>&1 || true
python3 - "$tmp/collision-proc.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
ok = data.get("ok") is False and 61002 in (data.get("process_uids") or [])
sys.exit(0 if ok else 1)
PY
[ "$?" -eq 0 ] && ok "live process uid is a collision" || bad "live process uid is a collision"

# ---------------------------------------------------------------------------
# Private-namespace mount comparison (temp files, no real mount).
# ---------------------------------------------------------------------------

printf 'none /run tmpfs rw 0 0\n' > "$tmp/mounts-before"
printf 'none /run tmpfs rw 0 0\n' > "$tmp/mounts-after"
LAB_ROOT="/run/hydra-guard-uid-aaaaaaaa"
compare_private_mounts "$tmp/mounts-before" "$tmp/mounts-after" \
  "$tmp/mounts-compare.json" "$LAB_ROOT" "hid aaaaaaaas" "hidaaaaaaaac"
python3 - "$tmp/mounts-compare.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
ok = (data.get("source") == "private-mount-namespace" and data.get("clean") is True)
sys.exit(0 if ok else 1)
PY
[ "$?" -eq 0 ] && ok "clean private mount compare" || bad "clean private mount compare"

printf 'none %s tmpfs rw 0 0\n' "$LAB_ROOT/guard" >> "$tmp/mounts-after"
compare_private_mounts "$tmp/mounts-before" "$tmp/mounts-after" \
  "$tmp/mounts-stale.json" "$LAB_ROOT" "hidaaaaaaaas" "hidaaaaaaaac"
python3 - "$tmp/mounts-stale.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
ok = data.get("clean") is False and data.get("lab_entries_after")
sys.exit(0 if ok else 1)
PY
[ "$?" -eq 0 ] && ok "stale lab mount detected" || bad "stale lab mount detected"

printf 'none /run/netns/hidaaaaaaaas tmpfs rw 0 0\n' > "$tmp/mounts-netns"
compare_private_mounts "$tmp/mounts-before" "$tmp/mounts-netns" \
  "$tmp/mounts-netns.json" "$LAB_ROOT" "hidaaaaaaaas" "hidaaaaaaaac"
python3 - "$tmp/mounts-netns.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
ok = data.get("clean") is False and data.get("netns_entries_after")
sys.exit(0 if ok else 1)
PY
[ "$?" -eq 0 ] && ok "stale owned netns mount detected" || bad "stale owned netns mount detected"

# ---------------------------------------------------------------------------
# Gate contract consistency.
# ---------------------------------------------------------------------------

python3 - "$HERE/verify_uid.py" > "$tmp/gates.txt" <<'PY'
import sys
sys.path.insert(0, sys.argv[1].rsplit("/", 1)[0])
import verify_uid
for phase, entries in verify_uid.REQUIRED_GATES.items():
    for alternatives in entries:
        print(phase + "\t" + ",".join(alternatives))
for name, (result, _reason) in verify_uid.DIAGNOSTIC_GATES.items():
    print("diagnostic\t" + name + "\t" + result)
PY
if grep -q $'distinct-uid\tuid_case_transport_tcp,uid_case_transport_udp' "$tmp/gates.txt"; then
  ok "transport gate is a mutually exclusive tcp/udp branch"
else
  bad "transport gate is a mutually exclusive tcp/udp branch"
fi
for gate in uid_lab_ids_available uid_guard_caps_exact uid_core_caps_exact_zero \
            uid_wrong_uid_refused uid_wrong_group_uid_refused \
            uid_root_not_authorized uid_negative_no_telemetry \
            uid_negative_no_ack uid_negative_no_effect \
            uid_positive_continues_after_negative uid_password_not_in_argv_env_logs \
            uid_jwt_not_in_logs uid_source_manifest uid_artifact_pins; do
  if grep -q "$gate" "$tmp/gates.txt"; then ok "required gate present: $gate"; else bad "required gate present: $gate"; fi
done
if grep -q $'diagnostic\tuid_worker_isolation\tNOT RUN' "$tmp/gates.txt"; then
  ok "worker isolation is explicitly NOT RUN"
else
  bad "worker isolation is explicitly NOT RUN"
fi
if grep -q $'diagnostic\tuid_collector_isolation\tNOT RUN' "$tmp/gates.txt"; then
  ok "collector isolation is explicitly NOT RUN"
else
  bad "collector isolation is explicitly NOT RUN"
fi

# ---------------------------------------------------------------------------
# Host snapshot compare (pure over temp directories).
# ---------------------------------------------------------------------------

mkdir -p "$tmp/before" "$tmp/after"
for file in listeners.txt containers.txt routes.txt bpf-progs.txt bpf-links.txt \
            bpf-pins.txt qdisc.txt iptables.txt nft.txt mounts.txt \
            production-pids.txt passwd.sha256 group.sha256; do
  printf 'same\n' > "$tmp/before/$file"
  printf 'same\n' > "$tmp/after/$file"
done
if bash "$HERE/evidence/host-snapshot.sh" compare "$tmp/before" "$tmp/after" \
    "$tmp/compare.json" >/dev/null 2>&1; then
  ok "host compare runs"
else
  bad "host compare runs"
fi
python3 - "$tmp/compare.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
bad = {key: value for key, value in data.items() if value is not True}
sys.exit(0 if not bad else 1)
PY
[ "$?" -eq 0 ] && ok "identical host snapshots compare true" || bad "identical host snapshots compare true"

printf 'changed\n' > "$tmp/after/listeners.txt"
bash "$HERE/evidence/host-snapshot.sh" compare "$tmp/before" "$tmp/after" \
  "$tmp/compare-changed.json" >/dev/null 2>&1
python3 - "$tmp/compare-changed.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
sys.exit(0 if data.get("listeners") is False else 1)
PY
[ "$?" -eq 0 ] && ok "changed listener set compares false" || bad "changed listener set compares false"

rm -f "$tmp/after/routes.txt"
bash "$HERE/evidence/host-snapshot.sh" compare "$tmp/before" "$tmp/after" \
  "$tmp/compare-missing.json" >/dev/null 2>&1
python3 - "$tmp/compare-missing.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
sys.exit(0 if data.get("routes") is None else 1)
PY
[ "$?" -eq 0 ] && ok "missing observation is null (NOT RUN), not PASS" \
  || bad "missing observation is null (NOT RUN), not PASS"

# ---------------------------------------------------------------------------
# `uid_production_unchanged` must not fail on measurement noise (round 11).
#
# Team2 run 8 reported `uid_production_unchanged` FAIL while the nft ruleset was
# byte-identical ignoring live `counter packets/bytes` values and the only
# `production-pids` difference was the harness's own snapshot process (its argv
# contains the `--lab-root /run/hydra-guard-uid-<token>` path, so `pgrep -af
# 'hydra-(core|guard|proxy)'` matched the snapshot script itself).
#
# These cases pin BOTH directions: noise must pass, a real mutation must fail.
# The comparison stays a real comparison; it is not reduced to a no-op.
# ---------------------------------------------------------------------------
noise_before="$tmp/noise-before"
noise_after="$tmp/noise-after"
mkdir -p "$noise_before" "$noise_after"
for file in listeners.txt containers.txt routes.txt bpf-progs.txt bpf-links.txt \
            bpf-pins.txt qdisc.txt iptables.txt mounts.txt passwd.sha256 \
            group.sha256 production-pids.txt; do
  printf 'same\n' > "$noise_before/$file"
  printf 'same\n' > "$noise_after/$file"
done

# A realistic nft ruleset: identical rules, only live counters moved.
cat > "$noise_before/nft.txt" <<'NFT'
table ip filter {
	chain FORWARD {
		type filter hook forward priority filter; policy accept;
		counter packets 1189293 bytes 484748923 jump DOCKER-USER
	}
	chain DOCKER-USER {
		counter packets 12 bytes 1440 return
	}
}
NFT
cat > "$noise_after/nft.txt" <<'NFT'
table ip filter {
	chain FORWARD {
		type filter hook forward priority filter; policy accept;
		counter packets 1191044 bytes 485599011 jump DOCKER-USER
	}
	chain DOCKER-USER {
		counter packets 19 bytes 2280 return
	}
}
NFT

noise_compare() {
  # noise_compare <before> <after> <out> [extra args...]
  local before="$1" after="$2" out="$3"
  shift 3
  bash "$HERE/evidence/host-snapshot.sh" compare "$before" "$after" "$out" "$@" \
    >/dev/null 2>&1
}

noise_compare "$noise_before" "$noise_after" "$tmp/noise.json"
python3 - "$tmp/noise.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
sys.exit(0 if data.get("nft") is True else 1)
PY
[ "$?" -eq 0 ] && ok "production compare: moved nft counters alone are NOT a change" \
  || bad "production compare: moved nft counters alone are NOT a change"

# A genuinely changed rule must still fail.
sed 's/jump DOCKER-USER/jump DOCKER-ISOLATION-STAGE-1/' \
  "$noise_before/nft.txt" > "$noise_after/nft.txt"
noise_compare "$noise_before" "$noise_after" "$tmp/noise-rule.json"
python3 - "$tmp/noise-rule.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
sys.exit(0 if data.get("nft") is False else 1)
PY
[ "$?" -eq 0 ] && ok "production compare: a genuinely changed nft rule fails" \
  || bad "production compare: a genuinely changed nft rule fails"

# A changed policy/priority token is a real change too, not counter noise.
sed 's/policy accept/policy drop/' "$noise_before/nft.txt" > "$noise_after/nft.txt"
noise_compare "$noise_before" "$noise_after" "$tmp/noise-policy.json"
python3 - "$tmp/noise-policy.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
sys.exit(0 if data.get("nft") is False else 1)
PY
[ "$?" -eq 0 ] && ok "production compare: a changed nft policy fails" \
  || bad "production compare: a changed nft policy fails"

# A brand-new chain (structural change) fails even with counters normalized.
cat > "$noise_after/nft.txt" <<'NFT'
table ip filter {
	chain FORWARD {
		type filter hook forward priority filter; policy accept;
		counter packets 1 bytes 1 jump DOCKER-USER
	}
	chain DOCKER-USER {
		counter packets 1 bytes 1 return
	}
	chain HYDRA-INJECTED {
		counter packets 1 bytes 1 accept
	}
}
NFT
noise_compare "$noise_before" "$noise_after" "$tmp/noise-chain.json"
python3 - "$tmp/noise-chain.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
sys.exit(0 if data.get("nft") is False else 1)
PY
[ "$?" -eq 0 ] && ok "production compare: a new nft chain fails" \
  || bad "production compare: a new nft chain fails"

# Restore the identical-rules fixture for the pid cases.
cp "$noise_before/nft.txt" "$noise_after/nft.txt"

# ---------------------------------------------------------------------------
# production-pids: the harness's own transient processes must not count.
#
# The filter is a real function in the producer; drive it directly.
# ---------------------------------------------------------------------------
pids_before="$tmp/pids-before"
pids_after="$tmp/pids-after"
mkdir -p "$pids_before" "$pids_after"
for file in listeners.txt containers.txt routes.txt bpf-progs.txt bpf-links.txt \
            bpf-pins.txt qdisc.txt iptables.txt nft.txt mounts.txt \
            passwd.sha256 group.sha256; do
  cp "$noise_before/$file" "$pids_before/$file"
  cp "$noise_after/$file" "$pids_after/$file"
done
# Production processes: identical in both captures.
cat > "$pids_before/production-pids.txt" <<'PIDS'
2339695 hydra-guard --config /etc/hydra/guard.toml
2339696 hydra-core serve
PIDS
# After: same production processes, plus the harness's own snapshot invocation.
cat > "$pids_after/production-pids.txt" <<'PIDS'
2339695 hydra-guard --config /etc/hydra/guard.toml
2339696 hydra-core serve
2337620 /bin/bash /opt/harness/evidence/host-snapshot.sh capture /root/ev/after
2337621 bash /opt/harness/evidence/host-snapshot.sh capture /root/ev/after --lab-root /run/hydra-guard-uid-aaaaaaaa
PIDS

noise_compare "$pids_before" "$pids_after" "$tmp/pids.json" \
  --harness-pid 2337620 --harness-pid 2337621 \
  --harness-path /opt/harness/evidence/host-snapshot.sh
python3 - "$tmp/pids.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
sys.exit(0 if data.get("production_pids") is True else 1)
PY
[ "$?" -eq 0 ] && ok "production compare: the harness's own snapshot pids are ignored" \
  || bad "production compare: the harness's own snapshot pids are ignored"

# A foreign process appearing is still a real change.
cat > "$pids_after/production-pids.txt" <<'PIDS'
2339695 hydra-guard --config /etc/hydra/guard.toml
2339696 hydra-core serve
2337620 /bin/bash /opt/harness/evidence/host-snapshot.sh capture /root/ev/after
2999999 hydra-guard --config /tmp/rogue.toml
PIDS
noise_compare "$pids_before" "$pids_after" "$tmp/pids-foreign.json" \
  --harness-pid 2337620 --harness-path /opt/harness/evidence/host-snapshot.sh
python3 - "$tmp/pids-foreign.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
sys.exit(0 if data.get("production_pids") is False else 1)
PY
[ "$?" -eq 0 ] && ok "production compare: a foreign hydra process appearing fails" \
  || bad "production compare: a foreign hydra process appearing fails"

# A production process disappearing is also a real change.
cat > "$pids_after/production-pids.txt" <<'PIDS'
2339695 hydra-guard --config /etc/hydra/guard.toml
PIDS
noise_compare "$pids_before" "$pids_after" "$tmp/pids-gone.json" \
  --harness-path /opt/harness/evidence/host-snapshot.sh
python3 - "$tmp/pids-gone.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
sys.exit(0 if data.get("production_pids") is False else 1)
PY
[ "$?" -eq 0 ] && ok "production compare: a vanished production process fails" \
  || bad "production compare: a vanished production process fails"

# Only the harness's own pids may be filtered; a pid that merely *looks* like a
# harness pid but runs something else must not be silently dropped.
cat > "$pids_after/production-pids.txt" <<'PIDS'
2339695 hydra-guard --config /etc/hydra/guard.toml
2339696 hydra-core serve
PIDS
cat >> "$pids_after/production-pids.txt" <<'PIDS'
2337620 /tmp/not-our-snapshot hydra-guard --config /tmp/rogue.toml
PIDS
noise_compare "$pids_before" "$pids_after" "$tmp/pids-lookalike.json" \
  --harness-pid 2337620 --harness-path /opt/harness/evidence/host-snapshot.sh
python3 - "$tmp/pids-lookalike.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
sys.exit(0 if data.get("production_pids") is False else 1)
PY
[ "$?" -eq 0 ] && ok "production compare: a harness pid running something else still fails" \
  || bad "production compare: a harness pid running something else still fails"

# The capability contract must be traceable to the recorded decision, and the
# harness must state the same triple everywhere (single recorded contract).
if grep -q 'DECISIONS047' "$HERE/README.md"; then
  ok "the README cites the recorded capability decision (DECISIONS047)"
else
  bad "the README cites the recorded capability decision (DECISIONS047)"
fi
# No line may name the old pair without the triple: every capability statement
# in the README must be the recorded three-capability contract.
if grep -F 'CAP_BPF' "$HERE/README.md" | grep -F 'CAP_NET_ADMIN' \
     | grep -vF 'CAP_PERFMON' | grep -q .; then
  bad "no README capability statement omits CAP_PERFMON"
else
  ok "no README capability statement omits CAP_PERFMON"
fi
if grep -q -- '--bounding-set=-all,+bpf,+net_admin \' "$HERE/README.md"; then
  bad "the README Guard argv is not the superseded two-capability form"
else
  ok "the README Guard argv is not the superseded two-capability form"
fi

# The producer's capture-time filter must exclude its own pid and ancestors.
# Sourced in a subshell: the script guards its `main`, so sourcing is side-effect
# free and the real function is exercised, not a copy.
pids_filtered="$( (
  # shellcheck source=/dev/null
  source "$HERE/evidence/host-snapshot.sh"
  printf '%s\n' \
    "$$ /bin/bash $HERE/evidence/host-snapshot.sh capture /root/ev/after" \
    "$$ /usr/bin/hydra-guard --config /etc/hydra/guard.toml" \
    "424242 /usr/bin/hydra-guard --config /etc/hydra/guard.toml" \
    | filter_production_pids
) )"
case "$pids_filtered" in
  *"host-snapshot.sh"*)
    bad "the capture-time filter drops the harness's own snapshot process" ;;
  *) ok "the capture-time filter drops the harness's own snapshot process" ;;
esac
case "$pids_filtered" in
  *"$$ /usr/bin/hydra-guard"*)
    bad "the capture-time filter keeps a same-pid line that is not our script" ;;
  *) ok "the capture-time filter keeps a same-pid line that is not our script" ;;
esac
case "$pids_filtered" in
  *"424242 /usr/bin/hydra-guard"*)
    ok "the capture-time filter keeps an unrelated production process" ;;
  *) bad "the capture-time filter keeps an unrelated production process" ;;
esac

# The normaliser must leave rule tokens intact while dropping counter values.
nft_normalised="$( (
  # shellcheck source=/dev/null
  source "$HERE/evidence/host-snapshot.sh"
  printf 'counter packets 5 bytes 500 jump A\npolicy accept\n' | normalize_nft
) )"
case "$nft_normalised" in
  *"counter packets P bytes B jump A"*)
    ok "the nft normaliser drops live counter values" ;;
  *) bad "the nft normaliser drops live counter values (got '$nft_normalised')" ;;
esac
case "$nft_normalised" in
  *"policy accept"*)
    ok "the nft normaliser keeps rule tokens" ;;
  *) bad "the nft normaliser keeps rule tokens" ;;
esac

# ---------------------------------------------------------------------------
# Bounded durability confirmation (round 13).
#
# A single Guard /status read can legitimately report durable=false for a fresh
# spool epoch (control.rs:57-70: `durable` is `durable_seq > 0`).  Run 10 sampled
# exactly that instant and failed a run whose Core DB already held the rows.  The
# driver now polls under backoff, bounded, and records every sample.
# ---------------------------------------------------------------------------
expect_eq "$CAPTURE_DURABLE_BOUND_MS" "15000" \
  "the durability confirmation bound is 15 s"
backoff_total=0
for backoff in "${CAPTURE_DURABLE_BACKOFF_MS[@]}"; do
  backoff_total=$((backoff_total + backoff))
done
expect_eq "$backoff_total" "$CAPTURE_DURABLE_BOUND_MS" \
  "the backoff schedule sums to the reviewed bound"
if declare -F capture_durable_series >/dev/null 2>&1; then
  ok "the driver exposes the bounded durability confirmation"
else
  bad "the driver exposes the bounded durability confirmation (missing)"
fi
if grep -q 'capture_durable_series \\' "$HERE/driver.sh" \
   && grep -q '^  capture_durable_series' "$HERE/driver.sh"; then
  ok "the positive path runs the durability confirmation"
else
  bad "the positive path runs the durability confirmation"
fi
if grep -q 'positive-durable-series.json' "$HERE/driver.sh" \
   && grep -q 'positive-durable-series.json' "$HERE/verify_uid.py"; then
  ok "the driver and the gate agree on the confirmation series path"
else
  bad "the driver and the gate agree on the confirmation series path"
fi

# Drive the real poller with a stubbed status reader: 0 at first, then 20.
durable_case="$tmp/durable-case"
mkdir -p "$durable_case/artifacts/api" "$durable_case/logs"
durable_run() {
  # durable_run <mode>
  (
    mode="$1"
    EVIDENCE_ROOT="$durable_case"
    SCRIPT_DIR="$HERE"
    LAB_PASSWORD="x"
    API_PORT=1
    LAB_USER_NAME="u"
    sleep() { :; }
    sample_counter=0
    run_guard_status() {
      sample_counter=$((sample_counter + 1))
      local sequence=20
      local instance="guard-instance"
      local epoch="guard-epoch"
      case "$1" in
        *-1) sequence=0 ;;
      esac
      if [ "$mode" = "mode-stuck" ]; then sequence=0; fi
      if [ "$mode" = "mode-epoch" ] && [ "$sample_counter" -ge 2 ]; then
        epoch="other-epoch"
      fi
      python3 - "$EVIDENCE_ROOT/artifacts/api/$1.json" "$sequence" \
        "$instance" "$epoch" <<'PY'
import json
import sys
path, sequence, instance, epoch = sys.argv[1:]
sequence = int(sequence)
json.dump({"ok": True, "guard": {
    "instance_id": instance, "epoch_id": epoch,
    "capture": {"durable": sequence > 0, "durable_sequence": sequence,
                "acked_floor": sequence, "spool_bytes": sequence * 64,
                "spool_path_hash": "85f010ab", "loss": []}}},
    open(path, "w", encoding="utf-8"))
PY
      return 0
    }
    # Tiny schedule for the test; production passes no arguments and uses the
    # reviewed 15 s constant and the reviewed backoff array.
    capture_durable_series 15000 0 1 1 1 1 1
  ) >/dev/null 2>&1
}

durable_run transient
python3 - "$durable_case/artifacts/api/positive-durable-series.json" <<'PY'
import json
import sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
samples = data.get("samples") or []
assert data.get("bound_ms") == 15000, data
assert len(samples) >= 2, samples
assert samples[0]["guard"]["capture"]["durable_sequence"] == 0, samples[0]
assert samples[-1]["guard"]["capture"]["durable_sequence"] == 20, samples[-1]
PY
[ "$?" -eq 0 ] && ok "the confirmation poller records a 0 -> 20 transition" \
  || bad "the confirmation poller records a 0 -> 20 transition"

# A stuck-at-zero Guard must consume the whole bound and record every sample.
rm -f "$durable_case/artifacts/api/positive-durable-series.json"
durable_run mode-stuck
python3 - "$durable_case/artifacts/api/positive-durable-series.json" <<'PY'
import json
import sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
samples = data.get("samples") or []
assert samples, data
assert all(s["guard"]["capture"]["durable_sequence"] == 0 for s in samples), samples
PY
[ "$?" -eq 0 ] && ok "a persistent zero is recorded for every sample, not hidden" \
  || bad "a persistent zero is recorded for every sample, not hidden"

# ---------------------------------------------------------------------------
# Evidence layout writer (the actual production function, real temp dir).
#
# Regression: the reviewed round-1 function split a bash brace expansion across
# newlines, so it never expanded and `mkdir` received a literal `{...}` path.
# These checks call the real `create_evidence_layout`, not a copy.
# ---------------------------------------------------------------------------

LAYOUT_PARENT="$(mktemp -d /tmp/opencode/guard-identity-layout.XXXXXX)" \
  || bad "layout temp parent"
trap 'rm -rf -- "$tmp" "$LAYOUT_PARENT"' EXIT

EXPECTED_LAYOUT=(
  artifacts artifacts/proc artifacts/stat artifacts/api artifacts/db
  artifacts/access artifacts/secrets artifacts/host artifacts/host/before
  artifacts/host/after artifacts/identity artifacts/connect artifacts/mounts
  logs fixture guard core preflight
)

layout_apply() {
  # Run the real production function in a subshell so its `die` cannot exit the
  # test process. Returns the function's exit status.
  local root="$1"
  ( EVIDENCE_ROOT="$root"; create_evidence_layout ) >/dev/null 2>&1
}

layout_root="$LAYOUT_PARENT/evidence"
if layout_apply "$layout_root"; then
  ok "create_evidence_layout succeeds on a fresh temp evidence root"
else
  bad "create_evidence_layout succeeds on a fresh temp evidence root"
fi

layout_ok=1
for sub in "${EXPECTED_LAYOUT[@]}"; do
  [ -d "$layout_root/$sub" ] || { layout_ok=0; bad "layout creates $sub"; }
done
[ "$layout_ok" -eq 1 ] && ok "layout creates all 18 required subdirectories"

mode_ok=1
for sub in . "${EXPECTED_LAYOUT[@]}"; do
  if [ "$sub" = "." ]; then path="$layout_root"; else path="$layout_root/$sub"; fi
  mode="$(stat -c '%a' -- "$path" 2>/dev/null)"
  [ "$mode" = "700" ] || { mode_ok=0; bad "layout mode 0700 for $sub (got '$mode')"; }
done
[ "$mode_ok" -eq 1 ] && ok "layout root and every subdirectory are mode 0700"

owner_ok=1
me="$(id -u)"
for sub in . "${EXPECTED_LAYOUT[@]}"; do
  if [ "$sub" = "." ]; then path="$layout_root"; else path="$layout_root/$sub"; fi
  uid="$(stat -c '%u' -- "$path" 2>/dev/null)"
  [ "$uid" = "$me" ] || { owner_ok=0; bad "layout owner for $sub (got '$uid')"; }
done
[ "$owner_ok" -eq 1 ] && ok "layout root and every subdirectory are owned by the caller"

if find "$layout_root" -name '*{*' -o -name '*}*' | grep -q .; then
  bad "layout creates no literal-brace directories"
else
  ok "layout creates no literal-brace directories"
fi

if [ "$(find "$layout_root" -mindepth 1 -maxdepth 1 | wc -l)" -eq 6 ] \
   && [ "$(find "$layout_root" -mindepth 1 -maxdepth 1 -type d | wc -l)" -eq 6 ]; then
  ok "layout root holds exactly the six expected top-level entries"
else
  bad "layout root holds exactly the six expected top-level entries"
fi

# Idempotent second call on an already-correct tree.
if layout_apply "$layout_root"; then
  ok "create_evidence_layout is idempotent on its own tree"
else
  bad "create_evidence_layout is idempotent on its own tree"
fi

# Fail-safe: a pre-existing symlink at any required subdirectory is refused.
symlink_root="$LAYOUT_PARENT/symlink-evidence"
mkdir -m 0700 -- "$symlink_root"
ln -s /etc "$symlink_root/artifacts"
if layout_apply "$symlink_root"; then
  bad "layout refuses a pre-existing symlink subdirectory"
else
  ok "layout refuses a pre-existing symlink subdirectory"
fi

# Fail-safe: a pre-existing regular file where a directory belongs is refused.
file_root="$LAYOUT_PARENT/file-evidence"
mkdir -m 0700 -- "$file_root"
: > "$file_root/logs"
if layout_apply "$file_root"; then
  bad "layout refuses a pre-existing regular file in the tree"
else
  ok "layout refuses a pre-existing regular file in the tree"
fi

# Fail-safe: the evidence root itself as a symlink is refused.
link_target="$LAYOUT_PARENT/link-target"
mkdir -m 0700 -- "$link_target"
ln -s "$link_target" "$LAYOUT_PARENT/link-evidence"
if layout_apply "$LAYOUT_PARENT/link-evidence"; then
  bad "layout refuses a symlinked evidence root"
else
  ok "layout refuses a symlinked evidence root"
fi

# Fail-safe: an unwritable parent is refused, never silently continued.  A
# root CI has DAC override, so it additionally proves the ENOTDIR path with a
# regular file used as a parent component.
if [ "$(id -u)" = "0" ]; then
  notdir_parent="$LAYOUT_PARENT/notdir-parent"
  : > "$notdir_parent"
  if layout_apply "$notdir_parent/evidence"; then
    bad "layout refuses a non-directory parent"
  else
    ok "layout refuses a non-directory parent"
  fi
else
  readonly_parent="$LAYOUT_PARENT/readonly-parent"
  mkdir -m 0500 -- "$readonly_parent"
  if layout_apply "$readonly_parent/evidence"; then
    bad "layout refuses an unwritable parent"
  else
    ok "layout refuses an unwritable parent"
  fi
  chmod 0700 "$readonly_parent" 2>/dev/null || true
fi

# Producer-shaped preflight stub: the real function drives the gate row, and a
# layout failure can never record PASS.
layout_gate() {
  local root="$1" file="$2"
  : > "$file"
  if layout_apply "$root"; then
    printf 'layout\tPASS\n' >> "$file"
    return 0
  fi
  printf 'layout\tFAIL\n' >> "$file"
  return 1
}
gate_file="$LAYOUT_PARENT/layout-gate.tsv"
if layout_gate "$LAYOUT_PARENT/gate-evidence" "$gate_file"; then
  grep -qx 'layout	PASS' "$gate_file" \
    && ok "preflight stub records PASS only when the layout exists" \
    || bad "preflight stub records PASS only when the layout exists"
else
  bad "preflight stub records PASS only when the layout exists"
fi
if layout_gate "$LAYOUT_PARENT/link-evidence" "$gate_file"; then
  bad "preflight stub records no PASS when the layout fails"
else
  if grep -qx 'layout	PASS' "$gate_file"; then
    bad "preflight stub records no PASS when the layout fails"
  else
    ok "preflight stub records no PASS when the layout fails"
  fi
fi

# ---------------------------------------------------------------------------
# Preflight numeric UID/GID launch probe.
#
# The reviewed round-2 gate used `id -u <num>`, which can never resolve a bare
# numeric uid that has no passwd entry — so it was mutually exclusive with the
# collision gate and unsatisfiable.  These tests exercise the *real* production
# function with a mocked process runner and a /proc fixture: no local uid drop,
# no privilege fixture, no real setpriv child.
# ---------------------------------------------------------------------------

NUMERIC_PARENT="$tmp/numeric"
numeric_evidence="$NUMERIC_PARENT/evidence/artifacts/identity"
PREFLIGHT_FILE="$NUMERIC_PARENT/rows.tsv"
mkdir -p "$numeric_evidence" || bad "numeric evidence temp dir"
write_clean_collision() {
  python3 - "$1" <<'PY'
import json, sys
json.dump({
    "source": "getent+passwd+group+proc", "ok": True, "colliding_uids": [],
    "colliding_gids": [], "process_uids": [], "process_gids": [],
}, open(sys.argv[1], "w", encoding="utf-8"))
PY
}

# Fake runners emit a /proc-shaped fixture; they never execute setpriv.
numeric_fixture_runner() {
  local uid="$1" gid="$2" groups="$3" _helper="$4" out="$5" mode="${6:-ok}"
  python3 - "$uid" "$gid" "$groups" "$out" "$mode" <<'PY'
import json, sys
uid, gid, groups, out, mode = sys.argv[1:]
gid_i, uid_i = int(gid), int(uid)
groups_i = [int(g) for g in groups.split(",") if g]
caps = {k: 0 for k in ("CapInh", "CapPrm", "CapEff", "CapAmb", "CapBnd")}
data = {
    "ok": True, "pid": 4242,
    "uid": [uid_i] * 4, "gid": [gid_i] * 4, "groups": groups_i,
    "caps": {}, "caps_int": caps, "source": "/proc/self/status",
}
if mode == "uid-mismatch":
    data["uid"] = [uid_i + 1] * 4
elif mode == "gid-mismatch":
    data["gid"] = [gid_i + 1] * 4
elif mode == "group-extra":
    data["groups"] = groups_i + [61000]
elif mode == "group-missing":
    data["groups"] = []
elif mode == "cap-nonzero":
    data["caps_int"]["CapEff"] = 1 << 12
elif mode == "missing-uid":
    data.pop("uid")
elif mode == "missing-caps":
    data.pop("caps_int")
elif mode == "malformed":
    with open(out, "w", encoding="utf-8") as handle:
        handle.write("{not json\n")
    sys.exit(0)
elif mode == "unreadable":
    sys.exit(0)
json.dump(data, open(out, "w", encoding="utf-8"))
PY
}
runner_ok()   { numeric_fixture_runner "$@" ok; }
runner_uid_mismatch() { numeric_fixture_runner "$@" uid-mismatch; }
runner_gid_mismatch() { numeric_fixture_runner "$@" gid-mismatch; }
runner_group_extra() { numeric_fixture_runner "$@" group-extra; }
runner_group_missing() { numeric_fixture_runner "$@" group-missing; }
runner_cap_nonzero() { numeric_fixture_runner "$@" cap-nonzero; }
runner_missing_uid() { numeric_fixture_runner "$@" missing-uid; }
runner_missing_caps() { numeric_fixture_runner "$@" missing-caps; }
runner_unreadable() { numeric_fixture_runner "$@" unreadable; }
runner_nonzero() { return 7; }
runner_timeout() { return 124; }

# Run the real check with the fake runner; print "<result>\t<reason>".
numeric_check() {
  local runner="$1"
  PREFLIGHT_FILE="$NUMERIC_PARENT/rows.tsv"
  : > "$PREFLIGHT_FILE"
  PREFLIGHT_RECORDED=()
  EVIDENCE_ROOT="$NUMERIC_PARENT/evidence"
  NUMERIC_LAUNCH_HELPER="$HERE/uid_probe.py"
  NUMERIC_LAUNCH_RUNNER="$runner"
  numeric_launch_check >/dev/null 2>&1
  awk -F'\t' '$1=="numeric_uid_launch"{printf "%s\t%s", $2, $3}' "$PREFLIGHT_FILE"
}

numeric_row_count() {
  awk -F'\t' '$1=="numeric_uid_launch"{n++} END{print n+0}' "$PREFLIGHT_FILE"
}

write_clean_collision "$numeric_evidence/collision.json"
result="$(numeric_check runner_ok)"
case "$result" in
  PASS*) ok "unused numeric lab ids launch and report their own identity" ;;
  *) bad "unused numeric lab ids launch and report their own identity (got '$result')" ;;
esac
expect_eq "$(numeric_row_count)" "1" "numeric launch records exactly one row"
case "$result" in
  *"61001:61000"*) ok "numeric launch reason carries measured values" ;;
  *) bad "numeric launch reason carries measured values (got '$result')" ;;
esac
if grep -q '"measured_uid": \[61001' "$numeric_evidence/numeric-launch.jsonl" 2>/dev/null; then
  ok "numeric launch evidence records the measured uid"
else
  bad "numeric launch evidence records the measured uid"
fi
if grep -q '"source": "/proc/self/status"' "$numeric_evidence/numeric-launch.jsonl" 2>/dev/null; then
  ok "numeric launch evidence names its /proc source"
else
  bad "numeric launch evidence names its /proc source"
fi
if grep -q '"CapEff": 0' "$numeric_evidence/numeric-launch.jsonl" 2>/dev/null; then
  ok "numeric launch evidence records a zero CapEff probe child"
else
  bad "numeric launch evidence records a zero CapEff probe child"
fi

for case_spec in \
  "runner_uid_mismatch:Uid" \
  "runner_gid_mismatch:Gid" \
  "runner_group_extra:Groups" \
  "runner_group_missing:Groups" \
  "runner_cap_nonzero:CapEff" \
  "runner_missing_uid:Uid" \
  "runner_missing_caps:capability" \
  "runner_unreadable:identity"; do
  runner="${case_spec%%:*}"
  label="${case_spec#*:}"
  result="$(numeric_check "$runner")"
  case "$result" in
    FAIL*) ok "numeric launch fails on $runner" ;;
    *) bad "numeric launch fails on $runner (got '$result')" ;;
  esac
  case "$result" in
    *"$label"*) ok "numeric launch $runner reason names the field" ;;
    *) bad "numeric launch $runner reason names the field (got '$result')" ;;
  esac
done

for runner in runner_nonzero runner_timeout; do
  result="$(numeric_check "$runner")"
  case "$result" in
    FAIL*"did not complete"*) ok "numeric launch fails when the child $runner" ;;
    *) bad "numeric launch fails when the child $runner (got '$result')" ;;
  esac
done

# A dirty collision fixture must refuse to launch at all.
PREFLIGHT_FILE="$NUMERIC_PARENT/rows.tsv"
: > "$PREFLIGHT_FILE"
PREFLIGHT_RECORDED=()
EVIDENCE_ROOT="$NUMERIC_PARENT/evidence"
NUMERIC_LAUNCH_HELPER="$HERE/uid_probe.py"
NUMERIC_LAUNCH_RUNNER=runner_ok
dirty_evidence="$NUMERIC_PARENT/dirty/artifacts/identity"
mkdir -p "$dirty_evidence"
python3 - "$dirty_evidence/collision.json" <<'PY'
import json, sys
json.dump({"source": "getent+passwd+group+proc", "ok": False,
           "colliding_uids": [61001], "colliding_gids": [], "process_uids": [],
           "process_gids": []}, open(sys.argv[1], "w", encoding="utf-8"))
PY
EVIDENCE_ROOT="$NUMERIC_PARENT/dirty" numeric_launch_check >/dev/null 2>&1
result="$(awk -F'\t' '$1=="numeric_uid_launch"{printf "%s", $2}' "$PREFLIGHT_FILE")"
if [ "$result" = "FAIL" ] && [ ! -s "$NUMERIC_PARENT/dirty/artifacts/identity/numeric-launch.jsonl" ]; then
  ok "a used lab id refuses to launch any child"
else
  bad "a used lab id refuses to launch any child (got '$result')"
fi

# A probe child that outlives the launch is a FAIL, not a PASS.
write_clean_collision "$numeric_evidence/collision-after-launch.json"
PREFLIGHT_FILE="$NUMERIC_PARENT/rows.tsv"
: > "$PREFLIGHT_FILE"
PREFLIGHT_RECORDED=()
EVIDENCE_ROOT="$NUMERIC_PARENT/evidence"
NUMERIC_LAUNCH_HELPER="$HERE/uid_probe.py"
NUMERIC_LAUNCH_RUNNER=runner_ok
capture_uid_collision() {
  if [ "$1" = "$NUMERIC_PARENT/evidence/artifacts/identity/collision-after-launch.json" ]; then
    python3 - "$1" <<'PY'
import json, sys
json.dump({"source": "getent+passwd+group+proc", "ok": False,
           "colliding_uids": [], "colliding_gids": [], "process_uids": [61001],
           "process_gids": []}, open(sys.argv[1], "w", encoding="utf-8"))
PY
  else
    write_clean_collision "$1"
  fi
}
numeric_launch_check >/dev/null 2>&1
result="$(awk -F'\t' '$1=="numeric_uid_launch"{printf "%s", $2}' "$PREFLIGHT_FILE")"
if [ "$result" = "FAIL" ] && grep -q 'outlived' "$PREFLIGHT_FILE"; then
  ok "a probe child still owning a lab uid fails the gate"
else
  bad "a probe child still owning a lab uid fails the gate (got '$result')"
fi
unset -f capture_uid_collision

# ---------------------------------------------------------------------------
# Preflight argv and row contract.
# ---------------------------------------------------------------------------

numeric_argv=()
EXEC_SHIM="$HERE/uid_exec.py"
export EXEC_SHIM
mapfile -d '' -t numeric_argv < <(numeric_launch_argv 61001 61000 "" /lab/tools/uid_probe.py)
numeric_line=" ${numeric_argv[*]} "
case "$numeric_line" in
  *" python3 $HERE/uid_exec.py drop-exec --uid 61001 --gid 61000 --groups  -- "*) \
    ok "numeric launch drops through the reviewed exec shim" ;;
  *) bad "numeric launch drops through the reviewed exec shim (got '$numeric_line')" ;;
esac
case "$numeric_line" in
  *"setpriv"*) bad "numeric launch never relies on setpriv capability rewriting" ;;
  *) ok "numeric launch never relies on setpriv capability rewriting" ;;
esac
case "$numeric_line" in
  *" --groups "*) ok "numeric launch passes exactly one group option" ;;
  *) bad "numeric launch passes exactly one group option" ;;
esac
case "$numeric_line" in
  *"/lab/tools/uid_probe.py self-identity"*) \
    ok "numeric launch targets the fixed trusted helper" ;;
  *) bad "numeric launch targets the fixed trusted helper" ;;
esac
numeric_argv_groups=()
mapfile -d '' -t numeric_argv_groups < <(numeric_launch_argv 61002 61002 61000 /lab/tools/uid_probe.py)
numeric_groups_line=" ${numeric_argv_groups[*]} "
case "$numeric_groups_line" in
  *" --groups 61000 -- "*) ok "numeric launch sets the supplementary group when given" ;;
  *) bad "numeric launch sets the supplementary group when given" ;;
esac
case "$numeric_groups_line" in
  *"--clear-groups"*) bad "numeric launch never emits --clear-groups" ;;
  *) ok "numeric launch never emits --clear-groups" ;;
esac

# Stray and duplicate rows are refused by the production recorder.
if ( PREFLIGHT_FILE="$NUMERIC_PARENT/stray.tsv"; : > "$PREFLIGHT_FILE"; \
     preflight_row "uid_stray" PASS "x" ) >/dev/null 2>&1; then
  bad "preflight refuses an unknown gate name"
else
  ok "preflight refuses an unknown gate name"
fi
if ( PREFLIGHT_FILE="$NUMERIC_PARENT/dup.tsv"; : > "$PREFLIGHT_FILE"; \
     PREFLIGHT_RECORDED=(); preflight_row "required_tools" PASS "x"; \
     preflight_row "required_tools" PASS "x" ) >/dev/null 2>&1; then
  bad "preflight refuses a duplicated gate name"
else
  ok "preflight refuses a duplicated gate name"
fi
if ( PREFLIGHT_RECORDED=("required_tools"); preflight_require_complete ) \
     >/dev/null 2>&1; then
  bad "preflight refuses an incomplete row contract"
else
  ok "preflight refuses an incomplete row contract"
fi
if ( PREFLIGHT_RECORDED=("${PREFLIGHT_GATES[@]}"); preflight_require_complete ) \
     >/dev/null 2>&1; then
  ok "preflight accepts the complete row contract"
else
  bad "preflight accepts the complete row contract"
fi

# Source scan: the contract has 16 gates, each recorded exactly once, and the
# retired NSS/id probe is gone.
expect_eq "${#PREFLIGHT_GATES[@]}" "16" "preflight contract is 16 gates"
scan_ok=1
for gate in "${PREFLIGHT_GATES[@]}"; do
  count="$(grep -c "preflight_row \"$gate\"" "$HERE/driver.sh")"
  [ "$count" -ge 1 ] || { scan_ok=0; bad "source records gate $gate"; }
done
[ "$scan_ok" -eq 1 ] && ok "every contracted gate is recorded in the driver source"
if [ "$(grep -c 'preflight_record ' "$HERE/driver.sh")" -eq 1 ]; then
  ok "driver uses only the contract-checked recorder"
else
  bad "driver uses only the contract-checked recorder"
fi
if grep -q 'numeric_uid_resolution\|id -u "\$uid"' "$HERE/driver.sh"; then
  bad "the retired id -u / NSS probe is gone"
else
  ok "the retired id -u / NSS probe is gone"
fi
if [ "$(grep -c 'preflight_row "numeric_uid_launch"' "$HERE/driver.sh")" -ge 1 ]; then
  ok "the numeric launch gate is wired into preflight"
else
  bad "the numeric launch gate is wired into preflight"
fi

# Full preflight path with stub host probes: the real `run_preflight` resolves
# the layout writer, the collision probe, the numeric launch probe and the
# exec-stage gate, and emits exactly the 16 contracted rows with the numeric and
# exec-stage gates PASS.  The exec-stage gate is stubbed fail-closed here: the
# local test host must not create anything under /opt.
stub_bin="$NUMERIC_PARENT/bin"
mkdir -p "$stub_bin"
cat > "$stub_bin/ip" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *-4*addr*show*) echo "2: eth0    inet 10.58.57.3/24 brd 10.58.57.255 scope global eth0"; exit 0 ;;
esac
exit 0
STUB
chmod 0755 "$stub_bin/ip"
mkdir -p "$NUMERIC_PARENT/full"

(
  export PATH="$stub_bin:$PATH"
  HERE="$HERE"
  EVIDENCE_ROOT="$NUMERIC_PARENT/full/evidence"
  PREFLIGHT_FILE="$EVIDENCE_ROOT/preflight/status.tsv"
  PREFLIGHT_RECORDED=()
  LAB_ROOT="$NUMERIC_PARENT/full/lab"
  APPROVED_SCOPE="$NUMERIC_PARENT/absent-scope"
  NUMERIC_LAUNCH_RUNNER=runner_ok
  stage_preflight_probe_helper() { NUMERIC_LAUNCH_HELPER="$HERE/uid_probe.py"; }
  capture_uid_collision() { write_clean_collision "$1"; }
  exec_stage_preflight_check() { preflight_row "exec_stage_permitted" PASS "stub (no local /opt write)"; }
  run_preflight >/dev/null 2>&1
  printf '%s\n' "$?" > "$NUMERIC_PARENT/full.rc"
) || true

full_status="$NUMERIC_PARENT/full/evidence/preflight/status.tsv"
if [ -s "$full_status" ]; then
  ok "the real run_preflight emits a preflight report"
else
  bad "the real run_preflight emits a preflight report"
fi
rows="$(cut -f1 "$full_status" 2>/dev/null | paste -sd, -)"
expect_eq "$rows" "$(IFS=,; echo "${PREFLIGHT_GATES[*]}")" \
  "the real preflight emits exactly the 16 contracted rows in order"
if [ "$(wc -l < "$full_status" 2>/dev/null)" -eq 16 ]; then
  ok "the real preflight emits 16 rows, no duplicates"
else
  bad "the real preflight emits 16 rows, no duplicates"
fi
if awk -F'\t' '$1=="numeric_uid_launch" && $2=="PASS"' "$full_status" 2>/dev/null | grep -q .; then
  ok "the real preflight records numeric_uid_launch PASS from measured identity"
else
  bad "the real preflight records numeric_uid_launch PASS from measured identity"
fi
if awk -F'\t' '$1=="lab_ids_available" && $2=="PASS"' "$full_status" 2>/dev/null | grep -q .; then
  ok "the real preflight records lab_ids_available PASS"
else
  bad "the real preflight records lab_ids_available PASS"
fi

# ---------------------------------------------------------------------------
# Fixture role: traversal, launch argv, readiness, and the POSIX path walk.
#
# Team2 run 3 showed the fixture launched with --clear-groups cannot traverse
# the 0750 root:61000 lab root.  These tests pin the fix (shared supplementary
# group) and the permission model that makes it necessary, using the real
# production builders and layout table — not a hand-written copy.
# ---------------------------------------------------------------------------

fixture_argv=()
mapfile -d '' -t fixture_argv < <(python3 "$HERE/uid_config.py" fixture-argv \
  --script /lab/fixture/fixture.py --lab-root /run/hydra-guard-uid-aaaaaaaa \
  --subnet 10.213.76 --tcp-port 21080 \
  --udp-port 21090 --out-of-scope-port 21999 --log /lab/fixture/server.jsonl \
  --ready /lab/fixture/ready --max-seconds 900 2>/dev/null)
fixture_line=" ${fixture_argv[*]} "
case "$fixture_line" in
  *" python3 /run/hydra-guard-uid-aaaaaaaa/tools/uid_exec.py drop-exec "*) \
    ok "fixture launch runs the reviewed privilege-drop shim" ;;
  *) bad "fixture launch runs the reviewed privilege-drop shim (got '$fixture_line')" ;;
esac
case "$fixture_line" in
  *" --uid 61006 --gid 61006 --groups 61000 --ready "*) \
    ok "fixture launch keeps its own gid and adds the shared group" ;;
  *) bad "fixture launch keeps its own gid and adds the shared group (got '$fixture_line')" ;;
esac
case "$fixture_line" in
  *"--clear-groups"*) bad "fixture launch never emits --clear-groups" ;;
  *) ok "fixture launch never emits --clear-groups" ;;
esac
case "$fixture_line" in
  *"setpriv"*|*"--bounding-set"*|*"--inh-caps"*|*"--ambient-caps"*) \
    bad "fixture launch never relies on setpriv capability rewriting" ;;
  *) ok "fixture launch never relies on setpriv capability rewriting" ;;
esac
case "$fixture_line" in
  *"+bpf"*|*"+net_admin"*) bad "fixture launch adds no capability" ;;
  *) ok "fixture launch adds no capability" ;;
esac
case "$fixture_line" in
  *" -- python3 /lab/fixture/fixture.py server --bind 10.213.76.1 --tcp-port 21080 "*) \
    ok "fixture launch targets the staged script with the case ports" ;;
  *) bad "fixture launch targets the staged script with the case ports" ;;
esac

# The numeric-launch preflight spec for the fixture must match the case launch.
if grep -q 'fixture:${FIXTURE_UID}:${FIXTURE_GID}:${SHARED_GID}' "$HERE/driver.sh"; then
  ok "numeric launch measures the fixture with the shared group"
else
  bad "numeric launch measures the fixture with the shared group"
fi

# POSIX permission model over the real layout table + the real launch argv.
# Unit walk only: it is not an OS proof and claims nothing about the runtime.
layout_spec="$(lab_layout_spec_lines)"
walk_out="$(python3 - "$layout_spec" "$fixture_line" <<'PY'
import sys

spec_text, fixture_line = sys.argv[1], sys.argv[2]
SHARED = 61000
CORE = 61002
GUARD = 61001
FIXTURE = 61006
WRONG = 61003
UNTRUSTED = 61005

entries = []
for line in spec_text.splitlines():
    rel, uid, gid, mode = line.split(":")
    entries.append((rel, int(uid), int(gid), int(mode, 8)))

def argv_groups(line):
    parts = line.split()
    if "--groups" not in parts:
        return []
    value = parts[parts.index("--groups") + 1]
    return [int(g) for g in value.split(",") if g and g != "--"]

def perm_bits(entry):
    mode = entry[3]
    return (mode >> 6) & 7, (mode >> 3) & 7, mode & 7

def allows(entry, uid, gid, groups, want):
    owner, group, other = perm_bits(entry)
    bit = 4 if want == "r" else 1  # r=4, x=1
    if uid == entry[1]:
        return bool(owner & bit)
    if entry[2] == gid or entry[2] in groups:
        return bool(group & bit)
    return bool(other & bit)

def traverse_all(rel, uid, gid, groups):
    """Every ancestor of `rel` must grant x."""
    parts = rel.split("/")
    for index in range(len(parts)):
        prefix = "/".join(parts[: index + 1])
        entry = next((e for e in entries if e[0] == prefix), None)
        if entry is None:
            return False
        if not allows(entry, uid, gid, groups, "x"):
            return False
    return True

fixture_groups = argv_groups(fixture_line)
results = {}

# Fixture: traversal with the shared group, denial without it.
results["fixture_with_group_traverses_root"] = traverse_all(".", FIXTURE, FIXTURE, fixture_groups)
results["fixture_without_group_denied_root"] = not traverse_all(".", FIXTURE, FIXTURE, [])
results["fixture_can_read_script"] = traverse_all("fixture", FIXTURE, FIXTURE, fixture_groups)
results["fixture_can_write_its_dir"] = allows(
    next(e for e in entries if e[0] == "fixture"), FIXTURE, FIXTURE, fixture_groups, "x")

# Negative uid 61003 has no shared group: still denied at the lab root.
results["wrong_uid_denied_root"] = not traverse_all(".", WRONG, WRONG, [])
results["wrong_uid_denied_fixture_dir"] = not traverse_all("fixture", WRONG, WRONG, [])

# Core/Guard are authorized traversers.
results["guard_traverses_root"] = traverse_all(".", GUARD, 61000, [])
results["core_traverses_root"] = traverse_all(".", CORE, CORE, [SHARED])

# Fixture and untrusted must not reach Core secrets (core/ is 0700 core:core).
results["fixture_denied_core_dir"] = not traverse_all("core", FIXTURE, FIXTURE, fixture_groups)
results["untrusted_denied_core_dir"] = not traverse_all("core", UNTRUSTED, UNTRUSTED, [])
results["fixture_denied_guard_dir"] = not traverse_all("guard", FIXTURE, FIXTURE, fixture_groups)
results["untrusted_denied_guard_dir"] = not traverse_all("guard", UNTRUSTED, UNTRUSTED, [])

# The shared group must not be widened onto Core's private state.
core_entry = next(e for e in entries if e[0] == "core")
results["core_dir_keeps_its_own_group"] = core_entry[2] == CORE

for key in sorted(results):
    print(f"{key}={'ok' if results[key] else 'FAIL'}")
PY
)"
walk_fail=0
while IFS= read -r line; do
  case "$line" in
    *=ok) ok "path walk: ${line%%=*}" ;;
    *) walk_fail=1; bad "path walk: ${line%%=*}" ;;
  esac
done <<< "$walk_out"
[ "$walk_fail" -eq 0 ] && ok "path walk covers fixture, 61003 denial, Core secrets"

# The model above uses the layout table; confirm the real mode it models is the
# one the harness actually creates on disk for a 0750 parent (mode only — the
# owner/group ids are the reviewed numeric constants, since a local chown is not
# permitted here).
walk_dir="$tmp/pathwalk"
mkdir -m 0750 -- "$walk_dir"
expect_eq "$(stat -c '%a' -- "$walk_dir")" "750" "path-walk parent is created 0750"
python3 - "$walk_dir" <<'PY'
import os, stat, sys
mode = stat.S_IMODE(os.lstat(sys.argv[1]).st_mode)
owner, group, other = (mode >> 6) & 7, (mode >> 3) & 7, mode & 7
# POSIX: a process that is neither owner nor in the group uses "other".
assert other & 1 == 0, "0750 must not grant other-execute"
assert group & 1 == 1, "0750 must grant group-execute"
sys.exit(0)
PY
[ "$?" -eq 0 ] && ok "0750 grants group traversal and denies other traversal" \
  || bad "0750 grants group traversal and denies other traversal"

# ---------------------------------------------------------------------------
# Exec staging (round 7): /run stays data-only; /opt is the exec surface.
#
# These are pure decisions + a stubbed process runner.  Nothing here creates
# anything under /opt, drops a local uid, mounts or executes a vendor binary.
# ---------------------------------------------------------------------------

expect_eq "$(identity_exec_root_decision "/opt/hydra-guard-uid-bin-aaaaaaaa" 0 0 0)" \
  "ok" "exec stage: a new canonical /opt path is accepted"
expect_eq "$(identity_exec_root_decision "/run/hydra-guard-uid-bin-aaaaaaaa" 0 0 0)" \
  "outside" "exec stage: a /run exec path is outside the contract"
expect_eq "$(identity_exec_root_decision "/opt/hydra-guard-uid-bin-aaaaaaaa" 0 1 0)" \
  "symlink" "exec stage: a symlink is refused"
expect_eq "$(identity_exec_root_decision "/opt/hydra-guard-uid-bin-aaaaaaaa" 1 0 0)" \
  "unmarked" "exec stage: an existing unmarked path is refused"
expect_eq "$(identity_exec_root_decision "/opt/hydra-guard-uid-bin-aaaaaaaa" 1 0 1)" \
  "existing-owned" "exec stage: an existing owned path is not reused"

expect_eq "$(identity_exec_client_root_decision "/opt/hydra-guard-uid-client-61003-aaaaaaaa" 0 0 0)" \
  "ok" "61003 client exec stage: a new canonical path is accepted"
expect_eq "$(identity_exec_client_root_decision "/opt/hydra-guard-uid-bin-aaaaaaaa" 0 0 0)" \
  "outside" "61003 client exec stage: the main prefix is not the client prefix"
expect_eq "$(identity_exec_client_root_decision "/opt/hydra-guard-uid-client-61003-aaaaaaaa" 0 1 0)" \
  "symlink" "61003 client exec stage: a symlink is refused"
expect_eq "$(identity_exec_client_root_decision "/opt/hydra-guard-uid-client-61003-aaaaaaaa" 1 0 0)" \
  "unmarked" "61003 client exec stage: an existing unmarked path is refused"

identity_exec_mode_ok 0 61000 750 0 61000 && ok "exec stage: root:61000 0750 accepted" \
  || bad "exec stage: root:61000 0750 accepted"
if identity_exec_mode_ok 0 61000 755 0 61000; then
  bad "exec stage: 0755 is not the reviewed stage mode"
else
  ok "exec stage: 0755 is not the reviewed stage mode"
fi
if identity_exec_mode_ok 0 61000 770 0 61000; then
  bad "exec stage: group write is refused"
else
  ok "exec stage: group write is refused"
fi
identity_exec_mode_ok 0 61003 750 0 61003 \
  && ok "exec stage: the 61003 client root is root:61003 0750" \
  || bad "exec stage: the 61003 client root is root:61003 0750"
if identity_exec_mode_ok 61003 61003 750 0 61003; then
  bad "exec stage: the 61003 client root is not owned by 61003"
else
  ok "exec stage: the 61003 client root is not owned by 61003"
fi
if identity_exec_mode_ok 0 61000 750 0 61003; then
  bad "exec stage: the client root does not use the shared group"
else
  ok "exec stage: the client root does not use the shared group"
fi
# ---------------------------------------------------------------------------
# Shim-completion wait (I2, round 9).
#
# The wait must be driven by the shim's own positive readiness marker, not by
# "the cmdline no longer mentions uid_exec.py" -- that is also true *before* the
# shim starts (the launcher shell writes the pidfile, then execs).  Every case
# below uses a real process, and the marker is checked against the live pid and
# start time so a reused PID cannot satisfy it.
# ---------------------------------------------------------------------------
wait_marker="$tmp/shim-ready.json"
wait_pidfile="$tmp/shim-wait.pid"
rm -f "$wait_marker" "$wait_pidfile"
sleep 30 &
waiter=$!
waiter_start="$(identity_proc_starttime "$waiter")"
printf '%s\n' "$waiter" > "$wait_pidfile"

write_marker() {
  # write_marker <pid> <start> <ok>
  python3 - "$wait_marker" "$1" "$2" "$3" <<'MARKER'
import json
import sys

path, pid, start, ok = sys.argv[1:]
json.dump({"pid": int(pid), "start": start,
           "ok": ok == "true", "verified": ok == "true"},
          open(path, "w", encoding="utf-8"))
MARKER
}

# (a) The pre-shim window: the process exists, its cmdline is not the shim, and
#     no marker has been written.  This must NOT report done.
if wait_for_exec_shim_done "$waiter" "$waiter_start" "$wait_marker" 1; then
  bad "exec-shim wait does not report done in the pre-shim window"
else
  ok "exec-shim wait does not report done in the pre-shim window"
fi

# (b) A marker for a *different* pid must not satisfy the wait.
write_marker "$((waiter + 1))" "$waiter_start" true
if wait_for_exec_shim_done "$waiter" "$waiter_start" "$wait_marker" 1; then
  bad "exec-shim wait refuses a marker for a different pid"
else
  ok "exec-shim wait refuses a marker for a different pid"
fi

# (c) A marker whose start time differs is a PID-reuse / wrong-process signal.
write_marker "$waiter" "999999" true
if wait_for_exec_shim_done "$waiter" "$waiter_start" "$wait_marker" 1; then
  bad "exec-shim wait refuses a marker with a stale start time (PID reuse)"
else
  ok "exec-shim wait refuses a marker with a stale start time (PID reuse)"
fi

# (d) A stale start time passed by the caller is a PID-reuse mismatch.
write_marker "$waiter" "$waiter_start" true
if wait_for_exec_shim_done "$waiter" "1" "$wait_marker" 1; then
  bad "exec-shim wait refuses a caller start time that does not match /proc"
else
  ok "exec-shim wait refuses a caller start time that does not match /proc"
fi

# (e) A marker that says ok/verified false is never "done".
write_marker "$waiter" "$waiter_start" false
if wait_for_exec_shim_done "$waiter" "$waiter_start" "$wait_marker" 1; then
  bad "exec-shim wait refuses an unverified marker"
else
  ok "exec-shim wait refuses an unverified marker"
fi

# (f) A malformed marker is never "done".
printf 'not json\n' > "$wait_marker"
if wait_for_exec_shim_done "$waiter" "$waiter_start" "$wait_marker" 1; then
  bad "exec-shim wait refuses a malformed marker"
else
  ok "exec-shim wait refuses a malformed marker"
fi

# (g) The genuine positive: a matching pid/start marker is done.
write_marker "$waiter" "$waiter_start" true
if wait_for_exec_shim_done "$waiter" "$waiter_start" "$wait_marker" 2; then
  ok "exec-shim wait returns for a matching verified marker"
else
  bad "exec-shim wait returns for a matching verified marker"
fi

# (h) Timeout on a process that never writes a marker.
rm -f "$wait_marker"
if wait_for_exec_shim_done "$waiter" "$waiter_start" "$wait_marker" 1; then
  bad "exec-shim wait times out when no marker is ever written"
else
  ok "exec-shim wait times out when no marker is ever written"
fi

# (i) A dead process is not "done".
kill "$waiter" 2>/dev/null || true
wait "$waiter" 2>/dev/null || true
if wait_for_exec_shim_done "$waiter" "$waiter_start" "$wait_marker" 1; then
  bad "exec-shim wait refuses a process that no longer exists"
else
  ok "exec-shim wait refuses a process that no longer exists"
fi

# (j) Missing arguments are refused rather than defaulted.
if wait_for_exec_shim_done "" "" "" 1; then
  bad "exec-shim wait refuses empty pid/start/marker"
else
  ok "exec-shim wait refuses empty pid/start/marker"
fi

# (k) The marker is cleared before a launch, so a previous run cannot satisfy it.
write_marker 1 1 true
clear_exec_shim_marker "$wait_marker"
if [ -e "$wait_marker" ]; then
  bad "a stale shim marker is removed before a launch"
else
  ok "a stale shim marker is removed before a launch"
fi
rm -f "$wait_pidfile"

owner_probe="$tmp/ownerprobe"
mkdir -p "$owner_probe"
chmod 0750 "$owner_probe"
exec_stage_owner_ok "$owner_probe" "$(id -u)" "$(id -g)" \
  && ok "exec stage owner: actual metadata accepts the reviewed owner" \
  || bad "exec stage owner: actual metadata accepts the reviewed owner"
if exec_stage_owner_ok "$owner_probe" 0 0; then
  bad "exec stage owner: actual metadata rejects a different owner"
else
  ok "exec stage owner: actual metadata rejects a different owner"
fi
chmod 0755 "$owner_probe"
if exec_stage_owner_ok "$owner_probe" "$(id -u)" "$(id -g)"; then
  bad "exec stage owner: actual metadata rejects a non-0750 mode"
else
  ok "exec stage owner: actual metadata rejects a non-0750 mode"
fi
chmod 0750 "$owner_probe"
ln -s "$owner_probe" "$tmp/ownerlink"
if exec_stage_owner_ok "$tmp/ownerlink" "$(id -u)" "$(id -g)"; then
  bad "exec stage owner: a symlinked stage path is rejected"
else
  ok "exec stage owner: a symlinked stage path is rejected"
fi

expect_eq "$(opt_parent_decision 1 0 1 0 755 /opt /opt)" "ok" \
  "opt parent: root:root 0755 with a real path is exec-safe"
expect_eq "$(opt_parent_decision 1 0 1 0 775 /opt /opt)" "writable" \
  "opt parent: group-writable /opt is refused"
expect_eq "$(opt_parent_decision 1 0 1 1000 755 /opt /opt)" "notroot" \
  "opt parent: a non-root owner is refused"
expect_eq "$(opt_parent_decision 1 1 1 0 755 /opt /opt)" "symlink" \
  "opt parent: a symlink /opt is refused"
expect_eq "$(opt_parent_decision 1 0 1 0 755 /private/opt /opt)" "symlink-ancestor" \
  "opt parent: a resolved path different from /opt is refused"
expect_eq "$(opt_parent_decision 0 0 0 "" "" "" /opt)" "missing" \
  "opt parent: a missing /opt is refused"
expect_eq "$(opt_parent_decision 1 0 0 0 755 /opt /opt)" "notdir" \
  "opt parent: a non-directory /opt is refused"
expect_eq "$(opt_parent_decision 1 0 1 0 bogus /opt /opt)" "unknown" \
  "opt parent: a malformed mode is unknown"

expect_eq "$(exec_cleanup_decision 1 1 0 1 1 0)" "ok" \
  "exec cleanup: an owned, marked, unreferenced stage is removable"
expect_eq "$(exec_cleanup_decision 0 1 0 1 1 0)" "outside" \
  "exec cleanup: an outside path is refused"
expect_eq "$(exec_cleanup_decision 1 1 1 1 1 0)" "absent" \
  "exec cleanup: a symlink is never removed"
expect_eq "$(exec_cleanup_decision 1 0 0 1 1 0)" "absent" \
  "exec cleanup: a missing stage is a no-op"
expect_eq "$(exec_cleanup_decision 1 1 0 0 1 0)" "unmarked" \
  "exec cleanup: an unmarked directory is refused"
expect_eq "$(exec_cleanup_decision 1 1 0 1 0 0)" "unresolved" \
  "exec cleanup: an unresolved path is refused"
expect_eq "$(exec_cleanup_decision 1 1 0 1 1 1)" "referenced" \
  "exec cleanup: a live FD/PID reference is refused"

for pair in "main root allowed" "main guard allowed" "main core allowed" \
            "main wrong-uid denied" "client wrong-uid allowed"; do
  set -- $pair
  expect_eq "$(exec_stage_expectation "$2" "$1")" "$3" \
    "exec role matrix: $2/$1 is $3"
done
expect_eq "$(exec_stage_expectation root client)" "invalid" \
  "exec role matrix: root has no client stage"

expect_eq "$(exec_stage_role_ids root)" "0:0:" "exec role ids: root"
expect_eq "$(exec_stage_role_ids guard)" "61001:61000:" "exec role ids: guard"
expect_eq "$(exec_stage_role_ids core)" "61002:61002:61000" "exec role ids: core"
expect_eq "$(exec_stage_role_ids wrong-uid)" "61003:61003:" "exec role ids: wrong-uid"
if exec_stage_role_ids fixture >/dev/null 2>&1; then
  bad "exec role ids: the fixture has no exec-stage role"
else
  ok "exec role ids: the fixture has no exec-stage role"
fi

# ---------------------------------------------------------------------------
# exec_stage_argv: the reviewed role/uid matrix (round 10).
#
# Team2 run 7 failed `exec_stage_permitted` because this builder never passed
# `--allow-uid-zero` for the uid-0 root row, so the round-9 shim refused by
# design (rc=125, no record) and the row could never verify.  The gap existed
# because these assertions only ever covered uids 61001 and 61002 -- never 0.
#
# These drive the **real** `exec_stage_argv`, not a copy of its logic.
# ---------------------------------------------------------------------------
mapfile -d '' -t exec_argv < <(exec_stage_argv guard 61001 61000 "" /opt/stage/exec-probe)
exec_line=" ${exec_argv[*]} "
case "$exec_line" in
  *" python3 $EXEC_SHIM drop-exec --uid 61001 --gid 61000 --groups  -- "*) \
    ok "exec argv: guard drops to 61001:61000 with no supplementary group" ;;
  *) bad "exec argv: guard drops to 61001:61000 with no supplementary group (got '$exec_line')" ;;
esac
case "$exec_line" in
  *"setpriv"*|*"--bounding-set"*|*"--inh-caps"*|*"--ambient-caps"*) \
    bad "exec argv: never relies on setpriv capability rewriting" ;;
  *) ok "exec argv: never relies on setpriv capability rewriting" ;;
esac
case "$exec_line" in
  *"+bpf"*|*"+net_admin"*) bad "exec argv: no capability is added" ;;
  *) ok "exec argv: no capability is added" ;;
esac
mapfile -d '' -t exec_argv_core < <(exec_stage_argv core 61002 61002 61000 /opt/stage/exec-probe)
exec_core_line=" ${exec_argv_core[*]} "
case "$exec_core_line" in
  *" --groups 61000 -- "*) ok "exec argv: core carries the shared group" ;;
  *) bad "exec argv: core carries the shared group (got '$exec_core_line')" ;;
esac
case "$exec_core_line" in
  *"--clear-groups"*) bad "exec argv: core never emits --clear-groups" ;;
  *) ok "exec argv: core never emits --clear-groups" ;;
esac

# The uid-0 root row MUST ask the shim for `--allow-uid-zero`, because the shim
# refuses uid 0 without it (round-9 hardening).  Without this the row can never
# produce a record on any host.
if declare -F reviewed_uid_zero_peer >/dev/null 2>&1; then
  ok "exec argv: the reviewed uid-0 predicate exists"
else
  bad "exec argv: the reviewed uid-0 predicate exists (missing: no --allow-uid-zero policy)"
fi

mapfile -d '' -t exec_argv_root < <(exec_stage_argv root 0 0 "" /opt/stage/exec-probe)
exec_root_line=" ${exec_argv_root[*]} "
case "$exec_root_line" in
  *" --allow-uid-zero "*)     ok "exec argv: the uid-0 root row passes --allow-uid-zero" ;;
  *) bad "exec argv: the uid-0 root row passes --allow-uid-zero (got '$exec_root_line')" ;;
esac
case "$exec_root_line" in
  *" drop-exec --uid 0 --gid 0 --groups  --allow-uid-zero -- "*)     ok "exec argv: the root row still drops to 0:0 with no supplementary group" ;;
  *) bad "exec argv: the root row still drops to 0:0 with no supplementary group (got '$exec_root_line')" ;;
esac

# No non-root reviewed row may ever receive the flag.
for spec in "guard 61001 61000" "core 61002 61002,61000"             "wrong-uid 61003 61003" "wrong-uid-client 61003 61003"; do
  set -- $spec
  role="$1"; uid="$2"; gid="${3%%,*}"; groups="${3#*,}"
  [ "$groups" = "$gid" ] && groups=""
  [ "$role" = "wrong-uid-client" ] && role="wrong-uid"
  mapfile -d '' -t row_argv < <(exec_stage_argv "$role" "$uid" "$gid" "$groups" /opt/stage/exec-probe)
  row_line=" ${row_argv[*]} "
  case "$row_line" in
    *"--allow-uid-zero"*) bad "exec argv: $role/$uid must NOT pass --allow-uid-zero (got '$row_line')" ;;
    *) ok "exec argv: $role/$uid does not pass --allow-uid-zero" ;;
  esac
done

# The case-phase connect probe is the same class of launch: the reviewed
# `probe-root` peer runs as uid 0, so it must declare `--allow-uid-zero` too or
# the round-9 shim refuses it (rc=125) and `uid_root_not_authorized` can never
# obtain its connect evidence.  No other connect peer may receive the flag.
# This drives the real `run_connect_probe` with a stubbed exec.
connect_case="$tmp/connectprobe"
mkdir -p "$connect_case/evidence/artifacts/connect" "$connect_case/evidence/logs"
connect_argv_for() {
  # connect_argv_for <role> <uid> <gid> <groups>
  (
    EVIDENCE_ROOT="$connect_case/evidence"
    EXEC_SHIM="/lab/tools/uid_exec.py"
    CONNECT_PROBE_TOOL="/lab/tools/uid_connect.py"
    SCRIPT_DIR="/lab"
    LAB_ROOT="/run/hydra-guard-uid-aaaaaaaa"
    # WRONG_UID is a readonly harness constant (61003); do not reassign it.
    # Capture the argv instead of executing the shim.
    python3() {
      : > "$connect_case/argv.txt"
      while [ "$#" -gt 0 ]; do printf '%s\n' "$1" >> "$connect_case/argv.txt"; shift; done
      return 0
    }
    run_connect_probe "$1" "$2" "$3" "$4" "tag-$2"
  )
  tr '\n' ' ' < "$connect_case/argv.txt"
}

connect_root_line=" $(connect_argv_for probe-root 0 0 61000) "
case "$connect_root_line" in
  *" drop-exec --uid 0 --gid 0 --groups 61000 --allow-uid-zero -- python3 /lab/tools/uid_connect.py "*) \
    ok "connect argv: the uid-0 probe-root peer passes --allow-uid-zero" ;;
  *) bad "connect argv: the uid-0 probe-root peer passes --allow-uid-zero (got '$connect_root_line')" ;;
esac

for spec in "probe-wrong-group 61004 61004 61000" "probe-root-spoofed 61004 61004 61000"; do
  set -- $spec
  connect_line=" $(connect_argv_for "$1" "$2" "$3" "$4") "
  case "$connect_line" in
    *"--allow-uid-zero"*) bad "connect argv: $1/$2 must NOT pass --allow-uid-zero (got '$connect_line')" ;;
    *) ok "connect argv: $1/$2 does not pass --allow-uid-zero" ;;
  esac
done

# A non-zero uid carrying the reviewed root label must not buy the flag.
connect_spoof_line=" $(connect_argv_for probe-root 61004 61004 61000) "
case "$connect_spoof_line" in
  *"--allow-uid-zero"*) \
    bad "connect argv: probe-root with uid 61004 must NOT get --allow-uid-zero (got '$connect_spoof_line')" ;;
  *) ok "connect argv: probe-root with uid 61004 does not get --allow-uid-zero" ;;
esac

# The 61003 peer takes the in-process drop path, which never uses the shim flag.
connect_wrong_line=" $(connect_argv_for probe-wrong-uid 61003 61003 "") "
case "$connect_wrong_line" in
  *"--allow-uid-zero"*) \
    bad "connect argv: the 61003 peer must NOT pass --allow-uid-zero (got '$connect_wrong_line')" ;;
  *) ok "connect argv: the 61003 peer does not pass --allow-uid-zero" ;;
esac
case "$connect_wrong_line" in
  *"uid_connect.py --drop-uid 61003"*) \
    ok "connect argv: the 61003 peer keeps its in-process drop" ;;
  *) bad "connect argv: the 61003 peer keeps its in-process drop (got '$connect_wrong_line')" ;;
esac

# The predicate itself is narrow: a non-root role with a spoofed `root` label but
# a non-zero uid must not qualify, and a root label with a non-zero uid must not
# qualify either.  The verdict already guards this; the builder must agree.
if declare -F reviewed_uid_zero_peer >/dev/null 2>&1; then
  if reviewed_uid_zero_peer root 0; then
    ok "uid-0 predicate: the reviewed root peer qualifies"
  else
    bad "uid-0 predicate: the reviewed root peer qualifies"
  fi
  if reviewed_uid_zero_peer probe-root 0; then
    ok "uid-0 predicate: the reviewed probe-root peer qualifies"
  else
    bad "uid-0 predicate: the reviewed probe-root peer qualifies"
  fi
  for spec in "root 61003" "root 61001" "guard 0" "core 0" "wrong-uid 0"               "probe-root 61004" "probe-wrong-group 0" "" "root"; do
    set -- $spec
    if reviewed_uid_zero_peer "${1:-}" "${2:-}"; then
      bad "uid-0 predicate: '${spec}' must not qualify"
    else
      ok "uid-0 predicate: '${spec}' does not qualify"
    fi
  done
else
  bad "uid-0 predicate: non-root roles and spoofed labels are refused (predicate missing)"
fi

# A spoofed role label on a non-zero uid must not add the flag through the argv
# builder either.
mapfile -d '' -t spoof_argv < <(exec_stage_argv root 61003 61003 "" /opt/stage/exec-probe)
spoof_line=" ${spoof_argv[*]} "
case "$spoof_line" in
  *"--allow-uid-zero"*)     bad "exec argv: role=root with uid 61003 must NOT get --allow-uid-zero (got '$spoof_line')" ;;
  *) ok "exec argv: role=root with uid 61003 does not get --allow-uid-zero" ;;
esac

exec_probe_root="$tmp/execprobe"
mkdir -p "$exec_probe_root/main" "$exec_probe_root/client"
cp /bin/true "$exec_probe_root/main/exec-probe"
cp /bin/true "$exec_probe_root/client/exec-probe"

printf 'reviewed bytes\n' > "$exec_probe_root/pinned"
pinned_sha="$(sha256sum "$exec_probe_root/pinned" | cut -d' ' -f1)"
exec_stage_pin_ok "$exec_probe_root/pinned" "$pinned_sha" \
  && ok "exec pin: the reviewed bytes match the reviewed pin" \
  || bad "exec pin: the reviewed bytes match the reviewed pin"
printf 'tampered bytes\n' > "$exec_probe_root/pinned"
if exec_stage_pin_ok "$exec_probe_root/pinned" "$pinned_sha"; then
  bad "exec pin: different bytes at the same path are refused"
else
  ok "exec pin: different bytes at the same path are refused"
fi
if exec_stage_pin_ok "$exec_probe_root/missing" "$pinned_sha"; then
  bad "exec pin: a missing staged file is refused"
else
  ok "exec pin: a missing staged file is refused"
fi

# Stub runners write the same row shape as the production runner: the measured
# rc plus the shim's pre-exec capability record.  They never execute anything.
stub_exec_row() {
  local uid="$1" gid="$2" groups="$3" rc="$4" out="$5" errno_value="$6"
  python3 - "$uid" "$gid" "$groups" "$rc" "$out" "$errno_value" <<'PY'
import json, sys
uid, gid, groups, rc, out, errno_value = sys.argv[1:]
uid_i, gid_i = int(uid), int(gid)
groups_i = [int(g) for g in groups.split(",") if g]
# Mirror the real shim record shape: the uid-0 root peer is recorded with its
# own (non-zero) permitted/effective sets and expect="root"; every other role is
# all-zero with expect="zero".  A fabricated all-zero root record is what hid
# the C1 defect, so the stub must not do that either.
if uid_i == 0:
    root_mask = (1 << 41) - 1
    caps = {"CapInh": 0, "CapPrm": root_mask, "CapEff": root_mask,
            "CapAmb": 0, "CapBnd": 0}
    expect, expect_mask = "root", None
else:
    caps = {k: 0 for k in ("CapInh", "CapPrm", "CapEff", "CapAmb", "CapBnd")}
    expect, expect_mask = "zero", 0
record = {
    "mode": "drop-exec", "expect": expect, "expect_mask": expect_mask,
    "verified": True, "ok": True, "problems": [],
    "uid": [uid_i] * 4, "gid": [gid_i] * 4, "groups": groups_i,
    "caps_int": caps,
}
if int(rc) != 0 and errno_value:
    record["exec_errno"] = int(errno_value)
row = {"rc": int(rc), "uid": uid_i, "gid": gid_i, "groups": groups_i,
       "pre_exec": record}
json.dump(row, open(out, "w", encoding="utf-8"), sort_keys=True, indent=2)
PY
}
stub_exec_runner() {
  local _role="$1" uid="$2" gid="$3" groups="$4" binary="$5" out="$6" rc=0
  case "$uid:$binary" in
    61003:*main*) rc=126 ;;
    61003:*client*) rc=0 ;;
    *) rc=0 ;;
  esac
  stub_exec_row "$uid" "$gid" "$groups" "$rc" "$out" 13
  return 0
}
stub_exec_runner_bad() {
  local _role="$1" uid="$2" gid="$3" groups="$4" binary="$5" out="$6" rc=0
  stub_exec_row "$uid" "$gid" "$groups" 0 "$out" ""
  return 0
}

exec_stage_run_probe "$exec_probe_root/main" "$exec_probe_root/client" \
  stub_exec_runner "$exec_probe_root/roles.json" \
  || bad "exec probe: the stubbed role run completes"
python3 - "$exec_probe_root/roles.json" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1], encoding="utf-8"))["roles"]
assert len(rows) == 5, rows
by = {(row["role"], row["stage"]): row for row in rows}
assert by[("root", "main")]["rc"] == 0
assert by[("guard", "main")]["rc"] == 0
assert by[("core", "main")]["rc"] == 0
assert by[("wrong-uid", "main")]["rc"] == 126
assert by[("wrong-uid", "client")]["rc"] == 0
PY
[ "$?" -eq 0 ] && ok "exec probe: the measured role matrix is the reviewed one" \
  || bad "exec probe: the measured role matrix is the reviewed one"

exec_stage_run_probe "$exec_probe_root/main" "$exec_probe_root/client" \
  stub_exec_runner_bad "$exec_probe_root/roles-bad.json" \
  || bad "exec probe: the bad-runner role run completes"
python3 - "$exec_probe_root/roles-bad.json" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1], encoding="utf-8"))["roles"]
by = {(row["role"], row["stage"]): row for row in rows}
assert by[("wrong-uid", "main")]["rc"] == 0
assert by[("wrong-uid", "main")]["pre_exec"]["ok"] is True
PY
[ "$?" -eq 0 ] && ok "exec probe: a 61003 main-stage success is captured, not hidden" \
  || bad "exec probe: a 61003 main-stage success is captured, not hidden"

# A runner that omits the pre-exec record must be refused, not treated as a pass.
stub_exec_runner_no_record() {
  local _role="$1" uid="$2" gid="$3" groups="$4" binary="$5" out="$6" rc=0
  case "$uid:$binary" in
    61003:*main*) rc=126 ;;
    *) rc=0 ;;
  esac
  printf '{"rc": %d, "uid": %s, "gid": %s}\n' "$rc" "$uid" "$gid" > "$out"
  return 0
}
exec_stage_run_probe "$exec_probe_root/main" "$exec_probe_root/client" \
  stub_exec_runner_no_record "$exec_probe_root/roles-norec.json" \
  || bad "exec probe: the no-record role run completes"
python3 - "$exec_probe_root/roles-norec.json" "$HERE" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1], encoding="utf-8"))["roles"]
sys.path.insert(0, sys.argv[2])
import uid_probe as up
spec = {
    "mount": {"result": "ok"},
    "helper": {"source_sha256": "a" * 64, "staged_sha256": "a" * 64},
    "cleanup": {"exec_root_gone": True, "client_root_gone": True},
    "roles": rows,
}
verdict = up.exec_stage_verdict(spec)
assert verdict["ok"] is False, verdict
assert any("no verified pre-exec capability record" in p for p in verdict["problems"]), verdict
PY
[ "$?" -eq 0 ] && ok "exec verdict: a missing pre-exec record is fail-closed" \
  || bad "exec verdict: a missing pre-exec record is fail-closed"

sha="$(sha256sum /bin/true | cut -d' ' -f1)"
python3 - "$exec_probe_root/spec.json" "$exec_probe_root/roles.json" "$sha" <<'PY'
import json, sys
out, roles_path, sha = sys.argv[1:]
roles = json.load(open(roles_path, encoding="utf-8"))["roles"]
data = {
    "mount": {"result": "ok", "mount": "/opt", "options": "rw,relatime"},
    "helper": {"source": "/usr/bin/true", "source_sha256": sha,
               "staged_sha256": sha, "client_staged_sha256": sha},
    "cleanup": {"exec_root_gone": True, "client_root_gone": True},
    "roles": roles,
}
json.dump(data, open(out, "w", encoding="utf-8"), sort_keys=True, indent=2)
PY
python3 "$HERE/uid_probe.py" exec-stage-verdict --file "$exec_probe_root/spec.json" \
  --out "$exec_probe_root/verdict.json" >/dev/null 2>&1
expect_eq "$?" "0" "exec verdict: the reviewed matrix is accepted"

python3 - "$exec_probe_root/spec.json" "$exec_probe_root/spec-bad.json" <<'PY'
import json, sys
src, dst = sys.argv[1:]
data = json.load(open(src, encoding="utf-8"))
for row in data["roles"]:
    if row["role"] == "guard":
        row["rc"] = 126
json.dump(data, open(dst, "w", encoding="utf-8"), sort_keys=True, indent=2)
PY
if python3 "$HERE/uid_probe.py" exec-stage-verdict \
     --file "$exec_probe_root/spec-bad.json" \
     --out "$exec_probe_root/verdict-bad.json" >/dev/null 2>&1; then
  bad "exec verdict: a denied allowed role is refused"
else
  ok "exec verdict: a denied allowed role is refused"
fi

cat > "$exec_probe_root/mountinfo" <<'MI'
25 1 0:24 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
26 25 0:25 / /run rw,nosuid,nodev,noexec,relatime shared:2 - tmpfs tmpfs rw
27 25 0:26 / /opt rw,relatime shared:3 - ext4 /dev/sda2 rw
MI
python3 "$HERE/uid_probe.py" exec-mount --path /opt/hydra-guard-uid-bin-aaaaaaaa \
  --mountinfo "$exec_probe_root/mountinfo" --out "$exec_probe_root/mount-opt.json" \
  >/dev/null 2>&1
expect_eq "$?" "0" "exec mount: the /opt stage resolves to an exec mount"
if python3 "$HERE/uid_probe.py" exec-mount --path /run/hydra-guard-uid-aaaaaaaa/bin/x \
     --mountinfo "$exec_probe_root/mountinfo" \
     --out "$exec_probe_root/mount-run.json" >/dev/null 2>&1; then
  bad "exec mount: a /run exec path is refused"
else
  ok "exec mount: a /run exec path is refused"
fi

# The reviewed tables are the single creation/audit authority.
exec_stage_spec="$(exec_stage_layout_lines)"
exec_client_spec="$(exec_client_layout_lines)"
case "$exec_stage_spec" in
  *":0:61000:0750"*) ok "exec stage layout: root:61000 0750 is in the table" ;;
  *) bad "exec stage layout: root:61000 0750 is in the table" ;;
esac
case "$exec_stage_spec" in
  *"hydra-guard:0:61000:0750"*) ok "exec stage layout: hydra-guard is 0750 root:61000" ;;
  *) bad "exec stage layout: hydra-guard is 0750 root:61000" ;;
esac
case "$exec_client_spec" in
  *".:0:61003:0750"*) ok "exec client layout: the client root is 0750 root:61003" ;;
  *) bad "exec client layout: the client root is 0750 root:61003" ;;
esac
case "$exec_client_spec" in
  *"hydra-core:0:61003:0750"*) ok "exec client layout: hydra-core is 0750 root:61003" ;;
  *) bad "exec client layout: hydra-core is 0750 root:61003" ;;
esac
case "$(lab_layout_spec_lines)" in
  *"tools:0:61000:0750"*) ok "lab layout: the read-only tools dir is 0750 root:61000" ;;
  *) bad "lab layout: the read-only tools dir is 0750 root:61000" ;;
esac

exec_walk_fail=0
while IFS= read -r line; do
  case "$line" in
    *=ok) ok "exec path walk: ${line%%=*}" ;;
    *) exec_walk_fail=1; bad "exec path walk: ${line%%=*}" ;;
  esac
done <<< "$(python3 - "$(exec_stage_layout_lines)" "$(exec_client_layout_lines)" <<'PY'
import sys
main_spec, client_spec = sys.argv[1], sys.argv[2]
GUARD, SHARED, CORE, WRONG = 61001, 61000, 61002, 61003
def entries(text):
    out = []
    for line in text.splitlines():
        rel, uid, gid, mode = line.split(":")
        out.append((rel, int(uid), int(gid), int(mode, 8)))
    return out
def allows(entry, uid, gid, groups):
    mode = entry[3]
    owner, group, other = (mode >> 6) & 7, (mode >> 3) & 7, mode & 7
    if uid == entry[1]:
        return bool(owner & 1)
    if entry[2] == gid or entry[2] in groups:
        return bool(group & 1)
    return bool(other & 1)
main = entries(main_spec)
client = entries(client_spec)
main_dir = next(e for e in main if e[0] == ".")
client_dir = next(e for e in client if e[0] == ".")
checks = {
    "root_exec_main": allows(main_dir, 0, 0, []),
    "guard_exec_main": allows(main_dir, GUARD, SHARED, []),
    "core_exec_main": allows(main_dir, CORE, CORE, [SHARED]),
    "fixture_exec_main": allows(main_dir, 61006, 61006, [SHARED]),
    "wrong_group_exec_main": allows(main_dir, 61004, 61004, [SHARED]),
    "wrong_uid_denied_main": not allows(main_dir, WRONG, WRONG, []),
    "wrong_uid_exec_client": allows(client_dir, WRONG, WRONG, []),
    "guard_denied_client": not allows(client_dir, GUARD, SHARED, []),
    "core_denied_client": not allows(client_dir, CORE, CORE, [SHARED]),
    "fixture_denied_client": not allows(client_dir, 61006, 61006, [SHARED]),
}
for name, value in checks.items():
    print(f"{name}={'ok' if value else 'FAIL'}")
PY
)"
[ "$exec_walk_fail" -eq 0 ] && ok "exec path walk covers all role principals"

# ---------------------------------------------------------------------------
# capture_host: the real production function with a stub snapshot script.
# ---------------------------------------------------------------------------

host_parent="$tmp/hostcap"
mkdir -p "$host_parent/evidence/artifacts"

# The stub reproduces the REAL producer's shape: 14 files + digests.txt + the
# two raw intermediates, with the five observations a clean host records as
# zero bytes (bpf-pins, bpf-links, production-pids, iptables, nft) genuinely
# empty and hashed as such.  This is exactly the case the round-4 rule wrongly
# refused.
# The manifest fixtures are derived from the REAL producer: parse the fixed
# `sha256sum … > digests.txt` invocation out of evidence/host-snapshot.sh (which
# lists facts.txt LAST) instead of assuming the verifier's own entry order.  A
# stub that models the validator rather than the producer is exactly what hid
# three defects in earlier rounds.
producer_tokens="$(python3 - "$HERE/evidence/host-snapshot.sh" <<'PY'
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(encoding="utf-8")
joined = text.replace("\\\n", " ")
for line in joined.splitlines():
    if "sha256sum" in line and "digests.txt" in line:
        after = line.split("sha256sum", 1)[1].split(">", 1)[0]
        print(" ".join(t for t in after.split() if not t.startswith("-")))
        break
PY
)"
expect_eq "$(printf '%s\n' "$producer_tokens" | wc -w)" "14" \
  "the real producer's sha256sum line lists 14 files"
expect_eq "${producer_tokens##* }" "facts.txt" \
  "the real producer's manifest order puts facts.txt last"

# Clean-host shape: the six guaranteed-content observations have content, every
# other observation is empty (ss -H / docker ps --format / bpftool prog show with
# no rows, empty bpffs, no links, no Hydra process, empty rulesets).
write_producer_shaped_stub() {
  local dir="$1"
  mkdir -p "$dir/evidence"
  {
    printf '%s\n' '#!/usr/bin/env bash'
    printf '%s\n' 'set -uo pipefail'
    printf '%s\n' 'if [ "${1:-}" != "capture" ]; then'
    printf '%s\n' '  echo "usage: host-snapshot.sh capture|compare ..." >&2'
    printf '%s\n' '  exit 2'
    printf '%s\n' 'fi'
    printf '%s\n' 'out="${2:-}"'
    printf '%s\n' '[ -n "$out" ] || exit 2'
    printf '%s\n' 'mkdir -p -- "$out" || exit 1'
    printf '%s\n' "printf 'collected=2026-12-05T00:00:00Z\nhost=stub-host\nkernel=stub\nglibc=stub\n' > \"\$out/facts.txt\""
    printf '%s\n' "printf 'default via 10.0.0.1 dev eth0\n' > \"\$out/routes.txt\""
    printf '%s\n' "printf 'qdisc noqueue 0: dev lo root\n' > \"\$out/qdisc.txt\""
    printf '%s\n' "printf 'source=host-init-namespace\n/ / ext4 rw\n' > \"\$out/mounts.txt\""
    printf '%s\n' "printf 'deadbeef\n' > \"\$out/passwd.sha256\""
    printf '%s\n' "printf 'cafebabe\n' > \"\$out/group.sha256\""
    printf '%s\n' ': > "$out/listeners.txt"'
    printf '%s\n' ': > "$out/containers.txt"'
    printf '%s\n' ': > "$out/bpf-progs.txt"'
    printf '%s\n' ': > "$out/bpf-links.txt"'
    printf '%s\n' ': > "$out/bpf-pins.txt"'
    printf '%s\n' ': > "$out/iptables.txt"'
    printf '%s\n' ': > "$out/nft.txt"'
    printf '%s\n' ': > "$out/production-pids.txt"'
    printf '%s\n' "printf 'raw iptables\n' > \"\$out/iptables.raw.txt\""
    printf '%s\n' "printf 'raw nft\n' > \"\$out/nft.raw.txt\""
    printf '( cd "$out" && sha256sum %s > digests.txt )\n' "$producer_tokens"
  } > "$dir/evidence/host-snapshot.sh"
  chmod 0644 "$dir/evidence/host-snapshot.sh"
  # `capture_host` resolves the verifier next to SCRIPT_DIR, which the tests
  # point at this stub root; copy the real helper so the production code path is
  # exercised unchanged.
  cp -- "$HERE/uid_probe.py" "$dir/uid_probe.py"
}

copy_clean_capture() {
  local from="$1" to="$2"
  rm -rf -- "$to"; mkdir -p -- "$to"
  cp -a -- "$from/." "$to/"
}

capture_verify_only() {
  python3 "$HERE/uid_probe.py" host-capture-verify --dir "$1" --out /dev/null \
    >/dev/null 2>&1
}

write_producer_shaped_stub "$host_parent/stub"
capture_host_out="$host_parent/evidence/artifacts/host/before"
if ( SCRIPT_DIR="$host_parent/stub"; capture_host "$capture_host_out" ) >/dev/null 2>&1; then
  ok "capture_host accepts a clean producer-shaped host baseline"
else
  bad "capture_host accepts a clean producer-shaped host baseline"
fi
all_present=1
for f in "${HOST_CAPTURE_FILES[@]}" digests.txt; do
  [ -e "$capture_host_out/$f" ] || all_present=0
done
if [ "$all_present" -eq 1 ]; then
  ok "clean baseline contains all 15 expected entries"
else
  bad "clean baseline contains all 15 expected entries"
fi
if [ ! -s "$capture_host_out/bpf-pins.txt" ] && [ ! -s "$capture_host_out/production-pids.txt" ]; then
  ok "clean baseline keeps the legitimately empty observations empty"
else
  bad "clean baseline keeps the legitimately empty observations empty"
fi
python3 - "$capture_host_out" <<'PY'
import hashlib, sys
from pathlib import Path
root = Path(sys.argv[1])
empty = hashlib.sha256(b"").hexdigest()
lines = [l for l in (root / "digests.txt").read_text().splitlines() if l.strip()]
ok = len(lines) == 14
for line in lines:
    digest, name = line.split(None, 1)
    if name.strip() in ("bpf-pins.txt", "production-pids.txt", "bpf-links.txt",
                        "iptables.txt", "nft.txt"):
        ok = ok and digest == empty
sys.exit(0 if ok else 1)
PY
[ "$?" -eq 0 ] && ok "empty observations are hashed as the empty-file digest" \
  || bad "empty observations are hashed as the empty-file digest"
if [ -s "${capture_host_out%/}.capture.json" ]; then
  ok "capture_host writes a capture verification report"
else
  bad "capture_host writes a capture verification report"
fi
python3 - "${capture_host_out%/}.capture.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
ok = (d.get("ok") is True and d.get("manifest_entries") == 14
      and "bpf-pins.txt" in (d.get("empty_files") or [])
      and "listeners.txt" in (d.get("empty_files") or [])
      and d.get("content_files_verified", 0) == 6)
sys.exit(0 if ok else 1)
PY
[ "$?" -eq 0 ] && ok "capture verification reports semantic completeness, not non-emptiness" \
  || bad "capture verification reports semantic completeness, not non-emptiness"

# --- fail-closed mutations over the same real-shaped tree -------------------
mutate_fails() {
  local label="$1" mutate="$2" dir CAP
  CAP="$capture_host_out"
  dir="$host_parent/mut-$label"
  copy_clean_capture "$capture_host_out" "$dir/capture"
  ( eval "$mutate" ) >/dev/null 2>&1 || true
  if capture_verify_only "$dir/capture"; then
    bad "capture verification refuses: $label"
  else
    ok "capture verification refuses: $label"
  fi
}

mutate_fails "missing-file" 'rm -f "$dir/capture/bpf-progs.txt"'
mutate_fails "empty-required-facts" ': > "$dir/capture/facts.txt"'
mutate_fails "empty-required-qdisc" ': > "$dir/capture/qdisc.txt"'
mutate_fails "changed-empty" 'printf "x\n" > "$dir/capture/bpf-pins.txt"'
mutate_fails "missing-manifest" 'rm -f "$dir/capture/digests.txt"'
mutate_fails "short-manifest" 'head -n 13 "$CAP/digests.txt" > "$dir/capture/digests.txt"'
mutate_fails "duplicate-entry" 'head -n 13 "$CAP/digests.txt" > "$dir/capture/digests.txt"; head -n 1 "$CAP/digests.txt" >> "$dir/capture/digests.txt"'
mutate_fails "stray-entry" 'cp "$CAP/digests.txt" "$dir/capture/digests.txt"; printf "%064d  extra.txt\n" 0 >> "$dir/capture/digests.txt"'
mutate_fails "path-traversal" 'cp "$CAP/digests.txt" "$dir/capture/digests.txt"; printf "%064d  ../etc/passwd\n" 0 >> "$dir/capture/digests.txt"'
mutate_fails "wrong-digest" 'sed "1s/^[0-9a-f]*/0000000000000000000000000000000000000000000000000000000000000000/" "$CAP/digests.txt" > "$dir/capture/digests.txt"'
mutate_fails "unknown-file" ': > "$dir/capture/surprise.txt"'
mutate_fails "symlink-file" 'rm -f "$dir/capture/routes.txt"; ln -s /etc/hostname "$dir/capture/routes.txt"'
mutate_fails "symlink-manifest" 'rm -f "$dir/capture/digests.txt"; ln -s "$CAP/digests.txt" "$dir/capture/digests.txt"'

# A stub that exits 0 writing nothing must not pass.
mkdir -p "$host_parent/noop/evidence"
cat > "$host_parent/noop/evidence/host-snapshot.sh" <<'STUB'
#!/usr/bin/env bash
exit 0
STUB
chmod 0644 "$host_parent/noop/evidence/host-snapshot.sh"
cp -- "$HERE/uid_probe.py" "$host_parent/noop/uid_probe.py"
if ( SCRIPT_DIR="$host_parent/noop"; capture_host "$host_parent/evidence/artifacts/host/empty" ) \
     >/dev/null 2>&1; then
  bad "capture_host refuses an exit-0 capture with no files"
else
  ok "capture_host refuses an exit-0 capture with no files"
fi

# A stub that writes a hollow tree (files but no manifest) must not pass.
mkdir -p "$host_parent/hollow/evidence"
cat > "$host_parent/hollow/evidence/host-snapshot.sh" <<'STUB'
#!/usr/bin/env bash
if [ "${1:-}" != "capture" ]; then exit 2; fi
mkdir -p -- "$2" && printf 'x\n' > "$2/facts.txt"
exit 0
STUB
chmod 0644 "$host_parent/hollow/evidence/host-snapshot.sh"
cp -- "$HERE/uid_probe.py" "$host_parent/hollow/uid_probe.py"
if ( SCRIPT_DIR="$host_parent/hollow"; capture_host "$host_parent/evidence/artifacts/host/hollow" ) \
     >/dev/null 2>&1; then
  bad "capture_host refuses a hollow capture tree"
else
  ok "capture_host refuses a hollow capture tree"
fi

# The startup attestation refuses a missing baseline.
mkdir -p "$host_parent/missing/evidence/artifacts"
missing_out="$host_parent/missing/evidence/artifacts/startup-attestation.json"
if ( EVIDENCE_ROOT="$host_parent/missing/evidence"
     write_startup_attestation ) >/dev/null 2>&1; then
  bad "startup attestation refuses a missing host baseline"
else
  ok "startup attestation refuses a missing host baseline"
fi
if [ ! -e "$missing_out" ]; then
  ok "no startup attestation file is written without a baseline"
else
  bad "no startup attestation file is written without a baseline"
fi
startup_out="$host_parent/evidence/artifacts/startup-attestation.json"

# ... and writes a real, digest-bound attestation when the baseline exists.
if ( EVIDENCE_ROOT="$host_parent/evidence"; GIT_HEAD=""
     write_startup_attestation ) >/dev/null 2>&1; then
  ok "startup attestation is written with a verified baseline"
else
  bad "startup attestation is written with a verified baseline"
fi
python3 - "$startup_out" <<'PY'
import hashlib, json, sys
from pathlib import Path
attest = Path(sys.argv[1])
data = json.loads(attest.read_text(encoding="utf-8"))
root = attest.parent / "host" / "before"
digest = hashlib.sha256((root / "digests.txt").read_bytes()).hexdigest()
complete = hashlib.sha256((attest.parent / "host" / "before.capture.json").read_bytes()).hexdigest()
ok = (data.get("phase") == "startup"
      and data.get("host_before_digests_sha256") == digest
      and data.get("host_before_capture_complete") is True
      and data.get("host_before_capture_sha256") == complete
      and data.get("host_before_manifest_entries") == 14
      and data.get("host_before_host") == "stub-host"
      and "bpf-pins.txt" in (data.get("host_before_empty_files") or []))
sys.exit(0 if ok else 1)
PY
[ "$?" -eq 0 ] && ok "startup attestation binds the verified capture and its empties" \
  || bad "startup attestation binds the verified capture and its empties"

# ---------------------------------------------------------------------------
# start_fixture producer path: real argv, bounded readiness, no premature
# identity claim.  `start_in_netns` is stubbed (no netns, no uid drop); the
# fixture's ready document and the pid are produced by the stub.
# ---------------------------------------------------------------------------

fixture_case="$tmp/fixturecase"
mkdir -p "$fixture_case/lab/fixture" "$fixture_case/evidence/logs" \
  "$fixture_case/evidence/artifacts/proc"

fixture_case_run() {
  # $1 = "ok" | "wrong-ports" | "dead"
  local mode="$1"
  (
    LAB_ROOT="$fixture_case/lab"
    EVIDENCE_ROOT="$fixture_case/evidence"
    FIXTURE_TOOL="$fixture_case/lab/fixture/fixture.py"
    NS_SRV="stubns"; FIXTURE_PID=""
    : > "$fixture_case/argv.txt"
    : > "$fixture_case/identity.txt"
    start_in_netns() {
      local _ns="$1" pidfile="$2" _log="$3"
      shift 3
      printf '%s\n' "$@" > "$fixture_case/argv.txt"
      if [ "$mode" = "dead" ]; then
        printf '999999\n' > "$pidfile"
        STARTED_PID=999999
        return 0
      fi
      sleep 5 &
      local pid=$!
      printf '%s\n' "$pid" > "$pidfile"
      STARTED_PID="$pid"
      python3 - "$fixture_case/lab/fixture/ready" "$mode" <<'PY'
import json, sys
path, mode = sys.argv[1:]
if mode == "ok":
    data = {"tcp_port": 21080, "udp_port": 21090, "extra_udp_port": 21999}
else:
    data = {"tcp_port": 21081, "udp_port": 21090, "extra_udp_port": 21999}
json.dump(data, open(path, "w", encoding="utf-8"))
PY
      return 0
    }
    capture_proc_identity() { printf '%s\n' "$1" >> "$fixture_case/identity.txt"; }
    start_fixture >/dev/null 2>&1
  )
}

if fixture_case_run ok; then
  ok "start_fixture succeeds with a correct ready document"
else
  bad "start_fixture succeeds with a correct ready document"
fi
case " $(tr '\n' ' ' < "$fixture_case/argv.txt") " in
  *" drop-exec --uid 61006 --gid 61006 --groups 61000 --ready "*) \
    ok "start_fixture launches the fixture with the shared group" ;;
  *) bad "start_fixture launches the fixture with the shared group" ;;
esac
if grep -qx -- '--clear-groups' "$fixture_case/argv.txt"; then
  bad "start_fixture never combines --groups with --clear-groups"
else
  ok "start_fixture never combines --groups with --clear-groups"
fi
if grep -qx "fixture" "$fixture_case/identity.txt"; then
  ok "start_fixture records the fixture identity after readiness"
else
  bad "start_fixture records the fixture identity after readiness"
fi

if fixture_case_run wrong-ports; then
  bad "start_fixture rejects a ready document with the wrong ports"
else
  ok "start_fixture rejects a ready document with the wrong ports"
fi
if [ ! -s "$fixture_case/identity.txt" ]; then
  ok "start_fixture claims no identity when readiness is wrong"
else
  bad "start_fixture claims no identity when readiness is wrong"
fi

if fixture_case_run dead; then
  bad "start_fixture rejects a fixture that is not alive"
else
  ok "start_fixture rejects a fixture that is not alive"
fi

# The readiness wait is bounded (not an unbounded loop).
if grep -q 'wait_for_file "$LAB_ROOT/fixture/ready" 15' "$HERE/driver.sh"; then
  ok "fixture readiness wait is bounded"
else
  bad "fixture readiness wait is bounded"
fi

# ---------------------------------------------------------------------------
# The fixture *client* launch (C2, round 9).
#
# The client runs the same staged `$LAB_ROOT/fixture/fixture.py`, and `$LAB_ROOT`
# is `0750 root:61000`.  With no supplementary group, 61006 is neither the owner
# nor a member of group 61000, so it cannot traverse the lab root and the
# positive round trip never starts.  The server builder is already correct; this
# asserts the client's *actual* argv, which the `fixture-argv` test does not
# cover.  `ip` is stubbed, so nothing is created and no netns is entered.
# ---------------------------------------------------------------------------
client_argv_case="$tmp/fixture-client"
mkdir -p "$client_argv_case/lab/fixture" "$client_argv_case/lab/ready" \
         "$client_argv_case/evidence/logs"
: > "$client_argv_case/lab/fixture/fixture.py"
(
  LAB_ROOT="$client_argv_case/lab"
  EVIDENCE_ROOT="$client_argv_case/evidence"
  FIXTURE_TOOL="$client_argv_case/lab/fixture/fixture.py"
  EXEC_SHIM="$client_argv_case/lab/tools/uid_exec.py"
  NS_CLI="stubcli"
  TRANSPORT="tcp"
  ip() {
    local out="$client_argv_case/argv.txt"
    : > "$out"
    while [ "$#" -gt 0 ]; do printf '%s\n' "$1" >> "$out"; shift; done
    return 0
  }
  run_fixture_client in-scope "positive.jsonl" || true
)
client_line=" $(tr '\n' ' ' < "$client_argv_case/argv.txt") "
case "$client_line" in
  *" drop-exec --uid 61006 --gid 61006 --groups 61000 -- "*) \
    ok "run_fixture_client drops to 61006:61006 with the shared group" ;;
  *) bad "run_fixture_client drops to 61006:61006 with the shared group (got '$client_line')" ;;
esac
case "$client_line" in
  *" --groups  -- "*) \
    bad "run_fixture_client never launches the fixture without its shared group" ;;
  *) ok "run_fixture_client never launches the fixture without its shared group" ;;
esac
case "$client_line" in
  *"--clear-groups"*) bad "run_fixture_client never emits --clear-groups" ;;
  *) ok "run_fixture_client never emits --clear-groups" ;;
esac
case "$client_line" in
  *"$client_argv_case/lab/fixture/fixture.py client"*) \
    ok "run_fixture_client runs the staged fixture client" ;;
  *) bad "run_fixture_client runs the staged fixture client (got '$client_line')" ;;
esac
# The fixture's own private directory must stay 0700 61006:61006 in the layout.
case "$(lab_layout_spec_lines)" in
  *"fixture:61006:61006:0700"*) \
    ok "the fixture directory stays 0700 61006:61006 (no widening)" ;;
  *) bad "the fixture directory stays 0700 61006:61006 (no widening)" ;;
esac

# ---------------------------------------------------------------------------
# Preflight recording and verdict.
# ---------------------------------------------------------------------------

PREFLIGHT_FILE="$tmp/preflight.tsv"
preflight_record "unit_pass" PASS "ok" >/dev/null
preflight_record "unit_notrun" "NOT RUN" "missing" >/dev/null
expect_eq "$(preflight_verdict "$PREFLIGHT_FILE")" "incomplete" \
  "NOT RUN makes the preflight incomplete"
printf 'unit_fail\tFAIL\tbad\n' >> "$PREFLIGHT_FILE"
expect_eq "$(preflight_verdict "$PREFLIGHT_FILE")" "fail" \
  "FAIL makes the preflight fail"

# ---------------------------------------------------------------------------
# PID identity (self, no signal).
# ---------------------------------------------------------------------------

start="$(identity_proc_starttime $$)"
expect_eq "$([ -n "$start" ] && echo yes || echo no)" "yes" "own start time read"
expect_status 0 "own pid is alive with its start time" identity_pid_alive $$ "$start"
expect_status 1 "own pid with a different start time is not alive" \
  identity_pid_alive $$ "$((start + 1))"
expect_status 0 "own pid matches its executable" \
  identity_pid_matches $$ "$start" "$(identity_proc_exe $$)"

# ---------------------------------------------------------------------------
# Evidence writers.
# ---------------------------------------------------------------------------

EVIDENCE_ROOT="$tmp/evidence"
LAB_ROOT="/run/hydra-guard-uid-aaaaaaaa"
TOKEN="aaaaaaaa"
mkdir -p "$EVIDENCE_ROOT/artifacts" "$EVIDENCE_ROOT/artifacts/host/before" \
  "$EVIDENCE_ROOT/artifacts/host/after"
printf 'b\n' > "$EVIDENCE_ROOT/artifacts/host/before/digests.txt"
printf 'a\n' > "$EVIDENCE_ROOT/artifacts/host/after/digests.txt"
printf 'collected=b\nhost=stub-host\n' > "$EVIDENCE_ROOT/artifacts/host/before/facts.txt"
printf 'collected=a\nhost=stub-host\n' > "$EVIDENCE_ROOT/artifacts/host/after/facts.txt"
printf '%s\n' '{"ok":true,"manifest_entries":14,"empty_files":["bpf-pins.txt"],"content_files_verified":9}' \
  > "$EVIDENCE_ROOT/artifacts/host/before.capture.json"
printf '%s\n' '{"ok":true,"manifest_entries":14,"empty_files":["bpf-pins.txt"],"content_files_verified":9}' \
  > "$EVIDENCE_ROOT/artifacts/host/after.capture.json"
write_lab_state true true 0 true true true true true true
python3 - "$EVIDENCE_ROOT/artifacts/lab-state.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
ok = (data["removed"] is True and data["marker_removed"] is True
      and data["live_refs"] == 0 and data["netns_removed"] is True
      and data["mount_preexisting_intact"] is True
      and data["exec_stage_removed"] is True
      and data["exec_client_removed"] is True)
sys.exit(0 if ok else 1)
PY
[ "$?" -eq 0 ] && ok "lab state records measured cleanup" || bad "lab state records measured cleanup"
write_host_attestation "$EVIDENCE_ROOT/artifacts/host/attestation.json" \
  "$LAB_ROOT" "$EVIDENCE_ROOT"
python3 - "$EVIDENCE_ROOT/artifacts/host/attestation.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
ok = (data["phase"] == "post-cleanup" and data["lab_root"] == "/run/hydra-guard-uid-aaaaaaaa"
      and isinstance(data["before_digests_sha256"], str)
      and isinstance(data["after_digests_sha256"], str)
      and data["before_digests_sha256"] != data["after_digests_sha256"]
      and data["before_capture_complete"] is True
      and data["after_capture_complete"] is True
      and data["before_manifest_entries"] == 14
      and data["after_manifest_entries"] == 14
      and "bpf-pins.txt" in (data["before_empty_files"] or [])
      and data["before_host"] == "stub-host")
sys.exit(0 if ok else 1)
PY
[ "$?" -eq 0 ] && ok "host attestation binds the before/after digests" \
  || bad "host attestation binds the before/after digests"

# ---------------------------------------------------------------------------
# Real driver --dry-run (approved artifacts, no root, creates nothing).
# ---------------------------------------------------------------------------

ARTIFACT="$HOME/.guard-build/artifact/udp-epoch-20261205"
GUARD="$ARTIFACT/bin/hydra-guard"
CORE="$ARTIFACT/bin/hydra-core"
CONFIG="$ARTIFACT/config/guard.example.toml"
HELPER="$HOME/.guard-build/artifact/capture-fixes-20261205/guard-load-only/guard-load-only-v4-6c1d94da3b30"
if [ -f "$GUARD" ] && [ -f "$CORE" ] && [ -f "$CONFIG" ] && [ -f "$HELPER" ]; then
  DRY_LAB="/run/hydra-guard-uid-shelltest"
  DRY_EVIDENCE="/root/hydra-guard-uid-evidence-shelltest"
  out="$(bash "$HERE/driver.sh" --dry-run --phase distinct-uid --transport tcp \
    --guard-bin "$GUARD" --core-bin "$CORE" --config-example "$CONFIG" \
    --load-helper "$HELPER" --approved-scope /root/does-not-exist.scope \
    --lab-root "$DRY_LAB" --evidence-root "$DRY_EVIDENCE" 2>&1)"
  rc=$?
  expect_eq "$rc" "0" "driver --dry-run exits 0"
  case "$out" in
    *"guard=61001/61000"*) ok "dry run prints the numeric uid layout" ;;
    *) bad "dry run prints the numeric uid layout" ;;
  esac
  case "$out" in
    *"CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON"*) \
      ok "dry run states the exact Guard capability scope" ;;
    *) bad "dry run states the exact Guard capability scope" ;;
  esac
  case "$out" in
    *"/opt/hydra-guard-uid-bin-"*) ok "dry run names the /opt exec stage" ;;
    *) bad "dry run names the /opt exec stage" ;;
  esac
  case "$out" in
    *"/opt/hydra-guard-uid-client-61003-"*) ok "dry run names the 61003 client exec root" ;;
    *) bad "dry run names the 61003 client exec root" ;;
  esac
  case "$out" in
    *"noexec is fine"*) ok "dry run says /run stays data-only under noexec" ;;
    *) bad "dry run says /run stays data-only under noexec" ;;
  esac
  [ ! -e "$DRY_LAB" ] && ok "dry run created no lab" || bad "dry run created no lab"
  [ ! -e "$DRY_EVIDENCE" ] && ok "dry run created no evidence" || bad "dry run created no evidence"
else
  printf 'skip driver --dry-run (approved artifacts not staged on this host)\n'
fi

# ---------------------------------------------------------------------------
# OPT-IN, ROOT-ONLY: the real /opt exec-stage sequence (I3, round 9).
#
# Team2 run 6 failed inside `exec_stage_preflight_check` on a real host while
# every unit test passed, because the sequence was stubbed.  This block drives
# the **real** function with the **real** `uid_exec.py` on the real `/opt`
# prefix, and judges the row with the real `uid_probe.exec_stage_verdict`.
#
# It is skipped by default and never runs in CI:
#   * requires HYDRA_GUARD_IDENTITY_E2E=1 (explicit operator opt-in), and
#   * requires euid 0, and
#   * refuses to run when CI is set.
# It creates only the two marked /opt probe roots (removed again), a temporary
# evidence directory, and it never launches Guard/Core, binds a socket, changes a
# mount or creates an account.  Skipping is not a pass: the row is simply not
# claimed.
# ---------------------------------------------------------------------------
e2e_skip_reason=""
if [ "${HYDRA_GUARD_IDENTITY_E2E:-}" != "1" ]; then
  e2e_skip_reason="HYDRA_GUARD_IDENTITY_E2E is not 1 (opt-in required)"
elif [ -n "${CI:-}" ]; then
  e2e_skip_reason="CI is set; the privileged /opt sequence never runs in CI"
elif [ "$(id -u)" != "0" ]; then
  e2e_skip_reason="not root (the /opt exec probe needs euid 0)"
elif [ ! -d /opt ] || [ -L /opt ]; then
  e2e_skip_reason="/opt is missing or a symlink"
fi

if [ -n "$e2e_skip_reason" ]; then
  printf 'skip opt-in /opt exec-stage end-to-end (%s)\n' "$e2e_skip_reason"
else
  e2e_token="e2e$(printf '%s' "$$" | cut -c1-5)"
  e2e_root="$tmp/e2e"
  mkdir -p "$e2e_root/evidence/artifacts/identity" "$e2e_root/shim"
  install -m 0600 -o 0 -g 0 -- "$HERE/uid_exec.py" "$e2e_root/shim/uid_exec.py"
  (
    TOKEN="$e2e_token"
    EVIDENCE_ROOT="$e2e_root/evidence"
    EXEC_STAGE_ROOT="/opt/hydra-guard-uid-bin-$e2e_token"
    EXEC_CLIENT_ROOT="/opt/hydra-guard-uid-client-61003-$e2e_token"
    EXEC_SHIM="$e2e_root/shim/uid_exec.py"
    IDENTITY_OPT_ROOT="/opt"
    IDENTITY_TRUSTED_HELPER="/usr/bin/true"
    PREFLIGHT_FILE="$e2e_root/rows.tsv"
    PREFLIGHT_RECORDED=()
    : > "$PREFLIGHT_FILE"
    exec_stage_preflight_check
  ) > "$e2e_root/log.txt" 2>&1
  e2e_rc=$?
  e2e_row="$(awk -F'\t' '$1=="exec_stage_permitted"{printf "%s", $2}' \
    "$e2e_root/rows.tsv" 2>/dev/null || true)"
  if [ "$e2e_rc" -eq 0 ] && [ "$e2e_row" = "PASS" ]; then
    ok "opt-in: the real /opt exec-stage sequence records exec_stage_permitted PASS"
  else
    bad "opt-in: the real /opt exec-stage sequence records exec_stage_permitted PASS (rc=$e2e_rc row='$e2e_row'; see $e2e_root/log.txt)"
  fi
  # The per-role records are the evidence the verdict consumed: the uid-0 row is
  # recorded (not stripped), every other row is capless, and 61003 is denied on
  # main with a permission errno.
  python3 - "$e2e_root/evidence/artifacts/identity/exec-stage.json" <<'E2E'
import json
import sys

try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception as error:
    print(f"cannot read the verdict: {error}")
    sys.exit(1)
rows = {(row.get("role"), row.get("stage")): row for row in data.get("roles", [])}
root = rows.get(("root", "main"), {})
rec = root.get("pre_exec") or {}
caps = rec.get("caps_int") or {}
problems = []
if rec.get("verified") is not True:
    problems.append("the root record is not verified")
if caps.get("CapBnd") != 0:
    problems.append(f"root CapBnd={caps.get('CapBnd')!r} is not empty")
if caps.get("CapAmb") != 0:
    problems.append(f"root CapAmb={caps.get('CapAmb')!r} is not empty")
denied = rows.get(("wrong-uid", "main"), {})
drec = denied.get("pre_exec") or {}
if denied.get("rc") != 126:
    problems.append(f"61003/main rc={denied.get('rc')!r} is not a denial")
if drec.get("exec_errno") not in (13, 1):
    problems.append(f"61003/main errno={drec.get('exec_errno')!r} is not EACCES/EPERM")
for key in (("core", "main"), ("guard", "main"), ("wrong-uid", "client")):
    row = rows.get(key) or {}
    rc = row.get("pre_exec") or {}
    for vector in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        if (rc.get("caps_int") or {}).get(vector) != 0:
            problems.append(f"{key[0]}/{key[1]} {vector} is not empty")
if problems:
    print("; ".join(problems))
    sys.exit(1)
sys.exit(0)
E2E
  if [ "$?" -eq 0 ]; then
    ok "opt-in: the real per-role records match the reviewed contract"
  else
    bad "opt-in: the real per-role records match the reviewed contract"
  fi
  # The two /opt probe roots must be gone again.
  if [ -e "/opt/hydra-guard-uid-bin-$e2e_token" ] || \
     [ -e "/opt/hydra-guard-uid-client-61003-$e2e_token" ]; then
    bad "opt-in: the /opt probe roots were removed"
  else
    ok "opt-in: the /opt probe roots were removed"
  fi
fi

if [ "$FAILS" -eq 0 ]; then
  printf '\nall shell checks passed\n'
  exit 0
fi
printf '\n%s shell checks failed\n' "$FAILS"
exit 1
#!/usr/bin/env bash
# Shared safety and evidence helpers for the distinct-UID Guard lab.
#
# Sourced by driver.sh; never executed alone.  This file deliberately does not
# source tests/operator/guard-team1/lib.sh: that file's readonly Team1 host
# constants cannot be repointed to Team2.  The Team1 fixture, bootstrap and
# object-extract helpers are reused read-only by path, not by sourcing.
#
# shellcheck shell=bash

SCRIPT_DIR="${SCRIPT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)}"

readonly IDENTITY_TEAM2_ADDRESS="10.58.57.3"
readonly IDENTITY_TEAM2_VMID="722"
readonly IDENTITY_SCOPE="guard-identity"
readonly IDENTITY_LAB_PREFIX="/run/hydra-guard-uid-"
readonly IDENTITY_EVIDENCE_PREFIX="/root/hydra-guard-uid-evidence-"
readonly IDENTITY_MARKER_NAME=".hydra-guard-uid-lab"
readonly IDENTITY_MARKER_VALUE="hydra-guard-uid"
readonly IDENTITY_MOUNTNS_ENV="_HYDRA_GUARD_IDENTITY_PRIVATE_MNTNS"
readonly IDENTITY_LAB_PATTERN='^/run/hydra-guard-uid-[a-z0-9]{8,32}$'
readonly IDENTITY_EVIDENCE_PATTERN='^/root/hydra-guard-uid-evidence-[a-z0-9]{8,32}$'

# Team2 mounts /run noexec.  The private data/socket/evidence/control tree stays
# under /run (and /root), but the reviewed binaries are executed from a separate
# strict, root-owned prefix on an already-exec filesystem.  The prefix is fixed
# and canonical: no caller-supplied exec root argument exists and there is no
# generic "run an untrusted root binary" API.  The 61003 peer is not in the shared group,
# so it cannot even traverse the main 0750 stage; it gets its own 0750 exec root
# that is root-owned with group 61003.  61003 is never added to group 61000 just
# to execute: it reaches the client copy through its own primary gid.
readonly IDENTITY_EXEC_PREFIX="/opt/hydra-guard-uid-bin-"
readonly IDENTITY_EXEC_CLIENT_PREFIX="/opt/hydra-guard-uid-client-61003-"
readonly IDENTITY_EXEC_MARKER_NAME=".hydra-guard-uid-exec"
readonly IDENTITY_EXEC_MARKER_VALUE="hydra-guard-uid-exec"
readonly IDENTITY_EXEC_PATTERN='^/opt/hydra-guard-uid-bin-[a-z0-9]{8,32}$'
readonly IDENTITY_EXEC_CLIENT_PATTERN='^/opt/hydra-guard-uid-client-61003-[a-z0-9]{8,32}$'
readonly IDENTITY_OPT_ROOT="/opt"
readonly IDENTITY_TRUSTED_HELPER="/usr/bin/true"
readonly EXEC_STAGE_TIMEOUT_SECONDS=2

# Numeric lab identities.  No passwd/group entry is created or modified.
readonly GUARD_UID=61001
readonly GUARD_GID=61000
readonly SHARED_GID=61000
readonly CORE_UID=61002
readonly CORE_GID=61002
readonly WRONG_UID=61003
readonly WRONG_GID=61003
readonly WRONG_GROUP_UID=61004
readonly WRONG_GROUP_GID=61004
readonly UNTRUSTED_UID=61005
readonly UNTRUSTED_GID=61005
readonly FIXTURE_UID=61006
readonly FIXTURE_GID=61006

readonly TCP_PORT=21080
readonly UDP_PORT=21090
readonly OUT_OF_SCOPE_PORT=21999
readonly DEFAULT_SUBNET="10.213.76"

# Reviewed TEST pins.  These are also enforced by verify_uid.py; duplication is
# deliberate so the shell refuses a wrong artifact before it creates a lab.
readonly APPROVED_GUARD_SHA="6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd"
readonly APPROVED_CORE_SHA="89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd"
readonly APPROVED_OBJECT_SHA="013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410"
readonly APPROVED_CONFIG_SHA="705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33"
readonly APPROVED_PROBE_SHA="6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2"

say() { printf '%s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*" >&2; }
die() { printf 'REFUSED: %s\n' "$*" >&2; exit 2; }
now_utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }

require_cmd() {
  local name="$1"
  command -v "$name" >/dev/null 2>&1 || die "required command missing: $name"
}

require_root() {
  [ "$(id -u)" = "0" ] || die "this runtime phase must run as root"
}

sha256_of() { sha256sum -- "$1" | cut -d' ' -f1; }

# ---------------------------------------------------------------------------
# Pure decisions (unit-tested without root, a lab or a process).
# ---------------------------------------------------------------------------

identity_lab_root_decision() {
  local path="$1" exists="$2" symlink="$3" marker_ok="$4"
  if ! printf '%s\n' "$path" | grep -Eq "$IDENTITY_LAB_PATTERN"; then
    printf 'outside\n'
    return 0
  fi
  if [ "$symlink" = "1" ]; then
    printf 'symlink\n'
    return 0
  fi
  if [ "$exists" = "1" ] && [ "$marker_ok" != "1" ]; then
    printf 'unmarked\n'
    return 0
  fi
  if [ "$exists" = "1" ]; then
    printf 'existing-owned\n'
    return 0
  fi
  printf 'ok\n'
}

identity_evidence_root_decision() {
  local path="$1" exists="$2" symlink="$3"
  if ! printf '%s\n' "$path" | grep -Eq "$IDENTITY_EVIDENCE_PATTERN"; then
    printf 'outside\n'
    return 0
  fi
  if [ "$symlink" = "1" ]; then
    printf 'symlink\n'
    return 0
  fi
  if [ "$exists" = "1" ]; then
    printf 'exists\n'
    return 0
  fi
  printf 'ok\n'
}

identity_lab_mode_ok() {
  local uid="$1" gid="$2" mode="$3"
  [ "$uid" = "0" ] && [ "$gid" = "$SHARED_GID" ] && [ "$mode" = "750" ]
}

identity_run_mode_ok() {
  local uid="$1" gid="$2" mode="$3"
  [ "$uid" = "$GUARD_UID" ] && [ "$gid" = "$SHARED_GID" ] && [ "$mode" = "750" ]
}

identity_private_mode_ok() {
  local uid="$1" gid="$2" mode="$3" want_uid="$4" want_gid="$5"
  [ "$uid" = "$want_uid" ] && [ "$gid" = "$want_gid" ] && [ "$mode" = "700" ]
}

identity_socket_mode_ok() {
  local uid="$1" gid="$2" mode="$3"
  [ "$uid" = "$GUARD_UID" ] && [ "$gid" = "$SHARED_GID" ] && [ "$mode" = "660" ]
}

identity_uid_is_nonroot() { [ "$1" != "0" ]; }

# --- Exec-stage decisions (round 7) ----------------------------------------
# The stage root is data-free: it holds only the reviewed binaries (and, during
# preflight, a copy of the trusted OS helper).  Its owner/group/mode are fixed
# by the reviewed tables below; a caller cannot choose them.
identity_exec_root_decision() {
  local path="$1" exists="$2" symlink="$3" marker_ok="$4"
  if ! printf '%s\n' "$path" | grep -Eq "$IDENTITY_EXEC_PATTERN"; then
    printf 'outside\n'
    return 0
  fi
  if [ "$symlink" = "1" ]; then
    printf 'symlink\n'
    return 0
  fi
  if [ "$exists" = "1" ] && [ "$marker_ok" != "1" ]; then
    printf 'unmarked\n'
    return 0
  fi
  if [ "$exists" = "1" ]; then
    printf 'existing-owned\n'
    return 0
  fi
  printf 'ok\n'
}

identity_exec_client_root_decision() {
  local path="$1" exists="$2" symlink="$3" marker_ok="$4"
  if ! printf '%s\n' "$path" | grep -Eq "$IDENTITY_EXEC_CLIENT_PATTERN"; then
    printf 'outside\n'
    return 0
  fi
  if [ "$symlink" = "1" ]; then
    printf 'symlink\n'
    return 0
  fi
  if [ "$exists" = "1" ] && [ "$marker_ok" != "1" ]; then
    printf 'unmarked\n'
    return 0
  fi
  if [ "$exists" = "1" ]; then
    printf 'existing-owned\n'
    return 0
  fi
  printf 'ok\n'
}

# The stage directory and every staged executable are exactly 0750 with the
# reviewed owner/group.  No world bit, no group write, no setuid.
identity_exec_mode_ok() {
  local uid="$1" gid="$2" mode="$3" want_uid="$4" want_gid="$5"
  [ "$uid" = "$want_uid" ] && [ "$gid" = "$want_gid" ] && [ "$mode" = "750" ]
}

# Read the actual owner/group/mode of one already-created stage path and judge
# it against the reviewed table.  Creation and audit therefore use the same
# constants, and a later chmod/chown cannot silently weaken the stage.
exec_stage_owner_ok() {
  local path="$1" want_uid="$2" want_gid="$3" meta uid gid mode
  [ -e "$path" ] && [ ! -L "$path" ] || return 1
  meta="$(stat -c '%u %g %a' -- "$path" 2>/dev/null)" || return 1
  read -r uid gid mode <<<"$meta"
  identity_exec_mode_ok "$uid" "$gid" "$mode" "$want_uid" "$want_gid"
}

# The parent (/opt) must be a real, root-owned directory that is neither
# group- nor world-writable, and its resolved path must be itself (no symlink
# ancestor).  A writable or foreign parent would let another principal replace
# the staged binary between the hash check and execve.
opt_parent_decision() {
  local exists="$1" symlink="$2" isdir="$3" uid="$4" mode="$5" real="$6" path="$7"
  if [ "$exists" != "1" ]; then printf 'missing\n'; return 0; fi
  if [ "$symlink" = "1" ]; then printf 'symlink\n'; return 0; fi
  if [ "$isdir" != "1" ]; then printf 'notdir\n'; return 0; fi
  case "$uid" in ''|*[!0-9]*) printf 'unknown\n'; return 0 ;; esac
  case "$mode" in ''|*[!0-7]*) printf 'unknown\n'; return 0 ;; esac
  [ "$uid" = "0" ] || { printf 'notroot\n'; return 0; }
  [ "$real" = "$path" ] || { printf 'symlink-ancestor\n'; return 0; }
  if [ "$((8#$mode & 8#022))" -ne 0 ]; then printf 'writable\n'; return 0; fi
  printf 'ok\n'
}

# The reviewed role matrix for the exec probe.  `main` is the 0750 root:61000
# stage; `client` is the 0750 root-61003 stage.  61003 has no shared group, so
# it must be denied on `main` and allowed only on its own copy.
exec_stage_expectation() {
  local role="$1" stage="$2"
  case "$stage:$role" in
    main:root|main:guard|main:core|client:wrong-uid) printf 'allowed\n' ;;
    main:wrong-uid) printf 'denied\n' ;;
    *) printf 'invalid\n' ;;
  esac
}

# The executed file must be the reviewed bytes, not merely a file at the
# reviewed path.  A mismatch is refused before any execve.
exec_stage_pin_ok() {
  local path="$1" want="$2" actual
  [ -n "$path" ] && [ -f "$path" ] || return 1
  [ -n "$want" ] || return 1
  actual="$(sha256_of "$path")"
  [ "$actual" = "$want" ]
}

exec_stage_role_ids() {
  case "$1" in
    root) printf '0:0:\n' ;;
    guard) printf '%s:%s:\n' "$GUARD_UID" "$GUARD_GID" ;;
    core) printf '%s:%s:%s\n' "$CORE_UID" "$CORE_GID" "$SHARED_GID" ;;
    wrong-uid) printf '%s:%s:\n' "$WRONG_UID" "$WRONG_GID" ;;
    *) return 1 ;;
  esac
}

# One bounded child per role.  The child is the reviewed `uid_exec.py drop-exec`
# shim: it runs as root, empties the capability bounding set, clears the ambient
# set and only then drops groups/gid/uid.  The kernel clears the permitted and
# effective sets on that uid transition, so the `execve` of the staged helper is
# decided with no capability at all, and the shim re-reads its own
# /proc/self/status and refuses to exec unless every vector is zero.
#
# The previous shape (`setpriv --bounding-set=-all --inh-caps=-all
# --ambient-caps=-all --nnp`) could not prove that: setpriv keeps the permitted
# set alive across the uid change and restores the effective set it captured
# while root, so Team2 run 6 measured uid 61003 executing a `0700 root:root`
# file with rc=0.  Dropping bounding/inheritable/ambient is therefore not enough.
#
# The probe binary is the already staged trusted helper copy; this function
# never chooses a path.
#
# The reviewed uid-0 root peer is the ONLY launch allowed to ask the shim for
# `--allow-uid-zero`.
#
# uid 0 cannot be stripped by the kernel, so `uid_exec.py` refuses a uid-0 drop
# unless the caller declares it to be the reviewed root peer (round-9 hardening).
# That opt-in exists so the shim cannot be repurposed as a general "exec as root
# with an empty bounding/ambient set" primitive, and it must be granted by a
# reviewed-role predicate -- never by a caller-supplied override, and never
# blanket-applied to every row.
#
# The predicate is deliberately narrow: the reviewed uid-0 role *name* AND uid
# exactly 0.  It mirrors `uid_probe.pre_exec_problems`' root-role rule, so the
# builder and the verdict agree.  Consequences, all intended:
#   * `root`/0 and `probe-root`/0 qualify (the preflight stage row and the case
#     negative peer);
#   * `root`/61003 does NOT qualify (a spoofed label cannot buy the flag);
#   * `guard`/0 does NOT qualify (a non-root role cannot buy it by passing 0).
readonly -a REVIEWED_UID_ZERO_ROLES=("root" "probe-root")

reviewed_uid_zero_peer() {
  local role="${1:-}" uid="${2:-}" candidate
  [ "$uid" = "0" ] || return 1
  for candidate in "${REVIEWED_UID_ZERO_ROLES[@]}"; do
    [ "$role" = "$candidate" ] && return 0
  done
  return 1
}

# Build the shim argv for one reviewed exec-stage row.
#
# `role` is required: the `--allow-uid-zero` decision is role-derived, so a
# caller that does not name the reviewed role cannot obtain the flag.
exec_stage_argv() {
  local role="$1" uid="$2" gid="$3" groups="$4" binary="$5" record="${6:-}"
  [ -n "${EXEC_SHIM:-}" ] || return 1
  [ -n "${role:-}" ] || return 1
  local -a argv=(python3 "$EXEC_SHIM" drop-exec
    --uid "$uid" --gid "$gid" --groups "$groups")
  # Round 10: the uid-0 root row must declare itself, or the shim refuses by
  # design (rc=125, no record) and the row can never verify.  Team2 run 7
  # measured exactly that.  Non-root rows must NOT receive the flag.
  if reviewed_uid_zero_peer "$role" "$uid"; then
    argv+=(--allow-uid-zero)
  fi
  [ -n "$record" ] && argv+=(--record "$record")
  argv+=(-- "$binary")
  printf '%s\0' "${argv[@]}"
}

# Production runner: writes the measured return code and the shim's pre-exec
# capability record as JSON and returns 0.  A denied exec is data (rc 126), not
# a runner failure, so the gate can judge the whole matrix instead of aborting
# on the first expected denial.
exec_stage_runner() {
  local role="$1" uid="$2" gid="$3" groups="$4" binary="$5" out="$6"
  local -a argv=()
  local record="${out%.json}-exec.json"
  rm -f -- "$record"
  mapfile -d '' -t argv < <(exec_stage_argv "$role" "$uid" "$gid" "$groups" "$binary" "$record")
  [ "${#argv[@]}" -gt 0 ] || return 2
  rm -f -- "$out"
  timeout --kill-after=1s "${EXEC_STAGE_TIMEOUT_SECONDS}s" \
    "${argv[@]}" >"${out%.json}.stdout" 2>"${out%.json}.stderr"
  local rc=$?
  python3 - "$out" "$record" "$uid" "$gid" "$groups" "$rc" <<'PY'
import json
import sys

out, record_path, uid, gid, groups, rc = sys.argv[1:]
try:
    pre_exec = json.load(open(record_path, encoding="utf-8"))
except Exception:
    # A missing record is not a pass: the verdict requires the measured
    # pre-exec state for every role.
    pre_exec = None
row = {
    "rc": int(rc),
    "uid": int(uid),
    "gid": int(gid),
    "groups": [int(group) for group in groups.split(",") if group],
    "pre_exec": pre_exec,
}
with open(out, "w", encoding="utf-8") as handle:
    json.dump(row, handle, sort_keys=True, indent=2)
    handle.write("\n")
PY
  return 0
}

# Run one reviewed role row through the supplied runner and append the merged
# row (role/stage/expected plus the runner's measurement) to "$out.rows".
exec_stage_row() {
  local role="$1" stage="$2" uid="$3" gid="$4" groups="$5" binary="$6"
  local runner="$7" out="$8" expected tmp
  expected="$(exec_stage_expectation "$role" "$stage")"
  tmp="${out%.json}-$role-$stage.json"
  if ! "$runner" "$role" "$uid" "$gid" "$groups" "$binary" "$tmp"; then
    printf '{"role":"%s","stage":"%s","expected":"%s","uid":%s,"gid":%s,"rc":null,"pre_exec":null,"error":"runner"}\n' \
      "$role" "$stage" "$expected" "$uid" "$gid"
    return 0
  fi
  python3 - "$tmp" "$role" "$stage" "$expected" "$uid" "$gid" <<'PY'
import json
import sys

path, role, stage, expected, uid, gid = sys.argv[1:]
try:
    row = json.load(open(path, encoding="utf-8"))
except Exception:
    row = {}
if not isinstance(row, dict):
    row = {}
row.update({"role": role, "stage": stage, "expected": expected,
            "uid": int(uid), "gid": int(gid)})
print(json.dumps(row, sort_keys=True))
PY
}

# Run the five reviewed role checks against an already-created stage pair.
# Writes a JSON array of measured rows; the caller adds mount/helper/cleanup and
# asks uid_probe.exec_stage_verdict for the decision.  No mount change, no
# socket, no Guard/Core runtime: only the supplied fixed helper copy is exec'd.
exec_stage_run_probe() {
  local exec_root="$1" client_root="$2" runner="$3" out="$4"
  local role stage ids uid gid groups binary
  : > "$out.rows"
  for role in root guard core wrong-uid; do
    stage="main"
    [ "$(exec_stage_expectation "$role" "$stage")" = "invalid" ] && continue
    ids="$(exec_stage_role_ids "$role")" || continue
    IFS=: read -r uid gid groups <<<"$ids"
    binary="$exec_root/exec-probe"
    exec_stage_row "$role" "$stage" "$uid" "$gid" "$groups" "$binary" \
      "$runner" "$out" >> "$out.rows"
  done

  # The client copy is the only exec path 61003 may use.
  ids="$(exec_stage_role_ids wrong-uid)"
  IFS=: read -r uid gid groups <<<"$ids"
  exec_stage_row wrong-uid client "$uid" "$gid" "$groups" \
    "$client_root/exec-probe" "$runner" "$out" >> "$out.rows"

  python3 - "$out.rows" "$out" <<'PY'
import json, sys
rows = []
with open(sys.argv[1], encoding="utf-8") as handle:
    for line in handle:
        line = line.strip()
        if line:
            rows.append(json.loads(line))
with open(sys.argv[2], "w", encoding="utf-8") as handle:
    json.dump({"roles": rows}, handle, sort_keys=True, indent=2)
    handle.write("\n")
PY
}

identity_scope_file_permissions_ok() {
  local mode="$1" uid="$2"
  [ "$uid" = "0" ] || return 1
  case "$mode" in
    600|400) return 0 ;;
    *) return 1 ;;
  esac
}

identity_check_confirm() {
  [ "${HYDRA_GUARD_IDENTITY_CONFIRM:-}" = "yes" ] || \
    die "set HYDRA_GUARD_IDENTITY_CONFIRM=yes only on the authorized Team2 VM"
}

identity_approved_scope_check() {
  local file="$1" meta uid mode
  [ -n "$file" ] || die "approved scope path is empty"
  case "$file" in
    /root/*) ;;
    *) die "approved scope file must live under /root (got $file)" ;;
  esac
  [ -e "$file" ] || die "approved scope file missing: $file"
  [ ! -L "$file" ] || die "approved scope file must not be a symlink: $file"
  [ -f "$file" ] || die "approved scope must be a regular file: $file"
  meta="$(stat -c '%u %a' -- "$file" 2>/dev/null)" || die "cannot stat $file"
  uid="${meta%% *}"
  mode="${meta##* }"
  identity_scope_file_permissions_ok "$mode" "$uid" || \
    die "approved scope must be a private root-owned file (0400/0600); got mode=$mode uid=$uid"
  grep -Fxq "scope=$IDENTITY_SCOPE" "$file" || \
    die "approved scope must declare scope=guard-identity"
  grep -Fxq "address=$IDENTITY_TEAM2_ADDRESS" "$file" || \
    die "approved scope must declare address=$IDENTITY_TEAM2_ADDRESS"
  grep -Fxq "vmid=$IDENTITY_TEAM2_VMID" "$file" || \
    die "approved scope must declare vmid=$IDENTITY_TEAM2_VMID"
  grep -Fxq "authorized=yes" "$file" || die "approved scope must declare authorized=yes"
  grep -Eq '^operator=[^[:space:]].*$' "$file" || die "approved scope must name the operator"
}

identity_proc_starttime() {
  # `/proc/<pid>/stat` field 2 (`comm`) may contain spaces and parentheses.
  # Strip through the LAST `)` first, then starttime is field 20 of the
  # remainder (field 22 overall).  A missing/garbled line returns nothing.
  local raw rest
  raw="$(cat "/proc/$1/stat" 2>/dev/null)" || return 1
  rest="${raw##*)}"
  [ -n "$rest" ] || return 1
  printf '%s\n' "$rest" | awk '{print $20}'
}

identity_proc_exe() { readlink -f "/proc/$1/exe" 2>/dev/null || true; }
identity_proc_netns() { readlink "/proc/$1/ns/net" 2>/dev/null || true; }

identity_pid_alive() {
  local pid="$1" start="$2"
  [ -n "$pid" ] && [ -d "/proc/$pid" ] || return 1
  [ "$(identity_proc_starttime "$pid")" = "$start" ]
}

identity_pid_matches() {
  local pid="$1" start="$2" exe="$3"
  identity_pid_alive "$pid" "$start" || return 1
  [ "$(identity_proc_exe "$pid")" = "$exe" ]
}

# ---------------------------------------------------------------------------
# Result recording (preflight only; the case contract is written by verify_uid).
# ---------------------------------------------------------------------------

preflight_record() {
  local gate="$1" result="$2" reason="${3:-}"
  [ -n "${PREFLIGHT_FILE:-}" ] && printf '%s\t%s\t%s\n' "$gate" "$result" "$reason" >> "$PREFLIGHT_FILE"
  case "$result" in
    PASS) say "  PASS     $gate${reason:+ ($reason)}" ;;
    FAIL) say "  FAIL     $gate${reason:+ ($reason)}" ;;
    "NOT RUN") say "  NOT RUN  $gate${reason:+ ($reason)}" ;;
    *) say "  $result  $gate${reason:+ ($reason)}" ;;
  esac
}

preflight_verdict() {
  local file="$1"
  [ -s "$file" ] || { printf 'incomplete\n'; return 0; }
  if awk -F'\t' '$2=="FAIL"{f=1} END{exit !f}' "$file"; then printf 'fail\n'; return 0; fi
  if awk -F'\t' '$2!="PASS"{f=1} END{exit !f}' "$file"; then printf 'incomplete\n'; return 0; fi
  printf 'ok\n'
}

# ---------------------------------------------------------------------------
# PID, netns and cleanup ownership.
# ---------------------------------------------------------------------------

STARTED_PIDS=()
STARTED_STARTS=()
STARTED_EXES=()
OWNED_NETNS=()
LAUNCHER_PID=""
STARTED_PID=""
CLEANUP_DONE=0
KEEP_LAB=0

track_pid() {
  local pid="$1" start exe
  [ -n "$pid" ] || return 0
  start="$(identity_proc_starttime "$pid")"
  [ -n "$start" ] || return 0
  exe="$(identity_proc_exe "$pid")"
  STARTED_PIDS+=("$pid")
  STARTED_STARTS+=("$start")
  STARTED_EXES+=("$exe")
}

track_netns() { OWNED_NETNS+=("$1"); }

stop_pid() {
  local pid="$1" start="$2" exe="$3" waited=0
  identity_pid_matches "$pid" "$start" "$exe" || return 0
  kill -TERM "$pid" 2>/dev/null || true
  while [ "$waited" -lt 100 ]; do
    identity_pid_matches "$pid" "$start" "$exe" || return 0
    sleep 0.1
    waited=$((waited + 1))
  done
  identity_pid_matches "$pid" "$start" "$exe" || return 0
  kill -KILL "$pid" 2>/dev/null || true
  waited=0
  while [ "$waited" -lt 50 ]; do
    identity_pid_matches "$pid" "$start" "$exe" || return 0
    sleep 0.1
    waited=$((waited + 1))
  done
  return 1
}

stop_tracked_pids() {
  local index pid rc=0
  for ((index = ${#STARTED_PIDS[@]} - 1; index >= 0; index--)); do
    pid="${STARTED_PIDS[$index]}"
    stop_pid "$pid" "${STARTED_STARTS[$index]}" "${STARTED_EXES[$index]}" || rc=1
  done
  return "$rc"
}

netns_exists() { ip netns list 2>/dev/null | awk '{print $1}' | grep -Fxq "$1"; }

delete_owned_netns() {
  local ns rc=0
  for ns in "${OWNED_NETNS[@]}"; do
    if netns_exists "$ns"; then
      ip netns del "$ns" 2>/dev/null || rc=1
    fi
  done
  return "$rc"
}

netns_all_removed() {
  local ns
  for ns in "${OWNED_NETNS[@]}"; do
    netns_exists "$ns" && return 1
  done
  return 0
}

lab_marker_ok() {
  [ -f "$LAB_ROOT/$IDENTITY_MARKER_NAME" ] || return 1
  [ "$(cat "$LAB_ROOT/$IDENTITY_MARKER_NAME" 2>/dev/null)" = "$IDENTITY_MARKER_VALUE:$TOKEN" ]
}

lab_live_references() {
  local hits=0 path
  for path in "$LAB_ROOT" "$EVIDENCE_ROOT"; do
    if command -v fuser >/dev/null 2>&1; then
      fuser -s "$path" 2>/dev/null && hits=$((hits + 1))
    fi
  done
  printf '%s\n' "$hits"
}

remove_owned_lab() {
  local real
  [ -n "${LAB_ROOT:-}" ] || return 1
  printf '%s\n' "$LAB_ROOT" | grep -Eq "$IDENTITY_LAB_PATTERN" || return 1
  [ -d "$LAB_ROOT" ] && [ ! -L "$LAB_ROOT" ] || return 1
  lab_marker_ok || return 1
  [ "$(lab_live_references)" = "0" ] || return 1
  real="$(realpath -m -- "$LAB_ROOT")"
  [ "$real" = "$LAB_ROOT" ] || return 1
  rm -rf --one-file-system -- "$LAB_ROOT"
}

remove_owned_probe_61003() {
  local root="${PROBE_61003_ROOT:-}"
  [ -n "$root" ] || return 0
  printf '%s\n' "$root" | grep -Eq '^/run/hydra-guard-uid-p61003-[a-z0-9]{8,32}$' || return 1
  [ -d "$root" ] && [ ! -L "$root" ] || return 0
  [ "$(cat "$root/.owned" 2>/dev/null)" = "hydra-guard-uid-p61003:$TOKEN" ] || return 1
  rm -rf --one-file-system -- "$root"
}

# Pure cleanup decision for one owned exec stage.  `absent` is a no-op success;
# anything else non-`ok` is a refusal to remove (fail-closed), never a broad rm.
exec_cleanup_decision() {
  local pattern_ok="$1" isdir="$2" issymlink="$3" marker_ok="$4" real_ok="$5" refs="$6"
  [ "$pattern_ok" = "1" ] || { printf 'outside\n'; return 0; }
  if [ "$isdir" != "1" ] || [ "$issymlink" = "1" ]; then
    printf 'absent\n'
    return 0
  fi
  [ "$marker_ok" = "1" ] || { printf 'unmarked\n'; return 0; }
  [ "$real_ok" = "1" ] || { printf 'unresolved\n'; return 0; }
  [ "$refs" = "0" ] || { printf 'referenced\n'; return 0; }
  printf 'ok\n'
}

# Remove one owned exec stage.  Strict: canonical pattern, a real directory, the
# token-bound marker, a resolved path equal to itself, and no live FD reference.
# It never touches /opt itself, never unmounts anything and never recurses
# outside the one owned directory.
remove_owned_exec_root() {
  local root="$1" pattern="$2" real refs=0
  local pattern_ok=0 isdir=0 issymlink=0 marker_ok=0 real_ok=0 decision
  [ -n "$root" ] || return 0
  printf '%s\n' "$root" | grep -Eq "$pattern" && pattern_ok=1
  [ -d "$root" ] && isdir=1
  [ -L "$root" ] && issymlink=1
  if [ -f "$root/$IDENTITY_EXEC_MARKER_NAME" ] && \
     [ "$(cat "$root/$IDENTITY_EXEC_MARKER_NAME" 2>/dev/null)" = \
       "$IDENTITY_EXEC_MARKER_VALUE:$TOKEN" ]; then
    marker_ok=1
  fi
  real="$(realpath -m -- "$root" 2>/dev/null || true)"
  [ -n "$real" ] && [ "$real" = "$root" ] && real_ok=1
  if command -v fuser >/dev/null 2>&1; then
    fuser -s "$root" 2>/dev/null && refs=1
  fi
  decision="$(exec_cleanup_decision "$pattern_ok" "$isdir" "$issymlink" \
    "$marker_ok" "$real_ok" "$refs")"
  case "$decision" in
    absent) return 0 ;;
    ok) rm -rf --one-file-system -- "$root" ;;
    *) return 1 ;;
  esac
}

remove_owned_exec_stage() {
  remove_owned_exec_root "${EXEC_STAGE_ROOT:-}" "$IDENTITY_EXEC_PATTERN"
}

remove_owned_exec_client() {
  remove_owned_exec_root "${EXEC_CLIENT_ROOT:-}" "$IDENTITY_EXEC_CLIENT_PATTERN"
}

# Snapshot the owned exec roots under /opt.  Only entries that match the two
# canonical prefixes are recorded; unrelated /opt content is never touched.
capture_opt_residue() {
  local out="$1" label="$2"
  python3 - "$out" "$label" <<'PY'
import json
import os
import stat
import sys

out, label = sys.argv[1:]
root = "/opt"
prefixes = ("hydra-guard-uid-bin-", "hydra-guard-uid-client-61003-")
entries = []
problems = []
try:
    names = sorted(os.listdir(root))
except OSError as error:
    problems.append(f"cannot list {root}: {error}")
    names = []
for name in names:
    if not name.startswith(prefixes):
        continue
    path = os.path.join(root, name)
    try:
        info = os.lstat(path)
    except OSError as error:
        problems.append(f"cannot stat {path}: {error}")
        continue
    entries.append({
        "name": name,
        "path": path,
        "uid": info.st_uid,
        "gid": info.st_gid,
        "mode": format(stat.S_IMODE(info.st_mode), "o"),
        "symlink": stat.S_ISLNK(info.st_mode),
    })
data = {
    "root": root,
    "label": label,
    "entries": entries,
    "clean": not entries and not problems,
    "problems": problems,
}
with open(out, "w", encoding="utf-8") as handle:
    json.dump(data, handle, sort_keys=True, indent=2)
    handle.write("\n")
PY
}

cleanup_owned() {
  local rc=0
  stop_tracked_pids || rc=1
  delete_owned_netns || rc=1
  remove_owned_probe_61003 || rc=1
  remove_owned_exec_client || rc=1
  remove_owned_exec_stage || rc=1
  if [ "${KEEP_LAB:-0}" = "1" ]; then
    warn "lab kept by --keep-lab: $LAB_ROOT"
    return "$rc"
  fi
  if [ -d "$LAB_ROOT" ]; then
    remove_owned_lab || rc=1
  fi
  CLEANUP_DONE=1
  return "$rc"
}

install_cleanup_trap() {
  trap 'on_exit $?' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
}

on_exit() {
  local rc="$1" clean_rc=0
  trap - EXIT INT TERM
  if [ "$CLEANUP_DONE" -eq 0 ]; then
    cleanup_owned || clean_rc=$?
  fi
  if [ "$clean_rc" -ne 0 ] && [ "$rc" -eq 0 ]; then
    rc=1
  fi
  say "evidence:  ${EVIDENCE_ROOT:-<none>}"
  exit "$rc"
}

# ---------------------------------------------------------------------------
# Lab layout and launch helpers.
# ---------------------------------------------------------------------------

# Lab directory layout: `relpath:uid:gid:mode` (`.` is the lab root).  One
# explicit table is the single source of truth for both creation and the
# permission audit, so a role's traversal requirement cannot drift from what is
# actually created.
readonly -a LAB_LAYOUT_SPEC=(
  ".:0:${SHARED_GID}:0750"
  "run:${GUARD_UID}:${SHARED_GID}:0750"
  "tools:0:${SHARED_GID}:0750"
  # Shim-completion markers.  Root-owned and root-only: the shim opens its
  # marker while it is still root, and no dropped role may write one.
  "ready:0:0:0700"
  "guard:${GUARD_UID}:${GUARD_GID}:0700"
  "guard/spool:${GUARD_UID}:${GUARD_GID}:0700"
  "core:${CORE_UID}:${CORE_GID}:0700"
  "logs:0:0:0700"
  "fixture:${FIXTURE_UID}:${FIXTURE_GID}:0700"
  "probe-${WRONG_GROUP_UID}:${WRONG_GROUP_UID}:${WRONG_GROUP_GID}:0700"
  "probe-0:0:0:0700"
  "probe-${UNTRUSTED_UID}:${UNTRUSTED_UID}:${UNTRUSTED_GID}:0700"
)

# Exec-stage layout: a separate explicit table, the single authority for both
# creation and the mode walk.  The stage contains only reviewed binaries; no
# data, config, socket or evidence ever lives here.  `exec-probe` is the
# preflight-only trusted-helper copy (removed before the case stage is built).
readonly -a EXEC_STAGE_LAYOUT_SPEC=(
  ".:0:${SHARED_GID}:0750"
)
readonly -a EXEC_STAGE_FILES=(
  "hydra-guard:0:${SHARED_GID}:0750"
  "hydra-core:0:${SHARED_GID}:0750"
  "exec-probe:0:${SHARED_GID}:0750"
)
readonly -a EXEC_CLIENT_LAYOUT_SPEC=(
  ".:0:${WRONG_GID}:0750"
)
readonly -a EXEC_CLIENT_FILES=(
  "hydra-core:0:${WRONG_GID}:0750"
  "exec-probe:0:${WRONG_GID}:0750"
)

lab_layout_spec_lines() {
  local spec
  for spec in "${LAB_LAYOUT_SPEC[@]}"; do printf '%s\n' "$spec"; done
}

exec_stage_layout_lines() {
  local spec
  for spec in "${EXEC_STAGE_LAYOUT_SPEC[@]}" "${EXEC_STAGE_FILES[@]}"; do
    printf '%s\n' "$spec"
  done
}

exec_client_layout_lines() {
  local spec
  for spec in "${EXEC_CLIENT_LAYOUT_SPEC[@]}" "${EXEC_CLIENT_FILES[@]}"; do
    printf '%s\n' "$spec"
  done
}

create_lab_layout() {
  local spec rel uid gid mode
  for spec in "${LAB_LAYOUT_SPEC[@]}"; do
    IFS=: read -r rel uid gid mode <<<"$spec"
    if [ "$rel" = "." ]; then
      install -d -m "$mode" -o "$uid" -g "$gid" -- "$LAB_ROOT" \
        || die "cannot create lab root"
    else
      install -d -m "$mode" -o "$uid" -g "$gid" -- "$LAB_ROOT/$rel" \
        || die "cannot create lab directory: $rel"
    fi
  done
  printf '%s\n' "$IDENTITY_MARKER_VALUE:$TOKEN" > "$LAB_ROOT/$IDENTITY_MARKER_NAME"
  chmod 0600 "$LAB_ROOT/$IDENTITY_MARKER_NAME"
}

# Evidence tree, in creation order (parents before children).  Kept as an
# explicit array on purpose: a bash brace expansion split across newlines is not
# expanded, and that defect blocked Team2 preflight in run 1.
readonly -a EVIDENCE_LAYOUT_SUBDIRS=(
  artifacts
  artifacts/proc
  artifacts/stat
  artifacts/api
  artifacts/db
  artifacts/access
  artifacts/secrets
  artifacts/host
  artifacts/host/before
  artifacts/host/after
  artifacts/identity
  artifacts/exec
  artifacts/connect
  artifacts/mounts
  logs
  fixture
  guard
  core
  preflight
)

# Create one evidence directory at exactly 0700, refusing a symlink or a
# non-directory and requiring caller ownership.  Never recursive, never a broad
# chmod: only the exact path being validated is touched.
evidence_layout_dir() {
  local dir="$1" uid
  if [ -L "$dir" ]; then
    die "evidence path must not be a symlink: $dir"
  fi
  if [ -e "$dir" ]; then
    [ -d "$dir" ] || die "evidence path is not a directory: $dir"
    uid="$(stat -c '%u' -- "$dir" 2>/dev/null)" || die "cannot stat $dir"
    [ "$uid" = "$(id -u)" ] || die "evidence path is not owned by this user: $dir"
  else
    mkdir -m 0700 -- "$dir" || die "cannot create evidence directory: $dir"
  fi
  chmod 0700 -- "$dir" || die "cannot set evidence directory mode: $dir"
}

create_evidence_layout() {
  local sub
  [ -n "${EVIDENCE_ROOT:-}" ] || die "evidence root is empty"
  [ "$EVIDENCE_ROOT" != "/" ] || die "evidence root must not be /"
  if [ -L "$EVIDENCE_ROOT" ]; then
    die "evidence root must not be a symlink: $EVIDENCE_ROOT"
  fi
  if [ -e "$EVIDENCE_ROOT" ]; then
    [ -d "$EVIDENCE_ROOT" ] || die "evidence root is not a directory: $EVIDENCE_ROOT"
  else
    mkdir -m 0700 -- "$EVIDENCE_ROOT" || die "cannot create evidence root"
  fi
  chmod 0700 -- "$EVIDENCE_ROOT" || die "cannot set evidence root mode"
  for sub in "${EVIDENCE_LAYOUT_SUBDIRS[@]}"; do
    evidence_layout_dir "$EVIDENCE_ROOT/$sub"
  done
}

create_netns_pair() {
  local ns_srv="$1" ns_cli="$2" veth_srv="$3" veth_cli="$4" subnet="$5"
  ip netns add "$ns_srv" || die "ip netns add $ns_srv failed"
  track_netns "$ns_srv"
  ip netns add "$ns_cli" || die "ip netns add $ns_cli failed"
  track_netns "$ns_cli"
  ip -n "$ns_srv" link add "$veth_srv" type veth peer name "$veth_cli" || die "veth add failed"
  ip -n "$ns_srv" link set "$veth_cli" netns "$ns_cli" || die "veth move failed"
  ip -n "$ns_srv" addr add "${subnet}.1/30" dev "$veth_srv" || die "server address failed"
  ip -n "$ns_cli" addr add "${subnet}.2/30" dev "$veth_cli" || die "client address failed"
  ip -n "$ns_srv" link set lo up || die "server lo up failed"
  ip -n "$ns_cli" link set lo up || die "client lo up failed"
  ip -n "$ns_srv" link set "$veth_srv" up || die "server veth up failed"
  ip -n "$ns_cli" link set "$veth_cli" up || die "client veth up failed"
}

# Start a dropped role and do not return until its shim has verified the drop
# and is about to execve the target.  `marker` is the shim's own readiness file;
# the wait cross-checks its pid and start time against the live process.
start_in_netns() {
  local ns="$1" pidfile="$2" outlog="$3" marker="$4"
  shift 4
  clear_exec_shim_marker "$marker"
  ip netns exec "$ns" sh -c 'echo $$ > "$0"; exec "$@"' "$pidfile" "$@" \
    > "$outlog" 2>&1 &
  LAUNCHER_PID=$!
  track_pid "$LAUNCHER_PID"
  wait_for_file "$pidfile" 10 || return 1
  STARTED_PID="$(cat "$pidfile")"
  track_pid "$STARTED_PID"
  wait_for_exec_shim_done "$STARTED_PID" \
    "$(identity_proc_starttime "$STARTED_PID")" "$marker" 10 || return 1
  return 0
}

start_host() {
  local pidfile="$1" outlog="$2" marker="$3"
  shift 3
  clear_exec_shim_marker "$marker"
  sh -c 'echo $$ > "$0"; exec "$@"' "$pidfile" "$@" > "$outlog" 2>&1 &
  LAUNCHER_PID=$!
  track_pid "$LAUNCHER_PID"
  wait_for_file "$pidfile" 10 || return 1
  STARTED_PID="$(cat "$pidfile")"
  track_pid "$STARTED_PID"
  wait_for_exec_shim_done "$STARTED_PID" \
    "$(identity_proc_starttime "$STARTED_PID")" "$marker" 10 || return 1
  return 0
}

wait_for_file() {
  local path="$1" seconds="${2:-10}" waited=0
  while [ ! -e "$path" ] && [ "$waited" -lt $((seconds * 10)) ]; do
    sleep 0.1
    waited=$((waited + 1))
  done
  [ -e "$path" ]
}

# Every dropped role is started by the reviewed `python3 uid_exec.py …` shim.
# Between `exec shim` and `exec target` the process is still root, so any
# /proc observation inside that window describes the shim, not the dropped role.
#
# The wait therefore requires a *positive* signal: the shim writes a JSON marker
# after its capability verification and immediately before its execve.  Guessing
# from `/proc/<pid>/cmdline` is not enough -- the launcher shell writes the pidfile
# before it execs, so "no uid_exec.py in cmdline" is also true *before* the shim
# starts.  The marker carries the pid and start time, and this loop re-checks both
# against the live process, so a reused PID can never satisfy it.
#
# Fail-closed: a timeout, a vanished process, a changed start time, an unreadable
# marker or a marker that says `ok: false` all return non-zero.  Callers must
# treat that as a failure, never as "probably fine".
wait_for_exec_shim_done() {
  local pid="$1" start="$2" marker="$3" seconds="${4:-10}" waited=0
  [ -n "$pid" ] && [ -n "$start" ] && [ -n "$marker" ] || return 1
  while [ "$waited" -lt $((seconds * 10)) ]; do
    [ -d "/proc/$pid" ] || return 1
    # PID reuse: a different start time means this is not the process we started.
    [ "$(identity_proc_starttime "$pid")" = "$start" ] || return 1
    if [ -s "$marker" ]; then
      if python3 - "$marker" "$pid" "$start" <<'PY'
import json
import sys

path, pid, start = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
except (OSError, ValueError):
    sys.exit(1)
if not isinstance(data, dict):
    sys.exit(1)
if str(data.get("pid")) != pid or str(data.get("start")) != start:
    sys.exit(1)
if data.get("ok") is not True or data.get("verified") is not True:
    sys.exit(1)
sys.exit(0)
PY
      then
        return 0
      fi
    fi
    sleep 0.1
    waited=$((waited + 1))
  done
  return 1
}

# Remove a stale marker before a launch so a previous run can never satisfy the
# wait for a new process.
clear_exec_shim_marker() {
  local marker="$1"
  [ -n "$marker" ] || return 0
  rm -f -- "$marker"
}

wait_for_socket() {
  local path="$1" seconds="${2:-15}" waited=0
  while [ ! -S "$path" ] && [ "$waited" -lt $((seconds * 10)) ]; do
    sleep 0.1
    waited=$((waited + 1))
  done
  [ -S "$path" ]
}

wait_for_port() {
  local port="$1" seconds="${2:-15}" waited=0
  while [ "$waited" -lt $((seconds * 10)) ]; do
    if ss -H -ltn "sport = :$port" 2>/dev/null | grep -q .; then
      return 0
    fi
    sleep 0.1
    waited=$((waited + 1))
  done
  return 1
}

free_loopback_port() {
  python3 - <<'PY'
import random
print(random.randint(28000, 32000))
PY
}

allocate_api_port() {
  local attempt candidate
  for attempt in $(seq 1 20); do
    candidate="$(free_loopback_port)" || continue
    if ss -H -ltn "sport = :$candidate" 2>/dev/null | grep -q .; then
      continue
    fi
    printf '%s\n' "$candidate"
    return 0
  done
  return 1
}

# ---------------------------------------------------------------------------
# Evidence capture wrappers.
# ---------------------------------------------------------------------------

capture_stat() {
  local name="$1" path="$2"
  python3 "$SCRIPT_DIR/uid_probe.py" stat --path "$path" \
    --out "$EVIDENCE_ROOT/artifacts/stat/$name.json" || return 1
}

capture_proc_status() {
  local name="$1" pid="$2"
  cp "/proc/$pid/status" "$EVIDENCE_ROOT/artifacts/proc/$name-status.txt" || return 1
}

# A measured process identity: pid, start time, executable, network namespace
# and liveness.  The start time is what prevents a stale PID from being reused
# by a later cleanup or gate.
capture_proc_identity() {
  local name="$1" pid="$2" out start exe netns alive=false exe_sha exe_meta
  out="$EVIDENCE_ROOT/artifacts/proc/$name-identity.json"
  start="$(identity_proc_starttime "$pid")"
  exe="$(identity_proc_exe "$pid")"
  netns="$(identity_proc_netns "$pid")"
  if identity_pid_alive "$pid" "$start"; then alive=true; fi
  # The executed bytes and the executed file's immutable ownership/mode, read
  # from /proc/<pid>/exe (which follows the kernel's executable inode), not from
  # the staged path by name.
  exe_sha="$(sha256sum -- "/proc/$pid/exe" 2>/dev/null | cut -d' ' -f1 || true)"
  exe_meta="$(stat -Lc '%u %g %a' -- "/proc/$pid/exe" 2>/dev/null || true)"
  python3 - "$out" "$pid" "$start" "$exe" "$netns" "$alive" "$exe_sha" \
    "$exe_meta" <<'PYEOF'
import json
import sys

out, pid, start, exe, netns, alive, exe_sha, exe_meta = sys.argv[1:]
parts = exe_meta.split()
def number(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
with open(out, "w", encoding="utf-8") as handle:
    json.dump({
        "pid": int(pid),
        "start": start,
        "exe": exe,
        "exe_sha256": exe_sha or None,
        "exe_uid": number(parts[0]) if len(parts) > 0 else None,
        "exe_gid": number(parts[1]) if len(parts) > 1 else None,
        "exe_mode": parts[2] if len(parts) > 2 else None,
        "netns": netns,
        "alive": alive == "true",
    }, handle, sort_keys=True, indent=2)
    handle.write("\n")
PYEOF
}

capture_db() {
  local name="$1" database="$2" service="$3"
  python3 "$SCRIPT_DIR/uid_probe.py" db --database "$database" --service "$service" \
    --out "$EVIDENCE_ROOT/artifacts/db/$name.json" || return 1
}

# Files `host-snapshot.sh capture` must produce for a usable baseline.  The
# producer writes and hashes exactly these 14, plus `digests.txt`; the verifier
# in `uid_probe.py` is the single source of truth for the whitelist and the
# content/empty split, and this list mirrors it for the evidence summary and the
# tests.  Requiring *content* in every one was wrong: `ss -H`, `docker ps
# --format` and `bpftool prog show` print no header and no rows when they find
# nothing, and an empty bpffs, no BPF links, no Hydra process and an empty
# firewall ruleset are all healthy.  A tool failure writes an explicit marker
# line instead, which `compare` already treats as NOT RUN.  Existence,
# regularity and a verified digest are required for all 14.
readonly -a HOST_CAPTURE_FILES=(
  facts.txt
  listeners.txt
  containers.txt
  routes.txt
  bpf-progs.txt
  bpf-links.txt
  bpf-pins.txt
  qdisc.txt
  iptables.txt
  nft.txt
  mounts.txt
  production-pids.txt
  passwd.sha256
  group.sha256
)

# Capture one host snapshot through the real script, with the `capture`
# subcommand it requires, then verify it with the private helper: all 14 files
# present as regular non-symlink files, content only where the producer
# guarantees it, a 14-entry digest manifest with no duplicate/stray/missing
# entry (any order), and a recomputed SHA-256 of every file's bytes (empty files
# included) equal to the manifest.  The verification report is written next to
# the capture so the attestation can carry semantic completeness instead of
# "every file non-empty".
capture_host() {
  local out="$1" script="$SCRIPT_DIR/evidence/host-snapshot.sh" report="${1%/}.capture.json"
  [ -r "$script" ] || { warn "host snapshot script is missing or unreadable: $script"; return 1; }
  if ! bash "$script" capture "$out"; then
    warn "host snapshot capture failed: $out"
    return 1
  fi
  if ! python3 "$SCRIPT_DIR/uid_probe.py" host-capture-verify \
      --dir "$out" --out "$report" >/dev/null 2>&1; then
    warn "host snapshot is incomplete or inconsistent: $out (see $report)"
    return 1
  fi
  python3 - "$report" <<'PY' || return 1
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(1)
sys.exit(0 if data.get("ok") is True else 1)
PY
  return 0
}

capture_access() {
  local name="$1" uid="$2" gid="$3" groups="$4" out="$5"
  shift 5
  local -a argv=()
  if [ "$uid" = "$UNTRUSTED_UID" ]; then
    # 61005 cannot traverse the 0750 lab root to read the helper.  Start the
    # helper as root, then drop to 61005 before measuring access.
    argv=(python3 "$SCRIPT_DIR/uid_probe.py" access --out - \
      --drop-uid "$uid" --drop-gid "$gid" --drop-groups "")
  else
    # The reviewed exec shim drops groups/gid/uid in-process, so the kernel
    # clears the permitted/effective sets and the probe reads the target as a
    # genuinely capless process.  No capability survives to the read.
    [ -n "${EXEC_SHIM:-}" ] || return 1
    argv=(python3 "$EXEC_SHIM" drop-exec
      --uid "$uid" --gid "$gid" --groups "$groups" --
      python3 "$LAB_ROOT/tools/uid_probe.py" access --out -)
  fi
  local spec
  for spec in "$@"; do
    argv+=(--key "$spec")
  done
  "${argv[@]}" > "$out"
}

capture_secret_scan() {
  local canary="$1" out="$2"
  shift 2
  local -a argv=(python3 "$SCRIPT_DIR/uid_probe.py" scan --canary-stdin --out "$out")
  local path
  for path in "$@"; do
    argv+=(--path "$path")
  done
  if [ -n "${GUARD_PID:-}" ]; then argv+=(--proc "$GUARD_PID"); fi
  if [ -n "${CORE_PID:-}" ]; then argv+=(--proc "$CORE_PID"); fi
  if [ -n "${FIXTURE_PID:-}" ]; then argv+=(--proc "$FIXTURE_PID"); fi
  printf '%s\n' "$canary" | "${argv[@]}"
}

capture_db_copy_scan() {
  local root="$1" out="$2"
  python3 "$SCRIPT_DIR/uid_probe.py" copies --root "$root" --out "$out"
}

# Real account/group/live-process collision probes for the candidate lab ids.
# Read-only: getent, /etc/passwd, /etc/group and `ps`.  A collision fails the
# preflight; this harness never creates or changes a global account.
capture_uid_collision() {
  local out="$1" tmp uid gid
  tmp="$(mktemp -d)" || return 1
  {
    for uid in "$GUARD_UID" "$CORE_UID" "$WRONG_UID" "$WRONG_GROUP_UID" \
               "$UNTRUSTED_UID" "$FIXTURE_UID"; do
      timeout 5s getent passwd "$uid" 2>/dev/null || true
    done
    cat /etc/passwd 2>/dev/null || true
  } > "$tmp/passwd" || true
  {
    for gid in $(seq "$SHARED_GID" "$FIXTURE_GID"); do
      timeout 5s getent group "$gid" 2>/dev/null || true
    done
    cat /etc/group 2>/dev/null || true
  } > "$tmp/group" || true
  ps -eo uid=,pid=,comm= 2>/dev/null | sort -u > "$tmp/proc-uid" || true
  ps -eo gid=,pid=,comm= 2>/dev/null | sort -u > "$tmp/proc-gid" || true
  local -a argv=(python3 "$SCRIPT_DIR/uid_probe.py" collision
    --passwd-file "$tmp/passwd" --group-file "$tmp/group"
    --proc-uid-file "$tmp/proc-uid" --proc-gid-file "$tmp/proc-gid"
    --out "$out")
  for uid in "$GUARD_UID" "$CORE_UID" "$WRONG_UID" "$WRONG_GROUP_UID" \
             "$UNTRUSTED_UID" "$FIXTURE_UID"; do
    argv+=(--uid "$uid")
  done
  for gid in $(seq "$SHARED_GID" "$FIXTURE_GID"); do
    argv+=(--gid "$gid")
  done
  "${argv[@]}"
  local rc=$?
  rm -rf --one-file-system -- "$tmp"
  return "$rc"
}

capture_source_manifest() {
  local out="$1" base="$2" repo="$3" head="$4"
  shift 4
  local -a argv=(python3 "$SCRIPT_DIR/uid_probe.py" manifest
    --base "$base" --out "$out" --git-head "$head")
  if [ -n "$repo" ] && [ -d "$repo/.git" ]; then
    argv+=(--repo "$repo")
  fi
  local file
  for file in "$@"; do
    argv+=(--file "$file")
  done
  "${argv[@]}"
}

# The driver's own mount namespace, not the host init table.  `source` is
# recorded so the gate can refuse a host-table comparison.
capture_private_mounts() {
  local out="$1"
  {
    printf '# source=private-mount-namespace\n'
    cat /proc/self/mounts
  } > "$out"
}

compare_private_mounts() {
  local before="$1" after="$2" out="$3" lab="$4" ns_srv="$5" ns_cli="$6"
  python3 - "$before" "$after" "$out" "$lab" "$ns_srv" "$ns_cli" <<'PYEOF'
import json
import sys

before, after, out, lab, ns_srv, ns_cli = sys.argv[1:]

def lines(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return [line.rstrip("\n") for line in handle if line.strip()]
    except OSError:
        return []

def lab_entries(path, lab_root):
    return [line for line in lines(path)
            if lab_root and lab_root in line and not line.startswith("#")]

def netns_entries(path, names):
    found = []
    for line in lines(path):
        if line.startswith("#"):
            continue
        for name in names:
            if name and f"/run/netns/{name}" in line:
                found.append(line)
    return found

names = [ns_srv, ns_cli]
lab_before = lab_entries(before, lab)
lab_after = lab_entries(after, lab)
netns_after = netns_entries(after, names)
data = {
    "source": "private-mount-namespace",
    "lab_root": lab,
    "netns": [f"/run/netns/{name}" for name in names],
    "lab_entries_before": lab_before,
    "lab_entries_after": lab_after,
    "netns_entries_after": netns_after,
    "clean": not lab_before and not lab_after and not netns_after,
}
with open(out, "w", encoding="utf-8") as handle:
    json.dump(data, handle, sort_keys=True, indent=2)
    handle.write("\n")
PYEOF
}

write_lab_state() {
  local removed="$1" marker_removed="$2" live_refs="$3" netns_removed="$4" mounts_ok="$5" after_teardown="$6" probe_removed="$7" exec_removed="$8" exec_client_removed="$9"
  python3 - "$EVIDENCE_ROOT/artifacts/lab-state.json" "$LAB_ROOT" "$TOKEN" \
    "$removed" "$marker_removed" "$live_refs" "$netns_removed" "$mounts_ok" \
    "$after_teardown" "$probe_removed" "$exec_removed" "$exec_client_removed" <<'PYEOF'
import json
import sys
import time

(out, lab, token, removed, marker, live_refs, netns, mounts, after, probe,
 exec_removed, exec_client_removed) = sys.argv[1:]
with open(out, "w", encoding="utf-8") as handle:
    json.dump({
        "lab_root": lab,
        "token": token,
        "removed": removed == "true",
        "marker_removed": marker == "true",
        "live_refs": int(live_refs),
        "netns_removed": netns == "true",
        "mount_preexisting_intact": mounts == "true",
        "host_after_after_teardown": after == "true",
        "probe_61003_removed": probe == "true",
        "exec_stage_removed": exec_removed == "true",
        "exec_client_removed": exec_client_removed == "true",
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }, handle, sort_keys=True, indent=2)
    handle.write("\n")
PYEOF
}

write_host_attestation() {
  local out="$1" lab="$2" evidence="$3"
  local before="$EVIDENCE_ROOT/artifacts/host/before" after="$EVIDENCE_ROOT/artifacts/host/after"
  local before_complete="$EVIDENCE_ROOT/artifacts/host/before.capture.json"
  local after_complete="$EVIDENCE_ROOT/artifacts/host/after.capture.json"
  # A two-phase attestation is only meaningful with verified captures on both
  # sides; an empty or unverified tree must not produce one.
  [ -s "$before/digests.txt" ] && [ -s "$before/facts.txt" ] && [ -s "$before_complete" ] || {
    warn "refusing to write a host attestation without a verified before capture"
    return 1
  }
  [ -s "$after/digests.txt" ] && [ -s "$after/facts.txt" ] && [ -s "$after_complete" ] || {
    warn "refusing to write a host attestation without a verified after capture"
    return 1
  }
  python3 - "$out" "$lab" "$evidence" "$before/digests.txt" \
    "$after/digests.txt" "$before/facts.txt" "$after/facts.txt" \
    "$SCRIPT_DIR/evidence/host-snapshot.sh" "$before_complete" "$after_complete" <<'PYEOF'
import hashlib
import json
import sys
import time
from pathlib import Path

(out, lab, evidence, before_digests, after_digests,
 before_facts, after_facts, script, before_complete, after_complete) = sys.argv[1:]

def sha(path):
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None

def facts(path):
    out = {}
    try:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            if key:
                out[key] = value
    except OSError:
        return {}
    return out

def capture(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return {}

host_ns = Path("/proc/1/mounts").is_file()
before_info = facts(before_facts)
after_info = facts(after_facts)
before_cap = capture(before_complete)
after_cap = capture(after_complete)
with open(out, "w", encoding="utf-8") as handle:
    json.dump({
        "phase": "post-cleanup",
        "measurement_namespace": "host-init-namespace" if host_ns else "driver-namespace-unverified",
        "mounts_from_host_namespace": host_ns,
        "lab_root": lab,
        "evidence_root": evidence,
        "host_snapshot_script_sha256": sha(script),
        "before_digests_sha256": sha(before_digests),
        "after_digests_sha256": sha(after_digests),
        "before_capture_complete": before_cap.get("ok") is True,
        "after_capture_complete": after_cap.get("ok") is True,
        "before_capture_sha256": sha(before_complete),
        "after_capture_sha256": sha(after_complete),
        "before_manifest_entries": before_cap.get("manifest_entries"),
        "after_manifest_entries": after_cap.get("manifest_entries"),
        "before_empty_files": before_cap.get("empty_files"),
        "after_empty_files": after_cap.get("empty_files"),
        "before_marker_files": before_cap.get("marker_files"),
        "after_marker_files": after_cap.get("marker_files"),
        "before_collected": before_info.get("collected"),
        "after_collected": after_info.get("collected"),
        "before_host": before_info.get("host"),
        "after_host": after_info.get("host"),
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }, handle, sort_keys=True, indent=2)
    handle.write("\n")
PYEOF
}

stat_uid_mode() { stat -c '%u %g %a %F' -- "$1" 2>/dev/null || true; }

host_measurement_namespace() {
  if [ -r /proc/1/mounts ]; then
    printf 'host-init-namespace\n'
  else
    printf 'driver-namespace-unverified\n'
  fi
}
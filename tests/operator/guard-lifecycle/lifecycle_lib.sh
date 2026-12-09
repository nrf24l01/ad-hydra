#!/usr/bin/env bash
# Shared lifecycle-lab helpers. Sourced by driver.sh; never executed alone.
#
# This file deliberately does not source ../guard-team1/driver.sh (it runs main).
# It sources ../guard-team1/lib.sh and re-expresses only the start/stop,
# readiness and lab helpers that must not record `capture-chain` gates. Every
# signal still goes through lib.sh's PID-reuse-checked `stop_pid`; cleanup is
# lib.sh's `cleanup_owned`, which records only postflight gates.
#
# shellcheck shell=bash

readonly LIFECYCLE_LAB_PATTERN_PREFIX="/root/hydra-guard-lifecycle-"
readonly LIFECYCLE_MARKER_NAME=".hydra-guard-lifecycle-lab"
readonly LIFECYCLE_MARKER_VALUE="hydra-guard-lifecycle"
readonly LIFECYCLE_MOUNTNS_ENV="_HYDRA_GUARD_LIFECYCLE_PRIVATE_MNTNS"
readonly LIFECYCLE_LOAD_HELPER_NAME="guard-load-only"
readonly LIFECYCLE_MARKER_TEXT="OUT-OF-SCOPE!!!"
readonly LIFECYCLE_FIXTURE_MAX_SECONDS=900

# Global state filled by the start helpers. They mutate the caller's shell, so
# they must never be called from a subshell.
STARTED_PID=""
FIXTURE_PID=""
GUARD_PID=""
CORE_PID=""
LAUNCHER_PID=""
API_PORT=""
LAB_UID=""
LAB_USER=""
LAB_PASSWORD=""

# ---------------------------------------------------------------------------
# Pure argument decisions (unit-tested without root, a lab or a process).
# ---------------------------------------------------------------------------

lifecycle_lab_root_decision() {
  local path="$1" exists="$2" symlink="$3"
  case "$path" in
    "${LIFECYCLE_LAB_PATTERN_PREFIX}"*) ;;
    *) printf 'outside\n'; return 0 ;;
  esac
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

lifecycle_check_confirm() {
  [ "${HYDRA_GUARD_LIFECYCLE_CONFIRM:-}" = "yes" ] || \
    die "set HYDRA_GUARD_LIFECYCLE_CONFIRM=yes only on the authorized team1 VM"
}

lifecycle_validate_case() {
  case "${CASE:-}" in
    guard_restart_same_epoch|guard_restart_new_epoch|\
    guard_restart_new_epoch_empty_spool|core_restart|upgrade_in_place) ;;
    "") die "--case is required (one of the five lifecycle cases; there is no 'all')" ;;
    *) die "unknown --case '${CASE}'" ;;
  esac
}

lifecycle_validate_transport() {
  [ "${TRANSPORT:-}" = "tcp" ] || \
    die "--transport tcp is required; UDP is out of scope for the lifecycle stage"
}

lifecycle_approved_scope_check() {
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
  scope_file_permissions_ok "$mode" "$uid" || \
    die "approved scope must be a private root-owned file (mode 0600/0400, owner root); got mode=$mode uid=$uid"
  grep -Fxq "scope=guard-lifecycle" "$file" || \
    die "approved scope must declare scope=guard-lifecycle (not guard-team1)"
  grep -Fxq "address=$TEAM1_ADDRESS" "$file" || \
    die "approved scope must declare address=$TEAM1_ADDRESS"
  grep -Fxq "authorized=yes" "$file" || die "approved scope must declare authorized=yes"
  grep -Eq '^operator=[^[:space:]].*$' "$file" || die "approved scope must name the operator"
  say "scope:     explicit private root-owned guard-lifecycle attestation accepted ($file)"
}

# ---------------------------------------------------------------------------
# Preflight helpers. Each records exactly one preflight gate.
# ---------------------------------------------------------------------------

lifecycle_verify_binary() {
  local label="$1" path="$2" expected="$3" actual
  if [ -L "$path" ]; then
    preflight_record "${label}_binary" FAIL "symlinked binary refused"
    return 1
  fi
  if [ ! -f "$path" ]; then
    preflight_record "${label}_binary" FAIL "missing: $path"
    return 1
  fi
  actual="$(sha256_of "$path")"
  say "  ${label}: sha256=$actual"
  if [ "$actual" = "$expected" ]; then
    preflight_record "${label}_binary" PASS "sha256=$actual"
    return 0
  fi
  preflight_record "${label}_binary" FAIL "sha256 $actual != approved $expected"
  return 1
}

lifecycle_verify_guard_example() {
  local example actual
  example="$(dirname -- "$GUARD_BIN")/../config/guard.example.toml"
  GUARD_EXAMPLE="$(realpath -m -- "$example")"
  if [ ! -f "$GUARD_EXAMPLE" ]; then
    preflight_record "guard_example_config" "NOT RUN" "bundle config/guard.example.toml missing"
    return 0
  fi
  actual="$(sha256_of "$GUARD_EXAMPLE")"
  if [ "$actual" = "$GUARD_CONFIG_SHA" ]; then
    preflight_record "guard_example_config" PASS "sha256=$actual"
  else
    preflight_record "guard_example_config" FAIL "sha256 $actual != expected $GUARD_CONFIG_SHA"
  fi
}

lifecycle_check_route_conflict() {
  local hit=0
  if ip route show 2>/dev/null | grep -Fq "${SUBNET}.0/30"; then
    hit=1
  fi
  if ip -o -4 addr show 2>/dev/null | awk '{print $4}' | grep -Fq "${SUBNET}."; then
    hit=1
  fi
  if [ "$hit" -eq 1 ]; then
    preflight_record "lab_subnet_free" FAIL "${SUBNET}.0/30 is already in use on the host"
    return 1
  fi
  preflight_record "lab_subnet_free" PASS "${SUBNET}.0/30 unused"
  return 0
}

lifecycle_verify_load_helper() {
  local actual arch required host_glibc verdict
  HOST_ARCH="$(host_arch)"

  if [ -L "$LOAD_HELPER" ]; then
    preflight_record "load_helper_present" FAIL "symlinked helper refused: $LOAD_HELPER"
    return 1
  fi
  if [ ! -e "$LOAD_HELPER" ]; then
    preflight_record "load_helper_present" "NOT RUN" \
      "helper not staged yet: $LOAD_HELPER"
    return 1
  fi
  if [ ! -f "$LOAD_HELPER" ] || [ ! -x "$LOAD_HELPER" ]; then
    preflight_record "load_helper_present" FAIL "helper is not an executable regular file"
    return 1
  fi
  preflight_record "load_helper_present" PASS "$LOAD_HELPER"

  actual="$(sha256_of "$LOAD_HELPER")"
  verdict="$(helper_hash_verdict "$LOAD_HELPER_SHA" "$actual")"
  case "$verdict" in
    match) preflight_record "load_helper_binary" PASS "sha256=$actual" ;;
    unpinned)
      preflight_record "load_helper_binary" "NOT RUN" \
        "no approved helper SHA-256 supplied (observed $actual); refusing to execute"
      ;;
    *)
      preflight_record "load_helper_binary" FAIL \
        "sha256 $actual != approved ${LOAD_HELPER_SHA}"
      ;;
  esac

  arch="$(python3 "$TEAM1_DIR/load_report.py" arch --path "$LOAD_HELPER" 2>/dev/null || echo unknown)"
  if arch_matches "$arch" "$HOST_ARCH"; then
    preflight_record "load_helper_arch" PASS "helper=$arch host=$HOST_ARCH"
  elif [ "$arch" = "unknown" ]; then
    preflight_record "load_helper_arch" "NOT RUN" "cannot read the helper ELF machine"
  else
    preflight_record "load_helper_arch" FAIL "helper=$arch host=$HOST_ARCH"
  fi

  host_glibc="$(getconf GNU_LIBC_VERSION 2>/dev/null || echo unavailable)"
  required="$LOAD_HELPER_GLIBC"
  if [ -z "$required" ]; then
    required="$(python3 "$TEAM1_DIR/load_report.py" max-glibc --path "$LOAD_HELPER" 2>/dev/null || echo none)"
  fi
  if [ "$required" = "none" ]; then
    preflight_record "load_helper_glibc" PASS "helper declares no GLIBC_x.y requirement"
  elif [ "$(python3 "$TEAM1_DIR/load_report.py" glibc-check \
             --required "$required" --host "$host_glibc" 2>/dev/null)" = "ok" ]; then
    preflight_record "load_helper_glibc" PASS "requires $required; host $host_glibc"
  else
    preflight_record "load_helper_glibc" FAIL "requires $required; host $host_glibc"
  fi
}

# ---------------------------------------------------------------------------
# Staged artifact identity (before/after; never overwritten by an upgrade).
# ---------------------------------------------------------------------------

lifecycle_object_digest() {
  local bin="$1" line
  line="$(python3 "$TEAM1_DIR/embed_object.py" list "$bin" 2>/dev/null | head -1)"
  case "$line" in
    *sha256=*) printf '%s\n' "${line##*sha256=}" | cut -d' ' -f1 ;;
    *) printf 'unavailable\n' ;;
  esac
}

lifecycle_staged_identity() {
  local out="$1" guard_new="" object config helper
  local manifest_sha="" manifest_guard_new="" manifest_guard_bytes=""
  local manifest_old_guard="" manifest_embedded="" manifest_new_path=""
  local manifest_old_path="" manifest_sources=""
  if [ -n "${GUARD_NEW_BIN:-}" ] && [ -f "$GUARD_NEW_BIN" ]; then
    guard_new="$(sha256_of "$GUARD_NEW_BIN")"
  fi
  object="$(lifecycle_object_digest "$GUARD_BIN")"
  config="${GUARD_EXAMPLE:-}"
  if [ -n "$config" ] && [ -f "$config" ]; then
    config="$(sha256_of "$config")"
  else
    config="unavailable"
  fi
  if [ -n "${LOAD_HELPER:-}" ] && [ -f "$LOAD_HELPER" ]; then
    helper="$(sha256_of "$LOAD_HELPER")"
  else
    helper="unavailable"
  fi
  if [ -n "${GUARD_MANIFEST:-}" ] && [ -f "$GUARD_MANIFEST" ]; then
    manifest_sha="$(sha256_of "$GUARD_MANIFEST")"
    local manifest_fields
    manifest_fields="$(python3 - "$GUARD_MANIFEST" <<'PYEOF' 2>/dev/null || true
import json, sys
try:
    data = json.load(open(sys.argv[1], "r", encoding="utf-8"))
except Exception:
    raise SystemExit(0)
artifacts = data.get("artifacts") or {}
guard_new = artifacts.get("guard_new") or {}
old_guard = artifacts.get("old_guard_historical") or {}
sources = data.get("reviewed_sources") or {}
def text(value):
    return "" if value is None else str(value)
parts = [
    text(guard_new.get("sha256")),
    text(guard_new.get("bytes")),
    text(guard_new.get("embedded_object_sha256")),
    text(old_guard.get("sha256")),
    text(guard_new.get("staged_path")),
    text(old_guard.get("path")),
    "|".join(f"{k}={sources[k]}" for k in sorted(sources)),
]
print("\t".join(parts))
PYEOF
)"
    IFS=$'\t' read -r manifest_guard_new manifest_guard_bytes manifest_embedded \
      manifest_old_guard manifest_new_path manifest_old_path manifest_sources <<< "$manifest_fields"
  fi
  mkdir -p -- "$(dirname -- "$out")"
  python3 - "$out" <<PYEOF
import json, sys
json.dump({
    "generated_at": "$(now_utc)",
    "core": "$(sha256_of "$CORE_BIN")",
    "guard": "$(sha256_of "$GUARD_BIN")",
    "guard_new": "$guard_new",
    "object": "$object",
    "config": "$config",
    "helper": "$helper",
    "manifest_sha256": "$manifest_sha",
    "manifest_guard_new_sha256": "$manifest_guard_new",
    "manifest_guard_new_bytes": "$manifest_guard_bytes",
    "manifest_old_guard_sha256": "$manifest_old_guard",
    "manifest_embedded_object_sha256": "$manifest_embedded",
    "manifest_new_guard_path": "$manifest_new_path",
    "manifest_old_guard_path": "$manifest_old_path",
    "manifest_source_hashes": "$manifest_sources",
}, open(sys.argv[1], "w", encoding="utf-8"), indent=2, sort_keys=True)
PYEOF
}

# Pure comparison of two staged-identity files. Output: equal | different |
# unproven. `generated_at` is intentionally excluded; every artifact identity
# field (including the approved manifest's old/new hashes, sizes and paths)
# must match. The six artifact digests must be real 64-hex values (guard_new may
# be empty when no new binary was supplied); an unreadable digest is unproven.
lifecycle_staged_unchanged() {
  local before="$1" after="$2"
  [ -s "$before" ] && [ -s "$after" ] || { printf 'unproven\n'; return 0; }
  python3 - "$before" "$after" <<'PYEOF' 2>/dev/null || { printf 'unproven\n'; return 0; }
import json, re, sys
try:
    before = json.load(open(sys.argv[1], "r", encoding="utf-8"))
    after = json.load(open(sys.argv[2], "r", encoding="utf-8"))
except Exception:
    print("unproven")
    raise SystemExit(0)
required = ("core", "guard", "object", "config", "helper")
optional_hex = ("guard_new", "manifest_sha256", "manifest_guard_new_sha256",
                "manifest_old_guard_sha256", "manifest_embedded_object_sha256")
text_keys = ("manifest_guard_new_bytes", "manifest_new_guard_path",
             "manifest_old_guard_path", "manifest_source_hashes")
hex64 = re.compile(r"^[0-9a-f]{64}$")
for document in (before, after):
    for key in required:
        value = document.get(key)
        if not isinstance(value, str) or not hex64.match(value):
            print("unproven")
            raise SystemExit(0)
    for key in optional_hex:
        value = document.get(key)
        if value in (None, ""):
            continue
        if not isinstance(value, str) or not hex64.match(value):
            print("unproven")
            raise SystemExit(0)
keys = required + optional_hex + text_keys
if all(before.get(key) == after.get(key) for key in keys):
    print("equal")
else:
    print("different")
PYEOF
}

# ---------------------------------------------------------------------------
# Private mount namespace (same pure decision as team1, distinct marker).
# ---------------------------------------------------------------------------

lifecycle_mount_namespace_is_private() {
  local self pid1
  self="$(readlink /proc/self/ns/mnt 2>/dev/null)" || return 1
  pid1="$(readlink /proc/1/ns/mnt 2>/dev/null)" || return 1
  [ -n "$self" ] && [ -n "$pid1" ] || return 1
  [ "$self" != "$pid1" ] || return 1
  if grep -Eq ' shared:[0-9]+' /proc/self/mountinfo 2>/dev/null; then
    return 1
  fi
  return 0
}

lifecycle_ensure_private_mount_namespace() {
  local private=0 marker=0 action
  if lifecycle_mount_namespace_is_private; then
    private=1
  fi
  if [ "${!LIFECYCLE_MOUNTNS_ENV:-}" = "1" ]; then
    marker=1
  fi
  action="$(mountns_reexec_action "$private" "$marker")"
  case "$action" in
    proceed) return 0 ;;
    fail)
      die "not in a private mount namespace after re-exec; refusing to touch $NETNS_DIR"
      ;;
    reexec)
      command -v unshare >/dev/null 2>&1 || \
        die "unshare is required for the private mount namespace"
      export "$LIFECYCLE_MOUNTNS_ENV=1"
      exec unshare --mount --propagation private -- "$0" "$@"
      die "exec unshare --mount failed"
      ;;
  esac
}

# ---------------------------------------------------------------------------
# Lab netns/veth and process start/stop.
# ---------------------------------------------------------------------------

lifecycle_record_netns_ownership_gates() {
  if ! record_netns_ownership; then
    record lifecycle "netns_mount_owned" FAIL \
      "cannot attribute the $NETNS_DIR mount created by ip netns add"
    return 1
  fi
  case "$NETNS_OWNERSHIP" in
    owned)
      record lifecycle "netns_mount_owned" PASS \
        "id=$NETNS_CREATED_MOUNT_ID fstype=$NETNS_CREATED_FSTYPE"
      ;;
    preexisting)
      record lifecycle "netns_mount_preexisting" PASS \
        "id=$NETNS_BASELINE_MOUNT_ID fstype=$NETNS_BASELINE_FSTYPE; pre-existing mount is left untouched"
      ;;
    *)
      record lifecycle "netns_mount_owned" FAIL \
        "unexpected ownership outcome: $NETNS_OWNERSHIP"
      return 1
      ;;
  esac
  return 0
}

lifecycle_create_netns() {
  ip netns add "$NS_SRV" || {
    record lifecycle "isolated_netns" FAIL "netns add failed"
    return 1
  }
  track_netns "$NS_SRV"
  if ! lifecycle_record_netns_ownership_gates; then
    return 1
  fi
  ip netns add "$NS_CLI" || {
    record lifecycle "isolated_netns" FAIL "client netns add failed"
    return 1
  }
  track_netns "$NS_CLI"

  ip -n "$NS_SRV" link add "$VETH_SRV" type veth peer name "$VETH_CLI" || {
    record lifecycle "isolated_netns" FAIL "veth add failed"
    return 1
  }
  ip -n "$NS_SRV" link set "$VETH_CLI" netns "$NS_CLI" || {
    record lifecycle "isolated_netns" FAIL "veth move failed"
    return 1
  }
  ip -n "$NS_SRV" addr add "${SUBNET}.1/30" dev "$VETH_SRV" || {
    record lifecycle "isolated_netns" FAIL "server address failed"
    return 1
  }
  ip -n "$NS_CLI" addr add "${SUBNET}.2/30" dev "$VETH_CLI" || {
    record lifecycle "isolated_netns" FAIL "client address failed"
    return 1
  }
  ip -n "$NS_SRV" link set lo up || return 1
  ip -n "$NS_CLI" link set lo up || return 1
  ip -n "$NS_SRV" link set "$VETH_SRV" up || return 1
  ip -n "$NS_CLI" link set "$VETH_CLI" up || return 1
  record lifecycle "isolated_netns" PASS "$NS_SRV/$NS_CLI on ${SUBNET}.0/30"
  return 0
}

# ---------------------------------------------------------------------------
# C1: owned pidfile + fresh-child resolution.
#
# A restart reuses the same pidfile path. Reading it blindly can return the
# previous, dead PID -- or, if the OS recycled that PID, an unrelated live
# process. Registering or signalling such a PID is forbidden. The helpers below
# (1) remove only a pidfile this run owns, (2) accept a PID only when it is
# numeric, live, descended from the launcher this invocation started, fresh
# (its start time is at or after the launcher's), and (optionally) running the
# expected binary in the expected network namespace, and (3) fail hard on any
# uncertainty instead of registering an unproven PID.
# ---------------------------------------------------------------------------

# Pure: is this pidfile path owned by the run rooted at <lab_root>?
lifecycle_owned_pidfile_decision() {
  local path="$1" lab_root="$2"
  case "$path" in
    "$lab_root"/*) printf 'owned\n' ;;
    *) printf 'foreign\n' ;;
  esac
}

# Remove a pidfile before a new spawn, but only when it is inside the lab root
# and is a plain file. A foreign path or a symlink is refused, never removed.
lifecycle_prepare_owned_pidfile() {
  local path="$1" decision
  [ -n "${LAB_ROOT:-}" ] || { warn "no lab root; refusing to touch a pidfile"; return 1; }
  decision="$(lifecycle_owned_pidfile_decision "$path" "$LAB_ROOT")"
  if [ "$decision" != "owned" ]; then
    warn "refusing to remove a pidfile outside the lab root: $path"
    return 1
  fi
  if [ -L "$path" ]; then
    warn "refusing to remove a symlinked pidfile: $path"
    return 1
  fi
  rm -f -- "$path" 2>/dev/null || true
  return 0
}

# Pure: does <pid> descend from <ancestor> (or equal it)? Bounded parent walk.
lifecycle_pid_descends_from() {
  local pid="$1" ancestor="$2" hops=0 parent
  [ -n "$ancestor" ] || return 1
  case "$pid" in ''|*[!0-9]*) return 1 ;; esac
  while [ "$hops" -lt 64 ]; do
    [ "$pid" = "$ancestor" ] && return 0
    [ "$pid" -le 1 ] 2>/dev/null && return 1
    parent="$(awk '/^PPid:/{print $2}' "/proc/$pid/status" 2>/dev/null)"
    case "$parent" in ''|*[!0-9]*) return 1 ;; esac
    [ "$parent" = "$pid" ] && return 1
    pid="$parent"
    hops=$((hops + 1))
  done
  return 1
}

# A named netns entry under /run/netns is a **bind mount** (a regular file), not
# a symlink, so `readlink` returns empty and would hard-fail every real start.
# Both readers therefore report the nsfs **inode number** via `stat -L`:
# `/proc/<pid>/ns/net` is a magic symlink that `stat -L` follows to the same
# nsfs inode the bind mount carries. An empty or non-numeric result is "unproven"
# and fails closed.
#
# `LIFECYCLE_NETNS_DIR` is assigned from the host `NETNS_DIR` at source time and
# is never read from the environment, so an operator environment variable cannot
# redirect it. A pure test may reassign it directly to a temporary regular-file
# stand-in; production always resolves through `$NETNS_DIR`.
LIFECYCLE_NETNS_DIR="${NETNS_DIR:-/run/netns}"

# Pure: a usable netns identity is a positive decimal inode number.
lifecycle_netns_inode_ok() {
  case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac
  [ "$1" -gt 0 ] 2>/dev/null
}

lifecycle_proc_netns_inode() {
  local pid="$1"
  [ -n "$pid" ] || return 1
  stat -L -c '%i' -- "/proc/$pid/ns/net" 2>/dev/null || true
}

lifecycle_named_netns_inode() {
  local name="$1" dir="${2:-${LIFECYCLE_NETNS_DIR:-$NETNS_DIR}}"
  [ -n "$name" ] || return 1
  stat -L -c '%i' -- "$dir/$name" 2>/dev/null || true
}

# Pure comparison of two inode numbers. Output: match | mismatch | unproven.
# An empty/non-numeric/zero side is unproven, never a match.
lifecycle_netns_inode_matches() {
  local expected="$1" actual="$2"
  lifecycle_netns_inode_ok "$expected" || { printf 'unproven\n'; return 0; }
  lifecycle_netns_inode_ok "$actual" || { printf 'unproven\n'; return 0; }
  if [ "$expected" = "$actual" ]; then
    printf 'match\n'
  else
    printf 'mismatch\n'
  fi
}

# Resolve the fresh, live, owned child PID written by this invocation.
# Usage: lifecycle_resolve_started_pid <pidfile> <launcher_pid> <expected_exe>
#                                       <expected_netns> [deciseconds]
# Prints the PID and returns 0 only when every identity check passes; prints
# nothing and returns 1 on timeout or on any unproven/foreign PID.
lifecycle_resolve_started_pid() {
  local pidfile="$1" launcher="$2" expected_exe="$3" expected_netns="$4"
  local limit="${5:-100}" waited=0 candidate start_launcher start_child
  local want_exe="" actual_exe want_ns="" actual_ns
  start_launcher="$(proc_starttime "$launcher" 2>/dev/null || true)"
  case "$start_launcher" in ''|*[!0-9]*) return 1 ;; esac
  if [ -n "$expected_exe" ]; then
    want_exe="$(realpath -m -- "$expected_exe" 2>/dev/null || printf '%s' "$expected_exe")"
  fi
  if [ -n "$expected_netns" ]; then
    want_ns="$(lifecycle_named_netns_inode "$expected_netns")"
    lifecycle_netns_inode_ok "$want_ns" || return 1
  fi
  while [ "$waited" -lt "$limit" ]; do
    candidate="$(cat -- "$pidfile" 2>/dev/null | tr -d ' \n')"
    case "$candidate" in
      ''|*[!0-9]*) ;;
      *)
        if [ "$candidate" -gt 1 ] 2>/dev/null && [ "$candidate" != "$$" ] && \
           pid_alive "$candidate" && \
           lifecycle_pid_descends_from "$candidate" "$launcher"; then
          start_child="$(proc_starttime "$candidate" 2>/dev/null || true)"
          if [ -n "$start_child" ] && [ "$start_child" -ge "$start_launcher" ] 2>/dev/null; then
            actual_exe="$(proc_exe "$candidate")"
            if [ -z "$want_exe" ] || [ "$actual_exe" = "$want_exe" ]; then
              if [ -z "$want_ns" ]; then
                printf '%s\n' "$candidate"
                return 0
              fi
              actual_ns="$(lifecycle_proc_netns_inode "$candidate")"
              if [ "$(lifecycle_netns_inode_matches "$want_ns" "$actual_ns")" = "match" ]; then
                printf '%s\n' "$candidate"
                return 0
              fi
            fi
          fi
        fi
        ;;
    esac
    sleep 0.1
    waited=$((waited + 1))
  done
  return 1
}

# Verify a directly-executed child (e.g. Core) before it is registered.
lifecycle_require_own_child() {
  local pid="$1" expected_exe="$2" want actual
  case "$pid" in ''|*[!0-9]*) return 1 ;; esac
  [ "$pid" != "1" ] && [ "$pid" != "$$" ] || return 1
  pid_alive "$pid" || return 1
  if [ -n "$expected_exe" ]; then
    want="$(realpath -m -- "$expected_exe" 2>/dev/null || printf '%s' "$expected_exe")"
    actual="$(proc_exe "$pid")"
    [ -n "$actual" ] && [ "$actual" = "$want" ] || return 1
  fi
  return 0
}

# Bounded wait for a direct child's exec to complete (the fork/exec window).
lifecycle_wait_own_child() {
  local pid="$1" expected_exe="$2" limit="${3:-50}" waited=0
  while [ "$waited" -lt "$limit" ]; do
    lifecycle_require_own_child "$pid" "$expected_exe" && return 0
    pid_alive "$pid" || return 1
    sleep 0.1
    waited=$((waited + 1))
  done
  return 1
}

lifecycle_start_in_netns() {
  local ns="$1" pidfile="$2" outlog="$3" expected_exe="$4" expected_netns="$5"
  shift 5
  lifecycle_prepare_owned_pidfile "$pidfile" || return 1
  ip netns exec "$ns" sh -c 'echo $$ > "$0"; exec "$@"' "$pidfile" "$@" \
    > "$outlog" 2>&1 &
  LAUNCHER_PID=$!
  track_pid "$LAUNCHER_PID"
  if ! STARTED_PID="$(lifecycle_resolve_started_pid \
        "$pidfile" "$LAUNCHER_PID" "$expected_exe" "$expected_netns" \
        "${LIFECYCLE_PID_RESOLVE_DECISECONDS:-100}")"; then
    warn "child pid was empty, dead, stale, foreign or unproven; not registering it"
    stop_pid "$LAUNCHER_PID" || true
    STARTED_PID=""
    return 1
  fi
  if [ "$STARTED_PID" = "$LAUNCHER_PID" ]; then
    # The launcher exec'd in place; its identity was just verified, so the
    # recorded executable may be refreshed safely.
    refresh_exe "$LAUNCHER_PID"
  else
    track_pid "$STARTED_PID"
  fi
  return 0
}

lifecycle_start_fixture() {
  local pidfile="$LAB_ROOT/fixture/server.pid"
  lifecycle_start_in_netns "$NS_SRV" "$pidfile" "$LAB_ROOT/logs/fixture-server.log" \
    "$(command -v python3)" "$NS_SRV" \
    python3 "$TEAM1_DIR/fixture.py" server \
      --bind "${SUBNET}.1" --tcp-port "$TCP_PORT" --udp-port "$UDP_PORT" \
      --extra-udp-port "$OUT_OF_SCOPE_PORT" \
      --log "$LAB_ROOT/fixture/server.jsonl" --ready "$LAB_ROOT/fixture/ready" \
      --max-seconds "$LIFECYCLE_FIXTURE_MAX_SECONDS" || {
        record lifecycle "fixture_server_ready" FAIL "launcher failed or child identity unproven"
        return 1
      }
  FIXTURE_PID="$STARTED_PID"
  if wait_for_file "$LAB_ROOT/fixture/ready" 10; then
    record lifecycle "fixture_server_ready" PASS \
      "tcp=$TCP_PORT udp=$UDP_PORT extra=$OUT_OF_SCOPE_PORT"
    return 0
  fi
  record lifecycle "fixture_server_ready" FAIL "fixture did not become ready"
  return 1
}

lifecycle_start_guard() {
  local bin="$1" config="$2" pidfile="$LAB_ROOT/run/guard.pid"
  # The pidfile is removed before every spawn and the new PID is proven live,
  # fresh, descended from this launcher and running the expected binary in the
  # lab netns before it is registered. No blind read and no blind refresh_exe.
  lifecycle_start_in_netns "$NS_SRV" "$pidfile" "$LAB_ROOT/logs/guard.log" \
    "$bin" "$NS_SRV" "$bin" --config "$config" || return 1
  GUARD_PID="$STARTED_PID"
  return 0
}

lifecycle_start_core() {
  local api_port="$1"
  # Guard-only lab: Core's `--socket` is the Proxy control-plane UDS argument.
  # It is pointed at a lab-only path so Core can never connect to a production
  # Proxy socket, and no Proxy binary is built, started or required. The Guard
  # data plane uses `--guard-socket` and is independent of it.
  "$CORE_BIN" --socket "$LAB_ROOT/run/core-proxy-plane.sock" \
    --guard-socket "$LAB_ROOT/run/guard.sock" \
    --database "$LAB_ROOT/core/core.sqlite3" \
    --key "$LAB_ROOT/core/jwt.pem" \
    serve --snapshot "$LAB_ROOT/core/snapshot.json" \
      --listen "127.0.0.1:$api_port" \
      --origin "https://localhost:$api_port" \
    > "$LAB_ROOT/logs/core.log" 2>&1 &
  CORE_PID=$!
  if ! lifecycle_wait_own_child "$CORE_PID" "$CORE_BIN" 50; then
    warn "Core child identity is unproven; not registering pid $CORE_PID"
    stop_pid "$CORE_PID" 2>/dev/null || true
    CORE_PID=""
    return 1
  fi
  track_pid "$CORE_PID"
  if ! lifecycle_wait_api_ready "$api_port" 20; then
    return 1
  fi
  local core_uid
  core_uid="$(awk '/^Uid:/{print $2}' "/proc/$CORE_PID/status" 2>/dev/null)"
  [ -n "$core_uid" ] && [ "$core_uid" = "$LAB_UID" ] || return 1
  return 0
}

lifecycle_stop() {
  local pid="$1"
  [ -n "$pid" ] || return 0
  stop_pid "$pid"
}

lifecycle_wait_pid_exit() {
  local pid="$1" seconds="${2:-5}" waited=0
  while pid_alive "$pid" && [ "$waited" -lt $((seconds * 10)) ]; do
    sleep 0.1
    waited=$((waited + 1))
  done
  ! pid_alive "$pid"
}

lifecycle_wait_api_ready() {
  local port="$1" seconds="${2:-20}" waited=0
  while [ "$waited" -lt $((seconds * 10)) ]; do
    if ss -H -ltn "sport = :$port" 2>/dev/null | grep -q .; then
      return 0
    fi
    sleep 0.1
    waited=$((waited + 1))
  done
  return 1
}

lifecycle_wait_api_closed() {
  local port="$1" seconds="${2:-10}" waited=0
  while [ "$waited" -lt $((seconds * 10)) ]; do
    if ! ss -H -ltn "sport = :$port" 2>/dev/null | grep -q .; then
      return 0
    fi
    sleep 0.1
    waited=$((waited + 1))
  done
  return 1
}

# ---------------------------------------------------------------------------
# Read-only DB/spool waits. No writes; bounded deadlines.
# ---------------------------------------------------------------------------

lifecycle_db_total() {
  local table="$1"
  python3 - "$LAB_ROOT/core/core.sqlite3" "$table" <<'PYEOF' 2>/dev/null || echo 0
import sqlite3, sys
path, table = sys.argv[1:]
if table not in {"traffic_flows_zstd", "traffic_messages_zstd", "traffic_events_zstd"}:
    raise SystemExit(2)
con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
try:
    print(con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
finally:
    con.close()
PYEOF
}

lifecycle_wait_rows() {
  local baseline="$1" seconds="${2:-60}" waited=0 current
  while [ "$waited" -lt $((seconds * 4)) ]; do
    if [ -f "$LAB_ROOT/core/core.sqlite3" ]; then
      current="$(lifecycle_db_total traffic_messages_zstd)"
      case "$current" in ''|*[!0-9]*) current=0 ;; esac
      [ "$current" -gt "$baseline" ] && return 0
    fi
    sleep 0.25
    waited=$((waited + 1))
  done
  return 1
}

lifecycle_ack_value() {
  local epoch="$1"
  python3 - "$LAB_ROOT/core/core.sqlite3" "$epoch" <<'PYEOF' 2>/dev/null || echo ""
import sqlite3, sys
path, epoch = sys.argv[1:]
con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
try:
    row = con.execute(
        "SELECT last_committed_sequence FROM capture_ack WHERE spool_epoch_id=?",
        (epoch,),
    ).fetchone()
    print(row[0] if row else "")
finally:
    con.close()
PYEOF
}

lifecycle_wait_ack() {
  local epoch="$1" minimum="$2" seconds="${3:-60}" waited=0 current
  while [ "$waited" -lt $((seconds * 4)) ]; do
    current="$(lifecycle_ack_value "$epoch")"
    case "$current" in ''|*[!0-9]*) current=0 ;; esac
    [ "$current" -ge "$minimum" ] && return 0
    sleep 0.25
    waited=$((waited + 1))
  done
  return 1
}

# Read the durable watermark from a real hydra-capture `state.json`.
#
# The product writes a checksummed envelope (crates/hydra-capture/src/spool/
# format.rs: `STATE_VERSION = 2`, `STATE_MAX = 16 KiB`):
#   {"version":2,"checksum":N,"state":{"version":2,...,"durable_seq":40,...}}
# so `durable_seq` is nested under `state`, never at the top level. The previous
# helper read the top level, always got 0, and `lifecycle_wait_spool_durable`
# could therefore never observe an advance (the run-2 case-4 defect).
#
# Output: the decimal `state.durable_seq` and exit 0, or nothing on stdout and a
# short reason on stderr with a non-zero exit. Malformed, missing, unsupported
# version, non-object state, or a non-integer / boolean / negative / >u64
# sequence are all hard errors, never a quiet 0 (a quiet 0 would be a false
# "capture did not advance" and could mask a false positive at a 0 baseline).
readonly LIFECYCLE_SPOOL_STATE_MAX=$((16 * 1024))
readonly LIFECYCLE_SPOOL_STATE_VERSION=2

lifecycle_spool_durable() {
  local spool="$1"
  python3 - "$spool/state.json" "$LIFECYCLE_SPOOL_STATE_MAX" \
    "$LIFECYCLE_SPOOL_STATE_VERSION" <<'PYEOF'
import json, sys
U64_MAX = (1 << 64) - 1


def fail(reason):
    print(f"spool state: {reason}", file=sys.stderr)
    raise SystemExit(1)


path, max_bytes, version = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
try:
    with open(path, "rb") as handle:
        raw = handle.read(max_bytes + 1)
except OSError as error:
    fail(f"unreadable: {error}")
if len(raw) > max_bytes:
    fail("exceeds the 16 KiB bound")
try:
    envelope = json.loads(raw.decode("utf-8"))
except (UnicodeDecodeError, json.JSONDecodeError) as error:
    fail(f"invalid JSON: {error}")
if not isinstance(envelope, dict):
    fail("not a JSON object")
# `bool` is an `int` subclass in Python, so every integer check rejects it first.
if type(envelope.get("version")) is not int or envelope["version"] != version:
    fail(f"unsupported envelope version {envelope.get('version')!r}")
if type(envelope.get("checksum")) is not int:
    fail("missing integer checksum")
state = envelope.get("state")
if not isinstance(state, dict):
    fail("missing state object")
if type(state.get("version")) is not int or state["version"] != version:
    fail(f"unsupported state version {state.get('version')!r}")
value = state.get("durable_seq")
if type(value) is not int:
    fail(f"durable_seq is not an integer: {value!r}")
if value < 0 or value > U64_MAX:
    fail(f"durable_seq out of u64 range: {value}")
# The other u64 counters are validated when present (the product defaults some).
for key in ("resolved_through", "next_seq", "acked_floor", "segment_index"):
    other = state.get(key)
    if other is None:
        continue
    if type(other) is not int or other < 0 or other > U64_MAX:
        fail(f"{key} is not a u64 integer: {other!r}")
print(value)
PYEOF
}

# Wait until the spool's durable watermark advances past `minimum`.
#
# Semantics preserved: the predicate is strictly `durable_seq > minimum`, i.e. a
# real advance beyond the caller's captured baseline, not merely "> 0". A read
# error (for example the brief window during the atomic tmp+rename publish) keeps
# polling until the bounded deadline; it is never coerced to 0. At the deadline
# the failure is explicit, naming the last value or the last read error.
lifecycle_wait_spool_durable() {
  local spool="$1" minimum="$2" seconds="${3:-60}" waited=0 current reason=""
  case "$minimum" in ''|*[!0-9]*) return 1 ;; esac
  while [ "$waited" -lt $((seconds * 4)) ]; do
    if current="$(lifecycle_spool_durable "$spool" 2>/dev/null)"; then
      case "$current" in
        ''|*[!0-9]*) reason="reader produced a non-numeric value: $current" ;;
        *)
          [ "$current" -gt "$minimum" ] && return 0
          reason="durable_seq stayed at $current (baseline $minimum)"
          ;;
      esac
    else
      reason="spool state is not readable yet or is invalid"
    fi
    sleep 0.25
    waited=$((waited + 1))
  done
  warn "spool durable wait timed out after ${seconds}s: $reason"
  return 1
}

lifecycle_wait_db_stable() {
  local table="$1" seconds="${2:-20}" prev="" cur="" waited=0
  while [ "$waited" -lt $((seconds * 5)) ]; do
    cur="$(lifecycle_db_total "$table")"
    if [ -n "$prev" ] && [ "$cur" = "$prev" ]; then
      return 0
    fi
    prev="$cur"
    sleep 0.2
    waited=$((waited + 1))
  done
  return 1
}

# ---------------------------------------------------------------------------
# Auth and authenticated status/idle wrappers (password on stdin only).
# ---------------------------------------------------------------------------

lifecycle_bootstrap_user() {
  LAB_USER="lab-admin-$TOKEN"
  LAB_PASSWORD="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  lifecycle_log_command "bootstrap_user.py --user $LAB_USER (password on stdin)"
  if printf '%s\n' "$LAB_PASSWORD" | python3 "$TEAM1_DIR/bootstrap_user.py" \
        --core "$CORE_BIN" --database "$LAB_ROOT/core/core.sqlite3" \
        --key "$LAB_ROOT/core/jwt.pem" --username "$LAB_USER" \
        > "$LAB_ROOT/logs/bootstrap-user.log" 2>&1; then
    record lifecycle "lab_user_bootstrapped" PASS "lab admin user created (password on stdin)"
    return 0
  fi
  record lifecycle "lab_user_bootstrapped" FAIL "lab admin user could not be created"
  unset LAB_PASSWORD
  LAB_PASSWORD=""
  return 1
}

lifecycle_clear_password() {
  unset LAB_PASSWORD
  LAB_PASSWORD=""
}

# Persist the exact command shape without secrets. The password is only ever on
# stdin, so argv/env/log are safe to record; `--password-stdin` is a flag.
lifecycle_log_command() {
  [ -n "${LAB_ROOT:-}" ] && [ -d "$LAB_ROOT/logs" ] || return 0
  printf '%s %s\n' "$(now_utc)" "$*" >> "$LAB_ROOT/logs/commands.log"
}

lifecycle_api_status() {
  local out="$1"
  lifecycle_log_command "lifecycle.py status --out $out (password on stdin)"
  printf '%s\n' "$LAB_PASSWORD" | python3 "$SCRIPT_DIR/lifecycle.py" status \
    --base "http://127.0.0.1:$API_PORT" \
    --origin "https://localhost:$API_PORT" \
    --user "$LAB_USER" --password-stdin --out "$out" \
    > "$LAB_ROOT/logs/status.log" 2>&1
}

lifecycle_wait_guard() {
  local out="$1"
  shift
  lifecycle_log_command "lifecycle.py wait-guard --samples $out $* (password on stdin)"
  printf '%s\n' "$LAB_PASSWORD" | python3 "$SCRIPT_DIR/lifecycle.py" wait-guard \
    --base "http://127.0.0.1:$API_PORT" \
    --origin "https://localhost:$API_PORT" \
    --user "$LAB_USER" --password-stdin --samples "$out" "$@" \
    > "$LAB_ROOT/logs/wait-guard.log" 2>&1
}

lifecycle_idle_window() {
  local out="$1"
  shift
  lifecycle_log_command "lifecycle.py idle-window --out $out $* (password on stdin)"
  printf '%s\n' "$LAB_PASSWORD" | python3 "$SCRIPT_DIR/lifecycle.py" idle-window \
    --base "http://127.0.0.1:$API_PORT" \
    --origin "https://localhost:$API_PORT" \
    --user "$LAB_USER" --password-stdin --db "$LAB_ROOT/core/core.sqlite3" \
    --out "$out" "$@" > "$LAB_ROOT/logs/idle-window.log" 2>&1
}

# ---------------------------------------------------------------------------
# Snapshot / gate / acceptance wrappers.
# ---------------------------------------------------------------------------

lifecycle_snapshot() {
  local out="$1" epoch="$2"
  lifecycle_log_command "lifecycle.py snapshot --epoch $epoch --out $out"
  python3 "$SCRIPT_DIR/lifecycle.py" snapshot \
    --db "$LAB_ROOT/core/core.sqlite3" --epoch "$epoch" \
    --spool-dir "$LAB_ROOT/guard/spool" --out "$out" \
    > "$LAB_ROOT/logs/snapshot.log" 2>&1
}

lifecycle_gates() {
  local out="$1"
  shift
  lifecycle_log_command "lifecycle.py gates --case $CASE --out $out $*"
  python3 "$SCRIPT_DIR/lifecycle.py" gates \
    --case "$CASE" \
    --before-api "$LAB_ROOT/artifacts/before-api.json" \
    --after-api "$LAB_ROOT/artifacts/after-api.json" \
    --before-db "$LAB_ROOT/artifacts/before-db.json" \
    --after-db "$LAB_ROOT/artifacts/after-db.json" \
    --spool-dir "$LAB_ROOT/guard/spool" \
    --object-sha "$OBJECT_SHA" \
    --guard-sha "$GUARD_SHA" \
    --guard-new-sha "${GUARD_NEW_SHA:-}" \
    --out "$out" "$@" > "$LAB_ROOT/logs/gates.log" 2>&1 || return 1
  local gate result reason
  while IFS=$'\t' read -r gate result reason; do
    [ -n "$gate" ] || continue
    reason="${reason//$'\t'/ }"
    reason="${reason//$'\n'/ }"
    record lifecycle "$gate" "$result" "$reason"
  done < "$out"
  return 0
}

lifecycle_acceptance() {
  local -a paths=()
  local path
  for path in "$@"; do
    paths+=(--status "$path")
  done
  python3 "$SCRIPT_DIR/lifecycle.py" acceptance --case "$CASE" "${paths[@]}"
}

lifecycle_matrix() {
  local -a paths=()
  local path
  for path in "$@"; do
    paths+=(--status "$path")
  done
  python3 "$SCRIPT_DIR/lifecycle.py" matrix "${paths[@]}"
}

lifecycle_fill_missing_not_run() {
  local phase="$1" reason="$2" spec alt present
  while IFS= read -r spec; do
    [ -n "$spec" ] || continue
    present=0
    IFS='|' read -r -a alts <<< "$spec"
    for alt in "${alts[@]}"; do
      if grep -Fq $'\t'"$alt"$'\t' "$RESULTS_FILE" 2>/dev/null; then
        present=1
        break
      fi
    done
    [ "$present" -eq 1 ] && continue
    record "$phase" "${alts[0]}" "NOT RUN" "$reason"
  done < <(python3 "$SCRIPT_DIR/lifecycle.py" gate-names --case "$CASE" --phase "$phase" 2>/dev/null)
}

# ---------------------------------------------------------------------------
# Fixture traffic and the byte-exact round-trip verifier.
# ---------------------------------------------------------------------------

lifecycle_run_client() {
  local scope="$1" log="$2"
  lifecycle_log_command "fixture.py client --scope $scope --transport tcp --log $log"
  ip netns exec "$NS_CLI" timeout 60s python3 "$TEAM1_DIR/fixture.py" client \
    --connect "${SUBNET}.1" --tcp-port "$TCP_PORT" --udp-port "$UDP_PORT" \
    --scope "$scope" --transport tcp \
    --out-of-scope-port "$OUT_OF_SCOPE_PORT" \
    --zero-src-port "$ZERO_SRC_PORT" \
    --log "$log" --max-seconds 30 \
    > "$LAB_ROOT/logs/client-$scope.log" 2>&1
}

lifecycle_fixture_round_trip() {
  local gate="$1" client_log="$2" out_log="$3"
  if python3 "$TEAM1_DIR/verify.py" fixture \
        --server-log "$LAB_ROOT/fixture/server.jsonl" \
        --client-log "$client_log" \
        --out-of-scope-log "$out_log" \
        --transport tcp \
        --marker "$LIFECYCLE_MARKER_TEXT" \
        > "$LAB_ROOT/artifacts/fixture.json" 2> "$LAB_ROOT/logs/fixture-verify.log"; then
    record lifecycle "$gate" PASS "exact bytes round-tripped; out-of-scope exchange exercised"
  else
    record lifecycle "$gate" FAIL "fixture evidence failed; see artifacts/fixture.json"
  fi
}

# ---------------------------------------------------------------------------
# Host hygiene, unowned-process check and cleanup.
# ---------------------------------------------------------------------------

# Host hygiene is a two-phase, external operator attestation.
#
# A truthful after-measurement cannot exist when the driver starts, so the driver
# must never compare two argv digests (that would let an operator copy the before
# value into the after slot). The driver records the gate exactly once as a
# NOT RUN "pending" row; `lifecycle.py finalize`, run after owned cleanup and an
# independent host measurement, binds the raw status hash + before/after evidence
# into an attestation that `acceptance`/`matrix` consume. The in-namespace
# baseline is explicitly not a host digest.
lifecycle_record_host_hygiene_pending() {
  record lifecycle "host_hygiene_operator" "NOT RUN" \
    "pending external operator attestation; run lifecycle.py finalize after owned cleanup and an independent host measurement"
}

# POSTFLIGHT producer: truthful only after `cleanup_owned`, and called before the
# postflight fill so exactly one row is recorded.
lifecycle_no_unowned_lab_process() {
  local hits
  hits="$(pgrep -f -- "$LAB_ROOT/" 2>/dev/null | grep -vx -e "$$" -e "${PPID:-0}" || true)"
  if [ -z "$hits" ]; then
    record postflight "no_unowned_lab_process" PASS "no process still references $LAB_ROOT/"
  else
    record postflight "no_unowned_lab_process" FAIL \
      "process(es) still reference $LAB_ROOT/: $(printf '%s' "$hits" | tr '\n' ' ')"
  fi
}

lifecycle_on_exit() {
  local rc="$1" marker_ok="no" decision hits
  trap - EXIT INT TERM
  lifecycle_clear_password
  say ""
  say "## cleanup"
  cleanup_owned || true
  if [ "${OWNED_LAB_CREATED:-0}" -eq 1 ] && [ -f "$LAB_ROOT/$LIFECYCLE_MARKER_NAME" ] && \
     grep -Fq -- "$LIFECYCLE_MARKER_VALUE" "$LAB_ROOT/$LIFECYCLE_MARKER_NAME"; then
    marker_ok="yes"
  fi
  decision="$(should_remove_lab "${REMOVE_LAB:-0}" "${KEEP_LAB:-0}" "$rc" "$marker_ok")"
  if [ "$decision" = "yes" ]; then
    hits="$(pgrep -f -- "$LAB_ROOT/" 2>/dev/null | grep -vx -e "$$" -e "${PPID:-0}" || true)"
    if [ -n "$hits" ]; then
      warn "refusing to remove lab: process(es) still reference $LAB_ROOT/"
      say "lab kept:  $LAB_ROOT"
    else
      rm -rf -- "$LAB_ROOT" && say "lab removed: $LAB_ROOT"
    fi
  else
    say "lab kept:  $LAB_ROOT (evidence; pass --remove-lab on a green run to delete)"
  fi
  exit "$rc"
}

lifecycle_install_cleanup_trap() {
  trap 'lifecycle_on_exit $?' EXIT INT TERM
}

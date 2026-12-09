#!/usr/bin/env bash
# Self-contained lab helpers for the M2 approved Unix collector gate.
#
# Reuses the read-only M1 `mirror_lab.sh` for generic Team2 identity, host
# digests, netns ownership, PID identity, bounded cgroup checks and loopback
# port allocation. It deliberately defines its own lab prefix, marker, scope and
# collector-specific pure decisions: the M1 constants are readonly and name a
# different lab, so they must not be reused as-is.
#
# Everything here is either pure (unit-tested by test_shell.sh) or a thin local
# observation. Nothing here is executed by the pure test suite.

COLLECTOR_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COLLECTOR_M1_LIB="$(cd "$COLLECTOR_DIR/../guard-mirror" && pwd)/mirror_lab.sh"
# shellcheck source=../guard-mirror/mirror_lab.sh
source "$COLLECTOR_M1_LIB"

readonly COLLECTOR_LAB_PREFIX="/root/hydra-mirror-collector-"
readonly COLLECTOR_EVIDENCE_PREFIX="/root/hydra-mirror-collector-evidence-"
readonly COLLECTOR_MARKER_NAME="COLLECTOR-LAB-MARKER"
readonly COLLECTOR_MARKER_VALUE="hydra-mirror-collector-lab"
readonly COLLECTOR_CONFIRM_ENV="HYDRA_GUARD_MIRROR_COLLECTOR_CONFIRM"
readonly COLLECTOR_MOUNTNS_ENV="_HYDRA_GUARD_MIRROR_COLLECTOR_PRIVATE_MNTNS"
readonly COLLECTOR_SCOPE="guard-mirror-collector"
readonly COLLECTOR_TEAM2_ADDRESS="10.58.57.3"
readonly COLLECTOR_TEAM2_VMID="722"
readonly COLLECTOR_MAX_MEMORY_BYTES=$((2 * 1024 * 1024 * 1024))
readonly COLLECTOR_MAX_CPU_QUOTA=200000  # 200% in cgroup v2 cpu.max notation
readonly COLLECTOR_OUT_OF_SCOPE_PORT=21999
readonly COLLECTOR_ID="lab-collector"
readonly COLLECTOR_FIXTURE_SCRIPT_REL="../guard-team1/fixture.py"
readonly COLLECTOR_BOOTSTRAP_SCRIPT_REL="../guard-team1/bootstrap_user.py"
readonly COLLECTOR_M1_API_REL="../guard-mirror/mirror_api.py"

# Netns baseline state (initialised so a failure before setup_netns can still
# write a truthful lab state without an unbound-variable error).
NETNS_BASELINE_PRESENT=0
NETNS_BASELINE_MOUNT_ID=""
NETNS_BASELINE_FSTYPE=""
NETNS_BASELINE_DIR_PRESENT=0
NETNS_CREATED_MOUNT_ID=""
NETNS_CREATED_FSTYPE=""
NETNS_OWNED_MOUNT_REMOVED=0

# ---------------------------------------------------------------------------
# Pure: lab/evidence/socket/peer decisions.
# ---------------------------------------------------------------------------

collector_lab_root_decision() {
  local root="$1" exists="$2" symlink="$3" shape
  shape="$(owned_prefix_child "$root" "$COLLECTOR_LAB_PREFIX")"
  if [ "$shape" != "ok" ]; then printf '%s\n' "$shape"; return 0; fi
  if [ "$symlink" = "1" ]; then printf 'symlink\n'; return 0; fi
  if [ "$exists" = "1" ]; then printf 'exists\n'; return 0; fi
  printf 'ok\n'
}

collector_evidence_root_decision() {
  local root="$1" exists="$2" symlink="$3"
  case "$root" in
    "${COLLECTOR_EVIDENCE_PREFIX}"*) ;;
    *) printf 'outside\n'; return 0 ;;
  esac
  if [ "$symlink" = "1" ]; then printf 'symlink\n'; return 0; fi
  if [ "$exists" = "1" ]; then printf 'exists\n'; return 0; fi
  printf 'ok\n'
}

collector_lab_root_removable() {
  local root="$1" exists="$2" symlink="$3" shape
  shape="$(owned_prefix_child "$root" "$COLLECTOR_LAB_PREFIX")"
  if [ "$shape" != "ok" ]; then printf '%s\n' "$shape"; return 0; fi
  if [ "$symlink" = "1" ]; then printf 'symlink\n'; return 0; fi
  if [ "$exists" != "1" ]; then printf 'missing\n'; return 0; fi
  printf 'ok\n'
}

collector_remove_lab_allowed() {
  local remove="$1" keep="$2" rc="$3" marker="$4" live_refs="$5"
  if [ "$live_refs" != "0" ]; then printf 'no\n'; return 0; fi
  should_remove_lab "$remove" "$keep" "$rc" "$marker"
}

# Pure: a collector socket path is acceptable only when it is absolute, at most
# 100 bytes, has no `.`/`..`, the parent is a 0700 real directory and the socket
# is 0600. Inputs are observations, not assumptions.
collector_socket_path_decision() {
  local path="$1" parent_mode="$2" socket_mode="$3" parent_is_dir="$4" parent_is_symlink="$5"
  local socket_is_symlink="$6" length
  case "$path" in
    /*) ;;
    *) printf 'outside\n'; return 0 ;;
  esac
  length="${#path}"
  if [ "$length" -gt 100 ]; then printf 'too_long\n'; return 0; fi
  case "/$path/" in
    */../*|*/./*) printf 'traversal\n'; return 0 ;;
  esac
  if [ "$parent_is_symlink" = "1" ]; then printf 'parent_symlink\n'; return 0; fi
  if [ "$parent_is_dir" != "1" ]; then printf 'parent_not_dir\n'; return 0; fi
  if [ "$parent_mode" != "700" ]; then printf 'parent_mode\n'; return 0; fi
  if [ "$socket_is_symlink" = "1" ]; then printf 'socket_symlink\n'; return 0; fi
  if [ "$socket_mode" != "600" ]; then printf 'socket_mode\n'; return 0; fi
  printf 'ok\n'
}

# Pure: the product requires an explicit expected uid; a different uid is
# refused. This is a decision model, not an OS SO_PEERCRED observation.
collector_peer_uid_decision() {
  local expected="$1" actual="$2"
  case "$expected" in ''|*[!0-9]*) printf 'refuse\n'; return 0 ;; esac
  case "$actual" in ''|*[!0-9]*) printf 'refuse\n'; return 0 ;; esac
  if [ "$expected" = "$actual" ]; then printf 'accept\n'; else printf 'refuse\n'; fi
}

# Pure: the positive cases run before the mismatch case so a same-uid success is
# established first. `all` is not an acceptance phase; acceptance is the five
# reports through collector_acceptance.py.
collector_case_sequence() {
  local phase="$1"
  case "$phase" in
    all)
      printf '%s\n' collector-off collector-on-tcp collector-on-udp \
        collector-peer-uid-mismatch collector-negatives
      ;;
    collector-off|collector-on-tcp|collector-on-udp|collector-peer-uid-mismatch|collector-negatives)
      printf '%s\n' "$phase"
      ;;
    *) return 1 ;;
  esac
}

collector_is_acceptance_phase() {
  case "$1" in
    collector) return 0 ;;
    *) return 1 ;;
  esac
}

collector_marker_ok() {
  [ -n "${LAB_ROOT:-}" ] && [ -f "$LAB_ROOT/$COLLECTOR_MARKER_NAME" ] && \
    grep -Fq -- "$COLLECTOR_MARKER_VALUE" "$LAB_ROOT/$COLLECTOR_MARKER_NAME"
}

collector_marker_write() {
  local path="$LAB_ROOT/$COLLECTOR_MARKER_NAME"
  printf 'lab=%s\nvalue=%s\nscope=%s\n' "$LAB_ROOT" "$COLLECTOR_MARKER_VALUE" \
    "$COLLECTOR_SCOPE" > "$path"
  chmod 0600 -- "$path"
}

collector_lab_has_live_refs() {
  local hits
  hits="$(pgrep -f -- "$LAB_ROOT/" 2>/dev/null | grep -vx -- "$$" || true)"
  [ -n "$hits" ] && printf '1\n' || printf '0\n'
}

# Create the owned lab/evidence tree, including `$LAB_ROOT/run`, which the
# Guard/Core pid files and the protected socket live in. Pure over the two
# passed roots (no prefix policy here; the caller applies that first). Returns
# non-zero if any directory could not be created.
collector_create_roots() {
  local lab_root="$1" evidence_root="$2"
  [ -n "$lab_root" ] && [ -n "$evidence_root" ] || return 1
  mkdir -m 0700 -p -- "$lab_root" "$evidence_root" || return 1
  mkdir -m 0700 -p -- \
    "$evidence_root/artifacts" "$evidence_root/logs" "$evidence_root/fixture" \
    "$evidence_root/guard" "$evidence_root/core" \
    "$lab_root/run" "$lab_root/guard" "$lab_root/core" "$lab_root/fixture" || return 1
  # `mkdir -p` does not tighten an existing directory's mode; enforce 0700.
  chmod 0700 -- "$lab_root/run" || return 1
  return 0
}

# Refuse a transient numeric uid/gid that already exists as an account or owns a
# running process. No fallback: the caller derives one deterministic value and
# must stop if it is taken. Read-only observation (getent / proc / pgrep).
#
# Fail-closed error semantics: `getent` exit 0 = found, 2 = not found, anything
# else (missing binary, NSS error) = `unknown`; `pgrep` exit 0 = in use, 1 = none,
# anything else = `unknown`. An `unknown` verdict is refused by the caller, never
# treated as "free".
collector_transient_uid_available() {
  local uid="$1" gid="$2" rc
  case "$uid" in ''|*[!0-9]*) printf 'invalid\n'; return 0 ;; esac
  case "$gid" in ''|*[!0-9]*) printf 'invalid\n'; return 0 ;; esac
  getent passwd "$uid" >/dev/null 2>&1; rc=$?
  case "$rc" in
    0) printf 'uid_exists\n'; return 0 ;;
    2) ;;
    *) printf 'unknown\n'; return 0 ;;
  esac
  getent group "$gid" >/dev/null 2>&1; rc=$?
  case "$rc" in
    0) printf 'gid_exists\n'; return 0 ;;
    2) ;;
    *) printf 'unknown\n'; return 0 ;;
  esac
  pgrep -u "$uid" >/dev/null 2>&1; rc=$?
  case "$rc" in
    0) printf 'uid_in_use\n'; return 0 ;;
    1) ;;
    *) printf 'unknown\n'; return 0 ;;
  esac
  printf 'ok\n'
}

# The real uid of a live process, read from /proc/<pid>/status. A missing or
# unreadable process is a hard failure (no numeric fallback, no "id -u <pid>"
# username confusion).
collector_proc_uid() {
  local pid="$1" uid
  case "$pid" in ''|*[!0-9]*) return 1 ;; esac
  [ -r "/proc/$pid/status" ] || return 1
  uid="$(awk '/^Uid:/{print $2; exit}' "/proc/$pid/status" 2>/dev/null)" || return 1
  case "$uid" in ''|*[!0-9]*) return 1 ;; esac
  printf '%s\n' "$uid"
}

# Collector-specific live-ref count via the fixture scanner (/proc cmdline +
# this exact socket path). Core/Guard/fixture-server argv never names
# `collector_fixture.py`, so they are not counted; an unreadable /proc is
# reported as an error, never a silent zero. Prints a compact JSON object.
# Wait for the fixture's ready file to hold a complete JSON document (it is
# pre-opened empty before the drop and written after `listen()`), so a mere
# empty file never signals readiness.
collector_wait_ready() {
  local path="$1" seconds="${2:-10}" waited=0
  while [ "$waited" -lt $((seconds * 10)) ]; do
    if [ -s "$path" ] && python3 -c \
        'import json,sys
d=json.load(open(sys.argv[1]))
sys.exit(0 if d.get("schema") and "listen_uid" in d else 1)' "$path" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
    waited=$((waited + 1))
  done
  return 1
}

collector_fixture_live_refs() {
  local socket_path="$1" out rc
  out="$(python3 "${COLLECTOR_DIR}/collector_fixture.py" live-refs --socket "$socket_path" 2>/dev/null)"
  rc=$?
  if [ "$rc" != "0" ] || [ -z "$out" ]; then
    printf '{"count":null,"error":"scanner_unavailable","source":"proc-cmdline"}\n'
    return 0
  fi
  printf '%s\n' "$out"
}

collector_remove_owned_lab() {
  local decision before after normalised link=0
  before=0; [ -e "$LAB_ROOT" ] && before=1
  [ -L "$LAB_ROOT" ] && link=1
  decision="$(collector_lab_root_removable "$LAB_ROOT" "$before" "$link")"
  if [ "$decision" != "ok" ]; then
    warn "refusing to remove lab: $decision ($LAB_ROOT)"
    return 1
  fi
  normalised="$(realpath -m -- "$LAB_ROOT" 2>/dev/null)" || normalised=""
  if [ -z "$normalised" ] || [ "$normalised" != "$LAB_ROOT" ]; then
    warn "refusing to remove lab: path is not normalised"
    return 1
  fi
  rm -rf --one-file-system -- "$LAB_ROOT" 2>/dev/null || true
  after=0; [ -e "$LAB_ROOT" ] && after=1
  if [ "$after" = "1" ]; then
    warn "lab root still exists after rm -rf; preserving it"
    return 1
  fi
  return 0
}

collector_cleanup_owned() {
  local rc=0 pid ns
  [ "${COLLECTOR_CLEANED:-0}" -eq 1 ] && return 0
  for pid in "${OWNED_PIDS[@]:-}"; do
    [ -n "$pid" ] || continue
    stop_pid "$pid" || { warn "owned pid $pid survived or changed identity"; rc=1; }
  done
  for ns in "${OWNED_NETNS[@]:-}"; do
    [ -n "$ns" ] || continue
    ip netns del "$ns" 2>/dev/null || true
  done
  cleanup_netns_mount || rc=1
  [ -n "${LAB_ROOT:-}" ] && [ -f "$LAB_ROOT/core/jwt.pem" ] && rm -f -- "$LAB_ROOT/core/jwt.pem"
  [ -n "${EVIDENCE_ROOT:-}" ] && [ -f "$EVIDENCE_ROOT/token.json" ] && \
    rm -f -- "$EVIDENCE_ROOT/token.json"
  COLLECTOR_CLEANED=1
  return "$rc"
}

collector_finalize_lab_state() {
  local mode="$1" live_refs removed=false marker=false netns_match current_present=0
  local current_id="" current_fstype=""
  if [ "$mode" != "keep" ]; then
    if [ -n "${LAB_ROOT:-}" ]; then
      if collector_remove_lab_allowed "${REMOVE_LAB:-1}" "${KEEP_LAB:-0}" 0 \
          "$(collector_marker_ok && echo yes || echo no)" \
          "$(collector_lab_has_live_refs)"; then
        if collector_remove_owned_lab; then removed=true; fi
      fi
    fi
  fi
  [ -n "${LAB_ROOT:-}" ] && [ -e "$LAB_ROOT" ] && removed=false
  marker=true; [ -n "${LAB_ROOT:-}" ] && [ -e "$LAB_ROOT/$COLLECTOR_MARKER_NAME" ] && marker=false
  live_refs="$(collector_lab_has_live_refs)"
  netns_mount_present && current_present=1
  current_id="$(netns_mount_id)"
  current_fstype="$(netns_mount_fstype)"
  netns_match="$(netns_state_matches_baseline "$NETNS_BASELINE_PRESENT" \
    "$NETNS_BASELINE_MOUNT_ID" "$NETNS_BASELINE_FSTYPE" "$current_present" \
    "$current_id" "$current_fstype" "${NETNS_OWNED_MOUNT_REMOVED:-0}")"
  if [ "$netns_match" = "match" ]; then
    netns_match=true
  else
    netns_match=false
  fi
  write_lab_state "$removed" "$marker" "$([ "$live_refs" = "0" ] && echo true || echo false)" \
    "$netns_match"
}

collector_on_exit() {
  local rc="$1"
  trap - EXIT INT TERM
  say ""
  say "## cleanup"
  if [ "${COLLECTOR_FINALIZED:-0}" -eq 1 ]; then
    exit "$rc"
  fi
  collector_cleanup_owned || true
  if [ -n "${ARTIFACTS_DIR:-}" ] && [ -d "${ARTIFACTS_DIR:-}" ]; then
    if [ "${CASE_STARTED:-0}" -eq 1 ]; then
      compare_baseline || true
      if [ -n "${MIRROR_API:-}" ] && [ -f "${MIRROR_API:-}" ]; then
        if ! python3 "$MIRROR_API" sanitize-evidence --root "$EVIDENCE_ROOT" \
            --out "$ARTIFACTS_DIR/sanitize.json" > "$EVIDENCE_ROOT/logs/sanitize.log" 2>&1; then
          warn "evidence sanitisation failed; keeping the lab and refusing verification"
          collector_finalize_lab_state keep
          say "evidence:  $EVIDENCE_ROOT"
          exit 1
        fi
      fi
      collector_finalize_lab_state keep
      if declare -F collector_run_verification >/dev/null 2>&1; then
        collector_run_verification || true
      fi
      say "evidence:  $EVIDENCE_ROOT"
      exit 1
    fi
    collector_finalize_lab_state keep
  fi
  say "evidence:  ${EVIDENCE_ROOT:-<none>}"
  exit "$rc"
}

collector_install_cleanup_trap() {
  trap 'collector_on_exit $?' EXIT INT TERM
}

# ---------------------------------------------------------------------------
# Team2 identity / scope / mount namespace.
# ---------------------------------------------------------------------------

collector_team2_identity_check() {
  local addrs
  require_cmd ip
  addrs="$(ip -o -4 addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1)"
  printf '%s\n' "$addrs" | grep -Fxq -- "$COLLECTOR_TEAM2_ADDRESS" || \
    die "host does not own $COLLECTOR_TEAM2_ADDRESS; refusing to treat this as Team2"
  if printf '%s\n' "$addrs" | grep -Fxq -- "10.58.57.1"; then
    die "host also owns 10.58.57.1 (Team1); refusing a mixed host"
  fi
  say "identity: $COLLECTOR_TEAM2_ADDRESS is present; Team1 address absent"
}

collector_approved_scope_check() {
  local file="$1" expected_vmid="$2" meta uid mode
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
    die "approved scope must be a private root-owned file (0600/0400); got mode=$mode uid=$uid"
  grep -Fxq "scope=$COLLECTOR_SCOPE" "$file" || \
    die "approved scope must declare scope=$COLLECTOR_SCOPE"
  grep -Fxq "team=team2" "$file" || die "approved scope must declare team=team2"
  grep -Fxq "address=$COLLECTOR_TEAM2_ADDRESS" "$file" || \
    die "approved scope must declare address=$COLLECTOR_TEAM2_ADDRESS"
  grep -Fxq "vmid=$expected_vmid" "$file" || \
    die "approved scope must declare vmid=$expected_vmid"
  grep -Fxq "authorized=yes" "$file" || die "approved scope must declare authorized=yes"
  grep -Eq '^operator=[^[:space:]].*$' "$file" || die "approved scope must name the operator"
  say "scope:     private root-owned Team2 attestation accepted ($file)"
}

collector_mount_namespace_is_private() {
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

collector_ensure_private_mount_namespace() {
  local private=0 marker=0
  if collector_mount_namespace_is_private; then private=1; fi
  if [ "${!COLLECTOR_MOUNTNS_ENV:-}" = "1" ]; then marker=1; fi
  if [ "$private" = "1" ]; then
    return 0
  fi
  if [ "$marker" = "1" ]; then
    die "not in a private mount namespace after re-exec; refusing to touch /run/netns"
  fi
  command -v unshare >/dev/null 2>&1 || die "unshare is required for the private mount namespace"
  [ -n "${DRIVER_PATH:-}" ] && [ -r "$DRIVER_PATH" ] || \
    die "the driver script path is not a readable file: ${DRIVER_PATH:-<unset>}"
  export "$COLLECTOR_MOUNTNS_ENV=1"
  exec unshare --mount --propagation private -- bash -- "$DRIVER_PATH" "$@"
  die "exec unshare --mount failed"
}

# ---------------------------------------------------------------------------
# Core serve argv with an optional operator operations file.
# ---------------------------------------------------------------------------

collector_core_serve_argv() {
  local core="$1" socket="$2" guard_socket="$3" database="$4" key="$5" snapshot="$6"
  local port="$7" operations="$8"
  api_port_valid "$port" || return 1
  if [ -n "$operations" ]; then
    printf '%s\0' "$core" --socket "$socket" --guard-socket "$guard_socket" \
      --database "$database" --key "$key" serve --snapshot "$snapshot" \
      --operations "$operations" --listen "127.0.0.1:$port" --origin "https://localhost:$port"
  else
    printf '%s\0' "$core" --socket "$socket" --guard-socket "$guard_socket" \
      --database "$database" --key "$key" serve --snapshot "$snapshot" \
      --listen "127.0.0.1:$port" --origin "https://localhost:$port"
  fi
}

# ---------------------------------------------------------------------------
# Pins and bounded observations.
# ---------------------------------------------------------------------------

collector_pin() {
  local name="$1"
  python3 "$COLLECTOR_DIR/collector_config.py" pin --name "$name"
}

collector_binary_pin_check() {
  local path="$1" expected="$2" actual
  [ -f "$path" ] || die "binary missing: $path"
  actual="$(sha256_of "$path")"
  [ "$actual" = "$expected" ] || \
    die "binary hash mismatch for $path: actual=$actual expected=$expected"
  printf '%s\n' "$actual"
}

collector_socket_observe() {
  local path="$1" parent parent_mode socket_mode parent_is_dir=0 parent_is_symlink=0
  local socket_is_symlink=0 socket_exists=0
  parent="$(dirname -- "$path")"
  if [ -L "$parent" ]; then parent_is_symlink=1; fi
  if [ -d "$parent" ] && [ ! -L "$parent" ]; then
    parent_is_dir=1
    parent_mode="$(stat -c '%a' -- "$parent" 2>/dev/null || echo 000)"
  else
    parent_mode="000"
  fi
  if [ -e "$path" ] || [ -L "$path" ]; then
    socket_exists=1
    if [ -L "$path" ]; then socket_is_symlink=1; fi
    socket_mode="$(stat -c '%a' -- "$path" 2>/dev/null || echo 000)"
  else
    socket_mode="000"
  fi
  printf 'path=%s\nparent=%s\nparent_mode=%s\nparent_is_dir=%s\nparent_is_symlink=%s\nsocket_exists=%s\nsocket_mode=%s\nsocket_is_symlink=%s\n' \
    "$path" "$parent" "$parent_mode" "$parent_is_dir" "$parent_is_symlink" \
    "$socket_exists" "$socket_mode" "$socket_is_symlink"
}
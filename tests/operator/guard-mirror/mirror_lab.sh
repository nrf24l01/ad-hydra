#!/usr/bin/env bash
# Self-contained lab helpers for the Team2 Guard mirroring gate.
#
# This file is sourced by `driver.sh` and by `test_shell.sh`. It deliberately
# does NOT source `tests/operator/guard-team1/lib.sh`: that file declares
# readonly Team1 constants (`TEAM1_ADDRESS=10.58.57.1`, the Team1 lab prefix and
# markers) at load time, so sourcing it on Team2 could neither be repointed nor
# honestly relabelled. The *design* is reused (identity-checked PIDs, mount
# namespace ownership, host digests), not the file.
#
# Everything here is either pure (unit-tested by test_shell.sh) or a thin
# observation of the local host. Nothing here is executed by the test suite.

# ---------------------------------------------------------------------------
# Constants.
# ---------------------------------------------------------------------------

# The exact authorized runtime host. A wildcard or a host that merely looks
# similar is refused.
readonly MIRROR_TEAM2_ADDRESS="10.58.57.3"
readonly MIRROR_TEAM2_VMID="722"
# The other team's address; if this host owns it, it is the wrong host.
readonly MIRROR_TEAM1_ADDRESS="10.58.57.1"
readonly MIRROR_LAB_PREFIX="/root/hydra-mirror-"
readonly MIRROR_EVIDENCE_PREFIX="/root/hydra-mirror-evidence-"
readonly MIRROR_MARKER_NAME="LAB-MARKER"
readonly MIRROR_MARKER_VALUE="hydra-mirror-lab"
readonly MIRROR_MOUNTNS_ENV="_HYDRA_GUARD_MIRROR_PRIVATE_MNTNS"
readonly MIRROR_CONFIRM_ENV="HYDRA_GUARD_MIRROR_CONFIRM"
readonly NETNS_DIR="/run/netns"
readonly MAX_MEMORY_BYTES=$((2 * 1024 * 1024 * 1024))
readonly OUT_OF_SCOPE_PORT=21999
readonly FIXTURE_SCRIPT_REL="../guard-team1/fixture.py"
readonly BOOTSTRAP_SCRIPT_REL="../guard-team1/bootstrap_user.py"

# Host digest manifest: `<gate item>:<file>`. capture_snapshot hashes exactly
# these names and compare_baseline looks up exactly the same names.
readonly MIRROR_SNAPSHOT_FILES=(
  "listeners:listeners.txt"
  "containers:containers.txt"
  "routes:routes.txt"
  "bpf_progs:bpf-progs.txt"
  "bpf_links:bpf-links.txt"
  "bpf_pins:bpf-pins.txt"
  "qdisc:qdisc.txt"
  "iptables:iptables.normalized.txt"
  "nft:nft.normalized.txt"
  "mounts:mounts.txt"
)

# ---------------------------------------------------------------------------
# Small utilities.
# ---------------------------------------------------------------------------

say() { printf '%s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*" >&2; }
die() { printf 'REFUSED: %s\n' "$*" >&2; exit 2; }
now_utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }

require_cmd() {
  local name
  for name in "$@"; do
    command -v "$name" >/dev/null 2>&1 || die "required command missing: $name"
  done
}

require_root() {
  [ "$(id -u)" -eq 0 ] || die "this driver must run as root inside the bounded lab scope"
}

sha256_of() { sha256sum -- "$1" | cut -d' ' -f1; }

# ---------------------------------------------------------------------------
# Pure: lab-root decision. Only a fresh path under the mirror prefix is usable.
# ---------------------------------------------------------------------------

# Pure: is `root` an absolute strict direct child of `prefix` (non-empty
# suffix, no `.`/`..` component)? Shared by creation and removal so a path can
# never be created but refused removal, or vice versa.
owned_prefix_child() {
  local root="$1" prefix="$2" prefix_parent prefix_base parent base
  case "$root" in
    /*) ;;
    *) printf 'outside\n'; return 0 ;;
  esac
  case "/$root/" in
    */../*|*/./*) printf 'traversal\n'; return 0 ;;
  esac
  prefix_parent="$(dirname -- "$prefix")"
  prefix_base="$(basename -- "$prefix")"
  parent="$(dirname -- "$root")"
  base="$(basename -- "$root")"
  if [ "$parent" != "$prefix_parent" ]; then printf 'outside\n'; return 0; fi
  case "$base" in
    "${prefix_base}"?*) ;;
    *) printf 'outside\n'; return 0 ;;
  esac
  printf 'ok\n'
}

mirror_lab_root_decision() {
  local root="$1" exists="$2" symlink="$3" shape
  shape="$(owned_prefix_child "$root" "$MIRROR_LAB_PREFIX")"
  if [ "$shape" != "ok" ]; then printf '%s\n' "$shape"; return 0; fi
  if [ "$symlink" = "1" ]; then printf 'symlink\n'; return 0; fi
  if [ "$exists" = "1" ]; then printf 'exists\n'; return 0; fi
  printf 'ok\n'
}

# Pure: evidence root must live under its own prefix so `pgrep -f "$LAB_ROOT/"`
# can never match it and so evidence survives lab removal.
mirror_evidence_root_decision() {
  local root="$1" exists="$2" symlink="$3"
  case "$root" in
    "${MIRROR_EVIDENCE_PREFIX}"*) ;;
    *) printf 'outside\n'; return 0 ;;
  esac
  if [ "$symlink" = "1" ]; then printf 'symlink\n'; return 0; fi
  if [ "$exists" = "1" ]; then printf 'exists\n'; return 0; fi
  printf 'ok\n'
}

# ---------------------------------------------------------------------------
# Pure: cgroup bound parsing. The lab must run inside a 2 GiB / 200% scope.
# ---------------------------------------------------------------------------

memory_bound_ok() {
  local value="$1"
  if [ "$value" = "max" ]; then printf 'unbounded\n'; return 0; fi
  case "$value" in ''|*[!0-9]*) printf 'invalid\n'; return 0 ;; esac
  if [ "$value" -le "$MAX_MEMORY_BYTES" ]; then printf 'ok\n'; else printf 'over\n'; fi
}

cpu_bound_ok() {
  local value="$1" quota period
  if [ "$value" = "max" ]; then printf 'unbounded\n'; return 0; fi
  quota="${value%% *}"
  period="${value##* }"
  if [ "$quota" = "max" ]; then printf 'unbounded\n'; return 0; fi
  case "$quota" in ''|*[!0-9]*) printf 'invalid\n'; return 0 ;; esac
  case "$period" in ''|*[!0-9]*) printf 'invalid\n'; return 0 ;; esac
  [ "$period" -gt 0 ] || { printf 'invalid\n'; return 0; }
  # quota/period <= 200%  <=>  quota <= 2*period
  if [ "$quota" -le $((2 * period)) ]; then printf 'ok\n'; else printf 'over\n'; fi
}

cgroup_path_for_self() {
  local line
  line="$(awk -F: '$1=="0" {print $3}' /proc/self/cgroup 2>/dev/null | head -1)"
  [ -n "$line" ] || return 1
  printf '/sys/fs/cgroup%s\n' "$line"
}

check_bounds() {
  local cgroup memory_max memory_swap_max cpu_max memory_verdict cpu_verdict
  cgroup="$(cgroup_path_for_self)" || die "not on a cgroup v2 host; cannot prove the lab bounds"
  [ -r "$cgroup/memory.max" ] || die "cannot read $cgroup/memory.max"
  [ -r "$cgroup/cpu.max" ] || die "cannot read $cgroup/cpu.max"
  memory_max="$(cat "$cgroup/memory.max")"
  cpu_max="$(cat "$cgroup/cpu.max")"
  # The scope must also not allow swap; a swap-enabled 2 GiB scope can exceed the
  # physical bound under pressure. `max` or a positive value is refused.
  if [ -r "$cgroup/memory.swap.max" ]; then
    memory_swap_max="$(cat "$cgroup/memory.swap.max")"
    case "$memory_swap_max" in
      0) ;;
      max) die "lab swap is unbounded; run with MemorySwapMax=0" ;;
      *) die "memory.swap.max $memory_swap_max is not zero; run with MemorySwapMax=0" ;;
    esac
  else
    die "cannot read $cgroup/memory.swap.max; cannot prove MemorySwapMax=0"
  fi
  memory_verdict="$(memory_bound_ok "$memory_max")"
  case "$memory_verdict" in
    ok) ;;
    unbounded) die "lab is not memory-bounded; run under systemd-run --scope -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200%" ;;
    over) die "memory.max $memory_max exceeds the 2 GiB lab bound" ;;
    *) die "unexpected memory.max: $memory_max" ;;
  esac
  cpu_verdict="$(cpu_bound_ok "$cpu_max")"
  case "$cpu_verdict" in
    ok) ;;
    unbounded) die "lab is not CPU-bounded; run under the 200% scope" ;;
    over) die "cpu.max $cpu_max exceeds the 200% lab bound" ;;
    *) die "unexpected cpu.max: $cpu_max" ;;
  esac
  say "bounds: memory.max=$memory_max cpu.max=$cpu_max (this lab scope only)"
}

# ---------------------------------------------------------------------------
# Pure: version gates.
# ---------------------------------------------------------------------------

glibc_version_ok() {
  local raw="$1" major minor
  major="$(printf '%s\n' "$raw" | awk '{split($2, v, "."); print v[1]}')"
  minor="$(printf '%s\n' "$raw" | awk '{split($2, v, "."); print v[2]}')"
  case "$major" in ''|*[!0-9]*) return 1 ;; esac
  case "$minor" in ''|*[!0-9]*) return 1 ;; esac
  [ "$major" -gt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -ge 39 ]; }
}

kernel_version_ok() {
  local release="$1" major minor
  major="${release%%.*}"
  minor="$(printf '%s\n' "$release" | cut -d. -f2)"
  case "$major" in ''|*[!0-9]*) return 1 ;; esac
  case "$minor" in ''|*[!0-9]*) return 1 ;; esac
  [ "$major" -gt 6 ] || { [ "$major" -eq 6 ] && [ "$minor" -ge 6 ]; }
}

# ---------------------------------------------------------------------------
# Pure: the operator attestation must be a private root-owned file.
# ---------------------------------------------------------------------------

# Pure: the attestation must be root-owned and carry no group/world bits.
# This accepts 0400/0600 as documented and also 0700 (root-only); it rejects any
# group/world permission. The README states the exact rule.
scope_file_permissions_ok() {
  local mode="$1" uid="$2"
  case "$mode" in ''|*[!0-7]*) return 1 ;; esac
  [ "$uid" = "0" ] || return 1
  [ $(( 0$mode & 077 )) -eq 0 ]
}

# ---------------------------------------------------------------------------
# Pure: PID identity. The start time is authoritative; the executable must
# agree when both sides recorded one.
# ---------------------------------------------------------------------------

identity_matches() {
  local _pid="$1" rec_start="$2" rec_exe="$3" cur_start="$4" cur_exe="$5"
  [ -n "$rec_start" ] && [ "$rec_start" != "unknown" ] || return 1
  [ "$rec_start" = "$cur_start" ] || return 1
  [ -z "$rec_exe" ] || [ "$rec_exe" = "$cur_exe" ]
}

decide_signal() {
  local rec_start="$1" cur_start="$2"
  if [ -n "$rec_start" ] && [ "$rec_start" != "unknown" ] && [ "$rec_start" = "$cur_start" ]; then
    printf 'send\n'
  else
    printf 'refuse\n'
  fi
}

proc_starttime() {
  # Field 22 of /proc/<pid>/stat; the comm field may contain spaces.
  local pid="$1" stat
  stat="$(cat "/proc/$pid/stat" 2>/dev/null)" || return 1
  stat="${stat##*) }"
  printf '%s\n' "$stat" | awk '{print $20}'
}

proc_exe() { readlink -f "/proc/$1/exe" 2>/dev/null || true; }

track_pid() {
  local pid="$1" start exe
  [ -n "$pid" ] || return 1
  start="$(proc_starttime "$pid" 2>/dev/null)" || start="unknown"
  exe="$(proc_exe "$pid")"
  OWNED_PIDS+=("$pid")
  OWNED_STARTS+=("$start")
  OWNED_EXES+=("$exe")
}

owned_index_for() {
  local pid="$1" i
  for i in "${!OWNED_PIDS[@]}"; do
    [ "${OWNED_PIDS[$i]}" = "$pid" ] && { printf '%s\n' "$i"; return 0; }
  done
  return 1
}

refresh_exe() {
  local pid="$1" i
  i="$(owned_index_for "$pid")" || return 1
  OWNED_EXES[$i]="$(proc_exe "$pid")"
}

track_netns() { OWNED_NETNS+=("$1"); }

pid_alive() {
  local pid="$1"
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

signal_pid_checked() {
  local pid="$1" sig="$2" i start exe
  i="$(owned_index_for "$pid")" || { warn "refusing to signal unowned pid $pid"; return 1; }
  start="$(proc_starttime "$pid" 2>/dev/null)" || start=""
  exe="$(proc_exe "$pid")"
  if [ "$(decide_signal "${OWNED_STARTS[$i]}" "$start")" != "send" ] || \
     { [ -n "${OWNED_EXES[$i]}" ] && [ "${OWNED_EXES[$i]}" != "$exe" ]; }; then
    warn "refusing to signal pid $pid: identity changed (start ${OWNED_STARTS[$i]} -> ${start:-gone})"
    return 1
  fi
  kill -s "$sig" "$pid" 2>/dev/null
}

stop_pid() {
  local pid="$1" waited=0
  [ -n "$pid" ] || return 0
  pid_alive "$pid" || return 0
  signal_pid_checked "$pid" TERM || return 0
  while pid_alive "$pid" && [ "$waited" -lt 50 ]; do
    sleep 0.1
    waited=$((waited + 1))
  done
  if pid_alive "$pid"; then
    signal_pid_checked "$pid" KILL || return 1
    sleep 0.2
  fi
  pid_alive "$pid" && return 1
  return 0
}

# ---------------------------------------------------------------------------
# Pure: /run/netns mount ownership. A pre-existing mount is never unmounted.
# ---------------------------------------------------------------------------

netns_mount_action() {
  local baseline_present="$1" current_present="$2" tracked_remaining="$3"
  local other_entries="$4" mount_id_ok="$5" fstype="$6" dir_empty="$7"
  if [ "$baseline_present" = "1" ]; then printf 'leave\n'; return 0; fi
  if [ "$current_present" != "1" ]; then printf 'leave\n'; return 0; fi
  if [ "$tracked_remaining" != "0" ] || [ "$other_entries" != "0" ] || \
     [ "$mount_id_ok" != "1" ] || [ "$fstype" != "tmpfs" ] || [ "$dir_empty" != "1" ]; then
    printf 'fail\n'
    return 0
  fi
  printf 'unmount\n'
}

netns_rmdir_action() {
  local baseline_dir_present="$1" mount_removed="$2" dir_empty="$3"
  if [ "$baseline_dir_present" = "0" ] && [ "$mount_removed" = "1" ] && [ "$dir_empty" = "1" ]; then
    printf 'rmdir\n'
  else
    printf 'leave\n'
  fi
}

mountns_reexec_action() {
  local private="$1" marker="$2"
  if [ "$private" = "1" ]; then
    printf 'proceed\n'
  elif [ "$marker" = "1" ]; then
    printf 'fail\n'
  else
    printf 'reexec\n'
  fi
}

netns_ownership_outcome() {
  local baseline_present="$1" mount_id="$2" fstype="$3" dir_present="$4"
  case "$fstype" in
    ''|unknown) printf 'fail\n'; return 0 ;;
  esac
  if [ "$baseline_present" = "1" ]; then
    if [ -n "$mount_id" ] && [ "$dir_present" = "1" ]; then
      printf 'preexisting\n'
    else
      printf 'fail\n'
    fi
    return 0
  fi
  if [ -n "$mount_id" ] && [ "$fstype" = "tmpfs" ]; then
    printf 'owned\n'
  else
    printf 'fail\n'
  fi
}

netns_preexisting_intact() {
  local baseline_id="$1" baseline_fstype="$2" current_id="$3" current_fstype="$4"
  case "$baseline_fstype" in
    ''|unknown) printf 'changed\n'; return 0 ;;
  esac
  if [ -n "$baseline_id" ] && [ "$baseline_id" = "$current_id" ] && \
     [ "$baseline_fstype" = "$current_fstype" ]; then
    printf 'intact\n'
  else
    printf 'changed\n'
  fi
}

netns_mount_present() {
  awk -v p="$NETNS_DIR" '$5==p {found=1} END{exit !found}' /proc/self/mountinfo 2>/dev/null
}

netns_mount_id() {
  awk -v p="$NETNS_DIR" '$5==p {print $1; exit}' /proc/self/mountinfo 2>/dev/null
}

netns_mount_fstype() {
  awk -v p="$NETNS_DIR" '$5==p {for (i=1; i<=NF; i++) if ($i=="-") {print $(i+1); exit}}' \
    /proc/self/mountinfo 2>/dev/null
}

netns_dir_entry_count() {
  local count
  if ! count="$(find "$NETNS_DIR" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l | tr -d ' ')"; then
    printf '1\n'
    return 0
  fi
  [ -n "$count" ] || count=1
  printf '%s\n' "$count"
}

capture_netns_baseline() {
  NETNS_BASELINE_MOUNT_ID=""
  NETNS_BASELINE_FSTYPE=""
  if netns_mount_present; then
    NETNS_BASELINE_PRESENT=1
    NETNS_BASELINE_MOUNT_ID="$(netns_mount_id)"
    NETNS_BASELINE_FSTYPE="$(netns_mount_fstype)"
  else
    NETNS_BASELINE_PRESENT=0
  fi
  if [ -d "$NETNS_DIR" ]; then NETNS_BASELINE_DIR_PRESENT=1; else NETNS_BASELINE_DIR_PRESENT=0; fi
}

netns_tracked_remaining() {
  local ns listed names
  listed="$(ip netns list 2>/dev/null)" || return 0
  names="$(printf '%s\n' "$listed" | awk '{print $1}')"
  for ns in "${OWNED_NETNS[@]:-}"; do
    [ -n "$ns" ] || continue
    printf '%s\n' "$names" | grep -Fxq -- "$ns" && return 0
  done
  return 1
}

# Pure: is the current /run/netns state still the baseline (or our own removed)?
# `owned_removed` is 1 when this driver created and then removed its own mount.
netns_state_matches_baseline() {
  local baseline_present="$1" baseline_id="$2" baseline_fstype="$3"
  local current_present="$4" current_id="$5" current_fstype="$6" owned_removed="$7"
  if [ "$baseline_present" = "1" ]; then
    if [ "$current_present" = "1" ] && \
       [ "$(netns_preexisting_intact "$baseline_id" "$baseline_fstype" \
             "$current_id" "$current_fstype")" = "intact" ]; then
      printf 'match\n'
    else
      printf 'changed\n'
    fi
    return 0
  fi
  if [ "$current_present" = "0" ]; then printf 'match\n'; return 0; fi
  if [ "$owned_removed" = "1" ]; then printf 'match\n'; return 0; fi
  printf 'changed\n'
}

cleanup_netns_mount() {
  local current_present=0 tracked_remaining=1 other_entries=1
  local mount_id_ok=0 fstype="unknown" dir_empty=1 action rmdir_action
  if [ "$NETNS_BASELINE_PRESENT" = "1" ]; then
    if netns_mount_present && \
       [ "$(netns_preexisting_intact "$NETNS_BASELINE_MOUNT_ID" "$NETNS_BASELINE_FSTYPE" \
             "$(netns_mount_id)" "$(netns_mount_fstype)")" = "intact" ]; then
      NETNS_OWNED_MOUNT_REMOVED=0
      return 0
    fi
    warn "pre-existing $NETNS_DIR mount changed; refusing to touch it"
    return 1
  fi
  if [ ! -r /proc/self/mountinfo ]; then
    warn "cannot read /proc/self/mountinfo; refusing to guess"
    return 1
  fi
  netns_mount_present && current_present=1
  if [ "$current_present" = "0" ]; then
    NETNS_OWNED_MOUNT_REMOVED=0
    return 0
  fi
  netns_tracked_remaining || tracked_remaining=0
  if [ "$(netns_dir_entry_count)" -eq 0 ]; then
    other_entries=0
    dir_empty=1
  else
    other_entries=1
    dir_empty=0
  fi
  fstype="$(netns_mount_fstype)"
  if [ -n "$NETNS_CREATED_MOUNT_ID" ] && \
     [ "$(netns_mount_id)" = "$NETNS_CREATED_MOUNT_ID" ] && \
     [ "$fstype" = "$NETNS_CREATED_FSTYPE" ]; then
    mount_id_ok=1
  fi
  action="$(netns_mount_action "$NETNS_BASELINE_PRESENT" "$current_present" \
    "$tracked_remaining" "$other_entries" "$mount_id_ok" "$fstype" "$dir_empty")"
  case "$action" in
    leave)
      NETNS_OWNED_MOUNT_REMOVED=0
      return 0
      ;;
    fail)
      warn "refusing to unmount $NETNS_DIR (tracked=$tracked_remaining other=$other_entries id_ok=$mount_id_ok fstype=$fstype empty=$dir_empty)"
      return 1
      ;;
    unmount)
      command -v umount >/dev/null 2>&1 || { warn "umount missing"; return 1; }
      if ! umount "$NETNS_DIR" 2>/dev/null; then
        warn "umount $NETNS_DIR failed; left in place"
        return 1
      fi
      rmdir_action="$(netns_rmdir_action "$NETNS_BASELINE_DIR_PRESENT" 1 \
        "$(netns_dir_entry_count)")"
      if [ "$rmdir_action" = "rmdir" ]; then
        rmdir "$NETNS_DIR" 2>/dev/null || warn "rmdir $NETNS_DIR failed"
      fi
      NETNS_OWNED_MOUNT_REMOVED=1
      return 0
      ;;
  esac
  return 1
}

# ---------------------------------------------------------------------------
# Host digests (read-only).
# ---------------------------------------------------------------------------

normalize_iptables() {
  awk '
    /^#/ { next }
    /^:/ { gsub(/\[[0-9]+:[0-9]+\]/, ""); print; next }
    { print }
  '
}

normalize_nft() {
  awk '
    function emit(text) { out = out text }
    {
      out = ""
      inq = 0
      n = length($0)
      i = 1
      while (i <= n) {
        c = substr($0, i, 1)
        if (inq) {
          if (c == "\\" && i < n) { emit(substr($0, i, 2)); i += 2; continue }
          if (c == "\"") inq = 0
          emit(c)
          i += 1
          continue
        }
        if (c == "\"") { inq = 1; emit(c); i += 1; continue }
        rest = substr($0, i)
        if (match(rest, /^counter packets [0-9]+ bytes [0-9]+/)) {
          emit("counter packets 0 bytes 0")
          i += RLENGTH
          continue
        }
        emit(c)
        i += 1
      }
      print out
    }
  '
}

snapshot_file_names() {
  local pair
  for pair in "${MIRROR_SNAPSHOT_FILES[@]}"; do printf '%s\n' "${pair##*:}"; done
}

# The host mount table must be read from a namespace the driver does NOT own.
# Inside the private mount namespace `/proc/self/mounts` is a private copy made at
# unshare time, so a later production mount change would be invisible. The host
# init namespace's mount table is `/proc/1/mounts` when it is readable (root); a
# small setuid-free helper is not required because the driver runs as root.
host_mounts_path() {
  if [ -r /proc/1/mounts ]; then
    printf '/proc/1/mounts\n'
  else
    printf '/proc/self/mounts\n'
  fi
}

host_mounts_source() {
  if [ -r /proc/1/mounts ]; then
    printf 'host-init-namespace\n'
  else
    printf 'driver-namespace-unverified\n'
  fi
}

capture_snapshot() {
  local dir="$1"
  mkdir -p -- "$dir" || die "cannot create snapshot dir $dir"
  {
    printf 'collected=%s\n' "$(now_utc)"
    printf 'host=%s\n' "$(hostname 2>/dev/null || echo unknown)"
    printf 'kernel=%s\n' "$(uname -r)"
    printf 'glibc=%s\n' "$(getconf GNU_LIBC_VERSION 2>/dev/null || echo unavailable)"
  } > "$dir/facts.txt"

  if command -v ss >/dev/null 2>&1; then
    ss -H -ltnup > "$dir/listeners.txt" 2>/dev/null || true
  else
    printf 'ss unavailable\n' > "$dir/listeners.txt"
  fi

  if command -v docker >/dev/null 2>&1; then
    docker ps --format '{{.ID}} {{.Names}} {{.Image}}' 2>/dev/null | sort \
      > "$dir/containers.txt" || printf 'docker ps failed\n' > "$dir/containers.txt"
  else
    printf 'docker unavailable\n' > "$dir/containers.txt"
  fi

  if command -v ip >/dev/null 2>&1; then
    ip route show table all 2>/dev/null | sort > "$dir/routes.txt" \
      || printf 'ip route failed\n' > "$dir/routes.txt"
  else
    printf 'ip unavailable\n' > "$dir/routes.txt"
  fi

  if command -v bpftool >/dev/null 2>&1; then
    bpftool prog show > "$dir/bpf-progs.txt" 2>/dev/null || printf 'bpftool prog failed\n' > "$dir/bpf-progs.txt"
    bpftool link show > "$dir/bpf-links.txt" 2>/dev/null || printf 'bpftool link failed\n' > "$dir/bpf-links.txt"
  else
    printf 'bpftool unavailable\n' > "$dir/bpf-progs.txt"
    printf 'bpftool unavailable\n' > "$dir/bpf-links.txt"
  fi
  if [ -d /sys/fs/bpf ]; then
    find /sys/fs/bpf -mindepth 1 2>/dev/null | sort > "$dir/bpf-pins.txt" \
      || printf 'bpf pins unreadable\n' > "$dir/bpf-pins.txt"
  else
    printf '/sys/fs/bpf unavailable\n' > "$dir/bpf-pins.txt"
  fi

  if command -v tc >/dev/null 2>&1; then
    tc qdisc show > "$dir/qdisc.txt" 2>/dev/null || printf 'tc qdisc failed\n' > "$dir/qdisc.txt"
  else
    printf 'tc unavailable\n' > "$dir/qdisc.txt"
  fi

  if command -v iptables-save >/dev/null 2>&1; then
    iptables-save > "$dir/iptables.txt" 2>/dev/null || printf 'iptables-save failed\n' > "$dir/iptables.txt"
  else
    printf 'iptables-save unavailable\n' > "$dir/iptables.txt"
  fi
  normalize_iptables < "$dir/iptables.txt" > "$dir/iptables.normalized.txt"

  if command -v nft >/dev/null 2>&1; then
    nft list ruleset > "$dir/nft.txt" 2>/dev/null || printf 'nft failed\n' > "$dir/nft.txt"
  else
    printf 'nft unavailable\n' > "$dir/nft.txt"
  fi
  normalize_nft < "$dir/nft.txt" > "$dir/nft.normalized.txt"

  # Mount table: point + mount options, read from the HOST namespace when it is
  # readable so a private-namespace copy cannot mask a production change.
  {
    printf 'source=%s\n' "$(host_mounts_source)"
    awk '{print $2" "$3" "$4}' "$(host_mounts_path)" 2>/dev/null | sort
  } > "$dir/mounts.txt" || printf 'mounts unavailable\n' > "$dir/mounts.txt"
  if [ "$(host_mounts_source)" != "host-init-namespace" ]; then
    printf 'mounts unverified (host namespace not readable)\n' > "$dir/mounts.txt"
  fi

  ( cd "$dir" && sha256sum $(snapshot_file_names) > digests.txt )
}

# Write the tri-state map the Python evaluator reads.
#
# `true` = proven unchanged, `false` = proven changed, `null` = the tool or the
# measurement was unavailable so the item cannot be proven. `null` becomes
# NOT RUN in the evaluator, never PASS and never FAIL.
write_host_compare() {
  local out="$1"
  shift
  python3 - "$out" "$@" <<'PYEOF'
import json
import sys

out = sys.argv[1]
pairs = sys.argv[2:]
data = {}
for pair in pairs:
    key, _, value = pair.partition("=")
    if not key:
        continue
    if value == "true":
        data[key] = True
    elif value == "false":
        data[key] = False
    else:
        data[key] = None
with open(out, "w", encoding="utf-8") as handle:
    handle.write(json.dumps(data, sort_keys=True, indent=2) + "\n")
PYEOF
}

compare_baseline() {
  local base post before after rc=0 pair item file verdict pairs=() reason
  base="$(baseline_dir)"
  post="$(postflight_dir)"
  if [ ! -f "$base/digests.txt" ]; then
    warn "no baseline digest manifest; host comparison cannot run"
    for item in "${HOST_ITEM_NAMES[@]}"; do pairs+=("${item}=null"); done
    write_host_compare "$ARTIFACTS_DIR/host-compare.json" "${pairs[@]}"
    return 1
  fi
  capture_snapshot "$post"
  # Diagnostic rows go to a SEPARATE file. The contract status file is written
  # only by verify_mirror.py, so a gate can never be recorded twice.
  {
    printf 'item\tresult\treason\n'
    for pair in "${MIRROR_SNAPSHOT_FILES[@]}"; do
      # The manifest uses shell-friendly hyphens; the evaluator's gate names use
      # underscores. Normalise here so the JSON key can never drift.
      item="${pair%%:*}"
      item="${item//-/_}"
      file="${pair##*:}"
      if grep -Eq 'unavailable|failed|unreadable|unverified' "$base/$file" 2>/dev/null || \
         grep -Eq 'unavailable|failed|unreadable|unverified' "$post/$file" 2>/dev/null; then
        printf '%s\tNOT RUN\ttool or host namespace unavailable\n' "$item"
        pairs+=("${item}=null")
        rc=1
        continue
      fi
      before="$(grep "  $file$" "$base/digests.txt" 2>/dev/null | cut -d' ' -f1)"
      after="$(grep "  $file$" "$post/digests.txt" 2>/dev/null | cut -d' ' -f1)"
      if [ -z "$before" ] || [ -z "$after" ]; then
        printf '%s\tNOT RUN\tdigest entry missing from the snapshot manifest\n' "$item"
        pairs+=("${item}=null")
        rc=1
        continue
      fi
      if [ "$before" = "$after" ]; then
        printf '%s\tPASS\tdigest %s\n' "$item" "$before"
        pairs+=("${item}=true")
      else
        printf '%s\tFAIL\tdigest %s -> %s\n' "$item" "$before" "$after"
        pairs+=("${item}=false")
        rc=1
      fi
    done
  } > "$ARTIFACTS_DIR/host-compare.tsv" 2>/dev/null || true
  write_host_compare "$ARTIFACTS_DIR/host-compare.json" "${pairs[@]}"
  return "$rc"
}

# The host digest item names, in the same order as the evaluator's HOST_ITEMS.
readonly HOST_ITEM_NAMES=(
  listeners containers routes bpf_progs bpf_links bpf_pins qdisc iptables nft mounts
)

install_cleanup_trap() {
  trap 'on_exit $?' EXIT INT TERM
}

should_remove_lab() {
  local remove="$1" keep="$2" rc="$3" marker="$4"
  if [ "$remove" = "1" ] && [ "$keep" != "1" ] && [ "$rc" = "0" ] && [ "$marker" = "yes" ]; then
    printf 'yes\n'
  else
    printf 'no\n'
  fi
}

# Pure: removal additionally requires that no process still references the lab.
remove_lab_allowed() {
  local remove="$1" keep="$2" rc="$3" marker="$4" live_refs="$5"
  if [ "$live_refs" != "0" ]; then printf 'no\n'; return 0; fi
  should_remove_lab "$remove" "$keep" "$rc" "$marker"
}

# Pure: the *only* path this driver may recursively delete is its own fresh lab
# root: absolute, a strict direct child of the owned prefix, not a symlink, not
# the bare prefix and not a parent/root path. Traversal (`.`/`..`) is refused
# here, so a caller cannot rely on normalisation having happened upstream.
lab_root_removable() {
  local root="$1" exists="$2" symlink="$3" shape
  shape="$(owned_prefix_child "$root" "$MIRROR_LAB_PREFIX")"
  if [ "$shape" != "ok" ]; then printf '%s\n' "$shape"; return 0; fi
  if [ "$symlink" = "1" ]; then printf 'symlink\n'; return 0; fi
  if [ "$exists" != "1" ]; then printf 'missing\n'; return 0; fi
  printf 'ok\n'
}

# Remove only the owned lab, checking the strict path rule and the rm result.
# Returns 0 only when the path is verifiably gone.
remove_owned_lab() {
  local decision before after normalised
  before=0; [ -e "$LAB_ROOT" ] && before=1
  local link=0; [ -L "$LAB_ROOT" ] && link=1
  decision="$(lab_root_removable "$LAB_ROOT" "$before" "$link")"
  if [ "$decision" != "ok" ]; then
    warn "refusing to remove lab: $decision ($LAB_ROOT)"
    return 1
  fi
  # Defence in depth: the path must already be normalised. A `realpath -m` that
  # differs from the input means a traversal/relative alias slipped through.
  normalised="$(realpath -m -- "$LAB_ROOT" 2>/dev/null)" || normalised=""
  if [ -z "$normalised" ] || [ "$normalised" != "$LAB_ROOT" ]; then
    warn "refusing to remove lab: path is not normalised ($LAB_ROOT -> ${normalised:-<none>})"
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

cleanup_owned() {
  local rc=0 pid ns
  [ "${CLEANED:-0}" -eq 1 ] && return 0
  for pid in "${OWNED_PIDS[@]:-}"; do
    [ -n "$pid" ] || continue
    stop_pid "$pid" || { warn "owned pid $pid survived or changed identity"; rc=1; }
  done
  for ns in "${OWNED_NETNS[@]:-}"; do
    [ -n "$ns" ] || continue
    ip netns del "$ns" 2>/dev/null || true
  done
  cleanup_netns_mount || rc=1
  # The JWT signing key and the lab token file are secrets, never evidence.
  [ -n "${LAB_ROOT:-}" ] && [ -f "$LAB_ROOT/core/jwt.pem" ] && rm -f -- "$LAB_ROOT/core/jwt.pem"
  [ -n "${EVIDENCE_ROOT:-}" ] && [ -f "$EVIDENCE_ROOT/token.json" ] && \
    rm -f -- "$EVIDENCE_ROOT/token.json"
  CLEANED=1
  return "$rc"
}

lab_has_live_refs() {
  local hits
  hits="$(pgrep -f -- "$LAB_ROOT/" 2>/dev/null | grep -vx -- "$$" || true)"
  [ -n "$hits" ] && printf '1\n' || printf '0\n'
}

marker_ok() {
  [ -n "${LAB_ROOT:-}" ] && [ -f "$LAB_ROOT/$MIRROR_MARKER_NAME" ] && \
    grep -Fq -- "$MIRROR_MARKER_VALUE" "$LAB_ROOT/$MIRROR_MARKER_NAME"
}

write_lab_state() {
  local removed="$1" marker="$2" pgrep_empty="$3" netns_match="$4"
  python3 - "$ARTIFACTS_DIR/lab.json" "$removed" "$marker" "$pgrep_empty" "$netns_match" <<'PYEOF'
import json
import sys

out, removed, marker, pgrep_empty, netns_match = sys.argv[1:]
data = {
    "removed": removed == "true",
    "marker_removed": marker == "true",
    "pgrep_empty": pgrep_empty == "true",
    "netns_matches_baseline": netns_match == "true",
}
with open(out, "w", encoding="utf-8") as handle:
    handle.write(json.dumps(data, sort_keys=True, indent=2) + "\n")
PYEOF
}

on_exit() {
  local rc="$1" live_refs
  trap - EXIT INT TERM
  say ""
  say "## cleanup"
  if [ "${FINALIZED:-0}" -eq 1 ]; then
    exit "$rc"
  fi
  cleanup_owned || true
  if [ -n "${ARTIFACTS_DIR:-}" ] && [ -d "${ARTIFACTS_DIR:-}" ]; then
    if [ "${CASE_STARTED:-0}" -eq 1 ]; then
      # A case started and did not finish: keep the evidence, record the host
      # state, and evaluate the gates from whatever was captured (never PASS).
      compare_baseline || true
      finalize_lab_state keep
      run_verification || true
      say "evidence:  $EVIDENCE_ROOT"
      exit 1
    fi
    live_refs="$(lab_has_live_refs)"
    write_lab_state false "$(marker_ok && echo true || echo false)" \
      "$([ "$live_refs" = "0" ] && echo true || echo false)" "false"
  fi
  say "evidence:  ${EVIDENCE_ROOT:-<none>}"
  exit "$rc"
}

# ---------------------------------------------------------------------------
# Results recording.
# ---------------------------------------------------------------------------

record() {
  local phase="$1" gate="$2" result="$3" reason="${4:-}"
  [ -n "${RESULTS_FILE:-}" ] || return 0
  printf '%s\t%s\t%s\t%s\n' "$phase" "$gate" "$result" "$reason" >> "$RESULTS_FILE"
  case "$result" in
    PASS) say "  PASS     $gate${reason:+ ($reason)}" ;;
    FAIL) say "  FAIL     $gate${reason:+ ($reason)}" ;;
    "NOT RUN") say "  NOT RUN  $gate${reason:+ ($reason)}" ;;
    SKIP) say "  SKIP     $gate${reason:+ ($reason)}" ;;
  esac
}

preflight_record() {
  local gate="$1" result="$2" reason="${3:-}"
  # Preflight rows live only in the preflight file. The contract status file
  # carries only the case/postflight rows the acceptance contract expects, so a
  # preflight row can never appear as a "stray phase".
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

phase_verdict() {
  local file="$1" phase="$2" gate rows
  shift 2
  [ -f "$file" ] || { printf 'missing\n'; return 0; }
  local any_fail=0 any_missing=0 any_notrun=0
  for gate in "$@"; do
    rows="$(awk -F'\t' -v p="$phase" -v g="$gate" '$1==p && $2==g {print $3}' "$file")"
    if [ -z "$rows" ]; then any_missing=1; continue; fi
    case "$rows" in *FAIL*) any_fail=1 ;; esac
    if printf '%s\n' "$rows" | grep -qxE 'NOT RUN|SKIP'; then any_notrun=1; fi
  done
  if [ "$any_fail" -eq 1 ]; then printf 'fail\n'
  elif [ "$any_missing" -eq 1 ]; then printf 'missing\n'
  elif [ "$any_notrun" -eq 1 ]; then printf 'notrun\n'
  else printf 'pass\n'
  fi
}

result_count() {
  awk -F'\t' -v want="$1" '$3==want {n++} END {print n+0}' "$RESULTS_FILE"
}

final_exit_code() {
  local failed notrun
  failed="$(result_count FAIL)"
  notrun="$(result_count "NOT RUN")"
  if [ "$failed" -gt 0 ]; then return 1; fi
  if [ "$notrun" -gt 0 ]; then return 3; fi
  return 0
}

# ---------------------------------------------------------------------------
# Small runtime utilities.
# ---------------------------------------------------------------------------

wait_for_file() {
  local path="$1" seconds="${2:-10}" waited=0
  while [ ! -e "$path" ] && [ "$waited" -lt $((seconds * 10)) ]; do
    sleep 0.1
    waited=$((waited + 1))
  done
  [ -e "$path" ]
}

wait_for_socket() {
  local path="$1" seconds="${2:-10}" waited=0
  while [ ! -S "$path" ] && [ "$waited" -lt $((seconds * 10)) ]; do
    sleep 0.1
    waited=$((waited + 1))
  done
  [ -S "$path" ]
}

free_loopback_port() {
  local port attempt
  for attempt in $(seq 1 400); do
    port=$((20000 + RANDOM % 20000))
    if ! ss -H -ltn "sport = :$port" 2>/dev/null | grep -q .; then
      printf '%s\n' "$port"
      return 0
    fi
  done
  return 1
}

# Pure: a bound loopback API port must be a canonical 20000..39999 integer.
api_port_valid() {
  local value="$1"
  case "$value" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ "$value" -ge 20000 ] && [ "$value" -le 39999 ]
}

# Allocate a free loopback port and prove it is still free immediately before
# use. This is the same practice as the existing fixture: an ephemeral port is
# selected and then verified unbound; `start_core` additionally proves Core can
# actually bind it (the `ss` wait fails closed otherwise).
allocate_api_port() {
  local attempt candidate
  for attempt in $(seq 1 20); do
    candidate="$(free_loopback_port)" || continue
    api_port_valid "$candidate" || continue
    if ss -H -ltn "sport = :$candidate" 2>/dev/null | grep -q .; then
      continue
    fi
    printf '%s\n' "$candidate"
    return 0
  done
  return 1
}

# Pure: the exact Core serve argv. Refuses an invalid port so an empty port can
# never reach `--listen`/`--origin`.
core_serve_argv() {
  # The second positional is the removed-plane socket path, kept only so callers
  # do not shift their arguments; Core has no such argument any more.
  local core="$1" _removed_plane_socket="$2" guard_socket="$3" database="$4" key="$5" snapshot="$6"
  local port="$7"
  api_port_valid "$port" || return 1
  printf '%s\0' "$core" --guard-socket "$guard_socket" \
    --database "$database" --key "$key" serve --snapshot "$snapshot" \
    --listen "127.0.0.1:$port" --origin "https://localhost:$port"
}

# Capture the real process identity so the disable gate cannot compare one shell
# variable with itself. Writes pid, start time, executable, network-namespace id
# and liveness. `alive` is measured, not assumed.
guard_identity_snapshot() {
  local pid="$1" out="$2" start exe netns alive=false
  start="$(proc_starttime "$pid" 2>/dev/null)" || start="unknown"
  exe="$(proc_exe "$pid")"
  netns="$(readlink "/proc/$pid/ns/net" 2>/dev/null || true)"
  if pid_alive "$pid"; then alive=true; fi
  python3 - "$out" "$pid" "$start" "$exe" "$netns" "$alive" <<'PYEOF'
import json
import sys

out, pid, start, exe, netns, alive = sys.argv[1:]
data = {
    "pid": int(pid),
    "start": start,
    "exe": exe,
    "netns": netns,
    "alive": alive == "true",
}
with open(out, "w", encoding="utf-8") as handle:
    handle.write(json.dumps(data, sort_keys=True, indent=2) + "\n")
PYEOF
}

# Pure: two identity tuples (`pid|start|exe|netns|alive`) must be identical and
# both alive. A changed pid/start/exe/netns or a dead process never matches.
guard_identity_matches() {
  local before="$1" after="$2"
  [ -n "$before" ] && [ -n "$after" ] || return 1
  [ "$before" = "$after" ] || return 1
  case "$after" in
    *"|true") return 0 ;;
    *) return 1 ;;
  esac
}

# Pure: bounded re-authentication decision for one failed API call.
# exit 0 -> ok, 4 -> retry after a single re-login, anything else -> fail.
api_retry_decision() {
  local exit_code="$1" attempts="${2:-0}"
  case "$exit_code" in
    0) printf 'ok\n' ;;
    4) if [ "$attempts" -lt 1 ]; then printf 'retry\n'; else printf 'fail\n'; fi ;;
    *) printf 'fail\n' ;;
  esac
}

# Run one API call; on a single 401 (exit 4) re-login once and retry once. Any
# other failure, or a second 401, fails closed. The password is kept only in the
# RELOGIN_PASSWORD shell variable (never argv, env, a file or a log).
api_with_reauth() {
  local rc=0
  "$@" || rc=$?
  case "$(api_retry_decision "$rc" 0)" in
    ok) return 0 ;;
    retry)
      if ! relogin_lab_user; then
        return 1
      fi
      rc=0
      "$@" || rc=$?
      case "$(api_retry_decision "$rc" 1)" in
        ok) return 0 ;;
        *) return "$rc" ;;
      esac
      ;;
    *) return "$rc" ;;
  esac
}

# Re-login with the in-memory lab password and prove the JWT subject is stable.
relogin_lab_user() {
  [ -n "${RELOGIN_PASSWORD:-}" ] || { warn "no in-memory lab password for re-login"; return 1; }
  local before="" after=""
  if [ -n "${ACTOR_ID:-}" ]; then before="$ACTOR_ID"; fi
  if ! printf '%s\n' "$RELOGIN_PASSWORD" | python3 "$SCRIPT_DIR/mirror_api.py" login \
        --base "http://127.0.0.1:$API_PORT" --origin "https://localhost:$API_PORT" \
        --user "$USER_NAME" --token-out "$EVIDENCE_ROOT/token.json" \
        > "$EVIDENCE_ROOT/logs/relogin.log" 2>&1; then
    return 1
  fi
  if python3 "$SCRIPT_DIR/mirror_api.py" me --base "http://127.0.0.1:$API_PORT" \
        --origin "https://localhost:$API_PORT" \
        --token-file "$EVIDENCE_ROOT/token.json" \
        --out "$ARTIFACTS_DIR/actor.json" > "$EVIDENCE_ROOT/logs/me.log" 2>&1; then
    after="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("id",""))' \
      "$ARTIFACTS_DIR/actor.json" 2>/dev/null)"
  fi
  if [ -z "$after" ]; then
    return 1
  fi
  if [ -n "$before" ] && [ "$before" != "$after" ]; then
    warn "the JWT subject changed across re-login; failing closed"
    return 1
  fi
  ACTOR_ID="$after"
  return 0
}

mount_namespace_is_private() {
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

ensure_private_mount_namespace() {
  local private=0 marker=0 action
  if mount_namespace_is_private; then private=1; fi
  if [ "${!MIRROR_MOUNTNS_ENV:-}" = "1" ]; then marker=1; fi
  action="$(mountns_reexec_action "$private" "$marker")"
  case "$action" in
    proceed) return 0 ;;
    fail) die "not in a private mount namespace after re-exec; refusing to touch $NETNS_DIR" ;;
    reexec)
      command -v unshare >/dev/null 2>&1 || die "unshare is required for the private mount namespace"
      [ -n "${DRIVER_PATH:-}" ] && [ -r "$DRIVER_PATH" ] || \
        die "the driver script path is not a readable file: ${DRIVER_PATH:-<unset>}"
      export "$MIRROR_MOUNTNS_ENV=1"
      # Invoke the interpreter explicitly so a 0644 checkout (no +x) still works
      # and `bash driver.sh` cannot turn the re-exec into an exec of an
      # unexecutable/relative path.
      exec unshare --mount --propagation private -- bash -- "$DRIVER_PATH" "$@"
      die "exec unshare --mount failed"
      ;;
  esac
}

# ---------------------------------------------------------------------------
# Team2 identity and operator attestation.
# ---------------------------------------------------------------------------

mirror_team2_identity_check() {
  local addrs
  require_cmd ip
  addrs="$(ip -o -4 addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1)"
  printf '%s\n' "$addrs" | grep -Fxq -- "$MIRROR_TEAM2_ADDRESS" || \
    die "host does not own $MIRROR_TEAM2_ADDRESS; refusing to treat this as Team2"
  if printf '%s\n' "$addrs" | grep -Fxq -- "$MIRROR_TEAM1_ADDRESS"; then
    die "host also owns $MIRROR_TEAM1_ADDRESS (Team1); refusing a mixed host"
  fi
  say "identity: $MIRROR_TEAM2_ADDRESS is present; Team1 address absent"
}

mirror_approved_scope_check() {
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
    die "approved scope must be a private root-owned file (mode 0600/0400); got mode=$mode uid=$uid"
  grep -Fxq "scope=guard-mirror" "$file" || die "approved scope must declare scope=guard-mirror"
  grep -Fxq "team=team2" "$file" || die "approved scope must declare team=team2"
  grep -Fxq "address=$MIRROR_TEAM2_ADDRESS" "$file" || \
    die "approved scope must declare address=$MIRROR_TEAM2_ADDRESS"
  grep -Fxq "vmid=$expected_vmid" "$file" || \
    die "approved scope must declare vmid=$expected_vmid"
  grep -Fxq "authorized=yes" "$file" || die "approved scope must declare authorized=yes"
  grep -Eq '^operator=[^[:space:]].*$' "$file" || die "approved scope must name the operator"
  say "scope:     private root-owned Team2 attestation accepted ($file)"
}

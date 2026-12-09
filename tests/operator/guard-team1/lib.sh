#!/usr/bin/env bash
# Shared helpers for the team1 Guard acceptance driver.
#
# Sourced by driver.sh. Nothing here is executed on its own. Every function is
# deliberately small and side-effect explicit: the caller decides when to create
# a resource, and the cleanup trap removes only resources recorded here.
#
# The pure decision helpers (preflight_verdict, decide_signal, identity_matches,
# scope_file_permissions_ok, should_remove_lab) are unit-tested by
# test_shell.sh without touching the network, a mount, BPF or a real process.

# shellcheck shell=bash

readonly TEAM1_ADDRESS="10.58.57.1"
readonly LAB_PATTERN_PREFIX="/root/hydra-guard-team1-"
readonly LAB_MARKER_NAME=".hydra-guard-team1-lab"
readonly LAB_MARKER_VALUE="hydra-guard-team1-acceptance"
readonly SUBNET="10.213.77"
readonly TCP_PORT=21080
readonly UDP_PORT=21090
readonly OUT_OF_SCOPE_PORT=21999
readonly MAX_MEMORY_BYTES=$((2 * 1024 * 1024 * 1024))
# `ip netns add` self-bind-mounts this directory (tmpfs) on first use. It is
# shared host state unless the driver runs in a private mount namespace, so its
# ownership is tracked explicitly and cleanup is fail-closed.
readonly NETNS_DIR="/run/netns"

# Owned state. Only these are ever signalled or removed. Each PID is recorded
# with its `/proc/<pid>/stat` start time so a recycled PID is never signalled.
OWNED_PIDS=()
OWNED_STARTS=()
OWNED_EXES=()
OWNED_NETNS=()
OWNED_LAB_CREATED=0
KEEP_LAB=0
REMOVE_LAB=0
CLEANED=0

# F3 state: captured before the first `ip netns add`, then filled in when the
# driver creates the mount. Only a mount this driver created may be removed.
NETNS_BASELINE_PRESENT=0
NETNS_BASELINE_DIR_PRESENT=0
NETNS_BASELINE_MOUNT_ID=""
NETNS_BASELINE_FSTYPE=""
NETNS_CREATED_MOUNT_ID=""
NETNS_CREATED_FSTYPE=""
NETNS_OWNED_BY_US=0
# preexisting | owned | fail — which truthful ownership branch applies.
NETNS_OWNERSHIP="fail"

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

# ---------------------------------------------------------------------------
# Bounds: the driver must be inside the transient 2 GiB / 200% scope.
# ---------------------------------------------------------------------------

cgroup_path_for_self() {
  # cgroup v2: "0::/path". A v1 host is refused because the bounds cannot be
  # proven from memory.max/cpu.max.
  local line
  line="$(awk -F: '$1=="0" {print $3}' /proc/self/cgroup 2>/dev/null | head -1)"
  [ -n "$line" ] || return 1
  printf '/sys/fs/cgroup%s\n' "$line"
}

check_bounds() {
  local cgroup memory_max cpu_max quota period
  cgroup="$(cgroup_path_for_self)" || die "not on a cgroup v2 host; cannot prove the lab bounds"
  [ -r "$cgroup/memory.max" ] || die "cannot read $cgroup/memory.max"
  [ -r "$cgroup/cpu.max" ] || die "cannot read $cgroup/cpu.max"
  memory_max="$(cat "$cgroup/memory.max")"
  cpu_max="$(cat "$cgroup/cpu.max")"
  if [ "$memory_max" = "max" ]; then
    die "lab is not memory-bounded; run it under: systemd-run --scope -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% ..."
  fi
  case "$memory_max" in
    ''|*[!0-9]*) die "unexpected memory.max: $memory_max" ;;
  esac
  [ "$memory_max" -le "$MAX_MEMORY_BYTES" ] || \
    die "memory.max $memory_max exceeds the 2 GiB lab bound"
  quota="${cpu_max%% *}"
  period="${cpu_max##* }"
  if [ "$quota" = "max" ]; then
    die "lab is not CPU-bounded; run it under the 200% scope"
  fi
  case "$quota" in ''|*[!0-9]*) die "unexpected cpu.max quota: $quota" ;; esac
  case "$period" in ''|*[!0-9]*) die "unexpected cpu.max period: $period" ;; esac
  [ "$period" -gt 0 ] || die "cpu.max period is zero"
  # quota/period * 100 <= 200  <=>  quota <= 2*period
  [ "$quota" -le $((2 * period)) ] || \
    die "cpu.max $cpu_max exceeds the 200% lab bound"
  say "bounds: memory.max=$memory_max cpu.max=$cpu_max (this lab scope only)"
}

# ---------------------------------------------------------------------------
# Identity and explicit approved scope.
# ---------------------------------------------------------------------------

team1_identity_check() {
  require_cmd ip
  ip -o -4 addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | \
    grep -Fxq -- "$TEAM1_ADDRESS" || \
    die "host does not own $TEAM1_ADDRESS; refusing to treat this as team1"
  say "identity: $TEAM1_ADDRESS is present on a local interface (operator attestation)"
}

# Pure: mode is the octal permission string from `stat -c %a`, uid the owner.
# The attestation must be a private file owned by root: no group/world bits and
# no group/world write. This runs before any mutation.
scope_file_permissions_ok() {
  local mode="$1" uid="$2"
  case "$mode" in ''|*[!0-7]*) return 1 ;; esac
  [ "$uid" = "0" ] || return 1
  # Prefixing the stat octal string with 0 makes bash read it as octal.
  [ $(( 0$mode & 077 )) -eq 0 ]
}

approved_scope_check() {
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
  grep -Fxq "scope=guard-team1" "$file" || die "approved scope must declare scope=guard-team1"
  grep -Fxq "address=$TEAM1_ADDRESS" "$file" || die "approved scope must declare address=$TEAM1_ADDRESS"
  grep -Fxq "authorized=yes" "$file" || die "approved scope must declare authorized=yes"
  grep -Eq '^operator=[^[:space:]].*$' "$file" || die "approved scope must name the operator"
  say "scope:     explicit private root-owned attestation accepted ($file)"
}

# ---------------------------------------------------------------------------
# Runtime prerequisites observed, never guessed. The parsers are pure so a
# wrong value can be unit-tested without touching the host.
# ---------------------------------------------------------------------------

# Pure: "glibc 2.39" -> 0 when the version is at least 2.39.
glibc_version_ok() {
  local raw="$1" major minor
  major="$(printf '%s\n' "$raw" | awk '{split($2, v, "."); print v[1]}')"
  minor="$(printf '%s\n' "$raw" | awk '{split($2, v, "."); print v[2]}')"
  case "$major" in ''|*[!0-9]*) return 1 ;; esac
  case "$minor" in ''|*[!0-9]*) return 1 ;; esac
  [ "$major" -gt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -ge 39 ]; }
}

glibc_check() {
  local raw
  raw="$(getconf GNU_LIBC_VERSION 2>/dev/null)" || {
    warn "getconf GNU_LIBC_VERSION unavailable"
    return 1
  }
  say "glibc:     $raw"
  glibc_version_ok "$raw" || {
    warn "glibc $raw is below the 2.39 boundary required by hydra-core"
    return 1
  }
}

# Pure: "6.8.0-149-generic" -> 0 when the kernel is at least 6.6.
kernel_version_ok() {
  local release="$1" major minor
  major="${release%%.*}"
  minor="$(printf '%s\n' "$release" | cut -d. -f2)"
  case "$major" in ''|*[!0-9]*) return 1 ;; esac
  case "$minor" in ''|*[!0-9]*) return 1 ;; esac
  [ "$major" -gt 6 ] || { [ "$major" -eq 6 ] && [ "$minor" -ge 6 ]; }
}

kernel_check() {
  local release
  release="$(uname -r)"
  say "kernel:    $release"
  kernel_version_ok "$release" || {
    warn "kernel $release is below 6.6; TCX is not available"
    return 1
  }
}

# ---------------------------------------------------------------------------
# iptables baseline normalisation.
#
# `iptables-save` output is not stable across time: its header/footer comments
# carry a generation timestamp, and each chain declaration carries volatile
# packet/byte counters. Those two documented fields are discarded; everything
# else is preserved byte-for-byte so rule identity, table, policy, actions,
# order, interfaces, ports and any bracketed rule payload still contribute to
# the digest.
#
# This is the same counter-free identity the existing Proxy prodcheck uses
# (`iptables -S` omits chain counters); here the input is `iptables-save`, so the
# volatile parts are removed explicitly instead of by switching command.
#
# The raw `iptables-save` text is kept beside the normalised copy for audit; only
# the normalised text is hashed for comparison.
# ---------------------------------------------------------------------------

# Pure: stdin -> stdout. Drops only `#` comment lines (iptables-save's own
# timestamped header/footer) and the `[pkt:byte]` counter token on a chain
# declaration line. A rule line is never rewritten, so a bracketed rule payload
# such as `--comment "keep [5:6]"` survives and still contributes to the digest.
#
# The counter token is removed without touching the rest of the line, which
# reproduces the existing prodcheck counter-free identity exactly on rulesets
# that have no bracketed rule payloads (the run-1 ruleset was one).
normalize_iptables() {
  awk '
    /^#/ { next }
    /^:/ { gsub(/\[[0-9]+:[0-9]+\]/, ""); print; next }
    { print }
  '
}

# Pure: stdin -> stdout. Drops only the nft runtime counter expression
# `counter packets N bytes M` (the value nft prints after a rule has matched),
# leaving every other byte of the ruleset intact: table/chain names, `type` and
# `policy`, rule text, match expressions, actions, order, and any `comment "..."`
# string.
#
# The replacement is lexical, not a global regex: the scanner tracks double
# quotes (with backslash escapes) and only rewrites the token sequence while
# OUTSIDE a quote. A rule comment that literally contains `counter packets 1
# bytes 2` therefore survives untouched and still contributes to the digest.
#
# `nft list ruleset` (text) is what the driver captures; no `-j` JSON snapshot is
# collected, so this is the "lexical outside-quotes" path rather than the
# structured one. The raw text is kept beside the normalised copy for audit.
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
          if (c == "\\" && i < n) {
            emit(substr($0, i, 2))
            i += 2
            continue
          }
          if (c == "\"") inq = 0
          emit(c)
          i += 1
          continue
        }
        if (c == "\"") {
          inq = 1
          emit(c)
          i += 1
          continue
        }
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

# Pure: classify a bounded load log (helper stderr fallback). `loader_open_refused`
# means the loader never reached the kernel verifier (for example libbpf refusing
# legacy map definitions); `capability_denied` means the process lacked CAP_BPF.
# Neither is a verifier rejection.
classify_load_failure() {
  local log="$1"
  [ -r "$log" ] || { printf 'unknown\n'; return 0; }
  if grep -Eqi 'processed [0-9]+ insns|BPF program load failed|invalid bpf|verifier log' "$log"; then
    printf 'verifier_rejected\n'
    return 0
  fi
  if grep -Eqi "legacy map definitions|failed to open object file|libbpf: elf:" "$log"; then
    printf 'loader_open_refused\n'
    return 0
  fi
  if grep -Eqi 'operation not permitted|permission denied|EPERM' "$log"; then
    printf 'capability_denied\n'
    return 0
  fi
  printf 'unknown\n'
}

# ---------------------------------------------------------------------------
# Load-only helper preflight.
#
# The load-only gate runs a test-only Aya 0.16 helper (`guard-load-only`), not
# `bpftool`. The helper is an artifact of its own, so its identity is checked
# before anything executes it: exact SHA-256 (operator-supplied, never guessed),
# same ELF architecture as the host, and a GLIBC requirement the host satisfies.
# ---------------------------------------------------------------------------

# Pure: host architecture name as the ELF reader spells it.
host_arch() {
  case "$(uname -m)" in
    x86_64|amd64) printf 'x86_64\n' ;;
    aarch64|arm64) printf 'aarch64\n' ;;
    *) printf 'unknown\n' ;;
  esac
}

# Pure: two architecture names agree and neither is unknown.
arch_matches() {
  [ "$1" != "unknown" ] && [ "$2" != "unknown" ] && [ "$1" = "$2" ]
}

# Pure: the helper hash is only provable when an approved pin was supplied.
helper_hash_verdict() {
  local expected="$1" actual="$2"
  if [ -z "$expected" ]; then
    printf 'unpinned\n'
  elif [ "$expected" = "$actual" ]; then
    printf 'match\n'
  else
    printf 'mismatch\n'
  fi
}

# ---------------------------------------------------------------------------
# Preflight verdict. A single recorded FAIL blocks every phase; a NOT RUN
# (unproven prerequisite) also blocks, because a phase must not run on an
# unproven gate. Only an all-PASS file yields `ok`.
# ---------------------------------------------------------------------------

# Pure: status file lines are "<gate>\t<result>".
preflight_verdict() {
  local file="$1"
  [ -s "$file" ] || { printf 'incomplete\n'; return 0; }
  if awk -F'\t' '$2=="FAIL"{f=1} END{exit !f}' "$file"; then
    printf 'fail\n'
    return 0
  fi
  if awk -F'\t' '$2!="PASS"{f=1} END{exit !f}' "$file"; then
    printf 'incomplete\n'
    return 0
  fi
  printf 'ok\n'
}

# Pure: run phases only on an `ok` verdict. The callback receives one phase
# name at a time. This is the single gate between preflight and execution.
run_phases() {
  local verdict="$1" callback="$2" phase
  shift 2
  [ "$verdict" = "ok" ] || return 1
  for phase in "$@"; do
    "$callback" "$phase" || return 1
  done
  return 0
}

# ---------------------------------------------------------------------------
# Read-only baseline. Nothing here mutates host state.
# ---------------------------------------------------------------------------

# The single source of truth for the snapshot manifest: `<gate>:<file>`.
#
# `capture_snapshot` hashes exactly these files and `compare_baseline` looks up
# exactly these keys, so a normalised file cannot be hashed under one name and
# looked up under another (the nft regression in
# `docs/team1-guard-runtime-run3.md`).
readonly SNAPSHOT_FILES=(
  "pids:pids.txt"
  "listeners:listeners.txt"
  "iptables:iptables.normalized.txt"
  "nft:nft.normalized.txt"
  "bpf-progs:bpf-progs.txt"
  "bpf-links:bpf-links.txt"
  "bpf-net:bpf-net.txt"
  "qdisc:qdisc.txt"
  "mounts:mounts.txt"
)

# The file names in manifest order, for `sha256sum`.
snapshot_file_names() {
  local pair
  for pair in "${SNAPSHOT_FILES[@]}"; do printf '%s\n' "${pair##*:}"; done
}

baseline_dir() { printf '%s/preflight/baseline\n' "$LAB_ROOT"; }
postflight_dir() { printf '%s/preflight/postflight\n' "$LAB_ROOT"; }

# Capture the host's read-only state into one directory. Nothing here mutates
# host state; a missing tool is recorded as unavailable, never as a clean result.
capture_snapshot() {
  local dir="$1"
  mkdir -p -- "$dir" || die "cannot create snapshot dir $dir"
  {
    printf 'collected=%s\n' "$(now_utc)"
    printf 'host=%s\n' "$(hostname 2>/dev/null || echo unknown)"
    printf 'kernel=%s\n' "$(uname -r)"
    printf 'glibc=%s\n' "$(getconf GNU_LIBC_VERSION 2>/dev/null || echo unavailable)"
  } > "$dir/facts.txt"

  # Production process identities. PIDs and start times, never command lines
  # that could contain a credential.
  : > "$dir/pids.txt"
  local name pid
  for name in hydra-core hydra-proxy hydra-guard; do
    pgrep -x "$name" 2>/dev/null | while read -r pid; do
      [ -n "$pid" ] || continue
      printf '%s pid=%s start=%s\n' "$name" "$pid" \
        "$(proc_starttime "$pid" || echo unknown)"
    done >> "$dir/pids.txt"
  done

  if command -v ss >/dev/null 2>&1; then
    ss -H -ltnup > "$dir/listeners.txt" 2>/dev/null || true
  else
    printf 'ss unavailable\n' > "$dir/listeners.txt"
  fi

  if command -v iptables-save >/dev/null 2>&1; then
    iptables-save > "$dir/iptables.txt" 2>/dev/null || printf 'iptables-save failed\n' > "$dir/iptables.txt"
  else
    printf 'iptables-save unavailable\n' > "$dir/iptables.txt"
  fi
  # Normalised copy is what gets hashed; the raw file above is kept for audit.
  normalize_iptables < "$dir/iptables.txt" > "$dir/iptables.normalized.txt"
  if command -v nft >/dev/null 2>&1; then
    nft list ruleset > "$dir/nft.txt" 2>/dev/null || printf 'nft list ruleset failed\n' > "$dir/nft.txt"
  else
    printf 'nft unavailable\n' > "$dir/nft.txt"
  fi
  # Normalised copy is what gets hashed; the raw file above is kept for audit.
  normalize_nft < "$dir/nft.txt" > "$dir/nft.normalized.txt"

  if command -v bpftool >/dev/null 2>&1; then
    bpftool prog show > "$dir/bpf-progs.txt" 2>/dev/null || printf 'bpftool prog show failed\n' > "$dir/bpf-progs.txt"
    bpftool link show > "$dir/bpf-links.txt" 2>/dev/null || printf 'bpftool link show failed\n' > "$dir/bpf-links.txt"
    bpftool net show > "$dir/bpf-net.txt" 2>/dev/null || printf 'bpftool net show failed\n' > "$dir/bpf-net.txt"
  else
    printf 'bpftool unavailable\n' > "$dir/bpf-progs.txt"
    printf 'bpftool unavailable\n' > "$dir/bpf-links.txt"
    printf 'bpftool unavailable\n' > "$dir/bpf-net.txt"
  fi

  if command -v tc >/dev/null 2>&1; then
    tc qdisc show > "$dir/qdisc.txt" 2>/dev/null || printf 'tc qdisc show failed\n' > "$dir/qdisc.txt"
  else
    printf 'tc unavailable\n' > "$dir/qdisc.txt"
  fi

  # Mount table: proves the load phase never mounts anything on the host.
  awk '{print $2}' /proc/self/mounts 2>/dev/null | sort > "$dir/mounts.txt" \
    || printf 'mounts unavailable\n' > "$dir/mounts.txt"

  # Hash exactly the files the comparison will look up (shared list).
  ( cd "$dir" && sha256sum $(snapshot_file_names) > digests.txt )
}

capture_baseline() {
  capture_snapshot "$(baseline_dir)"
  say "baseline:  $(baseline_dir) (read-only)"
}

# Compare the post-run host state with the baseline. A baseline item that was
# unavailable on either side is NOT RUN, never PASS: an absent tool proves
# nothing about the host.
compare_baseline() {
  local base post before after rc=0
  base="$(baseline_dir)"
  post="$(postflight_dir)"
  [ -f "$base/digests.txt" ] || { record "postflight" "baseline_present" "FAIL" "no baseline"; return 1; }
  capture_snapshot "$post"
  # `iptables` and `nft` are compared through their normalised text; every other
  # item through its raw text. The manifest and this lookup share
  # `SNAPSHOT_FILES`, so the keys cannot drift apart again.
  local pair item file reason
  for pair in "${SNAPSHOT_FILES[@]}"; do
    item="${pair%%:*}"
    file="${pair##*:}"
    if grep -Eq 'unavailable|failed' "$base/$file" 2>/dev/null || \
       grep -Eq 'unavailable|failed' "$post/$file" 2>/dev/null; then
      record "postflight" "production_${item}_unchanged" "NOT RUN" "tool unavailable; cannot prove"
      rc=1
      continue
    fi
    before="$(grep "  $file$" "$base/digests.txt" 2>/dev/null | cut -d' ' -f1)"
    after="$(grep "  $file$" "$post/digests.txt" 2>/dev/null | cut -d' ' -f1)"
    # A missing manifest entry is a producer failure: report it explicitly. It
    # must never fall through to a comparison (empty == empty is not a match).
    if [ -z "$before" ] || [ -z "$after" ]; then
      record "postflight" "production_${item}_unchanged" "NOT RUN" \
        "digest entry missing from the snapshot manifest ($file)"
      rc=1
      continue
    fi
    reason="digest matched"
    [ "$item" = "iptables" ] && reason="normalised digest matched (timestamp/counters discarded)"
    [ "$item" = "nft" ] && reason="normalised digest matched (runtime counters discarded)"
    if [ "$before" = "$after" ]; then
      record "postflight" "production_${item}_unchanged" "PASS" "$reason"
    else
      record "postflight" "production_${item}_unchanged" "FAIL" "digest changed"
      rc=1
    fi
  done
  # No lab path may appear in the host mount table (the load phase never mounts).
  if grep -Fq -- "$LAB_ROOT" /proc/self/mounts 2>/dev/null; then
    record "postflight" "no_stale_lab_mount" "FAIL" "a lab path is still mounted on the host"
    rc=1
  else
    record "postflight" "no_stale_lab_mount" "PASS" "no lab path in the host mount table"
  fi
  return "$rc"
}

# ---------------------------------------------------------------------------
# Owned resources and cleanup. Every signal is preceded by a PID-reuse check.
# ---------------------------------------------------------------------------

proc_starttime() {
  # Field 22 of /proc/<pid>/stat is the start time in clock ticks since boot.
  # The comm field can contain spaces, so strip through the closing paren first.
  local pid="$1" stat
  stat="$(cat "/proc/$pid/stat" 2>/dev/null)" || return 1
  stat="${stat##*) }"
  printf '%s\n' "$stat" | awk '{print $20}'
}

proc_exe() {
  readlink -f "/proc/$1/exe" 2>/dev/null || true
}

# Pure: recorded identity vs current identity. The start time is authoritative;
# an executable mismatch is refused when both sides recorded one.
identity_matches() {
  local _pid="$1" rec_start="$2" rec_exe="$3" cur_start="$4" cur_exe="$5"
  [ -n "$rec_start" ] && [ "$rec_start" != "unknown" ] || return 1
  [ "$rec_start" = "$cur_start" ] || return 1
  [ -z "$rec_exe" ] || [ "$rec_exe" = "$cur_exe" ]
}

# Pure: decide whether a signal may be sent.
decide_signal() {
  local rec_start="$1" cur_start="$2"
  if [ -n "$rec_start" ] && [ "$rec_start" != "unknown" ] && [ "$rec_start" = "$cur_start" ]; then
    printf 'send\n'
  else
    printf 'refuse\n'
  fi
}

track_pid() {
  local pid="$1" start exe
  [ -n "$pid" ] || return 1
  start="$(proc_starttime "$pid" 2>/dev/null)" || start="unknown"
  exe="$(proc_exe "$pid")"
  OWNED_PIDS+=("$pid")
  OWNED_STARTS+=("$start")
  OWNED_EXES+=("$exe")
}

# Refresh the executable after the process has settled (e.g. after `ip netns
# exec` has replaced the launcher with the real target).
refresh_exe() {
  local pid="$1" i
  i="$(owned_index_for "$pid")" || return 1
  OWNED_EXES[$i]="$(proc_exe "$pid")"
}

owned_index_for() {
  local pid="$1" i
  for i in "${!OWNED_PIDS[@]}"; do
    [ "${OWNED_PIDS[$i]}" = "$pid" ] && { printf '%s\n' "$i"; return 0; }
  done
  return 1
}

track_netns() { OWNED_NETNS+=("$1"); }

pid_alive() {
  local pid="$1"
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

# Send one signal only when the recorded identity still matches. Returns 1 and
# refuses (never signals) on an unowned PID, a changed start time or a changed
# executable.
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
# /run/netns mount ownership (F3).
#
# `ip netns add` creates a tmpfs self-bind mount at /run/netns the first time it
# is used. The driver must never unmount/delete a pre-existing or shared mount.
# These decisions are pure so they can be exhaustively unit-tested without
# touching a mount; the runtime helpers below only observe the current state.
# ---------------------------------------------------------------------------

# Pure: decide what to do with the current /run/netns mount.
#   baseline_present  the mount existed before the driver did anything
#   current_present   the mount exists now
#   tracked_remaining 1 when a tracked netns still exists
#   other_entries     1 when the directory contains an entry we do not own
#   mount_id_ok       1 when the mount id still equals the recorded creation id
#   fstype            the current filesystem type
#   dir_empty         1 when the directory has no entries
# Output: leave | unmount | fail. Anything uncertain fails closed.
netns_mount_action() {
  local baseline_present="$1" current_present="$2" tracked_remaining="$3"
  local other_entries="$4" mount_id_ok="$5" fstype="$6" dir_empty="$7"
  if [ "$baseline_present" = "1" ]; then
    printf 'leave\n'
    return 0
  fi
  if [ "$current_present" != "1" ]; then
    printf 'leave\n'
    return 0
  fi
  if [ "$tracked_remaining" != "0" ] || [ "$other_entries" != "0" ] || \
     [ "$mount_id_ok" != "1" ] || [ "$fstype" != "tmpfs" ] || [ "$dir_empty" != "1" ]; then
    printf 'fail\n'
    return 0
  fi
  printf 'unmount\n'
}

# Pure: remove the directory only when it did not exist before, the mount was
# removed, and it is empty. A pre-existing directory is left alone.
netns_rmdir_action() {
  local baseline_dir_present="$1" mount_removed="$2" dir_empty="$3"
  if [ "$baseline_dir_present" = "0" ] && [ "$mount_removed" = "1" ] && [ "$dir_empty" = "1" ]; then
    printf 'rmdir\n'
  else
    printf 'leave\n'
  fi
}

# Pure: one re-exec decision. A private namespace always proceeds. A marker
# without a private namespace is a hard failure, never a bypass: the marker is
# only an anti-recursion guard, not proof of isolation.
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

# Pure: which ownership branch applies to /run/netns.
#   preexisting  the mount existed before the driver ran (inherited into the
#                private namespace); it is valid but NOT ours, so it must never
#                be unmounted and must never be labelled "owned"
#   owned        the driver's own `ip netns add` created a tmpfs mount
#   fail         the state cannot be attributed; never a PASS
# An empty mount id or an unknown fstype is never a valid branch.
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

# Pure: a pre-existing mount is only "left untouched" when its identity is
# unchanged. An unreadable baseline is never intact.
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

# Capture the pre-run ownership state. Read-only.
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
  if [ -d "$NETNS_DIR" ]; then
    NETNS_BASELINE_DIR_PRESENT=1
  else
    NETNS_BASELINE_DIR_PRESENT=0
  fi
}

# Called after the first successful `ip netns add`. Classify the mount into one
# truthful branch. A pre-existing mount is reported as `preexisting` (never
# `owned`), and a mount we created keeps its own id/fstype for the cleanup
# ownership proof.
record_netns_ownership() {
  local mount_id fstype dir_present=0
  if [ "$NETNS_BASELINE_PRESENT" = "1" ]; then
    mount_id="$NETNS_BASELINE_MOUNT_ID"
    fstype="$NETNS_BASELINE_FSTYPE"
  else
    mount_id="$(netns_mount_id)"
    fstype="$(netns_mount_fstype)"
  fi
  [ -d "$NETNS_DIR" ] && dir_present=1
  NETNS_OWNERSHIP="$(netns_ownership_outcome "$NETNS_BASELINE_PRESENT" \
    "$mount_id" "$fstype" "$dir_present")"
  case "$NETNS_OWNERSHIP" in
    owned)
      NETNS_CREATED_MOUNT_ID="$mount_id"
      NETNS_CREATED_FSTYPE="$fstype"
      NETNS_OWNED_BY_US=1
      return 0
      ;;
    preexisting)
      NETNS_CREATED_MOUNT_ID=""
      NETNS_CREATED_FSTYPE=""
      NETNS_OWNED_BY_US=0
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

# Record exactly one ownership gate: `netns_mount_owned` only when the driver
# created the mount, `netns_mount_preexisting` when it inherited one. The two
# are mutually exclusive by construction, so acceptance can require exactly one.
record_netns_ownership_gates() {
  if ! record_netns_ownership; then
    record "capture-chain" "netns_mount_owned" FAIL \
      "cannot attribute the $NETNS_DIR mount created by ip netns add"
    return 1
  fi
  case "$NETNS_OWNERSHIP" in
    owned)
      record "capture-chain" "netns_mount_owned" PASS \
        "id=$NETNS_CREATED_MOUNT_ID fstype=$NETNS_CREATED_FSTYPE"
      ;;
    preexisting)
      record "capture-chain" "netns_mount_preexisting" PASS \
        "id=$NETNS_BASELINE_MOUNT_ID fstype=$NETNS_BASELINE_FSTYPE; pre-existing mount is left untouched by design"
      ;;
    *)
      record "capture-chain" "netns_mount_owned" FAIL \
        "unexpected ownership outcome: $NETNS_OWNERSHIP"
      return 1
      ;;
  esac
  return 0
}

netns_tracked_remaining() {
  local ns listed names
  # If the listing cannot be read, assume a tracked netns may remain and fail
  # closed (the caller will not unmount).
  listed="$(ip netns list 2>/dev/null)" || return 0
  names="$(printf '%s\n' "$listed" | awk '{print $1}')"
  for ns in "${OWNED_NETNS[@]:-}"; do
    [ -n "$ns" ] || continue
    printf '%s\n' "$names" | grep -Fxq -- "$ns" && return 0
  done
  return 1
}

# Clean only a mount this driver created. A pre-existing mount, a surviving
# tracked netns, another entry, a changed mount id/fstype or a non-empty
# directory is left in place and recorded as a failure (never force-unmounted).
cleanup_netns_mount() {
  local current_present=0 tracked_remaining=1 other_entries=1
  local mount_id_ok=0 fstype="unknown" dir_empty=1 action rmdir_action
  if [ "$NETNS_BASELINE_PRESENT" = "1" ]; then
    # A pre-existing/shared mount is never unmounted. Its identity must still be
    # what we captured, so "left untouched" is a verified claim, not an
    # assumption. An unreadable baseline is never reported intact.
    if netns_mount_present && \
       [ "$(netns_preexisting_intact "$NETNS_BASELINE_MOUNT_ID" "$NETNS_BASELINE_FSTYPE" \
              "$(netns_mount_id)" "$(netns_mount_fstype)")" = "intact" ]; then
      record postflight "netns_dir_cleanup" PASS \
        "pre-existing $NETNS_DIR mount (id=$NETNS_BASELINE_MOUNT_ID) verified untouched"
    else
      record postflight "netns_dir_cleanup" FAIL \
        "pre-existing $NETNS_DIR mount changed or vanished (baseline id=$NETNS_BASELINE_MOUNT_ID fstype=$NETNS_BASELINE_FSTYPE)"
      return 1
    fi
    return 0
  fi
  if [ ! -r /proc/self/mountinfo ]; then
    record postflight "netns_dir_cleanup" FAIL \
      "cannot read /proc/self/mountinfo; refusing to guess"
    return 1
  fi
  if netns_mount_present; then
    current_present=1
  else
    current_present=0
  fi
  if [ "$current_present" = "0" ]; then
    record postflight "netns_dir_cleanup" PASS "$NETNS_DIR absent before and after"
    return 0
  fi
  if netns_tracked_remaining; then
    tracked_remaining=1
  else
    tracked_remaining=0
  fi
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
      record postflight "netns_dir_cleanup" PASS "$NETNS_DIR left untouched"
      return 0
      ;;
    fail)
      record postflight "netns_dir_cleanup" FAIL \
        "refusing to unmount $NETNS_DIR (tracked=$tracked_remaining other=$other_entries id_ok=$mount_id_ok fstype=$fstype empty=$dir_empty)"
      return 1
      ;;
    unmount)
      if ! command -v umount >/dev/null 2>&1; then
        record postflight "netns_dir_cleanup" FAIL "umount missing; refusing to guess"
        return 1
      fi
      if ! umount "$NETNS_DIR" 2>/dev/null; then
        record postflight "netns_dir_cleanup" FAIL "umount $NETNS_DIR failed; left in place"
        return 1
      fi
      rmdir_action="$(netns_rmdir_action "$NETNS_BASELINE_DIR_PRESENT" 1 \
        "$(netns_dir_entry_count)")"
      if [ "$rmdir_action" = "rmdir" ]; then
        if ! rmdir "$NETNS_DIR" 2>/dev/null; then
          record postflight "netns_dir_cleanup" FAIL \
            "owned mount removed but rmdir $NETNS_DIR failed"
          return 1
        fi
      fi
      record postflight "netns_dir_cleanup" PASS \
        "owned $NETNS_DIR mount removed; directory $rmdir_action"
      return 0
      ;;
  esac
  record postflight "netns_dir_cleanup" FAIL "unexpected action: $action"
  return 1
}

cleanup_owned() {
  local rc=0 pid ns
  [ "$CLEANED" -eq 1 ] && return 0
  for pid in "${OWNED_PIDS[@]:-}"; do
    [ -n "$pid" ] || continue
    stop_pid "$pid" || { warn "owned pid $pid survived or changed identity"; rc=1; }
  done
  for ns in "${OWNED_NETNS[@]:-}"; do
    [ -n "$ns" ] || continue
    ip netns del "$ns" 2>/dev/null || true
  done
  cleanup_netns_mount || rc=1
  # The JWT signing key is a lab secret; it is never evidence.
  [ -f "$LAB_ROOT/core/jwt.pem" ] && rm -f -- "$LAB_ROOT/core/jwt.pem"
  CLEANED=1
  return "$rc"
}

install_cleanup_trap() {
  trap 'on_exit $?' EXIT INT TERM
}

# Pure: removal requires an explicit --remove-lab, no --keep-lab, a green exit
# and a marker-owned root. Evidence is preserved by default.
should_remove_lab() {
  local remove="$1" keep="$2" rc="$3" marker="$4"
  if [ "$remove" = "1" ] && [ "$keep" != "1" ] && [ "$rc" = "0" ] && [ "$marker" = "yes" ]; then
    printf 'yes\n'
  else
    printf 'no\n'
  fi
}

on_exit() {
  local rc="$1" marker_ok="no" decision
  trap - EXIT INT TERM
  say ""
  say "## cleanup"
  cleanup_owned || true
  if [ "$OWNED_LAB_CREATED" -eq 1 ] && [ -f "$LAB_ROOT/$LAB_MARKER_NAME" ] && \
     grep -Fq -- "$LAB_MARKER_VALUE" "$LAB_ROOT/$LAB_MARKER_NAME"; then
    marker_ok="yes"
  fi
  decision="$(should_remove_lab "${REMOVE_LAB:-0}" "${KEEP_LAB:-0}" "$rc" "$marker_ok")"
  if [ "$decision" = "yes" ]; then
    # Only remove a lab this driver created and only when it is idle. The
    # trailing slash excludes the driver's own `--lab-root <root>` argv.
    local hits
    hits="$(pgrep -f -- "$LAB_ROOT/" 2>/dev/null | grep -vx -- "$$" || true)"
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

# ---------------------------------------------------------------------------
# Phase verdicts.
#
# `record()` writes four columns: 1=phase, 2=gate, 3=result, 4=reason. Every
# filter below therefore compares the phase on column 1 and the result on
# column 3. (The separate preflight file has two columns: gate, result.)
#
# A phase passes only when every required gate is PRESENT and PASS. A missing
# row is never a vacuous pass: if a helper pipe dies and records nothing, the
# phase is `missing`, which blocks and fails.
# ---------------------------------------------------------------------------

# Gates the load-only phase must produce before capture may start.
readonly LOAD_ONLY_REQUIRED_GATES=(
  embedded_object_identity
  load_report_protocol
  load_only_contract
  loader_opens_both_programs
  verifier_accepts_both_programs
  load_only_no_residual_programs
  load_only_no_residual_maps
)

# Pure: verdict for one phase -> pass | fail | missing | notrun.
# Precedence: a recorded failure wins, then a missing required gate, then an
# unproven gate. `missing` is a harness/producer failure, never a pass.
phase_verdict() {
  local file="$1" phase="$2" gate rows
  shift 2
  [ -f "$file" ] || { printf 'missing\n'; return 0; }
  local any_fail=0 any_missing=0 any_notrun=0
  for gate in "$@"; do
    rows="$(awk -F'\t' -v p="$phase" -v g="$gate" '$1==p && $2==g {print $3}' "$file")"
    if [ -z "$rows" ]; then
      any_missing=1
      continue
    fi
    case "$rows" in *FAIL*) any_fail=1 ;; esac
    if printf '%s\n' "$rows" | grep -qxE 'NOT RUN|SKIP'; then
      any_notrun=1
    fi
  done
  if [ "$any_fail" -eq 1 ]; then printf 'fail\n'
  elif [ "$any_missing" -eq 1 ]; then printf 'missing\n'
  elif [ "$any_notrun" -eq 1 ]; then printf 'notrun\n'
  else printf 'pass\n'
  fi
}

# Pure: the load-only phase verdict from the live status file.
load_phase_verdict() {
  phase_verdict "${RESULTS_FILE:-/nonexistent}" load-only "${LOAD_ONLY_REQUIRED_GATES[@]}"
}

# Pure: may a dependent phase (capture chain) run? Only a proven load may.
phase_may_run_after_load() {
  [ "${1:-}" = "pass" ]
}

# Pure: map a phase verdict to the `<result>\t<reason>` recorded for the phase.
phase_verdict_record() {
  case "${1:-}" in
    pass) printf 'PASS\tall required gates passed\n' ;;
    fail) printf 'FAIL\ta required gate failed\n' ;;
    notrun) printf 'NOT RUN\ta required gate is unproven\n' ;;
    *) printf 'FAIL\trequired gate record missing (producer failure)\n' ;;
  esac
}

# Record the load-report gates produced by `load_report.py evaluate`.
#
# This is production code (used by run_load_only) so the pure regression
# exercises the real TSV writer and the real parser, not a hand-built format.
record_load_report_gates() {
  local script="$1" report="$2" object_sha="$3" helper_rc="$4"
  local gate result reason
  while IFS=$'\t' read -r gate result reason; do
    [ -n "$gate" ] || continue
    case "$gate" in \#*) continue ;; esac
    record load-only "$gate" "$result" "$reason"
  done < <(python3 "$script" evaluate \
             --report "$report" \
             --object-sha "$object_sha" \
             --expected-sha "$object_sha" \
             --helper-rc "$helper_rc" 2>/dev/null)
}

# ---------------------------------------------------------------------------
# Result recording. A skipped gate is never PASS.
# ---------------------------------------------------------------------------

record() {
  local phase="$1" gate="$2" result="$3" reason="${4:-}"
  # The status file exists only after the lab is created; read-only preflight
  # observations before that point are printed, not recorded.
  [ -n "${RESULTS_FILE:-}" ] || return 0
  printf '%s\t%s\t%s\t%s\n' "$phase" "$gate" "$result" "$reason" >> "$RESULTS_FILE"
  case "$result" in
    PASS) say "  PASS     $gate${reason:+ ($reason)}" ;;
    FAIL) say "  FAIL     $gate${reason:+ ($reason)}" ;;
    "NOT RUN") say "  NOT RUN  $gate${reason:+ ($reason)}" ;;
    SKIP) say "  SKIP     $gate${reason:+ ($reason)}" ;;
  esac
}

# Record into the preflight status file *and* the main status file.
preflight_record() {
  local gate="$1" result="$2" reason="${3:-}"
  [ -n "${PREFLIGHT_FILE:-}" ] && \
    printf '%s\t%s\n' "$gate" "$result" >> "$PREFLIGHT_FILE"
  record preflight "$gate" "$result" "$reason"
}

result_count() {
  awk -F'\t' -v want="$1" '$3==want {n++} END {print n+0}' "$RESULTS_FILE"
}

final_exit_code() {
  local failed notrun
  failed="$(result_count FAIL)"
  notrun="$(result_count "NOT RUN")"
  if [ "$failed" -gt 0 ]; then
    return 1
  fi
  if [ "$notrun" -gt 0 ]; then
    return 3
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Small utilities.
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

sha256_of() { sha256sum -- "$1" | cut -d' ' -f1; }

tc_counter_sum() {
  # Sum the `pkt` counts from `tc -s filter show`. Text output is used because
  # the JSON action schema differs across iproute2 versions.
  local ns="$1" dev="$2" direction="$3"
  ip netns exec "$ns" tc -s filter show dev "$dev" "$direction" 2>/dev/null | \
    awk '/Sent/ {for (i = 1; i <= NF; i++) if ($i == "pkt") {sum += $(i-1)}} END {print sum + 0}'
}

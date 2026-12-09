#!/usr/bin/env bash
# Independent host snapshot for the Guard resilience harness.
#
# Run this OUTSIDE the lab (as root, in the host init namespace) before and after
# a driver run. `verify_saturation.py finalize` binds the two files.
#
# Fix round 3 (re-review §5.2/§5.3/§5.4/§5.5):
#   * an **empty set is a valid measurement**. Zero BPF pins, zero Hydra
#     processes, an empty /run/netns and zero listeners are recorded as
#     `state=none` and count as complete. Only a *failed tool* (non-zero exit,
#     unreadable path, unsupported command) or a missing non-set file makes an
#     item unavailable.
#   * `iptables-save` header lines (`# Generated ... on <date>`,
#     `# Completed on <date>`, `# comments`) are dropped and packet/byte
#     counters are zeroed; rules and policy text are preserved. A rules change
#     still changes the digest (unit-tested).
#   * `nft` counter text is normalized the same way.
#   * optional items (`containers`) are reported but excluded from the canonical
#     `state_sha256`, so a production container restart is not a host change.
#   * volatile BPF stats (`run_cnt`, `run_time_ns`) are normalized when present.
#   * every item is tri-state. `state_complete=0` plus `unavailable_items=...`
#     makes `finalize` NOT RUN, never PASS.
#   * RAW facts are preserved for a reviewer, and each item carries its own
#     digest so a per-item diff is possible.
#   * the `after` snapshot must be taken with `--bind-status <raw status.tsv>`;
#     its `status_sha256` binds it to that exact run, so a copied before file
#     can never satisfy the attestation.
#
# This script is read-only. It never mounts, signals, attaches or writes outside
# the output path.

set -uo pipefail

OUT=""
BIND_STATUS=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --out) OUT="${2:-}"; shift 2 ;;
    --bind-status) BIND_STATUS="${2:-}"; shift 2 ;;
    -h|--help) sed -n '1,30p' "$0"; exit 0 ;;
    *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
  esac
done
[ -n "$OUT" ] || { printf -- '--out is required\n' >&2; exit 2; }
case "$OUT" in
  /*) ;;
  *) printf -- '--out must be an absolute path\n' >&2; exit 2 ;;
esac

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
STATE="$TMP/state"
mkdir -p "$STATE"
umask 077

# Set-like items may legitimately be empty; `facts` must never be empty.
SET_ITEMS="listeners hydra-procs bpf-progs bpf-links bpf-pins qdisc routes iptables nft netns"
REQUIRED_ITEMS="facts $SET_ITEMS mounts"
OPTIONAL_ITEMS="containers"

UNAVAILABLE="$TMP/unavailable"
: > "$UNAVAILABLE"

mark_unavailable() { printf '%s\n' "$1" >> "$UNAVAILABLE"; }

# A set-like file is unavailable only when the tool itself failed.
check_set_item() {
  local item="$1" file="$STATE/$1.txt"
  if [ ! -f "$file" ]; then
    mark_unavailable "$item"
    return 0
  fi
  if grep -Eq '^(ss|ps|bpftool|tc|ip|iptables-save|nft|find|netns)[^#]* (failed|unavailable)' "$file" 2>/dev/null; then
    mark_unavailable "$item"
    return 0
  fi
  if grep -Eq 'unavailable|unreadable' "$file" 2>/dev/null; then
    mark_unavailable "$item"
    return 0
  fi
  # An empty set is a measurement: record an explicit marker for review.
  if [ ! -s "$file" ]; then
    printf '# none\n' > "$file"
  fi
}

# ---------------------------------------------------------------------------
# Canonical state block. Nothing volatile goes in here.
# ---------------------------------------------------------------------------

if [ -r /proc/sys/kernel/hostname ]; then
  cp -- /proc/sys/kernel/hostname "$STATE/hostname.raw"
else
  printf 'hostname unreadable\n' > "$STATE/hostname.raw"
fi
printf 'kernel=%s\n' "$(uname -r 2>/dev/null || echo unavailable)" > "$STATE/facts.txt"
printf 'glibc=%s\n' "$(getconf GNU_LIBC_VERSION 2>/dev/null || echo glibc-unavailable)" >> "$STATE/facts.txt"
printf 'hostname=%s\n' "$(cat "$STATE/hostname.raw" 2>/dev/null || echo unavailable)" >> "$STATE/facts.txt"

# run_set <item> <tool...> : capture the tool's stdout and record an explicit
# failure marker when the tool is absent or exits non-zero. A successful tool
# with no rows is a valid empty set (`# none`).
run_set() {
  local item="$1"; shift
  local raw="$TMP/$item.raw" rc=0
  if ! command -v "$1" >/dev/null 2>&1; then
    printf '%s unavailable (not installed)\n' "$item" > "$STATE/$item.txt"
    mark_unavailable "$item"
    return 0
  fi
  "$@" > "$raw" 2>/dev/null || rc=$?
  if [ "$rc" -ne 0 ]; then
    printf '%s unavailable (exit %s)\n' "$item" "$rc" > "$STATE/$item.txt"
    mark_unavailable "$item"
    return 0
  fi
  cat "$raw"
}

{ run_set listeners ss -H -ltnup || true; } | sort > "$STATE/listeners.txt"

# Capture `ps` output first and test its own exit status (I4). `|| true` inside a
# pipeline would mask a failed/timed-out/permission-denied `ps` as a valid empty
# set; here a real failure marks the item unavailable.
if command -v ps >/dev/null 2>&1; then
  if ps -eo pid=,comm= > "$TMP/ps.raw" 2>/dev/null; then
    awk '$2 ~ /^hydra-/ {print $1" "$2}' "$TMP/ps.raw" | sort > "$STATE/hydra-procs.txt"
  else
    ps_rc=$?
    printf 'hydra-procs unavailable (ps exit %s)\n' "$ps_rc" > "$STATE/hydra-procs.txt"
    mark_unavailable "hydra-procs"
  fi
else
  printf 'hydra-procs unavailable (ps not installed)\n' > "$STATE/hydra-procs.txt"
  mark_unavailable "hydra-procs"
fi

if command -v docker >/dev/null 2>&1; then
  if ! docker ps --format '{{.ID}} {{.Names}} {{.Image}}' 2>/dev/null | sort > "$STATE/containers.txt"; then
    printf 'containers unavailable (docker failed)\n' > "$STATE/containers.txt"
  fi
else
  printf 'containers unavailable (not installed)\n' > "$STATE/containers.txt"
fi

normalize_bpf() {
  sed -E 's/(run_cnt|run_time_ns)[= ]+[0-9]+/\1=0/g'
}

if command -v bpftool >/dev/null 2>&1; then
  if bpftool prog show > "$TMP/progs.raw" 2>/dev/null; then
    normalize_bpf < "$TMP/progs.raw" | sort > "$STATE/bpf-progs.txt"
  else
    printf 'bpf-progs unavailable (bpftool prog failed)\n' > "$STATE/bpf-progs.txt"
    mark_unavailable "bpf-progs"
  fi
  if bpftool link show > "$TMP/links.raw" 2>/dev/null; then
    normalize_bpf < "$TMP/links.raw" | sort > "$STATE/bpf-links.txt"
  else
    printf 'bpf-links unavailable (bpftool link failed)\n' > "$STATE/bpf-links.txt"
    mark_unavailable "bpf-links"
  fi
else
  printf 'bpf-progs unavailable (bpftool not installed)\n' > "$STATE/bpf-progs.txt"
  printf 'bpf-links unavailable (bpftool not installed)\n' > "$STATE/bpf-links.txt"
  mark_unavailable "bpf-progs"; mark_unavailable "bpf-links"
fi

BPF_FS="${HOST_SNAPSHOT_BPF_FS:-/sys/fs/bpf}"
printf 'bpf_fs=%s\n' "$BPF_FS" >> "$STATE/facts.txt"
if [ -d "$BPF_FS" ]; then
  if find "$BPF_FS" -mindepth 1 2>/dev/null | sort > "$STATE/bpf-pins.txt"; then
    :
  else
    printf 'bpf-pins unavailable (find failed on %s)\n' "$BPF_FS" > "$STATE/bpf-pins.txt"
    mark_unavailable "bpf-pins"
  fi
else
  printf 'bpf-pins unavailable (%s absent)\n' "$BPF_FS" > "$STATE/bpf-pins.txt"
  mark_unavailable "bpf-pins"
fi

if command -v tc >/dev/null 2>&1; then
  tc qdisc show > "$TMP/qdisc.raw" 2>/dev/null \
    && sort "$TMP/qdisc.raw" > "$STATE/qdisc.txt" \
    || { printf 'qdisc unavailable (tc failed)\n' > "$STATE/qdisc.txt"; mark_unavailable "qdisc"; }
else
  printf 'qdisc unavailable (not installed)\n' > "$STATE/qdisc.txt"; mark_unavailable "qdisc"
fi

if command -v ip >/dev/null 2>&1; then
  ip route show table all > "$TMP/routes.raw" 2>/dev/null \
    && sort "$TMP/routes.raw" > "$STATE/routes.txt" \
    || { printf 'routes unavailable (ip route failed)\n' > "$STATE/routes.txt"; mark_unavailable "routes"; }
else
  printf 'routes unavailable (not installed)\n' > "$STATE/routes.txt"; mark_unavailable "routes"
fi

# Drop `#` header/comment lines and zero per-chain counters; keep every rule.
if command -v iptables-save >/dev/null 2>&1; then
  if iptables-save > "$TMP/ipt.raw" 2>/dev/null; then
    { grep -v '^#' "$TMP/ipt.raw" || :; } \
      | sed -E 's/\[[0-9]+:[0-9]+\]/[0:0]/g' | sort > "$STATE/iptables.txt"
  else
    printf 'iptables unavailable (iptables-save failed)\n' > "$STATE/iptables.txt"
    mark_unavailable "iptables"
  fi
else
  printf 'iptables unavailable (not installed)\n' > "$STATE/iptables.txt"; mark_unavailable "iptables"
fi

if command -v nft >/dev/null 2>&1; then
  if nft list ruleset > "$TMP/nft.raw" 2>/dev/null; then
    { grep -v '^#' "$TMP/nft.raw" || :; } \
      | sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter packets 0 bytes 0/g' \
      | sort > "$STATE/nft.txt"
  else
    printf 'nft unavailable (nft failed)\n' > "$STATE/nft.txt"
    mark_unavailable "nft"
  fi
else
  printf 'nft unavailable (not installed)\n' > "$STATE/nft.txt"; mark_unavailable "nft"
fi

if [ -d /run/netns ]; then
  if ! find /run/netns -mindepth 1 -maxdepth 1 2>/dev/null | sort > "$STATE/netns.txt"; then
    printf 'netns unavailable (find failed on /run/netns)\n' > "$STATE/netns.txt"
    mark_unavailable "netns"
  fi
else
  : > "$STATE/netns.txt"
fi

if [ -r /proc/1/mounts ]; then
  {
    printf 'source=host-init-namespace\n'
    awk '{print $2" "$3" "$4}' /proc/1/mounts 2>/dev/null | sort
  } > "$STATE/mounts.txt"
else
  printf 'mounts unverified (host namespace not readable)\n' > "$STATE/mounts.txt"
  mark_unavailable "mounts"
fi

# A successful tool with no rows is a valid measurement: mark it explicitly.
for item in listeners hydra-procs bpf-progs bpf-links bpf-pins qdisc routes iptables nft netns; do
  if grep -q 'unavailable' "$STATE/$item.txt" 2>/dev/null; then
    continue
  fi
  if [ ! -s "$STATE/$item.txt" ]; then
    printf '# none\n' > "$STATE/$item.txt"
  fi
done

if [ ! -s "$STATE/facts.txt" ] || grep -Eq 'unavailable|unreadable|unverified' "$STATE/facts.txt" 2>/dev/null; then
  mark_unavailable "facts"
fi

UNAVAILABLE_CSV="$(sort -u "$UNAVAILABLE" | paste -sd, -)"
STATE_COMPLETE=1
[ -z "$UNAVAILABLE_CSV" ] || STATE_COMPLETE=0

# Per-item digests for a reviewer-side diff (required and optional alike).
(
  cd "$STATE" || exit 1
  for file in $REQUIRED_ITEMS $OPTIONAL_ITEMS; do
    printf '%s  %s\n' "$(sha256sum "$file.txt" 2>/dev/null | cut -d' ' -f1)" "$file"
  done
) > "$STATE/digests-all.txt"

# The canonical digest covers *required* items only, and uses a required-only
# digest block. An optional item (a production container restart) must never
# read as a host change.
(
  cd "$STATE" || exit 1
  for file in $REQUIRED_ITEMS; do
    printf '%s  %s\n' "$(sha256sum "$file.txt" 2>/dev/null | cut -d' ' -f1)" "$file"
  done
) > "$STATE/digests.txt"
STATE_SHA="$(
  cd "$STATE" || exit 1
  { for file in $REQUIRED_ITEMS; do cat "$file.txt"; done; cat digests.txt; } \
    | sha256sum | cut -d' ' -f1
)"

COLLECTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
COLLECTED_EPOCH="$(date +%s)"

STATUS_SHA=""
if [ -n "$BIND_STATUS" ]; then
  if [ ! -r "$BIND_STATUS" ]; then
    printf 'cannot read --bind-status %s\n' "$BIND_STATUS" >&2
    exit 2
  fi
  STATUS_SHA="$(sha256sum "$BIND_STATUS" | cut -d' ' -f1)"
fi

{
  printf '# Guard resilience host snapshot (read-only)\n'
  printf 'collected=%s\n' "$COLLECTED"
  printf 'collected_epoch=%s\n' "$COLLECTED_EPOCH"
  printf 'uptime_s=%s\n' "$(cut -d' ' -f1 /proc/uptime 2>/dev/null || echo unavailable)"
  printf 'state_sha256=%s\n' "$STATE_SHA"
  printf 'state_complete=%s\n' "$STATE_COMPLETE"
  printf 'unavailable_items=%s\n' "$UNAVAILABLE_CSV"
  if [ -n "$STATUS_SHA" ]; then
    printf 'status_sha256=%s\n' "$STATUS_SHA"
  else
    printf 'status_sha256=\n'
  fi
  printf '\n## digests\n'
  cat "$STATE/digests-all.txt"
  for file in $REQUIRED_ITEMS $OPTIONAL_ITEMS; do
    printf '\n## %s\n' "$file"
    cat "$STATE/$file.txt" 2>/dev/null || printf 'unavailable\n'
  done
} > "$OUT"
chmod 0600 "$OUT" 2>/dev/null || true

printf 'wrote %s (state_sha256=%s state_complete=%s unavailable=%s)\n' \
  "$OUT" "$STATE_SHA" "$STATE_COMPLETE" "${UNAVAILABLE_CSV:-none}"

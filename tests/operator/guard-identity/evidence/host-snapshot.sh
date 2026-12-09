#!/usr/bin/env bash
# Bounded host snapshot for the distinct-UID Guard lab.
#
# Read-only: it only queries listeners, containers, routes, BPF inventory,
# qdisc/firewall tables, mounts and the global account files.  It never changes
# any of them.  `capture` writes a directory of normalized observations plus a
# digest manifest; `compare` turns two captures into the tri-state map the
# evaluator reads (`true` proven equal, `false` proven changed, `null` not
# measurable -> NOT RUN, never PASS).
#
# Usage:
#   host-snapshot.sh capture <dir> [--lab-root <path>]
#   host-snapshot.sh compare <before> <after> <out.json> [--lab-root <path>]
#
# shellcheck shell=bash

set -uo pipefail

LAB_ROOT_ARG=""
normalize_iptables() { grep -vE '^(#|$)' | sed -E 's/\[[0-9]+:[0-9]+\]/[PKTS]/g'; }

# `nft list ruleset` embeds live packet/byte counters in the ruleset text, so a
# busy host changes the output without any rule changing.  Team2 run 8 produced a
# false `uid_production_unchanged` FAIL for exactly that reason: the rules were
# byte-identical once the counters were ignored.  Normalise the counter values
# (and the per-object `# handle N` comment, already dropped) while leaving every
# rule token -- table/chain/expression/policy/priority -- intact, so a real
# ruleset change still compares unequal.
normalize_nft() {
  grep -vE '^(#|$)' \
    | sed -E 's/use [0-9]+/use N/g' \
    | sed -E 's/\bpackets [0-9]+ bytes [0-9]+\b/packets P bytes B/g'
}

# The snapshot's own pid and its ancestors.  `capture` runs under the driver, so
# its own argv (and the driver's) can contain the `--lab-root
# /run/hydra-guard-uid-<token>` path, which makes `pgrep -af
# 'hydra-(core|guard|proxy)'` match the *harness* rather than a production
# process.  Those transient pids must never be reported as a production change.
harness_self_pids() {
  local pid="$$" hops=0 parent
  while [ -n "$pid" ] && [ "$pid" -gt 1 ] && [ "$hops" -lt 32 ]; do
    printf '%s\n' "$pid"
    parent="$(awk '{print $4}' "/proc/$pid/stat" 2>/dev/null || true)"
    [ -n "$parent" ] || break
    [ "$parent" = "$pid" ] && break
    pid="$parent"
    hops=$((hops + 1))
  done
}

# Drop the harness's own transient processes from a raw `pgrep -af` list.
# Everything else is passed through unchanged, so a real unexpected process still
# shows up as a difference.
filter_production_pids() {
  local self_pids pid line
  self_pids=" $(harness_self_pids | tr '\n' ' ') "
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    pid="${line%% *}"
    case "$self_pids" in
      *" $pid "*) continue ;;
    esac
    case "$line" in
      *"host-snapshot.sh"*) continue ;;
    esac
    printf '%s\n' "$line"
  done
}

mounts_path() {
  if [ -r /proc/1/mounts ]; then printf '/proc/1/mounts\n'; else printf '/proc/self/mounts\n'; fi
}

mounts_source() {
  if [ -r /proc/1/mounts ]; then
    printf 'host-init-namespace\n'
  else
    printf 'driver-namespace-unverified\n'
  fi
}

capture() {
  local dir="$1"
  mkdir -p -- "$dir" || return 1
  {
    printf 'collected=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'host=%s\n' "$(hostname 2>/dev/null || echo unknown)"
    printf 'kernel=%s\n' "$(uname -r)"
    printf 'glibc=%s\n' "$(getconf GNU_LIBC_VERSION 2>/dev/null || echo unavailable)"
  } > "$dir/facts.txt"

  if command -v ss >/dev/null 2>&1; then
    ss -H -ltnup > "$dir/listeners.txt" 2>/dev/null || printf 'ss failed\n' > "$dir/listeners.txt"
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
    bpftool prog show > "$dir/bpf-progs.txt" 2>/dev/null \
      || printf 'bpftool prog failed\n' > "$dir/bpf-progs.txt"
    bpftool link show > "$dir/bpf-links.txt" 2>/dev/null \
      || printf 'bpftool link failed\n' > "$dir/bpf-links.txt"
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
    tc qdisc show > "$dir/qdisc.txt" 2>/dev/null || printf 'tc failed\n' > "$dir/qdisc.txt"
  else
    printf 'tc unavailable\n' > "$dir/qdisc.txt"
  fi

  if command -v iptables-save >/dev/null 2>&1; then
    iptables-save > "$dir/iptables.raw.txt" 2>/dev/null \
      || printf 'iptables-save failed\n' > "$dir/iptables.raw.txt"
  else
    printf 'iptables-save unavailable\n' > "$dir/iptables.raw.txt"
  fi
  normalize_iptables < "$dir/iptables.raw.txt" > "$dir/iptables.txt"

  if command -v nft >/dev/null 2>&1; then
    nft list ruleset > "$dir/nft.raw.txt" 2>/dev/null \
      || printf 'nft failed\n' > "$dir/nft.raw.txt"
  else
    printf 'nft unavailable\n' > "$dir/nft.raw.txt"
  fi
  normalize_nft < "$dir/nft.raw.txt" > "$dir/nft.txt"

  {
    printf 'source=%s\n' "$(mounts_source)"
    awk '{print $2" "$3" "$4}' "$(mounts_path)" 2>/dev/null | sort
  } > "$dir/mounts.txt" || printf 'mounts unavailable\n' > "$dir/mounts.txt"
  if [ "$(mounts_source)" != "host-init-namespace" ]; then
    printf 'mounts unverified (host namespace not readable)\n' > "$dir/mounts.txt"
  fi

  # Production Hydra processes.  Lines naming this lab are removed at compare
  # time; the raw list is still captured so a change is visible.
  if command -v pgrep >/dev/null 2>&1; then
    pgrep -af 'hydra-(core|guard|proxy)' 2>/dev/null \
      | filter_production_pids | sort > "$dir/production-pids.txt" \
      || : > "$dir/production-pids.txt"
  else
    printf 'pgrep unavailable\n' > "$dir/production-pids.txt"
  fi

  if [ -r /etc/passwd ]; then
    sha256sum /etc/passwd | cut -d' ' -f1 > "$dir/passwd.sha256"
  else
    printf 'unavailable\n' > "$dir/passwd.sha256"
  fi
  if [ -r /etc/group ]; then
    sha256sum /etc/group | cut -d' ' -f1 > "$dir/group.sha256"
  else
    printf 'unavailable\n' > "$dir/group.sha256"
  fi

  (
    cd "$dir" && sha256sum listeners.txt containers.txt routes.txt bpf-progs.txt \
      bpf-links.txt bpf-pins.txt qdisc.txt iptables.txt nft.txt mounts.txt \
      production-pids.txt passwd.sha256 group.sha256 facts.txt > digests.txt
  )
}

compare() {
  local before="$1" after="$2" out="$3"
  python3 - "$before" "$after" "$out" "${LAB_ROOT_ARG:-}" \
    "${HARNESS_PIDS[*]:-}" "${HARNESS_PATHS[*]:-}" <<'PYEOF'
import hashlib
import json
import re
import sys
from pathlib import Path

before, after, out, lab_root, harness_pids_raw, harness_paths_raw = sys.argv[1:]
# Transient pids the harness owns (its own snapshot process and ancestors).  A
# line is only dropped when BOTH the pid is ours AND the command references one
# of our own scripts, so a pid that happens to collide but runs something else
# still counts as a real difference.
HARNESS_PIDS = {item for item in harness_pids_raw.split() if item}
HARNESS_PATHS = tuple(item for item in harness_paths_raw.split() if item)
ITEMS = {
    "listeners": "listeners.txt",
    "containers": "containers.txt",
    "routes": "routes.txt",
    "bpf_progs": "bpf-progs.txt",
    "bpf_links": "bpf-links.txt",
    "bpf_pins": "bpf-pins.txt",
    "qdisc": "qdisc.txt",
    "iptables": "iptables.txt",
    "nft": "nft.txt",
    "mounts": "mounts.txt",
    "production_pids": "production-pids.txt",
    "passwd": "passwd.sha256",
    "group": "group.sha256",
}
UNAVAILABLE = ("unavailable", "failed", "unreadable", "unverified")


# Volatile values that change without any rule/table change.  `capture` already
# normalises them, so this is idempotent; applying it here as well means a
# hand-written or older capture still compares on the rules rather than on live
# counters, and a real ruleset edit is still unequal.
VOLATILE = {
    "nft": (
        (re.compile(r"\bpackets [0-9]+ bytes [0-9]+\b"), "packets P bytes B"),
        (re.compile(r"\buse [0-9]+\b"), "use N"),
    ),
    "iptables": (
        (re.compile(r"\[[0-9]+:[0-9]+\]"), "[PKTS]"),
    ),
}

def normalize(text: str, *, strip_lab: bool, item: str = "") -> str:
    lines = []
    for line in text.splitlines():
        if strip_lab and lab_root and lab_root in line:
            continue
        if strip_lab and is_harness_transient(line):
            continue
        for pattern, replacement in VOLATILE.get(item, ()):
            line = pattern.sub(replacement, line)
        lines.append(line)
    return "\n".join(lines).strip()

def is_harness_transient(line: str) -> bool:
    """True for the harness's own snapshot/compare process lines.

    Requires the pid to be one we were told we own *and* the command line to
    name one of our own scripts.  A pid collision alone is not enough, and a
    foreign process that merely mentions a harness path but runs something else
    is not excluded either -- it must still be seen as a change.
    """
    pid = line.split(" ", 1)[0]
    if pid not in HARNESS_PIDS:
        return False
    return any(path and path in line for path in HARNESS_PATHS)


def read(directory: str, name: str):
    try:
        return Path(directory, name).read_text(encoding="utf-8")
    except OSError:
        return None


result = {}
for item, name in ITEMS.items():
    left = read(before, name)
    right = read(after, name)
    if left is None or right is None:
        result[item] = None
        continue
    strip_lab = item == "production_pids"
    left_norm = normalize(left, strip_lab=strip_lab, item=item)
    right_norm = normalize(right, strip_lab=strip_lab, item=item)
    if any(marker in left_norm.lower() for marker in UNAVAILABLE) or any(
        marker in right_norm.lower() for marker in UNAVAILABLE
    ):
        result[item] = None
        continue
    result[item] = left_norm == right_norm

with open(out, "w", encoding="utf-8") as handle:
    json.dump(result, handle, sort_keys=True, indent=2)
    handle.write("\n")
print(json.dumps(result, sort_keys=True))
PYEOF
}

# `main` is only entered when this file is executed, not when it is sourced by
# the pure tests, so the normalisers and the production-pid filter can be driven
# directly without side effects.
main() {
command="${1:-}"
shift || true
HARNESS_PIDS=()
HARNESS_PATHS=()

# Options are accepted both before and after the subcommand, so
# `compare <before> <after> <out> --harness-pid N` works as documented.
parse_option() {
  case "$1" in
    --lab-root) LAB_ROOT_ARG="${2:-}"; return 0 ;;
    --harness-pid) HARNESS_PIDS+=("${2:-}"); return 0 ;;
    --harness-path) HARNESS_PATHS+=("${2:-}"); return 0 ;;
    *) return 1 ;;
  esac
}

while [ "$#" -gt 0 ]; do
  parse_option "$1" "${2:-}" || break
  shift 2
done

case "$command" in
  capture)
    [ "$#" -ge 1 ] || { echo "usage: host-snapshot.sh capture <dir>" >&2; exit 2; }
    local_dir="$1"
    shift
    while [ "$#" -gt 0 ]; do
      parse_option "$1" "${2:-}" || break
      shift 2
    done
    capture "$local_dir"
    ;;
  compare)
    [ "$#" -ge 3 ] || { echo "usage: host-snapshot.sh compare <before> <after> <out> [--lab-root <p>] [--harness-pid <pid>]... [--harness-path <p>]..." >&2; exit 2; }
    local_before="$1"; local_after="$2"; local_out="$3"
    shift 3
    while [ "$#" -gt 0 ]; do
      parse_option "$1" "${2:-}" || break
      shift 2
    done
    compare "$local_before" "$local_after" "$local_out"
    ;;
  *)
    echo "usage: host-snapshot.sh capture|compare ..." >&2
    exit 2
    ;;
esac
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
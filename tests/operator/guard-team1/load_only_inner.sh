#!/usr/bin/env bash
# Run the test-only `guard-load-only` helper inside a PRIVATE network namespace.
#
# The helper uses the same Aya 0.16 loader as the product (`Ebpf::load` +
# `SchedClassifier::load`), because the approved object carries legacy `maps`
# definitions that libbpf v1.0+ refuses to open. `bpftool` is not used.
#
# Invoked only as:
#   unshare -n bash load_only_inner.sh <helper> <object> <expected-sha> <logdir>
#
# There is NO mount, NO pin, NO attach and NO netlink/qdisc change here: the
# private network namespace is containment only, so nothing this process does
# can touch host networking. The helper creates maps and loads programs, then
# drops them when it exits.
#
# Exit codes (mapped by driver.sh):
#   0  the helper ran; its own exit status is in <logdir>/load-helper.rc
#   31 the helper is missing or not executable
#   32 bad arguments / log directory
#   33 the helper produced no report file

set -uo pipefail

helper="${1:-}"
obj="${2:-}"
expected="${3:-}"
logdir="${4:-}"

[ -n "$logdir" ] && [ -d "$logdir" ] || exit 32
[ -n "$obj" ] && [ -f "$obj" ] || exit 32
case "$expected" in
  [0-9a-f][0-9a-f]*) [ ${#expected} -eq 64 ] || exit 32 ;;
  *) exit 32 ;;
esac
[ -n "$helper" ] && [ -f "$helper" ] && [ -x "$helper" ] || exit 31

report="$logdir/load-report.json"
rcfile="$logdir/load-helper.rc"
rm -f -- "$report" "$rcfile"

"$helper" "$obj" "$expected" > "$report" 2> "$logdir/load-helper.log"
printf '%s\n' "$?" > "$rcfile"

[ -s "$report" ] || exit 33
exit 0

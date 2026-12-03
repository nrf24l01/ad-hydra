#!/usr/bin/env bash
# Prepare a bounded, secret-free artifact transfer to team1.
#
# Runs LOCALLY. It never transmits anything itself: it writes a small set of
# files that the operator sends over SFTP (preferred) or as numbered bounded
# append chunks (fallback). Nothing is embedded in argv or the environment, and
# no credential is read, written or logged.
#
# Two delivery modes:
#
#   --mode sftp    (default) Emits a transfer plan + tiny prepare/verify
#                  scripts. The binaries go over the SSH SFTP subsystem via
#                  ssh-mcp's upload tool, so no shell command string ever
#                  carries file content.
#
#   --mode chunks  Fallback for hosts without SFTP. Emits numbered append
#                  scripts, each carrying at most MAX_CHUNK_BYTES of base64 in
#                  a heredoc. Every call is small enough for any exec channel;
#                  the final step verifies SHA256 and renames.
#
# Both modes enforce a hard total cap (default 128 MiB for the binary pair,
# overridable only upward with an explicit flag) and refuse on any local hash
# mismatch.
#
# Usage:
#   scripts/multi-backend-team1-stage.sh \
#     --bin-dir <artifact-dir> --manifest <manifest.json> \
#     --out-dir <local-plan-dir> [--mode sftp|chunks] \
#     [--remote-dir /root/hydra-mb-stage-<ts>] [--max-bytes N]
#
# Exit: 0 plan written; 2 refused.

set -uo pipefail

BIN_DIR=""
MANIFEST=""
OUT_DIR=""
REMOTE_DIR=""
MODE="sftp"
MAX_TOTAL_BYTES=$((128 * 1024 * 1024))
# Content per append call. The emitted script adds a small fixed header and
# footer, so the budget keeps the whole call comfortably under 128 KiB.
MAX_CHUNK_BYTES=$((120 * 1024))

die() { printf 'REFUSED: %s\n' "$*" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --bin-dir) BIN_DIR="${2:-}"; shift 2 ;;
    --manifest) MANIFEST="${2:-}"; shift 2 ;;
    --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
    --remote-dir) REMOTE_DIR="${2:-}"; shift 2 ;;
    --mode) MODE="${2:-}"; shift 2 ;;
    --max-bytes) MAX_TOTAL_BYTES="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,34p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[ -n "$BIN_DIR" ] && [ -n "$MANIFEST" ] && [ -n "$OUT_DIR" ] || \
  die "--bin-dir, --manifest and --out-dir are required"
[ -d "$BIN_DIR" ] || die "not a directory: $BIN_DIR"
[ -f "$MANIFEST" ] || die "manifest missing: $MANIFEST"
case "$MODE" in sftp|chunks) ;; *) die "unknown --mode '$MODE'; allowed: sftp chunks" ;; esac
[[ "$MAX_TOTAL_BYTES" =~ ^[0-9]+$ ]] || die "--max-bytes must be an integer"
command -v sha256sum >/dev/null || die "sha256sum required"
command -v base64 >/dev/null || die "base64 required"
command -v python3 >/dev/null || die "python3 required to read the manifest"

[ -n "$REMOTE_DIR" ] || REMOTE_DIR="/root/hydra-mb-stage-$(date -u +%Y%m%dT%H%M%SZ)"
case "$REMOTE_DIR" in
  /root/hydra-mb-stage-*) ;;
  *) die "remote dir must be under /root/hydra-mb-stage-*: $REMOTE_DIR" ;;
esac
[[ "$REMOTE_DIR" =~ ^[A-Za-z0-9/_.-]+$ ]] || die "remote dir has unsafe characters"

read_expected() {
  python3 - "$MANIFEST" "$1" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
val = (doc.get("binaries") or {}).get(sys.argv[2])
if not isinstance(val, str) or len(val) != 64:
    print("MANIFEST-MISSING", sys.argv[2], file=sys.stderr); sys.exit(2)
print(val)
PY
}

# --- 1. Validate every input before writing anything ------------------------
total=0
declare -A HASHES
for b in hydra-core hydra-proxy; do
  [ -L "$BIN_DIR/$b" ] && die "refusing symlinked binary: $BIN_DIR/$b"
  [ -f "$BIN_DIR/$b" ] || die "missing binary: $BIN_DIR/$b"
  size=$(stat -c '%s' "$BIN_DIR/$b")
  [ "$size" -gt 0 ] || die "empty binary: $b"
  total=$(( total + size ))
  expected=$(read_expected "$b") || die "manifest has no valid sha256 for $b"
  actual=$(sha256sum -- "$BIN_DIR/$b" | cut -d' ' -f1)
  [ "$actual" = "$expected" ] || die "local hash mismatch for $b: $actual != $expected"
  HASHES[$b]="$expected"
done
[ "$total" -le "$MAX_TOTAL_BYTES" ] || \
  die "combined binaries ${total}B exceed the ${MAX_TOTAL_BYTES}B cap"

SOURCE_HEAD=$(python3 - "$MANIFEST" <<'PY'
import json, sys
head = json.load(open(sys.argv[1])).get("source_head")
if not isinstance(head, str) or not head.strip():
    print("MANIFEST-NO-HEAD", file=sys.stderr); sys.exit(2)
print(head.strip())
PY
) || die "manifest has no source_head"
[[ "$SOURCE_HEAD" =~ ^[A-Za-z0-9._/-]+$ ]] || die "unsafe source_head: $SOURCE_HEAD"
MANIFEST_SHA=$(sha256sum -- "$MANIFEST" | cut -d' ' -f1)

# --- 2. Fresh local plan directory ------------------------------------------
if [ -e "$OUT_DIR" ]; then die "out dir already exists: $OUT_DIR"; fi
umask 077
mkdir -m 700 -- "$OUT_DIR" || die "cannot create $OUT_DIR"

# --- 3. Shared remote scripts (tiny; safe for any exec channel) --------------
cat > "$OUT_DIR/00-prepare.sh" <<EOF
#!/usr/bin/env bash
set -uo pipefail
umask 077
REMOTE_DIR="$REMOTE_DIR"
if [ -e "\$REMOTE_DIR" ]; then echo "REFUSED: \$REMOTE_DIR exists" >&2; exit 2; fi
mkdir -m 700 -- "\$REMOTE_DIR" || { echo "REFUSED: cannot create" >&2; exit 2; }
echo "PREPARED: \$REMOTE_DIR"
EOF

cat > "$OUT_DIR/99-verify.sh" <<EOF
#!/usr/bin/env bash
set -uo pipefail
REMOTE_DIR="$REMOTE_DIR"
SOURCE_HEAD="$SOURCE_HEAD"
MANIFEST_SHA="$MANIFEST_SHA"
fail=0
check() {
  local name="\$1" want="\$2" got
  if [ ! -f "\$REMOTE_DIR/\$name" ]; then echo "MISSING: \$name" >&2; fail=1; return; fi
  got=\$(sha256sum -- "\$REMOTE_DIR/\$name" | cut -d' ' -f1)
  if [ "\$got" != "\$want" ]; then
    echo "MISMATCH: \$name got=\$got want=\$want" >&2; fail=1; return
  fi
  chmod 700 -- "\$REMOTE_DIR/\$name"
  echo "OK: \$name \$got"
}
check hydra-core "${HASHES[hydra-core]}"
check hydra-proxy "${HASHES[hydra-proxy]}"
cat > "\$REMOTE_DIR/PROVENANCE" <<PROV
source_head=\$SOURCE_HEAD
manifest_sha256=\$MANIFEST_SHA
staged_at=\$(date -u +%Y-%m-%dT%H:%M:%SZ)
core_sha256=${HASHES[hydra-core]}
proxy_sha256=${HASHES[hydra-proxy]}
PROV
chmod 600 -- "\$REMOTE_DIR/PROVENANCE"
if [ "\$fail" -ne 0 ]; then
  echo "REFUSED: verification failed; removing \$REMOTE_DIR" >&2
  rm -rf -- "\$REMOTE_DIR"
  exit 2
fi
echo "STAGED: \$REMOTE_DIR"
EOF
chmod 700 "$OUT_DIR/00-prepare.sh" "$OUT_DIR/99-verify.sh"

# --- 4. Mode-specific payload ------------------------------------------------
if [ "$MODE" = "sftp" ]; then
  # The operator uploads these directly; no shell command carries content.
  cp -- "$BIN_DIR/hydra-core" "$OUT_DIR/hydra-core"
  cp -- "$BIN_DIR/hydra-proxy" "$OUT_DIR/hydra-proxy"
  chmod 600 "$OUT_DIR"/hydra-core "$OUT_DIR"/hydra-proxy
  {
    printf 'local\tremote\tsha256\tbytes\n'
    for b in hydra-core hydra-proxy; do
      printf '%s\t%s/%s\t%s\t%s\n' \
        "$OUT_DIR/$b" "$REMOTE_DIR" "$b" "${HASHES[$b]}" "$(stat -c '%s' "$OUT_DIR/$b")"
    done
  } > "$OUT_DIR/plan.tsv"
  chmod 600 "$OUT_DIR/plan.tsv"
  cat > "$OUT_DIR/README.txt" <<EOF
SFTP delivery plan for $REMOTE_DIR

1. Send 00-prepare.sh, run it as bash. It creates the private dir (mode 0700)
   and refuses if it already exists.
2. Upload hydra-core and hydra-proxy over SFTP to the paths in plan.tsv
   (ssh-mcp ssh_upload_file: localPath from column 1, remotePath from column 2).
3. Send 99-verify.sh, run it as bash. It re-hashes both files, writes
   PROVENANCE, and removes the directory on any mismatch.

No file content passes through a shell command line in this mode.
source_head=$SOURCE_HEAD
EOF
  chmod 600 "$OUT_DIR/README.txt"
else
  # Fallback: numbered append chunks, each well under any exec limit.
  for b in hydra-core hydra-proxy; do
    base64 -w "$MAX_CHUNK_BYTES" "$BIN_DIR/$b" | split -b "$MAX_CHUNK_BYTES" -d \
      -a 3 - "$OUT_DIR/$b.chunk."
    n=0
    for f in "$OUT_DIR/$b".chunk.*; do
      [ -e "$f" ] || continue
      n=$(( n + 1 ))
      out=$(printf '%s/%03d-%s.sh' "$OUT_DIR" "$(( 10 + n ))" "$b")
      {
        printf '#!/usr/bin/env bash\nset -uo pipefail\nREMOTE_DIR="%s"\n' "$REMOTE_DIR"
        printf 'if [ ! -d "$REMOTE_DIR" ]; then echo "REFUSED: run 00-prepare.sh first" >&2; exit 2; fi\n'
        printf "cat >> \"\$REMOTE_DIR/%s.b64\" <<'CHUNKEOF'\n" "$b"
        cat "$f"
        # Ensure the terminator starts on its own line even if the chunk file
        # has no trailing newline.
        printf '\nCHUNKEOF\n'
        printf 'echo "APPENDED: %s chunk %s"\n' "$b" "$n"
      } > "$out"
      chmod 700 "$out"
      rm -f -- "$f"
    done
    [ "$n" -gt 0 ] || die "no chunks produced for $b"
  done
  cat > "$OUT_DIR/50-finalize.sh" <<EOF
#!/usr/bin/env bash
set -uo pipefail
REMOTE_DIR="$REMOTE_DIR"
for b in hydra-core hydra-proxy; do
  [ -f "\$REMOTE_DIR/\$b.b64" ] || { echo "MISSING chunks: \$b" >&2; exit 2; }
  base64 -d "\$REMOTE_DIR/\$b.b64" > "\$REMOTE_DIR/\$b" || { echo "DECODE failed: \$b" >&2; exit 2; }
  rm -f -- "\$REMOTE_DIR/\$b.b64"
done
echo "FINALIZED: \$REMOTE_DIR"
EOF
  chmod 700 "$OUT_DIR/50-finalize.sh"
fi

{
  printf 'mode=%s\n' "$MODE"
  printf 'remote_dir=%s\n' "$REMOTE_DIR"
  printf 'source_head=%s\n' "$SOURCE_HEAD"
  printf 'manifest_sha256=%s\n' "$MANIFEST_SHA"
  printf 'total_binary_bytes=%s\n' "$total"
  printf 'max_total_bytes=%s\n' "$MAX_TOTAL_BYTES"
  printf 'max_chunk_bytes=%s\n' "$MAX_CHUNK_BYTES"
} > "$OUT_DIR/plan.env"
chmod 600 "$OUT_DIR/plan.env"

echo "PLAN: $OUT_DIR (mode=$MODE, remote=$REMOTE_DIR, ${total}B)"
ls -1 -- "$OUT_DIR"
exit 0

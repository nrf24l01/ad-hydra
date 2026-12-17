#!/usr/bin/env bash
# Publish one immutable, versioned Hydra release.
#
#   scripts/publish-release.sh VERSION ARTIFACT_DIR
#
# VERSION is a new tag (vX.Y.Z) on GITHUB_SHA. ARTIFACT_DIR holds
# hydra-core-linux-x86_64-musl, hydra-guard-linux-x86_64-musl, SHA256SUMS and
# BUILD.txt from the verified build. Every refusal happens before any GitHub
# mutation, so a rejected run leaves tags and releases untouched.
set -Eeuo pipefail

fail() { echo "publish-release: $*" >&2; exit 1; }

[[ $# -eq 2 ]] || fail "usage: publish-release.sh VERSION ARTIFACT_DIR"
version=$1
artifact_dir=$2

[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "VERSION must look like v0.2.0 (got '$version')"
[[ -d "$artifact_dir" ]] || fail "ARTIFACT_DIR is not a directory: $artifact_dir"
[[ -n "${GITHUB_SHA:-}" && -n "${GITHUB_REPOSITORY:-}" ]] || fail "GITHUB_SHA and GITHUB_REPOSITORY must be set"
[[ -n "${GH_TOKEN:-}" ]] || fail "GH_TOKEN must be set"

core="$artifact_dir/hydra-core-linux-x86_64-musl"
guard="$artifact_dir/hydra-guard-linux-x86_64-musl"
sums="$artifact_dir/SHA256SUMS"
build="$artifact_dir/BUILD.txt"
for file in "$core" "$guard" "$sums" "$build"; do
  [[ -f "$file" ]] || fail "missing build file: $file"
done
grep -qx "commit=$GITHUB_SHA" "$build" || fail "BUILD.txt does not name GITHUB_SHA=$GITHUB_SHA"
(cd "$artifact_dir" && sha256sum --quiet --check SHA256SUMS) || fail "binaries do not match SHA256SUMS"

archive="$artifact_dir/hydra-linux-x86_64-musl.tar.gz"
(cd "$artifact_dir" && tar -czf "$(basename "$archive")" \
  ./hydra-core-linux-x86_64-musl ./hydra-guard-linux-x86_64-musl ./SHA256SUMS ./BUILD.txt)
archive_sha=$(sha256sum "$archive" | cut -d' ' -f1)

# ---- Refusals: nothing below this line runs unless all of them pass. --------
# A rerun that finds the tag but NO release resumes: the interrupted run
# pushed the tag and died before `gh release create`. Refusing forever would
# leave that version unpublishable without manual API work. A rerun that
# finds BOTH the tag and the release is a true duplicate and refuses (a
# release is never reused or moved).
main_sha=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/heads/main" --jq .object.sha)
[[ "$main_sha" == "$GITHUB_SHA" ]] || fail "commit $GITHUB_SHA is superseded on main by $main_sha; dispatch again from main's head"

# ---- Notes -------------------------------------------------------------------
previous=$(gh api "repos/$GITHUB_REPOSITORY/git/matching-refs/tags/v" \
  | sed -n 's|.*"ref": *"refs/tags/\(v[0-9][0-9.]*\)".*|\1|p' \
  | sort -t. -k1,1V -k2,2n -k3,3n | tail -n 1)
notes=$(mktemp)
trap 'rm -f "$notes"' EXIT
{
  echo "Hydra $version"
  echo
  echo "Build: \`$GITHUB_SHA\` · target \`x86_64-unknown-linux-musl\`"
  echo
  echo "### Changes"
  if [[ -n "$previous" ]]; then
    echo "since $previous:"
    echo
    gh api "repos/$GITHUB_REPOSITORY/compare/$previous...$GITHUB_SHA" \
      --jq '.commits[] | select(.commit.message != "") | "- " + (.commit.message | split("\n")[0])'
  else
    echo "first versioned release:"
    echo
    gh api "repos/$GITHUB_REPOSITORY/commits?sha=$GITHUB_SHA&per_page=50" \
      --jq '.[] | select(.commit.message != "") | "- " + (.commit.message | split("\n")[0])'
  fi
  echo
  echo "### Install"
  echo '```'
  echo "bash install-hydra.sh --source github --version $version"
  echo '```'
  echo
  echo "Add \`--mode farm\` to run Core for Farm only."
  echo
  echo "### Files"
  echo "- \`hydra-linux-x86_64-musl.tar.gz\` — Core, Guard, \`SHA256SUMS\`, \`BUILD.txt\`. SHA-256 \`$archive_sha\`"
  echo "- \`hydra-core-linux-x86_64-musl\`, \`hydra-guard-linux-x86_64-musl\`, \`SHA256SUMS\` — the same files on their own"
} > "$notes"

# ---- Publish: tag, then release, then assets ---------------------------------
if gh api "repos/$GITHUB_REPOSITORY/git/ref/tags/$version" >/dev/null 2>&1; then
  # Tag exists (an interrupted earlier run). It must still point at HEAD.
  tagged_sha=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/tags/$version" --jq .object.sha)
  [[ "$tagged_sha" == "$GITHUB_SHA" ]] || fail "tag $version exists on $tagged_sha, not $GITHUB_SHA"
  if gh release view "$version" --repo "$GITHUB_REPOSITORY" >/dev/null 2>&1; then
    fail "release $version already exists; a release is never reused or moved"
  fi
  gh release create "$version" --title "Hydra $version" --notes-file "$notes" --verify-tag --latest
else
  git tag "$version" "$GITHUB_SHA"
  git push origin "refs/tags/$version"
  gh release create "$version" --title "Hydra $version" --notes-file "$notes" --verify-tag --latest
fi
gh release upload "$version" "$archive" --clobber
gh release upload "$version" "$core" "$guard" "$sums" --clobber

echo "Published $version from $GITHUB_SHA (archive sha256 $archive_sha)"

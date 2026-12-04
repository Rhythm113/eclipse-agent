#!/usr/bin/env bash
: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Second half of every release workflow. The build job made a draft
 * release with the files and their SHA256SUMS; this job runs in the
 * protected "release" environment (your approval first) and:
 *   1. checks that the draft holds exactly the files SHA256SUMS lists,
 *      each with the same SHA256 (GitHub's asset digest, or the file
 *      downloaded and hashed when the API gives none),
 *   2. signs SHA256SUMS with the release key (ci/release-sums.sh sign),
 *   3. uploads SHA256SUMS.sig and publishes the release.
 *
 *   ci/publish-release.sh TAG
 *
 * Environment: GH_TOKEN (contents: write on this repository),
 * GITHUB_REPOSITORY (OWNER/NAME), RELEASE_SIGNING_KEY. Needs gh, jq and
 * OpenSSL 3.
 */
HEADER
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: ci/publish-release.sh TAG" >&2; exit 2; }
TAG=$1
REPO=${GITHUB_REPOSITORY:-}
here=$(cd "$(dirname "$0")" && pwd)

log() { echo "[publish] $*"; }
die() { echo "[publish] FAIL: $*" >&2; exit 1; }

[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "GITHUB_REPOSITORY is not OWNER/NAME"
[[ "$TAG" =~ ^v[0-9][A-Za-z0-9.~]*$ ]] || die "bad tag $TAG"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/sums" "$work/dl"

: <<'NOTE'
/* The API finds a draft by its id only, not by its tag, so look it up in
   the list of releases (every page). */
NOTE
gh api --paginate "repos/$REPO/releases?per_page=100" \
  | jq -s --arg t "$TAG" '[add[] | select(.tag_name == $t)]' >"$work/rel.json"
[ "$(jq length "$work/rel.json")" = 1 ] || die "expected one release for $TAG, found $(jq length "$work/rel.json")"
[ "$(jq -r '.[0].draft' "$work/rel.json")" = true ] || die "release $TAG is not a draft (published already?)"
jq -r '.[0].assets[] | [.id, .name, (.digest // "")] | @tsv' "$work/rel.json" >"$work/assets.tsv"

grep -q $'\tSHA256SUMS.sig\t' "$work/assets.tsv" && die "the draft already has SHA256SUMS.sig"
sums_id=$(awk -F'\t' '$2 == "SHA256SUMS" {print $1}' "$work/assets.tsv")
[ -n "$sums_id" ] || die "the draft has no SHA256SUMS"
gh api -H 'Accept: application/octet-stream' "repos/$REPO/releases/assets/$sums_id" >"$work/sums/SHA256SUMS"

: <<'NOTE'
/* Same names on both sides: nothing unlisted, nothing missing. */
NOTE
awk -F'\t' '$2 != "SHA256SUMS" {print $2}' "$work/assets.tsv" | LC_ALL=C sort >"$work/names.assets"
sed -E 's/^[0-9a-f]{64}  //' "$work/sums/SHA256SUMS" | LC_ALL=C sort >"$work/names.sums"
grep -qvE '^[0-9a-f]{64}  [^/]+$' "$work/sums/SHA256SUMS" && die "SHA256SUMS has a line that is not 'HASH  NAME'"
diff -u "$work/names.sums" "$work/names.assets" || die "the draft's files differ from SHA256SUMS"

while IFS=$'\t' read -r id name digest; do
  [ "$name" = SHA256SUMS ] && continue
  want=$(awk -v n="$name" '{ h=$1; sub(/^[0-9a-f]+  /, ""); if ($0 == n) print h }' "$work/sums/SHA256SUMS")
  if [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    got=${digest#sha256:}
  else
    log "$name: no digest from the API, downloading it to hash it"
    gh api -H 'Accept: application/octet-stream' "repos/$REPO/releases/assets/$id" >"$work/dl/file"
    got=$(sha256sum "$work/dl/file" | cut -d' ' -f1)
    rm -f "$work/dl/file"
  fi
  [ "$got" = "$want" ] || die "$name: SHA256 $got, SHA256SUMS says $want"
  log "$name: ok"
done <"$work/assets.tsv"

"$here/release-sums.sh" sign "$work/sums"
gh release upload "$TAG" "$work/sums/SHA256SUMS.sig" -R "$REPO"
gh release edit "$TAG" --draft=false -R "$REPO" >/dev/null
log "published $REPO $TAG"

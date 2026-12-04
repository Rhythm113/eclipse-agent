#!/usr/bin/env bash
: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Checksums and signature of a release directory.
 *
 *   ci/release-sums.sh sums DIR     write DIR/SHA256SUMS over every file
 *                                   in DIR (not SHA256SUMS*)
 *   ci/release-sums.sh sign DIR     sign DIR/SHA256SUMS into
 *                                   DIR/SHA256SUMS.sig (ed25519, raw 64
 *                                   bytes) with the private key PEM in
 *                                   RELEASE_SIGNING_KEY, then check it
 *   ci/release-sums.sh verify DIR   check DIR/SHA256SUMS.sig against
 *                                   ci/release-key.pub.pem, then every
 *                                   file listed in SHA256SUMS
 *
 * Environment:
 *   RELEASE_SIGNING_KEY  private key PEM (sign only; a secret of the
 *                        protected "release" environment, never a file in
 *                        a repository)
 *   RELEASE_PUBLIC_KEY   public key file (default ci/release-key.pub.pem
 *                        next to this script)
 *
 * Needs OpenSSL 3 and sha256sum.
 */
HEADER
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
PUB=${RELEASE_PUBLIC_KEY:-$here/release-key.pub.pem}

die() { echo "[sums] FAIL: $*" >&2; exit 1; }

[ $# -eq 2 ] || die "usage: ci/release-sums.sh sums|sign|verify DIR"
cmd=$1
dir=$2
[ -d "$dir" ] || die "no directory $dir"

do_sums() {
  (
    cd "$dir"
    find . -maxdepth 1 -type f ! -name 'SHA256SUMS*' -printf '%f\n' | LC_ALL=C sort >/tmp/eclipse-sums-list.$$
    [ -s /tmp/eclipse-sums-list.$$ ] || die "nothing to sum in $dir"
    xargs -d '\n' sha256sum -- </tmp/eclipse-sums-list.$$ >SHA256SUMS
    rm -f /tmp/eclipse-sums-list.$$
  )
  echo "[sums] wrote $dir/SHA256SUMS ($(wc -l <"$dir/SHA256SUMS") files)"
}

do_verify() {
  [ -f "$dir/SHA256SUMS" ] || die "no SHA256SUMS in $dir"
  [ -f "$dir/SHA256SUMS.sig" ] || die "no SHA256SUMS.sig in $dir"
  openssl pkeyutl -verify -pubin -inkey "$PUB" -rawin \
    -in "$dir/SHA256SUMS" -sigfile "$dir/SHA256SUMS.sig" >/dev/null \
    || die "SHA256SUMS signature does not match $PUB"
  (cd "$dir" && sha256sum --strict -c SHA256SUMS) || die "a file does not match SHA256SUMS"
  echo "[sums] $dir: signature and checksums ok"
}

do_sign() {
  [ -f "$dir/SHA256SUMS" ] || die "no SHA256SUMS in $dir"
  [ -n "${RELEASE_SIGNING_KEY:-}" ] || die "RELEASE_SIGNING_KEY is not set"
  local key
  key=$(mktemp)
  chmod 0600 "$key"
  trap 'rm -f "$key"' RETURN
  printf '%s\n' "$RELEASE_SIGNING_KEY" >"$key"
  openssl pkeyutl -sign -inkey "$key" -rawin -in "$dir/SHA256SUMS" -out "$dir/SHA256SUMS.sig"
  rm -f "$key"
  openssl pkeyutl -verify -pubin -inkey "$PUB" -rawin \
    -in "$dir/SHA256SUMS" -sigfile "$dir/SHA256SUMS.sig" >/dev/null \
    || die "the signing key does not match $PUB"
  echo "[sums] signed $dir/SHA256SUMS"
}

case "$cmd" in
  sums) do_sums ;;
  sign) do_sign ;;
  verify) do_verify ;;
  *) die "unknown command $cmd" ;;
esac

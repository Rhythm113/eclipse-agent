#!/bin/sh
: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Downloads the sources pinned in pins.sh into one directory and checks
 * each against its SHA256 pin. A file already there with the right digest
 * is kept; a file with the wrong digest is deleted and the run fails.
 *
 *   agent/universal/fetch.sh [--out DIR] [--print]
 *
 *   --out    where the files go (default build/universal/sources)
 *   --print  print the digest of every file instead of failing on an
 *            empty pin; used once when a pin is changed, after the file
 *            has been checked against the project's own published sums
 *
 * The toolchain sources in toolchain.sha256 are fetched by crosstool-NG
 * (build.sh --fetch-toolchain); this script only checks them when they are
 * present in DIR/tarballs.
 */
HEADER
set -eu
here=$(cd "$(dirname "$0")" && pwd)
OUT=$here/../../build/universal/sources
PRINT=no
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT=$2; shift 2 ;;
    --print) PRINT=yes; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
log() { echo "[fetch] $*"; }
die() { echo "[fetch] FAIL: $*" >&2; exit 1; }
pin() { sed -n "s/^$1=//p" "$here/pins.sh" | head -n 1; }
mkdir -p "$OUT"
fail=0
for name in $(pin SOURCES | tr ',' ' '); do
  url=$(pin "${name}_URL")
  want=$(pin "${name}_SHA256")
  file=$(pin "${name}_FILE")
  [ -n "$file" ] || file=${url##*/}
  [ -n "$url" ] || die "$name has no URL pin"
  dest=$OUT/$file
  if [ ! -f "$dest" ]; then
    log "download $file"
    curl -fsSL --retry 3 --proto '=https' --tlsv1.2 -o "$dest.part" "$url" || die "download $url"
    mv "$dest.part" "$dest"
  fi
  got=$(sha256sum "$dest" | cut -d' ' -f1)
  if [ "$PRINT" = yes ]; then
    echo "${name}_SHA256=$got"
  elif [ -z "$want" ]; then
    die "$name has no SHA256 pin"
  elif [ "$got" != "$want" ]; then
    rm -f "$dest"
    echo "[fetch] FAIL: $file: sha256 $got, pinned $want; deleted" >&2
    fail=1
  else
    log "ok $file"
  fi
done
if [ -d "$OUT/tarballs" ] && [ "$PRINT" = no ]; then
  (cd "$OUT/tarballs" && sha256sum -c --quiet "$here/toolchain.sha256") || die "toolchain sources do not match toolchain.sha256"
  log "ok toolchain sources"
fi
[ "$fail" = 0 ] || exit 1

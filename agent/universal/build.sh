#!/bin/sh
: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Builds the universal agent binaries (PLAN 13.5, D95) with
 * agent/Dockerfile.universal: one GCC 13 cross toolchain per target, the
 * pinned static libraries, then the agent and its unit tests.
 *
 *   agent/universal/build.sh [options] [TC ...]
 *
 *   TC                 x86_64-glibc x86_64-musl aarch64-musl aarch64-glibc
 *                      (default: all four, in that order)
 *   --sources DIR      pinned sources (default build/universal/sources)
 *   --out DIR          binaries go to DIR/TC (default build/universal/out)
 *   --jobs N           parallel jobs inside the build (default 2)
 *   --fetch-toolchain  download the toolchain sources with crosstool-NG
 *                      (which checks its own digests) into DIR/tarballs and
 *                      print their sha256 lines for toolchain.sha256
 *   --toolchain-only   build and tag the toolchain images, nothing else
 *   --rebuild-toolchain  rebuild a toolchain image that already exists
 *   --test             run the unit tests of each binary: amd64 in
 *                      ubuntu:24.04, arm64 in ubuntu-arm64:24.04 under
 *                      emulation; checks the glibc symbol versions as well
 *
 * A toolchain takes an hour or more. It is built by build-toolchain.sh in a
 * detached container of eclipse-universal-ctng (a long silent docker build
 * step loses its BuildKit stream on Docker Desktop), committed as
 * eclipse-universal-tc:TC, so later runs only rebuild the libraries and the
 * agent. Use --jobs 1 on a 2 GB Docker VM: two GCC jobs run out of memory.
 */
HEADER
set -eu
here=$(cd "$(dirname "$0")" && pwd)
agent=$(cd "$here/.." && pwd)
SRC=$agent/../build/universal/sources
OUT=$agent/../build/universal/out
JOBS=2
MODE=build
REBUILD=no
TEST=no
TCS=
while [ $# -gt 0 ]; do
  case "$1" in
    --sources) SRC=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --jobs) JOBS=$2; shift 2 ;;
    --fetch-toolchain) MODE=fetch; shift ;;
    --toolchain-only) MODE=toolchain; shift ;;
    --rebuild-toolchain) REBUILD=yes; shift ;;
    --test) TEST=yes; shift ;;
    x86_64-glibc|x86_64-musl|aarch64-musl|aarch64-glibc) TCS="$TCS $1"; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[ -n "$TCS" ] || TCS="x86_64-glibc x86_64-musl aarch64-musl aarch64-glibc"
log() { echo "[universal] $*"; }
die() { echo "[universal] FAIL: $*" >&2; exit 1; }

# Docker on Windows wants C:/x paths; elsewhere this is a no-op.
hostpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else echo "$1"; fi; }
export MSYS_NO_PATHCONV=1
mkdir -p "$SRC/tarballs" "$OUT"
SRC=$(cd "$SRC" && pwd)
OUT=$(cd "$OUT" && pwd)
SRCH=$(hostpath "$SRC")

build() {
  docker build -f "$(hostpath "$agent/Dockerfile.universal")" --build-context "sources=$SRCH" \
    --build-arg "JOBS=$JOBS" --progress=plain "$@" "$(hostpath "$agent")"
}

if [ "$MODE" = fetch ]; then
  build --target ctng -t eclipse-universal-ctng
  for tc in $TCS; do
    log "fetch toolchain sources for $tc"
    docker run --rm -u ct -v "$SRCH/tarballs:/sources/tarballs" \
      -v "$(hostpath "$here/ctng"):/cfg:ro" eclipse-universal-ctng sh -c "
        set -e; cd /tmp && mkdir tc && cd tc
        { cat /cfg/$tc.config; echo CT_SAVE_TARBALLS=y; echo CT_ONLY_DOWNLOAD=y; } > defconfig
        ct-ng defconfig && ct-ng build"
  done
  log "toolchain.sha256:"
  (cd "$SRC/tarballs" && sha256sum -- *)
  exit 0
fi

"$here/fetch.sh" --out "$SRC"

for tc in $TCS; do
  img=eclipse-universal-tc:$tc
  if [ "$REBUILD" = yes ] || ! docker image inspect "$img" >/dev/null 2>&1; then
    log "toolchain $tc (slow)"
    build --target ctng -t eclipse-universal-ctng
    name=eclipse-universal-tc-build-$tc
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run -d --name "$name" -u ct -v "$SRCH/tarballs:/sources/tarballs:ro"       -v "$(hostpath "$here"):/cfg:ro" eclipse-universal-ctng sh /cfg/build-toolchain.sh "$tc" "$JOBS" >/dev/null
    docker logs -f "$name" || true
    rc=$(docker wait "$name")
    [ "$rc" = 0 ] || { docker logs --tail 150 "$name"; die "toolchain $tc exited $rc (container $name kept)"; }
    docker commit --change "ENV PATH=/opt/x-tools/bin:/opt/ctng/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"       "$name" "$img" >/dev/null
    docker rm "$name" >/dev/null
  else
    log "toolchain $tc: using $img"
  fi
  [ "$MODE" = toolchain ] && continue
  log "libraries and agent $tc"
  rm -rf "$OUT/$tc"
  build --target out --build-arg "TC=$tc" --build-arg "TC_IMAGE=$img" \
    --output "type=local,dest=$(hostpath "$OUT/$tc")"
  [ "$TEST" = yes ] || continue
  case $tc in
    x86_64-*) image=ubuntu:24.04@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852; plat=linux/amd64 ;;
    aarch64-*) image=ubuntu-arm64:24.04; plat=linux/arm64 ;;
  esac
  log "unit tests $tc on $plat"
  docker run --rm --platform "$plat" -v "$(hostpath "$OUT/$tc"):/a:ro" "$image" sh -c '
    set -e; /a/eclipse-agent-tests; /a/eclipse-agent --version'
  case $tc in
    *-glibc)
      log "glibc symbol versions $tc"
      newest=$(docker run --rm -v "$(hostpath "$OUT/$tc"):/a:ro" eclipse-universal-tc:"$tc" sh -c \
        "/opt/x-tools/bin/*-objdump -T /a/eclipse-agent" | grep -o 'GLIBC_[0-9.]*' | sort -u -V | tail -n 1)
      log "newest glibc symbol: $newest"
      [ "$newest" = GLIBC_2.17 ] || [ "$(printf '%s\nGLIBC_2.17\n' "$newest" | sort -V | tail -n 1)" = GLIBC_2.17 ] \
        || die "$tc needs $newest, more than glibc 2.17"
      ;;
    *-musl)
      docker run --rm -v "$(hostpath "$OUT/$tc"):/a:ro" eclipse-universal-tc:"$tc" sh -c \
        "/opt/x-tools/bin/*-readelf -d /a/eclipse-agent | grep -q NEEDED && exit 1 || exit 0" \
        || die "$tc binary is not fully static"
      log "$tc is fully static"
      ;;
  esac
done
log "done: $OUT"

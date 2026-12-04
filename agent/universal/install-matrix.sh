#!/usr/bin/env bash
: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The install matrix (Phase 22c): runs the server's install script in one
 * container per distribution image against a test server, and writes a
 * line per case to WORK/results.txt with each case's log beside it.
 *
 *   install-matrix.sh --work DIR --test BIN --old DIR --new DIR
 *                     [--legacy DIR] [--jobs N] [--only REGEX] [--arm64]
 *                     [--units]
 *
 * --test is server/internal/install built for linux/amd64 with
 * "go test -c"; its TestMatrixServe serves --old on 9443, --new on 9444
 * and --legacy (old +ubuntuREL debs) on 9445 as soc.matrix.test on the
 * docker network eclipse-matrix. Each case runs matrix-case.sh as root.
 * --arm64 runs the arm64 set under emulation instead of the amd64 set;
 * --units runs the systemd-analyze probe of both agent units.
 * On Windows run it from Git Bash; it sets MSYS_NO_PATHCONV itself.
 */
HEADER

set -euo pipefail
export MSYS_NO_PATHCONV=1

HERE=$(cd "$(dirname "$0")" && pwd)
UNITS=$(cd "$HERE/../packaging" && pwd)
WORK='' TEST='' OLD='' NEW='' LEGACY='' JOBS=6 ONLY='' SET=amd64

while [ $# -gt 0 ]; do
  case "$1" in
    --work) WORK=$2; shift 2 ;;
    --test) TEST=$2; shift 2 ;;
    --old) OLD=$2; shift 2 ;;
    --new) NEW=$2; shift 2 ;;
    --legacy) LEGACY=$2; shift 2 ;;
    --jobs) JOBS=$2; shift 2 ;;
    --only) ONLY=$2; shift 2 ;;
    --arm64) SET=arm64; shift ;;
    --units) SET=units; shift ;;
    *) echo "install-matrix: unknown option $1" >&2; exit 2 ;;
  esac
done
[ -n "$WORK" ] && [ -n "$TEST" ] && [ -n "$OLD" ] && [ -n "$NEW" ] || {
  echo "install-matrix: --work, --test, --old and --new are needed" >&2
  exit 2
}

: <<'NOTE'
/* Docker on Windows wants E:/x, not /e/x. */
NOTE
dpath() {
  case "$1" in
    /[a-zA-Z]/*) echo "${1:1:1}:${1:2}" ;;
    *) echo "$1" ;;
  esac
}

: <<'NOTE'
/* IMAGE KIND [PLATFORM]; the legacy cases install the old per-release
   deb, so they run only on the Ubuntu releases that had one. */
NOTE
CASES_AMD64='
ubuntu:16.04 pkg
ubuntu:18.04 pkg
ubuntu:20.04 pkg
ubuntu:22.04 pkg
ubuntu:24.04 pkg
ubuntu:26.04 pkg
ubuntu:26.10 pkg
debian:stretch pkg
debian:buster pkg
debian:bullseye pkg
debian:bookworm pkg
debian:trixie pkg
centos:7 pkg
oraclelinux:7 pkg
oraclelinux:8 pkg
oraclelinux:9 pkg
amazonlinux:2 pkg
amazonlinux:2023 pkg
almalinux:8 pkg
almalinux:9 pkg
almalinux:10 pkg
rockylinux/rockylinux:8 pkg
rockylinux:9 pkg
rockylinux/rockylinux:10 pkg
quay.io/centos/centos:stream9 pkg
quay.io/centos/centos:stream10 pkg
fedora:42 pkg
fedora:43 pkg
opensuse/leap:15.6 pkg
registry.suse.com/bci/bci-base:15.6 pkg
alpine:3.18 pkg
alpine:3.20 pkg
alpine:3.22 pkg
archlinux:latest pkg
ubuntu:24.04 tar
alpine:3.22 tar
centos:7 tar
ubuntu:18.04 legacy
ubuntu:20.04 legacy
ubuntu:22.04 legacy
ubuntu:24.04 legacy
ubuntu:26.04 legacy
ubuntu:26.10 legacy
'
CASES_ARM64='
debian-arm64:bookworm pkg linux/arm64
rockylinux-arm64:9 pkg linux/arm64
alpine-arm64:3.22 pkg linux/arm64
ubuntu-arm64:24.04 tar linux/arm64
'
CASES_UNITS='
ubuntu:16.04 unit
ubuntu:18.04 unit
ubuntu:20.04 unit
debian:stretch unit
debian:buster unit
debian:bullseye unit
centos:7 unit
amazonlinux:2 unit
almalinux:8 unit
rockylinux:9 unit
'
case "$SET" in
  amd64) CASES=$CASES_AMD64 ;;
  arm64) CASES=$CASES_ARM64 ;;
  units) CASES=$CASES_UNITS ;;
esac

mkdir -p "$WORK/out" "$WORK/logs"
: >"$WORK/results.txt"
NET=eclipse-matrix
SOC=eclipse-matrix-soc

docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null
docker rm -f "$SOC" >/dev/null 2>&1 || true
rm -f "$WORK"/out/*

if [ "$SET" != units ]; then
  dirs='/p/old /p/new'
  mounts=(-v "$(dpath "$OLD"):/p/old:ro" -v "$(dpath "$NEW"):/p/new:ro")
  if [ -n "$LEGACY" ]; then
    dirs="$dirs /p/legacy"
    mounts+=(-v "$(dpath "$LEGACY"):/p/legacy:ro")
  fi
  docker run -d --name "$SOC" --network "$NET" --network-alias soc.matrix.test \
    -v "$(dpath "$TEST"):/install.test:ro" -v "$(dpath "$WORK/out"):/out" "${mounts[@]}" \
    -e ECLIPSE_MATRIX_OUT=/out -e ECLIPSE_MATRIX_HOST=soc.matrix.test -e "ECLIPSE_MATRIX_DIRS=$dirs" \
    alpine:3.22 /install.test -test.run TestMatrixServe -test.timeout 0 -test.v >/dev/null
  for _ in $(seq 1 30); do
    [ -s "$WORK/out/9444.install" ] && break
    sleep 1
  done
  [ -s "$WORK/out/9444.install" ] || {
    docker logs "$SOC" >&2
    echo "install-matrix: the test server did not start" >&2
    exit 1
  }
fi

: <<'NOTE'
/* one IMAGE KIND [PLATFORM] runs a case and appends its result line. */
NOTE
one() {
  image=$1 kind=$2 platform=${3:-}
  name=$(echo "$image-$kind" | tr '/:' '__')
  log="$WORK/logs/$name.log"
  args=(--rm --network "$NET" -v "$(dpath "$HERE/matrix-case.sh"):/case.sh:ro"
    -v "$(dpath "$WORK/out"):/out:ro" -v "$(dpath "$UNITS"):/units:ro")
  [ -n "$platform" ] && args+=(--platform "$platform")
  start=$(date +%s)
  docker run "${args[@]}" "$image" sh /case.sh "$kind" >"$log" 2>&1 || true
  took=$(($(date +%s) - start))
  last=$(grep '^MATRIX ' "$log" | tail -n 1)
  [ -n "$last" ] || last="MATRIX FAIL $kind: no result line"
  printf '%-40s %-7s %4ss  %s\n' "$image" "$kind" "$took" "${last#MATRIX }" >>"$WORK/results.txt"
  echo "$image $kind: ${last#MATRIX }"
}

running=0
while read -r image kind platform; do
  [ -n "$image" ] || continue
  if [ -n "$ONLY" ] && ! echo "$image $kind" | grep -Eq "$ONLY"; then
    continue
  fi
  one "$image" "$kind" "$platform" &
  running=$((running + 1))
  if [ "$running" -ge "$JOBS" ]; then
    wait -n || true
    running=$((running - 1))
  fi
done <<<"$CASES"
wait || true

docker rm -f "$SOC" >/dev/null 2>&1 || true
sort -o "$WORK/results.txt" "$WORK/results.txt"
echo "---"
cat "$WORK/results.txt"
ok=$(grep -c ' RESULT ok' "$WORK/results.txt" || true)
all=$(wc -l <"$WORK/results.txt")
echo "install-matrix: $ok of $all cases passed"
[ "$ok" -eq "$all" ]

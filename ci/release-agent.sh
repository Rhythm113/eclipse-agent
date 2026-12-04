#!/usr/bin/env bash
: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Builds an agent release: the eclipse-agent packages for Ubuntu 18.04,
 * 20.04, 22.04, 24.04, 26.04 and 26.10 (each compiled in its pinned
 * Docker image, the eBPF object built with clang inside) and SHA256SUMS.
 * Signing is a separate step (ci/release-sums.sh sign) in the protected
 * release environment.
 *
 *   ci/release-agent.sh VERSION OUT_DIR NOTES_FILE
 *
 * With UNIVERSAL_BIN=DIR (Phase 22b) it packs the twelve universal packages
 * instead (deb, rpm and apk for x86_64 and aarch64, pacman packages for
 * Arch, glibc and musl tarballs) (agent/universal/package.sh) from the four binaries
 * agent/universal/build.sh put in DIR; UNIVERSAL_SRC (required with it)
 * names the sources directory holding the pinned nfpm. The release
 * workflow keeps the per-release build until the toolchains are built in
 * CI.
 *
 * VERSION must equal project(eclipse_agent VERSION ...) in
 * agent/CMakeLists.txt, so a tag cannot name a different version than
 * the binary reports. Needs Docker.
 */
HEADER
set -euo pipefail

[ $# -eq 3 ] || { echo "usage: ci/release-agent.sh VERSION OUT_DIR NOTES_FILE" >&2; exit 2; }
VERSION=$1
OUT=$2
NOTES=$3
root=$(cd "$(dirname "$0")/.." && pwd)

die() { echo "[release] FAIL: $*" >&2; exit 1; }

cmake_version=$(sed -n 's/^project(eclipse_agent VERSION \([0-9.]*\).*/\1/p' "$root/agent/CMakeLists.txt")
[ "$cmake_version" = "$VERSION" ] || die "tag version $VERSION is not the CMake version $cmake_version"

mkdir -p "$OUT"
[ -z "$(ls -A "$OUT")" ] || die "$OUT is not empty"

if [ -n "${UNIVERSAL_BIN:-}" ]; then
  [ -n "${UNIVERSAL_SRC:-}" ] || die "UNIVERSAL_BIN needs UNIVERSAL_SRC (the sources directory with nfpm)"
  sh "$root/agent/universal/package.sh" --bin "$UNIVERSAL_BIN" --sources "$UNIVERSAL_SRC" --out "$OUT" --version "$VERSION"
else
  "$root/packaging/build-debs.sh" --agent-only --version "$VERSION" --out "$OUT"
fi
"$root/ci/release-sums.sh" sums "$OUT"

proto=$(sed -n 's/.*kProtocolVersion *= *\([0-9]*\).*/\1/p' "$root/agent/src/version.hpp" | head -1)
{
  echo "Eclipse agent $VERSION, wire protocol $proto."
  echo
  if [ -n "${UNIVERSAL_BIN:-}" ]; then
    echo "Universal packages for every Linux distribution: deb, rpm, apk and pacman (pkg.tar.zst) for x86_64 and aarch64, and tarballs for glibc (2.17 on) and musl. Windows support is coming."
  else
    echo "Packages for Ubuntu 18.04, 20.04, 22.04, 24.04, 26.04 and 26.10 (amd64)."
  fi
  echo "Check them with ci/release-sums.sh verify DIR after downloading every file of this release."
  echo
  echo "Built by $([ -n "${GITHUB_ACTIONS:-}" ] && echo "GitHub Actions" || echo "hand outside GitHub Actions (a local build, not a published release)") from commit ${GITHUB_SHA:-$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)}:"
  if [ -n "${UNIVERSAL_BIN:-}" ]; then
    echo "- crosstool-NG toolchains, GCC 13.4.0 (agent/universal/pins.sh), glibc 2.17 and musl 1.2.6"
    echo "- packed with nfpm in the pinned ubuntu:24.04 image (agent/universal/package.sh)"
  else
    for rel in 18.04 20.04 22.04 24.04 26.04 26.10; do
      tc=$(docker run --rm "eclipse-agent-build:$rel" sh -c 'c++ --version | head -1; cmake --version | head -1' 2>/dev/null | paste -sd';' -)
      echo "- Ubuntu $rel: $tc"
    done
    echo "- base images: see ubuntu_image in packaging/build-debs.sh (pinned by digest)"
  fi
  echo
  echo "The eclipse server package of the same version carries these packages."
  echo
  echo "Free software under the GNU GPL version 3 or later with the OpenSSL exception (LICENSE, COPYRIGHT); the eBPF programs are Dual BSD/GPL."
} >"$NOTES"
echo "[release] agent $VERSION ready in $OUT"

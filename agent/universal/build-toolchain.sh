#!/bin/sh
: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Builds one crosstool-NG toolchain into /opt/x-tools (PLAN 13.5, D95).
 * Runs as the user ct inside a container of the eclipse-universal-ctng
 * image, started detached by build.sh, which then commits the container as
 * eclipse-universal-tc:TC. A detached container, not a docker build step:
 * the GCC build runs an hour without output, and Docker Desktop drops the
 * BuildKit client stream in such a gap.
 *
 *   build-toolchain.sh TC JOBS
 *
 * Mounts: /cfg (agent/universal, read only), /sources/tarballs (the
 * toolchain sources, read only). Every file there must be pinned in
 * toolchain.sha256, and crosstool-NG may not download anything.
 */
HEADER
set -eu
TC=$1
JOBS=${2:-1}
cd /work/tc
for f in $(ls /sources/tarballs); do
  grep -q "  $f\$" /cfg/toolchain.sha256 || { echo "unpinned toolchain source: $f" >&2; exit 1; }
done
(cd /sources/tarballs && grep -v '^#' /cfg/toolchain.sha256 | sha256sum -c --strict --quiet --ignore-missing)
{ cat "/cfg/ctng/$TC.config"; echo 'CT_FORBID_DOWNLOAD=y'; } > defconfig
ct-ng defconfig
if ! ct-ng "build.$JOBS"; then
  tail -n 150 build.log
  exit 1
fi
rm -rf .build build.log.bz2
ln -s /opt/x-tools/*/bin /opt/x-tools/bin
echo "toolchain $TC done: $(ls /opt/x-tools/bin | head -n 1)"

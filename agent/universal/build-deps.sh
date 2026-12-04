#!/bin/sh
: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Builds the static libraries of the universal agent (PLAN 13.5, D95)
 * with one cross toolchain from Dockerfile.universal. Runs inside the deps
 * stage; every tarball is checked against pins.sh before it is unpacked.
 *
 *   build-deps.sh --tc TC --src DIR --prefix DIR [--jobs N]
 *
 * Order: zlib, OpenSSL, libsodium, libelf (elfutils), libbpf, libssh,
 * nlohmann_json. Only static archives and headers land in the prefix, so
 * the agent's CMake cannot pick a shared library by mistake.
 *
 * OpenSSL gets --openssldir=/etc/eclipse-agent/ssl, a directory no distro
 * has: the agent must not load another OpenSSL's openssl.cnf (RHEL's
 * includes crypto-policies files meant for its own build). The agent finds
 * the CA bundle itself (src/transport/wss.cpp).
 *
 * elfutils on musl: configure insists on argp, fts and obstack, which only
 * the eu-* tools use. The checks are answered "none required" and the two
 * libeu files that use argp (color.c, printversion.c) are emptied; libelf
 * calls neither.
 */
HEADER
set -eu
TC=
SRC=
P=
JOBS=2
while [ $# -gt 0 ]; do
  case "$1" in
    --tc) TC=$2; shift 2 ;;
    --src) SRC=$2; shift 2 ;;
    --prefix) P=$2; shift 2 ;;
    --jobs) JOBS=$2; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[ -n "$TC" ] && [ -n "$SRC" ] && [ -n "$P" ] || { echo "usage: build-deps.sh --tc TC --src DIR --prefix DIR" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
log() { echo "[deps] $*"; }
die() { echo "[deps] FAIL: $*" >&2; exit 1; }
pin() { sed -n "s/^$1=//p" "$here/pins.sh" | head -n 1; }

ARCH=${TC%%-*}
LIBC=${TC#*-}
case $LIBC in glibc) TRIPLE=$ARCH-eclipse-linux-gnu ;; musl) TRIPLE=$ARCH-eclipse-linux-musl ;; *) die "bad TC $TC" ;; esac
case $ARCH in x86_64) OSSL=linux-x86_64 ;; aarch64) OSSL=linux-aarch64 ;; *) die "bad TC $TC" ;; esac
export PATH=/opt/x-tools/bin:$PATH
command -v "$TRIPLE-gcc" >/dev/null || die "no $TRIPLE-gcc in /opt/x-tools/bin"
export CC=$TRIPLE-gcc CXX=$TRIPLE-g++ AR=$TRIPLE-ar RANLIB=$TRIPLE-ranlib STRIP=$TRIPLE-strip
export CFLAGS="-O2 -fPIC -fstack-protector-strong"
export CXXFLAGS="$CFLAGS"
export CPPFLAGS="-I$P/include"
export LDFLAGS="-L$P/lib"
export PKG_CONFIG_PATH= PKG_CONFIG_LIBDIR=$P/lib/pkgconfig
W=/tmp/deps
mkdir -p "$P/include" "$P/lib/pkgconfig" "$W"

# unpack NAME DIR: checks the pinned digest, then extracts into $W/DIR.
unpack() {
  file=$(pin "$1_FILE")
  url=$(pin "$1_URL")
  [ -n "$file" ] || file=${url##*/}
  echo "$(pin "$1_SHA256")  $SRC/$file" | sha256sum -c --quiet - || die "$file does not match its pin"
  rm -rf "${W:?}/$2"
  mkdir -p "$W/$2"
  tar -xf "$SRC/$file" -C "$W/$2" --strip-components=1
  cd "$W/$2"
}
cmake_cross() {
  cmake -S . -B _b -DCMAKE_TOOLCHAIN_FILE="$here/toolchain.cmake" -DECLIPSE_UNIVERSAL_TC="$TC" \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$P" -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DBUILD_SHARED_LIBS=OFF "$@"
  cmake --build _b -j"$JOBS"
  cmake --install _b
}

log "zlib $(pin ZLIB_VERSION)"
unpack ZLIB zlib
CHOST=$TRIPLE ./configure --static --prefix="$P" --libdir="$P/lib"
make -j"$JOBS" libz.a
make install

log "OpenSSL $(pin OPENSSL_VERSION)"
unpack OPENSSL openssl
./Configure "$OSSL" --cross-compile-prefix= no-shared no-module no-docs no-tests no-ui-console \
  --prefix="$P" --libdir=lib --openssldir=/etc/eclipse-agent/ssl -fPIC
make -j"$JOBS" build_libs
make install_dev

log "libsodium $(pin SODIUM_VERSION)"
unpack SODIUM sodium
./configure --host="$TRIPLE" --prefix="$P" --libdir="$P/lib" --disable-shared --enable-static --with-pic
make -j"$JOBS"
make install

log "libelf (elfutils $(pin ELFUTILS_VERSION))"
unpack ELFUTILS elfutils
set --
if [ "$LIBC" = musl ]; then
  for f in lib/color.c lib/printversion.c; do
    printf '/* Eclipse universal build: argp is not in musl and libelf does not use this file. */\ntypedef int eclipse_unused_%s;\n' \
      "$(basename "$f" .c)" > "$f"
  done
  set -- ac_cv_search_argp_parse="none required" ac_cv_search_fts_close="none required" \
    ac_cv_search__obstack_free="none required"
fi
./configure --host="$TRIPLE" --prefix="$P" --libdir="$P/lib" --disable-debuginfod --disable-libdebuginfod \
  --disable-nls --disable-demangler --without-bzlib --without-lzma --without-zstd --disable-symbol-versioning \
  --enable-install-elfh --disable-textrelcheck "$@"
make -j"$JOBS" -C lib
make -j"$JOBS" -C libelf libelf.a
make -C libelf install-includeHEADERS install-libLIBRARIES
install -m 0644 libelf/elf.h "$P/include/elf.h"
[ -f config/libelf.pc ] || make -C config libelf.pc
install -m 0644 config/libelf.pc "$P/lib/pkgconfig/libelf.pc"

# libbpf needs newer kernel UAPI than the glibc sysroot's Linux 3.10
# (memfd_create and bpf syscall numbers, linux/bpf_perf_event.h). The Linux
# 4.19 headers the musl toolchains use, pinned in toolchain.sha256, go to
# $P/kernel-uapi and are searched after libbpf's own include/uapi.
KUAPI=
if [ "$LIBC" = glibc ]; then
  kfile=$(grep -o 'linux-4\.[0-9.]*\.tar\.xz' "$here/toolchain.sha256" | head -n 1)
  [ -n "$kfile" ] || die "no Linux 4.x headers pinned in toolchain.sha256"
  log "kernel UAPI headers (${kfile%.tar.xz}) for libbpf"
  (cd "$SRC/tarballs" && grep "  $kfile\$" "$here/toolchain.sha256" | sha256sum -c --quiet -) \
    || die "$kfile does not match its pin"
  rm -rf "$W/linux" && mkdir -p "$W/linux"
  tar -xJf "$SRC/tarballs/$kfile" -C "$W/linux" --strip-components=1
  case $ARCH in x86_64) karch=x86 ;; aarch64) karch=arm64 ;; esac
  make -C "$W/linux" -s ARCH="$karch" INSTALL_HDR_PATH="$P/kernel-uapi" headers_install
  rm -rf "$W/linux"
  KUAPI="-isystem $P/kernel-uapi/include"
fi

log "libbpf $(pin LIBBPF_VERSION)"
unpack LIBBPF libbpf
make -C src -j"$JOBS" BUILD_STATIC_ONLY=1 OBJDIR="$W/libbpf/_obj" PREFIX="$P" LIBDIR="$P/lib" \
  EXTRA_CFLAGS="$CFLAGS $CPPFLAGS $KUAPI" install install_uapi_headers

log "libssh $(pin LIBSSH_VERSION)"
unpack LIBSSH libssh
cmake_cross -DOPENSSL_USE_STATIC_LIBS=TRUE -DWITH_EXAMPLES=OFF -DWITH_GSSAPI=OFF -DWITH_ZLIB=ON \
  -DUNIT_TESTING=OFF -DCLIENT_TESTING=OFF -DSERVER_TESTING=OFF -DWITH_PCAP=OFF \
  -DCMAKE_C_STANDARD_LIBRARIES="-lpthread -ldl"

log "nlohmann_json $(pin JSON_VERSION)"
unpack JSON json
cmake -S . -B _b -DCMAKE_INSTALL_PREFIX="$P" -DJSON_BuildTests=OFF -DJSON_Install=ON
cmake --install _b

cd /
rm -rf "$W"
find "$P/lib" -name '*.so*' -exec rm -f {} +
log "done: $(ls "$P/lib" | tr '\n' ' ')"

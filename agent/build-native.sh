#!/bin/sh
: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Builds the agent from source on the Linux host it runs on, with the
 * distribution's own compiler and libraries. One script for every family:
 *
 *   apt     Debian 12+, Ubuntu 22.04+, Linux Mint, Pop!_OS, Kali
 *   dnf     Fedora, RHEL / AlmaLinux / Rocky / Oracle 9 and 10 (EPEL and
 *           CRB are enabled), RHEL 8 family (gcc-toolset-13), Amazon
 *           Linux 2023, CentOS Stream
 *   zypper  openSUSE Leap 15.6 (gcc13), Tumbleweed, SLES 15 with
 *           PackageHub
 *   pacman  Arch Linux, Manjaro, EndeavourOS
 *   apk     Alpine 3.18+
 *
 *   agent/build-native.sh [--deps] [--jobs N] [--build DIR] [--no-tests]
 *                         [--no-edr] [--install]
 *
 *   --deps      install the build dependencies first (needs root)
 *   --jobs N    parallel compile jobs (default: the number of CPUs)
 *   --build DIR build directory (default agent/build-native)
 *   --no-tests  skip the unit tests
 *   --no-edr    build without the eBPF probes (no libbpf or clang needed;
 *               EDR and memory forensics then report unavailable)
 *   --install   copy the binary to /usr/sbin and run install-service
 *               (needs root): the systemd unit or OpenRC script, the
 *               config, the setup SQL and the eclipse-script user
 *
 * The result is DIR/eclipse-agent, linked against the host's own OpenSSL,
 * libssh, libsodium, libbpf and libelf. For one binary that runs on every
 * distribution from glibc 2.17 on, and on musl, use the universal build
 * (agent/universal/build.sh) or the release packages instead. Hosts whose
 * compiler has no C++20 (Ubuntu 18.04 and 20.04, Debian 11, CentOS 7)
 * are covered by those too.
 */
HEADER
set -eu

log() { echo "[build-native] $*"; }
die() { echo "[build-native] FAIL: $*" >&2; exit 1; }

here=$(cd "$(dirname "$0")" && pwd)
DEPS=no
JOBS=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
BUILD=$here/build-native
TESTS=ON
EDR=ON
INSTALL=no
while [ $# -gt 0 ]; do
  case "$1" in
    --deps) DEPS=yes; shift ;;
    --jobs) JOBS=$2; shift 2 ;;
    --build) BUILD=$2; shift 2 ;;
    --no-tests) TESTS=OFF; shift ;;
    --no-edr) EDR=OFF; shift ;;
    --install) INSTALL=yes; shift ;;
    -h | --help) sed -n '/^ \*   agent/,/^ \*\/$/p' "$0" | sed 's/^ \* \{0,1\}//;/^\/$/d'; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done
case "$JOBS" in
  '' | *[!0-9]*) die "--jobs needs a number" ;;
esac

as_root() {
  if [ "$(id -u)" -eq 0 ]; then "$@"
  elif command -v sudo >/dev/null 2>&1; then sudo "$@"
  else die "$1 needs root: run as root or install sudo"
  fi
}

: <<'NOTE'
/* /etc/os-release names the family; ID_LIKE covers the derivatives. */
NOTE
OS_ID=unknown
OS_LIKE=
OS_VER=
if [ -r /etc/os-release ]; then
  OS_ID=$(. /etc/os-release && echo "${ID:-unknown}")
  OS_LIKE=$(. /etc/os-release && echo "${ID_LIKE:-}")
  OS_VER=$(. /etc/os-release && echo "${VERSION_ID:-}")
fi
OS_MAJOR=${OS_VER%%.*}

family() {
  for id in $OS_ID $OS_LIKE; do
    case "$id" in
      debian | ubuntu) echo apt; return ;;
      fedora | rhel | centos | amzn) echo dnf; return ;;
      suse | opensuse | opensuse-leap | opensuse-tumbleweed | sles | sle-micro) echo zypper; return ;;
      arch) echo pacman; return ;;
      alpine) echo apk; return ;;
    esac
  done
  for pm in apt-get dnf zypper pacman apk; do
    if command -v "$pm" >/dev/null 2>&1; then
      case "$pm" in
        apt-get) echo apt ;;
        *) echo "$pm" ;;
      esac
      return
    fi
  done
  echo unknown
}
FAMILY=$(family)
log "host: $OS_ID $OS_VER ($FAMILY)"

: <<'NOTE'
/* Compiler overrides some families need for C++20; set before CMake. */
NOTE
TOOLSET=
SUSE_GCC=
case "$FAMILY" in
  dnf)
    case "$OS_ID" in
      rhel | centos | almalinux | rocky | ol | oracle) [ "${OS_MAJOR:-0}" -ge 9 ] 2>/dev/null || TOOLSET=gcc-toolset-13 ;;
    esac
    ;;
  zypper)
    case "$OS_ID" in
      opensuse-leap | sles | sle-micro) SUSE_GCC=13 ;;
    esac
    ;;
esac

install_deps() {
  local bpf_apt= bpf_dnf= bpf_zyp= bpf_pac= bpf_apk=
  if [ "$EDR" = ON ]; then
    bpf_apt="libbpf-dev clang llvm"
    bpf_dnf="libbpf-devel clang llvm"
    bpf_zyp="libbpf-devel clang llvm"
    bpf_pac="libbpf clang llvm"
    bpf_apk="libbpf-dev clang llvm linux-headers"
  fi
  case "$FAMILY" in
    apt)
      as_root env DEBIAN_FRONTEND=noninteractive apt-get update
      as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        build-essential cmake pkg-config ca-certificates libssl-dev nlohmann-json3-dev libssh-dev \
        libsodium-dev libelf-dev zlib1g-dev $bpf_apt
      ;;
    dnf)
      local dnf=dnf
      command -v dnf >/dev/null 2>&1 || dnf=yum
      case "$OS_ID" in
        rhel | centos | almalinux | rocky | ol | oracle)
          : <<'NOTE'
          /* nlohmann json and libsodium come from EPEL, libssh-devel from
             CRB (PowerTools on 8, codeready-builder on Oracle). */
NOTE
          as_root "$dnf" install -y dnf-plugins-core epel-release ||
            as_root "$dnf" install -y "https://dl.fedoraproject.org/pub/epel/epel-release-latest-${OS_MAJOR}.noarch.rpm"
          as_root "$dnf" config-manager --set-enabled crb 2>/dev/null ||
            as_root "$dnf" config-manager --set-enabled powertools 2>/dev/null ||
            as_root "$dnf" config-manager --set-enabled "ol${OS_MAJOR}_codeready_builder" 2>/dev/null || true
          ;;
      esac
      local cxx="gcc-c++ make"
      [ -z "$TOOLSET" ] || cxx="$TOOLSET-gcc-c++ make curl tar xz"
      as_root "$dnf" install -y $cxx cmake pkgconf-pkg-config ca-certificates openssl-devel json-devel \
        libssh-devel libsodium-devel elfutils-libelf-devel zlib-devel $bpf_dnf
      ;;
    zypper)
      local cxx="gcc-c++ make"
      [ -z "$SUSE_GCC" ] || cxx="gcc$SUSE_GCC-c++ make"
      : <<'NOTE'
      /* refresh fails when any one repository is unreachable (a codec
         or vendor repository, say); install still works from the rest. */
NOTE
      as_root zypper --non-interactive refresh || log "some repositories did not refresh, going on"
      : <<'NOTE'
      /* 106: a repository was skipped (the refresh above), 107: an RPM
         script failed (common in containers); the packages are in. */
NOTE
      local rc=0
      as_root zypper --non-interactive install --no-recommends $cxx cmake pkgconf ca-certificates \
        libopenssl-devel nlohmann_json-devel libssh-devel libsodium-devel libelf-devel zlib-devel $bpf_zyp || rc=$?
      case $rc in
        0 | 106 | 107) ;;
        *) die "zypper install failed (exit $rc)" ;;
      esac
      ;;
    pacman)
      as_root pacman -Sy --noconfirm --needed base-devel cmake pkgconf ca-certificates openssl nlohmann-json \
        libssh libsodium libelf zlib $bpf_pac
      ;;
    apk)
      as_root apk add --no-cache build-base cmake pkgconf ca-certificates openssl-dev nlohmann-json \
        libssh-dev libsodium-dev elfutils-dev zlib-dev $bpf_apk
      ;;
    *)
      die "no known package manager: install a C++20 compiler, CMake, pkg-config and the development files of OpenSSL, libssh, libsodium, libelf, zlib, nlohmann json, libbpf and clang by hand, then run again without --deps"
      ;;
  esac
}

[ "$DEPS" = no ] || install_deps

: <<'NOTE'
/* gcc-toolset is enabled by sourcing its environment; SUSE's gcc13 is
   g++-13 next to the system g++. */
NOTE
if [ -n "$TOOLSET" ] && [ -f "/opt/rh/$TOOLSET/enable" ]; then
  set +u
  . "/opt/rh/$TOOLSET/enable"
  set -u
fi
if [ -n "$SUSE_GCC" ] && command -v "g++-$SUSE_GCC" >/dev/null 2>&1; then
  export CXX="g++-$SUSE_GCC" CC="gcc-$SUSE_GCC"
fi

command -v cmake >/dev/null 2>&1 || die "cmake is not installed (run with --deps)"
cxx=${CXX:-c++}
command -v "$cxx" >/dev/null 2>&1 || die "no C++ compiler (run with --deps)"
printf '#include <span>\n#include <concepts>\nint main(){std::span<int> s; return (int)s.size();}\n' >"/tmp/eclipse-cxx20-$$.cpp"
if ! "$cxx" -std=c++20 -fsyntax-only "/tmp/eclipse-cxx20-$$.cpp" 2>/dev/null; then
  rm -f "/tmp/eclipse-cxx20-$$.cpp"
  die "$cxx has no C++20 (GCC 10 or clang 12 needed): use the universal build (agent/universal/build.sh) or the release packages"
fi
rm -f "/tmp/eclipse-cxx20-$$.cpp"

: <<'NOTE'
/* nlohmann json 3.10 or newer. Older distributions (EPEL 8 ships 3.6)
   get the release pinned in universal/pins.sh, checked against its
   digest and installed under the build directory. */
NOTE
json_version() {
  : <<'NOTE'
  /* 3.11 moved the version macros out of json.hpp into
     detail/abi_macros.hpp; the single header still has them inline. */
NOTE
  for d in /usr/include/nlohmann /usr/local/include/nlohmann; do
    for h in "$d/json.hpp" "$d/detail/abi_macros.hpp"; do
      [ -r "$h" ] || continue
      major=$(sed -n 's/^ *# *define NLOHMANN_JSON_VERSION_MAJOR \([0-9]*\).*/\1/p' "$h" | head -n 1)
      minor=$(sed -n 's/^ *# *define NLOHMANN_JSON_VERSION_MINOR \([0-9]*\).*/\1/p' "$h" | head -n 1)
      if [ -n "$major" ]; then
        echo "$major ${minor:-0}"
        return 0
      fi
    done
  done
  return 0
}
pin() { sed -n "s/^$1=//p" "$here/universal/pins.sh" | head -n 1; }
PREFIX_ARGS=
set -- $(json_version)
if [ "${1:-0}" -lt 3 ] || { [ "${1:-0}" -eq 3 ] && [ "${2:-0}" -lt 10 ]; }; then
  JV=$(pin JSON_VERSION)
  JP=$BUILD/deps/json-$JV
  if [ ! -f "$JP/share/cmake/nlohmann_json/nlohmann_jsonConfig.cmake" ]; then
    log "nlohmann json ${1:-none}.${2:-} is older than 3.10: building the pinned $JV"
    mkdir -p "$BUILD/deps"
    tarball=$BUILD/deps/$(pin JSON_FILE)
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL --retry 3 -o "$tarball" "$(pin JSON_URL)"
    elif command -v wget >/dev/null 2>&1; then
      wget -q -O "$tarball" "$(pin JSON_URL)"
    else
      die "nlohmann json 3.10 or newer is needed and neither curl nor wget is installed"
    fi
    echo "$(pin JSON_SHA256)  $tarball" | sha256sum -c --quiet - || die "$tarball does not match its pin"
    rm -rf "$BUILD/deps/json-src"
    mkdir -p "$BUILD/deps/json-src"
    tar -xf "$tarball" -C "$BUILD/deps/json-src" --strip-components=1
    cmake -S "$BUILD/deps/json-src" -B "$BUILD/deps/json-build" -DCMAKE_INSTALL_PREFIX="$JP" \
      -DJSON_BuildTests=OFF -DJSON_Install=ON >/dev/null
    cmake --install "$BUILD/deps/json-build" >/dev/null
  fi
  PREFIX_ARGS="-DCMAKE_PREFIX_PATH=$JP"
fi

log "configuring in $BUILD (tests $TESTS, EDR $EDR)"
cmake -S "$here" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release -DECLIPSE_BUILD_TESTS="$TESTS" -DECLIPSE_EDR="$EDR" $PREFIX_ARGS
cmake --build "$BUILD" -j "$JOBS"
if [ "$TESTS" = ON ]; then
  (cd "$BUILD" && ctest --output-on-failure -j "$JOBS")
fi
log "built $BUILD/eclipse-agent ($("$BUILD/eclipse-agent" version 2>/dev/null | head -1 || echo unknown version))"

if [ "$INSTALL" = yes ]; then
  as_root install -m 0755 "$BUILD/eclipse-agent" /usr/sbin/eclipse-agent
  as_root /usr/sbin/eclipse-agent install-service
  log "installed /usr/sbin/eclipse-agent; enroll it, then start the service:"
  log "  eclipse-agent enroll --server HOST:8443 --token TOKEN --ca-fingerprint SHA256:HEX"
fi

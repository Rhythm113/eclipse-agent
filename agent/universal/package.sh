#!/bin/sh
: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Packs the four universal agent binaries (PLAN 13.5, D97) into the
 * twelve release packages, with nfpm (pinned in pins.sh) inside
 * ubuntu:24.04:
 *
 *   eclipse-agent_V_amd64.deb           eclipse-agent_V_arm64.deb
 *   eclipse-agent-V-1.x86_64.rpm        eclipse-agent-V-1.aarch64.rpm
 *   eclipse-agent-V-r0.x86_64.apk       eclipse-agent-V-r0.aarch64.apk
 *   eclipse-agent-V-1-x86_64.pkg.tar.zst  eclipse-agent-V-1-aarch64.pkg.tar.zst
 *   eclipse-agent-V-linux-x86_64-glibc.tar.gz   (and aarch64-glibc,
 *   x86_64-musl, aarch64-musl)
 *
 * The deb, rpm and Arch package carry the glibc binary, the apk the static
 * musl one. The server bundles the other ten (packaging/build-debs.sh);
 * Arch hosts take the pacman package from the agent release.
 * Every package has the same files: /usr/sbin/eclipse-agent,
 * /etc/eclipse-agent/agent.conf (kept on upgrade), /var/lib/eclipse-agent,
 * the setup SQL and agent.conf.example in /usr/share/eclipse-agent, and
 * the service: both systemd units in the deb and rpm, the OpenRC script in
 * the apk, all three in the tarball. No package depends on any library.
 * Their scripts are agent/packaging/hooks.sh with the format and phase
 * filled in; the tarball carries hooks.sh itself for the install script.
 *
 *   agent/universal/package.sh [options]
 *
 *   --bin DIR       the binaries, DIR/TC/eclipse-agent (default
 *                   build/universal/out, as build.sh writes them)
 *   --sources DIR   where fetch.sh put the nfpm tarball (default
 *                   build/universal/sources)
 *   --out DIR       packages go here (default build/universal/packages)
 *   --version V     package version (default: the agent's CMake version)
 *
 * rpm settings keep RHEL 7's rpm 4.11 able to read the package: xz
 * payload, no build-id links, no automatic requires, nothing stripped
 * (nfpm writes the rpm itself and never runs rpmbuild).
 */
HEADER
set -eu

log() { echo "[package] $*"; }
die() { echo "[package] FAIL: $*" >&2; exit 1; }

UBUNTU_IMAGE="ubuntu:24.04@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852"
MAINTAINER="Rhythm113 <rhythm113@localhost>"

: <<'NOTE'
/* ---------- inner: runs in ubuntu:24.04 ----------
   /in/repo the repository (read only), /in/bin the binaries, /in/sources
   the nfpm tarball, /out the packages. */
NOTE

pin() { sed -n "s/^$1=//p" /in/repo/agent/universal/pins.sh; }

copyright() {
  install -d -m 0755 "$1/usr/share/doc/eclipse-agent"
  cat >"$1/usr/share/doc/eclipse-agent/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: eclipse-agent
Upstream-Contact: Rhythm113

Source: https://github.com/Rhythm113/eclipse-agent

Files: *
Copyright: 2026 Rhythm113
License: GPL-3+ with OpenSSL exception
Comment: Eclipse - Security Operations Center. The eBPF programs embedded
 in the binary (bpf/*.bpf.c) are GPL-2.0-only OR BSD-2-Clause, as the
 kernel requires of programs that call GPL-only helpers. Statically linked:
 OpenSSL (Apache-2.0), libssh (LGPL-2.1-or-later), libsodium (ISC), libbpf
 (LGPL-2.1 OR BSD-2-Clause), libelf from elfutils (GPL-2.0-or-later OR
 LGPL-3.0-or-later), zlib (Zlib), nlohmann json (MIT), and the C library:
 glibc (LGPL-2.1-or-later) or musl (MIT).

License: GPL-3+ with OpenSSL exception
 This program is free software: you can redistribute it and/or modify it
 under the terms of the GNU General Public License as published by the
 Free Software Foundation, either version 3 of the License, or (at your
 option) any later version.
 .
 This program is distributed in the hope that it will be useful, but
 WITHOUT ANY WARRANTY; without even the implied warranty of
 MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General
 Public License for more details.
 .
 Additional permission under GNU GPL version 3 section 7: if you modify
 this program, or any covered work, by linking or combining it with
 OpenSSL (or a modified version of that library), containing parts
 covered by the terms of the OpenSSL or SSLeay licenses, the licensors of
 this program grant you additional permission to convey the resulting
 work.
 .
 On Debian systems the full text of the GPL version 3 is in
 /usr/share/common-licenses/GPL-3; elsewhere see
 https://www.gnu.org/licenses/gpl-3.0.txt.
EOF
  chmod 0644 "$1/usr/share/doc/eclipse-agent/copyright"
}

: <<'NOTE'
/* One package script: hooks.sh with its last line naming the format and
   phase. */
NOTE
hook_script() {
  awk -v f="$1" -v p="$2" '$0 == "eclipse_hook \"$@\"" { print "eclipse_hook " f " " p " \"$@\""; next } { print }' \
    /in/repo/agent/packaging/hooks.sh >"$3"
  grep -q "^eclipse_hook $1 $2 " "$3" || die "hooks.sh has no dispatch line"
  chmod 0755 "$3"
}

: <<'NOTE'
/* The tree all formats share, staged once per target in $1. */
NOTE
stage_tree() {
  local dir=$1 bin=$2 p=/in/repo/agent/packaging
  rm -rf "$dir"
  install -d -m 0755 "$dir/usr/sbin" "$dir/usr/share/eclipse-agent" "$dir/usr/lib/systemd/system" "$dir/etc/init.d"
  install -d -m 0700 "$dir/etc/eclipse-agent" "$dir/etc/eclipse-agent/scripts.d" "$dir/var/lib/eclipse-agent"
  install -m 0755 "$bin" "$dir/usr/sbin/eclipse-agent"
  install -m 0600 "$p/agent.conf" "$dir/etc/eclipse-agent/agent.conf"
  install -m 0644 "$p/agent.conf" "$dir/usr/share/eclipse-agent/agent.conf.example"
  install -m 0644 "$p/mysql-setup.sql" "$p/postgres-setup.sql" "$dir/usr/share/eclipse-agent/"
  install -m 0644 "$p/eclipse-agent.service" "$dir/usr/lib/systemd/system/eclipse-agent.service"
  install -m 0644 "$p/eclipse-agent-reduced.service" "$dir/usr/share/eclipse-agent/eclipse-agent-reduced.service"
  install -m 0644 "$p/eclipse-agent-deadman.service" "$p/eclipse-agent-deadman.timer" "$dir/usr/lib/systemd/system/"
  install -m 0755 "$p/eclipse-agent.openrc" "$dir/etc/init.d/eclipse-agent"
  copyright "$dir"
}

: <<'NOTE'
/* nfpm config for one format. $1 format, $2 GOARCH, $3 staged tree, $4
   scripts directory. deb has no release (the version stays V so it sorts
   above V's old +ubuntuREL debs), rpm release 1, apk r0. */
NOTE
nfpm_config() {
  local fmt=$1 arch=$2 t=$3 s=$4 release=
  case "$fmt" in
    rpm | archlinux) release=1 ;;
    apk) release=0 ;;
  esac
  cat <<EOF
name: eclipse-agent
arch: $arch
platform: linux
version: $VERSION
version_schema: none
EOF
  [ -z "$release" ] || echo "release: \"$release\""
  cat <<EOF
mtime: "$MTIME"
maintainer: "$MAINTAINER"
vendor: Eclipse
homepage: https://github.com/Rhythm113/eclipse-agent
license: GPL-3.0-or-later
section: admin
priority: optional
description: |-
  Eclipse SOC host agent.
  Collects metrics, logs, security events, database changes and memory
  safety findings from a Linux host and sends them to the Eclipse server
  over an outbound mutual TLS connection. It opens no ports.
EOF
  [ "$fmt" != deb ] || printf 'recommends:\n  - smartmontools\n'
  cat <<EOF
contents:
  - src: $t/usr/sbin/eclipse-agent
    dst: /usr/sbin/eclipse-agent
    file_info: {mode: 0755}
  - dst: /etc/eclipse-agent
    type: dir
    file_info: {mode: 0700}
  - dst: /etc/eclipse-agent/scripts.d
    type: dir
    file_info: {mode: 0700}
  - dst: /var/lib/eclipse-agent
    type: dir
    file_info: {mode: 0700}
  - dst: /usr/share/eclipse-agent
    type: dir
    file_info: {mode: 0755}
  - src: $t/etc/eclipse-agent/agent.conf
    dst: /etc/eclipse-agent/agent.conf
    type: config|noreplace
    file_info: {mode: 0600}
  - src: $t/usr/share/eclipse-agent/agent.conf.example
    dst: /usr/share/eclipse-agent/agent.conf.example
    file_info: {mode: 0644}
  - src: $t/usr/share/eclipse-agent/mysql-setup.sql
    dst: /usr/share/eclipse-agent/mysql-setup.sql
    file_info: {mode: 0644}
  - src: $t/usr/share/eclipse-agent/postgres-setup.sql
    dst: /usr/share/eclipse-agent/postgres-setup.sql
    file_info: {mode: 0644}
  - src: $t/usr/share/doc/eclipse-agent/copyright
    dst: /usr/share/doc/eclipse-agent/copyright
    file_info: {mode: 0644}
EOF
  if [ "$fmt" = apk ]; then
    cat <<EOF
  - src: $t/etc/init.d/eclipse-agent
    dst: /etc/init.d/eclipse-agent
    file_info: {mode: 0755}
scripts:
  postinstall: $s/postinst
  preremove: $s/prerm
  postremove: $s/postrm
apk:
  scripts:
    postupgrade: $s/postupgrade
EOF
  else
    cat <<EOF
  - src: $t/usr/lib/systemd/system/eclipse-agent.service
    dst: /usr/lib/systemd/system/eclipse-agent.service
    file_info: {mode: 0644}
  - src: $t/usr/share/eclipse-agent/eclipse-agent-reduced.service
    dst: /usr/share/eclipse-agent/eclipse-agent-reduced.service
    file_info: {mode: 0644}
  - src: $t/usr/lib/systemd/system/eclipse-agent-deadman.service
    dst: /usr/lib/systemd/system/eclipse-agent-deadman.service
    file_info: {mode: 0644}
  - src: $t/usr/lib/systemd/system/eclipse-agent-deadman.timer
    dst: /usr/lib/systemd/system/eclipse-agent-deadman.timer
    file_info: {mode: 0644}
scripts:
  postinstall: $s/postinst
  preremove: $s/prerm
  postremove: $s/postrm
EOF
  fi
  if [ "$fmt" = archlinux ]; then
    cat <<EOF
archlinux:
  packager: "$MAINTAINER"
  scripts:
    postupgrade: $s/postupgrade
EOF
  fi
  if [ "$fmt" = rpm ]; then
    cat <<EOF
rpm:
  group: System Environment/Daemons
  compression: xz
  summary: Eclipse SOC host agent
EOF
  fi
  if [ "$fmt" = deb ]; then
    cat <<EOF
deb:
  compression: xz
EOF
  fi
}

nfpm_pack() {
  local fmt=$1 arch=$2 t=$3 file=$4 s=/tmp/scripts-$1
  rm -rf "$s"
  mkdir -p "$s"
  hook_script "$fmt" postinst "$s/postinst"
  hook_script "$fmt" prerm "$s/prerm"
  hook_script "$fmt" postrm "$s/postrm"
  case "$fmt" in
    apk | archlinux) hook_script "$fmt" postupgrade "$s/postupgrade" ;;
  esac
  nfpm_config "$fmt" "$arch" "$t" "$s" >"/tmp/nfpm-$fmt-$arch.yaml"
  /tmp/nfpm/nfpm package --config "/tmp/nfpm-$fmt-$arch.yaml" --packager "$fmt" --target "/out/$file" >/dev/null
  [ -s "/out/$file" ] || die "nfpm wrote no $file"
  log "wrote $file"
}

tarball() {
  local t=$1 name=$2 root=/tmp/tar/$2
  rm -rf "/tmp/tar"
  mkdir -p /tmp/tar
  cp -a "$t" "$root"
  install -m 0755 /in/repo/agent/packaging/hooks.sh "$root/usr/share/eclipse-agent/hooks.sh"
  tar -C /tmp/tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$EPOCH" -cf - "$name" |
    gzip -9n >"/out/$name.tar.gz"
  log "wrote $name.tar.gz"
}

inner() {
  local f nfpm_tgz tc bin arch goarch t
  nfpm_tgz=/in/sources/$(basename "$(pin NFPM_URL)")
  [ -f "$nfpm_tgz" ] || die "missing $nfpm_tgz (run agent/universal/fetch.sh)"
  echo "$(pin NFPM_SHA256)  $nfpm_tgz" | sha256sum -c --quiet - || die "nfpm digest mismatch"
  mkdir -p /tmp/nfpm
  tar -xzf "$nfpm_tgz" -C /tmp/nfpm nfpm
  log "nfpm $(/tmp/nfpm/nfpm --version 2>/dev/null | sed -n 's/^GitVersion: *//p')"
  for tc in x86_64-glibc aarch64-glibc x86_64-musl aarch64-musl; do
    bin=/in/bin/$tc/eclipse-agent
    [ -x "$bin" ] || die "missing $bin"
    arch=${tc%-*}
    case "$arch" in
      x86_64) goarch=amd64 ;;
      aarch64) goarch=arm64 ;;
    esac
    t=/tmp/stage-$tc
    stage_tree "$t" "$bin"
    case "$tc" in
      *-glibc)
        nfpm_pack deb "$goarch" "$t" "eclipse-agent_${VERSION}_${goarch}.deb"
        nfpm_pack rpm "$goarch" "$t" "eclipse-agent-${VERSION}-1.${arch}.rpm"
        nfpm_pack archlinux "$goarch" "$t" "eclipse-agent-${VERSION}-1-${arch}.pkg.tar.zst"
        ;;
      *-musl)
        nfpm_pack apk "$goarch" "$t" "eclipse-agent-${VERSION}-r0.${arch}.apk"
        ;;
    esac
    tarball "$t" "eclipse-agent-${VERSION}-linux-${tc}"
  done
  chown "$OWNER" /out/eclipse-agent* 2>/dev/null || true
}

if [ "${1:-}" = --inner ]; then
  inner
  exit 0
fi

: <<'NOTE'
/* ---------- outer: runs on the build host ---------- */
NOTE
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
BIN=$repo/build/universal/out
SRC=$repo/build/universal/sources
OUT=$repo/build/universal/packages
VERSION=
while [ $# -gt 0 ]; do
  case "$1" in
    --bin) BIN=$2; shift 2 ;;
    --sources) SRC=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --version) VERSION=$2; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
if [ -z "$VERSION" ]; then
  VERSION=$(sed -n 's/^project(eclipse_agent VERSION \([0-9.]*\).*/\1/p' "$repo/agent/CMakeLists.txt")
fi
case "$VERSION" in
  [0-9]*.[0-9]*.[0-9]*) ;;
  *) die "bad version '$VERSION'" ;;
esac
case "$VERSION" in
  *[!0-9.]*) die "version '$VERSION' must be digits and dots" ;;
esac

hostpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else echo "$1"; fi; }
export MSYS_NO_PATHCONV=1
mkdir -p "$OUT"
BIN=$(cd "$BIN" && pwd)
SRC=$(cd "$SRC" && pwd)
OUT=$(cd "$OUT" && pwd)
: <<'NOTE'
/* File times inside the packages: SOURCE_DATE_EPOCH when set, else the
   x86_64 glibc binary's, so packing the same binaries twice gives the same
   bytes. */
NOTE
EPOCH=${SOURCE_DATE_EPOCH:-$(date -r "$BIN/x86_64-glibc/eclipse-agent" +%s)}
MTIME=$(date -u -d "@$EPOCH" +%Y-%m-%dT%H:%M:%SZ)
rm -f "$OUT"/eclipse-agent_"$VERSION"_*.deb "$OUT"/eclipse-agent-"$VERSION"-*
log "version $VERSION from $BIN"
docker run --rm \
  -v "$(hostpath "$repo"):/in/repo:ro" \
  -v "$(hostpath "$BIN"):/in/bin:ro" \
  -v "$(hostpath "$SRC"):/in/sources:ro" \
  -v "$(hostpath "$OUT"):/out" \
  -e "VERSION=$VERSION" -e "EPOCH=$EPOCH" -e "MTIME=$MTIME" -e "MAINTAINER=$MAINTAINER" \
  -e "OWNER=$(id -u):$(id -g)" \
  "$UBUNTU_IMAGE" sh /in/repo/agent/universal/package.sh --inner
n=$(ls "$OUT"/eclipse-agent_"$VERSION"_*.deb "$OUT"/eclipse-agent-"$VERSION"-* 2>/dev/null | wc -l)
[ "$n" -eq 12 ] || die "expected 12 packages of $VERSION in $OUT, found $n"
log "12 packages in $OUT"

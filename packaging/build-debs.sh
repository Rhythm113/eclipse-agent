#!/usr/bin/env bash
: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Builds the Debian packages:
 *   eclipse-agent_VERSION+ubuntuREL_amd64.deb   the host agent, one per
 *                                               Ubuntu release (18.04,
 *                                               20.04, 22.04, 24.04,
 *                                               26.04, 26.10)
 *   eclipse_VERSION_amd64.deb                   the server (web UI built
 *                                               in, agent packages inside)
 *
 * Each agent is compiled in the build stage of agent/Dockerfile (22.04,
 * 24.04, 26.04, 26.10), agent/Dockerfile.bionic (18.04) or
 * agent/Dockerfile.focal (20.04) for that release, so the
 * binary links against the libraries its package depends on. The server
 * package carries the agent packages in /usr/share/eclipse/agent-packages,
 * where the one-line install (docs/INSTALL.md) serves them from: the ten
 * universal packages (Phase 22b, agent/universal/package.sh) when all ten
 * of the agent version are in the output directory, else the per-release
 * debs above. Packing
 * runs in an ubuntu:24.04 container, so the host needs only Docker. The
 * server binary is static (Go) and is taken as built.
 *
 * usage: packaging/build-debs.sh [--version V] [--server-bin PATH]
 *                                [--out DIR] [--releases "18.04 20.04 ..."]
 *                                [--agent-only|--server-only]
 *                                [--agent-version V]
 *
 *   --version     package version (default 0.1.3)
 *   --server-bin  linux/amd64 server binary (default build/eclipse)
 *   --out         output directory (default build/)
 *   --releases    Ubuntu releases to build the agent for
 *   --agent-version  version of the agent packages the server package
 *                 bundles (default: --version)
 *
 * --server-only bundles the agent packages of the agent version already in
 * the output directory (a server release puts the agent release there).
 *
 * The server package does not turn the firewall on: installed on a host
 * that already has rules it would lock people out. The ISO path keeps
 * FIREWALL=yes through install-server.sh. Change it in
 * /etc/eclipse/install.env and run /usr/lib/eclipse/firstboot.sh setup.
 */
HEADER
set -euo pipefail

VERSION=0.1.3
AGENT_VERSION=
SERVER_BIN=build/eclipse
OUT=build
DO_AGENT=yes
DO_SERVER=yes
INNER=no
ALL_RELEASES="18.04 20.04 22.04 24.04 26.04 26.10"
RELEASES=$ALL_RELEASES

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION=$2; shift 2 ;;
    --releases) RELEASES=$2; shift 2 ;;
    --agent-version) AGENT_VERSION=$2; shift 2 ;;
    --server-bin) SERVER_BIN=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --agent-only) DO_SERVER=no; shift ;;
    --server-only) DO_AGENT=no; shift ;;
    --inner) INNER=yes; shift ;;
    -h|--help) sed -n '/^ \* usage/,/^ \*\//p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

log() { echo "[debs] $*"; }
die() { echo "[debs] error: $*" >&2; exit 1; }

AGENT_VERSION=${AGENT_VERSION:-$VERSION}
for v in "$VERSION" "$AGENT_VERSION"; do
  case "$v" in
    [0-9]*) ;;
    *) die "version must start with a digit: $v" ;;
  esac
  case "$v" in
    *[!A-Za-z0-9.~]*) die "version may hold only letters, digits, '.' and '~': $v" ;;
  esac
done
for rel in $RELEASES; do
  case "$rel" in
    18.04|20.04|22.04|24.04|26.04|26.10) ;;
    *) die "unsupported Ubuntu release: $rel (supported: $ALL_RELEASES)" ;;
  esac
done

: <<'NOTE'
/* Runtime dependencies per release. 18.04 and 20.04 link libstdc++
   statically (gcc 13 from the toolchain PPA is used at build time only),
   so they need no newer libstdc++6 than the release ships. 20.04 takes
   libbpf 0.5 from focal-updates (the release had 0.0.7). */
NOTE
agent_depends() {
  case "$1" in
    18.04) echo "libc6 (>= 2.27), libssl1.1, libssh-4, libsodium23, ca-certificates" ;;
    20.04) echo "libc6 (>= 2.31), libssl1.1, libssh-4, libsodium23, ca-certificates, libbpf0 (>= 1:0.5.0), libelf1" ;;
    22.04) echo "libc6 (>= 2.35), libstdc++6 (>= 12), libssl3, libssh-4, libsodium23, ca-certificates, libbpf0, libelf1" ;;
    24.04) echo "libc6 (>= 2.39), libstdc++6 (>= 13), libssl3t64, libssh-4, libsodium23, ca-certificates, libbpf1, libelf1t64" ;;
    26.04) echo "libc6 (>= 2.43), libstdc++6 (>= 15), libssl3t64, libssh-4, libsodium23, ca-certificates, libbpf1, libelf1t64" ;;
    26.10) echo "libc6 (>= 2.44), libstdc++6 (>= 15), libssl4, libssh-4, libsodium26, ca-certificates, libbpf1, libelf1t64" ;;
  esac
}

: <<'NOTE'
/* Base images pinned by digest, so a release rebuilds from the same bytes.
   Update a digest on purpose (docker pull, then docker image inspect). */
NOTE
ubuntu_image() {
  case "$1" in
    18.04) echo "ubuntu:18.04@sha256:152dc042452c496007f07ca9127571cb9c29697f42acbfad72324b2bb2e43c98" ;;
    22.04) echo "ubuntu:22.04@sha256:74b12b11ffa550fba1929ad4d8d16533c34f6612728469671afba1b03b66881c" ;;
    24.04) echo "ubuntu:24.04@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852" ;;
    20.04) echo "ubuntu:20.04@sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214" ;;
    26.04) echo "ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db" ;;
    26.10) echo "ubuntu:26.10@sha256:c4ca31b6e93261c5dd773826f789738a49e414ca04fc094b1ccd0f91e07329a2" ;;
  esac
}

agent_deb_name() { echo "eclipse-agent_${2:-$VERSION}+ubuntu$1_amd64.deb"; }

: <<'NOTE'
/* The ten universal packages of agent version $1 (Phase 22b, D97), as
   agent/universal/package.sh names them. */
NOTE
universal_names() {
  local v=$1 a t
  for a in amd64 arm64; do echo "eclipse-agent_${v}_$a.deb"; done
  for a in x86_64 aarch64; do echo "eclipse-agent-$v-1.$a.rpm"; done
  for a in x86_64 aarch64; do echo "eclipse-agent-$v-r0.$a.apk"; done
  for t in x86_64-glibc aarch64-glibc x86_64-musl aarch64-musl; do echo "eclipse-agent-$v-linux-$t.tar.gz"; done
}

: <<'NOTE'
/* ---------- inner: runs in ubuntu:24.04, repo at /in/repo ---------- */
NOTE

write_script() {
  local path=$1 about=$2
  {
    echo '#!/bin/sh'
    echo ": <<'HEADER'"
    echo '/*'
    echo ' * Eclipse - Security Operations Center'
    echo ' * Author: Rhythm113'
    echo ' *'
    echo " * $about"
    echo ' */'
    echo 'HEADER'
    echo 'set -e'
    cat
  } >"$path"
  chmod 0755 "$path"
}

: <<'NOTE'
/* The agent is free software (GPL-3.0-or-later with the OpenSSL
   exception, repos/eclipse-agent/LICENSE); the server stays proprietary. */
NOTE
copyright() {
  local dir=$1 name=$2
  install -d -m 0755 "$dir/usr/share/doc/$name"
  if [ "$name" = eclipse-agent ]; then
    cat >"$dir/usr/share/doc/$name/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: eclipse-agent
Upstream-Contact: Rhythm113
Source: https://github.com/Rhythm113/eclipse-agent

Files: *
Copyright: 2026 Rhythm113
License: GPL-3+ with OpenSSL exception
Comment: Eclipse - Security Operations Center. The eBPF programs embedded
 in the binary (bpf/*.bpf.c) are GPL-2.0-only OR BSD-2-Clause, as the
 kernel requires of programs that call GPL-only helpers.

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
 The full text of the GPL version 3 is in
 /usr/share/common-licenses/GPL-3.
EOF
    chmod 0644 "$dir/usr/share/doc/$name/copyright"
    return 0
  fi
  cat >"$dir/usr/share/doc/$name/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: $name
Upstream-Contact: Rhythm113

Files: *
Copyright: 2026 Rhythm113
License: proprietary
Comment: Eclipse - Security Operations Center

License: proprietary
 All rights reserved. No permission is granted to use, copy, modify or
 distribute this software except under a written agreement with the
 copyright holder.
EOF
  chmod 0644 "$dir/usr/share/doc/$name/copyright"
}

build_agent_deb() {
  local rel=$1 repo=/in/repo pkg=/tmp/pkg-agent-$1
  rm -rf "$pkg"
  install -d -m 0755 "$pkg/DEBIAN" "$pkg/usr/sbin" "$pkg/usr/lib/systemd/system" "$pkg/usr/share/eclipse-agent"
  install -d -m 0700 "$pkg/etc/eclipse-agent" "$pkg/etc/eclipse-agent/scripts.d"
  install -m 0755 "/in/stage/agent-$rel" "$pkg/usr/sbin/eclipse-agent"
  install -m 0644 "$repo/agent/packaging/eclipse-agent.service" "$pkg/usr/lib/systemd/system/eclipse-agent.service"
  install -m 0600 "$repo/agent/packaging/agent.conf" "$pkg/etc/eclipse-agent/agent.conf"
  install -m 0644 "$repo/agent/packaging/mysql-setup.sql" "$repo/agent/packaging/postgres-setup.sql" \
    "$pkg/usr/share/eclipse-agent/"
  install -m 0644 "$repo/agent/packaging/agent.conf" "$pkg/usr/share/eclipse-agent/agent.conf.example"
  copyright "$pkg" eclipse-agent

  local size
  size=$(du -sk --exclude=DEBIAN "$pkg" | cut -f1)
  cat >"$pkg/DEBIAN/control" <<EOF
Package: eclipse-agent
Version: ${VERSION}+ubuntu${rel}
Architecture: amd64
Maintainer: Rhythm113 <rhythm113@localhost>
Installed-Size: $size
Depends: $(agent_depends "$rel")
Recommends: smartmontools
Section: admin
Priority: optional
Homepage: https://localhost/eclipse
Description: Eclipse SOC host agent
 Collects metrics, logs, security events, database changes and memory
 safety findings from an Ubuntu host and sends them to the Eclipse
 server over an outbound mutual TLS connection. It opens no ports.
 This build is for Ubuntu ${rel}.
EOF
  echo /etc/eclipse-agent/agent.conf >"$pkg/DEBIAN/conffiles"

  write_script "$pkg/DEBIAN/postinst" "eclipse-agent postinst: state directory, script user, systemd reload, restart on upgrade." <<'EOF'
case "$1" in
  configure)
    install -d -m 0700 /var/lib/eclipse-agent
    install -d -m 0700 /etc/eclipse-agent/scripts.d
    chmod 0600 /etc/eclipse-agent/agent.conf
    if ! getent passwd eclipse-script >/dev/null; then
      useradd --system --user-group --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin --comment "Eclipse custom scripts" eclipse-script
    fi
    if [ -d /run/systemd/system ]; then
      systemctl daemon-reload >/dev/null 2>&1 || true
      if [ -e /var/lib/eclipse-agent/agent.key ]; then
        systemctl try-restart eclipse-agent.service >/dev/null 2>&1 || true
      fi
    fi
    if [ -z "$2" ] && [ -z "${ECLIPSE_INSTALLER:-}" ]; then
      echo "eclipse-agent installed. Enroll it, then start it:"
      echo "  eclipse-agent enroll --server HOST:8443 --token TOKEN --ca-fingerprint SHA256:HEX"
      echo "  systemctl enable --now eclipse-agent"
    fi
    ;;
esac
exit 0
EOF

  write_script "$pkg/DEBIAN/prerm" "eclipse-agent prerm: stop the service on removal." <<'EOF'
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
  systemctl disable --now eclipse-agent.service >/dev/null 2>&1 || true
fi
exit 0
EOF

  write_script "$pkg/DEBIAN/postrm" "eclipse-agent postrm: purge removes keys, state and config." <<'EOF'
case "$1" in
  purge)
    rm -rf /var/lib/eclipse-agent /etc/eclipse-agent
    ;;
esac
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
EOF

  dpkg-deb --root-owner-group -Zxz --build "$pkg" "/out/$(agent_deb_name "$rel")" >/dev/null
  log "wrote $(agent_deb_name "$rel")"
}

build_server_deb() {
  local repo=/in/repo pkg=/tmp/pkg-server
  rm -rf "$pkg"
  install -d -m 0755 "$pkg/DEBIAN" "$pkg/usr/bin" "$pkg/usr/lib/eclipse" "$pkg/usr/lib/systemd/system"
  install -d -m 0750 "$pkg/etc/eclipse"
  install -m 0755 /in/stage/server "$pkg/usr/bin/eclipse"
  install -m 0755 "$repo/server/packaging/firstboot.sh" "$pkg/usr/lib/eclipse/firstboot.sh"
  install -m 0644 "$repo/server/packaging/eclipse.service" "$pkg/usr/lib/systemd/system/eclipse.service"
  install -m 0644 "$repo/server/packaging/eclipse-firstboot.service" \
    "$pkg/usr/lib/systemd/system/eclipse-firstboot.service"
  install -m 0644 "$repo/server/packaging/eclipse-guard.service" "$pkg/usr/lib/systemd/system/eclipse-guard.service"
  install -m 0644 "$repo/server/packaging/eclipse-update.path" "$pkg/usr/lib/systemd/system/eclipse-update.path"
  install -m 0644 "$repo/server/packaging/eclipse-update.service" "$pkg/usr/lib/systemd/system/eclipse-update.service"
  install -m 0644 "$repo/server/packaging/eclipse-network.path" "$pkg/usr/lib/systemd/system/eclipse-network.path"
  install -m 0644 "$repo/server/packaging/eclipse-network.service" "$pkg/usr/lib/systemd/system/eclipse-network.service"
  install -m 0640 "$repo/server/packaging/server.conf" "$pkg/etc/eclipse/server.conf"
  install -d -m 0755 "$pkg/usr/share/eclipse/agent-packages"
  local rel name have=0 bundled=""
  for name in $(universal_names "$AGENT_VERSION"); do
    [ -f "/out/$name" ] && have=$((have + 1))
  done
  if [ "$have" -eq 10 ]; then
    for name in $(universal_names "$AGENT_VERSION"); do
      install -m 0644 "/out/$name" "$pkg/usr/share/eclipse/agent-packages/"
    done
    log "server package carries the ten universal agent packages of $AGENT_VERSION"
  else
    [ "$have" -eq 0 ] || log "warning: only $have of the ten universal packages of $AGENT_VERSION; bundling the per-release debs"
    for rel in $ALL_RELEASES; do
      if [ -f "/out/$(agent_deb_name "$rel" "$AGENT_VERSION")" ]; then
        install -m 0644 "/out/$(agent_deb_name "$rel" "$AGENT_VERSION")" "$pkg/usr/share/eclipse/agent-packages/"
        bundled="$bundled $rel"
      fi
    done
  fi
  if [ -n "$bundled" ]; then
    log "server package carries the agent for Ubuntu$bundled"
  elif [ "$have" -ne 10 ]; then
    log "warning: no agent packages of version $AGENT_VERSION in the output directory; one-line install will have none"
  fi
  copyright "$pkg" eclipse

  local size
  size=$(du -sk --exclude=DEBIAN "$pkg" | cut -f1)
  cat >"$pkg/DEBIAN/control" <<EOF
Package: eclipse
Version: $VERSION
Architecture: amd64
Maintainer: Rhythm113 <rhythm113@localhost>
Installed-Size: $size
Depends: adduser, postgresql-16, postgresql-client-16, python3, iproute2, nftables
Recommends: timescaledb-2-postgresql-16, smartmontools, auditd, ufw, chrony
Section: admin
Priority: optional
Homepage: https://localhost/eclipse
Description: Eclipse SOC server
 Receives data from Eclipse agents, stores it in PostgreSQL with
 TimescaleDB, raises alerts and serves the web dashboard. Administration
 is done through the SSH command line.
EOF
  echo /etc/eclipse/server.conf >"$pkg/DEBIAN/conffiles"

  write_script "$pkg/DEBIAN/postinst" "eclipse postinst: service user, permissions, first boot setup." <<'EOF'
case "$1" in
  configure)
    if ! getent passwd eclipse >/dev/null; then
      useradd --system --home-dir /var/lib/eclipse --no-create-home \
        --shell /usr/sbin/nologin --comment "Eclipse SOC server" eclipse
    fi
    chown root:eclipse /etc/eclipse /etc/eclipse/server.conf
    chmod 0750 /etc/eclipse
    chmod 0640 /etc/eclipse/server.conf
    install -d -m 0700 -o eclipse -g eclipse /var/lib/eclipse
    if [ ! -e /etc/eclipse/install.env ]; then
      umask 027
      cat >/etc/eclipse/install.env <<ENV
FIREWALL=no
ADMIN_SUBNET=
SSH_SOURCES=
WEB_PORT=443
AGENT_PORT=8443
ASK_ADMIN_PASSWORD=yes
ASK_TIMEOUT=900
ENV
      chown root:eclipse /etc/eclipse/install.env
    fi
    if [ -d /run/systemd/system ]; then
      systemctl daemon-reload >/dev/null 2>&1 || true
      systemctl enable postgresql.service eclipse-firstboot.service eclipse.service eclipse-guard.service >/dev/null 2>&1 || true
      systemctl start postgresql.service >/dev/null 2>&1 || true
      : <<'NOTE'
/* The kernel flood guard (eclipse-guard.service) runs as root apart from
   the server; restart it so an upgrade runs the new helper. Its table
   stays in place while it restarts. */
NOTE
      systemctl restart eclipse-guard.service >/dev/null 2>&1 || echo "eclipse: the flood guard did not start, see: journalctl -u eclipse-guard"
      : <<'NOTE'
/* The update engine (D78): the path unit starts the root helper when the
   server stages a release. Never restart eclipse-update.service here: an
   in-place update runs this script from inside it. */
NOTE
      systemctl enable --now eclipse-update.path >/dev/null 2>&1 || echo "eclipse: the update watch did not start, see: systemctl status eclipse-update.path"
      : <<'NOTE'
/* The Network page (D83): the path unit starts the root helper when the
   server stages a change; the service is enabled so the run at boot can
   roll back a change the machine lost power in the middle of. Never
   restart it here: that would roll back a change waiting for its answer. */
NOTE
      systemctl enable eclipse-network.service >/dev/null 2>&1 || true
      systemctl enable --now eclipse-network.path >/dev/null 2>&1 || echo "eclipse: the network watch did not start, see: systemctl status eclipse-network.path"
      : <<'NOTE'
/* With a terminal, systemctl asks for the admin password there. Without
   one (apt in a script) nobody would answer: the server makes a random one. */
NOTE
      if [ ! -t 0 ]; then
        : > /run/eclipse-firstboot.no-ask
      fi
      systemctl start eclipse-firstboot.service || echo "eclipse: first boot setup failed, see: journalctl -u eclipse-firstboot"
      rm -f /run/eclipse-firstboot.no-ask
      systemctl restart eclipse.service >/dev/null 2>&1 || true
    elif command -v systemctl >/dev/null 2>&1; then
      : <<'NOTE'
/* No running systemd: an installer chroot (the ISO) or a container.
   enable only writes the unit links; first boot finishes the setup. */
NOTE
      systemctl enable postgresql.service eclipse-firstboot.service eclipse.service eclipse-guard.service eclipse-update.path \
        eclipse-network.path eclipse-network.service >/dev/null 2>&1 \
        || echo "eclipse: could not enable the services"
      echo "eclipse installed; setup runs on the next boot (eclipse-firstboot.service)"
    else
      echo "eclipse installed without systemd: run /usr/lib/eclipse/firstboot.sh setup"
    fi
    ;;
esac
exit 0
EOF

  write_script "$pkg/DEBIAN/prerm" "eclipse prerm: stop the services on removal and delete the flood guard's table." <<'EOF'
if [ "$1" = remove ]; then
  if [ -d /run/systemd/system ]; then
    systemctl disable --now eclipse-update.path eclipse-network.path eclipse.service eclipse-firstboot.service eclipse-guard.service >/dev/null 2>&1 || true
    : <<'NOTE'
/* Stopping the network helper rolls back a change that still waits. */
NOTE
    systemctl disable --now eclipse-network.service >/dev/null 2>&1 || true
  fi
  if [ -f /var/lib/eclipse-network/current.json ]; then
    echo "eclipse: the network settings stay as the Network page set them. To put back those from before, run first: sudo eclipse network reset --original"
  fi
  : <<'NOTE'
/* Stopping the guard leaves its nftables table in place; delete it here,
   while /usr/bin/eclipse is still installed. */
NOTE
  /usr/bin/eclipse guard --remove || echo "eclipse: could not delete the nftables table; run: nft delete table inet eclipse"
fi
exit 0
EOF

  write_script "$pkg/DEBIAN/postrm" "eclipse postrm: purge removes config and state, keeps the database." <<'EOF'
case "$1" in
  purge)
    rm -rf /var/lib/eclipse /var/lib/eclipse-guard /var/lib/eclipse-update /etc/eclipse
    : <<'NOTE'
/* The netplan files the Network page replaced are only in its copy:
   keep it, so they can still be put back by hand. */
NOTE
    if [ -f /var/lib/eclipse-network/private/original.json ]; then
      echo "eclipse: kept /var/lib/eclipse-network: the network settings from before Eclipse are in private/original.json"
    else
      rm -rf /var/lib/eclipse-network
    fi
    echo "eclipse: the PostgreSQL database was kept. Drop it with: sudo -u postgres dropdb eclipse"
    ;;
esac
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
EOF

  dpkg-deb --root-owner-group -Zxz --build "$pkg" "/out/eclipse_${VERSION}_amd64.deb" >/dev/null
  log "wrote eclipse_${VERSION}_amd64.deb"
}

if [ "$INNER" = yes ]; then
  if [ "$DO_AGENT" = yes ]; then
    for rel in $RELEASES; do build_agent_deb "$rel"; done
  fi
  [ "$DO_SERVER" = no ] || build_server_deb
  exit 0
fi

: <<'NOTE'
/* ---------- outer: runs on the build host, needs Docker ---------- */
NOTE

repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
mkdir -p "$OUT"
: <<'NOTE'
/* pwd -P resolves links: build/ may be a junction to another drive, and
   Docker Desktop does not mount reliably through a junction. */
NOTE
out_abs=$(cd "$OUT" && pwd -P)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

host_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else echo "$1"; fi
}

if [ "$DO_AGENT" = yes ]; then
  for rel in $RELEASES; do
    log "building the agent for Ubuntu $rel"
    if [ "$rel" = 18.04 ]; then
      docker build -q --target build -f agent/Dockerfile.bionic -t "eclipse-agent-build:$rel" agent/ >/dev/null
    elif [ "$rel" = 20.04 ]; then
      docker build -q --target build -f agent/Dockerfile.focal -t "eclipse-agent-build:$rel" agent/ >/dev/null
    else
      docker build -q --target build --build-arg "UBUNTU=$(ubuntu_image "$rel" | cut -d: -f2-)" -t "eclipse-agent-build:$rel" agent/ >/dev/null
    fi
    cid=$(docker create "eclipse-agent-build:$rel")
    docker cp "$cid:/src/build/eclipse-agent" "$(host_path "$stage/agent-$rel")" >/dev/null
    docker rm "$cid" >/dev/null
  done
fi

if [ "$DO_SERVER" = yes ]; then
  [ -f "$SERVER_BIN" ] || die "server binary not found: $SERVER_BIN (build it with GOOS=linux GOARCH=amd64)"
  head -c 4 "$SERVER_BIN" | grep -q 'ELF' || die "$SERVER_BIN is not a Linux ELF binary"
  cp "$SERVER_BIN" "$stage/server"
fi

flags=()
[ "$DO_AGENT" = yes ] || flags+=(--server-only)
[ "$DO_SERVER" = yes ] || flags+=(--agent-only)

log "packing in ubuntu:24.04"
MSYS_NO_PATHCONV=1 docker run --rm \
  -v "$(host_path "$repo"):/in/repo:ro" \
  -v "$(host_path "$stage"):/in/stage:ro" \
  -v "$(host_path "$out_abs"):/out" \
  "$(ubuntu_image 24.04)" bash /in/repo/packaging/build-debs.sh --inner --version "$VERSION" --agent-version "$AGENT_VERSION" --releases "$RELEASES" "${flags[@]}"

ls -l "$out_abs"/*.deb

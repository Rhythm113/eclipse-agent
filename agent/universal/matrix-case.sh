#!/bin/sh
: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * One case of the install matrix (Phase 22c), run as root inside a
 * distribution container by install-matrix.sh. POSIX sh. The test server
 * serves the older package set on port 9443, the newer one on 9444 and the
 * old per-release Ubuntu debs on 9445; /out holds the commands it wrote.
 *
 *   matrix-case.sh KIND
 *
 * KIND pkg:    dry run, install (9443), upgrade (9444), remove.
 *      tar:    the same with --package tar.
 *      legacy: install an old +ubuntuREL deb (9445), upgrade to the
 *              universal deb (9444), remove.
 *      unit:   install systemd and report how its systemd-analyze reads
 *              both agent units (the reduced-unit cut-off, D104).
 *
 * Enrollment needs a running Eclipse server, so a stand-in eclipse-agent
 * in /usr/local/sbin answers "enroll" and "forget" and passes everything
 * else to the real one. The last line is "MATRIX RESULT ok ..." or
 * "MATRIX FAIL ...".
 */
HEADER

set -u
KIND=${1:-pkg}
OLD=0.2.0
NEW=0.2.1

say() { echo "matrix: $*"; }
fail() {
  echo "MATRIX FAIL $KIND: $*"
  exit 1
}
has() { command -v "$1" >/dev/null 2>&1; }

: <<'NOTE'
/* command_for PORT ACTION prints the dashboard's command without sudo:
   the container runs as root and some images have no sudo. */
NOTE
command_for() {
  sed 's/sudo sh/sh/' "/out/$1.$2"
}

: <<'NOTE'
/* run PORT ACTION [ARGS] runs a command and keeps its output in $LOG.
   ARGS go before the command's own arguments. */
NOTE
run() {
  port=$1
  action=$2
  shift 2
  if [ "$FORM" = checked ]; then
    c=$(command_for "$port" "$action-checked" | sed "s|sh \"\$f\" |sh \"\$f\" $* |")
  else
    c="$(command_for "$port" "$action") $*"
  fi
  say "+ [$FORM] $action $*"
  sh -c "$c" >"$LOG" 2>&1
  rc=$?
  sed 's/^/    /' "$LOG"
  return $rc
}

pkg_version() {
  if has dpkg-query && [ "$(dpkg-query -W -f='${Status}' eclipse-agent 2>/dev/null || true)" = "install ok installed" ]; then
    dpkg-query -W -f='${Version}' eclipse-agent
  elif has rpm && rpm -q eclipse-agent >/dev/null 2>&1; then
    rpm -q --qf '%{VERSION}-%{RELEASE}' eclipse-agent
  elif [ -r /lib/apk/db/installed ] && grep -qx 'P:eclipse-agent' /lib/apk/db/installed; then
    awk '/^P:eclipse-agent$/ { f = 1; next } f && /^V:/ { print substr($0, 3); exit } /^$/ { f = 0 }' /lib/apk/db/installed
  elif [ -r /usr/share/eclipse-agent/tar-files ]; then
    sed -n 's/^version //p' /usr/share/eclipse-agent/tar-files
  fi
}

: <<'NOTE'
/* prepare makes the image able to fetch: end-of-life Debian and CentOS
   releases point at their archives, and an image without curl or wget
   gets curl. Alpine keeps busybox wget on purpose. */
NOTE
prepare() {
  OS_ID=unknown
  OS_VER=''
  if [ -r /etc/os-release ]; then
    OS_ID=$(. /etc/os-release && echo "${ID:-unknown}")
    OS_VER=$(. /etc/os-release && echo "${VERSION_ID:-}")
  fi
  case "$OS_ID/$OS_VER" in
    debian/9 | debian/10 | debian/11)
      case "$OS_VER" in
        9) code=stretch sec=stretch/updates ;;
        10) code=buster sec=buster/updates ;;
        *) code=bullseye sec=bullseye-security ;;
      esac
      : <<'NOTE'
      /* These releases have left deb.debian.org (bullseye's security pool
         already returns 404 there). The image carries security-update
         libraries, so curl from main alone does not resolve: the archived
         security suite is needed too. */
NOTE
      rm -f /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources
      {
        echo "deb http://archive.debian.org/debian $code main"
        echo "deb http://archive.debian.org/debian-security $sec main"
      } >/etc/apt/sources.list
      echo 'Acquire::Check-Valid-Until "false";' >/etc/apt/apt.conf.d/99matrix
      ;;
    centos/7)
      sed -i -e 's/^mirrorlist=/#mirrorlist=/' \
        -e 's|^#baseurl=http://mirror.centos.org|baseurl=http://vault.centos.org|' /etc/yum.repos.d/CentOS-*.repo
      ;;
  esac
  if [ "$KIND" = unit ]; then
    return 0
  fi
  if ! has curl && ! has wget; then
    say "installing curl"
    if has apt-get; then
      apt-get update -qq >/dev/null 2>&1
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates >/dev/null 2>&1
    elif has dnf; then
      dnf install -y -q curl >/dev/null 2>&1
    elif has yum; then
      yum install -y -q curl >/dev/null 2>&1
    elif has zypper; then
      zypper --non-interactive --quiet install curl >/dev/null 2>&1
    elif has pacman; then
      pacman -Sy --noconfirm curl >/dev/null 2>&1
    fi
    has curl || fail "could not install curl"
  fi
  mkdir -p /usr/local/sbin
  cat >/usr/local/sbin/eclipse-agent <<'EOF'
#!/bin/sh
case "${1:-}" in
  enroll)
    mkdir -p /var/lib/eclipse-agent && echo '{"matrix": true}' >/var/lib/eclipse-agent/enrollment.json
    echo "stand-in: enroll $*"
    exit 0
    ;;
  forget)
    echo "stand-in: forget"
    exit 0
    ;;
esac
exec /usr/sbin/eclipse-agent "$@"
EOF
  chmod 0755 /usr/local/sbin/eclipse-agent
}

: <<'NOTE'
/* pick_form uses the pinned one-line command when curl can pin a key,
   else the checked command (RHEL 7's curl 7.29, busybox wget). */
NOTE
pick_form() {
  FORM=checked
  if has curl && curl --pinnedpubkey 'sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' --version >/dev/null 2>&1; then
    FORM=base
  fi
  [ -n "${MATRIX_FORM:-}" ] && FORM=$MATRIX_FORM
  say "command form: $FORM"
}

unit_report() {
  has systemctl || {
    say "unit: no systemctl"
    return 0
  }
  say "unit: $(systemctl --version 2>/dev/null | head -n 1)"
  if [ -f /etc/systemd/system/eclipse-agent.service ]; then
    say "unit: /etc/systemd/system/eclipse-agent.service $(grep '^Variant=' /etc/systemd/system/eclipse-agent.service)"
  else
    say "unit: hardened (no copy in /etc/systemd/system)"
  fi
}

check_installed() {
  want=$1
  [ -x /usr/sbin/eclipse-agent ] || fail "no /usr/sbin/eclipse-agent after $2"
  out=$(/usr/sbin/eclipse-agent --version 2>&1) || fail "eclipse-agent --version failed: $out"
  say "eclipse-agent --version: $out"
  v=$(pkg_version)
  case "$v" in
    "$want"*) say "package version $v" ;;
    *) fail "package version '$v' after $2, want $want" ;;
  esac
  [ -f /var/lib/eclipse-agent/enrollment.json ] || fail "not enrolled after $2"
  [ -f /etc/eclipse-agent/agent.conf ] || fail "no agent.conf after $2"
}

check_removed() {
  [ ! -e /usr/sbin/eclipse-agent ] || fail "/usr/sbin/eclipse-agent left after remove"
  [ ! -e /etc/eclipse-agent ] || fail "/etc/eclipse-agent left after remove"
  [ ! -e /var/lib/eclipse-agent ] || fail "/var/lib/eclipse-agent left after remove"
  [ -z "$(pkg_version)" ] || fail "package still registered after remove"
  [ ! -e /usr/share/eclipse-agent ] || fail "/usr/share/eclipse-agent left after remove: $(find /usr/share/eclipse-agent | tr '
' ' ')"
}

: <<'NOTE'
/* install_upgrade_remove PORT FIRST [ARGS]: install from PORT (FIRST is
   the version it must give), upgrade from 9444, upgrade again (nothing
   to do), remove. */
NOTE
install_upgrade_remove() {
  port=$1
  first=$2
  shift 2
  run "$port" install --dry-run "$@" || fail "dry run"
  grep -q 'dry run: would install' "$LOG" || fail "dry run said nothing"
  [ -z "$(pkg_version)" ] || fail "dry run installed something"
  run "$port" install "$@" || fail "install"
  check_installed "$first" install
  unit_report
  echo '# matrix marker' >>/etc/eclipse-agent/agent.conf
  : <<'NOTE'
  /* The checked form ends in "rm -f", so its status is always 0: the
     refusal is read from the output. */
NOTE
  run "$port" install "$@" || true
  grep -q 'already installed and enrolled' "$LOG" || fail "a second install over an enrolled agent was not refused"
  run 9444 upgrade --dry-run || fail "upgrade dry run"
  grep -q "dry run: would upgrade agent" "$LOG" || fail "upgrade dry run said nothing"
  run 9444 upgrade || fail "upgrade"
  check_installed "$NEW" upgrade
  grep -q '^# matrix marker' /etc/eclipse-agent/agent.conf || fail "upgrade lost the edited agent.conf"
  unit_report
  run 9444 upgrade || fail "second upgrade"
  grep -q 'is up to date' "$LOG" || fail "second upgrade did not say up to date"
  run 9444 remove || fail "remove"
  check_removed
}

: <<'NOTE'
/* unit_case installs systemd if missing and asks its systemd-analyze about
   both units. Nothing runs: the container has no systemd as PID 1. */
NOTE
unit_case() {
  if ! has systemd-analyze; then
    say "installing systemd"
    if has apt-get; then
      apt-get update -qq >/dev/null 2>&1
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd >/dev/null 2>&1
    elif has dnf; then
      dnf install -y -q systemd >/dev/null 2>&1
    elif has yum; then
      yum install -y -q systemd >/dev/null 2>&1
    elif has zypper; then
      zypper --non-interactive --quiet install systemd >/dev/null 2>&1
    fi
  fi
  has systemd-analyze || fail "no systemd-analyze"
  say "unit: $(systemctl --version | head -n 1)"
  if systemd-analyze syscall-filter @system-service >/dev/null 2>&1; then
    say "unit: @system-service known ($(systemd-analyze syscall-filter @system-service | grep -c '^ '))"
  else
    say "unit: @system-service UNKNOWN"
  fi
  for u in eclipse-agent.service eclipse-agent-reduced.service; do
    mkdir -p /tmp/u
    sed 's|^ExecStart=.*|ExecStart=/bin/true|' "/units/$u" >/tmp/u/eclipse-agent.service
    say "unit: verify $u"
    systemd-analyze verify /tmp/u/eclipse-agent.service 2>&1 | grep -v 'Failed to .*bus\|Cannot add dependency\|ignoring: Read-only\|^$' | sed 's/^/    /' | head -n 40
  done
  /* The dead-man switch pair (D248): the timer must find its service. */
  for u in eclipse-agent-deadman.service eclipse-agent-deadman.timer; do
    sed 's|^ExecStart=.*|ExecStart=/bin/true|' "/units/$u" >"/tmp/u/$u"
  done
  say "unit: verify dead-man switch"
  systemd-analyze verify /tmp/u/eclipse-agent-deadman.service /tmp/u/eclipse-agent-deadman.timer 2>&1 | grep -v 'Failed to .*bus\|Cannot add dependency\|ignoring: Read-only\|^$' | sed 's/^/    /' | head -n 40
}

LOG=$(mktemp)
say "image $(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME"), $(uname -m), kind $KIND"
prepare
case "$KIND" in
  pkg)
    pick_form
    install_upgrade_remove 9443 "$OLD"
    ;;
  tar)
    pick_form
    install_upgrade_remove 9443 "$OLD" --package tar
    ;;
  legacy)
    pick_form
    install_upgrade_remove 9445 0.1
    ;;
  unit)
    unit_case
    ;;
  *) fail "unknown kind" ;;
esac
echo "MATRIX RESULT ok $KIND"

#!/bin/sh
: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Install and remove hooks of eclipse-agent, shared by every package
 * format (Phase 22b, D97). POSIX sh: dash, bash and busybox ash.
 *
 *   hooks.sh FORMAT PHASE [ARGS...]
 *
 * FORMAT is deb, rpm, apk, archlinux or tar. PHASE is the package
 * manager's script (postinst, prerm, postrm, postupgrade) and ARGS are the
 * arguments the
 * package manager passes to it; for tar, PHASE is install, upgrade, remove
 * or purge, as the install script (22c) calls it. packaging/package.sh
 * turns this file into each package's scripts by rewriting the last line
 * to name the format and phase. The tarball carries it unchanged as
 * /usr/share/eclipse-agent/hooks.sh.
 *
 * What runs:
 *   install/upgrade: create /var/lib/eclipse-agent and the script user,
 *     pick the systemd unit, reload systemd, restart the agent when it is
 *     enrolled and already running. A fresh install prints how to enroll.
 *   stop (removal only, not upgrades): stop and disable the agent, then
 *     drop its PostgreSQL replication slots (eclipse-agent db-cleanup).
 *   remove: delete the reduced unit copy, reload systemd.
 *   purge (deb purge, tar purge): also delete keys, state and config.
 *
 * A hook never fails the package transaction: each step that can fail is
 * best effort.
 */
HEADER

: <<'NOTE'
/* systemd before this version gets the reduced unit (see the unit file's
   Why= key). 239 is the first systemd that knows @system-service: the 22c
   install matrix found it missing in 219, 229, 232 and 237 (Ubuntu 18.04)
   and present in 239, 241, 245, 247 and 252. */
NOTE
ECLIPSE_REDUCED_BELOW=239
ECLIPSE_SHARE=/usr/share/eclipse-agent
ECLIPSE_OVERRIDE=/etc/systemd/system/eclipse-agent.service

eclipse_has_systemd() {
  [ -d /run/systemd/system ]
}

eclipse_has_openrc() {
  [ -x /sbin/openrc-run ] || [ -x /usr/sbin/openrc-run ] || [ -x /sbin/openrc ]
}

eclipse_systemd_version() {
  systemctl --version 2>/dev/null | awk 'NR==1 { print $2 + 0 }'
}

eclipse_override_is_ours() {
  [ -f "$ECLIPSE_OVERRIDE" ] && grep -q '^Variant=reduced' "$ECLIPSE_OVERRIDE"
}

: <<'NOTE'
/* The hardened unit lives in /usr/lib/systemd/system. Old systemd gets the
   reduced one copied over it in /etc/systemd/system; a newer systemd after
   an OS upgrade gets that copy removed again. A unit in /etc an admin wrote
   (no Variant=reduced) is never touched. */
NOTE
eclipse_pick_unit() {
  command -v systemctl >/dev/null 2>&1 || return 0
  [ -f "$ECLIPSE_SHARE/eclipse-agent-reduced.service" ] || return 0
  v=$(eclipse_systemd_version)
  case "$v" in
    '' | *[!0-9]*) return 0 ;;
  esac
  if [ "$v" -lt "$ECLIPSE_REDUCED_BELOW" ]; then
    if [ ! -e "$ECLIPSE_OVERRIDE" ] || eclipse_override_is_ours; then
      mkdir -p /etc/systemd/system 2>/dev/null || true
      cp "$ECLIPSE_SHARE/eclipse-agent-reduced.service" "$ECLIPSE_OVERRIDE.eclipse-new" 2>/dev/null &&
        chmod 0644 "$ECLIPSE_OVERRIDE.eclipse-new" &&
        mv -f "$ECLIPSE_OVERRIDE.eclipse-new" "$ECLIPSE_OVERRIDE" || true
      if command -v restorecon >/dev/null 2>&1; then
        restorecon "$ECLIPSE_OVERRIDE" >/dev/null 2>&1 || true
      fi
      echo "eclipse-agent: systemd $v is older than $ECLIPSE_REDUCED_BELOW, using the reduced unit ($ECLIPSE_OVERRIDE)"
    fi
  elif eclipse_override_is_ours; then
    rm -f "$ECLIPSE_OVERRIDE"
  fi
}

eclipse_nologin() {
  for s in /usr/sbin/nologin /sbin/nologin; do
    if [ -x "$s" ]; then
      echo "$s"
      return 0
    fi
  done
  echo /bin/false
}

: <<'NOTE'
/* eclipse_system_user NAME COMMENT: a system user with its own group and
   no login. useradd from shadow on Debian, RHEL and SUSE; busybox addgroup
   and adduser on Alpine. */
NOTE
eclipse_system_user() {
  id "$1" >/dev/null 2>&1 && return 0
  sh_=$(eclipse_nologin)
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --user-group --home-dir /nonexistent --no-create-home \
      --shell "$sh_" --comment "$2" "$1" >/dev/null 2>&1 || true
  elif command -v adduser >/dev/null 2>&1; then
    addgroup -S "$1" >/dev/null 2>&1 || true
    adduser -S -D -H -h /nonexistent -s "$sh_" -G "$1" -g "$2" "$1" >/dev/null 2>&1 || true
  fi
  id "$1" >/dev/null 2>&1
}

: <<'NOTE'
/* The users of the agent: eclipse-script for custom scripts (SCRIPTS.md),
   eclipse-net for the link (PLAN 14.23 D276), eclipse-bpf for the eBPF
   loader (14.23.2) and eclipse-collect for the collectors (14.23.3); the
   agent also makes the last three when it starts and they are missing. */
NOTE
eclipse_script_user() {
  eclipse_system_user eclipse-script "Eclipse custom scripts" ||
    echo "eclipse-agent: could not create the user eclipse-script; custom scripts need it (SCRIPTS.md)" >&2
  eclipse_system_user eclipse-net "Eclipse agent network side" ||
    echo "eclipse-agent: could not create the user eclipse-net; the agent tries again when it starts" >&2
  eclipse_system_user eclipse-bpf "Eclipse agent eBPF loader" ||
    echo "eclipse-agent: could not create the user eclipse-bpf; the agent tries again when it starts" >&2
  eclipse_system_user eclipse-collect "Eclipse agent collectors" ||
    echo "eclipse-agent: could not create the user eclipse-collect; the agent tries again when it starts" >&2
}

eclipse_restart_if_running() {
  [ -e /var/lib/eclipse-agent/agent.key ] || return 0
  if eclipse_has_systemd; then
    systemctl try-restart eclipse-agent.service >/dev/null 2>&1 || true
  elif eclipse_has_openrc && [ -x /etc/init.d/eclipse-agent ]; then
    /etc/init.d/eclipse-agent --ifstarted restart >/dev/null 2>&1 || true
  fi
}

eclipse_setup() {
  mode=$1
  install -d -m 0700 /var/lib/eclipse-agent /etc/eclipse-agent /etc/eclipse-agent/scripts.d 2>/dev/null ||
    mkdir -p /var/lib/eclipse-agent /etc/eclipse-agent/scripts.d
  chmod 0700 /var/lib/eclipse-agent /etc/eclipse-agent /etc/eclipse-agent/scripts.d 2>/dev/null || true
  [ -f /etc/eclipse-agent/agent.conf ] && chmod 0600 /etc/eclipse-agent/agent.conf
  eclipse_script_user
  eclipse_pick_unit
  if eclipse_has_systemd; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    : <<'NOTE'
/* The dead-man switch (D248). Harmless on a host with no freezes: each run
   reads an empty ledger and returns. OpenRC hosts get no switch. */
NOTE
    systemctl enable --now eclipse-agent-deadman.timer >/dev/null 2>&1 || true
  fi
  if [ "$mode" = upgrade ]; then
    eclipse_restart_if_running
  elif [ "$mode" = install ] && [ -z "${ECLIPSE_INSTALLER:-}" ]; then
    echo "eclipse-agent installed. Enroll it, then start it:"
    echo "  eclipse-agent enroll --server HOST:8443 --token TOKEN --ca-fingerprint SHA256:HEX"
    if eclipse_has_systemd; then
      echo "  systemctl enable --now eclipse-agent"
    elif eclipse_has_openrc || { [ -x /etc/init.d/eclipse-agent ] && ! command -v systemctl >/dev/null 2>&1; }; then
      echo "  rc-update add eclipse-agent default && rc-service eclipse-agent start"
    else
      echo "  systemctl enable --now eclipse-agent"
    fi
  fi
}

eclipse_stop() {
  if eclipse_has_systemd; then
    systemctl disable --now eclipse-agent.service >/dev/null 2>&1 || true
    : <<'NOTE'
/* Removal only: the switch goes with the agent. A freeze still in the
   ledger is not resumed by the package; say so rather than hide it (D248). */
NOTE
    if [ -s /var/lib/eclipse-agent/memforensics.json ] 2>/dev/null; then
      echo "eclipse-agent: memory-forensics freezes may still be in /var/lib/eclipse-agent/memforensics.json; check them with ps (state T) and resume with kill -CONT PID" >&2
    fi
    systemctl disable --now eclipse-agent-deadman.timer >/dev/null 2>&1 || true
  elif eclipse_has_openrc && [ -x /etc/init.d/eclipse-agent ]; then
    /etc/init.d/eclipse-agent --ifstarted stop >/dev/null 2>&1 || true
    rc-update del eclipse-agent >/dev/null 2>&1 || true
  fi
}

: <<'NOTE'
/* Removal only, never on upgrade (D180): with the agent stopped, drop its
   PostgreSQL replication slots with the account in agent.conf, so a
   removed agent leaves no slot keeping WAL on the database server. It
   runs from the pre-removal scripts while the binary is still there. A
   failure prints the SQL to run by hand and never fails the removal. The
   publication and the eclipse schema stay (db-cleanup --all, by hand). */
NOTE
eclipse_db_cleanup() {
  if [ -x /usr/sbin/eclipse-agent ] && [ -f /etc/eclipse-agent/agent.conf ]; then
    /usr/sbin/eclipse-agent db-cleanup --config /etc/eclipse-agent/agent.conf || true
  fi
}

eclipse_remove() {
  if eclipse_override_is_ours; then
    rm -f "$ECLIPSE_OVERRIDE"
  fi
  if eclipse_has_systemd; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
}

eclipse_purge() {
  rm -rf /var/lib/eclipse-agent /etc/eclipse-agent
}

: <<'NOTE'
/* Map each package manager's script and arguments onto the steps above.
   deb: postinst configure [OLD], prerm remove|upgrade, postrm
   remove|purge|upgrade. rpm: post 1 (install) or 2+ (upgrade), preun 0
   (removal) or 1+ (upgrade), postun 0 or 1+. apk: post-install,
   post-upgrade, pre-deinstall, post-deinstall (no deinstall scripts run on
   upgrade). archlinux (pacman): post_install, post_upgrade, pre_remove,
   post_remove; like apk, the remove scripts do not run on upgrade. */
NOTE
eclipse_hook() {
  fmt=$1
  phase=$2
  shift 2
  case "$fmt:$phase" in
    deb:postinst)
      if [ "$1" = configure ]; then
        if [ -z "$2" ]; then eclipse_setup install; else eclipse_setup upgrade; fi
      fi
      ;;
    deb:prerm)
      if [ "$1" = remove ]; then
        eclipse_stop
        eclipse_db_cleanup
      fi
      ;;
    deb:postrm)
      case "$1" in
        remove) eclipse_remove ;;
        purge)
          eclipse_remove
          eclipse_purge
          ;;
        *) eclipse_has_systemd && { systemctl daemon-reload >/dev/null 2>&1 || true; } ;;
      esac
      ;;
    rpm:postinst)
      if [ "${1:-1}" -le 1 ]; then eclipse_setup install; else eclipse_setup upgrade; fi
      ;;
    rpm:prerm)
      if [ "${1:-0}" -eq 0 ]; then
        eclipse_stop
        eclipse_db_cleanup
      fi
      ;;
    rpm:postrm)
      if [ "${1:-0}" -eq 0 ]; then
        eclipse_remove
      elif eclipse_has_systemd; then
        systemctl daemon-reload >/dev/null 2>&1 || true
      fi
      ;;
    apk:postinst) eclipse_setup install ;;
    apk:postupgrade) eclipse_setup upgrade ;;
    apk:prerm)
      eclipse_stop
      eclipse_db_cleanup
      ;;
    apk:postrm) eclipse_remove ;;
    archlinux:postinst) eclipse_setup install ;;
    archlinux:postupgrade) eclipse_setup upgrade ;;
    archlinux:prerm)
      eclipse_stop
      eclipse_db_cleanup
      ;;
    archlinux:postrm) eclipse_remove ;;
    tar:install) eclipse_setup install ;;
    tar:upgrade) eclipse_setup upgrade ;;
    tar:remove)
      eclipse_stop
      eclipse_db_cleanup
      eclipse_remove
      ;;
    tar:purge)
      eclipse_stop
      eclipse_db_cleanup
      eclipse_remove
      eclipse_purge
      ;;
    *)
      echo "usage: hooks.sh deb|rpm|apk|archlinux|tar PHASE [ARGS...]" >&2
      return 2
      ;;
  esac
  return 0
}

eclipse_hook "$@"

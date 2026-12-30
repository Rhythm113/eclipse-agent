#!/usr/bin/env bash
: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Writes a starting corpus for every fuzz target into OUT/<target>/.
 * Text samples are inline; /proc files and a small ELF binary are copied
 * from the machine it runs on (run it inside the CI container). The
 * first byte of most seeds is the parser selector of its target, see the
 * comment at the top of each fuzz_*.cpp.
 *
 * usage: fuzz/seed.sh OUT_DIR
 */
HEADER
set -euo pipefail

out=${1:?usage: seed.sh OUT_DIR}
here=$(cd "$(dirname "$0")" && pwd)

seed() {
  local target=$1 name=$2
  mkdir -p "$out/$target"
  cat >"$out/$target/$name"
}

sel() { printf "\\$(printf '%03o' "$1")"; }

copy_proc() {
  local selector=$1 file=$2 name=$3
  [ -r "$file" ] || return 0
  { sel "$selector"; head -c 16384 "$file"; } | seed fuzz_procfs "$name"
}

printf '\x00\x00\x00\x05\x00\x00\x11{}' | seed fuzz_frame helloack
printf '\x00\x00\x00\x0d\x00\x00\x2f{"seq":42}\x00\x00\x00\x03\x00\x02\x41' | seed fuzz_frame ack-data

for bin in /usr/bin/true /usr/bin/env; do
  [ -r "$bin" ] && head -c 65536 "$bin" | seed fuzz_elf "$(basename "$bin")"
done

seed fuzz_config agent.conf <"$here/../packaging/agent.conf"

{ sel 0; printf 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n5\r\nhello\r\n0\r\n\r\n'; } | seed fuzz_http response
{ sel 1; printf '4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\nTrailer: x\r\n\r\n'; } | seed fuzz_http chunked
{ sel 2; printf 'Status: 200 OK\r\nContent-Type: application/json\r\n\r\n{"pool":"www"}'; } | seed fuzz_http cgi
{ sel 3; printf 'http://[::1]:8080/server-status?auto'; } | seed fuzz_http url

crash() { { sel "$1"; printf '\x00\x00\x00\x00\x00\x00\x00\x00'; printf '%s' "$2"; } | seed fuzz_crash "$3"; }
crash 7 'vuln[4242]: segfault at 0 ip 000055d0c0de1234 sp 00007ffd1234 error 4 in vuln[55d0c0de0000+1000] likely on CPU 1 (core 0, socket 0)' segfault
crash 7 'traps: vuln[4242] general protection fault ip:55d0c0de1234 sp:7ffd1234 error:0 in vuln[55d0c0de0000+1000]' gpf
crash 7 'traps: vuln[4242] trap invalid opcode ip:55d0c0de1234 sp:7ffd1234 error:0 in vuln[55d0c0de0000+1000]' trap
crash 2 '*** stack smashing detected ***: terminated' smash
crash 2 'free(): double free detected in tcache 2' malloc
crash 7 '6,1234,5678901,-;BUG: KASAN: slab-out-of-bounds in foo+0x10/0x20' kmsg

logs() { { sel "$1"; printf '%s' "$2"; } | seed fuzz_logs "$3"; }
logs 0 'Nov 10 12:34:56 host sshd[123]: Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2' syslog
logs 0 '2026-11-10T12:34:56.123456+00:00 host sshd[123]: Accepted publickey for ops from 198.51.100.7 port 40000 ssh2: ED25519 SHA256:abc' rfc3339
logs 1 '203.0.113.9 - - [10/Nov/2026:12:34:56 +0000] "GET /index.php?id=1%27%20UNION%20SELECT HTTP/1.1" 200 512 "-" "sqlmap/1.7"' access
logs 1 'example.org:443 203.0.113.9 - bob [10/Nov/2026:12:34:56 +0000] "POST /upload.php HTTP/1.1" 201 0 "-" "curl/8"' vhost
logs 2 '2026/11/10 12:34:56 [error] 77#77: *1 open() "/var/www/x" failed (2: No such file or directory), client: 203.0.113.9, server: _, request: "GET /x HTTP/1.1"' nginx-error
logs 2 '[Tue Nov 10 12:34:56.123456 2026] [php:error] [pid 77] [client 203.0.113.9:4000] PHP Fatal error: x' apache-error
logs 3 'audit(1700000000.123:456): arch=c000003e syscall=313 success=yes exit=0 a0=3 comm="insmod" exe="/usr/bin/kmod" key="modules"' audit
logs 4 $'Start-Date: 2026-11-10  12:00:00\nCommandline: apt-get upgrade\nUpgrade: openssl:amd64 (3.0.13-0ubuntu3.4, 3.0.13-0ubuntu3.5), libssl3t64:amd64 (3.0.13-0ubuntu3.4, 3.0.13-0ubuntu3.5)\nEnd-Date: 2026-11-10  12:00:09\n\n' apt-history
logs 5 'Install: curl:amd64 (8.5.0-2ubuntu10.6), libcurl4t64:amd64 (8.5.0-2ubuntu10.6, automatic)' apt-packages
logs 5 $'Inst openssl [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])\nConf openssl (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])' apt-sim
logs 6 '<?php @eval(base64_decode($_POST["x"])); system($_GET["c"]); ?>' webshell
logs 6 $'session.gc_maxlifetime = 1440\n' php-ini
{ sel 7; head -c 768 /var/run/utmp 2>/dev/null || true; } | seed fuzz_logs utmp
logs 8 '{"MESSAGE":"Failed password for root from 203.0.113.9 port 4000 ssh2","SYSLOG_IDENTIFIER":"sshd","PRIORITY":"6","_PID":"77","__REALTIME_TIMESTAMP":"1700000000123456"}' journal-ssh
logs 8 '{"MESSAGE":[42,42,42,32,115,116,97,99,107,32,115,109,97,115,104,105,110,103,32,100,101,116,101,99,116,101,100],"PRIORITY":"2","_UID":"0","_TRANSPORT":"stdout","_SYSTEMD_UNIT":"x.service"}' journal-crash
logs 8 '{"MESSAGE":"disk almost full","PRIORITY":"3","SYSLOG_FACILITY":"3","SYSLOG_IDENTIFIER":"monitor","COREDUMP_SIGNAL":"11"}' journal-syslog
logs 8 'user-1000.journal' journal-name

copy_proc 0 /proc/stat stat
copy_proc 1 /proc/meminfo meminfo
copy_proc 1 /proc/loadavg loadavg
copy_proc 2 /etc/os-release os-release
copy_proc 2 /proc/cpuinfo cpuinfo
copy_proc 3 /proc/self/mounts mounts
copy_proc 4 /proc/diskstats diskstats
copy_proc 5 /proc/net/dev net-dev
copy_proc 6 /proc/net/tcp tcp
copy_proc 7 /proc/net/tcp6 tcp6
copy_proc 8 /proc/modules modules
copy_proc 9 /var/lib/dpkg/status dpkg-status
{ sel 8; printf 'nf_tables 372736 6 nft_chain_nat, Live 0xffffffffc0a00000\nevil 16384 0 - Live 0x0000000000000000 (OE)\n'; } | seed fuzz_procfs modules-inline
{ sel 10; printf 'bash\t(none):5.1.8-9.el9\tx86_64\ngpg-pubkey\t(none):fd431d51-4ae0493b\t(none)\n'; } | seed fuzz_procfs rpm-qa
{ sel 10; printf 'C:Q1abc=\nP:musl\nV:1.2.5-r0\nA:x86_64\n\nP:busybox\nV:1.36.1-r29\n'; } | seed fuzz_procfs apk-installed
{ sel 10; printf '%%NAME%%\nzlib\n\n%%VERSION%%\n1:1.3.1-2\n\n%%ARCH%%\nx86_64\n'; } | seed fuzz_procfs pacman-desc
{ sel 11; printf 'openssl-libs.x86_64   1:3.0.7-28.el9_4   baseos\nlong-name.noarch\n     2.1-3.el9   appstream\nObsoleting Packages\n'; } | seed fuzz_procfs dnf-check
{ sel 11; printf 'RLSA-2024:1234 Important/Sec. openssl-libs-1:3.0.7-28.el9_4.x86_64\n'; } | seed fuzz_procfs dnf-updateinfo
{ sel 12; printf 'S | Repository | Name | Current Version | Available Version | Arch\n--+-----+-----\nv | Update | curl | 8.6.0-4.6.1 | 8.6.0-4.9.1 | x86_64\n'; } | seed fuzz_procfs zypper
{ sel 12; printf 'Installed:   Available:\nbusybox-1.36.1-r29   < 1.36.1-r30\n'; } | seed fuzz_procfs apk-version
{ sel 13; printf 'linuxmint\n"ubuntu debian"'; } | seed fuzz_procfs family

{ sel 0; printf 'ServerVersion: Apache/2.4.58\nTotal Accesses: 10\nReqPerSec: .5\nBusyWorkers: 1\nIdleWorkers: 74\nScoreboard: _W__....\n'; } | seed fuzz_web_status apache
{ sel 1; printf '{"pool":"www","process manager":"dynamic","start time":1700000000,"accepted conn":12,"listen queue":0,"idle processes":1,"active processes":1,"total processes":2,"max children reached":0,"slow requests":0}'; } | seed fuzz_web_status fpm
{ sel 2; printf 'OK - Listed applications for virtual host [localhost]\n/:running:0:ROOT\n/manager:running:1:manager\n'; } | seed fuzz_web_status tomcat-list
{ sel 3; printf '<?xml version="1.0"?><status><jvm><memory free="1000" total="2000" max="4000"/></jvm><connector name="http-nio-8080"><threadInfo maxThreads="200" currentThreadCount="10" currentThreadsBusy="1"/></connector></status>'; } | seed fuzz_web_status tomcat-xml

{ sel 1; printf '{"devices":[{"name":"/dev/sda","type":"sat","protocol":"ATA"},{"name":"/dev/nvme0","type":"nvme"}]}'; } | seed fuzz_smart scan
{ sel 0; printf '{"device":{"name":"/dev/sda","protocol":"ATA"},"model_name":"X","serial_number":"S1","smart_status":{"passed":true},"temperature":{"current":35},"power_on_time":{"hours":1000},"ata_smart_attributes":{"table":[{"id":5,"name":"Reallocated_Sector_Ct","value":100,"worst":100,"thresh":10,"raw":{"value":0}},{"id":197,"name":"Current_Pending_Sector","raw":{"value":2}}]}}'; } | seed fuzz_smart ata
{ sel 0; printf '{"device":{"name":"/dev/nvme0","protocol":"NVMe"},"smart_status":{"passed":false},"nvme_smart_health_information_log":{"critical_warning":4,"percentage_used":101,"media_errors":3}}\0{"passed":true}'; } | seed fuzz_smart nvme

{ printf '\x02\x00'; printf '\x00\x01\x02{}'; } | seed fuzz_binlog json
{ printf '\x03\x00\x0a\x02'; printf '\x80\x00\x00\x01\x00\x00\x00\x0c'; } | seed fuzz_binlog decimal
{ printf '\x01\x01\x02\x03\x00\x00\x00\x0f\x20\x00\x00'; printf '\x01\x00\x00\x00\x00\x00\x00\x00\x02\x00\x02\xff\xfc\x07\x00\x00\x00\x03abc'; } | seed fuzz_binlog rows

{ sel 0; printf '\x00\x03t\x00\x00\x00\x03abcnu'; } | seed fuzz_pgoutput tuple
{ sel 1; printf '16/B374D848'; } | seed fuzz_pgoutput lsn
{ sel 2; printf '\x04\x00abcd\x08\x00c2FsdHNh'; printf 'v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='; } | seed fuzz_pgoutput scram

{ printf '\x00\x04\x00\x00'; printf "UPDATE users SET password = 'hunter2', note = \$\$x\$\$ WHERE id = 7 -- c"; } | seed fuzz_sql update
{ printf '\x00\x04\x04\x00app.*'; printf "GRANT ALL ON *.* TO 'x'@'%%' IDENTIFIED BY 'pw'"; } | seed fuzz_sql grant

payload() { { sel "$1"; printf '%s' "$2"; } | seed fuzz_payload "$3"; }
payload 0 '{"ok":true,"agent_id":"0123456789abcdef0123456789abcdef","cert_pem":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n","ca_pem":""}' enroll
payload 0 '{"ok":false,"error":"bad token"}' enroll-refused
payload 1 '{"heartbeat_sec":30,"metrics_sec":10,"inventory_sec":3600,"args":{"hash":"$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g","proof":"00"}}' command
payload 2 '$argon2id$v=19$m=262144,t=4,p=2$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g' hash
payload 3 '[2001:db8::1]:8443' endpoint
payload 3 'SHA256:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89' fingerprint
payload 4 'xterm-256color' term

script_seed() { { sel "$1"; printf '%b' "$2"; } | seed fuzz_scripts "$3"; }
script_seed 0 '{ /* nightly */ "interval_sec": 600, "timeout_sec": 20, "user": "root", "args": ["--all"], "description": "x" }' sidecar
script_seed 0 '{"interval_sec": 60, "timeout_sec": 90}' sidecar-bad
script_seed 1 '\x10{"event":"port.open","severity":6,"fields":{"port":22,"ok":true},"message":"m"}\nnot json\n{"metric":"queue_len","value":3.5}\r\n\n{"event":"done"}' output
script_seed 1 '\x01{"event":"a..b"}\n{"metric":"x"}\n{"event":"a","fields":{"x":{"y":1}}}\n' output-bad
script_seed 2 'disk_check.sh' name
script_seed 2 'probe.sh.dpkg-old' name-skipped

dnsq() { { sel "$1"; printf '%b' "$2"; } | seed fuzz_dns "$3"; }
dnsq 0 '\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07Example\x03com\x00\x00\x01\x00\x01' query-a
dnsq 0 '\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x01\x04mail\x07example\x03org\x00\x00\x1c\x00\x01\x00\x00\x29\x10\x00' query-aaaa-edns
dnsq 0 '\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01\xc0\x0c\x00\x01' response
dnsq 0 '\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\xc0\x0c\x00\x10\x00\x01' pointer
dnsq 2 'aabbcaabbcdddd' log
# Phase 27g: a file change record (type 8), names from the file up to the root.
{ sel 1; printf '\x08\0\0\0\x2a\0\0\0\x01\0\0\0\0\0\0\0'; head -c 32 /dev/zero
  printf '\x01\0\0\0\xed\x09\0\0\0\0\0\0\x04\0\0\0\x10\0\0\0\0\0\0\0job\0cron.d\0etc\0'; head -c 496 /dev/zero; } | seed fuzz_dns change

vector() { sed -n "/$1 =/{n;p;}" "$here/../tests/esc_vectors.hpp" | tr -dc '0-9a-f'; }
unhex() { printf '%b' "$(printf '%s' "$1" | sed 's/../\\x&/g')"; }
{ sel 0; printf '\x0b\x82\x03abc\x89\x01p\x88\x02\x03\xe8'; } | seed fuzz_ws frames
{ sel 0; printf '\x07\x02\x02ab\x80\x02cd\x3f\x82\x7e\x01\x00'; head -c 256 /dev/zero; } | seed fuzz_ws fragments
{ sel 1; printf '\x00'; unhex "$(vector kS2CRecord0)"; } | seed fuzz_ws record
{ sel 2; printf '\x18\x00dGhlIHNhbXBsZSBub25jZQ=='; printf 'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGOJ0+vK8nJEU=\r\nSec-WebSocket-Protocol: eclipse-esc.1\r\n\r\n'; } | seed fuzz_ws upgrade
{ sel 2; printf '\x00\x00wss://[2001:db8::1]:8444/soc/agent'; } | seed fuzz_ws url
{ sel 3; printf '0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc=' | base64 -d; printf '\xa5\x00'; unhex "$(vector kM2)"; printf 'ed25519:oJql9HpnWYAv+VX43C0qFKXJnSO+l/hkEn/5ODRVpPA'; } | seed fuzz_ws m2

mf() { { sel "$1"; printf '%s' "$2"; } | seed fuzz_memforensics "$3"; }
{ sel 0; printf '\x00\x00\x7f\x10\x00\x00\x00\x40'; printf '55d0c0000000-55d0c0020000 r-xp 00001000 08:01 1234 /usr/sbin/nginx\n7f1000000000-7f1000001000 rwxp 00000000 00:00 0 \n7f1000002000-7f1000003000 r-xp 00000000 00:01 77 /memfd:x (deleted)\n7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0 [stack]\n'; } | seed fuzz_memforensics maps
[ -r /proc/self/maps ] && { sel 0; printf '\x00\x00\x00\x00\x00\x40\x00\x00'; head -c 16384 /proc/self/maps; } | seed fuzz_memforensics maps-self
mf 1 '4242 (a) b) c) S 1 4242 4242 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 98765 0 0' stat
[ -r /proc/self/status ] && { sel 2; head -c 16384 /proc/self/status; } | seed fuzz_memforensics status-self
mf 3 'socket:[98765]' fd-socket
mf 3 '/tmp/x (deleted)' fd-deleted
{ sel 4; printf 'PATH=/usr/bin\0DB_PASSWORD=hunter2\0HOME=/root\0'; } | seed fuzz_memforensics environ
{ sel 6; head -c 64 /dev/zero | tr '\0' '\1'; } | seed fuzz_memforensics hit
{ sel 7; printf '\x02\x00\x00\x00\x01\x00\x00\x00'; head -c 48 /dev/zero; } | seed fuzz_memforensics tamper
mf 8 'audit(1700000000.123:4567): arch=c000003e syscall=59 success=yes exit=0 a0=55d0 a1=7ffd a2=0 ppid=100 pid=200 uid=33 euid=33 comm="sh" exe="/tmp/x" key="eclipse_memf"' audit-execve
mf 8 'audit(1.0:9): arch=c000003e syscall=42 success=no exit=-115 a0=3 pid=300 uid=33 euid=33 comm="php" exe="/usr/bin/php" key=(null)' audit-connect
mf 9 'audit(1.0:9): saddr=02001F90C0A800010000000000000000' sockaddr-v4
mf 9 'audit(1.0:9): saddr=0A00115C00000000200104F800000000000000000000000100000000' sockaddr-v6
{ sel 10; printf '\x08\x00/var/www../../tmp/./payload'; } | seed fuzz_memforensics paths

: <<'NOTE'
/* Regressions: inputs that crashed a fuzz target in Phase 8 (fixed since,
   see docs/HARDENING.md section 2), kept so every san run replays them. */
NOTE
regress() { printf '%s' "$3" | base64 -d | seed "$1" "$2"; }
regress fuzz_config regress-number-overflow \
  'ODg4MDAwMDBFMDAwMDAwMDAwMDE1MTYxNzMyOTkzMDI4NjkzMTA0LyoKICogRWNuaXBzZSAtIIaGhoaGhoaGhoaGhiAq'
ps() { { sel "$1"; printf "$2"; } | seed fuzz_privsep "$3"; }
ps 0 '\x00\x00\x00\x2a\x00\x00\x30{"id":"cmd-1","name":"edr.set","args":{}}' command-unsigned
ps 0 '\x00\x00\x00\x13\x00\x00\x90{"phase":"active"}\x00\x00\x00\x0c\x00\x01\x24{"id":"a"}' link-and-ack
ps 1 'eclipse/cmd/v1\x000123456789abcdef0123456789abcdef\x00cmd-1\x00edr.set\x00{"learning":true}\x001800000000\x001800000060' envelope
ps 2 'ZWNsaXBzZS9jbWQvdjEA' base64
ps 3 'e 7 2\n[{},{}]' batch-events
ps 3 'm -1 1\n[{"ts":1,"name":"cpu","value":2}]' batch-metrics
# PLAN 14.23.2: the ring buffer walk (size selector, consumer, producer, data).
rb() { printf "$1" | seed fuzz_ringbuf "$2"; }
rb '\x80\x00\x00\x00\x00\x00\x00\x00\x00\x20\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00alpha\x00\x00\x00\x03\x00\x00\x40\x00\x00\x00\x00abc\x00\x00\x00\x00\x00' two-records
rb '\x81\x00\x00\x00\x00\x00\x00\x00\x00\x40\x00\x00\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00' huge-length
rb '\x82\x00\x00\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x80\x00\x00\x00\x00busy' busy
# PLAN 14.23.2: requests to the bpf process.
br() { printf '%s' "$1" | seed fuzz_bpfreq "$2"; }
br '{"op":"hello","args":{"self_tgid":4242,"tracepoints":{"syscalls/sys_enter_dup2":711},"log_level":"info"}}' hello
br '{"op":"mf_config","args":{"mode":1,"combo":5,"web_uids":[33,996]}}' config
br '{"op":"mf_jit","args":{"inodes":[[1234567,2049]]}}' jit
br '{"op":"mf_socket_exempt","args":{"entries":[[1234567,2049,8080]]}}' exempt
br '{"op":"mf_egress","args":{"services":[{"cgid":77,"id":1,"accepted":true,"path":"/sys/fs/cgroup/system.slice/nginx.service"}],"allow":[{"cgid":77,"addr":"00000000000000000000ffff7f000001","prefix":128,"ports":[5432]}],"nets":[{"addr":"00000000000000000000ffff0a000000","prefix":104,"flags":1}]}}' egress
br '{"op":"edr_maint","args":{"tools":[[1234567,2049,1]],"seeds":[[4321,987654,3]]}}' maint
br '{"op":"mf_mark","args":{"pid":4321,"bits":128}}' mark
cr() { printf '%s' "$1" | seed fuzz_collectreq "$2"; }
cr '{"id":1,"op":"file_open","args":{"path":"/var/log/auth.log"}}' file-open
cr '{"id":2,"op":"file_list","args":{"path":"/var/lib/php/sessions","from":0}}' file-list
cr '{"id":3,"op":"file_stat","args":{"path":"/var/www/html/index.php","follow":false}}' file-stat
cr '{"id":4,"op":"proc_open","args":{"pid":4321,"start":987654,"what":"maps"}}' proc-open
cr '{"id":5,"op":"signal","args":{"pid":4321,"start":987654,"sig":19}}' signal
cr '{"id":6,"op":"run_start","args":{"argv":["/usr/bin/journalctl","--version"]}}' run-start
cr '{"id":7,"op":"db_connect","args":{"engine":"postgresql","database":"shop","replication":true}}' db-connect
cr '{"id":8,"op":"status_connect","args":{"kind":"http","host":"127.0.0.1","port":8080,"auth":true,"target":"/manager/text/list"}}' status
cr '{"id":9,"op":"audit_rules","args":{"set":"exit_rule","params":{"remove":false,"arch":3221225534,"syscalls":[59,322,231],"fields":[[9,2,4294967295]],"key":"eclipse_cmd"}}}' audit
cr '{"id":10,"op":"command_result","args":{"cid":"c-1","result":{"ok":true,"data":{"learning":false}}}}' result
printf '\x00{"version":1,"programs":{"/usr/sbin/php-fpm8.3":{"first":1700000000000,"items":["10.0.0.0/24:6379","2001:db8:1::/48:443"]}},"services":{"php8.3-fpm":{"first":0,"items":["sh","convert"]}}}' | seed fuzz_learned store
printf '\x01sh -c -- cp /bin/sh /tmp/dpkg; /tmp/dpkg -c '\''id; echo x'\''; rm -f /tmp/dpkg' | seed fuzz_learned command
printf '\x01sh -c echo $(whoami) `uname` && FOO=1 /usr/bin/convert a b || ping -c 1 x' | seed fuzz_learned command2
ra() { printf "$1" | seed fuzz_runargv "$2"; }
ra '/usr/bin/apt-get\0-s\0-q\0-o\0Debug::NoLocking=1\0-o\0Dir::Cache::pkgcache=\0-o\0Dir::Cache::srcpkgcache=\0dist-upgrade' apt
ra '/usr/bin/journalctl\0-f\0-q\0-o\0json\0--no-pager\0--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_PID\0--lines=0\0SYSLOG_IDENTIFIER=sshd\0SYSLOG_IDENTIFIER=sshd-session' journal-ssh
ra '/usr/sbin/smartctl\0-j\0-a\0-n\0standby\0-d\0sat\0/dev/sda' smart
ra '/usr/bin/zypper\0--non-interactive\0--no-refresh\0-q\0list-updates' zypper
regress fuzz_web_status regress-start-time-overflow \
  'AXsicG9vbCI6Ind3dyIsInByb2Nlc3MgbWFuYWdlciI6ImR5bmFtaWMiLCJzdGFydCB0aW1lIjoxNjk5OTkxMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExNzExMiwibGlzdGVuIHF1ZXVlZGxlIHByb3VlIjowLCJjZXNzZXMiOjEsImFjdGl2ZSBwcm9jZXNzZXMiOjEsInRvdGFsIHByb2Nlc3NlcyI6MiwibWF4IGNoaWxkcmVvdyByZXF1ZXN0cyI6MH0='
regress fuzz_binlog regress-bit-shift \
  'AQECAwgBQRA7AQECAwAAAA8iAmFAYwACAwcAIgICe2M='
regress fuzz_smart regress-attribute-id \
  'AHsiZGV2aWNlIjp7Im5hbWUiOiIvZGV2L3NkYSIsInByb3RvY29sIjoiQVRBIn0sIm1vZGVsX25hciI6IlMxIiwic21hcnRfc3RhdHVzIjp7InBhc3NlZCI6dHJ1ZX0sInRlbXBlcmF0dXJlIjp7ImN1cnJlbnQiOjM1fSwicG93ZXJfb25fdGltZSI6eyJob3VycyI6MTAwMH0sImF0YV9zbWFydF9hdHRyaWJ1dGVzIjp7InRhYmxlIjpbeyJpZCI6NTU1NTU1NTU1NTU1NSwibmFtZSI6IlJlYWxsb2NhdGVkX1NlY3Rvcl9DdCIsInZhbHVlIjoxMDAsIndvcnN0IjoxMDAsInRocmVzaCI6MTAsInJhdyI6eyJ2YWx1ZSI6MH19LHsiaWQiOjgyNywibmFtZSI6IkN1cnJFbnRfUEVuZGluZ19TZWN0b3IiLCJyYXciOnsidmFsdWUiOjJ9fV19fQ=='

echo "corpus written to $out"

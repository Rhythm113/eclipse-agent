<!--
  Eclipse - Security Operations Center
  Author: Rhythm113
-->

# Collectors

This is the full reference for what the agent collects. For each collector it
lists the source, the config keys with defaults and ranges, the events with
their severities and fields, the metrics, the inventory section, saved state
and any server commands. Everything here was checked against the source in
`agent/src/collectors/`. For how all of this goes over the wire, see
[PROTOCOL.md](PROTOCOL.md).

Severities run from 0 to 15; the agent clamps anything outside that. The
server decides which ones raise alerts.

## How collectors run

### Lanes

The collectors run on a small set of threads called lanes. Each lane's Hub
runs its collectors one at a time, so a slow collector only delays others on
the same lane.

| Lane | Collectors |
|---|---|
| Fast | `journal` (the shared journal reader), `disk`, `kernel_modules`, `ssh`, `network`, `crashes`, `syslog`, `web-log` |
| Slow | `smart`, `updates`, `memsec`, `packages` |
| Web | `web-status` |
| Db | `mysql`, `postgresql:<db>` |
| Edr | `edr`, `commands` |
| Memf | `memforensics` |
| Scripts | `scripts` |

The system metrics and the host inventory run on the collect process's own
thread instead.

A lane sleeps until its next tick or until one of its sources becomes
readable; stopping the agent wakes it at once (Phase 26b; it used to wake
every 500 ms). Periodic collectors marked "stretch" in the summary run at
a longer interval under the host profile (`minimal`: three times as long)
and twice as long again at load level 2 and above (Phase 26d). Detections
never stretch.

### The collect process

Every collector runs in one process, `eclipse-agent child collect`, as the
user `eclipse-collect` with no capabilities, no-new-privs, a seccomp list
without `execve`, `ptrace`, `connect` or `bind`, and Landlock that lets it
write only its own folder, `<state_dir>/collect` (PLAN 14.23.3). It keeps
the host's view of processes, mounts and sockets, so the collectors read
`/proc`, `/sys` and netlink as before. What an ordinary user cannot do is
asked of the root broker, which checks each request:

| Need | Collectors | Through the broker |
|---|---|---|
| A root-only log, a web root, a PHP session folder, `/dev/kmsg` | ssh, syslog, web-log, web-status, crashes, memsec | `file_open`, `file_list`, `file_stat`, only for paths on the allowlist built from `agent.conf` |
| Another user's `/proc/PID/exe`, `cwd`, `fd`, `maps`, `mem`, `environ` | edr, commands, memsec, memforensics | `proc_link`, `proc_fds`, `proc_open` with the process's start time, rate limited |
| The systemd journal | journal | not the broker: collect reads the files with the group `systemd-journal` the broker starts it with |
| An external program | journal (journalctl, only where libsystemd is missing), updates, packages (rpm), smart | `run_start` with an argv from a fixed table |
| A custom script | scripts | the broker checks `scripts.d` and starts the script as before; collect reads its output |
| Audit rules and the audit feed | kernel_modules, commands, memforensics (tier C) | the three rule sets only; a bound read socket |
| A database login | mysql, postgresql | the broker reads the password file and logs in; collect gets the socket |
| A status page | web-status | a connected socket; for Tomcat the broker writes the request with the password |
| Stop or resume a process | memforensics | `signal` (SIGSTOP and SIGCONT only, not the agent's own processes) |

When the broker's rate limit refuses a `/proc` lookup, an EDR `exec` event
carries `proc_info: "limited"` and the path the kernel event had.

### Timing and failures

- A collector's first tick runs at start plus its first delay. Each later
  tick is scheduled at the end of the previous one plus its interval.
- A collector that has a file descriptor (a log, a netlink socket, a pipe)
  is also run as soon as that descriptor is readable.
- A lane waits at most 500 ms between checks.
- A tick that throws is retried after its interval or 30 s, whichever is
  longer. A warning is logged on the first failure and every 20th after, and
  an info line when it recovers.

### Sink limits and load shedding

Every collector writes into one shared Sink that the collect process sends
from, straight to the network process.

- It holds at most 50000 samples and 10000 events. 2000 of the event slots are
  kept for events of severity 6 or more.
- An event's `fields` over 16384 bytes is replaced with `{"truncated":true}`.
  `raw` is cut to 8192 bytes.
- The load level (0-3) rises when the agent falls behind. Samples are then
  thinned: every 2nd at level 1, every 4th at level 2, one per series a minute
  at level 3. Events below the minimum severity for the level are dropped:
  0, 3, 6 and 8 for levels 0 to 3.
- Events that have a budget of their own (file and persistence deviations,
  commands with `tamper`, elevations) are never dropped for the load, and
  have 500 event slots more.
- An inventory section that changes is sent again at most every 30 s.

### Config and state

- Settings live in `agent.conf` under `collectors.<name>.<key>`. A few
  collectors have their own top-level section (`web`, `databases`, `edr`,
  `memforensics`). A wrong type or a value out of range stops the config from
  loading, with a message that names the key.
- A list holds at most 64 strings of up to 256 characters, unless a
  collector says otherwise.
- Collectors that resume after a restart keep their place in
  `<state_dir>/collect/collector-state.json` (before PLAN 14.23.3:
  `<state_dir>/collector-state.json`, copied over once). `state_dir` defaults
  to `/var/lib/eclipse-agent`. Each collector below names the keys it uses.

## Summary

| Collector | Lane | Interval | First delay | Turned on by | Event types |
|---|---|---|---|---|---|
| system metrics | session | server `metrics_sec` (10 s) | at start | always | none |
| `disk` | Fast | 30 s, stretch | 0 | `enabled` (on) | none |
| `network` | Fast | 5 s, stretch | 0 | `enabled` (on) | `net.spike.*` |
| `smart` | Slow | 3600 s, stretch | 15 s | `enabled` (on) | `disk.smart.*` |
| `kernel_modules` | Fast | 10 s, stretch; audit as it arrives | 0 | `enabled` (on) | `kernel.*` |
| `packages` | Slow | 60 s, stretch | 3 s | `enabled` (on) | none |
| `updates` | Slow | 60 s, stretch | 5 s | `enabled` (on) | `package.*`, `updates.*` |
| `memsec` | Slow | 300 s, stretch | 15 s | `enabled` (on) | `memsec.*` |
| `journal` | Fast | as it arrives; 2 s tick | 0 | `ssh`, `crashes` or `syslog` on the journal | none |
| `crashes` | Fast | as it arrives | 0 | `enabled` (on) | `crash.*` |
| `ssh` | Fast | 5 s (1 s for auth.log), log as it arrives | 0 | `enabled` (on) | `ssh.*` |
| `syslog` | Fast | 5 s (1 s for a file), log as it arrives | 0 | always added; `enabled` (on) at run time | `syslog.*` |
| `web-log` | Fast | 1 s | 0 | top-level `mode` not `none` | `web.attack`, `web.error`, `web.spike.*`, `web.5xx.burst`, `web.scan`, `web.auth.burst` |
| `web-status` | Web | 30 s, stretch | 5 s | top-level `mode` not `none` | `web.fpm.*`, `web.tomcat.app.*`, `web.file.*`, `web.baseline.created` |
| `mysql` | Db | 1 s | 2 s | `databases.mysql.enabled` (off) | `db.*` |
| `postgresql:<db>` | Db | 1 s | 2.5 s | each name in `databases.postgresql.databases` (off) | `db.*` |
| `edr` | Edr | 5 s, ring buffer as it arrives | 2 s | `collectors.edr.enabled` (on) | `edr.*` |
| DNS (in `edr`) | Edr | with `edr` | | `collectors.dns.enabled` (off), then `dns.set` | `dns.*` |
| `commands` | Edr | 2 s, audit as it arrives | 1 s | `collectors.commands.enabled` (on) | `cmd.*`, `session.*` |
| `memforensics` | Memf | 1 s, probes as they arrive | 1.5 s | `memforensics.mode` not `off` (shadow) | `rce.*`, `memf.*`, `agent.tamper` |
| `scripts` | Scripts | 100 ms to 1 s; each script its own `interval_sec` | 2 s | `collectors.scripts.enabled` (on) | `script.*` |

## System metrics and host inventory

CPU, memory and load, and the host description the server shows on the Hosts page.

- **Files:** `system.hpp`, `system.cpp`, `distro.hpp`, `distro.cpp`.
- **Thread:** the session thread, not the Hub. It starts at once, and samples taken before the connection is up are queued.
- **Timing:** set by the server in its HelloAck. There is no agent.conf key.

| Interval | Default | Allowed |
|---|---|---|
| `metrics_sec` | 10 s | 1-3600 s |
| `inventory_sec` | 3600 s | 60-86400 s |
| `heartbeat_sec` | 30 s | 5-300 s |

**Metrics**

- `cpu.usage_pct`, `cpu.iowait_pct` from `/proc/stat`. They start on the second sample.
- `mem.used_pct`, `mem.used_bytes`, `mem.available_bytes`, `swap.used_pct` from `/proc/meminfo`. Used memory is total minus available.
- `load.1`, `load.5`, `load.15` from `/proc/loadavg`.
- `uptime.sec` from `/proc/uptime`.

**Host object**

- `hostname`, `agent_version`, `mode`.
- From os-release: `os_name`, `os_version`, `os_id`, `os_codename`, `os_version_id`, `os_like`.
- From the distro helper:
  - `os_family`: `debian`, `rhel`, `fedora`, `amazon`, `suse`, `alpine`, `arch` or `other`, from the os-release ID and ID_LIKE.
  - `pkg_db`: `dpkg`, `rpm`, `apk` or `pacman`.
  - `libc`: `musl` or `glibc <version>`.
  - `init`: `systemd`, `openrc` or `none`.
- `kernel`, `arch`, `cpu_model`, `cpu_cores`, `mem_total_bytes`, `swap_total_bytes`, `boot_time`.
- `ips`: addresses of up interfaces, without loopback or IPv6 link-local, at most 32.
- Every collector's inventory section, and `emergency_ssh`.

The inventory is sent when the session becomes active, every `inventory_sec`, and when a section changes (at most every 30 s). The package list is sent once per connection and again only when it changes. If the inventory is too big, the package list is left out first, then everything but the host object.

## disk

Filesystem use and disk I/O.

- **Files:** `disk.hpp`, `disk.cpp`. **Lane:** Fast. **Timing:** `interval_sec`, no first delay.

| Key | Default | Range |
|---|---|---|
| `enabled` | true | |
| `interval_sec` | 30 | 5-3600 |
| `ignore_mounts` | `/snap/`, `/var/lib/docker/`, `/var/lib/containers/`, `/run/` | path prefixes |

- **Filesystems:** from `/proc/self/mounts`, keeping ext2/3/4, xfs, btrfs, zfs, f2fs, jfs, reiserfs, vfat, exfat, ntfs, ntfs3, nilfs2 and bcachefs. One mount per device (the shortest path). Use comes from `statvfs`. `/` is named `root` in metric names.
- **Devices:** `/sys/block`, without loop, ram, zram, sr, fd, nbd and md- devices. I/O rates come from `/proc/diskstats` and start on the second tick.

**Metrics**

- `fs.<mount>.used_pct`, `fs.<mount>.inodes_used_pct`, `fs.max_used_pct`.
- `disk.<device>.read_bps`, `disk.<device>.write_bps`, `disk.<device>.util_pct` (not for `dm-*`).
- `disk.read_bps`, `disk.write_bps`: totals without dm and md devices.

**Inventory `storage`**

- `filesystems`: `[{mount, device, fstype, slug, size_bytes, used_bytes, avail_bytes, used_pct, readonly, inodes_used_pct}]`.
- `devices`: `[{name, slug, size_bytes, rotational, model}]`.

**Events:** none. Disk-full alerts are made by the server from the metrics.

## network

Interface traffic, TCP connection counts and traffic spikes.

- **Files:** `net.hpp`, `net.cpp`. **Lane:** Fast. **Timing:** `interval_sec`, no first delay.

| Key | Default | Range | Meaning |
|---|---|---|---|
| `enabled` | true | | |
| `interval_sec` | 5 | 1-300 | |
| `ignore_interfaces` | `lo`, `veth*` | globs | |
| `z` | 4.0 | 2-50 | standard deviations above the baseline |
| `consecutive` | 3 | 1-100 | samples over the line to start or end a spike |
| `warmup` | 60 | 5-100000 | samples before z-score spikes are reported |
| `min_bps` | 1000000 | | bytes a second below which no spike is reported |
| `min_pps` | 2000 | | packets a second, same rule |
| `min_syn_recv` | 100 | | half-open connections, same rule |
| `max_bps`, `max_pps`, `max_syn_recv` | 0 (off) | | a hard ceiling that always starts a spike |

- **Sources:** interface counters from `/proc/net/dev`. TCP state counts from netlink sock_diag; if that fails once, `/proc/net/tcp` and `tcp6` from then on.
- **Spike detection:** a moving average and variance per series. Series: half-open connections host-wide, and `rx_bps`, `tx_bps`, `rx_pps`, `tx_pps` per interface. A sample counts as a spike when it is at or over the ceiling, or (after warm-up) at least `z` deviations above the baseline and at or over the floor.

**Metrics**

- `tcp.established`, `tcp.syn_recv`, `tcp.time_wait`, `tcp.listen`.
- `net.<iface>.rx_bps`, `.tx_bps`, `.rx_pps`, `.tx_pps`, `.drops_ps`.
- `net.rx_bps`, `net.tx_bps`: totals.

**Events** (category `network`)

| Type | Severity | Fields |
|---|---|---|
| `net.spike.start` | 10 when a ceiling was crossed, else 8 | `iface`, `metric`, `value`, `mean`, `stddev`, `z`, `reason` (`ceiling` or `zscore`), `top_sources` (top 5 peers) |
| `net.spike.end` | 3 | `iface`, `metric`, `peak`, `duration_sec` |

**Inventory `network`:** `interfaces` (`name`, `slug`, `mac`, `state`, `mtu`), `spike` settings, `active_spikes`, `tcp_source` (`sock_diag` or `proc`).

## smart

Disk health from SMART.

- **Files:** `smart.hpp`, `smart.cpp`. **Lane:** Slow. **Timing:** `interval_sec`, first run after 15 s.

| Key | Default | Range |
|---|---|---|
| `enabled` | true | |
| `interval_sec` | 3600 | 300-86400 |

- **Needs** `/usr/sbin/smartctl` (package smartmontools) and root. Without it the section says `smartctl not installed`.
- Runs `smartctl --scan -j` (up to 32 devices), then `smartctl -j -a -n standby` on each. A disk in standby is not woken; its last values are kept.
- Reads health, temperature, power-on hours, ATA attributes 5 (reallocated), 197 (pending), 198 (offline uncorrectable) and 177/231/233 (wear), NVMe critical warning, media errors, percentage used and spare, and the SCSI grown defect list.

**Events** (category `disk`; fields `device`, `model`, `serial`)

| Type | Severity | When | Extra fields |
|---|---|---|---|
| `disk.smart.failed` | 12 | health became failed | `reason` |
| `disk.smart.degraded` | 8 | reallocated, pending, offline uncorrectable, media errors or critical warning went up | `attribute`, `previous`, `value` |
| `disk.smart.wear` | 7 | wear crossed 80, 90 or 100 % | `wear_pct` |

**Metrics:** `smart.<device>.healthy`, `.temp_c`, `.reallocated`, `.pending`, `.wear_pct`.

**Inventory `smart`:** `available`, `checked_at`, `error`, and `devices` with name, type, protocol, model, serial, firmware, capacity, health, standby and the counters above.

**State:** `smart` (last values per serial number).

## kernel_modules

Kernel module loads and unloads, and kernel taint.

- **Files:** `modules.hpp`, `modules.cpp`, `audit.hpp`, `audit.cpp`. **Lane:** Fast.
- **Timing:** audit records are handled as they arrive. Every `interval_sec` the module list in `/proc/modules` is compared with the last one.

| Key | Default | Range |
|---|---|---|
| `enabled` | true | |
| `interval_sec` | 10 | 2-600 |
| `audit` | true | |

- **Audit:** with root, the agent adds audit rules keyed `eclipse_mod` for `init_module`, `finit_module` and `delete_module` (native and 32-bit syscall numbers) and reads the audit multicast group. **If kernel audit is off, the agent turns it on.** Rules are re-added every 5 min and are left in place on stop. When audit rules are locked, it relies on the rules already there.
- `/proc/modules` catches what audit missed. A module that audit reported in the last 30 s is not reported again. The first tick after start sets the baseline only.

**Events** (category `kernel`)

| Type | Severity | Fields |
|---|---|---|
| `kernel.module.load` | 7 | `module`, `source` and, from audit, `pid`, `ppid`, `uid`, `auid`, `comm`, `exe`, `syscall`; from `/proc`, `size` |
| `kernel.module.load_failed` | 9 | as above, plus `exit` |
| `kernel.module.unload` | 6 | as above |
| `kernel.taint` | 9 | `value`, `previous`, `flags`, `new_flags` |

`kernel.taint` fires when new bits appear in `/proc/sys/kernel/tainted`; the first run only records the value.

**Metrics:** `kernel.modules`, `kernel.tainted`.

**Inventory `kernel_modules`:** `count`, `tainted`, `taint_flags`, `audit` (status), `modules` (`name`, `size`, `instances`, `used_by`, `state`, `flags`).

**State:** `kernel_taint`.

## packages

The installed package list, which the server matches against vulnerability data.

- **Files:** `packages.hpp`, `packages.cpp`. **Lane:** Slow. **Timing:** `interval_sec`, first run after 3 s.

| Key | Default | Range |
|---|---|---|
| `enabled` | true | |
| `interval_sec` | 60 | 10-86400 |

- **Sources:** dpkg `/var/lib/dpkg/status`; rpm by `rpm -qa`; apk `/lib/apk/db/installed`; pacman `/var/lib/pacman/local`. The format comes from the host's package database.
- The database is read again only when its files change, and the list is sent only when its SHA-256 digest changes.
- At most 20000 packages are read and 8000 sent; `truncated` is set past 8000.

**Metric:** `packages.installed`, when the list changes.

**Inventory `packages`:** `format`, `digest`, `count`, `truncated`, `updated_at`, `list` (`[name, version, arch]`).

**Events:** none.

## updates

Pending updates, security updates, reboot-required, and the package change history.

- **Files:** `updates.hpp`, `updates.cpp`. **Lane:** Slow. **Timing:** every 60 s, first run after 5 s.

| Key | Default | Range | Meaning |
|---|---|---|---|
| `enabled` | true | | |
| `interval_sec` | 3600 | 300-86400 | the longest time before pending updates are checked again |

- **Package manager:** the first found of apt-get, dnf, yum, zypper and apk.
- **Pending updates** are checked on the first run, when the package database or metadata changes, and at least every `interval_sec`. The agent never refreshes metadata itself.
  - apt: `apt-get -s dist-upgrade` (a simulation, without locking). Updates from a `-security` pocket count as security updates.
  - dnf and yum: `check-update` from cache, `updateinfo list --security`, and `needs-restarting -r`.
  - zypper: `list-updates` and `list-patches --category security`, without refresh.
  - apk: `apk version -l <`; security is unknown.
- **Reboot required:** `/var/run/reboot-required`, `/run/reboot-required`, `/run/reboot-needed`, or `needs-restarting`.
- **History:** `/var/log/apt/history.log`. The first run reads the past without sending events.

**Events** (category `package`)

| Type | Severity | Fields |
|---|---|---|
| `package.install`, `package.reinstall` | 3 | `packages` (up to 100 `{name, from, to}`), `count`, `commandline`, `requested_by`, `start`, `end` |
| `package.upgrade` | 2 | same |
| `package.remove`, `package.purge` | 5 | same |
| `package.downgrade` | 6 | same |
| `updates.reboot_required` | 4 | `packages`; only when it turns true |

**Metrics:** `updates.pending`, `updates.security` (when known), `updates.reboot_required`.

**Inventory `updates`:** `manager`, `checked_at`, `last_apt_update`, `last_change`, `pending`, `security`, `security_known`, `packages` (up to 200), `reboot_required`, `reboot_packages`, `error`.

**State:** `apt_history`, `reboot_required`.

The host action `pkg.update` installs updates; the next check picks up the change.

## memsec

Memory-protection posture of the kernel and of every running program.

- **Files:** `memsec.hpp`, `memsec.cpp`, `elfcheck.hpp`, `elfcheck.cpp`. **Lane:** Slow. **Timing:** `interval_sec`, first run after 15 s.
- **Phase 26b:** a process keeps what a scan learned of it (its executable and the listening sockets it holds) while its start time and name are the same and its executable's path still names the same file; the next scan asks the broker only about new processes, or again about all of them when the host's set of listening sockets changed.

| Key | Default | Range | Meaning |
|---|---|---|---|
| `enabled` | true | | |
| `interval_sec` | 300 | 30-86400 | |
| `max_binaries` | 300 | 10-5000 | programs listed in the inventory; all are checked |

**Kernel checks**

| Check | Wanted | Severity when weak |
|---|---|---|
| `kernel.randomize_va_space` | 2 | 6 for 1, 9 for 0 |
| `kernel.kptr_restrict` | >= 1 | 4 |
| `kernel.dmesg_restrict` | >= 1 | 3 |
| `kernel.unprivileged_bpf_disabled` | >= 1 | 5 |
| `kernel.yama.ptrace_scope` | >= 1 | 4 |
| `kernel.perf_event_paranoid` | >= 2 | 3 |
| `vm.mmap_min_addr` | >= 4096 | 6 |
| `fs.protected_symlinks`, `fs.protected_hardlinks` | >= 1 | 4 |
| `fs.suid_dumpable` | 0 or 2 | 5 |
| `boot.kaslr` (`nokaslr`) | not set | 6 |
| `boot.mitigations` (`mitigations=off`) | not set | 6 |
| `boot.pti` (`nopti`, `pti=off`) | not set | 5 |
| `boot.noexec` (`noexec=off`, `noexec32=off`) | not set | 8 |
| `cpu.nx` | present | 8, or 10 when turned off at boot |
| `cpu.smep`, `cpu.smap` | present | 3, or 5 when turned off at boot |
| `cpu.vuln.<name>` | not `Vulnerable` | 5 |

**Program checks**

- Every running executable is read through `/proc/<pid>/exe` with pread only; nothing is mapped or run. Results are cached per file.
- Weaknesses: `execstack` or `no-nx`, `rwx-segment`, `no-canary`, `no-pie`, `no-relro` or `partial-relro`, `no-fortify`, and an unsafe `rpath` or `runpath` (empty, relative, or outside the system library folders; `$ORIGIN` is fine).
- Listening sockets come from `/proc/net/{tcp,tcp6,udp,udp6}`. `exposed` means bound to a non-loopback address.
- Without root, other users' programs cannot be read and are left out.

**Events** (category `memsec`)

| Type | Severity | When | Fields |
|---|---|---|---|
| `memsec.kernel.weak` | from the table above | a check is weak, including on the first scan | `setting`, `value`, `expected`, `note` |
| `memsec.kernel.fixed` | 2 | a weak check is now fine | `setting`, `value`, `was` |
| `memsec.binary.weak` | 7-9 for an executable stack, no NX or an RWX segment (+1 listening, +1 listening as root); 5, or 6 as root, for a listening program without PIE, canary or RELRO | once per file version | `path`, `comm`, `pids`, `uid`, `listen`, `listening`, `exposed`, `weaknesses`, `pie`, `relro`, `nx`, `execstack`, `rwx`, `fortify`, `canary` |

**Metrics:** `memsec.kernel_weak`, `memsec.weak_binaries`, `memsec.weak_listening`.

**Inventory `memsec`:** `scanned_at`, `kernel` (each check with `value`, `want`, `ok`), `kernel_weak`, `binaries` (listening first), `summary`.

**State:** `memsec_kernel`, `memsec_reported` (up to 2000 files).

## journal

One reader of the systemd journal for ssh, crashes and syslog (Phase 26a, D348). Before Phase 26 each of them ran its own `journalctl -f` child.

- **Files:** `journal.hpp`, `journal.cpp`. **Lane:** Fast, ahead of the three collectors.
- **Reading:** libsystemd's sd-journal, loaded with `dlopen("libsystemd.so.0")` before the collect sandbox goes up (the universal binary does not link it). The broker starts collect with the supplementary group `systemd-journal`, whose members may read the journal files.
- **Two modes:** to catch up from the saved cursor it opens every journal file (`sd_journal_open`, local only); at their end it follows only the files journald writes to now, `system.journal` and `user-UID.journal` in `/var/log/journal/*/` and `/run/log/journal/*/` (`sd_journal_open_files`), watched by its own inotify (journald touches a file after each write). A rotation, a removed file or a new user journal in those folders starts another catch-up. So the archived files are not kept mapped. While catching up it reopens every hour.
- **Fallback:** where libsystemd cannot be loaded or no file can be read, one `journalctl -f -q -o json --no-pager` with the union of the fields below and the cursor, started by the broker (run table).
- **Fields read:** `MESSAGE`, `PRIORITY`, `SYSLOG_FACILITY`, `SYSLOG_IDENTIFIER`, `_PID`, `_UID`, `_COMM`, `_EXE`, `_SYSTEMD_UNIT`, `_TRANSPORT`, `COREDUMP_PID`, `COREDUMP_UID`, `COREDUMP_SIGNAL`, `COREDUMP_SIGNAL_NAME`, `COREDUMP_EXE`, `COREDUMP_COMM`, `COREDUMP_UNIT`, and the entry's time. The first three are read first; an entry no collector's pre-filter wants is skipped before the rest is read.
- **Pre-filters:** ssh takes `SYSLOG_IDENTIFIER` `sshd` or `sshd-session`; crashes takes a `MESSAGE` with one of the crash words (the old `--grep` list, case sensitive); syslog takes a `PRIORITY` at or above `min_priority`.
- **Batches:** at most 2000 entries a wakeup; a longer catch-up continues 20 ms later, so the fast lane is not held.

**State:** `journal_cursor` (one for all three). At the first start after an upgrade it is seeded from the old `syslog_journal_cursor`, `crash_journal_cursor` or `ssh_journal_cursor`.

## crashes

Program crashes, memory-corruption aborts and kernel faults.

- **Files:** `crash.hpp`, `crash.cpp`. **Lane:** Fast.
- **Timing:** messages are handled as soon as they arrive. The 5 s tick picks the source and reports suppressed events.

| Key | Default | Values |
|---|---|---|
| `enabled` | true | |
| `source` | `auto` | `auto`, `journal` or `kmsg` |

- **journal:** through the shared journal reader (see journal), pre-filtered on the crash words. Resumes after the saved cursor.
- **kmsg:** `/dev/kmsg`, replaying from the saved sequence number on the same boot.
- `auto` prefers the journal. With neither, it checks again every 60 s. A dead /dev/kmsg reader restarts with a 5 s backoff doubling to 60 s.

**Who is trusted**

- Kernel patterns are accepted only from the kernel transport.
- Coredump, apport and systemd patterns are accepted only from root; from anyone else they are dropped.
- glibc abort messages are accepted from any sender. When the sender is not root or a system service, severity is lowered to 5 and the event gets `sender: unverified`, because any user can write those words to the log.

**Events** (category `crash`; every event has `source`)

| Type | Severity | Fields |
|---|---|---|
| `crash.process.segfault` | 6 | `process`, `pid`, `addr`, `ip`, `error`, `module` |
| `crash.process.gpf` | 7 | `process`, `pid`, `ip`, `module` |
| `crash.process.trap` | 5 | `process`, `pid`, `ip`, `trap`, `module` |
| `crash.process.stack_smash` | 10 | `process`, `pid`, `comm`, `exe`, `unit`, `sender` |
| `crash.process.fortify` | 10 | same |
| `crash.process.heap` | 9 | same (glibc heap checks such as `double free or corruption`) |
| `crash.kernel.kasan` | 9 | `process: kernel`, `tool`, `kind` |
| `crash.kernel.stack_smash` | 10 | `process`, `tool` |
| `crash.kernel.fortify` | 10, or 6 for a field-spanning write | `process`, `tool` |
| `crash.kernel.ubsan` | 6 | `process`, `tool`, `kind` |
| `crash.kernel.oops` | 8 | `process`, `tool` |
| `crash.kernel.bug` | 7 | `process`, `tool` |
| `crash.coredump` | 5 | `process`, `pid`, `uid`, `signal`, `signal_name`, `exe`, `unit` (systemd-coredump or apport) |
| `crash.service` | 6 | `unit`, `process`, `code`, `status`, `signal_name` (a service dumped core or died on a fault signal) |
| `crash.suppressed` | 6 | `count`; more than 120 crash events in a minute |

**State:** `crash_kmsg` (the journal's cursor is the reader's).

**Metrics, inventory:** none.

While this collector is on, the syslog collector drops the same messages so they are not sent twice.

## ssh

Login activity from sshd.

- **Files:** `ssh.hpp`, `ssh.cpp`. The line parser is shared with syslog.
- **Lane:** Fast. Added only when `collectors.ssh.enabled` is true.
- **Timing:** every 5 s (every 1 s when it tails the auth log), no first delay. Journal messages arrive through the journal reader as they are written.

**Config** (`collectors.ssh`)

| Key | Default | Values |
|---|---|---|
| `enabled` | true | |
| `source` | `auto` | `auto`, `journal` or `auth.log` |
| `auth_log` | `/var/log/auth.log` | absolute path |

**Where it reads**

- The journal is used when `/run/systemd/journal/socket` exists and the journal reader can read it (libsystemd or `/usr/bin/journalctl`).
- The auth log is the configured file. Only when `auth_log` is left at the default does the agent fall back to `/var/log/secure`, then `/var/log/messages`.
- `auto` prefers the journal, then the auth log. With neither, the source is `none` and is checked again every 60 s.
- Journal: the shared journal reader, pre-filtered to `sshd` and `sshd-session`. It resumes after the saved cursor, or starts at new lines.
- Auth log: the agent remembers `{path, inode, offset}`. The first run starts at the end of the file. A new inode or a shorter file (rotation) restarts at 0. Each tick reads at most 16 MiB. Both the classic `Mon DD HH:MM:SS host tag[pid]:` format and RFC 3339 are read.

**Events** (category `ssh`; `raw` is the log message)

| Type | Severity | When | Fields |
|---|---|---|---|
| `ssh.login.success` | 7 for root by password or keyboard-interactive, 6 for root by another method, 3 otherwise | successful login | `user`, `method`, `src_ip`, `src_port`, `key_type` and `key_fp` for a key, `count` when above 1 |
| `ssh.login.failure` | 5 | failed login | `user`, `method`, `invalid_user`, `count`, `src_ip`, `src_port` |
| `ssh.invalid_user` | 4 | unknown user name | `user`, `src_ip`, `src_port` |
| `ssh.max_attempts` | 7 | too many authentication attempts | `user`, `invalid_user`, `src_ip`, `src_port` |
| `ssh.login.abort` | 4 | connection closed while a user was authenticating | `user`, `invalid_user`, `src_ip`, `src_port` |
| `ssh.session.close` | 2 | a logged-in user disconnected | `user`, `src_ip`, `src_port` |
| `ssh.scan` | 3 | a connection that never tried to log in | `reason`, `src_ip`, `src_port` |
| `ssh.daemon.start` | 3 | sshd started listening (repeats within 5 s dropped) | |
| `ssh.daemon.stop` | 4 | sshd got signal 15 | |

- `ssh.scan` reasons: `no identification string`, `invalid banner`, `no matching algorithms`, and `closed`, `reset` or `disconnected before authentication`.
- `message repeated N times` sets `count`.
- The address is read from the right end of the line, because the user name comes from the network and may contain anything.
- Field caps: user 128, method 64, key type 32, key fingerprint 128 characters.

**Metrics** (every 60 s)

- `ssh.sessions`: remote sessions in utmp.
- `ssh.successes`, `ssh.failures`: logins in the last minute.

**Inventory `logins`**

- `source`.
- `sessions`: `[{user, line, host, since}]` from `/var/run/utmp`.
- `recent`: the newest 20 logins `{ts, user, line, host}` from `/var/log/wtmp`.

**State:** `ssh_authlog` (the journal's cursor is the reader's).

## syslog

Forwards selected system log messages.

- **Files:** `syslog.hpp`, `syslog.cpp`.
- **Lane:** Fast. Always added; the `enabled` setting decides at run time whether it sends anything, so the dashboard can turn it on and off.
- **Timing:** every 5 s (every 1 s when it tails a file), no first delay. Journal messages arrive through the journal reader as they are written.

**Config** (`collectors.syslog`)

| Key | Default | Values |
|---|---|---|
| `enabled` | true | |
| `source` | `auto` | `auto`, `journal` or `file` |
| `files` | `["/var/log/syslog", "/var/log/messages"]` | absolute paths; the first that exists is read |
| `min_priority` | 4 (warning) | 0-7 |
| `facilities` | `[]` (all) | the 24 syslog facility names |
| `programs` | `[]` (all) | shell globs |
| `ignore_programs` | `sshd`, `sshd-session`, `sudo`, `su`, `pkexec`, `eclipse-agent` | shell globs |
| `max_per_minute` | 300 | 10-10000 |

The defaults forward only warnings and worse, at most 300 a minute. The ignored programs have their own collectors.

**Command `syslog.set`**

- Changes `enabled`, `min_priority` (0-7 or a name such as `err` or `warning`), `facilities` (up to 24), `programs` and `ignore_programs` (up to 64 entries each, 1-128 printable characters, no spaces), and `max_per_minute`.
- Any other key fails with `unknown setting X`. `source` and `files` can only be set in agent.conf.
- The result is written to `state_dir/syslog.json` (mode 0600) and merged over agent.conf at every start. An invalid file is ignored with a warning.
- A changed `min_priority` applies to the next message: it is the journal reader's pre-filter.
- Turning it off stops its subscription to the journal reader (and clears a file tail's position), so turning it back on starts at new messages.

**Where it reads**

- Journal: the shared journal reader, pre-filtered on `PRIORITY` at or above `min_priority`; the fields MESSAGE, PRIORITY, SYSLOG_FACILITY, SYSLOG_IDENTIFIER, _PID, _COMM, _UID, _TRANSPORT and _SYSTEMD_UNIT are used.
- File: position `{path, inode, offset}`, starting at the end on first run, at most 16 MiB a tick. A plain file has no priority, so it is guessed from words in the message (for example `fatal` gives 2, `error` or `denied` gives 3, `warn` gives 4, anything else 6). Such events carry `priority_guessed: true`.

**Filters, in order**

1. Turned off.
2. Audit transport: dropped as a duplicate (the EDR reads audit).
3. Priority above `min_priority`.
4. Facility not in a non-empty `facilities` list.
5. Program not matching a non-empty `programs` list.
6. Program matching `ignore_programs`.
7. Crash messages (segfault, stack smashing, coredump, oops and the rest of the crashes collector's words): dropped as duplicates while the crashes collector is on.
8. Rate limit: past `max_per_minute`, messages are counted as suppressed.

**Events** (category `syslog`)

- `syslog.<emerg|alert|crit|err|warning|notice|info|debug>`. Severity for priority 0-7: 8, 8, 7, 5, 4, 3, 2, 1. Fields: `program`, `priority`, `source` (`journal` or the file path), `message` (secrets masked, up to 2048), `pid`, `facility`, `unit`, `priority_guessed`.
- `syslog.suppressed`, severity 3, at most once a minute: `count`, `max_per_minute`.

**Inventory `syslog`** (every 60 s): the settings, `source`, `file`, and counters since start (`sent`, `filtered`, `duplicates`, `suppressed`), plus `seen`, the top 30 programs by message count.

**State:** `syslog_file`, `state_dir/syslog.json` (the journal's cursor is the reader's).

**Metrics:** none.

## Web modes

The web collectors run only when the top-level `mode` in agent.conf is not `none`.

| Mode | Meaning |
|---|---|
| `none` (default) | no web collectors |
| `php-apache` | Apache with mod_php or php-fpm |
| `php-nginx` | nginx with php-fpm |
| `java-tomcat` | Apache Tomcat |

`web.mode` is accepted for older configs only while the top-level `mode` is `none`.

## web-log

Reads the web server's access and error logs.

- **Files:** `web.hpp`, `weblog.cpp`.
- **Lane:** Fast. Added only when `mode` is not `none`.
- **Timing:** every 1 s, no first delay. Log paths are checked again every 30 s.

**Logs read**

| Mode | Access log | Error log |
|---|---|---|
| php-apache | `/var/log/apache2/access.log`, plus `other_vhosts_access.log` if present | `/var/log/apache2/error.log` |
| php-nginx | `/var/log/nginx/access.log` | `/var/log/nginx/error.log` |
| java-tomcat | the newest `<catalina_base>/logs/localhost_access_log*.txt` | `catalina.out`, else the newest `catalina.*.log` |

- `web.access_log` and `web.error_log` replace the defaults. Set them on systems that use other paths, such as `/var/log/httpd`.
- Positions are kept per file as `{path, inode, offset}`. The first run starts at the end. When a dated Tomcat log rolls over, the old file is finished first.
- Each tick reads at most 16 MiB. At load level 2 it reads 4 MiB, and when more than 64 MiB behind it jumps to the last 4 MiB. At load level 3 it jumps to the end. Lines are cut at 16 KiB.
- Access formats: common, combined and Apache vhost_combined.
- The agent's own status polling from loopback is ignored.

**Events** (category `web`)

- `web.attack`: one event at once for the first hit per client and kind each minute, then one `continued: true` event with the repeat count at the end of the minute. The request target is URL-decoded twice and SQL comments and extra spaces are collapsed before matching.

  | Kind | Severity |
  |---|---|
  | `jndi` | 9 |
  | `cmd_injection` | 8 |
  | `sqli`, `file_inclusion`, `ssrf`, `traversal` | 7 |
  | `xss`, `sensitive_file` | 5 |
  | `scanner` | 4 |

  Fields: `src_ip`, `kind`, `method`, `path` (no query, up to 300), `target` (with the query, up to 512), `status`, `user_agent` (up to 200), `count`, `vhost`. `raw` is the log line.
- `web.error`: from Apache, nginx and Tomcat error lines, at most 30 a minute. Out of memory is severity 9; PHP fatal errors 6 and parse errors 5; other server errors 4 (error), 6 (crit), 7 (alert), 8 (emerg). Lower levels are ignored. Fields: `level`, `kind` (`oom`, `php_fatal` or `server`), `message`, `log`, `src_ip`.
- `web.spike.start` (severity 8) and `web.spike.end` (severity 3): request rate in 10 s buckets against a moving baseline. Start fields: `rps`, `mean`, `stddev`, `z`, `floor`, `top_clients`. End fields: `peak_rps`, `duration_sec`.
- `web.5xx.burst` (severity 8): at least `min_5xx` server errors that are at least `ratio_5xx` of requests in a minute. Fields: `count`, `requests`, `ratio`, `top_paths`.
- `web.scan` (severity 7): a client with at least `scan_4xx` 4xx responses in a minute. Fields: `src_ip`, `count`, `requests`, `sample_paths`.
- `web.auth.burst` (severity 7): a client with at least `auth_fail` 401 or 403 responses on login paths (such as `wp-login.php`, `/login`, `/admin`, `j_security_check`) in a minute. Same fields as `web.scan`.

**Metrics** (every minute): `web.requests`, `web.rps`, `web.status_2xx`, `web.status_3xx`, `web.status_4xx`, `web.status_5xx`, `web.bytes_out`, `web.clients`, `web.log_errors`, `web.attacks`.

**Inventory `web_traffic`:** the last minute's requests, rate, bytes, status counts, top clients, top 4xx clients, top 5xx paths, attacks, errors, spike state and the logs being read.

**Limits:** 20000 clients and 500 error paths tracked a minute; 500 attack keys a minute; 20 scan and 20 auth events a minute.

**Privacy:** paths are cut at `?`, `#` or `;`, but the `target` of a `web.attack` keeps its query string, and attack and error events carry the raw log line.

## web-status

Polls the web server's own status pages, counts PHP sessions, and watches the web root for new or changed scripts.

- **Files:** `web.hpp`, `webstatus.cpp`, `php.hpp`, `php.cpp`. HTTP and FastCGI go through `core/http.cpp`, which connects to loopback addresses only.
- **Lane:** Web. Added only when `mode` is not `none`.
- **Timing:** every `web.status_interval_sec` (default 30 s), first run after 5 s. The web root scan runs every `web.scan_interval_sec` (default 60 s). HTTP timeout 3 s.

**What runs in each mode**

| Part | php-apache | php-nginx | java-tomcat |
|---|---|---|---|
| PHP sessions and PHP discovery | yes | yes | no |
| Apache status | yes | no | no |
| php-fpm status | if `fpm_status_url` is set or `/run/php` exists | yes | no |
| Tomcat manager | no | no | yes |
| Web root scan | yes | yes | yes |

nginx `stub_status` is not read.

**Apache status**

- URL: `apache_status_url`, default `http://127.0.0.1/server-status?auto`.
- Metrics: `web.apache.busy_workers`, `web.apache.idle_workers`, `web.apache.max_workers`, `web.apache.busy_pct`.

**php-fpm status**

- Target: `fpm_status_url` (`http://` or `fcgi:`), or up to 4 sockets in `/run/php/*.sock` asked over FastCGI for `fpm_status_path` with `?json`.
- Events: `web.fpm.max_children` (severity 6, the pool hit its child limit; `pool`, `count`, `active`, `total`, `listen_queue`) and `web.fpm.slow` (severity 4; `pool`, `count`).
- Metrics: `web.fpm.active`, `web.fpm.idle`, `web.fpm.total`, `web.fpm.listen_queue`, `web.fpm.max_children_reached`, `web.fpm.slow_requests`.

**Tomcat manager**

- Needs `manager_user` and `manager_password_file` (a regular file, not a symlink, mode 0600 or tighter). Reads `<manager_url>/list` with basic auth.
- Events: `web.tomcat.app.deployed` (severity 6), `web.tomcat.app.state` (5), `web.tomcat.app.undeployed` (5). Apps seen on the first run raise no events.
- Server status (`/status?XML=true`, needs the manager-status role). Metrics: `web.tomcat.sessions`, `web.tomcat.sessions.<app>` for the top 20 apps, `web.tomcat.threads_busy`, `web.tomcat.threads_max`, `web.tomcat.busy_pct`, `web.tomcat.heap_used_pct`.

**PHP discovery and sessions**

- Reads php.ini, conf.d and pool files every hour for Debian, RHEL, SUSE and Alpine layouts. No PHP binary is run. It finds each version's session handler, save path and `gc_maxlifetime`.
- `save_path` is sent only for the `files` handler, because other handlers can hold a password.
- Counts `sess_*` files younger than the session lifetime (`session_lifetime_sec`, else the php.ini value). At most 500000 files.
- Metrics: `web.sessions.active`, `web.sessions.created`, `web.sessions.expired`.
- The inventory lists the 200 most recent sessions: a 12-hex-digit SHA-256 prefix of the id, folder, size, last use, created time and up to 50 variable names. **Session ids and variable values are never sent.**
- Command `php.kill {path, id}` (PHP modes only) deletes that one session file from a watched folder. It emits `action.php.kill`, severity 5.

**Web root scan**

- Root: `webroot`, or `<catalina_base>/webapps` in java-tomcat mode when `webroot` is the default.
- Watches php, phtml, php3-php8, phar, pht, phps, jsp, jspx, jspf and war files. Uses lstat and never follows symlinks. Depth 32, at most `max_files` entries.
- The baseline `{path: [size, mtime, inode]}` is kept in `state_dir/webroot-baseline.json` (mode 0600).
- New and changed files are hashed (SHA-256, up to 64 MiB) and their first 256 KiB checked against 20 web-shell patterns.

| Type | Severity | When |
|---|---|---|
| `web.baseline.created` | 2 | first scan, or the root changed |
| `web.file.new` | 7, or 10 if it looks like a web shell | a new script |
| `web.file.modified` | 6, or 10 if it looks like a web shell | size, mtime or inode changed |
| `web.file.deleted` | 3 | a script is gone (not sent when the scan was cut short) |
| `web.file.bulk` | 5 | more than 100 changes in one scan; only 100 are sent one by one |

Fields for new and changed files: `path`, `ext`, `size`, `mtime`, `uid`, `mode`, `sha256`, `suspicious`, `indicators`, `root`; changed files add `previous_size` and `previous_mtime`.

**Inventory `web`:** `mode`, `updated_at`, and one object per part that ran (`apache`, `fpm`, `tomcat`, `sessions`, `php`, `webroot`).

## Web config (`web` section)

| Key | Default | Rule |
|---|---|---|
| `webroot` | `/var/www` | absolute path |
| `php_session_path` | `/var/lib/php/sessions` | |
| `session_lifetime_sec` | 0 (use php.ini) | 0-2592000 |
| `php_versions` | `[]` | up to 8 characters each |
| `access_log`, `error_log` | `""` (mode default) | absolute path |
| `apache_status_url` | `""` | `http://` |
| `fpm_status_url` | `""` | `http://` or `fcgi:` |
| `fpm_status_path` | `/status` | starts with `/` |
| `catalina_base` | `/opt/tomcat` | |
| `manager_url` | `http://127.0.0.1:8080/manager/text` | `http://` |
| `manager_user` | `""` | no `:` |
| `manager_password_file` | `/etc/eclipse-agent/tomcat-manager.pass` | mode 0600 |
| `status_interval_sec` | 30 | 10-3600 |
| `scan_interval_sec` | 60 | 10-86400 |
| `max_files` | 100000 | 1000-2000000 |
| `min_rps` | 20 | spike floor, requests a second |
| `z` | 4.0 | 2-50 |
| `consecutive` | 3 | buckets over the line before a spike starts, 1-100 |
| `warmup` | 60 | buckets before spikes are reported, 5-100000 |
| `min_5xx` | 20 | |
| `ratio_5xx` | 0.2 | 0-1 |
| `scan_4xx` | 60 | |
| `auth_fail` | 10 | |

## Database change monitors

The `mysql` and `postgresql:<database>` collectors report row changes, schema changes and privilege changes as they are committed. They read the database's own replication stream, so they see every change, including ones made by hand.

- **Files:** `mysql.hpp`, `mysql.cpp`, `postgres.hpp`, `postgres.cpp`, and the shared `db.hpp`, `db.cpp`.
- **Lane:** Db, one thread for all database collectors. Each collector also wakes as soon as its stream has data.
- Both are off by default.

### Connection rules

- Connect by unix `socket` (absolute path, up to 100 bytes) or `host:port`. `host` must be `127.0.0.1`, `::1` or `localhost`; any other value fails config loading. There is no TLS, which is why only loopback is allowed.
- `user` is a plain name (`A-Z a-z 0-9 _ . $ -`, 1-63 characters).
- `password_file` is an absolute path to a regular file with mode 0600 (no group or other bits). It is opened without following symlinks and only its first line is used. Empty means no password.
- Nothing about the password is ever logged or sent.

### Config

`databases` section:

| Key | Default | Range |
|---|---|---|
| `max_rows` | 10 | 1-100; rows shown per change |
| `max_value_bytes` | 256 | 16-4096; longer values are cut |
| `bulk_rows` | 100 | 2-100000000; a change this big is marked bulk |
| `burst_per_minute` | 120 | 0-1000000; 0 sends every change |
| `discover_hours` | 24 | 0-720; 0 means only at start and on request |

`databases.mysql` and `databases.postgresql`:

| Key | Default | Notes |
|---|---|---|
| `enabled` | false | |
| `socket` | `""` | |
| `host` | `127.0.0.1` | loopback only |
| `port` | 0 | 0 means 3306 or 5432 |
| `user` | `eclipse` | |
| `password_file` | `""` | mode 0600 |
| `tables`, `ignore_tables` | `[]` | globs with `*`, case-insensitive; empty `tables` means all |
| `users`, `ignore_users` | `[]` | globs; a change with an unknown user is always sent |
| `redact_columns` | `[]` (built-in list) | column globs only, no `.` |

MySQL adds `server_id` (default 0, meaning 0x45434c49) and `thread_poll_ms` (1000, range 200-60000).

PostgreSQL adds `databases` (required, up to 16 names; one collector each), `publication` (`eclipse`), `slot_prefix` (`eclipse_`, up to 20 characters of `a-z 0-9 _`) and `sync_publication` (false).

Table globs are matched against the full name (`db.table` or `db.schema.table`) and the short name. `ignore_tables` wins over `tables`.

### Redaction

- Built-in list, used when `redact_columns` is empty: `*password*`, `*passwd*`, `*pass_hash*`, `*pwd*`, `*secret*`, `*token*`, `*api_key*`, `*apikey*`, `*private_key*`, `*salt*`, `*card_number*`, `*cvv*`, `*ssn*`, `authentication_string`. A configured list replaces it.
- A redacted value is sent as `[redacted]`. When a redacted column is touched, every quoted literal in the statement text becomes `'?'`, and the event gets `sensitive: true`.
- Passwords in `GRANT`, `CREATE USER`, `ALTER USER` and `SET PASSWORD` statements are masked.
- The same column list is given to memory forensics, so it masks those values in memory evidence too.

### Events

**`db.change`** (category `db`)

| Field | Meaning |
|---|---|
| `engine`, `database` | `mysql` or `postgresql`, and the database |
| `table` | MySQL `db.table`; PostgreSQL `schema.table`, with `schema` too |
| `op` | `insert`, `update`, `delete` or `truncate` |
| `rows` | rows changed |
| `user`, `identity` | who made it (`unknown` when not known) |
| `columns` | columns touched |
| `changes` | up to `max_rows` rows of `{key, diff: {column: [before, after]}}` |
| `client`, `app`, `conn`, `position` | where it came from and the stream position |
| `redacted`, `sensitive` | redacted columns touched |
| `bulk` | true when `rows` >= `bulk_rows` |
| `truncated` | rows or the 10 KB budget were cut |
| `statement` | the statement text, up to 1024 characters |

- An old value the server did not send is `"?"`. An insert has no before value; a delete has no after value.
- Severity: insert 2, update 3, delete 4, truncate 7. A bulk update or delete is at least 7, a bulk insert at least 4, and a change touching a redacted column at least 5.

**`db.change.burst`** (severity 4): changes past `burst_per_minute` on one table and operation are folded into one event a minute. Fields: `engine`, `database`, `table`, `op`, `count`, `rows`, `users` (up to 20, then `other_users`), `first`, `last`, `limit`, `load_level`. Bulk changes and truncates are never folded. Below load level 3 the first change by a new user is never folded either. Under load the limit is halved, and at load level 3 everything but those is folded.

**`db.ddl`** and **`db.privilege`** (MySQL): fields `engine`, `database`, `statement`, `user`, `identity`, `position`, `client`, `app`, `conn`.

| Statement | Type | Severity |
|---|---|---|
| GRANT, REVOKE, CREATE/ALTER/DROP/RENAME USER, SET PASSWORD, CREATE/DROP ROLE, SET DEFAULT ROLE | `db.privilege` | 7 |
| DROP TABLE, DROP DATABASE, DROP SCHEMA | `db.ddl` | 8 |
| TRUNCATE | `db.ddl` | 7 |
| CREATE TRIGGER, PROCEDURE, FUNCTION, EVENT, DEFINER, ALTER EVENT, CREATE OR REPLACE | `db.ddl` | 6 |
| ALTER, RENAME, other DROP | `db.ddl` | 5 |
| other CREATE | `db.ddl` | 4 |

**`db.gap`** (severity 6): changes were lost because the stream position was purged or a slot was lost. Fields: `engine`, `database`, `from`, `reason`, and `slot` for PostgreSQL.

**`db.slot.unbounded`** (PostgreSQL, severity 7, at most every 10 min): `max_slot_wal_keep_size` is -1, so the slot can fill the disk if the agent stops. Fields: `slot`, `setting`, `value`, `slot_bytes`, `hint`.

**`db.slot.high`** (PostgreSQL, at most every 10 min): the slot holds more than 50 % (severity 6) or 80 % (severity 8) of `max_slot_wal_keep_size`. Fields: `slot_bytes`, `limit_bytes`, `percent`. The agent never changes this setting.

### Commands

- `db.set {engine, tables, ignore_tables, users, ignore_users, reset, managed}`: the dashboard's table and user choices. Up to 1000 entries per list, 1-128 characters, no spaces, quotes, backslashes or backticks. While set, they replace the agent.conf lists. `reset: true` hands the engine back to agent.conf. Stored in `state_dir/databases.json` (mode 0600).
- `db.discover {engine?}`: list databases, tables (up to 1000, with row counts) and users (up to 200) now. Discovery also runs at start and every `discover_hours`.
- Both fail with `database monitoring is off in the agent configuration` when neither engine is on.

### mysql

- **Name:** `mysql`. Every 1 s, first run after 2 s.
- **How it reads:** connects as a replica and streams the binary log (COM_BINLOG_DUMP), with a 15 s heartbeat. A second connection runs lookups. Nothing is created on the server.
- **Login:** `mysql_native_password` or `caching_sha2_password`. Over TCP, sha2 full login encrypts the password with the server's RSA key.
- **Grants needed:** `REPLICATION CLIENT`, `REPLICATION SLAVE`, `SELECT` on `performance_schema.*`, and read access to `information_schema`.
- **Server settings:** `log_bin` must be on. The inventory lists a problem when `binlog_format` is not ROW, `binlog_row_image` is not FULL (old values show as `?`), `binlog_rows_query_log_events` is off (no statement text), `binlog_row_metadata` is not FULL (names come from `information_schema`), `performance_schema` is off (no user), or `binlog_transaction_compression` is on (those transactions cannot be read).
- **Who made the change:** the connection id from the transaction is looked up in `performance_schema.threads` and `session_connect_attrs`, every `thread_poll_ms`.
- **Position:** `mysql.binlog {file, pos}`, saved after each commit. The first start begins at the current end; there is no backfill. A purged position (error 1236) sends `db.gap` and restarts at the end.
- **Metrics** (every minute): `db.mysql.rows.insert`, `db.mysql.rows.update`, `db.mysql.rows.delete`, `db.mysql.statements`, `db.mysql.connected`, `db.mysql.lag_sec`.
- **Inventory `db_mysql`:** `status` (`starting`, `streaming` or `error`), `server_version`, `position`, `identity`, `problems`, `dropped_events`, the table and user lists, `managed`, `skipped_by_user`, `vars`, `discovery`, `last_event`, `error`.
- **Limits:** binlog events over 32 MB are skipped and counted in `dropped_events`. Values over 4100 bytes are stored as a prefix and a hash.
- **Reconnect:** after 60 s without data. Backoff 5 s, doubling to 60 s.

### postgresql

- **Name:** `postgresql:<database>`, one per entry in `databases.postgresql.databases`. Every 1 s, first run after 2.5 s.
- **How it reads:** logical replication with `pgoutput` through a slot named `<slot_prefix><database>` and the `publication`. A status update is sent every 10 s.
- **Login:** cleartext, MD5 or SCRAM-SHA-256 (the server's signature is checked).
- **Setup needed:** `wal_level = logical`, the publication, and the `REPLICATION` attribute. `packaging/postgres-setup.sql` creates the publication and the `eclipse` schema with the `eclipse.identity()` trigger. On PostgreSQL 14 and later, that trigger sends who made each change as a logical message; without it the identity is `unavailable`. Tables without `REPLICA IDENTITY FULL` show old values as `?`.
- **Checks** (every 5 min): `problems` lists tables without full identity or without the trigger, and a `max_slot_wal_keep_size` of -1.
- **Position:** `pg.<database> {slot, lsn}`. The slot keeps changes on the server until the agent confirms them, so a restart resumes where it stopped. A lost or missing slot sends `db.gap` and is made again.
- **Publication sync:** when the engine is managed by the dashboard or `sync_publication` is on, it calls `eclipse.sync_watch(...)` to keep the publication's table list in step.
- **Metrics** (every minute, prefix `db.postgresql.<database>`): `.rows.insert`, `.rows.update`, `.rows.delete`, `.statements`, `.connected`, `.lag_sec`, `.slot_bytes`.
- **Inventory `db_postgresql`:** `{databases: {<db>: {status, slot, publication, server_version, position, identity, wal_level, problems, publication_tables, without_full_identity, without_trigger, dropped_messages, ...}}, discovery}`.
- **Limits:** stream messages over 64 MB are skipped and counted in `dropped_messages`.
- **Cleanup:** a slot keeps WAL on the server until it is dropped. `eclipse-agent db-cleanup [--all]` drops inactive slots; `--all` also drops the publication and the `eclipse` schema. `forget` and package removal (not upgrade) run it too. A step that fails prints the `psql` command to run by hand.

## edr

Learns what each host normally runs, connects to and writes, then reports
what falls outside that profile. It also carries DNS query logging and feeds
the `commands` collector.

- **Files:** `collectors/edr.hpp`, `edr.cpp`, `src/edr/` (probe, DNS, control,
  profile, learner), `bpf/edr.bpf.c`, `bpf/edr_events.h`.
- **Lane:** Edr, shared with `commands`. Always registered.
- **Timing:** every 5 s, first run after 2 s. It also runs as soon as the eBPF
  ring buffer has records.
- The eBPF object is loaded while EDR, DNS or `commands` needs it, and
  unloaded when all three are off. It only observes; it never blocks.

**Config**

| Key | Default | Range |
|---|---|---|
| `collectors.edr.enabled` | true | |
| `collectors.edr.alerts_per_minute` | 60 | 1-1000 |
| `collectors.dns.enabled` | false | seeds `state_dir/dns.json`; `dns.set` changes it after that |

**eBPF programs** (one object)

| Probe | Attach point | What it sees |
|---|---|---|
| `exec` | raw_tp `sched_process_exec` | every program start |
| `connect_listen` | raw_tp `inet_sock_set_state` | outbound connects (CLOSE to SYN_SENT) and listens |
| `accept` | kretprobe `inet_csk_accept` | inbound connections |
| `file` | fentry `security_file_open` | writes to regular files under `/etc/`, `/usr/`, `/opt/`, `/boot/`, `/bin/`, `/sbin/`, `/lib/`, `/root/`, `/home/`, `/var/spool/cron` (never the agent's own) |
| `exit` | raw_tp `sched_process_exit` | exit status, for `commands` |
| `dns_udp`, `dns_udp6`, `dns_tcp` | kprobes `udp_sendmsg`, `udpv6_sendmsg`, `tcp_sendmsg` | DNS queries; attached only while DNS logging is on |

- Ring buffer `edr_events`, 4 MiB. Lost records are reported to the load
  guard. Connects and accepts are deduplicated in the kernel for 60 s
  (an LRU of 65536 entries).
- Record caps: path 256 bytes, arguments 512, comm 16, tty 32, DNS 288.
- **Kernel needs:** BTF at `/sys/kernel/btf/vmlinux`. The `file` probe needs
  fentry and `bpf_d_path` (Linux 5.10 or later). If the full object does not
  load, it is tried again without `file`, then without `file` and `accept`.
  With libbpf 0.5 on Linux 5.16 or later the kernel BTF is converted to an
  older format in an unlinked temp file, and the `file` probe is left out.
- Each probe's state is in the inventory (`attached`, `error`). A build
  without eBPF reports `built without eBPF support`.

**Learning and profile**

- While learning is on, exec, connect, accept, listen and file-write records
  become profile items. They are batched and sent as `edr.learn` every 5 min,
  or sooner near 5000 items. Learning pauses at load level 2 or higher.
- The server builds a profile from those items and sends it with `edr.set`.
  With a profile in place, a record that does not match it becomes a
  deviation event.
- Items:
  - exec: `{path, sha256, parent, user}`, with up to 3 argument samples;
  - connect and listen: `{path, user, addr, port}`; accept: `{path, user, port}`;
  - persistence write: `{path, target, what}`, where `what` is `service`,
    `timer`, `cron`, `startup`, `preload`, `ssh_key` or `account`;
  - other write: `{path, target}`. Under home folders only
    `.ssh/authorized_keys`, `.config/systemd/`, `.config/autostart/` and shell
    rc files count. Outside `/etc` and the bin folders a target is cut to 3
    path parts plus `/*`.
- Executables up to 256 MiB are hashed with SHA-256 (cache of 4096).
- Limits: 8192 processes tracked, process tree depth 8, profile up to 4000
  entries and 512 KiB.

**Events** (category `edr`)

| Type | Severity | When | Fields |
|---|---|---|---|
| `edr.learn` | 1 | each learning batch | `items`, `from`, `to`, `overflow` (first batch only) |
| `edr.deviation.exec` | 5 | a program start not in the profile | the item, plus `kind`, `extra`, `pid`, `uid`, `user`, `ppid`, `tree` (up to 8 `{pid, path, args, user}`), `profile_version` |
| `edr.deviation.net` | 5 | a connection or listen not in the profile | same |
| `edr.deviation.file` | 6 | a write not in the profile | same |
| `edr.deviation.persist` | 7 | a persistence change not in the profile | same |
| `edr.suppressed` | 4, or 6 with `guarded` | deviations past a limit, at most once a minute | `count`, `limit_per_minute`, and `guarded` and `over` when file or persistence deviations were among them |

- A deviation is reported once per item every 10 min. For file and persistence
  the user and the owner of the file belong to the item.
- `alerts_per_minute` covers exec and net together. File deviations and each
  `what` of persistence have a budget per user apart from it:
  `alerts_per_minute` for root, a third of it for others. Changes below a
  package manager and changes in a container (`container` true) have their own.
- An account change waits for the new user names (up to 20) so they can be
  named in the event.

**DNS** (category `dns`)

| Type | Severity | Fields |
|---|---|---|
| `dns.query` | 1 | `qname`, `qtype`, `path`, `comm`, `pid`, `uid`, `user`, `server`, `port`, `proto`, `count` |
| `dns.suppressed` | 2 | `dropped`, `limit_per_minute` |

- One `dns.query` per program, name and type every 10 min; repeats are
  counted in `count`. At most 600 a minute and 4096 keys tracked. Names up to
  255 characters.

**Inventory**

- `edr` (while enabled): `available`, `reason`, `kernel`, `btf`, `learning`,
  `profile_version`, `profile_entries`, `probes` (`name`, `attached`,
  `error`), `drops`, `suppressed`, `learn_items`, `learn_overflow`.
- `dns`: `enabled`, `available`, `active`, `probes`, `sent`, `suppressed`,
  `tracked`, `unparsed`, `error`.

**Metrics:** none.

**State:** `state_dir/edr.json` (learning flag and profile),
`state_dir/dns.json`.

**Commands**

- `edr.set {learning, profile}`: returns `{learning, profile_version,
  profile_entries}`. Fails with `EDR is disabled in the agent configuration`
  when `collectors.edr.enabled` is false.
- `dns.set {enabled}`: returns `{enabled}`. Fails with `DNS logging is
  unavailable: <reason>` when the probes cannot run.

## commands

Every command run by a logged-in user, plus login sessions and privilege
changes (sudo, su and the like).

- **Files:** `collectors/cmdmon.hpp`, `cmdmon.cpp`.
- **Lane:** Edr. Always registered.
- **Timing:** every 2 s, first run after 1 s. It also runs as soon as an audit
  record arrives.

**Config** (`collectors.commands`)

| Key | Default | Values |
|---|---|---|
| `enabled` | true | |
| `scope` | `all` | `all`, or `root` (only commands where uid, euid or auid is 0) |
| `max_per_minute` | 600 | 10-10000 |
| `ignore_services` | `cron`, `crond`, `atd`, `anacron` | PAM services whose sessions are not followed; agent.conf only |

**Sources**

1. eBPF first: exec and exit records from the `edr` object for processes with
   a login uid set (`source: ebpf`).
2. If eBPF is not ready after 10 s, audit rules keyed `eclipse_cmd` on
   `execve`, `execveat` and `exit_group` with a login uid set
   (`source: audit`). A failed audit setup is retried every 5 min.
3. Sessions and elevations always come from the audit records `USER_LOGIN`,
   `USER_START`, `USER_END`, `USER_CMD` and `USER_AUTH` written by PAM, sudo
   and sshd.

- Elevation programs: `sudo`, `su`, `doas`, `pkexec`, `run0`, `sudo-rs`,
  `su-rs`. Login programs: `sshd`, `sshd-session`, `login`,
  `gdm-session-worker`, `lightdm`, `sddm`.
- Arguments are masked for secrets. Up to 128 arguments, 4096 characters in
  all.
- Limits: 512 sessions tracked (64 shown in the inventory), 4096 pending
  commands; a session idle for 24 h is forgotten.

**Events** (category `commands`)

| Type | Severity | Fields |
|---|---|---|
| `cmd.exec` | 7 with `tamper`, 4 when euid is 0, else 3 | `session`, `user`, `run_as`, `uid`, `euid`, `auid`, `pid`, `ppid`, `tty`, `cwd`, `path`, `args`, `parent`, `top`, `source`, `duration_ms`, and one of `exit`, `signal`, `replaced`, `running` |
| `cmd.exit` | 2 | `session`, `pid`, `path`, `duration_ms`, `exit` or `signal` |
| `session.open` | 5 when the login uid is 0, else 3 | `session`, `user`, `auid`, `tty`, `addr`, `service` |
| `session.close` | 2 | `session`, `user`, `tty`, `service`, `commands`, `duration_ms` |
| `session.elevate` | 5 to root, else 4 | `session`, `user`, `target`, `via`, `tty`, `cwd`, `command` |
| `session.elevate.failure` | 6 | `reason` (`denied` or `authentication`), plus `account` and, for su, `target` |
| `cmd.suppressed` | 4, or 6 with `guarded` | `count`, `limit_per_minute`, and `guarded` and `over` when commands with `tamper` were among them |

- `tamper` is `history` (a shell history file removed, moved or overwritten) or
  `audit` (audit rules deleted, audit or auditd turned off). Such commands do
  not count towards `max_per_minute`: each pair of login user and user the
  command ran as has 20 a minute of each kind. `session.elevate` and
  `session.elevate.failure` have 20 a minute each for such a pair under load.
- `cmd.exec` waits up to 5 s for the command to end so it can carry the exit
  status; a longer command is sent with `running: true`.
- The `raw` text reads like a shell line: who, run-as user, tty, cwd, then the
  command.

**Inventory `commands`:** `enabled`, `scope`, `max_per_minute`, `source`
(`ebpf`, `audit`, `off` or `none`) with `reason`, `audit` (`on`, `locked`,
`off` or `unavailable: ...`), `rules`, `sent`, `suppressed`, `pending`,
`sessions` (`session`, `user`, `tty`, `addr`, `service`, `first`, `last`,
`commands`, `opened`).

**Metrics:** none.

**State:** `state_dir/commands.json` (mode 0600), the settings from `cmd.set`.

**Command:** `cmd.set {enabled, scope, max_per_minute}`. Unknown keys are
refused (`unknown setting <key>`).

## memforensics

Exploit interdiction for web workers and other services: catches shellcode,
reverse shells and privilege jumps at the moment they happen, freezes the
process, collects evidence and, in enforce mode, cuts it off.

- **Files:** `collectors/memf.hpp`, `memf.cpp`, `src/memf/` (probe, engine,
  scanner, enforce, control, bundle, learned), `bpf/memforensics.bpf.c`,
  `bpf/memf_events.h`.
- **Lane:** Memf, its own thread. Always registered; mode `off` turns it off.
- **Timing:** every 1 s, first run after 1.5 s. It also runs as soon as its
  ring buffer or audit socket has data.

**Config** (top-level `memforensics` section)

| Key | Default | Range | Meaning |
|---|---|---|---|
| `mode` | `shadow` | `off`, `shadow`, `enforce` | shadow reports what enforce would do |
| `freeze_max_ms` | 250 | 20-5000 | longest a process stays stopped |
| `max_dump_bytes` | 65536 | 0-1048576 | memory copied around the fault |
| `max_actions_per_minute` | 10 | 1-1000 | |
| `scan_interval_sec` | 5 | 1-3600 | tier C /proc scan; 3 times as long (at least 15 s) from load level 2, 6 times (at least 30 s) at level 3; it never stops |
| `block_ttl_sec` | 900 | 10-86400 | network block lifetime (the inventory shows at least 60) |
| `learn_days` | 14 | 0-90 | how long each program and web service learns its destinations and child programs (see When it acts) |
| `allow_cidrs` | `[]` | | never blocked |
| `protected` | `[]` | names up to 15 bytes, no `/` | processes never frozen or killed |
| `jit` | `[]` | absolute paths | runtimes allowed to make memory executable |
| `s8_children` | `[]` | | extra allowed children of web workers |
| `web_users` | `www-data`, `nginx`, `apache`, `http`, `tomcat`, `tomcat9`, `tomcat10` | | |
| `kill_threaded` | `[]` | | multi-threaded programs that may still be killed |
| `payload_skip_cidrs` | `[]` | | destinations whose first bytes are not checked |
| `egress_allow` | `[]` | lines `SERVICE DEST[/LEN] [PORT,PORT]` | per-service destination allowlist; `SERVICE` is the systemd unit without `.service` (`php8.3-fpm`), a line naming no attached service is logged once as a warning; the cloud metadata address (169.254.169.254, fd00:ec2::254) is never allowed |
| `under_load` | `keep` | `keep`, `shadow` | drop to shadow when the agent is overloaded |
| `shadow_level` | 2 | 1-3 | load level for `under_load: shadow` |
| `shadow_on_auto` | false | | |

**Tiers** (picked from the running kernel)

| Tier | How | Hooks |
|---|---|---|
| A | BPF LSM; can deny the call | `file_mprotect`, `mmap_file`, `socket_connect`, `bprm_check_security` |
| B | fmod_ret, else fentry, else kprobe on the `security_*` functions; freezes | the same, plus `commit_creds` |
| C | no eBPF: audit rules keyed `eclipse_memf` (execve and connect by web users, dup2/dup3 onto fds 0-2) and a /proc scan | |

- Tracepoints on `dup*`, `memfd_create`, `ptrace`, `process_vm_writev` and
  `io_uring_setup`.
- Egress programs `cgroup/connect4`, `cgroup/connect6` and `cgroup_skb/egress`
  for S7 and S11.
- `lsm/bpf` and `lsm/bpf_map` watch for tampering with the agent's own
  programs.
- Ring buffer `mf_events`, 1 MiB.

**Signals**

| Signal | Meaning | Weight |
|---|---|---|
| S1 | anonymous memory made executable | low; high on the stack |
| S2 | syscall from anonymous or writable executable memory | high |
| S3 | TCP socket on fd 0, 1 or 2 | high |
| S4 | named like a kernel thread | high |
| S5 | runs from `/tmp`, `/var/tmp`, `/dev/shm` or a memfd | medium |
| S6 | double fork to init, then a connect within 10 s | low; web workers only |
| S7 | shell traffic in the first bytes a web worker sends | egress |
| S8 | a shell, interpreter or network tool started by a web worker | medium |
| S9 | uid 0 or capabilities gained without a legitimate call | high |
| S10 | ptrace, process_vm_writev or io_uring by a web worker | medium |
| S11 | a connection outside the service's egress allowlist | egress |

- **When it acts:** any high signal (S2, S3, S4, S9), or a combination: a
  weaker signal in the same process tree within 30 s followed by an outbound
  connect to a destination new for the program, S8 followed by S5, or a web
  worker running a program its web service never ran.
- **Learned behaviour:** per program (executable path) the destinations it
  connects to after a weak signal and those of its web service's egress (S11);
  per web service (systemd unit) the programs its workers run (the S8 program
  and, for `sh -c`, the first word of each command in the string). A
  destination is the remote port and the /24 (IPv4) or /48 (IPv6). Each learns
  for `learn_days` from when it is first seen; while learning nothing
  combines except a connection to the cloud metadata address or from a
  program in `/tmp`, `/var/tmp`, `/dev/shm` or a memfd. After learning, a new
  destination or program combines. The kernel combines weak-then-connect on its
  own; for a learned destination the agent takes that back and resumes what
  the kernel froze. Kept in `state_dir/learned.json` (at most 2048 programs of
  256 destinations, 64 services of 512 programs; when full, anything unknown is
  new).
- **Tier C scan:** S1 in web-descended processes (JIT runtimes excepted), S4,
  S5, and S9 for root processes descended from a web user. It slows down under
  load but never stops. Up to 2048
  processes, lineage depth 16, each finding once per process and signal.

**What happens on a hit**

1. The kernel stops the process, or the agent sends `SIGSTOP`. Every stop is
   written to the ledger `state_dir/memforensics.json` first, so a crash is
   undone at the next start.
2. Evidence is collected into a bundle in `state_dir/memforensics/bundles`:
   registers, memory around the fault, maps, open files and sockets, and a
   copy of the executable. Up to 16 sections, 2 MiB each, 4 MiB in all. Values
   that look like bearer tokens, JWTs or secrets, and the database
   `redact_columns`, are masked.
3. In enforce mode: the process's sockets are destroyed, the process and its
   later children are killed through a pidfd, and the peer is blocked in the
   nftables table `inet eclipse_memf` for `block_ttl_sec` (kept in
   `state_dir/memforensics/blocks.json`, up to 500, restored on restart).
   Tier A also denies the call. Protected processes (PID 1, service main PIDs,
   multi-threaded processes, `protected`) only lose their children. The
   agent's own server, `allow_cidrs`, loopback, link-local and multicast
   addresses are never blocked.
4. The process is resumed within `freeze_max_ms`.

- At most 3 full collections per program and signal set in 5 min; the rest are
  summed up in `memf.rate_limited`. An exec hit is keyed by the program run
  and, for S8, the shape of its command line (digits folded), not by the
  caller. 20 bundles a minute for hits that do not
  act. At load level 2 the memory dump is cut to 16 KiB.

**Events** (category `memforensics`)

| Type | Severity | Fields |
|---|---|---|
| `rce.intercepted` | 9 | the verdict acts; see below |
| `rce.storm` | 8 | a combination hit after `max_actions_per_minute` is used up; the process is resumed, not acted on; one event a minute |
| `rce.suspect` | 6 | a signal that did not act on its own |
| `memf.recovery` | 5 | `unclean_stop`, `resumed`, `gone`; at start after an unclean stop |
| `agent.tamper` | 9 | `kind` (`signal`, `ptrace`, `vmwrite`, `bpf`, `bpf_detached`, `unknown`), `pid`, `uid`, `comm`, `target`, `tree` |
| `memf.rate_limited` | 4 | `count`, `window_sec`, `per_key` |
| `memf.watchdog` | 6 | `pid`, `reason`, `resumed` |
| `memf.blind` | 7 | `lost`, `total`; ring records lost, at most once a minute |

- `rce.*` fields: `mode`, `tier`, `hook`, `signals`, `prior`, `pid`, `tid`,
  `ppid`, `uid`, `euid`, `comm`, `pcomm`, `start_time`, `nr`, `ip`, `sp`,
  `ret`, `flags`, `origins`, `verdict`, `frozen` (`kernel`, `agent` or `no`),
  `frozen_ms`, `protected`, `would`, `enforce`, `load_shadow`,
  `configured_mode`, `load_level`, `service_name`, `tree`,
  `exe {path, sha256, copy}`, and `bundle {id, sha256, size, truncated}` or
  `bundle_error`. An S8 exec adds `cmdline` (at most 512 bytes); a hit judged
  against the learned behaviour adds `learned` (`destination`, `state`
  learning, known, new or full, `new_destination`, `reason`, `web_service`,
  `children`, `children_state`, `new_programs`, `kernel_combo_taken_back`).
- Egress hits (S7, S11) have `pid` 0 and name the service, destination and
  port.
- The load guard, not this collector, sends `memf.mode` (category `memf`,
  severity 7 for shadow, else 4) when enforce mode drops to shadow under load
  and back.

**Inventory `memforensics`:** `mode`, `configured_mode`, `control`, `tier`,
`load_shadow`, `load_reason`, `enforce`, the probe details (`flavour`,
`hooks`, `egress`) or, at tier C, `reason`, `audit`, `audit_rules`,
`scan_interval_sec` and `scan_every_sec` (the interval in force); also
`learned` (counts, `store_full`, `kernel_combos_taken_back` and up to 64 entries
of each list), `web_users`, `protected`, `unclean_stop`,
`kernel.unprivileged_bpf_disabled` and 27 `counts`.

**Metrics:** none.

**Command:** `memf.set {mode, egress}`. `mode` is `off`, `shadow`, `enforce`
or `config` (back to agent.conf); `egress` is a list of allowlist lines or
`config`. Returns the overrides in force and `changed`. Egress lines are
checked (up to 300 characters, ports 1-65535, at most 8 ports).

## scripts

Runs local check scripts that an administrator puts on the host, and sends
their output as events and metrics. The server cannot send code.

- **Files:** `collectors/scripts.hpp`, `scripts.cpp`.
- **Lane:** Scripts. Registered only when `collectors.scripts.enabled` is
  true.
- **Timing:** first tick after 2 s. Every 100 ms while a script runs,
  otherwise when the next one is due (20 ms to 1 s). The folder is read again
  every 30 s. A new script first runs after 10 s plus 1 s for each script
  before it (up to 29 s), then every `interval_sec`.

**Config** (`collectors.scripts`)

| Key | Default | Values |
|---|---|---|
| `enabled` | true | |
| `dir` | `/etc/eclipse-agent/scripts.d` | absolute path, no `.` or `..` |
| `max_parallel` | 4 | 1-16 |

**Sidecar `NAME.json`** (optional; block comments allowed; unknown keys
refused)

| Key | Default | Values |
|---|---|---|
| `enabled` | true | |
| `interval_sec` | 300 | 10-86400 |
| `timeout_sec` | 30 | 1-600, not more than `interval_sec` |
| `user` | `eclipse-script` | a user name; `root` is allowed |
| `args` | `[]` | up to 16 strings of 256 bytes |
| `description` | `""` | up to 200 bytes |

- **File names:** `NAME` or `NAME.EXT`, with `NAME` of 1-32 characters
  `a-z 0-9 _` and `EXT` of 1-8 characters. Dot files, editor and package
  leftovers (`~`, `.dpkg-`, `.ucf-`, `.swp`, `.bak`, `.orig`, `.tmp`) are
  skipped. `error`, `refused` and `changed` are reserved. At most 64 scripts
  of 1 MiB each.

**Safety checks** (before every run)

- Every folder from `/` down to `dir` is owned by root, is not a symlink, and
  is not writable by group or others.
- The script and sidecar are regular files owned by root, not writable by
  group or others, and not setuid or setgid. They are opened without following
  symlinks, and the checked file is the one that runs (`execveat` on the open
  descriptor).
- The run-as user must be able to read and run the file. A uid-0 account not
  named `root` is refused. A non-root agent can only run scripts as itself.
- The child gets its own process group, a fixed environment (`PATH`,
  `LC_ALL=C`, `HOME=/`, `ECLIPSE_SCRIPT`, `ECLIPSE_SCRIPT_FILE`,
  `ECLIPSE_SCRIPT_TIMEOUT` and a few more), stdin from `/dev/null`, cwd `/`,
  umask 077, no core dumps, and no inherited descriptors. It is killed if the
  agent dies, and the whole group is killed on timeout or too much output.

**Output** (one JSON object per line on stdout)

- `{"event": "SUFFIX", "severity": 0-15, "message": "...", "fields": {...}}`
  becomes event `script.NAME.SUFFIX` (category `script`, default severity 3)
  with `fields.script` added.
- `{"metric": "NAME", "value": N}` becomes metric `script.NAME.METRIC`. The
  script decides the unit.
- Per run: 256 KiB of output, 1000 lines of up to 16 KiB, 100 events, 100
  metrics, 32 fields per event (keys up to 40 characters, strings and messages
  up to 1024). These limits are fixed in the code.

**Agent events** (category `script`)

| Type | Severity | Fields |
|---|---|---|
| `script.error` | 4 | `script`, `reason` (`invalid_line`, `too_many_events`, `too_many_metrics`, `timeout`, `too_much_output`, `exit`, `killed`, `exec_failed`, `more_errors`), `detail`, `sha256`, and the line, exit code, signal or stderr tail (up to 4 KiB); at most 5 a run |
| `script.changed` | 4 | `script`, `file`, `action` (`added`, `modified`, `removed`), `sha256`, `previous_sha256`, `config_sha256`, `user` |
| `script.refused` | 6 | `script`, `file`, `reason`; once per change of reason. An unsafe folder is reported with `script: ""` and `path` |

**Inventory `scripts`:** `dir`, `present`, `ok`, `refused`, `problem`, and
`scripts`: `name`, `file`, `status` (`ok`, `refused`, `disabled`, `ignored`),
`reason`, `user`, `interval_sec`, `timeout_sec`, `description`, `sha256`,
`running`, and after a run `last_run`, `duration_ms`, `exit_code`, `result`,
`events`, `metrics`, `errors`, `last_error`.

**State:** `scripts.hashes` (`{name: {sha256, config}}`), used for
`script.changed`.

**Commands:** none.

## Notes

- **Two eBPF objects.** `edr` and `memforensics` load separate eBPF objects
  on separate lanes. If one fails to load, the other keeps running, and each
  reports its probes and errors in its inventory section. A build without
  eBPF runs both without probes: `edr` reports `built without eBPF support`
  and `memforensics` falls back to tier C.
- **Crash messages are sent once.** While `crashes` is on, `syslog` drops the
  same messages.
- **Secrets.** Log messages, command arguments, database values and memory
  evidence are masked before they leave the host, as described in each
  section. Database and Tomcat password files must be mode 0600.
- **Fuzzing.** The parsers that read untrusted input have libFuzzer targets in
  `agent/fuzz/`: `fuzz_logs` (ssh, syslog, web logs), `fuzz_crash`,
  `fuzz_smart`, `fuzz_elf` (memsec), `fuzz_procfs`, `fuzz_web_status`,
  `fuzz_http`, `fuzz_binlog`, `fuzz_pgoutput`, `fuzz_sql`, `fuzz_dns`,
  `fuzz_memforensics`, `fuzz_payload`, `fuzz_scripts` and `fuzz_config`. See
  [FUZZ.md](FUZZ.md).
- **Wire format.** Event, metric, inventory and command framing is in
  [PROTOCOL.md](PROTOCOL.md).

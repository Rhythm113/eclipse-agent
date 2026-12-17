<!--
  Eclipse - Security Operations Center
  Author: Rhythm113
-->
# Eclipse Agent Protocol v1

Author: Rhythm113

This document is the single source of truth for the agent <-> server wire protocol. The C++ agent
(`agent/src/transport/`) and the Go server (`server/internal/proto/`) both implement it.

## 1. Transport

- TCP, server port 8443 by default. Only the agent dials; the agent never listens. Agents that
  cannot reach 8443 may use the WebSocket transport of section 6 instead.
- TLS 1.3 only. Server certificate is issued by the Eclipse private CA, has EKU serverAuth and SANs
  for every name/IP agents use to reach it.
- Two kinds of connections on the same port:
  - Enrollment connection: no client certificate. Only `ENROLL_REQ` is accepted, then the server closes.
  - Agent connection: client certificate issued by the Eclipse CA (EKU clientAuth, CN = agent id).
    The server also checks that the certificate serial matches the one stored for that agent and that
    the agent is not removed.

## 2. Frame format

All integers are big endian.

```
+----------------+----------------+------------+------------------------+
| length  (u32)  | channel (u16)  | type (u8)  | payload (length-3 B)   |
+----------------+----------------+------------+------------------------+
```

- `length` counts the bytes after the length field: 2 + 1 + payload length.
- `3 <= length <= 1048579` (payload at most 1 MiB). Anything else is a protocol error and the peer
  closes the connection without reading further. The length is validated before any allocation.
- `channel` 0 = control, 1 = telemetry. 2..65535 are emergency SSH streams opened with `CHAN_OPEN`
  (section 4.7).
- Payload is UTF-8 JSON (an object) for every type defined below, except channel data frames.
- Timestamps (`ts`) are integers, milliseconds since the Unix epoch, UTC.

## 3. Message types

| Code | Name           | Direction | Channel | Payload |
|------|----------------|-----------|---------|---------|
| 0x01 | ENROLL_REQ     | A -> S    | 0       | `{token, csr_pem, hostname}` |
| 0x02 | ENROLL_RESP    | S -> A    | 0       | `{ok, agent_id, status, cert_pem, ca_pem, link_key, command_key, command_key_sig, error}` |
| 0x10 | HELLO          | A -> S    | 0       | `{protocol, agent_version, hostname, boot_id, emergency_ssh, link_key}` |
| 0x11 | HELLO_ACK      | S -> A    | 0       | `{status, server_version, heartbeat_sec, metrics_sec, inventory_sec, link_key, command_key, command_key_sig}` |
| 0x12 | HEARTBEAT      | A -> S    | 0       | `{ts}` |
| 0x13 | HEARTBEAT_ACK  | S -> A    | 0       | `{ts, load}`, `load` 1 to 3 only when the server is busy (4.6) |
| 0x14 | FORGET         | A -> S    | 0       | `{reason}`, in place of `HELLO` (section 4.2) |
| 0x15 | FORGET_ACK     | S -> A    | 0       | `{agent_id, status:"removed"}` |
| 0x20 | INVENTORY      | A -> S    | 1       | `{ts, host:{...}}` see 4.1 |
| 0x21 | METRICS        | A -> S    | 1       | `{seq, samples:[{ts, name, value}]}` |
| 0x22 | EVENTS         | A -> S    | 1       | `{seq, spooled, events:[{ts, category, type, severity, fields, raw}]}` |
| 0x23 | BUNDLE         | A -> S    | 1       | binary: u16 BE header length, JSON header `{id, ext, size, offset}`, file bytes (4.6) |
| 0x24 | BUNDLE_ACK     | S -> A    | 1       | `{id, ext, next_offset, have, done, error}` |
| 0x2F | ACK            | S -> A    | 1       | `{seq, load}` |
| 0x30 | COMMAND        | S -> A    | 0       | `{id, name, args, env, sig}` see 4.8 |
| 0x31 | COMMAND_RESULT | A -> S    | 0       | `{id, ok, error, data}` |
| 0x40 | CHAN_OPEN      | S -> A    | 0       | `{channel, kind:"ssh"}`; the agent answers on 0 with `{channel, ok, error}` |
| 0x41 | CHAN_DATA      | both      | N       | raw bytes of channel N (not JSON), at most 64 KiB |
| 0x42 | CHAN_CLOSE     | both      | 0       | `{channel, reason}` |
| 0x7F | ERROR          | both      | 0       | `{code, message}`, sender closes after it |

Unknown types on an established agent connection are ignored (forward compatibility); unknown
types on an enrollment connection are a protocol error.

## 4. Flows

### 4.1 Enrollment

1. Admin on the server: `eclipse enroll token create --expires 24h --uses 1` prints a token and the
   CA fingerprint (`SHA256:<hex of SHA-256 over the CA certificate DER>`). The one-line install
   (`eclipse enroll command`, or Add agent on the dashboard) creates a one-use, one-hour token and
   puts it and the fingerprint into the install command and script (INSTALL.md section 3).
2. Agent: `eclipse-agent enroll --server soc.example.local:8443 --token <T> --ca-fingerprint SHA256:<hex>`.
3. Agent opens TLS without a client certificate. It finds the CA certificate in the chain the server
   sends (leaf + CA), checks its fingerprint against the pinned value, then verifies the leaf against
   that CA with purpose sslserver and the hostname from `--server`. Any mismatch aborts.
4. Agent generates an EC P-256 key locally and sends `ENROLL_REQ` with a PEM CSR.
5. Server checks the token (hash compare, not expired, uses left), creates the agent record
   (status `pending`, or `active` if the token was created with `--auto-approve`), signs a client
   certificate (CN = agent id, EKU clientAuth, 2 years) and returns `ENROLL_RESP`. Its `status` is
   `active` when the token approved the agent and `pending` otherwise; the agent only prints it, the
   session (4.2) is what decides.
6. Agent checks the response (agent id is 32 hex digits, the certificate matches its key, the returned
   CA matches the pin), then writes `ca.pem`, `agent.key` (0600), `agent.crt` and `enrollment.json`
   (`{server, agent_id, enrolled_at}`, 0600) into its state directory. A non-empty `server` in the
   agent config overrides the address recorded there.

### 4.2 Session

1. Agent connects with its client certificate, verifies the server against `ca.pem` (purpose sslserver,
   hostname check).
2. Agent sends `HELLO`. Server answers `HELLO_ACK`:
   - `status = "active"`: agent starts streaming.
   - `status = "pending"`: agent keeps the connection, sends only heartbeats; the server sends a new
     `HELLO_ACK` with `active` when an admin approves it.
   - Rejected or removed agents get `ERROR` with code `rejected` or `removed` instead of a
     `HELLO_ACK`, and the server closes. The agent retries after 5 minutes.
3. Agent sends `INVENTORY` right after activation and every `inventory_sec`.
4. Agent sends `METRICS` every `metrics_sec` and `HEARTBEAT` every `heartbeat_sec`.
5. Server marks an agent offline when nothing arrives for 3 x `heartbeat_sec`.
6. On any error the agent reconnects with exponential backoff (1 s doubling to 60 s, plus 0-25 % jitter).

`eclipse-agent forget` (run by `install-agent.sh --remove`) connects with the client certificate
and sends `FORGET` instead of `HELLO`. The server marks that agent `removed`, as
`eclipse agents remove` does (its data is kept, its certificate is refused from then on), audits
`agent.forget`, answers `FORGET_ACK` and closes. A removed or rejected agent gets the same answer, so
it can only ever remove itself.

### 4.3 Inventory host object

```json
{
  "hostname": "web01",
  "os_name": "Ubuntu",
  "os_version": "24.04.1 LTS (Noble Numbat)",
  "os_codename": "noble",
  "kernel": "6.8.0-45-generic",
  "arch": "x86_64",
  "cpu_model": "Intel(R) Xeon(R) Silver 4210R CPU @ 2.40GHz",
  "cpu_cores": 8,
  "mem_total_bytes": 16777216000,
  "swap_total_bytes": 2147483648,
  "boot_time": 1762650000000,
  "ips": ["10.0.0.5"],
  "agent_version": "0.1.0",
  "emergency_ssh": {
    "enabled": true,
    "host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...",
    "initial_from_server": false,
    "master": {"set": true, "salt": "base64 without padding", "m": 65536, "t": 3, "p": 1,
               "sign_key": "base64 Ed25519 public key"}
  }
}
```

`emergency_ssh` is also sent in `HELLO` (Phase 6 agents; older agents leave it out). `host_key` is
`ssh-ed25519`, or `ecdsa-sha2-nistp256` on agents built against libssh older than 0.8 (Ubuntu
18.04); the server accepts only these two and connects with the pinned key's algorithm. `enabled` is
false when the config turns it off or the host key could not be made. `master` never carries the
hash itself, only what is needed to compute the proof in section 4.8. `sign_key` is missing for a
hash stored before signed rotation; such a master can only be changed on the host.

`os_codename` (Phase 7) is `VERSION_CODENAME` or `UBUNTU_CODENAME` from `/etc/os-release`. The
server uses it to pick the Ubuntu CVE feed for the host.

The universal agent (Phase 22) adds what it reads about the system:

- `os_id` is the os-release `ID`. `os_version_id` and `os_like` are `VERSION_ID` and `ID_LIKE`,
  sent only when set.
- `os_family` is `debian`, `rhel`, `fedora`, `amazon`, `suse`, `alpine`, `arch` or `other`,
  worked out from `ID` and `ID_LIKE`.
- `libc` is `musl` or `glibc VERSION`. It is left out when it cannot be told.
- `init` is `systemd`, `openrc` or `none`.
- `pkg_db` is `dpkg`, `rpm`, `apk` or `pacman`, or empty when none is found.

`mode` is the top-level web `mode` from `agent.conf` (`none` when off).

### 4.4 Inventory sections (Phase 1 and later)

The collectors add these optional keys to the host object. A missing key means the collector is off
or has not run yet. The agent re-sends the inventory when a section changes in a way that matters (a
mount appears, usage moves by a whole percent, a module loads, a session opens), at most every
30 seconds, and every `inventory_sec` regardless.

| Key              | Contents |
|------------------|----------|
| `storage`        | `filesystems: [{mount, device, fstype, slug, size_bytes, used_bytes, avail_bytes, used_pct, inodes_used_pct, readonly}]`, `devices: [{name, slug, size_bytes, rotational, model}]` |
| `smart`          | `available`, `error`, `checked_at`, `devices: [{name, type, slug, protocol, model, serial, firmware, capacity_bytes, health, temperature_c, power_on_hours, reallocated, pending, offline_uncorrectable, wear_pct, media_errors, critical_warning, standby}]` |
| `updates`        | `checked_at`, `last_apt_update`, `last_change: {ts, action, count, commandline}`, `pending`, `security`, `packages: [{name, from, to, security}]` (first 200), `reboot_required`, `reboot_packages`, `manager` (`apt`, `dnf`, `yum`, `zypper`, `apk` or empty), `security_known` (false for apk, which has no security metadata; `security` is then 0), `error` |
| `kernel_modules` | `count`, `tainted`, `taint_flags` (letters), `audit` (`active` or the reason it is off), `modules: [{name, size, instances, used_by, state, flags}]` |
| `logins`         | `source` (`journal`, `auth.log` or `none`), `sessions: [{user, line, host, since}]`, `recent: [{ts, user, line, host}]` (last 20 from wtmp) |
| `network`        | `interfaces: [{name, slug, mac, mtu, state}]`, `spike: {z, consecutive, warmup}`, `active_spikes: [{iface, metric}]` (`iface` is `all` for the host total), `tcp_source` (`sock_diag`, or `proc` when netlink failed and the agent reads `/proc/net/tcp*`) |

Phase 4 adds two sections on hosts with a web `mode` (see `INSTALL.md` section 3.1):

| Key              | Contents |
|------------------|----------|
| `web`            | `mode`, `updated_at`, `sessions: {ok, active, created, expired, lifetime_sec, lifetime_source, truncated, targets: [{path, versions, pools, lifetime_sec, ok, active, error, note}], list: [{id, path, versions, pools, size, last_used_ms, created_ms, vars, vars_ok}], listed, list_truncated}` (PHP; `id` is the first 12 hex digits of the SHA-256 of the session id, `vars` the names of the variables, never their values, at most 200 sessions, most recently used first), `php: {installs: [{version, sapis, fpm_binary, cli_binary, apache_module, apache_enabled, session: {SAPI: {save_handler, save_path, serialize_handler, lifetime_sec}}, pools: [{name, listen, session}]}], watched}` (PHP found on the host; `save_path` only for the files handler, `watched` empty means every version), `apache: {ok, url, busy, idle, slots, busy_pct, req_per_sec}`, `fpm: {ok, pools: [{pool, ...status}], errors}`, `tomcat: {ok, configured, apps: [{path, state, sessions, name}], sessions, threads: {busy, current, max}, heap: {used, total, max, used_pct}}`, `webroot: {root, files, new, modified, deleted, suspicious, duration_ms, recent_changes: [...]}` |
| `web_traffic`    | the last closed minute of the access log: `window_start`, `window_end`, `requests`, `rps`, `bytes_out`, `status: {1xx..5xx}`, `clients`, `top_clients`, `top_4xx_clients`, `top_5xx_paths`, `attacks`, `errors`, `spike: {active, baseline_rps, warmed_up}`, `logs: [{role, path, ok, lines}]` |

`web_traffic` is sent early for a minute with a 5xx burst, a scan, attack patterns or a running
spike, and when a followed log appears, rotates or goes away, so the tables the dashboard shows next
to an alert describe that minute. Session ids, cookies and query strings never leave the host:
sessions are counted, and paths in the tables are cut at the query string.

Phase 5 adds one section per enabled database monitor (see `INSTALL.md` section 3.2):

| Key              | Contents |
|------------------|----------|
| `db_mysql`       | `status` (`starting`, `streaming`, `error`; an error is retried with backoff up to 60 s), `server_version`, `position` (binlog `file:pos`), `identity` (`performance_schema` or `unavailable`), `problems: [text]` (settings that weaken the monitor), `dropped_events`, `tables`, `ignore_tables`, `error`, `vars: {binlog_format, binlog_row_image, ...}`, `last_event` (ms) |
| `db_postgresql`  | `databases: {<name>: {status, slot, publication, server_version, position (LSN), identity, wal_level, problems, publication_tables, without_full_identity: [table], without_trigger: [table], dropped_messages, tables, ignore_tables, error, slot_retained_bytes, last_event}}` |

Phase 20 adds to both sections the watch choice made on the Database page: `users`,
`ignore_users`, `managed` (true once `db.set` has stored a choice), `skipped_by_user` (changes left
out by the user filter) and `discovery: {at, databases: [{name, tables: [{name, rows}]}], users,
truncated, error}` (what the monitor account can see, `DATABASES.md`). `db_postgresql` also has
`sync_publication` and `sync` (the result of the last publication update) in each database.

A monitor re-sends its section when its status, error or problem list changes, and within a minute
after a new change, so the dashboard shows the last change and position without waiting for the
next full inventory.

Phase 20 adds two sections:

| Key              | Contents |
|------------------|----------|
| `commands`       | `enabled`, `scope` (`all` or `root`), `max_per_minute`, `source` (`ebpf`, `audit`, `off` or `none`), `reason` (why neither eBPF nor audit works), `audit` (the audit state), `rules` (true when the agent's audit rules are loaded), `sent`, `suppressed`, `pending`, `sessions: [{session, user, tty, addr, service, first, last, opened, commands}]` (open login sessions; `COMMANDS.md`) |
| `syslog`         | the settings `enabled`, `min_priority`, `facilities`, `programs`, `ignore_programs`, `max_per_minute`, then `source` (`journal`, `file`, `off` or `none`), `file` (the file followed in file mode), the counters `sent`, `filtered`, `duplicates`, `suppressed`, and `seen: [{program, count}]` (the 30 busiest programs; `SYSLOG.md`) |

Phase 7 adds two sections (see `INSTALL.md` section 3.4):

| Key              | Contents |
|------------------|----------|
| `memsec`         | `scanned_at`, `kernel: [{id, value, want, ok, severity, note}]` (severity and note only when not ok), `kernel_weak`, `binaries: [{path, comm, pids, uid, deleted, listen: ["tcp/80", ...], exposed, bits, static, pie, relro, canary, nx, execstack, rwx, fortify, fortified, fortifiable, rpath, runpath, weak: [name], error}]` (listening and weak first, at most `max_binaries`), `summary: {binaries, weak, listening, weak_listening, unreadable}` |
| `packages`       | `format` (`dpkg`, `rpm`, `apk`, `pacman` or `unknown`; with `unknown` the list is empty), `digest` (SHA-256 of the sorted list), `count`, `truncated`, `updated_at`, `list: [[name, version, arch], ...]` (at most 8000) |

`canary` is `"unknown"` when the binary has no symbol table. `weak` names the missing protections,
worst first: `execstack` or `no-nx`, `rwx-segment`, `no-canary`, `no-pie`, `no-relro` or
`partial-relro`, `no-fortify`, `rpath`, `runpath`. A search path is only listed when it is empty, relative or outside `/usr`,
`/lib*`, `/opt` and `/snap` (`$ORIGIN` is accepted). `exposed` means a socket bound to a non
loopback address. `memsec` is re-sent when a kernel setting or the weak list changes.

`packages` carries `list` only in the first inventory of a connection and when `digest` changes;
otherwise it has `digest` and `count` alone and the server keeps the list it has. The server stores
the list apart from the inventory (at most 20000 packages per host) and drops invalid entries,
setting `rejected` to their count.

Phase 14 adds the EDR sensor state (see `EDR.md` section 9):

| Key              | Contents |
|------------------|----------|
| `edr`            | `available`, `kernel`, `btf`, `learning`, `profile_version`, `profile_entries`, `probes: [{name, attached, error}]`, `drops`, `suppressed`, `learn_items`, `learn_overflow`, `reason` (only when not available) |

`edr` is missing when `collectors.edr.enabled` is false. It is re-sent when learning, the profile
or a probe changes.

Phase 16 adds the DNS query logging state (see `EDR.md` section 14.3), sent by every agent:

| Key              | Contents |
|------------------|----------|
| `dns`            | `enabled`, `available`, `active`, `probes: [{name, attached, error}]`, `sent`, `suppressed`, `tracked`, `unparsed`, `error` (only when not available) |

`dns` is re-sent when `enabled`, `available` or `active` changes.

Phase 11 adds the custom scripts state (`COLLECTORS.md`, scripts):

| Key              | Contents |
|------------------|----------|
| `scripts`        | `dir`, `present`, `ok`, `refused` (counts), `problem` (only when the folder cannot be used), `scripts: [{name, file, status, reason, user, interval_sec, timeout_sec, description, sha256, running, last_run, duration_ms, exit_code, result, events, metrics, errors, last_error}]`. `status` is `ok`, `refused`, `disabled` or `ignored`; an ignored file has only `name`, `file`, `status` and `reason`. The run fields appear after the first run. |

Phase 23 adds the memory forensics and load states (`MEMFORENSICS.md`):

| Key              | Contents |
|------------------|----------|
| `memforensics`   | `mode` (the mode in force: `off`, `shadow` or `enforce`), `configured_mode` (agent.conf), `control` (the `memf.set` override, as in its answer), `tier` (`A`, `B`, `C`, or null when off), `load_shadow` and `load_reason` (enforce held back as shadow under load), `enforce: {block_ttl_sec}` (in enforce only). With eBPF: `flavour`, `creds`, `find_vma`, `fallback`, `hooks: [{name, attached, error, via}]`, `egress: {loaded, with_pid, attached, services, error, config_error}`. At tier C instead: `reason`, `audit`, `audit_rules`, `audit_rules_error`, `scan_interval_sec`. Then `web_users`, `protected` (count), `unclean_stop`, `kernel: {unprivileged_bpf_disabled}` and `counts` (27 counters since start, such as `hits`, `intercepted`, `frozen`, `killed`, `blocked`, `egress_denied`, `drops`) |
| `load`           | `level` (0 to 3), `reason`, `auto` (automatic levels on), `auto_level`, `manual` (the `load.set` level and when it ends), `windows`, `memf_shadow`, `under_load`, `measures` (the last value of each measure), `ts`, and `last_shed` after the first shed |

`memforensics` is re-sent when anything but the counters changes, `load` when the level or the
shadow state changes.

Phase 26 adds the host profile:

| Key              | Contents |
|------------------|----------|
| `profile`        | `name` (`minimal`, `standard` or `full`), `chosen` (`auto` or a name, from agent.conf or `profile.set`), `mem_total_mb`, `stretch_pct` (periodic collector intervals in percent), `sink_events`, `edr_ring_kb`, `memf_ring_kb` |

PLAN 14.23 adds the privilege separation state, sent by every agent from 0.1.4 on:

| Key              | Contents |
|------------------|----------|
| `privsep`        | `net_running`, `net_restarts`, `command_key` (a command key is pinned), `link`, `transport`, `net: {uid, cap_eff, no_new_privs, seccomp, namespaces}` while net runs, `error`. Stage 2 (14.23.2) adds `bpf: {running, restarts, caps, caps_why, landlock_abi, pins, tracepoint_ids, pid, uid, cap_eff, no_new_privs, seccomp, namespaces, error}` for the eBPF loader, on agents that run as root. Stage 3 (14.23.3) adds `collect: {running, restarts, pid, uid, cap_eff, no_new_privs, seccomp, namespaces, requests, refused, last_refusal, allowlist, error}` for the collect process. The network process adds this key, `emergency_ssh` and `mode` to the inventory collect sends, and drops any copy of them from collect |

`caps` names the capabilities the bpf process holds (`cap_bpf,cap_perfmon,cap_net_admin`, or
`cap_sys_admin,cap_net_admin` on kernels without CAP_BPF) and `caps_why` says why. A bpf process
that died is started again after 1 to 60 s; each time the agent raises `agent.privsep.restart`
(severity 6, `{process, reason}`), and the eBPF probes are off until it is back. A collect
process that died is restarted the same way (`process` "collect"); what it had not yet sent is
lost. The network process drops events from collect whose type starts with `agent.privsep.`,
`agent.command`, `ssh.emergency.` or is `agent.stop`: only the broker sends those.

`health` is `passed`, `failed` or `unknown`. Times are Unix milliseconds. `slug` is the token the
metric names below use for that mount, disk or interface: lower case `[a-z0-9_]`, `/` becomes `root`.

### 4.5 Metric names

`METRICS` carries numeric samples. The names, units and periods are listed in `API.md` section
6.1, next to the API that charts them.

### 4.6 Events

`EVENTS` carries discrete things that happened. `category` matches `[a-z0-9_.-]{1,32}` and `type`
`[a-z0-9_.-]{1,64}` (64 since Phase 11, for `script.NAME.SUFFIX`),
`fields` is a JSON object (the server replaces one larger than 16 KiB with `{"truncated": true}`),
`raw` is the original log line when there is one (max 8 KiB). Every event type with its severity
and fields is listed in `API.md` section 6.2.

Phase 16 adds the `dns` category: `dns.query` (severity 1, `fields {qname, qtype, path, comm,
pid, uid, user, server, port, proto, count}`, one per unique program, name and type per 10
minutes) and `dns.suppressed` (severity 2, `fields {dropped, limit_per_minute}`, at most once a
minute). See `EDR.md` section 14.2.

Phase 23 adds the `memforensics` and `memf` categories (`MEMFORENSICS.md`). An `rce.intercepted`
event announces its evidence in `fields.bundle {id, sha256, size}` (the memory bundle, `id`
matching `^\d{13}-\d{1,10}-\d{1,7}$`) and `fields.exe {copy, sha256}` (a copy of the program).
The agent then sends each file as `BUNDLE` frames on channel 1: an offer with `offset` 0 and no
bytes, then chunks of at most 256 KiB at the offset the server asked for. `ext` is `emfb` (the
bundle, at most 4 MiB) or `exe` (the program, at most 32 MiB). Each frame gets a `BUNDLE_ACK`
with `next_offset`; `have` says the server already holds a file with that SHA-256 (nothing more
is sent), `done` that the file is complete and checked. The server takes only files an event
announced, with that SHA-256 and size: anything else is answered with `error` (`unknown` for a
file no event has announced yet, which the agent offers again later; a wrong hash or size drops
what was received). An upload cut by a reconnect goes on from `next_offset`. A file still not
complete 30 minutes after its event is marked missing.

Heavy load (Phase 23, D163): when the server is busy, `HEARTBEAT_ACK` and `ACK` carry `load`, the
highest that applies: 1 when this agent sent more than 80 % of the frame rate of section 5 over
10 s, 2 when a batch waited more than 1 s for an ingest slot in the last 30 s, 3 when a batch was
refused a slot in the last 60 s. The agent holds at least that level for 60 s. `EVENTS` from the
agent's disk spool carry `spooled: true`. The server acknowledges a batch whose events it stored
in the last 30 minutes (the first 8 bytes of the SHA-256 of its `events` array, the last 1024
batches of each agent) without storing it again, so a batch resent after the 30 s ack timeout or
from the spool is not counted twice.

### 4.7 Emergency SSH channels (Phase 6)

1. The server picks a free channel number N (2 and up) and sends `CHAN_OPEN {channel:N, kind:"ssh"}`
   on channel 0.
2. The agent answers `CHAN_OPEN {channel:N, ok:true}`, or `ok:false` with an `error` (agent not
   active, invalid channel number, unsupported kind, disabled, no host key, channel already open,
   too many emergency sessions). At most `max_sessions` (default 4) channels are open at once.
3. Both sides then send `CHAN_DATA` frames on channel N. The bytes are an SSH-2 connection: the
   agent runs a libssh server, the Eclipse server is the client. The server checks the host key
   against the one it pinned (first `host_key` seen over the mTLS link) and authenticates with the
   master password (SSH password auth). One session channel with pty, shell and window-change is
   served; exec, subsystems and forwarding are refused.
4. Either side ends the stream with `CHAN_CLOSE {channel:N, reason}` on channel 0. A lost agent
   connection closes every channel. Data that arrives for a closed channel is dropped.

Failed logins are counted on the agent: `max_failures` (5) within `failure_window_sec` (900) lock
every emergency login for `lockout_sec` (900). The count is kept in memory.

### 4.8 Commands

`COMMAND {id, name, args}` asks the agent to do one thing; it answers `COMMAND_RESULT {id, ok,
error, data}` with the same `id` (at most 64 bytes). Unknown names get `ok:false, error:"unknown
command"`. The server queues commands for offline agents and sends them after `HELLO_ACK active`;
an agent must treat a repeated command as idempotent. Host actions (Phase 21, below) are the
exception: they are sent only to a connected agent, never queued, and expire 2 minutes after
they were created (D93), so an action that arrives late cannot end the wrong session.

#### Signed commands (PLAN 14.23 D265, D282, D283)

On the agent the link runs in a process of its own, user `eclipse-net`, with no capability; the
root part of the agent acts on a command only when the server signed it, so a taken-over network
process cannot act on the host. Every `COMMAND` carries two more fields:

- `env`: base64 (standard, with padding) of the bytes
  `"eclipse/cmd/v1" 0x00 agent_id 0x00 id 0x00 name 0x00 args 0x00 issued_at 0x00 expires_at`,
  where `args` are the exact JSON bytes the server sends in `args` and the times are Unix
  seconds in decimal.
- `sig`: base64 of the Ed25519 signature of those bytes by the server's command key.

The agent takes `id`, `name` and `args` from `env`, never from the outer fields, so no canonical
JSON form is needed. It refuses, with `ok:false` and an `agent.command.rejected` event (severity 8,
6 when it has no key yet), a command that is unsigned, carries a wrong signature, names another
agent, has an outer `name` or `id` other than the signed one, lives longer than 300 s
(`expires_at - issued_at`), expired more than 120 s ago or was issued more than 120 s in the
future. The server signs when it sends, with a lifetime of 120 s, so a setter queued for an
offline agent gets a fresh envelope. An `id` the agent already ran is answered with the stored
result and not run again; the agent keeps ids for 15 minutes. Only `host.list` needs no
signature. Without a command key every other command is refused with "this server does not
sign commands; update the server".

The command key is an Ed25519 key of its own (`data_dir/command.key` on the server).
`ENROLL_RESP` and `HELLO_ACK` carry it as `command_key` (`ed25519:` + base64 without padding)
with `command_key_sig`, base64 of the link key's signature over `"eclipse/cmdkey/v1" 0x00` and
the 32 key bytes. The agent takes the key from enrollment, or from `HELLO_ACK` when the signature
checks against the server link key the agent pinned while it ran as root; a new key with a good
signature replaces the old one.

The commands are `master.set`, `edr.set` (Phase 14), `dns.set` (Phase 16) and, from Phase 20,
`cmd.set`, `syslog.set`, `db.set` and `db.discover`, described in that order below, followed by
the Phase 21 host actions `host.list`, `ssh.kill`, `tcp.kill`, `net.block`, `net.unblock`,
`php.kill` and `pkg.update`, the Phase 23 commands `memf.set` and `load.set`, and the Phase 26
command `profile.set` at the end.

`master.set` takes `args {hash, sign_key, proof}`:

- `hash` is `$argon2id$v=19$m=M,t=T,p=1$SALT$KEY` (base64 without padding, salt 16 to 64 bytes,
  memory 19 to 256 MiB, 2 to 10 passes). The agent uses it to check login passwords.
- `sign_key` is the base64 Ed25519 public key that will check the next rotation. Its private key
  is derived from the same password, never stored anywhere:
  `seed = Argon2id(password, SHA-256("eclipse/master/sign/v2" 0x00 SALT)[0..16], same m, t, p, 32)`.
- `proof` is 128 hex digits, an Ed25519 signature by the current signing key over
  `"eclipse/master/v2" 0x00 agent_id 0x00 current_sign_key 0x00 hash 0x00 sign_key`
  (keys in base64 without padding). The agent checks it with the public key it stored with the
  current hash. With no master set the proof is empty, and the agent accepts the record only when
  `initial_from_server` is true (off by default).
- The agent stores `hash` and `sign_key` in `state_dir/master.hash` (two lines, mode 0600).

Neither the agent nor the server holds anything that can sign a rotation: the stored hash and the
public key are not enough, and an old proof names the key it replaced, so it is useless once that
key has changed. The server keeps the command arguments only until the agent answers.

- Sending the hash that is already set succeeds without a change.
- `data` on success is the new `master` object of section 4.3.

A wrong proof raises `ssh.emergency.master_rejected` (8); a refused first password (with
`initial_from_server` off) raises it at 6. A change raises `ssh.emergency.master_changed`.

`edr.set` takes `args {learning, profile}`, both optional:

- `learning` (true or false) switches learning mode. While it is on, the agent sends the unique
  behaviour it saw as an `edr.learn` event every 5 minutes: `fields {from, to, items: [{kind, key,
  count, first, last, samples}], overflow}` with at most 100 items per event (more events follow
  for the same period). The server stores these in the EDR item list, not with the events.
- `profile` is the signature profile of `EDR.md` section 6; `null` removes it.
- The agent checks the whole request before it changes anything and keeps the result in
  `state_dir/edr.json` (mode 0600).
- `data` on success is `{learning, profile_version, profile_entries}`. Errors name the problem,
  for example `learning must be true or false`, `profile must be an object`, `version must be a
  positive integer`, `profile has more than 4000 entries` or `EDR is disabled in the agent
  configuration`.

`dns.set` takes `args {enabled}` and switches DNS query logging (`EDR.md` section 14):

- `enabled` (true or false) is required. The agent keeps it in `state_dir/dns.json` (mode
  0600); until the first `dns.set` the agent uses `collectors.dns.enabled` from `agent.conf`
  (default false). The server re-sends the state it wants after every `HELLO_ACK active`, and the
  agent applies the latest one.
- `data` on success is `{enabled}`. Errors: `enabled must be true or false`, `DNS logging is
  unavailable: REASON` (turning it on where the probes cannot run, for example `built without
  eBPF support` on Ubuntu 18.04) and `cannot store dns.json: ...`. Turning it off always
  succeeds.

`cmd.set` takes `args {enabled, scope, max_per_minute}`, every key optional, and changes command
monitoring (`COMMANDS.md`):

- `scope` is `all` (every logged-in user, the default, D90) or `root`; `max_per_minute` is 10 to
  10000.
- The agent keeps the merged settings in `state_dir/commands.json` (mode 0600), which wins over
  `collectors.commands` in `agent.conf`. `data` on success is `{enabled, scope, max_per_minute}`.
- Errors: `command monitoring is unavailable`, `arguments must be an object`, `enabled must be
  true or false`, `scope must be all or root`, `max_per_minute must be 10 to 10000`, `unknown
  setting NAME` and `cannot save the settings: ...`. Nothing is stored when any key is wrong.

`syslog.set` takes `args {enabled, min_priority, facilities, programs, ignore_programs,
max_per_minute}`, every key optional, and changes syslog forwarding (`SYSLOG.md`):

- A list replaces the stored list; it does not add to it.
- The agent keeps the merged settings in `state_dir/syslog.json` (mode 0600), which wins over
  `collectors.syslog` in `agent.conf`. `data` on success is the six settings.
- Errors: `syslog forwarding is unavailable`, a setting that is out of range, and
  `cannot save the settings: ...`.

`db.set` takes `args {engine, tables, ignore_tables, users, ignore_users, reset}` and stores which
tables and accounts a database monitor watches (`DATABASES.md`):

- `engine` (`mysql` or `postgresql`) is required. A list marks the choice as `managed`;
  `reset: true` drops the stored choice so `agent.conf` applies again.
- The agent keeps the choices of both engines in `state_dir/databases.json` (mode 0600) and looks
  at the server again after a change. `data` on success is `{managed, tables, ignore_tables,
  users, ignore_users}`.
- Errors: `database monitoring is off in the agent configuration`, `engine must be mysql or
  postgresql`, `unknown setting NAME` and `cannot save the choice: ...`.

`db.discover` takes `args {}` or `{engine}` and asks the monitors to list the databases, tables and
accounts again. `data` is `{discovering: [engine]}`; the result arrives in the `discovery` key of
the monitor's section.

**Host actions (Phase 21, ACTIONS.md).** The agent runs them one at a time on a worker thread
(at most 16 waiting) so the session keeps reading. Every action except `host.list` takes the
optional `by` (the admin, 64 characters) and `reason` (200 characters), which the agent copies
into the `action.*` event it raises (API.md section 6.2). The agent cannot check who asked: see
HARDENING.md section 4.7.

`host.list` takes `args {}`. `data` is the live view of the host, never stored by the server
(D94): `{ssh_sessions, connections, connections_total, connections_truncated, tcp_error, blocks,
firewall, updates, php_sessions, ts}`, with the fields of API.md section 3.18 (at most 200 SSH
sessions and 1000 connections; times in Unix ms).

`ssh.kill` takes `args {pid, start}`: `pid` is the session's sshd process and `start` its start
time in clock ticks since boot (`/proc/PID/stat` field 22), so a reused pid is never hit. The
agent sends SIGKILL to that process and every process under it. `data` is `{user, processes}`.
Errors: `pid and start are required`, `refusing to end the agent itself`, `this SSH session has
ended`, `not allowed to signal the session (needs CAP_KILL)`.

`tcp.kill` takes `args {local, lport, remote, rport, block_minutes}` and ends that one TCP
connection with SOCK_DESTROY (netlink sock_diag, CAP_NET_ADMIN). With `block_minutes` the remote
address is then blocked as by `net.block`; a failed block does not undo the kill and is reported
as `block_error` in `data` and the event. Errors: `local, lport, remote and rport are required`,
`this connection has ended`, `this is the agent's own connection`.

`net.block` takes `args {address, minutes}` (1 to 43200) and blocks one IPv4 or IPv6 address,
at most 500 at a time. With ufw active the agent runs `ufw prepend deny from ADDRESS` through
`systemd-run` (ufw writes `/etc/ufw`), or directly on a host without systemd (OpenRC, no
sandbox); otherwise it loads its own nftables table `inet eclipse_block` (one timed set per
family, dropped in the input hook). The blocks are kept
in `state_dir/blocks.json`; the agent removes each one when its time is up (`action.net.
block_expired`) and loads the nftables ones again after a restart. `data` is `{address, until,
via}`. Errors: `this is the Eclipse server's address; blocking it would cut the agent off`,
`minutes must be between 1 and 43200`, `too many blocks (500); remove some first`, `neither ufw
nor nft (nftables) is installed`, `ufw is installed but not enabled, and nft (nftables) is not
installed`, `nft failed: ...`, `ufw failed: ...`.

`net.unblock` takes `args {address}` and removes a block the agent added (never a rule it did not
add). `data` is `{address, via}`. Error: `this address is not blocked by Eclipse`.

`php.kill` takes `args {path, id}`: `path` is a PHP session folder the agent watches and `id` the
12-hex-digit id the agent reports for a session (a hash of the session name, PHP.md). The agent
removes the one regular file in that folder whose name hashes to `id`. `data` is `{ended: true}`.
Errors: `PHP sessions are watched only in the php-apache and php-nginx modes`, `path and id are
required`, `this folder is not one of the watched PHP session folders`, `this session has ended`,
`more than one session file matches; nothing was removed`, `the session file is not a regular
file; nothing was removed`, `the folder is read-only for the agent; ...`.

`pkg.update` takes `args {run, scope, package, by}`: `run` is the server's run id, `scope` is
`all`, `security` or `package` (then `package` is required and must be a valid package name).
The agent starts the transient unit `eclipse-update-RUN` through `systemd-run` (outside its
sandbox, stopped after 2 hours) with a fixed script for apt, dnf, yum, zypper or apk; the scope and
the package are arguments, never script text. On a host without systemd (OpenRC) the script runs
as a detached process in its own session and `unit` is `pid N`. `data` is `{run, manager,
unit}`. The agent then sends
`update.started`, the output as `update.output` events (`fields {run, seq}`, the text in `raw`)
and `update.finished` with the exit code and whether a reboot is needed; it picks a run up again
after its own restart. Errors: `bad run id`, `scope must be all, security or package`, `bad
package name`, `update RUN is still running on this host`, `no supported package manager (apt,
dnf, yum, zypper, apk) was found`, `Alpine publishes no security metadata; choose all or one
package`, `cannot create the update folder: ...`, `systemd-run failed: ...`, `cannot start the
update: ...`.

`memf.set` (Phase 23) takes `args {mode, egress}` and sets the server's override of the memory
forensics settings in `agent.conf`. The server sends it from `PUT /api/agents/{id}/memf` and
`eclipse memf`.

- `mode` is `off`, `shadow`, `enforce` or `config` (drop the override, back to `agent.conf`).
- `egress` is a list of allowlist lines `SERVICE DEST[/LEN] [PORT,...]` (at most 256 lines of 300
  characters, at most 8 ports a line, ports 1 to 65535) or `"config"`.
- Both keys are optional. A key left out keeps its stored value, so `{}` changes nothing but the
  time stamp.
- The whole request is checked before anything changes. The override is kept in
  `state_dir/memf-control.json` (mode 0600) across restarts.
- `data` on success is what is stored, not the mode in force: `{mode, egress, changed}`, where
  `mode` and `egress` are the override or `"config"` and `changed` is when it was stored (Unix
  ms). The mode in force, which load shedding can hold at shadow, is `mode` in the
  `memforensics` inventory section.
- No event is raised for the change itself. The collector applies it on its next run, logs it,
  and re-sends its inventory section. A `memf.mode` event is raised only when load shedding
  holds enforce at shadow or lets it go.

Errors: `memory forensics is unavailable`, `arguments must be an object`, `mode must be off,
shadow, enforce or config`, `egress must be a list of lines or "config"`, `egress lines must be
strings`, `at most 256 egress lines`, `egress line longer than 300 characters`, `egress line must
be SERVICE DEST[/LEN] [PORT,PORT]: LINE`, `bad service name in egress line: LINE`, `bad
destination in egress line: LINE`, `bad port in egress line: LINE`, `ports must be 1 to 65535, at
most 8: LINE` and `cannot store memf-control.json: ...`.

`load.set` (Phase 23) takes `args {level, for, reason, by}`: `level` 1, 2, 3 or `"auto"` (drop the
manual level), `for` seconds (default 3600, at most 86400), `reason` at most 200 characters and
`by` the user or `cli`. The manual level lasts until `for` runs out or `auto` is sent; each
change is a `load.set` event and the state is the `load` section of the inventory.

`profile.set` (Phase 26) takes `args {profile}`: `auto`, `minimal`, `standard` or `full`. It is
kept in the collect process's `profile.json` (mode 0600) and wins over agent.conf until `auto` is
sent. The collector intervals, the Sink limits and heap trimming change at once; the eBPF ring
buffers and the EDR cache sizes when the agent starts again. The answer is `{profile, effective,
restart_for}`; an unknown name fails with `profile must be auto, minimal, standard or full`. The
state is the `profile` section of the inventory.

## 5. Limits

- Max payload 1 MiB, max 500 samples per METRICS frame, max 200 events per EVENTS frame.
- EDR: at most 100 items per `edr.learn` event and 5000 new items per agent per 5 minutes; a profile
  has at most 4000 entries and 512 KiB (`EDR.md` section 12).
- DNS: one `dns.query` per program, name and type per 10 minutes, at most 600 a minute and 4096
  tracked keys; the rest is counted in `dns.suppressed` (`EDR.md` section 14.4).
- Server drops a connection that sends more than 50 frames per second sustained over 10 seconds.
- Forensic uploads: `BUNDLE` chunks at most 256 KiB; a memory bundle at most 4 MiB and a program
  copy at most 32 MiB, finished within 30 minutes of the event that announced it.
- Enrollment connections time out after 15 seconds; agent connections after 3 x `heartbeat_sec` of silence.
- `CHAN_DATA` payload at most 64 KiB. The agent closes a channel whose unread input passes 4 MiB.
- Emergency SSH: channels 2 to 65535, at most `max_sessions` (default 4, up to 32) at once; the SSH
  handshake and login must finish within 30 seconds on the server and 60 on the agent.

## 6. WebSocket transport (Phase 19)

Agents that cannot reach port 8443 (an agent outside the LAN, a server behind Cloudflare) connect
with a WebSocket to the dashboard listener instead (D75). Cloudflare, or any other proxy on the way,
ends the outer TLS and can read and change everything inside it, so the frames of sections 2 to 4
travel inside an end-to-end layer of their own, the Eclipse secure channel (ESC), built from
libsodium primitives on the agent and `crypto/ed25519`, `golang.org/x/crypto/curve25519`,
`blake2b` and `chacha20poly1305` on the server. A proxy sees only ciphertext and cannot change,
drop, reorder or replay a record without the connection failing.

### 6.1 Keys

- Server link key: an Ed25519 key pair made on the first start (`DATA_DIR/link.key`, 0600). Its
  public half is written `ed25519:` followed by the 32 bytes in base64 without padding (43 chars).
  It is shown by `eclipse enroll command`, put into the one-line install as `--server-key`, sent in
  `ENROLL_RESP.link_key` and `HELLO_ACK.link_key`, and pinned by the agent (`enrollment.json`
  `server_link_key`).
- Agent link key: an Ed25519 key pair the agent makes at enrollment (`STATE_DIR/link.key`, 0600).
  Its public half (same text form) is recorded by the server next to the agent's certificate. An
  agent enrolled before Phase 19 makes the key on its next start and sends it in `HELLO.link_key`
  over mutual TLS; the server records it (audit `agent.link_key`) and answers with its own key in
  `HELLO_ACK.link_key`. A key sent over mutual TLS replaces a recorded one; a WebSocket session
  never changes a recorded key.

### 6.2 WebSocket

- `GET /agent` on the dashboard listener, HTTP/1.1 (ALPN `http/1.1`), `Upgrade: websocket`,
  `Sec-WebSocket-Version: 13`, `Sec-WebSocket-Protocol: eclipse-esc.1` (RFC 6455). The server
  answers 101 with the same protocol, or 400/403/429/503 before the upgrade.
- URL: `wss://PUBLIC_HOST/agent` (agent config `ws_url`). The agent checks the outer certificate
  against the system trust store and the host name (`ws_ca_file` replaces the store, for a
  private certificate). Outer TLS is only a wrapper: the identity checks are in 6.3.
- Only binary messages carry data. Text messages are a protocol error. Ping is answered with pong,
  close with close. Fragmented messages are joined; a message over 65,600 bytes after joining is a
  protocol error (close 1009). Client frames are masked, server frames are not.
- The client address of a connection that came through Cloudflare is `CF-Connecting-IP` (section 7 of
  INSTALL.md), otherwise the TCP source.

### 6.3 Handshake

Every handshake message is one binary WebSocket message. `||` is concatenation, `H512(x)` is
unkeyed BLAKE2b with a 64 byte output, `KH512(k, x)` is BLAKE2b with key `k` and a 64 byte
output, `X25519` is `crypto_scalarmult`, the labels are ASCII without a terminator.

```
M1  agent -> server   "ESC1" || 0x01 || ce (32, X25519 ephemeral public) || cn (32, random)        69 bytes
M2  server -> agent   M2a || ssig                                                                 165 bytes
    M2a = "ESC1" || 0x01 || se (32, X25519 ephemeral public) || sn (32, random) || spk (32, server link key)
    ssig = Ed25519(server link key, "eclipse esc v1 server" || H512(M1 || M2a))
```

The server checks the version byte of M1, the agent the one of M2, that `spk` is the pinned server link key, and `ssig`; any
mismatch closes the connection. Then both sides compute

```
dh  = X25519(own ephemeral secret, peer ephemeral public)     (all zero output: close)
th  = H512(M1 || M2)
k   = KH512(dh, "eclipse esc v1 keys" || th)
kc  = k[0..32)    agent -> server key
ks  = k[32..64)   server -> agent key
```

and the agent sends M3 as the first record (6.4) of its direction:

```
M3  plaintext: mode (1) || agent id (16) || apk (32, agent link key) || csig (64)                 113 bytes
    mode 0x01 session (agent id = the 32 hex digit id as 16 bytes),
         0x02 enrollment (agent id all zero, apk = the new agent's key)
    csig = Ed25519(agent link key, "eclipse esc v1 client" || th || mode || agent id)
```

For a session the server checks that the agent exists, that `apk` is the key recorded for it and
`csig`; for enrollment it checks `csig` only (proof that the agent holds the key it asks to have
recorded). On failure it closes the WebSocket with 1008 and logs the reason; the agent sees a
closed connection, as with a refused client certificate. After M3 the connection carries the
frames of section 2 unchanged: `HELLO` or `FORGET` first for a session (4.2), `ENROLL_REQ` for
enrollment (4.1, the server records `apk` as the agent's link key and puts its own in
`ENROLL_RESP.link_key`). Status checks, rejected and removed agents, heartbeats and limits are the
same as on port 8443.

The whole handshake (M1 to M3) must finish within 15 seconds.

### 6.4 Records

Each later binary message is one record:

```
ciphertext = XChaCha20-Poly1305-IETF(key, nonce, plaintext, no additional data)
nonce      = 16 zero bytes || seq (u64 big endian)
```

with `kc` for agent -> server records and `ks` for server -> agent, and `seq` counting the records of
that direction from 0 (M3 is agent record 0). The receiver keeps its own counter, so a dropped,
repeated or reordered record fails authentication and closes the connection. Plaintext is 1 to
65,536 bytes of the frame byte stream; record and frame boundaries are independent (a frame may span
records). A record that does not authenticate, an empty plaintext or a counter at 2^63 closes the
connection.

### 6.5 Transport choice on the agent

`transport` in agent.conf: `tls` (port 8443, the default), `wss` (`ws_url` only) or `auto`. With
`auto` the agent starts with the transport that last worked (8443 first) and switches to the other
one after a failed connection attempt, so an agent on a laptop that leaves the LAN keeps reporting.
The backoff of 4.2 applies across both. Enrollment uses `--server` (8443) or `--ws-url` with
`--server-key`; the CA fingerprint is checked in both cases, so the agent can use 8443 later.

### 6.6 Limits

- The WebSocket path has its own cap on open agent connections (`limits.agent_ws_conns`, default
  4096), apart from the dashboard limits, and shares the handshake slots of the gateway.
- Agent connections that come through Cloudflare addresses are not counted per source address
  (they all come from a few Cloudflare addresses); the cap above and the frame rate limits of
  section 5 still hold.

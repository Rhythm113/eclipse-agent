<!--
  Eclipse - Security Operations Center
  Author: Rhythm113
-->

# Project Eclipse: the endpoint agent

**Stop the exploit, not just log it.**

Eclipse is a security operations platform for Linux fleets. This repository
holds its endpoint agent: one C++ service per host. It watches the host,
learns how it normally behaves, and is designed to freeze a remote code
execution while it runs, keep the evidence, and stop the attacker on the host.

Free software under the GNU GPL version 3 or later. See [Licence](#licence).

> **Status.** The agent runs on Linux. Memory-forensics enforcement is not
> enabled: the lab measurements so far run in shadow mode, and enforcement
> stays off until the targets in the [lab reports](docs/LAB-REPORTS.md) are met.
> A Windows agent is on the roadmap.

## Documentation

| Document | Contents |
|---|---|
| [Collectors](docs/COLLECTORS.md) | Full specs for every collector: how they run, sources, config keys, events, metrics, inventory, state, commands |
| [Lab reports](docs/LAB-REPORTS.md) | Attack corpus, web target, overhead and the benign soak, with raw data |
| [Fuzz reports](docs/FUZZ.md) | The libFuzzer targets, how to run them, the CI schedule, defects found and fixed |
| [Protocol](docs/PROTOCOL.md) | The agent and server wire protocol: transport, frames, enrollment, inventory, metrics, events, commands, limits |

## What it does

- **Freezes exploits in the kernel.** An eBPF object stops the process with
  `SIGSTOP` at the moment a dangerous step runs, before the next instruction.
  Three kernel tiers (A deny, B freeze, C audit and scan) are picked from the
  running kernel.
- **Knows where syscalls come from.** Shellcode calls from heap, stack or
  W+X memory are told apart from libc calls.
- **Eleven signals, and a rule for when they act.** One high signal acts, or a
  weaker signal followed by a confirming one in the same process tree.
- **Egress control for web workers.** Per-service destination allowlists, and
  a check of the first bytes a worker sends for shell traffic.
- **Evidence while frozen.** Registers, memory around the fault, maps, open
  files and sockets, and a copy of the executable.
- **Shadow first.** Every action enforce would take is reported before it is
  allowed.
- **Self-protection.** Probes are not pinned, and a dead agent cannot leave
  processes frozen. Protected processes (PID 1, service main PIDs,
  multi-threaded processes) are never frozen or killed.
- **EDR and host collectors.** A second observe-only eBPF object, plus 18
  [collectors](docs/COLLECTORS.md) and the system metrics:
  - host: `disk`, `network`, `smart`, `kernel_modules`, `packages`,
    `updates`, `memsec`, `crashes`;
  - logs and web: `ssh`, `syslog`, `web-log`, `web-status`;
  - databases: `mysql`, `postgresql:<db>` (row, schema and privilege changes
    from the replication stream);
  - EDR: `edr`, `memforensics`, `commands`, `scripts`.
- **Hostile networks.** The agent only dials out. It uses TLS 1.3 with
  certificate pinning, inner encryption, per-agent keys, and a disk spool
  across outages.
- **One binary for many systems.** Universal static builds for glibc 2.17 and
  later, and musl, on amd64 and arm64.

## Supported systems

Ubuntu 16.04 to 26.10, Debian 9 to 13, RHEL and its rebuilds, CentOS, Fedora,
Amazon Linux, openSUSE and SLES, Alpine, and Arch. Architectures: x86_64 and
aarch64. Init systems: systemd and OpenRC.

## Build

```bash
sudo agent/build-native.sh --deps        # build with the distribution's compiler and run unit tests
agent/universal/build.sh --test          # universal static binaries (Docker)
packaging/build-debs.sh --agent-only --version VERSION --out out   # per-release Ubuntu packages
```

`VERSION` is the package version to build. The source version is the
`project(eclipse_agent VERSION ...)` line in `agent/CMakeLists.txt`.

## Install and enroll

```bash
eclipse-agent enroll --server HOST:8443 --token TOKEN --ca-fingerprint SHA256:HEX
eclipse-agent enroll --ws-url wss://HOST/agent --server-key ed25519:KEY   # through a WebSocket front end
systemctl enable --now eclipse-agent      # or: rc-update add eclipse-agent default
```

The enrollment token can also be given in `ECLIPSE_ENROLL_TOKEN`, so it does
not show in the process list or the shell history. `--transport tls|wss|auto`
picks the transport; see [Protocol](docs/PROTOCOL.md#6-websocket-transport-phase-19).

`eclipse-agent setup` runs an interactive wizard for web mode, database
monitors, emergency SSH and memory protection.

## Testing

Everything runs in Docker:

```bash
docker build -t eclipse-agent-ci -f agent/Dockerfile.ci agent
```

The CI runs AddressSanitizer, UndefinedBehaviorSanitizer, the fuzz targets,
clang-tidy, cppcheck, valgrind and the systemd unit checks. See
[Fuzz reports](docs/FUZZ.md).

## Layout

    agent/        the agent: eBPF objects, source, fuzz targets, build and packaging
    packaging/    per-release package builds
    ci/           CI, fuzzing, protocol check and release scripts
    .github/      workflows: ci, fuzz, release
    docs/         collectors, lab reports, fuzz reports, wire protocol

## Security

Report vulnerabilities privately through GitHub's "Report a vulnerability"
(Security tab). Do not open a public issue.

The agent starts as root, because it loads eBPF, reads process memory and
kills processes. The link to the server does not run as root: the root broker
starts it as a separate process, user `eclipse-net`, with no capability,
no-new-privs, a seccomp allowlist, Landlock where the kernel has it, and its
own namespaces where the init system allows them. The broker holds no network
socket and acts only on commands the server signed with its command key, so a
taken-over network side cannot act on the host. `eclipse-agent status` shows
both processes; `eclipse-agent privsep-test` runs attacks from inside the
network sandbox and exits 0 only when all of them fail. Custom scripts run as
the unprivileged `eclipse-script` user. The eBPF probes are loaded by another
child, user `eclipse-bpf`, with only the eBPF capabilities (CAP_BPF,
CAP_PERFMON and CAP_NET_ADMIN; CAP_SYS_ADMIN on kernels without CAP_BPF), no
network and its own seccomp allowlist. Every collector runs in a third child,
user `eclipse-collect`, with no capability, no network and no exec; it asks
the broker for root-only logs, other users' `/proc` entries, the external
programs of a fixed table, database logins and the memory forensics stop and
resume, and the broker checks each request.

### Known limitations

- **Privilege separation, third stage.** The network side, the eBPF loader
  and the collectors are separated so far. The emergency SSH server still
  runs in the root broker; a later stage moves it into its own process
  (PLAN 14.23). All collectors share one process, so a parser bug in one
  reaches the others' data, but no root and no network. The eBPF loader holds CAP_BPF and
  CAP_PERFMON, which can read kernel memory, so it is as strong as root if it
  is taken over; it reads no events, which makes that hard. The agent needs a
  server that signs commands: an older server's host actions and setters are
  refused.
- **Forensic bundle uploads restart after a reconnect.** A bundle cut off by a
  reconnect is sent again from the start. Nothing is lost; the bytes are sent
  twice.
- **Without eBPF (tier C), hits are seen after the fact.** The agent refuses to
  act on a process that started after the hit, and children started up to two
  seconds before the hit are ended with it.
- **Crash words from unprivileged senders are not trusted.** A glibc abort
  message from an ordinary user is kept at severity 5 and marked
  `sender: unverified`.

## Licence

Copyright (C) 2026 Rhythm113.

Eclipse agent is free software. You can redistribute it and modify it under
the terms of the **GNU General Public License as published by the Free
Software Foundation, version 3 of the License, or (at your option) any later
version**. See [LICENSE](LICENSE).

The licence comes with two notes; see [COPYRIGHT](COPYRIGHT) for the full
terms:

- **OpenSSL exception:** you may link the agent with OpenSSL and distribute
  the result (GPLv3 section 7).
- **eBPF programs** (`agent/bpf/*.bpf.c`) are licensed **Dual BSD/GPL**
  (BSD-2-Clause or GPL-2.0-only), as the Linux kernel requires.

The Eclipse server, dashboard and ISO are separate products and are not
covered by this licence.

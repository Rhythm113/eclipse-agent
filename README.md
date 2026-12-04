<!--
  Eclipse - Security Operations Center
  Author: Rhythm113
-->

# Project Eclipse: the endpoint agent

**Stop the exploit, not just log it.**

Eclipse is a security operations platform for Linux fleets. This repository
holds its endpoint agent: one C++ service per host. It watches the host,
learns how it normally behaves, and catches a remote code execution while it
is happening. It freezes the attacking process inside the kernel before the
shellcode's next instruction runs. While the process is frozen it keeps the
evidence, then stops the attacker on the host. It does not wait for a
server round trip.

Most EDR products are built to tell you, after the fact, that something
happened. Project Eclipse aims to be a defense that acts at the moment of
exploitation. It wants that defense to be open for anyone to read, check
and build on, and to run on every Linux, from a 2014 CentOS box to a
current kernel.

Free software under the GNU GPL version 3 or later (see [Licence](#licence)).

> **Windows is coming.** The agent runs on Linux today; a Windows agent for
> the same server and protocol is on the roadmap.

---

## Why Eclipse is different

### It freezes the exploit inside the kernel

The memory forensics sensor (`agent/bpf/memforensics.bpf.c`) hooks the kernel
paths that an exploit has to use to do anything useful:

- making memory executable;
- mapping a file;
- connecting out;
- running a program;
- gaining credentials.

When a hook sees a signal that acts, the kernel itself sends the process
`SIGSTOP` with `bpf_send_signal`. The process stops before the injected code
runs its next instruction. There is no "the alert arrived 3 seconds later"
gap.

The work is split into three kernel tiers. The agent picks the best one the
running kernel supports and reports why:

| Tier | Kernel | What it does |
|---|---|---|
| **A, deny** | BTF, ring buffer, BPF LSM active | LSM hooks (`file_mprotect`, `mmap_file`, `socket_connect`, `bprm_check_security`) **refuse the call** with `-EPERM` and freeze the caller. The exploit's syscall never happens. |
| **B, freeze** | BTF and ring buffer | `fmod_ret` / `fentry` on the same `security_*` functions and `commit_creds` (kprobes where fentry is missing) freeze the process. Direct syscalls are refused where the kernel has `CONFIG_BPF_KPROBE_OVERRIDE`. |
| **C, scan** | no usable eBPF (3.10, 4.15, 5.4 GA) | Audit rules for `execve`, `connect` and `dup2`/`dup3` by web users, plus a `/proc` scanner. |

### It knows where a syscall came from (S2)

Legitimate code calls `execve` and `connect` from libc. Shellcode calls them
from a heap buffer, the stack, or memory that is both writable and
executable.

From Linux 5.17 the agent checks this inside the kernel with `bpf_find_vma`
and `bpf_task_pt_regs`. It looks at three places: the instruction pointer,
the return address at the user stack pointer (shellcode that calls a libc
wrapper), and the user stack frames.

On 5.8 to 5.16 the probe record carries the addresses. The agent checks
them against `/proc/PID/maps` while the process is frozen.

Memory provenance is tracked per process (`mf_xranges`): every range that
was made executable at run time is remembered, so a JIT region cannot be
used to hide shellcode. The same tracking catches stack and heap pivots.

### Eleven signals, and a rule for when a signal acts

| | Signal | |
|---|---|---|
| S1 | anonymous memory made executable (outside the JIT allowlist) | low (high on the stack) |
| S2 | a sensitive syscall made from anonymous or W+X memory | high |
| S3 | a TCP socket duplicated onto fd 0, 1 or 2 (reverse and bind shells) | high |
| S4 | a user process disguised as a kernel thread | high |
| S5 | a program run from /tmp, /var/tmp, /dev/shm or a memfd | medium |
| S6 | a double fork re-parented to init, then an outbound connection within 10 s | low |
| S7 | the first bytes a web worker sends out look like a shell | high |
| S8 | a web worker runs a child its learned profile has never run | medium |
| S9 | **uid 0 or new capabilities from `commit_creds` with no setuid exec, set\*id call or kernel helper: a kernel privilege escalation** | high |
| S10 | a web worker uses `ptrace`, `process_vm_writev` or `io_uring_setup` | medium |
| S11 | a web worker connects outside its egress allowlist | medium |

A single weak signal never acts. PHP's PCRE JIT and nginx `pcre_jit`
legitimately create executable memory in healthy workers, and they cost
nothing here.

Two things act:

- one high signal;
- a low or medium signal followed within 30 s, in the same process tree, by
  S2, S3, S7, S9, S11, an outbound connection or a file dropped in a
  temporary path.

### Per-service egress control with shell-payload drop

`cgroup/connect4`/`connect6` hold a **per-service destination allowlist** for
the web tiers: php-fpm, nginx, Apache, Tomcat and node. The agent learns the
list in shadow mode and an admin accepts it. A connection that io_uring or
any other path makes is seen too.

`cgroup_skb/egress` reads the **first 64 bytes** a worker sends:

- TLS and HTTP pass at once.
- Shell prompts, `uid=`, `sh: `, `/bin/sh` and kernel banners are a reverse
  shell. In enforce mode its packets are dropped before they leave the
  host.

### Evidence captured while the attacker is frozen

The process is held under a hard deadline (`freeze_max_ms`, default 250).
While it is held the agent collects:

- the registers;
- the trigger memory region (centred on the faulting address, up to 1 MiB);
- a labelled stack slice;
- maps, open fds and their sockets;
- the environment, with secrets masked;
- a held fd on the executable, so a deleted or memfd binary is still copied
  afterwards.

The bundle goes to the server for disassembly (amd64 and arm64), YARA and
MITRE ATT&CK tagging. The server also links it to the HTTP request that
triggered it, through php-fpm `status?full` and Apache `mod_status`.

### Shadow first, enforce when you trust it

- **shadow:** detect, freeze, collect, resume. Every action enforce would
  have taken is reported as `would_deny`, `would_kill`, `would_block` or
  `would_drop`.
- **enforce:** refuse the call, freeze, collect, then:
  - `SIGKILL` the worker and every child it started after the trigger;
  - `SOCK_DESTROY` its connections;
  - block the remote address.

Only an admin can switch an agent to enforce, with their password and a
two-factor code, and the switch is audited.

### It defends itself, and fails safe

- **LSM self-protection:** where the BPF LSM is active, `lsm/bpf` and
  `lsm/bpf_map` stop any other process from detaching the agent's links or
  writing its maps.
- **Lease dead-man switch:** the kernel freezes processes only while the
  agent's heartbeat in `mf_lease` is under a second old. A dead, hung or
  killed agent can never leave the kernel freezing your workers.
- Probes are never pinned. Frozen PIDs are recorded before `SIGSTOP` and
  resumed on the next start.
- Signals, ptrace and stops aimed at the agent are recorded as
  `agent.tamper`. An enforce agent that goes quiet without a clean stop
  raises `agent.silent`.
- Protected processes are never frozen or killed:
  - PID 1 and kernel threads;
  - the main PID of every service (database, web master, sshd);
  - multi-threaded processes.

  A compromised Redis keeps serving; its reverse shell does not.
- An action budget (`max_actions_per_minute`) stops a flood of cheap
  triggers from turning the agent against the host. High signals always
  act.

### EDR that learns the host

A second, independent eBPF object (`agent/bpf/edr.bpf.c`) observes and never
blocks:

- exec with its parent, user and arguments;
- TCP connect, listen and accept;
- writes to watched paths;
- DNS questions;
- per-session command monitoring.

The server learns each host's normal process tree and network behaviour and
alerts on deviations. If either object fails to load, the other keeps
running.

### Everything else a SOC needs from a host

Collectors cover:

- system metrics, SMART and disk;
- network and SSH logins;
- auditd and syslog;
- installed packages and pending updates (for CVE matching);
- kernel modules;
- ELF integrity of system binaries;
- crash dumps and memory-protection posture;
- nginx, Apache and PHP access and status;
- MySQL and PostgreSQL (logical replication change capture, so the agent
  sees every row change);
- custom scripts run as an unprivileged user.

Host actions (kill, block an address, upgrade the agent) and an emergency
SSH console are carried over the same link.

### Built for hostile networks

- **No open ports.** The agent dials out. It never listens.
- **TLS 1.3 with certificate pinning** to the server's CA fingerprint given
  at enrollment.
- **Inner ESC encryption** (libsodium) inside TLS, so a TLS-intercepting
  proxy still sees nothing.
- Per-agent keys from enrollment. A disk spool keeps events through server
  or network outages.
- The protocol is documented in [docs/PROTOCOL.md](docs/PROTOCOL.md) and
  fuzzed in CI.

### One binary for every Linux

The universal build links everything statically: OpenSSL 3.5, libssh,
libsodium, libbpf, elfutils, zlib. The eBPF objects are CO-RE, relocated
against the running kernel's BTF at load. The same binary runs on:

| libc | amd64 | arm64 |
|---|---|---|
| glibc 2.17 and later (CentOS 7 onwards) | yes | yes |
| musl (Alpine) | yes | yes |

---

## Supported systems

Installed from the release packages:

| Family | Releases | Package |
|---|---|---|
| Ubuntu | 16.04 to 26.10 | `.deb` (per release from 18.04, or universal) |
| Debian | 9 to 13 | `.deb` |
| RHEL, AlmaLinux, Rocky, Oracle Linux | 7, 8, 9, 10 | `.rpm` |
| CentOS 7, CentOS Stream 9 and 10 | | `.rpm` |
| Fedora | current releases | `.rpm` |
| Amazon Linux | 2, 2023 | `.rpm` |
| openSUSE Leap, Tumbleweed, SLES | 15.6 and later | `.rpm` |
| Alpine | 3.18 and later | `.apk` |
| Arch Linux, Manjaro, EndeavourOS | rolling | `.pkg.tar.zst` |
| anything else with systemd or OpenRC | | `.tar.gz` + installer |

The install matrix (`agent/universal/install-matrix.sh`) installs and starts
the agent on Ubuntu 16.04 to 26.10, Debian 9 to 13, CentOS 7, Oracle Linux
7 to 9, Amazon Linux 2 and 2023, AlmaLinux and Rocky 8 to 10, Fedora 42 and
43, openSUSE Leap 15.6, Alpine 3.18 to 3.22 and Arch, plus arm64 Debian,
Rocky and Alpine. Tumbleweed and SLES use the same rpm and are not in the
matrix yet.

Init systems: systemd (a hardened unit, and a reduced unit for systemd older
than 239) and OpenRC.

Architectures: x86_64 and aarch64.

**Windows: coming.** It will use the same server and protocol.

---

## Building

There are three ways to build. Pick the one that fits.

### 1. Native build on the host (any distribution)

`agent/build-native.sh` builds with the distribution's own compiler and
libraries. It detects the family from `/etc/os-release`:

- apt: Debian, Ubuntu, Mint, Kali;
- dnf: Fedora, RHEL and its rebuilds, Amazon Linux 2023, CentOS Stream;
- zypper: openSUSE, SLES;
- pacman: Arch and its derivatives;
- apk: Alpine.

```bash
sudo agent/build-native.sh --deps            # install build deps, build, run the unit tests
sudo agent/build-native.sh --install         # also install /usr/sbin/eclipse-agent and the service
agent/build-native.sh --no-edr --no-tests    # without the eBPF probes (no clang/libbpf needed)
```

It needs a C++20 compiler: GCC 10 or clang 12. RHEL 8 hosts get
`gcc-toolset-13`; openSUSE Leap gets `gcc13`. On Ubuntu 18.04 and 20.04,
Debian 11 and CentOS 7, whose compilers are too old, use the universal
build or the release packages. The native build, eBPF probes included,
is checked in containers on Alpine 3.22, Rocky Linux 9, AlmaLinux 8,
openSUSE Leap 15.6, Debian 13, Fedora 43 and Arch Linux.

### 2. Universal static binaries (recommended for distribution)

```bash
agent/universal/build.sh --test                   # x86_64/aarch64 x glibc/musl
agent/universal/package.sh --version 0.1.3        # deb, rpm, apk, pkg.tar.zst, tar.gz
```

The build uses crosstool-NG GCC 13 toolchains built in Docker. Every source
is pinned and checked by SHA-256 (`agent/universal/pins.sh`,
`toolchain.sha256`). The first toolchain build takes about an hour per
target; later builds reuse the toolchain image.
`agent/universal/install-matrix.sh` installs the packages on about thirty
distribution images and checks that the agent starts.

### 3. Per-release Ubuntu packages in Docker

```bash
packaging/build-debs.sh --agent-only --version 0.1.3 --out out
```

This builds, tests and packages `eclipse-agent_0.1.3+ubuntuXX.YY_amd64.deb`
for every supported Ubuntu release, each in a container of that release.

### Manual CMake

```bash
cmake -S agent -B build -DCMAKE_BUILD_TYPE=Release \
      -DECLIPSE_EDR=ON -DECLIPSE_BUILD_TESTS=ON
cmake --build build -j
(cd build && ctest --output-on-failure)
```

| Option | Default | Meaning |
|---|---|---|
| `ECLIPSE_EDR` | ON | build the eBPF objects (clang, libbpf) |
| `ECLIPSE_BUILD_TESTS` | ON | unit tests |
| `ECLIPSE_STATIC_DEPS` | OFF | link the dependencies statically |
| `ECLIPSE_FULL_STATIC` | OFF | a fully static executable (universal build) |

---

## Install and enroll

```bash
eclipse-agent enroll --server HOST:8443 --token TOKEN --ca-fingerprint SHA256:HEX
systemctl enable --now eclipse-agent            # or: rc-update add eclipse-agent default
```

`eclipse-agent setup` runs an interactive wizard. It sets up the web mode,
database monitors, emergency SSH and memory protection.

Other subcommands:

- `install-service`
- `db-cleanup`
- `forget`
- `master`
- `version`

The Eclipse server serves a one-line installer that picks the right package
for each host.

---

## Testing and hardening

Everything runs in Docker. The host needs only Docker and a POSIX shell.

```bash
docker build -t eclipse-agent-ci -f agent/Dockerfile.ci agent
docker run --rm -v "$PWD/agent:/src:ro" -v "$PWD/ci:/ci:ro" \
  -v "$PWD/work:/work" eclipse-agent-ci bash /ci/agent-ci.sh san fuzz tidy cppcheck valgrind units
```

The CI runs:

- AddressSanitizer and UndefinedBehaviorSanitizer;
- libFuzzer targets for every parser that reads network or file input
  (frames, protocol, DNS, the log formats, the spool);
- clang-tidy, cppcheck and valgrind;
- `systemd-analyze verify` on the units.

`FUZZ_SECONDS` sets the fuzzing time per target and `FUZZ_JOBS` sets the
parallelism. Findings land in `work/fuzz-out/TARGET/`.

## Layout

    agent/
      bpf/                  eBPF programs: edr.bpf.c (observe), memforensics.bpf.c (interdict)
      src/core/             config, logging, files, processes, state
      src/transport/        TLS 1.3, pinning, ESC inner encryption, WebSocket, spool, uploads
      src/enroll/           enrollment and per-agent keys
      src/collectors/       system, network, logs, packages, web, databases, crash, EDR, memf
      src/edr/              EDR loader and DNS parser
      src/memf/             memory forensics: probes, plan, engine, freeze/collect, enforce, bundles
      src/actions/          kill, block, update, the action runner
      src/ssh/              emergency SSH console over the agent link
      src/setup/            the setup wizard and database preparation
      tests/ fuzz/          unit tests and libFuzzer targets
      packaging/            systemd and OpenRC units, config, install hooks, SQL
      universal/            static cross toolchains, pinned deps, multi-format packaging
      build-native.sh       native from-source build for every distribution family
    packaging/build-debs.sh per-Ubuntu-release Docker builds
    docs/PROTOCOL.md        the agent-server protocol
    ci/                     CI, fuzzing, protocol check and release scripts
    .github/workflows/      ci, fuzz, release

## Workflows

- **ci:** runs on every push and pull request:
  - the package build and unit tests;
  - the native build on several distribution families;
  - the secret scan.

  On main it also runs the protocol check against eclipse-server (needs
  `ECLIPSE_READ_TOKEN`), plus the sanitizers, clang-tidy, cppcheck,
  valgrind and the systemd unit checks.
- **fuzz:** runs every libFuzzer target:
  - 60 s each on push to main;
  - 300 s each every Monday;
  - on demand.

  Crashing inputs are kept for 7 days.
- **release:** tag `vX.Y.Z`, the version in `agent/CMakeLists.txt`. The
  workflow builds the packages into a draft release. Approving the
  `release` environment signs `SHA256SUMS` (Ed25519) and publishes the
  release.

## Repository settings

- Actions secret `ECLIPSE_READ_TOKEN`: a fine-grained token with Contents:
  read on eclipse-server. Only the protocol check needs it.
- Environment `release` with required reviewers. It holds the secret
  `RELEASE_SIGNING_KEY`, the PEM private key matching
  `ci/release-key.pub.pem`.

## Compatibility

| agent | server | protocol |
|-------|--------|----------|
| 0.1.x | 0.1.x  | 1        |

The server release bundles the agent packages of the version it pins.
Install agents from the server's release, or from the agent release of the
same version.

## Security

Please report vulnerabilities privately through GitHub's "Report a
vulnerability" (Security tab). Do not open a public issue.

The agent runs as root, because it loads eBPF, reads every process's memory
and kills processes. Its systemd unit restricts it as far as that allows
(see the unit's comments). Custom scripts run as the unprivileged
`eclipse-script` user.

### Known limitations

These are tracked and will be addressed in later releases:

- **No privilege separation yet.** The whole agent stays root after it
  starts; the network parser and the eBPF loaders share one process. A later
  release splits the network side into an unprivileged helper.
- **Forensic bundle uploads restart after a reconnect.** The server keeps a
  partial upload only for the connection it arrived on, so a bundle cut off by
  a reconnect is sent again from the start. Bundles are small (memory
  evidence at most 4 MiB, an executable at most 32 MiB) and stay on disk until
  the server has them, so nothing is lost; the cost is the bytes sent twice.
- **Tier C (no eBPF) hits are seen after the fact.** Without the kernel
  probe, a hit carries no start time of its own. The agent refuses to act on
  a process that started after the hit (a reused pid). Children that started
  up to two seconds before the hit are treated as the exploit's and are ended
  with it.
- **Crash words from unprivileged senders are not trusted.** A glibc abort
  message ("stack smashing detected", heap corruption) from root or from a
  system service's own output raises a full alert. The same words logged by
  an ordinary user (`logger`) are kept at severity 5 and marked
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
  (BSD-2-Clause or GPL-2.0-only). The Linux kernel only accepts
  GPL-compatible licence strings for these programs.

The Eclipse server, dashboard and ISO are separate products and are not
covered by this licence.

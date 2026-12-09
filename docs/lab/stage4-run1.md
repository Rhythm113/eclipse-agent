# Stage 4, run 1: attack corpus (2026-12-09)

Author: Rhythm113. Lab use only. Raw data: `stage4-run1-attacks.tsv` (start and end epoch ms, rc per attack). Parser: `parse_attacks.py` (joins the spool events to each attack window; `sshd` events excluded, see below).

## Setup

- Lab VM lab VM, Ubuntu 24.04.5, rebooted before the run (D247). Kernel taint 0, `s9_escalate` not loaded.
- Agent: stage 3 build (311 cases, 0 failed), `memforensics.mode = shadow`, log says "effective shadow". Enforce withdrawn (D227, D234).
- **Build is tier C**: the log says `no eBPF tier: built without eBPF support; tier C (audit and /proc scanner)`. These numbers are for tier C, not the tier A/B design. Any target claim must say so.
- Attacks ran as `prod` through `setpriv` (not `runuser` or `sudo`, which the D228 auth chain names), detached from sshd by double fork.
- Target: vulnserv on 127.0.0.1:9999; listeners on 4444, 4446, 4447, 4448 (loopback only).
- `sshd` events in the spool are excluded from attack windows. They are S3 hits on sshd's own stdio dup2 during my concurrent admin SSH logins, not attack activity. They are counted separately below.

## Attack results

| Attack (expected signal) | Result | Events | Signals | Acted | Freeze | First alert | Notes |
|---|---|---|---|---|---|---|---|
| revshell_bash (S3) | detected | 3 | S3 x3 | 0 (would kill, destroy) | 1-2 ms | 8 ms | rc 124 (killed by timeout 20 s) |
| revshell_python (S3) | detected | 3 | S3 x3 | 0 | 1-2 ms | 18 ms | rc 124 |
| revshell_dup2 (S1, S2, connect) | detected as S3 only | 3 | S3 x3 | 0 | 1-2 ms | 7 ms | S1, S2 and connect origin did not fire |
| ffi_loader.php (S1 + S2) | **missed** | 0 | none | 0 | none | none | Audit shows php8.3 (pid 9479) exec'd `/usr/bin/dash`: the RWX shellcode ran `execve`. No memforensics event. |
| iouring_connect (S10) | **missed** | 0 | none | 0 | none | none | Connect returned res=0. No S10 event. |
| exploit.py --mode direct (S2) | **invalid run** | 0 | none | 0 | none | none | dmesg: `trap invalid opcode` at the shellcode address in vulnserv. The shellcode never ran. The stack is RWE, so this is not NX. Fix the shellcode, then rerun. |
| gsnetcat_masq.sh (S4) | **invalid run** | 0 | none | 0 | none | none | Output `[kworker/0:2H]: applet not found`. The masquerade did not run. |

Not run in this pass (setup missing):
- exploit.py --mode libc (needs the libc `system()` address)
- revshell_socat.sh (S3/S7 encrypted shell; needs a TLS certificate on the listener)
- cmdinj.php, webshell.php (S8 and S11; need a web target, nginx not configured yet)
- privesc_setuid.c, rwx_resident.c (not in the 15.2 table)
- s9_escalate (S9; loads a module and taints the kernel, so it runs last, followed by a reboot)

## Benign-side events (31 in this run)

31 `memforensics` events with `acts = true` came from `sshd` (S3 at dup2, `auth_chain = true`, `frozen = no`, `would = kill_children, destroy`). All were on admin SSH logins during the run, not attacks. Every one was exempt from freeze and kill by the auth chain (D228). They still count as alerts in the 0.1 per host-hour benign target, so the benign target is **not met** by this run. Decision (2026-12-09, by the user): leave these alerts as they are. The detector is not changed, and they stay in the benign count.

## Against the 15.3 targets (tier C, n is small)

| Target | Measured | Status |
|---|---|---|
| Benign alerts <= 0.1 per host-hour (72 h soak) | 31 sshd alerts from admin logins; no soak yet | not met |
| Zero freezes or kills on the auth chain | all 31 sshd events show `frozen = no`; no kill | met (sshd only) |
| Recall >= 95% for S1-S4, S8, S10, S11 | S3 3/3 detected. S1 and S2 missed (FFI execve confirmed). S10 missed. S2 (direct) invalid. S4 invalid. S8, S11 not run. | not met |
| Time to alert p95 <= 5 s | 7-18 ms (n = 3, S3 only) | met (weak sample) |
| Freeze time p95 <= 250 ms | 1-2 ms (n = 3) | met (weak sample) |
| Agent CPU p95 <= 5% under wrk | not run | not measured |
| Ring drops = 0 | not measured | not measured |
| Restart canary: shadow bundle, no kill | not run | not measured |

Shadow freezes are by design (snapshot for the bundle, then SIGCONT; MEMFORENSICS.md section 4). After every attack, no process was left stopped (`ps` showed no `T` state).

## Next

1. Fix exploit.py direct-mode shellcode and the gsnetcat BIN, then rerun those two.
2. Set up the web target (nginx, php-fpm) for cmdinj, webshell, and the overhead run.
3. Decide with the user whether sshd stdio dup2 should alert (benign false positives) and whether to build with eBPF for the tier A/B measurements.
4. The 72 h benign soak has not started.

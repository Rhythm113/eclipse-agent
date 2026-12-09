<!--
  Eclipse - Security Operations Center
  Author: Rhythm113
-->

# Lab reports

Measurements of the memory-forensics sensor (Phase 23) against a deliberately
vulnerable lab target. The lab is a single Ubuntu 24.04 VM. The reports and
their raw data are in [`lab/`](lab/).

## Current state

- The lab build is **tier C**: no eBPF object. Signals S1, S2, S10 and S11
  cannot be observed in this build, so those results are misses by design,
  not evidence about tiers A and B.
- The agent runs in **shadow** mode. Shadow freezes the process for 0 to 2 ms
  to take a snapshot and then resumes it. Nothing is killed.
- **Enforce is off.** It stays off until the recall and benign targets are
  met.

## Reports

| Report | Scope | Status |
|---|---|---|
| [stage4-run1.md](lab/stage4-run1.md) | Main attack corpus (reverse shells, FFI, io_uring, direct exploit, masquerade) | Complete |
| [stage4-run2.md](lab/stage4-run2.md) | Run 2: corpus again, web target (nginx to php-fpm), overhead under wrk | Complete |
| [stage4-soak.md](lab/stage4-soak.md) | 72 h benign soak (false-positive side) | Running. Result to be added when it ends. |

Raw data for each run sits next to its report in `lab/`
(`stage4-run1-attacks.tsv`, `stage4-run2-attacks.tsv`,
`stage4-run2-web-attacks.tsv`, `stage4-run2-overhead-on.txt`,
`stage4-run2-cpu-samples.txt`).

## Detection, run 2

| Attack | Expected signal | Result |
|---|---|---|
| Reverse shells (bash, python, dup2, masquerade) | S3 | Detected, 5 to 19 ms after the event |
| `cmdinj.php` (web target) | S8 | Detected |
| Web shell egress (bash to a listener) | S8, S3 | S8 and S3 detected; S11 missed |
| Web shell `id` | S8 | Missed; cause not confirmed |
| Direct syscall exploit | S2 | Not observed under tier C |
| io_uring connect | S10 | Not observed under tier C |
| FFI RWX loader | S1, S2 | Not observed under tier C |
| `[kworker]` masquerade | S4 | Missed: the binary's `comm` stays `.gs-masq` |

## Overhead, run 2

Agent on, shadow mode, measured with wrk on a 2 vCPU host where wrk, nginx,
php-fpm and the agent share the CPUs.

| URL | Requests/s | p99 |
|---|---|---|
| Static file (64 KB) | 30 034 | 11.6 ms |
| PHP with OPcache and PCRE JIT | 269 | 791 ms |

Agent CPU p95 was 4.94 % over 39 one-second samples. This is a weak sample.
Not measured yet: the agent-off baseline, ring drops and the restart canary.

## Against the 15.3 targets

| Target | Status |
|---|---|
| Recall of at least 95 % for S1 to S4, S8, S10, S11 | Not met |
| Benign alerts at most 0.1 per host-hour | Not met so far. The soak is running. |
| Zero freezes or kills on the authentication chain | Met on the sshd events measured |
| Time to alert, p95 at most 5 s | Met on a small sample |
| Freeze time, p95 at most 250 ms | Met on a small sample |
| Agent CPU, p95 at most 5 % under load | Met on a small sample |
| Ring drops equal to 0 | Not measured |
| Restart canary: shadow bundle, no kill | Not measured |

The samples are small. Read the numbers as a status report, not as a
guarantee.

## Known open items

1. Cause of the missed web shell `id` run.
2. The masquerade needs a variant that sets `comm` (for example
   `prctl(PR_SET_NAME)`). It is a separate recorded test, not a rerun.
3. S1, S2, S10 and S11 need the eBPF build to measure tiers A and B.
4. Agent-off baseline and ring-drop counts for the overhead run.
5. Benign side: sshd stdio events from admin logins count as alerts. The
   detector was not changed, so they stay in the benign count.

# Stage 4, run 2: attack corpus, web target, overhead (2026-12-09)

Author: Rhythm113. Lab use only. Raw data next to this file:
`stage4-run2-attacks.tsv` (main corpus), `stage4-run2-web-attacks.tsv` (web target),
`stage4-run2-overhead-on.txt` (wrk output), `stage4-run2-cpu-samples.txt` (agent utime+stime per second).

## Setup

- Lab VM lab VM, Ubuntu 24.04.5, same agent build as run 1 (stage 3, tier C, no eBPF).
  `memforensics.mode = shadow`. Enforce stays withdrawn (D227, D234, D247).
- Attacks run as `prod` through `setpriv`, detached from sshd by double fork (`run_attacks.sh`).
  Web attacks run from `run_web.sh`: the requests go through nginx to php-fpm pool `lab`
  (www-data), so the shell children are web-worker children.
- Target for the main corpus: vulnserv on 127.0.0.1:9999; listeners on 4444, 4446, 4447, 4448.
- Web target: nginx 1.24 (`user www-data`, `pcre_jit on`, port 8080) to php-fpm 8.3 pool `lab`
  (OPcache JIT, PCRE JIT, FFI). Routes checked: `cmdinj.php`, `webshell.php`, `index.html` (200).
- Egress listener for the web shell on 127.0.0.1:4450.

## Attack results: main corpus

| Attack (expected signal) | rc | Events | Signals | First alert | Result |
|---|---|---|---|---|---|
| exploit_direct (S2) | 0 | 0 | none | none | **missed**. Shellcode ran in earlier verification (`verify_direct.sh`: vulnserv became `/usr/bin/dash`). Not re-checked in this run. S2 is not observable under tier C. |
| iouring_connect (S10) | 0 | 0 | none | none | **missed**. S10 is not observable under tier C. |
| ffi_loader.php (S1 + S2) | 0 | 0 | none | none | **missed**. Same as run 1. |
| revshell_bash (S3) | 124 | 3 | S3 x3 | 11 ms | detected. Freeze 0-1 ms (shadow), nothing killed. |
| revshell_python (S3) | 124 | 3 | S3 x3 | 19 ms | detected. |
| revshell_dup2 (S3) | 124 | 3 | S3 x3 | 5 ms | detected. S1, S2 and connect origin did not fire (as run 1). |
| gsnetcat_masq (S4) | 124 | 3 | S3 x3 | 11 ms | shell runs (the run 1 `applet not found` is fixed), **S4 missed**. The binary is `/tmp/.gs-masq`, so `comm` is `.gs-masq`. `exec -a` only changes argv[0]. Recorded as is, not retrofitted. |

## Attack results: web target

| Attack (expected signal) | rc | Events | Signals | First alert | Result |
|---|---|---|---|---|---|
| web_cmdinj (`cmdinj.php?host=127.0.0.1;id`, S8) | 0 | 1 | S8 x1 | 8 ms | detected (shadow, `acts = false` because shadow). |
| web_webshell (`webshell.php?c=id`, S8) | 0 | 0 | none | none | **missed**. The short-lived `id` child was not seen. Cause not confirmed (see open items). |
| web_webshell_egress (`bash` to 127.0.0.1:4450, S8 + S11) | 28 | 4 | S8 x1, S3 x3 | 10 ms | S8 and S3 detected. **S11 missed** (no egress signal). curl timed out at 15 s because the shell held the worker. |

## Overhead (agent on, shadow)

wrk, 4 threads, 200 connections, 20 s per URL, 2 vCPU host (wrk, nginx, php-fpm and the agent share the CPUs).

| URL | Requests/s | p50 | p99 |
|---|---|---|---|
| /static/big.html (64 KB, nginx) | 30 034 | 4.70 ms | 11.59 ms |
| /jit.php (php-fpm, OPcache and PCRE JIT) | 269 | 737.7 ms | 791.4 ms |

Agent CPU: 39 one-second samples of utime+stime over the two wrk runs.
Median 1.97 %, p95 4.94 %, max 7.92 %. Target is p95 at most 5 %. Met on this sample, but it is
a weak sample: 1 s resolution and 100 Hz ticks, with the max above the target.

Not measured: the agent-off baseline (no comparison yet), ring drops (no status query in the
CLI; `--memf-status` is not available on this build), restart canary.

## Against the 15.3 targets (tier C, n is small)

| Target | Measured | Status |
|---|---|---|
| Benign alerts <= 0.1 per host-hour (72 h soak) | 162 sshd S3 events outside the attack windows in the spool, all from admin logins; no soak yet | not met (no soak) |
| Zero freezes or kills on the auth chain | all sshd events `frozen = no`, no kill | met (sshd only) |
| Recall >= 95% for S1-S4, S8, S10, S11 | S8: 1 of 2 (cmdinj yes, webshell id no). S11: 0 of 1. S10: 0 of 1. S1: 0 of 1. S2: 0 of 2 observed. S4: 0 of 1 (comm differs). S3 detected on all 5 reverse-shell attacks (not a target signal). | not met |
| Time to alert p95 <= 5 s | 5-19 ms over 9 detections (run 1 and run 2) | met (weak sample) |
| Freeze time p95 <= 250 ms | 0-2 ms (shadow snapshots) | met (weak sample) |
| Agent CPU p95 <= 5% under wrk | 4.94% over 39 one-second samples | met (weak sample) |
| Ring drops = 0 | not measured | not measured |
| Restart canary: shadow bundle, no kill | not run | not measured |

After every attack no process was left stopped. Shadow freezes are by design
(MEMFORENSICS.md section 4).

## Open items

1. The webshell `id` miss: the `sh -c id` child execs `id` directly, so there may be no separate
   web-worker child to see at the time of the scan. Unconfirmed. Needs an event trace, not a guess.
2. S4 needs a comm-setting variant (for example `prctl(PR_SET_NAME)`) as a separate, recorded
   attack. Needs a decision: it is a new test variant, not a rerun of gsnetcat_masq.
3. S1, S2, S10, S11 are misses under tier C. Their tier A/B measurement needs the eBPF build.
4. The 72 h benign soak has not started.
5. Agent-off baseline for the overhead run, and ring drops, are not measured.
6. Housekeeping on the lab: `state/ca.pem` is bad base64 (TLS connect fails every attempt in the
   agent log); `agent.conf` permissions are not 0600.

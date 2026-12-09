# Stage 4, 72 h benign soak (started 2026-12-09)

Author: Rhythm113. Lab use only.

## Run

- Started: 2026-12-09T15:54:52Z (epoch 1796831692), on the lab VM lab VM, as `prod`.
- Planned end: 2026-12-12T15:54:52Z. Still running at the time of writing; not finished.
- Driver: `load/soak.sh` (copy of `lab soak directory/soak.sh`). One cycle a minute:
  `php_children.php`, `jit.php` (every cycle), `index.html` (every 5th), `ctypes_test.py`,
  `clients.sh` (Redis, SMTP, memcached, PG and MySQL probes), `sudo -n true` (every 10th).
- Agent: same stage 3 build, tier C (no eBPF), `memforensics.mode = shadow`, enforce withdrawn.
- Corpus gap: node and Java are not installed on the lab VM (`node`, `java` missing), so the
  node and Java JIT parts of the 15.3 corpus are not in this soak. Not added in the run; a
  separate install would change the corpus.
- sshd alerts are not excluded (decision of 2026-12-09, leave as is). Admin SSH sessions used
  for monitoring during the soak count as benign alerts. Keep the number of SSH sessions low.

## First minutes (check only)

After 9 minutes (2 cycles plus admin SSH checks): 3 alerts from `sh` (S8, php-fpm helper
children, `frozen = no`, not acting) and 3 from `sshd` (S3, auth chain, `frozen = no`). These are
counted toward the benign target.

## How to read the result

On the lab: `python3 lab soak directory/report.py`. It prints elapsed hours, cycles, unique
alerts, alerts per host-hour, freezes and would-kill counts, and a split by comm and signal.

Target (15.3): at most 0.1 alerts per host-hour, zero freezes or kills on the auth chain, zero
kill-eligible events. Result is written here when the soak ends.

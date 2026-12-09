<!--
  Eclipse - Security Operations Center
  Author: Rhythm113
-->

# Fuzz reports

Every parser in the agent that reads attacker-shaped input has a libFuzzer
target. This page lists the targets, how to run them, the CI schedule, and
the defects found so far.

## Targets

| Target | Parsers covered |
|---|---|
| `fuzz_frame` | frame header and payload decoder |
| `fuzz_elf` | ELF hardening check, weakness list, RPATH/RUNPATH search path check |
| `fuzz_config` | `agent.conf` reader |
| `fuzz_http` | HTTP response, chunked body, CGI/FastCGI response, URL, base64 |
| `fuzz_crash` | crash journal messages, kmsg records |
| `fuzz_logs` | syslog and sshd, access log, error log, auditd, apt history, utmp, web shell indicators |
| `fuzz_procfs` | `/proc/stat`, meminfo, loadavg, cpuinfo, mounts, diskstats, net/dev, net/tcp, modules, dpkg status |
| `fuzz_web_status` | Apache server-status, PHP-FPM status, Tomcat manager list and status |
| `fuzz_smart` | smartctl scan and device JSON, SMART change events |
| `fuzz_binlog` | MySQL TABLE_MAP, row events, JSON and DECIMAL values |
| `fuzz_pgoutput` | pgoutput tuples, LSN text, SCRAM-SHA-256 server messages |
| `fuzz_sql` | literal and secret masking, statement classification, glob |
| `fuzz_payload` | enrollment response, server intervals, master hash and proof, endpoints, fingerprints, TERM |
| `fuzz_scripts` | custom script sidecar, script output lines and limits, script file names |
| `fuzz_ws` | WebSocket frame reader, upgrade answer, `wss://` URL, secure channel records, link key text |

Most targets read a selector byte first and pick a parser with it. The
comment at the top of each source file in `agent/fuzz/` says how the input
is split.

A target fails when a sanitizer reports a problem, when the code throws an
exception it should have caught, or when an internal invariant check
(`__builtin_trap`) fires.

## Running

Build with clang and libFuzzer:

```bash
CC=clang CXX=clang++ cmake -S . -B build-fuzz -DCMAKE_BUILD_TYPE=Debug \
    -DECLIPSE_BUILD_FUZZ=ON -DECLIPSE_BUILD_TESTS=OFF
cmake --build build-fuzz -j
```

Seed the corpus, then fuzz one target for ten minutes:

```bash
fuzz/seed.sh corpus
build-fuzz/fuzz_logs -max_total_time=600 -max_len=65536 corpus/fuzz_logs
```

Any compiler works with the standalone driver. It replays a corpus or a crash
file, or does timed blind mutation:

```bash
cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug \
    -DECLIPSE_SANITIZE=ON -DECLIPSE_FUZZ_STANDALONE=ON
cmake --build build-san -j
build-san/fuzz_logs corpus/fuzz_logs
build-san/fuzz_logs -seconds=300 -seed=1 corpus/fuzz_logs
```

Both builds use AddressSanitizer and UndefinedBehaviorSanitizer. The
standalone driver writes each input to `crash-last` before running it, so
after a crash that file holds the input that caused it. `-timeout=N`
(default 10) stops a run when one input hangs and leaves that input in
`crash-last`.

To run every target in the CI container:

```bash
docker run --rm -v "$PWD/agent:/src:ro" -v "$PWD/ci:/ci:ro" \
  -v "$PWD/work:/work" eclipse-agent-ci bash /ci/agent-ci.sh fuzz
```

`FUZZ_SECONDS` sets the time per target and `FUZZ_JOBS` the parallelism.
Findings land in `work/fuzz-out/TARGET/`.

## CI schedule

- **On push to main:** 60 s per target.
- **Every Monday:** 300 s per target.
- **On demand:** the `fuzz` workflow.
- Crashing inputs are kept for 7 days.

## Findings so far

Each finding has a fix and a regression case in `tests/`.

| Target | Defect | Fix |
|---|---|---|
| `fuzz_binlog` | A rows event whose column bitmap selects no column produced empty row images, and `parse_rows` looped forever. The binlog reader hung. | Reject an empty image while the event still has bytes. |
| `fuzz_logs` | `audit(SECONDS.FRAC:SERIAL)` with a huge `SECONDS` overflowed `sec * 1000` (signed overflow, undefined behaviour). | Reject seconds outside 0 to year 9999. |
| `fuzz_logs` | An access log line whose host had a 20-digit port overflowed `digits()` in the web log `strip_port`. | Accept only 1 to 9 digits, all of them digits. |
| `fuzz_logs` | An apt history `Start-Date:` with a huge year overflowed `mktime(...) * 1000` in `parse_local_time`. | Reject dates outside 1970 to 9999 and out-of-range fields. |

No run totals are recorded in this repository. The table lists only the
defects that were found and fixed.

## Adding a target

1. Write `fuzz/fuzz_<name>.cpp` with `LLVMFuzzerTestOneInput`. Use
   `eclipse::fuzz::Input` from `fuzz.hpp` to split the input, and
   `eclipse::fuzz::own` to copy any `string_view` into its own heap buffer
   so ASan catches reads past its end.
2. Add the name to `ECLIPSE_FUZZ_TARGETS` in `CMakeLists.txt`.
3. Add seeds to `fuzz/seed.sh`.

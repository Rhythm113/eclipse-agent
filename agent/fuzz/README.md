<!--
  Eclipse - Security Operations Center
  Author: Rhythm113

  Fuzz targets for the agent parsers.
-->

# Agent fuzz targets

Every parser in the agent reads data that an attacker on the host or on
the network can shape: log lines, /proc files, ELF binaries, HTTP and
FastCGI replies, the MySQL binlog, the PostgreSQL replication stream,
smartctl output, and frames from the server or from a proxy in front of
it. Each target below feeds one parser family with arbitrary bytes. A
target fails when a sanitizer reports a problem, when the code throws an
exception it should have caught, or when an internal invariant check
(`__builtin_trap`) fires.

| Target            | Parsers covered                                                        |
|-------------------|------------------------------------------------------------------------|
| fuzz_frame        | frame header and payload decoder                                       |
| fuzz_elf          | ELF hardening check, weakness list, RPATH/RUNPATH search path check    |
| fuzz_config       | agent.conf reader                                                      |
| fuzz_http         | HTTP response, chunked body, CGI/FastCGI response, URL, base64         |
| fuzz_crash        | crash journal messages, kmsg records                                   |
| fuzz_logs         | syslog/sshd, access log, error log, auditd, apt history, utmp, web shell indicators |
| fuzz_procfs       | /proc/stat, meminfo, loadavg, cpuinfo, mounts, diskstats, net/dev, net/tcp, modules, dpkg status |
| fuzz_web_status   | Apache server-status, PHP-FPM status, Tomcat manager list and status   |
| fuzz_smart        | smartctl scan and device JSON, SMART change events                     |
| fuzz_binlog       | MySQL TABLE_MAP, row events, JSON and DECIMAL values                   |
| fuzz_pgoutput     | pgoutput tuples, LSN text, SCRAM-SHA-256 server messages               |
| fuzz_sql          | literal and secret masking, statement classification, glob             |
| fuzz_payload      | enrollment response, server intervals, master hash and proof, endpoints, fingerprints, TERM |
| fuzz_scripts      | custom script sidecar, script output lines and limits, script file names |
| fuzz_ws           | WebSocket frame reader, upgrade answer, wss:// URL, secure channel records and M2, link key text |
| fuzz_privsep      | what the root broker reads from the net process: broker channel frames and JSON, signed command envelopes and their base64, net's batch header (PLAN 14.23) |

Most targets read a selector byte first and pick a parser with it; the
comment at the top of each source file says how the input is split.

## Building

libFuzzer (clang only):

    CC=clang CXX=clang++ cmake -S . -B build-fuzz -DCMAKE_BUILD_TYPE=Debug \
        -DECLIPSE_BUILD_FUZZ=ON -DECLIPSE_BUILD_TESTS=OFF
    cmake --build build-fuzz -j

Standalone driver (any compiler, used for gcc sanitizer runs):

    cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug \
        -DECLIPSE_SANITIZE=ON -DECLIPSE_FUZZ_STANDALONE=ON
    cmake --build build-san -j

Both builds compile all code with AddressSanitizer and
UndefinedBehaviorSanitizer. Any UBSan report aborts.

## Seed corpus

    fuzz/seed.sh corpus

writes `corpus/<target>/` with samples of each input format. Some seeds
are copied from /proc and /usr/bin on the machine that runs the script.

## Running

libFuzzer, ten minutes per target:

    build-fuzz/fuzz_logs -max_total_time=600 -max_len=65536 corpus/fuzz_logs

Standalone driver, replay a corpus or a crash file:

    build-san/fuzz_logs corpus/fuzz_logs
    build-san/fuzz_logs crash-0123abcd

Standalone driver, blind mutation for a set time:

    build-san/fuzz_logs -seconds=300 -seed=1 corpus/fuzz_logs

The standalone driver writes each input to `crash-last` before running it
and removes the file on a clean exit, so after a crash `crash-last` holds
the input that caused it. `-timeout=N` (default 10) stops the run with
exit code 70 when one input takes longer than N seconds; `crash-last`
then holds the input that hung.

## Findings so far

| Target       | Defect                                                         | Fix |
|--------------|----------------------------------------------------------------|-----|
| fuzz_binlog  | rows event whose column bitmap selects no column: each row image is empty and `parse_rows` looped forever (agent binlog reader hangs) | reject an empty image while the event still has bytes |
| fuzz_logs    | `audit(SECONDS.FRAC:SERIAL)` with a huge SECONDS overflowed `sec * 1000` (signed overflow, undefined behaviour) | reject seconds outside 0 .. year 9999 |
| fuzz_logs    | access log line whose host had a 20 digit port overflowed `digits()` in the weblog `strip_port` (signed overflow) | accept only 1 to 9 digits, all of them digits |
| fuzz_logs    | apt history `Start-Date:` with a huge year overflowed `mktime(...) * 1000` in `parse_local_time` (signed overflow) | reject dates outside 1970 .. 9999 and out of range fields |

Each fix has a regression case in tests/.

`ci/agent-ci.sh` runs every target in the CI container. See
docs/HARDENING.md for the CI matrix.

## Adding a target

1. Write `fuzz/fuzz_<name>.cpp` with `LLVMFuzzerTestOneInput`. Use
   `eclipse::fuzz::Input` from fuzz.hpp to split the input, and
   `eclipse::fuzz::own` to copy any `string_view` into its own heap buffer
   so ASan catches reads past its end.
2. Add the name to `ECLIPSE_FUZZ_TARGETS` in CMakeLists.txt.
3. Add seeds to fuzz/seed.sh.

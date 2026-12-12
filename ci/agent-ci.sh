#!/usr/bin/env bash
: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Agent CI checks. Runs inside the eclipse-agent-ci image (agent/
 * Dockerfile.ci) with the agent sources mounted read-only at /src and a
 * writable work directory at /work.
 *
 * usage: ci/agent-ci.sh [STAGE...]
 *
 *   san       gcc, ASan + UBSan, -Werror: unit tests, then every fuzz
 *             target replays the seed corpus with the standalone driver
 *   fuzz      clang + libFuzzer: every target runs FUZZ_SECONDS
 *             (default 600) from the seed corpus; any crash fails
 *   tidy      clang-tidy over src/ with TIDY_CHECKS (bugprone, cert,
 *             clang-analyzer: real defects, not style). The list lives
 *             here, not in a .clang-tidy file, because that file is
 *             YAML and cannot carry the project header.
 *   cppcheck  cppcheck over src/
 *   valgrind  plain Debug build, unit tests under valgrind memcheck
 *   units     systemd-analyze verify on every .service file in
 *             $SRC/packaging and UNIT_DIRS, then the offline exposure
 *             score of each must not exceed its UNIT_LIMITS entry
 *
 *   With no STAGE every stage runs in the order above.
 *
 * environment:
 *   SRC           agent sources (default /src)
 *   WORK          build and output directory (default /work)
 *   FUZZ_SECONDS  libFuzzer time per target (default 600)
 *   FUZZ_JOBS     targets fuzzed at the same time (default nproc)
 *   FUZZ_TARGETS  fuzz only these targets (space separated), e.g. to
 *                 re-run the ones whose code changed (default: all)
 *   JOBS          parallel compile jobs (default nproc)
 *   UNIT_DIRS     more directories with .service and .path files (space separated;
 *                 the server units: mount server/packaging and name it)
 *   UNIT_LIMITS   NAME=SCORE pairs (default eclipse-firstboot.service=7.5,
 *                 a one-shot setup run as full root, and
 *                 eclipse-agent.service=5.1, whose EDR probes need bpf and
 *                 perf_event_open and whose broker starts the net process
 *                 in its own namespaces as another user (D294), and
 *                 eclipse-update.service=7.0, which
 *                 installs packages with apt-get, and eclipse-network.service=7.0,
 *                 which runs netplan and ufw, and
 *                 eclipse-agent-reduced.service=7.1, the unit for systemd
 *                 older than 239, which has no syscall filter (D294)); others
 *                 must score <= 4.0.
 *                 .path units are verified only (they have no score)
 */
HEADER
set -euo pipefail

SRC=${SRC:-/src}
WORK=${WORK:-/work}
FUZZ_SECONDS=${FUZZ_SECONDS:-600}
FUZZ_JOBS=${FUZZ_JOBS:-$(nproc)}
UNIT_LIMITS=${UNIT_LIMITS:-eclipse-firstboot.service=7.5 eclipse-agent.service=5.1 eclipse-update.service=7.0 eclipse-network.service=7.0 eclipse-agent-reduced.service=7.1}
JOBS=${JOBS:-$(nproc)}

export ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=1:abort_on_error=1:strict_string_checks=1:detect_stack_use_after_return=1}
export UBSAN_OPTIONS=${UBSAN_OPTIONS:-print_stacktrace=1:halt_on_error=1}

TIDY_CHECKS='-*,bugprone-*,-bugprone-easily-swappable-parameters,-bugprone-narrowing-conversions,-bugprone-branch-clone,-bugprone-exception-escape,cert-*,-cert-err58-cpp,-cert-dcl21-cpp,clang-analyzer-*,-clang-analyzer-optin.performance.Padding,performance-move-const-arg,performance-unnecessary-copy-initialization,misc-redundant-expression,misc-throw-by-value-catch-by-reference'

log() { echo "[ci] $*"; }
die() { echo "[ci] FAIL: $*" >&2; exit 1; }

all_targets() {
  sed -n '/^set(ECLIPSE_FUZZ_TARGETS/,/)/p' "$SRC/CMakeLists.txt" \
    | tr ' ()' '\n\n\n' | grep '^fuzz_' || true
}

targets() {
  if [ -n "${FUZZ_TARGETS:-}" ]; then
    local t
    for t in $FUZZ_TARGETS; do
      all_targets | grep -qx "$t" || die "FUZZ_TARGETS: no target $t"
      echo "$t"
    done
  else
    all_targets
  fi
}

: <<'NOTE'
/* The seed corpus is made again on every run (it takes a second): a work
   directory kept from an older run would lack the seeds of a new target
   and new regression inputs. Each fuzz target fails if its seed
   directory is missing. */
NOTE
corpus() {
  [ -z "${CORPUS_DONE:-}" ] || return 0
  rm -rf "$WORK/corpus"
  bash "$SRC/fuzz/seed.sh" "$WORK/corpus" >/dev/null
  local t
  for t in $(all_targets); do
    [ -d "$WORK/corpus/$t" ] || die "fuzz/seed.sh made no seeds for $t"
  done
  CORPUS_DONE=1
}

stage_san() {
  log "san: configure gcc ASan/UBSan"
  cmake -S "$SRC" -B "$WORK/san" -G Ninja -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_C_COMPILER=gcc -DCMAKE_CXX_COMPILER=g++ \
    -DECLIPSE_SANITIZE=ON -DECLIPSE_FUZZ_STANDALONE=ON -DECLIPSE_WERROR=ON >/dev/null
  cmake --build "$WORK/san" -j"$JOBS"
  log "san: unit tests"
  (cd "$WORK/san" && ./eclipse-agent-tests)
  corpus
  log "san: corpus replay"
  local t
  for t in $(all_targets); do
    (cd "$WORK/san" && "./$t" "$WORK/corpus/$t") || die "$t corpus replay"
    (cd "$WORK/san" && "./$t" -timeout=10 -seconds=20 -seed=1 "$WORK/corpus/$t") || die "$t mutation"
  done
}

fuzz_one() {
  local t=$1 dir="$WORK/fuzz-out/$1"
  mkdir -p "$dir/corpus"
  rm -f "$dir"/crash-* "$dir"/leak-* "$dir"/timeout-* "$dir"/oom-*
  (cd "$dir" && "$WORK/fuzz/$t" -max_total_time="$FUZZ_SECONDS" -max_len=65536 \
      -timeout=10 -rss_limit_mb=2048 -print_final_stats=1 \
      corpus "$WORK/corpus/$t" >log.txt 2>&1)
}

stage_fuzz() {
  log "fuzz: configure clang libFuzzer"
  cmake -S "$SRC" -B "$WORK/fuzz" -G Ninja -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
    -DECLIPSE_BUILD_FUZZ=ON -DECLIPSE_BUILD_TESTS=OFF >/dev/null
  cmake --build "$WORK/fuzz" -j"$JOBS"
  corpus
  rm -f "$WORK/fuzz-out/failed"
  mkdir -p "$WORK/fuzz-out"
  log "fuzz: $(targets | wc -l) targets, ${FUZZ_SECONDS}s each, $FUZZ_JOBS at a time"
  local t failed=""
  export -f fuzz_one
  export WORK FUZZ_SECONDS
  targets | xargs -P "$FUZZ_JOBS" -I{} bash -c 'fuzz_one {} || echo {} >>"$WORK/fuzz-out/failed"' || true
  for t in $(targets); do
    local stats
    stats=$(grep -E '^stat::number_of_executed_units' "$WORK/fuzz-out/$t/log.txt" | awk '{print $2}' || true)
    log "fuzz: $t runs=${stats:-?}"
  done
  if [ -s "$WORK/fuzz-out/failed" ]; then
    failed=$(tr '\n' ' ' <"$WORK/fuzz-out/failed")
    for t in $failed; do
      echo "----- $t" >&2
      grep -A40 -E 'ERROR: |runtime error|deadly signal|Timeout|out-of-memory' "$WORK/fuzz-out/$t/log.txt" | head -60 >&2 || true
      ls "$WORK/fuzz-out/$t" | grep -E '^(crash|leak|timeout|oom)-' >&2 || true
    done
    die "fuzz targets failed: $failed"
  fi
}

stage_tidy() {
  log "tidy: compile database"
  cmake -S "$SRC" -B "$WORK/tidy" -G Ninja -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
    -DCMAKE_EXPORT_COMPILE_COMMANDS=ON >/dev/null
  cmake --build "$WORK/tidy" --target eclipse_agent_core >/dev/null 2>&1 || true
  log "tidy: clang-tidy"
  find "$SRC/src" -name '*.cpp' | sort \
    | xargs -P "$JOBS" -n 4 clang-tidy -p "$WORK/tidy" --quiet --checks="$TIDY_CHECKS" --header-filter=".*/src/.*" \
      >"$WORK/tidy.log" 2>/dev/null || true
  local n
  n=$(grep -cE ': (warning|error): ' "$WORK/tidy.log" || true)
  if [ "${n:-0}" -gt 0 ]; then
    grep -E ': (warning|error): ' "$WORK/tidy.log" | sort -u >&2
    die "clang-tidy: $n findings"
  fi
  log "tidy: clean"
}

stage_cppcheck() {
  log "cppcheck"
  cppcheck --std=c++20 --language=c++ --enable=warning,portability,performance \
    --inline-suppr --error-exitcode=1 --quiet -j "$JOBS" \
    --suppress=missingIncludeSystem --suppress=unknownMacro \
    -I "$SRC/src" "$SRC/src"
  log "cppcheck: clean"
}

stage_valgrind() {
  log "valgrind: plain Debug build"
  cmake -S "$SRC" -B "$WORK/vg" -G Ninja -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_C_COMPILER=gcc -DCMAKE_CXX_COMPILER=g++ >/dev/null
  cmake --build "$WORK/vg" -j"$JOBS" --target eclipse-agent-tests eclipse-agent
  log "valgrind: unit tests"
  (cd "$WORK/vg" && valgrind --tool=memcheck --error-exitcode=99 --leak-check=full \
     --errors-for-leak-kinds=definite --track-origins=yes --quiet ./eclipse-agent-tests)
  log "valgrind: clean"
}

unit_limit() {
  local u=$1 pair
  for pair in $UNIT_LIMITS; do
    if [ "${pair%%=*}" = "$u" ]; then echo "${pair#*=}"; return; fi
  done
  echo 4.0
}

stage_units() {
  command -v systemd-analyze >/dev/null || die "units: systemd-analyze not installed"
  : <<'NOTE'
/* The copies live on the container's own filesystem: on a Windows or
   network mount of /work every file reads as executable, which
   systemd-analyze reports as an error of the unit. */
NOTE
  local dir d f u out score limit
  dir=$(mktemp -d /tmp/units.XXXXXX)
  for d in "$SRC/packaging" ${UNIT_DIRS:-}; do
    for f in "$d"/*.service "$d"/*.path; do [ -e "$f" ] && install -m 644 "$f" "$dir/"; done
  done
  for f in "$dir"/*.path; do
    [ -e "$f" ] || continue
    out=$(SYSTEMD_LOG_LEVEL=notice systemd-analyze verify --man=no "$f" 2>&1 | grep -v '^$' || true)
    [ -z "$out" ] || { echo "$out" >&2; die "units: $(basename "$f") does not verify"; }
    log "units: $(basename "$f") verifies"
  done
  for f in "$dir"/*.service; do
    u=$(basename "$f")
    for x in $(sed -n 's/^Exec[A-Za-z]*=[-+!@:]*\([^ ]*\).*/\1/p' "$f"); do
      [ -e "$x" ] || { mkdir -p "$(dirname "$x")"; printf '#!/bin/sh\n' >"$x"; chmod 755 "$x"; }
    done
    out=$(SYSTEMD_LOG_LEVEL=notice systemd-analyze verify --man=no "$f" 2>&1 | grep -v '^$' || true)
    case "$u" in
      *-reduced.service)
        : <<'NOTE'
/* The reduced unit is for systemd older than 239 (D104, D114), where
   MemoryMax= and CPUWeight= may be unknown (219 has neither), so it keeps
   the old names on purpose. Only those deprecation notices are allowed. */
NOTE
        out=$(printf '%s\n' "$out" | grep -Ev 'Unit uses (MemoryLimit|CPUShares|BlockIOWeight)=; please use' | grep -v '^$' || true) ;;
    esac
    [ -z "$out" ] || { echo "$out" >&2; die "units: $u does not verify"; }
    score=$(systemd-analyze security --offline=yes --no-pager "$f" 2>/dev/null \
      | sed -n 's/.*Overall exposure level for [^:]*: \([0-9.]*\).*/\1/p')
    limit=$(unit_limit "$u")
    [ -n "$score" ] || die "units: no exposure score for $u"
    awk -v s="$score" -v l="$limit" 'BEGIN { exit !(s <= l) }' || {
      : <<'NOTE'
/* Show only the settings that cost score: drop lines marked with the
   check mark U+2713, written as bytes to keep this file ASCII. */
NOTE
      systemd-analyze security --offline=yes --no-pager "$f" | grep -v "$(printf '\342\234\223')" >&2 || true
      die "units: $u exposure $score is above $limit"
    }
    log "units: $u verifies, exposure $score (limit $limit)"
  done
}

main() {
  mkdir -p "$WORK"
  local stages=("$@")
  [ ${#stages[@]} -gt 0 ] || stages=(san fuzz tidy cppcheck valgrind units)
  local s
  for s in "${stages[@]}"; do
    case "$s" in
      san|fuzz|tidy|cppcheck|valgrind|units) "stage_$s" ;;
      *) die "unknown stage $s" ;;
    esac
  done
  log "all stages passed: ${stages[*]}"
}

main "$@"

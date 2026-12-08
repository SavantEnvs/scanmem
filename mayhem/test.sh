#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# The CLI, upstream's memfake helper and the victim were built by mayhem/build.sh with normal flags.
B="$SRC/mayhem/build-test"
for f in "$B/scanmem" "$B/test/memfake" "$B/smtest/memfake" "$B/scanmem_victim"; do
  [ -x "$f" ] || { echo "missing $f — run mayhem/build.sh first" >&2; emit_ctrf scanmem-cli 0 1; exit 1; }
done
passed=0; failed=0
ok()   { echo "PASS: $1"; passed=$((passed+1)); }
bad()  { echo "FAIL: $1"; failed=$((failed+1)); }

# 1) upstream's own suite (test/sm_test.sh: scans of every data type against memfake)
smlog=$(mktemp)
if (cd "$B/smtest" && bash "$SRC/test/sm_test.sh") >"$smlog" 2>&1; then ok "upstream sm_test.sh"
else bad "upstream sm_test.sh"; tail -20 "$smlog"; fi

ver=$("$B/scanmem" --version 2>&1)
if printf '%s\n' "$ver" | grep -q '^libscanmem version 0\.18'; then ok "version"; else bad "version"; fi

# 2) known-answer scans against the victim, whose memory holds fixed values
ready=$(mktemp); "$B/scanmem_victim" </dev/null >"$ready" &
VPID=$!
trap 'kill -9 $VPID 2>/dev/null' EXIT
for _ in $(seq 100); do [ -s "$ready" ] && break; sleep 0.05; done
sm() { "$B/scanmem" -p "$VPID" -e -c "$1;exit" 2>/dev/null; }
expect() {  # expect <name> <commands> <regex the listed match must satisfy>
  local out; out=$(sm "$2")
  if printf '%s\n' "$out" | grep -Eq -- "$3"; then ok "$1"; else bad "$1"; printf '  got: %s\n' "$out"; fi
}
expect "string scan"       'option scan_data_type string;" hello scanmem;list'        '^\[ 0\] .*, hello scanmem, \[string\]$'
expect "int32 scan"        'option scan_data_type int32;322420958;list'               '^\[ 0\] .*, 322420958, \[I32 \]$'
expect "float64 scan"      'option scan_data_type float64;3.25;list'                  '^\[ 0\] .*, 3\.25, \[F64 \]$'
expect "bytearray scan"    'option scan_data_type bytearray;68 65 6c 6c 6f 20 73 63;list' '^\[ 0\] .*, 68 65 6c 6c 6f 20 73 63, \[bytearray\]$'
expect "wildcard bytearray" 'option scan_data_type bytearray;68 ?? 6c 6c 6f 20 73 63;list' '^\[ 0\] .*, 68 65 6c 6c 6f 20 73 63, \[bytearray\]$'
# set writes into the target; the rescan must find the new value at the same place
expect "set + rescan"      'option scan_data_type int32;322420958;set 0=777;777;list' '^\[ 0\] .*, 777, \[I32 \]$'
expect "set back"          'option scan_data_type int32;777;set 0=322420958;322420958;list' '^\[ 0\] .*, 322420958, \[I32 \]$'
# a value that is not in the target memory gives no match
out=$(sm 'option scan_data_type int32;1987654321;list')
if printf '%s\n' "$out" | grep -q '^\['; then bad "no false match"; printf '  got: %s\n' "$out"; else ok "no false match"; fi

emit_ctrf scanmem-cli "$passed" "$failed"

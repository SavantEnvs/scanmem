#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# Out-of-tree autotools builds under mayhem/ (gitignored by mayhem/.gitignore); outputs in mayhem/out.
FUZZ_BUILD="$SRC/mayhem/build-fuzz"
TEST_BUILD="$SRC/mayhem/build-test"
OUT="$SRC/mayhem/out"
mkdir -p "$FUZZ_BUILD" "$TEST_BUILD" "$OUT"

# 1) Generate the build system the way upstream documents it (README: ./autogen.sh). Offline:
#    libtool/automake/autoconf/intltool are in the image.
[ -x configure ] || ./autogen.sh

# 2) libscanmem with the fuzz flags (ASan+UBSan halting, DWARF 3), static, no GUI / readline.
#    Re-runs reuse the configured tree (make picks up source edits).
cd "$FUZZ_BUILD"
[ -f config.status ] || "$SRC/configure" --disable-gui --without-readline --disable-shared --enable-static \
    CC="$CC" CFLAGS="-O1 -fsanitize=fuzzer-no-link $SANITIZER_FLAGS $DEBUG_FLAGS"
make -j"$MAYHEM_JOBS" libscanmem.la
LIBSM="$FUZZ_BUILD/.libs/libscanmem.a"

HFLAGS="-O1 -fsanitize=fuzzer-no-link $SANITIZER_FLAGS $DEBUG_FLAGS -D_GNU_SOURCE -I$FUZZ_BUILD -I$SRC"
$CC $HFLAGS -c "$SRC/mayhem/lsan_off.c" -o "$OUT/lsan_off.o"
$CC $HFLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"
for t in commands memory; do
  def=""; [ "$t" = memory ] && def="-DFUZZ_TARGET_MEMORY"
  $CC $HFLAGS $def -c "$SRC/mayhem/harnesses/fuzz_scanmem.c" -o "$OUT/fuzz_scanmem_$t.o"
  $CC $HFLAGS $LIB_FUZZING_ENGINE "$OUT/fuzz_scanmem_$t.o" "$OUT/lsan_off.o" "$LIBSM" -lm \
      -o "$OUT/fuzz_scanmem_$t"
  $CC $HFLAGS "$OUT/standalone_main.o" "$OUT/fuzz_scanmem_$t.o" "$OUT/lsan_off.o" "$LIBSM" -lm \
      -o "$OUT/fuzz_scanmem_$t-standalone"
done

# The process the harnesses scan: uninstrumented and static (small, fast, deterministic maps).
$CC -O1 $DEBUG_FLAGS -static "$SRC/mayhem/harnesses/scanmem_victim.c" -o "$OUT/scanmem_victim"

# 3) The CLI + upstream's memfake test helper with the project's NORMAL flags, for mayhem/test.sh.
cd "$TEST_BUILD"
[ -f config.status ] || env -u CFLAGS -u LDFLAGS "$SRC/configure" --disable-gui --without-readline \
    CFLAGS="-O2 -g $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS"
make -j"$MAYHEM_JOBS"
make -C test memfake
$CC -O2 -static "$SRC/mayhem/harnesses/scanmem_victim.c" -o "$TEST_BUILD/scanmem_victim"
# sm_test.sh runs `./memfake` and `../scanmem`: give it a run dir whose memfake lets scanmem attach.
$CC -O2 "$SRC/mayhem/harnesses/ptracer_any.c" -o "$TEST_BUILD/ptracer_any"
mkdir -p "$TEST_BUILD/smtest"
printf '#!/bin/sh\nexec "%s/ptracer_any" "%s/test/memfake" "$@"\n' "$TEST_BUILD" "$TEST_BUILD" > "$TEST_BUILD/smtest/memfake"
chmod +x "$TEST_BUILD/smtest/memfake"

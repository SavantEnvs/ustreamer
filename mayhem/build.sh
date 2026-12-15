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

OUT="$SRC/mayhem/out"          # gitignored (mayhem/.gitignore)
mkdir -p "$OUT"
JANUS_DEPS=/opt/toolchains/deps/janus-gateway-1.3.1   # headers only (Dockerfile; Debian ships no janus-dev)
# -fsanitize=fuzzer-no-link: SanCov on the project code too, so the fuzzer sees its edges.
FUZZ_CFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link -O1 -std=c17 -D_GNU_SOURCE"

# 1) The project itself, through its own Makefile, sanitized + DWARF 3: src/build/**/*.o (gitignored
#    upstream) plus ustreamer.bin and ustreamer-dump.bin. Incremental, so a re-run is cheap.
#    Calling src/Makefile directly leaves the top-level Makefile's WITH_PTHREAD_NP / WITH_SETPROCTITLE /
#    WITH_PDEATHSIG off on purpose: they only name threads, set the process title and arm the
#    parent-death signal (process-global, not input parsing); fuzz_options leaves their options out.
make -C src -j"$MAYHEM_JOBS" CC="$CC" CFLAGS="$FUZZ_CFLAGS" LDFLAGS="$SANITIZER_FLAGS"

B="$SRC/src/build"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.c" -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

# link <name> <objects/libs...>: the libFuzzer binary and its -standalone reproducer.
link() {
	local name="$1"; shift
	$CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/$name.o" "$OUT/lsan_off.o" "$@" -o "$OUT/$name"
	$CC $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/$name.o" "$OUT/standalone_main.o" "$OUT/lsan_off.o" "$@" -o "$OUT/$name-standalone"
}
harness() { # harness <name> <include dirs...>
	local name="$1"; shift
	$CC $FUZZ_CFLAGS "$@" -c "$SRC/mayhem/harnesses/$name.c" -o "$OUT/$name.o"
}
LIBS="-ljpeg -lm -pthread -lrt -latomic"

# 2) src/ harnesses, linked against the sanitized project objects from step 1.
harness fuzz_cpu_encoder -I"$SRC/src"
link fuzz_cpu_encoder "$B/ustreamer/encoders/cpu/encoder.o" "$B/libs/frame.o" "$B/libs/logging.o" $LIBS
harness fuzz_unjpeg -I"$SRC/src"
link fuzz_unjpeg "$B/libs/unjpeg.o" "$B/libs/frame.o" "$B/libs/logging.o" $LIBS
harness fuzz_static_path -I"$SRC/src"
link fuzz_static_path "$B/ustreamer/http/static.o" "$B/ustreamer/http/path.o" "$B/ustreamer/http/mime.o" \
	"$B/libs/logging.o" -levent $LIBS

# The whole streamer minus its main(): the HTTP server harness sets it up the way main.c does.
USTR_OBJS=$(find "$B/libs" "$B/ustreamer" -name '*.o' ! -path "$B/ustreamer/main.o" | sort)
harness fuzz_http_server -I"$SRC/src"
link fuzz_http_server $USTR_OBJS -levent -levent_pthreads $LIBS

harness fuzz_options -I"$SRC/src"
link fuzz_options $USTR_OBJS -levent -levent_pthreads $LIBS

# The ustreamer-dump side: memsink client + its output writer.
harness fuzz_memsink_client -I"$SRC/src"
link fuzz_memsink_client "$B/dump/file.o" "$B/libs/memsink.o" "$B/libs/memsinksh.o" "$B/libs/frame.o" \
	"$B/libs/base64.o" "$B/libs/logging.o" $LIBS

# 3) Janus plugin harnesses: upstream builds janus/src/*.c into a plugin .so (janus/Makefile) that
#    needs the Janus headers; compile the plugin sources these targets reach, sanitized, the same way.
JDIR="$OUT/janus"
mkdir -p "$JDIR"
JFLAGS="$FUZZ_CFLAGS -I$SRC/janus/src -I$JANUS_DEPS/include $(pkg-config --cflags glib-2.0 jansson)"
for f in rtpc rtpv rtp h264 uslibs/frame uslibs/logging; do
	extra=""
	# rtpc.c reads the 2-byte STAP-A NALU size through a u16 cast at any payload offset
	# (`ntohs(*(u16 *)aggregated_unit)`, rtpc.c:115): misaligned on every STAP-A packet, benign on
	# x86/ARMv7+. UBSan's alignment check alone is relaxed for this one file, so the depacketizer
	# behind it can be fuzzed; ASan and every other UBSan check stay on and halting.
	[ "$f" = rtpc ] && extra="-fno-sanitize=alignment"
	$CC $JFLAGS $extra -c "$SRC/janus/src/$f.c" -o "$JDIR/$(echo "$f" | tr / _).o"
done
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/harnesses/janus_core_log.c" -o "$JDIR/janus_core_log.o"
JOBJS="$JDIR/rtp.o $JDIR/h264.o $JDIR/uslibs_frame.o $JDIR/uslibs_logging.o $JDIR/janus_core_log.o"
JLIBS="$(pkg-config --libs glib-2.0) -lm -pthread -latomic"
harness fuzz_rtpc $JFLAGS
link fuzz_rtpc "$JDIR/rtpc.o" $JOBJS $JLIBS
harness fuzz_rtpv $JFLAGS
link fuzz_rtpv "$JDIR/rtpv.o" $JOBJS $JLIBS

# 4) The test suite, with NORMAL flags (no sanitizers): upstream's own path-normalizer self-test
#    (src/ustreamer/http/path.c, -DTEST_HTTP_PATH) and the encoder/decoder known-answer round trip.
T="$OUT/tests"
mkdir -p "$T"
TFLAGS="-O2 -std=c17 -D_GNU_SOURCE $COVERAGE_FLAGS"
$CC $TFLAGS -DTEST_HTTP_PATH "$SRC/src/ustreamer/http/path.c" -o "$T/test_http_path" -lm
$CC $TFLAGS -I"$SRC/src" "$SRC/mayhem/tests/test_codec.c" "$SRC/src/ustreamer/encoders/cpu/encoder.c" \
	"$SRC/src/libs/unjpeg.c" "$SRC/src/libs/frame.c" "$SRC/src/libs/logging.c" \
	-o "$T/test_codec" -ljpeg -lm -pthread -latomic

ls -l "$OUT"

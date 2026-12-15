// Fuzz the ustreamer command line parser, us_options_parse() (src/ustreamer/options.c), with the
// same set-up main.c does (us_options_init / us_capture_init / us_encoder_init / us_stream_init /
// us_server_init, then destroy). Reaches getopt_long over the option table and every value parser:
// numbers and ranges, _parse_resolution, format / standard / io-method / encoder name lookups,
// image controls (default/auto/number), glitched resolutions, blank / last-as-blank, server options.
//
// Input: records of [option byte][value up to NUL]; the byte picks an option from the allow-list
// below and the harness passes "--name=value" (or "--name" for a flag). The allow-list leaves out
// the options whose effect is outside this process or that only print: --*sink* (creates and maps
// a POSIX shm object named by the value), --help / --features (print the full help / build), and
// options of features this build does not compile: gpio, systemd, v4p, and the top-level Makefile's
// WITH_PDEATHSIG / WITH_SETPROCTITLE (mayhem/build.sh runs `make -C src`, which leaves them off;
// --exit-on-parent-death and --process-name-prefix would set process-global state: the parent-death
// signal and the process title over argv). Logging options change process-global settings, which are
// reset after every input.
#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libs/logging.h"
#include "libs/capture.h"
#include "ustreamer/options.h"
#include "ustreamer/encoder.h"
#include "ustreamer/stream.h"
#include "ustreamer/http/server.h"

static const struct { const char *name; int has_arg; } OPTS[] = {
	{"device", 1}, {"input", 1}, {"resolution", 1}, {"format", 1}, {"format-swap-rgb", 0},
	{"tv-standard", 1}, {"io-method", 1}, {"desired-fps", 1}, {"min-frame-size", 1},
	{"allow-truncated-frames", 0}, {"persistent", 0}, {"dv-timings", 0}, {"buffers", 1},
	{"workers", 1}, {"quality", 1}, {"encoder", 1}, {"glitched-resolutions", 1}, {"blank", 1},
	{"last-as-blank", 1}, {"slowdown", 0}, {"open-on-demand", 1}, {"device-timeout", 1},
	{"device-error-delay", 1}, {"m2m-device", 1}, {"media-device", 1}, {"media-entity-name", 1},
	{"image-default", 0}, {"brightness", 1}, {"contrast", 1}, {"saturation", 1}, {"hue", 1},
	{"gamma", 1}, {"sharpness", 1}, {"backlight-compensation", 1}, {"white-balance", 1},
	{"gain", 1}, {"color-effect", 1}, {"rotate", 1}, {"flip-vertical", 1}, {"flip-horizontal", 1},
	{"host", 1}, {"port", 1}, {"unix", 1}, {"unix-rm", 0}, {"unix-mode", 1}, {"user", 1},
	{"passwd", 1}, {"static", 1}, {"drop-same-frames", 1}, {"allow-origin", 1},
	{"instance-id", 1}, {"fake-resolution", 1}, {"tcp-nodelay", 0}, {"server-timeout", 1},
	{"h264-bitrate", 1}, {"h264-gop", 1}, {"h264-m2m-device", 1}, {"h264-boost", 0},
	{"exit-on-device-error", 0}, {"exit-on-no-clients", 1},
	{"notify-parent", 0}, {"cpu-scaling-governor-idle", 1},
	{"cpu-scaling-governor-active", 1}, {"log-level", 1}, {"perf", 0}, {"verbose", 0},
	{"debug", 0}, {"force-log-colors", 0}, {"no-log-colors", 0}, {"version", 0},
};
#define N_OPTS (sizeof(OPTS) / sizeof(OPTS[0]))
#define MAX_ARGS 24

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc; (void)argv;
	US_LOGGING_INIT;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	char *args[MAX_ARGS + 2] = {0};
	int nargs = 0;
	args[nargs++] = strdup("ustreamer");
	size_t i = 0;
	while (i < size && nargs <= MAX_ARGS) {
		const unsigned idx = data[i++] % N_OPTS;
		const uint8_t *val = data + i;
		const uint8_t *end = memchr(val, '\0', size - i);
		const size_t len = (end ? (size_t)(end - val) : size - i);
		i += len + (end ? 1 : 0);
		const size_t nl = strlen(OPTS[idx].name);
		char *arg = malloc(nl + len + 4);
		memcpy(arg, "--", 2);
		memcpy(arg + 2, OPTS[idx].name, nl);
		size_t al = nl + 2;
		if (OPTS[idx].has_arg) {
			arg[al++] = '=';
			memcpy(arg + al, val, len);
			al += len;
		}
		arg[al] = '\0';
		args[nargs++] = arg;
	}

	optind = 0; // full getopt re-initialisation for every parse
	us_options_s *opts = us_options_init(nargs, args);
	us_capture_s *cap = us_capture_init();
	us_encoder_s *enc = us_encoder_init();
	us_stream_s *stream = us_stream_init(cap, enc);
	us_server_s *server = us_server_init(stream);
	(void)us_options_parse(opts, cap, enc, stream, server);
	us_server_destroy(server);
	us_stream_destroy(stream);
	us_encoder_destroy(enc);
	us_capture_destroy(cap);
	us_options_destroy(opts);

	us_g_log_level = US_LOG_LEVEL_INFO;
	us_g_log_colored = false;
	for (int k = 0; k < nargs; ++k) {
		free(args[k]);
	}
	return 0;
}

// Fuzz the uStreamer HTTP server (src/ustreamer/http/server.c) with raw bytes from an HTTP client.
//
// The server is set up exactly as src/ustreamer/main.c does it (us_options_parse() on a fixed
// command line, us_stream_update_blank(), us_server_listen()) on a UNIX socket in a scratch dir, with
// no capture device (--device points nowhere, as on a box whose camera is unplugged). Each input is
// written by a fresh client connection; the server's own event loop is then pumped in this thread
// until it goes quiet, the client reads whatever came back and hangs up. This reaches libevent's
// request parser, _http_preprocess_request (CORS / OPTIONS / auth), /, /favicon.ico, /state,
// /snapshot, /stream with their query parameters, and us_evhttp_get_hostport (X-Forwarded-For).
//
// In the real program a second (stream) thread activates the server's refresher event for every new
// frame; here the harness activates it after each request, which serves the blank frame to any
// waiting /snapshot and /stream clients (the "no signal" picture a device-less server streams).
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <event2/event.h>

#include "libs/logging.h"
#include "libs/capture.h"
#include "ustreamer/options.h"
#include "ustreamer/encoder.h"
#include "ustreamer/stream.h"
#include "ustreamer/http/server.h"

static us_server_s *g_server;
static struct sockaddr_un g_addr;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc; (void)argv;
	US_LOGGING_INIT;
	// main.c's us_install_signals_handler(..., true) ignores SIGPIPE (libs/signal.c), so a client
	// hanging up mid-reply is an EPIPE for libevent, not a fatal signal.
	signal(SIGPIPE, SIG_IGN);

	static char dir[4096];
	const char *tmp = getenv("TMPDIR");
	snprintf(dir, sizeof(dir), "%s/ustreamer-http-XXXXXX", (tmp && tmp[0]) ? tmp : "/tmp");
	if (mkdtemp(dir) == NULL) {
		abort();
	}
	static char unix_arg[4200];
	snprintf(unix_arg, sizeof(unix_arg), "--unix=%s/http.sock", dir);
	static char device_arg[4200];
	snprintf(device_arg, sizeof(device_arg), "--device=%s/video0", dir);

	static char *args[] = {
		"ustreamer", NULL, NULL, "--unix-rm", "--resolution=160x120",
		"--allow-origin=*", "--instance-id=fuzz", "--log-level=0", NULL,
	};
	args[1] = device_arg;
	args[2] = unix_arg;
	const int nargs = (int)(sizeof(args) / sizeof(args[0])) - 1;

	us_options_s *opts = us_options_init(nargs, args);
	us_capture_s *cap = us_capture_init();
	us_encoder_s *enc = us_encoder_init();
	us_stream_s *stream = us_stream_init(cap, enc);
	g_server = us_server_init(stream);
	if (us_options_parse(opts, cap, enc, stream, g_server) != 0) {
		abort();
	}
	us_stream_update_blank(stream, cap);
	if (us_server_listen(g_server) != 0) {
		abort();
	}
	g_addr.sun_family = AF_UNIX;
	snprintf(g_addr.sun_path, sizeof(g_addr.sun_path), "%s/http.sock", dir);
	return 0;
}

// Run the server's event loop until neither it nor the client socket makes progress.
static void _pump(int fd) {
	char buf[65536];
	for (int idle = 0; idle < 32;) {
		event_base_loop(g_server->run->base, EVLOOP_NONBLOCK);
		ssize_t n = (fd >= 0 ? recv(fd, buf, sizeof(buf), MSG_DONTWAIT) : -1);
		if (n > 0) {
			idle = 0;
		} else if (n == 0) {
			break;
		} else {
			++idle;
		}
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
	if (fd < 0) {
		abort();
	}
	if (connect(fd, (struct sockaddr *)&g_addr, sizeof(g_addr)) < 0) {
		abort();
	}
	size_t off = 0;
	while (off < size) {
		const ssize_t n = send(fd, data + off, size - off, MSG_NOSIGNAL);
		if (n > 0) {
			off += n;
		} else if (n < 0 && errno == EAGAIN) {
			_pump(-1); // let the server drain the socket
		} else {
			break;
		}
	}
	_pump(fd);
	event_active(g_server->run->refresher, 0, 0); // as the stream thread does on a new frame
	_pump(fd);
	close(fd);
	_pump(-1);
	event_active(g_server->run->refresher, 0, 0);
	_pump(-1);
	return 0;
}

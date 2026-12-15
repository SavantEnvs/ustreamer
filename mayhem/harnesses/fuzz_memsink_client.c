// Fuzz the memsink client as ustreamer-dump runs it (src/dump/main.c): the input is the content of
// the shared-memory object another process (the ustreamer memsink server) writes, i.e. the
// us_memsink_shared_s header (src/libs/memsinksh.h) followed by the frame data. The harness drops the
// input into a POSIX shm object, opens it with us_memsink_init_opened() as a client, reads it with
// us_memsink_client_get() (magic / version / id / used checks, client "wants" handshake, frame copy)
// twice, and writes each frame like `ustreamer-dump --output /dev/null --json` (dump/file.c: base64 +
// frame meta), plus the raw writer.
//
// Precondition (the writer's contract): the server never publishes more than the object's data area,
// us_memsink_server_put() refuses frames with used > data_size (libs/memsink.c), and it fills the
// header's C bool fields (online, key, wants.key) from real bools; inputs whose header claims more
// data, or holds a bool byte other than 0/1, are rejected with -1.
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#include "libs/logging.h"
#include "libs/frame.h"
#include "libs/memsink.h"
#include "libs/memsinksh.h"
#include "dump/file.h"

static char g_obj[128];
static uz g_data_size;
static us_output_file_s *g_json;
static us_output_file_s *g_raw;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc; (void)argv;
	US_LOGGING_INIT;
	snprintf(g_obj, sizeof(g_obj), "/ustreamer-fuzz-%d.h264", (int)getpid());
	g_data_size = us_memsinksh_calculate_size(g_obj);
	if ((g_json = us_output_file_init("/dev/null", true)) == NULL
		|| (g_raw = us_output_file_init("/dev/null", false)) == NULL) {
		abort();
	}
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	const uz total = sizeof(us_memsink_shared_s) + g_data_size;
	if (size > total) {
		return -1;
	}
	{
		// The object is zero-filled past the input, so a short input leaves the tail of `used` zero.
		u8 hdr[sizeof(us_memsink_shared_s)] = {0};
		memcpy(hdr, data, (size < sizeof(hdr) ? size : sizeof(hdr)));
		uz used;
		memcpy(&used, hdr + offsetof(us_memsink_shared_s, used), sizeof(used));
		if (used > g_data_size) {
			return -1;
		}
	}

	static const size_t BOOLS[] = {
		offsetof(us_memsink_shared_s, wants) + offsetof(us_memsink_wants_s, key),
		offsetof(us_memsink_shared_s, online),
		offsetof(us_memsink_shared_s, key),
	};
	for (size_t i = 0; i < sizeof(BOOLS) / sizeof(BOOLS[0]); ++i) {
		if (BOOLS[i] < size && data[BOOLS[i]] > 1) {
			return -1;
		}
	}

	const int fd = shm_open(g_obj, O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (fd < 0 || ftruncate(fd, total) < 0) {
		abort();
	}
	u8 *mem = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (mem == MAP_FAILED) {
		abort();
	}
	memcpy(mem, data, size);
	munmap(mem, total);
	close(fd);

	us_memsink_s *sink = us_memsink_init_opened("input", g_obj, false, 0, false, 0, 1);
	if (sink == NULL) {
		abort();
	}
	us_frame_s *frame = us_frame_init();
	for (int i = 0; i < 2; ++i) {
		us_memsink_wants_s w_get = {0};
		us_memsink_wants_s w_put = {.key = (i == 0)};
		if (us_memsink_client_get(sink, frame, &w_get, (i == 0 ? &w_put : NULL)) == 0) {
			char fourcc[8];
			(void)us_fourcc_to_string(frame->format, fourcc, sizeof(fourcc));
			us_output_file_write(g_json, frame);
			us_output_file_write(g_raw, frame);
		}
	}
	us_frame_destroy(frame);
	us_memsink_destroy(sink);
	shm_unlink(g_obj);
	return 0;
}

// Fuzz us_unjpeg() (src/libs/unjpeg.c): an MJPEG frame from a capture device is decoded to RGB24
// before H.264 encoding (src/ustreamer/stream.c). The input is the JPEG frame.
//
// The header-only pass (decode=false) runs on every input. The full decode runs only when the
// header's geometry is within what the capture layer accepts (US_VIDEO_MAX_WIDTH x
// US_VIDEO_MAX_HEIGHT, libs/capture.h), as a real device frame is, AND within a pixel budget of
// 4096x4096 (16 Mpx, above 4K UHD capture). At the capture maximum (15360x8640) us_unjpeg asks for a
// ~530 MB output buffer (w*h*4, frame.c); with libjpeg's own buffers and ASan's quarantine of the
// previous frame, one corrupt frame of that size passes libFuzzer's 2 GB RSS limit and reports an OOM
// that only measures the host's memory. 16 Mpx keeps the output buffer at 64 MB; every decode path
// (all JPEG features, scanline and colour conversion code) is still reached at smaller sizes.
#include <stdint.h>
#include <stdlib.h>
#include <linux/videodev2.h>

#include "libs/frame.h"
#include "libs/logging.h"
#include "libs/capture.h"
#include "libs/unjpeg.h"

#define FUZZ_MAX_DECODE_PIXELS (4096u * 4096u)

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc; (void)argv;
	US_LOGGING_INIT;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return -1;
	}
	us_frame_s *src = us_frame_init();
	us_frame_s *dest = us_frame_init();
	us_frame_set_data(src, data, size);
	src->format = V4L2_PIX_FMT_MJPEG;
	src->online = true;
	if (us_unjpeg(src, dest, false) == 0
		&& dest->width <= US_VIDEO_MAX_WIDTH && dest->height <= US_VIDEO_MAX_HEIGHT
		&& (uint64_t)dest->width * dest->height <= FUZZ_MAX_DECODE_PIXELS
	) {
		us_unjpeg(src, dest, true);
	}
	us_frame_destroy(dest);
	us_frame_destroy(src);
	return 0;
}

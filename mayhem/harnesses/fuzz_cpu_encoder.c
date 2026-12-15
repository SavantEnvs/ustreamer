// Fuzz us_cpu_encoder_compress() (src/ustreamer/encoders/cpu/encoder.c): a raw frame from a capture
// device (or memsink) is compressed to JPEG. Reaches every scanline writer (YUYV/YVYU/UYVY, YUV420/
// YVU420 planar, GREY, RGB565, RGB24/BGR24) and the JPEG destination manager.
//
// Input layout: [fmt][w][h][pad][quality] + pixel data.
// Preconditions come from the V4L2 contract the capture code relies on (libs/capture.c):
//  - bytesperline (stride) >= width * bytes-per-pixel; the frame holds stride*height bytes
//    (x1.5 for the 4:2:0 planar formats);
//  - packed 4:2:2 and planar 4:2:0 formats have an even width (2-pixel macropixels / chroma subsampling),
//    and 4:2:0 has an even height.
// Inputs that cannot form such a frame are rejected with -1.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <linux/videodev2.h>

#include "libs/frame.h"
#include "libs/logging.h"
#include "ustreamer/encoders/cpu/encoder.h"

static const struct { uint fmt; uint bpp; int yuv422; int planar; } FMTS[] = {
	{V4L2_PIX_FMT_YUYV, 2, 1, 0},
	{V4L2_PIX_FMT_YVYU, 2, 1, 0},
	{V4L2_PIX_FMT_UYVY, 2, 1, 0},
	{V4L2_PIX_FMT_YUV420, 1, 0, 1},
	{V4L2_PIX_FMT_YVU420, 1, 0, 1},
	{V4L2_PIX_FMT_GREY, 1, 0, 0},
	{V4L2_PIX_FMT_RGB565, 2, 0, 0},
	{V4L2_PIX_FMT_RGB24, 3, 0, 0},
	{V4L2_PIX_FMT_BGR24, 3, 0, 0},
};

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc; (void)argv;
	US_LOGGING_INIT;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 5) {
		return -1;
	}
	const unsigned idx = data[0] % (sizeof(FMTS) / sizeof(FMTS[0]));
	uint width = 1 + data[1] % 64;
	uint height = 1 + data[2] % 64;
	const uint pad = data[3] % 16;
	const uint quality = 1 + data[4] % 100;
	data += 5;
	size -= 5;

	if (FMTS[idx].yuv422 || FMTS[idx].planar) {
		width = (width + 1) & ~1u;
	}
	if (FMTS[idx].planar) {
		height = (height + 1) & ~1u;
	}
	const uint stride = width * FMTS[idx].bpp + pad;
	size_t need = (size_t)stride * height;
	if (FMTS[idx].planar) {
		need += need / 2;
	}
	if (size < need) {
		return -1;
	}

	us_frame_s *src = us_frame_init();
	us_frame_s *dest = us_frame_init();
	us_frame_set_data(src, data, need);
	src->width = width;
	src->height = height;
	src->format = FMTS[idx].fmt;
	src->stride = stride;
	src->online = true;
	us_cpu_encoder_compress(src, dest, quality);
	us_frame_destroy(dest);
	us_frame_destroy(src);
	return 0;
}

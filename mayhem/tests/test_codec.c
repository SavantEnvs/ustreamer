// Known-answer round trip of the raw-frame JPEG encoder (src/ustreamer/encoders/cpu/encoder.c) and
// the JPEG decoder (src/libs/unjpeg.c): a known RGB24 / BGR24 / GREY / YUYV image, with stride
// padding, is compressed at quality 100, decoded back to RGB24, and every pixel must come back
// within a small tolerance. Prints one "ok"/"FAILED" line per case.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/videodev2.h>

#include "libs/frame.h"
#include "libs/logging.h"
#include "libs/unjpeg.h"
#include "ustreamer/encoders/cpu/encoder.h"

#define W 32
#define H 24
#define PAD 7
#define TOL 12

static void _expected_rgb(uint x, uint y, u8 *r, u8 *g, u8 *b) {
	*r = (u8)(40 + x * 4);
	*g = (u8)(y * 9);
	*b = (u8)(100 + x * 2 + y * 3);
}

static int _check(const char *name, uint format, uint bpp, int grey, int yuyv) {
	const uint stride = W * bpp + PAD;
	u8 *raw = calloc(stride, H);
	for (uint y = 0; y < H; ++y) {
		for (uint x = 0; x < W; ++x) {
			u8 r, g, b;
			_expected_rgb(x, y, &r, &g, &b);
			u8 *p = raw + y * stride + x * bpp;
			if (grey) {
				p[0] = g;
			} else if (yuyv) {
				// Y per pixel, flat chroma (U = V = 128)
				p[0] = g;
				p[1] = 128;
			} else if (format == V4L2_PIX_FMT_BGR24) {
				p[0] = b; p[1] = g; p[2] = r;
			} else {
				p[0] = r; p[1] = g; p[2] = b;
			}
		}
	}
	us_frame_s *src = us_frame_init();
	us_frame_s *jpeg = us_frame_init();
	us_frame_s *out = us_frame_init();
	us_frame_set_data(src, raw, stride * H);
	src->width = W;
	src->height = H;
	src->stride = stride;
	src->format = format;
	us_cpu_encoder_compress(src, jpeg, 100);

	int ok = (jpeg->format == V4L2_PIX_FMT_JPEG && jpeg->used > 100
		&& jpeg->data[0] == 0xFF && jpeg->data[1] == 0xD8
		&& us_unjpeg(jpeg, out, true) == 0
		&& out->width == W && out->height == H && out->used == W * H * 3);
	uint worst = 0;
	for (uint y = 0; ok && y < H; ++y) {
		for (uint x = 0; x < W; ++x) {
			u8 r, g, b;
			_expected_rgb(x, y, &r, &g, &b);
			if (grey || yuyv) {
				r = b = g;
			}
			const u8 *q = out->data + (y * W + x) * 3;
			const int d[3] = {abs(q[0] - r), abs(q[1] - g), abs(q[2] - b)};
			for (int c = 0; c < 3; ++c) {
				if ((uint)d[c] > worst) {
					worst = d[c];
				}
			}
		}
	}
	if (worst > TOL) {
		ok = 0;
	}
	printf("Testing %s round trip ... %s (max delta %u)\n", name, ok ? "ok" : "FAILED", worst);
	us_frame_destroy(out);
	us_frame_destroy(jpeg);
	us_frame_destroy(src);
	free(raw);
	return ok ? 0 : -1;
}

int main(void) {
	US_LOGGING_INIT;
	int retval = 0;
	retval += _check("RGB24", V4L2_PIX_FMT_RGB24, 3, 0, 0);
	retval += _check("BGR24", V4L2_PIX_FMT_BGR24, 3, 0, 0);
	retval += _check("GREY", V4L2_PIX_FMT_GREY, 1, 1, 0);
	retval += _check("YUYV", V4L2_PIX_FMT_YUYV, 2, 0, 1);
	return retval;
}

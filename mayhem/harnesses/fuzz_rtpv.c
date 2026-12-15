// Fuzz the H.264 RTP packetizer of the Janus plugin, us_rtpv_wrap() (janus/src/rtpv.c): an encoded
// H.264 Annex-B frame (from the memsink the plugin reads) is split at start codes into NAL units and
// packed into single-NAL / FU-A RTP datagrams (janus/src/rtp.c header writer).
//
// Input: [flags] + the Annex-B frame. us_rtpv_wrap() is only called on V4L2_PIX_FMT_H264 frames
// (janus/src/plugin.c), so the frame is tagged H264.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <linux/videodev2.h>

#include "rtpv.h"

static size_t g_bytes;

static void _on_rtp(const us_rtp_s *rtp) {
	// Touch every byte of the datagram, as the plugin's relay to Janus would.
	for (uz i = 0; i < rtp->used; ++i) {
		g_bytes += rtp->datagram[i];
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return -1;
	}
	const bool zero_playout_delay = data[0] & 1;
	us_rtpv_s *rtpv = us_rtpv_init(_on_rtp);
	us_frame_s *frame = us_frame_init();
	us_frame_set_data(frame, data + 1, size - 1);
	frame->format = V4L2_PIX_FMT_H264;
	frame->key = (data[0] >> 1) & 1;
	frame->online = true;
	us_rtpv_wrap(rtpv, frame, zero_playout_delay);
	us_frame_destroy(frame);
	us_rtpv_destroy(rtpv);
	return 0;
}

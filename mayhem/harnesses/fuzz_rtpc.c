// Fuzz the H.264 RTP depacketizer of the Janus plugin, us_rtpc_unwrap() (janus/src/rtpc.c), fed the
// way janus/src/client.c feeds it: one RTP payload (after Janus strips the RTP header) per packet,
// with its sequence number and timestamp. Reaches single-NAL / STAP-A / FU-A depacketizing, sequence
// and timestamp tracking, the SPS parser (janus/src/h264.c) and frame assembly.
//
// Input: a stream of packets, each [len lo][len hi][seq delta][rts lo][rts hi] + len payload bytes.
// Each payload is passed in an exact-size heap copy, so over-reads are caught. client.c only calls
// the unwrapper with payload_size >= 1, and re-calls it once on US_RUR_DEPACKETIZATION_FAILED_RETRY.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "rtpc.h"

static us_frame_s *g_spare;

static us_frame_s *_on_frame(us_frame_s *frame, void *user_data) {
	(void)user_data;
	// Like client.c: hand the finished frame off and give the depacketizer an empty one.
	us_frame_s *const next = g_spare;
	g_spare = frame;
	next->used = 0;
	return next;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	us_rtpc_s *rtpc = us_rtpc_init(_on_frame, NULL);
	g_spare = us_frame_init();
	size_t i = 0;
	uint16_t seq = 0;
	while (i + 5 <= size) {
		const unsigned len = (data[i] | (data[i + 1] << 8)) % 1500;
		seq += data[i + 2];
		const uint32_t rts = data[i + 3] | (data[i + 4] << 8);
		i += 5;
		if (len < 1 || i + len > size) {
			break;
		}
		uint8_t *payload = malloc(len);
		memcpy(payload, data + i, len);
		if (us_rtpc_unwrap(rtpc, payload, len, seq, rts) == US_RUR_DEPACKETIZATION_FAILED_RETRY) {
			us_rtpc_unwrap(rtpc, payload, len, seq, rts);
		}
		free(payload);
		i += len;
	}
	us_rtpc_destroy(rtpc);
	us_frame_destroy(g_spare);
	g_spare = NULL;
	return 0;
}

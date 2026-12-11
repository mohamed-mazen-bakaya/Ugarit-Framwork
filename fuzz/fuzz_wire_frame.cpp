#include "ugarit/framework/wire_frame.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>

extern "C" int ugarit_fuzz_wire_frame(const uint8_t *data, size_t size) {
    if (!data && size > 0U) return 0;

    if (size >= 12U) {
        ugarit_wire_header_t hdr{};
        if (ugarit_wire_decode_header(data, &hdr) == UGARIT_OK) {
            uint8_t out[12]{};
            (void)ugarit_wire_encode_header(&hdr, out);
        }
    }

    ugarit_frame_decoder_t dec{};
    if (ugarit_frame_decoder_init(&dec, UGARIT_MAX_CONN_READ_BUFFER_BYTES) == UGARIT_OK) {
        size_t off = 0U;
        while (off < size) {
            size_t step = (data[off] % 32U) + 1U;
            if (step > size - off) step = size - off;
            if (ugarit_frame_decoder_feed(&dec, data + off, step) != UGARIT_OK) {
                break;
            }
            for (;;) {
                int ready = 0;
                ugarit_wire_header_t hdr{};
                uint8_t *pl = nullptr;
                if (ugarit_frame_decoder_next(&dec, &ready, &hdr, &pl) != UGARIT_OK || ready == 0) {
                    if (pl != nullptr) std::free(pl);
                    break;
                }
                std::free(pl);
            }
            off += step;
        }
        ugarit_frame_decoder_destroy(&dec);
    }

    ugarit_write_queue_t wq{};
    if (ugarit_write_queue_init(&wq, UGARIT_MAX_CONN_WRITE_QUEUE_BYTES) == UGARIT_OK) {
        if (size >= 4U) {
            uint16_t vf = static_cast<uint16_t>((UGARIT_WIRE_PROTOCOL_V1 << 8U) | data[0]);
            uint16_t mt = static_cast<uint16_t>(data[1]);
            uint32_t plen = static_cast<uint32_t>(size - 4U);
            if (ugarit_write_queue_enqueue(&wq, vf, mt, data + 4U, plen) == UGARIT_OK) {
                const uint8_t *p = nullptr;
                size_t avail = 0U;
                if (ugarit_write_queue_peek(&wq, &p, &avail) == UGARIT_OK && avail > 0U) {
                    (void)ugarit_write_queue_consume(&wq, avail / 2U);
                    (void)ugarit_write_queue_consume(&wq, ugarit_write_queue_size(&wq));
                }
            }
        }
        ugarit_write_queue_destroy(&wq);
    }
    return 0;
}

#ifdef UGARIT_LIBFUZZER_MAIN
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    return ugarit_fuzz_wire_frame(data, size);
}
#endif

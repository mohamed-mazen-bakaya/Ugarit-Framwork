#include "ugarit/framework/wire_frame.h"

#include <stdlib.h>
#include <string.h>

static void write_be16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)((v >> 8U) & 0xFFU);
    dst[1] = (uint8_t)(v & 0xFFU);
}

static void write_be32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)((v >> 24U) & 0xFFU);
    dst[1] = (uint8_t)((v >> 16U) & 0xFFU);
    dst[2] = (uint8_t)((v >> 8U) & 0xFFU);
    dst[3] = (uint8_t)(v & 0xFFU);
}

static uint16_t read_be16(const uint8_t *src) {
    return (uint16_t)(((uint16_t)src[0] << 8U) | (uint16_t)src[1]);
}

static uint32_t read_be32(const uint8_t *src) {
    return ((uint32_t)src[0] << 24U) |
           ((uint32_t)src[1] << 16U) |
           ((uint32_t)src[2] << 8U) |
           (uint32_t)src[3];
}

static void compact_buffer(uint8_t *buf, size_t *head, size_t *len) {
    if (*head == 0U) {
        return;
    }
    size_t active = *len - *head;
    if (active > 0U && buf != nullptr) {
        memmove(buf, buf + *head, active);
    }
    *head = 0U;
    *len = active;
}

ugarit_status_t ugarit_wire_encode_header(
    const ugarit_wire_header_t *hdr,
    uint8_t out_12[12]) {
    if (!hdr || !out_12) {
        return UGARIT_ERR_INVALID_ARG;
    }
    if ((hdr->version_flags >> 8U) != UGARIT_WIRE_PROTOCOL_V1) {
        return UGARIT_ERR_INVALID_ARG;
    }
    if (hdr->payload_len > (uint32_t)UGARIT_MAX_WIRE_FRAME_BYTES) {
        return UGARIT_ERR_LIMIT_EXCEEDED;
    }
    out_12[0] = (uint8_t)'U';
    out_12[1] = (uint8_t)'G';
    out_12[2] = (uint8_t)'W';
    out_12[3] = (uint8_t)'F';
    write_be16(out_12 + 4, hdr->version_flags);
    write_be16(out_12 + 6, hdr->msg_type);
    write_be32(out_12 + 8, hdr->payload_len);
    return UGARIT_OK;
}

ugarit_status_t ugarit_wire_decode_header(
    const uint8_t in_12[12],
    ugarit_wire_header_t *out_hdr) {
    if (!in_12 || !out_hdr) {
        return UGARIT_ERR_INVALID_ARG;
    }
    if (in_12[0] != (uint8_t)'U' || in_12[1] != (uint8_t)'G' ||
        in_12[2] != (uint8_t)'W' || in_12[3] != (uint8_t)'F') {
        return UGARIT_ERR_CORRUPTION;
    }
    uint16_t vf = read_be16(in_12 + 4);
    if ((vf >> 8U) != UGARIT_WIRE_PROTOCOL_V1) {
        return UGARIT_ERR_CORRUPTION;
    }
    uint16_t mt = read_be16(in_12 + 6);
    uint32_t plen = read_be32(in_12 + 8);
    if (plen > (uint32_t)UGARIT_MAX_WIRE_FRAME_BYTES) {
        return UGARIT_ERR_LIMIT_EXCEEDED;
    }
    out_hdr->version_flags = vf;
    out_hdr->msg_type = mt;
    out_hdr->payload_len = plen;
    return UGARIT_OK;
}

ugarit_status_t ugarit_frame_decoder_init(
    ugarit_frame_decoder_t *dec,
    size_t max_buf_bytes) {
    if (!dec) {
        return UGARIT_ERR_INVALID_ARG;
    }
    dec->buf = nullptr;
    dec->head = 0U;
    dec->len = 0U;
    dec->cap = 0U;
    dec->max_buf_bytes = max_buf_bytes == 0U ? (size_t)UGARIT_MAX_CONN_READ_BUFFER_BYTES : max_buf_bytes;
    return UGARIT_OK;
}

void ugarit_frame_decoder_destroy(ugarit_frame_decoder_t *dec) {
    if (!dec) {
        return;
    }
    free(dec->buf);
    dec->buf = nullptr;
    dec->head = 0U;
    dec->len = 0U;
    dec->cap = 0U;
}

ugarit_status_t ugarit_frame_decoder_feed(
    ugarit_frame_decoder_t *dec,
    const uint8_t *data,
    size_t len) {
    if (!dec || (!data && len > 0U)) {
        return UGARIT_ERR_INVALID_ARG;
    }
    if (len == 0U) {
        return UGARIT_OK;
    }
    size_t active = dec->len - dec->head;
    if (len > dec->max_buf_bytes || active > dec->max_buf_bytes - len) {
        return UGARIT_ERR_LIMIT_EXCEEDED;
    }
    if (dec->len + len > dec->cap) {
        compact_buffer(dec->buf, &dec->head, &dec->len);
    }
    size_t needed = dec->len + len;
    if (needed > dec->cap) {
        size_t new_cap = dec->cap == 0U ? 4096U : dec->cap;
        while (new_cap < needed) {
            if (new_cap > dec->max_buf_bytes / 2U) {
                new_cap = dec->max_buf_bytes;
                break;
            }
            new_cap *= 2U;
        }
        if (new_cap < needed) {
            new_cap = needed;
        }
        uint8_t *nb = (uint8_t *)realloc(dec->buf, new_cap);
        if (!nb) {
            return UGARIT_ERR_IO;
        }
        dec->buf = nb;
        dec->cap = new_cap;
    }
    memcpy(dec->buf + dec->len, data, len);
    dec->len += len;

    if (dec->len - dec->head >= (size_t)UGARIT_WIRE_HEADER_BYTES) {
        ugarit_wire_header_t hdr = {0};
        ugarit_status_t st = ugarit_wire_decode_header(dec->buf + dec->head, &hdr);
        if (st != UGARIT_OK) {
            return st;
        }
    }
    return UGARIT_OK;
}

ugarit_status_t ugarit_frame_decoder_next(
    ugarit_frame_decoder_t *dec,
    int *out_ready,
    ugarit_wire_header_t *out_hdr,
    uint8_t **out_payload) {
    if (!dec || !out_ready || !out_hdr || !out_payload) {
        return UGARIT_ERR_INVALID_ARG;
    }
    *out_ready = 0;
    *out_payload = nullptr;
    size_t active = dec->len - dec->head;
    if (active < (size_t)UGARIT_WIRE_HEADER_BYTES) {
        return UGARIT_OK;
    }
    ugarit_wire_header_t hdr = {0};
    ugarit_status_t st = ugarit_wire_decode_header(dec->buf + dec->head, &hdr);
    if (st != UGARIT_OK) {
        return st;
    }
    size_t total = (size_t)UGARIT_WIRE_HEADER_BYTES + (size_t)hdr.payload_len;
    if (active < total) {
        return UGARIT_OK;
    }
    uint8_t *payload = nullptr;
    if (hdr.payload_len > 0U) {
        payload = (uint8_t *)malloc(hdr.payload_len);
        if (!payload) {
            return UGARIT_ERR_IO;
        }
        memcpy(payload, dec->buf + dec->head + UGARIT_WIRE_HEADER_BYTES, hdr.payload_len);
    }
    dec->head += total;
    if (dec->head == dec->len) {
        dec->head = 0U;
        dec->len = 0U;
    } else if (dec->head >= dec->cap / 2U) {
        compact_buffer(dec->buf, &dec->head, &dec->len);
    }
    *out_hdr = hdr;
    *out_payload = payload;
    *out_ready = 1;
    return UGARIT_OK;
}

ugarit_status_t ugarit_write_queue_init(
    ugarit_write_queue_t *q,
    size_t max_queue_bytes) {
    if (!q) {
        return UGARIT_ERR_INVALID_ARG;
    }
    q->buf = nullptr;
    q->head = 0U;
    q->len = 0U;
    q->cap = 0U;
    q->max_queue_bytes = max_queue_bytes == 0U ? (size_t)UGARIT_MAX_CONN_WRITE_QUEUE_BYTES : max_queue_bytes;
    return UGARIT_OK;
}

void ugarit_write_queue_destroy(ugarit_write_queue_t *q) {
    if (!q) {
        return;
    }
    free(q->buf);
    q->buf = nullptr;
    q->head = 0U;
    q->len = 0U;
    q->cap = 0U;
}

ugarit_status_t ugarit_write_queue_enqueue(
    ugarit_write_queue_t *q,
    uint16_t version_flags,
    uint16_t msg_type,
    const uint8_t *payload,
    uint32_t payload_len) {
    if (!q || (!payload && payload_len > 0U)) {
        return UGARIT_ERR_INVALID_ARG;
    }
    ugarit_wire_header_t hdr = {version_flags, msg_type, payload_len};
    uint8_t raw_hdr[12];
    ugarit_status_t st = ugarit_wire_encode_header(&hdr, raw_hdr);
    if (st != UGARIT_OK) {
        return st;
    }
    size_t add_len = (size_t)UGARIT_WIRE_HEADER_BYTES + (size_t)payload_len;
    size_t active = q->len - q->head;
    if (add_len > q->max_queue_bytes || active > q->max_queue_bytes - add_len) {
        return UGARIT_ERR_LIMIT_EXCEEDED;
    }
    if (q->len + add_len > q->cap) {
        compact_buffer(q->buf, &q->head, &q->len);
    }
    size_t needed = q->len + add_len;
    if (needed > q->cap) {
        size_t new_cap = q->cap == 0U ? 4096U : q->cap;
        while (new_cap < needed) {
            if (new_cap > q->max_queue_bytes / 2U) {
                new_cap = q->max_queue_bytes;
                break;
            }
            new_cap *= 2U;
        }
        if (new_cap < needed) {
            new_cap = needed;
        }
        uint8_t *nb = (uint8_t *)realloc(q->buf, new_cap);
        if (!nb) {
            return UGARIT_ERR_IO;
        }
        q->buf = nb;
        q->cap = new_cap;
    }
    memcpy(q->buf + q->len, raw_hdr, UGARIT_WIRE_HEADER_BYTES);
    if (payload_len > 0U) {
        memcpy(q->buf + q->len + UGARIT_WIRE_HEADER_BYTES, payload, payload_len);
    }
    q->len += add_len;
    return UGARIT_OK;
}

size_t ugarit_write_queue_size(const ugarit_write_queue_t *q) {
    return q ? (q->len - q->head) : 0U;
}

ugarit_status_t ugarit_write_queue_peek(
    const ugarit_write_queue_t *q,
    const uint8_t **out_data,
    size_t *out_len) {
    if (!q || !out_data || !out_len) {
        return UGARIT_ERR_INVALID_ARG;
    }
    *out_data = q->buf ? (q->buf + q->head) : nullptr;
    *out_len = q->len - q->head;
    return UGARIT_OK;
}

ugarit_status_t ugarit_write_queue_consume(
    ugarit_write_queue_t *q,
    size_t bytes_sent) {
    if (!q || bytes_sent > (q->len - q->head)) {
        return UGARIT_ERR_INVALID_ARG;
    }
    q->head += bytes_sent;
    if (q->head == q->len) {
        q->head = 0U;
        q->len = 0U;
    } else if (q->head >= q->cap / 2U) {
        compact_buffer(q->buf, &q->head, &q->len);
    }
    return UGARIT_OK;
}

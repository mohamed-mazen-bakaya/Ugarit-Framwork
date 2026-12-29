#ifndef UGARIT_FRAMEWORK_WIRE_FRAME_H
#define UGARIT_FRAMEWORK_WIRE_FRAME_H

#include "ugarit/framework/ugarit_abi.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum ugarit_wire_constants {
    UGARIT_WIRE_PROTOCOL_V1 = 1U,
    UGARIT_WIRE_TLS_HANDSHAKE_TIMEOUT_MS = 10000U,
    UGARIT_WIRE_AUTH_TIMEOUT_MS = 15000U,
    UGARIT_WIRE_READ_FRAME_TIMEOUT_MS = 30000U,
    UGARIT_WIRE_IDLE_SESSION_TIMEOUT_MS = 300000U,
    UGARIT_MAX_CONN_READ_BUFFER_BYTES = 17825792U,  /* 17 MiB */
    UGARIT_MAX_CONN_WRITE_QUEUE_BYTES = 33554432U   /* 32 MiB */
};

typedef enum ugarit_wire_msg_type {
    UGARIT_WIRE_MSG_AUTH_CLIENT_FIRST = 1U,
    UGARIT_WIRE_MSG_AUTH_SERVER_FIRST = 2U,
    UGARIT_WIRE_MSG_AUTH_CLIENT_FINAL = 3U,
    UGARIT_WIRE_MSG_AUTH_SERVER_FINAL = 4U,
    UGARIT_WIRE_MSG_AUTH_GATEWAY_HEADER = 5U,
    UGARIT_WIRE_MSG_QUERY = 16U,
    UGARIT_WIRE_MSG_RESULT = 17U,
    /* Client to server, without a payload: stop the statement that runs. The server still sends
     * one answer for each query. After the end of the statement it changes nothing. */
    UGARIT_WIRE_MSG_CANCEL = 18U,
    UGARIT_WIRE_MSG_PING = 30U,
    UGARIT_WIRE_MSG_PONG = 31U,
    UGARIT_WIRE_MSG_ERROR = 255U
} ugarit_wire_msg_type_t;

typedef struct ugarit_wire_header {
    uint16_t version_flags;
    uint16_t msg_type;
    uint32_t payload_len;
} ugarit_wire_header_t;

UGARIT_API ugarit_status_t ugarit_wire_encode_header(
    const ugarit_wire_header_t *hdr,
    uint8_t out_12[12]);

UGARIT_API ugarit_status_t ugarit_wire_decode_header(
    const uint8_t in_12[12],
    ugarit_wire_header_t *out_hdr);

typedef struct ugarit_frame_decoder {
    uint8_t *buf;
    size_t head;
    size_t len;
    size_t cap;
    size_t max_buf_bytes;
} ugarit_frame_decoder_t;

UGARIT_API ugarit_status_t ugarit_frame_decoder_init(
    ugarit_frame_decoder_t *dec,
    size_t max_buf_bytes);

UGARIT_API void ugarit_frame_decoder_destroy(ugarit_frame_decoder_t *dec);

/* Appends incoming bytes to the decoder buffer. Callers must drain complete
 * frames with ugarit_frame_decoder_next before feeding more bytes when approaching
 * max_buf_bytes; otherwise feed returns UGARIT_ERR_LIMIT_EXCEEDED. */
UGARIT_API ugarit_status_t ugarit_frame_decoder_feed(
    ugarit_frame_decoder_t *dec,
    const uint8_t *data,
    size_t len);

/* Decodes the next complete frame if available, setting *out_ready to 1 (caller
 * owns and must free *out_payload) or 0 when more bytes are needed. */
UGARIT_API ugarit_status_t ugarit_frame_decoder_next(
    ugarit_frame_decoder_t *dec,
    int *out_ready,
    ugarit_wire_header_t *out_hdr,
    uint8_t **out_payload);

typedef struct ugarit_write_queue {
    uint8_t *buf;
    size_t head;
    size_t len;
    size_t cap;
    size_t max_queue_bytes;
} ugarit_write_queue_t;

UGARIT_API ugarit_status_t ugarit_write_queue_init(
    ugarit_write_queue_t *q,
    size_t max_queue_bytes);

UGARIT_API void ugarit_write_queue_destroy(ugarit_write_queue_t *q);

UGARIT_API ugarit_status_t ugarit_write_queue_enqueue(
    ugarit_write_queue_t *q,
    uint16_t version_flags,
    uint16_t msg_type,
    const uint8_t *payload,
    uint32_t payload_len);

UGARIT_API size_t ugarit_write_queue_size(const ugarit_write_queue_t *q);

UGARIT_API ugarit_status_t ugarit_write_queue_peek(
    const ugarit_write_queue_t *q,
    const uint8_t **out_data,
    size_t *out_len);

UGARIT_API ugarit_status_t ugarit_write_queue_consume(
    ugarit_write_queue_t *q,
    size_t bytes_sent);

#ifdef __cplusplus
}
#endif

#endif /* UGARIT_FRAMEWORK_WIRE_FRAME_H */

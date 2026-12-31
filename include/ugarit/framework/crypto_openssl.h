#ifndef UGARIT_FRAMEWORK_CRYPTO_OPENSSL_H
#define UGARIT_FRAMEWORK_CRYPTO_OPENSSL_H

#include "ugarit/framework/ugarit_abi.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ugarit_tls_ctx ugarit_tls_ctx_t;

typedef enum ugarit_tls_client_auth {
    UGARIT_TLS_CLIENT_AUTH_NONE = 0,
    UGARIT_TLS_CLIENT_AUTH_OPTIONAL = 1,
    UGARIT_TLS_CLIENT_AUTH_REQUIRED = 2
} ugarit_tls_client_auth_t;

UGARIT_API ugarit_status_t ugarit_crypto_sha256(
    const uint8_t *data,
    size_t len,
    uint8_t out_32[32]);

UGARIT_API ugarit_status_t ugarit_crypto_hmac_sha256(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *data,
    size_t data_len,
    uint8_t out_32[32]);

UGARIT_API ugarit_status_t ugarit_crypto_hkdf_sha256(
    const uint8_t *ikm,
    size_t ikm_len,
    const uint8_t *salt,
    size_t salt_len,
    const uint8_t *info,
    size_t info_len,
    uint8_t *out,
    size_t out_len);

UGARIT_API ugarit_status_t ugarit_crypto_pbkdf2_hmac_sha256(
    const char *password,
    size_t password_len,
    const uint8_t *salt,
    size_t salt_len,
    uint32_t iterations,
    uint8_t *out,
    size_t out_len);

/* Internal static-lib AES-GCM helpers (not exported as UGARIT_API) */
// Encrypts many small pieces with one key, as ugarit_crypto_aes256_gcm_encrypt does with each,
// but prepares the key only once. For one thread at a time. NULL when there is no memory.
typedef struct ugarit_crypto_sealer ugarit_crypto_sealer_t;
ugarit_crypto_sealer_t *ugarit_crypto_sealer_new(const uint8_t key[32]);
void ugarit_crypto_sealer_free(ugarit_crypto_sealer_t *sealer);
ugarit_status_t ugarit_crypto_sealer_seal(
    ugarit_crypto_sealer_t *sealer,
    const uint8_t iv[12],
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *pt,
    size_t pt_len,
    uint8_t *ct_out,
    uint8_t tag_out[16]);

ugarit_status_t ugarit_crypto_aes256_gcm_encrypt(
    const uint8_t key[32],
    const uint8_t iv[12],
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *pt,
    size_t pt_len,
    uint8_t *ct_out,
    uint8_t tag_out[16]);

ugarit_status_t ugarit_crypto_aes256_gcm_decrypt(
    const uint8_t key[32],
    const uint8_t iv[12],
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *ct,
    size_t ct_len,
    const uint8_t tag[16],
    uint8_t *pt_out);

UGARIT_API ugarit_status_t ugarit_crypto_random_bytes(uint8_t *out, size_t len);
UGARIT_API int ugarit_crypto_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);
UGARIT_API void ugarit_crypto_cleanse(void *ptr, size_t len);
UGARIT_API uint32_t ugarit_crc32c(uint32_t init_crc, const uint8_t *data, size_t len);

UGARIT_API ugarit_status_t ugarit_tls_server_ctx_create(
    const char *cert_pem_path,
    const char *key_pem_path,
    const char *client_ca_pem_path,
    ugarit_tls_client_auth_t client_auth,
    ugarit_tls_ctx_t **out_ctx);

UGARIT_API ugarit_status_t ugarit_tls_client_ctx_create(
    const char *ca_pem_path,
    const char *client_cert_pem_path,
    const char *client_key_pem_path,
    ugarit_tls_ctx_t **out_ctx);

UGARIT_API void ugarit_tls_ctx_destroy(ugarit_tls_ctx_t *ctx);

/* Internal test/verification helpers (not exported as UGARIT_API) */
ugarit_status_t ugarit_tls_verify_loopback_handshake(
    ugarit_tls_ctx_t *server_ctx,
    ugarit_tls_ctx_t *client_ctx,
    const char *expected_host_or_ip,
    int *out_proto_version);

typedef struct ugarit_tls_channel ugarit_tls_channel_t;

ugarit_status_t ugarit_tls_loopback_connect(
    ugarit_tls_ctx_t *server_ctx,
    ugarit_tls_ctx_t *client_ctx,
    const char *expected_host_or_ip,
    ugarit_tls_channel_t **out_server_ch,
    ugarit_tls_channel_t **out_client_ch);

ugarit_status_t ugarit_tls_channel_export_binding(
    ugarit_tls_channel_t *ch,
    uint8_t out_32[32]);

int ugarit_tls_channel_peer_has_client_cert(ugarit_tls_channel_t *ch);

ugarit_status_t ugarit_tls_channel_write(
    ugarit_tls_channel_t *ch,
    const uint8_t *data,
    size_t len,
    size_t *out_written);

ugarit_status_t ugarit_tls_channel_read(
    ugarit_tls_channel_t *ch,
    uint8_t *buf,
    size_t cap,
    size_t *out_read);

void ugarit_tls_channel_destroy(ugarit_tls_channel_t *ch);

/* Internal incremental SHA-256 helpers for O(1) WAL segment sealing */
typedef struct ugarit_sha256_ctx ugarit_sha256_ctx_t;
ugarit_status_t ugarit_sha256_init(ugarit_sha256_ctx_t **out_ctx);
ugarit_status_t ugarit_sha256_update(ugarit_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
ugarit_status_t ugarit_sha256_final(ugarit_sha256_ctx_t *ctx, uint8_t out_32[32]);
void ugarit_sha256_free(ugarit_sha256_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* UGARIT_FRAMEWORK_CRYPTO_OPENSSL_H */

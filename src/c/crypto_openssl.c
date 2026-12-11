#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 202000L
#error "crypto_openssl.c requires ISO C23 (-std=c23, __STDC_VERSION__ >= 202000L)"
#endif

#include "ugarit/framework/crypto_openssl.h"
#include "crc32c_tables.h"

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <limits.h>
#include <stdlib.h>

struct ugarit_tls_ctx {
    SSL_CTX *ssl_ctx;
};

ugarit_status_t ugarit_crypto_sha256(
    const uint8_t *data,
    size_t len,
    uint8_t out_32[32]) {
    if (!out_32 || (!data && len > 0U)) {
        return UGARIT_ERR_INVALID_ARG;
    }
    static const uint8_t dummy = 0;
    const uint8_t *src = data ? data : &dummy;
    unsigned int out_len = 0;
    if (EVP_Digest(src, len, out_32, &out_len, EVP_sha256(), NULL) != 1 || out_len != 32U) {
        return UGARIT_ERR_IO;
    }
    return UGARIT_OK;
}

ugarit_status_t ugarit_crypto_hmac_sha256(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *data,
    size_t data_len,
    uint8_t out_32[32]) {
    if (!out_32 || (!key && key_len > 0U) || (!data && data_len > 0U)) {
        return UGARIT_ERR_INVALID_ARG;
    }
    static const uint8_t dummy = 0;
    const uint8_t *k = key ? key : &dummy;
    const uint8_t *d = data ? data : &dummy;
    size_t out_len = 0;
    if (EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, k, key_len, d, data_len, out_32, 32U, &out_len) == NULL ||
        out_len != 32U) {
        return UGARIT_ERR_IO;
    }
    return UGARIT_OK;
}

ugarit_status_t ugarit_crypto_hkdf_sha256(
    const uint8_t *ikm,
    size_t ikm_len,
    const uint8_t *salt,
    size_t salt_len,
    const uint8_t *info,
    size_t info_len,
    uint8_t *out,
    size_t out_len) {
    if (!out || out_len == 0U || (!ikm && ikm_len > 0U) || (!salt && salt_len > 0U) || (!info && info_len > 0U)) {
        return UGARIT_ERR_INVALID_ARG;
    }

    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf) {
        return UGARIT_ERR_IO;
    }
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kctx) {
        return UGARIT_ERR_IO;
    }

    static uint8_t dummy = 0;
    void *ikm_ptr = ikm ? (void *)(uintptr_t)ikm : (void *)&dummy;
    void *salt_ptr = salt ? (void *)(uintptr_t)salt : (void *)&dummy;
    void *info_ptr = info ? (void *)(uintptr_t)info : (void *)&dummy;
    char digest_name[] = "SHA256";

    OSSL_PARAM params[5];
    size_t idx = 0;
    params[idx++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest_name, 0);
    params[idx++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, ikm_ptr, ikm_len);
    if (salt_len > 0U) {
        params[idx++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt_ptr, salt_len);
    }
    if (info_len > 0U) {
        params[idx++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info_ptr, info_len);
    }
    params[idx] = OSSL_PARAM_construct_end();

    int ok = EVP_KDF_derive(kctx, out, out_len, params);
    EVP_KDF_CTX_free(kctx);
    return ok == 1 ? UGARIT_OK : UGARIT_ERR_IO;
}

ugarit_status_t ugarit_crypto_pbkdf2_hmac_sha256(
    const char *password,
    size_t password_len,
    const uint8_t *salt,
    size_t salt_len,
    uint32_t iterations,
    uint8_t *out,
    size_t out_len) {
    if (!out || out_len == 0U || iterations == 0U || (!password && password_len > 0U) || (!salt && salt_len > 0U)) {
        return UGARIT_ERR_INVALID_ARG;
    }
    if (password_len > (size_t)INT_MAX || salt_len > (size_t)INT_MAX ||
        iterations > (uint32_t)INT_MAX || out_len > (size_t)INT_MAX) {
        return UGARIT_ERR_INVALID_ARG;
    }

    static const uint8_t dummy = 0;
    const char *pw = password ? password : "";
    const uint8_t *s = salt ? salt : &dummy;
    int ok = PKCS5_PBKDF2_HMAC(
        pw,
        (int)password_len,
        s,
        (int)salt_len,
        (int)iterations,
        EVP_sha256(),
        (int)out_len,
        out);
    return ok == 1 ? UGARIT_OK : UGARIT_ERR_IO;
}

ugarit_status_t ugarit_crypto_aes256_gcm_encrypt(
    const uint8_t key[32],
    const uint8_t iv[12],
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *pt,
    size_t pt_len,
    uint8_t *ct_out,
    uint8_t tag_out[16]) {
    if (!key || !iv || !tag_out || (!aad && aad_len > 0U) || (!pt && pt_len > 0U) || (!ct_out && pt_len > 0U)) {
        return UGARIT_ERR_INVALID_ARG;
    }
    if (aad_len > (size_t)INT_MAX || pt_len > (size_t)INT_MAX) {
        return UGARIT_ERR_INVALID_ARG;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return UGARIT_ERR_IO;
    }

    ugarit_status_t st = UGARIT_ERR_IO;
    int outl = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ||
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1) {
        goto cleanup;
    }
    if (aad_len > 0U && EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) != 1) {
        goto cleanup;
    }
    if (pt_len > 0U && EVP_EncryptUpdate(ctx, ct_out, &outl, pt, (int)pt_len) != 1) {
        goto cleanup;
    }
    if (EVP_EncryptFinal_ex(ctx, ct_out ? (ct_out + outl) : NULL, &outl) != 1) {
        goto cleanup;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag_out) != 1) {
        goto cleanup;
    }
    st = UGARIT_OK;

cleanup:
    EVP_CIPHER_CTX_free(ctx);
    return st;
}

ugarit_status_t ugarit_crypto_aes256_gcm_decrypt(
    const uint8_t key[32],
    const uint8_t iv[12],
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *ct,
    size_t ct_len,
    const uint8_t tag[16],
    uint8_t *pt_out) {
    if (!key || !iv || !tag || (!aad && aad_len > 0U) || (!ct && ct_len > 0U) || (!pt_out && ct_len > 0U)) {
        return UGARIT_ERR_INVALID_ARG;
    }
    if (aad_len > (size_t)INT_MAX || ct_len > (size_t)INT_MAX) {
        return UGARIT_ERR_INVALID_ARG;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return UGARIT_ERR_IO;
    }

    ugarit_status_t st = UGARIT_ERR_CORRUPTION;
    int outl = 0;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ||
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1) {
        st = UGARIT_ERR_IO;
        goto cleanup;
    }
    if (aad_len > 0U && EVP_DecryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) != 1) {
        goto cleanup;
    }
    if (ct_len > 0U && EVP_DecryptUpdate(ctx, pt_out, &outl, ct, (int)ct_len) != 1) {
        goto cleanup;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)(uintptr_t)tag) != 1) {
        goto cleanup;
    }
    if (EVP_DecryptFinal_ex(ctx, pt_out ? (pt_out + outl) : NULL, &outl) != 1) {
        st = UGARIT_ERR_CORRUPTION;
        goto cleanup;
    }
    st = UGARIT_OK;

cleanup:
    if (st != UGARIT_OK && pt_out && ct_len > 0U) {
        OPENSSL_cleanse(pt_out, ct_len);
    }
    EVP_CIPHER_CTX_free(ctx);
    return st;
}

ugarit_status_t ugarit_crypto_random_bytes(uint8_t *out, size_t len) {
    if (!out && len > 0U) {
        return UGARIT_ERR_INVALID_ARG;
    }
    if (len == 0U) {
        return UGARIT_OK;
    }
    if (len > (size_t)INT_MAX) {
        return UGARIT_ERR_INVALID_ARG;
    }
    return RAND_bytes(out, (int)len) == 1 ? UGARIT_OK : UGARIT_ERR_IO;
}

int ugarit_crypto_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    if (len == 0U) {
        return 1;
    }
    if (!a || !b) {
        return 0;
    }
    return CRYPTO_memcmp(a, b, len) == 0 ? 1 : 0;
}

void ugarit_crypto_cleanse(void *ptr, size_t len) {
    if (ptr && len > 0U) {
        OPENSSL_cleanse(ptr, len);
    }
}

uint32_t ugarit_crc32c(uint32_t init_crc, const uint8_t *data, size_t len) {
    if (!data || len == 0U) {
        return init_crc;
    }
    uint32_t crc = ~init_crc;
    size_t i = 0;
    while (i + 8U <= len) {
        uint32_t lo = (uint32_t)data[i] |
                      ((uint32_t)data[i + 1U] << 8U) |
                      ((uint32_t)data[i + 2U] << 16U) |
                      ((uint32_t)data[i + 3U] << 24U);
        uint32_t hi = (uint32_t)data[i + 4U] |
                      ((uint32_t)data[i + 5U] << 8U) |
                      ((uint32_t)data[i + 6U] << 16U) |
                      ((uint32_t)data[i + 7U] << 24U);
        lo ^= crc;
        crc = UGARIT_CRC32C_T[7][lo & 0xFFU] ^
              UGARIT_CRC32C_T[6][(lo >> 8U) & 0xFFU] ^
              UGARIT_CRC32C_T[5][(lo >> 16U) & 0xFFU] ^
              UGARIT_CRC32C_T[4][(lo >> 24U) & 0xFFU] ^
              UGARIT_CRC32C_T[3][hi & 0xFFU] ^
              UGARIT_CRC32C_T[2][(hi >> 8U) & 0xFFU] ^
              UGARIT_CRC32C_T[1][(hi >> 16U) & 0xFFU] ^
              UGARIT_CRC32C_T[0][(hi >> 24U) & 0xFFU];
        i += 8U;
    }
    while (i < len) {
        crc = (crc >> 8U) ^ UGARIT_CRC32C_T[0][(crc ^ data[i]) & 0xFFU];
        ++i;
    }
    return ~crc;
}

ugarit_status_t ugarit_tls_server_ctx_create(
    const char *cert_pem_path,
    const char *key_pem_path,
    const char *client_ca_pem_path,
    ugarit_tls_client_auth_t client_auth,
    ugarit_tls_ctx_t **out_ctx) {
    if (!cert_pem_path || !key_pem_path || !out_ctx) {
        return UGARIT_ERR_INVALID_ARG;
    }
    *out_ctx = nullptr;

    SSL_CTX *ssl_ctx = SSL_CTX_new(TLS_server_method());
    if (!ssl_ctx) {
        return UGARIT_ERR_TLS;
    }

    if (SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ssl_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_early_data(ssl_ctx, 0) != 1) {
        SSL_CTX_free(ssl_ctx);
        return UGARIT_ERR_TLS;
    }

    if (SSL_CTX_use_certificate_chain_file(ssl_ctx, cert_pem_path) != 1 ||
        SSL_CTX_use_PrivateKey_file(ssl_ctx, key_pem_path, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ssl_ctx) != 1) {
        SSL_CTX_free(ssl_ctx);
        return UGARIT_ERR_TLS;
    }

    if (client_auth != UGARIT_TLS_CLIENT_AUTH_NONE) {
        if (!client_ca_pem_path || SSL_CTX_load_verify_locations(ssl_ctx, client_ca_pem_path, NULL) != 1) {
            SSL_CTX_free(ssl_ctx);
            return UGARIT_ERR_TLS;
        }
        int mode = SSL_VERIFY_PEER;
        if (client_auth == UGARIT_TLS_CLIENT_AUTH_REQUIRED) {
            mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        }
        SSL_CTX_set_verify(ssl_ctx, mode, NULL);
    } else {
        SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_NONE, NULL);
    }

    SSL_CTX_set_mode(ssl_ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_CTX_set_options(ssl_ctx, SSL_OP_NO_TICKET);

    ugarit_tls_ctx_t *wrap = (ugarit_tls_ctx_t *)calloc(1, sizeof(ugarit_tls_ctx_t));
    if (!wrap) {
        SSL_CTX_free(ssl_ctx);
        return UGARIT_ERR_IO;
    }
    wrap->ssl_ctx = ssl_ctx;
    *out_ctx = wrap;
    return UGARIT_OK;
}

ugarit_status_t ugarit_tls_client_ctx_create(
    const char *ca_pem_path,
    const char *client_cert_pem_path,
    const char *client_key_pem_path,
    ugarit_tls_ctx_t **out_ctx) {
    if (!ca_pem_path || !out_ctx) {
        return UGARIT_ERR_INVALID_ARG;
    }
    *out_ctx = nullptr;

    SSL_CTX *ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!ssl_ctx) {
        return UGARIT_ERR_TLS;
    }

    if (SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ssl_ctx, TLS1_3_VERSION) != 1) {
        SSL_CTX_free(ssl_ctx);
        return UGARIT_ERR_TLS;
    }

    if (SSL_CTX_load_verify_locations(ssl_ctx, ca_pem_path, NULL) != 1) {
        SSL_CTX_free(ssl_ctx);
        return UGARIT_ERR_TLS;
    }
    SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER, NULL);

    if (client_cert_pem_path && client_key_pem_path) {
        if (SSL_CTX_use_certificate_chain_file(ssl_ctx, client_cert_pem_path) != 1 ||
            SSL_CTX_use_PrivateKey_file(ssl_ctx, client_key_pem_path, SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(ssl_ctx) != 1) {
            SSL_CTX_free(ssl_ctx);
            return UGARIT_ERR_TLS;
        }
    }

    SSL_CTX_set_mode(ssl_ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_CTX_set_options(ssl_ctx, SSL_OP_NO_TICKET);

    ugarit_tls_ctx_t *wrap = (ugarit_tls_ctx_t *)calloc(1, sizeof(ugarit_tls_ctx_t));
    if (!wrap) {
        SSL_CTX_free(ssl_ctx);
        return UGARIT_ERR_IO;
    }
    wrap->ssl_ctx = ssl_ctx;
    *out_ctx = wrap;
    return UGARIT_OK;
}

void ugarit_tls_ctx_destroy(ugarit_tls_ctx_t *ctx) {
    if (!ctx) {
        return;
    }
    if (ctx->ssl_ctx) {
        SSL_CTX_free(ctx->ssl_ctx);
    }
    free(ctx);
}

ugarit_status_t ugarit_tls_verify_loopback_handshake(
    ugarit_tls_ctx_t *server_ctx,
    ugarit_tls_ctx_t *client_ctx,
    const char *expected_host_or_ip,
    int *out_proto_version) {
    if (!server_ctx || !client_ctx || !expected_host_or_ip || expected_host_or_ip[0] == '\0') {
        return UGARIT_ERR_INVALID_ARG;
    }
    if (out_proto_version) {
        *out_proto_version = 0;
    }

    SSL *s_ssl = SSL_new(server_ctx->ssl_ctx);
    SSL *c_ssl = SSL_new(client_ctx->ssl_ctx);
    BIO *s_bio = nullptr;
    BIO *c_bio = nullptr;
    if (!s_ssl || !c_ssl || BIO_new_bio_pair(&s_bio, 0, &c_bio, 0) != 1) {
        SSL_free(s_ssl);
        SSL_free(c_ssl);
        BIO_free(s_bio);
        BIO_free(c_bio);
        return UGARIT_ERR_TLS;
    }

    SSL_set_bio(s_ssl, s_bio, s_bio);
    SSL_set_bio(c_ssl, c_bio, c_bio);
    SSL_set_accept_state(s_ssl);
    SSL_set_connect_state(c_ssl);

    X509_VERIFY_PARAM *vpm = SSL_get0_param(c_ssl);
    X509_VERIFY_PARAM_set_hostflags(vpm, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if (X509_VERIFY_PARAM_set1_ip_asc(vpm, expected_host_or_ip) != 1) {
        if (X509_VERIFY_PARAM_set1_host(vpm, expected_host_or_ip, 0) != 1) {
            SSL_free(s_ssl);
            SSL_free(c_ssl);
            return UGARIT_ERR_TLS;
        }
        (void)SSL_set_tlsext_host_name(c_ssl, expected_host_or_ip);
    }

    bool s_done = false;
    bool c_done = false;
    ugarit_status_t st = UGARIT_ERR_TLS;

    for (int iter = 0; iter < 64; ++iter) {
        if (!c_done) {
            int rc = SSL_do_handshake(c_ssl);
            if (rc == 1) {
                c_done = true;
            } else {
                int err = SSL_get_error(c_ssl, rc);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    goto cleanup;
                }
            }
        }
        if (!s_done) {
            int rc = SSL_do_handshake(s_ssl);
            if (rc == 1) {
                s_done = true;
            } else {
                int err = SSL_get_error(s_ssl, rc);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    goto cleanup;
                }
            }
        }
        if (c_done && s_done) {
            break;
        }
    }

    if (c_done && s_done && SSL_get_verify_result(c_ssl) == X509_V_OK) {
        if (out_proto_version) {
            *out_proto_version = SSL_version(c_ssl);
        }
        st = UGARIT_OK;
    }

cleanup:
    SSL_free(s_ssl);
    SSL_free(c_ssl);
    return st;
}

struct ugarit_tls_channel {
    SSL *ssl;
};

ugarit_status_t ugarit_tls_loopback_connect(
    ugarit_tls_ctx_t *server_ctx,
    ugarit_tls_ctx_t *client_ctx,
    const char *expected_host_or_ip,
    ugarit_tls_channel_t **out_server_ch,
    ugarit_tls_channel_t **out_client_ch) {
    if (!server_ctx || !client_ctx || !expected_host_or_ip ||
        !out_server_ch || !out_client_ch) {
        return UGARIT_ERR_INVALID_ARG;
    }
    *out_server_ch = nullptr;
    *out_client_ch = nullptr;

    SSL *s_ssl = SSL_new(server_ctx->ssl_ctx);
    SSL *c_ssl = SSL_new(client_ctx->ssl_ctx);
    BIO *s_bio = nullptr;
    BIO *c_bio = nullptr;
    if (!s_ssl || !c_ssl || BIO_new_bio_pair(&s_bio, 65536, &c_bio, 65536) != 1) {
        if (s_ssl) SSL_free(s_ssl);
        if (c_ssl) SSL_free(c_ssl);
        if (s_bio) BIO_free(s_bio);
        if (c_bio) BIO_free(c_bio);
        return UGARIT_ERR_TLS;
    }

    SSL_set_bio(s_ssl, s_bio, s_bio);
    SSL_set_bio(c_ssl, c_bio, c_bio);
    SSL_set_accept_state(s_ssl);
    SSL_set_connect_state(c_ssl);

    X509_VERIFY_PARAM *vpm = SSL_get0_param(c_ssl);
    X509_VERIFY_PARAM_set_hostflags(vpm, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if (X509_VERIFY_PARAM_set1_ip_asc(vpm, expected_host_or_ip) != 1) {
        if (X509_VERIFY_PARAM_set1_host(vpm, expected_host_or_ip, 0) != 1) {
            SSL_free(s_ssl);
            SSL_free(c_ssl);
            return UGARIT_ERR_TLS;
        }
        (void)SSL_set_tlsext_host_name(c_ssl, expected_host_or_ip);
    }

    bool s_done = false;
    bool c_done = false;
    for (int iter = 0; iter < 64; ++iter) {
        if (!c_done) {
            int rc = SSL_do_handshake(c_ssl);
            if (rc == 1) {
                c_done = true;
            } else {
                int err = SSL_get_error(c_ssl, rc);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    SSL_free(s_ssl);
                    SSL_free(c_ssl);
                    return UGARIT_ERR_TLS;
                }
            }
        }
        if (!s_done) {
            int rc = SSL_do_handshake(s_ssl);
            if (rc == 1) {
                s_done = true;
            } else {
                int err = SSL_get_error(s_ssl, rc);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    SSL_free(s_ssl);
                    SSL_free(c_ssl);
                    return UGARIT_ERR_TLS;
                }
            }
        }
        if (c_done && s_done) break;
    }

    if (!c_done || !s_done || SSL_get_verify_result(c_ssl) != X509_V_OK ||
        SSL_version(c_ssl) != TLS1_3_VERSION) {
        SSL_free(s_ssl);
        SSL_free(c_ssl);
        return UGARIT_ERR_TLS;
    }

    ugarit_tls_channel_t *sch = (ugarit_tls_channel_t *)calloc(1, sizeof(ugarit_tls_channel_t));
    ugarit_tls_channel_t *cch = (ugarit_tls_channel_t *)calloc(1, sizeof(ugarit_tls_channel_t));
    if (!sch || !cch) {
        free(sch);
        free(cch);
        SSL_free(s_ssl);
        SSL_free(c_ssl);
        return UGARIT_ERR_IO;
    }
    sch->ssl = s_ssl;
    cch->ssl = c_ssl;
    *out_server_ch = sch;
    *out_client_ch = cch;
    return UGARIT_OK;
}

ugarit_status_t ugarit_tls_channel_export_binding(
    ugarit_tls_channel_t *ch,
    uint8_t out_32[32]) {
    if (!ch || !ch->ssl || !out_32) {
        return UGARIT_ERR_INVALID_ARG;
    }
    if (SSL_export_keying_material(
            ch->ssl, out_32, 32U, "EXPORTER-Channel-Binding", 24U, NULL, 0U, 1) != 1) {
        return UGARIT_ERR_TLS;
    }
    return UGARIT_OK;
}

int ugarit_tls_channel_peer_has_client_cert(ugarit_tls_channel_t *ch) {
    if (!ch || !ch->ssl) {
        return 0;
    }
    X509 *cert = SSL_get1_peer_certificate(ch->ssl);
    if (!cert) {
        return 0;
    }
    X509_free(cert);
    return SSL_get_verify_result(ch->ssl) == X509_V_OK ? 1 : 0;
}

ugarit_status_t ugarit_tls_channel_write(
    ugarit_tls_channel_t *ch,
    const uint8_t *data,
    size_t len,
    size_t *out_written) {
    if (!ch || !ch->ssl || (!data && len > 0U) || !out_written) {
        return UGARIT_ERR_INVALID_ARG;
    }
    *out_written = 0U;
    if (len == 0U) {
        return UGARIT_OK;
    }
    const size_t chunk = len > 1048576U ? 1048576U : len;
    int rc = SSL_write(ch->ssl, data, (int)chunk);
    if (rc <= 0) {
        int err = SSL_get_error(ch->ssl, rc);
        if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
            return UGARIT_OK;
        }
        return UGARIT_ERR_TLS;
    }
    *out_written = (size_t)rc;
    return UGARIT_OK;
}

ugarit_status_t ugarit_tls_channel_read(
    ugarit_tls_channel_t *ch,
    uint8_t *buf,
    size_t cap,
    size_t *out_read) {
    if (!ch || !ch->ssl || (!buf && cap > 0U) || !out_read) {
        return UGARIT_ERR_INVALID_ARG;
    }
    *out_read = 0U;
    if (cap == 0U) {
        return UGARIT_OK;
    }
    const size_t chunk = cap > 1048576U ? 1048576U : cap;
    int rc = SSL_read(ch->ssl, buf, (int)chunk);
    if (rc <= 0) {
        int err = SSL_get_error(ch->ssl, rc);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            return UGARIT_OK;
        }
        return UGARIT_ERR_TLS;
    }
    *out_read = (size_t)rc;
    return UGARIT_OK;
}

void ugarit_tls_channel_destroy(ugarit_tls_channel_t *ch) {
    if (!ch) return;
    if (ch->ssl) {
        SSL_free(ch->ssl);
    }
    free(ch);
}

struct ugarit_sha256_ctx {
    EVP_MD_CTX *md_ctx;
};

ugarit_status_t ugarit_sha256_init(ugarit_sha256_ctx_t **out_ctx) {
    if (!out_ctx) {
        return UGARIT_ERR_INVALID_ARG;
    }
    *out_ctx = nullptr;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md) {
        return UGARIT_ERR_IO;
    }
    if (EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1) {
        EVP_MD_CTX_free(md);
        return UGARIT_ERR_IO;
    }
    ugarit_sha256_ctx_t *wrap = (ugarit_sha256_ctx_t *)calloc(1, sizeof(ugarit_sha256_ctx_t));
    if (!wrap) {
        EVP_MD_CTX_free(md);
        return UGARIT_ERR_IO;
    }
    wrap->md_ctx = md;
    *out_ctx = wrap;
    return UGARIT_OK;
}

ugarit_status_t ugarit_sha256_update(ugarit_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (!ctx || !ctx->md_ctx || (!data && len > 0U)) {
        return UGARIT_ERR_INVALID_ARG;
    }
    if (len == 0U) {
        return UGARIT_OK;
    }
    return EVP_DigestUpdate(ctx->md_ctx, data, len) == 1 ? UGARIT_OK : UGARIT_ERR_IO;
}

ugarit_status_t ugarit_sha256_final(ugarit_sha256_ctx_t *ctx, uint8_t out_32[32]) {
    if (!ctx || !ctx->md_ctx || !out_32) {
        return UGARIT_ERR_INVALID_ARG;
    }
    unsigned int out_len = 0;
    if (EVP_DigestFinal_ex(ctx->md_ctx, out_32, &out_len) != 1 || out_len != 32U) {
        return UGARIT_ERR_IO;
    }
    return UGARIT_OK;
}

void ugarit_sha256_free(ugarit_sha256_ctx_t *ctx) {
    if (!ctx) {
        return;
    }
    if (ctx->md_ctx) {
        EVP_MD_CTX_free(ctx->md_ctx);
    }
    free(ctx);
}

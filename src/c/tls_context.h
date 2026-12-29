#ifndef UGARIT_FRAMEWORK_TLS_CONTEXT_H
#define UGARIT_FRAMEWORK_TLS_CONTEXT_H

#include <openssl/ssl.h>

struct ugarit_tls_ctx {
    SSL_CTX *ssl_ctx;
};

#endif /* UGARIT_FRAMEWORK_TLS_CONTEXT_H */

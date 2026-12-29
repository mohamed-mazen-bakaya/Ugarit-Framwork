#ifndef UGARIT_FRAMEWORK_TLS_CONTEXT_HPP
#define UGARIT_FRAMEWORK_TLS_CONTEXT_HPP

// The settings of TLS 1.3 that servers and clients of this library have in common

#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/status.hpp"

#include <openssl/ssl.h>

#include <memory>
#include <string>
#include <vector>

namespace ugarit::framework::net {

using TlsContext = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;

struct TlsFiles {
    std::string certificate, private_key, ca; // ca: for the certificates of the other side
    bool only_owner_reads_key = true;         // Or the key is refused
};

[[nodiscard]] Status server_context(const TlsFiles &files, ugarit_tls_client_auth_t clients, TlsContext &out);
// certificate and private_key are empty for a client without them.
[[nodiscard]] Status client_context(const TlsFiles &files, TlsContext &out);
// Both sides get the same bytes, and nobody between them (RFC 9266).
[[nodiscard]] bool export_binding(SSL *tls, std::vector<std::uint8_t> &binding);

} // namespace ugarit::framework::net

#endif // UGARIT_FRAMEWORK_TLS_CONTEXT_HPP

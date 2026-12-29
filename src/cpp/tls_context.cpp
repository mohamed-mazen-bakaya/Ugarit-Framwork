#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <aclapi.h>
#include <fcntl.h>
#include <io.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "tls_context.hpp"

#include "../c/tls_context.h"
#include "ugarit/framework/filesystem.hpp"

#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <array>
#include <cstdio>
#include <new>
#include <string_view>

namespace ugarit::framework::net {

namespace {

Status error(ugarit_status_t code, const char *message) { return Status::Error(code, StatusDetail::NONE, message); }

#ifdef _WIN32
bool private_key_acl(HANDLE file) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileType(file) != FILE_TYPE_DISK || !GetFileInformationByHandle(file, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return false;

    PACL acl = nullptr;
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, nullptr, &acl, nullptr, &descriptor) != ERROR_SUCCESS) return false;
    std::unique_ptr<void, decltype(&LocalFree)> descriptor_guard(descriptor, LocalFree);
    HANDLE token = nullptr;
    if (!acl || !IsValidAcl(acl) || !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    std::unique_ptr<void, decltype(&CloseHandle)> token_guard(token, CloseHandle);
    alignas(TOKEN_USER) std::array<BYTE, sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE> storage{};
    DWORD returned = 0;
    if (!GetTokenInformation(token, TokenUser, storage.data(), static_cast<DWORD>(storage.size()), &returned))
        return false;
    PSID user = reinterpret_cast<TOKEN_USER *>(storage.data())->User.Sid;
    const auto trusted = [user](PSID sid) {
        return sid && IsValidSid(sid) && (EqualSid(sid, user) ||
               IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid));
    };
    if (!trusted(owner)) return false;
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void *ace = nullptr;
        if (!GetAce(acl, i, &ace)) return false;
        const auto *header = static_cast<ACE_HEADER *>(ace);
        if ((header->AceFlags & INHERIT_ONLY_ACE) || header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE ||
            !trusted(&static_cast<ACCESS_ALLOWED_ACE *>(ace)->SidStart)) return false;
    }
    return true;
}
#endif

bool load_private_key(SSL_CTX *context, const std::string &path, bool only_owner) {
#ifdef _WIN32
    HANDLE handle = CreateFileW(path_of(path).c_str(), GENERIC_READ | READ_CONTROL,
                                FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return false;
    std::unique_ptr<void, decltype(&CloseHandle)> guard(handle, CloseHandle);
    if (only_owner && !private_key_acl(handle)) return false;
    const int fd = _open_osfhandle(reinterpret_cast<intptr_t>(handle), _O_RDONLY | _O_BINARY);
    if (fd < 0) return false;
    guard.release(); // The CRT descriptor now owns the verified handle.
    auto *raw = _fdopen(fd, "rb");
    if (!raw) { _close(fd); return false; }
#else
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat key_info{};
    if (fstat(fd, &key_info) != 0 || !S_ISREG(key_info.st_mode) ||
        (only_owner && (key_info.st_uid != geteuid() || (key_info.st_mode & 0077) != 0))) {
        ::close(fd);
        return false;
    }
    auto *raw = fdopen(fd, "r");
    if (!raw) { ::close(fd); return false; }
#endif
    const auto close_file = [](std::FILE *handle) { std::fclose(handle); };
    std::unique_ptr<std::FILE, decltype(close_file)> file(raw, close_file);
    // A memory BIO avoids passing a CRT FILE across the Windows OpenSSL DLL boundary.
    struct PemBuffer {
        std::array<unsigned char, 65536> bytes{};
        ~PemBuffer() { ugarit_crypto_cleanse(bytes.data(), bytes.size()); }
    } pem;
    const auto size = std::fread(pem.bytes.data(), 1, pem.bytes.size(), file.get());
    if (!size || std::ferror(file.get()) ||
        (!std::feof(file.get()) && std::fgetc(file.get()) != EOF)) return false;
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new_mem_buf(pem.bytes.data(), static_cast<int>(size)), BIO_free);
    if (!bio) return false;
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        PEM_read_bio_PrivateKey(bio.get(), nullptr, [](char *, int, int, void *) { return 0; }, nullptr),
        EVP_PKEY_free);
    return key && SSL_CTX_use_PrivateKey(context, key.get()) == 1;
}

bool only_tls13(SSL_CTX *context) {
    SSL_CTX_set_default_passwd_cb(context, [](char *, int, int, void *) { return 0; }); // Nobody is there to ask.
    return SSL_CTX_set_min_proto_version(context, TLS1_3_VERSION) == 1 && SSL_CTX_set_max_proto_version(context, TLS1_3_VERSION) == 1 &&
           SSL_CTX_set_num_tickets(context, 0) == 1;
}

bool use_identity(SSL_CTX *context, const TlsFiles &files) {
    return SSL_CTX_use_certificate_chain_file(context, files.certificate.c_str()) == 1 &&
           load_private_key(context, files.private_key, files.only_owner_reads_key) && SSL_CTX_check_private_key(context) == 1;
}

} // namespace

Status server_context(const TlsFiles &files, ugarit_tls_client_auth_t clients, TlsContext &out) {
    out.reset(SSL_CTX_new(TLS_server_method()));
    if (!out || !only_tls13(out.get()) || SSL_CTX_set_max_early_data(out.get(), 0) != 1) return error(UGARIT_ERR_TLS, "Could not initialize TLS 1.3");
    if (files.certificate.empty() || files.private_key.empty() || !use_identity(out.get(), files)) {
        return error(UGARIT_ERR_TLS, "A TLS certificate and matching, owner-restricted private key are required");
    }
    int verify_mode = SSL_VERIFY_NONE;
    switch (clients) {
    case UGARIT_TLS_CLIENT_AUTH_NONE: break;
    case UGARIT_TLS_CLIENT_AUTH_OPTIONAL: verify_mode = SSL_VERIFY_PEER; break;
    case UGARIT_TLS_CLIENT_AUTH_REQUIRED: verify_mode = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT; break;
    default: return error(UGARIT_ERR_INVALID_ARG, "Invalid client certificate mode");
    }
    if (verify_mode != SSL_VERIFY_NONE && (files.ca.empty() || SSL_CTX_load_verify_locations(out.get(), files.ca.c_str(), nullptr) != 1))
        return error(UGARIT_ERR_TLS, "Client certificate verification requires a trusted CA file");
    SSL_CTX_set_verify(out.get(), verify_mode, [](int verified, X509_STORE_CTX *chain) {
        if (!verified || X509_STORE_CTX_get_error_depth(chain) != 0) return verified;
        auto *leaf = X509_STORE_CTX_get_current_cert(chain);
        if ((X509_get_extended_key_usage(leaf) & XKU_SSL_CLIENT) != 0 &&
            (X509_get_extension_flags(leaf) & EXFLAG_XKUSAGE) != 0) return 1;
        X509_STORE_CTX_set_error(chain, X509_V_ERR_INVALID_PURPOSE);
        return 0;
    });
    return Status::Ok();
}

Status client_context(const TlsFiles &files, TlsContext &out) {
    out.reset(SSL_CTX_new(TLS_client_method()));
    if (!out || !only_tls13(out.get())) return error(UGARIT_ERR_TLS, "Could not initialize TLS 1.3");
    SSL_CTX_set_mode(out.get(), SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    if (SSL_CTX_load_verify_locations(out.get(), files.ca.c_str(), nullptr) != 1) return error(UGARIT_ERR_INVALID_ARG, "The file with the trusted CA cannot be used");
    if (!files.certificate.empty() && !use_identity(out.get(), files)) return error(UGARIT_ERR_TLS, "The certificate of the client or its private key cannot be used");
    SSL_CTX_set_verify(out.get(), SSL_VERIFY_PEER, nullptr);
    return Status::Ok();
}

bool export_binding(SSL *tls, std::vector<std::uint8_t> &binding) {
    constexpr std::string_view label = "EXPORTER-Channel-Binding";
    binding.resize(32U);
    return SSL_export_keying_material(tls, binding.data(), binding.size(), label.data(), label.size(), nullptr, 0, 1) == 1;
}

} // namespace ugarit::framework::net

namespace {

ugarit_status_t wrap(ugarit::framework::net::TlsContext &context, ugarit_tls_ctx_t **out) {
    SSL_CTX_set_mode(context.get(), SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    *out = new (std::nothrow) ugarit_tls_ctx{context.get()};
    if (*out == nullptr) return UGARIT_ERR_IO;
    (void)context.release();
    return UGARIT_OK;
}

std::string text_of(const char *text) { return text != nullptr ? text : ""; }

} // namespace

// For programs in C. They look after the rights on the file with the key themselves.
extern "C" {

ugarit_status_t ugarit_tls_server_ctx_create(const char *cert_pem_path, const char *key_pem_path, const char *client_ca_pem_path,
                                             ugarit_tls_client_auth_t client_auth, ugarit_tls_ctx_t **out_ctx) {
    if (!cert_pem_path || !key_pem_path || !out_ctx) return UGARIT_ERR_INVALID_ARG;
    *out_ctx = nullptr;
    try {
        ugarit::framework::net::TlsContext context(nullptr, SSL_CTX_free);
        const auto status = ugarit::framework::net::server_context({cert_pem_path, key_pem_path, text_of(client_ca_pem_path), false}, client_auth, context);
        return status.ok() ? wrap(context, out_ctx) : status.code;
    } catch (const std::bad_alloc &) {
        return UGARIT_ERR_IO;
    }
}

ugarit_status_t ugarit_tls_client_ctx_create(const char *ca_pem_path, const char *client_cert_pem_path, const char *client_key_pem_path,
                                             ugarit_tls_ctx_t **out_ctx) {
    if (!ca_pem_path || !out_ctx) return UGARIT_ERR_INVALID_ARG;
    *out_ctx = nullptr;
    try {
        const bool known = client_cert_pem_path && client_key_pem_path;
        ugarit::framework::net::TlsContext context(nullptr, SSL_CTX_free);
        const auto status = ugarit::framework::net::client_context(
            {known ? client_cert_pem_path : "", known ? client_key_pem_path : "", ca_pem_path, false}, context);
        return status.ok() ? wrap(context, out_ctx) : UGARIT_ERR_TLS;
    } catch (const std::bad_alloc &) {
        return UGARIT_ERR_IO;
    }
}

void ugarit_tls_ctx_destroy(ugarit_tls_ctx_t *ctx) {
    if (!ctx) return;
    SSL_CTX_free(ctx->ssl_ctx);
    delete ctx;
}

} // extern "C"

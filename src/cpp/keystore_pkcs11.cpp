#include "ugarit/framework/keystore.hpp"

#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/pkcs11_min.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <map>
#include <mutex>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace ugarit::framework {

namespace {

constexpr std::array<std::uint8_t, 8> P11_WRAP_MAGIC = {'U', 'G', 'P', '1', '0', '0', '0', '1'};

void write_le32(std::uint8_t *dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>(v & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
    dst[2] = static_cast<std::uint8_t>((v >> 16U) & 0xFFU);
    dst[3] = static_cast<std::uint8_t>((v >> 24U) & 0xFFU);
}

std::uint32_t read_le32(const std::uint8_t *src) noexcept {
    return static_cast<std::uint32_t>(src[0]) |
           (static_cast<std::uint32_t>(src[1]) << 8U) |
           (static_cast<std::uint32_t>(src[2]) << 16U) |
           (static_cast<std::uint32_t>(src[3]) << 24U);
}

std::string to_lower_hex(const std::uint8_t *bytes, std::size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2U);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(bytes[i] >> 4U) & 0x0FU]);
        out.push_back(kHex[bytes[i] & 0x0FU]);
    }
    return out;
}

std::string normalize_hex(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (char ch : in) {
        if (ch == ':' || ch == '-' || ch == ' ') {
            continue;
        }
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    return out;
}

bool decode_hex_bytes(std::string_view hex, std::vector<std::uint8_t> *out) {
    const std::string norm = normalize_hex(hex);
    if (norm.empty() || (norm.size() % 2U) != 0U) {
        return false;
    }
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    out->resize(norm.size() / 2U);
    for (std::size_t i = 0; i < out->size(); ++i) {
        const int hi = nib(norm[2 * i]);
        const int lo = nib(norm[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        (*out)[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return true;
}

std::string percent_decode(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (std::size_t i = 0; i < sv.size(); ++i) {
        if (sv[i] == '%' && i + 2 < sv.size()) {
            auto hex_val = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            const int hi = hex_val(sv[i + 1]);
            const int lo = hex_val(sv[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(sv[i]);
    }
    return out;
}

std::string trim_pkcs11_label(const CK_UTF8CHAR label[32]) {
    std::size_t len = 32;
    while (len > 0 && (label[len - 1] == ' ' || label[len - 1] == '\0')) {
        --len;
    }
    return std::string(reinterpret_cast<const char *>(label), len);
}

Status compute_p11_bind_mac(
    const std::vector<std::uint8_t> &plaintext,
    const std::string &kek_id,
    const std::vector<std::uint8_t> &wrapped_bytes,
    std::array<std::uint8_t, 32> *out_mac) {
    constexpr char kTag[] = "UGARIT-P11-BIND";
    std::vector<std::uint8_t> msg;
    msg.reserve((sizeof(kTag) - 1U) + kek_id.size() + 1U + wrapped_bytes.size());
    msg.insert(msg.end(), kTag, kTag + sizeof(kTag) - 1U);
    msg.insert(msg.end(), kek_id.begin(), kek_id.end());
    msg.push_back(0x00U);
    msg.insert(msg.end(), wrapped_bytes.begin(), wrapped_bytes.end());
    const ugarit_status_t st = ugarit_crypto_hmac_sha256(
        plaintext.data(),
        plaintext.size(),
        msg.data(),
        msg.size(),
        out_mac->data());
    return st == UGARIT_OK
               ? Status::Ok()
               : Status::Error(st, StatusDetail::KEK_UNAVAILABLE, "HMAC bind failed");
}

#ifdef _WIN32
Status sha256_open_handle(HANDLE h, std::string *out_hex) {
    LARGE_INTEGER zero{};
    if (!SetFilePointerEx(h, zero, NULL, FILE_BEGIN)) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEYSTORE_IO_OR_PERM, "Seek failed on PKCS#11 module");
    }
    std::vector<std::uint8_t> content;
    std::vector<std::uint8_t> buf(65536);
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &got, NULL)) {
            return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEYSTORE_IO_OR_PERM, "ReadFile failed on PKCS#11 module");
        }
        if (got == 0) {
            break;
        }
        content.insert(content.end(), buf.begin(), buf.begin() + got);
    }
    std::array<std::uint8_t, 32> digest{};
    if (ugarit_crypto_sha256(content.data(), content.size(), digest.data()) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::KEYSTORE_IO_OR_PERM, "SHA-256 failed");
    }
    *out_hex = to_lower_hex(digest.data(), digest.size());
    return Status::Ok();
}
#else
Status sha256_open_fd(int fd, std::string *out_hex) {
    if (lseek(fd, 0, SEEK_SET) < 0) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEYSTORE_IO_OR_PERM, "lseek failed on PKCS#11 module");
    }
    std::vector<std::uint8_t> content;
    std::vector<std::uint8_t> buf(65536);
    for (;;) {
        ssize_t n = read(fd, buf.data(), buf.size());
        if (n < 0) {
            return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEYSTORE_IO_OR_PERM, "read failed on PKCS#11 module");
        }
        if (n == 0) {
            break;
        }
        content.insert(content.end(), buf.begin(), buf.begin() + n);
    }
    std::array<std::uint8_t, 32> digest{};
    if (ugarit_crypto_sha256(content.data(), content.size(), digest.data()) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::KEYSTORE_IO_OR_PERM, "SHA-256 failed");
    }
    *out_hex = to_lower_hex(digest.data(), digest.size());
    return Status::Ok();
}
#endif

Status read_pin_from_source(const std::string &pin_source, std::string *out_pin) {
    std::string path = pin_source;
    if (path.rfind("file:", 0) == 0) {
        path = path.substr(5);
    }
    if (path.empty()) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "Empty pin-source path");
    }
    ugarit_file_t *fh = nullptr;
    if (ugarit_io_open(path.c_str(), UGARIT_OPEN_READ, &fh) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "Unable to open pin-source");
    }
    std::array<char, 256> buf{};
    std::size_t got = 0;
    const ugarit_status_t rst = ugarit_io_pread(fh, 0, buf.data(), buf.size(), &got);
    (void)ugarit_io_close(fh);
    if (rst != UGARIT_OK || got == 0) {
        ugarit_crypto_cleanse(buf.data(), buf.size());
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "Failed reading pin-source");
    }
    while (got > 0 && (buf[got - 1] == '\n' || buf[got - 1] == '\r')) {
        --got;
    }
    out_pin->assign(buf.data(), got);
    ugarit_crypto_cleanse(buf.data(), buf.size());
    return Status::Ok();
}

} // namespace

namespace {

// A module can be initialized only once in a process, so all providers with the same one share it.
struct Module {
#ifdef _WIN32
    HMODULE handle = NULL;
#else
    void *handle = nullptr;
#endif
    CK_FUNCTION_LIST_PTR fn = nullptr;
    bool initialized = false;
    std::mutex mu; // For its calls: the login belongs to the process too.

    Module() = default;
    Module(const Module &) = delete;
    Module &operator=(const Module &) = delete;
    ~Module() {
        if (fn != nullptr && initialized && fn->C_Finalize) (void)fn->C_Finalize(nullptr);
#ifdef _WIN32
        if (handle != NULL) FreeLibrary(handle);
#else
        if (handle != nullptr) dlclose(handle);
#endif
    }
};

// Loading and unloading happen under this lock.
std::mutex modules_mu;
std::map<std::string, std::weak_ptr<Module>> &modules() {
    static std::map<std::string, std::weak_ptr<Module>> loaded;
    return loaded;
}

} // namespace

struct Pkcs11KeyProvider::Impl {
    std::mutex mu_;
    std::string uri;
    std::vector<AllowedPkcs11Module> allowlist;
    bool require_root_dir_owner = true;
    std::shared_ptr<Module> module;
    CK_FUNCTION_LIST_PTR fn = nullptr;
    std::atomic<bool> initialized{false};
    ParsedPkcs11Uri parsed{};
    std::string effective_pin;

    ~Impl() {
        if (!effective_pin.empty()) {
            ugarit_crypto_cleanse(effective_pin.data(), effective_pin.size());
        }
        if (!parsed.pin_value.empty()) {
            ugarit_crypto_cleanse(parsed.pin_value.data(), parsed.pin_value.size());
        }
        const std::lock_guard lock(modules_mu);
        module.reset();
    }

    Status ensure_loaded() {
        if (initialized.load(std::memory_order_acquire)) {
            return Status::Ok();
        }
        ParsedPkcs11Uri local_parsed{};
        std::string local_pin;
        auto cleanse_locals = [&]() {
            if (!local_pin.empty()) {
                ugarit_crypto_cleanse(local_pin.data(), local_pin.size());
            }
            if (!local_parsed.pin_value.empty()) {
                ugarit_crypto_cleanse(local_parsed.pin_value.data(), local_parsed.pin_value.size());
            }
        };

        Status pst = Pkcs11KeyProvider::parse_rfc7512_uri(uri, &local_parsed);
        if (!pst.ok()) {
            cleanse_locals();
            return pst;
        }
        if (!local_parsed.pin_source.empty()) {
            Status pin_st = read_pin_from_source(local_parsed.pin_source, &local_pin);
            if (!pin_st.ok()) {
                cleanse_locals();
                return pin_st;
            }
        } else {
            local_pin = local_parsed.pin_value;
        }

        if (local_parsed.module_path.empty()) {
            cleanse_locals();
            return Status::Error(
                UGARIT_ERR_KEY_MISMATCH,
                StatusDetail::KEK_UNAVAILABLE,
                "PKCS#11 URI missing module-path");
        }

        std::error_code ec;
        const std::filesystem::path req_canon = std::filesystem::weakly_canonical(path_of(local_parsed.module_path), ec);
        if (ec) {
            cleanse_locals();
            return Status::Error(
                UGARIT_ERR_KEY_MISMATCH,
                StatusDetail::KEK_UNAVAILABLE,
                "PKCS#11 module path not found");
        }

        const AllowedPkcs11Module *matched = nullptr;
        for (const auto &entry : allowlist) {
            const std::filesystem::path allowed_canon = std::filesystem::weakly_canonical(path_of(entry.path), ec);
            if (!ec && allowed_canon == req_canon) {
                matched = &entry;
                break;
            }
        }
        if (matched == nullptr) {
            cleanse_locals();
            return Status::Error(
                UGARIT_ERR_PERMISSION_DENIED,
                StatusDetail::KEK_UNAVAILABLE,
                "PKCS#11 module not in allowed_pkcs11_modules");
        }

        std::string actual_hex;
#ifdef _WIN32
        const std::wstring wpath = req_canon.wstring();
        // FILE_SHARE_READ only: blocks any concurrent writer/renamer/deleter while hashing + loading.
        HANDLE h = CreateFileW(
            wpath.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ,
            NULL,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            NULL);
        if (h == INVALID_HANDLE_VALUE) {
            cleanse_locals();
            return Status::Error(
                UGARIT_ERR_KEY_MISMATCH,
                StatusDetail::KEK_UNAVAILABLE,
                "Unable to open PKCS#11 module");
        }
        Status hst = sha256_open_handle(h, &actual_hex);
        if (hst.ok()) {
            const std::string expected_hex = normalize_hex(matched->expected_sha256_hex);
            if (actual_hex.size() != expected_hex.size() ||
                ugarit_crypto_ct_equal(
                    reinterpret_cast<const std::uint8_t *>(actual_hex.data()),
                    reinterpret_cast<const std::uint8_t *>(expected_hex.data()),
                    actual_hex.size()) != 1) {
                hst = Status::Error(
                    UGARIT_ERR_KEY_MISMATCH,
                    StatusDetail::KCV_MISMATCH,
                    "PKCS#11 module SHA-256 mismatch against allowed_pkcs11_modules");
            }
        }
        if (!hst.ok()) {
            CloseHandle(h);
            cleanse_locals();
            return hst;
        }

        std::lock_guard<std::mutex> lk(mu_);
        if (initialized.load(std::memory_order_relaxed)) {
            CloseHandle(h);
            cleanse_locals();
            return Status::Ok();
        }
        const std::lock_guard modules_lock(modules_mu);
        auto &shared = modules()[actual_hex + " " + utf8_of(req_canon)];
        auto local = shared.lock();
        const bool known = local != nullptr;
        if (!known) {
            local = std::make_shared<Module>();
            local->handle = LoadLibraryW(wpath.c_str());
        }
        CloseHandle(h);
        if (local->handle == NULL) {
            cleanse_locals();
            return Status::Error(
                UGARIT_ERR_KEY_MISMATCH,
                StatusDetail::KEK_UNAVAILABLE,
                "LoadLibraryW failed on verified PKCS#11 module");
        }
        auto get_fn_list = reinterpret_cast<CK_C_GetFunctionList>(
            reinterpret_cast<void *>(GetProcAddress(local->handle, "C_GetFunctionList")));
#else
        const std::string parent = req_canon.parent_path().string();
        struct stat p_st{};
        if (stat(parent.c_str(), &p_st) != 0 || (p_st.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
            (require_root_dir_owner && p_st.st_uid != 0)) {
            cleanse_locals();
            return Status::Error(
                UGARIT_ERR_PERMISSION_DENIED,
                StatusDetail::KEK_UNAVAILABLE,
                "PKCS#11 module parent directory permissions/ownership unsafe");
        }
        int fd = open(req_canon.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) {
            cleanse_locals();
            return Status::Error(
                UGARIT_ERR_KEY_MISMATCH,
                StatusDetail::KEK_UNAVAILABLE,
                "Unable to open PKCS#11 module");
        }
        Status hst = sha256_open_fd(fd, &actual_hex);
        if (hst.ok()) {
            const std::string expected_hex = normalize_hex(matched->expected_sha256_hex);
            if (actual_hex.size() != expected_hex.size() ||
                ugarit_crypto_ct_equal(
                    reinterpret_cast<const std::uint8_t *>(actual_hex.data()),
                    reinterpret_cast<const std::uint8_t *>(expected_hex.data()),
                    actual_hex.size()) != 1) {
                hst = Status::Error(
                    UGARIT_ERR_KEY_MISMATCH,
                    StatusDetail::KCV_MISMATCH,
                    "PKCS#11 module SHA-256 mismatch against allowed_pkcs11_modules");
            }
        }
        if (!hst.ok()) {
            close(fd);
            cleanse_locals();
            return hst;
        }

        std::lock_guard<std::mutex> lk(mu_);
        if (initialized.load(std::memory_order_relaxed)) {
            close(fd);
            cleanse_locals();
            return Status::Ok();
        }
        const std::lock_guard modules_lock(modules_mu);
        auto &shared = modules()[actual_hex + " " + utf8_of(req_canon)];
        auto local = shared.lock();
        const bool known = local != nullptr;
        if (!known) {
            // Load directly from verified open fd via /proc/self/fd/N (eliminates path-swap TOCTOU).
            const std::string fd_path = "/proc/self/fd/" + std::to_string(fd);
            local = std::make_shared<Module>();
            local->handle = dlopen(fd_path.c_str(), RTLD_NOW | RTLD_LOCAL);
        }
        close(fd);
        if (local->handle == nullptr) {
            cleanse_locals();
            return Status::Error(
                UGARIT_ERR_KEY_MISMATCH,
                StatusDetail::KEK_UNAVAILABLE,
                "dlopen(/proc/self/fd/...) failed on verified PKCS#11 module");
        }
        auto get_fn_list = reinterpret_cast<CK_C_GetFunctionList>(dlsym(local->handle, "C_GetFunctionList"));
#endif
        if (!known) {
            const auto failed = [&](const char *message) {
                cleanse_locals();
                return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, message);
            };
            if (!get_fn_list || get_fn_list(&local->fn) != CKR_OK || !local->fn) return failed("C_GetFunctionList failed");
            // The program itself may use the module too, and then it also ends it.
            const CK_RV begun = local->fn->C_Initialize(nullptr);
            if (begun != CKR_OK && begun != CKR_CRYPTOKI_ALREADY_INITIALIZED) return failed("PKCS#11 C_Initialize failed");
            local->initialized = begun == CKR_OK;
            shared = local;
        }
        parsed = std::move(local_parsed);
        effective_pin = std::move(local_pin);
        module = std::move(local);
        fn = module->fn;
        initialized.store(true, std::memory_order_release);
        return Status::Ok();
    }

    Status select_slot_locked(CK_SLOT_ID *out_slot) {
        CK_ULONG slot_count = 0;
        if (fn->C_GetSlotList(CK_TRUE, nullptr, &slot_count) != CKR_OK || slot_count == 0) {
            return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "No PKCS#11 token slots");
        }
        std::vector<CK_SLOT_ID> slots(slot_count);
        if (fn->C_GetSlotList(CK_TRUE, slots.data(), &slot_count) != CKR_OK || slot_count == 0) {
            return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "C_GetSlotList failed");
        }
        slots.resize(slot_count);

        if (parsed.token.empty()) {
            *out_slot = slots[0];
            return Status::Ok();
        }
        if (!fn->C_GetTokenInfo) {
            return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "C_GetTokenInfo unavailable");
        }
        for (CK_SLOT_ID slot_id : slots) {
            CK_TOKEN_INFO tinfo{};
            if (fn->C_GetTokenInfo(slot_id, &tinfo) == CKR_OK) {
                if (trim_pkcs11_label(tinfo.label) == parsed.token) {
                    *out_slot = slot_id;
                    return Status::Ok();
                }
            }
        }
        return Status::Error(
            UGARIT_ERR_KEY_MISMATCH,
            StatusDetail::KEK_UNAVAILABLE,
            "No PKCS#11 slot matching token=" + parsed.token);
    }

    Status open_logged_in_session_locked(CK_SESSION_HANDLE *out_sess, CK_OBJECT_HANDLE *out_wrapping_key) {
        if (fn == nullptr || !initialized.load(std::memory_order_relaxed)) {
            return Status::Error(
                UGARIT_ERR_KEY_MISMATCH,
                StatusDetail::KEK_UNAVAILABLE,
                "PKCS#11 module not initialized");
        }
        CK_SLOT_ID slot_id = 0;
        Status st = select_slot_locked(&slot_id);
        if (!st.ok()) {
            return st;
        }

        CK_SESSION_HANDLE sess = 0;
        if (fn->C_OpenSession(slot_id, CKF_SERIAL_SESSION | CKF_RW_SESSION, nullptr, nullptr, &sess) != CKR_OK) {
            return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "C_OpenSession failed");
        }
        if (!effective_pin.empty()) {
            CK_RV lrv = fn->C_Login(
                sess,
                CKU_USER,
                reinterpret_cast<CK_UTF8CHAR_PTR>(const_cast<char *>(effective_pin.data())),
                static_cast<CK_ULONG>(effective_pin.size()));
            if (lrv != CKR_OK && lrv != CKR_USER_ALREADY_LOGGED_IN) {
                (void)fn->C_CloseSession(sess);
                return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "PKCS#11 C_Login failed");
            }
        }

        CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
        std::vector<CK_ATTRIBUTE> attrs;
        attrs.push_back(CK_ATTRIBUTE{CKA_CLASS, &cls, sizeof(cls)});
        if (!parsed.object.empty()) {
            attrs.push_back(CK_ATTRIBUTE{
                CKA_LABEL,
                const_cast<char *>(parsed.object.data()),
                static_cast<CK_ULONG>(parsed.object.size())});
        }
        std::vector<std::uint8_t> id_bytes;
        if (!parsed.id_hex.empty()) {
            if (!decode_hex_bytes(parsed.id_hex, &id_bytes)) {
                (void)fn->C_CloseSession(sess);
                return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::KEK_UNAVAILABLE, "Invalid PKCS#11 id= hex");
            }
            attrs.push_back(CK_ATTRIBUTE{
                CKA_ID,
                id_bytes.data(),
                static_cast<CK_ULONG>(id_bytes.size())});
        }

        if (fn->C_FindObjectsInit(sess, attrs.data(), static_cast<CK_ULONG>(attrs.size())) != CKR_OK) {
            (void)fn->C_CloseSession(sess);
            return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "C_FindObjectsInit failed");
        }
        CK_OBJECT_HANDLE objs[2] = {0, 0};
        CK_ULONG found = 0;
        CK_RV frv = fn->C_FindObjects(sess, objs, 2, &found);
        (void)fn->C_FindObjectsFinal(sess);
        if (frv != CKR_OK || found != 1) {
            (void)fn->C_CloseSession(sess);
            return Status::Error(
                UGARIT_ERR_KEY_MISMATCH,
                StatusDetail::KEK_UNAVAILABLE,
                found == 0 ? "PKCS#11 KEK object not found" : "Ambiguous PKCS#11 KEK selector (>1 match)");
        }

        *out_sess = sess;
        *out_wrapping_key = objs[0];
        return Status::Ok();
    }
};

Pkcs11KeyProvider::Pkcs11KeyProvider(
    std::string pkcs11_uri,
    std::vector<AllowedPkcs11Module> allowlist,
    bool require_root_dir_owner)
    : impl_(std::make_unique<Impl>()) {
    impl_->uri = std::move(pkcs11_uri);
    impl_->allowlist = std::move(allowlist);
    impl_->require_root_dir_owner = require_root_dir_owner;
}

Pkcs11KeyProvider::~Pkcs11KeyProvider() = default;

Status Pkcs11KeyProvider::parse_rfc7512_uri(
    std::string_view uri,
    ParsedPkcs11Uri *out_parsed) {
    if (!out_parsed || uri.substr(0, 7) != "pkcs11:") {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::KEK_UNAVAILABLE, "Invalid RFC 7512 pkcs11: URI");
    }
    *out_parsed = ParsedPkcs11Uri{};
    std::string_view rest = uri.substr(7);
    const std::size_t qpos = rest.find('?');
    const std::string_view path_part = (qpos == std::string_view::npos) ? rest : rest.substr(0, qpos);
    const std::string_view query_part = (qpos == std::string_view::npos) ? std::string_view{} : rest.substr(qpos + 1);

    auto parse_kv_pairs = [](std::string_view segs, char delim, auto &&cb) {
        std::size_t start = 0;
        while (start <= segs.size()) {
            const std::size_t end = segs.find(delim, start);
            const std::string_view item = (end == std::string_view::npos) ? segs.substr(start) : segs.substr(start, end - start);
            const std::size_t eq = item.find('=');
            if (eq != std::string_view::npos) {
                cb(item.substr(0, eq), percent_decode(item.substr(eq + 1)));
            }
            if (end == std::string_view::npos) {
                break;
            }
            start = end + 1;
        }
    };

    parse_kv_pairs(path_part, ';', [&](std::string_view k, std::string v) {
        if (k == "token") out_parsed->token = std::move(v);
        else if (k == "object") out_parsed->object = std::move(v);
        else if (k == "id") out_parsed->id_hex = std::move(v);
    });
    if (!query_part.empty()) {
        parse_kv_pairs(query_part, '&', [&](std::string_view k, std::string v) {
            if (k == "pin-value") out_parsed->pin_value = std::move(v);
            else if (k == "pin-source") out_parsed->pin_source = std::move(v);
            else if (k == "module-path") out_parsed->module_path = std::move(v);
        });
    }
    return Status::Ok();
}

Status Pkcs11KeyProvider::wrap_key(
    const std::string &kek_id,
    const std::vector<std::uint8_t> &plaintext,
    std::vector<std::uint8_t> *out_wrapped) {
    if (!out_wrapped || plaintext.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid wrap_key args");
    }
    Status load_st = impl_->ensure_loaded();
    if (!load_st.ok()) {
        return load_st;
    }
    std::lock_guard<std::mutex> lk(impl_->module->mu);

    CK_SESSION_HANDLE sess = 0;
    CK_OBJECT_HANDLE wrapping_key = 0;
    Status st = impl_->open_logged_in_session_locked(&sess, &wrapping_key);
    if (!st.ok()) {
        return st;
    }

    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE kt = CKK_AES;
    CK_BBOOL token = CK_FALSE;
    CK_BBOOL extractable = CK_TRUE;
    CK_ATTRIBUTE tmpl[] = {
        {CKA_CLASS, &cls, sizeof(cls)},
        {CKA_KEY_TYPE, &kt, sizeof(kt)},
        {CKA_TOKEN, &token, sizeof(token)},
        {CKA_EXTRACTABLE, &extractable, sizeof(extractable)},
        {CKA_VALUE, const_cast<std::uint8_t *>(plaintext.data()), static_cast<CK_ULONG>(plaintext.size())},
    };
    CK_OBJECT_HANDLE tmp_obj = 0;
    if (impl_->fn->C_CreateObject(sess, tmpl, 5, &tmp_obj) != CKR_OK) {
        (void)impl_->fn->C_CloseSession(sess);
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "PKCS#11 C_CreateObject failed");
    }

    CK_MECHANISM mech{CKM_AES_KEY_WRAP, nullptr, 0};
    CK_ULONG wrapped_len = 0;
    std::vector<std::uint8_t> raw_wrapped;
    CK_RV rv = impl_->fn->C_WrapKey(sess, &mech, wrapping_key, tmp_obj, nullptr, &wrapped_len);
    if (rv == CKR_OK && wrapped_len > 0) {
        raw_wrapped.assign(wrapped_len, 0);
        rv = impl_->fn->C_WrapKey(sess, &mech, wrapping_key, tmp_obj, raw_wrapped.data(), &wrapped_len);
        if (rv == CKR_OK) {
            raw_wrapped.resize(wrapped_len);
        }
    }
    (void)impl_->fn->C_DestroyObject(sess, tmp_obj);
    (void)impl_->fn->C_CloseSession(sess);
    if (rv != CKR_OK) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "PKCS#11 C_WrapKey failed");
    }

    std::array<std::uint8_t, 32> bind_mac{};
    st = compute_p11_bind_mac(plaintext, kek_id, raw_wrapped, &bind_mac);
    if (!st.ok()) {
        return st;
    }

    out_wrapped->resize(8U + 4U + raw_wrapped.size() + 32U);
    std::memcpy(out_wrapped->data(), P11_WRAP_MAGIC.data(), 8);
    write_le32(out_wrapped->data() + 8, static_cast<std::uint32_t>(raw_wrapped.size()));
    std::memcpy(out_wrapped->data() + 12, raw_wrapped.data(), raw_wrapped.size());
    std::memcpy(out_wrapped->data() + 12 + raw_wrapped.size(), bind_mac.data(), 32);
    return Status::Ok();
}

Status Pkcs11KeyProvider::unwrap_key(
    const std::string &kek_id,
    const std::vector<std::uint8_t> &wrapped,
    std::vector<std::uint8_t> *out_plaintext) {
    if (!out_plaintext || wrapped.size() < 45U) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "Invalid wrapped PKCS#11 payload");
    }
    if (std::memcmp(wrapped.data(), P11_WRAP_MAGIC.data(), 8) != 0) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KCV_MISMATCH, "Invalid PKCS#11 wrap magic");
    }
    const std::uint32_t raw_len = read_le32(wrapped.data() + 8);
    if (raw_len == 0U || wrapped.size() != 12U + static_cast<std::size_t>(raw_len) + 32U) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KCV_MISMATCH, "Truncated PKCS#11 wrap envelope");
    }
    const std::vector<std::uint8_t> raw_wrapped(
        wrapped.begin() + 12,
        wrapped.begin() + 12 + static_cast<std::ptrdiff_t>(raw_len));
    const std::uint8_t *expected_mac = wrapped.data() + 12 + raw_len;

    Status load_st = impl_->ensure_loaded();
    if (!load_st.ok()) {
        return load_st;
    }
    std::lock_guard<std::mutex> lk(impl_->module->mu);

    CK_SESSION_HANDLE sess = 0;
    CK_OBJECT_HANDLE wrapping_key = 0;
    Status st = impl_->open_logged_in_session_locked(&sess, &wrapping_key);
    if (!st.ok()) {
        return st;
    }

    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE kt = CKK_AES;
    CK_BBOOL token = CK_FALSE;
    CK_BBOOL extractable = CK_TRUE;
    CK_ATTRIBUTE tmpl[] = {
        {CKA_CLASS, &cls, sizeof(cls)},
        {CKA_KEY_TYPE, &kt, sizeof(kt)},
        {CKA_TOKEN, &token, sizeof(token)},
        {CKA_EXTRACTABLE, &extractable, sizeof(extractable)},
    };
    CK_MECHANISM mech{CKM_AES_KEY_WRAP, nullptr, 0};
    CK_OBJECT_HANDLE unwrapped_obj = 0;
    CK_RV rv = impl_->fn->C_UnwrapKey(
        sess,
        &mech,
        wrapping_key,
        const_cast<std::uint8_t *>(raw_wrapped.data()),
        static_cast<CK_ULONG>(raw_wrapped.size()),
        tmpl,
        4,
        &unwrapped_obj);
    if (rv != CKR_OK) {
        (void)impl_->fn->C_CloseSession(sess);
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KCV_MISMATCH, "PKCS#11 C_UnwrapKey failed");
    }

    CK_ATTRIBUTE get_val{CKA_VALUE, nullptr, 0};
    rv = impl_->fn->C_GetAttributeValue(sess, unwrapped_obj, &get_val, 1);
    if (rv == CKR_OK && get_val.ulValueLen > 0) {
        out_plaintext->assign(get_val.ulValueLen, 0);
        get_val.pValue = out_plaintext->data();
        rv = impl_->fn->C_GetAttributeValue(sess, unwrapped_obj, &get_val, 1);
    }
    (void)impl_->fn->C_DestroyObject(sess, unwrapped_obj);
    (void)impl_->fn->C_CloseSession(sess);
    if (rv != CKR_OK) {
        ugarit_crypto_cleanse(out_plaintext->data(), out_plaintext->size());
        out_plaintext->clear();
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "PKCS#11 C_GetAttributeValue failed");
    }

    std::array<std::uint8_t, 32> actual_mac{};
    st = compute_p11_bind_mac(*out_plaintext, kek_id, raw_wrapped, &actual_mac);
    if (!st.ok() || ugarit_crypto_ct_equal(actual_mac.data(), expected_mac, 32U) != 1) {
        ugarit_crypto_cleanse(out_plaintext->data(), out_plaintext->size());
        out_plaintext->clear();
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KCV_MISMATCH, "PKCS#11 kek_id binding MAC mismatch");
    }
    return Status::Ok();
}

} // namespace ugarit::framework

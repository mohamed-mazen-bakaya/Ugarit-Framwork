#include "ugarit/framework/keystore.hpp"

#include "ugarit/framework/crypto_openssl.h"

#include <algorithm>
#include <cstring>
#include <filesystem>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dpapi.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace ugarit::framework {

namespace {

constexpr std::array<std::uint8_t, 8> KS_MAGIC = {'U', 'G', 'K', 'S', '0', '0', '0', '1'};
constexpr std::array<std::uint8_t, 8> DPAPI_MAGIC = {'U', 'G', 'D', 'P', '0', '0', '0', '1'};
constexpr std::array<std::uint8_t, 8> SEALED_MAGIC = {'U', 'G', 'K', 'D', '0', '0', '0', '1'};
constexpr std::array<std::uint8_t, 8> WRAP_MAGIC = {'U', 'G', 'W', 'R', '0', '0', '0', '1'};
constexpr std::array<std::uint8_t, 8> KEKFILE_MAGIC = {'U', 'G', 'K', 'F', '0', '0', '0', '1'};

void write_le32(std::uint8_t *dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>(v & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
    dst[2] = static_cast<std::uint8_t>((v >> 16U) & 0xFFU);
    dst[3] = static_cast<std::uint8_t>((v >> 24U) & 0xFFU);
}

void write_le64(std::uint8_t *dst, std::uint64_t v) noexcept {
    for (unsigned i = 0; i < 8U; ++i) {
        dst[i] = static_cast<std::uint8_t>((v >> (i * 8U)) & 0xFFU);
    }
}

std::uint32_t read_le32(const std::uint8_t *src) noexcept {
    return static_cast<std::uint32_t>(src[0]) |
           (static_cast<std::uint32_t>(src[1]) << 8U) |
           (static_cast<std::uint32_t>(src[2]) << 16U) |
           (static_cast<std::uint32_t>(src[3]) << 24U);
}

KeyStoreProtection resolve_protection(KeyStoreProtection p) noexcept {
    if (p != KeyStoreProtection::AUTO) {
        return p;
    }
#ifdef _WIN32
    return KeyStoreProtection::DPAPI_USER;
#else
    return KeyStoreProtection::FILE_0600;
#endif
}

} // namespace

Status KeyProviderRegistry::register_provider(
    std::string name,
    std::shared_ptr<KeyProvider> provider) {
    if (name.empty() || !provider) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid KeyProvider registration");
    }
    if (provider->abi_version() != UGARIT_KEY_PROVIDER_ABI_V1) {
        return Status::Error(
            UGARIT_ERR_INVALID_ARG,
            StatusDetail::NONE,
            "Unsupported KeyProvider ABI version");
    }
    providers_[std::move(name)] = std::move(provider);
    return Status::Ok();
}

std::shared_ptr<KeyProvider> KeyProviderRegistry::find(const std::string &name) const {
    auto it = providers_.find(name);
    if (it == providers_.end()) {
        return nullptr;
    }
    return it->second;
}

PassphraseKeyProvider::PassphraseKeyProvider(std::string passphrase, std::uint32_t iterations)
    : passphrase_(std::move(passphrase)), iterations_(iterations) {}

PassphraseKeyProvider::~PassphraseKeyProvider() {
    if (!passphrase_.empty()) {
        ugarit_crypto_cleanse(passphrase_.data(), passphrase_.size());
    }
}

Status PassphraseKeyProvider::wrap_key(
    const std::string &kek_id,
    const std::vector<std::uint8_t> &plaintext,
    std::vector<std::uint8_t> *out_wrapped) {
    if (!out_wrapped || passphrase_.empty() || plaintext.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid passphrase KEK parameters");
    }
    if (iterations_ < UGARIT_PBKDF2_MIN_ITERATIONS || iterations_ > UGARIT_PBKDF2_MAX_ITERATIONS) {
        return Status::Error(
            UGARIT_ERR_INVALID_ARG,
            StatusDetail::NONE,
            "PBKDF2 iterations must be within [100000, 10000000]");
    }
    out_wrapped->clear();

    std::array<std::uint8_t, 16> salt{};
    std::array<std::uint8_t, 12> iv{};
    if (ugarit_crypto_random_bytes(salt.data(), salt.size()) != UGARIT_OK ||
        ugarit_crypto_random_bytes(iv.data(), iv.size()) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::KEK_UNAVAILABLE, "CSPRNG failure");
    }

    std::array<std::uint8_t, 32> derived{};
    const ugarit_status_t pst = ugarit_crypto_pbkdf2_hmac_sha256(
        passphrase_.data(),
        passphrase_.size(),
        salt.data(),
        salt.size(),
        iterations_,
        derived.data(),
        derived.size());
    if (pst != UGARIT_OK) {
        return Status::Error(pst, StatusDetail::KEK_UNAVAILABLE, "PBKDF2 failed");
    }

    std::vector<std::uint8_t> ct(plaintext.size());
    std::array<std::uint8_t, 16> tag{};
    const ugarit_status_t gst = ugarit_crypto_aes256_gcm_encrypt(
        derived.data(),
        iv.data(),
        reinterpret_cast<const std::uint8_t *>(kek_id.data()),
        kek_id.size(),
        plaintext.data(),
        plaintext.size(),
        ct.data(),
        tag.data());
    ugarit_crypto_cleanse(derived.data(), derived.size());
    if (gst != UGARIT_OK) {
        return Status::Error(gst, StatusDetail::KEK_UNAVAILABLE, "AES-GCM wrap failed");
    }

    out_wrapped->resize(8U + 4U + 16U + 12U + 16U + ct.size());
    std::uint8_t *p = out_wrapped->data();
    std::memcpy(p, WRAP_MAGIC.data(), 8);
    write_le32(p + 8, iterations_);
    std::memcpy(p + 12, salt.data(), 16);
    std::memcpy(p + 28, iv.data(), 12);
    std::memcpy(p + 40, tag.data(), 16);
    std::memcpy(p + 56, ct.data(), ct.size());
    return Status::Ok();
}

Status PassphraseKeyProvider::unwrap_key(
    const std::string &kek_id,
    const std::vector<std::uint8_t> &wrapped,
    std::vector<std::uint8_t> *out_plaintext) {
    if (!out_plaintext || passphrase_.empty() || wrapped.size() < 57U) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "Invalid wrapped passphrase payload");
    }
    if (std::memcmp(wrapped.data(), WRAP_MAGIC.data(), 8) != 0) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KCV_MISMATCH, "Invalid wrapped key magic");
    }
    const std::uint32_t iters = read_le32(wrapped.data() + 8);
    if (iters < UGARIT_PBKDF2_MIN_ITERATIONS || iters > UGARIT_PBKDF2_MAX_ITERATIONS) {
        return Status::Error(
            UGARIT_ERR_LIMIT_EXCEEDED,
            StatusDetail::KEK_UNAVAILABLE,
            "PBKDF2 iteration count out of allowed [100000, 10000000] bounds");
    }
    const std::uint8_t *salt = wrapped.data() + 12;
    const std::uint8_t *iv = wrapped.data() + 28;
    const std::uint8_t *tag = wrapped.data() + 40;
    const std::uint8_t *ct = wrapped.data() + 56;
    const std::size_t ct_len = wrapped.size() - 56U;

    std::array<std::uint8_t, 32> derived{};
    const ugarit_status_t pst = ugarit_crypto_pbkdf2_hmac_sha256(
        passphrase_.data(),
        passphrase_.size(),
        salt,
        16U,
        iters,
        derived.data(),
        derived.size());
    if (pst != UGARIT_OK) {
        return Status::Error(pst, StatusDetail::KEK_UNAVAILABLE, "PBKDF2 failed");
    }

    out_plaintext->assign(ct_len, 0);
    const ugarit_status_t gst = ugarit_crypto_aes256_gcm_decrypt(
        derived.data(),
        iv,
        reinterpret_cast<const std::uint8_t *>(kek_id.data()),
        kek_id.size(),
        ct,
        ct_len,
        tag,
        out_plaintext->data());
    ugarit_crypto_cleanse(derived.data(), derived.size());
    if (gst != UGARIT_OK) {
        ugarit_crypto_cleanse(out_plaintext->data(), out_plaintext->size());
        out_plaintext->clear();
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KCV_MISMATCH, "Passphrase KEK unwrap failed");
    }
    return Status::Ok();
}

KekFileKeyProvider::KekFileKeyProvider(std::string kek_file_path, std::string data_dir_path)
    : kek_file_path_(std::move(kek_file_path)), data_dir_path_(std::move(data_dir_path)) {}

Status KekFileKeyProvider::load_kek_bytes(std::array<std::uint8_t, 32> *out_key) const {
    if (kek_file_path_.empty()) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "Empty --kek-file path");
    }

    std::error_code ec;
    const std::filesystem::path kek_abs = std::filesystem::weakly_canonical(path_of(kek_file_path_), ec);
    if (ec || !std::filesystem::exists(kek_abs, ec) || !std::filesystem::is_regular_file(kek_abs, ec)) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "KEK file missing or not regular file");
    }

    if (!data_dir_path_.empty()) {
        const std::filesystem::path data_abs = std::filesystem::weakly_canonical(path_of(data_dir_path_), ec);
        if (!ec) {
            auto rel = kek_abs.lexically_relative(data_abs);
            if (!rel.empty() && *rel.begin() != "..") {
                return Status::Error(
                    UGARIT_ERR_KEY_MISMATCH,
                    StatusDetail::KEK_UNAVAILABLE,
                    "--kek-file must reside strictly outside data_dir");
            }
        }
    }

    std::array<std::uint8_t, 33> raw{};
    std::size_t got = 0;

#ifndef _WIN32
    // Open first, then fstat(fd) to prevent stat->open TOCTOU.
    int fd = open(kek_abs.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "Unable to open --kek-file");
    }
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (st.st_mode & 0077) != 0 || st.st_size != 32) {
        close(fd);
        return Status::Error(
            UGARIT_ERR_KEY_MISMATCH,
            StatusDetail::KEK_UNAVAILABLE,
            "--kek-file must be mode 0400/0600 and exactly 32 raw bytes");
    }
    while (got < raw.size()) {
        ssize_t n = read(fd, raw.data() + got, raw.size() - got);
        if (n <= 0) break;
        got += static_cast<std::size_t>(n);
    }
    close(fd);
#else
    ugarit_file_t *fh = nullptr;
    if (ugarit_io_open(utf8_of(kek_abs).c_str(), UGARIT_OPEN_READ, &fh) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "Unable to open --kek-file");
    }
    std::uint64_t fsz = 0;
    const ugarit_status_t sst = ugarit_io_fsize(fh, &fsz);
    const ugarit_status_t rst = ugarit_io_pread(fh, 0, raw.data(), raw.size(), &got);
    (void)ugarit_io_close(fh);
    if (sst != UGARIT_OK || rst != UGARIT_OK || fsz != 32ULL) {
        ugarit_crypto_cleanse(raw.data(), raw.size());
        return Status::Error(
            UGARIT_ERR_KEY_MISMATCH,
            StatusDetail::KEK_UNAVAILABLE,
            "--kek-file must be exactly 32 raw bytes");
    }
#endif

    if (got != 32U) {
        ugarit_crypto_cleanse(raw.data(), raw.size());
        return Status::Error(
            UGARIT_ERR_KEY_MISMATCH,
            StatusDetail::KEK_UNAVAILABLE,
            "--kek-file must be exactly 32 raw bytes");
    }
    std::memcpy(out_key->data(), raw.data(), 32);
    ugarit_crypto_cleanse(raw.data(), raw.size());
    return Status::Ok();
}

Status KekFileKeyProvider::derive(std::string_view purpose, std::array<std::uint8_t, 32> *out_key) const {
    std::array<std::uint8_t, 32> kek{};
    Status st = load_kek_bytes(&kek);
    if (!st.ok()) return st;
    const auto code = ugarit_crypto_hkdf_sha256(kek.data(), kek.size(), nullptr, 0U, reinterpret_cast<const std::uint8_t *>(purpose.data()), purpose.size(),
                                                out_key->data(), out_key->size());
    ugarit_crypto_cleanse(kek.data(), kek.size());
    return code == UGARIT_OK ? Status::Ok() : Status::Error(code, StatusDetail::NONE, "HKDF failed");
}

Status KekFileKeyProvider::wrap_key(
    const std::string &kek_id,
    const std::vector<std::uint8_t> &plaintext,
    std::vector<std::uint8_t> *out_wrapped) {
    if (!out_wrapped || plaintext.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid wrap_key args");
    }
    std::array<std::uint8_t, 32> kek{};
    Status st = load_kek_bytes(&kek);
    if (!st.ok()) {
        return st;
    }

    std::array<std::uint8_t, 12> iv{};
    if (ugarit_crypto_random_bytes(iv.data(), iv.size()) != UGARIT_OK) {
        ugarit_crypto_cleanse(kek.data(), kek.size());
        return Status::Error(UGARIT_ERR_IO, StatusDetail::KEK_UNAVAILABLE, "CSPRNG failure");
    }
    std::vector<std::uint8_t> ct(plaintext.size());
    std::array<std::uint8_t, 16> tag{};
    const ugarit_status_t gst = ugarit_crypto_aes256_gcm_encrypt(
        kek.data(),
        iv.data(),
        reinterpret_cast<const std::uint8_t *>(kek_id.data()),
        kek_id.size(),
        plaintext.data(),
        plaintext.size(),
        ct.data(),
        tag.data());
    ugarit_crypto_cleanse(kek.data(), kek.size());
    if (gst != UGARIT_OK) {
        return Status::Error(gst, StatusDetail::KEK_UNAVAILABLE, "AES-GCM wrap failed");
    }

    out_wrapped->resize(8U + 12U + 16U + ct.size());
    std::memcpy(out_wrapped->data(), KEKFILE_MAGIC.data(), 8);
    std::memcpy(out_wrapped->data() + 8, iv.data(), 12);
    std::memcpy(out_wrapped->data() + 20, tag.data(), 16);
    std::memcpy(out_wrapped->data() + 36, ct.data(), ct.size());
    return Status::Ok();
}

Status KekFileKeyProvider::unwrap_key(
    const std::string &kek_id,
    const std::vector<std::uint8_t> &wrapped,
    std::vector<std::uint8_t> *out_plaintext) {
    if (!out_plaintext || wrapped.size() < 37U) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "Invalid wrapped KEK-file payload");
    }
    if (std::memcmp(wrapped.data(), KEKFILE_MAGIC.data(), 8) != 0) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KCV_MISMATCH, "Invalid KEK-file wrap magic");
    }
    std::array<std::uint8_t, 32> kek{};
    Status st = load_kek_bytes(&kek);
    if (!st.ok()) {
        return st;
    }

    const std::size_t ct_len = wrapped.size() - 36U;
    out_plaintext->assign(ct_len, 0);
    const ugarit_status_t gst = ugarit_crypto_aes256_gcm_decrypt(
        kek.data(),
        wrapped.data() + 8,
        reinterpret_cast<const std::uint8_t *>(kek_id.data()),
        kek_id.size(),
        wrapped.data() + 36,
        ct_len,
        wrapped.data() + 20,
        out_plaintext->data());
    ugarit_crypto_cleanse(kek.data(), kek.size());
    if (gst != UGARIT_OK) {
        ugarit_crypto_cleanse(out_plaintext->data(), out_plaintext->size());
        out_plaintext->clear();
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KCV_MISMATCH, "KEK file unwrap failed");
    }
    return Status::Ok();
}

LocalKeyStore::LocalKeyStore(
    FileSystem *fs,
    std::string keystore_dir,
    KeyStoreProtection protection)
    : fs_(fs), keystore_dir_(std::move(keystore_dir)), protection_(protection) {}

LocalKeyStore::~LocalKeyStore() {
    ugarit_crypto_cleanse(fake_salt_secret_.data(), fake_salt_secret_.size());
    for (auto &[_, rec] : keys_) {
        ugarit_crypto_cleanse(rec.master_key.data(), rec.master_key.size());
    }
}

Status LocalKeyStore::derive_wal_gen_key(
    const std::array<std::uint8_t, 32> &master_key,
    const ugarit_uuid_t &db_uuid,
    std::uint64_t generation_id,
    std::array<std::uint8_t, 32> *out_gen_key) {
    if (!out_gen_key) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_gen_key");
    }
    std::array<std::uint8_t, 24> salt{};
    std::memcpy(salt.data(), db_uuid.bytes, 16);
    write_le64(salt.data() + 16, generation_id);
    constexpr char info[] = "UGARIT-WAL-MAC";
    const ugarit_status_t st = ugarit_crypto_hkdf_sha256(
        master_key.data(),
        master_key.size(),
        salt.data(),
        salt.size(),
        reinterpret_cast<const std::uint8_t *>(info),
        sizeof(info) - 1U,
        out_gen_key->data(),
        out_gen_key->size());
    if (st != UGARIT_OK) {
        return Status::Error(st, StatusDetail::NONE, "HKDF wal_gen_key failed");
    }
    return Status::Ok();
}

Status LocalKeyStore::derive_data_key(
    const std::array<std::uint8_t, 32> &master_key,
    const ugarit_uuid_t &db_uuid,
    std::string_view purpose,
    std::array<std::uint8_t, 32> *out_key) {
    if (!out_key || purpose.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid derive_data_key arguments");
    }
    const ugarit_status_t st = ugarit_crypto_hkdf_sha256(
        master_key.data(), master_key.size(), db_uuid.bytes, sizeof(db_uuid.bytes),
        reinterpret_cast<const std::uint8_t *>(purpose.data()), purpose.size(), out_key->data(), out_key->size());
    return st == UGARIT_OK ? Status::Ok() : Status::Error(st, StatusDetail::NONE, "HKDF data key failed");
}

Status LocalKeyStore::compute_wal_key_kcv(
    const std::array<std::uint8_t, 32> &master_key,
    const ugarit_uuid_t &db_uuid,
    std::uint64_t generation_id,
    std::uint32_t key_id,
    std::array<std::uint8_t, 32> *out_kcv) {
    if (!out_kcv) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_kcv");
    }
    std::array<std::uint8_t, 10 + 16 + 8 + 4> msg{};
    std::memcpy(msg.data(), "UGARIT-KCV", 10);
    std::memcpy(msg.data() + 10, db_uuid.bytes, 16);
    write_le64(msg.data() + 26, generation_id);
    write_le32(msg.data() + 34, key_id);
    const ugarit_status_t st = ugarit_crypto_hmac_sha256(
        master_key.data(),
        master_key.size(),
        msg.data(),
        msg.size(),
        out_kcv->data());
    if (st != UGARIT_OK) {
        return Status::Error(st, StatusDetail::NONE, "HMAC wal_key_kcv failed");
    }
    return Status::Ok();
}

void LocalKeyStore::set_protector(std::shared_ptr<KeyProvider> protector, std::string kek_id) {
    protector_ = std::move(protector);
    protector_kek_id_ = std::move(kek_id);
}

Status LocalKeyStore::protect_with(std::shared_ptr<KeyProvider> protector, std::string kek_id) {
    if (!loaded_) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "KeyStore not loaded");
    protector_.swap(protector);
    protector_kek_id_.swap(kek_id);
    Status st = persist();
    if (!st.ok()) {
        protector_.swap(protector);
        protector_kek_id_.swap(kek_id);
    }
    return st;
}

// Magic, the lengths of the name and of the wrapped key, both of them, nonce, tag, and the
// key store encrypted with the key. All before the nonce is authenticated too.
Status LocalKeyStore::seal(const std::vector<std::uint8_t> &plain, std::vector<std::uint8_t> *out) const {
    std::vector<std::uint8_t> key(32U), wrapped;
    std::array<std::uint8_t, 12> nonce{};
    if (ugarit_crypto_random_bytes(key.data(), key.size()) != UGARIT_OK || ugarit_crypto_random_bytes(nonce.data(), nonce.size()) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEYSTORE_IO_OR_PERM, "RAND_bytes failed");
    }
    Status st = protector_->wrap_key(protector_kek_id_, key, &wrapped);
    if (st.ok()) {
        out->assign(16U, 0U);
        std::memcpy(out->data(), SEALED_MAGIC.data(), 8);
        write_le32(out->data() + 8, static_cast<std::uint32_t>(protector_kek_id_.size()));
        write_le32(out->data() + 12, static_cast<std::uint32_t>(wrapped.size()));
        out->insert(out->end(), protector_kek_id_.begin(), protector_kek_id_.end());
        out->insert(out->end(), wrapped.begin(), wrapped.end());
        const std::size_t head = out->size();
        out->insert(out->end(), nonce.begin(), nonce.end());
        out->resize(head + 28U + plain.size());
        const auto code = ugarit_crypto_aes256_gcm_encrypt(key.data(), nonce.data(), out->data(), head, plain.data(), plain.size(),
                                                           out->data() + head + 28U, out->data() + head + 12U);
        if (code != UGARIT_OK) st = Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEYSTORE_IO_OR_PERM, "The KeyStore cannot be encrypted");
    }
    ugarit_crypto_cleanse(key.data(), key.size());
    return st;
}

Status LocalKeyStore::unseal(const std::vector<std::uint8_t> &sealed, std::vector<std::uint8_t> *out_plain, std::string *out_kek_id) const {
    if (!protector_) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "The KeyStore is protected by a key that was not given");
    }
    const auto damaged = [] { return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEYSTORE_IO_OR_PERM, "Truncated KeyStore body"); };
    if (sealed.size() < 16U) return damaged();
    const std::size_t name = read_le32(sealed.data() + 8), length = read_le32(sealed.data() + 12);
    if (name > sealed.size() || length > sealed.size() || sealed.size() < 16U + name + length + 28U) return damaged();
    const std::size_t head = 16U + name + length;
    const auto at = [&](std::size_t offset) { return sealed.begin() + static_cast<std::ptrdiff_t>(offset); };
    out_kek_id->assign(at(16U), at(16U + name));
    std::vector<std::uint8_t> key;
    Status st = protector_->unwrap_key(*out_kek_id, std::vector<std::uint8_t>(at(16U + name), at(head)), &key);
    if (st.ok() && key.size() != 32U) st = damaged();
    if (st.ok()) {
        out_plain->assign(sealed.size() - head - 28U, 0U);
        const auto code = ugarit_crypto_aes256_gcm_decrypt(key.data(), sealed.data() + head, sealed.data(), head, sealed.data() + head + 28U,
                                                           out_plain->size(), sealed.data() + head + 12U, out_plain->data());
        if (code != UGARIT_OK) {
            out_plain->clear();
            st = Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KCV_MISMATCH, "The KeyStore is damaged or has another key");
        }
    }
    ugarit_crypto_cleanse(key.data(), key.size());
    return st;
}

std::string LocalKeyStore::keystore_file_path() const {
    return keystore_dir_ + "/keystore.dat";
}

std::string LocalKeyStore::keystore_tmp_path() const {
    return keystore_dir_ + "/keystore.tmp";
}

Status LocalKeyStore::init_fresh(
    const ugarit_uuid_t &db_uuid,
    std::uint64_t generation_id,
    KeyRingEntry *out_entry) {
    if (!fs_ || !out_entry) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid init_fresh arguments");
    }
    Status st = fs_->create_directories(keystore_dir_);
    if (!st.ok()) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEYSTORE_IO_OR_PERM, st.message);
    }

    keys_.clear();
    max_stored_key_id_ = 1U;
    KeyRecord rec{};
    rec.published = true;
    if (ugarit_crypto_random_bytes(rec.master_key.data(), rec.master_key.size()) != UGARIT_OK ||
        ugarit_crypto_random_bytes(fake_salt_secret_.data(), fake_salt_secret_.size()) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEYSTORE_IO_OR_PERM, "RAND_bytes failed");
    }
    keys_[1U] = rec;
    loaded_ = true;

    st = persist();
    if (!st.ok()) {
        keys_.clear();
        max_stored_key_id_ = 0;
        loaded_ = false;
        return st;
    }

    out_entry->key_id = 1U;
    return compute_wal_key_kcv(rec.master_key, db_uuid, generation_id, 1U, &out_entry->wal_key_kcv);
}

Status LocalKeyStore::persist() const {
    if (!fs_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null FileSystem");
    }

    std::vector<std::uint8_t> plain(8U + 32U + 4U + 4U + keys_.size() * 37U, 0);
    std::memcpy(plain.data(), KS_MAGIC.data(), 8);
    std::memcpy(plain.data() + 8, fake_salt_secret_.data(), 32);
    write_le32(plain.data() + 40, max_stored_key_id_);
    write_le32(plain.data() + 44, static_cast<std::uint32_t>(keys_.size()));
    std::size_t off = 48U;
    for (const auto &[kid, rec] : keys_) {
        write_le32(plain.data() + off, kid);
        plain[off + 4] = rec.published ? 1U : 0U;
        std::memcpy(plain.data() + off + 5, rec.master_key.data(), 32);
        off += 37U;
    }

    std::vector<std::uint8_t> on_disk;
    const KeyStoreProtection eff = resolve_protection(protection_);
    if (protector_) {
        const Status sealed = seal(plain, &on_disk);
        if (!sealed.ok()) {
            ugarit_crypto_cleanse(plain.data(), plain.size());
            return sealed;
        }
    } else if (eff == KeyStoreProtection::DPAPI_USER) {
#ifdef _WIN32
        DATA_BLOB in_blob{};
        in_blob.pbData = plain.data();
        in_blob.cbData = static_cast<DWORD>(plain.size());
        DATA_BLOB out_blob{};
        // User-scope DPAPI (without CRYPTPROTECT_LOCAL_MACHINE)
        if (!CryptProtectData(&in_blob, L"UgaritKeyStore", NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
            ugarit_crypto_cleanse(plain.data(), plain.size());
            return Status::Error(
                UGARIT_ERR_KEY_MISMATCH,
                StatusDetail::KEYSTORE_IO_OR_PERM,
                "CryptProtectData failed");
        }
        on_disk.resize(8U + out_blob.cbData);
        std::memcpy(on_disk.data(), DPAPI_MAGIC.data(), 8);
        std::memcpy(on_disk.data() + 8, out_blob.pbData, out_blob.cbData);
        LocalFree(out_blob.pbData);
#else
        ugarit_crypto_cleanse(plain.data(), plain.size());
        return Status::Error(
            UGARIT_ERR_KEY_MISMATCH,
            StatusDetail::KEYSTORE_IO_OR_PERM,
            "DPAPI_USER requested on non-Windows platform");
#endif
    } else {
        on_disk = plain;
    }
    ugarit_crypto_cleanse(plain.data(), plain.size());

    std::unique_ptr<FileHandle> fh;
    Status st = fs_->open(
        keystore_tmp_path(),
        OpenOptions{.read = true, .write = true, .create = true, .truncate = true},
        &fh);
    if (st.ok()) {
        st = fh->pwrite(0, on_disk.data(), on_disk.size());
        if (st.ok()) {
            st = fh->fsync();
        }
        (void)fh->close();
    }
    ugarit_crypto_cleanse(on_disk.data(), on_disk.size());
    if (!st.ok()) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEYSTORE_IO_OR_PERM, st.message);
    }

    st = fs_->atomic_replace(keystore_tmp_path(), keystore_file_path());
    if (st.ok()) {
        st = fs_->sync_dir(keystore_dir_);
    }
    if (!st.ok()) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEYSTORE_IO_OR_PERM, st.message);
    }
    return Status::Ok();
}

Status LocalKeyStore::load() {
    if (!fs_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null FileSystem");
    }
    const std::string path = keystore_file_path();

#ifndef _WIN32
    if (resolve_protection(protection_) == KeyStoreProtection::FILE_0600) {
        struct stat st{};
        if (stat(path.c_str(), &st) == 0 && (st.st_mode & 0077) != 0) {
            return Status::Error(
                UGARIT_ERR_KEY_MISMATCH,
                StatusDetail::KEYSTORE_IO_OR_PERM,
                "KeyStore file permissions too permissive (require 0600)");
        }
    }
#endif

    std::unique_ptr<FileHandle> fh;
    Status st = fs_->open(path, OpenOptions{.read = true}, &fh);
    if (!st.ok()) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEYSTORE_IO_OR_PERM, st.message);
    }
    std::uint64_t sz = 0;
    st = fh->file_size(&sz);
    if (!st.ok() || sz < 48U || sz > 16ULL * 1024ULL * 1024ULL) {
        (void)fh->close();
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEYSTORE_IO_OR_PERM, "Invalid KeyStore size");
    }
    std::vector<std::uint8_t> on_disk(static_cast<std::size_t>(sz));
    std::size_t got = 0;
    st = fh->pread(0, on_disk.data(), on_disk.size(), &got);
    (void)fh->close();
    if (!st.ok() || got != on_disk.size()) {
        ugarit_crypto_cleanse(on_disk.data(), on_disk.size());
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEYSTORE_IO_OR_PERM, "Failed reading KeyStore");
    }

    std::vector<std::uint8_t> plain;
    std::string sealed_with;
    const bool sealed = std::memcmp(on_disk.data(), SEALED_MAGIC.data(), 8) == 0;
    if (sealed) {
        st = unseal(on_disk, &plain, &sealed_with);
        if (!st.ok()) return st;
    } else if (on_disk.size() >= 8U && std::memcmp(on_disk.data(), DPAPI_MAGIC.data(), 8) == 0) {
#ifdef _WIN32
        DATA_BLOB in_blob{};
        in_blob.pbData = on_disk.data() + 8;
        in_blob.cbData = static_cast<DWORD>(on_disk.size() - 8U);
        DATA_BLOB out_blob{};
        if (!CryptUnprotectData(&in_blob, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
            ugarit_crypto_cleanse(on_disk.data(), on_disk.size());
            return Status::Error(
                UGARIT_ERR_KEY_MISMATCH,
                StatusDetail::KEYSTORE_IO_OR_PERM,
                "CryptUnprotectData failed");
        }
        plain.assign(out_blob.pbData, out_blob.pbData + out_blob.cbData);
        SecureZeroMemory(out_blob.pbData, out_blob.cbData);
        LocalFree(out_blob.pbData);
        ugarit_crypto_cleanse(on_disk.data(), on_disk.size());
#else
        ugarit_crypto_cleanse(on_disk.data(), on_disk.size());
        return Status::Error(
            UGARIT_ERR_KEY_MISMATCH,
            StatusDetail::KEYSTORE_IO_OR_PERM,
            "Cannot load Windows DPAPI KeyStore on POSIX");
#endif
    } else {
        plain = std::move(on_disk);
    }

    if (plain.size() < 48U || std::memcmp(plain.data(), KS_MAGIC.data(), 8) != 0) {
        ugarit_crypto_cleanse(plain.data(), plain.size());
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEYSTORE_IO_OR_PERM, "Corrupt KeyStore header");
    }
    const std::uint32_t max_id = read_le32(plain.data() + 40);
    const std::uint32_t count = read_le32(plain.data() + 44);
    if (plain.size() != 48U + static_cast<std::size_t>(count) * 37U) {
        ugarit_crypto_cleanse(plain.data(), plain.size());
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEYSTORE_IO_OR_PERM, "Truncated KeyStore body");
    }

    std::memcpy(fake_salt_secret_.data(), plain.data() + 8, 32);
    max_stored_key_id_ = max_id;
    keys_.clear();
    std::size_t off = 48U;
    for (std::uint32_t i = 0; i < count; ++i) {
        const std::uint32_t kid = read_le32(plain.data() + off);
        KeyRecord rec{};
        rec.published = (plain[off + 4] != 0);
        std::memcpy(rec.master_key.data(), plain.data() + off + 5, 32);
        keys_[kid] = rec;
        max_stored_key_id_ = std::max(max_stored_key_id_, kid);
        off += 37U;
    }
    ugarit_crypto_cleanse(plain.data(), plain.size());
    loaded_ = true;
    return protector_ && (!sealed || sealed_with != protector_kek_id_) ? persist() : Status::Ok();
}

Status LocalKeyStore::verify_wal_key_ring(
    const ugarit_uuid_t &db_uuid,
    std::uint64_t generation_id,
    const std::vector<KeyRingEntry> &ring) const {
    if (!loaded_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "KeyStore not loaded");
    }
    for (const auto &entry : ring) {
        auto it = keys_.find(entry.key_id);
        if (it == keys_.end()) {
            return Status::Error(
                UGARIT_ERR_KEY_MISMATCH,
                StatusDetail::KEY_NOT_FOUND,
                "Missing wal_key_ring key_id=" + std::to_string(entry.key_id));
        }
        std::array<std::uint8_t, 32> actual_kcv{};
        Status st = compute_wal_key_kcv(it->second.master_key, db_uuid, generation_id, entry.key_id, &actual_kcv);
        if (!st.ok()) {
            return st;
        }
        if (ugarit_crypto_ct_equal(actual_kcv.data(), entry.wal_key_kcv.data(), 32U) != 1) {
            return Status::Error(
                UGARIT_ERR_KEY_MISMATCH,
                StatusDetail::KCV_MISMATCH,
                "KCV mismatch for key_id=" + std::to_string(entry.key_id));
        }
    }
    return Status::Ok();
}

Status LocalKeyStore::rotate_wal_key(
    const ugarit_uuid_t &db_uuid,
    std::uint64_t generation_id,
    KeyRingEntry *out_entry) {
    if (!out_entry || !loaded_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid rotate_wal_key state");
    }
    const std::uint32_t prev_max = max_stored_key_id_;
    const std::uint32_t next_id = prev_max + 1U;
    KeyRecord rec{};
    rec.published = false;
    if (ugarit_crypto_random_bytes(rec.master_key.data(), rec.master_key.size()) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEYSTORE_IO_OR_PERM, "RAND_bytes failed");
    }
    keys_[next_id] = rec;
    max_stored_key_id_ = next_id;

    Status st = persist();
    if (!st.ok()) {
        ugarit_crypto_cleanse(keys_[next_id].master_key.data(), 32);
        keys_.erase(next_id);
        max_stored_key_id_ = prev_max;
        ugarit_crypto_cleanse(rec.master_key.data(), 32);
        return st;
    }

    out_entry->key_id = next_id;
    st = compute_wal_key_kcv(rec.master_key, db_uuid, generation_id, next_id, &out_entry->wal_key_kcv);
    ugarit_crypto_cleanse(rec.master_key.data(), 32);
    return st;
}

Status LocalKeyStore::mark_key_published(std::uint32_t key_id) {
    if (!loaded_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "KeyStore not loaded");
    }
    auto it = keys_.find(key_id);
    if (it == keys_.end()) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEY_NOT_FOUND, "Unknown key_id");
    }
    if (!it->second.published) {
        it->second.published = true;
        Status st = persist();
        if (!st.ok()) {
            it->second.published = false;
            return st;
        }
    }
    return Status::Ok();
}

Status LocalKeyStore::recompute_ring_kcvs(
    const ugarit_uuid_t &db_uuid,
    std::uint64_t new_generation_id,
    const std::vector<std::uint32_t> &key_ids,
    std::vector<KeyRingEntry> *out_ring) const {
    if (!out_ring || !loaded_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid recompute_ring_kcvs state");
    }
    out_ring->clear();
    for (std::uint32_t kid : key_ids) {
        auto it = keys_.find(kid);
        if (it == keys_.end()) {
            return Status::Error(
                UGARIT_ERR_KEY_MISMATCH,
                StatusDetail::KEY_NOT_FOUND,
                "Missing key_id=" + std::to_string(kid) + " during KCV recompute");
        }
        KeyRingEntry entry{};
        entry.key_id = kid;
        Status st = compute_wal_key_kcv(it->second.master_key, db_uuid, new_generation_id, kid, &entry.wal_key_kcv);
        if (!st.ok()) {
            return st;
        }
        out_ring->push_back(entry);
    }
    return Status::Ok();
}

Status LocalKeyStore::prune_retired_keys(
    std::uint32_t active_key_id,
    const std::set<std::uint32_t> &in_use_key_ids) {
    if (!loaded_ || active_key_id == 0U || keys_.count(active_key_id) == 0) {
        return Status::Error(
            UGARIT_ERR_INVALID_ARG,
            StatusDetail::NONE,
            "prune_retired_keys requires a loaded KeyStore and valid active_key_id");
    }
    if (in_use_key_ids.count(active_key_id) == 0) {
        return Status::Error(
            UGARIT_ERR_INVALID_ARG,
            StatusDetail::NONE,
            "Refusing to prune active_key_id");
    }

    auto backup_keys = keys_;
    bool changed = false;
    for (auto it = keys_.begin(); it != keys_.end();) {
        if (it->first != active_key_id && in_use_key_ids.count(it->first) == 0) {
            ugarit_crypto_cleanse(it->second.master_key.data(), it->second.master_key.size());
            it = keys_.erase(it);
            changed = true;
        } else {
            ++it;
        }
    }
    if (!changed) {
        return Status::Ok();
    }
    Status st = persist();
    if (!st.ok()) {
        keys_ = std::move(backup_keys);
        return st;
    }
    for (auto &[_, rec] : backup_keys) {
        ugarit_crypto_cleanse(rec.master_key.data(), rec.master_key.size());
    }
    return Status::Ok();
}

Status LocalKeyStore::import_master_key(
    std::uint32_t key_id,
    const std::array<std::uint8_t, 32> &master_key,
    bool published) {
    if (!loaded_ || key_id == 0U) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid import_master_key state");
    }
    const auto prev_it = keys_.find(key_id);
    const bool existed = (prev_it != keys_.end());
    const KeyRecord prev_rec = existed ? prev_it->second : KeyRecord{};
    const std::uint32_t prev_max = max_stored_key_id_;

    keys_[key_id] = KeyRecord{master_key, published};
    max_stored_key_id_ = std::max(max_stored_key_id_, key_id);
    Status st = persist();
    if (!st.ok()) {
        if (existed) {
            keys_[key_id] = prev_rec;
        } else {
            ugarit_crypto_cleanse(keys_[key_id].master_key.data(), 32);
            keys_.erase(key_id);
        }
        max_stored_key_id_ = prev_max;
    }
    return st;
}

Status LocalKeyStore::get_master_key(
    std::uint32_t key_id,
    std::array<std::uint8_t, 32> *out_key) const {
    if (!out_key || !loaded_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid get_master_key state");
    }
    auto it = keys_.find(key_id);
    if (it == keys_.end()) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEY_NOT_FOUND, "Missing key_id");
    }
    *out_key = it->second.master_key;
    return Status::Ok();
}

Status LocalKeyStore::get_fake_salt_secret(std::array<std::uint8_t, 32> *out_secret) const {
    if (!out_secret || !loaded_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid get_fake_salt_secret state");
    }
    *out_secret = fake_salt_secret_;
    return Status::Ok();
}

std::vector<StoredKeyInfo> LocalKeyStore::list_keys() const {
    std::vector<StoredKeyInfo> out;
    out.reserve(keys_.size());
    for (const auto &[kid, rec] : keys_) {
        out.push_back(StoredKeyInfo{kid, rec.published});
    }
    return out;
}

} // namespace ugarit::framework

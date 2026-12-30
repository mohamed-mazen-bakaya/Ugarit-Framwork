#ifndef UGARIT_FRAMEWORK_KEYSTORE_HPP
#define UGARIT_FRAMEWORK_KEYSTORE_HPP

#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/status.hpp"

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework {

inline constexpr std::uint32_t UGARIT_KEY_PROVIDER_ABI_V1 = 1U;
inline constexpr std::uint32_t UGARIT_PBKDF2_MIN_ITERATIONS = 100000U;
inline constexpr std::uint32_t UGARIT_PBKDF2_DEFAULT_ITERATIONS = 600000U;
inline constexpr std::uint32_t UGARIT_PBKDF2_MAX_ITERATIONS = 10000000U;

struct KeyRingEntry {
    std::uint32_t key_id = 0;
    std::array<std::uint8_t, 32> wal_key_kcv{};
};

struct StoredKeyInfo {
    std::uint32_t key_id = 0;
    bool published = false;
};

enum class KeyStoreProtection {
    AUTO = 0,
    DPAPI_USER = 1,
    FILE_0600 = 2
};

struct AllowedPkcs11Module {
    std::string path;
    std::string expected_sha256_hex;
};

struct ParsedPkcs11Uri {
    std::string token;
    std::string object;
    std::string id_hex;
    std::string pin_value;
    std::string pin_source;
    std::string module_path;
};

class KeyProvider {
public:
    virtual ~KeyProvider() = default;

    [[nodiscard]] virtual std::uint32_t abi_version() const noexcept {
        return UGARIT_KEY_PROVIDER_ABI_V1;
    }

    [[nodiscard]] virtual std::string_view provider_name() const noexcept = 0;

    [[nodiscard]] virtual Status wrap_key(
        const std::string &kek_id,
        const std::vector<std::uint8_t> &plaintext,
        std::vector<std::uint8_t> *out_wrapped) = 0;

    [[nodiscard]] virtual Status unwrap_key(
        const std::string &kek_id,
        const std::vector<std::uint8_t> &wrapped,
        std::vector<std::uint8_t> *out_plaintext) = 0;
};

class KeyProviderRegistry {
public:
    [[nodiscard]] Status register_provider(
        std::string name,
        std::shared_ptr<KeyProvider> provider);

    [[nodiscard]] std::shared_ptr<KeyProvider> find(const std::string &name) const;

private:
    std::map<std::string, std::shared_ptr<KeyProvider>> providers_;
};

class PassphraseKeyProvider final : public KeyProvider {
public:
    explicit PassphraseKeyProvider(
        std::string passphrase,
        std::uint32_t iterations = UGARIT_PBKDF2_DEFAULT_ITERATIONS);

    ~PassphraseKeyProvider() override;

    [[nodiscard]] std::string_view provider_name() const noexcept override {
        return "passphrase-pbkdf2";
    }

    [[nodiscard]] Status wrap_key(
        const std::string &kek_id,
        const std::vector<std::uint8_t> &plaintext,
        std::vector<std::uint8_t> *out_wrapped) override;

    [[nodiscard]] Status unwrap_key(
        const std::string &kek_id,
        const std::vector<std::uint8_t> &wrapped,
        std::vector<std::uint8_t> *out_plaintext) override;

private:
    std::string passphrase_;
    std::uint32_t iterations_ = UGARIT_PBKDF2_DEFAULT_ITERATIONS;
};

class KekFileKeyProvider final : public KeyProvider {
public:
    explicit KekFileKeyProvider(std::string kek_file_path, std::string data_dir_path = {});

    [[nodiscard]] std::string_view provider_name() const noexcept override {
        return "kek-file";
    }

    [[nodiscard]] Status wrap_key(
        const std::string &kek_id,
        const std::vector<std::uint8_t> &plaintext,
        std::vector<std::uint8_t> *out_wrapped) override;

    [[nodiscard]] Status unwrap_key(
        const std::string &kek_id,
        const std::vector<std::uint8_t> &wrapped,
        std::vector<std::uint8_t> *out_plaintext) override;

    // A key for something else, which the same file always gives
    [[nodiscard]] Status derive(std::string_view purpose, std::array<std::uint8_t, 32> *out_key) const;

private:
    [[nodiscard]] Status load_kek_bytes(std::array<std::uint8_t, 32> *out_key) const;

    std::string kek_file_path_;
    std::string data_dir_path_;
};

class Pkcs11KeyProvider final : public KeyProvider {
public:
    Pkcs11KeyProvider(
        std::string pkcs11_uri,
        std::vector<AllowedPkcs11Module> allowlist,
        bool require_root_dir_owner = true);

    ~Pkcs11KeyProvider() override;

    [[nodiscard]] static Status parse_rfc7512_uri(
        std::string_view uri,
        ParsedPkcs11Uri *out_parsed);

    [[nodiscard]] std::string_view provider_name() const noexcept override {
        return "pkcs11-v3";
    }

    [[nodiscard]] Status wrap_key(
        const std::string &kek_id,
        const std::vector<std::uint8_t> &plaintext,
        std::vector<std::uint8_t> *out_wrapped) override;

    [[nodiscard]] Status unwrap_key(
        const std::string &kek_id,
        const std::vector<std::uint8_t> &wrapped,
        std::vector<std::uint8_t> *out_plaintext) override;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class LocalKeyStore {
public:
    LocalKeyStore(
        FileSystem *fs,
        std::string keystore_dir,
        KeyStoreProtection protection = KeyStoreProtection::AUTO);

    ~LocalKeyStore();

    // The file is encrypted with a key that only this provider can unwrap, such as one with a
    // PKCS#11 device. A file without this protection gets it with the next load. Set before that.
    void set_protector(std::shared_ptr<KeyProvider> protector, std::string kek_id);
    // Replaces the protection of a loaded key store. A null provider removes it.
    [[nodiscard]] Status protect_with(std::shared_ptr<KeyProvider> protector, std::string kek_id);

    [[nodiscard]] static Status derive_wal_gen_key(
        const std::array<std::uint8_t, 32> &master_key,
        const ugarit_uuid_t &db_uuid,
        std::uint64_t generation_id,
        std::array<std::uint8_t, 32> *out_gen_key);

    // A key for data. It stays the same after a restore, which changes the generation.
    [[nodiscard]] static Status derive_data_key(
        const std::array<std::uint8_t, 32> &master_key,
        const ugarit_uuid_t &db_uuid,
        std::string_view purpose,
        std::array<std::uint8_t, 32> *out_key);

    [[nodiscard]] static Status compute_wal_key_kcv(
        const std::array<std::uint8_t, 32> &master_key,
        const ugarit_uuid_t &db_uuid,
        std::uint64_t generation_id,
        std::uint32_t key_id,
        std::array<std::uint8_t, 32> *out_kcv);

    [[nodiscard]] Status init_fresh(
        const ugarit_uuid_t &db_uuid,
        std::uint64_t generation_id,
        KeyRingEntry *out_entry);

    [[nodiscard]] Status load();

    [[nodiscard]] bool is_loaded() const noexcept { return loaded_; }

    [[nodiscard]] Status verify_wal_key_ring(
        const ugarit_uuid_t &db_uuid,
        std::uint64_t generation_id,
        const std::vector<KeyRingEntry> &ring) const;

    [[nodiscard]] Status rotate_wal_key(
        const ugarit_uuid_t &db_uuid,
        std::uint64_t generation_id,
        KeyRingEntry *out_entry);

    [[nodiscard]] Status mark_key_published(std::uint32_t key_id);

    [[nodiscard]] Status recompute_ring_kcvs(
        const ugarit_uuid_t &db_uuid,
        std::uint64_t new_generation_id,
        const std::vector<std::uint32_t> &key_ids,
        std::vector<KeyRingEntry> *out_ring) const;

    [[nodiscard]] Status prune_retired_keys(
        std::uint32_t active_key_id,
        const std::set<std::uint32_t> &in_use_key_ids);

    [[nodiscard]] Status import_master_key(
        std::uint32_t key_id,
        const std::array<std::uint8_t, 32> &master_key,
        bool published = true);

    [[nodiscard]] Status get_master_key(
        std::uint32_t key_id,
        std::array<std::uint8_t, 32> *out_key) const;

    [[nodiscard]] Status get_fake_salt_secret(std::array<std::uint8_t, 32> *out_secret) const;

    [[nodiscard]] std::vector<StoredKeyInfo> list_keys() const;

private:
    struct KeyRecord {
        std::array<std::uint8_t, 32> master_key{};
        bool published = false;
    };

    [[nodiscard]] std::string keystore_file_path() const;
    [[nodiscard]] std::string keystore_tmp_path() const;
    [[nodiscard]] Status persist() const;
    [[nodiscard]] Status seal(const std::vector<std::uint8_t> &plain, std::vector<std::uint8_t> *out) const;
    [[nodiscard]] Status unseal(const std::vector<std::uint8_t> &sealed, std::vector<std::uint8_t> *out_plain, std::string *out_kek_id) const;

    FileSystem *fs_ = nullptr;
    std::string keystore_dir_;
    KeyStoreProtection protection_ = KeyStoreProtection::AUTO;
    std::shared_ptr<KeyProvider> protector_;
    std::string protector_kek_id_;
    std::array<std::uint8_t, 32> fake_salt_secret_{};
    std::map<std::uint32_t, KeyRecord> keys_;
    std::uint32_t max_stored_key_id_ = 0;
    bool loaded_ = false;
};

// What protects the key store of a database besides the operating system: a file with a key, or
// a key in a device with a PKCS#11 module.
struct KeystoreOptions {
    static constexpr const char *key_id = "keystore";
    std::string key_file;
    std::string pkcs11_uri;
    std::string pkcs11_module_sha256;

    [[nodiscard]] bool given() const { return !key_file.empty() || !pkcs11_uri.empty() || !pkcs11_module_sha256.empty(); }

    // Gives no provider when none of the options is set.
    [[nodiscard]] Status provider(const std::string &data_dir, std::shared_ptr<KeyProvider> &out) const {
        out.reset();
        if (!given()) return Status::Ok();
        if (!key_file.empty()) {
            if (!pkcs11_uri.empty() || !pkcs11_module_sha256.empty()) {
                return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "the key store needs either a key file or a PKCS#11 device, not both");
            }
            out = std::make_shared<KekFileKeyProvider>(key_file, data_dir);
            return Status::Ok();
        }
        ParsedPkcs11Uri parsed;
        const auto status = Pkcs11KeyProvider::parse_rfc7512_uri(pkcs11_uri, &parsed);
        if (!status.ok() || parsed.module_path.empty() || pkcs11_module_sha256.empty()) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                                 "a PKCS#11 device needs a URI with module-path, and the SHA-256 of the module" + (status.ok() ? std::string() : ": " + status.message));
        }
        out = std::make_shared<Pkcs11KeyProvider>(pkcs11_uri, std::vector<AllowedPkcs11Module>{{parsed.module_path, pkcs11_module_sha256}});
        return Status::Ok();
    }
};

} // namespace ugarit::framework

#endif // UGARIT_FRAMEWORK_KEYSTORE_HPP

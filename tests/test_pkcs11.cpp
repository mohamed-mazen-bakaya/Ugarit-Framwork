#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/keystore.hpp"

#include <algorithm>
#include <array>
#include <memory>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::string sha256_file_hex(const std::string &path) {
    ugarit_file_t *f = nullptr;
    if (ugarit_io_open(path.c_str(), UGARIT_OPEN_READ, &f) != UGARIT_OK) {
        return {};
    }
    std::uint64_t sz = 0;
    if (ugarit_io_fsize(f, &sz) != UGARIT_OK) {
        (void)ugarit_io_close(f);
        return {};
    }
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(sz));
    std::size_t got = 0;
    (void)ugarit_io_pread(f, 0, buf.data(), buf.size(), &got);
    (void)ugarit_io_close(f);

    std::array<std::uint8_t, 32> digest{};
    if (ugarit_crypto_sha256(buf.data(), got, digest.data()) != UGARIT_OK) {
        return {};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(64);
    for (std::uint8_t b : digest) {
        hex.push_back(kHex[(b >> 4U) & 0x0FU]);
        hex.push_back(kHex[b & 0x0FU]);
    }
    return hex;
}

} // namespace

int main(int argc, char **argv) {
    using namespace ugarit::framework;

    if (argc < 2) {
        std::cerr << "Missing mock PKCS#11 module path\n";
        return 2;
    }
    const std::string mod_path = argv[1];
    const std::string mod_sha = sha256_file_hex(mod_path);
    if (mod_sha.size() != 64) {
        std::cerr << "Failed hashing mock module\n";
        return 1;
    }

    // 1. RFC 7512 URI parsing (token, object, id, pin-source, module-path)
    ParsedPkcs11Uri parsed{};
    const std::string uri =
        "pkcs11:token=ugarit-hsm;object=ugarit-kek;id=%01%02?pin-value=123456&module-path=" + mod_path;
    if (!Pkcs11KeyProvider::parse_rfc7512_uri(uri, &parsed).ok() ||
        parsed.token != "ugarit-hsm" ||
        parsed.object != "ugarit-kek" ||
        parsed.id_hex != "\x01\x02" ||
        parsed.pin_value != "123456" ||
        parsed.module_path != mod_path) {
        std::cerr << "RFC 7512 URI parse mismatch\n";
        return 1;
    }

    const std::string hex_id_uri =
        "pkcs11:token=ugarit-hsm;object=ugarit-kek;id=0102?pin-value=123456&module-path=" + mod_path;
    const std::vector<std::uint8_t> wal_key(32, 0x5C);
    std::vector<std::uint8_t> wrapped;
    std::vector<std::uint8_t> unwrapped;

    // 2. Non-allowlisted module rejected
    {
        Pkcs11KeyProvider unallowed(hex_id_uri, {}, false);
        const Status st = unallowed.wrap_key("hsm-1", wal_key, &wrapped);
        if (st.code != UGARIT_ERR_PERMISSION_DENIED || st.detail != StatusDetail::KEK_UNAVAILABLE) {
            std::cerr << "Unlisted module was not rejected: " << st.format() << '\n';
            return 1;
        }
    }

    // 3. Wrong SHA-256 rejected before LoadLibrary/dlopen
    {
        Pkcs11KeyProvider bad_hash(hex_id_uri, {{mod_path, std::string(64, '0')}}, false);
        const Status st = bad_hash.wrap_key("hsm-1", wal_key, &wrapped);
        if (st.code != UGARIT_ERR_KEY_MISMATCH || st.detail != StatusDetail::KCV_MISMATCH) {
            std::cerr << "SHA-256 mismatch was not rejected: " << st.format() << '\n';
            return 1;
        }
    }

    // 4. Verified module + token/object/id match + kek_id binding
    {
        Pkcs11KeyProvider ok_prov(hex_id_uri, {{mod_path, mod_sha}}, false);
        if (!ok_prov.wrap_key("hsm-1", wal_key, &wrapped).ok() ||
            !ok_prov.unwrap_key("hsm-1", wrapped, &unwrapped).ok() ||
            unwrapped != wal_key) {
            std::cerr << "PKCS#11 direct CK_FUNCTION_LIST wrap/unwrap failed\n";
            return 1;
        }
        // Different kek_id must fail KCV_MISMATCH
        if (ok_prov.unwrap_key("wrong-kek-id", wrapped, &unwrapped).detail != StatusDetail::KCV_MISMATCH) {
            std::cerr << "kek_id binding mismatch was not rejected\n";
            return 1;
        }
        // Another one with the same module, which goes on when the first one ends
        auto second = std::make_unique<Pkcs11KeyProvider>(hex_id_uri, std::vector<AllowedPkcs11Module>{{mod_path, mod_sha}}, false);
        if (!second->unwrap_key("hsm-1", wrapped, &unwrapped).ok() || unwrapped != wal_key) {
            std::cerr << "A second provider with the same module failed\n";
            return 1;
        }
        second.reset();
        if (!ok_prov.unwrap_key("hsm-1", wrapped, &unwrapped).ok() || unwrapped != wal_key) {
            std::cerr << "The end of one provider ended the other one\n";
            return 1;
        }
    }

    // The key of the device protects the key store of a database.
    {
        const std::filesystem::path dir = std::filesystem::temp_directory_path() / "ugarit_c3_p11_keystore";
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        HostFileSystem fs;
        const auto bytes = [&] {
            std::unique_ptr<FileHandle> file;
            std::uint64_t size = 0;
            std::vector<std::uint8_t> out;
            if (!fs.open((dir / "keystore.dat").string(), OpenOptions{.read = true}, &file).ok() || !file->file_size(&size).ok()) return out;
            out.resize(size);
            std::size_t got = 0;
            if (!file->pread(0, out.data(), out.size(), &got).ok()) out.clear();
            return out;
        };
        const auto write = [&](const std::vector<std::uint8_t> &data) {
            std::unique_ptr<FileHandle> file;
            return fs.open((dir / "keystore.dat").string(), OpenOptions{.read = true, .write = true, .truncate = true}, &file).ok() &&
                   file->pwrite(0, data.data(), data.size()).ok() && file->fsync().ok();
        };
        const auto device = std::make_shared<Pkcs11KeyProvider>(hex_id_uri, std::vector<AllowedPkcs11Module>{{mod_path, mod_sha}}, false);
        ugarit_uuid_t uuid{};
        KeyRingEntry entry{};
        std::array<std::uint8_t, 32> master{}, found{};
        const auto check = [](bool good, const char *what) {
            if (!good) std::cerr << "Key store with a device: " << what << '\n';
            return good;
        };
        const auto has = [&](const std::vector<std::uint8_t> &file) { return std::search(file.begin(), file.end(), master.begin(), master.end()) != file.end(); };
        LocalKeyStore plain(&fs, dir.string(), KeyStoreProtection::FILE_0600);
        if (!check(plain.init_fresh(uuid, 1, &entry).ok() && plain.get_master_key(1, &master).ok() && has(bytes()), "a plain one")) return 1;
        // A file from before gets the protection with the next load.
        LocalKeyStore with(&fs, dir.string(), KeyStoreProtection::FILE_0600);
        with.set_protector(device, "hsm-1");
        if (!check(with.load().ok() && with.get_master_key(1, &found).ok() && found == master, "load")) return 1;
        const auto sealed = bytes();
        if (!check(!sealed.empty() && !has(sealed), "the key is in the file")) return 1;
        if (!check(with.rotate_wal_key(uuid, 1, &entry).ok() && entry.key_id == 2U && with.load().ok() && with.list_keys().size() == 2U, "a second key")) return 1;
        LocalKeyStore without(&fs, dir.string(), KeyStoreProtection::FILE_0600);
        if (!check(without.load().detail == StatusDetail::KEK_UNAVAILABLE, "opens without the device")) return 1;
        LocalKeyStore wrong(&fs, dir.string(), KeyStoreProtection::FILE_0600);
        wrong.set_protector(std::make_shared<Pkcs11KeyProvider>("pkcs11:token=ugarit-hsm;object=ugarit-kek?pin-value=000000&module-path=" + mod_path,
                                                                std::vector<AllowedPkcs11Module>{{mod_path, mod_sha}}, false), "hsm-1");
        if (!check(!wrong.load().ok(), "opens with a wrong PIN")) return 1;
        for (std::size_t i = 0; i < sealed.size(); ++i) {
            auto changed = sealed;
            changed[i] ^= 1U;
            LocalKeyStore damaged(&fs, dir.string(), KeyStoreProtection::FILE_0600);
            damaged.set_protector(device, "hsm-1");
            if (!check(write(changed) && !damaged.load().ok(), "a changed byte is not noticed")) return 1;
        }
        if (!check(write(sealed) && with.load().ok() && with.protect_with(nullptr, "").ok() && without.load().ok() && has(bytes()), "without the device again")) return 1;
        std::filesystem::remove_all(dir, ec);
    }

    // 5. Wrong token label rejected
    {
        const std::string wrong_tok_uri =
            "pkcs11:token=other-token;object=ugarit-kek?pin-value=123456&module-path=" + mod_path;
        Pkcs11KeyProvider wrong_tok(wrong_tok_uri, {{mod_path, mod_sha}}, false);
        if (wrong_tok.wrap_key("hsm-1", wal_key, &wrapped).detail != StatusDetail::KEK_UNAVAILABLE) {
            std::cerr << "Wrong token was not rejected\n";
            return 1;
        }
    }

    // 6. Ambiguous object (>1 matching keys without id=) rejected
    {
        const std::string dup_uri =
            "pkcs11:token=ugarit-hsm;object=dup-kek?pin-value=123456&module-path=" + mod_path;
        Pkcs11KeyProvider dup_prov(dup_uri, {{mod_path, mod_sha}}, false);
        if (dup_prov.wrap_key("hsm-1", wal_key, &wrapped).detail != StatusDetail::KEK_UNAVAILABLE) {
            std::cerr << "Ambiguous PKCS#11 object selector was not rejected\n";
            return 1;
        }
    }

    // 7. pin-source=file:<path> support
    {
        const std::filesystem::path pin_dir = std::filesystem::temp_directory_path() / "ugarit_c3_p11_pin";
        std::error_code ec;
        std::filesystem::create_directories(pin_dir, ec);
        const std::string pin_file = (pin_dir / "pin.txt").string();
        ugarit_file_t *pf = nullptr;
        if (ugarit_io_open(pin_file.c_str(), UGARIT_OPEN_READ | UGARIT_OPEN_WRITE | UGARIT_OPEN_CREATE | UGARIT_OPEN_TRUNC, &pf) != UGARIT_OK) {
            return 1;
        }
        (void)ugarit_io_pwrite(pf, 0, "123456\n", 7, nullptr);
        (void)ugarit_io_close(pf);

        const std::string pin_src_uri =
            "pkcs11:token=ugarit-hsm;object=ugarit-kek;id=0102?pin-source=file:" + pin_file + "&module-path=" + mod_path;
        Pkcs11KeyProvider pin_src_prov(pin_src_uri, {{mod_path, mod_sha}}, false);
        if (!pin_src_prov.wrap_key("hsm-pin-src", wal_key, &wrapped).ok() ||
            !pin_src_prov.unwrap_key("hsm-pin-src", wrapped, &unwrapped).ok() ||
            unwrapped != wal_key) {
            std::cerr << "pin-source wrap/unwrap failed\n";
            return 1;
        }
        std::filesystem::remove_all(pin_dir, ec);
    }

    // 8. Wrong PIN fails closed with KEK_UNAVAILABLE
    {
        const std::string bad_pin_uri =
            "pkcs11:token=ugarit-hsm;object=ugarit-kek?pin-value=000000&module-path=" + mod_path;
        Pkcs11KeyProvider bad_pin(bad_pin_uri, {{mod_path, mod_sha}}, false);
        const Status st = bad_pin.wrap_key("hsm-1", wal_key, &wrapped);
        if (st.code != UGARIT_ERR_KEY_MISMATCH || st.detail != StatusDetail::KEK_UNAVAILABLE) {
            std::cerr << "Wrong PIN was not rejected with KEK_UNAVAILABLE: " << st.format() << '\n';
            return 1;
        }
    }

    return 0;
}

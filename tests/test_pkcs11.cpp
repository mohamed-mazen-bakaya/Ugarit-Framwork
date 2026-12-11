#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/keystore.hpp"

#include <array>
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

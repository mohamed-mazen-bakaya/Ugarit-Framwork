#include "ugarit/framework/crypto_openssl.h"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <array>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::vector<std::uint8_t> hex_to_bytes(const char *hex) {
    const std::size_t len = std::strlen(hex);
    std::vector<std::uint8_t> out(len / 2);
    auto nib = [](char c) -> std::uint8_t {
        if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(c - 'a' + 10);
        return static_cast<std::uint8_t>(c - 'A' + 10);
    };
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::uint8_t>((nib(hex[2 * i]) << 4U) | nib(hex[2 * i + 1]));
    }
    return out;
}

bool add_ext(X509 *cert, X509 *issuer, int nid, const char *value) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
    X509_EXTENSION *ex = X509V3_EXT_conf_nid(nullptr, &ctx, nid, const_cast<char *>(value));
    if (!ex) return false;
    int ok = X509_add_ext(cert, ex, -1);
    X509_EXTENSION_free(ex);
    return ok == 1;
}

bool generate_signed_cert(
    const char *cn,
    const char *san,
    const char *eku,
    bool is_ca,
    long serial_num,
    X509 *ca_cert,
    EVP_PKEY *ca_key,
    const std::string &cert_path,
    const std::string &key_path,
    X509 **out_cert = nullptr,
    EVP_PKEY **out_key = nullptr) {
    EVP_PKEY *pkey = EVP_RSA_gen(2048);
    if (!pkey) return false;
    X509 *cert = X509_new();
    if (!cert) {
        EVP_PKEY_free(pkey);
        return false;
    }

    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), serial_num);
    X509_gmtime_adj(X509_getm_notBefore(cert), -60);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600 * 24);
    X509_set_pubkey(cert, pkey);

    X509_NAME *name = X509_NAME_new();
    if (!name) {
        X509_free(cert);
        EVP_PKEY_free(pkey);
        return false;
    }
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>(cn), -1, -1, 0);
    X509_set_subject_name(cert, name);
    X509_set_issuer_name(cert, ca_cert ? X509_get_subject_name(ca_cert) : name);
    X509_NAME_free(name);

    X509 *issuer = ca_cert ? ca_cert : cert;
    if (is_ca) {
        if (!add_ext(cert, issuer, NID_basic_constraints, "critical,CA:TRUE") ||
            !add_ext(cert, issuer, NID_key_usage, "critical,keyCertSign,cRLSign")) {
            X509_free(cert);
            EVP_PKEY_free(pkey);
            return false;
        }
    } else {
        if (!add_ext(cert, issuer, NID_basic_constraints, "critical,CA:FALSE") ||
            !add_ext(cert, issuer, NID_key_usage, "critical,digitalSignature,keyEncipherment") ||
            !add_ext(cert, issuer, NID_ext_key_usage, eku)) {
            X509_free(cert);
            EVP_PKEY_free(pkey);
            return false;
        }
        if (san && !add_ext(cert, issuer, NID_subject_alt_name, san)) {
            X509_free(cert);
            EVP_PKEY_free(pkey);
            return false;
        }
    }

    EVP_PKEY *signer = ca_key ? ca_key : pkey;
    if (X509_sign(cert, signer, EVP_sha256()) <= 0) {
        X509_free(cert);
        EVP_PKEY_free(pkey);
        return false;
    }

    BIO *fc = BIO_new_file(cert_path.c_str(), "wb");
    BIO *fk = BIO_new_file(key_path.c_str(), "wb");
    if (!fc || !fk) {
        if (fc) BIO_free(fc);
        if (fk) BIO_free(fk);
        X509_free(cert);
        EVP_PKEY_free(pkey);
        return false;
    }
    const int wc = PEM_write_bio_X509(fc, cert);
    const int wk = PEM_write_bio_PrivateKey(fk, pkey, nullptr, nullptr, 0, nullptr, nullptr);
    BIO_free(fc);
    BIO_free(fk);
    if (wc != 1 || wk != 1) {
        X509_free(cert);
        EVP_PKEY_free(pkey);
        return false;
    }

    if (out_cert) *out_cert = cert;
    else X509_free(cert);
    if (out_key) *out_key = pkey;
    else EVP_PKEY_free(pkey);
    return true;
}

} // namespace

int main() {
    // 1. NIST SHA-256 KATs ("", "abc", multi-block FIPS 180-4)
    {
        struct ShaCase {
            const char *msg;
            const char *hex;
        };
        const ShaCase cases[] = {
            {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
            {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
            {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
        };
        for (const auto &c : cases) {
            std::array<std::uint8_t, 32> out{};
            const auto exp = hex_to_bytes(c.hex);
            if (ugarit_crypto_sha256(reinterpret_cast<const std::uint8_t *>(c.msg), std::strlen(c.msg), out.data()) != UGARIT_OK ||
                std::memcmp(out.data(), exp.data(), 32) != 0) {
                std::cerr << "SHA-256 KAT failed for len=" << std::strlen(c.msg) << '\n';
                return 1;
            }
        }
    }

    // 2. RFC 4231 HMAC-SHA-256 Test Cases 2, 6, 7 (incl. >64B block-size keys)
    {
        std::array<std::uint8_t, 32> out{};
        const char key2[] = "Jefe";
        const char msg2[] = "what do ya want for nothing?";
        const auto exp2 = hex_to_bytes("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        if (ugarit_crypto_hmac_sha256(
                reinterpret_cast<const std::uint8_t *>(key2), 4,
                reinterpret_cast<const std::uint8_t *>(msg2), std::strlen(msg2), out.data()) != UGARIT_OK ||
            std::memcmp(out.data(), exp2.data(), 32) != 0) {
            std::cerr << "HMAC-SHA-256 RFC 4231 Case 2 failed\n";
            return 1;
        }

        const std::vector<std::uint8_t> long_key(131, 0xAA);
        const char msg6[] = "Test Using Larger Than Block-Size Key - Hash Key First";
        const auto exp6 = hex_to_bytes("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
        if (ugarit_crypto_hmac_sha256(long_key.data(), long_key.size(), reinterpret_cast<const std::uint8_t *>(msg6), std::strlen(msg6), out.data()) != UGARIT_OK ||
            std::memcmp(out.data(), exp6.data(), 32) != 0) {
            std::cerr << "HMAC-SHA-256 RFC 4231 Case 6 failed\n";
            return 1;
        }

        const char msg7[] = "This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
        const auto exp7 = hex_to_bytes("9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");
        if (ugarit_crypto_hmac_sha256(long_key.data(), long_key.size(), reinterpret_cast<const std::uint8_t *>(msg7), std::strlen(msg7), out.data()) != UGARIT_OK ||
            std::memcmp(out.data(), exp7.data(), 32) != 0) {
            std::cerr << "HMAC-SHA-256 RFC 4231 Case 7 failed\n";
            return 1;
        }
    }

    // 3. RFC 5869 HKDF-SHA-256 Test Cases 1-3
    {
        struct HkdfCase {
            const char *ikm;
            const char *salt;
            const char *info;
            const char *okm;
        };
        const HkdfCase cases[] = {
            {
                "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
                "000102030405060708090a0b0c",
                "f0f1f2f3f4f5f6f7f8f9",
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            },
            {
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
                "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
                "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
                "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
            },
            {
                "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
                "",
                "",
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
            },
        };
        for (int idx = 0; idx < 3; ++idx) {
            const auto ikm = hex_to_bytes(cases[idx].ikm);
            const auto salt = hex_to_bytes(cases[idx].salt);
            const auto info = hex_to_bytes(cases[idx].info);
            const auto exp = hex_to_bytes(cases[idx].okm);
            std::vector<std::uint8_t> out(exp.size());
            if (ugarit_crypto_hkdf_sha256(
                    ikm.data(),
                    ikm.size(),
                    salt.empty() ? nullptr : salt.data(),
                    salt.size(),
                    info.empty() ? nullptr : info.data(),
                    info.size(),
                    out.data(),
                    out.size()) != UGARIT_OK ||
                std::memcmp(out.data(), exp.data(), exp.size()) != 0) {
                std::cerr << "RFC 5869 HKDF Test Case " << (idx + 1) << " failed\n";
                return 1;
            }
        }
    }

    // 4. PBKDF2-HMAC-SHA-256 KATs (RFC 7914 Section 11 vectors)
    {
        const auto exp1 = hex_to_bytes("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783");
        std::array<std::uint8_t, 64> out1{};
        if (ugarit_crypto_pbkdf2_hmac_sha256(
                "passwd", 6, reinterpret_cast<const std::uint8_t *>("salt"), 4, 1U, out1.data(), out1.size()) != UGARIT_OK ||
            std::memcmp(out1.data(), exp1.data(), 64) != 0) {
            std::cerr << "PBKDF2-HMAC-SHA-256 RFC 7914 vector 1 failed\n";
            return 1;
        }

        const auto exp2 = hex_to_bytes("4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d");
        std::array<std::uint8_t, 64> out2{};
        if (ugarit_crypto_pbkdf2_hmac_sha256(
                "Password", 8, reinterpret_cast<const std::uint8_t *>("NaCl"), 4, 80000U, out2.data(), out2.size()) != UGARIT_OK ||
            std::memcmp(out2.data(), exp2.data(), 64) != 0) {
            std::cerr << "PBKDF2-HMAC-SHA-256 RFC 7914 vector 2 failed\n";
            return 1;
        }
    }

    // 5. Castagnoli CRC32C KAT + slicing-by-8 incremental parity across 0..257 bytes
    {
        const std::uint32_t crc = ugarit_crc32c(0U, reinterpret_cast<const std::uint8_t *>("123456789"), 9);
        if (crc != 0xE3069283U) {
            std::cerr << "CRC32C KAT failed: got 0x" << std::hex << crc << '\n';
            return 1;
        }
        std::vector<std::uint8_t> data(257);
        for (std::size_t i = 0; i < data.size(); ++i) {
            data[i] = static_cast<std::uint8_t>((i * 37U + 11U) & 0xFFU);
        }
        const std::uint32_t full = ugarit_crc32c(0U, data.data(), data.size());
        std::uint32_t split = ugarit_crc32c(0U, data.data(), 13);
        split = ugarit_crc32c(split, data.data() + 13, 64);
        split = ugarit_crc32c(split, data.data() + 77, data.size() - 77);
        if (full != split) {
            std::cerr << "Slicing-by-8 CRC32C incremental parity failed\n";
            return 1;
        }
    }

    // 6. AES-256-GCM NIST SP 800-38D KAT + tamper rejection + output cleanse
    {
        const std::array<std::uint8_t, 32> zero_key{};
        const std::array<std::uint8_t, 12> zero_iv{};
        const std::array<std::uint8_t, 16> zero_pt{};
        const auto exp_ct = hex_to_bytes("cea7403d4d606b6e074ec5d3baf39d18");
        const auto exp_tag = hex_to_bytes("d0d1c8a799996bf0265b98b5d48ab919");
        std::array<std::uint8_t, 16> kat_ct{};
        std::array<std::uint8_t, 16> kat_tag{};
        if (ugarit_crypto_aes256_gcm_encrypt(
                zero_key.data(), zero_iv.data(), nullptr, 0, zero_pt.data(), zero_pt.size(), kat_ct.data(), kat_tag.data()) != UGARIT_OK ||
            std::memcmp(kat_ct.data(), exp_ct.data(), 16) != 0 ||
            std::memcmp(kat_tag.data(), exp_tag.data(), 16) != 0) {
            std::cerr << "AES-256-GCM NIST SP 800-38D KAT failed\n";
            return 1;
        }

        std::array<std::uint8_t, 32> key{};
        std::array<std::uint8_t, 12> iv{};
        if (ugarit_crypto_random_bytes(key.data(), key.size()) != UGARIT_OK ||
            ugarit_crypto_random_bytes(iv.data(), iv.size()) != UGARIT_OK) {
            return 1;
        }
        const std::string pt = "ugarit-master-wal-key-envelope";
        std::vector<std::uint8_t> ct(pt.size());
        std::array<std::uint8_t, 16> tag{};
        if (ugarit_crypto_aes256_gcm_encrypt(
                key.data(),
                iv.data(),
                reinterpret_cast<const std::uint8_t *>("aad"),
                3,
                reinterpret_cast<const std::uint8_t *>(pt.data()),
                pt.size(),
                ct.data(),
                tag.data()) != UGARIT_OK) {
            return 1;
        }
        std::vector<std::uint8_t> dec(pt.size());
        if (ugarit_crypto_aes256_gcm_decrypt(
                key.data(),
                iv.data(),
                reinterpret_cast<const std::uint8_t *>("aad"),
                3,
                ct.data(),
                ct.size(),
                tag.data(),
                dec.data()) != UGARIT_OK ||
            ugarit_crypto_ct_equal(dec.data(), reinterpret_cast<const std::uint8_t *>(pt.data()), pt.size()) != 1) {
            return 1;
        }
        // A sealer gives for each of many pieces what a call of its own gives, also after an empty piece.
        {
            ugarit_crypto_sealer_t *sealer = ugarit_crypto_sealer_new(zero_key.data());
            bool good = sealer != nullptr && ugarit_crypto_sealer_new(nullptr) == nullptr;
            for (std::uint8_t number = 0; good && number < 40U; ++number) {
                std::array<std::uint8_t, 12> nonce{};
                nonce[11] = number;
                const std::vector<std::uint8_t> plain(static_cast<std::size_t>(number % 5U) * 13U, number);
                std::vector<std::uint8_t> sealed(plain.size());
                std::vector<std::uint8_t> back(plain.size());
                std::array<std::uint8_t, 16> mark{};
                good = ugarit_crypto_sealer_seal(sealer, nonce.data(), &number, 1U, plain.data(), plain.size(), sealed.data(), mark.data()) == UGARIT_OK &&
                       ugarit_crypto_aes256_gcm_decrypt(zero_key.data(), nonce.data(), &number, 1U, sealed.data(), sealed.size(), mark.data(), back.data()) == UGARIT_OK &&
                       back == plain;
            }
            good = good && ugarit_crypto_sealer_seal(sealer, zero_iv.data(), nullptr, 0U, zero_pt.data(), zero_pt.size(), kat_ct.data(), kat_tag.data()) == UGARIT_OK &&
                   std::memcmp(kat_ct.data(), exp_ct.data(), 16) == 0 && std::memcmp(kat_tag.data(), exp_tag.data(), 16) == 0;
            ugarit_crypto_sealer_free(sealer);
            if (!good) {
                std::cerr << "The sealer does not give what single calls give\n";
                return 1;
            }
        }
        tag[0] ^= 0x01U;
        if (ugarit_crypto_aes256_gcm_decrypt(
                key.data(),
                iv.data(),
                reinterpret_cast<const std::uint8_t *>("aad"),
                3,
                ct.data(),
                ct.size(),
                tag.data(),
                dec.data()) != UGARIT_ERR_CORRUPTION) {
            std::cerr << "Tampered GCM tag was not rejected\n";
            return 1;
        }
        for (std::uint8_t b : dec) {
            if (b != 0U) {
                std::cerr << "Unauthenticated GCM output buffer was not cleansed on failure\n";
                return 1;
            }
        }
        ugarit_crypto_cleanse(key.data(), key.size());
    }

    // 7. TLS 1.3 loopback policy (SAN host/IP verification + required client mTLS)
    {
        const std::filesystem::path dir = std::filesystem::temp_directory_path() / "ugarit_c3_tls_test";
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);

        X509 *ca_cert = nullptr;
        EVP_PKEY *ca_key = nullptr;
        const std::string ca_pem = (dir / "ca.pem").string();
        const std::string ca_key_pem = (dir / "ca.key").string();
        const std::string srv_pem = (dir / "srv.pem").string();
        const std::string srv_key_pem = (dir / "srv.key").string();
        const std::string cli_pem = (dir / "cli.pem").string();
        const std::string cli_key_pem = (dir / "cli.key").string();

        if (!generate_signed_cert("UgaritTestCA", nullptr, nullptr, true, 1, nullptr, nullptr, ca_pem, ca_key_pem, &ca_cert, &ca_key) ||
            !generate_signed_cert("localhost", "DNS:localhost,IP:127.0.0.1", "serverAuth", false, 2, ca_cert, ca_key, srv_pem, srv_key_pem) ||
            !generate_signed_cert("ugarit-standby", "DNS:standby.local", "clientAuth", false, 3, ca_cert, ca_key, cli_pem, cli_key_pem)) {
            std::cerr << "Failed generating test X.509v3 certs\n";
            return 1;
        }
        X509_free(ca_cert);
        EVP_PKEY_free(ca_key);

        ugarit_tls_ctx_t *srv = nullptr;
        ugarit_tls_ctx_t *srv_mtls = nullptr;
        ugarit_tls_ctx_t *cli_no_cert = nullptr;
        ugarit_tls_ctx_t *cli_with_cert = nullptr;

        if (ugarit_tls_server_ctx_create(srv_pem.c_str(), srv_key_pem.c_str(), nullptr, UGARIT_TLS_CLIENT_AUTH_NONE, &srv) != UGARIT_OK ||
            ugarit_tls_server_ctx_create(srv_pem.c_str(), srv_key_pem.c_str(), ca_pem.c_str(), UGARIT_TLS_CLIENT_AUTH_REQUIRED, &srv_mtls) != UGARIT_OK ||
            ugarit_tls_client_ctx_create(ca_pem.c_str(), nullptr, nullptr, &cli_no_cert) != UGARIT_OK ||
            ugarit_tls_client_ctx_create(ca_pem.c_str(), cli_pem.c_str(), cli_key_pem.c_str(), &cli_with_cert) != UGARIT_OK) {
            std::cerr << "TLS context creation failed\n";
            return 1;
        }

        int proto = 0;
        if (ugarit_tls_verify_loopback_handshake(srv, cli_no_cert, "localhost", &proto) != UGARIT_OK ||
            proto != TLS1_3_VERSION) {
            std::cerr << "TLS 1.3 DNS SAN handshake failed\n";
            return 1;
        }
        if (ugarit_tls_verify_loopback_handshake(srv, cli_no_cert, "127.0.0.1", &proto) != UGARIT_OK ||
            proto != TLS1_3_VERSION) {
            std::cerr << "TLS 1.3 IP SAN handshake failed\n";
            return 1;
        }
        if (ugarit_tls_verify_loopback_handshake(srv, cli_no_cert, "wrong.example.com", &proto) != UGARIT_ERR_TLS) {
            std::cerr << "Wrong SAN hostname was not rejected\n";
            return 1;
        }
        if (ugarit_tls_verify_loopback_handshake(srv_mtls, cli_no_cert, "localhost", &proto) != UGARIT_ERR_TLS) {
            std::cerr << "Missing client cert was not rejected under required mTLS\n";
            return 1;
        }
        if (ugarit_tls_verify_loopback_handshake(srv_mtls, cli_with_cert, "localhost", &proto) != UGARIT_OK) {
            std::cerr << "Valid client cert failed required mTLS\n";
            return 1;
        }

        ugarit_tls_ctx_destroy(srv);
        ugarit_tls_ctx_destroy(srv_mtls);
        ugarit_tls_ctx_destroy(cli_no_cert);
        ugarit_tls_ctx_destroy(cli_with_cert);
        std::filesystem::remove_all(dir, ec);
    }

    return 0;
}

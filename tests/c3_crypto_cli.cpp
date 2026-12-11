#include "ugarit/framework/crypto_openssl.h"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

bool decode_hex(const std::string &hex, std::vector<std::uint8_t> *out) {
    if ((hex.size() % 2U) != 0U) return false;
    out->resize(hex.size() / 2U);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < out->size(); ++i) {
        int hi = nib(hex[2 * i]);
        int lo = nib(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        (*out)[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return true;
}

void print_hex(const std::uint8_t *data, std::size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    for (std::size_t i = 0; i < len; ++i) {
        std::cout << kHex[(data[i] >> 4U) & 0x0FU] << kHex[data[i] & 0x0FU];
    }
    std::cout << '\n';
}

} // namespace

int main(int argc, char **argv) {
    if (argc < 2) {
        return 2;
    }
    const std::string op = argv[1];
    if (op == "sha256" && argc == 3) {
        std::vector<std::uint8_t> msg;
        if (!decode_hex(argv[2], &msg)) return 2;
        std::array<std::uint8_t, 32> out{};
        if (ugarit_crypto_sha256(msg.empty() ? nullptr : msg.data(), msg.size(), out.data()) != UGARIT_OK) return 1;
        print_hex(out.data(), out.size());
        return 0;
    }
    if (op == "hmac" && argc == 4) {
        std::vector<std::uint8_t> key, msg;
        if (!decode_hex(argv[2], &key) || !decode_hex(argv[3], &msg)) return 2;
        std::array<std::uint8_t, 32> out{};
        if (ugarit_crypto_hmac_sha256(key.empty() ? nullptr : key.data(), key.size(), msg.empty() ? nullptr : msg.data(), msg.size(), out.data()) != UGARIT_OK) return 1;
        print_hex(out.data(), out.size());
        return 0;
    }
    if (op == "hkdf" && argc == 6) {
        std::vector<std::uint8_t> ikm, salt, info;
        if (!decode_hex(argv[2], &ikm) || !decode_hex(argv[3], &salt) || !decode_hex(argv[4], &info)) return 2;
        const std::size_t out_len = static_cast<std::size_t>(std::strtoull(argv[5], nullptr, 10));
        std::vector<std::uint8_t> out(out_len);
        if (ugarit_crypto_hkdf_sha256(
                ikm.empty() ? nullptr : ikm.data(), ikm.size(),
                salt.empty() ? nullptr : salt.data(), salt.size(),
                info.empty() ? nullptr : info.data(), info.size(),
                out.data(), out.size()) != UGARIT_OK) return 1;
        print_hex(out.data(), out.size());
        return 0;
    }
    if (op == "pbkdf2" && argc == 6) {
        std::vector<std::uint8_t> pw, salt;
        if (!decode_hex(argv[2], &pw) || !decode_hex(argv[3], &salt)) return 2;
        const std::uint32_t iters = static_cast<std::uint32_t>(std::strtoul(argv[4], nullptr, 10));
        const std::size_t out_len = static_cast<std::size_t>(std::strtoull(argv[5], nullptr, 10));
        std::vector<std::uint8_t> out(out_len);
        if (ugarit_crypto_pbkdf2_hmac_sha256(
                pw.empty() ? nullptr : reinterpret_cast<const char *>(pw.data()), pw.size(),
                salt.empty() ? nullptr : salt.data(), salt.size(),
                iters, out.data(), out.size()) != UGARIT_OK) return 1;
        print_hex(out.data(), out.size());
        return 0;
    }
    if (op == "crc32c" && argc == 4) {
        const std::uint32_t init_crc = static_cast<std::uint32_t>(std::strtoul(argv[2], nullptr, 16));
        std::vector<std::uint8_t> msg;
        if (!decode_hex(argv[3], &msg)) return 2;
        const std::uint32_t res = ugarit_crc32c(init_crc, msg.empty() ? nullptr : msg.data(), msg.size());
        std::cout << std::hex << res << '\n';
        return 0;
    }
    return 2;
}

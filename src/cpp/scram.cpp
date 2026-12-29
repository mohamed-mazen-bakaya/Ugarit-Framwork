#include "ugarit/framework/scram.hpp"

#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/text.hpp"

#include <algorithm>
#include <charconv>
#include <cstddef>

namespace ugarit::framework::scram {

namespace {

using Key = std::array<std::uint8_t, 32>;

const std::uint8_t *bytes_of(std::string_view text) { return reinterpret_cast<const std::uint8_t *>(text.data()); }

template <std::size_t N>
std::string base64(const std::array<std::uint8_t, N> &bytes) {
    return text::to_base64({reinterpret_cast<const char *>(bytes.data()), N});
}

template <std::size_t N>
bool from_base64(std::string_view digits, std::array<std::uint8_t, N> &out) {
    std::string bytes;
    if (!text::from_base64(digits, bytes) || bytes.size() != N) return false;
    std::transform(bytes.begin(), bytes.end(), out.begin(), [](char c) { return static_cast<std::uint8_t>(c); });
    return base64(out) == digits;
}

bool hmac(const Key &key, std::string_view text, Key &out) {
    return ugarit_crypto_hmac_sha256(key.data(), key.size(), bytes_of(text), text.size(), out.data()) == UGARIT_OK;
}

} // namespace

bool derive(std::string_view password, Verifier &out) {
    Key salted{}, client_key{};
    const bool ok = ugarit_crypto_pbkdf2_hmac_sha256(password.data(), password.size(), out.salt.data(), out.salt.size(),
                                                     out.iterations, salted.data(), salted.size()) == UGARIT_OK &&
                    hmac(salted, "Client Key", client_key) &&
                    ugarit_crypto_sha256(client_key.data(), client_key.size(), out.stored_key.data()) == UGARIT_OK &&
                    hmac(salted, "Server Key", out.server_key);
    ugarit_crypto_cleanse(salted.data(), salted.size());
    ugarit_crypto_cleanse(client_key.data(), client_key.size());
    return ok;
}

std::string to_text(const Verifier &verifier) {
    return std::string(verifier_prefix) + std::to_string(verifier.iterations) + ':' + base64(verifier.salt) + '$' +
           base64(verifier.stored_key) + ':' + base64(verifier.server_key);
}

bool from_text(std::string_view text, Verifier &out) {
    if (!text.starts_with(verifier_prefix)) return false;
    text.remove_prefix(verifier_prefix.size());
    const auto salt = text.find(':');
    const auto stored = text.find('$');
    if (salt == std::string_view::npos || stored == std::string_view::npos || stored < salt) return false;
    const auto server = text.find(':', stored);
    if (server == std::string_view::npos) return false;
    const auto number = text.substr(0, salt);
    const auto [end, failed] = std::from_chars(number.data(), number.data() + number.size(), out.iterations);
    return failed == std::errc{} && end == number.data() + number.size() && number.front() != '0' &&
           out.iterations >= UGARIT_SCRAM_MIN_ITERATIONS && out.iterations <= UGARIT_SCRAM_CLIENT_MAX_ITERATIONS &&
           from_base64(text.substr(salt + 1U, stored - salt - 1U), out.salt) &&
           from_base64(text.substr(stored + 1U, server - stored - 1U), out.stored_key) &&
           from_base64(text.substr(server + 1U), out.server_key);
}

bool PasswordClient::begin(std::string_view user, std::string &message) {
    std::array<std::uint8_t, 18> random{};
    if (ugarit_crypto_random_bytes(random.data(), random.size()) != UGARIT_OK) return false;
    nonce_ = base64(random);
    std::string name;
    for (const char c : user) name += c == '=' ? "=3D" : c == ',' ? "=2C" : std::string(1U, c);
    first_ = "n=" + name + ",r=" + nonce_;
    message = "n,," + first_;
    return true;
}

bool PasswordClient::answer(const std::string &password, const std::string &challenge, std::string &message) {
    std::string both, salt_text, count_text;
    for (std::string_view rest = challenge; !rest.empty();) {
        const auto part = rest.substr(0, rest.find(','));
        if (part.starts_with("r=")) both = part.substr(2U);
        else if (part.starts_with("s=")) salt_text = part.substr(2U);
        else if (part.starts_with("i=")) count_text = part.substr(2U);
        rest.remove_prefix(std::min(rest.size(), part.size() + 1U));
    }
    std::uint32_t count = 0;
    std::string salt;
    const auto read = std::from_chars(count_text.data(), count_text.data() + count_text.size(), count);
    if (nonce_.empty() || !both.starts_with(nonce_) || both.size() == nonce_.size() || salt_text.size() > 4096U ||
        !text::from_base64(salt_text, salt) || salt.empty() || read.ec != std::errc{} || count < 4096U || count > 10'000'000U) {
        return false;
    }
    Key salted{}, client{}, server_key{}, stored{}, signature{}, expected{};
    const auto last = "c=biws,r=" + both;
    const auto all = first_ + "," + challenge + "," + last;
    const bool ok = ugarit_crypto_pbkdf2_hmac_sha256(password.data(), password.size(), bytes_of(salt), salt.size(), count,
                                                     salted.data(), salted.size()) == UGARIT_OK &&
                    hmac(salted, "Client Key", client) && hmac(salted, "Server Key", server_key) &&
                    ugarit_crypto_sha256(client.data(), client.size(), stored.data()) == UGARIT_OK &&
                    hmac(stored, all, signature) && hmac(server_key, all, expected);
    if (ok) {
        for (std::size_t i = 0; i < client.size(); ++i) client[i] = static_cast<std::uint8_t>(client[i] ^ signature[i]);
        message = last + ",p=" + base64(client);
        expected_ = "v=" + base64(expected);
    }
    for (auto *key : {&salted, &client, &server_key, &stored}) ugarit_crypto_cleanse(key->data(), key->size());
    return ok;
}

bool PasswordClient::proves(std::string_view final) const { return !expected_.empty() && final.substr(0, final.find(',')) == expected_; }

} // namespace ugarit::framework::scram

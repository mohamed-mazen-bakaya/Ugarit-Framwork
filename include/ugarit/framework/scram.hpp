#ifndef UGARIT_FRAMEWORK_SCRAM_HPP
#define UGARIT_FRAMEWORK_SCRAM_HPP

// What a server keeps instead of a password, its text form, and the side of
// SCRAM-SHA-256 (RFC 5802 and 7677) that has a password and no channel binding.

#include "ugarit/framework/auth.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <string_view>

namespace ugarit::framework::scram {

inline constexpr std::string_view verifier_prefix = "SCRAM-SHA-256$";

struct Verifier {
    std::uint32_t iterations = UGARIT_SCRAM_DEFAULT_ITERATIONS;
    std::array<std::uint8_t, 16> salt{};
    std::array<std::uint8_t, 32> stored_key{};
    std::array<std::uint8_t, 32> server_key{};
};

// Fills in both keys from the password, the salt and the iterations.
[[nodiscard]] bool derive(std::string_view password, Verifier &out);

[[nodiscard]] std::string to_text(const Verifier &verifier);
// Accepts only the one text that to_text() makes.
[[nodiscard]] bool from_text(std::string_view text, Verifier &out);

// Logs in to servers of other makers. The server also has to show that it knows the password.
class PasswordClient {
public:
    // user: empty where the server knows it already
    [[nodiscard]] bool begin(std::string_view user, std::string &message);
    [[nodiscard]] bool answer(const std::string &password, const std::string &challenge, std::string &message);
    [[nodiscard]] bool proves(std::string_view final) const;

private:
    std::string nonce_, first_, expected_;
};

} // namespace ugarit::framework::scram

#endif // UGARIT_FRAMEWORK_SCRAM_HPP

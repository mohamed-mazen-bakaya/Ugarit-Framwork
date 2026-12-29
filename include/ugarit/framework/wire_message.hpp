#ifndef UGARIT_FRAMEWORK_WIRE_MESSAGE_HPP
#define UGARIT_FRAMEWORK_WIRE_MESSAGE_HPP

// The message UGARIT_WIRE_MSG_ERROR: a status code, more about it, and a text

#include "ugarit/framework/bytes.hpp"
#include "ugarit/framework/status.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework {

// message: what the other side may know
[[nodiscard]] inline std::vector<std::uint8_t> encode_error(const Status &status, std::string_view message) {
    std::vector<std::uint8_t> out;
    bytes::write_be(out, static_cast<std::uint32_t>(status.code), 4U);
    bytes::write_be(out, static_cast<std::uint32_t>(status.detail), 4U);
    bytes::write_be(out, message.size(), 4U);
    out.insert(out.end(), message.begin(), message.end());
    return out;
}

[[nodiscard]] bool decode_error(std::span<const std::uint8_t> payload, ugarit_status_t &code, std::uint32_t &detail, std::string &message);

} // namespace ugarit::framework

#endif // UGARIT_FRAMEWORK_WIRE_MESSAGE_HPP

#include "ugarit/framework/wire_message.hpp"

namespace ugarit::framework {

bool decode_error(std::span<const std::uint8_t> payload, ugarit_status_t &code, std::uint32_t &detail, std::string &message) {
    if (payload.size() < 8U) return false;
    std::size_t pos = 0;
    std::uint32_t c = 0;
    std::uint32_t d = 0;
    if (!bytes::read_be(payload, pos, c) || !bytes::read_be(payload, pos, d)) return false;
    if (c == static_cast<std::uint32_t>(UGARIT_OK) ||
        c > static_cast<std::uint32_t>(UGARIT_ERR_READ_ONLY)) {
        return false;
    }
    code = static_cast<ugarit_status_t>(c);
    detail = d;
    if (payload.size() == 8U) {
        message = "Server returned error";
        return true;
    }
    if (payload.size() < 12U) return false;
    std::uint32_t mlen = 0;
    if (!bytes::read_be(payload, pos, mlen)) return false;
    if (mlen > 4096U || pos + static_cast<std::size_t>(mlen) != payload.size()) return false;
    message.clear();
    message.reserve(mlen);
    for (std::size_t i = 0; i < mlen; ++i) {
        const unsigned char uch = payload[pos + i];
        message.push_back((uch < 0x20U || uch == 0x7FU) ? ' ' : static_cast<char>(uch));
    }
    if (message.empty()) message = "Server returned error";
    return true;
}

} // namespace ugarit::framework

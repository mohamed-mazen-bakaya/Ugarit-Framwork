#include "ugarit/framework/lz.hpp"

#include <algorithm>
#include <cstring>

namespace ugarit::framework {

namespace {

constexpr std::size_t kMinMatch = 4U;
constexpr std::size_t kMaxDistance = 65535U;
constexpr unsigned kHashBits = 13U;

std::uint32_t load32(const std::uint8_t *p) noexcept {
    std::uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

void put_count(std::vector<std::uint8_t> &out, std::size_t rest) {
    for (; rest >= 255U; rest -= 255U) out.push_back(255U);
    out.push_back(static_cast<std::uint8_t>(rest));
}

void put_sequence(std::vector<std::uint8_t> &out, std::span<const std::uint8_t> literals, std::size_t match, std::size_t distance) {
    const std::size_t extra = match == 0U ? 0U : match - kMinMatch;
    out.push_back(static_cast<std::uint8_t>((std::min<std::size_t>(literals.size(), 15U) << 4U) | std::min<std::size_t>(extra, 15U)));
    if (literals.size() >= 15U) put_count(out, literals.size() - 15U);
    out.insert(out.end(), literals.begin(), literals.end());
    if (match == 0U) return;
    out.push_back(static_cast<std::uint8_t>(distance & 0xFFU));
    out.push_back(static_cast<std::uint8_t>(distance >> 8U));
    if (extra >= 15U) put_count(out, extra - 15U);
}

} // namespace

std::vector<std::uint8_t> lz_compress(std::span<const std::uint8_t> raw) {
    std::vector<std::uint8_t> out;
    out.reserve(raw.size() / 2U + 16U);
    std::vector<std::uint32_t> last(std::size_t{1} << kHashBits, 0U); // Position + 1
    std::size_t literals = 0;
    std::size_t pos = 0;
    std::size_t misses = 0;
    while (pos + kMinMatch <= raw.size()) {
        const std::uint32_t word = load32(raw.data() + pos);
        auto &slot = last[(word * 2654435761U) >> (32U - kHashBits)];
        const std::size_t candidate = slot;
        slot = static_cast<std::uint32_t>(pos + 1U);
        if (candidate == 0U || pos + 1U - candidate > kMaxDistance || load32(raw.data() + candidate - 1U) != word) {
            pos += 1U + (misses++ >> 6U); // Data that cannot be packed is passed quickly.
            continue;
        }
        misses = 0;
        const std::size_t from = candidate - 1U;
        std::size_t length = kMinMatch;
        while (pos + length < raw.size() && raw[from + length] == raw[pos + length]) ++length;
        put_sequence(out, raw.subspan(literals, pos - literals), length, pos - from);
        pos += length;
        literals = pos;
    }
    put_sequence(out, raw.subspan(literals), 0U, 0U);
    return out;
}

bool lz_decompress(std::span<const std::uint8_t> packed, std::size_t raw_size, std::vector<std::uint8_t> *out_raw) {
    if (out_raw == nullptr) return false;
    out_raw->assign(raw_size, 0U);
    std::uint8_t *const out = out_raw->data();
    std::size_t in = 0;
    std::size_t done = 0;
    const auto count = [&](std::size_t &value) {
        if (value != 15U) return true;
        while (in < packed.size() && value <= raw_size) {
            const std::uint8_t more = packed[in++];
            value += more;
            if (more != 255U) return true;
        }
        return false;
    };
    while (in < packed.size()) {
        const std::uint8_t token = packed[in++];
        std::size_t literals = token >> 4U;
        if (!count(literals) || literals > packed.size() - in || literals > raw_size - done) return false;
        if (literals != 0U) std::memcpy(out + done, packed.data() + in, literals);
        in += literals;
        done += literals;
        if (in == packed.size()) return done == raw_size && (token & 15U) == 0U;
        if (packed.size() - in < 2U) return false;
        const std::size_t distance = static_cast<std::size_t>(packed[in]) | (static_cast<std::size_t>(packed[in + 1U]) << 8U);
        in += 2U;
        std::size_t length = token & 15U;
        if (!count(length)) return false;
        length += kMinMatch;
        if (distance == 0U || distance > done || length > raw_size - done) return false;
        if (distance >= length) {
            std::memcpy(out + done, out + done - distance, length);
            done += length;
        } else { // The match repeats what it writes.
            for (const std::size_t end = done + length; done < end; ++done) out[done] = out[done - distance];
        }
    }
    return false;
}

} // namespace ugarit::framework

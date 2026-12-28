#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

// The header of a block in the page file:
//   0 magic, 4 checksum of all that follows, 8 first page, 16 pages, 20 kind, 21 flags,
//   24 number of the key, 28 stored bytes, 32 bytes before compression, 40 nonce, 52 tag

namespace ugarit::framework::page_format {

inline constexpr std::array<std::uint8_t, 4> kBlockMagic = {'U', 'G', 'P', 'G'};
inline constexpr std::size_t kBlockHeader = 72U;
inline constexpr std::size_t kMaxValue = std::size_t{1} << 31U;
inline constexpr std::uint8_t kCompressed = 1U;
inline constexpr std::uint8_t kEncrypted = 2U;

template <typename T> void put_le(std::uint8_t *dst, T v) noexcept {
    for (std::size_t i = 0; i < sizeof(T); ++i) dst[i] = static_cast<std::uint8_t>(static_cast<std::uint64_t>(v) >> (8U * i));
}

template <typename T> T get_le(const std::uint8_t *src) noexcept {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < sizeof(T); ++i) v |= static_cast<std::uint64_t>(src[i]) << (8U * i);
    return static_cast<T>(v);
}

} // namespace ugarit::framework::page_format

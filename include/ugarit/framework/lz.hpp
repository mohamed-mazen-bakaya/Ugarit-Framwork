#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace ugarit::framework {

// A fast general compression for blocks up to 4 GiB. Every sequence is a token
// (4 bits literal count, 4 bits match length - 4), the literals and a distance of
// 2 bytes. A count of 15 goes on in the next bytes. The last sequence has no match.
// The same content gives the same bytes in every version, because compressed backups depend on it.
[[nodiscard]] std::vector<std::uint8_t> lz_compress(std::span<const std::uint8_t> raw);

// False if the data is damaged. Never writes past raw_size bytes.
[[nodiscard]] bool lz_decompress(std::span<const std::uint8_t> packed, std::size_t raw_size, std::vector<std::uint8_t> *out_raw);

} // namespace ugarit::framework

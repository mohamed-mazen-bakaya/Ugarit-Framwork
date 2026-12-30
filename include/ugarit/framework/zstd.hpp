#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace ugarit::framework {

// Zstandard. The library is in third_party/zstd and is part of the framework.

[[nodiscard]] std::string zstd_version();

// Empty if there is not enough memory.
[[nodiscard]] std::vector<std::uint8_t> zstd_compress(std::span<const std::uint8_t> raw, int level = 3);

// One or more frames. False if the data is damaged or has more than limit bytes.
[[nodiscard]] bool zstd_decompress(std::span<const std::uint8_t> packed, std::size_t limit, std::vector<std::uint8_t> *out_raw);

} // namespace ugarit::framework

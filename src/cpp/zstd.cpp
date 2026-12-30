#include "ugarit/framework/zstd.hpp"

#include <algorithm>
#include <memory>

#include "zstd.h"

namespace ugarit::framework {

std::string zstd_version() { return ZSTD_versionString(); }

std::vector<std::uint8_t> zstd_compress(std::span<const std::uint8_t> raw, int level) {
    std::vector<std::uint8_t> out(ZSTD_compressBound(raw.size()));
    const std::size_t size = ZSTD_compress(out.data(), out.size(), raw.data(), raw.size(), level);
    out.resize(ZSTD_isError(size) != 0U ? 0U : size);
    return out;
}

bool zstd_decompress(std::span<const std::uint8_t> packed, std::size_t limit, std::vector<std::uint8_t> *out_raw) {
    out_raw->clear();
    if (packed.empty()) return false;
    // Not every frame says how long its content is, and what it says can be wrong. So the output grows with what is there.
    const std::unique_ptr<ZSTD_DCtx, decltype(&ZSTD_freeDCtx)> context(ZSTD_createDCtx(), &ZSTD_freeDCtx);
    if (!context) return false;
    ZSTD_inBuffer in{packed.data(), packed.size(), 0U};
    std::size_t filled = 0;
    std::size_t left = 1U; // 0 at the end of a frame
    while (true) {
        if (filled == out_raw->size() && filled < limit) {
            out_raw->resize(std::min(limit, std::max({filled * 2U, packed.size() * 4U, std::size_t{4096}})));
        }
        ZSTD_outBuffer out{out_raw->data(), out_raw->size(), filled};
        const std::size_t before = in.pos;
        left = ZSTD_decompressStream(context.get(), &out, &in);
        if (ZSTD_isError(left) != 0U) return false;
        const bool moved = in.pos != before || out.pos != filled;
        filled = out.pos;
        if (left == 0U && in.pos == in.size) break;
        if (!moved && (filled < out_raw->size() || filled == limit)) return false; // The end is missing, or it is too long.
    }
    out_raw->resize(filled);
    return true;
}

} // namespace ugarit::framework

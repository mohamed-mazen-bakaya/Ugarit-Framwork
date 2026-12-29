#ifndef UGARIT_FRAMEWORK_BYTES_HPP
#define UGARIT_FRAMEWORK_BYTES_HPP

// Numbers and texts as bytes, in files and in messages between servers. Numbers have
// the low byte first, and a text has its size before it.

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework::bytes {

using Bytes = std::vector<std::uint8_t>;

inline void write_u32(Bytes &b, std::uint32_t v) {
    for (unsigned s = 0; s < 32; s += 8) b.push_back(static_cast<std::uint8_t>(v >> s));
}

inline void write_u64(Bytes &b, std::uint64_t v) {
    for (unsigned s = 0; s < 64; s += 8) b.push_back(static_cast<std::uint8_t>(v >> s));
}

inline void write_str(Bytes &b, std::string_view s) {
    write_u32(b, static_cast<std::uint32_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
}

inline bool read_u32(const Bytes &b, std::size_t &pos, std::uint32_t &v) {
    if (b.size() - pos < 4U) return false;
    v = 0;
    for (unsigned s = 0; s < 32; s += 8) v |= static_cast<std::uint32_t>(b[pos++]) << s;
    return true;
}

inline bool read_u64(const Bytes &b, std::size_t &pos, std::uint64_t &v) {
    if (b.size() - pos < 8U) return false;
    v = 0;
    for (unsigned s = 0; s < 64; s += 8) v |= static_cast<std::uint64_t>(b[pos++]) << s;
    return true;
}

inline bool read_str(const Bytes &b, std::size_t &pos, std::string &s) {
    std::uint32_t len = 0;
    if (!read_u32(b, pos, len) || len > b.size() - pos) return false;
    s.assign(reinterpret_cast<const char *>(b.data() + pos), len);
    pos += len;
    return true;
}

// In messages with clients, numbers have the high byte first.
inline void write_be(Bytes &b, std::uint64_t v, unsigned width) {
    while (width != 0U) b.push_back(static_cast<std::uint8_t>(v >> (8U * --width)));
}

inline bool read_be(std::span<const std::uint8_t> b, std::size_t &pos, std::uint64_t &v) {
    if (b.size() - pos < 8U) return false;
    v = 0;
    for (unsigned i = 0; i < 8U; ++i) v = (v << 8U) | b[pos++];
    return true;
}

inline bool read_be(std::span<const std::uint8_t> b, std::size_t &pos, std::uint32_t &v) {
    if (b.size() - pos < 4U) return false;
    v = 0;
    for (unsigned i = 0; i < 4U; ++i) v = (v << 8U) | b[pos++];
    return true;
}

// Sizes of texts have 8 bytes here.
struct Writer {
    std::string out;

    Writer &number(std::uint64_t v) {
        for (unsigned i = 0; i < 8U; ++i) out.push_back(static_cast<char>((v >> (8U * i)) & 0xFFU));
        return *this;
    }
    Writer &yes(bool v) {
        out.push_back(v ? '\1' : '\0');
        return *this;
    }
    Writer &text(std::string_view v) {
        number(v.size());
        out.append(v);
        return *this;
    }
    Writer &texts(const std::vector<std::string> &all) {
        number(all.size());
        for (const auto &one : all) text(one);
        return *this;
    }
    Writer &bytes(const std::vector<std::uint8_t> &v) { return text({reinterpret_cast<const char *>(v.data()), v.size()}); }
};

// Stays not good after the first thing that is missing.
struct Reader {
    std::string_view in;
    bool good = true;

    std::uint64_t number() {
        if (!has(8U)) return 0U;
        std::uint64_t v = 0;
        for (unsigned i = 0; i < 8U; ++i) v |= static_cast<std::uint64_t>(static_cast<unsigned char>(in[i])) << (8U * i);
        in.remove_prefix(8U);
        return v;
    }
    bool yes() {
        if (!has(1U)) return false;
        const bool v = in.front() != '\0';
        in.remove_prefix(1U);
        return v;
    }
    std::string_view view() {
        const auto size = number();
        if (!has(size)) return {};
        const auto v = in.substr(0, static_cast<std::size_t>(size));
        in.remove_prefix(v.size());
        return v;
    }
    std::string text() { return std::string(view()); }
    std::vector<std::string> texts() {
        std::vector<std::string> out;
        for (auto count = number(); count > 0U && good; --count) out.push_back(text());
        return out;
    }
    bool has(std::uint64_t count) {
        good = good && in.size() >= count;
        return good;
    }
    [[nodiscard]] bool ended() const { return good && in.empty(); }
};

} // namespace ugarit::framework::bytes

#endif // UGARIT_FRAMEWORK_BYTES_HPP

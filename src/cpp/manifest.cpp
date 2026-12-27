#include "ugarit/framework/manifest.hpp"
#include "ugarit/framework/crypto_openssl.h"

#include <cctype>
#include <cstring>
#include <iomanip>
#include <memory>
#include <sstream>

namespace ugarit::framework {

namespace {

std::string to_lower_hex(const std::uint8_t *data, std::size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2U);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4U) & 0x0FU]);
        out.push_back(kHex[data[i] & 0x0FU]);
    }
    return out;
}

bool decode_exact_hex(std::string_view hex, std::uint8_t *out, std::size_t expected_bytes) {
    if (hex.size() != expected_bytes * 2U) {
        return false;
    }
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < expected_bytes; ++i) {
        const int hi = nib(hex[2U * i]);
        const int lo = nib(hex[2U * i + 1U]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return true;
}

class JsonCursor {
public:
    explicit JsonCursor(std::string_view src) : src_(src) {}

    void skip_ws() noexcept {
        while (pos_ < src_.size() &&
               (src_[pos_] == ' ' || src_[pos_] == '\t' || src_[pos_] == '\n' || src_[pos_] == '\r')) {
            ++pos_;
        }
    }

    bool consume(char ch) noexcept {
        skip_ws();
        if (pos_ < src_.size() && src_[pos_] == ch) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool peek(char *out_ch) noexcept {
        skip_ws();
        if (pos_ >= src_.size()) {
            return false;
        }
        *out_ch = src_[pos_];
        return true;
    }

    bool parse_string(std::string *out) {
        skip_ws();
        if (pos_ >= src_.size() || src_[pos_] != '"') {
            return false;
        }
        ++pos_;
        out->clear();
        while (pos_ < src_.size()) {
            char ch = src_[pos_++];
            if (ch == '"') {
                return true;
            }
            if (ch == '\\') {
                if (pos_ >= src_.size()) return false;
                char esc = src_[pos_++];
                switch (esc) {
                    case '"': out->push_back('"'); break;
                    case '\\': out->push_back('\\'); break;
                    case '/': out->push_back('/'); break;
                    case 'b': out->push_back('\b'); break;
                    case 'f': out->push_back('\f'); break;
                    case 'n': out->push_back('\n'); break;
                    case 'r': out->push_back('\r'); break;
                    case 't': out->push_back('\t'); break;
                    default: return false;
                }
            } else if (static_cast<unsigned char>(ch) < 0x20U) {
                return false;
            } else {
                out->push_back(ch);
            }
        }
        return false;
    }

    bool parse_uint64(std::uint64_t *out) {
        skip_ws();
        if (pos_ >= src_.size() || !std::isdigit(static_cast<unsigned char>(src_[pos_]))) {
            return false;
        }
        std::uint64_t val = 0;
        while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) {
            const std::uint64_t d = static_cast<std::uint64_t>(src_[pos_] - '0');
            if (val > (UINT64_MAX - d) / 10ULL) {
                return false;
            }
            val = val * 10ULL + d;
            ++pos_;
        }
        if (pos_ < src_.size() && (src_[pos_] == '.' || src_[pos_] == 'e' || src_[pos_] == 'E')) {
            return false;
        }
        *out = val;
        return true;
    }

    bool parse_bool(bool *out) {
        skip_ws();
        if (src_.substr(pos_, 4) == "true") {
            pos_ += 4;
            *out = true;
            return true;
        }
        if (src_.substr(pos_, 5) == "false") {
            pos_ += 5;
            *out = false;
            return true;
        }
        return false;
    }

    bool eof() noexcept {
        skip_ws();
        return pos_ == src_.size();
    }

private:
    std::string_view src_;
    std::size_t pos_ = 0;
};

} // namespace

std::string ManifestStore::to_json(const Manifest &m) {
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"format_version\": " << m.format_version << ",\n";
    oss << "  \"db_uuid\": \"" << to_lower_hex(m.db_uuid.bytes, 16) << "\",\n";
    oss << "  \"generation_id\": " << m.generation_id << ",\n";
    oss << "  \"checkpoint_lsn\": " << m.checkpoint_lsn << ",\n";
    if (!m.checkpoint_sha256.empty()) {
        oss << "  \"checkpoint_sha256\": \"" << m.checkpoint_sha256 << "\",\n";
    }
    oss << "  \"clean_shutdown\": " << (m.clean_shutdown ? "true" : "false") << ",\n";
    oss << "  \"active_key_id\": " << m.active_key_id << ",\n";
    oss << "  \"wal_key_ring\": [\n";
    for (std::size_t i = 0; i < m.wal_key_ring.size(); ++i) {
        const auto &e = m.wal_key_ring[i];
        oss << "    {\"key_id\": " << e.key_id
            << ", \"wal_key_kcv\": \"" << to_lower_hex(e.wal_key_kcv.data(), 32) << "\"}"
            << (i + 1 < m.wal_key_ring.size() ? "," : "") << "\n";
    }
    oss << "  ],\n";
    oss << "  \"sealed_segments\": [\n";
    for (std::size_t i = 0; i < m.sealed_segments.size(); ++i) {
        const auto &s = m.sealed_segments[i];
        oss << "    {\"seg_num\": " << s.seg_num
            << ", \"base_lsn\": " << s.base_lsn
            << ", \"end_lsn\": " << s.end_lsn
            << ", \"sha256\": \"" << s.sha256_hex << "\"}"
            << (i + 1 < m.sealed_segments.size() ? "," : "") << "\n";
    }
    oss << "  ]";
    const std::string prefix = oss.str();
    const std::uint32_t crc = ugarit_crc32c(
        0U,
        reinterpret_cast<const std::uint8_t *>(prefix.data()),
        prefix.size());
    std::ostringstream full;
    full << prefix << ",\n  \"manifest_crc32c\": \""
         << std::hex << std::nouppercase << std::setw(8) << std::setfill('0') << crc << "\"\n}\n";
    return full.str();
}

Status ManifestStore::from_json(std::string_view json, Manifest *out_manifest) {
    if (!out_manifest) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_manifest");
    }
    Manifest m{};
    JsonCursor cur(json);
    if (!cur.consume('{')) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Manifest JSON missing '{'");
    }

    bool seen_fmt = false;
    bool seen_uuid = false;
    bool seen_gen = false;
    bool seen_ckpt = false;
    bool seen_clean = false;
    bool seen_active_kid = false;
    bool seen_ring = false;
    bool seen_sealed = false;
    bool seen_crc = false;
    std::uint32_t expected_crc = 0U;

    char next = 0;
    if (cur.peek(&next) && next == '}') {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Empty manifest JSON");
    }

    for (;;) {
        std::string key;
        if (!cur.parse_string(&key) || !cur.consume(':')) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid manifest JSON key");
        }
        if (key == "format_version") {
            std::uint64_t v = 0;
            if (!cur.parse_uint64(&v) || (v != 1ULL && v != 2ULL)) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Unsupported manifest format_version");
            }
            m.format_version = static_cast<std::uint32_t>(v);
            seen_fmt = true;
        } else if (key == "db_uuid") {
            std::string hex;
            if (!cur.parse_string(&hex) || !decode_exact_hex(hex, m.db_uuid.bytes, 16)) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid manifest db_uuid");
            }
            seen_uuid = true;
        } else if (key == "generation_id") {
            if (!cur.parse_uint64(&m.generation_id) || m.generation_id == 0ULL) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid manifest generation_id");
            }
            seen_gen = true;
        } else if (key == "checkpoint_lsn") {
            if (!cur.parse_uint64(&m.checkpoint_lsn)) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid manifest checkpoint_lsn");
            }
            seen_ckpt = true;
        } else if (key == "checkpoint_sha256") {
            if (!cur.parse_string(&m.checkpoint_sha256)) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid manifest checkpoint_sha256");
            }
        } else if (key == "clean_shutdown") {
            if (!cur.parse_bool(&m.clean_shutdown)) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid manifest clean_shutdown");
            }
            seen_clean = true;
        } else if (key == "active_key_id") {
            std::uint64_t v = 0;
            if (!cur.parse_uint64(&v) || v == 0ULL || v > UINT32_MAX) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid manifest active_key_id");
            }
            m.active_key_id = static_cast<std::uint32_t>(v);
            seen_active_kid = true;
        } else if (key == "wal_key_ring") {
            if (!cur.consume('[')) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid wal_key_ring");
            }
            if (!cur.consume(']')) {
                for (;;) {
                    if (!cur.consume('{')) {
                        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid wal_key_ring entry");
                    }
                    KeyRingEntry entry{};
                    bool has_id = false;
                    bool has_kcv = false;
                    for (;;) {
                        std::string ek;
                        if (!cur.parse_string(&ek) || !cur.consume(':')) {
                            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid wal_key_ring key");
                        }
                        if (ek == "key_id") {
                            std::uint64_t v = 0;
                            if (!cur.parse_uint64(&v) || v == 0ULL || v > UINT32_MAX) {
                                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid ring key_id");
                            }
                            entry.key_id = static_cast<std::uint32_t>(v);
                            has_id = true;
                        } else if (ek == "wal_key_kcv") {
                            std::string kcv_hex;
                            if (!cur.parse_string(&kcv_hex) ||
                                !decode_exact_hex(kcv_hex, entry.wal_key_kcv.data(), 32)) {
                                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid ring wal_key_kcv");
                            }
                            has_kcv = true;
                        } else {
                            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Unknown wal_key_ring field");
                        }
                        if (cur.consume('}')) break;
                        if (!cur.consume(',')) {
                            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Expected ',' in ring entry");
                        }
                    }
                    if (!has_id || !has_kcv) {
                        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Incomplete wal_key_ring entry");
                    }
                    m.wal_key_ring.push_back(entry);
                    if (cur.consume(']')) break;
                    if (!cur.consume(',')) {
                        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Expected ',' in wal_key_ring");
                    }
                }
            }
            seen_ring = true;
        } else if (key == "sealed_segments") {
            if (!cur.consume('[')) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid sealed_segments");
            }
            if (!cur.consume(']')) {
                for (;;) {
                    if (!cur.consume('{')) {
                        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid sealed_segments entry");
                    }
                    SealedSegmentInfo seg{};
                    bool has_num = false, has_base = false, has_end = false, has_sha = false;
                    for (;;) {
                        std::string sk;
                        if (!cur.parse_string(&sk) || !cur.consume(':')) {
                            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid sealed_segments key");
                        }
                        if (sk == "seg_num") {
                            if (!cur.parse_uint64(&seg.seg_num) || seg.seg_num == 0ULL) {
                                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid seg_num");
                            }
                            has_num = true;
                        } else if (sk == "base_lsn") {
                            if (!cur.parse_uint64(&seg.base_lsn)) {
                                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid base_lsn");
                            }
                            has_base = true;
                        } else if (sk == "end_lsn") {
                            if (!cur.parse_uint64(&seg.end_lsn)) {
                                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid end_lsn");
                            }
                            has_end = true;
                        } else if (sk == "sha256") {
                            std::array<std::uint8_t, 32> dummy{};
                            if (!cur.parse_string(&seg.sha256_hex) ||
                                !decode_exact_hex(seg.sha256_hex, dummy.data(), 32)) {
                                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid segment sha256");
                            }
                            has_sha = true;
                        } else {
                            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Unknown sealed_segments field");
                        }
                        if (cur.consume('}')) break;
                        if (!cur.consume(',')) {
                            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Expected ',' in sealed entry");
                        }
                    }
                    if (!has_num || !has_base || !has_end || !has_sha) {
                        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Incomplete sealed_segments entry");
                    }
                    m.sealed_segments.push_back(std::move(seg));
                    if (cur.consume(']')) break;
                    if (!cur.consume(',')) {
                        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Expected ',' in sealed_segments");
                    }
                }
            }
            seen_sealed = true;
        } else if (key == "manifest_crc32c") {
            std::string crc_hex;
            std::array<std::uint8_t, 4> crc_bytes{};
            if (!cur.parse_string(&crc_hex) || !decode_exact_hex(crc_hex, crc_bytes.data(), 4)) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid manifest_crc32c");
            }
            expected_crc = (static_cast<std::uint32_t>(crc_bytes[0]) << 24U) |
                           (static_cast<std::uint32_t>(crc_bytes[1]) << 16U) |
                           (static_cast<std::uint32_t>(crc_bytes[2]) << 8U) |
                           static_cast<std::uint32_t>(crc_bytes[3]);
            seen_crc = true;
        } else {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Unknown manifest field: " + key);
        }

        if (cur.consume('}')) break;
        if (!cur.consume(',')) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Expected ',' in manifest");
        }
    }

    if (!cur.eof() || !seen_fmt || !seen_uuid || !seen_gen || !seen_ckpt ||
        !seen_clean || !seen_active_kid || !seen_ring || !seen_sealed || !seen_crc || m.wal_key_ring.empty()) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Incomplete or trailing manifest JSON");
    }

    const std::size_t crc_marker = json.rfind(",\n  \"manifest_crc32c\":");
    if (crc_marker == std::string_view::npos) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Missing manifest_crc32c anchor");
    }
    const std::uint32_t actual_crc = ugarit_crc32c(
        0U,
        reinterpret_cast<const std::uint8_t *>(json.data()),
        crc_marker);
    if (actual_crc != expected_crc) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "manifest.json CRC32C mismatch");
    }

    bool active_in_ring = false;
    for (const auto &e : m.wal_key_ring) {
        if (e.key_id == m.active_key_id) {
            active_in_ring = true;
            break;
        }
    }
    if (!active_in_ring) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "active_key_id missing from wal_key_ring");
    }

    *out_manifest = std::move(m);
    return Status::Ok();
}

Status ManifestStore::load(
    FileSystem *fs,
    const std::string &data_dir,
    Manifest *out_manifest) {
    if (!fs || !out_manifest || data_dir.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid ManifestStore::load args");
    }
    const std::string path = data_dir + "/manifest.json";
    std::unique_ptr<FileHandle> fh;
    Status st = fs->open(path, OpenOptions{.read = true}, &fh);
    if (!st.ok()) {
        return Status::Error(
            st.code == UGARIT_ERR_NOT_FOUND ? UGARIT_ERR_CORRUPTION : st.code,
            StatusDetail::NONE,
            "Failed to open manifest.json: " + st.message);
    }
    std::uint64_t sz = 0;
    st = fh->file_size(&sz);
    if (!st.ok() || sz == 0 || sz > 16ULL * 1024ULL * 1024ULL) {
        (void)fh->close();
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid manifest.json size");
    }
    std::string buf(static_cast<std::size_t>(sz), '\0');
    std::size_t got = 0;
    st = fh->pread(0, buf.data(), buf.size(), &got);
    (void)fh->close();
    if (!st.ok() || got != buf.size()) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Failed reading manifest.json");
    }
    return from_json(buf, out_manifest);
}

Status ManifestStore::publish(
    FileSystem *fs,
    const std::string &data_dir,
    const Manifest &manifest) {
    if (!fs || data_dir.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid ManifestStore::publish args");
    }
    const std::string json = to_json(manifest);
    const std::string tmp = data_dir + "/manifest.tmp";
    const std::string dst = data_dir + "/manifest.json";

    std::unique_ptr<FileHandle> fh;
    Status st = fs->open(
        tmp,
        OpenOptions{.read = true, .write = true, .create = true, .truncate = true},
        &fh);
    if (!st.ok()) {
        return st;
    }
    st = fh->pwrite(0, json.data(), json.size());
    if (st.ok()) {
        st = fh->fsync();
    }
    (void)fh->close();
    if (!st.ok()) {
        return st;
    }
    st = fs->atomic_replace(tmp, dst);
    if (!st.ok()) {
        return st;
    }
    return fs->sync_dir(data_dir);
}

} // namespace ugarit::framework

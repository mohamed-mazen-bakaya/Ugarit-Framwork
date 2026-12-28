#include "ugarit/framework/backup_store.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <map>
#include <set>
#include <sstream>

#include "ugarit/framework/checkpoint.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/manifest.hpp"

#include "page_pack.hpp"

namespace ugarit::framework {

namespace {

constexpr std::array<std::uint8_t, 8> WAL_MAGIC = {'U', 'G', 'W', 'A', 'L', '0', '0', '1'};
constexpr std::array<std::uint8_t, 4> BATCH_MAGIC = {'U', 'G', 'B', 'H'};
constexpr std::array<std::uint8_t, 4> REC_MAGIC = {'U', 'G', 'R', 'C'};
constexpr std::array<std::uint8_t, 8> ACK_MAGIC = {'U', 'G', 'A', 'C', 'K', '0', '0', '1'};

std::string join_path(const std::string &dir, const std::string &name) {
    if (dir.empty()) return name;
    if (dir.back() == '/' || dir.back() == '\\') return dir + name;
    return dir + "/" + name;
}

bool is_safe_filename(const std::string &name) {
    if (name.empty() || name == "." || name == "..") return false;
    if (name.find('/') != std::string::npos || name.find('\\') != std::string::npos) {
        return false;
    }
    if (name.find("..") != std::string::npos) return false;
    return true;
}

void write_le32(std::uint8_t *dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>(v & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
    dst[2] = static_cast<std::uint8_t>((v >> 16U) & 0xFFU);
    dst[3] = static_cast<std::uint8_t>((v >> 24U) & 0xFFU);
}

void write_le64(std::uint8_t *dst, std::uint64_t v) noexcept {
    for (unsigned i = 0; i < 8U; ++i) {
        dst[i] = static_cast<std::uint8_t>((v >> (i * 8U)) & 0xFFU);
    }
}

std::uint32_t read_le32(const std::uint8_t *src) noexcept {
    return static_cast<std::uint32_t>(src[0]) |
           (static_cast<std::uint32_t>(src[1]) << 8U) |
           (static_cast<std::uint32_t>(src[2]) << 16U) |
           (static_cast<std::uint32_t>(src[3]) << 24U);
}

std::uint64_t read_le64(const std::uint8_t *src) noexcept {
    std::uint64_t v = 0;
    for (unsigned i = 0; i < 8U; ++i) {
        v |= (static_cast<std::uint64_t>(src[i]) << (i * 8U));
    }
    return v;
}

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

bool hex_to_bytes(const std::string &hex, std::vector<std::uint8_t> *out) {
    if (hex.size() % 2U != 0U) return false;
    out->clear();
    out->reserve(hex.size() / 2U);
    auto nibble = [](char c, std::uint8_t *v) -> bool {
        if (c >= '0' && c <= '9') {
            *v = static_cast<std::uint8_t>(c - '0');
            return true;
        }
        if (c >= 'a' && c <= 'f') {
            *v = static_cast<std::uint8_t>(10 + (c - 'a'));
            return true;
        }
        if (c >= 'A' && c <= 'F') {
            *v = static_cast<std::uint8_t>(10 + (c - 'A'));
            return true;
        }
        return false;
    };
    for (std::size_t i = 0; i < hex.size(); i += 2U) {
        std::uint8_t hi = 0;
        std::uint8_t lo = 0;
        if (!nibble(hex[i], &hi) || !nibble(hex[i + 1], &lo)) return false;
        out->push_back(static_cast<std::uint8_t>((hi << 4U) | lo));
    }
    return true;
}

std::string json_escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 4U);
    for (char c : s) {
        switch (c) {
        case '\\': out += "\\\\"; break;
        case '"': out += "\\\""; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default: out.push_back(c); break;
        }
    }
    return out;
}

void skip_ws(const std::string &s, std::size_t *pos) {
    while (*pos < s.size() && std::isspace(static_cast<unsigned char>(s[*pos]))) {
        ++(*pos);
    }
}

bool expect_char(const std::string &s, std::size_t *pos, char ch) {
    skip_ws(s, pos);
    if (*pos >= s.size() || s[*pos] != ch) return false;
    ++(*pos);
    return true;
}

bool parse_json_string(const std::string &s, std::size_t *pos, std::string *out) {
    skip_ws(s, pos);
    if (*pos >= s.size() || s[*pos] != '"') return false;
    ++(*pos);
    out->clear();
    while (*pos < s.size()) {
        char c = s[(*pos)++];
        if (c == '"') return true;
        if (c == '\\') {
            if (*pos >= s.size()) return false;
            char esc = s[(*pos)++];
            switch (esc) {
            case '\\': out->push_back('\\'); break;
            case '"': out->push_back('"'); break;
            case 'n': out->push_back('\n'); break;
            case 'r': out->push_back('\r'); break;
            case 't': out->push_back('\t'); break;
            default: out->push_back(esc); break;
            }
        } else {
            out->push_back(c);
        }
    }
    return false;
}

bool parse_json_u64(const std::string &s, std::size_t *pos, std::uint64_t *out) {
    skip_ws(s, pos);
    if (*pos >= s.size() || !std::isdigit(static_cast<unsigned char>(s[*pos]))) {
        return false;
    }
    std::uint64_t val = 0;
    while (*pos < s.size() && std::isdigit(static_cast<unsigned char>(s[*pos]))) {
        std::uint64_t d = static_cast<std::uint64_t>(s[(*pos)++] - '0');
        if (val > (UINT64_MAX - d) / 10ULL) return false;
        val = val * 10ULL + d;
    }
    *out = val;
    return true;
}

Status sha256_hex_bytes(const std::vector<std::uint8_t> &data, std::string *out_hex) {
    std::array<std::uint8_t, 32> digest{};
    ugarit_status_t st = ugarit_crypto_sha256(
        data.empty() ? nullptr : data.data(), data.size(), digest.data());
    if (st != UGARIT_OK) {
        return Status::Error(st, StatusDetail::NONE, "SHA-256 failed");
    }
    *out_hex = to_lower_hex(digest.data(), digest.size());
    return Status::Ok();
}

Status read_entire_file(FileSystem &fs, const std::string &path, std::vector<std::uint8_t> *out) {
    std::unique_ptr<FileHandle> fh;
    Status st = fs.open(path, OpenOptions{.read = true}, &fh);
    if (!st.ok()) return st;
    std::uint64_t sz = 0;
    st = fh->file_size(&sz);
    if (!st.ok()) {
        (void)fh->close();
        return st;
    }
    out->assign(static_cast<std::size_t>(sz), 0);
    if (sz > 0) {
        std::size_t got = 0;
        st = fh->pread(0, out->data(), out->size(), &got);
        if (!st.ok() || got != out->size()) {
            (void)fh->close();
            return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Short read on " + path);
        }
    }
    return fh->close();
}

Status write_atomic_file(FileSystem &fs,
                         const std::string &dir,
                         const std::string &filename,
                         const std::uint8_t *data,
                         std::size_t len) {
    std::string final_path = join_path(dir, filename);
    std::string tmp_path = final_path + ".tmp";
    std::unique_ptr<FileHandle> fh;
    Status st = fs.open(
        tmp_path,
        OpenOptions{.read = true, .write = true, .create = true, .truncate = true},
        &fh);
    if (!st.ok()) return st;
    if (len > 0) {
        st = fh->pwrite(0, data, len);
        if (!st.ok()) {
            (void)fh->close();
            return st;
        }
    }
    st = fh->fsync();
    if (!st.ok()) {
        (void)fh->close();
        return st;
    }
    st = fh->close();
    if (!st.ok()) return st;

    st = fs.atomic_replace(tmp_path, final_path);
    if (!st.ok()) return st;

    return fs.sync_dir(dir);
}

// Reads a file of any size in parts and gives its digest. With a folder it also writes a copy.
Status hash_or_copy_file(FileSystem &fs, const std::string &path, const std::string &dir, const std::string &filename,
                         std::string *out_sha, std::uint64_t *out_bytes) {
    std::unique_ptr<FileHandle> from, to;
    Status st = fs.open(path, OpenOptions{.read = true}, &from);
    std::uint64_t size = 0;
    if (st.ok()) st = from->file_size(&size);
    if (!st.ok()) return st;
    const std::string target = join_path(dir, filename);
    if (!dir.empty()) {
        st = fs.open(target + ".tmp", OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &to);
        if (!st.ok()) return st;
    }
    ugarit_sha256_ctx_t *raw = nullptr;
    if (ugarit_sha256_init(&raw) != UGARIT_OK) return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "SHA-256 failed");
    const std::unique_ptr<ugarit_sha256_ctx_t, decltype(&ugarit_sha256_free)> sha(raw, &ugarit_sha256_free);
    std::vector<std::uint8_t> part(std::size_t{4} << 20U);
    for (std::uint64_t at = 0; at < size;) {
        const auto wanted = static_cast<std::size_t>(std::min<std::uint64_t>(part.size(), size - at));
        std::size_t got = 0;
        st = from->pread(at, part.data(), wanted, &got);
        if (st.ok() && got != wanted) st = Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Short read on " + path);
        if (st.ok() && ugarit_sha256_update(sha.get(), part.data(), got) != UGARIT_OK) st = Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "SHA-256 failed");
        if (st.ok() && to) st = to->pwrite(at, part.data(), got);
        if (!st.ok()) return st;
        at += got;
    }
    std::array<std::uint8_t, 32> digest{};
    if (ugarit_sha256_final(sha.get(), digest.data()) != UGARIT_OK) return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "SHA-256 failed");
    *out_sha = to_lower_hex(digest.data(), digest.size());
    if (out_bytes != nullptr) *out_bytes = size;
    if (!to) return Status::Ok();
    st = to->fsync();
    if (st.ok()) st = to->close();
    if (st.ok()) st = fs.atomic_replace(target + ".tmp", target);
    return st.ok() ? fs.sync_dir(dir) : st;
}

bool parse_wal_filename(const std::string &name, std::uint64_t *out_gen, std::uint64_t *out_seg) {
    if (name.rfind("wal-", 0) != 0 || name.size() < 10 || name.substr(name.size() - 4) != ".log") {
        return false;
    }
    const std::string mid = name.substr(4, name.size() - 8);
    const std::size_t dash = mid.find('-');
    if (dash == std::string::npos || dash == 0 || dash + 1 >= mid.size()) {
        return false;
    }
    auto parse_u64 = [](const std::string &s, std::uint64_t *out) -> bool {
        if (s.empty()) return false;
        std::uint64_t val = 0;
        for (char c : s) {
            if (!std::isdigit(static_cast<unsigned char>(c))) return false;
            std::uint64_t d = static_cast<std::uint64_t>(c - '0');
            if (val > (UINT64_MAX - d) / 10ULL) return false;
            val = val * 10ULL + d;
        }
        *out = val;
        return *out > 0ULL;
    };
    return parse_u64(mid.substr(0, dash), out_gen) && parse_u64(mid.substr(dash + 1), out_seg);
}

std::string serialize_backup_manifest_body(const BackupManifest &bm) {
    std::ostringstream os;
    os << "{\n";
    os << "  \"format_version\": " << bm.format_version << ",\n";
    os << "  \"db_uuid\": \"" << to_lower_hex(bm.db_uuid.bytes, 16) << "\",\n";
    os << "  \"source_generation_id\": " << bm.source_generation_id << ",\n";
    os << "  \"checkpoint_lsn\": " << bm.checkpoint_lsn << ",\n";
    os << "  \"checkpoint_file\": \"" << json_escape(bm.checkpoint_file) << "\",\n";
    os << "  \"checkpoint_sha256\": \"" << json_escape(bm.checkpoint_sha256) << "\",\n";
    os << "  \"checkpoint_bytes\": " << bm.checkpoint_bytes << ",\n";
    if (!bm.pages_file.empty()) { // Backups without pages stay as they were.
        os << "  \"pages_file\": \"" << json_escape(bm.pages_file) << "\",\n";
        os << "  \"pages_sha256\": \"" << json_escape(bm.pages_sha256) << "\",\n";
        os << "  \"pages_bytes\": " << bm.pages_bytes << ",\n";
        if (bm.pages_packed_bytes != 0U) os << "  \"pages_zstd_bytes\": " << bm.pages_packed_bytes << ",\n";
    }
    os << "  \"last_durable_lsn\": " << bm.last_durable_lsn << ",\n";
    os << "  \"active_key_id\": " << bm.active_key_id << ",\n";
    os << "  \"kek_id\": \"" << json_escape(bm.kek_id) << "\",\n";
    os << "  \"created_epoch_s\": " << bm.created_epoch_s << ",\n";
    os << "  \"segments\": [\n";
    for (std::size_t i = 0; i < bm.segments.size(); ++i) {
        const auto &seg = bm.segments[i];
        os << "    {\"filename\": \"" << json_escape(seg.filename)
           << "\", \"seg_num\": " << seg.seg_num
           << ", \"base_lsn\": " << seg.base_lsn
           << ", \"end_lsn\": " << seg.end_lsn
           << ", \"bytes\": " << seg.bytes
           << ", \"sha256_hex\": \"" << json_escape(seg.sha256_hex) << "\"}";
        if (i + 1 < bm.segments.size()) os << ",";
        os << "\n";
    }
    os << "  ],\n";
    os << "  \"wrapped_keys\": [\n";
    for (std::size_t i = 0; i < bm.wrapped_keys.size(); ++i) {
        const auto &wk = bm.wrapped_keys[i];
        os << "    {\"key_id\": " << wk.key_id
           << ", \"kek_id\": \"" << json_escape(wk.kek_id)
           << "\", \"wrapped_hex\": \"" << to_lower_hex(wk.wrapped_blob.data(), wk.wrapped_blob.size()) << "\"}";
        if (i + 1 < bm.wrapped_keys.size()) os << ",";
        os << "\n";
    }
    os << "  ]";
    return os.str();
}

Status compute_backup_manifest_hmac(
    const std::array<std::uint8_t, 32> &active_master_key,
    const BackupManifest &bm,
    const std::string &canonical_body,
    std::string *out_hmac_hex) {
    std::array<std::uint8_t, 24 + 16 + 8> ctx{};
    static constexpr char kLabel[24] = "ugarit-backup-manifest1";
    std::memcpy(ctx.data(), kLabel, 24);
    std::memcpy(ctx.data() + 24, bm.db_uuid.bytes, 16);
    write_le64(ctx.data() + 40, bm.source_generation_id);

    std::array<std::uint8_t, 32> auth_key{};
    if (ugarit_crypto_hmac_sha256(
            active_master_key.data(), 32, ctx.data(), ctx.size(), auth_key.data()) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Backup manifest key derivation failed");
    }
    std::array<std::uint8_t, 32> mac{};
    const ugarit_status_t hst = ugarit_crypto_hmac_sha256(
        auth_key.data(), 32,
        reinterpret_cast<const std::uint8_t *>(canonical_body.data()),
        canonical_body.size(),
        mac.data());
    ugarit_crypto_cleanse(auth_key.data(), auth_key.size());
    if (hst != UGARIT_OK) {
        return Status::Error(hst, StatusDetail::NONE, "Backup manifest HMAC failed");
    }
    *out_hmac_hex = to_lower_hex(mac.data(), mac.size());
    return Status::Ok();
}

std::string serialize_backup_manifest(const BackupManifest &bm) {
    std::string body = serialize_backup_manifest_body(bm);
    std::uint32_t crc = ugarit_crc32c(
        0U, reinterpret_cast<const std::uint8_t *>(body.data()), body.size());
    std::ostringstream os;
    os << body;
    if (!bm.manifest_hmac_hex.empty()) {
        os << ",\n  \"manifest_hmac_hex\": \"" << json_escape(bm.manifest_hmac_hex) << "\"";
    }
    os << ",\n  \"manifest_crc32c\": " << crc << "\n}\n";
    return os.str();
}

Status parse_backup_manifest(const std::string &json, BackupManifest *out) {
    BackupManifest bm{};
    std::size_t pos = 0;
    if (!expect_char(json, &pos, '{')) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid backup manifest JSON");
    }

    bool has_crc = false;
    std::uint32_t parsed_crc = 0;

    while (true) {
        skip_ws(json, &pos);
        if (pos < json.size() && json[pos] == '}') {
            ++pos;
            break;
        }
        std::string key;
        if (!parse_json_string(json, &pos, &key) || !expect_char(json, &pos, ':')) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Malformed backup manifest key");
        }
        if (key == "format_version") {
            std::uint64_t v = 0;
            if (!parse_json_u64(json, &pos, &v)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad format_version");
            bm.format_version = static_cast<std::uint32_t>(v);
        } else if (key == "db_uuid") {
            std::string hex;
            std::vector<std::uint8_t> bytes;
            if (!parse_json_string(json, &pos, &hex) || !hex_to_bytes(hex, &bytes) || bytes.size() != 16U) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad db_uuid");
            }
            std::memcpy(bm.db_uuid.bytes, bytes.data(), 16U);
        } else if (key == "source_generation_id") {
            if (!parse_json_u64(json, &pos, &bm.source_generation_id)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad source_generation_id");
        } else if (key == "checkpoint_lsn") {
            if (!parse_json_u64(json, &pos, &bm.checkpoint_lsn)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad checkpoint_lsn");
        } else if (key == "checkpoint_file") {
            if (!parse_json_string(json, &pos, &bm.checkpoint_file)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad checkpoint_file");
            if (!bm.checkpoint_file.empty() && !is_safe_filename(bm.checkpoint_file)) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Unsafe checkpoint_file path");
            }
        } else if (key == "checkpoint_sha256") {
            if (!parse_json_string(json, &pos, &bm.checkpoint_sha256)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad checkpoint_sha256");
        } else if (key == "checkpoint_bytes") {
            if (!parse_json_u64(json, &pos, &bm.checkpoint_bytes)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad checkpoint_bytes");
        } else if (key == "pages_file") {
            if (!parse_json_string(json, &pos, &bm.pages_file) || bm.pages_file.empty() || !is_safe_filename(bm.pages_file)) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad or unsafe pages_file");
            }
        } else if (key == "pages_sha256") {
            if (!parse_json_string(json, &pos, &bm.pages_sha256)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad pages_sha256");
        } else if (key == "pages_bytes") {
            if (!parse_json_u64(json, &pos, &bm.pages_bytes)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad pages_bytes");
        } else if (key == "pages_zstd_bytes") {
            if (!parse_json_u64(json, &pos, &bm.pages_packed_bytes) || bm.pages_packed_bytes == 0U) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad pages_zstd_bytes");
            }
        } else if (key == "last_durable_lsn") {
            if (!parse_json_u64(json, &pos, &bm.last_durable_lsn)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad last_durable_lsn");
        } else if (key == "active_key_id") {
            std::uint64_t v = 0;
            if (!parse_json_u64(json, &pos, &v)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad active_key_id");
            bm.active_key_id = static_cast<std::uint32_t>(v);
        } else if (key == "kek_id") {
            if (!parse_json_string(json, &pos, &bm.kek_id)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad kek_id");
        } else if (key == "created_epoch_s") {
            if (!parse_json_u64(json, &pos, &bm.created_epoch_s)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad created_epoch_s");
        } else if (key == "manifest_hmac_hex") {
            if (!parse_json_string(json, &pos, &bm.manifest_hmac_hex)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad manifest_hmac_hex");
        } else if (key == "manifest_crc32c") {
            std::uint64_t v = 0;
            if (!parse_json_u64(json, &pos, &v)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad manifest_crc32c");
            parsed_crc = static_cast<std::uint32_t>(v);
            has_crc = true;
        } else if (key == "segments") {
            if (!expect_char(json, &pos, '[')) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad segments array");
            while (true) {
                skip_ws(json, &pos);
                if (pos < json.size() && json[pos] == ']') {
                    ++pos;
                    break;
                }
                if (!expect_char(json, &pos, '{')) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad segment object");
                BackupSegmentInfo seg{};
                while (true) {
                    skip_ws(json, &pos);
                    if (pos < json.size() && json[pos] == '}') {
                        ++pos;
                        break;
                    }
                    std::string sk;
                    if (!parse_json_string(json, &pos, &sk) || !expect_char(json, &pos, ':')) {
                        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad segment field");
                    }
                    if (sk == "filename") {
                        if (!parse_json_string(json, &pos, &seg.filename) || !is_safe_filename(seg.filename)) {
                            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad or unsafe seg filename");
                        }
                    } else if (sk == "seg_num") {
                        if (!parse_json_u64(json, &pos, &seg.seg_num)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad seg_num");
                    } else if (sk == "base_lsn") {
                        if (!parse_json_u64(json, &pos, &seg.base_lsn)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad base_lsn");
                    } else if (sk == "end_lsn") {
                        if (!parse_json_u64(json, &pos, &seg.end_lsn)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad end_lsn");
                    } else if (sk == "bytes") {
                        if (!parse_json_u64(json, &pos, &seg.bytes)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad seg bytes");
                    } else if (sk == "sha256_hex") {
                        if (!parse_json_string(json, &pos, &seg.sha256_hex)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad seg sha256_hex");
                    } else {
                        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Unknown segment key");
                    }
                    skip_ws(json, &pos);
                    if (pos < json.size() && json[pos] == ',') ++pos;
                }
                bm.segments.push_back(std::move(seg));
                skip_ws(json, &pos);
                if (pos < json.size() && json[pos] == ',') ++pos;
            }
        } else if (key == "wrapped_keys") {
            if (!expect_char(json, &pos, '[')) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad wrapped_keys array");
            while (true) {
                skip_ws(json, &pos);
                if (pos < json.size() && json[pos] == ']') {
                    ++pos;
                    break;
                }
                if (!expect_char(json, &pos, '{')) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad wrapped_key object");
                BackupWrappedKey wk{};
                while (true) {
                    skip_ws(json, &pos);
                    if (pos < json.size() && json[pos] == '}') {
                        ++pos;
                        break;
                    }
                    std::string kk;
                    if (!parse_json_string(json, &pos, &kk) || !expect_char(json, &pos, ':')) {
                        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad wrapped_key field");
                    }
                    if (kk == "key_id") {
                        std::uint64_t v = 0;
                        if (!parse_json_u64(json, &pos, &v)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad key_id");
                        wk.key_id = static_cast<std::uint32_t>(v);
                    } else if (kk == "kek_id") {
                        if (!parse_json_string(json, &pos, &wk.kek_id)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad wk kek_id");
                    } else if (kk == "wrapped_hex") {
                        std::string hex;
                        if (!parse_json_string(json, &pos, &hex) || !hex_to_bytes(hex, &wk.wrapped_blob)) {
                            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad wrapped_hex");
                        }
                    } else {
                        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Unknown wrapped_key field");
                    }
                    skip_ws(json, &pos);
                    if (pos < json.size() && json[pos] == ',') ++pos;
                }
                bm.wrapped_keys.push_back(std::move(wk));
                skip_ws(json, &pos);
                if (pos < json.size() && json[pos] == ',') ++pos;
            }
        } else {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Unknown backup manifest key");
        }

        skip_ws(json, &pos);
        if (pos < json.size() && json[pos] == ',') ++pos;
    }

    if (!has_crc) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Backup manifest missing CRC32C");
    }
    std::string canonical_body = serialize_backup_manifest_body(bm);
    std::uint32_t expected_crc = ugarit_crc32c(
        0U, reinterpret_cast<const std::uint8_t *>(canonical_body.data()), canonical_body.size());
    if (expected_crc != parsed_crc) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Backup manifest CRC32C mismatch");
    }
    bm.manifest_crc32c = parsed_crc;
    *out = std::move(bm);
    return Status::Ok();
}

std::string serialize_quarantine_meta(const QuarantineEntry &e) {
    std::ostringstream os;
    os << "{\n"
       << "  \"generation_id\": " << e.generation_id << ",\n"
       << "  \"quarantined_epoch_s\": " << e.quarantined_epoch_s << ",\n"
       << "  \"expires_epoch_s\": " << e.expires_epoch_s << ",\n"
       << "  \"total_bytes\": " << e.total_bytes << "\n"
       << "}\n";
    return os.str();
}

Status parse_quarantine_meta(const std::string &json, QuarantineEntry *out) {
    QuarantineEntry e{};
    std::size_t pos = 0;
    if (!expect_char(json, &pos, '{')) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad quarantine_meta.json");
    }
    while (true) {
        skip_ws(json, &pos);
        if (pos < json.size() && json[pos] == '}') {
            ++pos;
            break;
        }
        std::string key;
        if (!parse_json_string(json, &pos, &key) || !expect_char(json, &pos, ':')) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad quarantine_meta key");
        }
        if (key == "generation_id") {
            if (!parse_json_u64(json, &pos, &e.generation_id)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad gen");
        } else if (key == "quarantined_epoch_s") {
            if (!parse_json_u64(json, &pos, &e.quarantined_epoch_s)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad qts");
        } else if (key == "expires_epoch_s") {
            if (!parse_json_u64(json, &pos, &e.expires_epoch_s)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad exp");
        } else if (key == "total_bytes") {
            if (!parse_json_u64(json, &pos, &e.total_bytes)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad tb");
        } else {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Unknown quarantine_meta key");
        }
        skip_ws(json, &pos);
        if (pos < json.size() && json[pos] == ',') ++pos;
    }
    *out = std::move(e);
    return Status::Ok();
}

Status compute_batch_mac(
    const std::array<std::uint8_t, 32> &wal_gen_key,
    const ugarit_uuid_t &db_uuid,
    std::uint64_t generation_id,
    const std::uint8_t batch_prefix_32[32],
    std::uint8_t out_mac8[8]) {
    std::array<std::uint8_t, 16 + 8 + 32> msg{};
    std::memcpy(msg.data(), db_uuid.bytes, 16);
    write_le64(msg.data() + 16, generation_id);
    std::memcpy(msg.data() + 24, batch_prefix_32, 32);
    std::array<std::uint8_t, 32> full{};
    if (ugarit_crypto_hmac_sha256(wal_gen_key.data(), 32, msg.data(), msg.size(), full.data()) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Batch HMAC failed");
    }
    std::memcpy(out_mac8, full.data(), 8);
    return Status::Ok();
}

Status encode_watermark_with_key(
    const std::array<std::uint8_t, 32> &master_key,
    const ugarit_uuid_t &db_uuid,
    std::uint64_t generation_id,
    std::uint64_t acked_lsn,
    std::uint64_t slot_seq,
    std::uint32_t key_id,
    std::array<std::uint8_t, 64> *out_slot) {
    std::array<std::uint8_t, 32> gen_key{};
    Status st = LocalKeyStore::derive_wal_gen_key(master_key, db_uuid, generation_id, &gen_key);
    if (!st.ok()) return st;

    std::array<std::uint8_t, 64> buf{};
    std::memcpy(buf.data(), ACK_MAGIC.data(), 8);
    std::memcpy(buf.data() + 8, db_uuid.bytes, 16);
    write_le64(buf.data() + 24, generation_id);
    write_le64(buf.data() + 32, acked_lsn);
    write_le64(buf.data() + 40, slot_seq);
    write_le32(buf.data() + 48, key_id);
    write_le32(buf.data() + 52, 0U);

    std::array<std::uint8_t, 32> full_mac{};
    const ugarit_status_t hst = ugarit_crypto_hmac_sha256(gen_key.data(), 32, buf.data(), 56, full_mac.data());
    ugarit_crypto_cleanse(gen_key.data(), gen_key.size());
    if (hst != UGARIT_OK) {
        return Status::Error(hst, StatusDetail::NONE, "Watermark HMAC failed");
    }
    std::memcpy(buf.data() + 56, full_mac.data(), 8);
    *out_slot = buf;
    return Status::Ok();
}

// Verifies source segment MACs, CRCs, and LSN continuity under `source_gen` BEFORE rewriting to `new_gen`.
Status verify_and_rebind_wal_segment(
    std::vector<std::uint8_t> *bytes,
    const ugarit_uuid_t &db_uuid,
    std::uint64_t source_gen,
    std::uint64_t new_gen,
    const std::map<std::uint32_t, std::array<std::uint8_t, 32>> &source_gen_keys,
    const std::map<std::uint32_t, std::array<std::uint8_t, 32>> &new_gen_keys) {
    if (bytes->size() < 64U || std::memcmp(bytes->data(), WAL_MAGIC.data(), 8) != 0) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid WAL header in backup segment");
    }
    if (ugarit_crc32c(0U, bytes->data(), 60) != read_le32(bytes->data() + 60)) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "WAL header CRC32C mismatch in backup segment");
    }
    if (std::memcmp(bytes->data() + 16, db_uuid.bytes, 16) != 0 ||
        read_le64(bytes->data() + 32) != source_gen) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "WAL header UUID/generation mismatch in backup segment");
    }
    const std::uint64_t base_lsn = read_le64(bytes->data() + 40);
    if (base_lsn == 0ULL) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid WAL base_lsn in backup segment");
    }

    // Pass 1: strictly verify all source batch MACs, record CRCs, and LSN continuity.
    std::uint64_t expected_lsn = base_lsn;
    std::size_t pos = 64U;
    while (pos < bytes->size()) {
        if (bytes->size() - pos < 40U) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Truncated batch header in backup segment");
        }
        const std::uint8_t *bh = bytes->data() + pos;
        if (std::memcmp(bh, BATCH_MAGIC.data(), 4) != 0) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad batch magic in backup segment");
        }
        const std::uint32_t bflags = read_le32(bh + 4);
        const std::uint64_t first_lsn = read_le64(bh + 8);
        const std::uint32_t payload_bytes = read_le32(bh + 24);
        const std::uint32_t key_id = read_le32(bh + 28);
        if (bytes->size() - pos < 40U + static_cast<std::size_t>(payload_bytes)) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Truncated batch payload in backup segment");
        }

        auto skit = source_gen_keys.find(key_id);
        auto nkit = new_gen_keys.find(key_id);
        if (skit == source_gen_keys.end() || nkit == new_gen_keys.end()) {
            return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEY_NOT_FOUND,
                                 "Missing unwrapped key for key_id=" + std::to_string(key_id));
        }

        std::array<std::uint8_t, 8> expected_src_mac{};
        Status st = compute_batch_mac(skit->second, db_uuid, source_gen, bh, expected_src_mac.data());
        if (!st.ok()) return st;
        if (ugarit_crypto_ct_equal(expected_src_mac.data(), bh + 32, 8) != 1) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                 "Source WAL batch MAC verification failed (tampered backup)");
        }

        if (first_lsn != expected_lsn) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                 "LSN discontinuity in backup segment");
        }

        const bool is_att = ((bflags & WAL_BATCH_FLAG_ATTESTATION) != 0U) && (payload_bytes == 0U);
        if (!is_att) {
            if (payload_bytes == 0U) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Empty non-attestation batch");
            }
            std::size_t rpos = pos + 40U;
            const std::size_t bend = pos + 40U + static_cast<std::size_t>(payload_bytes);
            while (rpos < bend) {
                if (bend - rpos < 24U) {
                    return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Truncated record header in backup segment");
                }
                const std::uint8_t *rh = bytes->data() + rpos;
                if (std::memcmp(rh, REC_MAGIC.data(), 4) != 0) {
                    return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad record magic in backup segment");
                }
                const std::uint64_t rlsn = read_le64(rh + 4);
                const std::uint32_t rplen = read_le32(rh + 16);
                const std::uint32_t rhcrc = read_le32(rh + 20);
                if (rlsn != expected_lsn || bend - rpos < 24U + static_cast<std::size_t>(rplen) + 4U) {
                    return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Bad record LSN or length in backup segment");
                }

                std::array<std::uint8_t, 28> crc_hdr_in{};
                write_le64(crc_hdr_in.data(), source_gen);
                std::memcpy(crc_hdr_in.data() + 8, rh, 20);
                if (ugarit_crc32c(0U, crc_hdr_in.data(), crc_hdr_in.size()) != rhcrc) {
                    return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                         "Source WAL record header CRC32C mismatch");
                }

                const std::uint8_t *rpayload = rh + 24;
                const std::uint32_t rpcrc = read_le32(rpayload + rplen);
                std::array<std::uint8_t, 16> gen_lsn_le{};
                write_le64(gen_lsn_le.data(), source_gen);
                write_le64(gen_lsn_le.data() + 8, rlsn);
                std::uint32_t actual_pcrc = ugarit_crc32c(0U, gen_lsn_le.data(), 16);
                actual_pcrc = ugarit_crc32c(actual_pcrc, rpayload, rplen);
                if (actual_pcrc != rpcrc) {
                    return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                         "Source WAL record payload CRC32C mismatch");
                }
                ++expected_lsn;
                rpos += 24U + static_cast<std::size_t>(rplen) + 4U;
            }
        }
        pos += 40U + static_cast<std::size_t>(payload_bytes);
    }

    // Pass 2: rewrite header, record CRCs, and batch MACs cleanly for `new_gen`.
    write_le64(bytes->data() + 32, new_gen);
    write_le32(bytes->data() + 60, ugarit_crc32c(0U, bytes->data(), 60));

    pos = 64U;
    while (pos < bytes->size()) {
        std::uint8_t *bh = bytes->data() + pos;
        const std::uint32_t payload_bytes = read_le32(bh + 24);
        const std::uint32_t key_id = read_le32(bh + 28);
        auto nkit = new_gen_keys.find(key_id);

        std::size_t rpos = pos + 40U;
        const std::size_t bend = pos + 40U + static_cast<std::size_t>(payload_bytes);
        while (rpos < bend) {
            std::uint8_t *rh = bytes->data() + rpos;
            const std::uint64_t rlsn = read_le64(rh + 4);
            const std::uint32_t rplen = read_le32(rh + 16);

            std::array<std::uint8_t, 28> crc_hdr_in{};
            write_le64(crc_hdr_in.data(), new_gen);
            std::memcpy(crc_hdr_in.data() + 8, rh, 20);
            write_le32(rh + 20, ugarit_crc32c(0U, crc_hdr_in.data(), crc_hdr_in.size()));

            std::uint8_t *rpayload = rh + 24;
            std::array<std::uint8_t, 16> gen_lsn_le{};
            write_le64(gen_lsn_le.data(), new_gen);
            write_le64(gen_lsn_le.data() + 8, rlsn);
            std::uint32_t new_pcrc = ugarit_crc32c(0U, gen_lsn_le.data(), 16);
            new_pcrc = ugarit_crc32c(new_pcrc, rpayload, rplen);
            write_le32(rpayload + rplen, new_pcrc);

            rpos += 24U + static_cast<std::size_t>(rplen) + 4U;
        }

        Status st = compute_batch_mac(nkit->second, db_uuid, new_gen, bh, bh + 32);
        if (!st.ok()) return st;

        pos = bend;
    }
    return Status::Ok();
}

using KeyMap = std::map<std::uint32_t, std::array<std::uint8_t, 32>>;

void cleanse_keys(KeyMap &keys) {
    for (auto &[_, key] : keys) ugarit_crypto_cleanse(key.data(), key.size());
    keys.clear();
}

// A backup whose manifest was checked with its keys.
struct OpenedBackup {
    BackupManifest bm{};
    KeyMap keys;     // Master keys
    KeyMap gen_keys; // For the log of the generation of the backup

    OpenedBackup() = default;
    OpenedBackup(const OpenedBackup &) = delete;
    OpenedBackup &operator=(const OpenedBackup &) = delete;
    ~OpenedBackup() {
        cleanse_keys(keys);
        cleanse_keys(gen_keys);
    }
};

Status unwrap_master_key(KeyProvider &provider, const std::string &kek_id, const std::vector<std::uint8_t> &blob,
                         std::uint32_t key_id, std::array<std::uint8_t, 32> *out) {
    std::vector<std::uint8_t> pt;
    const Status st = provider.unwrap_key(kek_id, blob, &pt);
    const bool good = st.ok() && pt.size() == 32U;
    if (good) std::memcpy(out->data(), pt.data(), 32U);
    if (!pt.empty()) ugarit_crypto_cleanse(pt.data(), pt.size());
    return good ? Status::Ok()
                : Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE,
                                "Failed to unwrap WAL key_id=" + std::to_string(key_id));
}

Status open_backup(FileSystem &fs, const std::string &backup_dir, KeyProvider *kek_provider, OpenedBackup *out) {
    if (kek_provider == nullptr) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE,
                             "KEK provider unavailable for restore");
    }
    BackupManifest &bm = out->bm;
    Status st = BackupStore::load_backup_manifest(fs, backup_dir, &bm);
    if (!st.ok()) return st;
    for (const auto &wk : bm.wrapped_keys) {
        st = unwrap_master_key(*kek_provider, wk.kek_id, wk.wrapped_blob, wk.key_id, &out->keys[wk.key_id]);
        if (!st.ok()) return st;
    }

    // Verify the keyed HMAC of the manifest before trusting any digest or segment.
    const auto active_it = out->keys.find(bm.active_key_id);
    if (active_it == out->keys.end()) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEY_NOT_FOUND,
                             "Active key missing from unwrapped backup keys");
    }
    if (bm.manifest_hmac_hex.empty()) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Backup manifest missing keyed HMAC");
    }
    std::string expected_hmac_hex;
    st = compute_backup_manifest_hmac(active_it->second, bm, serialize_backup_manifest_body(bm), &expected_hmac_hex);
    if (!st.ok()) return st;
    std::vector<std::uint8_t> got_mac;
    std::vector<std::uint8_t> exp_mac;
    if (!hex_to_bytes(bm.manifest_hmac_hex, &got_mac) || !hex_to_bytes(expected_hmac_hex, &exp_mac) ||
        got_mac.size() != 32U || exp_mac.size() != 32U ||
        ugarit_crypto_ct_equal(got_mac.data(), exp_mac.data(), 32U) != 1) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Backup manifest HMAC verification failed");
    }
    for (const auto &[kid, mk] : out->keys) {
        st = LocalKeyStore::derive_wal_gen_key(mk, bm.db_uuid, bm.source_generation_id, &out->gen_keys[kid]);
        if (!st.ok()) return st;
    }
    return Status::Ok();
}

// Reads the page file of a backup and checks it. With a folder it also writes it there.
Status read_backup_pages(FileSystem &fs, const std::string &backup_dir, const OpenedBackup &backup, const std::string &dir, const std::string &filename) {
    const BackupManifest &bm = backup.bm;
    const std::string path = join_path(backup_dir, bm.pages_file);
    PagePackResult read;
    Status st;
    if (bm.pages_packed_bytes == 0U) {
        st = hash_or_copy_file(fs, path, dir, filename, &read.sha256_hex, &read.bytes);
    } else {
        const auto key = [&](std::uint32_t id, std::string_view purpose, PageKey *out) {
            const auto master = backup.keys.find(id);
            if (master == backup.keys.end()) return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEY_NOT_FOUND, "The backup has no key " + std::to_string(id));
            out->id = id;
            return LocalKeyStore::derive_data_key(master->second, bm.db_uuid, purpose, &out->bytes);
        };
        st = unpack_pages(fs, path, dir, filename, bm.db_uuid, key, &read);
    }
    if (st.ok() && (read.sha256_hex != bm.pages_sha256 || read.bytes != bm.pages_bytes || read.packed_bytes != bm.pages_packed_bytes)) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Backup page file SHA-256 mismatch");
    }
    return st;
}

Status read_backup_checkpoint(FileSystem &fs, const std::string &backup_dir, const OpenedBackup &backup,
                              std::vector<std::uint8_t> *out) {
    const BackupManifest &bm = backup.bm;
    out->clear();
    if (bm.checkpoint_lsn == 0U || bm.checkpoint_file.empty()) return Status::Ok();
    Status st = read_entire_file(fs, join_path(backup_dir, bm.checkpoint_file), out);
    if (!st.ok()) return st;
    std::string sha;
    st = sha256_hex_bytes(*out, &sha);
    if (!st.ok() || sha != bm.checkpoint_sha256) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Backup checkpoint SHA-256 mismatch");
    }
    return bm.pages_file.empty() ? Status::Ok() : read_backup_pages(fs, backup_dir, backup, {}, {});
}

// A log file that a restore reads.
struct LogFile {
    std::string path;
    std::string name;
    std::uint64_t seg_num = 0;
    std::uint64_t base_lsn = 0;
    std::uint64_t end_lsn = 0;
    std::uint64_t kept_bytes = 0; // The rest is after the target of the restore.
    std::string sha256_hex;       // Of the file
};

// Walks a checked segment up to the first transaction after the target.
void find_target(const std::vector<std::uint8_t> &bytes, const RestoreOptions &opts, LogFile *file,
                 std::uint64_t *last_commit_us, bool *reached) {
    std::size_t pos = 64U;
    file->base_lsn = read_le64(bytes.data() + 40);
    file->end_lsn = file->base_lsn - 1U;
    while (pos < bytes.size()) {
        const std::uint32_t payload_bytes = read_le32(bytes.data() + pos + 24);
        const std::size_t end = pos + 40U + payload_bytes;
        std::uint64_t last_lsn = file->end_lsn;
        std::uint64_t commit_us = 0;
        for (std::size_t r = pos + 40U; r < end;) {
            const std::uint8_t *rh = bytes.data() + r;
            const std::uint32_t rplen = read_le32(rh + 16);
            last_lsn = read_le64(rh + 4);
            // The time of the commit, and in a cluster also the term and the index
            if ((rplen == 20U || rplen == 36U) && rh[24] == static_cast<std::uint8_t>(WalRecordType::COMMIT) && rh[25] == 0U) {
                commit_us = read_le64(rh + 36);
            }
            r += 24U + static_cast<std::size_t>(rplen) + 4U;
        }
        if ((opts.target_lsn && last_lsn > *opts.target_lsn) ||
            (opts.target_time_us && commit_us > *opts.target_time_us)) {
            *reached = true;
            break;
        }
        file->end_lsn = last_lsn;
        if (commit_us != 0U) *last_commit_us = commit_us;
        pos = end;
    }
    file->kept_bytes = pos;
}

std::string archive_key_name(std::uint64_t generation_id, std::uint32_t key_id) {
    return "key-" + std::to_string(generation_id) + "-" + std::to_string(key_id) + ".wrapped";
}

// Keyed, so that nobody without the keys can change an archived segment.
Status archive_mac(const std::array<std::uint8_t, 32> &master_key, const ugarit_uuid_t &db_uuid,
                   std::uint64_t generation_id, std::uint64_t seg_num, const std::vector<std::uint8_t> &segment,
                   std::string *out_hex) {
    static constexpr char kLabel[24] = "ugarit-log-archive-key1";
    std::array<std::uint8_t, 24 + 16 + 16> ctx{};
    std::memcpy(ctx.data(), kLabel, 24);
    std::memcpy(ctx.data() + 24, db_uuid.bytes, 16);
    write_le64(ctx.data() + 40, generation_id);
    write_le64(ctx.data() + 48, seg_num);
    std::array<std::uint8_t, 32> key{};
    std::array<std::uint8_t, 32> mac{};
    ugarit_status_t code = ugarit_crypto_hmac_sha256(master_key.data(), 32, ctx.data(), ctx.size(), key.data());
    if (code == UGARIT_OK) {
        code = ugarit_crypto_hmac_sha256(key.data(), 32, segment.data(), segment.size(), mac.data());
    }
    ugarit_crypto_cleanse(key.data(), key.size());
    if (code != UGARIT_OK) return Status::Error(code, StatusDetail::NONE, "Archive HMAC failed");
    *out_hex = to_lower_hex(mac.data(), mac.size());
    return Status::Ok();
}

std::string text_of(const std::vector<std::uint8_t> &bytes) { return std::string(bytes.begin(), bytes.end()); }

// "<key id> <hex>" or "<kek id>\n<hex>": the last word, and what is before it.
bool split_last(const std::string &text, char separator, std::string *head, std::vector<std::uint8_t> *tail) {
    const auto at = text.rfind(separator);
    if (at == std::string::npos || at == 0U) return false;
    *head = text.substr(0, at);
    return hex_to_bytes(text.substr(at + 1U), tail) && !tail->empty();
}

Status corrupt_archive(const std::string &name) {
    return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Archived log file is damaged: " + name);
}

Status load_archive_key(FileSystem &fs, const std::string &folder, KeyProvider &provider, std::uint32_t key_id,
                        OpenedBackup *backup) {
    if (backup->keys.contains(key_id)) return Status::Ok();
    const auto name = archive_key_name(backup->bm.source_generation_id, key_id);
    std::vector<std::uint8_t> bytes, blob;
    Status st = read_entire_file(fs, join_path(folder, name), &bytes);
    if (!st.ok()) return st;
    std::string kek_id;
    if (!split_last(text_of(bytes), '\n', &kek_id, &blob)) return corrupt_archive(name);
    std::array<std::uint8_t, 32> key{};
    st = unwrap_master_key(provider, kek_id, blob, key_id, &key);
    if (st.ok()) {
        st = LocalKeyStore::derive_wal_gen_key(key, backup->bm.db_uuid, backup->bm.source_generation_id,
                                               &backup->gen_keys[key_id]);
    }
    if (st.ok()) backup->keys[key_id] = key;
    ugarit_crypto_cleanse(key.data(), key.size());
    return st;
}

std::set<std::uint32_t> segment_key_ids(const std::vector<std::uint8_t> &bytes) {
    std::set<std::uint32_t> out;
    std::size_t pos = 64U;
    while (pos + 40U <= bytes.size() && std::memcmp(bytes.data() + pos, BATCH_MAGIC.data(), 4) == 0) {
        out.insert(read_le32(bytes.data() + pos + 28));
        const std::size_t payload_bytes = read_le32(bytes.data() + pos + 24);
        if (bytes.size() - pos < 40U + payload_bytes) break;
        pos += 40U + payload_bytes;
    }
    return out;
}

// Reads a segment of the archive and checks that this database wrote it.
Status read_archived(FileSystem &fs, const std::string &folder, KeyProvider &provider, const LogFile &file,
                     OpenedBackup *backup, std::vector<std::uint8_t> *out) {
    Status st = read_entire_file(fs, file.path, out);
    if (!st.ok()) return st;
    std::vector<std::uint8_t> sidecar, mac, expected;
    st = read_entire_file(fs, file.path + ".hmac", &sidecar);
    if (!st.ok()) return st;
    std::string id_text;
    std::uint64_t key_id = 0;
    std::size_t at = 0;
    if (!split_last(text_of(sidecar), ' ', &id_text, &mac) || !parse_json_u64(id_text, &at, &key_id) ||
        at != id_text.size() || key_id > UINT32_MAX || mac.size() != 32U) {
        return corrupt_archive(file.name);
    }
    st = load_archive_key(fs, folder, provider, static_cast<std::uint32_t>(key_id), backup);
    if (!st.ok()) return st;
    std::string hex;
    st = archive_mac(backup->keys.at(static_cast<std::uint32_t>(key_id)), backup->bm.db_uuid,
                     backup->bm.source_generation_id, file.seg_num, *out, &hex);
    if (!st.ok()) return st;
    if (!hex_to_bytes(hex, &expected) || ugarit_crypto_ct_equal(mac.data(), expected.data(), 32U) != 1) {
        return corrupt_archive(file.name);
    }
    for (const auto id : segment_key_ids(*out)) {
        st = load_archive_key(fs, folder, provider, id, backup);
        if (!st.ok()) return st;
    }
    return Status::Ok();
}

// Checks all log that the restore needs, one file at a time, and finds where it ends.
Status plan_log(FileSystem &fs, const std::string &backup_dir, KeyProvider &provider, const RestoreOptions &opts,
                OpenedBackup *backup, std::vector<LogFile> *out, std::uint64_t *newest_generation,
                std::uint64_t *last_commit_us) {
    const BackupManifest &bm = backup->bm;
    if (opts.target_lsn && *opts.target_lsn < bm.checkpoint_lsn) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "The log position is before the backup, which starts at " + std::to_string(bm.checkpoint_lsn));
    }
    // The backup was made during this second.
    if (opts.target_time_us && *opts.target_time_us / 1000000U <= bm.created_epoch_s) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "The time is before the end of the backup. Use an older backup");
    }
    bool reached = false;
    std::vector<std::uint8_t> bytes;
    const auto add = [&](LogFile file) {
        Status st = sha256_hex_bytes(bytes, &file.sha256_hex);
        if (!st.ok()) return st;
        // With the same generation on both sides this only checks.
        st = verify_and_rebind_wal_segment(&bytes, bm.db_uuid, bm.source_generation_id, bm.source_generation_id,
                                           backup->gen_keys, backup->gen_keys);
        if (!st.ok()) return st;
        const auto expected_end = file.end_lsn;
        find_target(bytes, opts, &file, last_commit_us, &reached);
        if (!reached && expected_end != 0U && file.end_lsn != expected_end) return corrupt_archive(file.name);
        if (!reached || file.end_lsn >= file.base_lsn) out->push_back(std::move(file));
        return Status::Ok();
    };
    for (const auto &seg : bm.segments) {
        if (reached) break;
        LogFile file{join_path(backup_dir, seg.filename), seg.filename, seg.seg_num, seg.base_lsn, seg.end_lsn, 0U, {}};
        Status st = read_entire_file(fs, file.path, &bytes);
        if (!st.ok()) return st;
        std::string actual_sha;
        st = sha256_hex_bytes(bytes, &actual_sha);
        if (!st.ok() || actual_sha != seg.sha256_hex) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                 "Backup segment SHA-256 mismatch: " + seg.filename);
        }
        st = add(std::move(file));
        if (!st.ok()) return st;
    }
    if (opts.archive_dir.empty()) return Status::Ok();

    const auto folder = BackupStore::archive_folder(opts.archive_dir, bm.db_uuid);
    std::vector<std::string> names;
    Status st = fs.list_dir(folder, &names);
    if (!st.ok()) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "The archive has no log of this database: " + folder);
    }
    std::map<std::uint64_t, std::string> files;
    for (const auto &name : names) {
        std::uint64_t generation = 0, seg_num = 0;
        if (!parse_wal_filename(name, &generation, &seg_num)) continue;
        *newest_generation = std::max(*newest_generation, generation);
        if (generation == bm.source_generation_id) files[seg_num] = name;
    }
    // The newest file that starts at or before the end of the backup holds the next record.
    std::uint64_t next_lsn = bm.last_durable_lsn + 1U;
    std::uint64_t next_seg = bm.segments.empty() ? 0U : bm.segments.back().seg_num + 1U;
    if (next_seg == 0U) {
        for (const auto &[seg_num, name] : files) {
            std::unique_ptr<FileHandle> fh;
            std::array<std::uint8_t, 64> header{};
            std::size_t got = 0;
            st = fs.open(join_path(folder, name), OpenOptions{.read = true}, &fh);
            if (st.ok()) st = fh->pread(0, header.data(), header.size(), &got);
            if (!st.ok()) return st;
            if (got != header.size()) return corrupt_archive(name);
            if (read_le64(header.data() + 40) > next_lsn) break;
            next_seg = seg_num;
        }
        if (next_seg == 0U && !files.empty()) next_seg = files.begin()->first;
    }
    for (auto it = files.lower_bound(next_seg); it != files.end() && !reached; ++it, ++next_seg) {
        LogFile file{join_path(folder, it->second), it->second, it->first, 0U, 0U, 0U, {}};
        st = read_archived(fs, folder, provider, file, backup, &bytes);
        if (!st.ok()) return st;
        const std::uint64_t base = bytes.size() < 64U ? 0U : read_le64(bytes.data() + 40);
        if (it->first != next_seg || base > next_lsn || (!out->empty() && base != next_lsn)) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                 "The archive has no log file with the position " + std::to_string(next_lsn));
        }
        st = add(std::move(file));
        if (!st.ok()) return st;
        if (!out->empty()) next_lsn = std::max(next_lsn, out->back().end_lsn + 1U);
    }
    return Status::Ok();
}

bool is_pages_file(const std::string &name) {
    return name.starts_with("pages-") && (name.ends_with(".dat") || name.ends_with(".dat.new") || name.ends_with(".dat.tmp"));
}

bool is_prior_gen_wal_or_ckpt(const std::string &name, std::uint64_t new_gen) {
    std::uint64_t g = 0;
    std::uint64_t s = 0;
    if (parse_wal_filename(name, &g, &s)) {
        return g != new_gen;
    }
    const std::string new_ckpt_prefix = "checkpoint-" + std::to_string(new_gen) + "-";
    if (name.rfind("checkpoint-", 0) == 0 && name.rfind(new_ckpt_prefix, 0) != 0) {
        return true;
    }
    if (is_pages_file(name)) return !name.starts_with(CheckpointStore::format_pages_filename(new_gen));
    return false;
}

Status measure_quarantine_bytes(FileSystem &fs, const std::string &data_dir, std::uint64_t *out_bytes) {
    *out_bytes = 0;
    const std::string qroot = join_path(data_dir, "quarantine");
    bool q_exists = false;
    Status st = fs.exists(qroot, &q_exists);
    if (!st.ok() || !q_exists) return Status::Ok();

    std::vector<std::string> subdirs;
    st = fs.list_dir(qroot, &subdirs);
    if (!st.ok()) return Status::Ok();

    for (const auto &sd : subdirs) {
        const std::string sdir = join_path(qroot, sd);
        std::vector<std::string> files;
        if (!fs.list_dir(sdir, &files).ok()) continue;
        for (const auto &f : files) {
            std::unique_ptr<FileHandle> fh;
            if (fs.open(join_path(sdir, f), OpenOptions{.read = true}, &fh).ok()) {
                std::uint64_t sz = 0;
                if (fh->file_size(&sz).ok()) {
                    *out_bytes += sz;
                }
                (void)fh->close();
            }
        }
    }
    return Status::Ok();
}

} // namespace

Status BackupStore::create_backup(FileSystem &fs,
                                WalEngine *wal,
                                const std::string &source_data_dir,
                                const std::string &backup_dir,
                                const LocalKeyStore &keystore,
                                KeyProvider *kek_provider,
                                const std::string &kek_id,
                                const BackupOptions &opts,
                                BackupManifest *out_manifest) {
    if (wal == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "WalEngine pointer must not be null during backup");
    }
    if (kek_provider == nullptr || kek_id.empty()) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE,
                             "KEK provider unavailable for backup");
    }

    Status st = wal->seal_active_segment();
    if (!st.ok()) return st;

    // Not read from the file, which the engine may replace at any time.
    const Manifest manifest = wal->manifest();

    st = fs.create_directories(backup_dir);
    if (!st.ok()) return st;

    // Prevent mixing backups from different databases in the same directory.
    bool existing_bkp = false;
    if (fs.exists(join_path(backup_dir, "backup_manifest.json"), &existing_bkp).ok() && existing_bkp) {
        BackupManifest prev_bm{};
        st = load_backup_manifest(fs, backup_dir, &prev_bm);
        if (!st.ok()) return st;
        if (std::memcmp(prev_bm.db_uuid.bytes, manifest.db_uuid.bytes, 16) != 0) {
            return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE,
                                 "Backup directory already holds a different database UUID");
        }
    }

    BackupManifest bm{};
    bm.format_version = manifest.format_version;
    bm.db_uuid = manifest.db_uuid;
    bm.source_generation_id = manifest.generation_id;
    bm.checkpoint_lsn = manifest.checkpoint_lsn;
    bm.active_key_id = manifest.active_key_id;
    bm.kek_id = kek_id;
    bm.created_epoch_s = opts.now_epoch_s;

    if (manifest.checkpoint_lsn > 0) {
        CheckpointMeta ck_meta{};
        std::vector<std::uint8_t> ck_payload;
        st = CheckpointStore::load_checkpoint(fs, source_data_dir, manifest, &ck_meta, &ck_payload);
        if (!st.ok()) return st;

        st = write_atomic_file(
            fs, backup_dir, ck_meta.filename,
            ck_payload.empty() ? nullptr : ck_payload.data(), ck_payload.size());
        if (!st.ok()) return st;

        bm.checkpoint_file = ck_meta.filename;
        bm.checkpoint_sha256 = ck_meta.sha256_hex;
        bm.checkpoint_bytes = ck_meta.payload_bytes;
        bm.last_durable_lsn = std::max(bm.last_durable_lsn, manifest.checkpoint_lsn);
        if (manifest.format_version == 2U) {
            // With its own name, so that an earlier backup in the folder is whole until this one is.
            const std::string name = "pages-" + std::to_string(manifest.generation_id) + "-" + std::to_string(manifest.checkpoint_lsn) + ".dat";
            const std::string pages = join_path(source_data_dir, CheckpointStore::format_pages_filename(manifest.generation_id));
            if (opts.compress) {
                const auto key = [&](std::uint32_t id, std::string_view purpose, PageKey *out) {
                    std::array<std::uint8_t, 32> master{};
                    Status found = keystore.get_master_key(id, &master);
                    if (found.ok()) found = LocalKeyStore::derive_data_key(master, manifest.db_uuid, purpose, &out->bytes);
                    ugarit_crypto_cleanse(master.data(), master.size());
                    out->id = id;
                    return found;
                };
                PagePackResult packed;
                st = pack_pages(fs, pages, backup_dir, name, manifest.db_uuid, manifest.active_key_id, key, &packed);
                bm.pages_sha256 = packed.sha256_hex;
                bm.pages_bytes = packed.bytes;
                bm.pages_packed_bytes = packed.packed_bytes;
            } else {
                st = hash_or_copy_file(fs, pages, backup_dir, name, &bm.pages_sha256, &bm.pages_bytes);
            }
            if (!st.ok()) return st;
            bm.pages_file = name;
        }
    }

    std::set<std::uint32_t> referenced_key_ids;
    referenced_key_ids.insert(manifest.active_key_id);
    for (const auto &entry : manifest.wal_key_ring) {
        referenced_key_ids.insert(entry.key_id);
    }

    for (const auto &seg : manifest.sealed_segments) {
        if (manifest.checkpoint_lsn > 0 && seg.end_lsn <= manifest.checkpoint_lsn) {
            continue;
        }
        std::string seg_name = WalEngine::format_segment_filename(manifest.generation_id, seg.seg_num);
        std::vector<std::uint8_t> seg_bytes;
        st = read_entire_file(fs, join_path(source_data_dir, seg_name), &seg_bytes);
        if (!st.ok()) return st;

        std::string actual_sha;
        st = sha256_hex_bytes(seg_bytes, &actual_sha);
        if (!st.ok()) return st;
        if (!seg.sha256_hex.empty() && actual_sha != seg.sha256_hex) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                 "Segment SHA-256 mismatch during backup: " + seg_name);
        }

        std::size_t pos = 64U;
        while (pos + 40U <= seg_bytes.size()) {
            if (std::memcmp(seg_bytes.data() + pos, BATCH_MAGIC.data(), 4) != 0) break;
            const std::uint32_t pbytes = read_le32(seg_bytes.data() + pos + 24);
            const std::uint32_t kid = read_le32(seg_bytes.data() + pos + 28);
            referenced_key_ids.insert(kid);
            if (seg_bytes.size() - pos < 40U + static_cast<std::size_t>(pbytes)) break;
            pos += 40U + static_cast<std::size_t>(pbytes);
        }

        st = write_atomic_file(fs, backup_dir, seg_name, seg_bytes.data(), seg_bytes.size());
        if (!st.ok()) return st;

        BackupSegmentInfo bseg{};
        bseg.filename = seg_name;
        bseg.seg_num = seg.seg_num;
        bseg.base_lsn = seg.base_lsn;
        bseg.end_lsn = seg.end_lsn;
        bseg.bytes = seg_bytes.size();
        bseg.sha256_hex = actual_sha;
        bm.segments.push_back(std::move(bseg));
        bm.last_durable_lsn = std::max(bm.last_durable_lsn, seg.end_lsn);
    }

    std::array<std::uint8_t, 32> active_mk{};
    bool have_active_mk = false;

    for (std::uint32_t kid : referenced_key_ids) {
        std::array<std::uint8_t, 32> mk{};
        st = keystore.get_master_key(kid, &mk);
        if (!st.ok()) {
            if (have_active_mk) ugarit_crypto_cleanse(active_mk.data(), active_mk.size());
            return st;
        }
        if (kid == bm.active_key_id) {
            active_mk = mk;
            have_active_mk = true;
        }
        std::vector<std::uint8_t> pt(mk.begin(), mk.end());
        ugarit_crypto_cleanse(mk.data(), mk.size());

        std::vector<std::uint8_t> wrapped;
        st = kek_provider->wrap_key(kek_id, pt, &wrapped);
        ugarit_crypto_cleanse(pt.data(), pt.size());
        if (!st.ok()) {
            if (have_active_mk) ugarit_crypto_cleanse(active_mk.data(), active_mk.size());
            return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE,
                                 "Failed to wrap WAL master key with KEK: " + st.message);
        }

        BackupWrappedKey wk{};
        wk.key_id = kid;
        wk.kek_id = kek_id;
        wk.wrapped_blob = std::move(wrapped);
        bm.wrapped_keys.push_back(std::move(wk));
    }

    if (!have_active_mk) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEY_NOT_FOUND,
                             "Active WAL key missing during backup");
    }
    const std::string body = serialize_backup_manifest_body(bm);
    st = compute_backup_manifest_hmac(active_mk, bm, body, &bm.manifest_hmac_hex);
    ugarit_crypto_cleanse(active_mk.data(), active_mk.size());
    if (!st.ok()) return st;

    std::string serialized = serialize_backup_manifest(bm);
    st = write_atomic_file(
        fs, backup_dir, "backup_manifest.json",
        reinterpret_cast<const std::uint8_t *>(serialized.data()), serialized.size());
    if (!st.ok()) return st;

    // The page files of earlier backups belong to no manifest any more.
    std::vector<std::string> names;
    if (!bm.pages_file.empty() && fs.list_dir(backup_dir, &names).ok()) {
        for (const auto &name : names) {
            if (is_pages_file(name) && name != bm.pages_file) (void)fs.remove_file(join_path(backup_dir, name));
        }
    }

    if (out_manifest != nullptr) {
        *out_manifest = std::move(bm);
    }
    return Status::Ok();
}

Status BackupStore::load_backup_manifest(FileSystem &fs,
                                         const std::string &backup_dir,
                                         BackupManifest *out_manifest) {
    if (out_manifest == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "out_manifest is null");
    }
    std::vector<std::uint8_t> bytes;
    Status st = read_entire_file(fs, join_path(backup_dir, "backup_manifest.json"), &bytes);
    if (!st.ok()) return st;
    std::string json(bytes.begin(), bytes.end());
    return parse_backup_manifest(json, out_manifest);
}

Status BackupStore::restore(FileSystem &fs,
                            const std::string &backup_dir,
                            const std::string &target_data_dir,
                            KeyProvider *kek_provider,
                            const RestoreOptions &opts,
                            RestoreResult *out_result) {
    OpenedBackup backup;
    Status st = open_backup(fs, backup_dir, kek_provider, &backup);
    if (!st.ok()) return st;
    const BackupManifest &bm = backup.bm;

    // Verify everything BEFORE touching target_data_dir.
    std::vector<std::uint8_t> ck_payload;
    st = read_backup_checkpoint(fs, backup_dir, backup, &ck_payload);
    if (!st.ok()) return st;
    std::vector<LogFile> logs;
    std::uint64_t newest_gen = bm.source_generation_id;
    std::uint64_t last_commit_us = 0;
    st = plan_log(fs, backup_dir, *kek_provider, opts, &backup, &logs, &newest_gen, &last_commit_us);
    if (!st.ok()) return st;
    std::uint64_t required_bytes = 65536ULL + ck_payload.size() + bm.pages_bytes;
    std::uint64_t restored_lsn = bm.checkpoint_lsn;
    for (const auto &file : logs) {
        required_bytes += file.kept_bytes;
        restored_lsn = std::max(restored_lsn, file.end_lsn);
    }

    st = fs.create_directories(target_data_dir);
    if (!st.ok()) return st;

    std::unique_ptr<DirLock> dir_lock;
    st = fs.acquire_data_dir_lock(target_data_dir, &dir_lock);
    if (!st.ok()) return st;

    std::uint64_t avail_bytes = 0;
    st = fs.free_space(target_data_dir, &avail_bytes);
    if (!st.ok()) return st;
    if (avail_bytes < required_bytes) {
        return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE,
                             "Insufficient free space in target data directory for restore");
    }

    bool prior_exists = false;
    (void)fs.exists(join_path(target_data_dir, "manifest.json"), &prior_exists);
    std::uint64_t prior_gen = 0;
    std::vector<std::uint8_t> prior_manifest_bytes;
    if (prior_exists) {
        Manifest prior_manifest{};
        if (ManifestStore::load(&fs, target_data_dir, &prior_manifest).ok()) {
            prior_gen = prior_manifest.generation_id;
        }
        (void)read_entire_file(fs, join_path(target_data_dir, "manifest.json"), &prior_manifest_bytes);
    }

    const std::uint64_t new_gen = std::max(prior_gen, newest_gen) + 1ULL;

    std::vector<std::string> prior_wal_ckpt_files;
    std::uint64_t prior_total_bytes = prior_manifest_bytes.size();
    std::vector<std::string> existing_entries;
    if (fs.list_dir(target_data_dir, &existing_entries).ok()) {
        for (const auto &name : existing_entries) {
            if (is_prior_gen_wal_or_ckpt(name, new_gen)) {
                prior_wal_ckpt_files.push_back(name);
                std::unique_ptr<FileHandle> fh;
                if (fs.open(join_path(target_data_dir, name), OpenOptions{.read = true}, &fh).ok()) {
                    std::uint64_t sz = 0;
                    if (fh->file_size(&sz).ok()) prior_total_bytes += sz;
                    (void)fh->close();
                }
            }
        }
    }

    if (!opts.discard_previous && (!prior_wal_ckpt_files.empty() || !prior_manifest_bytes.empty())) {
        std::uint64_t current_q_bytes = 0;
        (void)measure_quarantine_bytes(fs, target_data_dir, &current_q_bytes);
        if (current_q_bytes + prior_total_bytes > opts.max_quarantine_bytes) {
            return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE,
                                 "Quarantine cap max_quarantine_bytes exceeded");
        }
    }

    // The old key store is replaced before the old files move, and without it nobody can read them.
    const std::uint64_t label_gen = prior_gen > 0 ? prior_gen : 1ULL;
    const std::string q_name = "gen-" + std::to_string(label_gen) + "-" + std::to_string(opts.now_epoch_s);
    const std::string qroot = join_path(target_data_dir, "quarantine");
    const std::string qsub = join_path(qroot, q_name);
    std::uint64_t quarantined_bytes = 0;
    bool old_keys = false;
    (void)fs.exists(join_path(target_data_dir, "keystore.dat"), &old_keys);
    if (!opts.discard_previous && old_keys && (!prior_wal_ckpt_files.empty() || !prior_manifest_bytes.empty())) {
        st = fs.create_directories(qsub);
        if (st.ok()) st = fs.sync_dir(target_data_dir);
        if (st.ok()) st = fs.sync_dir(qroot);
        std::vector<std::uint8_t> bytes;
        if (st.ok()) st = read_entire_file(fs, join_path(target_data_dir, "keystore.dat"), &bytes);
        if (st.ok()) st = write_atomic_file(fs, qsub, "keystore.dat", bytes.data(), bytes.size());
        quarantined_bytes += bytes.size();
        if (!bytes.empty()) ugarit_crypto_cleanse(bytes.data(), bytes.size());
        if (!st.ok()) return st;
    }

    KeyMap new_gen_keys;
    struct NewKeysGuard {
        KeyMap &keys;
        ~NewKeysGuard() { cleanse_keys(keys); }
    } new_keys_guard{new_gen_keys};
    for (const auto &[kid, mk] : backup.keys) {
        st = LocalKeyStore::derive_wal_gen_key(mk, bm.db_uuid, new_gen, &new_gen_keys[kid]);
        if (!st.ok()) return st;
    }
    std::vector<SealedSegmentInfo> new_sealed;

    // PHASE 1 (Pre-commit): Stage all new-generation files with `.new` suffix.
    // Nothing belonging to prior_gen is modified, visible as active WAL, or removed yet!
    std::vector<std::string> staged_new_files;
    if (bm.checkpoint_lsn > 0 && !bm.checkpoint_file.empty()) {
        std::string new_ck_file = CheckpointStore::format_checkpoint_filename(new_gen, bm.checkpoint_lsn);
        st = write_atomic_file(
            fs, target_data_dir, new_ck_file + ".new",
            ck_payload.empty() ? nullptr : ck_payload.data(), ck_payload.size());
        if (!st.ok()) return st;
        staged_new_files.push_back(new_ck_file);
        st = write_atomic_file(
            fs, target_data_dir, new_ck_file + ".sha256.new",
            reinterpret_cast<const std::uint8_t *>(bm.checkpoint_sha256.data()),
            bm.checkpoint_sha256.size());
        if (!st.ok()) return st;
        staged_new_files.push_back(new_ck_file + ".sha256");
        if (!bm.pages_file.empty()) {
            const std::string name = CheckpointStore::format_pages_filename(new_gen);
            st = read_backup_pages(fs, backup_dir, backup, target_data_dir, name + ".new");
            if (!st.ok()) return st;
            staged_new_files.push_back(name);
        }
    }

    for (const auto &file : logs) {
        std::vector<std::uint8_t> bytes;
        st = read_entire_file(fs, file.path, &bytes);
        if (!st.ok()) return st;
        std::string sha;
        st = sha256_hex_bytes(bytes, &sha);
        if (!st.ok()) return st;
        if (sha != file.sha256_hex) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Log file changed during restore: " + file.name);
        }
        st = verify_and_rebind_wal_segment(&bytes, bm.db_uuid, bm.source_generation_id, new_gen,
                                           backup.gen_keys, new_gen_keys);
        if (!st.ok()) return st;
        bytes.resize(static_cast<std::size_t>(file.kept_bytes));
        st = sha256_hex_bytes(bytes, &sha);
        if (!st.ok()) return st;
        const std::string new_seg_name = WalEngine::format_segment_filename(new_gen, file.seg_num);
        st = write_atomic_file(fs, target_data_dir, new_seg_name + ".new", bytes.data(), bytes.size());
        if (!st.ok()) return st;
        staged_new_files.push_back(new_seg_name);
        new_sealed.push_back(SealedSegmentInfo{file.seg_num, file.base_lsn, file.end_lsn, sha});
    }

    // Build new keystore in an isolated staging subdirectory and stage as keystore.bin.new.
    std::vector<KeyRingEntry> new_ring;
    {
        const std::string stage_dir = join_path(target_data_dir, ".restore_stage");
        st = fs.create_directories(stage_dir);
        if (!st.ok()) return st;
        (void)fs.sync_dir(target_data_dir);

        LocalKeyStore stage_ks(&fs, stage_dir, opts.keystore_protection);
        KeyRingEntry init_entry{};
        st = stage_ks.init_fresh(bm.db_uuid, new_gen, &init_entry);
        if (!st.ok()) return st;
        std::set<std::uint32_t> keep_kids;
        std::vector<std::uint32_t> ring_key_ids;
        for (const auto &[kid, mk] : backup.keys) {
            st = stage_ks.import_master_key(kid, mk, true);
            if (!st.ok()) return st;
            keep_kids.insert(kid);
            ring_key_ids.push_back(kid);
        }
        if (keep_kids.find(1U) == keep_kids.end()) {
            (void)stage_ks.prune_retired_keys(bm.active_key_id, keep_kids);
        }
        st = stage_ks.recompute_ring_kcvs(bm.db_uuid, new_gen, ring_key_ids, &new_ring);
        if (!st.ok()) return st;

        std::vector<std::uint8_t> ks_bytes;
        st = read_entire_file(fs, join_path(stage_dir, "keystore.dat"), &ks_bytes);
        if (!st.ok()) return st;
        const std::string ks_staged_name = "keystore-" + std::to_string(new_gen) + ".dat.new";
        st = write_atomic_file(fs, target_data_dir, ks_staged_name, ks_bytes.data(), ks_bytes.size());
        ugarit_crypto_cleanse(ks_bytes.data(), ks_bytes.size());
        (void)fs.remove_file(join_path(stage_dir, "keystore.dat"));
        (void)fs.sync_dir(stage_dir);
        if (!st.ok()) return st;
    }

    // Stage watermark slots as wal_acked.slot0.new / slot1.new.
    for (int s = 0; s < 2; ++s) {
        std::array<std::uint8_t, 64> slot{};
        st = encode_watermark_with_key(
            backup.keys.at(bm.active_key_id), bm.db_uuid, new_gen,
            restored_lsn, static_cast<std::uint64_t>(s),
            bm.active_key_id, &slot);
        if (!st.ok()) return st;
        st = write_atomic_file(
            fs, target_data_dir,
            "wal_acked-" + std::to_string(new_gen) + ".slot" + std::to_string(s) + ".new",
            slot.data(), slot.size());
        if (!st.ok()) return st;
    }

    // PHASE 2 (Commit Point): Atomically publish manifest.json pointing to new_gen!
    Manifest restored_manifest{};
    restored_manifest.format_version = bm.format_version;
    restored_manifest.db_uuid = bm.db_uuid;
    restored_manifest.generation_id = new_gen;
    restored_manifest.checkpoint_lsn = bm.checkpoint_lsn;
    restored_manifest.checkpoint_sha256 = bm.checkpoint_sha256;
    restored_manifest.clean_shutdown = true;
    restored_manifest.active_key_id = bm.active_key_id;
    restored_manifest.wal_key_ring = std::move(new_ring);
    restored_manifest.sealed_segments = std::move(new_sealed);

    st = ManifestStore::publish(&fs, target_data_dir, restored_manifest);
    if (!st.ok()) return st;

    // PHASE 3 (Post-commit): Promote all .new files and quarantine or discard prior_gen files.
    for (const auto &fname : staged_new_files) {
        st = fs.atomic_replace(join_path(target_data_dir, fname + ".new"),
                               join_path(target_data_dir, fname));
        if (!st.ok()) return st;
    }
    st = fs.atomic_replace(
        join_path(target_data_dir, "keystore-" + std::to_string(new_gen) + ".dat.new"),
        join_path(target_data_dir, "keystore.dat"));
    if (!st.ok()) return st;
    for (int s = 0; s < 2; ++s) {
        st = fs.atomic_replace(
            join_path(target_data_dir,
                      "wal_acked-" + std::to_string(new_gen) + ".slot" + std::to_string(s) + ".new"),
            join_path(target_data_dir, "wal_acked.slot" + std::to_string(s)));
        if (!st.ok()) return st;
    }
    st = fs.sync_dir(target_data_dir);
    if (!st.ok()) return st;

    std::string q_subdir_name;
    if (!prior_wal_ckpt_files.empty() || !prior_manifest_bytes.empty()) {
        if (opts.discard_previous) {
            for (const auto &pf : prior_wal_ckpt_files) {
                st = fs.remove_file(join_path(target_data_dir, pf));
                if (!st.ok()) return st;
            }
            if (!prior_wal_ckpt_files.empty()) {
                st = fs.sync_dir(target_data_dir);
                if (!st.ok()) return st;
            }
        } else {
            q_subdir_name = q_name;
            st = fs.create_directories(qsub);
            if (!st.ok()) return st;
            st = fs.sync_dir(target_data_dir);
            if (!st.ok()) return st;
            st = fs.sync_dir(qroot);
            if (!st.ok()) return st;

            if (!prior_manifest_bytes.empty()) {
                st = write_atomic_file(
                    fs, qsub, "manifest.json",
                    prior_manifest_bytes.data(), prior_manifest_bytes.size());
                if (!st.ok()) return st;
                quarantined_bytes += prior_manifest_bytes.size();
            }

            for (const auto &pf : prior_wal_ckpt_files) {
                if (is_pages_file(pf)) { // Can be large
                    std::string sha;
                    std::uint64_t bytes = 0;
                    st = hash_or_copy_file(fs, join_path(target_data_dir, pf), qsub, pf, &sha, &bytes);
                    if (!st.ok()) return st;
                    quarantined_bytes += bytes;
                    continue;
                }
                std::vector<std::uint8_t> pbytes;
                st = read_entire_file(fs, join_path(target_data_dir, pf), &pbytes);
                if (!st.ok()) return st;
                st = write_atomic_file(
                    fs, qsub, pf, pbytes.empty() ? nullptr : pbytes.data(), pbytes.size());
                if (!st.ok()) return st;
                quarantined_bytes += pbytes.size();
            }

            QuarantineEntry qe{};
            qe.subdir_name = q_subdir_name;
            qe.generation_id = label_gen;
            qe.quarantined_epoch_s = opts.now_epoch_s;
            qe.expires_epoch_s = opts.now_epoch_s + opts.quarantine_grace_seconds;
            qe.total_bytes = quarantined_bytes;
            std::string qm_json = serialize_quarantine_meta(qe);
            st = write_atomic_file(
                fs, qsub, "quarantine_meta.json",
                reinterpret_cast<const std::uint8_t *>(qm_json.data()), qm_json.size());
            if (!st.ok()) return st;

            for (const auto &pf : prior_wal_ckpt_files) {
                st = fs.remove_file(join_path(target_data_dir, pf));
                if (!st.ok()) return st;
            }
            if (!prior_wal_ckpt_files.empty()) {
                st = fs.sync_dir(target_data_dir);
                if (!st.ok()) return st;
            }
        }
    }

    if (out_result != nullptr) {
        out_result->db_uuid = bm.db_uuid;
        out_result->new_generation_id = new_gen;
        out_result->checkpoint_lsn = bm.checkpoint_lsn;
        out_result->restored_segments = logs.size();
        out_result->last_lsn = restored_lsn;
        out_result->last_commit_us = last_commit_us;
        out_result->quarantined_bytes = quarantined_bytes;
        out_result->quarantine_subdir = q_subdir_name;
    }
    return Status::Ok();
}

Status BackupStore::verify(FileSystem &fs,
                           const std::string &backup_dir,
                           KeyProvider *kek_provider,
                           BackupManifest *out_manifest) {
    OpenedBackup backup;
    Status st = open_backup(fs, backup_dir, kek_provider, &backup);
    if (!st.ok()) return st;
    std::vector<std::uint8_t> checkpoint;
    st = read_backup_checkpoint(fs, backup_dir, backup, &checkpoint);
    if (!st.ok()) return st;
    std::vector<LogFile> logs;
    std::uint64_t generation = 0, last_commit_us = 0;
    st = plan_log(fs, backup_dir, *kek_provider, RestoreOptions{}, &backup, &logs, &generation, &last_commit_us);
    if (st.ok() && out_manifest != nullptr) *out_manifest = backup.bm;
    return st;
}

std::string BackupStore::archive_folder(const std::string &archive_dir, const ugarit_uuid_t &db_uuid) {
    return join_path(archive_dir, to_lower_hex(db_uuid.bytes, sizeof(db_uuid.bytes)));
}

Status BackupStore::archive_segment(FileSystem &fs,
                                    const std::string &data_dir,
                                    const std::string &archive_dir,
                                    const LocalKeyStore &keystore,
                                    KeyProvider *kek_provider,
                                    const std::string &kek_id,
                                    const Manifest &manifest,
                                    const SealedSegmentInfo &segment) {
    if (kek_provider == nullptr || kek_id.empty() || kek_id.find('\n') != std::string::npos) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "KEK provider unavailable for the archive");
    }
    const auto folder = archive_folder(archive_dir, manifest.db_uuid);
    const auto name = WalEngine::format_segment_filename(manifest.generation_id, segment.seg_num);
    std::vector<std::uint8_t> bytes;
    Status st = read_entire_file(fs, join_path(data_dir, name), &bytes);
    if (!st.ok()) return st;
    std::string sha;
    st = sha256_hex_bytes(bytes, &sha);
    if (!st.ok()) return st;
    if (sha != segment.sha256_hex) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Segment SHA-256 mismatch while archiving: " + name);
    }
    st = fs.create_directories(folder);
    if (!st.ok()) return st;

    bool present = false;
    st = fs.exists(join_path(folder, name), &present);
    if (!st.ok()) return st;
    std::vector<std::uint8_t> copy;
    if (present) {
        st = read_entire_file(fs, join_path(folder, name), &copy);
        if (!st.ok()) return st;
        if (copy == bytes) return Status::Ok();
        // A copy of this database, started from the same backup, uses the same archive.
        return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE, "The archive holds another log file " + name);
    }

    // Keys and MAC first: a segment in the archive can always be read.
    auto key_ids = segment_key_ids(bytes);
    key_ids.insert(manifest.active_key_id);
    for (const auto kid : key_ids) {
        const auto key_name = archive_key_name(manifest.generation_id, kid);
        st = fs.exists(join_path(folder, key_name), &present);
        if (!st.ok()) return st;
        if (present && kid != manifest.active_key_id) continue;
        std::array<std::uint8_t, 32> mk{};
        st = keystore.get_master_key(kid, &mk);
        if (!st.ok()) return st;
        if (!present) {
            std::vector<std::uint8_t> plain(mk.begin(), mk.end()), wrapped;
            st = kek_provider->wrap_key(kek_id, plain, &wrapped);
            ugarit_crypto_cleanse(plain.data(), plain.size());
            if (st.ok()) {
                const auto text = kek_id + "\n" + to_lower_hex(wrapped.data(), wrapped.size());
                st = write_atomic_file(fs, folder, key_name, reinterpret_cast<const std::uint8_t *>(text.data()), text.size());
            }
        }
        if (st.ok() && kid == manifest.active_key_id) {
            std::string mac;
            st = archive_mac(mk, manifest.db_uuid, manifest.generation_id, segment.seg_num, bytes, &mac);
            if (st.ok()) {
                const auto text = std::to_string(kid) + " " + mac;
                st = write_atomic_file(fs, folder, name + ".hmac", reinterpret_cast<const std::uint8_t *>(text.data()), text.size());
            }
        }
        ugarit_crypto_cleanse(mk.data(), mk.size());
        if (!st.ok()) return st;
    }
    st = write_atomic_file(fs, folder, name, bytes.data(), bytes.size());
    if (!st.ok()) return st;
    st = read_entire_file(fs, join_path(folder, name), &copy);
    if (st.ok() && copy != bytes) {
        (void)fs.remove_file(join_path(folder, name));
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "The archive did not keep the log file " + name);
    }
    return st;
}

Status BackupStore::rewrap_archive(FileSystem &fs,
                                   const std::string &archive_folder,
                                   KeyProvider *old_kek_provider,
                                   KeyProvider *new_kek_provider,
                                   const std::string &new_kek_id) {
    if (old_kek_provider == nullptr || new_kek_provider == nullptr || new_kek_id.empty() ||
        new_kek_id.find('\n') != std::string::npos) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE, "KEK provider unavailable for rewrap");
    }
    std::vector<std::string> names;
    Status st = fs.list_dir(archive_folder, &names);
    if (!st.ok()) return st;
    // All keys must open before the first one is replaced.
    std::vector<std::pair<std::string, std::string>> rewrapped;
    for (const auto &name : names) {
        if (!name.starts_with("key-") || !name.ends_with(".wrapped")) continue;
        std::vector<std::uint8_t> bytes, blob;
        st = read_entire_file(fs, join_path(archive_folder, name), &bytes);
        if (!st.ok()) return st;
        std::string kek_id;
        if (!split_last(text_of(bytes), '\n', &kek_id, &blob)) return corrupt_archive(name);
        std::array<std::uint8_t, 32> key{};
        // Run again after a stop, some keys may have the new KEK already.
        st = unwrap_master_key(kek_id == new_kek_id ? *new_kek_provider : *old_kek_provider, kek_id, blob, 0U, &key);
        if (!st.ok()) return st;
        std::vector<std::uint8_t> plain(key.begin(), key.end()), wrapped;
        st = new_kek_provider->wrap_key(new_kek_id, plain, &wrapped);
        ugarit_crypto_cleanse(plain.data(), plain.size());
        ugarit_crypto_cleanse(key.data(), key.size());
        if (!st.ok()) return st;
        rewrapped.emplace_back(name, new_kek_id + "\n" + to_lower_hex(wrapped.data(), wrapped.size()));
    }
    if (rewrapped.empty()) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "The folder holds no archived keys: " + archive_folder);
    }
    for (const auto &[name, text] : rewrapped) {
        st = write_atomic_file(fs, archive_folder, name, reinterpret_cast<const std::uint8_t *>(text.data()), text.size());
        if (!st.ok()) return st;
    }
    return Status::Ok();
}

Status BackupStore::quarantine_segment(FileSystem &fs,
                                       const std::string &data_dir,
                                       const std::string &segment_filename,
                                       std::uint64_t now_epoch_s,
                                       std::uint64_t grace_seconds,
                                       std::string *out_quarantine_path) {
    std::uint64_t gen = 0;
    std::uint64_t seg = 0;
    if (!parse_wal_filename(segment_filename, &gen, &seg)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "Invalid WAL segment filename: " + segment_filename);
    }

    std::string src_path = join_path(data_dir, segment_filename);
    std::vector<std::uint8_t> bytes;
    Status st = read_entire_file(fs, src_path, &bytes);
    if (!st.ok()) return st;

    std::string q_subdir = "seg-" + std::to_string(gen) + "-" + std::to_string(seg) +
                           "-" + std::to_string(now_epoch_s);
    std::string qroot = join_path(data_dir, "quarantine");
    std::string qsub = join_path(qroot, q_subdir);
    st = fs.create_directories(qsub);
    if (!st.ok()) return st;
    st = fs.sync_dir(data_dir);
    if (!st.ok()) return st;
    st = fs.sync_dir(qroot);
    if (!st.ok()) return st;

    st = write_atomic_file(fs, qsub, segment_filename, bytes.data(), bytes.size());
    if (!st.ok()) return st;

    QuarantineEntry qe{};
    qe.subdir_name = q_subdir;
    qe.generation_id = gen;
    qe.quarantined_epoch_s = now_epoch_s;
    qe.expires_epoch_s = now_epoch_s + grace_seconds;
    qe.total_bytes = bytes.size();
    std::string qm = serialize_quarantine_meta(qe);
    st = write_atomic_file(
        fs, qsub, "quarantine_meta.json",
        reinterpret_cast<const std::uint8_t *>(qm.data()), qm.size());
    if (!st.ok()) return st;

    st = fs.remove_file(src_path);
    if (!st.ok()) return st;
    st = fs.sync_dir(data_dir);
    if (!st.ok()) return st;

    if (out_quarantine_path != nullptr) {
        *out_quarantine_path = join_path(qsub, segment_filename);
    }
    return Status::Ok();
}

Status BackupStore::list_quarantine(FileSystem &fs,
                                    const std::string &data_dir,
                                    std::vector<QuarantineEntry> *out_entries,
                                    std::uint64_t *out_total_bytes) {
    if (out_entries != nullptr) out_entries->clear();
    if (out_total_bytes != nullptr) *out_total_bytes = 0;

    std::string qroot = join_path(data_dir, "quarantine");
    bool exists = false;
    Status st = fs.exists(qroot, &exists);
    if (!st.ok() || !exists) return Status::Ok();

    std::vector<std::string> subdirs;
    st = fs.list_dir(qroot, &subdirs);
    if (!st.ok()) return st;

    std::uint64_t total = 0;
    for (const auto &sd : subdirs) {
        std::string sdir = join_path(qroot, sd);
        std::string meta_path = join_path(sdir, "quarantine_meta.json");
        bool has_meta = false;
        if (!fs.exists(meta_path, &has_meta).ok() || !has_meta) continue;

        std::vector<std::uint8_t> mbytes;
        st = read_entire_file(fs, meta_path, &mbytes);
        if (!st.ok()) return st;

        QuarantineEntry qe{};
        st = parse_quarantine_meta(std::string(mbytes.begin(), mbytes.end()), &qe);
        if (!st.ok()) return st;
        qe.subdir_name = sd;
        total += qe.total_bytes;
        if (out_entries != nullptr) out_entries->push_back(std::move(qe));
    }
    if (out_total_bytes != nullptr) *out_total_bytes = total;
    return Status::Ok();
}

Status BackupStore::purge_expired_quarantine(FileSystem &fs,
                                             const std::string &data_dir,
                                             std::uint64_t now_epoch_s,
                                             PurgeResult *out_result) {
    PurgeResult res{};
    std::vector<QuarantineEntry> entries;
    Status st = list_quarantine(fs, data_dir, &entries, nullptr);
    if (!st.ok()) return st;

    const std::string qroot = join_path(data_dir, "quarantine");
    for (const auto &qe : entries) {
        if (now_epoch_s < qe.expires_epoch_s) continue;
        std::string sdir = join_path(qroot, qe.subdir_name);
        std::vector<std::string> files;
        if (fs.list_dir(sdir, &files).ok()) {
            // The description goes last, so that a purge that was stopped is found again.
            std::stable_partition(files.begin(), files.end(), [](const std::string &f) { return f != "quarantine_meta.json"; });
            for (const auto &f : files) {
                std::string fpath = join_path(sdir, f);
                std::vector<std::string> nested;
                if (f == "unverified-tail" && fs.list_dir(fpath, &nested).ok()) {
                    for (const auto &nf : nested) {
                        st = fs.remove_file(join_path(fpath, nf));
                        if (!st.ok()) return st;
                    }
                    (void)fs.sync_dir(fpath);
                    continue;
                }
                st = fs.remove_file(fpath);
                if (!st.ok()) return st;
            }
            (void)fs.sync_dir(sdir);
        }
        res.purged_subdirs.push_back(qe.subdir_name);
        res.freed_bytes += qe.total_bytes;
    }

    if (!res.purged_subdirs.empty()) {
        (void)fs.sync_dir(qroot);
    }
    if (out_result != nullptr) {
        *out_result = std::move(res);
    }
    return Status::Ok();
}

Status BackupStore::list_keks(FileSystem &fs,
                              const std::string &backup_dir,
                              std::vector<KekSummary> *out_keks) {
    if (out_keks == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "out_keks is null");
    }
    out_keks->clear();

    BackupManifest bm{};
    Status st = load_backup_manifest(fs, backup_dir, &bm);
    if (!st.ok()) return st;

    std::map<std::string, std::vector<std::uint32_t>> grouped;
    for (const auto &wk : bm.wrapped_keys) {
        grouped[wk.kek_id].push_back(wk.key_id);
    }
    for (auto &[kid, ids] : grouped) {
        KekSummary ks{};
        ks.kek_id = kid;
        ks.key_ids = std::move(ids);
        out_keks->push_back(std::move(ks));
    }
    return Status::Ok();
}

Status BackupStore::rewrap_kek(FileSystem &fs,
                               const std::string &backup_dir,
                               KeyProvider *old_kek_provider,
                               KeyProvider *new_kek_provider,
                               const std::string &new_kek_id) {
    if (old_kek_provider == nullptr || new_kek_provider == nullptr || new_kek_id.empty()) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE,
                             "KEK provider unavailable for rewrap");
    }

    BackupManifest bm{};
    Status st = load_backup_manifest(fs, backup_dir, &bm);
    if (!st.ok()) return st;

    std::vector<BackupWrappedKey> rewrapped;
    rewrapped.reserve(bm.wrapped_keys.size());
    std::array<std::uint8_t, 32> active_mk{};
    bool have_active_mk = false;

    for (const auto &wk : bm.wrapped_keys) {
        std::vector<std::uint8_t> pt;
        st = old_kek_provider->unwrap_key(wk.kek_id, wk.wrapped_blob, &pt);
        if (!st.ok() || pt.size() != 32U) {
            if (!pt.empty()) ugarit_crypto_cleanse(pt.data(), pt.size());
            if (have_active_mk) ugarit_crypto_cleanse(active_mk.data(), active_mk.size());
            return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE,
                                 "Failed to unwrap key during rewrap");
        }
        if (wk.key_id == bm.active_key_id) {
            std::memcpy(active_mk.data(), pt.data(), 32U);
            have_active_mk = true;
        }
        std::vector<std::uint8_t> new_blob;
        st = new_kek_provider->wrap_key(new_kek_id, pt, &new_blob);
        ugarit_crypto_cleanse(pt.data(), pt.size());
        if (!st.ok()) {
            if (have_active_mk) ugarit_crypto_cleanse(active_mk.data(), active_mk.size());
            return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEK_UNAVAILABLE,
                                 "Failed to wrap key with new KEK during rewrap");
        }
        BackupWrappedKey nwk{};
        nwk.key_id = wk.key_id;
        nwk.kek_id = new_kek_id;
        nwk.wrapped_blob = std::move(new_blob);
        rewrapped.push_back(std::move(nwk));
    }

    if (!have_active_mk) {
        return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEY_NOT_FOUND,
                             "Active key missing during rewrap");
    }
    bm.kek_id = new_kek_id;
    bm.wrapped_keys = std::move(rewrapped);
    st = compute_backup_manifest_hmac(
        active_mk, bm, serialize_backup_manifest_body(bm), &bm.manifest_hmac_hex);
    ugarit_crypto_cleanse(active_mk.data(), active_mk.size());
    if (!st.ok()) return st;

    std::string serialized = serialize_backup_manifest(bm);
    return write_atomic_file(
        fs, backup_dir, "backup_manifest.json",
        reinterpret_cast<const std::uint8_t *>(serialized.data()), serialized.size());
}

Status BackupStore::recover_without_mac_key(FileSystem &fs,
                                            const std::string &data_dir,
                                            LocalKeyStore *keystore,
                                            std::uint64_t now_epoch_s,
                                            std::uint64_t grace_seconds,
                                            EmergencyRecoveryResult *out_result) {
    if (keystore == nullptr || out_result == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "Invalid emergency recovery arguments");
    }

    Manifest m{};
    Status st = ManifestStore::load(&fs, data_dir, &m);
    if (!st.ok()) return st;

    std::vector<std::string> entries;
    st = fs.list_dir(data_dir, &entries);
    if (!st.ok()) return st;

    struct SegFile {
        std::uint64_t seg_num = 0;
        std::string filename;
    };
    std::vector<SegFile> segs;
    for (const auto &name : entries) {
        std::uint64_t g = 0;
        std::uint64_t s = 0;
        if (parse_wal_filename(name, &g, &s) && g == m.generation_id) {
            segs.push_back(SegFile{s, name});
        }
    }
    std::sort(segs.begin(), segs.end(), [](const SegFile &a, const SegFile &b) {
        return a.seg_num < b.seg_num;
    });

    EmergencyRecoveryResult res{};
    res.db_uuid = m.db_uuid;
    res.generation_id = m.generation_id;
    std::uint64_t expected_lsn = 0;
    std::uint64_t tail_bytes_total = 0;
    std::string tail_subdir = "emerg-" + std::to_string(m.generation_id) + "-" + std::to_string(now_epoch_s);
    std::string tail_root = join_path(join_path(data_dir, "quarantine"), tail_subdir);
    std::string tail_dir = join_path(tail_root, "unverified-tail");
    bool created_tail_dir = false;
    bool stopped = false; // At damage. All log behind it is kept, but not read.

    for (std::size_t sidx = 0; sidx < segs.size(); ++sidx) {
        std::vector<std::uint8_t> bytes;
        st = read_entire_file(fs, join_path(data_dir, segs[sidx].filename), &bytes);
        if (!st.ok()) return st;

        bool readable = !stopped && bytes.size() >= 64U && std::memcmp(bytes.data(), WAL_MAGIC.data(), 8) == 0 &&
                        ugarit_crc32c(0U, bytes.data(), 60) == read_le32(bytes.data() + 60);
        if (sidx == 0 && !readable) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                 "Corrupt WAL header in emergency recovery");
        }
        if (readable && (std::memcmp(bytes.data() + 16, m.db_uuid.bytes, 16) != 0 ||
                         read_le64(bytes.data() + 32) != m.generation_id)) {
            return Status::Error(UGARIT_ERR_STALE_GENERATION, StatusDetail::NONE,
                                 "WAL header UUID/generation mismatch in emergency recovery");
        }
        if (readable) {
            const std::uint64_t base_lsn = read_le64(bytes.data() + 40);
            if (sidx == 0) expected_lsn = base_lsn;
            readable = base_lsn == expected_lsn;
        }

        std::size_t pos = readable ? 64U : 0U;
        while (readable && pos < bytes.size()) {
            if (bytes.size() - pos < 40U ||
                std::memcmp(bytes.data() + pos, BATCH_MAGIC.data(), 4) != 0) {
                break;
            }
            const std::uint8_t *bh = bytes.data() + pos;
            const std::uint32_t bflags = read_le32(bh + 4);
            const std::uint64_t first_lsn = read_le64(bh + 8);
            const std::uint32_t payload_bytes = read_le32(bh + 24);
            if (bytes.size() - pos < 40U + static_cast<std::size_t>(payload_bytes)) {
                break;
            }
            const bool is_att = ((bflags & WAL_BATCH_FLAG_ATTESTATION) != 0U) && (payload_bytes == 0U);
            if (first_lsn != expected_lsn) {
                break;
            }
            if (is_att) {
                pos += 40U;
                continue;
            }
            if (payload_bytes == 0U) break;

            std::size_t rpos = pos + 40U;
            const std::size_t bend = pos + 40U + static_cast<std::size_t>(payload_bytes);
            std::vector<WalRecord> batch_recs;
            std::uint64_t batch_lsn = first_lsn;
            bool batch_ok = true;

            while (rpos < bend) {
                if (bend - rpos < 24U) {
                    batch_ok = false;
                    break;
                }
                const std::uint8_t *rh = bytes.data() + rpos;
                if (std::memcmp(rh, REC_MAGIC.data(), 4) != 0) {
                    batch_ok = false;
                    break;
                }
                const std::uint64_t rlsn = read_le64(rh + 4);
                const std::uint32_t rflags = read_le32(rh + 12);
                const std::uint32_t rplen = read_le32(rh + 16);
                const std::uint32_t rhcrc = read_le32(rh + 20);
                if (rlsn != batch_lsn || bend - rpos < 24U + static_cast<std::size_t>(rplen) + 4U) {
                    batch_ok = false;
                    break;
                }
                std::array<std::uint8_t, 28> crc_hdr_in{};
                write_le64(crc_hdr_in.data(), m.generation_id);
                std::memcpy(crc_hdr_in.data() + 8, rh, 20);
                if (ugarit_crc32c(0U, crc_hdr_in.data(), crc_hdr_in.size()) != rhcrc) {
                    batch_ok = false;
                    break;
                }
                const std::uint8_t *rpayload = rh + 24;
                const std::uint32_t rpcrc = read_le32(rpayload + rplen);
                std::array<std::uint8_t, 16> gen_lsn_le{};
                write_le64(gen_lsn_le.data(), m.generation_id);
                write_le64(gen_lsn_le.data() + 8, rlsn);
                std::uint32_t actual_pcrc = ugarit_crc32c(0U, gen_lsn_le.data(), 16);
                actual_pcrc = ugarit_crc32c(actual_pcrc, rpayload, rplen);
                if (actual_pcrc != rpcrc) {
                    batch_ok = false;
                    break;
                }

                WalRecord rec{};
                rec.lsn = rlsn;
                rec.type = static_cast<WalRecordType>(rflags & 0xFFFFU);
                rec.body.assign(rpayload, rpayload + rplen);
                batch_recs.push_back(std::move(rec));

                ++batch_lsn;
                rpos += 24U + static_cast<std::size_t>(rplen) + 4U;
            }

            if (!batch_ok) break;
            for (auto &rec : batch_recs) {
                res.recovered_through_lsn = rec.lsn;
                res.records.push_back(std::move(rec));
            }
            expected_lsn = batch_lsn;
            pos = bend;
        }

        if (pos < bytes.size()) {
            stopped = true;
            if (!created_tail_dir) {
                st = fs.create_directories(tail_dir);
                if (!st.ok()) return st;
                (void)fs.sync_dir(data_dir);
                (void)fs.sync_dir(join_path(data_dir, "quarantine"));
                (void)fs.sync_dir(tail_root);
                created_tail_dir = true;
            }
            std::string tail_name = segs[sidx].filename + ".tail";
            const std::size_t rem = bytes.size() - pos;
            st = write_atomic_file(fs, tail_dir, tail_name, bytes.data() + pos, rem);
            if (!st.ok()) return st;
            tail_bytes_total += rem;
        }
    }

    if (created_tail_dir) {
        QuarantineEntry qe{};
        qe.subdir_name = tail_subdir;
        qe.generation_id = m.generation_id;
        qe.quarantined_epoch_s = now_epoch_s;
        qe.expires_epoch_s = now_epoch_s + grace_seconds;
        qe.total_bytes = tail_bytes_total;
        std::string qm = serialize_quarantine_meta(qe);
        st = write_atomic_file(
            fs, tail_root, "quarantine_meta.json",
            reinterpret_cast<const std::uint8_t *>(qm.data()), qm.size());
        if (!st.ok()) return st;
        res.unverified_tail_dir = tail_dir;
    }

    if (!keystore->load().ok()) {
        KeyRingEntry init_entry{};
        st = keystore->init_fresh(m.db_uuid, m.generation_id, &init_entry);
        if (!st.ok()) return st;
    }

    std::uint32_t max_kid = m.active_key_id;
    for (const auto &entry : m.wal_key_ring) {
        max_kid = std::max(max_kid, entry.key_id);
    }
    for (const auto &sk : keystore->list_keys()) {
        max_kid = std::max(max_kid, sk.key_id);
    }
    const std::uint32_t next_kid = max_kid + 1U;
    std::array<std::uint8_t, 32> new_mk{};
    if (ugarit_crypto_random_bytes(new_mk.data(), new_mk.size()) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "RNG failed during emergency recovery");
    }
    st = keystore->import_master_key(next_kid, new_mk, true);
    ugarit_crypto_cleanse(new_mk.data(), new_mk.size());
    if (!st.ok()) return st;
    res.new_key_id = next_kid;

    *out_result = std::move(res);
    return Status::Ok();
}

} // namespace ugarit::framework

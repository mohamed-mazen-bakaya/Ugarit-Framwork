#include "page_pack.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <memory>
#include <span>
#include <utility>
#include <vector>

#include "page_format.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/lz.hpp"
#include "ugarit/framework/zstd.hpp"

namespace ugarit::framework {

namespace {

using namespace page_format;
using Bytes = std::vector<std::uint8_t>;

constexpr std::array<std::uint8_t, 8> kMagic = {'U', 'G', 'P', 'A', 'C', 'K', '0', '1'};
constexpr std::size_t kHeader = 48U;
constexpr std::size_t kPartHeader = 24U;
constexpr std::size_t kPart = std::size_t{4} << 20U;                    // A part ends after so many bytes,
constexpr std::size_t kMaxPart = kMaxValue + (std::size_t{64} << 20U); // but one block can be larger.

// What a part consists of
constexpr std::uint8_t kPlain = 0U;    // Length (4) and bytes of the file
constexpr std::uint8_t kUnpacked = 1U; // Header of a block and its content before compression
constexpr std::uint8_t kPacked = 2U;   // Header of a block and its compressed content

constexpr std::string_view kPagesPurpose = "UGARIT-PAGES";

Status io_error(const std::string &what) { return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, what); }

class Keys {
public:
    Keys(const PagePackKey &source, const ugarit_uuid_t &uuid) : source_(source), uuid_(uuid) {}
    Keys(const Keys &) = delete;
    Keys &operator=(const Keys &) = delete;
    ~Keys() {
        for (auto &[_, key] : known_) ugarit_crypto_cleanse(key.bytes.data(), key.bytes.size());
    }
    const PageKey *find(std::uint32_t id) {
        const auto it = known_.find(id);
        if (it != known_.end()) return &it->second;
        PageKey key;
        if (!source_(id, kPagesPurpose, &key).ok()) return nullptr;
        return &known_.emplace(id, key).first->second;
    }
    // Decrypts or encrypts the content of a block. The tag is read from or written to its header.
    bool crypt(bool encrypt, std::uint8_t *header, std::span<const std::uint8_t> in, std::uint8_t *out) {
        const PageKey *key = find(get_le<std::uint32_t>(header + 24));
        if (key == nullptr) return false;
        std::array<std::uint8_t, 48> aad{};
        std::memcpy(aad.data(), uuid_.bytes, 16);
        std::memcpy(aad.data() + 16, header + 8, 32);
        return (encrypt ? ugarit_crypto_aes256_gcm_encrypt(key->bytes.data(), header + 40, aad.data(), aad.size(), in.data(), in.size(), out, header + 52)
                        : ugarit_crypto_aes256_gcm_decrypt(key->bytes.data(), header + 40, aad.data(), aad.size(), in.data(), in.size(), header + 52, out)) == UGARIT_OK;
    }

private:
    const PagePackKey &source_;
    const ugarit_uuid_t &uuid_;
    std::map<std::uint32_t, PageKey> known_;
};

std::size_t block_bytes(const std::uint8_t *header) { return std::size_t{get_le<std::uint32_t>(header + 16)} * PAGE_BYTES; }

// Builds a block from its header, without checksum and tag, and its content.
bool build_block(const std::uint8_t *header, std::span<const std::uint8_t> content, Keys &keys, Bytes *out) {
    const std::size_t at = out->size();
    const std::size_t size = block_bytes(header);
    if (content.size() != get_le<std::uint32_t>(header + 28) || size < kBlockHeader || content.size() > size - kBlockHeader) return false;
    out->resize(at + size);
    std::uint8_t *h = out->data() + at;
    std::memcpy(h, header, kBlockHeader);
    if ((h[21] & kEncrypted) != 0U) {
        if (!keys.crypt(true, h, content, h + kBlockHeader)) return false;
    } else if (!content.empty()) {
        std::memcpy(h + kBlockHeader, content.data(), content.size());
    }
    put_le(h + 4, ugarit_crc32c(0U, h + 8, kBlockHeader - 8U + content.size()));
    return true;
}

// The block at the start of bytes as it goes into a part. False if building it again would not give the same bytes:
// then it is no block, or one of an older time that was written over in part.
bool take_block(std::span<const std::uint8_t> block, Keys &keys, Bytes *part) {
    std::array<std::uint8_t, kBlockHeader> header{};
    std::memcpy(header.data(), block.data(), kBlockHeader);
    const auto stored = get_le<std::uint32_t>(header.data() + 28);
    const auto raw_bytes = get_le<std::uint64_t>(header.data() + 32);
    if (stored > block.size() - kBlockHeader || raw_bytes > kMaxValue) return false;
    const auto body = block.subspan(kBlockHeader, stored);
    Bytes content(body.begin(), body.end());
    if ((header[21] & kEncrypted) != 0U && !keys.crypt(false, header.data(), body, content.data())) return false;
    std::memset(header.data() + 4, 0, 4);
    std::memset(header.data() + 52, 0, kBlockHeader - 52U);

    Bytes again;
    if (!build_block(header.data(), content, keys, &again) || !std::equal(again.begin(), again.end(), block.begin(), block.end())) return false;
    std::uint8_t kind = kPacked;
    if ((header[21] & kCompressed) != 0U) {
        // Zstandard finds more in the content itself than in what the compression of the pages left.
        Bytes raw;
        if (lz_decompress(content, static_cast<std::size_t>(raw_bytes), &raw) && lz_compress(raw) == content) {
            kind = kUnpacked;
            content = std::move(raw);
        }
    }
    part->push_back(kind);
    part->insert(part->end(), header.begin(), header.end());
    const std::size_t at = part->size();
    part->resize(at + 8U);
    put_le(part->data() + at, static_cast<std::uint64_t>(content.size()));
    part->insert(part->end(), content.begin(), content.end());
    return true;
}

void take_plain(std::span<const std::uint8_t> bytes, Bytes *part) {
    part->push_back(kPlain);
    const std::size_t at = part->size();
    part->resize(at + 4U);
    put_le(part->data() + at, static_cast<std::uint32_t>(bytes.size()));
    part->insert(part->end(), bytes.begin(), bytes.end());
}

// The bytes of the page file from a part
bool read_part(std::span<const std::uint8_t> part, Keys &keys, Bytes *out) {
    out->clear();
    while (!part.empty()) {
        const std::uint8_t kind = part[0];
        part = part.subspan(1U);
        if (kind == kPlain) {
            if (part.size() < 4U) return false;
            const auto size = get_le<std::uint32_t>(part.data());
            part = part.subspan(4U);
            if (part.size() < size) return false;
            out->insert(out->end(), part.begin(), part.begin() + size);
            part = part.subspan(size);
            continue;
        }
        if (kind > kPacked || part.size() < kBlockHeader + 8U) return false;
        const std::uint8_t *header = part.data();
        const auto size = get_le<std::uint64_t>(header + kBlockHeader);
        part = part.subspan(kBlockHeader + 8U);
        if (part.size() < size) return false;
        const auto content = part.first(static_cast<std::size_t>(size));
        if (kind == kPacked ? !build_block(header, content, keys, out) : !build_block(header, lz_compress(content), keys, out)) return false;
        part = part.subspan(static_cast<std::size_t>(size));
    }
    return true;
}

// Reads a file from the beginning to the end.
class Source {
public:
    Status open(FileSystem &fs, const std::string &path) {
        path_ = path;
        Status st = fs.open(path, OpenOptions{.read = true}, &file_);
        return st.ok() ? file_->file_size(&size_) : st;
    }
    [[nodiscard]] std::uint64_t size() const { return size_; }
    [[nodiscard]] std::uint64_t left() const { return size_ - at_; }
    // The next bytes, at most as many as are left. They stay the next ones until skip.
    Status peek(std::size_t bytes, std::span<const std::uint8_t> *out) {
        if (buffer_.size() - used_ < bytes) {
            buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(used_));
            used_ = 0;
            const std::size_t held = buffer_.size();
            const auto more = static_cast<std::size_t>(std::min<std::uint64_t>(left() - held, std::max(bytes - held, kPart)));
            buffer_.resize(held + more);
            std::size_t got = 0;
            const Status st = file_->pread(at_ + held, buffer_.data() + held, more, &got);
            if (!st.ok()) return st;
            if (got != more) return io_error("Short read on " + path_);
        }
        *out = std::span<const std::uint8_t>(buffer_).subspan(used_, bytes);
        return Status::Ok();
    }
    void skip(std::size_t bytes) {
        used_ += bytes;
        at_ += bytes;
    }

private:
    std::string path_;
    std::unique_ptr<FileHandle> file_;
    std::uint64_t size_ = 0;
    std::uint64_t at_ = 0;
    Bytes buffer_;
    std::size_t used_ = 0;
};

// Writes a file under another name first. Without a folder it writes nothing.
class Target {
public:
    Status open(FileSystem &fs, const std::string &dir, const std::string &filename) {
        if (dir.empty()) return Status::Ok();
        fs_ = &fs;
        dir_ = dir;
        path_ = dir.back() == '/' || dir.back() == '\\' ? dir + filename : dir + "/" + filename;
        return fs.open(path_ + ".tmp", OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &file_);
    }
    Status write(std::span<const std::uint8_t> bytes) {
        const Status st = file_ && !bytes.empty() ? file_->pwrite(at_, bytes.data(), bytes.size()) : Status::Ok();
        at_ += bytes.size();
        return st;
    }
    Status finish() {
        if (!file_) return Status::Ok();
        Status st = file_->fsync();
        if (st.ok()) st = file_->close();
        if (st.ok()) st = fs_->atomic_replace(path_ + ".tmp", path_);
        return st.ok() ? fs_->sync_dir(dir_) : st;
    }
    [[nodiscard]] std::uint64_t size() const { return at_; }

private:
    FileSystem *fs_ = nullptr;
    std::string dir_, path_;
    std::unique_ptr<FileHandle> file_;
    std::uint64_t at_ = 0;
};

class Digest {
public:
    Digest() { good_ = ugarit_sha256_init(&context_) == UGARIT_OK; }
    Digest(const Digest &) = delete;
    Digest &operator=(const Digest &) = delete;
    ~Digest() { ugarit_sha256_free(context_); }
    void add(std::span<const std::uint8_t> bytes) { good_ = good_ && ugarit_sha256_update(context_, bytes.data(), bytes.size()) == UGARIT_OK; }
    Status finish(std::string *out_hex) {
        std::array<std::uint8_t, 32> digest{};
        if (!good_ || ugarit_sha256_final(context_, digest.data()) != UGARIT_OK) return io_error("SHA-256 failed");
        static constexpr char kDigits[] = "0123456789abcdef";
        out_hex->clear();
        for (const std::uint8_t byte : digest) {
            out_hex->push_back(kDigits[byte >> 4U]);
            out_hex->push_back(kDigits[byte & 15U]);
        }
        return Status::Ok();
    }

private:
    ugarit_sha256_ctx_t *context_ = nullptr;
    bool good_ = false;
};

// Encrypts the parts. The salt is new for each file, so the number of the part is enough as nonce.
class PartCipher {
public:
    PartCipher() = default;
    PartCipher(const PartCipher &) = delete;
    PartCipher &operator=(const PartCipher &) = delete;
    ~PartCipher() { ugarit_crypto_cleanse(key_.bytes.data(), key_.bytes.size()); }

    Status start(std::span<const std::uint8_t> header, const ugarit_uuid_t &uuid, const PagePackKey &key) {
        std::memcpy(aad_.data(), uuid.bytes, 16);
        std::memcpy(aad_.data() + 16, header.data(), kHeader);
        std::string purpose = "UGARIT-BACKUP-PAGES";
        purpose.append(reinterpret_cast<const char *>(header.data()) + 16, 16U);
        return key(get_le<std::uint32_t>(header.data() + 8), purpose, &key_);
    }
    bool crypt(bool encrypt, std::uint8_t *part_header, std::span<const std::uint8_t> in, std::uint8_t *out) {
        std::array<std::uint8_t, 12> nonce{};
        put_le(nonce.data() + 4, number_++);
        std::memcpy(aad_.data() + 16U + kHeader, part_header, 8);
        return (encrypt ? ugarit_crypto_aes256_gcm_encrypt(key_.bytes.data(), nonce.data(), aad_.data(), aad_.size(), in.data(), in.size(), out, part_header + 8)
                        : ugarit_crypto_aes256_gcm_decrypt(key_.bytes.data(), nonce.data(), aad_.data(), aad_.size(), in.data(), in.size(), part_header + 8, out)) == UGARIT_OK;
    }

private:
    PageKey key_;
    std::array<std::uint8_t, 16U + kHeader + 8U> aad_{};
    std::uint64_t number_ = 0;
};

} // namespace

Status pack_pages(FileSystem &fs, const std::string &pages_path, const std::string &dir, const std::string &filename,
                  const ugarit_uuid_t &db_uuid, std::uint32_t key_id, const PagePackKey &key, PagePackResult *out_result) {
    Source source;
    Target target;
    Status st = source.open(fs, pages_path);
    if (st.ok()) st = target.open(fs, dir, filename);
    if (!st.ok()) return st;
    std::array<std::uint8_t, kHeader> header{};
    std::memcpy(header.data(), kMagic.data(), kMagic.size());
    put_le(header.data() + 8, key_id);
    put_le(header.data() + 32, source.size());
    if (ugarit_crypto_random_bytes(header.data() + 16, 16) != UGARIT_OK) return io_error("No random numbers for the backup");
    PartCipher cipher;
    st = cipher.start(header, db_uuid, key);
    if (st.ok()) st = target.write(header);
    if (!st.ok()) return st;

    Keys keys(key, db_uuid);
    Digest digest;
    Bytes part, sealed;
    std::span<const std::uint8_t> next;
    while (source.left() != 0U) {
        part.clear();
        while (part.size() < kPart && source.left() != 0U) {
            const auto page = static_cast<std::size_t>(std::min<std::uint64_t>(PAGE_BYTES, source.left()));
            st = source.peek(page, &next);
            if (!st.ok()) return st;
            std::size_t size = page;
            bool block = page == PAGE_BYTES && std::equal(kBlockMagic.begin(), kBlockMagic.end(), next.begin());
            if (block) {
                size = block_bytes(next.data());
                block = size != 0U && size <= source.left() && size <= kMaxValue + PAGE_BYTES * 2U;
                if (block) {
                    st = source.peek(size, &next);
                    if (!st.ok()) return st;
                    block = take_block(next, keys, &part);
                }
                if (!block) size = page;
            }
            next = next.first(size);
            if (!block) take_plain(next, &part);
            digest.add(next);
            source.skip(size);
        }
        const Bytes packed = zstd_compress(part);
        if (packed.empty()) return io_error("Zstandard failed");
        sealed.resize(kPartHeader + packed.size());
        put_le(sealed.data(), static_cast<std::uint32_t>(part.size()));
        put_le(sealed.data() + 4, static_cast<std::uint32_t>(packed.size()));
        if (!cipher.crypt(true, sealed.data(), packed, sealed.data() + kPartHeader)) return io_error("The backup cannot be encrypted");
        st = target.write(sealed);
        if (!st.ok()) return st;
    }
    out_result->bytes = source.size();
    out_result->packed_bytes = target.size();
    st = digest.finish(&out_result->sha256_hex);
    return st.ok() ? target.finish() : st;
}

Status unpack_pages(FileSystem &fs, const std::string &packed_path, const std::string &dir, const std::string &filename,
                    const ugarit_uuid_t &db_uuid, const PagePackKey &key, PagePackResult *out_result) {
    const auto damaged = [&] { return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "The compressed page file is damaged: " + packed_path); };
    Source source;
    Status st = source.open(fs, packed_path);
    if (!st.ok()) return st;
    std::span<const std::uint8_t> next;
    if (source.left() < kHeader) return damaged();
    st = source.peek(kHeader, &next);
    if (!st.ok()) return st;
    if (!std::equal(kMagic.begin(), kMagic.end(), next.begin())) return damaged();
    const auto size = get_le<std::uint64_t>(next.data() + 32);
    PartCipher cipher;
    st = cipher.start(next, db_uuid, key);
    source.skip(kHeader);
    Target target;
    if (st.ok()) st = target.open(fs, dir, filename);
    if (!st.ok()) return st;

    Keys keys(key, db_uuid);
    Digest digest;
    Bytes plain, part, pages;
    while (source.left() != 0U) {
        if (source.left() < kPartHeader) return damaged();
        st = source.peek(kPartHeader, &next);
        if (!st.ok()) return st;
        std::array<std::uint8_t, kPartHeader> header{};
        std::copy(next.begin(), next.end(), header.begin());
        source.skip(kPartHeader);
        const auto raw_bytes = get_le<std::uint32_t>(header.data());
        const auto packed_bytes = get_le<std::uint32_t>(header.data() + 4);
        if (packed_bytes > source.left() || raw_bytes > kMaxPart) return damaged();
        st = source.peek(packed_bytes, &next);
        if (!st.ok()) return st;
        plain.resize(packed_bytes);
        if (!cipher.crypt(false, header.data(), next, plain.data()) || !zstd_decompress(plain, raw_bytes, &part) || part.size() != raw_bytes ||
            !read_part(part, keys, &pages) || pages.size() > size - target.size()) {
            return damaged();
        }
        source.skip(packed_bytes);
        digest.add(pages);
        st = target.write(pages);
        if (!st.ok()) return st;
    }
    if (target.size() != size) return damaged();
    out_result->bytes = size;
    out_result->packed_bytes = source.size();
    st = digest.finish(&out_result->sha256_hex);
    return st.ok() ? target.finish() : st;
}

} // namespace ugarit::framework

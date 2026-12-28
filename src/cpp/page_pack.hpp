#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/page_store.hpp"
#include "ugarit/framework/status.hpp"

// The page file of a backup, compressed with Zstandard. The blocks of a page file are encrypted, and what is
// encrypted cannot be compressed. So each block is decrypted and unpacked first, and the result is encrypted
// again. Unpacking gives the page file back byte for byte.
//
//   48 bytes header: magic, number of the key, 4 bytes 0, salt (16), size of the page file, 8 bytes 0
//   parts: bytes before and after compression (4 + 4), tag of AES-256-GCM (16), content

namespace ugarit::framework {

// The key with a number that belongs to a purpose
using PagePackKey = std::function<Status(std::uint32_t id, std::string_view purpose, PageKey *out_key)>;

struct PagePackResult {
    std::string sha256_hex; // Of the page file
    std::uint64_t bytes = 0;
    std::uint64_t packed_bytes = 0;
};

// Writes dir/filename, encrypted with a new key made from the one with this number.
[[nodiscard]] Status pack_pages(FileSystem &fs, const std::string &pages_path, const std::string &dir, const std::string &filename,
                                const ugarit_uuid_t &db_uuid, std::uint32_t key_id, const PagePackKey &key, PagePackResult *out_result);

// Writes the page file to dir/filename. With an empty dir it only reads all of it.
[[nodiscard]] Status unpack_pages(FileSystem &fs, const std::string &packed_path, const std::string &dir, const std::string &filename,
                                  const ugarit_uuid_t &db_uuid, const PagePackKey &key, PagePackResult *out_result);

} // namespace ugarit::framework

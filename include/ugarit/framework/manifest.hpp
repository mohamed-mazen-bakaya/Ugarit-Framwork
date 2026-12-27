#ifndef UGARIT_FRAMEWORK_MANIFEST_HPP
#define UGARIT_FRAMEWORK_MANIFEST_HPP

#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/keystore.hpp"
#include "ugarit/framework/status.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework {

struct SealedSegmentInfo {
    std::uint64_t seg_num = 0;
    std::uint64_t base_lsn = 0;
    std::uint64_t end_lsn = 0;
    std::string sha256_hex;
};

struct Manifest {
    std::uint32_t format_version = 1U; // With 2 the checkpoint is a tree in the page file.
    ugarit_uuid_t db_uuid{};
    std::uint64_t generation_id = 1ULL;
    std::uint64_t checkpoint_lsn = 0ULL;
    std::string checkpoint_sha256;
    bool clean_shutdown = false;
    std::uint32_t active_key_id = 1U;
    std::vector<KeyRingEntry> wal_key_ring;
    std::vector<SealedSegmentInfo> sealed_segments;
};

class ManifestStore {
public:
    [[nodiscard]] static std::string to_json(const Manifest &m);
    [[nodiscard]] static Status from_json(std::string_view json, Manifest *out_manifest);

    [[nodiscard]] static Status load(
        FileSystem *fs,
        const std::string &data_dir,
        Manifest *out_manifest);

    [[nodiscard]] static Status publish(
        FileSystem *fs,
        const std::string &data_dir,
        const Manifest &manifest);
};

} // namespace ugarit::framework

#endif // UGARIT_FRAMEWORK_MANIFEST_HPP

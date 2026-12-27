#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/manifest.hpp"
#include "ugarit/framework/status.hpp"
#include "ugarit/framework/ugarit_abi.h"

namespace ugarit::framework {

struct CheckpointLease {
    std::uint64_t lease_id = 0;
    std::uint64_t generation_id = 0;
    std::uint64_t checkpoint_lsn = 0;
    std::string checkpoint_filename;
    std::uint64_t expires_epoch_s = 0;
};

class CheckpointLeaseManager {
public:
    Status acquire_lease(std::uint64_t generation_id,
                         std::uint64_t checkpoint_lsn,
                         const std::string &filename,
                         std::uint64_t now_epoch_s,
                         std::uint64_t ttl_seconds,
                         CheckpointLease *out_lease);

    Status renew_lease(std::uint64_t lease_id,
                       std::uint64_t now_epoch_s,
                       std::uint64_t ttl_seconds);

    Status release_lease(std::uint64_t lease_id);

    bool is_file_leased(const std::string &filename,
                        std::uint64_t now_epoch_s) const;

    std::vector<CheckpointLease> active_leases(std::uint64_t now_epoch_s) const;

private:
    mutable std::mutex mu_;
    std::uint64_t next_lease_id_ = 1;
    std::vector<CheckpointLease> leases_;
};

struct CheckpointMeta {
    ugarit_uuid_t db_uuid{};
    std::uint64_t generation_id = 0;
    std::uint64_t checkpoint_lsn = 0;
    std::string filename;
    std::string sha256_hex;
    std::uint64_t payload_bytes = 0;
};

struct OrphanSweepResult {
    std::vector<std::string> removed_files;
    std::vector<std::string> skipped_leased;
};

class WalEngine;

class CheckpointStore {
public:
    static std::string format_checkpoint_filename(std::uint64_t generation_id,
                                                  std::uint64_t checkpoint_lsn);
    // The data of a database with format 2. Only checkpoints write to it.
    static std::string format_pages_filename(std::uint64_t generation_id);

    static Status create_checkpoint(FileSystem &fs,
                                    const std::string &data_dir,
                                    std::uint64_t target_lsn,
                                    const std::vector<std::uint8_t> &payload,
                                    CheckpointMeta *out_meta,
                                    WalEngine *wal = nullptr);

    static Status load_checkpoint(FileSystem &fs,
                                  const std::string &data_dir,
                                  CheckpointMeta *out_meta,
                                  std::vector<std::uint8_t> *out_payload);

    // The checkpoint of a manifest that the caller holds, without reading manifest.json.
    static Status load_checkpoint(FileSystem &fs,
                                  const std::string &data_dir,
                                  const Manifest &manifest,
                                  CheckpointMeta *out_meta,
                                  std::vector<std::uint8_t> *out_payload);

    static Status sweep_orphans(FileSystem &fs,
                                const std::string &data_dir,
                                const CheckpointLeaseManager &leases,
                                std::uint64_t now_epoch_s,
                                OrphanSweepResult *out_result,
                                const WalEngine *wal = nullptr);
};

} // namespace ugarit::framework

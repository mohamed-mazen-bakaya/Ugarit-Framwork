#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/keystore.hpp"
#include "ugarit/framework/status.hpp"
#include "ugarit/framework/ugarit_abi.h"
#include "ugarit/framework/wal.hpp"

namespace ugarit::framework {

struct BackupSegmentInfo {
    std::string filename;
    std::uint64_t seg_num = 0;
    std::uint64_t base_lsn = 0;
    std::uint64_t end_lsn = 0;
    std::uint64_t bytes = 0;
    std::string sha256_hex;
};

struct BackupWrappedKey {
    std::uint32_t key_id = 0;
    std::string kek_id;
    std::vector<std::uint8_t> wrapped_blob;
};

struct BackupManifest {
    std::uint32_t format_version = 1U;
    ugarit_uuid_t db_uuid{};
    std::uint64_t source_generation_id = 0;
    std::uint64_t checkpoint_lsn = 0;
    std::string checkpoint_file;
    std::string checkpoint_sha256;
    std::uint64_t checkpoint_bytes = 0;
    // The page file of a database with format 2
    std::string pages_file;
    std::string pages_sha256;
    std::uint64_t pages_bytes = 0;
    std::uint64_t pages_packed_bytes = 0; // In the backup, if it is compressed with Zstandard, else 0. The two above are of the page file itself.
    std::uint64_t last_durable_lsn = 0;
    std::uint32_t active_key_id = 0;
    std::string kek_id;
    std::uint64_t created_epoch_s = 0;
    std::vector<BackupSegmentInfo> segments;
    std::vector<BackupWrappedKey> wrapped_keys;
    std::string manifest_hmac_hex;
    std::uint32_t manifest_crc32c = 0;
};

struct BackupOptions {
    std::uint64_t now_epoch_s = 0;
    bool compress = true; // The page file, with Zstandard. Versions before 17 of the framework cannot restore it.
};

struct RestoreOptions {
    std::uint64_t now_epoch_s = 0;
    std::uint64_t quarantine_grace_seconds = 72ULL * 3600ULL;
    std::uint64_t max_quarantine_bytes = 64ULL * 1024ULL * 1024ULL * 1024ULL;
    bool discard_previous = false;
    KeyStoreProtection keystore_protection = KeyStoreProtection::AUTO;
    // Log written after the backup, see archive_segment(). Empty: only the backup.
    std::string archive_dir;
    // Transactions committed after this moment (microseconds since 1970, UTC) or
    // this log position are left out. The moment must be after the backup was made.
    std::optional<std::uint64_t> target_time_us;
    std::optional<std::uint64_t> target_lsn;
};

struct RestoreResult {
    ugarit_uuid_t db_uuid{};
    std::uint64_t new_generation_id = 0;
    std::uint64_t checkpoint_lsn = 0;
    std::uint64_t restored_segments = 0;
    std::uint64_t last_lsn = 0;       // Last restored log position
    std::uint64_t last_commit_us = 0; // Of the last restored transaction in the log, 0 = unknown
    std::uint64_t quarantined_bytes = 0;
    std::string quarantine_subdir;
};

struct QuarantineEntry {
    std::string subdir_name;
    std::uint64_t generation_id = 0;
    std::uint64_t quarantined_epoch_s = 0;
    std::uint64_t expires_epoch_s = 0;
    std::uint64_t total_bytes = 0;
};

struct PurgeResult {
    std::vector<std::string> purged_subdirs;
    std::uint64_t freed_bytes = 0;
};

struct KekSummary {
    std::string kek_id;
    std::vector<std::uint32_t> key_ids;
};

struct EmergencyRecoveryResult {
    ugarit_uuid_t db_uuid{};
    std::uint64_t generation_id = 0;
    std::uint64_t recovered_through_lsn = 0;
    std::uint32_t new_key_id = 0;
    std::string unverified_tail_dir;
    std::vector<WalRecord> records;
};

class BackupStore {
public:
    static Status create_backup(FileSystem &fs,
                                WalEngine *wal,
                                const std::string &source_data_dir,
                                const std::string &backup_dir,
                                const LocalKeyStore &keystore,
                                KeyProvider *kek_provider,
                                const std::string &kek_id,
                                const BackupOptions &opts,
                                BackupManifest *out_manifest);

    static Status load_backup_manifest(FileSystem &fs,
                                       const std::string &backup_dir,
                                       BackupManifest *out_manifest);

    static Status restore(FileSystem &fs,
                          const std::string &backup_dir,
                          const std::string &target_data_dir,
                          KeyProvider *kek_provider,
                          const RestoreOptions &opts,
                          RestoreResult *out_result);

    // Reads all files of a backup and checks them as a restore does. Writes nothing.
    static Status verify(FileSystem &fs,
                         const std::string &backup_dir,
                         KeyProvider *kek_provider,
                         BackupManifest *out_manifest);

    // Copies a sealed segment and the wrapped keys it needs to the folder of the
    // database below archive_dir, and checks the copy. A segment that is there already is fine.
    static Status archive_segment(FileSystem &fs,
                                  const std::string &data_dir,
                                  const std::string &archive_dir,
                                  const LocalKeyStore &keystore,
                                  KeyProvider *kek_provider,
                                  const std::string &kek_id,
                                  const Manifest &manifest,
                                  const SealedSegmentInfo &segment);

    static std::string archive_folder(const std::string &archive_dir, const ugarit_uuid_t &db_uuid);

    // Wraps the keys in the archive folder of one database with another KEK.
    static Status rewrap_archive(FileSystem &fs,
                                 const std::string &archive_folder,
                                 KeyProvider *old_kek_provider,
                                 KeyProvider *new_kek_provider,
                                 const std::string &new_kek_id);

    static Status quarantine_segment(FileSystem &fs,
                                     const std::string &data_dir,
                                     const std::string &segment_filename,
                                     std::uint64_t now_epoch_s,
                                     std::uint64_t grace_seconds,
                                     std::string *out_quarantine_path);

    static Status list_quarantine(FileSystem &fs,
                                  const std::string &data_dir,
                                  std::vector<QuarantineEntry> *out_entries,
                                  std::uint64_t *out_total_bytes);

    static Status purge_expired_quarantine(FileSystem &fs,
                                           const std::string &data_dir,
                                           std::uint64_t now_epoch_s,
                                           PurgeResult *out_result);

    static Status list_keks(FileSystem &fs,
                            const std::string &backup_dir,
                            std::vector<KekSummary> *out_keks);

    static Status rewrap_kek(FileSystem &fs,
                             const std::string &backup_dir,
                             KeyProvider *old_kek_provider,
                             KeyProvider *new_kek_provider,
                             const std::string &new_kek_id);

    static Status recover_without_mac_key(FileSystem &fs,
                                          const std::string &data_dir,
                                          LocalKeyStore *keystore,
                                          std::uint64_t now_epoch_s,
                                          std::uint64_t grace_seconds,
                                          EmergencyRecoveryResult *out_result);
};

} // namespace ugarit::framework

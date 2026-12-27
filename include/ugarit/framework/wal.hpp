#ifndef UGARIT_FRAMEWORK_WAL_HPP
#define UGARIT_FRAMEWORK_WAL_HPP

#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/keystore.hpp"
#include "ugarit/framework/manifest.hpp"
#include "ugarit/framework/status.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

struct ugarit_sha256_ctx;

namespace ugarit::framework {

enum class DurabilityMode {
    STRICT_ATTESTED = 0,
    RELAXED_SINGLE_FSYNC = 1
};

enum class WalRecordType : std::uint16_t {
    BEGIN = 1,
    PUT = 2,
    DELETE_KEY = 3,
    COMMIT = 4,
    ABORT = 5,
    DDL = 6,
    CHECKPOINT_MARKER = 7
};

inline constexpr std::uint32_t WAL_BATCH_FLAG_ATTESTATION = 1U << 0U;

struct WalConfig {
    DurabilityMode durability_mode = DurabilityMode::STRICT_ATTESTED;
    std::uint64_t wal_segment_size_bytes = 64ULL * 1024ULL * 1024ULL;
    std::uint32_t max_record_bytes = UGARIT_MAX_RECORD_BYTES;
    std::uint32_t max_group_commit_batch_bytes = UGARIT_MAX_GROUP_COMMIT_BATCH_BYTES;
    std::uint32_t idle_attestation_timeout_ms = 2000U;
    std::uint64_t max_total_wal_bytes = 32ULL * 1024ULL * 1024ULL * 1024ULL;
    bool is_standby = false;
    std::uint32_t new_format_version = 1U; // Of a database that init_fresh makes
};

struct WalRecordInput {
    WalRecordType type = WalRecordType::PUT;
    std::uint64_t tx_id = 0;
    std::uint32_t flags = 0;
    std::vector<std::uint8_t> body;
};

struct WalRecord {
    std::uint64_t lsn = 0;
    WalRecordType type = WalRecordType::PUT;
    std::uint64_t tx_id = 0;
    std::uint32_t flags = 0;
    std::vector<std::uint8_t> body;
};

struct WalRecoveryResult {
    Manifest manifest{};
    std::vector<WalRecord> records;
    std::uint64_t last_replayed_lsn = 0;
    std::uint64_t max_durable_lsn = 0;
    std::uint64_t next_slot_seq = 0;
    std::uint64_t active_seg_num = 1;
    std::uint64_t truncated_bytes = 0;
    std::uint64_t total_wal_bytes = 0;
};

class WalEngine {
public:
    WalEngine() = default;
    ~WalEngine();

    WalEngine(const WalEngine &) = delete;
    WalEngine &operator=(const WalEngine &) = delete;

    [[nodiscard]] static std::string format_segment_filename(
        std::uint64_t generation_id,
        std::uint64_t seg_num);

    [[nodiscard]] static Status init_fresh(
        FileSystem *fs,
        LocalKeyStore *ks,
        const std::string &data_dir,
        const ugarit_uuid_t &db_uuid,
        const WalConfig &cfg = {});

    [[nodiscard]] static Status recover_streaming(
        FileSystem *fs,
        LocalKeyStore *ks,
        const std::string &data_dir,
        const WalConfig &cfg,
        const std::function<Status(WalRecord &&)> &on_record,
        WalRecoveryResult *out_result);

    [[nodiscard]] static Status recover(
        FileSystem *fs,
        LocalKeyStore *ks,
        const std::string &data_dir,
        const WalConfig &cfg,
        WalRecoveryResult *out_result);

    [[nodiscard]] Status open(
        FileSystem *fs,
        LocalKeyStore *ks,
        const std::string &data_dir,
        const WalConfig &cfg = {},
        WalRecoveryResult *out_recovery = nullptr);

    [[nodiscard]] Status append_batch(
        const std::vector<WalRecordInput> &records,
        std::uint64_t *out_last_lsn = nullptr,
        bool sync = true); // Without it nothing is certain before sync() or a later batch.
    [[nodiscard]] Status sync();
    // The first positions of all files that may still be there, oldest first
    [[nodiscard]] std::vector<std::uint64_t> segment_starts() const;

    [[nodiscard]] Status write_attestation_batch();
    [[nodiscard]] Status rotate_active_key(std::uint32_t *out_new_key_id = nullptr);
    // Forgets all keys but the active one, also in the key store. For when no file of the
    // log or of the data needs them any more.
    [[nodiscard]] Status retire_old_keys();
    // Does nothing if the segment has no records.
    [[nodiscard]] Status seal_active_segment();
    // Takes sealed segments up to this number, whose files are gone, out of the manifest.
    [[nodiscard]] Status forget_sealed_segments(std::uint64_t last_seg_num);
    [[nodiscard]] Status record_checkpoint(
        std::uint64_t checkpoint_lsn,
        const std::string &checkpoint_sha256 = {},
        std::uint32_t format_version = 0U); // 0: as before
    [[nodiscard]] Status clean_shutdown();

    [[nodiscard]] bool is_open() const;
    [[nodiscard]] bool is_poisoned() const;
    [[nodiscard]] std::uint64_t last_lsn() const;
    [[nodiscard]] std::uint32_t max_batch_bytes() const;
    [[nodiscard]] Manifest manifest() const;

private:
    [[nodiscard]] Status write_watermark_slot_locked(std::uint64_t acked_lsn);
    [[nodiscard]] Status open_or_create_segment_locked(
        std::uint64_t seg_num,
        std::uint64_t base_lsn,
        bool create_new);
    [[nodiscard]] Status sync_locked();
    [[nodiscard]] Status publish_locked(const Manifest &next);
    [[nodiscard]] Status write_attestation_batch_locked();
    [[nodiscard]] Status seal_active_segment_locked();
    void reset_seg_sha_locked();

    mutable std::mutex mu_;
    FileSystem *fs_ = nullptr;
    LocalKeyStore *ks_ = nullptr;
    std::string data_dir_;
    WalConfig cfg_{};
    Manifest manifest_{};
    std::unique_ptr<DirLock> dir_lock_;
    std::unique_ptr<FileHandle> seg_handle_;
    std::unique_ptr<FileHandle> slot_handles_[2];
    struct ugarit_sha256_ctx *seg_sha_ctx_ = nullptr;
    std::uint64_t active_seg_num_ = 1;
    std::uint64_t active_seg_base_lsn_ = 1;
    std::uint64_t active_seg_size_ = 0;
    std::uint64_t total_wal_bytes_ = 0;
    std::uint64_t last_lsn_ = 0;
    std::uint64_t synced_lsn_ = 0;
    std::uint64_t unsynced_bytes_ = 0;
    std::uint64_t next_slot_seq_ = 2;
    bool open_ = false;
    bool poisoned_ = false;

    friend class WalReader;
};

// Reads the log from a position on, while it grows. For what is not in memory any more.
class WalReader {
public:
    WalReader(WalEngine &wal, std::uint64_t from_lsn) : wal_(wal), next_lsn_(from_lsn) {}

    // The records of the next batch, or none at the end. NOT_FOUND: the file with this
    // position is gone.
    [[nodiscard]] Status next(std::vector<WalRecord> *out_records);

private:
    WalEngine &wal_;
    std::uint64_t next_lsn_;
    std::uint64_t segment_ = 0;
    std::uint64_t at_ = 0;
    std::unique_ptr<FileHandle> file_;
};

} // namespace ugarit::framework

#endif // UGARIT_FRAMEWORK_WAL_HPP

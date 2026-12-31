#pragma once

#include "ugarit/framework/backup_store.hpp"
#include "ugarit/framework/checkpoint.hpp"
#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/keystore.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/status.hpp"
#include "ugarit/framework/ugarit_abi.h"
#include "ugarit/framework/wal.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>

namespace ugarit::framework {

struct StorageConfig {
    std::string data_dir;
    WalConfig wal_config{};
    KeyStoreProtection keystore_protection = KeyStoreProtection::AUTO;
    // Encrypts the key store too, for example with a PKCS#11 device. A key store without this
    // protection gets it when the database is opened.
    std::shared_ptr<KeyProvider> keystore_protector;
    std::string keystore_protector_id = "keystore";
    FileSystem *filesystem = nullptr; // optional non-owning override; uses HostFileSystem when null
    bool sweep_orphans_on_open = true;
    std::size_t mvcc_auto_prune_threshold = 1024U;
    // Of a new database. 2: data on encrypted and compressed pages that are read when they
    // are needed. 1: as in older versions, all data in memory. An existing database keeps
    // its format until convert_storage.
    std::uint32_t storage_format = 2U;
    std::size_t page_cache_bytes = 256ULL * 1024ULL * 1024ULL;
    // With format 2: a checkpoint also starts when changes since the last one need this much memory.
    std::size_t checkpoint_memory_bytes = 128ULL * 1024ULL * 1024ULL;
    std::uint64_t checkpoint_log_bytes = 256ULL * 1024ULL * 1024ULL;
    std::chrono::milliseconds checkpoint_interval{std::chrono::minutes{5}}; // When there is something new
    // Statements that write fail while the log is larger. 0 = the smaller of 32 GiB
    // and a quarter of the disk. Used unless wal_config sets a limit of its own.
    std::uint64_t max_log_bytes = 0U;
    // The keys of backups and of the log archive are wrapped by this provider.
    // BACKUP DATABASE and the archive need it.
    std::shared_ptr<KeyProvider> backup_keys;
    std::string backup_key_id = "backup";
    // Copies the log here, at the latest this long after a change, so that a backup
    // can be restored up to any later moment. Empty = no archive.
    std::string archive_dir;
    std::chrono::milliseconds archive_interval{std::chrono::minutes{1}};
};

struct StorageOpenInfo {
    ugarit_uuid_t db_uuid{};
    std::uint64_t generation_id = 0;
    std::uint64_t checkpoint_lsn = 0;
    std::uint64_t last_lsn = 0;
    std::size_t replayed_wal_records = 0;
    bool clean_prior_shutdown = false;
    OrphanSweepResult startup_sweep{};
};

struct CheckpointResult {
    CheckpointMeta meta{};
    std::uint64_t snapshot_ts = 0;
    bool was_noop = false;
    OrphanSweepResult sweep{};
};

struct StorageStats {
    bool is_open = false;
    bool is_poisoned = false;
    ugarit_uuid_t db_uuid{};
    std::uint64_t generation_id = 0;
    std::uint64_t checkpoint_lsn = 0;
    std::uint64_t last_lsn = 0;
    std::uint64_t applied_wal_lsn = 0;
    std::uint32_t active_key_id = 0;
    std::uint64_t committed_ts = 0;
    std::size_t active_snapshots = 0;
    std::size_t total_versions = 0;
    ugarit_status_t checkpoint_status = UGARIT_OK; // Of the last automatic checkpoint
    std::uint64_t automatic_checkpoints = 0;
    bool archives_log = false;
    ugarit_status_t archive_status = UGARIT_OK; // Of the last copy to the archive
    std::uint64_t archived_lsn = 0;             // All log up to here is in the archive
    ugarit_status_t backup_status = UGARIT_OK;  // Of the last backup, also of one before the last start
    std::int64_t backup_time = 0;               // In seconds since 1970. 0: there was none
    std::uint64_t log_bytes = 0;     // Size of the finished log files that are still needed
    std::uint64_t max_log_bytes = 0; // 0 = left to wal_config
    std::uint32_t storage_format = 0;
    std::size_t version_bytes = 0;   // Memory for changes that are not on pages yet
    PageStoreStats pages{};          // With format 2
};

// A folder with a log, checkpoints, pages and keys, and the versions of all rows on top of them.
// A database inherits from it, and answers its questions about what it keeps there.
class StorageEngine {
public:
    StorageEngine() = default;
    virtual ~StorageEngine();

    StorageEngine(const StorageEngine &) = delete;
    StorageEngine &operator=(const StorageEngine &) = delete;

    [[nodiscard]] static Status init_fresh(const StorageConfig &cfg, ugarit_uuid_t *out_uuid = nullptr,
                                           const ugarit_uuid_t *explicit_uuid = nullptr);
    [[nodiscard]] static Status restore_from_backup(FileSystem *fs, const std::string &backup_dir, const std::string &target_data_dir,
                                                    KeyProvider *kek_provider, const RestoreOptions &opts, RestoreResult *out_result);

    [[nodiscard]] Status open(const StorageConfig &cfg, StorageOpenInfo *out_info = nullptr, std::uint64_t now_epoch_s = 0);
    // Returns WRITE_BUSY while transactions are active. Finish them and retry.
    [[nodiscard]] Status close();

    [[nodiscard]] Status checkpoint(CheckpointResult *out_result = nullptr, std::uint64_t now_epoch_s = 0, bool sweep_after = true);

    // Moves a database with format 1 to format 2. It needs a moment without transactions.
    // Older versions cannot open it afterwards, so make a backup first.
    [[nodiscard]] Status convert_storage();

    // Moves data to free places in the page file, and gives the rest back to the disk.
    // Statements go on meanwhile. Does nothing with format 1.
    [[nodiscard]] Status shrink_storage();

    [[nodiscard]] Status sweep_orphans(std::uint64_t now_epoch_s, OrphanSweepResult *out_result);

    // Other sessions go on reading and writing. The files are checked after writing.
    [[nodiscard]] Status create_backup(const std::string &backup_dir, KeyProvider *kek_provider, const std::string &kek_id,
                                       const BackupOptions &opts, BackupManifest *out_manifest);

    [[nodiscard]] Status rotate_wal_key(std::uint32_t *out_new_key_id = nullptr);
    // Writes all data again with a new key, while other sessions go on, and deletes the old
    // keys. They stay when the archive does not have the old log yet; call it again then.
    [[nodiscard]] Status change_key(std::uint32_t *out_new_key_id = nullptr, bool *out_old_deleted = nullptr);
    // Replaces what protects the key store. Null removes it.
    [[nodiscard]] Status protect_keystore(std::shared_ptr<KeyProvider> protector, const std::string &key_id);

    [[nodiscard]] Status begin_transaction(MvccTransaction &tx);
    [[nodiscard]] Status commit_transaction(MvccTransaction &tx, std::uint64_t *out_commit_ts = nullptr);
    void abort_transaction(MvccTransaction &tx);

    [[nodiscard]] bool is_open() const;
    [[nodiscard]] bool is_poisoned() const;
    [[nodiscard]] StorageStats stats() const;

    // What the owner of a thread for upkeep keeps between two calls of keep_log
    struct Upkeep {
        using Clock = std::chrono::steady_clock;

        Clock::time_point last_checkpoint = Clock::now();
        Clock::time_point not_before = Clock::now(); // Of the next try
        Clock::time_point next_archive = Clock::now();
        Clock::duration last_duration{};
        std::uint64_t checkpoint_lsn = 0; // Last record when the checkpoint ended
        std::uint64_t seen_lsn = 0;
        Clock::time_point seen_at = Clock::now();
        bool attested = true;
        std::size_t left_bytes = 0; // The least memory for versions since the last checkpoint, while
        std::uint64_t left_ts = 0;  // transactions from before its end are active
    };
    // Copies the log to the archive when it is time, and with checkpoints writes one when the log
    // or the memory for changes is large, or the last one is old. Call it about once a second from
    // one thread, which ends before the engine is closed. The first call begins with first_upkeep().
    void keep_log(Upkeep &state, bool checkpoints, std::stop_token stop);
    [[nodiscard]] Upkeep first_upkeep() const;

    // Borrowed. Keep the engine open, and synchronize these accesses with any concurrent open or close.
    [[nodiscard]] MvccStore *store() noexcept { return store_.get(); }
    [[nodiscard]] const MvccStore *store() const noexcept { return store_.get(); }
    [[nodiscard]] WalEngine *wal() noexcept { return wal_.get(); }
    [[nodiscard]] const WalEngine *wal() const noexcept { return wal_.get(); }
    [[nodiscard]] CheckpointLeaseManager &lease_manager() noexcept { return leases_; }
    [[nodiscard]] const CheckpointLeaseManager &lease_manager() const noexcept { return leases_; }
    [[nodiscard]] const std::string &data_dir() const noexcept { return data_dir_; }

protected:
    // ---- What the engine asks its owner. Nothing here is required.
    // Removes a part of the data that nothing uses any more, before a checkpoint
    [[nodiscard]] virtual Status clean_locked() { return Status::Ok(); }
    // Log that must stay although a checkpoint covers it, for example for other servers
    struct LogToKeep {
        std::uint64_t bytes = 0;    // At least as much
        std::uint64_t from_lsn = 0; // Beyond that only what ends before this. 0: nothing
    };
    [[nodiscard]] virtual std::optional<LogToKeep> log_to_keep() const { return std::nullopt; }
    // Before closing: ends what the owner itself does. An error keeps the engine open.
    [[nodiscard]] virtual Status finish_locked();
    // Gives back all that uses the store or the log. Follows on finish_locked, and on an open that failed.
    virtual void release_locked() noexcept {}

    struct OpenSteps {
        // When the log is open and the store still empty. has_data: whether there was a commit before.
        // keep_tail: the last entries of the log wait, because others decide on them.
        std::function<Status(bool has_data, bool &keep_tail)> before_load;
        std::function<Status()> before_replay; // The store has the data of the checkpoint.
    };
    // Needs lifecycle_mu_. After an error everything is closed.
    [[nodiscard]] Status open_locked(const StorageConfig &cfg, const OpenSteps &steps, StorageOpenInfo *out_info, std::uint64_t now_epoch_s);
    void reset_locked() noexcept;

    // For format 1
    [[nodiscard]] Status checkpoint_locked(CheckpointResult *out_result, std::uint64_t now_epoch_s, bool sweep_after);
    // For a database with pages. Needs backup_mu_, which keeps the database open, and not
    // lifecycle_mu_, so statements go on.
    [[nodiscard]] Status checkpoint_pages(CheckpointResult *out_result, std::uint64_t now_epoch_s, bool sweep_after,
                                          PageRewrite rewrite = PageRewrite::None);
    [[nodiscard]] Status shrink_storage_locked(); // Needs backup_mu_
    // Deletes the parts of the log that the last checkpoint covers.
    [[nodiscard]] Status remove_old_log_locked(bool also_what_stays = false);
    [[nodiscard]] StorageStats stats_locked() const;
    // Remembers how a backup ended, in a file of the data folder. The owner calls it, because a backup can
    // have more parts than those of the engine. Without space on the disk it is known until the engine closes.
    void note_backup(const Status &status);
    // A backup or an archive in the data folder would mix with the files of the database.
    [[nodiscard]] static bool is_inside(const std::string &path, const std::string &folder);

    // Held while files of the log and of checkpoints are copied, and to remove
    // them, to rotate keys and to close. Locked before lifecycle_mu_.
    std::mutex backup_mu_;
    mutable std::shared_mutex lifecycle_mu_;
    // Statements pass through before they lock lifecycle_mu_. Whoever holds it
    // gets the exclusive lock once the running statements end.
    std::mutex gate_;
    // Locks lifecycle_mu_ alone. It holds the gate and tries: a thread that waits in the
    // lock itself can keep out readers that the running statements wait for, such as
    // the parts of queries from other servers.
    void lock_alone(std::unique_lock<std::shared_mutex> &lock);

    bool open_ = false;
    std::string data_dir_;
    WalConfig wal_config_{};
    KeyStoreProtection keystore_protection_ = KeyStoreProtection::AUTO;
    CheckpointLeaseManager leases_;
    // Destruction order is reverse of declaration: store_ -> wal_ -> ks_ -> owned_fs_
    std::unique_ptr<HostFileSystem> owned_fs_;
    FileSystem *fs_ = nullptr;
    std::unique_ptr<LocalKeyStore> ks_;
    std::unique_ptr<WalEngine> wal_;
    std::unique_ptr<MvccStore> store_;
    std::shared_ptr<KeyProvider> backup_keys_;
    std::string backup_key_id_;
    std::string archive_dir_;
    std::atomic<std::uint64_t> log_bytes_{0}; // Kept current by keep_log and by checkpoints
    std::uint64_t max_log_bytes_ = 0;
    std::chrono::milliseconds checkpoint_interval_{0};

private:
    [[nodiscard]] Status load_locked(const StorageConfig &cfg, const OpenSteps &steps, StorageOpenInfo *out_info, std::uint64_t now_epoch_s);
    [[nodiscard]] Status attach_pages(const Manifest &manifest, const PageCheckpoint *checkpoint);
    [[nodiscard]] Status data_key(std::uint32_t id, std::string_view purpose, PageKey *out);
    std::uint64_t measure_log();       // Returns the part that a checkpoint would make superfluous
    void archive_log_locked(bool now); // Needs backup_mu_
    void load_backup_note();
    void write_checkpoint_in_time(Upkeep &state, bool checkpoints, std::stop_token stop);

    ugarit_uuid_t db_uuid_{};
    std::atomic<std::uint32_t> active_key_{0};
    std::mutex data_keys_mu_;
    std::map<std::pair<std::uint32_t, std::string>, PageKey, std::less<>> data_keys_;
    std::size_t page_cache_bytes_ = 0;
    std::size_t checkpoint_memory_bytes_ = 0;
    std::uint64_t checkpoint_log_bytes_ = 0;
    std::atomic<ugarit_status_t> checkpoint_status_{UGARIT_OK};
    std::atomic<std::uint64_t> automatic_checkpoints_{0};
    std::mutex log_sizes_mu_;
    std::map<std::uint64_t, std::uint64_t> log_sizes_; // By segment number
    std::chrono::milliseconds archive_interval_{0};
    std::chrono::steady_clock::time_point last_seal_{};
    std::atomic<std::uint64_t> archived_segment_{0};
    std::atomic<std::uint64_t> archived_lsn_{0};
    std::atomic<ugarit_status_t> archive_status_{UGARIT_OK};
    mutable std::mutex backup_note_mu_; // Locked after lifecycle_mu_
    ugarit_status_t backup_status_ = UGARIT_OK;
    std::int64_t backup_time_ = 0;
};

} // namespace ugarit::framework

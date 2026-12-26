#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "ugarit/framework/lock_manager.hpp"
#include "ugarit/framework/status.hpp"
#include "ugarit/framework/wal.hpp"

namespace ugarit::framework {

struct MvccRow {
    std::string key;
    std::vector<std::uint8_t> value;
};

struct MvccPruneStats {
    std::size_t keys_inspected = 0;
    std::size_t versions_pruned = 0;
    std::size_t tombstones_reclaimed = 0;
};

class MvccStore;

// The lock that another transaction held when WRITE_BUSY was returned.
struct LockConflict {
    std::string key;
    LockMode mode = LockMode::GUARD;
};

class MvccTransaction {
public:
    MvccTransaction() = default;
    ~MvccTransaction();

    MvccTransaction(const MvccTransaction &) = delete;
    MvccTransaction &operator=(const MvccTransaction &) = delete;

    MvccTransaction(MvccTransaction &&other) noexcept;
    MvccTransaction &operator=(MvccTransaction &&other) noexcept;

    [[nodiscard]] bool is_active() const noexcept { return active_; }
    [[nodiscard]] std::uint64_t tx_id() const noexcept { return tx_id_; }
    [[nodiscard]] std::uint64_t snapshot_ts() const noexcept { return snapshot_ts_; }
    [[nodiscard]] bool has_writes() const noexcept { return !write_set_.empty(); }

    // Shown with the locks of this transaction.
    void set_owner(std::string owner) { owner_ = std::move(owner); }
    // Stays after the end of the transaction, so that the caller can wait for the lock.
    [[nodiscard]] const std::optional<LockConflict> &conflict() const noexcept { return conflict_; }

private:
    friend class MvccStore;

    struct PendingWrite {
        bool deleted = false;
        std::vector<std::uint8_t> value;
    };

    MvccStore *store_ = nullptr;
    std::shared_ptr<std::atomic<bool>> store_alive_;
    std::shared_ptr<LockManager> locks_;
    std::uint64_t tx_id_ = 0;
    std::uint64_t snapshot_ts_ = 0;
    bool active_ = false;
    std::map<std::string, PendingWrite> write_set_;
    std::set<std::string, std::less<>> guarded_keys_;

    // The value that a write replaced, kept while there is a savepoint.
    struct Undo {
        std::string key;
        std::optional<PendingWrite> before;
    };
    struct Savepoint {
        std::size_t undo = 0;
        std::size_t locks = 0;
        std::set<std::string, std::less<>> guarded_keys;
    };
    std::vector<Undo> undo_;
    std::vector<Savepoint> savepoints_;
    std::string owner_;
    std::optional<LockConflict> conflict_;
};

class MvccStore {
public:
    explicit MvccStore(WalEngine *wal = nullptr);
    ~MvccStore();

    MvccStore(const MvccStore &) = delete;
    MvccStore &operator=(const MvccStore &) = delete;

    void attach_wal(WalEngine *wal);
    void set_auto_prune_threshold(std::size_t threshold);

    [[nodiscard]] Status begin(MvccTransaction *out_tx);

    [[nodiscard]] Status get(const MvccTransaction &tx,
                             std::string_view key,
                             bool *out_found,
                             std::vector<std::uint8_t> *out_value) const;

    [[nodiscard]] Status scan(const MvccTransaction &tx,
                              std::string_view start_key,
                              std::string_view end_key,
                              std::vector<MvccRow> *out_rows) const;

    [[nodiscard]] Status scan_prefix(const MvccTransaction &tx,
                                     std::string_view prefix,
                                     std::vector<MvccRow> *out_rows) const;

    // Returns up to limit snapshot-visible keys in order, strictly after the cursor.
    // Use an empty cursor for the first page and the last returned key after that.
    // The cursor can refer to a key in out_rows from the previous page.
    [[nodiscard]] Status scan_prefix_page(const MvccTransaction &tx,
                                          std::string_view prefix, std::string_view after,
                                          std::size_t limit, std::vector<MvccRow> *out_rows) const;

    // Protect an existing, snapshot-visible key until the transaction ends.
    // Other guards may coexist. A writer to the guarded key must retry while
    // another guard is active, or if a guarded write committed after its snapshot.
    [[nodiscard]] Status guard_key(MvccTransaction &tx, std::string_view key);

    // Holds a lock without a write. The key need not exist. EXCLUSIVE fails like a
    // write when the key has a newer version than the snapshot, and so does SHARE
    // when a transaction that guarded the key has committed since.
    [[nodiscard]] Status lock_key(MvccTransaction &tx, std::string_view key, LockMode mode);

    // Waits for a lock that was refused, and gets it. The transaction can be a new
    // one. Its snapshot stays, so an autocommit statement calls refresh afterwards.
    // No other transaction can go on that needs a mutex the caller holds.
    [[nodiscard]] static Status wait_for(MvccTransaction &tx, const LockConflict &conflict, LockManager::Clock::time_point deadline,
                                         const std::function<Status()> &stop = {});

    // Moves the snapshot to the newest commit. Only before the first write.
    [[nodiscard]] Status refresh(MvccTransaction &tx);

    // Savepoints are numbered from 0. Going back to one undoes all later writes and
    // gives back the later locks. The savepoint itself stays, later ones end.
    // Releasing a savepoint also releases the later ones.
    [[nodiscard]] Status set_savepoint(MvccTransaction &tx, std::size_t *out_number);
    [[nodiscard]] Status rollback_to_savepoint(MvccTransaction &tx, std::size_t number);
    [[nodiscard]] Status release_savepoint(MvccTransaction &tx, std::size_t number);

    // The locks of all transactions, first the ones that somebody waits for.
    [[nodiscard]] std::vector<LockInfo> locks(std::size_t limit) const { return locks_->list(limit); }

    [[nodiscard]] Status put(MvccTransaction &tx,
                             std::string_view key,
                             const std::vector<std::uint8_t> &value);

    [[nodiscard]] Status del(MvccTransaction &tx,
                             std::string_view key);

    [[nodiscard]] Status commit(MvccTransaction &tx,
                                std::uint64_t *out_commit_ts = nullptr);

    void abort(MvccTransaction &tx);

    Status prune(std::size_t max_entries = static_cast<std::size_t>(-1),
                 MvccPruneStats *out_stats = nullptr);

    [[nodiscard]] Status replay_wal_records(const std::vector<WalRecord> &records);

    [[nodiscard]] Status serialize_snapshot(std::uint64_t *out_snapshot_ts,
                                            std::vector<std::uint8_t> *out_bytes,
                                            std::uint64_t *out_applied_wal_lsn = nullptr) const;

    [[nodiscard]] Status load_snapshot(const std::vector<std::uint8_t> &bytes);

    [[nodiscard]] std::uint64_t committed_ts() const;
    [[nodiscard]] std::uint64_t applied_wal_lsn() const;
    [[nodiscard]] std::size_t active_snapshot_count() const;
    [[nodiscard]] std::size_t total_version_count() const;

private:
    struct Version {
        std::uint64_t commit_ts = 0;
        bool deleted = false;
        std::vector<std::uint8_t> value;
    };

    struct KeyState {
        std::vector<Version> versions; // sorted ascending by commit_ts
        std::uint64_t latest_commit_ts = 0;
        std::uint64_t latest_guarded_write_ts = 0;
    };

    void release_tx_locked(MvccTransaction &tx);
    void prune_locked(std::size_t max_entries, MvccPruneStats *out_stats);
    [[nodiscard]] Status acquire(MvccTransaction &tx, std::string_view key, LockMode mode);
    [[nodiscard]] Status write(MvccTransaction &tx, std::string_view key, MvccTransaction::PendingWrite &&value);
    static const Version *find_visible_version(const KeyState &ks,
                                               std::uint64_t snapshot_ts);

    std::shared_ptr<LockManager> locks_ = std::make_shared<LockManager>();
    std::shared_ptr<std::atomic<bool>> alive_ = std::make_shared<std::atomic<bool>>(true);
    mutable std::mutex mu_;
    std::mutex commit_order_mu_;
    WalEngine *wal_ = nullptr;
    std::uint64_t next_tx_id_ = 1;
    std::uint64_t committed_ts_ = 0;
    std::uint64_t applied_wal_lsn_ = 0;
    std::size_t auto_prune_threshold_ = 1024U;
    std::map<std::string, KeyState, std::less<>> index_;
    std::multiset<std::uint64_t> active_snapshots_;
    std::multimap<std::uint64_t, std::string> obsolete_index_;
};

using TxnManager = MvccStore;

} // namespace ugarit::framework

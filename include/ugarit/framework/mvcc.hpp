#pragma once

#include <array>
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
#include "ugarit/framework/page_store.hpp"
#include "ugarit/framework/status.hpp"
#include "ugarit/framework/turn_mutex.hpp"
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

// What the checkpoint file of a database with pages holds: where the tree is in the
// page file, and up to which commit and log position it goes.
struct PageCheckpoint {
    PageRoot root{};
    std::uint64_t snapshot_ts = 0;
    std::uint64_t wal_lsn = 0;

    [[nodiscard]] std::vector<std::uint8_t> encode() const;
    [[nodiscard]] static bool is_one(const std::vector<std::uint8_t> &bytes);
    [[nodiscard]] static Status decode(const std::vector<std::uint8_t> &bytes, PageCheckpoint *out);
};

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
    [[nodiscard]] bool has_writes() const noexcept { return !write_set_.empty() || !appended_.empty(); }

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
    struct Appended {
        std::string prefix;
        std::vector<std::uint8_t> value;
    };
    std::vector<Appended> appended_; // Their keys are made at the commit.
    std::set<std::string, std::less<>> guarded_keys_;

    // The value that a write replaced, kept while there is a savepoint.
    struct Undo {
        std::string key;
        std::optional<PendingWrite> before;
    };
    struct Savepoint {
        std::size_t undo = 0;
        std::size_t locks = 0;
        std::size_t appended = 0;
        std::set<std::string, std::less<>> guarded_keys;
    };
    std::vector<Undo> undo_;
    std::vector<Savepoint> savepoints_;
    std::string owner_;
    std::optional<LockConflict> conflict_;

    // The state on disk that this transaction reads below the versions in memory.
    struct Base {
        std::shared_ptr<PageStore> pages;
        PageRootPtr root;
        std::uint64_t ts = 0;
    };
    std::shared_ptr<const Base> base_;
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

    // Where the next part of a scan can begin, so that several threads can read one range: a
    // key after start and before end, with about so many rows before it. Empty if there is
    // none. Reads much less than a scan.
    [[nodiscard]] Status split(const MvccTransaction &tx, std::string_view start, std::string_view end,
                               std::size_t rows, std::string *out_key) const;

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

    // Adds a value at the end of the list below prefix. Its key is
    // prefix, commit time (20 digits), "/", number in the transaction (10 digits).
    // The commit makes it, so the keys of a list are in the order of the commits: who has
    // read a list up to a key finds everything that comes later behind it. The
    // transaction itself does not see the value.
    [[nodiscard]] Status append(MvccTransaction &tx, std::string_view prefix, std::vector<std::uint8_t> value);
    [[nodiscard]] static std::string appended_key(std::string_view prefix, std::uint64_t commit_ts, std::uint64_t number);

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

    // From now on checkpoints go to pages, and memory only keeps what changed since the
    // last one. With a checkpoint its state replaces everything in memory. Without one
    // the pages are empty, and the first checkpoint moves all data there.
    [[nodiscard]] Status attach_pages(std::shared_ptr<PageStore> pages, const PageCheckpoint *checkpoint);

    // Writes the committed state to the pages while transactions go on. When the result is
    // stored safely, publish_pages makes it the state that new transactions start from,
    // and memory is freed. One caller at a time.
    [[nodiscard]] Status write_pages(PageCheckpoint *out_checkpoint, PageRewrite rewrite = PageRewrite::None);
    void publish_pages(const PageCheckpoint &checkpoint);
    // Writes a record without content, so that a checkpoint without new commits, for
    // example to make the file smaller, has a new log position.
    [[nodiscard]] Status advance_log();
    [[nodiscard]] std::shared_ptr<PageStore> pages() const;

    // Encrypts keys and values in the log. Called with 0 for the newest key.
    void set_log_key(std::function<Status(std::uint32_t id, PageKey *out_key)> key);

    [[nodiscard]] std::uint64_t committed_ts() const;
    [[nodiscard]] std::uint64_t applied_wal_lsn() const;
    [[nodiscard]] std::size_t active_snapshot_count() const;
    // Of the active transactions, or the last commit without one
    [[nodiscard]] std::uint64_t oldest_snapshot() const;
    [[nodiscard]] std::size_t total_version_count() const;
    // About the memory that the versions need
    [[nodiscard]] std::size_t version_bytes() const;

private:
    using Base = MvccTransaction::Base;

    struct Version {
        std::uint64_t commit_ts = 0;
        PageValue value; // None when the key was deleted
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
    void trim_locked(std::size_t max_keys);
    [[nodiscard]] std::uint64_t oldest_base_locked() const;
    void add_version_locked(const std::string &key, std::uint64_t commit_ts, PageValue value);
    [[nodiscard]] Status find(const MvccTransaction &tx, std::string_view key, PageValue *out_value) const;
    struct Range {
        std::string_view prefix;
        std::string_view end; // Empty: no end
    };
    [[nodiscard]] Status scan_range(const MvccTransaction &tx, std::string_view start, bool after, const Range &range,
                                    std::size_t limit, std::vector<MvccRow> *out_rows) const;
    [[nodiscard]] Status append_to_log(WalEngine &wal, const MvccTransaction &tx, std::uint64_t *out_lsn);
    struct LogKey {
        std::uint32_t id = 0;
        std::array<std::uint8_t, 16> salt{};
        std::array<std::uint8_t, 32> key{};
    };
    [[nodiscard]] Status derive_log_key(LogKey *key) const;
    static const Version *find_visible_version(const KeyState &ks,
                                               std::uint64_t snapshot_ts);

    std::shared_ptr<LockManager> locks_ = std::make_shared<LockManager>();
    std::shared_ptr<std::atomic<bool>> alive_ = std::make_shared<std::atomic<bool>>(true);
    mutable TurnMutex mu_; // Checkpoints go first.
    std::mutex commit_order_mu_;
    WalEngine *wal_ = nullptr;
    std::uint64_t next_tx_id_ = 1;
    std::uint64_t committed_ts_ = 0;
    std::uint64_t applied_wal_lsn_ = 0;
    std::size_t auto_prune_threshold_ = 1024U;
    std::map<std::string, KeyState, std::less<>> index_;
    std::multiset<std::uint64_t> active_snapshots_;
    std::multimap<std::uint64_t, std::string> obsolete_index_;
    std::size_t version_bytes_ = 0;

    // Versions up to the oldest state on disk that is in use can leave memory.
    std::shared_ptr<const Base> base_;
    std::multiset<std::uint64_t> active_bases_;
    std::uint64_t trimmed_to_ = 0;
    std::uint64_t trim_to_ = 0; // Of the pass that runs, 0 for none
    std::string trim_key_;      // Where it goes on

    std::function<Status(std::uint32_t, PageKey *)> log_key_;
    LogKey log_session_{}; // Used below commit_order_mu_
};

using TxnManager = MvccStore;

} // namespace ugarit::framework

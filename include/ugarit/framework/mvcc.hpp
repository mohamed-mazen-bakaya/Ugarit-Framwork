#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <condition_variable>
#include <deque>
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
    std::uint64_t term = 0; // Of the last commit, in a cluster

    [[nodiscard]] std::vector<std::uint8_t> encode() const;
    [[nodiscard]] static bool is_one(const std::vector<std::uint8_t> &bytes);
    [[nodiscard]] static Status decode(const std::vector<std::uint8_t> &bytes, PageCheckpoint *out);
};

// One transaction in the log that all servers of a cluster have. Its index is the time of
// the commit, so a snapshot of one server has the same rows as the same one of the others.
struct LogWrite {
    std::string key;
    PageValue value; // None: the key is deleted.
};
struct LogEntry {
    std::uint64_t index = 0;
    std::uint64_t term = 0;
    std::uint64_t time_us = 0; // Since 1970, UTC
    std::vector<LogWrite> writes; // In the order of the keys

    [[nodiscard]] std::size_t bytes() const;
    [[nodiscard]] std::vector<std::uint8_t> encode() const;
    [[nodiscard]] static Status decode(const std::uint8_t *data, std::size_t size, LogEntry *out);
};
using LogEntryPtr = std::shared_ptr<const LogEntry>;

// What the store asks and tells the part that keeps the servers of a cluster together
class CommonLog {
public:
    virtual ~CommonLog() = default;
    // The term in which this server is the main one and has everything older, or 0
    [[nodiscard]] virtual std::uint64_t writable_term() const noexcept = 0;
    // This server has written an entry of its own to its disk. A majority has to do the same.
    virtual void appended(std::uint64_t term, std::uint64_t index) = 0;
};

// Which rows this server of a cluster keeps, and how to read those that only others have.
// Everybody has the whole log, so a transaction is one entry of it wherever its rows are.
class Placement {
public:
    virtual ~Placement() = default;
    // Whether there are such rows at all. Asked before everything else
    [[nodiscard]] virtual bool divides() const noexcept = 0;
    // An entry is about to be applied, also one that the log has after a start. Its keys are asked
    // for next. The store holds its mutex, so neither function can call it. Returns whether the entry
    // only brings rows as they are to another server, so that they were not changed.
    [[nodiscard]] virtual bool applying(const LogEntry &entry) = 0;
    [[nodiscard]] virtual bool keeps(std::string_view key) const = 0;

    // Whether a snapshot of this server has a key, and where that can end. Empty: nowhere
    struct Piece {
        bool here = true;
        std::string end;
    };
    [[nodiscard]] virtual Piece piece(std::string_view key, std::uint64_t snapshot) const = 0;
    // Read from another server, below its versions of the same snapshot. The keys are those of one piece.
    [[nodiscard]] virtual Status get(std::uint64_t snapshot, std::string_view key, PageValue *out_value) const = 0;
    struct Row {
        std::string key;
        PageValue value;
    };
    // The next rows, up to about limit. An empty end is none. out_done: there are no more.
    [[nodiscard]] virtual Status scan(std::uint64_t snapshot, std::string_view start, bool after, std::string_view end, std::size_t limit,
                                      std::vector<Row> *out_rows, bool *out_done) const = 0;
    // The ranges that this server does not keep, in order. A checkpoint of that snapshot leaves them out.
    struct Range {
        std::string begin, end;
    };
    [[nodiscard]] virtual std::vector<Range> absent(std::uint64_t snapshot) const = 0;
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
    std::uint64_t term_ = 0;          // Of the cluster when it began
    std::uint64_t copy_ = 0;          // Which content of the store it reads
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
    // Reads what was committed up to this snapshot, which has to be applied already. STALE_SNAPSHOT:
    // its versions are gone. See hold.
    [[nodiscard]] Status begin_at(MvccTransaction *out_tx, std::uint64_t snapshot);
    // Keeps the versions that snapshots from this one on need, also when no transaction here uses them. 0: only
    // those of transactions
    void hold(std::uint64_t snapshot);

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

    // About how much of the file the keys with this start take on this server, as of the last checkpoint. 0 without pages
    [[nodiscard]] Status stored_bytes(const MvccTransaction &tx, std::string_view prefix, std::uint64_t *out_bytes) const;

    // Up to limit rows of the range, from start on or after it. An empty end is none.
    [[nodiscard]] Status scan_page(const MvccTransaction &tx, std::string_view start, bool after, std::string_view end,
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

    // The last entries of the common log of a cluster are applied too, or with keep_tail
    // they wait for apply(), because this server does not know whether a majority has them.
    [[nodiscard]] Status replay_wal_records(const std::vector<WalRecord> &records, bool keep_tail = false);

    // ---- Servers of a cluster. From join_log on every commit is an entry of the common log:
    // it is written here, and seen by others once apply() was called for it.
    // memory_bytes limits the entries that stay in memory for servers that need them again.
    void join_log(CommonLog *log, std::size_t memory_bytes);
    // Before the first transaction, and before the log is read. Must live longer than the store's last use.
    void set_placement(Placement *placement) { placement_ = placement; }
    // Whether anything of this range is still here, also as an old version
    [[nodiscard]] Status has_any(std::string_view start, std::string_view end, bool *out_found) const;
    // After a start: looks for the entries before the checkpoint that the files still have,
    // so that LogReader finds them for a server that was away.
    [[nodiscard]] Status read_history();
    // Commits that still wait return, and their outcome is not known.
    void abandon_waiting();
    // The main server writes something of its own. The index is the one of the new entry.
    [[nodiscard]] Status propose(std::uint64_t term, std::vector<LogWrite> writes, std::uint64_t *out_index);
    // A standby stores entries of the main server, which follow each other. Entries it has
    // already are left out, and other ones in their place are replaced. STALE_GENERATION: an
    // entry that is applied would have to be replaced, so this server needs a copy.
    [[nodiscard]] Status append_entries(const std::vector<LogEntryPtr> &entries);
    // A majority has the entries up to index. Calls watch with false before a transaction can
    // see an entry, and with true after it, before the next one.
    void apply(std::uint64_t index, const std::function<void(const LogEntry &, bool applied)> &watch = {});
    [[nodiscard]] std::uint64_t last_index() const;
    [[nodiscard]] std::optional<std::uint64_t> term_at(std::uint64_t index) const;
    // Of a different log: the last index before the term of this entry, as a place to look on
    [[nodiscard]] std::uint64_t before_term_of(std::uint64_t index) const;
    // The newest value of a key, also in an entry that is not applied yet
    [[nodiscard]] Status newest(std::string_view key, PageValue *out_value) const;
    // Entries from an index on, at least one and about so many bytes. Empty when the first
    // one is not in memory. Then LogReader has it, if the files of the log are still there.
    [[nodiscard]] std::vector<LogEntryPtr> entries(std::uint64_t from, std::uint64_t to, std::size_t bytes) const;
    // The position in the files where this entry begins or something before it. 0: not known
    [[nodiscard]] std::uint64_t log_position(std::uint64_t index) const;

    // Writes a whole content, sorted by key, beside the current one, which can still be read.
    [[nodiscard]] Status write_copy(const PageStore::ChangeSource &rows, PageCheckpoint *out_copy);
    // The content belongs to the commit with this index. Gives it the place in the log that
    // the checkpoint has to be stored with. Nobody may use the store from here to install_copy.
    [[nodiscard]] Status place_copy(std::uint64_t index, std::uint64_t term, PageCheckpoint *copy);
    // Open transactions fail from now on.
    void install_copy(const PageCheckpoint &copy);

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

    void open_tx_locked(MvccTransaction &tx, std::uint64_t snapshot, std::shared_ptr<const Base> base);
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
    [[nodiscard]] Status scan_piece(const MvccTransaction &tx, std::string_view start, bool after, const Range &range, bool here,
                                    std::size_t limit, std::vector<MvccRow> &rows) const;
    // Positions of the first and the last record
    struct Place {
        std::uint64_t first = 0;
        std::uint64_t last = 0;
    };
    [[nodiscard]] Status append_to_log(WalEngine &wal, std::uint64_t tx_id, const LogEntry &entry, bool sync, Place *out_place);
    [[nodiscard]] Status refuse_write(const MvccTransaction &tx) const;
    // An entry of the common log that waits, or stays for others
    struct Waiter {
        enum class State { Waits, Applied, Lost, Unknown };
        std::mutex mu;
        std::condition_variable changed;
        State state = State::Waits;

        void set(State next);
    };
    struct Slot {
        LogEntryPtr entry;
        Place place;
        std::set<std::string, std::less<>> guards;
        std::shared_ptr<Waiter> waiter;
    };
    using Terms = std::vector<std::pair<std::uint64_t, std::uint64_t>>; // The first index of each term
    using Marks = std::deque<std::pair<std::uint64_t, std::uint64_t>>;  // Index and position, for some entries
    static void add_place(std::uint64_t index, std::uint64_t term, std::uint64_t lsn, Terms *terms, Marks *marks);
    static void cut_places(std::uint64_t from, Terms *terms, Marks *marks);
    void reset_log_locked();
    void push_slot_locked(Slot &&slot);
    void cut_log_locked(std::uint64_t from);
    void apply_slot_locked(Slot &slot);
    void forget_slots_locked();
    [[nodiscard]] std::optional<std::uint64_t> term_at_locked(std::uint64_t index) const;
    [[nodiscard]] Status wait_for_majority(const CommonLog &log, std::uint64_t term, Waiter &waiter);
    struct LogKey {
        std::uint32_t id = 0;
        std::array<std::uint8_t, 16> salt{};
        std::array<std::uint8_t, 32> key{};
    };
    [[nodiscard]] Status derive_log_key(LogKey *key) const;
    [[nodiscard]] Status open_log_key(const std::vector<std::uint8_t> &begin, LogKey *key) const;
    [[nodiscard]] static Status read_write(const WalRecord &record, const LogKey *key, std::uint32_t number, LogWrite *out);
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
    // Older ones that snapshots from held_ on can need
    std::deque<std::shared_ptr<const Base>> old_bases_;
    std::uint64_t held_ = 0;
    std::uint64_t pruned_to_ = 0; // Older snapshots may miss versions.
    std::uint64_t trimmed_to_ = 0;
    std::uint64_t trim_to_ = 0; // Of the pass that runs, 0 for none
    std::string trim_key_;      // Where it goes on

    Placement *placement_ = nullptr;
    // When keys that others keep were written by this server, as long as a transaction could overlap
    std::map<std::string, std::uint64_t, std::less<>> away_;
    std::deque<std::pair<std::uint64_t, std::string>> away_order_;

    CommonLog *common_ = nullptr;
    std::deque<Slot> slots_; // Without gaps. The last ones may not be applied yet.
    std::size_t slot_bytes_ = 0;
    std::size_t max_slot_bytes_ = 0;
    std::uint64_t last_index_ = 0;
    std::uint64_t applied_term_ = 0;
    Terms terms_{{0U, 0U}};
    Marks marks_;
    std::uint64_t copies_ = 0;

    friend class LogReader;
    std::function<Status(std::uint32_t, PageKey *)> log_key_;
    LogKey log_session_{}; // Used below commit_order_mu_
};

// Reads entries of the common log from the files, for a server that was away for longer.
class LogReader {
public:
    // Begins at an entry, whose position the store must know.
    LogReader(MvccStore &store, WalEngine &wal, std::uint64_t from);
    ~LogReader();
    LogReader(const LogReader &) = delete;
    LogReader &operator=(const LogReader &) = delete;

    [[nodiscard]] std::uint64_t next_index() const noexcept { return next_; }
    // At least one entry, up to the index to, and about so many bytes. NOT_FOUND: the
    // files do not go back so far.
    [[nodiscard]] Status read(std::uint64_t to, std::size_t bytes, std::vector<LogEntryPtr> *out_entries);

private:
    MvccStore &store_;
    std::optional<WalReader> wal_;
    std::uint64_t next_;
    std::shared_ptr<LogEntry> open_; // Of which the end was not read yet
    std::uint64_t open_tx_ = 0;
    std::uint32_t number_ = 0;
    MvccStore::LogKey key_;
    std::deque<WalRecord> records_;
};

using TxnManager = MvccStore;

} // namespace ugarit::framework

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <vector>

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

private:
    friend class MvccStore;

    struct PendingWrite {
        bool deleted = false;
        std::vector<std::uint8_t> value;
    };

    MvccStore *store_ = nullptr;
    std::shared_ptr<std::atomic<bool>> store_alive_;
    std::uint64_t tx_id_ = 0;
    std::uint64_t snapshot_ts_ = 0;
    bool active_ = false;
    std::map<std::string, PendingWrite> write_set_;
    std::set<std::string, std::less<>> guarded_keys_;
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
        std::uint64_t write_lock_tx_id = 0;
        std::uint64_t latest_commit_ts = 0;
        std::size_t guard_count = 0;
        std::uint64_t latest_guarded_write_ts = 0;
    };

    void release_tx_locked(MvccTransaction &tx);
    void prune_locked(std::size_t max_entries, MvccPruneStats *out_stats);
    [[nodiscard]] Status acquire_write_lock_locked(MvccTransaction &tx,
                                                   const std::string &key);
    static const Version *find_visible_version(const KeyState &ks,
                                               std::uint64_t snapshot_ts);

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

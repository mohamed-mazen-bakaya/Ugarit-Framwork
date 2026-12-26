#include "ugarit/framework/mvcc.hpp"

#include <algorithm>
#include <chrono>
#include <array>
#include <cstring>
#include <unordered_set>
#include <utility>

#include "ugarit/framework/crypto_openssl.h"

namespace ugarit::framework {

namespace {

constexpr std::array<std::uint8_t, 8> MVCC_SNAP_MAGIC = {'U', 'G', 'M', 'V', 'C', 'C', '0', '1'};
constexpr std::size_t kAutoPruneBatch = 64U;

void write_le32(std::uint8_t *dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>(v & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
    dst[2] = static_cast<std::uint8_t>((v >> 16U) & 0xFFU);
    dst[3] = static_cast<std::uint8_t>((v >> 24U) & 0xFFU);
}

void write_le64(std::uint8_t *dst, std::uint64_t v) noexcept {
    for (unsigned i = 0; i < 8U; ++i) {
        dst[i] = static_cast<std::uint8_t>((v >> (i * 8U)) & 0xFFU);
    }
}

std::uint32_t read_le32(const std::uint8_t *src) noexcept {
    return static_cast<std::uint32_t>(src[0]) |
           (static_cast<std::uint32_t>(src[1]) << 8U) |
           (static_cast<std::uint32_t>(src[2]) << 16U) |
           (static_cast<std::uint32_t>(src[3]) << 24U);
}

std::uint64_t read_le64(const std::uint8_t *src) noexcept {
    std::uint64_t v = 0;
    for (unsigned i = 0; i < 8U; ++i) {
        v |= (static_cast<std::uint64_t>(src[i]) << (i * 8U));
    }
    return v;
}

void append_le32(std::vector<std::uint8_t> &buf, std::uint32_t v) {
    const std::size_t pos = buf.size();
    buf.resize(pos + 4U);
    write_le32(buf.data() + pos, v);
}

void append_le64(std::vector<std::uint8_t> &buf, std::uint64_t v) {
    const std::size_t pos = buf.size();
    buf.resize(pos + 8U);
    write_le64(buf.data() + pos, v);
}

std::vector<std::uint8_t> encode_wal_put(const std::string &key,
                                         const std::vector<std::uint8_t> &val) {
    std::vector<std::uint8_t> out;
    out.reserve(8U + key.size() + val.size());
    append_le32(out, static_cast<std::uint32_t>(key.size()));
    out.insert(out.end(), key.begin(), key.end());
    append_le32(out, static_cast<std::uint32_t>(val.size()));
    out.insert(out.end(), val.begin(), val.end());
    return out;
}

std::vector<std::uint8_t> encode_wal_del(const std::string &key) {
    std::vector<std::uint8_t> out;
    out.reserve(4U + key.size());
    append_le32(out, static_cast<std::uint32_t>(key.size()));
    out.insert(out.end(), key.begin(), key.end());
    return out;
}

bool decode_wal_put(const std::vector<std::uint8_t> &body,
                    std::string *out_key,
                    std::vector<std::uint8_t> *out_val) {
    if (body.size() < 8U) return false;
    const std::uint32_t klen = read_le32(body.data());
    if (body.size() - 4U < static_cast<std::size_t>(klen) + 4U) return false;
    out_key->assign(reinterpret_cast<const char *>(body.data() + 4U), klen);
    const std::uint32_t vlen = read_le32(body.data() + 4U + klen);
    if (body.size() != 8U + static_cast<std::size_t>(klen) + static_cast<std::size_t>(vlen)) {
        return false;
    }
    const std::uint8_t *vptr = body.data() + 8U + klen;
    out_val->assign(vptr, vptr + vlen);
    return true;
}

bool decode_wal_del(const std::vector<std::uint8_t> &body, std::string *out_key) {
    if (body.size() < 4U) return false;
    const std::uint32_t klen = read_le32(body.data());
    if (body.size() != 4U + static_cast<std::size_t>(klen)) return false;
    out_key->assign(reinterpret_cast<const char *>(body.data() + 4U), klen);
    return true;
}

// Microseconds since 1970 (UTC), little endian. A restore up to a point in time reads them.
std::vector<std::uint8_t> encode_commit_time() {
    const auto now = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    std::vector<std::uint8_t> out(8U);
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::uint8_t>(static_cast<std::uint64_t>(now) >> (8U * i));
    }
    return out;
}

} // namespace

MvccTransaction::~MvccTransaction() {
    if (active_ && store_ != nullptr && store_alive_ &&
        store_alive_->load(std::memory_order_acquire)) {
        store_->abort(*this);
    }
    active_ = false;
    store_ = nullptr;
}

MvccTransaction::MvccTransaction(MvccTransaction &&other) noexcept {
    *this = std::move(other);
}

MvccTransaction &MvccTransaction::operator=(MvccTransaction &&other) noexcept {
    if (this != &other) {
        if (active_ && store_ != nullptr && store_alive_ &&
            store_alive_->load(std::memory_order_acquire)) {
            store_->abort(*this);
        }
        store_ = std::exchange(other.store_, nullptr);
        store_alive_ = std::move(other.store_alive_);
        locks_ = std::move(other.locks_);
        tx_id_ = std::exchange(other.tx_id_, 0U);
        snapshot_ts_ = std::exchange(other.snapshot_ts_, 0U);
        active_ = std::exchange(other.active_, false);
        write_set_ = std::move(other.write_set_);
        guarded_keys_ = std::move(other.guarded_keys_);
        undo_ = std::move(other.undo_);
        savepoints_ = std::move(other.savepoints_);
        owner_ = std::move(other.owner_);
        conflict_ = std::move(other.conflict_);
    }
    return *this;
}

MvccStore::MvccStore(WalEngine *wal) : wal_(wal) {}

MvccStore::~MvccStore() {
    alive_->store(false, std::memory_order_release);
    locks_->close();
}

void MvccStore::attach_wal(WalEngine *wal) {
    std::lock_guard<std::mutex> lk(mu_);
    wal_ = wal;
}

void MvccStore::set_auto_prune_threshold(std::size_t threshold) {
    std::lock_guard<std::mutex> lk(mu_);
    auto_prune_threshold_ = threshold;
}

const MvccStore::Version *MvccStore::find_visible_version(
    const KeyState &ks,
    std::uint64_t snapshot_ts) {
    if (ks.versions.empty()) return nullptr;
    auto it = std::upper_bound(
        ks.versions.begin(), ks.versions.end(), snapshot_ts,
        [](std::uint64_t ts, const Version &v) { return ts < v.commit_ts; });
    if (it == ks.versions.begin()) return nullptr;
    --it;
    return &(*it);
}

void MvccStore::release_tx_locked(MvccTransaction &tx) {
    locks_->unlock(tx.tx_id_);
    tx.guarded_keys_.clear();
    tx.undo_.clear();
    tx.savepoints_.clear();
    auto sit = active_snapshots_.find(tx.snapshot_ts_);
    if (sit != active_snapshots_.end()) {
        active_snapshots_.erase(sit);
    }
    tx.write_set_.clear();
    tx.active_ = false;
    tx.store_ = nullptr;
    tx.store_alive_.reset();
    tx.locks_.reset();
}

void MvccStore::prune_locked(std::size_t max_entries, MvccPruneStats *out_stats) {
    MvccPruneStats stats{};
    const std::uint64_t safe_wm = active_snapshots_.empty()
        ? committed_ts_
        : *active_snapshots_.begin();

    std::unordered_set<std::string> seen_keys;
    while (!obsolete_index_.empty() && stats.keys_inspected < max_entries) {
        auto oit = obsolete_index_.begin();
        if (oit->first > safe_wm) {
            break;
        }
        std::string key = std::move(oit->second);
        obsolete_index_.erase(oit);

        if (!seen_keys.insert(key).second) {
            continue;
        }
        ++stats.keys_inspected;

        auto kit = index_.find(key);
        if (kit == index_.end()) continue;
        KeyState &ks = kit->second;
        if (ks.versions.empty()) continue;

        auto keep_it = std::upper_bound(
            ks.versions.begin(), ks.versions.end(), safe_wm,
            [](std::uint64_t ts, const Version &v) { return ts < v.commit_ts; });
        if (keep_it == ks.versions.begin()) continue;
        --keep_it;

        const std::size_t to_erase = static_cast<std::size_t>(keep_it - ks.versions.begin());
        if (to_erase > 0) {
            ks.versions.erase(ks.versions.begin(), keep_it);
            stats.versions_pruned += to_erase;
        }

        if (ks.versions.size() == 1U && ks.versions[0].deleted) {
            index_.erase(kit);
            ++stats.tombstones_reclaimed;
            ++stats.versions_pruned;
        }
    }

    if (out_stats != nullptr) {
        *out_stats = stats;
    }
}

// Takes the lock first and then compares with the newest version, because the
// transaction that had the lock before may have written one.
Status MvccStore::acquire(MvccTransaction &tx, std::string_view key, LockMode mode) {
    const auto before = locks_->held(tx.tx_id_);
    if (!locks_->try_lock(tx.tx_id_, key, mode, tx.owner_)) {
        tx.conflict_ = LockConflict{std::string(key), mode};
        return Status::Error(UGARIT_ERR_WRITE_BUSY, StatusDetail::NONE,
                             "Key locked or guarded by another transaction");
    }
    bool stale = false;
    {
        const std::lock_guard<std::mutex> lk(mu_);
        const auto it = index_.find(key);
        stale = it != index_.end() &&
                (it->second.latest_commit_ts > tx.snapshot_ts_ ||
                 (mode != LockMode::GUARD && it->second.latest_guarded_write_ts > tx.snapshot_ts_));
    }
    if (!stale) return Status::Ok();
    locks_->unlock(tx.tx_id_, before);
    return Status::Error(UGARIT_ERR_STALE_SNAPSHOT, StatusDetail::NONE,
                         "Key modified after snapshot was taken");
}

Status MvccStore::lock_key(MvccTransaction &tx, std::string_view key, LockMode mode) {
    if (!tx.active_ || tx.store_ != this || key.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid MvccStore::lock_key arguments");
    }
    return acquire(tx, key, mode);
}

Status MvccStore::wait_for(MvccTransaction &tx, const LockConflict &conflict, LockManager::Clock::time_point deadline,
                           const std::function<Status()> &stop) {
    if (!tx.active_ || !tx.locks_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Inactive transaction on wait");
    }
    const LockConflict wanted = conflict;
    tx.conflict_.reset(); // So that a caller can see whether a new one follows
    const auto locks = tx.locks_; // Stays alive when the store ends meanwhile
    return locks->lock(tx.tx_id_, wanted.key, wanted.mode, tx.owner_, deadline, stop);
}

Status MvccStore::refresh(MvccTransaction &tx) {
    if (!tx.active_ || tx.store_ != this || !tx.write_set_.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Only a transaction without writes gets a new snapshot");
    }
    const std::lock_guard<std::mutex> lk(mu_);
    active_snapshots_.erase(active_snapshots_.find(tx.snapshot_ts_));
    tx.snapshot_ts_ = committed_ts_;
    active_snapshots_.insert(tx.snapshot_ts_);
    return Status::Ok();
}

Status MvccStore::set_savepoint(MvccTransaction &tx, std::size_t *out_number) {
    if (!tx.active_ || tx.store_ != this || out_number == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid MvccStore::set_savepoint arguments");
    }
    *out_number = tx.savepoints_.size();
    tx.savepoints_.push_back({tx.undo_.size(), locks_->held(tx.tx_id_), tx.guarded_keys_});
    return Status::Ok();
}

Status MvccStore::rollback_to_savepoint(MvccTransaction &tx, std::size_t number) {
    if (!tx.active_ || tx.store_ != this || number >= tx.savepoints_.size()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Unknown savepoint");
    }
    tx.savepoints_.resize(number + 1U);
    const auto &savepoint = tx.savepoints_.back();
    while (tx.undo_.size() > savepoint.undo) {
        auto &undo = tx.undo_.back();
        if (undo.before) tx.write_set_[undo.key] = std::move(*undo.before);
        else tx.write_set_.erase(undo.key);
        tx.undo_.pop_back();
    }
    tx.guarded_keys_ = savepoint.guarded_keys;
    locks_->unlock(tx.tx_id_, savepoint.locks);
    return Status::Ok();
}

Status MvccStore::release_savepoint(MvccTransaction &tx, std::size_t number) {
    if (!tx.active_ || tx.store_ != this || number >= tx.savepoints_.size()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Unknown savepoint");
    }
    tx.savepoints_.resize(number);
    if (tx.savepoints_.empty()) tx.undo_.clear();
    return Status::Ok();
}

Status MvccStore::begin(MvccTransaction *out_tx) {
    if (out_tx == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_tx");
    }
    if (out_tx->active_ && out_tx->store_ != nullptr && out_tx->store_alive_ &&
        out_tx->store_alive_->load(std::memory_order_acquire)) {
        out_tx->store_->abort(*out_tx);
    }
    std::lock_guard<std::mutex> lk(mu_);
    out_tx->store_ = this;
    out_tx->store_alive_ = alive_;
    out_tx->locks_ = locks_;
    out_tx->tx_id_ = next_tx_id_++;
    out_tx->snapshot_ts_ = committed_ts_;
    out_tx->active_ = true;
    out_tx->write_set_.clear();
    out_tx->guarded_keys_.clear();
    out_tx->undo_.clear();
    out_tx->savepoints_.clear();
    out_tx->conflict_.reset();
    active_snapshots_.insert(out_tx->snapshot_ts_);
    return Status::Ok();
}

Status MvccStore::get(const MvccTransaction &tx,
                      std::string_view key,
                      bool *out_found,
                      std::vector<std::uint8_t> *out_value) const {
    if (out_found == nullptr || out_value == nullptr || !tx.active_ || tx.store_ != this) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid MvccStore::get arguments");
    }
    *out_found = false;
    out_value->clear();

    if (auto wit = tx.write_set_.find(std::string(key)); wit != tx.write_set_.end()) {
        if (!wit->second.deleted) {
            *out_found = true;
            *out_value = wit->second.value;
        }
        return Status::Ok();
    }

    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(key);
    if (it == index_.end()) return Status::Ok();

    const Version *vis = find_visible_version(it->second, tx.snapshot_ts_);
    if (vis != nullptr && !vis->deleted) {
        *out_found = true;
        *out_value = vis->value;
    }
    return Status::Ok();
}

Status MvccStore::scan(const MvccTransaction &tx,
                       std::string_view start_key,
                       std::string_view end_key,
                       std::vector<MvccRow> *out_rows) const {
    if (out_rows == nullptr || !tx.active_ || tx.store_ != this) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid MvccStore::scan arguments");
    }
    out_rows->clear();

    std::map<std::string, MvccRow> merged;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = start_key.empty() ? index_.begin() : index_.lower_bound(start_key);
        for (; it != index_.end(); ++it) {
            if (!end_key.empty() && it->first >= end_key) break;
            const Version *vis = find_visible_version(it->second, tx.snapshot_ts_);
            if (vis != nullptr && !vis->deleted) {
                merged.emplace(it->first, MvccRow{it->first, vis->value});
            }
        }
    }

    for (const auto &[k, pw] : tx.write_set_) {
        if (!start_key.empty() && k < start_key) continue;
        if (!end_key.empty() && k >= end_key) break;
        if (pw.deleted) {
            merged.erase(k);
        } else {
            merged[k] = MvccRow{k, pw.value};
        }
    }

    out_rows->reserve(merged.size());
    for (auto &[_, row] : merged) {
        out_rows->push_back(std::move(row));
    }
    return Status::Ok();
}

Status MvccStore::scan_prefix(const MvccTransaction &tx,
                              std::string_view prefix,
                              std::vector<MvccRow> *out_rows) const {
    return scan_prefix_page(tx, prefix, {}, static_cast<std::size_t>(-1), out_rows);
}

Status MvccStore::scan_prefix_page(const MvccTransaction &tx,
                                   std::string_view prefix, std::string_view after,
                                   std::size_t limit, std::vector<MvccRow> *out_rows) const {
    if (out_rows == nullptr || !tx.active_ || tx.store_ != this ||
        (!after.empty() && !after.starts_with(prefix))) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid prefix scan arguments");
    }
    // The cursor may refer to a key in the previous output page.
    std::vector<MvccRow> page;
    std::lock_guard<std::mutex> lk(mu_);
    auto index_it = after.empty() ? index_.lower_bound(prefix) : index_.upper_bound(after);
    const auto &writes = tx.write_set_;
    // Pending writes use the same ordering as the committed index.
    const std::string start(after.empty() ? prefix : after);
    auto write_it = after.empty() ? writes.lower_bound(start) : writes.upper_bound(start);

    while (page.size() < limit) {
        const bool has_index = index_it != index_.end() && index_it->first.starts_with(prefix);
        const bool has_write = write_it != writes.end() && write_it->first.starts_with(prefix);
        if (!has_index && !has_write) break;
        if (has_write && (!has_index || write_it->first <= index_it->first)) {
            if (has_index && write_it->first == index_it->first) ++index_it;
            if (!write_it->second.deleted) page.push_back({write_it->first, write_it->second.value});
            ++write_it;
        } else {
            const auto *visible = find_visible_version(index_it->second, tx.snapshot_ts_);
            if (visible && !visible->deleted) page.push_back({index_it->first, visible->value});
            ++index_it;
        }
    }
    *out_rows = std::move(page);
    return Status::Ok();
}

Status MvccStore::guard_key(MvccTransaction &tx, std::string_view key) {
    if (!tx.active_ || tx.store_ != this || key.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid MvccStore::guard_key arguments");
    }
    const std::string owned_key(key);
    if (tx.guarded_keys_.contains(owned_key)) return Status::Ok();
    const auto missing = [] {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Cannot guard a missing key");
    };
    if (const auto own = tx.write_set_.find(owned_key); own != tx.write_set_.end()) return own->second.deleted ? missing() : Status::Ok();
    const auto before = locks_->held(tx.tx_id_);
    auto status = acquire(tx, key, LockMode::GUARD);
    if (!status.ok()) return status;
    {
        const std::lock_guard<std::mutex> lk(mu_);
        const auto it = index_.find(key);
        const auto *version = it == index_.end() ? nullptr : find_visible_version(it->second, tx.snapshot_ts_);
        if (version != nullptr && !version->deleted) {
            tx.guarded_keys_.insert(owned_key);
            return Status::Ok();
        }
    }
    locks_->unlock(tx.tx_id_, before);
    return missing();
}

Status MvccStore::write(MvccTransaction &tx, std::string_view key, MvccTransaction::PendingWrite &&value) {
    if (!tx.active_ || tx.store_ != this || key.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid MvccStore write arguments");
    }
    std::string owned_key(key);
    const auto own = tx.write_set_.find(owned_key);
    if (own == tx.write_set_.end()) {
        auto status = acquire(tx, key, LockMode::EXCLUSIVE);
        if (!status.ok()) return status;
    }
    if (!tx.savepoints_.empty()) {
        tx.undo_.push_back({owned_key, own == tx.write_set_.end() ? std::nullopt : std::optional(std::move(own->second))});
    }
    if (own != tx.write_set_.end()) own->second = std::move(value);
    else tx.write_set_.emplace(std::move(owned_key), std::move(value));
    return Status::Ok();
}

Status MvccStore::put(MvccTransaction &tx,
                      std::string_view key,
                      const std::vector<std::uint8_t> &value) {
    return write(tx, key, {false, value});
}

Status MvccStore::del(MvccTransaction &tx, std::string_view key) {
    return write(tx, key, {true, {}});
}

Status MvccStore::commit(MvccTransaction &tx, std::uint64_t *out_commit_ts) {
    if (!tx.active_ || tx.store_ != this) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Inactive transaction on commit");
    }

    if (tx.write_set_.empty()) {
        std::uint64_t snap = tx.snapshot_ts_;
        {
            std::lock_guard<std::mutex> lk(mu_);
            release_tx_locked(tx);
            if (auto_prune_threshold_ > 0U && obsolete_index_.size() >= auto_prune_threshold_) {
                prune_locked(kAutoPruneBatch, nullptr);
            }
        }
        if (out_commit_ts != nullptr) *out_commit_ts = snap;
        return Status::Ok();
    }

    WalEngine *wal_ptr = nullptr;
    {
        std::lock_guard<std::mutex> lk(mu_);
        wal_ptr = wal_;
    }

    // Serialize WAL append + in-memory version apply in exact WAL LSN order via commit_order_mu_,
    // while keeping mu_ unlocked during WAL fsync so concurrent readers never block.
    std::unique_lock<std::mutex> commit_lk(commit_order_mu_, std::defer_lock);
    std::uint64_t wal_lsn = 0;

    if (wal_ptr != nullptr) {
        commit_lk.lock();
        std::vector<WalRecordInput> batch;
        batch.reserve(tx.write_set_.size() + 2U);
        batch.push_back(WalRecordInput{WalRecordType::BEGIN, tx.tx_id_, 0U, {}});
        for (const auto &[k, pw] : tx.write_set_) {
            if (pw.deleted) {
                batch.push_back(WalRecordInput{WalRecordType::DELETE_KEY, tx.tx_id_, 0U, encode_wal_del(k)});
            } else {
                batch.push_back(WalRecordInput{WalRecordType::PUT, tx.tx_id_, 0U, encode_wal_put(k, pw.value)});
            }
        }
        batch.push_back(WalRecordInput{WalRecordType::COMMIT, tx.tx_id_, 0U, encode_commit_time()});

        Status wst = wal_ptr->append_batch(batch, &wal_lsn);
        if (!wst.ok()) {
            commit_lk.unlock();
            std::lock_guard<std::mutex> lk(mu_);
            release_tx_locked(tx);
            if (wst.code == UGARIT_ERR_POISONED && wst.detail == StatusDetail::NONE) {
                wst.detail = StatusDetail::OUTCOME_UNKNOWN;
            }
            return wst;
        }
    }

    std::lock_guard<std::mutex> lk(mu_);
    const std::uint64_t commit_ts = ++committed_ts_;
    if (wal_lsn > applied_wal_lsn_) {
        applied_wal_lsn_ = wal_lsn;
    }
    // A schema writer whose snapshot missed a guarded commit could otherwise
    // backfill an incomplete index or miss a row when dropping the table.
    for (const auto &key : tx.guarded_keys_) {
        index_.at(key).latest_guarded_write_ts = commit_ts;
    }
    for (auto &[k, pw] : tx.write_set_) {
        KeyState &ks = index_[k];
        if (!ks.versions.empty() || pw.deleted) {
            obsolete_index_.emplace(commit_ts, k);
        }
        ks.versions.push_back(Version{commit_ts, pw.deleted, std::move(pw.value)});
        ks.latest_commit_ts = commit_ts;
    }
    release_tx_locked(tx);

    if (auto_prune_threshold_ > 0U && obsolete_index_.size() >= auto_prune_threshold_) {
        prune_locked(kAutoPruneBatch, nullptr);
    }

    if (out_commit_ts != nullptr) *out_commit_ts = commit_ts;
    return Status::Ok();
}

void MvccStore::abort(MvccTransaction &tx) {
    if (!tx.active_ || tx.store_ != this) return;
    std::lock_guard<std::mutex> lk(mu_);
    release_tx_locked(tx);
    if (auto_prune_threshold_ > 0U && obsolete_index_.size() >= auto_prune_threshold_) {
        prune_locked(kAutoPruneBatch, nullptr);
    }
}

Status MvccStore::prune(std::size_t max_entries, MvccPruneStats *out_stats) {
    std::lock_guard<std::mutex> lk(mu_);
    prune_locked(max_entries, out_stats);
    return Status::Ok();
}

Status MvccStore::replay_wal_records(const std::vector<WalRecord> &records) {
    struct TxAcc {
        bool has_begin = false;
        bool has_commit = false;
        std::uint64_t commit_lsn = 0;
        std::vector<WalRecord> ops;
    };
    std::map<std::uint64_t, TxAcc> tx_map;
    std::vector<std::uint64_t> commit_order;

    for (const auto &r : records) {
        if (r.type == WalRecordType::BEGIN) {
            tx_map[r.tx_id].has_begin = true;
        } else if (r.type == WalRecordType::PUT || r.type == WalRecordType::DELETE_KEY) {
            tx_map[r.tx_id].ops.push_back(r);
        } else if (r.type == WalRecordType::COMMIT) {
            auto &acc = tx_map[r.tx_id];
            acc.commit_lsn = std::max<std::uint64_t>(acc.commit_lsn, r.lsn);
            if (!acc.has_commit) {
                acc.has_commit = true;
                commit_order.push_back(r.tx_id);
            }
        }
    }

    std::lock_guard<std::mutex> lk(mu_);
    if (!active_snapshots_.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "WAL replay requires no active transactions");
    }
    for (std::uint64_t tid : commit_order) {
        const auto &acc = tx_map[tid];
        if (!acc.has_begin && acc.ops.empty()) continue;
        const std::uint64_t cts = ++committed_ts_;
        next_tx_id_ = std::max<std::uint64_t>(next_tx_id_, tid + std::uint64_t{1});
        applied_wal_lsn_ = std::max<std::uint64_t>(applied_wal_lsn_, acc.commit_lsn);

        for (const auto &op : acc.ops) {
            std::string key;
            std::vector<std::uint8_t> val;
            bool deleted = false;
            if (op.type == WalRecordType::PUT) {
                if (!decode_wal_put(op.body, &key, &val)) {
                    return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                         "Corrupt MVCC WAL PUT record");
                }
            } else {
                if (!decode_wal_del(op.body, &key)) {
                    return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                         "Corrupt MVCC WAL DELETE record");
                }
                deleted = true;
            }

            KeyState &ks = index_[key];
            if (!ks.versions.empty() || deleted) {
                obsolete_index_.emplace(cts, key);
            }
            ks.versions.push_back(Version{cts, deleted, std::move(val)});
            ks.latest_commit_ts = cts;
        }
    }
    return Status::Ok();
}

Status MvccStore::serialize_snapshot(std::uint64_t *out_snapshot_ts,
                                     std::vector<std::uint8_t> *out_bytes,
                                     std::uint64_t *out_applied_wal_lsn) const {
    if (out_bytes == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_bytes");
    }
    std::lock_guard<std::mutex> lk(mu_);
    const std::uint64_t snap_ts = committed_ts_;
    const std::uint64_t wal_lsn = applied_wal_lsn_;
    std::vector<MvccRow> rows;
    for (const auto &[k, ks] : index_) {
        const Version *vis = find_visible_version(ks, snap_ts);
        if (vis != nullptr && !vis->deleted) {
            rows.push_back(MvccRow{k, vis->value});
        }
    }

    std::vector<std::uint8_t> buf;
    buf.insert(buf.end(), MVCC_SNAP_MAGIC.begin(), MVCC_SNAP_MAGIC.end());
    append_le32(buf, 2U); // format version 2 includes applied_wal_lsn
    append_le64(buf, snap_ts);
    append_le64(buf, wal_lsn);
    append_le64(buf, static_cast<std::uint64_t>(rows.size()));
    for (const auto &row : rows) {
        append_le32(buf, static_cast<std::uint32_t>(row.key.size()));
        buf.insert(buf.end(), row.key.begin(), row.key.end());
        append_le32(buf, static_cast<std::uint32_t>(row.value.size()));
        buf.insert(buf.end(), row.value.begin(), row.value.end());
    }
    const std::uint32_t crc = ugarit_crc32c(0U, buf.data(), buf.size());
    append_le32(buf, crc);

    if (out_snapshot_ts != nullptr) *out_snapshot_ts = snap_ts;
    if (out_applied_wal_lsn != nullptr) *out_applied_wal_lsn = wal_lsn;
    *out_bytes = std::move(buf);
    return Status::Ok();
}

Status MvccStore::load_snapshot(const std::vector<std::uint8_t> &bytes) {
    if (bytes.size() < 32U ||
        std::memcmp(bytes.data(), MVCC_SNAP_MAGIC.data(), 8) != 0) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                             "Invalid MVCC snapshot magic");
    }
    const std::uint32_t expected_crc = read_le32(bytes.data() + bytes.size() - 4U);
    const std::uint32_t actual_crc = ugarit_crc32c(0U, bytes.data(), bytes.size() - 4U);
    if (expected_crc != actual_crc) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                             "MVCC snapshot CRC32C mismatch");
    }
    const std::uint32_t ver = read_le32(bytes.data() + 8U);
    if (ver != 1U && ver != 2U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                             "Unsupported MVCC snapshot version");
    }
    const std::uint64_t snap_ts = read_le64(bytes.data() + 12U);
    std::size_t pos = 20U;
    std::uint64_t wal_lsn = 0;
    if (ver == 2U) {
        if (bytes.size() < 40U) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Truncated v2 snapshot header");
        }
        wal_lsn = read_le64(bytes.data() + pos);
        pos += 8U;
    }
    const std::uint64_t row_count = read_le64(bytes.data() + pos);
    pos += 8U;

    const std::size_t end = bytes.size() - 4U;
    std::map<std::string, KeyState, std::less<>> new_index;
    for (std::uint64_t i = 0; i < row_count; ++i) {
        if (end - pos < 8U) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Truncated snapshot row");
        }
        const std::uint32_t klen = read_le32(bytes.data() + pos);
        pos += 4U;
        if (end - pos < static_cast<std::size_t>(klen) + 4U) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Truncated snapshot key");
        }
        std::string key(reinterpret_cast<const char *>(bytes.data() + pos), klen);
        pos += klen;
        const std::uint32_t vlen = read_le32(bytes.data() + pos);
        pos += 4U;
        if (end - pos < static_cast<std::size_t>(vlen)) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Truncated snapshot value");
        }
        std::vector<std::uint8_t> val(bytes.data() + pos, bytes.data() + pos + vlen);
        pos += vlen;

        KeyState ks{};
        ks.latest_commit_ts = snap_ts;
        ks.versions.push_back(Version{snap_ts, false, std::move(val)});
        new_index.emplace(std::move(key), std::move(ks));
    }

    std::lock_guard<std::mutex> lk(mu_);
    if (!active_snapshots_.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Snapshot load requires no active transactions");
    }
    index_ = std::move(new_index);
    obsolete_index_.clear();
    committed_ts_ = snap_ts;
    applied_wal_lsn_ = wal_lsn;
    return Status::Ok();
}

std::uint64_t MvccStore::committed_ts() const {
    std::lock_guard<std::mutex> lk(mu_);
    return committed_ts_;
}

std::uint64_t MvccStore::applied_wal_lsn() const {
    std::lock_guard<std::mutex> lk(mu_);
    return applied_wal_lsn_;
}

std::size_t MvccStore::active_snapshot_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return active_snapshots_.size();
}

std::size_t MvccStore::total_version_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::size_t total = 0;
    for (const auto &[_, ks] : index_) {
        total += ks.versions.size();
    }
    return total;
}

} // namespace ugarit::framework

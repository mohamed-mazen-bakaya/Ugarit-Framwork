#include "ugarit/framework/mvcc.hpp"

#include <algorithm>
#include <chrono>
#include <array>
#include <cstring>
#include <iterator>
#include <thread>
#include <unordered_set>
#include <utility>

#include "ugarit/framework/crypto_openssl.h"

namespace ugarit::framework {

namespace {

constexpr std::array<std::uint8_t, 8> MVCC_SNAP_MAGIC = {'U', 'G', 'M', 'V', 'C', 'C', '0', '1'};
constexpr std::array<std::uint8_t, 8> PAGE_SNAP_MAGIC = {'U', 'G', 'P', 'A', 'G', 'E', '0', '2'};
constexpr std::array<std::uint8_t, 8> CLUSTER_SNAP_MAGIC = {'U', 'G', 'P', 'A', 'G', 'E', '0', '3'}; // With a term
constexpr std::size_t kAutoPruneBatch = 64U;
constexpr std::size_t kTrimBatch = 256U;
// About what a version needs besides its key and value
constexpr std::size_t kVersionOverhead = 160U;
constexpr std::size_t kTagBytes = 16U;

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
    out.reserve(kTagBytes + 8U + key.size() + val.size());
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

// Encrypts or decrypts the body of a log record in place. The key belongs to one run of
// the server, so transaction and position in it never give the same nonce twice.
// With a sealer it encrypts, and without one it decrypts with the key.
Status seal_log_body(const std::array<std::uint8_t, 32> &key, WalRecordType type, std::uint64_t tx_id, std::uint32_t number,
                     ugarit_crypto_sealer_t *sealer, std::vector<std::uint8_t> *body) {
    const bool seal = sealer != nullptr;
    std::array<std::uint8_t, 12> nonce{};
    write_le64(nonce.data(), tx_id);
    write_le32(nonce.data() + 8U, number);
    const std::uint8_t aad = static_cast<std::uint8_t>(type);
    if (!seal && body->size() < kTagBytes) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "An encrypted log record is too short");
    const std::size_t size = seal ? body->size() : body->size() - kTagBytes;
    std::vector<std::uint8_t> out(seal ? size + kTagBytes : size);
    const auto code = seal ? ugarit_crypto_sealer_seal(sealer, nonce.data(), &aad, 1U, body->data(), size, out.data(), out.data() + size)
                           : ugarit_crypto_aes256_gcm_decrypt(key.data(), nonce.data(), &aad, 1U, body->data(), size, body->data() + size, out.data());
    if (code != UGARIT_OK) {
        return Status::Error(seal ? code : UGARIT_ERR_KEY_MISMATCH, StatusDetail::NONE,
                             seal ? "A log record cannot be encrypted" : "A log record cannot be decrypted with this key");
    }
    *body = std::move(out);
    return Status::Ok();
}

std::uint64_t now_us() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}

// Microseconds since 1970 (UTC), little endian. A restore up to a point in time reads them.
// An entry of the common log of a cluster has its term and index behind it.
std::vector<std::uint8_t> encode_commit(const LogEntry &entry) {
    std::vector<std::uint8_t> out;
    append_le64(out, entry.time_us);
    if (entry.term != 0U) {
        append_le64(out, entry.term);
        append_le64(out, entry.index);
    }
    return out;
}

Status corrupt_log(const char *what) {
    return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, std::string("The log is damaged: ") + what);
}

} // namespace

std::vector<std::uint8_t> PageCheckpoint::encode() const {
    const auto &magic = term == 0U ? PAGE_SNAP_MAGIC : CLUSTER_SNAP_MAGIC;
    std::vector<std::uint8_t> out(magic.begin(), magic.end());
    append_le64(out, snapshot_ts);
    append_le64(out, wal_lsn);
    if (term != 0U) append_le64(out, term);
    const auto tree = root.encode();
    out.insert(out.end(), tree.begin(), tree.end());
    append_le32(out, ugarit_crc32c(0U, out.data(), out.size()));
    return out;
}

bool PageCheckpoint::is_one(const std::vector<std::uint8_t> &bytes) {
    const auto begins = [&](const auto &magic) { return bytes.size() >= magic.size() && std::equal(magic.begin(), magic.end(), bytes.begin()); };
    return begins(PAGE_SNAP_MAGIC) || begins(CLUSTER_SNAP_MAGIC);
}

Status PageCheckpoint::decode(const std::vector<std::uint8_t> &bytes, PageCheckpoint *out) {
    const std::size_t head = is_one(bytes) && bytes[7] == CLUSTER_SNAP_MAGIC[7] ? 32U : 24U;
    if (!is_one(bytes) || bytes.size() != head + 4U + PageRoot::kEncodedBytes ||
        ugarit_crc32c(0U, bytes.data(), bytes.size() - 4U) != read_le32(bytes.data() + bytes.size() - 4U) ||
        !PageRoot::decode(bytes.data() + head, PageRoot::kEncodedBytes, &out->root)) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "The checkpoint file is damaged");
    }
    out->snapshot_ts = read_le64(bytes.data() + 8U);
    out->wal_lsn = read_le64(bytes.data() + 16U);
    out->term = head == 32U ? read_le64(bytes.data() + 24U) : 0U;
    return Status::Ok();
}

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
        appended_ = std::move(other.appended_);
        term_ = std::exchange(other.term_, 0U);
        copy_ = std::exchange(other.copy_, 0U);
        guarded_keys_ = std::move(other.guarded_keys_);
        undo_ = std::move(other.undo_);
        savepoints_ = std::move(other.savepoints_);
        owner_ = std::move(other.owner_);
        conflict_ = std::move(other.conflict_);
        base_ = std::move(other.base_);
    }
    return *this;
}

MvccStore::MvccStore(WalEngine *wal) : wal_(wal) {}

MvccStore::~MvccStore() {
    alive_->store(false, std::memory_order_release);
    locks_->close();
    ugarit_crypto_cleanse(log_session_.key.data(), log_session_.key.size());
}

void MvccStore::attach_wal(WalEngine *wal) {
    std::lock_guard<TurnMutex> lk(mu_);
    wal_ = wal;
}

void MvccStore::set_auto_prune_threshold(std::size_t threshold) {
    std::lock_guard<TurnMutex> lk(mu_);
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
    if (tx.copy_ == copies_) {
        auto sit = active_snapshots_.find(tx.snapshot_ts_);
        if (sit != active_snapshots_.end()) {
            active_snapshots_.erase(sit);
        }
        if (tx.base_) {
            active_bases_.erase(active_bases_.find(tx.base_->ts));
            tx.base_.reset();
            trim_locked(kTrimBatch);
        }
    }
    tx.base_.reset();
    tx.write_set_.clear();
    tx.appended_.clear();
    tx.active_ = false;
    tx.store_ = nullptr;
    tx.store_alive_.reset();
    tx.locks_.reset();
}

std::uint64_t MvccStore::oldest_base_locked() const {
    if (!base_) return 0U;
    const auto kept = old_bases_.empty() ? base_->ts : old_bases_.front()->ts;
    return active_bases_.empty() ? kept : std::min(kept, *active_bases_.begin());
}

void MvccStore::add_version_locked(const std::string &key, std::uint64_t commit_ts, PageValue value) {
    KeyState &ks = index_[key];
    if (!ks.versions.empty() || !value) obsolete_index_.emplace(commit_ts, key);
    version_bytes_ += kVersionOverhead + key.size() + (value ? value->size() : 0U);
    ks.versions.push_back(Version{commit_ts, std::move(value)});
    ks.latest_commit_ts = commit_ts;
}

// Goes on with the pass through all keys, or starts one when an older state on disk is
// no longer in use. What it removes is in the state on disk of every transaction, and too
// old to be in the way of a write.
void MvccStore::trim_locked(std::size_t max_keys) {
    if (trim_to_ == 0U) {
        trim_to_ = oldest_base_locked();
        if (trim_to_ <= trimmed_to_) {
            trim_to_ = 0U;
            return;
        }
        trim_key_.clear();
    }
    auto it = index_.lower_bound(trim_key_);
    for (std::size_t n = 0; n < max_keys && it != index_.end(); ++n) {
        KeyState &ks = it->second;
        std::size_t old = 0;
        for (; old < ks.versions.size() && ks.versions[old].commit_ts <= trim_to_; ++old) {
            const auto &value = ks.versions[old].value;
            version_bytes_ -= kVersionOverhead + it->first.size() + (value ? value->size() : 0U);
        }
        ks.versions.erase(ks.versions.begin(), ks.versions.begin() + static_cast<std::ptrdiff_t>(old));
        if (ks.versions.empty() && ks.latest_guarded_write_ts <= trim_to_) it = index_.erase(it);
        else ++it;
    }
    if (it != index_.end()) {
        trim_key_ = it->first;
        return;
    }
    trimmed_to_ = trim_to_;
    trim_to_ = 0U;
}

void MvccStore::prune_locked(std::size_t max_entries, MvccPruneStats *out_stats) {
    MvccPruneStats stats{};
    std::uint64_t safe_wm = active_snapshots_.empty()
        ? committed_ts_
        : *active_snapshots_.begin();
    if (held_ != 0U) safe_wm = std::min(safe_wm, held_);
    pruned_to_ = std::max(pruned_to_, safe_wm);
    while (!away_order_.empty() && away_order_.front().first <= safe_wm) {
        const auto it = away_.find(away_order_.front().second);
        if (it != away_.end() && it->second == away_order_.front().first) away_.erase(it);
        away_order_.pop_front();
    }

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
            for (auto old = ks.versions.begin(); old != keep_it; ++old) {
                version_bytes_ -= kVersionOverhead + key.size() + (old->value ? old->value->size() : 0U);
            }
            ks.versions.erase(ks.versions.begin(), keep_it);
            stats.versions_pruned += to_erase;
        }

        // While a state on disk still has the key, the deletion must stay to hide it.
        if (ks.versions.size() == 1U && !ks.versions[0].value && (!base_ || ks.versions[0].commit_ts <= oldest_base_locked())) {
            version_bytes_ -= kVersionOverhead + key.size();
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
        const std::lock_guard<TurnMutex> lk(mu_);
        const auto it = index_.find(key);
        stale = tx.copy_ != copies_ ||
                (it != index_.end() &&
                 (it->second.latest_commit_ts > tx.snapshot_ts_ ||
                  (mode != LockMode::GUARD && it->second.latest_guarded_write_ts > tx.snapshot_ts_)));
        if (!stale && !away_.empty()) {
            const auto away = away_.find(key);
            stale = away != away_.end() && away->second > tx.snapshot_ts_;
        }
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
    if (const Status st = refuse_write(tx); !st.ok()) return st;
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
    if (!tx.active_ || tx.store_ != this || tx.has_writes()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Only a transaction without writes gets a new snapshot");
    }
    const std::lock_guard<TurnMutex> lk(mu_);
    if (tx.copy_ != copies_) return Status::Error(UGARIT_ERR_STALE_SNAPSHOT, StatusDetail::NONE, "This server got a new copy of the data, so the transaction has ended");
    tx.term_ = common_ != nullptr ? common_->writable_term() : 0U;
    active_snapshots_.erase(active_snapshots_.find(tx.snapshot_ts_));
    tx.snapshot_ts_ = committed_ts_;
    active_snapshots_.insert(tx.snapshot_ts_);
    if (tx.base_ != base_) {
        if (tx.base_) active_bases_.erase(active_bases_.find(tx.base_->ts));
        tx.base_ = base_;
        active_bases_.insert(base_->ts);
    }
    return Status::Ok();
}

Status MvccStore::set_savepoint(MvccTransaction &tx, std::size_t *out_number) {
    if (!tx.active_ || tx.store_ != this || out_number == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid MvccStore::set_savepoint arguments");
    }
    *out_number = tx.savepoints_.size();
    tx.savepoints_.push_back({tx.undo_.size(), locks_->held(tx.tx_id_), tx.appended_.size(), tx.guarded_keys_});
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
    tx.appended_.resize(std::min(tx.appended_.size(), savepoint.appended));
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
    std::lock_guard<TurnMutex> lk(mu_);
    open_tx_locked(*out_tx, committed_ts_, base_);
    return Status::Ok();
}

Status MvccStore::begin_at(MvccTransaction *out_tx, std::uint64_t snapshot) {
    if (out_tx == nullptr || out_tx->active_) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid MvccStore::begin_at arguments");
    const std::lock_guard<TurnMutex> lk(mu_);
    if (snapshot > committed_ts_) return Status::Error(UGARIT_ERR_WRITE_BUSY, StatusDetail::NONE, "The snapshot is newer than what was applied here");
    auto base = base_;
    for (auto it = old_bases_.rbegin(); base && base->ts > snapshot && it != old_bases_.rend(); ++it) base = *it;
    if (snapshot < pruned_to_ || (base && base->ts > snapshot)) {
        return Status::Error(UGARIT_ERR_STALE_SNAPSHOT, StatusDetail::NONE, "The versions of this snapshot are gone. Retry the transaction");
    }
    open_tx_locked(*out_tx, snapshot, std::move(base));
    return Status::Ok();
}

void MvccStore::hold(std::uint64_t snapshot) {
    const std::lock_guard<TurnMutex> lk(mu_);
    held_ = snapshot;
    while (!old_bases_.empty()) {
        const auto next = old_bases_.size() > 1U ? old_bases_[1]->ts : base_->ts;
        if (held_ != 0U && held_ < next) break;
        old_bases_.pop_front();
    }
    trim_locked(4U * kTrimBatch); // The caller comes back for the rest.
}

void MvccStore::open_tx_locked(MvccTransaction &tx, std::uint64_t snapshot, std::shared_ptr<const Base> base) {
    tx.store_ = this;
    tx.store_alive_ = alive_;
    tx.locks_ = locks_;
    tx.tx_id_ = next_tx_id_++;
    tx.snapshot_ts_ = snapshot;
    tx.active_ = true;
    tx.write_set_.clear();
    tx.appended_.clear();
    tx.guarded_keys_.clear();
    tx.undo_.clear();
    tx.savepoints_.clear();
    tx.conflict_.reset();
    tx.term_ = common_ != nullptr ? common_->writable_term() : 0U;
    tx.copy_ = copies_;
    active_snapshots_.insert(snapshot);
    tx.base_ = std::move(base);
    if (tx.base_) active_bases_.insert(tx.base_->ts);
}

// The committed value, or none
Status MvccStore::find(const MvccTransaction &tx, std::string_view key, PageValue *out_value) const {
    if (placement_ != nullptr && placement_->divides() && !placement_->piece(key, tx.snapshot_ts_).here) {
        return placement_->get(tx.snapshot_ts_, key, out_value);
    }
    {
        const std::lock_guard<TurnMutex> lk(mu_);
        if (tx.copy_ != copies_) return Status::Error(UGARIT_ERR_STALE_SNAPSHOT, StatusDetail::NONE, "This server got a new copy of the data, so the transaction has ended");
        const auto it = index_.find(key);
        const Version *vis = it == index_.end() ? nullptr : find_visible_version(it->second, tx.snapshot_ts_);
        if (vis != nullptr || !tx.base_) {
            *out_value = vis != nullptr ? vis->value : nullptr;
            return Status::Ok();
        }
    }
    return tx.base_->pages->get(tx.base_->root, key, out_value);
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

    PageValue value;
    const Status st = find(tx, key, &value);
    if (st.ok() && value) {
        *out_found = true;
        *out_value = *value;
    }
    return st;
}

Status MvccStore::scan(const MvccTransaction &tx,
                       std::string_view start_key,
                       std::string_view end_key,
                       std::vector<MvccRow> *out_rows) const {
    if (out_rows == nullptr || !tx.active_ || tx.store_ != this) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid MvccStore::scan arguments");
    }
    return scan_range(tx, start_key, false, {{}, end_key}, static_cast<std::size_t>(-1), out_rows);
}

Status MvccStore::scan_page(const MvccTransaction &tx, std::string_view start, bool after, std::string_view end, std::size_t limit,
                            std::vector<MvccRow> *out_rows) const {
    if (out_rows == nullptr || !tx.active_ || tx.store_ != this) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid MvccStore::scan_page arguments");
    }
    return scan_range(tx, start, after, {{}, end}, limit, out_rows);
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
    return scan_range(tx, after.empty() ? prefix : after, !after.empty(), {prefix, {}}, limit, out_rows);
}

Status MvccStore::stored_bytes(const MvccTransaction &tx, std::string_view prefix, std::uint64_t *out_bytes) const {
    if (out_bytes == nullptr || !tx.active_ || tx.store_ != this) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid MvccStore::stored_bytes arguments");
    *out_bytes = 0;
    if (!tx.base_) return Status::Ok();
    std::string end(prefix);
    while (!end.empty() && end.back() == '\xff') end.pop_back();
    if (!end.empty()) end.back() = static_cast<char>(static_cast<unsigned char>(end.back()) + 1U);
    return tx.base_->pages->range_bytes(tx.base_->root, prefix, end, out_bytes);
}

Status MvccStore::split(const MvccTransaction &tx, std::string_view start, std::string_view end, std::size_t rows, std::string *out_key) const {
    if (out_key == nullptr || rows == 0U || !tx.active_ || tx.store_ != this) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid MvccStore::split arguments");
    }
    std::string part_end;
    if (placement_ != nullptr && placement_->divides()) {
        // A piece of another server stays whole.
        const auto piece = placement_->piece(start, tx.snapshot_ts_);
        if (!piece.end.empty() && (end.empty() || piece.end < end)) part_end = piece.end;
        if (!piece.here) {
            *out_key = std::move(part_end);
            return Status::Ok();
        }
    }
    constexpr std::size_t kNodes = 4U; // Of the pages, whose rows are not known
    std::string first;
    if (tx.base_ && tx.base_->root->tree.page != 0U) {
        const Status st = tx.base_->pages->later_key(tx.base_->root, start, kNodes, &first);
        if (!st.ok()) return st;
    }
    const auto consider = [&](const auto &keys) {
        auto it = keys.lower_bound(std::string(start));
        for (std::size_t n = 0; n < rows && it != keys.end(); ++n) ++it;
        if (it != keys.end() && (first.empty() || it->first < first)) first = it->first;
    };
    consider(tx.write_set_);
    {
        const std::lock_guard<TurnMutex> lk(mu_);
        consider(index_);
    }
    if (!part_end.empty() && (first <= start || first > part_end)) first = std::move(part_end);
    if (first <= start || (!end.empty() && first >= end)) first.clear();
    *out_key = std::move(first);
    return Status::Ok();
}

// Merges three sorted sources: the pages, newer versions in memory, and the writes of the
// transaction. The first two are read in parts, and pages without holding the mutex.
Status MvccStore::scan_piece(const MvccTransaction &tx, std::string_view start, bool after, const Range &range, bool here,
                             std::size_t limit, std::vector<MvccRow> &rows) const {
    constexpr std::size_t kPartBytes = std::size_t{1} << 20U;
    struct Entry {
        std::string key;
        PageValue value;
    };
    struct Source {
        std::vector<Entry> part;
        std::size_t at = 0;
        bool end = false;

        [[nodiscard]] bool empty() const { return at == part.size(); }
    };
    const auto inside = [&](std::string_view key) { return key.starts_with(range.prefix) && (range.end.empty() || key < range.end); };

    Source disk, memory;
    std::optional<PageStore::Cursor> cursor;
    if (here && tx.base_ && tx.base_->root->tree.page != 0U) {
        cursor.emplace(*tx.base_->pages, tx.base_->root);
        const Status st = cursor->seek(start, after);
        if (!st.ok()) return st;
    }
    disk.end = here && !cursor;
    memory.end = !here;
    std::string away_key(start); // The rows of another server take the place of those on disk.
    bool away_after = after;
    std::string memory_key(start);
    bool memory_after = after;
    const auto &writes = tx.write_set_;
    auto write_it = after ? writes.upper_bound(memory_key) : writes.lower_bound(memory_key);

    while (rows.size() < limit) {
        const std::size_t wanted = std::min<std::size_t>(limit - rows.size(), 256U);
        if (disk.empty() && !disk.end) {
            disk.part.clear();
            disk.at = 0;
            std::size_t bytes = 0;
            if (!here) {
                std::vector<Placement::Row> part;
                const Status st = placement_->scan(tx.snapshot_ts_, away_key, away_after, range.end, limit - rows.size(), &part, &disk.end);
                if (!st.ok()) return st;
                if (part.empty()) disk.end = true;
                for (auto &row : part) {
                    if (inside(row.key)) disk.part.push_back({std::move(row.key), std::move(row.value)});
                    else disk.end = true;
                }
                if (!disk.part.empty()) away_key = disk.part.back().key;
                away_after = true;
            }
            while (here && disk.part.size() < wanted && bytes < kPartBytes) {
                if (!cursor->valid() || !inside(cursor->key())) {
                    disk.end = true;
                    break;
                }
                Entry entry{std::string(cursor->key()), {}};
                Status st = cursor->value(&entry.value);
                if (st.ok()) st = cursor->next();
                if (!st.ok()) return st;
                bytes += entry.value->size();
                disk.part.push_back(std::move(entry));
            }
        }
        while (memory.empty() && !memory.end) {
            memory.part.clear();
            memory.at = 0;
            const std::lock_guard<TurnMutex> lk(mu_);
            if (tx.copy_ != copies_) return Status::Error(UGARIT_ERR_STALE_SNAPSHOT, StatusDetail::NONE, "This server got a new copy of the data, so the transaction has ended");
            auto it = memory_after ? index_.upper_bound(memory_key) : index_.lower_bound(memory_key);
            const std::string *last = nullptr;
            for (std::size_t n = 0; n < 1024U && memory.part.size() < wanted; ++n, ++it) {
                if (it == index_.end() || !inside(it->first)) {
                    memory.end = true;
                    break;
                }
                last = &it->first;
                if (const auto *visible = find_visible_version(it->second, tx.snapshot_ts_)) memory.part.push_back({it->first, visible->value});
            }
            if (last != nullptr) memory_key = *last;
            memory_after = memory_after || last != nullptr;
        }
        const bool has_write = write_it != writes.end() && inside(write_it->first);
        const std::string *first = has_write ? &write_it->first : nullptr;
        if (!memory.empty() && (first == nullptr || memory.part[memory.at].key < *first)) first = &memory.part[memory.at].key;
        if (!disk.empty() && (first == nullptr || disk.part[disk.at].key < *first)) first = &disk.part[disk.at].key;
        if (first == nullptr) {
            if (disk.end && memory.end) break;
            continue;
        }
        // The newest source that has the key decides, and the others skip it.
        Entry *in_memory = !memory.empty() && memory.part[memory.at].key == *first ? &memory.part[memory.at] : nullptr;
        Entry *on_disk = !disk.empty() && disk.part[disk.at].key == *first ? &disk.part[disk.at] : nullptr;
        if (has_write && write_it->first == *first) {
            if (!write_it->second.deleted) rows.push_back({write_it->first, write_it->second.value});
            ++write_it;
        } else if (Entry *entry = in_memory != nullptr ? in_memory : on_disk; entry->value) {
            // The key of the other source is compared before it moves.
            rows.push_back({entry->key, *entry->value});
        }
        if (in_memory != nullptr) ++memory.at;
        if (on_disk != nullptr) ++disk.at;
    }
    return Status::Ok();
}

Status MvccStore::scan_range(const MvccTransaction &tx, std::string_view start, bool after, const Range &range,
                             std::size_t limit, std::vector<MvccRow> *out_rows) const {
    std::vector<MvccRow> rows; // The start may refer to a key in the previous output.
    if (placement_ == nullptr || !placement_->divides()) {
        const Status st = scan_piece(tx, start, after, range, true, limit, rows);
        if (st.ok()) *out_rows = std::move(rows);
        return st;
    }
    {
        const std::lock_guard<TurnMutex> lk(mu_);
        if (tx.copy_ != copies_) return Status::Error(UGARIT_ERR_STALE_SNAPSHOT, StatusDetail::NONE, "This server got a new copy of the data, so the transaction has ended");
    }
    std::string from(start);
    while (rows.size() < limit) {
        const auto piece = placement_->piece(from, tx.snapshot_ts_);
        const bool last = piece.end.empty() || (!range.end.empty() && piece.end >= range.end) ||
                          (piece.end > range.prefix && !std::string_view(piece.end).starts_with(range.prefix));
        const Status st = scan_piece(tx, from, after, {range.prefix, last ? range.end : std::string_view(piece.end)}, piece.here, limit, rows);
        if (!st.ok()) return st;
        if (last) break;
        from = piece.end;
        after = false;
    }
    *out_rows = std::move(rows);
    return Status::Ok();
}

Status MvccStore::has_any(std::string_view start, std::string_view end, bool *out_found) const {
    std::shared_ptr<const Base> base;
    std::deque<std::shared_ptr<const Base>> old;
    *out_found = false;
    {
        const std::lock_guard<TurnMutex> lk(mu_);
        for (auto it = index_.lower_bound(start); it != index_.end() && (end.empty() || it->first < end); ++it) {
            if (it->second.versions.empty()) continue;
            *out_found = true;
            return Status::Ok();
        }
        base = base_;
    }
    if (!base || base->root->tree.page == 0U) return Status::Ok();
    PageStore::Cursor cursor(*base->pages, base->root);
    const Status st = cursor.seek(start);
    *out_found = st.ok() && cursor.valid() && (end.empty() || cursor.key() < end);
    return st;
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
    PageValue value;
    status = find(tx, key, &value);
    if (status.ok() && value) {
        tx.guarded_keys_.insert(owned_key);
        return status;
    }
    locks_->unlock(tx.tx_id_, before);
    return status.ok() ? missing() : status;
}

Status MvccStore::write(MvccTransaction &tx, std::string_view key, MvccTransaction::PendingWrite &&value) {
    if (!tx.active_ || tx.store_ != this || key.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid MvccStore write arguments");
    }
    if (const Status st = refuse_write(tx); !st.ok()) return st;
    if (placement_ != nullptr && placement_->divides() && !placement_->piece(key, tx.snapshot_ts_).here) {
        const std::lock_guard<TurnMutex> lk(mu_);
        if (common_ == nullptr) return Status::Error(UGARIT_ERR_READ_ONLY, StatusDetail::NONE, "Other servers of the cluster keep these rows");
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

Status MvccStore::open_log_key(const std::vector<std::uint8_t> &begin, LogKey *key) const {
    if (begin.size() != 20U || !log_key_) return corrupt_log("the beginning of a transaction is wrong");
    const std::uint32_t id = read_le32(begin.data());
    if (id == key->id && std::equal(key->salt.begin(), key->salt.end(), begin.begin() + 4)) return Status::Ok();
    key->id = id;
    std::copy(begin.begin() + 4, begin.end(), key->salt.begin());
    return derive_log_key(key);
}

Status MvccStore::read_write(const WalRecord &record, const LogKey *key, std::uint32_t number, LogWrite *out) {
    std::vector<std::uint8_t> opened;
    if (key != nullptr) {
        opened = record.body;
        const Status st = seal_log_body(key->key, record.type, record.tx_id, number, nullptr, &opened);
        if (!st.ok()) return st;
    }
    const auto &body = key != nullptr ? opened : record.body;
    if (record.type == WalRecordType::PUT) {
        std::vector<std::uint8_t> value;
        if (!decode_wal_put(body, &out->key, &value)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt MVCC WAL PUT record");
        out->value = std::make_shared<const std::vector<std::uint8_t>>(std::move(value));
    } else if (!decode_wal_del(body, &out->key)) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt MVCC WAL DELETE record");
    }
    return Status::Ok();
}

// The key for the log of this run of the server, from the key of the database and a
// random number that each transaction names in its first record
Status MvccStore::derive_log_key(LogKey *key) const {
    PageKey master;
    const Status st = log_key_(key->id, &master);
    if (!st.ok()) return st;
    key->id = master.id;
    constexpr std::string_view info = "UGARIT-LOG";
    const auto code = ugarit_crypto_hkdf_sha256(master.bytes.data(), master.bytes.size(), key->salt.data(), key->salt.size(),
                                                reinterpret_cast<const std::uint8_t *>(info.data()), info.size(),
                                                key->key.data(), key->key.size());
    ugarit_crypto_cleanse(master.bytes.data(), master.bytes.size());
    return code == UGARIT_OK ? Status::Ok() : Status::Error(code, StatusDetail::NONE, "The key of the log cannot be derived");
}

// One transaction can need several batches. Only the last one has the COMMIT, and a
// transaction without it does not count when the log is read again.
Status MvccStore::append_to_log(WalEngine &wal, std::uint64_t tx_id, const LogEntry &entry, bool sync, Place *out_place) {
    std::vector<std::uint8_t> begin;
    if (log_key_) {
        PageKey newest;
        Status st = log_key_(0U, &newest);
        ugarit_crypto_cleanse(newest.bytes.data(), newest.bytes.size());
        if (!st.ok()) return st;
        if (log_session_.id != newest.id) {
            LogKey next;
            next.id = newest.id;
            const auto code = ugarit_crypto_random_bytes(next.salt.data(), next.salt.size());
            if (code != UGARIT_OK) return Status::Error(code, StatusDetail::NONE, "No random numbers for the key of the log");
            st = derive_log_key(&next);
            if (!st.ok()) return st;
            log_session_ = next;
            ugarit_crypto_cleanse(next.key.data(), next.key.size());
        }
        append_le32(begin, log_session_.id);
        begin.insert(begin.end(), log_session_.salt.begin(), log_session_.salt.end());
    }

    constexpr std::size_t kRecordOverhead = 40U; // Header, type, transaction and checksum
    const std::size_t limit = wal.max_batch_bytes();
    std::vector<WalRecordInput> batch;
    std::size_t bytes = 0;
    out_place->first = 0U;
    const auto write = [&](bool synced) {
        const Status st = wal.append_batch(batch, &out_place->last, synced);
        if (out_place->first == 0U) out_place->first = out_place->last + 1U - batch.size();
        return st;
    };
    const auto add = [&](WalRecordInput &&record) {
        const std::size_t size = kRecordOverhead + record.body.size();
        if (!batch.empty() && bytes + size > limit) {
            const Status st = write(sync);
            if (!st.ok()) return st;
            batch.clear();
            bytes = 0;
        }
        if (bytes == 0U) bytes = kRecordOverhead; // Of the batch
        bytes += size;
        batch.push_back(std::move(record));
        return Status::Ok();
    };
    batch.reserve(std::min<std::size_t>(entry.writes.size(), 100000U) + 2U);
    Status st = add({WalRecordType::BEGIN, tx_id, 0U, std::move(begin)});
    std::uint32_t number = 0;
    // One for all records of the transaction, because preparing the key costs more than encrypting a small row.
    const std::unique_ptr<ugarit_crypto_sealer_t, decltype(&ugarit_crypto_sealer_free)> sealer(
        log_key_ ? ugarit_crypto_sealer_new(log_session_.key.data()) : nullptr, ugarit_crypto_sealer_free);
    if (log_key_ && !sealer) return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "The key of the log cannot be prepared");
    for (const auto &change : entry.writes) {
        if (!st.ok()) return st;
        const auto type = change.value ? WalRecordType::PUT : WalRecordType::DELETE_KEY;
        auto body = change.value ? encode_wal_put(change.key, *change.value) : encode_wal_del(change.key);
        if (log_key_) {
            st = seal_log_body(log_session_.key, type, tx_id, number, sealer.get(), &body);
            if (!st.ok()) return st;
        }
        ++number;
        st = add({type, tx_id, 0U, std::move(body)});
    }
    if (st.ok()) st = add({WalRecordType::COMMIT, tx_id, 0U, encode_commit(entry)});
    return st.ok() ? write(sync) : st;
}

Status MvccStore::append(MvccTransaction &tx, std::string_view prefix, std::vector<std::uint8_t> value) {
    if (!tx.active_ || tx.store_ != this || prefix.empty() || tx.appended_.size() >= 9'999'999'999U) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid MvccStore::append arguments");
    }
    if (const Status st = refuse_write(tx); !st.ok()) return st;
    tx.appended_.push_back({std::string(prefix), std::move(value)});
    return Status::Ok();
}

std::string MvccStore::appended_key(std::string_view prefix, std::uint64_t commit_ts, std::uint64_t number) {
    const auto digits = [](std::uint64_t value, std::size_t width) {
        auto text = std::to_string(value);
        return text.insert(0U, width - std::min(width, text.size()), '0');
    };
    return std::string(prefix) + digits(commit_ts, 20U) + "/" + digits(number, 10U);
}

Status MvccStore::commit(MvccTransaction &tx, std::uint64_t *out_commit_ts) {
    if (!tx.active_ || tx.store_ != this) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Inactive transaction on commit");
    }

    if (!tx.has_writes()) {
        std::uint64_t snap = tx.snapshot_ts_;
        {
            std::lock_guard<TurnMutex> lk(mu_);
            release_tx_locked(tx);
            if (auto_prune_threshold_ > 0U && obsolete_index_.size() >= auto_prune_threshold_) {
                prune_locked(kAutoPruneBatch, nullptr);
            }
        }
        if (out_commit_ts != nullptr) *out_commit_ts = snap;
        return Status::Ok();
    }

    WalEngine *wal_ptr = nullptr;
    CommonLog *common = nullptr;
    {
        std::lock_guard<TurnMutex> lk(mu_);
        wal_ptr = wal_;
        common = common_;
    }
    const auto give_up = [&](Status st) {
        const std::lock_guard<TurnMutex> lk(mu_);
        release_tx_locked(tx);
        return st;
    };

    // Serialize WAL append + in-memory version apply in exact WAL LSN order via commit_order_mu_,
    // while keeping mu_ unlocked during WAL fsync so concurrent readers never block.
    std::unique_lock<std::mutex> commit_lk(commit_order_mu_, std::defer_lock);
    if (wal_ptr != nullptr || !tx.appended_.empty()) commit_lk.lock();

    auto entry = std::make_shared<LogEntry>();
    if (common != nullptr) {
        // Below commit_order_mu_, so that no entry of an older term follows one of a newer one
        const auto st = refuse_write(tx);
        if (!st.ok()) {
            commit_lk.unlock();
            return give_up(st);
        }
        entry->term = tx.term_;
    }
    // Only a commit changes it, and this is the next one.
    entry->index = (common != nullptr ? last_index() : committed_ts()) + 1U;
    std::uint64_t number = 0;
    for (auto &item : tx.appended_) tx.write_set_[appended_key(item.prefix, entry->index, number++)] = {false, std::move(item.value)};
    tx.appended_.clear();
    entry->time_us = now_us();
    entry->writes.reserve(tx.write_set_.size());
    for (auto &[key, write] : tx.write_set_) {
        entry->writes.push_back({key, write.deleted ? nullptr : std::make_shared<const std::vector<std::uint8_t>>(std::move(write.value))});
    }

    Place place;
    if (wal_ptr != nullptr) {
        Status wst = append_to_log(*wal_ptr, tx.tx_id_, *entry, true, &place);
        if (!wst.ok()) {
            commit_lk.unlock();
            if (wst.code == UGARIT_ERR_POISONED && wst.detail == StatusDetail::NONE) {
                wst.detail = StatusDetail::OUTCOME_UNKNOWN;
            }
            return give_up(std::move(wst));
        }
    }

    if (common != nullptr) {
        const auto term = entry->term;
        const auto index = entry->index;
        const auto waiter = std::make_shared<Waiter>();
        {
            const std::lock_guard<TurnMutex> lk(mu_);
            push_slot_locked({std::move(entry), place, std::move(tx.guarded_keys_), waiter});
        }
        commit_lk.unlock();
        common->appended(term, index);
        const Status st = give_up(wait_for_majority(*common, term, *waiter)); // The locks end after the entry is applied.
        if (st.ok() && out_commit_ts != nullptr) *out_commit_ts = index;
        return st;
    }

    std::lock_guard<TurnMutex> lk(mu_);
    Slot slot{std::move(entry), place, std::move(tx.guarded_keys_), nullptr};
    // Without commit_order_mu_, when there is no log
    if (wal_ptr == nullptr) std::const_pointer_cast<LogEntry>(slot.entry)->index = committed_ts_ + 1U;
    apply_slot_locked(slot);
    release_tx_locked(tx);

    if (auto_prune_threshold_ > 0U && obsolete_index_.size() >= auto_prune_threshold_) {
        prune_locked(kAutoPruneBatch, nullptr);
    }

    if (out_commit_ts != nullptr) *out_commit_ts = committed_ts_;
    return Status::Ok();
}

void MvccStore::abort(MvccTransaction &tx) {
    if (!tx.active_ || tx.store_ != this) return;
    std::lock_guard<TurnMutex> lk(mu_);
    release_tx_locked(tx);
    if (auto_prune_threshold_ > 0U && obsolete_index_.size() >= auto_prune_threshold_) {
        prune_locked(kAutoPruneBatch, nullptr);
    }
}

Status MvccStore::prune(std::size_t max_entries, MvccPruneStats *out_stats) {
    std::lock_guard<TurnMutex> lk(mu_);
    prune_locked(max_entries, out_stats);
    return Status::Ok();
}

Status MvccStore::replay_wal_records(const std::vector<WalRecord> &records, bool keep_tail) {
    struct TxAcc {
        std::uint64_t begin_lsn = 0;
        std::vector<std::uint8_t> begin;
        std::vector<const WalRecord *> ops;
    };
    std::map<std::uint64_t, TxAcc> open;

    std::lock_guard<TurnMutex> lk(mu_);
    if (!active_snapshots_.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "WAL replay requires no active transactions");
    }
    reset_log_locked();
    const auto apply_all = [&] {
        for (auto &slot : slots_) {
            if (slot.entry->index > committed_ts_) apply_slot_locked(slot);
        }
        reset_log_locked();
    };
    LogKey log_key;
    for (const auto &r : records) {
        // Also after transactions that never finished
        next_tx_id_ = std::max<std::uint64_t>(next_tx_id_, r.tx_id + std::uint64_t{1});
        if (r.type == WalRecordType::BEGIN) {
            open[r.tx_id] = {r.lsn, r.body, {}};
        } else if (r.type == WalRecordType::PUT || r.type == WalRecordType::DELETE_KEY) {
            open[r.tx_id].ops.push_back(&r);
        }
        if (r.type != WalRecordType::COMMIT) continue;
        const auto acc = std::move(open[r.tx_id]);
        open.erase(r.tx_id);
        if (acc.begin_lsn == 0U && acc.ops.empty()) continue;
        auto entry = std::make_shared<LogEntry>();
        const bool sealed = !acc.begin.empty();
        if (sealed) {
            const Status st = open_log_key(acc.begin, &log_key);
            if (!st.ok()) return st;
        }
        std::uint32_t number = 0;
        for (const WalRecord *op : acc.ops) {
            entry->writes.emplace_back();
            const Status st = read_write(*op, sealed ? &log_key : nullptr, number++, &entry->writes.back());
            if (!st.ok()) return st;
        }
        if (r.body.size() >= 8U) entry->time_us = read_le64(r.body.data());
        Slot slot{entry, {acc.begin_lsn, r.lsn}, {}, nullptr};
        if (r.body.size() != 24U) {
            // Written while there was no cluster, so everything before it was applied.
            apply_all();
            entry->index = committed_ts_ + 1U;
            entry->term = 0U;
            apply_slot_locked(slot);
            reset_log_locked();
            continue;
        }
        entry->term = read_le64(r.body.data() + 8U);
        entry->index = read_le64(r.body.data() + 16U);
        if (entry->index <= committed_ts_ || entry->index > last_index_ + 1U) return corrupt_log("a transaction is missing");
        // A new main server replaced what no majority had.
        cut_log_locked(entry->index);
        push_slot_locked(std::move(slot));
    }
    ugarit_crypto_cleanse(log_key.key.data(), log_key.key.size());
    if (!keep_tail) apply_all();
    return Status::Ok();
}

Status MvccStore::serialize_snapshot(std::uint64_t *out_snapshot_ts,
                                     std::vector<std::uint8_t> *out_bytes,
                                     std::uint64_t *out_applied_wal_lsn) const {
    if (out_bytes == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_bytes");
    }
    std::lock_guard<TurnMutex> lk(mu_);
    if (base_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The data is on pages, see write_pages");
    }
    const std::uint64_t snap_ts = committed_ts_;
    const std::uint64_t wal_lsn = applied_wal_lsn_;
    struct Row {
        const std::string &key;
        const std::vector<std::uint8_t> &value;
    };
    std::vector<Row> rows;
    for (const auto &[k, ks] : index_) {
        const Version *vis = find_visible_version(ks, snap_ts);
        if (vis != nullptr && vis->value) rows.push_back({k, *vis->value});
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
    std::size_t new_bytes = 0;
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
        new_bytes += kVersionOverhead + key.size() + val.size();
        ks.versions.push_back(Version{snap_ts, std::make_shared<const std::vector<std::uint8_t>>(std::move(val))});
        new_index.emplace(std::move(key), std::move(ks));
    }

    std::lock_guard<TurnMutex> lk(mu_);
    if (!active_snapshots_.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Snapshot load requires no active transactions");
    }
    if (base_) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The data is on pages already");
    index_ = std::move(new_index);
    version_bytes_ = new_bytes;
    obsolete_index_.clear();
    committed_ts_ = snap_ts;
    applied_wal_lsn_ = wal_lsn;
    return Status::Ok();
}

// ---- Pages -----------------------------------------------------------------

Status MvccStore::attach_pages(std::shared_ptr<PageStore> pages, const PageCheckpoint *checkpoint) {
    if (!pages) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "No page store");
    const std::lock_guard<TurnMutex> lk(mu_);
    if (base_ || !active_snapshots_.empty()) {
        return Status::Error(base_ ? UGARIT_ERR_INVALID_ARG : UGARIT_ERR_WRITE_BUSY, StatusDetail::NONE,
                             "Pages can only be attached once, and without active transactions");
    }
    auto root = pages->root();
    if (checkpoint != nullptr) {
        index_.clear();
        obsolete_index_.clear();
        version_bytes_ = 0;
        committed_ts_ = checkpoint->snapshot_ts;
        applied_wal_lsn_ = checkpoint->wal_lsn;
        applied_term_ = checkpoint->term;
    }
    reset_log_locked();
    trimmed_to_ = checkpoint != nullptr ? checkpoint->snapshot_ts : 0U;
    base_ = std::make_shared<const Base>(Base{std::move(pages), std::move(root), trimmed_to_});
    return Status::Ok();
}

Status MvccStore::write_pages(PageCheckpoint *out_checkpoint, PageRewrite rewrite) {
    if (out_checkpoint == nullptr) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_checkpoint");
    PageCheckpoint next;
    std::shared_ptr<const Base> base;
    {
        const FirstTurn lk(mu_);
        if (!base_) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The store has no pages");
        base = base_;
        next.snapshot_ts = committed_ts_;
        next.wal_lsn = applied_wal_lsn_;
        next.term = applied_term_;
        active_snapshots_.insert(next.snapshot_ts); // Keeps the versions that are written now
    }
    std::vector<PageStore::Change> part;
    std::size_t at = 0;
    std::string last;
    bool started = false;
    bool done = false;
    // What other servers keep now leaves the pages. The keys to delete come between the changes.
    const auto absent = placement_ != nullptr && placement_->divides() ? placement_->absent(next.snapshot_ts) : std::vector<Placement::Range>{};
    const auto is_absent = [&](std::string_view key) {
        const auto it = std::upper_bound(absent.begin(), absent.end(), key, [](std::string_view k, const auto &range) { return k < range.begin; });
        return it != absent.begin() && key < std::prev(it)->end;
    };
    std::size_t range = 0;
    std::optional<PageStore::Cursor> gone;
    if (!absent.empty() && base->root->tree.page != 0U) gone.emplace(*base->pages, base->root);
    bool sought = false;
    const auto find_gone = [&]() -> Status {
        while (gone) {
            if (range == absent.size()) {
                gone.reset();
                break;
            }
            if (!sought) {
                const Status st = gone->seek(absent[range].begin);
                if (!st.ok()) return st;
                sought = true;
            }
            if (gone->valid() && gone->key() < absent[range].end) break;
            ++range;
            sought = false;
        }
        return Status::Ok();
    };
    const Status st = base->pages->write([&](PageStore::Change *change, bool *end) {
        while (at == part.size() && !done) {
            part.clear();
            at = 0;
            const FirstTurn lk(mu_);
            auto it = started ? index_.upper_bound(last) : index_.begin();
            const std::string *seen = nullptr;
            for (std::size_t n = 0; n < 1024U && it != index_.end(); ++n, ++it) {
                seen = &it->first;
                const Version *visible = find_visible_version(it->second, next.snapshot_ts);
                if (visible != nullptr && visible->commit_ts > base->ts && (absent.empty() || !is_absent(it->first))) part.push_back({it->first, visible->value});
            }
            done = it == index_.end();
            if (seen != nullptr) last = *seen;
            started = true;
        }
        const Status found = find_gone();
        if (!found.ok()) return found;
        if (gone && (at == part.size() || gone->key() < part[at].key)) {
            *end = false;
            *change = {std::string(gone->key()), nullptr};
            return gone->next();
        }
        *end = at == part.size();
        if (!*end) *change = std::move(part[at++]);
        return Status::Ok();
    }, &next.root, rewrite);
    const FirstTurn lk(mu_);
    active_snapshots_.erase(active_snapshots_.find(next.snapshot_ts));
    if (st.ok()) *out_checkpoint = next;
    return st;
}

void MvccStore::publish_pages(const PageCheckpoint &checkpoint) {
    std::shared_ptr<const Base> old;
    {
        const FirstTurn lk(mu_);
        old = base_;
    }
    if (!old) return;
    old->pages->publish(checkpoint.root);
    auto next = std::make_shared<const Base>(Base{old->pages, old->pages->root(), checkpoint.snapshot_ts});
    {
        const FirstTurn lk(mu_);
        if (held_ != 0U && held_ < next->ts) old_bases_.push_back(base_);
        base_ = std::move(next);
        trim_locked(1U);
    }
    old.reset();
    for (bool more = true; more;) {
        const FirstTurn lk(mu_);
        trim_locked(4U * kTrimBatch);
        more = trim_to_ != 0U;
    }
}

Status MvccStore::advance_log() {
    std::unique_lock<std::mutex> order(commit_order_mu_);
    WalEngine *wal = nullptr;
    for (int i = 0;; ++i) {
        {
            const std::lock_guard<TurnMutex> lk(mu_);
            wal = wal_;
            // A checkpoint at the new position must not leave out entries before it.
            if (common_ == nullptr || last_index_ == committed_ts_) break;
        }
        if (i == 1000) {
            return Status::Error(UGARIT_ERR_WRITE_BUSY, StatusDetail::NONE, "The other servers of the cluster have not confirmed the last transactions yet");
        }
        order.unlock(); // New entries may be what the others wait for.
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        order.lock();
    }
    if (wal == nullptr) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The store has no log");
    std::uint64_t lsn = 0;
    const Status st = wal->append_batch({{WalRecordType::CHECKPOINT_MARKER, 0U, 0U, {}}}, &lsn);
    if (!st.ok()) return st;
    const std::lock_guard<TurnMutex> lk(mu_);
    applied_wal_lsn_ = std::max(applied_wal_lsn_, lsn);
    return st;
}

// ---- The common log of a cluster ---------------------------------------------

std::size_t LogEntry::bytes() const {
    std::size_t out = kVersionOverhead;
    for (const auto &write : writes) out += kVersionOverhead + write.key.size() + (write.value ? write.value->size() : 0U);
    return out;
}

std::vector<std::uint8_t> LogEntry::encode() const {
    std::vector<std::uint8_t> out;
    std::size_t size = 32U;
    for (const auto &write : writes) size += 9U + write.key.size() + (write.value ? write.value->size() : 0U);
    out.reserve(size);
    append_le64(out, index);
    append_le64(out, term);
    append_le64(out, time_us);
    append_le64(out, writes.size());
    for (const auto &write : writes) {
        out.push_back(write.value ? 1U : 0U);
        append_le32(out, static_cast<std::uint32_t>(write.key.size()));
        out.insert(out.end(), write.key.begin(), write.key.end());
        if (!write.value) continue;
        append_le32(out, static_cast<std::uint32_t>(write.value->size()));
        out.insert(out.end(), write.value->begin(), write.value->end());
    }
    return out;
}

Status LogEntry::decode(const std::uint8_t *data, std::size_t size, LogEntry *out) {
    const auto wrong = [] { return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "An entry of the common log is damaged"); };
    if (size < 32U) return wrong();
    out->index = read_le64(data);
    out->term = read_le64(data + 8U);
    out->time_us = read_le64(data + 16U);
    const std::uint64_t count = read_le64(data + 24U);
    std::size_t at = 32U;
    if (count > (size - at) / 5U) return wrong();
    out->writes.clear();
    out->writes.reserve(static_cast<std::size_t>(count));
    for (std::uint64_t i = 0; i < count; ++i) {
        if (size - at < 5U || data[at] > 1U) return wrong();
        const bool has_value = data[at] == 1U;
        const std::size_t key = read_le32(data + at + 1U);
        at += 5U;
        if (size - at < key || key == 0U) return wrong();
        LogWrite write{std::string(reinterpret_cast<const char *>(data + at), key), nullptr};
        at += key;
        if (has_value) {
            if (size - at < 4U) return wrong();
            const std::size_t bytes = read_le32(data + at);
            at += 4U;
            if (size - at < bytes) return wrong();
            write.value = std::make_shared<const std::vector<std::uint8_t>>(data + at, data + at + bytes);
            at += bytes;
        }
        if (!out->writes.empty() && out->writes.back().key >= write.key) return wrong();
        out->writes.push_back(std::move(write));
    }
    return at == size ? Status::Ok() : wrong();
}

void MvccStore::Waiter::set(State next) {
    {
        const std::lock_guard<std::mutex> lk(mu);
        if (state != State::Waits) return;
        state = next;
    }
    changed.notify_all();
}

Status MvccStore::refuse_write(const MvccTransaction &tx) const {
    const std::lock_guard<TurnMutex> lk(mu_);
    if (common_ == nullptr) return Status::Ok();
    const auto term = common_->writable_term();
    if (term != 0U && term == tx.term_ && term >= terms_.back().second) return Status::Ok();
    return Status::Error(UGARIT_ERR_READ_ONLY, StatusDetail::NONE,
                         tx.term_ != 0U ? "The main server of the cluster has changed, so the transaction was rolled back"
                                        : "This server of the cluster can only be read, because it is not the main server");
}

Status MvccStore::wait_for_majority(const CommonLog &log, std::uint64_t term, Waiter &waiter) {
    using Clock = std::chrono::steady_clock;
    constexpr auto patience = std::chrono::seconds(5); // For the next main server, when this one is it no more
    auto until = Clock::now() + patience;
    std::unique_lock<std::mutex> lk(waiter.mu);
    while (!waiter.changed.wait_for(lk, std::chrono::milliseconds(50), [&] { return waiter.state != Waiter::State::Waits; })) {
        if (log.writable_term() == term) until = Clock::now() + patience;
        else if (Clock::now() >= until) break;
    }
    if (waiter.state == Waiter::State::Applied) return Status::Ok();
    if (waiter.state == Waiter::State::Lost) {
        return Status::Error(UGARIT_ERR_READ_ONLY, StatusDetail::NONE, "The main server of the cluster has changed, so the transaction was rolled back");
    }
    return Status::Error(UGARIT_ERR_READ_ONLY, StatusDetail::OUTCOME_UNKNOWN,
                         "The main server of the cluster has lost the others. The transaction may be saved or not");
}

void MvccStore::reset_log_locked() {
    for (auto &slot : slots_) {
        if (slot.waiter) slot.waiter->set(Waiter::State::Unknown);
    }
    slots_.clear();
    slot_bytes_ = 0U;
    marks_.clear();
    last_index_ = committed_ts_;
    terms_ = {{committed_ts_, applied_term_}};
}

// Some positions are enough, because a reader goes on from one to the entry it wants.
void MvccStore::add_place(std::uint64_t index, std::uint64_t term, std::uint64_t lsn, Terms *terms, Marks *marks) {
    constexpr std::uint64_t kMarkRecords = 4096U;
    if (terms->empty() || terms->back().second != term) terms->emplace_back(index, term);
    if (lsn != 0U && (marks->empty() || lsn >= marks->back().second + kMarkRecords)) marks->emplace_back(index, lsn);
}

void MvccStore::cut_places(std::uint64_t from, Terms *terms, Marks *marks) {
    while (terms->size() > 1U && terms->back().first >= from) terms->pop_back();
    while (!marks->empty() && marks->back().first >= from) marks->pop_back();
}

void MvccStore::push_slot_locked(Slot &&slot) {
    const auto &entry = *slot.entry;
    last_index_ = entry.index;
    add_place(entry.index, entry.term, slot.place.first, &terms_, &marks_);
    slot_bytes_ += entry.bytes();
    slots_.push_back(std::move(slot));
}

void MvccStore::cut_log_locked(std::uint64_t from) {
    if (from > last_index_) return;
    while (!slots_.empty() && slots_.back().entry->index >= from) {
        slot_bytes_ -= slots_.back().entry->bytes();
        if (slots_.back().waiter) slots_.back().waiter->set(Waiter::State::Lost);
        slots_.pop_back();
    }
    cut_places(from, &terms_, &marks_);
    last_index_ = from - 1U;
}

void MvccStore::apply_slot_locked(Slot &slot) {
    const auto &entry = *slot.entry;
    // A schema writer whose snapshot missed a guarded commit could otherwise
    // backfill an incomplete index or miss a row when dropping the table.
    for (const auto &key : slot.guards) index_[key].latest_guarded_write_ts = entry.index;
    const bool only_copies = placement_ != nullptr && placement_->applying(entry);
    const bool divides = placement_ != nullptr && placement_->divides();
    for (const auto &write : entry.writes) {
        if (!divides || placement_->keeps(write.key)) {
            add_version_locked(write.key, entry.index, write.value);
        } else if (slot.waiter && !only_copies) {
            away_[write.key] = entry.index;
            away_order_.emplace_back(entry.index, write.key);
        }
    }
    committed_ts_ = entry.index;
    if (entry.term != 0U) applied_term_ = entry.term;
    applied_wal_lsn_ = std::max(applied_wal_lsn_, slot.place.last);
    slot.guards.clear();
    if (slot.waiter) slot.waiter->set(Waiter::State::Applied);
}

// Applied entries leave memory when there are too many. The files still have them.
void MvccStore::forget_slots_locked() {
    while (slot_bytes_ > max_slot_bytes_ && !slots_.empty() && slots_.front().entry->index <= committed_ts_) {
        slot_bytes_ -= slots_.front().entry->bytes();
        slots_.pop_front();
    }
}

void MvccStore::join_log(CommonLog *log, std::size_t memory_bytes) {
    const std::lock_guard<std::mutex> order(commit_order_mu_);
    const std::lock_guard<TurnMutex> lk(mu_);
    if (log == nullptr || slots_.empty()) reset_log_locked();
    common_ = log;
    max_slot_bytes_ = memory_bytes;
}

Status MvccStore::read_history() {
    const std::lock_guard<std::mutex> order(commit_order_mu_);
    WalEngine *wal = nullptr;
    {
        const std::lock_guard<TurnMutex> lk(mu_);
        wal = wal_;
    }
    if (wal == nullptr) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The store has no log");
    std::uint64_t first = 0, last = 0, begin_tx = 0, begin_lsn = 0;
    decltype(terms_) terms;
    decltype(marks_) marks;
    const auto forget = [&] {
        first = last = 0U;
        terms.clear();
        marks.clear();
    };
    for (const auto start : wal->segment_starts()) {
        WalReader reader(*wal, start);
        std::vector<WalRecord> records;
        Status st = reader.next(&records);
        for (; st.ok() && !records.empty(); st = reader.next(&records)) {
            for (const auto &r : records) {
                if (r.type == WalRecordType::BEGIN) {
                    begin_tx = r.tx_id;
                    begin_lsn = r.lsn;
                }
                if (r.type != WalRecordType::COMMIT) continue;
                if (r.body.size() != 24U || begin_lsn == 0U || begin_tx != r.tx_id) {
                    forget();
                    continue;
                }
                const auto term = read_le64(r.body.data() + 8U), index = read_le64(r.body.data() + 16U);
                if (first == 0U || index <= first || index > last + 1U) {
                    forget();
                    first = index;
                }
                cut_places(index, &terms, &marks);
                add_place(index, term, begin_lsn, &terms, &marks);
                last = index;
            }
        }
        if (st.ok()) break;
        if (st.code != UGARIT_ERR_NOT_FOUND) return st;
        forget(); // Files before this one were removed.
        begin_lsn = 0U;
    }
    const std::lock_guard<TurnMutex> lk(mu_);
    if (last != last_index_ || first > committed_ts_ || terms.empty() || terms.back().second != terms_.back().second) return Status::Ok();
    terms_ = std::move(terms);
    marks_ = std::move(marks);
    return Status::Ok();
}

void MvccStore::abandon_waiting() {
    const std::lock_guard<TurnMutex> lk(mu_);
    for (auto &slot : slots_) {
        if (slot.waiter) slot.waiter->set(Waiter::State::Unknown);
    }
}

Status MvccStore::propose(std::uint64_t term, std::vector<LogWrite> writes, std::uint64_t *out_index) {
    const std::lock_guard<std::mutex> order(commit_order_mu_);
    auto entry = std::make_shared<LogEntry>();
    std::uint64_t tx_id = 0;
    WalEngine *wal = nullptr;
    {
        const std::lock_guard<TurnMutex> lk(mu_);
        if (common_ == nullptr || wal_ == nullptr || term < terms_.back().second) {
            return Status::Error(UGARIT_ERR_READ_ONLY, StatusDetail::NONE, "Another server has become the main server");
        }
        wal = wal_;
        entry->index = last_index_ + 1U;
        tx_id = next_tx_id_++;
    }
    entry->term = term;
    entry->time_us = now_us();
    entry->writes = std::move(writes);
    Place place;
    const Status st = append_to_log(*wal, tx_id, *entry, true, &place);
    if (!st.ok()) return st;
    *out_index = entry->index;
    const std::lock_guard<TurnMutex> lk(mu_);
    push_slot_locked({std::move(entry), place, {}, nullptr});
    return st;
}

Status MvccStore::append_entries(const std::vector<LogEntryPtr> &entries) {
    const std::lock_guard<std::mutex> order(commit_order_mu_);
    std::vector<Slot> added;
    std::vector<std::uint64_t> tx_ids;
    WalEngine *wal = nullptr;
    {
        const std::lock_guard<TurnMutex> lk(mu_);
        wal = wal_;
        if (common_ == nullptr || wal == nullptr) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The store has no common log");
        for (const auto &entry : entries) {
            if (added.empty() && entry->index <= last_index_) {
                const auto own = term_at_locked(entry->index);
                if (own == entry->term || (!own && entry->index <= committed_ts_)) continue;
                if (entry->index <= committed_ts_) {
                    return Status::Error(UGARIT_ERR_STALE_GENERATION, StatusDetail::NONE, "This server has transactions that the cluster does not have");
                }
                cut_log_locked(entry->index);
            }
            const auto before = added.empty() ? last_index_ : added.back().entry->index;
            if (entry->index != before + 1U || entry->term == 0U) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The entries do not follow each other");
            added.push_back({entry, {}, {}, nullptr});
            tx_ids.push_back(next_tx_id_++);
        }
    }
    for (std::size_t i = 0; i < added.size(); ++i) {
        const Status st = append_to_log(*wal, tx_ids[i], *added[i].entry, false, &added[i].place);
        if (!st.ok()) return st;
    }
    if (!added.empty()) {
        const Status st = wal->sync();
        if (!st.ok()) return st;
    }
    const std::lock_guard<TurnMutex> lk(mu_);
    for (auto &slot : added) push_slot_locked(std::move(slot));
    return Status::Ok();
}

void MvccStore::apply(std::uint64_t index, const std::function<void(const LogEntry &, bool applied)> &watch) {
    for (;;) {
        LogEntryPtr entry;
        {
            const std::lock_guard<TurnMutex> lk(mu_);
            if (committed_ts_ >= index || committed_ts_ >= last_index_) return;
            entry = slots_[static_cast<std::size_t>(committed_ts_ + 1U - slots_.front().entry->index)].entry;
        }
        // Only this function applies entries, and nothing up to index is ever replaced.
        if (watch) watch(*entry, false);
        {
            const std::lock_guard<TurnMutex> lk(mu_);
            apply_slot_locked(slots_[static_cast<std::size_t>(entry->index - slots_.front().entry->index)]);
            forget_slots_locked();
            if (auto_prune_threshold_ > 0U && obsolete_index_.size() >= auto_prune_threshold_) prune_locked(kAutoPruneBatch, nullptr);
        }
        if (watch) watch(*entry, true);
    }
}

std::uint64_t MvccStore::last_index() const {
    const std::lock_guard<TurnMutex> lk(mu_);
    return last_index_;
}

std::optional<std::uint64_t> MvccStore::term_at_locked(std::uint64_t index) const {
    if (index < terms_.front().first || index > last_index_) return std::nullopt;
    const auto it = std::upper_bound(terms_.begin(), terms_.end(), index, [](std::uint64_t i, const auto &t) { return i < t.first; });
    return std::prev(it)->second;
}

std::optional<std::uint64_t> MvccStore::term_at(std::uint64_t index) const {
    const std::lock_guard<TurnMutex> lk(mu_);
    return term_at_locked(index);
}

std::uint64_t MvccStore::before_term_of(std::uint64_t index) const {
    const std::lock_guard<TurnMutex> lk(mu_);
    index = std::min(index, last_index_);
    const auto it = std::upper_bound(terms_.begin(), terms_.end(), index, [](std::uint64_t i, const auto &t) { return i < t.first; });
    if (it == terms_.begin()) return 0U;
    const auto first = std::prev(it)->first;
    return std::max(first == 0U ? 0U : first - 1U, std::min(committed_ts_, index));
}

Status MvccStore::newest(std::string_view key, PageValue *out_value) const {
    std::shared_ptr<const Base> base;
    {
        const std::lock_guard<TurnMutex> lk(mu_);
        for (auto slot = slots_.rbegin(); slot != slots_.rend() && slot->entry->index > committed_ts_; ++slot) {
            const auto &writes = slot->entry->writes;
            const auto it = std::lower_bound(writes.begin(), writes.end(), key, [](const LogWrite &w, std::string_view k) { return w.key < k; });
            if (it == writes.end() || it->key != key) continue;
            *out_value = it->value;
            return Status::Ok();
        }
        const auto it = index_.find(key);
        const Version *visible = it == index_.end() ? nullptr : find_visible_version(it->second, committed_ts_);
        if (visible != nullptr || !base_) {
            *out_value = visible != nullptr ? visible->value : nullptr;
            return Status::Ok();
        }
        base = base_;
    }
    return base->pages->get(base->root, key, out_value);
}

std::vector<LogEntryPtr> MvccStore::entries(std::uint64_t from, std::uint64_t to, std::size_t bytes) const {
    std::vector<LogEntryPtr> out;
    const std::lock_guard<TurnMutex> lk(mu_);
    if (slots_.empty() || from < slots_.front().entry->index) return out;
    std::size_t sum = 0;
    for (auto i = static_cast<std::size_t>(from - slots_.front().entry->index); i < slots_.size() && slots_[i].entry->index <= to && (out.empty() || sum < bytes); ++i) {
        out.push_back(slots_[i].entry);
        sum += slots_[i].entry->bytes();
    }
    return out;
}

std::uint64_t MvccStore::log_position(std::uint64_t index) const {
    const std::lock_guard<TurnMutex> lk(mu_);
    const auto it = std::upper_bound(marks_.begin(), marks_.end(), index, [](std::uint64_t i, const auto &m) { return i < m.first; });
    return it == marks_.begin() || index > last_index_ ? 0U : std::prev(it)->second;
}

Status MvccStore::write_copy(const PageStore::ChangeSource &rows, PageCheckpoint *out_copy) {
    const auto store = pages();
    if (!store) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The store has no pages");
    return store->write(rows, &out_copy->root, PageRewrite::Replace);
}

Status MvccStore::place_copy(std::uint64_t index, std::uint64_t term, PageCheckpoint *copy) {
    const std::lock_guard<std::mutex> order(commit_order_mu_);
    WalEngine *wal = nullptr;
    {
        const std::lock_guard<TurnMutex> lk(mu_);
        wal = wal_;
    }
    if (wal == nullptr) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The store has no log");
    copy->snapshot_ts = index;
    copy->term = term;
    return wal->append_batch({{WalRecordType::CHECKPOINT_MARKER, 0U, 0U, {}}}, &copy->wal_lsn);
}

void MvccStore::install_copy(const PageCheckpoint &copy) {
    const std::lock_guard<std::mutex> order(commit_order_mu_);
    const auto store = pages();
    if (!store) return;
    store->publish(copy.root);
    const std::lock_guard<TurnMutex> lk(mu_);
    ++copies_;
    index_.clear();
    obsolete_index_.clear();
    version_bytes_ = 0U;
    active_snapshots_.clear();
    active_bases_.clear();
    old_bases_.clear();
    away_.clear();
    away_order_.clear();
    pruned_to_ = copy.snapshot_ts;
    base_ = std::make_shared<const Base>(Base{store, store->root(), copy.snapshot_ts});
    trimmed_to_ = copy.snapshot_ts;
    trim_to_ = 0U;
    committed_ts_ = copy.snapshot_ts;
    applied_term_ = copy.term;
    applied_wal_lsn_ = copy.wal_lsn;
    reset_log_locked();
}

LogReader::LogReader(MvccStore &store, WalEngine &wal, std::uint64_t from) : store_(store), next_(from) {
    if (const auto position = store.log_position(from); position != 0U) wal_.emplace(wal, position);
}

LogReader::~LogReader() { ugarit_crypto_cleanse(key_.key.data(), key_.key.size()); }

Status LogReader::read(std::uint64_t to, std::size_t bytes, std::vector<LogEntryPtr> *out_entries) {
    out_entries->clear();
    if (!wal_) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "The log does not go back so far");
    std::size_t sum = 0;
    while (next_ <= to && (out_entries->empty() || sum < bytes)) {
        if (records_.empty()) {
            std::vector<WalRecord> more;
            const Status st = wal_->next(&more);
            if (!st.ok()) return st;
            if (more.empty()) return out_entries->empty() ? corrupt_log("an entry is missing") : Status::Ok();
            records_.assign(std::make_move_iterator(more.begin()), std::make_move_iterator(more.end()));
        }
        const WalRecord record = std::move(records_.front());
        records_.pop_front();
        if (record.type == WalRecordType::BEGIN) {
            open_ = std::make_shared<LogEntry>();
            open_tx_ = record.tx_id;
            number_ = 0U;
            const Status st = store_.open_log_key(record.body, &key_);
            if (!st.ok()) return st;
        } else if (!open_ || record.tx_id != open_tx_) {
            continue;
        } else if (record.type == WalRecordType::PUT || record.type == WalRecordType::DELETE_KEY) {
            open_->writes.emplace_back();
            const Status st = MvccStore::read_write(record, &key_, number_++, &open_->writes.back());
            if (!st.ok()) return st;
        } else if (record.type == WalRecordType::COMMIT) {
            const auto entry = std::exchange(open_, nullptr);
            if (record.body.size() != 24U) return corrupt_log("an entry has no index");
            entry->time_us = read_le64(record.body.data());
            entry->term = read_le64(record.body.data() + 8U);
            entry->index = read_le64(record.body.data() + 16U);
            // Another one took the place of an entry that has a different term now.
            if (entry->index < next_ || store_.term_at(entry->index) != entry->term) continue;
            if (entry->index != next_) return corrupt_log("an entry is missing");
            ++next_;
            sum += entry->bytes();
            out_entries->push_back(entry);
        }
    }
    return Status::Ok();
}

std::shared_ptr<PageStore> MvccStore::pages() const {
    const FirstTurn lk(mu_);
    return base_ ? base_->pages : nullptr;
}

void MvccStore::set_log_key(std::function<Status(std::uint32_t, PageKey *)> key) {
    const std::lock_guard<std::mutex> order(commit_order_mu_);
    log_key_ = std::move(key);
    log_session_ = {};
}

std::size_t MvccStore::version_bytes() const {
    const FirstTurn lk(mu_);
    return version_bytes_;
}

std::uint64_t MvccStore::committed_ts() const {
    std::lock_guard<TurnMutex> lk(mu_);
    return committed_ts_;
}

std::uint64_t MvccStore::applied_wal_lsn() const {
    std::lock_guard<TurnMutex> lk(mu_);
    return applied_wal_lsn_;
}

std::size_t MvccStore::active_snapshot_count() const {
    std::lock_guard<TurnMutex> lk(mu_);
    return active_snapshots_.size();
}

std::uint64_t MvccStore::oldest_snapshot() const {
    std::lock_guard<TurnMutex> lk(mu_);
    return active_snapshots_.empty() ? committed_ts_ : *active_snapshots_.begin();
}

std::size_t MvccStore::total_version_count() const {
    std::lock_guard<TurnMutex> lk(mu_);
    std::size_t total = 0;
    for (const auto &[_, ks] : index_) {
        total += ks.versions.size();
    }
    return total;
}

} // namespace ugarit::framework

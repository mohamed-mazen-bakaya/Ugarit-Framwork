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
constexpr std::array<std::uint8_t, 8> PAGE_SNAP_MAGIC = {'U', 'G', 'P', 'A', 'G', 'E', '0', '2'};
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
Status seal_log_body(const std::array<std::uint8_t, 32> &key, WalRecordType type, std::uint64_t tx_id, std::uint32_t number,
                     bool seal, std::vector<std::uint8_t> *body) {
    std::array<std::uint8_t, 12> nonce{};
    write_le64(nonce.data(), tx_id);
    write_le32(nonce.data() + 8U, number);
    const std::uint8_t aad = static_cast<std::uint8_t>(type);
    if (!seal && body->size() < kTagBytes) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "An encrypted log record is too short");
    const std::size_t size = seal ? body->size() : body->size() - kTagBytes;
    std::vector<std::uint8_t> out(seal ? size + kTagBytes : size);
    const auto code = seal ? ugarit_crypto_aes256_gcm_encrypt(key.data(), nonce.data(), &aad, 1U, body->data(), size, out.data(), out.data() + size)
                           : ugarit_crypto_aes256_gcm_decrypt(key.data(), nonce.data(), &aad, 1U, body->data(), size, body->data() + size, out.data());
    if (code != UGARIT_OK) {
        return Status::Error(seal ? code : UGARIT_ERR_KEY_MISMATCH, StatusDetail::NONE,
                             seal ? "A log record cannot be encrypted" : "A log record cannot be decrypted with this key");
    }
    *body = std::move(out);
    return Status::Ok();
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

std::vector<std::uint8_t> PageCheckpoint::encode() const {
    std::vector<std::uint8_t> out(PAGE_SNAP_MAGIC.begin(), PAGE_SNAP_MAGIC.end());
    append_le64(out, snapshot_ts);
    append_le64(out, wal_lsn);
    const auto tree = root.encode();
    out.insert(out.end(), tree.begin(), tree.end());
    append_le32(out, ugarit_crc32c(0U, out.data(), out.size()));
    return out;
}

bool PageCheckpoint::is_one(const std::vector<std::uint8_t> &bytes) {
    return bytes.size() >= PAGE_SNAP_MAGIC.size() && std::equal(PAGE_SNAP_MAGIC.begin(), PAGE_SNAP_MAGIC.end(), bytes.begin());
}

Status PageCheckpoint::decode(const std::vector<std::uint8_t> &bytes, PageCheckpoint *out) {
    if (!is_one(bytes) || bytes.size() != 28U + PageRoot::kEncodedBytes ||
        ugarit_crc32c(0U, bytes.data(), bytes.size() - 4U) != read_le32(bytes.data() + bytes.size() - 4U) ||
        !PageRoot::decode(bytes.data() + 24U, PageRoot::kEncodedBytes, &out->root)) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "The checkpoint file is damaged");
    }
    out->snapshot_ts = read_le64(bytes.data() + 8U);
    out->wal_lsn = read_le64(bytes.data() + 16U);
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
    auto sit = active_snapshots_.find(tx.snapshot_ts_);
    if (sit != active_snapshots_.end()) {
        active_snapshots_.erase(sit);
    }
    if (tx.base_) {
        active_bases_.erase(active_bases_.find(tx.base_->ts));
        tx.base_.reset();
        trim_locked(kTrimBatch);
    }
    tx.write_set_.clear();
    tx.appended_.clear();
    tx.active_ = false;
    tx.store_ = nullptr;
    tx.store_alive_.reset();
    tx.locks_.reset();
}

std::uint64_t MvccStore::oldest_base_locked() const {
    if (!base_) return 0U;
    return active_bases_.empty() ? base_->ts : std::min(base_->ts, *active_bases_.begin());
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
    if (!tx.active_ || tx.store_ != this || tx.has_writes()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Only a transaction without writes gets a new snapshot");
    }
    const std::lock_guard<TurnMutex> lk(mu_);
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
    out_tx->store_ = this;
    out_tx->store_alive_ = alive_;
    out_tx->locks_ = locks_;
    out_tx->tx_id_ = next_tx_id_++;
    out_tx->snapshot_ts_ = committed_ts_;
    out_tx->active_ = true;
    out_tx->write_set_.clear();
    out_tx->appended_.clear();
    out_tx->guarded_keys_.clear();
    out_tx->undo_.clear();
    out_tx->savepoints_.clear();
    out_tx->conflict_.reset();
    active_snapshots_.insert(out_tx->snapshot_ts_);
    out_tx->base_ = base_;
    if (base_) active_bases_.insert(base_->ts);
    return Status::Ok();
}

// The committed value, or none
Status MvccStore::find(const MvccTransaction &tx, std::string_view key, PageValue *out_value) const {
    {
        const std::lock_guard<TurnMutex> lk(mu_);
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

Status MvccStore::split(const MvccTransaction &tx, std::string_view start, std::string_view end, std::size_t rows, std::string *out_key) const {
    if (out_key == nullptr || rows == 0U || !tx.active_ || tx.store_ != this) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid MvccStore::split arguments");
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
    if (first <= start || (!end.empty() && first >= end)) first.clear();
    *out_key = std::move(first);
    return Status::Ok();
}

// Merges three sorted sources: the pages, newer versions in memory, and the writes of the
// transaction. The first two are read in parts, and pages without holding the mutex.
Status MvccStore::scan_range(const MvccTransaction &tx, std::string_view start, bool after, const Range &range,
                             std::size_t limit, std::vector<MvccRow> *out_rows) const {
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

    std::vector<MvccRow> rows; // The start may refer to a key in the previous output.
    Source disk, memory;
    std::optional<PageStore::Cursor> cursor;
    if (tx.base_ && tx.base_->root->tree.page != 0U) {
        cursor.emplace(*tx.base_->pages, tx.base_->root);
        const Status st = cursor->seek(start, after);
        if (!st.ok()) return st;
    }
    disk.end = !cursor;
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
            while (disk.part.size() < wanted && bytes < kPartBytes) {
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
    *out_rows = std::move(rows);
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
Status MvccStore::append_to_log(WalEngine &wal, const MvccTransaction &tx, std::uint64_t *out_lsn) {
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
    const auto add = [&](WalRecordInput &&record) {
        const std::size_t size = kRecordOverhead + record.body.size();
        if (!batch.empty() && bytes + size > limit) {
            const Status st = wal.append_batch(batch, out_lsn);
            if (!st.ok()) return st;
            batch.clear();
            bytes = 0;
        }
        if (bytes == 0U) bytes = kRecordOverhead; // Of the batch
        bytes += size;
        batch.push_back(std::move(record));
        return Status::Ok();
    };
    batch.reserve(std::min<std::size_t>(tx.write_set_.size(), 100000U) + 2U);
    Status st = add({WalRecordType::BEGIN, tx.tx_id_, 0U, std::move(begin)});
    std::uint32_t number = 0;
    for (const auto &[key, write] : tx.write_set_) {
        if (!st.ok()) return st;
        const auto type = write.deleted ? WalRecordType::DELETE_KEY : WalRecordType::PUT;
        auto body = write.deleted ? encode_wal_del(key) : encode_wal_put(key, write.value);
        if (log_key_) {
            st = seal_log_body(log_session_.key, type, tx.tx_id_, number, true, &body);
            if (!st.ok()) return st;
        }
        ++number;
        st = add({type, tx.tx_id_, 0U, std::move(body)});
    }
    if (st.ok()) st = add({WalRecordType::COMMIT, tx.tx_id_, 0U, encode_commit_time()});
    return st.ok() ? wal.append_batch(batch, out_lsn) : st;
}

Status MvccStore::append(MvccTransaction &tx, std::string_view prefix, std::vector<std::uint8_t> value) {
    if (!tx.active_ || tx.store_ != this || prefix.empty() || tx.appended_.size() >= 9'999'999'999U) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid MvccStore::append arguments");
    }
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
    {
        std::lock_guard<TurnMutex> lk(mu_);
        wal_ptr = wal_;
    }

    // Serialize WAL append + in-memory version apply in exact WAL LSN order via commit_order_mu_,
    // while keeping mu_ unlocked during WAL fsync so concurrent readers never block.
    std::unique_lock<std::mutex> commit_lk(commit_order_mu_, std::defer_lock);
    std::uint64_t wal_lsn = 0;
    if (wal_ptr != nullptr || !tx.appended_.empty()) commit_lk.lock();

    if (!tx.appended_.empty()) {
        const std::uint64_t next = committed_ts() + 1U; // Only a commit changes it, and this is the next one.
        std::uint64_t number = 0;
        for (auto &item : tx.appended_) tx.write_set_[appended_key(item.prefix, next, number++)] = {false, std::move(item.value)};
        tx.appended_.clear();
    }

    if (wal_ptr != nullptr) {
        Status wst = append_to_log(*wal_ptr, tx, &wal_lsn);
        if (!wst.ok()) {
            commit_lk.unlock();
            std::lock_guard<TurnMutex> lk(mu_);
            release_tx_locked(tx);
            if (wst.code == UGARIT_ERR_POISONED && wst.detail == StatusDetail::NONE) {
                wst.detail = StatusDetail::OUTCOME_UNKNOWN;
            }
            return wst;
        }
    }

    std::lock_guard<TurnMutex> lk(mu_);
    const std::uint64_t commit_ts = ++committed_ts_;
    if (wal_lsn > applied_wal_lsn_) {
        applied_wal_lsn_ = wal_lsn;
    }
    // A schema writer whose snapshot missed a guarded commit could otherwise
    // backfill an incomplete index or miss a row when dropping the table.
    for (const auto &key : tx.guarded_keys_) {
        index_[key].latest_guarded_write_ts = commit_ts;
    }
    for (auto &[k, pw] : tx.write_set_) {
        add_version_locked(k, commit_ts, pw.deleted ? nullptr : std::make_shared<const std::vector<std::uint8_t>>(std::move(pw.value)));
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

Status MvccStore::replay_wal_records(const std::vector<WalRecord> &records) {
    struct TxAcc {
        bool has_begin = false;
        bool has_commit = false;
        std::uint64_t commit_lsn = 0;
        std::vector<std::uint8_t> begin;
        std::vector<const WalRecord *> ops;
    };
    std::map<std::uint64_t, TxAcc> tx_map;
    std::vector<std::uint64_t> commit_order;

    std::uint64_t last_tx_id = 0;
    for (const auto &r : records) {
        last_tx_id = std::max(last_tx_id, r.tx_id);
        if (r.type == WalRecordType::BEGIN) {
            tx_map[r.tx_id].has_begin = true;
            tx_map[r.tx_id].begin = r.body;
        } else if (r.type == WalRecordType::PUT || r.type == WalRecordType::DELETE_KEY) {
            tx_map[r.tx_id].ops.push_back(&r);
        } else if (r.type == WalRecordType::COMMIT) {
            auto &acc = tx_map[r.tx_id];
            acc.commit_lsn = std::max<std::uint64_t>(acc.commit_lsn, r.lsn);
            if (!acc.has_commit) {
                acc.has_commit = true;
                commit_order.push_back(r.tx_id);
            }
        }
    }

    std::lock_guard<TurnMutex> lk(mu_);
    if (!active_snapshots_.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "WAL replay requires no active transactions");
    }
    // Also after transactions that never finished
    next_tx_id_ = std::max<std::uint64_t>(next_tx_id_, last_tx_id + std::uint64_t{1});
    LogKey log_key;
    for (std::uint64_t tid : commit_order) {
        const auto &acc = tx_map[tid];
        if (!acc.has_begin && acc.ops.empty()) continue;
        const std::uint64_t cts = ++committed_ts_;
        applied_wal_lsn_ = std::max<std::uint64_t>(applied_wal_lsn_, acc.commit_lsn);

        const bool sealed = !acc.begin.empty();
        if (sealed) {
            if (acc.begin.size() != 20U || !log_key_) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt MVCC WAL BEGIN record");
            }
            const std::uint32_t id = read_le32(acc.begin.data());
            if (id != log_key.id || !std::equal(log_key.salt.begin(), log_key.salt.end(), acc.begin.begin() + 4)) {
                log_key.id = id;
                std::copy(acc.begin.begin() + 4, acc.begin.end(), log_key.salt.begin());
                const Status st = derive_log_key(&log_key);
                if (!st.ok()) return st;
            }
        }
        std::uint32_t number = 0;
        for (const WalRecord *op : acc.ops) {
            std::vector<std::uint8_t> opened;
            if (sealed) {
                opened = op->body;
                const Status st = seal_log_body(log_key.key, op->type, tid, number, false, &opened);
                if (!st.ok()) return st;
            }
            ++number;
            const auto &body = sealed ? opened : op->body;
            std::string key;
            PageValue value;
            if (op->type == WalRecordType::PUT) {
                std::vector<std::uint8_t> val;
                if (!decode_wal_put(body, &key, &val)) {
                    return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                         "Corrupt MVCC WAL PUT record");
                }
                value = std::make_shared<const std::vector<std::uint8_t>>(std::move(val));
            } else if (!decode_wal_del(body, &key)) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                     "Corrupt MVCC WAL DELETE record");
            }
            add_version_locked(key, cts, std::move(value));
        }
    }
    ugarit_crypto_cleanse(log_key.key.data(), log_key.key.size());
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
    }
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
        active_snapshots_.insert(next.snapshot_ts); // Keeps the versions that are written now
    }
    std::vector<PageStore::Change> part;
    std::size_t at = 0;
    std::string last;
    bool started = false;
    bool done = false;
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
                if (visible != nullptr && visible->commit_ts > base->ts) part.push_back({it->first, visible->value});
            }
            done = it == index_.end();
            if (seen != nullptr) last = *seen;
            started = true;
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
    const std::lock_guard<std::mutex> order(commit_order_mu_);
    WalEngine *wal = nullptr;
    {
        const std::lock_guard<TurnMutex> lk(mu_);
        wal = wal_;
    }
    if (wal == nullptr) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The store has no log");
    std::uint64_t lsn = 0;
    const Status st = wal->append_batch({{WalRecordType::CHECKPOINT_MARKER, 0U, 0U, {}}}, &lsn);
    if (!st.ok()) return st;
    const std::lock_guard<TurnMutex> lk(mu_);
    applied_wal_lsn_ = std::max(applied_wal_lsn_, lsn);
    return st;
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

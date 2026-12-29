#include "ugarit/framework/prepared.hpp"
#include "ugarit/framework/bytes.hpp"
#include "ugarit/framework/text.hpp"

#include <algorithm>
#include <chrono>
#include <limits>
#include <set>

namespace ugarit::framework::prepared {
namespace {

using Bytes = std::vector<std::uint8_t>;

constexpr std::uint8_t format = 1U;
enum class Kind : std::uint8_t { Put = 1, Delete = 2, Append = 3, Lock = 4 }; // A lock has its mode behind it.

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, StatusDetail::NONE, std::move(message)); }
Status damaged() { return error(UGARIT_ERR_CORRUPTION, "A prepared transaction is damaged"); }
std::string key_of(std::string_view from, std::string_view name) { return std::string(from) + text::to_hex(name); }

template <typename Work>
Status in_transaction(MvccStore &store, const Work &work) {
    MvccTransaction tx;
    auto status = store.begin(&tx);
    if (status.ok()) status = work(tx);
    if (status.ok()) status = store.commit(tx);
    if (tx.is_active()) store.abort(tx);
    return status;
}

Status remove_all(MvccStore &store, MvccTransaction &tx, std::string_view name) {
    Status status;
    for (const auto &prefix : {key_of(changes_root, name) + "/", key_of(done_root, name) + "/"}) {
        std::vector<MvccRow> rows;
        std::string after;
        do {
            rows.clear();
            if (status.ok()) status = store.scan_prefix_page(tx, prefix, after, 1024U, &rows);
            for (const auto &row : rows) {
                if (status.ok()) status = store.del(tx, row.key);
            }
            if (!rows.empty()) after = rows.back().key;
        } while (status.ok() && !rows.empty());
    }
    return status.ok() ? store.del(tx, key_of(root, name)) : status;
}

Status is_done(const MvccStore &store, const MvccTransaction &tx, std::string_view name, bool &out) {
    std::vector<MvccRow> rows;
    const auto status = store.scan_prefix_page(tx, key_of(done_root, name) + "/", {}, 1U, &rows);
    out = !rows.empty();
    return status;
}

} // namespace

Status save(MvccStore &store, const MvccTransaction &tx, const Entry &entry, const std::vector<Appended> &appended) {
    std::map<std::string, std::set<LockMode>> locks;
    for (auto &lock : store.locks(std::numeric_limits<std::size_t>::max())) {
        if (lock.tx_id == tx.tx_id() && lock.granted) locks[std::move(lock.key)].insert(lock.mode);
    }
    return in_transaction(store, [&](MvccTransaction &record) {
        bool found = false, done = false;
        Bytes ignored;
        const auto key = key_of(root, entry.name);
        auto status = store.get(record, key, &found, &ignored);
        if (status.ok() && found) status = is_done(store, record, entry.name, done);
        if (!status.ok()) return status;
        if (found && !done) return error(UGARIT_ERR_ALREADY_EXISTS, "There is a prepared transaction with this name already");
        if (found) status = remove_all(store, record, entry.name);
        std::uint64_t number = 0;
        const auto add = [&](Kind kind, std::uint8_t mode, std::string_view about, const Bytes &value) {
            Bytes out{format, static_cast<std::uint8_t>(kind), mode};
            bytes::write_str(out, std::string(about));
            out.insert(out.end(), value.begin(), value.end());
            auto digits = std::to_string(number++);
            digits.insert(0U, 12U - digits.size(), '0');
            return store.put(record, key_of(changes_root, entry.name) + "/" + digits, out);
        };
        for (const auto &[name, modes] : locks) {
            if (!status.ok()) return status;
            for (const auto mode : modes) {
                if (status.ok() && mode != LockMode::EXCLUSIVE) status = add(Kind::Lock, static_cast<std::uint8_t>(mode), name, {});
            }
            if (!status.ok() || !modes.contains(LockMode::EXCLUSIVE)) continue;
            // Nobody else can have changed this key, so another value is one of this transaction.
            bool now = false, before = false;
            Bytes value, old;
            status = store.get(tx, name, &now, &value);
            if (status.ok()) status = store.get(record, name, &before, &old);
            if (!status.ok()) return status;
            if (now == before && value == old) status = add(Kind::Lock, static_cast<std::uint8_t>(LockMode::EXCLUSIVE), name, {});
            else status = now ? add(Kind::Put, 0U, name, value) : add(Kind::Delete, 0U, name, {});
        }
        for (const auto &one : appended) {
            if (status.ok()) status = add(Kind::Append, 0U, one.prefix, one.value);
        }
        Bytes head{format};
        bytes::write_str(head, entry.name);
        bytes::write_str(head, entry.owner);
        bytes::write_u64(head, static_cast<std::uint64_t>(entry.micros));
        bytes::write_u64(head, number);
        return status.ok() ? store.put(record, key, head) : status;
    });
}

Status list(const MvccStore &store, const MvccTransaction &tx, std::vector<Entry> &out) {
    out.clear();
    std::vector<MvccRow> rows;
    auto status = store.scan_prefix(tx, root, &rows);
    for (const auto &row : rows) {
        Entry entry;
        std::size_t at = 1;
        std::uint64_t micros = 0;
        if (!status.ok()) return status;
        if (row.value.empty() || row.value[0] != format || !bytes::read_str(row.value, at, entry.name) || !bytes::read_str(row.value, at, entry.owner) || !bytes::read_u64(row.value, at, micros) ||
            !bytes::read_u64(row.value, at, entry.changes) || at != row.value.size()) {
            return damaged();
        }
        entry.micros = static_cast<std::int64_t>(micros);
        bool done = false;
        status = is_done(store, tx, entry.name, done);
        if (!done) out.push_back(std::move(entry));
    }
    return status;
}

Status restore(MvccStore &store, const Entry &entry, MvccTransaction &out) {
    auto status = store.begin(&out);
    out.set_owner(entry.owner);
    const auto prefix = key_of(changes_root, entry.name) + "/";
    std::uint64_t count = 0;
    // The locks come last, because a key can be one that the transaction itself has added.
    for (const bool locks : {false, true}) {
        std::vector<MvccRow> rows;
        std::string after;
        do {
            rows.clear();
            if (status.ok()) status = store.scan_prefix_page(out, prefix, after, 256U, &rows);
            for (const auto &row : rows) {
                if (!status.ok()) return status;
                std::size_t at = 3;
                std::string key;
                if (row.value.size() < 3U || row.value[0] != format || !bytes::read_str(row.value, at, key)) return damaged();
                const auto kind = static_cast<Kind>(row.value[1]);
                if ((kind == Kind::Lock) != locks) continue;
                ++count;
                Bytes value(row.value.begin() + static_cast<std::ptrdiff_t>(at), row.value.end());
                if (kind == Kind::Put) status = store.put(out, key, value);
                else if (kind == Kind::Delete) status = store.del(out, key);
                else if (kind == Kind::Append) status = store.append(out, key, std::move(value));
                else if (kind != Kind::Lock || row.value[2] > static_cast<std::uint8_t>(LockMode::EXCLUSIVE)) return damaged();
                else if (static_cast<LockMode>(row.value[2]) != LockMode::GUARD) status = store.lock_key(out, key, static_cast<LockMode>(row.value[2]));
                else if (status = store.guard_key(out, key); status.code == UGARIT_ERR_NOT_FOUND) status = Status::Ok();
            }
            if (!rows.empty()) after = rows.back().key;
        } while (status.ok() && !rows.empty());
    }
    return status.ok() && count != entry.changes ? damaged() : status;
}

Status commit(MvccStore &store, std::string_view name, MvccTransaction &tx) {
    const auto status = store.append(tx, key_of(done_root, name) + "/", {format});
    return status.ok() ? store.commit(tx) : status;
}

Status remove(MvccStore &store, std::string_view name) {
    return in_transaction(store, [&](MvccTransaction &tx) { return remove_all(store, tx, name); });
}

Status Transactions::load(MvccStore &store, std::uint64_t term) {
    if (term == term_) return Status::Ok();
    const std::lock_guard lock(mu_);
    if (term == term_) return Status::Ok();
    for (auto &[_, tx] : held_) {
        if (tx.is_active()) store.abort(tx);
    }
    held_.clear();
    if (term == 0U) {
        term_ = 0U;
        return Status::Ok();
    }
    MvccTransaction now;
    std::vector<Entry> entries;
    std::vector<MvccRow> rows;
    auto status = store.begin(&now);
    if (status.ok()) status = list(store, now, entries);
    if (status.ok()) status = store.scan_prefix(now, root, &rows);
    if (now.is_active()) store.abort(now);
    for (const auto &entry : entries) {
        if (status.ok()) status = restore(store, entry, held_[entry.name]);
        if (!status.ok()) return Status::Error(status.code, status.detail, "The prepared transaction " + entry.name + " cannot go on: " + status.message);
    }
    // A crash can come between a commit and the end of its record.
    for (const auto &row : rows) {
        std::string name;
        std::size_t at = 1;
        if (status.ok() && bytes::read_str(row.value, at, name) && !held_.contains(name)) (void)remove(store, name);
    }
    if (status.ok()) term_ = term;
    return status;
}

Status Transactions::prepare(MvccStore &store, MvccTransaction &tx, const std::string &name, const std::string &owner, const std::vector<Appended> &appended) {
    if (name.empty() || name.size() > max_name) return error(UGARIT_ERR_INVALID_ARG, "The name of a prepared transaction has 1 to 200 bytes");
    if (!tx.is_active()) return error(UGARIT_ERR_INVALID_ARG, "No active transaction");
    const std::lock_guard lock(mu_);
    if (held_.size() >= max_transactions) return error(UGARIT_ERR_LIMIT_EXCEEDED, "There are 1000 prepared transactions already");
    const auto now = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    const auto status = save(store, tx, {name, owner, now, 0U}, appended);
    if (status.ok()) held_[name] = std::move(tx);
    return status;
}

Status Transactions::finish(MvccStore &store, const std::string &name, const std::string &user, bool any_owner, bool commits) {
    MvccTransaction now;
    std::vector<Entry> entries;
    auto status = store.begin(&now);
    if (status.ok()) status = list(store, now, entries);
    if (now.is_active()) store.abort(now);
    if (!status.ok()) return status;
    const auto entry = std::ranges::find(entries, name, &Entry::name);
    if (entry == entries.end()) return error(UGARIT_ERR_NOT_FOUND, "Prepared transaction not found: " + name);
    if (!any_owner && entry->owner != user) return error(UGARIT_ERR_PERMISSION_DENIED, "This transaction was prepared by another user");
    MvccTransaction tx;
    {
        const std::lock_guard lock(mu_);
        const auto known = held_.find(name);
        if (known == held_.end()) return error(UGARIT_ERR_WRITE_BUSY, "Another session ends this prepared transaction now");
        tx = std::move(known->second);
        held_.erase(known);
    }
    // Rolled back is what has no record any more, so the record goes first.
    status = commits ? prepared::commit(store, name, tx) : prepared::remove(store, name);
    if (tx.is_active()) store.abort(tx);
    if (!status.ok()) {
        term_ = 0U; // The record says what is true.
        return status;
    }
    if (commits) (void)prepared::remove(store, name);
    return status;
}

bool Transactions::release(MvccStore &store, std::size_t of_the_caller) {
    const std::lock_guard lock(mu_);
    if (store.active_snapshot_count() > of_the_caller + held_.size()) return false;
    for (auto &[_, tx] : held_) store.abort(tx);
    held_.clear();
    term_ = 0U;
    return true;
}

void Transactions::clear() noexcept {
    const std::lock_guard lock(mu_);
    held_.clear();
    term_ = 0U;
}

} // namespace ugarit::framework::prepared

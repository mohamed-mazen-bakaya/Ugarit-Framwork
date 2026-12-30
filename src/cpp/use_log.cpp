#include "ugarit/framework/use_log.hpp"

#include "ugarit/framework/bytes.hpp"
#include "ugarit/framework/times.hpp"

#include <algorithm>
#include <utility>

namespace ugarit::framework {
namespace {

bytes::Bytes encode(const Use &use) {
    bytes::Bytes out;
    for (const auto number : {use.since, use.read, use.written}) bytes::write_u64(out, static_cast<std::uint64_t>(number));
    return out;
}

bool decode(const bytes::Bytes &data, Use &out) {
    std::size_t pos = 0;
    for (auto *number : {&out.since, &out.read, &out.written}) {
        std::uint64_t value = 0;
        if (!bytes::read_u64(data, pos, value)) return false;
        *number = static_cast<std::int64_t>(value);
    }
    return pos == data.size();
}

Status read_all(const MvccStore &store, const MvccTransaction &tx, std::string_view root, std::map<std::string, Use> &out) {
    std::vector<MvccRow> rows;
    const auto status = store.scan_prefix(tx, root, &rows);
    if (!status.ok()) return status;
    for (const auto &row : rows) {
        if (!decode(row.value, out[row.key.substr(root.size())])) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "The last use of an object is damaged");
    }
    return Status::Ok();
}

} // namespace

void UseLog::note(std::string_view name, Kind kind) { note(name, kind, times::now().micros); }

void UseLog::note(std::string_view name, Kind kind, std::int64_t micros) {
    const auto place = static_cast<std::size_t>(kind);
    const auto set = [&](Entry &entry) {
        auto &seen = entry.seen[place];
        auto before = seen.load(std::memory_order_relaxed);
        while (micros - before >= step) {
            if (!seen.compare_exchange_weak(before, micros, std::memory_order_relaxed)) continue;
            waiting_ = true;
            return;
        }
    };
    {
        const std::shared_lock lock(mu_);
        if (const auto it = entries_.find(name); it != entries_.end()) return set(*it->second);
    }
    const std::lock_guard lock(mu_);
    auto &entry = entries_[std::string(name)];
    if (!entry) entry = std::make_unique<Entry>();
    set(*entry);
}

std::vector<UseLog::Note> UseLog::take() {
    const std::lock_guard lock(mu_);
    waiting_ = false;
    taken_.clear();
    for (const auto &[name, entry] : entries_) {
        for (std::size_t kind = 0; kind < entry->seen.size(); ++kind) {
            if (entry->seen[kind] <= entry->given[kind]) continue;
            entry->given[kind] = entry->seen[kind];
            taken_.push_back({name, static_cast<Kind>(kind), entry->given[kind]});
        }
    }
    return taken_;
}

void UseLog::give_back() {
    const std::lock_guard lock(mu_);
    for (const auto &note : taken_) {
        if (const auto it = entries_.find(note.name); it != entries_.end()) it->second->given[static_cast<std::size_t>(note.kind)] = 0;
    }
    if (!taken_.empty()) waiting_ = true;
    taken_.clear();
}

Status UseLog::load(const MvccStore &store, const MvccTransaction &tx, std::string_view root, std::map<std::string, Use> &out) const {
    out.clear();
    const auto status = read_all(store, tx, root, out);
    if (!status.ok()) return status;
    const std::shared_lock lock(mu_);
    for (const auto &[name, entry] : entries_) {
        auto &use = out[name];
        use.read = std::max(use.read, entry->seen[0].load());
        use.written = std::max(use.written, entry->seen[1].load());
    }
    return Status::Ok();
}

Status UseLog::save(MvccStore &store, std::string_view root, const std::set<std::string> &names, std::int64_t now) {
    // An object that is new after this is found the next time.
    const auto notes = take();
    std::map<std::string, Use> kept;
    MvccTransaction tx;
    auto status = store.begin(&tx);
    if (status.ok()) status = read_all(store, tx, root, kept);
    std::set<std::string> changed;
    const auto key = [&](const std::string &name) { return std::string(root) + name; };
    for (auto it = kept.begin(); it != kept.end() && status.ok();) {
        if (names.contains(it->first)) {
            ++it;
            continue;
        }
        status = store.del(tx, key(it->first));
        it = kept.erase(it);
    }
    for (const auto &name : names) {
        if (auto &use = kept[name]; use.since == 0) {
            use.since = now;
            changed.insert(name);
        }
    }
    for (const auto &note : notes) {
        const auto it = kept.find(note.name);
        if (it == kept.end()) continue;
        auto &place = note.kind == Kind::Read ? it->second.read : it->second.written;
        if (note.micros - place < step) continue;
        place = note.micros;
        changed.insert(note.name);
    }
    for (const auto &name : changed) {
        if (status.ok()) status = store.put(tx, key(name), encode(kept[name]));
    }
    if (status.ok() && tx.has_writes()) status = store.commit(tx);
    if (tx.is_active()) store.abort(tx);
    if (!status.ok()) {
        give_back();
        return status;
    }
    const std::lock_guard lock(mu_);
    std::erase_if(entries_, [&](const auto &entry) { return !names.contains(entry.first); });
    return status;
}

} // namespace ugarit::framework

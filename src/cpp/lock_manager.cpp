#include "ugarit/framework/lock_manager.hpp"

#include <algorithm>
#include <unordered_set>

namespace ugarit::framework {

namespace {

constexpr std::uint8_t bit(LockMode mode) noexcept {
    return static_cast<std::uint8_t>(1U << static_cast<unsigned>(mode));
}

} // namespace

bool LockManager::conflicts(LockMode a, LockMode b) noexcept {
    return a == LockMode::EXCLUSIVE || b == LockMode::EXCLUSIVE || a != b;
}

bool LockManager::conflicts(const Holder &holder, LockMode mode) noexcept {
    for (const auto held : {LockMode::GUARD, LockMode::SHARE, LockMode::EXCLUSIVE}) {
        if ((holder.modes & bit(held)) != 0U && conflicts(held, mode)) return true;
    }
    return false;
}

std::vector<std::uint64_t> LockManager::blockers(const Entry &entry, std::uint64_t tx_id, LockMode mode) const {
    std::vector<std::uint64_t> out;
    bool holds = false;
    for (const auto &holder : entry.holders) {
        if (holder.tx_id == tx_id) holds = true;
        else if (conflicts(holder, mode)) out.push_back(holder.tx_id);
    }
    // Who already has the key does not queue, because the queue waits for it.
    if (holds) return out;
    for (const auto *waiter : entry.waiters) {
        if (waiter->tx_id == tx_id) break;
        if (conflicts(waiter->mode, mode)) out.push_back(waiter->tx_id);
    }
    return out;
}

bool LockManager::deadlock(std::uint64_t tx_id) const {
    std::unordered_set<std::uint64_t> seen;
    std::vector<std::uint64_t> open{tx_id};
    while (!open.empty()) {
        const auto waiter = waiting_.find(open.back());
        open.pop_back();
        if (waiter == waiting_.end()) continue;
        const auto entry = entries_.find(*waiter->second->key);
        for (const auto next : blockers(entry->second, waiter->first, waiter->second->mode)) {
            if (next == tx_id) return true;
            if (seen.insert(next).second) open.push_back(next);
        }
    }
    return false;
}

void LockManager::grant(Entries::value_type &entry, std::uint64_t tx_id, LockMode mode, std::string_view owner) {
    auto &holders = entry.second.holders;
    auto holder = std::find_if(holders.begin(), holders.end(), [&](const Holder &h) { return h.tx_id == tx_id; });
    if (holder == holders.end()) holder = holders.insert(holder, Holder{tx_id, 0U});
    if ((holder->modes & bit(mode)) != 0U) return;
    holder->modes = static_cast<std::uint8_t>(holder->modes | bit(mode));
    auto &transaction = transactions_[tx_id];
    if (transaction.locks.empty()) transaction.owner = owner;
    transaction.locks.emplace_back(&entry.first, mode);
}

void LockManager::grant_waiters(Entries::value_type &entry) {
    auto &waiters = entry.second.waiters;
    while (!waiters.empty()) {
        auto *waiter = waiters.front();
        if (!blockers(entry.second, waiter->tx_id, waiter->mode).empty()) return;
        waiters.erase(waiters.begin());
        waiting_.erase(waiter->tx_id);
        grant(entry, waiter->tx_id, waiter->mode, waiter->owner);
        waiter->granted = true;
        waiter->ready.notify_one();
    }
}

bool LockManager::try_lock(std::uint64_t tx_id, std::string_view key, LockMode mode, std::string_view owner) {
    const std::lock_guard lk(mu_);
    auto entry = entries_.find(key);
    if (entry == entries_.end()) entry = entries_.try_emplace(std::string(key)).first;
    else if (!blockers(entry->second, tx_id, mode).empty()) return false;
    grant(*entry, tx_id, mode, owner);
    return true;
}

Status LockManager::lock(std::uint64_t tx_id, std::string_view key, LockMode mode, std::string_view owner,
                         Clock::time_point deadline, const std::function<Status()> &stop) {
    constexpr std::chrono::milliseconds slice{20};
    std::unique_lock lk(mu_);
    auto *entry = &*entries_.try_emplace(std::string(key)).first; // Stays while it has a waiter
    if (blockers(entry->second, tx_id, mode).empty()) {
        grant(*entry, tx_id, mode, owner);
        return Status::Ok();
    }
    Waiter waiter;
    waiter.tx_id = tx_id;
    waiter.mode = mode;
    waiter.owner = owner;
    waiter.key = &entry->first;
    waiter.since = Clock::now();
    auto &queue = entry->second.waiters;
    const bool holds = std::any_of(entry->second.holders.begin(), entry->second.holders.end(),
                                   [&](const Holder &holder) { return holder.tx_id == tx_id; });
    if (holds) queue.insert(queue.begin(), &waiter);
    else queue.push_back(&waiter);
    waiting_[tx_id] = &waiter;

    Status status = Status::Ok();
    if (deadlock(tx_id)) {
        status = Status::Error(UGARIT_ERR_WRITE_BUSY, StatusDetail::DEADLOCK,
                               "Deadlock: the transaction that holds the lock waits for this one");
    }
    while (status.ok() && !waiter.granted) {
        if (closed_) {
            status = Status::Error(UGARIT_ERR_WRITE_BUSY, StatusDetail::NONE, "The database was closed");
        } else if (Clock::now() >= deadline) {
            status = Status::Error(UGARIT_ERR_WRITE_BUSY, StatusDetail::LOCK_TIMEOUT, "The lock was not free in time");
        } else if (stop) {
            waiter.ready.wait_until(lk, std::min(deadline, Clock::now() + slice));
            if (waiter.granted) break;
            lk.unlock();
            status = stop();
            lk.lock();
        } else if (deadline == Clock::time_point::max()) {
            waiter.ready.wait(lk);
        } else {
            waiter.ready.wait_until(lk, deadline);
        }
    }
    if (waiter.granted) return Status::Ok(); // Also when the time ended in the same moment
    queue.erase(std::find(queue.begin(), queue.end(), &waiter));
    waiting_.erase(tx_id);
    grant_waiters(*entry); // Those behind this one may go on
    if (entry->second.holders.empty() && queue.empty()) entries_.erase(entries_.find(entry->first));
    return status;
}

std::size_t LockManager::held(std::uint64_t tx_id) const {
    const std::lock_guard lk(mu_);
    const auto transaction = transactions_.find(tx_id);
    return transaction == transactions_.end() ? 0U : transaction->second.locks.size();
}

void LockManager::unlock(std::uint64_t tx_id, std::size_t keep) {
    const std::lock_guard lk(mu_);
    const auto transaction = transactions_.find(tx_id);
    if (transaction == transactions_.end()) return;
    auto &locks = transaction->second.locks;
    while (locks.size() > keep) {
        const auto [key, mode] = locks.back();
        locks.pop_back();
        const auto entry = entries_.find(*key);
        auto &holders = entry->second.holders;
        const auto holder = std::find_if(holders.begin(), holders.end(), [&](const Holder &h) { return h.tx_id == tx_id; });
        holder->modes = static_cast<std::uint8_t>(holder->modes & ~bit(mode));
        if (holder->modes == 0U) {
            *holder = holders.back();
            holders.pop_back();
        }
        grant_waiters(*entry);
        if (holders.empty() && entry->second.waiters.empty()) entries_.erase(entry);
    }
    if (locks.empty()) transactions_.erase(tx_id);
}

std::vector<LockInfo> LockManager::list(std::size_t limit) const {
    const std::lock_guard lk(mu_);
    const auto now = Clock::now();
    std::vector<LockInfo> out;
    for (const auto &[tx_id, waiter] : waiting_) {
        if (out.size() >= limit) return out;
        out.push_back({*waiter->key, waiter->mode, tx_id, waiter->owner, false,
                       std::chrono::duration_cast<std::chrono::milliseconds>(now - waiter->since)});
    }
    for (const auto &[tx_id, transaction] : transactions_) {
        for (const auto &[key, mode] : transaction.locks) {
            if (out.size() >= limit) return out;
            out.push_back({*key, mode, tx_id, transaction.owner, true, std::chrono::milliseconds{0}});
        }
    }
    return out;
}

void LockManager::close() {
    const std::lock_guard lk(mu_);
    closed_ = true;
    for (const auto &[tx_id, waiter] : waiting_) waiter->ready.notify_one();
}

} // namespace ugarit::framework

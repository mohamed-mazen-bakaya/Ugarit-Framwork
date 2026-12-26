#pragma once

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "ugarit/framework/status.hpp"

namespace ugarit::framework {

enum class LockMode : std::uint8_t {
    GUARD,     // The key stays as it is. Many transactions can hold it.
    SHARE,     // Nobody holds GUARD or EXCLUSIVE, but others can hold SHARE.
    EXCLUSIVE, // For the one transaction that writes the key
};

struct LockInfo {
    std::string key;
    LockMode mode = LockMode::GUARD;
    std::uint64_t tx_id = 0;
    std::string owner;
    bool granted = false;
    std::chrono::milliseconds waiting{0};
};

// Locks on keys, held until a transaction ends. try_lock never waits. A caller
// that wants to wait does it with no other lock or mutex of the engine held.
class LockManager {
public:
    using Clock = std::chrono::steady_clock;

    [[nodiscard]] bool try_lock(std::uint64_t tx_id, std::string_view key, LockMode mode, std::string_view owner);

    // Waits until the transaction holds the lock. Waiting transactions get it in
    // the order in which they came. WRITE_BUSY with the detail DEADLOCK says that
    // the holders wait for this transaction, and LOCK_TIMEOUT that the time is over.
    // stop is asked every few milliseconds and ends the wait too.
    [[nodiscard]] Status lock(std::uint64_t tx_id, std::string_view key, LockMode mode, std::string_view owner,
                              Clock::time_point deadline, const std::function<Status()> &stop = {});

    // The locks of a transaction in the order in which it got them.
    [[nodiscard]] std::size_t held(std::uint64_t tx_id) const;
    // Gives back all but the first keep locks.
    void unlock(std::uint64_t tx_id, std::size_t keep = 0);

    // Up to limit locks, first the ones that a transaction waits for.
    [[nodiscard]] std::vector<LockInfo> list(std::size_t limit) const;

    // Ends all waits, and lets nobody wait again.
    void close();

private:
    struct Holder {
        std::uint64_t tx_id = 0;
        std::uint8_t modes = 0; // One bit for each LockMode
    };
    struct Waiter {
        std::uint64_t tx_id = 0;
        LockMode mode = LockMode::GUARD;
        std::string owner;
        const std::string *key = nullptr;
        Clock::time_point since{};
        bool granted = false;
        std::condition_variable ready;
    };
    struct Entry {
        std::vector<Holder> holders;
        std::vector<Waiter *> waiters; // Empty for most keys, so it takes no memory of its own
    };
    struct Hash {
        using is_transparent = void;
        std::size_t operator()(std::string_view key) const noexcept { return std::hash<std::string_view>{}(key); }
    };
    struct Transaction {
        std::string owner;
        std::vector<std::pair<const std::string *, LockMode>> locks;
    };
    using Entries = std::unordered_map<std::string, Entry, Hash, std::equal_to<>>;

    static bool conflicts(const Holder &holder, LockMode mode) noexcept;
    static bool conflicts(LockMode a, LockMode b) noexcept;
    // The transactions that come before this request.
    [[nodiscard]] std::vector<std::uint64_t> blockers(const Entry &entry, std::uint64_t tx_id, LockMode mode) const;
    [[nodiscard]] bool deadlock(std::uint64_t tx_id) const;
    void grant(Entries::value_type &entry, std::uint64_t tx_id, LockMode mode, std::string_view owner);
    void grant_waiters(Entries::value_type &entry);

    mutable std::mutex mu_;
    bool closed_ = false;
    Entries entries_;
    std::unordered_map<std::uint64_t, Transaction> transactions_;
    std::unordered_map<std::uint64_t, Waiter *> waiting_;
};

} // namespace ugarit::framework

#ifndef UGARIT_FRAMEWORK_STATEMENT_LIMITS_HPP
#define UGARIT_FRAMEWORK_STATEMENT_LIMITS_HPP

// The time and the memory that a statement may use, and whether its client wants it
// to stop. They belong to the thread that works on it.

#include "ugarit/framework/status.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <utility>

namespace ugarit::framework {

// Asks whether the client of this thread wants its statement to stop. Set by the
// server while it runs a statement.
struct CancelRequest {
    virtual ~CancelRequest() = default;
    [[nodiscard]] virtual bool cancelled() = 0;
};

inline thread_local CancelRequest *cancel_request = nullptr;

class CancelRequestScope {
public:
    explicit CancelRequestScope(CancelRequest &request) { cancel_request = &request; }
    ~CancelRequestScope() { cancel_request = nullptr; }
    CancelRequestScope(const CancelRequestScope &) = delete;
    CancelRequestScope &operator=(const CancelRequestScope &) = delete;
};

class SpillSpace;
class Scheduler;

// The memory that all statements of a database may use together
class MemoryBudget {
public:
    explicit MemoryBudget(std::size_t total) : total_(total) {}

    [[nodiscard]] std::size_t total() const { return total_; }
    [[nodiscard]] std::size_t used() const { return used_; }
    [[nodiscard]] bool take(std::size_t bytes) {
        if (used_.fetch_add(bytes) + bytes <= total_) return true;
        used_ -= bytes;
        return false;
    }
    void give_back(std::size_t bytes) { used_ -= bytes; }

private:
    std::size_t total_;
    std::atomic<std::size_t> used_ = 0;
};

// The memory of a statement while several threads work on it
struct SharedMemory {
    std::atomic<std::size_t> memory = 0U, reserved = 0U;
    std::mutex mu; // For changes of reserved
};

// Time and memory that the statement of this thread may still use. Work without
// a statement, such as maintenance, has no limits.
struct StatementLimits {
    using Clock = std::chrono::steady_clock;

    Clock::time_point deadline = Clock::time_point::max();
    std::size_t max_memory = 0U; // 0 = unlimited
    std::size_t memory = 0U;     // Estimated size of the rows and texts it holds
    std::uint32_t checks = 0U;
    MemoryBudget *budget = nullptr;
    std::size_t reserved = 0U;   // Of the budget
    SpillSpace *spill = nullptr; // Null: everything must fit in memory
    SharedMemory *shared = nullptr; // Counts instead of memory and reserved
    Scheduler *scheduler = nullptr;
    std::size_t workers = 1U;       // Threads that a query may use
    std::size_t parallel_rows = 0U; // Fewer rows are read by one thread.

    [[nodiscard]] bool out_of_time() const {
        return deadline != Clock::time_point::max() && Clock::now() >= deadline;
    }

    [[nodiscard]] static bool cancelled() { return cancel_request && cancel_request->cancelled(); }
    [[nodiscard]] bool must_stop() const { return out_of_time() || cancelled(); }

    // Reads the clock on every 256th call only.
    [[nodiscard]] Status check() {
        return (++checks & 255U) == 0U ? check_now() : Status::Ok();
    }

    [[nodiscard]] Status check_now() const {
        if (cancelled()) {
            return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::CANCELLED, "Statement cancelled");
        }
        if (!out_of_time()) return Status::Ok();
        return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE,
                                        "Statement stopped at its time limit");
    }

    [[nodiscard]] Status charge(std::size_t bytes) {
        std::size_t now = 0;
        bool enough = true;
        if (shared == nullptr) {
            now = memory += bytes;
            enough = reserve(now, reserved);
        } else {
            now = shared->memory.fetch_add(bytes) + bytes;
            if (budget != nullptr && now > shared->reserved) {
                const std::lock_guard lock(shared->mu);
                enough = reserve(now, shared->reserved);
            }
        }
        if (!enough) {
            return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE,
                                            "The statements that run now need more memory than their common limit of " +
                                                std::to_string(budget->total()) + " bytes. Try again later");
        }
        if (max_memory != 0U && now > max_memory) {
            return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE,
                                            "Statement needs more memory than its limit of " +
                                                std::to_string(max_memory) + " bytes");
        }
        return check();
    }

    void give_back(std::size_t bytes) {
        constexpr std::size_t spare = 4U * 1024U * 1024U;
        if (shared != nullptr) {
            const auto now = shared->memory.fetch_sub(bytes) - bytes;
            if (shared->reserved <= now + spare) return;
            const std::lock_guard lock(shared->mu);
            if (shared->reserved <= now + spare) return;
            const auto much = shared->reserved - now - spare / 2U;
            shared->reserved -= much;
            budget->give_back(much);
            return;
        }
        memory -= std::min(memory, bytes);
        if (reserved > memory + spare) return_reserved(reserved - memory - spare / 2U);
    }
    void return_reserved(std::size_t bytes) {
        reserved -= bytes;
        if (bytes != 0U) budget->give_back(bytes);
    }

    [[nodiscard]] std::size_t used() const { return shared == nullptr ? memory : shared->memory.load(); }
    void share(SharedMemory &with) {
        with.memory = memory;
        with.reserved = reserved;
        shared = &with;
    }
    void unshare() {
        memory = shared->memory;
        reserved = shared->reserved;
        shared = nullptr;
    }

    // What one part of a large join or sort may take
    [[nodiscard]] std::size_t room() const {
        std::size_t most = 256U * 1024U * 1024U;
        if (max_memory != 0U) most = std::min(most, max_memory / 2U);
        if (budget != nullptr) most = std::min(most, budget->total() / 4U);
        return std::max<std::size_t>(most, 64U * 1024U);
    }

    // Whether rows should go to disk before the statement takes that much more
    [[nodiscard]] bool tight(std::size_t bytes) const {
        if (spill == nullptr) return false;
        const auto wanted = used() + bytes;
        if (max_memory != 0U && wanted > max_memory / 2U) return true;
        if (budget == nullptr) return false;
        const auto quarter = budget->total() / 4U;
        return wanted > quarter || (wanted > quarter / 8U && budget->used() + bytes > 3U * quarter);
    }

private:
    template <typename Count>
    [[nodiscard]] bool reserve(std::size_t now, Count &held) const {
        constexpr std::size_t step = 1024U * 1024U;
        if (budget == nullptr || now <= held) return true;
        const auto more = (now - held + step - 1U) / step * step;
        if (!budget->take(more)) return false;
        held += more;
        return true;
    }
};

inline thread_local StatementLimits statement_limits;

// Memory that is given back with this object
class MemoryHold {
public:
    MemoryHold() = default;
    ~MemoryHold() { release(); }
    MemoryHold(const MemoryHold &) = delete;
    MemoryHold &operator=(const MemoryHold &) = delete;

    [[nodiscard]] Status add(std::size_t bytes) {
        bytes_ += bytes;
        return statement_limits.charge(bytes);
    }
    void give_back(std::size_t bytes) {
        bytes_ -= bytes;
        statement_limits.give_back(bytes);
    }
    void release() { give_back(bytes_); }
    void swap(MemoryHold &other) noexcept { std::swap(bytes_, other.bytes_); }
    void take(MemoryHold &other) noexcept { bytes_ += std::exchange(other.bytes_, 0U); }
    [[nodiscard]] std::size_t bytes() const { return bytes_; }

private:
    std::size_t bytes_ = 0U;
};

class StatementLimitsScope {
public:
    explicit StatementLimitsScope(StatementLimits next) : previous_(statement_limits) { statement_limits = next; }
    ~StatementLimitsScope() {
        statement_limits.return_reserved(statement_limits.reserved);
        statement_limits = previous_;
    }
    StatementLimitsScope(const StatementLimitsScope &) = delete;
    StatementLimitsScope &operator=(const StatementLimitsScope &) = delete;

private:
    StatementLimits previous_;
};

// For cleaning up after a statement that was stopped
class StatementLimitsPause {
public:
    StatementLimitsPause() : limits_(std::exchange(statement_limits, {})), request_(std::exchange(cancel_request, nullptr)) {}
    ~StatementLimitsPause() {
        statement_limits = limits_;
        cancel_request = request_;
    }
    StatementLimitsPause(const StatementLimitsPause &) = delete;
    StatementLimitsPause &operator=(const StatementLimitsPause &) = delete;

private:
    StatementLimits limits_;
    CancelRequest *request_;
};

// Gives back at its end the memory that was charged inside it.
class MemoryScope {
public:
    MemoryScope() : before_(statement_limits.used()) {}
    ~MemoryScope() {
        if (statement_limits.shared != nullptr) return; // Others count too.
        const auto after = before_ + kept_;
        if (statement_limits.memory > after) statement_limits.give_back(statement_limits.memory - after);
        else statement_limits.memory = after;
    }
    MemoryScope(const MemoryScope &) = delete;
    MemoryScope &operator=(const MemoryScope &) = delete;

    // What outlives the scope, such as a result.
    void keep(std::size_t bytes) { kept_ = bytes; }

private:
    std::size_t before_;
    std::size_t kept_ = 0U;
};

} // namespace ugarit::framework

#endif // UGARIT_FRAMEWORK_STATEMENT_LIMITS_HPP

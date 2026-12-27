#pragma once

#include <atomic>
#include <cstdint>
#include <mutex>

namespace ugarit::framework {

// A mutex that lets work go first which needs it seldom, such as a checkpoint. With an
// ordinary mutex, threads that lock it again and again can keep others waiting for seconds.
class TurnMutex {
public:
    void lock() {
        for (auto waiting = first_.load(std::memory_order_acquire); waiting != 0U; waiting = first_.load(std::memory_order_acquire)) {
            first_.wait(waiting, std::memory_order_acquire);
        }
        mu_.lock();
    }
    void lock_first() {
        first_.fetch_add(1U, std::memory_order_acq_rel);
        mu_.lock();
        if (first_.fetch_sub(1U, std::memory_order_acq_rel) == 1U) first_.notify_all();
    }
    void unlock() { mu_.unlock(); }

private:
    std::mutex mu_;
    std::atomic<std::uint32_t> first_{0};
};

// Holds the mutex, before all that wait with lock().
class FirstTurn {
public:
    explicit FirstTurn(TurnMutex &mu) : mu_(mu) { mu_.lock_first(); }
    ~FirstTurn() { mu_.unlock(); }

    FirstTurn(const FirstTurn &) = delete;
    FirstTurn &operator=(const FirstTurn &) = delete;

private:
    TurnMutex &mu_;
};

} // namespace ugarit::framework

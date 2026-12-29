#ifndef UGARIT_FRAMEWORK_RECURSION_GUARD_HPP
#define UGARIT_FRAMEWORK_RECURSION_GUARD_HPP

// Limits on recursion whose depth is chosen by input. Each limit
// turns what would be a stack overflow into an ordinary error.

#include <cstddef>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(__APPLE__)
#include <pthread.h>
#endif

namespace ugarit::framework {

// False when a thread with a small stack has used most of it. The program that
// embeds this library chooses the stack size, so counting levels is not enough.
inline bool stack_left() {
#if defined(_WIN32) || defined(__APPLE__)
    constexpr std::size_t reserve = 192U * 1024U;
    const char here = 0;
#if defined(_WIN32)
    ULONG_PTR low = 0;
    ULONG_PTR high = 0;
    GetCurrentThreadStackLimits(&low, &high);
    return reinterpret_cast<ULONG_PTR>(&here) - low > reserve;
#else
    const auto self = pthread_self();
    const auto *low = static_cast<const char *>(pthread_get_stackaddr_np(self)) - pthread_get_stacksize_np(self);
    return static_cast<std::size_t>(&here - low) > reserve;
#endif
#else
    return true;
#endif
}

class RecursionScope {
public:
    RecursionScope(std::size_t &depth, std::size_t limit) : depth_(depth), within_limit_(depth < limit && stack_left()) { ++depth_; }
    ~RecursionScope() { --depth_; }
    RecursionScope(const RecursionScope &) = delete;
    RecursionScope &operator=(const RecursionScope &) = delete;

    bool within_limit() const { return within_limit_; }

private:
    std::size_t &depth_;
    bool within_limit_;
};

} // namespace ugarit::framework

#endif // UGARIT_FRAMEWORK_RECURSION_GUARD_HPP

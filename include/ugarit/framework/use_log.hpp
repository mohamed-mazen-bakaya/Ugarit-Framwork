#pragma once

// When each object of a database was last read and changed, to find those that nobody uses any more.
//
// Every use is noted in memory, which costs little. What is kept with the data changes at most once an hour for
// each object, so that reading writes almost nothing. A crash can lose the notes of the last moments.

#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/status.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework {

// Microseconds since 1970, or 0
struct Use {
    std::int64_t since = 0; // Since when the object is watched. 0: it is not yet
    std::int64_t read = 0, written = 0;
    [[nodiscard]] std::int64_t last() const { return read > written ? read : written; }
};

class UseLog {
public:
    enum class Kind : std::uint8_t { Read, Write };
    static constexpr std::int64_t step = std::int64_t{3'600} * 1'000'000;

    struct Note {
        std::string name;
        Kind kind = Kind::Read;
        std::int64_t micros = 0;
    };

    // For many threads
    void note(std::string_view name, Kind kind);
    void note(std::string_view name, Kind kind, std::int64_t micros);

    // Whether there is something that is not kept yet
    [[nodiscard]] bool waiting() const noexcept { return waiting_; }
    // For another server that keeps them. When it did not get them, give_back
    [[nodiscard]] std::vector<Note> take();
    void give_back();

    // What is kept below this key, with what waits in memory
    [[nodiscard]] Status load(const MvccStore &store, const MvccTransaction &tx, std::string_view root, std::map<std::string, Use> &out) const;
    // Keeps the notes in a transaction of its own. names: all objects that there are. New ones are watched from now on, others are forgotten.
    [[nodiscard]] Status save(MvccStore &store, std::string_view root, const std::set<std::string> &names, std::int64_t now);

private:
    struct Entry {
        std::array<std::atomic<std::int64_t>, 2> seen{};
        std::array<std::int64_t, 2> given{}; // Up to here others know it
    };

    mutable std::shared_mutex mu_;
    std::map<std::string, std::unique_ptr<Entry>, std::less<>> entries_;
    std::atomic<bool> waiting_{false};
    std::vector<Note> taken_;
};

} // namespace ugarit::framework

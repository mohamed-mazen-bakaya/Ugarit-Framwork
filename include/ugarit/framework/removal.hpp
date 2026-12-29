#pragma once

// Removes large parts of the data that nothing uses any more in many small transactions. A marker
// says that they go, and where the removal has come to, so that it goes on after a crash.

#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/wal.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace ugarit::framework::removal {

inline constexpr std::uint8_t not_begun = 1U; // The value of a new marker

// The next step: deletes what one entry of the log has room for, and in the end the marker.
// ranges: the prefixes that go, always the same for one marker. keep_bare_key: a key that is equal
// to a prefix stays.
[[nodiscard]] Status stage(MvccTransaction &tx, MvccStore &store, const WalConfig &wal, const MvccRow &marker,
                           const std::vector<std::string> &ranges, bool keep_bare_key);

} // namespace ugarit::framework::removal

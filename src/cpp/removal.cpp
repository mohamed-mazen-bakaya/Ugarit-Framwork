#include "ugarit/framework/removal.hpp"

namespace ugarit::framework::removal {
namespace {

using Bytes = std::vector<std::uint8_t>;

constexpr std::size_t cleanup_page_rows = 1024U;
// WalEngine::append_batch includes the batch header and BEGIN/COMMIT framing.
// MVCC stores a length-prefixed key and, for PUT, a length-prefixed value.
constexpr std::size_t transaction_framing = 120U;
constexpr std::size_t delete_framing = 44U;
constexpr std::size_t put_framing = 48U;
constexpr std::size_t put_record_framing = 20U;
constexpr std::size_t cursor_header = 2U;
constexpr std::uint8_t cursor_format = 2U;

Status corruption() { return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid retirement marker"); }

} // namespace

Status stage(MvccTransaction &tx, MvccStore &store, const WalConfig &wal, const MvccRow &marker, const std::vector<std::string> &ranges, bool keep_bare_key) {
    const bool has_cursor = marker.value.size() >= cursor_header && marker.value.front() == cursor_format;
    if (!has_cursor && marker.value != Bytes{not_begun}) return corruption();

    std::size_t phase = has_cursor ? marker.value[1] : 0U;
    if (phase >= ranges.size()) return corruption();
    std::string after = keep_bare_key || has_cursor ? ranges[phase] : std::string{};
    if (has_cursor) {
        after.append(reinterpret_cast<const char *>(marker.value.data() + cursor_header),
                     marker.value.size() - cursor_header);
    }
    std::vector<MvccRow> entries;
    for (; phase < ranges.size(); ++phase) {
        auto status = store.scan_prefix_page(tx, ranges[phase], after, cleanup_page_rows, &entries);
        if (!status.ok()) return status;
        if (!entries.empty()) break;
        after.clear();
    }
    if (entries.empty()) return store.del(tx, marker.key);

    const auto &prefix = ranges[phase];
    const std::size_t limit = wal.max_group_commit_batch_bytes;
    std::size_t used = transaction_framing;
    std::size_t deleted = 0;
    for (const auto &entry : entries) {
        const auto delete_bytes = delete_framing + entry.key.size();
        const auto progress_bytes = marker.key.size() + cursor_header + entry.key.size() - prefix.size();
        if (used > limit || delete_bytes > limit - used ||
            put_framing + progress_bytes > limit - used - delete_bytes ||
            put_record_framing + progress_bytes > wal.max_record_bytes) break;
        auto status = store.del(tx, entry.key);
        if (!status.ok()) return status;
        used += delete_bytes;
        ++deleted;
    }
    if (deleted == 0) {
        // A custom, tight WAL limit may fit one large deletion but no cursor
        // update in that batch. Delete safely, keeping the previous cursor.
        if (transaction_framing + delete_framing + entries.front().key.size() <= limit) {
            return store.del(tx, entries.front().key);
        }
        return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE,
                             "WAL limit too small for one retired storage key");
    }
    const auto &last = entries[deleted - 1U].key;
    Bytes progress{cursor_format, static_cast<std::uint8_t>(phase)};
    progress.insert(progress.end(), last.begin() + static_cast<std::ptrdiff_t>(prefix.size()), last.end());
    // The same WAL transaction records deletions and their resume position.
    return store.put(tx, marker.key, progress);
}

} // namespace ugarit::framework::removal

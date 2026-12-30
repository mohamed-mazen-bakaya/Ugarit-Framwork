#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/status.hpp"
#include "ugarit/framework/ugarit_abi.h"

namespace ugarit::framework {

// Keeps sorted keys with values in one file of 4 KiB pages. Data is read when it is
// needed, through a cache with a limit. The file is a tree of blocks, each of one or
// more pages in a row, with a checksum, compressed and encrypted with AES-256-GCM.
// Blocks in use are never written again: a change writes new blocks up to a new root.
// So the file holds the old state in full until the new root is published, and readers
// that hold a root go on reading its state.

inline constexpr std::size_t PAGE_BYTES = 4096U;

struct BlockRef {
    std::uint64_t page = 0; // 0 for no block. The first page of the file is its header.
    std::uint32_t pages = 0;
    std::uint32_t checksum = 0;

    [[nodiscard]] bool operator==(const BlockRef &) const = default;
};

// All that a checkpoint has to remember to find the tree again.
struct PageRoot {
    BlockRef tree{};
    BlockRef free_list{};
    std::uint64_t number = 0; // Grows with every published root
    std::uint64_t entries = 0;
    std::uint64_t file_pages = 1;
    std::uint64_t free_pages = 0;
    std::uint64_t raw_bytes = 0; // Of the blocks before compression

    [[nodiscard]] std::vector<std::uint8_t> encode() const;
    [[nodiscard]] static bool decode(const std::uint8_t *bytes, std::size_t size, PageRoot *out_root);
    static constexpr std::size_t kEncodedBytes = 72U;
};

using PageRootPtr = std::shared_ptr<const PageRoot>;
using PageValue = std::shared_ptr<const std::vector<std::uint8_t>>;

struct PageKey {
    std::uint32_t id = 0;
    std::array<std::uint8_t, 32> bytes{};
};

// What a checkpoint writes besides the changes
enum class PageRewrite {
    None,
    Compact,    // Blocks behind the used size of the file, which move to free places
    Everything, // All blocks, for a new key
    Replace,    // Only the changes. Nothing of the old content stays.
};

struct PageStoreOptions {
    std::size_t cache_bytes = std::size_t{256} << 20U;
    bool compress = true;
    // The key for new blocks, or the key with a number. Called with 0 for the newest.
    std::function<Status(std::uint32_t id, PageKey *out_key)> key;
};

struct PageStoreStats {
    std::uint64_t cache_bytes = 0;
    std::uint64_t cache_limit = 0;
    std::uint64_t cache_hits = 0;
    std::uint64_t cache_misses = 0;
    std::uint64_t blocks_written = 0;
    std::uint64_t raw_bytes_written = 0;
    std::uint64_t stored_bytes_written = 0;
    std::uint64_t file_pages = 0;
    std::uint64_t free_pages = 0;
    std::uint64_t entries = 0;
};

struct PageCheck {
    std::uint64_t blocks = 0;
    std::uint64_t entries = 0;
    std::vector<std::string> damaged; // One line for each damaged block
};

class PageStore {
    struct Node;
    struct Shared;

public:
    // The change of one key. Without a value the key is removed.
    struct Change {
        std::string key;
        PageValue value;
    };
    // Gives the changes in the order of their keys, and no change at the end.
    using ChangeSource = std::function<Status(Change *out_change, bool *out_end)>;

    ~PageStore();
    PageStore(const PageStore &) = delete;
    PageStore &operator=(const PageStore &) = delete;

    // Makes the file if it is missing. A root of an earlier checkpoint makes its state visible.
    [[nodiscard]] static Status open(FileSystem &fs, const std::string &path, const ugarit_uuid_t &db_uuid, PageStoreOptions options,
                                     const PageRoot *root, std::unique_ptr<PageStore> *out_store);

    // Whoever holds a root can read its state.
    [[nodiscard]] PageRootPtr root() const;

    [[nodiscard]] Status get(const PageRootPtr &root, std::string_view key, PageValue *out_value) const;

    // A key about so many nodes of entries after another one, found without reading these.
    // Empty if there are not so many.
    [[nodiscard]] Status later_key(const PageRootPtr &root, std::string_view key, std::size_t nodes, std::string *out_key) const;

    // About how much of the file the keys from start on and before end take. Reads few of the blocks with entries. end: empty for all
    [[nodiscard]] Status range_bytes(const PageRootPtr &root, std::string_view start, std::string_view end, std::uint64_t *out_bytes) const;

    class Cursor {
    public:
        Cursor(const PageStore &store, PageRootPtr root) : store_(&store), root_(std::move(root)) {}

        // To the first key that is not smaller, or, with after, that is greater.
        [[nodiscard]] Status seek(std::string_view key, bool after = false);
        [[nodiscard]] Status next();
        [[nodiscard]] bool valid() const noexcept { return !path_.empty(); }
        [[nodiscard]] std::string_view key() const;
        [[nodiscard]] Status value(PageValue *out_value) const;

    private:
        struct Step {
            std::shared_ptr<const Node> node;
            std::size_t index = 0;
        };
        [[nodiscard]] Status descend(BlockRef ref);
        [[nodiscard]] Status climb();

        const PageStore *store_;
        PageRootPtr root_;
        std::vector<Step> path_;
    };

    // Writes the changes and syncs the file. Readers see nothing of it before publish,
    // which has to follow when the root is stored safely. One caller at a time.
    [[nodiscard]] Status write(const ChangeSource &changes, PageRoot *out_root, PageRewrite rewrite = PageRewrite::None);
    void publish(const PageRoot &root);

    // Gives free pages at the end of the file back to the disk.
    [[nodiscard]] Status shrink();
    // Whether an older root that is still in use keeps pages. For the one that writes, like shrink.
    [[nodiscard]] bool waits_for_readers();

    // Reads every block.
    [[nodiscard]] Status check(const PageRootPtr &root, PageCheck *out_check) const;

    void set_cache_limit(std::size_t bytes);
    [[nodiscard]] PageStoreStats stats() const;

private:
    struct Writer;

    PageStore() = default;

    [[nodiscard]] Status read_block(const BlockRef &ref, std::uint8_t kind, std::vector<std::uint8_t> *out_raw) const;
    [[nodiscard]] Status write_block(std::uint8_t kind, const std::vector<std::uint8_t> &raw, BlockRef *out_ref);
    [[nodiscard]] Status load_node(const BlockRef &ref, std::shared_ptr<const Node> *out_node) const;
    [[nodiscard]] Status load_value(const BlockRef &ref, PageValue *out_value) const;
    [[nodiscard]] Status find_key(std::uint32_t id, PageKey *out_key) const;
    void remember(const BlockRef &ref, std::shared_ptr<const void> what, std::size_t bytes) const;
    [[nodiscard]] std::shared_ptr<const void> recall(const BlockRef &ref) const;

    [[nodiscard]] std::uint64_t allocate(std::uint32_t pages);
    void release(std::uint64_t page, std::uint64_t pages);
    void collect_free();
    [[nodiscard]] Status read_free_list(const PageRoot &root);
    [[nodiscard]] Status write_free_list(PageRoot *root);

    FileSystem *fs_ = nullptr;
    std::string path_;
    std::unique_ptr<FileHandle> file_;
    ugarit_uuid_t db_uuid_{};
    PageStoreOptions options_;

    // Which roots are in use. Outlives the store, because a root can.
    std::shared_ptr<Shared> shared_;
    mutable std::mutex root_mu_;
    PageRootPtr root_;

    mutable std::mutex key_mu_;
    mutable std::map<std::uint32_t, PageKey> keys_;

    // The cache drops what was not used for the longest time.
    struct Cached {
        BlockRef ref;
        std::shared_ptr<const void> what;
        std::size_t bytes = 0;
    };
    mutable std::mutex cache_mu_;
    mutable std::list<Cached> cached_; // The newest first
    mutable std::unordered_map<std::uint64_t, std::list<Cached>::iterator> cache_;
    mutable PageStoreStats counters_{};

    // Used by the one writer only
    std::map<std::uint64_t, std::uint64_t> free_;             // First page and count
    std::set<std::pair<std::uint64_t, std::uint64_t>> sizes_; // Count and first page
    std::atomic<std::uint64_t> file_pages_{1};
    std::uint64_t free_pages_ = 0;
    bool lowest_first_ = false;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> fresh_;   // Written since the last root
    std::vector<std::pair<std::uint64_t, std::uint64_t>> dropped_; // Not in the next root
    struct Pending {
        std::uint64_t last_root = 0;
        std::vector<std::pair<std::uint64_t, std::uint64_t>> extents;
    };
    std::deque<Pending> pending_;
    std::uint64_t raw_bytes_ = 0;
    std::uint32_t write_key_ = 0;
};

} // namespace ugarit::framework

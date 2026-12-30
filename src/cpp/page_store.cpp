#include "ugarit/framework/page_store.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <optional>
#include <utility>

#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/lz.hpp"

#include "page_format.hpp"

namespace ugarit::framework {

namespace {

using namespace page_format;

constexpr std::array<std::uint8_t, 8> kFileMagic = {'U', 'G', 'P', 'A', 'G', 'E', 'S', '2'};
constexpr std::size_t kNodeBytes = 16U * 1024U; // Of a full node before compression
constexpr std::size_t kInlineValue = 2048U;     // Longer values get a block of their own.
constexpr unsigned kMaxLevel = 32U;

constexpr std::uint8_t kNode = 1U;
constexpr std::uint8_t kValue = 2U;
constexpr std::uint8_t kFreeList = 3U;

template <typename T> void append_le(std::vector<std::uint8_t> &out, T v) {
    out.resize(out.size() + sizeof(T));
    put_le(out.data() + out.size() - sizeof(T), v);
}

void append_ref(std::vector<std::uint8_t> &out, const BlockRef &ref) {
    append_le(out, ref.page);
    append_le(out, ref.pages);
    append_le(out, ref.checksum);
}

BlockRef read_ref(const std::uint8_t *p) noexcept {
    return {get_le<std::uint64_t>(p), get_le<std::uint32_t>(p + 8), get_le<std::uint32_t>(p + 12)};
}

std::string_view as_text(const std::uint8_t *p, std::size_t n) noexcept { return {reinterpret_cast<const char *>(p), n}; }

Status invalid(const char *message) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, message); }

} // namespace

// ---- Roots in use ----------------------------------------------------------

struct PageStore::Shared {
    std::mutex mu;
    std::multiset<std::uint64_t> live;

    static PageRootPtr hold(const std::shared_ptr<Shared> &shared, const PageRoot &root) {
        {
            const std::lock_guard lock(shared->mu);
            shared->live.insert(root.number);
        }
        return {new PageRoot(root), [shared](const PageRoot *old) {
                    {
                        const std::lock_guard lock(shared->mu);
                        shared->live.erase(shared->live.find(old->number));
                    }
                    delete old;
                }};
    }
    std::uint64_t oldest() {
        const std::lock_guard lock(mu);
        return live.empty() ? std::numeric_limits<std::uint64_t>::max() : *live.begin();
    }
};

std::vector<std::uint8_t> PageRoot::encode() const {
    std::vector<std::uint8_t> out;
    out.reserve(kEncodedBytes);
    append_ref(out, tree);
    append_ref(out, free_list);
    for (const std::uint64_t v : {number, entries, file_pages, free_pages, raw_bytes}) append_le(out, v);
    return out;
}

bool PageRoot::decode(const std::uint8_t *bytes, std::size_t size, PageRoot *out_root) {
    if (bytes == nullptr || size != kEncodedBytes || out_root == nullptr) return false;
    PageRoot r;
    r.tree = read_ref(bytes);
    r.free_list = read_ref(bytes + 16);
    std::uint64_t *const fields[] = {&r.number, &r.entries, &r.file_pages, &r.free_pages, &r.raw_bytes};
    for (std::size_t i = 0; i < 5U; ++i) *fields[i] = get_le<std::uint64_t>(bytes + 32U + 8U * i);
    *out_root = r;
    return r.file_pages != 0U && (r.tree.page != 0U || r.entries == 0U);
}

// ---- Nodes -----------------------------------------------------------------

// Raw: level, count, and for each entry the key and then
//   level 0: 0, length, value  or  1, reference, length of the value
//   above:   reference of the child, whose first key this is
struct PageStore::Node {
    struct Item {
        std::uint32_t key = 0;
        std::uint32_t key_bytes = 0;
        std::uint32_t value = 0; // Where the value or the reference begins
        std::uint32_t value_bytes = 0;
        bool own_block = false;
    };
    std::vector<std::uint8_t> raw;
    std::vector<Item> items;
    unsigned level = 0;

    [[nodiscard]] std::string_view key(std::size_t i) const { return as_text(raw.data() + items[i].key, items[i].key_bytes); }
    [[nodiscard]] BlockRef ref(std::size_t i) const { return read_ref(raw.data() + items[i].value); }

    [[nodiscard]] bool parse() {
        if (raw.size() < 5U || raw.size() > std::numeric_limits<std::uint32_t>::max()) return false;
        level = raw[0];
        const auto count = get_le<std::uint32_t>(raw.data() + 1);
        if (level > kMaxLevel || count == 0U || count > raw.size()) return false;
        items.reserve(count);
        std::size_t pos = 5U;
        const auto left = [&](std::size_t n) { return raw.size() - pos >= n; };
        for (std::uint32_t i = 0; i < count; ++i) {
            Item item;
            if (!left(4U)) return false;
            item.key_bytes = get_le<std::uint32_t>(raw.data() + pos);
            pos += 4U;
            if (!left(item.key_bytes)) return false;
            item.key = static_cast<std::uint32_t>(pos);
            pos += item.key_bytes;
            if (level == 0U) {
                if (!left(1U) || raw[pos] > 1U) return false;
                item.own_block = raw[pos++] == 1U;
            }
            if (level != 0U || item.own_block) {
                const std::size_t bytes = level == 0U ? 20U : 16U;
                if (!left(bytes)) return false;
                item.value = static_cast<std::uint32_t>(pos);
                if (level == 0U) item.value_bytes = get_le<std::uint32_t>(raw.data() + pos + 16U);
                pos += bytes;
            } else {
                if (!left(4U)) return false;
                item.value_bytes = get_le<std::uint32_t>(raw.data() + pos);
                pos += 4U;
                if (!left(item.value_bytes)) return false;
                item.value = static_cast<std::uint32_t>(pos);
                pos += item.value_bytes;
            }
            items.push_back(item);
            if (i != 0U && key(i - 1U) >= key(i)) return false;
        }
        return pos == raw.size();
    }

    // The child that a key belongs to
    [[nodiscard]] std::size_t child(std::string_view wanted) const {
        const std::size_t i = bound(wanted, true);
        return i == 0U ? 0U : i - 1U;
    }
    // The first entry with a key that is not smaller, or that is greater
    [[nodiscard]] std::size_t bound(std::string_view wanted, bool greater) const {
        std::size_t low = 0;
        std::size_t high = items.size();
        while (low < high) {
            const std::size_t mid = (low + high) / 2U;
            if (greater ? key(mid) <= wanted : key(mid) < wanted) low = mid + 1U;
            else high = mid;
        }
        return low;
    }
};

// ---- Blocks ----------------------------------------------------------------

Status PageStore::find_key(std::uint32_t id, PageKey *out_key) const {
    {
        const std::lock_guard lock(key_mu_);
        if (const auto it = keys_.find(id); id != 0U && it != keys_.end()) {
            *out_key = it->second;
            return Status::Ok();
        }
    }
    const Status st = options_.key(id, out_key);
    if (!st.ok()) return st;
    const std::lock_guard lock(key_mu_);
    keys_[out_key->id] = *out_key;
    return Status::Ok();
}

Status PageStore::read_block(const BlockRef &ref, std::uint8_t kind, std::vector<std::uint8_t> *out_raw) const {
    const auto damaged = [&](const char *what) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                             "Page " + std::to_string(ref.page) + " of " + path_ + " is damaged: " + what);
    };
    if (ref.page == 0U || ref.pages == 0U || ref.page > std::numeric_limits<std::uint64_t>::max() / PAGE_BYTES - ref.pages) {
        return damaged("the reference to it is wrong");
    }
    std::vector<std::uint8_t> block(ref.pages * PAGE_BYTES);
    std::size_t got = 0;
    const Status st = file_->pread(ref.page * PAGE_BYTES, block.data(), block.size(), &got);
    if (!st.ok()) return st;
    const std::uint8_t *h = block.data();
    if (got < kBlockHeader || !std::equal(kBlockMagic.begin(), kBlockMagic.end(), h)) return damaged("it has no header");
    const auto stored = get_le<std::uint32_t>(h + 28);
    const auto raw_bytes = get_le<std::uint64_t>(h + 32);
    if (stored > got - kBlockHeader) return damaged("it is not complete");
    if (ugarit_crc32c(0U, h + 8, kBlockHeader - 8U + stored) != ref.checksum || get_le<std::uint32_t>(h + 4) != ref.checksum) {
        return damaged("the checksum is wrong");
    }
    const std::uint8_t flags = h[21];
    if (get_le<std::uint64_t>(h + 8) != ref.page || h[20] != kind || raw_bytes > kMaxValue ||
        ((flags & kEncrypted) != 0U) != static_cast<bool>(options_.key)) {
        return damaged("it is not the expected one");
    }
    std::vector<std::uint8_t> body(h + kBlockHeader, h + kBlockHeader + stored);
    if ((flags & kEncrypted) != 0U) {
        PageKey key;
        const Status found = find_key(get_le<std::uint32_t>(h + 24), &key);
        if (!found.ok()) return found;
        std::array<std::uint8_t, 48> aad{};
        std::memcpy(aad.data(), db_uuid_.bytes, 16);
        std::memcpy(aad.data() + 16, h + 8, 32);
        std::vector<std::uint8_t> plain(stored);
        const auto code = ugarit_crypto_aes256_gcm_decrypt(key.bytes.data(), h + 40, aad.data(), aad.size(), body.data(), body.size(),
                                                           h + 52, plain.data());
        ugarit_crypto_cleanse(key.bytes.data(), key.bytes.size());
        if (code != UGARIT_OK) {
            return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::NONE,
                                 "Page " + std::to_string(ref.page) + " of " + path_ + " cannot be decrypted with this key");
        }
        body = std::move(plain);
    }
    if ((flags & kCompressed) != 0U) {
        if (!lz_decompress(body, static_cast<std::size_t>(raw_bytes), out_raw)) return damaged("it cannot be unpacked");
    } else {
        if (body.size() != raw_bytes) return damaged("the length is wrong");
        *out_raw = std::move(body);
    }
    return Status::Ok();
}

Status PageStore::write_block(std::uint8_t kind, const std::vector<std::uint8_t> &raw, BlockRef *out_ref) {
    if (raw.size() > kMaxValue) return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE, "A value has more than 2 GiB");
    const auto pages_for = [](std::size_t bytes) { return static_cast<std::uint32_t>((kBlockHeader + bytes + PAGE_BYTES - 1U) / PAGE_BYTES); };
    std::uint8_t flags = 0;
    std::vector<std::uint8_t> packed;
    const std::vector<std::uint8_t> *body = &raw;
    if (options_.compress && kind != kFreeList && pages_for(raw.size()) > 1U) {
        packed = lz_compress(raw);
        if (pages_for(packed.size()) < pages_for(raw.size())) {
            body = &packed;
            flags |= kCompressed;
        }
    }
    // The place of the free list is taken before its content is known.
    const std::uint32_t pages = kind == kFreeList ? out_ref->pages : pages_for(body->size());
    const std::uint64_t page = kind == kFreeList ? out_ref->page : allocate(pages);
    if (kind == kFreeList && pages_for(body->size()) > pages) return invalid("The list of free pages is too long");

    std::vector<std::uint8_t> block(pages * PAGE_BYTES);
    std::uint8_t *h = block.data();
    std::memcpy(h, kBlockMagic.data(), kBlockMagic.size());
    put_le(h + 8, page);
    put_le(h + 16, pages);
    h[20] = kind;
    put_le(h + 28, static_cast<std::uint32_t>(body->size()));
    put_le(h + 32, static_cast<std::uint64_t>(raw.size()));
    if (options_.key) {
        PageKey key;
        const Status st = find_key(write_key_, &key);
        if (!st.ok()) return st;
        h[21] = static_cast<std::uint8_t>(flags | kEncrypted);
        put_le(h + 24, key.id);
        // Pages are written again later, so the nonce is random and not the number of the page.
        auto code = ugarit_crypto_random_bytes(h + 40, 12);
        std::array<std::uint8_t, 48> aad{};
        std::memcpy(aad.data(), db_uuid_.bytes, 16);
        std::memcpy(aad.data() + 16, h + 8, 32);
        if (code == UGARIT_OK) {
            code = ugarit_crypto_aes256_gcm_encrypt(key.bytes.data(), h + 40, aad.data(), aad.size(), body->data(), body->size(),
                                                    h + kBlockHeader, h + 52);
        }
        ugarit_crypto_cleanse(key.bytes.data(), key.bytes.size());
        if (code != UGARIT_OK) return Status::Error(code, StatusDetail::NONE, "A page cannot be encrypted");
    } else {
        h[21] = flags;
        if (!body->empty()) std::memcpy(h + kBlockHeader, body->data(), body->size());
    }
    const std::uint32_t checksum = ugarit_crc32c(0U, h + 8, kBlockHeader - 8U + body->size());
    put_le(h + 4, checksum);
    std::size_t written = 0;
    const Status st = file_->pwrite(page * PAGE_BYTES, block.data(), block.size(), &written);
    if (!st.ok()) return st;
    if (written != block.size()) return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Short write to " + path_);
    *out_ref = {page, pages, checksum};
    const std::lock_guard lock(cache_mu_);
    ++counters_.blocks_written;
    counters_.raw_bytes_written += raw.size();
    counters_.stored_bytes_written += block.size();
    return Status::Ok();
}

// ---- Cache -----------------------------------------------------------------

std::shared_ptr<const void> PageStore::recall(const BlockRef &ref) const {
    const std::lock_guard lock(cache_mu_);
    const auto it = cache_.find(ref.page);
    if (it == cache_.end() || it->second->ref != ref) {
        ++counters_.cache_misses;
        return nullptr;
    }
    ++counters_.cache_hits;
    cached_.splice(cached_.begin(), cached_, it->second);
    return it->second->what;
}

void PageStore::remember(const BlockRef &ref, std::shared_ptr<const void> what, std::size_t bytes) const {
    std::list<Cached> old; // Freed after the lock
    const std::lock_guard lock(cache_mu_);
    if (bytes > options_.cache_bytes / 4U) return;
    if (const auto it = cache_.find(ref.page); it != cache_.end()) {
        counters_.cache_bytes -= it->second->bytes;
        old.splice(old.begin(), cached_, it->second);
        cache_.erase(it);
    }
    cached_.push_front({ref, std::move(what), bytes});
    cache_[ref.page] = cached_.begin();
    counters_.cache_bytes += bytes;
    while (counters_.cache_bytes > options_.cache_bytes) {
        counters_.cache_bytes -= cached_.back().bytes;
        cache_.erase(cached_.back().ref.page);
        old.splice(old.begin(), cached_, std::prev(cached_.end()));
    }
}

void PageStore::set_cache_limit(std::size_t bytes) {
    std::list<Cached> old;
    const std::lock_guard lock(cache_mu_);
    options_.cache_bytes = bytes;
    while (counters_.cache_bytes > bytes) {
        counters_.cache_bytes -= cached_.back().bytes;
        cache_.erase(cached_.back().ref.page);
        old.splice(old.begin(), cached_, std::prev(cached_.end()));
    }
}

Status PageStore::load_node(const BlockRef &ref, std::shared_ptr<const Node> *out_node) const {
    if (auto known = std::static_pointer_cast<const Node>(recall(ref))) {
        *out_node = std::move(known);
        return Status::Ok();
    }
    auto node = std::make_shared<Node>();
    const Status st = read_block(ref, kNode, &node->raw);
    if (!st.ok()) return st;
    if (!node->parse()) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                             "Page " + std::to_string(ref.page) + " of " + path_ + " is damaged: the entries are wrong");
    }
    remember(ref, node, sizeof(Node) + node->raw.capacity() + node->items.capacity() * sizeof(Node::Item));
    *out_node = std::move(node);
    return Status::Ok();
}

Status PageStore::load_value(const BlockRef &ref, PageValue *out_value) const {
    if (auto known = std::static_pointer_cast<const std::vector<std::uint8_t>>(recall(ref))) {
        *out_value = std::move(known);
        return Status::Ok();
    }
    auto value = std::make_shared<std::vector<std::uint8_t>>();
    const Status st = read_block(ref, kValue, value.get());
    if (!st.ok()) return st;
    remember(ref, value, sizeof(*value) + value->capacity());
    *out_value = std::move(value);
    return Status::Ok();
}

// ---- Free pages ------------------------------------------------------------

std::uint64_t PageStore::allocate(std::uint32_t pages) {
    auto place = free_.end();
    if (lowest_first_) {
        place = std::find_if(free_.begin(), free_.end(), [&](const auto &extent) { return extent.second >= pages; });
    } else if (const auto fit = sizes_.lower_bound({pages, 0U}); fit != sizes_.end()) {
        place = free_.find(fit->second);
    }
    std::uint64_t page = file_pages_;
    if (place != free_.end()) {
        const auto [start, count] = *place;
        page = start;
        sizes_.erase({count, start});
        free_.erase(place);
        if (count > pages) {
            free_[start + pages] = count - pages;
            sizes_.insert({count - pages, start + pages});
        }
        free_pages_ -= pages;
    } else {
        file_pages_ += pages;
    }
    fresh_.emplace_back(page, pages);
    return page;
}

void PageStore::release(std::uint64_t page, std::uint64_t pages) {
    free_pages_ += pages;
    auto next = free_.lower_bound(page);
    if (next != free_.end() && page + pages == next->first) {
        pages += next->second;
        sizes_.erase({next->second, next->first});
        next = free_.erase(next);
    }
    if (next != free_.begin()) {
        const auto before = std::prev(next);
        if (before->first + before->second == page) {
            page = before->first;
            pages += before->second;
            sizes_.erase({before->second, before->first});
            free_.erase(before);
        }
    }
    free_[page] = pages;
    sizes_.insert({pages, page});
}

void PageStore::collect_free() {
    const std::uint64_t oldest = shared_->oldest();
    while (!pending_.empty() && pending_.front().last_root < oldest) {
        for (const auto &[page, pages] : pending_.front().extents) release(page, pages);
        pending_.pop_front();
    }
}

Status PageStore::read_free_list(const PageRoot &root) {
    file_pages_ = root.file_pages;
    if (root.free_list.page == 0U) return Status::Ok();
    std::vector<std::uint8_t> raw;
    const Status st = read_block(root.free_list, kFreeList, &raw);
    if (!st.ok()) return st;
    std::uint64_t end = 1U;
    for (std::size_t pos = 0; pos + 16U <= raw.size(); pos += 16U) {
        const auto page = get_le<std::uint64_t>(raw.data() + pos);
        const auto pages = get_le<std::uint64_t>(raw.data() + pos + 8U);
        if (page < end || pages == 0U || page > file_pages_ || pages > file_pages_ - page) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                 "Page " + std::to_string(root.free_list.page) + " of " + path_ + " is damaged: the free pages are wrong");
        }
        end = page + pages;
        release(page, pages);
    }
    return Status::Ok();
}

Status PageStore::write_free_list(PageRoot *root) {
    // After a restart nobody reads an older root, so all their pages are free in the list.
    std::size_t extents = free_.size() + dropped_.size() + 2U;
    for (const auto &old : pending_) extents += old.extents.size();
    BlockRef ref;
    ref.pages = static_cast<std::uint32_t>((kBlockHeader + extents * 16U + PAGE_BYTES - 1U) / PAGE_BYTES);
    ref.page = allocate(ref.pages);

    std::vector<std::pair<std::uint64_t, std::uint64_t>> all(free_.begin(), free_.end());
    all.insert(all.end(), dropped_.begin(), dropped_.end());
    for (const auto &old : pending_) all.insert(all.end(), old.extents.begin(), old.extents.end());
    std::sort(all.begin(), all.end());
    std::vector<std::uint8_t> raw;
    raw.reserve(all.size() * 16U);
    root->free_pages = 0;
    for (std::size_t i = 0; i < all.size();) {
        auto [page, pages] = all[i++];
        for (; i < all.size() && all[i].first == page + pages; ++i) pages += all[i].second;
        append_le(raw, page);
        append_le(raw, pages);
        root->free_pages += pages;
    }
    const Status st = write_block(kFreeList, raw, &ref);
    if (!st.ok()) return st;
    root->free_list = ref;
    root->file_pages = file_pages_;
    return Status::Ok();
}

// ---- Changes ---------------------------------------------------------------

// Goes through the tree from left to right. Nodes without a change stay, and the entries
// of the others are collected for each level until they fill new nodes.
struct PageStore::Writer {
    struct Entry {
        std::string key;
        std::vector<std::uint8_t> bytes; // All behind the key
    };
    struct Level {
        std::deque<Entry> entries;
        std::size_t bytes = 0;
    };

    PageStore &store;
    const ChangeSource &source;
    bool compact = false;
    std::uint64_t keep_below = 0; // Blocks of values behind it move, when compact is set.
    Change change{};
    bool end = false;
    std::int64_t entries = 0;
    std::vector<Level> levels = std::vector<Level>(kMaxLevel + 2U);

    [[nodiscard]] Status advance() {
        const std::string before = std::move(change.key);
        change = {};
        const Status st = source(&change, &end);
        if (st.ok() && !end && !before.empty() && change.key <= before) return invalid("The changes are not in the order of their keys");
        return st;
    }

    void drop(const BlockRef &ref) { store.dropped_.emplace_back(ref.page, ref.pages); }

    [[nodiscard]] Status emit(unsigned level, std::size_t limit) {
        auto &own = levels[level];
        std::vector<std::uint8_t> raw{static_cast<std::uint8_t>(level), 0, 0, 0, 0};
        raw.reserve(std::min(own.bytes, limit + kNodeBytes) + 5U);
        const std::string first = own.entries.front().key;
        std::uint32_t count = 0;
        while (!own.entries.empty() && (count == 0U || raw.size() < limit)) {
            const Entry &e = own.entries.front();
            append_le(raw, static_cast<std::uint32_t>(e.key.size()));
            raw.insert(raw.end(), e.key.begin(), e.key.end());
            raw.insert(raw.end(), e.bytes.begin(), e.bytes.end());
            own.bytes -= size_of(e);
            own.entries.pop_front();
            ++count;
        }
        put_le(raw.data() + 1, count);
        BlockRef ref;
        const Status st = store.write_block(kNode, raw, &ref);
        if (!st.ok()) return st;
        store.raw_bytes_ += raw.size();
        return add_child(level + 1U, first, ref);
    }

    static std::size_t size_of(const Entry &e) { return 4U + e.key.size() + e.bytes.size(); }

    [[nodiscard]] Status add(unsigned level, Entry &&entry) {
        if (level > kMaxLevel) return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE, "The tree of pages is too high");
        auto &own = levels[level];
        own.bytes += size_of(entry);
        own.entries.push_back(std::move(entry));
        return own.bytes >= 2U * kNodeBytes ? emit(level, kNodeBytes) : Status::Ok();
    }
    [[nodiscard]] Status add_child(unsigned level, std::string first, const BlockRef &ref) {
        Entry e{std::move(first), {}};
        append_ref(e.bytes, ref);
        return add(level, std::move(e));
    }
    // Writes what is left of a level, in two halves when it is too much for one node.
    [[nodiscard]] Status flush(unsigned level) {
        auto &own = levels[level];
        const std::size_t limit = own.bytes > kNodeBytes ? own.bytes / 2U : std::numeric_limits<std::size_t>::max() / 2U;
        while (!own.entries.empty()) {
            const Status st = emit(level, limit);
            if (!st.ok()) return st;
        }
        return Status::Ok();
    }

    [[nodiscard]] Status add_value(std::string key, const std::vector<std::uint8_t> &value) {
        Entry e{std::move(key), {}};
        if (value.size() <= kInlineValue) {
            e.bytes.push_back(0U);
            append_le(e.bytes, static_cast<std::uint32_t>(value.size()));
            e.bytes.insert(e.bytes.end(), value.begin(), value.end());
        } else {
            BlockRef ref;
            const Status st = store.write_block(kValue, value, &ref);
            if (!st.ok()) return st;
            store.raw_bytes_ += value.size();
            e.bytes.push_back(1U);
            append_ref(e.bytes, ref);
            append_le(e.bytes, static_cast<std::uint32_t>(value.size()));
        }
        return add(0U, std::move(e));
    }

    [[nodiscard]] Status take_change() {
        if (change.value) {
            ++entries;
            const Status st = add_value(change.key, *change.value);
            if (!st.ok()) return st;
        }
        return advance();
    }

    [[nodiscard]] bool changes_before(const std::string *upper) const { return !end && (upper == nullptr || change.key < *upper); }

    // Too little is left of a node before this one, so both are written together.
    [[nodiscard]] bool wants_more(unsigned level) const {
        return std::any_of(levels.begin(), levels.begin() + static_cast<std::ptrdiff_t>(level) + 1, [](const Level &l) { return l.bytes != 0U && l.bytes < kNodeBytes / 4U; });
    }

    [[nodiscard]] Status leaf(const Node &node, const std::string *upper) {
        for (std::size_t i = 0; i < node.items.size(); ++i) {
            const auto key = node.key(i);
            while (!end && change.key < key) {
                const Status st = take_change();
                if (!st.ok()) return st;
            }
            const auto &item = node.items[i];
            const std::uint8_t *bytes = node.raw.data() + item.value;
            if (!end && change.key == key) {
                --entries;
                if (item.own_block) {
                    drop(node.ref(i));
                    store.raw_bytes_ -= item.value_bytes;
                }
                const Status st = take_change();
                if (!st.ok()) return st;
                continue;
            }
            Entry e{std::string(key), {}};
            if (item.own_block) {
                BlockRef ref = node.ref(i);
                if (compact && ref.page >= keep_below) {
                    std::vector<std::uint8_t> value;
                    Status st = store.read_block(ref, kValue, &value);
                    if (!st.ok()) return st;
                    drop(ref);
                    st = store.write_block(kValue, value, &ref);
                    if (!st.ok()) return st;
                }
                e.bytes.push_back(1U);
                append_ref(e.bytes, ref);
            } else {
                e.bytes.push_back(0U);
            }
            append_le(e.bytes, item.value_bytes);
            if (!item.own_block) e.bytes.insert(e.bytes.end(), bytes, bytes + item.value_bytes);
            const Status st = add(0U, std::move(e));
            if (!st.ok()) return st;
        }
        while (changes_before(upper)) {
            const Status st = take_change();
            if (!st.ok()) return st;
        }
        return Status::Ok();
    }

    [[nodiscard]] Status visit(const BlockRef &ref, const std::string &first, unsigned level, const std::string *upper) {
        if (!compact && !changes_before(upper) && !wants_more(level)) {
            for (unsigned l = 0; l <= level; ++l) {
                const Status st = flush(l);
                if (!st.ok()) return st;
            }
            return add_child(level + 1U, first, ref);
        }
        std::shared_ptr<const Node> node;
        const Status st = store.load_node(ref, &node);
        if (!st.ok()) return st;
        if (node->level != level) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Page " + std::to_string(ref.page) + " is at a wrong level");
        }
        drop(ref);
        store.raw_bytes_ -= node->raw.size();
        if (level == 0U) return leaf(*node, upper);
        for (std::size_t i = 0; i < node->items.size(); ++i) {
            std::string next;
            const bool last = i + 1U == node->items.size();
            if (!last) next = node->key(i + 1U);
            const Status done = visit(node->ref(i), std::string(node->key(i)), level - 1U, last ? upper : &next);
            if (!done.ok()) return done;
        }
        return Status::Ok();
    }

    // Everything below a block goes away.
    [[nodiscard]] Status discard(const BlockRef &ref) {
        std::shared_ptr<const Node> node;
        Status st = store.load_node(ref, &node);
        if (!st.ok()) return st;
        drop(ref);
        for (std::size_t i = 0; i < node->items.size() && st.ok(); ++i) {
            if (node->level != 0U) st = discard(node->ref(i));
            else if (node->items[i].own_block) drop(node->ref(i));
        }
        return st;
    }

    // Closes the levels until one node is left.
    [[nodiscard]] Status finish(BlockRef *out_tree) {
        *out_tree = {};
        for (unsigned level = 0; level <= kMaxLevel; ++level) {
            const bool alone = std::all_of(levels.begin() + static_cast<std::ptrdiff_t>(level) + 1, levels.end(), [](const Level &l) { return l.entries.empty(); });
            if (alone && levels[level].entries.empty()) return Status::Ok(); // Nothing is left.
            if (alone && level != 0U && levels[level].entries.size() == 1U) {
                *out_tree = read_ref(levels[level].entries.front().bytes.data());
                return Status::Ok();
            }
            const Status st = flush(level);
            if (!st.ok()) return st;
        }
        return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE, "The tree of pages is too high");
    }
};

Status PageStore::write(const ChangeSource &changes, PageRoot *out_root, PageRewrite rewrite) {
    if (!changes || out_root == nullptr) return invalid("Invalid PageStore::write arguments");
    const PageRootPtr before = root();
    if (options_.key) {
        PageKey newest;
        const Status found = find_key(0U, &newest);
        if (!found.ok()) return found;
        write_key_ = newest.id;
        ugarit_crypto_cleanse(newest.bytes.data(), newest.bytes.size());
    }
    // Pages of a root that was written and never published are free with the next one.
    const auto abandoned = std::exchange(fresh_, {});
    dropped_ = abandoned;
    raw_bytes_ = before->raw_bytes;
    collect_free();
    const bool compact = rewrite == PageRewrite::Compact || rewrite == PageRewrite::Everything;
    lowest_first_ = compact;

    const bool replace = rewrite == PageRewrite::Replace;
    Writer writer{*this, changes, compact, rewrite == PageRewrite::Everything ? 0U : file_pages_ - free_pages_};
    PageRoot next = *before;
    const auto run = [&]() -> Status {
        Status st = Status::Ok();
        if (replace) {
            if (before->tree.page != 0U) st = writer.discard(before->tree);
            writer.entries = -static_cast<std::int64_t>(before->entries);
            raw_bytes_ = 0;
        }
        if (st.ok()) st = writer.advance();
        if (!st.ok()) return st;
        if (writer.end && !compact && !replace) return Status::Ok();
        if (before->tree.page == 0U || replace) {
            while (!writer.end) {
                st = writer.take_change();
                if (!st.ok()) return st;
            }
        } else {
            std::shared_ptr<const Node> top;
            st = load_node(before->tree, &top);
            if (!st.ok()) return st;
            st = writer.visit(before->tree, std::string(top->key(0)), top->level, nullptr);
            if (!st.ok()) return st;
        }
        return writer.finish(&next.tree);
    };
    Status st = run();
    if (st.ok()) {
        if (before->free_list.page != 0U) dropped_.emplace_back(before->free_list.page, before->free_list.pages);
        next.number = before->number + 1U;
        next.entries = static_cast<std::uint64_t>(static_cast<std::int64_t>(before->entries) + writer.entries);
        next.raw_bytes = raw_bytes_;
        st = write_free_list(&next);
    }
    if (st.ok()) st = file_->fsync();
    lowest_first_ = false;
    if (!st.ok()) { // The next call frees them.
        fresh_.insert(fresh_.end(), abandoned.begin(), abandoned.end());
        return st;
    }
    *out_root = next;
    return Status::Ok();
}

void PageStore::publish(const PageRoot &next) {
    PageRootPtr old = Shared::hold(shared_, next);
    {
        const std::lock_guard lock(root_mu_);
        root_.swap(old);
    }
    pending_.push_back({old->number, std::exchange(dropped_, {})});
    fresh_.clear();
    old.reset();
    collect_free();
}

bool PageStore::waits_for_readers() {
    collect_free();
    return !pending_.empty();
}

Status PageStore::shrink() {
    collect_free();
    if (free_.empty() || !fresh_.empty()) return Status::Ok();
    const auto last = std::prev(free_.end());
    const auto [page, pages] = *last;
    if (page + pages != file_pages_) return Status::Ok();
    // Nothing reads there. After a restart the list of free pages names them still, and a
    // write there makes the file longer again.
    const Status st = file_->truncate(page * PAGE_BYTES);
    if (!st.ok()) return st;
    sizes_.erase({pages, page});
    free_.erase(last);
    free_pages_ -= pages;
    file_pages_ = page;
    return file_->fsync();
}

// ---- Reading ---------------------------------------------------------------

PageRootPtr PageStore::root() const {
    const std::lock_guard lock(root_mu_);
    return root_;
}

Status PageStore::get(const PageRootPtr &root, std::string_view key, PageValue *out_value) const {
    if (!root || out_value == nullptr) return invalid("Invalid PageStore::get arguments");
    out_value->reset();
    Cursor cursor(*this, root);
    const Status st = cursor.seek(key);
    if (!st.ok() || !cursor.valid() || cursor.key() != key) return st;
    return cursor.value(out_value);
}

Status PageStore::later_key(const PageRootPtr &root, std::string_view key, std::size_t nodes, std::string *out_key) const {
    if (!root || nodes == 0U || out_key == nullptr) return invalid("Invalid PageStore::later_key arguments");
    out_key->clear();
    // The nodes above the entries give the first key of each node below them.
    std::vector<std::pair<std::shared_ptr<const Node>, std::size_t>> path;
    const auto descend = [&](BlockRef ref) {
        while (ref.page != 0U) {
            std::shared_ptr<const Node> node;
            const Status st = load_node(ref, &node);
            if (!st.ok()) return st;
            if (node->level == 0U) return Status::Ok(); // Only if it is the whole tree
            if (path.size() > kMaxLevel) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "The tree of pages is too high");
            const std::size_t index = node->child(key);
            ref = node->level == 1U ? BlockRef{} : node->ref(index);
            path.emplace_back(std::move(node), index);
        }
        return Status::Ok();
    };
    Status st = descend(root->tree);
    while (st.ok() && !path.empty()) {
        const auto [node, index] = path.back(); // Of level 1
        path.pop_back();
        const std::size_t here = node->items.size() - index;
        if (nodes < here) {
            *out_key = node->key(index + nodes);
            return st;
        }
        nodes -= here;
        while (!path.empty() && path.back().second + 1U == path.back().first->items.size()) path.pop_back();
        if (path.empty()) break;
        const auto above = path.back().first;
        const std::size_t place = ++path.back().second;
        key = above->key(place);
        if (nodes == 0U) {
            *out_key = key;
            return st;
        }
        st = descend(above->ref(place));
    }
    return st;
}

Status PageStore::range_bytes(const PageRootPtr &root, std::string_view start, std::string_view end, std::uint64_t *out_bytes) const {
    if (!root || out_bytes == nullptr) return invalid("Invalid PageStore::range_bytes arguments");
    double bytes = 0.0;
    std::vector<BlockRef> whole; // Nodes of entries that are all in the range
    const auto before_end = [&](std::string_view key) { return end.empty() || key < end; };
    // Only the entries of the range, and the blocks of their own that some values have
    const auto measure = [&](const Node &node, const BlockRef &ref, double *own, double *shared) {
        std::size_t inside = 0;
        for (std::size_t i = 0; i < node.items.size(); ++i) {
            if (node.key(i) < start || !before_end(node.key(i))) continue;
            inside += node.items[i].key_bytes + (node.items[i].own_block ? sizeof(BlockRef) : node.items[i].value_bytes);
            if (node.items[i].own_block) *own += static_cast<double>(node.ref(i).pages) * PAGE_BYTES;
        }
        *shared += static_cast<double>(ref.pages) * PAGE_BYTES * static_cast<double>(inside) / static_cast<double>(node.raw.size());
    };
    struct Step {
        BlockRef ref;
        std::size_t depth;
    };
    std::vector<Step> todo;
    if (root->tree.page != 0U) todo.push_back({root->tree, 0U});
    while (!todo.empty()) {
        const auto [ref, depth] = todo.back();
        todo.pop_back();
        if (depth > kMaxLevel) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "The tree of pages is too high");
        std::shared_ptr<const Node> node;
        const Status st = load_node(ref, &node);
        if (!st.ok()) return st;
        if (node->level == 0U) {
            measure(*node, ref, &bytes, &bytes);
            continue;
        }
        for (std::size_t i = node->child(start); i < node->items.size() && (i == 0U || before_end(node->key(i))); ++i) {
            const bool inside = node->level == 1U && node->key(i) >= start && i + 1U < node->items.size() && (end.empty() || node->key(i + 1U) <= end);
            if (inside) whole.push_back(node->ref(i));
            else todo.push_back({node->ref(i), depth + 1U});
        }
    }
    constexpr std::size_t kMostRead = 32U;
    double own = 0.0, ignored = 0.0;
    const std::size_t read = std::min(whole.size(), kMostRead);
    for (const auto &ref : whole) bytes += static_cast<double>(ref.pages) * PAGE_BYTES;
    for (std::size_t i = 0; i < read; ++i) {
        const auto &ref = whole[i * whole.size() / read];
        std::shared_ptr<const Node> node;
        const Status st = load_node(ref, &node);
        if (!st.ok()) return st;
        measure(*node, ref, &own, &ignored);
    }
    if (read != 0U) bytes += own * static_cast<double>(whole.size()) / static_cast<double>(read);
    *out_bytes = static_cast<std::uint64_t>(bytes);
    return Status::Ok();
}

Status PageStore::Cursor::seek(std::string_view key, bool after) {
    path_.clear();
    BlockRef ref = root_->tree;
    while (ref.page != 0U) {
        std::shared_ptr<const Node> node;
        const Status st = store_->load_node(ref, &node);
        if (!st.ok()) {
            path_.clear();
            return st;
        }
        const std::size_t index = node->level == 0U ? node->bound(key, after) : node->child(key);
        ref = node->level == 0U ? BlockRef{} : node->ref(index);
        if (path_.size() > kMaxLevel) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "The tree of pages is too high");
        path_.push_back({std::move(node), index});
    }
    if (!path_.empty() && path_.back().index == path_.back().node->items.size()) return climb();
    return Status::Ok();
}

// To the first entry below a block
Status PageStore::Cursor::descend(BlockRef ref) {
    while (ref.page != 0U) {
        std::shared_ptr<const Node> node;
        const Status st = store_->load_node(ref, &node);
        if (!st.ok() || path_.size() > kMaxLevel) {
            path_.clear();
            return st.ok() ? Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "The tree of pages is too high") : st;
        }
        ref = node->level == 0U ? BlockRef{} : node->ref(0U);
        path_.push_back({std::move(node), 0U});
    }
    return Status::Ok();
}

// From the end of a leaf to the next one
Status PageStore::Cursor::climb() {
    path_.pop_back();
    while (!path_.empty() && path_.back().index + 1U == path_.back().node->items.size()) path_.pop_back();
    if (path_.empty()) return Status::Ok();
    return descend(path_.back().node->ref(++path_.back().index));
}

Status PageStore::Cursor::next() {
    if (path_.empty()) return Status::Ok();
    return ++path_.back().index == path_.back().node->items.size() ? climb() : Status::Ok();
}

std::string_view PageStore::Cursor::key() const { return path_.back().node->key(path_.back().index); }

Status PageStore::Cursor::value(PageValue *out_value) const {
    const auto &[node, index] = path_.back();
    const auto &item = node->items[index];
    if (item.own_block) return store_->load_value(node->ref(index), out_value);
    const std::uint8_t *bytes = node->raw.data() + item.value;
    *out_value = std::make_shared<const std::vector<std::uint8_t>>(bytes, bytes + item.value_bytes);
    return Status::Ok();
}

Status PageStore::check(const PageRootPtr &root, PageCheck *out_check) const {
    if (!root || out_check == nullptr) return invalid("Invalid PageStore::check arguments");
    *out_check = {};
    std::vector<std::pair<BlockRef, std::uint8_t>> open;
    if (root->tree.page != 0U) open.emplace_back(root->tree, kNode);
    if (root->free_list.page != 0U) open.emplace_back(root->free_list, kFreeList);
    while (!open.empty()) {
        const auto [ref, kind] = open.back();
        open.pop_back();
        ++out_check->blocks;
        Node node; // Always from the disk
        const Status st = read_block(ref, kind, &node.raw);
        if (!st.ok()) {
            if (st.code != UGARIT_ERR_CORRUPTION && st.code != UGARIT_ERR_KEY_MISMATCH) return st;
            out_check->damaged.push_back(st.message);
            continue;
        }
        if (kind != kNode) continue;
        if (!node.parse()) {
            out_check->damaged.push_back("Page " + std::to_string(ref.page) + " of " + path_ + " is damaged: the entries are wrong");
            continue;
        }
        if (node.level == 0U) out_check->entries += node.items.size();
        for (std::size_t i = 0; i < node.items.size(); ++i) {
            if (node.level != 0U) open.emplace_back(node.ref(i), kNode);
            else if (node.items[i].own_block) open.emplace_back(node.ref(i), kValue);
        }
    }
    if (out_check->damaged.empty() && out_check->entries != root->entries) {
        out_check->damaged.push_back("The number of entries in " + path_ + " is wrong");
    }
    return Status::Ok();
}

PageStoreStats PageStore::stats() const {
    const PageRootPtr now = root();
    const std::lock_guard lock(cache_mu_);
    PageStoreStats out = counters_;
    out.cache_limit = options_.cache_bytes;
    out.file_pages = file_pages_; // Smaller than in the root after shrink()
    out.free_pages = out.file_pages - std::min(out.file_pages, now->file_pages - now->free_pages);
    out.entries = now->entries;
    return out;
}

// ---- Opening ---------------------------------------------------------------

PageStore::~PageStore() {
    for (auto &[id, key] : keys_) ugarit_crypto_cleanse(key.bytes.data(), key.bytes.size());
}

Status PageStore::open(FileSystem &fs, const std::string &path, const ugarit_uuid_t &db_uuid, PageStoreOptions options,
                       const PageRoot *root, std::unique_ptr<PageStore> *out_store) {
    if (out_store == nullptr || path.empty()) return invalid("Invalid PageStore::open arguments");
    std::unique_ptr<PageStore> store(new PageStore());
    store->fs_ = &fs;
    store->path_ = path;
    store->db_uuid_ = db_uuid;
    store->options_ = std::move(options);
    store->shared_ = std::make_shared<Shared>();

    bool exists = false;
    Status st = fs.exists(path, &exists);
    if (!st.ok()) return st;
    if (!exists && root != nullptr) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "The page file " + path + " is missing");
    st = fs.open(path, {.read = true, .write = true, .create = !exists}, &store->file_);
    if (!st.ok()) return st;

    std::array<std::uint8_t, 32> header{};
    std::memcpy(header.data(), kFileMagic.data(), kFileMagic.size());
    std::memcpy(header.data() + 8, db_uuid.bytes, 16);
    put_le(header.data() + 24, static_cast<std::uint32_t>(PAGE_BYTES));
    put_le(header.data() + 28, ugarit_crc32c(0U, header.data(), 28));
    std::array<std::uint8_t, 32> found{};
    std::size_t bytes = 0;
    if (exists) {
        st = store->file_->pread(0U, found.data(), found.size(), &bytes);
        if (!st.ok()) return st;
    }
    if (root != nullptr) {
        if (bytes != found.size() || found != header) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Page 0 of " + path + " is damaged or belongs to another database");
        }
    } else if (found != header) { // A new file, or one whose first checkpoint was never finished
        std::vector<std::uint8_t> page(PAGE_BYTES);
        std::copy(header.begin(), header.end(), page.begin());
        st = store->file_->truncate(0U);
        if (st.ok()) st = store->file_->pwrite(0U, page.data(), page.size(), &bytes);
        if (st.ok()) st = store->file_->fsync();
        const auto slash = path.find_last_of("/\\");
        if (st.ok()) st = fs.sync_dir(slash == std::string::npos ? "." : path.substr(0, slash));
        if (!st.ok()) return st;
    }
    store->root_ = Shared::hold(store->shared_, root != nullptr ? *root : PageRoot{});
    if (root != nullptr) {
        st = store->read_free_list(*root);
        if (!st.ok()) return st;
    }
    *out_store = std::move(store);
    return Status::Ok();
}

} // namespace ugarit::framework

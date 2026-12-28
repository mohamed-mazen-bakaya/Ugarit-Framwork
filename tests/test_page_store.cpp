#include "ugarit/framework/lz.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/zstd.hpp"
#include "ugarit/framework/page_store.hpp"

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <iostream>
#include <map>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <vector>

using namespace ugarit::framework;

#define UGARIT_CHECK(cond)                                                              \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            std::cerr << "CHECK FAILED: " << #cond << " at " << __FILE__ << ":"        \
                      << __LINE__ << "\n";                                              \
            std::abort();                                                               \
        }                                                                               \
    } while (false)

namespace {

using Bytes = std::vector<std::uint8_t>;
using Model = std::map<std::string, Bytes>;
using Random = std::mt19937_64;

const std::string kPath = "/db/data.pages";
const ugarit_uuid_t kUuid{{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}};

void ok(const Status &st, int line) {
    if (st.ok()) return;
    std::cerr << "line " << line << ": " << st.format() << "\n";
    std::abort();
}
#define OK(...) ok(__VA_ARGS__, __LINE__)

PageStoreOptions options(std::uint8_t secret = 7, std::size_t cache = std::size_t{1} << 20U) {
    PageStoreOptions out;
    out.cache_bytes = cache;
    out.key = [secret](std::uint32_t id, PageKey *key) {
        key->id = id == 0U ? 1U : id;
        key->bytes.fill(secret);
        return Status::Ok();
    };
    return out;
}

// Without a value the key is removed.
using Changes = std::map<std::string, std::optional<Bytes>>;

PageRoot write(PageStore &store, const Changes &changes, bool compact = false, bool publish = true) {
    auto it = changes.begin();
    PageRoot root;
    OK(store.write([&](PageStore::Change *change, bool *end) {
        *end = it == changes.end();
        if (*end) return Status::Ok();
        change->key = it->first;
        if (it->second) change->value = std::make_shared<const Bytes>(*it->second);
        ++it;
        return Status::Ok();
    }, &root, compact ? PageRewrite::Compact : PageRewrite::None));
    if (publish) store.publish(root);
    return root;
}

void apply_changes(Model &model, const Changes &changes) {
    for (const auto &[key, value] : changes) {
        if (value) model[key] = *value;
        else model.erase(key);
    }
}

void compare(const PageStore &store, const PageRootPtr &root, const Model &model) {
    PageStore::Cursor cursor(store, root);
    OK(cursor.seek(""));
    for (const auto &[key, value] : model) {
        UGARIT_CHECK(cursor.valid() && cursor.key() == key);
        PageValue found;
        OK(cursor.value(&found));
        UGARIT_CHECK(*found == value);
        OK(cursor.next());
    }
    UGARIT_CHECK(!cursor.valid());
    UGARIT_CHECK(root->entries == model.size());
}

std::string random_key(Random &rng, std::size_t range) {
    std::string key = "k/" + std::to_string(rng() % range);
    if (rng() % 50U == 0U) key += std::string(rng() % 3000U, 'x');
    return key;
}

Bytes random_value(Random &rng) {
    const auto kind = rng() % 40U;
    const std::size_t size = kind == 0U ? rng() % 200000U : kind < 4U ? rng() % 9000U : rng() % 200U;
    Bytes out(size);
    const bool noise = rng() % 2U == 0U;
    for (std::size_t i = 0; i < size; ++i) out[i] = static_cast<std::uint8_t>(noise ? rng() : i / 16U);
    return out;
}

Changes random_changes(Random &rng, std::size_t count, std::size_t range, unsigned deletes) {
    Changes out;
    for (std::size_t i = 0; i < count; ++i) {
        out[random_key(rng, range)] = rng() % 10U < deletes ? std::nullopt : std::optional(random_value(rng));
    }
    return out;
}

void test_lz() {
    std::cout << "[C6] test_lz\n";
    Random rng(1);
    for (int round = 0; round < 3000; ++round) {
        Bytes raw(rng() % 3000U);
        const auto letters = 1U + rng() % 255U;
        for (auto &b : raw) b = static_cast<std::uint8_t>(rng() % letters);
        if (round % 7 == 0) raw.insert(raw.end(), 70000U, static_cast<std::uint8_t>(round));
        const Bytes packed = lz_compress(raw);
        Bytes back;
        UGARIT_CHECK(lz_decompress(packed, raw.size(), &back) && back == raw);
        UGARIT_CHECK(packed.size() <= raw.size() + raw.size() / 200U + 16U);
        // Damaged data is refused, or gives other bytes, but does nothing worse.
        Bytes damaged = packed;
        for (int i = 0; i < 3; ++i) damaged[rng() % damaged.size()] = static_cast<std::uint8_t>(rng());
        (void)lz_decompress(damaged, raw.size(), &back);
        damaged.resize(rng() % (damaged.size() + 1U));
        (void)lz_decompress(damaged, raw.size(), &back);
        if (!raw.empty()) UGARIT_CHECK(!lz_decompress(packed, raw.size() - 1U, &back));
        UGARIT_CHECK(!lz_decompress(packed, raw.size() + 1U, &back));
    }
}

void test_zstd() {
    std::cout << "[C6] test_zstd\n";
    Random rng(2);
    for (int round = 0; round < 1500; ++round) {
        Bytes raw(rng() % 3000U);
        const auto letters = 1U + rng() % 255U;
        for (auto &b : raw) b = static_cast<std::uint8_t>(rng() % letters);
        if (round % 7 == 0) raw.insert(raw.end(), 300000U, static_cast<std::uint8_t>(round));
        const Bytes packed = zstd_compress(raw);
        Bytes back;
        UGARIT_CHECK(zstd_decompress(packed, raw.size(), &back) && back == raw);
        UGARIT_CHECK(zstd_decompress(packed, raw.size() + 5000U, &back) && back == raw);
        if (!raw.empty()) UGARIT_CHECK(!zstd_decompress(packed, raw.size() - 1U, &back));
        // Two frames, and then one without its end
        Bytes twice = packed;
        twice.insert(twice.end(), packed.begin(), packed.end());
        UGARIT_CHECK(zstd_decompress(twice, raw.size() * 2U, &back) && back.size() == raw.size() * 2U);
        twice.pop_back();
        UGARIT_CHECK(!zstd_decompress(twice, raw.size() * 2U, &back));
        Bytes damaged = packed;
        for (int i = 0; i < 3; ++i) damaged[rng() % damaged.size()] = static_cast<std::uint8_t>(rng());
        if (zstd_decompress(damaged, 1U << 20U, &back)) UGARIT_CHECK(back.size() <= 1U << 20U);
    }
    Bytes back;
    UGARIT_CHECK(!zstd_decompress({}, 100U, &back));
    // Compressed backups are built again from the content, so lz_compress must give the same bytes in every version.
    Bytes raw;
    std::uint32_t state = 7U;
    for (int i = 0; i < 200000; ++i) {
        state = state * 1664525U + 1013904223U;
        raw.push_back(static_cast<std::uint8_t>("ugarit db"[(state >> 24U) % (1U + (state >> 16U) % 9U)]));
    }
    const Bytes packed = lz_compress(raw);
    UGARIT_CHECK(packed.size() == 145321U && ugarit_crc32c(0U, packed.data(), packed.size()) == 3930416392U);
}

template <std::uint64_t seed> void test_random_changes() {
    std::cout << "[C6] test_random_changes, seed " << seed << "\n";
    {
        Random rng(seed);
        FaultFileSystem fs;
        OK(fs.create_directories("/db"));
        std::unique_ptr<PageStore> store;
        auto opts = options();
        if (seed % 3U == 0U) opts.compress = false;
        if (seed % 3U == 1U) opts.key = nullptr;
        OK(PageStore::open(fs, kPath, kUuid, opts, nullptr, &store));
        Model model;
        std::vector<std::pair<PageRootPtr, Model>> readers;
        PageRoot root;
        for (int round = 0; round < 40; ++round) {
            const unsigned deletes = round % 10 == 9 ? 10U : round % 4 == 3 ? 7U : 2U;
            const auto changes = random_changes(rng, 1U + rng() % (round % 5 == 0 ? 3000U : 60U), 4000U, deletes);
            root = write(*store, changes, round % 13 == 12);
            apply_changes(model, changes);
            if (round % 3 == 0) readers.emplace_back(store->root(), model);
            if (readers.size() > 4U) readers.erase(readers.begin() + static_cast<std::ptrdiff_t>(rng() % readers.size()));
            compare(*store, store->root(), model);
            for (const auto &[old, state] : readers) compare(*store, old, state);
            for (int i = 0; i < 50; ++i) {
                const std::string key = random_key(rng, 4000U);
                PageValue value;
                OK(store->get(store->root(), key, &value));
                const auto it = model.find(key);
                UGARIT_CHECK((it != model.end()) == static_cast<bool>(value) && (!value || *value == it->second));
                PageStore::Cursor cursor(*store, store->root());
                const bool after = i % 2 == 0;
                OK(cursor.seek(key, after));
                const auto bound = after ? model.upper_bound(key) : model.lower_bound(key);
                UGARIT_CHECK(cursor.valid() == (bound != model.end()) && (!cursor.valid() || cursor.key() == bound->first));
            }
            if (round % 8 == 7) { // Another start
                readers.clear();
                store.reset();
                OK(PageStore::open(fs, kPath, kUuid, opts, &root, &store));
                compare(*store, store->root(), model);
            }
            PageCheck found;
            OK(store->check(store->root(), &found));
            UGARIT_CHECK(found.damaged.empty() && found.entries == model.size());
            UGARIT_CHECK(store->stats().cache_bytes <= opts.cache_bytes);
        }
        Changes all;
        for (const auto &[key, value] : model) all[key] = std::nullopt;
        write(*store, all);
        compare(*store, store->root(), {});
    }
}

void test_file_does_not_grow() {
    std::cout << "[C6] test_file_does_not_grow\n";
    FaultFileSystem fs;
    OK(fs.create_directories("/db"));
    std::unique_ptr<PageStore> store;
    OK(PageStore::open(fs, kPath, kUuid, options(), nullptr, &store));
    Changes fill, clear;
    Random rng(3);
    for (int i = 0; i < 20000; ++i) {
        const std::string key = "row/" + std::to_string(i);
        Bytes value(100);
        for (auto &b : value) b = static_cast<std::uint8_t>(rng());
        fill[key] = value;
        clear[key] = std::nullopt;
    }
    write(*store, fill);
    write(*store, clear);
    write(*store, fill);
    const auto once = store->root()->file_pages;
    for (int i = 0; i < 10; ++i) {
        write(*store, clear);
        write(*store, fill);
    }
    UGARIT_CHECK(store->root()->file_pages <= once + once / 10U);

    // The file gets smaller when most rows are gone.
    Changes most(clear.begin(), std::prev(clear.end(), 500));
    write(*store, most);
    for (int i = 0; i < 3; ++i) {
        write(*store, {}, true);
        OK(store->shrink());
    }
    const PageRoot root = write(*store, {});
    std::unique_ptr<FileHandle> file;
    OK(fs.open(kPath, {}, &file));
    std::uint64_t bytes = 0;
    OK(file->file_size(&bytes));
    UGARIT_CHECK(bytes < once * PAGE_BYTES / 10U);
    store.reset();
    OK(PageStore::open(fs, kPath, kUuid, options(), &root, &store));
    Model left;
    for (auto it = std::prev(fill.end(), 500); it != fill.end(); ++it) left[it->first] = *it->second;
    compare(*store, store->root(), left);
    write(*store, fill);
    apply_changes(left, fill);
    compare(*store, store->root(), left);
}

// Power fails at any moment. The root that was stored last still has all its data.
void test_power_loss() {
    std::cout << "[C6] test_power_loss\n";
    for (std::uint64_t seed = 1; seed <= 60U; ++seed) {
        Random rng(seed);
        FaultFileSystem fs;
        OK(fs.create_directories("/db"));
        OK(fs.sync_dir("/"));
        std::unique_ptr<PageStore> store;
        OK(PageStore::open(fs, kPath, kUuid, options(), nullptr, &store));
        Model model;
        PageRoot root;
        for (int round = 0; round < 6; ++round) {
            const auto changes = random_changes(rng, 200U, 500U, 3U);
            root = write(*store, changes);
            apply_changes(model, changes);
        }
        // Written in full but not published, or stopped by an error on the way
        const auto lost = random_changes(rng, 300U, 500U, 3U);
        if (seed % 2U == 0U) {
            (void)write(*store, lost, false, false);
        } else {
            fs.inject_fault(seed % 4U == 1U ? FaultOp::PWRITE : FaultOp::FSYNC, seed % 4U == 1U ? 1U + rng() % 20U : 1U);
            auto it = lost.begin();
            PageRoot next;
            const Status st = store->write([&](PageStore::Change *change, bool *end) {
                *end = it == lost.end();
                if (*end) return Status::Ok();
                change->key = it->first;
                if (it->second) change->value = std::make_shared<const Bytes>(*it->second);
                ++it;
                return Status::Ok();
            }, &next);
            UGARIT_CHECK(!st.ok());
            fs.clear_faults();
            compare(*store, store->root(), model);
            if (seed % 8U == 1U) { // It goes on without a restart, and loses no pages.
                root = write(*store, lost);
                apply_changes(model, lost);
                compare(*store, store->root(), model);
            }
        }
        store.reset();
        fs.simulate_random_crash(seed);
        OK(PageStore::open(fs, kPath, kUuid, options(), &root, &store));
        compare(*store, store->root(), model);
        root = write(*store, lost);
        apply_changes(model, lost);
        compare(*store, store->root(), model);
    }
}

void test_damage_and_keys() {
    std::cout << "[C6] test_damage_and_keys\n";
    FaultFileSystem fs;
    OK(fs.create_directories("/db"));
    std::unique_ptr<PageStore> store;
    OK(PageStore::open(fs, kPath, kUuid, options(), nullptr, &store));
    Changes fill;
    const std::string secret = "a sentence nobody may find in the file";
    for (int i = 0; i < 3000; ++i) fill["row/" + std::to_string(i)] = Bytes(secret.begin(), secret.end());
    fill["large"] = Bytes(50000, 'z');
    const PageRoot root = write(*store, fill);
    store.reset();

    std::unique_ptr<FileHandle> file;
    OK(fs.open(kPath, {.read = true, .write = true}, &file));
    std::uint64_t size = 0;
    OK(file->file_size(&size));
    Bytes all(size);
    OK(file->pread(0, all.data(), all.size()));
    UGARIT_CHECK(std::search(all.begin(), all.end(), secret.begin(), secret.end()) == all.end());
    UGARIT_CHECK(std::search(all.begin(), all.end(), secret.begin(), secret.begin() + 10) == all.end());

    const auto read_all = [&](const PageStoreOptions &opts, std::string *message) {
        std::unique_ptr<PageStore> other;
        Status st = PageStore::open(fs, kPath, kUuid, opts, &root, &other);
        if (st.ok()) {
            PageStore::Cursor cursor(*other, other->root());
            st = cursor.seek("");
            while (st.ok() && cursor.valid()) {
                PageValue value;
                st = cursor.value(&value);
                if (st.ok()) {
                    UGARIT_CHECK(*value == *fill.at(std::string(cursor.key())));
                    st = cursor.next();
                }
            }
        }
        *message = st.message;
        return st.code;
    };
    std::string message;
    UGARIT_CHECK(read_all(options(), &message) == UGARIT_OK);
    UGARIT_CHECK(read_all(options(8), &message) == UGARIT_ERR_KEY_MISMATCH);
    PageStoreOptions plain = options();
    plain.key = nullptr;
    UGARIT_CHECK(read_all(plain, &message) == UGARIT_ERR_CORRUPTION);

    // The bytes that hold data: the start of the file, and the header and contents of every block.
    std::vector<bool> used(size, false);
    std::fill_n(used.begin(), 32, true);
    std::size_t used_bytes = 32U;
    for (std::size_t at = PAGE_BYTES; at < size; at += PAGE_BYTES) {
        if (std::string(all.begin() + static_cast<std::ptrdiff_t>(at), all.begin() + static_cast<std::ptrdiff_t>(at) + 4) != "UGPG") continue;
        const std::size_t length = 72U + (all[at + 28U] | std::size_t{all[at + 29U]} << 8U | std::size_t{all[at + 30U]} << 16U);
        UGARIT_CHECK(at + length <= size);
        std::fill_n(used.begin() + static_cast<std::ptrdiff_t>(at), length, true);
        used_bytes += length;
    }
    // A changed byte in them is always found. One elsewhere changes nothing.
    Random rng(5);
    std::size_t noticed = 0;
    for (int i = 0; i < 400; ++i) {
        const std::uint64_t at = i < 32 ? static_cast<std::uint64_t>(i) : rng() % size;
        const std::uint8_t changed = static_cast<std::uint8_t>(all[at] ^ (1U << (rng() % 8U)));
        OK(file->pwrite(at, &changed, 1));
        const auto code = read_all(options(), &message);
        if ((code != UGARIT_OK) != used[at]) std::cerr << "byte " << at << " of " << size << ": " << message << "\n";
        UGARIT_CHECK((code != UGARIT_OK) == used[at]);
        if (code != UGARIT_OK) {
            UGARIT_CHECK(code == UGARIT_ERR_CORRUPTION && (at < 32U || message.starts_with("Page ")));
            ++noticed;
        }
        OK(file->pwrite(at, &all[at], 1));
    }
    std::cout << "  " << used_bytes << " of " << size << " bytes hold data, " << noticed << " of 400 changes were in them\n";
    UGARIT_CHECK(noticed > 50U);

    // A page that is whole but stands at a wrong place, or an old one that came back
    std::unique_ptr<PageStore> again;
    OK(PageStore::open(fs, kPath, kUuid, options(), &root, &again));
    OK(file->pwrite(root.tree.page * PAGE_BYTES, all.data() + PAGE_BYTES * (root.tree.page == 1U ? 2U : 1U), PAGE_BYTES));
    PageCheck found;
    OK(again->check(again->root(), &found));
    UGARIT_CHECK(found.damaged.size() == 1U);
    ugarit_uuid_t other = kUuid;
    other.bytes[0] = 99;
    UGARIT_CHECK(PageStore::open(fs, kPath, other, options(), &root, &again).code == UGARIT_ERR_CORRUPTION);
}

void test_new_key() {
    std::cout << "[C6] test_new_key\n";
    FaultFileSystem fs;
    OK(fs.create_directories("/db"));
    std::uint32_t newest = 1;
    std::set<std::uint32_t> known{1};
    PageStoreOptions opts;
    opts.key = [&](std::uint32_t id, PageKey *key) {
        id = id == 0U ? newest : id;
        if (!known.contains(id)) return Status::Error(UGARIT_ERR_KEY_MISMATCH, StatusDetail::KEY_NOT_FOUND, "No key");
        key->id = id;
        key->bytes.fill(static_cast<std::uint8_t>(id * 37U));
        return Status::Ok();
    };
    std::unique_ptr<PageStore> store;
    OK(PageStore::open(fs, kPath, kUuid, opts, nullptr, &store));
    Changes fill;
    for (int i = 0; i < 4000; ++i) fill["row/" + std::to_string(i)] = Bytes(static_cast<std::size_t>(i % 900), static_cast<std::uint8_t>(i));
    for (int i = 0; i < 30; ++i) fill["large/" + std::to_string(i)] = Bytes(30000U + static_cast<std::size_t>(i), static_cast<std::uint8_t>(i));
    Model model;
    apply_changes(model, fill);
    PageRoot root = write(*store, fill);
    // With the new key only what changes is written, unless everything is.
    newest = 2;
    known.insert(2);
    for (const bool all : {false, true}) {
        const Changes change{{"row/5", Bytes(10, 5)}};
        apply_changes(model, change);
        auto it = change.begin();
        OK(store->write([&](PageStore::Change *out, bool *end) {
            *end = it == change.end();
            if (!*end) *out = {it->first, std::make_shared<const Bytes>(*it->second)}, ++it;
            return Status::Ok();
        }, &root, all ? PageRewrite::Everything : PageRewrite::None));
        store->publish(root);
        compare(*store, store->root(), model);
        known = {2};
        std::unique_ptr<PageStore> other;
        Status st = PageStore::open(fs, kPath, kUuid, opts, &root, &other);
        PageCheck found;
        if (st.ok()) st = other->check(other->root(), &found);
        if (all) {
            OK(st);
            UGARIT_CHECK(found.damaged.empty() && found.entries == model.size());
        } else {
            UGARIT_CHECK(!st.ok() || !found.damaged.empty());
        }
        known = {1, 2};
    }
}

void test_readers_and_writer() {
    std::cout << "[C6] test_readers_and_writer\n";
    FaultFileSystem fs;
    OK(fs.create_directories("/db"));
    std::unique_ptr<PageStore> store;
    OK(PageStore::open(fs, kPath, kUuid, options(7, 100000), nullptr, &store));
    // Every state has one number in all its values.
    const auto state = [](int number) {
        Changes out;
        for (int i = 0; i < 1500; ++i) out["row/" + std::to_string(i)] = Bytes(30U + static_cast<std::size_t>(i % 50), static_cast<std::uint8_t>(number));
        return out;
    };
    write(*store, state(0));
    std::atomic<bool> stop{false};
    std::vector<std::thread> readers;
    for (int t = 0; t < 3; ++t) {
        readers.emplace_back([&] {
            while (!stop) {
                const auto root = store->root();
                PageStore::Cursor cursor(*store, root);
                OK(cursor.seek(""));
                std::set<std::uint8_t> numbers;
                std::size_t count = 0;
                for (; cursor.valid(); ++count) {
                    PageValue value;
                    OK(cursor.value(&value));
                    numbers.insert(value->front());
                    OK(cursor.next());
                }
                UGARIT_CHECK(count == 1500U && numbers.size() == 1U);
            }
        });
    }
    for (int i = 1; i < 40; ++i) write(*store, state(i));
    stop = true;
    for (auto &reader : readers) reader.join();
}

} // namespace

// Without an argument every test runs. An argument names the one to run.
int main(int argc, char **argv) {
    const std::pair<std::string, void (*)()> tests[] = {
        {"lz", test_lz},
        {"zstd", test_zstd},
        {"random_changes_1", test_random_changes<1>},
        {"random_changes_2", test_random_changes<2>},
        {"random_changes_3", test_random_changes<3>},
        {"random_changes_4", test_random_changes<4>},
        {"random_changes_5", test_random_changes<5>},
        {"random_changes_6", test_random_changes<6>},
        {"file_does_not_grow", test_file_does_not_grow},
        {"power_loss", test_power_loss},
        {"damage_and_keys", test_damage_and_keys},
        {"new_key", test_new_key},
        {"readers_and_writer", test_readers_and_writer},
    };
    bool any = false;
    for (const auto &[name, run] : tests) {
        if (argc > 1 && name != argv[1]) continue;
        any = true;
        run();
    }
    UGARIT_CHECK(any);
    std::cout << "[C6] ALL TESTS PASSED\n";
    return 0;
}

#include "ugarit/framework/backup_store.hpp"
#include "ugarit/framework/checkpoint.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/page_store.hpp"
#include "ugarit/framework/wal.hpp"

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <random>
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
using Random = std::mt19937_64;

const std::string kDir = "/db";
const ugarit_uuid_t kUuid{{9, 8, 7, 6, 5, 4, 3, 2, 1, 10, 11, 12, 13, 14, 15, 16}};

void ok(const Status &st, int line) {
    if (st.ok()) return;
    std::cerr << "line " << line << ": " << st.format() << "\n";
    std::abort();
}
#define OK(...) ok(__VA_ARGS__, __LINE__)

Bytes text(const std::string &s) { return {s.begin(), s.end()}; }

// A database without SQL: log, checkpoint and page file
struct Db {
    FaultFileSystem &fs;
    std::unique_ptr<LocalKeyStore> keys;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<MvccStore> store;
    std::size_t replayed = 0;
    std::string folder;

    explicit Db(FaultFileSystem &files, bool fresh = false, std::size_t cache = 200000U, const std::string &dir = kDir) : fs(files), folder(dir) {
        const auto new_keys = [&] { return std::make_unique<LocalKeyStore>(&fs, folder, KeyStoreProtection::FILE_0600); };
        keys = new_keys();
        WalConfig config;
        config.new_format_version = 2U;
        if (fresh) OK(WalEngine::init_fresh(&fs, keys.get(), folder, kUuid, config));
        keys = new_keys();
        wal = std::make_unique<WalEngine>();
        WalRecoveryResult found;
        OK(wal->open(&fs, keys.get(), folder, {}, &found));
        UGARIT_CHECK(found.manifest.format_version == 2U);
        store = std::make_unique<MvccStore>();
        const auto key_for = [this](const char *purpose) {
            return [this, purpose](std::uint32_t id, PageKey *out) {
                out->id = id == 0U ? wal->manifest().active_key_id : id;
                std::array<std::uint8_t, 32> master{};
                const Status st = keys->get_master_key(out->id, &master);
                return st.ok() ? LocalKeyStore::derive_data_key(master, kUuid, purpose, &out->bytes) : st;
            };
        };
        store->set_log_key(key_for("UGARIT-LOG-DATA"));
        PageCheckpoint checkpoint;
        const bool known = found.manifest.checkpoint_lsn != 0U;
        if (known) {
            Bytes payload;
            OK(CheckpointStore::load_checkpoint(fs, folder, nullptr, &payload));
            OK(PageCheckpoint::decode(payload, &checkpoint));
        }
        PageStoreOptions options;
        options.cache_bytes = cache;
        options.key = key_for("UGARIT-PAGES");
        std::unique_ptr<PageStore> pages;
        OK(PageStore::open(fs, folder + "/" + CheckpointStore::format_pages_filename(found.manifest.generation_id), kUuid, options, known ? &checkpoint.root : nullptr, &pages));
        OK(store->attach_pages(std::move(pages), known ? &checkpoint : nullptr));
        replayed = found.records.size();
        OK(store->replay_wal_records(found.records));
        store->attach_wal(wal.get());
    }

    void checkpoint(bool compact = false) {
        // Read once, because other threads can write meanwhile.
        const std::uint64_t applied = store->applied_wal_lsn();
        if (applied == wal->manifest().checkpoint_lsn) {
            // The root on disk stays the newest one.
            PageCheckpoint same;
            same.wal_lsn = applied;
            UGARIT_CHECK(CheckpointStore::create_checkpoint(fs, folder, same.wal_lsn, same.encode(), nullptr, wal.get()).code == UGARIT_ERR_ALREADY_EXISTS);
            return;
        }
        PageCheckpoint next;
        OK(store->write_pages(&next, compact ? PageRewrite::Compact : PageRewrite::None));
        OK(CheckpointStore::create_checkpoint(fs, folder, next.wal_lsn, next.encode(), nullptr, wal.get()));
        store->publish_pages(next);
    }
};

struct Pair {
    MvccTransaction a, b;
};

bool same_rows(const std::vector<MvccRow> &x, const std::vector<MvccRow> &y) {
    return std::equal(x.begin(), x.end(), y.begin(), y.end(), [](const auto &l, const auto &r) { return l.key == r.key && l.value == r.value; });
}

// The same work on a store with pages and on one in memory only gives the same results.
template <std::uint64_t seed> void test_same_as_memory() {
    std::cout << "[C6] test_same_as_memory, seed " << seed << "\n";
    Random rng(seed);
    FaultFileSystem fs;
    OK(fs.create_directories(kDir));
    auto db = std::make_unique<Db>(fs, true);
    MvccStore plain;
    std::vector<std::unique_ptr<Pair>> open;
    const auto key = [&] { return "t/" + std::to_string(rng() % 7U) + "/" + std::to_string(rng() % (rng() % 3U == 0U ? 5U : 300U)); };
    std::size_t refused = 0, checkpoints = 0, restarts = 0, splits = 0;
    for (int step = 0; step < 6000; ++step) {
        if (open.size() < 5U && rng() % 4U == 0U) {
            open.push_back(std::make_unique<Pair>());
            OK(db->store->begin(&open.back()->a));
            OK(plain.begin(&open.back()->b));
        }
        const auto what = rng() % 100U;
        if (what == 0U) {
            db->checkpoint(rng() % 5U == 0U);
            if (rng() % 3U == 0U) OK(db->store->pages()->shrink());
            ++checkpoints;
        } else if (what == 1U && rng() % 3U == 0U) {
            open.clear();
            if (rng() % 2U == 0U) OK(db->wal->clean_shutdown());
            db.reset();
            if (rng() % 2U == 0U) fs.simulate_random_crash(rng());
            db = std::make_unique<Db>(fs);
            ++restarts;
        }
        if (open.empty()) continue;
        const std::size_t at = rng() % open.size();
        auto &[a, b] = *open[at];
        if (what < 40U) {
            const auto k = key();
            Status x, y;
            if (rng() % 3U == 0U) {
                x = db->store->del(a, k);
                y = plain.del(b, k);
            } else {
                Bytes value(rng() % 20U == 0U ? rng() % 9000U : rng() % 60U);
                for (auto &v : value) v = static_cast<std::uint8_t>(rng());
                x = db->store->put(a, k, value);
                y = plain.put(b, k, value);
            }
            UGARIT_CHECK(x.code == y.code);
            refused += x.ok() ? 0U : 1U;
        } else if (what < 45U) {
            const auto k = key();
            UGARIT_CHECK(db->store->guard_key(a, k).code == plain.guard_key(b, k).code);
        } else if (what < 50U) {
            const auto k = key();
            const auto mode = rng() % 2U == 0U ? LockMode::SHARE : LockMode::EXCLUSIVE;
            UGARIT_CHECK(db->store->lock_key(a, k, mode).code == plain.lock_key(b, k, mode).code);
        } else if (what < 53U && !a.has_writes()) {
            OK(db->store->refresh(a));
            OK(plain.refresh(b));
        } else if (what < 75U) {
            for (int i = 0; i < 10; ++i) {
                const auto k = key();
                bool in_a = false, in_b = false;
                Bytes x, y;
                OK(db->store->get(a, k, &in_a, &x));
                OK(plain.get(b, k, &in_b, &y));
                UGARIT_CHECK(in_a == in_b && x == y);
            }
        } else if (what < 85U) {
            std::vector<MvccRow> x, y;
            const auto prefix = rng() % 5U == 0U ? std::string("t/") : "t/" + std::to_string(rng() % 8U) + "/";
            const std::string after = rng() % 2U == 0U ? "" : prefix + std::to_string(rng() % 300U);
            const std::size_t limit = rng() % 3U == 0U ? static_cast<std::size_t>(-1) : rng() % 400U;
            OK(db->store->scan_prefix_page(a, prefix, after, limit, &x));
            OK(plain.scan_prefix_page(b, prefix, after, limit, &y));
            UGARIT_CHECK(same_rows(x, y));
            const auto from = key(), to = key();
            OK(db->store->scan(a, from, rng() % 4U == 0U ? "" : to, &x));
            OK(plain.scan(b, from, "", &y));
            std::erase_if(y, [&](const auto &row) { return !x.empty() && row.key > x.back().key; });
            if (!x.empty()) UGARIT_CHECK(same_rows(x, y));
            // The parts of a range have all its rows.
            const std::string first = rng() % 2U == 0U ? "t/" : from, last = rng() % 2U == 0U ? "t0" : to;
            const std::size_t rows = 1U + rng() % 100U;
            for (auto *side : {db->store.get(), &plain}) {
                const auto &tx = side == &plain ? b : a;
                std::vector<MvccRow> all, part;
                OK(side->scan(tx, first, last, &x));
                for (std::string start = first, next; ; start = next) {
                    OK(side->split(tx, start, last, rows, &next));
                    UGARIT_CHECK(next.empty() || (next > start && next < last));
                    OK(side->scan(tx, start, next.empty() ? last : next, &part));
                    if (side == &plain && !next.empty()) UGARIT_CHECK(part.size() <= 2U * rows);
                    all.insert(all.end(), part.begin(), part.end());
                    if (next.empty()) break;
                    ++splits;
                }
                UGARIT_CHECK(same_rows(all, x));
            }
        } else {
            if (what < 93U) {
                const Status x = db->store->commit(a), y = plain.commit(b);
                UGARIT_CHECK(x.ok() && y.ok());
            } else {
                db->store->abort(a);
                plain.abort(b);
            }
            open.erase(open.begin() + static_cast<std::ptrdiff_t>(at));
        }
    }
    open.clear();
    db->checkpoint();
    // All is on disk, so nothing stays in memory.
    UGARIT_CHECK(db->store->total_version_count() == 0U && db->store->version_bytes() == 0U);
    PageCheck found;
    OK(db->store->pages()->check(db->store->pages()->root(), &found));
    UGARIT_CHECK(found.damaged.empty());
    UGARIT_CHECK(splits != 0U);
    std::cout << "  " << checkpoints << " checkpoints, " << restarts << " restarts, " << refused << " refused writes\n";
    UGARIT_CHECK(checkpoints > 20U && restarts > 5U && refused > 20U);
}

void test_old_readers_keep_their_state() {
    std::cout << "[C6] test_old_readers_keep_their_state\n";
    FaultFileSystem fs;
    OK(fs.create_directories(kDir));
    Db db(fs, true);
    MvccTransaction old, tx;
    OK(db.store->begin(&tx));
    OK(db.store->put(tx, "a", text("1")));
    OK(db.store->put(tx, "b", text("1")));
    OK(db.store->commit(tx));
    db.checkpoint();
    UGARIT_CHECK(db.store->total_version_count() == 0U);
    OK(db.store->begin(&old));
    OK(db.store->begin(&tx));
    OK(db.store->put(tx, "a", text("2")));
    OK(db.store->del(tx, "b"));
    OK(db.store->commit(tx));
    OK(db.store->prune());
    db.checkpoint();
    db.checkpoint();
    std::vector<MvccRow> rows;
    OK(db.store->scan_prefix(old, "", &rows));
    UGARIT_CHECK(rows.size() == 2U && rows[0].value == text("1") && rows[1].value == text("1"));
    // The old reader cannot write over the newer value.
    UGARIT_CHECK(db.store->put(old, "a", text("3")).code == UGARIT_ERR_STALE_SNAPSHOT);
    db.store->abort(old);
    UGARIT_CHECK(db.store->total_version_count() == 0U);
    OK(db.store->begin(&tx));
    OK(db.store->scan_prefix(tx, "", &rows));
    UGARIT_CHECK(rows.size() == 1U && rows[0].value == text("2"));
    // The next writer to a key that is only on disk also sees who guards it.
    MvccTransaction other;
    OK(db.store->begin(&other));
    OK(db.store->guard_key(tx, "a"));
    UGARIT_CHECK(db.store->put(other, "a", text("4")).code == UGARIT_ERR_WRITE_BUSY);
    OK(db.store->put(tx, "c", text("5")));
    OK(db.store->commit(tx));
    UGARIT_CHECK(db.store->put(other, "a", text("4")).code == UGARIT_ERR_STALE_SNAPSHOT);
}

// More than one batch of the log can hold. All of it counts, or nothing.
template <int fail_at> void test_large_transaction() {
    std::cout << "[C6] test_large_transaction, fault " << fail_at << "\n";
    constexpr int kRows = 5000; // 50 MB
    {
        FaultFileSystem fs;
        OK(fs.create_directories(kDir));
        auto db = std::make_unique<Db>(fs, true);
        MvccTransaction tx;
        OK(db->store->begin(&tx));
        OK(db->store->put(tx, "row/0", text("before")));
        OK(db->store->commit(tx));
        OK(db->store->begin(&tx));
        for (int i = 0; i < kRows; ++i) OK(db->store->put(tx, "row/" + std::to_string(i), Bytes(10000U, static_cast<std::uint8_t>(i))));
        if (fail_at != 0) fs.inject_fault(FaultOp::PWRITE, static_cast<std::uint32_t>(fail_at * 2 - 1));
        const Status st = db->store->commit(tx);
        UGARIT_CHECK(st.ok() == (fail_at == 0));
        tx = {};
        fs.clear_faults();
        db.reset();
        fs.simulate_power_loss();
        db = std::make_unique<Db>(fs);
        OK(db->store->begin(&tx));
        std::vector<MvccRow> rows;
        OK(db->store->scan_prefix(tx, "row/", &rows));
        UGARIT_CHECK(rows.size() == (fail_at == 0 ? static_cast<std::size_t>(kRows) : 1U));
        if (fail_at != 0) UGARIT_CHECK(rows[0].value == text("before"));
        // The next transactions are not mixed up with what is left of it.
        OK(db->store->put(tx, "row/1", text("after")));
        OK(db->store->commit(tx));
        db.reset();
        fs.simulate_power_loss();
        db = std::make_unique<Db>(fs);
        OK(db->store->begin(&tx));
        OK(db->store->scan_prefix(tx, "row/", &rows));
        UGARIT_CHECK(rows.size() == (fail_at == 0 ? static_cast<std::size_t>(kRows) : 2U));
        UGARIT_CHECK(rows[1].key == "row/1" && rows[1].value == text("after"));
        tx = {};
    }
}

void test_nothing_readable_in_files() {
    std::cout << "[C6] test_nothing_readable_in_files\n";
    FaultFileSystem fs;
    OK(fs.create_directories(kDir));
    const std::string key = "customer/Yasmin", value = "lives in Lattakia";
    auto db = std::make_unique<Db>(fs, true);
    const auto search = [&] {
        std::vector<std::string> names;
        OK(fs.list_dir(kDir, &names));
        UGARIT_CHECK(names.size() >= 4U);
        for (const auto &name : names) {
            std::unique_ptr<FileHandle> file;
            OK(fs.open(kDir + "/" + name, {}, &file));
            std::uint64_t size = 0;
            OK(file->file_size(&size));
            Bytes all(size);
            OK(file->pread(0U, all.data(), all.size()));
            for (const auto &what : {key, value}) {
                UGARIT_CHECK(std::search(all.begin(), all.end(), what.begin(), what.end()) == all.end());
            }
        }
    };
    MvccTransaction tx;
    OK(db->store->begin(&tx));
    OK(db->store->put(tx, key, text(value)));
    OK(db->store->commit(tx));
    search();
    // A new key for the log and the pages, also in the middle of the log
    OK(db->wal->rotate_active_key());
    OK(db->store->begin(&tx));
    OK(db->store->put(tx, key + "/2", text(value)));
    OK(db->store->commit(tx));
    db.reset();
    db = std::make_unique<Db>(fs);
    db->checkpoint();
    OK(db->store->begin(&tx));
    OK(db->store->del(tx, key + "/2"));
    OK(db->store->commit(tx));
    search();
    db.reset();
    db = std::make_unique<Db>(fs);
    OK(db->store->begin(&tx));
    std::vector<MvccRow> rows;
    OK(db->store->scan_prefix(tx, "customer/", &rows));
    UGARIT_CHECK(rows.size() == 1U && rows[0].value == text(value));
}

void check_backup_and_restore(bool compress) {
    FaultFileSystem fs;
    for (const char *dir : {"/db", "/backup", "/restored"}) OK(fs.create_directories(dir));
    PassphraseKeyProvider passphrase("a passphrase for the test", UGARIT_PBKDF2_MIN_ITERATIONS);
    PassphraseKeyProvider wrong("another one", UGARIT_PBKDF2_MIN_ITERATIONS);
    auto db = std::make_unique<Db>(fs, true);
    const auto fill = [&](int number) {
        MvccTransaction tx;
        OK(db->store->begin(&tx));
        for (int i = 0; i < 500; ++i) OK(db->store->put(tx, "row/" + std::to_string(i), Bytes(300U, static_cast<std::uint8_t>(number))));
        OK(db->store->put(tx, "number/" + std::to_string(number), text("x")));
        OK(db->store->commit(tx));
    };
    const auto expect = [](Db &some, int number, std::size_t numbers) {
        MvccTransaction tx;
        OK(some.store->begin(&tx));
        std::vector<MvccRow> rows;
        OK(some.store->scan_prefix(tx, "row/", &rows));
        UGARIT_CHECK(rows.size() == 500U);
        for (const auto &row : rows) UGARIT_CHECK(row.value == Bytes(300U, static_cast<std::uint8_t>(number)));
        OK(some.store->scan_prefix(tx, "number/", &rows));
        UGARIT_CHECK(rows.size() == numbers);
    };
    const auto backup = [&](BackupManifest *out) {
        return BackupStore::create_backup(fs, db->wal.get(), kDir, "/backup", *db->keys, &passphrase, "kek", {.now_epoch_s = 1U, .compress = compress}, out);
    };
    const auto at = [](std::uint64_t now) {
        RestoreOptions options;
        options.now_epoch_s = now;
        return options;
    };
    BackupManifest manifest;
    // Before the first checkpoint there are no pages.
    fill(1);
    OK(backup(&manifest));
    UGARIT_CHECK(manifest.pages_file.empty() && manifest.format_version == 2U);
    RestoreResult result;
    OK(BackupStore::restore(fs, "/backup", "/restored", &passphrase, at(1U), &result));
    expect(*std::make_unique<Db>(fs, false, 200000U, "/restored"), 1, 1U);

    db->checkpoint();
    OK(db->wal->rotate_active_key()); // Pages and log have different keys now.
    fill(2);
    OK(backup(&manifest));
    UGARIT_CHECK(!manifest.pages_file.empty());
    UGARIT_CHECK(compress ? manifest.pages_packed_bytes != 0U && manifest.pages_packed_bytes < manifest.pages_bytes / 2U : manifest.pages_packed_bytes == 0U);
    const std::string first = manifest.pages_file;
    fill(3);
    db->checkpoint();
    fill(4);
    OK(backup(&manifest));
    bool exists = true;
    OK(fs.exists("/backup/" + first, &exists));
    UGARIT_CHECK(!exists && manifest.pages_file != first);
    OK(BackupStore::verify(fs, "/backup", &passphrase, nullptr));
    UGARIT_CHECK(BackupStore::restore(fs, "/backup", "/restored", &wrong, at(2U), &result).code == UGARIT_ERR_KEY_MISMATCH);
    fill(5);
    db->checkpoint();
    // Into another folder, over an older restore, and over the database itself
    OK(BackupStore::restore(fs, "/backup", "/restored", &passphrase, at(2U), &result));
    db.reset();
    OK(BackupStore::restore(fs, "/backup", kDir, &passphrase, at(3U), &result));
    fs.simulate_power_loss();
    for (const std::string &dir : {std::string("/restored"), kDir}) {
        db = std::make_unique<Db>(fs, false, 200000U, dir);
        expect(*db, 4, 4U);
        fill(6);
        db->checkpoint();
        db.reset();
        db = std::make_unique<Db>(fs, false, 200000U, dir);
        expect(*db, 6, 5U);
        db.reset();
    }
    // A changed byte in the copy of the pages, wherever it is, and a copy that is too short
    std::unique_ptr<FileHandle> file;
    OK(fs.open("/backup/" + manifest.pages_file, {.read = true, .write = true}, &file));
    std::uint64_t size = 0;
    OK(file->file_size(&size));
    UGARIT_CHECK(size == (compress ? manifest.pages_packed_bytes : manifest.pages_bytes));
    for (const std::uint64_t place : {std::uint64_t{0}, std::uint64_t{9}, std::uint64_t{20}, std::uint64_t{33}, std::uint64_t{45}, std::uint64_t{49}, std::uint64_t{53}, std::uint64_t{60},
                                      size / 2U, size - 1U}) {
        std::uint8_t byte = 0;
        OK(file->pread(place, &byte, 1U));
        byte ^= 1U;
        OK(file->pwrite(place, &byte, 1U));
        const auto code = BackupStore::verify(fs, "/backup", &passphrase, nullptr).code;
        UGARIT_CHECK(code == UGARIT_ERR_CORRUPTION || (compress && place == 9U && code == UGARIT_ERR_KEY_MISMATCH));
        UGARIT_CHECK(BackupStore::restore(fs, "/backup", kDir, &passphrase, at(4U), &result).code == code);
        byte ^= 1U;
        OK(file->pwrite(place, &byte, 1U));
    }
    OK(BackupStore::verify(fs, "/backup", &passphrase, nullptr));
    OK(file->truncate(size - 1U));
    UGARIT_CHECK(BackupStore::verify(fs, "/backup", &passphrase, nullptr).code == UGARIT_ERR_CORRUPTION);
    expect(*std::make_unique<Db>(fs), 6, 5U);
}

void test_backup_and_restore() {
    std::cout << "[C6] test_backup_and_restore\n";
    for (const bool compress : {true, false}) check_backup_and_restore(compress);
}

// Without new commits a checkpoint can still move the data and make the file smaller.
void test_smaller_file() {
    std::cout << "[C6] test_smaller_file\n";
    FaultFileSystem fs;
    OK(fs.create_directories(kDir));
    auto db = std::make_unique<Db>(fs, true);
    MvccTransaction tx;
    Random rng(1);
    OK(db->store->begin(&tx));
    for (int i = 0; i < 4000; ++i) {
        Bytes value(500U);
        for (auto &v : value) v = static_cast<std::uint8_t>(rng());
        OK(db->store->put(tx, "row/" + std::to_string(i), value));
    }
    OK(db->store->commit(tx));
    db->checkpoint();
    const auto size = [&] {
        std::unique_ptr<FileHandle> file;
        std::uint64_t bytes = 0;
        OK(fs.open(kDir + "/pages-1.dat", {}, &file));
        OK(file->file_size(&bytes));
        return bytes;
    };
    const auto before = size();
    OK(db->store->begin(&tx));
    for (int i = 50; i < 4000; ++i) OK(db->store->del(tx, "row/" + std::to_string(i)));
    OK(db->store->commit(tx));
    for (int i = 0; i < 3; ++i) {
        OK(db->store->advance_log());
        db->checkpoint(true);
        OK(db->store->pages()->shrink());
    }
    UGARIT_CHECK(size() < before / 20U);
    db.reset();
    fs.simulate_power_loss();
    db = std::make_unique<Db>(fs);
    std::vector<MvccRow> rows;
    OK(db->store->begin(&tx));
    OK(db->store->scan_prefix(tx, "row/", &rows));
    UGARIT_CHECK(rows.size() == 50U);
}

// Transfers never change the sum, whenever a reader looks and whatever a checkpoint does.
void test_checkpoints_while_in_use() {
    std::cout << "[C6] test_checkpoints_while_in_use\n";
    constexpr int kAccounts = 400;
    FaultFileSystem fs;
    OK(fs.create_directories(kDir));
    auto db = std::make_unique<Db>(fs, true, 60000U);
    MvccTransaction fill;
    OK(db->store->begin(&fill));
    for (int i = 0; i < kAccounts; ++i) OK(db->store->put(fill, "account/" + std::to_string(i), text("100")));
    OK(db->store->commit(fill));
    const auto sum = [&](MvccStore &store) {
        MvccTransaction tx;
        OK(store.begin(&tx));
        std::vector<MvccRow> rows, part;
        do {
            OK(store.scan_prefix_page(tx, "account/", rows.empty() ? "" : rows.back().key, 50U, &part));
            rows.insert(rows.end(), part.begin(), part.end());
        } while (!part.empty());
        int total = 0;
        for (const auto &row : rows) total += std::stoi(std::string(row.value.begin(), row.value.end()));
        UGARIT_CHECK(rows.size() == static_cast<std::size_t>(kAccounts) && total == kAccounts * 100);
        OK(store.commit(tx));
    };
    std::atomic<bool> stop{false};
    std::atomic<int> transfers{0};
    std::vector<std::thread> threads;
    for (unsigned t = 0; t < 2U; ++t) {
        threads.emplace_back([&, t] {
            Random rng(t);
            while (!stop) {
                MvccTransaction tx;
                OK(db->store->begin(&tx));
                Status st;
                const auto from = rng() % kAccounts, to = (from + 1U + rng() % (kAccounts - 1U)) % kAccounts;
                for (const auto &[account, change] : {std::pair{from, -7}, std::pair{to, 7}}) {
                    const std::string key = "account/" + std::to_string(account);
                    bool found = false;
                    Bytes value;
                    OK(db->store->get(tx, key, &found, &value));
                    UGARIT_CHECK(found);
                    if (st.ok()) st = db->store->put(tx, key, text(std::to_string(std::stoi(std::string(value.begin(), value.end())) + change)));
                }
                if (!st.ok()) continue;
                OK(db->store->commit(tx));
                ++transfers;
            }
        });
        threads.emplace_back([&] {
            while (!stop) sum(*db->store);
        });
    }
    for (int i = 0; i < 60; ++i) {
        const int before = transfers;
        db->checkpoint(i % 10 == 9);
        while (transfers < before + 5) std::this_thread::yield();
    }
    stop = true;
    for (auto &thread : threads) thread.join();
    sum(*db->store);
    db.reset();
    fs.simulate_power_loss();
    db = std::make_unique<Db>(fs);
    sum(*db->store);
    std::cout << "  " << transfers << " transfers\n";
}

// A checkpoint fails at any of its steps. The next one works or the log refuses all writing,
// and a power failure leaves the data in both cases.
void test_checkpoint_fails() {
    std::cout << "[C6] test_checkpoint_fails\n";
    std::size_t failed = 0, poisoned = 0;
    for (const auto op : {FaultOp::PWRITE, FaultOp::FSYNC, FaultOp::ATOMIC_REPLACE, FaultOp::SYNC_DIR}) {
        for (std::uint64_t call = 1;; ++call) {
            FaultFileSystem fs;
            OK(fs.create_directories(kDir));
            auto db = std::make_unique<Db>(fs, true);
            const auto put_all = [&](const std::string &value) {
                MvccTransaction tx;
                OK(db->store->begin(&tx));
                for (int i = 0; i < 60; ++i) OK(db->store->put(tx, "k" + std::to_string(i), text(value + std::string(300, 'x'))));
                OK(db->store->commit(tx));
            };
            put_all("first");
            db->checkpoint();
            put_all("second");
            const auto attempt = [&] {
                PageCheckpoint next;
                Status st = db->store->write_pages(&next, PageRewrite::None);
                if (st.ok()) st = CheckpointStore::create_checkpoint(fs, kDir, next.wal_lsn, next.encode(), nullptr, db->wal.get());
                if (st.ok()) db->store->publish_pages(next);
                return st;
            };
            fs.inject_fault(op, call);
            const auto st = attempt();
            fs.clear_faults();
            if (st.ok()) break; // It has fewer calls.
            ++failed;
            if (db->wal->is_poisoned()) {
                ++poisoned;
                UGARIT_CHECK(attempt().code == UGARIT_ERR_POISONED);
            } else {
                OK(attempt());
                if (call % 2U == 0U) {
                    put_all("second");
                    PageCheckpoint unfinished;
                    OK(db->store->write_pages(&unfinished, PageRewrite::None));
                }
            }
            db.reset();
            if (call % 3U == 0U) fs.simulate_random_crash(call);
            else fs.simulate_power_loss();
            db = std::make_unique<Db>(fs);
            MvccTransaction tx;
            OK(db->store->begin(&tx));
            for (int i = 0; i < 60; ++i) {
                bool found = false;
                Bytes value;
                OK(db->store->get(tx, "k" + std::to_string(i), &found, &value));
                UGARIT_CHECK(found && value == text("second" + std::string(300, 'x')));
            }
        }
    }
    std::cout << failed << " failures, " << poisoned << " of them stop the writing\n";
    UGARIT_CHECK(failed > 8U && poisoned == 1U);
}

// The share of the file that one group of keys has
void test_stored_bytes() {
    std::cout << "[C6] test_stored_bytes\n";
    FaultFileSystem fs;
    OK(fs.create_directories(kDir));
    Db db(fs, true);
    Random rng(1);
    MvccTransaction tx;
    const auto random = [&](std::size_t size) {
        Bytes value(size);
        for (auto &v : value) v = static_cast<std::uint8_t>(rng());
        return value;
    };
    OK(db.store->begin(&tx));
    for (int i = 0; i < 6000; ++i) OK(db.store->put(tx, "a/" + std::to_string(i), random(200U)));
    for (int i = 0; i < 40; ++i) OK(db.store->put(tx, "b/" + std::to_string(i), random(100'000U))); // In blocks of their own
    for (int i = 0; i < 3; ++i) OK(db.store->put(tx, "c/" + std::to_string(i), random(100U)));
    OK(db.store->commit(tx));
    const auto bytes = [&](const std::string &prefix) {
        MvccTransaction reader;
        std::uint64_t out = 1;
        OK(db.store->begin(&reader));
        OK(db.store->stored_bytes(reader, prefix, &out));
        db.store->abort(reader);
        return out;
    };
    UGARIT_CHECK(bytes("a/") == 0U);
    db.checkpoint();
    const auto near = [](std::uint64_t got, double wanted) { return static_cast<double>(got) > 0.8 * wanted && static_cast<double>(got) < 1.5 * wanted; };
    std::cout << bytes("a/") << " " << bytes("b/") << " " << bytes("c/") << " " << bytes("") << "\n";
    UGARIT_CHECK(near(bytes("a/"), 6000.0 * 200.0) && near(bytes("b/"), 40.0 * 100'000.0) && bytes("c/") > 200U && bytes("c/") < 2000U);
    UGARIT_CHECK(bytes("d/") == 0U && bytes("Z") == 0U && near(bytes("a/1"), 1111.0 * 200.0));
    UGARIT_CHECK(near(bytes(""), static_cast<double>(bytes("a/") + bytes("b/") + bytes("c/"))));
}

} // namespace

// Without an argument every test runs. An argument names the one to run.
int main(int argc, char **argv) {
    const std::pair<std::string, void (*)()> tests[] = {
        {"same_as_memory_1", test_same_as_memory<1>},
        {"same_as_memory_2", test_same_as_memory<2>},
        {"same_as_memory_3", test_same_as_memory<3>},
        {"same_as_memory_4", test_same_as_memory<4>},
        {"old_readers", test_old_readers_keep_their_state},
        {"large_transaction_0", test_large_transaction<0>},
        {"large_transaction_1", test_large_transaction<1>},
        {"large_transaction_2", test_large_transaction<2>},
        {"large_transaction_3", test_large_transaction<3>},
        {"nothing_readable", test_nothing_readable_in_files},
        {"backup_and_restore", test_backup_and_restore},
        {"smaller_file", test_smaller_file},
        {"checkpoint_fails", test_checkpoint_fails},
        {"stored_bytes", test_stored_bytes},
        {"in_use", test_checkpoints_while_in_use},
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

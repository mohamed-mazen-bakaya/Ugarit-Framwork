// The files, the log and the transactions of a database as one, and what an owner answers
#include "ugarit/framework/storage_engine.hpp"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <mutex>
#include <shared_mutex>
#include <thread>

using namespace ugarit::framework;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::cerr << "line " << __LINE__ << ": " << #condition << "\n"; \
            std::exit(EXIT_FAILURE);                                        \
        }                                                                   \
    } while (false)

namespace {

const std::string root = "c11_storage_engine_test_dir";

StorageConfig config(const std::string &name, std::uint32_t format = 2U) {
    StorageConfig out;
    out.data_dir = root + "/" + name;
    out.storage_format = format;
    out.keystore_protection = KeyStoreProtection::FILE_0600;
    return out;
}

void write(StorageEngine &engine, const std::string &key, const std::string &value) {
    MvccTransaction tx;
    CHECK(engine.begin_transaction(tx).ok());
    CHECK(engine.store()->put(tx, key, {value.begin(), value.end()}).ok());
    CHECK(engine.commit_transaction(tx).ok());
}

std::string read(StorageEngine &engine, const std::string &key) {
    MvccTransaction tx;
    std::vector<std::uint8_t> value;
    CHECK(engine.begin_transaction(tx).ok());
    bool found = false;
    CHECK(engine.store()->get(tx, key, &found, &value).ok());
    engine.abort_transaction(tx);
    return found ? std::string(value.begin(), value.end()) : "none";
}

void test_open_and_close(std::uint32_t format) {
    const auto cfg = config("open" + std::to_string(format), format);
    CHECK(StorageEngine::init_fresh({}).code == UGARIT_ERR_INVALID_ARG && StorageEngine::init_fresh(config("x", 3U)).code == UGARIT_ERR_INVALID_ARG);
    CHECK(StorageEngine::init_fresh(cfg).ok());
    {
        StorageEngine engine;
        MvccTransaction tx;
        CHECK(!engine.is_open() && !engine.stats().is_open && engine.begin_transaction(tx).code == UGARIT_ERR_INVALID_ARG);
        CHECK(engine.checkpoint().code == UGARIT_ERR_INVALID_ARG && engine.shrink_storage().code == UGARIT_ERR_INVALID_ARG && engine.close().ok());
        CHECK(engine.open(cfg).ok() && engine.open(cfg).code == UGARIT_ERR_INVALID_ARG);
        write(engine, "a", "1");
        CheckpointResult made;
        CHECK(engine.checkpoint(&made).ok() && !made.was_noop && engine.checkpoint(&made).ok() && made.was_noop);
        write(engine, "b", "2");
        CHECK(engine.begin_transaction(tx).ok() && engine.close().code == UGARIT_ERR_WRITE_BUSY && engine.is_open());
        engine.abort_transaction(tx);
    } // As after a crash: without close
    StorageEngine engine;
    StorageOpenInfo info;
    CHECK(engine.open(cfg, &info).ok() && !info.clean_prior_shutdown && info.replayed_wal_records > 0U);
    CHECK(read(engine, "a") == "1" && read(engine, "b") == "2" && engine.stats().storage_format == format);
    if (format == 1U) {
        CHECK(engine.change_key().code == UGARIT_ERR_INVALID_ARG && engine.convert_storage().ok() && engine.stats().storage_format == 2U);
        CHECK(read(engine, "b") == "2");
    }
    CHECK(engine.close().ok() && !engine.is_open() && engine.open(cfg, &info).ok() && info.clean_prior_shutdown && read(engine, "a") == "1");
}

void test_keys_backup_and_archive() {
    auto cfg = config("keys");
    cfg.archive_dir = cfg.data_dir + "/inside";
    CHECK(StorageEngine::init_fresh(cfg).ok());
    StorageEngine engine;
    CHECK(engine.open(cfg).code == UGARIT_ERR_INVALID_ARG); // No key for the archive
    cfg.backup_keys = std::make_shared<PassphraseKeyProvider>("a passphrase for the test", UGARIT_PBKDF2_MIN_ITERATIONS);
    CHECK(engine.open(cfg).code == UGARIT_ERR_INVALID_ARG); // In the data
    cfg.archive_dir = root + "/archive";
    cfg.archive_interval = std::chrono::milliseconds(0);
    CHECK(engine.open(cfg).ok());
    write(engine, "a", "before");
    auto state = engine.first_upkeep();
    engine.keep_log(state, false, {});
    CHECK(engine.stats().archive_status == UGARIT_OK && engine.stats().archived_lsn == engine.stats().last_lsn);
    CHECK(engine.create_backup(cfg.data_dir + "/backup", cfg.backup_keys.get(), "k", {}, nullptr).code == UGARIT_ERR_INVALID_ARG);
    CHECK(engine.create_backup(root + "/backup", nullptr, "k", {}, nullptr).code == UGARIT_ERR_KEY_MISMATCH);
    BackupManifest manifest;
    CHECK(engine.create_backup(root + "/backup", cfg.backup_keys.get(), "k", {}, &manifest).ok());
    write(engine, "a", "after");
    const auto old = engine.stats().active_key_id;
    std::uint32_t key = 0;
    bool deleted = false;
    CHECK(engine.change_key(&key, &deleted).ok() && deleted && key != old && engine.stats().active_key_id == key && read(engine, "a") == "after");
    CHECK(engine.rotate_wal_key(&key).ok() && engine.close().ok());

    auto restored = config("restored");
    RestoreOptions options;
    options.keystore_protection = KeyStoreProtection::FILE_0600;
    for (const bool all : {false, true}) {
        if (all) options.archive_dir = cfg.archive_dir;
        options.discard_previous = true;
        CHECK(StorageEngine::restore_from_backup(nullptr, root + "/backup", restored.data_dir, cfg.backup_keys.get(), options, nullptr).ok());
        CHECK(engine.open(restored).ok() && read(engine, "a") == (all ? "after" : "before") && engine.close().ok());
    }
}

// How the last backup ended is still known after closing, after a crash, and with a file that is damaged.
void test_backup_note() {
    struct Engine : StorageEngine {
        using StorageEngine::note_backup;
    };
    const auto cfg = config("note");
    const auto file = path_of(cfg.data_dir + "/backup.state");
    CHECK(StorageEngine::init_fresh(cfg).ok());
    Engine engine;
    engine.note_backup(Status::Ok()); // Closed, so nothing happens.
    CHECK(engine.open(cfg).ok() && engine.stats().backup_time == 0);
    const auto start = static_cast<std::int64_t>(std::time(nullptr));
    engine.note_backup(Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "The disk is full"));
    const auto time = engine.stats().backup_time;
    CHECK(time >= start && engine.stats().backup_status == UGARIT_ERR_IO);
    CHECK(engine.close().ok() && engine.open(cfg).ok());
    CHECK(engine.stats().backup_time == time && engine.stats().backup_status == UGARIT_ERR_IO);
    engine.note_backup(Status::Ok());
    {
        const auto copy = config("note_crash"); // As after a crash: without close
        std::filesystem::create_directories(path_of(copy.data_dir));
        for (const auto &entry : std::filesystem::directory_iterator(path_of(cfg.data_dir))) {
            if (entry.path().filename() == ".ugarit.lock") continue; // Windows lets nobody read the lock of an open database
            std::filesystem::copy(entry.path(), path_of(copy.data_dir) / entry.path().filename(), std::filesystem::copy_options::recursive);
        }
        Engine other;
        CHECK(other.open(copy).ok() && other.stats().backup_time >= time && other.stats().backup_status == UGARIT_OK);
    }
    for (const char *text : {"", "12", "abc 0\n", "-5 0\n", "123 x\n", "123 0"}) {
        CHECK(engine.close().ok());
        std::ofstream(file, std::ios::binary | std::ios::trunc) << text;
        CHECK(engine.open(cfg).ok() && engine.stats().backup_time == 0 && engine.stats().backup_status == UGARIT_OK);
    }
}

void test_upkeep() {
    auto cfg = config("upkeep");
    cfg.checkpoint_memory_bytes = 100'000U;
    cfg.max_log_bytes = 1'000'000U;
    CHECK(StorageEngine::init_fresh(cfg).ok());
    StorageEngine engine;
    CHECK(engine.open(cfg).ok() && engine.stats().max_log_bytes == 1'000'000U);
    auto state = engine.first_upkeep();
    write(engine, "a", "small");
    engine.keep_log(state, true, {});
    CHECK(engine.stats().automatic_checkpoints == 0U);
    std::jthread writer([&](std::stop_token stop) {
        for (int i = 0; !stop.stop_requested(); ++i) write(engine, "other" + std::to_string(i % 100), std::string(1000U, 'o'));
    });
    for (int i = 0; i < 1000 && engine.stats().automatic_checkpoints < 3U; ++i) {
        engine.keep_log(state, true, {});
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    writer.request_stop();
    writer.join();
    CHECK(engine.stats().automatic_checkpoints >= 3U && engine.stats().checkpoint_status == UGARIT_OK);
    for (int i = 0; i < 100; ++i) {
        MvccTransaction tx;
        CHECK(engine.begin_transaction(tx).ok() && engine.store()->del(tx, "other" + std::to_string(i)).ok() && engine.commit_transaction(tx).ok());
    }
    const auto before = engine.stats().pages.file_pages;
    CHECK(engine.shrink_storage().ok() && engine.stats().pages.file_pages <= before && read(engine, "a") == "small" && read(engine, "other1") == "none");
}

struct Owner final : StorageEngine {
    ~Owner() override {
        const std::lock_guard lock(lifecycle_mu_);
        reset_locked();
    }
    Status clean_locked() override {
        ++cleaned;
        return clean;
    }
    Status finish_locked() override { return may_close ? Status::Ok() : Status::Error(UGARIT_ERR_WRITE_BUSY); }
    void release_locked() noexcept override { ++released; }
    std::optional<LogToKeep> log_to_keep() const override { return LogToKeep{keep, 0U}; }

    Status open_with(const StorageConfig &cfg, bool fails) {
        const std::lock_guard lock(lifecycle_mu_);
        OpenSteps steps;
        steps.before_load = [&](bool has_data, bool &) {
            had_data = has_data && store_ && wal_;
            return Status::Ok();
        };
        steps.before_replay = [fails] { return fails ? Status::Error(UGARIT_ERR_IO) : Status::Ok(); };
        return open_locked(cfg, steps, nullptr, 0U);
    }
    std::size_t old_logs() const { return wal_->manifest().sealed_segments.size(); }

    Status clean = Status::Ok();
    std::uint64_t keep = 0;
    int cleaned = 0, released = 0;
    bool may_close = true, had_data = false;
};

void test_owner() {
    auto cfg = config("owner");
    CHECK(StorageEngine::init_fresh(cfg).ok());
    Owner owner;
    CHECK(owner.open_with(cfg, true).code == UGARIT_ERR_IO && owner.released == 1 && !owner.is_open() && !owner.had_data);
    CHECK(owner.open_with(cfg, false).ok());
    write(owner, "a", "1");
    owner.clean = Status::Error(UGARIT_ERR_CORRUPTION);
    CHECK(owner.checkpoint().code == UGARIT_ERR_CORRUPTION);
    owner.clean = Status::Error(UGARIT_ERR_LIMIT_EXCEEDED); // The checkpoint makes room.
    owner.keep = 1ULL << 40U;
    for (int i = 0; i < 4; ++i) {
        write(owner, "a", std::to_string(i));
        CHECK(owner.wal()->seal_active_segment().ok() && owner.checkpoint().ok());
    }
    const auto kept = owner.old_logs();
    owner.keep = 0;
    CHECK(kept >= 4U && owner.checkpoint().ok() && owner.old_logs() < kept && owner.cleaned == 6);
    owner.may_close = false;
    CHECK(owner.close().code == UGARIT_ERR_WRITE_BUSY && owner.is_open());
    owner.may_close = true;
    CHECK(owner.close().ok() && owner.released == 2);
    CHECK(owner.open_with(cfg, false).ok() && owner.had_data && read(owner, "a") == "3");
}

// A statement that runs can wait for a reader that comes later, such as a part of a query from
// another server. Whatever waits to have the database alone must let that reader in.
void test_readers_while_waiting() {
    struct Engine : StorageEngine {
        std::shared_mutex &lifecycle() { return lifecycle_mu_; }
    } engine;
    CHECK(StorageEngine::init_fresh(config("alone", 1U)).ok() && engine.open(config("alone", 1U)).ok());
    write(engine, "a", "1");
    const auto lets_readers_in = [&](const std::string &name, const std::function<Status()> &work) {
        std::shared_lock statement(engine.lifecycle());
        std::atomic<bool> done{false};
        Status status;
        std::thread worker([&] {
            status = work();
            done = true;
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(100)); // Now it waits.
        CHECK(!done);
        bool in = false;
        std::thread reader([&] {
            const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            while (!in && std::chrono::steady_clock::now() < end) {
                const std::shared_lock part(engine.lifecycle(), std::try_to_lock);
                in = part.owns_lock();
            }
        });
        reader.join();
        statement.unlock();
        worker.join();
        if (!in || !status.ok()) std::cerr << name << ": " << status.format() << "\n";
        CHECK(in && status.ok());
    };
    lets_readers_in("checkpoint", [&] { return engine.checkpoint(); });
    lets_readers_in("sweep_orphans", [&] { OrphanSweepResult swept; return engine.sweep_orphans(0U, &swept); });
    lets_readers_in("convert_storage", [&] { return engine.convert_storage(); });
    lets_readers_in("rotate_wal_key", [&] { return engine.rotate_wal_key(); });
    lets_readers_in("change_key", [&] { return engine.change_key(); });
    lets_readers_in("protect_keystore", [&] { return engine.protect_keystore(std::make_shared<PassphraseKeyProvider>("a passphrase for the test", UGARIT_PBKDF2_MIN_ITERATIONS), "key"); });
    lets_readers_in("close", [&] { return engine.close(); });
}

} // namespace

int main() {
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);
    test_open_and_close(1U);
    test_open_and_close(2U);
    test_keys_backup_and_archive();
    test_backup_note();
    test_upkeep();
    test_owner();
    test_readers_while_waiting();
    std::filesystem::remove_all(root);
    return EXIT_SUCCESS;
}

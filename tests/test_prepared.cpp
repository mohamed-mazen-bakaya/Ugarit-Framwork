// Transactions that wait for the second phase of their commit, and the removal of retired data
#include "ugarit/framework/prepared.hpp"
#include "ugarit/framework/removal.hpp"
#include "ugarit/framework/storage_engine.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>

using namespace ugarit::framework;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::cerr << "line " << __LINE__ << ": " << #condition << "\n"; \
            std::exit(EXIT_FAILURE);                                        \
        }                                                                   \
    } while (false)

namespace {

using Bytes = std::vector<std::uint8_t>;

Bytes bytes(std::string_view text) { return {text.begin(), text.end()}; }

struct Server {
    explicit Server(const StorageConfig &cfg) : engine(std::make_unique<StorageEngine>()) { CHECK(engine->open(cfg).ok() && waiting.load(store(), 1U).ok()); }
    MvccStore &store() { return *engine->store(); }
    std::string read(std::string_view key) {
        MvccTransaction tx;
        bool found = false;
        Bytes value;
        CHECK(store().begin(&tx).ok() && store().get(tx, key, &found, &value).ok());
        store().abort(tx);
        return found ? std::string(value.begin(), value.end()) : "none";
    }
    std::size_t count(std::string_view prefix) {
        MvccTransaction tx;
        std::vector<MvccRow> rows;
        CHECK(store().begin(&tx).ok() && store().scan_prefix(tx, prefix, &rows).ok());
        store().abort(tx);
        return rows.size();
    }
    Status write(std::string_view key, std::string_view value) {
        MvccTransaction tx;
        auto status = store().begin(&tx);
        if (status.ok()) status = store().put(tx, key, bytes(value));
        if (status.ok()) status = store().commit(tx);
        if (tx.is_active()) store().abort(tx);
        return status;
    }

    std::unique_ptr<StorageEngine> engine; // Ends last
    prepared::Transactions waiting;
};

void test_prepared(const StorageConfig &cfg) {
    {
        Server server(cfg);
        CHECK(server.write("a", "1").ok() && server.write("b", "2").ok() && server.write("c", "3").ok());
        MvccTransaction tx;
        CHECK(server.store().begin(&tx).ok() && server.store().put(tx, "a", bytes("new")).ok());
        CHECK(server.store().del(tx, "c").ok() && server.store().guard_key(tx, "b").ok());
        CHECK(server.waiting.prepare(server.store(), tx, "", "anna", {}).code == UGARIT_ERR_INVALID_ARG);
        CHECK(server.waiting.prepare(server.store(), tx, "good", "anna", {{"list/", bytes("end")}}).ok() && !tx.is_active());
    } // A crash
    Server server(cfg);
    CHECK(server.read("a") == "1" && server.read("c") == "3" && server.count("list/") == 0U);
    CHECK(!server.write("a", "other").ok() && !server.write("b", "other").ok() && server.write("free", "x").ok());
    CHECK(server.waiting.finish(server.store(), "good", "bert", false, true).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(server.waiting.finish(server.store(), "none", "bert", true, true).code == UGARIT_ERR_NOT_FOUND);
    MvccTransaction same;
    CHECK(server.store().begin(&same).ok() && server.waiting.prepare(server.store(), same, "good", "anna", {}).code == UGARIT_ERR_ALREADY_EXISTS);
    CHECK(!server.waiting.release(server.store(), 0U)); // Another transaction is open.
    server.store().abort(same);
    CHECK(server.waiting.load(server.store(), 0U).ok() && server.store().active_snapshot_count() == 0U); // Not the main server any more
    CHECK(server.waiting.load(server.store(), 2U).ok() && server.store().active_snapshot_count() == 1U);
    CHECK(server.waiting.finish(server.store(), "good", "anna", false, true).ok());
    CHECK(server.read("a") == "new" && server.read("c") == "none" && server.count("list/") == 1U && server.count("__sys/prepared/") == 0U);

    MvccTransaction tx;
    CHECK(server.store().begin(&tx).ok() && server.store().put(tx, "a", bytes("newer")).ok());
    CHECK(server.waiting.prepare(server.store(), tx, "back", "anna", {}).ok() && !server.write("a", "other").ok());
    CHECK(server.waiting.finish(server.store(), "back", "admin", true, false).ok() && server.read("a") == "new" && server.write("a", "other").ok());
    CHECK(server.waiting.release(server.store(), 0U) && server.engine->close().ok());
}

void test_removal(const StorageConfig &cfg) {
    auto one = std::make_unique<Server>(cfg);
    MvccTransaction tx;
    CHECK(one->store().begin(&tx).ok());
    for (int i = 0; i < 3000; ++i) CHECK(one->store().put(tx, (i % 2 ? "x/" : "y/") + std::to_string(i), bytes("value")).ok());
    CHECK(one->store().put(tx, "x/", bytes("bare")).ok() && one->store().put(tx, "z/1", bytes("other")).ok());
    CHECK(one->store().put(tx, "gone/1", {removal::not_begun}).ok() && one->store().commit(tx).ok());
    int steps = 0;
    for (std::vector<MvccRow> markers;; ++steps) {
        if (steps == 2) { // Goes on after a crash
            one.reset();
            one = std::make_unique<Server>(cfg);
        }
        CHECK(one->store().begin(&tx).ok() && one->store().scan_prefix(tx, "gone/", &markers).ok());
        if (markers.empty()) break;
        CHECK(removal::stage(tx, one->store(), {}, markers.front(), {"x/", "y/"}, true).ok() && one->store().commit(tx).ok());
        CHECK(steps < 20);
    }
    one->store().abort(tx);
    CHECK(steps >= 4 && one->count("x/") == 1U && one->count("y/") == 0U && one->read("z/1") == "other");
    CHECK(one->store().begin(&tx).ok() && removal::stage(tx, one->store(), {}, {"gone/2", bytes("wrong")}, {"x/"}, true).code == UGARIT_ERR_CORRUPTION);
    one->store().abort(tx);
}

} // namespace

int main() {
    const std::string folder = "c11_prepared_test_dir";
    std::filesystem::remove_all(folder);
    StorageConfig cfg;
    cfg.data_dir = folder + "/data";
    cfg.keystore_protection = KeyStoreProtection::FILE_0600;
    CHECK(StorageEngine::init_fresh(cfg).ok());
    test_prepared(cfg);
    test_removal(cfg);
    std::filesystem::remove_all(folder);
    return EXIT_SUCCESS;
}

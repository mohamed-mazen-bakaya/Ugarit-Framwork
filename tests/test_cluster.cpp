// Three servers with a database of their own each, over real connections: loss of the main one, a copy
// for a new one, rows that are divided, and parts of queries
#include "ugarit/framework/cluster.hpp"
#include "ugarit/framework/storage_engine.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <random>
#include <set>
#include <thread>

using namespace ugarit::framework;
using namespace std::chrono_literals;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::cerr << "line " << __LINE__ << ": " << #condition << "\n"; \
            std::_Exit(EXIT_FAILURE);                                       \
        }                                                                   \
    } while (false)

namespace {

constexpr std::uint64_t table = 7U;
const std::string root = "c11_cluster_test_dir";
const std::vector<std::uint32_t> partitions{1U, 2U, 3U, 4U};

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
constexpr auto election_time = 3s;
#else
constexpr auto election_time = 600ms;
#endif

std::vector<std::uint8_t> bytes(std::string_view text) { return {text.begin(), text.end()}; }
cluster::Layout layout() { return cluster::Layout({{"part/", ""}, {"row/", "r/"}}); }
std::string row_key(std::uint32_t partition, int row) { return layout().ranges(table, partition)[1].begin + std::to_string(row); }

class Server final : public StorageEngine {
public:
    Server(std::string name, int port, net::SharedKey key) : key_(key) {
        config_.name = std::move(name);
        config_.listen = config_.address = "127.0.0.1:" + std::to_string(port);
        config_.client_address = "client-" + config_.name;
        config_.election_time = election_time;
        config_.check_interval = 0ms;
        config_.keep_log_bytes = 0U;
        config_.memory_log_bytes = 1U;
        cfg_.data_dir = root + "/" + config_.name;
        cfg_.keystore_protection = KeyStoreProtection::FILE_0600;
        cfg_.wal_config.wal_segment_size_bytes = 64U * 1024U;
        CHECK(cluster::check_config(config_).ok() && StorageEngine::init_fresh(cfg_).ok());
    }
    ~Server() override {
        const std::lock_guard lock(lifecycle_mu_);
        reset_locked();
    }

    // The first one has the list of the servers.
    void begin_cluster() {
        cluster::State state{"the-cluster", "id-" + config_.name, {}};
        MvccTransaction tx;
        CHECK(StorageEngine::open(cfg_).ok() && begin_transaction(tx).ok());
        CHECK(store_->put(tx, std::string(cluster::members_key), cluster::encode_members({{config_.name, config_.address, config_.client_address, state.id, true, true}})).ok());
        CHECK(commit_transaction(tx).ok() && close().ok());
        HostFileSystem fs;
        CHECK(cluster::save_state(fs, cfg_.data_dir, state).ok());
    }

    void run() {
        const std::lock_guard lock(lifecycle_mu_);
        OpenSteps steps;
        steps.before_load = [this](bool, bool &keep_tail) {
            keep_tail = true;
            return join();
        };
        steps.before_replay = [this] { return places_->load(*store_); };
        Status status;
        for (int i = 0; i < 50; ++i) { // The port may still be closing.
            status = open_locked(cfg_, steps, nullptr, 0U);
            if (status.ok()) status = servers_->start();
            if (status.ok()) return;
            reset_locked();
            std::this_thread::sleep_for(100ms);
        }
        std::cerr << status.format() << "\n";
        CHECK(false);
    }
    void crash() {
        const std::lock_guard lock(lifecycle_mu_);
        reset_locked();
    }

    Status write(const std::string &key, const std::string &value) {
        MvccTransaction tx;
        auto status = begin_transaction(tx);
        if (status.ok()) status = store_->put(tx, key, bytes(value));
        if (status.ok()) status = commit_transaction(tx);
        if (tx.is_active()) abort_transaction(tx);
        return status;
    }
    std::string read(const std::string &key) {
        MvccTransaction tx;
        std::vector<std::uint8_t> value;
        bool found = false;
        CHECK(begin_transaction(tx).ok());
        const auto status = store_->get(tx, key, &found, &value);
        abort_transaction(tx);
        return !status.ok() ? status.message : found ? std::string(value.begin(), value.end()) : "none";
    }
    std::size_t count(const std::string &prefix) {
        MvccTransaction tx;
        std::vector<MvccRow> rows;
        CHECK(begin_transaction(tx).ok());
        const auto status = store_->scan_prefix(tx, prefix, &rows);
        abort_transaction(tx);
        return status.ok() ? rows.size() : 0U;
    }
    std::mutex notes_mu;
    std::vector<std::string> notes;
    cluster::Cluster &servers() { return *servers_; }
    cluster::Places &places() { return *places_; }
    const std::string &address() const { return config_.address; }
    const std::string &name() const { return config_.name; }
    bool runs() const { return servers_ != nullptr; }

private:
    Status join() {
        bool found = false;
        cluster::State state;
        const auto status = cluster::load_state(*fs_, data_dir_, found, state);
        if (!status.ok()) return status;
        if (!found) state.id = "id-" + config_.name;
        places_ = std::make_unique<cluster::Places>(cluster::Member{config_.name, {}, {}, state.id}.raft_name(), layout());
        places_->connect([this](const auto &servers, std::uint64_t snapshot, std::string_view start, bool after, std::string_view end, std::size_t limit, auto *rows, bool *done) {
            return servers_->read_rows(servers, snapshot, start, after, end, limit, rows, done);
        });
        store_->set_placement(places_.get());
        cluster::Host host;
        host.product = "Test";
        host.command = "test cluster";
        host.store = store_.get();
        host.wal = wal_.get();
        host.fs = fs_;
        host.places = places_.get();
        host.data_dir = data_dir_;
        host.take_note = [this](const std::vector<std::string> &words) {
            const std::lock_guard lock(notes_mu);
            for (const auto &word : words) notes.push_back(word);
            return Status::Ok();
        };
        host.write_checkpoint = [this] {
            const std::unique_lock backup(backup_mu_, std::try_to_lock);
            if (backup.owns_lock()) (void)checkpoint_pages(nullptr, 0U, true);
        };
        host.divided_tables = [this](const MvccTransaction &tx, std::vector<cluster::DividedTable> &out) {
            bool there = false;
            std::vector<std::uint8_t> rule;
            auto got = store_->get(tx, cluster::rule_key(table), &there, &rule);
            if (!got.ok() || !there) return got;
            out.push_back({table, "seven", {}, partitions});
            CHECK(cluster::decode_rule(rule, out.back().rule));
            return got;
        };
        host.run_fragment = [this](std::string_view body, const std::function<Status(std::string &&)> &send, const std::function<bool()> &) {
            return send(config_.name + " " + std::string(body));
        };
        host.take_copy = [this](const auto &rows, std::uint64_t index, std::uint64_t term, const auto &) {
            const std::lock_guard backup(backup_mu_);
            PageCheckpoint copy;
            std::vector<MvccRow> places;
            auto got = store_->write_copy([&](PageStore::Change *change, bool *end) {
                const auto one = rows(change, end);
                if (one.ok() && !*end && change->key.starts_with(cluster::placement_root)) places.push_back({change->key, *change->value});
                return one;
            }, &copy);
            const std::lock_guard lock(lifecycle_mu_);
            if (got.ok()) got = store_->place_copy(index, term, &copy);
            CheckpointMeta meta;
            if (got.ok()) got = CheckpointStore::create_checkpoint(*fs_, data_dir_, copy.wal_lsn, copy.encode(), &meta, wal_.get());
            if (got.ok()) got = places_->replace(index, places);
            if (got.ok()) store_->install_copy(copy);
            ++copies;
            return got;
        };
        servers_ = std::make_unique<cluster::Cluster>(config_, key_, state, std::move(host));
        return status;
    }
    std::optional<LogToKeep> log_to_keep() const override {
        if (!servers_) return std::nullopt;
        return LogToKeep{servers_->keep_log_bytes(), servers_->needed_position()};
    }
    Status finish_locked() override {
        if (servers_) {
            servers_->hand_over();
            servers_->stop();
        }
        return Status::Ok();
    }
    void release_locked() noexcept override {
        servers_.reset();
        if (store_) store_->set_placement(nullptr);
        places_.reset();
    }

    StorageConfig cfg_;
    ClusterConfig config_;
    net::SharedKey key_;
    std::unique_ptr<cluster::Places> places_;
    std::unique_ptr<cluster::Cluster> servers_;

public:
    std::atomic<int> copies{0};
};

template <typename Done>
void until(const char *what, const Done &done) {
    const auto end = std::chrono::steady_clock::now() + 60s;
    while (!done()) {
        if (std::chrono::steady_clock::now() > end) {
            std::cerr << "Not in time: " << what << "\n";
            std::_Exit(EXIT_FAILURE);
        }
        std::this_thread::sleep_for(20ms);
    }
}

void test_formats() {
    const auto all = layout();
    std::uint64_t of = 0;
    std::uint32_t number = 0;
    CHECK(all.ranges(12U)[0].begin == "part/12/" && all.ranges(12U)[0].end == "part/120" && all.ranges(12U).size() == 2U);
    CHECK(all.partition_of(all.ranges(12U, 258U)[1].begin + "x", of, number) && of == 12U && number == 258U);
    CHECK(!all.partition_of("row/12/other", of, number) && !all.partition_of("row/x/r/1234", of, number) && !all.partition_of("part/1/123", of, number));

    const std::vector<cluster::Member> members{{"a", "h:1", "c", "id", true, false, true}, {}};
    auto stored = cluster::encode_members(members);
    std::vector<cluster::Member> got;
    CHECK(cluster::decode_members(stored, got) && got == members);
    stored.pop_back();
    CHECK(!cluster::decode_members(stored, got));

    FaultFileSystem fs;
    bool found = true;
    cluster::State state;
    CHECK(fs.create_directories("/d").ok() && cluster::load_state(fs, "/d", found, state).ok() && !found);
    CHECK(cluster::save_state(fs, "/d", {"c", "i", {5U, "a#1"}}).ok() && cluster::load_state(fs, "/d", found, state).ok() && found);
    CHECK(state.cluster == "c" && state.id == "i" && state.raft.term == 5U && state.raft.vote == "a#1");
    std::unique_ptr<FileHandle> file;
    const std::uint8_t wrong = 99U;
    CHECK(fs.open("/d/" + std::string(cluster::state_file), OpenOptions{.read = true, .write = true}, &file).ok() && file->pwrite(9U, &wrong, 1U).ok() && file->close().ok());
    CHECK(cluster::load_state(fs, "/d", found, state).code == UGARIT_ERR_CORRUPTION);
}

} // namespace

int main() {
    test_formats();
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);
    std::random_device random;
    net::SharedKey key{};
    for (auto &one : key) one = static_cast<std::uint8_t>(random());
    const int port = 20'000 + static_cast<int>(random() % 30'000U);
    std::vector<std::unique_ptr<Server>> all;
    for (int i = 0; i < 3; ++i) all.push_back(std::make_unique<Server>(std::string(1, static_cast<char>('a' + i)), port + i, key));
    const auto main_one = [&] {
        Server *out = nullptr;
        until("a main server", [&] {
            for (const auto &one : all) {
                if (one->runs() && one->servers().is_main()) out = one.get();
            }
            return out != nullptr;
        });
        return out;
    };
    const auto write = [&](const std::string &name, const std::string &value) {
        until("a change", [&] { return main_one()->write(name, value).ok(); });
    };

    all[0]->begin_cluster();
    all[0]->run();
    write("before", "1");
    std::string answer;
    for (std::size_t i = 1; i < 3; ++i) {
        all[i]->run();
        CHECK(all[i]->write("x", "y").code == UGARIT_ERR_READ_ONLY);
        CHECK(cluster::ask(all[0]->address(), key, {"add", all[i]->name(), all[i]->address(), "vote"}, answer).ok());
    }
    auto wrong = key;
    wrong[0] ^= 1U;
    CHECK(!cluster::ask(all[0]->address(), wrong, {"status"}, answer).ok());
    until("all have a vote", [&] {
        const auto list = main_one()->servers().servers();
        return list.size() == 3U && std::all_of(list.begin(), list.end(), [](const auto &s) { return s.votes && (s.role == "main" || s.state == "ready"); });
    });
    until("an answer of the main server", [&] { return cluster::ask(all[1]->address(), key, {"nonsense"}, answer).code == UGARIT_ERR_INVALID_ARG; });
    until("the data", [&] { return all[1]->read("before") == "1" && all[2]->read("before") == "1"; });

    // The main server is lost, and comes back after more changes than its log or the others' go back.
    auto *lost = main_one();
    lost->crash();
    for (int i = 0; i < 300; ++i) write("after" + std::to_string(i), std::string(2000U, 'a'));
    CHECK(main_one()->checkpoint().ok() && main_one()->checkpoint().ok());
    lost->run();
    until("the lost server", [&] { return lost->read("after299").size() == 2000U && lost->count("after") == 300U; });
    std::cout << "copies: " << lost->copies << "\n";

    // Two servers have each partition, and everybody reads all rows.
    for (const auto number : partitions) {
        for (int i = 0; i < 50; ++i) write(row_key(number, i), std::to_string(number * 1000U + static_cast<unsigned>(i)));
    }
    write(cluster::rule_key(table), [] {
        const auto rule = cluster::encode_rule({2U, {}, {}});
        return std::string(rule.begin(), rule.end());
    }());
    const auto divided = [&] {
        const auto placed = main_one()->places().newest();
        return std::all_of(partitions.begin(), partitions.end(), [&](auto number) {
            const auto *place = placed->find(table, number);
            return place != nullptr && place->complete.size() == 2U && place->coming.empty();
        });
    };
    until("the division", divided);
    write(row_key(2U, 7), "changed");
    for (const auto &one : all) {
        until("the last change", [&] { return one->read(row_key(2U, 7)) == "changed"; });
        CHECK(one->count("row/") == 200U);
        // At first one server can have all of them. The next rounds even that out.
        until("the even division", [&] { return !one->places().newest()->absent(one->places().self()).empty(); });
        CHECK(one->count("row/") == 200U);
    }
    CHECK(cluster::ask(all[2]->address(), key, {"check"}, answer).ok());
    std::set<std::string> sums;
    for (std::size_t at = 0; at < answer.size(); at = answer.find('\n', at) + 1U) sums.insert(answer.substr(at + 2U, answer.find('\n', at) - at - 2U));
    CHECK(sums.size() == 1U && sums.begin()->size() == 64U);

    // Notes of every server arrive at the main one.
    for (const auto &one : all) CHECK(one->servers().command({"note", one->address()}, answer).ok());
    {
        auto *main = main_one();
        const std::lock_guard lock(main->notes_mu);
        CHECK(main->notes.size() == all.size());
        for (const auto &one : all) CHECK(std::count(main->notes.begin(), main->notes.end(), one->address()) == 1);
    }

    // Parts of a query go to the servers that have the rows.
    {
        const auto placed = all[0]->places().newest();
        std::vector<cluster::Piece> pieces;
        for (const auto number : partitions) pieces.push_back({std::to_string(number), placed->find(table, number)->complete});
        auto parts = all[0]->servers().run_elsewhere(all[0]->store()->committed_ts(), pieces, [](const auto &prefixes) {
            std::string out;
            for (const auto &one : prefixes) out += one;
            return out;
        });
        std::set<char> done;
        for (bool end = false; !end;) {
            std::string part;
            CHECK(parts->next(part, end).ok());
            if (!end) done.insert(part.begin() + 2, part.end());
        }
        CHECK(done == std::set<char>({'1', '2', '3', '4'}));
    }

    // A server that is lost has no rows that are only there.
    main_one()->crash();
    for (const auto &one : all) {
        if (one->runs()) until("all rows", [&] { return one->count("row/") == 200U; });
    }
    write("end", "1");
    for (const auto &one : all) {
        if (one->runs()) CHECK(one->close().ok());
    }
    all.clear();
    std::filesystem::remove_all(root);
    return EXIT_SUCCESS;
}

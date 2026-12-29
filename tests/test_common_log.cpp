#include "ugarit/framework/checkpoint.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/page_store.hpp"
#include "ugarit/framework/wal.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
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
using Random = std::mt19937_64;
using Rows = std::vector<MvccRow>;

const std::string kDir = "/db";
const ugarit_uuid_t kUuid{{9, 8, 7, 6, 5, 4, 3, 2, 1, 10, 11, 12, 13, 14, 15, 16}};

void ok(const Status &st, int line) {
    if (st.ok()) return;
    std::cerr << "line " << line << ": " << st.format() << "\n";
    std::abort();
}
#define OK(...) ok(__VA_ARGS__, __LINE__)

Bytes text(const std::string &s) { return {s.begin(), s.end()}; }
PageValue value(const std::string &s) { return std::make_shared<const Bytes>(text(s)); }

struct Log : CommonLog {
    std::atomic<std::uint64_t> term{0};
    std::atomic<std::uint64_t> last{0};

    [[nodiscard]] std::uint64_t writable_term() const noexcept override { return term; }
    void appended(std::uint64_t, std::uint64_t index) override { // Threads can report out of order.
        for (auto now = last.load(); now < index && !last.compare_exchange_weak(now, index);) {}
    }
};

// One server without a network: log, checkpoint and pages
struct Server {
    FaultFileSystem &fs;
    Log log;
    std::unique_ptr<LocalKeyStore> keys;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<MvccStore> store;

    explicit Server(FaultFileSystem &files, bool fresh = false, std::uint64_t segment = 64U << 20U, std::size_t memory = 1U << 20U,
                    const std::function<Placement *(const MvccStore &)> &placement = {}) : fs(files) {
        const auto new_keys = [&] { return std::make_unique<LocalKeyStore>(&fs, kDir, KeyStoreProtection::FILE_0600); };
        keys = new_keys();
        WalConfig config;
        config.new_format_version = 2U;
        config.wal_segment_size_bytes = segment;
        if (fresh) {
            OK(fs.create_directories(kDir));
            OK(WalEngine::init_fresh(&fs, keys.get(), kDir, kUuid, config));
        }
        keys = new_keys();
        wal = std::make_unique<WalEngine>();
        WalRecoveryResult found;
        OK(wal->open(&fs, keys.get(), kDir, config, &found));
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
            OK(CheckpointStore::load_checkpoint(fs, kDir, nullptr, &payload));
            OK(PageCheckpoint::decode(payload, &checkpoint));
        }
        PageStoreOptions options;
        options.cache_bytes = 200000U;
        options.key = key_for("UGARIT-PAGES");
        std::unique_ptr<PageStore> pages;
        OK(PageStore::open(fs, kDir + "/" + CheckpointStore::format_pages_filename(found.manifest.generation_id), kUuid, options, known ? &checkpoint.root : nullptr, &pages));
        OK(store->attach_pages(std::move(pages), known ? &checkpoint : nullptr));
        if (placement) store->set_placement(placement(*store));
        OK(store->replay_wal_records(found.records, true));
        store->attach_wal(wal.get());
        store->join_log(&log, memory);
        OK(store->read_history());
    }

    void save(const PageCheckpoint &next) { OK(CheckpointStore::create_checkpoint(fs, kDir, next.wal_lsn, next.encode(), nullptr, wal.get())); }

    void checkpoint() {
        if (store->applied_wal_lsn() == wal->manifest().checkpoint_lsn) return;
        PageCheckpoint next;
        OK(store->write_pages(&next));
        save(next);
        store->publish_pages(next);
    }

    // Like the database does, but it leaves some files for others.
    void remove_old_files(std::size_t keep) {
        const auto manifest = wal->manifest();
        std::uint64_t last = 0;
        for (std::size_t i = 0; i + 1U + keep < manifest.sealed_segments.size(); ++i) {
            const auto &s = manifest.sealed_segments[i];
            if (s.end_lsn > manifest.checkpoint_lsn) break;
            last = s.seg_num;
            const auto name = kDir + "/" + WalEngine::format_segment_filename(manifest.generation_id, s.seg_num);
            bool there = false;
            OK(fs.exists(name, &there));
            if (there) OK(fs.remove_file(name));
        }
        if (last != 0U) OK(wal->forget_sealed_segments(last));
    }

    [[nodiscard]] Rows rows() const {
        MvccTransaction tx;
        OK(store->begin(&tx));
        Rows out;
        OK(store->scan_prefix(tx, "", &out));
        return out;
    }
};

bool same_rows(const Rows &x, const Rows &y) {
    return std::equal(x.begin(), x.end(), y.begin(), y.end(), [](const auto &l, const auto &r) { return l.key == r.key && l.value == r.value; });
}

PageStore::ChangeSource source(const Rows &rows) {
    return [&rows, at = std::size_t{0}](PageStore::Change *out, bool *end) mutable {
        *end = at == rows.size();
        if (!*end) {
            *out = {rows[at].key, std::make_shared<const Bytes>(rows[at].value)};
            ++at;
        }
        return Status::Ok();
    };
}

// Three servers get entries, lose power, go on with another main server and are copied. An
// entry that a majority had stays, and every server applies the same ones.
void test_servers(std::uint64_t seed, int steps) {
    Random rng(seed);
    constexpr std::size_t kServers = 3U;
    const std::uint64_t segment = rng() % 2U == 0U ? 4096U : 64U << 20U;
    const std::size_t memory = rng() % 3U * 3000U;
    std::array<FaultFileSystem, kServers> disks;
    std::array<std::unique_ptr<Server>, kServers> servers;
    std::array<std::uint64_t, kServers> stored{}; // Of the main server's log, in its term
    for (std::size_t i = 0; i < kServers; ++i) servers[i] = std::make_unique<Server>(disks[i], true, segment, memory);
    std::vector<Bytes> known{{}}; // What was applied first at each index
    std::uint64_t term = 0, common = 0;
    std::size_t main = kServers;
    std::size_t copies = 0, from_files = 0, replaced = 0, elections = 0, crashes = 0;

    const auto apply = [&](std::size_t i, std::uint64_t to) {
        servers[i]->store->apply(to, [&](const LogEntry &entry, bool applied) {
            if (!applied) {
                UGARIT_CHECK(servers[i]->store->committed_ts() + 1U == entry.index);
                return;
            }
            UGARIT_CHECK(entry.index <= known.size());
            if (entry.index == known.size()) known.push_back(entry.encode());
            UGARIT_CHECK(known[entry.index] == entry.encode());
            UGARIT_CHECK(servers[i]->store->committed_ts() == entry.index);
        });
    };
    const auto restart = [&](std::size_t i, bool power) {
        servers[i].reset();
        if (power) disks[i].simulate_random_crash(rng());
        servers[i] = std::make_unique<Server>(disks[i], false, segment, memory);
        if (main == i) main = kServers;
        ++crashes;
    };
    const auto copy = [&](std::size_t to) {
        ++copies;
        auto &a = *servers[main]->store;
        auto &b = *servers[to];
        const auto rows = servers[main]->rows();
        const auto index = a.committed_ts();
        const auto of = a.term_at(index);
        UGARIT_CHECK(of.has_value());
        MvccTransaction old;
        OK(b.store->begin(&old));
        PageCheckpoint next;
        OK(b.store->write_copy(source(rows), &next));
        if (rng() % 8U == 0U) return restart(to, true);
        OK(b.store->place_copy(index, *of, &next));
        if (rng() % 8U == 0U) return restart(to, true);
        b.save(next);
        if (rng() % 8U == 0U) return restart(to, true);
        b.store->install_copy(next);
        bool found = false;
        Bytes bytes;
        UGARIT_CHECK(b.store->get(old, "k/1", &found, &bytes).code == UGARIT_ERR_STALE_SNAPSHOT);
        UGARIT_CHECK(b.store->committed_ts() == index && b.store->last_index() == index);
        UGARIT_CHECK(same_rows(b.rows(), rows));
    };
    const auto send = [&](std::size_t to, bool all) {
        auto &a = *servers[main]->store;
        auto &b = *servers[to]->store;
        std::uint64_t at = std::min(a.last_index(), b.last_index());
        for (;;) {
            const auto own = a.term_at(at);
            if (!own) return copy(to); // Not in the log any more
            const auto other = b.term_at(at);
            if (other == own) break;
            if (!other || at == b.committed_ts()) return copy(to);
            at = std::max(b.before_term_of(at), b.committed_ts());
        }
        std::unique_ptr<LogReader> reader;
        while (at < a.last_index()) {
            auto entries = a.entries(at + 1U, a.last_index(), 1U + rng() % 2000U);
            if (entries.empty()) {
                if (!reader || reader->next_index() != at + 1U) reader = std::make_unique<LogReader>(a, *servers[main]->wal, at + 1U);
                const auto st = reader->read(a.last_index(), 1U + rng() % 2000U, &entries);
                if (st.code == UGARIT_ERR_NOT_FOUND) return copy(to);
                OK(st);
                UGARIT_CHECK(!entries.empty());
                ++from_files;
            }
            std::vector<LogEntryPtr> received;
            for (const auto &entry : entries) {
                const auto bytes = entry->encode();
                auto decoded = std::make_shared<LogEntry>();
                OK(LogEntry::decode(bytes.data(), bytes.size(), decoded.get()));
                if (rng() % 50U == 0U) UGARIT_CHECK(!LogEntry::decode(bytes.data(), rng() % bytes.size(), std::make_unique<LogEntry>().get()).ok());
                received.push_back(std::move(decoded));
            }
            if (b.last_index() > at && b.term_at(at + 1U) != received.front()->term) ++replaced;
            OK(b.append_entries(received));
            at = received.back()->index;
            UGARIT_CHECK(b.term_at(at) == a.term_at(at));
            if (!all && rng() % 2U == 0U) break;
        }
        stored[to] = at;
    };
    const auto agree = [&] {
        auto sorted = stored;
        sorted[main] = servers[main]->store->last_index();
        std::sort(sorted.begin(), sorted.end());
        const auto index = sorted[kServers / 2U];
        if (index > common && servers[main]->store->term_at(index) == term) common = index;
        apply(main, common);
    };
    const auto elect = [&] {
        const auto candidate = rng() % kServers;
        const auto place = [&](std::size_t i) {
            const auto last = servers[i]->store->last_index();
            return std::pair{servers[i]->store->term_at(last).value_or(0U), last};
        };
        std::size_t behind = 0;
        for (std::size_t i = 0; i < kServers; ++i) behind += place(i) <= place(candidate) ? 1U : 0U;
        if (behind <= kServers / 2U) return;
        ++elections;
        if (main != kServers) servers[main]->log.term = 0U;
        main = candidate;
        ++term;
        stored.fill(0U);
        std::uint64_t index = 0;
        UGARIT_CHECK(servers[main]->store->last_index() >= common);
        OK(servers[main]->store->propose(term, {{"term", value(std::to_string(term))}}, &index));
        UGARIT_CHECK(index == servers[main]->store->last_index());
    };

    for (int step = 0; step < steps; ++step) {
        const auto what = rng() % 100U;
        if (main == kServers || what < 3U) {
            elect();
            continue;
        }
        if (what < 50U) {
            std::vector<LogWrite> writes;
            std::set<std::string> keys;
            for (auto n = rng() % 5U; n > 0U; --n) keys.insert("k/" + std::to_string(rng() % 80U));
            for (const auto &key : keys) writes.push_back({key, rng() % 4U == 0U ? nullptr : value(std::string(rng() % 300U, 'x') + std::to_string(rng()))});
            std::uint64_t index = 0;
            OK(servers[main]->store->propose(term, writes, &index));
            for (const auto &w : writes) {
                PageValue newest;
                OK(servers[main]->store->newest(w.key, &newest));
                UGARIT_CHECK(newest == w.value);
            }
        } else if (what < 85U) {
            const auto to = (main + 1U + rng() % (kServers - 1U)) % kServers;
            send(to, false);
            agree();
            if (main < kServers && servers[to]->store->term_at(stored[to]) == servers[main]->store->term_at(stored[to])) apply(to, std::min(common, stored[to]));
        } else if (what < 95U) {
            const auto i = rng() % kServers;
            servers[i]->checkpoint();
            servers[i]->remove_old_files(rng() % 3U);
        } else {
            restart(rng() % kServers, rng() % 3U != 0U);
        }
    }
    while (main == kServers) elect();
    for (int round = 0; round < 40; ++round) {
        for (std::size_t i = 0; i < kServers; ++i) {
            if (i != main) send(i, true);
        }
        if (main == kServers) elect();
    }
    agree();
    UGARIT_CHECK(common == servers[main]->store->last_index());
    std::map<std::string, Bytes> expected;
    for (std::size_t i = 1; i < known.size(); ++i) {
        LogEntry entry;
        OK(LogEntry::decode(known[i].data(), known[i].size(), &entry));
        for (const auto &w : entry.writes) {
            if (w.value) expected[w.key] = *w.value;
            else expected.erase(w.key);
        }
    }
    for (std::size_t i = 0; i < kServers; ++i) {
        apply(i, common);
        auto rows = servers[i]->rows();
        UGARIT_CHECK(servers[i]->store->committed_ts() == common && rows.size() == expected.size());
        for (const auto &row : rows) UGARIT_CHECK(expected.at(row.key) == row.value);
        // Alone again, with everything that is on the disk
        servers[i]->checkpoint();
        restart(i, false);
        UGARIT_CHECK(same_rows(servers[i]->rows(), rows));
    }
    std::cout << "seed " << seed << ": " << common << " entries, " << elections << " elections, " << replaced << " replaced, " << copies << " copies, "
              << from_files << " reads from files, " << crashes << " restarts\n";
}

// Transactions wait until their entry is applied, and hear what became of it.
void test_commits() {
    FaultFileSystem disk;
    auto server = std::make_unique<Server>(disk, true);
    auto &store = *server->store;
    auto &log = server->log;
    const auto put = [&](const std::string &key, std::uint64_t *index = nullptr) {
        MvccTransaction tx;
        OK(store.begin(&tx));
        Status st = store.put(tx, key, text("1"));
        return st.ok() ? store.commit(tx, index) : st;
    };
    const auto has = [&](const std::string &key) {
        MvccTransaction tx;
        OK(store.begin(&tx));
        bool found = false;
        Bytes bytes;
        OK(store.get(tx, key, &found, &bytes));
        return found;
    };
    const auto wait_for = [&](std::uint64_t index) {
        while (log.last != index) std::this_thread::yield();
    };
    UGARIT_CHECK(put("a").code == UGARIT_ERR_READ_ONLY);
    std::uint64_t index = 0;
    OK(store.propose(1U, {}, &index));
    store.apply(index);
    log.term = 1U;

    // Not seen before a majority has it
    std::uint64_t got = 0;
    std::thread writer([&] { OK(put("a", &got)); });
    wait_for(2U);
    UGARIT_CHECK(!has("a") && store.last_index() == 2U && store.committed_ts() == 1U);
    MvccTransaction second;
    OK(store.begin(&second));
    UGARIT_CHECK(store.put(second, "a", text("2")).code == UGARIT_ERR_WRITE_BUSY); // Still locked
    store.apply(2U);
    writer.join();
    UGARIT_CHECK(got == 2U && has("a"));
    UGARIT_CHECK(store.put(second, "a", text("2")).code == UGARIT_ERR_STALE_SNAPSHOT);
    store.abort(second);

    // The keys of a list have the index of the entry, also when others wait before it.
    std::vector<std::thread> many;
    for (int i = 0; i < 20; ++i) {
        many.emplace_back([&] {
            MvccTransaction tx;
            OK(store.begin(&tx));
            OK(store.append(tx, "list/", text("x")));
            std::uint64_t at = 0;
            OK(store.commit(tx, &at));
            UGARIT_CHECK(has(MvccStore::appended_key("list/", at, 0U)));
        });
    }
    wait_for(22U);
    store.apply(22U);
    for (auto &t : many) t.join();

    // Another main server has written something else in this place.
    MvccTransaction before;
    OK(store.begin(&before));
    OK(store.put(before, "c", text("1")));
    std::thread loser([&] {
        const auto st = put("b");
        UGARIT_CHECK(st.code == UGARIT_ERR_READ_ONLY && st.detail == StatusDetail::NONE);
    });
    wait_for(23U);
    log.term = 0U;
    auto other = std::make_shared<LogEntry>();
    *other = {23U, 2U, 5U, {{"z", value("other")}}};
    OK(store.append_entries({other}));
    loser.join();
    store.apply(23U);
    UGARIT_CHECK(!has("b") && has("z"));
    UGARIT_CHECK(store.commit(before).code == UGARIT_ERR_READ_ONLY);
    std::uint64_t none = 0;
    UGARIT_CHECK(store.propose(1U, {}, &none).code == UGARIT_ERR_READ_ONLY); // A main server of the past
    auto wrong = std::make_shared<LogEntry>(*other);
    wrong->term = 3U;
    UGARIT_CHECK(store.append_entries({wrong}).code == UGARIT_ERR_STALE_GENERATION);

    // Main server again, but a transaction of the time before does not go on.
    OK(store.begin(&before));
    OK(store.propose(4U, {}, &index));
    store.apply(index);
    log.term = 4U;
    UGARIT_CHECK(store.put(before, "c", text("1")).code == UGARIT_ERR_READ_ONLY);
    store.abort(before);

    // The others do not answer any more.
    std::thread unknown([&] {
        const auto st = put("d");
        UGARIT_CHECK(st.code == UGARIT_ERR_READ_ONLY && st.detail == StatusDetail::OUTCOME_UNKNOWN);
    });
    wait_for(25U);
    log.term = 0U;
    unknown.join();
    UGARIT_CHECK(!has("d"));
    // A stopped server returns at once.
    log.term = 4U;
    std::thread stopped([&] { UGARIT_CHECK(put("e").detail == StatusDetail::OUTCOME_UNKNOWN); });
    wait_for(26U);
    store.abandon_waiting();
    stopped.join();

    // They are still in the log, and count when a majority has them.
    server.reset();
    server = std::make_unique<Server>(disk);
    UGARIT_CHECK(server->store->last_index() == 26U && server->store->committed_ts() == 0U);
    server->store->apply(26U);
    UGARIT_CHECK(server->rows().size() == 24U); // a, 20 of the list, z, d and e
}

// Rows of the parts part/0/ to part/5/ are only on some servers. A key place/<part> names them:
// first those that can be read, and after a bar the ones that get the rows at the moment.
constexpr std::size_t kParts = 6U;

struct Places final : Placement {
    struct Place {
        std::string complete, coming;
        [[nodiscard]] bool stored(char server) const { return complete.find(server) != std::string::npos || coming.find(server) != std::string::npos; }
    };
    using Map = std::array<std::optional<Place>, kParts>; // None: everywhere
    using Read = std::function<std::unique_ptr<MvccTransaction>(char server, std::uint64_t snapshot, const MvccStore **store)>;

    char self;
    Read read;
    std::map<std::uint64_t, Map> maps;
    std::optional<char> only; // The entry copies rows to this server.

    Places(char name, Read reader) : self(name), read(std::move(reader)) { maps[0] = {}; }

    [[nodiscard]] static Place parse(const Bytes &bytes) {
        const std::string all(bytes.begin(), bytes.end());
        const auto bar = all.find('|');
        return {all.substr(0, bar), all.substr(bar + 1U)};
    }
    void load(const MvccStore &store) {
        MvccTransaction tx;
        OK(const_cast<MvccStore &>(store).begin(&tx));
        Rows rows;
        maps = {{0U, {}}};
        OK(store.scan_prefix(tx, "place/", &rows));
        Map map;
        for (const auto &row : rows) map[static_cast<std::size_t>(row.key[6] - '0')] = parse(row.value);
        maps[tx.snapshot_ts()] = map;
    }
    [[nodiscard]] const Map &at(std::uint64_t snapshot) const { return std::prev(maps.upper_bound(snapshot))->second; }
    [[nodiscard]] static std::optional<std::size_t> part_of(std::string_view key) {
        return key.starts_with("part/") && key.size() > 6U ? std::optional(static_cast<std::size_t>(key[5] - '0')) : std::nullopt;
    }

    [[nodiscard]] bool divides() const noexcept override { return true; }
    [[nodiscard]] bool applying(const LogEntry &entry) override {
        auto map = maps.rbegin()->second;
        bool changed = false;
        only.reset();
        for (const auto &w : entry.writes) {
            if (w.key == "only") only = static_cast<char>(w.value->front());
            if (!w.key.starts_with("place/")) continue;
            map[static_cast<std::size_t>(w.key[6] - '0')] = parse(*w.value);
            changed = true;
        }
        if (changed) maps[entry.index] = map;
        return only.has_value();
    }
    [[nodiscard]] bool keeps(std::string_view key) const override {
        const auto part = part_of(key);
        if (!part) return true;
        if (only) return *only == self;
        const auto &place = maps.rbegin()->second[*part];
        return !place || place->stored(self);
    }
    [[nodiscard]] Piece piece(std::string_view key, std::uint64_t snapshot) const override {
        const auto &map = at(snapshot);
        for (std::size_t p = 0; p < kParts; ++p) {
            const auto begin = "part/" + std::to_string(p) + "/", end = "part/" + std::to_string(p) + "0";
            if (!map[p] || map[p]->complete.find(self) != std::string::npos || key >= end) continue;
            if (key < begin) return {true, begin};
            return {false, end};
        }
        return {};
    }
    [[nodiscard]] char holder(std::string_view key, std::uint64_t snapshot) const {
        const auto &from = at(snapshot)[*part_of(key)]->complete;
        return from[snapshot % from.size()];
    }
    [[nodiscard]] Status get(std::uint64_t snapshot, std::string_view key, PageValue *out_value) const override {
        const MvccStore *store = nullptr;
        const auto tx = read(holder(key, snapshot), snapshot, &store);
        bool found = false;
        Bytes bytes;
        const auto st = store->get(*tx, key, &found, &bytes);
        *out_value = found ? std::make_shared<const Bytes>(bytes) : nullptr;
        return st;
    }
    [[nodiscard]] Status scan(std::uint64_t snapshot, std::string_view start, bool after, std::string_view end, std::size_t limit,
                              std::vector<Row> *out_rows, bool *out_done) const override {
        const MvccStore *store = nullptr;
        const auto tx = read(holder(start, snapshot), snapshot, &store);
        Rows rows;
        limit = std::min<std::size_t>(limit, 1U + snapshot % 7U);
        const auto st = store->scan_page(*tx, start, after, end, limit, &rows);
        for (auto &row : rows) out_rows->push_back({row.key, std::make_shared<const Bytes>(row.value)});
        *out_done = rows.size() < limit;
        return st;
    }
    [[nodiscard]] std::vector<Range> absent(std::uint64_t snapshot) const override {
        std::vector<Range> out;
        const auto &map = at(snapshot);
        for (std::size_t p = 0; p < kParts; ++p) {
            if (map[p] && !map[p]->stored(self)) out.push_back({"part/" + std::to_string(p) + "/", "part/" + std::to_string(p) + "0"});
        }
        return out;
    }
};

// Parts move between three servers while rows change and servers stop. Every snapshot of every
// server has the same rows, wherever they are, and a server has only the parts it should.
void test_places(std::uint64_t seed, int steps) {
    Random rng(seed);
    constexpr std::size_t kServers = 3U;
    std::array<FaultFileSystem, kServers> disks;
    std::array<std::unique_ptr<Server>, kServers> servers;
    std::array<std::unique_ptr<Places>, kServers> places;
    std::vector<std::map<std::string, Bytes>> known{{}}; // The rows after each entry
    std::vector<LogEntryPtr> log{nullptr};
    const auto apply = [&](std::size_t i, std::uint64_t to) {
        auto &store = *servers[i]->store;
        const auto last = store.last_index();
        if (to > last) OK(store.append_entries({log.begin() + static_cast<std::ptrdiff_t>(last) + 1, log.begin() + static_cast<std::ptrdiff_t>(to) + 1}));
        store.apply(to);
    };
    const Places::Read read = [&](char server, std::uint64_t snapshot, const MvccStore **store) {
        const auto i = static_cast<std::size_t>(server - '0');
        apply(i, snapshot);
        *store = servers[i]->store.get();
        auto tx = std::make_unique<MvccTransaction>();
        OK(servers[i]->store->begin_at(tx.get(), snapshot));
        return tx;
    };
    struct Reader {
        std::size_t server;
        MvccTransaction tx;
    };
    std::vector<std::unique_ptr<Reader>> readers;
    const auto hold = [&] {
        auto oldest = static_cast<std::uint64_t>(log.size()) - 1U;
        for (const auto &r : readers) oldest = std::min(oldest, r->tx.snapshot_ts());
        for (const auto &server : servers) oldest = std::min(oldest, server->store->committed_ts());
        for (const auto &server : servers) server->store->hold(std::max<std::uint64_t>(oldest, 1U));
    };
    const auto start = [&](std::size_t i, bool fresh) {
        servers[i] = std::make_unique<Server>(disks[i], fresh, 64U << 20U, 1U << 20U, [&](const MvccStore &store) {
            places[i] = std::make_unique<Places>(static_cast<char>('0' + i), read);
            places[i]->load(store);
            return places[i].get();
        });
        servers[i]->store->set_auto_prune_threshold(8U);
        servers[i]->store->hold(1U); // Until it is known what others read
    };
    for (std::size_t i = 0; i < kServers; ++i) start(i, true);
    const auto commit = [&](std::map<std::string, PageValue> changes) {
        auto entry = std::make_shared<LogEntry>();
        entry->index = log.size();
        entry->term = 1U;
        auto rows = known.back();
        for (auto &[key, now] : changes) {
            if (now) rows[key] = *now;
            else rows.erase(key);
            entry->writes.push_back({key, std::move(now)});
        }
        known.push_back(std::move(rows));
        log.push_back(std::move(entry));
    };
    const auto check = [&](const Reader &r) {
        const auto &rows = known[r.tx.snapshot_ts()];
        const auto &store = *servers[r.server]->store;
        Rows all, part;
        OK(store.scan_prefix(r.tx, "", &all));
        UGARIT_CHECK(all.size() == rows.size());
        auto it = rows.begin();
        for (const auto &row : all) {
            UGARIT_CHECK(row.key == it->first && row.value == it->second);
            ++it;
        }
        // In pages, and some of them
        const auto prefix = "part/" + std::to_string(rng() % kParts) + (rng() % 2U == 0U ? "/" : "");
        std::string after;
        std::vector<MvccRow> paged;
        do {
            OK(store.scan_prefix_page(r.tx, prefix, after, 3U, &part));
            for (const auto &row : part) paged.push_back(row);
            if (!part.empty()) after = part.back().key;
        } while (part.size() == 3U);
        std::size_t count = 0;
        for (const auto &[key, bytes] : rows) count += key.starts_with(prefix) ? 1U : 0U;
        UGARIT_CHECK(paged.size() == count);
        const auto key = "part/" + std::to_string(rng() % kParts) + "/" + std::to_string(rng() % 30U);
        bool found = false;
        Bytes bytes;
        OK(store.get(r.tx, key, &found, &bytes));
        UGARIT_CHECK(found == rows.contains(key) && (!found || bytes == rows.at(key)));
        std::string from, to;
        for (std::size_t n = 0; n < 100U; ++n) { // Cuts the whole range into parts.
            OK(store.split(r.tx, from, {}, 5U, &to));
            if (to.empty()) break;
            UGARIT_CHECK(to > from);
            from = to;
        }
    };
    struct Move {
        std::size_t part;
        char to;
        std::string after;
    };
    std::optional<Move> move;
    std::size_t moves = 0, restarts = 0;
    std::array<Places::Place, kParts> now;
    const auto place_value = [&](std::size_t p) { return value(now[p].complete + "|" + now[p].coming); };
    {
        std::map<std::string, PageValue> first{{"only", nullptr}, {"x", value("everywhere")}};
        for (std::size_t p = 0; p < kParts; ++p) {
            now[p].complete = std::string(1U, static_cast<char>('0' + p % kServers));
            if (p < 2U) now[p].complete += static_cast<char>('0' + (p + 1U) % kServers);
            first["place/" + std::to_string(p)] = place_value(p);
        }
        first.erase("only");
        commit(std::move(first));
    }
    for (int step = 0; step < steps; ++step) {
        const auto what = rng() % 100U;
        const auto one = rng() % kServers;
        const auto last = static_cast<std::uint64_t>(log.size()) - 1U;
        if (what < 40U) {
            std::map<std::string, PageValue> changes;
            for (auto n = 1U + rng() % 5U; n > 0U; --n) {
                const auto key = (rng() % 5U == 0U ? "z/" : "part/" + std::to_string(rng() % kParts) + "/") + std::to_string(rng() % 30U);
                changes[key] = rng() % 3U == 0U ? nullptr : value(std::string(rng() % 100U, 'x') + std::to_string(rng()));
            }
            commit(std::move(changes));
        } else if (what < 60U) {
            const auto applied = servers[one]->store->committed_ts();
            apply(one, applied + rng() % (last - applied + 1U));
        } else if (what < 70U) {
            if (servers[one]->store->committed_ts() == 0U) continue;
            auto reader = std::make_unique<Reader>();
            reader->server = one;
            OK(servers[one]->store->begin(&reader->tx));
            check(*reader);
            readers.push_back(std::move(reader));
        } else if (what < 78U) {
            if (!readers.empty()) {
                const auto it = readers.begin() + static_cast<std::ptrdiff_t>(rng() % readers.size());
                check(**it);
                readers.erase(it);
            }
            hold();
        } else if (what < 86U) {
            servers[one]->checkpoint();
        } else if (what < 89U) {
            std::erase_if(readers, [&](const auto &r) { return r->server == one; });
            const auto applied = servers[one]->store->committed_ts();
            servers[one].reset();
            if (rng() % 2U == 0U) disks[one].simulate_random_crash(rng());
            start(one, false);
            // Entries that the others have applied are final.
            UGARIT_CHECK(servers[one]->store->last_index() >= applied);
            apply(one, applied);
            // Its versions from before are gone, so older snapshots of others end.
            readers.clear();
            for (std::size_t i = 0; i < kServers; ++i) apply(i, last);
            hold();
            ++restarts;
        } else if (!move) {
            Move next{rng() % kParts, static_cast<char>('0' + one), {}};
            auto &place = now[next.part];
            if (place.complete.find(next.to) != std::string::npos) continue;
            const auto name = "part/" + std::to_string(next.part);
            bool old = false;
            apply(one, last);
            OK(servers[one]->store->has_any(name + "/", name + "0", &old));
            if (old) { // From before. A checkpoint removes it when nobody reads it.
                servers[one]->checkpoint();
                continue;
            }
            place.coming = std::string(1U, next.to);
            commit({{"place/" + std::to_string(next.part), place_value(next.part)}});
            move = next;
        } else {
            // Some rows as they are at this moment
            const auto name = "part/" + std::to_string(move->part) + "/";
            std::map<std::string, PageValue> some{{"only", value(std::string(1U, move->to))}};
            const auto &rows = known.back();
            for (auto it = rows.upper_bound(move->after.empty() ? name : move->after); it != rows.end() && it->first.starts_with(name) && some.size() < 6U; ++it) {
                some[it->first] = std::make_shared<const Bytes>(it->second);
                move->after = it->first;
            }
            if (some.size() > 1U) {
                commit(std::move(some));
                continue;
            }
            auto &place = now[move->part];
            if (place.complete.size() > 1U || rng() % 2U == 0U) place.complete.erase(rng() % place.complete.size(), 1U);
            place.complete += move->to;
            place.coming.clear();
            commit({{"place/" + std::to_string(move->part), place_value(move->part)}});
            move.reset();
            ++moves;
        }
    }
    readers.clear();
    const auto last = static_cast<std::uint64_t>(log.size()) - 1U;
    for (std::size_t i = 0; i < kServers; ++i) apply(i, last);
    hold();
    for (std::size_t i = 0; i < kServers; ++i) {
        commit({{"y", value("1")}});
        for (std::size_t k = 0; k < kServers; ++k) apply(k, log.size() - 1U);
        hold();
        servers[i]->checkpoint();
        for (std::size_t p = 0; p < kParts; ++p) {
            bool any = false;
            const auto name = "part/" + std::to_string(p);
            OK(servers[i]->store->has_any(name + "/", name + "0", &any));
            UGARIT_CHECK(!any || now[p].stored(static_cast<char>('0' + i)));
        }
        Reader reader{i, {}};
        OK(servers[i]->store->begin(&reader.tx));
        check(reader);
    }
    UGARIT_CHECK(moves > 0U);
    std::cout << "seed " << seed << ": " << last << " entries, " << moves << " moves, " << restarts << " restarts\n";
}

} // namespace

int main(int argc, char **argv) {
    if (argc > 1 && std::string(argv[1]) == "commits") {
        test_commits();
    } else if (argc > 1 && std::string(argv[1]) == "places") {
        const std::uint64_t first = argc > 2 ? std::strtoull(argv[2], nullptr, 10) : 1U, count = argc > 3 ? std::strtoull(argv[3], nullptr, 10) : 20U;
        for (std::uint64_t seed = first; seed < first + count; ++seed) test_places(seed, 1500);
    } else {
        const std::uint64_t first = argc > 1 ? std::strtoull(argv[1], nullptr, 10) : 1U, count = argc > 2 ? std::strtoull(argv[2], nullptr, 10) : 20U;
        for (std::uint64_t seed = first; seed < first + count; ++seed) test_servers(seed, 600);
    }
    std::cout << "[C11] ALL TESTS PASSED\n";
    return 0;
}

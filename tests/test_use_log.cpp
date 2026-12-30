// When objects were last used, in memory and with the data
#include "ugarit/framework/use_log.hpp"

#include <cstdlib>
#include <iostream>
#include <thread>

using namespace ugarit::framework;
using Kind = UseLog::Kind;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::cerr << "line " << __LINE__ << ": " << #condition << "\n"; \
            std::_Exit(EXIT_FAILURE);                                       \
        }                                                                   \
    } while (false)

namespace {

constexpr std::string_view root = "uses/";
constexpr std::int64_t hour = UseLog::step, start = 1000 * hour;

std::map<std::string, Use> all(const UseLog &log, MvccStore &store) {
    MvccTransaction tx;
    std::map<std::string, Use> out;
    CHECK(store.begin(&tx).ok() && log.load(store, tx, root, out).ok());
    store.abort(tx);
    return out;
}

bool is(const Use &use, std::int64_t since, std::int64_t read, std::int64_t written) { return use.since == since && use.read == read && use.written == written; }

void kept() {
    MvccStore store;
    UseLog log;
    CHECK(!log.waiting() && log.save(store, root, {"a", "b", "c"}, start).ok());
    log.note("a", Kind::Read, start + 5);
    log.note("a", Kind::Read, start + 6); // Within one hour
    log.note("b", Kind::Write, start + 7);
    CHECK(log.waiting());
    auto now = all(log, store);
    CHECK(now.size() == 3U && is(now["a"], start, start + 5, 0) && is(now["b"], start, 0, start + 7) && is(now["c"], start, 0, 0) && now["b"].last() == start + 7);
    CHECK(log.save(store, root, {"a", "b", "c"}, start + 9).ok() && !log.waiting());
    const auto before = store.committed_ts();
    log.note("a", Kind::Read, start + hour);
    CHECK(!log.waiting() && log.save(store, root, {"a", "b", "c"}, start + hour).ok() && store.committed_ts() == before); // Nothing was written.

    // After a restart. The first note does not write when the kept one is not an hour old.
    UseLog next;
    now = all(next, store);
    CHECK(is(now["a"], start, start + 5, 0) && is(now["b"], start, 0, start + 7));
    next.note("a", Kind::Read, start + 8);
    CHECK(next.save(store, root, {"a", "b", "c"}, start + 9).ok() && store.committed_ts() == before);
    next.note("a", Kind::Read, start + 2 * hour);
    // b is gone, and d is new.
    next.note("b", Kind::Read, start + 2 * hour);
    CHECK(next.save(store, root, {"a", "c", "d"}, start + 3 * hour).ok());
    now = all(UseLog(), store);
    CHECK(now.size() == 3U && is(now["a"], start, start + 2 * hour, 0) && is(now["d"], start + 3 * hour, 0, 0));
    CHECK(!all(next, store).contains("b"));

    MvccTransaction tx;
    CHECK(store.begin(&tx).ok() && store.put(tx, "uses/a", {1, 2, 3}).ok() && store.commit(tx).ok());
    CHECK(next.save(store, root, {"a"}, start).code == UGARIT_ERR_CORRUPTION);
}

void other_server() {
    MvccStore store;
    UseLog here, there;
    here.note("a", Kind::Read, start);
    here.note("b", Kind::Write, start + 1);
    CHECK(here.take().size() == 2U && !here.waiting());
    here.give_back(); // It could not be reached.
    CHECK(here.waiting());
    for (const auto &note : here.take()) there.note(note.name, note.kind, note.micros);
    CHECK(here.take().empty() && there.save(store, root, {"a", "b"}, start).ok());
    auto now = all(UseLog(), store);
    CHECK(is(now["a"], start, start, 0) && is(now["b"], start, 0, start + 1));
}

void threads() {
    MvccStore store;
    UseLog log;
    std::set<std::string> names;
    for (int i = 0; i < 50; ++i) names.insert("n" + std::to_string(i));
    std::vector<std::thread> all_threads;
    for (int t = 0; t < 4; ++t) {
        all_threads.emplace_back([&] {
            for (int round = 0; round < 200; ++round) {
                for (const auto &name : names) log.note(name, Kind::Read, start + round * hour);
            }
        });
    }
    for (int i = 0; i < 20; ++i) CHECK(log.save(store, root, names, start).ok());
    for (auto &thread : all_threads) thread.join();
    CHECK(log.save(store, root, names, start).ok());
    const auto now = all(UseLog(), store);
    CHECK(now.size() == names.size());
    for (const auto &[_, use] : now) CHECK(use.read == start + 199 * hour);
}

} // namespace

int main() {
    kept();
    other_server();
    threads();
    std::cout << "ok\n";
    return 0;
}

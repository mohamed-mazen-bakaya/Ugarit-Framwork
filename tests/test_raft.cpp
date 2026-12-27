// The rules of a cluster in simulated time: thousands of runs with lost, late and repeated
// messages, cut connections, servers that stop, and changes of the members
#include "ugarit/framework/raft.hpp"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <queue>
#include <set>

using namespace ugarit::framework;
using namespace std::chrono_literals;

#define CHECK(condition)                                                                                    \
    do {                                                                                                    \
        if (!(condition)) {                                                                                 \
            std::cerr << "line " << __LINE__ << ": " << #condition << " (seed " << seed_now << ")\n";       \
            std::_Exit(EXIT_FAILURE);                                                                       \
        }                                                                                                   \
    } while (false)

namespace {

std::uint64_t seed_now = 0;

struct Entry {
    std::uint64_t term = 0;
    std::uint64_t value = 0;
    std::vector<RaftMember> members; // Of a change of the list

    bool operator==(const Entry &) const = default;
};

struct Disk : RaftLog { // Stays when the server stops
    std::vector<Entry> log{Entry{}};
    RaftState state;
    std::vector<RaftMember> first;

    std::uint64_t last_index() const override { return log.size() - 1U; }
    std::optional<std::uint64_t> term_at(std::uint64_t index) const override {
        return index < log.size() ? std::optional(log[index].term) : std::nullopt;
    }
    std::vector<RaftMember> members() const {
        for (std::size_t i = log.size(); i-- > 0U;) {
            if (!log[i].members.empty()) return log[i].members;
        }
        return first;
    }
};

class World {
public:
    explicit World(std::uint64_t seed, std::size_t servers, std::size_t voters) : random_(seed) {
        std::vector<RaftMember> members;
        for (std::size_t i = 0; i < servers; ++i) members.push_back({name(i), i < voters});
        for (const auto &m : members) {
            disks_[m.name].first = members;
            start(m.name);
        }
    }

    static std::string name(std::size_t i) { return std::string(1U, static_cast<char>('a' + i)); }

    void start(const std::string &who) {
        auto &disk = disks_[who];
        raft_[who] = std::make_unique<Raft>(Raft::Options{who, 1000ms, 100ms, random_() | 1U}, disk.state, disk.members(), disk,
                                            [&disk](const RaftState &state) { disk.state = state; return Status::Ok(); }, now_);
        ++life_[who];
    }
    void stop(const std::string &who) { raft_[who].reset(); }

    // One millisecond
    void step() {
        now_ += 1ms;
        while (!events_.empty() && events_.top().at <= now_) {
            const auto work = events_.top().work;
            events_.pop();
            work();
        }
        for (auto &[who, raft] : raft_) {
            if (!raft || !chance(5U)) continue;
            raft->tick(now_);
            talk(who, *raft);
        }
        check();
    }
    void run(std::size_t milliseconds) {
        for (std::size_t i = 0; i < milliseconds; ++i) step();
    }

    // Gives an entry to a server that thinks it is the main one.
    bool write(const std::string &who, std::vector<RaftMember> members = {}) {
        auto &raft = raft_[who];
        if (!raft || raft->role() != RaftRole::Main) return false;
        auto &disk = disks_[who];
        disk.log.push_back({raft->term(), ++values_, std::move(members)});
        if (!disk.log.back().members.empty()) raft->set_members(disk.members(), now_);
        raft->appended(raft->term(), disk.last_index());
        return true;
    }
    std::string main() const {
        for (const auto &[who, raft] : raft_) {
            if (raft && raft->is_main(now_)) return who;
        }
        return {};
    }
    std::uint64_t random(std::uint64_t below) { return random_() % below; }
    bool chance(std::uint64_t one_in) { return random(one_in) == 0U; }

    std::map<std::string, std::unique_ptr<Raft>> raft_;
    std::map<std::string, Disk> disks_;
    std::set<std::pair<std::string, std::string>> cut_; // Messages from the first to the second are lost.
    std::uint64_t loss_ = 0;                             // One of so many messages, 0 for none
    std::uint64_t delay_ = 5;
    std::vector<Entry> agreed_{Entry{}}; // What some server ever called final
    Raft::Time now_{std::chrono::hours(1)};
    std::uint64_t mains_ = 0;

private:
    struct Event {
        Raft::Time at;
        std::uint64_t number;
        std::function<void()> work;
        bool operator<(const Event &other) const { return std::tie(at, number) > std::tie(other.at, other.number); }
    };

    void later(std::function<void()> work) { events_.push({now_ + std::chrono::milliseconds(1U + random(delay_)), ++numbers_, std::move(work)}); }

    // A request and its answer. Both can be lost, and servers can stop meanwhile.
    template <class Work, class Done> void send(const std::string &from, const std::string &to, Work work, Done done) {
        const auto life = life_[from];
        if (cut_.contains({from, to}) || (loss_ != 0U && chance(loss_))) return;
        const std::size_t copies = loss_ != 0U && chance(20U) ? 2U : 1U;
        for (std::size_t i = 0; i < copies; ++i) {
            later([=, this] {
                if (!raft_[to]) return;
                const auto answer = work(*raft_[to], disks_[to]);
                if (cut_.contains({to, from}) || (loss_ != 0U && chance(loss_))) return;
                later([=, this] {
                    if (raft_[from] && life_[from] == life) done(*raft_[from], answer);
                });
            });
        }
    }

    void talk(const std::string &who, Raft &raft) {
        const auto members = raft.members();
        for (const auto &member : members) {
            const auto &other = member.name;
            if (other == who) continue;
            if (const auto asked = raft.ask_vote(other)) {
                send(who, other, [=, this](Raft &r, Disk &) { return r.on_vote(who, *asked, now_); },
                     [=, this](Raft &r, const RaftVoteAnswer &answer) { r.vote_answered(other, *asked, answer, now_); });
            }
            if (const auto asked = raft.beat(other, now_)) {
                const auto sent = now_;
                send(who, other, [=, this](Raft &r, Disk &) { return r.on_beat(who, *asked, now_); },
                     [=, this](Raft &r, const RaftBeatAnswer &answer) { r.beat_answered(other, *asked, answer, sent, now_); });
            }
            auto &busy = busy_[{who, other}];
            if (now_ < busy) continue;
            const auto next = raft.next_entries(other);
            if (!next) continue;
            CHECK(!next->needs_copy);
            busy = now_ + 40ms; // Also an answer that never comes ends the wait.
            std::vector<Entry> entries;
            const auto &log = disks_[who].log;
            for (auto i = next->from; i <= next->to; ++i) entries.push_back(log[i]);
            struct Answer {
                std::uint64_t term = 0;
                bool accepted = false;
                std::uint64_t stored = 0;
            };
            const auto sent = now_;
            const auto head = next->head;
            send(who, other,
                 [=, this](Raft &r, Disk &disk) -> Answer {
                     if (!r.accepts(who, head.term, now_)) return {r.term(), false, 0U};
                     if (disk.term_at(head.after_index) != head.after_term) return {r.term(), false, std::min(disk.last_index(), head.after_index - 1U)};
                     auto index = head.after_index;
                     bool members_change = false;
                     for (const auto &entry : entries) {
                         ++index;
                         if (disk.term_at(index) == entry.term) continue;
                         if (index <= disk.last_index()) {
                             CHECK(index > r.commit());
                             disk.log.resize(index);
                             members_change = true;
                         }
                         disk.log.push_back(entry);
                         members_change = members_change || !entry.members.empty();
                     }
                     if (members_change) r.set_members(disk.members(), now_);
                     r.stored(head.term, index, head.commit);
                     return {r.term(), true, index};
                 },
                 [=, this](Raft &r, const Answer &answer) {
                     busy_[{who, other}] = now_;
                     r.entries_answered(other, head, answer.term, answer.accepted, answer.stored, sent, now_);
                 });
        }
    }

    void check() {
        std::size_t mains = 0;
        for (const auto &[who, raft] : raft_) {
            if (!raft) continue;
            if (raft->is_main(now_)) ++mains;
            if (raft->role() == RaftRole::Main) {
                const auto [it, added] = terms_.emplace(raft->term(), who);
                CHECK(it->second == who); // Each term has one main server.
                mains_ += added ? 1U : 0U;
            }
            // What is final is the same everywhere, for ever.
            const auto &log = disks_[who].log;
            CHECK(raft->commit() < log.size());
            auto &seen = seen_[who];
            if (seen > raft->commit()) seen = 0; // After a restart
            for (; seen <= raft->commit(); ++seen) {
                if (seen < agreed_.size()) CHECK(agreed_[seen] == log[seen]);
                else agreed_.push_back(log[seen]);
            }
        }
        CHECK(mains <= 1U); // Never two that both are certain
    }

    std::mt19937_64 random_;
    std::priority_queue<Event> events_;
    std::uint64_t numbers_ = 0;
    std::uint64_t values_ = 0;
    std::map<std::pair<std::string, std::string>, Raft::Time> busy_;
    std::map<std::string, std::uint64_t> life_;
    std::map<std::string, std::uint64_t> seen_;
    std::map<std::uint64_t, std::string> terms_;
};

// Until all servers that run have everything
void settle(World &w) {
    w.cut_.clear();
    w.loss_ = 0;
    w.delay_ = 5;
    for (auto &[who, raft] : w.raft_) {
        if (!raft) w.start(who);
    }
    std::string main;
    for (int i = 0; i < 100 && main.empty(); ++i) {
        w.run(200);
        main = w.main();
    }
    CHECK(!main.empty() && w.write(main));
    w.run(1500);
    main = w.main();
    CHECK(!main.empty());
    const auto &log = w.disks_[main].log;
    for (const auto &member : w.raft_[main]->members()) {
        CHECK(w.disks_[member.name].log == log);
        CHECK(w.raft_[member.name]->commit() == log.size() - 1U);
        CHECK(w.raft_[member.name]->main_server() == main);
    }
    CHECK(w.agreed_ == log);
}

void calm() {
    World w(1, 3, 3);
    w.run(4000);
    const auto main = w.main();
    CHECK(!main.empty() && w.mains_ == 1U);
    for (int i = 0; i < 100; ++i) CHECK(w.write(main));
    w.run(200);
    CHECK(w.agreed_.size() == 101U);
    w.run(60'000);
    CHECK(w.main() == main && w.mains_ == 1U); // Nobody is elected without a reason.

    // A server that starts again knows what is final, also when nothing new is written.
    for (const auto &[who, disk] : w.disks_) {
        if (who == main) continue;
        w.stop(who);
        w.run(100);
        w.start(who);
        w.run(500);
        CHECK(w.main() == main && w.raft_[who]->commit() == 100U);
    }

    // The main server stops, and another one takes over in time.
    w.stop(main);
    std::size_t waited = 0;
    while (w.main().empty() && waited < 10'000) { w.run(10); waited += 10; }
    const auto second = w.main();
    CHECK(waited < 5'000 && second != main);
    CHECK(w.write(second));
    w.run(200);
    CHECK(w.agreed_.size() == 102U);

    // One of three does not decide anything.
    for (std::size_t i = 0; i < 3U; ++i) {
        if (World::name(i) != main && World::name(i) != second) w.stop(World::name(i));
    }
    CHECK(w.write(second));
    w.run(1500);
    CHECK(w.main().empty() && w.raft_[second]->role() != RaftRole::Main && w.agreed_.size() == 102U);
    settle(w);

    // A server that was cut off does not disturb when it is back.
    const auto third = w.main();
    const auto away = third == "a" ? "b" : "a";
    for (std::size_t i = 0; i < 3U; ++i) {
        w.cut_.insert({away, World::name(i)});
        w.cut_.insert({World::name(i), away});
    }
    const auto mains = w.mains_;
    w.run(30'000);
    CHECK(w.main() == third);
    w.cut_.clear();
    w.run(5000);
    CHECK(w.main() == third && w.mains_ == mains);

    // A planned change
    const auto term = w.raft_[third]->term();
    w.raft_[third]->resign(w.now_);
    w.raft_[away]->take_over(term, w.now_);
    w.run(300);
    CHECK(w.main() == away);
    settle(w);
}

void alone() {
    World w(2, 2, 1); // One vote, and one server that only gets the log
    w.run(500);
    CHECK(w.main() == "a" && w.write("a"));
    w.run(100);
    CHECK(w.disks_["b"].log.size() == 2U);
    w.stop("b");
    CHECK(w.write("a"));
    w.run(100);
    CHECK(w.agreed_.size() == 3U); // Nobody waits for b.
    w.start("b");
    w.run(1000);
    CHECK(w.disks_["b"].log.size() == 3U && w.raft_["b"]->commit() == 2U);
    w.stop("a");
    w.run(10'000);
    CHECK(w.main().empty());
}

// Single rules, in the order of messages that random runs seldom have
void rules() {
    const std::vector<RaftMember> members{{"a"}, {"b"}, {"c"}};
    const Raft::Time begin{std::chrono::hours(1)};
    const auto make = [&](const std::string &who, Disk &disk) {
        return Raft({who, 1000ms, 100ms, 7U}, disk.state, members, disk, [&disk](const RaftState &state) { disk.state = state; return Status::Ok(); }, begin);
    };
    const auto elect = [&](Raft &raft, Raft::Time now) {
        raft.tick(now);
        for (int i = 0; i < 2; ++i) { // First it only asks.
            const auto asked = raft.ask_vote("b");
            CHECK(asked.has_value());
            raft.vote_answered("b", *asked, {raft.term(), true}, now);
        }
        CHECK(raft.role() == RaftRole::Main);
    };
    {
        // An entry of an older term is on a majority. It can still be replaced, so it is not
        // final before an entry of the own term is there too.
        Disk disk;
        disk.log = {Entry{}, {1U, 1U, {}}, {2U, 2U, {}}};
        disk.state = {3U, {}};
        auto raft = make("a", disk);
        const auto now = begin + 5s;
        elect(raft, now);
        CHECK(raft.term() == 4U);
        raft.appended(4U, 2U);
        raft.entries_answered("b", {4U, 1U, 1U, 0U}, 4U, true, 2U, now, now);
        CHECK(raft.commit() == 0U);
        disk.log.push_back({4U, 3U, {}});
        raft.appended(4U, 3U);
        CHECK(raft.commit() == 0U);
        raft.entries_answered("c", {4U, 2U, 2U, 0U}, 4U, true, 3U, now, now);
        CHECK(raft.commit() == 3U);
    }
    {
        // Who hears a main server votes for nobody else, and does not go to a newer term.
        Disk disk;
        disk.state = {1U, {}};
        auto raft = make("a", disk);
        auto now = begin + 5s;
        CHECK(raft.on_beat("b", {1U, 0U}, now).accepted);
        CHECK(!raft.on_vote("c", {2U, 9U, 1U, true, false}, now + 900ms).granted);
        CHECK(!raft.on_vote("c", {2U, 9U, 1U, false, false}, now + 900ms).granted && raft.term() == 1U);
        CHECK(raft.on_vote("c", {2U, 9U, 1U, true, false}, now + 1000ms).granted && raft.term() == 1U);
        CHECK(raft.on_vote("c", {2U, 9U, 1U, false, false}, now + 1000ms).granted && raft.term() == 2U);
        CHECK(!raft.on_vote("b", {2U, 9U, 1U, false, false}, now + 1000ms).granted); // One vote in a term
    }
    {
        // The word to take over from a main server of the past is too late.
        Disk disk;
        disk.state = {5U, {}};
        auto raft = make("a", disk);
        raft.take_over(4U, begin);
        CHECK(raft.role() == RaftRole::Standby && raft.term() == 5U);
        raft.take_over(5U, begin);
        const auto asked = raft.ask_vote("b");
        CHECK(raft.role() == RaftRole::Candidate && raft.term() == 6U && asked && asked->planned && !asked->only_asks);
    }
}

void chaos(std::uint64_t seed) {
    seed_now = seed;
    const std::size_t servers = 1U + seed % 5U;
    World w(seed, servers, std::max<std::size_t>(1U, servers - (seed / 5U) % 2U));
    for (int round = 0; round < 60; ++round) {
        w.loss_ = w.chance(3U) ? 2U + w.random(10U) : 0U;
        w.delay_ = w.chance(4U) ? 400U : 5U;
        switch (w.random(8U)) {
        case 0: {
            const auto who = World::name(w.random(servers));
            if (w.raft_[who]) { w.stop(who); }
            break;
        }
        case 1: {
            const auto who = World::name(w.random(servers));
            if (!w.raft_[who]) { w.start(who); }
            break;
        }
        case 2: {
            const auto who = World::name(w.random(servers));
            for (std::size_t i = 0; i < servers; ++i) {
                w.cut_.insert({who, World::name(i)});
                if (w.chance(2U)) w.cut_.insert({World::name(i), who});
            }
            break;
        }
        case 6: // One direction of one connection
        case 7:
            w.cut_.insert({World::name(w.random(servers)), World::name(w.random(servers))});
            break;
        case 3:
            w.cut_.clear();
            break;
        case 4: { // A change of one member. The one before must be final.
            const auto who = World::name(w.random(servers));
            auto &raft = w.raft_[who];
            if (!raft || raft->role() != RaftRole::Main) break;
            const auto &log = w.disks_[who].log;
            bool open = w.disks_[who].term_at(raft->commit()) != raft->term();
            for (auto i = raft->commit() + 1U; i < log.size(); ++i) open = open || !log[i].members.empty();
            auto members = raft->members();
            auto &one = members[w.random(members.size())];
            if (open || one.name == who) break;
            one.votes = !one.votes;
            CHECK(w.write(who, members));
            break;
        }
        default: {
            const auto who = World::name(w.random(servers));
            auto &old = w.raft_[World::name(w.random(servers))];
            if (!w.raft_[who] || !old || old->role() != RaftRole::Main) break;
            const auto term = old->term();
            old->resign(w.now_);
            w.raft_[who]->take_over(term, w.now_);
        }
        }
        for (int i = 0; i < 20; ++i) {
            (void)w.write(World::name(w.random(servers)));
            w.run(1U + w.random(100U));
            const auto who = World::name(w.random(servers)); // Stops at any moment, and comes back at once.
            if (w.chance(15U) && w.raft_[who]) w.start(who);
        }
    }
    settle(w);
    seed_now = 0;
}

} // namespace

int main(int argc, char **argv) {
    const std::uint64_t first = argc > 1 ? std::strtoull(argv[1], nullptr, 10) : 1U;
    const std::uint64_t count = argc > 2 ? std::strtoull(argv[2], nullptr, 10) : 60U;
    rules();
    calm();
    alone();
    for (auto seed = first; seed < first + count; ++seed) chaos(seed);
    std::cout << "raft tests passed\n";
    return EXIT_SUCCESS;
}

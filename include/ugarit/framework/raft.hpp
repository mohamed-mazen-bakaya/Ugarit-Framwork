#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <vector>

#include "ugarit/framework/status.hpp"

namespace ugarit::framework {

// The rules by which the servers of a cluster agree on one main server and on one log
// (Raft, Ongaro and Ousterhout 2014, with pre-votes, a lease of the main server and changes
// of one server at a time). This part has no threads, files and connections of its own: the
// caller brings the time, sends the requests and stores the log.

struct RaftMember {
    std::string name;
    bool votes = true; // A server without a vote gets the log, and nobody waits for it.

    bool operator==(const RaftMember &) const = default;
};

// What must be on disk before a server answers
struct RaftState {
    std::uint64_t term = 0;
    std::string vote; // Whom this server voted for in the term

    bool operator==(const RaftState &) const = default;
};

// The log of this server. Entries that are not known to be on a majority can be replaced.
class RaftLog {
public:
    virtual ~RaftLog() = default;
    [[nodiscard]] virtual std::uint64_t last_index() const = 0;
    // Nothing for an entry that is not there, or not any more
    [[nodiscard]] virtual std::optional<std::uint64_t> term_at(std::uint64_t index) const = 0;
};

struct RaftVoteRequest {
    std::uint64_t term = 0;
    std::uint64_t last_index = 0;
    std::uint64_t last_term = 0;
    bool only_asks = false; // Would you vote for me? Changes nothing.
    bool planned = false;   // The main server asked for this change.
};

struct RaftVoteAnswer {
    std::uint64_t term = 0;
    bool granted = false;
};

struct RaftBeat {
    std::uint64_t term = 0;
    std::uint64_t commit = 0;
};

struct RaftBeatAnswer {
    std::uint64_t term = 0;
    bool accepted = false;
    std::uint64_t common = 0; // Up to here the server knows that its log is the one of the main server.
};

// Comes before entries: they follow the entry with this index and term.
struct RaftAppend {
    std::uint64_t term = 0;
    std::uint64_t after_index = 0;
    std::uint64_t after_term = 0;
    std::uint64_t commit = 0;
};

enum class RaftRole { Standby, Candidate, Main };

class Raft {
public:
    using Clock = std::chrono::steady_clock;
    using Time = Clock::time_point;

    struct Options {
        std::string name;
        // Without a word from the main server for so long, and up to twice as long, another one is elected.
        std::chrono::milliseconds election_time{1500};
        std::chrono::milliseconds beat_time{250};
        std::uint64_t seed = 0; // 0: random
    };

    // save has to bring the state to the disk.
    Raft(Options options, RaftState state, std::vector<RaftMember> members, const RaftLog &log,
         std::function<Status(const RaftState &)> save, Time now);

    void set_members(std::vector<RaftMember> members, Time now);
    [[nodiscard]] const std::vector<RaftMember> &members() const noexcept { return members_; }

    // Call it often. Starts elections, and ends the time of a main server without a majority.
    void tick(Time now);

    // ---- Requests to others. Each returns nothing when there is none to send now.
    [[nodiscard]] std::optional<RaftVoteRequest> ask_vote(const std::string &other);
    void vote_answered(const std::string &other, const RaftVoteRequest &asked, const RaftVoteAnswer &answer, Time now);
    [[nodiscard]] std::optional<RaftBeat> beat(const std::string &other, Time now);
    // sent is the time when the request began.
    void beat_answered(const std::string &other, const RaftBeat &asked, const RaftBeatAnswer &answer, Time sent, Time now);

    // What to send next to a server: the entries from next on. Nothing without a new entry or
    // news about the commit. A missing term means that the log does not go back so far, and
    // the server needs a copy.
    struct Next {
        RaftAppend head;
        bool needs_copy = false;
        std::uint64_t from = 0;
        std::uint64_t to = 0; // Smaller than from: only the head
    };
    [[nodiscard]] std::optional<Next> next_entries(const std::string &other);
    // stored is the last index that both logs have in common, as far as the other one knows.
    void entries_answered(const std::string &other, const RaftAppend &asked, std::uint64_t answer_term, bool accepted,
                          std::uint64_t stored, Time sent, Time now);

    // ---- Requests of others
    [[nodiscard]] RaftVoteAnswer on_vote(const std::string &from, const RaftVoteRequest &asked, Time now);
    [[nodiscard]] RaftBeatAnswer on_beat(const std::string &from, const RaftBeat &asked, Time now);
    // Before entries are stored, and again after it, before they are confirmed.
    // False: from is not the main server of this term.
    [[nodiscard]] bool accepts(const std::string &from, std::uint64_t term, Time now);
    // The entries up to index are the ones of the main server, and on disk.
    void stored(std::uint64_t term, std::uint64_t index, std::uint64_t commit);

    // ---- The own log
    // The main server has a new entry in its log.
    void appended(std::uint64_t term, std::uint64_t index);
    // The last entry that never changes again
    [[nodiscard]] std::uint64_t commit() const noexcept { return commit_; }
    // After a copy of the data
    void copied(std::uint64_t index);

    // ---- State
    [[nodiscard]] RaftRole role() const noexcept { return role_; }
    [[nodiscard]] std::uint64_t term() const noexcept { return state_.term; }
    // Whether this is the main server for certain at this time
    [[nodiscard]] bool is_main(Time now) const { return role_ == RaftRole::Main && now < lease_end_; }
    [[nodiscard]] Time lease_end() const noexcept { return lease_end_; }
    [[nodiscard]] const std::string &main_server() const noexcept { return main_; } // Empty: unknown
    [[nodiscard]] std::uint64_t stored_by(const std::string &other) const;
    [[nodiscard]] std::optional<Time> last_answer(const std::string &other) const;
    [[nodiscard]] bool has_vote() const;

    // A planned change: the main server resigns, and tells the next one, which has all
    // entries, to take over from it. The others vote although they have just heard the old
    // one. That is safe only for the term in which it resigned.
    void resign(Time now);
    void take_over(std::uint64_t term, Time now);
    // A state that could not be saved: the server takes no part any more.
    [[nodiscard]] const Status &broken() const noexcept { return broken_; }

private:
    struct Other {
        std::uint64_t next = 1;
        std::uint64_t stored = 0;
        std::uint64_t told_commit = 0;
        bool asked = false; // In this election
        bool granted = false;
        bool probes = true; // Where both logs part is not known yet.
        Time heard{};       // Beginning of the last request that was answered in this term
        Time beat_sent{};
        Time answered{};
        bool ever_answered = false;
    };

    [[nodiscard]] bool save(RaftState state);
    void become_standby(std::uint64_t term, const std::string &main, Time now);
    void begin_election(bool only_asks, bool planned, Time now);
    void count_votes(Time now);
    void become_main(Time now);
    void advance_commit();
    void renew_lease(Time now);
    [[nodiscard]] Time new_deadline(Time now);
    [[nodiscard]] std::size_t majority() const;
    [[nodiscard]] bool is_member(const std::string &name, bool with_vote) const;

    Options options_;
    RaftState state_;
    std::vector<RaftMember> members_;
    const RaftLog &log_;
    std::function<Status(const RaftState &)> save_;
    std::mt19937_64 random_;
    Status broken_;

    RaftRole role_ = RaftRole::Standby;
    std::string main_;
    Time heard_main_{};
    bool knows_main_ = false; // Heard within the election time
    Time deadline_{};
    bool only_asks_ = false;
    bool planned_ = false;
    std::uint64_t asked_term_ = 0;
    std::map<std::string, Other> others_;
    std::uint64_t own_stored_ = 0; // Of the main server, in its term
    std::uint64_t commit_ = 0;
    std::uint64_t common_ = 0; // Up to here the log is the one of the main server.
    Time lease_end_{};
    Time give_up_{};
};

} // namespace ugarit::framework

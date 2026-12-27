#include "ugarit/framework/raft.hpp"

#include <algorithm>
#include <utility>

namespace ugarit::framework {

Raft::Raft(Options options, RaftState state, std::vector<RaftMember> members, const RaftLog &log,
           std::function<Status(const RaftState &)> save, Time now)
    : options_(std::move(options)), state_(std::move(state)), log_(log), save_(std::move(save)),
      random_(options_.seed != 0U ? options_.seed : std::random_device{}()) {
    // This server may have promised a main server not to vote for another one before it stopped.
    heard_main_ = now;
    knows_main_ = true;
    deadline_ = new_deadline(now);
    set_members(std::move(members), now);
}

Raft::Time Raft::new_deadline(Time now) {
    const auto base = options_.election_time;
    return now + base + std::chrono::milliseconds(random_() % static_cast<std::uint64_t>(std::max<std::int64_t>(base.count(), 1)));
}

bool Raft::is_member(const std::string &name, bool with_vote) const {
    return std::any_of(members_.begin(), members_.end(), [&](const auto &m) { return m.name == name && (m.votes || !with_vote); });
}

bool Raft::has_vote() const { return is_member(options_.name, true); }

std::size_t Raft::majority() const {
    return static_cast<std::size_t>(std::count_if(members_.begin(), members_.end(), [](const auto &m) { return m.votes; })) / 2U + 1U;
}

void Raft::set_members(std::vector<RaftMember> members, Time now) {
    members_ = std::move(members);
    std::erase_if(others_, [&](const auto &one) { return !is_member(one.first, false); });
    for (const auto &member : members_) {
        if (member.name == options_.name || others_.contains(member.name)) continue;
        Other other;
        other.next = log_.last_index() + 1U;
        others_[member.name] = other;
    }
    if (role_ == RaftRole::Main) {
        advance_commit();
        renew_lease(now);
    }
}

bool Raft::save(RaftState state) {
    if (!broken_.ok()) return false;
    if (state == state_) return true;
    broken_ = save_(state);
    if (!broken_.ok()) {
        role_ = RaftRole::Standby;
        return false;
    }
    state_ = std::move(state);
    return true;
}

void Raft::become_standby(std::uint64_t term, const std::string &main, Time now) {
    const bool changes = term > state_.term || main_ != main;
    if (term > state_.term && !save({term, {}})) return;
    if (role_ == RaftRole::Main) {
        // Nobody else can be elected as long as the others remember this server, and it can come back.
        deadline_ = new_deadline(now);
        lease_end_ = {};
    }
    role_ = RaftRole::Standby;
    if (changes) common_ = commit_;
    main_ = main;
}

void Raft::tick(Time now) {
    if (!broken_.ok()) return;
    if (role_ == RaftRole::Main) {
        renew_lease(now);
        if (now >= std::max(lease_end_, give_up_)) become_standby(state_.term, {}, now);
        return;
    }
    if (knows_main_ && now - heard_main_ >= options_.election_time) {
        knows_main_ = false;
        main_.clear();
    }
    if (!has_vote()) return;
    const bool alone = majority() == 1U;
    if (now < deadline_ && !alone) return;
    begin_election(!alone, false, now);
}

void Raft::begin_election(bool only_asks, bool planned, Time now) {
    role_ = RaftRole::Candidate;
    main_.clear();
    deadline_ = new_deadline(now);
    only_asks_ = only_asks;
    planned_ = planned;
    asked_term_ = state_.term + 1U;
    if (!only_asks && !save({asked_term_, options_.name})) return;
    for (auto &[_, other] : others_) other.asked = other.granted = false;
    count_votes(now);
}

void Raft::count_votes(Time now) {
    std::size_t votes = has_vote() ? 1U : 0U;
    for (const auto &[name, other] : others_) votes += other.granted && is_member(name, true) ? 1U : 0U;
    if (votes < majority()) return;
    if (only_asks_) begin_election(false, planned_, now);
    else become_main(now);
}

void Raft::become_main(Time now) {
    role_ = RaftRole::Main;
    main_ = options_.name;
    own_stored_ = 0; // Until there is an entry of this term
    common_ = 0;
    for (auto &[_, other] : others_) {
        other = {};
        other.next = log_.last_index() + 1U;
    }
    // Its time as the main server begins when a majority has answered to it as one. Until
    // then the ones that voted could still elect somebody else.
    lease_end_ = {};
    give_up_ = now + options_.election_time;
    renew_lease(now);
}

std::optional<RaftVoteRequest> Raft::ask_vote(const std::string &other) {
    const auto it = others_.find(other);
    if (!broken_.ok() || role_ != RaftRole::Candidate || it == others_.end() || it->second.asked || !is_member(other, true)) return std::nullopt;
    it->second.asked = true;
    const auto last = log_.last_index();
    return RaftVoteRequest{asked_term_, last, log_.term_at(last).value_or(0U), only_asks_, planned_};
}

void Raft::vote_answered(const std::string &other, const RaftVoteRequest &asked, const RaftVoteAnswer &answer, Time now) {
    if (answer.term > state_.term && !(asked.only_asks && answer.granted)) {
        become_standby(answer.term, {}, now);
        return;
    }
    const auto it = others_.find(other);
    if (role_ != RaftRole::Candidate || asked.term != asked_term_ || asked.only_asks != only_asks_ || it == others_.end()) return;
    it->second.granted = answer.granted;
    if (answer.granted) count_votes(now);
}

RaftVoteAnswer Raft::on_vote(const std::string &from, const RaftVoteRequest &asked, Time now) {
    const RaftVoteAnswer no{state_.term, false};
    // Whether from is a member is not asked: this server may not know the newest list yet.
    if (!broken_.ok()) return no;
    // Whoever still hears the main server does not help to elect another one. So a server
    // that was away does not disturb, and the main server can rely on its lease.
    const bool has_main = role_ == RaftRole::Main ? now < lease_end_ : knows_main_ && now - heard_main_ < options_.election_time;
    if (has_main && !asked.planned) return no;
    const auto last = log_.last_index();
    const auto last_term = log_.term_at(last).value_or(0U);
    const bool complete = asked.last_term > last_term || (asked.last_term == last_term && asked.last_index >= last);
    if (asked.only_asks) return {state_.term, asked.term > state_.term && complete};
    if (asked.term < state_.term) return no;
    if (asked.term > state_.term) become_standby(asked.term, {}, now);
    if (!broken_.ok() || role_ != RaftRole::Standby || !complete || (!state_.vote.empty() && state_.vote != from)) return {state_.term, false};
    if (!save({asked.term, from})) return {state_.term, false};
    deadline_ = new_deadline(now);
    return {state_.term, true};
}

std::optional<RaftBeat> Raft::beat(const std::string &other, Time now) {
    const auto it = others_.find(other);
    if (role_ != RaftRole::Main || it == others_.end() || now - it->second.beat_sent < options_.beat_time) return std::nullopt;
    it->second.beat_sent = now;
    return RaftBeat{state_.term, commit_};
}

void Raft::beat_answered(const std::string &other, const RaftBeat &asked, const RaftBeatAnswer &answer, Time sent, Time now) {
    if (answer.term > state_.term) {
        become_standby(answer.term, {}, now);
        return;
    }
    const auto it = others_.find(other);
    if (role_ != RaftRole::Main || asked.term != state_.term || it == others_.end() || !answer.accepted) return;
    it->second.heard = std::max(it->second.heard, sent);
    it->second.answered = now;
    it->second.ever_answered = true;
    // After a start it has the entries, but does not know which are final. The next message without entries says so.
    if (answer.common < std::min(asked.commit, it->second.stored)) it->second.told_commit = 0U;
    renew_lease(now);
}

RaftBeatAnswer Raft::on_beat(const std::string &from, const RaftBeat &asked, Time now) {
    if (!accepts(from, asked.term, now)) return {state_.term, false, 0U};
    commit_ = std::max(commit_, std::min(asked.commit, common_));
    return {state_.term, true, common_};
}

bool Raft::accepts(const std::string &from, std::uint64_t term, Time now) {
    if (!broken_.ok() || term < state_.term || (term == state_.term && role_ == RaftRole::Main)) return false;
    if (term > state_.term || role_ != RaftRole::Standby || main_ != from) become_standby(term, from, now);
    if (!broken_.ok()) return false;
    heard_main_ = now;
    knows_main_ = true;
    deadline_ = new_deadline(now);
    return true;
}

void Raft::stored(std::uint64_t term, std::uint64_t index, std::uint64_t commit) {
    if (term != state_.term || role_ != RaftRole::Standby) return;
    common_ = std::max(common_, index);
    commit_ = std::max(commit_, std::min(commit, common_));
}

std::optional<Raft::Next> Raft::next_entries(const std::string &name) {
    const auto it = others_.find(name);
    if (role_ != RaftRole::Main || it == others_.end()) return std::nullopt;
    auto &other = it->second;
    const auto last = log_.last_index();
    if (!other.probes && other.next > last && other.told_commit >= std::min(commit_, other.stored)) return std::nullopt;
    other.next = std::min(other.next, last + 1U);
    Next out;
    const auto before = log_.term_at(other.next - 1U);
    out.head = {state_.term, other.next - 1U, before.value_or(0U), commit_};
    out.needs_copy = !before.has_value();
    out.from = other.next;
    out.to = other.probes ? 0U : last;
    return out;
}

void Raft::entries_answered(const std::string &name, const RaftAppend &asked, std::uint64_t answer_term, bool accepted,
                            std::uint64_t stored, Time sent, Time now) {
    if (answer_term > state_.term) {
        become_standby(answer_term, {}, now);
        return;
    }
    const auto it = others_.find(name);
    if (role_ != RaftRole::Main || asked.term != state_.term || it == others_.end()) return;
    auto &other = it->second;
    other.heard = std::max(other.heard, sent);
    other.answered = now;
    other.ever_answered = true;
    renew_lease(now);
    if (!accepted) {
        // stored is a guess where both logs can still be the same.
        other.probes = true;
        other.next = std::max<std::uint64_t>(std::min(stored + 1U, other.next > 1U ? other.next - 1U : 1U), 1U);
        return;
    }
    other.probes = false;
    other.stored = std::max(other.stored, stored);
    other.next = other.stored + 1U;
    other.told_commit = std::max(other.told_commit, std::min(asked.commit, other.stored));
    advance_commit();
}

void Raft::appended(std::uint64_t term, std::uint64_t index) {
    if (role_ != RaftRole::Main || term != state_.term) return;
    own_stored_ = std::max(own_stored_, index);
    advance_commit();
}

void Raft::advance_commit() {
    std::vector<std::uint64_t> stored;
    for (const auto &member : members_) {
        if (!member.votes) continue;
        const auto it = others_.find(member.name);
        stored.push_back(member.name == options_.name ? own_stored_ : it == others_.end() ? 0U : it->second.stored);
    }
    if (stored.empty()) return;
    std::sort(stored.begin(), stored.end(), std::greater<>());
    const auto index = stored[majority() - 1U];
    // Older entries count together with one of the own term, or another main server could still replace them.
    if (index > commit_ && log_.term_at(index) == state_.term) commit_ = index;
}

void Raft::renew_lease(Time now) {
    std::vector<Time> heard;
    for (const auto &member : members_) {
        if (!member.votes) continue;
        const auto it = others_.find(member.name);
        heard.push_back(member.name == options_.name ? now : it == others_.end() ? Time{} : it->second.heard);
    }
    if (heard.empty()) return;
    std::sort(heard.begin(), heard.end(), std::greater<>());
    // Shorter than the time in which the others wait, because clocks do not run equally fast.
    lease_end_ = std::max(lease_end_, heard[majority() - 1U] + options_.election_time * 9 / 10);
}

void Raft::copied(std::uint64_t index) {
    commit_ = index;
    common_ = index;
}

std::uint64_t Raft::stored_by(const std::string &other) const {
    const auto it = others_.find(other);
    return it == others_.end() ? 0U : it->second.stored;
}

std::optional<Raft::Time> Raft::last_answer(const std::string &other) const {
    const auto it = others_.find(other);
    return it == others_.end() || !it->second.ever_answered ? std::nullopt : std::optional(it->second.answered);
}

void Raft::resign(Time now) {
    if (role_ == RaftRole::Main) become_standby(state_.term, {}, now);
}

void Raft::take_over(std::uint64_t term, Time now) {
    if (term == state_.term && has_vote() && broken_.ok() && role_ != RaftRole::Main) begin_election(false, true, now);
}

} // namespace ugarit::framework

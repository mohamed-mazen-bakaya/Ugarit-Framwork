// Threads that several jobs share, the time and the memory of a statement, and its temporary files
#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/parallel.hpp"
#include "ugarit/framework/spill_file.hpp"

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <set>
#include <thread>

using namespace ugarit::framework;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::cerr << "line " << __LINE__ << ": " << #condition << "\n"; \
            std::_Exit(EXIT_FAILURE);                                       \
        }                                                                   \
    } while (false)

namespace {

void test_scheduler() {
    Scheduler shared(3U);
    // Jobs from several threads at the same time: each piece is done once, and a worker number belongs to one thread at a time.
    std::vector<std::thread> clients;
    for (int client = 0; client < 6; ++client) {
        clients.emplace_back([&] {
            for (int round = 0; round < 50; ++round) {
                std::atomic<int> next{0}, sum{0};
                std::array<std::atomic<int>, 4> busy{};
                shared.run(4U, [&](std::size_t worker) {
                    CHECK(worker < busy.size() && busy[worker]++ == 0);
                    const int piece = next++;
                    if (piece < 100) sum += piece;
                    --busy[worker];
                    return piece < 100;
                }, [] {});
                CHECK(sum == 4950);
            }
        });
    }
    for (auto &client : clients) client.join();
    Scheduler alone(0U);
    int count = 0;
    alone.run(8U, [&](std::size_t worker) { return worker == 0U && ++count < 5; }, [] {});
    CHECK(count == 5);
}

struct Asked final : CancelRequest {
    std::atomic<bool> stop = false;
    bool cancelled() override { return stop; }
};

void test_limits() {
    MemoryBudget budget(8U * 1024U * 1024U);
    {
        StatementLimits limits;
        limits.budget = &budget;
        limits.max_memory = 4U * 1024U * 1024U;
        const StatementLimitsScope scope(limits);
        MemoryHold hold;
        CHECK(hold.add(3U * 1024U * 1024U).ok() && budget.used() == 3U * 1024U * 1024U);
        {
            const MemoryScope inner;
            CHECK(statement_limits.charge(1000U).ok());
        }
        CHECK(statement_limits.used() == 3U * 1024U * 1024U);
        const auto much = hold.add(2U * 1024U * 1024U);
        CHECK(much.code == UGARIT_ERR_LIMIT_EXCEEDED && much.detail == StatusDetail::NONE);
        hold.release();
        CHECK(statement_limits.used() == 0U);
        {
            const StatementLimitsPause pause; // Without limits
            CHECK(statement_limits.charge(1ULL << 40U).ok());
        }
        CHECK(statement_limits.budget == &budget);
    }
    CHECK(budget.used() == 0U && statement_limits.budget == nullptr);
    // The common limit counts for a statement without a limit of its own.
    {
        CHECK(budget.take(7U * 1024U * 1024U));
        StatementLimits limits;
        limits.budget = &budget;
        const StatementLimitsScope scope(limits);
        CHECK(statement_limits.charge(2U * 1024U * 1024U).code == UGARIT_ERR_LIMIT_EXCEEDED);
    }
    budget.give_back(7U * 1024U * 1024U);
    CHECK(budget.used() == 0U);

    StatementLimits late;
    late.deadline = StatementLimits::Clock::now();
    CHECK(late.check_now().code == UGARIT_ERR_LIMIT_EXCEEDED && late.check_now().detail == StatusDetail::NONE);
    Asked asked;
    const CancelRequestScope request(asked);
    CHECK(statement_limits.check_now().ok());
    asked.stop = true;
    CHECK(statement_limits.check_now().detail == StatusDetail::CANCELLED);
    CHECK(static_cast<std::uint32_t>(StatusDetail::CANCELLED) == 100U && status_detail_name(StatusDetail::CANCELLED) == "CANCELLED");
}

void test_parallel() {
    Scheduler shared(3U);
    MemoryBudget budget(64U * 1024U * 1024U);
    StatementLimits limits;
    limits.budget = &budget;
    limits.scheduler = &shared;
    const StatementLimitsScope scope(limits);
    {
        Parallel parallel(4U);
        std::atomic<int> next{0};
        CHECK(parallel.run([&](std::size_t, bool &more) {
            more = next++ < 1000;
            return more ? statement_limits.charge(1024U) : Status::Ok();
        }).ok());
        CHECK(statement_limits.used() == 1000U * 1024U && budget.used() >= 1000U * 1024U);
        // The first error ends the work of all.
        next = 0;
        const auto failed = parallel.run([&](std::size_t, bool &more) {
            more = true;
            return next++ == 50 ? Status::Error(UGARIT_ERR_CORRUPTION) : Status::Ok();
        });
        CHECK(failed.code == UGARIT_ERR_CORRUPTION);
        CHECK(parallel.run([](std::size_t, bool &) -> Status { throw std::bad_alloc(); }).code == UGARIT_ERR_LIMIT_EXCEEDED);
        Asked asked;
        const CancelRequestScope request(asked);
        next = 0;
        const auto stopped = parallel.run([&](std::size_t, bool &more) {
            more = true;
            if (next++ == 20) asked.stop = true;
            return statement_limits.check_now();
        });
        CHECK(stopped.detail == StatusDetail::CANCELLED);
        statement_limits.give_back(statement_limits.used());
    }
    CHECK(statement_limits.shared == nullptr);
}

void test_spill(const std::string &folder) {
    HostFileSystem files;
    std::filesystem::create_directories(folder);
    std::filesystem::remove_all(folder + "/temp");
    CHECK(files.create_directories(folder + "/temp").ok());
    for (const auto *name : {"rows-7.tmp", "other.tmp"}) {
        std::unique_ptr<FileHandle> file;
        CHECK(files.open(folder + "/temp/" + name, {true, true, true, true}, &file).ok() && file->close().ok());
    }
    const auto names = [&] {
        std::vector<std::string> all;
        CHECK(files.list_dir(folder + "/temp", &all).ok());
        return std::set<std::string>(all.begin(), all.end());
    };
    SpillSpace space(files, folder + "/temp", 100'000U);
    CHECK(names() == std::set<std::string>{"other.tmp"}); // What an earlier run left is gone, and nothing else.
    const std::string secret = "a text that must not be on the disk in readable form";
    {
        SpillFile one(space), two(space);
        std::vector<std::vector<std::uint8_t>> chunks;
        for (std::size_t i = 0; i < 20U; ++i) {
            chunks.emplace_back(1000U + i, static_cast<std::uint8_t>(i));
            std::copy(secret.begin(), secret.end(), chunks.back().begin());
            CHECK(one.append(chunks.back()).ok() && two.append(chunks[i / 2U]).ok());
        }
        CHECK(one.chunks() == 20U && space.used() == space.written() && names().size() == 3U);
        std::vector<std::uint8_t> out;
        for (std::size_t i = 20U; i-- > 0U;) CHECK(one.read(i, out).ok() && out == chunks[i] && two.read(i, out).ok() && out == chunks[i / 2U]);
        CHECK(one.append(std::vector<std::uint8_t>(100'000U)).code == UGARIT_ERR_LIMIT_EXCEEDED);

        const auto path = folder + "/temp/rows-0.tmp";
        std::unique_ptr<FileHandle> file;
        CHECK(files.open(path, {true, true, false, false}, &file).ok());
        std::vector<std::uint8_t> raw(20'190U);
        std::size_t count = 0;
        CHECK(file->pread(0U, raw.data(), raw.size(), &count).ok() && count == raw.size());
        CHECK(std::string(raw.begin(), raw.end()).find("must not be") == std::string::npos);
        raw[5] ^= 1U;
        CHECK(file->pwrite(0U, raw.data(), 10U, &count).ok() && file->close().ok());
        CHECK(one.read(0U, out).code == UGARIT_ERR_CORRUPTION && one.read(1U, out).ok());
    }
    CHECK(space.used() == 0U && space.written() > 0U && names() == std::set<std::string>{"other.tmp"});
    std::filesystem::remove_all(folder);
}

} // namespace

int main() {
    test_scheduler();
    test_limits();
    test_parallel();
    test_spill("c11_spill_test_dir");
    return EXIT_SUCCESS;
}

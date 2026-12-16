#include "ugarit/framework/checkpoint.hpp"
#include "ugarit/framework/cpu_features.h"
#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/iouring_filesystem.hpp"
#include "ugarit/framework/keystore.hpp"
#include "ugarit/framework/wal.hpp"

#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <limits>
#include <memory>
#include <string>
#include <vector>

using namespace ugarit::framework;

#define CHECK(cond)                                                                         \
    do {                                                                                    \
        if (!(cond)) {                                                                      \
            std::cerr << "CHECK FAILED (" << __FILE__ << ":" << __LINE__ << "): " #cond << '\n'; \
            return 1;                                                                       \
        }                                                                                   \
    } while (0)

namespace {

std::string make_temp_dir(const char *tag) {
    const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
    auto p = std::filesystem::temp_directory_path() / (std::string("ugarit_c9_") + tag + "_" + std::to_string(now));
    std::filesystem::create_directories(p);
    return p.string();
}

void remove_dir_quiet(const std::string &dir) {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

int test_cpu_and_avx2() {
    CHECK(ugarit_cpu_detect(nullptr) == UGARIT_ERR_INVALID_ARG);

    ugarit_cpu_features_t f{};
    CHECK(ugarit_cpu_detect(&f) == UGARIT_OK);
    if (f.has_avx2 != 0U) {
        CHECK(f.osxsave_verified == 1U);
    }
    std::cout << "CPU features: sse42=" << f.has_sse42
              << " osxsave=" << f.osxsave_verified
              << " avx2=" << f.has_avx2
              << " bmi2=" << f.has_bmi2 << '\n';

    size_t out_cnt = 0U;
    CHECK(ugarit_scalar_filter_eq_i64(nullptr, 1U, 0, nullptr, 0U, &out_cnt) == UGARIT_ERR_INVALID_ARG);
    CHECK(ugarit_avx2_filter_eq_i64(nullptr, 1U, 0, nullptr, 0U, &out_cnt) == UGARIT_ERR_INVALID_ARG);
    CHECK(ugarit_avx2_filter_eq_i64(nullptr, 0U, 0, nullptr, 0U, nullptr) == UGARIT_ERR_INVALID_ARG);

    const std::vector<size_t> sizes = {0U, 1U, 2U, 3U, 4U, 5U, 7U, 8U, 9U, 15U, 16U, 17U, 31U, 32U, 33U, 127U, 128U, 129U, 1025U, 100000U};
    const std::vector<int64_t> targets = {0, 1, -1, INT64_MIN, INT64_MAX, 424242};

    for (size_t n : sizes) {
        std::vector<int64_t> data(n);
        for (size_t i = 0U; i < n; ++i) {
            if (i % 7U == 0U) data[i] = 424242;
            else if (i % 11U == 0U) data[i] = INT64_MIN;
            else if (i % 13U == 0U) data[i] = INT64_MAX;
            else if (i % 5U == 0U) data[i] = -1;
            else data[i] = static_cast<int64_t>(i % 3U);
        }

        for (int64_t t : targets) {
            std::vector<uint32_t> idx_scalar(n + 1U);
            std::vector<uint32_t> idx_avx2(n + 1U);
            size_t cnt_scalar = 999U;
            size_t cnt_avx2 = 888U;

            CHECK(ugarit_scalar_filter_eq_i64(
                      data.empty() ? nullptr : data.data(), n, t, idx_scalar.data(), idx_scalar.size(), &cnt_scalar) == UGARIT_OK);
            CHECK(ugarit_avx2_filter_eq_i64(
                      data.empty() ? nullptr : data.data(), n, t, idx_avx2.data(), idx_avx2.size(), &cnt_avx2) == UGARIT_OK);
            CHECK(cnt_scalar == cnt_avx2);
            for (size_t k = 0U; k < cnt_scalar; ++k) {
                CHECK(idx_scalar[k] == idx_avx2[k]);
            }
        }
    }

    // Verify capacity overflow returns UGARIT_ERR_LIMIT_EXCEEDED identically
    std::vector<int64_t> full(16U, 777);
    std::vector<uint32_t> small_out(3U);
    size_t small_cnt = 0U;
    CHECK(ugarit_scalar_filter_eq_i64(full.data(), full.size(), 777, small_out.data(), small_out.size(), &small_cnt) == UGARIT_ERR_LIMIT_EXCEEDED);
    CHECK(small_cnt == 3U);
    small_cnt = 0U;
    CHECK(ugarit_avx2_filter_eq_i64(full.data(), full.size(), 777, small_out.data(), small_out.size(), &small_cnt) == UGARIT_ERR_LIMIT_EXCEEDED);
    CHECK(small_cnt == 3U);

    // Micro-benchmark 500k elements
    const size_t bench_n = 500000U;
    std::vector<int64_t> bench_data(bench_n);
    for (size_t i = 0U; i < bench_n; ++i) {
        bench_data[i] = static_cast<int64_t>(i % 64U);
    }
    std::vector<uint32_t> bench_idx(bench_n);
    size_t bcnt1 = 0U;
    size_t bcnt2 = 0U;
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(ugarit_scalar_filter_eq_i64(bench_data.data(), bench_n, 17, bench_idx.data(), bench_n, &bcnt1) == UGARIT_OK);
    const auto t1 = std::chrono::steady_clock::now();
    CHECK(ugarit_avx2_filter_eq_i64(bench_data.data(), bench_n, 17, bench_idx.data(), bench_n, &bcnt2) == UGARIT_OK);
    const auto t2 = std::chrono::steady_clock::now();
    CHECK(bcnt1 == bcnt2);
    const auto scalar_us = std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count();
    const auto avx2_us = std::chrono::duration_cast<std::chrono::microseconds>(t2 - t1).count();
    std::cout << "Filter 500k i64: scalar=" << scalar_us << "us avx2=" << avx2_us << "us matches=" << bcnt1 << '\n';
    return 0;
}

int test_iouring_parity() {
    std::cout << "IoUringFileSystem compiled=" << IoUringFileSystem::is_compiled()
              << " available=" << IoUringFileSystem::is_available() << '\n';

    if (!IoUringFileSystem::is_available()) {
        std::unique_ptr<IoUringFileSystem> fs;
        CHECK(IoUringFileSystem::create(64U, &fs).code == UGARIT_ERR_IO);
        CHECK(!fs);
        return 0;
    }

    std::unique_ptr<IoUringFileSystem> invalid_fs;
    CHECK(IoUringFileSystem::create(0U, &invalid_fs).code == UGARIT_ERR_INVALID_ARG);

    std::unique_ptr<IoUringFileSystem> uring_fs;
    CHECK(IoUringFileSystem::create(64U, &uring_fs).ok());
    CHECK(uring_fs && uring_fs->queue_depth() == 64U);

    const std::string tmp = make_temp_dir("fs");
    struct Cleanup {
        std::string dir;
        ~Cleanup() { remove_dir_quiet(dir); }
    } cleanup{tmp};

    // 1. Direct file & linked write+fsync operations
    {
        std::unique_ptr<FileHandle> fh;
        CHECK(uring_fs->open(tmp + "/sample.bin", OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &fh).ok());
        const char msg[] = "ugarit-iouring-payload";
        CHECK(uring_fs->pwrite_and_fsync_linked(fh.get(), 0U, msg, sizeof(msg) - 1U).ok());
        CHECK(uring_fs->sync_dir(tmp).ok());

        std::uint64_t sz = 0U;
        CHECK(fh->file_size(&sz).ok() && sz == sizeof(msg) - 1U);
        char buf[64]{};
        std::size_t got = 0U;
        CHECK(fh->pread(0U, buf, sizeof(msg) - 1U, &got).ok() && got == sizeof(msg) - 1U);
        CHECK(std::memcmp(buf, msg, sizeof(msg) - 1U) == 0);
        CHECK(fh->truncate(6U).ok());
        CHECK(fh->file_size(&sz).ok() && sz == 6U);
        CHECK(fh->close().ok());

        CHECK(uring_fs->atomic_replace(tmp + "/sample.bin", tmp + "/renamed.bin").ok());
        bool ex = false;
        CHECK(uring_fs->exists(tmp + "/renamed.bin", &ex).ok() && ex);
        CHECK(uring_fs->remove_file(tmp + "/renamed.bin").ok());
    }

    // 2. Dual-instance lock check
    {
        std::unique_ptr<DirLock> lock1;
        std::unique_ptr<DirLock> lock2;
        CHECK(uring_fs->acquire_data_dir_lock(tmp, &lock1).ok());
        Status st2 = uring_fs->acquire_data_dir_lock(tmp, &lock2);
        CHECK(st2.code == UGARIT_ERR_WRITE_BUSY && st2.detail == StatusDetail::DATA_DIR_LOCKED);
        CHECK(lock1->release().ok());
    }

    // 3. Cross-FS WAL + Checkpoint parity: write with IoUringFileSystem, recover with HostFileSystem, append with HostFileSystem, recover with IoUringFileSystem
    const std::string wal_dir = tmp + "/wal_parity";
    CHECK(uring_fs->create_directories(wal_dir).ok());
    ugarit_uuid_t db_uuid{};
    for (std::size_t i = 0; i < 16U; ++i) db_uuid.bytes[i] = static_cast<std::uint8_t>(i + 1U);

    WalConfig wcfg{};
    wcfg.durability_mode = DurabilityMode::STRICT_ATTESTED;
    wcfg.wal_segment_size_bytes = 2048U;

    {
        LocalKeyStore ks(uring_fs.get(), wal_dir, KeyStoreProtection::FILE_0600);
        CHECK(WalEngine::init_fresh(uring_fs.get(), &ks, wal_dir, db_uuid, wcfg).ok());

        WalEngine wal;
        WalRecoveryResult rec{};
        CHECK(wal.open(uring_fs.get(), &ks, wal_dir, wcfg, &rec).ok());
        for (int i = 1; i <= 25; ++i) {
            if (i == 12) {
                std::uint32_t new_kid = 0U;
                CHECK(wal.rotate_active_key(&new_kid).ok());
            }
            const std::string body = "uring-rec-" + std::to_string(i);
            std::vector<WalRecordInput> batch = {
                {WalRecordType::PUT, static_cast<std::uint64_t>(i), 0U, std::vector<std::uint8_t>(body.begin(), body.end())}
            };
            CHECK(wal.append_batch(batch, nullptr).ok());
        }
        CHECK(wal.clean_shutdown().ok());
    }

    HostFileSystem host_fs;
    {
        LocalKeyStore ks(&host_fs, wal_dir, KeyStoreProtection::FILE_0600);
        WalEngine wal;
        WalRecoveryResult rec{};
        CHECK(wal.open(&host_fs, &ks, wal_dir, wcfg, &rec).ok());
        CHECK(rec.records.size() == 25U);
        for (std::size_t i = 0; i < 25U; ++i) {
            const std::string expected = "uring-rec-" + std::to_string(i + 1U);
            const std::string actual(rec.records[i].body.begin(), rec.records[i].body.end());
            CHECK(actual == expected);
        }
        for (int i = 26; i <= 35; ++i) {
            const std::string body = "host-rec-" + std::to_string(i);
            std::vector<WalRecordInput> batch = {
                {WalRecordType::PUT, static_cast<std::uint64_t>(i), 0U, std::vector<std::uint8_t>(body.begin(), body.end())}
            };
            CHECK(wal.append_batch(batch, nullptr).ok());
        }
        CHECK(wal.clean_shutdown().ok());
    }

    {
        LocalKeyStore ks(uring_fs.get(), wal_dir, KeyStoreProtection::FILE_0600);
        WalEngine wal;
        WalRecoveryResult rec{};
        CHECK(wal.open(uring_fs.get(), &ks, wal_dir, wcfg, &rec).ok());
        CHECK(rec.records.size() == 35U);
        for (std::size_t i = 25U; i < 35U; ++i) {
            const std::string expected = "host-rec-" + std::to_string(i + 1U);
            const std::string actual(rec.records[i].body.begin(), rec.records[i].body.end());
            CHECK(actual == expected);
        }
        CHECK(wal.clean_shutdown().ok());
    }

    // 4. 50-commit strict WAL benchmark: HostFileSystem vs IoUringFileSystem
    auto bench_wal = [&](FileSystem *fs, const char *name) -> long long {
        const std::string bdir = tmp + "/" + name;
        if (!fs->create_directories(bdir).ok()) return -1;
        LocalKeyStore ks(fs, bdir, KeyStoreProtection::FILE_0600);
        if (!WalEngine::init_fresh(fs, &ks, bdir, db_uuid, wcfg).ok()) return -1;
        WalEngine wal;
        WalRecoveryResult rec{};
        if (!wal.open(fs, &ks, bdir, wcfg, &rec).ok()) return -1;
        const std::vector<std::uint8_t> payload(128U, 0xAB);
        const auto s0 = std::chrono::steady_clock::now();
        for (int i = 0; i < 50; ++i) {
            std::vector<WalRecordInput> batch = {
                {WalRecordType::PUT, static_cast<std::uint64_t>(i + 1), 0U, payload}
            };
            if (!wal.append_batch(batch, nullptr).ok()) return -1;
        }
        const auto s1 = std::chrono::steady_clock::now();
        (void)wal.clean_shutdown();
        return std::chrono::duration_cast<std::chrono::milliseconds>(s1 - s0).count();
    };
    const long long host_ms = bench_wal(&host_fs, "bench_host");
    const long long uring_ms = bench_wal(uring_fs.get(), "bench_uring");
    CHECK(host_ms >= 0 && uring_ms >= 0);
    std::cout << "Strict WAL 50 commits: HostFileSystem=" << host_ms << "ms IoUringFileSystem=" << uring_ms << "ms\n";
    return 0;
}

} // namespace

int main() {
    if (test_cpu_and_avx2() != 0) return 1;
    if (test_iouring_parity() != 0) return 1;
    std::cout << "c9_iouring_cpu_test: OK\n";
    return 0;
}

#include "ugarit/framework/wal.hpp"

#include <chrono>
#include <filesystem>
#include <iostream>
#include <vector>

namespace {

ugarit_uuid_t make_uuid(std::uint8_t seed) {
    ugarit_uuid_t u{};
    for (std::size_t i = 0; i < 16; ++i) {
        u.bytes[i] = static_cast<std::uint8_t>(seed + i);
    }
    return u;
}

} // namespace

int main() {
    using namespace ugarit::framework;
    const ugarit_uuid_t uuid = make_uuid(0x40);

    // 1. Verify exact 2:1 fsync ratio on FaultFileSystem (200 batches)
    {
        FaultFileSystem ffs_strict;
        LocalKeyStore ks_s(&ffs_strict, "/bs/ks", KeyStoreProtection::FILE_0600);
        WalConfig cfg_s{};
        cfg_s.durability_mode = DurabilityMode::STRICT_ATTESTED;
        if (!WalEngine::init_fresh(&ffs_strict, &ks_s, "/bs/db", uuid, cfg_s).ok() || !ffs_strict.sync_dir("/bs/db").ok()) return 1;
        {
            WalEngine wal;
            if (!wal.open(&ffs_strict, &ks_s, "/bs/db", cfg_s).ok()) return 1;
            const std::uint64_t fsync_before = ffs_strict.metrics().fsync_count;
            for (int i = 0; i < 200; ++i) {
                if (!wal.append_batch({{WalRecordType::PUT, static_cast<std::uint64_t>(i + 1), 0, {'x', 'y'}}}).ok()) return 1;
            }
            const std::uint64_t fsync_delta = ffs_strict.metrics().fsync_count - fsync_before;
            if (fsync_delta != 400ULL) {
                std::cerr << "Expected 400 fsyncs for 200 strict_attested batches, got " << fsync_delta << '\n';
                return 1;
            }
        }

        FaultFileSystem ffs_relaxed;
        LocalKeyStore ks_r(&ffs_relaxed, "/br/ks", KeyStoreProtection::FILE_0600);
        WalConfig cfg_r{};
        cfg_r.durability_mode = DurabilityMode::RELAXED_SINGLE_FSYNC;
        if (!WalEngine::init_fresh(&ffs_relaxed, &ks_r, "/br/db", uuid, cfg_r).ok() || !ffs_relaxed.sync_dir("/br/db").ok()) return 1;
        {
            WalEngine wal;
            if (!wal.open(&ffs_relaxed, &ks_r, "/br/db", cfg_r).ok()) return 1;
            const std::uint64_t fsync_before = ffs_relaxed.metrics().fsync_count;
            for (int i = 0; i < 200; ++i) {
                if (!wal.append_batch({{WalRecordType::PUT, static_cast<std::uint64_t>(i + 1), 0, {'x', 'y'}}}).ok()) return 1;
            }
            const std::uint64_t fsync_delta = ffs_relaxed.metrics().fsync_count - fsync_before;
            if (fsync_delta != 200ULL) {
                std::cerr << "Expected 200 fsyncs for 200 relaxed_single_fsync batches, got " << fsync_delta << '\n';
                return 1;
            }
        }
    }

    // 2. HostFileSystem benchmark sweeping batch sizes 1, 8, and 32
    {
        const std::filesystem::path base = std::filesystem::temp_directory_path() / "ugarit_c4_bench_test";
        std::error_code ec;
        std::filesystem::remove_all(base, ec);
        HostFileSystem fs;

        for (int batch_sz : {1, 8, 32}) {
            for (DurabilityMode mode : {DurabilityMode::STRICT_ATTESTED, DurabilityMode::RELAXED_SINGLE_FSYNC}) {
                const std::string tag =
                    std::string(mode == DurabilityMode::STRICT_ATTESTED ? "strict" : "relaxed") + "_b" + std::to_string(batch_sz);
                const std::string ks_dir = (base / tag / "ks").string();
                const std::string db_dir = (base / tag / "db").string();
                LocalKeyStore ks(&fs, ks_dir);
                WalConfig cfg{};
                cfg.durability_mode = mode;
                if (!WalEngine::init_fresh(&fs, &ks, db_dir, uuid, cfg).ok()) return 1;
                WalEngine wal;
                if (!wal.open(&fs, &ks, db_dir, cfg).ok()) return 1;

                std::vector<WalRecordInput> batch(static_cast<std::size_t>(batch_sz));
                for (int r = 0; r < batch_sz; ++r) {
                    batch[static_cast<std::size_t>(r)] = WalRecordInput{WalRecordType::PUT, static_cast<std::uint64_t>(r + 1), 0, std::vector<std::uint8_t>(128, 0x42)};
                }
                constexpr int kBatches = 40;
                const auto t0 = std::chrono::steady_clock::now();
                for (int i = 0; i < kBatches; ++i) {
                    if (!wal.append_batch(batch).ok()) return 1;
                }
                const auto t1 = std::chrono::steady_clock::now();
                if (!wal.clean_shutdown().ok()) return 1;

                const double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
                const double ops_s = (ms > 0.0) ? (static_cast<double>(kBatches * batch_sz) * 1000.0 / ms) : 0.0;
                std::cout << "WAL bench [" << tag << "]: " << kBatches << "x" << batch_sz << " recs in " << ms
                          << " ms (" << ops_s << " recs/s)\n";

                WalRecoveryResult rec{};
                if (!WalEngine::recover(&fs, &ks, db_dir, cfg, &rec).ok() ||
                    rec.records.size() != static_cast<std::size_t>(kBatches * batch_sz)) {
                    std::filesystem::remove_all(base, ec);
                    return 1;
                }
            }
        }
        std::filesystem::remove_all(base, ec);
    }

    return 0;
}

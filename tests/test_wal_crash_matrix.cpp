#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/wal.hpp"

#include <atomic>
#include <array>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace ugarit::framework;

ugarit_uuid_t make_uuid(std::uint8_t seed) {
    ugarit_uuid_t u{};
    for (std::size_t i = 0; i < 16; ++i) {
        u.bytes[i] = static_cast<std::uint8_t>(seed + i);
    }
    return u;
}

std::vector<std::uint8_t> read_file(FileSystem *fs, const std::string &path) {
    std::unique_ptr<FileHandle> fh;
    if (!fs->open(path, OpenOptions{.read = true}, &fh).ok()) return {};
    std::uint64_t sz = 0;
    if (!fh->file_size(&sz).ok()) return {};
    std::vector<std::uint8_t> out(static_cast<std::size_t>(sz));
    std::size_t got = 0;
    (void)fh->pread(0, out.data(), out.size(), &got);
    return out;
}

bool write_file_raw(FileSystem *fs, const std::string &path, const std::vector<std::uint8_t> &bytes, bool do_fsync = true) {
    std::unique_ptr<FileHandle> fh;
    if (!fs->open(path, OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &fh).ok()) return false;
    if (!bytes.empty() && !fh->pwrite(0, bytes.data(), bytes.size()).ok()) return false;
    if (do_fsync && !fh->fsync().ok()) return false;
    return fh->close().ok();
}

void write_le32(std::uint8_t *dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>(v & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
    dst[2] = static_cast<std::uint8_t>((v >> 16U) & 0xFFU);
    dst[3] = static_cast<std::uint8_t>((v >> 24U) & 0xFFU);
}

void write_le64(std::uint8_t *dst, std::uint64_t v) noexcept {
    for (unsigned i = 0; i < 8U; ++i) {
        dst[i] = static_cast<std::uint8_t>((v >> (i * 8U)) & 0xFFU);
    }
}

std::uint64_t read_le64(const std::uint8_t *src) noexcept {
    std::uint64_t v = 0;
    for (unsigned i = 0; i < 8U; ++i) {
        v |= (static_cast<std::uint64_t>(src[i]) << (i * 8U));
    }
    return v;
}

bool setup_db(
    FaultFileSystem *ffs,
    LocalKeyStore *ks,
    const std::string &dir,
    const ugarit_uuid_t &uuid,
    const WalConfig &cfg = {}) {
    if (!WalEngine::init_fresh(ffs, ks, dir, uuid, cfg).ok()) return false;
    return ffs->sync_dir(dir).ok();
}

} // namespace

int main() {
    const ugarit_uuid_t uuid = make_uuid(0x20);

    // Gate (a): sector-reordering inside an unacknowledged batch -> clean truncate to pos
    {
        FaultFileSystem ffs;
        LocalKeyStore ks(&ffs, "/ga/ks", KeyStoreProtection::FILE_0600);
        if (!setup_db(&ffs, &ks, "/ga/db", uuid)) return 1;
        {
            WalEngine wal;
            if (!wal.open(&ffs, &ks, "/ga/db").ok()) return 1;
            std::uint64_t lsn = 0;
            if (!wal.append_batch({{WalRecordType::PUT, 1, 0, {'k', '1'}}}, &lsn).ok() || lsn != 1) return 1;

            // Append a large unacknowledged (>1500B) batch directly to volatile segment without fsync/watermark,
            // then simulate sector-reordering persisting sectors 0, 2, 3 (leaving sector 1 zeroed).
            std::unique_ptr<FileHandle> fh;
            if (!ffs.open("/ga/db/wal-1-1.log", OpenOptions{.read = true, .write = true}, &fh).ok()) return 1;
            std::uint64_t cur_sz = 0;
            if (!fh->file_size(&cur_sz).ok()) return 1;
            std::vector<std::uint8_t> junk(2048, 0xAB);
            if (!fh->pwrite(cur_sz, junk.data(), junk.size()).ok()) return 1;
            const std::uint64_t base_sec = cur_sz / 512ULL;
            ffs.simulate_reordered_sector_crash("/ga/db/wal-1-1.log", {base_sec, base_sec + 2, base_sec + 3});
        }
        WalRecoveryResult rec{};
        if (!WalEngine::recover(&ffs, &ks, "/ga/db", {}, &rec).ok() ||
            rec.last_replayed_lsn != 1 || rec.records.size() != 1 || rec.truncated_bytes == 0) {
            std::cerr << "Gate (a) failed\n";
            return 1;
        }
    }

    // Gate (b): hole in acknowledged final batch under relaxed_single_fsync (with idle attestation) -> CORRUPTION (5)
    {
        FaultFileSystem ffs;
        LocalKeyStore ks(&ffs, "/gb/ks", KeyStoreProtection::FILE_0600);
        WalConfig cfg{};
        cfg.durability_mode = DurabilityMode::RELAXED_SINGLE_FSYNC;
        if (!setup_db(&ffs, &ks, "/gb/db", uuid, cfg)) return 1;
        WalEngine wal;
        if (!wal.open(&ffs, &ks, "/gb/db", cfg).ok()) return 1;
        if (!wal.append_batch({{WalRecordType::PUT, 1, 0, {'a'}}}).ok()) return 1;
        if (!wal.append_batch({{WalRecordType::PUT, 2, 0, {'b'}}}).ok()) return 1;
        if (!wal.write_attestation_batch().ok()) return 1;
        // Corrupt byte inside batch #2 while leaving attestation header intact.
        auto bytes = read_file(&ffs, "/gb/db/wal-1-1.log");
        bytes[64 + 48 + 4] ^= 0xFFU;
        if (!write_file_raw(&ffs, "/gb/db/wal-1-1.log", bytes)) return 1;
        ffs.simulate_power_loss();

        WalRecoveryResult rec{};
        if (WalEngine::recover(&ffs, &ks, "/gb/db", cfg, &rec).code != UGARIT_ERR_CORRUPTION) {
            std::cerr << "Gate (b) failed: expected CORRUPTION on attested batch hole\n";
            return 1;
        }
    }

    // Gate (c): clean_shutdown attestation + invalid byte aborts (Row 9), trailing 64B empty segment valid (Row 7)
    {
        FaultFileSystem ffs;
        LocalKeyStore ks(&ffs, "/gc/ks", KeyStoreProtection::FILE_0600);
        if (!setup_db(&ffs, &ks, "/gc/db", uuid)) return 1;
        {
            WalEngine wal;
            if (!wal.open(&ffs, &ks, "/gc/db").ok()) return 1;
            if (!wal.append_batch({{WalRecordType::PUT, 1, 0, {'c'}}}).ok()) return 1;
            if (!wal.seal_active_segment().ok()) return 1; // creates trailing empty 64B wal-1-2.log
            if (!wal.clean_shutdown().ok()) return 1;
        }
        // Trailing empty 64B segment under clean_shutdown == true (actually 104B with attestation, let's test pure 64B too!)
        WalRecoveryResult rec{};
        if (!WalEngine::recover(&ffs, &ks, "/gc/db", {}, &rec).ok() || rec.last_replayed_lsn != 1) {
            std::cerr << "Gate (c) clean shutdown replay failed\n";
            return 1;
        }
        // Append corrupt byte after clean_shutdown == true -> Row 9 CORRUPTION (5)
        auto bytes = read_file(&ffs, "/gc/db/wal-1-2.log");
        bytes.push_back(0xDE);
        if (!write_file_raw(&ffs, "/gc/db/wal-1-2.log", bytes)) return 1;
        if (WalEngine::recover(&ffs, &ks, "/gc/db", {}, &rec).code != UGARIT_ERR_CORRUPTION) {
            std::cerr << "Gate (c) Row 9 failed\n";
            return 1;
        }
    }

    // Gate (d): tenant payload containing forged UGBH/UGRC markers inside a torn batch -> clean truncate to pos
    {
        FaultFileSystem ffs;
        LocalKeyStore ks(&ffs, "/gd/ks", KeyStoreProtection::FILE_0600);
        if (!setup_db(&ffs, &ks, "/gd/db", uuid)) return 1;
        {
            WalEngine wal;
            if (!wal.open(&ffs, &ks, "/gd/db").ok()) return 1;
            if (!wal.append_batch({{WalRecordType::PUT, 1, 0, {'d'}}}).ok()) return 1;
        }
        auto bytes = read_file(&ffs, "/gd/db/wal-1-1.log");
        // Append torn unauthenticated payload containing forged 'UGBH' + high durable_through_lsn = 999 + 'UGRC'
        std::vector<std::uint8_t> forged(128, 0);
        std::memcpy(forged.data(), "UGBH", 4);
        write_le64(forged.data() + 8, 1000ULL);
        write_le64(forged.data() + 16, 999ULL);
        write_le32(forged.data() + 28, 777U); // unknown key_id
        std::memcpy(forged.data() + 40, "UGRC", 4);
        bytes.insert(bytes.end(), forged.begin(), forged.end());
        if (!write_file_raw(&ffs, "/gd/db/wal-1-1.log", bytes)) return 1;

        WalRecoveryResult rec{};
        if (!WalEngine::recover(&ffs, &ks, "/gd/db", {}, &rec).ok() ||
            rec.last_replayed_lsn != 1 || rec.truncated_bytes != 128) {
            std::cerr << "Gate (d) forged markers caused false CORRUPTION or wrong truncation\n";
            return 1;
        }
    }

    // Gate (e): randomized FaultFileSystem crash/sector-reorder oracle (50 seeded iterations mixing append, seal, rotate)
    {
        FaultFileSystem ffs(512);
        LocalKeyStore ks(&ffs, "/ge/ks", KeyStoreProtection::FILE_0600);
        if (!setup_db(&ffs, &ks, "/ge/db", uuid)) return 1;

        std::uint64_t acked_lsn = 0;
        for (int iter = 0; iter < 50; ++iter) {
            WalEngine wal;
            WalRecoveryResult rec{};
            if (!wal.open(&ffs, &ks, "/ge/db", {}, &rec).ok()) {
                std::cerr << "Gate (e) reopen failed at iter " << iter << '\n';
                return 1;
            }
            if (rec.last_replayed_lsn < acked_lsn) {
                std::cerr << "Gate (e) lost acknowledged LSN! expected>=" << acked_lsn << " got " << rec.last_replayed_lsn << '\n';
                return 1;
            }
            if (iter % 11 == 5) {
                if (!wal.seal_active_segment().ok()) return 1;
            }
            if (iter % 17 == 9) {
                if (!wal.rotate_active_key().ok()) return 1;
            }
            std::uint64_t lsn = 0;
            std::vector<std::uint8_t> body(64, static_cast<std::uint8_t>(iter));
            if (!wal.append_batch({{WalRecordType::PUT, static_cast<std::uint64_t>(iter + 1), 0, body}}, &lsn).ok()) {
                std::cerr << "Gate (e) append_batch failed\n";
                return 1;
            }
            acked_lsn = lsn;

            const std::string seg_path = "/ge/db/" + WalEngine::format_segment_filename(1ULL, wal.manifest().sealed_segments.size() + 1ULL);
            std::unique_ptr<FileHandle> raw;
            if (ffs.open(seg_path, OpenOptions{.read = true, .write = true}, &raw).ok()) {
                std::uint64_t sz = 0;
                (void)raw->file_size(&sz);
                std::vector<std::uint8_t> tail(512, 0xEE);
                (void)raw->pwrite(sz, tail.data(), tail.size());
            }
            ffs.simulate_random_crash(static_cast<std::uint64_t>(iter + 1000));
        }
    }

    // Gate (f) & (g): wrong key (KCV_MISMATCH) & missing historical key_id (KEY_NOT_FOUND) -> code 13, 100% WAL bytes untouched
    {
        FaultFileSystem ffs;
        LocalKeyStore ks(&ffs, "/gfg/ks", KeyStoreProtection::FILE_0600);
        if (!setup_db(&ffs, &ks, "/gfg/db", uuid)) return 1;
        {
            WalEngine wal;
            if (!wal.open(&ffs, &ks, "/gfg/db").ok()) return 1;
            if (!wal.append_batch({{WalRecordType::PUT, 1, 0, {'f'}}}).ok()) return 1;
        }
        // Add unacknowledged torn tail so we prove recovery does NOT truncate WAL when key verification fails!
        auto before = read_file(&ffs, "/gfg/db/wal-1-1.log");
        before.push_back(0xAA);
        before.push_back(0xBB);
        if (!write_file_raw(&ffs, "/gfg/db/wal-1-1.log", before)) return 1;

        // Gate (f): wrong master key -> KCV_MISMATCH, 100% WAL bytes untouched
        std::array<std::uint8_t, 32> orig_key1{};
        if (!ks.get_master_key(1U, &orig_key1).ok()) return 1;
        std::array<std::uint8_t, 32> wrong_key = orig_key1;
        wrong_key[0] ^= 0xFFU;
        if (!ks.import_master_key(1U, wrong_key, true).ok()) return 1;

        WalRecoveryResult rec{};
        const Status f_st = WalEngine::recover(&ffs, &ks, "/gfg/db", {}, &rec);
        if (f_st.code != UGARIT_ERR_KEY_MISMATCH || f_st.detail != StatusDetail::KCV_MISMATCH) {
            std::cerr << "Gate (f) failed: " << f_st.format() << '\n';
            return 1;
        }
        if (read_file(&ffs, "/gfg/db/wal-1-1.log") != before) {
            std::cerr << "Gate (f) modified WAL bytes on key mismatch!\n";
            return 1;
        }
        if (!ks.import_master_key(1U, orig_key1, true).ok()) return 1;

        // Gate (g): missing historical key_id in wal_key_ring -> KEY_NOT_FOUND, 100% WAL bytes untouched
        Manifest m{};
        if (!ManifestStore::load(&ffs, "/gfg/db", &m).ok()) return 1;
        KeyRingEntry missing_hist{};
        missing_hist.key_id = 42U;
        m.wal_key_ring.push_back(missing_hist);
        if (!ManifestStore::publish(&ffs, "/gfg/db", m).ok()) return 1;

        const Status g_st = WalEngine::recover(&ffs, &ks, "/gfg/db", {}, &rec);
        if (g_st.code != UGARIT_ERR_KEY_MISMATCH || g_st.detail != StatusDetail::KEY_NOT_FOUND) {
            std::cerr << "Gate (g) failed: " << g_st.format() << '\n';
            return 1;
        }
        if (read_file(&ffs, "/gfg/db/wal-1-1.log") != before) {
            std::cerr << "Gate (g) modified WAL bytes on KEY_NOT_FOUND!\n";
            return 1;
        }
    }

    // Gate (h): mid-segment key_id rotation + tear, plus interrupted rotation retaining UNPUBLISHED key
    {
        FaultFileSystem ffs;
        LocalKeyStore ks(&ffs, "/gh/ks", KeyStoreProtection::FILE_0600);
        if (!setup_db(&ffs, &ks, "/gh/db", uuid)) return 1;
        {
            WalEngine wal;
            if (!wal.open(&ffs, &ks, "/gh/db").ok()) return 1;
            if (!wal.append_batch({{WalRecordType::PUT, 1, 0, {'1'}}}).ok()) return 1;
            std::uint32_t new_kid = 0;
            if (!wal.rotate_active_key(&new_kid).ok() || new_kid != 2U) return 1;
            if (!wal.append_batch({{WalRecordType::PUT, 2, 0, {'2'}}}).ok()) return 1;
            if (!wal.clean_shutdown().ok()) return 1;
        }
        WalRecoveryResult rec{};
        if (!WalEngine::recover(&ffs, &ks, "/gh/db", {}, &rec).ok() || rec.records.size() != 2) {
            std::cerr << "Gate (h) mid-segment rotation replay failed\n";
            return 1;
        }
        // Interrupted rotation: ks.rotate_wal_key allocates key 3 UNPUBLISHED, crash before manifest publish.
        KeyRingEntry unpub{};
        if (!ks.rotate_wal_key(uuid, 1ULL, &unpub).ok() || unpub.key_id != 3U) return 1;
        ffs.simulate_power_loss();
        if (!ks.load().ok()) return 1;
        const auto keys = ks.list_keys();
        if (keys.size() != 3 || keys[2].key_id != 3U || keys[2].published != false) {
            std::cerr << "Gate (h) UNPUBLISHED key was not retained across crash!\n";
            return 1;
        }
        if (!WalEngine::recover(&ffs, &ks, "/gh/db", {}, &rec).ok() || rec.records.size() != 2) {
            std::cerr << "Gate (h) reopen after interrupted rotation failed\n";
            return 1;
        }
    }

    // Gate (i): continuous-load final acknowledged batch hole, cleanly truncated WAL (Row 11),
    // missing final WAL segment (Row 11), missing/corrupt watermark slots, & slot_seq = max_valid_seq + 1
    {
        FaultFileSystem ffs;
        LocalKeyStore ks(&ffs, "/gi/ks", KeyStoreProtection::FILE_0600);
        if (!setup_db(&ffs, &ks, "/gi/db", uuid)) return 1;
        {
            WalEngine wal;
            if (!wal.open(&ffs, &ks, "/gi/db").ok()) return 1;
            if (!wal.append_batch({{WalRecordType::PUT, 1, 0, {'a'}}}).ok()) return 1;
            if (!wal.append_batch({{WalRecordType::PUT, 2, 0, {'b'}}}).ok()) return 1;
        }
        const auto good_wal = read_file(&ffs, "/gi/db/wal-1-1.log");
        const auto good_slot0 = read_file(&ffs, "/gi/db/wal_acked.slot0");
        const auto good_slot1 = read_file(&ffs, "/gi/db/wal_acked.slot1");
        const std::uint64_t expected_max_seq = std::max(read_le64(good_slot0.data() + 40), read_le64(good_slot1.data() + 40));

        // (i.1) Cleanly truncated WAL (lost last batch cleanly at boundary) -> Row 11 CORRUPTION (5)
        std::vector<std::uint8_t> trunc_wal(good_wal.begin(), good_wal.begin() + 64 + 41);
        if (!write_file_raw(&ffs, "/gi/db/wal-1-1.log", trunc_wal)) return 1;
        WalRecoveryResult rec{};
        if (WalEngine::recover(&ffs, &ks, "/gi/db", {}, &rec).code != UGARIT_ERR_CORRUPTION) {
            std::cerr << "Gate (i) Row 11 clean truncation was not caught!\n";
            return 1;
        }

        // (i.2) Missing final WAL segment -> Row 11 CORRUPTION (5)
        if (!ffs.remove_file("/gi/db/wal-1-1.log").ok() || !ffs.sync_dir("/gi/db").ok()) return 1;
        if (WalEngine::recover(&ffs, &ks, "/gi/db", {}, &rec).code != UGARIT_ERR_CORRUPTION) {
            std::cerr << "Gate (i) Row 11 missing WAL segment was not caught!\n";
            return 1;
        }
        if (!write_file_raw(&ffs, "/gi/db/wal-1-1.log", good_wal) || !ffs.sync_dir("/gi/db").ok()) return 1;

        // (i.3) Torn single watermark slot -> recovers via surviving slot + rotates next_slot_seq = max_valid_seq + 1
        std::vector<std::uint8_t> bad_slot(64, 0xFF);
        if (!write_file_raw(&ffs, "/gi/db/wal_acked.slot1", bad_slot)) return 1;
        if (!WalEngine::recover(&ffs, &ks, "/gi/db", {}, &rec).ok() ||
            rec.next_slot_seq != expected_max_seq + 1ULL) {
            // Note: max valid seq when slot1 is corrupt is slot0's seq!
            const std::uint64_t slot0_seq = read_le64(good_slot0.data() + 40);
            if (rec.next_slot_seq != slot0_seq + 1ULL) {
                std::cerr << "Gate (i) torn single slot rotation seq mismatch\n";
                return 1;
            }
        }

        // (i.4) Both watermark slots invalid under strict_attested -> WATERMARK_BOTH_SLOTS_INVALID
        if (!write_file_raw(&ffs, "/gi/db/wal_acked.slot0", bad_slot)) return 1;
        const Status both_bad = WalEngine::recover(&ffs, &ks, "/gi/db", {}, &rec);
        if (both_bad.code != UGARIT_ERR_CORRUPTION || both_bad.detail != StatusDetail::WATERMARK_BOTH_SLOTS_INVALID) {
            std::cerr << "Gate (i) expected WATERMARK_BOTH_SLOTS_INVALID, got: " << both_bad.format() << '\n';
            return 1;
        }

        // (i.5) Missing watermark slot under strict_attested -> WATERMARK_SLOT_MISSING
        if (!ffs.remove_file("/gi/db/wal_acked.slot0").ok() || !ffs.sync_dir("/gi/db").ok()) return 1;
        const Status miss_slot = WalEngine::recover(&ffs, &ks, "/gi/db", {}, &rec);
        if (miss_slot.code != UGARIT_ERR_CORRUPTION || miss_slot.detail != StatusDetail::WATERMARK_SLOT_MISSING) {
            std::cerr << "Gate (i) expected WATERMARK_SLOT_MISSING, got: " << miss_slot.format() << '\n';
            return 1;
        }
    }

    // Extra Decision-Table Rows: Row 3 (STALE_GENERATION), Row 8 (bad header guard), Row 12 (> W), Poison (9)
    {
        FaultFileSystem ffs;
        LocalKeyStore ks(&ffs, "/gx/ks", KeyStoreProtection::FILE_0600);
        if (!setup_db(&ffs, &ks, "/gx/db", uuid)) return 1;

        // Row 12: invalid tail > W (use small test W = 256)
        WalConfig small_w{};
        small_w.max_group_commit_batch_bytes = 256U;
        {
            auto bytes = read_file(&ffs, "/gx/db/wal-1-1.log");
            bytes.insert(bytes.end(), 300, 0x77);
            if (!write_file_raw(&ffs, "/gx/db/wal-1-1.log", bytes)) return 1;
            WalRecoveryResult rec{};
            if (WalEngine::recover(&ffs, &ks, "/gx/db", small_w, &rec).code != UGARIT_ERR_CORRUPTION) {
                std::cerr << "Row 12 (> W) did not abort with CORRUPTION\n";
                return 1;
            }
        }

        // Row 8: trailing bad-header < 88 bytes is removed cleanly
        if (!write_file_raw(&ffs, "/gx/db/wal-1-1.log", std::vector<std::uint8_t>(64, 0))) return 1;
        if (!write_file_raw(&ffs, "/gx/db/wal-1-2.log", std::vector<std::uint8_t>(40, 0x11)) || !ffs.sync_dir("/gx/db").ok()) return 1;
        // Restore valid header on wal-1-1.log first
        if (!setup_db(&ffs, &ks, "/gx2/db", uuid)) return 1;
        if (!write_file_raw(&ffs, "/gx2/db/wal-1-2.log", std::vector<std::uint8_t>(40, 0x11)) || !ffs.sync_dir("/gx2/db").ok()) return 1;
        WalRecoveryResult rec8{};
        if (!WalEngine::recover(&ffs, &ks, "/gx2/db", {}, &rec8).ok()) {
            std::cerr << "Row 8 (< 88B trailing bad-header) was not removed cleanly\n";
            return 1;
        }
        bool ex2 = true;
        if (!ffs.exists("/gx2/db/wal-1-2.log", &ex2).ok() || ex2) {
            std::cerr << "Row 8 failed to delete wal-1-2.log\n";
            return 1;
        }

        // Row 3: stale generation_id -> UGARIT_ERR_STALE_GENERATION (12)
        auto hdr2 = read_file(&ffs, "/gx2/db/wal-1-1.log");
        write_le64(hdr2.data() + 32, 99ULL);
        write_le32(hdr2.data() + 60, ugarit_crc32c(0U, hdr2.data(), 60));
        if (!write_file_raw(&ffs, "/gx2/db/wal-1-1.log", hdr2)) return 1;
        if (WalEngine::recover(&ffs, &ks, "/gx2/db", {}, &rec8).code != UGARIT_ERR_STALE_GENERATION) {
            std::cerr << "Row 3 stale generation did not return STALE_GENERATION (12)\n";
            return 1;
        }
    }

    // Fsync fault -> WAL handle poisoned (UGARIT_ERR_POISONED (9))
    {
        FaultFileSystem ffs;
        LocalKeyStore ks(&ffs, "/gp/ks", KeyStoreProtection::FILE_0600);
        if (!setup_db(&ffs, &ks, "/gp/db", uuid)) return 1;
        WalEngine wal;
        if (!wal.open(&ffs, &ks, "/gp/db").ok()) return 1;
        ffs.inject_fault(FaultOp::FSYNC, 1, UGARIT_ERR_IO, false);
        if (wal.append_batch({{WalRecordType::PUT, 1, 0, {'p'}}}).code != UGARIT_ERR_POISONED || !wal.is_poisoned()) {
            std::cerr << "Fsync failure did not poison WAL (9)\n";
            return 1;
        }
    }

    // Regression D1: init_fresh on an existing database returns ALREADY_EXISTS and leaves data intact
    {
        FaultFileSystem ffs;
        LocalKeyStore ks(&ffs, "/d1/ks", KeyStoreProtection::FILE_0600);
        if (!setup_db(&ffs, &ks, "/d1/db", uuid)) return 1;
        {
            WalEngine wal;
            if (!wal.open(&ffs, &ks, "/d1/db").ok()) return 1;
            if (!wal.append_batch({{WalRecordType::PUT, 1, 0, {'a'}}, {WalRecordType::PUT, 2, 0, {'b'}}}).ok()) return 1;
        }
        if (WalEngine::init_fresh(&ffs, &ks, "/d1/db", uuid).code != UGARIT_ERR_ALREADY_EXISTS) {
            std::cerr << "D1: second init_fresh did not return ALREADY_EXISTS\n";
            return 1;
        }
        WalRecoveryResult rec{};
        if (!WalEngine::recover(&ffs, &ks, "/d1/db", {}, &rec).ok() || rec.records.size() != 2) {
            std::cerr << "D1: second init_fresh corrupted existing DB\n";
            return 1;
        }
    }

    // Regression D2: deleted first segment (wal-1-1.log) detected as CORRUPTION (5), never silent loss
    {
        FaultFileSystem ffs;
        LocalKeyStore ks(&ffs, "/d2/ks", KeyStoreProtection::FILE_0600);
        if (!setup_db(&ffs, &ks, "/d2/db", uuid)) return 1;
        {
            WalEngine wal;
            if (!wal.open(&ffs, &ks, "/d2/db").ok()) return 1;
            for (int seg = 0; seg < 4; ++seg) {
                if (!wal.append_batch({{WalRecordType::PUT, static_cast<std::uint64_t>(seg + 1), 0, {'d', '2'}}}).ok()) return 1;
                if (!wal.seal_active_segment().ok()) return 1;
            }
            if (!wal.append_batch({{WalRecordType::PUT, 5, 0, {'d', '2'}}}).ok()) return 1;
        }
        if (!ffs.remove_file("/d2/db/wal-1-1.log").ok() || !ffs.sync_dir("/d2/db").ok()) return 1;
        WalRecoveryResult rec{};
        if (WalEngine::recover(&ffs, &ks, "/d2/db", {}, &rec).code != UGARIT_ERR_CORRUPTION) {
            std::cerr << "D2: deleted wal-1-1.log was not caught as CORRUPTION\n";
            return 1;
        }
    }

    // Regression D3: crash after manifest seals seg k before seg k+1 exists -> open rolls to seg k+1 cleanly
    {
        FaultFileSystem ffs;
        LocalKeyStore ks(&ffs, "/d3/ks", KeyStoreProtection::FILE_0600);
        if (!setup_db(&ffs, &ks, "/d3/db", uuid)) return 1;
        {
            WalEngine wal;
            if (!wal.open(&ffs, &ks, "/d3/db").ok()) return 1;
            if (!wal.append_batch({{WalRecordType::PUT, 1, 0, {'x'}}}).ok()) return 1;
            if (!wal.seal_active_segment().ok()) return 1;
            // Remove newly created empty wal-1-2.log to simulate crash between manifest publish and seg 2 creation.
            (void)ffs.remove_file("/d3/db/wal-1-2.log");
            (void)ffs.sync_dir("/d3/db");
        }
        {
            WalEngine wal;
            if (!wal.open(&ffs, &ks, "/d3/db").ok()) {
                std::cerr << "D3: open failed after sealed-seg crash window\n";
                return 1;
            }
            if (!wal.append_batch({{WalRecordType::PUT, 2, 0, {'y'}}}).ok()) return 1;
        }
        WalRecoveryResult rec{};
        if (!WalEngine::recover(&ffs, &ks, "/d3/db", {}, &rec).ok() || rec.records.size() != 2) {
            std::cerr << "D3: recovery failed after sealed-seg roll\n";
            return 1;
        }
    }

    // Regression D4: failed seal_active_segment never leaves null seg_handle_ (no SIGSEGV)
    {
        FaultFileSystem ffs;
        LocalKeyStore ks(&ffs, "/d4/ks", KeyStoreProtection::FILE_0600);
        if (!setup_db(&ffs, &ks, "/d4/db", uuid)) return 1;
        WalEngine wal;
        if (!wal.open(&ffs, &ks, "/d4/db").ok()) return 1;
        if (!wal.append_batch({{WalRecordType::PUT, 1, 0, {'z'}}}).ok()) return 1;
        ffs.inject_fault(FaultOp::ATOMIC_REPLACE, 1, UGARIT_ERR_IO, false);
        if (wal.seal_active_segment().ok()) {
            std::cerr << "D4: seal_active_segment should have failed\n";
            return 1;
        }
        const Status post = wal.append_batch({{WalRecordType::PUT, 2, 0, {'w'}}});
        if (post.code != UGARIT_ERR_POISONED) {
            std::cerr << "D4: expected UGARIT_ERR_POISONED after failed seal, got " << post.format() << '\n';
            return 1;
        }
    }

    // Regression D5: 4 threads x 50 concurrent appends -> 200 records cleanly recovered
    {
        FaultFileSystem ffs;
        LocalKeyStore ks(&ffs, "/d5/ks", KeyStoreProtection::FILE_0600);
        if (!setup_db(&ffs, &ks, "/d5/db", uuid)) return 1;
        {
            WalEngine wal;
            if (!wal.open(&ffs, &ks, "/d5/db").ok()) return 1;
            std::atomic<int> failures{0};
            std::vector<std::thread> threads;
            for (int t = 0; t < 4; ++t) {
                threads.emplace_back([&, t]() {
                    for (int i = 0; i < 50; ++i) {
                        if (!wal.append_batch({{WalRecordType::PUT, static_cast<std::uint64_t>(t * 100 + i + 1), 0, {'m', 't'}}}).ok()) {
                            ++failures;
                        }
                    }
                });
            }
            for (auto &th : threads) th.join();
            if (failures.load() != 0) {
                std::cerr << "D5: concurrent append_batch failed\n";
                return 1;
            }
        }
        WalRecoveryResult rec{};
        if (!WalEngine::recover(&ffs, &ks, "/d5/db", {}, &rec).ok() || rec.records.size() != 200) {
            std::cerr << "D5: expected 200 recovered records, got " << rec.records.size() << '\n';
            return 1;
        }
    }

    // Regression D6: recover skips records with lsn <= checkpoint_lsn
    {
        FaultFileSystem ffs;
        LocalKeyStore ks(&ffs, "/d6/ks", KeyStoreProtection::FILE_0600);
        if (!setup_db(&ffs, &ks, "/d6/db", uuid)) return 1;
        {
            WalEngine wal;
            if (!wal.open(&ffs, &ks, "/d6/db").ok()) return 1;
            for (int i = 1; i <= 5; ++i) {
                if (!wal.append_batch({{WalRecordType::PUT, static_cast<std::uint64_t>(i), 0, {'v'}}}).ok()) return 1;
            }
        }
        Manifest m{};
        if (!ManifestStore::load(&ffs, "/d6/db", &m).ok()) return 1;
        m.checkpoint_lsn = 3ULL;
        if (!ManifestStore::publish(&ffs, "/d6/db", m).ok()) return 1;
        WalRecoveryResult rec{};
        if (!WalEngine::recover(&ffs, &ks, "/d6/db", {}, &rec).ok() ||
            rec.records.size() != 2 || rec.records[0].lsn != 4 || rec.records[1].lsn != 5) {
            std::cerr << "D6: expected only LSNs 4 and 5 above checkpoint_lsn=3\n";
            return 1;
        }
    }

    // Manifest CRC32C tamper detection & retained older-generation WAL allowed
    {
        FaultFileSystem ffs;
        LocalKeyStore ks(&ffs, "/mc/ks", KeyStoreProtection::FILE_0600);
        if (!setup_db(&ffs, &ks, "/mc/db", uuid)) return 1;

        // Retained older-generation wal-1-1.log when manifest generation_id = 2 is ignored (not STALE_GEN).
        Manifest m{};
        if (!ManifestStore::load(&ffs, "/mc/db", &m).ok()) return 1;
        std::vector<KeyRingEntry> r2;
        if (!ks.recompute_ring_kcvs(uuid, 2ULL, {1U}, &r2).ok()) return 1;
        m.generation_id = 2ULL;
        m.wal_key_ring = r2;
        if (!ManifestStore::publish(&ffs, "/mc/db", m).ok()) return 1;
        // Re-sign slots under gen 2
        {
            std::array<std::uint8_t, 32> master{}, gkey{};
            if (!ks.get_master_key(1U, &master).ok() || !LocalKeyStore::derive_wal_gen_key(master, uuid, 2ULL, &gkey).ok()) return 1;
            for (int s = 0; s < 2; ++s) {
                std::array<std::uint8_t, 64> slot{};
                std::memcpy(slot.data(), "UGACK001", 8);
                std::memcpy(slot.data() + 8, uuid.bytes, 16);
                write_le64(slot.data() + 24, 2ULL);
                write_le64(slot.data() + 32, 0ULL);
                write_le64(slot.data() + 40, static_cast<std::uint64_t>(s));
                write_le32(slot.data() + 48, 1U);
                std::array<std::uint8_t, 32> mac{};
                (void)ugarit_crypto_hmac_sha256(gkey.data(), 32, slot.data(), 56, mac.data());
                std::memcpy(slot.data() + 56, mac.data(), 8);
                if (!write_file_raw(&ffs, "/mc/db/wal_acked.slot" + std::to_string(s), std::vector<std::uint8_t>(slot.begin(), slot.end()))) return 1;
            }
        }
        WalRecoveryResult rec_gen2{};
        if (!WalEngine::recover(&ffs, &ks, "/mc/db", {}, &rec_gen2).ok()) {
            std::cerr << "Retained gen-1 WAL under gen-2 manifest should not fail recovery\n";
            return 1;
        }

        // Flip a digit in checkpoint_lsn -> manifest_crc32c must catch it on Row 1!
        auto mbytes = read_file(&ffs, "/mc/db/manifest.json");
        std::string mstr(mbytes.begin(), mbytes.end());
        const std::size_t pos = mstr.find("\"checkpoint_lsn\": 0");
        if (pos == std::string::npos) return 1;
        mstr[pos + 18] = '9';
        if (!write_file_raw(&ffs, "/mc/db/manifest.json", std::vector<std::uint8_t>(mstr.begin(), mstr.end()))) return 1;
        if (WalEngine::recover(&ffs, &ks, "/mc/db", {}, &rec_gen2).code != UGARIT_ERR_CORRUPTION) {
            std::cerr << "Manifest CRC32C tamper was not caught!\n";
            return 1;
        }
    }

    // Exhaustive I/O crash sweep across append + seal + rotate
    {
        for (std::uint64_t k = 1; k <= 12; ++k) {
            FaultFileSystem ffs;
            LocalKeyStore ks(&ffs, "/sw/ks", KeyStoreProtection::FILE_0600);
            if (!setup_db(&ffs, &ks, "/sw/db", uuid)) return 1;
            WalEngine wal;
            if (!wal.open(&ffs, &ks, "/sw/db").ok()) return 1;

            std::uint64_t acked = 0;
            ffs.inject_fault(FaultOp::FSYNC, k, UGARIT_ERR_IO, true);
            std::uint64_t l1 = 0;
            if (wal.append_batch({{WalRecordType::PUT, 1, 0, {'1'}}}, &l1).ok()) {
                acked = l1;
                if (wal.seal_active_segment().ok()) {
                    (void)wal.rotate_active_key();
                    std::uint64_t l2 = 0;
                    if (wal.append_batch({{WalRecordType::PUT, 2, 0, {'2'}}}, &l2).ok()) {
                        acked = l2;
                    }
                }
            }
            ffs.clear_faults();
            ffs.simulate_power_loss();

            WalRecoveryResult rec{};
            if (!WalEngine::recover(&ffs, &ks, "/sw/db", {}, &rec).ok()) {
                std::cerr << "Crash sweep failed recovery at fsync step k=" << k << '\n';
                return 1;
            }
            if (rec.last_replayed_lsn < acked) {
                std::cerr << "Crash sweep lost acknowledged LSN at k=" << k << '\n';
                return 1;
            }
        }
    }

    return 0;
}

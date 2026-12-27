#include "ugarit/framework/backup_store.hpp"
#include "ugarit/framework/checkpoint.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/manifest.hpp"
#include "ugarit/framework/wal.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <iostream>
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

std::vector<std::uint8_t> make_payload(std::uint8_t tag, std::size_t len = 24U) {
    std::vector<std::uint8_t> out(len, tag);
    if (len >= 4U) {
        out[0] = 'D';
        out[1] = 'A';
        out[2] = 'T';
        out[3] = tag;
    }
    return out;
}

void test_checkpoints_leases_and_sweep() {
    std::cout << "[C5] test_checkpoints_leases_and_sweep\n";
    FaultFileSystem fs;
    const std::string data_dir = "/db_ckpt";
    UGARIT_CHECK(fs.create_directories(data_dir).ok());

    LocalKeyStore ks(&fs, data_dir, KeyStoreProtection::FILE_0600);
    ugarit_uuid_t db_uuid{};
    UGARIT_CHECK(ugarit_crypto_random_bytes(db_uuid.bytes, 16) == UGARIT_OK);
    UGARIT_CHECK(WalEngine::init_fresh(&fs, &ks, data_dir, db_uuid).ok());

    CheckpointMeta m1{};
    const auto p1 = make_payload(0x11, 64);
    UGARIT_CHECK(CheckpointStore::create_checkpoint(fs, data_dir, 5ULL, p1, &m1).ok());
    UGARIT_CHECK(m1.checkpoint_lsn == 5ULL);
    UGARIT_CHECK(m1.filename == "checkpoint-1-5.dat");

    // No-op when target_lsn == manifest.checkpoint_lsn.
    CheckpointMeta m1_noop{};
    UGARIT_CHECK(CheckpointStore::create_checkpoint(fs, data_dir, 5ULL, make_payload(0x99, 16), &m1_noop).ok());
    UGARIT_CHECK(m1_noop.checkpoint_lsn == 5ULL);
    UGARIT_CHECK(m1_noop.payload_bytes == 64ULL);

    // Target LSN < current checkpoint_lsn is rejected.
    UGARIT_CHECK(CheckpointStore::create_checkpoint(fs, data_dir, 4ULL, p1, &m1_noop).code == UGARIT_ERR_INVALID_ARG);

    // Advance checkpoint to LSN 10, keeping LSN 5 leased.
    CheckpointLeaseManager leases;
    CheckpointLease lease{};
    UGARIT_CHECK(leases.acquire_lease(1ULL, 5ULL, "checkpoint-1-5.dat", 1000ULL, 60ULL, &lease).ok());
    UGARIT_CHECK(leases.is_file_leased("checkpoint-1-5.dat", 1010ULL));

    CheckpointMeta m2{};
    const auto p2 = make_payload(0x22, 128);
    UGARIT_CHECK(CheckpointStore::create_checkpoint(fs, data_dir, 10ULL, p2, &m2).ok());
    UGARIT_CHECK(m2.checkpoint_lsn == 10ULL);
    UGARIT_CHECK(m2.filename == "checkpoint-1-10.dat");

    CheckpointMeta loaded_meta{};
    std::vector<std::uint8_t> loaded_payload;
    UGARIT_CHECK(CheckpointStore::load_checkpoint(fs, data_dir, &loaded_meta, &loaded_payload).ok());
    UGARIT_CHECK(loaded_meta.checkpoint_lsn == 10ULL);
    UGARIT_CHECK(loaded_payload == p2);

    // Sweep while LSN 5 is leased -> skipped.
    OrphanSweepResult sweep1{};
    UGARIT_CHECK(CheckpointStore::sweep_orphans(fs, data_dir, leases, 1010ULL, &sweep1).ok());
    UGARIT_CHECK(sweep1.removed_files.empty());
    UGARIT_CHECK(!sweep1.skipped_leased.empty());

    // Renew, then let it expire and sweep -> LSN 5 orphan & sidecar removed.
    UGARIT_CHECK(leases.renew_lease(lease.lease_id, 1020ULL, 30ULL).ok());
    UGARIT_CHECK(leases.is_file_leased("checkpoint-1-5.dat", 1049ULL));
    UGARIT_CHECK(!leases.is_file_leased("checkpoint-1-5.dat", 1050ULL));

    OrphanSweepResult sweep2{};
    UGARIT_CHECK(CheckpointStore::sweep_orphans(fs, data_dir, leases, 1050ULL, &sweep2).ok());
    UGARIT_CHECK(sweep2.removed_files.size() == 2U); // checkpoint-1-5.dat + .sha256
    bool exists = true;
    UGARIT_CHECK(fs.exists(data_dir + "/checkpoint-1-5.dat", &exists).ok() && !exists);
    UGARIT_CHECK(fs.exists(data_dir + "/checkpoint-1-10.dat", &exists).ok() && exists);
}

void test_backup_restore_after_prune_and_rewrap() {
    std::cout << "[C5] test_backup_restore_after_prune_and_rewrap\n";
    FaultFileSystem fs;
    const std::string src_dir = "/db_src";
    const std::string bkp_dir = "/bkp1";
    const std::string dst_dir = "/db_dst";
    UGARIT_CHECK(fs.create_directories(src_dir).ok());

    LocalKeyStore ks(&fs, src_dir, KeyStoreProtection::FILE_0600);
    ugarit_uuid_t db_uuid{};
    UGARIT_CHECK(ugarit_crypto_random_bytes(db_uuid.bytes, 16) == UGARIT_OK);
    UGARIT_CHECK(WalEngine::init_fresh(&fs, &ks, src_dir, db_uuid).ok());

    WalConfig cfg{};
    cfg.durability_mode = DurabilityMode::STRICT_ATTESTED;
    cfg.wal_segment_size_bytes = 256ULL; // force segment rotation
    WalEngine wal;
    UGARIT_CHECK(wal.open(&fs, &ks, src_dir, cfg).ok());

    for (int i = 0; i < 6; ++i) {
        std::vector<WalRecordInput> batch = {
            {WalRecordType::PUT, static_cast<std::uint64_t>(i + 1), 0U,
             make_payload(static_cast<std::uint8_t>(0x30 + i), 32)},
        };
        std::uint64_t out_lsn = 0;
        UGARIT_CHECK(wal.append_batch(batch, &out_lsn).ok());
    }
    // Checkpoint at LSN 3, rotate key, write more records through LSN 10.
    UGARIT_CHECK(wal.clean_shutdown().ok());
    CheckpointMeta ck_meta{};
    UGARIT_CHECK(CheckpointStore::create_checkpoint(fs, src_dir, 3ULL, make_payload(0xCC, 96), &ck_meta).ok());

    UGARIT_CHECK(wal.open(&fs, &ks, src_dir, cfg).ok());

    std::uint32_t new_kid = 0;
    UGARIT_CHECK(wal.rotate_active_key(&new_kid).ok());
    UGARIT_CHECK(new_kid == 2U);
    for (int i = 0; i < 4; ++i) {
        std::vector<WalRecordInput> batch = {
            {WalRecordType::PUT, static_cast<std::uint64_t>(10 + i), 0U,
             make_payload(static_cast<std::uint8_t>(0x50 + i), 32)},
        };
        std::uint64_t out_lsn = 0;
        UGARIT_CHECK(wal.append_batch(batch, &out_lsn).ok());
    }

    // Fail-closed when KEK provider is unavailable.
    BackupOptions bopts{10000ULL};
    BackupManifest bm{};
    Status no_kek = BackupStore::create_backup(
        fs, &wal, src_dir, bkp_dir, ks, nullptr, "kek-main", bopts, &bm);
    UGARIT_CHECK(!no_kek.ok() && no_kek.detail == StatusDetail::KEK_UNAVAILABLE);

    PassphraseKeyProvider kek1("CorrectHorseBatteryStaple-KEK1!", UGARIT_PBKDF2_MIN_ITERATIONS);
    UGARIT_CHECK(BackupStore::create_backup(
        fs, &wal, src_dir, bkp_dir, ks, &kek1, "kek-v1", bopts, &bm).ok());
    UGARIT_CHECK(bm.checkpoint_lsn == 3ULL);
    UGARIT_CHECK(bm.last_durable_lsn == 10ULL);
    UGARIT_CHECK(!bm.segments.empty());
    UGARIT_CHECK(bm.wrapped_keys.size() >= 2U);
    UGARIT_CHECK(wal.clean_shutdown().ok());

    // Check list_keks & rewrap_kek.
    std::vector<KekSummary> keks;
    UGARIT_CHECK(BackupStore::list_keks(fs, bkp_dir, &keks).ok());
    UGARIT_CHECK(keks.size() == 1U && keks[0].kek_id == "kek-v1");

    PassphraseKeyProvider kek2("RotatedStrongPassphrase-KEK2!!", UGARIT_PBKDF2_MIN_ITERATIONS);
    UGARIT_CHECK(BackupStore::rewrap_kek(fs, bkp_dir, &kek1, &kek2, "kek-v2").ok());

    UGARIT_CHECK(BackupStore::list_keks(fs, bkp_dir, &keks).ok());
    UGARIT_CHECK(keks.size() == 1U && keks[0].kek_id == "kek-v2");

    // Old KEK must fail-closed after rewrap.
    RestoreOptions ropts{};
    ropts.now_epoch_s = 20000ULL;
    ropts.keystore_protection = KeyStoreProtection::FILE_0600;
    RestoreResult rres{};
    Status old_fail = BackupStore::restore(fs, bkp_dir, dst_dir, &kek1, ropts, &rres);
    UGARIT_CHECK(!old_fail.ok() && old_fail.detail == StatusDetail::KEK_UNAVAILABLE);

    // New KEK restores cleanly with generation_id = source_generation_id + 1.
    UGARIT_CHECK(BackupStore::restore(fs, bkp_dir, dst_dir, &kek2, ropts, &rres).ok());
    UGARIT_CHECK(rres.new_generation_id == 2ULL);
    UGARIT_CHECK(rres.checkpoint_lsn == 3ULL);

    // Recover & append on restored target_data_dir.
    LocalKeyStore dst_ks(&fs, dst_dir, KeyStoreProtection::FILE_0600);
    UGARIT_CHECK(dst_ks.load().ok());
    WalRecoveryResult wrec{};
    UGARIT_CHECK(WalEngine::recover(&fs, &dst_ks, dst_dir, cfg, &wrec).ok());
    UGARIT_CHECK(wrec.max_durable_lsn == 10ULL);
    UGARIT_CHECK(wrec.records.size() == 7ULL); // LSNs 4..10

    WalEngine dst_wal;
    UGARIT_CHECK(dst_wal.open(&fs, &dst_ks, dst_dir, cfg).ok());
    std::uint64_t lsn11 = 0;
    UGARIT_CHECK(dst_wal.append_batch({{WalRecordType::PUT, 99ULL, 0U, make_payload(0x77, 20)}}, &lsn11).ok());
    UGARIT_CHECK(lsn11 == 11ULL);
    UGARIT_CHECK(dst_wal.clean_shutdown().ok());
}

void test_quarantine_grace_cap_and_discard_previous() {
    std::cout << "[C5] test_quarantine_grace_cap_and_discard_previous\n";
    FaultFileSystem fs;
    const std::string src_dir = "/q_src";
    const std::string bkp_dir = "/q_bkp";
    const std::string target_dir = "/q_target";
    UGARIT_CHECK(fs.create_directories(src_dir).ok());

    LocalKeyStore src_ks(&fs, src_dir, KeyStoreProtection::FILE_0600);
    ugarit_uuid_t db_uuid{};
    UGARIT_CHECK(ugarit_crypto_random_bytes(db_uuid.bytes, 16) == UGARIT_OK);
    UGARIT_CHECK(WalEngine::init_fresh(&fs, &src_ks, src_dir, db_uuid).ok());

    WalConfig cfg{};
    WalEngine src_wal;
    UGARIT_CHECK(src_wal.open(&fs, &src_ks, src_dir, cfg).ok());
    std::uint64_t out_lsn = 0;
    UGARIT_CHECK(src_wal.append_batch({{WalRecordType::PUT, 1ULL, 0U, make_payload(0x41, 48)}}, &out_lsn).ok());

    PassphraseKeyProvider kek("QuarantineTestPassphrase-999!", UGARIT_PBKDF2_MIN_ITERATIONS);
    BackupManifest bm{};
    UGARIT_CHECK(BackupStore::create_backup(
        fs, &src_wal, src_dir, bkp_dir, src_ks, &kek, "kek-q", BackupOptions{1000ULL}, &bm).ok());
    UGARIT_CHECK(src_wal.clean_shutdown().ok());

    // Initialize an existing DB in target_dir so restore triggers quarantine.
    UGARIT_CHECK(fs.create_directories(target_dir).ok());
    LocalKeyStore tgt_ks(&fs, target_dir, KeyStoreProtection::FILE_0600);
    UGARIT_CHECK(WalEngine::init_fresh(&fs, &tgt_ks, target_dir, db_uuid).ok());

    // Exceeding max_quarantine_bytes fails preflight before mutating target_dir.
    RestoreOptions tight_opts{};
    tight_opts.now_epoch_s = 5000ULL;
    tight_opts.max_quarantine_bytes = 8ULL;
    tight_opts.keystore_protection = KeyStoreProtection::FILE_0600;
    RestoreResult rres{};
    UGARIT_CHECK(BackupStore::restore(fs, bkp_dir, target_dir, &kek, tight_opts, &rres).code == UGARIT_ERR_LIMIT_EXCEEDED);

    // Normal restore quarantines prior generation with 72h grace.
    RestoreOptions q_opts{};
    q_opts.now_epoch_s = 5000ULL;
    q_opts.quarantine_grace_seconds = 72ULL * 3600ULL;
    q_opts.keystore_protection = KeyStoreProtection::FILE_0600;
    UGARIT_CHECK(BackupStore::restore(fs, bkp_dir, target_dir, &kek, q_opts, &rres).ok());
    UGARIT_CHECK(rres.quarantined_bytes > 0ULL);

    std::vector<QuarantineEntry> qentries;
    std::uint64_t qtotal = 0;
    UGARIT_CHECK(BackupStore::list_quarantine(fs, target_dir, &qentries, &qtotal).ok());
    UGARIT_CHECK(qentries.size() == 1U && qtotal > 0ULL);
    {
        // With the old keys, the old files can still be read.
        LocalKeyStore old_ks(&fs, target_dir + "/quarantine/" + qentries[0].subdir_name, KeyStoreProtection::FILE_0600);
        std::array<std::uint8_t, 32> before{}, kept{};
        UGARIT_CHECK(tgt_ks.get_master_key(1U, &before).ok());
        UGARIT_CHECK(old_ks.load().ok() && old_ks.get_master_key(1U, &kept).ok() && kept == before);
    }

    // Before 72h expires: purge removes nothing.
    PurgeResult p1{};
    UGARIT_CHECK(BackupStore::purge_expired_quarantine(fs, target_dir, 5000ULL + 71ULL * 3600ULL, &p1).ok());
    UGARIT_CHECK(p1.purged_subdirs.empty());

    // After 72h expires: purge frees everything.
    PurgeResult p2{};
    UGARIT_CHECK(BackupStore::purge_expired_quarantine(fs, target_dir, 5000ULL + 72ULL * 3600ULL + 1ULL, &p2).ok());
    UGARIT_CHECK(p2.purged_subdirs.size() == 1U);
    UGARIT_CHECK(p2.freed_bytes == qtotal);

    // --discard-previous removes prior-gen files without adding a quarantine entry.
    RestoreOptions disc_opts{};
    disc_opts.now_epoch_s = 9000ULL;
    disc_opts.discard_previous = true;
    disc_opts.keystore_protection = KeyStoreProtection::FILE_0600;
    RestoreResult rres2{};
    UGARIT_CHECK(BackupStore::restore(fs, bkp_dir, target_dir, &kek, disc_opts, &rres2).ok());
    UGARIT_CHECK(rres2.quarantined_bytes == 0ULL);
    UGARIT_CHECK(rres2.new_generation_id == 3ULL);
}

void test_recover_without_mac_key() {
    std::cout << "[C5] test_recover_without_mac_key\n";
    FaultFileSystem fs;
    const std::string data_dir = "/emerg_db";
    UGARIT_CHECK(fs.create_directories(data_dir).ok());

    LocalKeyStore ks(&fs, data_dir, KeyStoreProtection::FILE_0600);
    ugarit_uuid_t db_uuid{};
    UGARIT_CHECK(ugarit_crypto_random_bytes(db_uuid.bytes, 16) == UGARIT_OK);
    UGARIT_CHECK(WalEngine::init_fresh(&fs, &ks, data_dir, db_uuid).ok());

    WalConfig cfg{};
    WalEngine wal;
    UGARIT_CHECK(wal.open(&fs, &ks, data_dir, cfg).ok());
    for (int i = 0; i < 3; ++i) {
        std::uint64_t lsn = 0;
        UGARIT_CHECK(wal.append_batch(
            {{WalRecordType::PUT, static_cast<std::uint64_t>(i + 1), 0U,
              make_payload(static_cast<std::uint8_t>(0x60 + i), 32)}},
            &lsn).ok());
    }
    UGARIT_CHECK(wal.clean_shutdown().ok());

    // Append garbage unverified tail bytes to wal-1-1.log.
    const std::string seg_path = data_dir + "/wal-1-1.log";
    std::uint64_t orig_size = 0;
    {
        std::unique_ptr<FileHandle> fh;
        UGARIT_CHECK(fs.open(seg_path, OpenOptions{.read = true, .write = true}, &fh).ok());
        UGARIT_CHECK(fh->file_size(&orig_size).ok());
        const std::array<std::uint8_t, 19> garbage{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02};
        UGARIT_CHECK(fh->pwrite(orig_size, garbage.data(), garbage.size()).ok());
        UGARIT_CHECK(fh->fsync().ok());
        UGARIT_CHECK(fh->close().ok());
    }

    // Lose the local keystore (simulating missing MAC key) and create a fresh empty one.
    UGARIT_CHECK(fs.remove_file(data_dir + "/keystore.dat").ok() || true);
    LocalKeyStore empty_ks(&fs, data_dir, KeyStoreProtection::FILE_0600);

    EmergencyRecoveryResult er{};
    UGARIT_CHECK(BackupStore::recover_without_mac_key(fs, data_dir, &empty_ks, 42000ULL, 72ULL * 3600ULL, &er).ok());
    UGARIT_CHECK(er.records.size() == 3U);
    UGARIT_CHECK(er.recovered_through_lsn == 3ULL);
    UGARIT_CHECK(er.new_key_id > 1U);
    UGARIT_CHECK(!er.unverified_tail_dir.empty());

    // Verify original WAL was NOT truncated in place.
    {
        std::unique_ptr<FileHandle> fh;
        UGARIT_CHECK(fs.open(seg_path, OpenOptions{.read = true}, &fh).ok());
        std::uint64_t after_size = 0;
        UGARIT_CHECK(fh->file_size(&after_size).ok());
        UGARIT_CHECK(after_size == orig_size + 19ULL);
        UGARIT_CHECK(fh->close().ok());
    }
}

// Damage in the middle of the log: all before it is read, and all behind it is kept.
void test_recover_before_damage() {
    std::cout << "[C5] test_recover_before_damage\n";
    FaultFileSystem fs;
    const std::string data_dir = "/emerg_damaged";
    UGARIT_CHECK(fs.create_directories(data_dir).ok());
    LocalKeyStore ks(&fs, data_dir, KeyStoreProtection::FILE_0600);
    ugarit_uuid_t db_uuid{};
    UGARIT_CHECK(ugarit_crypto_random_bytes(db_uuid.bytes, 16) == UGARIT_OK);
    UGARIT_CHECK(WalEngine::init_fresh(&fs, &ks, data_dir, db_uuid).ok());
    WalConfig cfg{};
    cfg.wal_segment_size_bytes = 256ULL;
    WalEngine wal;
    UGARIT_CHECK(wal.open(&fs, &ks, data_dir, cfg).ok());
    for (std::uint64_t i = 1; i <= 12U; ++i) {
        std::uint64_t lsn = 0;
        UGARIT_CHECK(wal.append_batch({{WalRecordType::PUT, i, 0U, make_payload(static_cast<std::uint8_t>(i), 32)}}, &lsn).ok());
    }
    UGARIT_CHECK(wal.clean_shutdown().ok());
    std::unique_ptr<FileHandle> fh;
    UGARIT_CHECK(fs.open(data_dir + "/wal-1-2.log", OpenOptions{.read = true, .write = true}, &fh).ok());
    const std::uint8_t wrong = 0xEE;
    UGARIT_CHECK(fh->pwrite(64U + 40U, &wrong, 1U).ok() && fh->fsync().ok() && fh->close().ok());

    LocalKeyStore empty_ks(&fs, data_dir + "/new", KeyStoreProtection::FILE_0600);
    EmergencyRecoveryResult er{};
    UGARIT_CHECK(BackupStore::recover_without_mac_key(fs, data_dir, &empty_ks, 42000ULL, 3600ULL, &er).ok());
    UGARIT_CHECK(!er.records.empty() && er.records.size() < 12U && er.recovered_through_lsn == er.records.size());
    std::vector<std::string> files, tails;
    UGARIT_CHECK(fs.list_dir(data_dir, &files).ok() && fs.list_dir(er.unverified_tail_dir, &tails).ok());
    const auto logs = std::count_if(files.begin(), files.end(), [](const std::string &name) { return name.starts_with("wal-1-"); });
    UGARIT_CHECK(logs > 2 && static_cast<std::ptrdiff_t>(tails.size()) == logs - 1);
}

void test_checkpoint_and_wal_overlap_no_overwrite() {
    std::cout << "[C5-r2] test_checkpoint_and_wal_overlap_no_overwrite\n";
    FaultFileSystem fs;
    const std::string data_dir = "/db_overlap";
    UGARIT_CHECK(fs.create_directories(data_dir).ok());

    LocalKeyStore ks(&fs, data_dir, KeyStoreProtection::FILE_0600);
    ugarit_uuid_t db_uuid{};
    UGARIT_CHECK(ugarit_crypto_random_bytes(db_uuid.bytes, 16) == UGARIT_OK);
    UGARIT_CHECK(WalEngine::init_fresh(&fs, &ks, data_dir, db_uuid).ok());

    WalConfig cfg{};
    WalEngine wal;
    UGARIT_CHECK(wal.open(&fs, &ks, data_dir, cfg).ok());

    for (int i = 0; i < 6; ++i) {
        std::uint64_t lsn = 0;
        UGARIT_CHECK(wal.append_batch(
            {{WalRecordType::PUT, static_cast<std::uint64_t>(i + 1), 0U,
              make_payload(static_cast<std::uint8_t>(0x10 + i), 32)}},
            &lsn).ok());
    }

    // Record checkpoint WHILE WalEngine is open, then seal & append more.
    CheckpointMeta ck{};
    UGARIT_CHECK(CheckpointStore::create_checkpoint(
        fs, data_dir, 4ULL, make_payload(0xAA, 64), &ck, &wal).ok());
    UGARIT_CHECK(wal.seal_active_segment().ok());

    std::uint64_t lsn7 = 0;
    UGARIT_CHECK(wal.append_batch(
        {{WalRecordType::PUT, 7ULL, 0U, make_payload(0x77, 32)}}, &lsn7).ok());

    CheckpointLeaseManager leases;
    OrphanSweepResult sweep{};
    UGARIT_CHECK(CheckpointStore::sweep_orphans(fs, data_dir, leases, 2000ULL, &sweep).ok());

    // checkpoint_lsn MUST NOT revert to 0 and checkpoint-1-4.dat MUST NOT be deleted.
    Manifest disk_m{};
    UGARIT_CHECK(ManifestStore::load(&fs, data_dir, &disk_m).ok());
    UGARIT_CHECK(disk_m.checkpoint_lsn == 4ULL);
    UGARIT_CHECK(!disk_m.checkpoint_sha256.empty());
    bool exists = false;
    UGARIT_CHECK(fs.exists(data_dir + "/checkpoint-1-4.dat", &exists).ok() && exists);

    // Calling create_checkpoint WITHOUT &wal while WalEngine holds .ugarit.lock MUST refuse cleanly.
    CheckpointMeta blocked_ck{};
    Status busy = CheckpointStore::create_checkpoint(
        fs, data_dir, 7ULL, make_payload(0xBB, 32), &blocked_ck);
    UGARIT_CHECK(!busy.ok() && busy.code == UGARIT_ERR_WRITE_BUSY &&
                 busy.detail == StatusDetail::DATA_DIR_LOCKED);

    UGARIT_CHECK(wal.clean_shutdown().ok());
}

void test_tampered_backup_rejected_no_mac_laundering() {
    std::cout << "[C5-r2] test_tampered_backup_rejected_no_mac_laundering\n";
    FaultFileSystem fs;
    const std::string src_dir = "/tamper_src";
    const std::string bkp_dir = "/tamper_bkp";
    const std::string dst_dir = "/tamper_dst";
    UGARIT_CHECK(fs.create_directories(src_dir).ok());

    LocalKeyStore ks(&fs, src_dir, KeyStoreProtection::FILE_0600);
    ugarit_uuid_t db_uuid{};
    UGARIT_CHECK(ugarit_crypto_random_bytes(db_uuid.bytes, 16) == UGARIT_OK);
    UGARIT_CHECK(WalEngine::init_fresh(&fs, &ks, src_dir, db_uuid).ok());

    WalConfig cfg{};
    WalEngine wal;
    UGARIT_CHECK(wal.open(&fs, &ks, src_dir, cfg).ok());
    const std::string secret_msg = "SALARY alice=00100";
    std::vector<std::uint8_t> body(secret_msg.begin(), secret_msg.end());
    std::uint64_t lsn = 0;
    UGARIT_CHECK(wal.append_batch({{WalRecordType::PUT, 1ULL, 0U, body}}, &lsn).ok());

    PassphraseKeyProvider kek("TamperTestPassphrase-123!", UGARIT_PBKDF2_MIN_ITERATIONS);
    BackupManifest bm{};
    UGARIT_CHECK(BackupStore::create_backup(
        fs, &wal, src_dir, bkp_dir, ks, &kek, "kek-t", BackupOptions{1000ULL}, &bm).ok());
    UGARIT_CHECK(wal.clean_shutdown().ok());
    UGARIT_CHECK(bm.segments.size() == 1U);

    // Tamper with wal-1-1.log payload ("00100" -> "09100").
    const std::string seg_path = bkp_dir + "/" + bm.segments[0].filename;
    std::vector<std::uint8_t> seg_bytes;
    {
        std::unique_ptr<FileHandle> fh;
        UGARIT_CHECK(fs.open(seg_path, OpenOptions{.read = true}, &fh).ok());
        std::uint64_t sz = 0;
        UGARIT_CHECK(fh->file_size(&sz).ok());
        seg_bytes.resize(static_cast<std::size_t>(sz));
        std::size_t got = 0;
        UGARIT_CHECK(fh->pread(0, seg_bytes.data(), seg_bytes.size(), &got).ok());
        UGARIT_CHECK(fh->close().ok());
    }
    bool patched = false;
    for (std::size_t i = 0; i + 5 <= seg_bytes.size(); ++i) {
        if (std::memcmp(seg_bytes.data() + i, "00100", 5) == 0) {
            seg_bytes[i + 1] = '9';
            patched = true;
            break;
        }
    }
    UGARIT_CHECK(patched);
    {
        std::unique_ptr<FileHandle> fh;
        UGARIT_CHECK(fs.open(seg_path, OpenOptions{.read = true, .write = true, .truncate = true}, &fh).ok());
        UGARIT_CHECK(fh->pwrite(0, seg_bytes.data(), seg_bytes.size()).ok());
        UGARIT_CHECK(fh->fsync().ok());
        UGARIT_CHECK(fh->close().ok());
    }

    // Recompute segment SHA-256 and manifest_crc32c inside backup_manifest.json (attacker lacks WAL MAC key).
    std::array<std::uint8_t, 32> new_sha{};
    UGARIT_CHECK(ugarit_crypto_sha256(seg_bytes.data(), seg_bytes.size(), new_sha.data()) == UGARIT_OK);
    static constexpr char kHex[] = "0123456789abcdef";
    std::string new_sha_hex;
    for (std::uint8_t b : new_sha) {
        new_sha_hex.push_back(kHex[(b >> 4U) & 0xFU]);
        new_sha_hex.push_back(kHex[b & 0xFU]);
    }
    std::string mjson;
    {
        std::unique_ptr<FileHandle> fh;
        UGARIT_CHECK(fs.open(bkp_dir + "/backup_manifest.json", OpenOptions{.read = true}, &fh).ok());
        std::uint64_t sz = 0;
        UGARIT_CHECK(fh->file_size(&sz).ok());
        mjson.resize(static_cast<std::size_t>(sz));
        std::size_t got = 0;
        UGARIT_CHECK(fh->pread(0, mjson.data(), mjson.size(), &got).ok());
        UGARIT_CHECK(fh->close().ok());
    }
    const auto old_sha_pos = mjson.find(bm.segments[0].sha256_hex);
    UGARIT_CHECK(old_sha_pos != std::string::npos);
    mjson.replace(old_sha_pos, bm.segments[0].sha256_hex.size(), new_sha_hex);
    const auto crc_key_pos = mjson.find(",\n  \"manifest_hmac_hex\"");
    UGARIT_CHECK(crc_key_pos != std::string::npos);
    const std::uint32_t new_crc = ugarit_crc32c(
        0U, reinterpret_cast<const std::uint8_t *>(mjson.data()), crc_key_pos);
    const auto crc_val_pos = mjson.find("\"manifest_crc32c\": ");
    UGARIT_CHECK(crc_val_pos != std::string::npos);
    mjson = mjson.substr(0, crc_val_pos) + "\"manifest_crc32c\": " + std::to_string(new_crc) + "\n}\n";
    {
        std::unique_ptr<FileHandle> fh;
        UGARIT_CHECK(fs.open(bkp_dir + "/backup_manifest.json", OpenOptions{.read = true, .write = true, .truncate = true}, &fh).ok());
        UGARIT_CHECK(fh->pwrite(0, mjson.data(), mjson.size()).ok());
        UGARIT_CHECK(fh->fsync().ok());
        UGARIT_CHECK(fh->close().ok());
    }

    RestoreOptions ropts{};
    ropts.keystore_protection = KeyStoreProtection::FILE_0600;
    RestoreResult rres{};
    Status rst = BackupStore::restore(fs, bkp_dir, dst_dir, &kek, ropts, &rres);
    UGARIT_CHECK(!rst.ok() && rst.code == UGARIT_ERR_CORRUPTION);
}

void test_restore_crash_sweep_atomic_replace() {
    std::cout << "[C5-r2] test_restore_crash_sweep_atomic_replace\n";
    PassphraseKeyProvider kek("CrashSweepPassphrase-456!", UGARIT_PBKDF2_MIN_ITERATIONS);

    auto setup_pair = [&](FaultFileSystem &fs, const std::string &src_dir,
                          const std::string &bkp_dir, const std::string &tgt_dir) {
        UGARIT_CHECK(fs.create_directories(src_dir).ok());
        UGARIT_CHECK(fs.create_directories(tgt_dir).ok());

        ugarit_uuid_t db_uuid{};
        UGARIT_CHECK(ugarit_crypto_random_bytes(db_uuid.bytes, 16) == UGARIT_OK);

        LocalKeyStore src_ks(&fs, src_dir, KeyStoreProtection::FILE_0600);
        UGARIT_CHECK(WalEngine::init_fresh(&fs, &src_ks, src_dir, db_uuid).ok());
        WalConfig cfg{};
        WalEngine src_wal;
        UGARIT_CHECK(src_wal.open(&fs, &src_ks, src_dir, cfg).ok());
        for (int i = 0; i < 3; ++i) {
            std::uint64_t lsn = 0;
            UGARIT_CHECK(src_wal.append_batch(
                {{WalRecordType::PUT, static_cast<std::uint64_t>(i + 1), 0U,
                  make_payload(static_cast<std::uint8_t>(0x20 + i), 32)}},
                &lsn).ok());
        }
        BackupManifest bm{};
        UGARIT_CHECK(BackupStore::create_backup(
            fs, &src_wal, src_dir, bkp_dir, src_ks, &kek, "kek-cs", BackupOptions{1000ULL}, &bm).ok());
        UGARIT_CHECK(src_wal.clean_shutdown().ok());

        LocalKeyStore tgt_ks(&fs, tgt_dir, KeyStoreProtection::FILE_0600);
        UGARIT_CHECK(WalEngine::init_fresh(&fs, &tgt_ks, tgt_dir, db_uuid).ok());
        WalEngine tgt_wal;
        UGARIT_CHECK(tgt_wal.open(&fs, &tgt_ks, tgt_dir, cfg).ok());
        for (int i = 0; i < 2; ++i) {
            std::uint64_t lsn = 0;
            UGARIT_CHECK(tgt_wal.append_batch(
                {{WalRecordType::PUT, static_cast<std::uint64_t>(100 + i), 0U,
                  make_payload(static_cast<std::uint8_t>(0x80 + i), 32)}},
                &lsn).ok());
        }
        UGARIT_CHECK(tgt_wal.clean_shutdown().ok());
    };

    for (bool discard_prev : {false, true}) {
        // Baseline run to measure exact atomic_replace count during restore.
        std::uint64_t replace_count = 0;
        {
            FaultFileSystem fs;
            setup_pair(fs, "/cs_src", "/cs_bkp", "/cs_tgt");
            const std::uint64_t before = fs.metrics().atomic_replace_count;
            RestoreOptions ropts{};
            ropts.now_epoch_s = 5000ULL;
            ropts.discard_previous = discard_prev;
            ropts.keystore_protection = KeyStoreProtection::FILE_0600;
            RestoreResult rres{};
            UGARIT_CHECK(BackupStore::restore(fs, "/cs_bkp", "/cs_tgt", &kek, ropts, &rres).ok());
            replace_count = fs.metrics().atomic_replace_count - before;
            UGARIT_CHECK(replace_count > 0ULL);
        }

        // Sweep every atomic_replace index k = 1 .. replace_count.
        for (std::uint64_t k = 1; k <= replace_count; ++k) {
            FaultFileSystem fs;
            setup_pair(fs, "/cs_src", "/cs_bkp", "/cs_tgt");
            fs.inject_fault(FaultOp::ATOMIC_REPLACE, k, UGARIT_ERR_IO, true);

            RestoreOptions ropts{};
            ropts.now_epoch_s = 5000ULL;
            ropts.discard_previous = discard_prev;
            ropts.keystore_protection = KeyStoreProtection::FILE_0600;
            RestoreResult rres{};
            Status st = BackupStore::restore(fs, "/cs_bkp", "/cs_tgt", &kek, ropts, &rres);
            UGARIT_CHECK(!st.ok());

            fs.clear_faults();
            fs.simulate_crash(CrashSectorSelection{});

            // Recovery MUST succeed with either the complete prior DB (2 records)
            // or the complete restored DB (3 records) — never data loss of both!
            LocalKeyStore rec_ks(&fs, "/cs_tgt", KeyStoreProtection::FILE_0600);
            UGARIT_CHECK(rec_ks.load().ok());
            WalConfig cfg{};
            WalRecoveryResult wrec{};
            Status rst = WalEngine::recover(&fs, &rec_ks, "/cs_tgt", cfg, &wrec);
            if (!rst.ok()) {
                std::cerr << "Crash sweep failed at discard_prev=" << discard_prev
                          << " k=" << k << "/" << replace_count
                          << " status=" << rst.format() << "\n";
            }
            UGARIT_CHECK(rst.ok());
            UGARIT_CHECK(wrec.records.size() == 2U || wrec.records.size() == 3U);
        }
    }
}

void test_fresh_restore_interrupted_after_manifest_recovers_with_unloaded_ks() {
    std::cout << "[C5] test_fresh_restore_interrupted_after_manifest_recovers_with_unloaded_ks\n";
    PassphraseKeyProvider kek("Restore-Fresh-Interrupted!", UGARIT_PBKDF2_MIN_ITERATIONS);

    auto setup_fresh_src_and_bkp = [&](FaultFileSystem &fs, const std::string &src, const std::string &bkp) {
        UGARIT_CHECK(fs.create_directories(src).ok());
        LocalKeyStore ks(&fs, src, KeyStoreProtection::FILE_0600);
        ugarit_uuid_t uuid{};
        UGARIT_CHECK(ugarit_crypto_random_bytes(uuid.bytes, 16) == UGARIT_OK);
        UGARIT_CHECK(WalEngine::init_fresh(&fs, &ks, src, uuid).ok());
        WalEngine wal;
        UGARIT_CHECK(wal.open(&fs, &ks, src).ok());
        for (int i = 0; i < 3; ++i) {
            std::uint64_t lsn = 0;
            UGARIT_CHECK(wal.append_batch(
                {{WalRecordType::PUT, static_cast<std::uint64_t>(i + 1), 0U, make_payload(static_cast<std::uint8_t>(0x80 + i), 24)}},
                &lsn).ok());
        }
        UGARIT_CHECK(BackupStore::create_backup(fs, &wal, src, bkp, ks, &kek, "kek-fresh", BackupOptions{6000ULL}, nullptr).ok());
        UGARIT_CHECK(wal.clean_shutdown().ok());
    };

    std::uint64_t replace_count = 0;
    {
        FaultFileSystem fs;
        setup_fresh_src_and_bkp(fs, "/fr_src", "/fr_bkp");
        const std::uint64_t before = fs.metrics().atomic_replace_count;
        RestoreOptions ropts{};
        ropts.now_epoch_s = 6010ULL;
        ropts.keystore_protection = KeyStoreProtection::FILE_0600;
        RestoreResult rres{};
        UGARIT_CHECK(BackupStore::restore(fs, "/fr_bkp", "/fr_tgt", &kek, ropts, &rres).ok());
        replace_count = fs.metrics().atomic_replace_count - before;
        UGARIT_CHECK(replace_count > 1ULL);
    }

    int post_manifest_cases = 0;
    for (std::uint64_t k = 1; k <= replace_count; ++k) {
        FaultFileSystem fs;
        setup_fresh_src_and_bkp(fs, "/fr_src", "/fr_bkp");
        fs.inject_fault(FaultOp::ATOMIC_REPLACE, k, UGARIT_ERR_IO, true);

        RestoreOptions ropts{};
        ropts.now_epoch_s = 6010ULL;
        ropts.keystore_protection = KeyStoreProtection::FILE_0600;
        RestoreResult rres{};
        Status st = BackupStore::restore(fs, "/fr_bkp", "/fr_tgt", &kek, ropts, &rres);
        UGARIT_CHECK(!st.ok());

        fs.clear_faults();
        fs.simulate_power_loss();

        bool has_manifest = false;
        bool has_ks = false;
        (void)fs.exists("/fr_tgt/manifest.json", &has_manifest);
        (void)fs.exists("/fr_tgt/keystore.dat", &has_ks);
        if (has_manifest) {
            if (!has_ks) {
                ++post_manifest_cases;
            }
            // Open with an UNLOADED LocalKeyStore (exact Database::open pattern).
            LocalKeyStore unloaded_ks(&fs, "/fr_tgt", KeyStoreProtection::FILE_0600);
            WalEngine wal;
            WalRecoveryResult wrec{};
            Status ost = wal.open(&fs, &unloaded_ks, "/fr_tgt", WalConfig{}, &wrec);
            UGARIT_CHECK(ost.ok());
            UGARIT_CHECK(wrec.records.size() == 3U);
            UGARIT_CHECK(wal.clean_shutdown().ok());
        }
    }
    UGARIT_CHECK(post_manifest_cases >= 1);
}

void flip_byte(FaultFileSystem &fs, const std::string &path, std::uint64_t at) {
    std::unique_ptr<FileHandle> fh;
    UGARIT_CHECK(fs.open(path, OpenOptions{.read = true, .write = true}, &fh).ok());
    std::uint8_t byte = 0;
    std::size_t got = 0;
    UGARIT_CHECK(fh->pread(at, &byte, 1U, &got).ok() && got == 1U);
    byte ^= 1U;
    UGARIT_CHECK(fh->pwrite(at, &byte, 1U).ok() && fh->close().ok());
}

void test_log_archive_and_point_in_time() {
    std::cout << "[C5] test_log_archive_and_point_in_time\n";
    for (const bool with_checkpoint : {false, true}) {
        FaultFileSystem fs;
        const std::string src = "/pit_src", bkp = "/pit_bkp", arc = "/pit_arc";
        UGARIT_CHECK(fs.create_directories(src).ok());
        LocalKeyStore ks(&fs, src, KeyStoreProtection::FILE_0600);
        ugarit_uuid_t db_uuid{};
        UGARIT_CHECK(ugarit_crypto_random_bytes(db_uuid.bytes, 16) == UGARIT_OK);
        UGARIT_CHECK(WalEngine::init_fresh(&fs, &ks, src, db_uuid).ok());
        WalEngine wal;
        UGARIT_CHECK(wal.open(&fs, &ks, src).ok());
        PassphraseKeyProvider kek("CorrectHorseBatteryStaple-KEK1!", UGARIT_PBKDF2_MIN_ITERATIONS);
        PassphraseKeyProvider kek2("RotatedStrongPassphrase-KEK2!!", UGARIT_PBKDF2_MIN_ITERATIONS);

        // Transaction n has the records 3n-2 to 3n and is committed at second 1000 + n.
        const auto commit = [&](std::uint64_t n) {
            std::vector<std::uint8_t> time(8U);
            for (std::size_t i = 0; i < 8U; ++i) time[i] = static_cast<std::uint8_t>(((1000U + n) * 1000000U) >> (8U * i));
            UGARIT_CHECK(wal.append_batch({{WalRecordType::BEGIN, n, 0U, {}},
                                           {WalRecordType::PUT, n, 0U, make_payload(static_cast<std::uint8_t>(n), 32)},
                                           {WalRecordType::COMMIT, n, 0U, time}}).ok());
        };
        const auto archive = [&] {
            UGARIT_CHECK(wal.seal_active_segment().ok());
            const auto m = wal.manifest();
            for (const auto &segment : m.sealed_segments) {
                const Status st = BackupStore::archive_segment(fs, src, arc, ks, &kek, "kek-v1", m, segment);
                if (!st.ok()) std::cerr << st.message << '\n';
                UGARIT_CHECK(st.ok());
            }
        };

        commit(1);
        commit(2);
        if (with_checkpoint) {
            UGARIT_CHECK(CheckpointStore::create_checkpoint(fs, src, 6ULL, make_payload(0xCC, 96), nullptr, &wal).ok());
        }
        BackupManifest bm{};
        UGARIT_CHECK(BackupStore::create_backup(fs, &wal, src, bkp, ks, &kek, "kek-v1", {1002ULL}, &bm).ok());
        UGARIT_CHECK(bm.last_durable_lsn == 6ULL && bm.segments.size() == (with_checkpoint ? 0U : 1U));
        UGARIT_CHECK(BackupStore::verify(fs, bkp, &kek, nullptr).ok());
        const auto sealed = wal.manifest().sealed_segments.size();
        UGARIT_CHECK(wal.seal_active_segment().ok() && wal.manifest().sealed_segments.size() == sealed); // Nothing new

        commit(3);
        commit(4);
        archive();
        std::uint32_t kid = 0;
        UGARIT_CHECK(wal.rotate_active_key(&kid).ok()); // The backup does not have this key.
        commit(5);
        archive();
        commit(6);
        archive();
        UGARIT_CHECK(wal.clean_shutdown().ok());
        const std::string folder = BackupStore::archive_folder(arc, db_uuid);
        UGARIT_CHECK(BackupStore::rewrap_archive(fs, folder, &kek, &kek2, "kek-v2").ok());
        UGARIT_CHECK(BackupStore::rewrap_kek(fs, bkp, &kek, &kek2, "kek-v2").ok());

        int targets = 0;
        const auto restore = [&](RestoreOptions opts, std::uint64_t last_tx) {
            const std::string dst = "/pit_dst" + std::to_string(targets++);
            opts.now_epoch_s = 20000ULL;
            opts.keystore_protection = KeyStoreProtection::FILE_0600;
            RestoreResult res{};
            const Status st = BackupStore::restore(fs, bkp, dst, &kek2, opts, &res);
            if (last_tx == 0U) {
                bool touched = true;
                UGARIT_CHECK(!st.ok() && fs.exists(dst + "/manifest.json", &touched).ok() && !touched);
                return st.code;
            }
            if (!st.ok()) std::cerr << st.message << '\n';
            UGARIT_CHECK(st.ok() && res.last_lsn == 3U * last_tx);
            UGARIT_CHECK(res.last_commit_us == (with_checkpoint && last_tx == 2U ? 0U : (1000U + last_tx) * 1000000U));
            LocalKeyStore dst_ks(&fs, dst, KeyStoreProtection::FILE_0600);
            WalEngine restored;
            WalRecoveryResult rec{};
            UGARIT_CHECK(restored.open(&fs, &dst_ks, dst, {}, &rec).ok());
            UGARIT_CHECK(rec.last_replayed_lsn == 3U * last_tx);
            UGARIT_CHECK(rec.records.size() == 3U * last_tx - (with_checkpoint ? 6U : 0U));
            std::uint64_t lsn = 0;
            UGARIT_CHECK(restored.append_batch({{WalRecordType::PUT, 99ULL, 0U, make_payload(0x77, 20)}}, &lsn).ok());
            UGARIT_CHECK(lsn == 3U * last_tx + 1U && restored.clean_shutdown().ok());
            UGARIT_CHECK(restored.open(&fs, &dst_ks, dst, {}, &rec).ok() && restored.clean_shutdown().ok());
            return st.code;
        };
        const auto at_time = [&](std::uint64_t us) {
            RestoreOptions opts{};
            opts.archive_dir = arc;
            opts.target_time_us = us;
            return opts;
        };
        const auto at_lsn = [&](std::uint64_t lsn) {
            RestoreOptions opts{};
            opts.archive_dir = arc;
            opts.target_lsn = lsn;
            return opts;
        };
        RestoreOptions all{};
        (void)restore(all, 2); // Only the backup
        all.archive_dir = arc;
        (void)restore(all, 6);
        (void)restore(at_time(1003000000ULL), 3); // The moment itself counts.
        (void)restore(at_time(1003999999ULL), 3);
        (void)restore(at_time(1004500000ULL), 4);
        (void)restore(at_time(1005000000ULL), 5);
        (void)restore(at_time(5000000000ULL), 6);
        (void)restore(at_lsn(6), 2);
        (void)restore(at_lsn(11), 3); // Transaction 4 ends at 12.
        (void)restore(at_lsn(12), 4);
        UGARIT_CHECK(restore(at_time(1002000000ULL), 0) == UGARIT_ERR_INVALID_ARG);
        if (with_checkpoint) UGARIT_CHECK(restore(at_lsn(5), 0) == UGARIT_ERR_INVALID_ARG);

        // Damage after the target does not matter, damage before it does.
        std::vector<std::string> names, logs;
        UGARIT_CHECK(fs.list_dir(folder, &names).ok());
        for (const auto &name : names) {
            if (name.ends_with(".log")) logs.push_back(folder + "/" + name);
        }
        const auto last = logs.back(), middle = logs[logs.size() - 2U];
        flip_byte(fs, last, 200U);
        (void)restore(at_time(1004500000ULL), 4);
        UGARIT_CHECK(restore(all, 0) == UGARIT_ERR_CORRUPTION);
        flip_byte(fs, last, 200U);
        (void)restore(all, 6);
        UGARIT_CHECK(fs.remove_file(middle).ok());
        UGARIT_CHECK(restore(all, 0) == UGARIT_ERR_CORRUPTION);
        (void)restore(at_time(1003500000ULL), 3);

        // Verify finds a changed file of the backup.
        flip_byte(fs, bkp + "/" + (with_checkpoint ? bm.checkpoint_file : bm.segments[0].filename), 80U);
        UGARIT_CHECK(BackupStore::verify(fs, bkp, &kek2, nullptr).code == UGARIT_ERR_CORRUPTION);
    }
}

void test_forget_sealed_segments() {
    std::cout << "[C5] test_forget_sealed_segments\n";
    FaultFileSystem fs;
    const std::string dir = "/forget";
    UGARIT_CHECK(fs.create_directories(dir).ok());
    LocalKeyStore ks(&fs, dir, KeyStoreProtection::FILE_0600);
    ugarit_uuid_t db_uuid{};
    UGARIT_CHECK(ugarit_crypto_random_bytes(db_uuid.bytes, 16) == UGARIT_OK);
    UGARIT_CHECK(WalEngine::init_fresh(&fs, &ks, dir, db_uuid).ok());
    WalEngine wal;
    UGARIT_CHECK(wal.open(&fs, &ks, dir).ok());
    for (std::uint64_t i = 1; i <= 4U; ++i) {
        UGARIT_CHECK(wal.append_batch({{WalRecordType::PUT, i, 0U, make_payload(0x11)}}).ok());
        UGARIT_CHECK(wal.seal_active_segment().ok());
    }
    UGARIT_CHECK(CheckpointStore::create_checkpoint(fs, dir, 3ULL, make_payload(0xCC, 96), nullptr, &wal).ok());
    const auto before = wal.manifest().sealed_segments;
    UGARIT_CHECK(before.size() == 4U);
    for (std::size_t i = 0; i < 2U; ++i) {
        UGARIT_CHECK(fs.remove_file(dir + "/" + WalEngine::format_segment_filename(1U, before[i].seg_num)).ok());
    }
    UGARIT_CHECK(wal.forget_sealed_segments(before[1].seg_num).ok());
    UGARIT_CHECK(wal.manifest().sealed_segments.size() == 2U);
    // A segment that the checkpoint does not cover stays.
    UGARIT_CHECK(wal.forget_sealed_segments(before[3].seg_num).ok());
    UGARIT_CHECK(wal.manifest().sealed_segments.size() == 1U);
    UGARIT_CHECK(wal.clean_shutdown().ok());
    WalRecoveryResult rec{};
    UGARIT_CHECK(wal.open(&fs, &ks, dir, {}, &rec).ok() && rec.last_replayed_lsn == 4U && rec.records.size() == 1U);
    UGARIT_CHECK(wal.clean_shutdown().ok());
}

} // namespace

int main() {
    test_checkpoints_leases_and_sweep();
    test_backup_restore_after_prune_and_rewrap();
    test_quarantine_grace_cap_and_discard_previous();
    test_recover_without_mac_key();
    test_recover_before_damage();
    test_checkpoint_and_wal_overlap_no_overwrite();
    test_tampered_backup_rejected_no_mac_laundering();
    test_restore_crash_sweep_atomic_replace();
    test_fresh_restore_interrupted_after_manifest_recovers_with_unloaded_ks();
    test_log_archive_and_point_in_time();
    test_forget_sealed_segments();
    std::cout << "[C5] ALL TESTS PASSED\n";
    return 0;
}

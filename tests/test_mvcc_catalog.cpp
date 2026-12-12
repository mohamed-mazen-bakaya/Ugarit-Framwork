#include "ugarit/framework/catalog.hpp"
#include "ugarit/framework/checkpoint.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/wal.hpp"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <iostream>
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

std::vector<std::uint8_t> to_bytes(const std::string &s) {
    return std::vector<std::uint8_t>(s.begin(), s.end());
}

std::string from_bytes(const std::vector<std::uint8_t> &v) {
    return std::string(v.begin(), v.end());
}

void test_snapshot_isolation_and_no_phantoms() {
    std::cout << "[C6] test_snapshot_isolation_and_no_phantoms\n";
    MvccStore store;

    {
        MvccTransaction t0;
        UGARIT_CHECK(store.begin(&t0).ok());
        UGARIT_CHECK(store.put(t0, "acct/a", to_bytes("100")).ok());
        UGARIT_CHECK(store.put(t0, "acct/c", to_bytes("300")).ok());
        UGARIT_CHECK(store.commit(t0).ok());
    }

    MvccTransaction reader;
    UGARIT_CHECK(store.begin(&reader).ok());
    std::vector<MvccRow> initial_scan;
    UGARIT_CHECK(store.scan_prefix(reader, "acct/", &initial_scan).ok());
    UGARIT_CHECK(initial_scan.size() == 2U);

    // Concurrent writer updates acct/a and inserts phantom acct/b, then commits.
    {
        MvccTransaction writer;
        UGARIT_CHECK(store.begin(&writer).ok());
        UGARIT_CHECK(store.put(writer, "acct/a", to_bytes("999")).ok());
        UGARIT_CHECK(store.put(writer, "acct/b", to_bytes("200")).ok());
        UGARIT_CHECK(store.commit(writer).ok());
    }

    // Reader MUST still see original value and NO phantom acct/b.
    bool found = false;
    std::vector<std::uint8_t> val;
    UGARIT_CHECK(store.get(reader, "acct/a", &found, &val).ok());
    UGARIT_CHECK(found && from_bytes(val) == "100");
    UGARIT_CHECK(store.get(reader, "acct/b", &found, &val).ok());
    UGARIT_CHECK(!found);

    std::vector<MvccRow> second_scan;
    UGARIT_CHECK(store.scan_prefix(reader, "acct/", &second_scan).ok());
    UGARIT_CHECK(second_scan.size() == 2U);
    UGARIT_CHECK(second_scan[0].key == "acct/a" && from_bytes(second_scan[0].value) == "100");
    UGARIT_CHECK(second_scan[1].key == "acct/c" && from_bytes(second_scan[1].value) == "300");

    // Reader's own uncommitted write IS visible to itself.
    UGARIT_CHECK(store.put(reader, "acct/d", to_bytes("400")).ok());
    std::vector<MvccRow> own_scan;
    UGARIT_CHECK(store.scan(reader, "acct/", "acct/z", &own_scan).ok());
    UGARIT_CHECK(own_scan.size() == 3U);
    store.abort(reader);
}

void test_paged_scan_reuses_result_buffer() {
    MvccStore store;
    MvccTransaction tx;
    const std::string prefix = "scan/reusable_cursor_with_a_long_key/";
    const auto first_key = prefix + "a";
    const auto second_key = prefix + "b";
    UGARIT_CHECK(store.begin(&tx).ok());
    UGARIT_CHECK(store.put(tx, first_key, to_bytes("first")).ok());
    UGARIT_CHECK(store.put(tx, second_key, to_bytes("second")).ok());
    UGARIT_CHECK(store.commit(tx).ok());

    UGARIT_CHECK(store.begin(&tx).ok());
    std::vector<MvccRow> rows;
    UGARIT_CHECK(store.scan_prefix_page(tx, prefix, {}, 1, &rows).ok());
    UGARIT_CHECK(rows.size() == 1 && rows.front().key == first_key);
    UGARIT_CHECK(store.scan_prefix_page(tx, prefix, rows.back().key, 1, &rows).ok());
    UGARIT_CHECK(rows.size() == 1 && rows.front().key == second_key);
    UGARIT_CHECK(store.scan_prefix_page(tx, prefix, rows.back().key, 1, &rows).ok());
    UGARIT_CHECK(rows.empty());
    UGARIT_CHECK(store.commit(tx).ok());
}

void test_first_updater_wins_and_write_skew() {
    std::cout << "[C6] test_first_updater_wins_and_write_skew\n";
    MvccStore store;

    {
        MvccTransaction t0;
        UGARIT_CHECK(store.begin(&t0).ok());
        UGARIT_CHECK(store.put(t0, "k1", to_bytes("v0")).ok());
        UGARIT_CHECK(store.put(t0, "k2", to_bytes("v0")).ok());
        UGARIT_CHECK(store.commit(t0).ok());
    }

    // Active lock conflict -> UGARIT_ERR_WRITE_BUSY (7).
    MvccTransaction t1;
    MvccTransaction t2;
    UGARIT_CHECK(store.begin(&t1).ok());
    UGARIT_CHECK(store.begin(&t2).ok());
    UGARIT_CHECK(store.put(t1, "k1", to_bytes("v1")).ok());
    Status busy = store.put(t2, "k1", to_bytes("v2"));
    UGARIT_CHECK(!busy.ok() && busy.code == UGARIT_ERR_WRITE_BUSY);

    // After t1 commits, t2 targeting k1 hits UGARIT_ERR_STALE_SNAPSHOT (8).
    UGARIT_CHECK(store.commit(t1).ok());
    Status stale = store.put(t2, "k1", to_bytes("v2"));
    UGARIT_CHECK(!stale.ok() && stale.code == UGARIT_ERR_STALE_SNAPSHOT);
    store.abort(t2);

    // RAII destructor auto-abort releases write lock cleanly.
    {
        MvccTransaction t_raii;
        UGARIT_CHECK(store.begin(&t_raii).ok());
        UGARIT_CHECK(store.put(t_raii, "k1", to_bytes("temp")).ok());
    }
    MvccTransaction t_after;
    UGARIT_CHECK(store.begin(&t_after).ok());
    UGARIT_CHECK(store.put(t_after, "k1", to_bytes("v3")).ok());
    UGARIT_CHECK(store.commit(t_after).ok());

    // Disjoint write skew is accepted in Release 1.0.
    MvccTransaction s1;
    MvccTransaction s2;
    UGARIT_CHECK(store.begin(&s1).ok());
    UGARIT_CHECK(store.begin(&s2).ok());
    bool f = false;
    std::vector<std::uint8_t> v;
    UGARIT_CHECK(store.get(s1, "k1", &f, &v).ok());
    UGARIT_CHECK(store.get(s2, "k2", &f, &v).ok());
    UGARIT_CHECK(store.put(s1, "k2", to_bytes("skew1")).ok());
    UGARIT_CHECK(store.put(s2, "k1", to_bytes("skew2")).ok());
    UGARIT_CHECK(store.commit(s1).ok());
    UGARIT_CHECK(store.commit(s2).ok());
}

void test_shared_schema_guards() {
    std::cout << "[C6] test_shared_schema_guards\n";
    MvccStore store;
    MvccTransaction a;
    MvccTransaction b;
    MvccTransaction ddl;
    MvccTransaction late_writer;
    UGARIT_CHECK(store.begin(&a).ok());
    UGARIT_CHECK(store.guard_key(a, "missing").code == UGARIT_ERR_NOT_FOUND);
    UGARIT_CHECK(store.put(a, "schema", to_bytes("v1")).ok());
    UGARIT_CHECK(store.guard_key(a, "schema").ok());
    UGARIT_CHECK(store.commit(a).ok());

    UGARIT_CHECK(store.begin(&ddl).ok());
    UGARIT_CHECK(store.begin(&late_writer).ok());
    UGARIT_CHECK(store.begin(&a).ok());
    UGARIT_CHECK(store.begin(&b).ok());
    UGARIT_CHECK(store.guard_key(a, "schema").ok());
    UGARIT_CHECK(store.guard_key(a, "schema").ok());
    UGARIT_CHECK(store.guard_key(b, "schema").ok());
    UGARIT_CHECK(store.put(a, "row/1", to_bytes("first")).ok());
    UGARIT_CHECK(store.put(b, "row/2", to_bytes("second")).ok());
    UGARIT_CHECK(store.del(ddl, "schema").code == UGARIT_ERR_WRITE_BUSY);
    UGARIT_CHECK(store.commit(a).ok());
    UGARIT_CHECK(store.commit(b).ok());
    UGARIT_CHECK(store.del(ddl, "schema").code == UGARIT_ERR_STALE_SNAPSHOT);
    store.abort(ddl);
    UGARIT_CHECK(store.guard_key(late_writer, "schema").ok());
    UGARIT_CHECK(store.commit(late_writer).ok());

    UGARIT_CHECK(store.begin(&a).ok());
    UGARIT_CHECK(store.begin(&ddl).ok());
    UGARIT_CHECK(store.guard_key(a, "schema").ok());
    {
        MvccTransaction moved(std::move(a));
        UGARIT_CHECK(store.del(ddl, "schema").code == UGARIT_ERR_WRITE_BUSY);
    }
    // An abandoned guard without a committed write leaves no conflict.
    UGARIT_CHECK(store.put(ddl, "schema", to_bytes("v2")).ok());
    UGARIT_CHECK(store.begin(&b).ok());
    UGARIT_CHECK(store.guard_key(b, "schema").code == UGARIT_ERR_WRITE_BUSY);
    UGARIT_CHECK(store.commit(ddl).ok());
    UGARIT_CHECK(store.guard_key(b, "schema").code == UGARIT_ERR_STALE_SNAPSHOT);
    store.abort(b);
}

void test_ologn_pinned_history_pruning() {
    std::cout << "[C6] test_ologn_pinned_history_pruning\n";
    MvccStore store;

    // Populate 10,000 live keys once.
    {
        MvccTransaction init_tx;
        UGARIT_CHECK(store.begin(&init_tx).ok());
        for (int i = 0; i < 10000; ++i) {
            UGARIT_CHECK(store.put(init_tx, "bulk/" + std::to_string(i), to_bytes("init")).ok());
        }
        UGARIT_CHECK(store.commit(init_tx).ok());
    }
    UGARIT_CHECK(store.total_version_count() == 10000U);

    // Pin an old snapshot before overwriting 50 hot keys 5 times each (250 new versions).
    MvccTransaction pin;
    UGARIT_CHECK(store.begin(&pin).ok());

    for (int round = 0; round < 5; ++round) {
        MvccTransaction wt;
        UGARIT_CHECK(store.begin(&wt).ok());
        for (int k = 0; k < 50; ++k) {
            UGARIT_CHECK(store.put(wt, "hot/" + std::to_string(k), to_bytes("r" + std::to_string(round))).ok());
        }
        UGARIT_CHECK(store.commit(wt).ok());
    }
    UGARIT_CHECK(store.total_version_count() == 10250U);

    // While `pin` is active, prune MUST NOT drop obsolete versions needed after pin.snapshot_ts().
    MvccPruneStats pstats1{};
    UGARIT_CHECK(store.prune(100000U, &pstats1).ok());
    UGARIT_CHECK(pstats1.versions_pruned == 0U);
    UGARIT_CHECK(store.total_version_count() == 10250U);

    // Release pin -> prune inspects ONLY the 50 overwritten keys (not the 10,000 bulk keys!).
    store.abort(pin);
    MvccPruneStats pstats2{};
    UGARIT_CHECK(store.prune(100000U, &pstats2).ok());
    UGARIT_CHECK(pstats2.keys_inspected == 50U);
    UGARIT_CHECK(pstats2.versions_pruned == 200U); // 50 hot keys: 5 versions -> 1 latest version
    UGARIT_CHECK(store.total_version_count() == 10050U);

    // Tombstone reclamation test.
    {
        MvccTransaction dt;
        UGARIT_CHECK(store.begin(&dt).ok());
        for (int k = 0; k < 10; ++k) {
            UGARIT_CHECK(store.del(dt, "hot/" + std::to_string(k)).ok());
        }
        UGARIT_CHECK(store.commit(dt).ok());
    }
    MvccPruneStats pstats3{};
    UGARIT_CHECK(store.prune(100000U, &pstats3).ok());
    UGARIT_CHECK(pstats3.tombstones_reclaimed == 10U);
    UGARIT_CHECK(store.total_version_count() == 10040U);
}

void test_wal_and_checkpoint_recovery() {
    std::cout << "[C6] test_wal_and_checkpoint_recovery\n";
    FaultFileSystem fs;
    const std::string data_dir = "/mvcc_db";
    UGARIT_CHECK(fs.create_directories(data_dir).ok());

    LocalKeyStore ks(&fs, data_dir, KeyStoreProtection::FILE_0600);
    ugarit_uuid_t db_uuid{};
    UGARIT_CHECK(ugarit_crypto_random_bytes(db_uuid.bytes, 16) == UGARIT_OK);
    UGARIT_CHECK(WalEngine::init_fresh(&fs, &ks, data_dir, db_uuid).ok());

    WalConfig cfg{};
    WalEngine wal;
    UGARIT_CHECK(wal.open(&fs, &ks, data_dir, cfg).ok());

    MvccStore store(&wal);
    {
        MvccTransaction t1;
        UGARIT_CHECK(store.begin(&t1).ok());
        UGARIT_CHECK(store.put(t1, "user:1", to_bytes("alice")).ok());
        UGARIT_CHECK(store.put(t1, "user:2", to_bytes("bob")).ok());
        UGARIT_CHECK(store.commit(t1).ok());
    }

    // Save MVCC snapshot atomically paired with applied_wal_lsn into CheckpointStore.
    std::uint64_t snap_ts = 0;
    std::uint64_t ck_lsn = 0;
    std::vector<std::uint8_t> snap_bytes;
    UGARIT_CHECK(store.serialize_snapshot(&snap_ts, &snap_bytes, &ck_lsn).ok());
    UGARIT_CHECK(ck_lsn == wal.last_lsn());
    CheckpointMeta ck_meta{};
    UGARIT_CHECK(CheckpointStore::create_checkpoint(fs, data_dir, ck_lsn, snap_bytes, &ck_meta, &wal).ok());

    // Commit more MVCC transactions after checkpoint.
    {
        MvccTransaction t2;
        UGARIT_CHECK(store.begin(&t2).ok());
        UGARIT_CHECK(store.put(t2, "user:3", to_bytes("carol")).ok());
        UGARIT_CHECK(store.del(t2, "user:2").ok());
        UGARIT_CHECK(store.commit(t2).ok());
    }
    // Uncommitted transaction aborted on close -> must NOT replay.
    {
        MvccTransaction t_uncommitted;
        UGARIT_CHECK(store.begin(&t_uncommitted).ok());
        UGARIT_CHECK(store.put(t_uncommitted, "user:4", to_bytes("ghost")).ok());
    }
    UGARIT_CHECK(wal.clean_shutdown().ok());

    // Recover from checkpoint + WAL replay into a fresh MvccStore.
    CheckpointMeta loaded_ck{};
    std::vector<std::uint8_t> loaded_snap;
    UGARIT_CHECK(CheckpointStore::load_checkpoint(fs, data_dir, &loaded_ck, &loaded_snap).ok());

    LocalKeyStore rec_ks(&fs, data_dir, KeyStoreProtection::FILE_0600);
    UGARIT_CHECK(rec_ks.load().ok());
    WalRecoveryResult wrec{};
    UGARIT_CHECK(WalEngine::recover(&fs, &rec_ks, data_dir, cfg, &wrec).ok());

    MvccStore recovered_store;
    UGARIT_CHECK(recovered_store.load_snapshot(loaded_snap).ok());
    UGARIT_CHECK(recovered_store.replay_wal_records(wrec.records).ok());

    MvccTransaction vr;
    UGARIT_CHECK(recovered_store.begin(&vr).ok());
    bool found = false;
    std::vector<std::uint8_t> val;
    UGARIT_CHECK(recovered_store.get(vr, "user:1", &found, &val).ok() && found && from_bytes(val) == "alice");
    UGARIT_CHECK(recovered_store.get(vr, "user:2", &found, &val).ok() && !found);
    UGARIT_CHECK(recovered_store.get(vr, "user:3", &found, &val).ok() && found && from_bytes(val) == "carol");
    UGARIT_CHECK(recovered_store.get(vr, "user:4", &found, &val).ok() && !found);
}

void test_transactional_catalog_ddl() {
    std::cout << "[C6] test_transactional_catalog_ddl\n";
    MvccStore store;
    Catalog cat(store);

    std::vector<ColumnDef> cols = {
        {"id", ColumnType::INT64, false, true},
        {"email", ColumnType::TEXT, false, false},
    };

    MvccTransaction snap_before;
    UGARIT_CHECK(store.begin(&snap_before).ok());

    // Create table + index in t1.
    TableSchema created{};
    {
        MvccTransaction t1;
        UGARIT_CHECK(store.begin(&t1).ok());
        UGARIT_CHECK(cat.create_table(t1, "users", cols, &created).ok());
        UGARIT_CHECK(created.table_id == 1ULL);
        UGARIT_CHECK(cat.create_index(t1, "users", IndexDef{"idx_email", {"email"}, true}, &created).ok());
        UGARIT_CHECK(created.indexes.size() == 1U);
        UGARIT_CHECK(store.commit(t1).ok());
    }

    // Snapshot taken before DDL sees 0 tables (no phantom DDL).
    std::vector<TableSchema> before_tables;
    UGARIT_CHECK(cat.list_tables(snap_before, &before_tables).ok());
    UGARIT_CHECK(before_tables.empty());
    store.abort(snap_before);

    // Concurrent duplicate create_table conflicts via First-Updater-Wins.
    MvccTransaction c1;
    MvccTransaction c2;
    UGARIT_CHECK(store.begin(&c1).ok());
    UGARIT_CHECK(store.begin(&c2).ok());
    UGARIT_CHECK(cat.create_table(c1, "orders", cols).ok());
    Status conflict = cat.create_table(c2, "orders", cols);
    UGARIT_CHECK(!conflict.ok() && conflict.code == UGARIT_ERR_WRITE_BUSY);
    store.abort(c2);
    UGARIT_CHECK(store.commit(c1).ok());

    // Verify list_tables, drop_index, drop_table, and deterministic index key encoding.
    {
        MvccTransaction t2;
        UGARIT_CHECK(store.begin(&t2).ok());
        std::vector<TableSchema> tables;
        UGARIT_CHECK(cat.list_tables(t2, &tables).ok());
        UGARIT_CHECK(tables.size() == 2U);
        UGARIT_CHECK(cat.drop_index(t2, "users", "idx_email").ok());
        UGARIT_CHECK(cat.drop_table(t2, "orders").ok());
        UGARIT_CHECK(store.commit(t2).ok());
    }
    const std::string ik = Catalog::encode_index_key(1ULL, "idx_email", "a@b.com", "pk1");
    UGARIT_CHECK(ik.rfind("__idx/1/idx_email/a@b.com", 0) == 0);
}

void test_concurrent_mvcc_stress() {
    std::cout << "[C6] test_concurrent_mvcc_stress\n";
    MvccStore store;
    constexpr int kNumAccounts = 8;
    {
        MvccTransaction init_tx;
        UGARIT_CHECK(store.begin(&init_tx).ok());
        for (int i = 0; i < kNumAccounts; ++i) {
            UGARIT_CHECK(store.put(init_tx, "a/" + std::to_string(i), to_bytes("1000")).ok());
        }
        UGARIT_CHECK(store.commit(init_tx).ok());
    }

    std::atomic<bool> stop{false};
    std::vector<std::thread> threads;

    // 4 writer threads performing transfers with retry on WRITE_BUSY / STALE_SNAPSHOT.
    for (int w = 0; w < 4; ++w) {
        threads.emplace_back([&, w]() {
            for (int iter = 0; iter < 50; ++iter) {
                const int src = (w + iter) % kNumAccounts;
                const int dst = (src + 1) % kNumAccounts;
                for (;;) {
                    MvccTransaction tx;
                    UGARIT_CHECK(store.begin(&tx).ok());
                    bool f1 = false;
                    bool f2 = false;
                    std::vector<std::uint8_t> v1;
                    std::vector<std::uint8_t> v2;
                    UGARIT_CHECK(store.get(tx, "a/" + std::to_string(src), &f1, &v1).ok() && f1);
                    UGARIT_CHECK(store.get(tx, "a/" + std::to_string(dst), &f2, &v2).ok() && f2);
                    const int b1 = std::stoi(from_bytes(v1));
                    const int b2 = std::stoi(from_bytes(v2));
                    Status s1 = store.put(tx, "a/" + std::to_string(src), to_bytes(std::to_string(b1 - 1)));
                    if (s1.code == UGARIT_ERR_WRITE_BUSY || s1.code == UGARIT_ERR_STALE_SNAPSHOT) {
                        continue;
                    }
                    UGARIT_CHECK(s1.ok());
                    Status s2 = store.put(tx, "a/" + std::to_string(dst), to_bytes(std::to_string(b2 + 1)));
                    if (s2.code == UGARIT_ERR_WRITE_BUSY || s2.code == UGARIT_ERR_STALE_SNAPSHOT) {
                        continue;
                    }
                    UGARIT_CHECK(s2.ok());
                    UGARIT_CHECK(store.commit(tx).ok());
                    break;
                }
            }
        });
    }

    // 2 reader threads verifying consistent snapshots + 1 pruner thread.
    for (int r = 0; r < 2; ++r) {
        threads.emplace_back([&]() {
            while (!stop.load(std::memory_order_relaxed)) {
                MvccTransaction rt;
                UGARIT_CHECK(store.begin(&rt).ok());
                std::vector<MvccRow> rows;
                UGARIT_CHECK(store.scan_prefix(rt, "a/", &rows).ok());
                UGARIT_CHECK(rows.size() == static_cast<std::size_t>(kNumAccounts));
                int sum = 0;
                for (const auto &row : rows) {
                    sum += std::stoi(from_bytes(row.value));
                }
                UGARIT_CHECK(sum == kNumAccounts * 1000);
            }
        });
    }
    std::thread pruner([&]() {
        while (!stop.load(std::memory_order_relaxed)) {
            UGARIT_CHECK(store.prune(64U).ok());
        }
    });

    for (int w = 0; w < 4; ++w) {
        threads[static_cast<std::size_t>(w)].join();
    }
    stop.store(true, std::memory_order_relaxed);
    for (std::size_t i = 4; i < threads.size(); ++i) {
        threads[i].join();
    }
    pruner.join();
    UGARIT_CHECK(store.prune().ok());
}

void test_snapshot_lsn_pairing_under_concurrent_writers() {
    std::cout << "[C6-r2] test_snapshot_lsn_pairing_under_concurrent_writers\n";
    FaultFileSystem fs;
    const std::string data_dir = "/mvcc_snap_pair";
    UGARIT_CHECK(fs.create_directories(data_dir).ok());

    LocalKeyStore ks(&fs, data_dir, KeyStoreProtection::FILE_0600);
    ugarit_uuid_t db_uuid{};
    UGARIT_CHECK(ugarit_crypto_random_bytes(db_uuid.bytes, 16) == UGARIT_OK);
    UGARIT_CHECK(WalEngine::init_fresh(&fs, &ks, data_dir, db_uuid).ok());

    WalConfig cfg{};
    cfg.durability_mode = DurabilityMode::RELAXED_SINGLE_FSYNC;
    WalEngine wal;
    UGARIT_CHECK(wal.open(&fs, &ks, data_dir, cfg).ok());

    MvccStore store(&wal);
    std::atomic<bool> writer_done{false};

    std::thread writer([&]() {
        for (int i = 1; i <= 150; ++i) {
            MvccTransaction tx;
            UGARIT_CHECK(store.begin(&tx).ok());
            UGARIT_CHECK(store.put(tx, "row/" + std::to_string(i), to_bytes(std::to_string(i))).ok());
            UGARIT_CHECK(store.commit(tx).ok());
        }
        writer_done.store(true, std::memory_order_release);
    });

    struct SnapSample {
        std::uint64_t lsn;
        std::vector<std::uint8_t> bytes;
    };
    std::vector<SnapSample> samples;
    while (!writer_done.load(std::memory_order_acquire)) {
        std::uint64_t ts = 0;
        std::uint64_t lsn = 0;
        std::vector<std::uint8_t> bytes;
        UGARIT_CHECK(store.serialize_snapshot(&ts, &bytes, &lsn).ok());
        if (lsn > 0) {
            samples.push_back(SnapSample{lsn, std::move(bytes)});
        }
    }
    writer.join();
    UGARIT_CHECK(wal.clean_shutdown().ok());

    LocalKeyStore rec_ks(&fs, data_dir, KeyStoreProtection::FILE_0600);
    UGARIT_CHECK(rec_ks.load().ok());
    WalRecoveryResult wrec{};
    UGARIT_CHECK(WalEngine::recover(&fs, &rec_ks, data_dir, cfg, &wrec).ok());

    // Every captured (snapshot, snap_lsn) + tail WAL records > snap_lsn MUST recover all 150 rows!
    for (const auto &s : samples) {
        MvccStore rec_store;
        UGARIT_CHECK(rec_store.load_snapshot(s.bytes).ok());
        std::vector<WalRecord> tail;
        for (const auto &r : wrec.records) {
            if (r.lsn > s.lsn) tail.push_back(r);
        }
        UGARIT_CHECK(rec_store.replay_wal_records(tail).ok());
        MvccTransaction rt;
        UGARIT_CHECK(rec_store.begin(&rt).ok());
        std::vector<MvccRow> all_rows;
        UGARIT_CHECK(rec_store.scan_prefix(rt, "row/", &all_rows).ok());
        UGARIT_CHECK(all_rows.size() == 150U);
    }
}

void test_failed_commit_outcome_unknown_on_watermark_fault() {
    std::cout << "[C6-r2] test_failed_commit_outcome_unknown_on_watermark_fault\n";
    FaultFileSystem fs;
    const std::string data_dir = "/mvcc_wm_fault";
    UGARIT_CHECK(fs.create_directories(data_dir).ok());

    LocalKeyStore ks(&fs, data_dir, KeyStoreProtection::FILE_0600);
    ugarit_uuid_t db_uuid{};
    UGARIT_CHECK(ugarit_crypto_random_bytes(db_uuid.bytes, 16) == UGARIT_OK);
    UGARIT_CHECK(WalEngine::init_fresh(&fs, &ks, data_dir, db_uuid).ok());

    WalConfig cfg{};
    cfg.durability_mode = DurabilityMode::STRICT_ATTESTED;
    WalEngine wal;
    UGARIT_CHECK(wal.open(&fs, &ks, data_dir, cfg).ok());

    MvccStore store(&wal);
    MvccTransaction tx;
    UGARIT_CHECK(store.begin(&tx).ok());
    UGARIT_CHECK(store.put(tx, "schema", to_bytes("v1")).ok());
    UGARIT_CHECK(store.commit(tx).ok());
    UGARIT_CHECK(store.begin(&tx).ok());
    UGARIT_CHECK(store.guard_key(tx, "schema").ok());
    UGARIT_CHECK(store.put(tx, "acct:bob", to_bytes("100")).ok());

    // append_batch does: (1) fsync WAL batch, (2) fsync watermark slot.
    // Inject FSYNC failure on call #2 so WAL batch is durable while watermark fsync fails.
    fs.inject_fault(FaultOp::FSYNC, 2, UGARIT_ERR_IO, true);
    Status cst = store.commit(tx);
    UGARIT_CHECK(!cst.ok() && cst.code == UGARIT_ERR_POISONED &&
                 cst.detail == StatusDetail::OUTCOME_UNKNOWN);
    UGARIT_CHECK(store.begin(&tx).ok());
    UGARIT_CHECK(store.put(tx, "schema", to_bytes("v2")).ok());
    store.abort(tx);

    fs.clear_faults();
    fs.simulate_crash(CrashSectorSelection{});

    // After recovery, the durable WAL batch replays acct:bob cleanly.
    LocalKeyStore rec_ks(&fs, data_dir, KeyStoreProtection::FILE_0600);
    UGARIT_CHECK(rec_ks.load().ok());
    WalRecoveryResult wrec{};
    UGARIT_CHECK(WalEngine::recover(&fs, &rec_ks, data_dir, cfg, &wrec).ok());
    MvccStore rec_store;
    UGARIT_CHECK(rec_store.replay_wal_records(wrec.records).ok());
    MvccTransaction rt;
    UGARIT_CHECK(rec_store.begin(&rt).ok());
    bool found = false;
    std::vector<std::uint8_t> val;
    UGARIT_CHECK(rec_store.get(rt, "acct:bob", &found, &val).ok() && found && from_bytes(val) == "100");
}

void test_index_key_no_collision_and_ordered_types() {
    std::cout << "[C6-r2] test_index_key_no_collision_and_ordered_types\n";

    // Collision-free index key encoding with embedded NUL bytes.
    const std::string k1 = Catalog::encode_index_key(
        1ULL, "ix", std::string_view("p\0q", 3), "r");
    const std::string k2 = Catalog::encode_index_key(
        1ULL, "ix", "p", std::string_view("q\0r", 3));
    UGARIT_CHECK(k1 != k2);

    // Order-preserving INT64 & DOUBLE encodings.
    UGARIT_CHECK(Catalog::encode_int64_ordered(INT64_MIN) < Catalog::encode_int64_ordered(-1));
    UGARIT_CHECK(Catalog::encode_int64_ordered(-1) < Catalog::encode_int64_ordered(0));
    UGARIT_CHECK(Catalog::encode_int64_ordered(0) < Catalog::encode_int64_ordered(1));
    UGARIT_CHECK(Catalog::encode_int64_ordered(1) < Catalog::encode_int64_ordered(INT64_MAX));

    UGARIT_CHECK(Catalog::encode_double_ordered(-1e9) < Catalog::encode_double_ordered(-1.5));
    UGARIT_CHECK(Catalog::encode_double_ordered(-1.5) < Catalog::encode_double_ordered(-0.0));
    UGARIT_CHECK(Catalog::encode_double_ordered(-0.0) == Catalog::encode_double_ordered(+0.0));
    UGARIT_CHECK(Catalog::encode_double_ordered(+0.0) < Catalog::encode_double_ordered(1.5));
    UGARIT_CHECK(Catalog::encode_double_ordered(1.5) < Catalog::encode_double_ordered(1e9));

    // Duplicate column validation & drop_table row/index cleanup.
    MvccStore store;
    store.set_auto_prune_threshold(8U);
    Catalog cat(store);
    {
        MvccTransaction tx;
        UGARIT_CHECK(store.begin(&tx).ok());
        Status dup = cat.create_table(tx, "bad_tbl", {
            {"id", ColumnType::INT64, false, true},
            {"id", ColumnType::TEXT, false, false},
        });
        UGARIT_CHECK(!dup.ok() && dup.code == UGARIT_ERR_INVALID_ARG);

        TableSchema ts{};
        UGARIT_CHECK(cat.create_table(tx, "items", {{"id", ColumnType::INT64, false, true}}, &ts).ok());
        UGARIT_CHECK(store.put(tx, "__row/" + std::to_string(ts.table_id) + "/1", to_bytes("v1")).ok());
        UGARIT_CHECK(store.put(tx, Catalog::encode_index_key(ts.table_id, "ix", "a", "1"), to_bytes("1")).ok());
        UGARIT_CHECK(store.commit(tx).ok());
    }
    {
        MvccTransaction tx;
        UGARIT_CHECK(store.begin(&tx).ok());
        UGARIT_CHECK(cat.drop_table(tx, "items").ok());
        UGARIT_CHECK(store.commit(tx).ok());
    }
    {
        MvccTransaction tx;
        UGARIT_CHECK(store.begin(&tx).ok());
        std::vector<MvccRow> rows;
        UGARIT_CHECK(store.scan_prefix(tx, "__row/", &rows).ok() && rows.empty());
        UGARIT_CHECK(store.scan_prefix(tx, "__idx/", &rows).ok() && rows.empty());
    }

    // Verify MvccTransaction outliving MvccStore does not trigger UAF.
    {
        MvccTransaction orphan_tx;
        {
            MvccStore temp_store;
            UGARIT_CHECK(temp_store.begin(&orphan_tx).ok());
            UGARIT_CHECK(temp_store.put(orphan_tx, "k", to_bytes("v")).ok());
        }
        // orphan_tx destroyed safely after temp_store.
    }
}

} // namespace

int main() {
    test_snapshot_isolation_and_no_phantoms();
    test_paged_scan_reuses_result_buffer();
    test_first_updater_wins_and_write_skew();
    test_shared_schema_guards();
    test_ologn_pinned_history_pruning();
    test_wal_and_checkpoint_recovery();
    test_transactional_catalog_ddl();
    test_concurrent_mvcc_stress();
    test_snapshot_lsn_pairing_under_concurrent_writers();
    test_failed_commit_outcome_unknown_on_watermark_fault();
    test_index_key_no_collision_and_ordered_types();
    std::cout << "[C6] ALL TESTS PASSED\n";
    return 0;
}

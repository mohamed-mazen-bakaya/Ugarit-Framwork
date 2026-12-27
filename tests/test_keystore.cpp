#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/keystore.hpp"

#include <array>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <memory>
#include <set>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

int main() {
    using namespace ugarit::framework;

    const std::filesystem::path base = std::filesystem::temp_directory_path() / "ugarit_c3_keystore_test";
    std::error_code ec;
    std::filesystem::remove_all(base, ec);

    HostFileSystem fs;
    const std::string ks_dir = (base / "keystore").string();
    const std::string data_dir = (base / "data").string();
    if (!fs.create_directories(data_dir).ok()) {
        return 1;
    }

    ugarit_uuid_t db_uuid{};
    for (std::size_t i = 0; i < 16; ++i) {
        db_uuid.bytes[i] = static_cast<std::uint8_t>(0x10 + i);
    }

    // 1. init_fresh + DPAPI_USER / 0600 persist & reload + wal_key_ring verification
    KeyRingEntry k1{};
    {
        LocalKeyStore ks(&fs, ks_dir);
        if (!ks.init_fresh(db_uuid, 1ULL, &k1).ok() || k1.key_id != 1U) {
            std::cerr << "init_fresh failed\n";
            return 1;
        }
    }

    {
        LocalKeyStore ks(&fs, ks_dir);
        if (!ks.load().ok()) {
            std::cerr << "KeyStore reload failed\n";
            return 1;
        }
        if (!ks.verify_wal_key_ring(db_uuid, 1ULL, {k1}).ok()) {
            std::cerr << "verify_wal_key_ring failed on valid key\n";
            return 1;
        }

        // Wrong KCV -> KCV_MISMATCH
        KeyRingEntry bad = k1;
        bad.wal_key_kcv[0] ^= 0xFFU;
        const Status kcv_st = ks.verify_wal_key_ring(db_uuid, 1ULL, {bad});
        if (kcv_st.code != UGARIT_ERR_KEY_MISMATCH || kcv_st.detail != StatusDetail::KCV_MISMATCH) {
            std::cerr << "Expected KCV_MISMATCH, got: " << kcv_st.format() << '\n';
            return 1;
        }

        // Missing key_id -> KEY_NOT_FOUND
        KeyRingEntry missing = k1;
        missing.key_id = 99U;
        const Status miss_st = ks.verify_wal_key_ring(db_uuid, 1ULL, {missing});
        if (miss_st.code != UGARIT_ERR_KEY_MISMATCH || miss_st.detail != StatusDetail::KEY_NOT_FOUND) {
            std::cerr << "Expected KEY_NOT_FOUND, got: " << miss_st.format() << '\n';
            return 1;
        }

        // Rotate key -> flagged UNPUBLISHED across reload, monotonic max_stored_key_id + 1
        KeyRingEntry k2{};
        if (!ks.rotate_wal_key(db_uuid, 1ULL, &k2).ok() || k2.key_id != 2U) {
            std::cerr << "rotate_wal_key failed\n";
            return 1;
        }
        const auto keys = ks.list_keys();
        if (keys.size() != 2 || keys[0].published != true || keys[1].published != false) {
            std::cerr << "Expected key 1 published and key 2 UNPUBLISHED\n";
            return 1;
        }
        if (!ks.mark_key_published(2U).ok()) {
            return 1;
        }

        // Generation transition KCV recompute
        std::vector<KeyRingEntry> gen2_ring;
        if (!ks.recompute_ring_kcvs(db_uuid, 2ULL, {1U, 2U}, &gen2_ring).ok() || gen2_ring.size() != 2) {
            std::cerr << "recompute_ring_kcvs failed\n";
            return 1;
        }
        if (!ks.verify_wal_key_ring(db_uuid, 2ULL, gen2_ring).ok()) {
            std::cerr << "gen2_ring failed verification\n";
            return 1;
        }

        // Prune retired key 1 (refusing to prune active key 2!), then rotate again -> must allocate key_id 3
        if (ks.prune_retired_keys(2U, {1U}).code != UGARIT_ERR_INVALID_ARG) {
            std::cerr << "prune_retired_keys did not refuse pruning active_key_id\n";
            return 1;
        }
        if (!ks.prune_retired_keys(2U, {2U}).ok()) {
            return 1;
        }
        KeyRingEntry k3{};
        if (!ks.rotate_wal_key(db_uuid, 2ULL, &k3).ok() || k3.key_id != 3U) {
            std::cerr << "Expected monotonic key_id 3 after prune, got " << k3.key_id << '\n';
            return 1;
        }
    }

    // 1b. Rollback on persist() failure under FaultFileSystem
    {
        FaultFileSystem ffs;
        LocalKeyStore fks(&ffs, "/ks_rb", KeyStoreProtection::FILE_0600);
        KeyRingEntry k1_rb{};
        if (!fks.init_fresh(db_uuid, 1ULL, &k1_rb).ok()) {
            return 1;
        }
        ffs.inject_fault(FaultOp::FSYNC, 1, UGARIT_ERR_IO, false);
        KeyRingEntry k2_fail{};
        if (fks.rotate_wal_key(db_uuid, 1ULL, &k2_fail).ok()) {
            std::cerr << "rotate_wal_key should fail when FSYNC fails\n";
            return 1;
        }
        if (fks.list_keys().size() != 1) {
            std::cerr << "rotate_wal_key did not roll back in-memory state on persist failure\n";
            return 1;
        }
    }

    // 2. PassphraseKeyProvider (with [100k, 10M] bounds) + KekFileKeyProvider (exact 32B) + KeyProviderRegistry
    {
        KeyProviderRegistry reg;
        auto too_low = std::make_shared<PassphraseKeyProvider>("pw", 1000U);
        std::vector<std::uint8_t> tmp_wrap;
        if (too_low->wrap_key("kek-low", {1, 2, 3}, &tmp_wrap).code != UGARIT_ERR_INVALID_ARG) {
            std::cerr << "PassphraseKeyProvider did not enforce 100,000 iteration floor\n";
            return 1;
        }

        auto pass = std::make_shared<PassphraseKeyProvider>("correct-horse-battery-staple", 100000U);
        if (!reg.register_provider("pass", pass).ok()) {
            return 1;
        }
        const std::vector<std::uint8_t> secret(32, 0xAB);
        std::vector<std::uint8_t> wrapped;
        std::vector<std::uint8_t> unwrapped;
        if (!pass->wrap_key("kek-1", secret, &wrapped).ok() ||
            !pass->unwrap_key("kek-1", wrapped, &unwrapped).ok() ||
            unwrapped != secret) {
            std::cerr << "PassphraseKeyProvider round-trip failed\n";
            return 1;
        }

        // Crafted wrapped blob with 50,000,000 iterations -> rejected with UGARIT_ERR_LIMIT_EXCEEDED
        std::vector<std::uint8_t> crafted = wrapped;
        const std::uint32_t huge_iters = 50000000U;
        crafted[8] = static_cast<std::uint8_t>(huge_iters & 0xFFU);
        crafted[9] = static_cast<std::uint8_t>((huge_iters >> 8U) & 0xFFU);
        crafted[10] = static_cast<std::uint8_t>((huge_iters >> 16U) & 0xFFU);
        crafted[11] = static_cast<std::uint8_t>((huge_iters >> 24U) & 0xFFU);
        if (pass->unwrap_key("kek-1", crafted, &unwrapped).code != UGARIT_ERR_LIMIT_EXCEEDED) {
            std::cerr << "Crafted high-iteration wrapped blob was not rejected\n";
            return 1;
        }

        // Missing KEK file -> fail closed KEK_UNAVAILABLE
        KekFileKeyProvider missing_kek((base / "missing.kek").string(), data_dir);
        if (missing_kek.wrap_key("kek-2", secret, &wrapped).detail != StatusDetail::KEK_UNAVAILABLE) {
            std::cerr << "Missing --kek-file did not fail closed with KEK_UNAVAILABLE\n";
            return 1;
        }

        // Valid external KEK file outside data_dir (exact 32 bytes)
        // in a folder whose name has letters of several languages
        const std::string letters = utf8_of(base) + "/D\xC3\xA4t\xC3\xA4 \xD8\xB3\xD9\x88\xD9\x82";
        const std::string ext_kek_path = letters + "/external \xE2\x82\xAC.kek";
        if (!fs.create_directories(letters).ok()) return 1;
        std::unique_ptr<FileHandle> kfh;
        if (!fs.open(ext_kek_path, OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &kfh).ok()) {
            return 1;
        }
        std::array<std::uint8_t, 32> raw_kek{};
        (void)ugarit_crypto_random_bytes(raw_kek.data(), raw_kek.size());
        (void)kfh->pwrite(0, raw_kek.data(), raw_kek.size());
        (void)kfh->fsync();
        (void)kfh->close();
        std::vector<std::string> names;
        if (!fs.list_dir(letters, &names).ok() || names != std::vector<std::string>{"external \xE2\x82\xAC.kek"}) {
            std::cerr << "The names in a folder are not UTF-8\n";
            return 1;
        }
#ifndef _WIN32
        (void)chmod(ext_kek_path.c_str(), 0400);
#endif
        KekFileKeyProvider ext_kek(ext_kek_path, data_dir);
        if (!ext_kek.wrap_key("kek-ext", secret, &wrapped).ok() ||
            !ext_kek.unwrap_key("kek-ext", wrapped, &unwrapped).ok() ||
            unwrapped != secret) {
            std::cerr << "KekFileKeyProvider round-trip failed\n";
            return 1;
        }

        // Overlong 64-byte KEK file -> rejected (must be exact 32 bytes)
        const std::string long_kek_path = (base / "long.kek").string();
        if (!fs.open(long_kek_path, OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &kfh).ok()) {
            return 1;
        }
        std::vector<std::uint8_t> raw_64(64, 0x41);
        (void)kfh->pwrite(0, raw_64.data(), raw_64.size());
        (void)kfh->close();
#ifndef _WIN32
        (void)chmod(long_kek_path.c_str(), 0400);
#endif
        KekFileKeyProvider long_kek(long_kek_path, data_dir);
        if (long_kek.wrap_key("kek-long", secret, &wrapped).detail != StatusDetail::KEK_UNAVAILABLE) {
            std::cerr << "Overlong 64B --kek-file was not rejected\n";
            return 1;
        }

        // KEK file placed INSIDE data_dir -> fail closed
        const std::string inside_kek_path = (base / "data" / "bad.kek").string();
        if (!fs.open(inside_kek_path, OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &kfh).ok()) {
            return 1;
        }
        (void)kfh->pwrite(0, raw_kek.data(), raw_kek.size());
        (void)kfh->close();
        KekFileKeyProvider inside_kek(inside_kek_path, data_dir);
        if (inside_kek.wrap_key("kek-bad", secret, &wrapped).detail != StatusDetail::KEK_UNAVAILABLE) {
            std::cerr << "--kek-file inside data_dir was not rejected\n";
            return 1;
        }
    }

    std::filesystem::remove_all(base, ec);
    return 0;
}

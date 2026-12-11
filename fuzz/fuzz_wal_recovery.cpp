#include "ugarit/framework/backup_store.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/manifest.hpp"
#include "ugarit/framework/wal.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

using namespace ugarit::framework;

namespace {

void write_le16(uint8_t *dst, uint16_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
}

void write_le32(uint8_t *dst, uint32_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    dst[2] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    dst[3] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
}

void write_le64(uint8_t *dst, uint64_t v) noexcept {
    for (unsigned i = 0; i < 8U; ++i) {
        dst[i] = static_cast<uint8_t>((v >> (i * 8U)) & 0xFFU);
    }
}

Status write_file_bytes(FileSystem &fs, const std::string &path, const uint8_t *buf, size_t len) {
    std::unique_ptr<FileHandle> fh;
    Status st = fs.open(
        path, OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &fh);
    if (!st.ok()) return st;
    if (len > 0U) {
        st = fh->pwrite(0, buf, len);
        if (!st.ok()) {
            (void)fh->close();
            return st;
        }
    }
    st = fh->fsync();
    if (st.ok()) st = fh->close();
    else (void)fh->close();
    return st;
}

std::vector<uint8_t> build_signed_wal_segment(
    const ugarit_uuid_t &db_uuid,
    const std::array<uint8_t, 32> &gen_key,
    const uint8_t *payload,
    size_t payload_len,
    uint8_t mode_flags) {
    std::vector<uint8_t> seg(64U, 0U);
    static constexpr uint8_t kWalMagic[8] = {'U', 'G', 'W', 'A', 'L', '0', '0', '1'};
    std::memcpy(seg.data(), kWalMagic, 8U);
    write_le32(seg.data() + 8U, 1U);
    write_le32(seg.data() + 12U, 0U);
    std::memcpy(seg.data() + 16U, db_uuid.bytes, 16U);
    write_le64(seg.data() + 32U, 1ULL);
    write_le64(seg.data() + 40U, 1ULL);
    write_le32(seg.data() + 60U, ugarit_crc32c(0U, seg.data(), 60U));

    if (payload_len == 0U) return seg;

    const size_t body_len = std::min<size_t>(payload_len, 512U);
    const uint32_t rec_payload_len = static_cast<uint32_t>(12U + body_len);
    const uint32_t batch_payload_bytes = 24U + rec_payload_len + 4U;

    std::vector<uint8_t> batch(40U + batch_payload_bytes, 0U);
    static constexpr uint8_t kBatchMagic[4] = {'U', 'G', 'B', 'H'};
    std::memcpy(batch.data(), kBatchMagic, 4U);
    write_le32(batch.data() + 4U, 0U);
    write_le64(batch.data() + 8U, 1ULL);
    write_le64(batch.data() + 16U, 0ULL);
    write_le32(batch.data() + 24U, batch_payload_bytes);
    write_le32(batch.data() + 28U, 1U);

    uint8_t *rh = batch.data() + 40U;
    static constexpr uint8_t kRecMagic[4] = {'U', 'G', 'R', 'C'};
    std::memcpy(rh, kRecMagic, 4U);
    write_le64(rh + 4U, 1ULL);
    write_le32(rh + 12U, static_cast<uint32_t>(WalRecordType::PUT));
    write_le32(rh + 16U, rec_payload_len);

    std::array<uint8_t, 28> crc_hdr_in{};
    write_le64(crc_hdr_in.data(), 1ULL);
    std::memcpy(crc_hdr_in.data() + 8U, rh, 20U);
    write_le32(rh + 20U, ugarit_crc32c(0U, crc_hdr_in.data(), crc_hdr_in.size()));

    uint8_t *rp = rh + 24U;
    write_le16(rp, static_cast<uint16_t>(WalRecordType::PUT));
    write_le16(rp + 2U, 0U);
    write_le64(rp + 4U, 1ULL);
    std::memcpy(rp + 12U, payload, body_len);

    std::array<uint8_t, 16> gen_lsn{};
    write_le64(gen_lsn.data(), 1ULL);
    write_le64(gen_lsn.data() + 8U, 1ULL);
    uint32_t pcrc = ugarit_crc32c(0U, gen_lsn.data(), 16U);
    pcrc = ugarit_crc32c(pcrc, rp, rec_payload_len);
    write_le32(rp + rec_payload_len, pcrc);

    std::array<uint8_t, 16 + 8 + 32> mac_in{};
    std::memcpy(mac_in.data(), db_uuid.bytes, 16U);
    write_le64(mac_in.data() + 16U, 1ULL);
    std::memcpy(mac_in.data() + 24U, batch.data(), 32U);
    std::array<uint8_t, 32> full_mac{};
    if (ugarit_crypto_hmac_sha256(gen_key.data(), 32U, mac_in.data(), mac_in.size(), full_mac.data()) == UGARIT_OK) {
        std::memcpy(batch.data() + 32U, full_mac.data(), 8U);
    }

    seg.insert(seg.end(), batch.begin(), batch.end());

    // Optional fuzz-guided truncation or byte flip on the signed segment.
    if ((mode_flags & 0x04U) != 0U && seg.size() > 72U) {
        seg.resize(seg.size() - (static_cast<size_t>(mode_flags >> 4U) + 1U));
    } else if ((mode_flags & 0x08U) != 0U && seg.size() > 70U) {
        seg[seg.size() - 1U] ^= 0x5AU;
    }
    return seg;
}

} // namespace

extern "C" int ugarit_fuzz_wal_recovery(const uint8_t *data, size_t size) {
    if (!data || size == 0U || size > 131072U) return 0;

    FaultFileSystem fs;
    const std::string dir = "/fuzz_wal";
    if (!fs.create_directories(dir).ok()) return 0;

    // Deterministic UUID and deterministic fixed master key for reproducible coverage.
    ugarit_uuid_t db_uuid{};
    std::memset(db_uuid.bytes, 0x33, sizeof(db_uuid.bytes));
    std::array<uint8_t, 32> fixed_master{};
    fixed_master.fill(0xA5U);

    LocalKeyStore ks(&fs, dir, KeyStoreProtection::FILE_0600);
    KeyRingEntry dummy{};
    if (!ks.init_fresh(db_uuid, 1ULL, &dummy).ok()) return 0;
    if (!ks.import_master_key(1U, fixed_master, true).ok()) return 0;

    std::array<uint8_t, 32> kcv{};
    if (!LocalKeyStore::compute_wal_key_kcv(fixed_master, db_uuid, 1ULL, 1U, &kcv).ok()) return 0;
    std::array<uint8_t, 32> gen_key{};
    if (!LocalKeyStore::derive_wal_gen_key(fixed_master, db_uuid, 1ULL, &gen_key).ok()) return 0;

    Manifest m{};
    m.format_version = 1U;
    m.db_uuid = db_uuid;
    m.generation_id = 1ULL;
    m.checkpoint_lsn = 0ULL;
    m.clean_shutdown = ((data[0] & 0x02U) != 0U);
    m.active_key_id = 1U;
    m.wal_key_ring.push_back(KeyRingEntry{1U, kcv});
    if (!ManifestStore::publish(&fs, dir, m).ok()) return 0;

    // Pre-create valid watermark slots.
    for (int s = 0; s < 2; ++s) {
        std::array<uint8_t, 64> slot{};
        static constexpr uint8_t kAckMagic[8] = {'U', 'G', 'A', 'C', 'K', '0', '0', '1'};
        std::memcpy(slot.data(), kAckMagic, 8U);
        std::memcpy(slot.data() + 8U, db_uuid.bytes, 16U);
        write_le64(slot.data() + 24U, 1ULL);
        write_le64(slot.data() + 32U, 0ULL);
        write_le64(slot.data() + 40U, static_cast<uint64_t>(s));
        write_le32(slot.data() + 48U, 1U);
        std::array<uint8_t, 32> smac{};
        if (ugarit_crypto_hmac_sha256(gen_key.data(), 32U, slot.data(), 56U, smac.data()) == UGARIT_OK) {
            std::memcpy(slot.data() + 56U, smac.data(), 8U);
        }
        (void)write_file_bytes(fs, dir + "/wal_acked.slot" + std::to_string(s), slot.data(), slot.size());
    }

    std::vector<uint8_t> seg_bytes;
    if ((data[0] & 0x01U) == 0U && size > 1U) {
        seg_bytes = build_signed_wal_segment(db_uuid, gen_key, data + 1U, size - 1U, data[0]);
    } else {
        seg_bytes.assign(data, data + size);
    }
    (void)write_file_bytes(fs, dir + "/wal-1-1.log", seg_bytes.data(), seg_bytes.size());
    (void)fs.sync_dir(dir);

    WalConfig cfg{};
    cfg.durability_mode = ((data[0] & 0x10U) != 0U)
        ? DurabilityMode::STRICT_ATTESTED
        : DurabilityMode::RELAXED_SINGLE_FSYNC;
    WalRecoveryResult wrec{};
    (void)WalEngine::recover(&fs, &ks, dir, cfg, &wrec);

    EmergencyRecoveryResult er{};
    (void)BackupStore::recover_without_mac_key(fs, dir, &ks, 10000ULL, 3600ULL, &er);
    return 0;
}

#ifdef UGARIT_LIBFUZZER_MAIN
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    return ugarit_fuzz_wal_recovery(data, size);
}
#endif

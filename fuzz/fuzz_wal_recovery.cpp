#include "ugarit/framework/backup_store.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/manifest.hpp"
#include "ugarit/framework/wal.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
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

uint8_t consume_byte(const uint8_t *data, size_t size, size_t &cursor, uint8_t fallback = 0U) noexcept {
    if (cursor < size) {
        return data[cursor++];
    }
    return fallback;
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
    uint64_t base_lsn,
    const uint8_t *data,
    size_t size,
    size_t &cursor,
    uint64_t &durable_through_lsn,
    uint64_t &out_last_lsn,
    std::vector<uint64_t> &out_batch_lsns) {
    std::vector<uint8_t> seg(64U, 0U);
    static constexpr uint8_t kWalMagic[8] = {'U', 'G', 'W', 'A', 'L', '0', '0', '1'};
    std::memcpy(seg.data(), kWalMagic, 8U);
    write_le32(seg.data() + 8U, 1U);
    write_le32(seg.data() + 12U, 0U);
    std::memcpy(seg.data() + 16U, db_uuid.bytes, 16U);
    write_le64(seg.data() + 32U, 1ULL);
    write_le64(seg.data() + 40U, base_lsn);
    write_le32(seg.data() + 60U, ugarit_crc32c(0U, seg.data(), 60U));

    out_last_lsn = base_lsn - 1ULL;
    if (cursor >= size) {
        return seg;
    }

    static constexpr WalRecordType kRecordTypes[7] = {
        WalRecordType::BEGIN,
        WalRecordType::PUT,
        WalRecordType::DELETE_KEY,
        WalRecordType::COMMIT,
        WalRecordType::ABORT,
        WalRecordType::DDL,
        WalRecordType::CHECKPOINT_MARKER,
    };

    const uint8_t batch_sel = consume_byte(data, size, cursor, 0U);
    const unsigned num_batches = 1U + static_cast<unsigned>(batch_sel & 0x03U);
    uint64_t next_lsn = base_lsn;

    for (unsigned b = 0U; b < num_batches && cursor < size; ++b) {
        const uint8_t bctrl = consume_byte(data, size, cursor, 0U);
        const unsigned num_records = 1U + static_cast<unsigned>(bctrl & 0x03U);
        const uint32_t batch_flags = ((bctrl & 0x04U) != 0U) ? WAL_BATCH_FLAG_ATTESTATION : 0U;
        const uint64_t batch_first_lsn = next_lsn;
        const uint64_t batch_tx_id = static_cast<uint64_t>(b + 1U);

        std::vector<uint8_t> records_buf;
        for (unsigned r = 0U; r < num_records; ++r) {
            const uint8_t rctrl = consume_byte(data, size, cursor, 1U);
            const WalRecordType rtype = kRecordTypes[static_cast<unsigned>(rctrl) % 7U];
            const size_t avail = (cursor < size) ? (size - cursor) : 0U;
            const size_t body_len = std::min<size_t>(avail, static_cast<size_t>(rctrl >> 1U));
            const uint32_t rec_payload_len = static_cast<uint32_t>(12U + body_len);
            const size_t rec_total = 24U + rec_payload_len + 4U;

            const size_t rec_off = records_buf.size();
            records_buf.resize(rec_off + rec_total, 0U);
            uint8_t *rh = records_buf.data() + rec_off;

            static constexpr uint8_t kRecMagic[4] = {'U', 'G', 'R', 'C'};
            std::memcpy(rh, kRecMagic, 4U);
            write_le64(rh + 4U, next_lsn);
            write_le32(rh + 12U, static_cast<uint32_t>(rtype));
            write_le32(rh + 16U, rec_payload_len);

            std::array<uint8_t, 28> crc_hdr_in{};
            write_le64(crc_hdr_in.data(), 1ULL);
            std::memcpy(crc_hdr_in.data() + 8U, rh, 20U);
            write_le32(rh + 20U, ugarit_crc32c(0U, crc_hdr_in.data(), crc_hdr_in.size()));

            uint8_t *rp = rh + 24U;
            write_le16(rp, static_cast<uint16_t>(rtype));
            write_le16(rp + 2U, 0U);
            write_le64(rp + 4U, batch_tx_id);
            if (body_len > 0U) {
                std::memcpy(rp + 12U, data + cursor, body_len);
                cursor += body_len;
            }

            std::array<uint8_t, 16> gen_lsn{};
            write_le64(gen_lsn.data(), 1ULL);
            write_le64(gen_lsn.data() + 8U, next_lsn);
            uint32_t pcrc = ugarit_crc32c(0U, gen_lsn.data(), 16U);
            pcrc = ugarit_crc32c(pcrc, rp, rec_payload_len);
            write_le32(rp + rec_payload_len, pcrc);

            out_last_lsn = next_lsn;
            ++next_lsn;
        }

        std::vector<uint8_t> batch(40U + records_buf.size(), 0U);
        static constexpr uint8_t kBatchMagic[4] = {'U', 'G', 'B', 'H'};
        std::memcpy(batch.data(), kBatchMagic, 4U);
        write_le32(batch.data() + 4U, batch_flags);
        write_le64(batch.data() + 8U, batch_first_lsn);
        write_le64(batch.data() + 16U, durable_through_lsn);
        write_le32(batch.data() + 24U, static_cast<uint32_t>(records_buf.size()));
        write_le32(batch.data() + 28U, static_cast<uint32_t>(num_records));

        std::array<uint8_t, 16 + 8 + 32> mac_in{};
        std::memcpy(mac_in.data(), db_uuid.bytes, 16U);
        write_le64(mac_in.data() + 16U, 1ULL);
        std::memcpy(mac_in.data() + 24U, batch.data(), 32U);
        std::array<uint8_t, 32> full_mac{};
        if (ugarit_crypto_hmac_sha256(gen_key.data(), 32U, mac_in.data(), mac_in.size(), full_mac.data()) == UGARIT_OK) {
            std::memcpy(batch.data() + 32U, full_mac.data(), 8U);
        }
        std::memcpy(batch.data() + 40U, records_buf.data(), records_buf.size());

        seg.insert(seg.end(), batch.begin(), batch.end());
        durable_through_lsn = out_last_lsn;
        out_batch_lsns.push_back(out_last_lsn);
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

    size_t cursor = 0U;
    const uint8_t ctrl0 = consume_byte(data, size, cursor, 0U);
    const uint8_t ctrl1 = consume_byte(data, size, cursor, 0U);

    Manifest m{};
    m.format_version = 1U;
    m.db_uuid = db_uuid;
    m.generation_id = 1ULL;
    m.checkpoint_lsn = 0ULL;
    m.clean_shutdown = ((ctrl0 & 0x02U) != 0U);
    m.active_key_id = 1U;
    m.wal_key_ring.push_back(KeyRingEntry{1U, kcv});

    std::vector<uint64_t> batch_lsns;
    std::vector<uint8_t> seg1;
    std::vector<uint8_t> seg2;
    bool has_seg2 = false;

    if ((ctrl0 & 0x01U) != 0U) {
        seg1.assign(data, data + size);
    } else {
        uint64_t durable_through = 0ULL;
        uint64_t last_lsn1 = 0ULL;
        seg1 = build_signed_wal_segment(
            db_uuid, gen_key, 1ULL, data, size, cursor, durable_through, last_lsn1, batch_lsns);

        // Optional multi-segment layout with sealed segment 1 and optional checkpoint_lsn.
        if ((ctrl0 & 0x20U) != 0U && last_lsn1 >= 1ULL && cursor < size) {
            has_seg2 = true;
            SealedSegmentInfo sinfo{};
            sinfo.seg_num = 1ULL;
            sinfo.base_lsn = 1ULL;
            sinfo.end_lsn = last_lsn1;
            std::array<uint8_t, 32> seg_hash{};
            if ((ctrl1 & 0x08U) == 0U) {
                (void)ugarit_crypto_sha256(seg1.data(), seg1.size(), seg_hash.data());
            } else {
                seg_hash.fill(0x7EU);
            }
            static constexpr char kHex[] = "0123456789abcdef";
            sinfo.sha256_hex.reserve(64U);
            for (uint8_t b : seg_hash) {
                sinfo.sha256_hex.push_back(kHex[(b >> 4U) & 0x0FU]);
                sinfo.sha256_hex.push_back(kHex[b & 0x0FU]);
            }
            m.sealed_segments.push_back(sinfo);
            if ((ctrl1 & 0x10U) != 0U) {
                m.checkpoint_lsn = last_lsn1;
            }
            uint64_t last_lsn2 = last_lsn1;
            seg2 = build_signed_wal_segment(
                db_uuid, gen_key, last_lsn1 + 1ULL, data, size, cursor, durable_through, last_lsn2, batch_lsns);
        }

        // Optional fuzz-guided truncation or bit-flip on the active tail segment.
        std::vector<uint8_t> &active_seg = has_seg2 ? seg2 : seg1;
        if ((ctrl0 & 0x04U) != 0U && active_seg.size() > 72U) {
            const size_t trim = 1U + (static_cast<size_t>(ctrl1 & 0x0FU) % (active_seg.size() - 72U));
            active_seg.resize(active_seg.size() - trim);
        } else if ((ctrl0 & 0x08U) != 0U && active_seg.size() > 64U) {
            const size_t flip_off = 64U + (static_cast<size_t>(ctrl1) % (active_seg.size() - 64U));
            active_seg[flip_off] ^= 0x5AU;
        }
    }

    if (!ManifestStore::publish(&fs, dir, m).ok()) return 0;

    // Pre-create watermark slots (optionally advancing acked_lsn or omitting/corrupting one slot).
    uint64_t acked_lsn = 0ULL;
    if (!batch_lsns.empty() && (ctrl1 & 0x03U) != 0U) {
        const size_t idx = static_cast<size_t>(ctrl1 & 0x03U) % batch_lsns.size();
        acked_lsn = batch_lsns[idx];
    }
    for (int s = 0; s < 2; ++s) {
        if (s == 1 && (ctrl1 & 0x20U) != 0U) {
            continue;
        }
        std::array<uint8_t, 64> slot{};
        static constexpr uint8_t kAckMagic[8] = {'U', 'G', 'A', 'C', 'K', '0', '0', '1'};
        std::memcpy(slot.data(), kAckMagic, 8U);
        std::memcpy(slot.data() + 8U, db_uuid.bytes, 16U);
        write_le64(slot.data() + 24U, 1ULL);
        write_le64(slot.data() + 32U, acked_lsn);
        write_le64(slot.data() + 40U, static_cast<uint64_t>(s + 1));
        write_le32(slot.data() + 48U, 1U);
        std::array<uint8_t, 32> smac{};
        if (ugarit_crypto_hmac_sha256(gen_key.data(), 32U, slot.data(), 56U, smac.data()) == UGARIT_OK) {
            std::memcpy(slot.data() + 56U, smac.data(), 8U);
        }
        if (s == 0 && (ctrl1 & 0x40U) != 0U) {
            slot[60] ^= 0xFFU;
        }
        (void)write_file_bytes(fs, dir + "/wal_acked.slot" + std::to_string(s), slot.data(), slot.size());
    }

    (void)write_file_bytes(fs, dir + "/wal-1-1.log", seg1.data(), seg1.size());
    if (has_seg2) {
        (void)write_file_bytes(fs, dir + "/wal-1-2.log", seg2.data(), seg2.size());
    }
    (void)fs.sync_dir(dir);

    WalConfig cfg{};
    cfg.durability_mode = ((ctrl0 & 0x10U) != 0U)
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

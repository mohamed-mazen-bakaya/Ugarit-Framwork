#include "ugarit/framework/wal.hpp"

#include "ugarit/framework/checkpoint.hpp"
#include "ugarit/framework/crypto_openssl.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <map>
#include <set>

namespace ugarit::framework {

namespace {

constexpr std::array<std::uint8_t, 8> WAL_MAGIC = {'U', 'G', 'W', 'A', 'L', '0', '0', '1'};
constexpr std::array<std::uint8_t, 4> BATCH_MAGIC = {'U', 'G', 'B', 'H'};
constexpr std::array<std::uint8_t, 4> REC_MAGIC = {'U', 'G', 'R', 'C'};
constexpr std::array<std::uint8_t, 8> ACK_MAGIC = {'U', 'G', 'A', 'C', 'K', '0', '0', '1'};

struct GenKeyMapGuard {
    std::map<std::uint32_t, std::array<std::uint8_t, 32>> keys;
    ~GenKeyMapGuard() {
        for (auto &[_, k] : keys) {
            ugarit_crypto_cleanse(k.data(), k.size());
        }
    }
};

void write_le16(std::uint8_t *dst, std::uint16_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>(v & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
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

std::uint16_t read_le16(const std::uint8_t *src) noexcept {
    return static_cast<std::uint16_t>(src[0]) |
           static_cast<std::uint16_t>(static_cast<std::uint16_t>(src[1]) << 8U);
}

std::uint32_t read_le32(const std::uint8_t *src) noexcept {
    return static_cast<std::uint32_t>(src[0]) |
           (static_cast<std::uint32_t>(src[1]) << 8U) |
           (static_cast<std::uint32_t>(src[2]) << 16U) |
           (static_cast<std::uint32_t>(src[3]) << 24U);
}

std::uint64_t read_le64(const std::uint8_t *src) noexcept {
    std::uint64_t v = 0;
    for (unsigned i = 0; i < 8U; ++i) {
        v |= (static_cast<std::uint64_t>(src[i]) << (i * 8U));
    }
    return v;
}

std::string to_lower_hex(const std::uint8_t *data, std::size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2U);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4U) & 0x0FU]);
        out.push_back(kHex[data[i] & 0x0FU]);
    }
    return out;
}

bool parse_wal_filename(const std::string &name, std::uint64_t *out_gen, std::uint64_t *out_seg) {
    if (name.rfind("wal-", 0) != 0 || name.size() < 10 || name.substr(name.size() - 4) != ".log") {
        return false;
    }
    const std::string mid = name.substr(4, name.size() - 8);
    const std::size_t dash = mid.find('-');
    if (dash == std::string::npos || dash == 0 || dash + 1 >= mid.size()) {
        return false;
    }
    auto parse_u64 = [](const std::string &s, std::uint64_t *out) -> bool {
        if (s.empty()) return false;
        std::uint64_t val = 0;
        for (char c : s) {
            if (!std::isdigit(static_cast<unsigned char>(c))) return false;
            const std::uint64_t d = static_cast<std::uint64_t>(c - '0');
            if (val > (UINT64_MAX - d) / 10ULL) return false;
            val = val * 10ULL + d;
        }
        *out = val;
        return *out > 0ULL;
    };
    return parse_u64(mid.substr(0, dash), out_gen) && parse_u64(mid.substr(dash + 1), out_seg);
}

std::array<std::uint8_t, 64> encode_wal_header(
    const ugarit_uuid_t &db_uuid,
    std::uint64_t generation_id,
    std::uint64_t base_lsn) {
    std::array<std::uint8_t, 64> hdr{};
    std::memcpy(hdr.data(), WAL_MAGIC.data(), 8);
    write_le32(hdr.data() + 8, 1U);
    write_le32(hdr.data() + 12, 0U);
    std::memcpy(hdr.data() + 16, db_uuid.bytes, 16);
    write_le64(hdr.data() + 32, generation_id);
    write_le64(hdr.data() + 40, base_lsn);
    const std::uint32_t crc = ugarit_crc32c(0U, hdr.data(), 60);
    write_le32(hdr.data() + 60, crc);
    return hdr;
}

struct ParsedWalHeader {
    ugarit_uuid_t db_uuid{};
    std::uint64_t generation_id = 0;
    std::uint64_t base_lsn = 0;
};

bool decode_wal_header(const std::uint8_t *buf, std::size_t len, ParsedWalHeader *out) {
    if (len < 64U || std::memcmp(buf, WAL_MAGIC.data(), 8) != 0) {
        return false;
    }
    if (read_le32(buf + 8) != 1U) {
        return false;
    }
    const std::uint32_t expected_crc = read_le32(buf + 60);
    const std::uint32_t actual_crc = ugarit_crc32c(0U, buf, 60);
    if (expected_crc != actual_crc) {
        return false;
    }
    std::memcpy(out->db_uuid.bytes, buf + 16, 16);
    out->generation_id = read_le64(buf + 32);
    out->base_lsn = read_le64(buf + 40);
    return out->generation_id > 0ULL && out->base_lsn > 0ULL;
}

Status compute_batch_mac(
    const std::array<std::uint8_t, 32> &wal_gen_key,
    const ugarit_uuid_t &db_uuid,
    std::uint64_t generation_id,
    const std::uint8_t batch_prefix_32[32],
    std::uint8_t out_mac8[8]) {
    std::array<std::uint8_t, 16 + 8 + 32> msg{};
    std::memcpy(msg.data(), db_uuid.bytes, 16);
    write_le64(msg.data() + 16, generation_id);
    std::memcpy(msg.data() + 24, batch_prefix_32, 32);
    std::array<std::uint8_t, 32> full{};
    if (ugarit_crypto_hmac_sha256(wal_gen_key.data(), 32, msg.data(), msg.size(), full.data()) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Batch HMAC failed");
    }
    std::memcpy(out_mac8, full.data(), 8);
    return Status::Ok();
}

Status encode_watermark(
    const LocalKeyStore *ks,
    const ugarit_uuid_t &db_uuid,
    std::uint64_t generation_id,
    std::uint64_t acked_lsn,
    std::uint64_t slot_seq,
    std::uint32_t key_id,
    std::array<std::uint8_t, 64> *out_slot) {
    std::array<std::uint8_t, 32> master{};
    Status st = ks->get_master_key(key_id, &master);
    if (!st.ok()) return st;
    std::array<std::uint8_t, 32> gen_key{};
    st = LocalKeyStore::derive_wal_gen_key(master, db_uuid, generation_id, &gen_key);
    ugarit_crypto_cleanse(master.data(), master.size());
    if (!st.ok()) return st;

    std::array<std::uint8_t, 64> buf{};
    std::memcpy(buf.data(), ACK_MAGIC.data(), 8);
    std::memcpy(buf.data() + 8, db_uuid.bytes, 16);
    write_le64(buf.data() + 24, generation_id);
    write_le64(buf.data() + 32, acked_lsn);
    write_le64(buf.data() + 40, slot_seq);
    write_le32(buf.data() + 48, key_id);
    write_le32(buf.data() + 52, 0U);

    std::array<std::uint8_t, 32> full_mac{};
    const ugarit_status_t hst = ugarit_crypto_hmac_sha256(gen_key.data(), 32, buf.data(), 56, full_mac.data());
    ugarit_crypto_cleanse(gen_key.data(), gen_key.size());
    if (hst != UGARIT_OK) {
        return Status::Error(hst, StatusDetail::NONE, "Watermark HMAC failed");
    }
    std::memcpy(buf.data() + 56, full_mac.data(), 8);
    *out_slot = buf;
    return Status::Ok();
}

bool verify_watermark(
    const std::map<std::uint32_t, std::array<std::uint8_t, 32>> &gen_keys,
    const ugarit_uuid_t &db_uuid,
    std::uint64_t generation_id,
    const std::uint8_t buf[64],
    std::uint64_t *out_acked_lsn,
    std::uint64_t *out_slot_seq) {
    if (std::memcmp(buf, ACK_MAGIC.data(), 8) != 0) return false;
    if (std::memcmp(buf + 8, db_uuid.bytes, 16) != 0) return false;
    if (read_le64(buf + 24) != generation_id) return false;
    const std::uint32_t kid = read_le32(buf + 48);
    auto it = gen_keys.find(kid);
    if (it == gen_keys.end()) return false;
    std::array<std::uint8_t, 32> full_mac{};
    if (ugarit_crypto_hmac_sha256(it->second.data(), 32, buf, 56, full_mac.data()) != UGARIT_OK) {
        return false;
    }
    if (ugarit_crypto_ct_equal(full_mac.data(), buf + 56, 8) != 1) {
        return false;
    }
    *out_acked_lsn = read_le64(buf + 32);
    *out_slot_seq = read_le64(buf + 40);
    return true;
}

Status read_entire_file(FileSystem *fs, const std::string &path, std::vector<std::uint8_t> *out) {
    std::unique_ptr<FileHandle> fh;
    Status st = fs->open(path, OpenOptions{.read = true}, &fh);
    if (!st.ok()) return st;
    std::uint64_t sz = 0;
    st = fh->file_size(&sz);
    if (!st.ok()) {
        (void)fh->close();
        return st;
    }
    out->resize(static_cast<std::size_t>(sz));
    if (sz > 0) {
        std::size_t got = 0;
        st = fh->pread(0, out->data(), out->size(), &got);
        if (!st.ok() || got != out->size()) {
            (void)fh->close();
            return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Short read on " + path);
        }
    }
    (void)fh->close();
    return Status::Ok();
}

struct SegmentOnDisk {
    std::uint64_t gen = 0;
    std::uint64_t seg_num = 0;
    std::string filename;
    std::string full_path;
};

} // namespace

WalEngine::~WalEngine() {
    reset_seg_sha_locked();
    for (auto &sh : slot_handles_) {
        if (sh) {
            (void)sh->close();
            sh.reset();
        }
    }
    if (seg_handle_) {
        (void)seg_handle_->close();
        seg_handle_.reset();
    }
    if (dir_lock_) {
        (void)dir_lock_->release();
        dir_lock_.reset();
    }
}

void WalEngine::reset_seg_sha_locked() {
    if (seg_sha_ctx_ != nullptr) {
        ugarit_sha256_free(seg_sha_ctx_);
        seg_sha_ctx_ = nullptr;
    }
}

bool WalEngine::is_open() const {
    std::lock_guard<std::mutex> lk(mu_);
    return open_;
}

bool WalEngine::is_poisoned() const {
    std::lock_guard<std::mutex> lk(mu_);
    return poisoned_;
}

std::uint64_t WalEngine::last_lsn() const {
    std::lock_guard<std::mutex> lk(mu_);
    return last_lsn_;
}

Manifest WalEngine::manifest() const {
    std::lock_guard<std::mutex> lk(mu_);
    return manifest_;
}

std::string WalEngine::format_segment_filename(std::uint64_t generation_id, std::uint64_t seg_num) {
    return "wal-" + std::to_string(generation_id) + "-" + std::to_string(seg_num) + ".log";
}

Status WalEngine::init_fresh(
    FileSystem *fs,
    LocalKeyStore *ks,
    const std::string &data_dir,
    const ugarit_uuid_t &db_uuid,
    const WalConfig &cfg) {
    if (!fs || !ks || data_dir.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid WalEngine::init_fresh args");
    }

    Status st = fs->create_directories(data_dir);
    if (!st.ok()) return st;

    // Defect 1 fix: acquire .ugarit.lock and refuse ALREADY_EXISTS if manifest.json or WAL files exist.
    std::unique_ptr<DirLock> lock;
    st = fs->acquire_data_dir_lock(data_dir, &lock);
    if (!st.ok()) return st;

    bool manifest_exists = false;
    if (fs->exists(data_dir + "/manifest.json", &manifest_exists).ok() && manifest_exists) {
        return Status::Error(
            UGARIT_ERR_ALREADY_EXISTS,
            StatusDetail::NONE,
            "Database already exists in " + data_dir);
    }
    std::vector<std::string> existing;
    if (fs->list_dir(data_dir, &existing).ok()) {
        for (const auto &name : existing) {
            std::uint64_t g = 0, s = 0;
            if (parse_wal_filename(name, &g, &s)) {
                return Status::Error(
                    UGARIT_ERR_ALREADY_EXISTS,
                    StatusDetail::NONE,
                    "WAL segments already exist in " + data_dir);
            }
        }
    }

    KeyRingEntry k1{};
    st = ks->init_fresh(db_uuid, 1ULL, &k1);
    if (!st.ok()) return st;

    for (int s = 0; s < 2; ++s) {
        std::array<std::uint8_t, 64> slot{};
        st = encode_watermark(ks, db_uuid, 1ULL, 0ULL, static_cast<std::uint64_t>(s), 1U, &slot);
        if (!st.ok()) return st;
        const std::string spath = data_dir + "/wal_acked.slot" + std::to_string(s);
        std::unique_ptr<FileHandle> sfh;
        st = fs->open(spath, OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &sfh);
        if (!st.ok()) return st;
        st = sfh->pwrite(0, slot.data(), slot.size());
        if (st.ok()) st = sfh->fsync();
        (void)sfh->close();
        if (!st.ok()) return st;
    }

    const std::string seg_path = data_dir + "/" + format_segment_filename(1ULL, 1ULL);
    const auto hdr = encode_wal_header(db_uuid, 1ULL, 1ULL);
    std::unique_ptr<FileHandle> wfh;
    st = fs->open(seg_path, OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &wfh);
    if (!st.ok()) return st;
    st = wfh->pwrite(0, hdr.data(), hdr.size());
    if (st.ok()) st = wfh->fsync();
    (void)wfh->close();
    if (!st.ok()) return st;

    st = fs->sync_dir(data_dir);
    if (!st.ok()) return st;

    Manifest m{};
    m.format_version = cfg.new_format_version;
    m.db_uuid = db_uuid;
    m.generation_id = 1ULL;
    m.checkpoint_lsn = 0ULL;
    m.clean_shutdown = true;
    m.active_key_id = 1U;
    m.wal_key_ring.push_back(k1);
    return ManifestStore::publish(fs, data_dir, m);
}

Status WalEngine::recover_streaming(
    FileSystem *fs,
    LocalKeyStore *ks,
    const std::string &data_dir,
    const WalConfig &cfg,
    const std::function<Status(WalRecord &&)> &on_record,
    WalRecoveryResult *out_result) {
    if (!fs || !ks || !out_result || data_dir.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid WalEngine::recover args");
    }
    *out_result = WalRecoveryResult{};

    // Row 1: Missing, unreadable, or invalid/corrupt manifest.json (before touching WAL).
    Manifest m{};
    Status st = ManifestStore::load(fs, data_dir, &m);
    if (!st.ok()) {
        return st;
    }

    // Finalize any staged two-phase restore files (.new) belonging to the committed manifest generation.
    {
        bool promoted_ks = false;
        bool promoted_any = false;
        std::vector<std::string> entries;
        if (fs->list_dir(data_dir, &entries).ok()) {
            const std::string gen_str = std::to_string(m.generation_id);
            const std::string wal_prefix = "wal-" + gen_str + "-";
            const std::string ck_prefix = "checkpoint-" + gen_str + "-";
            const std::string pages_name = CheckpointStore::format_pages_filename(m.generation_id);
            const std::string ks_staged = "keystore-" + gen_str + ".dat.new";
            const std::string s0_staged = "wal_acked-" + gen_str + ".slot0.new";
            const std::string s1_staged = "wal_acked-" + gen_str + ".slot1.new";
            for (const auto &name : entries) {
                if (name.size() <= 4 || name.substr(name.size() - 4) != ".new") continue;
                std::string target_base;
                if (name == ks_staged) {
                    target_base = "keystore.dat";
                    promoted_ks = true;
                } else if (name == s0_staged) {
                    target_base = "wal_acked.slot0";
                } else if (name == s1_staged) {
                    target_base = "wal_acked.slot1";
                } else {
                    const std::string base = name.substr(0, name.size() - 4);
                    if (base.rfind(wal_prefix, 0) == 0 || base.rfind(ck_prefix, 0) == 0 || base == pages_name) {
                        target_base = base;
                    }
                }
                if (target_base.empty()) continue;
                Status pst = fs->atomic_replace(data_dir + "/" + name, data_dir + "/" + target_base);
                if (!pst.ok()) return pst;
                promoted_any = true;
            }
        }
        if (promoted_any) {
            Status dst = fs->sync_dir(data_dir);
            if (!dst.ok()) return dst;
        }
        if (promoted_ks || !ks->is_loaded()) {
            st = ks->load();
            if (!st.ok()) return st;
        }
    }

    // Row 2: Verify EVERY wal_key_ring entry in constant time BEFORE reading/truncating any WAL segment.
    st = ks->verify_wal_key_ring(m.db_uuid, m.generation_id, m.wal_key_ring);
    if (!st.ok()) {
        return st;
    }

    GenKeyMapGuard gk_guard;
    for (const auto &entry : m.wal_key_ring) {
        std::array<std::uint8_t, 32> master{};
        st = ks->get_master_key(entry.key_id, &master);
        if (!st.ok()) return st;
        std::array<std::uint8_t, 32> gkey{};
        st = LocalKeyStore::derive_wal_gen_key(master, m.db_uuid, m.generation_id, &gkey);
        ugarit_crypto_cleanse(master.data(), master.size());
        if (!st.ok()) return st;
        gk_guard.keys[entry.key_id] = gkey;
    }
    const auto &gen_keys = gk_guard.keys;

    // Verify dual-slot 64B commit watermarks.
    std::uint64_t watermark_acked_lsn = m.checkpoint_lsn;
    std::uint64_t max_valid_slot_seq = 1ULL;
    if (!cfg.is_standby) {
        bool slot_missing = false;
        int valid_slots = 0;
        std::uint64_t best_acked = 0;
        std::uint64_t best_seq = 0;

        for (int s = 0; s < 2; ++s) {
            const std::string spath = data_dir + "/wal_acked.slot" + std::to_string(s);
            bool ex = false;
            if (!fs->exists(spath, &ex).ok() || !ex) {
                slot_missing = true;
                continue;
            }
            std::vector<std::uint8_t> sbytes;
            if (!read_entire_file(fs, spath, &sbytes).ok() || sbytes.size() != 64U) {
                continue;
            }
            std::uint64_t acked = 0;
            std::uint64_t seq = 0;
            if (verify_watermark(gen_keys, m.db_uuid, m.generation_id, sbytes.data(), &acked, &seq)) {
                ++valid_slots;
                best_acked = std::max(best_acked, acked);
                if (valid_slots == 1 || seq > best_seq) {
                    best_seq = seq;
                }
            }
        }

        if (cfg.durability_mode == DurabilityMode::STRICT_ATTESTED || m.clean_shutdown) {
            if (slot_missing) {
                return Status::Error(
                    UGARIT_ERR_CORRUPTION,
                    StatusDetail::WATERMARK_SLOT_MISSING,
                    "Missing wal_acked.slot{0,1} under strict_attested / clean_shutdown");
            }
            if (valid_slots == 0) {
                return Status::Error(
                    UGARIT_ERR_CORRUPTION,
                    StatusDetail::WATERMARK_BOTH_SLOTS_INVALID,
                    "Both wal_acked.slot0 and wal_acked.slot1 invalid");
            }
            if (m.clean_shutdown && valid_slots != 2) {
                return Status::Error(
                    UGARIT_ERR_CORRUPTION,
                    StatusDetail::WATERMARK_BOTH_SLOTS_INVALID,
                    "Invalid watermark bytes under clean_shutdown == true");
            }
            watermark_acked_lsn = std::max(m.checkpoint_lsn, best_acked);
            max_valid_slot_seq = best_seq;
        } else {
            if (valid_slots > 0) {
                watermark_acked_lsn = std::max(m.checkpoint_lsn, best_acked);
                max_valid_slot_seq = best_seq;
            } else {
                watermark_acked_lsn = m.checkpoint_lsn;
                max_valid_slot_seq = 1ULL;
            }
        }
    }

    // Enumerate WAL segments: ignore older generations (retained history), reject newer generations (Row 3).
    std::vector<std::string> entries;
    st = fs->list_dir(data_dir, &entries);
    if (!st.ok()) return st;

    std::vector<SegmentOnDisk> segs;
    for (const auto &name : entries) {
        std::uint64_t g = 0, s = 0;
        if (!parse_wal_filename(name, &g, &s)) {
            continue;
        }
        if (g < m.generation_id) {
            // Prior-generation WAL retained for lagging standbys / quarantine: ignore during active replay.
            continue;
        }
        if (g > m.generation_id) {
            return Status::Error(
                UGARIT_ERR_STALE_GENERATION,
                StatusDetail::NONE,
                "Future generation WAL segment present: " + name);
        }
        segs.push_back(SegmentOnDisk{g, s, name, data_dir + "/" + name});
    }
    std::sort(segs.begin(), segs.end(), [](const SegmentOnDisk &a, const SegmentOnDisk &b) {
        return a.seg_num < b.seg_num;
    });

    // Build lookup map of sealed segments from manifest.json.
    std::map<std::uint64_t, SealedSegmentInfo> sealed_map;
    for (const auto &s : m.sealed_segments) {
        sealed_map[s.seg_num] = s;
    }

    // Defect 2 fix: every sealed segment with end_lsn > checkpoint_lsn MUST exist on disk!
    std::set<std::uint64_t> present_seg_nums;
    for (const auto &s : segs) {
        present_seg_nums.insert(s.seg_num);
    }
    for (const auto &sealed : m.sealed_segments) {
        if (sealed.end_lsn > m.checkpoint_lsn && present_seg_nums.count(sealed.seg_num) == 0) {
            return Status::Error(
                UGARIT_ERR_CORRUPTION,
                StatusDetail::NONE,
                "Sealed WAL segment missing above checkpoint: seg=" + std::to_string(sealed.seg_num));
        }
    }

    // Row 5: Missing middle WAL segment (sequence gap among active-generation files).
    for (std::size_t idx = 1; idx < segs.size(); ++idx) {
        if (segs[idx].seg_num != segs[idx - 1].seg_num + 1ULL) {
            return Status::Error(
                UGARIT_ERR_CORRUPTION,
                StatusDetail::NONE,
                "Missing middle WAL segment between " + segs[idx - 1].filename + " and " + segs[idx].filename);
        }
    }

    std::uint64_t last_replayed_lsn = m.checkpoint_lsn;
    std::uint64_t max_durable_lsn = std::max(m.checkpoint_lsn, watermark_acked_lsn);
    std::uint64_t prev_durable_through = 0ULL;
    std::uint64_t prev_lsn = 0ULL;
    std::uint64_t total_wal_bytes = 0ULL;
    std::uint64_t final_active_seg = 1ULL;

    // Single-pass read per segment (header + sealed SHA-256 + batch/record replay).
    for (std::size_t sidx = 0; sidx < segs.size(); ++sidx) {
        const bool is_last = (sidx + 1 == segs.size());
        std::vector<std::uint8_t> bytes;
        st = read_entire_file(fs, segs[sidx].full_path, &bytes);
        if (!st.ok()) return st;

        ParsedWalHeader hdr{};
        if (!decode_wal_header(bytes.data(), bytes.size(), &hdr)) {
            if (is_last) {
                bool all_zero_tail = true;
                for (std::size_t k = 64U; k < bytes.size(); ++k) {
                    if (bytes[k] != 0x00U) {
                        all_zero_tail = false;
                        break;
                    }
                }
                if (bytes.size() < 88U || all_zero_tail) {
                    st = fs->remove_file(segs[sidx].full_path);
                    if (!st.ok()) return st;
                    st = fs->sync_dir(data_dir);
                    if (!st.ok()) return st;
                    continue;
                }
            }
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt WAL segment header: " + segs[sidx].filename);
        }

        // Row 3: WAL header db_uuid or generation_id mismatch.
        if (std::memcmp(hdr.db_uuid.bytes, m.db_uuid.bytes, 16) != 0 || hdr.generation_id != m.generation_id) {
            return Status::Error(
                UGARIT_ERR_STALE_GENERATION,
                StatusDetail::NONE,
                "WAL header generation/UUID mismatch in " + segs[sidx].filename);
        }

        // Row 4: Sealed segment SHA-256 verification (single-read, no extra disk read!).
        auto seal_it = sealed_map.find(segs[sidx].seg_num);
        if (seal_it != sealed_map.end()) {
            std::array<std::uint8_t, 32> digest{};
            if (ugarit_crypto_sha256(bytes.data(), bytes.size(), digest.data()) != UGARIT_OK) {
                return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "SHA-256 failed on sealed segment");
            }
            if (to_lower_hex(digest.data(), 32) != seal_it->second.sha256_hex) {
                return Status::Error(
                    UGARIT_ERR_CORRUPTION,
                    StatusDetail::NONE,
                    "Sealed segment SHA-256 mismatch: " + segs[sidx].filename);
            }
        }

        // Defect 2 fix: verify continuity from checkpoint / previous segment.
        if (sidx == 0) {
            if (hdr.base_lsn > m.checkpoint_lsn + 1ULL) {
                return Status::Error(
                    UGARIT_ERR_CORRUPTION,
                    StatusDetail::NONE,
                    "First WAL segment base_lsn exceeds checkpoint_lsn + 1 (missing head segment)");
            }
            prev_lsn = hdr.base_lsn - 1ULL;
        } else {
            if (hdr.base_lsn != prev_lsn + 1ULL) {
                return Status::Error(
                    UGARIT_ERR_CORRUPTION,
                    StatusDetail::NONE,
                    "WAL segment base_lsn discontinuity in " + segs[sidx].filename);
            }
        }

        final_active_seg = segs[sidx].seg_num;

        // Row 7: Trailing empty segment (file_size == 64, valid header CRC) is valid even when clean_shutdown == true.
        if (is_last && bytes.size() == 64U) {
            total_wal_bytes += 64ULL;
            break;
        }

        std::size_t pos = 64U;
        bool hit_invalid_batch = false;

        while (pos < bytes.size()) {
            if (bytes.size() - pos < 40U) {
                hit_invalid_batch = true;
                break;
            }
            const std::uint8_t *bh = bytes.data() + pos;
            if (std::memcmp(bh, BATCH_MAGIC.data(), 4) != 0) {
                hit_invalid_batch = true;
                break;
            }
            const std::uint32_t bflags = read_le32(bh + 4);
            const std::uint64_t first_lsn = read_le64(bh + 8);
            const std::uint64_t dur_through = read_le64(bh + 16);
            const std::uint32_t payload_bytes = read_le32(bh + 24);
            const std::uint32_t key_id = read_le32(bh + 28);

            auto kit = gen_keys.find(key_id);
            if (kit == gen_keys.end()) {
                hit_invalid_batch = true;
                break;
            }
            std::array<std::uint8_t, 8> expected_mac{};
            st = compute_batch_mac(kit->second, m.db_uuid, m.generation_id, bh, expected_mac.data());
            if (!st.ok()) return st;
            if (ugarit_crypto_ct_equal(expected_mac.data(), bh + 32, 8) != 1) {
                hit_invalid_batch = true;
                break;
            }

            if (40ULL + payload_bytes > cfg.max_group_commit_batch_bytes ||
                bytes.size() - pos < 40U + static_cast<std::size_t>(payload_bytes)) {
                hit_invalid_batch = true;
                break;
            }

            const bool is_attestation = ((bflags & WAL_BATCH_FLAG_ATTESTATION) != 0U) && (payload_bytes == 0U);
            if (first_lsn != prev_lsn + 1ULL ||
                dur_through < prev_durable_through ||
                dur_through >= first_lsn ||
                (is_attestation && dur_through != first_lsn - 1ULL)) {
                hit_invalid_batch = true;
                break;
            }

            if (is_attestation) {
                max_durable_lsn = std::max(max_durable_lsn, dur_through);
                prev_durable_through = std::max(prev_durable_through, dur_through);
                pos += 40U;
                continue;
            }

            if (payload_bytes == 0U) {
                hit_invalid_batch = true;
                break;
            }

            std::vector<WalRecord> batch_recs;
            std::size_t rpos = pos + 40U;
            const std::size_t bend = pos + 40U + static_cast<std::size_t>(payload_bytes);
            std::uint64_t expected_rec_lsn = first_lsn;
            bool rec_ok = true;

            while (rpos < bend) {
                if (bend - rpos < 24U) {
                    rec_ok = false;
                    break;
                }
                const std::uint8_t *rh = bytes.data() + rpos;
                if (std::memcmp(rh, REC_MAGIC.data(), 4) != 0) {
                    rec_ok = false;
                    break;
                }
                const std::uint64_t rlsn = read_le64(rh + 4);
                const std::uint32_t rflags = read_le32(rh + 12);
                const std::uint32_t rplen = read_le32(rh + 16);
                const std::uint32_t rhcrc = read_le32(rh + 20);

                if (rlsn != expected_rec_lsn || rplen < 12U || rplen > cfg.max_record_bytes ||
                    bend - rpos < 24U + static_cast<std::size_t>(rplen) + 4U) {
                    rec_ok = false;
                    break;
                }

                std::array<std::uint8_t, 28> crc_hdr_in{};
                write_le64(crc_hdr_in.data(), m.generation_id);
                std::memcpy(crc_hdr_in.data() + 8, rh, 20);
                if (ugarit_crc32c(0U, crc_hdr_in.data(), crc_hdr_in.size()) != rhcrc) {
                    rec_ok = false;
                    break;
                }

                const std::uint8_t *rpayload = rh + 24;
                const std::uint32_t rpcrc = read_le32(rpayload + rplen);
                std::array<std::uint8_t, 16> gen_lsn_le{};
                write_le64(gen_lsn_le.data(), m.generation_id);
                write_le64(gen_lsn_le.data() + 8, rlsn);
                std::uint32_t actual_pcrc = ugarit_crc32c(0U, gen_lsn_le.data(), 16);
                actual_pcrc = ugarit_crc32c(actual_pcrc, rpayload, rplen);
                if (actual_pcrc != rpcrc) {
                    rec_ok = false;
                    break;
                }

                WalRecord rec{};
                rec.lsn = rlsn;
                rec.type = static_cast<WalRecordType>(read_le16(rpayload));
                rec.tx_id = read_le64(rpayload + 4);
                rec.flags = rflags;
                rec.body.assign(rpayload + 12, rpayload + rplen);
                batch_recs.push_back(std::move(rec));

                ++expected_rec_lsn;
                rpos += 24U + static_cast<std::size_t>(rplen) + 4U;
            }

            if (!rec_ok || rpos != bend || batch_recs.empty()) {
                hit_invalid_batch = true;
                break;
            }

            max_durable_lsn = std::max(max_durable_lsn, dur_through);
            prev_durable_through = std::max(prev_durable_through, dur_through);
            prev_lsn = batch_recs.back().lsn;
            last_replayed_lsn = std::max(last_replayed_lsn, prev_lsn);
            for (auto &rec : batch_recs) {
                // Defect 6 fix: skip records at or below checkpoint_lsn.
                if (rec.lsn > m.checkpoint_lsn && on_record) {
                    st = on_record(std::move(rec));
                    if (!st.ok()) return st;
                }
            }
            pos = bend;
        }

        // Row 6: Invalid bytes in any earlier rolled segment -> CORRUPTION (5).
        if (!is_last) {
            if (hit_invalid_batch || pos != bytes.size()) {
                return Status::Error(
                    UGARIT_ERR_CORRUPTION,
                    StatusDetail::NONE,
                    "Invalid bytes in earlier rolled WAL segment: " + segs[sidx].filename);
            }
            total_wal_bytes += bytes.size();
            continue;
        }

        // Relaxed MAC forward scan capped at min(EOF, pos + W) (Row 12 catches (EOF - pos) > W).
        const std::size_t scan_limit = std::min(
            bytes.size(),
            pos + static_cast<std::size_t>(cfg.max_group_commit_batch_bytes));
        for (std::size_t scan = pos; scan + 40U <= scan_limit; ++scan) {
            const std::uint8_t *bh = bytes.data() + scan;
            if (std::memcmp(bh, BATCH_MAGIC.data(), 4) != 0) {
                continue;
            }
            const std::uint64_t flsn = read_le64(bh + 8);
            const std::uint64_t dthrough = read_le64(bh + 16);
            const std::uint32_t kid = read_le32(bh + 28);
            auto kit = gen_keys.find(kid);
            if (kit == gen_keys.end() || dthrough >= flsn) {
                continue;
            }
            std::array<std::uint8_t, 8> expected_mac{};
            st = compute_batch_mac(kit->second, m.db_uuid, m.generation_id, bh, expected_mac.data());
            if (!st.ok()) return st;
            if (ugarit_crypto_ct_equal(expected_mac.data(), bh + 32, 8) == 1) {
                max_durable_lsn = std::max(max_durable_lsn, dthrough);
            }
        }

        const std::uint64_t expected_lsn = prev_lsn + 1ULL;
        const std::size_t tail_bytes = bytes.size() - pos;

        if (hit_invalid_batch && m.clean_shutdown) {
            return Status::Error(
                UGARIT_ERR_CORRUPTION,
                StatusDetail::NONE,
                "Post-clean-shutdown WAL corruption at offset " + std::to_string(pos));
        }
        if (hit_invalid_batch && expected_lsn <= max_durable_lsn) {
            return Status::Error(
                UGARIT_ERR_CORRUPTION,
                StatusDetail::NONE,
                "Acknowledged batch damaged at expected_lsn=" + std::to_string(expected_lsn));
        }
        if (!hit_invalid_batch && pos == bytes.size() && last_replayed_lsn < max_durable_lsn) {
            return Status::Error(
                UGARIT_ERR_CORRUPTION,
                StatusDetail::NONE,
                "WAL shorter than max_durable_lsn (acknowledged commits missing)");
        }
        if (hit_invalid_batch && tail_bytes > cfg.max_group_commit_batch_bytes) {
            return Status::Error(
                UGARIT_ERR_CORRUPTION,
                StatusDetail::NONE,
                "Invalid WAL tail exceeds bounded window W");
        }
        if (hit_invalid_batch) {
            std::unique_ptr<FileHandle> tfh;
            st = fs->open(segs[sidx].full_path, OpenOptions{.read = true, .write = true}, &tfh);
            if (!st.ok()) return st;
            st = tfh->truncate(pos);
            if (st.ok()) st = tfh->fsync();
            (void)tfh->close();
            if (!st.ok()) return st;
            out_result->truncated_bytes = tail_bytes;
            total_wal_bytes += pos;
        } else {
            total_wal_bytes += bytes.size();
        }
    }

    if (last_replayed_lsn < max_durable_lsn) {
        return Status::Error(
            UGARIT_ERR_CORRUPTION,
            StatusDetail::NONE,
            "WAL missing final segment(s): last_replayed_lsn < max_durable_lsn");
    }

    out_result->manifest = std::move(m);
    out_result->last_replayed_lsn = last_replayed_lsn;
    out_result->max_durable_lsn = max_durable_lsn;
    out_result->next_slot_seq = max_valid_slot_seq + 1ULL;
    out_result->active_seg_num = final_active_seg;
    out_result->total_wal_bytes = total_wal_bytes;
    return Status::Ok();
}

Status WalEngine::recover(
    FileSystem *fs,
    LocalKeyStore *ks,
    const std::string &data_dir,
    const WalConfig &cfg,
    WalRecoveryResult *out_result) {
    if (!out_result) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_result");
    }
    std::vector<WalRecord> collected;
    Status st = recover_streaming(
        fs,
        ks,
        data_dir,
        cfg,
        [&](WalRecord &&rec) -> Status {
            collected.push_back(std::move(rec));
            return Status::Ok();
        },
        out_result);
    if (st.ok()) {
        out_result->records = std::move(collected);
    }
    return st;
}

Status WalEngine::open(
    FileSystem *fs,
    LocalKeyStore *ks,
    const std::string &data_dir,
    const WalConfig &cfg,
    WalRecoveryResult *out_recovery) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!fs || !ks || data_dir.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid WalEngine::open args");
    }
    if (open_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "WalEngine already open");
    }

    std::unique_ptr<DirLock> lock;
    Status st = fs->acquire_data_dir_lock(data_dir, &lock);
    if (!st.ok()) return st;

    WalRecoveryResult rec{};
    std::vector<WalRecord> collected;
    st = recover_streaming(
        fs,
        ks,
        data_dir,
        cfg,
        [&](WalRecord &&r) -> Status {
            collected.push_back(std::move(r));
            return Status::Ok();
        },
        &rec);
    if (!st.ok()) {
        (void)lock->release();
        return st;
    }
    rec.records = std::move(collected);

    Manifest m = rec.manifest;
    if (!cfg.is_standby && m.clean_shutdown) {
        m.clean_shutdown = false;
        st = ManifestStore::publish(fs, data_dir, m);
        if (!st.ok()) {
            (void)lock->release();
            return st;
        }
    }

    fs_ = fs;
    ks_ = ks;
    data_dir_ = data_dir;
    cfg_ = cfg;
    manifest_ = std::move(m);
    dir_lock_ = std::move(lock);
    last_lsn_ = rec.last_replayed_lsn;
    synced_lsn_ = last_lsn_;
    unsynced_bytes_ = 0U;
    next_slot_seq_ = rec.next_slot_seq;
    total_wal_bytes_ = rec.total_wal_bytes;
    active_seg_num_ = rec.active_seg_num;
    poisoned_ = false;

    // Defect 3 fix: if last segment is already sealed in manifest, roll to k+1 instead of appending to sealed k!
    bool last_is_sealed = false;
    for (const auto &s : manifest_.sealed_segments) {
        if (s.seg_num == active_seg_num_) {
            last_is_sealed = true;
            break;
        }
    }
    if (last_is_sealed) {
        ++active_seg_num_;
        st = open_or_create_segment_locked(active_seg_num_, last_lsn_ + 1ULL, true);
    } else {
        const std::string seg_path = data_dir_ + "/" + format_segment_filename(manifest_.generation_id, active_seg_num_);
        bool seg_exists = false;
        (void)fs_->exists(seg_path, &seg_exists);
        st = open_or_create_segment_locked(active_seg_num_, last_lsn_ + 1ULL, !seg_exists);
    }
    if (!st.ok()) {
        (void)dir_lock_->release();
        dir_lock_.reset();
        return st;
    }

    // Open persistent watermark slot handles once.
    if (!cfg_.is_standby) {
        for (int s = 0; s < 2; ++s) {
            const std::string spath = data_dir_ + "/wal_acked.slot" + std::to_string(s);
            st = fs_->open(spath, OpenOptions{.read = true, .write = true}, &slot_handles_[s]);
            if (!st.ok()) {
                for (int k = 0; k < s; ++k) {
                    (void)slot_handles_[k]->close();
                    slot_handles_[k].reset();
                }
                (void)seg_handle_->close();
                seg_handle_.reset();
                reset_seg_sha_locked();
                (void)dir_lock_->release();
                dir_lock_.reset();
                return st;
            }
        }
    }

    open_ = true;
    if (out_recovery) {
        *out_recovery = std::move(rec);
    }
    return Status::Ok();
}

Status WalEngine::open_or_create_segment_locked(
    std::uint64_t seg_num,
    std::uint64_t base_lsn,
    bool create_new) {
    reset_seg_sha_locked();
    if (ugarit_sha256_init(&seg_sha_ctx_) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Failed initializing segment SHA-256");
    }

    const std::string path = data_dir_ + "/" + format_segment_filename(manifest_.generation_id, seg_num);
    if (create_new) {
        std::unique_ptr<FileHandle> fh;
        Status st = fs_->open(path, OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &fh);
        if (!st.ok()) {
            reset_seg_sha_locked();
            return st;
        }
        const auto hdr = encode_wal_header(manifest_.db_uuid, manifest_.generation_id, base_lsn);
        st = fh->pwrite(0, hdr.data(), hdr.size());
        if (st.ok()) st = fh->fsync();
        if (st.ok()) st = fs_->sync_dir(data_dir_);
        if (!st.ok()) {
            (void)fh->close();
            reset_seg_sha_locked();
            return st;
        }
        (void)ugarit_sha256_update(seg_sha_ctx_, hdr.data(), hdr.size());
        if (seg_handle_) {
            (void)seg_handle_->close();
        }
        seg_handle_ = std::move(fh);
        active_seg_base_lsn_ = base_lsn;
        active_seg_size_ = 64ULL;
        total_wal_bytes_ += 64ULL;
        return Status::Ok();
    }

    std::unique_ptr<FileHandle> fh;
    Status st = fs_->open(path, OpenOptions{.read = true, .write = true}, &fh);
    if (!st.ok()) {
        reset_seg_sha_locked();
        return st;
    }
    std::uint64_t sz = 0;
    st = fh->file_size(&sz);
    if (!st.ok() || sz < 64ULL) {
        (void)fh->close();
        reset_seg_sha_locked();
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid active segment size");
    }
    std::vector<std::uint8_t> existing(static_cast<std::size_t>(sz));
    std::size_t got = 0;
    st = fh->pread(0, existing.data(), existing.size(), &got);
    ParsedWalHeader ph{};
    if (!st.ok() || got != existing.size() || !decode_wal_header(existing.data(), existing.size(), &ph)) {
        (void)fh->close();
        reset_seg_sha_locked();
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid active segment header");
    }
    (void)ugarit_sha256_update(seg_sha_ctx_, existing.data(), existing.size());
    if (seg_handle_) {
        (void)seg_handle_->close();
    }
    seg_handle_ = std::move(fh);
    active_seg_base_lsn_ = ph.base_lsn;
    active_seg_size_ = sz;
    return Status::Ok();
}

Status WalEngine::write_watermark_slot_locked(std::uint64_t acked_lsn) {
    const std::uint64_t seq = next_slot_seq_;
    const std::size_t slot_idx = static_cast<std::size_t>(seq & 1ULL);
    if (!slot_handles_[slot_idx]) {
        poisoned_ = true;
        return Status::Error(UGARIT_ERR_POISONED, StatusDetail::OUTCOME_UNKNOWN, "Watermark slot handle missing: WAL poisoned");
    }
    std::array<std::uint8_t, 64> slot{};
    Status st = encode_watermark(
        ks_,
        manifest_.db_uuid,
        manifest_.generation_id,
        acked_lsn,
        seq,
        manifest_.active_key_id,
        &slot);
    if (!st.ok()) {
        poisoned_ = true;
        return Status::Error(UGARIT_ERR_POISONED, StatusDetail::OUTCOME_UNKNOWN, "Watermark encode failed: WAL poisoned");
    }

    st = slot_handles_[slot_idx]->pwrite(0, slot.data(), slot.size());
    if (st.ok()) st = slot_handles_[slot_idx]->fsync();
    if (!st.ok()) {
        poisoned_ = true;
        return Status::Error(UGARIT_ERR_POISONED, StatusDetail::OUTCOME_UNKNOWN, "Watermark slot fsync failed: WAL poisoned");
    }
    ++next_slot_seq_;
    return Status::Ok();
}

Status WalEngine::append_batch(
    const std::vector<WalRecordInput> &records,
    std::uint64_t *out_last_lsn,
    bool sync) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!open_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "WalEngine not open");
    }
    if (poisoned_ || !seg_handle_) {
        poisoned_ = true;
        return Status::Error(UGARIT_ERR_POISONED, StatusDetail::NONE, "WAL handle poisoned");
    }
    if (records.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Empty WAL batch");
    }

    std::size_t payload_bytes = 0;
    for (const auto &r : records) {
        const std::size_t rplen = 12U + r.body.size();
        if (rplen > cfg_.max_record_bytes) {
            return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE, "Record exceeds max_record_bytes");
        }
        payload_bytes += 24U + rplen + 4U;
    }
    if (40U + payload_bytes > cfg_.max_group_commit_batch_bytes) {
        return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE, "Batch exceeds max_group_commit_batch_bytes");
    }

    if (active_seg_size_ > 64ULL && active_seg_size_ + 40ULL + payload_bytes > cfg_.wal_segment_size_bytes) {
        Status rst = seal_active_segment_locked();
        if (!rst.ok()) return rst;
    }
    // Recovery accepts a damaged end only up to the size of one batch.
    if (unsynced_bytes_ != 0U && unsynced_bytes_ + 40ULL + payload_bytes > cfg_.max_group_commit_batch_bytes) {
        Status sst = sync_locked();
        if (!sst.ok()) return sst;
    }

    // Defect 7 fix: O(1) incremental total WAL byte cap check.
    if (total_wal_bytes_ + 40ULL + payload_bytes > cfg_.max_total_wal_bytes) {
        return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE, "max_total_wal_bytes exceeded");
    }

    const std::uint64_t first_lsn = last_lsn_ + 1ULL;
    const std::uint64_t dur_through = synced_lsn_;

    std::array<std::uint8_t, 32> master{};
    Status st = ks_->get_master_key(manifest_.active_key_id, &master);
    if (!st.ok()) return st;
    std::array<std::uint8_t, 32> gen_key{};
    st = LocalKeyStore::derive_wal_gen_key(master, manifest_.db_uuid, manifest_.generation_id, &gen_key);
    ugarit_crypto_cleanse(master.data(), master.size());
    if (!st.ok()) return st;

    std::vector<std::uint8_t> batch_buf(40U + payload_bytes, 0);
    std::memcpy(batch_buf.data(), BATCH_MAGIC.data(), 4);
    write_le32(batch_buf.data() + 4, 0U);
    write_le64(batch_buf.data() + 8, first_lsn);
    write_le64(batch_buf.data() + 16, dur_through);
    write_le32(batch_buf.data() + 24, static_cast<std::uint32_t>(payload_bytes));
    write_le32(batch_buf.data() + 28, manifest_.active_key_id);
    st = compute_batch_mac(gen_key, manifest_.db_uuid, manifest_.generation_id, batch_buf.data(), batch_buf.data() + 32);
    ugarit_crypto_cleanse(gen_key.data(), gen_key.size());
    if (!st.ok()) return st;

    std::size_t off = 40U;
    std::uint64_t cur_lsn = first_lsn;
    for (const auto &r : records) {
        const std::uint32_t rplen = static_cast<std::uint32_t>(12U + r.body.size());
        std::uint8_t *rh = batch_buf.data() + off;
        std::memcpy(rh, REC_MAGIC.data(), 4);
        write_le64(rh + 4, cur_lsn);
        write_le32(rh + 12, r.flags);
        write_le32(rh + 16, rplen);

        std::array<std::uint8_t, 28> crc_hdr_in{};
        write_le64(crc_hdr_in.data(), manifest_.generation_id);
        std::memcpy(crc_hdr_in.data() + 8, rh, 20);
        write_le32(rh + 20, ugarit_crc32c(0U, crc_hdr_in.data(), crc_hdr_in.size()));

        std::uint8_t *rp = rh + 24;
        write_le16(rp, static_cast<std::uint16_t>(r.type));
        write_le16(rp + 2, 0U);
        write_le64(rp + 4, r.tx_id);
        if (!r.body.empty()) {
            std::memcpy(rp + 12, r.body.data(), r.body.size());
        }

        std::array<std::uint8_t, 16> gen_lsn_le{};
        write_le64(gen_lsn_le.data(), manifest_.generation_id);
        write_le64(gen_lsn_le.data() + 8, cur_lsn);
        std::uint32_t pcrc = ugarit_crc32c(0U, gen_lsn_le.data(), 16);
        pcrc = ugarit_crc32c(pcrc, rp, rplen);
        write_le32(rp + rplen, pcrc);

        off += 24U + static_cast<std::size_t>(rplen) + 4U;
        ++cur_lsn;
    }

    // Step (1): write batch and fsync WAL.
    st = seg_handle_->pwrite(active_seg_size_, batch_buf.data(), batch_buf.size());
    if (!st.ok()) {
        poisoned_ = true;
        return Status::Error(UGARIT_ERR_POISONED, StatusDetail::OUTCOME_UNKNOWN, "WAL write/fsync failed: poisoned");
    }

    if (seg_sha_ctx_) {
        (void)ugarit_sha256_update(seg_sha_ctx_, batch_buf.data(), batch_buf.size());
    }
    active_seg_size_ += batch_buf.size();
    total_wal_bytes_ += batch_buf.size();
    last_lsn_ = cur_lsn - 1ULL;
    unsynced_bytes_ += batch_buf.size();
    if (sync) {
        st = sync_locked();
        if (!st.ok()) return st;
    }

    // Step (3): acknowledge commit.
    if (out_last_lsn) {
        *out_last_lsn = last_lsn_;
    }
    return Status::Ok();
}

Status WalEngine::sync() {
    std::lock_guard<std::mutex> lk(mu_);
    if (!open_ || poisoned_ || !seg_handle_) {
        return Status::Error(UGARIT_ERR_POISONED, StatusDetail::NONE, "WAL not open");
    }
    return sync_locked();
}

Status WalEngine::sync_locked() {
    if (synced_lsn_ == last_lsn_) return Status::Ok();
    if (!seg_handle_->fsync().ok()) {
        poisoned_ = true;
        return Status::Error(UGARIT_ERR_POISONED, StatusDetail::OUTCOME_UNKNOWN, "WAL write/fsync failed: poisoned");
    }
    // Step (2): under strict_attested, write & fsync 64B watermark BEFORE acknowledging commit to caller.
    if (cfg_.durability_mode == DurabilityMode::STRICT_ATTESTED && !cfg_.is_standby) {
        const Status st = write_watermark_slot_locked(last_lsn_);
        if (!st.ok()) return st;
    }
    synced_lsn_ = last_lsn_;
    unsynced_bytes_ = 0U;
    return Status::Ok();
}

Status WalEngine::write_attestation_batch() {
    std::lock_guard<std::mutex> lk(mu_);
    return write_attestation_batch_locked();
}

Status WalEngine::write_attestation_batch_locked() {
    if (!open_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "WalEngine not open");
    }
    if (poisoned_ || !seg_handle_) {
        poisoned_ = true;
        return Status::Error(UGARIT_ERR_POISONED, StatusDetail::NONE, "WAL poisoned");
    }
    if (const Status synced = sync_locked(); !synced.ok()) return synced;
    const std::uint64_t first_lsn = last_lsn_ + 1ULL;
    const std::uint64_t dur_through = last_lsn_;

    std::array<std::uint8_t, 32> master{};
    Status st = ks_->get_master_key(manifest_.active_key_id, &master);
    if (!st.ok()) return st;
    std::array<std::uint8_t, 32> gen_key{};
    st = LocalKeyStore::derive_wal_gen_key(master, manifest_.db_uuid, manifest_.generation_id, &gen_key);
    ugarit_crypto_cleanse(master.data(), master.size());
    if (!st.ok()) return st;

    std::array<std::uint8_t, 40> att{};
    std::memcpy(att.data(), BATCH_MAGIC.data(), 4);
    write_le32(att.data() + 4, WAL_BATCH_FLAG_ATTESTATION);
    write_le64(att.data() + 8, first_lsn);
    write_le64(att.data() + 16, dur_through);
    write_le32(att.data() + 24, 0U);
    write_le32(att.data() + 28, manifest_.active_key_id);
    st = compute_batch_mac(gen_key, manifest_.db_uuid, manifest_.generation_id, att.data(), att.data() + 32);
    ugarit_crypto_cleanse(gen_key.data(), gen_key.size());
    if (!st.ok()) return st;

    st = seg_handle_->pwrite(active_seg_size_, att.data(), att.size());
    if (st.ok()) st = seg_handle_->fsync();
    if (!st.ok()) {
        poisoned_ = true;
        return Status::Error(UGARIT_ERR_POISONED, StatusDetail::NONE, "Attestation fsync failed: WAL poisoned");
    }
    if (seg_sha_ctx_) {
        (void)ugarit_sha256_update(seg_sha_ctx_, att.data(), att.size());
    }
    active_seg_size_ += att.size();
    total_wal_bytes_ += att.size();
    return Status::Ok();
}

Status WalEngine::publish_locked(const Manifest &next) {
    Status st = ManifestStore::publish(fs_, data_dir_, next);
    if (st.ok()) return st;
    // If the new manifest is there although it failed, nobody knows which one a power failure
    // leaves. So nothing may be written that only one of them allows.
    Manifest stored;
    if (!ManifestStore::load(fs_, data_dir_, &stored).ok() || ManifestStore::to_json(stored) != ManifestStore::to_json(manifest_)) {
        poisoned_ = true;
    }
    return st;
}

Status WalEngine::rotate_active_key(std::uint32_t *out_new_key_id) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!open_ || poisoned_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "WalEngine not open or poisoned");
    }
    KeyRingEntry new_entry{};
    Status st = ks_->rotate_wal_key(manifest_.db_uuid, manifest_.generation_id, &new_entry);
    if (!st.ok()) return st;

    Manifest next_m = manifest_;
    next_m.wal_key_ring.push_back(new_entry);
    next_m.active_key_id = new_entry.key_id;
    st = publish_locked(next_m);
    if (!st.ok()) return st;

    manifest_ = std::move(next_m);
    // Rotation is durably published in manifest; best-effort mark_key_published must not fail the rotation.
    (void)ks_->mark_key_published(new_entry.key_id);

    if (out_new_key_id) {
        *out_new_key_id = new_entry.key_id;
    }
    return Status::Ok();
}

Status WalEngine::retire_old_keys() {
    std::lock_guard<std::mutex> lk(mu_);
    if (!open_ || poisoned_) {
        return Status::Error(UGARIT_ERR_POISONED, StatusDetail::NONE, "WAL not open");
    }
    // The manifest first: it must not name a key that is gone.
    Manifest next_m = manifest_;
    const auto active = manifest_.active_key_id;
    if (std::erase_if(next_m.wal_key_ring, [&](const KeyRingEntry &entry) { return entry.key_id != active; }) != 0U) {
        const Status st = publish_locked(next_m);
        if (!st.ok()) return st;
        manifest_ = std::move(next_m);
    }
    return ks_->prune_retired_keys(active, {active});
}

Status WalEngine::seal_active_segment() {
    std::lock_guard<std::mutex> lk(mu_);
    if (open_ && !poisoned_ && last_lsn_ < active_seg_base_lsn_) {
        return Status::Ok();
    }
    return seal_active_segment_locked();
}

Status WalEngine::forget_sealed_segments(std::uint64_t last_seg_num) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!open_ || poisoned_) {
        return Status::Error(UGARIT_ERR_POISONED, StatusDetail::NONE, "WAL not open");
    }
    Manifest next_m = manifest_;
    const auto removed = std::erase_if(next_m.sealed_segments, [&](const SealedSegmentInfo &s) {
        return s.seg_num <= last_seg_num && s.end_lsn <= next_m.checkpoint_lsn;
    });
    if (removed == 0U) return Status::Ok();
    Status st = publish_locked(next_m);
    if (!st.ok()) return st;
    manifest_ = std::move(next_m);
    // The limit is about the files that are there.
    std::uint64_t total = active_seg_size_;
    for (const auto &s : manifest_.sealed_segments) {
        std::unique_ptr<FileHandle> file;
        std::uint64_t size = 0;
        const std::string path = data_dir_ + "/" + format_segment_filename(manifest_.generation_id, s.seg_num);
        if (!fs_->open(path, OpenOptions{.read = true}, &file).ok()) continue;
        if (file->file_size(&size).ok()) total += size;
        (void)file->close();
    }
    total_wal_bytes_ = total;
    return Status::Ok();
}

std::vector<std::uint64_t> WalEngine::segment_starts() const {
    const std::lock_guard<std::mutex> lk(mu_);
    std::vector<std::uint64_t> out;
    for (const auto &s : manifest_.sealed_segments) out.push_back(s.base_lsn);
    if (open_) out.push_back(active_seg_base_lsn_);
    std::sort(out.begin(), out.end());
    return out;
}

Status WalEngine::seal_active_segment_locked() {
    if (!open_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "WalEngine not open");
    }
    if (poisoned_ || !seg_handle_) {
        poisoned_ = true;
        return Status::Error(UGARIT_ERR_POISONED, StatusDetail::NONE, "WAL poisoned");
    }

    // Defect 4 fix: keep seg_handle_ open until fsync, SHA-256 finalization, and manifest publish all succeed!
    Status st = seg_handle_->fsync();
    if (st.ok()) st = sync_locked();
    if (!st.ok()) {
        poisoned_ = true;
        return Status::Error(UGARIT_ERR_POISONED, StatusDetail::NONE, "Seal fsync failed");
    }

    std::array<std::uint8_t, 32> digest{};
    if (seg_sha_ctx_ != nullptr) {
        if (ugarit_sha256_final(seg_sha_ctx_, digest.data()) != UGARIT_OK) {
            return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Incremental SHA-256 final failed");
        }
        reset_seg_sha_locked();
    } else {
        const std::string cur_path = data_dir_ + "/" + format_segment_filename(manifest_.generation_id, active_seg_num_);
        std::vector<std::uint8_t> bytes;
        st = read_entire_file(fs_, cur_path, &bytes);
        if (!st.ok()) return st;
        if (ugarit_crypto_sha256(bytes.data(), bytes.size(), digest.data()) != UGARIT_OK) {
            return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "SHA-256 failed sealing segment");
        }
    }

    Manifest next_m = manifest_;
    next_m.sealed_segments.push_back(SealedSegmentInfo{
        active_seg_num_,
        active_seg_base_lsn_,
        last_lsn_,
        to_lower_hex(digest.data(), 32),
    });
    st = ManifestStore::publish(fs_, data_dir_, next_m);
    if (!st.ok()) {
        // Re-seed seg_sha_ctx_ or mark poisoned so handle remains valid/consistent.
        poisoned_ = true;
        return st;
    }
    manifest_ = std::move(next_m);

    // Close old segment handle ONLY after manifest publish succeeds, then open seg + 1.
    (void)seg_handle_->close();
    seg_handle_.reset();

    const std::uint64_t next_seg = active_seg_num_ + 1ULL;
    st = open_or_create_segment_locked(next_seg, last_lsn_ + 1ULL, true);
    if (!st.ok()) {
        poisoned_ = true;
        return Status::Error(UGARIT_ERR_POISONED, StatusDetail::NONE, "Failed creating rolled segment: " + st.message);
    }
    active_seg_num_ = next_seg;
    return Status::Ok();
}

Status WalEngine::record_checkpoint(std::uint64_t checkpoint_lsn, const std::string &checkpoint_sha256,
                                    std::uint32_t format_version) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!open_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "WalEngine not open");
    }
    if (poisoned_) {
        return Status::Error(UGARIT_ERR_POISONED, StatusDetail::NONE, "WAL poisoned");
    }
    if (checkpoint_lsn < manifest_.checkpoint_lsn) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "Checkpoint LSN precedes current manifest checkpoint");
    }
    if (checkpoint_lsn > last_lsn_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "Checkpoint LSN exceeds WAL last_lsn");
    }
    if (checkpoint_lsn == manifest_.checkpoint_lsn) {
        return Status::Ok();
    }
    Manifest next_m = manifest_;
    next_m.checkpoint_lsn = checkpoint_lsn;
    if (!checkpoint_sha256.empty()) {
        next_m.checkpoint_sha256 = checkpoint_sha256;
    }
    if (format_version != 0U) next_m.format_version = format_version;
    Status st = publish_locked(next_m);
    if (!st.ok()) return st;
    manifest_ = std::move(next_m);
    return Status::Ok();
}

Status WalReader::next(std::vector<WalRecord> *out_records) {
    out_records->clear();
    const auto damaged = [] { return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "A file of the log is damaged"); };
    for (;;) {
        std::uint64_t generation = 0, end = 0, limit = 0;
        bool sealed = false;
        std::string path;
        {
            const std::lock_guard<std::mutex> lk(wal_.mu_);
            if (!wal_.open_) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The log is closed");
            if (next_lsn_ > wal_.synced_lsn_) return Status::Ok();
            generation = wal_.manifest_.generation_id;
            std::uint64_t number = segment_;
            const auto &closed = wal_.manifest_.sealed_segments;
            if (number == 0U) {
                const auto it = std::find_if(closed.begin(), closed.end(), [&](const auto &s) { return next_lsn_ >= s.base_lsn && next_lsn_ <= s.end_lsn; });
                number = it != closed.end() ? it->seg_num : next_lsn_ >= wal_.active_seg_base_lsn_ ? wal_.active_seg_num_ : 0U;
                if (number == 0U) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "The log does not go back so far");
            }
            sealed = number != wal_.active_seg_num_;
            limit = wal_.cfg_.max_group_commit_batch_bytes;
            if (!sealed) end = wal_.active_seg_size_;
            if (!file_) {
                path = wal_.data_dir_ + "/" + WalEngine::format_segment_filename(generation, number);
                Status st = wal_.fs_->open(path, OpenOptions{.read = true}, &file_);
                if (!st.ok()) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "The log does not go back so far");
                segment_ = number;
                at_ = 64U;
            }
        }
        if (sealed) {
            const Status st = file_->file_size(&end);
            if (!st.ok()) return st;
        }
        if (at_ >= end) {
            if (!sealed) return Status::Ok();
            (void)file_->close();
            file_.reset();
            ++segment_; // Files of the log have no gaps. The next one is there or was removed.
            continue;
        }
        std::array<std::uint8_t, 40> head{};
        std::size_t got = 0;
        Status st = file_->pread(at_, head.data(), head.size(), &got);
        if (!st.ok()) return st;
        const std::uint32_t payload = read_le32(head.data() + 24);
        if (got != head.size() || std::memcmp(head.data(), BATCH_MAGIC.data(), 4) != 0 || payload + 40ULL > limit) return damaged();
        std::vector<std::uint8_t> bytes(payload);
        if (payload != 0U) {
            st = file_->pread(at_ + 40U, bytes.data(), bytes.size(), &got);
            if (!st.ok()) return st;
            if (got != bytes.size()) return damaged();
        }
        at_ += 40U + payload;
        for (std::size_t pos = 0; pos < bytes.size();) {
            const std::uint8_t *rh = bytes.data() + pos;
            if (bytes.size() - pos < 40U || std::memcmp(rh, REC_MAGIC.data(), 4) != 0) return damaged();
            const std::uint32_t rplen = read_le32(rh + 16);
            if (rplen < 12U || bytes.size() - pos < 28ULL + rplen) return damaged();
            WalRecord record;
            record.lsn = read_le64(rh + 4);
            std::array<std::uint8_t, 16> place{};
            write_le64(place.data(), generation);
            write_le64(place.data() + 8, record.lsn);
            if (ugarit_crc32c(ugarit_crc32c(0U, place.data(), place.size()), rh + 24, rplen) != read_le32(rh + 24 + rplen)) return damaged();
            record.type = static_cast<WalRecordType>(read_le16(rh + 24));
            record.tx_id = read_le64(rh + 28);
            record.body.assign(rh + 36, rh + 24 + rplen);
            pos += 28U + static_cast<std::size_t>(rplen);
            if (record.lsn < next_lsn_) continue;
            next_lsn_ = record.lsn + 1U;
            out_records->push_back(std::move(record));
        }
        if (!out_records->empty()) return Status::Ok();
    }
}

std::uint32_t WalEngine::max_batch_bytes() const {
    std::lock_guard<std::mutex> lk(mu_);
    return cfg_.max_group_commit_batch_bytes;
}

Status WalEngine::clean_shutdown() {
    std::lock_guard<std::mutex> lk(mu_);
    if (!open_) {
        return Status::Ok();
    }
    Status st = write_attestation_batch_locked();
    if (!st.ok()) return st;

    Manifest next_m = manifest_;
    next_m.clean_shutdown = true;
    st = ManifestStore::publish(fs_, data_dir_, next_m);
    if (!st.ok()) return st;
    manifest_ = std::move(next_m);

    reset_seg_sha_locked();
    for (auto &sh : slot_handles_) {
        if (sh) {
            (void)sh->close();
            sh.reset();
        }
    }
    if (seg_handle_) {
        (void)seg_handle_->close();
        seg_handle_.reset();
    }
    if (dir_lock_) {
        (void)dir_lock_->release();
        dir_lock_.reset();
    }
    open_ = false;
    return Status::Ok();
}

} // namespace ugarit::framework

#include "ugarit/framework/storage_engine.hpp"
#include "ugarit/framework/crypto_openssl.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <ctime>
#include <filesystem>
#include <limits>
#include <system_error>
#include <thread>
#include <unordered_set>
#include <vector>

namespace ugarit::framework {

namespace {

std::uint64_t resolve_epoch_s(std::uint64_t now_epoch_s) noexcept {
    if (now_epoch_s != 0U) {
        return now_epoch_s;
    }
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const auto secs = std::chrono::duration_cast<std::chrono::seconds>(now).count();
    return secs > 0 ? static_cast<std::uint64_t>(secs) : 1ULL;
}

constexpr const char *backup_note = "backup.state"; // The time and the code of the last backup

class LeaseGuard {
public:
    LeaseGuard(framework::CheckpointLeaseManager *mgr, std::uint64_t lease_id) noexcept
        : mgr_(mgr), lease_id_(lease_id) {}
    ~LeaseGuard() {
        if (mgr_ != nullptr && lease_id_ != 0U) {
            (void)mgr_->release_lease(lease_id_);
        }
    }
    LeaseGuard(const LeaseGuard &) = delete;
    LeaseGuard &operator=(const LeaseGuard &) = delete;

private:
    framework::CheckpointLeaseManager *mgr_;
    std::uint64_t lease_id_;
};

} // namespace

bool StorageEngine::is_inside(const std::string &path, const std::string &folder) {
    std::error_code failed;
    const auto a = std::filesystem::weakly_canonical(framework::path_of(path), failed);
    if (failed) return false;
    const auto b = std::filesystem::weakly_canonical(framework::path_of(folder), failed);
    if (failed) return false;
    const auto relative = a.lexically_relative(b);
    return !relative.empty() && *relative.begin() != "..";
}

StorageEngine::~StorageEngine() {
    const std::lock_guard lock(lifecycle_mu_);
    reset_locked();
}

void StorageEngine::lock_alone(std::unique_lock<std::shared_mutex> &lock) {
    const std::lock_guard gate(gate_);
    while (!lock.try_lock()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
}

void StorageEngine::reset_locked() noexcept {
    release_locked();
    if (store_) store_->attach_wal(nullptr);
    store_.reset();
    wal_.reset();
    ks_.reset();
    fs_ = nullptr;
    owned_fs_.reset();
    data_dir_.clear();
    open_ = false;
    const std::lock_guard keys(data_keys_mu_);
    for (auto &[_, key] : data_keys_) ugarit_crypto_cleanse(key.bytes.data(), key.bytes.size());
    data_keys_.clear();
}

Status StorageEngine::data_key(std::uint32_t id, std::string_view purpose, PageKey *out) {
    out->id = id == 0U ? active_key_.load() : id;
    const std::lock_guard lock(data_keys_mu_);
    auto &known = data_keys_[{out->id, std::string(purpose)}];
    if (known.id == 0U) {
        std::array<std::uint8_t, 32> master{};
        auto st = ks_->get_master_key(out->id, &master);
        if (st.ok()) st = LocalKeyStore::derive_data_key(master, db_uuid_, purpose, &known.bytes);
        ugarit_crypto_cleanse(master.data(), master.size());
        if (!st.ok()) return st;
        known.id = out->id;
    }
    *out = known;
    return Status::Ok();
}

Status StorageEngine::attach_pages(const Manifest &manifest, const PageCheckpoint *checkpoint) {
    PageStoreOptions options;
    options.cache_bytes = page_cache_bytes_;
    options.key = [this](std::uint32_t id, PageKey *key) { return data_key(id, "UGARIT-PAGES", key); };
    std::unique_ptr<PageStore> pages;
    auto st = PageStore::open(*fs_, data_dir_ + "/" + CheckpointStore::format_pages_filename(manifest.generation_id),
                                         manifest.db_uuid, options, checkpoint != nullptr ? &checkpoint->root : nullptr, &pages);
    if (st.ok()) st = store_->attach_pages(std::move(pages), checkpoint);
    if (st.ok()) store_->set_log_key([this](std::uint32_t id, PageKey *key) { return data_key(id, "UGARIT-LOG-DATA", key); });
    return st;
}

Status StorageEngine::init_fresh(
    const StorageConfig &cfg,
    ugarit_uuid_t *out_uuid,
    const ugarit_uuid_t *explicit_uuid) {
    if (cfg.data_dir.empty()) {
        return Status::Error(
            UGARIT_ERR_INVALID_ARG,
            StatusDetail::NONE,
            "The folder of the data is missing");
    }

    HostFileSystem local_fs;
    FileSystem *fs = cfg.filesystem != nullptr ? cfg.filesystem : &local_fs;

    Status st = fs->create_directories(cfg.data_dir);
    if (!st.ok()) {
        return st;
    }

    ugarit_uuid_t db_uuid{};
    if (explicit_uuid != nullptr) {
        db_uuid = *explicit_uuid;
    } else if (ugarit_crypto_random_bytes(db_uuid.bytes, sizeof(db_uuid.bytes)) != UGARIT_OK) {
        return Status::Error(
            UGARIT_ERR_IO,
            StatusDetail::NONE,
            "CSPRNG failed generating database UUID");
    }

    LocalKeyStore ks(fs, cfg.data_dir, cfg.keystore_protection);
    ks.set_protector(cfg.keystore_protector, cfg.keystore_protector_id);
    if (cfg.storage_format != 1U && cfg.storage_format != 2U) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Unknown storage format");
    }
    auto wal_config = cfg.wal_config;
    wal_config.new_format_version = cfg.storage_format;
    st = WalEngine::init_fresh(fs, &ks, cfg.data_dir, db_uuid, wal_config);
    if (!st.ok()) {
        return st;
    }

    if (out_uuid != nullptr) {
        *out_uuid = db_uuid;
    }
    return Status::Ok();
}

Status StorageEngine::restore_from_backup(
    FileSystem *fs,
    const std::string &backup_dir,
    const std::string &target_data_dir,
    KeyProvider *kek_provider,
    const RestoreOptions &opts,
    RestoreResult *out_result) {
    HostFileSystem local_fs;
    FileSystem *effective_fs = fs != nullptr ? fs : &local_fs;
    return BackupStore::restore(
        *effective_fs,
        backup_dir,
        target_data_dir,
        kek_provider,
        opts,
        out_result);
}

Status StorageEngine::open(const StorageConfig &cfg, StorageOpenInfo *out_info, std::uint64_t now_epoch_s) {
    const std::lock_guard lock(lifecycle_mu_);
    if (open_) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Database is already open");
    return open_locked(cfg, {}, out_info, now_epoch_s);
}

Status StorageEngine::open_locked(const StorageConfig &cfg, const OpenSteps &steps, StorageOpenInfo *out_info, std::uint64_t now_epoch_s) {
    if (cfg.data_dir.empty()) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The folder of the data is missing");
    if (!cfg.archive_dir.empty() && (!cfg.backup_keys || cfg.backup_key_id.empty() || is_inside(cfg.archive_dir, cfg.data_dir))) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The log archive needs a backup key and a folder outside of the data folder");
    }
    auto status = load_locked(cfg, steps, out_info, now_epoch_s);
    if (!status.ok()) reset_locked();
    return status;
}

Status StorageEngine::load_locked(const StorageConfig &cfg, const OpenSteps &steps, StorageOpenInfo *out_info, std::uint64_t now_epoch_s) {
    if (cfg.filesystem != nullptr) {
        owned_fs_.reset();
        fs_ = cfg.filesystem;
    } else {
        owned_fs_ = std::make_unique<HostFileSystem>();
        fs_ = owned_fs_.get();
    }
    data_dir_ = cfg.data_dir;
    wal_config_ = cfg.wal_config;

    // Construct LocalKeyStore unloaded and let wal_->open() promote any staged .new
    // restore files and load/verify keys under the exclusive data_dir/.ugarit.lock.
    ks_ = std::make_unique<LocalKeyStore>(fs_, data_dir_, cfg.keystore_protection);
    keystore_protection_ = cfg.keystore_protection;
    ks_->set_protector(cfg.keystore_protector, cfg.keystore_protector_id);
    wal_ = std::make_unique<WalEngine>();
    WalRecoveryResult wrec{};
    // The engine counts every byte written since it was opened. The limit here
    // compares the log that is on disk.
    if (cfg.wal_config.max_total_wal_bytes == WalConfig{}.max_total_wal_bytes) {
        wal_config_.max_total_wal_bytes = std::numeric_limits<std::uint64_t>::max() / 2U;
    }
    Status st = wal_->open(fs_, ks_.get(), data_dir_, wal_config_, &wrec);
    if (!st.ok()) return st;

    store_ = std::make_unique<MvccStore>();
    store_->set_auto_prune_threshold(cfg.mvcc_auto_prune_threshold);

    db_uuid_ = wrec.manifest.db_uuid;
    active_key_ = wrec.manifest.active_key_id;
    page_cache_bytes_ = cfg.page_cache_bytes;
    checkpoint_memory_bytes_ = cfg.checkpoint_memory_bytes;
    const bool on_pages = wrec.manifest.format_version == 2U;
    const bool has_data = wrec.manifest.checkpoint_lsn > 0U ||
                          std::any_of(wrec.records.begin(), wrec.records.end(), [](const auto &r) { return r.type == WalRecordType::COMMIT; });
    bool keep_tail = false;
    if (steps.before_load) st = steps.before_load(has_data, keep_tail);
    if (!st.ok()) return st;
    PageCheckpoint page_checkpoint;
    if (wrec.manifest.checkpoint_lsn > 0U) {
        CheckpointMeta ck_meta{};
        std::vector<std::uint8_t> ck_payload;
        st = CheckpointStore::load_checkpoint(*fs_, data_dir_, &ck_meta, &ck_payload);
        if (!st.ok()) return st;
        if (ck_meta.generation_id != wrec.manifest.generation_id || ck_meta.checkpoint_lsn != wrec.manifest.checkpoint_lsn) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Loaded checkpoint metadata does not match manifest");
        }
        st = on_pages ? PageCheckpoint::decode(ck_payload, &page_checkpoint) : store_->load_snapshot(ck_payload);
        if (!st.ok()) return st;
    }

    if (on_pages) st = attach_pages(wrec.manifest, wrec.manifest.checkpoint_lsn > 0U ? &page_checkpoint : nullptr);
    if (st.ok() && steps.before_replay) st = steps.before_replay();
    if (st.ok()) st = store_->replay_wal_records(wrec.records, keep_tail);
    if (!st.ok()) return st;
    store_->attach_wal(wal_.get());

    OrphanSweepResult sweep_res{};
    if (cfg.sweep_orphans_on_open) {
        st = CheckpointStore::sweep_orphans(*fs_, data_dir_, leases_, resolve_epoch_s(now_epoch_s), &sweep_res);
        if (!st.ok()) return st;
    }

    max_log_bytes_ = cfg.max_log_bytes;
    if (cfg.wal_config.max_total_wal_bytes != wal_config_.max_total_wal_bytes && max_log_bytes_ == 0U) {
        max_log_bytes_ = WalConfig{}.max_total_wal_bytes;
        std::error_code failed;
        const auto disk = std::filesystem::space(path_of(data_dir_), failed);
        if (cfg.filesystem == nullptr && !failed) {
            max_log_bytes_ = std::min<std::uint64_t>(
                max_log_bytes_, std::max<std::uint64_t>(disk.capacity / 4U, 4U * wal_config_.wal_segment_size_bytes));
        }
    }
    checkpoint_log_bytes_ = cfg.checkpoint_log_bytes;
    checkpoint_interval_ = cfg.checkpoint_interval;
    checkpoint_status_ = UGARIT_OK;
    automatic_checkpoints_ = 0;
    backup_keys_ = cfg.backup_keys;
    backup_key_id_ = cfg.backup_key_id;
    archive_dir_ = cfg.archive_dir;
    archive_interval_ = cfg.archive_interval;
    archived_segment_ = 0;
    archived_lsn_ = 0;
    archive_status_ = UGARIT_OK;
    load_backup_note();
    last_seal_ = std::chrono::steady_clock::now();
    {
        const std::lock_guard sizes(log_sizes_mu_);
        log_sizes_.clear();
    }
    (void)measure_log();
    if (out_info != nullptr) {
        out_info->db_uuid = wrec.manifest.db_uuid;
        out_info->generation_id = wrec.manifest.generation_id;
        out_info->checkpoint_lsn = wrec.manifest.checkpoint_lsn;
        out_info->last_lsn = wal_->last_lsn();
        out_info->replayed_wal_records = wrec.records.size();
        out_info->clean_prior_shutdown = wrec.manifest.clean_shutdown;
        out_info->startup_sweep = std::move(sweep_res);
    }
    open_ = true;
    return Status::Ok();
}

Status StorageEngine::finish_locked() {
    return store_->active_snapshot_count() == 0U ? Status::Ok()
                                                 : Status::Error(UGARIT_ERR_WRITE_BUSY, StatusDetail::NONE,
                                                                 "Finish active transactions before closing the database");
}

Status StorageEngine::close() {
    const std::lock_guard backup(backup_mu_);
    std::unique_lock lk(lifecycle_mu_, std::defer_lock);
    lock_alone(lk); // A worker that is joined below can wait for the gate.
    if (!open_) return Status::Ok();
    auto status = finish_locked();
    if (!status.ok()) return status;
    // What cannot be copied now is copied after the next start.
    archive_log_locked(true);
    store_->attach_wal(nullptr);
    status = wal_->clean_shutdown();
    reset_locked();
    return status;
}

StorageEngine::Upkeep StorageEngine::first_upkeep() const {
    Upkeep state;
    state.checkpoint_lsn = wal_->manifest().checkpoint_lsn;
    state.seen_lsn = wal_->last_lsn();
    return state;
}

void StorageEngine::keep_log(Upkeep &state, bool checkpoints, std::stop_token stop) {
    if (!archive_dir_.empty() && Upkeep::Clock::now() >= state.next_archive) {
        const std::unique_lock backup(backup_mu_, std::try_to_lock);
        if (backup.owns_lock()) {
            archive_log_locked(false);
            // A folder that is away for a moment is not asked all the time.
            if (archive_status_ != UGARIT_OK) state.next_archive = Upkeep::Clock::now() + std::chrono::seconds(10);
        }
    }
    write_checkpoint_in_time(state, checkpoints, stop);
}

void StorageEngine::write_checkpoint_in_time(Upkeep &state, bool checkpoints, std::stop_token stop) {
    if (wal_->is_poisoned()) return;
    const std::uint64_t log_bytes = measure_log();
    const auto now = Upkeep::Clock::now();
    const auto last_lsn = wal_->last_lsn();
    if (last_lsn != state.seen_lsn) {
        state.seen_lsn = last_lsn;
        state.seen_at = now;
        state.attested = false;
    } else if (!state.attested && wal_config_.durability_mode == DurabilityMode::RELAXED_SINGLE_FSYNC &&
               now - state.seen_at >= std::chrono::milliseconds(wal_config_.idle_attestation_timeout_ms)) {
        // Proves that the last batch is whole while no other batch follows it.
        state.attested = true;
        if (!wal_->write_attestation_batch().ok()) return;
    }
    if (!checkpoints || last_lsn <= state.checkpoint_lsn || now < state.not_before) return;

    const bool on_pages = store_->pages() != nullptr;
    state.left_bytes = store_->oldest_snapshot() >= state.left_ts ? 0U : std::min(state.left_bytes, store_->version_bytes());
    // What was left in memory last time belongs to old transactions, and stays.
    const bool much_memory = on_pages && store_->version_bytes() >= checkpoint_memory_bytes_ + state.left_bytes;
    const bool large = log_bytes >= checkpoint_log_bytes_ || much_memory;
    // Checkpoints by time use at most a twentieth of the time.
    const auto interval = std::max<Upkeep::Clock::duration>(checkpoint_interval_, 20 * state.last_duration);
    if (!large && now - state.last_checkpoint < interval) return;

    // A checkpoint removes files that a backup may be copying.
    const std::unique_lock backup(backup_mu_, std::try_to_lock);
    if (!backup.owns_lock()) return;
    const auto finish = [&](Upkeep::Clock::time_point start, const Status &status) {
        checkpoint_status_ = status.code;
        const auto end = Upkeep::Clock::now();
        if (!status.ok()) {
            state.not_before = end + std::chrono::seconds(10);
            return;
        }
        ++automatic_checkpoints_;
        state.last_checkpoint = end;
        state.last_duration = end - start;
        state.checkpoint_lsn = wal_->last_lsn();
        state.left_bytes = store_->version_bytes();
        state.left_ts = store_->committed_ts();
    };
    if (on_pages) {
        const auto before = wal_->last_lsn();
        finish(now, checkpoint_pages(nullptr, 0U, true));
        state.checkpoint_lsn = std::min(state.checkpoint_lsn, before); // Statements went on.
        return;
    }
    // Wait for the running statements, longer when the log is much too large.
    const std::lock_guard gate(gate_);
    std::unique_lock lock(lifecycle_mu_, std::defer_lock);
    const auto patience = std::chrono::seconds(log_bytes / 4U >= checkpoint_log_bytes_ ? 10 : 1);
    while (!lock.try_lock()) {
        if (stop.stop_requested()) return;
        if (Upkeep::Clock::now() - now >= patience) {
            state.not_before = Upkeep::Clock::now() + std::chrono::seconds(10);
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    const auto start = Upkeep::Clock::now();
    finish(start, checkpoint_locked(nullptr, 0U, true));
}

std::uint64_t StorageEngine::measure_log() {
    // Whole segments that the checkpoint does not cover, or that are not archived.
    // The one that grows is not counted.
    const auto manifest = wal_->manifest();
    const std::lock_guard lock(log_sizes_mu_);
    std::map<std::uint64_t, std::uint64_t> sizes;
    std::uint64_t uncovered = 0, needed = 0;
    for (const auto &segment : manifest.sealed_segments) {
        const bool open = segment.end_lsn > manifest.checkpoint_lsn;
        if (!open && (archive_dir_.empty() || segment.seg_num <= archived_segment_)) continue;
        std::uint64_t size = wal_config_.wal_segment_size_bytes;
        if (const auto known = log_sizes_.find(segment.seg_num); known != log_sizes_.end()) {
            size = known->second;
        } else {
            std::unique_ptr<FileHandle> file;
            const auto name = WalEngine::format_segment_filename(manifest.generation_id, segment.seg_num);
            if (fs_->open(data_dir_ + "/" + name, OpenOptions{.read = true}, &file).ok()) {
                (void)file->file_size(&size);
                (void)file->close();
            } else if (!open) {
                size = 0; // Removed before there was an archive
            }
        }
        sizes[segment.seg_num] = size;
        needed += size;
        if (open) uncovered += size;
    }
    log_sizes_ = std::move(sizes);
    log_bytes_ = needed;
    return uncovered;
}

void StorageEngine::archive_log_locked(bool now) {
    if (archive_dir_.empty() || wal_->is_poisoned()) return;
    const auto time = std::chrono::steady_clock::now();
    auto manifest = wal_->manifest();
    const std::uint64_t sealed = manifest.sealed_segments.empty() ? manifest.checkpoint_lsn : manifest.sealed_segments.back().end_lsn;
    if (wal_->last_lsn() <= sealed) {
        last_seal_ = time;
    } else if (now || time - last_seal_ >= archive_interval_) {
        const auto status = wal_->seal_active_segment();
        if (!status.ok()) {
            archive_status_ = status.code;
            return;
        }
        last_seal_ = time;
        manifest = wal_->manifest();
    }
    for (const auto &segment : manifest.sealed_segments) {
        if (segment.seg_num <= archived_segment_) continue;
        const auto name = WalEngine::format_segment_filename(manifest.generation_id, segment.seg_num);
        bool present = true;
        auto status = fs_->exists(data_dir_ + "/" + name, &present);
        // Checkpoints removed older files while there was no archive.
        if (status.ok() && (present || segment.end_lsn > manifest.checkpoint_lsn)) {
            status = BackupStore::archive_segment(*fs_, data_dir_, archive_dir_, *ks_, backup_keys_.get(),
                                                             backup_key_id_, manifest, segment);
        }
        archive_status_ = status.code;
        if (!status.ok()) return;
        archived_segment_ = segment.seg_num;
        archived_lsn_ = segment.end_lsn;
    }
    archive_status_ = UGARIT_OK;
}

Status StorageEngine::remove_old_log_locked(bool also_what_stays) {
    const auto manifest = wal_->manifest();
    if (manifest.sealed_segments.empty()) return Status::Ok();
    std::vector<std::string> files;
    auto status = fs_->list_dir(data_dir_, &files);
    if (!status.ok()) return status;
    const std::unordered_set<std::string> present(files.begin(), files.end());
    // Oldest first, so that a crash leaves no gap. The newest sealed segment stays:
    // recovery numbers the records of an empty last segment after it.
    auto segments = manifest.sealed_segments;
    std::sort(segments.begin(), segments.end(), [](const auto &a, const auto &b) { return a.seg_num < b.seg_num; });
    segments.pop_back();
    if (const auto keep = also_what_stays ? std::nullopt : log_to_keep()) {
        std::uint64_t kept = 0;
        std::size_t old = segments.size();
        while (old > 0U) {
            const auto &segment = segments[old - 1U];
            std::unique_ptr<FileHandle> file;
            std::uint64_t size = 0;
            const auto name = WalEngine::format_segment_filename(manifest.generation_id, segment.seg_num);
            if (present.contains(name) && fs_->open(data_dir_ + "/" + name, OpenOptions{.read = true}, &file).ok()) (void)file->file_size(&size);
            kept += size;
            if (kept > keep->bytes && (keep->from_lsn == 0U || segment.end_lsn < keep->from_lsn)) break;
            --old;
        }
        segments.resize(old);
    }
    bool removed = false;
    std::uint64_t last = 0;
    for (const auto &segment : segments) {
        if (segment.end_lsn > manifest.checkpoint_lsn) break;
        if (!archive_dir_.empty() && segment.seg_num > archived_segment_) break;
        last = segment.seg_num;
        const auto name = WalEngine::format_segment_filename(manifest.generation_id, segment.seg_num);
        if (!present.contains(name)) continue;
        status = fs_->remove_file(data_dir_ + "/" + name);
        if (!status.ok()) return status;
        removed = true;
    }
    if (removed) {
        status = fs_->sync_dir(data_dir_);
        if (!status.ok()) return status;
    }
    return last == 0U ? Status::Ok() : wal_->forget_sealed_segments(last);
}

Status StorageEngine::checkpoint(
    CheckpointResult *out_result,
    std::uint64_t now_epoch_s,
    bool sweep_after) {
    const std::lock_guard backup(backup_mu_);
    {
        std::unique_lock lock(lifecycle_mu_, std::defer_lock);
        lock_alone(lock);
        if (!open_ || !store_ || !store_->pages()) return checkpoint_locked(out_result, now_epoch_s, sweep_after);
        if (!wal_->is_poisoned()) {
            const auto cleanup = clean_locked();
            if (!cleanup.ok() && cleanup.code != UGARIT_ERR_LIMIT_EXCEEDED) return cleanup;
        }
    }
    return checkpoint_pages(out_result, now_epoch_s, sweep_after);
}

Status StorageEngine::checkpoint_pages(
    CheckpointResult *out_result,
    std::uint64_t now_epoch_s,
    bool sweep_after,
    PageRewrite rewrite) {
    if (wal_->is_poisoned()) {
        return Status::Error(UGARIT_ERR_POISONED, StatusDetail::NONE,
                                        "WAL engine is poisoned; reopen required");
    }
    const std::uint64_t before = wal_->manifest().checkpoint_lsn;
    PageCheckpoint next;
    next.snapshot_ts = store_->committed_ts();
    next.wal_lsn = before;
    CheckpointMeta meta{};
    const bool noop = store_->applied_wal_lsn() == before;
    auto st = noop ? Status::Ok() : store_->write_pages(&next, rewrite);
    if (st.ok()) {
        st = CheckpointStore::create_checkpoint(*fs_, data_dir_, next.wal_lsn, noop ? std::vector<std::uint8_t>{} : next.encode(),
                                                           &meta, wal_.get());
    }
    if (!st.ok()) return st;
    if (!noop) store_->publish_pages(next);
    (void)measure_log();
    OrphanSweepResult swept{};
    if (sweep_after) {
        st = CheckpointStore::sweep_orphans(*fs_, data_dir_, leases_, resolve_epoch_s(now_epoch_s), &swept, wal_.get());
        if (st.ok()) st = remove_old_log_locked(rewrite == PageRewrite::Everything);
        if (!st.ok()) return st;
    }
    if (out_result != nullptr) {
        out_result->meta = std::move(meta);
        out_result->snapshot_ts = next.snapshot_ts;
        out_result->was_noop = noop;
        out_result->sweep = std::move(swept);
    }
    return st;
}

Status StorageEngine::convert_storage() {
    const std::lock_guard backup(backup_mu_);
    std::unique_lock lock(lifecycle_mu_, std::defer_lock);
    lock_alone(lock);
    if (!open_) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Database is not open");
    if (store_->pages()) return Status::Ok();
    if (store_->active_snapshot_count() != 0U) {
        return Status::Error(UGARIT_ERR_WRITE_BUSY, StatusDetail::NONE, "Finish active transactions before the conversion");
    }
    // The file of a conversion that was stopped holds nothing that is needed.
    auto st = attach_pages(wal_->manifest(), nullptr);
    // The newest closed file of the log always stays. After this it is one without data,
    // and the ones before it, which are not encrypted, go away with the checkpoint.
    for (int i = 0; i < 2 && st.ok(); ++i) {
        st = store_->advance_log();
        if (st.ok()) st = wal_->seal_active_segment();
    }
    if (st.ok()) st = store_->advance_log();
    return st.ok() ? checkpoint_pages(nullptr, 0U, true) : st;
}

Status StorageEngine::shrink_storage() {
    const std::lock_guard backup(backup_mu_);
    {
        const std::shared_lock lock(lifecycle_mu_);
        if (!open_) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Database is not open");
    }
    return shrink_storage_locked();
}

Status StorageEngine::shrink_storage_locked() {
    const auto pages = store_->pages();
    if (!pages) return Status::Ok();
    // Statements that run now still read the pages that a checkpoint left.
    const auto settle = [&] {
        for (int i = 0; i < 200 && pages->waits_for_readers(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    };
    // The first pass frees the places at the start, the next ones move the rest there.
    for (int i = 0; i < 3; ++i) {
        settle();
        const auto before = pages->stats().file_pages;
        auto st = store_->advance_log();
        if (st.ok()) st = checkpoint_pages(nullptr, 0U, true, PageRewrite::Compact);
        settle();
        if (st.ok()) st = pages->shrink();
        if (!st.ok()) return st;
        if (i > 0 && pages->stats().file_pages >= before) break;
    }
    return Status::Ok();
}

Status StorageEngine::checkpoint_locked(
    CheckpointResult *out_result,
    std::uint64_t now_epoch_s,
    bool sweep_after) {
    if (!open_ || !wal_ || !store_) {
        return Status::Error(
            UGARIT_ERR_INVALID_ARG,
            StatusDetail::NONE,
            "Database is not open");
    }
    if (wal_->is_poisoned()) {
        return Status::Error(
            UGARIT_ERR_POISONED,
            StatusDetail::NONE,
            "WAL engine is poisoned; reopen required");
    }

    // A checkpoint can make room when maintenance hits the WAL size limit.
    // Other failures must reach the caller before snapshot work, including
    // a poisoned WAL that would otherwise be masked by a no-op checkpoint.
    const auto cleanup = clean_locked();
    if (!cleanup.ok() && cleanup.code != UGARIT_ERR_LIMIT_EXCEEDED) return cleanup;
    std::uint64_t snap_ts = 0;
    std::uint64_t applied_lsn = 0;
    std::vector<std::uint8_t> snap_bytes;
    Status st = store_->serialize_snapshot(&snap_ts, &snap_bytes, &applied_lsn);
    if (!st.ok()) {
        return st;
    }

    const std::uint64_t prev_ckpt_lsn = wal_->manifest().checkpoint_lsn;
    CheckpointMeta ck_meta{};
    st = CheckpointStore::create_checkpoint(
        *fs_,
        data_dir_,
        applied_lsn,
        snap_bytes,
        &ck_meta,
        wal_.get());
    if (!st.ok()) {
        return st;
    }

    (void)measure_log();
    OrphanSweepResult sweep_res{};
    if (sweep_after) {
        st = CheckpointStore::sweep_orphans(
            *fs_,
            data_dir_,
            leases_,
            resolve_epoch_s(now_epoch_s),
            &sweep_res);
        if (!st.ok()) {
            return st;
        }
        st = remove_old_log_locked();
        if (!st.ok()) {
            return st;
        }
    }

    if (out_result != nullptr) {
        out_result->meta = std::move(ck_meta);
        out_result->snapshot_ts = snap_ts;
        out_result->was_noop = (applied_lsn == prev_ckpt_lsn);
        out_result->sweep = std::move(sweep_res);
    }
    return Status::Ok();
}

Status StorageEngine::sweep_orphans(
    std::uint64_t now_epoch_s,
    OrphanSweepResult *out_result) {
    std::unique_lock lk(lifecycle_mu_, std::defer_lock);
    lock_alone(lk);
    if (!open_ || !fs_) {
        return Status::Error(
            UGARIT_ERR_INVALID_ARG,
            StatusDetail::NONE,
            "Database is not open");
    }
    return CheckpointStore::sweep_orphans(
        *fs_,
        data_dir_,
        leases_,
        resolve_epoch_s(now_epoch_s),
        out_result);
}

void StorageEngine::load_backup_note() {
    const std::lock_guard note(backup_note_mu_);
    backup_status_ = UGARIT_OK;
    backup_time_ = 0;
    const auto path = data_dir_ + "/" + backup_note;
    bool there = false;
    std::unique_ptr<FileHandle> file;
    std::array<char, 64> text{};
    std::size_t size = 0;
    if (!fs_->exists(path, &there).ok() || !there || !fs_->open(path, OpenOptions{.read = true}, &file).ok()) return;
    const auto status = file->pread(0, text.data(), text.size(), &size);
    (void)file->close();
    if (!status.ok()) return;
    // A file that cannot be read is no reason to keep the database closed.
    const char *const end = text.data() + size;
    std::int64_t time = 0;
    ugarit_status_t code = UGARIT_OK;
    const auto first = std::from_chars(text.data(), end, time);
    if (first.ec != std::errc{} || first.ptr == end || *first.ptr != ' ' || time <= 0) return;
    const auto second = std::from_chars(first.ptr + 1, end, code);
    if (second.ec != std::errc{} || second.ptr == end || *second.ptr != '\n') return;
    backup_time_ = time;
    backup_status_ = code;
}

void StorageEngine::note_backup(const Status &status) {
    const std::shared_lock lock(lifecycle_mu_);
    if (!open_) return;
    const std::lock_guard note(backup_note_mu_);
    backup_status_ = status.code;
    backup_time_ = static_cast<std::int64_t>(std::time(nullptr));
    const auto text = std::to_string(backup_time_) + ' ' + std::to_string(backup_status_) + '\n';
    const auto path = data_dir_ + "/" + backup_note;
    std::unique_ptr<FileHandle> file;
    auto written = fs_->open(path + ".tmp", OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &file);
    if (!written.ok()) return;
    written = file->pwrite(0, text.data(), text.size());
    if (written.ok()) written = file->fsync();
    const auto closed = file->close();
    if (written.ok() && closed.ok()) written = fs_->atomic_replace(path + ".tmp", path);
    if (written.ok()) (void)fs_->sync_dir(data_dir_);
}

Status StorageEngine::create_backup(
    const std::string &backup_dir,
    KeyProvider *kek_provider,
    const std::string &kek_id,
    const BackupOptions &opts,
    BackupManifest *out_manifest) {
    // Keeps the files in place. Statements go on, and only wait while a file of the log is closed.
    const std::lock_guard backup(backup_mu_);
    std::shared_lock lk(lifecycle_mu_);
    if (!open_ || !wal_ || !ks_) {
        return Status::Error(
            UGARIT_ERR_INVALID_ARG,
            StatusDetail::NONE,
            "Database is not open");
    }
    if (wal_->is_poisoned()) {
        return Status::Error(
            UGARIT_ERR_POISONED,
            StatusDetail::NONE,
            "WAL engine is poisoned; reopen required");
    }
    if (kek_provider == nullptr) {
        return Status::Error(
            UGARIT_ERR_KEY_MISMATCH,
            StatusDetail::KEK_UNAVAILABLE,
            "Backup KEK provider is unavailable");
    }
    if (is_inside(backup_dir, data_dir_)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                                        "The backup needs a folder outside of the data folder");
    }
    lk.unlock(); // Closing needs backup_mu_ too.
    if (const auto pages = store_->pages()) {
        // A damaged file must not replace a good backup.
        PageCheck found;
        const auto st = pages->check(pages->root(), &found);
        if (!st.ok()) return st;
        if (!found.damaged.empty()) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, found.damaged.front());
    }
    BackupOptions options = opts;
    options.now_epoch_s = resolve_epoch_s(opts.now_epoch_s);

    const Manifest m = wal_->manifest();
    std::uint64_t acquired_lease_id = 0;
    if (m.checkpoint_lsn > 0U) {
        const std::string ck_name = CheckpointStore::format_checkpoint_filename(
            m.generation_id,
            m.checkpoint_lsn);
        CheckpointLease lease{};
        Status lst = leases_.acquire_lease(
            m.generation_id,
            m.checkpoint_lsn,
            ck_name,
            resolve_epoch_s(opts.now_epoch_s),
            3600ULL,
            &lease);
        if (!lst.ok()) {
            return lst;
        }
        acquired_lease_id = lease.lease_id;
    }
    LeaseGuard lease_guard(&leases_, acquired_lease_id);

    const auto status = BackupStore::create_backup(
        *fs_,
        wal_.get(),
        data_dir_,
        backup_dir,
        *ks_,
        kek_provider,
        kek_id,
        options,
        out_manifest);
    return status.ok() ? BackupStore::verify(*fs_, backup_dir, kek_provider, nullptr) : status;
}

Status StorageEngine::rotate_wal_key(std::uint32_t *out_new_key_id) {
    const std::lock_guard backup(backup_mu_);
    std::unique_lock lk(lifecycle_mu_, std::defer_lock);
    lock_alone(lk);
    if (!open_ || !wal_) {
        return Status::Error(
            UGARIT_ERR_INVALID_ARG,
            StatusDetail::NONE,
            "Database is not open");
    }
    if (wal_->is_poisoned()) {
        return Status::Error(
            UGARIT_ERR_POISONED,
            StatusDetail::NONE,
            "WAL engine is poisoned; reopen required");
    }
    const auto st = wal_->rotate_active_key(out_new_key_id);
    active_key_ = wal_->manifest().active_key_id;
    return st;
}

Status StorageEngine::change_key(std::uint32_t *out_new_key_id, bool *out_old_deleted) {
    if (out_old_deleted != nullptr) *out_old_deleted = false;
    const std::lock_guard backup(backup_mu_);
    auto status = Status::Ok();
    {
        std::unique_lock lock(lifecycle_mu_, std::defer_lock);
        lock_alone(lock);
        if (!open_) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Database is not open");
        if (!store_->pages()) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                                            "This database has the format of an older version. Convert it first");
        }
        // Transactions that began before still read pages with the older keys, so memory keeps them.
        for (const auto &entry : wal_->manifest().wal_key_ring) {
            PageKey known;
            status = data_key(entry.key_id, "UGARIT-PAGES", &known);
            ugarit_crypto_cleanse(known.bytes.data(), known.bytes.size());
            if (!status.ok()) return status;
        }
        status = wal_->rotate_active_key(out_new_key_id);
        active_key_ = wal_->manifest().active_key_id;
        if (!status.ok()) return status;
    }
    // Two files of the log end here. The newest one that is closed always stays, so it must have
    // the new key only.
    std::uint64_t last_old = 0;
    for (int i = 0; i < 2 && status.ok(); ++i) {
        status = store_->advance_log();
        if (status.ok()) status = wal_->seal_active_segment();
        if (i == 0 && status.ok()) last_old = wal_->manifest().sealed_segments.back().seg_num;
    }
    if (status.ok()) status = store_->advance_log();
    if (!status.ok()) return status;
    archive_log_locked(true);
    status = checkpoint_pages(nullptr, 0U, true, PageRewrite::Everything);
    if (!status.ok()) return status;
    const auto left = wal_->manifest().sealed_segments;
    if (std::any_of(left.begin(), left.end(), [&](const auto &segment) { return segment.seg_num <= last_old; })) return status;
    status = wal_->retire_old_keys();
    if (status.ok() && out_old_deleted != nullptr) *out_old_deleted = true;
    return status;
}

Status StorageEngine::protect_keystore(std::shared_ptr<KeyProvider> protector, const std::string &key_id) {
    const std::lock_guard backup(backup_mu_);
    std::unique_lock lock(lifecycle_mu_, std::defer_lock);
    lock_alone(lock);
    if (!open_) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Database is not open");
    return ks_->protect_with(std::move(protector), key_id);
}

Status StorageEngine::begin_transaction(MvccTransaction &tx) {
    std::shared_lock lk(lifecycle_mu_);
    if (!open_ || !store_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                                        "Database is not open");
    }
    if (tx.is_active()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                                        "Transaction is already active");
    }
    return store_->begin(&tx);
}

Status StorageEngine::commit_transaction(MvccTransaction &tx,
                                                std::uint64_t *out_commit_ts) {
    std::shared_lock lk(lifecycle_mu_);
    if (!open_ || !store_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                                        "Database is not open");
    }
    return store_->commit(tx, out_commit_ts);
}

void StorageEngine::abort_transaction(MvccTransaction &tx) {
    std::shared_lock lk(lifecycle_mu_);
    if (store_) {
        store_->abort(tx);
    }
}

bool StorageEngine::is_open() const {
    std::shared_lock lk(lifecycle_mu_);
    return open_;
}

bool StorageEngine::is_poisoned() const {
    std::shared_lock lk(lifecycle_mu_);
    return wal_ ? wal_->is_poisoned() : false;
}

StorageStats StorageEngine::stats() const {
    std::shared_lock lk(lifecycle_mu_);
    return stats_locked();
}

StorageStats StorageEngine::stats_locked() const {
    StorageStats out{};
    if (!open_) return out;
    const Manifest m = wal_->manifest();
    out.is_open = open_;
    out.is_poisoned = wal_->is_poisoned();
    out.db_uuid = m.db_uuid;
    out.generation_id = m.generation_id;
    out.checkpoint_lsn = m.checkpoint_lsn;
    out.last_lsn = wal_->last_lsn();
    out.storage_format = m.format_version;
    out.version_bytes = store_->version_bytes();
    if (const auto pages = store_->pages()) out.pages = pages->stats();
    out.applied_wal_lsn = store_->applied_wal_lsn();
    out.active_key_id = m.active_key_id;
    out.committed_ts = store_->committed_ts();
    out.active_snapshots = store_->active_snapshot_count();
    out.total_versions = store_->total_version_count();
    out.checkpoint_status = checkpoint_status_;
    out.automatic_checkpoints = automatic_checkpoints_;
    out.archives_log = !archive_dir_.empty();
    out.archive_status = archive_status_;
    out.archived_lsn = archived_lsn_;
    {
        const std::lock_guard note(backup_note_mu_);
        out.backup_status = backup_status_;
        out.backup_time = backup_time_;
    }
    out.log_bytes = log_bytes_;
    out.max_log_bytes = max_log_bytes_;
    return out;
}

} // namespace ugarit::framework

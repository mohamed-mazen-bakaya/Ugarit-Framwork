#include "ugarit/framework/filesystem.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace ugarit::framework {

namespace {

std::uint64_t splitmix64(std::uint64_t &state) noexcept {
    state += 0x9E3779B97F4A7C15ULL;
    std::uint64_t z = state;
    z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31U);
}

} // namespace

class FaultFileHandle final : public FileHandle {
public:
    FaultFileHandle(FaultFileSystem *fs, std::uint64_t inode_id, bool can_read, bool can_write)
        : fs_(fs), inode_id_(inode_id), can_read_(can_read), can_write_(can_write) {}

    ~FaultFileHandle() override {
        closed_ = true;
    }

    Status pread(
        std::uint64_t offset,
        void *buf,
        std::size_t len,
        std::size_t *out_read) override {
        if (closed_ || !can_read_) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Handle not readable");
        }
        if (out_read != nullptr) {
            *out_read = 0;
        }
        std::lock_guard<std::mutex> lk(fs_->mu_);
        ++fs_->metrics_.pread_count;
        Status fault = fs_->check_fault_locked(FaultOp::PREAD);
        if (!fault.ok()) {
            return fault;
        }
        auto it = fs_->inodes_.find(inode_id_);
        if (it == fs_->inodes_.end()) {
            return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Inode missing");
        }
        const auto &data = it->second.volatile_data;
        if (offset >= data.size() || len == 0) {
            return Status::Ok();
        }
        const std::size_t avail = static_cast<std::size_t>(
            std::min<std::uint64_t>(len, data.size() - offset));
        std::memcpy(buf, data.data() + offset, avail);
        if (out_read != nullptr) {
            *out_read = avail;
        }
        return Status::Ok();
    }

    Status pwrite(
        std::uint64_t offset,
        const void *buf,
        std::size_t len,
        std::size_t *out_written) override {
        if (closed_ || !can_write_) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Handle not writable");
        }
        if (out_written != nullptr) {
            *out_written = 0;
        }
        std::lock_guard<std::mutex> lk(fs_->mu_);
        ++fs_->metrics_.pwrite_count;
        Status fault = fs_->check_fault_locked(FaultOp::PWRITE);
        if (!fault.ok()) {
            return fault;
        }
        auto it = fs_->inodes_.find(inode_id_);
        if (it == fs_->inodes_.end()) {
            return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Inode missing");
        }
        if (len > 0) {
            const std::size_t end_pos = static_cast<std::size_t>(offset) + len;
            if (end_pos > it->second.volatile_data.size()) {
                it->second.volatile_data.resize(end_pos, 0);
            }
            std::memcpy(it->second.volatile_data.data() + offset, buf, len);
            fs_->metrics_.bytes_written += len;
        }
        if (out_written != nullptr) {
            *out_written = len;
        }
        return Status::Ok();
    }

    Status truncate(std::uint64_t size) override {
        if (closed_ || !can_write_) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Handle not writable");
        }
        std::lock_guard<std::mutex> lk(fs_->mu_);
        Status fault = fs_->check_fault_locked(FaultOp::TRUNCATE);
        if (!fault.ok()) {
            return fault;
        }
        auto it = fs_->inodes_.find(inode_id_);
        if (it == fs_->inodes_.end()) {
            return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Inode missing");
        }
        it->second.volatile_data.resize(static_cast<std::size_t>(size), 0);
        return Status::Ok();
    }

    Status fsync() override {
        if (closed_) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Handle closed");
        }
        std::lock_guard<std::mutex> lk(fs_->mu_);
        ++fs_->metrics_.fsync_count;
        Status fault = fs_->check_fault_locked(FaultOp::FSYNC);
        if (!fault.ok()) {
            return fault;
        }
        auto it = fs_->inodes_.find(inode_id_);
        if (it == fs_->inodes_.end()) {
            return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Inode missing");
        }
        // fsync persists file data ONLY — directory namespace entries require sync_dir().
        it->second.durable_data = it->second.volatile_data;
        return Status::Ok();
    }

    Status file_size(std::uint64_t *out_size) override {
        if (closed_ || out_size == nullptr) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid file_size arg");
        }
        std::lock_guard<std::mutex> lk(fs_->mu_);
        auto it = fs_->inodes_.find(inode_id_);
        if (it == fs_->inodes_.end()) {
            return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Inode missing");
        }
        *out_size = static_cast<std::uint64_t>(it->second.volatile_data.size());
        return Status::Ok();
    }

    Status close() override {
        closed_ = true;
        return Status::Ok();
    }

private:
    FaultFileSystem *fs_;
    std::uint64_t inode_id_ = 0;
    bool can_read_ = false;
    bool can_write_ = false;
    bool closed_ = false;
};

class FaultDirLock final : public DirLock {
public:
    FaultDirLock(FaultFileSystem *fs, std::string norm_dir)
        : fs_(fs), dir_(std::move(norm_dir)) {}

    ~FaultDirLock() override {
        (void)release();
    }

    Status release() override {
        if (released_) {
            return Status::Ok();
        }
        released_ = true;
        if (fs_ != nullptr) {
            std::lock_guard<std::mutex> lk(fs_->mu_);
            fs_->release_lock_locked(dir_);
        }
        return Status::Ok();
    }

private:
    FaultFileSystem *fs_ = nullptr;
    std::string dir_;
    bool released_ = false;
};

FaultFileSystem::FaultFileSystem(std::size_t sector_size, std::uint64_t capacity_bytes)
    : sector_size_(sector_size == 0 ? 512 : sector_size), capacity_bytes_(capacity_bytes) {
    durable_dirs_.insert("/");
    volatile_dirs_.insert("/");
    durable_dir_entries_["/"];
    volatile_dir_entries_["/"];
}

std::string FaultFileSystem::normalize_path(const std::string &raw) {
    std::string out;
    out.reserve(raw.size() + 1);
    for (char ch : raw) {
        char norm = (ch == '\\') ? '/' : ch;
        if (norm == '/' && !out.empty() && out.back() == '/') {
            continue;
        }
        out.push_back(norm);
    }
    while (out.size() > 1 && out.back() == '/') {
        out.pop_back();
    }
    if (out.empty()) {
        return "/";
    }
    return out;
}

std::pair<std::string, std::string> FaultFileSystem::split_parent_base(const std::string &norm) {
    const std::size_t pos = norm.rfind('/');
    if (pos == std::string::npos) {
        return {".", norm};
    }
    if (pos == 0) {
        return {"/", norm.substr(1)};
    }
    return {norm.substr(0, pos), norm.substr(pos + 1)};
}

Status FaultFileSystem::check_fault_locked(FaultOp op) {
    for (auto &rule : fault_rules_) {
        if (rule.op != op) {
            continue;
        }
        ++rule.call_count;
        if ((rule.sticky && rule.call_count >= rule.trigger_call) ||
            (!rule.sticky && rule.call_count == rule.trigger_call)) {
            return Status::Error(rule.error_code, StatusDetail::NONE, "Injected FaultFileSystem error");
        }
    }
    return Status::Ok();
}

void FaultFileSystem::release_lock_locked(const std::string &norm_dir) {
    active_locks_.erase(norm_dir);
}

Status FaultFileSystem::open(
    const std::string &path,
    const OpenOptions &opts,
    std::unique_ptr<FileHandle> *out_handle) {
    if (out_handle == nullptr || (!opts.read && !opts.write)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid open args");
    }
    out_handle->reset();

    const std::string norm = normalize_path(path);
    const auto [parent, base] = split_parent_base(norm);
    if (base.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Cannot open directory path");
    }

    std::lock_guard<std::mutex> lk(mu_);
    auto &dir_map = volatile_dir_entries_[parent];
    auto it = dir_map.find(base);
    std::uint64_t inode_id = 0;
    if (it == dir_map.end()) {
        if (!opts.create) {
            return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "File not found: " + norm);
        }
        volatile_dirs_.insert(parent);
        inode_id = next_inode_id_++;
        inodes_[inode_id] = Inode{};
        dir_map[base] = inode_id;
    } else {
        inode_id = it->second;
        if (opts.truncate && opts.write) {
            inodes_[inode_id].volatile_data.clear();
        }
    }

    *out_handle = std::make_unique<FaultFileHandle>(this, inode_id, opts.read, opts.write);
    return Status::Ok();
}

Status FaultFileSystem::sync_dir(const std::string &dir_path) {
    const std::string norm_dir = normalize_path(dir_path);
    std::lock_guard<std::mutex> lk(mu_);
    ++metrics_.sync_dir_count;
    Status fault = check_fault_locked(FaultOp::SYNC_DIR);
    if (!fault.ok()) {
        return fault;
    }

    if (volatile_dirs_.count(norm_dir) == 0 && norm_dir != "/") {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Directory not found: " + norm_dir);
    }
    // sync_dir persists directory namespace entries ONLY — NEVER file contents.
    durable_dirs_.insert(norm_dir);
    durable_dir_entries_[norm_dir] = volatile_dir_entries_[norm_dir];
    return Status::Ok();
}

Status FaultFileSystem::atomic_replace(const std::string &src_path, const std::string &dst_path) {
    const std::string src = normalize_path(src_path);
    const std::string dst = normalize_path(dst_path);
    const auto [src_parent, src_base] = split_parent_base(src);
    const auto [dst_parent, dst_base] = split_parent_base(dst);

    std::lock_guard<std::mutex> lk(mu_);
    ++metrics_.atomic_replace_count;
    Status fault = check_fault_locked(FaultOp::ATOMIC_REPLACE);
    if (!fault.ok()) {
        return fault;
    }

    auto sp_it = volatile_dir_entries_.find(src_parent);
    if (sp_it == volatile_dir_entries_.end()) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Source missing: " + src);
    }
    auto sf_it = sp_it->second.find(src_base);
    if (sf_it == sp_it->second.end()) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Source missing: " + src);
    }
    const std::uint64_t inode_id = sf_it->second;
    sp_it->second.erase(sf_it);
    volatile_dirs_.insert(dst_parent);
    volatile_dir_entries_[dst_parent][dst_base] = inode_id;
    return Status::Ok();
}

Status FaultFileSystem::remove_file(const std::string &path) {
    const std::string norm = normalize_path(path);
    const auto [parent, base] = split_parent_base(norm);
    std::lock_guard<std::mutex> lk(mu_);
    auto p_it = volatile_dir_entries_.find(parent);
    if (p_it == volatile_dir_entries_.end() || p_it->second.erase(base) == 0) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "File missing: " + norm);
    }
    return Status::Ok();
}

Status FaultFileSystem::create_directories(const std::string &dir_path) {
    const std::string norm = normalize_path(dir_path);
    std::lock_guard<std::mutex> lk(mu_);
    std::string cur;
    for (std::size_t i = 0; i < norm.size(); ++i) {
        cur.push_back(norm[i]);
        if (norm[i] == '/' || i + 1 == norm.size()) {
            const std::string d = (cur.size() > 1 && cur.back() == '/') ? cur.substr(0, cur.size() - 1) : cur;
            volatile_dirs_.insert(d);
            volatile_dir_entries_[d];
        }
    }
    return Status::Ok();
}

Status FaultFileSystem::exists(const std::string &path, bool *out_exists) {
    if (out_exists == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_exists");
    }
    const std::string norm = normalize_path(path);
    const auto [parent, base] = split_parent_base(norm);
    std::lock_guard<std::mutex> lk(mu_);
    if (volatile_dirs_.count(norm) > 0) {
        *out_exists = true;
        return Status::Ok();
    }
    auto p_it = volatile_dir_entries_.find(parent);
    *out_exists = (p_it != volatile_dir_entries_.end() && p_it->second.count(base) > 0);
    return Status::Ok();
}

Status FaultFileSystem::list_dir(const std::string &dir_path, std::vector<std::string> *out_entries) {
    if (out_entries == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_entries");
    }
    out_entries->clear();
    const std::string norm_dir = normalize_path(dir_path);
    std::lock_guard<std::mutex> lk(mu_);
    if (volatile_dirs_.count(norm_dir) == 0) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Directory missing: " + norm_dir);
    }
    std::set<std::string> names;
    auto p_it = volatile_dir_entries_.find(norm_dir);
    if (p_it != volatile_dir_entries_.end()) {
        for (const auto &[name, _] : p_it->second) {
            names.insert(name);
        }
    }
    for (const auto &dpath : volatile_dirs_) {
        if (dpath != norm_dir) {
            const auto [dp, db] = split_parent_base(dpath);
            if (dp == norm_dir) {
                names.insert(db);
            }
        }
    }
    out_entries->assign(names.begin(), names.end());
    return Status::Ok();
}

Status FaultFileSystem::free_space(const std::string & /*path*/, std::uint64_t *out_bytes) {
    if (out_bytes == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_bytes");
    }
    std::lock_guard<std::mutex> lk(mu_);
    std::uint64_t used = 0;
    for (const auto &[_, ino] : inodes_) {
        used += ino.volatile_data.size();
    }
    *out_bytes = (used >= capacity_bytes_) ? 0 : (capacity_bytes_ - used);
    return Status::Ok();
}

Status FaultFileSystem::acquire_data_dir_lock(
    const std::string &data_dir,
    std::unique_ptr<DirLock> *out_lock) {
    if (out_lock == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_lock");
    }
    out_lock->reset();
    const std::string norm = normalize_path(data_dir);
    std::lock_guard<std::mutex> lk(mu_);
    if (active_locks_.count(norm) > 0) {
        return Status::Error(
            UGARIT_ERR_WRITE_BUSY,
            StatusDetail::DATA_DIR_LOCKED,
            "FaultFileSystem lock already held: " + norm);
    }
    active_locks_.insert(norm);
    *out_lock = std::make_unique<FaultDirLock>(this, norm);
    return Status::Ok();
}

Status FaultFileSystem::probe_fs(const std::string & /*path*/, ugarit_fs_info_t *out_info) {
    if (out_info == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_info");
    }
    out_info->kind = UGARIT_FS_EXT4;
    out_info->support = UGARIT_FS_SUPPORTED;
    std::snprintf(out_info->name, sizeof(out_info->name), "FaultFS(ext4)");
    return Status::Ok();
}

void FaultFileSystem::inject_fault(
    FaultOp op,
    std::uint64_t fail_on_call,
    ugarit_status_t err,
    bool sticky) {
    std::lock_guard<std::mutex> lk(mu_);
    fault_rules_.push_back(FaultInjectionRule{op, fail_on_call, err, sticky, 0});
}

void FaultFileSystem::clear_faults() {
    std::lock_guard<std::mutex> lk(mu_);
    fault_rules_.clear();
}

void FaultFileSystem::set_capacity_bytes(std::uint64_t capacity_bytes) {
    std::lock_guard<std::mutex> lk(mu_);
    capacity_bytes_ = capacity_bytes;
}

IoMetrics FaultFileSystem::metrics() const {
    std::lock_guard<std::mutex> lk(mu_);
    return metrics_;
}

void FaultFileSystem::simulate_crash(const CrashSectorSelection &sel) {
    std::lock_guard<std::mutex> lk(mu_);

    auto resolve_volatile_inode = [&](const std::string &raw_path) -> std::uint64_t {
        const std::string norm = normalize_path(raw_path);
        const auto [parent, base] = split_parent_base(norm);
        auto p_it = volatile_dir_entries_.find(parent);
        if (p_it == volatile_dir_entries_.end()) {
            return 0;
        }
        auto f_it = p_it->second.find(base);
        return (f_it == p_it->second.end()) ? 0 : f_it->second;
    };

    auto copy_sector_range = [&](std::uint64_t inode_id, std::size_t off, std::size_t end_off) {
        auto it = inodes_.find(inode_id);
        if (it == inodes_.end()) {
            return;
        }
        const auto &vdata = it->second.volatile_data;
        if (off >= vdata.size()) {
            return;
        }
        const std::size_t copy_end = std::min(end_off, vdata.size());
        auto &ddata = it->second.durable_data;
        if (ddata.size() < copy_end) {
            ddata.resize(copy_end, 0);
        }
        std::memcpy(ddata.data() + off, vdata.data() + off, copy_end - off);
    };

    switch (sel.mode) {
        case CrashSectorSelection::Mode::DROP_ALL_UNSYNCED:
            break;
        case CrashSectorSelection::Mode::PERSIST_SELECTED_SECTORS:
            for (const auto &[raw_path, sec_idx] : sel.selected_sectors) {
                const std::uint64_t id = resolve_volatile_inode(raw_path);
                if (id != 0) {
                    const std::size_t off = static_cast<std::size_t>(sec_idx) * sector_size_;
                    copy_sector_range(id, off, off + sector_size_);
                }
            }
            break;
        case CrashSectorSelection::Mode::PERSIST_SUBSECTOR_PREFIX: {
            const std::uint64_t id = resolve_volatile_inode(sel.target_path);
            if (id != 0) {
                const std::size_t off = static_cast<std::size_t>(sel.target_sector) * sector_size_;
                const std::size_t prefix = std::min(sel.prefix_bytes, sector_size_);
                copy_sector_range(id, off, off + prefix);
            }
            break;
        }
        case CrashSectorSelection::Mode::RANDOM_SUBSET: {
            std::uint64_t rng = sel.seed ^ 0xA0761D6478BD642FULL;
            for (auto &[id, ino] : inodes_) {
                const std::size_t total_sectors = (ino.volatile_data.size() + sector_size_ - 1) / sector_size_;
                for (std::size_t s = 0; s < total_sectors; ++s) {
                    const std::size_t off = s * sector_size_;
                    const std::size_t end_off = std::min(off + sector_size_, ino.volatile_data.size());
                    bool dirty = (ino.durable_data.size() < end_off) ||
                                 (std::memcmp(ino.durable_data.data() + off, ino.volatile_data.data() + off, end_off - off) != 0);
                    if (dirty && (splitmix64(rng) & 1ULL) == 1ULL) {
                        copy_sector_range(id, off, end_off);
                    }
                }
            }
            break;
        }
    }

    volatile_dir_entries_ = durable_dir_entries_;
    volatile_dirs_ = durable_dirs_;

    std::set<std::uint64_t> reachable;
    for (const auto &[_, entries] : durable_dir_entries_) {
        for (const auto &[__, id] : entries) {
            reachable.insert(id);
        }
    }
    for (auto it = inodes_.begin(); it != inodes_.end();) {
        if (reachable.count(it->first) == 0) {
            it = inodes_.erase(it);
        } else {
            it->second.volatile_data = it->second.durable_data;
            ++it;
        }
    }
    active_locks_.clear();
}

void FaultFileSystem::simulate_power_loss() {
    simulate_crash(CrashSectorSelection{});
}

void FaultFileSystem::simulate_reordered_sector_crash(
    const std::string &path,
    const std::vector<std::uint64_t> &persisted_sectors) {
    CrashSectorSelection sel;
    sel.mode = CrashSectorSelection::Mode::PERSIST_SELECTED_SECTORS;
    for (std::uint64_t s : persisted_sectors) {
        sel.selected_sectors.emplace_back(path, s);
    }
    simulate_crash(sel);
}

void FaultFileSystem::simulate_torn_sector_crash(
    const std::string &path,
    std::uint64_t sector_index,
    std::size_t prefix_bytes) {
    CrashSectorSelection sel;
    sel.mode = CrashSectorSelection::Mode::PERSIST_SUBSECTOR_PREFIX;
    sel.target_path = path;
    sel.target_sector = sector_index;
    sel.prefix_bytes = prefix_bytes;
    simulate_crash(sel);
}

void FaultFileSystem::simulate_random_crash(std::uint64_t seed) {
    CrashSectorSelection sel;
    sel.mode = CrashSectorSelection::Mode::RANDOM_SUBSET;
    sel.seed = seed;
    simulate_crash(sel);
}

} // namespace ugarit::framework

#include "ugarit/framework/filesystem.hpp"

#include <algorithm>
#include <filesystem>
#include <system_error>

namespace ugarit::framework {

namespace {

Status status_from_c(ugarit_status_t code, const std::string &context) {
    if (code == UGARIT_OK) {
        return Status::Ok();
    }
    return Status::Error(code, StatusDetail::NONE, context);
}

class HostFileHandle final : public FileHandle {
public:
    explicit HostFileHandle(ugarit_file_t *raw) : raw_(raw) {}

    ~HostFileHandle() override {
        if (raw_ != nullptr) {
            (void)ugarit_io_close(raw_);
            raw_ = nullptr;
        }
    }

    Status pread(
        std::uint64_t offset,
        void *buf,
        std::size_t len,
        std::size_t *out_read) override {
        if (raw_ == nullptr) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "File handle closed");
        }
        return status_from_c(ugarit_io_pread(raw_, offset, buf, len, out_read), "ugarit_io_pread");
    }

    Status pwrite(
        std::uint64_t offset,
        const void *buf,
        std::size_t len,
        std::size_t *out_written) override {
        if (raw_ == nullptr) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "File handle closed");
        }
        return status_from_c(ugarit_io_pwrite(raw_, offset, buf, len, out_written), "ugarit_io_pwrite");
    }

    Status truncate(std::uint64_t size) override {
        if (raw_ == nullptr) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "File handle closed");
        }
        return status_from_c(ugarit_io_truncate(raw_, size), "ugarit_io_truncate");
    }

    Status fsync() override {
        if (raw_ == nullptr) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "File handle closed");
        }
        return status_from_c(ugarit_io_fsync(raw_), "ugarit_io_fsync");
    }

    Status file_size(std::uint64_t *out_size) override {
        if (raw_ == nullptr) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "File handle closed");
        }
        return status_from_c(ugarit_io_fsize(raw_, out_size), "ugarit_io_fsize");
    }

    Status close() override {
        if (raw_ == nullptr) {
            return Status::Ok();
        }
        const ugarit_status_t st = ugarit_io_close(raw_);
        raw_ = nullptr;
        return status_from_c(st, "ugarit_io_close");
    }

private:
    ugarit_file_t *raw_ = nullptr;
};

class HostDirLock final : public DirLock {
public:
    explicit HostDirLock(ugarit_dir_lock_t *raw) : raw_(raw) {}

    ~HostDirLock() override {
        if (raw_ != nullptr) {
            (void)ugarit_io_lock_release(raw_);
            raw_ = nullptr;
        }
    }

    Status release() override {
        if (raw_ == nullptr) {
            return Status::Ok();
        }
        const ugarit_status_t st = ugarit_io_lock_release(raw_);
        raw_ = nullptr;
        return status_from_c(st, "ugarit_io_lock_release");
    }

private:
    ugarit_dir_lock_t *raw_ = nullptr;
};

} // namespace

Status HostFileSystem::open(
    const std::string &path,
    const OpenOptions &opts,
    std::unique_ptr<FileHandle> *out_handle) {
    if (out_handle == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_handle");
    }
    out_handle->reset();

    std::uint32_t flags = 0;
    if (opts.read) {
        flags |= UGARIT_OPEN_READ;
    }
    if (opts.write) {
        flags |= UGARIT_OPEN_WRITE;
    }
    if (opts.create) {
        flags |= UGARIT_OPEN_CREATE;
    }
    if (opts.truncate) {
        flags |= UGARIT_OPEN_TRUNC;
    }

    ugarit_file_t *raw = nullptr;
    const ugarit_status_t st = ugarit_io_open(path.c_str(), flags, &raw);
    if (st != UGARIT_OK) {
        return status_from_c(st, "ugarit_io_open failed: " + path);
    }
    *out_handle = std::make_unique<HostFileHandle>(raw);
    return Status::Ok();
}

Status HostFileSystem::sync_dir(const std::string &dir_path) {
    return status_from_c(ugarit_io_sync_dir(dir_path.c_str()), "ugarit_io_sync_dir: " + dir_path);
}

Status HostFileSystem::atomic_replace(const std::string &src_path, const std::string &dst_path) {
    return status_from_c(
        ugarit_io_atomic_replace(src_path.c_str(), dst_path.c_str()),
        "ugarit_io_atomic_replace: " + src_path + " -> " + dst_path);
}

Status HostFileSystem::remove_file(const std::string &path) {
    return status_from_c(ugarit_io_unlink(path.c_str()), "ugarit_io_unlink: " + path);
}

Status HostFileSystem::create_directories(const std::string &dir_path) {
    return status_from_c(ugarit_io_mkdir_p(dir_path.c_str()), "ugarit_io_mkdir_p: " + dir_path);
}

Status HostFileSystem::exists(const std::string &path, bool *out_exists) {
    if (out_exists == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_exists");
    }
    int flag = 0;
    const ugarit_status_t st = ugarit_io_exists(path.c_str(), &flag);
    if (st != UGARIT_OK) {
        return status_from_c(st, "ugarit_io_exists: " + path);
    }
    *out_exists = (flag != 0);
    return Status::Ok();
}

Status HostFileSystem::list_dir(const std::string &dir_path, std::vector<std::string> *out_entries) {
    if (out_entries == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_entries");
    }
    out_entries->clear();
    std::error_code ec;
    const auto p = path_of(dir_path);
    if (!std::filesystem::exists(p, ec)) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Directory not found: " + dir_path);
    }
    std::filesystem::directory_iterator entry(p, ec);
    for (; !ec && entry != std::filesystem::directory_iterator{}; entry.increment(ec)) {
        out_entries->push_back(utf8_of(entry->path().filename()));
    }
    if (ec) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "The folder " + dir_path + " cannot be read: " + ec.message());
    }
    std::sort(out_entries->begin(), out_entries->end());
    return Status::Ok();
}

Status HostFileSystem::free_space(const std::string &path, std::uint64_t *out_bytes) {
    return status_from_c(ugarit_io_free_space(path.c_str(), out_bytes), "ugarit_io_free_space: " + path);
}

Status HostFileSystem::acquire_data_dir_lock(
    const std::string &data_dir,
    std::unique_ptr<DirLock> *out_lock) {
    if (out_lock == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_lock");
    }
    out_lock->reset();

    ugarit_dir_lock_t *raw = nullptr;
    const ugarit_status_t st = ugarit_io_lock_acquire(data_dir.c_str(), &raw);
    if (st == UGARIT_ERR_WRITE_BUSY) {
        return Status::Error(
            UGARIT_ERR_WRITE_BUSY,
            StatusDetail::DATA_DIR_LOCKED,
            "data_dir/.ugarit.lock is already held: " + data_dir);
    }
    if (st != UGARIT_OK) {
        return status_from_c(st, "ugarit_io_lock_acquire: " + data_dir);
    }
    *out_lock = std::make_unique<HostDirLock>(raw);
    return Status::Ok();
}

Status HostFileSystem::probe_fs(const std::string &path, ugarit_fs_info_t *out_info) {
    return status_from_c(ugarit_io_probe_fs(path.c_str(), out_info), "ugarit_io_probe_fs: " + path);
}

} // namespace ugarit::framework

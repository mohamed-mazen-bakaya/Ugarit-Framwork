#include "ugarit/framework/iouring_filesystem.hpp"

#if defined(__linux__) && defined(UGARIT_HAS_IO_URING)
#include <errno.h>
#include <fcntl.h>
#include <liburing.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <mutex>
#endif

namespace ugarit::framework {

#if defined(__linux__) && defined(UGARIT_HAS_IO_URING)

namespace {

Status status_from_errno(int err, const std::string &context) {
    if (err == ENOENT) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, context + ": " + std::strerror(err));
    }
    return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, context + ": " + std::strerror(err));
}

struct RingState {
    io_uring ring{};
    bool initialized = false;
    std::uint32_t depth = 64U;
    std::mutex ring_mu;

    ~RingState() {
        if (initialized) {
            io_uring_queue_exit(&ring);
            initialized = false;
        }
    }

    Status submit_read(int fd, std::uint64_t offset, void *buf, std::size_t len, std::size_t *out_read) {
        std::lock_guard lk(ring_mu);
        std::size_t total = 0U;
        auto *dst = static_cast<std::uint8_t *>(buf);
        while (total < len) {
            const unsigned chunk = static_cast<unsigned>(
                std::min<std::size_t>(len - total, static_cast<std::size_t>(std::numeric_limits<int>::max())));
            io_uring_sqe *sqe = io_uring_get_sqe(&ring);
            if (sqe == nullptr) {
                return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring_get_sqe failed for read");
            }
            io_uring_prep_read(sqe, fd, dst + total, chunk, offset + total);
            const int sub = io_uring_submit_and_wait(&ring, 1);
            if (sub < 0) {
                if (sub == -EINTR) {
                    continue;
                }
                return status_from_errno(-sub, "io_uring_submit_and_wait(read)");
            }
            io_uring_cqe *cqe = nullptr;
            const int wait_rc = io_uring_wait_cqe(&ring, &cqe);
            if (wait_rc < 0) {
                if (wait_rc == -EINTR) {
                    continue;
                }
                return status_from_errno(-wait_rc, "io_uring_wait_cqe(read)");
            }
            const int res = cqe->res;
            io_uring_cqe_seen(&ring, cqe);
            if (res < 0) {
                if (res == -EINTR || res == -EAGAIN) {
                    continue;
                }
                return status_from_errno(-res, "io_uring read");
            }
            if (res == 0) {
                break;
            }
            total += static_cast<std::size_t>(res);
        }
        if (out_read != nullptr) {
            *out_read = total;
        }
        return Status::Ok();
    }

    Status submit_write(int fd, std::uint64_t offset, const void *buf, std::size_t len, std::size_t *out_written) {
        std::lock_guard lk(ring_mu);
        std::size_t total = 0U;
        const auto *src = static_cast<const std::uint8_t *>(buf);
        while (total < len) {
            const unsigned chunk = static_cast<unsigned>(
                std::min<std::size_t>(len - total, static_cast<std::size_t>(std::numeric_limits<int>::max())));
            io_uring_sqe *sqe = io_uring_get_sqe(&ring);
            if (sqe == nullptr) {
                return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring_get_sqe failed for write");
            }
            io_uring_prep_write(sqe, fd, src + total, chunk, offset + total);
            const int sub = io_uring_submit_and_wait(&ring, 1);
            if (sub < 0) {
                if (sub == -EINTR) {
                    continue;
                }
                return status_from_errno(-sub, "io_uring_submit_and_wait(write)");
            }
            io_uring_cqe *cqe = nullptr;
            const int wait_rc = io_uring_wait_cqe(&ring, &cqe);
            if (wait_rc < 0) {
                if (wait_rc == -EINTR) {
                    continue;
                }
                return status_from_errno(-wait_rc, "io_uring_wait_cqe(write)");
            }
            const int res = cqe->res;
            io_uring_cqe_seen(&ring, cqe);
            if (res < 0) {
                if (res == -EINTR || res == -EAGAIN) {
                    continue;
                }
                return status_from_errno(-res, "io_uring write");
            }
            if (res == 0) {
                return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring write returned 0 bytes");
            }
            total += static_cast<std::size_t>(res);
        }
        if (out_written != nullptr) {
            *out_written = total;
        }
        return Status::Ok();
    }

    Status submit_fsync(int fd, const std::string &context) {
        std::lock_guard lk(ring_mu);
        while (true) {
            io_uring_sqe *sqe = io_uring_get_sqe(&ring);
            if (sqe == nullptr) {
                return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring_get_sqe failed for fsync");
            }
            io_uring_prep_fsync(sqe, fd, 0U);
            const int sub = io_uring_submit_and_wait(&ring, 1);
            if (sub < 0) {
                if (sub == -EINTR) {
                    continue;
                }
                return status_from_errno(-sub, context);
            }
            io_uring_cqe *cqe = nullptr;
            const int wait_rc = io_uring_wait_cqe(&ring, &cqe);
            if (wait_rc < 0) {
                if (wait_rc == -EINTR) {
                    continue;
                }
                return status_from_errno(-wait_rc, context);
            }
            const int res = cqe->res;
            io_uring_cqe_seen(&ring, cqe);
            if (res < 0) {
                if (res == -EINTR) {
                    continue;
                }
                return status_from_errno(-res, context);
            }
            return Status::Ok();
        }
    }

    Status submit_write_and_fsync_linked(int fd, std::uint64_t offset, const void *buf, std::size_t len, std::size_t *out_written) {
        std::lock_guard lk(ring_mu);
        const unsigned chunk = static_cast<unsigned>(
            std::min<std::size_t>(len, static_cast<std::size_t>(std::numeric_limits<int>::max())));
        io_uring_sqe *sqe_w = io_uring_get_sqe(&ring);
        if (sqe_w == nullptr) {
            return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring_get_sqe failed for linked write");
        }
        io_uring_prep_write(sqe_w, fd, buf, chunk, offset);
        sqe_w->flags |= IOSQE_IO_LINK;
        sqe_w->user_data = 1ULL;

        io_uring_sqe *sqe_s = io_uring_get_sqe(&ring);
        if (sqe_s == nullptr) {
            return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring_get_sqe failed for linked fsync");
        }
        io_uring_prep_fsync(sqe_s, fd, 0U);
        sqe_s->user_data = 2ULL;

        int sub = io_uring_submit_and_wait(&ring, 2);
        while (sub == -EINTR) {
            sub = io_uring_submit_and_wait(&ring, 2);
        }
        if (sub < 0) {
            return status_from_errno(-sub, "io_uring_submit_and_wait(linked)");
        }

        int write_res = 0;
        int fsync_res = 0;
        for (int i = 0; i < 2; ++i) {
            io_uring_cqe *cqe = nullptr;
            int wait_rc = io_uring_wait_cqe(&ring, &cqe);
            while (wait_rc == -EINTR) {
                wait_rc = io_uring_wait_cqe(&ring, &cqe);
            }
            if (wait_rc < 0) {
                return status_from_errno(-wait_rc, "io_uring_wait_cqe(linked)");
            }
            if (cqe->user_data == 1ULL) {
                write_res = cqe->res;
            } else {
                fsync_res = cqe->res;
            }
            io_uring_cqe_seen(&ring, cqe);
        }
        if (write_res < 0) {
            return status_from_errno(-write_res, "io_uring linked write");
        }
        if (fsync_res < 0 && fsync_res != -ECANCELED) {
            return status_from_errno(-fsync_res, "io_uring linked fsync");
        }
        if (fsync_res == -ECANCELED) {
            return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring linked fsync canceled");
        }
        if (out_written != nullptr) {
            *out_written = static_cast<std::size_t>(write_res);
        }
        return Status::Ok();
    }
};

class IoUringFileHandle final : public FileHandle {
public:
    IoUringFileHandle(int fd, std::shared_ptr<RingState> ring)
        : fd_(fd), ring_(std::move(ring)) {}

    ~IoUringFileHandle() override {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

    Status pread(std::uint64_t offset, void *buf, std::size_t len, std::size_t *out_read) override {
        if (fd_ < 0 || !ring_) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "File handle closed");
        }
        return ring_->submit_read(fd_, offset, buf, len, out_read);
    }

    Status pwrite(std::uint64_t offset, const void *buf, std::size_t len, std::size_t *out_written) override {
        if (fd_ < 0 || !ring_) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "File handle closed");
        }
        return ring_->submit_write(fd_, offset, buf, len, out_written);
    }

    Status truncate(std::uint64_t size) override {
        if (fd_ < 0) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "File handle closed");
        }
        if (::ftruncate(fd_, static_cast<off_t>(size)) != 0) {
            return status_from_errno(errno, "ftruncate");
        }
        return Status::Ok();
    }

    Status fsync() override {
        if (fd_ < 0 || !ring_) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "File handle closed");
        }
        return ring_->submit_fsync(fd_, "io_uring fsync");
    }

    Status file_size(std::uint64_t *out_size) override {
        if (fd_ < 0 || out_size == nullptr) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid file_size state");
        }
        struct stat st{};
        if (::fstat(fd_, &st) != 0) {
            return status_from_errno(errno, "fstat");
        }
        *out_size = static_cast<std::uint64_t>(st.st_size);
        return Status::Ok();
    }

    Status close() override {
        if (fd_ < 0) {
            return Status::Ok();
        }
        const int rc = ::close(fd_);
        fd_ = -1;
        if (rc != 0) {
            return status_from_errno(errno, "close");
        }
        return Status::Ok();
    }

    int fd() const noexcept { return fd_; }
    const std::shared_ptr<RingState> &ring() const noexcept { return ring_; }

private:
    int fd_ = -1;
    std::shared_ptr<RingState> ring_;
};

} // namespace

struct IoUringFileSystem::Impl {
    std::shared_ptr<RingState> ring;
    HostFileSystem host_fs;
};

bool IoUringFileSystem::is_compiled() noexcept {
    return true;
}

bool IoUringFileSystem::is_available() noexcept {
    io_uring probe{};
    const int rc = io_uring_queue_init(8U, &probe, 0U);
    if (rc != 0) {
        return false;
    }
    io_uring_queue_exit(&probe);
    return true;
}

Status IoUringFileSystem::create(std::uint32_t queue_depth, std::unique_ptr<IoUringFileSystem> *out_fs) {
    if (out_fs == nullptr || queue_depth == 0U || queue_depth > 4096U) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid io_uring queue_depth");
    }
    out_fs->reset();
    auto state = std::make_shared<RingState>();
    state->depth = queue_depth;
    const int rc = io_uring_queue_init(queue_depth, &state->ring, 0U);
    if (rc != 0) {
        return status_from_errno(-rc, "io_uring_queue_init");
    }
    state->initialized = true;
    auto impl = std::make_unique<Impl>();
    impl->ring = std::move(state);
    *out_fs = std::unique_ptr<IoUringFileSystem>(new IoUringFileSystem(std::move(impl)));
    return Status::Ok();
}

IoUringFileSystem::IoUringFileSystem(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
IoUringFileSystem::~IoUringFileSystem() = default;

Status IoUringFileSystem::open(
    const std::string &path,
    const OpenOptions &opts,
    std::unique_ptr<FileHandle> *out_handle) {
    if (out_handle == nullptr || !impl_ || !impl_->ring) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid IoUringFileSystem::open");
    }
    out_handle->reset();

    int flags = O_CLOEXEC;
    if (opts.read && opts.write) {
        flags |= O_RDWR;
    } else if (opts.write) {
        flags |= O_WRONLY;
    } else {
        flags |= O_RDONLY;
    }
    if (opts.create) {
        flags |= O_CREAT;
    }
    if (opts.truncate) {
        flags |= O_TRUNC;
    }

    const int fd = ::open(path.c_str(), flags, 0600);
    if (fd < 0) {
        return status_from_errno(errno, "open(" + path + ")");
    }
    *out_handle = std::make_unique<IoUringFileHandle>(fd, impl_->ring);
    return Status::Ok();
}

Status IoUringFileSystem::sync_dir(const std::string &dir_path) {
    if (!impl_ || !impl_->ring) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "IoUringFileSystem uninitialized");
    }
    const int dfd = ::open(dir_path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) {
        return status_from_errno(errno, "open dir(" + dir_path + ")");
    }
    const Status st = impl_->ring->submit_fsync(dfd, "io_uring sync_dir(" + dir_path + ")");
    ::close(dfd);
    return st;
}

Status IoUringFileSystem::atomic_replace(const std::string &src_path, const std::string &dst_path) {
    return impl_->host_fs.atomic_replace(src_path, dst_path);
}

Status IoUringFileSystem::remove_file(const std::string &path) {
    return impl_->host_fs.remove_file(path);
}

Status IoUringFileSystem::create_directories(const std::string &dir_path) {
    return impl_->host_fs.create_directories(dir_path);
}

Status IoUringFileSystem::exists(const std::string &path, bool *out_exists) {
    return impl_->host_fs.exists(path, out_exists);
}

Status IoUringFileSystem::list_dir(const std::string &dir_path, std::vector<std::string> *out_entries) {
    return impl_->host_fs.list_dir(dir_path, out_entries);
}

Status IoUringFileSystem::free_space(const std::string &path, std::uint64_t *out_bytes) {
    return impl_->host_fs.free_space(path, out_bytes);
}

Status IoUringFileSystem::acquire_data_dir_lock(const std::string &data_dir, std::unique_ptr<DirLock> *out_lock) {
    return impl_->host_fs.acquire_data_dir_lock(data_dir, out_lock);
}

Status IoUringFileSystem::probe_fs(const std::string &path, ugarit_fs_info_t *out_info) {
    return impl_->host_fs.probe_fs(path, out_info);
}

Status IoUringFileSystem::pwrite_and_fsync_linked(
    FileHandle *handle,
    std::uint64_t offset,
    const void *buf,
    std::size_t len) {
    if (handle == nullptr || (len > 0U && buf == nullptr)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid pwrite_and_fsync_linked args");
    }
    auto *ring_handle = dynamic_cast<IoUringFileHandle *>(handle);
    if (ring_handle == nullptr || ring_handle->fd() < 0 || !ring_handle->ring()) {
        Status st = handle->pwrite(offset, buf, len, nullptr);
        if (!st.ok()) return st;
        return handle->fsync();
    }
    if (len == 0U) {
        return handle->fsync();
    }

    std::size_t written = 0U;
    Status st = ring_handle->ring()->submit_write_and_fsync_linked(
        ring_handle->fd(), offset, buf, len, &written);
    if (!st.ok()) {
        return st;
    }
    if (written < len) {
        const auto *rest = static_cast<const std::uint8_t *>(buf) + written;
        st = handle->pwrite(offset + written, rest, len - written, nullptr);
        if (!st.ok()) return st;
        return handle->fsync();
    }
    return Status::Ok();
}

std::uint32_t IoUringFileSystem::queue_depth() const noexcept {
    return (impl_ && impl_->ring) ? impl_->ring->depth : 0U;
}

#else

struct IoUringFileSystem::Impl {};

bool IoUringFileSystem::is_compiled() noexcept {
    return false;
}

bool IoUringFileSystem::is_available() noexcept {
    return false;
}

Status IoUringFileSystem::create(std::uint32_t, std::unique_ptr<IoUringFileSystem> *out_fs) {
    if (out_fs != nullptr) {
        out_fs->reset();
    }
    return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring backend not enabled on this platform");
}

IoUringFileSystem::IoUringFileSystem(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
IoUringFileSystem::~IoUringFileSystem() = default;

Status IoUringFileSystem::open(const std::string &, const OpenOptions &, std::unique_ptr<FileHandle> *out_handle) {
    if (out_handle != nullptr) out_handle->reset();
    return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring backend not enabled");
}

Status IoUringFileSystem::sync_dir(const std::string &) {
    return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring backend not enabled");
}

Status IoUringFileSystem::atomic_replace(const std::string &, const std::string &) {
    return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring backend not enabled");
}

Status IoUringFileSystem::remove_file(const std::string &) {
    return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring backend not enabled");
}

Status IoUringFileSystem::create_directories(const std::string &) {
    return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring backend not enabled");
}

Status IoUringFileSystem::exists(const std::string &, bool *) {
    return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring backend not enabled");
}

Status IoUringFileSystem::list_dir(const std::string &, std::vector<std::string> *) {
    return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring backend not enabled");
}

Status IoUringFileSystem::free_space(const std::string &, std::uint64_t *) {
    return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring backend not enabled");
}

Status IoUringFileSystem::acquire_data_dir_lock(const std::string &, std::unique_ptr<DirLock> *) {
    return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring backend not enabled");
}

Status IoUringFileSystem::probe_fs(const std::string &, ugarit_fs_info_t *) {
    return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "io_uring backend not enabled");
}

Status IoUringFileSystem::pwrite_and_fsync_linked(
    FileHandle *handle,
    std::uint64_t offset,
    const void *buf,
    std::size_t len) {
    if (handle == nullptr || (len > 0U && buf == nullptr)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid pwrite_and_fsync_linked args");
    }
    Status st = handle->pwrite(offset, buf, len, nullptr);
    if (!st.ok()) return st;
    return handle->fsync();
}

std::uint32_t IoUringFileSystem::queue_depth() const noexcept {
    return 0U;
}

#endif

} // namespace ugarit::framework

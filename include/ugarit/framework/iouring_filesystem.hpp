#ifndef UGARIT_FRAMEWORK_IOURING_FILESYSTEM_HPP
#define UGARIT_FRAMEWORK_IOURING_FILESYSTEM_HPP

#include "ugarit/framework/filesystem.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace ugarit::framework {

class IoUringFileSystem final : public FileSystem {
public:
    static bool is_compiled() noexcept;
    static bool is_available() noexcept;
    static Status create(std::uint32_t queue_depth, std::unique_ptr<IoUringFileSystem> *out_fs);

    ~IoUringFileSystem() override;

    IoUringFileSystem(const IoUringFileSystem &) = delete;
    IoUringFileSystem &operator=(const IoUringFileSystem &) = delete;

    [[nodiscard]] Status open(
        const std::string &path,
        const OpenOptions &opts,
        std::unique_ptr<FileHandle> *out_handle) override;
    [[nodiscard]] Status sync_dir(const std::string &dir_path) override;
    [[nodiscard]] Status atomic_replace(
        const std::string &src_path,
        const std::string &dst_path) override;
    [[nodiscard]] Status remove_file(const std::string &path) override;
    [[nodiscard]] Status create_directories(const std::string &dir_path) override;
    [[nodiscard]] Status exists(const std::string &path, bool *out_exists) override;
    [[nodiscard]] Status list_dir(
        const std::string &dir_path,
        std::vector<std::string> *out_entries) override;
    [[nodiscard]] Status free_space(
        const std::string &path,
        std::uint64_t *out_bytes) override;
    [[nodiscard]] Status acquire_data_dir_lock(
        const std::string &data_dir,
        std::unique_ptr<DirLock> *out_lock) override;
    [[nodiscard]] Status probe_fs(
        const std::string &path,
        ugarit_fs_info_t *out_info) override;

    [[nodiscard]] Status pwrite_and_fsync_linked(
        FileHandle *handle,
        std::uint64_t offset,
        const void *buf,
        std::size_t len);

    [[nodiscard]] std::uint32_t queue_depth() const noexcept;

private:
    struct Impl;
    explicit IoUringFileSystem(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

} // namespace ugarit::framework

#endif /* UGARIT_FRAMEWORK_IOURING_FILESYSTEM_HPP */

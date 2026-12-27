#ifndef UGARIT_FRAMEWORK_FILESYSTEM_HPP
#define UGARIT_FRAMEWORK_FILESYSTEM_HPP

#include "ugarit/framework/platform_io.h"
#include "ugarit/framework/status.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <filesystem>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace ugarit::framework {

struct OpenOptions {
    bool read = true;
    bool write = false;
    bool create = false;
    bool truncate = false;
};

class FileHandle {
public:
    virtual ~FileHandle() = default;

    [[nodiscard]] virtual Status pread(
        std::uint64_t offset,
        void *buf,
        std::size_t len,
        std::size_t *out_read = nullptr) = 0;

    [[nodiscard]] virtual Status pwrite(
        std::uint64_t offset,
        const void *buf,
        std::size_t len,
        std::size_t *out_written = nullptr) = 0;

    [[nodiscard]] virtual Status truncate(std::uint64_t size) = 0;
    [[nodiscard]] virtual Status fsync() = 0;
    [[nodiscard]] virtual Status file_size(std::uint64_t *out_size) = 0;
    [[nodiscard]] virtual Status close() = 0;
};

class DirLock {
public:
    virtual ~DirLock() = default;
    [[nodiscard]] virtual Status release() = 0;
};

// Paths are UTF-8 everywhere. The standard library would read a plain string in the code page of Windows.
[[nodiscard]] inline std::filesystem::path path_of(std::string_view utf8) {
    return {std::u8string(utf8.begin(), utf8.end())};
}
[[nodiscard]] inline std::string utf8_of(const std::filesystem::path &path) {
    const auto text = path.u8string();
    return {text.begin(), text.end()};
}

class FileSystem {
public:
    virtual ~FileSystem() = default;

    [[nodiscard]] virtual Status open(
        const std::string &path,
        const OpenOptions &opts,
        std::unique_ptr<FileHandle> *out_handle) = 0;

    [[nodiscard]] virtual Status sync_dir(const std::string &dir_path) = 0;
    [[nodiscard]] virtual Status atomic_replace(
        const std::string &src_path,
        const std::string &dst_path) = 0;
    [[nodiscard]] virtual Status remove_file(const std::string &path) = 0;
    [[nodiscard]] virtual Status create_directories(const std::string &dir_path) = 0;
    [[nodiscard]] virtual Status exists(const std::string &path, bool *out_exists) = 0;
    [[nodiscard]] virtual Status list_dir(
        const std::string &dir_path,
        std::vector<std::string> *out_entries) = 0;
    [[nodiscard]] virtual Status free_space(
        const std::string &path,
        std::uint64_t *out_bytes) = 0;
    [[nodiscard]] virtual Status acquire_data_dir_lock(
        const std::string &data_dir,
        std::unique_ptr<DirLock> *out_lock) = 0;
    [[nodiscard]] virtual Status probe_fs(
        const std::string &path,
        ugarit_fs_info_t *out_info) = 0;
};

class HostFileSystem final : public FileSystem {
public:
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
};

enum class FaultOp {
    PREAD = 0,
    PWRITE = 1,
    TRUNCATE = 2,
    FSYNC = 3,
    SYNC_DIR = 4,
    ATOMIC_REPLACE = 5
};

struct FaultInjectionRule {
    FaultOp op = FaultOp::FSYNC;
    std::uint64_t trigger_call = 1;
    ugarit_status_t error_code = UGARIT_ERR_IO;
    bool sticky = false;
    std::uint64_t call_count = 0;
};

struct CrashSectorSelection {
    enum class Mode {
        DROP_ALL_UNSYNCED = 0,
        PERSIST_SELECTED_SECTORS = 1,
        PERSIST_SUBSECTOR_PREFIX = 2,
        RANDOM_SUBSET = 3
    };

    Mode mode = Mode::DROP_ALL_UNSYNCED;
    std::vector<std::pair<std::string, std::uint64_t>> selected_sectors{};
    std::string target_path{};
    std::uint64_t target_sector = 0;
    std::size_t prefix_bytes = 0;
    std::uint64_t seed = 0;
};

struct IoMetrics {
    std::uint64_t pread_count = 0;
    std::uint64_t pwrite_count = 0;
    std::uint64_t fsync_count = 0;
    std::uint64_t sync_dir_count = 0;
    std::uint64_t atomic_replace_count = 0;
    std::uint64_t bytes_written = 0;
};

class FaultFileSystem final : public FileSystem {
public:
    explicit FaultFileSystem(
        std::size_t sector_size = 512,
        std::uint64_t capacity_bytes = 64ULL * 1024ULL * 1024ULL * 1024ULL);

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

    void inject_fault(
        FaultOp op,
        std::uint64_t fail_on_call,
        ugarit_status_t err = UGARIT_ERR_IO,
        bool sticky = false);
    void clear_faults();

    void set_capacity_bytes(std::uint64_t capacity_bytes);
    [[nodiscard]] IoMetrics metrics() const;

    void simulate_crash(const CrashSectorSelection &sel);
    void simulate_power_loss();
    void simulate_reordered_sector_crash(
        const std::string &path,
        const std::vector<std::uint64_t> &persisted_sectors);
    void simulate_torn_sector_crash(
        const std::string &path,
        std::uint64_t sector_index,
        std::size_t prefix_bytes);
    void simulate_random_crash(std::uint64_t seed);

private:
    friend class FaultFileHandle;
    friend class FaultDirLock;

    struct Inode {
        std::vector<std::uint8_t> durable_data;
        std::vector<std::uint8_t> volatile_data;
    };

    static std::string normalize_path(const std::string &raw);
    static std::pair<std::string, std::string> split_parent_base(const std::string &norm);
    Status check_fault_locked(FaultOp op);
    void release_lock_locked(const std::string &norm_dir);

    std::size_t sector_size_ = 512;
    std::uint64_t capacity_bytes_ = 0;
    mutable std::mutex mu_;

    std::uint64_t next_inode_id_ = 1;
    std::map<std::uint64_t, Inode> inodes_;
    std::set<std::string> durable_dirs_;
    std::set<std::string> volatile_dirs_;
    std::map<std::string, std::map<std::string, std::uint64_t>> durable_dir_entries_;
    std::map<std::string, std::map<std::string, std::uint64_t>> volatile_dir_entries_;
    std::unordered_set<std::string> active_locks_;

    std::vector<FaultInjectionRule> fault_rules_;
    IoMetrics metrics_{};
};

} // namespace ugarit::framework

#endif // UGARIT_FRAMEWORK_FILESYSTEM_HPP

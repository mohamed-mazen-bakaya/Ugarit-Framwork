#include "ugarit/framework/filesystem.hpp"

#include <chrono>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {

struct ChildProc {
#ifdef _WIN32
    HANDLE handle = NULL;
#else
    pid_t pid = -1;
#endif
};

bool spawn_helper(const std::vector<std::string> &args, ChildProc *out_proc) {
#ifdef _WIN32
    std::string cmdline;
    for (std::size_t i = 0; i < args.size(); ++i) {
        if (i > 0) {
            cmdline.push_back(' ');
        }
        cmdline.push_back('"');
        cmdline.append(args[i]);
        cmdline.push_back('"');
    }
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    std::memset(&si, 0, sizeof(si));
    std::memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    std::vector<char> mutable_cmd(cmdline.begin(), cmdline.end());
    mutable_cmd.push_back('\0');
    if (!CreateProcessA(NULL, mutable_cmd.data(), NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        return false;
    }
    CloseHandle(pi.hThread);
    out_proc->handle = pi.hProcess;
    return true;
#else
    pid_t pid = fork();
    if (pid < 0) {
        return false;
    }
    if (pid == 0) {
        std::vector<char *> argv;
        argv.reserve(args.size() + 1);
        for (const auto &a : args) {
            argv.push_back(const_cast<char *>(a.c_str()));
        }
        argv.push_back(nullptr);
        execv(argv[0], argv.data());
        _exit(127);
    }
    out_proc->pid = pid;
    return true;
#endif
}

int wait_child(ChildProc &proc) {
#ifdef _WIN32
    WaitForSingleObject(proc.handle, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(proc.handle, &code);
    CloseHandle(proc.handle);
    proc.handle = NULL;
    return static_cast<int>(code);
#else
    int status = 0;
    while (waitpid(proc.pid, &status, 0) < 0) {
    }
    proc.pid = -1;
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return 128 + WTERMSIG(status);
#endif
}

void kill_child_abruptly(ChildProc &proc) {
#ifdef _WIN32
    TerminateProcess(proc.handle, 9);
    WaitForSingleObject(proc.handle, INFINITE);
    CloseHandle(proc.handle);
    proc.handle = NULL;
#else
    kill(proc.pid, SIGKILL);
    int status = 0;
    while (waitpid(proc.pid, &status, 0) < 0) {
    }
    proc.pid = -1;
#endif
}

} // namespace

int main(int argc, char **argv) {
    using ugarit::framework::DirLock;
    using ugarit::framework::FileHandle;
    using ugarit::framework::HostFileSystem;
    using ugarit::framework::OpenOptions;
    using ugarit::framework::Status;
    using ugarit::framework::StatusDetail;

    if (argc < 2) {
        std::cerr << "Missing c2_lock_helper path argument\n";
        return 2;
    }
    const std::string helper_path = argv[1];

    const std::filesystem::path base =
        std::filesystem::temp_directory_path() / "ugarit_c2_platform_io_test";
    std::error_code ec;
    std::filesystem::remove_all(base, ec);

    HostFileSystem fs;
    if (!fs.create_directories(base.string()).ok()) {
        std::cerr << "create_directories failed\n";
        return 1;
    }

    // 1. File pread / pwrite / truncate / fsync / fsize / atomic_replace
    const std::string tmp_path = (base / "manifest.tmp").string();
    const std::string dst_path = (base / "manifest.json").string();
    {
        std::unique_ptr<FileHandle> fh;
        if (!fs.open(tmp_path, OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &fh).ok()) {
            std::cerr << "open tmp failed\n";
            return 1;
        }
        const char payload[] = "{\"gen\":1}";
        std::size_t wrote = 0;
        if (!fh->pwrite(0, payload, sizeof(payload) - 1, &wrote).ok() || wrote != sizeof(payload) - 1) {
            std::cerr << "pwrite failed\n";
            return 1;
        }
        if (!fh->fsync().ok()) {
            std::cerr << "fsync failed\n";
            return 1;
        }
        std::uint64_t sz = 0;
        if (!fh->file_size(&sz).ok() || sz != sizeof(payload) - 1) {
            std::cerr << "file_size mismatch\n";
            return 1;
        }
        (void)fh->close();
    }

    if (!fs.atomic_replace(tmp_path, dst_path).ok()) {
        std::cerr << "atomic_replace (fresh) failed\n";
        return 1;
    }

    // Replace existing destination
    {
        std::unique_ptr<FileHandle> fh;
        if (!fs.open(tmp_path, OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &fh).ok()) {
            return 1;
        }
        const char payload2[] = "{\"gen\":2}";
        if (!fh->pwrite(0, payload2, sizeof(payload2) - 1).ok() || !fh->fsync().ok() || !fh->close().ok()) {
            return 1;
        }
        if (!fs.atomic_replace(tmp_path, dst_path).ok()) {
            std::cerr << "atomic_replace (overwrite) failed\n";
            return 1;
        }
        std::unique_ptr<FileHandle> rfh;
        if (!fs.open(dst_path, OpenOptions{.read = true}, &rfh).ok()) {
            return 1;
        }
        char buf[16] = {};
        std::size_t got = 0;
        if (!rfh->pread(0, buf, sizeof(buf), &got).ok() || got != sizeof(payload2) - 1 ||
            std::memcmp(buf, payload2, got) != 0) {
            std::cerr << "pread verification failed after atomic_replace\n";
            return 1;
        }
        (void)rfh->close();
    }

    // 2. free_space and probe_fs
    std::uint64_t free_bytes = 0;
    if (!fs.free_space(base.string(), &free_bytes).ok() || free_bytes == 0) {
        std::cerr << "free_space failed\n";
        return 1;
    }
    ugarit_fs_info_t fs_info{};
    if (!fs.probe_fs(base.string(), &fs_info).ok()) {
        std::cerr << "probe_fs failed\n";
        return 1;
    }
    if (fs_info.support == UGARIT_FS_UNSUPPORTED) {
        std::cerr << "Test temp dir reported unsupported FS: " << fs_info.name << '\n';
        return 1;
    }

    // 3. Dual-instance lock refusal + non-inheritable handle check
    std::unique_ptr<DirLock> parent_lock;
    if (!fs.acquire_data_dir_lock(base.string(), &parent_lock).ok()) {
        std::cerr << "Parent failed to acquire initial .ugarit.lock\n";
        return 1;
    }

    ChildProc contender{};
    if (!spawn_helper({helper_path, "--try-lock", base.string()}, &contender)) {
        std::cerr << "Failed to spawn contender helper\n";
        return 1;
    }
    if (wait_child(contender) != 7) {
        std::cerr << "Second instance did not refuse with UGARIT_ERR_WRITE_BUSY (7)\n";
        return 1;
    }

    ChildProc sleeper{};
    if (!spawn_helper({helper_path, "--sleep-ms", "800"}, &sleeper)) {
        std::cerr << "Failed to spawn sleeper helper\n";
        return 1;
    }
    // Release parent lock while sleeper child is still running; non-inheritable handle means lock frees immediately.
    if (!parent_lock->release().ok()) {
        std::cerr << "Parent lock release failed\n";
        return 1;
    }
    parent_lock.reset();
    if (!fs.acquire_data_dir_lock(base.string(), &parent_lock).ok()) {
        std::cerr << "Spawned child inherited .ugarit.lock handle!\n";
        kill_child_abruptly(sleeper);
        return 1;
    }
    (void)parent_lock->release();
    parent_lock.reset();
    (void)wait_child(sleeper);

    // 4. Abnormal termination (SIGKILL / TerminateProcess) releases lock cleanly
    const std::string ready_file = (base / "holder.ready").string();
    ChildProc holder{};
    if (!spawn_helper({helper_path, "--hold-lock", base.string(), ready_file}, &holder)) {
        std::cerr << "Failed to spawn lock-holder helper\n";
        return 1;
    }
    bool ready = false;
    for (int i = 0; i < 100; ++i) {
        if (fs.exists(ready_file, &ready).ok() && ready) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    if (!ready) {
        kill_child_abruptly(holder);
        std::cerr << "Lock-holder helper never became ready\n";
        return 1;
    }

    std::unique_ptr<DirLock> blocked_lock;
    const Status busy_st = fs.acquire_data_dir_lock(base.string(), &blocked_lock);
    if (busy_st.code != UGARIT_ERR_WRITE_BUSY || busy_st.detail != StatusDetail::DATA_DIR_LOCKED) {
        kill_child_abruptly(holder);
        std::cerr << "Expected DATA_DIR_LOCKED while holder alive, got: " << busy_st.format() << '\n';
        return 1;
    }

    kill_child_abruptly(holder);

    if (!fs.acquire_data_dir_lock(base.string(), &parent_lock).ok()) {
        std::cerr << "Failed to acquire .ugarit.lock after SIGKILL/TerminateProcess\n";
        return 1;
    }
    (void)parent_lock->release();

    std::filesystem::remove_all(base, ec);
    return 0;
}

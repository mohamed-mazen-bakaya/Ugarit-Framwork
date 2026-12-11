#include "ugarit/framework/wal.hpp"

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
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

bool spawn_proc(const std::vector<std::string> &args, ChildProc *out) {
#ifdef _WIN32
    std::string cmdline;
    for (std::size_t i = 0; i < args.size(); ++i) {
        if (i > 0) cmdline.push_back(' ');
        cmdline.push_back('"');
        cmdline.append(args[i]);
        cmdline.push_back('"');
    }
    STARTUPINFOA si{};
    PROCESS_INFORMATION pi{};
    si.cb = sizeof(si);
    std::vector<char> mutable_cmd(cmdline.begin(), cmdline.end());
    mutable_cmd.push_back('\0');
    if (!CreateProcessA(NULL, mutable_cmd.data(), NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        return false;
    }
    CloseHandle(pi.hThread);
    out->handle = pi.hProcess;
    return true;
#else
    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        std::vector<char *> argv;
        for (const auto &a : args) argv.push_back(const_cast<char *>(a.c_str()));
        argv.push_back(nullptr);
        execv(argv[0], argv.data());
        _exit(127);
    }
    out->pid = pid;
    return true;
#endif
}

void kill_abruptly(ChildProc &proc) {
#ifdef _WIN32
    TerminateProcess(proc.handle, 9);
    WaitForSingleObject(proc.handle, INFINITE);
    CloseHandle(proc.handle);
    proc.handle = NULL;
#else
    kill(proc.pid, SIGKILL);
    int st = 0;
    while (waitpid(proc.pid, &st, 0) < 0) {
    }
    proc.pid = -1;
#endif
}

std::uint64_t read_max_acked(const std::string &ack_file) {
    std::ifstream ifs(ack_file);
    std::uint64_t max_lsn = 0;
    std::string line;
    while (std::getline(ifs, line)) {
        if (!line.empty()) {
            const std::uint64_t v = std::strtoull(line.c_str(), nullptr, 10);
            if (v > max_lsn) max_lsn = v;
        }
    }
    return max_lsn;
}

} // namespace

int main(int argc, char **argv) {
    using namespace ugarit::framework;

    if (argc < 2) {
        std::cerr << "Missing c4_sigkill_helper path\n";
        return 2;
    }
    const std::string helper = argv[1];

    const std::filesystem::path base = std::filesystem::temp_directory_path() / "ugarit_c4_sigkill_test";
    std::error_code ec;
    std::filesystem::remove_all(base, ec);
    std::filesystem::create_directories(base, ec);

    const std::string db_dir = (base / "db").string();
    const std::string ks_dir = (base / "ks").string();
    const std::string ack_file = (base / "acked.log").string();

    HostFileSystem fs;
    LocalKeyStore ks(&fs, ks_dir);
    ugarit_uuid_t uuid{};
    for (std::size_t i = 0; i < 16; ++i) uuid.bytes[i] = static_cast<std::uint8_t>(0x80 + i);
    if (!WalEngine::init_fresh(&fs, &ks, db_dir, uuid).ok()) {
        return 1;
    }

    for (int round = 0; round < 10; ++round) {
        ChildProc child{};
        if (!spawn_proc({helper, db_dir, ks_dir, ack_file}, &child)) {
            return 1;
        }
        const std::uint64_t start_acked = read_max_acked(ack_file);
        for (int wait = 0; wait < 100; ++wait) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            if (read_max_acked(ack_file) >= start_acked + 5ULL) {
                break;
            }
        }
        kill_abruptly(child);

        const std::uint64_t expected_acked = read_max_acked(ack_file);
        WalRecoveryResult rec{};
        const Status rst = WalEngine::recover(&fs, &ks, db_dir, {}, &rec);
        if (!rst.ok()) {
            std::cerr << "SIGKILL round " << round << " recovery failed: " << rst.format() << '\n';
            std::filesystem::remove_all(base, ec);
            return 1;
        }
        if (rec.last_replayed_lsn < expected_acked) {
            std::cerr << "SIGKILL round " << round << " lost commits! acked=" << expected_acked
                      << " replayed=" << rec.last_replayed_lsn << '\n';
            std::filesystem::remove_all(base, ec);
            return 1;
        }
    }

    std::filesystem::remove_all(base, ec);
    return 0;
}

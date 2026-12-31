// A program in its walls: what it can still do, and what it cannot. The test starts itself as that program.
#include "ugarit/framework/confined_process.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#include <winsock2.h>
#include <windows.h>
#else
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <netinet/in.h>
#if defined(__linux__)
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/xattr.h>
#endif
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace fw = ugarit::framework;
namespace fs = std::filesystem;

namespace {

void check(bool right, const char *what) {
    if (right) return;
    std::cerr << "FAILED: " << what << '\n';
    std::_Exit(EXIT_FAILURE);
}

// ---- The program inside ----

bool starts_another() {
#if defined(_WIN32)
    STARTUPINFOW start{};
    start.cb = sizeof(start);
    PROCESS_INFORMATION made{};
    wchar_t line[] = L"cmd.exe /c exit";
    const bool started = CreateProcessW(nullptr, line, nullptr, nullptr, FALSE, 0U, nullptr, nullptr, &start, &made) != 0;
    if (started) TerminateProcess(made.hProcess, 0U);
    return started;
#else
    const auto other = ::fork();
    if (other == 0) ::_exit(0);
    return other > 0;
#endif
}

bool opens_socket() {
#if defined(_WIN32)
    return true;
#else
    const int one = ::socket(AF_INET, SOCK_STREAM, 0);
    return one >= 0;
#endif
}

#if defined(__linux__)
// What it can do to its owner, which can be a process of the same user
std::string touches_owner(pid_t owner) {
    std::string done;
    const auto note = [&](const char *what, bool worked) { if (worked) done += std::string(done.empty() ? "" : ", ") + what; };
    rlimit limit{};
    note("limits", ::prlimit(owner, RLIMIT_CORE, nullptr, &limit) == 0);
    cpu_set_t processors;
    CPU_ZERO(&processors);
    CPU_SET(0, &processors);
    note("processors", ::sched_setaffinity(owner, sizeof(processors), &processors) == 0);
    note("priority", ::setpriority(PRIO_PROCESS, static_cast<id_t>(owner), 1) == 0);
    const sched_param plan{};
    note("schedule", ::sched_setscheduler(owner, SCHED_BATCH, &plan) == 0);
    note("signals of a file", ::fcntl(0, F_SETOWN, owner) == 0);
    note("another signal of a file", ::fcntl(0, F_SETSIG, SIGKILL) == 0);
    const int one = owner;
    note("signals of a device", ::ioctl(0, FIOSETOWN, &one) == 0 || errno != EPERM);
    // Its own limits it may still read.
    note("not even its own limits", ::getrlimit(RLIMIT_NOFILE, &limit) != 0);
    return done.empty() ? "nothing" : done;
}
std::string changes_file(const char *file) {
    std::string done;
    const auto note = [&](const char *what, bool worked) { if (worked) done += std::string(done.empty() ? "" : ", ") + what; };
    note("rights", ::chmod(file, 0777) == 0);
    note("owner", ::chown(file, ::getuid(), ::getgid()) == 0);
    note("times", ::utimes(file, nullptr) == 0);
    note("attributes", ::setxattr(file, "user.x", "x", 1U, 0) == 0);
    note("size", ::truncate(file, 1) == 0);
    note("name", ::rename(file, (std::string(file) + "2").c_str()) == 0);
    note("link", ::link(file, (std::string(file) + "3").c_str()) == 0);
    note("removal", ::unlink(file) == 0);
    return done.empty() ? "nothing" : done;
}
#endif

std::string answer(const std::string &question) {
    const auto yes = [](bool value) { return std::string(value ? "yes" : "no"); };
    const auto rest = question.size() > 2U ? question.substr(2) : std::string();
    switch (question[0]) {
    case 'e': return rest;
    case 'r': return yes(static_cast<bool>(std::ifstream(rest)));
    case 'w': {
        std::ofstream file(rest);
        file << "x";
        file.flush();
        return yes(file.good());
    }
    case 'l': {
        std::error_code failed;
        const fs::directory_iterator files(rest, failed);
        return yes(!failed);
    }
    case 'p': return yes(starts_another());
    case 's': return yes(opens_socket());
    case 'v': return std::getenv(rest.c_str()) != nullptr ? std::getenv(rest.c_str()) : "nothing";
    case 't': {
        int out = 0;
        std::thread([&] { out = 5; }).join();
        return std::to_string(out);
    }
    case 'm': {
        void *volatile memory = std::malloc(1U << 30U); // volatile: the compiler must not leave it out
        if (memory != nullptr) std::memset(memory, 1, 1U << 30U);
        return yes(memory != nullptr);
    }
    case 'k': {
#if !defined(_WIN32)
        return yes(::kill(static_cast<pid_t>(std::stol(rest)), 0) == 0);
#else
        return "no";
#endif
    }
#if defined(__linux__)
    case 'o': return touches_owner(static_cast<pid_t>(std::stol(rest)));
    case 'c': return changes_file(rest.c_str());
#endif
    case 'x': std::_Exit(3);
    case 'f':
        for (volatile unsigned n = 0;; n = n + 1U) {}
    default: return "?";
    }
}

int inside() {
#if defined(_WIN32)
    (void)_setmode(0, _O_BINARY);
    (void)_setmode(1, _O_BINARY);
#endif
    for (;;) {
        std::uint32_t size = 0;
        if (std::fread(&size, sizeof(size), 1U, stdin) != 1U) return 0;
        std::string text(size, '\0');
        if (std::fread(text.data(), 1U, size, stdin) != size) return 0;
        const auto out = answer(text);
        size = static_cast<std::uint32_t>(out.size());
        std::fwrite(&size, sizeof(size), 1U, stdout);
        std::fwrite(out.data(), 1U, out.size(), stdout);
        std::fflush(stdout);
    }
}

// ---- Its owner ----

fw::Status ask(fw::ConfinedProcess &process, const std::string &question, std::string &out, const fw::ConfinedProcess::GoOn &go_on = {}) {
    auto size = static_cast<std::uint32_t>(question.size());
    std::string bytes(sizeof(size), '\0');
    std::memcpy(bytes.data(), &size, sizeof(size));
    auto status = process.write(bytes + question, go_on);
    if (status.ok()) status = process.read(reinterpret_cast<char *>(&size), sizeof(size), go_on);
    if (!status.ok()) return status;
    out.assign(size, '\0');
    return process.read(out.data(), size, go_on);
}

std::string said(fw::ConfinedProcess &process, const std::string &question) {
    std::string out;
    const auto status = ask(process, question, out);
    if (!status.ok()) std::cerr << question.substr(0, 40) << " -> " << status.format() << '\n';
    check(status.ok(), "An answer");
    return out;
}

} // namespace

int main(int argc, char **argv) {
    if (argc == 2 && std::strcmp(argv[1], "inside") == 0) return inside();
    const auto home = fs::temp_directory_path() / ("ugarit-confined-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    const auto open = home / "open", closed = home / "closed";
    fs::create_directories(open);
    fs::create_directories(closed);
    // Everyone can read here, so that also a server of root can start it.
    const auto own = open / fs::path(argv[0]).filename();
    fs::copy_file(argv[0], own);
    std::ofstream(open / "public.txt") << "public";
    std::ofstream(closed / "secret.txt") << "secret";
#if !defined(_WIN32)
    fs::permissions(open, fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec | fs::perms::others_read | fs::perms::others_exec);
    fs::permissions(home, fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec | fs::perms::others_read | fs::perms::others_exec);
#endif
    fw::ConfinedProgram program;
    program.command = {fs::absolute(own).string(), "inside"};
    program.environment = {"GREETING=hello \"you\""};
    program.readable = {open.string(), "/usr", "/lib", "/lib64", "/etc/ld.so.cache"};
    program.max_memory = 256U << 20U;
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    program.max_memory = 0U; // The sanitizer reserves terabytes.
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
    program.max_memory = 0U;
#endif
#endif
    std::unique_ptr<fw::ConfinedProcess> process;
    auto status = fw::ConfinedProcess::start(program, process);
    if (!status.ok()) std::cerr << status.format() << '\n';
    check(status.ok(), "The start");
    const auto walls = fw::ConfinedProcess::walls();
    std::cout << "files " << walls.files << ", network " << walls.network << '\n';

    check(said(*process, "e some words") == "some words", "An echo");
    const std::string large(5U << 20U, 'z');
    check(said(*process, "e " + large) == large, "A large text");
    check(said(*process, "t") == "5", "A thread");
    check(said(*process, "v GREETING") == "hello \"you\"", "The environment");
    check(said(*process, "v PATH") == "nothing" && said(*process, "v HOME") == "nothing", "No other environment");
    check(said(*process, "w " + (open / "new.txt").string()) == "no", "It writes no file");
    check(said(*process, "p") == "no" || !walls.network, "It starts no program");
#if !defined(_WIN32)
    check(said(*process, "r " + (open / "public.txt").string()) == "yes", "A file it may read");
    if (walls.files) {
        check(said(*process, "r " + (closed / "secret.txt").string()) == "no", "A file it may not read");
        check(said(*process, "l " + closed.string()) == "no" && said(*process, "l /") == "no", "A folder it may not read");
        check(said(*process, "r /etc/passwd") == "no" && said(*process, "r /proc/" + std::to_string(::getpid()) + "/status") == "no", "Files of the system");
    }
    if (walls.network) {
        check(said(*process, "s") == "no", "The network");
        check(said(*process, "k " + std::to_string(::getpid())) == "no", "A signal to its owner");
#if defined(__linux__)
        check(said(*process, "o " + std::to_string(::getpid())) == "nothing", "Its owner stays as it is");
        if (walls.files) check(said(*process, "c " + (open / "public.txt").string()) == "nothing" && said(*process, "c " + (closed / "secret.txt").string()) == "nothing", "Files stay as they are");
#endif
    }
#endif
    if (program.max_memory != 0U) check(said(*process, "m") == "no", "Its memory has a limit");
    std::string out;
    check(!ask(*process, "x", out).ok(), "The end of the process is an error");

    // An endless loop ends when the owner wants it.
    check(fw::ConfinedProcess::start(program, process).ok(), "Another start");
    const auto start = std::chrono::steady_clock::now();
    status = ask(*process, "f", out, [&] {
        return std::chrono::steady_clock::now() - start < std::chrono::milliseconds(200) ? fw::Status::Ok() : fw::Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, fw::StatusDetail::NONE, "Too long");
    });
    process.reset();
    check(status.code == UGARIT_ERR_LIMIT_EXCEEDED && std::chrono::steady_clock::now() - start < std::chrono::seconds(5), "An endless loop");
    program.command[0] = (open / "missing").string();
    status = fw::ConfinedProcess::start(program, process);
    check(!status.ok() || !ask(*process, "e x", out).ok(), "A program that does not exist");
    process.reset();
    std::error_code ignored;
    fs::remove_all(home, ignored);
    std::cout << "All checks passed\n";
    return EXIT_SUCCESS;
}

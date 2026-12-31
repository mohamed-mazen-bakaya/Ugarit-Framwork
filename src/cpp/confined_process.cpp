#include "ugarit/framework/confined_process.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <utility>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#include <atomic>
#include <iterator>
#else
#include <csignal>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#if defined(__linux__)
#include <array>
#include <cstddef>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/sockios.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#if __has_include(<linux/landlock.h>)
#include <linux/landlock.h>
#define UGARIT_LANDLOCK 1
#endif
#if defined(__x86_64__)
#define UGARIT_SECCOMP_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define UGARIT_SECCOMP_ARCH AUDIT_ARCH_AARCH64
#endif
#endif

namespace ugarit::framework {
namespace {

constexpr int wait_ms = 20; // Between two questions whether to go on

Status io_error(std::string message) { return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, std::move(message)); }
Status ended() { return io_error("The process has ended"); }

} // namespace

#if defined(_WIN32)

namespace {

struct Handle {
    HANDLE value = nullptr;
    Handle() = default;
    explicit Handle(HANDLE handle) : value(handle == INVALID_HANDLE_VALUE ? nullptr : handle) {}
    ~Handle() { close(); }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
    void close() {
        if (value != nullptr) CloseHandle(value);
        value = nullptr;
    }
};

std::wstring wide(std::string_view text) {
    if (text.empty()) return {};
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    std::wstring out(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size);
    return out;
}

// As CommandLineToArgvW reads it
std::wstring quoted(const std::wstring &argument) {
    std::wstring out = L"\"";
    std::size_t slashes = 0;
    for (const wchar_t c : argument) {
        if (c == L'\\') {
            ++slashes;
            continue;
        }
        out.append(c == L'"' ? 2U * slashes + 1U : slashes, L'\\');
        slashes = 0;
        out += c;
    }
    out.append(2U * slashes, L'\\');
    return out + L'"';
}

Status system_error(const char *what) { return io_error(std::string(what) + " failed with Windows error " + std::to_string(GetLastError())); }

// Its end for the owner works without waiting, and the other one is inherited.
Status make_pipe(bool owner_writes, Handle &mine, Handle &other) {
    static std::atomic<unsigned> number{0};
    const auto name = L"\\\\.\\pipe\\ugarit-confined-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(number.fetch_add(1U));
    mine.value = CreateNamedPipeW(name.c_str(), (owner_writes ? PIPE_ACCESS_OUTBOUND : PIPE_ACCESS_INBOUND) | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                  PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS, 1U, 65536U, 65536U, 0U, nullptr);
    if (mine.value == INVALID_HANDLE_VALUE) {
        mine.value = nullptr;
        return system_error("CreateNamedPipe");
    }
    SECURITY_ATTRIBUTES inherit{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    other.value = CreateFileW(name.c_str(), owner_writes ? GENERIC_READ : GENERIC_WRITE, 0U, &inherit, OPEN_EXISTING, 0U, nullptr);
    if (other.value == INVALID_HANDLE_VALUE) {
        other.value = nullptr;
        return system_error("CreateFile for a pipe");
    }
    return Status::Ok();
}

struct Sid {
    PSID value = nullptr;
    explicit Sid(const wchar_t *text) { (void)ConvertStringSidToSidW(text, &value); }
    ~Sid() { LocalFree(value); }
    Sid(const Sid &) = delete;
    Sid &operator=(const Sid &) = delete;
};

// A token that opens only what every user may open, and changes nothing. Files of the account of the owner stay closed.
Status make_token(Handle &out) {
    Handle own;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT, &own.value)) return system_error("OpenProcessToken");
    const Sid everyone(L"S-1-1-0"), users(L"S-1-5-32-545"), restricted(L"S-1-5-12"), administrators(L"S-1-5-32-544"), low(L"S-1-16-4096");
    DWORD size = 0;
    (void)GetTokenInformation(own.value, TokenGroups, nullptr, 0U, &size);
    std::vector<unsigned char> groups(size);
    if (size == 0U || !GetTokenInformation(own.value, TokenGroups, groups.data(), size, &size)) return system_error("GetTokenInformation");
    SID_AND_ATTRIBUTES allowed[4] = {{everyone.value, 0U}, {users.value, 0U}, {restricted.value, 0U}, {}};
    DWORD count = 3U;
    const auto *list = reinterpret_cast<const TOKEN_GROUPS *>(groups.data());
    for (DWORD i = 0; i < list->GroupCount; ++i) {
        // The session, for the objects that Windows itself needs
        if ((list->Groups[i].Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID && count < 4U) allowed[count++] = {list->Groups[i].Sid, 0U};
    }
    SID_AND_ATTRIBUTES denied{administrators.value, 0U};
    if (!CreateRestrictedToken(own.value, DISABLE_MAX_PRIVILEGE, 1U, &denied, 0U, nullptr, count, allowed, &out.value)) return system_error("CreateRestrictedToken");
    TOKEN_MANDATORY_LABEL label{{low.value, SE_GROUP_INTEGRITY}};
    if (!SetTokenInformation(out.value, TokenIntegrityLevel, &label, static_cast<DWORD>(sizeof(label)) + GetLengthSid(low.value))) return system_error("SetTokenInformation");
    return Status::Ok();
}

} // namespace

struct ConfinedProcess::System {
    Handle process, job, input, output, done;

    ~System() {
        if (job.value != nullptr) (void)TerminateJobObject(job.value, 1U);
    }
    // Why it says nothing more
    Status gone() const {
        DWORD code = 0;
        if (WaitForSingleObject(process.value, 1000U) == WAIT_OBJECT_0 && GetExitCodeProcess(process.value, &code)) {
            if (code == 0xC0000022U) return io_error("The program does not start, because not every user of this computer may read its folder");
            if (code == 0xC0000135U) return io_error("The program does not start, because a DLL is missing or not every user of this computer may read it");
        }
        return ended();
    }
    Status move(bool writes, char *data, std::size_t size, const GoOn &go_on) {
        while (size > 0U) {
            OVERLAPPED work{};
            work.hEvent = done.value;
            const auto part = static_cast<DWORD>(std::min<std::size_t>(size, 1U << 20U));
            HANDLE pipe = writes ? input.value : output.value;
            const BOOL started = writes ? WriteFile(pipe, data, part, nullptr, &work) : ReadFile(pipe, data, part, nullptr, &work);
            if (!started && GetLastError() != ERROR_IO_PENDING) return gone();
            DWORD moved = 0;
            while (!GetOverlappedResultEx(pipe, &work, &moved, static_cast<DWORD>(wait_ms), FALSE)) {
                if (GetLastError() != WAIT_TIMEOUT && GetLastError() != ERROR_IO_INCOMPLETE) return gone();
                const auto status = go_on ? go_on() : Status::Ok();
                if (!status.ok()) {
                    (void)CancelIoEx(pipe, &work);
                    (void)GetOverlappedResult(pipe, &work, &moved, TRUE);
                    return status;
                }
            }
            if (moved == 0U) return gone();
            data += moved;
            size -= moved;
        }
        return Status::Ok();
    }
};

ConfinedProcess::Walls ConfinedProcess::walls() { return {true, false}; }

Status ConfinedProcess::start(const ConfinedProgram &program, std::unique_ptr<ConfinedProcess> &out) {
    if (program.command.empty()) return io_error("No program");
    auto system = std::make_unique<System>();
    Handle its_input, its_output, token, nothing;
    auto status = make_pipe(true, system->input, its_input);
    if (status.ok()) status = make_pipe(false, system->output, its_output);
    if (status.ok()) status = make_token(token);
    if (!status.ok()) return status;
    system->done.value = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    system->job.value = CreateJobObjectW(nullptr, nullptr);
    if (system->done.value == nullptr || system->job.value == nullptr) return system_error("CreateJobObject");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    limits.BasicLimitInformation.ActiveProcessLimit = 1U;
    if (program.max_memory != 0U) {
        limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        limits.ProcessMemoryLimit = program.max_memory;
    }
    JOBOBJECT_BASIC_UI_RESTRICTIONS screen{JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_EXITWINDOWS | JOB_OBJECT_UILIMIT_GLOBALATOMS | JOB_OBJECT_UILIMIT_HANDLES |
                                           JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS | JOB_OBJECT_UILIMIT_WRITECLIPBOARD};
    if (!SetInformationJobObject(system->job.value, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) ||
        !SetInformationJobObject(system->job.value, JobObjectBasicUIRestrictions, &screen, sizeof(screen))) return system_error("SetInformationJobObject");

    SECURITY_ATTRIBUTES inherit{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    nothing.value = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &inherit, OPEN_EXISTING, 0U, nullptr);
    if (nothing.value == INVALID_HANDLE_VALUE) nothing.value = nullptr;
    HANDLE handles[3] = {its_input.value, its_output.value, nothing.value}; // No others are inherited.
    SIZE_T size = 0;
    (void)InitializeProcThreadAttributeList(nullptr, 1U, 0U, &size);
    std::vector<unsigned char> memory(size);
    auto *list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(memory.data());
    if (!InitializeProcThreadAttributeList(list, 1U, 0U, &size) ||
        !UpdateProcThreadAttribute(list, 0U, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles, sizeof(HANDLE) * (nothing.value != nullptr ? 3U : 2U), nullptr, nullptr)) {
        return system_error("UpdateProcThreadAttribute");
    }
    STARTUPINFOEXW start{};
    start.StartupInfo.cb = sizeof(start);
    start.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    start.StartupInfo.hStdInput = its_input.value;
    start.StartupInfo.hStdOutput = its_output.value;
    start.StartupInfo.hStdError = nothing.value;
    start.lpAttributeList = list;
    std::wstring line, environment;
    for (const auto &argument : program.command) line += (line.empty() ? L"" : L" ") + quoted(wide(argument));
    auto variables = program.environment;
    wchar_t windows[MAX_PATH]{};
    std::wstring root;
    if (GetWindowsDirectoryW(windows, MAX_PATH) != 0U) root = L"SystemRoot=" + std::wstring(windows);
    std::sort(variables.begin(), variables.end());
    for (const auto &variable : variables) environment += wide(variable) + L'\0';
    if (!root.empty()) environment += root + L'\0'; // Programs do not start without it.
    environment += L'\0';
    PROCESS_INFORMATION made{};
    const BOOL started = CreateProcessAsUserW(token.value, wide(program.command[0]).c_str(), line.data(), nullptr, nullptr, TRUE,
                                              CREATE_SUSPENDED | DETACHED_PROCESS | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT, environment.data(), windows, &start.StartupInfo, &made);
    const auto failed = started ? Status::Ok() : system_error(("The start of " + program.command[0]).c_str());
    DeleteProcThreadAttributeList(list);
    if (!started) return failed;
    system->process.value = made.hProcess;
    const Handle thread(made.hThread);
    if (!AssignProcessToJobObject(system->job.value, made.hProcess)) {
        const auto error = system_error("AssignProcessToJobObject");
        (void)TerminateProcess(made.hProcess, 1U);
        return error;
    }
    (void)ResumeThread(made.hThread);
    out.reset(new ConfinedProcess(std::move(system)));
    return Status::Ok();
}

Status ConfinedProcess::write(std::string_view bytes, const GoOn &go_on) { return system_->move(true, const_cast<char *>(bytes.data()), bytes.size(), go_on); }
Status ConfinedProcess::read(char *to, std::size_t size, const GoOn &go_on) { return system_->move(false, to, size, go_on); }

#else

struct ConfinedProcess::System {
    pid_t process = -1;
    int socket = -1; // Both directions

    ~System() {
        if (socket >= 0) (void)::close(socket);
        if (process <= 0) return;
        (void)::kill(process, SIGKILL);
        while (::waitpid(process, nullptr, 0) < 0 && errno == EINTR) {}
    }
    Status wait(short events, const GoOn &go_on) const {
        for (;;) {
            pollfd one{socket, events, 0};
            const int ready = ::poll(&one, 1U, wait_ms);
            if (ready > 0) return Status::Ok();
            if (ready < 0 && errno != EINTR) return ended();
            const auto status = go_on ? go_on() : Status::Ok();
            if (!status.ok()) return status;
        }
    }
};

#if defined(__linux__)

namespace {

#if defined(UGARIT_LANDLOCK)
int landlock_version() { return static_cast<int>(::syscall(SYS_landlock_create_ruleset, nullptr, 0U, LANDLOCK_CREATE_RULESET_VERSION)); }

// All rights to files that the first version knows, and those of later ones
std::uint64_t all_file_rights(int version) {
    std::uint64_t out = (1ULL << 13U) - 1U; // Execute, read, write, and make or remove files of each kind
    if (version >= 2) out |= 1ULL << 13U;   // Move to another folder
    if (version >= 3) out |= 1ULL << 14U;   // Cut
    if (version >= 5) out |= 1ULL << 15U;   // Commands to devices
    return out;
}
#endif

#if defined(UGARIT_SECCOMP_ARCH)
// Everything that reaches the network, other processes or parts of the kernel that a calculation does not need
constexpr std::array forbidden = {
    SYS_socket, SYS_connect, SYS_bind, SYS_listen, SYS_accept4, SYS_ptrace, SYS_process_vm_readv, SYS_process_vm_writev, SYS_kill, SYS_tkill, SYS_rt_sigqueueinfo,
    SYS_rt_tgsigqueueinfo, SYS_mount, SYS_umount2, SYS_unshare, SYS_setns, SYS_pivot_root, SYS_chroot, SYS_bpf, SYS_perf_event_open, SYS_keyctl, SYS_add_key, SYS_request_key,
    SYS_shmget, SYS_msgget, SYS_semget, SYS_mq_open, SYS_userfaultfd, SYS_kexec_load, SYS_init_module, SYS_finit_module, SYS_delete_module, SYS_reboot, SYS_swapon, SYS_swapoff,
    SYS_name_to_handle_at, SYS_open_by_handle_at, SYS_kcmp, SYS_setpriority, SYS_ioprio_set, SYS_migrate_pages, SYS_move_pages,
    // Landlock leaves these to the owner of a file, and the process can have the same user as its owner.
    SYS_fchmod, SYS_fchmodat, SYS_fchown, SYS_fchownat, SYS_utimensat, SYS_setxattr, SYS_lsetxattr, SYS_fsetxattr, SYS_removexattr, SYS_lremovexattr, SYS_fremovexattr,
    SYS_truncate, // Landlock knows it from Linux 6.2 on.
    452,          // fchmodat2
    463, 466,     // setxattrat, removexattrat
    469,          // file_setattr
#ifdef SYS_chmod
    SYS_chmod, SYS_chown, SYS_lchown, SYS_utime, SYS_utimes, SYS_futimesat,
#endif
#ifdef SYS_fork
    SYS_fork,
#endif
#ifdef SYS_vfork
    SYS_vfork,
#endif
#ifdef SYS_io_uring_setup
    SYS_io_uring_setup, SYS_io_uring_enter, SYS_io_uring_register,
#endif
#ifdef SYS_pidfd_open
    SYS_pidfd_open, SYS_pidfd_send_signal,
#endif
#ifdef SYS_pidfd_getfd
    SYS_pidfd_getfd,
#endif
};

bool forbid_calls() {
    constexpr auto count = forbidden.size();
    constexpr std::size_t nr = offsetof(seccomp_data, nr), arch = offsetof(seccomp_data, arch), first = offsetof(seccomp_data, args), second = first + sizeof(std::uint64_t);
    constexpr std::uint32_t refuse = SECCOMP_RET_ERRNO | EPERM;
    std::array<sock_filter, count + 64U> program{};
    std::size_t n = 0;
    const auto add = [&](sock_filter one) { program[n++] = one; };
    add(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, arch));
    add(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, UGARIT_SECCOMP_ARCH, 1, 0));
    add(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    add(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, nr));
    add(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1)); // x32 numbers mean the same calls again.
    add(BPF_STMT(BPF_RET | BPF_K, refuse));
    // New threads are fine, new processes are not. clone3 hides its flags, and the C library then takes clone.
#ifdef SYS_clone3
    add(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1));
    add(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS));
#endif
    add(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 4));
    add(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, first));
    add(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x00010000U, 0, 1)); // CLONE_THREAD
    add(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    add(BPF_STMT(BPF_RET | BPF_K, refuse));
    add(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_tgkill, 0, 4));
    add(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, first));
    add(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(::getpid()), 0, 1)); // It may stop itself.
    add(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    add(BPF_STMT(BPF_RET | BPF_K, refuse));
    // These take the number of any process of the same user. 0 is the caller.
    for (const auto call : {SYS_prlimit64, SYS_sched_setaffinity, SYS_sched_setparam, SYS_sched_setscheduler, SYS_sched_setattr}) {
        add(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(call), 0, 4));
        add(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, first));
        add(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 0, 1));
        add(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        add(BPF_STMT(BPF_RET | BPF_K, refuse));
    }
    // A file can send a signal to its owner, and the owner can be any process of the same user.
    const auto refuse_command = [&](auto call, std::initializer_list<std::uint32_t> commands) {
        auto left = static_cast<std::uint8_t>(commands.size());
        add(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(call), 0, static_cast<std::uint8_t>(left + 3U)));
        add(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, second));
        for (const auto command : commands) add(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, command, left--, 0));
        add(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        add(BPF_STMT(BPF_RET | BPF_K, refuse));
    };
    refuse_command(SYS_fcntl, {F_SETOWN, 10U /* F_SETSIG */, 15U /* F_SETOWN_EX */});
    refuse_command(SYS_ioctl, {FIOSETOWN, SIOCSPGRP});
    for (std::size_t i = 0; i < count; ++i) add(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(forbidden[i]), static_cast<std::uint8_t>(count - i), 0));
    add(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    add(BPF_STMT(BPF_RET | BPF_K, refuse));
    const sock_fprog filter{static_cast<unsigned short>(n), program.data()};
    return ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter) == 0;
}
#endif

} // namespace

ConfinedProcess::Walls ConfinedProcess::walls() {
    Walls out;
#if defined(UGARIT_LANDLOCK)
    out.files = landlock_version() >= 1;
#endif
#if defined(UGARIT_SECCOMP_ARCH)
    out.network = ::prctl(PR_GET_SECCOMP) >= 0;
#endif
    return out;
}

#else

ConfinedProcess::Walls ConfinedProcess::walls() { return {}; }

#endif

Status ConfinedProcess::start(const ConfinedProgram &program, std::unique_ptr<ConfinedProcess> &out) {
    if (program.command.empty() || program.command[0].empty() || program.command[0][0] != '/') return io_error("A program needs its full path");
    // Between fork and exec only system calls are safe, so everything is made ready before.
    std::vector<char *> arguments, environment;
    for (const auto &argument : program.command) arguments.push_back(const_cast<char *>(argument.c_str()));
    for (const auto &variable : program.environment) environment.push_back(const_cast<char *>(variable.c_str()));
    arguments.push_back(nullptr);
    environment.push_back(nullptr);
    const auto able = walls();
    struct Descriptor {
        int value = -1;
        ~Descriptor() {
            if (value >= 0) (void)::close(value);
        }
    } rules, other;
#if defined(__linux__) && defined(UGARIT_LANDLOCK)
    if (able.files) {
        const auto rights = all_file_rights(landlock_version());
        landlock_ruleset_attr attributes{};
        attributes.handled_access_fs = rights;
        rules.value = static_cast<int>(::syscall(SYS_landlock_create_ruleset, &attributes, sizeof(attributes.handled_access_fs), 0U));
        if (rules.value < 0) return io_error("landlock_create_ruleset failed: " + std::string(std::strerror(errno)));
        const auto allow = [&](const std::string &path, std::uint64_t access) {
            const Descriptor at{::open(path.c_str(), O_PATH | O_CLOEXEC)};
            if (at.value < 0) return; // Not on this computer
            landlock_path_beneath_attr rule{};
            rule.allowed_access = access;
            rule.parent_fd = at.value;
            if (::syscall(SYS_landlock_add_rule, rules.value, LANDLOCK_RULE_PATH_BENEATH, &rule, 0U) == 0) return;
            rule.allowed_access &= LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE; // A file, not a folder
            (void)::syscall(SYS_landlock_add_rule, rules.value, LANDLOCK_RULE_PATH_BENEATH, &rule, 0U);
        };
        for (const auto &path : program.readable) allow(path, LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR);
        allow("/dev/null", LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE);
        allow("/dev/urandom", LANDLOCK_ACCESS_FS_READ_FILE);
    }
#endif
    auto system = std::make_unique<System>();
    int pair[2];
#if defined(SOCK_CLOEXEC)
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) != 0) return io_error("socketpair failed: " + std::string(std::strerror(errno)));
#else
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) return io_error("socketpair failed: " + std::string(std::strerror(errno)));
#endif
    system->socket = pair[0];
    other.value = pair[1];
    const bool drops = ::geteuid() == 0;
    const int most = static_cast<int>(::sysconf(_SC_OPEN_MAX));

    system->process = ::fork();
    if (system->process < 0) return io_error("fork failed: " + std::string(std::strerror(errno)));
    if (system->process == 0) {
        sigset_t none;
        (void)::sigemptyset(&none);
        (void)::sigprocmask(SIG_SETMASK, &none, nullptr);
        for (const int number : {SIGPIPE, SIGINT, SIGTERM, SIGHUP, SIGALRM, SIGCHLD}) (void)::signal(number, SIG_DFL);
        (void)::setsid(); // Ctrl+C is for the owner.
        const int nothing = ::open("/dev/null", O_WRONLY);
        // Above 9, so that none of them is overwritten
        const int talk = ::fcntl(other.value, F_DUPFD, 10), quiet = ::fcntl(nothing, F_DUPFD, 10), wall = rules.value < 0 ? -1 : ::fcntl(rules.value, F_DUPFD, 10);
        if (talk < 0 || quiet < 0 || ::dup2(talk, 0) < 0 || ::dup2(talk, 1) < 0 || ::dup2(quiet, 2) < 0 || (wall >= 0 && ::dup2(wall, 3) < 0)) ::_exit(126);
        const int kept = wall >= 0 ? 4 : 3;
#if defined(__linux__) && defined(SYS_close_range)
        if (::syscall(SYS_close_range, static_cast<unsigned>(kept), ~0U, 0U) != 0)
#endif
            for (int one = kept; one < (most > 0 ? most : 65536); ++one) (void)::close(one);
        const auto limit = [](auto what, rlim_t value) {
            const rlimit both{value, value};
            return ::setrlimit(what, &both) == 0;
        };
        // It writes no files, not even its memory when it crashes.
        if (!limit(RLIMIT_CORE, 0U) || !limit(RLIMIT_FSIZE, 0U) || !limit(RLIMIT_NOFILE, 128U) || (program.max_memory != 0U && !limit(RLIMIT_AS, program.max_memory))) ::_exit(126);
        if (drops) {
            constexpr unsigned nobody = 65534U;
            if (::setgroups(0U, nullptr) == 0 && ::setgid(nobody) == 0) (void)::setuid(nobody);
        }
        if (::chdir("/") != 0) ::_exit(126);
#if defined(__linux__)
        if (::prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) != 0) ::_exit(126);
#if defined(UGARIT_LANDLOCK)
        if (wall >= 0 && (::syscall(SYS_landlock_restrict_self, 3, 0U) != 0 || ::close(3) != 0)) ::_exit(126);
#endif
#if defined(UGARIT_SECCOMP_ARCH)
        if (able.network && !forbid_calls()) ::_exit(126);
#endif
#endif
        (void)::execve(arguments[0], arguments.data(), environment.data());
        ::_exit(127);
    }
    out.reset(new ConfinedProcess(std::move(system)));
    return Status::Ok();
}

Status ConfinedProcess::write(std::string_view bytes, const GoOn &go_on) {
#if defined(MSG_NOSIGNAL)
    constexpr int flags = MSG_NOSIGNAL | MSG_DONTWAIT;
#else
    constexpr int flags = MSG_DONTWAIT;
#endif
    while (!bytes.empty()) {
        const auto sent = ::send(system_->socket, bytes.data(), bytes.size(), flags);
        if (sent > 0) {
            bytes.remove_prefix(static_cast<std::size_t>(sent));
        } else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
            const auto status = system_->wait(POLLOUT, go_on);
            if (!status.ok()) return status;
        } else if (errno != EINTR) {
            return ended();
        }
    }
    return Status::Ok();
}

Status ConfinedProcess::read(char *to, std::size_t size, const GoOn &go_on) {
    while (size > 0U) {
        const auto got = ::recv(system_->socket, to, size, MSG_DONTWAIT);
        if (got == 0) return ended();
        if (got > 0) {
            to += got;
            size -= static_cast<std::size_t>(got);
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            const auto status = system_->wait(POLLIN, go_on);
            if (!status.ok()) return status;
        } else if (errno != EINTR) {
            return ended();
        }
    }
    return Status::Ok();
}

#endif

ConfinedProcess::ConfinedProcess(std::unique_ptr<System> system) : system_(std::move(system)) {}
ConfinedProcess::~ConfinedProcess() = default;

} // namespace ugarit::framework

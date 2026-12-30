#include "ugarit/framework/secret_file.hpp"

#ifdef _WIN32
#include "ugarit/framework/filesystem.hpp"

#include <windows.h>
#include <wincrypt.h>
#include <aclapi.h>

#include <array>
#include <memory>
#include <vector>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace ugarit::framework {
namespace {

#ifdef _WIN32
bool verify_owner_only_acl(HANDLE file) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileType(file) != FILE_TYPE_DISK || !GetFileInformationByHandle(file, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
        return false;
    }
    PACL acl = nullptr;
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, nullptr, &acl, nullptr, &descriptor) != ERROR_SUCCESS) {
        return false;
    }
    std::unique_ptr<void, decltype(&LocalFree)> descriptor_guard(descriptor, LocalFree);
    HANDLE token = nullptr;
    if (!acl || !IsValidAcl(acl) || !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    std::unique_ptr<void, decltype(&CloseHandle)> token_guard(token, CloseHandle);
    alignas(TOKEN_USER) std::array<BYTE, sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE> storage{};
    DWORD returned = 0;
    if (!GetTokenInformation(token, TokenUser, storage.data(), static_cast<DWORD>(storage.size()), &returned)) {
        return false;
    }
    PSID user = reinterpret_cast<TOKEN_USER *>(storage.data())->User.Sid;
    const auto trusted = [user](PSID sid) {
        return sid && IsValidSid(sid) && (EqualSid(sid, user) ||
               IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid));
    };
    if (!trusted(owner)) return false;
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void *ace = nullptr;
        if (!GetAce(acl, i, &ace)) return false;
        const auto *header = static_cast<ACE_HEADER *>(ace);
        if ((header->AceFlags & INHERIT_ONLY_ACE) || header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE ||
            !trusted(&static_cast<ACCESS_ALLOWED_ACE *>(ace)->SidStart)) {
            return false;
        }
    }
    return true;
}

bool read_dpapi_password_file(const std::string &path, SecretString &out_secret) {
    const std::wstring wpath = path_of(path).wstring();
    HANDLE handle = CreateFileW(wpath.c_str(), GENERIC_READ | READ_CONTROL,
                                FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return false;
    std::unique_ptr<void, decltype(&CloseHandle)> guard(handle, CloseHandle);
    if (!verify_owner_only_acl(handle)) return false;

    LARGE_INTEGER fsz{};
    if (!GetFileSizeEx(handle, &fsz) || fsz.QuadPart <= 0 || fsz.QuadPart > 65536) return false;
    std::vector<BYTE> cipher(static_cast<std::size_t>(fsz.QuadPart));
    DWORD got = 0;
    if (!ReadFile(handle, cipher.data(), static_cast<DWORD>(cipher.size()), &got, nullptr) ||
        got != cipher.size()) {
        return false;
    }

    DATA_BLOB in_blob{};
    in_blob.pbData = cipher.data();
    in_blob.cbData = static_cast<DWORD>(cipher.size());
    DATA_BLOB out_blob{};
    if (!CryptUnprotectData(&in_blob, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        return false;
    }
    struct BlobGuard {
        DATA_BLOB &b;
        ~BlobGuard() {
            if (b.pbData) {
                ugarit_crypto_cleanse(b.pbData, b.cbData);
                LocalFree(b.pbData);
            }
        }
    } bg{out_blob};
    if (out_blob.cbData == 0) return false;
    out_secret.value.assign(reinterpret_cast<const char *>(out_blob.pbData), out_blob.cbData);
    return !out_secret.value.empty();
}
#else
bool read_posix_password_file(const std::string &path, SecretString &out_secret) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct FdGuard {
        int f;
        ~FdGuard() { if (f >= 0) ::close(f); }
    } fg{fd};
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != ::geteuid() || (st.st_mode & 0077) != 0 ||
        st.st_size <= 0 || st.st_size > 4096) {
        return false;
    }
    std::string buf(static_cast<std::size_t>(st.st_size), '\0');
    std::size_t total = 0;
    while (total < buf.size()) {
        const ssize_t n = ::read(fd, buf.data() + total, buf.size() - total);
        if (n <= 0) break;
        total += static_cast<std::size_t>(n);
    }
    if (total != buf.size()) {
        ugarit_crypto_cleanse(buf.data(), buf.size());
        return false;
    }
    const auto nl = buf.find('\n');
    if (nl != std::string::npos) buf.resize(nl);
    if (!buf.empty() && buf.back() == '\r') buf.pop_back();
    if (buf.empty()) {
        ugarit_crypto_cleanse(buf.data(), buf.size());
        return false;
    }
    out_secret.value = buf;
    ugarit_crypto_cleanse(buf.data(), buf.size());
    return true;
}
#endif

} // namespace

bool read_password_file(const std::string &path, SecretString &out) {
#ifdef _WIN32
    return read_dpapi_password_file(path, out);
#else
    return read_posix_password_file(path, out);
#endif
}

} // namespace ugarit::framework

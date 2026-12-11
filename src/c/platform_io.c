#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#endif

#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 202000L
#error "platform_io.c requires ISO C23 (-std=c23, __STDC_VERSION__ >= 202000L)"
#endif

#include "ugarit/framework/platform_io.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

struct ugarit_file {
    HANDLE handle;
};

struct ugarit_dir_lock {
    HANDLE handle;
};

static ugarit_status_t map_win32_error(DWORD err) {
    switch (err) {
        case ERROR_FILE_NOT_FOUND:
        case ERROR_PATH_NOT_FOUND:
            return UGARIT_ERR_NOT_FOUND;
        case ERROR_FILE_EXISTS:
        case ERROR_ALREADY_EXISTS:
            return UGARIT_ERR_ALREADY_EXISTS;
        case ERROR_ACCESS_DENIED:
            return UGARIT_ERR_PERMISSION_DENIED;
        case ERROR_SHARING_VIOLATION:
        case ERROR_LOCK_VIOLATION:
            return UGARIT_ERR_WRITE_BUSY;
        case ERROR_INVALID_PARAMETER:
        case ERROR_BAD_PATHNAME:
            return UGARIT_ERR_INVALID_ARG;
        default:
            return UGARIT_ERR_IO;
    }
}

static ugarit_status_t utf8_to_wide(const char *utf8, wchar_t **out_wide) {
    if (!utf8 || !out_wide || utf8[0] == '\0') {
        return UGARIT_ERR_INVALID_ARG;
    }
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, NULL, 0);
    if (needed <= 0) {
        return UGARIT_ERR_INVALID_ARG;
    }
    wchar_t *buf = (wchar_t *)calloc((size_t)needed, sizeof(wchar_t));
    if (!buf) {
        return UGARIT_ERR_IO;
    }
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, buf, needed) <= 0) {
        free(buf);
        return UGARIT_ERR_INVALID_ARG;
    }
    *out_wide = buf;
    return UGARIT_OK;
}

static ugarit_status_t parent_dir_of(const char *path, char **out_parent) {
    if (!path || !out_parent) {
        return UGARIT_ERR_INVALID_ARG;
    }
    const char *last_fwd = strrchr(path, '/');
    const char *last_bwd = strrchr(path, '\\');
    const char *sep = last_fwd > last_bwd ? last_fwd : last_bwd;
    if (!sep) {
        char *dot = (char *)malloc(2);
        if (!dot) {
            return UGARIT_ERR_IO;
        }
        dot[0] = '.';
        dot[1] = '\0';
        *out_parent = dot;
        return UGARIT_OK;
    }
    size_t len = (size_t)(sep - path);
    if (len == 0) {
        len = 1;
    } else if (len == 2 && path[1] == ':') {
        len = 3;
    }
    char *parent = (char *)malloc(len + 1);
    if (!parent) {
        return UGARIT_ERR_IO;
    }
    memcpy(parent, path, len);
    parent[len] = '\0';
    *out_parent = parent;
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_open(const char *path, uint32_t flags, ugarit_file_t **out_file) {
    if (!path || !out_file || flags == 0U) {
        return UGARIT_ERR_INVALID_ARG;
    }
    *out_file = nullptr;

    DWORD access = 0;
    if ((flags & UGARIT_OPEN_READ) != 0U) {
        access |= GENERIC_READ;
    }
    if ((flags & UGARIT_OPEN_WRITE) != 0U) {
        access |= GENERIC_WRITE;
    }

    DWORD disposition = OPEN_EXISTING;
    bool create = (flags & UGARIT_OPEN_CREATE) != 0U;
    bool trunc = (flags & UGARIT_OPEN_TRUNC) != 0U;
    if (create && trunc) {
        disposition = CREATE_ALWAYS;
    } else if (create) {
        disposition = OPEN_ALWAYS;
    } else if (trunc) {
        disposition = TRUNCATE_EXISTING;
    }

    wchar_t *wpath = nullptr;
    ugarit_status_t st = utf8_to_wide(path, &wpath);
    if (st != UGARIT_OK) {
        return st;
    }

    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = FALSE;

    HANDLE h = CreateFileW(
        wpath,
        access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        &sa,
        disposition,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    DWORD last_err = GetLastError();
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) {
        return map_win32_error(last_err);
    }

    ugarit_file_t *f = (ugarit_file_t *)calloc(1, sizeof(ugarit_file_t));
    if (!f) {
        CloseHandle(h);
        return UGARIT_ERR_IO;
    }
    f->handle = h;
    *out_file = f;
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_close(ugarit_file_t *file) {
    if (!file) {
        return UGARIT_OK;
    }
    BOOL ok = TRUE;
    if (file->handle != INVALID_HANDLE_VALUE && file->handle != NULL) {
        ok = CloseHandle(file->handle);
    }
    free(file);
    return ok ? UGARIT_OK : UGARIT_ERR_IO;
}

ugarit_status_t ugarit_io_pread(ugarit_file_t *file, uint64_t offset, void *buf, size_t len, size_t *out_read) {
    if (!file || (!buf && len > 0U)) {
        return UGARIT_ERR_INVALID_ARG;
    }
    if (out_read) {
        *out_read = 0;
    }
    uint8_t *dst = (uint8_t *)buf;
    size_t total = 0;
    while (total < len) {
        size_t rem = len - total;
        DWORD chunk = rem > 0x40000000ULL ? (DWORD)0x40000000U : (DWORD)rem;
        uint64_t pos = offset + total;
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.Offset = (DWORD)(pos & 0xFFFFFFFFULL);
        ov.OffsetHigh = (DWORD)(pos >> 32U);
        DWORD got = 0;
        BOOL ok = ReadFile(file->handle, dst + total, chunk, &got, &ov);
        if (!ok) {
            DWORD err = GetLastError();
            if (err == ERROR_HANDLE_EOF) {
                break;
            }
            return map_win32_error(err);
        }
        if (got == 0) {
            break;
        }
        total += (size_t)got;
    }
    if (out_read) {
        *out_read = total;
    }
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_pwrite(ugarit_file_t *file, uint64_t offset, const void *buf, size_t len, size_t *out_written) {
    if (!file || (!buf && len > 0U)) {
        return UGARIT_ERR_INVALID_ARG;
    }
    if (out_written) {
        *out_written = 0;
    }
    const uint8_t *src = (const uint8_t *)buf;
    size_t total = 0;
    while (total < len) {
        size_t rem = len - total;
        DWORD chunk = rem > 0x40000000ULL ? (DWORD)0x40000000U : (DWORD)rem;
        uint64_t pos = offset + total;
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.Offset = (DWORD)(pos & 0xFFFFFFFFULL);
        ov.OffsetHigh = (DWORD)(pos >> 32U);
        DWORD wrote = 0;
        BOOL ok = WriteFile(file->handle, src + total, chunk, &wrote, &ov);
        if (!ok) {
            return map_win32_error(GetLastError());
        }
        if (wrote == 0) {
            return UGARIT_ERR_IO;
        }
        total += (size_t)wrote;
    }
    if (out_written) {
        *out_written = total;
    }
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_truncate(ugarit_file_t *file, uint64_t size) {
    if (!file) {
        return UGARIT_ERR_INVALID_ARG;
    }
    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)size;
    if (!SetFilePointerEx(file->handle, li, NULL, FILE_BEGIN)) {
        return map_win32_error(GetLastError());
    }
    if (!SetEndOfFile(file->handle)) {
        return map_win32_error(GetLastError());
    }
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_fsync(ugarit_file_t *file) {
    if (!file) {
        return UGARIT_ERR_INVALID_ARG;
    }
    if (!FlushFileBuffers(file->handle)) {
        return map_win32_error(GetLastError());
    }
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_fsize(ugarit_file_t *file, uint64_t *out_size) {
    if (!file || !out_size) {
        return UGARIT_ERR_INVALID_ARG;
    }
    LARGE_INTEGER li;
    if (!GetFileSizeEx(file->handle, &li)) {
        return map_win32_error(GetLastError());
    }
    *out_size = (uint64_t)li.QuadPart;
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_sync_dir(const char *dir_path) {
    wchar_t *wdir = nullptr;
    ugarit_status_t st = utf8_to_wide(dir_path, &wdir);
    if (st != UGARIT_OK) {
        return st;
    }

    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = FALSE;

    HANDLE h = CreateFileW(
        wdir,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        &sa,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        NULL);
    DWORD open_err = GetLastError();
    free(wdir);
    if (h == INVALID_HANDLE_VALUE) {
        return map_win32_error(open_err);
    }

    /*
     * Windows non-elevated accounts may receive ERROR_ACCESS_DENIED when calling
     * FlushFileBuffers on a directory handle. MoveFileExW(..., MOVEFILE_WRITE_THROUGH)
     * provides write-through metadata durability on NTFS.
     */
    BOOL flushed = FlushFileBuffers(h);
    DWORD flush_err = GetLastError();
    CloseHandle(h);
    if (!flushed && flush_err != ERROR_ACCESS_DENIED) {
        return map_win32_error(flush_err);
    }
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_atomic_replace(const char *src_path, const char *dst_path) {
    wchar_t *wsrc = nullptr;
    wchar_t *wdst = nullptr;
    ugarit_status_t st = utf8_to_wide(src_path, &wsrc);
    if (st != UGARIT_OK) {
        return st;
    }
    st = utf8_to_wide(dst_path, &wdst);
    if (st != UGARIT_OK) {
        free(wsrc);
        return st;
    }

    BOOL moved = MoveFileExW(wsrc, wdst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    DWORD err = GetLastError();
    if (!moved && (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION)) {
        DWORD dst_attrs = GetFileAttributesW(wdst);
        if (dst_attrs != INVALID_FILE_ATTRIBUTES) {
            moved = ReplaceFileW(wdst, wsrc, NULL, REPLACEFILE_IGNORE_MERGE_ERRORS, NULL, NULL);
            err = GetLastError();
        }
    }
    free(wsrc);
    free(wdst);
    if (!moved) {
        return map_win32_error(err);
    }

    char *parent = nullptr;
    st = parent_dir_of(dst_path, &parent);
    if (st != UGARIT_OK) {
        return st;
    }
    st = ugarit_io_sync_dir(parent);
    free(parent);
    return st;
}

ugarit_status_t ugarit_io_unlink(const char *path) {
    wchar_t *wpath = nullptr;
    ugarit_status_t st = utf8_to_wide(path, &wpath);
    if (st != UGARIT_OK) {
        return st;
    }
    BOOL ok = DeleteFileW(wpath);
    DWORD err = GetLastError();
    free(wpath);
    return ok ? UGARIT_OK : map_win32_error(err);
}

ugarit_status_t ugarit_io_mkdir_p(const char *dir_path) {
    if (!dir_path || dir_path[0] == '\0') {
        return UGARIT_ERR_INVALID_ARG;
    }
    size_t len = strlen(dir_path);
    char *buf = (char *)malloc(len + 1);
    if (!buf) {
        return UGARIT_ERR_IO;
    }
    memcpy(buf, dir_path, len + 1);

    for (size_t i = 0; i < len; ++i) {
        if (buf[i] == '/' || buf[i] == '\\') {
            if (i == 0 || (i == 2 && buf[1] == ':')) {
                continue;
            }
            char saved = buf[i];
            buf[i] = '\0';
            wchar_t *wsub = nullptr;
            ugarit_status_t st = utf8_to_wide(buf, &wsub);
            if (st != UGARIT_OK) {
                free(buf);
                return st;
            }
            BOOL ok = CreateDirectoryW(wsub, NULL);
            DWORD err = GetLastError();
            free(wsub);
            if (!ok && err != ERROR_ALREADY_EXISTS) {
                free(buf);
                return map_win32_error(err);
            }
            buf[i] = saved;
        }
    }

    wchar_t *wfull = nullptr;
    ugarit_status_t st = utf8_to_wide(buf, &wfull);
    free(buf);
    if (st != UGARIT_OK) {
        return st;
    }
    BOOL ok = CreateDirectoryW(wfull, NULL);
    DWORD err = GetLastError();
    free(wfull);
    if (!ok && err != ERROR_ALREADY_EXISTS) {
        return map_win32_error(err);
    }
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_exists(const char *path, int *out_exists) {
    if (!path || !out_exists) {
        return UGARIT_ERR_INVALID_ARG;
    }
    wchar_t *wpath = nullptr;
    ugarit_status_t st = utf8_to_wide(path, &wpath);
    if (st != UGARIT_OK) {
        return st;
    }
    DWORD attrs = GetFileAttributesW(wpath);
    DWORD err = GetLastError();
    free(wpath);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            *out_exists = 0;
            return UGARIT_OK;
        }
        return map_win32_error(err);
    }
    *out_exists = 1;
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_free_space(const char *path, uint64_t *out_free_bytes) {
    if (!path || !out_free_bytes) {
        return UGARIT_ERR_INVALID_ARG;
    }
    wchar_t *wpath = nullptr;
    ugarit_status_t st = utf8_to_wide(path, &wpath);
    if (st != UGARIT_OK) {
        return st;
    }
    ULARGE_INTEGER avail;
    BOOL ok = GetDiskFreeSpaceExW(wpath, &avail, NULL, NULL);
    DWORD err = GetLastError();
    free(wpath);
    if (!ok) {
        return map_win32_error(err);
    }
    *out_free_bytes = (uint64_t)avail.QuadPart;
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_lock_acquire(const char *data_dir, ugarit_dir_lock_t **out_lock) {
    if (!data_dir || !out_lock || data_dir[0] == '\0') {
        return UGARIT_ERR_INVALID_ARG;
    }
    *out_lock = nullptr;

    size_t dir_len = strlen(data_dir);
    size_t buf_len = dir_len + 16U;
    char *lock_path = (char *)malloc(buf_len);
    if (!lock_path) {
        return UGARIT_ERR_IO;
    }
    snprintf(lock_path, buf_len, "%s\\.ugarit.lock", data_dir);

    wchar_t *wlock = nullptr;
    ugarit_status_t st = utf8_to_wide(lock_path, &wlock);
    free(lock_path);
    if (st != UGARIT_OK) {
        return st;
    }

    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = FALSE;

    HANDLE h = CreateFileW(
        wlock,
        GENERIC_READ | GENERIC_WRITE,
        0,
        &sa,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    DWORD err = GetLastError();
    free(wlock);
    if (h == INVALID_HANDLE_VALUE) {
        return map_win32_error(err);
    }

    ugarit_dir_lock_t *lock = (ugarit_dir_lock_t *)calloc(1, sizeof(ugarit_dir_lock_t));
    if (!lock) {
        CloseHandle(h);
        return UGARIT_ERR_IO;
    }
    lock->handle = h;
    *out_lock = lock;
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_lock_release(ugarit_dir_lock_t *lock) {
    if (!lock) {
        return UGARIT_OK;
    }
    BOOL ok = TRUE;
    if (lock->handle != INVALID_HANDLE_VALUE && lock->handle != NULL) {
        ok = CloseHandle(lock->handle);
    }
    free(lock);
    return ok ? UGARIT_OK : UGARIT_ERR_IO;
}

ugarit_status_t ugarit_io_probe_fs(const char *path, ugarit_fs_info_t *out_info) {
    if (!path || !out_info || path[0] == '\0') {
        return UGARIT_ERR_INVALID_ARG;
    }
    memset(out_info, 0, sizeof(*out_info));

    if ((path[0] == '\\' && path[1] == '\\') || (path[0] == '/' && path[1] == '/')) {
        out_info->kind = UGARIT_FS_SMB;
        out_info->support = UGARIT_FS_UNSUPPORTED;
        snprintf(out_info->name, sizeof(out_info->name), "SMB/UNC");
        return UGARIT_OK;
    }

    wchar_t *wpath = nullptr;
    ugarit_status_t st = utf8_to_wide(path, &wpath);
    if (st != UGARIT_OK) {
        return st;
    }

    wchar_t volume_root[MAX_PATH];
    if (!GetVolumePathNameW(wpath, volume_root, MAX_PATH)) {
        DWORD err = GetLastError();
        free(wpath);
        return map_win32_error(err);
    }
    free(wpath);

    if (GetDriveTypeW(volume_root) == DRIVE_REMOTE) {
        out_info->kind = UGARIT_FS_SMB;
        out_info->support = UGARIT_FS_UNSUPPORTED;
        snprintf(out_info->name, sizeof(out_info->name), "SMB/Remote");
        return UGARIT_OK;
    }

    wchar_t fs_name[64];
    if (!GetVolumeInformationW(volume_root, NULL, 0, NULL, NULL, NULL, fs_name, 64)) {
        return map_win32_error(GetLastError());
    }

    if (wcscmp(fs_name, L"NTFS") == 0) {
        out_info->kind = UGARIT_FS_NTFS;
        out_info->support = UGARIT_FS_SUPPORTED;
        snprintf(out_info->name, sizeof(out_info->name), "NTFS");
    } else {
        out_info->kind = UGARIT_FS_UNKNOWN;
        out_info->support = UGARIT_FS_UNTESTED;
        snprintf(out_info->name, sizeof(out_info->name), "LocalOther");
    }
    return UGARIT_OK;
}

#else /* POSIX / Linux */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <unistd.h>

struct ugarit_file {
    int fd;
};

struct ugarit_dir_lock {
    int fd;
};

static ugarit_status_t map_errno(int err) {
    switch (err) {
        case ENOENT:
            return UGARIT_ERR_NOT_FOUND;
        case EEXIST:
            return UGARIT_ERR_ALREADY_EXISTS;
        case EACCES:
        case EPERM:
        case EROFS:
            return UGARIT_ERR_PERMISSION_DENIED;
        case EWOULDBLOCK:
#if defined(EAGAIN) && (EAGAIN != EWOULDBLOCK)
        case EAGAIN:
#endif
            return UGARIT_ERR_WRITE_BUSY;
        case EINVAL:
        case ENAMETOOLONG:
            return UGARIT_ERR_INVALID_ARG;
        default:
            return UGARIT_ERR_IO;
    }
}

static ugarit_status_t parent_dir_of(const char *path, char **out_parent) {
    if (!path || !out_parent) {
        return UGARIT_ERR_INVALID_ARG;
    }
    const char *sep = strrchr(path, '/');
    if (!sep) {
        char *dot = (char *)malloc(2);
        if (!dot) {
            return UGARIT_ERR_IO;
        }
        dot[0] = '.';
        dot[1] = '\0';
        *out_parent = dot;
        return UGARIT_OK;
    }
    size_t len = (size_t)(sep - path);
    if (len == 0) {
        len = 1;
    }
    char *parent = (char *)malloc(len + 1);
    if (!parent) {
        return UGARIT_ERR_IO;
    }
    memcpy(parent, path, len);
    parent[len] = '\0';
    *out_parent = parent;
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_open(const char *path, uint32_t flags, ugarit_file_t **out_file) {
    if (!path || !out_file || flags == 0U) {
        return UGARIT_ERR_INVALID_ARG;
    }
    *out_file = nullptr;

    bool rd = (flags & UGARIT_OPEN_READ) != 0U;
    bool wr = (flags & UGARIT_OPEN_WRITE) != 0U;
    int oflags = O_CLOEXEC;
    if (rd && wr) {
        oflags |= O_RDWR;
    } else if (wr) {
        oflags |= O_WRONLY;
    } else if (rd) {
        oflags |= O_RDONLY;
    } else {
        return UGARIT_ERR_INVALID_ARG;
    }

    if ((flags & UGARIT_OPEN_CREATE) != 0U) {
        oflags |= O_CREAT;
    }
    if ((flags & UGARIT_OPEN_TRUNC) != 0U) {
        oflags |= O_TRUNC;
    }

    int fd = -1;
    do {
        fd = open(path, oflags, 0600);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        return map_errno(errno);
    }

    ugarit_file_t *f = (ugarit_file_t *)calloc(1, sizeof(ugarit_file_t));
    if (!f) {
        close(fd);
        return UGARIT_ERR_IO;
    }
    f->fd = fd;
    *out_file = f;
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_close(ugarit_file_t *file) {
    if (!file) {
        return UGARIT_OK;
    }
    int rc = 0;
    if (file->fd >= 0) {
        rc = close(file->fd);
    }
    free(file);
    return rc == 0 ? UGARIT_OK : map_errno(errno);
}

ugarit_status_t ugarit_io_pread(ugarit_file_t *file, uint64_t offset, void *buf, size_t len, size_t *out_read) {
    if (!file || (!buf && len > 0U)) {
        return UGARIT_ERR_INVALID_ARG;
    }
    if (out_read) {
        *out_read = 0;
    }
    uint8_t *dst = (uint8_t *)buf;
    size_t total = 0;
    while (total < len) {
        ssize_t n = pread(file->fd, dst + total, len - total, (off_t)(offset + total));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return map_errno(errno);
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    if (out_read) {
        *out_read = total;
    }
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_pwrite(ugarit_file_t *file, uint64_t offset, const void *buf, size_t len, size_t *out_written) {
    if (!file || (!buf && len > 0U)) {
        return UGARIT_ERR_INVALID_ARG;
    }
    if (out_written) {
        *out_written = 0;
    }
    const uint8_t *src = (const uint8_t *)buf;
    size_t total = 0;
    while (total < len) {
        ssize_t n = pwrite(file->fd, src + total, len - total, (off_t)(offset + total));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return map_errno(errno);
        }
        if (n == 0) {
            return UGARIT_ERR_IO;
        }
        total += (size_t)n;
    }
    if (out_written) {
        *out_written = total;
    }
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_truncate(ugarit_file_t *file, uint64_t size) {
    if (!file) {
        return UGARIT_ERR_INVALID_ARG;
    }
    int rc = -1;
    do {
        rc = ftruncate(file->fd, (off_t)size);
    } while (rc < 0 && errno == EINTR);
    return rc == 0 ? UGARIT_OK : map_errno(errno);
}

ugarit_status_t ugarit_io_fsync(ugarit_file_t *file) {
    if (!file) {
        return UGARIT_ERR_INVALID_ARG;
    }
    int rc = -1;
    do {
        rc = fsync(file->fd);
    } while (rc < 0 && errno == EINTR);
    return rc == 0 ? UGARIT_OK : map_errno(errno);
}

ugarit_status_t ugarit_io_fsize(ugarit_file_t *file, uint64_t *out_size) {
    if (!file || !out_size) {
        return UGARIT_ERR_INVALID_ARG;
    }
    struct stat st;
    if (fstat(file->fd, &st) != 0) {
        return map_errno(errno);
    }
    *out_size = (uint64_t)st.st_size;
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_sync_dir(const char *dir_path) {
    if (!dir_path || dir_path[0] == '\0') {
        return UGARIT_ERR_INVALID_ARG;
    }
    int fd = -1;
    do {
        fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        return map_errno(errno);
    }
    int rc = -1;
    do {
        rc = fsync(fd);
    } while (rc < 0 && errno == EINTR);
    int saved_err = errno;
    close(fd);
    return rc == 0 ? UGARIT_OK : map_errno(saved_err);
}

ugarit_status_t ugarit_io_atomic_replace(const char *src_path, const char *dst_path) {
    if (!src_path || !dst_path) {
        return UGARIT_ERR_INVALID_ARG;
    }
    if (rename(src_path, dst_path) != 0) {
        return map_errno(errno);
    }
    char *parent = nullptr;
    ugarit_status_t st = parent_dir_of(dst_path, &parent);
    if (st != UGARIT_OK) {
        return st;
    }
    st = ugarit_io_sync_dir(parent);
    free(parent);
    return st;
}

ugarit_status_t ugarit_io_unlink(const char *path) {
    if (!path) {
        return UGARIT_ERR_INVALID_ARG;
    }
    return unlink(path) == 0 ? UGARIT_OK : map_errno(errno);
}

ugarit_status_t ugarit_io_mkdir_p(const char *dir_path) {
    if (!dir_path || dir_path[0] == '\0') {
        return UGARIT_ERR_INVALID_ARG;
    }
    size_t len = strlen(dir_path);
    char *buf = (char *)malloc(len + 1);
    if (!buf) {
        return UGARIT_ERR_IO;
    }
    memcpy(buf, dir_path, len + 1);
    for (size_t i = 1; i < len; ++i) {
        if (buf[i] == '/') {
            buf[i] = '\0';
            if (mkdir(buf, 0700) != 0 && errno != EEXIST) {
                int saved = errno;
                free(buf);
                return map_errno(saved);
            }
            buf[i] = '/';
        }
    }
    if (mkdir(buf, 0700) != 0 && errno != EEXIST) {
        int saved = errno;
        free(buf);
        return map_errno(saved);
    }
    free(buf);
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_exists(const char *path, int *out_exists) {
    if (!path || !out_exists) {
        return UGARIT_ERR_INVALID_ARG;
    }
    struct stat st;
    if (stat(path, &st) == 0) {
        *out_exists = 1;
        return UGARIT_OK;
    }
    if (errno == ENOENT) {
        *out_exists = 0;
        return UGARIT_OK;
    }
    return map_errno(errno);
}

ugarit_status_t ugarit_io_free_space(const char *path, uint64_t *out_free_bytes) {
    if (!path || !out_free_bytes) {
        return UGARIT_ERR_INVALID_ARG;
    }
    struct statvfs sv;
    if (statvfs(path, &sv) != 0) {
        return map_errno(errno);
    }
    *out_free_bytes = (uint64_t)sv.f_bavail * (uint64_t)sv.f_frsize;
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_lock_acquire(const char *data_dir, ugarit_dir_lock_t **out_lock) {
    if (!data_dir || !out_lock || data_dir[0] == '\0') {
        return UGARIT_ERR_INVALID_ARG;
    }
    *out_lock = nullptr;

    size_t dir_len = strlen(data_dir);
    size_t buf_len = dir_len + 16U;
    char *lock_path = (char *)malloc(buf_len);
    if (!lock_path) {
        return UGARIT_ERR_IO;
    }
    snprintf(lock_path, buf_len, "%s/.ugarit.lock", data_dir);

    int fd = -1;
    do {
        fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    } while (fd < 0 && errno == EINTR);
    int open_err = errno;
    free(lock_path);
    if (fd < 0) {
        return map_errno(open_err);
    }

    int rc = -1;
    do {
        rc = flock(fd, LOCK_EX | LOCK_NB);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        int saved = errno;
        close(fd);
        return map_errno(saved);
    }

    ugarit_dir_lock_t *lock = (ugarit_dir_lock_t *)calloc(1, sizeof(ugarit_dir_lock_t));
    if (!lock) {
        close(fd);
        return UGARIT_ERR_IO;
    }
    lock->fd = fd;
    *out_lock = lock;
    return UGARIT_OK;
}

ugarit_status_t ugarit_io_lock_release(ugarit_dir_lock_t *lock) {
    if (!lock) {
        return UGARIT_OK;
    }
    int rc = 0;
    if (lock->fd >= 0) {
        /* Explicit LOCK_UN avoids retaining flock across a concurrent fork() before exec(). */
        (void)flock(lock->fd, LOCK_UN);
        rc = close(lock->fd);
    }
    free(lock);
    return rc == 0 ? UGARIT_OK : map_errno(errno);
}

ugarit_status_t ugarit_io_probe_fs(const char *path, ugarit_fs_info_t *out_info) {
    if (!path || !out_info || path[0] == '\0') {
        return UGARIT_ERR_INVALID_ARG;
    }
    memset(out_info, 0, sizeof(*out_info));

    struct statfs st;
    if (statfs(path, &st) != 0) {
        return map_errno(errno);
    }
    uint64_t magic = (uint64_t)st.f_type;
    switch (magic) {
        case 0xEF53ULL:
            out_info->kind = UGARIT_FS_EXT4;
            out_info->support = UGARIT_FS_SUPPORTED;
            snprintf(out_info->name, sizeof(out_info->name), "ext4");
            break;
        case 0x58465342ULL:
            out_info->kind = UGARIT_FS_XFS;
            out_info->support = UGARIT_FS_SUPPORTED;
            snprintf(out_info->name, sizeof(out_info->name), "XFS");
            break;
        case 0x9123683EULL:
            out_info->kind = UGARIT_FS_BTRFS;
            out_info->support = UGARIT_FS_UNTESTED;
            snprintf(out_info->name, sizeof(out_info->name), "Btrfs");
            break;
        case 0x2FC12FC1ULL:
            out_info->kind = UGARIT_FS_ZFS;
            out_info->support = UGARIT_FS_UNTESTED;
            snprintf(out_info->name, sizeof(out_info->name), "ZFS");
            break;
        case 0x01021994ULL:
            out_info->kind = UGARIT_FS_TMPFS;
            out_info->support = UGARIT_FS_UNTESTED;
            snprintf(out_info->name, sizeof(out_info->name), "tmpfs");
            break;
        case 0x6969ULL:
            out_info->kind = UGARIT_FS_NFS;
            out_info->support = UGARIT_FS_UNSUPPORTED;
            snprintf(out_info->name, sizeof(out_info->name), "NFS");
            break;
        case 0x517BULL:
        case 0xFE534D42ULL:
        case 0xFF534D42ULL:
            out_info->kind = UGARIT_FS_SMB;
            out_info->support = UGARIT_FS_UNSUPPORTED;
            snprintf(out_info->name, sizeof(out_info->name), "SMB/CIFS");
            break;
        default:
            out_info->kind = UGARIT_FS_UNKNOWN;
            out_info->support = UGARIT_FS_UNTESTED;
            snprintf(out_info->name, sizeof(out_info->name), "Unknown");
            break;
    }
    return UGARIT_OK;
}

#endif

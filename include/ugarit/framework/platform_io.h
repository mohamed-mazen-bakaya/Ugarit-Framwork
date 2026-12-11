#ifndef UGARIT_FRAMEWORK_PLATFORM_IO_H
#define UGARIT_FRAMEWORK_PLATFORM_IO_H

#include "ugarit/framework/ugarit_abi.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ugarit_file ugarit_file_t;
typedef struct ugarit_dir_lock ugarit_dir_lock_t;

enum ugarit_open_flags {
    UGARIT_OPEN_READ = 1U << 0,
    UGARIT_OPEN_WRITE = 1U << 1,
    UGARIT_OPEN_CREATE = 1U << 2,
    UGARIT_OPEN_TRUNC = 1U << 3
};

typedef enum ugarit_fs_kind {
    UGARIT_FS_UNKNOWN = 0,
    UGARIT_FS_NTFS = 1,
    UGARIT_FS_EXT4 = 2,
    UGARIT_FS_XFS = 3,
    UGARIT_FS_BTRFS = 4,
    UGARIT_FS_ZFS = 5,
    UGARIT_FS_TMPFS = 6,
    UGARIT_FS_NFS = 7,
    UGARIT_FS_SMB = 8
} ugarit_fs_kind_t;

typedef enum ugarit_fs_support {
    UGARIT_FS_SUPPORTED = 0,
    UGARIT_FS_UNTESTED = 1,
    UGARIT_FS_UNSUPPORTED = 2
} ugarit_fs_support_t;

typedef struct ugarit_fs_info {
    ugarit_fs_kind_t kind;
    ugarit_fs_support_t support;
    char name[32];
} ugarit_fs_info_t;

UGARIT_API ugarit_status_t ugarit_io_open(const char *path, uint32_t flags, ugarit_file_t **out_file);
UGARIT_API ugarit_status_t ugarit_io_close(ugarit_file_t *file);
UGARIT_API ugarit_status_t ugarit_io_pread(ugarit_file_t *file, uint64_t offset, void *buf, size_t len, size_t *out_read);
UGARIT_API ugarit_status_t ugarit_io_pwrite(ugarit_file_t *file, uint64_t offset, const void *buf, size_t len, size_t *out_written);
UGARIT_API ugarit_status_t ugarit_io_truncate(ugarit_file_t *file, uint64_t size);
UGARIT_API ugarit_status_t ugarit_io_fsync(ugarit_file_t *file);
UGARIT_API ugarit_status_t ugarit_io_fsize(ugarit_file_t *file, uint64_t *out_size);

UGARIT_API ugarit_status_t ugarit_io_sync_dir(const char *dir_path);
UGARIT_API ugarit_status_t ugarit_io_atomic_replace(const char *src_path, const char *dst_path);
UGARIT_API ugarit_status_t ugarit_io_unlink(const char *path);
UGARIT_API ugarit_status_t ugarit_io_mkdir_p(const char *dir_path);
UGARIT_API ugarit_status_t ugarit_io_exists(const char *path, int *out_exists);
UGARIT_API ugarit_status_t ugarit_io_free_space(const char *path, uint64_t *out_free_bytes);

UGARIT_API ugarit_status_t ugarit_io_lock_acquire(const char *data_dir, ugarit_dir_lock_t **out_lock);
UGARIT_API ugarit_status_t ugarit_io_lock_release(ugarit_dir_lock_t *lock);
UGARIT_API ugarit_status_t ugarit_io_probe_fs(const char *path, ugarit_fs_info_t *out_info);

#ifdef __cplusplus
}
#endif

#endif /* UGARIT_FRAMEWORK_PLATFORM_IO_H */

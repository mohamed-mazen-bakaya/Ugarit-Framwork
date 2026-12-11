#include "ugarit/framework/backup_store.hpp"
#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/manifest.hpp"
#include "ugarit/framework/mvcc.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

using namespace ugarit::framework;

extern "C" int ugarit_fuzz_manifest_backup(const uint8_t *data, size_t size) {
    if (!data || size == 0U || size > 262144U) return 0;

    std::string text(reinterpret_cast<const char *>(data), size);
    Manifest m{};
    (void)ManifestStore::from_json(text, &m);

    std::vector<uint8_t> raw(data, data + size);
    MvccStore mvcc;
    (void)mvcc.load_snapshot(raw);

    FaultFileSystem fs;
    if (fs.create_directories("/fuzz_bkp").ok()) {
        std::unique_ptr<FileHandle> fh;
        if (fs.open("/fuzz_bkp/backup_manifest.json",
                    OpenOptions{.read = true, .write = true, .create = true, .truncate = true},
                    &fh).ok()) {
            (void)fh->pwrite(0, data, size);
            (void)fh->fsync();
            (void)fh->close();
            (void)fs.sync_dir("/fuzz_bkp");
            BackupManifest bm{};
            (void)BackupStore::load_backup_manifest(fs, "/fuzz_bkp", &bm);
        }
    }
    return 0;
}

#ifdef UGARIT_LIBFUZZER_MAIN
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    return ugarit_fuzz_manifest_backup(data, size);
}
#endif

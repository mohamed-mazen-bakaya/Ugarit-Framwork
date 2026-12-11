#include "ugarit/framework/filesystem.hpp"

#include <cstring>
#include <iostream>
#include <memory>
#include <vector>

int main() {
    using ugarit::framework::DirLock;
    using ugarit::framework::FaultFileSystem;
    using ugarit::framework::FaultOp;
    using ugarit::framework::FileHandle;
    using ugarit::framework::OpenOptions;
    using ugarit::framework::Status;
    using ugarit::framework::StatusDetail;

    FaultFileSystem ffs(512, 1024ULL * 1024ULL);
    if (!ffs.create_directories("/data").ok()) {
        return 1;
    }

    // 1. Power loss drops unsynced writes and preserves fsync'd writes
    {
        std::unique_ptr<FileHandle> fh;
        if (!ffs.open("/data/wal.log", OpenOptions{.read = true, .write = true, .create = true}, &fh).ok()) {
            return 1;
        }
        std::vector<std::uint8_t> sec0(512, 0xAA);
        std::vector<std::uint8_t> sec1(512, 0xBB);
        if (!fh->pwrite(0, sec0.data(), sec0.size()).ok() || !fh->fsync().ok()) {
            return 1;
        }
        if (!ffs.sync_dir("/data").ok()) {
            return 1;
        }
        if (!fh->pwrite(512, sec1.data(), sec1.size()).ok()) {
            return 1;
        }
        (void)fh->close();

        ffs.simulate_power_loss();

        std::unique_ptr<FileHandle> rfh;
        if (!ffs.open("/data/wal.log", OpenOptions{.read = true}, &rfh).ok()) {
            return 1;
        }
        std::uint64_t sz = 0;
        if (!rfh->file_size(&sz).ok() || sz != 512) {
            std::cerr << "Expected durable size 512 after power loss, got " << sz << '\n';
            return 1;
        }
    }

    // 2. Out-of-order sector persistence (sectors 0,2,3 persist; sector 1 reverts -> hole)
    {
        std::unique_ptr<FileHandle> fh;
        if (!ffs.open("/data/reorder.log", OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &fh).ok()) {
            return 1;
        }
        if (!ffs.sync_dir("/data").ok()) {
            return 1;
        }
        std::vector<std::uint8_t> buf(2048, 0x5A);
        if (!fh->pwrite(0, buf.data(), buf.size()).ok()) {
            return 1;
        }
        ffs.simulate_reordered_sector_crash("/data/reorder.log", {0, 2, 3});

        std::unique_ptr<FileHandle> rfh;
        if (!ffs.open("/data/reorder.log", OpenOptions{.read = true}, &rfh).ok()) {
            return 1;
        }
        std::vector<std::uint8_t> out(2048, 0xFF);
        std::size_t got = 0;
        if (!rfh->pread(0, out.data(), out.size(), &got).ok() || got != 2048) {
            return 1;
        }
        if (out[0] != 0x5A || out[512] != 0x00 || out[1023] != 0x00 || out[1024] != 0x5A || out[1536] != 0x5A) {
            std::cerr << "Out-of-order sector persistence check failed\n";
            return 1;
        }
    }

    // 3. Sub-sector torn prefix write
    {
        std::unique_ptr<FileHandle> fh;
        if (!ffs.open("/data/torn.dat", OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &fh).ok()) {
            return 1;
        }
        if (!ffs.sync_dir("/data").ok()) {
            return 1;
        }
        std::vector<std::uint8_t> buf(512, 0x33);
        if (!fh->pwrite(0, buf.data(), buf.size()).ok()) {
            return 1;
        }
        ffs.simulate_torn_sector_crash("/data/torn.dat", 0, 17);

        std::unique_ptr<FileHandle> rfh;
        if (!ffs.open("/data/torn.dat", OpenOptions{.read = true}, &rfh).ok()) {
            return 1;
        }
        std::vector<std::uint8_t> out(512, 0x00);
        std::size_t got = 0;
        if (!rfh->pread(0, out.data(), out.size(), &got).ok() || got != 17) {
            std::cerr << "Expected 17 torn prefix bytes, got " << got << '\n';
            return 1;
        }
        for (std::size_t i = 0; i < 17; ++i) {
            if (out[i] != 0x33) {
                return 1;
            }
        }
    }

    // 4. Deterministic fault injection on FSYNC
    {
        ffs.clear_faults();
        ffs.inject_fault(FaultOp::FSYNC, 1, UGARIT_ERR_IO, false);
        std::unique_ptr<FileHandle> fh;
        if (!ffs.open("/data/fault.dat", OpenOptions{.read = true, .write = true, .create = true}, &fh).ok()) {
            return 1;
        }
        const Status fst = fh->fsync();
        if (fst.code != UGARIT_ERR_IO) {
            std::cerr << "Expected injected UGARIT_ERR_IO on fsync\n";
            return 1;
        }
        if (!fh->fsync().ok()) {
            std::cerr << "Second fsync should succeed for non-sticky fault\n";
            return 1;
        }
    }

    // 5. Lock contention and crash-release
    {
        std::unique_ptr<DirLock> lk1;
        std::unique_ptr<DirLock> lk2;
        if (!ffs.acquire_data_dir_lock("/data", &lk1).ok()) {
            return 1;
        }
        const Status busy = ffs.acquire_data_dir_lock("/data", &lk2);
        if (busy.code != UGARIT_ERR_WRITE_BUSY || busy.detail != StatusDetail::DATA_DIR_LOCKED) {
            return 1;
        }
        ffs.simulate_power_loss();
        if (!ffs.acquire_data_dir_lock("/data", &lk2).ok()) {
            std::cerr << "Crash should release FaultFileSystem lock\n";
            return 1;
        }
    }

    // 6. Strict inode vs directory namespace durability (3 audit scenarios)
    {
        FaultFileSystem strict_fs;
        if (!strict_fs.create_directories("/s").ok() || !strict_fs.sync_dir("/s").ok()) {
            return 1;
        }
        const std::vector<std::uint8_t> bytes = {'O', 'K', '1', '2', '3'};

        // Scenario (1): write + skip fsync + atomic_replace + sync_dir + crash -> dst exists with 0 bytes
        {
            std::unique_ptr<FileHandle> fh;
            if (!strict_fs.open("/s/a.tmp", OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &fh).ok()) return 1;
            if (!fh->pwrite(0, bytes.data(), bytes.size()).ok() || !fh->close().ok()) return 1;
            if (!strict_fs.atomic_replace("/s/a.tmp", "/s/a.dat").ok() || !strict_fs.sync_dir("/s").ok()) return 1;
            strict_fs.simulate_power_loss();

            std::unique_ptr<FileHandle> rfh;
            if (!strict_fs.open("/s/a.dat", OpenOptions{.read = true}, &rfh).ok()) {
                std::cerr << "Scenario 1: dst should exist after sync_dir\n";
                return 1;
            }
            std::uint64_t sz = 99;
            if (!rfh->file_size(&sz).ok() || sz != 0) {
                std::cerr << "Scenario 1: expected 0 bytes without fsync, got " << sz << '\n';
                return 1;
            }
        }

        // Scenario (2): create + write + fsync + skip sync_dir + crash -> file must NOT exist
        {
            std::unique_ptr<FileHandle> fh;
            if (!strict_fs.open("/s/b.dat", OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &fh).ok()) return 1;
            if (!fh->pwrite(0, bytes.data(), bytes.size()).ok() || !fh->fsync().ok() || !fh->close().ok()) return 1;
            strict_fs.simulate_power_loss();

            bool ex = true;
            if (!strict_fs.exists("/s/b.dat", &ex).ok() || ex) {
                std::cerr << "Scenario 2: file should NOT exist without sync_dir\n";
                return 1;
            }
        }

        // Scenario (3): control: write + fsync + atomic_replace + sync_dir + crash -> dst survives with exact bytes
        {
            std::unique_ptr<FileHandle> fh;
            if (!strict_fs.open("/s/c.tmp", OpenOptions{.read = true, .write = true, .create = true, .truncate = true}, &fh).ok()) return 1;
            if (!fh->pwrite(0, bytes.data(), bytes.size()).ok() || !fh->fsync().ok() || !fh->close().ok()) return 1;
            if (!strict_fs.atomic_replace("/s/c.tmp", "/s/c.dat").ok() || !strict_fs.sync_dir("/s").ok()) return 1;
            strict_fs.simulate_power_loss();

            std::unique_ptr<FileHandle> rfh;
            if (!strict_fs.open("/s/c.dat", OpenOptions{.read = true}, &rfh).ok()) {
                std::cerr << "Scenario 3: control dst missing\n";
                return 1;
            }
            std::vector<std::uint8_t> got(bytes.size(), 0);
            std::size_t rd = 0;
            if (!rfh->pread(0, got.data(), got.size(), &rd).ok() || rd != bytes.size() || got != bytes) {
                std::cerr << "Scenario 3: control bytes mismatch\n";
                return 1;
            }
        }
    }

    return 0;
}

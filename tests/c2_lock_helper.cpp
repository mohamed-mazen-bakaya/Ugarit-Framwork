#include "ugarit/framework/filesystem.hpp"

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <thread>

int main(int argc, char **argv) {
    using ugarit::framework::DirLock;
    using ugarit::framework::HostFileSystem;
    using ugarit::framework::OpenOptions;
    using ugarit::framework::Status;
    using ugarit::framework::StatusDetail;

    if (argc < 3) {
        std::cerr << "Usage: c2_lock_helper <--try-lock|--hold-lock|--sleep-ms> ...\n";
        return 2;
    }

    const std::string mode = argv[1];
    HostFileSystem fs;

    if (mode == "--try-lock") {
        std::unique_ptr<DirLock> lock;
        const Status st = fs.acquire_data_dir_lock(argv[2], &lock);
        if (st.ok()) {
            (void)lock->release();
            return 0;
        }
        if (st.code == UGARIT_ERR_WRITE_BUSY && st.detail == StatusDetail::DATA_DIR_LOCKED) {
            return 7;
        }
        std::cerr << "Unexpected lock error: " << st.format() << '\n';
        return 3;
    }

    if (mode == "--hold-lock") {
        if (argc < 4) {
            return 2;
        }
        std::unique_ptr<DirLock> lock;
        const Status st = fs.acquire_data_dir_lock(argv[2], &lock);
        if (!st.ok()) {
            std::cerr << "Failed to acquire lock: " << st.format() << '\n';
            return 4;
        }

        std::unique_ptr<ugarit::framework::FileHandle> ready;
        const Status fst = fs.open(
            argv[3],
            OpenOptions{.read = true, .write = true, .create = true, .truncate = true},
            &ready);
        if (!fst.ok()) {
            std::cerr << "Failed to write ready file: " << fst.format() << '\n';
            return 5;
        }
        (void)ready->pwrite(0, "READY", 5);
        (void)ready->close();

        for (int i = 0; i < 600; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return 0;
    }

    if (mode == "--sleep-ms") {
        const int ms = std::atoi(argv[2]);
        if (ms > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(ms));
        }
        return 0;
    }

    return 2;
}

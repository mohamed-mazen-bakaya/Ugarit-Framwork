#include "ugarit/framework/wal.hpp"

#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

int main(int argc, char **argv) {
    using namespace ugarit::framework;
    if (argc < 4) {
        return 2;
    }
    const std::string db_dir = argv[1];
    const std::string ks_dir = argv[2];
    const std::string ack_file = argv[3];

    HostFileSystem fs;
    LocalKeyStore ks(&fs, ks_dir);
    if (!ks.load().ok()) {
        return 3;
    }
    WalEngine wal;
    if (!wal.open(&fs, &ks, db_dir).ok()) {
        return 4;
    }

    FILE *af = std::fopen(ack_file.c_str(), "a");
    if (!af) {
        return 5;
    }

    const std::vector<std::uint8_t> payload(64, 0x7A);
    for (int i = 0; i < 5000; ++i) {
        std::uint64_t lsn = 0;
        if (!wal.append_batch({{WalRecordType::PUT, static_cast<std::uint64_t>(i + 1), 0, payload}}, &lsn).ok()) {
            std::fclose(af);
            return 6;
        }
        std::fprintf(af, "%llu\n", static_cast<unsigned long long>(lsn));
        std::fflush(af);
    }
    std::fclose(af);
    return 0;
}

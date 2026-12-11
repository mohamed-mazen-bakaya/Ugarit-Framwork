#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

extern "C" {
int ugarit_fuzz_wire_frame(const uint8_t *data, size_t size);
int ugarit_fuzz_manifest_backup(const uint8_t *data, size_t size);
int ugarit_fuzz_scram_gateway(const uint8_t *data, size_t size);
int ugarit_fuzz_wal_recovery(const uint8_t *data, size_t size);
}

namespace {

using FuzzFn = int (*)(const uint8_t *, size_t);

std::uint64_t xorshift64(std::uint64_t &state) {
    state ^= state >> 12U;
    state ^= state << 25U;
    state ^= state >> 27U;
    return state * 2685821657736338717ULL;
}

void replay_target(const std::string &name,
                   const std::filesystem::path &dir,
                   FuzzFn fn) {
    std::vector<std::vector<uint8_t>> seeds;
    if (std::filesystem::exists(dir)) {
        for (const auto &entry : std::filesystem::directory_iterator(dir)) {
            if (!entry.is_regular_file()) continue;
            std::ifstream ifs(entry.path(), std::ios::binary);
            std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(ifs)),
                                       std::istreambuf_iterator<char>());
            fn(bytes.empty() ? nullptr : bytes.data(), bytes.size());
            seeds.push_back(std::move(bytes));
        }
    }
    if (seeds.empty()) {
        seeds.push_back({0x00, 0x01, 0x02, 0x03});
    }

    // Deterministic mutation sweep (1,000 mutated inputs per target = 4,000 execs per CTest run).
    std::uint64_t rng = 0x9E3779B97F4A7C15ULL ^ static_cast<std::uint64_t>(seeds.size());
    for (int iter = 0; iter < 1000; ++iter) {
        std::vector<uint8_t> mut = seeds[static_cast<std::size_t>(iter) % seeds.size()];
        if (mut.empty()) mut.push_back(0x41U);
        const std::size_t ops = static_cast<std::size_t>(xorshift64(rng) % 4U) + 1U;
        for (std::size_t op = 0; op < ops; ++op) {
            const std::uint64_t r = xorshift64(rng);
            const std::size_t idx = static_cast<std::size_t>(r % mut.size());
            if ((r & 3U) == 0U && mut.size() > 1U) {
                mut.erase(mut.begin() + static_cast<std::ptrdiff_t>(idx));
            } else if ((r & 3U) == 1U && mut.size() < 2048U) {
                mut.insert(mut.begin() + static_cast<std::ptrdiff_t>(idx),
                           static_cast<uint8_t>(r >> 8U));
            } else {
                mut[idx] ^= static_cast<uint8_t>((r >> 8U) | 1U);
            }
        }
        fn(mut.data(), mut.size());
    }
    std::cout << "[C8-FUZZ] " << name << ": seeds=" << seeds.size()
              << " + 1000 mutations OK\n";
}

} // namespace

int main(int argc, char **argv) {
    std::filesystem::path corpus_root = (argc > 1)
        ? std::filesystem::path(argv[1])
        : std::filesystem::path("fuzz/corpus");

    replay_target("wire_frame", corpus_root / "wire_frame", ugarit_fuzz_wire_frame);
    replay_target("manifest_backup", corpus_root / "manifest_backup", ugarit_fuzz_manifest_backup);
    replay_target("scram_gateway", corpus_root / "scram_gateway", ugarit_fuzz_scram_gateway);
    replay_target("wal_recovery", corpus_root / "wal_recovery", ugarit_fuzz_wal_recovery);
    std::cout << "[C8-FUZZ] ALL CORPUS REPLAYS PASSED\n";
    return 0;
}

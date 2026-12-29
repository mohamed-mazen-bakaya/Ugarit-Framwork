#ifndef UGARIT_FRAMEWORK_SPILL_FILE_HPP
#define UGARIT_FRAMEWORK_SPILL_FILE_HPP

// Temporary files for what does not fit in memory. Each is encrypted with a key that
// only memory holds.

#include "ugarit/framework/filesystem.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace ugarit::framework {

// The folder for temporary files, and how much they may take together.
class SpillSpace {
public:
    // max_bytes 0 = a quarter of what is free now. Deletes what an earlier run left.
    SpillSpace(FileSystem &fs, std::string folder, std::uint64_t max_bytes);

    [[nodiscard]] std::uint64_t used() const { return used_; }
    [[nodiscard]] std::uint64_t max_bytes() const { return max_bytes_; }
    [[nodiscard]] std::uint64_t written() const { return written_; } // Since the start

private:
    friend class SpillFile;
    FileSystem &fs_;
    std::string folder_;
    std::uint64_t max_bytes_ = 0;
    std::atomic<std::uint64_t> used_ = 0, written_ = 0, next_file_ = 0;
};

class SpillFile {
public:
    explicit SpillFile(SpillSpace &space) : space_(space) {}
    ~SpillFile();
    SpillFile(const SpillFile &) = delete;
    SpillFile &operator=(const SpillFile &) = delete;

    [[nodiscard]] Status append(const std::vector<std::uint8_t> &chunk);
    [[nodiscard]] Status read(std::size_t chunk, std::vector<std::uint8_t> &out) const;
    [[nodiscard]] std::size_t chunks() const { return chunks_.size(); }

private:
    struct Chunk {
        std::uint64_t offset = 0;
        std::uint32_t size = 0;
        std::array<std::uint8_t, 16> tag{};
    };
    SpillSpace &space_;
    std::string path_;
    std::unique_ptr<FileHandle> file_;
    std::array<std::uint8_t, 32> key_{};
    std::vector<Chunk> chunks_;
    std::uint64_t size_ = 0;
};

} // namespace ugarit::framework

#endif // UGARIT_FRAMEWORK_SPILL_FILE_HPP

#include "ugarit/framework/spill_file.hpp"

#include "ugarit/framework/crypto_openssl.h"

#include <cstring>
#include <filesystem>
#include <utility>

namespace ugarit::framework {

namespace {

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, StatusDetail::NONE, std::move(message)); }

std::array<std::uint8_t, 12> nonce_of(std::uint64_t chunk) {
    std::array<std::uint8_t, 12> nonce{}; // Each file has its own key.
    std::memcpy(nonce.data(), &chunk, sizeof chunk);
    return nonce;
}

} // namespace

SpillSpace::SpillSpace(FileSystem &fs, std::string folder, std::uint64_t max_bytes)
    : fs_(fs), folder_(std::move(folder)), max_bytes_(max_bytes) {
    if (max_bytes_ == 0U) {
        // The folder is made when the first file is needed.
        std::error_code failed;
        auto place = std::filesystem::path(std::u8string(folder_.begin(), folder_.end()));
        while (!std::filesystem::exists(place, failed) && place.has_parent_path() && place != place.parent_path()) place = place.parent_path();
        const auto space = std::filesystem::space(place, failed);
        max_bytes_ = failed ? 1ULL << 30U : space.available / 4U;
    }
    std::vector<std::string> names;
    if (fs_.list_dir(folder_, &names).ok()) {
        for (const auto &name : names) {
            if (name.starts_with("rows-") && name.ends_with(".tmp")) (void)fs_.remove_file(folder_ + "/" + name);
        }
    }
}

SpillFile::~SpillFile() {
    if (file_) {
        (void)file_->close();
        (void)space_.fs_.remove_file(path_);
    }
    space_.used_ -= size_;
    ugarit_crypto_cleanse(key_.data(), key_.size());
}

Status SpillFile::append(const std::vector<std::uint8_t> &chunk) {
    if (!file_) {
        auto status = space_.fs_.create_directories(space_.folder_);
        if (!status.ok()) return status;
        if (const auto code = ugarit_crypto_random_bytes(key_.data(), key_.size()); code != UGARIT_OK) return error(code, "No random key for a temporary file");
        path_ = space_.folder_ + "/rows-" + std::to_string(space_.next_file_++) + ".tmp";
        status = space_.fs_.open(path_, {true, true, true, true}, &file_);
        if (!status.ok()) return status;
    }
    if (space_.used_ + chunk.size() > space_.max_bytes_) {
        return error(UGARIT_ERR_LIMIT_EXCEEDED, "The temporary files of all statements would need more than their limit of " +
                                                    std::to_string(space_.max_bytes_) + " bytes");
    }
    Chunk entry;
    entry.offset = size_;
    entry.size = static_cast<std::uint32_t>(chunk.size());
    std::vector<std::uint8_t> sealed(chunk.size());
    const auto nonce = nonce_of(chunks_.size());
    const auto code = ugarit_crypto_aes256_gcm_encrypt(key_.data(), nonce.data(), nullptr, 0U, chunk.data(), chunk.size(), sealed.data(), entry.tag.data());
    if (code != UGARIT_OK) return error(code, "Could not encrypt a temporary file");
    size_ += chunk.size();
    space_.used_ += chunk.size();
    space_.written_ += chunk.size();
    std::size_t written = 0;
    const auto status = file_->pwrite(entry.offset, sealed.data(), sealed.size(), &written);
    if (!status.ok()) return status;
    if (written != sealed.size()) return error(UGARIT_ERR_IO, "A temporary file was not written whole");
    chunks_.push_back(entry);
    return Status::Ok();
}

Status SpillFile::read(std::size_t chunk, std::vector<std::uint8_t> &out) const {
    const auto &entry = chunks_[chunk];
    std::vector<std::uint8_t> sealed(entry.size);
    std::size_t count = 0;
    const auto status = file_->pread(entry.offset, sealed.data(), sealed.size(), &count);
    if (!status.ok()) return status;
    out.resize(entry.size);
    const auto nonce = nonce_of(chunk);
    if (count != sealed.size() || ugarit_crypto_aes256_gcm_decrypt(key_.data(), nonce.data(), nullptr, 0U, sealed.data(), sealed.size(),
                                                                   entry.tag.data(), out.data()) != UGARIT_OK) {
        return error(UGARIT_ERR_CORRUPTION, "A temporary file is damaged");
    }
    return Status::Ok();
}

} // namespace ugarit::framework

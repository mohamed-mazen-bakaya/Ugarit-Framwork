#include "ugarit/framework/checkpoint.hpp"

#include <algorithm>
#include <array>
#include <cstdio>

#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/manifest.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/wal.hpp"

namespace ugarit::framework {

namespace {

std::string join_path(const std::string &dir, const std::string &name) {
    if (dir.empty()) return name;
    if (dir.back() == '/' || dir.back() == '\\') return dir + name;
    return dir + "/" + name;
}

std::string bytes_to_hex(const std::uint8_t *data, std::size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0xF]);
        out.push_back(kHex[data[i] & 0xF]);
    }
    return out;
}

Status sha256_hex_of(const std::vector<std::uint8_t> &data, std::string *out_hex) {
    std::array<std::uint8_t, 32> digest{};
    ugarit_status_t st = ugarit_crypto_sha256(
        data.empty() ? nullptr : data.data(), data.size(), digest.data());
    if (st != UGARIT_OK) {
        return Status::Error(st, StatusDetail::NONE, "SHA-256 failed");
    }
    *out_hex = bytes_to_hex(digest.data(), digest.size());
    return Status::Ok();
}

Status write_all_and_sync(FileSystem &fs,
                          const std::string &path,
                          const std::uint8_t *data,
                          std::size_t len) {
    std::unique_ptr<FileHandle> fh;
    Status st = fs.open(
        path,
        OpenOptions{.read = true, .write = true, .create = true, .truncate = true},
        &fh);
    if (!st.ok()) return st;

    if (len > 0) {
        st = fh->pwrite(0, data, len);
        if (!st.ok()) {
            (void)fh->close();
            return st;
        }
    }
    st = fh->fsync();
    if (!st.ok()) {
        (void)fh->close();
        return st;
    }
    return fh->close();
}

Status read_all_file(FileSystem &fs,
                     const std::string &path,
                     std::vector<std::uint8_t> *out) {
    std::unique_ptr<FileHandle> fh;
    Status st = fs.open(path, OpenOptions{.read = true}, &fh);
    if (!st.ok()) return st;

    std::uint64_t sz = 0;
    st = fh->file_size(&sz);
    if (!st.ok()) {
        (void)fh->close();
        return st;
    }

    out->assign(static_cast<std::size_t>(sz), 0);
    if (sz > 0) {
        std::size_t got = 0;
        st = fh->pread(0, out->data(), out->size(), &got);
        if (!st.ok() || got != out->size()) {
            (void)fh->close();
            return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE,
                                 "Short read on " + path);
        }
    }
    return fh->close();
}

bool starts_with(const std::string &s, const std::string &prefix) {
    return s.size() >= prefix.size() &&
           s.compare(0, prefix.size(), prefix) == 0;
}

bool ends_with(const std::string &s, const std::string &suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

} // namespace

Status CheckpointLeaseManager::acquire_lease(std::uint64_t generation_id,
                                             std::uint64_t checkpoint_lsn,
                                             const std::string &filename,
                                             std::uint64_t now_epoch_s,
                                             std::uint64_t ttl_seconds,
                                             CheckpointLease *out_lease) {
    if (filename.empty() || ttl_seconds == 0 || out_lease == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "Invalid checkpoint lease parameters");
    }
    std::lock_guard<std::mutex> lock(mu_);
    CheckpointLease lease;
    lease.lease_id = next_lease_id_++;
    lease.generation_id = generation_id;
    lease.checkpoint_lsn = checkpoint_lsn;
    lease.checkpoint_filename = filename;
    lease.expires_epoch_s = now_epoch_s + ttl_seconds;
    leases_.push_back(lease);
    *out_lease = lease;
    return Status::Ok();
}

Status CheckpointLeaseManager::renew_lease(std::uint64_t lease_id,
                                           std::uint64_t now_epoch_s,
                                           std::uint64_t ttl_seconds) {
    if (lease_id == 0 || ttl_seconds == 0) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "Invalid lease renewal parameters");
    }
    std::lock_guard<std::mutex> lock(mu_);
    for (auto &l : leases_) {
        if (l.lease_id == lease_id) {
            if (l.expires_epoch_s <= now_epoch_s) {
                return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE,
                                     "Checkpoint lease already expired");
            }
            l.expires_epoch_s = now_epoch_s + ttl_seconds;
            return Status::Ok();
        }
    }
    return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE,
                         "Checkpoint lease not found");
}

Status CheckpointLeaseManager::release_lease(std::uint64_t lease_id) {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto it = leases_.begin(); it != leases_.end(); ++it) {
        if (it->lease_id == lease_id) {
            leases_.erase(it);
            return Status::Ok();
        }
    }
    return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE,
                         "Checkpoint lease not found");
}

bool CheckpointLeaseManager::is_file_leased(const std::string &filename,
                                            std::uint64_t now_epoch_s) const {
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto &l : leases_) {
        if (l.checkpoint_filename == filename && l.expires_epoch_s > now_epoch_s) {
            return true;
        }
    }
    return false;
}

std::vector<CheckpointLease> CheckpointLeaseManager::active_leases(
    std::uint64_t now_epoch_s) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<CheckpointLease> out;
    for (const auto &l : leases_) {
        if (l.expires_epoch_s > now_epoch_s) {
            out.push_back(l);
        }
    }
    return out;
}

std::string CheckpointStore::format_checkpoint_filename(
    std::uint64_t generation_id,
    std::uint64_t checkpoint_lsn) {
    return "checkpoint-" + std::to_string(generation_id) + "-" +
           std::to_string(checkpoint_lsn) + ".dat";
}

std::string CheckpointStore::format_pages_filename(std::uint64_t generation_id) {
    return "pages-" + std::to_string(generation_id) + ".dat";
}

Status CheckpointStore::create_checkpoint(FileSystem &fs,
                                          const std::string &data_dir,
                                          std::uint64_t target_lsn,
                                          const std::vector<std::uint8_t> &payload,
                                          CheckpointMeta *out_meta,
                                          WalEngine *wal) {
    std::unique_ptr<DirLock> offline_lock;
    if (wal == nullptr) {
        Status lst = fs.acquire_data_dir_lock(data_dir, &offline_lock);
        if (!lst.ok()) return lst;
    }

    // An engine that is open can replace the file at any time.
    Manifest manifest;
    Status st = Status::Ok();
    if (wal != nullptr) manifest = wal->manifest();
    else st = ManifestStore::load(&fs, data_dir, &manifest);
    if (!st.ok()) return st;

    if (target_lsn < manifest.checkpoint_lsn) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "Target checkpoint LSN precedes current manifest checkpoint");
    }
    if (wal != nullptr && target_lsn > wal->last_lsn()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "Target checkpoint LSN exceeds WAL last_lsn");
    }

    if (target_lsn == manifest.checkpoint_lsn) {
        // The root that is stored stays the one to start from, so its pages must not be given away.
        if (PageCheckpoint::is_one(payload)) {
            return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE, "Nothing was committed since the last checkpoint");
        }
        if (out_meta != nullptr) {
            out_meta->db_uuid = manifest.db_uuid;
            out_meta->generation_id = manifest.generation_id;
            out_meta->checkpoint_lsn = manifest.checkpoint_lsn;
            out_meta->filename = manifest.checkpoint_lsn > 0
                ? format_checkpoint_filename(manifest.generation_id, manifest.checkpoint_lsn)
                : std::string{};
            out_meta->sha256_hex.clear();
            out_meta->payload_bytes = 0;
            if (!out_meta->filename.empty()) {
                bool exists = false;
                if (fs.exists(join_path(data_dir, out_meta->filename), &exists).ok() && exists) {
                    std::vector<std::uint8_t> existing;
                    if (read_all_file(fs, join_path(data_dir, out_meta->filename), &existing).ok()) {
                        out_meta->payload_bytes = existing.size();
                        (void)sha256_hex_of(existing, &out_meta->sha256_hex);
                    }
                }
            }
        }
        return Status::Ok();
    }

    std::string filename = format_checkpoint_filename(manifest.generation_id, target_lsn);
    std::string final_path = join_path(data_dir, filename);
    bool exists = false;
    st = fs.exists(final_path, &exists);
    if (!st.ok()) return st;
    if (exists) {
        return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE,
                             "Checkpoint file already exists and is immutable");
    }

    std::string sha_hex;
    st = sha256_hex_of(payload, &sha_hex);
    if (!st.ok()) return st;

    std::string tmp_path = final_path + ".tmp";
    st = write_all_and_sync(
        fs, tmp_path, payload.empty() ? nullptr : payload.data(), payload.size());
    if (!st.ok()) return st;

    st = fs.atomic_replace(tmp_path, final_path);
    if (!st.ok()) return st;

    // Persist SHA-256 sidecar atomically for offline/standalone verification.
    std::string sha_tmp = final_path + ".sha256.tmp";
    std::string sha_path = final_path + ".sha256";
    st = write_all_and_sync(
        fs, sha_tmp, reinterpret_cast<const std::uint8_t *>(sha_hex.data()), sha_hex.size());
    if (!st.ok()) return st;

    st = fs.atomic_replace(sha_tmp, sha_path);
    if (!st.ok()) return st;

    st = fs.sync_dir(data_dir);
    if (!st.ok()) return st;

    const std::uint32_t format = PageCheckpoint::is_one(payload) ? 2U : 1U;
    if (wal != nullptr) {
        st = wal->record_checkpoint(target_lsn, sha_hex, format);
    } else {
        manifest.format_version = format;
        manifest.checkpoint_lsn = target_lsn;
        manifest.checkpoint_sha256 = sha_hex;
        st = ManifestStore::publish(&fs, data_dir, manifest);
    }
    if (!st.ok()) return st;

    if (out_meta != nullptr) {
        out_meta->db_uuid = manifest.db_uuid;
        out_meta->generation_id = manifest.generation_id;
        out_meta->checkpoint_lsn = target_lsn;
        out_meta->filename = filename;
        out_meta->sha256_hex = sha_hex;
        out_meta->payload_bytes = payload.size();
    }
    return Status::Ok();
}

Status CheckpointStore::load_checkpoint(FileSystem &fs,
                                        const std::string &data_dir,
                                        CheckpointMeta *out_meta,
                                        std::vector<std::uint8_t> *out_payload) {
    Manifest manifest;
    Status st = ManifestStore::load(&fs, data_dir, &manifest);
    if (!st.ok()) return st;
    return load_checkpoint(fs, data_dir, manifest, out_meta, out_payload);
}

Status CheckpointStore::load_checkpoint(FileSystem &fs,
                                        const std::string &data_dir,
                                        const Manifest &manifest,
                                        CheckpointMeta *out_meta,
                                        std::vector<std::uint8_t> *out_payload) {
    if (out_payload == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "out_payload must not be null");
    }
    if (manifest.checkpoint_lsn == 0) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE,
                             "No checkpoint recorded in manifest");
    }

    std::string filename = format_checkpoint_filename(manifest.generation_id, manifest.checkpoint_lsn);
    std::string path = join_path(data_dir, filename);
    std::vector<std::uint8_t> data;
    Status st = read_all_file(fs, path, &data);
    if (!st.ok()) return st;

    std::string actual_sha;
    st = sha256_hex_of(data, &actual_sha);
    if (!st.ok()) return st;

    bool verified = false;
    if (!manifest.checkpoint_sha256.empty()) {
        if (actual_sha != manifest.checkpoint_sha256) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                 "Checkpoint SHA-256 mismatch against manifest");
        }
        verified = true;
    }

    std::string sha_path = path + ".sha256";
    bool has_sha = false;
    if (fs.exists(sha_path, &has_sha).ok() && has_sha) {
        std::vector<std::uint8_t> sha_bytes;
        st = read_all_file(fs, sha_path, &sha_bytes);
        if (!st.ok()) return st;
        std::string expected_sha(sha_bytes.begin(), sha_bytes.end());
        if (actual_sha != expected_sha) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                 "Checkpoint SHA-256 mismatch against sidecar");
        }
        verified = true;
    }
    if (!verified) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                             "Checkpoint missing integrity digest in manifest and sidecar");
    }

    if (out_meta != nullptr) {
        out_meta->db_uuid = manifest.db_uuid;
        out_meta->generation_id = manifest.generation_id;
        out_meta->checkpoint_lsn = manifest.checkpoint_lsn;
        out_meta->filename = filename;
        out_meta->sha256_hex = actual_sha;
        out_meta->payload_bytes = data.size();
    }
    *out_payload = std::move(data);
    return Status::Ok();
}

Status CheckpointStore::sweep_orphans(FileSystem &fs,
                                      const std::string &data_dir,
                                      const CheckpointLeaseManager &leases,
                                      std::uint64_t now_epoch_s,
                                      OrphanSweepResult *out_result,
                                      const WalEngine *wal) {
    Manifest manifest;
    Status st = Status::Ok();
    if (wal != nullptr) manifest = wal->manifest();
    else st = ManifestStore::load(&fs, data_dir, &manifest);
    if (!st.ok()) return st;

    std::string active_ckpt = manifest.checkpoint_lsn > 0
        ? format_checkpoint_filename(manifest.generation_id, manifest.checkpoint_lsn)
        : std::string{};
    std::string active_ckpt_sha = active_ckpt.empty() ? std::string{} : (active_ckpt + ".sha256");

    std::vector<std::string> entries;
    st = fs.list_dir(data_dir, &entries);
    if (!st.ok()) return st;

    OrphanSweepResult result;
    bool removed_any = false;
    for (const auto &name : entries) {
        if (name == "quarantine" || name == "quarantine/") {
            continue;
        }
        bool is_ckpt = starts_with(name, "checkpoint-") && ends_with(name, ".dat");
        bool is_ckpt_sha = starts_with(name, "checkpoint-") && ends_with(name, ".dat.sha256");
        bool is_tmp = starts_with(name, "checkpoint-") && ends_with(name, ".tmp");
        if (!is_ckpt && !is_ckpt_sha && !is_tmp) {
            continue;
        }
        if ((is_ckpt && name == active_ckpt) || (is_ckpt_sha && name == active_ckpt_sha)) {
            continue;
        }
        std::string lease_target = name;
        if (is_ckpt_sha) {
            lease_target = name.substr(0, name.size() - 7); // strip ".sha256"
        }
        if (leases.is_file_leased(lease_target, now_epoch_s)) {
            result.skipped_leased.push_back(name);
            continue;
        }
        st = fs.remove_file(join_path(data_dir, name));
        if (!st.ok()) return st;
        result.removed_files.push_back(name);
        removed_any = true;
    }

    if (removed_any) {
        st = fs.sync_dir(data_dir);
        if (!st.ok()) return st;
    }

    if (out_result != nullptr) {
        *out_result = std::move(result);
    }
    return Status::Ok();
}

} // namespace ugarit::framework

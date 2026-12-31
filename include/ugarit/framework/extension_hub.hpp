#pragma once

// A hub: a folder with extensions, and an index of them, index.json. The folder can be on a disk, on a share, or a copy of
// a repository, so a hub works without the internet. A program reads the index, searches in it, and finds out what else has to
// be installed or brought up to date for an extension.
//
//   index.json, index.json.sig                 the index, and optionally its signature
//   job_queue/job_queue.sql, .sql.sig          the extension, and optionally its signature
//   job_queue/about.json                       {"category": "jobs", "level": "A", "side": "on-stack", "owner": "IBS",
//                                               "license": "Apache-2.0", "keywords": ["queue"], "similar": ["pgmq"]}

#include "ugarit/framework/extensions.hpp"
#include "ugarit/framework/status.hpp"

#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework::extensions {

struct HubEntry {
    std::string name, version, summary;
    std::vector<Need> needs;
    std::string category, level, side, owner, license;
    std::vector<std::string> keywords, similar; // similar: extensions of other databases that do the same
    std::string file;   // In the folder of the hub, with /
    std::string sha256; // Of the file
};

// name -> version. Of extensions only.
using Installed = std::map<std::string, std::string, std::less<>>;

struct HubStep {
    const HubEntry *entry = nullptr;
    bool update = false; // It is there in an older version.
};

class Hub {
public:
    // Reads all extensions of a folder and gives the text of index.json.
    [[nodiscard]] static Status make_index(const std::string &folder, std::string &index);

    // public_pems: with keys the index needs a signature of one of them, and signer is that key. Without, it is not looked at.
    [[nodiscard]] static Status open(const std::string &folder, std::string_view public_pems, Hub &out);

    [[nodiscard]] const std::vector<HubEntry> &entries() const { return entries_; } // By name
    [[nodiscard]] const std::string &signer() const { return signer_; }
    [[nodiscard]] const HubEntry *find(std::string_view name) const;
    // Entries with all of these words, the best ones first. Without a word all of them
    [[nodiscard]] std::vector<const HubEntry *> search(std::string_view words) const;

    // What has to be done so that this extension is there in the version of the hub, in this order. Nothing: it is already.
    // parts: the programs that needs can name, such as UgaritDB
    [[nodiscard]] Status plan(std::string_view name, const Installed &installed, const std::vector<Component> &parts, std::vector<HubStep> &out) const;

    // The text of the extension, which must be the one of the index, and its signature, or an empty text
    [[nodiscard]] Status load(const HubEntry &entry, std::string &file, std::string &signature) const;

private:
    std::string folder_, signer_;
    std::vector<HubEntry> entries_;
};

} // namespace ugarit::framework::extensions

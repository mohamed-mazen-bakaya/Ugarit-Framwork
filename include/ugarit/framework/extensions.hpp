#pragma once

// Extensions: what a customer or a partner adds to a program, in one text file with a version. The framework reads the file, finds
// the way from one version to another, says what is missing, and checks signatures. What the scripts mean is the program's matter.
//
//   --@ extension stock_alarm 1.1.0
//   --@ summary Tells which products have to be ordered
//   --@ needs UgaritDB 1 below 3
//   --@ needs base_tools 1.2
//   --@ install
//   CREATE TABLE stock_alarm.limits ...;
//   --@ upgrade 1.0.0 to 1.1.0
//   ALTER TABLE stock_alarm.limits ...;
//
// Lines that begin with --@ are for the framework, and all others belong to the script above them.

#include "ugarit/framework/components.hpp"
#include "ugarit/framework/status.hpp"

#include <cstddef>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework::extensions {

// Something that must be there: from this version on, and below that one. An empty text is no limit.
struct Need {
    std::string name, from, below;
    bool operator==(const Need &) const = default;
};
[[nodiscard]] std::string to_text(const Need &need); // base_tools 1.2 below 2

struct Script {
    std::string from, to; // Versions. from is empty for the installation.
    std::string text;
    std::size_t line = 0; // Its first one in the file
};

struct Extension {
    std::string name, version, summary;
    std::vector<Need> needs;
    std::vector<Script> scripts; // The first one installs
};

// Names have small letters, digits and _, and versions numbers with dots, such as 1.0.3.
[[nodiscard]] bool valid_name(std::string_view name);
[[nodiscard]] bool valid_version(std::string_view version);

[[nodiscard]] Status parse(std::string_view file, Extension &out);

// The fewest scripts that lead from the installed version to that of the file, in their order
[[nodiscard]] Status upgrade_path(const Extension &extension, std::string_view installed, std::vector<const Script *> &out);

// What there is, with versions. Names count without regard to capital letters.
class Present {
public:
    void add(std::string_view name, std::string version);
    // An empty text, or what is wrong: "needs base_tools 1.2, but 1.0 is there"
    [[nodiscard]] std::string trouble(const std::vector<Need> &needs) const;

private:
    std::map<std::string, std::string> versions_;
};

// ---- Signatures with Ed25519 ----

struct KeyPair {
    std::string private_pem, public_pem;
};
[[nodiscard]] Status create_keys(KeyPair &out);
// As base64
[[nodiscard]] Status sign(std::string_view private_pem, std::string_view file, std::string &signature);
// public_pems: one or several keys. signer says which one it was, by the first 16 digits of the SHA-256 of the key.
[[nodiscard]] Status verify(std::string_view public_pems, std::string_view file, std::string_view signature, std::string &signer);

} // namespace ugarit::framework::extensions

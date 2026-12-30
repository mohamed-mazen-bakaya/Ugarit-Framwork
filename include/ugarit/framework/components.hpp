#pragma once

// The parts that a program is made of, their versions, and which of them have a known security problem.
//
// The problems come from a file, so that a server without a way to the internet can use it too:
//   {"updated": "2026-12-30", "problems": [
//     {"id": "CVE-2026-0001", "component": "OpenSSL", "from": "3.0.0", "fixed": "3.0.19", "severity": "high", "summary": "..."}]}
// from is the first version with the problem and fixed the first one without it. Both can be missing. A problem in several
// series of versions has one entry for each.

#include "ugarit/framework/status.hpp"

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework {

struct Component {
    std::string name, version;
};

// The framework, OpenSSL as it runs now, and Zstandard
[[nodiscard]] std::vector<Component> framework_components();

// Below, equal to or above 0, for versions such as 3.0.13, 1.1.1w and v1. A missing part counts as 0.
[[nodiscard]] int compare_versions(std::string_view a, std::string_view b);

struct SecurityProblem {
    std::string id, component, from, fixed, severity, summary;
};

struct SecurityList {
    std::string updated; // A day
    std::vector<SecurityProblem> problems;
};

// Of at most 4 MiB
[[nodiscard]] Status parse_security_list(std::string_view text, SecurityList &out);

struct ComponentLine { // One for each problem of a component, or one without a problem
    enum class State { Ok, Unchecked, Accepted, Open };
    Component component;
    State state = State::Unchecked; // No list says anything.
    std::optional<SecurityProblem> problem;
};
[[nodiscard]] std::string_view to_text(ComponentLine::State state);

struct ComponentReport {
    std::vector<ComponentLine> lines;
    std::string updated; // Of the list
    std::string trouble; // Why the list is missing or cannot be trusted
    [[nodiscard]] std::size_t open() const;
    [[nodiscard]] bool good() const { return trouble.empty() && open() == 0U; }
};

// Keeps the list and reads the file again when it has changed. For several threads
class ComponentCheck {
public:
    // A list that was not updated for this long says nothing about today.
    static constexpr int most_days = 90;

    ComponentCheck() = default;
    // accepted: problems that somebody has looked at, and that do not matter here
    ComponentCheck(std::string file, std::vector<std::string> accepted) : file_(std::move(file)), accepted_(std::move(accepted)) {}

    [[nodiscard]] ComponentReport run(const std::vector<Component> &components) const;

private:
    std::string file_;
    std::vector<std::string> accepted_;
    mutable std::mutex mu_;
    mutable std::filesystem::file_time_type changed_{};
    mutable std::uintmax_t size_ = 0;
    mutable bool read_ = false;
    mutable Status status_ = Status::Ok();
    mutable SecurityList list_;
};

} // namespace ugarit::framework

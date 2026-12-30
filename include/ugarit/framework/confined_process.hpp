#pragma once

// Runs a program of somebody else in a process that can do nothing but calculate: it sees only
// the files it is given, has no network, starts no other programs, and ends with its owner.

#include "ugarit/framework/status.hpp"

#include <cstddef>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework {

struct ConfinedProgram {
    std::vector<std::string> command;       // The program with its full path, and its arguments
    std::vector<std::string> environment{}; // NAME=value. It gets nothing from the owner.
    std::vector<std::string> readable{};    // Folders and files it may read. On Windows, what every user of the computer may read
    std::size_t max_memory = 512U << 20U;   // 0: no limit
};

class ConfinedProcess {
public:
    // Whether it cannot reach files and the network at all. False where the system cannot do that:
    // Windows leaves the network open, and Linux before 5.13 the files.
    struct Walls {
        bool files = false;
        bool network = false;
    };
    using GoOn = std::function<Status()>; // Asked again and again while waiting. An error ends the wait.

    [[nodiscard]] static Status start(const ConfinedProgram &program, std::unique_ptr<ConfinedProcess> &out);
    // What this system can do, without starting anything
    [[nodiscard]] static Walls walls();

    ~ConfinedProcess(); // Stops it at once
    ConfinedProcess(const ConfinedProcess &) = delete;
    ConfinedProcess &operator=(const ConfinedProcess &) = delete;

    // To its standard input, and from its standard output. After an error the process is of no more use.
    [[nodiscard]] Status write(std::string_view bytes, const GoOn &go_on);
    [[nodiscard]] Status read(char *to, std::size_t size, const GoOn &go_on);

private:
    struct System;
    explicit ConfinedProcess(std::unique_ptr<System> system);
    std::unique_ptr<System> system_;
};

} // namespace ugarit::framework

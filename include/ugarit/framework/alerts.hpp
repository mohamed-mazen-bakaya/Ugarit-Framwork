#pragma once

// Messages when the health of a server gets worse, and when it is good again

#include "ugarit/framework/status.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework {

struct AlertMessage {
    std::string name;     // Of the cause: storage, backup, ..., or the text of a rule
    bool over = false;    // It is good again.
    std::string text;     // For people
    std::string host;
    std::int64_t time = 0; // In seconds since 1970: when it began, or ended
    std::string program;   // That sends it
};

struct AlertChannel {
    std::string name;
    std::function<Status(const AlertMessage &)> send;
};

// Posts JSON to an https address. Plain http is only for this computer.
// ca_file: certificates to trust instead of those of the system
[[nodiscard]] Status web_channel(const std::string &url, const std::string &ca_file, AlertChannel &out);

struct MailAccount {
    std::string server; // smtps://host:465, or smtp://host:587 which must offer STARTTLS except on this computer
    std::string user, password; // Without a user there is no login.
    std::string from;
    std::string to;     // Addresses with commas between them
    std::string ca_file;
};
[[nodiscard]] Status mail_channel(const MailAccount &account, AlertChannel &out);

// syslog, or the event log of Windows, where the program is the source
[[nodiscard]] AlertChannel system_log_channel();

// What a server knows about itself at the moment
struct Reading {
    struct Part {
        std::string name; // Such as backup. The parts wal and checkpoints count as storage.
        bool good = true;
        std::string state;  // Such as WARNING
        std::string detail; // For people. Each word like name=5 is a number for rules, as part.name.
    };
    std::map<std::string, double> counters; // Only grow. Rules can also use them with _per_minute.
    std::map<std::string, double> numbers;
    std::vector<Part> parts;
};

struct AlertConfig {
    std::string program; // In the messages
    // Every part that is not good is an alert. Rules add their own, such as
    // "disk_free_mb < 1024", "errors_total_per_minute > 100" or "pages.cache_hit_percent < 50 for 600".
    std::vector<std::string> rules;
    std::vector<AlertChannel> channels;
    std::string data_dir;   // For disk_free_mb
    // Remembers what is wrong and who knows it, so that a restart sends nothing twice. Its size
    // stays the same, because it also has to work when the disk is full.
    std::string state_file;
    std::chrono::milliseconds interval{5000};
    std::chrono::milliseconds calm{30000}; // So long it must be good before the alert is over.
    std::chrono::milliseconds retry{5000}; // After a channel failed. Doubles up to 64 times as long.
};

class AlertManager {
public:
    AlertManager();
    ~AlertManager();
    AlertManager(const AlertManager &) = delete;
    AlertManager &operator=(const AlertManager &) = delete;

    // Asks read again and again, from its own thread, until stop.
    [[nodiscard]] Status start(std::function<Reading()> read, AlertConfig config);
    void stop();

    // One message to each channel, to try the configuration
    [[nodiscard]] static Status test(const std::vector<AlertChannel> &channels, const std::string &program);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace ugarit::framework

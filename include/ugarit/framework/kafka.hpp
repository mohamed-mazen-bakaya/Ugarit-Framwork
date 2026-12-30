#pragma once

// Reads and writes topics of Apache Kafka, and of servers that speak the same protocol. The place
// in a topic, and what was sent, is kept by the caller and not in Kafka.

#include "ugarit/framework/network.hpp"
#include "ugarit/framework/options.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework::kafka {

struct Message {
    std::int32_t partition = 0;
    std::int64_t offset = 0;
    std::int64_t millis = 0; // When, since 1970
    std::optional<std::string> key, value;
};

struct Batch {
    std::vector<Message> messages;
    std::map<std::int32_t, std::int64_t> next; // Where each partition goes on, also behind what is no message
};

struct Client; // The connections to the servers

class Consumer {
public:
    // options: brokers, user, password, login (scram or plain), tls, ca_file. interrupted: asked while
    // waiting. program: what the servers know this client as
    Consumer(Options options, std::function<Status()> interrupted, std::string program = "ugarit-framework");
    ~Consumer();

    // The partitions of a topic
    [[nodiscard]] Status partitions(const std::string &topic, std::vector<std::int32_t> &out);
    // The first offset that is still there, or the one that the next message will get
    [[nodiscard]] Status offset(const std::string &topic, std::int32_t partition, bool first, std::int64_t &out);
    // Messages from these offsets on. Waits up to this time for the first one.
    // NOT_FOUND: an offset is no longer there.
    [[nodiscard]] Status fetch(const std::string &topic, const std::map<std::int32_t, std::int64_t> &from, std::chrono::milliseconds wait, Batch &out);

private:
    std::unique_ptr<Client> client_;
};

// Kafka knows each writer by a number, and the messages of a writer in a partition by theirs. So a
// batch that is sent again with the same numbers is there once.
struct Writer {
    std::int64_t number = -1;
    std::int16_t epoch = -1;
};

class Producer {
public:
    Producer(Options options, std::function<Status()> interrupted, std::string program = "ugarit-framework");
    ~Producer();

    struct Part {
        std::int32_t first = 0; // The number of its first message
        std::span<const Message> messages;
    };
    enum class Answer { Written, TooLarge, UnknownWriter };

    [[nodiscard]] Status partitions(const std::string &topic, std::vector<std::int32_t> &out);
    [[nodiscard]] Status new_writer(Writer &out);
    // One batch for each partition
    // UnknownWriter: Kafka has forgotten the writer or what it sent before.
    [[nodiscard]] Status send(const std::string &topic, const Writer &writer, const std::map<std::int32_t, Part> &parts, std::map<std::int32_t, Answer> &out);

private:
    std::unique_ptr<Client> client_;
};

// Where the programs of Kafka put a message with this key
[[nodiscard]] std::int32_t partition_of(std::string_view key, std::int32_t partitions);

} // namespace ugarit::framework::kafka

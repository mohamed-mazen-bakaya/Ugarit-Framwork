#pragma once

// A small client for the protocol of PostgreSQL, version 3. It only reads.

#include "ugarit/framework/options.hpp"
#include "ugarit/framework/status.hpp"

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework::postgres {

class Reader {
public:
    // options: host, port, dbname, user, password, tls, ca_file. what: how messages call the server.
    // program: what the server knows this client as
    Reader(Options options, std::string what, std::string program);
    ~Reader();

    [[nodiscard]] Status open();

    // The values of a row as texts. NULL has none. They stay until the visitor returns.
    using Visitor = std::function<Status(const std::vector<std::optional<std::string_view>> &values, bool &done)>;
    // One SELECT, whose rows have this many values
    [[nodiscard]] Status read(const std::string &query, std::size_t values, const Visitor &visit);

private:
    struct Session;
    std::unique_ptr<Session> session_;
};

} // namespace ugarit::framework::postgres

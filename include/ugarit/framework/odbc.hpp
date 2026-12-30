#pragma once

// Reads over ODBC. The driver manager of the system is loaded when it is needed first,
// so that a program also starts without one.

#include "ugarit/framework/status.hpp"

#include <cstdint>
#include <memory>
#include <string>

namespace ugarit::framework::odbc {

class Connection {
public:
    // what: how messages call the server
    explicit Connection(std::string what);
    ~Connection();

    [[nodiscard]] Status open(const std::string &connection_string);
    // What stands around a name. Empty: names cannot be quoted.
    [[nodiscard]] std::string quote() const;
    [[nodiscard]] Status execute(const std::string &query);
    [[nodiscard]] Status fetch(bool &end);

    // The values of the row, each at most once and in their order. The first column is 1.
    [[nodiscard]] Status get(std::size_t column, std::int64_t &value, bool &null);
    [[nodiscard]] Status get(std::size_t column, double &value, bool &null);
    [[nodiscard]] Status get(std::size_t column, bool &value, bool &null);
    [[nodiscard]] Status get_text(std::size_t column, std::string &value, bool &null); // As UTF-8
    [[nodiscard]] Status get_bytes(std::size_t column, std::string &value, bool &null);

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace ugarit::framework::odbc

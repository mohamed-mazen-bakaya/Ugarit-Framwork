#ifndef UGARIT_FRAMEWORK_HTTP_HPP
#define UGARIT_FRAMEWORK_HTTP_HPP

// Requests and answers of HTTP/1.1 as text, for a server

#include <cstddef>
#include <map>
#include <string>
#include <string_view>

namespace ugarit::framework::http {

struct Request {
    std::string method, path;
    std::map<std::string, std::string, std::less<>> headers; // With names in lower case
    std::string body;
    bool keep_alive = true;

    ~Request();
};

// Takes the bytes of a connection as they come.
class Reader {
public:
    enum class State { more, done, wants_continue, bad, too_large };

    // Afterwards bytes holds what belongs to the next request.
    State read(std::string &bytes, std::size_t body_limit, Request &out);

private:
    bool head_done_ = false;
    std::size_t body_bytes_ = 0;
};

struct Response {
    int status = 200;
    std::string body;
    std::string type = "application/json";
    std::string challenge; // The header WWW-Authenticate
    unsigned retry_after = 0;
    std::string policy{}; // The header Content-Security-Policy
};

[[nodiscard]] std::string http_text(const Response &response, bool keep_alive);

[[nodiscard]] std::string lower(std::string_view text); // Only the letters of ASCII
[[nodiscard]] std::string_view trimmed(std::string_view text);

} // namespace ugarit::framework::http

#endif // UGARIT_FRAMEWORK_HTTP_HPP

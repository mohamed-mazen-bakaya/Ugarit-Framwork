#ifndef UGARIT_FRAMEWORK_STATUS_PAGE_HPP
#define UGARIT_FRAMEWORK_STATUS_PAGE_HPP

// A web page that shows whether a server runs and how its parts do. It needs no login, so its
// owner gives it only numbers and states, and nothing about users, data or messages of errors.

#include "ugarit/framework/http.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework::http {

// Whether the header Host names this computer by a number or as localhost. Another web page can
// give its own name the address of this computer, and would then read what is only for local users.
[[nodiscard]] bool host_is_address(std::string_view host);

[[nodiscard]] std::string readable_size(std::uint64_t bytes); // Such as 12.8 GB

struct StatusPage {
    struct Value {
        std::string name, value, note{};
    };
    struct Part {
        enum class Level { good, neutral, bad }; // good needs a check. A part without one is neutral.
        std::string name, state;
        Level level = Level::good;
        std::string detail{}; // A few numbers
    };
    struct Meter {
        std::string name, text;
        unsigned percent = 0;
    };
    struct State {
        bool works = true;   // False: the server answers, but cannot do its work.
        std::string problem; // For people, or empty when all is well
        std::chrono::seconds running{0};
        std::size_t clients = 0, max_clients = 0; // That are logged in
        std::vector<Value> values{};   // Beside the status, the clients and the time
        std::vector<Part> parts{};
        std::vector<Meter> host{}, meters{}; // Of the whole computer, and of the server
    };
    struct Link {
        std::string text, url;
    };

    std::string product;
    std::string logo; // SVG for a dark background
    std::string icon; // SVG for the tab of the browser
    std::vector<Link> links{}; // The browser does not tell them where it comes from.
    std::string about_title{};
    std::vector<Value> about{}; // What belongs to the product: a name, a text and perhaps a version

    // The page is at / and /status and keeps itself up to date. /health is for programs.
    [[nodiscard]] Response answer(const Request &request, const State &state) const;
};

} // namespace ugarit::framework::http

#endif // UGARIT_FRAMEWORK_STATUS_PAGE_HPP

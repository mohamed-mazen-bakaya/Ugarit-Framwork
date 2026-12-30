#include "ugarit/framework/postgres_client.hpp"

#include "ugarit/framework/network.hpp"
#include "ugarit/framework/scram.hpp"
#include "ugarit/framework/statement_limits.hpp"
#include "ugarit/framework/text_functions.hpp"

#include <chrono>
#include <initializer_list>
#include <utility>

namespace ugarit::framework::postgres {
namespace {

constexpr std::chrono::seconds connect_time{15};
constexpr std::chrono::minutes silence{10}; // That a busy server may keep
constexpr std::size_t max_message = 256U * 1024U * 1024U;

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, StatusDetail::NONE, std::move(message)); }

std::uint32_t number(std::string_view text, std::size_t at) {
    std::uint32_t out = 0;
    for (std::size_t i = 0; i < 4U; ++i) out = (out << 8U) | static_cast<std::uint8_t>(text[at + i]);
    return out;
}

void add_number(std::string &out, std::uint32_t value) {
    for (const auto shift : {24U, 16U, 8U, 0U}) out += static_cast<char>((value >> shift) & 0xFFU);
}

} // namespace

struct Reader::Session {
    Session(Options options, std::string what, std::string program)
        : options_(std::move(options)), program_(std::move(program)),
          line_(std::move(what) + " at " + option_text(options_, "host"), connect_time, [] { return statement_limits.check_now(); }) {}

    Status open() {
        const auto option = [&](std::string_view name) { return option_text(options_, name); };
        net::Address address{option("host"), option("port"), {}};
        if (address.port.empty()) address.port = "5432";
        auto status = line_.connect(address);
        if (!status.ok()) return status;
        const auto tls = option("tls");
        if (tls.empty() ? !address.local() : is_on(tls)) {
            std::string request, answer;
            add_number(request, 8U);
            add_number(request, 80877103U);
            status = line_.send(request);
            if (status.ok()) status = line_.receive(1U, answer);
            if (!status.ok()) return status;
            if (answer != "S") return line_.failed("does not offer TLS. The option tls 'off' of the server connects without it");
            if (!line_.nothing_waits()) return line_.failed("mixes plain text and TLS");
            status = line_.secure(address.host, option("ca_file"));
            if (!status.ok()) return status;
            secure_ = true;
        }
        std::string start;
        add_number(start, 196608U);
        const std::string user = option("user"), database = option("dbname");
        for (const auto &[name, value] : std::initializer_list<std::pair<std::string_view, std::string_view>>{
                 {"user", user}, {"database", database}, {"application_name", program_}, {"client_encoding", "UTF8"}, {"DateStyle", "ISO, YMD"}, {"TimeZone", "UTC"},
                 {"extra_float_digits", "3"}, {"bytea_output", "hex"}, {"default_transaction_read_only", "on"}}) {
            start.append(name).push_back('\0');
            start.append(value).push_back('\0');
        }
        start.push_back('\0');
        std::string message;
        add_number(message, static_cast<std::uint32_t>(start.size() + 4U));
        status = line_.send(message + start);
        if (status.ok()) status = log_in(option("password"));
        if (status.ok()) line_.extend(silence);
        return status;
    }

    Status send(char type, std::string_view body) {
        std::string message(1U, type);
        add_number(message, static_cast<std::uint32_t>(body.size() + 4U));
        return line_.send(message.append(body));
    }

    // The next message that means something here
    Status receive(char &type, std::string &body) {
        while (true) {
            std::string head;
            auto status = line_.receive(5U, head);
            if (!status.ok()) return status;
            type = head[0];
            const auto size = number(head, 1U);
            if (size < 4U || size > max_message) return line_.failed("sends an answer that is no PostgreSQL message");
            status = line_.receive(size - 4U, body);
            if (!status.ok()) return status;
            if (type == 'E') return problem(body);
            if (type != 'N' && type != 'S' && type != 'K' && type != 'A') return status;
        }
    }

    void more_time() { line_.extend(silence); }
    [[nodiscard]] Status failed(const std::string &why) const { return line_.failed(why); }

private:
    [[nodiscard]] Status problem(const std::string &body) const {
        std::string code, text;
        for (std::size_t at = 0; at < body.size() && body[at] != '\0';) {
            const auto end = body.find('\0', at + 1U);
            if (end == std::string::npos) break;
            if (body[at] == 'C') code = body.substr(at + 1U, end - at - 1U);
            if (body[at] == 'M') text = body.substr(at + 1U, end - at - 1U);
            at = end + 1U;
        }
        if (!text::valid_utf8(text)) { // Before the login, the server does not know which encoding to use.
            for (auto &c : text) c = static_cast<unsigned char>(c) < 0x80U ? c : '?';
        }
        const auto kind = code == "42P01" || code == "42703" || code == "3D000" ? UGARIT_ERR_NOT_FOUND : code.starts_with("28") || code == "42501" ? UGARIT_ERR_PERMISSION_DENIED : UGARIT_ERR_IO;
        return error(kind, line_.failed(text + " (" + code + ")").message);
    }

    Status log_in(const std::string &password) {
        while (true) {
            char type = 0;
            std::string body;
            auto status = receive(type, body);
            if (!status.ok()) return status;
            if (type == 'Z') return status;
            if (type != 'R' || body.size() < 4U) return line_.failed("sends an unexpected message");
            const auto kind = number(body, 0U);
            if (kind == 0U) continue;
            if (password.empty()) return error(UGARIT_ERR_PERMISSION_DENIED, line_.failed("wants a password").message);
            if (kind == 10U) {
                status = scram(password, std::string_view(body).substr(4U));
            } else if (kind == 3U && secure_) {
                status = send('p', password + '\0');
            } else {
                return line_.failed(kind == 3U ? "wants the password as plain text, which needs TLS" : "wants an old way to log in. Use scram-sha-256 there");
            }
            if (!status.ok()) return status;
        }
    }

    Status scram(const std::string &password, std::string_view methods) {
        bool offered = false;
        while (!methods.empty() && methods[0] != '\0') {
            const auto end = methods.find('\0');
            offered = offered || methods.substr(0, end) == "SCRAM-SHA-256";
            methods.remove_prefix(end == std::string_view::npos ? methods.size() : end + 1U);
        }
        if (!offered) return line_.failed("does not offer SCRAM-SHA-256");
        scram::PasswordClient client;
        std::string first, challenge, last, final;
        if (!client.begin({}, first)) return error(UGARIT_ERR_IO, "No random numbers"); // PostgreSQL takes the user from the start of the connection.
        std::string message = "SCRAM-SHA-256";
        message.push_back('\0');
        add_number(message, static_cast<std::uint32_t>(first.size()));
        auto status = send('p', message + first);
        if (status.ok()) status = answer(11U, challenge);
        if (!status.ok()) return status;
        if (!client.answer(password, challenge, last)) return line_.failed("sends a wrong SCRAM challenge");
        status = send('p', last);
        if (status.ok()) status = answer(12U, final);
        if (!status.ok()) return status;
        return client.proves(final) ? Status::Ok() : error(UGARIT_ERR_PERMISSION_DENIED, line_.failed("does not know the password itself").message);
    }

    Status answer(std::uint32_t kind, std::string &text) {
        char type = 0;
        std::string body;
        const auto status = receive(type, body);
        if (!status.ok()) return status;
        if (type != 'R' || body.size() < 4U || number(body, 0U) != kind) return line_.failed("sends an unexpected message");
        text = body.substr(4U);
        return status;
    }

    Options options_;
    std::string program_;
    net::Connection line_;
    bool secure_ = false;
};

Reader::Reader(Options options, std::string what, std::string program) : session_(std::make_unique<Session>(std::move(options), std::move(what), std::move(program))) {}
Reader::~Reader() = default;

Status Reader::open() { return session_->open(); }

Status Reader::read(const std::string &query, std::size_t values, const Visitor &visit) {
    auto status = session_->send('Q', query + '\0');
    std::vector<std::optional<std::string_view>> row(values);
    std::string body;
    for (bool done = false; status.ok() && !done;) {
        char type = 0;
        status = session_->receive(type, body);
        if (!status.ok()) return status;
        if (type == 'Z') {
            (void)session_->send('X', {});
            return status;
        }
        if (type != 'D') continue; // The names of the columns, or the end of the rows
        session_->more_time();
        const std::string_view data = body;
        const auto broken = [&] { return session_->failed("sends a row that is no PostgreSQL message"); };
        if (data.size() < 2U) return broken();
        const std::size_t count = (static_cast<std::size_t>(static_cast<std::uint8_t>(data[0])) << 8U) | static_cast<std::uint8_t>(data[1]);
        if (count != values) return broken();
        std::size_t at = 2;
        for (auto &value : row) {
            if (data.size() - at < 4U) return broken();
            const auto size = number(data, at);
            at += 4U;
            value.reset();
            if (size == 0xFFFFFFFFU) continue;
            if (size > data.size() - at) return broken();
            value = data.substr(at, size);
            at += size;
        }
        status = visit(row, done);
    }
    return status;
}

} // namespace ugarit::framework::postgres

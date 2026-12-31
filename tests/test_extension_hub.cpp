// A folder with extensions, its index, search, and what has to be installed in which order
#include "ugarit/framework/extension_hub.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>

using namespace ugarit::framework;
using namespace ugarit::framework::extensions;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::cerr << "line " << __LINE__ << ": " << #condition << "\n"; \
            std::_Exit(EXIT_FAILURE);                                       \
        }                                                                   \
    } while (false)

namespace {

const std::filesystem::path folder = "c11_extension_hub_test_folder";

void write(const std::string &name, const std::string &text) {
    std::filesystem::create_directories((folder / name).parent_path());
    std::ofstream(folder / name, std::ios::binary) << text;
}
std::string read(const std::string &name) {
    std::ifstream file(folder / name, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), {}};
}
const std::string about = R"({"category": "jobs", "level": "A", "side": "on-stack", "owner": "IBS", "license": "Apache-2.0", "keywords": ["waiting messages"], "similar": ["pgmq"]})";
void add(const std::string &name, const std::string &version, const std::string &needs = {}, const std::string &summary = "Does something") {
    write(name + "/" + name + ".sql", "--@ extension " + name + " " + version + "\n--@ summary " + summary + "\n" + needs + "--@ install\nCREATE SCHEMA " + name + ";\n");
    write(name + "/about.json", about);
}
Hub index() {
    std::string text;
    Hub hub;
    CHECK(Hub::make_index(folder.string(), text).ok());
    write("index.json", text);
    const auto status = Hub::open(folder.string(), {}, hub);
    if (!status.ok()) std::cerr << status.message << "\n";
    CHECK(status.ok());
    return hub;
}
const std::vector<Component> parts = {{"UgaritDB", "v1"}};

std::string plan(const Hub &hub, const std::string &name, const Installed &installed = {}) {
    std::vector<HubStep> steps;
    const auto status = hub.plan(name, installed, parts, steps);
    if (!status.ok()) return status.message;
    std::string out;
    for (const auto &step : steps) out += (step.update ? "update " : "install ") + step.entry->name + " " + step.entry->version + "; ";
    return out;
}

} // namespace

int main() {
    std::filesystem::remove_all(folder);
    add("base", "1.2", "--@ needs UgaritDB 1 below 3\n");
    add("job_queue", "2.0", "--@ needs base 1.1 below 2\n--@ needs UgaritDB 1\n", "Hands out work");
    add("top", "1.0", "--@ needs job_queue\n--@ needs base\n");
    write("no_extension/README.md", "x");
    const auto hub = index();
    CHECK(hub.entries().size() == 3U && hub.find("job_queue")->needs[0].below == "2" && hub.find("job_queue")->similar[0] == "pgmq" && hub.find("x") == nullptr);

    CHECK(hub.search("").size() == 3U && hub.search("queue")[0]->name == "job_queue" && hub.search("message wait").size() == 3U && hub.search("queue nothing").empty() && hub.search("Hand work").size() == 1U && hub.search("jo")[0]->name == "job_queue");

    CHECK(plan(hub, "top") == "install base 1.2; install job_queue 2.0; install top 1.0; ");
    CHECK(plan(hub, "top", {{"base", "1.0"}}) == "update base 1.2; install job_queue 2.0; install top 1.0; ");
    CHECK(plan(hub, "top", {{"base", "1.1"}, {"job_queue", "1.0"}}) == "install top 1.0; " && plan(hub, "job_queue", {{"job_queue", "1.0"}, {"base", "1.1"}}) == "update job_queue 2.0; ");
    CHECK(plan(hub, "top", {{"top", "1.0"}}).empty() && plan(hub, "top", {{"top", "9"}}).empty());
    CHECK(plan(hub, "job_queue", {{"base", "2.5"}}) == "The extension job_queue needs base 1.1 below 2, but 2.5 is there" && plan(hub, "x") == "The hub has no extension x");

    std::string file, signature;
    CHECK(hub.load(*hub.find("base"), file, signature).ok() && file == read("base/base.sql") && signature.empty());
    write("base/base.sql.sig", "abc\r\n");
    CHECK(hub.load(*hub.find("base"), file, signature).ok() && signature == "abc");
    write("base/base.sql", file + "-- Changed\n");
    CHECK(hub.load(*hub.find("base"), file, signature).code == UGARIT_ERR_CORRUPTION);

    add("ring", "1.0", "--@ needs ring_two\n");
    add("ring_two", "1.0", "--@ needs ring\n");
    add("lonely", "1.0", "--@ needs nobody 1\n");
    const auto more = index();
    CHECK(plan(more, "ring").find("needs itself") != std::string::npos && plan(more, "lonely").find("the hub does not have it") != std::string::npos);

    // Signatures of the index
    KeyPair good, bad;
    Hub other;
    CHECK(create_keys(good).ok() && create_keys(bad).ok() && !Hub::open(folder.string(), good.public_pem, other).ok());
    CHECK(sign(good.private_pem, read("index.json"), signature).ok());
    write("index.json.sig", signature + "\n");
    CHECK(Hub::open(folder.string(), good.public_pem, other).ok() && other.signer().size() == 16U && !Hub::open(folder.string(), bad.public_pem, other).ok());

    // Wrong folders and entries
    const auto right = read("index.json");
    const auto refused = [&](const std::string &from, const std::string &to) {
        auto text = right;
        const auto at = text.find(from);
        CHECK(at != std::string::npos);
        write("index.json", text.replace(at, from.size(), to));
        return !Hub::open(folder.string(), {}, other).ok();
    };
    CHECK(refused("base/base.sql", "../base.sql") && refused("base/base.sql", "/etc/passwd") && refused("base/base.sql", "C:/base.sql") && refused("\"format\": 1", "\"format\": 2") && refused("\"level\": \"A\"", "\"level\": \"D\"") &&
          refused("\"name\": \"base\"", "\"name\": \"ring\"") && refused("\"name\": \"base\"", "\"name\": \"Base!\"") && refused("{", "[") && refused("\"version\": \"1.2\"", "\"version\": 1.2"));
    CHECK(!Hub::open("no_such_folder", {}, other).ok() && !Hub::make_index("no_such_folder", file).ok());
    write("ring/about.json", "{}");
    const auto status = Hub::make_index(folder.string(), file);
    CHECK(!status.ok() && status.message.starts_with("ring: "));
    std::filesystem::remove_all(folder);
    std::cout << "extension_hub OK\n";
}

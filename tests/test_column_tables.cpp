// Tables that are stored by columns, also with partitions, and the settings of a program
#include "ugarit/framework/column_store.hpp"
#include "ugarit/framework/config_file.hpp"
#include "ugarit/framework/models.hpp"
#include "ugarit/framework/options.hpp"
#include "ugarit/framework/password_rules.hpp"
#include "ugarit/framework/secret_file.hpp"
#include "ugarit/framework/statistics.hpp"
#include "ugarit/framework/storage_engine.hpp"
#include "ugarit/framework/training.hpp"

#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>

using namespace ugarit::framework;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::cerr << "line " << __LINE__ << ": " << #condition << "\n"; \
            std::_Exit(EXIT_FAILURE);                                       \
        }                                                                   \
    } while (false)

namespace {

const std::string root = "c11_column_tables_dir";

void test_tables(std::uint32_t format, bool divided) {
    StorageConfig config;
    config.data_dir = root + "/" + std::to_string(format) + (divided ? "p" : "");
    config.storage_format = format;
    config.keystore_protection = KeyStoreProtection::FILE_0600;
    CHECK(StorageEngine::init_fresh(config).ok());
    StorageEngine engine;
    CHECK(engine.open(config).ok());
    auto &store = *engine.store();
    Catalog catalog(store);
    ColumnStore columns(store);
    TableSchema table;
    const auto change = [&](const auto &work) {
        MvccTransaction tx;
        CHECK(engine.begin_transaction(tx).ok());
        const Status status = work(tx);
        if (!status.ok()) std::cerr << status.message << "\n";
        CHECK(status.ok() && engine.commit_transaction(tx).ok());
    };
    change([&](auto &tx) { return catalog.create_table(tx, "t", {{"id", ColumnType::INT64, false, true}, {"name", ColumnType::TEXT}}, &table); });
    if (divided) {
        partitions::PartitionMeta meta;
        meta.kind = partitions::Kind::Range;
        meta.column = "id";
        meta.split = true;
        meta.ranges = {{"low", {}, {std::int64_t{500}}, 1U}, {"high", {std::int64_t{500}}, {std::int64_t{5000}}, 2U}};
        meta.next_id = 3U;
        partitions::PartitionMeta again;
        CHECK(partitions::decode(partitions::encode(meta), again).ok() && again.ranges.size() == 2U && again.ranges[1].from_val.value == Value{std::int64_t{500}} && again.next_id == 3U);
        change([&](auto &tx) { return store.put(tx, partitions::key_of("t"), partitions::encode(meta)); });
    }
    const auto fill = [](std::size_t number, Row &row) {
        row[0] = static_cast<std::int64_t>(number);
        row[1] = "name " + std::to_string(number % 3U);
    };
    change([&](auto &tx) { return columns.insert(tx, table, 1000U, fill); });
    const auto read = [&](std::int64_t from) {
        MvccTransaction tx;
        CHECK(engine.begin_transaction(tx).ok());
        const std::vector<Filter> filters{{0U, BinaryOp::Ge, from}};
        ColumnScan scan;
        scan.filters = &filters;
        std::vector<Row> rows;
        CHECK(columns.scan(tx, table, scan, [&](const std::string &, std::vector<Value> &&cells, bool &) {
            rows.push_back(std::move(cells));
            return Status::Ok();
        }).ok());
        engine.abort_transaction(tx);
        std::ranges::sort(rows);
        return rows;
    };
    CHECK(read(0).size() == 1000U && read(990).size() == 10U);
    change([&](auto &tx) { return columns.merge_table(tx, table); });
    auto rows = read(0);
    CHECK(rows.size() == 1000U && rows[7] == (Row{std::int64_t{7}, std::string("name 1")}) && read(990).size() == 10U);

    MvccTransaction tx;
    CHECK(engine.begin_transaction(tx).ok());
    CHECK(columns.insert(tx, table, 1U, fill).code == UGARIT_ERR_ALREADY_EXISTS);
    engine.abort_transaction(tx);
    if (divided) {
        CHECK(engine.begin_transaction(tx).ok());
        CHECK(columns.insert(tx, table, 1U, [](std::size_t, Row &row) { row[0] = std::int64_t{9000}; }).code == UGARIT_ERR_INVALID_ARG);
        engine.abort_transaction(tx);
    }

    change([&](auto &one) {
        bool known = false;
        std::optional<std::string> id;
        auto status = columns.find_row(one, table, 0U, std::int64_t{7}, known, id);
        CHECK(status.ok() && known && id);
        std::size_t affected = 0;
        status = columns.update_rows_by_id(one, table, {{*id, {std::int64_t{7}, std::string("new")}}}, affected);
        CHECK(status.ok() && affected == 1U);
        status = columns.find_row(one, table, 0U, std::int64_t{8}, known, id);
        CHECK(status.ok() && id);
        status = columns.delete_row_ids(one, table, {*id}, affected);
        CHECK(status.ok() && affected == 1U);
        return status;
    });
    for (int i = 0; i < 2; ++i) { // As changes, and then in blocks
        rows = read(0);
        CHECK(rows.size() == 999U && rows[7] == (Row{std::int64_t{7}, std::string("new")}) && rows[8][0] == Value{std::int64_t{9}});
        change([&](auto &one) { return columns.merge_table(one, table); });
    }
    CHECK(engine.close().ok() && engine.open(config).ok());
    ColumnStore again(*engine.store());
    CHECK(engine.begin_transaction(tx).ok());
    std::map<std::string, std::vector<Value>> all;
    CHECK(again.export_rows(tx, table, all).ok() && all.size() == 999U);
    engine.abort_transaction(tx);
    CHECK(engine.close().ok());
}

void test_statistics() {
    statistics::TableStats stats, again;
    stats.row_count = 5U;
    stats.columns.emplace_back();
    stats.columns[0].name = "a";
    stats.columns[0].common = {{Value{2.5}, 0.4}};
    stats.columns[0].bounds = {Value{std::int64_t{1}}, Value{std::string("x")}, Value{true}, Value{}};
    auto bytes = statistics::encode(stats);
    CHECK(statistics::decode(bytes, again).ok() && again.row_count == 5U && again.columns[0].common == stats.columns[0].common && again.columns[0].bounds == stats.columns[0].bounds);
    for (std::size_t size = 0; size < bytes.size(); ++size) CHECK(!statistics::decode({bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(size)}, again).ok());
}

void test_predict() {
    QueryResult rows;
    rows.columns = {{"x", ColumnType::DOUBLE}, {"y", ColumnType::DOUBLE}};
    for (int i = 0; i < 50; ++i) rows.rows.push_back({static_cast<double>(i), 2.0 * i + 1.0});
    std::vector<std::uint8_t> file;
    CHECK(training::train({"linear_regression", {{"l2", 0.0}}, "y"}, rows, file).ok());
    models::Entry entry, again;
    CHECK(models::describe(file, entry).ok() && models::decode(models::encode(entry), again).ok() && again.hash == entry.hash && models::to_text(again.inputs) == models::to_text(entry.inputs));
    std::shared_ptr<const onnx::Model> model;
    CHECK(onnx::Model::load(file, models::limits_now(), model).ok());
    std::size_t output = 9;
    CHECK(!models::output_of(entry, std::string("none"), output).ok() && models::output_of(entry, {}, output).ok() && output == 0U);
    CHECK(models::type_of(entry, output, false) == ColumnType::DOUBLE);
    Value out;
    CHECK(models::predict(entry, *model, output, nullptr, {std::int64_t{100}}, out).ok() && std::fabs(std::get<double>(out) - 201.0) < 1e-3);
    CHECK(!models::predict(entry, *model, output, nullptr, {std::string("x")}, out).ok() && !models::predict(entry, *model, 5U, nullptr, {1.0}, out).ok());
}

void test_settings() {
    const auto path = root + "/program.conf";
    const auto write = [&](const std::string &text) { std::ofstream(path, std::ios::binary) << text; };
    std::vector<Setting> found;
    write("\xEF\xBB\xBF# comment\r\n\r\nport = 8443\r\n name=\" a = b \"");
    CHECK(read_config_file(path, found).ok() && found.size() == 2U && found[0].key == "port" && found[0].value == "8443" && found[0].line == 3U && found[1].value == " a = b ");
    write("port 8443\n");
    CHECK(!read_config_file(path, found).ok() && !read_config_file(root + "/none", found).ok());
    write(std::string(70000U, '#'));
    CHECK(!read_config_file(path, found).ok());
    std::uint32_t number = 0;
    CHECK(parse_u32("4294967295", number) && number == UINT32_MAX && !parse_u32("4294967296", number) && !parse_u32("", number) && !parse_u32("-1", number));
    CHECK(installed_memory() > 0U && is_on("yes") && !is_on("off") && option_text({{"a", "b"}}, "a") == "b" && find_option({}, "a") == nullptr);
    CHECK(!password_length_allowed("seven77") && password_length_allowed("eight888"));
    CHECK(password_length_allowed(std::string(1024U, 'x')) && !password_length_allowed(std::string(1025U, 'x')));
#ifndef _WIN32
    SecretString secret;
    write("password\r\nmore");
    std::filesystem::permissions(path, std::filesystem::perms::owner_read);
    CHECK(read_password_file(path, secret) && secret.value == "password");
    std::filesystem::permissions(path, std::filesystem::perms::owner_read | std::filesystem::perms::group_read);
    CHECK(!read_password_file(path, secret));
#endif
}

} // namespace

int main() {
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);
    for (const std::uint32_t format : {1U, 2U}) test_tables(format, false);
    test_tables(2U, true);
    test_statistics();
    test_predict();
    test_settings();
    std::filesystem::remove_all(root);
    std::cout << "ok\n";
    return 0;
}

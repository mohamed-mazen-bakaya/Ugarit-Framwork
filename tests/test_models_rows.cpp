// Models that are trained and run, sorted rows on disk, indexes in a store, and alerts
#include "ugarit/framework/alerts.hpp"
#include "ugarit/framework/indexes.hpp"
#include "ugarit/framework/keys.hpp"
#include "ugarit/framework/onnx.hpp"
#include "ugarit/framework/row_set.hpp"
#include "ugarit/framework/spill_file.hpp"
#include "ugarit/framework/training.hpp"

#include <atomic>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <thread>

using namespace ugarit::framework;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::cerr << "line " << __LINE__ << ": " << #condition << "\n"; \
            std::_Exit(EXIT_FAILURE);                                       \
        }                                                                   \
    } while (false)

namespace {

void test_models() {
    QueryResult rows;
    rows.columns = {{"x", ColumnType::DOUBLE}, {"y", ColumnType::DOUBLE}};
    for (int i = 0; i < 50; ++i) rows.rows.push_back({static_cast<double>(i), 2.0 * i + 1.0});
    std::vector<std::uint8_t> file;
    CHECK(!training::train({"no_such_kind", {}, "y"}, rows, file).ok());
    CHECK(training::train({"linear_regression", {{"l2", 0.0}}, "y"}, rows, file).ok());
    std::shared_ptr<const onnx::Model> model;
    CHECK(onnx::Model::load(file, {}, model).ok() && model->trained_here() && model->inputs().size() == 1U);
    const auto &input = model->inputs()[0];
    onnx::Tensor given, result;
    given.type = input.type;
    given.dims = {1, 1};
    if (input.type == onnx::Type::Double) given.data = std::vector<double>{100.0};
    else given.data = std::vector<float>{100.0F};
    CHECK(model->run({given}, 0U, {}, result).ok() && result.size() == 1U);
    const auto value = std::visit([](const auto &values) {
        if constexpr (std::is_arithmetic_v<typename std::decay_t<decltype(values)>::value_type>) return static_cast<double>(values[0]);
        else return 0.0;
    }, result.data);
    CHECK(std::fabs(value - 201.0) < 1e-3);
    file.resize(file.size() / 2U);
    CHECK(!onnx::Model::load(file, {}, model).ok());
}

void test_rows() {
    const std::string folder = "c11_models_rows_dir";
    HostFileSystem files;
    CHECK(files.create_directories(folder).ok());
    {
    SpillSpace space(files, folder, 10'000'000U);
    StatementLimits limits;
    limits.spill = &space;
    const StatementLimitsScope scope(limits);
    RowSet set(RowSet::Place::Disk);
    for (std::int64_t i = 0; i < 1000; ++i) CHECK(set.add({i, std::string(40, 'a')}).ok());
    CHECK(set.on_disk() && set.size() == 1000U);
    std::int64_t next = 0;
    CHECK(set.read([&](Row &&row, bool &) {
        CHECK(row[0] == Value{next++} && row.size() == 2U);
        return Status::Ok();
    }).ok() && next == 1000);
    RowSorter sorter([](const Row &a, const Row &b) { return a[0] < b[0] ? 1 : b[0] < a[0] ? -1 : 0; }, 3U);
    CHECK(set.drain([&](Row &&row, bool &) { return sorter.add(std::move(row)); }).ok());
    std::vector<Value> first;
    CHECK(sorter.finish([&](Row &&row, bool &) {
        first.push_back(row[0]);
        return Status::Ok();
    }).ok());
    CHECK((first == std::vector<Value>{std::int64_t{999}, std::int64_t{998}, std::int64_t{997}}));
    }
    std::filesystem::remove_all(folder);
}

void test_indexes() {
    TableSchema table;
    table.table_id = 7;
    table.columns = {{"id", ColumnType::INT64}, {"kind", ColumnType::TEXT}, {"note", ColumnType::TEXT}};
    const auto bitmap = indexes::target_of(table, {"b", {"kind"}, false, indexes::IndexKind::Bitmap});
    const auto words = indexes::target_of(table, {"w", {"note"}, false, indexes::IndexKind::FullText, "english"});
    const auto hash = indexes::target_of(table, {"h", {"id"}, true, indexes::IndexKind::Hash});
    CHECK(bitmap && words && hash && !indexes::target_of(table, {"x", {"none"}}));
    std::vector<std::pair<std::string, std::string>> put;
    const auto keep = [&](std::string &&key, std::vector<std::uint8_t> &&value) {
        put.emplace_back(std::move(key), std::string(value.begin(), value.end()));
        return Status::Ok();
    };
    CHECK(indexes::entries(*words, "r1", {std::int64_t{1}, std::string("a"), std::string("storms and storm")}, keep).ok());
    CHECK(!put.empty() && std::ranges::all_of(put, [&](const auto &one) { return one.first.starts_with(words->root + "w"); }));
    put.clear();
    CHECK(indexes::entries(*hash, "r1", {Value{}, std::string("a"), std::string("b")}, keep).ok() && put.empty());
    CHECK(indexes::entries(*hash, "r1", {std::int64_t{1}, std::string("a"), std::string("b")}, keep).ok() && put.size() == 1U && put[0].second == "r1");
    indexes::BitmapRows a, b;
    a.numbered[0][0] = 6U, b.numbered[0][0] = 3U;
    a.others = {"x", "y"}, b.others = {"y"};
    a.keep(b);
    CHECK(a.numbered[0][0] == 2U && a.others == std::set<std::string>{"y"});
}

void test_alerts() {
    std::mutex mutex;
    std::vector<AlertMessage> got;
    std::atomic<double> free{5.0};
    const auto count = [&] {
        const std::lock_guard lock(mutex);
        return got.size();
    };
    AlertConfig config;
    config.program = "a program";
    config.rules = {"free < 3"};
    config.channels = {{"test", [&](const AlertMessage &message) {
                            const std::lock_guard lock(mutex);
                            got.push_back(message);
                            return Status::Ok();
                        }}};
    config.interval = config.calm = std::chrono::milliseconds(5);
    const auto read = [&] { return Reading{{{"calls", 1.0}}, {{"free", free.load()}}, {{"disk", true, "OK", "busy=4"}}}; };
    AlertManager wrong, alerts;
    auto unknown = config;
    unknown.rules = {"nothing < 3"};
    CHECK(!wrong.start(read, unknown).ok());
    CHECK(alerts.start(read, config).ok());
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    CHECK(count() == 0U);
    const auto wait = [&](std::size_t wanted) {
        for (int i = 0; i < 2000 && count() < wanted; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
        CHECK(count() == wanted);
    };
    free = 1.0;
    wait(1U);
    free = 5.0;
    wait(2U);
    alerts.stop();
    CHECK(!got[0].over && got[0].name == "free < 3" && got[0].program == "a program" && got[1].over);
    AlertChannel channel;
    CHECK(!web_channel("http://example.com/", "", channel).ok() && web_channel("https://example.com/x", "", channel).ok());
}

} // namespace

int main() {
    test_models();
    test_rows();
    test_indexes();
    test_alerts();
    std::cout << "ok\n";
    return 0;
}

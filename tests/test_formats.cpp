// Values and their forms: decimals, times, JSON, XML, CSV, geometry, words of texts, and columns in packed form
#include "ugarit/framework/aggregates.hpp"
#include "ugarit/framework/batches.hpp"
#include "ugarit/framework/column_blocks.hpp"
#include "ugarit/framework/csv.hpp"
#include "ugarit/framework/decimal.hpp"
#include "ugarit/framework/geometry.hpp"
#include "ugarit/framework/json.hpp"
#include "ugarit/framework/keys.hpp"
#include "ugarit/framework/logical_types.hpp"
#include "ugarit/framework/statistics.hpp"
#include "ugarit/framework/text_functions.hpp"
#include "ugarit/framework/text_search.hpp"
#include "ugarit/framework/times.hpp"
#include "ugarit/framework/xml.hpp"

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

std::string text_of(const Value &value) { return std::get<std::string>(value); }

void test_types() {
    decimal::i128 number = 0;
    CHECK(decimal::parse_decimal(std::string("-12.30"), 18U, 2U, number).ok() && number == -1230);
    CHECK(decimal::format_decimal(number, 2U) == "-12.30" && decimal::format_decimal(5, 3U) == "0.005");
    CHECK(!decimal::parse_decimal(std::string("1.234"), 18U, 2U, number).ok() && !decimal::parse_decimal(std::string("1000"), 4U, 2U, number).ok());

    Value out;
    CHECK(normalize(LogicalType::Decimal, 10U, 2U, std::int64_t{7}, out).ok() && text_of(out) == "7.00");
    CHECK(normalize(LogicalType::Date, 0U, 0U, std::string("2024-02-29"), out).ok() && !normalize(LogicalType::Date, 0U, 0U, std::string("2023-02-29"), out).ok());
    CHECK(normalize(LogicalType::Timestamp, 0U, 0U, std::string("2024-02-29T10:00:00"), out).ok() && text_of(out) == "2024-02-29 10:00:00");
    CHECK(normalize(LogicalType::Json, 0U, 0U, std::string("{ \"a\" : 1, \"a\" : 2 }"), out).ok() && text_of(out) == "{\"a\":2}");
    CHECK(!normalize(LogicalType::Xml, 0U, 0U, std::string("<a><b></a>"), out).ok());
    CHECK(normalize(LogicalType::Decimal, 10U, 2U, Value{}, out).ok() && out == Value{});

    // Keys sort like their values.
    const std::vector<Value> ordered{std::int64_t{-5}, std::int64_t{0}, std::int64_t{300}};
    for (std::size_t i = 1; i < ordered.size(); ++i) CHECK(keys::key_suffix(ordered[i - 1U]) < keys::key_suffix(ordered[i]));
    CHECK(keys::encode_composite_tuple({std::string("a"), std::string("bc")}) != keys::encode_composite_tuple({std::string("ab"), std::string("c")}));
}

void test_times() {
    times::Interval interval;
    CHECK(times::parse_interval("1 month 2 days", interval).ok() && interval.months == 1 && interval.micros == 172'800'000'000);
    const auto january = times::parse_moment("2024-01-31");
    CHECK(january && january->only_date);
    const auto later = times::add(january->micros, {1, 0});
    CHECK(later && times::to_text({*later, true}) == "2024-02-29");
    CHECK(!times::parse_moment("2024-13-01") && !times::parse_interval("some days", interval).ok());

    // Sums of three rows each
    using Bound = times::FrameBound::Kind;
    times::Frames frames;
    const std::vector<std::vector<Value>> keys{{std::int64_t{1}}, {std::int64_t{2}}, {std::int64_t{3}}, {std::int64_t{4}}};
    CHECK(times::frames_of({times::WindowFrame{true, {Bound::Preceding, std::int64_t{1}}, {Bound::Following, std::int64_t{1}}}, 1U, false}, keys, {}, frames).ok());
    std::vector<Value> sums;
    const auto compare = [](const Value &a, const Value &b) { return a < b ? -1 : b < a ? 1 : 0; };
    CHECK(times::aggregate(aggregates::AggregateFunc::Sum, false, {std::int64_t{1}, std::int64_t{2}, std::int64_t{3}, std::int64_t{4}}, {}, frames, compare, sums).ok());
    CHECK((sums == std::vector<Value>{std::int64_t{3}, std::int64_t{6}, std::int64_t{9}, std::int64_t{7}}));
}

void test_documents() {
    json::Node node;
    CHECK(json::parse("{\"a\":[1,{\"b\":\"x\"}]}", node) && !json::parse("{\"a\":", node));
    CHECK(json::parse("{\"a\":[1,{\"b\":\"x\"}]}", node));
    json::Path path;
    CHECK(json::parse_path("$.a[1].b", path).ok());
    const auto found = json::find(node, path);
    CHECK(found.size() == 1U && text_of(json::to_value(found[0])) == "x");
    CHECK(json::quote("a\"\n") == "\"a\\\"\\u000a\"");

    xml::Document document;
    CHECK(document.parse("<a><b n=\"1\">x</b><b n=\"2\">y</b></a>", true).ok());
    xml::Path second;
    CHECK(second.parse("/a/b[@n = 2]").ok());
    xml::Result result;
    CHECK(second.run(document, 0U, result).ok() && xml::to_text(document, result) == "y");
    CHECK(!xml::check("<!DOCTYPE a [<!ENTITY b \"c\">]><a>&b;</a>", true).ok());

    const auto file = std::filesystem::temp_directory_path() / "ugarit_test_formats.csv";
    { std::ofstream(file, std::ios::binary) << "\xEF\xBB\xBF" "1,\"a \"\"b\"\"\r\nc\"\r\n\r\n2,\n"; }
    {
        std::ifstream in(file, std::ios::binary);
        csv::Reader reader(in);
        std::vector<csv::Field> record;
        CHECK(reader.next(record) == csv::Reader::Result::Record && record.size() == 2U && record[0].text == "1" && record[1].text == "a \"b\"\r\nc");
        CHECK(reader.next(record) == csv::Reader::Result::Record && record[1].text.empty() && !record[1].quoted && reader.line_number() == 4U);
        CHECK(reader.next(record) == csv::Reader::Result::End);
    }
    std::filesystem::remove(file);
}

void test_texts_and_shapes() {
    CHECK(text::length("\xC3\xA4" "b") == 2 && text::reverse("\xC3\xA4" "b") == "b\xC3\xA4" && text::like("storm", "s%m") && !text::like("storm", "s_m"));
    using namespace text_search;
    const auto language = Language::English;
    const auto fits = [&](std::string_view query, std::string_view words) {
        const auto wanted = parse(query, language);
        return matches(wanted, find(wanted, words, language));
    };
    CHECK(fits("storm sea", "Storms on the seas") && !fits("storm -sea", "Storms on the seas") && fits("\"the seas\"", "on the seas") && fits("sto*", "storms"));

    Value out;
    CHECK(geometry::call("st_area", {std::string("POLYGON((0 0,2 0,2 2,0 2,0 0))")}, out).ok() && out == Value{4.0});
    CHECK(geometry::call("st_intersects", {std::string("POINT(1 1)"), std::string("LINESTRING(0 0,2 2)")}, out).ok() && out == Value{true});
    std::string shape;
    CHECK(!geometry::normalize("POINT(1)", shape).ok());
}

void test_columns() {
    using column_blocks::Chunk;
    // Every form gives the values back, and filters agree with a test of each value.
    std::vector<std::vector<Value>> columns(4);
    for (std::int64_t i = 0; i < 1000; ++i) {
        columns[0].push_back(i % 7 == 0 ? Value{} : Value{i * 3});
        columns[1].push_back(i / 100);
        columns[2].push_back("text " + std::to_string(i % 5));
        columns[3].push_back(std::string("each ") + std::to_string(i * i));
    }
    for (const auto &values : columns) {
        const auto type = values[1].index() == 4U ? ColumnType::TEXT : ColumnType::INT64;
        column_blocks::ChunkInfo info;
        auto bytes = column_blocks::encode(values, type, info);
        auto cut = bytes;
        cut.resize(cut.size() / 2U);
        Chunk damaged;
        CHECK(!damaged.open(std::move(cut), type, values.size()));
        Chunk chunk;
        CHECK(chunk.open(std::move(bytes), type, values.size()));
        for (std::size_t i = 0; i < values.size(); ++i) CHECK(chunk.at(i) == values[i]);
        for (const auto op : {BinaryOp::Eq, BinaryOp::Ne, BinaryOp::Lt, BinaryOp::Ge}) {
            const Filter filter{0U, op, values[500]};
            std::vector<std::uint8_t> keep(values.size(), 1U);
            chunk.filter(filter, keep);
            for (std::size_t i = 0; i < values.size(); ++i) CHECK((keep[i] != 0U) == filter(values[i]));
            CHECK(info.may_pass(filter) || std::ranges::count(keep, 1U) == 0);
        }
    }
    const std::vector<std::int64_t> a{1, 2, INT64_MAX}, b{1, 3, 1};
    const std::vector<std::uint8_t> all{1U, 1U, 1U}, two{1U, 1U, 0U};
    std::vector<std::int64_t> sum(3);
    CHECK(!batches::calculate_all(BinaryOp::Add, a.data(), b.data(), all.data(), 3U, sum.data()));
    CHECK(batches::calculate_all(BinaryOp::Add, a.data(), b.data(), two.data(), 3U, sum.data()) && sum[1] == 5);
    CHECK(batches::hash_of(std::int64_t{5}) == batches::hash_of(5.0) && batches::same_value(std::int64_t{5}, 5.0));

    statistics::Collector collector(ColumnKind{});
    for (const auto &value : columns[2]) collector.add(value);
    const auto known = collector.finish("c");
    CHECK(known.ndv == 5U && std::fabs(statistics::compare(known, 1000.0, BinaryOp::Eq, std::string("text 1")) - 0.2) < 1e-9);
}

} // namespace

int main() {
    test_types();
    test_times();
    test_documents();
    test_texts_and_shapes();
    test_columns();
    std::cout << "ok\n";
    return 0;
}

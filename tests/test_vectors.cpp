// Vectors as texts, their distances, and the index that finds the nearest ones
#include "ugarit/framework/indexes.hpp"
#include "ugarit/framework/logical_types.hpp"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <iostream>
#include <random>

using namespace ugarit::framework;
using vectors::Distance;
using vectors::Vector;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::cerr << "line " << __LINE__ << ": " << #condition << "\n"; \
            std::_Exit(EXIT_FAILURE);                                       \
        }                                                                   \
    } while (false)

namespace {

Value call(std::string_view name, const std::vector<Value> &args) {
    Value out;
    CHECK(vectors::call(name, args, out).ok());
    return out;
}
bool near(const Value &value, double wanted) { return std::holds_alternative<double>(value) && std::abs(std::get<double>(value) - wanted) < 1e-6; }

void texts() {
    Vector vector;
    CHECK(vectors::parse(" [ 1 , -2.5,3e2 ,-0]\n", vector).ok() && (vector == Vector{1.0F, -2.5F, 300.0F, 0.0F}) && vectors::to_text(vector) == "[1,-2.5,300,0]");
    for (const std::string wrong : {"", "[]", "[1", "1,2", "[1,]", "[,1]", "[1 2]", "[1]x", "[a]", "[nan]", "[inf]", "[1e99]", "{1}"}) CHECK(!vectors::parse(wrong, vector).ok());
    std::string many = "[0";
    for (std::size_t i = 1; i < vectors::max_dimensions; ++i) many += ",0";
    CHECK(vectors::parse(many + "]", vector).ok() && !vectors::parse(many + ",0]", vector).ok());
    Value out;
    CHECK(normalize(LogicalType::Vector, 0, 3, std::string("[1.0, 2, 3]"), out).ok() && out == Value{std::string("[1,2,3]")});
    CHECK(!normalize(LogicalType::Vector, 0, 2, std::string("[1,2,3]"), out).ok() && normalize(LogicalType::Vector, 0, 0, std::string("[1,2,3]"), out).ok() && !normalize(LogicalType::Vector, 0, 1, std::int64_t{1}, out).ok());
    CHECK(vector_size(6, 0) == 1536U);

    const Value a = std::string("[3,4]"), b = std::string("[4,3]"), zero = std::string("[0,0]");
    CHECK(near(call("l2_distance", {a, b}), std::sqrt(2.0)) && near(call("cosine_distance", {a, b}), 0.04) && near(call("inner_product", {a, b}), 24.0) && near(call("vector_norm", {a}), 5.0));
    CHECK(call("vector_dims", {a}) == Value{std::int64_t{2}} && call("cosine_distance", {a, zero}) == Value{} && call("l2_distance", {a, Value{}}) == Value{} && near(call("cosine_distance", {a, a}), 0.0));
    CHECK(call("to_vector", {std::string("[ 1]"), std::int64_t{1}}) == Value{std::string("[1]")} && call("to_vector", {Value{}}) == Value{} && !vectors::call("to_vector", {a, std::int64_t{3}}, out).ok());
    CHECK(!vectors::call("l2_distance", {a, std::string("[1]")}, out).ok() && !vectors::call("l2_distance", {a}, out).ok() && !vectors::call("vector_dims", {std::int64_t{1}}, out).ok());
}

// Rows with a vector in groups around some places, or anywhere
struct Rows {
    std::vector<std::pair<std::string, std::vector<Value>>> all;
    std::mt19937 random{7};
    std::vector<Vector> places;
    std::size_t dimensions;

    Rows(std::size_t count, std::size_t size, std::size_t groups) : dimensions(size) {
        for (std::size_t i = 0; i < groups; ++i) places.push_back(anywhere());
        for (std::size_t i = 0; i < count; ++i) all.push_back({"r" + std::to_string(100000 + i), {Value{vectors::to_text(some())}}});
    }
    Vector anywhere() {
        Vector out(dimensions);
        for (float &one : out) one = static_cast<float>(random() % 20001U) / 10000.0F - 1.0F;
        return out;
    }
    Vector some() {
        auto out = anywhere();
        if (places.empty()) return out;
        const auto &place = places[random() % places.size()];
        for (std::size_t i = 0; i < dimensions; ++i) out[i] = place[i] + 0.3F * out[i];
        return out;
    }
    Status visit(const indexes::VisitRow &each) const {
        for (const auto &[row, cells] : all) {
            const auto status = each(row, cells);
            if (!status.ok()) return status;
        }
        return Status::Ok();
    }
};

void index(Distance distance, std::size_t dimensions, std::size_t groups) {
    Rows rows(4000U, dimensions, groups);
    rows.all[5].second[0] = Value{}; // NULL
    MvccStore store;
    MvccTransaction tx;
    std::vector<indexes::Target> targets(1);
    targets[0].kind = indexes::IndexKind::Vector;
    targets[0].columns = {0U};
    targets[0].root = "i/";
    targets[0].distance = distance;
    const auto visit_all = [&](const indexes::VisitRow &each) { return rows.visit(each); };
    CHECK(store.begin(&tx).ok() && indexes::train(targets, visit_all).ok());
    indexes::Builder builder(store, targets, std::nullopt, nullptr);
    CHECK(rows.visit([&](const std::string &row, const std::vector<Value> &cells) { return builder.add(tx, row, cells); }).ok() && builder.finish(tx).ok());
    indexes::Checked checked;
    auto later = targets[0];
    later.lists.reset();
    CHECK(!indexes::entries(later, "x", {Value{std::string("[1]")}}, [](std::string &&, indexes::Bytes &&) { return Status::Ok(); }).ok());
    CHECK(indexes::check(store, tx, later, "", visit_all, checked).ok() && checked.good() && checked.entries == 3999U);
    CHECK(indexes::load_lists(store, tx, later).ok() && later.lists->count() > 60U);

    const std::string function = std::string(vectors::name_of(distance)) + "_distance";
    for (const std::size_t limit : {std::size_t{10}, std::size_t{100}}) {
        std::size_t right = 0;
        for (int query = 0; query < 40; ++query) {
            const auto wanted = rows.some();
            std::vector<std::pair<double, std::string>> best;
            for (const auto &[row, cells] : rows.all) {
                const auto far = call(function, {cells[0], vectors::to_text(wanted)});
                if (const auto *number = std::get_if<double>(&far)) best.emplace_back(*number, row);
            }
            std::ranges::sort(best);
            best.resize(limit);
            std::size_t found = 0;
            CHECK(indexes::find_vectors(store, tx, "i/", wanted, limit, [&](std::string &&row, bool &done) {
                right += std::ranges::any_of(best, [&](const auto &one) { return one.second == row; }) ? 1U : 0U;
                done = ++found == limit;
                return Status::Ok();
            }).ok() && found == limit);
        }
        std::cout << vectors::name_of(distance) << " " << dimensions << " numbers, " << groups << " groups: " << right * 100U / (40U * limit) << "% of the nearest " << limit << " with " << later.lists->enough(limit) << " of "
                  << later.lists->count() << " lists\n";
        CHECK(right * 100U >= 95U * 40U * limit);
    }
    // Without an end each row comes once.
    std::vector<std::string> seen;
    CHECK(indexes::find_vectors(store, tx, "i/", rows.some(), 1U, [&](std::string &&row, bool &) {
        seen.push_back(std::move(row));
        return Status::Ok();
    }).ok());
    std::ranges::sort(seen);
    CHECK(seen.size() == 3999U && std::ranges::adjacent_find(seen) == seen.end());
    Vector other(dimensions + 1U, 1.0F);
    CHECK(!indexes::find_vectors(store, tx, "i/", other, 1U, [](std::string &&, bool &) { return Status::Ok(); }).ok());

    // A row that changes, and one that is gone
    const auto put = [&](std::string &&key, indexes::Bytes &&value) { return store.put(tx, key, value); };
    const auto del = [&](std::string &&key, indexes::Bytes &&) { return store.del(tx, key); };
    auto &[row, cells] = rows.all[77];
    CHECK(indexes::entries(later, row, cells, del).ok());
    CHECK(indexes::check(store, tx, later, "", visit_all, checked).ok() && checked.missing == 1U && checked.extra == 0U);
    const Vector ones(dimensions, 5.0F);
    cells[0] = vectors::to_text(ones);
    CHECK(indexes::entries(later, row, cells, put).ok() && indexes::check(store, tx, later, "", visit_all, checked).ok() && checked.good());
    std::string first;
    CHECK(indexes::find_vectors(store, tx, "i/", ones, 1U, [&](std::string &&found, bool &done) {
        first = std::move(found);
        done = true;
        return Status::Ok();
    }).ok() && first == row);
    store.abort(tx);
}

void small() {
    MvccStore store;
    MvccTransaction tx;
    std::vector<indexes::Target> targets(1);
    targets[0].kind = indexes::IndexKind::Vector;
    targets[0].columns = {0U};
    targets[0].root = "i/";
    targets[0].dimensions = 2U;
    CHECK(store.begin(&tx).ok() && indexes::train(targets, [](const indexes::VisitRow &) { return Status::Ok(); }).ok());
    indexes::Builder builder(store, targets, std::nullopt, nullptr);
    CHECK(builder.finish(tx).ok());
    std::vector<std::string> seen;
    const auto find = [&] {
        seen.clear();
        CHECK(indexes::find_vectors(store, tx, "i/", {1.0F, 0.0F}, 1U, [&](std::string &&row, bool &) {
            seen.push_back(std::move(row));
            return Status::Ok();
        }).ok());
    };
    find();
    CHECK(seen.empty());
    const auto add = [&](const std::string &row, const std::string &vector) {
        CHECK(indexes::entries(targets[0], row, {Value{vector}}, [&](std::string &&key, indexes::Bytes &&value) { return store.put(tx, key, value); }).ok());
    };
    add("a", "[0,9]");
    add("b", "[7,0.1]");
    add("c", "[0,0]"); // No direction
    add("d", "[1,1]");
    find();
    CHECK((seen == std::vector<std::string>{"b", "d", "a"}));
    store.abort(tx);
}

} // namespace

int main() {
    texts();
    small();
    index(Distance::Cosine, 16U, 40U);
    index(Distance::L2, 16U, 40U);
    index(Distance::Cosine, 48U, 0U);
    std::cout << "vectors PASSED\n";
}

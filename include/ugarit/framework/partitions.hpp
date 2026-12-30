#pragma once

// The partitions of a table. Each one can have its own part of the keys and its own
// blocks: a row ID starts with the number of its partition. The primary key is unique
// in the whole table, so an entry for each key says in which partition its row is.
//   __sys/gov/partitions/<table>  -> how the table is divided
//   __partkey/<table id>/<key>    -> the number of a partition

#include "ugarit/framework/bytes.hpp"
#include "ugarit/framework/catalog.hpp"
#include "ugarit/framework/decimal.hpp"
#include "ugarit/framework/filter.hpp"
#include "ugarit/framework/keys.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/status.hpp"
#include "ugarit/framework/value.hpp"
#include "ugarit/framework/value_bytes.hpp"

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework::partitions {

using Bytes = std::vector<std::uint8_t>;

enum class Kind : std::uint8_t { None = 0, Range = 1, Hash = 2 };

struct Bound {
    Value value;
};

struct RangePartition {
    std::string name;
    Bound from_val{}; // NULL: no limit
    Bound to_val{};
    std::uint32_t id = 0;
};

struct PartitionMeta {
    Kind kind = Kind::None;
    std::string column;
    std::uint32_t hash_buckets = 4;
    std::vector<RangePartition> ranges;
    bool split = false; // Each partition has its own storage; not in tables of version 1.0.0
    std::uint32_t next_id = 1;
    std::string retention{}; // An interval, after which partitions are removed
};

inline std::string key_of(std::string_view table_name) { return "__sys/gov/partitions/" + std::string(table_name); }

inline Bytes encode(const PartitionMeta &pm) {
    Bytes b{'U', 'G', 'P', 'T', !pm.split ? std::uint8_t{1} : pm.retention.empty() ? std::uint8_t{2} : std::uint8_t{3}};
    b.push_back(static_cast<std::uint8_t>(pm.kind));
    bytes::write_str(b, pm.column);
    bytes::write_u32(b, pm.hash_buckets);
    bytes::write_u32(b, static_cast<std::uint32_t>(pm.ranges.size()));
    for (const auto &r : pm.ranges) {
        bytes::write_str(b, r.name);
        bytes::write_value(b, r.from_val.value);
        bytes::write_value(b, r.to_val.value);
        if (pm.split) bytes::write_u32(b, r.id);
    }
    if (pm.split) bytes::write_u32(b, pm.next_id);
    if (b[4] == 3U) bytes::write_str(b, pm.retention);
    return b;
}

inline Status decode(const Bytes &b, PartitionMeta &pm) {
    if (b.size() < 14U || b[0] != 'U' || b[1] != 'G' || b[2] != 'P' || b[3] != 'T' || b[4] == 0U || b[4] > 3U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid partition metadata");
    }
    std::size_t pos = 5U;
    pm = {};
    pm.split = b[4] >= 2U;
    pm.kind = static_cast<Kind>(b[pos++]);
    std::uint32_t cnt = 0;
    if (!bytes::read_str(b, pos, pm.column) || !bytes::read_u32(b, pos, pm.hash_buckets) || !bytes::read_u32(b, pos, cnt) || cnt > b.size() ||
        pm.hash_buckets == 0U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGPT header");
    }
    pm.ranges.resize(cnt);
    for (std::uint32_t i = 0; i < cnt; ++i) {
        std::optional<Value> fv, tv;
        if (!bytes::read_str(b, pos, pm.ranges[i].name) || !bytes::read_value(b, pos, fv) || !fv ||
            !bytes::read_value(b, pos, tv) || !tv || (pm.split && !bytes::read_u32(b, pos, pm.ranges[i].id))) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt UGPT range");
        }
        pm.ranges[i].from_val.value = std::move(*fv);
        pm.ranges[i].to_val.value = std::move(*tv);
    }
    if ((pm.split && !bytes::read_u32(b, pos, pm.next_id)) || (b[4] == 3U && !bytes::read_str(b, pos, pm.retention)) || pos != b.size()) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid end of UGPT");
    }
    return Status::Ok();
}

struct Digits { // Of a DECIMAL. No precision: another type
    std::uint8_t precision = 0;
    std::uint8_t scale = 0;
};

inline constexpr std::size_t number_bytes = 4;

// Of a RANGE table with rows from before its first partition
inline constexpr std::uint32_t no_partition = 0;

inline std::string prefix_of(std::uint32_t number) {
    std::string out;
    for (int shift = 24; shift >= 0; shift -= 8) out.push_back(static_cast<char>(number >> static_cast<unsigned>(shift)));
    return out;
}

inline std::string keys_root(std::uint64_t table_id) { return "__partkey/" + std::to_string(table_id) + "/"; }

// As information_schema.partitions shows it
inline std::string name_of(const std::string &table, const PartitionMeta &meta, std::uint32_t number) {
    if (meta.kind == Kind::Hash) return table + "_h" + std::to_string(number);
    for (const auto &range : meta.ranges) {
        if (range.id == number) return range.name;
    }
    return "(default)";
}

// All that the table has, also the one for rows from before the first partition
inline std::vector<std::uint32_t> numbers_of(const PartitionMeta &meta) {
    std::vector<std::uint32_t> out;
    if (meta.kind == Kind::Hash) {
        for (std::uint32_t i = 0; i < meta.hash_buckets; ++i) out.push_back(i);
        return out;
    }
    out.push_back(no_partition);
    for (const auto &range : meta.ranges) out.push_back(range.id);
    return out;
}

inline Status invalid(std::string message) {
    return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, std::move(message));
}

struct Partitioning {
    std::optional<PartitionMeta> meta;
    std::string table;
    std::uint64_t table_id = 0;
    std::size_t column = 0;
    Digits digits{}; // When the column is a DECIMAL
    std::optional<std::size_t> primary; // The column of a primary key on one column

    // Whether each partition has its own storage
    [[nodiscard]] bool split() const { return meta && meta->split; }
    // Whether the primary key has entries under keys_root
    [[nodiscard]] bool keyed() const { return split() && primary; }

    [[nodiscard]] int compare(const Value &a, const Value &b) const {
        if (digits.precision != 0U) {
            decimal::i128 x = 0, y = 0;
            if (decimal::parse_decimal(a, digits.precision, digits.scale, x).ok() && decimal::parse_decimal(b, digits.precision, digits.scale, y).ok()) {
                return x < y ? -1 : x > y ? 1 : 0;
            }
        }
        return a < b ? -1 : b < a ? 1 : 0;
    }
    [[nodiscard]] static bool open(const Value &bound) { return std::holds_alternative<std::monostate>(bound); }
    [[nodiscard]] bool inside(const RangePartition &range, const Value &value) const {
        return (open(range.from_val.value) || compare(value, range.from_val.value) >= 0) &&
               (open(range.to_val.value) || compare(value, range.to_val.value) < 0);
    }
    [[nodiscard]] std::uint32_t bucket(const Value &value) const {
        if (open(value)) return 0U;
        std::uint64_t hash = 1469598103934665603ULL;
        for (const char c : keys::key_suffix(value)) {
            hash ^= static_cast<std::uint8_t>(c);
            hash *= 1099511628211ULL;
        }
        return static_cast<std::uint32_t>((hash ^ hash >> 32U) % meta->hash_buckets);
    }

    // What the row ID starts with. Refuses a row that belongs to no partition.
    Status place(const std::vector<Value> &row, std::string &prefix) const {
        prefix.clear();
        if (!meta) return Status::Ok();
        const auto &value = row[column];
        std::uint32_t number = no_partition;
        if (meta->kind == Kind::Hash) {
            number = bucket(value);
        } else if (!meta->ranges.empty()) {
            const auto found = std::find_if(meta->ranges.begin(), meta->ranges.end(),
                                            [&](const auto &range) { return !open(value) && inside(range, value); });
            if (found == meta->ranges.end()) return invalid("Partition key value does not match any RANGE partition on " + table);
            number = found->id;
        }
        if (split()) prefix = prefix_of(number);
        return Status::Ok();
    }

    // The same for a changed row. A row from before the first partition can keep its place.
    Status place(const std::vector<Value> &before, const std::vector<Value> &after, std::string_view id, std::string &prefix) const {
        if (!meta || before[column] != after[column]) return place(after, prefix);
        prefix = split() ? std::string(id.substr(0U, number_bytes)) : std::string{};
        return Status::Ok();
    }

    // The partitions that can have rows that pass, by their place in the list of partitions
    [[nodiscard]] std::vector<std::size_t> matching(const std::vector<Filter> &filters) const {
        std::vector<std::size_t> out;
        if (!meta) return out;
        const bool hash = meta->kind == Kind::Hash;
        const std::size_t count = hash ? meta->hash_buckets : meta->ranges.size();
        for (std::size_t i = 0; i < count; ++i) {
            const bool possible = std::all_of(filters.begin(), filters.end(), [&](const auto &filter) {
                if (filter.column != column) return true;
                if (hash) return filter.op != BinaryOp::Eq || bucket(filter.value) == i;
                const auto &from = meta->ranges[i].from_val.value, &to = meta->ranges[i].to_val.value;
                const auto fits = [&](const Value &bound) { return !open(bound) && bound.index() == filter.value.index(); };
                switch (filter.op) {
                case BinaryOp::Eq: return (!fits(from) || compare(filter.value, from) >= 0) && (!fits(to) || compare(filter.value, to) < 0);
                case BinaryOp::Lt: return !fits(from) || compare(from, filter.value) < 0;
                case BinaryOp::Le: return !fits(from) || compare(from, filter.value) <= 0;
                case BinaryOp::Gt:
                case BinaryOp::Ge: return !fits(to) || compare(to, filter.value) > 0;
                default: return true;
                }
            });
            if (possible) out.push_back(i);
        }
        return out;
    }
    [[nodiscard]] std::size_t count() const {
        return !meta ? 0U : meta->kind == Kind::Hash ? meta->hash_buckets : meta->ranges.size();
    }

    // What the IDs of all rows that can pass start with, in order; nothing when all partitions can have some
    [[nodiscard]] std::optional<std::vector<std::string>> prefixes(const std::vector<Filter> &filters) const {
        if (!split()) return std::nullopt;
        const auto chosen = matching(filters);
        if (chosen.size() == count()) return std::nullopt;
        std::vector<std::string> out;
        if (meta->kind == Kind::Range) out.push_back(prefix_of(no_partition));
        for (const auto i : chosen) out.push_back(prefix_of(meta->kind == Kind::Hash ? static_cast<std::uint32_t>(i) : meta->ranges[i].id));
        std::sort(out.begin(), out.end());
        return out;
    }

    // The entry of a primary key. id is a whole row ID.
    Status add_key(MvccStore &store, MvccTransaction &tx, std::string_view id) const {
        const auto key = keys_root(table_id) + std::string(id.substr(number_bytes));
        bool found = false;
        Bytes ignored;
        const auto status = store.get(tx, key, &found, &ignored);
        if (!status.ok()) return status;
        if (found) return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE, "Duplicate primary key in " + table);
        return store.put(tx, key, Bytes(id.begin(), id.begin() + number_bytes));
    }
    Status erase_key(MvccStore &store, MvccTransaction &tx, std::string_view id) const {
        return store.del(tx, keys_root(table_id) + std::string(id.substr(number_bytes)));
    }
    // The row ID that belongs to a primary key
    Status find_key(const MvccStore &store, const MvccTransaction &tx, const std::string &key, std::optional<std::string> &id) const {
        id.reset();
        bool found = false;
        Bytes number;
        const auto status = store.get(tx, keys_root(table_id) + key, &found, &number);
        if (!status.ok() || !found) return status;
        if (number.size() != number_bytes) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid partition of a key of " + table);
        }
        id = std::string(number.begin(), number.end()) + key;
        return Status::Ok();
    }
};

// What the IDs of the rows that are read start with. among: only those of these partitions. An empty text: all
inline std::vector<std::string> only_among(std::optional<std::vector<std::string>> chosen, const std::vector<std::string> *among) {
    if (among == nullptr) return chosen ? std::move(*chosen) : std::vector<std::string>{std::string{}};
    if (!chosen) return *among;
    std::erase_if(*chosen, [&](const auto &prefix) { return !std::binary_search(among->begin(), among->end(), prefix); });
    return std::move(*chosen);
}
inline bool is_among(std::string_view row_id, const std::vector<std::string> *among) {
    return among == nullptr || std::binary_search(among->begin(), among->end(), row_id.substr(0U, number_bytes));
}

inline Status load(const MvccStore &store, const MvccTransaction &tx, const TableSchema &table, Partitioning &out) {
    out = {};
    out.table = table.name;
    out.table_id = table.table_id;
    bool found = false;
    Bytes data;
    auto status = store.get(tx, key_of(table.name), &found, &data);
    if (!status.ok() || !found) return status;
    status = decode(data, out.meta.emplace());
    if (!status.ok()) return status;
    const auto column = std::find_if(table.columns.begin(), table.columns.end(), [&](const auto &c) { return c.name == out.meta->column; });
    if (column == table.columns.end()) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Missing partition column of " + table.name);
    }
    out.column = static_cast<std::size_t>(column - table.columns.begin());
    std::size_t keys = 0;
    for (std::size_t c = 0; c < table.columns.size(); ++c) {
        if (!table.columns[c].primary_key) continue;
        out.primary = c;
        ++keys;
    }
    if (keys != 1U) out.primary.reset();
    return status;
}

} // namespace ugarit::framework::partitions

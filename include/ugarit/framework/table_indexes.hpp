#pragma once

// Where the indexes on one column of a table are stored
//   __idx/<table id>/<index>/ -> 1, or 2 and the number of its storage

#include "ugarit/framework/catalog.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/status.hpp"

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework::indexes {

inline bool valid_number(std::string_view name) {
    return !name.empty() && name.size() <= 20U && name.front() != '0' &&
           name.find_first_not_of("0123456789") == std::string_view::npos;
}

struct IndexedColumn {
    const IndexDef &index;
    std::size_t column;
    std::string physical_name;
};

inline Status read_index_storage(const MvccStore &store, const MvccTransaction &tx,
                                 const TableSchema &table, std::string_view name,
                                 bool &ready, std::string &physical_name) {
    physical_name = name;
    std::vector<std::uint8_t> marker;
    auto status = store.get(tx, "__idx/" + std::to_string(table.table_id) + "/" + std::string(name) + "/", &ready, &marker);
    if (!status.ok() || !ready || marker == std::vector<std::uint8_t>{1}) return status;
    if (marker.size() < 2 || marker.front() != 2) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid SQL index marker");
    }
    const std::string generation(marker.begin() + 1, marker.end());
    if (!valid_number(generation)) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                                                 "Invalid SQL index generation");
    physical_name = "/" + generation;
    return Status::Ok();
}

inline Status load_write_indexes(const MvccStore &store, const MvccTransaction &tx,
                                 const TableSchema &table,
                                 std::vector<IndexedColumn> &indexes) {
    if (std::count_if(table.columns.begin(), table.columns.end(),
                      [](const auto &col) { return col.primary_key; }) > 1) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "This row engine requires a single-column primary key or a keyless table");
    }
    for (const auto &index : table.indexes) {
        bool ready = false;
        std::string physical_name;
        auto status = read_index_storage(store, tx, table, index.name, ready, physical_name);
        if (!status.ok()) return status;
        if (!ready) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                                         "Recreate catalog-only index in SQL before writing: " + index.name);
        if (index.column_names.size() != 1) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                                                 "Invalid SQL index definition");
        const auto column = std::find_if(table.columns.begin(), table.columns.end(),
                                         [&](const auto &col) { return col.name == index.column_names.front(); });
        if (column == table.columns.end()) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                                                "Missing SQL index column");
        indexes.push_back({index, static_cast<std::size_t>(column - table.columns.begin()), std::move(physical_name)});
    }
    return Status::Ok();
}

// Fails when another transaction changes the definition of the table.
inline Status guard_table(MvccStore &store, MvccTransaction &tx, const TableSchema &table) {
    return store.guard_key(tx, "__sys/tables/" + table.name);
}

} // namespace ugarit::framework::indexes

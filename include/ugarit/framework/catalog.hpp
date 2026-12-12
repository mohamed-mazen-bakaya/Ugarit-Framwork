#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/status.hpp"

namespace ugarit::framework {

enum class ColumnType : std::uint8_t {
    INT64 = 1,
    DOUBLE = 2,
    TEXT = 3,
    BLOB = 4,
    BOOL = 5
};

struct ColumnDef {
    std::string name;
    ColumnType type = ColumnType::TEXT;
    bool nullable = true;
    bool primary_key = false;
};

struct IndexDef {
    std::string name;
    std::vector<std::string> column_names;
    bool unique = false;
};

struct TableSchema {
    std::uint64_t table_id = 0;
    std::string name;
    std::vector<ColumnDef> columns;
    std::vector<IndexDef> indexes;
    std::uint64_t schema_version = 1;
};

class Catalog {
public:
    explicit Catalog(MvccStore &store);

    [[nodiscard]] Status create_table(MvccTransaction &tx,
                                      const std::string &table_name,
                                      const std::vector<ColumnDef> &columns,
                                      TableSchema *out_schema = nullptr);

    // A failure after staging table removal aborts the transaction.
    [[nodiscard]] Status drop_table(MvccTransaction &tx,
                                    const std::string &table_name);

    // Remove metadata under the table write fence. The caller owns cleanup of
    // row/index ranges for the retired table ID and must record it in this tx.
    [[nodiscard]] Status detach_table(MvccTransaction &tx, const std::string &table_name,
                                     TableSchema &out_schema);

    [[nodiscard]] Status get_table(const MvccTransaction &tx,
                                   const std::string &table_name,
                                   TableSchema *out_schema) const;

    [[nodiscard]] Status list_tables(const MvccTransaction &tx,
                                     std::vector<TableSchema> *out_tables) const;

    [[nodiscard]] Status create_index(MvccTransaction &tx,
                                      const std::string &table_name,
                                      const IndexDef &index,
                                      TableSchema *out_schema = nullptr);

    [[nodiscard]] Status drop_index(MvccTransaction &tx,
                                    const std::string &table_name,
                                    const std::string &index_name,
                                    TableSchema *out_schema = nullptr);

    [[nodiscard]] static std::string encode_index_key(std::uint64_t table_id,
                                                      std::string_view index_name,
                                                      std::string_view indexed_value,
                                                      std::string_view primary_key);

    [[nodiscard]] static std::string encode_int64_ordered(std::int64_t value);
    [[nodiscard]] static std::string encode_double_ordered(double value);

private:
    static std::string table_key(std::string_view table_name);
    static std::string index_meta_key(std::string_view table_name,
                                      std::string_view index_name);
    static std::vector<std::uint8_t> serialize_schema(const TableSchema &schema);
    static Status deserialize_schema(const std::vector<std::uint8_t> &bytes,
                                     TableSchema *out_schema);

    MvccStore &store_;
};

using CatalogStore = Catalog;

} // namespace ugarit::framework

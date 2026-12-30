#pragma once

#include "ugarit/framework/catalog.hpp"
#include "ugarit/framework/filter.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/partitions.hpp"
#include "ugarit/framework/status.hpp"
#include "ugarit/framework/value.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework::batches {
class Batch;
}

namespace ugarit::framework {

// Tables that are stored by columns, in the MvccStore:
// - __colmeta/<table>/active -> the number and the version of the merged part
// - __colmain/<table>/<number> -> a list of its blocks, with the bounds of every column (version 2),
//   or all rows (version 1, in databases without pages)
// - __colmain/<table>/b<block>/<column> -> the values of one column in some thousand rows, compressed.
//   In a table with partitions, p<partition>/ comes before the block.
// - __coldelta/<table>/<row_id> -> a new or changed row, or a mark that it was deleted
// - __colexist/<table>/<row_id>, __colpk/<table>/<row_id> -> for locks and unique keys
// - A row ID in a table with partitions starts with the number of its partition, see partitions.hpp
// - __colidx/<table>/<index>/<value>/<row_id> -> empty
// - __col/<table>/<column>/<row_id> -> a value, as versions before 1.0.0 stored it

struct ColumnIndexSpec {
    IndexDef index;
    std::size_t column_index = 0;
    std::string physical_name;
};

// Which rows to read, and what that took
struct ColumnScan {
    const std::vector<Filter> *filters = nullptr; // Blocks that cannot match are not read.
    const std::set<std::string> *only = nullptr;               // Row IDs
    const std::string *partition = nullptr;                    // What the row IDs start with
    const std::vector<std::string> *among = nullptr;           // The same, for some partitions
    const std::vector<bool> *columns = nullptr;                // Those that visit gets, the others are NULL
    bool ids = true;                                           // Whether visit gets the row IDs
    std::uint64_t rows_read = 0;
    std::uint64_t blocks = 0;
    std::uint64_t blocks_skipped = 0;
};


// The parts of a table that several threads read. Those with a higher number have higher row IDs.
class ColumnParts {
public:
    virtual ~ColumnParts() = default;
    [[nodiscard]] virtual std::uint64_t rows() const = 0; // At most, as far as it is known
};

// How the merged part of a column is stored
struct ColumnUse {
    std::uint64_t blocks = 0;
    std::uint64_t rows = 0;
    std::uint64_t bytes = 0;
    std::uint64_t raw_bytes = 0; // As a row table stores them
    std::string methods;
};

class ColumnStore {
public:
    using Visitor = std::function<Status(const std::string &row_id, std::vector<Value> &&cells, bool &done)>;

    // partitions reads how a table is divided. A program whose columns can be DECIMAL also gives their digits.
    using Partitions = std::function<Status(const MvccStore &, const MvccTransaction &, const TableSchema &, partitions::Partitioning &)>;
    explicit ColumnStore(MvccStore &store, Partitions partitions = partitions::load);
    ~ColumnStore() = default;

    ColumnStore(const ColumnStore &) = delete;
    ColumnStore &operator=(const ColumnStore &) = delete;
    ColumnStore(ColumnStore &&) = delete;
    ColumnStore &operator=(ColumnStore &&) = delete;

    // Adds this many rows. fill gives the values of each one.
    [[nodiscard]] Status insert(MvccTransaction &tx, const TableSchema &table, std::size_t count,
                                           const std::function<void(std::size_t number, Row &row)> &fill,
                                           std::vector<std::string> *out_row_ids = nullptr);

    // A foreign key guards the parent row it found; whoever deletes that row or
    // changes a referenced value locks it. The two then conflict.
    [[nodiscard]] Status guard_row(MvccTransaction &tx,
                                              const TableSchema &table,
                                              std::string_view row_id);
    [[nodiscard]] Status lock_row(MvccTransaction &tx,
                                             const TableSchema &table,
                                             std::string_view row_id);

    // Finds a row by its primary key or by an index on one column. known is
    // false when neither can answer and the table has to be read.
    [[nodiscard]] Status find_row(const MvccTransaction &tx,
                                             const TableSchema &table,
                                             std::size_t column,
                                             const Value &value,
                                             bool &known,
                                             std::optional<std::string> &row_id) const;

    [[nodiscard]] Status has_row(const MvccTransaction &tx,
                                            const TableSchema &table,
                                            std::string_view row_id,
                                            bool &found) const;

    // Mutate explicit row IDs that the caller has found
    [[nodiscard]] Status delete_row_ids(MvccTransaction &tx,
                                                   const TableSchema &table,
                                                   const std::vector<std::string> &row_ids,
                                                   std::size_t &out_affected);

    [[nodiscard]] Status update_rows_by_id(
        MvccTransaction &tx,
        const TableSchema &table,
        const std::vector<std::pair<std::string, std::vector<Value>>> &updates,
        std::size_t &out_affected);

    // Removes the rows whose IDs start with partition. Blocks of others stay as they are.
    [[nodiscard]] Status drop_partition(MvccTransaction &tx, const TableSchema &table,
                                                   const std::string &partition, const Visitor &visit);

    // Create secondary index (backfill)
    [[nodiscard]] Status create_index(MvccTransaction &tx,
                                                 const TableSchema &table,
                                                 const IndexDef &index,
                                                 const std::string &physical_name);

    // Drop secondary index
    [[nodiscard]] Status drop_index(MvccTransaction &tx,
                                               const TableSchema &table,
                                               const std::string &index_name,
                                               const std::string &physical_name);

    // Reclaim all storage for a dropped table (called from table_reclamation)
    [[nodiscard]] Status reclaim_table(MvccTransaction &tx,
                                                  std::uint64_t table_id);

    // Stores the blocks of a table with partitions so that each partition can be on other servers.
    [[nodiscard]] Status place_blocks(MvccTransaction &tx, const TableSchema &table);
    // Whether merge_table has something to do
    [[nodiscard]] Status has_changes(const MvccTransaction &tx, const TableSchema &table,
                                                bool &out_changed) const;

    // Counts changes up to limit, and the rows in blocks.
    [[nodiscard]] Status count_changes(const MvccTransaction &tx, const TableSchema &table,
                                                  std::size_t limit, std::size_t &out_changes, std::uint64_t &out_rows) const;

    // Moves the changes of all rows visible to tx into the merged part. Only the
    // blocks that they belong to are written again.
    [[nodiscard]] Status merge_table(MvccTransaction &tx,
                                                const TableSchema &table);

    // Calls visit for the visible rows that pass the filters, in the order of their IDs.
    [[nodiscard]] Status scan(const MvccTransaction &tx, const TableSchema &table,
                                         ColumnScan &scan, const Visitor &visit) const;

    // Divides that work. scan must stay the same, but its counters are for each call.
    [[nodiscard]] Status divide(const MvccTransaction &tx, const TableSchema &table,
                                           const ColumnScan &scan, std::unique_ptr<ColumnParts> &out) const;
    // Reads the next part, whose number is empty when there was none. begin gets it before the first row.
    using BatchVisitor = std::function<Status(batches::Batch &batch)>; // Many rows at once
    [[nodiscard]] Status scan_part(const MvccTransaction &tx, const TableSchema &table, ColumnScan &scan,
                                              ColumnParts &parts, bool &more, std::optional<std::uint64_t> &number, const BatchVisitor &visit,
                                              const std::function<void(std::uint64_t number)> &begin) const;

    // For each column of the table
    [[nodiscard]] Status describe(const MvccTransaction &tx, const TableSchema &table,
                                             std::vector<ColumnUse> &out) const;

    // Export all visible rows (for transactional Column -> Row conversion).
    [[nodiscard]] Status export_rows(const MvccTransaction &tx,
                                                const TableSchema &table,
                                                std::map<std::string, std::vector<Value>> &rows,
                                                const std::set<std::string> *only = nullptr) const;

    // Import rows and rebuild column indexes + immutable segment (Row -> Column).
    [[nodiscard]] Status import_rows(MvccTransaction &tx,
                                                const TableSchema &table,
                                                const std::map<std::string, std::vector<Value>> &rows,
                                                const std::vector<ColumnIndexSpec> &indexes);

    // Reclaim a dropped secondary index
    [[nodiscard]] Status reclaim_index(MvccTransaction &tx,
                                                  std::uint64_t table_id,
                                                  const std::string &physical_name);

    // AVX2 / scalar INT64 equality filter with NULL validity mask
    [[nodiscard]] static Status filter_eq_i64_with_nulls(
        const std::int64_t *values,
        const std::uint8_t *valid_mask,
        std::size_t count,
        std::int64_t target,
        bool force_scalar,
        std::vector<std::uint32_t> &out_indices);

    // A changed row as it is stored
    static bool decode_delta(const std::vector<std::uint8_t> &data, const TableSchema &table,
                             std::vector<Value> &cells, bool &deleted);

private:
    MvccStore &store_;
    Partitions partitions_;

    // Key prefixes
    static std::string col_main_prefix(std::uint64_t table_id, std::size_t col_idx);
    static std::string col_delta_prefix(std::uint64_t table_id, std::size_t col_idx);
    static std::string col_exist_prefix(std::uint64_t table_id);
    static std::string col_pk_prefix(std::uint64_t table_id);
    static std::string col_idx_prefix(std::uint64_t table_id, std::string_view index_name);

    // Row ID encoding (16-byte random for keyless, PK value for PK tables)
    static std::string encode_row_id(const Value &value);
    static std::string encode_row_id_random();
    static std::string pk_value_to_row_id(const Value &pk_value);

    // Value encoding per column type
    static std::vector<std::uint8_t> encode_value(const Value &value,
                                                  const ColumnDef &col);
    static bool decode_value(const std::vector<std::uint8_t> &bytes,
                             std::size_t &pos,
                             const ColumnDef &col,
                             Value &out);

    // Reads what has no blocks: a table of version 1, or of a version before 1.0.0
    [[nodiscard]] Status read_column_value(const MvccTransaction &tx,
                                                      std::uint64_t table_id,
                                                      std::size_t col_idx,
                                                      std::string_view row_id,
                                                      const ColumnDef &col,
                                                      Value &out) const;
    [[nodiscard]] Status read_old_rows(const MvccTransaction &tx,
                                                      const TableSchema &table,
                                                      std::map<std::string, std::vector<Value>> &rows) const;
    [[nodiscard]] Status write_delta_row(MvccTransaction &tx,
                                                    const TableSchema &table,
                                                    std::string_view row_id,
                                                    const std::vector<Value> *cells);

    // Index operations
    [[nodiscard]] Status put_index_entry(MvccTransaction &tx,
                                                    std::uint64_t table_id,
                                                    const IndexDef &index,
                                                    std::string_view physical_name,
                                                    const Value &cell_value,
                                                    std::string_view row_id);
    [[nodiscard]] Status erase_index_entry(MvccTransaction &tx,
                                                      std::uint64_t table_id,
                                                      const IndexDef &index,
                                                      std::string_view physical_name,
                                                      const Value &cell_value,
                                                      std::string_view row_id);
    // Fails if another row than own_row_id holds the value in a unique index.
    // Transactions that check the same value conflict, whichever commits first.
    [[nodiscard]] Status claim_unique_value(MvccTransaction &tx,
                                                       const TableSchema &table,
                                                       const IndexDef &index,
                                                       std::string_view physical_name,
                                                       const Value &cell_value,
                                                       std::string_view own_row_id = {});

    // Guard table metadata
    [[nodiscard]] Status guard_table(MvccTransaction &tx,
                                                const TableSchema &table) const;

    // Find primary key column index
    [[nodiscard]] std::optional<std::size_t> find_pk_column(const TableSchema &table) const;

    // Check if a row exists and is visible in the current snapshot
    [[nodiscard]] bool row_visible(const MvccTransaction &tx,
                                   std::uint64_t table_id,
                                   std::string_view row_id) const;
};

} // namespace ugarit::framework

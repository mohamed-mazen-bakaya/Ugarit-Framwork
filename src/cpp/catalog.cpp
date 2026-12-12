#include "ugarit/framework/catalog.hpp"

#include <array>
#include <cstring>
#include <unordered_set>

#include "ugarit/framework/crypto_openssl.h"

namespace ugarit::framework {

namespace {

constexpr std::array<std::uint8_t, 8> CAT_MAGIC = {'U', 'G', 'C', 'A', 'T', '0', '0', '1'};
constexpr char kNextTableIdKey[] = "__sys/meta/next_table_id";
constexpr char kTablesPrefix[] = "__sys/tables/";
constexpr char kIndexesPrefix[] = "__sys/indexes/";

void write_le32(std::uint8_t *dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>(v & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
    dst[2] = static_cast<std::uint8_t>((v >> 16U) & 0xFFU);
    dst[3] = static_cast<std::uint8_t>((v >> 24U) & 0xFFU);
}

void write_le64(std::uint8_t *dst, std::uint64_t v) noexcept {
    for (unsigned i = 0; i < 8U; ++i) {
        dst[i] = static_cast<std::uint8_t>((v >> (i * 8U)) & 0xFFU);
    }
}

std::uint32_t read_le32(const std::uint8_t *src) noexcept {
    return static_cast<std::uint32_t>(src[0]) |
           (static_cast<std::uint32_t>(src[1]) << 8U) |
           (static_cast<std::uint32_t>(src[2]) << 16U) |
           (static_cast<std::uint32_t>(src[3]) << 24U);
}

std::uint64_t read_le64(const std::uint8_t *src) noexcept {
    std::uint64_t v = 0;
    for (unsigned i = 0; i < 8U; ++i) {
        v |= (static_cast<std::uint64_t>(src[i]) << (i * 8U));
    }
    return v;
}

void append_u8(std::vector<std::uint8_t> &buf, std::uint8_t v) {
    buf.push_back(v);
}

void append_le32(std::vector<std::uint8_t> &buf, std::uint32_t v) {
    const std::size_t pos = buf.size();
    buf.resize(pos + 4U);
    write_le32(buf.data() + pos, v);
}

void append_le64(std::vector<std::uint8_t> &buf, std::uint64_t v) {
    const std::size_t pos = buf.size();
    buf.resize(pos + 8U);
    write_le64(buf.data() + pos, v);
}

void append_str(std::vector<std::uint8_t> &buf, const std::string &s) {
    append_le32(buf, static_cast<std::uint32_t>(s.size()));
    buf.insert(buf.end(), s.begin(), s.end());
}

bool read_str(const std::vector<std::uint8_t> &buf,
              std::size_t *pos,
              std::size_t end,
              std::string *out) {
    if (end - *pos < 4U) return false;
    const std::uint32_t len = read_le32(buf.data() + *pos);
    *pos += 4U;
    if (end - *pos < static_cast<std::size_t>(len)) return false;
    out->assign(reinterpret_cast<const char *>(buf.data() + *pos), len);
    *pos += len;
    return true;
}

bool is_valid_identifier(const std::string &name) {
    if (name.empty() || name.size() > 128U) return false;
    if (name.find('/') != std::string::npos || name.find('\0') != std::string::npos) {
        return false;
    }
    return true;
}

void append_escaped_field(std::string &out, std::string_view field) {
    for (char ch : field) {
        if (ch == '\0') {
            out.push_back('\0');
            out.push_back(static_cast<char>(0xFF));
        } else {
            out.push_back(ch);
        }
    }
    // Two consecutive NULs terminate the field; since \0\0 < \0\xFF, ordering is preserved.
    out.push_back('\0');
    out.push_back('\0');
}

} // namespace

Catalog::Catalog(MvccStore &store) : store_(store) {}

std::string Catalog::table_key(std::string_view table_name) {
    std::string out(kTablesPrefix);
    out.append(table_name);
    return out;
}

std::string Catalog::index_meta_key(std::string_view table_name,
                                    std::string_view index_name) {
    std::string out(kIndexesPrefix);
    out.append(table_name);
    out.push_back('/');
    out.append(index_name);
    return out;
}

std::vector<std::uint8_t> Catalog::serialize_schema(const TableSchema &schema) {
    std::vector<std::uint8_t> buf;
    buf.insert(buf.end(), CAT_MAGIC.begin(), CAT_MAGIC.end());
    append_le32(buf, 1U); // schema encoding version
    append_le64(buf, schema.table_id);
    append_le64(buf, schema.schema_version);
    append_str(buf, schema.name);

    append_le32(buf, static_cast<std::uint32_t>(schema.columns.size()));
    for (const auto &c : schema.columns) {
        append_str(buf, c.name);
        append_u8(buf, static_cast<std::uint8_t>(c.type));
        append_u8(buf, c.nullable ? 1U : 0U);
        append_u8(buf, c.primary_key ? 1U : 0U);
    }

    append_le32(buf, static_cast<std::uint32_t>(schema.indexes.size()));
    for (const auto &ix : schema.indexes) {
        append_str(buf, ix.name);
        append_u8(buf, ix.unique ? 1U : 0U);
        append_le32(buf, static_cast<std::uint32_t>(ix.column_names.size()));
        for (const auto &cn : ix.column_names) {
            append_str(buf, cn);
        }
    }

    const std::uint32_t crc = ugarit_crc32c(0U, buf.data(), buf.size());
    append_le32(buf, crc);
    return buf;
}

Status Catalog::deserialize_schema(const std::vector<std::uint8_t> &bytes,
                                   TableSchema *out_schema) {
    if (bytes.size() < 36U || std::memcmp(bytes.data(), CAT_MAGIC.data(), 8) != 0) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                             "Invalid catalog schema magic");
    }
    const std::uint32_t expected_crc = read_le32(bytes.data() + bytes.size() - 4U);
    const std::uint32_t actual_crc = ugarit_crc32c(0U, bytes.data(), bytes.size() - 4U);
    if (expected_crc != actual_crc) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                             "Catalog schema CRC32C mismatch");
    }
    if (read_le32(bytes.data() + 8U) != 1U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                             "Unsupported catalog schema version");
    }

    TableSchema s{};
    s.table_id = read_le64(bytes.data() + 12U);
    s.schema_version = read_le64(bytes.data() + 20U);

    std::size_t pos = 28U;
    const std::size_t end = bytes.size() - 4U;
    if (!read_str(bytes, &pos, end, &s.name) || end - pos < 4U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt catalog table name");
    }
    const std::uint32_t col_count = read_le32(bytes.data() + pos);
    pos += 4U;
    s.columns.reserve(col_count);
    for (std::uint32_t i = 0; i < col_count; ++i) {
        ColumnDef c{};
        if (!read_str(bytes, &pos, end, &c.name) || end - pos < 3U) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt catalog column");
        }
        c.type = static_cast<ColumnType>(bytes[pos++]);
        c.nullable = (bytes[pos++] != 0U);
        c.primary_key = (bytes[pos++] != 0U);
        s.columns.push_back(std::move(c));
    }

    if (end - pos < 4U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt catalog index count");
    }
    const std::uint32_t ix_count = read_le32(bytes.data() + pos);
    pos += 4U;
    s.indexes.reserve(ix_count);
    for (std::uint32_t i = 0; i < ix_count; ++i) {
        IndexDef ix{};
        if (!read_str(bytes, &pos, end, &ix.name) || end - pos < 5U) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt catalog index");
        }
        ix.unique = (bytes[pos++] != 0U);
        const std::uint32_t cn_count = read_le32(bytes.data() + pos);
        pos += 4U;
        ix.column_names.reserve(cn_count);
        for (std::uint32_t j = 0; j < cn_count; ++j) {
            std::string cn;
            if (!read_str(bytes, &pos, end, &cn)) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Corrupt catalog index column");
            }
            ix.column_names.push_back(std::move(cn));
        }
        s.indexes.push_back(std::move(ix));
    }

    if (pos != end) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Trailing bytes in catalog schema");
    }
    *out_schema = std::move(s);
    return Status::Ok();
}

Status Catalog::create_table(MvccTransaction &tx,
                             const std::string &table_name,
                             const std::vector<ColumnDef> &columns,
                             TableSchema *out_schema) {
    if (!is_valid_identifier(table_name) || columns.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "Invalid table name or empty column list");
    }
    std::unordered_set<std::string> col_names;
    for (const auto &col : columns) {
        if (!is_valid_identifier(col.name) || !col_names.insert(col.name).second) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                                 "Invalid or duplicate column name: " + col.name);
        }
    }

    const std::string tkey = table_key(table_name);
    bool exists = false;
    std::vector<std::uint8_t> dummy;
    Status st = store_.get(tx, tkey, &exists, &dummy);
    if (!st.ok()) return st;
    if (exists) {
        return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE,
                             "Table already exists: " + table_name);
    }

    // Allocate table_id transactionally via __sys/meta/next_table_id.
    bool has_next = false;
    std::vector<std::uint8_t> next_bytes;
    st = store_.get(tx, kNextTableIdKey, &has_next, &next_bytes);
    if (!st.ok()) return st;

    std::uint64_t tid = 1ULL;
    if (has_next) {
        if (next_bytes.size() != 8U) {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                 "Corrupt __sys/meta/next_table_id");
        }
        tid = read_le64(next_bytes.data());
    }
    std::vector<std::uint8_t> new_next(8U, 0);
    write_le64(new_next.data(), tid + 1ULL);
    st = store_.put(tx, kNextTableIdKey, new_next);
    if (!st.ok()) return st;

    TableSchema schema{};
    schema.table_id = tid;
    schema.name = table_name;
    schema.columns = columns;
    schema.schema_version = 1ULL;

    st = store_.put(tx, tkey, serialize_schema(schema));
    if (!st.ok()) return st;

    if (out_schema != nullptr) *out_schema = std::move(schema);
    return Status::Ok();
}

Status Catalog::detach_table(MvccTransaction &tx, const std::string &table_name,
                             TableSchema &out_schema) {
    if (!is_valid_identifier(table_name)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid table name");
    }
    TableSchema schema{};
    Status st = get_table(tx, table_name, &schema);
    if (!st.ok()) return st;

    // Fence row changes before detaching the table.
    st = store_.del(tx, table_key(table_name));
    if (!st.ok()) return st;

    for (const auto &ix : schema.indexes) {
        st = store_.del(tx, index_meta_key(table_name, ix.name));
        if (!st.ok()) {
            store_.abort(tx);
            return st;
        }
    }
    out_schema = std::move(schema);
    return Status::Ok();
}

Status Catalog::drop_table(MvccTransaction &tx, const std::string &table_name) {
    TableSchema schema{};
    Status st = detach_table(tx, table_name, schema);
    if (!st.ok()) return st;
    const std::string tid_str = std::to_string(schema.table_id);
    for (const auto &prefix : {std::string("__row/") + tid_str + "/",
                               std::string("__idx/") + tid_str + "/"}) {
        std::vector<MvccRow> dead_rows;
        st = store_.scan_prefix(tx, prefix, &dead_rows);
        if (!st.ok()) {
            store_.abort(tx);
            return st;
        }
        for (const auto &r : dead_rows) {
            st = store_.del(tx, r.key);
            if (!st.ok()) {
                store_.abort(tx);
                return st;
            }
        }
    }
    return Status::Ok();
}

Status Catalog::get_table(const MvccTransaction &tx,
                          const std::string &table_name,
                          TableSchema *out_schema) const {
    if (out_schema == nullptr || !is_valid_identifier(table_name)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid get_table args");
    }
    bool found = false;
    std::vector<std::uint8_t> bytes;
    Status st = store_.get(tx, table_key(table_name), &found, &bytes);
    if (!st.ok()) return st;
    if (!found) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE,
                             "Table not found: " + table_name);
    }
    return deserialize_schema(bytes, out_schema);
}

Status Catalog::list_tables(const MvccTransaction &tx,
                            std::vector<TableSchema> *out_tables) const {
    if (out_tables == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_tables");
    }
    out_tables->clear();
    std::vector<MvccRow> rows;
    Status st = store_.scan_prefix(tx, kTablesPrefix, &rows);
    if (!st.ok()) return st;

    out_tables->reserve(rows.size());
    for (const auto &r : rows) {
        TableSchema s{};
        st = deserialize_schema(r.value, &s);
        if (!st.ok()) return st;
        out_tables->push_back(std::move(s));
    }
    return Status::Ok();
}

Status Catalog::create_index(MvccTransaction &tx,
                               const std::string &table_name,
                               const IndexDef &index,
                               TableSchema *out_schema) {
    if (!is_valid_identifier(table_name) || !is_valid_identifier(index.name) ||
        index.column_names.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid index definition");
    }
    TableSchema schema{};
    Status st = get_table(tx, table_name, &schema);
    if (!st.ok()) return st;

    for (const auto &existing : schema.indexes) {
        if (existing.name == index.name) {
            return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE,
                                 "Index already exists: " + index.name);
        }
    }
    for (const auto &cn : index.column_names) {
        bool col_found = false;
        for (const auto &c : schema.columns) {
            if (c.name == cn) {
                col_found = true;
                break;
            }
        }
        if (!col_found) {
            return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE,
                                 "Indexed column not found: " + cn);
        }
    }

    schema.indexes.push_back(index);
    ++schema.schema_version;

    st = store_.put(tx, table_key(table_name), serialize_schema(schema));
    if (!st.ok()) return st;

    std::vector<std::uint8_t> ix_marker(1U, index.unique ? 1U : 0U);
    st = store_.put(tx, index_meta_key(table_name, index.name), ix_marker);
    if (!st.ok()) return st;

    if (out_schema != nullptr) *out_schema = std::move(schema);
    return Status::Ok();
}

Status Catalog::drop_index(MvccTransaction &tx,
                             const std::string &table_name,
                             const std::string &index_name,
                             TableSchema *out_schema) {
    if (!is_valid_identifier(table_name) || !is_valid_identifier(index_name)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid drop_index args");
    }
    TableSchema schema{};
    Status st = get_table(tx, table_name, &schema);
    if (!st.ok()) return st;

    bool erased = false;
    for (auto it = schema.indexes.begin(); it != schema.indexes.end(); ++it) {
        if (it->name == index_name) {
            schema.indexes.erase(it);
            erased = true;
            break;
        }
    }
    if (!erased) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE,
                             "Index not found: " + index_name);
    }
    ++schema.schema_version;
    st = store_.put(tx, table_key(table_name), serialize_schema(schema));
    if (!st.ok()) return st;
    st = store_.del(tx, index_meta_key(table_name, index_name));
    if (!st.ok()) return st;

    if (out_schema != nullptr) *out_schema = std::move(schema);
    return Status::Ok();
}

std::string Catalog::encode_index_key(std::uint64_t table_id,
                                      std::string_view index_name,
                                      std::string_view indexed_value,
                                      std::string_view primary_key) {
    std::string out = "__idx/" + std::to_string(table_id) + "/";
    out.append(index_name);
    out.push_back('/');
    append_escaped_field(out, indexed_value);
    append_escaped_field(out, primary_key);
    return out;
}

std::string Catalog::encode_int64_ordered(std::int64_t value) {
    const std::uint64_t u = static_cast<std::uint64_t>(value) ^ (std::uint64_t{1} << 63U);
    std::string out(8U, '\0');
    for (unsigned i = 0; i < 8U; ++i) {
        out[i] = static_cast<char>((u >> ((7U - i) * 8U)) & 0xFFU);
    }
    return out;
}

std::string Catalog::encode_double_ordered(double value) {
    if (value == 0.0) value = 0.0; // canonicalize -0.0 to +0.0
    std::uint64_t bits = 0;
    std::memcpy(&bits, &value, sizeof(bits));
    if ((bits & (std::uint64_t{1} << 63U)) != 0ULL) {
        bits = ~bits;
    } else {
        bits ^= (std::uint64_t{1} << 63U);
    }
    std::string out(8U, '\0');
    for (unsigned i = 0; i < 8U; ++i) {
        out[i] = static_cast<char>((bits >> ((7U - i) * 8U)) & 0xFFU);
    }
    return out;
}

} // namespace ugarit::framework

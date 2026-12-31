#include "ugarit/framework/indexes.hpp"

#include "ugarit/framework/statement_limits.hpp"
#include "ugarit/framework/bytes.hpp"
#include "ugarit/framework/keys.hpp"
#include "ugarit/framework/crypto_openssl.h"

#include <algorithm>
#include <bit>
#include <deque>
#include <mutex>
#include <unordered_map>

namespace ugarit::framework::indexes {
namespace {

constexpr std::size_t hash_bytes = 16U;
constexpr std::size_t max_places = 16384U; // Of one word that an index keeps for one text

Status error(ugarit_status_t code, std::string message) {
    return Status::Error(code, StatusDetail::NONE, std::move(message));
}

Status damaged() { return error(UGARIT_ERR_CORRUPTION, "Invalid index entry"); }

std::string number_key(std::uint32_t number) {
    std::string out(4U, '\0');
    for (std::size_t i = 0; i < 4U; ++i) out[i] = static_cast<char>((number >> (24U - 8U * i)) & 0xFFU);
    return out;
}

std::uint32_t read_number(std::string_view key) {
    std::uint32_t out = 0;
    for (std::size_t i = 0; i < 4U; ++i) out = (out << 8U) | static_cast<unsigned char>(key[i]);
    return out;
}

void write_varint(Bytes &out, std::uint32_t value) {
    for (; value >= 0x80U; value >>= 7U) out.push_back(static_cast<std::uint8_t>(value | 0x80U));
    out.push_back(static_cast<std::uint8_t>(value));
}

bool read_places(const Bytes &bytes, std::vector<std::uint32_t> &out) {
    out.clear();
    std::uint32_t last = 0, value = 0;
    unsigned shift = 0;
    for (const auto byte : bytes) {
        if (shift > 28U) return false;
        value |= static_cast<std::uint32_t>(byte & 0x7FU) << shift;
        shift += 7U;
        if ((byte & 0x80U) != 0U) continue;
        last += value;
        out.push_back(last);
        value = 0;
        shift = 0;
    }
    return shift == 0U && !out.empty();
}

// The smallest of three forms: all bits, the numbers of the rows, or runs of them.
Bytes encode(const Block &block) {
    std::vector<std::uint16_t> list, runs;
    for (std::uint32_t i = 0; i < block_rows; ++i) {
        if (((block[i / 64U] >> (i % 64U)) & 1U) == 0U) continue;
        if (!runs.empty() && runs[runs.size() - 2U] + runs.back() + 1U == i) ++runs.back();
        else runs.insert(runs.end(), {static_cast<std::uint16_t>(i), 0U});
        list.push_back(static_cast<std::uint16_t>(i));
    }
    Bytes out;
    if (std::min(list.size(), runs.size()) * 2U >= block_rows / 8U) {
        out.push_back(0U);
        for (const auto word : block) {
            for (unsigned i = 0; i < 8U; ++i) out.push_back(static_cast<std::uint8_t>(word >> (8U * i)));
        }
        return out;
    }
    const auto &shorter = runs.size() < list.size() ? runs : list;
    out.push_back(&shorter == &runs ? 2U : 1U);
    for (const auto value : shorter) {
        out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
        out.push_back(static_cast<std::uint8_t>(value >> 8U));
    }
    return out;
}

bool decode(const Bytes &bytes, Block &out) {
    out = {};
    if (bytes.empty()) return false;
    if (bytes[0] == 0U) {
        if (bytes.size() != 1U + block_rows / 8U) return false;
        for (std::size_t i = 1; i < bytes.size(); ++i) out[(i - 1U) / 8U] |= static_cast<std::uint64_t>(bytes[i]) << (8U * ((i - 1U) % 8U));
        return true;
    }
    const bool runs = bytes[0] == 2U;
    if (bytes[0] > 2U || (bytes.size() - 1U) % (runs ? 4U : 2U) != 0U) return false;
    const auto value = [&](std::size_t at) { return static_cast<std::uint32_t>(bytes[at]) | (static_cast<std::uint32_t>(bytes[at + 1U]) << 8U); };
    for (std::size_t at = 1; at < bytes.size(); at += runs ? 4U : 2U) {
        const auto first = value(at), last = first + (runs ? value(at + 2U) : 0U);
        if (last >= block_rows) return false;
        for (auto i = first; i <= last; ++i) out[i / 64U] |= std::uint64_t{1} << (i % 64U);
    }
    return true;
}

std::string text_of(const Bytes &bytes) { return {bytes.begin(), bytes.end()}; }

} // namespace

std::string root_of(std::uint64_t table_id, std::string_view storage) {
    return "__midx/" + std::to_string(table_id) + "/" + std::string(storage) + "/";
}

std::string root_of(std::uint64_t table_id, const Definition &index) {
    return root_of(table_id, index.storage.empty() ? index.name : index.storage);
}

std::string hash_of(const std::vector<Value> &values) {
    const auto text = keys::encode_composite_tuple(values);
    std::array<std::uint8_t, 32> hash{};
    (void)ugarit_crypto_sha256(reinterpret_cast<const std::uint8_t *>(text.data()), text.size(), hash.data());
    return {hash.begin(), hash.begin() + hash_bytes};
}

std::string behind(std::string prefix) {
    while (!prefix.empty() && prefix.back() == '\xff') prefix.pop_back();
    if (!prefix.empty()) prefix.back() = static_cast<char>(static_cast<unsigned char>(prefix.back()) + 1U);
    return prefix;
}

std::string_view name_of(IndexKind kind) {
    switch (kind) {
    case IndexKind::BTree: return "BTREE";
    case IndexKind::Hash: return "HASH";
    case IndexKind::Bitmap: return "BITMAP";
    case IndexKind::FullText: return "FULLTEXT";
    case IndexKind::Spatial: return "SPATIAL";
    case IndexKind::Vector: return "VECTOR";
    }
    return "BTREE";
}

std::optional<Target> target_of(const TableSchema &table, const Definition &index) {
    Target out;
    out.name = index.name;
    out.kind = index.kind;
    out.unique = index.unique;
    out.language = text_search::find_language(index.language).value_or(text_search::Language::Simple);
    out.distance = vectors::find_distance(index.language).value_or(vectors::Distance::Cosine);
    out.storage = index.storage.empty() ? index.name : index.storage;
    out.root = root_of(table.table_id, index);
    for (const auto &name : index.columns) {
        const auto column = std::find_if(table.columns.begin(), table.columns.end(), [&](const auto &c) { return c.name == name; });
        if (column == table.columns.end()) return std::nullopt;
        out.columns.push_back(static_cast<std::size_t>(column - table.columns.begin()));
    }
    return out;
}

Target target_of(const TableSchema &table, const IndexDef &index, std::string storage, bool columnar) {
    Target out;
    out.name = index.name;
    out.unique = index.unique;
    const auto column = std::find_if(table.columns.begin(), table.columns.end(), [&](const auto &c) { return c.name == index.column_names.front(); });
    out.columns.push_back(static_cast<std::size_t>(column - table.columns.begin()));
    out.root = (columnar ? "__colidx/" : "__idx/") + std::to_string(table.table_id) + "/" + storage + "/";
    out.storage = std::move(storage);
    out.in_catalog = true;
    out.columnar = columnar;
    out.rows = "__row/" + std::to_string(table.table_id) + "/r/";
    return out;
}

Status entries(const Target &index, std::string_view row, const std::vector<Value> &cells, const Put &put) {
    std::vector<Value> values;
    for (const auto column : index.columns) {
        if (std::holds_alternative<std::monostate>(cells[column])) return Status::Ok();
        values.push_back(cells[column]);
    }
    const auto bytes = [](std::string_view text) { return Bytes(text.begin(), text.end()); };
    if (index.in_catalog) {
        if (index.columnar) return put(index.root + keys::column_index_value(values.front()) + "/" + std::string(row), {});
        const auto key = index.rows + std::string(row);
        // The form of the catalog, with this storage
        const auto encoded = Catalog::encode_index_key(0U, "", keys::key_suffix(values.front()),
                                                                  index.unique ? std::string_view{} : std::string_view(key));
        return put(index.root + encoded.substr(std::string_view("__idx/0//").size()), bytes(key));
    }
    switch (index.kind) {
    case IndexKind::BTree: {
        auto key = index.root + keys::encode_composite_tuple(values);
        if (!index.unique) key += "/" + std::string(row);
        return put(std::move(key), bytes(row));
    }
    case IndexKind::Hash: return put(index.root + hash_of(values) + std::string(row), bytes(row));
    case IndexKind::FullText: {
        const auto *text = std::get_if<std::string>(&values.front());
        if (!text) return Status::Ok();
        struct Found {
            Bytes places;
            std::uint32_t last = 0;
            std::size_t count = 0;
        };
        std::map<std::string, Found> words;
        text_search::split(*text, index.language, [&](std::string &&word, std::uint32_t number) {
            auto &found = words[std::move(word)];
            if (found.count == max_places) return;
            write_varint(found.places, number - found.last);
            found.last = number;
            ++found.count;
        });
        for (auto &[word, found] : words) {
            const auto status = put(index.root + "w" + word + '\0' + std::string(row), std::move(found.places));
            if (!status.ok()) return status;
        }
        return Status::Ok();
    }
    case IndexKind::Spatial: {
        const auto *text = std::get_if<std::string>(&values.front());
        if (!text) return Status::Ok();
        geometry::Geometry shape;
        auto status = geometry::parse(*text, shape);
        if (!status.ok()) return status;
        for (const auto &square : geometry::squares_of(shape)) {
            status = put(index.root + square + "/" + std::string(row), bytes(row));
            if (!status.ok()) return status;
        }
        return status;
    }
    case IndexKind::Vector: {
        const auto *text = std::get_if<std::string>(&values.front());
        if (!text) return Status::Ok();
        if (!index.lists) return error(UGARIT_ERR_INVALID_ARG, "The lists of the vector index are not loaded");
        vectors::Vector vector;
        const auto status = vectors::parse(*text, vector);
        if (!status.ok()) return status;
        if (vector.size() != index.lists->dimensions()) return error(UGARIT_ERR_INVALID_ARG, "The vector does not have the size of the index");
        if (!index.lists->prepare(vector)) return status;
        Bytes kept;
        vectors::write(kept, vector);
        return put(index.root + "l" + number_key(index.lists->list_of(vector)) + std::string(row), std::move(kept));
    }
    case IndexKind::Bitmap: break;
    }
    return error(UGARIT_ERR_INVALID_ARG, "A bitmap index has no entries of its own for a row");
}

Bytes bitmap_value(const Value &value) {
    if (std::holds_alternative<std::monostate>(value)) return {};
    const auto text = keys::encode_composite_tuple({value});
    return {text.begin(), text.end()};
}

// ---- Bitmaps ----

Status RowNumbers::open() {
    bool found = false;
    Bytes bytes;
    const auto status = store_.get(tx_, root_, &found, &bytes);
    if (!status.ok()) return status;
    std::size_t pos = 0;
    std::uint32_t count = 0;
    if (!found || !bytes::read_u32(bytes, pos, count) || count > bytes.size()) return damaged();
    firsts_.resize(count);
    for (auto &first : firsts_) {
        if (!bytes::read_str(bytes, pos, first)) return damaged();
    }
    return pos == bytes.size() ? Status::Ok() : damaged();
}

Status RowNumbers::load(std::uint32_t block) {
    if (block == block_) return Status::Ok();
    bool found = false;
    Bytes bytes;
    const auto status = store_.get(tx_, root_ + number_key(block), &found, &bytes);
    if (!status.ok()) return status;
    rows_.clear();
    std::size_t pos = 0;
    while (found && pos < bytes.size()) {
        if (!bytes::read_str(bytes, pos, rows_.emplace_back())) return damaged();
    }
    if (rows_.empty() || rows_.size() > block_rows) return damaged();
    block_ = block;
    return Status::Ok();
}

Status RowNumbers::find(std::string_view row, std::optional<std::uint64_t> &number) {
    number.reset();
    const auto next = std::upper_bound(firsts_.begin(), firsts_.end(), row, [](std::string_view a, const std::string &b) { return a < b; });
    if (next == firsts_.begin()) return Status::Ok();
    const auto block = static_cast<std::uint32_t>(next - firsts_.begin() - 1);
    const auto status = load(block);
    if (!status.ok()) return status;
    const auto it = std::lower_bound(rows_.begin(), rows_.end(), row);
    if (it != rows_.end() && *it == row) number = std::uint64_t{block} * block_rows + static_cast<std::uint64_t>(it - rows_.begin());
    return Status::Ok();
}

Status RowNumbers::row(std::uint64_t number, std::string &out) {
    const auto status = load(static_cast<std::uint32_t>(number / block_rows));
    if (!status.ok()) return status;
    if (number % block_rows >= rows_.size()) return damaged();
    out = rows_[static_cast<std::size_t>(number % block_rows)];
    return Status::Ok();
}

void BitmapRows::keep(const BitmapRows &also) {
    for (auto it = numbered.begin(); it != numbered.end();) {
        const auto other = also.numbered.find(it->first);
        if (other == also.numbered.end()) {
            it = numbered.erase(it);
            continue;
        }
        for (std::size_t i = 0; i < it->second.size(); ++i) it->second[i] &= other->second[i];
        ++it;
    }
    std::erase_if(others, [&](const auto &row) { return !also.others.contains(row); });
}

void BitmapRows::add(const BitmapRows &also) {
    for (const auto &[number, block] : also.numbered) {
        auto &mine = numbered[number];
        for (std::size_t i = 0; i < block.size(); ++i) mine[i] |= block[i];
    }
    others.insert(also.others.begin(), also.others.end());
}

Status read_bitmap(const MvccStore &store, const MvccTransaction &tx, const std::string &root, const Value &value,
                   RowNumbers &numbers, BitmapRows &out) {
    out = {};
    const auto wanted = bitmap_value(value);
    const auto prefix = root + "v" + text_of(wanted);
    bool done = false;
    auto status = keys::visit_prefix(store, tx, prefix, done, [&](MvccRow &&entry, bool &) -> Status {
        if (entry.key.size() != prefix.size() + 4U) return damaged();
        const auto number = read_number(std::string_view(entry.key).substr(prefix.size()));
        if (!decode(entry.value, out.numbered[number])) return damaged();
        return statement_limits.charge(sizeof(Block));
    });
    if (!status.ok()) return status;
    const auto changes = root + "d";
    return keys::visit_prefix(store, tx, changes, done, [&](MvccRow &&entry, bool &) -> Status {
        auto row = entry.key.substr(changes.size());
        std::optional<std::uint64_t> number;
        auto found = numbers.find(row, number);
        if (!found.ok()) return found;
        const bool is = entry.value == wanted;
        if (!number) {
            if (!is) return found;
            found = statement_limits.charge(row.size() + 64U);
            out.others.insert(std::move(row));
            return found;
        }
        const auto block = static_cast<std::uint32_t>(*number / block_rows);
        const auto bit = std::uint64_t{1} << (*number % 64U);
        const auto word = static_cast<std::size_t>(*number % block_rows / 64U);
        if (is) {
            out.numbered[block][word] |= bit;
        } else if (const auto it = out.numbered.find(block); it != out.numbered.end()) {
            it->second[word] &= ~bit;
        }
        return found;
    });
}

Status rows_of(const BitmapRows &rows, RowNumbers &numbers, std::vector<std::string> &out) {
    for (const auto &[number, block] : rows.numbered) {
        for (std::size_t w = 0; w < block.size(); ++w) {
            for (auto word = block[w]; word != 0U; word &= word - 1U) {
                auto status = numbers.row(std::uint64_t{number} * block_rows + w * 64U + static_cast<unsigned>(std::countr_zero(word)), out.emplace_back());
                if (status.ok()) status = statement_limits.charge(sizeof(std::string) + out.back().size());
                if (!status.ok()) return status;
            }
        }
    }
    const auto middle = static_cast<std::ptrdiff_t>(out.size());
    out.insert(out.end(), rows.others.begin(), rows.others.end());
    std::inplace_merge(out.begin(), out.begin() + middle, out.end());
    return Status::Ok();
}

Status count_changes(const MvccStore &store, const MvccTransaction &tx, const std::string &root, std::size_t limit, std::size_t &out) {
    bool done = false;
    out = 0;
    return keys::visit_prefix(store, tx, root + "d", done, [&](MvccRow &&, bool &stop) {
        stop = ++out >= limit;
        return Status::Ok();
    });
}

// ---- Full text ----

Status find_geometry(const MvccStore &store, const MvccTransaction &tx, const std::string &root, const geometry::Search &search,
                     std::set<std::string> &out) {
    out.clear();
    const auto read = [&](const std::string &start) {
        bool done = false;
        return keys::visit_prefix(store, tx, start, done, [&](MvccRow &&entry, bool &) -> Status {
            if (entry.key == root) return Status::Ok(); // The mark of a complete index
            std::string row(entry.value.begin(), entry.value.end());
            const auto status = statement_limits.charge(64U + row.size());
            out.insert(std::move(row));
            return status;
        });
    };
    for (const auto &square : search.within) {
        const auto status = read(root + square);
        if (!status.ok()) return status;
    }
    for (const auto &square : search.around) {
        const auto status = read(root + square + "/");
        if (!status.ok()) return status;
    }
    return Status::Ok();
}

Status find_text(const MvccStore &store, const MvccTransaction &tx, const std::string &root, const text_search::Query &query,
                 std::set<std::string> &out) {
    out.clear();
    using Places = std::unordered_map<std::string, std::vector<std::uint32_t>>; // By row
    std::vector<std::optional<Places>> known(query.terms.size());
    const auto load = [&](std::size_t number) -> Status {
        if (known[number]) return Status::Ok();
        const auto &term = query.terms[number];
        auto &places = known[number].emplace();
        const auto read = [&](const std::string &start) {
            bool done = false;
            return keys::visit_prefix(store, tx, root + "w" + start, done, [&](MvccRow &&entry, bool &) -> Status {
                const auto end = entry.key.find('\0', root.size());
                std::vector<std::uint32_t> list;
                if (end == std::string::npos || !read_places(entry.value, list)) return damaged();
                auto row = entry.key.substr(end + 1U);
                const auto status = statement_limits.charge(64U + row.size() + list.size() * sizeof(std::uint32_t));
                auto &all = places[std::move(row)];
                const auto middle = static_cast<std::ptrdiff_t>(all.size());
                all.insert(all.end(), list.begin(), list.end());
                std::inplace_merge(all.begin(), all.begin() + middle, all.end());
                return status;
            });
        };
        auto status = Status::Ok();
        if (term.prefix) status = read(term.start);
        if (status.ok() && (!term.prefix || !term.word.starts_with(term.start))) status = read(term.word + '\0');
        return status;
    };
    for (const auto &group : query.groups) {
        std::optional<std::set<std::string>> rows;
        for (const auto &phrase : group) {
            if (phrase.excluded) continue;
            for (const auto term : phrase.terms) {
                const auto status = load(term);
                if (!status.ok()) return status;
            }
            std::set<std::string> found;
            for (const auto &[row, places] : *known[phrase.terms.front()]) {
                if (rows && !rows->contains(row)) continue;
                text_search::Places all;
                all.terms.resize(query.terms.size());
                bool complete = true, unsure = false;
                for (const auto term : phrase.terms) {
                    const auto it = known[term]->find(row);
                    complete = complete && it != known[term]->end();
                    if (!complete) break;
                    all.terms[term] = it->second;
                    unsure = unsure || it->second.size() >= max_places;
                }
                if (complete && (unsure || text_search::count(phrase, all) > 0U)) found.insert(row);
            }
            rows = std::move(found);
        }
        if (rows) out.merge(*rows);
    }
    return Status::Ok();
}

// ---- Vectors ----

namespace {

// The lists of the last few indexes. Their numbers are large, and an id never means others.
Status read_lists(const MvccStore &store, const MvccTransaction &tx, const std::string &root, std::shared_ptr<const vectors::Lists> &out) {
    constexpr std::size_t most = 16U;
    static std::mutex mu;
    static std::deque<std::shared_ptr<const vectors::Lists>> last;
    bool found = false;
    Bytes mark;
    auto status = store.get(tx, root, &found, &mark);
    if (!status.ok()) return status;
    auto lists = std::make_shared<vectors::Lists>();
    std::size_t pos = 1;
    std::uint32_t count = 0;
    if (!found || mark.size() < 2U || !lists->read(mark, pos, count) || pos != mark.size()) return damaged();
    {
        const std::lock_guard lock(mu);
        const auto it = std::ranges::find_if(last, [&](const auto &one) { return one->id() == lists->id(); });
        if (it != last.end()) {
            out = *it;
            return status;
        }
    }
    for (std::uint32_t i = 0; i < count; ++i) {
        Bytes bytes;
        vectors::Vector center;
        status = store.get(tx, root + "c" + number_key(i), &found, &bytes);
        if (!status.ok()) return status;
        if (!found || !vectors::read(bytes, center) || center.size() != lists->dimensions()) return damaged();
        lists->add_center(center);
    }
    out = std::move(lists);
    const std::lock_guard lock(mu);
    last.push_front(out);
    if (last.size() > most) last.pop_back();
    return status;
}

} // namespace

Status load_lists(const MvccStore &store, const MvccTransaction &tx, Target &index) {
    return index.kind != IndexKind::Vector || index.lists ? Status::Ok() : read_lists(store, tx, index.root, index.lists);
}

Status find_vectors(const MvccStore &store, const MvccTransaction &tx, const std::string &root, const vectors::Vector &wanted, std::size_t first,
                    const std::function<Status(std::string &&row, bool &done)> &visit) {
    std::shared_ptr<const vectors::Lists> lists;
    auto status = read_lists(store, tx, root, lists);
    if (!status.ok()) return status;
    auto query = wanted;
    if (query.size() != lists->dimensions()) return error(UGARIT_ERR_INVALID_ARG, "The vector does not have the size of the index");
    if (!lists->prepare(query)) return status;
    const auto order = lists->nearest_first(query);
    std::vector<std::pair<float, std::string>> known; // Those that were not visited yet
    std::size_t next = 0, seen = 0;
    vectors::Vector vector;
    bool done = false;
    for (std::size_t rows = std::max<std::size_t>(first, 1U); !done; rows = rows > SIZE_MAX / 4U ? SIZE_MAX : rows * 4U) {
        const auto enough = lists->enough(rows);
        for (; next < order.size() && (next < enough || seen + known.size() < rows); ++next) {
            const auto prefix = root + "l" + number_key(order[next]);
            bool stop = false;
            status = keys::visit_prefix(store, tx, prefix, stop, [&](MvccRow &&entry, bool &) -> Status {
                if (!vectors::read(entry.value, vector) || vector.size() != query.size()) return damaged();
                const auto charged = statement_limits.charge(sizeof(known.front()) + entry.key.size());
                known.emplace_back(lists->between(query, vector), entry.key.substr(prefix.size()));
                return charged.ok() ? statement_limits.check() : charged;
            });
            if (!status.ok()) return status;
        }
        const auto now = std::min(known.size(), rows - std::min(rows, seen));
        const auto middle = known.begin() + static_cast<std::ptrdiff_t>(now);
        std::partial_sort(known.begin(), middle, known.end());
        for (auto it = known.begin(); it != middle && !done; ++it) {
            status = statement_limits.check();
            if (status.ok()) status = visit(std::move(it->second), done);
            if (!status.ok()) return status;
        }
        seen += now;
        known.erase(known.begin(), middle);
        if (next == order.size() && known.empty()) break;
    }
    return status;
}

Status train(std::vector<Target> &indexes, const std::function<Status(const VisitRow &)> &visit_rows) {
    constexpr std::size_t most_rows = 20'000U, most_numbers = 16U * 1024U * 1024U;
    struct Sample {
        Target *index;
        std::size_t dimensions = 0;
        std::vector<float> vectors{};
        std::uint64_t rows = 0, state = 0x2545F4914F6CDD1DULL;
    };
    std::vector<Sample> samples;
    for (auto &index : indexes) if (index.kind == IndexKind::Vector) samples.push_back({&index});
    if (samples.empty()) return Status::Ok();
    auto status = visit_rows([&](const std::string &, const std::vector<Value> &cells) -> Status {
        for (auto &sample : samples) {
            const auto *text = std::get_if<std::string>(&cells[sample.index->columns.front()]);
            if (!text) continue;
            vectors::Vector vector;
            const auto read = vectors::parse(*text, vector);
            if (!read.ok()) return read;
            if (sample.dimensions == 0U) sample.dimensions = vector.size();
            if (vector.size() != sample.dimensions) return error(UGARIT_ERR_INVALID_ARG, "A vector index needs vectors of the same size");
            if (!vectors::Lists::prepare(sample.index->distance, vector)) continue;
            // Each row has the same chance to be in the sample.
            const auto most = std::min(most_rows, most_numbers / sample.dimensions);
            const auto kept = sample.vectors.size() / sample.dimensions;
            const auto number = sample.rows++;
            if (kept < most) {
                const auto charged = statement_limits.charge(sample.dimensions * sizeof(float));
                if (!charged.ok()) return charged;
                sample.vectors.insert(sample.vectors.end(), vector.begin(), vector.end());
                continue;
            }
            sample.state ^= sample.state << 13U;
            sample.state ^= sample.state >> 7U;
            sample.state ^= sample.state << 17U;
            if (const auto place = sample.state % (number + 1U); place < most) std::ranges::copy(vector, sample.vectors.begin() + static_cast<std::ptrdiff_t>(place * sample.dimensions));
        }
        return statement_limits.check();
    });
    for (auto &sample : samples) {
        auto lists = std::make_shared<vectors::Lists>();
        if (status.ok() && sample.dimensions == 0U) sample.dimensions = sample.index->dimensions;
        if (status.ok()) status = vectors::Lists::make(sample.index->distance, sample.dimensions, std::move(sample.vectors), sample.rows, *lists);
        if (!status.ok()) return status;
        sample.index->lists = std::move(lists);
    }
    return status;
}

// ---- Building and checking ----

Builder::Builder(MvccStore &store, std::vector<Target> indexes, std::optional<std::string> new_numbers, RowNumbers *known)
    : store_(store), indexes_(std::move(indexes)), bitmaps_(indexes_.size()), new_numbers_(std::move(new_numbers)), known_(known) {}

Status Builder::put(MvccTransaction &tx, const std::string &key, const Bytes &value) {
    bytes_ += key.size() + value.size();
    return store_.put(tx, key, value);
}

Status Builder::claim(const MvccTransaction &tx, const Target &index, const std::string &key, std::size_t row_bytes) {
    if (!index.unique) return Status::Ok();
    bool found = false;
    if (index.in_catalog && index.columnar) {
        std::vector<MvccRow> other;
        const auto status = store_.scan_prefix_page(tx, std::string_view(key).substr(0, key.size() - row_bytes), {}, 1U, &other);
        if (!status.ok()) return status;
        found = !other.empty();
    } else {
        Bytes ignored;
        const auto status = store_.get(tx, key, &found, &ignored);
        if (!status.ok()) return status;
    }
    return found ? error(UGARIT_ERR_ALREADY_EXISTS, "Duplicate value for unique index " + index.name) : Status::Ok();
}

Status Builder::write_block(MvccTransaction &tx) {
    for (std::size_t i = 0; i < indexes_.size(); ++i) {
        for (const auto &[value, block] : bitmaps_[i]) {
            const auto status = put(tx, indexes_[i].root + "v" + value + number_key(block_), encode(block));
            if (!status.ok()) return status;
        }
        bitmaps_[i].clear();
    }
    if (!new_numbers_ || rows_.empty()) return Status::Ok();
    return put(tx, *new_numbers_ + number_key(block_), std::exchange(rows_, {}));
}

Status Builder::add(MvccTransaction &tx, const std::string &row, const std::vector<Value> &cells) {
    std::optional<std::uint64_t> number;
    if (new_numbers_) {
        if (count_ != 0U && row <= last_) return error(UGARIT_ERR_CORRUPTION, "The rows of the table are not in order");
        last_ = row;
        number = count_++;
    } else if (known_ != nullptr) {
        const auto status = known_->find(row, number);
        if (!status.ok()) return status;
    }
    if (number && *number / block_rows != block_) {
        const auto status = write_block(tx);
        if (!status.ok()) return status;
        block_ = static_cast<std::uint32_t>(*number / block_rows);
    }
    if (new_numbers_) {
        if (rows_.empty()) firsts_.push_back(row);
        bytes::write_str(rows_, row);
    }
    for (std::size_t i = 0; i < indexes_.size(); ++i) {
        const auto &index = indexes_[i];
        auto status = Status::Ok();
        if (index.kind == IndexKind::Bitmap) {
            const auto value = bitmap_value(cells[index.columns.front()]);
            if (value.empty()) continue;
            if (number) bitmaps_[i][text_of(value)][*number % block_rows / 64U] |= std::uint64_t{1} << (*number % 64U);
            else status = put(tx, index.root + "d" + row, value);
        } else {
            status = entries(index, row, cells, [&](std::string &&key, Bytes &&value) {
                const auto free = claim(tx, index, key, row.size());
                return free.ok() ? put(tx, key, value) : free;
            });
        }
        if (!status.ok()) return status;
    }
    return Status::Ok();
}

Status Builder::finish(MvccTransaction &tx) {
    auto status = write_block(tx);
    if (status.ok() && new_numbers_) {
        Bytes bytes;
        bytes::write_u32(bytes, static_cast<std::uint32_t>(firsts_.size()));
        for (const auto &first : firsts_) bytes::write_str(bytes, first);
        status = put(tx, *new_numbers_, bytes);
    }
    for (const auto &index : indexes_) {
        if (!status.ok() || index.in_catalog) continue;
        Bytes mark{1};
        if (index.kind == IndexKind::Vector) {
            index.lists->write(mark);
            for (std::uint32_t i = 0; i < index.lists->count() && status.ok(); ++i) {
                Bytes center;
                vectors::write(center, index.lists->center(i));
                status = put(tx, index.root + "c" + number_key(i), center);
            }
        }
        if (status.ok()) status = put(tx, index.root, mark);
    }
    return status;
}

namespace {

// Only rows and their places in the bitmaps, so that every bit is looked at once
Status check_bitmap(const MvccStore &store, const MvccTransaction &tx, const Target &index, const std::string &numbers_root,
                    const std::function<Status(const VisitRow &)> &visit_rows, Checked &out) {
    RowNumbers numbers(store, tx, numbers_root);
    auto status = numbers.open();
    if (!status.ok()) return status;
    std::map<std::uint32_t, std::vector<std::uint32_t>> stored; // For each number one more than the value in values
    std::unordered_map<std::string, std::uint32_t> values;
    const auto prefix = index.root + "v";
    bool done = false;
    status = keys::visit_prefix(store, tx, prefix, done, [&](MvccRow &&entry, bool &) -> Status {
        Block block{};
        if (entry.key.size() < prefix.size() + 4U || !decode(entry.value, block)) return damaged();
        const auto split = entry.key.size() - 4U;
        const auto value = values.emplace(entry.key.substr(prefix.size(), split - prefix.size()), static_cast<std::uint32_t>(values.size() + 1U)).first->second;
        auto &row = stored[read_number(std::string_view(entry.key).substr(split))];
        if (row.empty()) {
            row.resize(block_rows);
            const auto charged = statement_limits.charge(block_rows * sizeof(std::uint32_t));
            if (!charged.ok()) return charged;
        }
        for (std::uint32_t i = 0; i < block_rows; ++i) {
            if (((block[i / 64U] >> (i % 64U)) & 1U) == 0U) continue;
            ++out.entries;
            if (row[i] != 0U) ++out.extra; // A row cannot have two values.
            else row[i] = value;
        }
        return Status::Ok();
    });
    std::map<std::string, Bytes> changes;
    const auto changed = index.root + "d";
    if (status.ok()) status = keys::visit_prefix(store, tx, changed, done, [&](MvccRow &&entry, bool &) -> Status {
        auto row = entry.key.substr(changed.size());
        std::optional<std::uint64_t> number;
        auto found = numbers.find(row, number);
        if (!found.ok()) return found;
        if (number) {
            const auto block = stored.find(static_cast<std::uint32_t>(*number / block_rows));
            if (block != stored.end() && std::exchange(block->second[*number % block_rows], 0U) != 0U) --out.entries;
        }
        if (entry.value.empty()) return found;
        ++out.entries;
        found = statement_limits.charge(row.size() + entry.value.size() + 96U);
        changes.emplace_hint(changes.end(), std::move(row), std::move(entry.value));
        return found;
    });
    if (!status.ok()) return status;
    std::uint64_t right = 0;
    status = visit_rows([&](const std::string &row, const std::vector<Value> &cells) -> Status {
        const auto value = bitmap_value(cells[index.columns.front()]);
        if (value.empty()) return Status::Ok();
        bool good = false;
        if (const auto change = changes.find(row); change != changes.end()) {
            good = change->second == value;
        } else {
            std::optional<std::uint64_t> number;
            const auto found = numbers.find(row, number);
            if (!found.ok()) return found;
            const auto known = values.find(text_of(value));
            const auto block = number ? stored.find(static_cast<std::uint32_t>(*number / block_rows)) : stored.end();
            good = known != values.end() && block != stored.end() && block->second[*number % block_rows] == known->second;
        }
        if (good) ++right;
        else ++out.missing;
        return Status::Ok();
    });
    out.extra = std::max(out.extra, out.entries - right);
    return status;
}

} // namespace

Status check(const MvccStore &store, const MvccTransaction &tx, const Target &target, const std::string &numbers_root,
             const std::function<Status(const VisitRow &)> &visit_rows, Checked &out) {
    out = {};
    if (target.kind == IndexKind::Bitmap) return check_bitmap(store, tx, target, numbers_root, visit_rows, out);
    auto index = target;
    auto status = load_lists(store, tx, index);
    if (!status.ok()) return status;
    std::uint64_t right = 0;
    status = visit_rows([&](const std::string &row, const std::vector<Value> &cells) {
        return entries(index, row, cells, [&](std::string &&key, Bytes &&value) {
            bool found = false;
            Bytes stored;
            const auto read = store.get(tx, key, &found, &stored);
            if (!read.ok()) return read;
            if (found && stored == value) ++right;
            else ++out.missing;
            return read;
        });
    });
    if (!status.ok()) return status;
    bool done = false;
    status = keys::visit_prefix(store, tx, index.root, done, [&](MvccRow &&entry, bool &) {
        const bool center = index.kind == IndexKind::Vector && entry.key.starts_with(index.root + "c");
        if (entry.key != index.root && !center) ++out.entries;
        return Status::Ok();
    });
    out.extra = out.entries - std::min(out.entries, right);
    return status;
}

} // namespace ugarit::framework::indexes

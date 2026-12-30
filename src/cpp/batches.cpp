#include "ugarit/framework/batches.hpp"

#include "ugarit/framework/decimal.hpp"
#include "ugarit/framework/text_functions.hpp"
#include "ugarit/framework/cpu_features.h"

#include <algorithm>
#include <atomic>
#include <bit>
#include <cmath>
#include <limits>
#include <utility>

namespace ugarit::framework::batches {

namespace {

bool has_avx2() {
    static const bool known = [] {
        ugarit_cpu_features_t features{};
        return ugarit_cpu_detect(&features) == UGARIT_OK && features.has_avx2 != 0U && features.osxsave_verified != 0U;
    }();
    return known;
}

std::atomic<bool> batches_on{true};
std::atomic<bool> avx2_on{true};

#define UGARIT_INLINE inline __attribute__((always_inline))
#if defined(__x86_64__)
#define UGARIT_AVX2 __attribute__((target("avx2")))
#else
#define UGARIT_AVX2
#endif

// Each loop exists twice, compiled for every processor and for AVX2. Both are the same
// code without tolerance for rounding, so they give the same results.
template <typename Loop, typename... Args>
UGARIT_AVX2 void with_avx2(Args... args) { Loop::run(args...); }
template <typename Loop, typename... Args>
void loop(Args... args) {
    if (avx2()) with_avx2<Loop>(args...);
    else Loop::run(args...);
}

template <typename T, BinaryOp op>
struct CompareLoop {
    // As compare_values does it: what is neither less nor greater is equal, also NaN.
    UGARIT_INLINE static void run(const T *a, const T *b, std::size_t rows, std::uint8_t *out) {
        for (std::size_t i = 0; i < rows; ++i) {
            if constexpr (op == BinaryOp::Eq) out[i] = static_cast<std::uint8_t>(!(a[i] < b[i]) & !(a[i] > b[i]));
            else if constexpr (op == BinaryOp::Ne) out[i] = static_cast<std::uint8_t>((a[i] < b[i]) | (a[i] > b[i]));
            else if constexpr (op == BinaryOp::Lt) out[i] = a[i] < b[i];
            else if constexpr (op == BinaryOp::Le) out[i] = !(a[i] > b[i]);
            else if constexpr (op == BinaryOp::Gt) out[i] = a[i] > b[i];
            else out[i] = !(a[i] < b[i]);
        }
    }
};

template <typename T>
bool compare_columns(BinaryOp op, const T *a, const T *b, std::size_t rows, std::uint8_t *out) {
    switch (op) {
    case BinaryOp::Eq: loop<CompareLoop<T, BinaryOp::Eq>>(a, b, rows, out); return true;
    case BinaryOp::Ne: loop<CompareLoop<T, BinaryOp::Ne>>(a, b, rows, out); return true;
    case BinaryOp::Lt: loop<CompareLoop<T, BinaryOp::Lt>>(a, b, rows, out); return true;
    case BinaryOp::Le: loop<CompareLoop<T, BinaryOp::Le>>(a, b, rows, out); return true;
    case BinaryOp::Gt: loop<CompareLoop<T, BinaryOp::Gt>>(a, b, rows, out); return true;
    case BinaryOp::Ge: loop<CompareLoop<T, BinaryOp::Ge>>(a, b, rows, out); return true;
    default: return false;
    }
}

struct ToRealLoop {
    UGARIT_INLINE static void run(const std::int64_t *from, std::size_t rows, double *out) {
        for (std::size_t i = 0; i < rows; ++i) out[i] = static_cast<double>(from[i]);
    }
};

template <BinaryOp op>
struct RealLoop {
    UGARIT_INLINE static void run(const double *a, const double *b, std::size_t rows, double *out) {
        for (std::size_t i = 0; i < rows; ++i) {
            if constexpr (op == BinaryOp::Add) out[i] = a[i] + b[i];
            else if constexpr (op == BinaryOp::Sub) out[i] = a[i] - b[i];
            else if constexpr (op == BinaryOp::Mul) out[i] = a[i] * b[i];
            else out[i] = a[i] / b[i];
        }
    }
};

// wrong is not 0 afterwards when a used result does not fit.
template <BinaryOp op>
struct WholeLoop {
    UGARIT_INLINE static void run(const std::int64_t *a, const std::int64_t *b, const std::uint8_t *used, std::size_t rows, std::int64_t *out,
                                  std::uint64_t *wrong) {
        std::uint64_t over = 0;
        for (std::size_t i = 0; i < rows; ++i) {
            const auto x = static_cast<std::uint64_t>(a[i]), y = static_cast<std::uint64_t>(b[i]);
            const std::uint64_t sum = op == BinaryOp::Add ? x + y : x - y;
            const std::uint64_t differs = op == BinaryOp::Add ? (x ^ sum) & (y ^ sum) : (x ^ y) & (x ^ sum);
            over |= (differs >> 63U) & used[i];
            out[i] = static_cast<std::int64_t>(sum);
        }
        *wrong = over;
    }
};

struct AndLoop {
    UGARIT_INLINE static void run(const std::uint8_t *a, const std::uint8_t *b, std::size_t rows, std::uint8_t *out) {
        for (std::size_t i = 0; i < rows; ++i) out[i] = a[i] & b[i];
    }
};
struct AndNotLoop {
    UGARIT_INLINE static void run(const std::uint8_t *a, const std::uint8_t *not_b, std::size_t rows, std::uint8_t *out) {
        for (std::size_t i = 0; i < rows; ++i) out[i] = a[i] & (not_b[i] ^ 1U);
    }
};
struct CountLoop {
    UGARIT_INLINE static void run(const std::uint8_t *used, std::size_t rows, std::uint64_t *out) {
        std::uint64_t count = 0;
        for (std::size_t i = 0; i < rows; ++i) count += used[i];
        *out = count;
    }
};
struct SumLoop {
    UGARIT_INLINE static void run(const std::int64_t *values, const std::uint8_t *used, std::size_t rows, WholeSum *out) {
        std::uint64_t low = 0, count = 0;
        std::int64_t high = 0;
        for (std::size_t i = 0; i < rows; ++i) {
            const std::uint64_t all = 0U - static_cast<std::uint64_t>(used[i]);
            const std::uint64_t value = static_cast<std::uint64_t>(values[i]) & all;
            low += value & 0xFFFFFFFFU;
            high += static_cast<std::int64_t>(value) >> 32;
            count += used[i];
        }
        *out = {low, high, count};
    }
};
struct BoundsLoop {
    UGARIT_INLINE static void run(const std::int64_t *values, const std::uint8_t *used, std::size_t rows, std::int64_t *low, std::int64_t *high) {
        std::int64_t least = std::numeric_limits<std::int64_t>::max(), most = std::numeric_limits<std::int64_t>::min();
        for (std::size_t i = 0; i < rows; ++i) {
            const std::int64_t for_least = used[i] != 0U ? values[i] : std::numeric_limits<std::int64_t>::max();
            const std::int64_t for_most = used[i] != 0U ? values[i] : std::numeric_limits<std::int64_t>::min();
            least = for_least < least ? for_least : least;
            most = for_most > most ? for_most : most;
        }
        *low = least;
        *high = most;
    }
};

UGARIT_INLINE std::uint64_t mix(std::uint64_t value) {
    value = (value ^ (value >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    value = (value ^ (value >> 27U)) * 0x94D049BB133111EBULL;
    return value ^ (value >> 31U);
}
struct HashLoop {
    UGARIT_INLINE static void run(const std::int64_t *values, std::size_t rows, std::uint64_t *out) {
        for (std::size_t i = 0; i < rows; ++i) out[i] = mix(static_cast<std::uint64_t>(values[i]) + 0x9E3779B97F4A7C15ULL);
    }
};
struct JoinLoop {
    UGARIT_INLINE static void run(const std::uint64_t *next, std::size_t rows, std::uint64_t *so_far) {
        for (std::size_t i = 0; i < rows; ++i) so_far[i] = join_hashes(so_far[i], next[i]);
    }
};

constexpr std::uint64_t null_hash = 0x6A09E667F3BCC909ULL;
std::uint64_t hash_whole(std::int64_t value) { return mix(static_cast<std::uint64_t>(value) + 0x9E3779B97F4A7C15ULL); }
std::uint64_t hash_bool(bool value) { return value ? 0xBB67AE8584CAA73BULL : 0x3C6EF372FE94F82BULL; }
std::uint64_t hash_text(std::string_view value) { return mix(std::hash<std::string_view>{}(value)); }
bool is_whole(double value) { return std::fabs(value) <= 9007199254740992.0 && value == std::trunc(value); }
std::uint64_t hash_real(double value) {
    return is_whole(value) ? hash_whole(static_cast<std::int64_t>(value)) : mix(std::bit_cast<std::uint64_t>(value) + 0x510E527FADE682D1ULL);
}
bool same_real(double a, double b) { return a == b || std::bit_cast<std::uint64_t>(a) == std::bit_cast<std::uint64_t>(b); }
bool same_mixed(std::int64_t a, double b) { return is_whole(b) && static_cast<std::int64_t>(b) == a; }

} // namespace

void set_enabled(bool on) { batches_on = on; }
bool enabled() { return batches_on; }
void set_avx2(bool on) { avx2_on = on; }
bool avx2() { return avx2_on.load(std::memory_order_relaxed) && has_avx2(); }

// ---- Vector ----

void Vector::start(Kind of, std::size_t count) {
    kind = of;
    scale = 0U;
    rows = count;
    nulls.clear();
    owned.clear();
    switch (of) {
    case Kind::Null: break;
    case Kind::Bool: truth.assign(count, 0U); break;
    case Kind::Whole:
    case Kind::Decimal: whole.assign(count, 0); break;
    case Kind::Real: real.assign(count, 0.0); break;
    case Kind::Text: text.assign(count, {}); break;
    }
}

Value Vector::at(std::size_t row) const {
    if (null(row)) return std::monostate{};
    switch (kind) {
    case Kind::Bool: return truth[row] != 0U;
    case Kind::Whole: return whole[row];
    case Kind::Real: return real[row];
    case Kind::Text: return std::string(text[row]);
    case Kind::Decimal: return decimal::format_decimal(whole[row], scale);
    case Kind::Null: break;
    }
    return std::monostate{};
}

bool Vector::take(std::vector<Value> &&values, const std::uint8_t *on) {
    std::size_t type = 0;
    for (std::size_t i = 0; i < values.size(); ++i) {
        if ((on != nullptr && on[i] == 0U) || values[i].index() == 0U) continue;
        if (type != 0U && type != values[i].index()) return false;
        type = values[i].index();
    }
    constexpr std::array<Kind, 5> kinds{Kind::Null, Kind::Bool, Kind::Whole, Kind::Real, Kind::Text};
    start(kinds[type], values.size());
    if (type == 0U) return true;
    if (type == 4U) owned.resize(values.size());
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (on != nullptr && on[i] == 0U) continue;
        auto &value = values[i];
        switch (value.index()) {
        case 0: set_null(i); break;
        case 1: truth[i] = std::get<bool>(value) ? 1U : 0U; break;
        case 2: whole[i] = std::get<std::int64_t>(value); break;
        case 3: real[i] = std::get<double>(value); break;
        default:
            owned[i] = std::move(std::get<std::string>(value));
            text[i] = owned[i];
        }
    }
    return true;
}

// ---- Batch and its columns ----

std::size_t Batch::count() const { return static_cast<std::size_t>(count_used(data(on), on.size())); }

const Vector *Batch::column(std::size_t number) {
    auto &column = loaded_[number];
    if (!column.tried) {
        column.tried = true;
        column.good = columns_.load(number, column.values);
    }
    return column.good ? &column.values : nullptr;
}

Value Batch::at(std::size_t column, std::size_t row) {
    return loaded_[column].good ? loaded_[column].values.at(row) : columns_.at(column, row);
}

Row Batch::row(std::size_t row) {
    Row out;
    out.reserve(width());
    for (std::size_t c = 0; c < width(); ++c) out.push_back(at(c, row));
    return out;
}

namespace {

// Texts stay where they are.
template <typename Get>
bool collect(std::size_t rows, const Get &get, Vector &out) {
    std::size_t type = 0;
    for (std::size_t i = 0; i < rows && type == 0U; ++i) {
        if (const Value *value = get(i)) type = value->index();
    }
    constexpr std::array<Kind, 5> kinds{Kind::Null, Kind::Bool, Kind::Whole, Kind::Real, Kind::Text};
    out.start(kinds[type], rows);
    if (type == 0U) return true;
    for (std::size_t i = 0; i < rows; ++i) {
        const Value *value = get(i);
        if (value == nullptr || value->index() == 0U) {
            out.set_null(i);
            continue;
        }
        if (value->index() != type) return false;
        switch (type) {
        case 1: out.truth[i] = *std::get_if<bool>(value) ? 1U : 0U; break;
        case 2: out.whole[i] = *std::get_if<std::int64_t>(value); break;
        case 3: out.real[i] = *std::get_if<double>(value); break;
        default: out.text[i] = *std::get_if<std::string>(value);
        }
    }
    return true;
}

} // namespace

bool RowColumns::load(std::size_t column, Vector &out) {
    return collect(count_, [&](std::size_t i) { return &rows_[i][column]; }, out);
}

bool JoinedColumns::load(std::size_t column, Vector &out) {
    const bool left = column < left_width_;
    const auto &side = left ? left_ : right_;
    const auto inner = left ? column : column - left_width_;
    const auto &places = *side.places;
    if (side.batch != nullptr) {
        const auto *from = side.batch->column(inner);
        if (from == nullptr) return false;
        gather(*from, places, out);
        return true;
    }
    return collect(places.size(), [&](std::size_t i) { return places[i] == none ? nullptr : &(*side.rows)[places[i]][inner]; }, out);
}

Value JoinedColumns::at(std::size_t column, std::size_t row) {
    const bool left = column < left_width_;
    const auto &side = left ? left_ : right_;
    const auto inner = left ? column : column - left_width_;
    const auto place = (*side.places)[row];
    if (place == none) return std::monostate{};
    return side.batch != nullptr ? side.batch->at(inner, place) : (*side.rows)[place][inner];
}

bool OrderedColumns::load(std::size_t column, Vector &out) {
    const auto *from = batch_.column(places_[column]);
    if (from == nullptr) return false;
    out = *from;
    if (!out.owned.empty()) { // Short texts are inside their strings.
        for (std::size_t i = 0; i < out.rows; ++i) {
            if (!out.null(i)) out.text[i] = from->text[i].data() == from->owned[i].data() ? std::string_view(out.owned[i]) : from->text[i];
        }
    }
    return true;
}

void gather(const Vector &from, const std::vector<std::uint32_t> &places, Vector &out) {
    const auto rows = places.size();
    out.start(from.kind, rows);
    out.scale = from.scale;
    if (from.kind == Kind::Null) return;
    for (std::size_t i = 0; i < rows; ++i) {
        if (places[i] == JoinedColumns::none || from.null(places[i])) out.set_null(i);
    }
    const auto copy = [&](const auto &source, auto &to) {
        for (std::size_t i = 0; i < rows; ++i) {
            if (places[i] != JoinedColumns::none) to[i] = source[places[i]];
        }
    };
    switch (from.kind) {
    case Kind::Bool: copy(from.truth, out.truth); break;
    case Kind::Whole:
    case Kind::Decimal: copy(from.whole, out.whole); break;
    case Kind::Real: copy(from.real, out.real); break;
    case Kind::Text: copy(from.text, out.text); break;
    case Kind::Null: break;
    }
}

void filter(const Vector &values, const Filter &filter, Mask &on) {
    const auto keep = [&](const auto &test) {
        for (std::size_t i = 0; i < on.size(); ++i) {
            if (on[i] != 0U && (values.null(i) || !test(i))) on[i] = 0U;
        }
    };
    if (values.kind == Kind::Whole && std::holds_alternative<std::int64_t>(filter.value)) {
        const std::vector<std::int64_t> wanted(values.rows, std::get<std::int64_t>(filter.value));
        Mask good(values.rows);
        if (!compare_columns(filter.op, values.whole.data(), wanted.data(), values.rows, good.data())) return;
        loop<AndLoop>(data(on), data(good), on.size(), on.data());
        if (!values.nulls.empty()) loop<AndNotLoop>(data(on), data(values.nulls), on.size(), on.data());
    } else if (values.kind == Kind::Text && std::holds_alternative<std::string>(filter.value)) {
        const std::string_view wanted = std::get<std::string>(filter.value);
        keep([&](std::size_t i) { return compares(values.text[i] <=> wanted, filter.op); });
    } else {
        keep([&](std::size_t i) { return filter(values.at(i)); });
    }
}

// ---- Keys and sums ----

std::uint64_t hash_of(const Value &value) {
    switch (value.index()) {
    case 1: return hash_bool(std::get<bool>(value));
    case 2: return hash_whole(std::get<std::int64_t>(value));
    case 3: return hash_real(std::get<double>(value));
    case 4: return hash_text(std::get<std::string>(value));
    default: return null_hash;
    }
}

bool same_value(const Value &a, const Value &b) {
    if (a.index() == b.index()) {
        const auto *real = std::get_if<double>(&a);
        return real != nullptr ? same_real(*real, std::get<double>(b)) : a == b;
    }
    if (a.index() == 2U && b.index() == 3U) return same_mixed(std::get<std::int64_t>(a), std::get<double>(b));
    return a.index() == 3U && b.index() == 2U && same_mixed(std::get<std::int64_t>(b), std::get<double>(a));
}

bool same_value(const Vector &values, std::size_t row, const Value &b) {
    if (values.null(row)) return b.index() == 0U;
    switch (values.kind) {
    case Kind::Whole:
        if (const auto *whole = std::get_if<std::int64_t>(&b)) return *whole == values.whole[row];
        return b.index() == 3U && same_mixed(values.whole[row], std::get<double>(b));
    case Kind::Text: {
        const auto *text = std::get_if<std::string>(&b);
        return text != nullptr && *text == values.text[row];
    }
    default: return same_value(values.at(row), b);
    }
}

void hash_all(const Vector &values, std::vector<std::uint64_t> &out) {
    out.resize(values.rows);
    switch (values.kind) {
    case Kind::Null: std::fill(out.begin(), out.end(), null_hash); return;
    case Kind::Whole: loop<HashLoop>(values.whole.data(), values.rows, out.data()); break;
    case Kind::Bool:
        for (std::size_t i = 0; i < values.rows; ++i) out[i] = hash_bool(values.truth[i] != 0U);
        break;
    case Kind::Real:
        for (std::size_t i = 0; i < values.rows; ++i) out[i] = hash_real(values.real[i]);
        break;
    case Kind::Text:
        for (std::size_t i = 0; i < values.rows; ++i) out[i] = hash_text(values.text[i]);
        break;
    case Kind::Decimal:
        for (std::size_t i = 0; i < values.rows; ++i) out[i] = hash_of(values.at(i));
        break;
    }
    for (std::size_t i = 0; i < values.nulls.size(); ++i) {
        if (values.nulls[i] != 0U) out[i] = null_hash;
    }
}

void join_all(const std::vector<std::uint64_t> &next, std::vector<std::uint64_t> &so_far) {
    loop<JoinLoop>(next.data(), next.size(), so_far.data());
}

WholeSum sum_whole(const std::int64_t *values, const std::uint8_t *used, std::size_t count) {
    WholeSum out;
    loop<SumLoop>(values, used, count, &out);
    return out;
}

std::uint64_t count_used(const std::uint8_t *used, std::size_t count) {
    std::uint64_t out = 0;
    loop<CountLoop>(used, count, &out);
    return out;
}

void bounds_whole(const std::int64_t *values, const std::uint8_t *used, std::size_t count, std::int64_t &low, std::int64_t &high) {
    loop<BoundsLoop>(values, used, count, &low, &high);
}

void used_rows(const Vector &values, const Mask &on, Mask &used) {
    used.assign(on.begin(), on.end());
    if (values.kind == Kind::Null) std::fill(used.begin(), used.end(), std::uint8_t{0});
    else if (!values.nulls.empty()) loop<AndNotLoop>(data(used), data(values.nulls), used.size(), used.data());
}

void HashTable::add(std::uint64_t hash, std::uint32_t entry) {
    const auto put = [](std::vector<Slot> &slots, const Slot &slot) {
        std::size_t at = slot.hash & (slots.size() - 1U);
        while (slots[at].entry != none) at = (at + 1U) & (slots.size() - 1U);
        slots[at] = slot;
    };
    if (2U * (used_ + 1U) > slots_.size()) {
        std::vector<Slot> larger(std::max<std::size_t>(16U, 2U * slots_.size()));
        for (const auto &slot : slots_) {
            if (slot.entry != none) put(larger, slot);
        }
        slots_ = std::move(larger);
    }
    put(slots_, {hash, entry});
    ++used_;
}

bool to_decimal(const Vector &values, std::uint8_t scale, const std::uint8_t *on, std::vector<std::int64_t> &out) {
    constexpr unsigned precision = 18U;
    out.assign(values.rows, 0);
    if (values.kind == Kind::Null) return true;
    if (values.kind == Kind::Bool || scale > precision) return false;
    const auto limit = static_cast<std::int64_t>(decimal::pow10_i128(static_cast<std::uint8_t>(precision - scale)));
    const auto factor = static_cast<std::int64_t>(decimal::pow10_i128(scale));
    for (std::size_t i = 0; i < values.rows; ++i) {
        if (on[i] == 0U || values.null(i)) continue;
        if (values.kind == Kind::Whole && scale < precision && values.whole[i] > -limit && values.whole[i] < limit) {
            out[i] = values.whole[i] * factor;
            continue;
        }
        if (values.kind == Kind::Decimal && values.scale == scale && values.whole[i] > -limit * factor && values.whole[i] < limit * factor) {
            out[i] = values.whole[i];
            continue;
        }
        if (values.kind == Kind::Text) {
            // -123.45, with few enough digits
            const auto text = values.text[i];
            const bool negative = !text.empty() && text.front() == '-';
            std::int64_t number = 0;
            std::size_t digits = 0, after = 0;
            bool point = false, plain = text.size() <= precision;
            for (std::size_t c = negative ? 1U : 0U; c < text.size() && plain; ++c) {
                if (text[c] == '.' && !point) {
                    point = true;
                    continue;
                }
                plain = text[c] >= '0' && text[c] <= '9';
                number = number * 10 + (text[c] - '0');
                ++digits;
                after += point ? 1U : 0U;
            }
            if (plain && digits > 0U && after <= scale && digits - after + scale <= precision) {
                for (; after < scale; ++after) number *= 10;
                out[i] = negative ? -number : number;
                continue;
            }
        }
        decimal::i128 number = 0;
        if (!decimal::parse_decimal(values.at(i), precision, scale, number).ok()) return false;
        out[i] = static_cast<std::int64_t>(number);
    }
    return true;
}

// ---- Loops over columns ----

void and_all(const std::uint8_t *a, const std::uint8_t *b, std::size_t rows, std::uint8_t *out) { loop<AndLoop>(a, b, rows, out); }
void and_not_all(const std::uint8_t *a, const std::uint8_t *not_b, std::size_t rows, std::uint8_t *out) { loop<AndNotLoop>(a, not_b, rows, out); }
void to_real_all(const std::int64_t *from, std::size_t rows, double *out) { loop<ToRealLoop>(from, rows, out); }

bool compare_all(BinaryOp op, const std::int64_t *a, const std::int64_t *b, std::size_t rows, std::uint8_t *out) { return compare_columns(op, a, b, rows, out); }
bool compare_all(BinaryOp op, const double *a, const double *b, std::size_t rows, std::uint8_t *out) { return compare_columns(op, a, b, rows, out); }
bool compare_all(BinaryOp op, const std::uint8_t *a, const std::uint8_t *b, std::size_t rows, std::uint8_t *out) { return compare_columns(op, a, b, rows, out); }

void calculate_all(BinaryOp op, const double *a, const double *b, std::size_t rows, double *out) {
    switch (op) {
    case BinaryOp::Add: loop<RealLoop<BinaryOp::Add>>(a, b, rows, out); break;
    case BinaryOp::Sub: loop<RealLoop<BinaryOp::Sub>>(a, b, rows, out); break;
    case BinaryOp::Mul: loop<RealLoop<BinaryOp::Mul>>(a, b, rows, out); break;
    default: loop<RealLoop<BinaryOp::Div>>(a, b, rows, out); break;
    }
}

bool calculate_all(BinaryOp op, const std::int64_t *a, const std::int64_t *b, const std::uint8_t *used, std::size_t rows, std::int64_t *out) {
    std::uint64_t wrong = 0;
    if (op == BinaryOp::Add) loop<WholeLoop<BinaryOp::Add>>(a, b, used, rows, out, &wrong);
    else loop<WholeLoop<BinaryOp::Sub>>(a, b, used, rows, out, &wrong);
    return wrong == 0U;
}

} // namespace ugarit::framework::batches

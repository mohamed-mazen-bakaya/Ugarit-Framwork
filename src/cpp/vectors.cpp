#include "ugarit/framework/vectors.hpp"

#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/statement_limits.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <cmath>
#include <limits>
#include <numeric>

namespace ugarit::framework::vectors {
namespace {

Status invalid(std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, std::move(message)); }

// Sums in lanes, so that the compiler can use the wide registers of every processor
constexpr std::size_t lanes = 16U;

template <typename Part>
float sum(std::span<const float> a, std::span<const float> b, const Part &part) {
    std::array<float, lanes> sums{};
    const std::size_t whole = a.size() / lanes * lanes;
    for (std::size_t i = 0; i < whole; i += lanes) {
        for (std::size_t j = 0; j < lanes; ++j) sums[j] += part(a[i + j], b[i + j]);
    }
    float out = 0.0F;
    for (std::size_t i = whole; i < a.size(); ++i) out += part(a[i], b[i]);
    for (const float one : sums) out += one;
    return out;
}
float product(std::span<const float> a, std::span<const float> b) {
    return sum(a, b, [](float x, float y) { return x * y; });
}
float square(std::span<const float> a, std::span<const float> b) {
    return sum(a, b, [](float x, float y) { return (x - y) * (x - y); });
}

// The same everywhere, unlike the distributions of the standard library
struct Random {
    std::uint64_t state = 0x9E3779B97F4A7C15ULL;
    std::uint64_t below(std::uint64_t end) {
        state ^= state << 13U;
        state ^= state >> 7U;
        state ^= state << 17U;
        return state % end;
    }
};

constexpr std::array<Function, 6> functions{{{"to_vector", ColumnType::TEXT}, {"cosine_distance", ColumnType::DOUBLE}, {"inner_product", ColumnType::DOUBLE}, {"l2_distance", ColumnType::DOUBLE}, {"vector_dims", ColumnType::INT64}, {"vector_norm", ColumnType::DOUBLE}}};

std::string upper(std::string_view name) {
    std::string out(name);
    for (char &c : out) if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    return out;
}

// What a query looks for is the same for all rows.
const Vector *known(std::size_t place, const std::string &text, Status &status) {
    thread_local std::array<std::pair<std::string, Vector>, 2> last;
    auto &[from, vector] = last[place];
    if (vector.empty() || from != text) {
        vector.clear();
        status = parse(text, vector);
        if (!status.ok()) {
            vector.clear();
            return nullptr;
        }
        from = text;
    }
    return &vector;
}

} // namespace

Status parse(std::string_view text, Vector &out) {
    out.clear();
    const auto space = [&] {
        while (!text.empty() && (text.front() == ' ' || text.front() == '\t' || text.front() == '\n' || text.front() == '\r')) text.remove_prefix(1U);
    };
    const auto wrong = [] { return invalid("Expected a vector such as [1,2.5,-3]"); };
    space();
    if (!text.starts_with('[')) return wrong();
    do {
        text.remove_prefix(1U);
        space();
        float number = 0.0F;
        const auto read = std::from_chars(text.data(), text.data() + text.size(), number);
        if (read.ec == std::errc::result_out_of_range) return invalid("A number of the vector is too large or too small");
        if (read.ec != std::errc{}) return wrong();
        if (!std::isfinite(number)) return invalid("A vector has only finite numbers");
        if (out.size() == max_dimensions) return invalid("A vector has at most " + std::to_string(max_dimensions) + " numbers");
        out.push_back(number + 0.0F); // Without the sign of -0
        text.remove_prefix(static_cast<std::size_t>(read.ptr - text.data()));
        space();
    } while (text.starts_with(','));
    if (!text.starts_with(']')) return wrong();
    text.remove_prefix(1U);
    space();
    return text.empty() ? Status::Ok() : wrong();
}

std::string to_text(std::span<const float> vector) {
    std::string out = "[";
    std::array<char, 32> number{};
    for (const float one : vector) {
        if (out.size() > 1U) out += ',';
        out.append(number.data(), std::to_chars(number.data(), number.data() + number.size(), one).ptr);
    }
    return out + "]";
}

Status normalize(std::string_view text, std::size_t dimensions, std::string &out) {
    Vector vector;
    const auto status = parse(text, vector);
    if (!status.ok()) return status;
    if (dimensions != 0U && vector.size() != dimensions) return invalid("The vector has " + std::to_string(vector.size()) + " numbers, and the type takes " + std::to_string(dimensions));
    out = to_text(vector);
    return status;
}

std::optional<Distance> find_distance(std::string_view name) {
    if (name == "cosine") return Distance::Cosine;
    if (name == "l2") return Distance::L2;
    return std::nullopt;
}

std::string_view name_of(Distance distance) { return distance == Distance::Cosine ? "cosine" : "l2"; }

std::optional<Distance> distance_of(std::string_view function) {
    return function.ends_with("_distance") ? find_distance(function.substr(0U, function.size() - std::string_view("_distance").size())) : std::nullopt;
}

const Function *find_function(std::string_view name) {
    const auto found = std::ranges::find(functions, name, &Function::name);
    return found != functions.end() ? &*found : nullptr;
}

Status call(std::string_view name, const std::vector<Value> &args, Value &out) {
    out = std::monostate{};
    if (name == "to_vector") {
        const auto *text = args.empty() ? nullptr : std::get_if<std::string>(&args[0]);
        const auto *size = args.size() == 2U ? std::get_if<std::int64_t>(&args[1]) : nullptr;
        if (args.empty() || args.size() > 2U || (args.size() == 2U && (size == nullptr || *size < 0))) return invalid("TO_VECTOR takes a text such as [1,2.5,-3], and its size");
        if (std::holds_alternative<std::monostate>(args[0])) return Status::Ok();
        std::string vector;
        const auto status = text != nullptr ? normalize(*text, size != nullptr ? static_cast<std::size_t>(*size) : 0U, vector) : invalid("Expected a vector such as [1,2.5,-3]");
        if (status.ok()) out = std::move(vector);
        return status;
    }
    const std::size_t count = name.starts_with("vector_") ? 1U : 2U;
    if (args.size() != count) return invalid(upper(name) + " takes " + std::to_string(count) + (count == 1U ? " argument" : " arguments"));
    if (std::ranges::any_of(args, [](const Value &value) { return std::holds_alternative<std::monostate>(value); })) return Status::Ok();
    std::array<const Vector *, 2> vectors{};
    for (std::size_t i = 0; i < count; ++i) {
        const auto *text = std::get_if<std::string>(&args[i]);
        auto status = Status::Ok();
        if (text == nullptr) return invalid(upper(name) + " takes a vector such as [1,2.5,-3]");
        vectors[i] = known(i, *text, status);
        if (!status.ok()) return status;
    }
    const auto &a = *vectors[0];
    if (name == "vector_dims") {
        out = static_cast<std::int64_t>(a.size());
        return Status::Ok();
    }
    const auto &b = count == 2U ? *vectors[1] : a;
    if (a.size() != b.size()) return invalid(upper(name) + " takes two vectors of the same size, not " + std::to_string(a.size()) + " and " + std::to_string(b.size()));
    double both = 0.0, ours = 0.0, theirs = 0.0, apart = 0.0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        const double x = a[i], y = b[i];
        both += x * y;
        ours += x * x;
        theirs += y * y;
        apart += (x - y) * (x - y);
    }
    if (name == "vector_norm") out = std::sqrt(ours);
    else if (name == "inner_product") out = both;
    else if (name == "l2_distance") out = std::sqrt(apart);
    else if (ours > 0.0 && theirs > 0.0) out = 1.0 - std::clamp(both / (std::sqrt(ours) * std::sqrt(theirs)), -1.0, 1.0);
    return Status::Ok();
}

// ---- Index ----

bool Lists::prepare(Distance distance, Vector &vector) {
    if (distance == Distance::L2) return true;
    double length = 0.0;
    for (const float one : vector) length += static_cast<double>(one) * one;
    if (!(length > 0.0)) return false;
    length = std::sqrt(length);
    for (float &one : vector) one = static_cast<float>(one / length);
    return true;
}

float Lists::between(std::span<const float> a, std::span<const float> b) const { return distance_ == Distance::Cosine ? 1.0F - product(a, b) : square(a, b); }

std::uint32_t Lists::list_of(std::span<const float> vector) const {
    std::uint32_t best = 0;
    float least = std::numeric_limits<float>::infinity();
    for (std::uint32_t i = 0; i < count(); ++i) {
        const float distance = between(vector, center(i));
        if (distance < least) {
            least = distance;
            best = i;
        }
    }
    return best;
}

std::vector<std::uint32_t> Lists::nearest_first(std::span<const float> vector) const {
    std::vector<std::pair<float, std::uint32_t>> all;
    for (std::uint32_t i = 0; i < count(); ++i) all.emplace_back(between(vector, center(i)), i);
    std::ranges::sort(all);
    std::vector<std::uint32_t> out;
    for (const auto &one : all) out.push_back(one.second);
    return out;
}

std::uint32_t Lists::enough(std::uint64_t rows) const {
    for (const auto &[many, lists] : enough_) if (rows <= many) return lists;
    return count();
}

Status Lists::make(Distance distance, std::size_t dimensions, std::vector<float> sample, std::uint64_t rows, Lists &out) {
    constexpr std::uint64_t few = 512U; // A search reads so many at once anyway.
    constexpr std::uint32_t most_lists = 1024U;
    constexpr int rounds = 8;
    constexpr double wanted = 0.98; // Of the nearest rows
    constexpr std::size_t searches = 100U;
    if (dimensions == 0U || dimensions > max_dimensions || sample.size() % dimensions != 0U) return invalid("Wrong size of the vectors");
    out = {};
    out.distance_ = distance;
    out.dimensions_ = dimensions;
    std::array<std::uint8_t, 16> id{};
    if (ugarit_crypto_random_bytes(id.data(), id.size()) != UGARIT_OK) return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "No random numbers");
    out.id_.assign(id.begin(), id.end());
    const std::size_t known = sample.size() / dimensions;
    const auto vector = [&](std::size_t i) { return std::span<const float>(sample).subspan(i * dimensions, dimensions); };
    const auto lists = rows <= few || known <= few ? std::size_t{1} : std::min<std::size_t>({static_cast<std::size_t>(std::sqrt(static_cast<double>(rows))), most_lists, known / 8U});
    if (lists == 1U) {
        out.centers_.assign(dimensions, 0.0F);
        return Status::Ok();
    }
    Random random;
    std::vector<std::size_t> places(known);
    std::iota(places.begin(), places.end(), std::size_t{0});
    for (std::size_t i = 0; i < known; ++i) std::swap(places[i], places[i + random.below(known - i)]);
    for (std::size_t i = 0; i < lists; ++i) out.add_center(vector(places[i]));

    std::vector<std::uint32_t> list(known);
    for (int round = 0; round <= rounds; ++round) {
        for (std::size_t i = 0; i < known; ++i) {
            const auto status = (i & 63U) == 0U ? statement_limits.check_now() : Status::Ok();
            if (!status.ok()) return status;
            list[i] = out.list_of(vector(i));
        }
        if (round == rounds) break;
        std::vector<double> sums(lists * dimensions);
        std::vector<std::size_t> members(lists);
        for (std::size_t i = 0; i < known; ++i) {
            ++members[list[i]];
            const auto one = vector(i);
            for (std::size_t d = 0; d < dimensions; ++d) sums[list[i] * dimensions + d] += one[d];
        }
        out.centers_.clear();
        for (std::size_t c = 0; c < lists; ++c) {
            Vector center(dimensions);
            for (std::size_t d = 0; d < dimensions; ++d) center[d] = members[c] == 0U ? 0.0F : static_cast<float>(sums[c * dimensions + d] / static_cast<double>(members[c]));
            // An empty list begins again at some vector.
            if (members[c] == 0U || !prepare(distance, center)) {
                const auto other = vector(random.below(known));
                center.assign(other.begin(), other.end());
            }
            out.add_center(center);
        }
    }

    // Searches for vectors of the sample, once in all of it: in which list, counted from the nearest one, is each of the nearest rows?
    std::vector<std::size_t> depths;
    for (std::size_t depth = 10U; depth <= known / 4U; depth *= 4U) depths.push_back(depth);
    std::vector<std::vector<std::uint64_t>> found(depths.size(), std::vector<std::uint64_t>(lists));
    const auto tries = std::min(searches, known);
    for (std::size_t i = 0; i < tries; ++i) {
        const auto status = statement_limits.check_now();
        if (!status.ok()) return status;
        const auto query = places[known - 1U - i];
        std::vector<std::pair<float, std::size_t>> all;
        for (std::size_t other = 0; other < known; ++other) if (other != query) all.emplace_back(out.between(vector(query), vector(other)), other);
        const auto deepest = std::min(depths.back(), all.size());
        std::partial_sort(all.begin(), all.begin() + static_cast<std::ptrdiff_t>(deepest), all.end());
        const auto order = out.nearest_first(vector(query));
        std::vector<std::size_t> rank(lists);
        for (std::size_t place = 0; place < lists; ++place) rank[order[place]] = place;
        for (std::size_t d = 0; d < depths.size(); ++d) {
            for (std::size_t n = 0; n < std::min(depths[d], all.size()); ++n) ++found[d][rank[list[all[n].second]]];
        }
    }
    const double scale = static_cast<double>(std::max<std::uint64_t>(rows, known)) / static_cast<double>(known);
    std::uint32_t last = 2U;
    for (std::size_t d = 0; d < depths.size(); ++d) {
        const auto total = std::accumulate(found[d].begin(), found[d].end(), std::uint64_t{0});
        std::uint64_t reached = 0;
        std::uint32_t needed = 0;
        while (needed < lists && static_cast<double>(reached) < wanted * static_cast<double>(total)) reached += found[d][needed++];
        last = std::min(std::max(last, needed + 1U), static_cast<std::uint32_t>(lists));
        out.enough_.emplace_back(static_cast<std::uint64_t>(static_cast<double>(depths[d]) * scale), last);
    }
    return Status::Ok();
}

void Lists::write(bytes::Bytes &out) const {
    out.push_back(static_cast<std::uint8_t>(distance_));
    bytes::write_str(out, id_);
    bytes::write_u32(out, static_cast<std::uint32_t>(dimensions_));
    bytes::write_u32(out, count());
    bytes::write_u32(out, static_cast<std::uint32_t>(enough_.size()));
    for (const auto &[rows, lists] : enough_) {
        bytes::write_u64(out, rows);
        bytes::write_u32(out, lists);
    }
}

bool Lists::read(const bytes::Bytes &in, std::size_t &pos, std::uint32_t &count) {
    std::uint32_t dimensions = 0, depths = 0;
    if (pos >= in.size() || in[pos] > static_cast<std::uint8_t>(Distance::L2)) return false;
    distance_ = static_cast<Distance>(in[pos++]);
    if (!bytes::read_str(in, pos, id_) || !bytes::read_u32(in, pos, dimensions) || !bytes::read_u32(in, pos, count) || !bytes::read_u32(in, pos, depths)) return false;
    if (dimensions == 0U || dimensions > max_dimensions || count == 0U || depths > in.size()) return false;
    dimensions_ = dimensions;
    centers_.clear();
    enough_.resize(depths);
    for (auto &[rows, lists] : enough_) {
        if (!bytes::read_u64(in, pos, rows) || !bytes::read_u32(in, pos, lists)) return false;
    }
    return true;
}

void write(bytes::Bytes &out, std::span<const float> vector) {
    out.reserve(out.size() + vector.size() * 4U);
    for (const float one : vector) bytes::write_u32(out, std::bit_cast<std::uint32_t>(one));
}

bool read(const bytes::Bytes &in, Vector &out) {
    if (in.size() % 4U != 0U) return false;
    out.resize(in.size() / 4U);
    std::size_t pos = 0;
    for (float &one : out) {
        std::uint32_t bits = 0;
        if (!bytes::read_u32(in, pos, bits)) return false;
        one = std::bit_cast<float>(bits);
    }
    return true;
}

} // namespace ugarit::framework::vectors

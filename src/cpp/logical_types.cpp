#include "ugarit/framework/logical_types.hpp"

#include "ugarit/framework/decimal.hpp"
#include "ugarit/framework/geometry.hpp"
#include "ugarit/framework/json.hpp"
#include "ugarit/framework/times.hpp"
#include "ugarit/framework/vectors.hpp"
#include "ugarit/framework/xml.hpp"

namespace ugarit::framework {

Status normalize(LogicalType type, std::uint8_t precision, std::uint8_t scale, const Value &in, Value &out) {
    if (std::holds_alternative<std::monostate>(in)) {
        out = std::monostate{};
        return Status::Ok();
    }
    switch (type) {
    case LogicalType::Native:
        out = in;
        return Status::Ok();
    case LogicalType::Decimal: {
        decimal::i128 scaled = 0;
        auto st = decimal::parse_decimal(in, precision, scale, scaled);
        if (!st.ok()) return st;
        out = decimal::format_decimal(scaled, scale);
        return Status::Ok();
    }
    case LogicalType::Date:
        return times::normalize_date(in, out);
    case LogicalType::Timestamp:
        return times::normalize_timestamp(in, out);
    case LogicalType::Geometry: {
        const auto *text = std::get_if<std::string>(&in);
        if (!text) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "GEOMETRY takes a text such as POINT(1 2)");
        std::string shape;
        const auto status = geometry::normalize(*text, shape);
        if (status.ok()) out = std::move(shape);
        return status;
    }
    case LogicalType::Xml: {
        const auto *text = std::get_if<std::string>(&in);
        if (!text) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "XML takes a text");
        const auto status = xml::check(*text, false);
        if (status.ok()) out = in;
        return status;
    }
    case LogicalType::Vector: {
        const auto *text = std::get_if<std::string>(&in);
        if (!text) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "VECTOR takes a text such as [1,2.5,-3]");
        std::string vector;
        const auto status = vectors::normalize(*text, vector_size(precision, scale), vector);
        if (status.ok()) out = std::move(vector);
        return status;
    }
    case LogicalType::Json: {
        const auto *text = std::get_if<std::string>(&in);
        std::string document;
        if (!text) json::add_value(document, in, false);
        else if (const auto status = json::normalize(*text, document); !status.ok()) return status;
        out = std::move(document);
        return Status::Ok();
    }
    }
    out = in;
    return Status::Ok();
}

} // namespace ugarit::framework

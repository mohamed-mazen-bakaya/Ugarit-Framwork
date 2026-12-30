#include "ugarit/framework/models.hpp"

#include "ugarit/framework/bytes.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/json.hpp"
#include "ugarit/framework/statement_limits.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <functional>
#include <limits>

namespace ugarit::framework::models {
namespace {

using onnx::Tensor;
using onnx::Type;

constexpr std::uint8_t format = 1;

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, StatusDetail::NONE, std::move(message)); }
Status refuse(std::string message) { return error(UGARIT_ERR_INVALID_ARG, std::move(message)); }
Status corruption() { return error(UGARIT_ERR_CORRUPTION, "Damaged entry of a model"); }

bool is_real(Type type) { return type == Type::Float || type == Type::Double; }

ColumnType column_type(Type type) {
    switch (type) {
    case Type::Int32: case Type::Int64: return ColumnType::INT64;
    case Type::Bool: return ColumnType::BOOL;
    case Type::String: return ColumnType::TEXT;
    default: return ColumnType::DOUBLE;
    }
}

Status port_of(const onnx::Slot &slot, bool input, Port &out) {
    out = {slot.name, slot.type == Type::None ? Type::Float : slot.type, 1U, slot.dims.empty(), {}};
    for (std::size_t i = 0; i < slot.dims.size(); ++i) {
        const auto dim = slot.dims[i];
        if (i == 0U && (dim <= 1 || slot.dims.size() == 1U)) {
            if (dim > 1) out.count = static_cast<std::uint64_t>(dim);
            continue;
        }
        if (i == 0U) return refuse("The model takes " + std::to_string(dim) + " rows at once in " + slot.name + ". Export it for any number of rows");
        out.count = dim < 0 ? 0U : out.count * static_cast<std::uint64_t>(dim);
        if (out.count > 100'000U) return error(UGARIT_ERR_LIMIT_EXCEEDED, "The model has more than 100000 values for one row in " + slot.name);
    }
    if (!input && slot.type == Type::None) out.count = 0U; // The classes are only known after a run.
    return Status::Ok();
}

Tensor empty_input(const Port &port, std::vector<std::int64_t> dims, std::size_t count) {
    Tensor out;
    out.type = port.type;
    out.dims = port.scalar ? std::vector<std::int64_t>{} : std::move(dims);
    if (port.type == Type::Float) out.data = std::vector<float>(count);
    else if (port.type == Type::Double) out.data = std::vector<double>(count);
    else if (port.type == Type::String) out.data = std::vector<std::string>(count);
    else out.data = std::vector<std::int64_t>(count);
    return out;
}

// The sizes of one row. Only the size that is not known is given by the number of values.
std::vector<std::int64_t> dims_of(const onnx::Slot &slot, const Port &port, std::size_t count) {
    auto dims = slot.dims;
    if (dims.size() == 1U) return {static_cast<std::int64_t>(count)};
    if (!dims.empty()) dims[0] = 1;
    if (port.count != 0U) return dims;
    std::int64_t known = 1;
    for (const auto dim : dims) known *= dim < 0 ? 1 : dim;
    bool open = true;
    for (auto &dim : dims) {
        if (dim >= 0) continue;
        dim = open ? static_cast<std::int64_t>(count) / known : 1;
        open = false;
    }
    return dims;
}

double shortest(float value) { // 0.1 and not 0.10000000149
    if (!std::isfinite(value)) return static_cast<double>(value);
    std::array<char, 48> text{};
    const auto end = std::to_chars(text.data(), text.data() + text.size(), value).ptr;
    double out = 0.0;
    std::from_chars(text.data(), end, out);
    return out;
}

Value value_at(const Tensor &tensor, std::size_t i) {
    return std::visit([&](const auto &values) -> Value {
        using One = typename std::decay_t<decltype(values)>::value_type;
        if constexpr (std::is_same_v<One, float>) return std::isfinite(values[i]) ? Value{shortest(values[i])} : Value{};
        else if constexpr (std::is_same_v<One, double>) return std::isfinite(values[i]) ? Value{values[i]} : Value{};
        else if constexpr (std::is_same_v<One, std::int64_t>) return tensor.type == Type::Bool ? Value{values[i] != 0} : Value{values[i]};
        else return Value{values[i]};
    }, tensor.data);
}

Status number_of(const Value &value, const Port &port, double &out) {
    if (const auto *whole = std::get_if<std::int64_t>(&value)) out = static_cast<double>(*whole);
    else if (const auto *real = std::get_if<double>(&value)) out = *real;
    else if (const auto *flag = std::get_if<bool>(&value)) out = *flag ? 1.0 : 0.0;
    else {
        const auto *text = std::get_if<std::string>(&value); // DECIMAL values are texts.
        const auto result = std::from_chars(text->data(), text->data() + text->size(), out);
        if (text->empty() || result.ec != std::errc{} || result.ptr != text->data() + text->size()) return refuse("The input " + port.name + " of the model needs a number");
    }
    return Status::Ok();
}

// Missing: NULL in a value that must be there
Status set_input(const Port &port, bool trained_here, Tensor &to, std::size_t i, const Value &value, bool &missing) {
    const bool null = std::holds_alternative<std::monostate>(value);
    if (port.type == Type::String && null && trained_here) {
        std::get<std::vector<std::string>>(to.data)[i] = "\xff"; // No text of a table, so the model has never seen it.
        return Status::Ok();
    }
    if (port.type == Type::String) {
        missing = missing || null;
        if (null) return Status::Ok();
        const auto *text = std::get_if<std::string>(&value);
        if (text == nullptr) return refuse("The input " + port.name + " of the model needs a text");
        std::get<std::vector<std::string>>(to.data)[i] = *text;
        return Status::Ok();
    }
    if (is_real(port.type)) {
        auto number = std::numeric_limits<double>::quiet_NaN();
        const auto status = null ? Status::Ok() : number_of(value, port, number);
        if (!status.ok()) return status;
        if (port.type == Type::Double) std::get<std::vector<double>>(to.data)[i] = number;
        else std::get<std::vector<float>>(to.data)[i] = static_cast<float>(number);
        return Status::Ok();
    }
    missing = missing || null;
    if (null) return Status::Ok();
    auto &place = std::get<std::vector<std::int64_t>>(to.data)[i];
    if (const auto *whole = std::get_if<std::int64_t>(&value)) place = *whole;
    else {
        double number = 0.0;
        const auto status = number_of(value, port, number);
        if (!status.ok()) return status;
        if (number != std::trunc(number) || std::fabs(number) > 9007199254740992.0) return refuse("The input " + port.name + " of the model needs a whole number");
        place = static_cast<std::int64_t>(number);
    }
    if (port.type == Type::Bool) place = place != 0 ? 1 : 0;
    else if (port.type == Type::Int32 && (place < std::numeric_limits<std::int32_t>::min() || place > std::numeric_limits<std::int32_t>::max())) return refuse("The input " + port.name + " of the model needs a smaller number");
    return Status::Ok();
}

} // namespace

onnx::Limits limits_now() {
    onnx::Limits out;
    if (statement_limits.max_memory != 0U) out.memory = std::min(out.memory, statement_limits.max_memory);
    out.check = [] { return statement_limits.check_now(); };
    return out;
}

Bytes encode(const Entry &entry) {
    Bytes out{format};
    bytes::write_u64(out, entry.number);
    bytes::write_u64(out, entry.size);
    bytes::write_str(out, entry.hash);
    for (const auto *ports : {&entry.inputs, &entry.outputs}) {
        bytes::write_u32(out, static_cast<std::uint32_t>(ports->size()));
        for (const auto &port : *ports) {
            bytes::write_str(out, port.name);
            out.push_back(static_cast<std::uint8_t>(port.type));
            bytes::write_u64(out, port.count);
            out.push_back(port.scalar ? 1U : 0U);
            bytes::write_u32(out, static_cast<std::uint32_t>(port.labels.size()));
            for (const auto &label : port.labels) bytes::write_str(out, label);
        }
    }
    return out;
}

Status decode(const Bytes &data, Entry &out) {
    std::size_t at = 1;
    if (data.empty() || data[0] != format || !bytes::read_u64(data, at, out.number) || !bytes::read_u64(data, at, out.size) || !bytes::read_str(data, at, out.hash)) return corruption();
    const auto byte = [&](std::uint8_t &to) {
        if (at == data.size()) return false;
        to = data[at++];
        return true;
    };
    for (auto *ports : {&out.inputs, &out.outputs}) {
        std::uint32_t count = 0;
        if (!bytes::read_u32(data, at, count) || count > data.size()) return corruption();
        ports->assign(count, {});
        for (auto &port : *ports) {
            std::uint8_t type = 0, scalar = 0;
            std::uint32_t labels = 0;
            if (!bytes::read_str(data, at, port.name) || !byte(type) || !bytes::read_u64(data, at, port.count) || !byte(scalar) || !bytes::read_u32(data, at, labels) || labels > data.size()) return corruption();
            port.type = static_cast<Type>(type);
            port.scalar = scalar != 0U;
            port.labels.resize(labels);
            for (auto &label : port.labels) {
                if (!bytes::read_str(data, at, label)) return corruption();
            }
        }
    }
    return at == data.size() && !out.inputs.empty() && !out.outputs.empty() ? Status::Ok() : corruption();
}

Status describe(std::span<const std::uint8_t> file, Entry &entry) {
    if (file.size() > max_file_bytes) return error(UGARIT_ERR_LIMIT_EXCEEDED, "A model can have at most " + std::to_string(max_file_bytes / 1024U / 1024U) + " MiB");
    entry = {};
    const auto limits = limits_now();
    std::shared_ptr<const onnx::Model> model;
    auto status = onnx::Model::load(file, limits, model);
    if (!status.ok()) return status;
    for (const auto &slot : model->inputs()) {
        status = port_of(slot, true, entry.inputs.emplace_back());
        if (!status.ok()) return status;
    }
    for (const auto &slot : model->outputs()) {
        status = port_of(slot, false, entry.outputs.emplace_back());
        if (!status.ok()) return status;
    }
    const bool open = std::any_of(entry.inputs.begin(), entry.inputs.end(), [](const auto &port) { return port.count == 0U; });
    if (open && entry.inputs.size() > 1U) return refuse("The model has several inputs, and one of them has no fixed number of values");
    // A run with zeros shows how many values the outputs have. Some models refuse them.
    for (std::size_t o = 0; o < entry.outputs.size() && !open; ++o) {
        std::vector<Tensor> inputs;
        for (std::size_t i = 0; i < entry.inputs.size(); ++i) {
            const auto count = static_cast<std::size_t>(entry.inputs[i].count);
            inputs.push_back(empty_input(entry.inputs[i], dims_of(model->inputs()[i], entry.inputs[i], count), count));
        }
        Tensor result;
        status = model->run(std::move(inputs), o, limits, result);
        if (status.code == UGARIT_ERR_LIMIT_EXCEEDED) return status;
        if (!status.ok()) continue;
        entry.outputs[o].type = result.type;
        entry.outputs[o].count = result.size();
        if (result.labels) entry.outputs[o].labels = *result.labels;
    }

    std::array<std::uint8_t, 32> hash{};
    if (ugarit_crypto_sha256(file.data(), file.size(), hash.data()) != UGARIT_OK) return error(UGARIT_ERR_IO, "The hash of the model could not be calculated");
    entry.hash.assign(hash.begin(), hash.end());
    entry.size = file.size();
    return Status::Ok();
}

std::string to_text(const std::vector<Port> &ports) {
    std::string out;
    for (const auto &port : ports) {
        out += (out.empty() ? "" : ", ") + port.name + " " + std::string(onnx::name_of(port.type));
        if (port.count != 1U) out += "[" + (port.count == 0U ? std::string{} : std::to_string(port.count)) + "]";
        if (port.labels.empty()) continue;
        out += " (";
        for (std::size_t i = 0; i < port.labels.size() && i < 20U; ++i) out += (i == 0U ? "" : ", ") + port.labels[i];
        out += port.labels.size() > 20U ? ", ...)" : ")";
    }
    return out;
}

std::shared_ptr<const onnx::Model> Cache::find(const std::string &hash) {
    const std::lock_guard lock(mu_);
    const auto known = std::find_if(models_.begin(), models_.end(), [&](const auto &model) { return model.first == hash; });
    if (known == models_.end()) return nullptr;
    models_.splice(models_.begin(), models_, known);
    return known->second;
}

void Cache::add(const std::string &hash, std::shared_ptr<const onnx::Model> model) {
    const std::lock_guard lock(mu_);
    if (std::any_of(models_.begin(), models_.end(), [&](const auto &known) { return known.first == hash; })) return;
    bytes_ += model->bytes();
    models_.emplace_front(hash, std::move(model));
    while (bytes_ > max_bytes && models_.size() > 1U) {
        bytes_ -= models_.back().second->bytes();
        models_.pop_back();
    }
}

Status output_of(const Entry &entry, const Value &name, std::size_t &out) {
    out = 0;
    if (std::holds_alternative<std::monostate>(name)) return Status::Ok();
    const auto *text = std::get_if<std::string>(&name);
    for (; text != nullptr && out < entry.outputs.size(); ++out) {
        if (entry.outputs[out].name == *text) return Status::Ok();
    }
    return refuse("The model has no output with this name. It has " + to_text(entry.outputs));
}

ColumnType type_of(const Entry &entry, std::size_t output, bool one_value) {
    return one_value || entry.outputs[output].count == 1U ? column_type(entry.outputs[output].type) : ColumnType::TEXT;
}

Status predict(const Entry &entry, const onnx::Model &model, std::size_t output, const Value *place, const std::vector<Value> &given, Value &out) {
    if (output >= entry.outputs.size()) return refuse("The model has no such output");
    auto status = Status::Ok();
    std::uint64_t needed = 0;
    for (const auto &port : entry.inputs) needed += port.count;
    const bool open = entry.inputs.size() == 1U && entry.inputs[0].count == 0U;
    // One JSON array can have all values, such as those of a picture.
    std::vector<Value> unpacked;
    const auto *list = given.size() == 1U && needed != 1U ? std::get_if<std::string>(&given[0]) : nullptr;
    if (list != nullptr && list->starts_with('[')) {
        json::Node node;
        if (!json::parse(*list, node)) return refuse("The values of the model are no JSON array");
        const std::function<bool(const json::Node &)> add = [&](const json::Node &one) {
            using Kind = json::Node::Kind;
            if (one.kind == Kind::Array) return std::all_of(one.arr.begin(), one.arr.end(), add);
            if (one.kind == Kind::Object) return false;
            unpacked.push_back(json::to_value(&one));
            return true;
        };
        if (!add(node)) return refuse("The JSON array for the model can only have numbers, texts and arrays");
    }
    const auto &inputs = unpacked.empty() ? given : unpacked;
    if (open ? inputs.empty() : inputs.size() != needed) {
        return refuse("The model needs " + (open ? std::string("values") : std::to_string(needed) + " values") + " behind USING: " + to_text(entry.inputs));
    }
    std::vector<Tensor> tensors;
    bool missing = false;
    std::size_t next = 0;
    for (std::size_t p = 0; p < entry.inputs.size(); ++p) {
        const auto &port = entry.inputs[p];
        const auto count = open ? inputs.size() : static_cast<std::size_t>(port.count);
        tensors.push_back(empty_input(port, dims_of(model.inputs()[p], port, count), count));
        for (std::size_t i = 0; i < count; ++i) {
            status = set_input(port, model.trained_here(), tensors.back(), i, inputs[next++], missing);
            if (!status.ok()) return status;
        }
    }
    out = Value{};
    if (missing) return Status::Ok();
    Tensor result;
    status = model.run(std::move(tensors), output, limits_now(), result);
    if (!status.ok()) return status;

    const auto &port = entry.outputs[output];
    if (result.data.index() != empty_input(port, {}, 0U).data.index()) return refuse("The output " + port.name + " has another type than the model says");
    if (place != nullptr && !std::holds_alternative<std::monostate>(*place)) {
        if (const auto *label = std::get_if<std::string>(place)) {
            if (!result.labels) return refuse("The values of " + port.name + " have no names. Use their positions from 1");
            const auto known = std::find(result.labels->begin(), result.labels->end(), *label);
            if (known == result.labels->end()) return refuse("The model has no class with this name. It has " + to_text({port}));
            out = value_at(result, static_cast<std::size_t>(known - result.labels->begin()));
            return Status::Ok();
        }
        const auto *position = std::get_if<std::int64_t>(place);
        if (position == nullptr || *position < 1 || static_cast<std::uint64_t>(*position) > result.size()) return refuse("The output " + port.name + " has the positions 1 to " + std::to_string(result.size()));
        out = value_at(result, static_cast<std::size_t>(*position - 1));
        return Status::Ok();
    }
    if (port.count == 1U) {
        if (result.size() != 1U) return refuse("The output " + port.name + " has " + std::to_string(result.size()) + " values for this row");
        out = value_at(result, 0U);
        return Status::Ok();
    }
    std::string text(1U, result.labels ? '{' : '[');
    for (std::size_t i = 0; i < result.size(); ++i) {
        if (i != 0U) text += ',';
        if (result.labels) text += json::quote((*result.labels)[i]) + ":";
        json::add_value(text, value_at(result, i), false);
    }
    out = text + (result.labels ? '}' : ']');
    return Status::Ok();
}

} // namespace ugarit::framework::models

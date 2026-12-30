#pragma once

// What a program knows of a trained model, and its use for one row of values. onnx.hpp runs the model.

#include "ugarit/framework/onnx.hpp"
#include "ugarit/framework/status.hpp"
#include "ugarit/framework/value.hpp"

#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace ugarit::framework::models {

using Bytes = std::vector<std::uint8_t>;

inline constexpr std::size_t max_file_bytes = 64U * 1024U * 1024U;

struct Port { // An input or an output
    std::string name;
    onnx::Type type = onnx::Type::None;
    std::uint64_t count = 0; // Values for one row. 0 = not known
    bool scalar = false;     // Without dimensions
    std::vector<std::string> labels; // The classes that the values of an output belong to
};
struct Entry {
    std::uint64_t number = 0; // For its owner
    std::uint64_t size = 0;
    std::string hash; // Of the file
    std::vector<Port> inputs, outputs;
};

// Reads the file of a model. The number stays 0.
[[nodiscard]] Status describe(std::span<const std::uint8_t> file, Entry &out);
[[nodiscard]] Bytes encode(const Entry &entry);
[[nodiscard]] Status decode(const Bytes &bytes, Entry &out);
[[nodiscard]] std::string to_text(const std::vector<Port> &ports);

// What the statement of this thread may use
[[nodiscard]] onnx::Limits limits_now();

// The models that were used last, for all sessions
class Cache {
public:
    [[nodiscard]] std::shared_ptr<const onnx::Model> find(const std::string &hash);
    void add(const std::string &hash, std::shared_ptr<const onnx::Model> model);

private:
    static constexpr std::size_t max_bytes = 256U * 1024U * 1024U;
    std::mutex mu_;
    std::list<std::pair<std::string, std::shared_ptr<const onnx::Model>>> models_; // The newest first
    std::size_t bytes_ = 0;
};

// The output with this name, or the first one for NULL
[[nodiscard]] Status output_of(const Entry &entry, const Value &name, std::size_t &out);
// The type of the result. Several values together are a JSON text.
[[nodiscard]] ColumnType type_of(const Entry &entry, std::size_t output, bool one_value);
// place: the class or the position, from 1, of one value of the output. Null or NULL: all
[[nodiscard]] Status predict(const Entry &entry, const onnx::Model &model, std::size_t output, const Value *place, const std::vector<Value> &inputs, Value &out);

} // namespace ugarit::framework::models

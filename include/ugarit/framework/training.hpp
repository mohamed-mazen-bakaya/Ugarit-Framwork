#pragma once

// Trains models with the rows of a query, for CREATE MODEL ... TRAIN. The result is a file in the ONNX
// format, which PREDICT uses like any other model.

#include "ugarit/framework/logical_types.hpp"
#include "ugarit/framework/status.hpp"

#include <cstdint>
#include <vector>

namespace ugarit::framework::training {

struct Wanted {
    std::string kind; // Such as boosted_trees
    std::vector<std::pair<std::string, double>> options{};
    std::string target{}; // The column with what the model learns to say
};

// The rows are used up.
[[nodiscard]] Status train(const Wanted &wanted, QueryResult &rows, std::vector<std::uint8_t> &file);

} // namespace ugarit::framework::training

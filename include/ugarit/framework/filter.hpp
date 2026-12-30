#pragma once

// Operations on two values, and conditions on one column

#include "ugarit/framework/value.hpp"

#include <cstddef>

namespace ugarit::framework {

enum class BinaryOp { Or, And, Eq, Ne, Lt, Le, Gt, Ge, Add, Sub, Mul, Div, Mod, Concat };

// Whether two values in this order pass a comparison
template <typename Order>
bool compares(Order order, BinaryOp op) {
    switch (op) {
    case BinaryOp::Eq: return order == 0;
    case BinaryOp::Ne: return order != 0;
    case BinaryOp::Lt: return order < 0;
    case BinaryOp::Le: return order <= 0;
    case BinaryOp::Gt: return order > 0;
    case BinaryOp::Ge: return order >= 0;
    default: return true;
    }
}

// column <op> value, with the column as its number in the table. No NULL passes it.
struct Filter {
    std::size_t column = 0;
    BinaryOp op = BinaryOp::Eq;
    Value value;

    [[nodiscard]] bool operator()(const Value &cell) const {
        if (cell.index() != value.index()) return false;
        switch (op) {
        case BinaryOp::Eq: return cell == value;
        case BinaryOp::Ne: return cell != value;
        case BinaryOp::Lt: return cell < value;
        case BinaryOp::Le: return cell <= value;
        case BinaryOp::Gt: return cell > value;
        case BinaryOp::Ge: return cell >= value;
        default: return true;
        }
    }
};

} // namespace ugarit::framework

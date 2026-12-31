#pragma once

#include <cstdint>

namespace ugarit::framework::indexes {

enum class IndexKind : std::uint8_t { BTree, Hash, Bitmap, FullText, Spatial, Vector };

} // namespace ugarit::framework::indexes

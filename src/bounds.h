// bounds.h - the range check guarding every index into untrusted, parsed data.
#pragma once

#include <cstdint>

namespace loonie {

// True when [offset, offset + length) stays inside size. The subtraction is
// guarded by the offset <= size test, so it never wraps.
inline bool Within(std::uint64_t offset, std::uint64_t length,
                   std::uint64_t size) {
    return offset <= size && length <= size - offset;
}

}  // namespace loonie

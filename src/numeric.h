// numeric.h - bounded decimal parsing for command-line values.
#pragma once

#include <cstdint>
#include <limits>
#include <string>

namespace loonie {

// True when every code unit is an ASCII digit and the text is not empty.
inline bool IsAllDigits(const std::wstring& text) {
    if (text.empty())
        return false;
    for (wchar_t ch : text) {
        if (ch < L'0' || ch > L'9')
            return false;
    }
    return true;
}

// Parse a decimal string into [minimum, maximum]. Returns false for anything
// non-numeric, out of range, or overflowing 64-bit accumulation; overflow is
// detected before each multiply, so no value wraps silently.
inline bool ParseUnsigned(const std::wstring& text, std::uint64_t minimum,
                          std::uint64_t maximum, std::uint32_t* value) {
    if (!value || !IsAllDigits(text))
        return false;
    std::uint64_t parsed = 0;
    for (wchar_t ch : text) {
        const std::uint64_t digit = static_cast<std::uint64_t>(ch - L'0');
        if (parsed > ((std::numeric_limits<std::uint64_t>::max)() - digit) / 10)
            return false;
        parsed = parsed * 10 + digit;
    }
    if (parsed < minimum || parsed > maximum)
        return false;
    *value = static_cast<std::uint32_t>(parsed);
    return true;
}

}  // namespace loonie

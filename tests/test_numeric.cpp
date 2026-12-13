// test_numeric.cpp - bounded decimal parsing.
#include "harness.h"
#include "numeric.h"

#include <limits>

namespace test_numeric {

void Run() {
    using loonie::IsAllDigits;
    using loonie::ParseUnsigned;

    CHECK(!IsAllDigits(L""));
    CHECK(IsAllDigits(L"0"));
    CHECK(IsAllDigits(L"123"));
    CHECK(!IsAllDigits(L"12a"));
    CHECK(!IsAllDigits(L"+12"));
    CHECK(!IsAllDigits(L" 12"));
    // Non-ASCII digit code units are not digits for this parser.
    CHECK(!IsAllDigits(L"\x0661\x0662"));

    std::uint32_t value = 0;

    CHECK(ParseUnsigned(L"100", 100, 600000, &value));
    CHECK_EQ(value, 100u);
    CHECK(ParseUnsigned(L"600000", 100, 600000, &value));
    CHECK_EQ(value, 600000u);
    // Leading zeros are tolerated.
    CHECK(ParseUnsigned(L"007", 1, 10, &value));
    CHECK_EQ(value, 7u);

    CHECK(!ParseUnsigned(L"600001", 100, 600000, &value));
    CHECK(!ParseUnsigned(L"99", 100, 600000, &value));
    CHECK(!ParseUnsigned(L"", 0, 10, &value));
    CHECK(!ParseUnsigned(L"abc", 0, 10, &value));

    // Accumulation must not wrap: 2^64 and beyond are refused by the
    // overflow check, not silently truncated.
    CHECK(!ParseUnsigned(L"18446744073709551616", 0,
                         (std::numeric_limits<std::uint32_t>::max)(), &value));
    CHECK(!ParseUnsigned(L"99999999999999999999999", 0,
                         (std::numeric_limits<std::uint32_t>::max)(), &value));
    // 2^64-1 parses cleanly but is out of range for a 32-bit result.
    CHECK(!ParseUnsigned(L"18446744073709551615", 0,
                         (std::numeric_limits<std::uint32_t>::max)(), &value));

    // Zero is a valid parsed value when the range allows it.
    CHECK(ParseUnsigned(L"0", 0, 1, &value));
    CHECK_EQ(value, 0u);
}

}  // namespace test_numeric

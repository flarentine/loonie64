// harness.h - dependency-free check macros shared by the test suites.
#pragma once

#include <cstdio>
#include <string>

namespace testx {

inline int checks = 0;
inline int failures = 0;

inline void Fail(const char* file, int line, const std::string& what) {
    ++failures;
    std::fprintf(stderr, "FAIL %s:%d: %s\n", file, line, what.c_str());
}

}  // namespace testx

#define CHECK(cond)                                                       \
    do {                                                                  \
        ++testx::checks;                                                  \
        if (!(cond))                                                      \
            testx::Fail(__FILE__, __LINE__, "check failed: " #cond);      \
    } while (0)

#define CHECK_EQ(actual, expected)                                        \
    do {                                                                  \
        ++testx::checks;                                                  \
        if (!((actual) == (expected))) {                                  \
            testx::Fail(__FILE__, __LINE__,                               \
                        std::string("expected ") + #expected +            \
                            ", got " + #actual);                          \
        }                                                                 \
    } while (0)

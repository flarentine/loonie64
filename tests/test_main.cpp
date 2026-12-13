// test_main.cpp - entry point for the loonie test suites.
#include "harness.h"

namespace test_numeric { void Run(); }
namespace test_pe { void Run(); }
namespace test_table { void Run(); }
namespace test_stub { void Run(); }

int main() {
    test_numeric::Run();
    test_pe::Run();
    test_table::Run();
    test_stub::Run();

    if (testx::failures == 0) {
        std::printf("all tests passed (%d checks)\n", testx::checks);
        return 0;
    }
    std::fprintf(stderr, "%d of %d check(s) failed\n", testx::failures,
                 testx::checks);
    return 1;
}

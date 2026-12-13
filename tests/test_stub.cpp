// test_stub.cpp - the generated x64 stub: layout, immediates, park tail and
// the overflow guard.
#include "harness.h"
#include "stub.h"

#include <cstring>

namespace test_stub {

void Run() {
    using loonie::EmitStub;
    using loonie::kStubCapacity;

    const std::uint64_t loadLibrary = 0x00007FFA12340010ull;
    const std::uint64_t getLastError = 0x00007FFA12345678ull;
    const std::uint64_t setEvent = 0x00007FFA1234ABCDull;
    const std::uint64_t sleep = 0x00007FFA1234E1E1ull;
    const std::uint64_t eventHandle = 0x0000000000000AC0ull;
    const std::uint64_t path = 0x00000200ABCD0000ull;
    const std::uint64_t result = 0x00000200ABCD0010ull;
    const std::uint64_t error = 0x00000200ABCD0020ull;
    const std::uint64_t done = 0x00000200ABCD0000ull;  // +0 of the control block

    unsigned char stub[kStubCapacity] = {};
    const std::size_t length =
        EmitStub(stub, sizeof(stub), loadLibrary, getLastError, setEvent,
                 sleep, eventHandle, path, result, error, done);
    CHECK(length > 0);
    if (length == 0)
        return;  // later checks index the buffer by length
    CHECK(length <= kStubCapacity);

    // The sequence opens with mov rax, imm64 (LoadLibraryW).
    CHECK_EQ(stub[0], 0x48);
    CHECK_EQ(stub[1], 0xB8);
    std::uint64_t embedded = 0;
    std::memcpy(&embedded, stub + 2, sizeof(embedded));
    CHECK_EQ(embedded, loadLibrary);

    // Shadow space is reserved exactly once, before the first call.
    bool hasSub = false;
    for (std::size_t i = 0; i + 4 <= length; ++i) {
        if (stub[i] == 0x48 && stub[i + 1] == 0x83 && stub[i + 2] == 0xEC &&
            stub[i + 3] == 0x20) {
            hasSub = true;
            break;
        }
    }
    CHECK(hasSub);

    // The path pointer reaches LoadLibraryW's argument register.
    bool hasPath = false;
    for (std::size_t i = 0; i + 10 <= length; ++i) {
        if (stub[i] == 0x48 && stub[i + 1] == 0xB9) {
            std::uint64_t value = 0;
            std::memcpy(&value, stub + i + 2, sizeof(value));
            if (value == path) {
                hasPath = true;
                break;
            }
        }
    }
    CHECK(hasPath);

    // The park: Sleep(0x7FFFFFFF) with a PAUSE spin as the fallback, ending
    // the sequence with pause; jmp $-2.
    CHECK_EQ(stub[length - 1], 0xFC);
    CHECK_EQ(stub[length - 2], 0xEB);
    CHECK_EQ(stub[length - 3], 0x90);
    CHECK_EQ(stub[length - 4], 0xF3);
    bool hasSleepSetup = false;
    for (std::size_t i = 0; i + 5 <= length - 4; ++i) {
        if (stub[i] == 0xB9 && stub[i + 1] == 0xFF && stub[i + 2] == 0xFF &&
            stub[i + 3] == 0xFF && stub[i + 4] == 0x7F) {
            hasSleepSetup = true;
            break;
        }
    }
    CHECK(hasSleepSetup);

    // Overflow: a capacity far below the sequence size yields 0 and nothing
    // written past the failed point matters.
    unsigned char small[32] = {};
    CHECK_EQ(EmitStub(small, sizeof(small), loadLibrary, getLastError,
                      setEvent, sleep, eventHandle, path, result, error,
                      done),
             std::size_t{0});

    // Zero capacity is refused.
    CHECK_EQ(EmitStub(nullptr, 0, loadLibrary, getLastError, setEvent, sleep,
                      eventHandle, path, result, error, done),
             std::size_t{0});
}

}  // namespace test_stub

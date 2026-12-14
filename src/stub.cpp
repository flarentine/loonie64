// stub.cpp - generation of the AMD64 machine-code stub the hijack method runs
// inside the target.
#include "stub.h"

#include <cstring>
#include <initializer_list>

namespace loonie {

std::size_t EmitStub(unsigned char* buffer, std::size_t capacity,
                     std::uint64_t loadLibrary, std::uint64_t getLastError,
                     std::uint64_t setEvent, std::uint64_t sleep,
                     std::uint64_t eventHandle, std::uint64_t path,
                     std::uint64_t result, std::uint64_t error,
                     std::uint64_t done) {
    std::size_t n = 0;
    bool overflow = false;
    auto put = [&](std::initializer_list<unsigned char> bytes) {
        if (overflow)
            return;
        if (n + bytes.size() > capacity) {
            overflow = true;
            return;
        }
        for (unsigned char b : bytes)
            buffer[n++] = b;
    };
    auto imm64 = [&](unsigned char rex, unsigned char op, std::uint64_t value) {
        if (overflow)
            return;
        if (n + 2 + sizeof(value) > capacity) {
            overflow = true;
            return;
        }
        buffer[n++] = rex;
        buffer[n++] = op;
        std::memcpy(buffer + n, &value, sizeof(value));
        n += sizeof(value);
    };

    imm64(0x48, 0xB8, loadLibrary);             // mov rax, LoadLibraryW
    imm64(0x48, 0xB9, path);                    // mov rcx, path
    put({0x48, 0x83, 0xEC, 0x20});              // sub rsp, 0x20
    put({0xFF, 0xD0});                          // call rax
    imm64(0x48, 0xBB, result);                  // mov rbx, result
    put({0x48, 0x89, 0x03});                    // mov [rbx], rax  (handle)
    imm64(0x48, 0xB8, getLastError);            // mov rax, GetLastError
    put({0xFF, 0xD0});                          // call rax        (eax = error)
    imm64(0x48, 0xBB, error);                   // mov rbx, error
    put({0x89, 0x03});                          // mov [rbx], eax  (last error)
    imm64(0x48, 0xBB, done);                    // mov rbx, done
    put({0xC7, 0x03, 0x01, 0x00, 0x00, 0x00});  // mov dword [rbx], 1
    imm64(0x48, 0xB9, eventHandle);             // mov rcx, event handle
    imm64(0x48, 0xB8, setEvent);                // mov rax, SetEvent
    put({0xFF, 0xD0});                          // call rax  (wake the host)
    // Park in a kernel wait, not a spin: a thread whose context is never
    // restored (recovery unconfirmed) must not burn a core in the target.
    put({0xB9, 0xFF, 0xFF, 0xFF, 0x7F});        // mov ecx, 0x7FFFFFFF
    imm64(0x48, 0xB8, sleep);                   // mov rax, Sleep
    put({0xFF, 0xD0});                          // call rax
    // If the wait ever returns, fall back to a SMT-friendly spin.
    put({0xF3, 0x90});                          // pause
    put({0xEB, 0xFC});                          // jmp $-2  (back to pause)
    return overflow ? 0 : n;
}

}  // namespace loonie

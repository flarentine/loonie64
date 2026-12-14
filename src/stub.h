// stub.h - generation of the AMD64 machine-code stub the hijack method runs
// inside the target.
#pragma once

#include <cstddef>
#include <cstdint>

namespace loonie {

constexpr std::size_t kStubCapacity = 128;

// Emit the x64 stub: call LoadLibraryW(path), record the returned module
// handle and GetLastError, set the host's completion event, then park. The
// park is Sleep(0x7FFFFFFF) - a kernel wait that burns no CPU while the host
// restores the thread's context - with a PAUSE spin as the fallback should the
// wait ever return. Addresses are embedded as immediates. A single
// `sub rsp, 0x20` provides shadow space for every call and keeps rsp
// 16-byte aligned per the x64 ABI. Returns 0 when the sequence would not fit
// the buffer, leaving it unmodified beyond the point of overflow.
std::size_t EmitStub(unsigned char* buffer, std::size_t capacity,
                     std::uint64_t loadLibrary, std::uint64_t getLastError,
                     std::uint64_t setEvent, std::uint64_t sleep,
                     std::uint64_t eventHandle, std::uint64_t path,
                     std::uint64_t result, std::uint64_t error,
                     std::uint64_t done);

}  // namespace loonie

// pe.h - structural PE header inspection for payload pre-flight checks.
//
// This validates the on-disk headers only. A successful result means the file
// has a consistent DOS/NT/optional header layout, is a DLL, and uses a
// supported machine type; it is not proof that the Windows loader will accept
// the image or that its dependencies can be resolved.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace loonie {

enum class PeStatus {
    Ok,
    FileError,
    NotPe,
    Malformed,
    UnsupportedMachine,
    NotDll
};

enum class PeMachine {
    Unknown,
    I386,
    Amd64,
    Arm64,
    Other
};

struct PeInfo {
    PeStatus status = PeStatus::FileError;
    PeMachine machine = PeMachine::Unknown;
    bool isDll = false;
    bool is64Bit = false;
    std::uint64_t fileSize = 0;
    std::wstring error;
};

// Inspect an in-memory header image. The buffer must contain all headers the
// parser needs to validate (DOS stub, NT headers, optional header and section
// table). It does not need to contain section data.
PeInfo InspectPeImage(const std::uint8_t* data, std::size_t size);

// Open and inspect a PE file. Only the header region is read.
PeInfo ReadPeFile(const std::wstring& path);

// Check the policy required by this build: a native x64 DLL.
bool IsSupportedPayload(const PeInfo& info, std::wstring* reason);

// Size of one SHA-256 digest in bytes.
constexpr std::size_t kSha256Bytes = 32;

// Stream the whole file through SHA-256 and return the 32-byte digest. Reads
// in 1 MiB chunks; refuses nothing except unreadable or shrinking files (the
// size policy lives in IsSupportedPayload).
bool HashFileSha256(const std::wstring& path, std::vector<std::uint8_t>* digest,
                    std::wstring* error);

const wchar_t* PeStatusName(PeStatus status);
const wchar_t* PeMachineName(PeMachine machine);

}  // namespace loonie

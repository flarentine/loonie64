// pe.cpp - bounded, header-only PE inspection and payload hashing.
#include "pe.h"

#include "bounds.h"

#include <windows.h>
#include <bcrypt.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <vector>

namespace loonie {
namespace {

#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

constexpr std::uint64_t kMaxHeaderImageBytes = 2ull * 1024ull * 1024ull;
constexpr std::uint32_t kMaxSections = 96;  // Windows loader limit.
// Policy, not a parser bound: a payload larger than this is refused before the
// target is opened, so the pre- and post-load hashes stay seconds, not minutes.
constexpr std::uint64_t kMaxPayloadFileBytes = 2ull * 1024ull * 1024ull * 1024ull;

// BCrypt owns kernel resources; both guards release in one place each, in
// declaration order, so no early return can leak an algorithm or hash object.
struct AlgorithmHandle {
    BCRYPT_ALG_HANDLE value = nullptr;
    AlgorithmHandle() = default;
    AlgorithmHandle(const AlgorithmHandle&) = delete;
    AlgorithmHandle& operator=(const AlgorithmHandle&) = delete;
    ~AlgorithmHandle() {
        if (value)
            BCryptCloseAlgorithmProvider(value, 0);
    }
};

struct HashHandle {
    BCRYPT_HASH_HANDLE value = nullptr;
    HashHandle() = default;
    HashHandle(const HashHandle&) = delete;
    HashHandle& operator=(const HashHandle&) = delete;
    ~HashHandle() {
        if (value)
            BCryptDestroyHash(value);
    }
};

std::wstring NtStatusCode(NTSTATUS status) {
    wchar_t buffer[32];
    swprintf_s(buffer, L"NTSTATUS 0x%08X", static_cast<unsigned int>(status));
    return buffer;
}

std::wstring Win32Message(DWORD code) {
    LPWSTR buffer = nullptr;
    const DWORD length = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
            FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, code, 0, reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    std::wstring text;
    if (length && buffer) {
        text.assign(buffer, length);
        while (!text.empty() &&
               (text.back() == L'\r' || text.back() == L'\n' ||
                text.back() == L' ' || text.back() == L'\t'))
            text.pop_back();
    }
    if (buffer)
        LocalFree(buffer);
    if (text.empty())
        text = L"Win32 error " + std::to_wstring(code);
    else
        text += L" (Win32 " + std::to_wstring(code) + L")";
    return text;
}

std::wstring Hex(std::uint64_t value) {
    wchar_t buffer[32];
    swprintf_s(buffer, L"0x%llX", static_cast<unsigned long long>(value));
    return buffer;
}

std::wstring ToExtendedPath(const std::wstring& path) {
    if (path.rfind(L"\\\\?\\", 0) == 0)
        return path;
    if (path.rfind(L"\\\\", 0) == 0)
        return L"\\\\?\\UNC\\" + path.substr(2);
    return L"\\\\?\\" + path;
}

HANDLE OpenPayload(const std::wstring& path, std::wstring* error) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                              nullptr);
    if (file != INVALID_HANDLE_VALUE)
        return file;

    const DWORD firstError = GetLastError();
    // Long paths need the extended prefix unless the process/system has long
    // path awareness enabled. The remote loader receives the unprefixed path;
    // its own long-path policy still applies.
    if (path.size() >= MAX_PATH) {
        const std::wstring extended = ToExtendedPath(path);
        file = CreateFileW(extended.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE |
                               FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                           nullptr);
        if (file != INVALID_HANDLE_VALUE)
            return file;
    }

    if (error)
        *error = Win32Message(firstError);
    return INVALID_HANDLE_VALUE;
}

// Every path out of ReadPeFile must close the payload handle.
struct FileHandle {
    HANDLE value;
    explicit FileHandle(HANDLE handle) : value(handle) {}
    FileHandle(const FileHandle&) = delete;
    FileHandle& operator=(const FileHandle&) = delete;
    ~FileHandle() {
        if (value != INVALID_HANDLE_VALUE)
            CloseHandle(value);
    }
};

PeStatus ReadAt(HANDLE file, std::uint64_t offset, void* destination,
                DWORD length, std::wstring* error) {
    if (offset >
        static_cast<std::uint64_t>((std::numeric_limits<LONGLONG>::max)())) {
        if (error)
            *error = L"file offset is outside the supported range";
        return PeStatus::Malformed;
    }

    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(file, position, nullptr, FILE_BEGIN)) {
        if (error)
            *error = L"cannot seek in payload: " + Win32Message(GetLastError());
        return PeStatus::FileError;
    }

    DWORD read = 0;
    if (!ReadFile(file, destination, length, &read, nullptr)) {
        if (error)
            *error = L"cannot read payload: " + Win32Message(GetLastError());
        return PeStatus::FileError;
    }
    if (read != length) {
        if (error) {
            *error = L"truncated payload (wanted " + std::to_wstring(length) +
                     L" bytes at " + Hex(offset) + L", got " +
                     std::to_wstring(read) + L")";
        }
        return PeStatus::Malformed;
    }
    return PeStatus::Ok;
}

PeMachine MapMachine(WORD machine) {
    switch (machine) {
        case IMAGE_FILE_MACHINE_AMD64: return PeMachine::Amd64;
        case IMAGE_FILE_MACHINE_I386: return PeMachine::I386;
        case IMAGE_FILE_MACHINE_ARM64: return PeMachine::Arm64;
        case 0: return PeMachine::Unknown;
        default: return PeMachine::Other;
    }
}

}  // namespace

PeInfo InspectPeImage(const std::uint8_t* data, std::size_t size) {
    PeInfo info;
    info.status = PeStatus::Malformed;
    info.fileSize = size;

    if (!data || size == 0) {
        info.error = L"empty PE image";
        return info;
    }
    if (size < sizeof(IMAGE_DOS_HEADER)) {
        info.error = L"truncated DOS header (" + std::to_wstring(size) +
                     L" bytes)";
        return info;
    }

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, data, sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) {
        info.status = PeStatus::NotPe;
        info.error = L"missing MZ signature";
        return info;
    }
    if (dos.e_lfanew < static_cast<LONG>(sizeof(IMAGE_DOS_HEADER))) {
        info.error = L"e_lfanew points inside the DOS header (" +
                     Hex(static_cast<std::uint32_t>(dos.e_lfanew)) + L")";
        return info;
    }

    const std::uint64_t ntOffset =
        static_cast<std::uint32_t>(dos.e_lfanew);
    if (!Within(ntOffset, 4, size)) {
        info.error = L"NT header offset " + Hex(ntOffset) +
                     L" is outside the file";
        return info;
    }

    DWORD signature = 0;
    std::memcpy(&signature, data + ntOffset, sizeof(signature));
    if (signature != IMAGE_NT_SIGNATURE) {
        info.status = PeStatus::NotPe;
        info.error = L"missing PE signature";
        return info;
    }

    const std::uint64_t fileHeaderOffset = ntOffset + 4;
    if (!Within(fileHeaderOffset, sizeof(IMAGE_FILE_HEADER), size)) {
        info.error = L"truncated PE file header";
        return info;
    }
    IMAGE_FILE_HEADER fileHeader{};
    std::memcpy(&fileHeader, data + fileHeaderOffset, sizeof(fileHeader));

    const std::uint64_t optionalOffset = fileHeaderOffset + sizeof(fileHeader);
    if (!Within(optionalOffset, sizeof(WORD), size)) {
        info.error = L"truncated optional header";
        return info;
    }
    WORD magic = 0;
    std::memcpy(&magic, data + optionalOffset, sizeof(magic));

    bool is64Bit = false;
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        is64Bit = true;
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        is64Bit = false;
    } else {
        info.error = L"unknown optional-header magic " + Hex(magic);
        return info;
    }

    const std::uint32_t requiredOptional =
        is64Bit ? static_cast<std::uint32_t>(sizeof(IMAGE_OPTIONAL_HEADER64))
                : static_cast<std::uint32_t>(sizeof(IMAGE_OPTIONAL_HEADER32));
    if (fileHeader.SizeOfOptionalHeader < requiredOptional) {
        info.error = L"optional header size " +
                     std::to_wstring(fileHeader.SizeOfOptionalHeader) +
                     L" is smaller than the required " +
                     std::to_wstring(requiredOptional) + L" bytes";
        return info;
    }
    if (!Within(optionalOffset, fileHeader.SizeOfOptionalHeader, size)) {
        info.error = L"optional header extends past the end of the file";
        return info;
    }

    info.machine = MapMachine(fileHeader.Machine);
    info.is64Bit = is64Bit;
    info.isDll = (fileHeader.Characteristics & IMAGE_FILE_DLL) != 0;

    if (info.machine == PeMachine::Amd64 && !is64Bit) {
        info.error = L"AMD64 machine has a PE32 optional header";
        return info;
    }
    if (info.machine == PeMachine::I386 && is64Bit) {
        info.error = L"I386 machine has a PE32+ optional header";
        return info;
    }
    if (info.machine == PeMachine::Arm64 && !is64Bit) {
        info.error = L"ARM64 machine has a PE32 optional header";
        return info;
    }
    if (info.machine == PeMachine::Arm64) {
        info.status = PeStatus::UnsupportedMachine;
        info.error = L"ARM64 payloads are not supported; this build "
                     L"supports native x64 only";
        return info;
    }
    if (info.machine == PeMachine::Unknown ||
        info.machine == PeMachine::Other) {
        info.status = PeStatus::UnsupportedMachine;
        info.error = L"unsupported machine type " +
                     Hex(fileHeader.Machine) +
                     L"; this build supports native x64 only";
        return info;
    }

    if (!info.isDll) {
        info.status = PeStatus::NotDll;
        info.error = L"image is not a DLL (IMAGE_FILE_DLL is not set)";
        return info;
    }

    if (fileHeader.NumberOfSections == 0) {
        info.error = L"PE image has no sections";
        return info;
    }
    if (fileHeader.NumberOfSections > kMaxSections) {
        info.error = L"PE image has more than " +
                     std::to_wstring(kMaxSections) + L" sections";
        return info;
    }

    const std::uint64_t sectionOffset =
        optionalOffset + fileHeader.SizeOfOptionalHeader;
    const std::uint64_t sectionBytes =
        static_cast<std::uint64_t>(fileHeader.NumberOfSections) *
        sizeof(IMAGE_SECTION_HEADER);
    if (!Within(sectionOffset, sectionBytes, size)) {
        info.error = L"section table extends past the end of the file";
        return info;
    }

    info.status = PeStatus::Ok;
    info.error.clear();
    return info;
}

PeInfo ReadPeFile(const std::wstring& path) {
    PeInfo info;
    info.status = PeStatus::FileError;

    std::wstring openError;
    FileHandle file{OpenPayload(path, &openError)};
    if (file.value == INVALID_HANDLE_VALUE) {
        info.error = L"cannot open payload: " + openError;
        return info;
    }

    LARGE_INTEGER fileSize{};
    if (!GetFileSizeEx(file.value, &fileSize)) {
        info.error = L"cannot query payload size: " +
                     Win32Message(GetLastError());
        return info;
    }
    if (fileSize.QuadPart <= 0) {
        info.error = L"payload is empty";
        return info;
    }
    const std::uint64_t totalSize =
        static_cast<std::uint64_t>(fileSize.QuadPart);

    // Read only what is needed to size the header region safely. Everything
    // else is validated once, by InspectPeImage, over the whole region.
    IMAGE_DOS_HEADER dos{};
    PeStatus readStatus = PeStatus::Ok;
    std::wstring readError;
    readStatus = ReadAt(file.value, 0, &dos, sizeof(dos), &readError);
    if (readStatus != PeStatus::Ok) {
        info.status = readStatus;
        info.error = readError;
        return info;
    }
    if (dos.e_lfanew < static_cast<LONG>(sizeof(IMAGE_DOS_HEADER))) {
        info.status = PeStatus::Malformed;
        info.error = L"e_lfanew points inside the DOS header";
        return info;
    }

    const std::uint64_t ntOffset =
        static_cast<std::uint32_t>(dos.e_lfanew);
    constexpr std::uint64_t kNtPrefix =
        4 + sizeof(IMAGE_FILE_HEADER);  // signature + file header
    if (ntOffset > kMaxHeaderImageBytes ||
        !Within(ntOffset, kNtPrefix, totalSize)) {
        info.status = PeStatus::Malformed;
        info.error = L"NT header offset " + Hex(ntOffset) +
                     L" is outside the file";
        return info;
    }

    std::uint8_t ntBuffer[4 + sizeof(IMAGE_FILE_HEADER)]{};
    readStatus = ReadAt(file.value, ntOffset, ntBuffer, sizeof(ntBuffer),
                        &readError);
    if (readStatus != PeStatus::Ok) {
        info.status = readStatus;
        info.error = readError;
        return info;
    }

    IMAGE_FILE_HEADER fileHeader{};
    std::memcpy(&fileHeader, ntBuffer + 4, sizeof(fileHeader));

    const std::uint64_t headerEnd =
        ntOffset + kNtPrefix + fileHeader.SizeOfOptionalHeader +
        static_cast<std::uint64_t>(fileHeader.NumberOfSections) *
            sizeof(IMAGE_SECTION_HEADER);
    if (headerEnd > totalSize || headerEnd > kMaxHeaderImageBytes) {
        info.status = PeStatus::Malformed;
        info.error = headerEnd > totalSize
                         ? L"headers extend past the end of the file"
                         : L"header region exceeds the supported 2 MiB limit";
        return info;
    }

    std::vector<std::uint8_t> headerImage(
        static_cast<std::size_t>(headerEnd));
    readStatus = ReadAt(file.value, 0, headerImage.data(),
                        static_cast<DWORD>(headerImage.size()), &readError);
    if (readStatus != PeStatus::Ok) {
        info.status = readStatus;
        info.error = readError;
        return info;
    }

    info = InspectPeImage(headerImage.data(), headerImage.size());
    info.fileSize = totalSize;
    return info;
}

bool IsSupportedPayload(const PeInfo& info, std::wstring* reason) {
    if (info.status != PeStatus::Ok) {
        if (reason)
            *reason = info.error;
        return false;
    }
    if (info.fileSize > kMaxPayloadFileBytes) {
        if (reason) {
            *reason = L"payload is " + std::to_wstring(info.fileSize) +
                      L" bytes; the supported limit is 2 GiB";
        }
        return false;
    }
    if (info.machine != PeMachine::Amd64 || !info.is64Bit) {
        if (reason) {
            *reason = L"payload is ";
            *reason += PeMachineName(info.machine);
            *reason += L"; this build supports native x64 DLLs only";
        }
        return false;
    }
    if (!info.isDll) {
        if (reason)
            *reason = L"payload is not a DLL";
        return false;
    }
    return true;
}

bool HashFileSha256(const std::wstring& path, std::vector<std::uint8_t>* digest,
                    std::wstring* error) {
    if (!digest) {
        if (error)
            *error = L"internal error: no digest output";
        return false;
    }
    digest->clear();

    std::wstring openError;
    FileHandle file{OpenPayload(path, &openError)};
    if (file.value == INVALID_HANDLE_VALUE) {
        if (error)
            *error = L"cannot open payload: " + openError;
        return false;
    }

    LARGE_INTEGER fileSize{};
    if (!GetFileSizeEx(file.value, &fileSize) || fileSize.QuadPart <= 0) {
        if (error)
            *error = L"cannot query payload size for hashing";
        return false;
    }

    AlgorithmHandle algorithm;
    NTSTATUS status = BCryptOpenAlgorithmProvider(
        &algorithm.value, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (!NT_SUCCESS(status)) {
        if (error)
            *error = L"cannot open the SHA-256 provider (" +
                     NtStatusCode(status) + L")";
        return false;
    }
    HashHandle hash;
    status = BCryptCreateHash(algorithm.value, &hash.value, nullptr, 0, nullptr,
                              0, 0);
    if (!NT_SUCCESS(status)) {
        if (error)
            *error = L"cannot create the hash object (" + NtStatusCode(status) +
                     L")";
        return false;
    }

    // Stream in chunks: a payload up to the 2 GiB policy limit never needs to
    // be held in memory to be hashed.
    constexpr std::uint64_t kHashChunkBytes = 1024ull * 1024ull;
    std::vector<std::uint8_t> chunk(static_cast<std::size_t>(kHashChunkBytes));
    std::uint64_t remaining = static_cast<std::uint64_t>(fileSize.QuadPart);
    while (remaining > 0) {
        const std::uint64_t want64 =
            remaining < kHashChunkBytes ? remaining : kHashChunkBytes;
        const DWORD want = static_cast<DWORD>(want64);
        DWORD got = 0;
        if (!ReadFile(file.value, chunk.data(), want, &got, nullptr)) {
            if (error)
                *error = L"cannot read payload for hashing: " +
                         Win32Message(GetLastError());
            return false;
        }
        if (got == 0) {
            if (error)
                *error = L"payload shrank while being hashed";
            return false;
        }
        status = BCryptHashData(hash.value, chunk.data(), got, 0);
        if (!NT_SUCCESS(status)) {
            if (error)
                *error = L"cannot hash the payload (" + NtStatusCode(status) +
                         L")";
            return false;
        }
        remaining -= got;
    }

    digest->assign(kSha256Bytes, 0);
    const NTSTATUS finishStatus = BCryptFinishHash(
        hash.value, digest->data(), static_cast<ULONG>(digest->size()), 0);
    if (!NT_SUCCESS(finishStatus)) {
        digest->clear();
        if (error)
            *error = L"cannot finish the payload hash (" +
                     NtStatusCode(finishStatus) + L")";
        return false;
    }
    return true;
}

const wchar_t* PeStatusName(PeStatus status) {
    switch (status) {
        case PeStatus::Ok: return L"ok";
        case PeStatus::FileError: return L"file error";
        case PeStatus::NotPe: return L"not a PE";
        case PeStatus::Malformed: return L"malformed";
        case PeStatus::UnsupportedMachine: return L"unsupported machine";
        case PeStatus::NotDll: return L"not a DLL";
        default: return L"unknown";
    }
}

const wchar_t* PeMachineName(PeMachine machine) {
    switch (machine) {
        case PeMachine::I386: return L"x86";
        case PeMachine::Amd64: return L"x64";
        case PeMachine::Arm64: return L"ARM64";
        case PeMachine::Other: return L"an unsupported machine";
        case PeMachine::Unknown: return L"an unknown machine";
        default: return L"unknown";
    }
}

}  // namespace loonie

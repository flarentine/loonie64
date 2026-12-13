// process.cpp - bounded process/thread enumeration and identity checks.
#include "process.h"

#include "bounds.h"
#include "nt_api.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <utility>

namespace loonie {
namespace {

constexpr ULONG kMaxProcessTableBytes = 256u * 1024u * 1024u;

bool ReadProcessTable(std::vector<unsigned char>* buffer, std::wstring* error) {
    nt::Api& api = nt::GetApi();
    if (!api.ready) {
        if (error) {
            *error = L"native API unavailable";
            if (!api.loadError.empty())
                *error += L": " + api.loadError;
        }
        return false;
    }

    ULONG size = 1u << 20;
    for (int attempt = 0; attempt < 8; ++attempt) {
        buffer->resize(size);

        ULONG needed = 0;
        const nt::Status status = api.NtQuerySystemInformation(
            nt::kSystemProcessInformation, buffer->data(), size, &needed);

        if (status == nt::kStatusInfoLengthMismatch) {
            ULONG next = needed;
            if (next <= size) {
                if (size > kMaxProcessTableBytes / 2)
                    next = kMaxProcessTableBytes;
                else
                    next = size * 2;
            } else if (next <= kMaxProcessTableBytes - 0x10000) {
                next += 0x10000;
            }
            if (next <= size) {
                if (error)
                    *error = L"process table size request did not grow";
                return false;
            }
            if (next > kMaxProcessTableBytes) {
                if (error) {
                    *error = L"process table exceeds the 256 MiB safety limit";
                }
                return false;
            }
            size = next;
            continue;
        }

        if (!nt::Ok(status)) {
            if (error) {
                *error = L"NtQuerySystemInformation failed (" +
                         nt::FormatStatus(status) + L")";
            }
            return false;
        }
        // Clamp the buffer to the length the system reported writing, so that
        // parsing cannot walk into the allocated-but-unwritten tail.
        if (needed > 0 && needed <= size)
            buffer->resize(needed);
        return true;
    }

    if (error)
        *error = L"process table did not stabilise after 8 attempts";
    return false;
}

struct Entry {
    const nt::ProcessInformation* info = nullptr;
    std::size_t offset = 0;
};

bool ValidateEntry(const unsigned char* table, std::size_t tableSize,
                   std::size_t offset, Entry* entry, std::wstring* error) {
    const std::size_t baseSize = offsetof(nt::ProcessInformation, Threads);
    if (!Within(offset, baseSize, tableSize)) {
        if (error)
            *error = L"process table entry header is truncated";
        return false;
    }

    const auto* info =
        reinterpret_cast<const nt::ProcessInformation*>(table + offset);
    if (info->NumberOfThreads >
        (std::numeric_limits<std::size_t>::max() - baseSize) /
            sizeof(nt::ThreadInformation)) {
        if (error)
            *error = L"process table thread count overflows";
        return false;
    }
    const std::size_t threadBytes =
        static_cast<std::size_t>(info->NumberOfThreads) *
        sizeof(nt::ThreadInformation);
    const std::size_t required = baseSize + threadBytes;
    if (!Within(offset, required, tableSize)) {
        if (error)
            *error = L"process table thread array is truncated";
        return false;
    }

    if (info->NextEntryOffset != 0) {
        if (info->NextEntryOffset < required ||
            !Within(offset, info->NextEntryOffset, tableSize)) {
            if (error)
                *error = L"process table next-entry offset is invalid";
            return false;
        }
    }

    if (entry) {
        entry->info = info;
        entry->offset = offset;
    }
    return true;
}

// Walk the table entry by entry, validating each before handing it to visit.
// visit returns false to stop early. The return value is false only when an
// entry fails validation (*error set); reaching the end or stopping early is a
// successful walk - the caller decides what an early stop or a full pass means.
template <typename Visit>
bool ForEachProcessEntry(const unsigned char* data, std::size_t size,
                         Visit&& visit, std::wstring* error) {
    std::size_t offset = 0;
    for (;;) {
        Entry entry;
        if (!ValidateEntry(data, size, offset, &entry, error))
            return false;
        if (!visit(entry))
            return true;
        if (entry.info->NextEntryOffset == 0)
            return true;
        offset += entry.info->NextEntryOffset;
    }
}

bool CopyImageName(const unsigned char* table, std::size_t tableSize,
                   const nt::ProcessInformation& info, std::wstring* name,
                   std::wstring* error) {
    name->clear();
    if (info.ImageName.Length == 0)
        return true;
    if ((info.ImageName.Length % sizeof(wchar_t)) != 0 ||
        info.ImageName.Buffer == nullptr) {
        if (error)
            *error = L"process image name is malformed";
        return false;
    }

    const std::uintptr_t base = reinterpret_cast<std::uintptr_t>(table);
    const std::uintptr_t buffer =
        reinterpret_cast<std::uintptr_t>(info.ImageName.Buffer);
    if (buffer < base) {
        if (error)
            *error = L"process image name points outside the process table";
        return false;
    }
    const std::size_t offset = static_cast<std::size_t>(buffer - base);
    if (offset > tableSize ||
        info.ImageName.Length > tableSize - offset) {
        if (error)
            *error = L"process image name points outside the process table";
        return false;
    }

    const std::size_t characters = info.ImageName.Length / sizeof(wchar_t);
    std::wstring value(characters, L'\0');
    if (characters)
        std::memcpy(value.data(), info.ImageName.Buffer, info.ImageName.Length);
    *name = std::move(value);
    return true;
}

void FillProcessInfo(const nt::ProcessInformation& info, ProcessInfo* process) {
    process->pid = static_cast<DWORD>(
        reinterpret_cast<ULONG_PTR>(info.UniqueProcessId));
    process->threads = info.NumberOfThreads;
    process->session = info.SessionId;
    if (info.CreateTime.QuadPart > 0)
        process->creationTime =
            static_cast<ULONGLONG>(info.CreateTime.QuadPart);
}

BOOL CALLBACK CollectWindow(HWND hwnd, LPARAM parameter) {
    auto* state =
        reinterpret_cast<std::pair<DWORD, std::vector<ProcessWindow>*>*>(
            parameter);
    DWORD pid = 0;
    const DWORD tid = GetWindowThreadProcessId(hwnd, &pid);
    if (pid == state->first && tid != 0)
        state->second->push_back(ProcessWindow{hwnd, tid});
    return TRUE;
}

}  // namespace

bool ParseProcessTable(const unsigned char* data, std::size_t size,
                       std::vector<ProcessInfo>* processes,
                       std::wstring* error) {
    if (!processes) {
        if (error)
            *error = L"internal error: no output vector";
        return false;
    }
    processes->clear();
    if (!data && size != 0) {
        if (error)
            *error = L"internal error: null table";
        return false;
    }

    bool copyFailed = false;
    const bool walked = ForEachProcessEntry(
        data, size,
        [&](const Entry& entry) {
            ProcessInfo process;
            FillProcessInfo(*entry.info, &process);
            if (!CopyImageName(data, size, *entry.info, &process.imageName,
                               error)) {
                copyFailed = true;
                return false;
            }
            processes->push_back(std::move(process));
            return true;
        },
        error);
    return walked && !copyFailed;
}

bool QueryProcesses(std::vector<ProcessInfo>* processes, std::wstring* error) {
    std::vector<unsigned char> table;
    if (!ReadProcessTable(&table, error))
        return false;
    return ParseProcessTable(table.data(), table.size(), processes, error);
}

bool QueryProcessTable(std::vector<unsigned char>* table, std::wstring* error) {
    if (!table)
        return false;
    return ReadProcessTable(table, error);
}

bool ParseThreadsForPid(const unsigned char* data, std::size_t size, DWORD pid,
                        std::vector<ThreadInfo>* threads, std::wstring* error) {
    if (!threads)
        return false;
    threads->clear();
    if (!data && size != 0) {
        if (error)
            *error = L"internal error: null table";
        return false;
    }

    bool found = false;
    const bool walked = ForEachProcessEntry(
        data, size,
        [&](const Entry& entry) {
            const DWORD entryPid = static_cast<DWORD>(
                reinterpret_cast<ULONG_PTR>(entry.info->UniqueProcessId));
            if (entryPid != pid)
                return true;

            const auto* list = entry.info->Threads;
            for (ULONG i = 0; i < entry.info->NumberOfThreads; ++i) {
                const DWORD tid = static_cast<DWORD>(
                    reinterpret_cast<ULONG_PTR>(list[i].Client.UniqueThread));
                if (tid == 0)
                    continue;
                ThreadInfo thread{tid, list[i].State, list[i].WaitReason};
                if (list[i].CreateTime.QuadPart > 0)
                    thread.creationTime =
                        static_cast<ULONGLONG>(list[i].CreateTime.QuadPart);
                thread.kernelTime = list[i].KernelTime.QuadPart;
                thread.userTime = list[i].UserTime.QuadPart;
                threads->push_back(thread);
            }
            found = true;
            return false;
        },
        error);
    if (!walked)
        return false;
    if (!found) {
        if (error)
            *error = L"process disappeared while enumerating threads";
        return false;
    }
    return true;
}

bool QueryThreads(DWORD pid, std::vector<ThreadInfo>* threads,
                  std::wstring* error) {
    std::vector<unsigned char> table;
    if (!ReadProcessTable(&table, error))
        return false;
    return ParseThreadsForPid(table.data(), table.size(), pid, threads, error);
}

std::vector<ProcessWindow> QueryProcessWindows(DWORD pid) {
    std::vector<ProcessWindow> windows;
    std::pair<DWORD, std::vector<ProcessWindow>*> state{pid, &windows};
    EnumWindows(CollectWindow, reinterpret_cast<LPARAM>(&state));
    return windows;
}

Architecture QueryArchitecture(HANDLE process, std::wstring* error) {
    USHORT processMachine = IMAGE_FILE_MACHINE_UNKNOWN;
    USHORT nativeMachine = IMAGE_FILE_MACHINE_UNKNOWN;
    if (!IsWow64Process2(process, &processMachine, &nativeMachine)) {
        if (error) {
            *error = L"cannot determine process architecture (Win32 " +
                     std::to_wstring(GetLastError()) + L")";
        }
        return Architecture::Unknown;
    }

    if (processMachine == IMAGE_FILE_MACHINE_I386)
        return Architecture::X86;
    if (processMachine != IMAGE_FILE_MACHINE_UNKNOWN)
        return Architecture::Unsupported;
    if (nativeMachine == IMAGE_FILE_MACHINE_AMD64)
        return Architecture::X64;
    return Architecture::Unsupported;
}

bool IsSupportedHost(std::wstring* error) {
    USHORT processMachine = IMAGE_FILE_MACHINE_UNKNOWN;
    USHORT nativeMachine = IMAGE_FILE_MACHINE_UNKNOWN;
    if (!IsWow64Process2(GetCurrentProcess(), &processMachine,
                         &nativeMachine)) {
        if (error)
            *error = L"cannot determine host architecture (Win32 " +
                     std::to_wstring(GetLastError()) + L")";
        return false;
    }
    if (processMachine != IMAGE_FILE_MACHINE_UNKNOWN ||
        nativeMachine != IMAGE_FILE_MACHINE_AMD64) {
        if (error) {
            wchar_t buffer[160];
            swprintf_s(buffer,
                       L"loonie requires native x64 Windows; host process "
                       L"machine 0x%04X, native machine 0x%04X",
                       processMachine, nativeMachine);
            *error = buffer;
        }
        return false;
    }
    return true;
}

bool QueryProcessCreationTime(HANDLE process, ULONGLONG* creationTime,
                              std::wstring* error) {
    if (!creationTime)
        return false;
    FILETIME created{};
    FILETIME exited{};
    FILETIME kernel{};
    FILETIME user{};
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) {
        if (error)
            *error = L"cannot query process creation time (Win32 " +
                     std::to_wstring(GetLastError()) + L")";
        return false;
    }
    *creationTime = (static_cast<ULONGLONG>(created.dwHighDateTime) << 32) |
                    created.dwLowDateTime;
    return true;
}

const wchar_t* ArchitectureName(Architecture architecture) {
    switch (architecture) {
        case Architecture::X64: return L"x64";
        case Architecture::X86: return L"x86 (WOW64)";
        case Architecture::Unsupported: return L"unsupported";
        case Architecture::Unknown: return L"unknown";
        default: return L"unknown";
    }
}

}  // namespace loonie

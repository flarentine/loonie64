// nt_api.h - minimal, version-sensitive native NT API layer.
//
// The declarations below describe the subset of the native API used by the
// engine. They are not a supported Microsoft interface: layouts and behavior
// can change between Windows releases. loonie targets native x64 Windows
// 10/11 and treats every native call result as fallible.
#pragma once

#include <windows.h>

#include <cstddef>
#include <string>

namespace nt {

using Status = LONG;

// NT_SUCCESS semantics. Note that some positive warning statuses are not
// operation successes; callers that care about a specific success code must
// compare it explicitly.
inline constexpr bool Ok(Status status) { return status >= 0; }

inline constexpr Status kStatusInfoLengthMismatch =
    static_cast<Status>(0xC0000004L);
inline constexpr Status kStatusUnsuccessful =
    static_cast<Status>(0xC0000001L);
inline constexpr Status kStatusPartialCopy = static_cast<Status>(0x8000000DL);

constexpr ULONG kSystemProcessInformation = 5;
constexpr ULONG kProcessBasicInformation = 0;

// Values from SYSTEM_THREAD_INFORMATION.
constexpr ULONG kThreadReady = 1;
constexpr ULONG kThreadRunning = 2;
constexpr ULONG kThreadStandby = 3;
constexpr ULONG kThreadTerminated = 4;
constexpr ULONG kThreadWaiting = 5;
constexpr ULONG kWaitSuspended = 5;

struct UString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct ObjectAttributes {
    ULONG Length;
    HANDLE RootDirectory;
    UString* ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
};

struct ClientId {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
};

// Subset of PROCESS_BASIC_INFORMATION. Only PebBaseAddress is consumed, to
// locate the target's loader module list for post-load verification. The
// trailing fields are kept so the struct size matches what the kernel writes.
struct ProcessBasicInformation {
    Status ExitStatus;
    PVOID PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
};

// Layout of SYSTEM_THREAD_INFORMATION for the supported Windows releases.
struct ThreadInformation {
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER CreateTime;
    ULONG WaitTime;
    PVOID StartAddress;
    ClientId Client;
    LONG Priority;
    LONG BasePriority;
    ULONG ContextSwitches;
    ULONG State;
    ULONG WaitReason;
};

// Layout of SYSTEM_PROCESS_INFORMATION for the supported Windows releases.
// The trailing Threads array is variable-length. Never index it without
// checking NumberOfThreads against the size of the returned buffer.
struct ProcessInformation {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UString ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivatePageCount;
    LARGE_INTEGER ReadOperationCount;
    LARGE_INTEGER WriteOperationCount;
    LARGE_INTEGER OtherOperationCount;
    LARGE_INTEGER ReadTransferCount;
    LARGE_INTEGER WriteTransferCount;
    LARGE_INTEGER OtherTransferCount;
    ThreadInformation Threads[1];
};

class Api {
public:
    using POpenProcess = Status(NTAPI*)(PHANDLE, ACCESS_MASK,
                                        ObjectAttributes*, ClientId*);
    using POpenThread = Status(NTAPI*)(PHANDLE, ACCESS_MASK, ObjectAttributes*,
                                       ClientId*);
    using PAlloc = Status(NTAPI*)(HANDLE, PVOID*, ULONG_PTR, SIZE_T*, ULONG,
                                  ULONG);
    using PFree = Status(NTAPI*)(HANDLE, PVOID*, SIZE_T*, ULONG);
    using PWrite = Status(NTAPI*)(HANDLE, PVOID, const void*, SIZE_T, SIZE_T*);
    using PRead = Status(NTAPI*)(HANDLE, PVOID, PVOID, SIZE_T, SIZE_T*);
    using PProtect = Status(NTAPI*)(HANDLE, PVOID*, SIZE_T*, ULONG, PULONG);
    using PFlush = Status(NTAPI*)(HANDLE, PVOID, SIZE_T);
    using PSuspend = Status(NTAPI*)(HANDLE, PULONG);
    using PResume = Status(NTAPI*)(HANDLE, PULONG);
    using PGetContext = Status(NTAPI*)(HANDLE, PCONTEXT);
    using PSetContext = Status(NTAPI*)(HANDLE, PCONTEXT);
    using PQuerySystem = Status(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
    using PQueryProcess = Status(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    // NtCreateThreadEx(ThreadHandle, DesiredAccess, ObjectAttributes, Process,
    // StartRoutine, Argument, CreateFlags, ZeroBits, StackCommit, StackReserve,
    // AttributeList). Undocumented but stable since Vista.
    using PCreateThreadEx = Status(NTAPI*)(PHANDLE, ACCESS_MASK,
                                           ObjectAttributes*, HANDLE, PVOID,
                                           PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T,
                                           PVOID);

    POpenProcess NtOpenProcess = nullptr;
    POpenThread NtOpenThread = nullptr;
    PAlloc NtAllocateVirtualMemory = nullptr;
    PFree NtFreeVirtualMemory = nullptr;
    PWrite NtWriteVirtualMemory = nullptr;
    PRead NtReadVirtualMemory = nullptr;
    PProtect NtProtectVirtualMemory = nullptr;
    PFlush NtFlushInstructionCache = nullptr;
    PSuspend NtSuspendThread = nullptr;
    PResume NtResumeThread = nullptr;
    PGetContext NtGetContextThread = nullptr;
    PSetContext NtSetContextThread = nullptr;
    PQuerySystem NtQuerySystemInformation = nullptr;
    PQueryProcess NtQueryInformationProcess = nullptr;
    // Optional: resolved if present, but its absence does not fail Load(). The
    // thread-creation method checks it and the engine falls back without it.
    PCreateThreadEx NtCreateThreadEx = nullptr;

    bool ready = false;
    std::wstring loadError;

    bool Load();
};

// Process-wide lazily resolved API table.
Api& GetApi();

const wchar_t* StatusName(Status status);

// "0xXXXXXXXX (short name)" for diagnostics. Always includes the numeric value.
std::wstring FormatStatus(Status status);

}  // namespace nt

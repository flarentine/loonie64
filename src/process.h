// process.h - process, thread and window discovery for the current session.
#pragma once

#include <windows.h>

#include <string>
#include <vector>

namespace loonie {

struct ProcessInfo {
    DWORD pid = 0;
    DWORD threads = 0;
    DWORD session = 0;
    // Process creation time in 100 ns units since 1601-01-01. Used to detect
    // PID reuse between enumeration and opening the target.
    ULONGLONG creationTime = 0;
    std::wstring imageName;
};

struct ThreadInfo {
    DWORD tid = 0;
    ULONG state = 0;
    ULONG waitReason = 0;
    // Thread creation time in 100 ns units since 1601-01-01, or 0 when the
    // system table did not report one. Used to detect TID reuse between
    // enumeration and opening the thread.
    ULONGLONG creationTime = 0;
    // Cumulative kernel and user time in 100 ns units, from the system process
    // table. Used by the hijack thread-selection heuristic to avoid threads
    // that spend most of their time in kernel mode.
    LONGLONG kernelTime = 0;
    LONGLONG userTime = 0;
};

struct ProcessWindow {
    HWND hwnd = nullptr;
    DWORD tid = 0;
};

enum class Architecture {
    X64,
    X86,
    Unsupported,
    Unknown
};

// Enumerate processes through
// NtQuerySystemInformation(SystemProcessInformation). The returned table is
// validated before it is parsed.
bool QueryProcesses(std::vector<ProcessInfo>* processes, std::wstring* error);

// Parse a validated process table. The table is treated as untrusted data and
// every field range is checked against the buffer.
bool ParseProcessTable(const unsigned char* data, std::size_t size,
                       std::vector<ProcessInfo>* processes,
                       std::wstring* error);

// Enumerate the threads of one process from a fresh system process table.
bool QueryThreads(DWORD pid, std::vector<ThreadInfo>* threads,
                  std::wstring* error);

// Read a validated system process table once, so a caller that needs both the
// process list and a target's threads can parse both from a single snapshot
// (ParseProcessTable + ParseThreadsForPid) instead of querying the system
// twice. The returned buffer is the same untrusted table ParseProcessTable
// expects.
bool QueryProcessTable(std::vector<unsigned char>* table, std::wstring* error);

// Parse one process's threads from an already-read, validated table, so a
// single snapshot serves both lists. Returns false if the pid is absent.
bool ParseThreadsForPid(const unsigned char* data, std::size_t size, DWORD pid,
                        std::vector<ThreadInfo>* threads, std::wstring* error);

// Top-level windows owned by the process. An empty result is not an error;
// window enumeration is advisory and is only used by the engine's candidate
// ordering.
std::vector<ProcessWindow> QueryProcessWindows(DWORD pid);

// Determine the target architecture with IsWow64Process2. A native x64 target
// is reported as X64; WOW64 x86 as X86; native non-x64 and other WOW64
// machines as Unsupported.
Architecture QueryArchitecture(HANDLE process, std::wstring* error);

// Check that this process is running natively on x64 Windows. The tool is not
// supported under WOW64 or on ARM64 hosts.
bool IsSupportedHost(std::wstring* error);

// Query the creation time of an already-open process.
bool QueryProcessCreationTime(HANDLE process, ULONGLONG* creationTime,
                              std::wstring* error);

const wchar_t* ArchitectureName(Architecture architecture);

}  // namespace loonie

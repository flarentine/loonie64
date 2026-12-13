// engine.cpp - injection engine: lifecycle, recovery and outcome tracking.
#include "engine.h"

#include "nt_api.h"
#include "stub.h"

// The stub is AMD64 machine code; refuse any other instruction set.
#if !defined(_M_AMD64)
#if defined(_WIN64)
#error "loonie's mechanism is AMD64 machine code; this 64-bit architecture is not supported"
#else
#error "loonie's mechanism requires a 64-bit (AMD64) build"
#endif
#endif

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <initializer_list>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace loonie {

bool g_verbose = false;

namespace {

void Trace(const std::wstring& text) {
    if (!g_verbose)
        return;
    HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
    if (!err || err == INVALID_HANDLE_VALUE)
        return;
    std::wstring line = L"[trace] " + text + L"\n";
    DWORD mode = 0;
    if (GetConsoleMode(err, &mode)) {
        DWORD written = 0;
        WriteConsoleW(err, line.c_str(), static_cast<DWORD>(line.size()),
                      &written, nullptr);
    } else {
        const int needed = WideCharToMultiByte(
            CP_UTF8, 0, line.c_str(), static_cast<int>(line.size()), nullptr, 0,
            nullptr, nullptr);
        if (needed > 0) {
            std::string encoded(static_cast<std::size_t>(needed), '\0');
            WideCharToMultiByte(CP_UTF8, 0, line.c_str(),
                                static_cast<int>(line.size()), encoded.data(),
                                needed, nullptr, nullptr);
            DWORD written = 0;
            WriteFile(err, encoded.data(), static_cast<DWORD>(encoded.size()),
                      &written, nullptr);
        }
    }
}

constexpr DWORD kProcessAccess = PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
                                PROCESS_VM_READ | PROCESS_QUERY_INFORMATION |
                                PROCESS_CREATE_THREAD | PROCESS_DUP_HANDLE |
                                SYNCHRONIZE;
constexpr DWORD kThreadAccess = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                                THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION |
                                SYNCHRONIZE;

constexpr SIZE_T kCodeSize = 0x1000;
// Private stack for the hijacked thread's LoadLibraryW/DllMain chain. There is
// no guard page to grow into, so a too-small region overflows into neighbouring
// memory and crashes the target; 1 MiB matches the default stack reserve.
constexpr SIZE_T kStackSize = 0x100000;
// done flag (DWORD) at +0, module handle (ULONGLONG) at +8, GetLastError
// (DWORD) at +16; 32 bytes keeps the following stack region 16-byte aligned.
constexpr SIZE_T kControlSize = 32;
constexpr SIZE_T kMaxPathBytes = 0x10000;  // 32,767 UTF-16 code units + NUL.

struct Region {
    ULONGLONG begin = 0;
    ULONGLONG end = 0;

    bool Contains(ULONGLONG value) const {
        return value >= begin && value < end;
    }
};

std::wstring Win32Code(DWORD code) {
    return L"Win32 " + std::to_wstring(code);
}

bool AlignUp(SIZE_T value, SIZE_T alignment, SIZE_T* result) {
    if (!result || alignment == 0)
        return false;
    const SIZE_T remainder = value % alignment;
    if (remainder == 0) {
        *result = value;
        return true;
    }
    const SIZE_T add = alignment - remainder;
    if (value > (std::numeric_limits<SIZE_T>::max)() - add)
        return false;
    *result = value + add;
    return true;
}

struct Handle {
    HANDLE value = nullptr;

    Handle() = default;
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() {
        if (value)
            CloseHandle(value);
    }
};

// Outcome of a shared precondition step: ok, or a status + message the caller
// routes through its own finish() so cleanup and reporting stay per-method.
struct Precheck {
    bool ok = false;
    ResultStatus status = ResultStatus::OperationFailed;
    std::wstring message;
};

// Input and precondition validation shared by every injection method. No target
// handle is opened until these pass. Kept in one place so the reuse guards and
// the supported-payload rules cannot drift between the three methods.
Precheck ValidateCommonInputs(const ProcessInfo& target,
                              const std::wstring& dllPath, DWORD timeoutMs,
                              const PeInfo& payload, nt::Api& api) {
    if (target.pid == 0)
        return {false, ResultStatus::InvalidInput, L"target PID is zero"};
    if (target.creationTime == 0)
        return {false, ResultStatus::TargetUnavailable,
                L"target creation time is unavailable; refusing to rely on a "
                L"possibly reused PID"};
    if (dllPath.empty())
        return {false, ResultStatus::InvalidInput, L"payload path is empty"};
    if (dllPath.size() > kMaxPathBytes / sizeof(wchar_t) - 1)
        return {false, ResultStatus::InvalidInput,
                L"payload path exceeds the supported 32,767 characters"};
    if (timeoutMs < 100 || timeoutMs > 600000)
        return {false, ResultStatus::InvalidInput,
                L"timeout is outside the supported range"};
    if (!api.ready)
        return {false, ResultStatus::OperationFailed,
                L"native API unavailable: " + api.loadError};
    if (payload.status != PeStatus::Ok ||
        payload.machine != PeMachine::Amd64 || !payload.is64Bit ||
        !payload.isDll)
        return {false, ResultStatus::UnsupportedArchitecture,
                L"payload is not a supported native x64 DLL"};
    Trace(L"inputs validated: pid=" + std::to_wstring(target.pid) +
          L" timeout=" + std::to_wstring(timeoutMs));
    return {true, ResultStatus::Success, L""};
}

// Open the target, confirm it is still the enumerated process (guarding against
// PID reuse between enumeration and open) and that it is a native x64 process.
// On success *process holds the opened handle and Stage::Open has been reported
// begin/end. Shared so the identity and architecture guards are defined once.
Precheck OpenAndValidateTarget(const ProcessInfo& target, nt::Api& api,
                               Handle* process, const ProgressSink& progress) {
    auto report = [&](Stage stage, bool begin, std::wstring detail) {
        if (progress)
            progress(stage, begin, detail);
    };

    report(Stage::Open, true, L"");
    nt::ObjectAttributes attributes{};
    attributes.Length = sizeof(attributes);
    nt::ClientId processId{
        reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(target.pid)), nullptr};
    const nt::Status openStatus = api.NtOpenProcess(
        &process->value, kProcessAccess, &attributes, &processId);
    if (!nt::Ok(openStatus) || !process->value)
        return {false, ResultStatus::TargetUnavailable,
                L"cannot open pid " + std::to_wstring(target.pid) + L" (" +
                    nt::FormatStatus(openStatus) + L")"};
    Trace(L"NtOpenProcess pid=" + std::to_wstring(target.pid) + L" -> " +
          nt::FormatStatus(openStatus));

    ULONGLONG actualCreation = 0;
    std::wstring identityError;
    if (!QueryProcessCreationTime(process->value, &actualCreation,
                                  &identityError))
        return {false, ResultStatus::TargetUnavailable,
                L"cannot verify target identity: " + identityError};
    if (actualCreation != target.creationTime)
        return {false, ResultStatus::TargetUnavailable,
                L"pid " + std::to_wstring(target.pid) +
                    L" was reused or the target exited during enumeration"};

    std::wstring architectureError;
    const Architecture architecture =
        QueryArchitecture(process->value, &architectureError);
    if (architecture == Architecture::Unknown)
        return {false, ResultStatus::TargetUnavailable,
                L"cannot determine target architecture: " + architectureError};
    if (architecture != Architecture::X64)
        return {false, ResultStatus::UnsupportedArchitecture,
                L"target architecture is " +
                    std::wstring(ArchitectureName(architecture)) +
                    L"; loonie supports native x64 targets only"};

    Trace(L"target verified: pid=" + std::to_wstring(target.pid) + L" (" +
          target.imageName + L") x64");
    report(Stage::Open, false,
           L"pid " + std::to_wstring(target.pid) + L" (" + target.imageName +
               L")");
    return {true, ResultStatus::Success, L""};
}

nt::Status Allocate(HANDLE process, SIZE_T size, ULONG protect, void** out) {
    void* base = nullptr;
    SIZE_T region = size;
    const nt::Status status = nt::GetApi().NtAllocateVirtualMemory(
        process, &base, 0, &region, MEM_COMMIT | MEM_RESERVE, protect);
    if (!nt::Ok(status))
        return status;
    if (!base)
        return nt::kStatusUnsuccessful;
    Trace(L"NtAllocateVirtualMemory " + std::to_wstring(size) + L" bytes -> 0x" +
          ([&] {
              wchar_t buf[32];
              swprintf_s(buf, L"%llx", reinterpret_cast<ULONGLONG>(base));
              return std::wstring(buf);
          })());
    *out = base;
    return status;
}

std::wstring FileNameOf(const std::wstring& path) {
    const std::size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? path : path.substr(slash + 1);
}

bool FindSystemModuleBase(HANDLE process, const std::wstring& fileName,
                          ULONGLONG* outBase);

// kernel32 and ntdll normally share one base across every process in a boot
// session, but that is an assumption about another process's address space.
// Verify it instead: take the export's RVA from the host's copy of the module
// and apply it to the base of the same module read from the target's own
// loader list. Returns 0 when the target's loader list does not show the
// module, the export is missing, or the RVA is implausible; callers fail
// closed rather than embed a guessed address.
ULONGLONG ResolveTargetExport(HANDLE process, HMODULE hostModule,
                              const char* name) {
    if (!hostModule)
        return 0;
    // Heap, not stack: a module path can be 32 KiB wide characters.
    std::wstring path(32768, L'\0');
    const DWORD chars = GetModuleFileNameW(hostModule, path.data(),
                                           static_cast<DWORD>(path.size()));
    if (chars == 0 || chars >= path.size())
        return 0;
    path.resize(chars);

    ULONGLONG targetBase = 0;
    if (!FindSystemModuleBase(process, FileNameOf(path), &targetBase) ||
        targetBase == 0)
        return 0;

    const FARPROC proc = GetProcAddress(hostModule, name);
    if (!proc)
        return 0;
    const ULONGLONG rva = reinterpret_cast<ULONGLONG>(proc) -
                          reinterpret_cast<ULONGLONG>(hostModule);
    // kernel32 and ntdll are a few MiB; a larger "RVA" is not something this
    // mechanism should be embedding in the target.
    if (rva == 0 || rva >= 0x10000000ull)
        return 0;
    const ULONGLONG resolved = targetBase + rva;
    Trace(L"resolved " + std::wstring(name, name + strlen(name)) + L" -> 0x" +
          ([&] {
              wchar_t buf[32];
              swprintf_s(buf, L"%llx", resolved);
              return std::wstring(buf);
          })());
    return resolved;
}

enum class StageResult { Ok, AllocFailed, WriteFailed };

// Place the payload path in a fresh read/write page in the target. *remote is
// set to the allocation even when the write fails, so the caller can still free
// or account for it.
StageResult StagePayloadPath(HANDLE process, const std::wstring& path,
                             void** remote, nt::Status* status) {
    const SIZE_T bytes = (path.size() + 1) * sizeof(wchar_t);
    *remote = nullptr;
    *status = Allocate(process, bytes, PAGE_READWRITE, remote);
    if (!nt::Ok(*status) || !*remote)
        return StageResult::AllocFailed;

    SIZE_T written = 0;
    *status = nt::GetApi().NtWriteVirtualMemory(process, *remote, path.c_str(),
                                                bytes, &written);
    if (!nt::Ok(*status) || written != bytes)
        return StageResult::WriteFailed;
    Trace(L"path staged: " + std::to_wstring(bytes) + L" bytes at 0x" +
          ([&] {
              wchar_t buf[32];
              swprintf_s(buf, L"%llx", reinterpret_cast<ULONGLONG>(*remote));
              return std::wstring(buf);
          })());
    return StageResult::Ok;
}

std::wstring StagePathError(StageResult result, nt::Status status) {
    if (result == StageResult::AllocFailed)
        return L"remote allocation failed (" + nt::FormatStatus(status) +
               L"); the target may be elevated, protected or exiting";
    return L"path write failed (" + nt::FormatStatus(status) + L")";
}

// Owns the two remote regions. Cleanup is explicit so its outcome can be
// reported; pages a thread may still execute in are abandoned, not freed.
struct RemotePages {
    HANDLE process = nullptr;
    void* code = nullptr;
    void* data = nullptr;
    bool safeToFree = true;
    bool finalized = false;

    bool owns() const { return code != nullptr || data != nullptr; }

    void abandon() { finalized = true; }

    CleanupStatus Release(std::wstring* detail) {
        finalized = true;
        if (!owns())
            return CleanupStatus::Complete;
        if (!safeToFree) {
            if (detail)
                *detail = L"remote pages may still be referenced";
            return CleanupStatus::Incomplete;
        }

        const DWORD wait = WaitForSingleObject(process, 0);
        if (wait == WAIT_OBJECT_0) {
            code = nullptr;
            data = nullptr;
            return CleanupStatus::NotRequired;
        }

        nt::Api& api = nt::GetApi();
        std::wstring errors;

        auto releaseRegion = [&](void** base, const wchar_t* name) {
            if (!*base)
                return;
            void* address = *base;
            SIZE_T size = 0;
            const nt::Status status = api.ready
                                          ? api.NtFreeVirtualMemory(
                                                process, &address, &size,
                                                MEM_RELEASE)
                                          : nt::kStatusUnsuccessful;
            if (nt::Ok(status)) {
                *base = nullptr;
                return;
            }
            if (!errors.empty())
                errors += L"; ";
            errors += std::wstring(name) + L" " + nt::FormatStatus(status);
        };

        releaseRegion(&code, L"code");
        releaseRegion(&data, L"data");
        if (!errors.empty()) {
            if (detail)
                *detail = errors;
            return CleanupStatus::Incomplete;
        }
        return CleanupStatus::Complete;
    }

    ~RemotePages() {
        if (finalized || !safeToFree || !owns())
            return;
        nt::Api& api = nt::GetApi();
        if (!api.ready)
            return;
        SIZE_T size = 0;
        if (code) {
            void* address = code;
            api.NtFreeVirtualMemory(process, &address, &size, MEM_RELEASE);
        }
        if (data) {
            void* address = data;
            api.NtFreeVirtualMemory(process, &address, &size, MEM_RELEASE);
        }
    }
};

enum class ExitState { Running, Exited, Unknown };

ExitState QueryExitState(HANDLE handle, std::wstring* error) {
    const DWORD wait = WaitForSingleObject(handle, 0);
    if (wait == WAIT_OBJECT_0)
        return ExitState::Exited;
    if (wait == WAIT_TIMEOUT)
        return ExitState::Running;
    if (error)
        *error =
            L"WaitForSingleObject failed (" + Win32Code(GetLastError()) + L")";
    return ExitState::Unknown;
}

// A TID can be reused between enumeration and opening the thread. Confirm that
// the opened handle still refers to the enumerated thread of the target
// process before anything is done to it. If the identity cannot be established,
// the thread is refused.
struct ThreadIdentity {
    bool verified = false;
    std::wstring error;
};

ThreadIdentity VerifyThreadIdentity(HANDLE thread, DWORD pid, DWORD tid,
                                    ULONGLONG enumeratedCreationTime) {
    const DWORD ownerPid = GetProcessIdOfThread(thread);
    if (ownerPid != pid)
        return {false, L"thread is owned by pid " +
                           std::to_wstring(ownerPid) + L", not the target"};

    const DWORD actualTid = GetThreadId(thread);
    if (actualTid != tid)
        return {false, L"thread id changed after enumeration"};

    FILETIME created{};
    FILETIME exited{};
    FILETIME kernel{};
    FILETIME user{};
    if (!GetThreadTimes(thread, &created, &exited, &kernel, &user)) {
        return {false, L"cannot verify thread identity (Win32 " +
                           std::to_wstring(GetLastError()) + L")"};
    }
    const ULONGLONG actualCreation =
        (static_cast<ULONGLONG>(created.dwHighDateTime) << 32) |
        created.dwLowDateTime;
    if (enumeratedCreationTime == 0)
        return {false, L"enumerated thread creation time is unknown"};
    if (actualCreation != enumeratedCreationTime)
        return {false, L"tid was reused after enumeration"};

    return {true, L""};
}

enum class Departure { Departed, StillPresent, ThreadExited, Unknown };

struct DepartureResult {
    Departure kind = Departure::Unknown;
    std::wstring detail;
};

DepartureResult CheckDeparted(HANDLE thread, const Region& code,
                              const Region& data, DWORD timeoutMs) {
    nt::Api& api = nt::GetApi();
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;

    for (;;) {
        std::wstring exitError;
        const ExitState exit = QueryExitState(thread, &exitError);
        if (exit == ExitState::Exited)
            return {Departure::ThreadExited, L"thread exited"};
        if (exit == ExitState::Unknown)
            return {Departure::Unknown, exitError};

        CONTEXT context{};
        context.ContextFlags = CONTEXT_CONTROL;
        const nt::Status status = api.NtGetContextThread(thread, &context);
        if (!nt::Ok(status)) {
            // A context query failure is not evidence that the thread exited.
            if (QueryExitState(thread, nullptr) == ExitState::Exited)
                return {Departure::ThreadExited, L"thread exited"};
            return {Departure::Unknown,
                    L"NtGetContextThread failed (" +
                        nt::FormatStatus(status) + L")"};
        }

        const bool inCode = code.Contains(context.Rip);
        const bool inData = data.Contains(context.Rsp);
        if (context.Rip == 0) {
            return {Departure::Unknown,
                    L"context query returned an empty instruction pointer"};
        }
        if (!inCode && !inData)
            return {Departure::Departed,
                    L"thread left the stub and private stack"};

        if (GetTickCount64() >= deadline)
            return {Departure::StillPresent,
                    L"thread still referenced the stub after " +
                        std::to_wstring(timeoutMs) + L" ms"};
        Sleep(1);
    }
}

struct RecoveryOutcome {
    RecoveryStatus status = RecoveryStatus::Unconfirmed;
    std::wstring detail;
};

#ifndef XSTATE_MASK_AVX
#define XSTATE_MASK_AVX (0x4ull)
#endif

// A captured thread context. When the OS and CPU expose AVX/AVX-512 (XSAVE)
// state, the capture is "extended": the upper vector registers (YMM/ZMM, mask
// registers) are included, so a hijacked thread's vector state survives the
// stub running on it. When they are not, or the extended-context APIs refuse,
// it falls back to a plain CONTEXT_FULL capture (integer, control and the
// legacy SSE/FXSAVE area) - never worse than before. The CONTEXT lives inside
// storage; keep this object alive while ctx is used.
struct ThreadContext {
    std::vector<unsigned char> storage;
    PCONTEXT ctx = nullptr;
    bool extended = false;
};

bool CaptureThreadContext(HANDLE thread, ThreadContext* out) {
    nt::Api& api = nt::GetApi();
    out->ctx = nullptr;
    out->extended = false;

    DWORD flags = CONTEXT_FULL;
    DWORD64 mask = 0;
    const DWORD64 features = GetEnabledXStateFeatures();
    DWORD64 wanted = XSTATE_MASK_AVX;
#ifdef XSTATE_MASK_AVX512
    wanted |= XSTATE_MASK_AVX512;
#endif
    if (features & wanted) {
        flags = CONTEXT_FULL | CONTEXT_XSTATE;
        mask = features & wanted;
    }

    DWORD length = 0;
    InitializeContext(nullptr, flags, nullptr, &length);  // sizes the buffer
    if (length == 0 || length > 64u * 1024u)
        length = sizeof(CONTEXT) + 2048;  // generous, safe fallback
    out->storage.assign(length, 0);

    auto layout = [&](DWORD useFlags) -> PCONTEXT {
        PCONTEXT ctx = nullptr;
        DWORD cap = static_cast<DWORD>(out->storage.size());
        if (!InitializeContext(out->storage.data(), useFlags, &ctx, &cap) ||
            !ctx)
            return nullptr;
        ctx->ContextFlags = useFlags;
        return ctx;
    };

    PCONTEXT ctx = layout(flags);
    if (ctx && (flags & CONTEXT_XSTATE) && mask != 0)
        SetXStateFeaturesMask(ctx, mask);

    // If the extended layout or its read fails, retry once with a plain
    // CONTEXT_FULL so a usable thread is never skipped over this.
    if (!ctx || !nt::Ok(api.NtGetContextThread(thread, ctx))) {
        if (!(flags & CONTEXT_XSTATE))
            return false;
        flags = CONTEXT_FULL;
        ctx = layout(flags);
        if (!ctx || !nt::Ok(api.NtGetContextThread(thread, ctx)))
            return false;
    }

    out->ctx = ctx;
    out->extended = (flags & CONTEXT_XSTATE) != 0;
    Trace(L"context captured: extended=" +
          std::wstring(out->extended ? L"yes" : L"no"));
    return true;
}

// Restore the saved context and verify departure. suspendedByUs is true when an
// earlier NtSuspendThread has not yet been balanced by a resume. `saved` points
// into a ThreadContext buffer and is written back verbatim, so an extended
// capture (ContextFlags carrying CONTEXT_XSTATE) restores AVX/AVX-512 state too;
// it must not be copied by value, which would drop the linked XSAVE area.
//
// The context goes back only once the loader lock is released - either Rip is
// inside the stub (never-scheduled entry or parked) or the stub's done flag is
// set (LoadLibraryW has returned). The done flag matters because the park is
// Sleep(0x7FFFFFFF): a parked thread sits in kernel32, outside the code region,
// and is exactly the state a clean restore waits for. Forcing the context back
// any earlier abandons an in-flight loader call and strands the lock, which
// deadlocks or crashes the target. So while neither condition holds, the thread
// is left running toward the stub; if it never gets there within timeoutMs, it
// is left running untouched and recovery is reported unconfirmed.
RecoveryOutcome RestoreThread(HANDLE process, HANDLE thread, PCONTEXT saved,
                              const Region& code, const Region& data,
                              ULONGLONG doneAddress, DWORD timeoutMs,
                              bool suspendedByUs) {
    nt::Api& api = nt::GetApi();

    std::wstring exitError;
    ExitState exit = QueryExitState(thread, &exitError);
    if (exit == ExitState::Exited)
        return {RecoveryStatus::NotApplicable, L"thread exited"};
    if (exit == ExitState::Unknown)
        return {RecoveryStatus::Unconfirmed, exitError};

    bool suspended = suspendedByUs;
    auto ensureSuspended = [&]() -> nt::Status {
        if (suspended)
            return 0;
        ULONG previous = 0;
        const nt::Status status = api.NtSuspendThread(thread, &previous);
        if (nt::Ok(status))
            suspended = true;
        return status;
    };
    auto resumeIfSuspended = [&]() {
        if (suspended) {
            api.NtResumeThread(thread, nullptr);
            suspended = false;
        }
    };

    // Wait for the thread to reach the stub (Rip in the code region) before
    // touching its context. While it is not there it is still inside the call
    // we initiated, so we let it keep running toward the stub rather than
    // clobber it. Give up after timeoutMs without ever forcing the context.
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    for (;;) {
        const nt::Status suspend = ensureSuspended();
        if (!nt::Ok(suspend)) {
            if (QueryExitState(thread, nullptr) == ExitState::Exited)
                return {RecoveryStatus::NotApplicable, L"thread exited"};
            return {RecoveryStatus::Unconfirmed,
                    L"NtSuspendThread failed (" + nt::FormatStatus(suspend) +
                        L")"};
        }

        CONTEXT current{};
        current.ContextFlags = CONTEXT_CONTROL;
        const nt::Status got = api.NtGetContextThread(thread, &current);
        if (!nt::Ok(got)) {
            if (QueryExitState(thread, nullptr) == ExitState::Exited)
                return {RecoveryStatus::NotApplicable, L"thread exited"};
            resumeIfSuspended();
            return {RecoveryStatus::Unconfirmed,
                    L"NtGetContextThread failed (" + nt::FormatStatus(got) +
                        L")"};
        }
        if (current.Rip != 0) {
            // The done flag is sticky 0 -> 1 and written by the stub before it
            // signals the event; once set, the loader lock is released and the
            // restore is safe even while the thread parks in Sleep outside
            // the code region. A read failure is not evidence of anything, so
            // it leaves done at 0 and the Rip check decides.
            std::uint32_t done = 0;
            SIZE_T doneGot = 0;
            api.NtReadVirtualMemory(process,
                                    reinterpret_cast<void*>(doneAddress),
                                    &done, sizeof(done), &doneGot);
            if (done == 1 || code.Contains(current.Rip))
                break;  // in the stub or past the load: safe to restore
        }

        // Not in the stub yet. Out of time means the load never returned; leave
        // the thread running untouched (never force a loader-locked context).
        if (GetTickCount64() >= deadline) {
            resumeIfSuspended();
            return {RecoveryStatus::Unconfirmed,
                    L"thread did not return to the stub within " +
                        std::to_wstring(timeoutMs) +
                        L" ms (likely still inside LoadLibraryW); its context "
                        L"was left untouched and the remote pages are kept"};
        }
        resumeIfSuspended();
        Sleep(1);
    }

    // Rip is in the stub. Write the captured context back as-is so any XSAVE
    // area is preserved; retry once, since the thread cannot run while
    // suspended. Two refusals fail.
    nt::Status set = api.NtSetContextThread(thread, saved);
    if (!nt::Ok(set))
        set = api.NtSetContextThread(thread, saved);
    if (!nt::Ok(set)) {
        const nt::Status resume = api.NtResumeThread(thread, nullptr);
        if (QueryExitState(thread, nullptr) == ExitState::Exited)
            return {RecoveryStatus::NotApplicable,
                    L"thread exited during context restoration"};
        std::wstring detail = L"NtSetContextThread failed (" +
                              nt::FormatStatus(set) + L"); NtResumeThread ";
        detail += nt::Ok(resume) ? L"succeeded"
                                 : L"failed (" + nt::FormatStatus(resume) +
                                       L")";
        return {RecoveryStatus::Unconfirmed, std::move(detail)};
    }

    suspended = false;  // the restored context is in place; resume it below
    const nt::Status resume = api.NtResumeThread(thread, nullptr);
    if (!nt::Ok(resume)) {
        return {RecoveryStatus::Unconfirmed,
                L"context was written but NtResumeThread failed (" +
                    nt::FormatStatus(resume) +
                    L"); the thread may remain suspended"};
    }

    const DepartureResult departure =
        CheckDeparted(thread, code, data, timeoutMs);
    switch (departure.kind) {
        case Departure::Departed:
            // Restored only from inside the stub, so a clean departure is a
            // confirmed recovery.
            return {RecoveryStatus::Confirmed, departure.detail};
        case Departure::ThreadExited:
            return {RecoveryStatus::NotApplicable, departure.detail};
        case Departure::StillPresent:
        case Departure::Unknown:
        default:
            return {RecoveryStatus::Unconfirmed, departure.detail};
    }
}

// Reads from the target's address space, failing unless all `size` bytes come
// back. Shared by the loader walk and its visitors.
struct RemoteReader {
    nt::Api* api = nullptr;
    HANDLE process = nullptr;
    bool operator()(ULONGLONG address, void* out, SIZE_T size) const {
        SIZE_T got = 0;
        return nt::Ok(api->NtReadVirtualMemory(
                   process, reinterpret_cast<void*>(address), out, size,
                   &got)) &&
               got == size;
    }
};

// The one cross-process walk of the target's InLoadOrder list; the name search,
// base snapshot and handle check are all visitors over it. For each module it
// calls visit(dllBase, entry, read) and stops early when the visitor returns
// false. `entry` is the LDR_DATA_TABLE_ENTRY, so a visitor can read fields like
// FullDllName through `read`. Bounded; returns false only if the walk could
// not run - never proof of absence. When the module cap is reached with more
// list remaining, *truncated is set: callers treat a truncated walk as
// unreliable rather than as evidence that a module is absent. Offsets (x64):
// PEB.Ldr 0x18; InLoadOrderModuleList 0x10; DllBase 0x30; InLoadOrderLinks at
// 0, so each link is itself an entry.
template <typename Visit>
bool WalkLoaderModules(HANDLE process, Visit&& visit, bool* truncated = nullptr) {
    nt::Api& api = nt::GetApi();
    if (!api.NtQueryInformationProcess)
        return false;

    nt::ProcessBasicInformation pbi{};
    ULONG returned = 0;
    if (!nt::Ok(api.NtQueryInformationProcess(process,
                                              nt::kProcessBasicInformation, &pbi,
                                              sizeof(pbi), &returned)) ||
        !pbi.PebBaseAddress)
        return false;

    const RemoteReader read{&api, process};

    constexpr ULONGLONG kPebLdrOffset = 0x18;
    constexpr ULONGLONG kInLoadOrderListOffset = 0x10;
    constexpr ULONGLONG kDllBaseOffset = 0x30;
    constexpr int kMaxModules = 4096;

    ULONGLONG ldr = 0;
    if (!read(reinterpret_cast<ULONGLONG>(pbi.PebBaseAddress) + kPebLdrOffset,
              &ldr, sizeof(ldr)) ||
        !ldr)
        return false;

    const ULONGLONG listHead = ldr + kInLoadOrderListOffset;
    ULONGLONG link = 0;
    if (!read(listHead, &link, sizeof(link)) || !link)
        return false;

    int visited = 0;
    while (link && link != listHead) {
        if (visited == kMaxModules) {
            if (truncated)
                *truncated = true;
            break;
        }
        ULONGLONG dllBase = 0;
        if (!read(link + kDllBaseOffset, &dllBase, sizeof(dllBase)))
            return false;
        if (!visit(dllBase, link, read))
            return true;  // visitor asked to stop; the walk itself succeeded
        ULONGLONG next = 0;
        if (!read(link, &next, sizeof(next)))
            return false;
        link = next;
        ++visited;
    }
    return true;
}

// Confirm the handle LoadLibraryW returned against the target loader list.
// Unverified means the walk could not be completed (not treated as a failed
// load, since the handle was still returned); NotPresent means the walk
// completed and the base was absent.
VerifyStatus VerifyModuleListed(HANDLE process, ULONGLONG moduleBase) {
    bool found = false;
    bool truncated = false;
    const bool walked = WalkLoaderModules(
        process,
        [&](ULONGLONG base, ULONGLONG, const RemoteReader&) -> bool {
            if (base == moduleBase)
                found = true;
            return true;  // keep walking
        },
        &truncated);
    if (!walked)
        return VerifyStatus::Unverified;
    // A walk that stopped at the module cap cannot prove absence.
    if (!found && truncated)
        return VerifyStatus::Unverified;
    return found ? VerifyStatus::Verified : VerifyStatus::NotPresent;
}

// Snapshot the bases already present in the target before injection, so a
// handle to an already-loaded module can be told apart from a module this run
// actually caused to load. Returns false if the list could not be enumerated
// completely, including a walk truncated at the module cap.
bool SnapshotLoadedBases(HANDLE process, std::vector<ULONGLONG>* bases) {
    bool truncated = false;
    const bool walked = WalkLoaderModules(
        process,
        [&](ULONGLONG base, ULONGLONG, const RemoteReader&) -> bool {
            bases->push_back(base);
            return true;
        },
        &truncated);
    return walked && !truncated;
}

// Read the LDR_DATA_TABLE_ENTRY.FullDllName (UNICODE_STRING) of one loader
// entry through `read`. Offsets (x64): FullDllName at 0x48 - after
// InLoadOrderLinks 0x00, InMemoryOrderLinks 0x10, InInitializationOrderLinks
// 0x20, DllBase 0x30, EntryPoint 0x38 and SizeOfImage 0x40 - so Length at
// 0x48 and Buffer at 0x50, immediately before BaseDllName at 0x58. Fails on
// an unreadable or implausible name, which the callers turn into a failed
// find rather than a skipped entry.
bool ReadFullDllName(ULONGLONG entry, const RemoteReader& read,
                     std::wstring* name) {
    constexpr ULONGLONG kFullDllNameOffset = 0x48;
    USHORT length = 0;
    ULONGLONG buffer = 0;
    if (!read(entry + kFullDllNameOffset, &length, sizeof(length)) ||
        !read(entry + kFullDllNameOffset + 0x8, &buffer, sizeof(buffer)))
        return false;
    if (buffer == 0 || length == 0 || (length % sizeof(wchar_t)) != 0 ||
        length > kMaxPathBytes)
        return false;
    name->assign(length / sizeof(wchar_t), L'\0');
    return read(buffer, name->data(), length);
}

// Case-insensitive, locale-invariant ordinal compare; the same matching rule
// the CLI uses for image names.
bool OrdinalEquals(const std::wstring& left, const std::wstring& right) {
    return CompareStringOrdinal(left.c_str(), static_cast<int>(left.size()),
                                right.c_str(), static_cast<int>(right.size()),
                                TRUE) == CSTR_EQUAL;
}

bool OrdinalHasPrefix(const std::wstring& text, const std::wstring& prefix) {
    if (text.size() < prefix.size())
        return false;
    return OrdinalEquals(text.substr(0, prefix.size()), prefix);
}

// Convert a drive-letter path to the NT form the loader stores in FullDllName
// ("C:\dir\a.dll" -> "\Device\HarddiskVolume4\dir\a.dll"). Fails for paths
// without a DOS drive prefix; UNC payloads resolve through redirector devices
// the loader may spell differently, so those runs report an unverifiable load
// instead of guessing.
bool DosPathToNtPath(const std::wstring& dos, std::wstring* nt) {
    if (dos.size() < 3 || dos[1] != L':' || dos[2] != L'\\')
        return false;
    const std::wstring drive = dos.substr(0, 2);
    const DWORD needed = QueryDosDeviceW(drive.c_str(), nullptr, 0);
    if (needed == 0)
        return false;
    std::wstring target(needed, L'\0');
    const DWORD written = QueryDosDeviceW(drive.c_str(), target.data(), needed);
    if (written == 0)
        return false;
    // The device string is NUL-terminated inside the buffer.
    while (!target.empty() && target.back() == L'\0')
        target.pop_back();
    *nt = target + dos.substr(2);
    return true;
}

// Find a loaded module by its full on-disk path. The loader stores FullDllName
// as an NT path, so the host path is converted once and compared ordinally,
// case-insensitively; a "\??\"-prefixed FullDllName is compared against the
// host path directly. Full-path matching is what lets the APC and thread
// methods tell two different DLLs that share a file name apart. Returns false
// when the list could not be walked; on success *outBase is the match, or 0
// when absent.
bool FindModuleByFullPath(HANDLE process, const std::wstring& path,
                          ULONGLONG* outBase) {
    if (outBase)
        *outBase = 0;

    std::wstring ntPath;
    const bool ntKnown = DosPathToNtPath(path, &ntPath);
    bool readFailed = false;
    const bool walked = WalkLoaderModules(
        process,
        [&](ULONGLONG base, ULONGLONG entry, const RemoteReader& read) -> bool {
            std::wstring full;
            if (!ReadFullDllName(entry, read, &full)) {
                readFailed = true;
                return false;  // stop; treated as a walk failure below
            }
            bool hit = false;
            if (ntKnown && OrdinalEquals(full, ntPath)) {
                hit = true;
            } else if (OrdinalEquals(full, path)) {
                // Some loader entries carry a plain DOS path, not an NT one
                // (verified on Windows 10/11: the main image and several
                // system DLLs read as "C:\WINDOWS\...").
                hit = true;
            } else if (OrdinalHasPrefix(full, L"\\??\\")) {
                hit = OrdinalEquals(full.substr(4), path);
            }
            if (hit) {
                if (outBase)
                    *outBase = base;
                return false;  // stop; match found
            }
            return true;  // keep walking
        });

    return walked && !readFailed;
}

// Find a system module by the file name of its FullDllName, e.g.
// "kernel32.dll". System DLL names are unique across directories, so a file
// name compare has none of the ambiguity that full-path matching exists for.
bool FindSystemModuleBase(HANDLE process, const std::wstring& fileName,
                          ULONGLONG* outBase) {
    if (outBase)
        *outBase = 0;

    bool readFailed = false;
    const bool walked = WalkLoaderModules(
        process,
        [&](ULONGLONG base, ULONGLONG entry, const RemoteReader& read) -> bool {
            std::wstring full;
            if (!ReadFullDllName(entry, read, &full)) {
                readFailed = true;
                return false;  // stop; treated as a walk failure below
            }
            if (OrdinalEquals(FileNameOf(full), fileName)) {
                if (outBase)
                    *outBase = base;
                return false;  // stop; match found
            }
            return true;  // keep walking
        });

    return walked && !readFailed;
}

// Find a module by base name (e.g. "payload.dll"), checking each loader entry's
// FullDllName's file-name component. Returns false when the list could not be
// walked; on success *outBase is the match (or 0 when absent).
bool FindModuleByBaseName(HANDLE process, const std::wstring& baseName,
                          ULONGLONG* outBase) {
    if (outBase)
        *outBase = 0;

    bool readFailed = false;
    const bool walked = WalkLoaderModules(
        process,
        [&](ULONGLONG base, ULONGLONG entry, const RemoteReader& read) -> bool {
            std::wstring full;
            if (!ReadFullDllName(entry, read, &full)) {
                readFailed = true;
                return false;
            }
            if (OrdinalEquals(FileNameOf(full), baseName)) {
                if (outBase)
                    *outBase = base;
                return false;
            }
            return true;
        });

    return walked && !readFailed;
}

// The APC and thread paths both short-circuit when the module is already in
// the target. Fill result with the already-present shape and report whether
// it was.
bool ModuleAlreadyPresent(HANDLE process, const std::wstring& path,
                          InjectResult* result) {
    ULONGLONG base = 0;
    if (!FindModuleByFullPath(process, path, &base) || base == 0)
        return false;
    result->moduleLoaded = true;
    result->moduleBase = static_cast<std::uintptr_t>(base);
    result->verification = VerifyStatus::AlreadyPresent;
    result->recovery = RecoveryStatus::NotApplicable;
    result->cleanup = CleanupStatus::NotRequired;
    return true;
}

// The digest is captured before the target is opened and re-checked once the
// load is confirmed. A mismatch means the on-disk file was replaced between
// validation and load: the module in the target is not the validated image,
// and the run is reported as a failure even though a module did load.
bool PayloadStillValidated(const std::wstring& path,
                           const std::vector<std::uint8_t>& expected,
                           std::wstring* error) {
    if (expected.size() != kSha256Bytes) {
        if (error)
            *error = L"internal error: payload digest has the wrong size";
        return false;
    }
    std::vector<std::uint8_t> actual;
    if (!HashFileSha256(path, &actual, error))
        return false;
    if (actual != expected) {
        if (error) {
            *error =
                L"payload file changed on disk between validation and load "
                L"(SHA-256 mismatch); the module in the target is not the "
                L"validated image";
        }
        return false;
    }
    return true;
}

// Wait reason constants for the thread selection heuristic. These come from the
// KWAIT_REASON enumeration in ntddk.h and describe why a waiting thread is
// waiting; a thread in state kThreadWaiting always has one.
constexpr ULONG kWrUserRequest = 6;    // SleepEx, WaitForSingleObject, etc.
constexpr ULONG kWrQueue = 15;         // waiting on an I/O completion port
constexpr ULONG kWrCriticalSection = 14;

}  // namespace

InjectResult InjectHijack(const ProcessInfo& target,
                          const std::vector<ThreadInfo>& threads,
                          const PeInfo& payload, const std::wstring& dllPath,
                          const std::vector<std::uint8_t>& payloadSha256,
                          DWORD timeoutMs, DWORD recoveryTimeoutMs,
                          const ProgressSink& progress) {
    InjectResult result;
    result.pid = target.pid;

    const ULONGLONG started = GetTickCount64();

    nt::Api& api = nt::GetApi();

    Handle process;
    RemotePages pages;

    // Completion event: a local handle the host waits on, and its duplicate
    // inside the target that the stub signals. Both are released in finish.
    HANDLE localEvent = nullptr;
    HANDLE remoteEvent = nullptr;

    auto report = [&](Stage stage, bool begin, std::wstring detail) {
        if (progress)
            progress(stage, begin, detail);
    };

    auto finish = [&](ResultStatus status,
                      std::wstring message) -> InjectResult {
        if (remoteEvent && process.value) {
            // Close the target-side duplicate so the injection leaves no handle
            // behind in the target.
            HANDLE ignored = nullptr;
            DuplicateHandle(process.value, remoteEvent, nullptr, &ignored, 0,
                            FALSE, DUPLICATE_CLOSE_SOURCE);
            remoteEvent = nullptr;
        }
        if (localEvent) {
            CloseHandle(localEvent);
            localEvent = nullptr;
        }
        if (pages.owns()) {
            if (!pages.safeToFree) {
                pages.abandon();
                result.cleanup = CleanupStatus::Incomplete;
                if (!message.empty())
                    message += L"; ";
                message +=
                    L"remote pages were left mapped because thread recovery "
                    L"was not confirmed";
            } else {
                report(Stage::Release, true, L"");
                std::wstring detail;
                const CleanupStatus cleanup = pages.Release(&detail);
                result.cleanup = cleanup;
                report(Stage::Release, false,
                       cleanup == CleanupStatus::Incomplete ? L"incomplete"
                       : cleanup == CleanupStatus::NotRequired ? L"not needed"
                                                               : L"done");
                if (cleanup == CleanupStatus::Incomplete) {
                    if (!message.empty())
                        message += L"; ";
                    message += L"cleanup incomplete";
                    if (!detail.empty())
                        message += L": " + detail;
                }
            }
        }

        // Unconfirmed recovery is the root condition; abandoned pages are a
        // consequence, not a separate failure.
        if (result.recovery == RecoveryStatus::Unconfirmed) {
            status = ResultStatus::RecoveryUnconfirmed;
        } else if (result.cleanup == CleanupStatus::Incomplete) {
            status = ResultStatus::CleanupIncomplete;
        }

        if (status == ResultStatus::Success &&
            (!result.moduleLoaded ||
             (result.recovery != RecoveryStatus::Confirmed &&
              result.recovery != RecoveryStatus::NotApplicable) ||
             (result.cleanup != CleanupStatus::Complete &&
              result.cleanup != CleanupStatus::NotRequired))) {
            status = ResultStatus::OperationFailed;
        }

        result.status = status;
        result.message = std::move(message);
        result.elapsedMs = static_cast<DWORD>(GetTickCount64() - started);
        return result;
    };

    // Stage 1: input and precondition validation. No target handle is opened
    // until these checks pass.
    if (const Precheck pre =
            ValidateCommonInputs(target, dllPath, timeoutMs, payload, api);
        !pre.ok) {
        return finish(pre.status, pre.message);
    }
    // recoveryTimeoutMs is enforced here too, not only in the CLI, so any
    // caller of the engine gets the same bounds as timeoutMs.
    if (recoveryTimeoutMs < 100 || recoveryTimeoutMs > 60000) {
        return finish(ResultStatus::InvalidInput,
                      L"recovery timeout is outside the supported range");
    }

    const SIZE_T pathBytes = (dllPath.size() + 1) * sizeof(wchar_t);
    SIZE_T controlOffset = 0;
    SIZE_T stackOffset = 0;
    SIZE_T dataSize = 0;
    if (!AlignUp(pathBytes, 16, &controlOffset) ||
        !AlignUp(controlOffset + kControlSize, 16, &stackOffset) ||
        stackOffset > (std::numeric_limits<SIZE_T>::max)() - kStackSize) {
        return finish(ResultStatus::InvalidInput,
                      L"payload path is too large for the remote layout");
    }
    dataSize = stackOffset + kStackSize;

    // Stage 2: open and validate the target identity and architecture.
    if (const Precheck opened =
            OpenAndValidateTarget(target, api, &process, progress);
        !opened.ok) {
        return finish(opened.status, opened.message);
    }
    pages.process = process.value;

    // Reused below when opening candidate threads.
    nt::ObjectAttributes attributes{};
    attributes.Length = sizeof(attributes);

    // Snapshot modules already present, to tell an already-loaded module apart
    // from one this run loaded. Best-effort.
    report(Stage::Prepare, true, L"");
    std::vector<ULONGLONG> preloadedBases;
    const bool preloadKnown =
        SnapshotLoadedBases(process.value, &preloadedBases);

    // Stage 3: resolve the stub's imports and prepare remote resources.
    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    const ULONGLONG loadLibrary =
        kernel32 ? ResolveTargetExport(process.value, kernel32, "LoadLibraryW")
                 : 0;
    const ULONGLONG getLastError =
        kernel32 ? ResolveTargetExport(process.value, kernel32, "GetLastError")
                 : 0;
    const ULONGLONG setEvent =
        kernel32 ? ResolveTargetExport(process.value, kernel32, "SetEvent") : 0;
    const ULONGLONG sleepApi =
        kernel32 ? ResolveTargetExport(process.value, kernel32, "Sleep") : 0;
    if (!loadLibrary || !getLastError || !setEvent || !sleepApi) {
        return finish(ResultStatus::OperationFailed,
                      L"could not resolve kernel32 LoadLibraryW/GetLastError/"
                      L"SetEvent/Sleep in the target's loader list");
    }

    // Create the completion event and duplicate it into the target so the stub
    // can signal it. The host then waits on an event rather than polling.
    localEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!localEvent) {
        return finish(ResultStatus::OperationFailed,
                      L"could not create the completion event (" +
                          Win32Code(GetLastError()) + L")");
    }
    if (!DuplicateHandle(GetCurrentProcess(), localEvent, process.value,
                         &remoteEvent, 0, FALSE, DUPLICATE_SAME_ACCESS) ||
        !remoteEvent) {
        return finish(ResultStatus::OperationFailed,
                      L"could not share the completion event with the target (" +
                          Win32Code(GetLastError()) + L")");
    }

    void* code = nullptr;
    void* data = nullptr;
    const nt::Status codeStatus =
        Allocate(process.value, kCodeSize, PAGE_READWRITE, &code);
    const nt::Status dataStatus =
        nt::Ok(codeStatus)
            ? Allocate(process.value, dataSize, PAGE_READWRITE, &data)
            : codeStatus;
    pages.code = code;
    pages.data = data;
    if (!nt::Ok(codeStatus) || !code || !nt::Ok(dataStatus) || !data) {
        const nt::Status failed =
            !nt::Ok(codeStatus) || !code ? codeStatus : dataStatus;
        return finish(ResultStatus::OperationFailed,
                      L"remote allocation failed (" + nt::FormatStatus(failed) +
                          L"); the target may be elevated, protected or "
                          L"exiting");
    }

    const ULONGLONG codeBase = reinterpret_cast<ULONGLONG>(code);
    const ULONGLONG dataBase = reinterpret_cast<ULONGLONG>(data);
    const ULONGLONG pathAddress = dataBase;
    const ULONGLONG controlAddress = dataBase + controlOffset;
    const ULONGLONG doneAddress = controlAddress;
    const ULONGLONG moduleAddress = controlAddress + sizeof(ULONGLONG);
    const ULONGLONG errorAddress = moduleAddress + sizeof(ULONGLONG);
    const ULONGLONG stackTop = dataBase + stackOffset + kStackSize - 0x40;

    unsigned char stub[kStubCapacity]{};
    const std::size_t stubLength =
        EmitStub(stub, sizeof(stub), loadLibrary, getLastError, setEvent,
                 sleepApi, reinterpret_cast<ULONGLONG>(remoteEvent),
                 pathAddress, moduleAddress, errorAddress, doneAddress);
    if (stubLength == 0) {
        return finish(ResultStatus::OperationFailed,
                      L"internal error: stub did not fit its local buffer");
    }

    std::wstring prepareError;
    auto writeRemote = [&](void* destination, const void* source, SIZE_T length,
                           const wchar_t* what) -> bool {
        SIZE_T written = 0;
        const nt::Status status = api.NtWriteVirtualMemory(
            process.value, destination, source, length, &written);
        if (!nt::Ok(status) || written != length) {
            prepareError = std::wstring(what) + L" failed (" +
                           nt::FormatStatus(status) + L", wrote " +
                           std::to_wstring(written) + L" of " +
                           std::to_wstring(length) + L" bytes)";
            return false;
        }
        return true;
    };

    const unsigned char zeros[kControlSize]{};
    bool prepared =
        writeRemote(code, stub, stubLength, L"stub write") &&
        writeRemote(reinterpret_cast<void*>(pathAddress), dllPath.c_str(),
                    pathBytes, L"path write") &&
        writeRemote(reinterpret_cast<void*>(controlAddress), zeros,
                    sizeof(zeros), L"control reset");

    if (prepared) {
        void* protectBase = code;
        SIZE_T protectSize = kCodeSize;
        ULONG oldProtect = 0;
        const nt::Status protect = api.NtProtectVirtualMemory(
            process.value, &protectBase, &protectSize, PAGE_EXECUTE_READ,
            &oldProtect);
        if (!nt::Ok(protect)) {
            prepareError = L"NtProtectVirtualMemory failed (" +
                           nt::FormatStatus(protect) + L")";
            prepared = false;
        } else {
            const nt::Status flush = api.NtFlushInstructionCache(
                process.value, code, stubLength);
            if (!nt::Ok(flush)) {
                prepareError = L"NtFlushInstructionCache failed (" +
                               nt::FormatStatus(flush) + L")";
                prepared = false;
            }
        }
    }

    if (!prepared) {
        return finish(ResultStatus::OperationFailed,
                      L"could not prepare the remote stub: " + prepareError);
    }
    report(Stage::Prepare, false, L"stub armed");

    // Stage 4: candidate selection. The heuristic scores each thread on how
    // suitable it is for hijacking; lower scores are preferred.
    //
    // Score breakdown:
    //   Waiting + WrUserRequest or WrQueue:  0  (ideal: thread is parked in a
    //       user wait and will execute the redirected context immediately on
    //       resume; these wait reasons indicate voluntary, interruptible waits)
    //   Waiting + other reason:             10  (still waiting, but the reason
    //       is less predictable)
    //   Running / Ready / Standby:          20  (must be interrupted mid-work)
    //   Other state:                        30
    //
    // Penalties (cumulative):
    //   First-listed thread (likely main): +50  (main thread runs the message
    //       loop and UI; hijacking it risks a visible hang)
    //   Owns a window:                     +30  (same risk as main thread, but
    //       weaker signal since worker threads can own windows too)
    //   WrCriticalSection:                +100  (thread is waiting to enter a
    //       critical section; redirecting it risks a deadlock)
    //   High kernel time ratio (>80%):     +20  (thread spends most of its time
    //       in kernel calls, suggesting a system or driver worker that may be
    //       difficult to interrupt cleanly)
    struct Candidate {
        DWORD tid = 0;
        ULONG state = 0;
        int score = 0;
        bool window = false;
        ULONGLONG creationTime = 0;
    };

    const std::vector<ProcessWindow> windows = QueryProcessWindows(target.pid);
    auto ownsWindow = [&](DWORD tid) {
        for (const ProcessWindow& window : windows) {
            if (window.tid == tid)
                return true;
        }
        return false;
    };

    std::vector<Candidate> candidates;
    for (std::size_t i = 0; i < threads.size(); ++i) {
        const ThreadInfo& thread = threads[i];
        if (thread.state == nt::kThreadTerminated)
            continue;
        if (thread.state == nt::kThreadWaiting &&
            thread.waitReason == nt::kWaitSuspended)
            continue;

        int score = 0;
        if (thread.state == nt::kThreadWaiting) {
            if (thread.waitReason == kWrUserRequest ||
                thread.waitReason == kWrQueue)
                score = 0;
            else
                score = 10;
        } else if (thread.state == nt::kThreadRunning ||
                   thread.state == nt::kThreadReady ||
                   thread.state == nt::kThreadStandby) {
            score = 20;
        } else {
            score = 30;
        }

        // Penalise the first listed thread (often the main thread) when other
        // candidates exist.
        const bool firstListed = (i == 0 && threads.size() > 1);
        if (firstListed)
            score += 50;

        const bool window = ownsWindow(thread.tid);
        if (window)
            score += 30;

        if (thread.state == nt::kThreadWaiting &&
            thread.waitReason == kWrCriticalSection)
            score += 100;

        // Penalise threads that spend most of their time in kernel mode.
        const LONGLONG totalTime = thread.kernelTime + thread.userTime;
        if (totalTime > 0 && thread.kernelTime > 0) {
            const double kernelRatio =
                static_cast<double>(thread.kernelTime) /
                static_cast<double>(totalTime);
            if (kernelRatio > 0.80)
                score += 20;
        }

        candidates.push_back(Candidate{thread.tid, thread.state, score,
                                       window, thread.creationTime});
        Trace(L"candidate tid=" + std::to_wstring(thread.tid) +
              L" state=" + std::to_wstring(thread.state) +
              L" wait=" + std::to_wstring(thread.waitReason) +
              L" score=" + std::to_wstring(score) +
              (firstListed ? L" (main)" : L"") +
              (window ? L" (window)" : L""));
    }

    std::stable_sort(candidates.begin(), candidates.end(),
                     [](const Candidate& a, const Candidate& b) {
                         return a.score < b.score;
                     });

    if (candidates.empty()) {
        return finish(ResultStatus::OperationFailed,
                      L"no usable threads (all suspended or terminated)");
    }

    Trace(L"selected " + std::to_wstring(candidates.size()) +
          L" candidates; best tid=" + std::to_wstring(candidates.front().tid) +
          L" score=" + std::to_wstring(candidates.front().score));

    const Region codeRegion{codeBase, codeBase + kCodeSize};
    const Region dataRegion{dataBase, dataBase + dataSize};
    const ULONGLONG overallDeadline = GetTickCount64() + timeoutMs;

    bool loaded = false;
    bool attempted = false;

    for (std::size_t index = 0; index < candidates.size() && !loaded; ++index) {
        const Candidate& candidate = candidates[index];
        if (GetTickCount64() >= overallDeadline)
            break;

        // A stale completion flag would turn a failed attempt into a false
        // success. Refuse to continue if it cannot be cleared.
        SIZE_T cleared = 0;
        const nt::Status clearStatus = api.NtWriteVirtualMemory(
            process.value, reinterpret_cast<void*>(controlAddress), zeros,
            sizeof(zeros), &cleared);
        if (!nt::Ok(clearStatus) || cleared != sizeof(zeros)) {
            return finish(ResultStatus::OperationFailed,
                          L"cannot reset the remote completion state (" +
                              nt::FormatStatus(clearStatus) + L")");
        }
        ResetEvent(localEvent);

        HANDLE rawThread = nullptr;
        nt::ClientId threadId{
            nullptr,
            reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(candidate.tid))};
        const nt::Status threadStatus = api.NtOpenThread(
            &rawThread, kThreadAccess, &attributes, &threadId);
        Handle thread;
        thread.value = rawThread;
        if (!nt::Ok(threadStatus) || !thread.value)
            continue;

        // A reused TID would redirect someone else's thread. Refuse the
        // candidate unless the opened handle is the enumerated thread.
        const ThreadIdentity identity =
            VerifyThreadIdentity(thread.value, target.pid, candidate.tid,
                                 candidate.creationTime);
        if (!identity.verified)
            continue;

        ULONG previousSuspend = 0;
        const nt::Status suspend =
            api.NtSuspendThread(thread.value, &previousSuspend);
        if (!nt::Ok(suspend))
            continue;
        if (previousSuspend != 0) {
            const nt::Status resume = api.NtResumeThread(thread.value, nullptr);
            if (!nt::Ok(resume)) {
                result.recovery = RecoveryStatus::Unconfirmed;
                return finish(ResultStatus::OperationFailed,
                              L"tid " + std::to_wstring(candidate.tid) +
                                  L" was already suspended and could not be "
                                  L"resumed (" + nt::FormatStatus(resume) +
                                  L")");
            }
            continue;
        }

        attempted = true;
        Trace(L"hijacking tid=" + std::to_wstring(candidate.tid));
        // Capture integer/control/legacy-FP and, where available, the AVX/
        // AVX-512 XSAVE state, so the thread's vector registers survive the
        // stub running on it and are restored intact.
        ThreadContext saved;
        if (!CaptureThreadContext(thread.value, &saved) || !saved.ctx ||
            saved.ctx->Rip == 0) {
            const nt::Status resume = api.NtResumeThread(thread.value, nullptr);
            if (!nt::Ok(resume)) {
                result.recovery = RecoveryStatus::Unconfirmed;
                return finish(ResultStatus::OperationFailed,
                              L"tid " + std::to_wstring(candidate.tid) +
                                  L" context query failed and NtResumeThread "
                                  L"also failed (" +
                                  nt::FormatStatus(resume) + L")");
            }
            continue;
        }

        // The hijack set only needs to redirect control: copy out the legacy
        // CONTEXT, drop the XSTATE bit, and change Rip/Rsp. The thread's live
        // vector state is left untouched and restored from `saved` afterwards.
        CONTEXT hijacked = *saved.ctx;
        hijacked.ContextFlags = CONTEXT_FULL;
        hijacked.Rip = static_cast<DWORD64>(codeBase);
        hijacked.Rsp = static_cast<DWORD64>(stackTop);

        const nt::Status setContext =
            api.NtSetContextThread(thread.value, &hijacked);
        if (!nt::Ok(setContext)) {
            const nt::Status resume = api.NtResumeThread(thread.value, nullptr);
            if (!nt::Ok(resume)) {
                result.recovery = RecoveryStatus::Unconfirmed;
                return finish(ResultStatus::OperationFailed,
                              L"tid " + std::to_wstring(candidate.tid) +
                                  L" context update failed and "
                                  L"NtResumeThread also failed (" +
                                  nt::FormatStatus(resume) + L")");
            }
            continue;
        }

        // From this point the thread may execute the stub. Do not free the
        // remote pages until departure has been confirmed.
        pages.safeToFree = false;
        report(Stage::Hijack, true, std::to_wstring(candidate.tid));

        if (candidate.window) {
            for (const ProcessWindow& window : windows) {
                if (window.tid == candidate.tid)
                    PostMessageW(window.hwnd, WM_NULL, 0, 0);
            }
        }

        const nt::Status resume = api.NtResumeThread(thread.value, nullptr);
        if (!nt::Ok(resume)) {
            const RecoveryOutcome recovery = RestoreThread(
                process.value, thread.value, saved.ctx, codeRegion, dataRegion,
                doneAddress, recoveryTimeoutMs, true);
            result.recovery = recovery.status;
            if (recovery.status == RecoveryStatus::Confirmed ||
                recovery.status == RecoveryStatus::NotApplicable) {
                pages.safeToFree = true;
            }
            return finish(ResultStatus::OperationFailed,
                          L"tid " + std::to_wstring(candidate.tid) +
                              L" could not be resumed after the context "
                              L"update (" + nt::FormatStatus(resume) +
                              L"); " + recovery.detail);
        }

        report(Stage::Hijack, false, L"resumed");
        report(Stage::Await, true, L"");

        bool doneKnown = false;
        bool targetExited = false;
        bool threadExited = false;
        std::wstring waitError;

        // Wait on the stub's completion event plus the process and thread
        // handles, so an exit wakes us immediately and there is no poll.
        const HANDLE waitHandles[3] = {localEvent, process.value, thread.value};
        auto waitUntil = [&](ULONGLONG deadlineTick) -> DWORD {
            const ULONGLONG now = GetTickCount64();
            ULONGLONG remain = deadlineTick > now ? deadlineTick - now : 0;
            if (remain > 0xFFFFFFFEull)
                remain = 0xFFFFFFFEull;  // cap below INFINITE
            return WaitForMultipleObjects(3, waitHandles, FALSE,
                                          static_cast<DWORD>(remain));
        };
        auto recordWait = [&](DWORD waited) {
            if (waited == WAIT_OBJECT_0)
                doneKnown = true;
            else if (waited == WAIT_OBJECT_0 + 1)
                targetExited = true;
            else if (waited == WAIT_OBJECT_0 + 2)
                threadExited = true;
            else if (waited == WAIT_FAILED)
                waitError = L"wait on the completion event failed (Win32 " +
                            std::to_wstring(GetLastError()) + L")";
        };

        // A thread blocked in a kernel wait when it was hijacked never runs the
        // redirected context - its pending wait pins Rip at the stub entry. So
        // probe briefly; if Rip has not moved, restore the thread and try the
        // next candidate instead of burning the whole budget. Only a thread that
        // has started gets the remaining time, so a slow load is not dropped.
        //
        // 300 ms is long enough for a runnable or lightly-loaded thread to be
        // scheduled and begin executing the stub, and short enough that a full
        // candidate list does not burn the entire timeout on unresponsive
        // threads. Measured on Windows 10/11: a thread that will run reaches
        // the stub within single-digit milliseconds in practice; 300 ms gives
        // a generous margin for heavily loaded machines while still cycling
        // through candidates quickly.
        constexpr ULONGLONG kLivenessProbeMs = 300;
        const ULONGLONG probeDeadline =
            (std::min)(overallDeadline, GetTickCount64() + kLivenessProbeMs);
        recordWait(waitUntil(probeDeadline));

        bool tryNextCandidate = false;
        if (!doneKnown && !targetExited && !threadExited && waitError.empty()) {
            ULONG prev = 0;
            if (nt::Ok(api.NtSuspendThread(thread.value, &prev))) {
                CONTEXT probe{};
                probe.ContextFlags = CONTEXT_CONTROL;
                const bool gotCtx =
                    nt::Ok(api.NtGetContextThread(thread.value, &probe));
                if (QueryExitState(thread.value, nullptr) ==
                    ExitState::Exited) {
                    threadExited = true;
                } else if (gotCtx && probe.Rip != 0 && probe.Rip != codeBase) {
                    // Executing the stub: commit the remaining budget to it.
                    Trace(L"tid=" + std::to_wstring(candidate.tid) +
                          L" executing stub, committing remaining budget");
                    api.NtResumeThread(thread.value, nullptr);
                    recordWait(waitUntil(overallDeadline));
                } else {
                    // Never scheduled our code (a wait-blocked thread). Restore
                    // it - it is suspended by us now - and move to the next
                    // candidate. If recovery cannot be confirmed, stop rather
                    // than disturb further threads.
                    Trace(L"tid=" + std::to_wstring(candidate.tid) +
                          L" did not begin executing; restoring and trying next");
                    const RecoveryOutcome recovery = RestoreThread(
                        process.value, thread.value, saved.ctx, codeRegion,
                        dataRegion, doneAddress, recoveryTimeoutMs, true);
                    result.recovery = recovery.status;
                    if (recovery.status == RecoveryStatus::Confirmed ||
                        recovery.status == RecoveryStatus::NotApplicable) {
                        pages.safeToFree = true;
                        tryNextCandidate = true;
                    } else {
                        report(Stage::Await, false, L"unresponsive");
                        return finish(
                            ResultStatus::OperationFailed,
                            L"tid " + std::to_wstring(candidate.tid) +
                                L" did not begin executing the stub and its "
                                L"recovery was not confirmed: " +
                                recovery.detail);
                    }
                }
            } else {
                // Could not suspend to probe; commit the budget as before.
                recordWait(waitUntil(overallDeadline));
            }
        }

        if (tryNextCandidate) {
            report(Stage::Await, false,
                   L"tid " + std::to_wstring(candidate.tid) +
                       L" did not run; trying next thread");
            continue;
        }

        report(Stage::Await, false,
               doneKnown          ? L"signalled"
               : targetExited     ? L"target exited"
               : threadExited     ? L"thread exited"
                                  : L"timed out");

        if (targetExited) {
            pages.safeToFree = true;
            result.recovery = RecoveryStatus::NotApplicable;
            return finish(ResultStatus::OperationFailed,
                          L"target process exited while waiting for the "
                          L"payload");
        }

        ULONGLONG moduleValue = 0;
        bool moduleRead = false;
        if (doneKnown) {
            // The handle is written before the signal; retry only to ride out
            // a transient read failure, not to the deadline.
            for (int attempt = 0; attempt < 3 && !moduleRead; ++attempt) {
                if (attempt != 0)
                    Sleep(1);
                SIZE_T got = 0;
                const nt::Status readStatus = api.NtReadVirtualMemory(
                    process.value, reinterpret_cast<void*>(moduleAddress),
                    &moduleValue, sizeof(moduleValue), &got);
                moduleRead = nt::Ok(readStatus) && got == sizeof(moduleValue);
                if (!moduleRead) {
                    waitError = L"module result read failed (" +
                                nt::FormatStatus(readStatus) + L", read " +
                                std::to_wstring(got) + L" of " +
                                std::to_wstring(sizeof(moduleValue)) + L" bytes)";
                }
            }
        }

        report(Stage::Restore, true, L"");
        const RecoveryOutcome recovery = RestoreThread(
            process.value, thread.value, saved.ctx, codeRegion, dataRegion,
            doneAddress, recoveryTimeoutMs, false);
        result.recovery = recovery.status;
        report(Stage::Restore, false, RecoveryStatusName(recovery.status));
        if (recovery.status == RecoveryStatus::Confirmed ||
            recovery.status == RecoveryStatus::NotApplicable) {
            pages.safeToFree = true;
        }

        if (threadExited && !doneKnown)
            continue;

        if (!doneKnown) {
            if (recovery.status == RecoveryStatus::Unconfirmed) {
                return finish(ResultStatus::OperationFailed,
                              L"tid " + std::to_wstring(candidate.tid) +
                                  L" did not complete the load and recovery "
                                  L"was not confirmed: " + recovery.detail);
            }
            continue;
        }

        if (!moduleRead) {
            return finish(ResultStatus::OperationFailed,
                          L"completion was signalled but the module result "
                          L"could not be read: " + waitError);
        }

        if (moduleValue == 0) {
            DWORD remoteError = 0;
            SIZE_T errGot = 0;
            api.NtReadVirtualMemory(process.value,
                                    reinterpret_cast<void*>(errorAddress),
                                    &remoteError, sizeof(remoteError), &errGot);
            const std::wstring errPart =
                (errGot == sizeof(remoteError) && remoteError != 0)
                    ? L" (Win32 " + std::to_wstring(remoteError) + L")"
                    : L"";
            return finish(ResultStatus::OperationFailed,
                          L"LoadLibraryW failed inside the target" + errPart +
                              L" (missing dependency, blocked, or bad image); "
                              L"thread recovery is " +
                              std::wstring(
                                  RecoveryStatusName(recovery.status)));
        }

        result.tid = candidate.tid;

        // The stub only observed a nonzero handle. Independently confirm the
        // module against the target's loader list before claiming a load.
        report(Stage::Verify, true, L"");
        const VerifyStatus verification =
            VerifyModuleListed(process.value, moduleValue);
        report(Stage::Verify, false, VerifyStatusName(verification));
        if (verification == VerifyStatus::NotPresent) {
            // A handle came back but no module with that base is listed: do not
            // claim a load.
            result.verification = VerifyStatus::NotPresent;
            return finish(ResultStatus::OperationFailed,
                          L"LoadLibraryW returned a handle but no module with "
                          L"that base is in the target loader list; the load "
                          L"could not be verified");
        }

        result.moduleLoaded = true;
        result.moduleBase = static_cast<std::uintptr_t>(moduleValue);

        // Tell a module this run loaded apart from one already present whose
        // handle LoadLibraryW simply returned (its reference count bumped).
        if (verification == VerifyStatus::Verified && preloadKnown) {
            bool wasPreloaded = false;
            for (const ULONGLONG base : preloadedBases) {
                if (base == moduleValue) {
                    wasPreloaded = true;
                    break;
                }
            }
            result.verification = wasPreloaded ? VerifyStatus::AlreadyPresent
                                               : VerifyStatus::Verified;
        } else {
            result.verification = verification;
        }

        // TOCTOU guard: an already-present module was not read from disk this
        // run, so the re-hash applies to a fresh load only.
        if (result.verification == VerifyStatus::Verified) {
            std::wstring digestError;
            if (!PayloadStillValidated(dllPath, payloadSha256, &digestError)) {
                report(Stage::Verify, false, L"hash mismatch");
                return finish(ResultStatus::OperationFailed, digestError);
            }
        }

        loaded = true;
        break;
    }

    if (!loaded) {
        if (!attempted)
            return finish(ResultStatus::OperationFailed,
                          L"no thread accepted the hijack");
        return finish(ResultStatus::OperationFailed,
                      L"no thread completed the module load within the "
                      L"timeout");
    }

    std::wstring verified;
    switch (result.verification) {
        case VerifyStatus::Verified:
            verified = L"; module confirmed newly present in the loader list";
            break;
        case VerifyStatus::AlreadyPresent:
            verified = L"; module was already loaded before injection (the "
                       L"existing handle was returned)";
            break;
        default:
            verified = L"; module load could not be independently verified";
            break;
    }
    return finish(ResultStatus::Success,
                  L"module loaded into pid " + std::to_wstring(result.pid) +
                      L" via tid " + std::to_wstring(result.tid) + verified);
}

InjectResult InjectApc(const ProcessInfo& target,
                       const std::vector<ThreadInfo>& threads,
                       const PeInfo& payload, const std::wstring& dllPath,
                       const std::vector<std::uint8_t>& payloadSha256,
                       DWORD timeoutMs, const ProgressSink& progress) {
    InjectResult result;
    result.pid = target.pid;
    const ULONGLONG started = GetTickCount64();
    nt::Api& api = nt::GetApi();

    Handle process;
    // The path page is never freed: a queued-but-unfired APC still references
    // it and a user APC cannot be cancelled. Reclaimed when the target exits.
    void* pathRegion = nullptr;

    auto report = [&](Stage stage, bool begin, std::wstring detail) {
        if (progress)
            progress(stage, begin, detail);
    };
    auto finish = [&](ResultStatus status,
                      std::wstring message) -> InjectResult {
        result.status = status;
        result.message = std::move(message);
        result.elapsedMs = static_cast<DWORD>(GetTickCount64() - started);
        return result;
    };

    // Stage 1: validation (same preconditions as every method).
    if (const Precheck pre =
            ValidateCommonInputs(target, dllPath, timeoutMs, payload, api);
        !pre.ok)
        return finish(pre.status, pre.message);

    const std::wstring filename = FileNameOf(dllPath);
    if (filename.empty())
        return finish(ResultStatus::InvalidInput,
                      L"payload path has no file name");

    // Stage 2: open and validate target identity and architecture.
    if (const Precheck opened =
            OpenAndValidateTarget(target, api, &process, progress);
        !opened.ok)
        return finish(opened.status, opened.message);

    // Already loaded? Then there is nothing to do, and no page to leak.
    report(Stage::Prepare, true, L"");
    if (ModuleAlreadyPresent(process.value, dllPath, &result)) {
        report(Stage::Prepare, false, L"already loaded");
        return finish(ResultStatus::Success,
                      L"module was already loaded in pid " +
                          std::to_wstring(result.pid) + L"; no APC was queued");
    }

    // QueueUserAPC hands its ULONG_PTR argument to the callback in rcx, exactly
    // where LoadLibraryW wants the path pointer, so no stub is needed.
    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    const ULONGLONG loadLibrary =
        kernel32 ? ResolveTargetExport(process.value, kernel32, "LoadLibraryW")
                 : 0;
    if (!loadLibrary)
        return finish(ResultStatus::OperationFailed,
                      L"could not resolve kernel32!LoadLibraryW in the "
                      L"target's loader list");

    nt::Status stage = 0;
    const StageResult staged =
        StagePayloadPath(process.value, dllPath, &pathRegion, &stage);
    if (staged != StageResult::Ok)
        return finish(ResultStatus::OperationFailed,
                      StagePathError(staged, stage));
    report(Stage::Prepare, false, L"path staged");

    // Stage 3: queue the load. QueueUserAPC2 (Windows 10 2004+) queues a
    // *special* user APC that is delivered on the next interruptible wait of
    // any kind, so one queue on the best thread suffices and the payload's
    // DllMain cannot run twice from concurrent deliveries. On systems without
    // it, the classic alertable-only APC is sprayed on every usable thread to
    // maximise the chance one fires, at the cost of that double-run risk.
    //
    // QueueUserAPC2 is resolved dynamically via GetProcAddress so the binary
    // runs on systems that do not export it (pre-2004). When absent, the
    // fallback sprays the classic QueueUserAPC on every usable thread.
    // Either way, QueueUserAPC hands its ULONG_PTR argument to the callback in
    // rcx, exactly where LoadLibraryW wants the path pointer, so no stub is
    // needed.
    report(Stage::Queue, true, L"");

    constexpr ULONG kApcSpecialUser = 0x1;  // QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC
    using PQueueUserApc2 = BOOL(WINAPI*)(PAPCFUNC, HANDLE, ULONG_PTR, ULONG);
    const PQueueUserApc2 queueSpecial =
        kernel32 ? reinterpret_cast<PQueueUserApc2>(
                       GetProcAddress(kernel32, "QueueUserAPC2"))
                 : nullptr;
    Trace(L"QueueUserAPC2 " +
          std::wstring(queueSpecial ? L"available" : L"unavailable; using classic spray"));

    auto openVerified = [&](DWORD tid, ULONGLONG creationTime,
                            Handle* thread) -> bool {
        nt::ObjectAttributes threadAttrs{};
        threadAttrs.Length = sizeof(threadAttrs);
        nt::ClientId threadId{
            nullptr, reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(tid))};
        HANDLE raw = nullptr;
        const nt::Status openThread =
            api.NtOpenThread(&raw, kThreadAccess, &threadAttrs, &threadId);
        thread->value = raw;
        if (!nt::Ok(openThread) || !thread->value)
            return false;
        const ThreadIdentity id =
            VerifyThreadIdentity(thread->value, target.pid, tid, creationTime);
        return id.verified;
    };

    int queued = 0;
    bool specialQueued = false;
    std::wstring queueError;

    if (queueSpecial) {
        // One thread, chosen for delivery speed: a thread already in a
        // non-suspended wait receives the APC on that wait; a runnable one
        // reaches a kernel boundary soon. Suspended threads cannot deliver
        // until resumed and terminated ones never do.
        struct QueueCandidate {
            DWORD tid;
            int score;
            ULONGLONG creationTime;
        };
        std::vector<QueueCandidate> candidates;
        for (const ThreadInfo& t : threads) {
            if (t.state == nt::kThreadTerminated)
                continue;
            if (t.state == nt::kThreadWaiting &&
                t.waitReason == nt::kWaitSuspended)
                continue;
            const int score =
                t.state == nt::kThreadWaiting ? 0
                : (t.state == nt::kThreadRunning ||
                   t.state == nt::kThreadReady ||
                   t.state == nt::kThreadStandby)
                    ? 1
                    : 2;
            candidates.push_back(QueueCandidate{t.tid, score, t.creationTime});
        }
        std::stable_sort(candidates.begin(), candidates.end(),
                         [](const QueueCandidate& a, const QueueCandidate& b) {
                             return a.score < b.score;
                         });

        for (const QueueCandidate& candidate : candidates) {
            Handle thread;
            if (!openVerified(candidate.tid, candidate.creationTime, &thread))
                continue;
            if (queueSpecial(reinterpret_cast<PAPCFUNC>(loadLibrary),
                             thread.value,
                             reinterpret_cast<ULONG_PTR>(pathRegion),
                             kApcSpecialUser)) {
                queued = 1;
                specialQueued = true;
                Trace(L"QueueUserAPC2 succeeded on tid=" +
                      std::to_wstring(candidate.tid));
                break;
            }
            if (queueError.empty())
                queueError = L"QueueUserAPC2 failed (" +
                             Win32Code(GetLastError()) + L")";
        }
    } else {
        for (const ThreadInfo& t : threads) {
            if (t.state == nt::kThreadTerminated)
                continue;
            Handle thread;
            if (!openVerified(t.tid, t.creationTime, &thread))
                continue;
            if (QueueUserAPC(reinterpret_cast<PAPCFUNC>(loadLibrary),
                             thread.value,
                             reinterpret_cast<ULONG_PTR>(pathRegion)))
                ++queued;
            else if (queueError.empty())
                queueError = L"QueueUserAPC failed (" +
                             Win32Code(GetLastError()) + L")";
        }
        Trace(L"classic APC sprayed on " + std::to_wstring(queued) +
              L" thread(s)");
    }
    if (queued == 0) {
        result.recovery = RecoveryStatus::NotApplicable;
        result.cleanup = CleanupStatus::NotRequired;
        return finish(ResultStatus::OperationFailed,
                      L"could not queue the APC on any target thread" +
                          (queueError.empty() ? std::wstring()
                                              : L": " + queueError));
    }
    report(Stage::Queue, false, std::to_wstring(queued) + L" thread(s)");

    // Stage 4: wait for the module to appear in the loader list. Best-effort:
    // a special APC needs one interruptible wait on its thread; a classic APC
    // needs an alertable wait on any of them.
    report(Stage::Await, true, L"");
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    ULONGLONG moduleBase = 0;
    while (GetTickCount64() < deadline) {
        if (QueryExitState(process.value, nullptr) == ExitState::Exited) {
            result.recovery = RecoveryStatus::NotApplicable;
            result.cleanup = CleanupStatus::NotRequired;
            report(Stage::Await, false, L"target exited");
            return finish(
                ResultStatus::OperationFailed,
                L"target process exited while waiting for the APC to fire");
        }
        if (FindModuleByFullPath(process.value, dllPath, &moduleBase) &&
            moduleBase != 0)
            break;
        Sleep(10);
    }
    report(Stage::Await, false, moduleBase != 0 ? L"loaded" : L"timed out");

    result.recovery = RecoveryStatus::NotApplicable;
    result.cleanup = CleanupStatus::NotRequired;

    if (moduleBase == 0) {
        std::wstring message =
            L"the APC was queued but the module did not appear within the "
            L"timeout. Either LoadLibraryW never ran, or it ran and the load "
            L"failed - the APC path reads no return value and cannot tell "
            L"these apart. ";
        if (specialQueued) {
            message += L"The APC is on one thread and still fires once that "
                       L"thread next enters an interruptible wait.";
        } else {
            message += L"In the first case the DLL may still load once a "
                       L"thread becomes alertable.";
        }
        return finish(ResultStatus::OperationFailed, message);
    }

    report(Stage::Verify, true, L"");
    result.moduleLoaded = true;
    result.moduleBase = static_cast<std::uintptr_t>(moduleBase);
    result.verification = VerifyStatus::Verified;
    std::wstring digestError;
    if (!PayloadStillValidated(dllPath, payloadSha256, &digestError)) {
        report(Stage::Verify, false, L"hash mismatch");
        return finish(ResultStatus::OperationFailed, digestError);
    }
    report(Stage::Verify, false, VerifyStatusName(VerifyStatus::Verified));

    return finish(ResultStatus::Success,
                  L"module loaded into pid " + std::to_wstring(result.pid) +
                      L" by APC; confirmed present in the loader list (one path "
                      L"page intentionally left mapped)");
}

InjectResult InjectCreateThread(const ProcessInfo& target,
                                const PeInfo& payload,
                                const std::wstring& dllPath,
                                const std::vector<std::uint8_t>& payloadSha256,
                                DWORD timeoutMs,
                                const ProgressSink& progress) {
    InjectResult result;
    result.pid = target.pid;
    const ULONGLONG started = GetTickCount64();
    nt::Api& api = nt::GetApi();

    Handle process;
    void* pathRegion = nullptr;
    bool pathLeaked = false;  // true when a thread may still reference the path

    auto report = [&](Stage stage, bool begin, std::wstring detail) {
        if (progress)
            progress(stage, begin, detail);
    };
    auto finish = [&](ResultStatus status,
                      std::wstring message) -> InjectResult {
        if (pathRegion && !pathLeaked && api.ready && process.value) {
            void* address = pathRegion;
            SIZE_T size = 0;
            const nt::Status fs = api.NtFreeVirtualMemory(
                process.value, &address, &size, MEM_RELEASE);
            if (nt::Ok(fs)) {
                result.cleanup = CleanupStatus::Complete;
            } else {
                result.cleanup = CleanupStatus::Incomplete;
                if (!message.empty())
                    message += L"; ";
                message += L"path page free failed (" + nt::FormatStatus(fs) +
                           L")";
            }
            pathRegion = nullptr;
        }
        if (status == ResultStatus::Success &&
            result.cleanup == CleanupStatus::Incomplete)
            status = ResultStatus::CleanupIncomplete;
        result.status = status;
        result.message = std::move(message);
        result.elapsedMs = static_cast<DWORD>(GetTickCount64() - started);
        return result;
    };

    // Stage 1: validation (same preconditions as the other methods).
    if (const Precheck pre =
            ValidateCommonInputs(target, dllPath, timeoutMs, payload, api);
        !pre.ok)
        return finish(pre.status, pre.message);

    const std::wstring filename = FileNameOf(dllPath);
    if (filename.empty())
        return finish(ResultStatus::InvalidInput,
                      L"payload path has no file name");

    if (!api.NtCreateThreadEx) {
        // No remote thread can be created at all; Auto should fall back.
        result.remoteThreadBlocked = true;
        return finish(ResultStatus::OperationFailed,
                      L"NtCreateThreadEx is unavailable on this system");
    }

    // Stage 2: open and validate target identity and architecture.
    if (const Precheck opened =
            OpenAndValidateTarget(target, api, &process, progress);
        !opened.ok)
        return finish(opened.status, opened.message);

    // Already loaded? Then there is nothing to do.
    report(Stage::Prepare, true, L"");
    if (ModuleAlreadyPresent(process.value, dllPath, &result)) {
        report(Stage::Prepare, false, L"already loaded");
        return finish(ResultStatus::Success,
                      L"module was already loaded in pid " +
                          std::to_wstring(result.pid) +
                          L"; no thread was created");
    }

    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    const ULONGLONG loadLibrary =
        kernel32 ? ResolveTargetExport(process.value, kernel32, "LoadLibraryW")
                 : 0;
    if (!loadLibrary)
        return finish(ResultStatus::OperationFailed,
                      L"could not resolve kernel32!LoadLibraryW in the "
                      L"target's loader list");

    nt::Status stage = 0;
    const StageResult staged =
        StagePayloadPath(process.value, dllPath, &pathRegion, &stage);
    if (staged != StageResult::Ok)
        return finish(ResultStatus::OperationFailed,
                      StagePathError(staged, stage));
    report(Stage::Prepare, false, L"path staged");

    // Stage 3: create a thread that runs LoadLibraryW(path). NtCreateThreadEx
    // delivers its Argument in rcx, exactly where LoadLibraryW expects the path
    // pointer, so no stub is needed.
    report(Stage::Spawn, true, L"");
    HANDLE rawThread = nullptr;
    nt::ObjectAttributes threadAttrs{};
    threadAttrs.Length = sizeof(threadAttrs);
    Trace(L"NtCreateThreadEx entry=0x" +
          ([&] {
              wchar_t buf[32];
              swprintf_s(buf, L"%llx", loadLibrary);
              return std::wstring(buf);
          })() +
          L" arg=0x" +
          ([&] {
              wchar_t buf[32];
              swprintf_s(buf, L"%llx", reinterpret_cast<ULONGLONG>(pathRegion));
              return std::wstring(buf);
          })());
    const nt::Status createStatus = api.NtCreateThreadEx(
        &rawThread, SYNCHRONIZE | THREAD_QUERY_INFORMATION, &threadAttrs,
        process.value, reinterpret_cast<PVOID>(loadLibrary), pathRegion,
        0, 0, 0, 0, nullptr);
    Handle thread;
    thread.value = rawThread;
    if (!nt::Ok(createStatus) || !thread.value) {
        report(Stage::Spawn, false, L"failed");
        result.recovery = RecoveryStatus::NotApplicable;
        // The thread never ran, so this is a blocked mechanism, not a failed
        // load: let Auto fall back to hijacking.
        result.remoteThreadBlocked = true;
        return finish(ResultStatus::OperationFailed,
                      L"NtCreateThreadEx failed (" +
                          nt::FormatStatus(createStatus) +
                          L"); the target may be protected or block remote "
                          L"threads");
    }
    report(Stage::Spawn, false, L"created");
    result.recovery = RecoveryStatus::NotApplicable;  // no existing thread used

    // Stage 4: wait for the load thread to return, then verify by loader walk.
    report(Stage::Await, true, L"");
    const HANDLE waits[2] = {thread.value, process.value};
    const DWORD waited =
        WaitForMultipleObjects(2, waits, FALSE, timeoutMs);
    const bool threadDone = (waited == WAIT_OBJECT_0);
    const bool targetExited = (waited == WAIT_OBJECT_0 + 1);
    report(Stage::Await, false,
           threadDone      ? L"thread returned"
           : targetExited  ? L"target exited"
                           : L"timed out");

    if (targetExited) {
        pathLeaked = true;  // reclaimed with the target
        result.cleanup = CleanupStatus::NotRequired;
        return finish(ResultStatus::OperationFailed,
                      L"target process exited while the load thread ran");
    }
    if (!threadDone) {
        // The thread is still inside LoadLibraryW (loader lock or a heavy
        // DllMain); it still references the path page, so leave it mapped.
        pathLeaked = true;
        result.cleanup = CleanupStatus::Incomplete;
        return finish(ResultStatus::OperationFailed,
                      L"the load thread did not finish within the timeout; the "
                      L"DLL may still load (one path page left mapped)");
    }

    // The thread returned: LoadLibraryW is done and the loader copied the path,
    // so the page is safe to free (finish does it). Verify independently.
    report(Stage::Verify, true, L"");
    ULONGLONG base = 0;
    const bool walked = FindModuleByFullPath(process.value, dllPath, &base);
    report(Stage::Verify, false,
           (walked && base != 0) ? L"verified" : L"not present");
    if (!walked)
        return finish(ResultStatus::OperationFailed,
                      L"the load thread returned but the loader list could not "
                      L"be read to verify the module");
    if (base == 0)
        return finish(ResultStatus::OperationFailed,
                      L"the load thread returned but the module is not in the "
                      L"loader list; LoadLibraryW likely failed (missing "
                      L"dependency or bad image)");

    result.moduleLoaded = true;
    result.moduleBase = static_cast<std::uintptr_t>(base);
    result.verification = VerifyStatus::Verified;
    std::wstring digestError;
    if (!PayloadStillValidated(dllPath, payloadSha256, &digestError)) {
        report(Stage::Verify, false, L"hash mismatch");
        return finish(ResultStatus::OperationFailed, digestError);
    }
    return finish(ResultStatus::Success,
                  L"module loaded into pid " + std::to_wstring(result.pid) +
                      L" by a dedicated thread; confirmed present in the loader "
                      L"list");
}

EjectResult Eject(const ProcessInfo& target, const std::wstring& dllPath,
                  DWORD timeoutMs, const ProgressSink& progress) {
    EjectResult result;
    result.pid = target.pid;
    const ULONGLONG started = GetTickCount64();
    nt::Api& api = nt::GetApi();

    auto report = [&](Stage stage, bool begin, std::wstring detail) {
        if (progress)
            progress(stage, begin, detail);
    };
    auto finish = [&](EjectStatus status,
                      std::wstring message) -> EjectResult {
        result.status = status;
        result.message = std::move(message);
        result.elapsedMs = static_cast<DWORD>(GetTickCount64() - started);
        return result;
    };

    if (target.pid == 0)
        return finish(EjectStatus::InvalidInput, L"target PID is zero");
    if (target.creationTime == 0)
        return finish(EjectStatus::TargetUnavailable,
                      L"target creation time is unavailable");
    if (dllPath.empty())
        return finish(EjectStatus::InvalidInput, L"DLL path is empty");
    if (!api.ready)
        return finish(EjectStatus::OperationFailed,
                      L"native API unavailable: " + api.loadError);
    if (timeoutMs < 100 || timeoutMs > 600000)
        return finish(EjectStatus::InvalidInput,
                      L"timeout is outside the supported range");

    Trace(L"eject: pid=" + std::to_wstring(target.pid) + L" dll=" + dllPath);

    // Open and validate the target.
    Handle process;
    report(Stage::Open, true, L"");
    nt::ObjectAttributes attributes{};
    attributes.Length = sizeof(attributes);
    nt::ClientId processId{
        reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(target.pid)), nullptr};
    const nt::Status openStatus = api.NtOpenProcess(
        &process.value, kProcessAccess, &attributes, &processId);
    if (!nt::Ok(openStatus) || !process.value)
        return finish(EjectStatus::TargetUnavailable,
                      L"cannot open pid " + std::to_wstring(target.pid) +
                          L" (" + nt::FormatStatus(openStatus) + L")");

    ULONGLONG actualCreation = 0;
    std::wstring identityError;
    if (!QueryProcessCreationTime(process.value, &actualCreation,
                                  &identityError))
        return finish(EjectStatus::TargetUnavailable,
                      L"cannot verify target identity: " + identityError);
    if (actualCreation != target.creationTime)
        return finish(EjectStatus::TargetUnavailable,
                      L"pid " + std::to_wstring(target.pid) +
                          L" was reused or the target exited");

    std::wstring architectureError;
    const Architecture architecture =
        QueryArchitecture(process.value, &architectureError);
    if (architecture != Architecture::X64)
        return finish(EjectStatus::TargetUnavailable,
                      L"target is not a native x64 process");
    report(Stage::Open, false,
           L"pid " + std::to_wstring(target.pid) + L" (" + target.imageName +
               L")");

    // Find the module in the target's loader list. Try full path first, then
    // base name as a fallback (the user may pass just a file name for --eject).
    report(Stage::Prepare, true, L"");
    ULONGLONG moduleBase = 0;
    if (!FindModuleByFullPath(process.value, dllPath, &moduleBase) ||
        moduleBase == 0) {
        const std::wstring baseName = FileNameOf(dllPath);
        if (!baseName.empty())
            FindModuleByBaseName(process.value, baseName, &moduleBase);
    }
    if (moduleBase == 0) {
        report(Stage::Prepare, false, L"not found");
        return finish(EjectStatus::ModuleNotFound,
                      L"module not found in the target's loader list");
    }
    result.moduleBase = static_cast<std::uintptr_t>(moduleBase);
    Trace(L"module found at base 0x" +
          ([&] {
              wchar_t buf[32];
              swprintf_s(buf, L"%llx", moduleBase);
              return std::wstring(buf);
          })());
    report(Stage::Prepare, false, L"module located");

    // Resolve FreeLibrary in the target.
    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    const ULONGLONG freeLibrary =
        kernel32 ? ResolveTargetExport(process.value, kernel32, "FreeLibrary")
                 : 0;
    if (!freeLibrary)
        return finish(EjectStatus::OperationFailed,
                      L"could not resolve kernel32!FreeLibrary in the "
                      L"target's loader list");

    // Create a remote thread that calls FreeLibrary(moduleBase).
    if (!api.NtCreateThreadEx)
        return finish(EjectStatus::OperationFailed,
                      L"NtCreateThreadEx is unavailable on this system");

    report(Stage::Spawn, true, L"");
    HANDLE rawThread = nullptr;
    nt::ObjectAttributes threadAttrs{};
    threadAttrs.Length = sizeof(threadAttrs);
    const nt::Status createStatus = api.NtCreateThreadEx(
        &rawThread, SYNCHRONIZE | THREAD_QUERY_INFORMATION, &threadAttrs,
        process.value, reinterpret_cast<PVOID>(freeLibrary),
        reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(moduleBase)),
        0, 0, 0, 0, nullptr);
    Handle thread;
    thread.value = rawThread;
    if (!nt::Ok(createStatus) || !thread.value) {
        report(Stage::Spawn, false, L"failed");
        return finish(EjectStatus::OperationFailed,
                      L"NtCreateThreadEx failed (" +
                          nt::FormatStatus(createStatus) + L")");
    }
    report(Stage::Spawn, false, L"created");

    // Wait for FreeLibrary to return.
    report(Stage::Await, true, L"");
    const HANDLE waits[2] = {thread.value, process.value};
    const DWORD waited = WaitForMultipleObjects(2, waits, FALSE, timeoutMs);
    const bool threadDone = (waited == WAIT_OBJECT_0);
    const bool targetExited = (waited == WAIT_OBJECT_0 + 1);
    report(Stage::Await, false,
           threadDone      ? L"thread returned"
           : targetExited  ? L"target exited"
                           : L"timed out");

    if (targetExited)
        return finish(EjectStatus::OperationFailed,
                      L"target process exited during FreeLibrary");
    if (!threadDone)
        return finish(EjectStatus::OperationFailed,
                      L"FreeLibrary did not return within the timeout");

    // Verify the module is gone.
    report(Stage::Verify, true, L"");
    const VerifyStatus still = VerifyModuleListed(process.value, moduleBase);
    if (still == VerifyStatus::Verified) {
        report(Stage::Verify, false, L"still present");
        return finish(EjectStatus::OperationFailed,
                      L"FreeLibrary returned but the module is still in the "
                      L"loader list (reference count > 1 or DllMain refused)");
    }
    report(Stage::Verify, false, L"unloaded");

    return finish(EjectStatus::Success,
                  L"module unloaded from pid " + std::to_wstring(target.pid));
}

bool IsSuccessfulResult(const InjectResult& result) {
    return result.status == ResultStatus::Success && result.moduleLoaded &&
           (result.recovery == RecoveryStatus::Confirmed ||
            result.recovery == RecoveryStatus::NotApplicable) &&
           (result.cleanup == CleanupStatus::Complete ||
            result.cleanup == CleanupStatus::NotRequired);
}

const wchar_t* ResultStatusName(ResultStatus status) {
    switch (status) {
        case ResultStatus::Success: return L"success";
        case ResultStatus::InvalidInput: return L"invalid input";
        case ResultStatus::UnsupportedArchitecture:
            return L"unsupported architecture";
        case ResultStatus::TargetUnavailable: return L"target unavailable";
        case ResultStatus::OperationFailed: return L"operation failed";
        case ResultStatus::RecoveryUnconfirmed:
            return L"recovery unconfirmed";
        case ResultStatus::CleanupIncomplete: return L"cleanup incomplete";
        default: return L"unknown";
    }
}

const wchar_t* RecoveryStatusName(RecoveryStatus status) {
    switch (status) {
        case RecoveryStatus::NotAttempted: return L"not attempted";
        case RecoveryStatus::Confirmed: return L"confirmed";
        case RecoveryStatus::Unconfirmed: return L"unconfirmed";
        case RecoveryStatus::NotApplicable: return L"not applicable";
        default: return L"unknown";
    }
}

const wchar_t* CleanupStatusName(CleanupStatus status) {
    switch (status) {
        case CleanupStatus::NotRequired: return L"not required";
        case CleanupStatus::Complete: return L"complete";
        case CleanupStatus::Incomplete: return L"incomplete";
        default: return L"unknown";
    }
}

const wchar_t* VerifyStatusName(VerifyStatus status) {
    switch (status) {
        case VerifyStatus::NotAttempted: return L"not attempted";
        case VerifyStatus::Verified: return L"verified";
        case VerifyStatus::AlreadyPresent: return L"already present";
        case VerifyStatus::Unverified: return L"unverified";
        case VerifyStatus::NotPresent: return L"not present";
        default: return L"unknown";
    }
}

const wchar_t* EjectStatusName(EjectStatus status) {
    switch (status) {
        case EjectStatus::Success: return L"success";
        case EjectStatus::InvalidInput: return L"invalid input";
        case EjectStatus::TargetUnavailable: return L"target unavailable";
        case EjectStatus::ModuleNotFound: return L"module not found";
        case EjectStatus::OperationFailed: return L"operation failed";
        default: return L"unknown";
    }
}

}  // namespace loonie

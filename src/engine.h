// engine.h - public interface of the hijack engine.
#pragma once

#include "pe.h"
#include "process.h"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace loonie {

// When true, every significant engine operation emits a [trace] line to stderr.
// Set by main before any engine call; never toggled mid-run.
extern bool g_verbose;

// Coarse stages of an injection, reported through a ProgressSink. begin=true
// when a stage starts, begin=false with a short detail word when it completes;
// a stage that fails never reports completion.
enum class Stage {
    Open,     // open the target and verify its identity and architecture
    Prepare,  // snapshot modules, resolve the loader, allocate and arm the stub
    Hijack,   // select a thread, swap its context and resume it
    Queue,    // queue the LoadLibraryW APC onto the target's threads (APC mode)
    Spawn,    // create a dedicated remote thread to run LoadLibraryW
    Await,    // wait for the remote LoadLibraryW to complete
    Verify,   // confirm the module against the target loader list
    Restore,  // restore the hijacked thread's context
    Release   // free the remote pages
};

// Injection mechanism.
//   Auto         - create a dedicated thread, falling back to Hijack if the
//                  target blocks remote thread creation. The default: it works
//                  on modern applications without disturbing existing threads.
//   CreateThread - run LoadLibraryW on a new thread made with NtCreateThreadEx.
//                  No existing thread is touched, so no context or extended
//                  (AVX) state is at risk and there is no recovery step.
//   Hijack       - redirect an existing thread through a stub, with error
//                  diagnostics, AVX-aware context save/restore, and verified
//                  recovery.
//   Apc          - queue a LoadLibraryW APC onto the target's threads: touches
//                  no context, but only fires once a thread enters an alertable
//                  wait and yields no GetLastError on failure.
enum class InjectMethod { Hijack, Apc, CreateThread, Auto };

// begin=true: the stage is starting. begin=false: it completed; detail is a
// short status word (e.g. "ok", "verified", a tid or pid). Never called after
// the injection function returns.
using ProgressSink =
    std::function<void(Stage stage, bool begin, const std::wstring& detail)>;

enum class ResultStatus {
    Success,
    InvalidInput,
    UnsupportedArchitecture,
    TargetUnavailable,
    OperationFailed,
    RecoveryUnconfirmed,
    CleanupIncomplete
};

enum class RecoveryStatus {
    NotAttempted,
    Confirmed,
    Unconfirmed,
    NotApplicable
};

enum class CleanupStatus {
    NotRequired,
    Complete,
    Incomplete
};

// Independent check that the handle LoadLibraryW returned corresponds to a
// module the target's own loader actually lists. Verified is a confirmed match;
// Unverified means the check could not be completed (older loader layout or a
// read failure) and is not treated as a failed load; NotPresent means the walk
// succeeded but the base was absent, which downgrades an otherwise-successful
// run.
enum class VerifyStatus {
    NotAttempted,
    Verified,
    AlreadyPresent,
    Unverified,
    NotPresent
};

struct InjectResult {
    ResultStatus status = ResultStatus::OperationFailed;
    RecoveryStatus recovery = RecoveryStatus::NotAttempted;
    CleanupStatus cleanup = CleanupStatus::NotRequired;
    VerifyStatus verification = VerifyStatus::NotAttempted;

    std::wstring message;

    DWORD pid = 0;
    DWORD tid = 0;
    std::uintptr_t moduleBase = 0;
    bool moduleLoaded = false;
    // True when the remote thread could not be created at all, so Auto can fall
    // back to hijacking rather than retry after a thread that ran but failed.
    bool remoteThreadBlocked = false;
    DWORD elapsedMs = 0;
};

enum class EjectStatus {
    Success,
    InvalidInput,
    TargetUnavailable,
    ModuleNotFound,
    OperationFailed
};

struct EjectResult {
    EjectStatus status = EjectStatus::OperationFailed;
    std::wstring message;
    DWORD pid = 0;
    std::uintptr_t moduleBase = 0;
    DWORD elapsedMs = 0;
};

const wchar_t* EjectStatusName(EjectStatus status);

// Stronger than a bare success/failure flag: success requires a loaded module,
// confirmed (or no-longer-applicable) thread recovery, and complete cleanup.
bool IsSuccessfulResult(const InjectResult& result);

const wchar_t* ResultStatusName(ResultStatus status);
const wchar_t* RecoveryStatusName(RecoveryStatus status);
const wchar_t* CleanupStatusName(CleanupStatus status);
const wchar_t* VerifyStatusName(VerifyStatus status);

// Redirect one x64 thread to a LoadLibraryW stub on a private stack, wait for
// completion, then restore the saved context. Recovery and cleanup are
// reported separately so an unverified restore cannot pass as success, and a
// returned handle is verified against the loader list (see VerifyStatus).
// timeoutMs is the module-load budget; recoveryTimeoutMs the per-attempt
// budget for confirming the thread left the stub.
// payloadSha256 is the digest captured before the target was opened; every
// method re-hashes the on-disk file once the load is confirmed and refuses
// success on a mismatch, so a payload swapped in mid-run is reported instead
// of vouched for.
InjectResult InjectHijack(const ProcessInfo& target,
                          const std::vector<ThreadInfo>& threads,
                          const PeInfo& payload, const std::wstring& dllPath,
                          const std::vector<std::uint8_t>& payloadSha256,
                          DWORD timeoutMs, DWORD recoveryTimeoutMs = 2000,
                          const ProgressSink& progress = ProgressSink{});

// APC injection: queue LoadLibraryW as a user-mode APC onto the target's
// threads and wait for the module to appear in the loader list. It touches no
// thread context, so there is no recovery step and no risk to saved register
// or extended (AVX) state, but it only runs when a thread enters an alertable
// wait, and LoadLibraryW's result is not captured (verification is by loader
// walk only). timeoutMs is the budget for an APC to fire and the module to
// appear. One small path page is intentionally left mapped in the target
// because a queued APC that has not yet fired still references it.
InjectResult InjectApc(const ProcessInfo& target,
                       const std::vector<ThreadInfo>& threads,
                       const PeInfo& payload, const std::wstring& dllPath,
                       const std::vector<std::uint8_t>& payloadSha256,
                       DWORD timeoutMs,
                       const ProgressSink& progress = ProgressSink{});

// Thread-creation injection: make a dedicated thread in the target with
// NtCreateThreadEx whose entry point is LoadLibraryW and whose argument is the
// payload path, wait for it to return, then confirm the module against the
// loader list. It touches no existing thread, so there is no recovery step and
// no risk to any thread's register or AVX state - the safest method for modern,
// SIMD-heavy or latency-sensitive targets. Fails cleanly (so the caller can
// fall back) when the target blocks remote thread creation. The one path page
// is freed once the thread returns, unless the load overran the timeout.
InjectResult InjectCreateThread(const ProcessInfo& target,
                                const PeInfo& payload,
                                const std::wstring& dllPath,
                                const std::vector<std::uint8_t>& payloadSha256,
                                DWORD timeoutMs,
                                const ProgressSink& progress = ProgressSink{});

// Unload a DLL from a remote process by calling FreeLibrary through a dedicated
// remote thread. The module is located in the target's loader list by its full
// path (or base name as a fallback); a second loader walk after FreeLibrary
// returns confirms the module is gone. timeoutMs is the budget for the remote
// FreeLibrary call.
EjectResult Eject(const ProcessInfo& target, const std::wstring& dllPath,
                  DWORD timeoutMs,
                  const ProgressSink& progress = ProgressSink{});

}  // namespace loonie

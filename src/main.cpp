// main.cpp - command line, validation, output and exit codes.
#include "engine.h"
#include "numeric.h"
#include "pe.h"
#include "process.h"

#include <windows.h>

#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace {

// The version is defined by CMakeLists.txt (project(... VERSION ...)) so that
// the binary and the documentation share one source of truth. The fallback
// keeps ad-hoc compiles working.
#ifndef LOONIE_VERSION
#define LOONIE_VERSION L"0.0.0+unknown"
#endif

constexpr const wchar_t* kVersion = LOONIE_VERSION;
constexpr const wchar_t* kProduct = L"Loonie64";
constexpr const wchar_t* kCreator = L"@Flarentine";

constexpr int kExitSuccess = 0;
constexpr int kExitUsage = 1;
constexpr int kExitTarget = 2;
constexpr int kExitPayload = 3;
constexpr int kExitInjection = 4;
constexpr int kExitElevation = 5;
constexpr int kExitRecovery = 6;
constexpr int kExitCleanup = 7;
constexpr int kExitPlatform = 8;
constexpr int kExitEject = 9;

// Default budgets passed to the engine, in milliseconds. Both are overridable
// on the command line; the engine enforces its own supported ranges.
constexpr DWORD kDefaultTimeoutMs = 8000;
constexpr DWORD kDefaultRecoveryTimeoutMs = 2000;

// Image names can contain any Unicode character. WriteConsoleW ignores the
// console codepage; pipes and files need bytes in it, so plain wprintf is not
// used for either. Non-console handles get UTF-8, since the console codepage
// varies by locale and would garble non-ASCII names in logs.
void WriteTo(HANDLE handle, const std::wstring& text) {
    if (!handle || handle == INVALID_HANDLE_VALUE || text.empty())
        return;

    DWORD mode = 0;
    if (GetConsoleMode(handle, &mode)) {
        DWORD written = 0;
        WriteConsoleW(handle, text.c_str(), static_cast<DWORD>(text.size()),
                      &written, nullptr);
        return;
    }

    const int needed = WideCharToMultiByte(
        CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), nullptr, 0,
        nullptr, nullptr);
    if (needed <= 0)
        return;
    std::string encoded(static_cast<std::size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.c_str(),
                        static_cast<int>(text.size()), encoded.data(), needed,
                        nullptr, nullptr);
    DWORD written = 0;
    WriteFile(handle, encoded.data(), static_cast<DWORD>(encoded.size()),
              &written, nullptr);
}

// Minimal, monochrome console presentation: light grey and white only, no
// bright or saturated colour. Styling is emitted only when the output is a
// real console with virtual-terminal processing enabled via
// ENABLE_VIRTUAL_TERMINAL_PROCESSING; piped or redirected output is plain text
// so logs stay clean. The SetConsoleMode call enables VT processing per stream
// and gates g_color/g_errorColor on its success, so systems that do not
// support VT sequences (or streams that are not consoles) fall back gracefully.
namespace ui {

// SGR codes kept deliberately narrow: bold/white for headings and status,
// light grey (37) for labels, dim grey (90) for secondary detail.
constexpr const wchar_t* kReset = L"\x1b[0m";
constexpr const wchar_t* kName = L"\x1b[1;97m";   // bold white
constexpr const wchar_t* kStatus = L"\x1b[1;97m"; // bold white
constexpr const wchar_t* kLabel = L"\x1b[37m";    // light grey
constexpr const wchar_t* kDim = L"\x1b[90m";      // dim grey

bool g_color = false;       // stdout is a console with VT processing
bool g_errorColor = false;  // stderr is a console with VT processing
HANDLE g_handle = nullptr;  // stdout
HANDLE g_error = nullptr;   // stderr
bool g_lineOpen = false;

void Init() {
    g_handle = GetStdHandle(STD_OUTPUT_HANDLE);
    g_error = GetStdHandle(STD_ERROR_HANDLE);
    // Colour is decided per stream: a redirected stderr next to a console
    // stdout must not receive ANSI codes. Each stream is tested individually
    // with GetConsoleMode, and VT processing is enabled only when the
    // SetConsoleMode call succeeds (which it does only on a real console that
    // supports VT sequences).
    DWORD mode = 0;
    if (g_handle && g_handle != INVALID_HANDLE_VALUE &&
        GetConsoleMode(g_handle, &mode)) {
        if (SetConsoleMode(g_handle,
                           mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING))
            g_color = true;
    }
    if (g_error && g_error != INVALID_HANDLE_VALUE &&
        GetConsoleMode(g_error, &mode)) {
        if (SetConsoleMode(g_error,
                           mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING))
            g_errorColor = true;
    }
}

std::wstring Paint(const wchar_t* code, const std::wstring& text) {
    if (!g_color)
        return text;
    return std::wstring(code) + text + kReset;
}

std::wstring PaintErr(const wchar_t* code, const std::wstring& text) {
    if (!g_errorColor)
        return text;
    return std::wstring(code) + text + kReset;
}

void Raw(const std::wstring& text) { WriteTo(g_handle, text); }
void RawErr(const std::wstring& text) { WriteTo(g_error, text); }
void Line(const std::wstring& text) { Raw(text + L"\n"); }

void Banner() {
    Line(L"");
    Line(L"  " + Paint(kName, kProduct) + L"  " +
         Paint(kDim, std::wstring(L"v") + kVersion));
    Line(L"  " + Paint(kDim, std::wstring(L"by ") + kCreator));
    Line(L"");
}

// A step is announced, then closed with a short status word on the same line,
// so the run reads as an ordered checklist.
void StepBegin(const std::wstring& label) {
    Raw(L"  " + Paint(kDim, L"-") + L" " + Paint(kLabel, label) +
        Paint(kDim, L" ... "));
    g_lineOpen = true;
}

void StepEnd(const std::wstring& detail) {
    Raw(Paint(kDim, detail.empty() ? L"ok" : detail) + L"\n");
    g_lineOpen = false;
}

// Close a step line left open because the stage failed partway.
void StepAbort(const std::wstring& detail) {
    if (g_lineOpen)
        StepEnd(detail);
}

void Done(const std::wstring& headline, const std::wstring& detail) {
    Line(L"");
    Line(L"  " + Paint(kStatus, L"done") + L"   " + Paint(kLabel, headline));
    if (!detail.empty())
        Line(L"         " + Paint(kDim, detail));
    Line(L"");
}

void Failed(const std::wstring& headline, const std::wstring& detail) {
    // Close the step line on stdout first, then report on stderr, so scripts
    // can separate progress from failures by stream.
    StepAbort(L"failed");
    if (!g_error || g_error == INVALID_HANDLE_VALUE)
        return;
    RawErr(L"\n");
    RawErr(L"  " + PaintErr(kStatus, L"failed") + L" " +
           PaintErr(kLabel, headline) + L"\n");
    if (!detail.empty())
        RawErr(L"         " + PaintErr(kDim, detail) + L"\n");
    RawErr(L"\n");
}

}  // namespace ui

int Fail(int code, const std::wstring& message, const wchar_t* hint = nullptr) {
    ui::Failed(message, hint ? std::wstring(hint) : std::wstring());
    return code;
}

const wchar_t* StageLabel(loonie::Stage stage) {
    switch (stage) {
        case loonie::Stage::Open: return L"Opening target";
        case loonie::Stage::Prepare: return L"Preparing remote stub";
        case loonie::Stage::Hijack: return L"Hijacking thread";
        case loonie::Stage::Queue: return L"Queuing APC";
        case loonie::Stage::Spawn: return L"Creating remote thread";
        case loonie::Stage::Await: return L"Waiting for module load";
        case loonie::Stage::Verify: return L"Verifying load";
        case loonie::Stage::Restore: return L"Restoring thread";
        case loonie::Stage::Release: return L"Releasing memory";
        default: return L"Working";
    }
}

std::wstring BaseName(const std::wstring& path) {
    const std::size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? path : path.substr(slash + 1);
}

std::wstring HelpText() {
    return std::wstring(
           L"Loads a native x64 DLL into a running process.\n"
           L"Experimental, x64 only. Use it only on processes you own or are"
           L" authorized to test.\n"
           L"\n"
           L"usage:\n"
           L"  loonie -i <dll> -o <process.exe|pid>\n"
           L"  loonie -e <dll> -o <process.exe|pid>\n"
           L"\n"
           L"options:\n"
           L"  -i, --inject <path>     native x64 DLL to load\n"
           L"  -e, --eject <path>      DLL to unload from the target (path or\n"
           L"                          base name); calls FreeLibrary via a\n"
           L"                          remote thread\n"
           L"  -o, --object <target>   target process image name or PID\n"
           L"      --method <mode>     auto (default), thread, hijack or apc:\n"
           L"                          auto   - new thread, else hijack\n"
           L"                          thread - run LoadLibraryW on a new thread\n"
           L"                                   (touches no existing thread)\n"
           L"                          hijack - redirect a thread through a stub\n"
           L"                          apc    - queue a LoadLibraryW APC; runs\n"
           L"                                   only at an alertable wait\n"
           L"      --timeout <ms>      module-load budget, 100-600000"
           L" (default 8000)\n"
           L"      --recovery-timeout <ms>\n"
           L"                          thread-recovery budget, 100-60000"
           L" (default 2000; hijack only)\n"
           L"      --verbose           dump a detailed operation trace to stderr\n"
           L"  -h, --help              this text\n"
           L"  -V, --version           print version\n"
           L"\n"
           L"notes:\n"
           L"  Native x64 Windows 10 1709 or later. Native x64 target\n"
           L"  processes and x64 DLLs only; WOW64/x86 and ARM are refused.\n"
           L"  Administrator rights are required for injection; --help and\n"
           L"  --version are not.\n"
           L"  If an image name matches several processes, loonie refuses;\n"
           L"  pass a PID.\n"
           L"\n"
           L"exit codes:\n"
           L"  0 success\n"
           L"  1 usage or argument error\n"
           L"  2 target missing, ambiguous, wrong architecture, or unreadable\n"
           L"  3 payload invalid, unreadable, or unsupported\n"
           L"  4 injection operation failed\n"
           L"  5 administrator rights required\n"
           L"  6 thread recovery unconfirmed\n"
           L"  7 remote cleanup incomplete\n"
           L"  8 unsupported host platform\n"
           L"  9 ejection operation failed\n");
}

struct Options {
    std::wstring dll;
    std::wstring ejectDll;
    std::wstring target;
    std::uint32_t timeoutMs = kDefaultTimeoutMs;
    std::uint32_t recoveryMs = kDefaultRecoveryTimeoutMs;
    loonie::InjectMethod method = loonie::InjectMethod::Auto;

    bool help = false;
    bool version = false;
    bool verbose = false;
    bool ejectMode = false;

    bool dllSet = false;
    bool ejectSet = false;
    bool targetSet = false;
    bool timeoutSet = false;
    bool recoverySet = false;
    bool methodSet = false;
    bool helpSet = false;
    bool versionSet = false;
    bool verboseSet = false;
};

bool SetValue(std::wstring* destination, bool* seen, const wchar_t* name,
              const std::wstring& value, std::wstring* error) {
    if (*seen) {
        *error = std::wstring(L"duplicate option: ") + name;
        return false;
    }
    if (value.empty()) {
        *error = std::wstring(L"empty value for ") + name;
        return false;
    }
    *seen = true;
    *destination = value;
    return true;
}

bool NeedValue(int* index, int argc, wchar_t** argv, const std::wstring& flag,
               std::wstring* value, std::wstring* error) {
    if (*index + 1 >= argc) {
        *error = L"missing value for " + flag;
        return false;
    }
    *value = argv[++(*index)];
    if (value->empty()) {
        *error = L"empty value for " + flag;
        return false;
    }
    return true;
}

bool ParseArgs(int argc, wchar_t** argv, Options* options,
               std::wstring* error) {
    for (int index = 1; index < argc; ++index) {
        const std::wstring argument = argv[index];
        std::wstring value;

        if (argument == L"-h" || argument == L"--help") {
            if (options->helpSet) {
                *error = L"duplicate option: --help";
                return false;
            }
            options->helpSet = options->help = true;
        } else if (argument == L"-V" || argument == L"--version") {
            if (options->versionSet) {
                *error = L"duplicate option: --version";
                return false;
            }
            options->versionSet = options->version = true;
        } else if (argument == L"--verbose") {
            if (options->verboseSet) {
                *error = L"duplicate option: --verbose";
                return false;
            }
            options->verboseSet = options->verbose = true;
        } else if (argument == L"-i" || argument == L"--inject") {
            if (!NeedValue(&index, argc, argv, argument, &value, error))
                return false;
            if (!SetValue(&options->dll, &options->dllSet, L"--inject", value,
                          error))
                return false;
        } else if (argument == L"-e" || argument == L"--eject") {
            if (!NeedValue(&index, argc, argv, argument, &value, error))
                return false;
            if (!SetValue(&options->ejectDll, &options->ejectSet, L"--eject",
                          value, error))
                return false;
            options->ejectMode = true;
        } else if (argument == L"-o" || argument == L"--object") {
            if (!NeedValue(&index, argc, argv, argument, &value, error))
                return false;
            if (!SetValue(&options->target, &options->targetSet, L"--object",
                          value, error))
                return false;
        } else if (argument == L"--timeout") {
            if (!NeedValue(&index, argc, argv, argument, &value, error))
                return false;
            if (options->timeoutSet) {
                *error = L"duplicate option: --timeout";
                return false;
            }
            std::uint32_t ms = 0;
            if (!loonie::ParseUnsigned(value, 100, 600000, &ms)) {
                *error = L"--timeout must be an integer from 100 to 600000 (ms)";
                return false;
            }
            options->timeoutSet = true;
            options->timeoutMs = ms;
        } else if (argument == L"--recovery-timeout") {
            if (!NeedValue(&index, argc, argv, argument, &value, error))
                return false;
            if (options->recoverySet) {
                *error = L"duplicate option: --recovery-timeout";
                return false;
            }
            std::uint32_t ms = 0;
            if (!loonie::ParseUnsigned(value, 100, 60000, &ms)) {
                *error =
                    L"--recovery-timeout must be an integer from 100 to 60000 "
                    L"(ms)";
                return false;
            }
            options->recoverySet = true;
            options->recoveryMs = ms;
        } else if (argument == L"--method") {
            if (!NeedValue(&index, argc, argv, argument, &value, error))
                return false;
            if (options->methodSet) {
                *error = L"duplicate option: --method";
                return false;
            }
            if (value == L"auto") {
                options->method = loonie::InjectMethod::Auto;
            } else if (value == L"thread") {
                options->method = loonie::InjectMethod::CreateThread;
            } else if (value == L"hijack") {
                options->method = loonie::InjectMethod::Hijack;
            } else if (value == L"apc") {
                options->method = loonie::InjectMethod::Apc;
            } else {
                *error = L"--method must be 'auto', 'thread', 'hijack' or 'apc'";
                return false;
            }
            options->methodSet = true;
        } else {
            *error = L"unknown option: " + argument;
            return false;
        }
    }

    if (options->help && options->version) {
        *error = L"--help and --version cannot be combined";
        return false;
    }
    if (options->help || options->version) {
        if (options->dllSet || options->ejectSet || options->targetSet ||
            options->timeoutSet || options->recoverySet ||
            options->methodSet) {
            *error = L"--help/--version must be used without other options";
            return false;
        }
        return true;
    }

    if (options->dllSet && options->ejectSet) {
        *error = L"--inject and --eject cannot be combined";
        return false;
    }

    if (options->ejectMode) {
        if (options->methodSet) {
            *error = L"--method does not apply to --eject";
            return false;
        }
        if (options->recoverySet) {
            *error = L"--recovery-timeout does not apply to --eject";
            return false;
        }
        if (!options->ejectSet || !options->targetSet) {
            *error = L"-e and -o are required for ejection";
            return false;
        }
        return true;
    }

    if ((options->method == loonie::InjectMethod::Apc ||
         options->method == loonie::InjectMethod::CreateThread) &&
        options->recoverySet) {
        *error = L"--recovery-timeout applies only to the hijack method";
        return false;
    }

    if (!options->dllSet || !options->targetSet) {
        *error = L"-i and -o are required";
        return false;
    }
    return true;
}

bool ResolveFullPath(const std::wstring& input, std::wstring* resolved,
                     std::wstring* error) {
    const DWORD needed =
        GetFullPathNameW(input.c_str(), 0, nullptr, nullptr);
    if (needed == 0) {
        if (error)
            *error = L"cannot resolve payload path (Win32 " +
                     std::to_wstring(GetLastError()) + L")";
        return false;
    }

    std::wstring buffer(needed, L'\0');
    const DWORD written =
        GetFullPathNameW(input.c_str(), needed, buffer.data(), nullptr);
    if (written == 0 || written >= needed) {
        if (error)
            *error = L"cannot resolve payload path (Win32 " +
                     std::to_wstring(GetLastError()) + L")";
        return false;
    }
    buffer.resize(written);
    if (buffer.size() >= 32768) {
        if (error)
            *error = L"payload path exceeds the Windows path limit";
        return false;
    }
    *resolved = std::move(buffer);
    return true;
}

enum class Elevation { Elevated, NotElevated, Unknown };

// An Unknown result is reported as a failure, never silently treated as
// either state.
Elevation QueryElevation(std::wstring* error) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        if (error)
            *error = L"cannot open process token (Win32 " +
                     std::to_wstring(GetLastError()) + L")";
        return Elevation::Unknown;
    }

    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    const bool ok = GetTokenInformation(token, TokenElevation, &elevation,
                                        sizeof(elevation), &size) != FALSE;
    const DWORD getError = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(token);

    if (!ok) {
        if (error)
            *error = L"cannot query token elevation (Win32 " +
                     std::to_wstring(getError) + L")";
        return Elevation::Unknown;
    }
    return elevation.TokenIsElevated ? Elevation::Elevated
                                     : Elevation::NotElevated;
}

struct TargetSpec {
    bool isPid = false;
    DWORD pid = 0;
    std::wstring name;
};

bool ParseTargetSpec(const std::wstring& text, TargetSpec* spec,
                     std::wstring* error) {
    if (loonie::IsAllDigits(text)) {
        std::uint32_t pid = 0;
        if (!loonie::ParseUnsigned(text, 1, 0xFFFFFFFFu, &pid)) {
            *error = L"invalid target PID: " + text;
            return false;
        }
        spec->isPid = true;
        spec->pid = static_cast<DWORD>(pid);
        return true;
    }
    spec->isPid = false;
    spec->name = text;
    return true;
}

bool IEquals(const std::wstring& left, const std::wstring& right) {
    return CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) ==
           CSTR_EQUAL;
}

std::vector<loonie::ProcessInfo> MatchTargets(
    const std::vector<loonie::ProcessInfo>& all, const TargetSpec& want) {
    std::vector<loonie::ProcessInfo> matches;
    if (want.isPid) {
        for (const auto& process : all) {
            if (process.pid == want.pid)
                matches.push_back(process);
        }
        return matches;
    }

    for (const auto& process : all) {
        if (IEquals(process.imageName, want.name))
            matches.push_back(process);
    }
    if (matches.empty() && want.name.find(L'.') == std::wstring::npos) {
        for (const auto& process : all) {
            if (IEquals(process.imageName, want.name + L".exe"))
                matches.push_back(process);
        }
    }
    return matches;
}

int ExitCodeFor(loonie::ResultStatus status) {
    switch (status) {
        case loonie::ResultStatus::Success: return kExitSuccess;
        case loonie::ResultStatus::InvalidInput: return kExitUsage;
        case loonie::ResultStatus::UnsupportedArchitecture:
        case loonie::ResultStatus::TargetUnavailable:
            return kExitTarget;
        case loonie::ResultStatus::OperationFailed:
            return kExitInjection;
        case loonie::ResultStatus::RecoveryUnconfirmed:
            return kExitRecovery;
        case loonie::ResultStatus::CleanupIncomplete:
            return kExitCleanup;
        default:
            return kExitInjection;
    }
}

int EjectExitCodeFor(loonie::EjectStatus status) {
    switch (status) {
        case loonie::EjectStatus::Success: return kExitSuccess;
        case loonie::EjectStatus::InvalidInput: return kExitUsage;
        case loonie::EjectStatus::TargetUnavailable: return kExitTarget;
        case loonie::EjectStatus::ModuleNotFound: return kExitEject;
        case loonie::EjectStatus::OperationFailed: return kExitEject;
        default: return kExitEject;
    }
}

void PrintResult(const loonie::InjectResult& result,
                 const loonie::ProcessInfo& target,
                 const std::wstring& payloadName) {
    const bool success = loonie::IsSuccessfulResult(result);

    // A compact, consistent detail line: the outcome on each axis, then timing.
    std::wstring detail;
    if (result.tid)
        detail = L"tid " + std::to_wstring(result.tid) + L"  -  ";
    detail += L"verify " +
              std::wstring(loonie::VerifyStatusName(result.verification)) +
              L"  -  recovery " +
              loonie::RecoveryStatusName(result.recovery) + L"  -  cleanup " +
              loonie::CleanupStatusName(result.cleanup) + L"  -  " +
              std::to_wstring(result.elapsedMs) + L" ms";

    if (success) {
        std::wstring headline = payloadName + L" loaded into " +
                                target.imageName + L" (pid " +
                                std::to_wstring(target.pid) + L")";
        if (result.verification == loonie::VerifyStatus::AlreadyPresent)
            headline += L"  (already present before injection)";
        ui::Done(headline, detail);
    } else {
        ui::Failed(result.message, detail);
    }
}

void PrintEjectResult(const loonie::EjectResult& result,
                      const loonie::ProcessInfo& target,
                      const std::wstring& dllName) {
    const std::wstring detail = std::to_wstring(result.elapsedMs) + L" ms";
    if (result.status == loonie::EjectStatus::Success) {
        ui::Done(dllName + L" unloaded from " + target.imageName + L" (pid " +
                     std::to_wstring(target.pid) + L")",
                 detail);
    } else {
        ui::Failed(result.message, detail);
    }
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    ui::Init();

    Options options;
    std::wstring argumentError;
    if (!ParseArgs(argc, argv, &options, &argumentError)) {
        ui::Banner();
        return Fail(kExitUsage, argumentError, L"try: loonie --help");
    }

    if (options.verbose)
        loonie::g_verbose = true;

    ui::Banner();

    if (options.help) {
        WriteTo(ui::g_handle, HelpText());
        return kExitSuccess;
    }
    if (options.version) {
        // The banner already carries the name, version and author.
        return kExitSuccess;
    }

    std::wstring hostError;
    if (!loonie::IsSupportedHost(&hostError))
        return Fail(kExitPlatform, hostError,
                    L"loonie requires native x64 Windows");

    TargetSpec targetSpec;
    std::wstring targetError;
    if (!ParseTargetSpec(options.target, &targetSpec, &targetError))
        return Fail(kExitUsage, targetError, L"try: loonie --help");

    // Eject mode: unload a DLL from the target.
    if (options.ejectMode) {
        ui::StepBegin(L"Checking privileges");
        std::wstring elevationError;
        const Elevation elevation = QueryElevation(&elevationError);
        if (elevation == Elevation::NotElevated) {
            return Fail(kExitElevation,
                        L"administrator rights are required for ejection",
                        L"launch loonie from an elevated terminal");
        }
        if (elevation == Elevation::Unknown)
            return Fail(kExitElevation, elevationError);
        ui::StepEnd(L"elevated");

        ui::StepBegin(L"Locating target " + options.target);
        std::wstring queryError;
        std::vector<unsigned char> processTable;
        if (!loonie::QueryProcessTable(&processTable, &queryError))
            return Fail(kExitTarget, queryError);
        std::vector<loonie::ProcessInfo> processes;
        if (!loonie::ParseProcessTable(processTable.data(),
                                       processTable.size(), &processes,
                                       &queryError))
            return Fail(kExitTarget, queryError);

        const std::vector<loonie::ProcessInfo> matches =
            MatchTargets(processes, targetSpec);
        if (matches.empty())
            return Fail(kExitTarget,
                        L"no running process matches \"" + options.target +
                            L"\"");
        if (matches.size() > 1) {
            ui::StepAbort(L"ambiguous");
            std::wstring list;
            for (const auto& process : matches) {
                if (!list.empty())
                    list += L"   ";
                list += L"pid " + std::to_wstring(process.pid) + L" " +
                        process.imageName;
            }
            ui::Failed(L"\"" + options.target + L"\" matches " +
                           std::to_wstring(matches.size()) +
                           L" processes; pass a PID instead",
                       list);
            return kExitTarget;
        }
        const loonie::ProcessInfo& target = matches.front();
        ui::StepEnd(L"pid " + std::to_wstring(target.pid));

        const loonie::ProgressSink progress =
            [](loonie::Stage stage, bool begin,
               const std::wstring& detail) {
                if (begin) {
                    std::wstring label = StageLabel(stage);
                    if (!detail.empty())
                        label += L" " + detail;
                    ui::StepBegin(label);
                } else {
                    ui::StepEnd(detail);
                }
            };

        const loonie::EjectResult ejectResult = loonie::Eject(
            target, options.ejectDll, options.timeoutMs, progress);
        PrintEjectResult(ejectResult, target, BaseName(options.ejectDll));
        return EjectExitCodeFor(ejectResult.status);
    }

    // Inject mode (default).
    std::wstring resolvedPath;
    std::wstring pathError;
    ui::StepBegin(L"Validating payload");
    if (!ResolveFullPath(options.dll, &resolvedPath, &pathError))
        return Fail(kExitPayload, pathError);
    const loonie::PeInfo payload = loonie::ReadPeFile(resolvedPath);
    std::wstring payloadReason;
    if (!loonie::IsSupportedPayload(payload, &payloadReason)) {
        return Fail(kExitPayload,
                    L"payload " + BaseName(options.dll) + L": " +
                        payloadReason);
    }
    // Digest captured now, re-checked by the engine once the load is
    // confirmed, so a file swapped in mid-run is detected rather than vouched
    // for by the earlier validation.
    std::vector<std::uint8_t> payloadDigest;
    std::wstring digestError;
    if (!loonie::HashFileSha256(resolvedPath, &payloadDigest, &digestError))
        return Fail(kExitPayload, L"cannot hash payload: " + digestError);
    ui::StepEnd(BaseName(resolvedPath) + L" (x64 DLL)");

    ui::StepBegin(L"Checking privileges");
    std::wstring elevationError;
    const Elevation elevation = QueryElevation(&elevationError);
    if (elevation == Elevation::NotElevated) {
        return Fail(kExitElevation,
                    L"administrator rights are required for injection",
                    L"launch loonie from an elevated terminal");
    }
    if (elevation == Elevation::Unknown)
        return Fail(kExitElevation, elevationError);
    ui::StepEnd(L"elevated");

    ui::StepBegin(L"Locating target " + options.target);
    std::wstring queryError;
    // One system-process snapshot serves both the target match and its thread
    // list, instead of querying the whole system table twice.
    std::vector<unsigned char> processTable;
    if (!loonie::QueryProcessTable(&processTable, &queryError))
        return Fail(kExitTarget, queryError);
    std::vector<loonie::ProcessInfo> processes;
    if (!loonie::ParseProcessTable(processTable.data(), processTable.size(),
                                   &processes, &queryError))
        return Fail(kExitTarget, queryError);

    const std::vector<loonie::ProcessInfo> matches =
        MatchTargets(processes, targetSpec);
    if (matches.empty()) {
        return Fail(kExitTarget,
                    L"no running process matches \"" + options.target + L"\"");
    }
    if (matches.size() > 1) {
        ui::StepAbort(L"ambiguous");
        std::wstring list;
        for (const auto& process : matches) {
            if (!list.empty())
                list += L"   ";
            list += L"pid " + std::to_wstring(process.pid) + L" " +
                    process.imageName;
        }
        ui::Failed(L"\"" + options.target + L"\" matches " +
                       std::to_wstring(matches.size()) +
                       L" processes; pass a PID instead",
                   list);
        return kExitTarget;
    }

    const loonie::ProcessInfo& target = matches.front();
    ui::StepEnd(L"pid " + std::to_wstring(target.pid));

    ui::StepBegin(L"Reading threads");
    std::vector<loonie::ThreadInfo> threads;
    std::wstring threadError;
    if (!loonie::ParseThreadsForPid(processTable.data(), processTable.size(),
                                    target.pid, &threads, &threadError))
        return Fail(kExitTarget, threadError);
    ui::StepEnd(std::to_wstring(threads.size()) + L" threads");

    // Live progress for the injection stages inside the engine.
    const loonie::ProgressSink progress =
        [](loonie::Stage stage, bool begin, const std::wstring& detail) {
            if (begin) {
                std::wstring label = StageLabel(stage);
                if (!detail.empty())
                    label += L" " + detail;
                ui::StepBegin(label);
            } else {
                ui::StepEnd(detail);
            }
        };

    auto runMethod = [&](loonie::InjectMethod method) -> loonie::InjectResult {
        switch (method) {
            case loonie::InjectMethod::Apc:
                return loonie::InjectApc(target, threads, payload, resolvedPath,
                                         payloadDigest, options.timeoutMs,
                                         progress);
            case loonie::InjectMethod::CreateThread:
                return loonie::InjectCreateThread(target, payload, resolvedPath,
                                                  payloadDigest,
                                                  options.timeoutMs, progress);
            case loonie::InjectMethod::Hijack:
            default:
                return loonie::InjectHijack(target, threads, payload,
                                            resolvedPath, payloadDigest,
                                            options.timeoutMs,
                                            options.recoveryMs, progress);
        }
    };

    loonie::InjectResult result;
    if (options.method == loonie::InjectMethod::Auto) {
        result = runMethod(loonie::InjectMethod::CreateThread);
        // Only fall back when the thread could not be created. A thread that ran
        // but whose LoadLibraryW failed is terminal: hijacking would hit the same
        // bad image and disturb a live thread for nothing.
        if (result.remoteThreadBlocked) {
            ui::Line(L"  " +
                     ui::Paint(ui::kDim,
                               L"- remote thread creation was blocked; falling "
                               L"back to hijack"));
            result = runMethod(loonie::InjectMethod::Hijack);
        }
    } else {
        result = runMethod(options.method);
    }
    PrintResult(result, target, BaseName(resolvedPath));
    return ExitCodeFor(result.status);
}

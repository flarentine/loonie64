// nt_api.cpp - function resolution and NTSTATUS diagnostics.
#include "nt_api.h"

#include <cstdio>
#include <type_traits>

namespace nt {
namespace {

HMODULE GetNtdll() { return GetModuleHandleW(L"ntdll.dll"); }

}  // namespace

bool Api::Load() {
    if (ready)
        return true;

    HMODULE module = GetNtdll();
    if (!module) {
        loadError = L"ntdll.dll is not loaded";
        ready = false;
        return false;
    }

    bool ok = true;
    auto resolve = [&](auto& function, const char* name) {
        function = reinterpret_cast<std::decay_t<decltype(function)>>(
            GetProcAddress(module, name));
        if (!function) {
            if (loadError.empty()) {
                loadError = L"missing ntdll export ";
                // The export names are ASCII.
                const char* p = name;
                while (*p) {
                    loadError.push_back(static_cast<wchar_t>(*p));
                    ++p;
                }
            }
            ok = false;
        }
    };

    resolve(NtOpenProcess, "NtOpenProcess");
    resolve(NtOpenThread, "NtOpenThread");
    resolve(NtAllocateVirtualMemory, "NtAllocateVirtualMemory");
    resolve(NtFreeVirtualMemory, "NtFreeVirtualMemory");
    resolve(NtWriteVirtualMemory, "NtWriteVirtualMemory");
    resolve(NtReadVirtualMemory, "NtReadVirtualMemory");
    resolve(NtProtectVirtualMemory, "NtProtectVirtualMemory");
    resolve(NtFlushInstructionCache, "NtFlushInstructionCache");
    resolve(NtSuspendThread, "NtSuspendThread");
    resolve(NtResumeThread, "NtResumeThread");
    resolve(NtGetContextThread, "NtGetContextThread");
    resolve(NtSetContextThread, "NtSetContextThread");
    resolve(NtQuerySystemInformation, "NtQuerySystemInformation");
    resolve(NtQueryInformationProcess, "NtQueryInformationProcess");

    // Optional export: do not gate readiness on it. The thread-creation method
    // reports its absence and the engine falls back to hijacking.
    NtCreateThreadEx = reinterpret_cast<PCreateThreadEx>(
        GetProcAddress(module, "NtCreateThreadEx"));

    ready = ok;
    return ok;
}

Api& GetApi() {
    static Api api = [] {
        Api value;
        value.Load();
        return value;
    }();
    return api;
}

const wchar_t* StatusName(Status status) {
    switch (static_cast<ULONG>(status)) {
        case 0x00000000u: return L"success";
        case 0x8000000Du: return L"partial copy";
        case 0xC0000001u: return L"unspecified failure";
        case 0xC0000004u: return L"info length mismatch";
        case 0xC0000008u: return L"invalid handle";
        case 0xC000000Du: return L"invalid parameter";
        case 0xC0000022u: return L"access denied";
        case 0xC0000034u: return L"not found";
        case 0xC0000044u: return L"suspend count exceeded";
        case 0xC000004Bu: return L"thread is terminating";
        case 0xC000009Au: return L"insufficient resources";
        case 0xC00000BBu: return L"not supported";
        case 0xC000010Au: return L"process is terminating";
        default: return L"unknown status";
    }
}

std::wstring FormatStatus(Status status) {
    wchar_t buffer[80];
    swprintf_s(buffer, L"0x%08X (%s)",
               static_cast<unsigned int>(static_cast<ULONG>(status)),
               StatusName(status));
    return buffer;
}

}  // namespace nt

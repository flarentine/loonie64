// testhost.cpp - console fixture for confirming injections from the target
// side. Prints its pid, then watches its own module list and announces every
// module that appears after startup, so a load can be proven without trusting
// the payload to report for itself. The main loop sleeps alertably, which
// makes this process a good target for both APC flavours.
#include <windows.h>
#include <tlhelp32.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <set>
#include <string>
#include <vector>

namespace {

struct ModuleEntry {
    std::uintptr_t base;
    std::wstring name;
};

std::vector<ModuleEntry> ListModules() {
    std::vector<ModuleEntry> modules;
    const HANDLE snapshot =
        CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snapshot == INVALID_HANDLE_VALUE)
        return modules;

    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Module32FirstW(snapshot, &entry)) {
        do {
            modules.push_back(ModuleEntry{
                reinterpret_cast<std::uintptr_t>(entry.modBaseAddr),
                entry.szModule});
        } while (Module32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return modules;
}

void Print(const wchar_t* format, ...) {
    wchar_t line[512];
    va_list arguments;
    va_start(arguments, format);
    _vsnwprintf_s(line, _TRUNCATE, format, arguments);
    va_end(arguments);
    std::fputws(line, stdout);
    std::fflush(stdout);
}

}  // namespace

int wmain() {
    Print(L"[host] testhost running, pid %lu\n", GetCurrentProcessId());
    Print(L"[host] monitoring its own module list every 500 ms; every module\n");
    Print(L"[host] that appears after startup is announced below.\n");
    Print(L"[host] e.g. loonie -i payload.dll -o %lu --method thread\n",
          GetCurrentProcessId());
    Print(L"[host] (Ctrl+C to stop)\n\n");

    std::set<std::uintptr_t> known;
    for (const ModuleEntry& module : ListModules())
        known.insert(module.base);
    Print(L"[host] baseline: %zu modules loaded at startup\n\n", known.size());

    const ULONGLONG started = GetTickCount64();
    for (;;) {
        // Alertable wait: a queued APC (classic or special) fires here.
        SleepEx(500, TRUE);
        for (const ModuleEntry& module : ListModules()) {
            if (known.count(module.base) != 0)
                continue;
            known.insert(module.base);
            Print(L"[injected] %ls (base 0x%zx, %.1fs after start)\n",
                  module.name.c_str(), module.base,
                  static_cast<double>(GetTickCount64() - started) / 1000.0);
        }
    }
}

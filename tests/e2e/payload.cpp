// payload.cpp - minimal fixture DLL: announces its own load on the target's
// console. DllMain restricts itself to kernel32 calls plus one direct
// WriteFile, staying inside the small set of calls that are safe under the
// loader lock.
#include <windows.h>

#include <cstdio>

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason != DLL_PROCESS_ATTACH)
        return TRUE;

    char text[128];
    const int chars =
        sprintf_s(text, "[payload] payload.dll is running in pid %lu "
                        "(tid %lu)\n",
                  GetCurrentProcessId(), GetCurrentThreadId());
    if (chars <= 0)
        return TRUE;
    DWORD written = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text,
              static_cast<DWORD>(chars), &written, nullptr);
    return TRUE;
}

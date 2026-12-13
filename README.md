<p align="center">
  <img src="https://github.com/user-attachments/assets/84d79679-8268-4b20-a92b-2d17cf64c7d1" alt="Loonie64" width="950">
</p>

<h1 align="center">Loonie64</h1>

<p align="center">
  A small native Windows x64 DLL injector. It loads your library into a running
  process and picks the safest way in for you.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/platform-Windows%2010%20/%2011-262626?style=flat-square" alt="Platform">
  <img src="https://img.shields.io/badge/x64-262626?style=flat-square" alt="x64">
  <img src="https://img.shields.io/badge/C%2B%2B-17-262626?style=flat-square" alt="C++17">
  <img src="https://img.shields.io/badge/build-CMake-262626?style=flat-square" alt="CMake">
  <img src="https://img.shields.io/badge/license-MIT-262626?style=flat-square" alt="License">
</p>

<p align="center">
  <a href="#about">About</a> &nbsp;·&nbsp;
  <a href="#build">Build</a> &nbsp;·&nbsp;
  <a href="#usage">Usage</a> &nbsp;·&nbsp;
  <a href="#limitations">Limitations</a>
</p>

---

> [!WARNING]
> This is experimental. Moving another process's threads around can crash or
> freeze it. Only point it at processes you own or have permission to test. The
> rough edges are written up in [LIMITATIONS.md](LIMITATIONS.md).

## About

Loonie64 loads a native x64 DLL into a process that is already running. By
default it creates a new thread inside the target and calls `LoadLibraryW` from
there, so none of the program's own threads get touched. If the process will not
let it start a thread, it hijacks one instead. There is an APC mode as well.
Whichever route it takes, it then reads the target's own loader list to make
sure the DLL really loaded, so a success message means the module is genuinely
there.

It can also unload a DLL from a target process (`--eject`), and a `--verbose`
flag dumps a detailed operation trace for debugging.

## Demonstration

One run against a small multi-threaded test host, shown from both sides. It uses
the thread creation technique: Loonie makes a new thread inside the target to run
the load.

<p align="center">
  <img src="https://github.com/user-attachments/assets/09595cb7-1392-4c28-b1b8-aee0f682e07d" alt="Loonie64 injecting payload.dll into testhost.exe" width="677">
</p>
<p align="center">
  <sub>Loonie64 checks the payload, creates a thread in the target to call
  <code>LoadLibraryW</code>, and finds the module in the loader list. Nothing
  else in the process is disturbed.</sub>
</p>

<p align="center">
  <img src="https://github.com/user-attachments/assets/37efa59a-c0d2-4c0f-a060-67270b2edafd" alt="The injected payload printing its confirmation inside the target's console" width="634">
</p>
<p align="center">
  <sub>The same run from the target's console: the injected
  <code>payload.dll</code> prints its confirmation, running on the thread
  Loonie64 made for it.</sub>
</p>

## What it does

Four ways in, chosen for you unless you ask for a specific one:

| Method | How it loads the DLL | Good to know |
|---|---|---|
| `auto` *(default)* | Creates a thread, hijacks if that is blocked | The right pick for most programs |
| `thread` | Runs `LoadLibraryW` on a brand new thread | Leaves every existing thread alone |
| `hijack` | Redirects one existing thread through a stub | Saves and restores its AVX/AVX-512 state |
| `apc` | Queues a `LoadLibraryW` APC | One thread, one special APC; fires on its next interruptible wait (alertable-only spray on Windows 10 before 2004) |

A few things it is careful about:

- It confirms the load by walking the target's own module list rather than
  trusting the handle it got back. A module that was already loaded is reported
  apart from one this run brought in, and the APC and thread methods match the
  module by its full path, so two DLLs that share a file name cannot be
  confused.
- It hashes the payload before opening the target and re-hashes it after the
  load is confirmed, so a file swapped in mid-run is reported instead of being
  vouched for by the earlier validation.
- Export addresses are resolved against the target's own loader list, not
  assumed from this process; if the target does not show the module, the run
  fails instead of guessing.
- When a load fails it reads the target's `GetLastError` and tells you the Win32
  reason.
- Recovery and cleanup each get their own result. If a hijacked thread could not
  be put back cleanly, it says so instead of calling the run a success.
- It waits on a signal from inside the target for the load itself; the APC
  method samples the loader list while it waits and hijack recovery polls a
  thread context briefly — none of it pins a core, and an unrecovered thread
  parks in a kernel wait rather than a spin loop.
- It checks the payload before it opens the target, refuses a name that matches
  more than one process, and catches a PID or TID that got reused mid run.
- The hijack method scores candidate threads before picking one: threads already
  in a wait state are preferred, the main thread and threads holding critical
  sections are avoided, and threads with high kernel-time ratios are penalized.
- Static C++ runtime, no external libraries. The parsers and the stub code
  generator are covered by a unit-test suite (`loonie_tests`, no elevation
  needed).

## Requirements

- Windows 10 (1709 or newer) or Windows 11, 64-bit. It will not touch WOW64/x86
  or ARM64 processes.
- Visual Studio 2022 or the 2022 Build Tools, with the "Desktop development with
  C++" workload (the MSVC x64 compiler and a Windows SDK).
- CMake 3.21 or newer. The copy that ships with Visual Studio is fine.

## Build

Clone it:

```powershell
git clone https://github.com/flarentine/loonie64
cd loonie64
```

Run the helper script. It finds your toolchain, configures for x64 and builds
Release:

```powershell
.\build.ps1
```

Prefer plain CMake? From a Developer PowerShell for VS 2022:

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
ctest --test-dir build -C Release
```

Either way the binary lands at `build\bin\Release\loonie.exe`, and the test
suite at `build\bin\Release\loonie_tests.exe`.

## Usage

### Injection (default)

```text
loonie -i <dll> -o <process.exe|pid>

  -i, --inject <path>     native x64 DLL to load
  -o, --object <target>   target process image name or PID
      --method <mode>     auto (default), thread, hijack, or apc
      --timeout <ms>      how long to wait for the load, 100 to 600000
                          (default 8000)
      --recovery-timeout <ms>
                          how long to confirm a hijacked thread, 100 to 60000
                          (default 2000; hijack only)
      --verbose           dump a detailed operation trace to stderr
  -h, --help              show help
  -V, --version           show version
```

A few examples:

```text
loonie -i plugin.dll -o 4712
loonie -i plugin.dll -o target.exe
loonie -i plugin.dll -o target.exe --method hijack
loonie -i plugin.dll -o target.exe --verbose
```

Leave `--method` off and `auto` handles it: a new thread first, hijack if the
target blocks that. Reach for `--method apc` when you want the quietest option
and can wait for a thread to hit a wait.

### Ejection

```text
loonie -e <dll> -o <process.exe|pid>

  -e, --eject <path|name>   DLL to unload from the target
  -o, --object <target>     target process image name or PID
      --timeout <ms>        how long to wait for the unload, 100 to 600000
                            (default 8000)
      --verbose             dump a detailed operation trace to stderr
```

Examples:

```text
loonie -e payload.dll -o target.exe
loonie -e C:\full\path\payload.dll -o 4712
```

Ejection finds the named module in the target's loader list and calls
`FreeLibrary` via a remote thread. It then re-walks the loader list to confirm
the module is gone. A full path is matched first; if that fails it falls back
to matching the base file name alone. `--method` and `--recovery-timeout` do
not apply to ejection.

### Common options

Image names are matched without case. If a name has no extension and nothing
matches, `.exe` is tried. If the name hits more than one process, Loonie lists
them and stops so you can pass a PID. Both injection and ejection need
administrator rights, and elevation is checked before any target is opened.

Failures are written to stderr and progress to stdout, so a script can separate
them by stream. Redirected output is UTF-8. Pass `--verbose` to dump a
`[trace]`-prefixed operation log to stderr — useful for diagnosing why a
particular method failed or which thread was selected.

## Exit codes

| Code | Meaning |
|:---:|---|
| 0 | Success |
| 1 | Usage or argument error |
| 2 | Target missing, ambiguous, wrong architecture, or unavailable |
| 3 | Payload invalid, unreadable, or unsupported |
| 4 | Injection failed, target left safe |
| 5 | Administrator rights required |
| 6 | Thread recovery not confirmed |
| 7 | Remote cleanup incomplete |
| 8 | Unsupported host |
| 9 | Ejection failed |

Code 4 means the load did not happen but the target was either never touched or
put back the way it was. On code 6 the remote pages are left in place on
purpose, since freeing them while the thread might still be running there could
crash the target. Code 9 covers all ejection failures: the module was not found,
the remote `FreeLibrary` call failed, or the module was still present after the
call returned.

## Limitations

A green result does not make any method free of cost. `LoadLibraryW` always runs
under the target's loader lock, so a DLL that blocks or does too much in
`DllMain` can still hang or destabilize the process. The hijack method also
shifts the timing of the thread it borrows. The loader-list check is best effort
and will say "unverified" when it cannot read the list. And none of this hides:
a cross-process write, a new remote thread, or a swapped thread context are
exactly what security software and game anti-cheat watch for, and Loonie does
nothing to dodge them. [LIMITATIONS.md](LIMITATIONS.md) goes through each one.

## Safety and intended use

Loonie64 is for research and testing on processes you own or are cleared to
touch. Do not use it where a crash would cause real harm, or against software
you have no permission to modify.

## License

MIT. See [LICENSE](LICENSE).

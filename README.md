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
> Experimental software. Moving another process's threads around can crash or
> freeze it. Only use on processes you own or have permission to test.
> See [LIMITATIONS.md](LIMITATIONS.md) for details.

## About

Loonie64 injects a native x64 DLL into a running process. By default it creates
a remote thread to call `LoadLibraryW`, keeping every existing thread untouched.
If thread creation is blocked, it falls back to hijacking one instead. An APC
mode is also available.

After loading, it walks the target's own module list to confirm the DLL is
genuinely present. It can also unload a DLL with `--eject`, and `--verbose`
dumps a full operation trace.

## Demonstration

<p align="center">
  <img src="https://github.com/user-attachments/assets/09595cb7-1392-4c28-b1b8-aee0f682e07d" alt="Loonie64 injecting payload.dll into testhost.exe" width="677">
</p>
<p align="center">
  <sub>Loonie64 creates a thread in the target, calls <code>LoadLibraryW</code>,
  and confirms the module via the loader list.</sub>
</p>

<p align="center">
  <img src="https://github.com/user-attachments/assets/37efa59a-c0d2-4c0f-a060-67270b2edafd" alt="The injected payload printing its confirmation inside the target's console" width="634">
</p>
<p align="center">
  <sub>The target's console: <code>payload.dll</code> prints its confirmation
  from the thread Loonie64 created.</sub>
</p>

## Methods

| Method | How it works | Notes |
|---|---|---|
| `auto` *(default)* | Creates a thread, falls back to hijack if blocked | Best for most targets |
| `thread` | Runs `LoadLibraryW` on a new remote thread | Leaves every existing thread alone |
| `hijack` | Redirects an existing thread through a stub | Saves and restores AVX/AVX-512 state |
| `apc` | Queues a `LoadLibraryW` APC | Fires on the next interruptible wait - special APC on Windows 10 2004+, alertable spray on older builds |

**What it checks:**

- Confirms the load by walking the target's module list, not just trusting the returned handle
- Hashes the payload before and after loading - a file swapped mid-run is caught
- Resolves exports from the target's own loader list, never from this process
- Reads `GetLastError` from the target on failure and reports the Win32 reason
- Reports recovery and cleanup separately - if a hijacked thread could not be restored, it says so
- Scores candidate threads before hijacking: prefers idle waits, avoids the main thread and threads holding critical sections

## Requirements

- Windows 10 (1709+) or Windows 11, 64-bit only
- Visual Studio 2022 or Build Tools with the C++ desktop workload
- CMake 3.21+

## Build

```powershell
git clone https://github.com/flarentine/loonie64
cd loonie64
```

Using the helper script:

```powershell
.\build.ps1
```

Or plain CMake from a Developer PowerShell:

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
```

Output: `build\bin\Release\loonie.exe`

## Usage

### Inject

```text
loonie -i <dll> -o <target>

  -i, --inject <path>       DLL to load
  -o, --object <target>     process name or PID
      --method <mode>       auto | thread | hijack | apc
      --timeout <ms>        load timeout, 100-600000 (default 8000)
      --recovery-timeout <ms>
                            hijack recovery, 100-60000 (default 2000)
      --verbose             operation trace to stderr
  -h, --help
  -V, --version
```

```text
loonie -i plugin.dll -o target.exe
loonie -i plugin.dll -o 4712
loonie -i plugin.dll -o target.exe --method hijack
loonie -i plugin.dll -o target.exe --verbose
```

### Eject

```text
loonie -e <dll> -o <target>

  -e, --eject <path|name>   DLL to unload
  -o, --object <target>     process name or PID
      --timeout <ms>        unload timeout, 100-600000 (default 8000)
      --verbose             operation trace to stderr
```

```text
loonie -e payload.dll -o target.exe
loonie -e C:\full\path\payload.dll -o 4712
```

Ejection calls `FreeLibrary` via a remote thread and re-walks the loader list
to confirm removal. Full path is matched first, then base name.

### Notes

- Image names are case-insensitive. If no extension is given, `.exe` is tried.
- Ambiguous names are listed so you can pass a PID instead.
- Requires administrator rights - checked before any target is opened.
- `--verbose` writes `[trace]`-prefixed lines to stderr.

## Exit codes

| Code | Meaning |
|:---:|---|
| 0 | Success |
| 1 | Bad arguments |
| 2 | Target missing, ambiguous, or wrong architecture |
| 3 | Payload invalid or unreadable |
| 4 | Injection failed, target left safe |
| 5 | Needs administrator |
| 6 | Thread recovery unconfirmed |
| 7 | Remote cleanup incomplete |
| 8 | Unsupported host |
| 9 | Ejection failed |

Code 4: the target was never touched or was restored. Code 6: remote pages are
kept mapped because the thread may still be running in them. Code 9: module not
found, `FreeLibrary` failed, or module still present after the call.

## Limitations

A successful load does not make it free of cost. `LoadLibraryW` always runs
under the loader lock - a DLL that blocks in `DllMain` can still hang the
process. The hijack method shifts the timing of whatever thread it borrows.
Cross-process writes, remote threads, and swapped contexts are exactly what
security software watches for, and Loonie does nothing to hide from them.
See [LIMITATIONS.md](LIMITATIONS.md) for the full breakdown.

## Safety and intended use

Loonie64 is for research and testing on processes you own or are authorized to
modify. Do not use it where a crash would cause real harm.

## License

MIT. See [LICENSE](LICENSE).

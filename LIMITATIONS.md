# Limitations

These are properties of the current implementation. Loonie is a research tool
that reports what it knows, not a production injector.

## Loader-lock deadlock

`LoadLibraryW` runs under the target's loader lock. If another thread holds that
lock, or if the hijacked thread held it when redirected, the loader deadlocks.
Loonie's timeout catches it and reports a failure, but cannot unwind a deadlocked
target.

When a hijacked thread does not finish in time, Loonie checks where it is:

- If it reached the stub (loader lock released): context is restored, recovery
  confirmed.
- If it is still inside `LoadLibraryW`: Loonie waits the recovery timeout for it
  to finish. If it never does, the thread is left running untouched (exit 6),
  remote pages stay mapped, and no further threads are hijacked.

The stub parks in `Sleep(0x7FFFFFFF)` so an unrecovered thread burns no CPU.

## Thread disturbance

The hijack method suspends a thread, replaces its context, resumes it, then
restores the saved context. Even a clean restore changes the thread's timing:
it is suspended for the duration and any wait it was in gets interrupted.

A confirmed recovery (exit 0) means the thread resumed at its original
instruction pointer - it does not mean the thread saw no side effects.

## Thread selection heuristic

The hijack method scores every non-suspended thread and tries them lowest first:

| Condition | Score |
|---|---|
| Waiting on WrUserRequest or WrQueue | 0 |
| Waiting, other reason | +10 |
| Running, Ready, or Standby | +20 |
| Any other state | +30 |
| First thread (usually main) | +50 |
| Owns a window | +30 |
| Wait reason is WrCriticalSection | +100 |
| Kernel-time ratio above 80% | +20 |

Prefers idle waits because they are the least disruptive to suspend. Avoids the
main thread and critical-section holders. Best-effort: it cannot know what a
thread is doing in user mode, and the wait reason is a snapshot that can change
between query and suspend.

## Extended processor state

The hijack method captures and restores `CONTEXT_FULL | CONTEXT_XSTATE` - the
full register set including AVX/AVX-512. Where the extended-context APIs are
unavailable, it falls back to `CONTEXT_FULL` (x87 and XMM only), which does
not preserve AVX upper state.

The thread and APC methods never touch an existing thread's context, so this
does not apply to them.

## Thread creation method

`--method thread` and `--method auto` (which tries it first) create a remote
thread via `NtCreateThreadEx`, entered at `LoadLibraryW`. No existing thread
is touched - no context swap, no register risk, no recovery step.

- Still runs under the loader lock. A bad `DllMain` is just as hazardous.
- The load is confirmed by walking the loader list and matching the full path,
  not by reading a return value.
- Some hardened targets block `NtCreateThreadEx`. Auto falls back to hijack;
  thread mode reports the failure.
- A remote thread at `LoadLibraryW` is a well-known injection signature.

## APC method

`--method apc` queues `LoadLibraryW` as a user-mode APC. No thread context is
touched, so there is no recovery step or extended-state concern.

- **Windows 10 2004+**: queues one special APC via `QueueUserAPC2` on a single
  thread. Delivered on the next interruptible wait of any kind.
- **Older builds**: sprays a classic alertable APC on every usable thread. Two
  threads becoming alertable at once will each call `LoadLibraryW` - the loader
  lock serializes them, but `DllMain` may run twice.

An APC only fires when its thread reaches a wait, so the DLL may not load within
the timeout - or may load later. The DLL path page is left mapped because a
queued APC that has not fired still references it.

## Ejection

`--eject` calls `FreeLibrary` via a remote thread and re-walks the loader list
to confirm removal.

- Only decrements the reference count by one. Extra references keep the module
  mapped; Loonie detects this and reports failure (exit 9).
- A `DllMain(DLL_PROCESS_DETACH)` that blocks or crashes will hang or crash
  the target.
- Base-name matching can be ambiguous if two modules share a file name.
- `--method` and `--recovery-timeout` do not apply.

## Payload file identity

The payload is hashed before the target is opened and again after the load is
confirmed. A file swapped in between is reported (exit 4), but the load cannot
be undone - the target has whatever the filesystem served at load time.

## Module matching and export resolution

- Kernel32's base is read from the target's own loader list. Exports are resolved
  from that base. If the module or export is missing, the run fails rather than
  guessing.
- The APC and thread methods match the payload's full path against the loader's
  `FullDllName`. UNC paths have no drive letter to convert, so such loads report
  as unverified.
- A loader walk hitting the 4096-module cap reports unverified rather than
  claiming absence.

## Exceptions inside the payload

The stub has no unwind registration. An exception escaping `DllMain` or anything
under `LoadLibraryW` cannot unwind through it and will likely terminate the
process.

## Recovery timing

A thread that entered the stub but did not finish within `--timeout` gets one
extra window of `--recovery-timeout` to return on its own. Recovery is safety,
not load work - it is not shortened by the load budget.

## Recovery failure leaves memory mapped

Exit 6 intentionally keeps the remote code and data pages mapped. Freeing them
while the thread might still execute in them would crash the target. Pages are
released only after recovery is confirmed or the thread/process exits. A release
failure in that safe state is exit 7.

## Verification model

A successful load means `LoadLibraryW` returned a nonzero handle. That handle is
cross-checked against the target's loader list:

- **verified**: base found, was not present before injection.
- **already present**: base found, but was already loaded. `LoadLibraryW`
  returned the existing handle and bumped the reference count.
- **unverified**: the loader walk could not complete. The load is accepted on the
  handle alone.
- **not present**: the walk completed but the base was absent. Treated as failure.

On a null handle, `GetLastError` is read from the stub and the Win32 code is
reported.

The check does not track what the DLL does after loading. It relies on
undocumented PEB structures that can change between Windows releases, which is
why a failed walk downgrades to unverified rather than claiming the load failed.

## Visibility to security software

Cross-process writes, remote thread creation, `NtSuspendThread`/`NtSetContextThread`,
and write-then-execute allocations are exactly what EDR and antivirus watch for.
Loonie may be flagged or blocked. This is expected and not worked around.

## Configuration

- `--method`: auto (default), thread, hijack, apc
- `--timeout <ms>`: load timeout, 100-600000, default 8000
- `--recovery-timeout <ms>`: hijack recovery, 100-60000, default 2000
- `--verbose`: `[trace]`-prefixed log to stderr, safe for all methods
- Payload must be a native x64 DLL on disk

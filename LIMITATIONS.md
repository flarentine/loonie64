# Limitations

These are properties of the current implementation, not open bugs. Loonie
should be treated as a research tool that reports what it knows, not a
production injector.

## Loader-lock deadlock

`LoadLibraryW` runs on a hijacked thread inside the target, under the target's
loader lock. If another thread in the target holds that lock — or if the
hijacked thread itself held it when its context was changed — the loader can
deadlock. Loonie stops waiting after its timeout and reports a failure, but a
deadlocked target stays deadlocked; the timeout does not unwind anything.
DLLs whose `DllMain` start threads, wait, or call into the shell API are the
usual cause and are unsafe by nature in any loader-lock context.

When a hijacked thread does not complete within the timeout, Loonie never
forces a loader-locked thread back to its saved context: doing so abandons an
in-progress loader operation and strands the lock, which reliably crashes the
target. Instead it looks at where the thread is. If it has reached the stub —
`LoadLibraryW` has returned and the loader lock is released — the context is
restored and recovery is reported `confirmed`. If it is still inside
`LoadLibraryW`, Loonie waits up to the recovery timeout for it to reach the
stub on its own; if it never does, the thread is left running untouched,
recovery is reported `unconfirmed` (exit 6), the remote pages are left mapped,
and Loonie stops rather than hijacking further threads — retrying other threads
of a loader-locked target only risks disturbing more of it. The stub parks in
`Sleep(0x7FFFFFFF)`, a kernel wait that burns no CPU, so a thread whose context
is never restored does not spin a core in the target; a PAUSE loop exists only
as the fallback should the wait ever return.

## Thread disturbance

The mechanism suspends a live thread, replaces its context, resumes it, and
later restores the saved context. Even a clean restore changes the thread's
timing: the thread is suspended for the duration of the attempt and any wait
it was in is interrupted. Loonie prefers threads that are running or idle and
avoids already-suspended threads, but no candidate selection removes the
disturbance entirely. A restore-confirmed run (exit code 4 with `recovery
confirmed`) means the thread resumed at its original instruction pointer; it
does not mean the thread observed no side effects.

## Thread selection heuristic (hijack method)

When the hijack method needs to pick a thread, it scores every non-suspended
thread in the target and tries them in ascending score order (lower is better).
The scoring works as follows:

| Condition | Score contribution |
|---|---|
| Waiting, reason WrUserRequest (6) or WrQueue (15) | 0 (ideal candidate) |
| Waiting, any other reason | +10 |
| Running, Ready, or Standby | +20 |
| Any other state | +30 |
| First thread listed (usually the main thread) | +50 |
| Thread owns a window | +30 |
| Wait reason is WrCriticalSection (14) | +100 |
| Kernel-time ratio above 80% | +20 |

The heuristic prefers threads sitting in an idle wait (a message pump, a work
queue) because they can be safely suspended and resumed with the least
disturbance. It avoids the main thread to reduce the chance of visible hitches,
avoids threads holding a critical section to reduce deadlock risk, and
penalizes threads spending most of their time in kernel mode since suspending
them mid-syscall is riskier.

If all candidates score equally, they are tried in enumeration order. The
heuristic is best-effort: it cannot know what a thread is actually doing inside
user mode, and a thread's wait reason is a snapshot that can change between the
query and the suspend.

## Extended processor state (hijack method)

The hijack method captures and restores AVX / AVX-512 state when the OS and CPU
expose it: the saved context is an extended `CONTEXT_FULL | CONTEXT_XSTATE`
capture (control, integer, the legacy FXSAVE area, and the XSAVE-managed upper
vector and mask registers), and the same blob is written back on restore, so a
hijacked thread's vector registers survive the stub running on it. Where the
extended-context APIs are unavailable, it falls back to a plain `CONTEXT_FULL`
capture (x87 and XMM0–15 only); in that fallback, live AVX upper state would
not be preserved. The `thread` and `apc` methods never touch an existing
thread's context, so this does not arise for them at all — on a modern,
SIMD-heavy target the default (`auto`, which uses `thread` first) avoids the
question entirely.

## The thread-creation method (default)

`--method thread` — and `--method auto`, which tries it first — creates a
dedicated thread in the target with `NtCreateThreadEx`, entered at
`LoadLibraryW` with the DLL path as its argument. It touches no existing
thread, so there is no context swap, no risk to any thread's register or vector
state, and no recovery step; it is the safest method for modern, SIMD-heavy or
latency-sensitive targets. Trade-offs and residual limits:

- The new thread still runs `LoadLibraryW` under the target's loader lock, so a
  DLL that deadlocks or misbehaves in `DllMain` is just as hazardous as under
  the hijack method. If the load does not finish within `--timeout`, loonie
  reports failure and leaves the one path page mapped, because the thread may
  still reference it.
- `LoadLibraryW`'s return value is not read back (a thread exit code is only 32
  bits); the load is confirmed by walking the loader list and matching the
  module's full path, as with the APC method.
- Some hardened or protected targets allow memory operations but block remote
  thread creation (`NtCreateThreadEx` returns access-denied). `--method auto`
  falls back to hijacking in that case; `--method thread` reports the failure.
  Auto only falls back when the thread could not be created: a thread that ran
  but whose `LoadLibraryW` failed (a missing dependency or a bad image) is a
  terminal result, because hijacking would hit the same failure and disturb a
  live thread for nothing.
- Creating a remote thread whose start address is `LoadLibraryW` is a common,
  well-known injection signature and is visible to the security software
  described below.

## The APC method

`--method apc` queues `LoadLibraryW` as a user-mode APC instead of hijacking a
thread. It disturbs no thread context, so there is no recovery step, no
extended-state problem, and no timing hazard from a suspended thread.

On Windows 10 2004 and newer, Loonie queues a *special* user APC with
`QueueUserAPC2` on exactly one thread, chosen for delivery speed: a thread
already in a non-suspended wait first, then runnable threads. A special APC is
delivered on the next interruptible wait of any kind, not only an alertable
one, and because only one is queued the payload's `DllMain` cannot run twice
from concurrent deliveries.

On older systems the classic alertable-only `QueueUserAPC` is sprayed on every
usable thread to maximise the chance one fires. Two threads becoming alertable
around the same time will each run `LoadLibraryW`; the loader lock serialises
them and the second returns the existing module's handle, but a payload that
counts `DllMain` invocations will see two.

Trade-offs either way: a queued APC runs only when its thread reaches a wait
(interruptible for the special APC, alertable for the classic one), so if none
does within `--timeout` the DLL does not load — and may load later, once one
does. `LoadLibraryW`'s return value and `GetLastError` are not captured, so the
load is confirmed by walking the loader list and matching the module's full
path, not by a returned handle — which also means a timeout cannot distinguish
a thread that never became interruptible from one that ran `LoadLibraryW` and
saw it fail. And one small page holding the DLL path is intentionally left
mapped, because a queued APC that has not yet fired still references it and a
user APC cannot be cancelled. The page is reclaimed when the target process
exits.

## Ejection

`--eject` calls `FreeLibrary` via a remote thread (`NtCreateThreadEx`) in the
target, then re-walks the loader list to confirm the module is gone. It has
the same visibility to security software as `--method thread` and the same
sensitivity to `NtCreateThreadEx` being blocked by hardened targets.

Limitations specific to ejection:

- Ejection decrements the module's reference count by one. If the DLL was
  loaded more than once, or if something inside the target holds an extra
  reference, `FreeLibrary` returns success but the module stays mapped. Loonie
  detects this (the loader-list walk still finds the module) and reports it as
  a failure (exit 9).
- A DLL whose `DllMain(DLL_PROCESS_DETACH)` blocks, deadlocks, or crashes
  will hang or crash the target, the same as a bad `DLL_PROCESS_ATTACH`.
  Loonie's timeout covers the wait for the remote thread, but cannot unwind a
  stuck detach.
- The module is matched first by full path, then by base file name. A base-name
  match can be ambiguous if two modules share a file name; in that case the
  first match in enumeration order is unloaded.
- `--method` and `--recovery-timeout` do not apply to ejection.

## Payload file identity

The payload is validated and hashed before the target is opened, and the
on-disk file is hashed again once the load is confirmed. A file swapped in
between validation and load is therefore reported as a failure (exit 4)
instead of being vouched for by the earlier checks. What the guard cannot do
is undo the load: the module in the target is whatever the file system served
at load time, and the message says exactly that.

## Module matching and export resolution

- The target's kernel32 base is read from its own loader list, and export
  addresses are that base plus the RVA taken from this process's copy. If the
  target's loader list does not show the module, or the export is missing, the
  run fails instead of embedding a guessed address.
- The APC and thread methods confirm a load by matching the payload's full
  path against the loader's `FullDllName` (drive paths are converted to NT
  form for the compare). Two different DLLs that share a file name cannot be
  confused; a UNC-served payload has no drive to convert, so such a run
  reports the load as unverified rather than guessing.
- A loader walk that reaches its 4096-module cap reports `unverified` rather
  than claiming the module is absent.
- The process enumeration's `ImageName` field is matched as a bare image name.
  That is what current Windows 10/11 puts there; if a release changes the
  field's contents, name matching needs revisiting. PID targeting is
  unaffected.

## Exceptions inside the payload

The stub is raw machine code with no unwind registration, so an exception that
escapes the payload's `DllMain` — or anything under `LoadLibraryW` — cannot
unwind correctly through it and is likely to terminate the process. This is
the same class of hazard as the loader-lock deadlock above, and it is not
worked around: a DLL whose `DllMain` throws is unsafe under any mechanism that
runs the loader on a borrowed thread.

## Recovery timing

A thread that entered the stub but did not finish inside `--timeout` gets one
recovery window of up to `--recovery-timeout` to return to the stub on its
own, so a run can extend past `--timeout` by that window, once. Recovery is
safety, not load work: shortening it by the load budget is what would leave a
thread un-restored.

## Recovery failure leaves memory mapped

If thread recovery cannot be confirmed, loonie exits with code 6 and
intentionally does not free the remote code and data pages: freeing them
while the thread might still execute in them could crash the target. The
target keeps the allocations. Only after recovery is confirmed (or the thread
or process exited) are the pages released; a release failure in that safe
state is reported separately as exit code 7.

## Success is based on the loader's return value, with a best-effort check

"Success" means `LoadLibraryW` returned a nonzero module handle in the
target. That handle is now cross-checked against the target's own loader
module list: Loonie walks the target PEB loader data and confirms a module
whose base matches the returned handle. Three outcomes are reported:

- `verified` — the base was found in the loader list and was not present
  before injection, so this run loaded it.
- `already present` — the base was found, but it was already loaded before
  injection; `LoadLibraryW` returned the existing module's handle and bumped
  its reference count rather than loading anything new. Still a success, but
  reported distinctly so it is not mistaken for a fresh load.
- `unverified` — the walk could not be completed (an unexpected loader
  layout or a failed cross-process read). The load is still accepted, because
  the loader did return a handle; the result simply says it was not confirmed.
- `not present` — the walk completed but the base was absent. This is treated
  as a failed load (not a success); no load is claimed.

When `LoadLibraryW` returns a null handle, Loonie records the target's
`GetLastError` from inside the stub and reports that Win32 code, so a failure
distinguishes a missing dependency from a blocked or malformed image.

The check still does not unload the DLL and does not track what the DLL does
afterwards. A DLL that misbehaves inside `DllMain` can destabilize the target
after a reported success, and the loader walk relies on undocumented PEB
structures that can change between Windows releases — which is why a failed
walk downgrades to `unverified` rather than claiming the load failed.

## Visibility to security software

Cross-process memory writes, `NtSuspendThread`/`NtSetContextThread` on
another process's threads, and private allocations that are first written
and then switched to executable are the behaviors EDR and antivirus
products watch for. Loonie may be flagged, and its injections may be blocked
or reversed by such software. This is expected and not worked around.

## Knobs

- The injection method is selectable with `--method`: `auto` (default; thread
  creation, falling back to hijack), `thread`, `hijack`, or `apc`. See the
  notes above for each method's trade-offs.
- The module-load timeout defaults to 8 seconds and is configurable with
  `--timeout <ms>` (100–600000).
- The recovery-confirmation timeout defaults to 2 seconds and is configurable
  with `--recovery-timeout <ms>` (100–60000). It applies to the hijack method
  only.
- Only one thread is hijacked at a time, and candidates are tried in sequence.
  A thread that was blocked in a kernel wait when it was hijacked never runs the
  redirected context, so Loonie probes each candidate briefly and, if it has not
  started, restores it and moves to the next. The remaining timeout is committed
  only to a thread that has demonstrably begun running the stub, so a load still
  in progress is not abandoned early while a stuck candidate no longer swallows
  the whole budget.
- `--verbose` writes a `[trace]`-prefixed log to stderr showing each internal
  step: input validation, process identity, memory allocation, thread scoring,
  APC availability, liveness probe decisions, and remote call results. It is
  safe for all methods and does not change any behavior.
- The payload must be a native x64 DLL image on disk; scripts, payload
  staging, or other injection methods are out of scope.

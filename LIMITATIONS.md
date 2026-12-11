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
of a loader-locked target only risks disturbing more of it.

## Thread disturbance

The mechanism suspends a live thread, replaces its context, resumes it, and
later restores the saved context. Even a clean restore changes the thread's
timing: the thread is suspended for the duration of the attempt and any wait
it was in is interrupted. Loonie prefers threads that are running or idle and
avoids already-suspended threads, but no candidate selection removes the
disturbance entirely. A restore-confirmed run (exit code 4 with `recovery
confirmed`) means the thread resumed at its original instruction pointer; it
does not mean the thread observed no side effects.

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
  module name, as with the APC method.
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

## The APC method is best-effort and leaves one page mapped

`--method apc` queues `LoadLibraryW` as a user-mode APC onto the target's
threads instead of hijacking one. It disturbs no thread context, so there is
no recovery step, no extended-state problem, and no timing hazard from a
suspended thread. The trade-offs: a user APC runs only when a thread enters an
*alertable* wait, so if no target thread becomes alertable within `--timeout`
the DLL does not load (and may load later, once one does); `LoadLibraryW`'s
return value and `GetLastError` are not captured, so the load is confirmed by
walking the loader list and matching the module name, not by a returned
handle — which also means a timeout cannot distinguish a thread that never
became alertable from one that ran `LoadLibraryW` and saw it fail; and one
small page holding the DLL path is intentionally left mapped,
because a queued APC that has not yet fired still references it and a user APC
cannot be cancelled. The page is reclaimed when the target process exits.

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
- The payload must be a native x64 DLL image on disk; scripts, payload
  staging, or other injection methods are out of scope.

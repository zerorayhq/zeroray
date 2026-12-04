# ADR-0071: Register residue of the in-process software token is an accepted residual risk

- **Status:** accepted (the owner accepted the residual risk on 2026-12-04, recorded in
  [#152](https://github.com/zerorayhq/zeroray/issues/152#issuecomment-7410807119))
- **Date:** 2026-12-04
- **Workstream:** WS11 (PKI and certificates); one call in `cmd/controlplane/main.go` (WS1)
- **Issue:** #152 (part of the v0.1.0 tracking issue #155)
- **Requirements:** FR-CRT-04, NFR-SEC-04

## Context

FR-CRT-04 and NFR-SEC-04 require that no CA, master or grant private key exists outside the PKCS#11 token.
The WS11 acceptance test `TestNoPrivateKeyOutsideToken` checks this by scanning the database, the run's
secrets and files, and the control plane's process memory. Version 1 uses SoftHSM2, a software token that the
control plane loads as a shared library (section 5.14).

The test sometimes found the raw CA scalar in process memory (#152). The investigation found the mechanism:

1. SoftHSM2 runs `C_Sign`, `C_GenerateKeyPair`, `C_Encrypt` and `C_Decrypt` on the calling cgo thread. Its
   working memory is wiped after use, but the key passes through CPU registers. glibc's EVEX string
   functions move a 32-byte value through one of ymm16 to ymm31, and OpenSSL keeps big-number limbs in general
   purpose registers.
2. Go code never uses ymm16 to ymm31. The value stays in the thread's register file after the PKCS#11 call
   returns, until other C code overwrites it.
3. Any signal later delivered to that thread makes the kernel save all registers in a signal frame on the
   thread's alternate signal stack. Examples: the Go runtime's preemption signal once the thread runs Go code
   again, a profiling signal, or a child's `SIGCHLD`. (In Go 1.27.4 `preemptone` does not signal a thread that
   is inside the cgo call itself.) The Go runtime allocates these signal stacks in the Go heap and does not
   clear them.

A diagnostic over 500 runs found 1175 copies of a token key in Go memory, all in register slots of complete
signal frames, most in the ZMM16-31 area. None were anywhere else.

**Scope.** This is not specific to the CA key. Every key SoftHSM2 uses can leave values in registers:

- the CA scalar (ECDSA P-256),
- the grant and message signer seeds and expanded scalars (Ed25519),
- the master key's AES-256 round keys, which AES-NI keeps in vector registers.

Intermediate values such as nonces and products may also remain.

## Decision

1. **Residual risk.** Register values of the in-process software token are accepted as a residual risk of
   running SoftHSM2 in process. They are not a copy that the control plane makes, and they are not a breach of
   FR-CRT-04. The risk goes away with a hardware HSM (or any token that computes outside the host), because
   then the key never reaches the host's registers.
2. **The acceptance test tells them apart.** It recognizes complete, consistent x86-64 signal frames in
   anonymous mappings:
   - a 64-byte aligned XSAVE area;
   - magic1 and magic2, and an `extended_size` of `xstate_size + 4`;
   - a standard-format XSAVE header whose `xstate_bv` is a subset of `xfeatures`;
   - the size the kernel uses on the machine (the most frequent frame size in the process).

   Only keys in register slots of such a frame are exempt: the general purpose registers, XMM0-15,
   YMM_Hi128, ZMM_Hi256 and Hi16_ZMM. Exempt keys are logged, not failed. Every other copy fails the test,
   including copies in the x87 or padding parts of a frame. The scan reads a snapshot of memory taken before
   any matching, so copies the scanner makes cannot be reported.
3. **Process hardening (implemented).** The control plane calls `pki.HardenProcessMemory` first thing in
   `main`:
   - `RLIMIT_CORE` 0 (soft and hard): a crash writes no core dump, so neither this residue nor SoftHSM2's
     working memory reaches a file on the node.
   - `prctl(PR_SET_DUMPABLE, 0)`: processes of the same user can no longer ptrace the control plane or read
     its `/proc/<pid>/mem`, `environ` or `maps`. Root with `CAP_SYS_PTRACE` still can.

   `kubectl exec` starts a new process and is not affected. An ephemeral debug container that attaches a
   debugger needs `CAP_SYS_PTRACE` from then on. The pprof endpoint, which is in process, is not affected. If
   the calls fail, the control plane prints a warning and starts anyway.

## Why the incremental risk is low

Reading this residue takes the ability to read the control plane's memory: same-user ptrace (now blocked),
root on the node, or a core dump (now disabled). An attacker with that ability already holds the token PIN
(it is in the process's memory and in the mounted secret file) and can read the token files on the volume the token
uses. With both, they can use or decrypt every key. Register residue adds no capability that the PIN and the
token files do not already give. A hardware HSM removes the key material from the host, but the PIN still
lets such an attacker use the keys while they hold the host.

## Mitigations considered

- **Zero vector registers after each PKCS#11 call.** A cgo wrapper around every call would clear
  zmm16-31/ymm0-15 (`vpxord`, `vzeroall`) and the general purpose registers. This needs assembly or C next
  to the `miekg/pkcs11` binding, and every PKCS#11 call (including the master key's) would have to go through
  it. It does not cover a signal that arrives during the call. Not implemented: it shrinks the window but
  does not close it, and the PIN argument above still applies.
- **Run SoftHSM2 out of process.** `p11-kit server` with `p11-kit-client.so` puts the token in its own
  process (container), the way an HSM would be. This removes the residue from the control plane, at the cost
  of one more process and socket in every topology, and changes to the chart and CI. Not implemented now; it
  is the natural step if a hardware HSM is not available and a deployment wants the separation.
- **Go's `runtime/secret`.** The experimental package erases registers and stack of Go code that handled
  secrets. It does not apply to C code in a loaded PKCS#11 module, and it is not stable. Not used.
- **Prevent signals during PKCS#11 calls.** Blocking signals around the call does not help: the residue
  outlives the call and is saved by the next signal. Not used.

## Consequences

- `TestNoPrivateKeyOutsideToken` is deterministic again. It still fails on any copy the control plane makes.
- The threat model lists this residue under "Residual risks accepted by design".
- Deployments that need key material never to touch the host use a hardware HSM (section 5.14); the module is
  selected by configuration (FR-CRT-04).
- Debugging the running control plane with ptrace needs `CAP_SYS_PTRACE`, and crashes leave no core dump. Go
  tracebacks on stderr are unchanged.
- A non-dumpable process's `/proc/<pid>` entries belong to root. Other processes of the same user (a sidecar or
  an exec'd shell) can no longer read the control plane's `/proc/<pid>/fd`, `environ`, `maps`, `mem` or `io`.
  The process itself keeps access to most of them through the kernel's same-process exceptions. On kernel 6.18,
  as an unprivileged user after `PR_SET_DUMPABLE` 0, the process could still read its own `fd`, `stat` and
  `limits`, but not `io`. The Prometheus process collector reads `stat`, `fd` and `limits`. Older kernels have
  not been checked, and on one that lacks those exceptions `process_open_fds` and related metrics could go
  missing without notice for a non-root container. Nothing in `deploy/` depends on them.
- **Limit of the scan exemption.** A frame is recognized by its contents, not by where the kernel put it.
  When stack memory is reused, the header of an old frame can survive. A key copy that some other code later
  writes exactly into a register slot of such a stale frame would then be exempt. This needs a stale but
  consistent header (magic words, header, the machine's size, the sigcontext pointer for the registers) and a
  copy that lands precisely in a slot, so the gap is narrow. Signal stacks are only ever written by the kernel.
  Frame sizes above the kernel's bound (`AT_MINSIGSTKSZ`) are not counted. The exemption is limited to
  anonymous mappings.

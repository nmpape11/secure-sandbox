#ifndef SANDBOX_LIMITS_H
#define SANDBOX_LIMITS_H

/*
 * Child-side policy enforcement for the sandbox.
 *
 * This header declares everything that must be applied to a sandboxed
 * process before execve(), in order:
 *
 *   1. apply_rlimits()       — resource caps (CPU, memory, processes,
 *                              file descriptors, file size, core dumps)
 *   2. drop_capabilities()   — clear the bounding and ambient capability
 *                              sets while CAP_SETPCAP is still held
 *   3. switch_to_nobody()    — setgroups/setgid/setuid to 65534; this
 *                              triggers the kernel's uid-change fixup
 *                              which clears the remaining active cap
 *                              sets, and — critically — makes the
 *                              RLIMIT_NPROC cap from sandbox_limits
 *                              actually take effect (uid 0 is exempt)
 *   4. set_no_new_privs()    — prevents any later setuid/setcap exec from
 *                              regaining privilege; required before loading
 *                              a seccomp filter from an unprivileged process
 *   5. apply_seccomp()       — install the allowlist BPF filter that
 *                              blocks dangerous syscalls with EPERM
 *
 * Steps 1–5 must be the last thing the sandbox does in the child before
 * handing control to the user program via execve().
 *
 * The SANDBOX_* constants below are the numeric values used by
 * apply_rlimits(). Keep the rationale comments in sync with the M2
 * writeup.
 */

/* RLIMIT_CPU — max CPU seconds the process may consume.
 * After this, the kernel delivers SIGXCPU (and SIGKILL shortly after).
 * M2 test 01 (cpu_burn_limit) busy-loops for 2 wall-clock seconds;
 * a 5-second CPU-time cap trips cleanly on any sustained burn while
 * leaving normal short-lived programs untouched. */
#define SANDBOX_CPU_SECONDS     5

/* RLIMIT_AS — max virtual address space in bytes.
 * M2 test 02 (mem_hog_limit) tries to allocate up to 512 MB;
 * a 256 MB cap guarantees the allocation loop fails partway through
 * without starving legitimate programs. */
#define SANDBOX_MEM_BYTES       (256UL * 1024UL * 1024UL)

/* RLIMIT_NPROC — max processes per (real) user ID.
 * M2 test 03 (fork_until_limited) forks up to 200 children;
 * a 64-process cap causes fork() to fail with EAGAIN well before
 * that while still allowing ordinary programs to spawn helpers. */
#define SANDBOX_NPROC           64

/* RLIMIT_NOFILE — max open file descriptors.
 * Prevents fd-exhaustion DoS against the host kernel. 256 is comfortably
 * above what any normal test program needs. */
#define SANDBOX_NOFILE          256

/* RLIMIT_FSIZE — max size of any file the process can create, in bytes.
 * Caps disk-space abuse. 64 MB is well above what any test writes. */
#define SANDBOX_FSIZE           (64UL * 1024UL * 1024UL)

/* RLIMIT_CORE — max core dump size. Zero disables core dumps entirely,
 * which removes a potential information-leak channel if the sandboxed
 * program crashes. */
#define SANDBOX_CORE            0

/*
 * Applies all the SANDBOX_* resource limits above to the calling
 * process using setrlimit(). Fails closed: if any individual limit
 * cannot be set, the function logs a diagnostic and returns -1 so the
 * child can exit before execve() runs the user program.
 *
 * Must be called in the child process of sandbox_run() after mount
 * setup and before execve().
 *
 * Returns:
 *   0 on success
 *  -1 on failure (a diagnostic is logged to stderr)
 */
int apply_rlimits(void);


/*
 * Clears the bounding and ambient capability sets of the calling
 * process. The active permitted/effective/inheritable sets are NOT
 * touched here — they are cleared automatically by the kernel when
 * switch_to_nobody() calls setuid(65534) immediately afterwards.
 *
 * This split is necessary because capset() would drop CAP_SETUID
 * and CAP_SETGID, which switch_to_nobody() needs to call setgid
 * and setuid. By clearing only bounding+ambient here, we preserve
 * the ability to transition uids and let the kernel's uid-change
 * fixup do the active-set cleanup for us.
 *
 * Must be called after apply_rlimits() and before switch_to_nobody().
 *
 * Returns:
 *   0 on success
 *  -1 on failure
 */
int drop_capabilities(void);


/*
 * Transitions the calling process from uid/gid 0 to uid/gid 65534
 * ("nobody") via setgroups(0, NULL) + setgid(65534) + setuid(65534).
 *
 * Two effects:
 *
 *   1. The kernel's uid-change fixup clears the permitted, effective,
 *      and ambient capability sets — completing the capability-strip
 *      started by drop_capabilities().
 *
 *   2. RLIMIT_NPROC (and any other uid-gated rlimit) finally begins
 *      to apply. The Linux kernel skips RLIMIT_NPROC enforcement for
 *      real uid 0, so without this transition the process limit from
 *      sandbox_limits.h has no observable effect.
 *
 * Must be called after drop_capabilities() and before set_no_new_privs().
 *
 * Returns:
 *   0 on success
 *  -1 on failure
 */
int switch_to_nobody(void);


/*
 * Sets the PR_SET_NO_NEW_PRIVS process attribute, which prevents the
 * process and any of its descendants from ever gaining new privileges
 * via setuid or file capabilities on future exec() calls. This is
 * required before loading a seccomp BPF filter from an unprivileged
 * process, and it closes a class of bypasses where a sandboxed
 * program execs a setuid binary to re-escalate.
 *
 * Must be called after drop_capabilities() and before apply_seccomp().
 *
 * Returns:
 *   0 on success
 *  -1 on failure
 */
int set_no_new_privs(void);


/*
 * Installs a seccomp-bpf syscall filter on the calling process using
 * libseccomp. The filter is an allowlist: any syscall not explicitly
 * permitted returns EPERM to the caller (SCMP_ACT_ERRNO(EPERM)).
 *
 * The allowlist covers the syscalls a normal POSIX program needs
 * (file I/O, process lifecycle, memory management, signals, time,
 * basic networking) and deliberately excludes dangerous ones (mount,
 * umount, pivot_root, chroot, ptrace, kexec, module load/unload,
 * reboot, bpf, perf_event_open, keyctl, etc.).
 *
 * socket() and ioctl() use argument filters to block raw sockets,
 * packet sockets, and unusual ioctls while permitting the common
 * cases.
 *
 * Must be called last in the child, immediately before execve().
 * After this returns, the sandbox setup code itself cannot call
 * restricted syscalls — so no further setup work may be done.
 *
 * Returns:
 *   0 on success
 *  -1 on failure
 */
int apply_seccomp(void);

#endif /* SANDBOX_LIMITS_H */

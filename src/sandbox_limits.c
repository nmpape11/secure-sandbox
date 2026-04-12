#define _GNU_SOURCE

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <grp.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <seccomp.h>
#include <linux/capability.h>

#include "sandbox_limits.h"

/*
 * Helper: call setrlimit() for a single resource and log a meaningful
 * message on failure. Both the soft and hard limit are set to the same
 * value so the sandboxed program cannot raise the limit later.
 *
 * Returns 0 on success, -1 on failure.
 */
static int set_one_limit(int resource, rlim_t value, const char *name) {
    struct rlimit rl;
    rl.rlim_cur = value;
    rl.rlim_max = value;

    if (setrlimit(resource, &rl) == -1) {
        fprintf(stderr,
                "apply_rlimits: setrlimit(%s) failed: %s\n",
                name, strerror(errno));
        return -1;
    }
    return 0;
}

int apply_rlimits(void) {
    /*
     * Order doesn't matter semantically — each setrlimit is independent —
     * but grouping by "hard kill" vs "soft fail" makes the intent obvious.
     *
     * Hard-kill limits: exceeding these terminates the process.
     *   RLIMIT_CPU   — SIGXCPU then SIGKILL after soft limit
     *   RLIMIT_FSIZE — SIGXFSZ on write past limit
     *   RLIMIT_CORE  — no core dumps generated at all when zero
     *
     * Soft-fail limits: exceeding these causes syscalls to return errors.
     *   RLIMIT_AS     — mmap/brk fail with ENOMEM past the cap
     *   RLIMIT_NPROC  — fork/clone fail with EAGAIN past the cap
     *   RLIMIT_NOFILE — open/socket fail with EMFILE past the cap
     */

    if (set_one_limit(RLIMIT_CPU,    SANDBOX_CPU_SECONDS, "RLIMIT_CPU")   == -1) return -1;
    if (set_one_limit(RLIMIT_FSIZE,  SANDBOX_FSIZE,       "RLIMIT_FSIZE") == -1) return -1;
    if (set_one_limit(RLIMIT_CORE,   SANDBOX_CORE,        "RLIMIT_CORE")  == -1) return -1;

    if (set_one_limit(RLIMIT_AS,     SANDBOX_MEM_BYTES,   "RLIMIT_AS")    == -1) return -1;
    if (set_one_limit(RLIMIT_NPROC,  SANDBOX_NPROC,       "RLIMIT_NPROC") == -1) return -1;
    if (set_one_limit(RLIMIT_NOFILE, SANDBOX_NOFILE,      "RLIMIT_NOFILE")== -1) return -1;

    return 0;
}


/*
 * ============================================================
 * apply_seccomp — allowlist-based syscall filter via libseccomp
 * ============================================================
 *
 * Default action: SCMP_ACT_ERRNO(EPERM).  Every syscall not explicitly
 * allowed below returns EPERM to the caller.  EPERM is chosen over
 * KILL so the sandboxed program can observe the denial via errno
 * (which is what the M2 test programs check with their
 *  `if (r == 0) fail(...)` / `printf("denied as expected (errno=%d)")`
 *  pattern), rather than dying with SIGSYS.
 *
 * The allowlist is grouped by category with inline comments so the
 * M2 writeup can cite it directly as the syscall policy.  Syscall
 * names that libseccomp cannot resolve on this kernel are logged and
 * skipped rather than treated as fatal — this way the filter still
 * loads on older kernels that lack newer syscalls like clone3 or
 * faccessat2.
 *
 * socket() is arg-filtered: only the (family, type) tuples listed
 * below are permitted.  Raw sockets (SOCK_RAW) and packet sockets
 * are blocked.  This is what makes test 06 (rawsocket_attempt) fail
 * cleanly with EPERM.
 */

static const char *g_seccomp_allowlist[] = {
    /* --- Process lifecycle --- */
    "exit", "exit_group", "wait4", "waitid",
    "clone", "clone3", "fork", "vfork",
    "execve", "execveat",
    "set_tid_address", "set_robust_list", "arch_prctl",
    "prctl", "capget", "restart_syscall", "rseq",

    /* --- File I/O (read) --- */
    "read", "write", "readv", "writev", "pread64", "pwrite64",
    "preadv", "pwritev", "preadv2", "pwritev2",
    "open", "openat", "openat2",
    "close", "close_range",
    "lseek", "_llseek",
    "stat", "fstat", "lstat", "newfstatat", "statx",
    "access", "faccessat", "faccessat2",
    "readlink", "readlinkat",
    "dup", "dup2", "dup3",
    "fcntl", "fcntl64",
    "ioctl",
    "getdents", "getdents64",
    "pipe", "pipe2",
    "chdir", "fchdir", "getcwd",
    "umask",

    /* --- File metadata (write) --- */
    "unlink", "unlinkat",
    "rename", "renameat", "renameat2",
    "mkdir", "mkdirat",
    "rmdir",
    "chmod", "fchmod", "fchmodat",
    "chown", "fchown", "lchown", "fchownat",
    "symlink", "symlinkat",
    "link", "linkat",
    "truncate", "ftruncate",
    "utime", "utimes", "utimensat", "futimesat",
    "sync", "fsync", "fdatasync", "syncfs",
    "statfs", "fstatfs",

    /* --- Memory management --- */
    "brk", "mmap", "mmap2", "munmap", "mprotect",
    "mremap", "madvise", "msync",
    "mlock", "munlock", "mlockall", "munlockall",

    /* --- Signals --- */
    "rt_sigaction", "rt_sigprocmask", "rt_sigreturn",
    "rt_sigpending", "rt_sigqueueinfo", "rt_sigtimedwait",
    "rt_sigsuspend", "sigaltstack",
    "kill", "tkill", "tgkill", "pause",

    /* --- Time --- */
    "clock_gettime", "clock_getres", "clock_nanosleep",
    "nanosleep", "gettimeofday", "time", "times",
    "alarm", "setitimer", "getitimer",

    /* --- Process / user info --- */
    "getpid", "getppid", "gettid",
    "getuid", "geteuid", "getgid", "getegid",
    "getresuid", "getresgid", "getgroups",
    "getpgid", "getpgrp", "getsid", "setsid", "setpgid",
    "uname", "sysinfo",
    "getrlimit", "prlimit64", "getrusage",
    "sched_yield", "sched_getaffinity", "sched_setaffinity",
    "sched_getparam", "sched_getscheduler",

    /* --- Networking (non-raw; socket() itself is arg-filtered below) --- */
    "socketpair",
    "connect", "bind", "listen", "accept", "accept4",
    "sendto", "recvfrom", "sendmsg", "recvmsg",
    "sendmmsg", "recvmmsg",
    "shutdown",
    "getsockname", "getpeername",
    "getsockopt", "setsockopt",

    /* --- Async I/O and event notification --- */
    "futex", "futex_waitv",
    "epoll_create", "epoll_create1",
    "epoll_ctl", "epoll_wait", "epoll_pwait", "epoll_pwait2",
    "poll", "ppoll",
    "select", "pselect6", "_newselect",
    "eventfd", "eventfd2",
    "timerfd_create", "timerfd_settime", "timerfd_gettime",
    "signalfd", "signalfd4",

    /* --- Misc --- */
    "getrandom", "membarrier",

    NULL
};

int apply_seccomp(void) {
    scmp_filter_ctx ctx = NULL;
    int rc;

    /* Default deny → EPERM. */
    ctx = seccomp_init(SCMP_ACT_ERRNO(EPERM));
    if (ctx == NULL) {
        fprintf(stderr, "apply_seccomp: seccomp_init failed\n");
        return -1;
    }

    /* Allowlist pass: resolve each name, skip unknowns, add ALLOW rule. */
    for (int i = 0; g_seccomp_allowlist[i] != NULL; i++) {
        const char *name = g_seccomp_allowlist[i];
        int nr = seccomp_syscall_resolve_name(name);
        if (nr == __NR_SCMP_ERROR) {
            fprintf(stderr,
                    "apply_seccomp: syscall '%s' not known to libseccomp "
                    "on this kernel — skipped\n", name);
            continue;
        }
        rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 0);
        if (rc < 0) {
            fprintf(stderr,
                    "apply_seccomp: seccomp_rule_add('%s') failed: %s\n",
                    name, strerror(-rc));
            seccomp_release(ctx);
            return -1;
        }
    }

    /*
     * socket() — arg-filtered.
     *
     * Allow only:
     *   domain ∈ { AF_UNIX, AF_INET, AF_INET6 }
     *   type   ∈ { SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET }   (mod flags)
     *
     * The type argument may be OR'd with SOCK_NONBLOCK (0x800) and
     * SOCK_CLOEXEC (0x80000), so we mask with SOCK_TYPE_MASK (0x0f)
     * before comparing. Anything else — notably SOCK_RAW (3) and
     * SOCK_PACKET (10) — falls through to the default EPERM action.
     */
    #define SOCK_TYPE_MASK 0x0f
    const int allowed_families[] = { AF_UNIX, AF_INET, AF_INET6 };
    const int allowed_types[]    = { SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET };

    for (size_t f = 0; f < sizeof(allowed_families)/sizeof(allowed_families[0]); f++) {
        for (size_t t = 0; t < sizeof(allowed_types)/sizeof(allowed_types[0]); t++) {
            rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(socket), 2,
                SCMP_A0(SCMP_CMP_EQ, (scmp_datum_t)allowed_families[f]),
                SCMP_A1(SCMP_CMP_MASKED_EQ,
                        (scmp_datum_t)SOCK_TYPE_MASK,
                        (scmp_datum_t)allowed_types[t]));
            if (rc < 0) {
                fprintf(stderr,
                        "apply_seccomp: socket rule (family=%d, type=%d) "
                        "failed: %s\n",
                        allowed_families[f], allowed_types[t], strerror(-rc));
                seccomp_release(ctx);
                return -1;
            }
        }
    }

    /* Load the filter into the kernel. */
    rc = seccomp_load(ctx);
    if (rc < 0) {
        fprintf(stderr, "apply_seccomp: seccomp_load failed: %s\n",
                strerror(-rc));
        seccomp_release(ctx);
        return -1;
    }

    seccomp_release(ctx);
    return 0;
}


/*
 * ============================================================
 * drop_capabilities — drop bounding and ambient capability sets
 * ============================================================
 *
 * Despite the name, this function only handles the two cap sets
 * that are preserved across a setuid() transition:
 *
 *   - bounding set  (cleared with PR_CAPBSET_DROP, one cap at a time)
 *   - ambient set   (cleared with PR_CAP_AMBIENT_CLEAR_ALL)
 *
 * The active cap sets (permitted, effective, inheritable) are NOT
 * touched here — they are cleared automatically by the kernel's
 * setuid fixup when switch_to_nobody() transitions from uid 0 to
 * a non-zero uid, which happens immediately after this function
 * returns.  We intentionally do not call capset() here because
 * doing so would drop CAP_SETUID/CAP_SETGID and prevent the
 * subsequent setuid/setgid from succeeding.
 *
 * After the full pipeline completes
 * (drop_capabilities → switch_to_nobody → set_no_new_privs →
 * apply_seccomp), the child has:
 *
 *   uid/gid = 65534,  bounding = {}, ambient = {}, permitted = {},
 *   effective = {}, inheritable = {}, no_new_privs = 1,
 *   seccomp = allowlist.
 *
 * Re-escalation is impossible: non-root uid blocks setuid(0),
 * empty bounding set blocks file-cap-driven regain on execve,
 * PR_SET_NO_NEW_PRIVS blocks any setuid binary, and the seccomp
 * filter blocks the syscalls that would otherwise be bypass paths.
 */
int drop_capabilities(void) {
    /*
     * Drop the bounding set.  CAP_LAST_CAP varies by kernel; iterate
     * generously and stop on EINVAL (= "no such cap number").
     *
     * Requires CAP_SETPCAP in the effective set, which we still have
     * because this function runs before switch_to_nobody() and the
     * kernel has not yet stripped our effective caps.
     */
    for (int cap = 0; cap < 64; cap++) {
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) == -1) {
            if (errno == EINVAL) break;   /* walked past CAP_LAST_CAP */
            fprintf(stderr,
                    "drop_capabilities: PR_CAPBSET_DROP(%d) failed: %s\n",
                    cap, strerror(errno));
            return -1;
        }
    }

    /*
     * Clear the ambient set.  PR_CAP_AMBIENT was added in Linux 4.3;
     * older kernels return EINVAL, which we silently tolerate —
     * nothing to clear on a kernel without an ambient set.
     */
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) == -1) {
        if (errno != EINVAL) {
            fprintf(stderr,
                    "drop_capabilities: PR_CAP_AMBIENT_CLEAR_ALL failed: %s\n",
                    strerror(errno));
            return -1;
        }
    }

    return 0;
}


/*
 * ============================================================
 * switch_to_nobody — become a non-privileged uid/gid
 * ============================================================
 *
 * Transitions the process from uid 0 / gid 0 (inherited from the
 * sandbox parent via clone) to uid 65534 / gid 65534 ("nobody"),
 * with no supplementary groups.  This is the step that actually
 * makes RLIMIT_NPROC apply: the kernel skips RLIMIT_NPROC entirely
 * for real uid 0, so unless we drop to a non-zero uid the process
 * cap from sandbox_limits.h has no effect.
 *
 * As a side effect, the kernel's uid-change fixup automatically
 * clears the permitted, effective, and ambient capability sets on
 * the setuid(0 → 65534) transition.  Combined with the bounding
 * and ambient clears already performed by drop_capabilities(),
 * this leaves the process with zero capabilities anywhere.
 *
 * Call order:
 *   drop_capabilities()   — clear bounding + ambient (still root)
 *   switch_to_nobody()    — this function
 *   set_no_new_privs()    — prepare for seccomp load
 *   apply_seccomp()       — install BPF filter
 *
 * Each sub-step must run in this order:
 *   setgroups(0, NULL)  — drop supplementary groups; needs CAP_SETGID
 *   setgid(65534)       — primary gid; needs CAP_SETGID
 *   setuid(65534)       — real/effective/saved uid; needs CAP_SETUID
 *
 * Once setuid has run, we no longer have CAP_SETGID or CAP_SETUID,
 * so the order cannot be reversed.
 */
int switch_to_nobody(void) {
    /* Drop supplementary groups first so we don't carry them forward. */
    if (setgroups(0, NULL) == -1) {
        fprintf(stderr, "switch_to_nobody: setgroups(0) failed: %s\n",
                strerror(errno));
        return -1;
    }

    /* Primary group → 65534. */
    if (setgid((gid_t)65534) == -1) {
        fprintf(stderr, "switch_to_nobody: setgid(65534) failed: %s\n",
                strerror(errno));
        return -1;
    }

    /*
     * Real, effective, and saved uid all → 65534.  This is the call
     * that triggers the kernel's uid-change fixup and clears our
     * active capabilities.
     */
    if (setuid((uid_t)65534) == -1) {
        fprintf(stderr, "switch_to_nobody: setuid(65534) failed: %s\n",
                strerror(errno));
        return -1;
    }

    return 0;
}


/*
 * ============================================================
 * set_no_new_privs — PR_SET_NO_NEW_PRIVS
 * ============================================================
 *
 * After this prctl, the process and all its descendants cannot gain
 * new privileges via setuid/setgid bits on exec'd binaries or via
 * file capabilities (xattrs). This is required before loading a
 * seccomp BPF filter from a non-CAP_SYS_ADMIN process — which is
 * exactly our situation after drop_capabilities().
 *
 * It also closes the bypass where a sandboxed program could re-
 * escalate by execve'ing a setuid helper on the rootfs.
 *
 * Called between drop_capabilities() and apply_seccomp().
 */
int set_no_new_privs(void) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1) {
        fprintf(stderr, "set_no_new_privs: prctl(PR_SET_NO_NEW_PRIVS) failed: %s\n",
                strerror(errno));
        return -1;
    }
    return 0;
}

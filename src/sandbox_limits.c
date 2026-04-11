#define _GNU_SOURCE

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <seccomp.h>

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

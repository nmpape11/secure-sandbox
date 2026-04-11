#define _GNU_SOURCE

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <seccomp.h>
#include <linux/capability.h>
#include <linux/securebits.h>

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
 * drop_capabilities — strip all Linux capabilities from the child
 * ============================================================
 *
 * The sandbox is launched as root because clone(CLONE_NEWNS|...),
 * pivot_root, mknod, and mount() all require CAP_SYS_ADMIN.  Once
 * the rootfs is set up and the child is ready to run the user
 * program, we no longer need any of those privileges.
 *
 * Dropping capabilities from a uid-0 process requires care: by
 * default the kernel re-grants all capabilities to uid 0 on every
 * execve() unless SECBIT_NOROOT is set in the securebits.  So the
 * correct sequence is:
 *
 *   1. prctl(PR_SET_SECUREBITS, SECBIT_NOROOT | SECBIT_NOROOT_LOCKED)
 *        — disable automatic cap regrant for uid 0 and lock that
 *          decision so the child cannot undo it.
 *   2. prctl(PR_CAPBSET_DROP, cap) for every cap 0..CAP_LAST_CAP
 *        — empty the bounding set so even execve of a file with
 *          file capabilities cannot gain privileges.
 *   3. prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, ...)
 *        — clear the ambient set on kernels that support it.
 *   4. capset() with zeroed permitted/effective/inheritable sets
 *        — drop the active capabilities held by this process right now.
 *
 * After this returns, the child runs with zero caps in every set
 * and the locked securebits prevent regaining any via exec.  The
 * uid is still 0, but the kernel treats it as unprivileged.
 */
int drop_capabilities(void) {
    /* Step 1: set and lock SECBIT_NOROOT so uid 0 no longer gets
     * automatic capabilities on execve. */
    unsigned long secbits =
        SECBIT_NOROOT            | SECBIT_NOROOT_LOCKED |
        SECBIT_NO_SETUID_FIXUP   | SECBIT_NO_SETUID_FIXUP_LOCKED |
        SECBIT_KEEP_CAPS_LOCKED;
    if (prctl(PR_SET_SECUREBITS, secbits, 0, 0, 0) == -1) {
        fprintf(stderr, "drop_capabilities: PR_SET_SECUREBITS failed: %s\n",
                strerror(errno));
        return -1;
    }

    /* Step 2: drop bounding set.
     *
     * CAP_LAST_CAP varies by kernel (currently ~40 on modern Linux) and
     * the header-defined value may be stale if built on an older distro.
     * Iterate generously and stop on EINVAL (= "no such cap number"). */
    for (int cap = 0; cap < 64; cap++) {
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) == -1) {
            if (errno == EINVAL) break;   /* walked past CAP_LAST_CAP */
            fprintf(stderr,
                    "drop_capabilities: PR_CAPBSET_DROP(%d) failed: %s\n",
                    cap, strerror(errno));
            return -1;
        }
    }

    /* Step 3: clear ambient set.
     *
     * PR_CAP_AMBIENT was added in Linux 4.3.  On older kernels this
     * prctl returns EINVAL, which we silently tolerate — nothing to
     * clear on a kernel that doesn't have an ambient set. */
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) == -1) {
        if (errno != EINVAL) {
            fprintf(stderr,
                    "drop_capabilities: PR_CAP_AMBIENT_CLEAR_ALL failed: %s\n",
                    strerror(errno));
            return -1;
        }
    }

    /* Step 4: drop permitted/effective/inheritable via capset(2).
     *
     * _LINUX_CAPABILITY_VERSION_3 uses two 32-bit data words per set;
     * zeroing every word drops every capability. pid=0 means "self". */
    struct __user_cap_header_struct hdr = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid     = 0,
    };
    struct __user_cap_data_struct data[2];
    memset(data, 0, sizeof(data));

    if (syscall(SYS_capset, &hdr, data) == -1) {
        fprintf(stderr, "drop_capabilities: capset failed: %s\n",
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

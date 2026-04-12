#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sched.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <limits.h>

#include "sandbox.h"
#include "rootfs.h"
#include "sandbox_limits.h"

#define PIDFILE "/tmp/sandbox.pid"

static pid_t sandbox_pid = -1;

static void write_pidfile(pid_t pid) {
    int fd = open(PIDFILE, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd == -1) {
        fprintf(stderr, "sandbox: failed to open pidfile: %s\n", strerror(errno));
        return;
    }

    char buf[32];
    int len = snprintf(buf, sizeof(buf), "%d\n", pid);
    if (write(fd, buf, len) == -1)
        fprintf(stderr, "sandbox: failed to write pidfile: %s\n", strerror(errno));

    close(fd);
}

static pid_t read_pidfile(void) {
    FILE *fp = fopen(PIDFILE, "r");
    if (fp == NULL) {
        fprintf(stderr, "sandbox: no pidfile found — is a sandbox running?\n");
        return -1;
    }

    pid_t pid;
    if (fscanf(fp, "%d", &pid) != 1) {
        fprintf(stderr, "sandbox: pidfile corrupt\n");
        fclose(fp);
        return -1;
    }
    fclose(fp);

    if (pid <= 1) {
        fprintf(stderr, "sandbox: pidfile contains suspicious pid %d — refusing\n", pid);
        return -1;
    }

    return pid;
}

static void remove_pidfile(void) {
    unlink(PIDFILE);
}

int sandbox_create(const char *rootfs_path) {
    if (validate_rootfs(rootfs_path) == -1) {
        fprintf(stderr, "sandbox_create: invalid rootfs path\n");
        return -1;
    }

    if (setup_rootfs(rootfs_path) == -1) {
        fprintf(stderr, "sandbox_create: setup_rootfs failed\n");
        return -1;
    }

    return 0;
}

int sandbox_run(const char *rootfs_path, char *const argv[]) {
    pid_t pid;
    int status;

    if (rootfs_path == NULL || rootfs_path[0] == '\0') {
        fprintf(stderr, "sandbox_run: rootfs path is invalid\n");
        return -1;
    }

    if (argv == NULL || argv[0] == NULL) {
        fprintf(stderr, "sandbox_run: no program specified\n");
        return -1;
    }

    if (validate_rootfs(rootfs_path) == -1) {
        fprintf(stderr, "sandbox_run: invalid rootfs path\n");
        return -1;
    }

    pid = syscall(SYS_clone,
                  CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWNET | SIGCHLD,
                  NULL);
    if (pid == -1) {
        fprintf(stderr, "sandbox_run: clone failed: %s\n", strerror(errno));
        return -1;
    }

    if (pid == 0) {
        if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == -1) {
            fprintf(stderr, "sandbox_run: failed to make mounts private: %s\n",
                    strerror(errno));
            _exit(1);
        }

        if (enter_rootfs(rootfs_path) == -1) {
            fprintf(stderr, "sandbox_run: enter_rootfs failed\n");
            _exit(1);
        }

        if (mount_special_filesystems() == -1) {
            fprintf(stderr, "sandbox_run: mount_special_filesystems failed\n");
            _exit(1);
        }

        /*
         * M2 hardening pipeline. Order matters:
         *
         *   1. harden_proc          — still need CAP_SYS_ADMIN for mount()
         *   2. apply_rlimits        — setrlimit is always permitted
         *   3. drop_capabilities    — clear bounding + ambient cap sets
         *                              (still root so CAP_SETPCAP is held)
         *   4. switch_to_nobody     — setgid/setuid to 65534; kernel fixup
         *                              clears remaining active caps and
         *                              makes RLIMIT_NPROC start applying
         *   5. set_no_new_privs     — required for seccomp_load from unpriv
         *   6. apply_seccomp        — install BPF filter; must be LAST
         *
         * After apply_seccomp, only allowlisted syscalls work, so no
         * further setup is possible — execve is the very next step.
         */
        if (harden_proc() == -1) {
            fprintf(stderr, "sandbox_run: harden_proc failed\n");
            _exit(1);
        }

        if (apply_rlimits() == -1) {
            fprintf(stderr, "sandbox_run: apply_rlimits failed\n");
            _exit(1);
        }

        if (drop_capabilities() == -1) {
            fprintf(stderr, "sandbox_run: drop_capabilities failed\n");
            _exit(1);
        }

        if (switch_to_nobody() == -1) {
            fprintf(stderr, "sandbox_run: switch_to_nobody failed\n");
            _exit(1);
        }

        if (set_no_new_privs() == -1) {
            fprintf(stderr, "sandbox_run: set_no_new_privs failed\n");
            _exit(1);
        }

        if (apply_seccomp() == -1) {
            fprintf(stderr, "sandbox_run: apply_seccomp failed\n");
            _exit(1);
        }

        clearenv();

        execv(argv[0], argv);

        fprintf(stderr, "sandbox_run: execv failed for '%s': %s\n",
                argv[0], strerror(errno));
        _exit(1);
    }

    sandbox_pid = pid;
    write_pidfile(pid);
    printf("sandbox_run: child pid %d\n", pid);

    if (waitpid(pid, &status, 0) == -1) {
        fprintf(stderr, "sandbox_run: waitpid failed: %s\n", strerror(errno));
        remove_pidfile();
        return -1;
    }

    sandbox_pid = -1;
    remove_pidfile();

    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        return 0;
    }

    if (WIFEXITED(status))
        fprintf(stderr, "sandbox_run: child exited with status %d\n",
                WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
        fprintf(stderr, "sandbox_run: child killed by signal %d\n",
                WTERMSIG(status));

    return -1;
}

int sandbox_terminate(const char *rootfs_path) {
    pid_t pid;
    int status;

    if (rootfs_path == NULL || rootfs_path[0] == '\0') {
        fprintf(stderr, "sandbox_terminate: rootfs path is invalid\n");
        return -1;
    }

    pid = read_pidfile();
    if (pid == -1) {
        /* No running sandbox — still attempt rootfs cleanup */
        fprintf(stderr, "sandbox_terminate: no running sandbox, cleaning up rootfs\n");
        goto cleanup;
    }

    if (kill(pid, SIGKILL) == -1) {
        if (errno == ESRCH) {
            fprintf(stderr, "sandbox_terminate: pid %d already exited\n", pid);
        } else {
            fprintf(stderr, "sandbox_terminate: kill failed for pid %d: %s\n",
                    pid, strerror(errno));
            return -1;
        }
    } else {
        if (waitpid(pid, &status, 0) == -1) {
            fprintf(stderr, "sandbox_terminate: waitpid failed: %s\n", strerror(errno));
            return -1;
        }
        printf("sandbox_terminate: pid %d killed\n", pid);
    }

    sandbox_pid = -1;
    remove_pidfile();

cleanup:;
    /* Remove everything except /bin — files first, then dirs deepest first */
    const char *entries[] = {
        "etc/os-release",
        "etc/hostname",
        "etc/hosts",
        "etc/resolv.conf",
        ".old_root",
        "var/log",
        "var/tmp",
        "var",
        "etc",
        "dev",
        "proc",
        "tmp",
        NULL
    };

    for (int i = 0; entries[i] != NULL; i++) {
        char path[PATH_MAX + 32];
        snprintf(path, sizeof(path), "%s/%s", rootfs_path, entries[i]);

        struct stat st;
        if (stat(path, &st) == -1) continue;

        if (S_ISREG(st.st_mode) || S_ISLNK(st.st_mode)) {
            if (unlink(path) == -1 && errno != ENOENT)
                fprintf(stderr, "sandbox_terminate: unlink '%s': %s\n",
                        path, strerror(errno));
        } else if (S_ISDIR(st.st_mode)) {
            if (rmdir(path) == -1 && errno != ENOENT)
                fprintf(stderr, "sandbox_terminate: rmdir '%s': %s\n",
                        path, strerror(errno));
        }
    }

    printf("sandbox_terminate: rootfs cleaned up, /bin preserved\n");
    return 0;
}
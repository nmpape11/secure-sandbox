#define _XOPEN_SOURCE 700
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sched.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/syscall.h>

#include "sandbox.h"
#include "rootfs.h"

/* Tracks the pid of the last sandbox_run child */
static pid_t sandbox_pid = -1;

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
              CLONE_NEWPID | CLONE_NEWNS | SIGCHLD, 
              NULL);
    if (pid == -1) {
        fprintf(stderr, "sandbox_run: fork failed: %s\n", strerror(errno));
        return -1;
    }

    if (pid == 0) {
        if (enter_rootfs(rootfs_path) == -1) {
            fprintf(stderr, "sandbox_run: enter_rootfs failed\n");
            _exit(1);
        }

        if (mount_special_filesystems() == -1) {
            fprintf(stderr, "sandbox_run: mount_special_filesystems failed\n");
            _exit(1);
        }

        execvp(argv[0], argv);

        fprintf(stderr, "sandbox_run: execvp failed for '%s': %s\n",
                argv[0], strerror(errno));
        _exit(1);
    }

    /* Store pid so sandbox_terminate can use it */
    sandbox_pid = pid;

    if (waitpid(pid, &status, 0) == -1) {
        fprintf(stderr, "sandbox_run: waitpid failed: %s\n", strerror(errno));
        return -1;
    }

    sandbox_pid = -1;

    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        return 0;
    }

    fprintf(stderr, "sandbox_run: child exited with status %d\n",
            WEXITSTATUS(status));
    return -1;
}

int sandbox_terminate(pid_t pid) {
    int status;

    if (pid <= 0) {
        fprintf(stderr, "sandbox_terminate: invalid pid %d\n", pid);
        return -1;
    }

    if (kill(pid, SIGKILL) == -1) {
        if (errno == ESRCH) {
            /* Process already dead — not an error */
            fprintf(stderr, "sandbox_terminate: pid %d already exited\n", pid);
            return 0;
        }
        fprintf(stderr, "sandbox_terminate: kill failed for pid %d: %s\n",
                pid, strerror(errno));
        return -1;
    }

    if (waitpid(pid, &status, 0) == -1) {
        fprintf(stderr, "sandbox_terminate: waitpid failed: %s\n", strerror(errno));
        return -1;
    }

    printf("sandbox_terminate: pid %d killed\n", pid);
    sandbox_pid = -1;

    return 0;
}
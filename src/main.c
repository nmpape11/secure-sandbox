#include <stdio.h>
#include <unistd.h>
#include <limits.h>
#include <string.h>
#include <signal.h>
#include <sys/stat.h>

#include "rootfs.h"
#include "sandbox.h"

#define ROOTFS_PATH "/home/pentdr/NJIT/SPRING26/CS485/secure-sandbox/rootfs"

static void usage(const char *prog) {
    fprintf(stderr, "usage:\n");
    fprintf(stderr, "  %s create\n", prog);
    fprintf(stderr, "  %s run <program-in-sandbox> [args...]\n", prog);
    fprintf(stderr, "  %s terminate\n", prog);
}

int main(int argc, char *argv[]) {
    const char *rootfs_path = ROOTFS_PATH;

    if (argc < 2) {
        usage(argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "create") == 0) {
        if (argc != 2) {
            fprintf(stderr, "create takes no arguments\n");
            usage(argv[0]);
            return 1;
        }

        if (sandbox_create(rootfs_path) == -1) {
            fprintf(stderr, "sandbox_create failed\n");
            return 1;
        }

        printf("sandbox created at %s\n", rootfs_path);
        printf("copy your binaries into %s/bin/ before running start\n", rootfs_path);
        return 0;

    } else if (strcmp(argv[1], "run") == 0) {
        if (argc < 3) {
            fprintf(stderr, "start requires a program path\n");
            usage(argv[0]);
            return 1;
        }

        /* argv[2] onwards: program and its args, inside sandbox namespace */
        if (sandbox_run(rootfs_path, &argv[2]) == -1) {
            fprintf(stderr, "sandbox start failed\n");
            return 1;
        }

        printf("sandbox exited cleanly\n");
        return 0;

    } else if (strcmp(argv[1], "terminate") == 0) {
        /* Use pidfile — no pid argument needed */
        if (sandbox_terminate(0) == -1) {
            fprintf(stderr, "sandbox terminate failed\n");
            return 1;
        }
        printf("sandbox terminated\n");
        return 0;

    } else {
        fprintf(stderr, "unknown command: %s\n", argv[1]);
        usage(argv[0]);
        return 1;
    }
}
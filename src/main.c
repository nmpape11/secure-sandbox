#include <stdio.h>
#include <unistd.h>
#include <limits.h>
#include <string.h>
#include <signal.h>
#include <sys/stat.h>

#include "rootfs.h"
#include "sandbox.h"

static void usage(const char *prog) {
    fprintf(stderr, "usage:\n");
    fprintf(stderr, "  %s create    <rootfs_path>\n", prog);
    fprintf(stderr, "  %s run       <rootfs_path> <program-in-sandbox> [args...]\n", prog);
    fprintf(stderr, "  %s terminate <rootfs_path>\n", prog);
}

int main(int argc, char *argv[]) {
    if (argc < 3) {
        usage(argv[0]);
        return 1;
    }

    const char *rootfs_path = argv[2];

    if (strcmp(argv[1], "create") == 0) {
        if (argc != 3) {
            fprintf(stderr, "create takes exactly one argument: <rootfs_path>\n");
            usage(argv[0]);
            return 1;
        }

        if (sandbox_create(rootfs_path) == -1) {
            fprintf(stderr, "sandbox_create failed\n");
            return 1;
        }

        printf("sandbox created at %s\n", rootfs_path);
        printf("copy your binaries into %s/bin/ before running run\n", rootfs_path);
        return 0;

    } else if (strcmp(argv[1], "run") == 0) {
        if (argc < 4) {
            fprintf(stderr, "run requires <rootfs_path> and a program path\n");
            usage(argv[0]);
            return 1;
        }

        /* argv[3] onwards: program and its args, inside sandbox namespace */
        if (sandbox_run(rootfs_path, &argv[3]) == -1) {
            fprintf(stderr, "sandbox run failed\n");
            return 1;
        }

        printf("sandbox exited cleanly\n");
        return 0;

    } else if (strcmp(argv[1], "terminate") == 0) {
        if (argc != 3) {
            fprintf(stderr, "terminate takes exactly one argument: <rootfs_path>\n");
            usage(argv[0]);
            return 1;
        }

        if (sandbox_terminate(rootfs_path) == -1) {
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

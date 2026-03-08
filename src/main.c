#include <stdio.h>
#include <unistd.h>
#include <limits.h>
#include <sys/stat.h>

#include "rootfs.h"
#include "sandbox.h"

int main(int argc, char *argv[]) {
    const char *rootfs_path = "/home/pentdr/NJIT/SPRING26/CS485/secure-sandbox/rootfs";

    if (argc < 2) {
        fprintf(stderr, "usage: %s <program-inside-sandbox> [args...]\n", argv[0]);
        return 1;
    }

    if (sandbox_create(rootfs_path) == -1) {
        fprintf(stderr, "sandbox_create failed\n");
        return 1;
    }
    printf("sandbox_create succeeded\n");

    if (sandbox_run(rootfs_path, &argv[1]) == -1) {
        fprintf(stderr, "sandbox_run failed\n");
        return 1;
    }
    printf("sandbox_run succeeded\n");

    return 0;
}
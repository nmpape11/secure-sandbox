#include <stdio.h>

#include "sandbox.h"
#include "rootfs.h"

int sandbox_create(const char *rootfs_path) {
    if (validate_rootfs(rootfs_path) == -1) {
        fprintf(stderr, "sandbox_create: invalid rootfs path\n");
        return -1;
    }

    return 0;
}
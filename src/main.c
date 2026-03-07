#include <stdio.h>
#include <unistd.h>
#include <limits.h>

#include "rootfs.h"

int main(void) {
    const char *rootfs_path = "./rootfs";
    char cwd[PATH_MAX];

    if (validate_rootfs(rootfs_path) == -1) {
        fprintf(stderr, "validate_rootfs failed\n");
        return 1;
    }
    printf("validate_rootfs succeeded\n");

    if (setup_rootfs(rootfs_path) == -1) {
        fprintf(stderr, "setup_rootfs failed\n");
        return 1;
    }
    printf("setup_rootfs succeeded\n");

    if (enter_rootfs(rootfs_path) == -1) {
        fprintf(stderr, "enter_rootfs failed\n");
        return 1;
    }
    printf("enter_rootfs succeeded\n");

    if (getcwd(cwd, sizeof(cwd)) == NULL) {
        perror("getcwd");
        return 1;
    }

    printf("cwd after enter_rootfs: %s\n", cwd);

    return 0;
}
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <errno.h>
#include <string.h>

#include "rootfs.h"

int validate_rootfs(const char *rootfs_path) {
    struct stat st;

    /* Check for NULL pointer */
    if (rootfs_path == NULL) {
        fprintf(stderr, "validate_rootfs: rootfs path is NULL\n");
        return -1;
    }

    /* Check for empty string */
    if (rootfs_path[0] == '\0') {
        fprintf(stderr, "validate_rootfs: rootfs path is empty\n");
        return -1;
    }

    /* Check if path exists */
    if (stat(rootfs_path, &st) == -1) {
        fprintf(stderr, "validate_rootfs: cannot access '%s': %s\n", rootfs_path, strerror(errno));
        return -1;
    }

    /* Check if it is a directory */
    if (!S_ISDIR(st.st_mode)) {
        fprintf(stderr, "validate_rootfs: '%s' is not a directory\n", rootfs_path);
        return -1;
    }

    return 0;
}

int setup_rootfs(const char *rootfs_path) {
    if (validate_rootfs(rootfs_path) == -1) {
        fprintf(stderr, "setup_rootfs: rootfs validation failed\n");
        return -1;
    }

    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == -1) {
        fprintf(stderr, "setup_rootfs: failed to make mounts private: %s\n",
                strerror(errno));
        return -1;
    }

    return 0;
}

int enter_rootfs(const char *rootfs_path)
{
    if (validate_rootfs(rootfs_path) == -1) {
        fprintf(stderr, "enter_rootfs: rootfs validation failed\n");
        return -1;
    }

    if (chroot(rootfs_path) == -1) {
        fprintf(stderr, "enter_rootfs: chroot failed for '%s': %s\n",
                rootfs_path, strerror(errno));
        return -1;
    }

    if (chdir("/") == -1) {
        fprintf(stderr, "enter_rootfs: chdir to new root failed: %s\n",
                strerror(errno));
        return -1;
    }

    return 0;
}


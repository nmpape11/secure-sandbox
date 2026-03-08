#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <errno.h>
#include <string.h>
#include <limits.h>

#include "rootfs.h"

static int ensure_dir(const char *path, mode_t mode);
static int ensure_file_with_contents(const char *path, const char *contents);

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
    char path[PATH_MAX];

    if (validate_rootfs(rootfs_path) == -1) {
        fprintf(stderr, "setup_rootfs: rootfs validation failed\n");
        return -1;
    }

    /* Required directory structure */
    snprintf(path, sizeof(path), "%s/bin", rootfs_path);
    if (ensure_dir(path, 0755) == -1) return -1;

    snprintf(path, sizeof(path), "%s/dev", rootfs_path);
    if (ensure_dir(path, 0755) == -1) return -1;

    snprintf(path, sizeof(path), "%s/etc", rootfs_path);
    if (ensure_dir(path, 0755) == -1) return -1;

    snprintf(path, sizeof(path), "%s/proc", rootfs_path);
    if (ensure_dir(path, 0755) == -1) return -1;

    snprintf(path, sizeof(path), "%s/tmp", rootfs_path);
    if (ensure_dir(path, 01777) == -1) return -1;

    snprintf(path, sizeof(path), "%s/var", rootfs_path);
    if (ensure_dir(path, 0755) == -1) return -1;

    snprintf(path, sizeof(path), "%s/var/tmp", rootfs_path);
    if (ensure_dir(path, 01777) == -1) return -1;

    snprintf(path, sizeof(path), "%s/var/log", rootfs_path);
    if (ensure_dir(path, 0755) == -1) return -1;

    /* Minimal sandbox-owned /etc */
    snprintf(path, sizeof(path), "%s/etc/os-release", rootfs_path);
    if (ensure_file_with_contents(
            path,
            "NAME=\"Secure Sandbox\"\n"
            "ID=secure-sandbox\n"
            "PRETTY_NAME=\"Secure Sandbox Rootfs\"\n") == -1) {
        return -1;
    }

    snprintf(path, sizeof(path), "%s/etc/hostname", rootfs_path);
    if (ensure_file_with_contents(path, "sandbox\n") == -1) {
        return -1;
    }

    snprintf(path, sizeof(path), "%s/etc/hosts", rootfs_path);
    if (ensure_file_with_contents(
            path,
            "127.0.0.1 localhost\n"
            "127.0.1.1 sandbox\n") == -1) {
        return -1;
    }

    snprintf(path, sizeof(path), "%s/etc/resolv.conf", rootfs_path);
    if (ensure_file_with_contents(
            path,
            "nameserver 8.8.8.8\n"
            "nameserver 1.1.1.1\n") == -1) {
        return -1;
    }

    /*
     * Make mounts private so later mount changes do not propagate
     * in unexpected ways. Requires sudo / appropriate privileges.
     */
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == -1) {
        fprintf(stderr, "setup_rootfs: failed to make mounts private: %s\n",
                strerror(errno));
        return -1;
    }

    return 0;
}

static int ensure_dir(const char *path, mode_t mode) {
    struct stat st;

    if (stat(path, &st) == 0) {
        if (!S_ISDIR(st.st_mode)) {
            fprintf(stderr, "setup_rootfs: '%s' exists but is not a directory\n", path);
            return -1;
        }
        return 0;
    }

    if (mkdir(path, mode) == -1) {
        fprintf(stderr, "setup_rootfs: failed to create directory '%s': %s\n",
                path, strerror(errno));
        return -1;
    }

    return 0;
}

static int ensure_file_with_contents(const char *path, const char *contents) {
    FILE *fp;

    if (access(path, F_OK) == 0) {
        return 0;
    }

    fp = fopen(path, "w");
    if (fp == NULL) {
        fprintf(stderr, "setup_rootfs: failed to create file '%s': %s\n",
                path, strerror(errno));
        return -1;
    }

    if (fputs(contents, fp) == EOF) {
        fprintf(stderr, "setup_rootfs: failed to write file '%s'\n", path);
        fclose(fp);
        return -1;
    }

    if (fclose(fp) == EOF) {
        fprintf(stderr, "setup_rootfs: failed to close file '%s'\n", path);
        return -1;
    }

    return 0;
}

int enter_rootfs(const char *rootfs_path) {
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

int mount_special_filesystems(void) {
    if (mount("proc", "/proc", "proc", 0, NULL) == -1) {
        fprintf(stderr, "mount_special_filesystems: failed to mount /proc: %s\n",
                strerror(errno));
        return -1;
    }

    return 0;
}

int cleanup_rootfs(void) {
    if (umount2("/proc", MNT_DETACH) == -1) {
        fprintf(stderr, "cleanup_rootfs: failed to unmount /proc: %s\n",
                strerror(errno));
        return -1;
    }

    return 0;
}
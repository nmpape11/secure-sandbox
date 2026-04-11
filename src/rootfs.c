#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <errno.h>
#include <string.h>
#include <limits.h>
#include <fcntl.h>

#include "rootfs.h"

static int ensure_dir(const char *path, mode_t mode);
static int ensure_file_with_contents(const char *path, const char *contents);

int validate_rootfs(const char *rootfs_path) {
    struct stat st;
    char resolved[PATH_MAX];

    if (rootfs_path == NULL) {
        fprintf(stderr, "validate_rootfs: rootfs path is NULL\n");
        return -1;
    }

    if (rootfs_path[0] == '\0') {
        fprintf(stderr, "validate_rootfs: rootfs path is empty\n");
        return -1;
    }

    /* Canonicalize path — prevents symlink and ../ traversal tricks */
    if (realpath(rootfs_path, resolved) == NULL) {
        fprintf(stderr, "validate_rootfs: realpath failed for '%s': %s\n",
                rootfs_path, strerror(errno));
        return -1;
    }

    if (stat(resolved, &st) == -1) {
        fprintf(stderr, "validate_rootfs: cannot access '%s': %s\n",
                resolved, strerror(errno));
        return -1;
    }

    if (!S_ISDIR(st.st_mode)) {
        fprintf(stderr, "validate_rootfs: '%s' is not a directory\n", resolved);
        return -1;
    }

    return 0;
}

int setup_rootfs(const char *rootfs_path) {
    char path[PATH_MAX];
    char resolved[PATH_MAX];

    if (rootfs_path == NULL || rootfs_path[0] == '\0') {
        fprintf(stderr, "setup_rootfs: rootfs path is NULL or empty\n");
        return -1;
    }

    /*
     * Bootstrap the top-level rootfs directory if it does not exist yet.
     * This allows `create` to initialize a fresh rootfs at an arbitrary
     * path rather than requiring the user to mkdir it first.
     */
    if (mkdir(rootfs_path, 0755) == -1 && errno != EEXIST) {
        fprintf(stderr, "setup_rootfs: mkdir '%s' failed: %s\n",
                rootfs_path, strerror(errno));
        return -1;
    }

    if (validate_rootfs(rootfs_path) == -1) {
        fprintf(stderr, "setup_rootfs: rootfs validation failed\n");
        return -1;
    }

    if (realpath(rootfs_path, resolved) == NULL) {
        fprintf(stderr, "setup_rootfs: realpath failed: %s\n", strerror(errno));
        return -1;
    }

    snprintf(path, sizeof(path), "%s/bin", resolved);
    if (ensure_dir(path, 0755) == -1) return -1;

    snprintf(path, sizeof(path), "%s/dev", resolved);
    if (ensure_dir(path, 0755) == -1) return -1;

    snprintf(path, sizeof(path), "%s/etc", resolved);
    if (ensure_dir(path, 0755) == -1) return -1;

    snprintf(path, sizeof(path), "%s/proc", resolved);
    if (ensure_dir(path, 0755) == -1) return -1;

    snprintf(path, sizeof(path), "%s/tmp", resolved);
    if (ensure_dir(path, 01777) == -1) return -1;

    snprintf(path, sizeof(path), "%s/var", resolved);
    if (ensure_dir(path, 0755) == -1) return -1;

    snprintf(path, sizeof(path), "%s/var/tmp", resolved);
    if (ensure_dir(path, 01777) == -1) return -1;

    snprintf(path, sizeof(path), "%s/var/log", resolved);
    if (ensure_dir(path, 0755) == -1) return -1;

    /* .old_root needed for pivot_root — created here so it exists on disk */
    snprintf(path, sizeof(path), "%s/.old_root", resolved);
    if (ensure_dir(path, 0700) == -1) return -1;

    snprintf(path, sizeof(path), "%s/etc/os-release", resolved);
    if (ensure_file_with_contents(
            path,
            "NAME=\"Secure Sandbox\"\n"
            "ID=secure-sandbox\n"
            "PRETTY_NAME=\"Secure Sandbox Rootfs\"\n") == -1) {
        return -1;
    }

    snprintf(path, sizeof(path), "%s/etc/hostname", resolved);
    if (ensure_file_with_contents(path, "sandbox\n") == -1) return -1;

    snprintf(path, sizeof(path), "%s/etc/hosts", resolved);
    if (ensure_file_with_contents(
            path,
            "127.0.0.1 localhost\n"
            "127.0.1.1 sandbox\n") == -1) {
        return -1;
    }

    snprintf(path, sizeof(path), "%s/etc/resolv.conf", resolved);
    if (ensure_file_with_contents(
            path,
            "nameserver 8.8.8.8\n"
            "nameserver 1.1.1.1\n") == -1) {
        return -1;
    }

    return 0;
}

static int ensure_dir(const char *path, mode_t mode) {
    struct stat st;

    if (stat(path, &st) == 0) {
        if (!S_ISDIR(st.st_mode)) {
            fprintf(stderr, "ensure_dir: '%s' exists but is not a directory\n", path);
            return -1;
        }
        return 0;
    }

    if (mkdir(path, mode) == -1) {
        fprintf(stderr, "ensure_dir: failed to create directory '%s': %s\n",
                path, strerror(errno));
        return -1;
    }

    return 0;
}

static int ensure_file_with_contents(const char *path, const char *contents) {
    FILE *fp = fopen(path, "w");
    if (fp == NULL) {
        fprintf(stderr, "ensure_file: failed to open '%s': %s\n",
                path, strerror(errno));
        return -1;
    }

    if (fputs(contents, fp) == EOF) {
        fprintf(stderr, "ensure_file: failed to write '%s'\n", path);
        fclose(fp);
        return -1;
    }

    if (fclose(fp) == EOF) {
        fprintf(stderr, "ensure_file: failed to close '%s'\n", path);
        return -1;
    }

    return 0;
}

int enter_rootfs(const char *rootfs_path) {
    char resolved[PATH_MAX];
    char old_root[PATH_MAX];

    if (validate_rootfs(rootfs_path) == -1) {
        fprintf(stderr, "enter_rootfs: rootfs validation failed\n");
        return -1;
    }

    if (realpath(rootfs_path, resolved) == NULL) {
        fprintf(stderr, "enter_rootfs: realpath failed: %s\n", strerror(errno));
        return -1;
    }

    /*
     * pivot_root requires the new root to be a mount point.
     * Bind mount it onto itself to satisfy this requirement.
     */
    if (mount(resolved, resolved, NULL, MS_BIND | MS_REC, NULL) == -1) {
        fprintf(stderr, "enter_rootfs: bind mount failed for '%s': %s\n",
                resolved, strerror(errno));
        return -1;
    }

    snprintf(old_root, sizeof(old_root), "%s/.old_root", resolved);
    if (ensure_dir(old_root, 0700) == -1) {
        fprintf(stderr, "enter_rootfs: failed to create .old_root\n");
        return -1;
    }

    /*
     * pivot_root — atomically makes resolved the new root and
     * places the old root at .old_root. Unlike chroot, this
     * prevents .. climbing escapes entirely.
     */
    if (syscall(SYS_pivot_root, resolved, old_root) == -1) {
        fprintf(stderr, "enter_rootfs: pivot_root failed: %s\n", strerror(errno));
        return -1;
    }

    if (chdir("/") == -1) {
        fprintf(stderr, "enter_rootfs: chdir to new root failed: %s\n",
                strerror(errno));
        return -1;
    }

    /*
     * Detach and remove the old root — after this point the host
     * filesystem is completely unreachable from inside the sandbox.
     */
    if (umount2("/.old_root", MNT_DETACH) == -1) {
        fprintf(stderr, "enter_rootfs: failed to unmount old root: %s\n",
                strerror(errno));
        return -1;
    }

    if (rmdir("/.old_root") == -1) {
        fprintf(stderr, "enter_rootfs: failed to remove .old_root: %s\n",
                strerror(errno));
        /* non-fatal — directory is already detached and unreachable */
    }

    return 0;
}

int mount_special_filesystems(void) {
    if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) == -1) {
        fprintf(stderr, "mount_special_filesystems: failed to mount /proc: %s\n",
                strerror(errno));
        return -1;
    }

    if (mount("tmpfs", "/dev", "tmpfs", MS_NOSUID | MS_STRICTATIME, "mode=755") == -1) {
        fprintf(stderr, "mount_special_filesystems: failed to mount /dev: %s\n",
                strerror(errno));
        return -1;
    }

    if (mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777") == -1) {
        fprintf(stderr, "mount_special_filesystems: failed to mount /tmp: %s\n",
                strerror(errno));
        return -1;
    }

    if (mount("tmpfs", "/var/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777") == -1) {
        fprintf(stderr, "mount_special_filesystems: failed to mount /var/tmp: %s\n",
                strerror(errno));
        return -1;
    }

    /* Minimal safe device nodes only — no host devices reachable */
    if (mknod("/dev/null",    S_IFCHR | 0666, makedev(1, 3)) == -1 && errno != EEXIST)
        fprintf(stderr, "mount_special_filesystems: mknod /dev/null failed: %s\n", strerror(errno));
    if (mknod("/dev/zero",    S_IFCHR | 0666, makedev(1, 5)) == -1 && errno != EEXIST)
        fprintf(stderr, "mount_special_filesystems: mknod /dev/zero failed: %s\n", strerror(errno));
    if (mknod("/dev/random",  S_IFCHR | 0666, makedev(1, 8)) == -1 && errno != EEXIST)
        fprintf(stderr, "mount_special_filesystems: mknod /dev/random failed: %s\n", strerror(errno));
    if (mknod("/dev/urandom", S_IFCHR | 0666, makedev(1, 9)) == -1 && errno != EEXIST)
        fprintf(stderr, "mount_special_filesystems: mknod /dev/urandom failed: %s\n", strerror(errno));

    return 0;
}

int cleanup_rootfs(void) {
    const char *mounts[] = {
        "/proc",
        "/dev",
        "/tmp",
        "/var/tmp",
        NULL
    };

    for (int i = 0; mounts[i] != NULL; i++) {
        if (umount2(mounts[i], MNT_DETACH) == -1) {
            if (errno != EINVAL) {
                fprintf(stderr, "cleanup_rootfs: failed to unmount '%s': %s\n",
                        mounts[i], strerror(errno));
            }
        }
    }

    return 0;
}
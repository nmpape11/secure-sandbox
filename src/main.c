#include <stdio.h>
#include <unistd.h>
#include <limits.h>
#include <sys/stat.h>

#include "rootfs.h"
#include "sandbox.h"

int main(void)
{
    const char *rootfs_path = "/home/pentdr/NJIT/SPRING26/CS485/secure-sandbox/rootfs";
    char cwd[PATH_MAX];

    if (sandbox_create(rootfs_path) == -1) {
        fprintf(stderr, "sandbox_create failed\n");
        return 1;
    }
    printf("sandbox_create succeeded\n");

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

    if (mount_special_filesystems() == -1) {
        fprintf(stderr, "mount_special_filesystems failed\n");
        return 1;
    }
    printf("mount_special_filesystems succeeded\n");

    printf("Sleep to verify proc mount is successful\n");
    sleep(30);

    if (cleanup_rootfs() == -1) {
        fprintf(stderr, "cleanup_rootfs failed\n");
        return 1;
    }
    printf("cleanup_rootfs succeeded\n");    
    
    return 0;
}
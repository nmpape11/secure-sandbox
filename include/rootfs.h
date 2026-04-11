#ifndef ROOTFS_H
#define ROOTFS_H

/*
 * Validates that the provided root filesystem path exists
 * and appears usable for entering a sandbox environment.
 *
 * Returns:
 *   0 on success
 *  -1 on failure
 */
int validate_rootfs(const char *rootfs_path);


/*
 * Prepares the root filesystem environment before entering it.
 * This may include mount namespace preparation or other setup work.
 *
 * Returns:
 *   0 on success
 *  -1 on failure
 */
int setup_rootfs(const char *rootfs_path);


/*
 * Switches the current process into the provided root filesystem.
 * Typically performs chroot() followed by chdir("/").
 *
 * Returns:
 *   0 on success
 *  -1 on failure
 */
int enter_rootfs(const char *rootfs_path);


/*
 * Mounts special filesystems needed inside the sandbox
 * (for example /proc).
 *
 * Returns:
 *   0 on success
 *  -1 on failure
 */
int mount_special_filesystems(void);


/*
 * Cleans up mounted filesystems when the sandbox exits.
 *
 * Returns:
 *   0 on success
 *  -1 on failure
 */
int cleanup_rootfs(void);

#endif
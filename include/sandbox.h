#ifndef SANDBOX_H
#define SANDBOX_H

#include <sys/types.h>

/*
 * Validates and prepares a sandbox using the provided root filesystem.
 * This function ensures the rootfs exists and is ready for launching
 * programs inside an isolated environment.
 *
 * Returns:
 *   0 on success
 *  -1 on failure
 */
int sandbox_create(const char *rootfs_path);


/*
 * Launches a program inside the sandbox.
 * This typically involves creating a child process, entering the
 * sandbox root filesystem, mounting required special filesystems,
 * and executing the requested program.
 *
 * Returns:
 *   0 on success
 *  -1 on failure
 */
int sandbox_run(const char *rootfs_path, char *const argv[]);


/*
 * Terminates a running sandbox process.
 * This function sends a termination signal to the sandboxed process
 * identified by the provided PID.
 *
 * Returns:
 *   0 on success
 *  -1 on failure
 */
int sandbox_terminate(pid_t pid);

#endif
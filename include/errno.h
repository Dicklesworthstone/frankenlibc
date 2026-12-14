#ifndef _FRANKENLIBC_ERRNO_H
#define _FRANKENLIBC_ERRNO_H

#ifdef __cplusplus
extern "C" {
#endif

extern int *__errno_location(void);
#define errno (*__errno_location())

#define EPERM   1
#define ENOENT  2
#define ESRCH   3
#define EINTR   4
#define EIO     5
#define ENXIO   6
#define E2BIG   7
#define ENOEXEC 8
#define EBADF   9
#define ECHILD  10
#define EAGAIN  11
#define EWOULDBLOCK EAGAIN
#define ENOMEM  12
#define EACCES  13
#define EFAULT  14
#define EBUSY   16
#define EEXIST  17
#define ENOTDIR 20
#define EISDIR  21
#define EINVAL  22
#define EMFILE  24
#define ENOSPC  28
#define EPIPE   32
#define ERANGE  34
#define EDEADLK 35
#define ENOSYS  38
#define ENOTEMPTY 39
#define ELOOP   40
#define ETIMEDOUT 110

#ifdef __cplusplus
}
#endif

#endif /* _FRANKENLIBC_ERRNO_H */

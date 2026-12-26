#ifndef FRANKENLIBC_FIXTURE_TEMP_H
#define FRANKENLIBC_FIXTURE_TEMP_H

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* Honor the runner's scratch directory for named fixtures. Keep printf
 * out of path construction since the fixtures also exercise its ABI. */
static int fixture_mkstemp(char path[static PATH_MAX], const char *pattern) {
    const char *dir = getenv("TMPDIR");
    if (!dir || !*dir) dir = "/tmp";
    size_t n = strlen(dir);
    size_t len = strlen(pattern);
    size_t slash = dir[n - 1] != '/';
    if (n >= PATH_MAX - slash || len >= PATH_MAX - n - slash) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(path, dir, n);
    if (slash) path[n++] = '/';
    memcpy(path + n, pattern, len + 1);
    return mkstemp(path);
}

#endif

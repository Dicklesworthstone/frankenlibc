/* Include before system headers for Dl_info. A standalone host run has no pin. */
#ifndef FIXTURE_PROVIDER_H
#define FIXTURE_PROVIDER_H
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>

/* Check the address used by the executable, not a lookup on a separate
 * dlopen handle. A dropped preload can otherwise run every test on glibc. */
static int fixture_provider(const char *symbol, const void *address) {
    const char *path = getenv("FRANKENLIBC_TEST_LIBRARY");
    if (!path)
        return 1;
    Dl_info info = {0};
    struct stat expected, actual;
    if (!dladdr(address, &info) || !info.dli_fname ||
        stat(path, &expected) || stat(info.dli_fname, &actual) ||
        expected.st_dev != actual.st_dev || expected.st_ino != actual.st_ino) {
        fprintf(stderr, "FAIL: %s resolved to %s, expected %s\n",
                symbol, info.dli_fname ? info.dli_fname : "(unknown)", path);
        return 0;
    }
    return 1;
}

#define REQUIRE_PROVIDER(symbol) \
    do { if (!fixture_provider(#symbol, (const void *)(symbol))) return 2; } while (0)
#endif

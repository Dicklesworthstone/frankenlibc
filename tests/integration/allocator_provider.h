/* Check the bindings in the fixture process, including under qemu-user.
 * A loader can ignore a bad LD_PRELOAD and still run the entire workload. */
#ifndef FRANKENLIBC_ALLOCATOR_PROVIDER_H
#define FRANKENLIBC_ALLOCATOR_PROVIDER_H

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int allocator_provider_ok(void) {
    const char *expected = getenv("FRANKENLIBC_ALLOCATOR_PROVIDER");
    if (!expected) return 1; /* Uninstrumented standalone fixture. */

    const char *mode = getenv("FRANKENLIBC_MODE");
    const int host = strcmp(expected, "host") == 0;
    void *marker = dlsym(RTLD_DEFAULT, "__frankenlibc_is_runtime_ready");
    if (host ? (mode || marker)
             : (!mode || (strcmp(mode, "strict") && strcmp(mode, "hardened")) || !marker)) {
        fprintf(stderr, "allocator: provider or mode mismatch for %s\n", expected);
        return 0;
    }

    const char *names[] = {"malloc", "calloc", "realloc", "free", "__frankenlibc_is_runtime_ready"};
    void *bindings[] = {(void *)malloc, (void *)calloc, (void *)realloc, (void *)free, marker};
    Dl_info first = {0};
    for (size_t i = 0; i < (host ? 4u : 5u); i++) {
        Dl_info info;
        if (dlsym(RTLD_DEFAULT, names[i]) != bindings[i] ||
            !dladdr(bindings[i], &info) || !info.dli_fname ||
            (i && info.dli_fbase != first.dli_fbase)) {
            fprintf(stderr, "allocator: unexpected binding for %s\n", names[i]);
            return 0;
        }
        if (!i) first = info;
    }
    const char *path = first.dli_fname;
    const char *slash = strrchr(path, '/');
    struct stat wanted, actual;
    if (stat(path, &actual) ||
        (host ? strcmp(slash ? slash + 1 : path, "libc.so.6")
              : (stat(expected, &wanted) || actual.st_dev != wanted.st_dev ||
                 actual.st_ino != wanted.st_ino))) {
        fprintf(stderr, "allocator: got %s, expected %s\n", path, expected);
        return 0;
    }
    const char *record = getenv("FRANKENLIBC_ALLOCATOR_RECORD");
    if (record) {
        FILE *out = fopen(record, "wx");
        if (!out) return 0;
        int written = fprintf(out, "%s\t%s\n", host ? "host" : mode, path);
        if (fclose(out) || written < 0) return 0;
    }
    return 1;
}

#endif

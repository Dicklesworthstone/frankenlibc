#ifndef _FRANKENLIBC_STANDALONE_H
#define _FRANKENLIBC_STANDALONE_H

/*
 * FrankenLibC standalone consumer ABI umbrella header (bd-fos-ucr-10-ib7).
 *
 * Allows standalone C programs to compile cleanly with:
 *   cc -nostdinc -isystem "$(cc -print-file-name=include)" -I include ...
 * and link against ld-frankenlibc.so + libfrankenlibc_replace.so via
 * scripts/link_standalone.py without host glibc headers or runtime libraries.
 */

#define FRANKENLIBC_STANDALONE_ABI_VERSION 1

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Optional FrankenLibC standalone runtime readiness and healing introspection. */
int __frankenlibc_is_runtime_ready(void) __attribute__((__weak__));
unsigned long long __frankenlibc_healing_action_count(void) __attribute__((__weak__));

#ifdef __cplusplus
}
#endif

#endif /* _FRANKENLIBC_STANDALONE_H */

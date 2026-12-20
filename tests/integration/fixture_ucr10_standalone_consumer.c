/*
 * FrankenOS UCR-10 standalone consumer fixture (bd-fos-ucr-10-ib7).
 *
 * Compiled strictly with FrankenLibC's own standalone headers:
 *   cc -nostdinc -isystem "$(cc -print-file-name=include)" -I include ...
 * and linked via scripts/link_standalone.py against ld-frankenlibc.so and
 * libfrankenlibc_replace.so with zero host glibc or host loader dependencies.
 *
 * Exercises:
 *   1. Native _start / CRT / __libc_start_main startup
 *   2. /proc/self/maps verification (zero host libc.so.6 / ld-linux)
 *   3. Allocator (malloc / calloc / realloc / free)
 *   4. Native threads + mutex (pthread_create / pthread_join / pthread_mutex_*)
 *   5. Native stdio (fopen / fprintf / fflush / fclose / fgets / snprintf)
 *   6. Versioned dlopen + dlvsym (UCR10_V1, UCR10_V2, default dlsym)
 *   7. Negative control: dlvsym with wrong version fails before invocation
 *   8. Companion library handles share versioned addresses with the runtime
 */

#include <frankenlibc/standalone.h>

typedef int (*ucr10_op_fn)(int);
typedef int (*ucr10_calls_fn)(void);

struct worker_arg {
    pthread_mutex_t *mu;
    int *sum;
    int worker_id;
};

static void *worker_entry(void *raw) {
    struct worker_arg *arg = (struct worker_arg *)raw;
    int *scratch = (int *)calloc(8, sizeof(int));
    if (!scratch) {
        return (void *)1L;
    }
    for (int i = 0; i < 8; i++) {
        scratch[i] = arg->worker_id + i;
    }
    int *grown = (int *)realloc(scratch, 16 * sizeof(int));
    if (!grown) {
        free(scratch);
        return (void *)2L;
    }
    int local = 0;
    for (int i = 0; i < 8; i++) {
        local += grown[i];
    }
    free(grown);

    if (pthread_mutex_lock(arg->mu) != 0) {
        return (void *)3L;
    }
    *(arg->sum) += local;
    if (pthread_mutex_unlock(arg->mu) != 0) {
        return (void *)4L;
    }
    return (void *)0L;
}

static int verify_no_host_glibc_in_maps(void) {
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) {
        fprintf(stderr, "FAIL: cannot open /proc/self/maps errno=%d\n", errno);
        return 1;
    }
    char line[512];
    int saw_replace = 0;
    int saw_loader = 0;
    int saw_host_libc = 0;
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        if (strstr(line, "libfrankenlibc_replace.so") != NULL) {
            saw_replace = 1;
        }
        if (strstr(line, "ld-frankenlibc") != NULL) {
            saw_loader = 1;
        }
        if (strstr(line, "/libc.so.6") != NULL || strstr(line, "ld-linux-") != NULL ||
            strstr(line, "libpthread.so.0") != NULL || strstr(line, "/libm.so.6") != NULL ||
            strstr(line, "/librt.so.1") != NULL || strstr(line, "/libdl.so.2") != NULL ||
            strstr(line, "/libutil.so.1") != NULL || strstr(line, "/libanl.so.1") != NULL ||
            strstr(line, "/libresolv.so.2") != NULL) {
            fprintf(stderr, "FAIL: host glibc mapping detected: %s", line);
            saw_host_libc = 1;
        }
    }
    fclose(fp);
    if (saw_host_libc) {
        return 2;
    }
    if (!saw_replace || !saw_loader) {
        fprintf(stderr, "FAIL: missing standalone mappings (replace=%d loader=%d)\n",
                saw_replace, saw_loader);
        return 3;
    }
    return 0;
}

static int verify_companion_handles(void) {
#if defined(__aarch64__)
    const char *baseline = "GLIBC_2.17";
    const char *parser = "GLIBC_2.17";
    const char *foreign = "ld-linux-x86-64.so.2";
#elif defined(__x86_64__)
    const char *baseline = "GLIBC_2.2.5";
    const char *parser = "GLIBC_2.9";
    const char *foreign = "ld-linux-aarch64.so.1";
#else
#error Unsupported standalone interpreter architecture
#endif
    const struct {
        const char *name, *symbol, *version;
    } cases[] = {
        {"libm.so.6", "cos", baseline},
        {"libpthread.so.0", "pthread_create", "GLIBC_2.34"},
        {"libdl.so.2", "dlopen", "GLIBC_2.34"},
        {"librt.so.1", "clock_gettime", "GLIBC_2.17"},
        {"libutil.so.1", "logwtmp", baseline},
        {"libanl.so.1", "getaddrinfo_a", baseline},
        {"libresolv.so.2", "ns_initparse", parser},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        void *handle = dlopen(cases[i].name, RTLD_NOW | RTLD_NOLOAD);
        if (!handle) {
            fprintf(stderr, "FAIL: missing companion %s\n", cases[i].name);
            return 1;
        }
        void *expected = dlsym(RTLD_DEFAULT, cases[i].symbol);
        void *plain = dlsym(handle, cases[i].symbol);
        void *versioned = dlvsym(handle, cases[i].symbol, cases[i].version);
        (void)dlerror();
        void *wrong = dlvsym(handle, cases[i].symbol, "GLIBC_99.0");
        int refused = !wrong && dlerror() != NULL;
        if (!expected || plain != expected || versioned != expected || !refused) {
            fprintf(stderr, "FAIL: %s %s@%s default=%p plain=%p versioned=%p refused=%d\n",
                    cases[i].name, cases[i].symbol, cases[i].version, expected, plain, versioned, refused);
            dlclose(handle);
            return 2;
        }
        if (dlclose(handle) != 0) return 3;
    }
    if (dlopen(foreign, RTLD_NOW | RTLD_NOLOAD) != NULL) {
        fprintf(stderr, "FAIL: accepted foreign interpreter alias %s\n", foreign);
        return 4;
    }
    (void)dlerror();
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <plugin.so> <stdio-tmp-file>\n",
                argc > 0 ? argv[0] : "ucr10_consumer");
        return 2;
    }
    const char *plugin_path = argv[1];
    const char *tmp_file = argv[2];

    /* 1. Verify runtime maps contain zero host glibc / ld-linux. */
    int map_rc = verify_no_host_glibc_in_maps();
    if (map_rc != 0) {
        return 10 + map_rc;
    }
    int companion_rc = verify_companion_handles();
    if (companion_rc != 0) {
        return 60 + companion_rc;
    }

    /* 2. Allocator lifecycle check. */
    char *buf = (char *)malloc(64);
    if (!buf) {
        fprintf(stderr, "FAIL: malloc returned NULL\n");
        return 20;
    }
    int formatted = snprintf(buf, 64, "ucr10:abi=%d:pid=%d",
                             FRANKENLIBC_STANDALONE_ABI_VERSION, (int)getpid());
    if (formatted <= 0 || strncmp(buf, "ucr10:abi=1:pid=", 16) != 0) {
        fprintf(stderr, "FAIL: snprintf mismatch: %s\n", buf);
        free(buf);
        return 21;
    }

    /* 3. Native threads + mutex check. */
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int shared_sum = 0;
    pthread_t tids[4];
    struct worker_arg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].mu = &mu;
        args[i].sum = &shared_sum;
        args[i].worker_id = (i + 1) * 10;
        if (pthread_create(&tids[i], NULL, worker_entry, &args[i]) != 0) {
            fprintf(stderr, "FAIL: pthread_create failed for worker %d\n", i);
            free(buf);
            return 30;
        }
    }
    for (int i = 0; i < 4; i++) {
        void *ret = NULL;
        if (pthread_join(tids[i], &ret) != 0 || ret != NULL) {
            fprintf(stderr, "FAIL: pthread_join failed for worker %d ret=%p\n", i, ret);
            free(buf);
            return 31;
        }
    }
    /* Expected: sum_{i=1..4} sum_{k=0..7} (10*i + k) = 8*(10+20+30+40) + 4*28 = 800 + 112 = 912 */
    if (shared_sum != 912) {
        fprintf(stderr, "FAIL: thread sum=%d expected=912\n", shared_sum);
        free(buf);
        return 32;
    }

    /* 4. Native stdio file round-trip check. */
    FILE *out = fopen(tmp_file, "w");
    if (!out) {
        fprintf(stderr, "FAIL: fopen write failed errno=%d\n", errno);
        free(buf);
        return 40;
    }
    fprintf(out, "%s:threads=%d\n", buf, shared_sum);
    if (fflush(out) != 0 || fclose(out) != 0) {
        fprintf(stderr, "FAIL: fflush/fclose failed\n");
        free(buf);
        return 41;
    }
    free(buf);

    FILE *in = fopen(tmp_file, "r");
    if (!in) {
        fprintf(stderr, "FAIL: fopen read failed errno=%d\n", errno);
        return 42;
    }
    char readback[128] = {0};
    if (!fgets(readback, (int)sizeof(readback), in) ||
        strstr(readback, "ucr10:abi=1:") == NULL ||
        strstr(readback, ":threads=912") == NULL) {
        fprintf(stderr, "FAIL: stdio readback mismatch: %s\n", readback);
        fclose(in);
        return 43;
    }
    fclose(in);

    /* 5. Versioned dlopen + dlvsym + failing wrong-version control. */
    void *handle = dlopen(plugin_path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        const char *err = dlerror();
        fprintf(stderr, "FAIL: dlopen(%s) failed: %s\n", plugin_path, err ? err : "unknown");
        return 50;
    }

    ucr10_calls_fn get_calls = (ucr10_calls_fn)dlsym(handle, "ucr10_invocation_count");
    if (!get_calls) {
        fprintf(stderr, "FAIL: dlsym(ucr10_invocation_count) failed\n");
        dlclose(handle);
        return 51;
    }

    ucr10_op_fn fn_v1 = (ucr10_op_fn)dlvsym(handle, "ucr10_op", "UCR10_V1");
    ucr10_op_fn fn_v2 = (ucr10_op_fn)dlvsym(handle, "ucr10_op", "UCR10_V2");
    ucr10_op_fn fn_def = (ucr10_op_fn)dlsym(handle, "ucr10_op");
    if (!fn_v1 || !fn_v2 || fn_v1 == fn_v2 || fn_def != fn_v2) {
        fprintf(stderr, "FAIL: versioned symbol resolution failed (v1=%p v2=%p def=%p)\n",
                (void *)fn_v1, (void *)fn_v2, (void *)fn_def);
        dlclose(handle);
        return 52;
    }

    int r_v1 = fn_v1(5);   /* expected 105 */
    int r_v2 = fn_v2(5);   /* expected 205 */
    int r_def = fn_def(5); /* expected 205 (default @@UCR10_V2) */
    if (r_v1 != 105 || r_v2 != 205 || r_def != 205) {
        fprintf(stderr, "FAIL: versioned call results v1=%d v2=%d def=%d\n", r_v1, r_v2, r_def);
        dlclose(handle);
        return 53;
    }

    int calls_before_wrong = get_calls();
    (void)dlerror();
    void *fn_wrong = dlvsym(handle, "ucr10_op", "UCR10_WRONG");
    const char *wrong_err = dlerror();
    int reported_once = wrong_err && *wrong_err && dlerror() == NULL;
    int calls_after_wrong = get_calls();
    if (fn_wrong != NULL || !reported_once || calls_before_wrong != 3 ||
        calls_after_wrong != calls_before_wrong) {
        fprintf(stderr, "FAIL: wrong version (ptr=%p error_once=%d before=%d after=%d)\n",
                fn_wrong, reported_once, calls_before_wrong, calls_after_wrong);
        dlclose(handle);
        return 54;
    }

    if (dlclose(handle) != 0) {
        fprintf(stderr, "FAIL: dlclose failed\n");
        return 55;
    }

    printf("UCR10_STANDALONE_PASS maps=clean threads=%d v1=%d v2=%d def=%d wrong_err=present\n",
           shared_sum, r_v1, r_v2, r_def);
    fflush(stdout);
    return 0;
}

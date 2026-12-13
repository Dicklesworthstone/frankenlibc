#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

/* Threads hammer malloc/free while ITIMER_PROF signals land mid-allocation and
   the handler itself mallocs/frees (reentrant allocator entry on the same
   thread). Every block is filled and checked, so a slot shared between two
   live allocations shows up as corruption. fl hung forever when the handler
   waited on an allocator lock its own interrupted frame held (strict: the
   stats combiner lock; hardened: the membrane arena and page-oracle locks,
   then the native-fallback table lock -- bd-na6ede).

   malloc is not async-signal-safe, and glibc itself deadlocks here: its
   handler malloc can miss tcache and wait for the arena lock the interrupted
   _int_malloc holds (observed, ~1 run in 5). fl promises to survive it (a
   reentrant allocation takes its bootstrap path), so the handler allocates
   only under fl, detected by an fl-only export; under glibc -- the smoke
   battery's baseline -- it runs the same workload with a counting handler and
   prints the same line. */
#define HANDLER_SIZE 24
#define WORKER_MIN 100
#define WORKER_MAX 300
#define WORKERS 8
#define STEPS 250000

_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "signal accounting needs lock-free integers");
static _Thread_local atomic_uint worker_index;
static atomic_uint signals[WORKERS], allocations[WORKERS], handler_mallocs;
static struct {
    uint64_t digest;
    unsigned operations;
} work[WORKERS];
static pthread_barrier_t armed;
static sigset_t prof;

static void on_prof(int sig) {
    (void)sig;
    unsigned id = atomic_load_explicit(&worker_index, memory_order_relaxed);
    atomic_fetch_add_explicit(&signals[id], 1, memory_order_relaxed);
    if (!atomic_load_explicit(&handler_mallocs, memory_order_relaxed)) return;
    /* Volatile accesses keep the fill and integrity probe in optimized builds. */
    volatile unsigned char *p = malloc(HANDLER_SIZE);
    if (!p) _exit(70);
    for (int i = 0; i < HANDLER_SIZE; i++) p[i] = 0x5a;
    for (int i = 0; i < HANDLER_SIZE; i++)
        if (p[i] != 0x5a) _exit(71);
    free((void *)p);
    atomic_fetch_add_explicit(&allocations[id], 1, memory_order_relaxed);
}

static void warm_handler_bin(void) {
    free(malloc(HANDLER_SIZE));
}

static void *worker(void *arg) {
    unsigned seed = (unsigned)(long)arg;
    const unsigned id = seed - 1;
    worker_index = id;
    uint64_t digest = UINT64_C(14695981039346656037) ^ seed;
    unsigned char *live[64] = {0};
    size_t len[64] = {0};
    warm_handler_bin();
    if (pthread_sigmask(SIG_UNBLOCK, &prof, NULL)) _exit(72);
    pthread_barrier_wait(&armed); /* timer starts once every thread is warm */
    pthread_barrier_wait(&armed);
    /* 250k per thread: the pre-fix library deadlocks in both modes; the fixed
       one finishes in ~0.1 s strict and ~3 s hardened (inside the 10 s smoke
       timeout -- hardened multi-threaded malloc is itself ~200x glibc). */
    for (long i = 0; i < STEPS; i++) {
        int k = rand_r(&seed) & 63;
        unsigned release = live[k] != NULL;
        if (live[k]) {
            for (size_t j = 0; j < len[k]; j++)
                if (live[k][j] != (unsigned char)k) {
                    fprintf(stderr, "corruption slot %d\n", k);
                    abort();
                }
            free(live[k]);
            live[k] = NULL;
        } else {
            len[k] = WORKER_MIN + (rand_r(&seed) % (WORKER_MAX - WORKER_MIN + 1));
            live[k] = malloc(len[k]);
            if (!live[k]) _exit(73);
            memset(live[k], k, len[k]);
        }
        /* Hash actual slot, action and size in order, independently of addresses. */
        digest ^= ((uint64_t)len[k] << 7) | (release << 6) | (unsigned)k;
        digest *= UINT64_C(1099511628211);
        work[id].operations++;
    }
    for (int k = 0; k < 64; k++) free(live[k]);
    if (pthread_sigmask(SIG_BLOCK, &prof, NULL)) _exit(74);
    work[id].digest = digest;
    return NULL;
}

static int provider_matches(const char *symbol, const char *path) {
    Dl_info info;
    struct stat expected, actual;
    void *p = dlsym(RTLD_DEFAULT, symbol);
    if (!p || !dladdr(p, &info) || !info.dli_fname) return 0;
    if (!strcmp(path, "host")) {
        const char *name = strrchr(info.dli_fname, '/');
        return !strcmp(name ? name + 1 : info.dli_fname, "libc.so.6");
    }
    return !stat(path, &expected) && !stat(info.dli_fname, &actual) &&
           expected.st_dev == actual.st_dev && expected.st_ino == actual.st_ino;
}

int main(int argc, char **argv) {
    const int candidate = dlsym(RTLD_DEFAULT, "__frankenlibc_is_runtime_ready") != NULL;
    const int explicit_run = argc == 3;
    if (!explicit_run && argc != 1) return 2;
    const char *arm = explicit_run ? argv[1] : (candidate ? "reentry" : "count");
    const int timer = strcmp(arm, "no-timer") != 0;
    if (timer && strcmp(arm, "count") && strcmp(arm, "reentry")) return 2;
    /* Never execute malloc in the host signal handler, even on a bad override. */
    handler_mallocs = !strcmp(arm, "reentry");
    const char *provider = explicit_run ? argv[2] : (candidate ? getenv("LD_PRELOAD") : "host");
    if (!provider || (!candidate && (handler_mallocs || strcmp(provider, "host"))) ||
        (candidate && !provider_matches("__frankenlibc_is_runtime_ready", provider)) ||
        !provider_matches("malloc", provider) || !provider_matches("free", provider)) {
        fprintf(stderr, "signal reentry: allocation provider or arm mismatch\n");
        return 2;
    }
    /* Deliver SIGPROF only to workers with initialized TLS. */
    sigemptyset(&prof);
    sigaddset(&prof, SIGPROF);
    if (pthread_sigmask(SIG_BLOCK, &prof, NULL)) return 3;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_prof;
    sa.sa_flags = SA_RESTART;
    if (sigaction(SIGPROF, &sa, NULL) || pthread_barrier_init(&armed, NULL, WORKERS + 1))
        return 3;
    pthread_t t[WORKERS];
    for (long i = 0; i < WORKERS; i++)
        if (pthread_create(&t[i], NULL, worker, (void *)(i + 1))) _exit(75);
    warm_handler_bin();
    pthread_barrier_wait(&armed);
    struct itimerval it = {{0, 200}, {0, 200}};
    if (timer && setitimer(ITIMER_PROF, &it, NULL)) _exit(76);
    pthread_barrier_wait(&armed);
    for (int i = 0; i < WORKERS; i++)
        if (pthread_join(t[i], NULL)) _exit(77);
    struct itimerval off = {{0, 0}, {0, 0}};
    if (timer && setitimer(ITIMER_PROF, &off, NULL)) return 4;
    unsigned delivered = 0, completed = 0;
    for (int i = 0; i < WORKERS; i++) {
        if (work[i].operations != STEPS) return 5;
        delivered += signals[i];
        completed += allocations[i];
        if (explicit_run)
            printf("%d %u %016llx %u %u\n", i + 1, work[i].operations,
                   (unsigned long long)work[i].digest, signals[i], allocations[i]);
    }
    if ((delivered > 0) != timer || completed != (handler_mallocs ? delivered : 0)) return 6;
    if (!explicit_run)
        printf("ok handler_allocs>0=%d\n", (handler_mallocs ? completed : delivered) > 0);
    return 0;
}

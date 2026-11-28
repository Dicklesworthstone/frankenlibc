/*
 * bd-reality-202609-lx578q.25 / .26: Live async-signal hardened bounds clamping E2E.
 *
 * Phase 1 (Quarantined UAF under signal storm): fires 200 live SIGUSR1 signals
 *   against a quarantined (freed) heap buffer, proving 200/200 UAF writes inside
 *   the signal handler are clamped to 0 bytes.
 * Phase 2 (1,200+ live SIGUSR1/SIGALRM interruptions during 3-thread malloc/free
 *   hammer): each of the 3 target threads owns a dedicated 64-byte hardened buffer
 *   (preventing cross-thread handler races on the same buffer) while all 3 threads
 *   hammer hardened malloc/free/memcpy/strlen nonstop across shared arena shards.
 *   Asserts 0 deadlocks, 0 crashes, 100% valid copies, 100% OOB memcpy/memset/
 *   strlen/strcpy clamping, 3/3 trailing canaries 100% intact, and nonzero
 *   __frankenlibc_healing_action_count(1) delta.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

#define BUF_LEN 64
#define OOB_LEN 96
#define CANARY_LEN 8
#define NUM_TARGET_THREADS 3
#define UAF_PHASE_SIGNALS 200
#define STORM_TARGET_SIGNALS 1200

static volatile unsigned char *g_live_bufs[NUM_TARGET_THREADS];
static unsigned char g_saved_canaries[NUM_TARGET_THREADS][CANARY_LEN];
static volatile unsigned char *g_uaf_buf = NULL;
static unsigned char g_saved_uaf_head[16];
static unsigned char g_valid_src[32];
static unsigned char g_oob_src[OOB_LEN];
static char g_long_str[128];

static _Thread_local int t_slot_id = -1;

static _Atomic int g_phase = 1; /* 1 = quarantined UAF phase, 2 = 3-thread alloc storm */
static _Atomic int g_stop = 0;
static _Atomic uint64_t g_uaf_signals = 0;
static _Atomic uint64_t g_uaf_clamped_ok = 0;
static _Atomic uint64_t g_signals_handled = 0;
static _Atomic uint64_t g_valid_ok = 0;
static _Atomic uint64_t g_oob_memcpy_ok = 0;
static _Atomic uint64_t g_oob_memset_ok = 0;
static _Atomic uint64_t g_oob_strlen_ok = 0;
static _Atomic uint64_t g_oob_strcpy_ok = 0;
static _Atomic uint64_t g_failures = 0;
static _Atomic uint64_t g_worker_ops = 0;

static int bytes_equal_volatile(const volatile unsigned char *a, const unsigned char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) {
            return 0;
        }
    }
    return 1;
}

typedef void *(*memcpy_fn_t)(void *, const void *, size_t);
typedef void *(*memset_fn_t)(void *, int, size_t);
typedef size_t (*strlen_fn_t)(const char *);
typedef char *(*strcpy_fn_t)(char *, const char *);

/* Volatile function pointers defeat -O2 constant-size builtin inlining so every
 * call inside the signal handler genuinely crosses the FrankenLibC ABI boundary. */
static memcpy_fn_t volatile g_memcpy_fn = memcpy;
static memset_fn_t volatile g_memset_fn = memset;
static strlen_fn_t volatile g_strlen_fn = strlen;
static strcpy_fn_t volatile g_strcpy_fn = strcpy;

static void hardened_signal_handler(int sig) {
    (void)sig;
    int saved_errno = errno;

    int phase = atomic_load_explicit(&g_phase, memory_order_acquire);
    if (phase == 1) {
        unsigned char *uaf = (unsigned char *)g_uaf_buf;
        if (uaf) {
            g_memcpy_fn(uaf, g_oob_src, 16);
            if (bytes_equal_volatile(g_uaf_buf, g_saved_uaf_head, sizeof(g_saved_uaf_head))) {
                atomic_fetch_add_explicit(&g_uaf_clamped_ok, 1, memory_order_relaxed);
            } else {
                atomic_fetch_add_explicit(&g_failures, 1, memory_order_relaxed);
            }
            atomic_fetch_add_explicit(&g_uaf_signals, 1, memory_order_relaxed);
        }
        errno = saved_errno;
        return;
    }
    if (phase != 2) {
        /* Guard shutdown phase (phase == 0) against late-arriving SIGALRM. */
        errno = saved_errno;
        return;
    }

    int slot = t_slot_id;
    if (slot < 0 || slot >= NUM_TARGET_THREADS) {
        errno = saved_errno;
        return;
    }
    volatile unsigned char *live_v = g_live_bufs[slot];
    unsigned char *live = (unsigned char *)live_v;
    const unsigned char *saved_canary = g_saved_canaries[slot];
    if (!live) {
        errno = saved_errno;
        return;
    }

    int local_ok = 1;

    /* 1. Valid bounded memcpy inside signal handler. */
    g_memcpy_fn(live, g_valid_src, sizeof(g_valid_src));
    if (bytes_equal_volatile(live_v, g_valid_src, sizeof(g_valid_src))) {
        atomic_fetch_add_explicit(&g_valid_ok, 1, memory_order_relaxed);
    } else {
        local_ok = 0;
    }

    /* 2. Intentional OOB memcpy (96 bytes into 64-byte allocation). */
    g_memcpy_fn(live, g_oob_src, OOB_LEN);
    if (bytes_equal_volatile(live_v, g_oob_src, BUF_LEN) &&
        bytes_equal_volatile(live_v + BUF_LEN, saved_canary, CANARY_LEN)) {
        atomic_fetch_add_explicit(&g_oob_memcpy_ok, 1, memory_order_relaxed);
    } else {
        local_ok = 0;
    }

    /* 3. Intentional OOB memset (96 bytes of 0x42 into 64-byte allocation). */
    g_memset_fn(live, 0x42, OOB_LEN);
    int fill_ok = 1;
    for (size_t i = 0; i < BUF_LEN; i++) {
        if (live_v[i] != 0x42) {
            fill_ok = 0;
            break;
        }
    }
    if (fill_ok && bytes_equal_volatile(live_v + BUF_LEN, saved_canary, CANARY_LEN)) {
        atomic_fetch_add_explicit(&g_oob_memset_ok, 1, memory_order_relaxed);
    } else {
        local_ok = 0;
    }

    /* 4. Unterminated strlen on 64-byte buffer filled with 0x42 (no NUL). */
    size_t slen = g_strlen_fn((const char *)live);
    if (slen == BUF_LEN) {
        atomic_fetch_add_explicit(&g_oob_strlen_ok, 1, memory_order_relaxed);
    } else {
        local_ok = 0;
    }

    /* 5. Intentional OOB strcpy (127-char string into 64-byte allocation). */
    g_strcpy_fn((char *)live, g_long_str);
    if (live_v[BUF_LEN - 1] == '\0' &&
        live_v[0] == 'X' &&
        bytes_equal_volatile(live_v + BUF_LEN, saved_canary, CANARY_LEN)) {
        atomic_fetch_add_explicit(&g_oob_strcpy_ok, 1, memory_order_relaxed);
    } else {
        local_ok = 0;
    }

    if (!local_ok) {
        atomic_fetch_add_explicit(&g_failures, 1, memory_order_relaxed);
    }
    atomic_fetch_add_explicit(&g_signals_handled, 1, memory_order_relaxed);
    errno = saved_errno;
}

static void *alloc_hammer_worker(void *arg) {
    t_slot_id = (int)(intptr_t)arg;
    unsigned char scratch[128];
    memset(scratch, 0x33, sizeof(scratch));
    while (!atomic_load_explicit(&g_stop, memory_order_acquire)) {
        void *ptrs[16];
        for (int i = 0; i < 16; i++) {
            size_t sz = (size_t)(32 + (i * 19) % 256);
            ptrs[i] = malloc(sz);
            if (ptrs[i]) {
                memcpy(ptrs[i], scratch, sz < sizeof(scratch) ? sz : sizeof(scratch));
                ((char *)ptrs[i])[sz - 1] = '\0';
                (void)strlen((const char *)ptrs[i]);
            }
        }
        for (int i = 0; i < 16; i++) {
            free(ptrs[i]);
        }
        atomic_fetch_add_explicit(&g_worker_ops, 16, memory_order_relaxed);
    }
    return NULL;
}

struct killer_args {
    pthread_t targets[NUM_TARGET_THREADS];
};

static void *signal_storm_thread(void *arg) {
    struct killer_args *ka = (struct killer_args *)arg;
    unsigned int idx = 0;
    while (atomic_load_explicit(&g_signals_handled, memory_order_acquire) < STORM_TARGET_SIGNALS) {
        pthread_kill(ka->targets[idx % NUM_TARGET_THREADS], SIGUSR1);
        idx++;
        struct timespec ts = {0, 150000}; /* 150 us */
        nanosleep(&ts, NULL);
    }
    atomic_store_explicit(&g_stop, 1, memory_order_release);
    return NULL;
}

typedef uint64_t (*healing_count_fn)(uint32_t);

int main(void) {
    for (size_t i = 0; i < sizeof(g_valid_src); i++) {
        g_valid_src[i] = (unsigned char)(0x10 + i);
    }
    for (size_t i = 0; i < sizeof(g_oob_src); i++) {
        g_oob_src[i] = (unsigned char)(0xA0 + (i & 0x3F));
    }
    memset(g_long_str, 'X', sizeof(g_long_str) - 1);
    g_long_str[sizeof(g_long_str) - 1] = '\0';

    unsigned char *lives[NUM_TARGET_THREADS];
    for (int i = 0; i < NUM_TARGET_THREADS; i++) {
        lives[i] = (unsigned char *)malloc(BUF_LEN);
        if (!lives[i]) {
            fprintf(stderr, "FAIL: malloc live[%d]\n", i);
            return 1;
        }
        memset(lives[i], 0x11 + i, BUF_LEN);
        uintptr_t addr = (uintptr_t)lives[i];
        volatile unsigned char *canary_v = (volatile unsigned char *)(addr + BUF_LEN);
        for (size_t k = 0; k < CANARY_LEN; k++) {
            g_saved_canaries[i][k] = canary_v[k];
        }
        g_live_bufs[i] = lives[i];
    }

    unsigned char *uaf = (unsigned char *)malloc(BUF_LEN);
    if (!uaf) {
        fprintf(stderr, "FAIL: malloc uaf\n");
        return 1;
    }
    memset(uaf, 0x77, BUF_LEN);
    uintptr_t uaf_addr = (uintptr_t)uaf;
    free(uaf);
    volatile unsigned char *uaf_v = (volatile unsigned char *)uaf_addr;
    for (size_t i = 0; i < sizeof(g_saved_uaf_head); i++) {
        g_saved_uaf_head[i] = uaf_v[i];
    }
    g_uaf_buf = uaf;

    /* Trigger at least one normal hardened heal before reading baseline so HealingPolicy OnceLock is initialized. */
    unsigned char *probe = (unsigned char *)malloc(16);
    if (probe) {
        memcpy(probe, g_oob_src, 32);
        free(probe);
    }

    healing_count_fn heal_fn =
        (healing_count_fn)dlsym(RTLD_DEFAULT, "__frankenlibc_healing_action_count");
    uint64_t heals_before = heal_fn ? heal_fn(1) : 0;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = hardened_signal_handler;
    sa.sa_flags = SA_RESTART;
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask, SIGUSR1);
    sigaddset(&sa.sa_mask, SIGALRM);
    if (sigaction(SIGUSR1, &sa, NULL) != 0 || sigaction(SIGALRM, &sa, NULL) != 0) {
        perror("sigaction");
        return 2;
    }

    /* Phase 1: 200 live SIGUSR1 signals verifying quarantined UAF clamping. */
    atomic_store_explicit(&g_phase, 1, memory_order_release);
    for (int i = 0; i < UAF_PHASE_SIGNALS; i++) {
        raise(SIGUSR1);
    }

    /* Phase 2: 1,200+ live SIGUSR1 + SIGALRM signals across 3 alloc-hammering threads. */
    atomic_store_explicit(&g_phase, 2, memory_order_release);
    t_slot_id = 0;

    struct itimerval itv;
    itv.it_interval.tv_sec = 0;
    itv.it_interval.tv_usec = 500;
    itv.it_value.tv_sec = 0;
    itv.it_value.tv_usec = 500;
    (void)setitimer(ITIMER_REAL, &itv, NULL);

    pthread_t workers[2];
    for (int i = 0; i < 2; i++) {
        if (pthread_create(&workers[i], NULL, alloc_hammer_worker, (void *)(intptr_t)(i + 1)) != 0) {
            fprintf(stderr, "FAIL: pthread_create worker\n");
            return 3;
        }
    }

    struct killer_args ka;
    ka.targets[0] = pthread_self();
    ka.targets[1] = workers[0];
    ka.targets[2] = workers[1];

    pthread_t storm;
    if (pthread_create(&storm, NULL, signal_storm_thread, &ka) != 0) {
        fprintf(stderr, "FAIL: pthread_create storm\n");
        return 4;
    }

    (void)alloc_hammer_worker((void *)(intptr_t)0);

    pthread_join(storm, NULL);
    for (int i = 0; i < 2; i++) {
        pthread_join(workers[i], NULL);
    }

    memset(&itv, 0, sizeof(itv));
    (void)setitimer(ITIMER_REAL, &itv, NULL);
    atomic_store_explicit(&g_phase, 0, memory_order_release);

    /* Block SIGALRM & SIGUSR1 before reading final counters so no late delivery
     * can race with snapshot reads or canary teardown. */
    sigset_t quiesce_set;
    sigemptyset(&quiesce_set);
    sigaddset(&quiesce_set, SIGALRM);
    sigaddset(&quiesce_set, SIGUSR1);
    (void)sigprocmask(SIG_BLOCK, &quiesce_set, NULL);

    uint64_t heals_after = heal_fn ? heal_fn(1) : 0;
    uint64_t heals_delta = heals_after >= heals_before ? heals_after - heals_before : 0;
    uint64_t uaf_sigs = atomic_load(&g_uaf_signals);
    uint64_t uaf_ok = atomic_load(&g_uaf_clamped_ok);
    uint64_t handled = atomic_load(&g_signals_handled);
    uint64_t valid_ok = atomic_load(&g_valid_ok);
    uint64_t memcpy_ok = atomic_load(&g_oob_memcpy_ok);
    uint64_t memset_ok = atomic_load(&g_oob_memset_ok);
    uint64_t strlen_ok = atomic_load(&g_oob_strlen_ok);
    uint64_t strcpy_ok = atomic_load(&g_oob_strcpy_ok);
    uint64_t failures = atomic_load(&g_failures);
    uint64_t ops = atomic_load(&g_worker_ops);

    int all_canaries_intact = 1;
    for (int i = 0; i < NUM_TARGET_THREADS; i++) {
        if (!bytes_equal_volatile(g_live_bufs[i] + BUF_LEN, g_saved_canaries[i], CANARY_LEN)) {
            all_canaries_intact = 0;
        }
        g_live_bufs[i] = NULL;
        free(lives[i]);
    }

    int pass = (heal_fn != NULL && ops > 0 &&
                uaf_sigs == UAF_PHASE_SIGNALS && uaf_ok == uaf_sigs &&
                handled >= 1000 && failures == 0 && all_canaries_intact &&
                valid_ok == handled && memcpy_ok == handled && memset_ok == handled &&
                strlen_ok == handled && strcpy_ok == handled &&
                heals_delta >= uaf_sigs + 4 * handled);

    printf("{\"status\":\"%s\",\"uaf_signals\":%llu,\"uaf_clamped\":%llu,"
           "\"signals_handled\":%llu,\"valid_ok\":%llu,\"oob_memcpy_clamped\":%llu,"
           "\"oob_memset_clamped\":%llu,\"oob_strlen_clamped\":%llu,\"oob_strcpy_clamped\":%llu,"
           "\"failures\":%llu,\"all_canaries_intact\":%s,\"worker_alloc_ops\":%llu,"
           "\"size_clamp_heals_delta\":%llu}\n",
           pass ? "pass" : "fail",
           (unsigned long long)uaf_sigs,
           (unsigned long long)uaf_ok,
           (unsigned long long)handled,
           (unsigned long long)valid_ok,
           (unsigned long long)memcpy_ok,
           (unsigned long long)memset_ok,
           (unsigned long long)strlen_ok,
           (unsigned long long)strcpy_ok,
           (unsigned long long)failures,
           all_canaries_intact ? "true" : "false",
           (unsigned long long)ops,
           (unsigned long long)heals_delta);

    return pass ? 0 : 5;
}

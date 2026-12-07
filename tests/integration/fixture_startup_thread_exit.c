/* The initial thread has a different lifetime from the process. Compile this
 * as C, C with exceptions, and C++ to exercise all GNU cleanup conventions. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __cplusplus
#include <atomic>
typedef std::atomic<int> atomic_flag_word;
#define STORE_FLAG(flag) (flag).store(1, std::memory_order_release)
#define LOAD_FLAG(flag) (flag).load(std::memory_order_acquire)
#else
#include <stdatomic.h>
typedef _Atomic int atomic_flag_word;
#define STORE_FLAG(flag) atomic_store_explicit(&(flag), 1, memory_order_release)
#define LOAD_FLAG(flag) atomic_load_explicit(&(flag), memory_order_acquire)
#endif

static atomic_flag_word ready = {0};
static atomic_flag_word join_probed = {0};
static atomic_flag_word first_join_started = {0};
static atomic_flag_word initial_alive = {1};

static unsigned constructors;
static pthread_key_t key;
static pthread_key_t exit_key;
static pthread_t initial_thread;
static pthread_t exiting_worker;
static int *exiting_worker_errno;
static int verify_worker_identity;
static void *expected_result;
static int cancel_from_worker;
static int wait_initial_kernel_exit;
static int detach_survivor;
static int probe_initial_join;
static int cancel_initial_joiner;
static int detach_initial;
static pthread_t first_joiner;

static void event(char ch) {
    if (syscall(SYS_write, STDOUT_FILENO, &ch, 1) != 1) _exit(119);
}

static void check_provider(const char *symbol, const char *expected) {
    if (!expected) return;
    void *address = dlsym(RTLD_DEFAULT, symbol);
    Dl_info info;
    struct stat actual, wanted;
    if (!address || !dladdr(address, &info) || !info.dli_fname ||
        stat(info.dli_fname, &actual) || stat(expected, &wanted) ||
        actual.st_dev != wanted.st_dev || actual.st_ino != wanted.st_ino) {
        static const char error[] = "WRONG STARTUP/THREAD PROVIDER\n";
        (void)!syscall(SYS_write, STDERR_FILENO, error, sizeof(error) - 1);
        _exit(117);
    }
}

static void constructor_atexit(void) { event('A'); }
static void main_atexit(void) {
    if (verify_worker_identity) {
        /* Process callbacks still execute on the last worker. Its identity,
         * errno cell and private key storage must outlive these callbacks. */
        if (!pthread_equal(pthread_self(), exiting_worker) ||
            &errno != exiting_worker_errno ||
            pthread_getspecific(exit_key) != NULL ||
            pthread_setspecific(exit_key, (void *)(uintptr_t)47) ||
            pthread_getspecific(exit_key) != (void *)(uintptr_t)47) _exit(116);
    }
    event('E');
}

__attribute__((constructor)) static void initialize(void) {
    const char *library = getenv("FRANKENLIBC_TEST_LIBRARY");
    const char *startup = getenv("FRANKENLIBC_TEST_STARTUP_LIBRARY");
    check_provider("__libc_start_main", startup ? startup : library);
    const char *symbols[] = {"pthread_create", "pthread_detach", "pthread_exit",
                            "pthread_cancel", "pthread_join", "pthread_tryjoin_np",
                            "pthread_timedjoin_np", "pthread_clockjoin_np",
                            "pthread_getattr_np", "pthread_attr_getdetachstate",
                            "pthread_key_create", "pthread_setspecific", "exit",
                            "pthread_self", "pthread_getspecific", "__errno_location"};
    for (unsigned i = 0; i < sizeof(symbols) / sizeof(symbols[0]); ++i)
        check_provider(symbols[i], library);
    if (++constructors != 1 || atexit(constructor_atexit) != 0 ||
        setenv("FRANKENLIBC_MAIN_CTOR_VALUE", "retained", 1) != 0 ||
        unsetenv("FRANKENLIBC_MAIN_CTOR_DROP") != 0) _exit(118);
    event('I');
    if (getenv("FRANKENLIBC_MAIN_CTOR_EXIT")) exit(29);
}

__attribute__((destructor)) static void finalize(void) { event('D'); }

static void key_destructor(void *value) {
    event('K');
    uintptr_t round = (uintptr_t)value;
    if (round < 3 && pthread_setspecific(key, (void *)(round + 1))) _exit(118);
}

static void cleanup(void *value) { event((char)(uintptr_t)value); }

#ifdef __cplusplus
struct LocalCleanup { ~LocalCleanup() { event('R'); } };
struct TlsCleanup { ~TlsCleanup() { event('T'); } };
static thread_local TlsCleanup tls_cleanup;
#endif

static void *first_join(void *unused) {
    (void)unused;
    pthread_cleanup_push(cleanup, (void *)(uintptr_t)'C');
    STORE_FLAG(first_join_started);
    (void)pthread_join(initial_thread, NULL);
    pthread_cleanup_pop(0);
    _exit(118);
}

static void check_initial_detached(void) {
    pthread_attr_t attr;
    int state;
    if (pthread_getattr_np(initial_thread, &attr) ||
        pthread_attr_getdetachstate(&attr, &state) || state != PTHREAD_CREATE_DETACHED ||
        pthread_attr_destroy(&attr)) _exit(118);
}

static void *survivor(void *unused) {
    (void)unused;
    while (!LOAD_FLAG(ready)) sched_yield();
    if (cancel_initial_joiner) {
        void *result = NULL;
        while (!LOAD_FLAG(first_join_started)) sched_yield();
        if (pthread_cancel(first_joiner) || pthread_join(first_joiner, &result) ||
            result != PTHREAD_CANCELED) _exit(118);
    }
    if (detach_initial) {
        check_initial_detached();
        STORE_FLAG(join_probed);
    }
    if (probe_initial_join) {
        /* Keep the initial thread live while checking both clock domains.
         * Neither a busy tryjoin nor a timeout may consume its result. */
        struct timespec past = {0, 0};
        void *result = (void *)(uintptr_t)47;
        if (pthread_tryjoin_np(initial_thread, &result) != EBUSY ||
            pthread_clockjoin_np(initial_thread, &result, CLOCK_MONOTONIC, &past) != ETIMEDOUT ||
            pthread_timedjoin_np(initial_thread, &result, &past) != ETIMEDOUT ||
            result != (void *)(uintptr_t)47) _exit(118);
        STORE_FLAG(join_probed);
    }
    if (detach_survivor && pthread_detach(pthread_self())) _exit(118);
    if (cancel_from_worker && pthread_cancel(initial_thread)) _exit(118);
    if (wait_initial_kernel_exit) {
        /* The kernel clears this word after initial-thread teardown. Waiting
         * here isolates last-worker process exit from initial-thread join
         * support, which the separate worker-exit scenario still exercises. */
        while (LOAD_FLAG(initial_alive)) {
            long waited = syscall(SYS_futex, &initial_alive, FUTEX_WAIT, 1,
                                  NULL, NULL, 0);
            if (waited && errno != EINTR && errno != EAGAIN) _exit(118);
        }
    } else {
        void *result = NULL;
        if (pthread_join(initial_thread, &result) || result != expected_result) _exit(118);
    }
    exiting_worker = pthread_self();
    exiting_worker_errno = &errno;
    if (pthread_setspecific(exit_key, (void *)(uintptr_t)31)) _exit(118);
    verify_worker_identity = 1;
    event('J');
    /* Last-worker termination must also flush native FILE buffers. */
    if (fputs("B", stdout) < 0) _exit(118);
    return NULL;
}

int main(int argc, char **argv, char **envp) {
    int environment_value = 0;
    for (char **entry = envp; entry && *entry; ++entry) {
        if (!strcmp(*entry, "FRANKENLIBC_MAIN_CTOR_VALUE=retained")) environment_value = 1;
        if (!strncmp(*entry, "FRANKENLIBC_MAIN_CTOR_DROP=",
                     sizeof("FRANKENLIBC_MAIN_CTOR_DROP=") - 1)) return 118;
    }
    if (argc != 2 || constructors != 1 ||
        !environment_value || getenv("FRANKENLIBC_MAIN_CTOR_DROP") ||
        !getenv("FRANKENLIBC_MAIN_CTOR_VALUE") ||
        strcmp(getenv("FRANKENLIBC_MAIN_CTOR_VALUE"), "retained") ||
        atexit(main_atexit) || pthread_key_create(&key, key_destructor) ||
        pthread_key_create(&exit_key, NULL) ||
        pthread_setspecific(key, (void *)1)) return 118;
    event('M');
#ifdef __cplusplus
    LocalCleanup local_cleanup;
    (void)&tls_cleanup;
#endif
    const char *scenario = argv[1];
    cancel_initial_joiner = !strcmp(scenario, "worker-cancel-joiner");
    detach_initial = !strcmp(scenario, "worker-initial-detached");
    probe_initial_join = !strcmp(scenario, "worker-exit") || cancel_initial_joiner;
    initial_thread = pthread_self();
    detach_survivor = !strcmp(scenario, "worker-last-detached");
    if (detach_initial) {
        if (pthread_detach(initial_thread)) return 118;
        check_initial_detached();
    }
    wait_initial_kernel_exit = !strcmp(scenario, "worker-last-exit") ||
                               detach_survivor || detach_initial;
    if (wait_initial_kernel_exit && syscall(SYS_set_tid_address, &initial_alive) <= 0)
        return 118;
    int worker = probe_initial_join ||
                 !strcmp(scenario, "worker-cancel") ||
                 !strcmp(scenario, "worker-self-cancel") || wait_initial_kernel_exit;
    int self_cancel = !strcmp(scenario, "self-cancel") ||
                      !strcmp(scenario, "worker-self-cancel") ||
                      !strcmp(scenario, "disabled-cancel");
    cancel_from_worker = !strcmp(scenario, "worker-cancel");
    expected_result = (self_cancel || cancel_from_worker) ? PTHREAD_CANCELED : (void *)23;
    int pipefd[2];
    if (cancel_from_worker && pipe(pipefd)) return 118;
    if (cancel_initial_joiner && pthread_create(&first_joiner, NULL, first_join, NULL)) return 118;
    if (worker) {
        pthread_t child;
        if (pthread_create(&child, NULL, survivor, NULL)) return 118;
    }
    int status = 23;
    pthread_cleanup_push(cleanup, (void *)(uintptr_t)'1');
    pthread_cleanup_push(cleanup, (void *)(uintptr_t)'2');
    STORE_FLAG(ready);
    if (probe_initial_join || detach_initial) while (!LOAD_FLAG(join_probed)) sched_yield();
    if (!strcmp(scenario, "exit")) exit(23);
    if (!strcmp(scenario, "negative-return")) status = -105;
    if (!strcmp(scenario, "fork-exit")) {
        pid_t child = fork();
        if (child < 0) return 118;
        if (child == 0) {
            if (pthread_getspecific(key) != (void *)1) _exit(118);
            pthread_exit((void *)23);
        }
        int child_status;
        if (waitpid(child, &child_status, 0) != child ||
            !WIFEXITED(child_status) || WEXITSTATUS(child_status) ||
            pthread_getspecific(key) != (void *)1) return 118;
        event('F');
    } else if (self_cancel) {
        if (!strcmp(scenario, "disabled-cancel") &&
            pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL)) _exit(118);
        if (pthread_cancel(pthread_self())) _exit(118);
        if (!strcmp(scenario, "disabled-cancel")) {
            event('X');
            if (pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL)) _exit(118);
        }
        pthread_testcancel();
        _exit(118);
    } else if (cancel_from_worker) {
        char byte;
        (void)!read(pipefd[0], &byte, 1);
        _exit(118);
    } else if (!strcmp(scenario, "thread-exit") || worker) {
        pthread_exit((void *)23);
    }
    pthread_cleanup_pop(0);
    pthread_cleanup_pop(0);
    if (fputs("B", stdout) < 0) return 118;
    return status;
}

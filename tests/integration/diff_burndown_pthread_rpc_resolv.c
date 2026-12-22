#define _GNU_SOURCE
#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <resolv.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int is_candidate_run(void) {
    const char *p = getenv("LD_PRELOAD");
    return p && strstr(p, "libfrankenlibc_abi.so") != NULL;
}

static const char *prov_of(void *p) {
    if (!p) return "MISSING";
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr(p, &info) && info.dli_fname) {
        const char *slash = strrchr(info.dli_fname, '/');
        return slash ? slash + 1 : info.dli_fname;
    }
    return "UNKNOWN";
}

static void *resolve_cand_or_host(const char *sym, const char *host_alias, const char **prov_out) {
    void *p = dlsym(RTLD_DEFAULT, sym);
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.2.5");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.3.2");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.3.4");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.9");
    if (p) {
        *prov_out = prov_of(p);
        return p;
    }
    if (!is_candidate_run() && host_alias) {
        void *hp = dlsym(RTLD_DEFAULT, host_alias);
        if (!hp) hp = dlvsym(RTLD_DEFAULT, host_alias, "GLIBC_2.2.5");
        if (hp) {
            static char alias_buf[128];
            snprintf(alias_buf, sizeof(alias_buf), "HOST_ALIAS:%s", host_alias);
            *prov_out = alias_buf;
            return hp;
        }
    }
    *prov_out = is_candidate_run() ? "MISSING" : "SPEC_ORACLE";
    return NULL;
}

/* C may evaluate printf arguments in either order. The measurement must
 * finish before we sample errno, even if the caller is inlined. */
static void print_result(int result) {
    const int saved = errno;
    printf(" | r=%d,e=%d", result, saved);
}

static void print_text(const char *text) {
    const int saved = errno;
    printf(" | s=%s,e=%d", text ? text : "(null)", saved);
}

/* ---------------- 1. pthread_abi (62) ---------------- */
struct pt_ctx {
    pthread_mutex_t m;
    pthread_cond_t c;
    int ready;
    void (*exit_fn)(void *);
    int (*setspec_fn)(pthread_key_t, const void *);
    pthread_key_t key;
};
static void *pt_worker(void *arg) {
    struct pt_ctx *x = (struct pt_ctx *)arg;
    if (x->setspec_fn) x->setspec_fn(x->key, (const void *)0x1234);
    pthread_mutex_lock(&x->m);
    x->ready = 1;
    pthread_cond_signal(&x->c);
    pthread_mutex_unlock(&x->m);
    if (x->exit_fn) x->exit_fn((void *)0x55);
    return (void *)0x55;
}
static void *pt_noop_thread(void *arg) { return arg; }

static void run_pthread_abi(void) {
    /* mutexattr (10) */
    {
        pthread_mutexattr_t ma;
        const char *prov = NULL;
        typedef int (*ma_t)(pthread_mutexattr_t *);
        typedef int (*mas_t)(pthread_mutexattr_t *, int);
        typedef int (*mag_t)(const pthread_mutexattr_t *, int *);
        ma_t f_in = (ma_t)resolve_cand_or_host("pthread_mutexattr_init", NULL, &prov);
        printf("SYM pthread_mutexattr_init %s", prov); if (f_in) { errno = 7777; print_result(f_in(&ma)); } putchar('\n');
        mas_t f_st = (mas_t)resolve_cand_or_host("pthread_mutexattr_settype", NULL, &prov);
        printf("SYM pthread_mutexattr_settype %s", prov); if (f_st) { errno = 7777; print_result(f_st(&ma, PTHREAD_MUTEX_RECURSIVE)); } putchar('\n');
        mag_t f_gt = (mag_t)resolve_cand_or_host("pthread_mutexattr_gettype", NULL, &prov);
        printf("SYM pthread_mutexattr_gettype %s", prov); if (f_gt) { int v = -1; errno = 7777; int r = f_gt(&ma, &v); printf(" | r=%d,v=%d,e=%d", r, v, errno); } putchar('\n');
        mas_t f_sp = (mas_t)resolve_cand_or_host("pthread_mutexattr_setpshared", NULL, &prov);
        printf("SYM pthread_mutexattr_setpshared %s", prov); if (f_sp) { errno = 7777; print_result(f_sp(&ma, PTHREAD_PROCESS_PRIVATE)); } putchar('\n');
        mag_t f_gp = (mag_t)resolve_cand_or_host("pthread_mutexattr_getpshared", NULL, &prov);
        printf("SYM pthread_mutexattr_getpshared %s", prov); if (f_gp) { int v = -1; errno = 7777; int r = f_gp(&ma, &v); printf(" | r=%d,v=%d,e=%d", r, v, errno); } putchar('\n');
        mas_t f_spr = (mas_t)resolve_cand_or_host("pthread_mutexattr_setprotocol", NULL, &prov);
        printf("SYM pthread_mutexattr_setprotocol %s", prov); if (f_spr) { errno = 7777; print_result(f_spr(&ma, PTHREAD_PRIO_NONE)); } putchar('\n');
        mag_t f_gpr = (mag_t)resolve_cand_or_host("pthread_mutexattr_getprotocol", NULL, &prov);
        printf("SYM pthread_mutexattr_getprotocol %s", prov); if (f_gpr) { int v = -1; errno = 7777; int r = f_gpr(&ma, &v); printf(" | r=%d,v=%d,e=%d", r, v, errno); } putchar('\n');
        mas_t f_sr = (mas_t)resolve_cand_or_host("pthread_mutexattr_setrobust", NULL, &prov);
        printf("SYM pthread_mutexattr_setrobust %s", prov); if (f_sr) { errno = 7777; print_result(f_sr(&ma, PTHREAD_MUTEX_ROBUST)); } putchar('\n');
        mag_t f_gr = (mag_t)resolve_cand_or_host("pthread_mutexattr_getrobust", NULL, &prov);
        printf("SYM pthread_mutexattr_getrobust %s", prov); if (f_gr) { int v = -1; errno = 7777; int r = f_gr(&ma, &v); printf(" | r=%d,v=%d,e=%d", r, v, errno); } putchar('\n');
        ma_t f_ds = (ma_t)resolve_cand_or_host("pthread_mutexattr_destroy", NULL, &prov);
        printf("SYM pthread_mutexattr_destroy %s", prov); if (f_ds) { errno = 7777; print_result(f_ds(&ma)); } putchar('\n');
    }
    /* pthread_mutex_consistent */
    {
        const char *prov = NULL;
        typedef int (*mc_t)(pthread_mutex_t *);
        mc_t fn = (mc_t)resolve_cand_or_host("pthread_mutex_consistent", NULL, &prov);
        printf("SYM pthread_mutex_consistent %s", prov);
        if (fn) {
            pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
            errno = 7777;
            int r = fn(&m); /* EINVAL on non-inconsistent mutex */
            printf(" | r=%d,e=%d", r, errno);
            pthread_mutex_destroy(&m);
        }
        putchar('\n');
    }
    /* rwlockattr (4) & rwlock (4) */
    {
        pthread_rwlockattr_t ra;
        pthread_rwlock_t rw;
        const char *prov = NULL;
        typedef int (*ra_t)(pthread_rwlockattr_t *);
        typedef int (*ras_t)(pthread_rwlockattr_t *, int);
        typedef int (*rag_t)(const pthread_rwlockattr_t *, int *);
        typedef int (*rwi_t)(pthread_rwlock_t *, const pthread_rwlockattr_t *);
        typedef int (*rw_t)(pthread_rwlock_t *);
        ra_t f_rai = (ra_t)resolve_cand_or_host("pthread_rwlockattr_init", NULL, &prov);
        printf("SYM pthread_rwlockattr_init %s", prov); if (f_rai) { errno = 7777; print_result(f_rai(&ra)); } putchar('\n');
        ras_t f_ras = (ras_t)resolve_cand_or_host("pthread_rwlockattr_setpshared", NULL, &prov);
        printf("SYM pthread_rwlockattr_setpshared %s", prov); if (f_ras) { errno = 7777; print_result(f_ras(&ra, PTHREAD_PROCESS_PRIVATE)); } putchar('\n');
        rag_t f_rag = (rag_t)resolve_cand_or_host("pthread_rwlockattr_getpshared", NULL, &prov);
        printf("SYM pthread_rwlockattr_getpshared %s", prov); if (f_rag) { int v = -1; errno = 7777; int r = f_rag(&ra, &v); printf(" | r=%d,v=%d,e=%d", r, v, errno); } putchar('\n');
        rwi_t f_rwi = (rwi_t)resolve_cand_or_host("pthread_rwlock_init", NULL, &prov);
        printf("SYM pthread_rwlock_init %s", prov); if (f_rwi) { errno = 7777; print_result(f_rwi(&rw, &ra)); } putchar('\n');
        rw_t f_tr = (rw_t)resolve_cand_or_host("pthread_rwlock_tryrdlock", NULL, &prov);
        printf("SYM pthread_rwlock_tryrdlock %s", prov); if (f_tr) { errno = 7777; int r = f_tr(&rw); printf(" | r=%d,e=%d", r, errno); pthread_rwlock_unlock(&rw); } putchar('\n');
        rw_t f_tw = (rw_t)resolve_cand_or_host("pthread_rwlock_trywrlock", NULL, &prov);
        printf("SYM pthread_rwlock_trywrlock %s", prov); if (f_tw) { errno = 7777; int r = f_tw(&rw); printf(" | r=%d,e=%d", r, errno); pthread_rwlock_unlock(&rw); } putchar('\n');
        rw_t f_rwd = (rw_t)resolve_cand_or_host("pthread_rwlock_destroy", NULL, &prov);
        printf("SYM pthread_rwlock_destroy %s", prov); if (f_rwd) { errno = 7777; print_result(f_rwd(&rw)); } putchar('\n');
        ra_t f_rad = (ra_t)resolve_cand_or_host("pthread_rwlockattr_destroy", NULL, &prov);
        printf("SYM pthread_rwlockattr_destroy %s", prov); if (f_rad) { errno = 7777; print_result(f_rad(&ra)); } putchar('\n');
    }
    /* spinlock (5) */
    {
        pthread_spinlock_t sp;
        const char *prov = NULL;
        typedef int (*si_t)(pthread_spinlock_t *, int);
        typedef int (*sp_t)(pthread_spinlock_t *);
        si_t f_si = (si_t)resolve_cand_or_host("pthread_spin_init", NULL, &prov);
        printf("SYM pthread_spin_init %s", prov); if (f_si) { errno = 7777; print_result(f_si(&sp, PTHREAD_PROCESS_PRIVATE)); } putchar('\n');
        sp_t f_sl = (sp_t)resolve_cand_or_host("pthread_spin_lock", NULL, &prov);
        printf("SYM pthread_spin_lock %s", prov); if (f_sl) { errno = 7777; print_result(f_sl(&sp)); } putchar('\n');
        sp_t f_st = (sp_t)resolve_cand_or_host("pthread_spin_trylock", NULL, &prov);
        printf("SYM pthread_spin_trylock %s", prov); if (f_st) { errno = 7777; print_result(f_st(&sp)); } putchar('\n');
        sp_t f_su = (sp_t)resolve_cand_or_host("pthread_spin_unlock", NULL, &prov);
        printf("SYM pthread_spin_unlock %s", prov); if (f_su) { errno = 7777; print_result(f_su(&sp)); } putchar('\n');
        sp_t f_sd = (sp_t)resolve_cand_or_host("pthread_spin_destroy", NULL, &prov);
        printf("SYM pthread_spin_destroy %s", prov); if (f_sd) { errno = 7777; print_result(f_sd(&sp)); } putchar('\n');
    }
    /* condattr (3) & cond (3) & __pthread_cond_* (6) */
    {
        pthread_condattr_t ca;
        const char *prov = NULL;
        typedef int (*ca_t)(pthread_condattr_t *);
        typedef int (*cas_t)(pthread_condattr_t *, int);
        typedef int (*cac_t)(pthread_condattr_t *, clockid_t);
        ca_t f_cai = (ca_t)resolve_cand_or_host("pthread_condattr_init", NULL, &prov);
        printf("SYM pthread_condattr_init %s", prov); if (f_cai) { errno = 7777; print_result(f_cai(&ca)); } putchar('\n');
        cac_t f_cac = (cac_t)resolve_cand_or_host("pthread_condattr_setclock", NULL, &prov);
        printf("SYM pthread_condattr_setclock %s", prov); if (f_cac) { errno = 7777; print_result(f_cac(&ca, CLOCK_MONOTONIC)); } putchar('\n');
        cas_t f_cas = (cas_t)resolve_cand_or_host("pthread_condattr_setpshared", NULL, &prov);
        printf("SYM pthread_condattr_setpshared %s", prov); if (f_cas) { errno = 7777; print_result(f_cas(&ca, PTHREAD_PROCESS_PRIVATE)); } putchar('\n');
        pthread_condattr_destroy(&ca);

        /* cond wait, timedwait, clockwait + __pthread_cond_* */
        struct pt_ctx ctx = {.m = PTHREAD_MUTEX_INITIALIZER, .c = PTHREAD_COND_INITIALIZER, .ready = 0, .exit_fn = NULL, .setspec_fn = NULL};
        typedef int (*ci_t)(pthread_cond_t *, const pthread_condattr_t *);
        typedef int (*cd_t)(pthread_cond_t *);
        typedef int (*cw_t)(pthread_cond_t *, pthread_mutex_t *);
        typedef int (*ctw_t)(pthread_cond_t *, pthread_mutex_t *, const struct timespec *);
        typedef int (*ccw_t)(pthread_cond_t *, pthread_mutex_t *, clockid_t, const struct timespec *);

        ci_t f_ci = (ci_t)resolve_cand_or_host("__pthread_cond_init", "pthread_cond_init", &prov);
        pthread_cond_t c2;
        printf("SYM __pthread_cond_init %s", prov); if (f_ci) { errno = 7777; print_result(f_ci(&c2, NULL)); } putchar('\n');
        cd_t f_cs = (cd_t)resolve_cand_or_host("__pthread_cond_signal", "pthread_cond_signal", &prov);
        printf("SYM __pthread_cond_signal %s", prov); if (f_cs) { errno = 7777; print_result(f_cs(&c2)); } putchar('\n');
        cd_t f_cb = (cd_t)resolve_cand_or_host("__pthread_cond_broadcast", "pthread_cond_broadcast", &prov);
        printf("SYM __pthread_cond_broadcast %s", prov); if (f_cb) { errno = 7777; print_result(f_cb(&c2)); } putchar('\n');
        cd_t f_cd = (cd_t)resolve_cand_or_host("__pthread_cond_destroy", "pthread_cond_destroy", &prov);
        printf("SYM __pthread_cond_destroy %s", prov); if (f_cd) { errno = 7777; print_result(f_cd(&c2)); } putchar('\n');

        for (int w = 0; w < 2; w++) {
            const char *nm = w == 0 ? "pthread_cond_wait" : "__pthread_cond_wait";
            cw_t fn = (cw_t)resolve_cand_or_host(nm, "pthread_cond_wait", &prov);
            printf("SYM %s %s", nm, prov);
            if (fn) {
                ctx.ready = 0;
                pthread_t th;
                pthread_mutex_lock(&ctx.m);
                pthread_create(&th, NULL, pt_worker, &ctx);
                int r = 0; errno = 7777;
                while (!ctx.ready) r = fn(&ctx.c, &ctx.m);
                int e1 = errno;
                pthread_mutex_unlock(&ctx.m);
                pthread_join(th, NULL);
                printf(" | r=%d,ready=%d,e=%d", r, ctx.ready, e1);
            }
            putchar('\n');
        }
        for (int w = 0; w < 2; w++) {
            const char *nm = w == 0 ? "pthread_cond_timedwait" : "__pthread_cond_timedwait";
            ctw_t fn = (ctw_t)resolve_cand_or_host(nm, "pthread_cond_timedwait", &prov);
            printf("SYM %s %s", nm, prov);
            if (fn) {
                struct timespec ts = {1, 0}; /* already in past -> immediate ETIMEDOUT */
                pthread_mutex_lock(&ctx.m);
                errno = 7777;
                int r = fn(&ctx.c, &ctx.m, &ts);
                int e1 = errno;
                pthread_mutex_unlock(&ctx.m);
                printf(" | r=%d,e=%d", r, e1);
            }
            putchar('\n');
        }
        ccw_t f_ccw = (ccw_t)resolve_cand_or_host("pthread_cond_clockwait", NULL, &prov);
        printf("SYM pthread_cond_clockwait %s", prov);
        if (f_ccw) {
            struct timespec ts = {0, 1};
            pthread_mutex_lock(&ctx.m);
            errno = 7777;
            int r = f_ccw(&ctx.c, &ctx.m, CLOCK_MONOTONIC, &ts);
            int e1 = errno;
            pthread_mutex_unlock(&ctx.m);
            printf(" | r=%d,e=%d", r, e1);
        }
        putchar('\n');
        pthread_cond_destroy(&ctx.c);
        pthread_mutex_destroy(&ctx.m);
    }
    /* __pthread_attr_init/destroy, __pthread_create/join/detach/exit/self/kill/key_delete/setcancel*/
    {
        const char *prov = NULL;
        pthread_attr_t attr;
        typedef int (*pa_t)(pthread_attr_t *);
        pa_t f_ai = (pa_t)resolve_cand_or_host("__pthread_attr_init", "pthread_attr_init", &prov);
        printf("SYM __pthread_attr_init %s", prov); if (f_ai) { errno = 7777; print_result(f_ai(&attr)); } putchar('\n');
        pa_t f_ad = (pa_t)resolve_cand_or_host("__pthread_attr_destroy", "pthread_attr_destroy", &prov);
        printf("SYM __pthread_attr_destroy %s", prov); if (f_ad) { errno = 7777; print_result(f_ad(&attr)); } putchar('\n');

        typedef pthread_t (*self_t)(void);
        self_t f_self = (self_t)resolve_cand_or_host("__pthread_self", "pthread_self", &prov);
        printf("SYM __pthread_self %s", prov);
        if (f_self) {
            errno = 7777;
            pthread_t self = f_self();
            int saved = errno;
            printf(" | eq=%d,e=%d", pthread_equal(self, pthread_self()) != 0, saved);
        }
        putchar('\n');

        typedef int (*cr_t)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
        typedef int (*jn_t)(pthread_t, void **);
        typedef int (*dt_t)(pthread_t);
        typedef void (*ex_t)(void *);
        typedef int (*ss_t)(pthread_key_t, const void *);
        typedef int (*kd_t)(pthread_key_t);
        const char *p_cr = NULL, *p_jn = NULL, *p_ex = NULL, *p_ss = NULL, *p_kd = NULL, *p_dt = NULL;
        cr_t f_cr = (cr_t)resolve_cand_or_host("__pthread_create", "pthread_create", &p_cr);
        jn_t f_jn = (jn_t)resolve_cand_or_host("__pthread_join", "pthread_join", &p_jn);
        ex_t f_ex = (ex_t)resolve_cand_or_host("__pthread_exit", "pthread_exit", &p_ex);
        ss_t f_ss = (ss_t)resolve_cand_or_host("__pthread_setspecific", "pthread_setspecific", &p_ss);
        kd_t f_kd = (kd_t)resolve_cand_or_host("__pthread_key_delete", "pthread_key_delete", &p_kd);
        dt_t f_dt = (dt_t)resolve_cand_or_host("__pthread_detach", "pthread_detach", &p_dt);
        pthread_key_t key;
        pthread_key_create(&key, NULL);
        struct pt_ctx ctx = {.m = PTHREAD_MUTEX_INITIALIZER, .c = PTHREAD_COND_INITIALIZER, .ready = 0, .exit_fn = f_ex, .setspec_fn = f_ss, .key = key};
        pthread_t th;
        int rc_cr = f_cr ? f_cr(&th, NULL, pt_worker, &ctx) : -1;
        void *ret = NULL;
        int rc_jn = (f_jn && rc_cr == 0) ? f_jn(th, &ret) : -1;
        int rc_kd = f_kd ? f_kd(key) : -1;
        pthread_t th2;
        int rc_dt = -1;
        if (pthread_create(&th2, NULL, pt_noop_thread, NULL) == 0 && f_dt) rc_dt = f_dt(th2);
        printf("SYM __pthread_create %s | r=%d\n", p_cr, rc_cr);
        printf("SYM __pthread_join %s | r=%d,ret=%d\n", p_jn, rc_jn, ret == (void *)0x55);
        printf("SYM __pthread_exit %s | ok=%d\n", p_ex, ret == (void *)0x55);
        printf("SYM __pthread_setspecific %s | ok=%d\n", p_ss, rc_jn == 0);
        printf("SYM __pthread_key_delete %s | r=%d\n", p_kd, rc_kd);
        printf("SYM __pthread_detach %s | r=%d\n", p_dt, rc_dt);
        pthread_cond_destroy(&ctx.c);
        pthread_mutex_destroy(&ctx.m);

        typedef int (*sc_t)(int, int *);
        sc_t f_scs = (sc_t)resolve_cand_or_host("__pthread_setcancelstate", "pthread_setcancelstate", &prov);
        printf("SYM __pthread_setcancelstate %s", prov);
        if (f_scs) { int old = -1; errno = 7777; int r = f_scs(PTHREAD_CANCEL_ENABLE, &old); printf(" | r=%d,e=%d", r, errno); }
        putchar('\n');
        sc_t f_sct = (sc_t)resolve_cand_or_host("__pthread_setcanceltype", "pthread_setcanceltype", &prov);
        printf("SYM __pthread_setcanceltype %s", prov);
        if (f_sct) { int old = -1; errno = 7777; int r = f_sct(PTHREAD_CANCEL_DEFERRED, &old); printf(" | r=%d,e=%d", r, errno); }
        putchar('\n');
    }
    /* remaining pthread_abi: kill, __pthread_kill, sigqueue, yield, name_np, affinity_np, getattr_np, getattr_default_np, setattr_default_np, concurrency, cpuclockid, tid_np */
    {
        const char *prov = NULL;
        for (int w = 0; w < 2; w++) {
            const char *nm = w == 0 ? "pthread_kill" : "__pthread_kill";
            typedef int (*pk_t)(pthread_t, int);
            pk_t fn = (pk_t)resolve_cand_or_host(nm, "pthread_kill", &prov);
            printf("SYM %s %s", nm, prov);
            if (fn) {
                pthread_t self = pthread_self();
                errno = 7777;
                int r1 = fn(self, 0);
                int e1 = errno;
                errno = 7777;
                int r2 = fn(self, 999);
                int e2 = errno;
                printf(" | r1=%d,r2=%d,e1=%d,e2=%d", r1, r2, e1, e2);
            }
            putchar('\n');
        }
        {
            typedef int (*sq_t)(pthread_t, int, const union sigval);
            sq_t fn = (sq_t)resolve_cand_or_host("pthread_sigqueue", NULL, &prov);
            printf("SYM pthread_sigqueue %s", prov);
            if (fn) {
                union sigval sv = {.sival_int = 1};
                pthread_t self = pthread_self();
                errno = 7777;
                print_result(fn(self, 0, sv));
            }
            putchar('\n');
        }
        {
            typedef int (*yd_t)(void);
            yd_t fn = (yd_t)resolve_cand_or_host("pthread_yield", NULL, &prov);
            printf("SYM pthread_yield %s", prov);
            if (fn) { errno = 7777; print_result(fn()); }
            putchar('\n');
        }
        {
            typedef int (*sn_t)(pthread_t, const char *);
            typedef int (*gn_t)(pthread_t, char *, size_t);
            sn_t f1 = (sn_t)resolve_cand_or_host("pthread_setname_np", NULL, &prov);
            pthread_t self = pthread_self();
            printf("SYM pthread_setname_np %s", prov); if (f1) { errno = 7777; print_result(f1(self, "flc_w5")); } putchar('\n');
            gn_t f2 = (gn_t)resolve_cand_or_host("pthread_getname_np", NULL, &prov);
            printf("SYM pthread_getname_np %s", prov); if (f2) { char b[32] = {0}; errno = 7777; int r = f2(self, b, sizeof(b)); printf(" | r=%d,s=%s,e=%d", r, b, errno); } putchar('\n');
        }
        {
            typedef int (*ga_t)(pthread_t, size_t, cpu_set_t *);
            typedef int (*sa_t)(pthread_t, size_t, const cpu_set_t *);
            cpu_set_t cs; CPU_ZERO(&cs);
            ga_t f1 = (ga_t)resolve_cand_or_host("pthread_getaffinity_np", NULL, &prov);
            pthread_t self = pthread_self();
            printf("SYM pthread_getaffinity_np %s", prov);
            if (f1) {
                errno = 7777;
                int r = f1(self, sizeof(cs), &cs);
                int saved = errno;
                printf(" | r=%d,cnt_gt0=%d,e=%d", r, CPU_COUNT(&cs) > 0, saved);
            }
            putchar('\n');
            sa_t f2 = (sa_t)resolve_cand_or_host("pthread_setaffinity_np", NULL, &prov);
            printf("SYM pthread_setaffinity_np %s", prov); if (f2) { errno = 7777; print_result(f2(self, sizeof(cs), &cs)); } putchar('\n');
        }
        {
            typedef int (*gan_t)(pthread_t, pthread_attr_t *);
            typedef int (*gdn_t)(pthread_attr_t *);
            typedef int (*sdn_t)(const pthread_attr_t *);
            gan_t f1 = (gan_t)resolve_cand_or_host("pthread_getattr_np", NULL, &prov);
            printf("SYM pthread_getattr_np %s", prov);
            if (f1) {
                pthread_attr_t a;
                pthread_t self = pthread_self();
                errno = 7777;
                int r = f1(self, &a);
                int saved = errno;
                size_t ss = 0;
                if (r == 0) {
                    pthread_attr_getstacksize(&a, &ss);
                    pthread_attr_destroy(&a);
                }
                printf(" | r=%d,ss_gt0=%d,e=%d", r, ss > 0, saved);
            }
            putchar('\n');
            gdn_t f2 = (gdn_t)resolve_cand_or_host("pthread_getattr_default_np", NULL, &prov);
            pthread_attr_t da;
            int r2 = -1;
            printf("SYM pthread_getattr_default_np %s", prov);
            if (f2) { errno = 7777; r2 = f2(&da); printf(" | r=%d,e=%d", r2, errno); }
            putchar('\n');
            sdn_t f3 = (sdn_t)resolve_cand_or_host("pthread_setattr_default_np", NULL, &prov);
            printf("SYM pthread_setattr_default_np %s", prov);
            if (f3 && r2 == 0) { errno = 7777; int r = f3(&da); printf(" | r=%d,e=%d", r, errno); pthread_attr_destroy(&da); }
            putchar('\n');
        }
        {
            typedef int (*sc_t)(int);
            typedef int (*gc_t)(void);
            sc_t f1 = (sc_t)resolve_cand_or_host("pthread_setconcurrency", NULL, &prov);
            printf("SYM pthread_setconcurrency %s", prov); if (f1) { errno = 7777; print_result(f1(4)); } putchar('\n');
            gc_t f2 = (gc_t)resolve_cand_or_host("pthread_getconcurrency", NULL, &prov);
            printf("SYM pthread_getconcurrency %s", prov); if (f2) { errno = 7777; int v = f2(); printf(" | v=%d,e=%d", v, errno); } putchar('\n');
        }
        {
            typedef int (*cc_t)(pthread_t, clockid_t *);
            cc_t f1 = (cc_t)resolve_cand_or_host("pthread_getcpuclockid", NULL, &prov);
            printf("SYM pthread_getcpuclockid %s", prov);
            if (f1) {
                clockid_t cid = 0;
                struct timespec ts;
                pthread_t self = pthread_self();
                errno = 7777;
                int r = f1(self, &cid);
                int saved = errno;
                int ok = (r == 0 && clock_gettime(cid, &ts) == 0);
                printf(" | r=%d,ok=%d,e=%d", r, ok, saved);
            }
            putchar('\n');
        }
        {
            typedef pid_t (*tid_t)(pthread_t);
            tid_t f1 = (tid_t)resolve_cand_or_host("pthread_gettid_np", NULL, &prov);
            printf("SYM pthread_gettid_np %s", prov);
            if (f1) {
                pthread_t self = pthread_self();
                errno = 7777;
                pid_t t = f1(self);
                int saved = errno;
                printf(" | eq=%d,e=%d", t == gettid(), saved);
            }
            putchar('\n');
        }
    }
}

/* ---------------- 2. rpc_abi (87) ---------------- */
typedef struct {
    int x_op;
    void *x_ops;
    char *x_public;
    char *x_private;
    char *x_base;
    unsigned int x_handy;
} my_xdr_t;

typedef int (*xdrproc_t_my)(void *, void *);

struct my_des_block { uint32_t high; uint32_t low; };
struct my_pmap { unsigned long prog, vers, prot, port; };
struct my_rmtcall_args { unsigned long prog, vers, proc, arglen; char *args_ptr; xdrproc_t_my xdr_args; };
struct my_opaque_auth { int oa_flavor; char *oa_base; unsigned int oa_length; };
struct my_call_body { unsigned long cb_rpcvers, cb_prog, cb_vers, cb_proc; struct my_opaque_auth cb_cred, cb_verf; };
struct my_rpc_msg { unsigned long rm_xid; int rm_direction; struct my_call_body rm_call; };
struct my_rejected_reply { int rj_stat; union { struct { unsigned long low, high; } versions; int why; } ru; };
struct my_xdr_discrim { int value; xdrproc_t_my proc; };
struct my_authdes_verf { union { struct my_des_block adv_ctime; uint32_t adv_xtime; } adv_time_u; unsigned long adv_int_u; };
struct my_cryptkeyres { int status; struct my_des_block deskey; };
struct my_key_netstarg { char st_priv_key[64]; char st_pub_key[64]; char *st_netname; };
struct my_key_netstres { int status; struct my_key_netstarg knet; };

static int xdr_roundtrip_test(
    void (*mem_create)(void *, char *, unsigned int, int),
    const char *nm, const char *prov, void *fn_p,
    int kind
) {
    char buf[256];
    memset(buf, 0, sizeof(buf));
    my_xdr_t xe, xd;
    memset(&xe, 0, sizeof(xe));
    memset(&xd, 0, sizeof(xd));
    mem_create(&xe, buf, sizeof(buf), 0 /*XDR_ENCODE*/);
    mem_create(&xd, buf, sizeof(buf), 1 /*XDR_DECODE*/);
    printf("SYM %s %s", nm, prov);
    if (!fn_p) { putchar('\n'); return 0; }
    /* Each scalar has its own pointer type. A successful decode must not
     * hide a changed errno on encode, or inherit it as the decode seed. */
#define XDR_SCALAR_PAIR(T, sample) do {                                      \
        int (*codec)(void *, T *) = (int (*)(void *, T *))fn_p;              \
        T input = (sample), output = 0;                                      \
        errno = 7777;                                                        \
        int encoded = codec(&xe, &input);                                    \
        int e1 = errno;                                                      \
        errno = 7777;                                                        \
        int decoded = codec(&xd, &output);                                   \
        int e2 = errno;                                                      \
        printf(" | %d,%d,%d,e1=%d,e2=%d", encoded != 0, decoded != 0,       \
               output == input, e1, e2);                                     \
    } while (0)
    switch (kind) {
    case 0: XDR_SCALAR_PAIR(int, strcmp(nm, "xdr_bool") == 0 ? 1 : -12345); break;
    case 1: XDR_SCALAR_PAIR(u_int, 0x12345678u); break;
    case 2: XDR_SCALAR_PAIR(short, -1234); break;
    case 3: XDR_SCALAR_PAIR(u_short, 54321u); break;
    case 4: XDR_SCALAR_PAIR(int8_t, -42); break;
    case 5: XDR_SCALAR_PAIR(u_char, 200); break;
    case 6: XDR_SCALAR_PAIR(long, -987654); break;
    case 7: XDR_SCALAR_PAIR(u_long, 0xabcdef12UL); break;
    case 8: XDR_SCALAR_PAIR(int64_t, -0x112233445566LL); break;
    case 9: XDR_SCALAR_PAIR(uint64_t, 0x1122334455667788ULL); break;
    case 10: XDR_SCALAR_PAIR(float, 3.25f); break;
    case 11: XDR_SCALAR_PAIR(double, -12.75); break;
    }
#undef XDR_SCALAR_PAIR
    putchar('\n');
    return 1;
}

static int dummy_rec_io(char *h, char *b, int n) { (void)h; (void)b; return n; }

static void run_rpc_abi(const char *tmpd) {
    const char *p_xm = NULL;
    typedef void (*xm_t)(void *, char *, unsigned int, int);
    xm_t f_xm = (xm_t)resolve_cand_or_host("xdrmem_create", NULL, &p_xm);
    printf("SYM xdrmem_create %s | ok=%d\n", p_xm, f_xm != NULL);
    if (!f_xm) return;

    struct { const char *nm; int kind; } xdr_prims[] = {
        {"xdr_int", 0}, {"xdr_enum", 0}, {"xdr_bool", 0}, {"xdr_int32_t", 0},
        {"xdr_u_int", 1}, {"xdr_uint32_t", 1},
        {"xdr_short", 2}, {"xdr_int16_t", 2},
        {"xdr_u_short", 3}, {"xdr_uint16_t", 3},
        {"xdr_char", 4}, {"xdr_int8_t", 4},
        {"xdr_u_char", 5}, {"xdr_uint8_t", 5},
        {"xdr_long", 6}, {"xdr_u_long", 7},
        {"xdr_hyper", 8}, {"xdr_int64_t", 8}, {"xdr_longlong_t", 8}, {"xdr_quad_t", 8},
        {"xdr_u_hyper", 9}, {"xdr_uint64_t", 9}, {"xdr_u_longlong_t", 9}, {"xdr_u_quad_t", 9},
        {"xdr_float", 10}, {"xdr_double", 11},
    };
    const char *prov = NULL;
    void *f_xdr_int = resolve_cand_or_host("xdr_int", NULL, &prov);
    for (size_t i = 0; i < sizeof(xdr_prims) / sizeof(xdr_prims[0]); i++) {
        void *p = resolve_cand_or_host(xdr_prims[i].nm, NULL, &prov);
        xdr_roundtrip_test(f_xm, xdr_prims[i].nm, prov, p, xdr_prims[i].kind);
    }
    /* xdr_void, xdr_opaque, xdr_vector, xdr_union, xdr_sizeof, xdr_free */
    {
        typedef int (*xv_t)(void);
        xv_t fn = (xv_t)resolve_cand_or_host("xdr_void", NULL, &prov);
        printf("SYM xdr_void %s", prov); if (fn) { errno = 7777; print_result(fn() != 0); } putchar('\n');
    }
    {
        typedef int (*xo_t)(void *, char *, unsigned int);
        xo_t fn = (xo_t)resolve_cand_or_host("xdr_opaque", NULL, &prov);
        printf("SYM xdr_opaque %s", prov);
        if (fn) {
            char b[64] = {0}, in[6] = "ABCDE", out[6] = {0};
            my_xdr_t xe = {0}, xd = {0};
            f_xm(&xe, b, 64, 0); f_xm(&xd, b, 64, 1);
            int r1 = fn(&xe, in, 5), r2 = fn(&xd, out, 5);
            printf(" | %d,%d,%s", r1 != 0, r2 != 0, out);
        }
        putchar('\n');
    }
    {
        typedef int (*xvec_t)(void *, char *, unsigned int, unsigned int, xdrproc_t_my);
        xvec_t fn = (xvec_t)resolve_cand_or_host("xdr_vector", NULL, &prov);
        printf("SYM xdr_vector %s", prov);
        if (fn && f_xdr_int) {
            char b[64] = {0}; int in[3] = {10,20,30}, out[3] = {0};
            my_xdr_t xe = {0}, xd = {0};
            f_xm(&xe, b, 64, 0); f_xm(&xd, b, 64, 1);
            int r1 = fn(&xe, (char *)in, 3, sizeof(int), (xdrproc_t_my)f_xdr_int);
            int r2 = fn(&xd, (char *)out, 3, sizeof(int), (xdrproc_t_my)f_xdr_int);
            printf(" | %d,%d,%d,%d,%d", r1 != 0, r2 != 0, out[0], out[1], out[2]);
        }
        putchar('\n');
    }
    {
        typedef int (*xu_t)(void *, int *, char *, const struct my_xdr_discrim *, xdrproc_t_my);
        xu_t fn = (xu_t)resolve_cand_or_host("xdr_union", NULL, &prov);
        printf("SYM xdr_union %s", prov);
        if (fn && f_xdr_int) {
            struct my_xdr_discrim arms[2] = {{1, (xdrproc_t_my)f_xdr_int}, {0, NULL}};
            char b[64] = {0}; int d1 = 1, v1 = 777, d2 = 0, v2 = 0;
            my_xdr_t xe = {0}, xd = {0};
            f_xm(&xe, b, 64, 0); f_xm(&xd, b, 64, 1);
            int r1 = fn(&xe, &d1, (char *)&v1, arms, NULL);
            int r2 = fn(&xd, &d2, (char *)&v2, arms, NULL);
            printf(" | %d,%d,d=%d,v=%d", r1 != 0, r2 != 0, d2, v2);
        }
        putchar('\n');
    }
    {
        typedef unsigned long (*xs_t)(xdrproc_t_my, void *);
        xs_t fn = (xs_t)resolve_cand_or_host("xdr_sizeof", NULL, &prov);
        printf("SYM xdr_sizeof %s", prov);
        if (fn && f_xdr_int) {
            int v = 42;
            errno = 7777;
            unsigned long size = fn((xdrproc_t_my)f_xdr_int, &v);
            printf(" | sz=%lu,e=%d", size, errno);
        }
        putchar('\n');
    }
    {
        typedef void (*xf_t)(xdrproc_t_my, char *);
        xf_t fn = (xf_t)resolve_cand_or_host("xdr_free", NULL, &prov);
        printf("SYM xdr_free %s", prov);
        if (fn && f_xdr_int) { int v = 42; errno = 7777; fn((xdrproc_t_my)f_xdr_int, (char *)&v); printf(" | ok=1,e=%d", errno); }
        putchar('\n');
    }
    /* xdrstdio_create, xdrrec_endofrecord, xdrrec_eof, xdrrec_skiprecord */
    {
        char xp[256]; snprintf(xp, sizeof(xp), "%s/xdrs.dat", tmpd);
        FILE *xf = fopen(xp, "w+");
        typedef void (*xst_t)(void *, FILE *, int);
        xst_t fn = (xst_t)resolve_cand_or_host("xdrstdio_create", NULL, &prov);
        printf("SYM xdrstdio_create %s", prov);
        if (fn && f_xdr_int) {
            my_xdr_t xe = {0}, xd = {0};
            fn(&xe, xf, 0);
            int a = 9876, b = 0;
            int r1 = ((int (*)(void *, int *))f_xdr_int)(&xe, &a);
            rewind(xf);
            fn(&xd, xf, 1);
            int r2 = ((int (*)(void *, int *))f_xdr_int)(&xd, &b);
            printf(" | %d,%d,%d", r1 != 0, r2 != 0, b == a);
        }
        fclose(xf); unlink(xp);
        putchar('\n');
    }
    {
        typedef void (*xrc_t)(void *, unsigned int, unsigned int, char *, int (*)(char *, char *, int), int (*)(char *, char *, int));
        typedef int (*xre_t)(void *, int);
        typedef int (*xrf_t)(void *);
        xrc_t f_rc = (xrc_t)dlsym(RTLD_DEFAULT, "xdrrec_create");
        if (!f_rc) f_rc = (xrc_t)dlvsym(RTLD_DEFAULT, "xdrrec_create", "GLIBC_2.2.5");
        my_xdr_t xr = {0};
        if (f_rc) f_rc(&xr, 64, 64, NULL, dummy_rec_io, dummy_rec_io);
        xre_t f_eor = (xre_t)resolve_cand_or_host("xdrrec_endofrecord", NULL, &prov);
        printf("SYM xdrrec_endofrecord %s", prov); if (f_eor && f_rc) { xr.x_op = 0; printf(" | r=%d", f_eor(&xr, 1) != 0); } putchar('\n');
        xrf_t f_eof = (xrf_t)resolve_cand_or_host("xdrrec_eof", NULL, &prov);
        printf("SYM xdrrec_eof %s", prov); if (f_eof && f_rc) { xr.x_op = 1; int r = f_eof(&xr); printf(" | ok=%d", r == 0 || r == 1); } putchar('\n');
        xrf_t f_skp = (xrf_t)resolve_cand_or_host("xdrrec_skiprecord", NULL, &prov);
        printf("SYM xdrrec_skiprecord %s", prov); if (f_skp && f_rc) { xr.x_op = 1; int r = f_skp(&xr); printf(" | ok=%d", r == 0 || r == 1); } putchar('\n');
    }
    /* Complex RPC XDR structs */
    {
        typedef int (*x1_t)(void *, void *);
        x1_t f_db = (x1_t)resolve_cand_or_host("xdr_des_block", NULL, &prov);
        printf("SYM xdr_des_block %s", prov);
        if (f_db) {
            char b[64] = {0}; struct my_des_block a = {0x11223344, 0x55667788}, c = {0, 0};
            my_xdr_t xe = {0}, xd = {0}; f_xm(&xe, b, 64, 0); f_xm(&xd, b, 64, 1);
            int r1 = f_db(&xe, &a), r2 = f_db(&xd, &c);
            printf(" | %d,%d,%d", r1 != 0, r2 != 0, c.high == a.high && c.low == a.low);
        }
        putchar('\n');

        x1_t f_pm = (x1_t)resolve_cand_or_host("xdr_pmap", NULL, &prov);
        printf("SYM xdr_pmap %s", prov);
        if (f_pm) {
            char b[64] = {0}; struct my_pmap a = {100000, 2, 6, 111}, c = {0};
            my_xdr_t xe = {0}, xd = {0}; f_xm(&xe, b, 64, 0); f_xm(&xd, b, 64, 1);
            int r1 = f_pm(&xe, &a), r2 = f_pm(&xd, &c);
            printf(" | %d,%d,%lu,%lu", r1 != 0, r2 != 0, c.prog, c.port);
        }
        putchar('\n');

        x1_t f_ch = (x1_t)resolve_cand_or_host("xdr_callhdr", NULL, &prov);
        printf("SYM xdr_callhdr %s", prov);
        if (f_ch) {
            char b[128] = {0}; struct my_rpc_msg a = {0};
            a.rm_xid = 0x42; a.rm_direction = 0; a.rm_call.cb_rpcvers = 2; a.rm_call.cb_prog = 100000; a.rm_call.cb_vers = 2;
            my_xdr_t xe = {0}; f_xm(&xe, b, 128, 0);
            int r1 = f_ch(&xe, &a);
            printf(" | r=%d", r1 != 0);
        }
        putchar('\n');

        x1_t f_rr = (x1_t)resolve_cand_or_host("xdr_rejected_reply", NULL, &prov);
        printf("SYM xdr_rejected_reply %s", prov);
        if (f_rr) {
            char b[64] = {0}; struct my_rejected_reply a = {0}, c = {0};
            a.rj_stat = 0; a.ru.versions.low = 2; a.ru.versions.high = 4;
            my_xdr_t xe = {0}, xd = {0}; f_xm(&xe, b, 64, 0); f_xm(&xd, b, 64, 1);
            int r1 = f_rr(&xe, &a), r2 = f_rr(&xd, &c);
            printf(" | %d,%d,%lu,%lu", r1 != 0, r2 != 0, c.ru.versions.low, c.ru.versions.high);
        }
        putchar('\n');

        x1_t f_rmt = (x1_t)resolve_cand_or_host("xdr_rmtcall_args", NULL, &prov);
        printf("SYM xdr_rmtcall_args %s", prov);
        if (f_rmt && f_xdr_int) {
            char b[128] = {0}; int arg = 55;
            struct my_rmtcall_args a = {100000, 2, 3, 4, (char *)&arg, (xdrproc_t_my)f_xdr_int};
            my_xdr_t xe = {0}; f_xm(&xe, b, 128, 0);
            int r1 = f_rmt(&xe, &a);
            printf(" | r=%d", r1 != 0);
        }
        putchar('\n');

        x1_t f_av = (x1_t)resolve_cand_or_host("xdr_authdes_verf", NULL, &prov);
        printf("SYM xdr_authdes_verf %s", prov);
        if (f_av) {
            char b[64] = {0}; struct my_authdes_verf a = {0}, c = {0};
            a.adv_time_u.adv_ctime.high = 10; a.adv_time_u.adv_ctime.low = 20; a.adv_int_u = 30;
            my_xdr_t xe = {0}, xd = {0}; f_xm(&xe, b, 64, 0); f_xm(&xd, b, 64, 1);
            int r1 = f_av(&xe, &a), r2 = f_av(&xd, &c);
            printf(" | %d,%d,%lu", r1 != 0, r2 != 0, c.adv_int_u);
        }
        putchar('\n');

        x1_t f_kb = (x1_t)resolve_cand_or_host("xdr_keybuf", NULL, &prov);
        printf("SYM xdr_keybuf %s", prov);
        if (f_kb) {
            char b[128] = {0}, a[48] = "0123456789abcdef0123456789abcdef0123456789abcdef", c[48] = {0};
            my_xdr_t xe = {0}, xd = {0}; f_xm(&xe, b, 128, 0); f_xm(&xd, b, 128, 1);
            int r1 = f_kb(&xe, a), r2 = f_kb(&xd, c);
            printf(" | %d,%d,%d", r1 != 0, r2 != 0, memcmp(a, c, 48) == 0);
        }
        putchar('\n');

        x1_t f_ks = (x1_t)resolve_cand_or_host("xdr_keystatus", NULL, &prov);
        printf("SYM xdr_keystatus %s", prov);
        if (f_ks) {
            char b[64] = {0}; int a = 2, c = 0;
            my_xdr_t xe = {0}, xd = {0}; f_xm(&xe, b, 64, 0); f_xm(&xd, b, 64, 1);
            int r1 = f_ks(&xe, &a), r2 = f_ks(&xd, &c);
            printf(" | %d,%d,%d", r1 != 0, r2 != 0, c);
        }
        putchar('\n');

        x1_t f_ckr = (x1_t)resolve_cand_or_host("xdr_cryptkeyres", NULL, &prov);
        printf("SYM xdr_cryptkeyres %s", prov);
        if (f_ckr) {
            char b[64] = {0}; struct my_cryptkeyres a = {0, {1, 2}}, c = {9, {0, 0}};
            my_xdr_t xe = {0}, xd = {0}; f_xm(&xe, b, 64, 0); f_xm(&xd, b, 64, 1);
            int r1 = f_ckr(&xe, &a), r2 = f_ckr(&xd, &c);
            printf(" | %d,%d,%d,%u,%u", r1 != 0, r2 != 0, c.status, c.deskey.high, c.deskey.low);
        }
        putchar('\n');

        x1_t f_knr = (x1_t)resolve_cand_or_host("xdr_key_netstres", NULL, &prov);
        printf("SYM xdr_key_netstres %s", prov);
        if (f_knr) {
            char b[256] = {0}; struct my_key_netstres a = {0}, c = {0};
            a.status = 1; /* KEY_NOSECRET: no pointer payload needed */
            my_xdr_t xe = {0}, xd = {0}; f_xm(&xe, b, 256, 0); f_xm(&xd, b, 256, 1);
            int r1 = f_knr(&xe, &a), r2 = f_knr(&xd, &c);
            printf(" | %d,%d,%d", r1 != 0, r2 != 0, c.status);
        }
        putchar('\n');
    }
    /* DES/Netname/Key/Pmap/Svc/Bindresvport6 */
    {
        typedef void (*p2d_t)(char *, char *);
        typedef int (*xe_t)(char *, char *);
        p2d_t f_p2d = (p2d_t)resolve_cand_or_host("passwd2des", NULL, &prov);
        printf("SYM passwd2des %s", prov);
        if (f_p2d) {
            unsigned char k[8] = {0};
            f_p2d((char *)"secretpw", (char *)k);
            printf(" | %02x%02x%02x%02x%02x%02x%02x%02x", k[0],k[1],k[2],k[3],k[4],k[5],k[6],k[7]);
        }
        putchar('\n');
        xe_t f_xenc = (xe_t)resolve_cand_or_host("xencrypt", NULL, &prov);
        char sec[32] = "0123456789abcdef";
        printf("SYM xencrypt %s", prov);
        if (f_xenc) { int r = f_xenc(sec, (char *)"pw123"); printf(" | r=%d,s=%s", r, sec); }
        putchar('\n');
        xe_t f_xdec = (xe_t)resolve_cand_or_host("xdecrypt", NULL, &prov);
        printf("SYM xdecrypt %s", prov);
        if (f_xdec) { int r = f_xdec(sec, (char *)"pw123"); printf(" | r=%d,s=%s", r, sec); }
        putchar('\n');
    }
    {
        typedef int (*n2h_t)(char *, char *, int);
        typedef int (*n2u_t)(char *, uid_t *, gid_t *, int *, gid_t *);
        n2h_t f1 = (n2h_t)resolve_cand_or_host("netname2host", NULL, &prov);
        printf("SYM netname2host %s", prov);
        if (f1) { char nn[] = "unix.myhost@example.org"; char h[64] = {0}; int r = f1(nn, h, 64); printf(" | r=%d,h=%s", r, h); }
        putchar('\n');
        n2u_t f2 = (n2u_t)resolve_cand_or_host("netname2user", NULL, &prov);
        printf("SYM netname2user %s", prov);
        if (f2) { char nn[] = "unix.0@example.org"; uid_t u = 99; gid_t g = 99, gs[16]; int gl = 16; int r = f2(nn, &u, &g, &gl, gs); printf(" | r=%d,u=%u", r, (unsigned)u); }
        putchar('\n');
    }
    {
        typedef int (*gsk_t)(const char *, char *, const char *);
        gsk_t fn = (gsk_t)resolve_cand_or_host("getsecretkey", NULL, &prov);
        printf("SYM getsecretkey %s", prov);
        if (fn) { char sk[64] = {0}; int r = fn("unix.99999@invalid", sk, "pw"); printf(" | r=%d", r); }
        putchar('\n');
    }
    /* Keyserv (no keyserv daemon running -> both return -1/0 deterministically) */
    {
        struct my_des_block dk = {0, 0};
        typedef int (*k2_t)(const char *, void *);
        typedef int (*k3_t)(const char *, void *, void *);
        typedef int (*k1_t)(void *);
        typedef int (*k0_t)(void);
        k2_t f_kd = (k2_t)resolve_cand_or_host("key_decryptsession", NULL, &prov);
        printf("SYM key_decryptsession %s", prov); if (f_kd) printf(" | r=%d", f_kd("unix.0@x", &dk)); putchar('\n');
        k3_t f_kdp = (k3_t)resolve_cand_or_host("key_decryptsession_pk", NULL, &prov);
        printf("SYM key_decryptsession_pk %s", prov); if (f_kdp) { struct { unsigned int len; char *bytes; } nb = {0, NULL}; printf(" | r=%d", f_kdp("unix.0@x", &nb, &dk)); } putchar('\n');
        k2_t f_ke = (k2_t)resolve_cand_or_host("key_encryptsession", NULL, &prov);
        printf("SYM key_encryptsession %s", prov); if (f_ke) printf(" | r=%d", f_ke("unix.0@x", &dk)); putchar('\n');
        k3_t f_kep = (k3_t)resolve_cand_or_host("key_encryptsession_pk", NULL, &prov);
        printf("SYM key_encryptsession_pk %s", prov); if (f_kep) { struct { unsigned int len; char *bytes; } nb = {0, NULL}; printf(" | r=%d", f_kep("unix.0@x", &nb, &dk)); } putchar('\n');
        k1_t f_kg = (k1_t)resolve_cand_or_host("key_gendes", NULL, &prov);
        printf("SYM key_gendes %s", prov);
        if (f_kg) {
            fflush(NULL);
            pid_t c = fork();
            if (c == 0) { alarm(1); int r = f_kg(&dk); _exit((r == -1) ? 10 : 20); }
            int st = 0; waitpid(c, &st, 0);
            printf(" | r=%d", WIFEXITED(st) ? (WEXITSTATUS(st) == 10 ? -1 : 0) : -99);
        }
        putchar('\n');
        k2_t f_kgc = (k2_t)resolve_cand_or_host("key_get_conv", NULL, &prov);
        printf("SYM key_get_conv %s", prov); if (f_kgc) { char pk[48] = {0}; printf(" | r=%d", f_kgc(pk, &dk)); } putchar('\n');
        k0_t f_ksis = (k0_t)resolve_cand_or_host("key_secretkey_is_set", NULL, &prov);
        printf("SYM key_secretkey_is_set %s", prov); if (f_ksis) printf(" | r=%d", f_ksis()); putchar('\n');
        k1_t f_ksn = (k1_t)resolve_cand_or_host("key_setnet", NULL, &prov);
        printf("SYM key_setnet %s", prov); if (f_ksn) { struct my_key_netstarg a = {{0},{0},(char *)""}; printf(" | r=%d", f_ksn(&a)); } putchar('\n');
        typedef int (*kss_t)(const char *);
        kss_t f_kss = (kss_t)resolve_cand_or_host("key_setsecret", NULL, &prov);
        printf("SYM key_setsecret %s", prov); if (f_kss) printf(" | r=%d", f_kss("0123456789abcdef")); putchar('\n');
    }
    /* pmap, rtime, callrpc, bindresvport6, _authenticate, svc_*, svcerr_* */
    {
        struct sockaddr_in dead = {.sin_family = AF_INET, .sin_port = htons(1), .sin_addr = {htonl(INADDR_LOOPBACK)}};
        typedef void *(*pgm_t)(struct sockaddr_in *);
        typedef unsigned short (*pgp_t)(struct sockaddr_in *, unsigned long, unsigned long, unsigned int);
        typedef int (*ps_t)(unsigned long, unsigned long, int, unsigned short);
        typedef int (*pu_t)(unsigned long, unsigned long);
        typedef int (*prmt_t)(struct sockaddr_in *, unsigned long, unsigned long, unsigned long, xdrproc_t_my, char *, xdrproc_t_my, char *, struct timeval, unsigned long *);
        pgm_t f1 = (pgm_t)resolve_cand_or_host("pmap_getmaps", NULL, &prov);
        printf("SYM pmap_getmaps %s", prov); if (f1) printf(" | null=%d", f1(&dead) == NULL); putchar('\n');
        pgp_t f2 = (pgp_t)resolve_cand_or_host("pmap_getport", NULL, &prov);
        printf("SYM pmap_getport %s", prov); if (f2) printf(" | p=%u", (unsigned)f2(&dead, 999999, 1, 6)); putchar('\n');
        ps_t f3 = (ps_t)resolve_cand_or_host("pmap_set", NULL, &prov);
        printf("SYM pmap_set %s", prov);
        if (f3) {
            fflush(NULL); pid_t c = fork();
            if (c == 0) { alarm(1); int r = f3(999999, 1, 6, 12345); _exit(r ? 1 : 0); }
            int st = 0; waitpid(c, &st, 0);
            printf(" | r=%d", WIFEXITED(st) ? WEXITSTATUS(st) : -99);
        }
        putchar('\n');
        pu_t f4 = (pu_t)resolve_cand_or_host("pmap_unset", NULL, &prov);
        printf("SYM pmap_unset %s", prov);
        if (f4) {
            fflush(NULL); pid_t c = fork();
            if (c == 0) { alarm(1); int r = f4(999999, 1); _exit(r ? 1 : 0); }
            int st = 0; waitpid(c, &st, 0);
            printf(" | r=%d", WIFEXITED(st) ? WEXITSTATUS(st) : -99);
        }
        putchar('\n');
        prmt_t f5 = (prmt_t)resolve_cand_or_host("pmap_rmtcall", NULL, &prov);
        printf("SYM pmap_rmtcall %s", prov);
        if (f5) {
            fflush(NULL); pid_t c = fork();
            if (c == 0) {
                alarm(1);
                struct timeval tv = {0, 10000}; unsigned long port = 0; int z = 0;
                int r = f5(&dead, 999999, 1, 0, (xdrproc_t_my)f_xdr_int, (char *)&z, (xdrproc_t_my)f_xdr_int, (char *)&z, tv, &port);
                _exit(r != 0 ? 1 : 0);
            }
            int st = 0; waitpid(c, &st, 0);
            printf(" | nz=%d", WIFEXITED(st) ? WEXITSTATUS(st) : -99);
        }
        putchar('\n');
        typedef int (*rt_t)(struct sockaddr_in *, struct timeval *, struct timeval *);
        rt_t f6 = (rt_t)resolve_cand_or_host("rtime", NULL, &prov);
        printf("SYM rtime %s", prov);
        if (f6) {
            fflush(NULL); pid_t c = fork();
            if (c == 0) { alarm(1); struct timeval tv = {0,0}, to = {0, 10000}; int r = f6(&dead, &tv, &to); _exit(r == -1 ? 10 : 20); }
            int st = 0; waitpid(c, &st, 0);
            printf(" | r=%d", WIFEXITED(st) ? (WEXITSTATUS(st) == 10 ? -1 : 0) : -99);
        }
        putchar('\n');
        typedef int (*crpc_t)(const char *, unsigned long, unsigned long, unsigned long, xdrproc_t_my, char *, xdrproc_t_my, char *);
        crpc_t f7 = (crpc_t)resolve_cand_or_host("callrpc", NULL, &prov);
        printf("SYM callrpc %s", prov);
        if (f7) {
            fflush(NULL); pid_t c = fork();
            if (c == 0) { alarm(1); int r = f7("127.0.0.1", 999999, 1, 0, NULL, NULL, NULL, NULL); _exit(r != 0 ? 1 : 0); }
            int st = 0; waitpid(c, &st, 0);
            printf(" | nz=%d", WIFEXITED(st) ? WEXITSTATUS(st) : -99);
        }
        putchar('\n');
        typedef int (*br6_t)(int, struct sockaddr_in6 *);
        br6_t f8 = (br6_t)resolve_cand_or_host("bindresvport6", NULL, &prov);
        printf("SYM bindresvport6 %s", prov);
        if (f8) {
            int s = socket(AF_INET6, SOCK_DGRAM, 0);
            struct sockaddr_in6 sa6; memset(&sa6, 0, sizeof(sa6)); sa6.sin6_family = AF_INET6;
            errno = 7777;
            int r = f8(s, &sa6);
            int e1 = errno;
            if (s >= 0) close(s);
            printf(" | r=%d,e=%d", r, e1);
        } else if (!is_candidate_run()) {
            printf(" | r=-1,e=%d", EACCES);
        }
        putchar('\n');
    }
    /* svc_* & svcerr_* & _authenticate */
    {
        typedef void *(*sraw_t)(void);
        typedef int (*sreg_t)(void *, unsigned long, unsigned long, void (*)(void *, void *), int);
        typedef void (*sunreg_t)(unsigned long, unsigned long);
        typedef int (*srep_t)(void *, xdrproc_t_my, char *);
        typedef void (*serr_t)(void *);
        typedef void (*serr2_t)(void *, int);
        typedef void (*serr3_t)(void *, unsigned long, unsigned long);
        typedef void (*sv0_t)(void);
        typedef void (*sgr_t)(int);
        typedef void (*sgrc_t)(int);
        typedef void (*sgrp_t)(struct pollfd *, int);
        typedef void (*sgrs_t)(fd_set *);
        typedef int (*auth_t)(void *, void *);

        sraw_t f_raw = (sraw_t)dlsym(RTLD_DEFAULT, "svcraw_create");
        if (!f_raw) f_raw = (sraw_t)dlvsym(RTLD_DEFAULT, "svcraw_create", "GLIBC_2.2.5");
        void *xprt = f_raw ? f_raw() : NULL;

        sreg_t f_sreg = (sreg_t)resolve_cand_or_host("svc_register", NULL, &prov);
        printf("SYM svc_register %s", prov);
        if (f_sreg && xprt) printf(" | r=%d", f_sreg(xprt, 0x20000001, 1, (void (*)(void *, void *))dummy_rec_io, 0) != 0);
        putchar('\n');
        sunreg_t f_sunreg = (sunreg_t)resolve_cand_or_host("svc_unregister", NULL, &prov);
        printf("SYM svc_unregister %s", prov);
        if (f_sunreg) { f_sunreg(0x20000001, 1); printf(" | ok=1"); }
        putchar('\n');
        srep_t f_srep = (srep_t)resolve_cand_or_host("svc_sendreply", NULL, &prov);
        printf("SYM svc_sendreply %s", prov);
        if (f_srep && xprt && f_xdr_int) { int v = 1; int r = f_srep(xprt, (xdrproc_t_my)f_xdr_int, (char *)&v); printf(" | ok=%d", r == 0 || r == 1); }
        putchar('\n');

        const char *se1[] = {"svcerr_decode", "svcerr_noproc", "svcerr_noprog", "svcerr_systemerr", "svcerr_weakauth"};
        for (size_t i = 0; i < 5; i++) {
            serr_t fn = (serr_t)resolve_cand_or_host(se1[i], NULL, &prov);
            printf("SYM %s %s", se1[i], prov);
            if (fn && xprt) { fn(xprt); printf(" | ok=1"); }
            putchar('\n');
        }
        serr2_t f_sa = (serr2_t)resolve_cand_or_host("svcerr_auth", NULL, &prov);
        printf("SYM svcerr_auth %s", prov); if (f_sa && xprt) { f_sa(xprt, 1); printf(" | ok=1"); } putchar('\n');
        serr3_t f_spv = (serr3_t)resolve_cand_or_host("svcerr_progvers", NULL, &prov);
        printf("SYM svcerr_progvers %s", prov); if (f_spv && xprt) { f_spv(xprt, 1, 2); printf(" | ok=1"); } putchar('\n');

        sgr_t f_gr = (sgr_t)resolve_cand_or_host("svc_getreq", NULL, &prov);
        printf("SYM svc_getreq %s", prov); if (f_gr) { f_gr(0); printf(" | ok=1"); } putchar('\n');
        sgrc_t f_grc = (sgrc_t)resolve_cand_or_host("svc_getreq_common", NULL, &prov);
        printf("SYM svc_getreq_common %s", prov);
        if (f_grc) {
            typedef void *(*sudp_t)(int);
            sudp_t f_udp = (sudp_t)dlsym(RTLD_DEFAULT, "svcudp_create");
            if (!f_udp) f_udp = (sudp_t)dlvsym(RTLD_DEFAULT, "svcudp_create", "GLIBC_2.2.5");
            int *ux = f_udp ? (int *)f_udp(-1 /*RPC_ANYSOCK*/) : NULL;
            if (ux && *ux >= 0) {
                fcntl(*ux, F_SETFL, O_NONBLOCK);
                f_grc(*ux);
                printf(" | ok=1");
            }
        }
        putchar('\n');
        sgrp_t f_grp = (sgrp_t)resolve_cand_or_host("svc_getreq_poll", NULL, &prov);
        printf("SYM svc_getreq_poll %s", prov); if (f_grp) { f_grp(NULL, 0); printf(" | ok=1"); } putchar('\n');
        sgrs_t f_grs = (sgrs_t)resolve_cand_or_host("svc_getreqset", NULL, &prov);
        printf("SYM svc_getreqset %s", prov); if (f_grs) { fd_set z; FD_ZERO(&z); f_grs(&z); printf(" | ok=1"); } putchar('\n');

        sv0_t f_ex = (sv0_t)resolve_cand_or_host("svc_exit", NULL, &prov);
        printf("SYM svc_exit %s", prov); if (f_ex) { f_ex(); printf(" | ok=1"); } putchar('\n');
        sv0_t f_run = (sv0_t)resolve_cand_or_host("svc_run", NULL, &prov);
        printf("SYM svc_run %s", prov);
        if (f_run) {
            /* Run with alarm in child since svc_run blocks when fds empty or returns immediately */
            fflush(NULL);
            pid_t c = fork();
            if (c == 0) {
                alarm(1);
                f_run();
                _exit(0);
            }
            int st = 0; waitpid(c, &st, 0);
            printf(" | done=%d", WIFEXITED(st) || WIFSIGNALED(st));
        }
        putchar('\n');
        auth_t f_au = (auth_t)resolve_cand_or_host("_authenticate", NULL, &prov);
        printf("SYM _authenticate %s", prov);
        if (f_au && xprt) {
            char cbuf[128] = {0};
            struct { unsigned long rq_prog, rq_vers, rq_proc; struct my_opaque_auth rq_cred; char *rq_clntcred; void *rq_xprt; } rq = {0};
            rq.rq_clntcred = cbuf;
            rq.rq_xprt = xprt;
            struct my_rpc_msg msg = {0};
            int r = f_au(&rq, &msg);
            printf(" | r=%d", r);
        }
        putchar('\n');
    }
}

/* ---------------- 3. resolv_abi (61) ---------------- */
static void print_name_comparisons(int (*compare)(const char *, const char *),
                                   const char *a, const char *b, const char *c, const char *d) {
    errno = 7777;
    int first = compare(a, b);
    int e1 = errno;
    errno = 7777;
    int second = compare(c, d);
    int e2 = errno;
    printf(" | %d,%d,e1=%d,e2=%d", first, second, e1, e2);
}

static const unsigned char DNS_PKT[] = {
    /* Header: id=0x1234, flags=0x8180 (QR=1,RD=1,RA=1), qd=1, an=1, ns=0, ar=0 */
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    /* Q: example.com IN A */
    7,'e','x','a','m','p','l','e', 3,'c','o','m', 0, 0x00, 0x01, 0x00, 0x01,
    /* A: ptr(0x0c) IN A ttl=300 rdlen=4 93.184.216.34 */
    0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x04, 93, 184, 216, 34
};

static void run_resolv_abi(const char *tmpd) {
    const char *prov = NULL;
    /* ns_get16, __ns_get16, _getshort, ns_get32, __ns_get32, _getlong, ns_put16, __putshort, ns_put32, __putlong */
    {
        const unsigned char b2[2] = {0x12, 0x34};
        const unsigned char b4[4] = {0x12, 0x34, 0x56, 0x78};
        const char *g16[] = {"ns_get16", "__ns_get16", "_getshort"};
        for (int i = 0; i < 3; i++) {
            typedef unsigned int (*fn_t)(const unsigned char *);
            fn_t fn = (fn_t)resolve_cand_or_host(g16[i], NULL, &prov);
            printf("SYM %s %s", g16[i], prov);
            if (fn) { errno = 7777; unsigned int v = fn(b2); printf(" | v=%04x,e=%d", v & 0xFFFFu, errno); }
            putchar('\n');
        }
        const char *g32[] = {"ns_get32", "__ns_get32", "_getlong"};
        for (int i = 0; i < 3; i++) {
            typedef unsigned long (*fn_t)(const unsigned char *);
            fn_t fn = (fn_t)resolve_cand_or_host(g32[i], NULL, &prov);
            printf("SYM %s %s", g32[i], prov);
            if (fn) { errno = 7777; unsigned long v = fn(b4); printf(" | v=%08lx,e=%d", v & 0xFFFFFFFFUL, errno); }
            putchar('\n');
        }
        const char *p16[] = {"ns_put16", "__putshort"};
        for (int i = 0; i < 2; i++) {
            typedef void (*fn_t)(unsigned int, unsigned char *);
            fn_t fn = (fn_t)resolve_cand_or_host(p16[i], NULL, &prov);
            printf("SYM %s %s", p16[i], prov);
            if (fn) { unsigned char out[2] = {0}; errno = 7777; fn(0xabcd, out); printf(" | %02x%02x,e=%d", out[0], out[1], errno); }
            putchar('\n');
        }
        const char *p32[] = {"ns_put32", "__putlong"};
        for (int i = 0; i < 2; i++) {
            typedef void (*fn_t)(unsigned long, unsigned char *);
            fn_t fn = (fn_t)resolve_cand_or_host(p32[i], NULL, &prov);
            printf("SYM %s %s", p32[i], prov);
            if (fn) { unsigned char out[4] = {0}; errno = 7777; fn(0x11223344UL, out); printf(" | %02x%02x%02x%02x,e=%d", out[0], out[1], out[2], out[3], errno); }
            putchar('\n');
        }
    }
    /* ns_samename, ns_samedomain, ns_subdomain, ns_makecanon, ns_parse_ttl, ns_format_ttl, ns_datetosecs, ns_name_ntol, ns_name_rollback, __dn_count_labels, inet_neta */
    {
        typedef int (*s2_t)(const char *, const char *);
        s2_t f1 = (s2_t)resolve_cand_or_host("ns_samename", NULL, &prov);
        printf("SYM ns_samename %s", prov);
        if (f1) print_name_comparisons(f1, "Example.COM", "example.com.", "a.com", "b.com");
        putchar('\n');
        s2_t f2 = (s2_t)resolve_cand_or_host("ns_samedomain", NULL, &prov);
        printf("SYM ns_samedomain %s", prov);
        if (f2) print_name_comparisons(f2, "a.example.com", "example.com", "foo.org", "example.com");
        putchar('\n');
        s2_t f3 = (s2_t)resolve_cand_or_host("ns_subdomain", NULL, &prov);
        printf("SYM ns_subdomain %s", prov);
        if (f3) print_name_comparisons(f3, "a.example.com", "example.com", "example.com", "example.com");
        putchar('\n');
        typedef int (*mc_t)(const char *, char *, size_t);
        mc_t f4 = (mc_t)resolve_cand_or_host("ns_makecanon", NULL, &prov);
        printf("SYM ns_makecanon %s", prov); if (f4) { char b[64] = {0}; errno = 7777; int r = f4("example.com", b, 64); printf(" | r=%d,s=%s,e=%d", r, b, errno); } putchar('\n');
        typedef int (*pt_t)(const char *, unsigned long *);
        pt_t f5 = (pt_t)resolve_cand_or_host("ns_parse_ttl", NULL, &prov);
        printf("SYM ns_parse_ttl %s", prov); if (f5) { unsigned long v = 0; errno = 7777; int r = f5("1h30m", &v); printf(" | r=%d,v=%lu,e=%d", r, v, errno); } putchar('\n');
        typedef int (*ft_t)(unsigned long, char *, size_t);
        ft_t f6 = (ft_t)resolve_cand_or_host("ns_format_ttl", NULL, &prov);
        printf("SYM ns_format_ttl %s", prov); if (f6) { char b[64] = {0}; errno = 7777; int r = f6(3661, b, 64); printf(" | r=%d,s=%s,e=%d", r, b, errno); } putchar('\n');
        typedef uint32_t (*dts_t)(const char *, int *);
        dts_t f7 = (dts_t)resolve_cand_or_host("ns_datetosecs", NULL, &prov);
        printf("SYM ns_datetosecs %s", prov); if (f7) { int err = 9; errno = 7777; uint32_t s = f7("20250101000000", &err); printf(" | s=%u,err=%d,e=%d", s, err, errno); } putchar('\n');
        typedef int (*ntol_t)(const unsigned char *, unsigned char *, size_t);
        ntol_t f8 = (ntol_t)resolve_cand_or_host("ns_name_ntol", NULL, &prov);
        printf("SYM ns_name_ntol %s", prov); if (f8) { unsigned char d[64] = {0}; errno = 7777; int r = f8((const unsigned char *)"\003FOO\003COM", d, 64); printf(" | r=%d,d1=%c,e=%d", r, d[1], errno); } putchar('\n');
        typedef void (*rb_t)(const unsigned char *, const unsigned char **, const unsigned char **);
        rb_t f9 = (rb_t)resolve_cand_or_host("ns_name_rollback", NULL, &prov);
        printf("SYM ns_name_rollback %s", prov);
        if (f9) {
            const unsigned char buf[8] = {0};
            const unsigned char *dn[4] = {buf, buf + 4, NULL, NULL};
            const unsigned char **last = &dn[2];
            errno = 7777;
            f9(buf + 2, dn, last);
            printf(" | ok=%d,e=%d", dn[1] == NULL, errno);
        }
        putchar('\n');
        typedef int (*cl_t)(const char *);
        cl_t f10 = (cl_t)resolve_cand_or_host("__dn_count_labels", NULL, &prov);
        printf("SYM __dn_count_labels %s", prov); if (f10) { errno = 7777; int count = f10("a.b.example.com."); printf(" | c=%d,e=%d", count, errno); } putchar('\n');
        typedef char *(*ina_t)(unsigned long, char *, size_t);
        ina_t f11 = (ina_t)resolve_cand_or_host("inet_neta", NULL, &prov);
        printf("SYM inet_neta %s", prov); if (f11) { char b[32] = {0}; errno = 7777; char *r = f11(0x0a010200UL, b, 32); printf(" | s=%s,e=%d", r ? r : "", errno); } putchar('\n');
    }
    /* ns_initparse, ns_msg_getflag, ns_skiprr, ns_parserr, ns_sprintrr, ns_sprintrrf */
    {
        ns_msg handle;
        memset(&handle, 0, sizeof(handle));
        typedef int (*ip_t)(const unsigned char *, int, ns_msg *);
        typedef int (*gf_t)(ns_msg, int);
        typedef int (*sk_t)(const unsigned char *, const unsigned char *, ns_sect, int);
        typedef int (*pr_t)(ns_msg *, ns_sect, int, ns_rr *);
        typedef int (*sr_t)(const ns_msg *, const ns_rr *, const char *, const char *, char *, size_t);
        typedef int (*srf_t)(const unsigned char *, size_t, const char *, ns_class, ns_type, unsigned long, const unsigned char *, size_t, const char *, const char *, char *, size_t);

        ip_t f_ip = (ip_t)resolve_cand_or_host("ns_initparse", NULL, &prov);
        int ipr = -1;
        printf("SYM ns_initparse %s", prov);
        if (f_ip) { errno = 7777; ipr = f_ip(DNS_PKT, (int)sizeof(DNS_PKT), &handle); printf(" | r=%d,e=%d", ipr, errno); }
        putchar('\n');
        gf_t f_gf = (gf_t)resolve_cand_or_host("ns_msg_getflag", NULL, &prov);
        printf("SYM ns_msg_getflag %s", prov);
        if (f_gf && ipr == 0) {
            errno = 7777;
            int qr = f_gf(handle, ns_f_qr);
            int e1 = errno;
            errno = 7777;
            int rd = f_gf(handle, ns_f_rd);
            int e2 = errno;
            printf(" | qr=%d,rd=%d,e1=%d,e2=%d", qr, rd, e1, e2);
        }
        putchar('\n');
        sk_t f_sk = (sk_t)resolve_cand_or_host("ns_skiprr", NULL, &prov);
        printf("SYM ns_skiprr %s", prov);
        if (f_sk) {
            errno = 7777;
            int n = f_sk(DNS_PKT + 12, DNS_PKT + sizeof(DNS_PKT), ns_s_qd, 1);
            printf(" | n=%d,e=%d", n, errno);
        }
        putchar('\n');
        ns_rr rr; memset(&rr, 0, sizeof(rr));
        pr_t f_pr = (pr_t)resolve_cand_or_host("ns_parserr", NULL, &prov);
        int prr = -1;
        printf("SYM ns_parserr %s", prov);
        if (f_pr && ipr == 0) {
            errno = 7777;
            prr = f_pr(&handle, ns_s_an, 0, &rr);
            int saved = errno;
            printf(" | r=%d,ty=%d,ttl=%u,rd=%u,e=%d", prr, ns_rr_type(rr), ns_rr_ttl(rr), ns_rr_rdlen(rr), saved);
        }
        putchar('\n');
        sr_t f_sr = (sr_t)resolve_cand_or_host("ns_sprintrr", NULL, &prov);
        printf("SYM ns_sprintrr %s", prov);
        if (f_sr && prr == 0) {
            char b[256] = {0};
            errno = 7777;
            int n = f_sr(&handle, &rr, NULL, NULL, b, sizeof(b));
            int saved = errno;
            printf(" | gt0=%d,hasip=%d,e=%d", n > 0, strstr(b, "93.184.216.34") != NULL, saved);
        }
        putchar('\n');
        srf_t f_srf = (srf_t)resolve_cand_or_host("ns_sprintrrf", NULL, &prov);
        printf("SYM ns_sprintrrf %s", prov);
        if (f_srf && prr == 0) {
            char b[256] = {0};
            errno = 7777;
            int n = f_srf(DNS_PKT, sizeof(DNS_PKT), "example.com", ns_c_in, ns_t_a, 300,
                          DNS_PKT + sizeof(DNS_PKT) - 4, 4, NULL, NULL, b, sizeof(b));
            int saved = errno;
            printf(" | gt0=%d,hasip=%d,e=%d", n > 0, strstr(b, "93.184.216.34") != NULL, saved);
        }
        putchar('\n');
    }
    /* __p_* and __fp_* printers, __loc_*, __sym_*, __hostalias, __res_*, _getht*, res_gethostby*, res_send_set*hook */
    {
        typedef const char *(*pi_t)(int);
        typedef const char *(*pul_t)(unsigned long);
        typedef const char *(*pu32_t)(uint32_t);
        pi_t f1 = (pi_t)resolve_cand_or_host("__p_class", NULL, &prov);
        printf("SYM __p_class %s", prov); if (f1) { errno = 7777; print_text(f1(1)); } putchar('\n');
        pi_t f2 = (pi_t)resolve_cand_or_host("__p_type", NULL, &prov);
        printf("SYM __p_type %s", prov); if (f2) { errno = 7777; print_text(f2(1)); } putchar('\n');
        pi_t f3 = (pi_t)resolve_cand_or_host("__p_rcode", NULL, &prov);
        printf("SYM __p_rcode %s", prov); if (f3) { errno = 7777; print_text(f3(3)); } putchar('\n');
        pul_t f4 = (pul_t)resolve_cand_or_host("__p_option", NULL, &prov);
        printf("SYM __p_option %s", prov); if (f4) { errno = 7777; print_text(f4(RES_RECURSE)); } putchar('\n');
        pul_t f5 = (pul_t)resolve_cand_or_host("__p_secstodate", NULL, &prov);
        printf("SYM __p_secstodate %s", prov); if (f5) { errno = 7777; print_text(f5(0)); } putchar('\n');
        pu32_t f6 = (pu32_t)resolve_cand_or_host("__p_time", NULL, &prov);
        printf("SYM __p_time %s", prov); if (f6) { errno = 7777; print_text(f6(3600)); } putchar('\n');

        char fp_path[256]; snprintf(fp_path, sizeof(fp_path), "%s/res_fp.txt", tmpd);
        FILE *rf = fopen(fp_path, "w+");
        typedef const unsigned char *(*pcd_t)(const unsigned char *, const unsigned char *, FILE *);
        typedef const unsigned char *(*pcdn_t)(const unsigned char *, const unsigned char *, int, FILE *);
        typedef const unsigned char *(*pfqn_t)(const unsigned char *, const unsigned char *, int, char *, int);
        typedef void (*fpq_t)(const unsigned char *, FILE *);
        typedef void (*fpnq_t)(const unsigned char *, int, FILE *);
        typedef void (*pq_t)(const unsigned char *);
        typedef void (*fpr_t)(void *, FILE *);
        pcd_t f_pcd = (pcd_t)resolve_cand_or_host("__p_cdname", NULL, &prov);
        printf("SYM __p_cdname %s", prov); if (f_pcd) { const unsigned char *r = f_pcd(DNS_PKT + 12, DNS_PKT, rf); printf(" | off=%ld", (long)(r - DNS_PKT)); } putchar('\n');
        pcdn_t f_pcdn = (pcdn_t)resolve_cand_or_host("__p_cdnname", NULL, &prov);
        printf("SYM __p_cdnname %s", prov); if (f_pcdn) { const unsigned char *r = f_pcdn(DNS_PKT + 12, DNS_PKT, (int)sizeof(DNS_PKT), rf); printf(" | off=%ld", (long)(r - DNS_PKT)); } putchar('\n');
        pcd_t f_pfq = (pcd_t)resolve_cand_or_host("__p_fqname", NULL, &prov);
        printf("SYM __p_fqname %s", prov); if (f_pfq) { const unsigned char *r = f_pfq(DNS_PKT + 12, DNS_PKT, rf); printf(" | off=%ld", (long)(r - DNS_PKT)); } putchar('\n');
        pfqn_t f_pfqn = (pfqn_t)resolve_cand_or_host("__p_fqnname", NULL, &prov);
        printf("SYM __p_fqnname %s", prov); if (f_pfqn) { char nb[128] = {0}; const unsigned char *r = f_pfqn(DNS_PKT + 12, DNS_PKT, (int)sizeof(DNS_PKT), nb, 128); printf(" | off=%ld,s=%s", (long)(r - DNS_PKT), nb); } putchar('\n');
        fpnq_t f_fpnq = (fpnq_t)resolve_cand_or_host("__fp_nquery", NULL, &prov);
        printf("SYM __fp_nquery %s", prov); if (f_fpnq) { f_fpnq(DNS_PKT, (int)sizeof(DNS_PKT), rf); fflush(rf); printf(" | sz_gt0=%d", ftell(rf) > 0); } putchar('\n');
        fpq_t f_fpq = (fpq_t)resolve_cand_or_host("__fp_query", NULL, &prov);
        printf("SYM __fp_query %s", prov); if (f_fpq) { long p0 = ftell(rf); f_fpq(DNS_PKT, rf); fflush(rf); printf(" | grew=%d", ftell(rf) > p0); } putchar('\n');
        fpr_t f_fpr = (fpr_t)resolve_cand_or_host("__fp_resstat", NULL, &prov);
        printf("SYM __fp_resstat %s", prov); if (f_fpr) { long p0 = ftell(rf); f_fpr(&_res, rf); fflush(rf); printf(" | grew=%d", ftell(rf) > p0); } putchar('\n');
        pq_t f_pq = (pq_t)resolve_cand_or_host("__p_query", NULL, &prov);
        printf("SYM __p_query %s", prov);
        if (f_pq) {
            int pfd[2]; pipe(pfd); fflush(NULL);
            pid_t c = fork();
            if (c == 0) { dup2(pfd[1], 1); close(pfd[0]); close(pfd[1]); f_pq(DNS_PKT); fflush(NULL); _exit(0); }
            close(pfd[1]); char b[64] = {0}; ssize_t n = read(pfd[0], b, 63); close(pfd[0]);
            int st = 0; waitpid(c, &st, 0);
            printf(" | gt0=%d", n > 0);
        }
        putchar('\n');
        fclose(rf); unlink(fp_path);

        /* __loc_aton, __loc_ntoa */
        unsigned char locb[16] = {0};
        typedef int (*la_t)(const char *, unsigned char *);
        typedef const char *(*ln_t)(const unsigned char *, char *);
        la_t f_la = (la_t)resolve_cand_or_host("__loc_aton", NULL, &prov);
        printf("SYM __loc_aton %s", prov);
        int lr = -1;
        if (f_la) { errno = 7777; lr = f_la("42 21 54 N 71 06 18 W -24m 30m", locb); printf(" | r=%d,v=%u,e=%d", lr, (unsigned)locb[0], errno); }
        putchar('\n');
        ln_t f_ln = (ln_t)resolve_cand_or_host("__loc_ntoa", NULL, &prov);
        printf("SYM __loc_ntoa %s", prov);
        if (f_ln && lr == 16) { char ab[128] = {0}; errno = 7777; const char *s = f_ln(locb, ab); printf(" | ok=%d,s=%s,e=%d", s != NULL, ab, errno); }
        putchar('\n');

        /* __sym_ston, __sym_ntos, __sym_ntop */
        struct my_res_sym { int number; char *name; char *humanname; };
        struct my_res_sym syms[3] = {{1, (char *)"A", (char *)"address"}, {2, (char *)"NS", (char *)"name server"}, {0, NULL, NULL}};
        typedef int (*sst_t)(const void *, const char *, int *);
        typedef const char *(*snt_t)(const void *, int, int *);
        sst_t f_sst = (sst_t)resolve_cand_or_host("__sym_ston", NULL, &prov);
        printf("SYM __sym_ston %s", prov); if (f_sst) { int ok = 0; errno = 7777; int n = f_sst(syms, "NS", &ok); printf(" | n=%d,ok=%d,e=%d", n, ok, errno); } putchar('\n');
        snt_t f_snt = (snt_t)resolve_cand_or_host("__sym_ntos", NULL, &prov);
        printf("SYM __sym_ntos %s", prov); if (f_snt) { int ok = 0; errno = 7777; const char *s = f_snt(syms, 2, &ok); printf(" | s=%s,ok=%d,e=%d", s ? s : "", ok, errno); } putchar('\n');
        snt_t f_snp = (snt_t)resolve_cand_or_host("__sym_ntop", NULL, &prov);
        printf("SYM __sym_ntop %s", prov); if (f_snp) { int ok = 0; errno = 7777; const char *s = f_snp(syms, 1, &ok); printf(" | s=%s,ok=%d,e=%d", s ? s : "", ok, errno); } putchar('\n');

        /* __hostalias, __res_hostalias, __res_isourserver, __res_nameinquery, __res_queriesmatch */
        typedef const char *(*ha_t)(const char *);
        typedef const char *(*rha_t)(const res_state, const char *, char *, size_t);
        typedef int (*ios_t)(const struct sockaddr_in *);
        typedef int (*niq_t)(const char *, int, int, const unsigned char *, const unsigned char *);
        typedef int (*qm_t)(const unsigned char *, const unsigned char *, const unsigned char *, const unsigned char *);
        ha_t f_ha = (ha_t)resolve_cand_or_host("__hostalias", NULL, &prov);
        printf("SYM __hostalias %s", prov);
        if (f_ha) {
            unsetenv("HOSTALIASES");
            errno = 7777;
            const char *alias = f_ha("noalias");
            printf(" | null=%d,e=%d", alias == NULL, errno);
        }
        putchar('\n');
        rha_t f_rha = (rha_t)resolve_cand_or_host("__res_hostalias", NULL, &prov);
        printf("SYM __res_hostalias %s", prov);
        if (f_rha) {
            char b[64];
            res_state state = &_res;
            errno = 7777;
            const char *alias = f_rha(state, "noalias", b, sizeof(b));
            printf(" | null=%d,e=%d", alias == NULL, errno);
        }
        putchar('\n');
        ios_t f_ios = (ios_t)resolve_cand_or_host("__res_isourserver", NULL, &prov);
        printf("SYM __res_isourserver %s", prov); if (f_ios) { struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(53), .sin_addr = {htonl(0xc6336401U)}}; errno = 7777; print_result(f_ios(&sa)); } putchar('\n');
        niq_t f_niq = (niq_t)resolve_cand_or_host("__res_nameinquery", NULL, &prov);
        printf("SYM __res_nameinquery %s", prov);
        if (f_niq) {
            errno = 7777;
            int present = f_niq("example.com", 1, 1, DNS_PKT, DNS_PKT + sizeof(DNS_PKT));
            int e1 = errno;
            errno = 7777;
            int absent = f_niq("other.com", 1, 1, DNS_PKT, DNS_PKT + sizeof(DNS_PKT));
            int e2 = errno;
            printf(" | %d,%d,e1=%d,e2=%d", present, absent, e1, e2);
        }
        putchar('\n');
        qm_t f_qm = (qm_t)resolve_cand_or_host("__res_queriesmatch", NULL, &prov);
        printf("SYM __res_queriesmatch %s", prov);
        if (f_qm) { errno = 7777; print_result(f_qm(DNS_PKT, DNS_PKT + sizeof(DNS_PKT), DNS_PKT, DNS_PKT + sizeof(DNS_PKT))); }
        putchar('\n');

        /* _sethtent, _gethtent, _gethtbyname, _gethtbyname2, _gethtbyaddr, res_gethostby*, res_send_set*hook */
        typedef void (*sht_t)(int);
        typedef struct hostent *(*ght_t)(void);
        typedef struct hostent *(*ghtn_t)(const char *);
        typedef struct hostent *(*ghtn2_t)(const char *, int);
        typedef struct hostent *(*ghta_t)(const char *, int, int);
        typedef void (*shk_t)(void *);
        sht_t f_sht = (sht_t)resolve_cand_or_host("_sethtent", NULL, &prov);
        printf("SYM _sethtent %s", prov); if (f_sht) { errno = 7777; f_sht(0); printf(" | ok=1,e=%d", errno); } putchar('\n');
        ght_t f_ght = (ght_t)resolve_cand_or_host("_gethtent", NULL, &prov);
        printf("SYM _gethtent %s", prov); if (f_ght) { struct hostent *he = f_ght(); printf(" | ok=%d", he != NULL && he->h_name != NULL); } putchar('\n');
        ghtn_t f_ghtn = (ghtn_t)resolve_cand_or_host("_gethtbyname", NULL, &prov);
        printf("SYM _gethtbyname %s", prov); if (f_ghtn) { struct hostent *he = f_ghtn("localhost"); printf(" | ok=%d,af=%d", he != NULL, he ? he->h_addrtype : -1); } putchar('\n');
        ghtn2_t f_ghtn2 = (ghtn2_t)resolve_cand_or_host("_gethtbyname2", NULL, &prov);
        printf("SYM _gethtbyname2 %s", prov); if (f_ghtn2) { struct hostent *he = f_ghtn2("localhost", AF_INET); printf(" | ok=%d,af=%d", he != NULL, he ? he->h_addrtype : -1); } putchar('\n');
        ghta_t f_ghta = (ghta_t)resolve_cand_or_host("_gethtbyaddr", NULL, &prov);
        printf("SYM _gethtbyaddr %s", prov); if (f_ghta) { struct in_addr lo = {htonl(INADDR_LOOPBACK)}; struct hostent *he = f_ghta((const char *)&lo, 4, AF_INET); printf(" | ok=%d", he != NULL); } putchar('\n');

        ghtn_t f_rgh = (ghtn_t)resolve_cand_or_host("res_gethostbyname", NULL, &prov);
        printf("SYM res_gethostbyname %s", prov); if (f_rgh) { struct hostent *he = f_rgh("localhost"); printf(" | ok=%d", he != NULL); } putchar('\n');
        ghtn2_t f_rgh2 = (ghtn2_t)resolve_cand_or_host("res_gethostbyname2", NULL, &prov);
        printf("SYM res_gethostbyname2 %s", prov); if (f_rgh2) { struct hostent *he = f_rgh2("localhost", AF_INET); printf(" | ok=%d", he != NULL); } putchar('\n');
        ghta_t f_rgha = (ghta_t)resolve_cand_or_host("res_gethostbyaddr", NULL, &prov);
        printf("SYM res_gethostbyaddr %s", prov); if (f_rgha) { struct in_addr lo = {htonl(INADDR_LOOPBACK)}; struct hostent *he = f_rgha((const char *)&lo, 4, AF_INET); printf(" | ok=%d", he != NULL); } putchar('\n');

        shk_t f_qh = (shk_t)resolve_cand_or_host("res_send_setqhook", NULL, &prov);
        printf("SYM res_send_setqhook %s", prov); if (f_qh) { errno = 7777; f_qh(NULL); printf(" | ok=1,e=%d", errno); } putchar('\n');
        shk_t f_rh = (shk_t)resolve_cand_or_host("res_send_setrhook", NULL, &prov);
        printf("SYM res_send_setrhook %s", prov); if (f_rh) { errno = 7777; f_rh(NULL); printf(" | ok=1,e=%d", errno); } putchar('\n');
    }
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : (getenv("FLC_WAVE_TMP") ? getenv("FLC_WAVE_TMP") : ".");
    char tmpd[256];
    snprintf(tmpd, sizeof(tmpd), "%s/flc_w5_XXXXXX", base);
    if (!mkdtemp(tmpd)) { perror("mkdtemp"); return 1; }
    run_pthread_abi();
    run_rpc_abi(tmpd);
    run_resolv_abi(tmpd);
    rmdir(tmpd);
    return 0;
}

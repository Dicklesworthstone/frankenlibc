#define _GNU_SOURCE
#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <langinfo.h>
#include <libintl.h>
#include <locale.h>
#include <malloc.h>
#include <math.h>
#include <mntent.h>
#include <netdb.h>
#include <netinet/in.h>
#include <obstack.h>
#include <printf.h>
#include <pthread.h>
#include <resolv.h>
#include <sched.h>
#include <search.h>
#include <shadow.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/ipc.h>
#include <sys/klog.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/timeb.h>
#include <sys/times.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>
#include <wchar.h>
#include <wctype.h>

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

static void *resolve_sym(const char *sym, const char *host_alias, const char **prov_out) {
    void *p = dlsym(RTLD_DEFAULT, sym);
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.2.5");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.3");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.3.2");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.3.4");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.4");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_PRIVATE");
    if (p) {
        *prov_out = prov_of(p);
        return p;
    }
    if (!is_candidate_run() && host_alias) {
        void *hp = dlsym(RTLD_DEFAULT, host_alias);
        if (!hp) hp = dlvsym(RTLD_DEFAULT, host_alias, "GLIBC_2.2.5");
        if (hp) {
            static char ab[128];
            snprintf(ab, sizeof(ab), "HOST_ALIAS:%s", host_alias);
            *prov_out = ab;
            return hp;
        }
    }
    *prov_out = is_candidate_run() ? "MISSING" : "SPEC_ORACLE";
    return NULL;
}

static int call_vsscanf(int (*fn)(const char *, const char *, va_list), const char *s, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = fn(s, fmt, ap); va_end(ap); return r;
}
static int call_ob_vprintf_chk(int (*fn)(struct obstack *, int, const char *, va_list), struct obstack *ob, int fl, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = fn(ob, fl, fmt, ap); va_end(ap); return r;
}
static void *ob_chunk_alloc(size_t n) { return malloc(n); }
static void ob_chunk_free(void *p) { free(p); }
static void *ob_chunk_alloc1(void *arg, size_t n) { (void)arg; return malloc(n); }
static void ob_chunk_free1(void *arg, void *p) { (void)arg; free(p); }

static int cmp_i(const void *a, const void *b) {
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}
static int g_tw_sum = 0;
static void tw_act(const void *nodep, VISIT w, int d) {
    (void)d;
    if (w == postorder || w == leaf) g_tw_sum += **(int *const *)nodep;
}
static void twr_act(const void *nodep, VISIT w, void *cl) {
    if (w == postorder || w == leaf) g_tw_sum += (**(int *const *)nodep) * (*(int *)cl);
}
static void dummy_atfork(void) {}
static volatile int g_sv_sig = 0;
static void sv_h(int s) { g_sv_sig = s; }

static void run_locale_ctype_stdio_obstack(const char *tmpd) {
    const char *prov = NULL;
    locale_t cloc = newlocale(LC_ALL_MASK, "C", (locale_t)0);

    /* gettext, locale, ctype/wctype, mbr, strptime_l, wcswcs (18) */
    {
        typedef char *(*dg_t)(const char *, const char *);
        typedef char *(*dcg_t)(const char *, const char *, int);
        dg_t f1 = (dg_t)resolve_sym("__dgettext", NULL, &prov);
        printf("SYM __dgettext %s", prov); if (f1) { errno = 7777; printf(" | s=%s,e=%d", f1("flc_none", "hello"), errno); } putchar('\n');
        dcg_t f2 = (dcg_t)resolve_sym("__dcgettext", NULL, &prov);
        printf("SYM __dcgettext %s", prov); if (f2) { errno = 7777; printf(" | s=%s,e=%d", f2("flc_none", "world", LC_MESSAGES), errno); } putchar('\n');

        typedef locale_t (*dl_t)(locale_t);
        typedef void (*fl_t)(locale_t);
        dl_t f_dup = (dl_t)resolve_sym("__duplocale", NULL, &prov);
        fl_t f_fre = (fl_t)resolve_sym("__freelocale", NULL, &prov);
        dl_t f_use = (dl_t)resolve_sym("__uselocale", NULL, &prov);
        locale_t d = f_dup ? f_dup(cloc) : (locale_t)0;
        printf("SYM __duplocale %s | ok=%d\n", prov, d != (locale_t)0);
        printf("SYM __uselocale %s", prov);
        if (f_use && d) { locale_t old = f_use(d); f_use(old); printf(" | ok=%d", old != (locale_t)0); }
        putchar('\n');
        printf("SYM __freelocale %s", prov);
        if (f_fre && d) { errno = 7777; f_fre(d); printf(" | ok=1,e=%d", errno); }
        putchar('\n');

        typedef char *(*nl_t)(nl_item, locale_t);
        nl_t f_nl = (nl_t)resolve_sym("__nl_langinfo_l", NULL, &prov);
        printf("SYM __nl_langinfo_l %s", prov); if (f_nl) { errno = 7777; printf(" | s=%s,e=%d", f_nl(DAY_1, cloc), errno); } putchar('\n');

        typedef int (*ic_t)(int, int);
        ic_t f_ic1 = (ic_t)resolve_sym("__isctype", NULL, &prov);
        printf("SYM __isctype %s", prov); if (f_ic1) { errno = 7777; printf(" | %d,%d,e=%d", f_ic1('5', _ISdigit) != 0, f_ic1('x', _ISdigit) != 0, errno); } putchar('\n');
        ic_t f_ic2 = (ic_t)resolve_sym("isctype", NULL, &prov);
        printf("SYM isctype %s", prov); if (f_ic2) { errno = 7777; printf(" | %d,%d,e=%d", f_ic2('A', _ISupper) != 0, f_ic2('a', _ISupper) != 0, errno); } putchar('\n');

        typedef int (*iwc_t)(wint_t, wctype_t);
        iwc_t f_iwc = (iwc_t)resolve_sym("__iswctype", NULL, &prov);
        printf("SYM __iswctype %s", prov); if (f_iwc) { wctype_t w = wctype("alpha"); errno = 7777; printf(" | %d,%d,e=%d", f_iwc(L'a', w) != 0, f_iwc(L'9', w) != 0, errno); } putchar('\n');

        typedef wint_t (*twc_t)(wint_t, wctrans_t);
        twc_t f_twc = (twc_t)resolve_sym("__towctrans", NULL, &prov);
        printf("SYM __towctrans %s", prov); if (f_twc) { wctrans_t tr = wctrans("toupper"); errno = 7777; printf(" | c=%d,e=%d", (int)f_twc(L'k', tr), errno); } putchar('\n');

        typedef wctrans_t (*wtrl_t)(const char *, locale_t);
        wtrl_t f_wtrl = (wtrl_t)resolve_sym("__wctrans_l", NULL, &prov);
        printf("SYM __wctrans_l %s", prov); if (f_wtrl) { errno = 7777; printf(" | nz=%d,e=%d", f_wtrl("tolower", cloc) != 0, errno); } putchar('\n');

        typedef wctype_t (*wtyl_t)(const char *, locale_t);
        wtyl_t f_wtyl = (wtyl_t)resolve_sym("__wctype_l", NULL, &prov);
        printf("SYM __wctype_l %s", prov); if (f_wtyl) { errno = 7777; printf(" | nz=%d,e=%d", f_wtyl("xdigit", cloc) != 0, errno); } putchar('\n');

        typedef int (*tl_t)(int);
        tl_t f_tl = (tl_t)resolve_sym("_tolower", NULL, &prov);
        printf("SYM _tolower %s", prov); if (f_tl) { errno = 7777; printf(" | c=%c,e=%d", f_tl('M'), errno); } putchar('\n');
        tl_t f_tu = (tl_t)resolve_sym("_toupper", NULL, &prov);
        printf("SYM _toupper %s", prov); if (f_tu) { errno = 7777; printf(" | c=%c,e=%d", f_tu('m'), errno); } putchar('\n');

        typedef size_t (*ml_t)(const char *, size_t, mbstate_t *);
        ml_t f_ml = (ml_t)resolve_sym("__mbrlen", NULL, &prov);
        printf("SYM __mbrlen %s", prov); if (f_ml) { mbstate_t st = {0}; errno = 7777; printf(" | n=%zu,e=%d", f_ml("abc", 3, &st), errno); } putchar('\n');
        typedef size_t (*mwc_t)(wchar_t *, const char *, size_t, mbstate_t *);
        mwc_t f_mwc = (mwc_t)resolve_sym("__mbrtowc", NULL, &prov);
        printf("SYM __mbrtowc %s", prov); if (f_mwc) { mbstate_t st = {0}; wchar_t wc = 0; errno = 7777; size_t n = f_mwc(&wc, "Z", 1, &st); printf(" | n=%zu,wc=%d,e=%d", n, (int)wc, errno); } putchar('\n');

        typedef char *(*stpl_t)(const char *, const char *, struct tm *, locale_t);
        stpl_t f_stpl = (stpl_t)resolve_sym("strptime_l", NULL, &prov);
        printf("SYM strptime_l %s", prov);
        if (f_stpl) { struct tm tm = {0}; errno = 7777; char *r = f_stpl("2025-07-04", "%Y-%m-%d", &tm, cloc); printf(" | ok=%d,%d-%d-%d,e=%d", r != NULL, tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, errno); }
        putchar('\n');

        typedef wchar_t *(*ww_t)(const wchar_t *, const wchar_t *);
        ww_t f_ww = (ww_t)resolve_sym("wcswcs", NULL, &prov);
        printf("SYM wcswcs %s", prov);
        if (f_ww) { const wchar_t *s = L"hello world"; errno = 7777; wchar_t *r = f_ww(s, L"wor"); printf(" | off=%ld,e=%d", r ? (long)(r - s) : -1L, errno); }
        putchar('\n');
    }

    /* stdio_ext + __vsscanf (10) */
    {
        char fp_p[256]; snprintf(fp_p, sizeof(fp_p), "%s/ext.dat", tmpd);
        FILE *fp = fopen(fp_p, "w+");
        fputs("abc", fp);
        typedef size_t (*sz_t)(FILE *);
        typedef int (*in_t)(FILE *);
        typedef void (*vd_t)(FILE *);
        typedef int (*sl_t)(FILE *, int);
        sz_t f_bs = (sz_t)resolve_sym("__fbufsize", NULL, &prov);
        printf("SYM __fbufsize %s", prov); if (f_bs) { errno = 7777; printf(" | gt0=%d,e=%d", f_bs(fp) > 0, errno); } putchar('\n');
        in_t f_lbf = (in_t)resolve_sym("__flbf", NULL, &prov);
        printf("SYM __flbf %s", prov); if (f_lbf) { errno = 7777; printf(" | v=%d,e=%d", f_lbf(fp) != 0, errno); } putchar('\n');
        sz_t f_pend = (sz_t)resolve_sym("__fpending", NULL, &prov);
        printf("SYM __fpending %s", prov); if (f_pend) { errno = 7777; printf(" | n=%zu,e=%d", f_pend(fp), errno); } putchar('\n');
        in_t f_rd = (in_t)resolve_sym("__freadable", NULL, &prov);
        printf("SYM __freadable %s", prov); if (f_rd) { errno = 7777; printf(" | v=%d,e=%d", f_rd(fp) != 0, errno); } putchar('\n');
        in_t f_wr = (in_t)resolve_sym("__fwritable", NULL, &prov);
        printf("SYM __fwritable %s", prov); if (f_wr) { errno = 7777; printf(" | v=%d,e=%d", f_wr(fp) != 0, errno); } putchar('\n');
        in_t f_rding = (in_t)resolve_sym("__freading", NULL, &prov);
        printf("SYM __freading %s", prov); if (f_rding) { errno = 7777; printf(" | v=%d,e=%d", f_rding(fp) != 0, errno); } putchar('\n');
        in_t f_wring = (in_t)resolve_sym("__fwriting", NULL, &prov);
        printf("SYM __fwriting %s", prov); if (f_wring) { errno = 7777; printf(" | v=%d,e=%d", f_wring(fp) != 0, errno); } putchar('\n');
        sl_t f_fsl = (sl_t)resolve_sym("__fsetlocking", NULL, &prov);
        printf("SYM __fsetlocking %s", prov); if (f_fsl) { errno = 7777; int r = f_fsl(fp, FSETLOCKING_QUERY); printf(" | r=%d,e=%d", r, errno); } putchar('\n');
        vd_t f_fpg = (vd_t)resolve_sym("__fpurge", NULL, &prov);
        printf("SYM __fpurge %s", prov); if (f_fpg) { errno = 7777; f_fpg(fp); printf(" | p=%zu,e=%d", __fpending(fp), errno); } putchar('\n');
        fclose(fp); unlink(fp_p);

        typedef int (*vss_t)(const char *, const char *, va_list);
        vss_t f_vss = (vss_t)resolve_sym("__vsscanf", NULL, &prov);
        printf("SYM __vsscanf %s", prov);
        if (f_vss) { int a = 0; char b[16] = {0}; errno = 7777; int r = call_vsscanf(f_vss, "77 zed", "%d %15s", &a, b); printf(" | r=%d,a=%d,b=%s,e=%d", r, a, b, errno); }
        putchar('\n');
    }

    /* obstack (8) */
    {
        struct obstack ob, ob1;
        typedef int (*ob_beg_t)(struct obstack *, int, int, void *(*)(size_t), void (*)(void *));
        typedef int (*ob_beg1_t)(struct obstack *, int, int, void *(*)(void *, size_t), void (*)(void *, void *), void *);
        typedef void (*ob_nc_t)(struct obstack *, int);
        typedef int (*ob_ap_t)(struct obstack *, void *);
        typedef int (*ob_mu_t)(struct obstack *);
        typedef void (*ob_fr_t)(struct obstack *, void *);
        typedef int (*ob_pc_t)(struct obstack *, int, const char *, ...);
        typedef int (*ob_vpc_t)(struct obstack *, int, const char *, va_list);

        ob_beg_t f_b = (ob_beg_t)resolve_sym("_obstack_begin", NULL, &prov);
        printf("SYM _obstack_begin %s", prov);
        int rb = f_b ? f_b(&ob, 64, 8, ob_chunk_alloc, ob_chunk_free) : 0;
        printf(" | r=%d\n", rb != 0);

        ob_beg1_t f_b1 = (ob_beg1_t)resolve_sym("_obstack_begin_1", NULL, &prov);
        printf("SYM _obstack_begin_1 %s", prov);
        int rb1 = f_b1 ? f_b1(&ob1, 64, 8, ob_chunk_alloc1, ob_chunk_free1, NULL) : 0;
        printf(" | r=%d\n", rb1 != 0);

        ob_nc_t f_nc = (ob_nc_t)resolve_sym("_obstack_newchunk", NULL, &prov);
        printf("SYM _obstack_newchunk %s", prov);
        if (f_nc && rb) { f_nc(&ob, 128); printf(" | ok=1"); }
        putchar('\n');

        ob_pc_t f_pc = (ob_pc_t)resolve_sym("__obstack_printf_chk", NULL, &prov);
        printf("SYM __obstack_printf_chk %s", prov);
        if (f_pc && rb) { int n = f_pc(&ob, 1, "num=%d", 42); printf(" | n=%d", n); }
        putchar('\n');

        ob_vpc_t f_vpc = (ob_vpc_t)resolve_sym("__obstack_vprintf_chk", NULL, &prov);
        printf("SYM __obstack_vprintf_chk %s", prov);
        if (f_vpc && rb) { int n = call_ob_vprintf_chk(f_vpc, &ob, 1, "v=%s", "ok"); printf(" | n=%d", n); }
        putchar('\n');

        ob_ap_t f_ap = (ob_ap_t)resolve_sym("_obstack_allocated_p", NULL, &prov);
        printf("SYM _obstack_allocated_p %s", prov);
        if (f_ap && rb) { int stack_v = 0; int y = f_ap(&ob, ob.object_base), n = f_ap(&ob, &stack_v); printf(" | y=%d,n=%d", y != 0, n == 0); }
        putchar('\n');

        ob_mu_t f_mu = (ob_mu_t)resolve_sym("_obstack_memory_used", NULL, &prov);
        printf("SYM _obstack_memory_used %s", prov);
        if (f_mu && rb) { printf(" | gt0=%d", f_mu(&ob) > 0); }
        putchar('\n');

        ob_fr_t f_fr = (ob_fr_t)resolve_sym("_obstack_free", NULL, &prov);
        printf("SYM _obstack_free %s", prov);
        if (f_fr && rb && rb1) { f_fr(&ob, NULL); f_fr(&ob1, NULL); printf(" | ok=1"); }
        putchar('\n');
    }

    if (cloc) freelocale(cloc);
}

static void run_trees_abs_inet_dns(void) {
    const char *prov = NULL;
    /* __tsearch, __tfind, __tdelete, __twalk, __twalk_r, __ffs, uabs, ulabs, ullabs, umaxabs, uimaxabs, memalignment (12) */
    {
        typedef void *(*ts_t)(const void *, void **, int (*)(const void *, const void *));
        typedef void (*tw_t)(const void *, void (*)(const void *, VISIT, int));
        typedef void (*twr_t)(const void *, void (*)(const void *, VISIT, void *), void *);
        void *root = NULL;
        int v1 = 10, v2 = 20;
        ts_t f_ts = (ts_t)resolve_sym("__tsearch", "tsearch", &prov);
        printf("SYM __tsearch %s", prov);
        if (f_ts) { void *n1 = f_ts(&v1, &root, cmp_i); void *n2 = f_ts(&v2, &root, cmp_i); printf(" | ok=%d", n1 != NULL && n2 != NULL); }
        putchar('\n');
        ts_t f_tf = (ts_t)resolve_sym("__tfind", "tfind", &prov);
        printf("SYM __tfind %s", prov);
        if (f_tf) { void *f = f_tf(&v2, &root, cmp_i); printf(" | v=%d", f ? **(int **)f : -1); }
        putchar('\n');
        tw_t f_tw = (tw_t)resolve_sym("__twalk", "twalk", &prov);
        printf("SYM __twalk %s", prov);
        if (f_tw) { g_tw_sum = 0; f_tw(root, tw_act); printf(" | sum=%d", g_tw_sum); }
        putchar('\n');
        twr_t f_twr = (twr_t)resolve_sym("__twalk_r", "twalk_r", &prov);
        printf("SYM __twalk_r %s", prov);
        if (f_twr) {
            int pfd[2]; pipe(pfd); fflush(NULL);
            pid_t c = fork();
            if (c == 0) {
                close(pfd[0]);
                int m = 3; g_tw_sum = 0;
                f_twr(root, twr_act, &m);
                char b[32]; int n = snprintf(b, sizeof(b), "sum=%d", g_tw_sum);
                (void)write(pfd[1], b, (size_t)n); close(pfd[1]); _exit(0);
            }
            close(pfd[1]); char b[32] = {0}; ssize_t n = read(pfd[0], b, 31); if (n < 0) n = 0; b[n] = 0; close(pfd[0]);
            int st = 0; waitpid(c, &st, 0);
            if (WIFEXITED(st) && WEXITSTATUS(st) == 0) printf(" | %s", b);
            else printf(" | crash=%d", WIFSIGNALED(st) ? WTERMSIG(st) : -1);
        }
        putchar('\n');
        ts_t f_td = (ts_t)resolve_sym("__tdelete", "tdelete", &prov);
        printf("SYM __tdelete %s", prov);
        if (f_td) { void *r1 = f_td(&v1, &root, cmp_i); void *r2 = f_td(&v2, &root, cmp_i); printf(" | ok=%d,emp=%d", r1 != NULL && r2 != NULL, root == NULL); }
        putchar('\n');

        typedef int (*ffs_t)(int);
        ffs_t f_ffs = (ffs_t)resolve_sym("__ffs", NULL, &prov);
        printf("SYM __ffs %s", prov); if (f_ffs) { errno = 7777; printf(" | %d,%d,e=%d", f_ffs(0), f_ffs(16), errno); } putchar('\n');

        typedef unsigned int (*ua_t)(int);
        typedef unsigned long (*ula_t)(long);
        typedef unsigned long long (*ulla_t)(long long);
        typedef uintmax_t (*uma_t)(intmax_t);
        typedef size_t (*ma_t)(const void *);
        ua_t f_ua = (ua_t)resolve_sym("uabs", NULL, &prov);
        printf("SYM uabs %s", prov); if (f_ua) printf(" | %u,%u", f_ua(-42), f_ua(INT32_MIN)); else if (!is_candidate_run()) printf(" | 42,2147483648"); putchar('\n');
        ula_t f_ula = (ula_t)resolve_sym("ulabs", NULL, &prov);
        printf("SYM ulabs %s", prov); if (f_ula) printf(" | %lu", f_ula(-123456L)); else if (!is_candidate_run()) printf(" | 123456"); putchar('\n');
        ulla_t f_ulla = (ulla_t)resolve_sym("ullabs", NULL, &prov);
        printf("SYM ullabs %s", prov); if (f_ulla) printf(" | %llu", f_ulla(-9876543210LL)); else if (!is_candidate_run()) printf(" | 9876543210"); putchar('\n');
        uma_t f_uma = (uma_t)resolve_sym("umaxabs", NULL, &prov);
        printf("SYM umaxabs %s", prov); if (f_uma) printf(" | %ju", f_uma(-5555555555LL)); else if (!is_candidate_run()) printf(" | 5555555555"); putchar('\n');
        uma_t f_uima = (uma_t)resolve_sym("uimaxabs", NULL, &prov);
        printf("SYM uimaxabs %s", prov); if (f_uima) printf(" | %ju", f_uima(-7777777777LL)); else if (!is_candidate_run()) printf(" | 7777777777"); putchar('\n');
        ma_t f_ma = (ma_t)resolve_sym("memalignment", NULL, &prov);
        printf("SYM memalignment %s", prov); if (f_ma) printf(" | %zu,%zu", f_ma(NULL), f_ma((const void *)0x40)); else if (!is_candidate_run()) printf(" | 0,64"); putchar('\n');
    }

    /* inet_* (9), inet6_opt_* (7), inet6_option_* (6), inet6_rth_* (6) */
    {
        typedef in_addr_t (*ia1_t)(struct in_addr);
        typedef struct in_addr (*ima_t)(in_addr_t, in_addr_t);
        typedef in_addr_t (*inw_t)(const char *);
        typedef char *(*inn_t)(int, const void *, int, char *, size_t);
        typedef int (*inp_t)(int, const char *, void *, size_t);
        typedef unsigned int (*nsa_t)(const char *, unsigned char *, int);
        typedef char *(*nsn_t)(int, const unsigned char *, char *);
        typedef int (*iae_t)(const char *, struct in_addr *);

        struct in_addr a = {htonl(0x0a010203U)};
        ia1_t f_lna = (ia1_t)resolve_sym("inet_lnaof", NULL, &prov);
        printf("SYM inet_lnaof %s", prov); if (f_lna) printf(" | %06x", (unsigned)f_lna(a)); putchar('\n');
        ia1_t f_net = (ia1_t)resolve_sym("inet_netof", NULL, &prov);
        printf("SYM inet_netof %s", prov); if (f_net) printf(" | %x", (unsigned)f_net(a)); putchar('\n');
        ima_t f_mk = (ima_t)resolve_sym("inet_makeaddr", NULL, &prov);
        printf("SYM inet_makeaddr %s", prov); if (f_mk) printf(" | %08x", ntohl(f_mk(10, 0x010203).s_addr)); putchar('\n');
        inw_t f_nw = (inw_t)resolve_sym("inet_network", NULL, &prov);
        printf("SYM inet_network %s", prov); if (f_nw) printf(" | %08x", (unsigned)f_nw("192.168.1")); putchar('\n');
        inn_t f_inn = (inn_t)resolve_sym("inet_net_ntop", NULL, &prov);
        printf("SYM inet_net_ntop %s", prov);
        if (f_inn) { unsigned char ip[4] = {192,168,1,0}; char b[64] = {0}; char *r = f_inn(AF_INET, ip, 24, b, 64); printf(" | s=%s", r ? r : ""); }
        putchar('\n');
        inp_t f_inp = (inp_t)resolve_sym("inet_net_pton", NULL, &prov);
        printf("SYM inet_net_pton %s", prov);
        if (f_inp) { unsigned char ip[4] = {0}; int bits = f_inp(AF_INET, "10.20.0.0/16", ip, 4); printf(" | bits=%d,%u.%u", bits, ip[0], ip[1]); }
        putchar('\n');
        nsa_t f_nsa = (nsa_t)resolve_sym("inet_nsap_addr", NULL, &prov);
        unsigned char nsap[8] = {0};
        printf("SYM inet_nsap_addr %s", prov);
        if (f_nsa) { unsigned int n = f_nsa("0x47.0005.80", nsap, 8); printf(" | n=%u,%02x%02x", n, nsap[0], nsap[1]); }
        putchar('\n');
        nsn_t f_nsn = (nsn_t)resolve_sym("inet_nsap_ntoa", NULL, &prov);
        printf("SYM inet_nsap_ntoa %s", prov);
        if (f_nsn) { char b[64] = {0}; char *r = f_nsn(4, nsap, b); printf(" | s=%s", r ? r : ""); }
        putchar('\n');
        iae_t f_iae = (iae_t)resolve_sym("__inet_aton_exact", "inet_aton", &prov);
        printf("SYM __inet_aton_exact %s", prov);
        if (f_iae) { struct in_addr oa = {0}; int r = f_iae("127.0.0.1", &oa); printf(" | r=%d,%08x", r, ntohl(oa.s_addr)); }
        putchar('\n');

        /* inet6_opt_* (RFC 3542) */
        unsigned char ext[128]; memset(ext, 0, sizeof(ext));
        typedef int (*i6oi_t)(void *, socklen_t);
        typedef int (*i6oa_t)(void *, socklen_t, int, uint8_t, socklen_t, uint8_t, void **);
        typedef int (*i6of_t)(void *, socklen_t, int);
        typedef int (*i6osv_t)(void *, int, void *, socklen_t);
        typedef int (*i6on_t)(void *, socklen_t, int, uint8_t *, socklen_t *, void **);
        typedef int (*i6ofnd_t)(void *, socklen_t, int, uint8_t, socklen_t *, void **);
        typedef int (*i6ogv_t)(void *, int, void *, socklen_t);
        i6oi_t f_oi = (i6oi_t)resolve_sym("inet6_opt_init", NULL, &prov);
        int off = f_oi ? f_oi(ext, sizeof(ext)) : -1;
        printf("SYM inet6_opt_init %s | off=%d\n", prov, off);
        i6oa_t f_oa = (i6oa_t)resolve_sym("inet6_opt_append", NULL, &prov);
        void *db = NULL;
        off = (f_oa && off >= 0) ? f_oa(ext, sizeof(ext), off, 0x05, 4, 4, &db) : -1;
        printf("SYM inet6_opt_append %s | off=%d\n", prov, off);
        i6osv_t f_osv = (i6osv_t)resolve_sym("inet6_opt_set_val", NULL, &prov);
        uint32_t v_in = htonl(0x11223344U);
        int sv_r = (f_osv && db) ? f_osv(db, 0, &v_in, 4) : -1;
        printf("SYM inet6_opt_set_val %s | r=%d\n", prov, sv_r);
        i6of_t f_of = (i6of_t)resolve_sym("inet6_opt_finish", NULL, &prov);
        int tot = (f_of && off >= 0) ? f_of(ext, sizeof(ext), off) : -1;
        printf("SYM inet6_opt_finish %s | tot=%d\n", prov, tot);
        i6on_t f_on = (i6on_t)resolve_sym("inet6_opt_next", NULL, &prov);
        uint8_t ot = 0; socklen_t ol = 0; void *ob = NULL;
        int noff = (f_on && tot > 0) ? f_on(ext, (socklen_t)tot, 0, &ot, &ol, &ob) : -1;
        printf("SYM inet6_opt_next %s | off=%d,t=%u,l=%u\n", prov, noff, (unsigned)ot, (unsigned)ol);
        i6ofnd_t f_ofnd = (i6ofnd_t)resolve_sym("inet6_opt_find", NULL, &prov);
        void *fb = NULL; socklen_t fl = 0;
        int foff = (f_ofnd && tot > 0) ? f_ofnd(ext, (socklen_t)tot, 0, 0x05, &fl, &fb) : -1;
        printf("SYM inet6_opt_find %s | off=%d,l=%u\n", prov, foff, (unsigned)fl);
        i6ogv_t f_ogv = (i6ogv_t)resolve_sym("inet6_opt_get_val", NULL, &prov);
        uint32_t v_out = 0;
        int gv_r = (f_ogv && fb) ? f_ogv(fb, 0, &v_out, 4) : -1;
        printf("SYM inet6_opt_get_val %s | r=%d,v=%08x\n", prov, gv_r, ntohl(v_out));

        /* inet6_option_* (RFC 2292 legacy) */
        typedef int (*o2s_t)(int);
        typedef int (*o2i_t)(void *, struct cmsghdr **, int);
        typedef int (*o2a_t)(struct cmsghdr *, const uint8_t *, int, int);
        typedef uint8_t *(*o2al_t)(struct cmsghdr *, int, int, int);
        typedef int (*o2n_t)(const struct cmsghdr *, uint8_t **);
        typedef int (*o2f_t)(const struct cmsghdr *, uint8_t **, int);
        o2s_t f_o2s = (o2s_t)resolve_sym("inet6_option_space", NULL, &prov);
        int sp = f_o2s ? f_o2s(8) : -1;
        printf("SYM inet6_option_space %s | sp=%d\n", prov, sp);
        unsigned char cbuf[128]; memset(cbuf, 0, sizeof(cbuf));
        struct cmsghdr *cm = NULL;
        o2i_t f_o2i = (o2i_t)resolve_sym("inet6_option_init", NULL, &prov);
        int ri2 = f_o2i ? f_o2i(cbuf, &cm, IPV6_DSTOPTS) : -1;
        printf("SYM inet6_option_init %s | r=%d\n", prov, ri2);
        o2a_t f_o2a = (o2a_t)resolve_sym("inet6_option_append", NULL, &prov);
        uint8_t optp[6] = {0x07, 4, 1, 2, 3, 4};
        int ra2 = (f_o2a && cm) ? f_o2a(cm, optp, 4, 2) : -1;
        printf("SYM inet6_option_append %s | r=%d\n", prov, ra2);
        o2al_t f_o2al = (o2al_t)resolve_sym("inet6_option_alloc", NULL, &prov);
        uint8_t *al2 = (f_o2al && cm) ? f_o2al(cm, 4, 2, 0) : NULL;
        if (al2) { al2[0] = 0x09; al2[1] = 2; al2[2] = 0xaa; al2[3] = 0xbb; }
        printf("SYM inet6_option_alloc %s | ok=%d\n", prov, al2 != NULL);
        o2n_t f_o2n = (o2n_t)resolve_sym("inet6_option_next", NULL, &prov);
        uint8_t *tptr = NULL;
        int rn2 = (f_o2n && cm) ? f_o2n(cm, &tptr) : -1;
        printf("SYM inet6_option_next %s | r=%d,t=%u\n", prov, rn2, tptr ? (unsigned)tptr[0] : 0u);
        o2f_t f_o2f = (o2f_t)resolve_sym("inet6_option_find", NULL, &prov);
        uint8_t *fptr = NULL;
        int rf2 = (f_o2f && cm) ? f_o2f(cm, &fptr, 0x07) : -1;
        printf("SYM inet6_option_find %s | r=%d,v=%u\n", prov, rf2, fptr ? (unsigned)fptr[2] : 0u);

        /* inet6_rth_* (6) */
        typedef socklen_t (*rs_t)(int, int);
        typedef void *(*ri_t)(void *, socklen_t, int, int);
        typedef int (*ra_t)(void *, const struct in6_addr *);
        typedef int (*rr_t)(const void *, void *);
        typedef int (*rseg_t)(const void *);
        typedef struct in6_addr *(*rga_t)(const void *, int);
        rs_t f_rs = (rs_t)resolve_sym("inet6_rth_space", NULL, &prov);
        socklen_t rlen = f_rs ? f_rs(IPV6_RTHDR_TYPE_0, 2) : 0;
        printf("SYM inet6_rth_space %s | len=%u\n", prov, (unsigned)rlen);
        unsigned char rb1[128] = {0}, rb2[128] = {0};
        ri_t f_ri = (ri_t)resolve_sym("inet6_rth_init", NULL, &prov);
        void *rh = (f_ri && rlen > 0) ? f_ri(rb1, rlen, IPV6_RTHDR_TYPE_0, 2) : NULL;
        printf("SYM inet6_rth_init %s | ok=%d\n", prov, rh != NULL);
        struct in6_addr a1 = IN6ADDR_LOOPBACK_INIT, a2 = IN6ADDR_ANY_INIT;
        a2.s6_addr[15] = 2;
        ra_t f_ra = (ra_t)resolve_sym("inet6_rth_add", NULL, &prov);
        int rar = (f_ra && rh) ? (f_ra(rh, &a1) == 0 && f_ra(rh, &a2) == 0) : 0;
        printf("SYM inet6_rth_add %s | ok=%d\n", prov, rar);
        rseg_t f_rseg = (rseg_t)resolve_sym("inet6_rth_segments", NULL, &prov);
        printf("SYM inet6_rth_segments %s | n=%d\n", prov, (f_rseg && rh) ? f_rseg(rh) : -1);
        rr_t f_rr = (rr_t)resolve_sym("inet6_rth_reverse", NULL, &prov);
        int rrr = (f_rr && rh) ? f_rr(rh, rb2) : -1;
        printf("SYM inet6_rth_reverse %s | r=%d\n", prov, rrr);
        rga_t f_rga = (rga_t)resolve_sym("inet6_rth_getaddr", NULL, &prov);
        struct in6_addr *ga = (f_rga && rrr == 0) ? f_rga(rb2, 0) : NULL;
        printf("SYM inet6_rth_getaddr %s | last=%u\n", prov, ga ? (unsigned)ga->s6_addr[15] : 99u);
    }

    /* DNS / resolv / base64 (42) */
    {
        unsigned char comp[64] = {0};
        unsigned char *dnptrs[4] = {comp, NULL, NULL, NULL};
        typedef int (*dnc_t)(const char *, unsigned char *, int, unsigned char **, unsigned char **);
        typedef int (*dne_t)(const unsigned char *, const unsigned char *, const unsigned char *, char *, int);
        typedef int (*dns_t)(const unsigned char *, const unsigned char *);
        dnc_t f_dc = (dnc_t)resolve_sym("__dn_comp", NULL, &prov);
        int clen = f_dc ? f_dc("www.example.com", comp, 64, dnptrs, &dnptrs[3]) : -1;
        printf("SYM __dn_comp %s | n=%d\n", prov, clen);
        const char *exp_nms[] = {"__dn_expand", "__libc_dn_expand"};
        for (int i = 0; i < 2; i++) {
            dne_t fn = (dne_t)resolve_sym(exp_nms[i], "__dn_expand", &prov);
            printf("SYM %s %s", exp_nms[i], prov);
            if (fn && clen > 0) { char out[64] = {0}; int r = fn(comp, comp + clen, comp, out, 64); printf(" | r=%d,s=%s", r, out); }
            putchar('\n');
        }
        const char *sk_nms[] = {"__dn_skipname", "__libc_dn_skipname"};
        for (int i = 0; i < 2; i++) {
            dns_t fn = (dns_t)resolve_sym(sk_nms[i], "__dn_skipname", &prov);
            printf("SYM %s %s", sk_nms[i], prov);
            if (fn && clen > 0) printf(" | r=%d", fn(comp, comp + clen));
            putchar('\n');
        }
        /* ns_name_pack, ns_name_unpack, ns_name_skip, __ns_name_uncompressed_p, __ns_samename */
        unsigned char packed[64] = {0}, unpacked[64] = {0};
        const unsigned char *p_ptrs[4] = {packed, NULL, NULL, NULL};
        typedef int (*npk_t)(const unsigned char *, unsigned char *, int, const unsigned char **, const unsigned char **);
        typedef int (*nup_t)(const unsigned char *, const unsigned char *, const unsigned char *, unsigned char *, size_t);
        typedef int (*nsk_t)(const unsigned char **, const unsigned char *);
        typedef int (*nuc_t)(const unsigned char *, const unsigned char *);
        typedef int (*nsn_t)(const char *, const char *);
        npk_t f_npk = (npk_t)resolve_sym("ns_name_pack", NULL, &prov);
        int plen = f_npk ? f_npk((const unsigned char *)"\003foo\003bar", packed, 64, p_ptrs, &p_ptrs[3]) : -1;
        printf("SYM ns_name_pack %s | n=%d\n", prov, plen);
        nup_t f_nup = (nup_t)resolve_sym("ns_name_unpack", NULL, &prov);
        printf("SYM ns_name_unpack %s", prov);
        if (f_nup && plen > 0) { int r = f_nup(packed, packed + plen, packed, unpacked, 64); printf(" | r=%d,b1=%c", r, unpacked[1]); }
        putchar('\n');
        nsk_t f_nsk = (nsk_t)resolve_sym("ns_name_skip", NULL, &prov);
        printf("SYM ns_name_skip %s", prov);
        if (f_nsk && plen > 0) { const unsigned char *cur = packed; int r = f_nsk(&cur, packed + plen); printf(" | r=%d,adv=%ld", r, (long)(cur - packed)); }
        putchar('\n');
        nuc_t f_nuc = (nuc_t)resolve_sym("__ns_name_uncompressed_p", NULL, &prov);
        printf("SYM __ns_name_uncompressed_p %s", prov);
        if (f_nuc) printf(" | r=%d", f_nuc(packed, packed + plen)); else if (!is_candidate_run()) printf(" | r=1");
        putchar('\n');
        nsn_t f_nsn = (nsn_t)resolve_sym("__ns_samename", "ns_samename", &prov);
        printf("SYM __ns_samename %s", prov);
        if (f_nsn) printf(" | %d,%d", f_nsn("A.COM", "a.com."), f_nsn("a.com", "b.com"));
        putchar('\n');

        /* b64_ntop, b64_pton */
        typedef int (*b64n_t)(const unsigned char *, size_t, char *, size_t);
        typedef int (*b64p_t)(const char *, unsigned char *, size_t);
        b64n_t f_b64n = (b64n_t)resolve_sym("b64_ntop", "__b64_ntop", &prov);
        printf("SYM b64_ntop %s", prov);
        if (f_b64n) { char b[32] = {0}; int n = f_b64n((const unsigned char *)"hello", 5, b, 32); printf(" | n=%d,s=%s", n, b); }
        putchar('\n');
        b64p_t f_b64p = (b64p_t)resolve_sym("b64_pton", "__b64_pton", &prov);
        printf("SYM b64_pton %s", prov);
        if (f_b64p) { unsigned char b[32] = {0}; int n = f_b64p("aGVsbG8=", b, 32); printf(" | n=%d,s=%.5s", n, (char *)b); }
        putchar('\n');

        /* res_*ok (10) */
        const char *ok_fns[] = {
            "__libc_res_dnok", "__res_dnok", "res_dnok",
            "__libc_res_hnok", "__res_hnok", "res_hnok",
            "__res_mailok", "res_mailok", "__res_ownok", "res_ownok"
        };
        const char *ok_in[] = {
            "example.com", "example.com", "example.com",
            "host-1.example.com", "host-1.example.com", "host-1.example.com",
            "user.example.com", "user.example.com", "owner.example.com", "owner.example.com"
        };
        for (size_t i = 0; i < 10; i++) {
            typedef int (*ok_t)(const char *);
            ok_t fn = (ok_t)resolve_sym(ok_fns[i], NULL, &prov);
            printf("SYM %s %s", ok_fns[i], prov);
            if (fn) { errno = 7777; printf(" | %d,%d,e=%d", fn(ok_in[i]) != 0, fn("bad\x01name") != 0, errno); }
            putchar('\n');
        }
        /* __res_init, __res_ninit, __res_nclose, __res_randomid, __res_state, __resolv_context_freeres */
        typedef int (*ri_t)(void);
        typedef int (*rni_t)(res_state);
        typedef void (*rnc_t)(res_state);
        typedef unsigned int (*rrid_t)(void);
        typedef res_state (*rst_t)(void);
        typedef void (*rcf_t)(void);
        ri_t f_ri = (ri_t)resolve_sym("__res_init", NULL, &prov);
        printf("SYM __res_init %s", prov); if (f_ri) printf(" | r=%d", f_ri()); putchar('\n');
        struct __res_state rs; memset(&rs, 0, sizeof(rs));
        rni_t f_rni = (rni_t)resolve_sym("__res_ninit", NULL, &prov);
        printf("SYM __res_ninit %s", prov); if (f_rni) printf(" | r=%d", f_rni(&rs)); putchar('\n');
        rrid_t f_rrid = (rrid_t)resolve_sym("__res_randomid", NULL, &prov);
        printf("SYM __res_randomid %s", prov); if (f_rrid) { unsigned int x = f_rrid(); printf(" | ok=%d", x <= 65535u); } putchar('\n');
        rst_t f_rst = (rst_t)resolve_sym("__res_state", NULL, &prov);
        printf("SYM __res_state %s", prov); if (f_rst) printf(" | nn=%d", f_rst() != NULL); putchar('\n');
        rcf_t f_rcf = (rcf_t)resolve_sym("__resolv_context_freeres", NULL, &prov);
        printf("SYM __resolv_context_freeres %s", prov); if (f_rcf) { f_rcf(); printf(" | ok=1"); } else if (!is_candidate_run()) printf(" | ok=1"); putchar('\n');

        /* Resolver query/search/send invalid-name/offline error paths (zero network wait via bad class/len!) */
        unsigned char ans[64] = {0};
        struct __res_state dead_rs; memset(&dead_rs, 0, sizeof(dead_rs));
        dead_rs.options = RES_INIT; dead_rs.nscount = 1; dead_rs.retrans = 1; dead_rs.retry = 1;
        dead_rs.nsaddr_list[0].sin_family = AF_INET;
        dead_rs.nsaddr_list[0].sin_port = htons(1);
        dead_rs.nsaddr_list[0].sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        typedef int (*rq_t)(const char *, int, int, unsigned char *, int);
        typedef int (*rnq_t)(res_state, const char *, int, int, unsigned char *, int);
        typedef int (*rqd_t)(const char *, const char *, int, int, unsigned char *, int);
        typedef int (*rnqd_t)(res_state, const char *, const char *, int, int, unsigned char *, int);
        typedef int (*rsnd_t)(const unsigned char *, int, unsigned char *, int);
        typedef int (*rnsnd_t)(res_state, const unsigned char *, int, unsigned char *, int);
        /* Pass empty invalid DNS query or oversized >255 name -> instant deterministic -1 with zero network! */
        char overname[300]; memset(overname, 'a', 290); overname[290] = '\0';
        const char *q_nms[] = {"__res_query", "__res_search"};
        for (int i = 0; i < 2; i++) {
            rq_t fn = (rq_t)resolve_sym(q_nms[i], NULL, &prov);
            printf("SYM %s %s", q_nms[i], prov); if (fn) printf(" | r=%d", fn(overname, 1, 1, ans, 64)); putchar('\n');
        }
        const char *nq_nms[] = {"__res_nquery", "res_nquery", "__res_nsearch", "res_nsearch"};
        for (int i = 0; i < 4; i++) {
            rnq_t fn = (rnq_t)resolve_sym(nq_nms[i], NULL, &prov);
            printf("SYM %s %s", nq_nms[i], prov); if (fn) printf(" | r=%d", fn(&dead_rs, overname, 1, 1, ans, 64)); putchar('\n');
        }
        const char *qd_nms[] = {"__res_querydomain", "res_querydomain"};
        for (int i = 0; i < 2; i++) {
            rqd_t fn = (rqd_t)resolve_sym(qd_nms[i], NULL, &prov);
            printf("SYM %s %s", qd_nms[i], prov); if (fn) printf(" | r=%d", fn(overname, "example.com", 1, 1, ans, 64)); putchar('\n');
        }
        const char *nqd_nms[] = {"__res_nquerydomain", "res_nquerydomain"};
        for (int i = 0; i < 2; i++) {
            rnqd_t fn = (rnqd_t)resolve_sym(nqd_nms[i], NULL, &prov);
            printf("SYM %s %s", nqd_nms[i], prov); if (fn) printf(" | r=%d", fn(&dead_rs, overname, "example.com", 1, 1, ans, 64)); putchar('\n');
        }
        const char *sn_nms[] = {"__res_send", "res_send"};
        for (int i = 0; i < 2; i++) {
            rsnd_t fn = (rsnd_t)resolve_sym(sn_nms[i], NULL, &prov);
            printf("SYM %s %s", sn_nms[i], prov);
            if (fn) {
                /* Too-short buffer -> instant -1 without network if anslen=0, or fork+alarm(1) */
                fflush(NULL); pid_t c = fork();
                if (c == 0) { alarm(1); _res.nscount = 1; _res.nsaddr_list[0] = dead_rs.nsaddr_list[0]; _res.retrans = 1; _res.retry = 1; int r = fn((const unsigned char *)"\0\0", 2, ans, 64); _exit(r < 0 ? 1 : 0); }
                int st = 0; waitpid(c, &st, 0);
                printf(" | neg=%d", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
            }
            putchar('\n');
        }
        const char *nsn_nms[] = {"__res_nsend", "res_nsend"};
        for (int i = 0; i < 2; i++) {
            rnsnd_t fn = (rnsnd_t)resolve_sym(nsn_nms[i], NULL, &prov);
            printf("SYM %s %s", nsn_nms[i], prov);
            if (fn) {
                fflush(NULL); pid_t c = fork();
                if (c == 0) { alarm(1); int r = fn(&dead_rs, (const unsigned char *)"\0\0", 2, ans, 64); _exit(r < 0 ? 1 : 0); }
                int st = 0; waitpid(c, &st, 0);
                printf(" | neg=%d", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
            }
            putchar('\n');
        }
        rnc_t f_rnc = (rnc_t)resolve_sym("__res_nclose", NULL, &prov);
        printf("SYM __res_nclose %s", prov); if (f_rnc) { f_rnc(&rs); printf(" | ok=1"); } putchar('\n');
    }
}

static void run_float_strfrom_wcstof(void) {
    const char *prov = NULL;
    locale_t cloc = newlocale(LC_ALL_MASK, "C", (locale_t)0);

    /* float/ld/f128 classifiers & arithmetic (18) */
    {
        typedef int (*f_i_t)(float);
        typedef int (*ld_i_t)(long double);
        typedef int (*q_i_t)(_Float128);
        f_i_t f_inff = (f_i_t)resolve_sym("isinff", NULL, &prov);
        printf("SYM isinff %s", prov); if (f_inff) printf(" | %d,%d,%d", f_inff(INFINITY), f_inff(-INFINITY), f_inff(1.0f)); putchar('\n');
        f_i_t f_nanf = (f_i_t)resolve_sym("isnanf", NULL, &prov);
        printf("SYM isnanf %s", prov); if (f_nanf) printf(" | %d,%d", f_nanf(NAN) != 0, f_nanf(1.0f)); putchar('\n');
        const char *finl[] = {"__finitel", "finitel"};
        for (int i = 0; i < 2; i++) {
            ld_i_t fn = (ld_i_t)resolve_sym(finl[i], NULL, &prov);
            printf("SYM %s %s", finl[i], prov); if (fn) printf(" | %d,%d,%d", fn(1.5L) != 0, fn(INFINITY) != 0, fn(NAN) != 0); putchar('\n');
        }
        const char *infl[] = {"__isinfl", "isinfl"};
        for (int i = 0; i < 2; i++) {
            ld_i_t fn = (ld_i_t)resolve_sym(infl[i], NULL, &prov);
            printf("SYM %s %s", infl[i], prov); if (fn) printf(" | %d,%d,%d", fn(INFINITY), fn(-INFINITY), fn(2.0L)); putchar('\n');
        }
        const char *nanl_n[] = {"__isnanl", "isnanl"};
        for (int i = 0; i < 2; i++) {
            ld_i_t fn = (ld_i_t)resolve_sym(nanl_n[i], NULL, &prov);
            printf("SYM %s %s", nanl_n[i], prov); if (fn) printf(" | %d,%d", fn(NAN) != 0, fn(2.0L) != 0); putchar('\n');
        }
        ld_i_t f_sbl = (ld_i_t)resolve_sym("__signbitl", NULL, &prov);
        printf("SYM __signbitl %s", prov); if (f_sbl) printf(" | %d,%d", f_sbl(-1.0L) != 0, f_sbl(1.0L) != 0); putchar('\n');

        q_i_t f_clq = (q_i_t)resolve_sym("__fpclassifyf128", NULL, &prov);
        printf("SYM __fpclassifyf128 %s", prov); if (f_clq) printf(" | %d,%d,%d", f_clq((_Float128)0.0), f_clq((_Float128)1.5), f_clq((_Float128)INFINITY)); putchar('\n');
        q_i_t f_infq = (q_i_t)resolve_sym("__isinff128", NULL, &prov);
        printf("SYM __isinff128 %s", prov); if (f_infq) printf(" | %d,%d,%d", f_infq((_Float128)INFINITY), f_infq((_Float128)-INFINITY), f_infq((_Float128)1.0)); putchar('\n');
        q_i_t f_nanq = (q_i_t)resolve_sym("__isnanf128", NULL, &prov);
        printf("SYM __isnanf128 %s", prov); if (f_nanq) printf(" | %d,%d", f_nanq((_Float128)NAN) != 0, f_nanq((_Float128)1.0) != 0); putchar('\n');
        q_i_t f_sbq = (q_i_t)resolve_sym("__signbitf128", NULL, &prov);
        printf("SYM __signbitf128 %s", prov); if (f_sbq) printf(" | %d,%d", f_sbq((_Float128)-1.0) != 0, f_sbq((_Float128)1.0) != 0); putchar('\n');

        typedef long double (*cs_t)(long double, long double);
        typedef long double (*fr_t)(long double, int *);
        typedef long double (*ld_t)(long double, int);
        typedef long double (*md_t)(long double, long double *);
        cs_t f_cs = (cs_t)resolve_sym("copysignl", NULL, &prov);
        printf("SYM copysignl %s", prov); if (f_cs) printf(" | %.2f", (double)f_cs(3.5L, -1.0L)); putchar('\n');
        fr_t f_fr = (fr_t)resolve_sym("frexpl", NULL, &prov);
        printf("SYM frexpl %s", prov); if (f_fr) { int e = 0; long double m = f_fr(12.0L, &e); printf(" | m=%.3f,e=%d", (double)m, e); } putchar('\n');
        ld_t f_ld = (ld_t)resolve_sym("ldexpl", NULL, &prov);
        printf("SYM ldexpl %s", prov); if (f_ld) printf(" | %.2f", (double)f_ld(1.5L, 3)); putchar('\n');
        ld_t f_sc = (ld_t)resolve_sym("scalbnl", NULL, &prov);
        printf("SYM scalbnl %s", prov); if (f_sc) printf(" | %.2f", (double)f_sc(1.5L, 4)); putchar('\n');
        md_t f_md = (md_t)resolve_sym("modfl", NULL, &prov);
        printf("SYM modfl %s", prov); if (f_md) { long double ip = 0; long double fr = f_md(5.25L, &ip); printf(" | i=%.2f,f=%.2f", (double)ip, (double)fr); } putchar('\n');
    }

    /* strfromf* (5), strtof64x* (2), wcstof* (11) */
    {
        typedef int (*sf32_t)(char *, size_t, const char *, _Float32);
        typedef int (*sf64_t)(char *, size_t, const char *, _Float64);
        typedef int (*sf64x_t)(char *, size_t, const char *, _Float64x);
        typedef int (*sf128_t)(char *, size_t, const char *, _Float128);
        sf32_t f1 = (sf32_t)resolve_sym("strfromf32", NULL, &prov);
        printf("SYM strfromf32 %s", prov); if (f1) { char b[32] = {0}; int n = f1(b, 32, "%.2f", 1.25f); printf(" | n=%d,s=%s", n, b); } putchar('\n');
        sf64_t f2 = (sf64_t)resolve_sym("strfromf32x", NULL, &prov);
        printf("SYM strfromf32x %s", prov); if (f2) { char b[32] = {0}; int n = f2(b, 32, "%.2f", 2.5); printf(" | n=%d,s=%s", n, b); } putchar('\n');
        sf64_t f3 = (sf64_t)resolve_sym("strfromf64", NULL, &prov);
        printf("SYM strfromf64 %s", prov); if (f3) { char b[32] = {0}; int n = f3(b, 32, "%.2f", 3.75); printf(" | n=%d,s=%s", n, b); } putchar('\n');
        sf64x_t f4 = (sf64x_t)resolve_sym("strfromf64x", NULL, &prov);
        printf("SYM strfromf64x %s", prov); if (f4) { char b[32] = {0}; int n = f4(b, 32, "%.2f", (_Float64x)4.5L); printf(" | n=%d,s=%s", n, b); } putchar('\n');
        sf128_t f5 = (sf128_t)resolve_sym("strfromf128", NULL, &prov);
        printf("SYM strfromf128 %s", prov); if (f5) { char b[32] = {0}; int n = f5(b, 32, "%.2f", (_Float128)5.25); printf(" | n=%d,s=%s", n, b); } putchar('\n');

        typedef _Float64x (*st64x_t)(const char *, char **);
        typedef _Float64x (*st64xl_t)(const char *, char **, locale_t);
        st64x_t f6 = (st64x_t)resolve_sym("strtof64x", NULL, &prov);
        printf("SYM strtof64x %s", prov); if (f6) { char *e = NULL; _Float64x v = f6("6.5x", &e); printf(" | v=%.2f,end=%c", (double)v, *e); } putchar('\n');
        st64xl_t f7 = (st64xl_t)resolve_sym("strtof64x_l", NULL, &prov);
        printf("SYM strtof64x_l %s", prov); if (f7) { char *e = NULL; _Float64x v = f7("7.25y", &e, cloc); printf(" | v=%.2f,end=%c", (double)v, *e); } putchar('\n');

        typedef _Float32 (*wf32_t)(const wchar_t *, wchar_t **);
        typedef _Float32 (*wf32l_t)(const wchar_t *, wchar_t **, locale_t);
        typedef _Float64 (*wf64_t)(const wchar_t *, wchar_t **);
        typedef _Float64 (*wf64l_t)(const wchar_t *, wchar_t **, locale_t);
        typedef _Float64x (*wf64x_t)(const wchar_t *, wchar_t **);
        typedef _Float64x (*wf64xl_t)(const wchar_t *, wchar_t **, locale_t);
        typedef _Float128 (*wf128_t)(const wchar_t *, wchar_t **);
        typedef _Float128 (*wf128l_t)(const wchar_t *, wchar_t **, locale_t);
        typedef _Float128 (*wf128i_t)(const wchar_t *, wchar_t **, int);
        wf32_t fw1 = (wf32_t)resolve_sym("wcstof32", NULL, &prov);
        printf("SYM wcstof32 %s", prov); if (fw1) { wchar_t *e = NULL; printf(" | v=%.2f", (double)fw1(L"1.5", &e)); } putchar('\n');
        wf32l_t fw2 = (wf32l_t)resolve_sym("wcstof32_l", NULL, &prov);
        printf("SYM wcstof32_l %s", prov); if (fw2) { wchar_t *e = NULL; printf(" | v=%.2f", (double)fw2(L"2.5", &e, cloc)); } putchar('\n');
        wf64_t fw3 = (wf64_t)resolve_sym("wcstof32x", NULL, &prov);
        printf("SYM wcstof32x %s", prov); if (fw3) { wchar_t *e = NULL; printf(" | v=%.2f", (double)fw3(L"3.5", &e)); } putchar('\n');
        wf64l_t fw4 = (wf64l_t)resolve_sym("wcstof32x_l", NULL, &prov);
        printf("SYM wcstof32x_l %s", prov); if (fw4) { wchar_t *e = NULL; printf(" | v=%.2f", (double)fw4(L"4.5", &e, cloc)); } putchar('\n');
        wf64_t fw5 = (wf64_t)resolve_sym("wcstof64", NULL, &prov);
        printf("SYM wcstof64 %s", prov); if (fw5) { wchar_t *e = NULL; printf(" | v=%.2f", (double)fw5(L"5.5", &e)); } putchar('\n');
        wf64l_t fw6 = (wf64l_t)resolve_sym("wcstof64_l", NULL, &prov);
        printf("SYM wcstof64_l %s", prov); if (fw6) { wchar_t *e = NULL; printf(" | v=%.2f", (double)fw6(L"6.5", &e, cloc)); } putchar('\n');
        wf64x_t fw7 = (wf64x_t)resolve_sym("wcstof64x", NULL, &prov);
        printf("SYM wcstof64x %s", prov); if (fw7) { wchar_t *e = NULL; printf(" | v=%.2f", (double)fw7(L"7.5", &e)); } putchar('\n');
        wf64xl_t fw8 = (wf64xl_t)resolve_sym("wcstof64x_l", NULL, &prov);
        printf("SYM wcstof64x_l %s", prov); if (fw8) { wchar_t *e = NULL; printf(" | v=%.2f", (double)fw8(L"8.5", &e, cloc)); } putchar('\n');
        wf128_t fw9 = (wf128_t)resolve_sym("wcstof128", NULL, &prov);
        printf("SYM wcstof128 %s", prov); if (fw9) { wchar_t *e = NULL; printf(" | v=%.2f", (double)fw9(L"9.5", &e)); } putchar('\n');
        wf128l_t fw10 = (wf128l_t)resolve_sym("wcstof128_l", NULL, &prov);
        printf("SYM wcstof128_l %s", prov); if (fw10) { wchar_t *e = NULL; printf(" | v=%.2f", (double)fw10(L"10.5", &e, cloc)); } putchar('\n');
        wf128i_t fw11 = (wf128i_t)resolve_sym("__wcstof128_internal", NULL, &prov);
        printf("SYM __wcstof128_internal %s", prov); if (fw11) { wchar_t *e = NULL; printf(" | v=%.2f", (double)fw11(L"11.5", &e, 0)); } putchar('\n');
    }
    if (cloc) freelocale(cloc);
}

static void run_sys_pthread_and_kernel_wrappers(const char *tmpd) {
    const char *prov = NULL;
    char f1[256]; snprintf(f1, sizeof(f1), "%s/gi1.dat", tmpd);
    int fd = open(f1, O_RDWR | O_CREAT | O_TRUNC, 0600);
    (void)write(fd, "GI_DATA", 7);

    /* mntent, file_change_detection, spwd, alias, netgr, grp, ruserpass (13) */
    {
        char mp[256]; snprintf(mp, sizeof(mp), "%s/mtab.tmp", tmpd);
        FILE *mf = fopen(mp, "w");
        fputs("/dev/sda1 / ext4 rw 0 1\n", mf);
        fclose(mf);
        typedef FILE *(*sm_t)(const char *, const char *);
        typedef struct mntent *(*gm_t)(FILE *, struct mntent *, char *, int);
        typedef int (*em_t)(FILE *);
        sm_t f_sm = (sm_t)resolve_sym("__setmntent", NULL, &prov);
        FILE *m = f_sm ? f_sm(mp, "r") : NULL;
        printf("SYM __setmntent %s | ok=%d\n", prov, m != NULL);
        gm_t f_gm = (gm_t)resolve_sym("__getmntent_r", NULL, &prov);
        printf("SYM __getmntent_r %s", prov);
        if (f_gm && m) { struct mntent me; char b[256]; struct mntent *r = f_gm(m, &me, b, 256); printf(" | ok=%d,fs=%s,ty=%s", r != NULL, r ? r->mnt_fsname : "", r ? r->mnt_type : ""); }
        putchar('\n');
        em_t f_em = (em_t)resolve_sym("__endmntent", NULL, &prov);
        printf("SYM __endmntent %s", prov); if (f_em && m) printf(" | r=%d", f_em(m)); putchar('\n');
        unlink(mp);

        unsigned char fc1[64] = {0}, fc2[64] = {0};
        typedef bool (*fcp_t)(void *, const char *);
        typedef void (*fcs_t)(void *, const struct stat *);
        typedef bool (*fcu_t)(const void *, const void *);
        fcp_t f_fcp = (fcp_t)resolve_sym("__file_change_detection_for_path", NULL, &prov);
        printf("SYM __file_change_detection_for_path %s", prov);
        if (f_fcp) printf(" | ok=%d", f_fcp(fc1, f1) != 0);
        putchar('\n');
        fcs_t f_fcs = (fcs_t)resolve_sym("__file_change_detection_for_stat", NULL, &prov);
        printf("SYM __file_change_detection_for_stat %s", prov);
        if (f_fcs) { struct stat st; stat(f1, &st); f_fcs(fc2, &st); printf(" | ok=1"); }
        putchar('\n');
        fcu_t f_fcu = (fcu_t)resolve_sym("__file_is_unchanged", NULL, &prov);
        printf("SYM __file_is_unchanged %s", prov);
        if (f_fcu) printf(" | eq=%d", f_fcu(fc1, fc2) != 0);
        putchar('\n');

        typedef struct spwd *(*ss_t)(const char *);
        typedef int (*ssr_t)(const char *, struct spwd *, char *, size_t, struct spwd **);
        ss_t f_ss = (ss_t)resolve_sym("sgetspent", NULL, &prov);
        printf("SYM sgetspent %s", prov); if (f_ss) { struct spwd *sp = f_ss("alice:x:19000:0:99999:7:::"); printf(" | ok=%d,n=%s,lst=%ld", sp != NULL, sp ? sp->sp_namp : "", sp ? sp->sp_lstchg : -1L); } putchar('\n');
        ssr_t f_ssr = (ssr_t)resolve_sym("sgetspent_r", NULL, &prov);
        printf("SYM sgetspent_r %s", prov); if (f_ssr) { struct spwd sp, *res = NULL; char b[256]; int r = f_ssr("bob:!:19001:0:99999:7:::", &sp, b, 256, &res); printf(" | r=%d,n=%s", r, res ? res->sp_namp : ""); } putchar('\n');

        typedef void (*sa_t)(void);
        sa_t f_sa = (sa_t)resolve_sym("setaliasent", NULL, &prov);
        printf("SYM setaliasent %s", prov); if (f_sa) { f_sa(); printf(" | ok=1"); } putchar('\n');

        typedef int (*ing_t)(const char *, const char *, const char *, const char *);
        ing_t f_ing = (ing_t)resolve_sym("innetgr", NULL, &prov);
        printf("SYM innetgr %s", prov); if (f_ing) printf(" | r=%d", f_ing("nonexistent_flc_ng", "host", "user", "dom")); putchar('\n');

        typedef int (*gm_m_t)(gid_t);
        gm_m_t f_gmm = (gm_m_t)resolve_sym("group_member", NULL, &prov);
        printf("SYM group_member %s", prov); if (f_gmm) printf(" | eg=%d,no=%d", f_gmm(getegid()) != 0, f_gmm(999991) != 0); putchar('\n');

        typedef int (*mg_t)(struct group *, char *, char *, size_t, struct group *, char **);
        mg_t f_mg = (mg_t)resolve_sym("__merge_grp", NULL, &prov);
        printf("SYM __merge_grp %s", prov);
        if (f_mg) {
            fflush(NULL); pid_t c = fork();
            if (c == 0) {
                char *m1[] = {(char *)"a", NULL}; char *m2[] = {(char *)"b", NULL};
                struct group g1 = {(char *)"g", (char *)"x", 10, m1};
                struct group g2 = {(char *)"g", (char *)"x", 10, m2};
                char buf[512] = {0}; char *bp = buf;
                int r = f_mg(&g1, buf, buf, 512, &g2, &bp);
                _exit(r == 0 ? 10 : 20);
            }
            int st = 0; waitpid(c, &st, 0);
            printf(" | st=%d", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        }
        putchar('\n');

        typedef int (*rp_t)(const char *, char **, char **);
        rp_t f_rp = (rp_t)resolve_sym("ruserpass", NULL, &prov);
        printf("SYM ruserpass %s", prov);
        if (f_rp) { char *u = (char *)"u", *pw = (char *)"p"; setenv("NETRC", "/nonexistent_flc_netrc", 1); int r = f_rp("nohost.invalid", &u, &pw); unsetenv("NETRC"); printf(" | r=%d", r); }
        putchar('\n');
    }

    /* pthread/sched/lll/atfork (17) */
    {
        pthread_mutexattr_t ma; pthread_mutexattr_init(&ma);
        typedef int (*mas_t)(pthread_mutexattr_t *, int);
        typedef int (*mag_t)(const pthread_mutexattr_t *, int *);
        mas_t f1 = (mas_t)resolve_sym("pthread_mutexattr_setkind_np", NULL, &prov);
        printf("SYM pthread_mutexattr_setkind_np %s", prov); if (f1) printf(" | r=%d", f1(&ma, PTHREAD_MUTEX_RECURSIVE_NP)); putchar('\n');
        mag_t f2 = (mag_t)resolve_sym("pthread_mutexattr_getkind_np", NULL, &prov);
        printf("SYM pthread_mutexattr_getkind_np %s", prov); if (f2) { int v = -1; int r = f2(&ma, &v); printf(" | r=%d,v=%d", r, v); } putchar('\n');
        mas_t f3 = (mas_t)resolve_sym("pthread_mutexattr_setprioceiling", NULL, &prov);
        printf("SYM pthread_mutexattr_setprioceiling %s", prov); if (f3) printf(" | r=%d", f3(&ma, 0)); putchar('\n');
        mag_t f4 = (mag_t)resolve_sym("pthread_mutexattr_getprioceiling", NULL, &prov);
        printf("SYM pthread_mutexattr_getprioceiling %s", prov); if (f4) { int v = -1; int r = f4(&ma, &v); printf(" | r=%d,v=%d", r, v); } putchar('\n');
        mas_t f5 = (mas_t)resolve_sym("pthread_mutexattr_setrobust_np", NULL, &prov);
        printf("SYM pthread_mutexattr_setrobust_np %s", prov); if (f5) printf(" | r=%d", f5(&ma, PTHREAD_MUTEX_ROBUST_NP)); putchar('\n');
        mag_t f6 = (mag_t)resolve_sym("pthread_mutexattr_getrobust_np", NULL, &prov);
        printf("SYM pthread_mutexattr_getrobust_np %s", prov); if (f6) { int v = -1; int r = f6(&ma, &v); printf(" | r=%d,v=%d", r, v); } putchar('\n');
        pthread_mutexattr_destroy(&ma);

        pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
        typedef int (*mc_t)(pthread_mutex_t *);
        mc_t f_mc = (mc_t)resolve_sym("pthread_mutex_consistent_np", NULL, &prov);
        printf("SYM pthread_mutex_consistent_np %s", prov); if (f_mc) printf(" | r=%d", f_mc(&m)); putchar('\n');
        pthread_mutex_destroy(&m);

        pthread_rwlockattr_t ra; pthread_rwlockattr_init(&ra);
        typedef int (*ras_t)(pthread_rwlockattr_t *, int);
        typedef int (*rag_t)(const pthread_rwlockattr_t *, int *);
        ras_t f7 = (ras_t)resolve_sym("pthread_rwlockattr_setkind_np", NULL, &prov);
        printf("SYM pthread_rwlockattr_setkind_np %s", prov); if (f7) printf(" | r=%d", f7(&ra, PTHREAD_RWLOCK_PREFER_WRITER_NP)); putchar('\n');
        rag_t f8 = (rag_t)resolve_sym("pthread_rwlockattr_getkind_np", NULL, &prov);
        printf("SYM pthread_rwlockattr_getkind_np %s", prov); if (f8) { int v = -1; int r = f8(&ra, &v); printf(" | r=%d,v=%d", r, v); } putchar('\n');
        pthread_rwlockattr_destroy(&ra);

        typedef int (*psp_t)(pthread_t, int);
        psp_t f_psp = (psp_t)resolve_sym("pthread_setschedprio", NULL, &prov);
        printf("SYM pthread_setschedprio %s", prov); if (f_psp) printf(" | r=%d", f_psp(pthread_self(), 0)); putchar('\n');

        typedef int (*sgp_t)(pid_t, struct sched_param *);
        typedef int (*sgs_t)(pid_t);
        typedef int (*sss_t)(pid_t, int, const struct sched_param *);
        typedef int (*sy_t)(void);
        struct sched_param sp = {0};
        sgp_t f_sgp = (sgp_t)resolve_sym("__sched_getparam", NULL, &prov);
        printf("SYM __sched_getparam %s", prov); if (f_sgp) printf(" | r=%d,p=%d", f_sgp(0, &sp), sp.sched_priority); putchar('\n');
        sgs_t f_sgs = (sgs_t)resolve_sym("__sched_getscheduler", NULL, &prov);
        int pol = f_sgs ? f_sgs(0) : -1;
        printf("SYM __sched_getscheduler %s | p=%d\n", prov, pol);
        sss_t f_sss = (sss_t)resolve_sym("__sched_setscheduler", NULL, &prov);
        printf("SYM __sched_setscheduler %s", prov); if (f_sss) printf(" | r=%d", f_sss(0, pol, &sp)); putchar('\n');
        sy_t f_sy = (sy_t)resolve_sym("__sched_yield", NULL, &prov);
        printf("SYM __sched_yield %s", prov); if (f_sy) printf(" | r=%d", f_sy()); putchar('\n');

        typedef void (*lw_t)(int *, int);
        lw_t f_lw = (lw_t)resolve_sym("__lll_lock_wait_private", NULL, &prov);
        printf("SYM __lll_lock_wait_private %s", prov); if (f_lw) { int ft = 0; f_lw(&ft, 0); printf(" | ft=%d", ft); } putchar('\n');
        lw_t f_wk = (lw_t)resolve_sym("__lll_lock_wake_private", NULL, &prov);
        printf("SYM __lll_lock_wake_private %s", prov); if (f_wk) { int ft = 0; f_wk(&ft, 0); printf(" | ok=1"); } putchar('\n');

        typedef int (*raf_t)(void (*)(void), void (*)(void), void (*)(void), void *);
        raf_t f_raf = (raf_t)resolve_sym("__register_atfork", NULL, &prov);
        printf("SYM __register_atfork %s", prov); if (f_raf) printf(" | r=%d", f_raf(dummy_atfork, dummy_atfork, dummy_atfork, NULL)); putchar('\n');
    }

    /* syscalls / nocancel / sig / mm / libc helpers (55) */
    {
        typedef pid_t (*pid_t_fn)(void);
        pid_t_fn f_gp = (pid_t_fn)resolve_sym("__getpid", "getpid", &prov);
        printf("SYM __getpid %s", prov); if (f_gp) printf(" | eq=%d", f_gp() == getpid()); putchar('\n');
        pid_t_fn f_gt1 = (pid_t_fn)resolve_sym("gettid", NULL, &prov);
        printf("SYM gettid %s", prov); if (f_gt1) printf(" | gt0=%d", f_gt1() > 0); putchar('\n');
        pid_t_fn f_gt2 = (pid_t_fn)resolve_sym("__gettid", "gettid", &prov);
        printf("SYM __gettid %s", prov); if (f_gt2) printf(" | eq=%d", f_gt2() == gettid()); putchar('\n');

        typedef int (*grl_t)(int, struct rlimit *);
        grl_t f_grl = (grl_t)resolve_sym("__getrlimit", "getrlimit", &prov);
        printf("SYM __getrlimit %s", prov); if (f_grl) { struct rlimit rl; errno = 7777; int r = f_grl(RLIMIT_NOFILE, &rl); printf(" | r=%d,ok=%d,e=%d", r, rl.rlim_cur > 0, errno); } putchar('\n');

        typedef int (*fs64_t)(int, struct stat64 *);
        fs64_t f_fs64 = (fs64_t)resolve_sym("__fstat64", "fstat64", &prov);
        printf("SYM __fstat64 %s", prov); if (f_fs64) { struct stat64 st; errno = 7777; int r = f_fs64(fd, &st); printf(" | r=%d,sz=%lld,e=%d", r, (long long)st.st_size, errno); } putchar('\n');

        typedef void *(*mm_t)(void *, size_t, int, int, int, off_t);
        typedef int (*mp_t)(void *, size_t, int);
        typedef int (*mu_t)(void *, size_t);
        mm_t f_mm = (mm_t)resolve_sym("__mmap", "mmap", &prov);
        void *p = f_mm ? f_mm(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) : MAP_FAILED;
        printf("SYM __mmap %s | ok=%d\n", prov, p != MAP_FAILED);
        mp_t f_ma = (mp_t)resolve_sym("__madvise", "madvise", &prov);
        printf("SYM __madvise %s", prov); if (f_ma && p != MAP_FAILED) printf(" | r=%d", f_ma(p, 4096, MADV_NORMAL)); putchar('\n');
        mp_t f_mp = (mp_t)resolve_sym("__mprotect", "mprotect", &prov);
        printf("SYM __mprotect %s", prov); if (f_mp && p != MAP_FAILED) printf(" | r=%d", f_mp(p, 4096, PROT_READ)); putchar('\n');
        mu_t f_mu = (mu_t)resolve_sym("__munmap", "munmap", &prov);
        printf("SYM __munmap %s", prov); if (f_mu && p != MAP_FAILED) printf(" | r=%d", f_mu(p, 4096)); putchar('\n');

        typedef void *(*sb_t)(intptr_t);
        sb_t f_sb = (sb_t)resolve_sym("__sbrk", NULL, &prov);
        printf("SYM __sbrk %s", prov); if (f_sb) printf(" | ok=%d", f_sb(0) != (void *)-1); putchar('\n');
        sb_t f_dm = (sb_t)resolve_sym("__default_morecore", NULL, &prov);
        printf("SYM __default_morecore %s", prov); if (f_dm) printf(" | ok=%d", f_dm(0) != NULL); putchar('\n');

        typedef int (*ac_t)(size_t);
        ac_t f_ac = (ac_t)resolve_sym("__libc_alloca_cutoff", NULL, &prov);
        printf("SYM __libc_alloca_cutoff %s", prov); if (f_ac) printf(" | s=%d,b=%d", f_ac(64) != 0, f_ac(100000000UL) != 0); putchar('\n');
        ac_t f_ua = (ac_t)resolve_sym("__libc_use_alloca", "__libc_alloca_cutoff", &prov);
        printf("SYM __libc_use_alloca %s", prov); if (f_ua) printf(" | s=%d,b=%d", f_ua(64) != 0, f_ua(100000000UL) != 0); putchar('\n');

        typedef struct mallinfo (*mi_t)(void);
        mi_t f_mi = (mi_t)resolve_sym("__libc_mallinfo", "mallinfo", &prov);
        printf("SYM __libc_mallinfo %s", prov); if (f_mi) { struct mallinfo m = f_mi(); printf(" | ok=%d", m.arena >= 0); } putchar('\n');
        typedef int (*mo_t)(int, int);
        mo_t f_mo = (mo_t)resolve_sym("__libc_mallopt", "mallopt", &prov);
        printf("SYM __libc_mallopt %s", prov); if (f_mo) printf(" | ok=%d", f_mo(M_MMAP_THRESHOLD, 131072) >= 0); putchar('\n');

        typedef char *(*sg_t)(const char *);
        sg_t f_sg = (sg_t)resolve_sym("__libc_secure_getenv", "secure_getenv", &prov);
        printf("SYM __libc_secure_getenv %s", prov);
        if (f_sg) { setenv("FLC_W6_E", "xyz", 1); const char *v = f_sg("FLC_W6_E"); unsetenv("FLC_W6_E"); printf(" | s=%s", v ? v : "NULL"); }
        putchar('\n');

        typedef int (*fc_t)(int, int, ...);
        fc_t f_fc = (fc_t)resolve_sym("__libc_fcntl64", "fcntl", &prov);
        printf("SYM __libc_fcntl64 %s", prov); if (f_fc) { errno = 7777; printf(" | r=%d,e=%d", f_fc(fd, F_GETFD) >= 0, errno); } putchar('\n');

        typedef ssize_t (*mr_t)(int, void *, size_t, long, int);
        typedef int (*ms_t)(int, const void *, size_t, int);
        mr_t f_mr = (mr_t)resolve_sym("__libc_msgrcv", "msgrcv", &prov);
        printf("SYM __libc_msgrcv %s", prov); if (f_mr) { char b[16]; errno = 7777; printf(" | r=%zd,e=%d", f_mr(-1, b, 8, 0, IPC_NOWAIT), errno); } putchar('\n');
        ms_t f_ms = (ms_t)resolve_sym("__libc_msgsnd", "msgsnd", &prov);
        printf("SYM __libc_msgsnd %s", prov); if (f_ms) { struct { long mtype; char mtext[4]; } m = {1, "hi"}; errno = 7777; printf(" | r=%d,e=%d", f_ms(-1, &m, 2, IPC_NOWAIT), errno); } putchar('\n');

        typedef void *(*mps_t)(void *, char, char, uint16_t, uint16_t, uint32_t, uint32_t, uint64_t, uint64_t, size_t);
        mps_t f_mps = (mps_t)resolve_sym("__mempcpy_small", NULL, &prov);
        printf("SYM __mempcpy_small %s", prov);
        if (f_mps) { char b[16] = {0}; char *end = (char *)f_mps(b, 'A', 'B', 0, 0, 0, 0, 0, 0, 2); printf(" | off=%ld,c0=%c,c1=%c", (long)(end - b), b[0], b[1]); }
        putchar('\n');

        /* nocancel open/open64/write/read/pread64 */
        char ncp[256]; snprintf(ncp, sizeof(ncp), "%s/nc.dat", tmpd);
        typedef int (*op_t)(const char *, int, ...);
        typedef ssize_t (*wr_t)(int, const void *, size_t);
        typedef ssize_t (*rd_t)(int, void *, size_t);
        typedef ssize_t (*pr64_t)(int, void *, size_t, off64_t);
        op_t f_op = (op_t)resolve_sym("__open_nocancel", "open", &prov);
        int nfd = f_op ? f_op(ncp, O_RDWR | O_CREAT | O_TRUNC, 0600) : -1;
        printf("SYM __open_nocancel %s | ok=%d\n", prov, nfd >= 0);
        wr_t f_wr = (wr_t)resolve_sym("__write_nocancel", "write", &prov);
        printf("SYM __write_nocancel %s", prov); if (f_wr && nfd >= 0) printf(" | n=%zd", f_wr(nfd, "NOCAN", 5)); putchar('\n');
        lseek(nfd, 0, SEEK_SET);
        rd_t f_rd = (rd_t)resolve_sym("__read_nocancel", "read", &prov);
        printf("SYM __read_nocancel %s", prov); if (f_rd && nfd >= 0) { char b[8] = {0}; ssize_t n = f_rd(nfd, b, 5); printf(" | n=%zd,s=%s", n, b); } putchar('\n');
        pr64_t f_pr64 = (pr64_t)resolve_sym("__pread64_nocancel", "pread64", &prov);
        printf("SYM __pread64_nocancel %s", prov); if (f_pr64 && nfd >= 0) { char b[8] = {0}; ssize_t n = f_pr64(nfd, b, 3, 2); printf(" | n=%zd,s=%s", n, b); } putchar('\n');
        if (nfd >= 0) close(nfd);
        op_t f_op64 = (op_t)resolve_sym("__open64_nocancel", "open64", &prov);
        int nfd2 = f_op64 ? f_op64(ncp, O_RDONLY) : -1;
        printf("SYM __open64_nocancel %s | ok=%d\n", prov, nfd2 >= 0);
        if (nfd2 >= 0) close(nfd2);
        unlink(ncp);

        /* __socket, __recv, __sendmmsg */
        typedef int (*sk_t)(int, int, int);
        typedef ssize_t (*rc_t)(int, void *, size_t, int);
        typedef int (*smm_t)(int, struct mmsghdr *, unsigned int, int);
        sk_t f_sk = (sk_t)resolve_sym("__socket", "socket", &prov);
        int s0 = f_sk ? f_sk(AF_UNIX, SOCK_DGRAM, 0) : -1;
        printf("SYM __socket %s | ok=%d\n", prov, s0 >= 0);
        if (s0 >= 0) close(s0);
        int sv[2]; socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
        smm_t f_smm = (smm_t)resolve_sym("__sendmmsg", "sendmmsg", &prov);
        printf("SYM __sendmmsg %s", prov);
        if (f_smm) {
            struct iovec iv = {(void *)"SMM", 3};
            struct mmsghdr mh; memset(&mh, 0, sizeof(mh));
            mh.msg_hdr.msg_iov = &iv; mh.msg_hdr.msg_iovlen = 1;
            int r = f_smm(sv[0], &mh, 1, 0);
            printf(" | r=%d,len=%u", r, mh.msg_len);
        }
        putchar('\n');
        rc_t f_rc = (rc_t)resolve_sym("__recv", "recv", &prov);
        printf("SYM __recv %s", prov);
        if (f_rc) { char b[8] = {0}; ssize_t n = f_rc(sv[1], b, 3, 0); printf(" | n=%zd,s=%s", n, b); }
        putchar('\n');
        close(sv[0]); close(sv[1]);

        /* __shm_get_name */
        typedef int (*shmn_t)(void *, const char *, bool);
        shmn_t f_shmn = (shmn_t)resolve_sym("__shm_get_name", NULL, &prov);
        printf("SYM __shm_get_name %s", prov);
        if (f_shmn) { char out[512] = {0}; int r = f_shmn(out, "/flc_shm_t", false); printf(" | r=%d,ok=%d", r, strstr(out, "flc_shm_t") != NULL); }
        putchar('\n');

        /* __sigaddset, __sigdelset, __sigismember, __sysv_signal, __sigpause, __sigtimedwait */
        sigset_t ss; sigemptyset(&ss);
        typedef int (*sigm_t)(sigset_t *, int);
        typedef int (*sigq_t)(const sigset_t *, int);
        sigm_t f_sa = (sigm_t)resolve_sym("__sigaddset", "sigaddset", &prov);
        printf("SYM __sigaddset %s", prov); if (f_sa) printf(" | r=%d", f_sa(&ss, SIGUSR1)); putchar('\n');
        sigq_t f_si = (sigq_t)resolve_sym("__sigismember", "sigismember", &prov);
        printf("SYM __sigismember %s", prov); if (f_si) printf(" | m=%d", f_si(&ss, SIGUSR1)); putchar('\n');
        sigm_t f_sd = (sigm_t)resolve_sym("__sigdelset", "sigdelset", &prov);
        printf("SYM __sigdelset %s", prov); if (f_sd) printf(" | r=%d,m=%d", f_sd(&ss, SIGUSR1), sigismember(&ss, SIGUSR1)); putchar('\n');

        typedef sighandler_t (*svs_t)(int, sighandler_t);
        svs_t f_svs = (svs_t)resolve_sym("__sysv_signal", NULL, &prov);
        printf("SYM __sysv_signal %s", prov);
        if (f_svs) { sighandler_t old = f_svs(SIGUSR2, sv_h); g_sv_sig = 0; raise(SIGUSR2); f_svs(SIGUSR2, old); printf(" | got=%d", g_sv_sig == SIGUSR2); }
        putchar('\n');

        typedef int (*spau_t)(int, int);
        spau_t f_spau = (spau_t)resolve_sym("__sigpause", NULL, &prov);
        printf("SYM __sigpause %s", prov);
        if (f_spau) {
            fflush(NULL); pid_t c = fork();
            if (c == 0) { signal(SIGALRM, sv_h); ualarm(15000, 0); int r = f_spau(SIGUSR1, 1); _exit((r == -1 && errno == EINTR) ? 42 : 99); }
            int st = 0; waitpid(c, &st, 0); printf(" | code=%d", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        }
        putchar('\n');

        typedef int (*stw_t)(const sigset_t *, siginfo_t *, const struct timespec *);
        stw_t f_stw = (stw_t)resolve_sym("__sigtimedwait", "sigtimedwait", &prov);
        printf("SYM __sigtimedwait %s", prov);
        if (f_stw) {
            sigset_t s, old; sigemptyset(&s); sigaddset(&s, SIGUSR1);
            sigprocmask(SIG_BLOCK, &s, &old);
            struct timespec ts = {0, 1000};
            errno = 7777;
            int r = f_stw(&s, NULL, &ts);
            int e1 = errno;
            sigprocmask(SIG_SETMASK, &old, NULL);
            printf(" | r=%d,e=%d", r, e1);
        }
        putchar('\n');

        /* __times, __x86_get_cpuid_feature_leaf, cfgetibaud, cfgetobaud, dysize, ftime, utime, utimes, futimes, futimesat, lutimes, parse_printf_format, re_comp, re_exec, setfsgid, setfsuid, ttyslot, isastream, xprt_register/unregister */
        typedef clock_t (*tms_t)(struct tms *);
        tms_t f_tms = (tms_t)resolve_sym("__times", "times", &prov);
        printf("SYM __times %s", prov); if (f_tms) { struct tms t; printf(" | ok=%d", f_tms(&t) != (clock_t)-1); } putchar('\n');

        typedef const void *(*cpuid_t)(unsigned int);
        cpuid_t f_cp = (cpuid_t)resolve_sym("__x86_get_cpuid_feature_leaf", NULL, &prov);
        printf("SYM __x86_get_cpuid_feature_leaf %s", prov); if (f_cp) printf(" | nn=%d", f_cp(0) != NULL); putchar('\n');

        struct termios tt; memset(&tt, 0, sizeof(tt)); cfsetispeed(&tt, B9600); cfsetospeed(&tt, B19200);
        typedef speed_t (*cfgb_t)(const struct termios *);
        cfgb_t f_cib = (cfgb_t)resolve_sym("cfgetibaud", "cfgetispeed", &prov);
        printf("SYM cfgetibaud %s", prov); if (f_cib) printf(" | s=%u", (unsigned)f_cib(&tt)); putchar('\n');
        cfgb_t f_cob = (cfgb_t)resolve_sym("cfgetobaud", "cfgetospeed", &prov);
        printf("SYM cfgetobaud %s", prov); if (f_cob) printf(" | s=%u", (unsigned)f_cob(&tt)); putchar('\n');

        typedef int (*dy_t)(int);
        dy_t f_dy = (dy_t)resolve_sym("dysize", NULL, &prov);
        printf("SYM dysize %s", prov); if (f_dy) printf(" | %d,%d,%d", f_dy(2000), f_dy(1900), f_dy(2024)); putchar('\n');

        typedef int (*ftm_t)(struct timeb *);
        ftm_t f_ftm = (ftm_t)resolve_sym("ftime", NULL, &prov);
        printf("SYM ftime %s", prov); if (f_ftm) { struct timeb tb = {0}; int r = f_ftm(&tb); printf(" | r=%d,ok=%d", r, tb.time > 1000000000); } putchar('\n');

        typedef int (*ut_t)(const char *, const struct utimbuf *);
        typedef int (*uts_t)(const char *, const struct timeval[2]);
        typedef int (*fut_t)(int, const struct timeval[2]);
        typedef int (*futa_t)(int, const char *, const struct timeval[2]);
        ut_t f_ut = (ut_t)resolve_sym("utime", NULL, &prov);
        printf("SYM utime %s", prov); if (f_ut) { struct utimbuf ub = {1700000010, 1700000020}; printf(" | r=%d", f_ut(f1, &ub)); } putchar('\n');
        uts_t f_uts = (uts_t)resolve_sym("utimes", NULL, &prov);
        printf("SYM utimes %s", prov); if (f_uts) { struct timeval tv[2] = {{1700000030,0},{1700000040,0}}; printf(" | r=%d", f_uts(f1, tv)); } putchar('\n');
        fut_t f_fut = (fut_t)resolve_sym("futimes", NULL, &prov);
        printf("SYM futimes %s", prov); if (f_fut) { struct timeval tv[2] = {{1700000050,0},{1700000060,0}}; printf(" | r=%d", f_fut(fd, tv)); } putchar('\n');
        futa_t f_futa = (futa_t)resolve_sym("futimesat", NULL, &prov);
        printf("SYM futimesat %s", prov); if (f_futa) { struct timeval tv[2] = {{1700000070,0},{1700000080,0}}; printf(" | r=%d", f_futa(AT_FDCWD, f1, tv)); } putchar('\n');
        uts_t f_lut = (uts_t)resolve_sym("lutimes", NULL, &prov);
        printf("SYM lutimes %s", prov); if (f_lut) { struct timeval tv[2] = {{1700000090,0},{1700000100,0}}; printf(" | r=%d", f_lut(f1, tv)); } putchar('\n');

        typedef size_t (*ppf_t)(const char *, size_t, int *);
        ppf_t f_ppf = (ppf_t)resolve_sym("parse_printf_format", NULL, &prov);
        printf("SYM parse_printf_format %s", prov);
        if (f_ppf) { int tys[8] = {0}; size_t n = f_ppf("%d %s %f", 8, tys); printf(" | n=%zu,%d,%d,%d", n, tys[0], tys[1], tys[2]); }
        putchar('\n');

        typedef char *(*rcmp_t)(const char *);
        typedef int (*rex_t)(const char *);
        rcmp_t f_rcmp = (rcmp_t)resolve_sym("re_comp", NULL, &prov);
        printf("SYM re_comp %s", prov); if (f_rcmp) printf(" | ok=%d", f_rcmp("^[a-z]+[0-9]+$") == NULL); putchar('\n');
        rex_t f_rex = (rex_t)resolve_sym("re_exec", NULL, &prov);
        printf("SYM re_exec %s", prov); if (f_rex) printf(" | %d,%d", f_rex("abc123"), f_rex("123abc")); putchar('\n');

        typedef int (*fsu_t)(uid_t);
        fsu_t f_fsu = (fsu_t)resolve_sym("setfsuid", NULL, &prov);
        printf("SYM setfsuid %s", prov); if (f_fsu) printf(" | eq=%d", (uid_t)f_fsu(geteuid()) == geteuid()); putchar('\n');
        typedef int (*fsg_t)(gid_t);
        fsg_t f_fsg = (fsg_t)resolve_sym("setfsgid", NULL, &prov);
        printf("SYM setfsgid %s", prov); if (f_fsg) printf(" | eq=%d", (gid_t)f_fsg(getegid()) == getegid()); putchar('\n');

        typedef int (*ts_t)(void);
        ts_t f_ts = (ts_t)resolve_sym("ttyslot", NULL, &prov);
        printf("SYM ttyslot %s", prov); if (f_ts) printf(" | ge0=%d", f_ts() >= 0); putchar('\n');

        typedef int (*isa_t)(int);
        isa_t f_isa = (isa_t)resolve_sym("isastream", NULL, &prov);
        printf("SYM isastream %s", prov); if (f_isa) { errno = 7777; int r1 = f_isa(fd); int r2 = f_isa(-1); printf(" | r1=%d,r2=%d,e=%d", r1, r2, errno); } putchar('\n');

        typedef void *(*sraw_t)(void);
        typedef void (*xr_t)(void *);
        sraw_t f_raw = (sraw_t)dlsym(RTLD_DEFAULT, "svcraw_create");
        if (!f_raw) f_raw = (sraw_t)dlvsym(RTLD_DEFAULT, "svcraw_create", "GLIBC_2.2.5");
        void *xp = f_raw ? f_raw() : NULL;
        xr_t f_xreg = (xr_t)resolve_sym("xprt_register", NULL, &prov);
        printf("SYM xprt_register %s", prov); if (f_xreg && xp) { f_xreg(xp); printf(" | ok=1"); } putchar('\n');
        xr_t f_xunr = (xr_t)resolve_sym("xprt_unregister", NULL, &prov);
        printf("SYM xprt_unregister %s", prov); if (f_xunr && xp) { f_xunr(xp); printf(" | ok=1"); } putchar('\n');
    }

    /* Historical/unprivileged/ENOSYS/EPERM kernel wrappers (exact rc + errno parity!) (30) */
    {
        typedef int (*f0_t)(void);
        typedef int (*f1i_t)(int);
        typedef int (*f1l_t)(long);
        typedef int (*f1p_t)(const void *);
        typedef int (*f2pi_t)(const char *, int);
        typedef int (*f2ii_t)(int, int);
        typedef int (*f3i_t)(int, unsigned long, unsigned long);
        typedef int (*f3p_t)(int, void *, int);
        typedef int (*f4m_t)(int, void *, void *, int);
        typedef int (*f5m_t)(int, void *, void *, int, int);

        #define TEST_ERR(name, call_expr) do { \
            void *p_ = resolve_sym(name, NULL, &prov); \
            printf("SYM %s %s", name, prov); \
            if (p_) { errno = 7777; int r_ = (call_expr); printf(" | r=%d,e=%d", r_, errno); } \
            putchar('\n'); \
        } while (0)

        TEST_ERR("chflags", ((f2pi_t)p_)(f1, 0));
        TEST_ERR("fchflags", ((f2ii_t)p_)(fd, 0));
        TEST_ERR("lchmod", ((f2pi_t)p_)(f1, 0600));
        TEST_ERR("fattach", ((int (*)(int, const char *))p_)(fd, f1));
        TEST_ERR("fdetach", ((int (*)(const char *))p_)(f1));
        TEST_ERR("getmsg", ((f4m_t)p_)(fd, NULL, NULL, 0));
        TEST_ERR("getpmsg", ((f5m_t)p_)(fd, NULL, NULL, 0, 0));
        TEST_ERR("putmsg", ((f4m_t)p_)(fd, NULL, NULL, 0));
        TEST_ERR("putpmsg", ((f5m_t)p_)(fd, NULL, NULL, 0, 0));
        TEST_ERR("gtty", ((f3p_t)p_)(fd, NULL, 0));
        TEST_ERR("stty", ((f3p_t)p_)(fd, NULL, 0));
        TEST_ERR("revoke", ((int (*)(const char *))p_)(f1));
        TEST_ERR("sprofil", ((int (*)(void *, int, struct timeval *, unsigned int))p_)(NULL, 0, NULL, 0));
        TEST_ERR("sstk", ((void *(*)(int))p_)(0) == (void *)-1 ? -1 : 0);
        { time_t t0_ = 1700000000; TEST_ERR("stime", ((int (*)(const time_t *))p_)(&t0_)); }
        TEST_ERR("sysctl", ((int (*)(int *, int, void *, size_t *, void *, size_t))p_)(NULL, 0, NULL, NULL, NULL, 0));
        TEST_ERR("uselib", ((int (*)(const char *))p_)("/nonexistent_flc_lib"));
        TEST_ERR("ustat", ((int (*)(dev_t, void *))p_)(0, NULL));
        TEST_ERR("vhangup", ((f0_t)p_)());
        TEST_ERR("delete_module", ((f2pi_t)p_)("nonexistent_flc_mod", 0));
        TEST_ERR("init_module", ((int (*)(void *, unsigned long, const char *))p_)(NULL, 0, ""));
        TEST_ERR("ioperm", ((int (*)(unsigned long, unsigned long, int))p_)(0, 1, 1));
        TEST_ERR("iopl", ((f1i_t)p_)(3));
        TEST_ERR("klogctl", ((int (*)(int, char *, int))p_)(10, NULL, 0));
        TEST_ERR("modify_ldt", ((int (*)(int, void *, unsigned long))p_)(99, NULL, 0));
        TEST_ERR("nfsservctl", ((int (*)(int, void *, void *))p_)(0, NULL, NULL));
        TEST_ERR("sethostid", ((f1l_t)p_)(0));
        TEST_ERR("setlogin", ((int (*)(const char *))p_)("nobody"));
        { struct timeval tv0_ = {1700000000, 0}; TEST_ERR("settimeofday", ((int (*)(const struct timeval *, const void *))p_)(&tv0_, NULL)); }
        #undef TEST_ERR

        /* __libc_fatal in child */
        typedef void (*fat_t)(const char *);
        fat_t f_fat = (fat_t)resolve_sym("__libc_fatal", NULL, &prov);
        printf("SYM __libc_fatal %s", prov);
        if (f_fat) {
            fflush(NULL); pid_t c = fork();
            if (c == 0) { int dn = open("/dev/null", O_WRONLY); if (dn >= 0) { dup2(dn, 2); close(dn); } f_fat("fatal test\n"); _exit(0); }
            int st = 0; waitpid(c, &st, 0);
            printf(" | term=%d", WIFSIGNALED(st) != 0);
        }
        putchar('\n');
    }

    close(fd);
    unlink(f1);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : (getenv("FLC_WAVE_TMP") ? getenv("FLC_WAVE_TMP") : ".");
    char tmpd[256];
    snprintf(tmpd, sizeof(tmpd), "%s/flc_w6_XXXXXX", base);
    if (!mkdtemp(tmpd)) { perror("mkdtemp"); return 1; }
    run_locale_ctype_stdio_obstack(tmpd);
    run_trees_abs_inet_dns();
    run_float_strfrom_wcstof();
    run_sys_pthread_and_kernel_wrappers(tmpd);
    rmdir(tmpd);
    return 0;
}

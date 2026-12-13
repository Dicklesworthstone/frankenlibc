/* diff_wraps_burndown_live.c — Live strict+hardened vs host-glibc differential
 * verification harness for cleanly native WrapsHostLibc burn-down & core POSIX/GNU
 * semantic promotion (bd-reality-202609-lx578q.29 / .30).
 *
 * Every reported symbol emits:
 *   SYM <name> <provider_basename> <deterministic_result>
 * so the Python driver verifies:
 *   1. dladdr resolves <name> inside libfrankenlibc_abi.so in both strict & hardened runs
 *   2. deterministic outputs, buffers, and errno match stock glibc byte-for-byte
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <error.h>
#include <execinfo.h>
#include <fcntl.h>
#include <fenv.h>
#include <ftw.h>
#include <getopt.h>
#include <glob.h>
#include <grp.h>
#include <inttypes.h>
#include <limits.h>
#include <locale.h>
#include <malloc.h>
#include <net/if.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <resolv.h>
#include <sched.h>
#include <search.h>
#include <semaphore.h>
#include <shadow.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/select.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <termios.h>
#include <threads.h>
#include <time.h>
#include <uchar.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>

static const char *flc_tmp_base(void) {
    const char *d = getenv("FLC_WAVE_TMP");
    return (d && d[0]) ? d : "/tmp";
}

static FILE *flc_tmpfile(void) {
    const char *d = getenv("FLC_WAVE_TMP");
    if (d && d[0]) {
        char pat[512];
        snprintf(pat, sizeof(pat), "%s/flc_w1_tf_XXXXXX", d);
        int fd = mkstemp(pat);
        if (fd >= 0) {
            unlink(pat);
            FILE *fp = fdopen(fd, "w+");
            if (fp) return fp;
            close(fd);
        }
    }
    return tmpfile();
}

static const char *prov_of(const char *sym) {
    void *p = dlsym(RTLD_DEFAULT, sym);
    if (!p) {
        static const char *vers[] = {
            "GLIBC_2.2.5", "GLIBC_2.3", "GLIBC_2.3.4", "GLIBC_2.4", "GLIBC_2.7",
            "GLIBC_2.17", "GLIBC_2.25", "GLIBC_2.26", "GLIBC_2.27", "GLIBC_2.28",
            "GLIBC_2.30", "GLIBC_2.32", "GLIBC_2.33", "GLIBC_2.34", "GLIBC_2.38",
            "GLIBC_2.39", "GLIBC_2.40", "GLIBC_2.41", "GLIBC_2.42", "GLIBC_2.43", NULL
        };
        for (int i = 0; vers[i] && !p; i++) p = dlvsym(RTLD_DEFAULT, sym, vers[i]);
    }
    if (!p) return "MISSING";
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr(p, &info) && info.dli_fname) {
        const char *slash = strrchr(info.dli_fname, '/');
        return slash ? slash + 1 : info.dli_fname;
    }
    return "UNKNOWN";
}

static void *sym_ptr(const char *sym) {
    void *p = dlsym(RTLD_DEFAULT, sym);
    if (!p) {
        static const char *vers[] = {
            "GLIBC_2.2.5", "GLIBC_2.3", "GLIBC_2.3.4", "GLIBC_2.4", "GLIBC_2.7",
            "GLIBC_2.17", "GLIBC_2.25", "GLIBC_2.26", "GLIBC_2.27", "GLIBC_2.28",
            "GLIBC_2.30", "GLIBC_2.32", "GLIBC_2.33", "GLIBC_2.34", "GLIBC_2.38",
            "GLIBC_2.39", "GLIBC_2.40", "GLIBC_2.41", "GLIBC_2.42", "GLIBC_2.43", NULL
        };
        for (int i = 0; vers[i] && !p; i++) p = dlvsym(RTLD_DEFAULT, sym, vers[i]);
    }
    return p;
}

static void report(const char *sym, const char *fmt, ...) {
    va_list ap;
    printf("SYM %s %s ", sym, prov_of(sym));
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
}

/* ---------------- 1. fenv_abi (math_abi module rows) ---------------- */
static void test_fenv(void) {
    int prev = fegetexcept();
    report("fegetexcept", "%d", prev);
    int e1 = feenableexcept(FE_DIVBYZERO);
    int d1 = fedisableexcept(FE_DIVBYZERO);
    report("feenableexcept", "%d", e1);
    report("fedisableexcept", "%d", d1);
    feclearexcept(FE_ALL_EXCEPT);
    int s1 = fesetexcept(FE_INVALID);
    fexcept_t flag = 0;
    fegetexceptflag(&flag, FE_ALL_EXCEPT);
    int t1 = fetestexceptflag(&flag, FE_INVALID | FE_DIVBYZERO);
    feclearexcept(FE_ALL_EXCEPT);
    report("fesetexcept", "%d", s1);
    report("fetestexceptflag", "%d", t1);
    femode_t mode;
    int gm = fegetmode(&mode);
    int sm = fesetmode(&mode);
    report("fegetmode", "%d", gm);
    report("fesetmode", "%d", sm);
}

/* ---------------- 2. ctype_abi (all is-class / to-case / _l) ---------------- */
static void test_ctype(void) {
    static const struct { const char *name; int (*fn)(int); } fns[] = {
        {"isalnum", isalnum}, {"isalpha", isalpha}, {"isascii", isascii},
        {"isblank", isblank}, {"iscntrl", iscntrl}, {"isdigit", isdigit},
        {"isgraph", isgraph}, {"islower", islower}, {"isprint", isprint},
        {"ispunct", ispunct}, {"isspace", isspace}, {"isupper", isupper},
        {"isxdigit", isxdigit}, {"tolower", tolower}, {"toupper", toupper},
        {"toascii", toascii},
    };
    for (size_t i = 0; i < sizeof(fns)/sizeof(fns[0]); i++) {
        uint64_t h = 1469598103934665603ULL;
        for (int c = -1; c <= 255; c++) {
            int r = fns[i].fn(c);
            int norm = (fns[i].name[0] == 'i') ? (r != 0) : r;
            h = (h ^ (uint64_t)(uint32_t)norm) * 1099511628211ULL;
        }
        report(fns[i].name, "%016llx", (unsigned long long)h);
    }
    locale_t loc = newlocale(LC_CTYPE_MASK, "C", (locale_t)0);
    static const struct { const char *name; int (*fn)(int, locale_t); } lfns[] = {
        {"isalnum_l", isalnum_l}, {"isalpha_l", isalpha_l},
        {"isblank_l", isblank_l}, {"iscntrl_l", iscntrl_l}, {"isdigit_l", isdigit_l},
        {"isgraph_l", isgraph_l}, {"islower_l", islower_l}, {"isprint_l", isprint_l},
        {"ispunct_l", ispunct_l}, {"isspace_l", isspace_l}, {"isupper_l", isupper_l},
        {"isxdigit_l", isxdigit_l}, {"tolower_l", tolower_l}, {"toupper_l", toupper_l},
    };
    for (size_t i = 0; i < sizeof(lfns)/sizeof(lfns[0]); i++) {
        uint64_t h = 1469598103934665603ULL;
        for (int c = -1; c <= 255; c++) {
            int r = lfns[i].fn(c, loc);
            int norm = (lfns[i].name[0] == 'i') ? (r != 0) : r;
            h = (h ^ (uint64_t)(uint32_t)norm) * 1099511628211ULL;
        }
        report(lfns[i].name, "%016llx", (unsigned long long)h);
    }
    {
        static const char *dyn_l[] = {"__isascii_l", "__toascii_l", "isascii_l", "toascii_l"};
        for (size_t i = 0; i < 4; i++) {
            int (*fn)(int, locale_t) = sym_ptr(dyn_l[i]);
            if (!fn) continue;
            uint64_t h = 1469598103934665603ULL;
            for (int c = -1; c <= 255; c++) {
                int r = fn(c, loc);
                int norm = (strstr(dyn_l[i], "is") != NULL) ? (r != 0) : r;
                h = (h ^ (uint64_t)(uint32_t)norm) * 1099511628211ULL;
            }
            report(dyn_l[i], "%016llx", (unsigned long long)h);
        }
    }
    freelocale(loc);
}

/* ---------------- 3. stdlib_abi (58 WrapsHostLibc + core) ---------------- */
static int atexit_ran = 0;
static void on_atexit_cb(void) { atexit_ran = 1; write(1, "ATEXIT_OK", 9); }

static int run_fork_child(void (*fn)(void), char *out, size_t cap) {
    int pfd[2];
    if (pipe(pfd) != 0) return -999;
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], 1);
        dup2(pfd[1], 2);
        close(pfd[1]);
        fn();
        _exit(0);
    }
    close(pfd[1]);
    size_t n = 0;
    while (n + 1 < cap) {
        ssize_t r = read(pfd[0], out + n, cap - 1 - n);
        if (r <= 0) break;
        n += (size_t)r;
    }
    out[n] = '\0';
    close(pfd[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    if (WIFSIGNALED(st)) return 128 + WTERMSIG(st);
    return -1;
}

static void child_atexit_exit(void) { atexit(on_atexit_cb); exit(13); }
static void child_abort(void) { abort(); }
static void child_assert_fail(void) { __assert_fail("1==0", "f.c", 1, "fn"); }
static void child_assert_perror(void) { __assert_perror_fail(ENOENT, "f.c", 2, "fn"); }
static void child_error_exit(void) { error(9, ENOENT, "err %d", 5); }
static void child_error_line_exit(void) { error_at_line(11, EINVAL, "x.c", 7, "line %s", "ok"); }

static void child_clearenv_fn(void) {
    int r = clearenv();
    printf("%d,%d", r, getenv("PATH") == NULL);
}

static void test_stdlib(void) {
    locale_t loc = newlocale(LC_ALL_MASK, "C", (locale_t)0);
    char *end = NULL;

    /* Integer & float string conversions (standard + _l + __isoc23_*) */
    {
        errno = 0; long v1 = strtol("  -12345z", &end, 10);
        report("strtol", "%ld,%c,%d", v1, *end, errno);
        errno = 0; long v2 = strtol_l("  +0x2az", &end, 0, loc);
        report("strtol_l", "%ld,%c,%d", v2, *end, errno);
        errno = 0; unsigned long u1 = strtoul("4294967295x", &end, 10);
        report("strtoul", "%lu,%c,%d", u1, *end, errno);
        errno = 0; unsigned long u2 = strtoul_l("077x", &end, 0, loc);
        report("strtoul_l", "%lu,%c,%d", u2, *end, errno);
        errno = 0; long long ll1 = strtoll("-9223372036854775807!", &end, 10);
        report("strtoll", "%lld,%c,%d", ll1, *end, errno);
        errno = 0; long long ll2 = strtoll_l("0x100!", &end, 0, loc);
        report("strtoll_l", "%lld,%c,%d", ll2, *end, errno);
        errno = 0; unsigned long long ull1 = strtoull("18446744073709551615!", &end, 10);
        report("strtoull", "%llu,%c,%d", ull1, *end, errno);
        errno = 0; unsigned long long ull2 = strtoull_l("0xff!", &end, 0, loc);
        report("strtoull_l", "%llu,%c,%d", ull2, *end, errno);
        errno = 0; intmax_t im = strtoimax("-999999999999!", &end, 10);
        report("strtoimax", "%jd,%c,%d", im, *end, errno);
        errno = 0; uintmax_t um = strtoumax("999999999999!", &end, 10);
        report("strtoumax", "%ju,%c,%d", um, *end, errno);
        errno = 0; long long q1 = strtoq("-555!", &end, 10);
        report("strtoq", "%lld,%c,%d", q1, *end, errno);
        errno = 0; unsigned long long q2 = strtouq("555!", &end, 10);
        report("strtouq", "%llu,%c,%d", q2, *end, errno);
        errno = 0; double d1 = strtod("  -3.5e2!", &end);
        report("strtod", "%.6f,%c,%d", d1, *end, errno);
        errno = 0; double d2 = strtod_l("  1.25e1!", &end, loc);
        report("strtod_l", "%.6f,%c,%d", d2, *end, errno);
        errno = 0; float f1 = strtof("  2.5f", &end);
        report("strtof", "%.6f,%c,%d", (double)f1, *end, errno);
        errno = 0; float f2 = strtof_l("  -0.75!", &end, loc);
        report("strtof_l", "%.6f,%c,%d", (double)f2, *end, errno);
    }

    /* __isoc23_strto* (binary 0b support + standard bases) */
    {
        typedef long (*fn_l)(const char*, char**, int);
        typedef long (*fn_lloc)(const char*, char**, int, locale_t);
        typedef unsigned long (*fn_ul)(const char*, char**, int);
        typedef unsigned long (*fn_ulloc)(const char*, char**, int, locale_t);
        typedef long long (*fn_ll)(const char*, char**, int);
        typedef long long (*fn_llloc)(const char*, char**, int, locale_t);
        typedef unsigned long long (*fn_ull)(const char*, char**, int);
        typedef unsigned long long (*fn_ullloc)(const char*, char**, int, locale_t);
        void *p;
        if ((p = sym_ptr("__isoc23_strtol"))) { long v = ((fn_l)p)("0b101101!", &end, 0); report("__isoc23_strtol", "%ld,%c", v, *end); }
        if ((p = sym_ptr("__isoc23_strtol_l"))) { long v = ((fn_lloc)p)("0b101101!", &end, 0, loc); report("__isoc23_strtol_l", "%ld,%c", v, *end); }
        if ((p = sym_ptr("__isoc23_strtoul"))) { unsigned long v = ((fn_ul)p)("0b1111!", &end, 0); report("__isoc23_strtoul", "%lu,%c", v, *end); }
        if ((p = sym_ptr("__isoc23_strtoul_l"))) { unsigned long v = ((fn_ulloc)p)("0b1111!", &end, 0, loc); report("__isoc23_strtoul_l", "%lu,%c", v, *end); }
        if ((p = sym_ptr("__isoc23_strtoll"))) { long long v = ((fn_ll)p)("-0b1010!", &end, 0); report("__isoc23_strtoll", "%lld,%c", v, *end); }
        if ((p = sym_ptr("__isoc23_strtoll_l"))) { long long v = ((fn_llloc)p)("-0b1010!", &end, 0, loc); report("__isoc23_strtoll_l", "%lld,%c", v, *end); }
        if ((p = sym_ptr("__isoc23_strtoull"))) { unsigned long long v = ((fn_ull)p)("0b101010!", &end, 0); report("__isoc23_strtoull", "%llu,%c", v, *end); }
        if ((p = sym_ptr("__isoc23_strtoull_l"))) { unsigned long long v = ((fn_ullloc)p)("0b101010!", &end, 0, loc); report("__isoc23_strtoull_l", "%llu,%c", v, *end); }
        if ((p = sym_ptr("__isoc23_strtoimax"))) { intmax_t v = ((intmax_t(*)(const char*,char**,int))p)("0b1100!", &end, 0); report("__isoc23_strtoimax", "%jd,%c", v, *end); }
        if ((p = sym_ptr("__isoc23_strtoumax"))) { uintmax_t v = ((uintmax_t(*)(const char*,char**,int))p)("0b11001!", &end, 0); report("__isoc23_strtoumax", "%ju,%c", v, *end); }
    }

    /* Env vars */
    {
        int r1 = setenv("FLC_DIFF_K", "v1", 1);
        const char *g1 = getenv("FLC_DIFF_K");
        int r2 = setenv("FLC_DIFF_K", "v2", 0);
        const char *g2 = getenv("FLC_DIFF_K");
        report("setenv", "%d,%s,%d,%s", r1, g1 ? g1 : "", r2, g2 ? g2 : "");
        static char pebuf[32];
        strcpy(pebuf, "FLC_DIFF_P=hello");
        int rp = putenv(pebuf);
        const char *gp = getenv("FLC_DIFF_P");
        report("putenv", "%d,%s", rp, gp ? gp : "");
        int ru = unsetenv("FLC_DIFF_K");
        const char *gu = getenv("FLC_DIFF_K");
        report("unsetenv", "%d,%d", ru, gu == NULL);
        /* clearenv inside fork so we don't nuke parent env */
        char cbuf[64];
        int rc = run_fork_child(child_clearenv_fn, cbuf, sizeof(cbuf));
        report("clearenv", "%d,%s", rc, cbuf);
    }

    /* realpath */
    {
        char rp[PATH_MAX];
        char *res = realpath("/tmp/.", rp);
        report("realpath", "%d,%s", res != NULL, res ? res : "");
    }

    /* reallocarray */
    {
        void *p = reallocarray(NULL, 16, 4);
        int ok = (p != NULL);
        free(p);
        errno = 0;
        void *ov = reallocarray(NULL, (size_t)-1 / 2 + 2, 4);
        report("reallocarray", "%d,%d,%d", ok, ov == NULL, errno == ENOMEM);
    }

    /* mkostemp / mkstemps / mkostemps */
    {
        char t1[512]; snprintf(t1, sizeof(t1), "%s/flc_ost_XXXXXX", flc_tmp_base());
        int fd1 = mkostemp(t1, O_CLOEXEC);
        int ok1 = (fd1 >= 0);
        if (fd1 >= 0) { close(fd1); unlink(t1); }
        report("mkostemp", "%d", ok1);

        char t2[512]; snprintf(t2, sizeof(t2), "%s/flc_st_XXXXXX.dat", flc_tmp_base());
        int fd2 = mkstemps(t2, 4);
        int ok2 = (fd2 >= 0 && strcmp(t2 + strlen(t2) - 4, ".dat") == 0);
        if (fd2 >= 0) { close(fd2); unlink(t2); }
        report("mkstemps", "%d", ok2);

        char t3[512]; snprintf(t3, sizeof(t3), "%s/flc_osts_XXXXXX.tmp", flc_tmp_base());
        int fd3 = mkostemps(t3, 4, O_CLOEXEC);
        int ok3 = (fd3 >= 0 && strcmp(t3 + strlen(t3) - 4, ".tmp") == 0);
        if (fd3 >= 0) { close(fd3); unlink(t3); }
        report("mkostemps", "%d", ok3);
    }

    /* getauxval / get_phys_pages / get_avphys_pages / getsubopt / initstate / setstate / cfsetspeed / ualarm */
    {
        unsigned long ps = getauxval(AT_PAGESZ);
        report("getauxval", "%lu", ps);
        long pp = get_phys_pages();
        long ap = get_avphys_pages();
        report("get_phys_pages", "%d", pp > 0);
        report("get_avphys_pages", "%d", ap > 0 && ap <= pp);

        char optbuf[] = "ro,size=42,unknown";
        char *sub = optbuf;
        char *val = NULL;
        char *const toks[] = {"ro", "size", NULL};
        int g1 = getsubopt(&sub, toks, &val);
        int g2 = getsubopt(&sub, toks, &val);
        char v2[16]; strncpy(v2, val ? val : "", sizeof(v2)-1); v2[15] = 0;
        int g3 = getsubopt(&sub, toks, &val);
        report("getsubopt", "%d,%d,%s,%d", g1, g2, v2, g3);

        char st1[128], st2[128];
        memset(st1, 0, sizeof(st1));
        memset(st2, 0, sizeof(st2));
        char *old1 = initstate(42, st1, sizeof(st1));
        long r_a = random();
        initstate(42, st2, sizeof(st2));
        long r_b = random();
        /* Switch back to already-initialized st1 via setstate, then restore old1 */
        char *prev = setstate(st1);
        long r_c = random();
        setstate(st2);
        long r_d = random();
        setstate(old1);
        report("initstate", "%d,%d", old1 != NULL, r_a == r_b);
        report("setstate", "%d,%d", prev == st2, r_c == r_d);

        struct termios tio;
        memset(&tio, 0, sizeof(tio));
        int cs = cfsetspeed(&tio, B115200);
        report("cfsetspeed", "%d,%d,%d", cs, cfgetispeed(&tio) == B115200, cfgetospeed(&tio) == B115200);

        useconds_t ua = ualarm(0, 0);
        report("ualarm", "%u", (unsigned)ua);
    }

    /* Forked exit/abort/assert/error */
    {
        char buf[512];
        int rc = run_fork_child(child_atexit_exit, buf, sizeof(buf));
        report("atexit", "%d,%s", rc, buf);
        report("exit", "%d,%s", rc, buf);

        rc = run_fork_child(child_abort, buf, sizeof(buf));
        report("abort", "%d", rc);

        rc = run_fork_child(child_assert_fail, buf, sizeof(buf));
        report("__assert_fail", "%d,%d", rc, strstr(buf, "1==0") != NULL);

        rc = run_fork_child(child_assert_perror, buf, sizeof(buf));
        report("__assert_perror_fail", "%d,%d", rc, strstr(buf, "f.c") != NULL);

        rc = run_fork_child(child_error_exit, buf, sizeof(buf));
        report("error", "%d,%d", rc, strstr(buf, "err 5") != NULL);

        rc = run_fork_child(child_error_line_exit, buf, sizeof(buf));
        report("error_at_line", "%d,%d", rc, strstr(buf, "x.c:7") != NULL);
    }

    /* Additional Implemented stdlib functions */
    {
        report("atoi", "%d", atoi("-42"));
        report("atol", "%ld", atol("123456"));
        report("atoll", "%lld", atoll("-9876543210"));
        report("atof", "%.4f", atof("3.25"));
        report("abs", "%d", abs(-77));
        report("labs", "%ld", labs(-77777L));
        report("llabs", "%lld", llabs(-7777777777LL));
        div_t d = div(17, 5); report("div", "%d,%d", d.quot, d.rem);
        ldiv_t ld = ldiv(100, 7); report("ldiv", "%ld,%ld", ld.quot, ld.rem);
        lldiv_t lld = lldiv(1000, 9); report("lldiv", "%lld,%lld", lld.quot, lld.rem);
        report("a64l", "%ld", a64l("1234"));
        report("l64a", "%s", l64a(12345));
        report("rpmatch", "%d,%d", rpmatch("yes"), rpmatch("no"));
        char fbuf[64];
        int sn = strfromd(fbuf, sizeof(fbuf), "%.2f", 12.5);
        report("strfromd", "%d,%s", sn, fbuf);
        sn = strfromf(fbuf, sizeof(fbuf), "%.2f", 3.5f);
        report("strfromf", "%d,%s", sn, fbuf);
        int dec = 0, sgn = 0;
        char ebuf[64];
        ecvt_r(12.34, 4, &dec, &sgn, ebuf, sizeof(ebuf));
        report("ecvt_r", "%d,%d,%s", dec, sgn, ebuf);
        fcvt_r(12.34, 2, &dec, &sgn, ebuf, sizeof(ebuf));
        report("fcvt_r", "%d,%d,%s", dec, sgn, ebuf);
        char gbuf[64];
        gcvt(12.34, 4, gbuf);
        report("gcvt", "%s", gbuf);
        unsigned short xsubi[3] = {1, 2, 3};
        report("erand48", "%.6f", erand48(xsubi));
        report("nrand48", "%ld", nrand48(xsubi));
        report("jrand48", "%ld", jrand48(xsubi));
        srand48(1234);
        report("srand48", "0");
        report("drand48", "%.6f", drand48());
        report("lrand48", "%ld", lrand48());
        report("mrand48", "%ld", mrand48());
        unsigned short s16[3] = {7, 8, 9};
        unsigned short *prev = seed48(s16);
        report("seed48", "%d", prev != NULL);
        unsigned short p7[7] = {1,2,3,4,5,6,7};
        lcong48(p7);
        report("lcong48", "%ld", lrand48());
    }

    freelocale(loc);
}

/* ---------------- 4. wchar_abi + isoc_abi ---------------- */
static int call_vfwscanf_helper(FILE *fp, const wchar_t *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int r = vfwscanf(fp, fmt, ap);
    va_end(ap);
    return r;
}
static int call_isoc23_vfwscanf_helper(void *fn, FILE *fp, const wchar_t *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int r = ((int(*)(FILE*,const wchar_t*,va_list))fn)(fp, fmt, ap);
    va_end(ap);
    return r;
}
static int call_isoc99_vfwscanf_helper(void *fn, FILE *fp, const wchar_t *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int r = ((int(*)(FILE*,const wchar_t*,va_list))fn)(fp, fmt, ap);
    va_end(ap);
    return r;
}

static void test_wchar(void) {
    setlocale(LC_CTYPE, "C.UTF-8");
    locale_t loc = newlocale(LC_ALL_MASK, "C", (locale_t)0);
    wchar_t *wend = NULL;

    mbstate_t st; memset(&st, 0, sizeof(st));
    wchar_t wc = 0;
    size_t n1 = mbrtowc(&wc, "\xC3\xA9", 2, &st);
    report("mbrtowc", "%zu,U+%04X", n1, (unsigned)wc);

    char mb[8]; memset(&st, 0, sizeof(st));
    size_t n2 = wcrtomb(mb, 0x00E9, &st);
    report("wcrtomb", "%zu,%02x%02x", n2, (unsigned char)mb[0], (unsigned char)mb[1]);

    const char *src = "ab\xC3\xA9";
    wchar_t wbuf[16]; memset(&st, 0, sizeof(st));
    size_t n3 = mbsrtowcs(wbuf, &src, 16, &st);
    report("mbsrtowcs", "%zu,%d,U+%04X", n3, src == NULL, (unsigned)wbuf[2]);

    const wchar_t *wsrc = wbuf;
    char mbuf[32]; memset(&st, 0, sizeof(st));
    size_t n4 = wcsrtombs(mbuf, &wsrc, 32, &st);
    report("wcsrtombs", "%zu,%d,%02x%02x", n4, wsrc == NULL, (unsigned char)mbuf[2], (unsigned char)mbuf[3]);

    memset(&st, 0, sizeof(st));
    size_t n5 = c16rtomb(mb, (char16_t)0x00E9, &st);
    report("c16rtomb", "%zu,%02x%02x", n5, (unsigned char)mb[0], (unsigned char)mb[1]);

    memset(&st, 0, sizeof(st));
    size_t n6 = c32rtomb(mb, (char32_t)0x3042, &st);
    report("c32rtomb", "%zu,%02x%02x%02x", n6, (unsigned char)mb[0], (unsigned char)mb[1], (unsigned char)mb[2]);

    memset(&st, 0, sizeof(st));
    char32_t c32 = 0;
    size_t n7 = mbrtoc32(&c32, "\xE3\x81\x82", 3, &st);
    report("mbrtoc32", "%zu,U+%04X", n7, (unsigned)c32);

    report("wcswidth", "%d", wcswidth(L"hello", 5));
    report("wcwidth", "%d", wcwidth(L'A'));

    struct tm tmv; memset(&tmv, 0, sizeof(tmv));
    tmv.tm_year = 126; tmv.tm_mon = 0; tmv.tm_mday = 15; tmv.tm_hour = 9; tmv.tm_min = 30;
    wchar_t wt[64];
    size_t nw = wcsftime(wt, 64, L"%Y-%m-%d", &tmv);
    report("wcsftime", "%zu,%ls", nw, wt);
    size_t nwl = wcsftime_l(wt, 64, L"%Y/%m/%d", &tmv, loc);
    report("wcsftime_l", "%zu,%ls", nwl, wt);

    char mt[512]; snprintf(mt, sizeof(mt), "%s/flc_mkst_XXXXXX", flc_tmp_base());
    int mfd = mkstemp(mt);
    int mok = (mfd >= 0);
    if (mfd >= 0) { close(mfd); unlink(mt); }
    report("mkstemp", "%d", mok);

    {
        long vl = wcstol(L"-123x", &wend, 10); report("wcstol", "%ld,%d", vl, (int)*wend);
        long long vll = wcstoll(L"-9876543210x", &wend, 10); report("wcstoll", "%lld,%d", vll, (int)*wend);
        unsigned long vul = wcstoul(L"456x", &wend, 10); report("wcstoul", "%lu,%d", vul, (int)*wend);
        unsigned long long vull = wcstoull(L"9876543210x", &wend, 10); report("wcstoull", "%llu,%d", vull, (int)*wend);
        vl = wcstol_l(L"0x2ax", &wend, 0, loc); report("wcstol_l", "%ld,%d", vl, (int)*wend);
        vll = wcstoll_l(L"-0x2ax", &wend, 0, loc); report("wcstoll_l", "%lld,%d", vll, (int)*wend);
        vul = wcstoul_l(L"077x", &wend, 0, loc); report("wcstoul_l", "%lu,%d", vul, (int)*wend);
        vull = wcstoull_l(L"0xffx", &wend, 0, loc); report("wcstoull_l", "%llu,%d", vull, (int)*wend);
        intmax_t vim = wcstoimax(L"-4242", &wend, 10); report("wcstoimax", "%jd", vim);
        uintmax_t vum = wcstoumax(L"4242", &wend, 10); report("wcstoumax", "%ju", vum);
        double vd = wcstod(L"12.75", &wend); report("wcstod", "%.4f", vd);
        float vf = wcstof(L"-3.25", &wend); report("wcstof", "%.4f", (double)vf);
        vd = wcstod_l(L"6.5", &wend, loc); report("wcstod_l", "%.4f", vd);
        vf = wcstof_l(L"1.5", &wend, loc); report("wcstof_l", "%.4f", (double)vf);
    }

    void *p;
    if ((p = sym_ptr("__wcstol_internal"))) report("__wcstol_internal", "%ld", ((long(*)(const wchar_t*,wchar_t**,int,int))p)(L"-77", &wend, 10, 0));
    if ((p = sym_ptr("__wcstoll_internal"))) report("__wcstoll_internal", "%lld", ((long long(*)(const wchar_t*,wchar_t**,int,int))p)(L"-88", &wend, 10, 0));
    if ((p = sym_ptr("__wcstoul_internal"))) report("__wcstoul_internal", "%lu", ((unsigned long(*)(const wchar_t*,wchar_t**,int,int))p)(L"77", &wend, 10, 0));
    if ((p = sym_ptr("__wcstoull_internal"))) report("__wcstoull_internal", "%llu", ((unsigned long long(*)(const wchar_t*,wchar_t**,int,int))p)(L"88", &wend, 10, 0));
    if ((p = sym_ptr("__wcstol_l"))) report("__wcstol_l", "%ld", ((long(*)(const wchar_t*,wchar_t**,int,locale_t))p)(L"123", &wend, 10, loc));
    if ((p = sym_ptr("__wcstoll_l"))) report("__wcstoll_l", "%lld", ((long long(*)(const wchar_t*,wchar_t**,int,locale_t))p)(L"-123", &wend, 10, loc));
    if ((p = sym_ptr("__wcstoul_l"))) report("__wcstoul_l", "%lu", ((unsigned long(*)(const wchar_t*,wchar_t**,int,locale_t))p)(L"123", &wend, 10, loc));
    if ((p = sym_ptr("__wcstoull_l"))) report("__wcstoull_l", "%llu", ((unsigned long long(*)(const wchar_t*,wchar_t**,int,locale_t))p)(L"123", &wend, 10, loc));

    /* Wide fscanf / __isoc23_*wscanf / __isoc99_*wscanf */
    {
        FILE *fp = flc_tmpfile();
        fputws(L"42 99\n", fp);
        rewind(fp);
        int a=0, b=0;
        int rc = fwscanf(fp, L"%d %d", &a, &b);
        report("fwscanf", "%d,%d,%d", rc, a, b);
        rewind(fp); a=b=0;
        rc = call_vfwscanf_helper(fp, L"%d %d", &a, &b);
        report("vfwscanf", "%d,%d,%d", rc, a, b);
        if ((p = sym_ptr("__isoc23_fwscanf"))) {
            rewind(fp); a=b=0;
            rc = ((int(*)(FILE*,const wchar_t*,...))p)(fp, L"%d %d", &a, &b);
            report("__isoc23_fwscanf", "%d,%d,%d", rc, a, b);
        }
        if ((p = sym_ptr("__isoc23_vfwscanf"))) {
            rewind(fp); a=b=0;
            rc = call_isoc23_vfwscanf_helper(p, fp, L"%d %d", &a, &b);
            report("__isoc23_vfwscanf", "%d,%d,%d", rc, a, b);
        }
        if ((p = sym_ptr("__isoc99_fwscanf"))) {
            rewind(fp); a=b=0;
            rc = ((int(*)(FILE*,const wchar_t*,...))p)(fp, L"%d %d", &a, &b);
            report("__isoc99_fwscanf", "%d,%d,%d", rc, a, b);
        }
        if ((p = sym_ptr("__isoc99_vfwscanf"))) {
            rewind(fp); a=b=0;
            rc = call_isoc99_vfwscanf_helper(p, fp, L"%d %d", &a, &b);
            report("__isoc99_vfwscanf", "%d,%d,%d", rc, a, b);
        }
        fclose(fp);
    }

    /* Additional Implemented wchar/wctype functions */
    {
        wchar_t d[32];
        wcscpy(d, L"hello"); report("wcscpy", "%ls", d);
        wcsncpy(d, L"world!", 5); d[5] = 0; report("wcsncpy", "%ls", d);
        wchar_t *e1 = wcpcpy(d, L"ab"); report("wcpcpy", "%ld,%ls", (long)(e1 - d), d);
        wchar_t *e2 = wcpncpy(d, L"cde", 2); *e2 = 0; report("wcpncpy", "%ld,%ls", (long)(e2 - d), d);
        wcscat(d, L"fg"); report("wcscat", "%ls", d);
        wcsncat(d, L"hijk", 2); report("wcsncat", "%ls", d);
        report("wcslen", "%zu", wcslen(d));
        report("wcsnlen", "%zu", wcsnlen(d, 3));
        report("wcscmp", "%d", wcscmp(L"abc", L"abd") < 0);
        report("wcsncmp", "%d", wcsncmp(L"abc", L"abd", 2));
        report("wcscasecmp", "%d", wcscasecmp(L"AbC", L"aBc"));
        report("wcsncasecmp", "%d", wcsncasecmp(L"AbCx", L"aBcY", 3));
        report("wcscasecmp_l", "%d", wcscasecmp_l(L"AbC", L"aBc", loc));
        report("wcsncasecmp_l", "%d", wcsncasecmp_l(L"AbCx", L"aBcY", 3, loc));
        report("wcschr", "%ld", (long)(wcschr(L"abcdef", L'd') - L"abcdef"));
        report("wcschrnul", "%ld", (long)(wcschrnul(L"abcdef", L'z') - L"abcdef"));
        report("wcsrchr", "%ld", (long)(wcsrchr(L"ababa", L'b') - L"ababa"));
        report("wcsstr", "%ld", (long)(wcsstr(L"hello world", L"wor") - L"hello world"));
        report("wcspbrk", "%ld", (long)(wcspbrk(L"abcdef", L"xe") - L"abcdef"));
        report("wcsspn", "%zu", wcsspn(L"aaabbb", L"a"));
        report("wcscspn", "%zu", wcscspn(L"aaabbb", L"b"));
        wchar_t tkbuf[] = L"one,two,three";
        wchar_t *tkp = NULL;
        wchar_t *t1 = wcstok(tkbuf, L",", &tkp);
        wchar_t *t2 = wcstok(NULL, L",", &tkp);
        report("wcstok", "%ls|%ls", t1, t2);
        wchar_t m1[8], m2[8];
        wmemset(m1, L'X', 4); m1[4] = 0; report("wmemset", "%ls", m1);
        wmemcpy(m2, m1, 5); report("wmemcpy", "%ls", m2);
        wmemmove(m2 + 1, m2, 3); report("wmemmove", "%ls", m2);
        report("wmemcmp", "%d", wmemcmp(L"abc", L"abc", 3));
        report("wmemchr", "%ld", (long)(wmemchr(L"abc", L'b', 3) - L"abc"));
        wchar_t *mp = wmempcpy(m2, L"YZ", 2); report("wmempcpy", "%ld", (long)(mp - m2));
        wchar_t *dup = wcsdup(L"dup"); report("wcsdup", "%ls", dup); free(dup);
        report("wcscoll", "%d", wcscoll(L"a", L"b") < 0);
        report("wcscoll_l", "%d", wcscoll_l(L"a", L"b", loc) < 0);
        wchar_t xf[32];
        report("wcsxfrm", "%d", wcsxfrm(xf, L"abc", 32) > 0);
        report("wcsxfrm_l", "%d", wcsxfrm_l(xf, L"abc", 32, loc) > 0);
        report("iswalnum", "%d", iswalnum(L'9') != 0);
        report("iswalpha", "%d", iswalpha(L'A') != 0);
        report("iswblank", "%d", iswblank(L'\t') != 0);
        report("iswcntrl", "%d", iswcntrl(0x01) != 0);
        report("iswdigit", "%d", iswdigit(L'5') != 0);
        report("iswgraph", "%d", iswgraph(L'!') != 0);
        report("iswlower", "%d", iswlower(L'z') != 0);
        report("iswprint", "%d", iswprint(L' ') != 0);
        report("iswpunct", "%d", iswpunct(L'.') != 0);
        report("iswspace", "%d", iswspace(L'\n') != 0);
        report("iswupper", "%d", iswupper(L'Z') != 0);
        report("iswxdigit", "%d", iswxdigit(L'f') != 0);
        report("towlower", "%d", (int)towlower(L'Q'));
        report("towupper", "%d", (int)towupper(L'q'));
        report("wctype", "%d", wctype("digit") != 0);
        report("iswctype", "%d", iswctype(L'7', wctype("digit")) != 0);
        report("wctrans", "%d", wctrans("toupper") != 0);
        report("towctrans", "%d", (int)towctrans(L'k', wctrans("toupper")));
    }

    freelocale(loc);
}

/* ---------------- 5. stdio_abi + io_internal_abi ---------------- */
static int call_io_vfprintf(void *fn, FILE *fp, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int r = ((int(*)(FILE*,const char*,va_list))fn)(fp, fmt, ap);
    va_end(ap);
    return r;
}
static int call_io_vsprintf(void *fn, char *buf, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int r = ((int(*)(char*,const char*,va_list))fn)(buf, fmt, ap);
    va_end(ap);
    return r;
}
static int call_vfscanf3(void *fn, FILE *fp, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int r = ((int(*)(FILE*,const char*,va_list))fn)(fp, fmt, ap);
    va_end(ap);
    return r;
}
static int call_io_vfscanf4(void *fn, FILE *fp, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int err = 0;
    int r = ((int(*)(FILE*,const char*,va_list,int*))fn)(fp, fmt, ap, &err);
    va_end(ap);
    return r;
}
static int call_vsnprintf_fn(void *fn, char *buf, size_t n, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int r = ((int(*)(char*,size_t,const char*,va_list))fn)(buf, n, fmt, ap);
    va_end(ap);
    return r;
}

static void test_stdio_and_io_internal(void) {
    /* tmpfile / tmpfile64 / _IO_feof / _IO_ferror / _IO_getc / _IO_putc / _IO_peekc_locked */
    {
        FILE *fp = tmpfile();
        report("tmpfile", "%d", fp != NULL);
        void *p;
        if ((p = sym_ptr("_IO_putc"))) { int r = ((int(*)(int,FILE*))p)('A', fp); report("_IO_putc", "%d", r); }
        fputc('B', fp);
        fflush(fp);
        rewind(fp);
        if ((p = sym_ptr("_IO_peekc_locked"))) { int r = ((int(*)(FILE*))p)(fp); report("_IO_peekc_locked", "%d", r); }
        if ((p = sym_ptr("_IO_getc"))) { int r = ((int(*)(FILE*))p)(fp); report("_IO_getc", "%d", r); }
        fgetc(fp);
        fgetc(fp); /* hit EOF */
        if ((p = sym_ptr("_IO_feof"))) { int r = ((int(*)(FILE*))p)(fp); report("_IO_feof", "%d", r != 0); }
        if ((p = sym_ptr("_IO_ferror"))) { int r = ((int(*)(FILE*))p)(fp); report("_IO_ferror", "%d", r != 0); }
        fclose(fp);

        if ((p = sym_ptr("tmpfile64"))) {
            FILE *fp64 = ((FILE*(*)(void))p)();
            report("tmpfile64", "%d", fp64 != NULL);
            if (fp64) fclose(fp64);
        }
    }

    /* fputwc_unlocked / fgetwc_unlocked / fputws_unlocked / fgetws_unlocked */
    {
        setlocale(LC_CTYPE, "C.UTF-8");
        FILE *fp = flc_tmpfile();
        wint_t w1 = fputwc_unlocked(L'Q', fp);
        int w2 = fputws_unlocked(L"rst", fp);
        rewind(fp);
        wint_t g1 = fgetwc_unlocked(fp);
        wchar_t buf[16] = {0};
        wchar_t *g2 = fgetws_unlocked(buf, 16, fp);
        report("fputwc_unlocked", "%u", (unsigned)w1);
        report("fputws_unlocked", "%d", w2 >= 0);
        report("fgetwc_unlocked", "%u", (unsigned)g1);
        report("fgetws_unlocked", "%d,%ls", g2 != NULL, buf);
        fclose(fp);
    }

    /* __isoc23_fscanf / __isoc23_vfscanf */
    {
        void *p;
        FILE *fp = flc_tmpfile();
        fputs("0b1010 77\n", fp);
        if ((p = sym_ptr("__isoc23_fscanf"))) {
            rewind(fp); int a=0, b=0;
            int r = ((int(*)(FILE*,const char*,...))p)(fp, "%i %d", &a, &b);
            report("__isoc23_fscanf", "%d,%d,%d", r, a, b);
        }
        if ((p = sym_ptr("__isoc23_vfscanf"))) {
            rewind(fp); int a=0, b=0;
            int r = call_vfscanf3(p, fp, "%i %d", &a, &b);
            report("__isoc23_vfscanf", "%d,%d,%d", r, a, b);
        }
        fclose(fp);
    }

    /* io_internal_abi: _IO_* family */
    {
        void *p;
        char path[512]; snprintf(path, sizeof(path), "%s/flc_io_internal_diff.txt", flc_tmp_base());
        FILE *(*io_fopen)(const char*, const char*) = sym_ptr("_IO_fopen");
        int (*io_fclose)(FILE*) = sym_ptr("_IO_fclose");
        size_t (*io_fwrite)(const void*, size_t, size_t, FILE*) = sym_ptr("_IO_fwrite");
        size_t (*io_fread)(void*, size_t, size_t, FILE*) = sym_ptr("_IO_fread");
        int (*io_fflush)(FILE*) = sym_ptr("_IO_fflush");
        int (*io_fputs)(const char*, FILE*) = sym_ptr("_IO_fputs");
        char *(*io_fgets)(char*, int, FILE*) = sym_ptr("_IO_fgets");
        long (*io_ftell)(FILE*) = sym_ptr("_IO_ftell");
        int (*io_fgetpos)(FILE*, fpos_t*) = sym_ptr("_IO_fgetpos");
        int (*io_fsetpos)(FILE*, const fpos_t*) = sym_ptr("_IO_fsetpos");
        int (*io_fgetpos64)(FILE*, fpos64_t*) = sym_ptr("_IO_fgetpos64");
        int (*io_fsetpos64)(FILE*, const fpos64_t*) = sym_ptr("_IO_fsetpos64");
        int (*io_ungetc)(int, FILE*) = sym_ptr("_IO_ungetc");
        int (*io_setvbuf)(FILE*, char*, int, size_t) = sym_ptr("_IO_setvbuf");
        void (*io_setbuffer)(FILE*, char*, size_t) = sym_ptr("_IO_setbuffer");
        size_t (*io_getline)(FILE*, char*, size_t, int, int) = sym_ptr("_IO_getline");
        size_t (*io_getline_info)(FILE*, char*, size_t, int, int, int*) = sym_ptr("_IO_getline_info");
        FILE *(*io_fdopen)(int, const char*) = sym_ptr("_IO_fdopen");

        if (io_fopen && io_fclose) {
            FILE *fp = io_fopen(path, "w+");
            report("_IO_fopen", "%d", fp != NULL);
            if (io_setvbuf) { int r = io_setvbuf(fp, NULL, _IOFBF, 4096); report("_IO_setvbuf", "%d", r); }
            if (io_fwrite) { size_t n = io_fwrite("hello\n", 1, 6, fp); report("_IO_fwrite", "%zu", n); }
            if (io_fputs) { int r = io_fputs("world\n", fp); report("_IO_fputs", "%d", r >= 0); }
            if ((p = sym_ptr("_IO_fprintf"))) { int r = ((int(*)(FILE*,const char*,...))p)(fp, "num=%d\n", 42); report("_IO_fprintf", "%d", r); }
            if ((p = sym_ptr("_IO_vfprintf"))) { int r = call_io_vfprintf(p, fp, "v=%d\n", 9); report("_IO_vfprintf", "%d", r); }
            if (io_fflush) { int r = io_fflush(fp); report("_IO_fflush", "%d", r); }
            if (io_ftell) { long pos = io_ftell(fp); report("_IO_ftell", "%ld", pos); }
            rewind(fp);
            fpos_t pos1; fpos64_t pos64;
            if (io_fgetpos) { int r = io_fgetpos(fp, &pos1); report("_IO_fgetpos", "%d", r); }
            if (io_fgetpos64) { int r = io_fgetpos64(fp, &pos64); report("_IO_fgetpos64", "%d", r); }
            char buf[64] = {0};
            if (io_fgets) { char *r = io_fgets(buf, sizeof(buf), fp); report("_IO_fgets", "%d,%s", r != NULL, buf); }
            if (io_fsetpos) { int r = io_fsetpos(fp, &pos1); report("_IO_fsetpos", "%d", r); }
            if (io_fread) { memset(buf, 0, sizeof(buf)); size_t n = io_fread(buf, 1, 5, fp); report("_IO_fread", "%zu,%s", n, buf); }
            if (io_ungetc) { int r = io_ungetc('Z', fp); int c = fgetc(fp); report("_IO_ungetc", "%d,%d", r, c); }
            if (io_fsetpos64) { int r = io_fsetpos64(fp, &pos64); report("_IO_fsetpos64", "%d", r); }
            if (io_getline) {
                memset(buf, 0, sizeof(buf));
                size_t n = io_getline(fp, buf, sizeof(buf) - 1, '\n', 0);
                report("_IO_getline", "%zu,%s", n, buf);
            }
            if (io_getline_info) {
                memset(buf, 0, sizeof(buf)); int eof = 0;
                size_t n = io_getline_info(fp, buf, sizeof(buf) - 1, '\n', 0, &eof);
                report("_IO_getline_info", "%zu,%s,%d", n, buf, eof);
            }
            if ((p = sym_ptr("_IO_vfscanf"))) {
                int v = 0;
                int r = call_io_vfscanf4(p, fp, "num=%d\n", &v);
                report("_IO_vfscanf", "%d,%d", r, v);
            }
            int rc = io_fclose(fp);
            report("_IO_fclose", "%d", rc);
            unlink(path);
        }
        if ((p = sym_ptr("_IO_sprintf"))) {
            char sb[64]; int r = ((int(*)(char*,const char*,...))p)(sb, "sp=%d", 7);
            report("_IO_sprintf", "%d,%s", r, sb);
        }
        if ((p = sym_ptr("_IO_vsprintf"))) {
            char sb[64]; int r = call_io_vsprintf(p, sb, "vs=%d", 8);
            report("_IO_vsprintf", "%d,%s", r, sb);
        }
        if (io_fdopen) {
            int pfd[2];
            if (pipe(pfd) == 0) {
                FILE *rf = io_fdopen(pfd[0], "r");
                char sbuf[128];
                if (io_setbuffer && rf) { io_setbuffer(rf, sbuf, sizeof(sbuf)); report("_IO_setbuffer", "1"); }
                write(pfd[1], "ok", 2); close(pfd[1]);
                char rb[8] = {0}; fread(rb, 1, 2, rf);
                report("_IO_fdopen", "%s", rb);
                fclose(rf);
            }
        }
        if ((p = sym_ptr("_IO_flush_all"))) { int r = ((int(*)(void))p)(); report("_IO_flush_all", "%d", r); }
        if ((p = sym_ptr("_IO_flush_all_linebuffered"))) { ((void(*)(void))p)(); report("_IO_flush_all_linebuffered", "0"); }
        if ((p = sym_ptr("_IO_popen"))) {
            FILE *pf = ((FILE*(*)(const char*,const char*))p)("echo hi_io_popen", "r");
            char pb[32] = {0};
            if (pf) { fgets(pb, sizeof(pb), pf); pclose(pf); }
            report("_IO_popen", "%s", pb);
        }
    }
}

/* ---------------- 6. unistd_abi (54 WrapsHostLibc) ---------------- */
static int ftw_hits = 0;
static int on_ftw(const char *fpath, const struct stat *sb, int typeflag) {
    (void)fpath; (void)sb; (void)typeflag; ftw_hits++; return 0;
}
static int on_nftw(const char *fpath, const struct stat *sb, int typeflag, struct FTW *ftwbuf) {
    (void)fpath; (void)sb; (void)typeflag; (void)ftwbuf; ftw_hits++; return 0;
}

static void test_unistd(void) {
    report("getpagesize", "%d", getpagesize());
    report("sysconf", "%ld", sysconf(_SC_PAGESIZE));
    report("pathconf", "%ld", pathconf("/tmp", _PC_NAME_MAX));

    unsigned char ent[16] = {0};
    int ge = getentropy(ent, sizeof(ent));
    int nonzero = 0; for (size_t i = 0; i < sizeof(ent); i++) nonzero |= ent[i];
    report("getentropy", "%d,%d", ge, nonzero != 0);

    /* getopt / getopt_long / getopt_long_only */
    {
        char *av1[] = {"p", "-a", "-b", "val", "pos", NULL};
        optind = 1; opterr = 0;
        int c1 = getopt(5, av1, "ab:");
        int c2 = getopt(5, av1, "ab:");
        report("getopt", "%c,%c,%s,%d", c1, c2, optarg ? optarg : "", optind);

        struct option lo[] = {{"alpha", no_argument, 0, 'a'}, {"beta", required_argument, 0, 'b'}, {0}};
        char *av2[] = {"p", "--alpha", "--beta=xy", NULL};
        optind = 1; opterr = 0;
        int l1 = getopt_long(3, av2, "ab:", lo, NULL);
        int l2 = getopt_long(3, av2, "ab:", lo, NULL);
        report("getopt_long", "%c,%c,%s", l1, l2, optarg ? optarg : "");

        char *av3[] = {"p", "-alpha", "-beta=zw", NULL};
        optind = 1; opterr = 0;
        int o1 = getopt_long_only(3, av3, "ab:", lo, NULL);
        int o2 = getopt_long_only(3, av3, "ab:", lo, NULL);
        report("getopt_long_only", "%c,%c,%s", o1, o2, optarg ? optarg : "");
    }

    /* Multibyte unistd/stdlib rows */
    {
        setlocale(LC_CTYPE, "C.UTF-8");
        mbstate_t st; memset(&st, 0, sizeof(st));
        report("mbrlen", "%zu", mbrlen("\xC3\xA9", 2, &st));
        const char *ms = "hi\xC3\xA9";
        wchar_t wb[16] = {0}; memset(&st, 0, sizeof(st));
        report("mbsnrtowcs", "%zu,U+%04X", mbsnrtowcs(wb, &ms, 4, 16, &st), (unsigned)wb[2]);
        report("mbstowcs", "%zu", mbstowcs(wb, "abc", 16));
        wchar_t wc = 0;
        report("mbtowc", "%d,U+%04X", mbtowc(&wc, "\xC3\xA9", 2), (unsigned)wc);
        const wchar_t *ws = L"hi\u00e9";
        char mb[16] = {0}; memset(&st, 0, sizeof(st));
        report("wcsnrtombs", "%zu", wcsnrtombs(mb, &ws, 3, 16, &st));
        report("wcstombs", "%zu,%s", wcstombs(mb, L"abc", 16), mb);
        report("wctomb", "%d", wctomb(mb, L'Z'));
    }

    /* mkdtemp, open64, pread64, pwrite64, lseek64, truncate64, mmap64, sendfile64, ftw, nftw */
    {
        char dtmpl[512]; snprintf(dtmpl, sizeof(dtmpl), "%s/flc_mkd_XXXXXX", flc_tmp_base());
        char *dir = mkdtemp(dtmpl);
        report("mkdtemp", "%d", dir != NULL);
        if (dir) {
            char f1[600], f2[600];
            snprintf(f1, sizeof(f1), "%s/a.bin", dir);
            snprintf(f2, sizeof(f2), "%s/b.bin", dir);
            int fd = open64(f1, O_RDWR | O_CREAT | O_TRUNC, 0600);
            report("open64", "%d", fd >= 0);
            ssize_t pw = pwrite64(fd, "0123456789", 10, 0);
            report("pwrite64", "%zd", pw);
            char rb[16] = {0};
            ssize_t pr = pread64(fd, rb, 5, 3);
            report("pread64", "%zd,%s", pr, rb);
            off64_t ls = lseek64(fd, 2, SEEK_SET);
            report("lseek64", "%lld", (long long)ls);
            void *mm = mmap64(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
            report("mmap64", "%d,%c", mm != MAP_FAILED, mm != MAP_FAILED ? ((char*)mm)[0] : '?');
            if (mm != MAP_FAILED) munmap(mm, 4096);
            int fd2 = open64(f2, O_RDWR | O_CREAT | O_TRUNC, 0600);
            off64_t sfoff = 0;
            ssize_t sf = sendfile64(fd2, fd, &sfoff, 10);
            report("sendfile64", "%zd,%lld", sf, (long long)sfoff);
            close(fd2);
            int tr = truncate64(f1, 4);
            struct stat st; stat(f1, &st);
            report("truncate64", "%d,%ld", tr, (long)st.st_size);
            close(fd);

            ftw_hits = 0; int fr = ftw(dir, on_ftw, 8);
            report("ftw", "%d,%d", fr, ftw_hits);
            ftw_hits = 0; int nr = nftw(dir, on_nftw, 8, 0);
            report("nftw", "%d,%d", nr, ftw_hits);

            unlink(f1); unlink(f2); rmdir(dir);
        }
    }

    /* getwc / putwc / getwc_unlocked / putwc_unlocked */
    {
        FILE *fp = flc_tmpfile();
        wint_t p1 = putwc(L'M', fp);
        wint_t p2 = putwc_unlocked(L'N', fp);
        rewind(fp);
        wint_t g1 = getwc(fp);
        wint_t g2 = getwc_unlocked(fp);
        report("putwc", "%u", (unsigned)p1);
        report("putwc_unlocked", "%u", (unsigned)p2);
        report("getwc", "%u", (unsigned)g1);
        report("getwc_unlocked", "%u", (unsigned)g2);
        fclose(fp);
    }

    /* posix_spawnattr sigdefault / sigmask */
    {
        posix_spawnattr_t attr;
        posix_spawnattr_init(&attr);
        sigset_t s_in, s_out;
        sigemptyset(&s_in); sigaddset(&s_in, SIGUSR1);
        int a1 = posix_spawnattr_setsigdefault(&attr, &s_in);
        sigemptyset(&s_out);
        int a2 = posix_spawnattr_getsigdefault(&attr, &s_out);
        report("posix_spawnattr_setsigdefault", "%d", a1);
        report("posix_spawnattr_getsigdefault", "%d,%d", a2, sigismember(&s_out, SIGUSR1));
        int b1 = posix_spawnattr_setsigmask(&attr, &s_in);
        sigemptyset(&s_out);
        int b2 = posix_spawnattr_getsigmask(&attr, &s_out);
        report("posix_spawnattr_setsigmask", "%d", b1);
        report("posix_spawnattr_getsigmask", "%d,%d", b2, sigismember(&s_out, SIGUSR1));
        posix_spawnattr_destroy(&attr);
    }

    /* backtrace_symbols / backtrace_symbols_fd */
    {
        void *bt[4];
        int n = backtrace(bt, 4);
        char **syms = backtrace_symbols(bt, n);
        report("backtrace_symbols", "%d", n > 0 && syms != NULL);
        free(syms);
        int pfd[2];
        if (pipe(pfd) == 0) {
            backtrace_symbols_fd(bt, n > 0 ? 1 : 0, pfd[1]);
            close(pfd[1]);
            char tmp[256];
            ssize_t got = read(pfd[0], tmp, sizeof(tmp));
            close(pfd[0]);
            report("backtrace_symbols_fd", "%d", got > 0);
        }
    }

    /* sem_open / sem_close / sem_unlink */
    {
        char sname[64];
        snprintf(sname, sizeof(sname), "/flc_diff_sem_%d", (int)getpid());
        sem_unlink(sname);
        sem_t *s = sem_open(sname, O_CREAT | O_EXCL, 0600, 1);
        report("sem_open", "%d", s != SEM_FAILED);
        int sc = (s != SEM_FAILED) ? sem_close(s) : -1;
        int su = sem_unlink(sname);
        report("sem_close", "%d", sc);
        report("sem_unlink", "%d", su);
    }

    /* timer_create */
    {
        timer_t tid;
        struct sigevent sev; memset(&sev, 0, sizeof(sev)); sev.sigev_notify = SIGEV_NONE;
        int r = timer_create(CLOCK_MONOTONIC, &sev, &tid);
        report("timer_create", "%d", r);
        if (r == 0) timer_delete(tid);
    }

    /* gethostbyname2 / gethostbyname2_r */
    {
        struct hostent *h = gethostbyname2("127.0.0.1", AF_INET);
        report("gethostbyname2", "%d,%d", h != NULL, h ? h->h_addrtype : -1);
        struct hostent hb, *res = NULL;
        char buf[1024]; int herr = 0;
        int r = gethostbyname2_r("127.0.0.1", AF_INET, &hb, buf, sizeof(buf), &res, &herr);
        report("gethostbyname2_r", "%d,%d", r, res != NULL);
    }
}

/* ---------------- 7. glibc_internal_abi native subset ---------------- */
static void test_glibc_internal(void) {
    void *p;
    /* __libc_malloc/calloc/realloc/reallocarray/free/memalign/valloc/pvalloc */
    {
        void *(*lm)(size_t) = sym_ptr("__libc_malloc");
        void *(*lc)(size_t, size_t) = sym_ptr("__libc_calloc");
        void *(*lr)(void*, size_t) = sym_ptr("__libc_realloc");
        void *(*lra)(void*, size_t, size_t) = sym_ptr("__libc_reallocarray");
        void (*lf)(void*) = sym_ptr("__libc_free");
        void *(*lma)(size_t, size_t) = sym_ptr("__libc_memalign");
        void *(*lv)(size_t) = sym_ptr("__libc_valloc");
        void *(*lpv)(size_t) = sym_ptr("__libc_pvalloc");
        if (lm && lf) {
            char *a = lm(32); memset(a, 'A', 32);
            /* Cross-allocator safety: free(__libc_malloc) and __libc_free(malloc) */
            char *b = malloc(32); memset(b, 'B', 32);
            report("__libc_malloc", "%d,%c", a != NULL, a[0]);
            free(a);
            lf(b);
            report("__libc_free", "0");
        }
        if (lc && lf) { unsigned char *a = lc(8, 4); int z = 1; for (int i=0;i<32;i++) if (a[i]) z=0; report("__libc_calloc", "%d,%d", a!=NULL, z); lf(a); }
        if (lr) { char *a = malloc(16); strcpy(a, "hi"); a = lr(a, 64); report("__libc_realloc", "%s", a); free(a); }
        if (lra) { void *a = lra(NULL, 8, 8); report("__libc_reallocarray", "%d", a != NULL); free(a); }
        if (lma) { void *a = lma(64, 128); report("__libc_memalign", "%d,%d", a != NULL, ((uintptr_t)a & 63) == 0); free(a); }
        if (lv) { void *a = lv(128); report("__libc_valloc", "%d,%d", a != NULL, ((uintptr_t)a % (uintptr_t)getpagesize()) == 0); free(a); }
        if (lpv) { void *a = lpv(128); report("__libc_pvalloc", "%d,%d", a != NULL, ((uintptr_t)a % (uintptr_t)getpagesize()) == 0); free(a); }
    }

    /* strtof32/32x/64/64x/128 + _l + wcstoq/wcstouq */
    {
        locale_t loc = newlocale(LC_ALL_MASK, "C", (locale_t)0);
        char *e = NULL;
        if ((p = sym_ptr("strtof32"))) report("strtof32", "%.4f", (double)((float(*)(const char*,char**))p)("2.5!", &e));
        if ((p = sym_ptr("strtof32_l"))) report("strtof32_l", "%.4f", (double)((float(*)(const char*,char** ,locale_t))p)("-1.25!", &e, loc));
        if ((p = sym_ptr("strtof32x"))) report("strtof32x", "%.4f", ((double(*)(const char*,char**))p)("3.75!", &e));
        if ((p = sym_ptr("strtof32x_l"))) report("strtof32x_l", "%.4f", ((double(*)(const char*,char**,locale_t))p)("-4.5!", &e, loc));
        if ((p = sym_ptr("strtof64"))) report("strtof64", "%.4f", ((double(*)(const char*,char**))p)("12.5!", &e));
        if ((p = sym_ptr("strtof64_l"))) report("strtof64_l", "%.4f", ((double(*)(const char*,char**,locale_t))p)("-6.25!", &e, loc));
        if ((p = sym_ptr("strtof128"))) { _Float128 v = ((_Float128(*)(const char*,char**))p)("7.5!", &e); report("strtof128", "%.4f", (double)v); }
        if ((p = sym_ptr("strtof128_l"))) { _Float128 v = ((_Float128(*)(const char*,char**,locale_t))p)("-8.25!", &e, loc); report("strtof128_l", "%.4f", (double)v); }
        wchar_t *we = NULL;
        if ((p = sym_ptr("wcstoq"))) report("wcstoq", "%lld", ((long long(*)(const wchar_t*,wchar_t**,int))p)(L"-9001", &we, 10));
        if ((p = sym_ptr("wcstouq"))) report("wcstouq", "%llu", ((unsigned long long(*)(const wchar_t*,wchar_t**,int))p)(L"9001", &we, 10));
        freelocale(loc);
    }

    /* __open/__open64/__read/__write/__lseek/__dup2/__fcntl/__pread64/__pwrite64/__libc_pread/__libc_pwrite/__poll/__select/__nanosleep/__gettimeofday/__getpagesize/__getauxval/__sysconf/__getpgid/__setpgid/__statfs */
    {
        char tp[512];
        snprintf(tp, sizeof(tp), "%s/flc_gli_io_%d.tmp", flc_tmp_base(), (int)getpid());
        int (*fn_open)(const char*, int, mode_t) = sym_ptr("__open");
        int (*fn_open64)(const char*, int, mode_t) = sym_ptr("__open64");
        ssize_t (*fn_write)(int, const void*, size_t) = sym_ptr("__write");
        ssize_t (*fn_read)(int, void*, size_t) = sym_ptr("__read");
        off_t (*fn_lseek)(int, off_t, int) = sym_ptr("__lseek");
        int (*fn_dup2)(int, int) = sym_ptr("__dup2");
        int (*fn_fcntl)(int, int, ...) = sym_ptr("__fcntl");
        ssize_t (*fn_pread64)(int, void*, size_t, off64_t) = sym_ptr("__pread64");
        ssize_t (*fn_pwrite64)(int, const void*, size_t, off64_t) = sym_ptr("__pwrite64");
        ssize_t (*fn_lpread)(int, void*, size_t, off_t) = sym_ptr("__libc_pread");
        ssize_t (*fn_lpwrite)(int, const void*, size_t, off_t) = sym_ptr("__libc_pwrite");
        if (fn_open && fn_write && fn_read && fn_lseek) {
            int fd = fn_open(tp, O_RDWR | O_CREAT | O_TRUNC, 0600);
            report("__open", "%d", fd >= 0);
            ssize_t w = fn_write(fd, "abcdef", 6);
            report("__write", "%zd", w);
            off_t o = fn_lseek(fd, 2, SEEK_SET);
            report("__lseek", "%ld", (long)o);
            char b[8] = {0};
            ssize_t r = fn_read(fd, b, 3);
            report("__read", "%zd,%s", r, b);
            if (fn_fcntl) { int fl = fn_fcntl(fd, F_GETFD); report("__fcntl", "%d", fl >= 0); }
            if (fn_dup2) { int d = fn_dup2(fd, fd + 20); report("__dup2", "%d", d == fd + 20); if (d >= 0) close(d); }
            if (fn_pwrite64 && fn_pread64) {
                ssize_t pw = fn_pwrite64(fd, "XY", 2, 1);
                char b2[8] = {0}; ssize_t pr = fn_pread64(fd, b2, 4, 0);
                report("__pwrite64", "%zd", pw);
                report("__pread64", "%zd,%s", pr, b2);
            }
            if (fn_lpwrite && fn_lpread) {
                ssize_t pw = fn_lpwrite(fd, "PQ", 2, 2);
                char b2[8] = {0}; ssize_t pr = fn_lpread(fd, b2, 4, 0);
                report("__libc_pwrite", "%zd", pw);
                report("__libc_pread", "%zd,%s", pr, b2);
            }
            close(fd);
            unlink(tp);
        }
        if (fn_open64) {
            int fd = fn_open64(tp, O_RDWR | O_CREAT | O_TRUNC, 0600);
            report("__open64", "%d", fd >= 0);
            if (fd >= 0) { close(fd); unlink(tp); }
        }
        if ((p = sym_ptr("__getpagesize"))) report("__getpagesize", "%d", ((int(*)(void))p)());
        if ((p = sym_ptr("__getauxval"))) report("__getauxval", "%lu", ((unsigned long(*)(unsigned long))p)(AT_PAGESZ));
        if ((p = sym_ptr("__sysconf"))) report("__sysconf", "%ld", ((long(*)(int))p)(_SC_PAGESIZE));
        if ((p = sym_ptr("__getpgid"))) report("__getpgid", "%d", ((pid_t(*)(pid_t))p)(0) > 0);
        if ((p = sym_ptr("__gettimeofday"))) { struct timeval tv; int r = ((int(*)(struct timeval*,void*))p)(&tv, NULL); report("__gettimeofday", "%d,%d", r, tv.tv_sec > 1700000000); }
        if ((p = sym_ptr("__nanosleep"))) { struct timespec ts = {0, 1000}; int r = ((int(*)(const struct timespec*,struct timespec*))p)(&ts, NULL); report("__nanosleep", "%d", r); }
        if ((p = sym_ptr("__poll"))) { struct pollfd pf = {0, 0, 0}; int r = ((int(*)(struct pollfd*,nfds_t,int))p)(&pf, 0, 0); report("__poll", "%d", r); }
        if ((p = sym_ptr("__select"))) { struct timeval tv = {0, 0}; int r = ((int(*)(int,fd_set*,fd_set*,fd_set*,struct timeval*))p)(0, NULL, NULL, NULL, &tv); report("__select", "%d", r); }
        if ((p = sym_ptr("__statfs"))) { struct statfs sf; int r = ((int(*)(const char*,struct statfs*))p)("/tmp", &sf); report("__statfs", "%d,%d", r, sf.f_bsize > 0); }
        if ((p = sym_ptr("__sched_get_priority_max"))) report("__sched_get_priority_max", "%d", ((int(*)(int))p)(SCHED_FIFO));
        if ((p = sym_ptr("__sched_get_priority_min"))) report("__sched_get_priority_min", "%d", ((int(*)(int))p)(SCHED_FIFO));
        if ((p = sym_ptr("__secure_getenv"))) { const char *v = ((const char*(*)(const char*))p)("PATH"); report("__secure_getenv", "%d", v != NULL); }
        if ((p = sym_ptr("__newlocale"))) { locale_t l = ((locale_t(*)(int,const char*,locale_t))p)(LC_ALL_MASK, "C", (locale_t)0); report("__newlocale", "%d", l != (locale_t)0); if (l) freelocale(l); }
        if ((p = sym_ptr("__fseeko64")) && sym_ptr("__ftello64")) {
            FILE *fp = flc_tmpfile(); fputs("abcdef", fp);
            int rs = ((int(*)(FILE*,off64_t,int))p)(fp, 3, SEEK_SET);
            off64_t pos = ((off64_t(*)(FILE*))sym_ptr("__ftello64"))(fp);
            report("__fseeko64", "%d", rs);
            report("__ftello64", "%lld", (long long)pos);
            fclose(fp);
        }
        if ((p = sym_ptr("__getdelim"))) {
            FILE *fp = flc_tmpfile(); fputs("alpha:beta", fp); rewind(fp);
            char *line = NULL; size_t cap = 0;
            ssize_t n = ((ssize_t(*)(char**,size_t*,int,FILE*))p)(&line, &cap, ':', fp);
            report("__getdelim", "%zd,%s", n, line ? line : "");
            free(line); fclose(fp);
        }
        if ((p = sym_ptr("__vsnprintf"))) {
            char b[32]; int r = call_vsnprintf_fn(p, b, sizeof(b), "k=%d", 99);
            report("__vsnprintf", "%d,%s", r, b);
        }
        if ((p = sym_ptr("__vfscanf"))) {
            FILE *fp = flc_tmpfile(); fputs("123 456", fp); rewind(fp);
            int a=0, b=0; int r = call_vfscanf3(p, fp, "%d %d", &a, &b);
            report("__vfscanf", "%d,%d,%d", r, a, b);
            fclose(fp);
        }
        if ((p = sym_ptr("__posix_getopt"))) {
            char *av[] = {"p", "-x", "pos", NULL}; optind = 1; opterr = 0;
            int c = ((int(*)(int,char*const*,const char*))p)(3, av, "x");
            report("__posix_getopt", "%c,%d", c, optind);
        }
        if ((p = sym_ptr("__sigaction"))) {
            struct sigaction oa; int r = ((int(*)(int,const struct sigaction*,struct sigaction*))p)(SIGUSR1, NULL, &oa);
            report("__sigaction", "%d", r);
        }
        if ((p = sym_ptr("__libc_sigaction"))) {
            struct sigaction oa; int r = ((int(*)(int,const struct sigaction*,struct sigaction*))p)(SIGUSR1, NULL, &oa);
            report("__libc_sigaction", "%d", r);
        }
        if ((p = sym_ptr("_flushlbf"))) { ((void(*)(void))p)(); report("_flushlbf", "0"); }
        if ((p = sym_ptr("times"))) { struct tms t; clock_t r = ((clock_t(*)(struct tms*))p)(&t); report("times", "%d", r != (clock_t)-1); }
        if ((p = sym_ptr("isfdtype"))) {
            int sv[2];
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
                int r = ((int(*)(int,int))p)(sv[0], S_IFSOCK);
                report("isfdtype", "%d", r);
                close(sv[0]); close(sv[1]);
            }
        }
        /* __*_chk fortify helpers */
        if ((p = sym_ptr("__mempcpy_chk"))) {
            char d[16] = {0}; char *e = ((char*(*)(void*,const void*,size_t,size_t))p)(d, "abc", 3, sizeof(d));
            report("__mempcpy_chk", "%ld,%s", (long)(e - d), d);
        }
        if ((p = sym_ptr("__strlcpy_chk"))) {
            char d[16] = {0}; size_t r = ((size_t(*)(char*,const char*,size_t,size_t))p)(d, "hello", sizeof(d), sizeof(d));
            report("__strlcpy_chk", "%zu,%s", r, d);
        }
        if ((p = sym_ptr("__strlcat_chk"))) {
            char d[16] = "hi"; size_t r = ((size_t(*)(char*,const char*,size_t,size_t))p)(d, "!", sizeof(d), sizeof(d));
            report("__strlcat_chk", "%zu,%s", r, d);
        }
        if ((p = sym_ptr("__wcpcpy_chk"))) {
            wchar_t d[16] = {0}; wchar_t *e = ((wchar_t*(*)(wchar_t*,const wchar_t*,size_t))p)(d, L"ab", 16);
            report("__wcpcpy_chk", "%ld,%ls", (long)(e - d), d);
        }
        if ((p = sym_ptr("__wcpncpy_chk"))) {
            wchar_t d[16] = {0}; wchar_t *e = ((wchar_t*(*)(wchar_t*,const wchar_t*,size_t,size_t))p)(d, L"abcd", 2, 16);
            report("__wcpncpy_chk", "%ld,%ls", (long)(e - d), d);
        }
        if ((p = sym_ptr("__wcrtomb_chk"))) {
            mbstate_t st; memset(&st, 0, sizeof(st)); char b[16];
            size_t r = ((size_t(*)(char*,wchar_t,mbstate_t*,size_t))p)(b, L'A', &st, sizeof(b));
            report("__wcrtomb_chk", "%zu,%c", r, b[0]);
        }
        if ((p = sym_ptr("__wcslcpy_chk"))) {
            wchar_t d[16] = {0}; size_t r = ((size_t(*)(wchar_t*,const wchar_t*,size_t,size_t))p)(d, L"hi", 16, 16);
            report("__wcslcpy_chk", "%zu,%ls", r, d);
        }
        if ((p = sym_ptr("__wcslcat_chk"))) {
            wchar_t d[16] = L"a"; size_t r = ((size_t(*)(wchar_t*,const wchar_t*,size_t,size_t))p)(d, L"b", 16, 16);
            report("__wcslcat_chk", "%zu,%ls", r, d);
        }
        if ((p = sym_ptr("__wmempcpy_chk"))) {
            wchar_t d[16] = {0}; wchar_t *e = ((wchar_t*(*)(wchar_t*,const wchar_t*,size_t,size_t))p)(d, L"xy", 2, 16);
            report("__wmempcpy_chk", "%ld,%ls", (long)(e - d), d);
        }
        /* mkstemp64 / mkostemp64 / mkstemps64 / mkostemps64 */
        if ((p = sym_ptr("mkstemp64"))) { char t[512]; snprintf(t,sizeof(t),"%s/flc_64a_XXXXXX",flc_tmp_base()); int fd=((int(*)(char*))p)(t); report("mkstemp64","%d",fd>=0); if(fd>=0){close(fd);unlink(t);} }
        if ((p = sym_ptr("mkostemp64"))) { char t[512]; snprintf(t,sizeof(t),"%s/flc_64b_XXXXXX",flc_tmp_base()); int fd=((int(*)(char*,int))p)(t,O_CLOEXEC); report("mkostemp64","%d",fd>=0); if(fd>=0){close(fd);unlink(t);} }
        if ((p = sym_ptr("mkstemps64"))) { char t[512]; snprintf(t,sizeof(t),"%s/flc_64c_XXXXXX.x",flc_tmp_base()); int fd=((int(*)(char*,int))p)(t,2); report("mkstemps64","%d",fd>=0); if(fd>=0){close(fd);unlink(t);} }
        if ((p = sym_ptr("mkostemps64"))) { char t[512]; snprintf(t,sizeof(t),"%s/flc_64d_XXXXXX.x",flc_tmp_base()); int fd=((int(*)(char*,int,int))p)(t,2,O_CLOEXEC); report("mkostemps64","%d",fd>=0); if(fd>=0){close(fd);unlink(t);} }

        /* __ns_name_* / ns_name_* / res_mkquery / __res_mkquery */
        {
            unsigned char wire[256] = {0};
            char txt[256] = {0};
            if ((p = sym_ptr("ns_name_pton"))) {
                int r = ((int(*)(const char*,unsigned char*,size_t))p)("example.com", wire, sizeof(wire));
                report("ns_name_pton", "%d,%02x%02x", r, wire[0], wire[8]);
            }
            if ((p = sym_ptr("ns_name_ntop"))) {
                int r = ((int(*)(const unsigned char*,char*,size_t))p)(wire, txt, sizeof(txt));
                report("ns_name_ntop", "%d,%s", r, txt);
            }
            if ((p = sym_ptr("ns_name_compress"))) {
                unsigned char out[256] = {0}; const unsigned char *dnptrs[4] = {out, NULL};
                int r = ((int(*)(const char*,unsigned char*,size_t,const unsigned char**,const unsigned char**))p)("example.com", out, sizeof(out), dnptrs, dnptrs + 3);
                report("ns_name_compress", "%d", r);
                if ((p = sym_ptr("ns_name_uncompress"))) {
                    char u[256] = {0};
                    int ur = ((int(*)(const unsigned char*,const unsigned char*,const unsigned char*,char*,size_t))p)(out, out + r, out, u, sizeof(u));
                    report("ns_name_uncompress", "%d,%s", ur, u);
                }
            }
            if ((p = sym_ptr("__ns_name_pton"))) {
                unsigned char w2[256] = {0};
                int r = ((int(*)(const char*,unsigned char*,size_t))p)("a.b.test", w2, sizeof(w2));
                report("__ns_name_pton", "%d", r);
            }
            if ((p = sym_ptr("__ns_name_ntop"))) {
                char t2[256] = {0};
                int r = ((int(*)(const unsigned char*,char*,size_t))p)(wire, t2, sizeof(t2));
                report("__ns_name_ntop", "%d,%s", r, t2);
            }
            if ((p = sym_ptr("__ns_name_skip"))) {
                const unsigned char *ptr = wire;
                int r = ((int(*)(const unsigned char**,const unsigned char*))p)(&ptr, wire + sizeof(wire));
                report("__ns_name_skip", "%d,%ld", r, (long)(ptr - wire));
            }
            if ((p = sym_ptr("__ns_samename"))) {
                int r1 = ((int(*)(const char*,const char*))p)("EXAMPLE.COM", "example.com.");
                int r2 = ((int(*)(const char*,const char*))p)("a.com", "b.com");
                report("__ns_samename", "%d,%d", r1, r2);
            }
            if ((p = sym_ptr("res_mkquery"))) {
                unsigned char qb[512];
                int r = ((int(*)(int,const char*,int,int,const unsigned char*,int,const unsigned char*,unsigned char*,int))p)(0, "example.com", 1, 1, NULL, 0, NULL, qb, sizeof(qb));
                report("res_mkquery", "%d", r);
            }
            if ((p = sym_ptr("__res_mkquery"))) {
                unsigned char qb[512];
                int r = ((int(*)(int,const char*,int,int,const unsigned char*,int,const unsigned char*,unsigned char*,int))p)(0, "example.com", 1, 1, NULL, 0, NULL, qb, sizeof(qb));
                report("__res_mkquery", "%d", r);
            }
        }

        /* __fork / __libc_fork / __wait / __waitpid / __send / __libc_system / putpwent / putgrent */
        {
            pid_t (*fn_fork)(void) = sym_ptr("__fork");
            pid_t (*fn_waitpid)(pid_t, int*, int) = sym_ptr("__waitpid");
            if (fn_fork && fn_waitpid) {
                fflush(stdout);
                pid_t pid = fn_fork();
                if (pid == 0) _exit(23);
                int st = 0; pid_t w = fn_waitpid(pid, &st, 0);
                report("__fork", "%d", w == pid && WIFEXITED(st) && WEXITSTATUS(st) == 23);
                report("__waitpid", "%d", w == pid && WIFEXITED(st) && WEXITSTATUS(st) == 23);
            }
            pid_t (*fn_lfork)(void) = sym_ptr("__libc_fork");
            pid_t (*fn_wait)(int*) = sym_ptr("__wait");
            if (fn_lfork && fn_wait) {
                fflush(stdout);
                pid_t pid = fn_lfork();
                if (pid == 0) _exit(29);
                int st = 0; pid_t w = fn_wait(&st);
                report("__libc_fork", "%d", w == pid && WIFEXITED(st) && WEXITSTATUS(st) == 29);
                report("__wait", "%d", w == pid && WIFEXITED(st) && WEXITSTATUS(st) == 29);
            }
            if ((p = sym_ptr("__send"))) {
                int sv[2];
                if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
                    ssize_t sn = ((ssize_t(*)(int,const void*,size_t,int))p)(sv[0], "hi", 2, 0);
                    char rb[4] = {0}; recv(sv[1], rb, 2, 0);
                    report("__send", "%zd,%s", sn, rb);
                    close(sv[0]); close(sv[1]);
                }
            }
            if ((p = sym_ptr("putpwent"))) {
                FILE *fp = flc_tmpfile();
                struct passwd pw = {"u", "x", 1000, 1000, "g", "/h", "/bin/sh"};
                int r = ((int(*)(const struct passwd*,FILE*))p)(&pw, fp);
                rewind(fp); char b[64] = {0}; fgets(b, sizeof(b), fp); fclose(fp);
                report("putpwent", "%d,%s", r, b);
            }
            if ((p = sym_ptr("putgrent"))) {
                FILE *fp = flc_tmpfile();
                char *mems[] = {"a", "b", NULL};
                struct group gr = {"grp", "x", 100, mems};
                int r = ((int(*)(const struct group*,FILE*))p)(&gr, fp);
                rewind(fp); char b[64] = {0}; fgets(b, sizeof(b), fp); fclose(fp);
                report("putgrent", "%d,%s", r, b);
            }
            if ((p = sym_ptr("dladdr1"))) {
                Dl_info info; void *extra = NULL;
                int r = ((int(*)(const void*,Dl_info*,void**,int))p)((const void*)strlen, &info, &extra, RTLD_DL_LINKMAP);
                report("dladdr1", "%d,%d", r != 0, extra != NULL);
            }
            if ((p = sym_ptr("dlinfo"))) {
                void *lm = NULL;
                void *self = dlopen(NULL, RTLD_LAZY);
                int r = self ? ((int(*)(void*,int,void*))p)(self, RTLD_DI_LINKMAP, &lm) : -1;
                if (self) dlclose(self);
                report("dlinfo", "%d,%d", r, lm != NULL);
            }
        }
    }
}

/* ---------------- 8. pthread_abi / c11threads_abi / dirent / inet / pwd / grp / resolv / rpc / misc ---------------- */
static int once_cnt = 0;
static void once_fn(void) { once_cnt++; }
static int thrd_fn(void *arg) {
    int v = *(int*)arg;
    thrd_exit(v + 7);
}
static int thrd_det_done = 0;
static int thrd_det_fn(void *arg) { (void)arg; thrd_det_done = 1; return 0; }
static int scandir_dot(const struct dirent *d) { return d->d_name[0] != '.'; }
static int scandir64_dot(const struct dirent64 *d) { return d->d_name[0] != '.'; }

static void test_remaining_modules(void) {
    /* pthread_abi (10 WrapsHostLibc) */
    {
        pthread_once_t o = PTHREAD_ONCE_INIT;
        pthread_once(&o, once_fn);
        pthread_once(&o, once_fn);
        report("pthread_once", "%d", once_cnt);

        pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts); ts.tv_sec += 1;
        int r1 = pthread_mutex_timedlock(&m, &ts);
        pthread_mutex_unlock(&m);
        report("pthread_mutex_timedlock", "%d", r1);

        clock_gettime(CLOCK_MONOTONIC, &ts); ts.tv_sec += 1;
        int r2 = pthread_mutex_clocklock(&m, CLOCK_MONOTONIC, &ts);
        pthread_mutex_unlock(&m);
        report("pthread_mutex_clocklock", "%d", r2);
        pthread_mutex_destroy(&m);

        pthread_rwlock_t rw = PTHREAD_RWLOCK_INITIALIZER;
        report("pthread_rwlock_rdlock", "%d", pthread_rwlock_rdlock(&rw));
        report("pthread_rwlock_unlock", "%d", pthread_rwlock_unlock(&rw));
        report("pthread_rwlock_wrlock", "%d", pthread_rwlock_wrlock(&rw));
        pthread_rwlock_unlock(&rw);
        clock_gettime(CLOCK_REALTIME, &ts); ts.tv_sec += 1;
        report("pthread_rwlock_timedrdlock", "%d", pthread_rwlock_timedrdlock(&rw, &ts));
        pthread_rwlock_unlock(&rw);
        report("pthread_rwlock_timedwrlock", "%d", pthread_rwlock_timedwrlock(&rw, &ts));
        pthread_rwlock_unlock(&rw);
        clock_gettime(CLOCK_MONOTONIC, &ts); ts.tv_sec += 1;
        report("pthread_rwlock_clockrdlock", "%d", pthread_rwlock_clockrdlock(&rw, CLOCK_MONOTONIC, &ts));
        pthread_rwlock_unlock(&rw);
        report("pthread_rwlock_clockwrlock", "%d", pthread_rwlock_clockwrlock(&rw, CLOCK_MONOTONIC, &ts));
        pthread_rwlock_unlock(&rw);
        pthread_rwlock_destroy(&rw);
    }

    /* c11threads_abi (5 WrapsHostLibc) */
    {
        cnd_t c;
        report("cnd_init", "%d", cnd_init(&c));
        cnd_destroy(&c);

        thrd_t t; int arg = 35, res = 0;
        int cr = thrd_create(&t, thrd_fn, &arg);
        int jr = thrd_join(t, &res);
        report("thrd_create", "%d", cr);
        report("thrd_join", "%d,%d", jr, res);
        report("thrd_exit", "%d", res);

        thrd_t td;
        thrd_create(&td, thrd_det_fn, NULL);
        int dr = thrd_detach(td);
        report("thrd_detach", "%d", dr);
        usleep(5000);
    }

    /* dirent_abi (5 WrapsHostLibc) */
    {
        int fd = open("/tmp", O_RDONLY | O_DIRECTORY);
        DIR *d = fdopendir(fd);
        report("fdopendir", "%d", d != NULL);
        struct dirent64 *e64 = readdir64(d);
        report("readdir64", "%d", e64 != NULL);
        rewinddir(d);
        struct dirent ent, *res = NULL;
        int rr = readdir_r(d, &ent, &res);
        report("readdir_r", "%d,%d", rr, res != NULL);
        closedir(d);

        struct dirent **nl = NULL;
        int sc = scandir("/usr/include", &nl, scandir_dot, alphasort);
        report("scandir", "%d", sc > 0);
        if (sc > 0) { for (int i=0;i<sc;i++) free(nl[i]); free(nl); }

        struct dirent64 **nl64 = NULL;
        int sc64 = scandir64("/usr/include", &nl64, scandir64_dot, alphasort64);
        report("scandir64", "%d", sc64 > 0);
        if (sc64 > 0) { for (int i=0;i<sc64;i++) free(nl64[i]); free(nl64); }
    }

    /* inet_abi (8 WrapsHostLibc) */
    {
        unsigned idx = if_nametoindex("lo");
        report("if_nametoindex", "%u", idx);
        char ifn[IF_NAMESIZE] = {0};
        char *nm = if_indextoname(idx, ifn);
        report("if_indextoname", "%d,%s", nm != NULL, ifn);
        struct if_nameindex *ni = if_nameindex();
        int has_lo = 0;
        for (size_t i = 0; ni && ni[i].if_index != 0; i++) {
            if (strcmp(ni[i].if_name, "lo") == 0) has_lo = 1;
        }
        report("if_nameindex", "%d,%d", ni != NULL, has_lo);
        if_freenameindex(ni);
        report("if_freenameindex", "0");

        struct servent sb, *sres = NULL; char buf[1024];
        int sr1 = getservbyname_r("ssh", "tcp", &sb, buf, sizeof(buf), &sres);
        report("getservbyname_r", "%d,%d", sr1, sres ? ntohs(sres->s_port) : -1);
        sres = NULL;
        int sr2 = getservbyport_r(htons(22), "tcp", &sb, buf, sizeof(buf), &sres);
        report("getservbyport_r", "%d,%s", sr2, sres ? sres->s_name : "");

        struct hostent hb, *hres = NULL; int herr = 0;
        int hr1 = gethostbyname_r("127.0.0.1", &hb, buf, sizeof(buf), &hres, &herr);
        report("gethostbyname_r", "%d,%d", hr1, hres != NULL);
        struct in_addr lo; inet_pton(AF_INET, "127.0.0.1", &lo);
        hres = NULL;
        int hr2 = gethostbyaddr_r(&lo, sizeof(lo), AF_INET, &hb, buf, sizeof(buf), &hres, &herr);
        report("gethostbyaddr_r", "%d,%d", hr2, hres != NULL);
    }

    /* pwd_abi (8) + grp_abi (3) */
    {
        setpwent();
        struct passwd *p1 = getpwent();
        report("getpwent", "%d", p1 != NULL);
        endpwent();
        struct passwd *p2 = getpwnam("root");
        report("getpwnam", "%d,%u", p2 != NULL, p2 ? p2->pw_uid : 99999);
        struct passwd *p3 = getpwuid(0);
        report("getpwuid", "%d,%s", p3 != NULL, p3 ? p3->pw_name : "");

        struct spwd *sp = getspnam("root");
        report("getspnam", "%d", sp != NULL || errno == EACCES || errno == ENOENT);

        setgrent();
        struct group *g1 = getgrent();
        report("getgrent", "%d", g1 != NULL);
        endgrent();
        struct group *g2 = getgrnam("root");
        report("getgrnam", "%d,%u", g2 != NULL, g2 ? g2->gr_gid : 99999);
        struct group *g3 = getgrgid(0);
        report("getgrgid", "%d,%s", g3 != NULL, g3 ? g3->gr_name : "");
    }

    /* resolv_abi (5 WrapsHostLibc) */
    {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_flags = AI_NUMERICHOST;
        int r = getaddrinfo("127.0.0.1", "80", &hints, &res);
        report("getaddrinfo", "%d,%d", r, res != NULL);
        char host[64] = {0}, serv[32] = {0};
        int gn = res ? getnameinfo(res->ai_addr, res->ai_addrlen, host, sizeof(host), serv, sizeof(serv), NI_NUMERICHOST | NI_NUMERICSERV) : -1;
        report("getnameinfo", "%d,%s,%s", gn, host, serv);
        if (res) freeaddrinfo(res);
        report("freeaddrinfo", "0");
        struct hostent *h1 = gethostbyname("127.0.0.1");
        report("gethostbyname", "%d", h1 != NULL);
        struct in_addr lo; inet_pton(AF_INET, "127.0.0.1", &lo);
        struct hostent *h2 = gethostbyaddr(&lo, sizeof(lo), AF_INET);
        report("gethostbyaddr", "%d", h2 != NULL);
    }

    /* io_abi (__pipe) + string_abi (glob) + search_abi (hcreate_r) + signal_abi (sigdelset) + malloc_abi (malloc_info) */
    {
        void *p;
        if ((p = sym_ptr("__pipe"))) {
            int fds[2]; int r = ((int(*)(int[2]))p)(fds);
            report("__pipe", "%d", r);
            if (r == 0) { close(fds[0]); close(fds[1]); }
        }
        glob_t gl; memset(&gl, 0, sizeof(gl));
        int gr = glob("/etc/host*", 0, NULL, &gl);
        report("glob", "%d,%d", gr, gl.gl_pathc > 0);
        globfree(&gl);

        struct hsearch_data hd; memset(&hd, 0, sizeof(hd));
        int hr = hcreate_r(16, &hd);
        report("hcreate_r", "%d", hr != 0);
        hdestroy_r(&hd);

        sigset_t ss; sigfillset(&ss);
        int sd = sigdelset(&ss, SIGUSR1);
        report("sigdelset", "%d,%d", sd, sigismember(&ss, SIGUSR1));

        FILE *mfp = flc_tmpfile();
        int mi = malloc_info(0, mfp);
        long mlen = ftell(mfp);
        fclose(mfp);
        report("malloc_info", "%d,%d", mi, mlen > 0);
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    test_fenv();
    test_ctype();
    test_stdlib();
    test_wchar();
    test_stdio_and_io_internal();
    test_unistd();
    test_glibc_internal();
    test_remaining_modules();
    return 0;
}

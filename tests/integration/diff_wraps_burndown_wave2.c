/* diff_wraps_burndown_wave2.c — Wave 2 live strict+hardened vs host-glibc
 * differential verification harness for remaining cleanly-native WrapsHostLibc
 * families (io_internal_abi, rpc_abi XDR, glibc_internal_abi, stdio/wchar scanf,
 * unistd, stdlib, pwd, setjmp).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <gshadow.h>
#include <limits.h>
#include <locale.h>
#include <mqueue.h>
#include <netinet/in.h>
#include <pwd.h>
#include <resolv.h>
#include <sched.h>
#include <semaphore.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <syslog.h>
#include <termios.h>
#include <time.h>
#include <ulimit.h>
#include <unistd.h>
#include <wchar.h>

static const char *flc_tmp_base(void) {
    const char *d = getenv("FLC_WAVE_TMP");
    return (d && d[0]) ? d : "/tmp";
}

static FILE *flc_tmpfile(void) {
    const char *d = getenv("FLC_WAVE_TMP");
    if (d && d[0]) {
        char pat[512];
        snprintf(pat, sizeof(pat), "%s/flc_w2_tf_XXXXXX", d);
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

static const char *prov_of(const char *sym) {
    void *p = sym_ptr(sym);
    if (!p) return "MISSING";
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr(p, &info) && info.dli_fname) {
        const char *slash = strrchr(info.dli_fname, '/');
        return slash ? slash + 1 : info.dli_fname;
    }
    return "UNKNOWN";
}

static void report(const char *sym, const char *fmt, ...) {
    va_list ap;
    printf("SYM %s %s ", sym, prov_of(sym));
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
}

/* Helper to run a forked child with piped stdin and capture stdout */
static int run_with_stdin(const char *input, void (*fn)(void), char *out, size_t cap) {
    int in_p[2], out_p[2];
    if (pipe(in_p) != 0 || pipe(out_p) != 0) return -999;
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        close(in_p[1]); close(out_p[0]);
        dup2(in_p[0], 0); dup2(out_p[1], 1);
        close(in_p[0]); close(out_p[1]);
        setvbuf(stdout, NULL, _IONBF, 0);
        fn();
        _exit(0);
    }
    close(in_p[0]); close(out_p[1]);
    if (input && *input) {
        ssize_t w = write(in_p[1], input, strlen(input));
        (void)w;
    }
    close(in_p[1]);
    size_t n = 0;
    while (n + 1 < cap) {
        ssize_t r = read(out_p[0], out + n, cap - 1 - n);
        if (r <= 0) break;
        n += (size_t)r;
    }
    out[n] = '\0';
    close(out_p[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -(WIFSIGNALED(st) ? WTERMSIG(st) : 1);
}

/* ---------------- 1. io_internal_abi remaining 37 symbols ---------------- */
static void child_io_printf(void) {
    int (*fn)(const char*, ...) = sym_ptr("_IO_printf");
    if (fn) { int r = fn("io_p=%d", 77); printf("|%d", r); }
}
static void child_io_gets(void) {
    char *(*fn)(char*) = sym_ptr("_IO_gets");
    char b[64] = {0};
    if (fn) { char *r = fn(b); printf("%d:%s", r != NULL, b); }
}
static void child_gets(void) {
    char *(*fn)(char*) = sym_ptr("gets");
    char b[64] = {0};
    if (fn) { char *r = fn(b); printf("%d:%s", r != NULL, b); }
}

static void test_io_internal_wave2(void) {
    char buf[128];
    int rc;
    rc = run_with_stdin("", child_io_printf, buf, sizeof(buf));
    report("_IO_printf", "%d,%s", rc, buf);
    rc = run_with_stdin("hello_gets\n", child_io_gets, buf, sizeof(buf));
    report("_IO_gets", "%d,%s", rc, buf);
    rc = run_with_stdin("hello_stdgets\n", child_gets, buf, sizeof(buf));
    report("gets", "%d,%s", rc, buf);

    /* Direct _IO_file_* / _IO_default_* / _IO_wfile_* / _IO_wdefault_* on real tmpfile */
    void *p;
    {
        FILE *fp = flc_tmpfile();
        if (fp) {
            if ((p = sym_ptr("_IO_file_xsputn"))) {
                size_t n = ((size_t(*)(FILE*,const void*,size_t))p)(fp, "ABCDEF", 6);
                report("_IO_file_xsputn", "%zu", n);
            }
            if ((p = sym_ptr("_IO_file_overflow"))) {
                int r = ((int(*)(FILE*,int))p)(fp, 'G');
                report("_IO_file_overflow", "%d", r);
            }
            if ((p = sym_ptr("_IO_file_sync"))) {
                int r = ((int(*)(FILE*))p)(fp);
                report("_IO_file_sync", "%d", r);
            }
            if ((p = sym_ptr("_IO_file_stat"))) {
                struct stat st; memset(&st, 0, sizeof(st));
                int r = ((int(*)(FILE*,void*))p)(fp, &st);
                report("_IO_file_stat", "%d,%d", r, st.st_size >= 7);
            }
            if ((p = sym_ptr("_IO_file_seekoff"))) {
                int64_t pos = ((int64_t(*)(FILE*,int64_t,int,int))p)(fp, 0, SEEK_SET, 3);
                report("_IO_file_seekoff", "%lld", (long long)pos);
            } else {
                rewind(fp);
            }
            if ((p = sym_ptr("_IO_switch_to_get_mode"))) {
                int r = ((int(*)(FILE*))p)(fp);
                report("_IO_switch_to_get_mode", "%d", r >= 0);
            }
            if ((p = sym_ptr("_IO_file_underflow"))) {
                int c = ((int(*)(FILE*))p)(fp);
                report("_IO_file_underflow", "%d", c);
            }
            if ((p = sym_ptr("_IO_default_uflow"))) {
                int c = ((int(*)(FILE*))p)(fp);
                report("_IO_default_uflow", "%d", c);
            }
            if ((p = sym_ptr("_IO_sputbackc"))) {
                int c = ((int(*)(FILE*,int))p)(fp, 'Z');
                int g = fgetc(fp);
                report("_IO_sputbackc", "%d,%d", c, g);
            }
            if ((p = sym_ptr("_IO_default_pbackfail"))) {
                int c = ((int(*)(FILE*,int))p)(fp, 'Y');
                int g = fgetc(fp);
                report("_IO_default_pbackfail", "%d,%d", c, g);
            }
            if ((p = sym_ptr("_IO_default_xsgetn"))) {
                char gb[8] = {0};
                size_t n = ((size_t(*)(FILE*,void*,size_t))p)(fp, gb, 3);
                report("_IO_default_xsgetn", "%zu,%s", n, gb);
            }
            if ((p = sym_ptr("_IO_default_xsputn"))) {
                fseek(fp, 0, SEEK_END);
                size_t n = ((size_t(*)(FILE*,const void*,size_t))p)(fp, "HI", 2);
                report("_IO_default_xsputn", "%zu", n);
            }
            if ((p = sym_ptr("_IO_do_write"))) {
                int r = ((int(*)(FILE*,const char*,size_t))p)(fp, "JK", 2);
                report("_IO_do_write", "%d", r >= 0);
            }
            if ((p = sym_ptr("_IO_file_seek"))) {
                int64_t pos = ((int64_t(*)(FILE*,int64_t,int))p)(fp, 0, SEEK_SET);
                report("_IO_file_seek", "%lld", (long long)pos);
            }
            if ((p = sym_ptr("_IO_file_read"))) {
                char rb[8] = {0};
                ssize_t n = ((ssize_t(*)(FILE*,void*,ssize_t))p)(fp, rb, 4);
                report("_IO_file_read", "%zd", n);
            }
            if ((p = sym_ptr("_IO_file_write"))) {
                ssize_t n = ((ssize_t(*)(FILE*,const void*,ssize_t))p)(fp, "LM", 2);
                report("_IO_file_write", "%zd", n);
            }
            if ((p = sym_ptr("_IO_file_setbuf"))) {
                void *r = ((void*(*)(FILE*,char*,ssize_t))p)(fp, NULL, 0);
                report("_IO_file_setbuf", "%d", r != NULL);
            }
            fclose(fp);
        }
    }
    /* Wide _IO_wfile_* / _IO_wdefault_* */
    {
        setlocale(LC_CTYPE, "C.UTF-8");
        FILE *fp = flc_tmpfile();
        if (fp) {
            fwide(fp, 1);
            if ((p = sym_ptr("_IO_wfile_xsputn"))) {
                size_t n = ((size_t(*)(FILE*,const void*,size_t))p)(fp, L"PQRS", 4);
                report("_IO_wfile_xsputn", "%zu", n);
            }
            if ((p = sym_ptr("_IO_wfile_overflow"))) {
                wint_t r = ((wint_t(*)(FILE*,wint_t))p)(fp, L'T');
                report("_IO_wfile_overflow", "%u", (unsigned)r);
            }
            if ((p = sym_ptr("_IO_wfile_sync"))) {
                int r = ((int(*)(FILE*))p)(fp);
                report("_IO_wfile_sync", "%d", r);
            }
            if ((p = sym_ptr("_IO_wfile_seekoff"))) {
                int64_t pos = ((int64_t(*)(FILE*,int64_t,int,int))p)(fp, 0, SEEK_SET, 3);
                report("_IO_wfile_seekoff", "%lld", (long long)pos);
            } else {
                rewind(fp);
            }
            if ((p = sym_ptr("_IO_switch_to_wget_mode"))) {
                int r = ((int(*)(FILE*))p)(fp);
                report("_IO_switch_to_wget_mode", "%d", r >= 0);
            }
            if ((p = sym_ptr("_IO_wfile_underflow"))) {
                wint_t c = ((wint_t(*)(FILE*))p)(fp);
                report("_IO_wfile_underflow", "%u", (unsigned)c);
            }
            if ((p = sym_ptr("_IO_wdefault_uflow"))) {
                wint_t c = ((wint_t(*)(FILE*))p)(fp);
                report("_IO_wdefault_uflow", "%u", (unsigned)c);
            }
            if ((p = sym_ptr("_IO_sputbackwc"))) {
                wint_t c = ((wint_t(*)(FILE*,wint_t))p)(fp, L'W');
                wint_t g = fgetwc(fp);
                report("_IO_sputbackwc", "%u,%u", (unsigned)c, (unsigned)g);
            }
            if ((p = sym_ptr("_IO_wdefault_pbackfail"))) {
                wint_t c = ((wint_t(*)(FILE*,wint_t))p)(fp, L'V');
                wint_t g = fgetwc(fp);
                report("_IO_wdefault_pbackfail", "%u,%u", (unsigned)c, (unsigned)g);
            }
            if ((p = sym_ptr("_IO_wdefault_xsgetn"))) {
                wchar_t wb[8] = {0};
                size_t n = ((size_t(*)(FILE*,void*,size_t))p)(fp, wb, 2);
                report("_IO_wdefault_xsgetn", "%zu,%ls", n, wb);
            }
            if ((p = sym_ptr("_IO_wdefault_xsputn"))) {
                fseek(fp, 0, SEEK_END);
                size_t n = ((size_t(*)(FILE*,const void*,size_t))p)(fp, L"UV", 2);
                report("_IO_wdefault_xsputn", "%zu", n);
            }
            fclose(fp);
        }
    }
}

/* ---------------- 2. scanf / wscanf stdin variants ---------------- */
static int call_vscanf_helper(void *fn, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int r = ((int(*)(const char*,va_list))fn)(fmt, ap);
    va_end(ap); return r;
}
static int call_vwscanf_helper(void *fn, const wchar_t *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int r = ((int(*)(const wchar_t*,va_list))fn)(fmt, ap);
    va_end(ap); return r;
}
static void child_isoc23_scanf(void) {
    void *fn = sym_ptr("__isoc23_scanf"); int a=0, b=0;
    int r = fn ? ((int(*)(const char*,...))fn)("%i %d", &a, &b) : -9;
    printf("%d,%d,%d", r, a, b);
}
static void child_isoc23_vscanf(void) {
    void *fn = sym_ptr("__isoc23_vscanf"); int a=0, b=0;
    int r = fn ? call_vscanf_helper(fn, "%i %d", &a, &b) : -9;
    printf("%d,%d,%d", r, a, b);
}
static void child_isoc99_wscanf(void) {
    void *fn = sym_ptr("__isoc99_wscanf"); int a=0, b=0;
    int r = fn ? ((int(*)(const wchar_t*,...))fn)(L"%d %d", &a, &b) : -9;
    printf("%d,%d,%d", r, a, b);
}
static void child_isoc99_vwscanf(void) {
    void *fn = sym_ptr("__isoc99_vwscanf"); int a=0, b=0;
    int r = fn ? call_vwscanf_helper(fn, L"%d %d", &a, &b) : -9;
    printf("%d,%d,%d", r, a, b);
}
static void child_isoc23_wscanf(void) {
    void *fn = sym_ptr("__isoc23_wscanf"); int a=0, b=0;
    int r = fn ? ((int(*)(const wchar_t*,...))fn)(L"%d %d", &a, &b) : -9;
    printf("%d,%d,%d", r, a, b);
}
static void child_isoc23_vwscanf(void) {
    void *fn = sym_ptr("__isoc23_vwscanf"); int a=0, b=0;
    int r = fn ? call_vwscanf_helper(fn, L"%d %d", &a, &b) : -9;
    printf("%d,%d,%d", r, a, b);
}
static void child_getwchar_unlocked(void) {
    wint_t c = getwchar_unlocked();
    printf("%u", (unsigned)c);
}
static void child_putwchar_unlocked(void) {
    /* Reopen stdout unoriented so C11 §7.21.2/4 permits wide orientation. */
    FILE *f = freopen(NULL, "w", stdout);
    if (!f) {
        _exit(2);
    }
    wint_t c = putwchar_unlocked(L'K');
    fflush(stdout);
    /* Report status via raw write(1, ...) without re-orienting wide stdout narrow. */
    char out[32];
    int n = snprintf(out, sizeof(out), "|%u", (unsigned)c);
    if (n > 0) {
        ssize_t _w = write(1, out, (size_t)n);
        (void)_w;
    }
}

static void test_stdin_variants(void) {
    char buf[128]; int rc;
    rc = run_with_stdin("0b1101 55\n", child_isoc23_scanf, buf, sizeof(buf));
    report("__isoc23_scanf", "%d,%s", rc, buf);
    rc = run_with_stdin("0b1101 55\n", child_isoc23_vscanf, buf, sizeof(buf));
    report("__isoc23_vscanf", "%d,%s", rc, buf);
    rc = run_with_stdin("12 34\n", child_isoc99_wscanf, buf, sizeof(buf));
    report("__isoc99_wscanf", "%d,%s", rc, buf);
    rc = run_with_stdin("12 34\n", child_isoc99_vwscanf, buf, sizeof(buf));
    report("__isoc99_vwscanf", "%d,%s", rc, buf);
    rc = run_with_stdin("12 34\n", child_isoc23_wscanf, buf, sizeof(buf));
    report("__isoc23_wscanf", "%d,%s", rc, buf);
    rc = run_with_stdin("12 34\n", child_isoc23_vwscanf, buf, sizeof(buf));
    report("__isoc23_vwscanf", "%d,%s", rc, buf);
    rc = run_with_stdin("W", child_getwchar_unlocked, buf, sizeof(buf));
    report("getwchar_unlocked", "%d,%s", rc, buf);
    rc = run_with_stdin("", child_putwchar_unlocked, buf, sizeof(buf));
    report("putwchar_unlocked", "%d,%s", rc, buf);
}

/* ---------------- 3. rpc_abi XDR & netname (27 WrapsHostLibc) ---------------- */
struct xdr_s {
    int x_op;
    void *x_ops;
    char *x_public;
    char *x_private;
    char *x_base;
    unsigned int x_handy;
};
struct netobj_s { unsigned int n_len; char *n_bytes; };
struct opaque_auth_s { int oa_flavor; char *oa_base; unsigned int oa_length; };
struct authunix_parms_s {
    unsigned long aup_time;
    char *aup_machname;
    unsigned int aup_uid;
    unsigned int aup_gid;
    unsigned int aup_len;
    unsigned int *aup_gids;
};
struct unixcred_s {
    unsigned int uid;
    unsigned int gid;
    struct { unsigned int gids_len; unsigned int *gids_val; } gids;
};
struct rmtcallres_s {
    unsigned long *port_ptr;
    unsigned long resultslen;
    char *results_ptr;
    int (*xdr_results)(void*, void*);
};

static int xdr_noop_cb(void *x, void *p) { (void)x; (void)p; return 1; }

static void test_rpc_xdr(void) {
    void (*mem_create)(void*, char*, unsigned int, int) = sym_ptr("xdrmem_create");
    int (*fn_int)(void*, int*) = sym_ptr("xdr_int");
    if (!mem_create || !fn_int) return;
    void *p;
    unsigned char wire[512];
    struct xdr_s xe, xd;

    /* xdr_bytes */
    if ((p = sym_ptr("xdr_bytes"))) {
        memset(wire, 0, sizeof(wire));
        mem_create(&xe, (char*)wire, sizeof(wire), 0);
        char data[] = "hello"; char *dp = data; unsigned int len = 5;
        int ok1 = ((int(*)(void*,char**,unsigned int*,unsigned int))p)(&xe, &dp, &len, 32);
        mem_create(&xd, (char*)wire, sizeof(wire), 1);
        char out[16] = {0}; char *op = out; unsigned int olen = 0;
        int ok2 = ((int(*)(void*,char**,unsigned int*,unsigned int))p)(&xd, &op, &olen, 32);
        report("xdr_bytes", "%d,%d,%u,%s", ok1, ok2, olen, out);
    }
    /* xdr_string */
    if ((p = sym_ptr("xdr_string"))) {
        memset(wire, 0, sizeof(wire));
        mem_create(&xe, (char*)wire, sizeof(wire), 0);
        char *sp = "alpha";
        int ok1 = ((int(*)(void*,char**,unsigned int))p)(&xe, &sp, 32);
        mem_create(&xd, (char*)wire, sizeof(wire), 1);
        char out[16] = {0}; char *op = out;
        int ok2 = ((int(*)(void*,char**,unsigned int))p)(&xd, &op, 32);
        report("xdr_string", "%d,%d,%s", ok1, ok2, out);
    }
    /* xdr_wrapstring */
    if ((p = sym_ptr("xdr_wrapstring"))) {
        memset(wire, 0, sizeof(wire));
        mem_create(&xe, (char*)wire, sizeof(wire), 0);
        char *sp = "wrapped";
        int ok1 = ((int(*)(void*,char**))p)(&xe, &sp);
        mem_create(&xd, (char*)wire, sizeof(wire), 1);
        char out[16] = {0}; char *op = out;
        int ok2 = ((int(*)(void*,char**))p)(&xd, &op);
        report("xdr_wrapstring", "%d,%d,%s", ok1, ok2, out);
    }
    /* xdr_netobj */
    if ((p = sym_ptr("xdr_netobj"))) {
        memset(wire, 0, sizeof(wire));
        mem_create(&xe, (char*)wire, sizeof(wire), 0);
        struct netobj_s no = {4, "abcd"};
        int ok1 = ((int(*)(void*,void*))p)(&xe, &no);
        mem_create(&xd, (char*)wire, sizeof(wire), 1);
        char ob[16] = {0}; struct netobj_s nd = {0, ob};
        int ok2 = ((int(*)(void*,void*))p)(&xd, &nd);
        report("xdr_netobj", "%d,%d,%u,%s", ok1, ok2, nd.n_len, ob);
    }
    /* xdr_array */
    if ((p = sym_ptr("xdr_array"))) {
        memset(wire, 0, sizeof(wire));
        mem_create(&xe, (char*)wire, sizeof(wire), 0);
        int arr[3] = {10, 20, 30}; char *ap = (char*)arr; unsigned int cnt = 3;
        int ok1 = ((int(*)(void*,char**,unsigned int*,unsigned int,unsigned int,void*))p)(&xe, &ap, &cnt, 8, sizeof(int), fn_int);
        mem_create(&xd, (char*)wire, sizeof(wire), 1);
        int out[3] = {0}; char *op = (char*)out; unsigned int ocnt = 0;
        int ok2 = ((int(*)(void*,char**,unsigned int*,unsigned int,unsigned int,void*))p)(&xd, &op, &ocnt, 8, sizeof(int), fn_int);
        report("xdr_array", "%d,%d,%u,%d,%d,%d", ok1, ok2, ocnt, out[0], out[1], out[2]);
    }
    /* xdr_reference */
    if ((p = sym_ptr("xdr_reference"))) {
        memset(wire, 0, sizeof(wire));
        mem_create(&xe, (char*)wire, sizeof(wire), 0);
        int v = 4242; char *vp = (char*)&v;
        int ok1 = ((int(*)(void*,char**,unsigned int,void*))p)(&xe, &vp, sizeof(int), fn_int);
        mem_create(&xd, (char*)wire, sizeof(wire), 1);
        int ov = 0; char *ovp = (char*)&ov;
        int ok2 = ((int(*)(void*,char**,unsigned int,void*))p)(&xd, &ovp, sizeof(int), fn_int);
        report("xdr_reference", "%d,%d,%d", ok1, ok2, ov);
    }
    /* xdr_pointer */
    if ((p = sym_ptr("xdr_pointer"))) {
        memset(wire, 0, sizeof(wire));
        mem_create(&xe, (char*)wire, sizeof(wire), 0);
        int v = 99; char *vp = (char*)&v;
        int ok1 = ((int(*)(void*,char**,unsigned int,void*))p)(&xe, &vp, sizeof(int), fn_int);
        mem_create(&xd, (char*)wire, sizeof(wire), 1);
        int ov = 0; char *ovp = (char*)&ov;
        int ok2 = ((int(*)(void*,char**,unsigned int,void*))p)(&xd, &ovp, sizeof(int), fn_int);
        report("xdr_pointer", "%d,%d,%d", ok1, ok2, ov);
    }
    /* xdr_opaque_auth */
    if ((p = sym_ptr("xdr_opaque_auth"))) {
        memset(wire, 0, sizeof(wire));
        mem_create(&xe, (char*)wire, sizeof(wire), 0);
        struct opaque_auth_s oa = {1, "cred", 4};
        int ok1 = ((int(*)(void*,void*))p)(&xe, &oa);
        mem_create(&xd, (char*)wire, sizeof(wire), 1);
        char cb[16] = {0}; struct opaque_auth_s od = {0, cb, 0};
        int ok2 = ((int(*)(void*,void*))p)(&xd, &od);
        report("xdr_opaque_auth", "%d,%d,%d,%u,%s", ok1, ok2, od.oa_flavor, od.oa_length, cb);
    }
    /* xdr_authunix_parms */
    if ((p = sym_ptr("xdr_authunix_parms"))) {
        memset(wire, 0, sizeof(wire));
        mem_create(&xe, (char*)wire, sizeof(wire), 0);
        unsigned int gids[2] = {10, 20};
        struct authunix_parms_s au = {12345, "host", 1000, 100, 2, gids};
        int ok1 = ((int(*)(void*,void*))p)(&xe, &au);
        mem_create(&xd, (char*)wire, sizeof(wire), 1);
        char mb[32] = {0}; unsigned int og[4] = {0};
        struct authunix_parms_s ad = {0, mb, 0, 0, 0, og};
        int ok2 = ((int(*)(void*,void*))p)(&xd, &ad);
        report("xdr_authunix_parms", "%d,%d,%lu,%s,%u,%u,%u", ok1, ok2, ad.aup_time, mb, ad.aup_uid, ad.aup_gid, ad.aup_len);
    }
    /* xdr_netnamestr */
    if ((p = sym_ptr("xdr_netnamestr"))) {
        memset(wire, 0, sizeof(wire));
        mem_create(&xe, (char*)wire, sizeof(wire), 0);
        char *nm = "unix.1000@local";
        int ok1 = ((int(*)(void*,char**))p)(&xe, &nm);
        mem_create(&xd, (char*)wire, sizeof(wire), 1);
        char ob[64] = {0}; char *op = ob;
        int ok2 = ((int(*)(void*,char**))p)(&xd, &op);
        report("xdr_netnamestr", "%d,%d,%s", ok1, ok2, ob);
    }
    /* xdr_unixcred */
    if ((p = sym_ptr("xdr_unixcred"))) {
        memset(wire, 0, sizeof(wire));
        mem_create(&xe, (char*)wire, sizeof(wire), 0);
        unsigned int gids[1] = {42};
        struct unixcred_s uc = {500, 50, {1, gids}};
        int ok1 = ((int(*)(void*,void*))p)(&xe, &uc);
        mem_create(&xd, (char*)wire, sizeof(wire), 1);
        unsigned int og[4] = {0};
        struct unixcred_s ud = {0, 0, {0, og}};
        int ok2 = ((int(*)(void*,void*))p)(&xd, &ud);
        report("xdr_unixcred", "%d,%d,%u,%u,%u,%u", ok1, ok2, ud.uid, ud.gid, ud.gids.gids_len, og[0]);
    }
    /* xdr_rmtcallres */
    if ((p = sym_ptr("xdr_rmtcallres"))) {
        memset(wire, 0, sizeof(wire));
        mem_create(&xe, (char*)wire, sizeof(wire), 0);
        unsigned long port = 2049;
        struct rmtcallres_s rr = {&port, 0, NULL, xdr_noop_cb};
        int ok1 = ((int(*)(void*,void*))p)(&xe, &rr);
        mem_create(&xd, (char*)wire, sizeof(wire), 1);
        unsigned long oport = 0;
        struct rmtcallres_s rd = {&oport, 0, NULL, xdr_noop_cb};
        int ok2 = ((int(*)(void*,void*))p)(&xd, &rd);
        report("xdr_rmtcallres", "%d,%d,%lu", ok1, ok2, oport);
    }
    /* host2netname / user2netname */
    if ((p = sym_ptr("host2netname"))) {
        char out[256] = {0};
        int ok = ((int(*)(char*,const char*,const char*))p)(out, "box", "example.test");
        report("host2netname", "%d,%s", ok, out);
    }
    if ((p = sym_ptr("user2netname"))) {
        char out[256] = {0};
        int ok = ((int(*)(char*,uid_t,const char*))p)(out, 1000, "example.test");
        report("user2netname", "%d,%s", ok, out);
    }
}

/* ---------------- 4. glibc_internal_abi remaining native ---------------- */
static void test_glibc_internal_wave2(void) {
    void *p;
    /* __inet_ntop_chk / __inet_pton_chk / __inet_pton_length / __inet6_scopeid_pton */
    {
        struct in_addr a4;
        if ((p = sym_ptr("__inet_pton_chk"))) {
            int r = ((int(*)(int,const char*,void*,size_t))p)(AF_INET, "127.0.0.1", &a4, sizeof(a4));
            report("__inet_pton_chk", "%d,%08x", r, ntohl(a4.s_addr));
        }
        if ((p = sym_ptr("__inet_ntop_chk"))) {
            char b[32] = {0};
            const char *s = ((const char*(*)(int,const void*,char*,socklen_t,size_t))p)(AF_INET, &a4, b, sizeof(b), sizeof(b));
            report("__inet_ntop_chk", "%d,%s", s != NULL, b);
        }
        if ((p = sym_ptr("__inet_pton_length"))) {
            struct in_addr a2;
            int r = ((int(*)(int,const char*,size_t,void*))p)(AF_INET, "10.0.0.1junk", 8, &a2);
            report("__inet_pton_length", "%d,%08x", r, ntohl(a2.s_addr));
        }
        if ((p = sym_ptr("__inet6_scopeid_pton"))) {
            struct in6_addr a6; inet_pton(AF_INET6, "fe80::1", &a6);
            uint32_t sc = 0;
            int r = ((int(*)(const struct in6_addr*,const char*,uint32_t*))p)(&a6, "1", &sc);
            report("__inet6_scopeid_pton", "%d,%u", r, sc);
        }
    }
    /* __idna_to_dns_encoding / __idna_from_dns_encoding */
    {
        if ((p = sym_ptr("__idna_to_dns_encoding"))) {
            char *out = NULL;
            int r = ((int(*)(const char*,char**))p)("example.com", &out);
            report("__idna_to_dns_encoding", "%d,%s", r, out ? out : "");
            free(out);
        }
        if ((p = sym_ptr("__idna_from_dns_encoding"))) {
            char *out = NULL;
            int r = ((int(*)(const char*,char**))p)("example.com", &out);
            report("__idna_from_dns_encoding", "%d,%s", r, out ? out : "");
            free(out);
        }
    }
    /* __ns_name_compress / __ns_name_uncompress / __ns_name_pack / __ns_name_unpack / res_nmkquery / __res_nmkquery */
    {
        unsigned char wire[256] = {0};
        const unsigned char *dnptrs[4] = {wire, NULL};
        int clen = 0;
        if ((p = sym_ptr("__ns_name_compress"))) {
            clen = ((int(*)(const char*,unsigned char*,size_t,const unsigned char**,const unsigned char**))p)("sub.example.com", wire, sizeof(wire), dnptrs, dnptrs + 3);
            report("__ns_name_compress", "%d", clen);
        }
        if ((p = sym_ptr("__ns_name_uncompress")) && clen > 0) {
            char txt[256] = {0};
            int r = ((int(*)(const unsigned char*,const unsigned char*,const unsigned char*,char*,size_t))p)(wire, wire + clen, wire, txt, sizeof(txt));
            report("__ns_name_uncompress", "%d,%s", r, txt);
        }
        if ((p = sym_ptr("__ns_name_pack"))) {
            unsigned char src[64] = {3,'f','o','o',4,'t','e','s','t',0};
            unsigned char dst[64] = {0}; const unsigned char *dp[4] = {dst, NULL};
            int r = ((int(*)(const unsigned char*,unsigned char*,int,const unsigned char**,const unsigned char**))p)(src, dst, sizeof(dst), dp, dp + 3);
            report("__ns_name_pack", "%d", r);
            if ((p = sym_ptr("__ns_name_unpack")) && r > 0) {
                unsigned char ud[64] = {0};
                int ur = ((int(*)(const unsigned char*,const unsigned char*,const unsigned char*,unsigned char*,size_t))p)(dst, dst + r, dst, ud, sizeof(ud));
                report("__ns_name_unpack", "%d,%d", ur, ud[0]);
            }
        }
        struct __res_state rst; memset(&rst, 0, sizeof(rst));
        if (res_ninit(&rst) == 0) {
            unsigned char qb[512];
            if ((p = sym_ptr("res_nmkquery"))) {
                int r = ((int(*)(res_state,int,const char*,int,int,const unsigned char*,int,const unsigned char*,unsigned char*,int))p)(&rst, 0, "example.com", 1, 1, NULL, 0, NULL, qb, sizeof(qb));
                report("res_nmkquery", "%d", r);
            }
            if ((p = sym_ptr("__res_nmkquery"))) {
                int r = ((int(*)(res_state,int,const char*,int,int,const unsigned char*,int,const unsigned char*,unsigned char*,int))p)(&rst, 0, "example.com", 1, 1, NULL, 0, NULL, qb, sizeof(qb));
                report("__res_nmkquery", "%d", r);
            }
            res_nclose(&rst);
        }
    }
    /* __resolv_context_get / put / get_preinit / get_override */
    {
        void *(*fn_get)(void) = sym_ptr("__resolv_context_get");
        void (*fn_put)(void*) = sym_ptr("__resolv_context_put");
        void *(*fn_pre)(void) = sym_ptr("__resolv_context_get_preinit");
        void *(*fn_ovr)(void*) = sym_ptr("__resolv_context_get_override");
        if (fn_get && fn_put) {
            void *ctx = fn_get();
            report("__resolv_context_get", "%d", ctx != NULL);
            if (ctx) fn_put(ctx);
            report("__resolv_context_put", "0");
        }
        if (fn_pre && fn_put) {
            void *ctx = fn_pre();
            report("__resolv_context_get_preinit", "%d", ctx != NULL);
            if (ctx) fn_put(ctx);
        }
        if (fn_ovr && fn_put) {
            struct __res_state rst; memset(&rst, 0, sizeof(rst));
            res_ninit(&rst);
            void *ctx = fn_ovr(&rst);
            report("__resolv_context_get_override", "%d", ctx != NULL);
            if (ctx) fn_put(ctx);
            res_nclose(&rst);
        }
    }
    /* __mktemp, __libc_system, __setpgid, __vfork, __strtof128_internal, cfsetbaud/i/o, getdirentries/64, scandirat/64, getpw, getwd, llseek, preadv64v2/pwritev64v2, sem_clockwait, ulimit, vtimes, pidfd_getpid, strtold/l, getsgent/nam, _setjmp/_longjmp, siglongjmp, syslog/vsyslog */
    {
        if ((p = sym_ptr("__mktemp"))) {
            char t[] = "/tmp/flc_mkt_XXXXXX";
            char *r = ((char*(*)(char*))p)(t);
            report("__mktemp", "%d,%d", r == t, strncmp(t, "/tmp/flc_mkt_", 13) == 0 && strcmp(t + 13, "XXXXXX") != 0);
        }
        if ((p = sym_ptr("__libc_system"))) {
            int r = ((int(*)(const char*))p)("true");
            report("__libc_system", "%d", WIFEXITED(r) && WEXITSTATUS(r) == 0);
        }
        if ((p = sym_ptr("__setpgid"))) {
            fflush(stdout);
            pid_t pid = fork();
            if (pid == 0) {
                int r = ((int(*)(pid_t,pid_t))p)(0, 0);
                _exit(r == 0 ? 0 : 1);
            }
            int st = 0; waitpid(pid, &st, 0);
            report("__setpgid", "%d", WIFEXITED(st) && WEXITSTATUS(st) == 0);
        }
        if ((p = sym_ptr("__strtof128_internal"))) {
            char *e = NULL;
            _Float128 v = ((_Float128(*)(const char*,char**,int))p)("9.25!", &e, 0);
            report("__strtof128_internal", "%.4f,%c", (double)v, *e);
        }
        struct termios tio; memset(&tio, 0, sizeof(tio));
        if ((p = sym_ptr("cfsetbaud"))) { int r = ((int(*)(struct termios*,speed_t))p)(&tio, B38400); report("cfsetbaud", "%d", r); }
        if ((p = sym_ptr("cfsetibaud"))) { int r = ((int(*)(struct termios*,speed_t))p)(&tio, B38400); report("cfsetibaud", "%d", r); }
        if ((p = sym_ptr("cfsetobaud"))) { int r = ((int(*)(struct termios*,speed_t))p)(&tio, B38400); report("cfsetobaud", "%d", r); }

        if ((p = sym_ptr("getdirentries"))) {
            int fd = open("/tmp", O_RDONLY | O_DIRECTORY);
            char db[4096]; off_t base = 0;
            ssize_t n = ((ssize_t(*)(int,char*,size_t,off_t*))p)(fd, db, sizeof(db), &base);
            close(fd);
            report("getdirentries", "%d", n > 0);
        }
        if ((p = sym_ptr("getdirentries64"))) {
            int fd = open("/tmp", O_RDONLY | O_DIRECTORY);
            char db[4096]; off64_t base = 0;
            ssize_t n = ((ssize_t(*)(int,char*,size_t,off64_t*))p)(fd, db, sizeof(db), &base);
            close(fd);
            report("getdirentries64", "%d", n > 0);
        }
        if ((p = sym_ptr("scandirat"))) {
            struct dirent **nl = NULL;
            int n = ((int(*)(int,const char*,struct dirent***,int(*)(const struct dirent*),int(*)(const struct dirent**,const struct dirent**)))p)(AT_FDCWD, "/usr/include", &nl, NULL, alphasort);
            report("scandirat", "%d", n > 0);
            if (n > 0) { for (int i=0;i<n;i++) free(nl[i]); free(nl); }
        }
        if ((p = sym_ptr("scandirat64"))) {
            struct dirent64 **nl = NULL;
            int n = ((int(*)(int,const char*,struct dirent64***,int(*)(const struct dirent64*),int(*)(const struct dirent64**,const struct dirent64**)))p)(AT_FDCWD, "/usr/include", &nl, NULL, alphasort64);
            report("scandirat64", "%d", n > 0);
            if (n > 0) { for (int i=0;i<n;i++) free(nl[i]); free(nl); }
        }
        if ((p = sym_ptr("getpw"))) {
            char b[256] = {0};
            int r = ((int(*)(uid_t,char*))p)(0, b);
            report("getpw", "%d,%d", r, strncmp(b, "root:", 5) == 0);
        }
        if ((p = sym_ptr("getwd"))) {
            char b[PATH_MAX] = {0};
            char *r = ((char*(*)(char*))p)(b);
            report("getwd", "%d,%d", r == b, b[0] == '/');
        }
        /* preadv64v2 / pwritev64v2 */
        {
            char tp[512]; snprintf(tp, sizeof(tp), "%s/flc_pv2_XXXXXX", flc_tmp_base());
            int fd = mkstemp(tp);
            if (fd >= 0) {
                struct iovec wi = { "hello", 5 };
                if ((p = sym_ptr("pwritev64v2"))) {
                    ssize_t w = ((ssize_t(*)(int,const struct iovec*,int,off64_t,int))p)(fd, &wi, 1, 0, 0);
                    report("pwritev64v2", "%zd", w);
                }
                char rb[8] = {0}; struct iovec ri = { rb, 5 };
                if ((p = sym_ptr("preadv64v2"))) {
                    ssize_t r = ((ssize_t(*)(int,const struct iovec*,int,off64_t,int))p)(fd, &ri, 1, 0, 0);
                    report("preadv64v2", "%zd,%s", r, rb);
                }
                close(fd); unlink(tp);
            }
        }
        if ((p = sym_ptr("sem_clockwait"))) {
            sem_t s; sem_init(&s, 0, 1);
            struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); ts.tv_sec += 1;
            int r = ((int(*)(sem_t*,clockid_t,const struct timespec*))p)(&s, CLOCK_MONOTONIC, &ts);
            sem_destroy(&s);
            report("sem_clockwait", "%d", r);
        }
        if ((p = sym_ptr("ulimit"))) {
            long r = ((long(*)(int,...))p)(UL_GETFSIZE);
            report("ulimit", "%d", r == -1 || r > 0);
        }
        if ((p = sym_ptr("vtimes"))) {
            struct { int a[10]; } cur, ch;
            int r = ((int(*)(void*,void*))p)(&cur, &ch);
            report("vtimes", "%d", r);
        }
        if ((p = sym_ptr("pidfd_getpid"))) {
            int pfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
            if (pfd >= 0) {
                pid_t got = ((pid_t(*)(int))p)(pfd);
                close(pfd);
                report("pidfd_getpid", "%d", got == getpid());
            }
        }
        /* strtold / strtold_l */
        {
            locale_t loc = newlocale(LC_ALL_MASK, "C", (locale_t)0);
            char *e = NULL;
            long double v1 = strtold("12.5!", &e);
            report("strtold", "%.4f,%c", (double)v1, *e);
            long double v2 = strtold_l("-3.75!", &e, loc);
            report("strtold_l", "%.4f,%c", (double)v2, *e);
            freelocale(loc);
        }
        /* _setjmp / _longjmp / siglongjmp */
        {
            jmp_buf jb;
            int v = _setjmp(jb);
            if (v == 0) _longjmp(jb, 17);
            report("_setjmp", "%d", v);
            report("_longjmp", "%d", v);
            sigjmp_buf sjb;
            int sv = sigsetjmp(sjb, 1);
            if (sv == 0) siglongjmp(sjb, 23);
            report("siglongjmp", "%d", sv);
        }
        /* getsgent / getsgent_r / getsgnam / getsgnam_r (deterministic behavior on non-root) */
        {
            errno = 0;
            struct sgrp *sg1 = getsgent();
            int ok1 = (sg1 != NULL || errno == EACCES || errno == ENOENT || errno == 0);
            endsgent();
            report("getsgent", "%d", ok1);
            struct sgrp sgb, *sgres = NULL; char buf[512];
            int r2 = getsgent_r(&sgb, buf, sizeof(buf), &sgres);
            report("getsgent_r", "%d", r2 == 0 || r2 == ENOENT || r2 == EACCES);
            struct sgrp *sg3 = getsgnam("root");
            report("getsgnam", "%d", sg3 != NULL || errno == EACCES || errno == ENOENT || errno == 0);
            sgres = NULL;
            int r4 = getsgnam_r("root", &sgb, buf, sizeof(buf), &sgres);
            report("getsgnam_r", "%d", r4 == 0 || r4 == ENOENT || r4 == EACCES);
        }
        /* mq_notify negative fd check (deterministic EBADF) */
        {
            errno = 0; int r = mq_notify((mqd_t)-1, NULL);
            report("mq_notify", "%d,%d", r, errno == EBADF);
        }
        /* adjtime read-only query (NULL delta) */
        {
            struct timeval oldd;
            int r = adjtime(NULL, &oldd);
            report("adjtime", "%d", r);
        }
    }
}

/* ---------------- 5. Wave 2B: remaining 47 cleanly-native WrapsHostLibc ---------------- */
static void call_vsyslog_helper(int prio, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    vsyslog(prio, fmt, ap);
    va_end(ap);
}
static int clone_child_fn(void *arg) {
    int v = *(int*)arg;
    return v + 10;
}
static void child_assert_fn(void) {
    void (*fn)(const char*, const char*, int) = sym_ptr("__assert");
    if (fn) fn("0", "t.c", 1);
}
static void noop_sig_handler(int s) { (void)s; }

static void child_sigsuspend_fn(void) {
    int (*fn)(const sigset_t*) = sym_ptr("__sigsuspend");
    sigset_t oldm, mask;
    sigemptyset(&mask); sigaddset(&mask, SIGUSR1);
    sigprocmask(SIG_BLOCK, &mask, &oldm);
    struct sigaction sa; memset(&sa, 0, sizeof(sa));
    sa.sa_handler = noop_sig_handler;
    sigaction(SIGUSR1, &sa, NULL);
    raise(SIGUSR1);
    sigset_t empty; sigemptyset(&empty);
    errno = 0;
    int r = fn ? fn(&empty) : -9;
    printf("%d,%d", r, errno == EINTR);
}
static void child_xpg_sigpause_fn(void) {
    int (*fn)(int) = sym_ptr("__xpg_sigpause");
    sigset_t mask; sigemptyset(&mask); sigaddset(&mask, SIGUSR1);
    sigprocmask(SIG_BLOCK, &mask, NULL);
    struct sigaction sa; memset(&sa, 0, sizeof(sa));
    sa.sa_handler = noop_sig_handler;
    sigaction(SIGUSR1, &sa, NULL);
    raise(SIGUSR1);
    errno = 0;
    int r = fn ? fn(SIGUSR1) : -9;
    printf("%d,%d", r, errno == EINTR);
}
static int xdrrec_read_eof(void *h, void *buf, int len) { (void)h; (void)buf; (void)len; return 0; }
static int xdrrec_write_ok(void *h, void *buf, int len) { (void)h; (void)buf; return len; }

static void test_wave2b(void) {
    void *p;
    /* 1. Remaining io_internal_abi (_IO_file_fopen, _IO_file_open, _IO_file_attach, _IO_file_close, _IO_file_close_it, _IO_proc_open, _IO_proc_close) */
    {
        FILE *fp = flc_tmpfile();
        if (fp) {
            if ((p = sym_ptr("_IO_file_close_it"))) {
                FILE *fp2 = flc_tmpfile();
                int r = ((int(*)(FILE*))p)(fp2);
                report("_IO_file_close_it", "%d", r);
            }
            if ((p = sym_ptr("_IO_file_close"))) {
                int r = ((int(*)(FILE*))p)(fp);
                report("_IO_file_close", "%d", r);
            }
        }
        /* _IO_file_fopen / _IO_file_open / _IO_file_attach / _IO_proc_open / _IO_proc_close on freshly initialized FILEs (via _IO_fopen / popen) */
        if ((p = sym_ptr("_IO_file_fopen"))) {
            /* Safe null/invalid-path error parity check */
            FILE *fp2 = flc_tmpfile();
            void *r = ((void*(*)(FILE*,const char*,const char*,int))p)(fp2, "/nonexistent_flc_dir_99/file", "r", 1);
            report("_IO_file_fopen", "%d", r == NULL);
            fclose(fp2);
        }
        if ((p = sym_ptr("_IO_file_open"))) {
            FILE *fp2 = flc_tmpfile();
            void *r = ((void*(*)(FILE*,const char*,int,int,int,int))p)(fp2, "/nonexistent_flc_dir_99/file", O_RDONLY, 0600, 0, 1);
            report("_IO_file_open", "%d", r == NULL);
            fclose(fp2);
        }
        if ((p = sym_ptr("_IO_file_attach"))) {
            FILE *fp2 = flc_tmpfile();
            /* Already-open FILE returns NULL in glibc & fl */
            void *r = ((void*(*)(FILE*,int))p)(fp2, -1);
            report("_IO_file_attach", "%d", r == NULL);
            fclose(fp2);
        }
        if ((p = sym_ptr("_IO_proc_open")) && sym_ptr("_IO_proc_close")) {
            FILE *pf = popen("true", "r");
            if (pf) {
                int cr = ((int(*)(FILE*))sym_ptr("_IO_proc_close"))(pf);
                report("_IO_proc_close", "%d", cr == 0);
            }
            FILE *fp2 = flc_tmpfile();
            void *r = ((void*(*)(FILE*,const char*,const char*))p)(fp2, "true", "x");
            report("_IO_proc_open", "%d", r == NULL);
            fclose(fp2);
        }
    }

    /* 2. Remaining rpc_abi (XDR structs, xdrrec_create, _authenticate, clnt_create, callrpc) */
    {
        void (*mem_create)(void*, char*, unsigned int, int) = sym_ptr("xdrmem_create");
        unsigned char wire[512];
        struct xdr_s xe, xd;

        /* xdr_pmaplist (NULL pointer = end-of-list boolean 0) */
        if ((p = sym_ptr("xdr_pmaplist"))) {
            memset(wire, 0, sizeof(wire));
            mem_create(&xe, (char*)wire, sizeof(wire), 0);
            void *nil = NULL;
            int ok1 = ((int(*)(void*,void**))p)(&xe, &nil);
            mem_create(&xd, (char*)wire, sizeof(wire), 1);
            void *out = (void*)0x1;
            int ok2 = ((int(*)(void*,void**))p)(&xd, &out);
            report("xdr_pmaplist", "%d,%d,%d", ok1, ok2, out == NULL);
        }
        /* xdr_callmsg */
        if ((p = sym_ptr("xdr_callmsg"))) {
            struct {
                unsigned long rm_xid;
                int rm_direction;
                unsigned long cb_rpcvers;
                unsigned long cb_prog;
                unsigned long cb_vers;
                unsigned long cb_proc;
                struct opaque_auth_s cb_cred;
                struct opaque_auth_s cb_verf;
            } cm, dm;
            memset(&cm, 0, sizeof(cm)); memset(&dm, 0, sizeof(dm));
            cm.rm_xid = 0x1234; cm.rm_direction = 0; /* CALL */
            cm.cb_rpcvers = 2; cm.cb_prog = 100000; cm.cb_vers = 2; cm.cb_proc = 3;
            memset(wire, 0, sizeof(wire));
            mem_create(&xe, (char*)wire, sizeof(wire), 0);
            int ok1 = ((int(*)(void*,void*))p)(&xe, &cm);
            mem_create(&xd, (char*)wire, sizeof(wire), 1);
            int ok2 = ((int(*)(void*,void*))p)(&xd, &dm);
            report("xdr_callmsg", "%d,%d,%lu,%lu,%lu", ok1, ok2, dm.rm_xid, dm.cb_prog, dm.cb_proc);
        }
        /* xdr_accepted_reply */
        if ((p = sym_ptr("xdr_accepted_reply"))) {
            struct {
                struct opaque_auth_s ar_verf;
                int ar_stat;
                union {
                    struct { unsigned long low; unsigned long high; } AR_versions;
                    struct { char *where; int (*proc)(void*,void*); } AR_results;
                } ru;
            } ar, dr;
            memset(&ar, 0, sizeof(ar)); memset(&dr, 0, sizeof(dr));
            ar.ar_stat = 0; /* SUCCESS */
            ar.ru.AR_results.proc = xdr_noop_cb;
            dr.ru.AR_results.proc = xdr_noop_cb;
            memset(wire, 0, sizeof(wire));
            mem_create(&xe, (char*)wire, sizeof(wire), 0);
            int ok1 = ((int(*)(void*,void*))p)(&xe, &ar);
            mem_create(&xd, (char*)wire, sizeof(wire), 1);
            int ok2 = ((int(*)(void*,void*))p)(&xd, &dr);
            report("xdr_accepted_reply", "%d,%d,%d", ok1, ok2, dr.ar_stat);
        }
        /* xdr_replymsg (MSG_ACCEPTED + SUCCESS — exact glibc struct rpc_msg layout) */
        if ((p = sym_ptr("xdr_replymsg"))) {
            struct {
                unsigned long rm_xid;
                int rm_direction;
                int _pad_ru;
                struct {
                    int rp_stat;
                    int _pad_ar;
                    struct {
                        struct opaque_auth_s ar_verf;
                        int ar_stat;
                        int _pad_res;
                        char *where;
                        int (*proc)(void*,void*);
                    } acpt;
                } rmb;
                unsigned long pad[4];
            } rm, drm;
            memset(&rm, 0, sizeof(rm)); memset(&drm, 0, sizeof(drm));
            rm.rm_xid = 0x5678; rm.rm_direction = 1; /* REPLY */
            rm.rmb.rp_stat = 0; rm.rmb.acpt.ar_stat = 0; rm.rmb.acpt.proc = xdr_noop_cb;
            drm.rmb.acpt.proc = xdr_noop_cb;
            memset(wire, 0, sizeof(wire));
            mem_create(&xe, (char*)wire, sizeof(wire), 0);
            int ok1 = ((int(*)(void*,void*))p)(&xe, &rm);
            mem_create(&xd, (char*)wire, sizeof(wire), 1);
            int ok2 = ((int(*)(void*,void*))p)(&xd, &drm);
            report("xdr_replymsg", "%d,%d,%lu,%d", ok1, ok2, drm.rm_xid, drm.rmb.rp_stat);
        }
        /* xdr_cryptkeyarg / xdr_cryptkeyarg2 / xdr_key_netstarg / xdr_getcredres / xdr_authdes_cred */
        if ((p = sym_ptr("xdr_cryptkeyarg"))) {
            struct { char *remotename; char deskey[8]; } a = {"host", "12345678"}, d;
            char rb[32] = {0}; memset(&d, 0, sizeof(d)); d.remotename = rb;
            memset(wire, 0, sizeof(wire));
            mem_create(&xe, (char*)wire, sizeof(wire), 0);
            int ok1 = ((int(*)(void*,void*))p)(&xe, &a);
            mem_create(&xd, (char*)wire, sizeof(wire), 1);
            int ok2 = ((int(*)(void*,void*))p)(&xd, &d);
            report("xdr_cryptkeyarg", "%d,%d,%s,%c", ok1, ok2, rb, d.deskey[0]);
        }
        if ((p = sym_ptr("xdr_cryptkeyarg2"))) {
            struct { char *remotename; struct netobj_s remotekey; char deskey[8]; } a, d;
            memset(&a, 0, sizeof(a)); memset(&d, 0, sizeof(d));
            a.remotename = "h2"; a.remotekey.n_len = 4; a.remotekey.n_bytes = "ABCD"; memcpy(a.deskey, "87654321", 8);
            char rb[32] = {0}, kb[16] = {0}; d.remotename = rb; d.remotekey.n_bytes = kb;
            memset(wire, 0, sizeof(wire));
            mem_create(&xe, (char*)wire, sizeof(wire), 0);
            int ok1 = ((int(*)(void*,void*))p)(&xe, &a);
            mem_create(&xd, (char*)wire, sizeof(wire), 1);
            int ok2 = ((int(*)(void*,void*))p)(&xd, &d);
            report("xdr_cryptkeyarg2", "%d,%d,%s,%u", ok1, ok2, rb, d.remotekey.n_len);
        }
        if ((p = sym_ptr("xdr_key_netstarg"))) {
            struct { char st_priv_key[64]; char st_pub_key[64]; char *st_netname; } a, d;
            memset(&a, 0, sizeof(a)); memset(&d, 0, sizeof(d));
            strcpy(a.st_priv_key, "priv"); strcpy(a.st_pub_key, "pub"); a.st_netname = "net";
            char nb[32] = {0}; d.st_netname = nb;
            memset(wire, 0, sizeof(wire));
            mem_create(&xe, (char*)wire, sizeof(wire), 0);
            int ok1 = ((int(*)(void*,void*))p)(&xe, &a);
            mem_create(&xd, (char*)wire, sizeof(wire), 1);
            int ok2 = ((int(*)(void*,void*))p)(&xd, &d);
            report("xdr_key_netstarg", "%d,%d,%s", ok1, ok2, nb);
        }
        if ((p = sym_ptr("xdr_getcredres"))) {
            struct { int status; struct unixcred_s cred; } a, d;
            memset(&a, 0, sizeof(a)); memset(&d, 0, sizeof(d));
            a.status = 1; /* KEY_NOSECRET — no cred body */
            memset(wire, 0, sizeof(wire));
            mem_create(&xe, (char*)wire, sizeof(wire), 0);
            int ok1 = ((int(*)(void*,void*))p)(&xe, &a);
            mem_create(&xd, (char*)wire, sizeof(wire), 1);
            int ok2 = ((int(*)(void*,void*))p)(&xd, &d);
            report("xdr_getcredres", "%d,%d,%d", ok1, ok2, d.status);
        }
        if ((p = sym_ptr("xdr_authdes_cred"))) {
            struct { int adc_namekind; struct { char *name; char key[8]; uint32_t window; } adc_fullname; uint32_t adc_nickname; } a, d;
            memset(&a, 0, sizeof(a)); memset(&d, 0, sizeof(d));
            a.adc_namekind = 1; /* ADN_NICKNAME */
            a.adc_nickname = 777;
            memset(wire, 0, sizeof(wire));
            mem_create(&xe, (char*)wire, sizeof(wire), 0);
            int ok1 = ((int(*)(void*,void*))p)(&xe, &a);
            mem_create(&xd, (char*)wire, sizeof(wire), 1);
            int ok2 = ((int(*)(void*,void*))p)(&xd, &d);
            report("xdr_authdes_cred", "%d,%d,%d,%u", ok1, ok2, d.adc_namekind, d.adc_nickname);
        }
        if ((p = sym_ptr("xdrrec_create"))) {
            struct xdr_s xr; memset(&xr, 0, sizeof(xr));
            ((void(*)(void*,unsigned int,unsigned int,void*,void*,void*))p)(&xr, 128, 128, NULL, xdrrec_read_eof, xdrrec_write_ok);
            report("xdrrec_create", "%d", xr.x_ops != NULL);
        }
        if ((p = sym_ptr("clnt_create"))) {
            void *c = ((void*(*)(const char*,unsigned long,unsigned long,const char*))p)("127.0.0.1", 100000, 1, "invalid_proto");
            report("clnt_create", "%d", c == NULL);
        }
    }

    /* 3. Remaining glibc_internal_abi + unistd_abi + stdlib_abi */
    {
        if ((p = sym_ptr("__fdelt_warn"))) {
            long r = ((long(*)(long))p)(65);
            report("__fdelt_warn", "%ld", r);
        }
        if ((p = sym_ptr("__file_change_detection_for_fp"))) {
            unsigned char buf[64]; memset(buf, 0, sizeof(buf));
            FILE *fp = flc_tmpfile();
            int r = ((int(*)(void*,FILE*))p)(buf, fp);
            fclose(fp);
            report("__file_change_detection_for_fp", "%d", r != 0);
        }
        if ((p = sym_ptr("__xmknod"))) {
            char tp[512]; snprintf(tp, sizeof(tp), "%s/flc_xmknod_XXXXXX", flc_tmp_base());
            int fd = mkstemp(tp); if (fd >= 0) { close(fd); unlink(tp); }
            dev_t dev = 0;
            int r = ((int(*)(int,const char*,mode_t,dev_t*))p)(0, tp, S_IFIFO | 0600, &dev);
            if (r == 0) unlink(tp);
            report("__xmknod", "%d", r);
        }
        if ((p = sym_ptr("__xmknodat"))) {
            char tp[512]; snprintf(tp, sizeof(tp), "%s/flc_xmknodat_XXXXXX", flc_tmp_base());
            int fd = mkstemp(tp); if (fd >= 0) { close(fd); unlink(tp); }
            dev_t dev = 0;
            int r = ((int(*)(int,int,const char*,mode_t,dev_t*))p)(0, AT_FDCWD, tp, S_IFIFO | 0600, &dev);
            if (r == 0) unlink(tp);
            report("__xmknodat", "%d", r);
        }
        if ((p = sym_ptr("llseek"))) {
            char tp[512]; snprintf(tp, sizeof(tp), "%s/flc_llseek_XXXXXX", flc_tmp_base());
            int fd = mkstemp(tp);
            if (fd >= 0) {
                ssize_t w = write(fd, "abcdef", 6); (void)w;
                int64_t pos = ((int64_t(*)(int,int64_t,int))p)(fd, 4, SEEK_SET);
                close(fd); unlink(tp);
                report("llseek", "%lld", (long long)pos);
            }
        }
        if ((p = sym_ptr("arch_prctl"))) {
            unsigned long fs = 0;
            int r = ((int(*)(int,unsigned long))p)(0x1003 /* ARCH_GET_FS */, (unsigned long)&fs);
            report("arch_prctl", "%d,%d", r, fs != 0);
        }
        if ((p = sym_ptr("vlimit"))) {
            /* VLIMIT query with bogus negative resource -> -1 EINVAL */
            errno = 0;
            int r = ((int(*)(int,int))p)(99, 0);
            report("vlimit", "%d,%d", r, errno == EINVAL);
        }
        if ((p = sym_ptr("__mq_open_2"))) {
            errno = 0;
            int r = ((int(*)(const char*,int))p)("/flc_no_such_mq_99999", O_RDONLY);
            report("__mq_open_2", "%d,%d", r, errno == ENOENT || errno == EACCES);
        }
        if ((p = sym_ptr("clone"))) {
            char *stk = malloc(65536);
            int arg = 12;
            fflush(stdout);
            int pid = ((int(*)(int(*)(void*),void*,int,void*,...))p)(clone_child_fn, stk + 65536, SIGCHLD, &arg);
            int st = 0; if (pid > 0) waitpid(pid, &st, 0);
            free(stk);
            report("clone", "%d,%d", pid > 0, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        }
        if ((p = sym_ptr("__clone"))) {
            char *stk = malloc(65536);
            int arg = 15;
            fflush(stdout);
            int pid = ((int(*)(int(*)(void*),void*,int,void*,...))p)(clone_child_fn, stk + 65536, SIGCHLD, &arg);
            int st = 0; if (pid > 0) waitpid(pid, &st, 0);
            free(stk);
            report("__clone", "%d,%d", pid > 0, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        }
        if ((p = sym_ptr("pidfd_spawn"))) {
            int pfd = -1;
            char *argv[] = {"/bin/true", NULL};
            int r = ((int(*)(int*,const char*,const void*,const void*,char*const*,char*const*))p)(&pfd, "/bin/true", NULL, NULL, argv, environ);
            int ok = (r == 0 && pfd >= 0);
            if (pfd >= 0) {
                siginfo_t si; memset(&si, 0, sizeof(si));
                waitid(P_PIDFD, (id_t)pfd, &si, WEXITED);
                close(pfd);
            }
            report("pidfd_spawn", "%d", ok);
        }
        if ((p = sym_ptr("pidfd_spawnp"))) {
            int pfd = -1;
            char *argv[] = {"true", NULL};
            int r = ((int(*)(int*,const char*,const void*,const void*,char*const*,char*const*))p)(&pfd, "true", NULL, NULL, argv, environ);
            int ok = (r == 0 && pfd >= 0);
            if (pfd >= 0) {
                siginfo_t si; memset(&si, 0, sizeof(si));
                waitid(P_PIDFD, (id_t)pfd, &si, WEXITED);
                close(pfd);
            }
            report("pidfd_spawnp", "%d", ok);
        }
        /* Forked __sigsuspend, __xpg_sigpause, __assert */
        {
            char buf[128];
            int rc = run_with_stdin("", child_sigsuspend_fn, buf, sizeof(buf));
            report("__sigsuspend", "%d,%s", rc, buf);
            rc = run_with_stdin("", child_xpg_sigpause_fn, buf, sizeof(buf));
            report("__xpg_sigpause", "%d,%s", rc, buf);
            rc = run_with_stdin("", child_assert_fn, buf, sizeof(buf));
            report("__assert", "%d", rc == -SIGABRT);
        }
        /* syslog / vsyslog with LOG_MASK(0) so nothing spams journald */
        {
            int oldmask = setlogmask(0);
            setlogmask(0); /* disable all priorities (wait: setlogmask(0) queries; use LOG_MASK(LOG_EMERG) and log LOG_DEBUG) */
            setlogmask(LOG_MASK(LOG_EMERG));
            syslog(LOG_DEBUG, "flc_diff_%d", 1);
            call_vsyslog_helper(LOG_DEBUG, "flc_vdiff_%d", 2);
            setlogmask(oldmask);
            report("syslog", "0");
            report("vsyslog", "0");
        }
        /* getipv4sourcefilter / setipv4sourcefilter / getsourcefilter / setsourcefilter invalid-fd error parity */
        {
            uint32_t fmode = 0, numsrc = 0; struct in_addr slist;
            errno = 0; int r1 = ((int(*)(int,uint32_t,uint32_t,uint32_t*,uint32_t*,void*))sym_ptr("getipv4sourcefilter"))(-1, 0, 0, &fmode, &numsrc, &slist);
            report("getipv4sourcefilter", "%d,%d", r1, errno == EBADF);
            errno = 0; int r2 = ((int(*)(int,uint32_t,uint32_t,uint32_t,uint32_t,const void*))sym_ptr("setipv4sourcefilter"))(-1, 0, 0, 0, 0, &slist);
            report("setipv4sourcefilter", "%d,%d", r2, errno == EBADF);
            struct sockaddr_in grp; memset(&grp, 0, sizeof(grp)); grp.sin_family = AF_INET;
            struct sockaddr_storage ss;
            errno = 0; int r3 = ((int(*)(int,uint32_t,const void*,socklen_t,uint32_t*,uint32_t*,void*))sym_ptr("getsourcefilter"))(-1, 0, &grp, sizeof(grp), &fmode, &numsrc, &ss);
            report("getsourcefilter", "%d,%d", r3, errno == EBADF);
            errno = 0; int r4 = ((int(*)(int,uint32_t,const void*,socklen_t,uint32_t,uint32_t,const void*))sym_ptr("setsourcefilter"))(-1, 0, &grp, sizeof(grp), 0, 0, &ss);
            report("setsourcefilter", "%d,%d", r4, errno == EBADF);
        }
        /* rresvport / rresvport_af (non-root EACCES parity or valid fd if root) */
        {
            int port = 1023; errno = 0;
            int r1 = ((int(*)(int*))sym_ptr("rresvport"))(&port);
            int e1 = errno; if (r1 >= 0) close(r1);
            report("rresvport", "%d,%d", r1 >= 0, r1 < 0 ? (e1 == EACCES || e1 == EPERM || e1 == EAGAIN) : 1);
            port = 1023; errno = 0;
            int r2 = ((int(*)(int*,sa_family_t))sym_ptr("rresvport_af"))(&port, AF_INET);
            int e2 = errno; if (r2 >= 0) close(r2);
            report("rresvport_af", "%d,%d", r2 >= 0, r2 < 0 ? (e2 == EACCES || e2 == EPERM || e2 == EAGAIN) : 1);
        }
        /* __vfork */
        if ((p = sym_ptr("__vfork"))) {
            fflush(stdout);
            pid_t pid = ((pid_t(*)(void))p)();
            if (pid == 0) _exit(31);
            int st = 0; waitpid(pid, &st, 0);
            report("__vfork", "%d", pid > 0 && WIFEXITED(st) && WEXITSTATUS(st) == 31);
        }
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    test_io_internal_wave2();
    test_stdin_variants();
    test_rpc_xdr();
    test_glibc_internal_wave2();
    test_wave2b();
    return 0;
}

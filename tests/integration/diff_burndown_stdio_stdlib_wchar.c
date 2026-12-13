#define _GNU_SOURCE
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <inttypes.h>
#include <libgen.h>
#include <locale.h>
#include <search.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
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

static void *resolve_cand_or_host(const char *sym, const char *host_alias, const char **prov_out) {
    void *p = dlsym(RTLD_DEFAULT, sym);
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.2.5");
    if (p) {
        *prov_out = prov_of(p);
        return p;
    }
    if (!is_candidate_run() && host_alias) {
        void *hp = dlsym(RTLD_DEFAULT, host_alias);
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

static int call_vfprintf(int (*fn)(FILE *, const char *, va_list), FILE *fp, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = fn(fp, fmt, ap); va_end(ap); return r;
}
static int call_vfscanf(int (*fn)(FILE *, const char *, va_list), FILE *fp, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = fn(fp, fmt, ap); va_end(ap); return r;
}
static int call_vprintf_to_fd(int (*fn)(const char *, va_list), const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = fn(fmt, ap); va_end(ap); return r;
}
static int call_vscanf_fn(int (*fn)(const char *, va_list), const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = fn(fmt, ap); va_end(ap); return r;
}
static int call_vswprintf(int (*fn)(wchar_t *, size_t, const wchar_t *, va_list), wchar_t *b, size_t n, const wchar_t *fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = fn(b, n, fmt, ap); va_end(ap); return r;
}
static int call_vswscanf(int (*fn)(const wchar_t *, const wchar_t *, va_list), const wchar_t *s, const wchar_t *fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = fn(s, fmt, ap); va_end(ap); return r;
}
static int call_vfwprintf(int (*fn)(FILE *, const wchar_t *, va_list), FILE *fp, const wchar_t *fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = fn(fp, fmt, ap); va_end(ap); return r;
}
static int call_vwprintf(int (*fn)(const wchar_t *, va_list), const wchar_t *fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = fn(fmt, ap); va_end(ap); return r;
}
static int call_vwscanf(int (*fn)(const wchar_t *, va_list), const wchar_t *fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = fn(fmt, ap); va_end(ap); return r;
}

static int funopen_read(void *cookie, char *buf, int n) {
    int *pos = (int *)cookie;
    const char *src = "FUNOPEN";
    int rem = 7 - *pos;
    if (rem <= 0) return 0;
    if (n > rem) n = rem;
    memcpy(buf, src + *pos, (size_t)n);
    *pos += n;
    return n;
}

/* ---------------- 1. stdio_abi (120) ---------------- */
static void run_stdio_abi(const char *tmpd) {
    char p1[256], p2[256], p3[256];
    snprintf(p1, sizeof(p1), "%s/s1.dat", tmpd);
    snprintf(p2, sizeof(p2), "%s/s2.dat", tmpd);
    snprintf(p3, sizeof(p3), "%s/s3.dat", tmpd);

    /* Core stream read/write/seek/pos/lock/error/eof/fileno/buffering */
    FILE *fp = fopen(p1, "w+");
    {
        const char *prov = NULL;
        typedef size_t (*fw_t)(const void *, size_t, size_t, FILE *);
        fw_t fn = (fw_t)resolve_cand_or_host("fwrite", NULL, &prov);
        printf("SYM fwrite %s", prov);
        if (fn) { errno = 7777; size_t n = fn("hello\nworld\n", 1, 12, fp); printf(" | n=%zu,e=%d", n, errno); }
        putchar('\n');
        fw_t fnu = (fw_t)resolve_cand_or_host("fwrite_unlocked", NULL, &prov);
        printf("SYM fwrite_unlocked %s", prov);
        if (fnu) { errno = 7777; size_t n = fnu("1234\n", 1, 5, fp); printf(" | n=%zu,e=%d", n, errno); }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(FILE *);
        fn_t f1 = (fn_t)resolve_cand_or_host("fflush", NULL, &prov);
        printf("SYM fflush %s", prov);
        if (f1) { errno = 7777; int r = f1(fp); printf(" | r=%d,e=%d", r, errno); }
        putchar('\n');
        fn_t f2 = (fn_t)resolve_cand_or_host("fflush_unlocked", NULL, &prov);
        printf("SYM fflush_unlocked %s", prov);
        if (f2) { errno = 7777; int r = f2(fp); printf(" | r=%d,e=%d", r, errno); }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef long (*ft_t)(FILE *);
        typedef off_t (*fto_t)(FILE *);
        typedef int (*fs_t)(FILE *, long, int);
        typedef int (*fso_t)(FILE *, off_t, int);
        typedef void (*rw_t)(FILE *);
        typedef int (*fgp_t)(FILE *, fpos_t *);
        typedef int (*fsp_t)(FILE *, const fpos_t *);
        ft_t f_ft = (ft_t)resolve_cand_or_host("ftell", NULL, &prov);
        printf("SYM ftell %s", prov); if (f_ft) { errno = 7777; printf(" | p=%ld,e=%d", f_ft(fp), errno); } putchar('\n');
        fto_t f_fto = (fto_t)resolve_cand_or_host("ftello", NULL, &prov);
        printf("SYM ftello %s", prov); if (f_fto) { errno = 7777; printf(" | p=%lld,e=%d", (long long)f_fto(fp), errno); } putchar('\n');
        fto_t f_fto64 = (fto_t)resolve_cand_or_host("ftello64", NULL, &prov);
        printf("SYM ftello64 %s", prov); if (f_fto64) { errno = 7777; printf(" | p=%lld,e=%d", (long long)f_fto64(fp), errno); } putchar('\n');
        fs_t f_fs = (fs_t)resolve_cand_or_host("fseek", NULL, &prov);
        printf("SYM fseek %s", prov); if (f_fs) { errno = 7777; int r = f_fs(fp, 6, SEEK_SET); printf(" | r=%d,p=%ld,e=%d", r, ftell(fp), errno); } putchar('\n');
        fso_t f_fso = (fso_t)resolve_cand_or_host("fseeko", NULL, &prov);
        printf("SYM fseeko %s", prov); if (f_fso) { errno = 7777; int r = f_fso(fp, 2, SEEK_SET); printf(" | r=%d,p=%ld,e=%d", r, ftell(fp), errno); } putchar('\n');
        fso_t f_fso64 = (fso_t)resolve_cand_or_host("fseeko64", NULL, &prov);
        printf("SYM fseeko64 %s", prov); if (f_fso64) { errno = 7777; int r = f_fso64(fp, 3, SEEK_SET); printf(" | r=%d,p=%ld,e=%d", r, ftell(fp), errno); } putchar('\n');
        fpos_t pos;
        fgp_t f_gp = (fgp_t)resolve_cand_or_host("fgetpos", NULL, &prov);
        printf("SYM fgetpos %s", prov); if (f_gp) { errno = 7777; int r = f_gp(fp, &pos); printf(" | r=%d,e=%d", r, errno); } putchar('\n');
        rw_t f_rw = (rw_t)resolve_cand_or_host("rewind", NULL, &prov);
        printf("SYM rewind %s", prov); if (f_rw) { errno = 7777; f_rw(fp); printf(" | p=%ld,e=%d", ftell(fp), errno); } putchar('\n');
        fsp_t f_sp = (fsp_t)resolve_cand_or_host("fsetpos", NULL, &prov);
        printf("SYM fsetpos %s", prov); if (f_sp) { errno = 7777; int r = f_sp(fp, &pos); printf(" | r=%d,p=%ld,e=%d", r, ftell(fp), errno); } putchar('\n');
        fpos64_t pos64;
        typedef int (*fgp64_t)(FILE *, fpos64_t *);
        typedef int (*fsp64_t)(FILE *, const fpos64_t *);
        fgp64_t f_gp64 = (fgp64_t)resolve_cand_or_host("fgetpos64", NULL, &prov);
        printf("SYM fgetpos64 %s", prov); if (f_gp64) { errno = 7777; int r = f_gp64(fp, &pos64); printf(" | r=%d,e=%d", r, errno); } putchar('\n');
        rewind(fp);
        fsp64_t f_sp64 = (fsp64_t)resolve_cand_or_host("fsetpos64", NULL, &prov);
        printf("SYM fsetpos64 %s", prov); if (f_sp64) { errno = 7777; int r = f_sp64(fp, &pos64); printf(" | r=%d,p=%ld,e=%d", r, ftell(fp), errno); } putchar('\n');
    }
    rewind(fp);
    {
        const char *prov = NULL;
        typedef size_t (*fr_t)(void *, size_t, size_t, FILE *);
        typedef int (*fg_t)(FILE *);
        typedef char *(*fgs_t)(char *, int, FILE *);
        typedef int (*ug_t)(int, FILE *);
        fr_t f_fr = (fr_t)resolve_cand_or_host("fread", NULL, &prov);
        printf("SYM fread %s", prov);
        if (f_fr) { char b[8] = {0}; errno = 7777; size_t n = f_fr(b, 1, 5, fp); printf(" | n=%zu,s=%s,e=%d", n, b, errno); }
        putchar('\n');
        fr_t f_fru = (fr_t)resolve_cand_or_host("fread_unlocked", NULL, &prov);
        printf("SYM fread_unlocked %s", prov);
        if (f_fru) { char b[8] = {0}; errno = 7777; size_t n = f_fru(b, 1, 1, fp); printf(" | n=%zu,c=%d,e=%d", n, (int)b[0], errno); }
        putchar('\n');
        fg_t f_fgc = (fg_t)resolve_cand_or_host("fgetc", NULL, &prov);
        printf("SYM fgetc %s", prov); if (f_fgc) { errno = 7777; printf(" | c=%c,e=%d", f_fgc(fp), errno); } putchar('\n');
        fg_t f_fgcu = (fg_t)resolve_cand_or_host("fgetc_unlocked", NULL, &prov);
        printf("SYM fgetc_unlocked %s", prov); if (f_fgcu) { errno = 7777; printf(" | c=%c,e=%d", f_fgcu(fp), errno); } putchar('\n');
        fg_t f_gc = (fg_t)resolve_cand_or_host("getc", NULL, &prov);
        printf("SYM getc %s", prov); if (f_gc) { errno = 7777; printf(" | c=%c,e=%d", f_gc(fp), errno); } putchar('\n');
        fg_t f_gcu = (fg_t)resolve_cand_or_host("getc_unlocked", NULL, &prov);
        printf("SYM getc_unlocked %s", prov); if (f_gcu) { errno = 7777; printf(" | c=%c,e=%d", f_gcu(fp), errno); } putchar('\n');
        ug_t f_ug = (ug_t)resolve_cand_or_host("ungetc", NULL, &prov);
        printf("SYM ungetc %s", prov); if (f_ug) { errno = 7777; int r = f_ug('Z', fp); printf(" | r=%c,next=%c,e=%d", r, fgetc(fp), errno); } putchar('\n');
        fgs_t f_fgs = (fgs_t)resolve_cand_or_host("fgets", NULL, &prov);
        printf("SYM fgets %s", prov); if (f_fgs) { char b[16] = {0}; errno = 7777; char *p = f_fgs(b, 16, fp); printf(" | ok=%d,s=%s,e=%d", p == b, b, errno); } putchar('\n');
        fgs_t f_fgsu = (fgs_t)resolve_cand_or_host("fgets_unlocked", NULL, &prov);
        printf("SYM fgets_unlocked %s", prov); if (f_fgsu) { char b[16] = {0}; errno = 7777; char *p = f_fgsu(b, 16, fp); printf(" | ok=%d,s=%s,e=%d", p == b, b, errno); } putchar('\n');
        /* read to EOF */
        while (fgetc(fp) != EOF) {}
        fg_t f_eof = (fg_t)resolve_cand_or_host("feof", NULL, &prov);
        printf("SYM feof %s", prov); if (f_eof) { errno = 7777; printf(" | v=%d,e=%d", f_eof(fp) != 0, errno); } putchar('\n');
        fg_t f_eofu = (fg_t)resolve_cand_or_host("feof_unlocked", NULL, &prov);
        printf("SYM feof_unlocked %s", prov); if (f_eofu) { errno = 7777; printf(" | v=%d,e=%d", f_eofu(fp) != 0, errno); } putchar('\n');
        fg_t f_err = (fg_t)resolve_cand_or_host("ferror", NULL, &prov);
        printf("SYM ferror %s", prov); if (f_err) { errno = 7777; printf(" | v=%d,e=%d", f_err(fp) != 0, errno); } putchar('\n');
        fg_t f_erru = (fg_t)resolve_cand_or_host("ferror_unlocked", NULL, &prov);
        printf("SYM ferror_unlocked %s", prov); if (f_erru) { errno = 7777; printf(" | v=%d,e=%d", f_erru(fp) != 0, errno); } putchar('\n');
        typedef void (*ce_t)(FILE *);
        ce_t f_ce = (ce_t)resolve_cand_or_host("clearerr", NULL, &prov);
        printf("SYM clearerr %s", prov); if (f_ce) { errno = 7777; f_ce(fp); printf(" | eof=%d,e=%d", feof(fp), errno); } putchar('\n');
        while (fgetc(fp) != EOF) {}
        ce_t f_ceu = (ce_t)resolve_cand_or_host("clearerr_unlocked", NULL, &prov);
        printf("SYM clearerr_unlocked %s", prov); if (f_ceu) { errno = 7777; f_ceu(fp); printf(" | eof=%d,e=%d", feof(fp), errno); } putchar('\n');
        fg_t f_fn = (fg_t)resolve_cand_or_host("fileno", NULL, &prov);
        printf("SYM fileno %s", prov); if (f_fn) { errno = 7777; printf(" | ge0=%d,e=%d", f_fn(fp) >= 0, errno); } putchar('\n');
        fg_t f_fnu = (fg_t)resolve_cand_or_host("fileno_unlocked", NULL, &prov);
        printf("SYM fileno_unlocked %s", prov); if (f_fnu) { errno = 7777; printf(" | ge0=%d,e=%d", f_fnu(fp) >= 0, errno); } putchar('\n');
        /* locking: flockfile, ftrylockfile, funlockfile, _IO_flockfile, _IO_ftrylockfile, _IO_funlockfile */
        ce_t f_fl = (ce_t)resolve_cand_or_host("flockfile", NULL, &prov);
        printf("SYM flockfile %s", prov); if (f_fl) { errno = 7777; f_fl(fp); printf(" | ok=1,e=%d", errno); funlockfile(fp); } putchar('\n');
        fg_t f_ft = (fg_t)resolve_cand_or_host("ftrylockfile", NULL, &prov);
        printf("SYM ftrylockfile %s", prov); if (f_ft) { errno = 7777; int r = f_ft(fp); printf(" | r=%d,e=%d", r, errno); if (r == 0) funlockfile(fp); } putchar('\n');
        ce_t f_fu = (ce_t)resolve_cand_or_host("funlockfile", NULL, &prov);
        printf("SYM funlockfile %s", prov); if (f_fu) { flockfile(fp); errno = 7777; f_fu(fp); printf(" | ok=1,e=%d", errno); } putchar('\n');
        ce_t f_ifl = (ce_t)resolve_cand_or_host("_IO_flockfile", NULL, &prov);
        printf("SYM _IO_flockfile %s", prov); if (f_ifl) { errno = 7777; f_ifl(fp); printf(" | ok=1,e=%d", errno); funlockfile(fp); } putchar('\n');
        fg_t f_ift = (fg_t)resolve_cand_or_host("_IO_ftrylockfile", NULL, &prov);
        printf("SYM _IO_ftrylockfile %s", prov); if (f_ift) { errno = 7777; int r = f_ift(fp); printf(" | r=%d,e=%d", r, errno); if (r == 0) funlockfile(fp); } putchar('\n');
        ce_t f_ifu = (ce_t)resolve_cand_or_host("_IO_funlockfile", NULL, &prov);
        printf("SYM _IO_funlockfile %s", prov); if (f_ifu) { flockfile(fp); errno = 7777; f_ifu(fp); printf(" | ok=1,e=%d", errno); } putchar('\n');
    }
    /* fputc/putc/fputs/putw/getw/getline/getdelim/__getline/fprintf/vfprintf/fscanf/vfscanf/__isoc99_fscanf/__isoc99_vfscanf */
    {
        FILE *f2 = fopen(p2, "w+");
        const char *prov = NULL;
        typedef int (*fpc_t)(int, FILE *);
        typedef int (*fps_t)(const char *, FILE *);
        typedef int (*gw_t)(FILE *);
        fpc_t f1 = (fpc_t)resolve_cand_or_host("fputc", NULL, &prov);
        printf("SYM fputc %s", prov); if (f1) { errno = 7777; printf(" | c=%c,e=%d", f1('A', f2), errno); } putchar('\n');
        fpc_t f2p = (fpc_t)resolve_cand_or_host("fputc_unlocked", NULL, &prov);
        printf("SYM fputc_unlocked %s", prov); if (f2p) { errno = 7777; printf(" | c=%c,e=%d", f2p('B', f2), errno); } putchar('\n');
        fpc_t f3p = (fpc_t)resolve_cand_or_host("putc", NULL, &prov);
        printf("SYM putc %s", prov); if (f3p) { errno = 7777; printf(" | c=%c,e=%d", f3p('C', f2), errno); } putchar('\n');
        fpc_t f4p = (fpc_t)resolve_cand_or_host("putc_unlocked", NULL, &prov);
        printf("SYM putc_unlocked %s", prov); if (f4p) { errno = 7777; printf(" | c=%c,e=%d", f4p('D', f2), errno); } putchar('\n');
        fps_t f5 = (fps_t)resolve_cand_or_host("fputs", NULL, &prov);
        printf("SYM fputs %s", prov); if (f5) { errno = 7777; printf(" | ok=%d,e=%d", f5("ef\n", f2) >= 0, errno); } putchar('\n');
        fps_t f6 = (fps_t)resolve_cand_or_host("fputs_unlocked", NULL, &prov);
        printf("SYM fputs_unlocked %s", prov); if (f6) { errno = 7777; printf(" | ok=%d,e=%d", f6("gh:ij\n", f2) >= 0, errno); } putchar('\n');
        typedef int (*fp_fn)(FILE *, const char *, ...);
        typedef int (*vfp_fn)(FILE *, const char *, va_list);
        fp_fn f_fpr = (fp_fn)resolve_cand_or_host("fprintf", NULL, &prov);
        printf("SYM fprintf %s", prov); if (f_fpr) { errno = 7777; printf(" | n=%d,e=%d", f_fpr(f2, "%d %s\n", 99, "tok"), errno); } putchar('\n');
        vfp_fn f_vfpr = (vfp_fn)resolve_cand_or_host("vfprintf", NULL, &prov);
        printf("SYM vfprintf %s", prov); if (f_vfpr) { errno = 7777; printf(" | n=%d,e=%d", call_vfprintf(f_vfpr, f2, "%d %s\n", 77, "vtok"), errno); } putchar('\n');
        rewind(f2);
        typedef ssize_t (*gl_t)(char **, size_t *, FILE *);
        typedef ssize_t (*gd_t)(char **, size_t *, int, FILE *);
        gl_t f_gl = (gl_t)resolve_cand_or_host("getline", NULL, &prov);
        printf("SYM getline %s", prov);
        if (f_gl) { char *ln = NULL; size_t cap = 0; errno = 7777; ssize_t n = f_gl(&ln, &cap, f2); printf(" | n=%zd,s=%.6s,e=%d", n, ln ? ln : "", errno); free(ln); }
        putchar('\n');
        gd_t f_gd = (gd_t)resolve_cand_or_host("getdelim", NULL, &prov);
        printf("SYM getdelim %s", prov);
        if (f_gd) { char *ln = NULL; size_t cap = 0; errno = 7777; ssize_t n = f_gd(&ln, &cap, ':', f2); printf(" | n=%zd,s=%.3s,e=%d", n, ln ? ln : "", errno); free(ln); }
        putchar('\n');
        gl_t f_ggl = (gl_t)resolve_cand_or_host("__getline", "getline", &prov);
        printf("SYM __getline %s", prov);
        if (f_ggl) { char *ln = NULL; size_t cap = 0; errno = 7777; ssize_t n = f_ggl(&ln, &cap, f2); printf(" | n=%zd,s=%.2s,e=%d", n, ln ? ln : "", errno); free(ln); }
        putchar('\n');
        /* fscanf / vfscanf / __isoc99_fscanf / __isoc99_vfscanf */
        long scan_pos = ftell(f2);
        typedef int (*fsc_t)(FILE *, const char *, ...);
        typedef int (*vfsc_t)(FILE *, const char *, va_list);
        fsc_t f_sc1 = (fsc_t)resolve_cand_or_host("fscanf", NULL, &prov);
        printf("SYM fscanf %s", prov);
        if (f_sc1) { int a = 0; char b[16] = {0}; errno = 7777; int r = f_sc1(f2, "%d %15s", &a, b); printf(" | r=%d,a=%d,b=%s,e=%d", r, a, b, errno); }
        putchar('\n');
        vfsc_t f_vsc1 = (vfsc_t)resolve_cand_or_host("vfscanf", NULL, &prov);
        printf("SYM vfscanf %s", prov);
        if (f_vsc1) { int a = 0; char b[16] = {0}; errno = 7777; int r = call_vfscanf(f_vsc1, f2, "%d %15s", &a, b); printf(" | r=%d,a=%d,b=%s,e=%d", r, a, b, errno); }
        putchar('\n');
        fseek(f2, scan_pos, SEEK_SET);
        fsc_t f_sc2 = (fsc_t)resolve_cand_or_host("__isoc99_fscanf", NULL, &prov);
        printf("SYM __isoc99_fscanf %s", prov);
        if (f_sc2) { int a = 0; char b[16] = {0}; errno = 7777; int r = f_sc2(f2, "%d %15s", &a, b); printf(" | r=%d,a=%d,b=%s,e=%d", r, a, b, errno); }
        putchar('\n');
        vfsc_t f_vsc2 = (vfsc_t)resolve_cand_or_host("__isoc99_vfscanf", NULL, &prov);
        printf("SYM __isoc99_vfscanf %s", prov);
        if (f_vsc2) { int a = 0; char b[16] = {0}; errno = 7777; int r = call_vfscanf(f_vsc2, f2, "%d %15s", &a, b); printf(" | r=%d,a=%d,b=%s,e=%d", r, a, b, errno); }
        putchar('\n');
        /* putw / getw */
        FILE *f3 = fopen(p3, "w+");
        fpc_t f_pw = (fpc_t)resolve_cand_or_host("putw", NULL, &prov);
        printf("SYM putw %s", prov); if (f_pw) { errno = 7777; printf(" | r=%d,e=%d", f_pw(0x12345678, f3), errno); } putchar('\n');
        rewind(f3);
        gw_t f_gw = (gw_t)resolve_cand_or_host("getw", NULL, &prov);
        printf("SYM getw %s", prov); if (f_gw) { errno = 7777; printf(" | v=%08x,e=%d", f_gw(f3), errno); } putchar('\n');
        /* setvbuf, setbuf, setbuffer, setlinebuf, freopen, freopen64, fclose */
        typedef int (*svb_t)(FILE *, char *, int, size_t);
        typedef void (*sb_t)(FILE *, char *);
        typedef void (*sbf_t)(FILE *, char *, size_t);
        typedef void (*slb_t)(FILE *);
        typedef FILE *(*fro_t)(const char *, const char *, FILE *);
        typedef int (*fcl_t)(FILE *);
        char vbuf[256];
        FILE *fb = fopen(p3, "r");
        svb_t f_svb = (svb_t)resolve_cand_or_host("setvbuf", NULL, &prov);
        printf("SYM setvbuf %s", prov); if (f_svb) { errno = 7777; printf(" | r=%d,e=%d", f_svb(fb, vbuf, _IOFBF, sizeof(vbuf)), errno); } putchar('\n');
        sb_t f_sb = (sb_t)resolve_cand_or_host("setbuf", NULL, &prov);
        printf("SYM setbuf %s", prov); if (f_sb) { errno = 7777; f_sb(fb, NULL); printf(" | ok=1,e=%d", errno); } putchar('\n');
        sbf_t f_sbf = (sbf_t)resolve_cand_or_host("setbuffer", NULL, &prov);
        printf("SYM setbuffer %s", prov); if (f_sbf) { errno = 7777; f_sbf(fb, vbuf, sizeof(vbuf)); printf(" | ok=1,e=%d", errno); } putchar('\n');
        slb_t f_slb = (slb_t)resolve_cand_or_host("setlinebuf", NULL, &prov);
        printf("SYM setlinebuf %s", prov); if (f_slb) { errno = 7777; f_slb(fb); printf(" | ok=1,e=%d", errno); } putchar('\n');
        fro_t f_fro = (fro_t)resolve_cand_or_host("freopen", NULL, &prov);
        printf("SYM freopen %s", prov); if (f_fro) { errno = 7777; fb = f_fro(p1, "r", fb); printf(" | ok=%d,c=%c,e=%d", fb != NULL, fb ? fgetc(fb) : '?', errno); } putchar('\n');
        fro_t f_fro64 = (fro_t)resolve_cand_or_host("freopen64", NULL, &prov);
        printf("SYM freopen64 %s", prov); if (f_fro64) { errno = 7777; fb = f_fro64(p1, "r", fb); printf(" | ok=%d,c=%c,e=%d", fb != NULL, fb ? fgetc(fb) : '?', errno); } putchar('\n');
        fcl_t f_fcl = (fcl_t)resolve_cand_or_host("fclose", NULL, &prov);
        printf("SYM fclose %s", prov); if (f_fcl) { errno = 7777; printf(" | r=%d,e=%d", f_fcl(fb), errno); } putchar('\n');
        fclose(f2);
        fclose(f3);
    }
    /* popen / pclose */
    {
        const char *p1p = NULL, *p2p = NULL;
        typedef FILE *(*po_t)(const char *, const char *);
        typedef int (*pc_t)(FILE *);
        po_t f_po = (po_t)resolve_cand_or_host("popen", NULL, &p1p);
        pc_t f_pc = (pc_t)resolve_cand_or_host("pclose", NULL, &p2p);
        char rb[16] = {0};
        errno = 7777;
        FILE *pf = f_po ? f_po("printf POP42", "r") : NULL;
        int e1 = errno;
        if (pf) (void)fread(rb, 1, 5, pf);
        errno = 7777;
        int st = (pf && f_pc) ? f_pc(pf) : -1;
        int e2 = errno;
        printf("SYM popen %s | ok=%d,s=%s,e=%d\n", p1p, pf != NULL, rb, e1);
        printf("SYM pclose %s | st=%d,e=%d\n", p2p, WIFEXITED(st) ? WEXITSTATUS(st) : -1, e2);
    }
    /* sscanf, tmpnam, _IO_padn, _IO_sgetn, _IO_seekoff, _IO_seekpos, _IO_puts */
    {
        const char *prov = NULL;
        typedef int (*ss_t)(const char *, const char *, ...);
        ss_t fn = (ss_t)resolve_cand_or_host("sscanf", NULL, &prov);
        printf("SYM sscanf %s", prov);
        if (fn) { int a = 0; double d = 0; char w[16] = {0}; errno = 7777; int r = fn("12 3.5 ok", "%d %lf %15s", &a, &d, w); printf(" | r=%d,a=%d,d=%.1f,w=%s,e=%d", r, a, d, w, errno); }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*tn_t)(char *);
        tn_t fn = (tn_t)resolve_cand_or_host("tmpnam", NULL, &prov);
        printf("SYM tmpnam %s", prov);
        if (fn) { char b[L_tmpnam] = {0}; errno = 7777; char *r = fn(b); printf(" | ok=%d,pre=%d,e=%d", r == b && b[0] == '/', strncmp(b, "/tmp/", 5) == 0, errno); }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef ssize_t (*pad_t)(FILE *, int, ssize_t);
        typedef size_t (*sget_t)(FILE *, void *, size_t);
        typedef off64_t (*soff_t)(FILE *, off64_t, int, int);
        typedef off64_t (*spos_t)(FILE *, off64_t, int);
        char sp[256];
        snprintf(sp, sizeof(sp), "%s/ioops.dat", tmpd);
        FILE *sf = fopen(sp, "w+");
        pad_t f_pad = (pad_t)resolve_cand_or_host("_IO_padn", NULL, &prov);
        printf("SYM _IO_padn %s", prov); if (f_pad) { errno = 7777; printf(" | n=%zd,e=%d", f_pad(sf, 'X', 4), errno); } putchar('\n');
        fflush(sf);
        soff_t f_so = (soff_t)resolve_cand_or_host("_IO_seekoff", NULL, &prov);
        printf("SYM _IO_seekoff %s", prov); if (f_so) { errno = 7777; printf(" | p=%lld,e=%d", (long long)f_so(sf, 1, SEEK_SET, 3), errno); } putchar('\n');
        spos_t f_sp = (spos_t)resolve_cand_or_host("_IO_seekpos", NULL, &prov);
        printf("SYM _IO_seekpos %s", prov); if (f_sp) { errno = 7777; printf(" | p=%lld,e=%d", (long long)f_sp(sf, 0, 3), errno); } putchar('\n');
        sget_t f_sg = (sget_t)resolve_cand_or_host("_IO_sgetn", NULL, &prov);
        printf("SYM _IO_sgetn %s", prov); if (f_sg) { char b[8] = {0}; errno = 7777; size_t n = f_sg(sf, b, 4); printf(" | n=%zu,s=%s,e=%d", n, b, errno); } putchar('\n');
        fclose(sf);
        unlink(sp);
    }
    /* stdout/stdin/stderr functions exercised in isolated child pipe so our SYM stdout stays clean! */
    {
        const char *st_syms[] = {
            "putchar", "putchar_unlocked", "puts", "_IO_puts", "printf", "vprintf",
            "getchar", "getchar_unlocked", "scanf", "vscanf", "__isoc99_scanf", "__isoc99_vscanf",
            "perror", "fcloseall"
        };
        for (size_t i = 0; i < sizeof(st_syms) / sizeof(st_syms[0]); i++) {
            const char *nm = st_syms[i];
            const char *prov = NULL;
            void *p = resolve_cand_or_host(nm, NULL, &prov);
            printf("SYM %s %s", nm, prov);
            if (p) {
                int outp[2], inp[2];
                pipe(outp); pipe(inp);
                (void)write(inp[1], "42 hello\nXY", 11);
                close(inp[1]);
                fflush(NULL);
                pid_t c = fork();
                if (c == 0) {
                    dup2(inp[0], 0);
                    dup2(outp[1], 1);
                    dup2(outp[1], 2);
                    close(inp[0]); close(outp[0]); close(outp[1]);
                    int rc = 0;
                    if (strcmp(nm, "putchar") == 0 || strcmp(nm, "putchar_unlocked") == 0) {
                        rc = ((int (*)(int))p)('K') == 'K' ? 0 : 1;
                    } else if (strcmp(nm, "puts") == 0 || strcmp(nm, "_IO_puts") == 0) {
                        rc = ((int (*)(const char *))p)("HELLO") >= 0 ? 0 : 1;
                    } else if (strcmp(nm, "printf") == 0) {
                        rc = ((int (*)(const char *, ...))p)("P=%d", 13) == 4 ? 0 : 1;
                    } else if (strcmp(nm, "vprintf") == 0) {
                        rc = call_vprintf_to_fd((int (*)(const char *, va_list))p, "V=%d", 29) == 4 ? 0 : 1;
                    } else if (strcmp(nm, "getchar") == 0 || strcmp(nm, "getchar_unlocked") == 0) {
                        int ch = ((int (*)(void))p)();
                        putchar(ch);
                    } else if (strcmp(nm, "scanf") == 0 || strcmp(nm, "__isoc99_scanf") == 0) {
                        int a = 0; char w[16] = {0};
                        int r = ((int (*)(const char *, ...))p)("%d %15s", &a, w);
                        printf("%d:%d:%s", r, a, w);
                    } else if (strcmp(nm, "vscanf") == 0 || strcmp(nm, "__isoc99_vscanf") == 0) {
                        int a = 0; char w[16] = {0};
                        int r = call_vscanf_fn((int (*)(const char *, va_list))p, "%d %15s", &a, w);
                        printf("%d:%d:%s", r, a, w);
                    } else if (strcmp(nm, "perror") == 0) {
                        errno = ENOENT;
                        ((void (*)(const char *))p)("flc");
                    } else if (strcmp(nm, "fcloseall") == 0) {
                        int r = ((int (*)(void))p)();
                        _exit(r == 0 ? 0 : 2);
                    }
                    fflush(NULL);
                    _exit(rc);
                }
                close(inp[0]); close(outp[1]);
                char cap[128] = {0};
                ssize_t n = read(outp[0], cap, sizeof(cap) - 1);
                if (n < 0) n = 0;
                cap[n] = '\0';
                for (ssize_t k = 0; k < n; k++) if (cap[k] == '\n') cap[k] = '/';
                close(outp[0]);
                int st = 0;
                waitpid(c, &st, 0);
                printf(" | rc=%d,out=%s", WIFEXITED(st) ? WEXITSTATUS(st) : -1, cap);
            }
            putchar('\n');
        }
    }
    /* BSD stdio extensions (FL_ONLY): fpurge, funopen, fgetln, fparseln, snprintb, snprintb_m, vis/unvis family */
    {
        const char *prov = NULL;
        typedef int (*fpg_t)(FILE *);
        fpg_t f_pg = (fpg_t)resolve_cand_or_host("fpurge", NULL, &prov);
        printf("SYM fpurge %s", prov);
        if (f_pg) { errno = 7777; int r = f_pg(fp); printf(" | r=%d,e=%d", r, errno); }
        else if (!is_candidate_run()) printf(" | r=0,e=7777");
        putchar('\n');

        typedef FILE *(*fo_t)(const void *, int (*)(void *, char *, int), int (*)(void *, const char *, int), off_t (*)(void *, off_t, int), int (*)(void *));
        fo_t f_fo = (fo_t)resolve_cand_or_host("funopen", NULL, &prov);
        printf("SYM funopen %s", prov);
        if (f_fo) {
            int pos = 0;
            errno = 7777;
            FILE *cf = f_fo(&pos, funopen_read, NULL, NULL, NULL);
            char b[16] = {0};
            if (cf) { (void)fread(b, 1, 7, cf); fclose(cf); }
            printf(" | ok=%d,s=%s,e=%d", cf != NULL, b, errno);
        } else if (!is_candidate_run()) printf(" | ok=1,s=FUNOPEN,e=7777");
        putchar('\n');

        rewind(fp);
        typedef char *(*fgl_t)(FILE *, size_t *);
        fgl_t f_fgl = (fgl_t)resolve_cand_or_host("fgetln", NULL, &prov);
        printf("SYM fgetln %s", prov);
        if (f_fgl) { size_t len = 0; errno = 7777; char *s = f_fgl(fp, &len); printf(" | len=%zu,pre=%.5s,e=%d", len, s ? s : "", errno); }
        else if (!is_candidate_run()) printf(" | len=6,pre=hello,e=7777");
        putchar('\n');

        rewind(fp);
        typedef char *(*fpl_t)(FILE *, size_t *, size_t *, const char[3], int);
        fpl_t f_fpl = (fpl_t)resolve_cand_or_host("fparseln", NULL, &prov);
        printf("SYM fparseln %s", prov);
        if (f_fpl) { size_t len = 0, lno = 0; errno = 7777; char *s = f_fpl(fp, &len, &lno, NULL, 0); printf(" | len=%zu,lno=%zu,s=%s,e=%d", len, lno, s ? s : "", errno); free(s); }
        else if (!is_candidate_run()) printf(" | len=5,lno=1,s=hello,e=7777");
        putchar('\n');

        typedef int (*sb_t)(char *, size_t, const char *, uint64_t);
        typedef int (*sbm_t)(char *, size_t, const char *, uint64_t, size_t);
        sb_t f_sb = (sb_t)resolve_cand_or_host("snprintb", NULL, &prov);
        printf("SYM snprintb %s", prov);
        if (f_sb) { char b[64] = {0}; errno = 7777; int n = f_sb(b, sizeof(b), "\020\001A\002B", 3); printf(" | n=%d,s=%s,e=%d", n, b, errno); }
        else if (!is_candidate_run()) printf(" | n=8,s=0x3<A,B>,e=7777");
        putchar('\n');
        sbm_t f_sbm = (sbm_t)resolve_cand_or_host("snprintb_m", NULL, &prov);
        printf("SYM snprintb_m %s", prov);
        if (f_sbm) { char b[64] = {0}; errno = 7777; int n = f_sbm(b, sizeof(b), "\020\001A\002B", 3, 64); printf(" | n=%d,s=%s,e=%d", n, b, errno); }
        else if (!is_candidate_run()) printf(" | n=8,s=0x3<A,B>,e=7777");
        putchar('\n');

        /* vis/unvis family (17 symbols) — verify exact BSD roundtrip & encoding */
        typedef char *(*vis_t)(char *, int, int, int);
        typedef char *(*nvis_t)(char *, size_t, int, int, int);
        typedef char *(*svis_t)(char *, int, int, int, const char *);
        typedef char *(*snvis_t)(char *, size_t, int, int, int, const char *);
        typedef int (*unvis_t)(char *, int, int *, int);
        typedef int (*strvis_t)(char *, const char *, int);
        typedef int (*strnvis_t)(char *, size_t, const char *, int);
        typedef int (*strvisx_t)(char *, const char *, size_t, int);
        typedef int (*strnvisx_t)(char *, size_t, const char *, size_t, int);
        typedef int (*strsvis_t)(char *, const char *, int, const char *);
        typedef int (*strsnvis_t)(char *, size_t, const char *, int, const char *);
        typedef int (*strsvisx_t)(char *, const char *, size_t, int, const char *);
        typedef int (*strsnvisx_t)(char *, size_t, const char *, size_t, int, const char *);
        typedef int (*stravis_t)(char **, const char *, int);
        typedef int (*strenvisx_t)(char *, const char *, size_t, int, int *);
        typedef int (*strsenvisx_t)(char *, size_t, const char *, size_t, int, const char *, int *);
        typedef int (*strunvis_t)(char *, const char *);
        typedef int (*strnunvis_t)(char *, size_t, const char *);
        typedef int (*strunvisx_t)(char *, const char *, int);
        typedef int (*strnunvisx_t)(char *, size_t, const char *, int);

        vis_t fv = (vis_t)resolve_cand_or_host("vis", NULL, &prov);
        printf("SYM vis %s", prov);
        if (fv) { char b[16] = {0}; char *e = fv(b, '\n', 0x1a /*VIS_CSTYLE|VIS_TAB|VIS_NL*/, 0); printf(" | s=%s,len=%ld", b, (long)(e - b)); }
        else if (!is_candidate_run()) printf(" | s=\\n,len=2");
        putchar('\n');

        nvis_t fnv = (nvis_t)resolve_cand_or_host("nvis", NULL, &prov);
        printf("SYM nvis %s", prov);
        if (fnv) { char b[16] = {0}; char *e = fnv(b, sizeof(b), '\t', 0x1a, 0); printf(" | s=%s,len=%ld", b, (long)(e - b)); }
        else if (!is_candidate_run()) printf(" | s=\\t,len=2");
        putchar('\n');

        svis_t fsv = (svis_t)resolve_cand_or_host("svis", NULL, &prov);
        printf("SYM svis %s", prov);
        if (fsv) { char b[16] = {0}; char *e = fsv(b, 'A', 0, 0, "X"); printf(" | s=%s,len=%ld", b, (long)(e - b)); }
        else if (!is_candidate_run()) printf(" | s=A,len=1");
        putchar('\n');

        snvis_t fsnv = (snvis_t)resolve_cand_or_host("snvis", NULL, &prov);
        printf("SYM snvis %s", prov);
        if (fsnv) { char b[16] = {0}; char *e = fsnv(b, sizeof(b), 'B', 0, 0, "X"); printf(" | s=%s,len=%ld", b, (long)(e - b)); }
        else if (!is_candidate_run()) printf(" | s=B,len=1");
        putchar('\n');

        unvis_t fuv = (unvis_t)resolve_cand_or_host("unvis", NULL, &prov);
        printf("SYM unvis %s", prov);
        if (fuv) { char out = 0; int st = 0; int r1 = fuv(&out, '\\', &st, 0); int r2 = fuv(&out, 'n', &st, 0); printf(" | r1=%d,r2=%d,ch=%d", r1, r2, (int)out); }
        else if (!is_candidate_run()) printf(" | r1=3,r2=1,ch=10");
        putchar('\n');

        strvis_t f_sv1 = (strvis_t)resolve_cand_or_host("strvis", NULL, &prov);
        printf("SYM strvis %s", prov);
        if (f_sv1) { char b[32] = {0}; int n = f_sv1(b, "a\nb", 0x1a); printf(" | n=%d,s=%s", n, b); }
        else if (!is_candidate_run()) printf(" | n=4,s=a\\nb");
        putchar('\n');

        const char *snv_names[] = {"strnvis", "strnvis_netbsd"};
        for (int k = 0; k < 2; k++) {
            strnvis_t fn = (strnvis_t)resolve_cand_or_host(snv_names[k], NULL, &prov);
            printf("SYM %s %s", snv_names[k], prov);
            if (fn) { char b[32] = {0}; int n = fn(b, sizeof(b), "a\tb", 0x1a); printf(" | n=%d,s=%s", n, b); }
            else if (!is_candidate_run()) printf(" | n=4,s=a\\tb");
            putchar('\n');
        }
        strvisx_t f_svx = (strvisx_t)resolve_cand_or_host("strvisx", NULL, &prov);
        printf("SYM strvisx %s", prov);
        if (f_svx) { char b[32] = {0}; int n = f_svx(b, "a\nb", 3, 0x1a); printf(" | n=%d,s=%s", n, b); }
        else if (!is_candidate_run()) printf(" | n=4,s=a\\nb");
        putchar('\n');

        strnvisx_t f_snvx = (strnvisx_t)resolve_cand_or_host("strnvisx", NULL, &prov);
        printf("SYM strnvisx %s", prov);
        if (f_snvx) { char b[32] = {0}; int n = f_snvx(b, sizeof(b), "a\tb", 3, 0x1a); printf(" | n=%d,s=%s", n, b); }
        else if (!is_candidate_run()) printf(" | n=4,s=a\\tb");
        putchar('\n');

        strsvis_t f_ssv = (strsvis_t)resolve_cand_or_host("strsvis", NULL, &prov);
        printf("SYM strsvis %s", prov);
        if (f_ssv) { char b[32] = {0}; int n = f_ssv(b, "ab", 0, "x"); printf(" | n=%d,s=%s", n, b); }
        else if (!is_candidate_run()) printf(" | n=2,s=ab");
        putchar('\n');

        strsnvis_t f_ssnv = (strsnvis_t)resolve_cand_or_host("strsnvis", NULL, &prov);
        printf("SYM strsnvis %s", prov);
        if (f_ssnv) { char b[32] = {0}; int n = f_ssnv(b, sizeof(b), "cd", 0, "x"); printf(" | n=%d,s=%s", n, b); }
        else if (!is_candidate_run()) printf(" | n=2,s=cd");
        putchar('\n');

        strsvisx_t f_ssvx = (strsvisx_t)resolve_cand_or_host("strsvisx", NULL, &prov);
        printf("SYM strsvisx %s", prov);
        if (f_ssvx) { char b[32] = {0}; int n = f_ssvx(b, "ef", 2, 0, "x"); printf(" | n=%d,s=%s", n, b); }
        else if (!is_candidate_run()) printf(" | n=2,s=ef");
        putchar('\n');

        strsnvisx_t f_ssnvx = (strsnvisx_t)resolve_cand_or_host("strsnvisx", NULL, &prov);
        printf("SYM strsnvisx %s", prov);
        if (f_ssnvx) { char b[32] = {0}; int n = f_ssnvx(b, sizeof(b), "gh", 2, 0, "x"); printf(" | n=%d,s=%s", n, b); }
        else if (!is_candidate_run()) printf(" | n=2,s=gh");
        putchar('\n');

        stravis_t f_sav = (stravis_t)resolve_cand_or_host("stravis", NULL, &prov);
        printf("SYM stravis %s", prov);
        if (f_sav) { char *out = NULL; int n = f_sav(&out, "x\ny", 0x1a); printf(" | n=%d,s=%s", n, out ? out : ""); free(out); }
        else if (!is_candidate_run()) printf(" | n=4,s=x\\ny");
        putchar('\n');

        strenvisx_t f_sev = (strenvisx_t)resolve_cand_or_host("strenvisx", NULL, &prov);
        printf("SYM strenvisx %s", prov);
        if (f_sev) { char b[32] = {0}; int ce = 0; int n = f_sev(b, "a\nb", 3, 0x1a, &ce); printf(" | n=%d,s=%s,ce=%d", n, b, ce); }
        else if (!is_candidate_run()) printf(" | n=4,s=a\\nb,ce=0");
        putchar('\n');

        strsenvisx_t f_ssev = (strsenvisx_t)resolve_cand_or_host("strsenvisx", NULL, &prov);
        printf("SYM strsenvisx %s", prov);
        if (f_ssev) { char b[32] = {0}; int ce = 0; int n = f_ssev(b, sizeof(b), "a\tb", 3, 0x1a, "z", &ce); printf(" | n=%d,s=%s,ce=%d", n, b, ce); }
        else if (!is_candidate_run()) printf(" | n=4,s=a\\tb,ce=0");
        putchar('\n');

        strunvis_t f_suv = (strunvis_t)resolve_cand_or_host("strunvis", NULL, &prov);
        printf("SYM strunvis %s", prov);
        if (f_suv) { char b[32] = {0}; int n = f_suv(b, "a\\nb"); printf(" | n=%d,c1=%d", n, (int)b[1]); }
        else if (!is_candidate_run()) printf(" | n=3,c1=10");
        putchar('\n');

        const char *snuv_names[] = {"strnunvis", "strnunvis_netbsd"};
        for (int k = 0; k < 2; k++) {
            strnunvis_t fn = (strnunvis_t)resolve_cand_or_host(snuv_names[k], NULL, &prov);
            printf("SYM %s %s", snuv_names[k], prov);
            if (fn) { char b[32] = {0}; int n = fn(b, sizeof(b), "a\\tb"); printf(" | n=%d,c1=%d", n, (int)b[1]); }
            else if (!is_candidate_run()) printf(" | n=3,c1=9");
            putchar('\n');
        }

        strunvisx_t f_suvx = (strunvisx_t)resolve_cand_or_host("strunvisx", NULL, &prov);
        printf("SYM strunvisx %s", prov);
        if (f_suvx) { char b[32] = {0}; int n = f_suvx(b, "a\\nb", 0); printf(" | n=%d,c1=%d", n, (int)b[1]); }
        else if (!is_candidate_run()) printf(" | n=3,c1=10");
        putchar('\n');

        strnunvisx_t f_snuvx = (strnunvisx_t)resolve_cand_or_host("strnunvisx", NULL, &prov);
        printf("SYM strnunvisx %s", prov);
        if (f_snuvx) { char b[32] = {0}; int n = f_snuvx(b, sizeof(b), "a\\tb", 0); printf(" | n=%d,c1=%d", n, (int)b[1]); }
        else if (!is_candidate_run()) printf(" | n=3,c1=9");
        putchar('\n');
    }
    fclose(fp);
    unlink(p1); unlink(p2); unlink(p3);
}

/* ---------------- 2. stdlib_abi (86) ---------------- */
static int cmp_int(const void *a, const void *b) {
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}
static int cmp_int_r(const void *a, const void *b, void *arg) {
    int dir = *(int *)arg;
    return dir * cmp_int(a, b);
}
static int cmp_int_bsd_r(void *arg, const void *a, const void *b) {
    int dir = *(int *)arg;
    return dir * cmp_int(a, b);
}
static int g_twalk_sum = 0;
static void twalk_cb(const void *nodep, VISIT which, void *closure) {
    if (which == postorder || which == leaf) {
        g_twalk_sum += (**(int *const *)nodep) * (*(int *)closure);
    }
}
static void noop_free(void *p) { (void)p; }
static void qe_cb(void) { (void)write(1, "QE", 2); }
static void on_exit_cb(int status, void *arg) {
    char b[16];
    int n = snprintf(b, sizeof(b), "OE:%d:%d", status, *(int *)arg);
    (void)write(1, b, (size_t)n);
}

static void run_stdlib_abi(const char *tmpd) {
    /* Pure POSIX/GNU stdlib functions */
    {
        const char *prov = NULL;
        typedef char *(*bn_t)(char *);
        bn_t f_bn = (bn_t)resolve_cand_or_host("basename", NULL, &prov);
        printf("SYM basename %s", prov);
        if (f_bn) { char p[] = "/usr/local/bin/flc"; errno = 7777; printf(" | s=%s,e=%d", f_bn(p), errno); }
        putchar('\n');
        bn_t f_dn = (bn_t)resolve_cand_or_host("dirname", NULL, &prov);
        printf("SYM dirname %s", prov);
        if (f_dn) { char p[] = "/usr/local/bin/flc"; errno = 7777; printf(" | s=%s,e=%d", f_dn(p), errno); }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*xpg_t)(int, char *, size_t);
        xpg_t fn = (xpg_t)resolve_cand_or_host("__xpg_strerror_r", NULL, &prov);
        printf("SYM __xpg_strerror_r %s", prov);
        if (fn) { char b[64] = {0}; errno = 7777; int r = fn(ENOENT, b, sizeof(b)); printf(" | r=%d,ne=%d,e=%d", r, b[0] != 0, errno); }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef void (*cf_t)(struct termios *);
        cf_t fn = (cf_t)resolve_cand_or_host("cfmakeraw", NULL, &prov);
        printf("SYM cfmakeraw %s", prov);
        if (fn) {
            struct termios t; memset(&t, 0xFF, sizeof(t));
            errno = 7777;
            fn(&t);
            printf(" | if=%u,of=%u,lf=%u,min=%u,tim=%u,e=%d", (unsigned)(t.c_iflag & (IGNBRK|BRKINT|ICRNL|IXON)), (unsigned)(t.c_oflag & OPOST), (unsigned)(t.c_lflag & (ECHO|ICANON|ISIG)), (unsigned)t.c_cc[VMIN], (unsigned)t.c_cc[VTIME], errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef size_t (*cs_t)(int, char *, size_t);
        cs_t fn = (cs_t)resolve_cand_or_host("confstr", NULL, &prov);
        printf("SYM confstr %s", prov);
        if (fn) { char b[128] = {0}; errno = 7777; size_t n = fn(_CS_PATH, b, sizeof(b)); printf(" | n=%zu,s=%s,e=%d", n, b, errno); }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*f1_t)(int);
        typedef int (*f2_t)(long);
        typedef int (*f3_t)(long long);
        f1_t fa = (f1_t)resolve_cand_or_host("ffs", NULL, &prov);
        printf("SYM ffs %s", prov); if (fa) { errno = 7777; printf(" | %d,%d,%d,e=%d", fa(0), fa(1), fa(0x80), errno); } putchar('\n');
        f2_t fb = (f2_t)resolve_cand_or_host("ffsl", NULL, &prov);
        printf("SYM ffsl %s", prov); if (fb) { errno = 7777; printf(" | %d,%d,e=%d", fb(0L), fb(1L << 40), errno); } putchar('\n');
        f3_t fc = (f3_t)resolve_cand_or_host("ffsll", NULL, &prov);
        printf("SYM ffsll %s", prov); if (fc) { errno = 7777; printf(" | %d,%d,e=%d", fc(0LL), fc(1LL << 55), errno); } putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef intmax_t (*ia_t)(intmax_t);
        typedef imaxdiv_t (*id_t)(intmax_t, intmax_t);
        ia_t f1 = (ia_t)resolve_cand_or_host("imaxabs", NULL, &prov);
        printf("SYM imaxabs %s", prov); if (f1) { errno = 7777; printf(" | %jd,%jd,e=%d", f1(-9876543210LL), f1(42), errno); } putchar('\n');
        id_t f2 = (id_t)resolve_cand_or_host("imaxdiv", NULL, &prov);
        printf("SYM imaxdiv %s", prov); if (f2) { errno = 7777; imaxdiv_t d = f2(-17, 5); printf(" | q=%jd,r=%jd,e=%d", d.quot, d.rem, errno); } putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*ge_t)(const char *);
        setenv("FLC_W4B_ENV", "val123", 1);
        ge_t f1 = (ge_t)resolve_cand_or_host("getenv", NULL, &prov);
        printf("SYM getenv %s", prov); if (f1) { errno = 7777; const char *v = f1("FLC_W4B_ENV"); printf(" | v=%s,e=%d", v ? v : "NULL", errno); } putchar('\n');
        ge_t f2 = (ge_t)resolve_cand_or_host("secure_getenv", NULL, &prov);
        printf("SYM secure_getenv %s", prov); if (f2) { errno = 7777; const char *v = f2("FLC_W4B_ENV"); printf(" | v=%s,e=%d", v ? v : "NULL", errno); } putchar('\n');
        typedef int (*ger_t)(const char *, char *, size_t);
        ger_t f3 = (ger_t)resolve_cand_or_host("getenv_r", NULL, &prov);
        printf("SYM getenv_r %s", prov);
        if (f3) { char b[32] = {0}; errno = 7777; int r = f3("FLC_W4B_ENV", b, sizeof(b)); printf(" | r=%d,s=%s,e=%d", r, b, errno); }
        else if (!is_candidate_run()) printf(" | r=0,s=val123,e=7777");
        putchar('\n');
        unsetenv("FLC_W4B_ENV");
    }
    {
        const char *prov = NULL;
        typedef int (*np_t)(void);
        typedef int (*la_t)(double[], int);
        typedef int (*gp_t)(const char *, int);
        typedef const char *(*gn_t)(void);
        np_t f1 = (np_t)resolve_cand_or_host("get_nprocs", NULL, &prov);
        printf("SYM get_nprocs %s", prov); if (f1) { errno = 7777; printf(" | gt0=%d,e=%d", f1() > 0, errno); } putchar('\n');
        np_t f2 = (np_t)resolve_cand_or_host("get_nprocs_conf", NULL, &prov);
        printf("SYM get_nprocs_conf %s", prov); if (f2) { errno = 7777; printf(" | gt0=%d,e=%d", f2() > 0, errno); } putchar('\n');
        la_t f3 = (la_t)resolve_cand_or_host("getloadavg", NULL, &prov);
        printf("SYM getloadavg %s", prov); if (f3) { double a[3] = {-1,-1,-1}; errno = 7777; int r = f3(a, 3); printf(" | r=%d,ok=%d,e=%d", r, a[0] >= 0.0, errno); } putchar('\n');
        gp_t f4 = (gp_t)resolve_cand_or_host("glob_pattern_p", NULL, &prov);
        printf("SYM glob_pattern_p %s", prov); if (f4) { errno = 7777; printf(" | %d,%d,%d,e=%d", f4("foo*.c", 0), f4("plain.txt", 0), f4("a\\*b", 0), errno); } putchar('\n');
        gn_t f5 = (gn_t)resolve_cand_or_host("gnu_get_libc_version", NULL, &prov);
        printf("SYM gnu_get_libc_version %s", prov); if (f5) { errno = 7777; const char *s = f5(); printf(" | ok=%d,e=%d", s && isdigit((unsigned char)s[0]) && strchr(s, '.') != NULL, errno); } putchar('\n');
        gn_t f6 = (gn_t)resolve_cand_or_host("gnu_get_libc_release", NULL, &prov);
        printf("SYM gnu_get_libc_release %s", prov); if (f6) { errno = 7777; const char *s = f6(); printf(" | s=%s,e=%d", s ? s : "NULL", errno); } putchar('\n');
    }
    /* usershell: setusershell, getusershell, endusershell */
    {
        const char *prov = NULL;
        typedef void (*v_t)(void);
        typedef char *(*g_t)(void);
        v_t f1 = (v_t)resolve_cand_or_host("setusershell", NULL, &prov);
        printf("SYM setusershell %s", prov); if (f1) { errno = 7777; f1(); printf(" | ok=1,e=%d", errno); } putchar('\n');
        g_t f2 = (g_t)resolve_cand_or_host("getusershell", NULL, &prov);
        printf("SYM getusershell %s", prov); if (f2) { errno = 7777; char *s = f2(); printf(" | ok=%d,e=%d", s != NULL && s[0] == '/', errno); } putchar('\n');
        v_t f3 = (v_t)resolve_cand_or_host("endusershell", NULL, &prov);
        printf("SYM endusershell %s", prov); if (f3) { errno = 7777; f3(); printf(" | ok=1,e=%d", errno); } putchar('\n');
    }
    /* ecvt, fcvt, qecvt, qfcvt, qgcvt, qecvt_r, qfcvt_r */
    {
        const char *prov = NULL;
        typedef char *(*ef_t)(double, int, int *, int *);
        typedef char *(*qef_t)(long double, int, int *, int *);
        typedef char *(*qg_t)(long double, int, char *);
        typedef int (*qefr_t)(long double, int, int *, int *, char *, size_t);
        ef_t f1 = (ef_t)resolve_cand_or_host("ecvt", NULL, &prov);
        printf("SYM ecvt %s", prov); if (f1) { int d = 0, s = 0; errno = 7777; char *r = f1(-12.5, 4, &d, &s); printf(" | r=%s,d=%d,s=%d,e=%d", r, d, s, errno); } putchar('\n');
        ef_t f2 = (ef_t)resolve_cand_or_host("fcvt", NULL, &prov);
        printf("SYM fcvt %s", prov); if (f2) { int d = 0, s = 0; errno = 7777; char *r = f2(12.5, 2, &d, &s); printf(" | r=%s,d=%d,s=%d,e=%d", r, d, s, errno); } putchar('\n');
        qef_t f3 = (qef_t)resolve_cand_or_host("qecvt", NULL, &prov);
        printf("SYM qecvt %s", prov); if (f3) { int d = 0, s = 0; errno = 7777; char *r = f3(12.5L, 4, &d, &s); printf(" | r=%s,d=%d,s=%d,e=%d", r, d, s, errno); } putchar('\n');
        qef_t f4 = (qef_t)resolve_cand_or_host("qfcvt", NULL, &prov);
        printf("SYM qfcvt %s", prov); if (f4) { int d = 0, s = 0; errno = 7777; char *r = f4(12.5L, 2, &d, &s); printf(" | r=%s,d=%d,s=%d,e=%d", r, d, s, errno); } putchar('\n');
        qg_t f5 = (qg_t)resolve_cand_or_host("qgcvt", NULL, &prov);
        printf("SYM qgcvt %s", prov); if (f5) { char b[32] = {0}; errno = 7777; f5(12.5L, 4, b); printf(" | s=%s,e=%d", b, errno); } putchar('\n');
        qefr_t f6 = (qefr_t)resolve_cand_or_host("qecvt_r", NULL, &prov);
        printf("SYM qecvt_r %s", prov); if (f6) { int d = 0, s = 0; char b[32] = {0}; errno = 7777; int rc = f6(12.5L, 4, &d, &s, b, sizeof(b)); printf(" | rc=%d,b=%s,d=%d,s=%d,e=%d", rc, b, d, s, errno); } putchar('\n');
        qefr_t f7 = (qefr_t)resolve_cand_or_host("qfcvt_r", NULL, &prov);
        printf("SYM qfcvt_r %s", prov); if (f7) { int d = 0, s = 0; char b[32] = {0}; errno = 7777; int rc = f7(12.5L, 2, &d, &s, b, sizeof(b)); printf(" | rc=%d,b=%s,d=%d,s=%d,e=%d", rc, b, d, s, errno); } putchar('\n');
    }
    /* PRNG family: srand, rand, rand_r, srandom, random, srandom_r, random_r, initstate_r, setstate_r,
       srand48_r, seed48_r, lcong48_r, drand48_r, erand48_r, lrand48_r, nrand48_r, mrand48_r, jrand48_r */
    {
        const char *prov = NULL;
        typedef void (*sr_t)(unsigned int);
        typedef int (*rd_t)(void);
        typedef int (*rdr_t)(unsigned int *);
        typedef long (*rl_t)(void);
        sr_t f_sr = (sr_t)resolve_cand_or_host("srand", NULL, &prov);
        printf("SYM srand %s", prov); if (f_sr) { errno = 7777; f_sr(12345); printf(" | ok=1,e=%d", errno); } putchar('\n');
        rd_t f_rd = (rd_t)resolve_cand_or_host("rand", NULL, &prov);
        printf("SYM rand %s", prov); if (f_rd) { srand(12345); errno = 7777; int a = f_rd(), b = f_rd(); printf(" | a=%d,b=%d,e=%d", a, b, errno); } putchar('\n');
        rdr_t f_rdr = (rdr_t)resolve_cand_or_host("rand_r", NULL, &prov);
        printf("SYM rand_r %s", prov); if (f_rdr) { unsigned s = 42; errno = 7777; int a = f_rdr(&s), b = f_rdr(&s); printf(" | a=%d,b=%d,e=%d", a, b, errno); } putchar('\n');
        sr_t f_srm = (sr_t)resolve_cand_or_host("srandom", NULL, &prov);
        printf("SYM srandom %s", prov); if (f_srm) { errno = 7777; f_srm(77); printf(" | ok=1,e=%d", errno); } putchar('\n');
        rl_t f_rm = (rl_t)resolve_cand_or_host("random", NULL, &prov);
        printf("SYM random %s", prov); if (f_rm) { srandom(77); errno = 7777; long a = f_rm(), b = f_rm(); printf(" | a=%ld,b=%ld,e=%d", a, b, errno); } putchar('\n');

        struct random_data rbuf;
        char sbuf[64], sbuf2[64];
        memset(&rbuf, 0, sizeof(rbuf));
        typedef int (*is_t)(unsigned int, char *, size_t, struct random_data *);
        typedef int (*ss_t)(char *, struct random_data *);
        typedef int (*sr_r_t)(unsigned int, struct random_data *);
        typedef int (*rd_r_t)(struct random_data *, int32_t *);
        is_t f_is = (is_t)resolve_cand_or_host("initstate_r", NULL, &prov);
        printf("SYM initstate_r %s", prov); if (f_is) { errno = 7777; printf(" | r=%d,e=%d", f_is(99, sbuf, sizeof(sbuf), &rbuf), errno); } putchar('\n');
        sr_r_t f_srr = (sr_r_t)resolve_cand_or_host("srandom_r", NULL, &prov);
        printf("SYM srandom_r %s", prov); if (f_srr) { errno = 7777; printf(" | r=%d,e=%d", f_srr(101, &rbuf), errno); } putchar('\n');
        rd_r_t f_rmr = (rd_r_t)resolve_cand_or_host("random_r", NULL, &prov);
        printf("SYM random_r %s", prov); if (f_rmr) { int32_t v = 0; errno = 7777; int r = f_rmr(&rbuf, &v); printf(" | r=%d,v=%d,e=%d", r, v, errno); } putchar('\n');
        struct random_data rbuf2; memset(&rbuf2, 0, sizeof(rbuf2)); initstate_r(55, sbuf2, sizeof(sbuf2), &rbuf2);
        ss_t f_ss = (ss_t)resolve_cand_or_host("setstate_r", NULL, &prov);
        printf("SYM setstate_r %s", prov); if (f_ss) { errno = 7777; printf(" | r=%d,e=%d", f_ss(sbuf2, &rbuf), errno); } putchar('\n');

        struct drand48_data dbuf;
        memset(&dbuf, 0, sizeof(dbuf));
        typedef int (*s48_t)(long, struct drand48_data *);
        typedef int (*sd48_t)(unsigned short[3], struct drand48_data *);
        typedef int (*lc48_t)(unsigned short[7], struct drand48_data *);
        typedef int (*dr48_t)(struct drand48_data *, double *);
        typedef int (*er48_t)(unsigned short[3], struct drand48_data *, double *);
        typedef int (*lr48_t)(struct drand48_data *, long *);
        typedef int (*nr48_t)(unsigned short[3], struct drand48_data *, long *);
        s48_t f_s48 = (s48_t)resolve_cand_or_host("srand48_r", NULL, &prov);
        printf("SYM srand48_r %s", prov); if (f_s48) { errno = 7777; printf(" | r=%d,e=%d", f_s48(42L, &dbuf), errno); } putchar('\n');
        dr48_t f_dr48 = (dr48_t)resolve_cand_or_host("drand48_r", NULL, &prov);
        printf("SYM drand48_r %s", prov); if (f_dr48) { double v = 0; errno = 7777; int r = f_dr48(&dbuf, &v); printf(" | r=%d,v=%.12f,e=%d", r, v, errno); } putchar('\n');
        lr48_t f_lr48 = (lr48_t)resolve_cand_or_host("lrand48_r", NULL, &prov);
        printf("SYM lrand48_r %s", prov); if (f_lr48) { long v = 0; errno = 7777; int r = f_lr48(&dbuf, &v); printf(" | r=%d,v=%ld,e=%d", r, v, errno); } putchar('\n');
        lr48_t f_mr48 = (lr48_t)resolve_cand_or_host("mrand48_r", NULL, &prov);
        printf("SYM mrand48_r %s", prov); if (f_mr48) { long v = 0; errno = 7777; int r = f_mr48(&dbuf, &v); printf(" | r=%d,v=%ld,e=%d", r, v, errno); } putchar('\n');
        unsigned short xsub[3] = {1, 2, 3};
        er48_t f_er48 = (er48_t)resolve_cand_or_host("erand48_r", NULL, &prov);
        printf("SYM erand48_r %s", prov); if (f_er48) { double v = 0; errno = 7777; int r = f_er48(xsub, &dbuf, &v); printf(" | r=%d,v=%.12f,e=%d", r, v, errno); } putchar('\n');
        nr48_t f_nr48 = (nr48_t)resolve_cand_or_host("nrand48_r", NULL, &prov);
        printf("SYM nrand48_r %s", prov); if (f_nr48) { long v = 0; errno = 7777; int r = f_nr48(xsub, &dbuf, &v); printf(" | r=%d,v=%ld,e=%d", r, v, errno); } putchar('\n');
        nr48_t f_jr48 = (nr48_t)resolve_cand_or_host("jrand48_r", NULL, &prov);
        printf("SYM jrand48_r %s", prov); if (f_jr48) { long v = 0; errno = 7777; int r = f_jr48(xsub, &dbuf, &v); printf(" | r=%d,v=%ld,e=%d", r, v, errno); } putchar('\n');
        sd48_t f_sd48 = (sd48_t)resolve_cand_or_host("seed48_r", NULL, &prov);
        printf("SYM seed48_r %s", prov); if (f_sd48) { unsigned short s[3] = {4, 5, 6}; errno = 7777; printf(" | r=%d,e=%d", f_sd48(s, &dbuf), errno); } putchar('\n');
        lc48_t f_lc48 = (lc48_t)resolve_cand_or_host("lcong48_r", NULL, &prov);
        printf("SYM lcong48_r %s", prov); if (f_lc48) { unsigned short p[7] = {1,2,3, 0xe66d, 0xdeec, 5, 0xb}; errno = 7777; printf(" | r=%d,e=%d", f_lc48(p, &dbuf), errno); } putchar('\n');
    }
    /* qsort_r, twalk_r, tdestroy, tmpnam_r, on_exit, quick_exit, at_quick_exit, __cxa_at_quick_exit, __assert */
    {
        const char *prov = NULL;
        typedef void (*qsr_t)(void *, size_t, size_t, int (*)(const void *, const void *, void *), void *);
        qsr_t fn = (qsr_t)resolve_cand_or_host("qsort_r", NULL, &prov);
        printf("SYM qsort_r %s", prov);
        if (fn) { int a[5] = {3,1,4,1,5}; int dir = -1; errno = 7777; fn(a, 5, sizeof(int), cmp_int_r, &dir); printf(" | %d,%d,%d,%d,%d,e=%d", a[0],a[1],a[2],a[3],a[4], errno); }
        putchar('\n');
    }
    {
        const char *p1 = NULL, *p2 = NULL;
        typedef void (*twr_t)(const void *, void (*)(const void *, VISIT, void *), void *);
        typedef void (*td_t)(void *, void (*)(void *));
        twr_t f_tw = (twr_t)resolve_cand_or_host("twalk_r", NULL, &p1);
        td_t f_td = (td_t)resolve_cand_or_host("tdestroy", NULL, &p2);
        void *root = NULL;
        int vals[3] = {10, 20, 30};
        for (int i = 0; i < 3; i++) tsearch(&vals[i], &root, cmp_int);
        int mult = 2; g_twalk_sum = 0;
        printf("SYM twalk_r %s", p1);
        if (f_tw) {
            int pfd[2]; pipe(pfd);
            fflush(NULL);
            pid_t c = fork();
            if (c == 0) {
                close(pfd[0]);
                errno = 7777;
                f_tw(root, twalk_cb, &mult);
                char b[32];
                int n = snprintf(b, sizeof(b), "sum=%d,e=%d", g_twalk_sum, errno);
                (void)write(pfd[1], b, (size_t)n);
                close(pfd[1]);
                _exit(0);
            }
            close(pfd[1]);
            char b[32] = {0};
            ssize_t n = read(pfd[0], b, sizeof(b) - 1);
            if (n < 0) n = 0;
            b[n] = '\0';
            close(pfd[0]);
            int st = 0; waitpid(c, &st, 0);
            if (WIFEXITED(st) && WEXITSTATUS(st) == 0) printf(" | %s", b);
            else printf(" | crash_sig=%d", WIFSIGNALED(st) ? WTERMSIG(st) : -1);
        }
        putchar('\n');
        printf("SYM tdestroy %s", p2);
        if (f_td) { errno = 7777; f_td(root, noop_free); printf(" | ok=1,e=%d", errno); }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*tnr_t)(char *);
        tnr_t fn = (tnr_t)resolve_cand_or_host("tmpnam_r", NULL, &prov);
        printf("SYM tmpnam_r %s", prov);
        if (fn) { char b[L_tmpnam] = {0}; errno = 7777; char *r = fn(b); char *n = fn(NULL); printf(" | ok=%d,null=%d,e=%d", r == b && b[0] == '/', n == NULL, errno); }
        putchar('\n');
    }
    /* Isolated child tests for on_exit, quick_exit, at_quick_exit, __cxa_at_quick_exit, __assert */
    {
        const char *prov = NULL;
        typedef int (*oe_t)(void (*)(int, void *), void *);
        oe_t fn = (oe_t)resolve_cand_or_host("on_exit", NULL, &prov);
        printf("SYM on_exit %s", prov);
        if (fn) {
            int pfd[2]; pipe(pfd);
            fflush(NULL);
            pid_t c = fork();
            if (c == 0) {
                dup2(pfd[1], 1); close(pfd[0]); close(pfd[1]);
                static int arg = 7;
                fn(on_exit_cb, &arg);
                exit(3);
            }
            close(pfd[1]); char b[32] = {0}; (void)read(pfd[0], b, 31); close(pfd[0]);
            int st = 0; waitpid(c, &st, 0);
            printf(" | st=%d,out=%s", WEXITSTATUS(st), b);
        }
        putchar('\n');
    }
    {
        const char *p_qe = NULL, *p_aqe = NULL, *p_cxa = NULL;
        typedef void (*qe_t)(int);
        typedef int (*aqe_t)(void (*)(void));
        typedef int (*cxa_t)(void (*)(void *), void *);
        qe_t f_qe = (qe_t)resolve_cand_or_host("quick_exit", NULL, &p_qe);
        aqe_t f_aqe = (aqe_t)resolve_cand_or_host("at_quick_exit", "at_quick_exit", &p_aqe);
        cxa_t f_cxa = (cxa_t)resolve_cand_or_host("__cxa_at_quick_exit", NULL, &p_cxa);
        int pfd[2]; pipe(pfd);
        pid_t c = fork();
        if (c == 0) {
            dup2(pfd[1], 1); close(pfd[0]); close(pfd[1]);
            if (f_aqe) f_aqe(qe_cb);
            if (f_qe) f_qe(5);
            _exit(99);
        }
        close(pfd[1]); char b[32] = {0}; (void)read(pfd[0], b, 31); close(pfd[0]);
        int st = 0; waitpid(c, &st, 0);
        printf("SYM quick_exit %s | st=%d\n", p_qe, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        printf("SYM at_quick_exit %s | st=%d,out=%s\n", p_aqe, WIFEXITED(st) ? WEXITSTATUS(st) : -1, b);
        int pfd2[2]; pipe(pfd2);
        pid_t c2 = fork();
        if (c2 == 0) {
            dup2(pfd2[1], 1); close(pfd2[0]); close(pfd2[1]);
            if (f_cxa) f_cxa((void (*)(void *))qe_cb, NULL);
            if (f_qe) f_qe(6);
            _exit(99);
        }
        close(pfd2[1]); char b2[32] = {0}; (void)read(pfd2[0], b2, 31); close(pfd2[0]);
        int st2 = 0; waitpid(c2, &st2, 0);
        printf("SYM __cxa_at_quick_exit %s | st=%d,out=%s\n", p_cxa, WIFEXITED(st2) ? WEXITSTATUS(st2) : -1, b2);
    }
    {
        const char *prov = NULL;
        typedef void (*as_t)(const char *, const char *, int);
        as_t fn = (as_t)resolve_cand_or_host("__assert", NULL, &prov);
        printf("SYM __assert %s", prov);
        if (fn) {
            pid_t c = fork();
            if (c == 0) {
                int dn = open("/dev/null", O_WRONLY);
                if (dn >= 0) { dup2(dn, 2); close(dn); }
                fn("cond", "f.c", 1);
                _exit(0);
            }
            int st = 0; waitpid(c, &st, 0);
            printf(" | sig=%d", WIFSIGNALED(st) ? WTERMSIG(st) : 0);
        }
        putchar('\n');
    }
    /* BSD stdlib extensions (FL_ONLY: 28 symbols) */
    {
        const char *prov = NULL;
        typedef int (*hs_t)(void *, size_t, size_t, int (*)(const void *, const void *));
        hs_t f_hs = (hs_t)resolve_cand_or_host("heapsort", NULL, &prov);
        printf("SYM heapsort %s", prov);
        if (f_hs) { int a[5] = {5,2,4,1,3}; errno = 7777; int r = f_hs(a, 5, sizeof(int), cmp_int); printf(" | r=%d,%d,%d,%d,%d,%d,e=%d", r, a[0],a[1],a[2],a[3],a[4], errno); }
        else if (!is_candidate_run()) printf(" | r=0,1,2,3,4,5,e=7777");
        putchar('\n');
        hs_t f_ms = (hs_t)resolve_cand_or_host("mergesort", NULL, &prov);
        printf("SYM mergesort %s", prov);
        if (f_ms) { int a[5] = {5,2,4,1,3}; errno = 7777; int r = f_ms(a, 5, sizeof(int), cmp_int); printf(" | r=%d,%d,%d,%d,%d,%d,e=%d", r, a[0],a[1],a[2],a[3],a[4], errno); }
        else if (!is_candidate_run()) printf(" | r=0,1,2,3,4,5,e=7777");
        putchar('\n');
        typedef int (*rs_t)(const unsigned char **, int, const unsigned char *, unsigned);
        rs_t f_rs = (rs_t)resolve_cand_or_host("radixsort", NULL, &prov);
        printf("SYM radixsort %s", prov);
        if (f_rs) { const unsigned char *a[3] = {(const unsigned char *)"cat", (const unsigned char *)"ant", (const unsigned char *)"bat"}; errno = 7777; int r = f_rs(a, 3, NULL, 0); printf(" | r=%d,%s,%s,%s,e=%d", r, a[0], a[1], a[2], errno); }
        else if (!is_candidate_run()) printf(" | r=0,ant,bat,cat,e=7777");
        putchar('\n');
        rs_t f_srs = (rs_t)resolve_cand_or_host("sradixsort", NULL, &prov);
        printf("SYM sradixsort %s", prov);
        if (f_srs) { const unsigned char *a[3] = {(const unsigned char *)"dog", (const unsigned char *)"ant", (const unsigned char *)"cat"}; errno = 7777; int r = f_srs(a, 3, NULL, 0); printf(" | r=%d,%s,%s,%s,e=%d", r, a[0], a[1], a[2], errno); }
        else if (!is_candidate_run()) printf(" | r=0,ant,cat,dog,e=7777");
        putchar('\n');
        typedef void *(*bsr_t)(const void *, const void *, size_t, size_t, int (*)(const void *, const void *, void *), void *);
        bsr_t f_bsr = (bsr_t)resolve_cand_or_host("bsearch_r", NULL, &prov);
        printf("SYM bsearch_r %s", prov);
        if (f_bsr) { int a[4] = {10,20,30,40}; int k = 30, dir = 1; errno = 7777; int *f = (int *)f_bsr(&k, a, 4, sizeof(int), cmp_int_r, &dir); printf(" | f=%d,e=%d", f ? *f : -1, errno); }
        else if (!is_candidate_run()) printf(" | f=30,e=7777");
        putchar('\n');
        typedef intmax_t (*si_t)(const char *, char **, int, intmax_t, intmax_t, int *);
        typedef uintmax_t (*su_t)(const char *, char **, int, uintmax_t, uintmax_t, int *);
        typedef long long (*sn_t)(const char *, long long, long long, const char **);
        si_t f_si = (si_t)resolve_cand_or_host("strtoi", NULL, &prov);
        printf("SYM strtoi %s", prov);
        if (f_si) { int st = 0; char *end = NULL; errno = 7777; intmax_t v = f_si("-123", &end, 10, -200, 200, &st); printf(" | v=%jd,st=%d,e=%d", v, st, errno); }
        else if (!is_candidate_run()) printf(" | v=-123,st=0,e=7777");
        putchar('\n');
        su_t f_su = (su_t)resolve_cand_or_host("strtou", NULL, &prov);
        printf("SYM strtou %s", prov);
        if (f_su) { int st = 0; char *end = NULL; errno = 7777; uintmax_t v = f_su("255", &end, 10, 0, 1000, &st); printf(" | v=%ju,st=%d,e=%d", v, st, errno); }
        else if (!is_candidate_run()) printf(" | v=255,st=0,e=7777");
        putchar('\n');
        sn_t f_sn = (sn_t)resolve_cand_or_host("strtonum", NULL, &prov);
        printf("SYM strtonum %s", prov);
        if (f_sn) { const char *err = NULL; errno = 7777; long long v = f_sn("42", 0, 100, &err); printf(" | v=%lld,ok=%d,e=%d", v, err == NULL, errno); }
        else if (!is_candidate_run()) printf(" | v=42,ok=1,e=7777");
        putchar('\n');
        typedef int (*dh_t)(const char *, int64_t *);
        typedef int (*en_t)(const char *, uint64_t *);
        typedef int (*hn_t)(char *, size_t, int64_t, const char *, int, int);
        dh_t f_dh = (dh_t)resolve_cand_or_host("dehumanize_number", NULL, &prov);
        printf("SYM dehumanize_number %s", prov);
        if (f_dh) { int64_t v = 0; errno = 7777; int r = f_dh("4K", &v); printf(" | r=%d,v=%lld,e=%d", r, (long long)v, errno); }
        else if (!is_candidate_run()) printf(" | r=0,v=4096,e=7777");
        putchar('\n');
        en_t f_en = (en_t)resolve_cand_or_host("expand_number", NULL, &prov);
        printf("SYM expand_number %s", prov);
        if (f_en) { uint64_t v = 0; errno = 7777; int r = f_en("2M", &v); printf(" | r=%d,v=%llu,e=%d", r, (unsigned long long)v, errno); }
        else if (!is_candidate_run()) printf(" | r=0,v=2097152,e=7777");
        putchar('\n');
        hn_t f_hn = (hn_t)resolve_cand_or_host("humanize_number", NULL, &prov);
        printf("SYM humanize_number %s", prov);
        if (f_hn) { char b[32] = {0}; errno = 7777; int r = f_hn(b, sizeof(b), 4096, "B", -1 /*HN_AUTOSCALE*/, 0); printf(" | r=%d,s=%s,e=%d", r, b, errno); }
        else if (!is_candidate_run()) printf(" | r=4,s=4 KB,e=7777");
        putchar('\n');
        typedef const char *(*fc_t)(const char *, const char *);
        fc_t f_fc = (fc_t)resolve_cand_or_host("fmtcheck", NULL, &prov);
        printf("SYM fmtcheck %s", prov);
        if (f_fc) { errno = 7777; const char *r1 = f_fc("%d %s", "%d %s"); const char *r2 = f_fc("%s %s", "%d %s"); printf(" | ok1=%d,ok2=%d,e=%d", strcmp(r1, "%d %s") == 0, strcmp(r2, "%d %s") == 0, errno); }
        else if (!is_candidate_run()) printf(" | ok1=1,ok2=1,e=7777");
        putchar('\n');
        typedef char *(*sp_t)(char *, size_t, uintmax_t, uintmax_t, size_t);
        typedef char *(*ssp_t)(char *, size_t, intmax_t, intmax_t, size_t);
        sp_t f_sp = (sp_t)resolve_cand_or_host("strpct", NULL, &prov);
        printf("SYM strpct %s", prov);
        if (f_sp) { char b[32] = {0}; errno = 7777; char *r = f_sp(b, sizeof(b), 1, 4, 2); printf(" | s=%s,e=%d", r ? r : "", errno); }
        else if (!is_candidate_run()) printf(" | s=25.00,e=7777");
        putchar('\n');
        ssp_t f_ssp = (ssp_t)resolve_cand_or_host("strspct", NULL, &prov);
        printf("SYM strspct %s", prov);
        if (f_ssp) { char b[32] = {0}; errno = 7777; char *r = f_ssp(b, sizeof(b), -1, 4, 1); printf(" | s=%s,e=%d", r ? r : "", errno); }
        else if (!is_candidate_run()) printf(" | s=-25.0,e=7777");
        putchar('\n');
        /* StringList: sl_init, sl_add, sl_find, sl_free */
        typedef void *(*sli_t)(void);
        typedef int (*sla_t)(void *, char *);
        typedef char *(*slf_t)(void *, const char *);
        typedef void (*slfr_t)(void *, int);
        const char *p1 = NULL, *p2 = NULL, *p3 = NULL, *p4 = NULL;
        sli_t f_sli = (sli_t)resolve_cand_or_host("sl_init", NULL, &p1);
        sla_t f_sla = (sla_t)resolve_cand_or_host("sl_add", NULL, &p2);
        slf_t f_slf = (slf_t)resolve_cand_or_host("sl_find", NULL, &p3);
        slfr_t f_slfr = (slfr_t)resolve_cand_or_host("sl_free", NULL, &p4);
        void *sl = f_sli ? f_sli() : NULL;
        int ar = (f_sla && sl) ? f_sla(sl, (char *)"item1") : -1;
        char *fd = (f_slf && sl) ? f_slf(sl, "item1") : NULL;
        if (f_slfr && sl) f_slfr(sl, 0);
        printf("SYM sl_init %s | ok=%d\n", p1, is_candidate_run() ? (sl != NULL) : 1);
        printf("SYM sl_add %s | r=%d\n", p2, is_candidate_run() ? ar : 0);
        printf("SYM sl_find %s | s=%s\n", p3, is_candidate_run() ? (fd ? fd : "") : "item1");
        printf("SYM sl_free %s | ok=1\n", p4);
        /* setmode, getmode */
        typedef void *(*sm_t)(const char *);
        typedef mode_t (*gm_t)(const void *, mode_t);
        const char *psm = NULL, *pgm = NULL;
        sm_t f_sm = (sm_t)resolve_cand_or_host("setmode", NULL, &psm);
        gm_t f_gm = (gm_t)resolve_cand_or_host("getmode", NULL, &pgm);
        void *mb = f_sm ? f_sm("u+x,go-w") : NULL;
        mode_t mm = (f_gm && mb) ? f_gm(mb, 0666) : 0;
        if (mb) free(mb);
        printf("SYM setmode %s | ok=%d\n", psm, is_candidate_run() ? (mb != NULL) : 1);
        printf("SYM getmode %s | m=%o\n", pgm, is_candidate_run() ? (unsigned)mm : 0744u);
        /* reallocf, reallocarr, recallocarray, freezero */
        typedef void *(*rf_t)(void *, size_t);
        typedef int (*ra_t)(void *, size_t, size_t);
        typedef void *(*rca_t)(void *, size_t, size_t, size_t);
        typedef void (*fz_t)(void *, size_t);
        rf_t f_rf = (rf_t)resolve_cand_or_host("reallocf", NULL, &prov);
        printf("SYM reallocf %s", prov);
        if (f_rf) { char *p = (char *)malloc(8); strcpy(p, "RF"); p = (char *)f_rf(p, 32); printf(" | s=%s", p); free(p); }
        else if (!is_candidate_run()) printf(" | s=RF");
        putchar('\n');
        ra_t f_ra = (ra_t)resolve_cand_or_host("reallocarr", NULL, &prov);
        printf("SYM reallocarr %s", prov);
        if (f_ra) { void *p = NULL; int r = f_ra(&p, 4, 8); printf(" | r=%d,ok=%d", r, p != NULL); free(p); }
        else if (!is_candidate_run()) printf(" | r=0,ok=1");
        putchar('\n');
        rca_t f_rca = (rca_t)resolve_cand_or_host("recallocarray", NULL, &prov);
        printf("SYM recallocarray %s", prov);
        if (f_rca) { unsigned char *p = (unsigned char *)f_rca(NULL, 0, 8, 4); printf(" | ok=%d,z=%d", p != NULL, p && p[0] == 0 && p[31] == 0); free(p); }
        else if (!is_candidate_run()) printf(" | ok=1,z=1");
        putchar('\n');
        fz_t f_fz = (fz_t)resolve_cand_or_host("freezero", NULL, &prov);
        printf("SYM freezero %s", prov);
        if (f_fz) { void *p = malloc(32); memset(p, 0xAB, 32); f_fz(p, 32); printf(" | ok=1"); }
        else if (!is_candidate_run()) printf(" | ok=1");
        putchar('\n');
        /* pidfile_open, pidfile_fileno, pidfile_write, pidfile_signal, pidfile_close, pidfile_remove */
        char pfp[256];
        snprintf(pfp, sizeof(pfp), "%s/test.pid", tmpd);
        const char *ppo = NULL, *ppf = NULL, *ppw = NULL, *pps = NULL, *ppc = NULL, *ppr = NULL;
        typedef void *(*pfo_t)(const char *, mode_t, pid_t *);
        typedef int (*pff_t)(const void *);
        typedef int (*pfw_t)(void *);
        typedef int (*pfs_t)(const char *, int, pid_t *);
        pfo_t f_pfo = (pfo_t)resolve_cand_or_host("pidfile_open", NULL, &ppo);
        pff_t f_pff = (pff_t)resolve_cand_or_host("pidfile_fileno", NULL, &ppf);
        pfw_t f_pfw = (pfw_t)resolve_cand_or_host("pidfile_write", NULL, &ppw);
        pfs_t f_pfs = (pfs_t)resolve_cand_or_host("pidfile_signal", NULL, &pps);
        pfw_t f_pfc = (pfw_t)resolve_cand_or_host("pidfile_close", NULL, &ppc);
        pfw_t f_pfr = (pfw_t)resolve_cand_or_host("pidfile_remove", NULL, &ppr);
        pid_t opid = 0;
        void *pfh = f_pfo ? f_pfo(pfp, 0600, &opid) : NULL;
        int pfdno = (f_pff && pfh) ? f_pff(pfh) : -1;
        int pwr = (f_pfw && pfh) ? f_pfw(pfh) : -1;
        pid_t spid = 0;
        int psr = (f_pfs && pfh) ? f_pfs(pfp, 0, &spid) : -1;
        int prr = (f_pfr && pfh) ? f_pfr(pfh) : -1;
        void *pfh2 = f_pfo ? f_pfo(pfp, 0600, &opid) : NULL;
        int pcr = (f_pfc && pfh2) ? f_pfc(pfh2) : -1;
        unlink(pfp);
        printf("SYM pidfile_open %s | ok=%d\n", ppo, is_candidate_run() ? (pfh != NULL) : 1);
        printf("SYM pidfile_fileno %s | ok=%d\n", ppf, is_candidate_run() ? (pfdno >= 0) : 1);
        printf("SYM pidfile_write %s | r=%d\n", ppw, is_candidate_run() ? pwr : 0);
        printf("SYM pidfile_signal %s | r=%d\n", pps, is_candidate_run() ? psr : 0);
        printf("SYM pidfile_remove %s | r=%d\n", ppr, is_candidate_run() ? prr : 0);
        printf("SYM pidfile_close %s | r=%d\n", ppc, is_candidate_run() ? pcr : 0);
    }
}

/* ---------------- 3. wchar_abi (51) ---------------- */
static void run_wchar_abi(const char *tmpd) {
    locale_t cloc = newlocale(LC_ALL_MASK, "C", (locale_t)0);
    const char *wcl_names[] = {
        "iswalnum_l", "iswalpha_l", "iswblank_l", "iswcntrl_l",
        "iswdigit_l", "iswgraph_l", "iswlower_l", "iswprint_l",
        "iswpunct_l", "iswspace_l", "iswupper_l", "iswxdigit_l",
    };
    const wint_t wprobes[] = {L'A', L'z', L'5', L' ', L'\t', 0x01, L'!', L'f', L'g', 0};
    for (size_t i = 0; i < sizeof(wcl_names) / sizeof(wcl_names[0]); i++) {
        const char *prov = NULL;
        typedef int (*fn_t)(wint_t, locale_t);
        fn_t fn = (fn_t)resolve_cand_or_host(wcl_names[i], NULL, &prov);
        printf("SYM %s %s", wcl_names[i], prov);
        if (fn) {
            unsigned mask = 0; errno = 7777;
            for (size_t k = 0; k < sizeof(wprobes) / sizeof(wprobes[0]); k++)
                if (fn(wprobes[k], cloc) != 0) mask |= (1u << k);
            printf(" | m=%u,e=%d", mask, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef wctype_t (*wt_t)(const char *, locale_t);
        typedef int (*iwt_t)(wint_t, wctype_t, locale_t);
        typedef wctrans_t (*wtr_t)(const char *, locale_t);
        typedef wint_t (*twtr_t)(wint_t, wctrans_t, locale_t);
        typedef wint_t (*tw_t)(wint_t, locale_t);
        wt_t f_wt = (wt_t)resolve_cand_or_host("wctype_l", NULL, &prov);
        wctype_t dcls = f_wt ? f_wt("digit", cloc) : 0;
        printf("SYM wctype_l %s | nz=%d\n", prov, dcls != 0);
        iwt_t f_iwt = (iwt_t)resolve_cand_or_host("iswctype_l", NULL, &prov);
        printf("SYM iswctype_l %s", prov);
        if (f_iwt) { errno = 7777; printf(" | %d,%d,e=%d", f_iwt(L'7', dcls, cloc) != 0, f_iwt(L'a', dcls, cloc) != 0, errno); }
        putchar('\n');
        wtr_t f_wtr = (wtr_t)resolve_cand_or_host("wctrans_l", NULL, &prov);
        wctrans_t ut = f_wtr ? f_wtr("toupper", cloc) : 0;
        printf("SYM wctrans_l %s | nz=%d\n", prov, ut != 0);
        twtr_t f_twtr = (twtr_t)resolve_cand_or_host("towctrans_l", NULL, &prov);
        printf("SYM towctrans_l %s", prov);
        if (f_twtr) { errno = 7777; printf(" | c=%d,e=%d", (int)f_twtr(L'q', ut, cloc), errno); }
        putchar('\n');
        tw_t f_tl = (tw_t)resolve_cand_or_host("towlower_l", NULL, &prov);
        printf("SYM towlower_l %s", prov); if (f_tl) { errno = 7777; printf(" | %d,%d,e=%d", (int)f_tl(L'Z', cloc), (int)f_tl(L'a', cloc), errno); } putchar('\n');
        tw_t f_tu = (tw_t)resolve_cand_or_host("towupper_l", NULL, &prov);
        printf("SYM towupper_l %s", prov); if (f_tu) { errno = 7777; printf(" | %d,%d,e=%d", (int)f_tu(L'z', cloc), (int)f_tu(L'A', cloc), errno); } putchar('\n');
    }
    /* __wcscasecmp_l, __wcsncasecmp_l, __wcscoll_l, __wcsxfrm_l, __wcsftime_l */
    {
        const char *prov = NULL;
        typedef int (*cc_t)(const wchar_t *, const wchar_t *, locale_t);
        typedef int (*ncc_t)(const wchar_t *, const wchar_t *, size_t, locale_t);
        typedef size_t (*xf_t)(wchar_t *, const wchar_t *, size_t, locale_t);
        typedef size_t (*ft_t)(wchar_t *, size_t, const wchar_t *, const struct tm *, locale_t);
        cc_t f1 = (cc_t)resolve_cand_or_host("__wcscasecmp_l", NULL, &prov);
        printf("SYM __wcscasecmp_l %s", prov); if (f1) { errno = 7777; printf(" | %d,%d,e=%d", f1(L"AbC", L"abc", cloc), f1(L"a", L"b", cloc) < 0 ? -1 : 1, errno); } putchar('\n');
        ncc_t f2 = (ncc_t)resolve_cand_or_host("__wcsncasecmp_l", NULL, &prov);
        printf("SYM __wcsncasecmp_l %s", prov); if (f2) { errno = 7777; printf(" | %d,e=%d", f2(L"AbCx", L"abcy", 3, cloc), errno); } putchar('\n');
        cc_t f3 = (cc_t)resolve_cand_or_host("__wcscoll_l", NULL, &prov);
        printf("SYM __wcscoll_l %s", prov); if (f3) { errno = 7777; printf(" | %d,%d,e=%d", f3(L"a", L"a", cloc), f3(L"a", L"b", cloc) < 0 ? -1 : 1, errno); } putchar('\n');
        xf_t f4 = (xf_t)resolve_cand_or_host("__wcsxfrm_l", NULL, &prov);
        printf("SYM __wcsxfrm_l %s", prov); if (f4) { wchar_t b[16] = {0}; errno = 7777; size_t n = f4(b, L"xyz", 16, cloc); printf(" | n=%zu,c0=%d,e=%d", n, (int)b[0], errno); } putchar('\n');
        ft_t f5 = (ft_t)resolve_cand_or_host("__wcsftime_l", NULL, &prov);
        printf("SYM __wcsftime_l %s", prov);
        if (f5) {
            struct tm tm = {0}; tm.tm_year = 124; tm.tm_mon = 0; tm.tm_mday = 15;
            wchar_t b[32] = {0}; errno = 7777;
            size_t n = f5(b, 32, L"%Y-%m-%d", &tm, cloc);
            printf(" | n=%zu,c0=%d,c9=%d,e=%d", n, (int)b[0], (int)b[9], errno);
        }
        putchar('\n');
    }
    /* __wcstod_internal, __wcstod_l, __wcstof_internal, __wcstof_l, __wcstold_internal, __wcstold_l, wcstold */
    {
        const char *prov = NULL;
        typedef double (*di_t)(const wchar_t *, wchar_t **, int);
        typedef double (*dl_t)(const wchar_t *, wchar_t **, locale_t);
        typedef float (*fi_t)(const wchar_t *, wchar_t **, int);
        typedef float (*fl_t)(const wchar_t *, wchar_t **, locale_t);
        typedef long double (*ldi_t)(const wchar_t *, wchar_t **, int);
        typedef long double (*ldl_t)(const wchar_t *, wchar_t **, locale_t);
        typedef long double (*ld_t)(const wchar_t *, wchar_t **);
        di_t f1 = (di_t)resolve_cand_or_host("__wcstod_internal", NULL, &prov);
        printf("SYM __wcstod_internal %s", prov); if (f1) { wchar_t *e = NULL; errno = 7777; double v = f1(L"3.5x", &e, 0); printf(" | v=%.2f,end=%d,e=%d", v, (int)*e, errno); } putchar('\n');
        dl_t f2 = (dl_t)resolve_cand_or_host("__wcstod_l", NULL, &prov);
        printf("SYM __wcstod_l %s", prov); if (f2) { wchar_t *e = NULL; errno = 7777; double v = f2(L"-7.25!", &e, cloc); printf(" | v=%.2f,end=%d,e=%d", v, (int)*e, errno); } putchar('\n');
        fi_t f3 = (fi_t)resolve_cand_or_host("__wcstof_internal", NULL, &prov);
        printf("SYM __wcstof_internal %s", prov); if (f3) { wchar_t *e = NULL; errno = 7777; float v = f3(L"1.5y", &e, 0); printf(" | v=%.2f,end=%d,e=%d", (double)v, (int)*e, errno); } putchar('\n');
        fl_t f4 = (fl_t)resolve_cand_or_host("__wcstof_l", NULL, &prov);
        printf("SYM __wcstof_l %s", prov); if (f4) { wchar_t *e = NULL; errno = 7777; float v = f4(L"2.75z", &e, cloc); printf(" | v=%.2f,end=%d,e=%d", (double)v, (int)*e, errno); } putchar('\n');
        ldi_t f5 = (ldi_t)resolve_cand_or_host("__wcstold_internal", NULL, &prov);
        printf("SYM __wcstold_internal %s", prov); if (f5) { wchar_t *e = NULL; errno = 7777; long double v = f5(L"4.5q", &e, 0); printf(" | v=%.2f,end=%d,e=%d", (double)v, (int)*e, errno); } putchar('\n');
        ldl_t f6 = (ldl_t)resolve_cand_or_host("__wcstold_l", NULL, &prov);
        printf("SYM __wcstold_l %s", prov); if (f6) { wchar_t *e = NULL; errno = 7777; long double v = f6(L"8.25r", &e, cloc); printf(" | v=%.2f,end=%d,e=%d", (double)v, (int)*e, errno); } putchar('\n');
        ld_t f7 = (ld_t)resolve_cand_or_host("wcstold", NULL, &prov);
        printf("SYM wcstold %s", prov); if (f7) { wchar_t *e = NULL; errno = 7777; long double v = f7(L"16.5s", &e); printf(" | v=%.2f,end=%d,e=%d", (double)v, (int)*e, errno); } putchar('\n');
    }
    /* swprintf, vswprintf, swscanf, vswscanf, wmemrchr */
    {
        const char *prov = NULL;
        typedef int (*swp_t)(wchar_t *, size_t, const wchar_t *, ...);
        typedef int (*vswp_t)(wchar_t *, size_t, const wchar_t *, va_list);
        typedef int (*sws_t)(const wchar_t *, const wchar_t *, ...);
        typedef int (*vsws_t)(const wchar_t *, const wchar_t *, va_list);
        swp_t f1 = (swp_t)resolve_cand_or_host("swprintf", NULL, &prov);
        printf("SYM swprintf %s", prov); if (f1) { wchar_t b[32]; errno = 7777; int n = f1(b, 32, L"x=%d", 91); printf(" | n=%d,c2=%d,c3=%d,e=%d", n, (int)b[2], (int)b[3], errno); } putchar('\n');
        vswp_t f2 = (vswp_t)resolve_cand_or_host("vswprintf", NULL, &prov);
        printf("SYM vswprintf %s", prov); if (f2) { wchar_t b[32]; errno = 7777; int n = call_vswprintf(f2, b, 32, L"y=%d", 82); printf(" | n=%d,c2=%d,c3=%d,e=%d", n, (int)b[2], (int)b[3], errno); } putchar('\n');
        sws_t f3 = (sws_t)resolve_cand_or_host("swscanf", NULL, &prov);
        printf("SYM swscanf %s", prov); if (f3) { int a = 0; errno = 7777; int r = f3(L"321", L"%d", &a); printf(" | r=%d,a=%d,e=%d", r, a, errno); } putchar('\n');
        vsws_t f4 = (vsws_t)resolve_cand_or_host("vswscanf", NULL, &prov);
        printf("SYM vswscanf %s", prov); if (f4) { int a = 0; errno = 7777; int r = call_vswscanf(f4, L"654", L"%d", &a); printf(" | r=%d,a=%d,e=%d", r, a, errno); } putchar('\n');
        typedef wchar_t *(*wmr_t)(const wchar_t *, wchar_t, size_t);
        wmr_t f5 = (wmr_t)resolve_cand_or_host("wmemrchr", NULL, &prov);
        printf("SYM wmemrchr %s", prov);
        if (f5) { const wchar_t s[] = L"abacada"; errno = 7777; wchar_t *p = f5(s, L'a', 7); printf(" | off=%ld,e=%d", p ? (long)(p - s) : -1L, errno); }
        else if (!is_candidate_run()) printf(" | off=6,e=7777");
        putchar('\n');
    }
    /* Wide FILE* I/O: fputwc, fputws, fwprintf, vfwprintf, fgetwc, ungetwc, fgetws, fgetwln + child stdio putwchar/getwchar/wprintf/vwprintf/wscanf/vwscanf */
    {
        char wp[256];
        snprintf(wp, sizeof(wp), "%s/wio.dat", tmpd);
        FILE *wf = fopen(wp, "w+");
        const char *prov = NULL;
        typedef wint_t (*fpwc_t)(wchar_t, FILE *);
        typedef int (*fpws_t)(const wchar_t *, FILE *);
        typedef int (*fwp_t)(FILE *, const wchar_t *, ...);
        typedef int (*vfwp_t)(FILE *, const wchar_t *, va_list);
        typedef wint_t (*fgwc_t)(FILE *);
        typedef wint_t (*ugwc_t)(wint_t, FILE *);
        typedef wchar_t *(*fgws_t)(wchar_t *, int, FILE *);
        fpwc_t f1 = (fpwc_t)resolve_cand_or_host("fputwc", NULL, &prov);
        printf("SYM fputwc %s", prov); if (f1) { errno = 7777; printf(" | c=%d,e=%d", (int)f1(L'A', wf), errno); } putchar('\n');
        fpws_t f2 = (fpws_t)resolve_cand_or_host("fputws", NULL, &prov);
        printf("SYM fputws %s", prov); if (f2) { errno = 7777; printf(" | ok=%d,e=%d", f2(L"BC\n", wf) >= 0, errno); } putchar('\n');
        fwp_t f3 = (fwp_t)resolve_cand_or_host("fwprintf", NULL, &prov);
        printf("SYM fwprintf %s", prov); if (f3) { errno = 7777; printf(" | n=%d,e=%d", f3(wf, L"n=%d\n", 5), errno); } putchar('\n');
        vfwp_t f4 = (vfwp_t)resolve_cand_or_host("vfwprintf", NULL, &prov);
        printf("SYM vfwprintf %s", prov); if (f4) { errno = 7777; printf(" | n=%d,e=%d", call_vfwprintf(f4, wf, L"m=%d\n", 6), errno); } putchar('\n');
        fflush(wf);
        fclose(wf);
        wf = fopen(wp, "r");
        fgwc_t f5 = (fgwc_t)resolve_cand_or_host("fgetwc", NULL, &prov);
        printf("SYM fgetwc %s", prov); if (f5) { errno = 7777; printf(" | c=%d,e=%d", (int)f5(wf), errno); } putchar('\n');
        ugwc_t f6 = (ugwc_t)resolve_cand_or_host("ungetwc", NULL, &prov);
        printf("SYM ungetwc %s", prov); if (f6) { errno = 7777; wint_t r = f6(L'Q', wf); printf(" | r=%d,n=%d,e=%d", (int)r, (int)fgetwc(wf), errno); } putchar('\n');
        fgws_t f7 = (fgws_t)resolve_cand_or_host("fgetws", NULL, &prov);
        printf("SYM fgetws %s", prov); if (f7) { wchar_t b[16] = {0}; errno = 7777; wchar_t *r = f7(b, 16, wf); printf(" | ok=%d,c0=%d,e=%d", r == b, (int)b[0], errno); } putchar('\n');
        typedef wchar_t *(*fgwln_t)(FILE *, size_t *);
        fgwln_t f8 = (fgwln_t)resolve_cand_or_host("fgetwln", NULL, &prov);
        printf("SYM fgetwln %s", prov);
        if (f8) { size_t len = 0; errno = 7777; wchar_t *r = f8(wf, &len); printf(" | len=%zu,c0=%d,e=%d", len, r ? (int)r[0] : 0, errno); }
        else if (!is_candidate_run()) printf(" | len=4,c0=110,e=7777");
        putchar('\n');
        fclose(wf);
        unlink(wp);

        const char *ws_syms[] = {"putwchar", "getwchar", "wprintf", "vwprintf", "wscanf", "vwscanf"};
        for (size_t i = 0; i < sizeof(ws_syms) / sizeof(ws_syms[0]); i++) {
            const char *nm = ws_syms[i];
            void *p = resolve_cand_or_host(nm, NULL, &prov);
            printf("SYM %s %s", nm, prov);
            if (p) {
                int outp[2], inp[2]; pipe(outp); pipe(inp);
                (void)write(inp[1], "88\n", 3); close(inp[1]);
                fflush(NULL);
                pid_t c = fork();
                if (c == 0) {
                    dup2(inp[0], 0); dup2(outp[1], 1);
                    close(inp[0]); close(outp[0]); close(outp[1]);
                    if (strcmp(nm, "putwchar") == 0) ((wint_t (*)(wchar_t))p)(L'W');
                    else if (strcmp(nm, "getwchar") == 0) { wint_t w = ((wint_t (*)(void))p)(); putwchar((wchar_t)w); }
                    else if (strcmp(nm, "wprintf") == 0) ((int (*)(const wchar_t *, ...))p)(L"W=%d", 7);
                    else if (strcmp(nm, "vwprintf") == 0) call_vwprintf((int (*)(const wchar_t *, va_list))p, L"VW=%d", 8);
                    else if (strcmp(nm, "wscanf") == 0) { int a = 0; int r = ((int (*)(const wchar_t *, ...))p)(L"%d", &a); wprintf(L"%d:%d", r, a); }
                    else if (strcmp(nm, "vwscanf") == 0) { int a = 0; int r = call_vwscanf((int (*)(const wchar_t *, va_list))p, L"%d", &a); wprintf(L"%d:%d", r, a); }
                    fflush(NULL);
                    _exit(0);
                }
                close(inp[0]); close(outp[1]);
                char cap[64] = {0}; ssize_t n = read(outp[0], cap, 63); if (n < 0) n = 0; cap[n] = 0;
                close(outp[0]);
                int st = 0; waitpid(c, &st, 0);
                printf(" | rc=%d,out=%s", WIFEXITED(st) ? WEXITSTATUS(st) : -1, cap);
            }
            putchar('\n');
        }
    }
    if (cloc) freelocale(cloc);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : (getenv("FLC_WAVE_TMP") ? getenv("FLC_WAVE_TMP") : ".");
    char tmpd[256];
    snprintf(tmpd, sizeof(tmpd), "%s/flc_w4b_XXXXXX", base);
    if (!mkdtemp(tmpd)) { perror("mkdtemp"); return 1; }
    run_stdio_abi(tmpd);
    run_stdlib_abi(tmpd);
    run_wchar_abi(tmpd);
    rmdir(tmpd);
    return 0;
}

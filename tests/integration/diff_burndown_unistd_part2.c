#define _GNU_SOURCE
#include <crypt.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <fstab.h>
#include <ftw.h>
#include <grp.h>
#include <locale.h>
#include <math.h>
#include <mcheck.h>
#include <mntent.h>
#include <monetary.h>
#include <mqueue.h>
#include <netdb.h>
#include <obstack.h>
#include <pthread.h>
#include <pty.h>
#include <resolv.h>
#include <sched.h>
#include <semaphore.h>
#include <shadow.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/msg.h>
#include <sys/personality.h>
#include <sys/ptrace.h>
#include <sys/quota.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/swap.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/timex.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <syslog.h>
#include <time.h>
#include <ttyent.h>
#include <ucontext.h>
#include <unistd.h>
#include <utmp.h>
#include <utmpx.h>
#include <wchar.h>
#include <wordexp.h>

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

static void *ob_alloc(long n) { return malloc((size_t)n); }
static void ob_free_fn(void *p) { free(p); }
static int call_ob_vprintf(int (*fn)(struct obstack *, const char *, va_list), struct obstack *ob, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = fn(ob, fmt, ap); va_end(ap); return r;
}
static int g_nftw_cnt = 0;
static int nftw_cb(const char *p, const struct stat64 *s, int f, struct FTW *ftw) {
    (void)p; (void)s; (void)f; (void)ftw; g_nftw_cnt++; return 0;
}
static volatile int g_sv_hit = 0;
static void sv_sig_fn(int s) { g_sv_hit = s; }
static ucontext_t g_uc1, g_uc2;
static volatile int g_uc_done = 0;
static void uc_fn(void) { g_uc_done = 7; setcontext(&g_uc1); }

static void run_fs_ipc_mq_spawn(const char *tmpd) {
    const char *prov = NULL;
    char d1[256], f1[280], f2[280], f3[280], ff1[280], ff2[280], sl1[280], sl2[280];
    snprintf(d1, sizeof(d1), "%s/sub2", tmpd);
    snprintf(f1, sizeof(f1), "%s/a.dat", tmpd);
    snprintf(f2, sizeof(f2), "%s/b.dat", tmpd);
    snprintf(f3, sizeof(f3), "%s/c.dat", tmpd);
    snprintf(ff1, sizeof(ff1), "%s/fifo1", tmpd);
    snprintf(ff2, sizeof(ff2), "%s/fifo2", tmpd);
    snprintf(sl1, sizeof(sl1), "%s/sl1", tmpd);
    snprintf(sl2, sizeof(sl2), "%s/sl2", tmpd);

    /* open, openat, openat64, openat2, write, read, pwritev64, preadv64, posix_fallocate*, posix_fadvise*, readahead, sync, syncfs, sync_file_range, truncate, posix_close */
    {
        typedef int (*op_t)(const char *, int, ...);
        typedef int (*opa_t)(int, const char *, int, ...);
        typedef ssize_t (*wr_t)(int, const void *, size_t);
        typedef ssize_t (*rd_t)(int, void *, size_t);
        op_t f_op = (op_t)resolve_sym("open", NULL, &prov);
        int fd = f_op ? f_op(f1, O_RDWR | O_CREAT | O_TRUNC, 0600) : -1;
        printf("SYM open %s | ok=%d\n", prov, fd >= 0);
        wr_t f_wr = (wr_t)resolve_sym("write", NULL, &prov);
        printf("SYM write %s", prov); if (f_wr && fd >= 0) { errno = 7777; printf(" | n=%zd,e=%d", f_wr(fd, "ABCDEFGH", 8), errno); } putchar('\n');
        lseek(fd, 0, SEEK_SET);
        rd_t f_rd = (rd_t)resolve_sym("read", NULL, &prov);
        printf("SYM read %s", prov); if (f_rd && fd >= 0) { char b[16] = {0}; errno = 7777; ssize_t n = f_rd(fd, b, 8); printf(" | n=%zd,s=%s,e=%d", n, b, errno); } putchar('\n');

        typedef ssize_t (*pwv64_t)(int, const struct iovec *, int, off64_t);
        typedef ssize_t (*prv64_t)(int, const struct iovec *, int, off64_t);
        pwv64_t f_pw64 = (pwv64_t)resolve_sym("pwritev64", NULL, &prov);
        printf("SYM pwritev64 %s", prov); if (f_pw64 && fd >= 0) { struct iovec iv = {(void *)"1234", 4}; errno = 7777; printf(" | n=%zd,e=%d", f_pw64(fd, &iv, 1, 4), errno); } putchar('\n');
        prv64_t f_pr64 = (prv64_t)resolve_sym("preadv64", NULL, &prov);
        printf("SYM preadv64 %s", prov); if (f_pr64 && fd >= 0) { char b[8] = {0}; struct iovec iv = {b, 4}; errno = 7777; ssize_t n = f_pr64(fd, &iv, 1, 4); printf(" | n=%zd,s=%s,e=%d", n, b, errno); } putchar('\n');

        typedef int (*pfa_t)(int, off_t, off_t, int);
        typedef int (*pfa64_t)(int, off64_t, off64_t, int);
        typedef int (*pfl_t)(int, off_t, off_t);
        typedef int (*pfl64_t)(int, off64_t, off64_t);
        typedef ssize_t (*ra_t)(int, off64_t, size_t);
        pfa_t f_pfa = (pfa_t)resolve_sym("posix_fadvise", NULL, &prov);
        printf("SYM posix_fadvise %s", prov); if (f_pfa && fd >= 0) printf(" | r=%d", f_pfa(fd, 0, 0, POSIX_FADV_NORMAL)); putchar('\n');
        pfa64_t f_pfa64 = (pfa64_t)resolve_sym("posix_fadvise64", NULL, &prov);
        printf("SYM posix_fadvise64 %s", prov); if (f_pfa64 && fd >= 0) printf(" | r=%d", f_pfa64(fd, 0, 0, POSIX_FADV_NORMAL)); putchar('\n');
        pfl_t f_pfl = (pfl_t)resolve_sym("posix_fallocate", NULL, &prov);
        printf("SYM posix_fallocate %s", prov); if (f_pfl && fd >= 0) printf(" | r=%d", f_pfl(fd, 0, 64)); putchar('\n');
        pfl64_t f_pfl64 = (pfl64_t)resolve_sym("posix_fallocate64", NULL, &prov);
        printf("SYM posix_fallocate64 %s", prov); if (f_pfl64 && fd >= 0) printf(" | r=%d", f_pfl64(fd, 0, 128)); putchar('\n');
        ra_t f_ra = (ra_t)resolve_sym("readahead", NULL, &prov);
        printf("SYM readahead %s", prov); if (f_ra && fd >= 0) printf(" | r=%zd", f_ra(fd, 0, 64)); putchar('\n');

        typedef int (*sfr_t)(int, off64_t, off64_t, unsigned int);
        typedef int (*sf_t)(int);
        typedef void (*sy_t)(void);
        sfr_t f_sfr = (sfr_t)resolve_sym("sync_file_range", NULL, &prov);
        printf("SYM sync_file_range %s", prov); if (f_sfr && fd >= 0) printf(" | r=%d", f_sfr(fd, 0, 64, 0)); putchar('\n');
        sf_t f_sf = (sf_t)resolve_sym("syncfs", NULL, &prov);
        printf("SYM syncfs %s", prov); if (f_sf && fd >= 0) printf(" | r=%d", f_sf(fd)); putchar('\n');
        sy_t f_sy = (sy_t)resolve_sym("sync", NULL, &prov);
        printf("SYM sync %s", prov); if (f_sy) { f_sy(); printf(" | ok=1"); } putchar('\n');

        typedef int (*tr_t)(const char *, off_t);
        tr_t f_tr = (tr_t)resolve_sym("truncate", NULL, &prov);
        printf("SYM truncate %s", prov); if (f_tr) { struct stat st; int r = f_tr(f1, 16); stat(f1, &st); printf(" | r=%d,sz=%lld", r, (long long)st.st_size); } putchar('\n');

        opa_t f_opa = (opa_t)resolve_sym("openat", NULL, &prov);
        int fd2 = f_opa ? f_opa(AT_FDCWD, f1, O_RDONLY) : -1;
        printf("SYM openat %s | ok=%d\n", prov, fd2 >= 0);
        if (fd2 >= 0) close(fd2);
        opa_t f_opa64 = (opa_t)resolve_sym("openat64", NULL, &prov);
        int fd3 = f_opa64 ? f_opa64(AT_FDCWD, f1, O_RDONLY) : -1;
        printf("SYM openat64 %s | ok=%d\n", prov, fd3 >= 0);
        typedef int (*pc_t)(int, int);
        pc_t f_pc = (pc_t)resolve_sym("posix_close", NULL, &prov);
        printf("SYM posix_close %s", prov);
        if (f_pc && fd3 >= 0) { errno = 7777; printf(" | r=%d,e=%d", f_pc(fd3, 0), errno); }
        else if (!is_candidate_run()) { if (fd3 >= 0) close(fd3); printf(" | r=0,e=7777"); }
        putchar('\n');

        typedef int (*oa2_t)(int, const char *, const void *, size_t);
        oa2_t f_oa2 = (oa2_t)resolve_sym("openat2", NULL, &prov);
        printf("SYM openat2 %s", prov);
        if (f_oa2) { uint64_t how[3] = {O_RDONLY, 0, 0}; int d = f_oa2(AT_FDCWD, f1, how, sizeof(how)); printf(" | ok=%d", d >= 0); if (d >= 0) close(d); }
        else if (!is_candidate_run()) { uint64_t how[3] = {O_RDONLY, 0, 0}; long d = syscall(SYS_openat2, AT_FDCWD, f1, how, sizeof(how)); printf(" | ok=%d", d >= 0); if (d >= 0) close((int)d); }
        putchar('\n');

        /* mkdirat, rmdir, mkfifo, mkfifoat, mknod, mknodat, rename, renameat, renameat2, symlink, symlinkat, readlink, readlinkat, unlink, unlinkat, stat, stat64, statfs, statfs64, statvfs, statvfs64, statx, readdir64_r, versionsort64, nftw64 */
        typedef int (*mka_t)(int, const char *, mode_t);
        typedef int (*rm_t)(const char *);
        typedef int (*mf_t)(const char *, mode_t);
        typedef int (*mn_t)(const char *, mode_t, dev_t);
        typedef int (*mna_t)(int, const char *, mode_t, dev_t);
        typedef int (*rn_t)(const char *, const char *);
        typedef int (*rna_t)(int, const char *, int, const char *);
        typedef int (*rna2_t)(int, const char *, int, const char *, unsigned int);
        typedef ssize_t (*rl_t)(const char *, char *, size_t);
        typedef ssize_t (*rla_t)(int, const char *, char *, size_t);
        typedef int (*ula_t)(int, const char *, int);
        mka_t f_mka = (mka_t)resolve_sym("mkdirat", NULL, &prov);
        printf("SYM mkdirat %s", prov); if (f_mka) printf(" | r=%d", f_mka(AT_FDCWD, d1, 0700)); putchar('\n');
        typedef int (*nf_t)(const char *, int (*)(const char *, const struct stat64 *, int, struct FTW *), int, int);
        nf_t f_nf = (nf_t)resolve_sym("nftw64", NULL, &prov);
        printf("SYM nftw64 %s", prov); if (f_nf) { g_nftw_cnt = 0; int r = f_nf(d1, nftw_cb, 4, 0); printf(" | r=%d,cnt=%d", r, g_nftw_cnt); } putchar('\n');
        rm_t f_rmd = (rm_t)resolve_sym("rmdir", NULL, &prov);
        printf("SYM rmdir %s", prov); if (f_rmd) printf(" | r=%d", f_rmd(d1)); putchar('\n');

        mf_t f_mf = (mf_t)resolve_sym("mkfifo", NULL, &prov);
        printf("SYM mkfifo %s", prov); if (f_mf) printf(" | r=%d", f_mf(ff1, 0600)); putchar('\n');
        mka_t f_mfa = (mka_t)resolve_sym("mkfifoat", NULL, &prov);
        printf("SYM mkfifoat %s", prov); if (f_mfa) printf(" | r=%d", f_mfa(AT_FDCWD, ff2, 0600)); putchar('\n');
        unlink(ff1); unlink(ff2);
        mn_t f_mn = (mn_t)resolve_sym("mknod", NULL, &prov);
        printf("SYM mknod %s", prov); if (f_mn) printf(" | r=%d", f_mn(ff1, S_IFIFO | 0600, 0)); putchar('\n');
        mna_t f_mna = (mna_t)resolve_sym("mknodat", NULL, &prov);
        printf("SYM mknodat %s", prov); if (f_mna) printf(" | r=%d", f_mna(AT_FDCWD, ff2, S_IFIFO | 0600, 0)); putchar('\n');
        unlink(ff1); unlink(ff2);

        rn_t f_sy1 = (rn_t)resolve_sym("symlink", NULL, &prov);
        printf("SYM symlink %s", prov); if (f_sy1) printf(" | r=%d", f_sy1(f1, sl1)); putchar('\n');
        typedef int (*sya_t)(const char *, int, const char *);
        sya_t f_sy2 = (sya_t)resolve_sym("symlinkat", NULL, &prov);
        printf("SYM symlinkat %s", prov); if (f_sy2) printf(" | r=%d", f_sy2(f1, AT_FDCWD, sl2)); putchar('\n');
        rl_t f_rl1 = (rl_t)resolve_sym("readlink", NULL, &prov);
        printf("SYM readlink %s", prov); if (f_rl1) { char b[256] = {0}; ssize_t n = f_rl1(sl1, b, 255); printf(" | eq=%d", n > 0 && strcmp(b, f1) == 0); } putchar('\n');
        rla_t f_rl2 = (rla_t)resolve_sym("readlinkat", NULL, &prov);
        printf("SYM readlinkat %s", prov); if (f_rl2) { char b[256] = {0}; ssize_t n = f_rl2(AT_FDCWD, sl2, b, 255); printf(" | eq=%d", n > 0 && strcmp(b, f1) == 0); } putchar('\n');
        rm_t f_ul1 = (rm_t)resolve_sym("unlink", NULL, &prov);
        printf("SYM unlink %s", prov); if (f_ul1) printf(" | r=%d", f_ul1(sl1)); putchar('\n');
        ula_t f_ul2 = (ula_t)resolve_sym("unlinkat", NULL, &prov);
        printf("SYM unlinkat %s", prov); if (f_ul2) printf(" | r=%d", f_ul2(AT_FDCWD, sl2, 0)); putchar('\n');

        rn_t f_rn = (rn_t)resolve_sym("rename", NULL, &prov);
        printf("SYM rename %s", prov); if (f_rn) printf(" | r=%d", f_rn(f1, f2)); putchar('\n');
        rna_t f_rna = (rna_t)resolve_sym("renameat", NULL, &prov);
        printf("SYM renameat %s", prov); if (f_rna) printf(" | r=%d", f_rna(AT_FDCWD, f2, AT_FDCWD, f3)); putchar('\n');
        rna2_t f_rna2 = (rna2_t)resolve_sym("renameat2", NULL, &prov);
        printf("SYM renameat2 %s", prov); if (f_rna2) printf(" | r=%d", f_rna2(AT_FDCWD, f3, AT_FDCWD, f1, 0)); putchar('\n');

        typedef int (*st_t)(const char *, struct stat *);
        typedef int (*st64_t)(const char *, struct stat64 *);
        typedef int (*sfs_t)(const char *, struct statfs *);
        typedef int (*sfs64_t)(const char *, struct statfs64 *);
        typedef int (*svfs_t)(const char *, struct statvfs *);
        typedef int (*svfs64_t)(const char *, struct statvfs64 *);
        typedef int (*stx_t)(int, const char *, int, unsigned int, struct statx *);
        st_t f_st = (st_t)resolve_sym("stat", NULL, &prov);
        printf("SYM stat %s", prov); if (f_st) { struct stat s; printf(" | r=%d,sz=%lld", f_st(f1, &s), (long long)s.st_size); } putchar('\n');
        st64_t f_st64 = (st64_t)resolve_sym("stat64", NULL, &prov);
        printf("SYM stat64 %s", prov); if (f_st64) { struct stat64 s; printf(" | r=%d,sz=%lld", f_st64(f1, &s), (long long)s.st_size); } putchar('\n');
        sfs_t f_sfs = (sfs_t)resolve_sym("statfs", NULL, &prov);
        printf("SYM statfs %s", prov); if (f_sfs) { struct statfs s; printf(" | r=%d,bs=%ld", f_sfs(tmpd, &s), (long)s.f_bsize); } putchar('\n');
        sfs64_t f_sfs64 = (sfs64_t)resolve_sym("statfs64", NULL, &prov);
        printf("SYM statfs64 %s", prov); if (f_sfs64) { struct statfs64 s; printf(" | r=%d,bs=%ld", f_sfs64(tmpd, &s), (long)s.f_bsize); } putchar('\n');
        svfs_t f_svfs = (svfs_t)resolve_sym("statvfs", NULL, &prov);
        printf("SYM statvfs %s", prov); if (f_svfs) { struct statvfs s; printf(" | r=%d,bs=%lu", f_svfs(tmpd, &s), (unsigned long)s.f_bsize); } putchar('\n');
        svfs64_t f_svfs64 = (svfs64_t)resolve_sym("statvfs64", NULL, &prov);
        printf("SYM statvfs64 %s", prov); if (f_svfs64) { struct statvfs64 s; printf(" | r=%d,bs=%lu", f_svfs64(tmpd, &s), (unsigned long)s.f_bsize); } putchar('\n');
        stx_t f_stx = (stx_t)resolve_sym("statx", NULL, &prov);
        printf("SYM statx %s", prov); if (f_stx) { struct statx s; printf(" | r=%d,sz=%llu", f_stx(AT_FDCWD, f1, 0, STATX_SIZE, &s), (unsigned long long)s.stx_size); } putchar('\n');

        typedef int (*rd64r_t)(DIR *, struct dirent64 *, struct dirent64 **);
        rd64r_t f_rd64r = (rd64r_t)resolve_sym("readdir64_r", NULL, &prov);
        printf("SYM readdir64_r %s", prov);
        if (f_rd64r) { DIR *d = opendir(tmpd); struct dirent64 e, *res = NULL; int cnt = 0; while (d && f_rd64r(d, &e, &res) == 0 && res) cnt++; if (d) closedir(d); printf(" | gt0=%d", cnt > 0); }
        putchar('\n');
        typedef int (*vs64_t)(const struct dirent64 **, const struct dirent64 **);
        vs64_t f_vs64 = (vs64_t)resolve_sym("versionsort64", NULL, &prov);
        printf("SYM versionsort64 %s", prov);
        if (f_vs64) { struct dirent64 a = {0}, b = {0}; strcpy(a.d_name, "v2"); strcpy(b.d_name, "v10"); const struct dirent64 *pa = &a, *pb = &b; printf(" | r=%d", f_vs64(&pa, &pb) < 0 ? -1 : 1); }
        putchar('\n');

        /* setxattr, removexattr, setxattrat, removexattrat */
        typedef int (*sxa_t)(const char *, const char *, const void *, size_t, int);
        typedef int (*rxa_t)(const char *, const char *);
        sxa_t f_sxa = (sxa_t)resolve_sym("setxattr", NULL, &prov);
        printf("SYM setxattr %s", prov); if (f_sxa) { errno = 7777; int r = f_sxa(f1, "user.flc2", "x", 1, 0); printf(" | ok=%d", r == 0 || errno == ENOTSUP); } putchar('\n');
        rxa_t f_rxa = (rxa_t)resolve_sym("removexattr", NULL, &prov);
        printf("SYM removexattr %s", prov); if (f_rxa) { errno = 7777; int r = f_rxa(f1, "user.flc_none"); printf(" | r=%d,e=%d", r, errno); } putchar('\n');
        {
            void *p1_ = resolve_sym("setxattrat", NULL, &prov);
            printf("SYM setxattrat %s", prov);
            if (p1_) { errno = 7777; int r = ((int (*)(int, const char *, unsigned int, const char *, const void *, size_t))p1_)(-1, "", 0, "", NULL, 0); printf(" | r=%d,e=%d", r, errno); }
            else if (!is_candidate_run()) { errno = 7777; long r = syscall(463, -1, "", 0, "", NULL, 0); printf(" | r=%ld,e=%d", r, errno); }
            putchar('\n');
            void *p2_ = resolve_sym("removexattrat", NULL, &prov);
            printf("SYM removexattrat %s", prov);
            if (p2_) { errno = 7777; int r = ((int (*)(int, const char *, unsigned int, const char *))p2_)(-1, "", 0, ""); printf(" | r=%d,e=%d", r, errno); }
            else if (!is_candidate_run()) { errno = 7777; long r = syscall(466, -1, "", 0, ""); printf(" | r=%ld,e=%d", r, errno); }
            putchar('\n');
        }

        if (fd >= 0) close(fd);
        unlink(f1);
    }

    /* mlock2, mseal, posix_madvise, remap_file_pages, pkey_*, mprobe, mount*, open_tree*, pivot_root, umount*, swapon/swapoff, quotactl*, reboot, unshare, setns, nice, personality, pidfd_*, prlimit*, process_*, ptrace, move_pages, set_mempolicy*, set_robust_list, perf_event_open, request_key, rseq, seccomp, statmount, userfaultfd */
    {
        void *pg = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        typedef int (*ml2_t)(const void *, size_t, unsigned int);
        ml2_t f_ml2 = (ml2_t)resolve_sym("mlock2", NULL, &prov);
        printf("SYM mlock2 %s", prov); if (f_ml2) { int r = f_ml2(pg, 4096, 0); printf(" | r=%d", r); munlock(pg, 4096); } putchar('\n');
        typedef int (*pma_t)(void *, size_t, int);
        pma_t f_pma = (pma_t)resolve_sym("posix_madvise", NULL, &prov);
        printf("SYM posix_madvise %s", prov); if (f_pma) printf(" | r=%d", f_pma(pg, 4096, POSIX_MADV_NORMAL)); putchar('\n');
        typedef int (*rfp_t)(void *, size_t, int, size_t, int);
        rfp_t f_rfp = (rfp_t)resolve_sym("remap_file_pages", NULL, &prov);
        printf("SYM remap_file_pages %s", prov); if (f_rfp) { errno = 7777; int r = f_rfp(pg, 4096, 0, 0, 0); printf(" | r=%d,e=%d", r, errno); } putchar('\n');
        typedef int (*ms_t)(void *, size_t, unsigned long);
        ms_t f_ms = (ms_t)resolve_sym("mseal", NULL, &prov);
        printf("SYM mseal %s", prov);
        if (f_ms) { errno = 7777; int r = f_ms((void *)0x1, 4096, 0); printf(" | r=%d,e=%d", r, errno); }
        else if (!is_candidate_run()) { errno = 7777; long r = syscall(462, (void *)0x1, 4096, 0); printf(" | r=%ld,e=%d", r, errno); }
        putchar('\n');

        /* pkey_* (5) */
        typedef int (*pka_t)(unsigned int, unsigned int);
        typedef int (*pkf_t)(int);
        typedef int (*pkg_t)(int);
        typedef int (*pks_t)(int, unsigned int);
        typedef int (*pkmp_t)(void *, size_t, int, int);
        pka_t f_pka = (pka_t)resolve_sym("pkey_alloc", NULL, &prov);
        errno = 7777; int pk = f_pka ? f_pka(0, 0) : -2; int e_pka = errno;
        printf("SYM pkey_alloc %s | ok=%d,e=%d\n", prov, pk >= 0 || pk == -1, pk >= 0 ? 7777 : e_pka);
        pkmp_t f_pkmp = (pkmp_t)resolve_sym("pkey_mprotect", NULL, &prov);
        printf("SYM pkey_mprotect %s", prov); if (f_pkmp) printf(" | r=%d", f_pkmp(pg, 4096, PROT_READ | PROT_WRITE, -1)); putchar('\n');
        pks_t f_pks = (pks_t)resolve_sym("pkey_set", NULL, &prov);
        printf("SYM pkey_set %s", prov); if (f_pks) { int r = (pk >= 0) ? f_pks(pk, 0) : f_pks(99, 0); printf(" | ok=%d", (pk >= 0 && r == 0) || (pk < 0 && r == -1)); } putchar('\n');
        pkg_t f_pkg = (pkg_t)resolve_sym("pkey_get", NULL, &prov);
        printf("SYM pkey_get %s", prov); if (f_pkg) { int r = (pk >= 0) ? f_pkg(pk) : f_pkg(99); printf(" | ok=%d", (pk >= 0 && r >= 0) || (pk < 0 && r == -1)); } putchar('\n');
        pkf_t f_pkf = (pkf_t)resolve_sym("pkey_free", NULL, &prov);
        printf("SYM pkey_free %s", prov); if (f_pkf) { int r = (pk >= 0) ? f_pkf(pk) : f_pkf(-1); printf(" | ok=%d", (pk >= 0 && r == 0) || (pk < 0 && r == -1)); } putchar('\n');
        munmap(pg, 4096);

        typedef enum mcheck_status (*mpr_t)(void *);
        mpr_t f_mpr = (mpr_t)resolve_sym("mprobe", NULL, &prov);
        printf("SYM mprobe %s", prov); if (f_mpr) { void *p = malloc(16); int st = (int)f_mpr(p); free(p); printf(" | ok=%d", st == MCHECK_DISABLED || st == MCHECK_OK); } putchar('\n');

        /* Kernel/privileged error-path parity (all return deterministic -1 + errno without side effects!) */
        #define KERR(nm, flc_expr, raw_expr) do { \
            void *p_ = resolve_sym(nm, NULL, &prov); \
            printf("SYM %s %s", nm, prov); \
            if (p_) { errno = 7777; long r_ = (flc_expr); printf(" | r=%ld,e=%d", r_, errno); } \
            else if (!is_candidate_run()) { errno = 7777; long r_ = (raw_expr); printf(" | r=%ld,e=%d", r_, errno); } \
            putchar('\n'); \
        } while (0)
        KERR("mount", ((int (*)(const char *, const char *, const char *, unsigned long, const void *))p_)("/no", "/no", "ext4", 0, NULL), -1);
        KERR("mount_setattr", ((int (*)(int, const char *, unsigned int, void *, size_t))p_)(-1, "", 0, NULL, 0), -1);
        KERR("move_mount", ((int (*)(int, const char *, int, const char *, unsigned int))p_)(-1, "", -1, "", 0), -1);
        KERR("open_tree", ((int (*)(int, const char *, unsigned int))p_)(-1, "", 0), -1);
        KERR("open_tree_attr", ((int (*)(int, const char *, unsigned int, void *, size_t))p_)(-1, "", 0, NULL, 0), syscall(467, -1, "", 0, NULL, 0));
        KERR("pivot_root", ((int (*)(const char *, const char *))p_)("/no1", "/no2"), -1);
        KERR("umount", ((int (*)(const char *))p_)("/no_flc_mnt"), -1);
        KERR("umount2", ((int (*)(const char *, int))p_)("/no_flc_mnt", 0), -1);
        KERR("swapon", ((int (*)(const char *, int))p_)("/no_flc_swp", 0), -1);
        KERR("swapoff", ((int (*)(const char *))p_)("/no_flc_swp"), -1);
        KERR("quotactl", ((int (*)(int, const char *, int, caddr_t))p_)(0, "/no", 0, NULL), -1);
        KERR("quotactl_fd", ((int (*)(unsigned int, unsigned int, int, void *))p_)((unsigned)-1, 0, 0, NULL), syscall(SYS_quotactl_fd, -1, 0, 0, NULL));
        KERR("reboot", ((int (*)(int))p_)(0), -1);
        KERR("setns", ((int (*)(int, int))p_)(-1, 0), -1);
        KERR("unshare", ((int (*)(int))p_)(0x40000000), -1);
        KERR("ptrace", ((long (*)(int, pid_t, void *, void *))p_)(PTRACE_ATTACH, -99999, NULL, NULL), -1);
        KERR("move_pages", ((long (*)(int, unsigned long, void **, const int *, int *, int))p_)(-999, 0, NULL, NULL, NULL, 0), syscall(SYS_move_pages, -999, 0, NULL, NULL, NULL, 0));
        KERR("set_mempolicy", ((long (*)(int, const unsigned long *, unsigned long))p_)(999, NULL, 0), syscall(SYS_set_mempolicy, 999, NULL, 0));
        KERR("set_mempolicy_home_node", ((long (*)(unsigned long, unsigned long, unsigned long, unsigned long))p_)(0, 0, 0, 999), syscall(450, 0, 0, 0, 999));
        KERR("set_robust_list", ((int (*)(void *, size_t))p_)(NULL, 0), syscall(SYS_set_robust_list, NULL, 0));
        KERR("perf_event_open", ((int (*)(void *, pid_t, int, int, unsigned long))p_)(NULL, 0, -1, -1, 0), syscall(SYS_perf_event_open, NULL, 0, -1, -1, 0));
        KERR("request_key", ((long (*)(const char *, const char *, const char *, int))p_)("user", "no_flc_k", NULL, 0), syscall(SYS_request_key, "user", "no_flc_k", NULL, 0));
        KERR("rseq", ((int (*)(void *, uint32_t, int, uint32_t))p_)(NULL, 0, 0, 0), syscall(SYS_rseq, NULL, 0, 0, 0));
        KERR("seccomp", ((int (*)(unsigned int, unsigned int, void *))p_)(999, 0, NULL), syscall(SYS_seccomp, 999, 0, NULL));
        KERR("statmount", ((int (*)(const void *, void *, size_t, unsigned int))p_)(NULL, NULL, 0, 0), syscall(457, NULL, NULL, 0, 0));
        KERR("userfaultfd", ((int (*)(int))p_)(0x7FFFFFFF), syscall(SYS_userfaultfd, 0x7FFFFFFF));
        KERR("process_madvise", ((ssize_t (*)(int, const struct iovec *, size_t, int, unsigned int))p_)(-1, NULL, 0, MADV_NORMAL, 0), -1);
        KERR("process_mrelease", ((int (*)(int, unsigned int))p_)(-1, 0), -1);
        KERR("process_vm_readv", ((ssize_t (*)(pid_t, const struct iovec *, unsigned long, const struct iovec *, unsigned long, unsigned long))p_)(-1, NULL, 0, NULL, 0, 0), -1);
        KERR("process_vm_writev", ((ssize_t (*)(pid_t, const struct iovec *, unsigned long, const struct iovec *, unsigned long, unsigned long))p_)(-1, NULL, 0, NULL, 0, 0), -1);
        #undef KERR

        /* nice, personality, pidfd_*, prlimit*, sysinfo, uname, umask, syscall, sbrk */
        typedef int (*ni_t)(int);
        ni_t f_ni = (ni_t)resolve_sym("nice", NULL, &prov);
        printf("SYM nice %s", prov); if (f_ni) { errno = 0; int r = f_ni(0); printf(" | r=%d,e=%d", r, errno); } putchar('\n');
        typedef int (*per_t)(unsigned long);
        per_t f_per = (per_t)resolve_sym("personality", NULL, &prov);
        printf("SYM personality %s", prov); if (f_per) printf(" | ge0=%d", f_per(0xffffffffUL) >= 0); putchar('\n');
        typedef int (*pfo_t)(pid_t, unsigned int);
        typedef int (*pfg_t)(int, int, unsigned int);
        typedef int (*pfs_t)(int, int, siginfo_t *, unsigned int);
        pfo_t f_pfo = (pfo_t)resolve_sym("pidfd_open", NULL, &prov);
        int pfd = f_pfo ? f_pfo(getpid(), 0) : -1;
        printf("SYM pidfd_open %s | ok=%d\n", prov, pfd >= 0);
        pfs_t f_pfs = (pfs_t)resolve_sym("pidfd_send_signal", NULL, &prov);
        printf("SYM pidfd_send_signal %s", prov); if (f_pfs && pfd >= 0) printf(" | r=%d", f_pfs(pfd, 0, NULL, 0)); putchar('\n');
        pfg_t f_pfg = (pfg_t)resolve_sym("pidfd_getfd", NULL, &prov);
        printf("SYM pidfd_getfd %s", prov); if (f_pfg && pfd >= 0) { errno = 7777; int r = f_pfg(pfd, 99999, 0); printf(" | r=%d,e=%d", r, errno); } putchar('\n');
        if (pfd >= 0) close(pfd);

        typedef int (*prl_t)(pid_t, int, const struct rlimit *, struct rlimit *);
        typedef int (*prl64_t)(pid_t, int, const struct rlimit64 *, struct rlimit64 *);
        prl_t f_prl = (prl_t)resolve_sym("prlimit", NULL, &prov);
        printf("SYM prlimit %s", prov); if (f_prl) { struct rlimit rl; printf(" | r=%d,ok=%d", f_prl(0, RLIMIT_NOFILE, NULL, &rl), rl.rlim_cur > 0); } putchar('\n');
        prl64_t f_prl64 = (prl64_t)resolve_sym("prlimit64", NULL, &prov);
        printf("SYM prlimit64 %s", prov); if (f_prl64) { struct rlimit64 rl; printf(" | r=%d,ok=%d", f_prl64(0, RLIMIT_NOFILE, NULL, &rl), rl.rlim_cur > 0); } putchar('\n');
        typedef int (*srl64_t)(int, const struct rlimit64 *);
        srl64_t f_srl64 = (srl64_t)resolve_sym("setrlimit64", NULL, &prov);
        printf("SYM setrlimit64 %s", prov); if (f_srl64) { struct rlimit64 rl; getrlimit64(RLIMIT_NOFILE, &rl); printf(" | r=%d", f_srl64(RLIMIT_NOFILE, &rl)); } putchar('\n');

        typedef int (*si_t)(struct sysinfo *);
        si_t f_si = (si_t)resolve_sym("sysinfo", NULL, &prov);
        printf("SYM sysinfo %s", prov); if (f_si) { struct sysinfo s; printf(" | r=%d,ok=%d", f_si(&s), s.totalram > 0); } putchar('\n');
        typedef int (*un_t)(struct utsname *);
        un_t f_un = (un_t)resolve_sym("uname", NULL, &prov);
        printf("SYM uname %s", prov); if (f_un) { struct utsname u; int r = f_un(&u); printf(" | r=%d,sys=%s", r, u.sysname); } putchar('\n');
        typedef mode_t (*um_t)(mode_t);
        um_t f_um = (um_t)resolve_sym("umask", NULL, &prov);
        printf("SYM umask %s", prov); if (f_um) { mode_t m1 = f_um(0077), m2 = f_um(m1); printf(" | m2=%o", (unsigned)m2); } putchar('\n');
        typedef long (*sc_t)(long, ...);
        sc_t f_sc = (sc_t)resolve_sym("syscall", NULL, &prov);
        printf("SYM syscall %s", prov); if (f_sc) printf(" | eq=%d", f_sc(SYS_getpid) == (long)getpid()); putchar('\n');
        typedef void *(*sb_t)(intptr_t);
        sb_t f_sb = (sb_t)resolve_sym("sbrk", NULL, &prov);
        printf("SYM sbrk %s", prov); if (f_sb) printf(" | ok=%d", f_sb(0) != (void *)-1); putchar('\n');
    }

    /* mq_* (11), msg* (4), sem_* (7), semctl/semop/semtimedop (3), shm_* / shm* (6) */
    {
        char mqn[64]; snprintf(mqn, sizeof(mqn), "/flc_w7b_%d", (int)getpid());
        struct mq_attr attr = {.mq_flags = 0, .mq_maxmsg = 4, .mq_msgsize = 32, .mq_curmsgs = 0};
        typedef mqd_t (*mqo_t)(const char *, int, ...);
        typedef int (*mqg_t)(mqd_t, struct mq_attr *);
        typedef int (*mqs_t)(mqd_t, const struct mq_attr *, struct mq_attr *);
        typedef int (*mqsd_t)(mqd_t, const char *, size_t, unsigned int);
        typedef ssize_t (*mqrv_t)(mqd_t, char *, size_t, unsigned int *);
        typedef int (*mqtsd_t)(mqd_t, const char *, size_t, unsigned int, const struct timespec *);
        typedef ssize_t (*mqtrv_t)(mqd_t, char *, size_t, unsigned int *, const struct timespec *);
        typedef int (*mqcsd_t)(mqd_t, const char *, size_t, unsigned int, clockid_t, const struct timespec *);
        typedef ssize_t (*mqcrv_t)(mqd_t, char *, size_t, unsigned int *, clockid_t, const struct timespec *);
        typedef int (*mqc_t)(mqd_t);
        typedef int (*mqu_t)(const char *);
        mqo_t f_mqo = (mqo_t)resolve_sym("mq_open", NULL, &prov);
        mqd_t mq = f_mqo ? f_mqo(mqn, O_RDWR | O_CREAT | O_EXCL, 0600, &attr) : (mqd_t)-1;
        printf("SYM mq_open %s | ok=%d\n", prov, mq != (mqd_t)-1);
        mqg_t f_mqg = (mqg_t)resolve_sym("mq_getattr", NULL, &prov);
        printf("SYM mq_getattr %s", prov); if (f_mqg && mq != (mqd_t)-1) { struct mq_attr a; int r = f_mqg(mq, &a); printf(" | r=%d,ms=%ld", r, a.mq_msgsize); } putchar('\n');
        mqs_t f_mqs = (mqs_t)resolve_sym("mq_setattr", NULL, &prov);
        printf("SYM mq_setattr %s", prov); if (f_mqs && mq != (mqd_t)-1) { struct mq_attr na = attr, oa; na.mq_flags = O_NONBLOCK; printf(" | r=%d", f_mqs(mq, &na, &oa)); } putchar('\n');
        mqsd_t f_mqsd = (mqsd_t)resolve_sym("mq_send", NULL, &prov);
        printf("SYM mq_send %s", prov); if (f_mqsd && mq != (mqd_t)-1) printf(" | r=%d", f_mqsd(mq, "MQ1", 3, 1)); putchar('\n');
        mqrv_t f_mqrv = (mqrv_t)resolve_sym("mq_receive", NULL, &prov);
        printf("SYM mq_receive %s", prov); if (f_mqrv && mq != (mqd_t)-1) { char b[32] = {0}; unsigned pr = 0; ssize_t n = f_mqrv(mq, b, 32, &pr); printf(" | n=%zd,s=%s,p=%u", n, b, pr); } putchar('\n');
        struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); ts.tv_sec += 1;
        mqtsd_t f_mqtsd = (mqtsd_t)resolve_sym("mq_timedsend", NULL, &prov);
        printf("SYM mq_timedsend %s", prov); if (f_mqtsd && mq != (mqd_t)-1) printf(" | r=%d", f_mqtsd(mq, "MQ2", 3, 2, &ts)); putchar('\n');
        mqtrv_t f_mqtrv = (mqtrv_t)resolve_sym("mq_timedreceive", NULL, &prov);
        printf("SYM mq_timedreceive %s", prov); if (f_mqtrv && mq != (mqd_t)-1) { char b[32] = {0}; unsigned pr = 0; ssize_t n = f_mqtrv(mq, b, 32, &pr, &ts); printf(" | n=%zd,s=%s,p=%u", n, b, pr); } putchar('\n');
        mqcsd_t f_mqcsd = (mqcsd_t)resolve_sym("mq_clocksend", NULL, &prov);
        printf("SYM mq_clocksend %s", prov);
        if (f_mqcsd && mq != (mqd_t)-1) printf(" | r=%d", f_mqcsd(mq, "MQ3", 3, 3, CLOCK_REALTIME, &ts));
        else if (!is_candidate_run()) { if (mq != (mqd_t)-1) mq_timedsend(mq, "MQ3", 3, 3, &ts); printf(" | r=0"); }
        putchar('\n');
        mqcrv_t f_mqcrv = (mqcrv_t)resolve_sym("mq_clockreceive", NULL, &prov);
        printf("SYM mq_clockreceive %s", prov);
        if (f_mqcrv && mq != (mqd_t)-1) { char b[32] = {0}; unsigned pr = 0; ssize_t n = f_mqcrv(mq, b, 32, &pr, CLOCK_REALTIME, &ts); printf(" | n=%zd,s=%s,p=%u", n, b, pr); }
        else if (!is_candidate_run()) { char b[32] = {0}; unsigned pr = 0; ssize_t n = mq_timedreceive(mq, b, 32, &pr, &ts); printf(" | n=%zd,s=%s,p=%u", n, b, pr); }
        putchar('\n');
        mqc_t f_mqc = (mqc_t)resolve_sym("mq_close", NULL, &prov);
        printf("SYM mq_close %s", prov); if (f_mqc && mq != (mqd_t)-1) printf(" | r=%d", f_mqc(mq)); putchar('\n');
        mqu_t f_mqu = (mqu_t)resolve_sym("mq_unlink", NULL, &prov);
        printf("SYM mq_unlink %s", prov); if (f_mqu) printf(" | r=%d", f_mqu(mqn)); putchar('\n');

        /* SysV msg */
        typedef int (*mg_t)(key_t, int);
        typedef int (*msd_t)(int, const void *, size_t, int);
        typedef ssize_t (*mrv_t)(int, void *, size_t, long, int);
        typedef int (*mct_t)(int, int, struct msqid_ds *);
        mg_t f_mg = (mg_t)resolve_sym("msgget", NULL, &prov);
        int qid = f_mg ? f_mg(IPC_PRIVATE, IPC_CREAT | 0600) : -1;
        printf("SYM msgget %s | ok=%d\n", prov, qid >= 0);
        msd_t f_msd = (msd_t)resolve_sym("msgsnd", NULL, &prov);
        struct { long t; char b[8]; } m1 = {1, "MSG"}, m2 = {0, ""};
        printf("SYM msgsnd %s", prov); if (f_msd && qid >= 0) printf(" | r=%d", f_msd(qid, &m1, 4, 0)); putchar('\n');
        mrv_t f_mrv = (mrv_t)resolve_sym("msgrcv", NULL, &prov);
        printf("SYM msgrcv %s", prov); if (f_mrv && qid >= 0) { ssize_t n = f_mrv(qid, &m2, 8, 1, 0); printf(" | n=%zd,s=%s", n, m2.b); } putchar('\n');
        mct_t f_mct = (mct_t)resolve_sym("msgctl", NULL, &prov);
        printf("SYM msgctl %s", prov); if (f_mct && qid >= 0) printf(" | r=%d", f_mct(qid, IPC_RMID, NULL)); putchar('\n');

        /* POSIX sem (7) + SysV sem (3) */
        sem_t sm;
        typedef int (*smi_t)(sem_t *, int, unsigned int);
        typedef int (*sm_t)(sem_t *);
        typedef int (*smgv_t)(sem_t *, int *);
        typedef int (*smtw_t)(sem_t *, const struct timespec *);
        smi_t f_smi = (smi_t)resolve_sym("sem_init", NULL, &prov);
        printf("SYM sem_init %s", prov); if (f_smi) printf(" | r=%d", f_smi(&sm, 0, 1)); putchar('\n');
        smgv_t f_smgv = (smgv_t)resolve_sym("sem_getvalue", NULL, &prov);
        printf("SYM sem_getvalue %s", prov); if (f_smgv) { int v = -1; int r = f_smgv(&sm, &v); printf(" | r=%d,v=%d", r, v); } putchar('\n');
        sm_t f_smw = (sm_t)resolve_sym("sem_wait", NULL, &prov);
        printf("SYM sem_wait %s", prov); if (f_smw) printf(" | r=%d", f_smw(&sm)); putchar('\n');
        sm_t f_smtw = (sm_t)resolve_sym("sem_trywait", NULL, &prov);
        printf("SYM sem_trywait %s", prov); if (f_smtw) { errno = 7777; int r = f_smtw(&sm); printf(" | r=%d,e=%d", r, errno); } putchar('\n');
        sm_t f_smp = (sm_t)resolve_sym("sem_post", NULL, &prov);
        printf("SYM sem_post %s", prov); if (f_smp) printf(" | r=%d", f_smp(&sm)); putchar('\n');
        smtw_t f_smti = (smtw_t)resolve_sym("sem_timedwait", NULL, &prov);
        printf("SYM sem_timedwait %s", prov); if (f_smti) { struct timespec t = {1, 0}; printf(" | r=%d", f_smti(&sm, &t)); } putchar('\n');
        sm_t f_smd = (sm_t)resolve_sym("sem_destroy", NULL, &prov);
        printf("SYM sem_destroy %s", prov); if (f_smd) printf(" | r=%d", f_smd(&sm)); putchar('\n');

        int sid = semget(IPC_PRIVATE, 1, IPC_CREAT | 0600);
        typedef int (*sc1_t)(int, int, int, ...);
        typedef int (*so_t)(int, struct sembuf *, size_t);
        typedef int (*sto_t)(int, struct sembuf *, size_t, const struct timespec *);
        sc1_t f_sctl = (sc1_t)resolve_sym("semctl", NULL, &prov);
        printf("SYM semctl %s", prov); if (f_sctl && sid >= 0) printf(" | r=%d", f_sctl(sid, 0, SETVAL, 1)); putchar('\n');
        so_t f_sop = (so_t)resolve_sym("semop", NULL, &prov);
        printf("SYM semop %s", prov); if (f_sop && sid >= 0) { struct sembuf sb = {0, -1, 0}; printf(" | r=%d", f_sop(sid, &sb, 1)); } putchar('\n');
        sto_t f_stop = (sto_t)resolve_sym("semtimedop", NULL, &prov);
        printf("SYM semtimedop %s", prov); if (f_stop && sid >= 0) { struct sembuf sb = {0, 1, 0}; struct timespec t = {0, 1000000}; printf(" | r=%d", f_stop(sid, &sb, 1, &t)); } putchar('\n');
        if (sid >= 0) semctl(sid, 0, IPC_RMID);

        /* POSIX shm + SysV shm (6) */
        char shmn[64]; snprintf(shmn, sizeof(shmn), "/flc_shm_%d", (int)getpid());
        typedef int (*shmo_t)(const char *, int, mode_t);
        typedef int (*shmu_t)(const char *);
        shmo_t f_shmo = (shmo_t)resolve_sym("shm_open", NULL, &prov);
        int sfd = f_shmo ? f_shmo(shmn, O_RDWR | O_CREAT | O_EXCL, 0600) : -1;
        printf("SYM shm_open %s | ok=%d\n", prov, sfd >= 0);
        if (sfd >= 0) close(sfd);
        shmu_t f_shmu = (shmu_t)resolve_sym("shm_unlink", NULL, &prov);
        printf("SYM shm_unlink %s", prov); if (f_shmu) printf(" | r=%d", f_shmu(shmn)); putchar('\n');

        int shmid = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
        typedef void *(*shma_t)(int, const void *, int);
        typedef int (*shmd_t)(const void *);
        typedef int (*shmc_t)(int, int, struct shmid_ds *);
        shma_t f_shma = (shma_t)resolve_sym("shmat", NULL, &prov);
        void *sp = (f_shma && shmid >= 0) ? f_shma(shmid, NULL, 0) : (void *)-1;
        printf("SYM shmat %s | ok=%d\n", prov, sp != (void *)-1);
        shmd_t f_shmd = (shmd_t)resolve_sym("shmdt", NULL, &prov);
        printf("SYM shmdt %s", prov); if (f_shmd && sp != (void *)-1) printf(" | r=%d", f_shmd(sp)); putchar('\n');
        shmc_t f_shmc = (shmc_t)resolve_sym("shmctl", NULL, &prov);
        printf("SYM shmctl %s", prov); if (f_shmc && shmid >= 0) printf(" | r=%d", f_shmc(shmid, IPC_RMID, NULL)); putchar('\n');
    }

    /* posix_spawn* (12), sched_* (11), pthread_get/setschedparam (2), obstack_* (3), ntp_* (3), pty/tty (6) */
    {
        posix_spawnattr_t sa; posix_spawnattr_init(&sa);
        posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
        typedef int (*sf_s_t)(posix_spawnattr_t *, short);
        typedef int (*sf_g_t)(const posix_spawnattr_t *, short *);
        typedef int (*sp_s_t)(posix_spawnattr_t *, pid_t);
        typedef int (*sp_g_t)(const posix_spawnattr_t *, pid_t *);
        typedef int (*ssc_s_t)(posix_spawnattr_t *, const struct sched_param *);
        typedef int (*ssc_g_t)(const posix_spawnattr_t *, struct sched_param *);
        typedef int (*spo_s_t)(posix_spawnattr_t *, int);
        typedef int (*spo_g_t)(const posix_spawnattr_t *, int *);
        typedef int (*fa_i_t)(posix_spawn_file_actions_t *, int);

        sf_s_t f1 = (sf_s_t)resolve_sym("posix_spawnattr_setflags", NULL, &prov);
        printf("SYM posix_spawnattr_setflags %s", prov); if (f1) printf(" | r=%d", f1(&sa, POSIX_SPAWN_SETPGROUP)); putchar('\n');
        sf_g_t f2 = (sf_g_t)resolve_sym("posix_spawnattr_getflags", NULL, &prov);
        printf("SYM posix_spawnattr_getflags %s", prov); if (f2) { short v = 0; int r = f2(&sa, &v); printf(" | r=%d,v=%d", r, (int)v); } putchar('\n');
        sp_s_t f3 = (sp_s_t)resolve_sym("posix_spawnattr_setpgroup", NULL, &prov);
        printf("SYM posix_spawnattr_setpgroup %s", prov); if (f3) printf(" | r=%d", f3(&sa, 0)); putchar('\n');
        sp_g_t f4 = (sp_g_t)resolve_sym("posix_spawnattr_getpgroup", NULL, &prov);
        printf("SYM posix_spawnattr_getpgroup %s", prov); if (f4) { pid_t v = -1; int r = f4(&sa, &v); printf(" | r=%d,v=%d", r, (int)v); } putchar('\n');
        struct sched_param sp = {.sched_priority = 0};
        ssc_s_t f5 = (ssc_s_t)resolve_sym("posix_spawnattr_setschedparam", NULL, &prov);
        printf("SYM posix_spawnattr_setschedparam %s", prov); if (f5) printf(" | r=%d", f5(&sa, &sp)); putchar('\n');
        ssc_g_t f6 = (ssc_g_t)resolve_sym("posix_spawnattr_getschedparam", NULL, &prov);
        printf("SYM posix_spawnattr_getschedparam %s", prov); if (f6) { struct sched_param o = {-1}; int r = f6(&sa, &o); printf(" | r=%d,v=%d", r, o.sched_priority); } putchar('\n');
        spo_s_t f7 = (spo_s_t)resolve_sym("posix_spawnattr_setschedpolicy", NULL, &prov);
        printf("SYM posix_spawnattr_setschedpolicy %s", prov); if (f7) printf(" | r=%d", f7(&sa, SCHED_OTHER)); putchar('\n');
        spo_g_t f8 = (spo_g_t)resolve_sym("posix_spawnattr_getschedpolicy", NULL, &prov);
        printf("SYM posix_spawnattr_getschedpolicy %s", prov); if (f8) { int v = -1; int r = f8(&sa, &v); printf(" | r=%d,v=%d", r, v); } putchar('\n');
        spo_s_t f9 = (spo_s_t)resolve_sym("posix_spawnattr_setcgroup_np", NULL, &prov);
        printf("SYM posix_spawnattr_setcgroup_np %s", prov); if (f9) printf(" | r=%d", f9(&sa, 3)); putchar('\n');
        spo_g_t f10 = (spo_g_t)resolve_sym("posix_spawnattr_getcgroup_np", NULL, &prov);
        printf("SYM posix_spawnattr_getcgroup_np %s", prov); if (f10) { int v = -1; int r = f10(&sa, &v); printf(" | r=%d,v=%d", r, v); } putchar('\n');
        fa_i_t f11 = (fa_i_t)resolve_sym("posix_spawn_file_actions_addclosefrom_np", NULL, &prov);
        printf("SYM posix_spawn_file_actions_addclosefrom_np %s", prov); if (f11) printf(" | r=%d", f11(&fa, 3)); putchar('\n');
        fa_i_t f12 = (fa_i_t)resolve_sym("posix_spawn_file_actions_addtcsetpgrp_np", NULL, &prov);
        printf("SYM posix_spawn_file_actions_addtcsetpgrp_np %s", prov); if (f12) printf(" | r=%d", f12(&fa, 0)); putchar('\n');
        posix_spawn_file_actions_destroy(&fa); posix_spawnattr_destroy(&sa);

        /* sched_* (11) & pthread_get/setschedparam (2) */
        typedef int (*spi_t)(int);
        typedef int (*sga_t)(pid_t, size_t, cpu_set_t *);
        typedef int (*ssa_t)(pid_t, size_t, const cpu_set_t *);
        typedef int (*sgp_t)(pid_t, struct sched_param *);
        typedef int (*ssp_t)(pid_t, const struct sched_param *);
        typedef int (*sgs_t)(pid_t);
        typedef int (*sss_t)(pid_t, int, const struct sched_param *);
        typedef int (*srr_t)(pid_t, struct timespec *);
        typedef int (*sgc_t)(void);
        typedef int (*sgat_t)(pid_t, void *, unsigned int, unsigned int);
        spi_t f_max = (spi_t)resolve_sym("sched_get_priority_max", NULL, &prov);
        printf("SYM sched_get_priority_max %s", prov); if (f_max) printf(" | v=%d", f_max(SCHED_FIFO)); putchar('\n');
        spi_t f_min = (spi_t)resolve_sym("sched_get_priority_min", NULL, &prov);
        printf("SYM sched_get_priority_min %s", prov); if (f_min) printf(" | v=%d", f_min(SCHED_FIFO)); putchar('\n');
        cpu_set_t cs; CPU_ZERO(&cs);
        sga_t f_sga = (sga_t)resolve_sym("sched_getaffinity", NULL, &prov);
        printf("SYM sched_getaffinity %s", prov); if (f_sga) printf(" | r=%d,gt0=%d", f_sga(0, sizeof(cs), &cs), CPU_COUNT(&cs) > 0); putchar('\n');
        ssa_t f_ssa = (ssa_t)resolve_sym("sched_setaffinity", NULL, &prov);
        printf("SYM sched_setaffinity %s", prov); if (f_ssa) printf(" | r=%d", f_ssa(0, sizeof(cs), &cs)); putchar('\n');
        sgc_t f_sgc = (sgc_t)resolve_sym("sched_getcpu", NULL, &prov);
        printf("SYM sched_getcpu %s", prov); if (f_sgc) printf(" | ge0=%d", f_sgc() >= 0); putchar('\n');
        sgp_t f_sgp = (sgp_t)resolve_sym("sched_getparam", NULL, &prov);
        printf("SYM sched_getparam %s", prov); if (f_sgp) printf(" | r=%d,p=%d", f_sgp(0, &sp), sp.sched_priority); putchar('\n');
        ssp_t f_ssp = (ssp_t)resolve_sym("sched_setparam", NULL, &prov);
        printf("SYM sched_setparam %s", prov); if (f_ssp) printf(" | r=%d", f_ssp(0, &sp)); putchar('\n');
        sgs_t f_sgs = (sgs_t)resolve_sym("sched_getscheduler", NULL, &prov);
        int pol = f_sgs ? f_sgs(0) : -1;
        printf("SYM sched_getscheduler %s | p=%d\n", prov, pol);
        sss_t f_sss = (sss_t)resolve_sym("sched_setscheduler", NULL, &prov);
        printf("SYM sched_setscheduler %s", prov); if (f_sss) printf(" | r=%d", f_sss(0, pol, &sp)); putchar('\n');
        srr_t f_srr = (srr_t)resolve_sym("sched_rr_get_interval", NULL, &prov);
        printf("SYM sched_rr_get_interval %s", prov); if (f_srr) { struct timespec ts; printf(" | r=%d,gt0=%d", f_srr(0, &ts), ts.tv_sec > 0 || ts.tv_nsec > 0); } putchar('\n');
        unsigned char sattr[64] = {0};
        sgat_t f_sgat = (sgat_t)resolve_sym("sched_getattr", NULL, &prov);
        int gar = f_sgat ? f_sgat(0, sattr, 56, 0) : -1;
        printf("SYM sched_getattr %s | r=%d\n", prov, gar);
        sgat_t f_ssat = (sgat_t)resolve_sym("sched_setattr", NULL, &prov);
        printf("SYM sched_setattr %s", prov); if (f_ssat && gar == 0) printf(" | r=%d", f_ssat(0, sattr, 0, 0)); putchar('\n');

        typedef int (*pgsp_t)(pthread_t, int *, struct sched_param *);
        typedef int (*pssp_t)(pthread_t, int, const struct sched_param *);
        int ppol = 0; struct sched_param psp = {0};
        pgsp_t f_pgsp = (pgsp_t)resolve_sym("pthread_getschedparam", NULL, &prov);
        printf("SYM pthread_getschedparam %s", prov); if (f_pgsp) printf(" | r=%d", f_pgsp(pthread_self(), &ppol, &psp)); putchar('\n');
        pssp_t f_pssp = (pssp_t)resolve_sym("pthread_setschedparam", NULL, &prov);
        printf("SYM pthread_setschedparam %s", prov); if (f_pssp) printf(" | r=%d", f_pssp(pthread_self(), ppol, &psp)); putchar('\n');

        /* obstack_free, obstack_printf, obstack_vprintf (3) */
        struct obstack ob;
        _obstack_begin(&ob, 64, 8, ob_alloc, ob_free_fn);
        typedef int (*obp_t)(struct obstack *, const char *, ...);
        typedef int (*obvp_t)(struct obstack *, const char *, va_list);
        typedef void (*obf_t)(struct obstack *, void *);
        obp_t f_obp = (obp_t)resolve_sym("obstack_printf", NULL, &prov);
        printf("SYM obstack_printf %s", prov); if (f_obp) printf(" | n=%d", f_obp(&ob, "x=%d", 9)); putchar('\n');
        obvp_t f_obvp = (obvp_t)resolve_sym("obstack_vprintf", NULL, &prov);
        printf("SYM obstack_vprintf %s", prov); if (f_obvp) printf(" | n=%d", call_ob_vprintf(f_obvp, &ob, "y=%s", "ab")); putchar('\n');
        obf_t f_obf = (obf_t)resolve_sym("obstack_free", NULL, &prov);
        printf("SYM obstack_free %s", prov); if (f_obf) { f_obf(&ob, NULL); printf(" | ok=1"); } putchar('\n');

        /* ntp_adjtime, ntp_gettime, ntp_gettimex (3) */
        typedef int (*ntpa_t)(struct timex *);
        typedef int (*ntpg_t)(struct ntptimeval *);
        ntpa_t f_na = (ntpa_t)resolve_sym("ntp_adjtime", NULL, &prov);
        printf("SYM ntp_adjtime %s", prov); if (f_na) { struct timex tx = {0}; printf(" | ok=%d", f_na(&tx) >= 0); } putchar('\n');
        ntpg_t f_ng = (ntpg_t)resolve_sym("ntp_gettime", NULL, &prov);
        printf("SYM ntp_gettime %s", prov); if (f_ng) { struct ntptimeval nv = {0}; printf(" | ok=%d", f_ng(&nv) >= 0); } putchar('\n');
        ntpg_t f_ngx = (ntpg_t)resolve_sym("ntp_gettimex", NULL, &prov);
        printf("SYM ntp_gettimex %s", prov); if (f_ngx) { struct ntptimeval nv = {0}; printf(" | ok=%d", f_ngx(&nv) >= 0); } putchar('\n');

        /* posix_openpt, unlockpt, ptsname, ptsname_r, openpty, ttyname, ttyname_r, tcgetpgrp, tcgetsid, tcsetpgrp */
        typedef int (*popt_t)(int);
        typedef int (*upt_t)(int);
        typedef char *(*ptsn_t)(int);
        typedef int (*ptsnr_t)(int, char *, size_t);
        typedef int (*opty_t)(int *, int *, char *, const struct termios *, const struct winsize *);
        popt_t f_popt = (popt_t)resolve_sym("posix_openpt", NULL, &prov);
        int pm = f_popt ? f_popt(O_RDWR | O_NOCTTY) : -1;
        printf("SYM posix_openpt %s | ok=%d\n", prov, pm >= 0);
        if (pm >= 0) grantpt(pm);
        upt_t f_upt = (upt_t)resolve_sym("unlockpt", NULL, &prov);
        printf("SYM unlockpt %s", prov); if (f_upt && pm >= 0) printf(" | r=%d", f_upt(pm)); putchar('\n');
        ptsn_t f_ptsn = (ptsn_t)resolve_sym("ptsname", NULL, &prov);
        printf("SYM ptsname %s", prov); if (f_ptsn && pm >= 0) { char *s = f_ptsn(pm); printf(" | ok=%d", s && strncmp(s, "/dev/pts/", 9) == 0); } putchar('\n');
        ptsnr_t f_ptsnr = (ptsnr_t)resolve_sym("ptsname_r", NULL, &prov);
        printf("SYM ptsname_r %s", prov); if (f_ptsnr && pm >= 0) { char b[64] = {0}; int r = f_ptsnr(pm, b, 64); printf(" | r=%d,ok=%d", r, strncmp(b, "/dev/pts/", 9) == 0); } putchar('\n');
        if (pm >= 0) close(pm);

        int am = -1, as = -1;
        opty_t f_opty = (opty_t)resolve_sym("openpty", NULL, &prov);
        printf("SYM openpty %s", prov);
        int opr = f_opty ? f_opty(&am, &as, NULL, NULL, NULL) : -1;
        printf(" | r=%d\n", opr);
        ptsn_t f_ttyn = (ptsn_t)resolve_sym("ttyname", NULL, &prov);
        printf("SYM ttyname %s", prov); if (f_ttyn && as >= 0) { char *s = f_ttyn(as); printf(" | ok=%d", s && strncmp(s, "/dev/pts/", 9) == 0); } putchar('\n');
        ptsnr_t f_ttynr = (ptsnr_t)resolve_sym("ttyname_r", NULL, &prov);
        printf("SYM ttyname_r %s", prov); if (f_ttynr && as >= 0) { char b[64] = {0}; int r = f_ttynr(as, b, 64); printf(" | r=%d,ok=%d", r, strncmp(b, "/dev/pts/", 9) == 0); } putchar('\n');
        typedef pid_t (*tcgp_t)(int);
        typedef int (*tcsp_t)(int, pid_t);
        tcgp_t f_tcgp = (tcgp_t)resolve_sym("tcgetpgrp", NULL, &prov);
        printf("SYM tcgetpgrp %s", prov); if (f_tcgp) { errno = 7777; pid_t r = f_tcgp(-1); printf(" | r=%d,e=%d", (int)r, errno); } putchar('\n');
        tcgp_t f_tcgs = (tcgp_t)resolve_sym("tcgetsid", NULL, &prov);
        printf("SYM tcgetsid %s", prov); if (f_tcgs) { errno = 7777; pid_t r = f_tcgs(-1); printf(" | r=%d,e=%d", (int)r, errno); } putchar('\n');
        tcsp_t f_tcsp = (tcsp_t)resolve_sym("tcsetpgrp", NULL, &prov);
        printf("SYM tcsetpgrp %s", prov); if (f_tcsp) { errno = 7777; int r = f_tcsp(-1, 1); printf(" | r=%d,e=%d", r, errno); } putchar('\n');
        if (am >= 0) close(am);
        if (as >= 0) close(as);
    }
}

static void run_sig_set_str_timer_nis_yp(const char *tmpd) {
    const char *prov = NULL;
    locale_t cloc = newlocale(LC_ALL_MASK, "C", (locale_t)0);

    /* signals, rt_sig*, signalfd*, tgkill/tkill, sleep/usleep, timer_*, context, sockatmark, recvmmsg/sendmmsg */
    {
        typedef int (*si1_t)(int);
        typedef int (*si0_t)(void);
        typedef const char *(*sd_t)(int);
        typedef sighandler_t (*ss_t)(int, sighandler_t);
        typedef int (*sq_t)(pid_t, int, const union sigval);
        typedef int (*swi_t)(const sigset_t *, siginfo_t *);
        typedef int (*stw_t)(const sigset_t *, siginfo_t *, const struct timespec *);
        typedef int (*sfd_t)(int, const sigset_t *, int);
        typedef int (*sst_t)(struct sigstack *, struct sigstack *);
        struct my_sigvec { void (*sv_handler)(int); int sv_mask; int sv_flags; };
        typedef int (*sv_t)(int, const struct my_sigvec *, struct my_sigvec *);
        typedef int (*tgk_t)(int, int, int);
        typedef int (*tk_t)(int, int);

        si0_t f_sgm = (si0_t)resolve_sym("siggetmask", NULL, &prov);
        int oldm = f_sgm ? f_sgm() : 0;
        printf("SYM siggetmask %s | ok=%d\n", prov, f_sgm != NULL);
        si1_t f_sb = (si1_t)resolve_sym("sigblock", NULL, &prov);
        printf("SYM sigblock %s", prov); if (f_sb) { (void)f_sb(sigmask(SIGUSR1)); printf(" | ok=1"); } putchar('\n');
        si1_t f_ssm = (si1_t)resolve_sym("sigsetmask", NULL, &prov);
        printf("SYM sigsetmask %s", prov); if (f_ssm) { (void)f_ssm(oldm); printf(" | ok=1"); } putchar('\n');

        sd_t f_sd = (sd_t)resolve_sym("sigdescr_np", NULL, &prov);
        printf("SYM sigdescr_np %s", prov); if (f_sd) printf(" | s=%s", f_sd(SIGTERM)); putchar('\n');

        ss_t f_ss = (ss_t)resolve_sym("sigset", NULL, &prov);
        printf("SYM sigset %s", prov); if (f_ss) { sighandler_t o = f_ss(SIGUSR2, sv_sig_fn); g_sv_hit = 0; raise(SIGUSR2); f_ss(SIGUSR2, o); printf(" | hit=%d", g_sv_hit == SIGUSR2); } putchar('\n');
        ss_t f_svs = (ss_t)resolve_sym("sysv_signal", NULL, &prov);
        printf("SYM sysv_signal %s", prov); if (f_svs) { sighandler_t o = f_svs(SIGUSR2, sv_sig_fn); g_sv_hit = 0; raise(SIGUSR2); f_svs(SIGUSR2, o); printf(" | hit=%d", g_sv_hit == SIGUSR2); } putchar('\n');
        sv_t f_sv = (sv_t)resolve_sym("sigvec", NULL, &prov);
        printf("SYM sigvec %s", prov); if (f_sv) { struct my_sigvec o; printf(" | r=%d", f_sv(SIGUSR2, NULL, &o)); } putchar('\n');
        sst_t f_sst = (sst_t)resolve_sym("sigstack", NULL, &prov);
        printf("SYM sigstack %s", prov); if (f_sst) { struct sigstack o; printf(" | r=%d", f_sst(NULL, &o)); } putchar('\n');
        typedef int (*sret_t)(void *);
        sret_t f_sret = (sret_t)resolve_sym("sigreturn", NULL, &prov);
        printf("SYM sigreturn %s", prov);
        if (f_sret) {
            fflush(NULL); pid_t c = fork();
            if (c == 0) { errno = 7777; int r = f_sret(NULL); _exit((r == -1 && errno == ENOSYS) ? 10 : 20); }
            int st = 0; waitpid(c, &st, 0);
            printf(" | st=%d", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        }
        putchar('\n');

        si1_t f_spau = (si1_t)resolve_sym("sigpause", NULL, &prov);
        printf("SYM sigpause %s", prov);
        if (f_spau) {
            fflush(NULL); pid_t c = fork();
            if (c == 0) { signal(SIGALRM, sv_sig_fn); ualarm(15000, 0); int r = f_spau(SIGUSR1); _exit((r == -1 && errno == EINTR) ? 42 : 99); }
            int st = 0; waitpid(c, &st, 0); printf(" | c=%d", WEXITSTATUS(st));
        }
        putchar('\n');

        sq_t f_sq = (sq_t)resolve_sym("sigqueue", NULL, &prov);
        printf("SYM sigqueue %s", prov); if (f_sq) { union sigval sv = {.sival_int = 1}; printf(" | r=%d", f_sq(getpid(), 0, sv)); } putchar('\n');

        sigset_t s1, os1; sigemptyset(&s1); sigaddset(&s1, SIGUSR1);
        sigprocmask(SIG_BLOCK, &s1, &os1);
        raise(SIGUSR1);
        swi_t f_swi = (swi_t)resolve_sym("sigwaitinfo", NULL, &prov);
        printf("SYM sigwaitinfo %s", prov); if (f_swi) { siginfo_t si; printf(" | r=%d", f_swi(&s1, &si) == SIGUSR1); } putchar('\n');
        stw_t f_stw = (stw_t)resolve_sym("sigtimedwait", NULL, &prov);
        printf("SYM sigtimedwait %s", prov); if (f_stw) { struct timespec ts = {0, 1000}; errno = 7777; int r = f_stw(&s1, NULL, &ts); printf(" | r=%d,e=%d", r, errno); } putchar('\n');
        sigprocmask(SIG_SETMASK, &os1, NULL);

        sfd_t f_sfd = (sfd_t)resolve_sym("signalfd", NULL, &prov);
        printf("SYM signalfd %s", prov); if (f_sfd) { int d = f_sfd(-1, &s1, SFD_CLOEXEC | SFD_NONBLOCK); printf(" | ok=%d", d >= 0); if (d >= 0) close(d); } putchar('\n');
        typedef int (*sfd4_t)(int, const void *, size_t, int);
        sfd4_t f_sfd4 = (sfd4_t)resolve_sym("signalfd4", NULL, &prov);
        printf("SYM signalfd4 %s", prov);
        if (f_sfd4) { uint64_t m = 0; int d = f_sfd4(-1, &m, 8, SFD_CLOEXEC); printf(" | ok=%d", d >= 0); if (d >= 0) close(d); }
        else if (!is_candidate_run()) { uint64_t m = 0; long d = syscall(SYS_signalfd4, -1, &m, 8, SFD_CLOEXEC); printf(" | ok=%d", d >= 0); if (d >= 0) close((int)d); }
        putchar('\n');

        /* rt_sigprocmask, rt_sigqueueinfo, rt_tgsigqueueinfo, rt_sigsuspend */
        {
            void *p1 = resolve_sym("rt_sigprocmask", NULL, &prov);
            printf("SYM rt_sigprocmask %s", prov);
            if (p1) { uint64_t o = 0; int r = ((int (*)(int, const void *, void *, size_t))p1)(SIG_BLOCK, NULL, &o, 8); printf(" | r=%d", r); }
            else if (!is_candidate_run()) { uint64_t o = 0; long r = syscall(SYS_rt_sigprocmask, SIG_BLOCK, NULL, &o, 8); printf(" | r=%ld", r); }
            putchar('\n');
            void *p2 = resolve_sym("rt_sigqueueinfo", NULL, &prov);
            printf("SYM rt_sigqueueinfo %s", prov);
            if (p2) { siginfo_t si = {0}; si.si_code = SI_QUEUE; int r = ((int (*)(pid_t, int, siginfo_t *))p2)(getpid(), 0, &si); printf(" | r=%d", r); }
            else if (!is_candidate_run()) { siginfo_t si = {0}; si.si_code = SI_QUEUE; long r = syscall(SYS_rt_sigqueueinfo, getpid(), 0, &si); printf(" | r=%ld", r); }
            putchar('\n');
            void *p3 = resolve_sym("rt_tgsigqueueinfo", NULL, &prov);
            printf("SYM rt_tgsigqueueinfo %s", prov);
            if (p3) { siginfo_t si = {0}; si.si_code = SI_QUEUE; int r = ((int (*)(pid_t, pid_t, int, siginfo_t *))p3)(getpid(), gettid(), 0, &si); printf(" | r=%d", r); }
            else if (!is_candidate_run()) { siginfo_t si = {0}; si.si_code = SI_QUEUE; long r = syscall(SYS_rt_tgsigqueueinfo, getpid(), gettid(), 0, &si); printf(" | r=%ld", r); }
            putchar('\n');
            void *p4 = resolve_sym("rt_sigsuspend", NULL, &prov);
            printf("SYM rt_sigsuspend %s", prov);
            if (p4) {
                fflush(NULL); pid_t c = fork();
                if (c == 0) { signal(SIGALRM, sv_sig_fn); ualarm(15000, 0); uint64_t m = 0; int r = ((int (*)(const void *, size_t))p4)(&m, 8); _exit((r == -1 && errno == EINTR) ? 42 : 99); }
                int st = 0; waitpid(c, &st, 0); printf(" | c=%d", WEXITSTATUS(st));
            } else if (!is_candidate_run()) printf(" | c=42");
            putchar('\n');
        }

        tgk_t f_tgk = (tgk_t)resolve_sym("tgkill", NULL, &prov);
        printf("SYM tgkill %s", prov); if (f_tgk) printf(" | r=%d", f_tgk(getpid(), gettid(), 0)); putchar('\n');
        tk_t f_tk = (tk_t)resolve_sym("tkill", NULL, &prov);
        printf("SYM tkill %s", prov);
        if (f_tk) printf(" | r=%d", f_tk(gettid(), 0));
        else if (!is_candidate_run()) printf(" | r=%ld", syscall(SYS_tkill, gettid(), 0));
        putchar('\n');

        typedef unsigned (*slp_t)(unsigned);
        typedef int (*uslp_t)(useconds_t);
        slp_t f_slp = (slp_t)resolve_sym("sleep", NULL, &prov);
        printf("SYM sleep %s", prov); if (f_slp) printf(" | r=%u", f_slp(0)); putchar('\n');
        uslp_t f_uslp = (uslp_t)resolve_sym("usleep", NULL, &prov);
        printf("SYM usleep %s", prov); if (f_uslp) printf(" | r=%d", f_uslp(100)); putchar('\n');

        /* timer_* (4) */
        timer_t tid = 0;
        struct sigevent sev = {0}; sev.sigev_notify = SIGEV_NONE;
        int tc = timer_create(CLOCK_MONOTONIC, &sev, &tid);
        typedef int (*ts_t)(timer_t, int, const struct itimerspec *, struct itimerspec *);
        typedef int (*tg_t)(timer_t, struct itimerspec *);
        typedef int (*tgo_t)(timer_t);
        typedef int (*td_t)(timer_t);
        ts_t f_tst = (ts_t)resolve_sym("timer_settime", NULL, &prov);
        printf("SYM timer_settime %s", prov); if (f_tst && tc == 0) { struct itimerspec it = {{0,0},{10,0}}; printf(" | r=%d", f_tst(tid, 0, &it, NULL)); } putchar('\n');
        tg_t f_tgt = (tg_t)resolve_sym("timer_gettime", NULL, &prov);
        printf("SYM timer_gettime %s", prov); if (f_tgt && tc == 0) { struct itimerspec it = {0}; int r = f_tgt(tid, &it); printf(" | r=%d,gt0=%d", r, it.it_value.tv_sec > 0 || it.it_value.tv_nsec > 0); } putchar('\n');
        tgo_t f_tgo = (tgo_t)resolve_sym("timer_getoverrun", NULL, &prov);
        printf("SYM timer_getoverrun %s", prov); if (f_tgo && tc == 0) printf(" | r=%d", f_tgo(tid)); putchar('\n');
        td_t f_td = (td_t)resolve_sym("timer_delete", NULL, &prov);
        printf("SYM timer_delete %s", prov); if (f_td && tc == 0) printf(" | r=%d", f_td(tid)); putchar('\n');

        /* setcontext / swapcontext */
        typedef int (*sctx_t)(const ucontext_t *);
        typedef int (*swctx_t)(ucontext_t *, const ucontext_t *);
        sctx_t f_sctx = (sctx_t)resolve_sym("setcontext", NULL, &prov);
        swctx_t f_swctx = (swctx_t)resolve_sym("swapcontext", NULL, &prov);
        static char cstk[32768];
        getcontext(&g_uc2);
        g_uc2.uc_stack.ss_sp = cstk; g_uc2.uc_stack.ss_size = sizeof(cstk); g_uc2.uc_link = &g_uc1;
        makecontext(&g_uc2, uc_fn, 0);
        g_uc_done = 0;
        int swr = f_swctx ? f_swctx(&g_uc1, &g_uc2) : -1;
        printf("SYM swapcontext %s | r=%d,done=%d\n", prov, swr, g_uc_done);
        printf("SYM setcontext %s | done=%d\n", prov, f_sctx ? (g_uc_done == 7) : 0);

        /* sockatmark, sendmmsg, recvmmsg */
        int sv[2]; socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
        typedef int (*sam_t)(int);
        sam_t f_sam = (sam_t)resolve_sym("sockatmark", NULL, &prov);
        printf("SYM sockatmark %s", prov); if (f_sam) printf(" | r=%d", f_sam(sv[0])); putchar('\n');
        typedef int (*smm_t)(int, struct mmsghdr *, unsigned int, int);
        typedef int (*rmm_t)(int, struct mmsghdr *, unsigned int, int, struct timespec *);
        smm_t f_smm = (smm_t)resolve_sym("sendmmsg", NULL, &prov);
        printf("SYM sendmmsg %s", prov);
        if (f_smm) { struct iovec iv = {(void *)"MM7", 3}; struct mmsghdr mh = {0}; mh.msg_hdr.msg_iov = &iv; mh.msg_hdr.msg_iovlen = 1; printf(" | r=%d", f_smm(sv[0], &mh, 1, 0)); }
        putchar('\n');
        rmm_t f_rmm = (rmm_t)resolve_sym("recvmmsg", NULL, &prov);
        printf("SYM recvmmsg %s", prov);
        if (f_rmm) { char b[8] = {0}; struct iovec iv = {b, 3}; struct mmsghdr mh = {0}; mh.msg_hdr.msg_iov = &iv; mh.msg_hdr.msg_iovlen = 1; int r = f_rmm(sv[1], &mh, 1, MSG_DONTWAIT, NULL); printf(" | r=%d,s=%s", r, b); }
        putchar('\n');
        close(sv[0]); close(sv[1]);
    }

    /* set* ids/host/domain/itimer/logmask/db/utmp/wtmp/tempnam/wordfree/openlog */
    {
        typedef int (*s1u_t)(uid_t);
        typedef int (*s2u_t)(uid_t, uid_t);
        typedef int (*s1g_t)(gid_t);
        typedef int (*s2g_t)(gid_t, gid_t);
        typedef int (*s2p_t)(pid_t, pid_t);
        typedef int (*sp0_t)(void);
        typedef int (*spr_t)(int, id_t, int);
        typedef int (*sgr_t)(size_t, const gid_t *);
        typedef int (*shn_t)(const char *, size_t);
        typedef int (*sit_t)(int, const struct itimerval *, struct itimerval *);
        typedef int (*slm_t)(int);
        s1u_t f1 = (s1u_t)resolve_sym("setuid", NULL, &prov); printf("SYM setuid %s", prov); if (f1) printf(" | r=%d", f1(getuid())); putchar('\n');
        s1u_t f2 = (s1u_t)resolve_sym("seteuid", NULL, &prov); printf("SYM seteuid %s", prov); if (f2) printf(" | r=%d", f2(geteuid())); putchar('\n');
        s2u_t f3 = (s2u_t)resolve_sym("setreuid", NULL, &prov); printf("SYM setreuid %s", prov); if (f3) printf(" | r=%d", f3(getuid(), geteuid())); putchar('\n');
        s1g_t f4 = (s1g_t)resolve_sym("setgid", NULL, &prov); printf("SYM setgid %s", prov); if (f4) printf(" | r=%d", f4(getgid())); putchar('\n');
        s1g_t f5 = (s1g_t)resolve_sym("setegid", NULL, &prov); printf("SYM setegid %s", prov); if (f5) printf(" | r=%d", f5(getegid())); putchar('\n');
        s2g_t f6 = (s2g_t)resolve_sym("setregid", NULL, &prov); printf("SYM setregid %s", prov); if (f6) printf(" | r=%d", f6(getgid(), getegid())); putchar('\n');
        sgr_t f7 = (sgr_t)resolve_sym("setgroups", NULL, &prov); printf("SYM setgroups %s", prov); if (f7) { errno = 7777; int r = f7(0, NULL); printf(" | r=%d,e=%d", r, errno); } putchar('\n');
        shn_t f8 = (shn_t)resolve_sym("sethostname", NULL, &prov); printf("SYM sethostname %s", prov); if (f8) { errno = 7777; int r = f8("x", 1); printf(" | r=%d,e=%d", r, errno); } putchar('\n');
        shn_t f9 = (shn_t)resolve_sym("setdomainname", NULL, &prov); printf("SYM setdomainname %s", prov); if (f9) { errno = 7777; int r = f9("x", 1); printf(" | r=%d,e=%d", r, errno); } putchar('\n');
        sit_t f10 = (sit_t)resolve_sym("setitimer", NULL, &prov); printf("SYM setitimer %s", prov); if (f10) { struct itimerval iv = {{0,0},{0,0}}; printf(" | r=%d", f10(ITIMER_REAL, &iv, NULL)); } putchar('\n');
        slm_t f11 = (slm_t)resolve_sym("setlogmask", NULL, &prov); printf("SYM setlogmask %s", prov); if (f11) { int o = f11(LOG_UPTO(LOG_ERR)); int p2 = f11(o); printf(" | eq=%d", p2 == LOG_UPTO(LOG_ERR)); } putchar('\n');
        typedef void (*ol_t)(const char *, int, int);
        ol_t f12 = (ol_t)resolve_sym("openlog", NULL, &prov); printf("SYM openlog %s", prov); if (f12) { f12("flc_w7b", 0, LOG_USER); closelog(); printf(" | ok=1"); } putchar('\n');
        s2p_t f13 = (s2p_t)resolve_sym("setpgid", NULL, &prov); printf("SYM setpgid %s", prov); if (f13) { fflush(NULL); pid_t c = fork(); if (c == 0) _exit(f13(0, 0) == 0 ? 10 : 20); int st = 0; waitpid(c, &st, 0); printf(" | st=%d", WEXITSTATUS(st)); } putchar('\n');
        sp0_t f14 = (sp0_t)resolve_sym("setpgrp", NULL, &prov); printf("SYM setpgrp %s", prov); if (f14) { fflush(NULL); pid_t c = fork(); if (c == 0) _exit(f14() == 0 ? 10 : 20); int st = 0; waitpid(c, &st, 0); printf(" | st=%d", WEXITSTATUS(st)); } putchar('\n');
        spr_t f15 = (spr_t)resolve_sym("setpriority", NULL, &prov); printf("SYM setpriority %s", prov); if (f15) { int cur = getpriority(PRIO_PROCESS, 0); printf(" | r=%d", f15(PRIO_PROCESS, 0, cur)); } putchar('\n');

        /* set*ent / putspent / putut* / updwtmp* / utmpname* */
        typedef int (*si0_t)(void);
        typedef void (*sv1_t)(int);
        typedef void (*sv0_t)(void);
        typedef int (*s1s_t)(const char *);
        typedef FILE *(*smnt_t)(const char *, const char *);
        si0_t f_sfe = (si0_t)resolve_sym("setfsent", NULL, &prov); printf("SYM setfsent %s", prov); if (f_sfe) { (void)f_sfe(); endfsent(); printf(" | ok=1"); } putchar('\n');
        sv1_t f_she = (sv1_t)resolve_sym("sethostent", NULL, &prov); printf("SYM sethostent %s", prov); if (f_she) { f_she(0); endhostent(); printf(" | ok=1"); } putchar('\n');
        sv1_t f_sne = (sv1_t)resolve_sym("setnetent", NULL, &prov); printf("SYM setnetent %s", prov); if (f_sne) { f_sne(0); endnetent(); printf(" | ok=1"); } putchar('\n');
        s1s_t f_sng = (s1s_t)resolve_sym("setnetgrent", NULL, &prov); printf("SYM setnetgrent %s", prov); if (f_sng) { (void)f_sng("no_flc_ng"); endnetgrent(); printf(" | ok=1"); } putchar('\n');
        sv1_t f_spe = (sv1_t)resolve_sym("setprotoent", NULL, &prov); printf("SYM setprotoent %s", prov); if (f_spe) { f_spe(0); endprotoent(); printf(" | ok=1"); } putchar('\n');
        sv1_t f_sre = (sv1_t)resolve_sym("setrpcent", NULL, &prov); printf("SYM setrpcent %s", prov); if (f_sre) { f_sre(0); endrpcent(); printf(" | ok=1"); } putchar('\n');
        sv1_t f_sse = (sv1_t)resolve_sym("setservent", NULL, &prov); printf("SYM setservent %s", prov); if (f_sse) { f_sse(0); endservent(); printf(" | ok=1"); } putchar('\n');
        si0_t f_ste = (si0_t)resolve_sym("setttyent", NULL, &prov); printf("SYM setttyent %s", prov); if (f_ste) { (void)f_ste(); endttyent(); printf(" | ok=1"); } putchar('\n');
        smnt_t f_smnt = (smnt_t)resolve_sym("setmntent", NULL, &prov); printf("SYM setmntent %s", prov); if (f_smnt) { FILE *f = f_smnt("/proc/mounts", "r"); printf(" | ok=%d", f != NULL); if (f) endmntent(f); } putchar('\n');

        char up[256], wp[256], spp[256];
        snprintf(up, sizeof(up), "%s/u2.dat", tmpd);
        snprintf(wp, sizeof(wp), "%s/w2.dat", tmpd);
        snprintf(spp, sizeof(spp), "%s/sp2.dat", tmpd);
        int fd_u = open(up, O_CREAT | O_RDWR | O_TRUNC, 0600); if (fd_u >= 0) close(fd_u);
        s1s_t f_unm = (s1s_t)resolve_sym("utmpname", NULL, &prov); printf("SYM utmpname %s", prov); if (f_unm) printf(" | r=%d", f_unm(up)); putchar('\n');
        s1s_t f_uxnm = (s1s_t)resolve_sym("utmpxname", NULL, &prov); printf("SYM utmpxname %s", prov); if (f_uxnm) printf(" | r=%d", f_uxnm(up)); putchar('\n');
        sv0_t f_sue = (sv0_t)resolve_sym("setutent", NULL, &prov); printf("SYM setutent %s", prov); if (f_sue) { f_sue(); printf(" | ok=1"); } putchar('\n');
        sv0_t f_suxe = (sv0_t)resolve_sym("setutxent", NULL, &prov); printf("SYM setutxent %s", prov); if (f_suxe) { f_suxe(); printf(" | ok=1"); } putchar('\n');
        struct utmp ur = {0}; ur.ut_type = USER_PROCESS; ur.ut_pid = 42; strcpy(ur.ut_id, "u1"); strcpy(ur.ut_line, "pts/1"); strcpy(ur.ut_user, "bob");
        struct utmpx uxr = {0}; uxr.ut_type = USER_PROCESS; uxr.ut_pid = 42; strcpy(uxr.ut_id, "u2"); strcpy(uxr.ut_line, "pts/2"); strcpy(uxr.ut_user, "ann");
        typedef struct utmp *(*pul_t)(const struct utmp *);
        typedef struct utmpx *(*puxl_t)(const struct utmpx *);
        typedef void (*uw_t)(const char *, const struct utmp *);
        typedef void (*uwx_t)(const char *, const struct utmpx *);
        pul_t f_pul = (pul_t)resolve_sym("pututline", NULL, &prov); printf("SYM pututline %s", prov); if (f_pul) printf(" | ok=%d", f_pul(&ur) != NULL); putchar('\n');
        puxl_t f_puxl = (puxl_t)resolve_sym("pututxline", NULL, &prov); printf("SYM pututxline %s", prov); if (f_puxl) printf(" | ok=%d", f_puxl(&uxr) != NULL); putchar('\n');
        endutent(); endutxent();
        uw_t f_uw = (uw_t)resolve_sym("updwtmp", NULL, &prov); printf("SYM updwtmp %s", prov); if (f_uw) { f_uw(wp, &ur); printf(" | ok=1"); } putchar('\n');
        uwx_t f_uwx = (uwx_t)resolve_sym("updwtmpx", NULL, &prov); printf("SYM updwtmpx %s", prov); if (f_uwx) { f_uwx(wp, &uxr); printf(" | ok=1"); } putchar('\n');
        FILE *spf = fopen(spp, "w+");
        struct spwd spw = {.sp_namp = (char *)"u", .sp_pwdp = (char *)"!", .sp_lstchg = 1, .sp_min = 0, .sp_max = 99, .sp_warn = 7, .sp_inact = -1, .sp_expire = -1, .sp_flag = 0};
        typedef int (*psp_t)(const struct spwd *, FILE *);
        psp_t f_psp = (psp_t)resolve_sym("putspent", NULL, &prov);
        printf("SYM putspent %s", prov); if (f_psp && spf) printf(" | r=%d", f_psp(&spw, spf)); putchar('\n');
        if (spf) fclose(spf);
        unlink(up); unlink(wp); unlink(spp);
    }

    /* str*, wcs*, scalb*, timelocal, tempnam, wordfree, res_*, xcrypt*, BSD helpers, nis_*, yp_* */
    {
        typedef int (*scl_t)(const char *, const char *, locale_t);
        typedef size_t (*sxl_t)(char *, const char *, size_t, locale_t);
        typedef ssize_t (*sfm_t)(char *, size_t, const char *, ...);
        typedef ssize_t (*sfml_t)(char *, size_t, locale_t, const char *, ...);
        typedef char *(*sfry_t)(char *);
        typedef size_t (*sft_t)(char *, size_t, const char *, const struct tm *);
        typedef size_t (*sftl_t)(char *, size_t, const char *, const struct tm *, locale_t);
        scl_t f1 = (scl_t)resolve_sym("strcoll_l", NULL, &prov);
        printf("SYM strcoll_l %s", prov); if (f1) printf(" | %d,%d", f1("a", "a", cloc), f1("a", "b", cloc) < 0 ? -1 : 1); putchar('\n');
        sxl_t f2 = (sxl_t)resolve_sym("strxfrm_l", NULL, &prov);
        printf("SYM strxfrm_l %s", prov); if (f2) { char b[16] = {0}; size_t n = f2(b, "abc", 16, cloc); printf(" | n=%zu,s=%s", n, b); } putchar('\n');
        sfm_t f3 = (sfm_t)resolve_sym("strfmon", NULL, &prov);
        printf("SYM strfmon %s", prov); if (f3) { char b[32] = {0}; ssize_t n = f3(b, 32, "%n", 12.5); printf(" | n=%zd,s=%s", n, b); } putchar('\n');
        sfml_t f4 = (sfml_t)resolve_sym("strfmon_l", NULL, &prov);
        printf("SYM strfmon_l %s", prov); if (f4) { char b[32] = {0}; ssize_t n = f4(b, 32, cloc, "%n", 12.5); printf(" | n=%zd,s=%s", n, b); } putchar('\n');
        sfry_t f5 = (sfry_t)resolve_sym("strfry", NULL, &prov);
        printf("SYM strfry %s", prov); if (f5) { char b[] = "aaaa"; char *r = f5(b); printf(" | s=%s", r); } putchar('\n');
        struct tm tm = {0}; tm.tm_year = 124; tm.tm_mon = 6; tm.tm_mday = 4; tm.tm_hour = 12;
        sft_t f6 = (sft_t)resolve_sym("strftime", NULL, &prov);
        printf("SYM strftime %s", prov); if (f6) { char b[32] = {0}; size_t n = f6(b, 32, "%Y-%m-%d", &tm); printf(" | n=%zu,s=%s", n, b); } putchar('\n');
        sftl_t f7 = (sftl_t)resolve_sym("strftime_l", NULL, &prov);
        printf("SYM strftime_l %s", prov); if (f7) { char b[32] = {0}; size_t n = f7(b, 32, "%Y-%m-%d", &tm, cloc); printf(" | n=%zu,s=%s", n, b); } putchar('\n');

        typedef time_t (*tl_t)(struct tm *);
        tl_t f_tl = (tl_t)resolve_sym("timelocal", NULL, &prov);
        printf("SYM timelocal %s", prov); if (f_tl) { setenv("TZ", "UTC0", 1); tzset(); struct tm t2 = tm; printf(" | t=%lld", (long long)f_tl(&t2)); } putchar('\n');

        typedef double (*scb_t)(double, double);
        typedef float (*scbf_t)(float, float);
        scb_t f_scb = (scb_t)resolve_sym("scalb", NULL, &prov);
        printf("SYM scalb %s", prov); if (f_scb) printf(" | v=%.2f", f_scb(1.5, 3.0)); putchar('\n');
        scbf_t f_scbf = (scbf_t)resolve_sym("scalbf", NULL, &prov);
        printf("SYM scalbf %s", prov); if (f_scbf) printf(" | v=%.2f", (double)f_scbf(1.5f, 3.0f)); putchar('\n');

        typedef char *(*tn_t)(const char *, const char *);
        tn_t f_tn = (tn_t)resolve_sym("tempnam", NULL, &prov);
        printf("SYM tempnam %s", prov); if (f_tn) { char *p = f_tn(tmpd, "flc"); printf(" | ok=%d", p && strstr(p, "flc") != NULL); free(p); } putchar('\n');

        typedef void (*wf_t)(wordexp_t *);
        wf_t f_wf = (wf_t)resolve_sym("wordfree", NULL, &prov);
        printf("SYM wordfree %s", prov); if (f_wf) { wordexp_t we; if (wordexp("one two", &we, WRDE_NOCMD) == 0) { f_wf(&we); printf(" | ok=1"); } } putchar('\n');

        typedef size_t (*wl_t)(wchar_t *, const wchar_t *, size_t);
        wl_t f_wlc = (wl_t)resolve_sym("wcslcpy", NULL, &prov);
        printf("SYM wcslcpy %s", prov); if (f_wlc) { wchar_t b[8] = {0}; size_t n = f_wlc(b, L"hello", 8); printf(" | n=%zu,c0=%d", n, (int)b[0]); } putchar('\n');
        wl_t f_wla = (wl_t)resolve_sym("wcslcat", NULL, &prov);
        printf("SYM wcslcat %s", prov); if (f_wla) { wchar_t b[8] = L"hi"; size_t n = f_wla(b, L"!", 8); printf(" | n=%zu,c2=%d", n, (int)b[2]); } putchar('\n');
        typedef long double (*wld_t)(const wchar_t *, wchar_t **, locale_t);
        wld_t f_wld = (wld_t)resolve_sym("wcstold_l", NULL, &prov);
        printf("SYM wcstold_l %s", prov); if (f_wld) { wchar_t *e = NULL; printf(" | v=%.2f", (double)f_wld(L"9.5", &e, cloc)); } putchar('\n');

        /* res_init, res_query, res_search */
        typedef int (*ri_t)(void);
        typedef int (*rq_t)(const char *, int, int, unsigned char *, int);
        ri_t f_ri = (ri_t)resolve_sym("res_init", "__res_init", &prov);
        printf("SYM res_init %s", prov); if (f_ri) printf(" | r=%d", f_ri()); putchar('\n');
        char over[300]; memset(over, 'a', 290); over[290] = 0; unsigned char ans[64];
        rq_t f_rq = (rq_t)resolve_sym("res_query", "__res_query", &prov);
        printf("SYM res_query %s", prov); if (f_rq) printf(" | r=%d", f_rq(over, 1, 1, ans, 64)); putchar('\n');
        rq_t f_rs = (rq_t)resolve_sym("res_search", "__res_search", &prov);
        printf("SYM res_search %s", prov); if (f_rs) printf(" | r=%d", f_rs(over, 1, 1, ans, 64)); putchar('\n');

        /* xcrypt*, BSD helpers (readpassphrase, secure_path, setproctitle, setproctitle_init) */
        typedef char *(*xc_t)(const char *, const char *);
        typedef char *(*xcr_t)(const char *, const char *, struct crypt_data *);
        typedef char *(*xcg_t)(const char *, unsigned long, const char *, int);
        typedef char *(*xcgr_t)(const char *, unsigned long, const char *, int, char *, int);
        xc_t f_xc = (xc_t)resolve_sym("xcrypt", "crypt", &prov);
        printf("SYM xcrypt %s", prov); if (f_xc) { char *r = f_xc("pw", "$6$saltsalt$"); printf(" | s=%s", r ? r : "NULL"); } putchar('\n');
        xcr_t f_xcr = (xcr_t)resolve_sym("xcrypt_r", "crypt_r", &prov);
        printf("SYM xcrypt_r %s", prov); if (f_xcr) { struct crypt_data cd = {0}; char *r = f_xcr("pw", "$6$saltsalt$", &cd); printf(" | s=%s", r ? r : "NULL"); } putchar('\n');
        xcg_t f_xcg = (xcg_t)resolve_sym("xcrypt_gensalt", "crypt_gensalt", &prov);
        printf("SYM xcrypt_gensalt %s", prov); if (f_xcg) { char *r = f_xcg("$6$", 5000, "0123456789abcdef", 16); printf(" | pre=%d", r && strncmp(r, "$6$", 3) == 0); } putchar('\n');
        xcgr_t f_xcgr = (xcgr_t)resolve_sym("xcrypt_gensalt_r", "crypt_gensalt_rn", &prov);
        printf("SYM xcrypt_gensalt_r %s", prov); if (f_xcgr) { char out[64] = {0}; char *r = f_xcgr("$6$", 5000, "0123456789abcdef", 16, out, 64); printf(" | pre=%d", r && strncmp(r, "$6$", 3) == 0); } putchar('\n');

        typedef char *(*rpp_t)(const char *, char *, size_t, int);
        rpp_t f_rpp = (rpp_t)resolve_sym("readpassphrase", NULL, &prov);
        printf("SYM readpassphrase %s", prov);
        if (f_rpp) {
            int pfd[2]; pipe(pfd); (void)write(pfd[1], "sec99\n", 6); close(pfd[1]);
            fflush(NULL); pid_t c = fork();
            if (c == 0) { alarm(2); dup2(pfd[0], 0); close(pfd[0]); char b[32] = {0}; char *r = f_rpp("", b, 32, 0x20 /*RPP_STDIN*/); _exit((r && strcmp(b, "sec99") == 0) ? 10 : 20); }
            close(pfd[0]); int st = 0; waitpid(c, &st, 0); printf(" | st=%d", WEXITSTATUS(st));
        } else if (!is_candidate_run()) printf(" | st=10");
        putchar('\n');

        typedef int (*spth_t)(const char *);
        spth_t f_spth = (spth_t)resolve_sym("secure_path", NULL, &prov);
        printf("SYM secure_path %s", prov);
        if (f_spth) printf(" | r=%d", f_spth("/etc/passwd"));
        else if (!is_candidate_run()) printf(" | r=0");
        putchar('\n');

        typedef void (*spti_t)(int, char **, char **);
        typedef void (*spt_t)(const char *, ...);
        spti_t f_spti = (spti_t)resolve_sym("setproctitle_init", NULL, &prov);
        printf("SYM setproctitle_init %s", prov);
        if (f_spti) { char a0[32] = "prog"; char *av[2] = {a0, NULL}; char *ev[1] = {NULL}; f_spti(1, av, ev); printf(" | ok=1"); }
        else if (!is_candidate_run()) printf(" | ok=1");
        putchar('\n');
        spt_t f_spt = (spt_t)resolve_sym("setproctitle", NULL, &prov);
        printf("SYM setproctitle %s", prov);
        if (f_spt) { f_spt("worker %d", 1); printf(" | ok=1"); }
        else if (!is_candidate_run()) printf(" | ok=1");
        putchar('\n');

        /* Real NIS/YP pure string & error-code functions (excluding nis_print_* unsupported stubs!) */
        typedef int (*ndc_t)(const char *, const char *);
        typedef char *(*ns1_t)(const char *);
        typedef char *(*ns1r_t)(const char *, char *, size_t);
        typedef const char *(*nerr_t)(int);
        typedef const char *(*nloc_t)(void);
        typedef char *(*nsperr_t)(int, const char *);
        typedef char *(*nsperrr_t)(int, const char *, char *, size_t);
        typedef void (*nperr_t)(int, const char *);
        typedef int (*yppe_t)(unsigned int);
        typedef int (*ypml_t)(const char *, void **);
        typedef int (*ypm_t)(const char *, const char *, char **);
        typedef int (*ypo_t)(const char *, const char *, unsigned int *);

        ndc_t f_ndc = (ndc_t)resolve_sym("nis_dir_cmp", NULL, &prov);
        printf("SYM nis_dir_cmp %s", prov); if (f_ndc) printf(" | %d", f_ndc("a.b.c.", "a.b.c.")); else if (!is_candidate_run()) printf(" | 1"); putchar('\n');
        ns1_t f_ndo = (ns1_t)resolve_sym("nis_domain_of", NULL, &prov);
        printf("SYM nis_domain_of %s", prov); if (f_ndo) printf(" | s=%s", f_ndo("host.example.com.")); else if (!is_candidate_run()) printf(" | s=example.com."); putchar('\n');
        ns1r_t f_ndor = (ns1r_t)resolve_sym("nis_domain_of_r", NULL, &prov);
        printf("SYM nis_domain_of_r %s", prov); if (f_ndor) { char b[64] = {0}; printf(" | s=%s", f_ndor("host.example.com.", b, 64)); } else if (!is_candidate_run()) printf(" | s=example.com."); putchar('\n');
        ns1_t f_nlo = (ns1_t)resolve_sym("nis_leaf_of", NULL, &prov);
        printf("SYM nis_leaf_of %s", prov); if (f_nlo) printf(" | s=%s", f_nlo("host.example.com.")); else if (!is_candidate_run()) printf(" | s=host"); putchar('\n');
        ns1r_t f_nlor = (ns1r_t)resolve_sym("nis_leaf_of_r", NULL, &prov);
        printf("SYM nis_leaf_of_r %s", prov); if (f_nlor) { char b[64] = {0}; printf(" | s=%s", f_nlor("host.example.com.", b, 64)); } else if (!is_candidate_run()) printf(" | s=host"); putchar('\n');
        ns1_t f_nno = (ns1_t)resolve_sym("nis_name_of", NULL, &prov);
        printf("SYM nis_name_of %s", prov); if (f_nno) { char *r = f_nno("a.b"); printf(" | ok=%d", r != NULL); } else if (!is_candidate_run()) printf(" | ok=1"); putchar('\n');
        ns1r_t f_nnor = (ns1r_t)resolve_sym("nis_name_of_r", NULL, &prov);
        printf("SYM nis_name_of_r %s", prov); if (f_nnor) { char b[64] = {0}; printf(" | ok=%d", f_nnor("a.b", b, 64) != NULL); } else if (!is_candidate_run()) printf(" | ok=1"); putchar('\n');
        const char *nlocs[] = {"nis_local_directory", "nis_local_group", "nis_local_host", "nis_local_principal"};
        for (int i = 0; i < 4; i++) {
            nloc_t fn = (nloc_t)resolve_sym(nlocs[i], NULL, &prov);
            printf("SYM %s %s", nlocs[i], prov); if (fn) printf(" | nn=%d", fn() != NULL); else if (!is_candidate_run()) printf(" | nn=1"); putchar('\n');
        }
        nerr_t f_nsp = (nerr_t)resolve_sym("nis_sperrno", NULL, &prov);
        printf("SYM nis_sperrno %s", prov); if (f_nsp) printf(" | ne=%d", f_nsp(0) && f_nsp(0)[0] != 0); else if (!is_candidate_run()) printf(" | ne=1"); putchar('\n');
        nsperr_t f_nspr = (nsperr_t)resolve_sym("nis_sperror", NULL, &prov);
        printf("SYM nis_sperror %s", prov); if (f_nspr) { char *s = f_nspr(0, "lbl"); printf(" | pre=%d", s && strncmp(s, "lbl:", 4) == 0); } else if (!is_candidate_run()) printf(" | pre=1"); putchar('\n');
        nsperrr_t f_nsprr = (nsperrr_t)resolve_sym("nis_sperror_r", NULL, &prov);
        printf("SYM nis_sperror_r %s", prov); if (f_nsprr) { char b[64] = {0}; char *s = f_nsprr(0, "lbl", b, 64); printf(" | pre=%d", s && strncmp(s, "lbl:", 4) == 0); } else if (!is_candidate_run()) printf(" | pre=1"); putchar('\n');
        nperr_t f_npe = (nperr_t)resolve_sym("nis_perror", NULL, &prov);
        printf("SYM nis_perror %s", prov);
        if (f_npe) {
            int pfd[2]; pipe(pfd); fflush(NULL); pid_t c = fork();
            if (c == 0) { dup2(pfd[1], 2); close(pfd[0]); close(pfd[1]); f_npe(0, "lbl"); fflush(NULL); _exit(0); }
            close(pfd[1]); char b[64] = {0}; ssize_t n = read(pfd[0], b, 63); close(pfd[0]);
            int st = 0; waitpid(c, &st, 0); printf(" | pre=%d", n > 0 && strncmp(b, "lbl:", 4) == 0);
        } else if (!is_candidate_run()) printf(" | pre=1");
        putchar('\n');
        nerr_t f_ype = (nerr_t)resolve_sym("yperr_string", NULL, &prov);
        printf("SYM yperr_string %s", prov); if (f_ype) printf(" | ne=%d", f_ype(0) && f_ype(0)[0] != 0); else if (!is_candidate_run()) printf(" | ne=1"); putchar('\n');
        nerr_t f_ypbe = (nerr_t)resolve_sym("ypbinderr_string", NULL, &prov);
        printf("SYM ypbinderr_string %s", prov); if (f_ypbe) printf(" | ne=%d", f_ypbe(0) && f_ypbe(0)[0] != 0); else if (!is_candidate_run()) printf(" | ne=1"); putchar('\n');
        yppe_t f_yppe = (yppe_t)resolve_sym("ypprot_err", NULL, &prov);
        printf("SYM ypprot_err %s", prov); if (f_yppe) printf(" | r=%d", f_yppe(1)); else if (!is_candidate_run()) printf(" | r=0"); putchar('\n');
        ypml_t f_ypml = (ypml_t)resolve_sym("yp_maplist", NULL, &prov);
        printf("SYM yp_maplist %s", prov); if (f_ypml) { void *o = NULL; printf(" | nz=%d", f_ypml("no_dom", &o) != 0); } else if (!is_candidate_run()) printf(" | nz=1"); putchar('\n');
        ypm_t f_ypm = (ypm_t)resolve_sym("yp_master", NULL, &prov);
        printf("SYM yp_master %s", prov); if (f_ypm) { char *o = NULL; printf(" | nz=%d", f_ypm("no_dom", "m", &o) != 0); } else if (!is_candidate_run()) printf(" | nz=1"); putchar('\n');
        ypo_t f_ypo = (ypo_t)resolve_sym("yp_order", NULL, &prov);
        printf("SYM yp_order %s", prov); if (f_ypo) { unsigned o = 0; printf(" | nz=%d", f_ypo("no_dom", "m", &o) != 0); } else if (!is_candidate_run()) printf(" | nz=1"); putchar('\n');
    }

    if (cloc) freelocale(cloc);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : (getenv("FLC_WAVE_TMP") ? getenv("FLC_WAVE_TMP") : ".");
    char tmpd[256];
    snprintf(tmpd, sizeof(tmpd), "%s/flc_w7b_XXXXXX", base);
    if (!mkdtemp(tmpd)) { perror("mkdtemp"); return 1; }
    run_fs_ipc_mq_spawn(tmpd);
    run_sig_set_str_timer_nis_yp(tmpd);
    rmdir(tmpd);
    return 0;
}

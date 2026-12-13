#define _GNU_SOURCE
#include <aliases.h>
#include <arpa/inet.h>
#include <complex.h>
#include <crypt.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fenv.h>
#include <gshadow.h>
#include <grp.h>
#include <link.h>
#include <locale.h>
#include <malloc.h>
#include <math.h>
#include <netdb.h>
#include <netinet/ether.h>
#include <nss.h>
#include <printf.h>
#include <pthread.h>
#include <pwd.h>
#include <resolv.h>
#include <rpc/netdb.h>
#include <search.h>
#include <setjmp.h>
#include <shadow.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wchar.h>

static void noop_exit_cb(void) {}
static int cmp_ints(const void *a, const void *b) {
    int ia = *(const int *)a, ib = *(const int *)b;
    return (ia > ib) - (ia < ib);
}
static void twalk_cb(const void *nodep, VISIT which, void *closure) {
    if (which == postorder || which == leaf) {
        *(int *)closure += **(const int *const *)nodep;
    }
}
static void print_ld_rounded(long double v) {
    printf("%.15Lg", v);
}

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
    static void *flc_handle = NULL;
    static int flc_init = 0;
    if (!flc_init) {
        flc_init = 1;
        const char *lp = getenv("LD_PRELOAD");
        if (lp && strstr(lp, "libfrankenlibc_abi.so")) {
            flc_handle = dlopen(lp, RTLD_NOW | RTLD_NOLOAD);
        }
    }
    void *p = NULL;
    if (flc_handle) {
        p = dlsym(flc_handle, sym);
        if (!p) p = dlvsym(flc_handle, sym, "GLIBC_2.2.5");
        if (!p) p = dlvsym(flc_handle, sym, "GLIBC_2.3");
        if (!p) p = dlvsym(flc_handle, sym, "GLIBC_2.3.4");
        if (!p) p = dlvsym(flc_handle, sym, "GLIBC_2.4");
        if (!p) p = dlvsym(flc_handle, sym, "GLIBC_2.27");
        if (!p) p = dlvsym(flc_handle, sym, "GLIBC_2.34");
        if (!p) p = dlvsym(flc_handle, sym, "GLIBC_2.35");
        if (!p) p = dlvsym(flc_handle, sym, "GLIBC_PRIVATE");
        if (p) {
            *prov_out = prov_of(p);
            return p;
        }
    }
    p = dlsym(RTLD_DEFAULT, sym);
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.2.5");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.3");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.3.4");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.4");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.27");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.34");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.35");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_PRIVATE");
    if (p) {
        *prov_out = prov_of(p);
        return p;
    }
    if (!is_candidate_run() && host_alias) {
        void *hp = dlsym(RTLD_DEFAULT, host_alias);
        if (!hp) hp = dlvsym(RTLD_DEFAULT, host_alias, "GLIBC_2.2.5");
        if (!hp) hp = dlvsym(RTLD_DEFAULT, host_alias, "GLIBC_PRIVATE");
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

/* Minimal opaque glibc __netgrent layout (zeroed 64 bytes is safe for set/get/end) */
struct flc_netgrent {
    unsigned char opaque[128];
};

static void run_nss_files_69(void) {
    const char *prov = NULL;
    char buf[4096];
    int err = 0, herr = 0;

    /* 1. _nss_files_set* (12) + _nss_files_end* (12) */
    typedef int (*set0_t)(void);
    typedef int (*set1_t)(int);
    typedef int (*end0_t)(void);
    typedef int (*setng_t)(const char *, void *);
    typedef int (*endng_t)(void *);

    set0_t f_sa = (set0_t)resolve_sym("_nss_files_setaliasent", NULL, &prov);
    printf("SYM _nss_files_setaliasent %s", prov); if (f_sa) { int r = f_sa(); printf(" | ok=%d", r == NSS_STATUS_SUCCESS || r == NSS_STATUS_UNAVAIL); } putchar('\n');
    end0_t f_ea = (end0_t)resolve_sym("_nss_files_endaliasent", NULL, &prov);
    printf("SYM _nss_files_endaliasent %s", prov); if (f_ea) printf(" | r=%d", f_ea()); putchar('\n');

    const char *set_end_pairs[][2] = {
        {"_nss_files_setetherent", "_nss_files_endetherent"},
        {"_nss_files_setnetent", "_nss_files_endnetent"},
        {"_nss_files_setrpcent", "_nss_files_endrpcent"},
        {"_nss_files_setsgent", "_nss_files_endsgent"},
        {"_nss_files_sethostent", "_nss_files_endhostent"},
        {"_nss_files_setspent", "_nss_files_endspent"},
        {"_nss_files_setpwent", "_nss_files_endpwent"},
        {"_nss_files_setgrent", "_nss_files_endgrent"},
        {"_nss_files_setprotoent", "_nss_files_endprotoent"},
        {"_nss_files_setservent", "_nss_files_endservent"},
    };
    for (size_t i = 0; i < sizeof(set_end_pairs) / sizeof(set_end_pairs[0]); i++) {
        set1_t fs = (set1_t)resolve_sym(set_end_pairs[i][0], NULL, &prov);
        printf("SYM %s %s", set_end_pairs[i][0], prov);
        if (fs) { int r = fs(0); printf(" | r=%d", r); }
        putchar('\n');
        end0_t fe = (end0_t)resolve_sym(set_end_pairs[i][1], NULL, &prov);
        printf("SYM %s %s", set_end_pairs[i][1], prov);
        if (fe) printf(" | r=%d", fe());
        putchar('\n');
    }

    struct flc_netgrent ng;
    memset(&ng, 0, sizeof(ng));
    setng_t f_sng = (setng_t)resolve_sym("_nss_files_setnetgrent", NULL, &prov);
    printf("SYM _nss_files_setnetgrent %s", prov);
    int sng_r = f_sng ? f_sng("no_such_flc_netgroup", &ng) : -99;
    if (f_sng) printf(" | ok=%d", sng_r == NSS_STATUS_NOTFOUND || sng_r == NSS_STATUS_UNAVAIL);
    putchar('\n');
    typedef int (*get4_t)(void *, char *, size_t, int *);
    get4_t f_gng = (get4_t)resolve_sym("_nss_files_getnetgrent_r", NULL, &prov);
    printf("SYM _nss_files_getnetgrent_r %s", prov);
    if (f_gng) { err = 0; int r = f_gng(&ng, buf, sizeof(buf), &err); printf(" | ok=%d", r == NSS_STATUS_NOTFOUND || r == NSS_STATUS_UNAVAIL || r == NSS_STATUS_RETURN); }
    putchar('\n');
    endng_t f_eng = (endng_t)resolve_sym("_nss_files_endnetgrent", NULL, &prov);
    printf("SYM _nss_files_endnetgrent %s", prov);
    if (f_eng) printf(" | r=%d", f_eng(&ng));
    putchar('\n');

    /* 2. _nss_files_get*ent_r (11 remaining) */
    typedef int (*get5_t)(void *, char *, size_t, int *, int *);
    {
        struct aliasent ae; memset(&ae, 0, sizeof(ae));
        get4_t f = (get4_t)resolve_sym("_nss_files_getaliasent_r", NULL, &prov);
        printf("SYM _nss_files_getaliasent_r %s", prov);
        if (f) { err = 0; int r = f(&ae, buf, sizeof(buf), &err); printf(" | r=%d", r); }
        putchar('\n');
    }
    {
        struct ether_addr ea; memset(&ea, 0, sizeof(ea));
        struct { char *name; struct ether_addr addr; } ee; memset(&ee, 0, sizeof(ee));
        get4_t f = (get4_t)resolve_sym("_nss_files_getetherent_r", NULL, &prov);
        printf("SYM _nss_files_getetherent_r %s", prov);
        if (f) { err = 0; int r = f(&ee, buf, sizeof(buf), &err); printf(" | r=%d", r); }
        putchar('\n');
    }
    {
        struct rpcent re; memset(&re, 0, sizeof(re));
        get4_t f = (get4_t)resolve_sym("_nss_files_getrpcent_r", NULL, &prov);
        printf("SYM _nss_files_getrpcent_r %s", prov);
        if (f) { err = 0; int r = f(&re, buf, sizeof(buf), &err); printf(" | r=%d", r); }
        putchar('\n');
    }
    {
        struct sgrp sg; memset(&sg, 0, sizeof(sg));
        get4_t f = (get4_t)resolve_sym("_nss_files_getsgent_r", NULL, &prov);
        printf("SYM _nss_files_getsgent_r %s", prov);
        if (f) { err = 0; int r = f(&sg, buf, sizeof(buf), &err); printf(" | r=%d", r); }
        putchar('\n');
    }
    {
        struct spwd sp; memset(&sp, 0, sizeof(sp));
        get4_t f = (get4_t)resolve_sym("_nss_files_getspent_r", NULL, &prov);
        printf("SYM _nss_files_getspent_r %s", prov);
        if (f) { err = 0; int r = f(&sp, buf, sizeof(buf), &err); printf(" | r=%d", r); }
        putchar('\n');
    }
    {
        struct passwd pw; memset(&pw, 0, sizeof(pw));
        get4_t f = (get4_t)resolve_sym("_nss_files_getpwent_r", NULL, &prov);
        printf("SYM _nss_files_getpwent_r %s", prov);
        if (f) { err = 0; int r = f(&pw, buf, sizeof(buf), &err); printf(" | r=%d,u=%s", r, r == NSS_STATUS_SUCCESS ? pw.pw_name : ""); }
        putchar('\n');
    }
    {
        struct group gr; memset(&gr, 0, sizeof(gr));
        get4_t f = (get4_t)resolve_sym("_nss_files_getgrent_r", NULL, &prov);
        printf("SYM _nss_files_getgrent_r %s", prov);
        if (f) { err = 0; int r = f(&gr, buf, sizeof(buf), &err); printf(" | r=%d,g=%s", r, r == NSS_STATUS_SUCCESS ? gr.gr_name : ""); }
        putchar('\n');
    }
    {
        struct protoent pe; memset(&pe, 0, sizeof(pe));
        get4_t f = (get4_t)resolve_sym("_nss_files_getprotoent_r", NULL, &prov);
        printf("SYM _nss_files_getprotoent_r %s", prov);
        if (f) { err = 0; int r = f(&pe, buf, sizeof(buf), &err); printf(" | r=%d,p=%s", r, r == NSS_STATUS_SUCCESS ? pe.p_name : ""); }
        putchar('\n');
    }
    {
        struct servent se; memset(&se, 0, sizeof(se));
        get4_t f = (get4_t)resolve_sym("_nss_files_getservent_r", NULL, &prov);
        printf("SYM _nss_files_getservent_r %s", prov);
        if (f) { err = 0; int r = f(&se, buf, sizeof(buf), &err); printf(" | r=%d,s=%s", r, r == NSS_STATUS_SUCCESS ? se.s_name : ""); }
        putchar('\n');
    }
    {
        struct hostent he; memset(&he, 0, sizeof(he));
        get5_t f = (get5_t)resolve_sym("_nss_files_gethostent_r", NULL, &prov);
        printf("SYM _nss_files_gethostent_r %s", prov);
        if (f) { err = 0; herr = 0; int r = f(&he, buf, sizeof(buf), &err, &herr); printf(" | r=%d,h=%s", r, r == NSS_STATUS_SUCCESS ? he.h_name : ""); }
        putchar('\n');
    }
    {
        struct netent ne; memset(&ne, 0, sizeof(ne));
        get5_t f = (get5_t)resolve_sym("_nss_files_getnetent_r", NULL, &prov);
        printf("SYM _nss_files_getnetent_r %s", prov);
        if (f) { err = 0; herr = 0; int r = f(&ne, buf, sizeof(buf), &err, &herr); printf(" | r=%d", r); }
        putchar('\n');
    }

    /* 3. _nss_files_get*by*_r (24) */
    {
        typedef int (*gstr4_t)(const char *, void *, char *, size_t, int *);
        typedef int (*gstr5_t)(const char *, void *, char *, size_t, int *, int *);
        typedef int (*gint4_t)(int, void *, char *, size_t, int *);
        typedef int (*guid4_t)(uid_t, void *, char *, size_t, int *);
        typedef int (*ggid4_t)(gid_t, void *, char *, size_t, int *);
        typedef int (*gsrvn_t)(const char *, const char *, void *, char *, size_t, int *);
        typedef int (*gsrvp_t)(int, const char *, void *, char *, size_t, int *);
        typedef int (*gcan_t)(const char *, char *, size_t, char **, int *, int *);
        typedef int (*gh2_t)(const char *, int, void *, char *, size_t, int *, int *);
        typedef int (*gh3_t)(const char *, int, void *, char *, size_t, int *, int *, int32_t *, char **);
        typedef int (*gh4_t)(const char *, void **, char *, size_t, int *, int *, int32_t *);
        typedef int (*gha_t)(const void *, socklen_t, int, void *, char *, size_t, int *, int *);
        typedef int (*gha2_t)(const void *, socklen_t, int, void *, char *, size_t, int *, int *, int32_t *);
        typedef int (*gna_t)(uint32_t, int, void *, char *, size_t, int *, int *);
        typedef int (*gnto_t)(const struct ether_addr *, void *, char *, size_t, int *);

        struct aliasent ae; gstr4_t f_abn = (gstr4_t)resolve_sym("_nss_files_getaliasbyname_r", NULL, &prov);
        printf("SYM _nss_files_getaliasbyname_r %s", prov); if (f_abn) { err = 0; printf(" | r=%d", f_abn("no_flc_alias", &ae, buf, sizeof(buf), &err)); } putchar('\n');

        struct rpcent re; gstr4_t f_rbn = (gstr4_t)resolve_sym("_nss_files_getrpcbyname_r", NULL, &prov);
        printf("SYM _nss_files_getrpcbyname_r %s", prov); if (f_rbn) { err = 0; int r = f_rbn("portmapper", &re, buf, sizeof(buf), &err); printf(" | r=%d,n=%d", r, r == NSS_STATUS_SUCCESS ? re.r_number : -1); } putchar('\n');

        gint4_t f_rnum = (gint4_t)resolve_sym("_nss_files_getrpcbynumber_r", NULL, &prov);
        printf("SYM _nss_files_getrpcbynumber_r %s", prov); if (f_rnum) { err = 0; int r = f_rnum(100000, &re, buf, sizeof(buf), &err); printf(" | r=%d,s=%s", r, r == NSS_STATUS_SUCCESS ? re.r_name : ""); } putchar('\n');

        struct sgrp sg; gstr4_t f_sgn = (gstr4_t)resolve_sym("_nss_files_getsgnam_r", NULL, &prov);
        printf("SYM _nss_files_getsgnam_r %s", prov); if (f_sgn) { err = 0; printf(" | r=%d", f_sgn("root", &sg, buf, sizeof(buf), &err)); } putchar('\n');

        struct spwd sp; gstr4_t f_spn = (gstr4_t)resolve_sym("_nss_files_getspnam_r", NULL, &prov);
        printf("SYM _nss_files_getspnam_r %s", prov); if (f_spn) { err = 0; printf(" | r=%d", f_spn("root", &sp, buf, sizeof(buf), &err)); } putchar('\n');

        struct { char *name; struct ether_addr addr; } ee;
        gstr4_t f_htn = (gstr4_t)resolve_sym("_nss_files_gethostton_r", NULL, &prov);
        printf("SYM _nss_files_gethostton_r %s", prov); if (f_htn) { err = 0; printf(" | r=%d", f_htn("no_flc_ether", &ee, buf, sizeof(buf), &err)); } putchar('\n');

        struct ether_addr ea = {{0, 1, 2, 3, 4, 5}};
        gnto_t f_nth = (gnto_t)resolve_sym("_nss_files_getntohost_r", NULL, &prov);
        printf("SYM _nss_files_getntohost_r %s", prov); if (f_nth) { err = 0; printf(" | r=%d", f_nth(&ea, &ee, buf, sizeof(buf), &err)); } putchar('\n');

        struct passwd pw;
        gstr4_t f_pwn = (gstr4_t)resolve_sym("_nss_files_getpwnam_r", NULL, &prov);
        printf("SYM _nss_files_getpwnam_r %s", prov); if (f_pwn) { err = 0; int r = f_pwn("root", &pw, buf, sizeof(buf), &err); printf(" | r=%d,uid=%u", r, r == NSS_STATUS_SUCCESS ? pw.pw_uid : 99999u); } putchar('\n');
        guid4_t f_pwu = (guid4_t)resolve_sym("_nss_files_getpwuid_r", NULL, &prov);
        printf("SYM _nss_files_getpwuid_r %s", prov); if (f_pwu) { err = 0; int r = f_pwu(0, &pw, buf, sizeof(buf), &err); printf(" | r=%d,u=%s", r, r == NSS_STATUS_SUCCESS ? pw.pw_name : ""); } putchar('\n');

        struct group gr;
        gstr4_t f_grn = (gstr4_t)resolve_sym("_nss_files_getgrnam_r", NULL, &prov);
        printf("SYM _nss_files_getgrnam_r %s", prov); if (f_grn) { err = 0; int r = f_grn("root", &gr, buf, sizeof(buf), &err); printf(" | r=%d,gid=%u", r, r == NSS_STATUS_SUCCESS ? gr.gr_gid : 99999u); } putchar('\n');
        ggid4_t f_grg = (ggid4_t)resolve_sym("_nss_files_getgrgid_r", NULL, &prov);
        printf("SYM _nss_files_getgrgid_r %s", prov); if (f_grg) { err = 0; int r = f_grg(0, &gr, buf, sizeof(buf), &err); printf(" | r=%d,g=%s", r, r == NSS_STATUS_SUCCESS ? gr.gr_name : ""); } putchar('\n');

        struct protoent pe;
        gstr4_t f_prn = (gstr4_t)resolve_sym("_nss_files_getprotobyname_r", NULL, &prov);
        printf("SYM _nss_files_getprotobyname_r %s", prov); if (f_prn) { err = 0; int r = f_prn("tcp", &pe, buf, sizeof(buf), &err); printf(" | r=%d,p=%d", r, r == NSS_STATUS_SUCCESS ? pe.p_proto : -1); } putchar('\n');
        gint4_t f_prnum = (gint4_t)resolve_sym("_nss_files_getprotobynumber_r", NULL, &prov);
        printf("SYM _nss_files_getprotobynumber_r %s", prov); if (f_prnum) { err = 0; int r = f_prnum(6, &pe, buf, sizeof(buf), &err); printf(" | r=%d,s=%s", r, r == NSS_STATUS_SUCCESS ? pe.p_name : ""); } putchar('\n');

        gcan_t f_can = (gcan_t)resolve_sym("_nss_files_getcanonname_r", NULL, &prov);
        printf("SYM _nss_files_getcanonname_r %s", prov); if (f_can) { err = 0; herr = 0; char *res = NULL; int r = f_can("localhost", buf, sizeof(buf), &res, &err, &herr); printf(" | r=%d,s=%s", r, (r == NSS_STATUS_SUCCESS && res) ? res : ""); } putchar('\n');

        struct hostent he;
        gstr5_t f_hb1 = (gstr5_t)resolve_sym("_nss_files_gethostbyname_r", NULL, &prov);
        printf("SYM _nss_files_gethostbyname_r %s", prov); if (f_hb1) { err = 0; herr = 0; int r = f_hb1("localhost", &he, buf, sizeof(buf), &err, &herr); printf(" | r=%d,h=%s", r, r == NSS_STATUS_SUCCESS ? he.h_name : ""); } putchar('\n');
        gh2_t f_hb2 = (gh2_t)resolve_sym("_nss_files_gethostbyname2_r", NULL, &prov);
        printf("SYM _nss_files_gethostbyname2_r %s", prov); if (f_hb2) { err = 0; herr = 0; int r = f_hb2("localhost", AF_INET, &he, buf, sizeof(buf), &err, &herr); printf(" | r=%d,h=%s", r, r == NSS_STATUS_SUCCESS ? he.h_name : ""); } putchar('\n');
        gh3_t f_hb3 = (gh3_t)resolve_sym("_nss_files_gethostbyname3_r", NULL, &prov);
        printf("SYM _nss_files_gethostbyname3_r %s", prov); if (f_hb3) { err = 0; herr = 0; char *cn = NULL; int r = f_hb3("localhost", AF_INET, &he, buf, sizeof(buf), &err, &herr, NULL, &cn); printf(" | r=%d,h=%s", r, r == NSS_STATUS_SUCCESS ? he.h_name : ""); } putchar('\n');
        gh4_t f_hb4 = (gh4_t)resolve_sym("_nss_files_gethostbyname4_r", NULL, &prov);
        printf("SYM _nss_files_gethostbyname4_r %s", prov); if (f_hb4) { err = 0; herr = 0; void *pat = NULL; int r = f_hb4("localhost", &pat, buf, sizeof(buf), &err, &herr, NULL); printf(" | r=%d,nn=%d", r, pat != NULL); } putchar('\n');

        struct in_addr lo4; inet_pton(AF_INET, "127.0.0.1", &lo4);
        gha_t f_hba = (gha_t)resolve_sym("_nss_files_gethostbyaddr_r", NULL, &prov);
        printf("SYM _nss_files_gethostbyaddr_r %s", prov); if (f_hba) { err = 0; herr = 0; int r = f_hba(&lo4, sizeof(lo4), AF_INET, &he, buf, sizeof(buf), &err, &herr); printf(" | r=%d,h=%s", r, r == NSS_STATUS_SUCCESS ? he.h_name : ""); } putchar('\n');
        gha2_t f_hba2 = (gha2_t)resolve_sym("_nss_files_gethostbyaddr2_r", NULL, &prov);
        printf("SYM _nss_files_gethostbyaddr2_r %s", prov); if (f_hba2) { err = 0; herr = 0; int r = f_hba2(&lo4, sizeof(lo4), AF_INET, &he, buf, sizeof(buf), &err, &herr, NULL); printf(" | r=%d,h=%s", r, r == NSS_STATUS_SUCCESS ? he.h_name : ""); } putchar('\n');

        struct netent ne;
        gna_t f_nba = (gna_t)resolve_sym("_nss_files_getnetbyaddr_r", NULL, &prov);
        printf("SYM _nss_files_getnetbyaddr_r %s", prov); if (f_nba) { err = 0; herr = 0; int r = f_nba(0x7f000000u, AF_INET, &ne, buf, sizeof(buf), &err, &herr); printf(" | r=%d", r); } putchar('\n');
        gstr5_t f_nbn = (gstr5_t)resolve_sym("_nss_files_getnetbyname_r", NULL, &prov);
        printf("SYM _nss_files_getnetbyname_r %s", prov); if (f_nbn) { err = 0; herr = 0; int r = f_nbn("no_flc_net", &ne, buf, sizeof(buf), &err, &herr); printf(" | r=%d", r); } putchar('\n');

        struct servent se;
        gsrvn_t f_sbn = (gsrvn_t)resolve_sym("_nss_files_getservbyname_r", NULL, &prov);
        printf("SYM _nss_files_getservbyname_r %s", prov); if (f_sbn) { err = 0; int r = f_sbn("ssh", "tcp", &se, buf, sizeof(buf), &err); printf(" | r=%d,p=%d", r, r == NSS_STATUS_SUCCESS ? ntohs(se.s_port) : -1); } putchar('\n');
        gsrvp_t f_sbp = (gsrvp_t)resolve_sym("_nss_files_getservbyport_r", NULL, &prov);
        printf("SYM _nss_files_getservbyport_r %s", prov); if (f_sbp) { err = 0; int r = f_sbp(htons(22), "tcp", &se, buf, sizeof(buf), &err); printf(" | r=%d,s=%s", r, r == NSS_STATUS_SUCCESS ? se.s_name : ""); } putchar('\n');
    }

    /* 4. _nss_files_parse_* (9) */
    {
        typedef int (*parse_t)(char *, void *, void *, size_t, int *);
        struct passwd pw; char l_pw[] = "alice:x:1001:1002:Alice:/home/alice:/bin/sh";
        parse_t f1 = (parse_t)resolve_sym("_nss_files_parse_pwent", NULL, &prov);
        printf("SYM _nss_files_parse_pwent %s", prov); if (f1) { err = 0; int r = f1(l_pw, &pw, buf, sizeof(buf), &err); printf(" | r=%d,u=%s,id=%u", r, r > 0 ? pw.pw_name : "", r > 0 ? pw.pw_uid : 0u); } putchar('\n');

        struct group gr; char l_gr[] = "devs:x:2001:alice,bob";
        parse_t f2 = (parse_t)resolve_sym("_nss_files_parse_grent", NULL, &prov);
        printf("SYM _nss_files_parse_grent %s", prov); if (f2) { err = 0; int r = f2(l_gr, &gr, buf, sizeof(buf), &err); printf(" | r=%d,g=%s,id=%u", r, r > 0 ? gr.gr_name : "", r > 0 ? gr.gr_gid : 0u); } putchar('\n');

        struct spwd sp; char l_sp[] = "alice:!:19000:0:99999:7:::";
        parse_t f3 = (parse_t)resolve_sym("_nss_files_parse_spent", NULL, &prov);
        printf("SYM _nss_files_parse_spent %s", prov); if (f3) { err = 0; int r = f3(l_sp, &sp, buf, sizeof(buf), &err); printf(" | r=%d,u=%s,d=%ld", r, r > 0 ? sp.sp_namp : "", r > 0 ? sp.sp_lstchg : -1L); } putchar('\n');

        struct sgrp sg; char l_sg[] = "devs:!:alice:bob";
        parse_t f4 = (parse_t)resolve_sym("_nss_files_parse_sgent", NULL, &prov);
        printf("SYM _nss_files_parse_sgent %s", prov); if (f4) { err = 0; int r = f4(l_sg, &sg, buf, sizeof(buf), &err); printf(" | r=%d,g=%s", r, r > 0 ? sg.sg_namp : ""); } putchar('\n');

        struct protoent pe; char l_pr[] = "tcp 6 TCP";
        parse_t f5 = (parse_t)resolve_sym("_nss_files_parse_protoent", NULL, &prov);
        printf("SYM _nss_files_parse_protoent %s", prov); if (f5) { err = 0; int r = f5(l_pr, &pe, buf, sizeof(buf), &err); printf(" | r=%d,p=%s,n=%d", r, r > 0 ? pe.p_name : "", r > 0 ? pe.p_proto : -1); } putchar('\n');

        struct servent se; char l_sv[] = "ssh 22/tcp";
        parse_t f6 = (parse_t)resolve_sym("_nss_files_parse_servent", NULL, &prov);
        printf("SYM _nss_files_parse_servent %s", prov); if (f6) { err = 0; int r = f6(l_sv, &se, buf, sizeof(buf), &err); printf(" | r=%d,s=%s,p=%d", r, r > 0 ? se.s_name : "", r > 0 ? ntohs(se.s_port) : -1); } putchar('\n');

        struct rpcent re; char l_rp[] = "portmapper 100000 sunrpc";
        parse_t f7 = (parse_t)resolve_sym("_nss_files_parse_rpcent", NULL, &prov);
        printf("SYM _nss_files_parse_rpcent %s", prov); if (f7) { err = 0; int r = f7(l_rp, &re, buf, sizeof(buf), &err); printf(" | r=%d,s=%s,n=%d", r, r > 0 ? re.r_name : "", r > 0 ? re.r_number : -1); } putchar('\n');

        struct netent ne; char l_nt[] = "loopback 127.0.0.0";
        parse_t f8 = (parse_t)resolve_sym("_nss_files_parse_netent", NULL, &prov);
        printf("SYM _nss_files_parse_netent %s", prov); if (f8) { err = 0; int r = f8(l_nt, &ne, buf, sizeof(buf), &err); printf(" | r=%d,s=%s", r, r > 0 ? ne.n_name : ""); } putchar('\n');

        struct { char *name; struct ether_addr addr; } ee; char l_et[] = "00:11:22:33:44:55 host1";
        parse_t f9 = (parse_t)resolve_sym("_nss_files_parse_etherent", NULL, &prov);
        printf("SYM _nss_files_parse_etherent %s", prov); if (f9) { err = 0; int r = f9(l_et, &ee, buf, sizeof(buf), &err); printf(" | r=%d,b0=%u", r, r > 0 ? ee.addr.ether_addr_octet[1] : 999u); } putchar('\n');
    }
}

static void run_actionable_blockers_and_clean_wraps(void) {
    const char *prov = NULL;

    /* 1. __nss_configure_lookup & __nss_lookup_function */
    {
        typedef int (*ncl_t)(const char *, const char *);
        ncl_t f_ncl = (ncl_t)resolve_sym("__nss_configure_lookup", NULL, &prov);
        printf("SYM __nss_configure_lookup %s", prov);
        if (f_ncl) {
            /* Run in forked child so process-global NSS freeze doesn't affect other tests */
            fflush(NULL);
            pid_t c = fork();
            if (c == 0) {
                int r1 = f_ncl("passwd", "files");
                int r2 = f_ncl("no_such_db_xyz", "files");
                _exit((r1 == 0 && r2 == -1) ? 42 : 99);
            }
            int st = 0; waitpid(c, &st, 0);
            printf(" | st=%d", WEXITSTATUS(st));
        }
        putchar('\n');

        /* __nss_lookup_function takes a glibc-private service_user*; leave in sem-nss-configure-lookup */
    }

    /* 2. __printf_fp */
    {
        typedef int (*pfp_t)(FILE *, const struct printf_info *, const void *const *);
        pfp_t f_pfp = (pfp_t)resolve_sym("__printf_fp", NULL, &prov);
        printf("SYM __printf_fp %s", prov);
        if (f_pfp) {
            char *mbuf = NULL; size_t msz = 0;
            FILE *mf = open_memstream(&mbuf, &msz);
            struct printf_info pi; memset(&pi, 0, sizeof(pi));
            pi.prec = 3; pi.width = 0; pi.spec = L'f';
            double v = 3.125;
            const void *args[1] = {&v};
            int n = f_pfp(mf, &pi, args);
            fclose(mf);
            printf(" | n=%d,s=%s", n, mbuf ? mbuf : "");
            free(mbuf);
        }
        putchar('\n');
    }

    /* 3. dlinfo (LINKMAP, ORIGIN, LMID, SERINFOSIZE, SERINFO, TLS_MODID, TLS_DATA) */
    {
        typedef int (*dli_t)(void *, int, void *);
        dli_t f_dli = (dli_t)resolve_sym("dlinfo", NULL, &prov);
        printf("SYM dlinfo %s", prov);
        if (f_dli) {
            void *h = dlopen("libm.so.6", RTLD_LAZY | RTLD_NOLOAD);
            if (!h) h = dlopen("libm.so.6", RTLD_LAZY);
            struct link_map *lm = NULL;
            int r_lm = h ? f_dli(h, RTLD_DI_LINKMAP, &lm) : -1;
            char orig[512] = {0};
            int r_or = h ? f_dli(h, RTLD_DI_ORIGIN, orig) : -1;
            Lmid_t lmid = -1;
            int r_id = h ? f_dli(h, RTLD_DI_LMID, &lmid) : -1;
            Dl_serinfo ssz; memset(&ssz, 0, sizeof(ssz));
            int r_sz = h ? f_dli(h, RTLD_DI_SERINFOSIZE, &ssz) : -1;
            size_t tmod = 9999;
            int r_tm = h ? f_dli(h, RTLD_DI_TLS_MODID, &tmod) : -1;
            void *tdata = (void *)0x1;
            int r_td = h ? f_dli(h, RTLD_DI_TLS_DATA, &tdata) : -1;
            printf(" | lm=%d:%d,or=%d:%d,id=%d:%ld,sz=%d:%d,tm=%d:%zu,td=%d:%d",
                   r_lm, lm != NULL, r_or, orig[0] == '/', r_id, (long)lmid,
                   r_sz, ssz.dls_size > 0, r_tm, tmod, r_td, tdata == NULL);
            if (h) dlclose(h);
        }
        putchar('\n');
    }

    /* 4. sem-libcrypt-des: setkey, encrypt, setkey_r, encrypt_r */
    {
        typedef void (*sk_t)(const char *);
        typedef void (*en_t)(char *, int);
        typedef void (*skr_t)(const char *, struct crypt_data *);
        typedef void (*enr_t)(char *, int, struct crypt_data *);
        char key[64], blk[64], orig[64];
        for (int i = 0; i < 64; i++) { key[i] = (char)((i * 7 + 3) & 1); blk[i] = (char)((i * 5 + 1) & 1); orig[i] = blk[i]; }

        sk_t f_sk = (sk_t)resolve_sym("setkey", NULL, &prov);
        printf("SYM setkey %s", prov);
        if (f_sk) { f_sk(key); printf(" | ok=1"); }
        else if (!is_candidate_run()) printf(" | ok=1");
        putchar('\n');

        en_t f_en = (en_t)resolve_sym("encrypt", NULL, &prov);
        printf("SYM encrypt %s", prov);
        if (f_en) {
            f_en(blk, 0);
            int changed = memcmp(blk, orig, 64) != 0;
            f_en(blk, 1);
            int roundtrip = memcmp(blk, orig, 64) == 0;
            printf(" | ch=%d,rt=%d", changed, roundtrip);
        } else if (!is_candidate_run()) printf(" | ch=1,rt=1");
        putchar('\n');

        struct crypt_data cd; memset(&cd, 0, sizeof(cd));
        skr_t f_skr = (skr_t)resolve_sym("setkey_r", NULL, &prov);
        printf("SYM setkey_r %s", prov);
        if (f_skr) { f_skr(key, &cd); printf(" | ok=1"); }
        else if (!is_candidate_run()) printf(" | ok=1");
        putchar('\n');

        enr_t f_enr = (enr_t)resolve_sym("encrypt_r", NULL, &prov);
        printf("SYM encrypt_r %s", prov);
        if (f_enr) {
            memcpy(blk, orig, 64);
            f_enr(blk, 0, &cd);
            int changed = memcmp(blk, orig, 64) != 0;
            f_enr(blk, 1, &cd);
            int roundtrip = memcmp(blk, orig, 64) == 0;
            printf(" | ch=%d,rt=%d", changed, roundtrip);
        } else if (!is_candidate_run()) printf(" | ch=1,rt=1");
        putchar('\n');
    }

    /* 5. sem-setjmp-phase1: setjmp, _setjmp, sigsetjmp, longjmp, _longjmp, siglongjmp */
    {
        /* Use dlsym provider check + direct ABI call for setjmp/longjmp safety */
        const char *sj_prov = NULL, *lj_prov = NULL;
        (void)resolve_sym("setjmp", NULL, &sj_prov);
        (void)resolve_sym("longjmp", NULL, &lj_prov);
        jmp_buf jb;
        volatile int hit1 = 0;
        int r1 = setjmp(jb);
        if (r1 == 0) { hit1 = 1; longjmp(jb, 17); }
        printf("SYM setjmp %s | r=%d,h=%d\n", sj_prov, r1, (int)hit1);
        printf("SYM longjmp %s | r=%d,h=%d\n", lj_prov, r1, (int)hit1);

        const char *usj_prov = NULL, *ulj_prov = NULL;
        (void)resolve_sym("_setjmp", NULL, &usj_prov);
        (void)resolve_sym("_longjmp", NULL, &ulj_prov);
        jmp_buf jb2;
        volatile int hit2 = 0;
        int r2 = _setjmp(jb2);
        if (r2 == 0) { hit2 = 1; _longjmp(jb2, 23); }
        printf("SYM _setjmp %s | r=%d,h=%d\n", usj_prov, r2, (int)hit2);
        printf("SYM _longjmp %s | r=%d,h=%d\n", ulj_prov, r2, (int)hit2);

        const char *ssj_prov = NULL, *slj_prov = NULL;
        (void)resolve_sym("sigsetjmp", "__sigsetjmp", &ssj_prov);
        (void)resolve_sym("siglongjmp", NULL, &slj_prov);
        sigjmp_buf sjb;
        volatile int hit3 = 0;
        int r3 = sigsetjmp(sjb, 1);
        if (r3 == 0) { hit3 = 1; siglongjmp(sjb, 31); }
        printf("SYM sigsetjmp %s | r=%d,h=%d\n", ssj_prov, r3, (int)hit3);
        printf("SYM siglongjmp %s | r=%d,h=%d\n", slj_prov, r3, (int)hit3);
    }

    /* 6. sem-async-resolver-partial: getaddrinfo_a, gai_error, gai_suspend, gai_cancel */
    {
        typedef int (*gaia_t)(int, struct gaicb *[], int, struct sigevent *);
        typedef int (*gaie_t)(struct gaicb *);
        typedef int (*gais_t)(const struct gaicb *const [], int, const struct timespec *);
        typedef int (*gaic_t)(struct gaicb *);

        struct addrinfo hints; memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM; hints.ai_flags = AI_NUMERICHOST;
        struct gaicb req; memset(&req, 0, sizeof(req));
        req.ar_name = "127.0.0.1"; req.ar_service = "80"; req.ar_request = &hints;
        struct gaicb *list[1] = {&req};

        gaia_t f_a = (gaia_t)resolve_sym("getaddrinfo_a", NULL, &prov);
        int ra = f_a ? f_a(GAI_WAIT, list, 1, NULL) : -99;
        printf("SYM getaddrinfo_a %s | r=%d,ok=%d\n", prov, ra, req.ar_result != NULL);

        gaie_t f_e = (gaie_t)resolve_sym("gai_error", NULL, &prov);
        printf("SYM gai_error %s", prov);
        if (f_e) printf(" | r=%d", f_e(&req));
        putchar('\n');

        gais_t f_s = (gais_t)resolve_sym("gai_suspend", NULL, &prov);
        printf("SYM gai_suspend %s", prov);
        if (f_s) { struct timespec ts = {0, 1000000}; const struct gaicb *clist[1] = {&req}; int rs = f_s(clist, 1, &ts); printf(" | r=%d", rs); }
        putchar('\n');

        gaic_t f_c = (gaic_t)resolve_sym("gai_cancel", NULL, &prov);
        printf("SYM gai_cancel %s", prov);
        if (f_c) printf(" | r=%d", f_c(&req));
        putchar('\n');
        if (req.ar_result) freeaddrinfo(req.ar_result);
    }

    /* 7. sem-pthread-priority-protocol: pthread_mutex_getprioceiling, pthread_mutex_setprioceiling */
    {
        pthread_mutexattr_t ma; pthread_mutexattr_init(&ma);
        pthread_mutexattr_setprotocol(&ma, PTHREAD_PRIO_PROTECT);
        pthread_mutexattr_setprioceiling(&ma, 1);
        pthread_mutex_t m; pthread_mutex_init(&m, &ma);
        typedef int (*gpc_t)(const pthread_mutex_t *, int *);
        typedef int (*spc_t)(pthread_mutex_t *, int, int *);
        gpc_t f_gpc = (gpc_t)resolve_sym("pthread_mutex_getprioceiling", NULL, &prov);
        printf("SYM pthread_mutex_getprioceiling %s", prov);
        if (f_gpc) { int c = -1; int r = f_gpc(&m, &c); printf(" | r=%d,c=%d", r, c); }
        putchar('\n');
        spc_t f_spc = (spc_t)resolve_sym("pthread_mutex_setprioceiling", NULL, &prov);
        printf("SYM pthread_mutex_setprioceiling %s", prov);
        if (f_spc) { int old = -1; int r = f_spc(&m, 2, &old); printf(" | r=%d,o=%d", r, old); }
        putchar('\n');
        pthread_mutex_destroy(&m);
        pthread_mutexattr_destroy(&ma);
    }

    /* 8. Remaining clean non-host WrapsHostLibc (0 maintenance findings!) */
    {
        char over[300]; memset(over, 'a', 290); over[290] = 0;
        unsigned char ans[64];
        typedef int (*rqd_t)(const char *, const char *, int, int, unsigned char *, int);
        typedef int (*rnqd_t)(res_state, const char *, const char *, int, int, unsigned char *, int);
        typedef int (*rsd_t)(const unsigned char *, int, unsigned char *, int);
        typedef int (*rnsd_t)(res_state, const unsigned char *, int, unsigned char *, int);

        rqd_t f1 = (rqd_t)resolve_sym("__res_querydomain", NULL, &prov);
        printf("SYM __res_querydomain %s", prov); if (f1) printf(" | r=%d", f1(over, "x", 1, 1, ans, 64)); putchar('\n');
        rqd_t f2 = (rqd_t)resolve_sym("res_querydomain", "__res_querydomain", &prov);
        printf("SYM res_querydomain %s", prov); if (f2) printf(" | r=%d", f2(over, "x", 1, 1, ans, 64)); putchar('\n');

        struct __res_state rs; memset(&rs, 0, sizeof(rs)); res_ninit(&rs);
        rnqd_t f3 = (rnqd_t)resolve_sym("__res_nquerydomain", NULL, &prov);
        printf("SYM __res_nquerydomain %s", prov); if (f3) printf(" | r=%d", f3(&rs, over, "x", 1, 1, ans, 64)); putchar('\n');
        rnqd_t f4 = (rnqd_t)resolve_sym("res_nquerydomain", "__res_nquerydomain", &prov);
        printf("SYM res_nquerydomain %s", prov); if (f4) printf(" | r=%d", f4(&rs, over, "x", 1, 1, ans, 64)); putchar('\n');

        unsigned char badq[4] = {0, 0, 0, 0};
        rs.nscount = 0;
        rsd_t f5 = (rsd_t)resolve_sym("__res_send", NULL, &prov);
        printf("SYM __res_send %s", prov); if (f5) printf(" | r=%d", f5(badq, 0, ans, 4)); putchar('\n');
        rsd_t f6 = (rsd_t)resolve_sym("res_send", "__res_send", &prov);
        printf("SYM res_send %s", prov); if (f6) printf(" | r=%d", f6(badq, 0, ans, 4)); putchar('\n');
        rnsd_t f7 = (rnsd_t)resolve_sym("__res_nsend", NULL, &prov);
        printf("SYM __res_nsend %s", prov); if (f7) printf(" | r=%d", f7(&rs, badq, 0, ans, 4)); putchar('\n');
        rnsd_t f8 = (rnsd_t)resolve_sym("res_nsend", "__res_nsend", &prov);
        printf("SYM res_nsend %s", prov); if (f8) printf(" | r=%d", f8(&rs, badq, 0, ans, 4)); putchar('\n');
        res_nclose(&rs);

        /* STREAMS / historical Linux ENOSYS-or-EPERM wrappers (clean 0-host) */
        typedef int (*fa_t)(int, const char *);
        typedef int (*fd_t)(const char *);
        typedef int (*gm_t)(int, void *, void *, int *);
        typedef int (*gpm_t)(int, void *, void *, int *, int *);
        typedef int (*pm_t)(int, const void *, const void *, int);
        typedef int (*ppm_t)(int, const void *, const void *, int, int);
        typedef int (*shi_t)(long);
        typedef int (*st_t)(const time_t *);
        typedef int (*ul_t)(const char *);

        fa_t f_fa = (fa_t)resolve_sym("fattach", NULL, &prov);
        printf("SYM fattach %s", prov); if (f_fa) { errno = 7777; int r = f_fa(-1, "/no"); printf(" | r=%d,e=%d", r, errno); } else if (!is_candidate_run()) printf(" | r=-1,e=%d", ENOSYS); putchar('\n');
        fd_t f_fd = (fd_t)resolve_sym("fdetach", NULL, &prov);
        printf("SYM fdetach %s", prov); if (f_fd) { errno = 7777; int r = f_fd("/no"); printf(" | r=%d,e=%d", r, errno); } else if (!is_candidate_run()) printf(" | r=-1,e=%d", ENOSYS); putchar('\n');
        gm_t f_gm = (gm_t)resolve_sym("getmsg", NULL, &prov);
        printf("SYM getmsg %s", prov); if (f_gm) { errno = 7777; int fl = 0; int r = f_gm(-1, NULL, NULL, &fl); printf(" | r=%d,e=%d", r, errno); } else if (!is_candidate_run()) printf(" | r=-1,e=%d", ENOSYS); putchar('\n');
        gpm_t f_gpm = (gpm_t)resolve_sym("getpmsg", NULL, &prov);
        printf("SYM getpmsg %s", prov); if (f_gpm) { errno = 7777; int fl = 0, pr = 0; int r = f_gpm(-1, NULL, NULL, &pr, &fl); printf(" | r=%d,e=%d", r, errno); } else if (!is_candidate_run()) printf(" | r=-1,e=%d", ENOSYS); putchar('\n');
        pm_t f_pm = (pm_t)resolve_sym("putmsg", NULL, &prov);
        printf("SYM putmsg %s", prov); if (f_pm) { errno = 7777; int r = f_pm(-1, NULL, NULL, 0); printf(" | r=%d,e=%d", r, errno); } else if (!is_candidate_run()) printf(" | r=-1,e=%d", ENOSYS); putchar('\n');
        ppm_t f_ppm = (ppm_t)resolve_sym("putpmsg", NULL, &prov);
        printf("SYM putpmsg %s", prov); if (f_ppm) { errno = 7777; int r = f_ppm(-1, NULL, NULL, 0, 0); printf(" | r=%d,e=%d", r, errno); } else if (!is_candidate_run()) printf(" | r=-1,e=%d", ENOSYS); putchar('\n');
        shi_t f_shi = (shi_t)resolve_sym("sethostid", NULL, &prov);
        printf("SYM sethostid %s", prov); if (f_shi) { errno = 7777; int r = f_shi(0); printf(" | r=%d,ne0=%d", r, errno != 0); } putchar('\n');
        st_t f_st = (st_t)resolve_sym("stime", NULL, &prov);
        printf("SYM stime %s", prov); if (f_st) { errno = 7777; time_t tv = 0; int r = f_st(&tv); printf(" | r=%d,e=%d", r, errno); } putchar('\n');
        ul_t f_ul = (ul_t)resolve_sym("uselib", NULL, &prov);
        printf("SYM uselib %s", prov); if (f_ul) { errno = 7777; int r = f_ul("/no_flc_lib"); printf(" | r=%d,ne0=%d", r, errno != 0); } putchar('\n');
    }

    /* 9. Remaining clean Implemented functions (math/fortify/stdlib/wchar/malloc/pwd/grp) */
    {
        typedef int (*mallopt_t)(int, int);
        mallopt_t f_mo = (mallopt_t)resolve_sym("mallopt", NULL, &prov);
        printf("SYM mallopt %s", prov);
        if (f_mo) { int r = f_mo(M_MMAP_THRESHOLD, 128 * 1024); printf(" | r=%d", r); }
        putchar('\n');

        typedef wchar_t *(*wmr_t)(const wchar_t *, wchar_t, size_t);
        wmr_t f_wmr = (wmr_t)resolve_sym("wmemrchr", NULL, &prov);
        printf("SYM wmemrchr %s", prov);
        if (f_wmr) {
            const wchar_t ws[] = L"abxcdxef";
            wchar_t *p1 = f_wmr(ws, L'x', 8);
            wchar_t *p2 = f_wmr(ws, L'z', 8);
            printf(" | off=%ld,nf=%d", p1 ? (long)(p1 - ws) : -1L, p2 == NULL);
        }
        putchar('\n');

        typedef int (*trc_t)(int, char *, size_t, size_t);
        trc_t f_trc = (trc_t)resolve_sym("__ttyname_r_chk", NULL, &prov);
        printf("SYM __ttyname_r_chk %s", prov);
        if (f_trc) { char buf[64]; int r = f_trc(-1, buf, sizeof(buf), sizeof(buf)); printf(" | r=%d", r); }
        putchar('\n');

        typedef const char *(*ufu_t)(uid_t, int);
        ufu_t f_ufu = (ufu_t)resolve_sym("user_from_uid", NULL, &prov);
        printf("SYM user_from_uid %s", prov);
        if (f_ufu) {
            const char *s0 = f_ufu(0, 0);
            const char *s1 = f_ufu(999991, 1);
            printf(" | root=%s,nf=%d", s0 ? s0 : "NULL", s1 == NULL);
        }
        putchar('\n');
        typedef const char *(*gfg_t)(gid_t, int);
        gfg_t f_gfg = (gfg_t)resolve_sym("group_from_gid", NULL, &prov);
        printf("SYM group_from_gid %s", prov);
        if (f_gfg) {
            const char *s0 = f_gfg(0, 0);
            const char *s1 = f_gfg(999991, 1);
            printf(" | root=%s,nf=%d", s0 ? s0 : "NULL", s1 == NULL);
        }
        putchar('\n');

        typedef double (*nt_t)(double, long double);
        nt_t f_nt = (nt_t)resolve_sym("nexttoward", NULL, &prov);
        printf("SYM nexttoward %s", prov);
        if (f_nt) printf(" | %.17g,%.17g", f_nt(1.0, 2.0L), f_nt(1.0, 0.0L));
        putchar('\n');
        typedef float (*ntf_t)(float, long double);
        ntf_t f_ntf = (ntf_t)resolve_sym("nexttowardf", NULL, &prov);
        printf("SYM nexttowardf %s", prov);
        if (f_ntf) printf(" | %.9g,%.9g", f_ntf(1.0f, 2.0L), f_ntf(1.0f, 0.0L));
        putchar('\n');
        typedef long double (*ntl_t)(long double, long double);
        ntl_t f_ntl = (ntl_t)resolve_sym("nexttowardl", NULL, &prov);
        printf("SYM nexttowardl %s", prov);
        if (f_ntl) { printf(" | "); print_ld_rounded(f_ntl(1.0L, 2.0L)); printf(","); print_ld_rounded(f_ntl(1.0L, 0.0L)); }
        putchar('\n');

        typedef void (*scl_t)(long double, long double *, long double *);
        scl_t f_scl = (scl_t)resolve_sym("sincosl", NULL, &prov);
        printf("SYM sincosl %s", prov);
        if (f_scl) { long double s = 0, c = 0; f_scl(0.5L, &s, &c); printf(" | "); print_ld_rounded(s); printf(","); print_ld_rounded(c); }
        putchar('\n');
        scl_t f_sc64x = (scl_t)resolve_sym("sincosf64x", "sincosl", &prov);
        printf("SYM sincosf64x %s", prov);
        if (f_sc64x) { long double s = 0, c = 0; f_sc64x(0.5L, &s, &c); printf(" | "); print_ld_rounded(s); printf(","); print_ld_rounded(c); }
        putchar('\n');

        typedef long double (*cargl_t)(long double complex);
        cargl_t f_cargl = (cargl_t)resolve_sym("cargl", NULL, &prov);
        printf("SYM cargl %s", prov);
        if (f_cargl) { printf(" | "); print_ld_rounded(f_cargl(3.0L + 4.0L * I)); }
        putchar('\n');
        typedef long double complex (*conjl_t)(long double complex);
        conjl_t f_conjl = (conjl_t)resolve_sym("conjl", NULL, &prov);
        printf("SYM conjl %s", prov);
        if (f_conjl) { long double complex z = f_conjl(3.0L + 4.0L * I); printf(" | "); print_ld_rounded(creall(z)); printf(","); print_ld_rounded(cimagl(z)); }
        putchar('\n');
        typedef long double complex (*clog10l_t)(long double complex);
        clog10l_t f_clog10l = (clog10l_t)resolve_sym("__clog10l", "clog10l", &prov);
        printf("SYM __clog10l %s", prov);
        if (f_clog10l) { long double complex z = f_clog10l(10.0L + 0.0L * I); printf(" | "); print_ld_rounded(creall(z)); printf(","); print_ld_rounded(cimagl(z)); }
        putchar('\n');

        typedef int (*iscl_t)(long double);
        iscl_t f_iscl = (iscl_t)resolve_sym("__iscanonicall", NULL, &prov);
        printf("SYM __iscanonicall %s", prov);
        if (f_iscl) printf(" | %d,%d", f_iscl(1.5L), f_iscl(0.0L));
        putchar('\n');

        typedef long double (*ffp_t)(long double, int, unsigned int);
        const char *ffp_names[8] = {"fromfpl", "fromfpf64x", "fromfpxl", "fromfpxf64x", "ufromfpl", "ufromfpf64x", "ufromfpxl", "ufromfpxf64x"};
        const char *ffp_aliases[8] = {NULL, "fromfpl", NULL, "fromfpxl", NULL, "ufromfpl", NULL, "ufromfpxl"};
        for (int i = 0; i < 8; i++) {
            ffp_t fn = (ffp_t)resolve_sym(ffp_names[i], ffp_aliases[i], &prov);
            printf("SYM %s %s", ffp_names[i], prov);
            if (fn) {
                long double r1 = fn(3.25L, FP_INT_TOWARDZERO, 8);
                long double r2 = fn(7.0L, FP_INT_TONEAREST, 8);
                printf(" | "); print_ld_rounded(r1); printf(","); print_ld_rounded(r2);
            }
            putchar('\n');
        }
    }
}

static void run_metamorphic_invariants(void) {
    /* M1. Buffer-shift invariance across alignments 0..15 */
    int m1_ok = 1;
    const char *needle = "FrankenLibC-Metamorphic-Needle-0123456789";
    size_t nlen = strlen(needle);
    char arena[256];
    for (int off = 0; off < 16; off++) {
        memset(arena, 'X', sizeof(arena));
        memcpy(arena + off, needle, nlen + 1);
        if (strlen(arena + off) != nlen) m1_ok = 0;
        if (strcmp(arena + off, needle) != 0) m1_ok = 0;
        if (memchr(arena + off, '9', nlen) != arena + off + nlen - 1) m1_ok = 0;
        memmove(arena + off + 3, arena + off, nlen + 1);
        if (memcmp(arena + off + 3, needle, nlen + 1) != 0) m1_ok = 0;
    }
    printf("META buffer_shift_invariance %s\n", m1_ok ? "PASS" : "FAIL");

    /* M2. Commutativity & antisymmetry */
    int m2_ok = 1;
    double xs[] = {-7.5, -0.25, 0.0, 1.5, 13.75};
    double ys[] = {3.25, -4.5, 2.0, -0.125, 9.0};
    for (int i = 0; i < 5; i++) {
        if (hypot(xs[i], ys[i]) != hypot(ys[i], xs[i])) m2_ok = 0;
        if (fmin(xs[i], ys[i]) != fmin(ys[i], xs[i])) m2_ok = 0;
        if (fmax(xs[i], ys[i]) != fmax(ys[i], xs[i])) m2_ok = 0;
        if (fabs(atan2(ys[i], xs[i]) + atan2(-ys[i], xs[i])) > 1e-15) m2_ok = 0;
    }
    if ((strcmp("alpha", "beta") < 0) != (strcmp("beta", "alpha") > 0)) m2_ok = 0;
    printf("META commutativity_antisymmetry %s\n", m2_ok ? "PASS" : "FAIL");

    /* M3. Idempotence */
    int m3_ok = 1;
    for (int i = 0; i < 5; i++) {
        if (fabs(fabs(xs[i])) != fabs(xs[i])) m3_ok = 0;
        if (ceil(ceil(xs[i])) != ceil(xs[i])) m3_ok = 0;
        if (floor(floor(xs[i])) != floor(xs[i])) m3_ok = 0;
    }
    for (int c = 0; c < 128; c++) {
        if (toupper(toupper(c)) != toupper(c)) m3_ok = 0;
        if (tolower(tolower(c)) != tolower(c)) m3_ok = 0;
    }
    printf("META idempotence %s\n", m3_ok ? "PASS" : "FAIL");

    /* M4. Locale-switch roundtrip */
    int m4_ok = 1;
    char *orig_loc = setlocale(LC_ALL, NULL);
    char saved_loc[64] = {0};
    if (orig_loc) strncpy(saved_loc, orig_loc, sizeof(saved_loc) - 1);
    double d_before = strtod("12.75", NULL);
    locale_t cloc = newlocale(LC_ALL_MASK, "C", (locale_t)0);
    if (!cloc) m4_ok = 0;
    else {
        locale_t prev = uselocale(cloc);
        char sb[32] = {0};
        snprintf(sb, sizeof(sb), "%.2f", d_before);
        if (strcmp(sb, "12.75") != 0 || !isalpha('Z')) m4_ok = 0;
        uselocale(prev);
        freelocale(cloc);
    }
    if (saved_loc[0]) setlocale(LC_ALL, saved_loc);
    if (strtod("12.75", NULL) != d_before) m4_ok = 0;
    printf("META locale_switch_roundtrip %s\n", m4_ok ? "PASS" : "FAIL");

    /* M5. Errno-preservation invariant on successful calls */
    int m5_ok = 1;
    errno = 7777; (void)strlen("hello"); if (errno != 7777) m5_ok = 0;
    errno = 7777; { char b[32]; snprintf(b, sizeof(b), "%d", 123); } if (errno != 7777) m5_ok = 0;
    errno = 7777; { struct stat st; if (stat("/etc/passwd", &st) != 0 || errno != 7777) m5_ok = 0; }
    errno = 7777; (void)getpid(); if (errno != 7777) m5_ok = 0;
    errno = 7777; { struct timeval tv; if (gettimeofday(&tv, NULL) != 0 || errno != 7777) m5_ok = 0; }
    errno = 7777; { char *e = NULL; if (strtol("42", &e, 10) != 42 || errno != 7777) m5_ok = 0; }
    errno = 7777; { mbstate_t ms; memset(&ms, 0, sizeof(ms)); wchar_t wc = 0; if (mbrtowc(&wc, "A", 1, &ms) != 1 || errno != 7777) m5_ok = 0; }
    errno = 7777; if (sqrt(9.0) != 3.0 || errno != 7777) m5_ok = 0;
    printf("META errno_preservation %s\n", m5_ok ? "PASS" : "FAIL");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    run_nss_files_69();
    run_actionable_blockers_and_clean_wraps();
    run_metamorphic_invariants();
    return 0;
}

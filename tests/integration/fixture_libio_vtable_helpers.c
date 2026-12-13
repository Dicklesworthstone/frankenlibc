/* fixture_libio_vtable_helpers.c — Live GNU differential test for
 * glibc stdio vtable helpers:
 *   __overflow, __uflow, __underflow, __woverflow, __wuflow, __wunderflow
 */
#define _GNU_SOURCE
#include <errno.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <wchar.h>

extern int __overflow(FILE *fp, int c);
extern int __uflow(FILE *fp);
extern int __underflow(FILE *fp);
extern wint_t __woverflow(FILE *fp, wint_t wc);
extern wint_t __wuflow(FILE *fp);
extern wint_t __wunderflow(FILE *fp);

static FILE *open_unlinked_tmpfile(void) {
    const char *dir = getenv("FLC_WAVE_TMP");
    if (dir && dir[0]) {
        char pat[512];
        snprintf(pat, sizeof(pat), "%s/flc_libio_tmp_XXXXXX", dir);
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

static void test_narrow_tmpfile(void) {
    printf("=== NARROW TMPFILE ===\n");
    FILE *fp = open_unlinked_tmpfile();
    if (!fp) {
        printf("tmpfile failed\n");
        return;
    }
    int r1 = __overflow(fp, 'H');
    int r2 = __overflow(fp, 'i');
    int r3 = __overflow(fp, '!');
    int r4 = __overflow(fp, EOF);
    printf("overflow: %d %d %d flush=%d ferror=%d\n", r1, r2, r3, r4, ferror(fp));

    rewind(fp);
    int u1 = __underflow(fp);
    int u2 = __underflow(fp);
    int g1 = __uflow(fp);
    int u3 = __underflow(fp);
    int g2 = fgetc(fp);
    int g3 = __uflow(fp);
    int g4 = __uflow(fp);
    int u4 = __underflow(fp);
    printf("read: under1=%d under2=%d uflow1=%d under3=%d fgetc=%d uflow3=%d uflow_eof=%d under_eof=%d feof=%d ferror=%d\n",
           u1, u2, g1, u3, g2, g3, g4, u4, feof(fp) != 0, ferror(fp) != 0);
    fclose(fp);
}

static void test_narrow_direction_errors(void) {
    printf("=== NARROW DIRECTION ERRORS ===\n");
    int pfd[2];
    if (pipe(pfd) != 0) return;
    FILE *rfp = fdopen(pfd[0], "r");
    FILE *wfp = fdopen(pfd[1], "w");
    if (!rfp || !wfp) {
        if (rfp) fclose(rfp); else close(pfd[0]);
        if (wfp) fclose(wfp); else close(pfd[1]);
        fprintf(stderr, "FATAL: fdopen failed\n");
        exit(1);
    }

    /* Write through wfp via __overflow, flush via __overflow(EOF) */
    int w1 = __overflow(wfp, 'X');
    int w2 = __overflow(wfp, 'Y');
    int wf = __overflow(wfp, EOF);
    printf("pipe_write: %d %d flush=%d\n", w1, w2, wf);

    /* Calling __overflow on read-only stream must fail with EOF */
    int bad_w = __overflow(rfp, 'Z');
    int bad_w_err = ferror(rfp) != 0;
    clearerr(rfp);

    /* Calling __uflow/__underflow on write-only stream must fail with EOF */
    int bad_r1 = __underflow(wfp);
    int bad_r2 = __uflow(wfp);
    clearerr(wfp);
    printf("dir_errors: bad_w=%d(err=%d) bad_r1=%d bad_r2=%d\n",
           bad_w, bad_w_err, bad_r1, bad_r2);

    /* Close write end, drain via __underflow + __uflow */
    fclose(wfp);
    int p1 = __underflow(rfp);
    int c1 = __uflow(rfp);
    int c2 = __uflow(rfp);
    int c3 = __uflow(rfp);
    printf("pipe_read: peek=%d c1=%d c2=%d eof=%d feof=%d\n",
           p1, c1, c2, c3, feof(rfp) != 0);
    fclose(rfp);
}

static void test_wide_tmpfile(void) {
    printf("=== WIDE TMPFILE ===\n");
    setlocale(LC_CTYPE, "C.UTF-8");
    FILE *fp = open_unlinked_tmpfile();
    if (!fp) {
        printf("tmpfile failed\n");
        return;
    }
    int orient = fwide(fp, 1);
    wint_t w1 = __woverflow(fp, L'A');
    wint_t w2 = __woverflow(fp, 0x00E9); /* é */
    wint_t w3 = __woverflow(fp, 0x3042); /* あ */
    wint_t wf = __woverflow(fp, WEOF);
    printf("woverflow: orient=%d w1=U+%04X w2=U+%04X w3=U+%04X flush=%u ferror=%d\n",
           orient > 0 ? 1 : orient, (unsigned)w1, (unsigned)w2, (unsigned)w3,
           (unsigned)wf, ferror(fp) != 0);

    rewind(fp);
    wint_t p1 = __wunderflow(fp);
    wint_t p2 = __wunderflow(fp);
    wint_t g1 = __wuflow(fp);
    wint_t p3 = __wunderflow(fp);
    wint_t g2 = fgetwc(fp);
    wint_t g3 = __wuflow(fp);
    wint_t g4 = __wuflow(fp);
    wint_t p4 = __wunderflow(fp);
    printf("wread: p1=U+%04X p2=U+%04X g1=U+%04X p3=U+%04X fgetwc=U+%04X g3=U+%04X g4_weof=%d p4_weof=%d feof=%d ferror=%d\n",
           (unsigned)p1, (unsigned)p2, (unsigned)g1, (unsigned)p3,
           (unsigned)g2, (unsigned)g3, g4 == WEOF, p4 == WEOF,
           feof(fp) != 0, ferror(fp) != 0);
    fclose(fp);
}

static void test_wide_pipe_and_fmemopen(void) {
    printf("=== WIDE MEMSTREAM & PIPE ===\n");
    setlocale(LC_CTYPE, "C.UTF-8");
    char raw[64];
    memset(raw, 0, sizeof(raw));
    FILE *mfp = fmemopen(raw, sizeof(raw), "w+");
    if (mfp) {
        __overflow(mfp, 'M');
        __overflow(mfp, 'e');
        __overflow(mfp, 'm');
        __overflow(mfp, EOF);
        rewind(mfp);
        int a = __underflow(mfp);
        int b = __uflow(mfp);
        int c = __uflow(mfp);
        int d = __uflow(mfp);
        printf("fmemopen_narrow: peek=%d r=%d,%d,%d\n", a, b, c, d);
        fclose(mfp);
    }

    int pfd[2];
    if (pipe(pfd) == 0) {
        FILE *rfp = fdopen(pfd[0], "r");
        FILE *wfp = fdopen(pfd[1], "w");
        fwide(wfp, 1);
        fwide(rfp, 1);
        __woverflow(wfp, 0x03B1); /* α */
        __woverflow(wfp, 0x03B2); /* β */
        __woverflow(wfp, WEOF);
        fclose(wfp);
        wint_t pa = __wunderflow(rfp);
        wint_t ga = __wuflow(rfp);
        wint_t gb = __wuflow(rfp);
        wint_t ge = __wuflow(rfp);
        printf("wide_pipe: peek=U+%04X a=U+%04X b=U+%04X weof=%d feof=%d\n",
               (unsigned)pa, (unsigned)ga, (unsigned)gb, ge == WEOF, feof(rfp) != 0);
        fclose(rfp);
    }
}

int main(void) {
    test_narrow_tmpfile();
    test_narrow_direction_errors();
    test_wide_tmpfile();
    test_wide_pipe_and_fmemopen();
    return 0;
}

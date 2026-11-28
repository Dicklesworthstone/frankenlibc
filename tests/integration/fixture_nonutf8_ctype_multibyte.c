/* fixture_nonutf8_ctype_multibyte.c — Live GNU differential test for
 * non-UTF-8 multibyte LC_CTYPE codecs (ISO-8859-1, EUC-JP, SHIFT_JIS, GB18030).
 *
 * Expects LOCPATH to point to a directory with compiled glibc locales:
 *   en_US.ISO-8859-1, ja_JP.EUC-JP, ja_JP.SHIFT_JIS, zh_CN.GB18030
 */
#define _GNU_SOURCE
#include <errno.h>
#include <langinfo.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

static void test_locale_codec(
    const char *loc_name,
    const unsigned char *valid_seq,
    size_t valid_len,
    const wchar_t *roundtrip_wcs,
    size_t roundtrip_len,
    const unsigned char *invalid_seq,
    size_t invalid_len,
    wchar_t unrep_wc
) {
    printf("=== LOCALE %s ===\n", loc_name);
    const char *got = setlocale(LC_CTYPE, loc_name);
    printf("setlocale=%s codeset=%s mb_cur_max=%zu\n",
           got ? got : "(null)",
           nl_langinfo(CODESET),
           (size_t)MB_CUR_MAX);
    if (!got) {
        fprintf(stderr, "FATAL: required locale %s not installed in LOCPATH\n", loc_name);
        exit(1);
    }

    /* 1. Full sequence mbrtowc walk */
    mbstate_t st;
    memset(&st, 0, sizeof(st));
    const char *p = (const char *)valid_seq;
    size_t rem = valid_len;
    printf("mbrtowc_walk:");
    while (rem > 0) {
        wchar_t wc = 0;
        errno = 0;
        size_t n = mbrtowc(&wc, p, rem, &st);
        printf(" (n=%zd,wc=U+%04X,e=%d,init=%d)", (ssize_t)n, (unsigned)wc, errno, mbsinit(&st));
        if (n == (size_t)-1 || n == (size_t)-2) {
            break;
        }
        if (n == 0) {
            p++;
            rem--;
        } else {
            p += n;
            rem -= n;
        }
    }
    printf("\n");

    /* 2. Byte-by-byte restartable mbrtowc + mbrlen */
    memset(&st, 0, sizeof(st));
    mbstate_t st_len;
    memset(&st_len, 0, sizeof(st_len));
    printf("byte_by_byte:");
    for (size_t i = 0; i < valid_len; i++) {
        wchar_t wc = 0x5555;
        errno = 0;
        size_t n1 = mbrtowc(&wc, (const char *)&valid_seq[i], 1, &st);
        int e1 = errno;
        errno = 0;
        size_t n2 = mbrlen((const char *)&valid_seq[i], 1, &st_len);
        int e2 = errno;
        printf(" [%zu:n=%zd/%zd,wc=U+%04X,e=%d/%d,init=%d/%d]",
               i, (ssize_t)n1, (ssize_t)n2,
               (n1 == (size_t)-2 || n1 == (size_t)-1) ? 0u : (unsigned)wc,
               e1, e2, mbsinit(&st), mbsinit(&st_len));
    }
    printf("\n");

    /* 3. wcrtomb roundtrip + mbstowcs + wcstombs + mbsrtowcs + wcsrtombs */
    unsigned char enc_buf[128];
    size_t enc_pos = 0;
    memset(&st, 0, sizeof(st));
    printf("wcrtomb:");
    for (size_t i = 0; i < roundtrip_len; i++) {
        char tmp[16];
        errno = 0;
        size_t n = wcrtomb(tmp, roundtrip_wcs[i], &st);
        printf(" (wc=U+%04X->n=%zd,e=%d:", (unsigned)roundtrip_wcs[i], (ssize_t)n, errno);
        if (n != (size_t)-1 && n <= sizeof(tmp)) {
            for (size_t j = 0; j < n; j++) {
                printf("%02X", (unsigned char)tmp[j]);
                if (enc_pos < sizeof(enc_buf) - 1) {
                    enc_buf[enc_pos++] = (unsigned char)tmp[j];
                }
            }
        }
        printf(")");
    }
    enc_buf[enc_pos] = 0;
    printf("\n");

    wchar_t dec_wcs[64];
    memset(dec_wcs, 0, sizeof(dec_wcs));
    errno = 0;
    size_t n_mbstowcs = mbstowcs(dec_wcs, (const char *)enc_buf, 64);
    printf("mbstowcs: n=%zd e=%d match=%d\n",
           (ssize_t)n_mbstowcs, errno,
           (n_mbstowcs == roundtrip_len && memcmp(dec_wcs, roundtrip_wcs, roundtrip_len * sizeof(wchar_t)) == 0));

    char re_enc[128];
    memset(re_enc, 0, sizeof(re_enc));
    errno = 0;
    size_t n_wcstombs = wcstombs(re_enc, dec_wcs, sizeof(re_enc));
    printf("wcstombs: n=%zd e=%d match=%d\n",
           (ssize_t)n_wcstombs, errno,
           (n_wcstombs == enc_pos && memcmp(re_enc, enc_buf, enc_pos) == 0));

    /* mbsrtowcs / wcsrtombs / mbsnrtowcs / wcsnrtombs */
    const char *src_mb = (const char *)enc_buf;
    wchar_t dec2[64];
    memset(&st, 0, sizeof(st));
    errno = 0;
    size_t nr1 = mbsrtowcs(dec2, &src_mb, 64, &st);
    printf("mbsrtowcs: n=%zd src_null=%d e=%d match=%d\n",
           (ssize_t)nr1, src_mb == NULL, errno,
           (nr1 == roundtrip_len && memcmp(dec2, roundtrip_wcs, roundtrip_len * sizeof(wchar_t)) == 0));

    const wchar_t *src_wc = dec2;
    char re2[128];
    memset(&st, 0, sizeof(st));
    errno = 0;
    size_t nr2 = wcsrtombs(re2, &src_wc, sizeof(re2), &st);
    printf("wcsrtombs: n=%zd src_null=%d e=%d match=%d\n",
           (ssize_t)nr2, src_wc == NULL, errno,
           (nr2 == enc_pos && memcmp(re2, enc_buf, enc_pos) == 0));

    const char *src_mb_n = (const char *)enc_buf;
    wchar_t dec3[64];
    memset(&st, 0, sizeof(st));
    errno = 0;
    size_t nr3 = mbsnrtowcs(dec3, &src_mb_n, enc_pos, 64, &st);
    printf("mbsnrtowcs: n=%zd e=%d match=%d\n",
           (ssize_t)nr3, errno,
           (nr3 == roundtrip_len && memcmp(dec3, roundtrip_wcs, roundtrip_len * sizeof(wchar_t)) == 0));

    const wchar_t *src_wc_n = dec3;
    char re3[128];
    memset(&st, 0, sizeof(st));
    errno = 0;
    size_t nr4 = wcsnrtombs(re3, &src_wc_n, roundtrip_len, sizeof(re3), &st);
    printf("wcsnrtombs: n=%zd e=%d match=%d\n",
           (ssize_t)nr4, errno,
           (nr4 == enc_pos && memcmp(re3, enc_buf, enc_pos) == 0));

    /* 4. mblen on ASCII lead, multibyte char (valid_seq + 1), & NUL */
    mblen(NULL, 0);
    errno = 0;
    int ml1 = mblen((const char *)valid_seq, valid_len);
    int ml_mb = (valid_len > 1) ? mblen((const char *)(valid_seq + 1), valid_len - 1) : 0;
    int ml_nul = mblen("", 1);
    printf("mblen: first=%d mb=%d nul=%d e=%d\n", ml1, ml_mb, ml_nul, errno);

    /* 5. Invalid byte sequence -> (size_t)-1, EILSEQ */
    if (invalid_len > 0) {
        wchar_t wc = 0;
        memset(&st, 0, sizeof(st));
        errno = 0;
        size_t n_inv = mbrtowc(&wc, (const char *)invalid_seq, invalid_len, &st);
        printf("invalid_mbrtowc: n=%zd eilseq=%d\n", (ssize_t)n_inv, errno == EILSEQ);
    }

    /* 6. Unrepresentable wide char -> (size_t)-1, EILSEQ */
    if (unrep_wc != 0) {
        char tmp[16];
        memset(&st, 0, sizeof(st));
        errno = 0;
        size_t n_unrep = wcrtomb(tmp, unrep_wc, &st);
        printf("unrep_wcrtomb: n=%zd eilseq=%d\n", (ssize_t)n_unrep, errno == EILSEQ);
    }

    /* 7. btowc / wctob on ASCII and high byte */
    printf("btowc(A)=U+%04X btowc(0xE9)=U+%04X wctob(A)=%d wctob(U+00E9)=%d\n",
           (unsigned)btowc('A'), (unsigned)btowc(0xE9), wctob(L'A'), wctob(0x00E9));

    /* 8. Thread-local newlocale / uselocale roundtrip on non-ASCII char */
    locale_t loc_obj = newlocale(LC_CTYPE_MASK, loc_name, (locale_t)0);
    if (loc_obj != (locale_t)0) {
        setlocale(LC_CTYPE, "C");
        locale_t prev = uselocale(loc_obj);
        wchar_t wc = 0;
        memset(&st, 0, sizeof(st));
        size_t n = mbrtowc(&wc, (const char *)(valid_seq + 1), valid_len - 1, &st);
        printf("uselocale: codeset=%s mb_n=%zd wc=U+%04X\n",
               nl_langinfo_l(CODESET, loc_obj), (ssize_t)n, (unsigned)wc);
        uselocale(prev);
        freelocale(loc_obj);
    } else {
        printf("uselocale: newlocale_failed errno=%d\n", errno);
    }
}

int main(void) {
    /* ISO-8859-1: 'A', U+00E9 (0xE9), U+00FF (0xFF), 'z' */
    const unsigned char latin1_seq[] = {'A', 0xE9, 0xFF, 'z'};
    const wchar_t latin1_wcs[] = {L'A', 0x00E9, 0x00FF, L'z'};
    test_locale_codec("en_US.ISO-8859-1", latin1_seq, sizeof(latin1_seq),
                      latin1_wcs, 4, NULL, 0, 0x3042);

    /* EUC-JP: 'A', U+3042 (A4 A2), U+FF71 halfwidth katakana (8E B1), U+6F22 (B4 C1) */
    const unsigned char eucjp_seq[] = {'A', 0xA4, 0xA2, 0x8E, 0xB1, 0xB4, 0xC1};
    const wchar_t eucjp_wcs[] = {L'A', 0x3042, 0xFF71, 0x6F22};
    const unsigned char eucjp_inv[] = {0xA1, 0x41};
    test_locale_codec("ja_JP.EUC-JP", eucjp_seq, sizeof(eucjp_seq),
                      eucjp_wcs, 4, eucjp_inv, sizeof(eucjp_inv), 0x1F600);

    /* SHIFT_JIS: 'A', U+3042 (82 A0), U+FF71 halfwidth katakana (B1), U+6F22 (8A BF) */
    const unsigned char sjis_seq[] = {'A', 0x82, 0xA0, 0xB1, 0x8A, 0xBF};
    const wchar_t sjis_wcs[] = {L'A', 0x3042, 0xFF71, 0x6F22};
    const unsigned char sjis_inv[] = {0x80, 0x40};
    test_locale_codec("ja_JP.SHIFT_JIS", sjis_seq, sizeof(sjis_seq),
                      sjis_wcs, 4, sjis_inv, sizeof(sjis_inv), 0x1F600);

    /* GB18030: 'A', U+4E2D (D6 D0), U+00E9 (A8 A6), U+1F600 (94 39 FC 38) */
    const unsigned char gb_seq[] = {'A', 0xD6, 0xD0, 0xA8, 0xA6, 0x94, 0x39, 0xFC, 0x38};
    const wchar_t gb_wcs[] = {L'A', 0x4E2D, 0x00E9, 0x1F600};
    const unsigned char gb_inv[] = {0xFF, 0x30};
    test_locale_codec("zh_CN.GB18030", gb_seq, sizeof(gb_seq),
                      gb_wcs, 4, gb_inv, sizeof(gb_inv), 0);

    return 0;
}

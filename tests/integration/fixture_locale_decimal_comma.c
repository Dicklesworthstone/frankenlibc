/* A locale whose LC_NUMERIC radix is ',' and thousands separator '.'
 * (de_DE.UTF-8): printf's %f/%e/%a radix, %' grouping, strtod's radix and
 * localeconv, both for the global locale (setlocale) and for one thread
 * (uselocale), then back to C. The smoke runner compiles de_DE into a private
 * LOCPATH with localedef; without it every line is the skip line. Output
 * matches glibc.
 */
#define _GNU_SOURCE
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

extern long __strtol_internal(const char *, char **, int, int);
extern unsigned long long __wcstoull_internal(const wchar_t *, wchar_t **, int, int);

static void show(const char *tag) {
    char buf[200];
    struct lconv *lc = localeconv();
    char *end;
    double d = strtod("3,25xyz", &end);
    double e = strtod("3.25xyz", &end);
    snprintf(buf, sizeof buf, "%f|%.2f|%g|%e|%'d|%'.1f|%a", 1234.5, 0.25, 1e-5, 12.5, 1234567,
             12345.25, 1.5);
    printf("%s: [%s] radix=[%s] thou=[%s] strtod(3,25)=%g strtod(3.25)=%g end=[%s]\n", tag, buf,
           lc->decimal_point, lc->thousands_sep, d, e, end);
    const char *input = "-1.234.567!";
    const wchar_t *malformed = L"12.34.567!";
    wchar_t *wend;
    long grouped = __strtol_internal(input, &end, 10, 1);
    unsigned long long prefix = __wcstoull_internal(malformed, &wend, 10, 1);
    printf("%s: grouped=%ld@%td malformed=%llu@%td\n",
           tag, grouped, end - input, prefix, wend - malformed);
    int decimal = -1, used = -1;
    int nr = sscanf("1.234.567!", "%'d%n", &decimal, &used);
    double amount = -1;
    int wide_used = -1;
    int wr = swscanf(L"1.234,5!", L"%'lf%n", &amount, &wide_used);
    FILE *stream = tmpfile();
    if (!stream) {
        perror("tmpfile");
        exit(1);
    }
    fputs("12.34.567!", stream);
    rewind(stream);
    int partial = -1;
    int fr = fscanf(stream, "%'d", &partial);
    int next = getc(stream);
    fclose(stream);
    printf("%s: scanf=%d/%d@%d wide=%d/%g@%d stream=%d/%d next=%c\n",
           tag, nr, decimal, used, wr, amount, wide_used, fr, partial, next);
}

int main(void) {
    show("C");
    if (!setlocale(LC_ALL, "de_DE.UTF-8")) {
        puts("de_DE.UTF-8 not available: skipped");
        return 0;
    }
    show("de global");
    setlocale(LC_ALL, "C");
    locale_t l = newlocale(LC_ALL_MASK, "de_DE.UTF-8", (locale_t)0);
    uselocale(l);
    show("de uselocale");
    uselocale(LC_GLOBAL_LOCALE);
    show("C again");
    freelocale(l);
    return 0;
}

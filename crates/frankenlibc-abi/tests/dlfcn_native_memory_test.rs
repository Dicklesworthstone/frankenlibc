#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::ffi::{CStr, CString, OsStr, c_char, c_int, c_void};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use frankenlibc_abi::{
    ctype_abi as ctype, dlfcn_abi as dl, errno_abi as errno, glibc_internal_abi as internal,
    locale_abi as locale, malloc_abi as allocation, mmap_abi as mapping, stdlib_abi as stdlib,
    string_abi as strings, unistd_abi as unistd, wchar_abi as wide,
};
use frankenlibc_core::elf::ElfLoader;

#[path = "common/dlsym_oracle.rs"]
mod dlsym_oracle;

type Open = unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void;
type Close = unsafe extern "C" fn(*mut c_void) -> c_int;
type Sym = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
type Run = unsafe extern "C" fn() -> c_int;
type Function = unsafe extern "C" fn(u32) -> *mut c_void;
type Dynamic = unsafe extern "C" fn(*const c_char, *const c_char) -> *mut c_void;

const SOURCE: &str = r#"#define _GNU_SOURCE
#include <stdlib.h>
#include <string.h>
#include <malloc.h>
#include <dlfcn.h>
#include <stdint.h>
#include <errno.h>
#include <sys/mman.h>
#include <unistd.h>
#include <wchar.h>
#include <locale.h>
#include <langinfo.h>

extern locale_t __newlocale(int, const char *, locale_t);
extern locale_t __duplocale(locale_t);
extern void __freelocale(locale_t);
extern locale_t __uselocale(locale_t);
extern char *__nl_langinfo_l(nl_item, locale_t);
extern double __strtod_l(const char *, char **, locale_t);
extern float __strtof_l(const char *, char **, locale_t);
extern long double __strtold_l(const char *, char **, locale_t);
extern double __wcstod_l(const wchar_t *, wchar_t **, locale_t);
extern float __wcstof_l(const wchar_t *, wchar_t **, locale_t);
extern long double __wcstold_l(const wchar_t *, wchar_t **, locale_t);

#ifdef LOCAL_COMPARE
int memcmp(const void *left, const void *right, size_t n) {
    (void)left; (void)right; (void)n; return -23;
}
#endif
#ifdef PATTERN_CLIENT
#include <fnmatch.h>
#include <regex.h>

void *pattern_import(unsigned index) {
    switch (index) {
        case 0: return (void *)fnmatch;
        case 1: return (void *)regcomp;
        case 2: return (void *)regexec;
        case 3: return (void *)regerror;
        case 4: return (void *)regfree;
        default: return NULL;
    }
}

regex_t *pattern_compile(void) {
    regex_t *compiled = malloc(sizeof(*compiled));
    if (compiled && regcomp(compiled, "(ab)c", REG_EXTENDED) != 0) {
        free(compiled);
        return NULL;
    }
    return compiled;
}

int pattern_finish(regex_t *compiled) {
    regmatch_t groups[2];
    int status = regexec(compiled, "xxabc!", 2, groups, 0);
    if (status || groups[0].rm_so != 2 || groups[0].rm_eo != 5 ||
        groups[1].rm_so != 2 || groups[1].rm_eo != 4) return __LINE__;
    if (regexec(compiled, "ab", 0, NULL, 0) != REG_NOMATCH) return __LINE__;

    /* Exercise the modern version's byte range across an embedded NUL. */
    typedef int (*execute_fn)(const regex_t *, const char *, size_t, regmatch_t *, int);
    execute_fn execute = (execute_fn)dlvsym(RTLD_DEFAULT, "regexec", "GLIBC_2.3.4");
    const char bytes[] = {'x', 0, 'a', 'b', 'c', '!'};
    groups[0] = (regmatch_t){2, 6};
    if (!execute || execute(compiled, bytes, 2, groups, REG_STARTEND) ||
        groups[0].rm_so != 2 || groups[0].rm_eo != 5) return __LINE__;

    /* Old callers search the terminated string regardless of range fields.
       Use a terminated input for both versions, including the anchor checks. */
    execute_fn legacy = (execute_fn)dlvsym(RTLD_DEFAULT, "regexec", "GLIBC_2.2.5");
    if (!legacy || legacy == execute) return __LINE__;
    groups[0] = (regmatch_t){0, 1};
    if (execute(compiled, "xxabc", 2, groups, REG_STARTEND) != REG_NOMATCH) return __LINE__;
    groups[0] = (regmatch_t){0, 1};
    if (legacy(compiled, "xxabc", 2, groups, REG_STARTEND | 0x1000) ||
        groups[0].rm_so != 2 || groups[0].rm_eo != 5) return __LINE__;
    regex_t anchored;
    if (regcomp(&anchored, "^abc$", REG_EXTENDED)) return __LINE__;
    groups[0] = (regmatch_t){0, 0};
    if (legacy(&anchored, "abc", 1, groups, REG_STARTEND | 0x1000) ||
        legacy(&anchored, "abc", 0, NULL, REG_NOTBOL | 0x1000) != REG_NOMATCH ||
        legacy(&anchored, "abc", 0, NULL, REG_NOTEOL | 0x1000) != REG_NOMATCH)
        return __LINE__;
    regfree(&anchored);

    char message[4] = {'?', '?', '?', '!'};
    size_t needed = regerror(REG_NOMATCH, compiled, NULL, 0);
    if (needed <= 3 || regerror(REG_NOMATCH, compiled, message, 3) != needed ||
        message[0] == 0 || message[2] != 0 || message[3] != '!') return __LINE__;
    regfree(compiled);
    free(compiled);
    if (fnmatch("src/*.c", "src/main.c", FNM_PATHNAME) ||
        fnmatch("src/*.c", "src/sub/main.c", FNM_PATHNAME) != FNM_NOMATCH ||
        fnmatch("*", ".config", FNM_PERIOD) != FNM_NOMATCH) return __LINE__;
    return 0;
}
#endif

int memory_compare(void) { return memcmp("a", "b", 1); }
extern int memory_unknown_weak(void) __attribute__((weak));
int memory_weak_missing(void) { return memory_unknown_weak == 0; }
#ifdef STRONG_MISSING
extern int frankenlibc_memory_unknown_strong(void);
int memory_strong_missing(void) { return frankenlibc_memory_unknown_strong(); }
#endif

int memory_allocations(void) {
    unsigned char *p = calloc(64, 1);
    if (!p) return 1;
    for (int i = 0; i < 64; ++i) if (p[i] != 0) { free(p); return 2; }
    p[17] = 169;
    unsigned char *q = realloc(p, 512);
    if (!q) { free(p); return 3; }
    if (q[17] != 169 || malloc_usable_size(q) < 512) { free(q); return 4; }
    free(q);
    volatile size_t huge = SIZE_MAX;
    p = calloc(huge, 2);
    if (p) { free(p); return 5; }
    char *a = strdup("native-memory");
    char *b = strndup("native-memory", 6);
    int result = !a || !b || strcmp(a, "native-memory") || strcmp(b, "native");
    free(a); free(b);
    if (result) return 6;
    p = realloc(NULL, 37);
    if (!p) return 7;
    free(p);
    return 0;
}

int memory_strings(void) {
    const char s[] = "ab:abc:xyz";
    if (memchr(s, ':', 9) != s + 2 || memrchr(s, ':', 9) != s + 6) return 1;
    if (strchr(s, ':') != s + 2 || strrchr(s, ':') != s + 6) return 2;
    if (memcmp("abc", "abd", 3) >= 0 || strncmp("abc", "abd", 2) != 0) return 3;
    if (strnlen(s, 4) != 4 || strstr(s, "abc") != s + 3) return 4;
    if (strspn("aaab12", "ab") != 4 || strcspn("aab:cd", ":") != 3) return 5;
    const char accept[] = "ab:cd";
    if (strpbrk(accept, "x:") != accept + 2) return 6;
    char output[32]; memset(output, 165, sizeof output);
    if (strcpy(output, "abc") != output || strcmp(output, "abc")) return 7;
    if (strncpy(output, "x", 4) != output) return 8;
    if (output[0] != 'x' || output[1] || output[2] || output[3]) return 9;
    if (strcat(output, "yz") != output || strncat(output, "abcd", 2) != output) return 10;
    if (strcmp(output, "xyzab")) return 11;
    return 0;
}

#define SCALAR_CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)
#define FLOAT_CASE(function, character, text, expected, consumed, error) do { \
    const character *input = (text); \
    character *end = NULL; \
    errno = 1234; \
    SCALAR_CHECK(function(input, &end) == (expected)); \
    SCALAR_CHECK(end == input + (consumed) && errno == (error)); \
} while (0)

int memory_floating_conversions(void) {
    SCALAR_CHECK(atof(" \t-3.25tail") == -3.25);
    FLOAT_CASE(strtod, char, " \t-12.5tail", -12.5, 7, 1234);
    FLOAT_CASE(strtod, char, "0x1.8p+2!", 6.0, 8, 1234);
    FLOAT_CASE(strtod, char, "1e+", 1.0, 1, 1234);
    FLOAT_CASE(strtod, char, " no-number", 0.0, 0, 1234);
    FLOAT_CASE(strtod, char, "1e9999!", __builtin_inf(), 6, ERANGE);
    FLOAT_CASE(strtod, char, "1e-9999!", 0.0, 7, ERANGE);
    FLOAT_CASE(strtof, char, "0x1.8p-1!", 0.75f, 8, 1234);
    FLOAT_CASE(strtof, char, "1e+", 1.0f, 1, 1234);
    FLOAT_CASE(strtof, char, " no-number", 0.0f, 0, 1234);
    FLOAT_CASE(strtof, char, "1e9999!", __builtin_inff(), 6, ERANGE);
    FLOAT_CASE(strtof, char, "1e-9999!", 0.0f, 7, ERANGE);
    /* 2^-60 is visible in x87 extended precision but lost by an f64 shim. */
    FLOAT_CASE(strtold, char, "0x1.000000000000001p0!",
               0x1.000000000000001p0L, 21, 1234);
    FLOAT_CASE(strtold, char, " no-number", 0.0L, 0, 1234);
    FLOAT_CASE(strtold, char, "1e9999!", __builtin_infl(), 6, ERANGE);
    FLOAT_CASE(wcstod, wchar_t, L" \t-12.5tail", -12.5, 7, 1234);
    FLOAT_CASE(wcstod, wchar_t, L"0x1.8p+2!", 6.0, 8, 1234);
    FLOAT_CASE(wcstod, wchar_t, L"1e+", 1.0, 1, 1234);
    FLOAT_CASE(wcstod, wchar_t, L" no-number", 0.0, 0, 1234);
    FLOAT_CASE(wcstod, wchar_t, L"1e9999!", __builtin_inf(), 6, ERANGE);
    FLOAT_CASE(wcstof, wchar_t, L"0x1.8p-1!", 0.75f, 8, 1234);
    FLOAT_CASE(wcstof, wchar_t, L"1e-9999!", 0.0f, 7, ERANGE);
    FLOAT_CASE(wcstold, wchar_t, L"0x1.000000000000001p0!",
               0x1.000000000000001p0L, 21, 1234);
    FLOAT_CASE(wcstold, wchar_t, L"1e9999!", __builtin_infl(), 6, ERANGE);
    union { double value; uint64_t bits; } negative_double = {strtod("-0", NULL)};
    union { float value; uint32_t bits; } negative_float = {wcstof(L"-0", NULL)};
    SCALAR_CHECK(negative_double.bits == UINT64_C(0x8000000000000000));
    SCALAR_CHECK(negative_float.bits == UINT32_C(0x80000000));
    char *end = NULL;
    const char nan[] = "NAN(payload)!";
    double value = strtod(nan, &end);
    SCALAR_CHECK(value != value && end == nan + 12);
    return 0;
}

#define LOCALE_FLOAT_CASE(function, character, text, expected, consumed, loc) do { \
    const character *input = (text); \
    character *end = NULL; \
    errno = 1234; \
    SCALAR_CHECK(function(input, &end, loc) == (expected)); \
    SCALAR_CHECK(end == input + (consumed) && errno == 1234); \
} while (0)

int memory_locales(const char *name) {
    SCALAR_CHECK(setlocale(LC_ALL, "C") != NULL);
    locale_t c = __newlocale(LC_ALL_MASK, "C", (locale_t)0);
    locale_t numeric = newlocale(LC_NUMERIC_MASK, name, (locale_t)0);
    SCALAR_CHECK(c && numeric);
    SCALAR_CHECK(!strcmp(nl_langinfo_l(RADIXCHAR, numeric), ","));
    SCALAR_CHECK(!strcmp(__nl_langinfo_l(RADIXCHAR, c), "."));
    locale_t duplicate = __duplocale(numeric);
    SCALAR_CHECK(duplicate != (locale_t)0);
    freelocale(numeric);
    SCALAR_CHECK(!strcmp(nl_langinfo_l(RADIXCHAR, duplicate), ","));
    locale_t thread = duplocale(duplicate);
    SCALAR_CHECK(thread != (locale_t)0);
    locale_t previous = uselocale(thread);
    SCALAR_CHECK(previous != (locale_t)0);
    SCALAR_CHECK(__uselocale((locale_t)0) == thread);
    SCALAR_CHECK(!strcmp(nl_langinfo(RADIXCHAR), ","));
    SCALAR_CHECK(!strcmp(localeconv()->decimal_point, ","));
    /* A thread-local selection must not mutate the global C locale. */
    SCALAR_CHECK(!strcmp(setlocale(LC_NUMERIC, NULL), "C"));
    FLOAT_CASE(strtod, char, "12,5!", 12.5, 4, 1234);
    FLOAT_CASE(wcstod, wchar_t, L"12,5!", 12.5, 4, 1234);
    LOCALE_FLOAT_CASE(strtod_l, char, "12.5!", 12.5, 4, c);
    LOCALE_FLOAT_CASE(strtod_l, char, "12,5!", 12.0, 2, c);
    LOCALE_FLOAT_CASE(strtof_l, char, "-0x1,8p+2!", -6.0f, 9, duplicate);
    LOCALE_FLOAT_CASE(strtold_l, char, "0x1,000000000000001p0!",
                      0x1.000000000000001p0L, 21, duplicate);
    LOCALE_FLOAT_CASE(wcstod_l, wchar_t, L"12.5!", 12.5, 4, c);
    LOCALE_FLOAT_CASE(wcstof_l, wchar_t, L"-0x1,8p+2!", -6.0f, 9, duplicate);
    LOCALE_FLOAT_CASE(wcstold_l, wchar_t, L"0x1,000000000000001p0!",
                      0x1.000000000000001p0L, 21, duplicate);
    LOCALE_FLOAT_CASE(__strtod_l, char, "1,25e+!", 1.25, 4, duplicate);
    LOCALE_FLOAT_CASE(__strtof_l, char, "1,25!", 1.25f, 4, duplicate);
    LOCALE_FLOAT_CASE(__strtold_l, char, "0x1,000000000000001p0!",
                      0x1.000000000000001p0L, 21, duplicate);
    LOCALE_FLOAT_CASE(__wcstod_l, wchar_t, L"1,25e+!", 1.25, 4, duplicate);
    LOCALE_FLOAT_CASE(__wcstof_l, wchar_t, L"1,25!", 1.25f, 4, duplicate);
    LOCALE_FLOAT_CASE(__wcstold_l, wchar_t, L"0x1,000000000000001p0!",
                      0x1.000000000000001p0L, 21, duplicate);
    SCALAR_CHECK(uselocale((locale_t)0) == thread);
    SCALAR_CHECK(__uselocale(previous) == thread);
    SCALAR_CHECK(!strcmp(nl_langinfo(RADIXCHAR), "."));
    __freelocale(thread);
    __freelocale(duplicate);
    __freelocale(c);
    return 0;
}

locale_t memory_locale_create(const char *name) {
    return newlocale(LC_NUMERIC_MASK, name, (locale_t)0);
}

int memory_locale_accept(locale_t loc) {
    SCALAR_CHECK(!strcmp(nl_langinfo_l(RADIXCHAR, loc), ","));
    LOCALE_FLOAT_CASE(strtod_l, char, "3,75!", 3.75, 4, loc);
    return 0;
}

int memory_environment(void) {
    const char *name = "FRANKENLIBC_NATIVE_ADMISSION";
    SCALAR_CHECK(unsetenv(name) == 0 && getenv(name) == NULL);
    char copied[] = "alpha";
    SCALAR_CHECK(setenv(name, copied, 1) == 0);
    copied[0] = 'z';
    SCALAR_CHECK(getenv(name) && !strcmp(getenv(name), "alpha"));
    SCALAR_CHECK(secure_getenv(name) == getenv(name));
    SCALAR_CHECK(setenv(name, "ignored", 0) == 0);
    SCALAR_CHECK(!strcmp(getenv(name), "alpha"));
    SCALAR_CHECK(setenv(name, "beta", 1) == 0);
    SCALAR_CHECK(!strcmp(getenv(name), "beta"));
    char shared[] = "FRANKENLIBC_NATIVE_ADMISSION=delta";
    char *value = strchr(shared, '=') + 1;
    SCALAR_CHECK(putenv(shared) == 0 && getenv(name) == value);
    value[0] = 'D';
    SCALAR_CHECK(!strcmp(getenv(name), "Delta"));
    char remove[] = "FRANKENLIBC_NATIVE_ADMISSION";
    SCALAR_CHECK(putenv(remove) == 0 && getenv(name) == NULL);
    SCALAR_CHECK(setenv(name, "", 1) == 0 && getenv(name) && !*getenv(name));
    SCALAR_CHECK(unsetenv(name) == 0 && getenv(name) == NULL);
    errno = 0;
    SCALAR_CHECK(setenv("", "value", 1) == -1 && errno == EINVAL);
    errno = 0;
    SCALAR_CHECK(setenv("invalid=name", "value", 1) == -1 && errno == EINVAL);
    errno = 0;
    SCALAR_CHECK(unsetenv("") == -1 && errno == EINVAL);
    errno = 0;
    SCALAR_CHECK(unsetenv("invalid=name") == -1 && errno == EINVAL);
    /* Leave a value for an independent process-environment observer. */
    SCALAR_CHECK(setenv("FRANKENLIBC_NATIVE_SHARED", "from-plugin", 1) == 0);
    return 0;
}

const char *memory_environment_value(void) {
    return getenv("FRANKENLIBC_NATIVE_SHARED");
}

int memory_environment_clear(void) {
    SCALAR_CHECK(setenv("FRANKENLIBC_NATIVE_SHARED", "before-clear", 1) == 0);
    SCALAR_CHECK(clearenv() == 0);
    SCALAR_CHECK(getenv("FRANKENLIBC_NATIVE_SHARED") == NULL);
    SCALAR_CHECK(setenv("FRANKENLIBC_NATIVE_SHARED", "after-clear", 1) == 0);
    SCALAR_CHECK(!strcmp(getenv("FRANKENLIBC_NATIVE_SHARED"), "after-clear"));
    SCALAR_CHECK(unsetenv("FRANKENLIBC_NATIVE_SHARED") == 0);
    return 0;
}

static unsigned compare_calls;
static int scalar_compare(const void *a, const void *b) {
    ++compare_calls;
    int left = *(const int *)a, right = *(const int *)b;
    return (left > right) - (left < right);
}
static int scalar_compare_r(const void *a, const void *b, void *direction) {
    return *(int *)direction * scalar_compare(a, b);
}
int memory_algorithms(void) {
    int values[] = {7, -3, 7, 0, 19, -3, 5};
    const int expected[] = {-3, -3, 0, 5, 7, 7, 19};
    compare_calls = 0;
    qsort(values, 7, sizeof(int), scalar_compare);
    SCALAR_CHECK(compare_calls > 0 && !memcmp(values, expected, sizeof values));
    int key = 7;
    int *found = bsearch(&key, values, 7, sizeof(int), scalar_compare);
    SCALAR_CHECK(found && found >= values && found < values + 7 && *found == key);
    key = 8;
    SCALAR_CHECK(bsearch(&key, values, 7, sizeof(int), scalar_compare) == NULL);
    unsigned before = compare_calls;
    SCALAR_CHECK(bsearch(&key, values, 0, sizeof(int), scalar_compare) == NULL);
    qsort(values, 0, sizeof(int), scalar_compare);
    SCALAR_CHECK(compare_calls == before);
    int descending = -1;
    qsort_r(values, 7, sizeof(int), scalar_compare_r, &descending);
    for (unsigned i = 0; i < 7; ++i) SCALAR_CHECK(values[i] == expected[6 - i]);
    return 0;
}

typedef int (*scalar_comparator)(const void *, const void *);
static int scalar_callback_r(const void *left, const void *right, void *context) {
    return (*(scalar_comparator *)context)(left, right);
}
int memory_algorithm_callback(unsigned which, scalar_comparator compare) {
    int values[] = {1, 2, 3}, key = 2;
    if (which == 0) qsort(values, 3, sizeof(int), compare);
    else if (which == 1) (void)bsearch(&key, values, 3, sizeof(int), compare);
    else if (which == 2) qsort_r(values, 3, sizeof(int), scalar_callback_r, &compare);
    else return -1;
    return 0;
}


#define VM_PAGE 4096
#define VM_CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)

#ifdef LOCAL_ADVICE
int madvise(void *address, size_t length, int advice) {
    (void)address; (void)length; (void)advice; return 23;
}
#endif
int memory_advice_probe(void) { return madvise(NULL, 0, MADV_NORMAL); }

int memory_virtual_mappings(void) {
    errno = 1234;
    VM_CHECK(getpagesize() == VM_PAGE && errno == 1234);
    VM_CHECK(sysconf(_SC_PAGESIZE) == VM_PAGE && errno == 1234);
    unsigned char *p = mmap(NULL, 2 * VM_PAGE, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    VM_CHECK(p != MAP_FAILED && errno == 1234);
    for (int i = 0; i < 2 * VM_PAGE; ++i) VM_CHECK(p[i] == 0);
    p[0] = 41; p[VM_PAGE - 1] = 42; p[VM_PAGE] = 43; p[2 * VM_PAGE - 1] = 44;
    unsigned char resident[3] = {0, 0, 0xA5};
    VM_CHECK(mincore(p, 2 * VM_PAGE, resident) == 0 && resident[2] == 0xA5);
    VM_CHECK((resident[0] & 1) && (resident[1] & 1));
    VM_CHECK(mprotect(p, VM_PAGE, PROT_READ) == 0);
    VM_CHECK(p[0] == 41 && p[VM_PAGE - 1] == 42);
    VM_CHECK(mprotect(p, VM_PAGE, PROT_READ | PROT_WRITE) == 0);
    p[0] = 45;
    VM_CHECK(madvise(p, 2 * VM_PAGE, MADV_NORMAL) == 0);
    errno = 1234;
    VM_CHECK(posix_madvise(p, 2 * VM_PAGE, POSIX_MADV_NORMAL) == 0 && errno == 1234);
    /* POSIX_MADV_DONTNEED is nondestructive, unlike Linux MADV_DONTNEED. */
    VM_CHECK(posix_madvise(p, 2 * VM_PAGE, POSIX_MADV_DONTNEED) == 0);
    VM_CHECK(p[0] == 45 && p[VM_PAGE] == 43);
    /* Exercise the ordinary four-argument call as well as MREMAP_FIXED below. */
    unsigned char *q = mremap(p, 2 * VM_PAGE, 3 * VM_PAGE, MREMAP_MAYMOVE);
    VM_CHECK(q != MAP_FAILED && q[0] == 45 && q[VM_PAGE] == 43);
    VM_CHECK(q[VM_PAGE - 1] == 42 && q[2 * VM_PAGE - 1] == 44);
    for (int i = 2 * VM_PAGE; i < 3 * VM_PAGE; ++i) VM_CHECK(q[i] == 0);
    q[2 * VM_PAGE] = 46;
    VM_CHECK(madvise(q + 2 * VM_PAGE, VM_PAGE, MADV_DONTNEED) == 0);
    VM_CHECK(q[2 * VM_PAGE] == 0 && q[0] == 45);
    VM_CHECK(munlock(q, 3 * VM_PAGE) == 0);
    VM_CHECK(munmap(q, 3 * VM_PAGE) == 0);
    return 0;
}

int memory_fixed_remap(void) {
    unsigned char *p = mmap(NULL, VM_PAGE, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    VM_CHECK(p != MAP_FAILED); p[0] = 83; p[VM_PAGE - 1] = 84;
    unsigned char *target = mmap(NULL, 2 * VM_PAGE, PROT_NONE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    VM_CHECK(target != MAP_FAILED);
    unsigned char *q = mremap(p, VM_PAGE, 2 * VM_PAGE,
                              MREMAP_MAYMOVE | MREMAP_FIXED, target);
    VM_CHECK(q == target && q[0] == 83 && q[VM_PAGE - 1] == 84 && q[VM_PAGE] == 0);
    unsigned char resident = 0xA5;
    errno = 0;
    VM_CHECK(mincore(p, VM_PAGE, &resident) == -1 && errno == ENOMEM);
    VM_CHECK(resident == 0xA5);
    VM_CHECK(munmap(q, 2 * VM_PAGE) == 0);
    return 0;
}

int memory_file_mappings(int fd) {
    VM_CHECK(ftruncate(fd, 2 * VM_PAGE) == 0);
    VM_CHECK(pwrite(fd, "A", 1, 0) == 1 && pwrite(fd, "B", 1, VM_PAGE) == 1);
    VM_CHECK(lseek(fd, 17, SEEK_SET) == 17);
    unsigned char *shared = mmap(NULL, 2 * VM_PAGE, PROT_READ | PROT_WRITE,
                                 MAP_SHARED, fd, 0);
    VM_CHECK(shared != MAP_FAILED && shared[0] == 'A' && shared[VM_PAGE] == 'B');
    unsigned char *private = mmap64(NULL, VM_PAGE, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE, fd, VM_PAGE);
    VM_CHECK(private != MAP_FAILED && private[0] == 'B');
    private[0] = 0x83;
    char byte = 0;
    VM_CHECK(pread(fd, &byte, 1, VM_PAGE) == 1 && byte == 'B');
    VM_CHECK(shared[VM_PAGE] == 'B');
    shared[0] = 'Q'; shared[VM_PAGE] = 'R';
    VM_CHECK(msync(shared, 2 * VM_PAGE, MS_SYNC) == 0);
    VM_CHECK(pread(fd, &byte, 1, 0) == 1 && byte == 'Q');
    VM_CHECK(pread(fd, &byte, 1, VM_PAGE) == 1 && byte == 'R');
    VM_CHECK(private[0] == 0x83 && lseek(fd, 0, SEEK_CUR) == 17);
    VM_CHECK(munmap(private, VM_PAGE) == 0 && munmap(shared, 2 * VM_PAGE) == 0);
    return 0;
}

int memory_mapping_errors(void) {
    unsigned char *p = mmap(NULL, VM_PAGE, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    VM_CHECK(p != MAP_FAILED); p[0] = 71;
    errno = 0;
    VM_CHECK(mmap(NULL, 0, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
             == MAP_FAILED && errno == EINVAL);
    errno = 0;
    VM_CHECK(mmap64(NULL, VM_PAGE, PROT_READ, MAP_PRIVATE, -1, 0)
             == MAP_FAILED && errno == EBADF);
    errno = 0;
    VM_CHECK(mmap64(NULL, VM_PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 1)
             == MAP_FAILED && errno == EINVAL);
    errno = 0;
    VM_CHECK(munmap(p + 1, VM_PAGE) == -1 && errno == EINVAL && p[0] == 71);
    errno = 0;
    VM_CHECK(mprotect(p + 1, VM_PAGE - 1, PROT_READ) == -1 && errno == EINVAL);
    p[0] = 72; /* A failed protection change must leave the mapping writable. */
    errno = 0;
    VM_CHECK(msync(p + 1, VM_PAGE - 1, MS_SYNC) == -1 && errno == EINVAL);
    errno = 0;
    VM_CHECK(madvise(p + 1, VM_PAGE - 1, MADV_NORMAL) == -1 && errno == EINVAL);
    errno = 1234;
    VM_CHECK(posix_madvise(p + 1, VM_PAGE - 1, POSIX_MADV_NORMAL) == EINVAL);
    VM_CHECK(errno == 1234 && p[0] == 72);
    unsigned char resident[2] = {0xA5, 0xA5};
    errno = 0;
    VM_CHECK(mincore(p + 1, VM_PAGE - 1, resident) == -1 && errno == EINVAL);
    VM_CHECK(resident[0] == 0xA5 && resident[1] == 0xA5);
    errno = 0;
    VM_CHECK(mremap(p, VM_PAGE, 0, MREMAP_MAYMOVE) == MAP_FAILED && errno == EINVAL);
    VM_CHECK(p[0] == 72);
    errno = 0;
    VM_CHECK(mlockall(0) == -1 && errno == EINVAL);
    errno = 0;
    VM_CHECK(mlock2(p, VM_PAGE, -1) == -1 && errno == EINVAL);
    VM_CHECK(munmap(p, VM_PAGE) == 0);
    return 0;
}

/* The parent expects SIGSEGV, so a no-op mprotect cannot pass this protocol. */
int memory_write_readonly(void) {
    volatile unsigned char *p = mmap(NULL, VM_PAGE, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    VM_CHECK((void *)p != MAP_FAILED);
    VM_CHECK(mprotect((void *)p, VM_PAGE, PROT_READ) == 0);
    p[0] = 1;
    return 0;
}

void *memory_function(unsigned index) {
    switch (index) {
        case 0: return (void *)calloc;
        case 1: return (void *)realloc;
        case 2: return (void *)malloc_usable_size;
        case 3: return (void *)memchr;
        case 4: return (void *)memrchr;
        case 5: return (void *)memcmp;
        case 6: return (void *)strchr;
        case 7: return (void *)strrchr;
        case 8: return (void *)strncmp;
        case 9: return (void *)strnlen;
        case 10: return (void *)strstr;
        case 11: return (void *)strdup;
        case 12: return (void *)strndup;
        case 13: return (void *)strcpy;
        case 14: return (void *)strncpy;
        case 15: return (void *)strcat;
        case 16: return (void *)strncat;
        case 17: return (void *)strspn;
        case 18: return (void *)strcspn;
        case 19: return (void *)strpbrk;
        case 20: return (void *)malloc;
        case 21: return (void *)free;
        case 22: return (void *)mmap;
        case 23: return (void *)mmap64;
        case 24: return (void *)munmap;
        case 25: return (void *)mprotect;
        case 26: return (void *)msync;
        case 27: return (void *)madvise;
        case 28: return (void *)posix_madvise;
        case 29: return (void *)mincore;
        case 30: return (void *)mremap;
        case 31: return (void *)mlock;
        case 32: return (void *)munlock;
        case 33: return (void *)mlockall;
        case 34: return (void *)munlockall;
        case 35: return (void *)mlock2;
        case 36: return (void *)__errno_location;
        case 37: return (void *)getpagesize;
        case 38: return (void *)sysconf;
        case 39: return (void *)atof;
        case 40: return (void *)strtod;
        case 41: return (void *)strtof;
        case 42: return (void *)strtold;
        case 43: return (void *)wcstod;
        case 44: return (void *)wcstof;
        case 45: return (void *)wcstold;
        case 46: return (void *)getenv;
        case 47: return (void *)setenv;
        case 48: return (void *)unsetenv;
        case 49: return (void *)putenv;
        case 50: return (void *)clearenv;
        case 51: return (void *)secure_getenv;
        case 52: return (void *)qsort;
        case 53: return (void *)bsearch;
        case 54: return (void *)qsort_r;
        case 55: return (void *)newlocale;
        case 56: return (void *)duplocale;
        case 57: return (void *)freelocale;
        case 58: return (void *)uselocale;
        case 59: return (void *)nl_langinfo_l;
        case 60: return (void *)setlocale;
        case 61: return (void *)localeconv;
        case 62: return (void *)nl_langinfo;
        case 63: return (void *)strtod_l;
        case 64: return (void *)strtof_l;
        case 65: return (void *)strtold_l;
        case 66: return (void *)wcstod_l;
        case 67: return (void *)wcstof_l;
        case 68: return (void *)wcstold_l;
        case 69: return (void *)__newlocale;
        case 70: return (void *)__duplocale;
        case 71: return (void *)__freelocale;
        case 72: return (void *)__uselocale;
        case 73: return (void *)__nl_langinfo_l;
        case 74: return (void *)__strtod_l;
        case 75: return (void *)__strtof_l;
        case 76: return (void *)__strtold_l;
        case 77: return (void *)__wcstod_l;
        case 78: return (void *)__wcstof_l;
        case 79: return (void *)__wcstold_l;
        default: return 0;
    }
}
void *memory_dynamic(const char *name, const char *version) {
    return version ? dlvsym(RTLD_DEFAULT, name, version) : dlsym(RTLD_DEFAULT, name);
}
#ifdef LIFECYCLE
int memory_init_result = -1;
static void (*memory_report)(int);
__attribute__((constructor)) static void init(void) { memory_init_result = memory_allocations(); }
void memory_set_report(void (*report)(int)) { memory_report = report; }
__attribute__((destructor)) static void fini(void) {
    int result = memory_allocations(); if (memory_report) memory_report(result);
}
#endif
"#;

fn symbols() -> [(&'static str, *const ()); 80] {
    [
        ("calloc", allocation::calloc as *const ()),
        ("realloc", allocation::realloc as *const ()),
        (
            "malloc_usable_size",
            allocation::malloc_usable_size as *const (),
        ),
        ("memchr", strings::memchr as *const ()),
        ("memrchr", strings::memrchr as *const ()),
        ("memcmp", strings::memcmp as *const ()),
        ("strchr", strings::strchr as *const ()),
        ("strrchr", strings::strrchr as *const ()),
        ("strncmp", strings::strncmp as *const ()),
        ("strnlen", strings::strnlen as *const ()),
        ("strstr", strings::strstr as *const ()),
        ("strdup", strings::strdup as *const ()),
        ("strndup", strings::strndup as *const ()),
        ("strcpy", strings::strcpy as *const ()),
        ("strncpy", strings::strncpy as *const ()),
        ("strcat", strings::strcat as *const ()),
        ("strncat", strings::strncat as *const ()),
        ("strspn", strings::strspn as *const ()),
        ("strcspn", strings::strcspn as *const ()),
        ("strpbrk", strings::strpbrk as *const ()),
        ("malloc", allocation::malloc as *const ()),
        ("free", allocation::free as *const ()),
        ("mmap", mapping::mmap as *const ()),
        ("mmap64", unistd::mmap64 as *const ()),
        ("munmap", mapping::munmap as *const ()),
        ("mprotect", mapping::mprotect as *const ()),
        ("msync", mapping::msync as *const ()),
        ("madvise", mapping::madvise as *const ()),
        ("posix_madvise", unistd::posix_madvise as *const ()),
        ("mincore", unistd::mincore as *const ()),
        ("mremap", mapping::mremap as *const ()),
        ("mlock", mapping::mlock as *const ()),
        ("munlock", mapping::munlock as *const ()),
        ("mlockall", mapping::mlockall as *const ()),
        ("munlockall", mapping::munlockall as *const ()),
        ("mlock2", mapping::mlock2 as *const ()),
        ("__errno_location", errno::__errno_location as *const ()),
        ("getpagesize", unistd::getpagesize as *const ()),
        ("sysconf", unistd::sysconf as *const ()),
        ("atof", stdlib::atof as *const ()),
        ("strtod", stdlib::strtod as *const ()),
        ("strtof", stdlib::strtof as *const ()),
        ("strtold", stdlib::strtold as *const ()),
        ("wcstod", wide::wcstod as *const ()),
        ("wcstof", wide::wcstof as *const ()),
        ("wcstold", wide::wcstold as *const ()),
        ("getenv", stdlib::getenv as *const ()),
        ("setenv", stdlib::setenv as *const ()),
        ("unsetenv", stdlib::unsetenv as *const ()),
        ("putenv", stdlib::putenv as *const ()),
        ("clearenv", stdlib::clearenv as *const ()),
        ("secure_getenv", stdlib::secure_getenv as *const ()),
        ("qsort", stdlib::qsort as *const ()),
        ("bsearch", stdlib::bsearch as *const ()),
        ("qsort_r", stdlib::qsort_r as *const ()),
        ("newlocale", locale::newlocale as *const ()),
        ("duplocale", locale::duplocale as *const ()),
        ("freelocale", locale::freelocale as *const ()),
        ("uselocale", locale::uselocale as *const ()),
        ("nl_langinfo_l", locale::nl_langinfo_l as *const ()),
        ("setlocale", locale::setlocale as *const ()),
        ("localeconv", locale::localeconv as *const ()),
        ("nl_langinfo", locale::nl_langinfo as *const ()),
        ("strtod_l", stdlib::strtod_l as *const ()),
        ("strtof_l", stdlib::strtof_l as *const ()),
        ("strtold_l", stdlib::strtold_l as *const ()),
        ("wcstod_l", wide::wcstod_l as *const ()),
        ("wcstof_l", wide::wcstof_l as *const ()),
        ("wcstold_l", wide::wcstold_l as *const ()),
        ("__newlocale", internal::__newlocale as *const ()),
        ("__duplocale", internal::__duplocale as *const ()),
        ("__freelocale", internal::__freelocale as *const ()),
        ("__uselocale", internal::__uselocale as *const ()),
        ("__nl_langinfo_l", internal::__nl_langinfo_l as *const ()),
        ("__strtod_l", strings::__strtod_l as *const ()),
        ("__strtof_l", strings::__strtof_l as *const ()),
        ("__strtold_l", strings::__strtold_l as *const ()),
        ("__wcstod_l", wide::__wcstod_l as *const ()),
        ("__wcstof_l", wide::__wcstof_l as *const ()),
        ("__wcstold_l", wide::__wcstold_l as *const ()),
    ]
}

#[derive(Clone, Copy)]
struct Api {
    open: Open,
    close: Close,
    sym: Sym,
    native: bool,
}
impl Api {
    fn new(native: bool) -> Self {
        if native {
            Self {
                open: dl::dlopen,
                close: dl::dlclose,
                sym: dl::dlsym,
                native,
            }
        } else {
            unsafe {
                Self {
                    open: dlsym_oracle::host_fn(c"dlopen", dl::dlopen as *const ()),
                    close: dlsym_oracle::host_fn(c"dlclose", dl::dlclose as *const ()),
                    sym: dlsym_oracle::host_fn(c"dlsym", dl::dlsym as *const ()),
                    native,
                }
            }
        }
    }
    fn open(self, path: &Path, flags: c_int) -> *mut c_void {
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        let handle = unsafe { (self.open)(name.as_ptr(), flags | libc::RTLD_NOW) };
        assert!(!handle.is_null(), "open {path:?}");
        if self.native {
            assert!(dl::native_dso_handle_for_tests(handle), "host fallback");
        }
        handle
    }
    fn close(self, handle: *mut c_void) {
        assert_eq!(unsafe { (self.close)(handle) }, 0);
    }
    fn symbol(self, handle: *mut c_void, name: &CStr) -> *mut c_void {
        let value = unsafe { (self.sym)(handle, name.as_ptr()) };
        assert!(!value.is_null(), "symbol {name:?}");
        value
    }
    fn run(self, handle: *mut c_void, name: &CStr) -> c_int {
        let run: Run = unsafe { std::mem::transmute(self.symbol(handle, name)) };
        unsafe { run() }
    }
}

struct Fixture {
    dir: PathBuf,
    path: PathBuf,
}
impl Fixture {
    fn new(flags: &[&str]) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "frankenlibc-memory-runtime-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let source = dir.join("fixture.c");
        let path = dir.join("fixture.so");
        std::fs::write(&source, SOURCE).unwrap();
        compile(&source, &path, flags);
        let object = ElfLoader::new(0)
            .parse(&std::fs::read(&path).unwrap())
            .unwrap();
        assert!(
            object.needed_libraries.is_empty(),
            "fixture must not import a host runtime"
        );
        for (name, _) in symbols() {
            assert!(
                object
                    .dynsym
                    .iter()
                    .any(|s| object.symbol_name(s) == Some(name)),
                "missing {name}"
            );
        }
        Self { dir, path }
    }
}

fn compile(source: &Path, output: &Path, flags: &[&str]) {
    let result = Command::new("gcc")
        .args([
            "-shared",
            "-fPIC",
            "-nostdlib",
            "-O2",
            "-fno-builtin",
            "-Wl,--hash-style=both",
        ])
        .args(flags)
        .arg(source)
        .arg("-o")
        .arg(output)
        .output()
        .expect("gcc is required");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn isolated(name: &str, native_only: bool, scenario: fn(Api)) {
    isolated_with_environment(name, native_only, scenario, &[]);
}

fn isolated_with_environment(
    name: &str,
    native_only: bool,
    scenario: fn(Api),
    environment: &[(&str, &OsStr)],
) {
    if let Ok(mode) = std::env::var("FRANKENLIBC_MEMORY_CHILD") {
        assert!(matches!(mode.as_str(), "host" | "native"));
        scenario(Api::new(mode == "native"));
        return;
    }
    let modes: &[&str] = if native_only {
        &["native"]
    } else {
        &["host", "native"]
    };
    for mode in modes {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env("FRANKENLIBC_MEMORY_CHILD", mode)
            .envs(environment.iter().copied())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let start = Instant::now();
        loop {
            if child.try_wait().unwrap().is_some() {
                let output = child.wait_with_output().unwrap();
                assert!(
                    output.status.success(),
                    "{name}: {mode}: {}\nstdout:\n{}\nstderr:\n{}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                break;
            }
            if start.elapsed() > Duration::from_secs(40) {
                child.kill().unwrap();
                let _ = child.wait_with_output();
                panic!("{name}: {mode}: timeout");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn assert_memory_providers(api: Api, handle: *mut c_void) {
    let function: Function = unsafe { std::mem::transmute(api.symbol(handle, c"memory_function")) };
    for (index, (name, expected)) in symbols().into_iter().enumerate() {
        let actual = unsafe { function(index as u32) };
        assert!(!actual.is_null(), "missing runtime {name}");
        if api.native {
            assert_eq!(actual as usize, expected as usize, "wrong provider: {name}");
        } else {
            let name = CString::new(name).unwrap();
            let host = unsafe { dlsym_oracle::host_addr(&name, expected) };
            assert_eq!(actual, host);
        }
    }
}

fn exercise(api: Api, flags: &[&str]) {
    let fixture = Fixture::new(flags);
    let handle = api.open(&fixture.path, 0);
    assert_memory_providers(api, handle);
    assert_eq!(api.run(handle, c"memory_allocations"), 0);
    assert_eq!(api.run(handle, c"memory_strings"), 0);
    assert_eq!(api.run(handle, c"memory_virtual_mappings"), 0);
    assert_eq!(api.run(handle, c"memory_fixed_remap"), 0);
    assert_eq!(api.run(handle, c"memory_mapping_errors"), 0);
    assert_eq!(api.run(handle, c"memory_weak_missing"), 1);
    api.close(handle);
}

#[test]
fn memory_runtime_plt_calls_reach_owned_implementations() {
    isolated(
        "memory_runtime_plt_calls_reach_owned_implementations",
        false,
        |api| exercise(api, &[]),
    );
}

#[test]
fn memory_runtime_got_calls_reach_owned_implementations() {
    isolated(
        "memory_runtime_got_calls_reach_owned_implementations",
        false,
        |api| exercise(api, &["-fno-plt"]),
    );
}

#[test]
fn memory_runtime_floating_conversions_preserve_c_values_and_errno() {
    isolated(
        "memory_runtime_floating_conversions_preserve_c_values_and_errno",
        false,
        |api| {
            for flags in [&[][..], &["-fno-plt"][..]] {
                let fixture = Fixture::new(flags);
                let handle = api.open(&fixture.path, 0);
                assert_memory_providers(api, handle);
                assert_eq!(api.run(handle, c"memory_floating_conversions"), 0);
                api.close(handle);
            }
        },
    );
}

#[test]
fn memory_runtime_locales_share_handles_and_preserve_explicit_categories() {
    let locale_dir = if std::env::var_os("FRANKENLIBC_MEMORY_CHILD").is_none() {
        let path = std::env::temp_dir().join(format!(
            "frankenlibc-memory-locales-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        let output = Command::new("localedef")
            .args(["--no-archive", "-i", "de_DE", "-f", "UTF-8"])
            .arg(path.join("de_DE.UTF-8"))
            .output()
            .expect("localedef and de_DE locale source are required");
        assert!(
            output.status.success(),
            "localedef: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        path
    } else {
        // The isolated child already inherited its parent's LOCPATH.
        PathBuf::new()
    };
    isolated_with_environment(
        "memory_runtime_locales_share_handles_and_preserve_explicit_categories",
        false,
        |api| {
            type Locales = unsafe extern "C" fn(*const c_char) -> c_int;
            type Create = unsafe extern "C" fn(*const c_char) -> *mut c_void;
            type Accept = unsafe extern "C" fn(*mut c_void) -> c_int;
            type New = unsafe extern "C" fn(c_int, *const c_char, *mut c_void) -> *mut c_void;
            type Free = unsafe extern "C" fn(*mut c_void);
            type Parse = unsafe extern "C" fn(*const c_char, *mut *mut c_char, *mut c_void) -> f64;
            let (new, free, parse): (New, Free, Parse) = if api.native {
                (locale::newlocale, locale::freelocale, stdlib::strtod_l)
            } else {
                unsafe {
                    (
                        dlsym_oracle::host_fn(c"newlocale", locale::newlocale as *const ()),
                        dlsym_oracle::host_fn(c"freelocale", locale::freelocale as *const ()),
                        dlsym_oracle::host_fn(c"strtod_l", stdlib::strtod_l as *const ()),
                    )
                }
            };
            for flags in [&[][..], &["-fno-plt"][..]] {
                let fixture = Fixture::new(flags);
                let handle = api.open(&fixture.path, 0);
                assert_memory_providers(api, handle);
                let run: Locales =
                    unsafe { std::mem::transmute(api.symbol(handle, c"memory_locales")) };
                assert_eq!(unsafe { run(c"de_DE.UTF-8".as_ptr()) }, 0);
                let create: Create =
                    unsafe { std::mem::transmute(api.symbol(handle, c"memory_locale_create")) };
                let accept: Accept =
                    unsafe { std::mem::transmute(api.symbol(handle, c"memory_locale_accept")) };
                let caller_locale = unsafe {
                    new(
                        libc::LC_NUMERIC_MASK,
                        c"de_DE.UTF-8".as_ptr(),
                        std::ptr::null_mut(),
                    )
                };
                assert!(!caller_locale.is_null());
                assert_eq!(unsafe { accept(caller_locale) }, 0);
                unsafe { free(caller_locale) };
                let plugin_locale = unsafe { create(c"de_DE.UTF-8".as_ptr()) };
                assert!(!plugin_locale.is_null());
                api.close(handle);
                // A locale belongs to the runtime, not to the DSO that made
                // it: ordinary ABI callers can consume and retire it after
                // the plugin itself has been unmapped.
                let input = c"6,25!";
                let mut end = std::ptr::null_mut();
                assert_eq!(
                    unsafe { parse(input.as_ptr(), &mut end, plugin_locale) },
                    6.25
                );
                assert_eq!(end.cast_const(), unsafe { input.as_ptr().add(4) });
                unsafe { free(plugin_locale) };
            }
        },
        &[("LOCPATH", locale_dir.as_os_str())],
    );
}

#[test]
fn memory_runtime_environment_mutations_share_process_state() {
    isolated(
        "memory_runtime_environment_mutations_share_process_state",
        false,
        |api| {
            type Value = unsafe extern "C" fn() -> *const c_char;
            type Setenv = unsafe extern "C" fn(*const c_char, *const c_char, c_int) -> c_int;
            // The observer uses the independent host environment API. A private
            // plugin-only map would fail both directions of this exchange.
            let host_setenv: Setenv =
                unsafe { dlsym_oracle::host_fn(c"setenv", stdlib::setenv as *const ()) };
            for flags in [&[][..], &["-fno-plt"][..]] {
                let fixture = Fixture::new(flags);
                let handle = api.open(&fixture.path, 0);
                assert_memory_providers(api, handle);
                assert_eq!(api.run(handle, c"memory_environment"), 0);
                assert_eq!(
                    std::env::var("FRANKENLIBC_NATIVE_SHARED").as_deref(),
                    Ok("from-plugin")
                );
                assert_eq!(
                    unsafe {
                        host_setenv(
                            c"FRANKENLIBC_NATIVE_SHARED".as_ptr(),
                            c"from-host".as_ptr(),
                            1,
                        )
                    },
                    0
                );
                let value: Value =
                    unsafe { std::mem::transmute(api.symbol(handle, c"memory_environment_value")) };
                let actual = unsafe { value() };
                assert!(!actual.is_null());
                assert_eq!(unsafe { CStr::from_ptr(actual) }, c"from-host");
                api.close(handle);
            }
        },
    );
}

#[test]
fn memory_runtime_clearenv_clears_and_rebuilds_the_process_environment() {
    isolated(
        "memory_runtime_clearenv_clears_and_rebuilds_the_process_environment",
        false,
        |api| {
            let fixture = Fixture::new(&[]);
            let handle = api.open(&fixture.path, 0);
            assert_memory_providers(api, handle);
            assert_eq!(api.run(handle, c"memory_environment_clear"), 0);
            assert_eq!(std::env::vars_os().count(), 0);
            api.close(handle);
        },
    );
}

#[test]
fn memory_runtime_patterns_survive_the_compiling_dso() {
    isolated(
        "memory_runtime_patterns_survive_the_compiling_dso",
        false,
        |api| {
            let producer = Fixture::new(&["-DPATTERN_CLIENT"]);
            let consumer = Fixture::new(&["-DPATTERN_CLIENT", "-fno-plt"]);
            // Install a host-only nondefault version. It supplies a positive
            // control for a version miss that the host could actually satisfy.
            let source = producer.dir.join("foreign.c");
            let map = producer.dir.join("foreign.map");
            let object = producer.dir.join("foreign.so");
            std::fs::write(
                &source,
                r#"int foreign_marker(void) { return 1; }
__asm__(".symver foreign_marker,regexec@FRANKEN_REGEX_TEST_1");
"#,
            )
            .unwrap();
            std::fs::write(&map, "FRANKEN_REGEX_TEST_1 { global: regexec; local: *; };").unwrap();
            compile(
                &source,
                &object,
                &[&format!("-Wl,--version-script={}", map.display())],
            );
            let host = Api::new(false);
            let foreign = host.open(&object, libc::RTLD_GLOBAL);
            let first = api.open(&producer.path, 0);
            let second = api.open(&consumer.path, 0);
            for handle in [first, second] {
                let imported: Function =
                    unsafe { std::mem::transmute(api.symbol(handle, c"pattern_import")) };
                let dynamic: Dynamic =
                    unsafe { std::mem::transmute(api.symbol(handle, c"memory_dynamic")) };
                for (index, (name, expected)) in [
                    (c"fnmatch", strings::fnmatch as *const ()),
                    (c"regcomp", strings::regcomp as *const ()),
                    (c"regexec", strings::regexec as *const ()),
                    (c"regerror", strings::regerror as *const ()),
                    (c"regfree", strings::regfree as *const ()),
                ]
                .into_iter()
                .enumerate()
                {
                    let version = if name == c"regexec" {
                        c"GLIBC_2.3.4"
                    } else {
                        c"GLIBC_2.2.5"
                    };
                    let default = unsafe { dynamic(name.as_ptr(), std::ptr::null()) };
                    assert!(!default.is_null());
                    assert_eq!(unsafe { dynamic(name.as_ptr(), version.as_ptr()) }, default);
                    assert!(unsafe { dynamic(name.as_ptr(), c"GLIBC_PRIVATE".as_ptr()) }.is_null());
                    if name == c"regexec" {
                        let foreign_version =
                            unsafe { dynamic(name.as_ptr(), c"FRANKEN_REGEX_TEST_1".as_ptr()) };
                        assert_eq!(foreign_version.is_null(), api.native);
                        assert!(unsafe { dynamic(name.as_ptr(), c"GLIBC_2.3".as_ptr()) }.is_null());
                    }
                    if api.native {
                        assert_eq!(
                            unsafe { imported(index as u32) },
                            expected.cast_mut().cast()
                        );
                        assert_eq!(default, expected.cast_mut().cast());
                    } else {
                        assert_eq!(default, unsafe { dlsym_oracle::host_addr(name, expected) });
                    }
                }
            }

            let compile: unsafe extern "C" fn() -> *mut c_void =
                unsafe { std::mem::transmute(api.symbol(first, c"pattern_compile")) };
            let finish: unsafe extern "C" fn(*mut c_void) -> c_int =
                unsafe { std::mem::transmute(api.symbol(second, c"pattern_finish")) };
            let compiled = unsafe { compile() };
            assert!(!compiled.is_null());
            api.close(first);
            assert_eq!(unsafe { finish(compiled) }, 0);
            api.close(second);
            host.close(foreign);
        },
    );
}

#[test]
fn memory_runtime_sort_and_search_invoke_c_comparators() {
    isolated(
        "memory_runtime_sort_and_search_invoke_c_comparators",
        false,
        |api| {
            for flags in [&[][..], &["-fno-plt"][..]] {
                let fixture = Fixture::new(flags);
                let handle = api.open(&fixture.path, 0);
                assert_memory_providers(api, handle);
                assert_eq!(api.run(handle, c"memory_algorithms"), 0);
                api.close(handle);
            }
        },
    );
}

struct AdjacentUnwindFixture {
    fixture: Fixture,
    bytes: Vec<u8>,
    header: usize,
    header_ph: usize,
    frame: usize,
    note: usize,
    property_ph: usize,
    count: usize,
}

fn unwind_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn unwind_i32(bytes: &[u8], at: usize) -> i32 {
    i32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn unwind_relative(bytes: &mut [u8], at: usize, target: usize, base: usize) {
    let value = i32::try_from(target as i64 - base as i64).unwrap();
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn unwind_program_header(
    bytes: &mut [u8],
    at: usize,
    typ: u32,
    region: (usize, usize, usize),
    alignment: u64,
) {
    let (offset, address, length) = region;
    bytes[at..at + 4].copy_from_slice(&typ.to_le_bytes());
    bytes[at + 4..at + 8].copy_from_slice(&4_u32.to_le_bytes()); // PF_R
    for (field, value) in [
        (8, offset as u64),
        (16, address as u64),
        (24, address as u64),
        (32, length as u64),
        (40, length as u64),
        (48, alignment),
    ] {
        bytes[at + field..at + field + 8].copy_from_slice(&value.to_le_bytes());
    }
}

fn adjacent_unwind_fixture() -> AdjacentUnwindFixture {
    use frankenlibc_core::elf::ProgramType;

    let fixture = Fixture::new(&[]);
    let source = fixture.dir.join("adjacent-unwind.c");
    std::fs::write(
        &source,
        r#"
const unsigned char unwind_storage[4096] __attribute__((aligned(8))) = { 0x5a };
__attribute__((noinline)) int unwind_probe(void) { return 19; }
__attribute__((noinline)) int unwind_callback(int (*callback)(void)) {
    volatile int value = 7;
    return callback() + value;
}
"#,
    )
    .unwrap();
    compile(
        &source,
        &fixture.path,
        &[
            "-fno-plt",
            "-fno-optimize-sibling-calls",
            "-fasynchronous-unwind-tables",
            "-fcf-protection=none",
            "-Wl,--build-id=sha1",
        ],
    );
    let original = std::fs::read(&fixture.path).unwrap();
    let object = ElfLoader::new(0).parse(&original).unwrap();
    assert!(object.needed_libraries.is_empty());
    assert!(object.dynsym.iter().all(|symbol| {
        !symbol.is_undefined() || object.symbol_name(symbol).is_none_or(str::is_empty)
    }));
    let file_offset = |address: usize| {
        let load = object
            .program_headers
            .iter()
            .find(|load| {
                load.is_load()
                    && load.p_vaddr <= address as u64
                    && (address as u64) < load.p_vaddr + load.p_filesz
            })
            .unwrap();
        (load.p_offset + address as u64 - load.p_vaddr) as usize
    };
    let (header_index, old_header) = object
        .program_headers
        .iter()
        .enumerate()
        .find(|(_, header)| header.p_type == ProgramType::GnuEhFrame)
        .unwrap();
    let property_index = object
        .program_headers
        .iter()
        .position(|header| header.p_type == ProgramType::GnuProperty)
        .or_else(|| {
            object
                .program_headers
                .iter()
                .position(|header| header.p_type == ProgramType::Note)
        })
        .expect("the requested build id supplies a reusable note header");
    let old_at = old_header.p_offset as usize;
    assert_eq!(&original[old_at..old_at + 4], &[1, 0x1b, 3, 0x3b]);
    let count = unwind_u32(&original, old_at + 8) as usize;
    assert!(count >= 2);
    let header_length = 12 + count * 8;
    assert_eq!(old_header.p_filesz as usize, header_length);
    let old_frame_address = (old_header.p_vaddr as usize + 4)
        .checked_add_signed(unwind_i32(&original, old_at + 4) as isize)
        .unwrap();
    let old_frame = file_offset(old_frame_address);
    assert_eq!(
        &original[old_frame + 8..old_frame + 17],
        &[1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b]
    );
    let mut end = 0;
    let mut fdes = Vec::new();
    while fdes.len() < count {
        let length = unwind_u32(&original, old_frame + end) as usize;
        assert!(length >= 4);
        if unwind_u32(&original, old_frame + end + 4) != 0 {
            assert_eq!(unwind_u32(&original, old_frame + end + 4) as usize, end + 4);
            assert!(length >= 13);
            assert_eq!(original[old_frame + end + 16], 0);
            fdes.push(end);
        } else {
            assert_eq!(end, 0, "the tiny fixture uses one standard CIE");
        }
        end += 4 + length;
    }
    let storage = object
        .dynsym
        .iter()
        .find(|symbol| object.symbol_name(symbol) == Some("unwind_storage"))
        .unwrap();
    assert_eq!(storage.st_size, 4096);
    let address = storage.st_value as usize;
    let at = file_offset(address);
    assert_eq!(file_offset(address + 4095), at + 4095);
    let frame_offset = (header_length + 7) & !7;
    let note_offset = (frame_offset + end + 7) & !7;
    assert!(note_offset + 32 <= 4096);
    let mut bytes = original.clone();
    bytes[at..at + 4096].fill(0xa5);
    bytes[at..at + header_length].copy_from_slice(&original[old_at..old_at + header_length]);
    bytes[at + frame_offset..at + frame_offset + end]
        .copy_from_slice(&original[old_frame..old_frame + end]);
    // Padding belongs to the final FDE as DW_CFA_nop, so the next record is
    // deterministically the nonzero property note, never a zero terminator.
    bytes[at + frame_offset + end..at + note_offset].fill(0);
    let last = *fdes.last().unwrap();
    let last_length = note_offset - frame_offset - last - 4;
    bytes[at + frame_offset + last..at + frame_offset + last + 4]
        .copy_from_slice(&(last_length as u32).to_le_bytes());
    for &fde in &fdes {
        let pc = (old_frame_address + fde + 8)
            .checked_add_signed(unwind_i32(&original, old_frame + fde + 8) as isize)
            .unwrap();
        unwind_relative(
            &mut bytes,
            at + frame_offset + fde + 8,
            pc,
            address + frame_offset + fde + 8,
        );
    }
    unwind_relative(&mut bytes, at + 4, address + frame_offset, address + 4);
    for entry in 0..count {
        let field = 12 + entry * 8;
        let pc = (old_header.p_vaddr as usize)
            .checked_add_signed(unwind_i32(&original, old_at + field) as isize)
            .unwrap();
        let old_fde = (old_header.p_vaddr as usize)
            .checked_add_signed(unwind_i32(&original, old_at + field + 4) as isize)
            .unwrap();
        let relative = old_fde.checked_sub(old_frame_address).unwrap();
        assert!(fdes.contains(&relative));
        unwind_relative(&mut bytes, at + field, pc, address);
        unwind_relative(
            &mut bytes,
            at + field + 4,
            address + frame_offset + relative,
            address,
        );
    }
    let note = at + note_offset;
    // NT_GNU_PROPERTY_TYPE_0 with an empty x86 feature requirement. Keeping
    // the property valid exercises framing rather than rejecting a bad ELF.
    for (index, value) in [4_u32, 16, 5, 0x0055_4e47, 0xc000_0002, 4, 0, 0]
        .into_iter()
        .enumerate()
    {
        bytes[note + index * 4..note + index * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
    let phsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap()) as usize;
    let header_ph = phoff + header_index * phsize;
    let property_ph = phoff + property_index * phsize;
    unwind_program_header(
        &mut bytes,
        header_ph,
        0x6474_e550,
        (at, address, header_length),
        4,
    );
    unwind_program_header(
        &mut bytes,
        property_ph,
        0x6474_e553,
        (note, address + note_offset, 32),
        8,
    );
    bytes[40..48].fill(0); // e_shoff
    bytes[58..64].fill(0); // e_shentsize, e_shnum, e_shstrndx
    std::fs::write(&fixture.path, &bytes).unwrap();
    AdjacentUnwindFixture {
        fixture,
        bytes,
        header: at,
        header_ph,
        frame: at + frame_offset,
        note,
        property_ph,
        count,
    }
}

#[test]
fn memory_runtime_adjacent_property_frames_unwind_and_unregister() {
    isolated(
        "memory_runtime_adjacent_property_frames_unwind_and_unregister",
        false,
        |api| {
            type Compare = unsafe extern "C-unwind" fn() -> c_int;
            type Callback = unsafe extern "C-unwind" fn(Compare) -> c_int;
            unsafe extern "C-unwind" fn value() -> c_int {
                5
            }
            unsafe extern "C-unwind" fn stop() -> c_int {
                std::panic::panic_any(0x5a17_u32);
            }
            #[repr(C)]
            #[derive(Default)]
            struct Bases {
                text: usize,
                data: usize,
                function: usize,
            }
            unsafe extern "C" {
                fn _Unwind_Find_FDE(pc: *const c_void, bases: *mut Bases) -> *const c_void;
            }
            let prepared = adjacent_unwind_fixture();
            for _ in 0..2 {
                let handle = api.open(&prepared.fixture.path, 0);
                assert_eq!(api.run(handle, c"unwind_probe"), 19);
                let address = api.symbol(handle, c"unwind_callback");
                // SAFETY: the fixture defines this exact callback ABI.
                let callback: Callback = unsafe { std::mem::transmute(address) };
                let mut bases = Bases::default();
                // SAFETY: the loaded function is live and bases is writable.
                assert!(!unsafe { _Unwind_Find_FDE(address, &mut bases) }.is_null());
                assert_eq!(bases.function, address as usize);
                assert_eq!(unsafe { callback(value) }, 12);
                let result = std::panic::catch_unwind(|| unsafe { callback(stop) });
                let payload = result.expect_err("panic must cross the actual plugin frame");
                assert_eq!(payload.downcast_ref::<u32>(), Some(&0x5a17_u32));
                assert_eq!(unsafe { callback(value) }, 12);
                api.close(handle);
                // The unwinder treats PC as an address key, not a dereference.
                assert!(
                    unsafe { _Unwind_Find_FDE(address, &mut bases) }.is_null(),
                    "unload must deregister owned frame storage before releasing it"
                );
            }
        },
    );
}

#[test]
fn memory_runtime_adjacent_property_rejects_inconsistent_frames() {
    isolated(
        "memory_runtime_adjacent_property_rejects_inconsistent_frames",
        true,
        |api| {
            let prepared = adjacent_unwind_fixture();
            let name = CString::new(prepared.fixture.path.as_os_str().as_bytes()).unwrap();
            for case in 0..14 {
                let mut bytes = prepared.bytes.clone();
                match case {
                    0 => {
                        let value = unwind_i32(&bytes, prepared.header + 12) + 1;
                        bytes[prepared.header + 12..prepared.header + 16]
                            .copy_from_slice(&value.to_le_bytes());
                    }
                    1 => {
                        let value = i32::try_from(prepared.frame + 4 - prepared.header).unwrap();
                        bytes[prepared.header + 16..prepared.header + 20]
                            .copy_from_slice(&value.to_le_bytes());
                    }
                    2 => {
                        let first = bytes[prepared.header + 12..prepared.header + 20].to_vec();
                        bytes[prepared.header + 20..prepared.header + 28].copy_from_slice(&first);
                    }
                    3 => {
                        // A shortened but internally sized index must not hide
                        // complete trailing FDEs before the independent note.
                        let count = prepared.count - 1;
                        bytes[prepared.header + 8..prepared.header + 12]
                            .copy_from_slice(&(count as u32).to_le_bytes());
                        for field in [32, 40] {
                            bytes[prepared.header_ph + field..prepared.header_ph + field + 8]
                                .copy_from_slice(&((12 + count * 8) as u64).to_le_bytes());
                        }
                    }
                    4 => bytes[prepared.frame + 17] = 1, // DW_CFA_set_loc
                    5 => bytes[prepared.frame + 17] = 15, // DW_CFA_def_cfa_expression
                    6 => bytes[prepared.note + 12] = b'X', // wrong note owner
                    7 => {
                        for field in [32, 40] {
                            bytes[prepared.property_ph + field..prepared.property_ph + field + 8]
                                .copy_from_slice(&16_u64.to_le_bytes());
                        }
                    }
                    8 => {
                        // Arbitrary trailing bytes do not provide an
                        // independently declared GNU property boundary.
                        bytes[prepared.property_ph..prepared.property_ph + 4]
                            .copy_from_slice(&4_u32.to_le_bytes()); // PT_NOTE
                    }
                    9 => {
                        // A zero count must not bypass the real frame stream.
                        bytes[prepared.header + 8..prepared.header + 12].fill(0);
                        for field in [32, 40] {
                            bytes[prepared.header_ph + field..prepared.header_ph + field + 8]
                                .copy_from_slice(&12_u64.to_le_bytes());
                        }
                    }
                    10 => bytes[prepared.header + 3] = 0x7f, // invalid table encoding
                    11 => {
                        // Both pairs still name real frames, but a reversed
                        // search index cannot be published as a sorted table.
                        let first = bytes[prepared.header + 12..prepared.header + 20].to_vec();
                        let second = bytes[prepared.header + 20..prepared.header + 28].to_vec();
                        bytes[prepared.header + 12..prepared.header + 20].copy_from_slice(&second);
                        bytes[prepared.header + 20..prepared.header + 28].copy_from_slice(&first);
                    }
                    12 => {
                        // Syntactically valid DW_CFA_def_cfa_expression carrying
                        // DW_OP_xderef (0x18), a memory-dereference opcode, must
                        // still be rejected by copy_safe_dwarf_expr.
                        let cie_len = u32::from_le_bytes(
                            bytes[prepared.frame..prepared.frame + 4]
                                .try_into()
                                .unwrap(),
                        ) as usize;
                        let cfi_end = prepared.frame + 4 + cie_len;
                        assert!(cfi_end >= prepared.frame + 23);
                        bytes[prepared.frame + 17..cfi_end].fill(0x00); // DW_CFA_nop
                        bytes[prepared.frame + 17..prepared.frame + 23]
                            .copy_from_slice(&[0x0f, 0x04, 0x77, 0x08, 0x30, 0x18]);
                    }
                    13 => {
                        // Syntactically valid DW_CFA_def_cfa_expression carrying
                        // DW_OP_deref (0x06) must also be rejected.
                        let cie_len = u32::from_le_bytes(
                            bytes[prepared.frame..prepared.frame + 4]
                                .try_into()
                                .unwrap(),
                        ) as usize;
                        let cfi_end = prepared.frame + 4 + cie_len;
                        assert!(cfi_end >= prepared.frame + 22);
                        bytes[prepared.frame + 17..cfi_end].fill(0x00); // DW_CFA_nop
                        bytes[prepared.frame + 17..prepared.frame + 22]
                            .copy_from_slice(&[0x0f, 0x03, 0x77, 0x08, 0x06]);
                    }
                    _ => unreachable!(),
                }
                std::fs::write(&prepared.fixture.path, bytes).unwrap();
                // SAFETY: the filename is live and each failed admission must
                // leave no published object or externally executable handle.
                let rejected = unsafe { (api.open)(name.as_ptr(), libc::RTLD_NOW) };
                assert!(rejected.is_null(), "adjacent unwind case {case} admitted");
                assert!(
                    unsafe { (api.open)(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) }
                        .is_null()
                );
                std::fs::write(&prepared.fixture.path, &prepared.bytes).unwrap();
                let handle = api.open(&prepared.fixture.path, 0);
                assert_eq!(api.run(handle, c"unwind_probe"), 19);
                api.close(handle);
            }
        },
    );
}

#[test]
fn memory_runtime_comparator_unwind_returns_through_native_imports() {
    isolated(
        "memory_runtime_comparator_unwind_returns_through_native_imports",
        false,
        |api| {
            type Compare = unsafe extern "C-unwind" fn(*const c_void, *const c_void) -> c_int;
            type Callback = unsafe extern "C-unwind" fn(u32, Compare) -> c_int;
            unsafe extern "C-unwind" fn stop(_: *const c_void, _: *const c_void) -> c_int {
                std::panic::panic_any(0x51ca1a_u32);
            }
            #[repr(C)]
            #[derive(Default)]
            struct Bases {
                text: usize,
                data: usize,
                function: usize,
            }
            unsafe extern "C" {
                fn _Unwind_Find_FDE(pc: *const c_void, bases: *mut Bases) -> *const c_void;
            }
            for flags in [&[][..], &["-fno-plt"][..]] {
                for stripped in [false, true] {
                    let fixture = Fixture::new(flags);
                    if stripped {
                        // Dynamic linking and unwind discovery must use the
                        // program headers even when no section table remains.
                        let mut bytes = std::fs::read(&fixture.path).unwrap();
                        bytes[40..48].fill(0); // e_shoff
                        bytes[58..64].fill(0); // e_shentsize, e_shnum, e_shstrndx
                        std::fs::write(&fixture.path, bytes).unwrap();
                    }
                    for _ in 0..2 {
                        let handle = api.open(&fixture.path, 0);
                        assert_memory_providers(api, handle);
                        let address = api.symbol(handle, c"memory_algorithm_callback");
                        let callback: Callback = unsafe { std::mem::transmute(address) };
                        let mut bases = Bases::default();
                        assert!(
                            !unsafe { _Unwind_Find_FDE(address, &mut bases) }.is_null(),
                            "the active unwinder must discover the actual plugin frame"
                        );
                        assert_eq!(bases.function, address as usize);
                        for which in 0..3 {
                            let result =
                                std::panic::catch_unwind(|| unsafe { callback(which, stop) });
                            let payload = result.expect_err("comparator must actually unwind");
                            assert_eq!(payload.downcast_ref::<u32>(), Some(&0x51ca1a_u32));
                            assert_eq!(api.run(handle, c"memory_algorithms"), 0);
                        }
                        api.close(handle);
                        assert!(
                            unsafe { _Unwind_Find_FDE(address, &mut bases) }.is_null(),
                            "unload must remove the frame before its mapping disappears"
                        );
                    }
                }
            }
        },
    );
}

#[test]
fn memory_runtime_rejects_malformed_unwind_metadata_before_publication() {
    isolated(
        "memory_runtime_rejects_malformed_unwind_metadata_before_publication",
        true,
        |api| {
            use frankenlibc_core::elf::ProgramType;

            for case in 0..10 {
                let fixture = Fixture::new(&[]);
                // This gate tests failed native admission. A no-DT_NEEDED
                // plugin importing host symbols deliberately qualifies for
                // interpose fallback, so use a self-contained ELF instead.
                let source = fixture.dir.join("unwind-only.c");
                std::fs::write(&source, "int unwind_probe(void) { return 19; }\n").unwrap();
                compile(&source, &fixture.path, &[]);
                let original = std::fs::read(&fixture.path).unwrap();
                let object = ElfLoader::new(0).parse(&original).unwrap();
                assert!(object.needed_libraries.is_empty());
                assert!(object.dynsym.iter().all(|symbol| {
                    !symbol.is_undefined() || object.symbol_name(symbol).is_none_or(str::is_empty)
                }));
                let (index, header) = object
                    .program_headers
                    .iter()
                    .enumerate()
                    .find(|(_, header)| header.p_type == ProgramType::GnuEhFrame)
                    .unwrap();
                let at = header.p_offset as usize;
                assert_eq!(original[at + 1], 0x1b, "fixture uses pcrel32");
                let relative = i32::from_le_bytes(original[at + 4..at + 8].try_into().unwrap());
                let frame_vaddr = (header.p_vaddr as usize + 4)
                    .checked_add_signed(relative as isize)
                    .unwrap();
                let load = object
                    .program_headers
                    .iter()
                    .find(|load| {
                        load.is_load()
                            && load.p_vaddr <= frame_vaddr as u64
                            && (frame_vaddr as u64) < load.p_vaddr + load.p_filesz
                    })
                    .unwrap();
                let frame = (load.p_offset + frame_vaddr as u64 - load.p_vaddr) as usize;
                let mut bytes = original.clone();
                match case {
                    0 => {
                        // The four-byte encoded pointer is truncated to one
                        // byte, while the ELF/program table itself is valid.
                        let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
                        let size = u16::from_le_bytes(bytes[54..56].try_into().unwrap()) as usize;
                        let ph = phoff + index * size;
                        bytes[ph + 32..ph + 40].copy_from_slice(&5_u64.to_le_bytes());
                        bytes[ph + 40..ph + 48].copy_from_slice(&5_u64.to_le_bytes());
                    }
                    1 => bytes[at + 4..at + 8].copy_from_slice(&i32::MAX.to_le_bytes()),
                    2 => bytes[frame..frame + 4].copy_from_slice(&(u32::MAX - 1).to_le_bytes()),
                    3 | 5 => {
                        // An FDE must name a preceding CIE record in this
                        // stream, not wrap outside the native mapping.
                        let length = u32::from_le_bytes(bytes[frame..frame + 4].try_into().unwrap())
                            as usize;
                        let next = frame + 4 + length;
                        assert_ne!(&bytes[next + 4..next + 8], &[0; 4]);
                        if case == 3 {
                            bytes[next + 4..next + 8].copy_from_slice(&u32::MAX.to_le_bytes());
                        } else {
                            // FDE containing only the CIE delta, with neither
                            // PC nor range, is not a valid unwind record.
                            bytes[next..next + 4].copy_from_slice(&4_u32.to_le_bytes());
                        }
                    }
                    // CIE containing only its ID, without a version or
                    // augmentation string, must never reach the unwinder.
                    4 => bytes[frame..frame + 4].copy_from_slice(&4_u32.to_le_bytes()),
                    6 => {
                        assert_eq!(
                            &bytes[frame + 8..frame + 17],
                            &[1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b]
                        );
                        bytes[frame + 15] = 0x7f; // augmentation extends beyond its CIE
                    }
                    7 => {
                        // Two R markers with different widths must not make
                        // validation and the active unwinder disagree.
                        bytes[frame + 8..frame + 24].copy_from_slice(&[
                            1, b'z', b'R', b'R', 0, 1, 0x78, 16, 2, 0, 0x1b, 0, 0, 0, 0, 0,
                        ]);
                    }
                    8 => {
                        // Some registration runtimes stop scanning at S;
                        // accepting a later R would change their PC width.
                        bytes[frame + 8..frame + 24].copy_from_slice(&[
                            1, b'z', b'S', b'R', 0, 1, 0x78, 16, 1, 0x1b, 0, 0, 0, 0, 0, 0,
                        ]);
                    }
                    9 => {
                        // Over-counted PT_GNU_EH_FRAME fde_count must fail
                        // closed instead of publishing truncated unwind frames.
                        assert_eq!(original[at + 2], 0x03, "fixture uses udata4 fde_count");
                        let fde_count =
                            u32::from_le_bytes(original[at + 8..at + 12].try_into().unwrap());
                        bytes[at + 8..at + 12].copy_from_slice(&(fde_count + 1).to_le_bytes());
                    }
                    _ => unreachable!(),
                }
                std::fs::write(&fixture.path, bytes).unwrap();
                let name = CString::new(fixture.path.as_os_str().as_bytes()).unwrap();
                let rejected = unsafe { (api.open)(name.as_ptr(), libc::RTLD_NOW) };
                assert!(
                    rejected.is_null(),
                    "malformed unwind case {case} must fail native admission; native handle: {}",
                    dl::native_dso_handle_for_tests(rejected)
                );
                assert!(
                    unsafe { (api.open)(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) }
                        .is_null()
                );
                // A failed transaction cannot reserve this inode or poison
                // the registry; restoring the fixture makes the same path usable.
                std::fs::write(&fixture.path, original).unwrap();
                let handle = api.open(&fixture.path, 0);
                assert_eq!(api.run(handle, c"unwind_probe"), 19);
                api.close(handle);
            }
        },
    );
}

#[test]
fn memory_runtime_dynamic_addresses_match_direct_imports() {
    isolated(
        "memory_runtime_dynamic_addresses_match_direct_imports",
        false,
        |api| {
            let f = Fixture::new(&[]);
            let h = api.open(&f.path, 0);
            assert_memory_providers(api, h);
            let imported: Function =
                unsafe { std::mem::transmute(api.symbol(h, c"memory_function")) };
            let dynamic: Dynamic = unsafe { std::mem::transmute(api.symbol(h, c"memory_dynamic")) };
            for (index, (name, expected)) in symbols().into_iter().enumerate() {
                let valid_version = match name {
                    "mlock2" => c"GLIBC_2.27",
                    "secure_getenv" => c"GLIBC_2.17",
                    "qsort_r" => c"GLIBC_2.8",
                    "newlocale" | "duplocale" | "freelocale" | "uselocale" | "__uselocale"
                    | "nl_langinfo_l" | "strtod_l" | "strtof_l" | "strtold_l" | "wcstod_l"
                    | "wcstof_l" | "wcstold_l" => c"GLIBC_2.3",
                    _ => c"GLIBC_2.2.5",
                };
                let wrong_version = if valid_version != c"GLIBC_2.2.5" {
                    c"GLIBC_2.2.5"
                } else {
                    c"GLIBC_2.27"
                };
                let name = CString::new(name).unwrap();
                let direct = unsafe { imported(index as u32) };
                if api.native {
                    assert_eq!(direct as usize, expected as usize);
                }
                for version in [std::ptr::null(), valid_version.as_ptr()] {
                    assert_eq!(unsafe { dynamic(name.as_ptr(), version) }, direct);
                }
                for version in [wrong_version, c"GLIBC_2.34", c"FRANKENLIBC_NO_SUCH_VERSION"] {
                    assert!(unsafe { dynamic(name.as_ptr(), version.as_ptr()) }.is_null());
                }
            }
            api.close(h);
        },
    );
}

static FINAL_RESULT: AtomicI32 = AtomicI32::new(-100);
unsafe extern "C" fn final_report(result: c_int) {
    FINAL_RESULT.store(result, Ordering::Relaxed);
}

#[test]
fn memory_runtime_is_available_during_construction_and_finalization() {
    isolated(
        "memory_runtime_is_available_during_construction_and_finalization",
        false,
        |api| {
            let f = Fixture::new(&["-DLIFECYCLE"]);
            let h = api.open(&f.path, 0);
            assert_eq!(
                unsafe { *api.symbol(h, c"memory_init_result").cast::<i32>() },
                0
            );
            type Set = unsafe extern "C" fn(unsafe extern "C" fn(c_int));
            let set: Set = unsafe { std::mem::transmute(api.symbol(h, c"memory_set_report")) };
            unsafe { set(final_report) };
            api.close(h);
            assert_eq!(FINAL_RESULT.load(Ordering::Relaxed), 0);
        },
    );
}

#[test]
fn memory_runtime_missing_strong_import_does_not_publish_a_handle() {
    isolated(
        "memory_runtime_missing_strong_import_does_not_publish_a_handle",
        false,
        |api| {
            let f = Fixture::new(&["-DSTRONG_MISSING"]);
            let name = CString::new(f.path.as_os_str().as_bytes()).unwrap();
            assert!(unsafe { (api.open)(name.as_ptr(), libc::RTLD_NOW) }.is_null());
            assert!(
                unsafe { (api.open)(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) }.is_null()
            );
            let valid = Fixture::new(&[]);
            let h = api.open(&valid.path, 0);
            assert_eq!(api.run(h, c"memory_allocations"), 0);
            api.close(h);
        },
    );
}

#[test]
fn memory_runtime_fallback_preserves_native_scope_preemption() {
    // This tests the native namespace's existing GLOBAL/local binding policy,
    // not glibc's executable/libc prefix ordering for a standard libc name.
    isolated(
        "memory_runtime_fallback_preserves_native_scope_preemption",
        true,
        |api| {
            let ordinary = Fixture::new(&["-DLOCAL_COMPARE"]);
            let provider_c = ordinary.dir.join("provider.c");
            let provider_so = ordinary.dir.join("provider.so");
            std::fs::write(&provider_c, "#include <stddef.h>\nint memcmp(const void*a,const void*b,size_t n){(void)a;(void)b;(void)n;return 37;}\n").unwrap();
            compile(&provider_c, &provider_so, &[]);
            let g = api.open(&provider_so, libc::RTLD_GLOBAL);
            let h = api.open(&ordinary.path, 0);
            assert_eq!(api.run(h, c"memory_compare"), 37);
            let selected = api.symbol(g, c"memcmp");
            let dynamic: Dynamic = unsafe { std::mem::transmute(api.symbol(h, c"memory_dynamic")) };
            assert_eq!(
                unsafe { dynamic(c"memcmp".as_ptr(), std::ptr::null()) },
                selected
            );
            let deep = Fixture::new(&["-DLOCAL_COMPARE"]);
            let d = api.open(&deep.path, libc::RTLD_DEEPBIND);
            assert_eq!(api.run(d, c"memory_compare"), -23);
            let own = api.symbol(d, c"memcmp");
            let deep_dynamic: Dynamic =
                unsafe { std::mem::transmute(api.symbol(d, c"memory_dynamic")) };
            assert_eq!(
                unsafe { deep_dynamic(c"memcmp".as_ptr(), std::ptr::null()) },
                own
            );
            api.close(g);
            assert_eq!(api.run(h, c"memory_compare"), 37);
            api.close(h);
            api.close(d);
        },
    );
}

#[test]
fn memory_runtime_shared_and_private_file_mappings_preserve_io_state() {
    isolated(
        "memory_runtime_shared_and_private_file_mappings_preserve_io_state",
        false,
        |api| {
            let fixture = Fixture::new(&[]);
            let handle = api.open(&fixture.path, 0);
            assert_memory_providers(api, handle);
            let pathname = fixture.dir.join("mapped-file");
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&pathname)
                .unwrap();
            type FileMappings = unsafe extern "C" fn(c_int) -> c_int;
            let run: FileMappings =
                unsafe { std::mem::transmute(api.symbol(handle, c"memory_file_mappings")) };
            assert_eq!(unsafe { run(file.as_raw_fd()) }, 0);
            // Read through the independent host file API after both mappings
            // were unmapped: copying bytes only inside the plugin cannot pass.
            let bytes = std::fs::read(&pathname).unwrap();
            assert_eq!(bytes.len(), 8192);
            assert_eq!(bytes[0], b'Q');
            assert_eq!(bytes[4096], b'R');
            assert!(bytes[1..4096].iter().all(|byte| *byte == 0));
            assert!(bytes[4097..].iter().all(|byte| *byte == 0));
            api.close(handle);
        },
    );
}

#[test]
fn memory_runtime_vm_fallback_preserves_native_scope_preemption() {
    // As with the allocation/string test above, this exercises the native
    // namespace, whose GLOBAL prefix is separate from the host libc prefix.
    isolated(
        "memory_runtime_vm_fallback_preserves_native_scope_preemption",
        true,
        |api| {
            let ordinary = Fixture::new(&["-DLOCAL_ADVICE"]);
            let provider_c = ordinary.dir.join("vm-provider.c");
            let provider_so = ordinary.dir.join("vm-provider.so");
            std::fs::write(
                &provider_c,
                "#include <stddef.h>\nint madvise(void *a,size_t n,int v){(void)a;(void)n;(void)v;return 37;}\n",
            )
            .unwrap();
            compile(&provider_c, &provider_so, &[]);
            let global = api.open(&provider_so, libc::RTLD_GLOBAL);
            let handle = api.open(&ordinary.path, 0);
            let selected = api.symbol(global, c"madvise");
            let imported: Function =
                unsafe { std::mem::transmute(api.symbol(handle, c"memory_function")) };
            assert_eq!(unsafe { imported(27) }, selected);
            assert_eq!(api.run(handle, c"memory_advice_probe"), 37);
            let dynamic: Dynamic =
                unsafe { std::mem::transmute(api.symbol(handle, c"memory_dynamic")) };
            assert_eq!(
                unsafe { dynamic(c"madvise".as_ptr(), std::ptr::null()) },
                selected
            );
            let deep = Fixture::new(&["-DLOCAL_ADVICE"]);
            let deep_handle = api.open(&deep.path, libc::RTLD_DEEPBIND);
            let local = api.symbol(deep_handle, c"madvise");
            assert_ne!(local, selected);
            assert_eq!(api.run(deep_handle, c"memory_advice_probe"), 23);
            let deep_dynamic: Dynamic =
                unsafe { std::mem::transmute(api.symbol(deep_handle, c"memory_dynamic")) };
            assert_eq!(
                unsafe { deep_dynamic(c"madvise".as_ptr(), std::ptr::null()) },
                local
            );
            api.close(global);
            assert_eq!(api.run(handle, c"memory_advice_probe"), 37);
            api.close(handle);
            api.close(deep_handle);
        },
    );
}

#[test]
fn memory_runtime_protection_changes_fault_on_write() {
    const NAME: &str = "memory_runtime_protection_changes_fault_on_write";
    if let Ok(mode) = std::env::var("FRANKENLIBC_MEMORY_FAULT_CHILD") {
        assert!(matches!(mode.as_str(), "host" | "native"));
        let api = Api::new(mode == "native");
        let fixture = Fixture::new(&[]);
        let handle = api.open(&fixture.path, 0);
        assert_memory_providers(api, handle);
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: this isolated child intentionally faults below. Disabling
        // its core dump affects no other process or test.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) }, 0);
        let result = api.run(handle, c"memory_write_readonly");
        panic!("write to read-only mapping unexpectedly returned {result}");
    }
    for mode in ["host", "native"] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env("FRANKENLIBC_MEMORY_FAULT_CHILD", mode)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert_eq!(status.signal(), Some(libc::SIGSEGV), "{mode}: {status}");
                break;
            }
            if start.elapsed() > Duration::from_secs(40) {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("{NAME}: {mode}: timeout");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[test]
fn native_loader_executes_copy_relocation_with_provider_preemption_and_relative_payload() {
    isolated(
        "native_loader_executes_copy_relocation_with_provider_preemption_and_relative_payload",
        true,
        |api| {
            let dir = std::env::temp_dir().join(format!(
                "frankenlibc-copy-reloc-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let prov_c = dir.join("prov.c");
            let prov_so = dir.join("libcopyprov.so");
            let cons_c = dir.join("cons.c");
            let cons_pie = dir.join("cons_copy_pie");

            std::fs::write(
                &prov_c,
                r#"
struct Pair {
    int a;
    int b;
    const char *tag;
};
static const char k_msg[] = "copy-reloc-ok";
struct Pair shared_pair = { 42, 99, k_msg };
int shared_counter = 123;
int prov_read_a(void) { return shared_pair.a; }
int prov_read_counter(void) { return shared_counter; }
void *prov_pair_addr(void) { return &shared_pair; }
void *prov_counter_addr(void) { return &shared_counter; }
"#,
            )
            .unwrap();
            let prov_status = Command::new("cc")
                .args([
                    "-shared",
                    "-fPIC",
                    "-nostdlib",
                    "-Wl,-soname,libcopyprov.so",
                ])
                .arg(&prov_c)
                .arg("-o")
                .arg(&prov_so)
                .status()
                .expect("compile libcopyprov.so");
            assert!(prov_status.success(), "libcopyprov.so build failed");

            std::fs::write(
                &cons_c,
                r#"
struct Pair {
    int a;
    int b;
    const char *tag;
};
extern struct Pair shared_pair;
extern int shared_counter;
extern int prov_read_a(void);
extern int prov_read_counter(void);
extern void *prov_pair_addr(void);
extern void *prov_counter_addr(void);

int cons_read_a(void) { return shared_pair.a; }
int cons_read_b(void) { return shared_pair.b; }
const char *cons_read_tag(void) { return shared_pair.tag; }
void *cons_pair_addr(void) { return &shared_pair; }
void cons_write_a(int v) { shared_pair.a = v; }
int cons_call_prov_a(void) { return prov_read_a(); }
void *cons_call_prov_addr(void) { return prov_pair_addr(); }
int cons_read_counter(void) { return shared_counter; }
void cons_write_counter(int v) { shared_counter = v; }
int cons_call_prov_counter(void) { return prov_read_counter(); }
void *cons_counter_addr(void) { return &shared_counter; }
void *cons_call_prov_counter_addr(void) { return prov_counter_addr(); }
int _start(void) { return 0; }
"#,
            )
            .unwrap();
            // Compile a self-contained ET_DYN PIE object with linker-emitted
            // R_X86_64_COPY relocations against libcopyprov.so (and zero host
            // DT_NEEDED entries so dlfcn_native admits it without host fallback).
            let rpath = format!("-Wl,-rpath,{}", dir.display());
            let cons_status = Command::new("cc")
                .args([
                    "-fPIE",
                    "-pie",
                    "-nostdlib",
                    "-Wl,--export-dynamic",
                    "-Wl,--no-as-needed",
                    &rpath,
                ])
                .arg(&cons_c)
                .arg("-L")
                .arg(&dir)
                .arg("-lcopyprov")
                .arg("-o")
                .arg(&cons_pie)
                .status()
                .expect("compile cons_copy_pie");
            assert!(cons_status.success(), "cons_copy_pie build failed");

            // Sanity-check that the linker genuinely emitted R_X86_64_COPY for both.
            let reloc_out = Command::new("readelf")
                .args(["-r"])
                .arg(&cons_pie)
                .output()
                .expect("readelf -r cons_copy_pie");
            let reloc_text = String::from_utf8_lossy(&reloc_out.stdout);
            assert!(
                reloc_text.contains("R_X86_64_COPY")
                    && reloc_text.contains("shared_pair")
                    && reloc_text.contains("shared_counter"),
                "expected linker-emitted R_X86_64_COPY for shared_pair and shared_counter:\n{reloc_text}"
            );

            // Clear DF_1_PIE (0x0800_0000) in DT_FLAGS_1 so dlopen accepts this
            // test fixture (dlfcn_native intentionally rejects DF_1_PIE executables,
            // matching glibc 2.30+, while preserving both linker-emitted R_X86_64_COPY
            // relocations intact).
            let mut elf_bytes = std::fs::read(&cons_pie).unwrap();
            let phoff = u64::from_le_bytes(elf_bytes[32..40].try_into().unwrap()) as usize;
            let phentsize = u16::from_le_bytes(elf_bytes[54..56].try_into().unwrap()) as usize;
            let phnum = u16::from_le_bytes(elf_bytes[56..58].try_into().unwrap()) as usize;
            for i in 0..phnum {
                let off = phoff + i * phentsize;
                let p_type = u32::from_le_bytes(elf_bytes[off..off + 4].try_into().unwrap());
                if p_type == 2 {
                    // PT_DYNAMIC
                    let d_off = u64::from_le_bytes(elf_bytes[off + 8..off + 16].try_into().unwrap())
                        as usize;
                    let d_sz = u64::from_le_bytes(elf_bytes[off + 32..off + 40].try_into().unwrap())
                        as usize;
                    for pos in (d_off..d_off + d_sz).step_by(16) {
                        let tag = u64::from_le_bytes(elf_bytes[pos..pos + 8].try_into().unwrap());
                        if tag == 0x6fff_fffb {
                            let val = u64::from_le_bytes(
                                elf_bytes[pos + 8..pos + 16].try_into().unwrap(),
                            );
                            let cleared = val & !0x0800_0000;
                            elf_bytes[pos + 8..pos + 16].copy_from_slice(&cleared.to_le_bytes());
                        }
                    }
                }
            }
            std::fs::write(&cons_pie, &elf_bytes).unwrap();

            let handle = api.open(&cons_pie, 0);
            assert_eq!(api.run(handle, c"cons_read_a"), 42);
            assert_eq!(api.run(handle, c"cons_read_b"), 99);
            let tag_fn: unsafe extern "C" fn() -> *const c_char =
                unsafe { std::mem::transmute(api.symbol(handle, c"cons_read_tag")) };
            let tag_ptr = unsafe { tag_fn() };
            assert!(
                !tag_ptr.is_null(),
                "R_X86_64_RELATIVE payload must survive COPY"
            );
            let tag = unsafe { CStr::from_ptr(tag_ptr) };
            assert_eq!(tag, c"copy-reloc-ok");

            let addr_cons_fn: unsafe extern "C" fn() -> *mut c_void =
                unsafe { std::mem::transmute(api.symbol(handle, c"cons_pair_addr")) };
            let addr_prov_fn: unsafe extern "C" fn() -> *mut c_void =
                unsafe { std::mem::transmute(api.symbol(handle, c"cons_call_prov_addr")) };
            assert_eq!(
                unsafe { addr_cons_fn() },
                unsafe { addr_prov_fn() },
                "provider GLOB_DAT must resolve to the requester's COPY destination"
            );

            let write_a_fn: unsafe extern "C" fn(c_int) =
                unsafe { std::mem::transmute(api.symbol(handle, c"cons_write_a")) };
            unsafe { write_a_fn(777) };
            assert_eq!(api.run(handle, c"cons_read_a"), 777);
            assert_eq!(api.run(handle, c"cons_call_prov_a"), 777);

            assert_eq!(api.run(handle, c"cons_read_counter"), 123);
            let counter_cons_fn: unsafe extern "C" fn() -> *mut c_void =
                unsafe { std::mem::transmute(api.symbol(handle, c"cons_counter_addr")) };
            let counter_prov_fn: unsafe extern "C" fn() -> *mut c_void =
                unsafe { std::mem::transmute(api.symbol(handle, c"cons_call_prov_counter_addr")) };
            assert_eq!(
                unsafe { counter_cons_fn() },
                unsafe { counter_prov_fn() },
                "provider scalar GLOB_DAT must resolve to requester's COPY destination"
            );
            let write_counter_fn: unsafe extern "C" fn(c_int) =
                unsafe { std::mem::transmute(api.symbol(handle, c"cons_write_counter")) };
            unsafe { write_counter_fn(456) };
            assert_eq!(api.run(handle, c"cons_read_counter"), 456);
            assert_eq!(api.run(handle, c"cons_call_prov_counter"), 456);

            api.close(handle);
        },
    );
}

// A real GNU VERNEED consumer must bind its primitive imports to the owned
// runtime. The link-only provider supplies symbol versions for GNU ld; the
// runtime dependency supplies those version nodes but no primitive bodies.
// This exercises native fallback without importing a host-runtime DT_NEEDED.
#[allow(dead_code)]
#[path = "../src/dlfcn_versions.rs"]
mod primitive_versions;

const PRIMITIVE_VERSION_SOURCE: &str = r#"#define _GNU_SOURCE
#include <stddef.h>
#include <dlfcn.h>

#if defined(LINK_PRIMITIVE_PROVIDER)
void *copy_new(void *d, const void *s, size_t n) { (void)s; (void)n; return d; }
void *copy_old(void *d, const void *s, size_t n) { (void)s; (void)n; return d; }
__asm__(".symver copy_new,memcpy@@GLIBC_2.14");
__asm__(".symver copy_old,memcpy@GLIBC_2.2.5");
void *memmove(void *d, const void *s, size_t n) { (void)s; (void)n; return d; }
void *memset(void *d, int c, size_t n) { (void)c; (void)n; return d; }
size_t strlen(const char *s) { (void)s; return 0; }
int strcmp(const char *a, const char *b) { (void)a; (void)b; return 0; }
#elif defined(RUNTIME_PRIMITIVE_PROVIDER)
int primitive_legacy_marker(void) { return 1; }
int primitive_current_marker(void) { return 2; }
#else
extern void *copy_new(void *, const void *, size_t);
extern void *copy_old(void *, const void *, size_t);
extern void *move_base(void *, const void *, size_t);
extern void *fill_base(void *, int, size_t);
extern size_t length_base(const char *);
extern int compare_base(const char *, const char *);
__asm__(".symver copy_new,memcpy@GLIBC_2.14");
__asm__(".symver copy_old,memcpy@GLIBC_2.2.5");
__asm__(".symver move_base,memmove@GLIBC_2.2.5");
__asm__(".symver fill_base,memset@GLIBC_2.2.5");
__asm__(".symver length_base,strlen@GLIBC_2.2.5");
__asm__(".symver compare_base,strcmp@GLIBC_2.2.5");

#define CHECK(c) do { if (!(c)) return __LINE__; } while (0)
int primitive_values(void) {
    unsigned char output[12], input[] = {0, 1, 2, 127, 128, 255};
    CHECK(fill_base(output, 0xA5, sizeof output) == output);
    CHECK(copy_new(output + 1, input, sizeof input) == output + 1);
    CHECK(output[0] == 0xA5);
    for (size_t i = 0; i < sizeof input; ++i) CHECK(output[i + 1] == input[i]);
    for (size_t i = 7; i < sizeof output; ++i) CHECK(output[i] == 0xA5);
    CHECK(copy_new(output, input, 0) == output && output[0] == 0xA5);

    /* The old GNU ABI explicitly provides overlap-safe compatibility. */
    char overlap[] = "0123456789X";
    CHECK(copy_old(overlap + 2, overlap, 8) == overlap + 2);
    CHECK(compare_base(overlap, "0101234567X") == 0);
    CHECK(copy_old(overlap, overlap + 2, 8) == overlap);
    CHECK(compare_base(overlap, "0123456767X") == 0);
    CHECK(move_base(overlap + 1, overlap, 9) == overlap + 1);
    CHECK(compare_base(overlap, "0012345676X") == 0);
    CHECK(move_base(overlap, overlap + 1, 9) == overlap);
    CHECK(compare_base(overlap, "0123456766X") == 0);
    CHECK(length_base(overlap) == 11 && length_base("") == 0);
    CHECK(compare_base("a\200", "a\177") > 0);
    CHECK(compare_base("prefix", "prefix!") < 0);
    return 0;
}

void *primitive_dynamic(const char *name, const char *version, int *error) {
    (void)dlerror();
    void *value = version ? dlvsym(RTLD_DEFAULT, name, version) : dlsym(RTLD_DEFAULT, name);
    *error = dlerror() != NULL;
    return value;
}
#endif
"#;

fn primitive_version_fixture(got: bool) -> Fixture {
    let dir = std::env::temp_dir().join(format!(
        "frankenlibc-primitive-versions-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let link = dir.join("link");
    std::fs::create_dir_all(&link).unwrap();
    let source = dir.join("primitive.c");
    let map = dir.join("primitive.map");
    let soname = "libfrankenlibc_primitive_versions_fixture.so";
    std::fs::write(&source, PRIMITIVE_VERSION_SOURCE).unwrap();
    std::fs::write(
        &map,
        "GLIBC_2.2.5 { global: memcpy; memmove; memset; strlen; strcmp; primitive_legacy_marker; local: *; };\nGLIBC_2.14 { global: memcpy; primitive_current_marker; } GLIBC_2.2.5;\n",
    )
    .unwrap();
    let version_map = format!("-Wl,--version-script={}", map.display());
    let soname_flag = format!("-Wl,-soname,{soname}");
    compile(
        &source,
        &link.join(soname),
        &["-DLINK_PRIMITIVE_PROVIDER", &version_map, &soname_flag],
    );
    let provider = dir.join(soname);
    compile(
        &source,
        &provider,
        &["-DRUNTIME_PRIMITIVE_PROVIDER", &version_map, &soname_flag],
    );
    let provider_object = ElfLoader::new(0)
        .parse(&std::fs::read(&provider).unwrap())
        .unwrap();
    assert!(provider_object.needed_libraries.is_empty());
    assert!(
        provider_object.dynsym.iter().all(|symbol| !matches!(
            provider_object.symbol_name(symbol),
            Some("memcpy" | "memmove" | "memset" | "strlen" | "strcmp")
        )),
        "runtime dependency must not supply the tested primitive bodies"
    );
    let path = dir.join("primitive.so");
    let link_path = format!("-L{}", link.display());
    compile(
        &source,
        &path,
        &[
            if got { "-fno-plt" } else { "-fplt" },
            &link_path,
            "-Wl,--no-as-needed",
            "-lfrankenlibc_primitive_versions_fixture",
            "-Wl,-rpath,$ORIGIN",
        ],
    );
    let object = ElfLoader::new(0)
        .parse(&std::fs::read(&path).unwrap())
        .unwrap();
    assert_eq!(object.needed_libraries, vec![soname.to_owned()]);
    Fixture { dir, path }
}

fn primitive_bindings() -> [(&'static CStr, &'static CStr, *const ()); 6] {
    [
        (c"memcpy", c"GLIBC_2.14", strings::memcpy as *const ()),
        (c"memcpy", c"GLIBC_2.2.5", strings::memmove as *const ()),
        (c"memmove", c"GLIBC_2.2.5", strings::memmove as *const ()),
        (c"memset", c"GLIBC_2.2.5", strings::memset as *const ()),
        (c"strlen", c"GLIBC_2.2.5", strings::strlen as *const ()),
        (c"strcmp", c"GLIBC_2.2.5", strings::strcmp as *const ()),
    ]
}

fn exercise_primitive_versions(api: Api, got: bool) {
    type Locate = unsafe extern "C" fn(*const c_void, *mut c_void) -> c_int;
    type VersionedDynamic =
        unsafe extern "C" fn(*const c_char, *const c_char, *mut c_int) -> *mut c_void;
    let fixture = primitive_version_fixture(got);
    let bytes = std::fs::read(&fixture.path).unwrap();
    let object = ElfLoader::new(0).parse(&bytes).unwrap();
    let versions = primitive_versions::Table::parse(&bytes, &object).unwrap();
    let handle = api.open(&fixture.path, 0);
    let protocol = api.symbol(handle, c"primitive_values");
    let locate: Locate = if api.native {
        dl::dladdr
    } else {
        // SAFETY: resolve GNU's independent definition with the exact C ABI.
        unsafe { dlsym_oracle::host_fn(c"dladdr", dl::dladdr as *const ()) }
    };
    let mut info = std::mem::MaybeUninit::<libc::Dl_info>::uninit();
    // SAFETY: the retained fixture owns protocol and writable Dl_info storage.
    assert_eq!(unsafe { locate(protocol, info.as_mut_ptr().cast()) }, 1);
    // SAFETY: successful dladdr initialized the complete output object.
    let base = unsafe { info.assume_init() }.dli_fbase as usize;
    let bindings = primitive_bindings();
    let mut seen = [false; 6];
    for relocation in object.rela_dyn.iter().chain(&object.rela_plt) {
        let index = relocation.symbol_index() as usize;
        let symbol = &object.dynsym[index];
        let name = object.symbol_name(symbol).unwrap();
        let Some(position) = bindings.iter().position(|(expected_name, version, _)| {
            name.as_bytes() == expected_name.to_bytes()
                && versions.name(index).map(str::as_bytes) == Some(version.to_bytes())
        }) else {
            continue;
        };
        assert!(!seen[position], "duplicate primitive import {name}");
        seen[position] = true;
        assert_eq!(
            relocation.reloc_type(),
            if got {
                frankenlibc_core::elf::RelocationType::GlobDat
            } else {
                frankenlibc_core::elf::RelocationType::JumpSlot
            },
            "fixture must exercise the requested relocation kind"
        );
        let (name, version, native) = bindings[position];
        let expected = if api.native {
            native.cast_mut().cast::<c_void>()
        } else {
            // SAFETY: resolve the GNU implementation of this exact version.
            unsafe { dlsym_oracle::host_addr_versioned(name, version, native) }
        };
        // SAFETY: these are pointer-sized GOT slots in a retained, compiler-
        // generated DSO. RTLD_NOW has completed every relocation before entry.
        let actual = unsafe {
            ((base + relocation.r_offset as usize) as *const *mut c_void).read_unaligned()
        };
        assert_eq!(actual, expected, "import {name:?}/{version:?}");
    }
    assert!(
        seen.into_iter().all(|present| present),
        "all six versioned imports must execute"
    );
    assert_eq!(api.run(handle, c"primitive_values"), 0);
    // SAFETY: the fixture exports this exact C prototype and remains loaded.
    let dynamic: VersionedDynamic =
        unsafe { std::mem::transmute(api.symbol(handle, c"primitive_dynamic")) };
    for (name, version, native) in bindings {
        let expected = if api.native {
            native.cast_mut().cast::<c_void>()
        } else {
            // SAFETY: independent GNU symbol/version provider.
            unsafe { dlsym_oracle::host_addr_versioned(name, version, native) }
        };
        let mut error = -1;
        // SAFETY: all strings and the error output are live and correctly typed.
        assert_eq!(
            unsafe { dynamic(name.as_ptr(), version.as_ptr(), &mut error) },
            expected,
            "lookup {name:?}/{version:?}"
        );
        assert_eq!(error, 0);
        if name != c"memcpy" || version == c"GLIBC_2.14" {
            let expected = if api.native {
                expected
            } else {
                // SAFETY: independent GNU default provider.
                unsafe { dlsym_oracle::host_addr(name, native) }
            };
            // SAFETY: a NULL version selects ordinary dlsym in the fixture.
            assert_eq!(
                unsafe { dynamic(name.as_ptr(), std::ptr::null(), &mut error) },
                expected,
                "default {name:?}"
            );
            assert_eq!(error, 0);
        }
        for unsupported in [
            c"GLIBC_2.3",
            c"GLIBC_2.17",
            c"GLIBC_2.34",
            c"GLIBC_PRIVATE",
            c"FRANKENLIBC_NO_SUCH_VERSION",
        ] {
            // SAFETY: an unsupported version must produce a consumable miss,
            // never a pointer from the generic builtin or host fallback.
            assert!(
                unsafe { dynamic(name.as_ptr(), unsupported.as_ptr(), &mut error).is_null() },
                "{name:?}/{unsupported:?}"
            );
            assert_eq!(error, 1);
        }
    }
    api.close(handle);
}

#[test]
fn memory_runtime_primitive_versions_bind_plt_to_owned_providers() {
    isolated(
        "memory_runtime_primitive_versions_bind_plt_to_owned_providers",
        false,
        |api| exercise_primitive_versions(api, false),
    );
}

#[test]
fn memory_runtime_primitive_versions_bind_got_to_owned_providers() {
    isolated(
        "memory_runtime_primitive_versions_bind_got_to_owned_providers",
        false,
        |api| exercise_primitive_versions(api, true),
    );
}

#[test]
fn memory_runtime_extended_allocator_symbols_bind_to_owned_providers() {
    isolated(
        "memory_runtime_extended_allocator_symbols_bind_to_owned_providers",
        false,
        |api| {
            if !api.native {
                return;
            }
            type VersionedDynamic =
                unsafe extern "C" fn(*const c_char, *const c_char, *mut c_int) -> *mut c_void;
            let fixture = primitive_version_fixture(false);
            let handle = api.open(&fixture.path, 0);
            let dynamic: VersionedDynamic =
                unsafe { std::mem::transmute(api.symbol(handle, c"primitive_dynamic")) };
            let bindings: &[(&CStr, &CStr, *const ())] = &[
                (
                    c"posix_memalign",
                    c"GLIBC_2.2.5",
                    allocation::posix_memalign as *const (),
                ),
                (
                    c"aligned_alloc",
                    c"GLIBC_2.16",
                    allocation::aligned_alloc as *const (),
                ),
                (
                    c"memalign",
                    c"GLIBC_2.2.5",
                    allocation::memalign as *const (),
                ),
                (c"valloc", c"GLIBC_2.2.5", allocation::valloc as *const ()),
                (c"pvalloc", c"GLIBC_2.2.5", allocation::pvalloc as *const ()),
                (
                    c"reallocarray",
                    c"GLIBC_2.26",
                    stdlib::reallocarray as *const (),
                ),
                (c"mallopt", c"GLIBC_2.2.5", allocation::mallopt as *const ()),
                (
                    c"malloc_trim",
                    c"GLIBC_2.2.5",
                    allocation::malloc_trim as *const (),
                ),
                (
                    c"mallinfo",
                    c"GLIBC_2.2.5",
                    allocation::mallinfo as *const (),
                ),
                (
                    c"mallinfo2",
                    c"GLIBC_2.33",
                    allocation::mallinfo2 as *const (),
                ),
                (
                    c"malloc_stats",
                    c"GLIBC_2.2.5",
                    allocation::malloc_stats as *const (),
                ),
                (
                    c"malloc_info",
                    c"GLIBC_2.10",
                    allocation::malloc_info as *const (),
                ),
            ];
            for &(name, version, native) in bindings {
                let expected = native.cast_mut().cast::<c_void>();
                let mut error = -1;
                assert_eq!(
                    unsafe { dynamic(name.as_ptr(), version.as_ptr(), &mut error) },
                    expected,
                    "allocator lookup {name:?}/{version:?}"
                );
                assert_eq!(error, 0);
                assert_eq!(
                    unsafe { dynamic(name.as_ptr(), std::ptr::null(), &mut error) },
                    expected,
                    "allocator default lookup {name:?}"
                );
                assert_eq!(error, 0);
                for wrong in [c"GLIBC_2.3", c"GLIBC_2.34", c"FRANKENLIBC_NO_SUCH_VERSION"] {
                    assert!(
                        unsafe { dynamic(name.as_ptr(), wrong.as_ptr(), &mut error).is_null() },
                        "allocator wrong version {name:?}/{wrong:?}"
                    );
                    assert_eq!(error, 1);
                }
            }
            // `cfree` is compat-only (`@GLIBC_2.2.5` without default `@@`) in glibc 2.26+.
            {
                let mut error = -1;
                let expected = (allocation::cfree as *const ()).cast_mut().cast::<c_void>();
                assert_eq!(
                    unsafe { dynamic(c"cfree".as_ptr(), c"GLIBC_2.2.5".as_ptr(), &mut error) },
                    expected,
                    "compat allocator lookup cfree@GLIBC_2.2.5"
                );
                assert_eq!(error, 0);
                assert!(
                    unsafe { dynamic(c"cfree".as_ptr(), std::ptr::null(), &mut error).is_null() },
                    "unversioned cfree must return NULL (compat-only)"
                );
                assert_eq!(error, 1);
            }
            // Exercise live allocation -> FrankenLibC `free` round-trip via bound pointers.
            unsafe {
                let mut error = -1;
                let pm: unsafe extern "C" fn(*mut *mut c_void, usize, usize) -> c_int =
                    std::mem::transmute(dynamic(
                        c"posix_memalign".as_ptr(),
                        c"GLIBC_2.2.5".as_ptr(),
                        &mut error,
                    ));
                assert_eq!(error, 0);
                let ra: unsafe extern "C" fn(*mut c_void, usize, usize) -> *mut c_void =
                    std::mem::transmute(dynamic(
                        c"reallocarray".as_ptr(),
                        c"GLIBC_2.26".as_ptr(),
                        &mut error,
                    ));
                assert_eq!(error, 0);
                let mut ptr: *mut c_void = std::ptr::null_mut();
                assert_eq!(pm(&mut ptr, 64, 128), 0);
                assert!(!ptr.is_null());
                assert_eq!((ptr as usize) % 64, 0);
                let grown = ra(ptr, 8, 64);
                assert!(!grown.is_null());
                allocation::free(grown);
            }
            api.close(handle);
        },
    );
}

#[test]
fn memory_runtime_wave34_locale_wchar_stdlib_and_stdio_bindings() {
    isolated(
        "memory_runtime_wave34_locale_wchar_stdlib_and_stdio_bindings",
        true,
        |api| {
            type VersionedDynamic =
                unsafe extern "C" fn(*const c_char, *const c_char, *mut c_int) -> *mut c_void;
            let fixture = primitive_version_fixture(false);
            let handle = api.open(&fixture.path, 0);
            let dynamic: VersionedDynamic =
                unsafe { std::mem::transmute(api.symbol(handle, c"primitive_dynamic")) };
            let bindings: &[(&CStr, &CStr, *const ())] = &[
                (c"isalpha_l", c"GLIBC_2.3", ctype::isalpha_l as *const ()),
                (
                    c"__isalpha_l",
                    c"GLIBC_2.2.5",
                    ctype::__isalpha_l as *const (),
                ),
                (c"iswalpha_l", c"GLIBC_2.3", wide::iswalpha_l as *const ()),
                (
                    c"__iswalpha_l",
                    c"GLIBC_2.2.5",
                    wide::__iswalpha_l as *const (),
                ),
                (
                    c"strcasecmp_l",
                    c"GLIBC_2.3",
                    strings::strcasecmp_l as *const (),
                ),
                (c"wcsdup", c"GLIBC_2.2.5", wide::wcsdup as *const ()),
                (c"wcslen", c"GLIBC_2.2.5", wide::wcslen as *const ()),
                (c"strlcpy", c"GLIBC_2.38", strings::strlcpy as *const ()),
                (
                    c"explicit_bzero",
                    c"GLIBC_2.25",
                    strings::explicit_bzero as *const (),
                ),
                (
                    c"__memcmpeq",
                    c"GLIBC_2.35",
                    strings::__memcmpeq as *const (),
                ),
                (c"glob", c"GLIBC_2.27", strings::glob as *const ()),
                (c"glob", c"GLIBC_2.2.5", strings::glob as *const ()),
                (c"realpath", c"GLIBC_2.3", stdlib::realpath as *const ()),
                (c"random_r", c"GLIBC_2.2.5", stdlib::random_r as *const ()),
                (c"getauxval", c"GLIBC_2.16", stdlib::getauxval as *const ()),
                (
                    c"getopt_long",
                    c"GLIBC_2.2.5",
                    unistd::getopt_long as *const (),
                ),
                (
                    c"dprintf",
                    c"GLIBC_2.2.5",
                    frankenlibc_abi::stdio_abi::dprintf as *const (),
                ),
                (
                    c"puts",
                    c"GLIBC_2.2.5",
                    frankenlibc_abi::stdio_abi::puts as *const (),
                ),
                (
                    c"__fortify_fail",
                    c"GLIBC_PRIVATE",
                    frankenlibc_abi::fortify_abi::__fortify_fail as *const (),
                ),
                (
                    c"__fdelt_warn",
                    c"GLIBC_2.15",
                    internal::__fdelt_warn as *const (),
                ),
            ];
            for &(name, version, native) in bindings {
                let expected = native.cast_mut().cast::<c_void>();
                let mut error = -1;
                assert_eq!(
                    unsafe { dynamic(name.as_ptr(), version.as_ptr(), &mut error) },
                    expected,
                    "wave34 lookup {name:?}/{version:?}"
                );
                assert_eq!(error, 0);
            }
            // Exercise live native `wcsdup` -> FrankenLibC `free` and `newlocale` -> `isalpha_l` -> `freelocale`.
            unsafe {
                let mut error = -1;
                let wcsdup_fn: unsafe extern "C" fn(*const libc::wchar_t) -> *mut libc::wchar_t =
                    std::mem::transmute(dynamic(
                        c"wcsdup".as_ptr(),
                        c"GLIBC_2.2.5".as_ptr(),
                        &mut error,
                    ));
                assert_eq!(error, 0);
                let src = [b'H' as libc::wchar_t, b'i' as libc::wchar_t, 0];
                let dup = wcsdup_fn(src.as_ptr());
                assert!(!dup.is_null());
                assert_eq!(*dup, b'H' as libc::wchar_t);
                assert_eq!(*dup.add(1), b'i' as libc::wchar_t);
                assert_eq!(*dup.add(2), 0);
                allocation::free(dup.cast());

                let newloc: unsafe extern "C" fn(c_int, *const c_char, *mut c_void) -> *mut c_void =
                    std::mem::transmute(dynamic(
                        c"newlocale".as_ptr(),
                        c"GLIBC_2.3".as_ptr(),
                        &mut error,
                    ));
                assert_eq!(error, 0);
                let isalpha_l_fn: unsafe extern "C" fn(c_int, *mut c_void) -> c_int =
                    std::mem::transmute(dynamic(
                        c"isalpha_l".as_ptr(),
                        c"GLIBC_2.3".as_ptr(),
                        &mut error,
                    ));
                assert_eq!(error, 0);
                let freeloc: unsafe extern "C" fn(*mut c_void) = std::mem::transmute(dynamic(
                    c"freelocale".as_ptr(),
                    c"GLIBC_2.3".as_ptr(),
                    &mut error,
                ));
                assert_eq!(error, 0);
                let loc = newloc(libc::LC_ALL_MASK, c"C".as_ptr(), std::ptr::null_mut());
                assert!(!loc.is_null());
                assert_ne!(isalpha_l_fn(b'Z' as c_int, loc), 0);
                assert_eq!(isalpha_l_fn(b'9' as c_int, loc), 0);
                freeloc(loc);

                // Verify `realpath@GLIBC_2.2.5` binds the legacy `__old_realpath` wrapper
                // that rejects `resolved_path == NULL` with `EINVAL` (unlike `GLIBC_2.3`).
                let old_realpath_ptr =
                    dynamic(c"realpath".as_ptr(), c"GLIBC_2.2.5".as_ptr(), &mut error);
                assert_eq!(error, 0);
                assert!(!old_realpath_ptr.is_null());
                assert_ne!(
                    old_realpath_ptr,
                    (stdlib::realpath as *const ()).cast_mut().cast::<c_void>()
                );
                let old_realpath: unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut c_char =
                    std::mem::transmute(old_realpath_ptr);
                *frankenlibc_abi::errno_abi::__errno_location() = 0;
                assert!(old_realpath(c"/tmp".as_ptr(), std::ptr::null_mut()).is_null());
                assert_eq!(
                    *frankenlibc_abi::errno_abi::__errno_location(),
                    libc::EINVAL
                );
            }
            api.close(handle);
        },
    );
}

#[test]
fn memory_runtime_wave35_posix_sys_math_data_and_dlfcn_bindings() {
    isolated(
        "memory_runtime_wave35_posix_sys_math_data_and_dlfcn_bindings",
        true,
        |api| {
            type VersionedDynamic =
                unsafe extern "C" fn(*const c_char, *const c_char, *mut c_int) -> *mut c_void;
            let fixture = primitive_version_fixture(false);
            let handle = api.open(&fixture.path, 0);
            let dynamic: VersionedDynamic =
                unsafe { std::mem::transmute(api.symbol(handle, c"primitive_dynamic")) };

            let bindings: &[(&CStr, &CStr, *const ())] = &[
                // Loader lifecycle & introspection (must never leak host glibc `dlclose`!).
                (
                    c"dlclose",
                    c"GLIBC_2.34",
                    frankenlibc_abi::dlfcn_abi::dlclose as *const (),
                ),
                (
                    c"dlclose",
                    c"GLIBC_2.2.5",
                    frankenlibc_abi::dlfcn_abi::dlclose as *const (),
                ),
                (
                    c"dlerror",
                    c"GLIBC_2.34",
                    frankenlibc_abi::dlfcn_abi::dlerror as *const (),
                ),
                (
                    c"dladdr",
                    c"GLIBC_2.34",
                    frankenlibc_abi::dlfcn_abi::dladdr as *const (),
                ),
                (
                    c"dl_iterate_phdr",
                    c"GLIBC_2.2.5",
                    frankenlibc_abi::dlfcn_abi::dl_iterate_phdr as *const (),
                ),
                (c"dlmopen", c"GLIBC_2.34", internal::dlmopen as *const ()),
                (c"dlmopen", c"GLIBC_2.3.4", internal::dlmopen as *const ()),
                // Core POSIX IO / FS / resource / sched / termios / search / err / inet / pthread.
                (
                    c"ioctl",
                    c"GLIBC_2.2.5",
                    frankenlibc_abi::io_abi::ioctl as *const (),
                ),
                (
                    c"copy_file_range",
                    c"GLIBC_2.27",
                    frankenlibc_abi::io_abi::copy_file_range as *const (),
                ),
                (
                    c"getrlimit",
                    c"GLIBC_2.2.5",
                    frankenlibc_abi::resource_abi::getrlimit as *const (),
                ),
                (
                    c"tcgetattr",
                    c"GLIBC_2.2.5",
                    frankenlibc_abi::termios_abi::tcgetattr as *const (),
                ),
                (
                    c"cfgetispeed",
                    c"GLIBC_2.42",
                    frankenlibc_abi::termios_abi::cfgetispeed as *const (),
                ),
                (
                    c"tsearch",
                    c"GLIBC_2.2.5",
                    frankenlibc_abi::search_abi::tsearch as *const (),
                ),
                (
                    c"err",
                    c"GLIBC_2.2.5",
                    frankenlibc_abi::err_abi::err as *const (),
                ),
                (
                    c"htonl",
                    c"GLIBC_2.2.5",
                    frankenlibc_abi::inet_abi::htonl as *const (),
                ),
                (c"getifaddrs", c"GLIBC_2.3", unistd::getifaddrs as *const ()),
                (c"shm_open", c"GLIBC_2.34", unistd::shm_open as *const ()),
                (c"crypt", c"XCRYPT_2.0", unistd::crypt as *const ()),
                (
                    c"pthread_kill",
                    c"GLIBC_2.34",
                    frankenlibc_abi::pthread_abi::pthread_kill as *const (),
                ),
                (
                    c"pthread_gettid_np",
                    c"GLIBC_2.42",
                    frankenlibc_abi::pthread_abi::pthread_gettid_np as *const (),
                ),
                (
                    c"pthread_atfork",
                    c"GLIBC_2.2.5",
                    frankenlibc_abi::pthread_abi::pthread_atfork as *const (),
                ),
                // Math & C99 complex additions.
                (
                    c"lgamma",
                    c"GLIBC_2.23",
                    frankenlibc_abi::math_abi::lgamma as *const (),
                ),
                (
                    c"lgammaf",
                    c"GLIBC_2.43",
                    frankenlibc_abi::math_abi::lgammaf as *const (),
                ),
                (
                    c"exp10",
                    c"GLIBC_2.39",
                    frankenlibc_abi::math_abi::exp10 as *const (),
                ),
                (
                    c"cabs",
                    c"GLIBC_2.2.5",
                    frankenlibc_abi::math_abi::cabs as *const (),
                ),
                (
                    c"cexp",
                    c"GLIBC_2.2.5",
                    frankenlibc_abi::math_abi::cexp as *const (),
                ),
                (c"isinf", c"GLIBC_2.2.5", unistd::isinf as *const ()),
                (c"isinff", c"GLIBC_2.2.5", internal::isinff as *const ()),
                (c"scalb", c"GLIBC_2.2.5", unistd::scalb as *const ()),
                // Runtime data globals reachable via `dlsym`/`dlvsym` (not split with host!).
                (
                    c"__libc_single_threaded",
                    c"GLIBC_2.32",
                    core::ptr::addr_of!(internal::__libc_single_threaded).cast(),
                ),
                (
                    c"in6addr_any",
                    c"GLIBC_2.2.5",
                    core::ptr::addr_of!(internal::in6addr_any).cast(),
                ),
                (
                    c"re_syntax_options",
                    c"GLIBC_2.2.5",
                    core::ptr::addr_of!(internal::re_syntax_options).cast(),
                ),
                (
                    c"sys_siglist",
                    c"GLIBC_2.3.3",
                    core::ptr::addr_of!(strings::sys_siglist).cast(),
                ),
            ];
            for &(name, version, native) in bindings {
                let expected = native.cast_mut().cast::<c_void>();
                let mut error = -1;
                assert_eq!(
                    unsafe { dynamic(name.as_ptr(), version.as_ptr(), &mut error) },
                    expected,
                    "wave35 lookup {name:?}/{version:?}"
                );
                assert_eq!(error, 0);
            }

            // Compat-only symbols must reject unversioned `dlsym(RTLD_DEFAULT, ...)`.
            for compat_only in [c"sys_siglist", c"pthread_atfork", c"pthread_yield"] {
                let mut error = -1;
                assert!(
                    unsafe {
                        dynamic(compat_only.as_ptr(), std::ptr::null(), &mut error).is_null()
                    },
                    "compat-only {compat_only:?} must reject unversioned dlsym"
                );
                assert_eq!(error, 1);
            }
            // Invalid versions for dlfcn/data symbols must never fall back to host.
            for (name, bad_ver) in [
                (c"dl_iterate_phdr", c"GLIBC_2.34"),
                (c"dlmopen", c"GLIBC_2.2.5"),
                (c"__libc_single_threaded", c"GLIBC_2.2.5"),
            ] {
                let mut error = -1;
                assert!(
                    unsafe { dynamic(name.as_ptr(), bad_ver.as_ptr(), &mut error).is_null() },
                    "wrong version {name:?}/{bad_ver:?} must fail"
                );
                assert_eq!(error, 1);
            }

            // Live execution of newly wired `htonl` and C99 `cabs`.
            unsafe {
                let mut error = -1;
                let htonl_fn: unsafe extern "C" fn(u32) -> u32 =
                    std::mem::transmute(dynamic(c"htonl".as_ptr(), std::ptr::null(), &mut error));
                assert_eq!(error, 0);
                assert_eq!(htonl_fn(0x1234_5678), 0x1234_5678u32.to_be());

                #[repr(C)]
                struct CDoubleComplex {
                    re: f64,
                    im: f64,
                }
                let cabs_fn: unsafe extern "C" fn(CDoubleComplex) -> f64 =
                    std::mem::transmute(dynamic(c"cabs".as_ptr(), std::ptr::null(), &mut error));
                assert_eq!(error, 0);
                let mag = cabs_fn(CDoubleComplex { re: 3.0, im: 4.0 });
                assert!((mag - 5.0).abs() < 1e-12, "cabs(3+4i) = {mag}");
            }
            api.close(handle);
        },
    );
}

#[test]
fn wave36_glibc243_math_termios_compat_stdbit_and_globals_resolve() {
    isolated(
        "wave36_glibc243_math_termios_compat_stdbit_and_globals_resolve",
        true,
        |api| {
            type VersionedDynamic =
                unsafe extern "C" fn(*const c_char, *const c_char, *mut c_int) -> *mut c_void;
            let fixture = primitive_version_fixture(false);
            let handle = api.open(&fixture.path, 0);
            let dynamic: VersionedDynamic =
                unsafe { std::mem::transmute(api.symbol(handle, c"primitive_dynamic")) };
            let baseline = if cfg!(target_arch = "aarch64") {
                c"GLIBC_2.17"
            } else {
                c"GLIBC_2.2.5"
            };

            // 1. All 12 glibc 2.43 re-versioned libm functions must resolve at GLIBC_2.43 and baseline.
            for name in [
                c"sqrtf",
                c"atan2f",
                c"asinf",
                c"acosf",
                c"sinhf",
                c"coshf",
                c"acoshf",
                c"atanhf",
                c"log10f",
                c"remainder",
                c"remainderf",
                c"tgammaf",
            ] {
                for ver in [c"GLIBC_2.43", baseline] {
                    let mut err = -1;
                    let sym = unsafe { dynamic(name.as_ptr(), ver.as_ptr(), &mut err) };
                    assert!(!sym.is_null(), "{name:?}@{ver:?} must resolve");
                    assert_eq!(err, 0);
                }
            }

            // 2. totalorder* accepts GLIBC_2.31 (pointer ABI) and rejects GLIBC_2.25 (by-value ABI).
            for name in [
                c"totalorder",
                c"totalorderf",
                c"totalordermag",
                c"totalordermagf",
            ] {
                let mut err = -1;
                assert!(
                    !unsafe { dynamic(name.as_ptr(), c"GLIBC_2.31".as_ptr(), &mut err).is_null() },
                    "{name:?}@GLIBC_2.31 must resolve"
                );
                assert_eq!(err, 0);
                assert!(
                    unsafe { dynamic(name.as_ptr(), c"GLIBC_2.25".as_ptr(), &mut err).is_null() },
                    "{name:?}@GLIBC_2.25 incompatible by-value ABI must be rejected"
                );
                assert_eq!(err, 1);
            }

            // 3. cf*speed@baseline uses legacy B* bitmask ABI; @GLIBC_2.42 uses numeric baud ABI.
            unsafe {
                let mut err = -1;
                let set_old: unsafe extern "C" fn(*mut libc::termios, u32) -> libc::c_int =
                    std::mem::transmute(dynamic(
                        c"cfsetospeed".as_ptr(),
                        baseline.as_ptr(),
                        &mut err,
                    ));
                assert_eq!(err, 0);
                let get_old: unsafe extern "C" fn(*const libc::termios) -> u32 =
                    std::mem::transmute(dynamic(
                        c"cfgetospeed".as_ptr(),
                        baseline.as_ptr(),
                        &mut err,
                    ));
                assert_eq!(err, 0);
                let get_242: unsafe extern "C" fn(*const libc::termios) -> u32 =
                    std::mem::transmute(dynamic(
                        c"cfgetospeed".as_ptr(),
                        c"GLIBC_2.42".as_ptr(),
                        &mut err,
                    ));
                assert_eq!(err, 0);

                let mut tio: libc::termios = std::mem::zeroed();
                assert_eq!(set_old(&mut tio, libc::B38400), 0);
                assert_eq!(get_old(&tio), libc::B38400);
                assert_eq!(get_242(&tio), 38_400);
                // Legacy @GLIBC_2.2.5 rejects non-B* numeric rates with EINVAL.
                *frankenlibc_abi::errno_abi::__errno_location() = 0;
                assert_eq!(set_old(&mut tio, 38_400), -1);
                assert_eq!(
                    *frankenlibc_abi::errno_abi::__errno_location(),
                    libc::EINVAL
                );
            }

            // 4. cfree is compat-only; non-glibc / static-only names are rejected.
            {
                let mut err = -1;
                assert!(
                    unsafe { dynamic(c"cfree".as_ptr(), std::ptr::null(), &mut err).is_null() },
                    "unversioned cfree must be rejected"
                );
                assert_eq!(err, 1);
                assert!(
                    !unsafe { dynamic(c"cfree".as_ptr(), baseline.as_ptr(), &mut err).is_null() },
                    "versioned cfree@{baseline:?} must resolve"
                );
                assert_eq!(err, 0);
                for forbidden in [
                    c"wmemrchr",
                    c"atexit",
                    c"at_quick_exit",
                    c"fgetln",
                    c"fparseln",
                    c"sigsetjmp",
                ] {
                    assert!(
                        unsafe {
                            dynamic(forbidden.as_ptr(), std::ptr::null(), &mut err).is_null()
                        },
                        "non-glibc/static-only {forbidden:?} must be rejected"
                    );
                    assert_eq!(err, 1);
                }
            }

            // 5. Wave-36 newly wired families: C23 stdbit, C23 math, sched, resolv, xcrypt, utmpx.
            let expected_wave36: &[(&CStr, &CStr)] = &[
                (c"stdc_count_ones_ui", c"GLIBC_2.39"),
                (c"stdc_bit_width_ull", c"GLIBC_2.39"),
                (c"exp2m1", c"GLIBC_2.40"),
                (c"cospi", c"GLIBC_2.41"),
                (c"rsqrt", c"GLIBC_2.42"),
                (c"memset_explicit", c"GLIBC_2.43"),
                (c"uabs", c"GLIBC_2.42"),
                (c"c8rtomb", c"GLIBC_2.36"),
                (
                    c"__sched_cpucount",
                    if cfg!(target_arch = "aarch64") {
                        c"GLIBC_2.17"
                    } else {
                        c"GLIBC_2.6"
                    },
                ),
                (c"__xpg_basename", baseline),
                (c"__sysconf", baseline),
                (c"ns_name_uncompress", c"GLIBC_2.34"),
                (c"getaddrinfo_a", c"GLIBC_2.34"),
                (c"crypt_gensalt", c"XCRYPT_2.0"),
                (c"setutxent", baseline),
                (
                    c"setsgent",
                    if cfg!(target_arch = "aarch64") {
                        c"GLIBC_2.17"
                    } else {
                        c"GLIBC_2.10"
                    },
                ),
            ];
            for &(name, ver) in expected_wave36 {
                let mut err = -1;
                assert!(
                    !unsafe { dynamic(name.as_ptr(), ver.as_ptr(), &mut err).is_null() },
                    "{name:?}@{ver:?} must resolve"
                );
                assert_eq!(err, 0);
            }

            // 6. Data globals layout/content verification (_nl_default_dirname, _res_hconf, sys_sigabbrev).
            assert_eq!(
                std::mem::size_of_val(unsafe {
                    &*(&raw const frankenlibc_abi::glibc_internal_abi::_nl_default_dirname)
                }),
                18
            );
            assert_eq!(
                unsafe { &*(&raw const frankenlibc_abi::glibc_internal_abi::_nl_default_dirname) },
                b"/usr/share/locale\0"
            );
            assert_eq!(
                std::mem::size_of_val(unsafe {
                    &*(&raw const frankenlibc_abi::glibc_internal_abi::_res_hconf)
                }),
                72
            );
            assert_eq!(
                std::mem::size_of_val(unsafe {
                    &*(&raw const frankenlibc_abi::glibc_internal_abi::sys_sigabbrev)
                }),
                65 * std::mem::size_of::<*const libc::c_char>()
            );
            unsafe {
                let tbl = &*(&raw const frankenlibc_abi::glibc_internal_abi::sys_sigabbrev);
                assert!(tbl[0].is_null());
                assert_eq!(CStr::from_ptr(tbl[29]).to_bytes(), b"POLL");
                assert!(tbl[32].is_null());
                assert!(tbl[64].is_null());
            }

            // 7. Live execution of newly wired C23 stdc_count_ones_ui and cospi.
            unsafe {
                let mut err = -1;
                let popcnt: unsafe extern "C" fn(libc::c_uint) -> libc::c_uint =
                    std::mem::transmute(dynamic(
                        c"stdc_count_ones_ui".as_ptr(),
                        c"GLIBC_2.39".as_ptr(),
                        &mut err,
                    ));
                assert_eq!(err, 0);
                assert_eq!(popcnt(0b1011_0101), 5);
            }

            // 8. Wave-37: remaining 5 Ubuntu glibc 2.43 symbols, dual-ABI fromfp,
            // compat-only uimaxabs/_LIB_VERSION/_IO_vfscanf/__p_secstodate/__dn_skipname,
            // __rcmd_errstr 8B object, and newly wired allocator/libio/resolv/sched/termios.
            {
                let mut err = -1;
                let expected_wave37: &[(&CStr, &CStr)] = &[
                    (c"__memset_explicit_chk", c"GLIBC_2.43"),
                    (c"free_sized", c"GLIBC_2.43"),
                    (c"free_aligned_sized", c"GLIBC_2.43"),
                    (c"memalignment", c"GLIBC_2.43"),
                    (c"umaxabs", c"GLIBC_2.43"),
                    (c"__libc_malloc", baseline),
                    (c"__libc_free", baseline),
                    (c"__libc_mallinfo", baseline),
                    (c"__libc_freeres", baseline),
                    (c"_IO_fopen", baseline),
                    (c"_IO_fclose", baseline),
                    (c"_IO_padn", baseline),
                    (c"pthread_gettid_np", c"GLIBC_2.42"),
                    (c"_pthread_cleanup_push", c"GLIBC_2.34"),
                    (c"_pthread_cleanup_pop", baseline),
                    (c"cfsetbaud", c"GLIBC_2.42"),
                    (c"cfgetibaud", c"GLIBC_2.42"),
                    (c"sched_getattr", c"GLIBC_2.41"),
                    (c"sched_setattr", c"GLIBC_2.41"),
                    (c"fsub", c"GLIBC_2.28"),
                    (c"fdiv", c"GLIBC_2.28"),
                    (c"ffma", c"GLIBC_2.35"),
                    (c"fsqrt", c"GLIBC_2.35"),
                    (c"__iseqsig", c"GLIBC_2.25"),
                    (c"strtof64", c"GLIBC_2.27"),
                    (c"strfromf64", c"GLIBC_2.27"),
                    (c"login", c"GLIBC_2.34"),
                    (c"sigblock", baseline),
                    (c"__fp_query", baseline),
                    (
                        c"__p_rcode",
                        if cfg!(target_arch = "aarch64") {
                            c"GLIBC_2.17"
                        } else {
                            c"GLIBC_2.3.2"
                        },
                    ),
                    (
                        c"__nanosleep",
                        if cfg!(target_arch = "aarch64") {
                            c"GLIBC_2.17"
                        } else {
                            c"GLIBC_2.2.6"
                        },
                    ),
                    (c"__rcmd_errstr", baseline),
                    (c"__check_rhosts_file", baseline),
                    (c"rexecoptions", baseline),
                ];
                for &(name, ver) in expected_wave37 {
                    assert!(
                        !unsafe { dynamic(name.as_ptr(), ver.as_ptr(), &mut err).is_null() },
                        "{name:?}@{ver:?} must resolve"
                    );
                    assert_eq!(err, 0);
                }
                // Compat-only symbols must reject unversioned lookups and resolve at their compat version.
                for &(name, compat_ver) in &[
                    (c"uimaxabs", c"GLIBC_2.42"),
                    (c"_LIB_VERSION", baseline),
                    (c"_IO_vfscanf", baseline),
                    (c"__p_secstodate", baseline),
                    (c"__dn_skipname", baseline),
                ] {
                    assert!(
                        unsafe { dynamic(name.as_ptr(), std::ptr::null(), &mut err).is_null() },
                        "compat-only {name:?} must reject unversioned dlsym"
                    );
                    assert_eq!(err, 1);
                    assert!(
                        !unsafe { dynamic(name.as_ptr(), compat_ver.as_ptr(), &mut err).is_null() },
                        "compat-only {name:?}@{compat_ver:?} must resolve"
                    );
                    assert_eq!(err, 0);
                }
                // Live execution of GLIBC 2.43 C23 entrypoints and dual-ABI fromfp.
                unsafe {
                    let umaxabs_fn: unsafe extern "C" fn(i64) -> u64 = std::mem::transmute(
                        dynamic(c"umaxabs".as_ptr(), c"GLIBC_2.43".as_ptr(), &mut err),
                    );
                    assert_eq!(err, 0);
                    assert_eq!(umaxabs_fn(i64::MIN), 1u64 << 63);
                    assert_eq!(umaxabs_fn(-42), 42);

                    let memalign_fn: unsafe extern "C" fn(*const c_void) -> usize =
                        std::mem::transmute(dynamic(
                            c"memalignment".as_ptr(),
                            c"GLIBC_2.43".as_ptr(),
                            &mut err,
                        ));
                    assert_eq!(err, 0);
                    assert_eq!(memalign_fn(std::ptr::null()), 0);
                    assert_eq!(memalign_fn(0x1000usize as *const c_void), 0x1000);
                    assert_eq!(memalign_fn(0x1004usize as *const c_void), 4);

                    let memset_chk: unsafe extern "C" fn(
                        *mut c_void,
                        c_int,
                        usize,
                        usize,
                    ) -> *mut c_void = std::mem::transmute(dynamic(
                        c"__memset_explicit_chk".as_ptr(),
                        c"GLIBC_2.43".as_ptr(),
                        &mut err,
                    ));
                    assert_eq!(err, 0);
                    let mut buf = [0u8; 8];
                    let ret = memset_chk(buf.as_mut_ptr().cast(), 0x5a, 6, buf.len());
                    assert_eq!(ret, buf.as_mut_ptr().cast());
                    assert_eq!(&buf, &[0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0, 0]);

                    let free_sized_fn: unsafe extern "C" fn(*mut c_void, usize) =
                        std::mem::transmute(dynamic(
                            c"free_sized".as_ptr(),
                            c"GLIBC_2.43".as_ptr(),
                            &mut err,
                        ));
                    assert_eq!(err, 0);
                    let free_aligned_fn: unsafe extern "C" fn(*mut c_void, usize, usize) =
                        std::mem::transmute(dynamic(
                            c"free_aligned_sized".as_ptr(),
                            c"GLIBC_2.43".as_ptr(),
                            &mut err,
                        ));
                    assert_eq!(err, 0);
                    let p1 = frankenlibc_abi::malloc_abi::malloc(32);
                    assert!(!p1.is_null());
                    free_sized_fn(p1, 32);
                    let p2 = frankenlibc_abi::malloc_abi::aligned_alloc(64, 128);
                    assert!(!p2.is_null());
                    free_aligned_fn(p2, 64, 128);

                    // Dual-ABI fromfp: @GLIBC_2.25 returns i64, default/@@GLIBC_2.43 returns f64.
                    let fromfp_def = dynamic(c"fromfp".as_ptr(), std::ptr::null(), &mut err);
                    assert_eq!(err, 0);
                    let fromfp_243 = dynamic(c"fromfp".as_ptr(), c"GLIBC_2.43".as_ptr(), &mut err);
                    assert_eq!(err, 0);
                    let fromfp_225 = dynamic(c"fromfp".as_ptr(), c"GLIBC_2.25".as_ptr(), &mut err);
                    assert_eq!(err, 0);
                    assert_eq!(fromfp_def, fromfp_243);
                    assert_ne!(fromfp_243, fromfp_225);
                    let f_243: unsafe extern "C" fn(f64, c_int, libc::c_uint) -> f64 =
                        std::mem::transmute(fromfp_243);
                    let f_225: unsafe extern "C" fn(f64, c_int, libc::c_uint) -> i64 =
                        std::mem::transmute(fromfp_225);
                    assert_eq!(f_243(3.0, 0, 8), 3.0);
                    assert_eq!(f_225(3.0, 0, 8), 3);

                    // `__rcmd_errstr` is an 8-byte STT_OBJECT pointer global.
                    assert_eq!(
                        std::mem::size_of_val(
                            &*(&raw const frankenlibc_abi::glibc_internal_abi::__rcmd_errstr)
                        ),
                        std::mem::size_of::<*const libc::c_char>()
                    );

                    // Wave-38: live 1-arg `__x86_get_cpuid_feature_leaf` ABI,
                    // 100% 6-library libresolv symbols, ELF OBJECT/FUNC fixes,
                    // and newly wired libc / `_IO_*` libio helpers.
                    #[cfg(target_arch = "x86_64")]
                    {
                        let leaf_fn: unsafe extern "C" fn(
                            libc::c_uint,
                        ) -> *const frankenlibc_abi::glibc_internal_abi::CpuidFeature =
                            std::mem::transmute(dynamic(
                                c"__x86_get_cpuid_feature_leaf".as_ptr(),
                                c"GLIBC_2.33".as_ptr(),
                                &mut err,
                            ));
                        assert_eq!(err, 0);
                        let f0 = *leaf_fn(0);
                        assert_ne!(f0.active_array[3] & (1 << 26), 0, "SSE2 active via dlvsym");
                        assert_eq!((*leaf_fn(99)).cpuid_array, [0; 4]);
                    }
                    let expected_wave38: &[(&CStr, &CStr)] = &[
                        (c"__p_class_syms", baseline),
                        (c"__p_type_syms", baseline),
                        (c"__res_isourserver", baseline),
                        (c"__res_nameinquery", baseline),
                        (c"__res_queriesmatch", baseline),
                        (c"__xpg_sigpause", baseline),
                        (c"__sigpause", baseline),
                        (c"strtof64_l", c"GLIBC_2.27"),
                        (c"wcstof64", c"GLIBC_2.27"),
                        (c"__vsnprintf", baseline),
                        (c"__sched_yield", baseline),
                        (c"_IO_iter_begin", baseline),
                        (c"_IO_list_lock", baseline),
                        (c"_IO_flush_all_linebuffered", baseline),
                        (c"__libc_sa_len", baseline),
                        (
                            c"isctype",
                            if cfg!(target_arch = "aarch64") {
                                baseline
                            } else {
                                c"GLIBC_2.3"
                            },
                        ),
                        (
                            c"getsourcefilter",
                            if cfg!(target_arch = "aarch64") {
                                baseline
                            } else {
                                c"GLIBC_2.3.4"
                            },
                        ),
                    ];
                    for &(name, ver) in expected_wave38 {
                        assert!(
                            !dynamic(name.as_ptr(), ver.as_ptr(), &mut err).is_null(),
                            "Wave-38 {name:?}@{ver:?} must resolve"
                        );
                        assert_eq!(err, 0);
                    }
                    // Newly wired compat-only objects & functions reject unversioned dlsym.
                    for &(name, compat_ver) in &[
                        (c"__default_morecore", baseline),
                        (c"__morecore", baseline),
                        (c"__ctype_b", baseline),
                        (
                            c"sys_errlist",
                            if cfg!(target_arch = "aarch64") {
                                baseline
                            } else {
                                c"GLIBC_2.12"
                            },
                        ),
                        (c"_res_opcodes", baseline),
                        (c"__malloc_hook", baseline),
                        (c"__free_hook", baseline),
                        (c"__realloc_hook", baseline),
                        (c"__memalign_hook", baseline),
                        (c"__malloc_initialize_hook", baseline),
                        (c"__after_morecore_hook", baseline),
                        (c"mallwatch", baseline),
                        (c"svcauthdes_stats", baseline),
                        (c"__key_decryptsession_pk_LOCAL", baseline),
                        (c"__key_encryptsession_pk_LOCAL", baseline),
                        (c"__key_gendes_LOCAL", baseline),
                    ] {
                        assert!(
                            dynamic(name.as_ptr(), std::ptr::null(), &mut err).is_null(),
                            "compat-only {name:?} must reject unversioned dlsym"
                        );
                        assert_eq!(err, 1);
                        assert!(
                            !dynamic(name.as_ptr(), compat_ver.as_ptr(), &mut err).is_null(),
                            "compat-only {name:?}@{compat_ver:?} must resolve"
                        );
                        assert_eq!(err, 0);
                    }

                    // Wave-39: GLIBC_PRIVATE data/function exports, `_Float128`
                    // math/complex/str/fromfp, and remaining libc/gconv/stdio/netdb helpers.
                    let f128_base = if cfg!(target_arch = "aarch64") {
                        c"GLIBC_2.27"
                    } else {
                        c"GLIBC_2.26"
                    };
                    let expected_wave39: &[(&CStr, &CStr)] = &[
                        (c"_itoa_lower_digits", c"GLIBC_PRIVATE"),
                        (c"__nptl_version", c"GLIBC_PRIVATE"),
                        (c"__nptl_nthreads", c"GLIBC_PRIVATE"),
                        (c"__nptl_last_event", c"GLIBC_PRIVATE"),
                        (c"__nptl_threads_events", c"GLIBC_PRIVATE"),
                        (c"__nptl_rtld_global", c"GLIBC_PRIVATE"),
                        (c"__pthread_keys", c"GLIBC_PRIVATE"),
                        (c"__gconv_transliterate", c"GLIBC_PRIVATE"),
                        (c"__close_nocancel", c"GLIBC_PRIVATE"),
                        (c"__open_nocancel", c"GLIBC_PRIVATE"),
                        (c"__read_nocancel", c"GLIBC_PRIVATE"),
                        (c"__write_nocancel", c"GLIBC_PRIVATE"),
                        (c"__mmap", c"GLIBC_PRIVATE"),
                        (c"__munmap", c"GLIBC_PRIVATE"),
                        (c"__mprotect", c"GLIBC_PRIVATE"),
                        (c"__madvise", c"GLIBC_PRIVATE"),
                        (c"__libc_fatal", c"GLIBC_PRIVATE"),
                        (c"__lll_lock_wait_private", c"GLIBC_PRIVATE"),
                        (c"__lll_lock_wake_private", c"GLIBC_PRIVATE"),
                        (c"cuserid", baseline),
                        (c"_dl_mcount_wrapper_check", baseline),
                        (c"__woverflow", baseline),
                        (c"__wuflow", baseline),
                        (c"__wunderflow", baseline),
                        (c"rcmd", baseline),
                        (c"rresvport", baseline),
                        (c"ruserok", baseline),
                        (c"logf128", f128_base),
                        (c"sinf128", f128_base),
                        (c"csqrtf128", f128_base),
                        (c"f64addf128", c"GLIBC_2.28"),
                        (c"totalorderf128", c"GLIBC_2.31"),
                        (c"fmaximumf128", c"GLIBC_2.35"),
                        (c"exp10m1f128", c"GLIBC_2.40"),
                        (c"cospif128", c"GLIBC_2.41"),
                        (c"pownf128", c"GLIBC_2.42"),
                        (c"strtof128", f128_base),
                        (c"strfromf128", f128_base),
                        (c"wcstof128", f128_base),
                    ];
                    for &(name, ver) in expected_wave39 {
                        assert!(
                            !dynamic(name.as_ptr(), ver.as_ptr(), &mut err).is_null(),
                            "Wave-39 {name:?}@{ver:?} must resolve"
                        );
                        assert_eq!(err, 0);
                    }
                    #[cfg(not(target_arch = "aarch64"))]
                    for &(name, ver) in &[
                        (c"__fpclassifyf128", c"GLIBC_2.26"),
                        (c"__isinff128", c"GLIBC_2.26"),
                        (c"__signbitf128", c"GLIBC_2.26"),
                        (c"__isnanf128", c"GLIBC_2.34"),
                        (c"__isnanf128", c"GLIBC_2.26"),
                    ] {
                        assert!(
                            !dynamic(name.as_ptr(), ver.as_ptr(), &mut err).is_null(),
                            "Wave-39 x86_64 classifier {name:?}@{ver:?} must resolve"
                        );
                        assert_eq!(err, 0);
                    }
                    // Legacy `totalorderf128` used the incompatible by-value ABI and must stay rejected.
                    assert!(
                        dynamic(c"totalorderf128".as_ptr(), f128_base.as_ptr(), &mut err).is_null(),
                        "totalorderf128@{f128_base:?} must not alias GLIBC_2.31 pointer ABI"
                    );
                    assert_eq!(err, 1);
                    // Dual-ABI `fromfpf128`: legacy @GLIBC_2.26/@GLIBC_2.27 returns i64, default/@@GLIBC_2.43 returns f128.
                    let f128_def = dynamic(c"fromfpf128".as_ptr(), std::ptr::null(), &mut err);
                    assert_eq!(err, 0);
                    let f128_243 =
                        dynamic(c"fromfpf128".as_ptr(), c"GLIBC_2.43".as_ptr(), &mut err);
                    assert_eq!(err, 0);
                    let f128_legacy = dynamic(c"fromfpf128".as_ptr(), f128_base.as_ptr(), &mut err);
                    assert_eq!(err, 0);
                    assert_eq!(f128_def, f128_243);
                    assert_ne!(f128_243, f128_legacy);
                }
            }
            api.close(handle);
        },
    );
}

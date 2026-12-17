/* fixture_ctype.c — ctype conformance smoke fixture (bd-15n.2)
 * Exit 0 = PASS, nonzero = FAIL with diagnostics.
 */
#include "fixture_provider.h"
#include <ctype.h>
#include <errno.h>
#include <stdio.h>

static int test_classification(void) {
#ifdef __GLIBC__
    /* A volatile pointer forces a symbol call alongside the header macro.
     * The macro returns the actual bit, including values larger than 255. */
    int (*volatile symbols[])(int) = {
        isalpha, isdigit, isalnum, isspace, isupper, islower,
        isprint, ispunct, isxdigit, isblank, iscntrl, isgraph
    };
    for (int c = EOF; c <= 255; ++c) {
        const int from_header[] = {
            isalpha(c), isdigit(c), isalnum(c), isspace(c), isupper(c), islower(c),
            isprint(c), ispunct(c), isxdigit(c), isblank(c), iscntrl(c), isgraph(c)
        };
        for (size_t i = 0; i < sizeof symbols / sizeof symbols[0]; ++i) {
            errno = 123;
            int raw = symbols[i](c);
            int saved = errno;
            if (raw != from_header[i] || saved != 123) {
                fprintf(stderr, "FAIL: classifier %zu(%d) returned %d, header %d, errno %d\n",
                        i, c, raw, from_header[i], saved);
                return 1;
            }
        }
    }
#endif
    if (!isalpha('A')) {
        fprintf(stderr, "FAIL: isalpha('A')\n");
        return 1;
    }
    if (!isdigit('9')) {
        fprintf(stderr, "FAIL: isdigit('9')\n");
        return 1;
    }
    if (!islower('q')) {
        fprintf(stderr, "FAIL: islower('q')\n");
        return 1;
    }
    if (!isupper('Q')) {
        fprintf(stderr, "FAIL: isupper('Q')\n");
        return 1;
    }
    if (!isspace(' ')) {
        fprintf(stderr, "FAIL: isspace(' ')\n");
        return 1;
    }
    if (!isxdigit('f')) {
        fprintf(stderr, "FAIL: isxdigit('f')\n");
        return 1;
    }
    return 0;
}

static int test_case_map(void) {
    int (*volatile lower)(int) = tolower;
    int (*volatile upper)(int) = toupper;
    if (lower(EOF) != EOF || upper(EOF) != EOF) {
        fprintf(stderr, "FAIL: case conversion changed EOF\n");
        return 1;
    }
    if (lower('Q') != 'q') {
        fprintf(stderr, "FAIL: tolower('Q')\n");
        return 1;
    }
    if (upper('q') != 'Q') {
        fprintf(stderr, "FAIL: toupper('q')\n");
        return 1;
    }
    return 0;
}

int main(void) {
    REQUIRE_PROVIDER(isalpha);
    REQUIRE_PROVIDER(isdigit);
    REQUIRE_PROVIDER(isalnum);
    REQUIRE_PROVIDER(isspace);
    REQUIRE_PROVIDER(isupper);
    REQUIRE_PROVIDER(islower);
    REQUIRE_PROVIDER(isprint);
    REQUIRE_PROVIDER(ispunct);
    REQUIRE_PROVIDER(isxdigit);
    REQUIRE_PROVIDER(isblank);
    REQUIRE_PROVIDER(iscntrl);
    REQUIRE_PROVIDER(isgraph);
    REQUIRE_PROVIDER(tolower);
    REQUIRE_PROVIDER(toupper);
    int fails = 0;
    fails += test_classification();
    fails += test_case_map();

    if (fails) {
        fprintf(stderr, "fixture_ctype: %d FAILED\n", fails);
        return 1;
    }
    printf("fixture_ctype: PASS (2 tests)\n");
    return 0;
}

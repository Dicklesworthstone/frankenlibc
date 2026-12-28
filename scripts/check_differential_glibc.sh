#!/usr/bin/env bash
# check_differential_glibc.sh — differential test: FrankenLibC vs host glibc (bd-2tq.2)
#
# Compile one caller on RCH and compare its live host and interposed calls.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT LD_DEBUG LD_DEBUG_OUTPUT FRANKENLIBC_MODE
LIB="$("$ROOT/scripts/rch_build_preflight.sh" --smoke-library --fixtures)"
OUT_DIR="${ROOT}/target/conformance/differential"
mkdir -p "$OUT_DIR"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_DIR="$(mktemp -d "$OUT_DIR/$stamp-XXXXXXXX")"
echo "Differential run: $RUN_DIR"

# -----------------------------------------------------------------------
# Generate the C test program
# -----------------------------------------------------------------------
TEST_SRC="${RUN_DIR}/differential_test.c"

cat > "${TEST_SRC}" << 'CEOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <math.h>

/* Exercise public functions even when the host headers provide macros. */
#undef isalpha
#undef isdigit
#undef tolower
#undef toupper

/* Each test prints a deterministic line: "TEST_NAME: result" */

static void test_strlen(void) {
    printf("strlen_hello: %zu\n", strlen("hello"));
    printf("strlen_empty: %zu\n", strlen(""));
    printf("strlen_10: %zu\n", strlen("0123456789"));
}

static void test_strcmp(void) {
    printf("strcmp_eq: %d\n", strcmp("abc", "abc") == 0 ? 1 : 0);
    printf("strcmp_lt: %d\n", strcmp("abc", "abd") < 0 ? 1 : 0);
    printf("strcmp_gt: %d\n", strcmp("abd", "abc") > 0 ? 1 : 0);
}

static void test_memset(void) {
    char buf[10];
    memset(buf, 'A', 5);
    buf[5] = '\0';
    printf("memset_A5: %s\n", buf);
}

static void test_memcpy(void) {
    char src[] = "hello";
    char dst[10] = {0};
    memcpy(dst, src, 6);
    printf("memcpy_hello: %s\n", dst);
}

static void test_strchr(void) {
    const char *s = "hello world";
    const char *p = strchr(s, 'w');
    printf("strchr_w: %d\n", p ? (int)(p - s) : -1);
    printf("strchr_x: %d\n", strchr(s, 'x') ? 1 : 0);
}

static void test_strstr(void) {
    printf("strstr_world: %d\n", strstr("hello world", "world") ? 1 : 0);
    printf("strstr_empty: %d\n", strstr("hello", "") ? 1 : 0);
    printf("strstr_miss: %d\n", strstr("hello", "xyz") ? 1 : 0);
}

static void test_atoi(void) {
    printf("atoi_42: %d\n", atoi("42"));
    printf("atoi_neg: %d\n", atoi("-123"));
    printf("atoi_zero: %d\n", atoi("0"));
    printf("atoi_space: %d\n", atoi("  456"));
    printf("atoi_trail: %d\n", atoi("789abc"));
}

static void test_strtol(void) {
    char *end;
    printf("strtol_hex: %ld\n", strtol("0xff", &end, 16));
    printf("strtol_oct: %ld\n", strtol("077", &end, 8));
    printf("strtol_auto: %ld\n", strtol("0x1A", &end, 0));
}

static void test_snprintf(void) {
    char buf[128];
    snprintf(buf, sizeof(buf), "%d", 42);
    printf("snprintf_d: %s\n", buf);
    snprintf(buf, sizeof(buf), "%s", "hello");
    printf("snprintf_s: %s\n", buf);
    snprintf(buf, sizeof(buf), "%05d", 42);
    printf("snprintf_05d: %s\n", buf);
    snprintf(buf, sizeof(buf), "%x", 255);
    printf("snprintf_x: %s\n", buf);
    snprintf(buf, sizeof(buf), "%.3f", 3.14159);
    printf("snprintf_f: %s\n", buf);
    snprintf(buf, sizeof(buf), "%%");
    printf("snprintf_pct: %s\n", buf);
    /* Positional */
    snprintf(buf, sizeof(buf), "%2$s is %1$d", 42, "answer");
    printf("snprintf_pos: %s\n", buf);
}

static void test_ctype(void) {
    printf("isalpha_A: %d\n", isalpha('A') ? 1 : 0);
    printf("isalpha_0: %d\n", isalpha('0') ? 1 : 0);
    printf("isdigit_5: %d\n", isdigit('5') ? 1 : 0);
    printf("isdigit_a: %d\n", isdigit('a') ? 1 : 0);
    printf("tolower_A: %c\n", tolower('A'));
    printf("toupper_a: %c\n", toupper('a'));
}

static void test_math(void) {
    printf("sqrt_4: %.1f\n", sqrt(4.0));
    printf("sqrt_2: %.6f\n", sqrt(2.0));
    printf("pow_2_10: %.0f\n", pow(2.0, 10.0));
    printf("sin_0: %.1f\n", sin(0.0));
    printf("fabs_neg: %.1f\n", fabs(-42.5));
    printf("ceil_3_2: %.1f\n", ceil(3.2));
    printf("floor_3_8: %.1f\n", floor(3.8));
}

static void test_getenv(void) {
    const char *path = getenv("PATH");
    printf("getenv_PATH: %d\n", path ? 1 : 0);
    printf("getenv_NONE: %d\n", getenv("FRANKENLIBC_NONEXISTENT_ZZZ") ? 1 : 0);
}

static int cmp(const void *a, const void *b) {
    return *(const int*)a - *(const int*)b;
}

static void test_qsort(void) {
    int arr[] = {5, 3, 1, 4, 2};
    qsort(arr, 5, sizeof(int), cmp);
    printf("qsort: %d,%d,%d,%d,%d\n", arr[0], arr[1], arr[2], arr[3], arr[4]);
}

int main(void) {
    test_strlen();
    test_strcmp();
    test_memset();
    test_memcpy();
    test_strchr();
    test_strstr();
    test_atoi();
    test_strtol();
    test_snprintf();
    test_ctype();
    test_math();
    test_getenv();
    test_qsort();
    return 0;
}
CEOF

python3 -B - "$ROOT/scripts" "$RUN_DIR" "$LIB" <<'PY'
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from startup_workload import differential_glibc

sys.exit(differential_glibc(Path(sys.argv[2]), Path(sys.argv[3])))
PY

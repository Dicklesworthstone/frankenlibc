// Where a fully buffered stream flushes, made observable: stdout and stderr
// share one pipe, so each unbuffered stderr marker lands exactly at the point
// stdout had flushed to. (In-process, no fork: the smoke battery's perf gate
// times the whole fixture, and fork cost is tracked separately.)
//
// glibc sizes a stream buffer as BUFSIZ or the fd's smaller st_blksize (4096
// for a pipe, 1024 for /proc), and on overflow tops the buffer up, flushes it,
// writes whole blocks of the rest directly and buffers the tail. fl used 8192
// everywhere and flushed old buffer + the whole new chunk, so ImageMagick's
// `compare --help` put its error line in a different place than under glibc.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wchar.h>

static void input_failure(const char *condition, int line) {
    dprintf(STDERR_FILENO, "stdio-input-flush:%d: %s\n", line, condition);
    _exit(1);
}

#define INPUT_CHECK(condition) do { \
    if (!(condition)) input_failure(#condition, __LINE__); \
} while (0)

struct input_api {
    FILE *(*open_fd)(int, const char *);
    FILE *(*open_cookie)(void *, const char *, cookie_io_functions_t);
    FILE *(*open_memory)(void *, size_t, const char *);
    int (*buffer)(FILE *, char *, int, size_t);
    int (*get_char)(FILE *);
    wint_t (*get_wchar)(FILE *);
    char *(*get_line)(char *, int, FILE *);
    wchar_t *(*get_wline)(wchar_t *, int, FILE *);
    ssize_t (*get_delim)(char **, size_t *, int, FILE *);
    size_t (*read_bytes)(void *, size_t, size_t, FILE *);
    int (*put_char)(int, FILE *);
    int (*flush)(FILE *);
    int (*close)(FILE *);
    int (*eof)(FILE *);
    int (*error)(FILE *);
    int (*descriptor)(FILE *);
    int (*orientation)(FILE *, int);
    void (*clear)(FILE *);
    int (*try_lock)(FILE *);
    void (*unlock)(FILE *);
    int *(*error_slot)(void);
    void (*release)(void *);
};

static void *input_symbol(void *handle, const char *name, void *base) {
    void *address = dlsym(handle, name);
    Dl_info info;
    if (!address || dladdr(address, &info) == 0 || info.dli_fbase != base) {
        dprintf(STDERR_FILENO, "stdio-input-flush:provider-mismatch:%s\n", name);
        _exit(86);
    }
    return address;
}

static struct input_api input_api(void *handle, void *base) {
    struct input_api api;
    api.open_fd = input_symbol(handle, "fdopen", base);
    api.open_cookie = input_symbol(handle, "fopencookie", base);
    api.open_memory = input_symbol(handle, "fmemopen", base);
    api.buffer = input_symbol(handle, "setvbuf", base);
    api.get_char = input_symbol(handle, "fgetc", base);
    api.get_wchar = input_symbol(handle, "fgetwc", base);
    api.get_line = input_symbol(handle, "fgets", base);
    api.get_wline = input_symbol(handle, "fgetws", base);
    api.get_delim = input_symbol(handle, "getdelim", base);
    api.read_bytes = input_symbol(handle, "fread", base);
    api.put_char = input_symbol(handle, "fputc", base);
    api.flush = input_symbol(handle, "fflush", base);
    api.close = input_symbol(handle, "fclose", base);
    api.eof = input_symbol(handle, "feof", base);
    api.error = input_symbol(handle, "ferror", base);
    api.descriptor = input_symbol(handle, "fileno", base);
    api.orientation = input_symbol(handle, "fwide", base);
    api.clear = input_symbol(handle, "clearerr", base);
    api.try_lock = input_symbol(handle, "ftrylockfile", base);
    api.unlock = input_symbol(handle, "funlockfile", base);
    api.error_slot = input_symbol(handle, "__errno_location", base);
    api.release = input_symbol(handle, "free", base);
    return api;
}

enum input_operation {
    INPUT_GETC, INPUT_GETS, INPUT_GETDELIM, INPUT_GETWC, INPUT_GETWS,
    INPUT_READ_SMALL, INPUT_READ_DIRECT, INPUT_READ_TAIL
};
enum input_output { OUTPUT_COOKIE, OUTPUT_FOREIGN, OUTPUT_MEMORY, OUTPUT_SELF };

struct input_case {
    const char *name;
    enum input_operation operation;
    enum input_output output;
    int input_mode;
    int output_mode;
    int warm;
    int fail_write;
    int reenter;
    int expect_flush;
};

static const struct input_case input_cases[] = {
    {"getc-line", INPUT_GETC, OUTPUT_COOKIE, _IOLBF, _IOLBF, 0, 0, 0, 1},
    {"getc-unbuffered", INPUT_GETC, OUTPUT_COOKIE, _IONBF, _IOLBF, 0, 0, 0, 1},
    {"gets-line", INPUT_GETS, OUTPUT_COOKIE, _IOLBF, _IOLBF, 0, 0, 0, 1},
    {"gets-unbuffered-warm", INPUT_GETS, OUTPUT_COOKIE, _IONBF, _IOLBF, 1, 0, 0, 1},
    {"getdelim-line", INPUT_GETDELIM, OUTPUT_COOKIE, _IOLBF, _IOLBF, 0, 0, 0, 1},
    {"getdelim-unbuffered-warm", INPUT_GETDELIM, OUTPUT_COOKIE, _IONBF, _IOLBF, 1, 0, 0, 1},
    {"getwc-line", INPUT_GETWC, OUTPUT_COOKIE, _IOLBF, _IOLBF, 0, 0, 0, 1},
    {"getws-unbuffered-warm", INPUT_GETWS, OUTPUT_COOKIE, _IONBF, _IOLBF, 1, 0, 0, 1},
    {"fread-underflow", INPUT_READ_SMALL, OUTPUT_COOKIE, _IOLBF, _IOLBF, 0, 0, 0, 1},
    {"fread-tail", INPUT_READ_TAIL, OUTPUT_COOKIE, _IOLBF, _IOLBF, 0, 0, 0, 1},
    {"fread-direct", INPUT_READ_DIRECT, OUTPUT_COOKIE, _IOLBF, _IOLBF, 0, 0, 0, 0},
    {"fread-unbuffered", INPUT_READ_SMALL, OUTPUT_COOKIE, _IONBF, _IOLBF, 0, 0, 0, 0},
    {"buffered-hit", INPUT_GETC, OUTPUT_COOKIE, _IOLBF, _IOLBF, 1, 0, 0, 0},
    {"fully-buffered-input", INPUT_GETC, OUTPUT_COOKIE, _IOFBF, _IOLBF, 0, 0, 0, 0},
    {"fully-buffered-output", INPUT_GETC, OUTPUT_COOKIE, _IOLBF, _IOFBF, 0, 0, 0, 0},
    {"foreign-cookie", INPUT_GETC, OUTPUT_FOREIGN, _IOLBF, _IOLBF, 0, 0, 0, 1},
    {"fixed-memory", INPUT_GETC, OUTPUT_MEMORY, _IOLBF, _IOLBF, 0, 0, 0, 1},
    {"self-stdout", INPUT_GETC, OUTPUT_SELF, _IOLBF, _IOLBF, 0, 0, 0, 0},
    {"write-error", INPUT_GETC, OUTPUT_COOKIE, _IOLBF, _IOLBF, 0, 1, 0, 1},
    {"reentrant-cookie", INPUT_GETC, OUTPUT_COOKIE, _IOLBF, _IOLBF, 0, 0, 1, 1},
    {"reentrant-foreign", INPUT_GETC, OUTPUT_FOREIGN, _IOLBF, _IOLBF, 0, 0, 1, 1},
    {"reentrant-gets-warm", INPUT_GETS, OUTPUT_COOKIE, _IONBF, _IOLBF, 1, 0, 1, 1},
    {"reentrant-getdelim-warm", INPUT_GETDELIM, OUTPUT_COOKIE, _IONBF, _IOLBF, 1, 0, 1, 1},
};

struct input_cookie {
    const struct input_api *api;
    FILE *input;
    int input_fd;
    int calls;
    int fail_write;
    int reenter;
    int reentered;
    size_t length;
    char bytes[16];
};

static ssize_t input_write(void *opaque, const char *bytes, size_t length) {
    struct input_cookie *cookie = opaque;
    const struct input_api *api = cookie->api;
    ++cookie->calls;
    if (cookie->reenter) {
        /* Only the public recursive FILE lock may span this callback. These
         * operations must be able to reacquire the private stream-state lock. */
        INPUT_CHECK(api->descriptor(cookie->input) == cookie->input_fd);
        INPUT_CHECK(api->eof(cookie->input) == 0);
        INPUT_CHECK(api->error(cookie->input) == 0);
        INPUT_CHECK(api->orientation(cookie->input, 0) < 0);
        api->clear(cookie->input);
        INPUT_CHECK(api->try_lock(cookie->input) == 0);
        api->unlock(cookie->input);
        char nested_bytes[] = "N";
        FILE *nested = api->open_memory(nested_bytes, 1, "r");
        INPUT_CHECK(nested != NULL && api->get_char(nested) == 'N');
        INPUT_CHECK(api->close(nested) == 0);
        ++cookie->reentered;
    }
    if (cookie->fail_write) {
        *api->error_slot() = ENOSPC;
        errno = ENOSPC;
        return 0;
    }
    INPUT_CHECK(length <= sizeof cookie->bytes - cookie->length);
    memcpy(cookie->bytes + cookie->length, bytes, length);
    cookie->length += length;
    return (ssize_t)length;
}

static int run_input_flush(const char *name, const char *provider) {
    const struct input_case *test = NULL;
    for (size_t i = 0; i < sizeof input_cases / sizeof *input_cases; ++i) {
        if (strcmp(name, input_cases[i].name) == 0) test = &input_cases[i];
    }
    INPUT_CHECK(test != NULL);
    void *expected = dlopen(provider, RTLD_NOW | RTLD_LOCAL);
    INPUT_CHECK(expected != NULL);
    Dl_info expected_info;
    INPUT_CHECK(dladdr(dlsym(expected, "fgetc"), &expected_info) != 0);
    struct input_api api = input_api(RTLD_DEFAULT, expected_info.dli_fbase);

    void *host = dlopen("libc.so.6", RTLD_NOW | RTLD_LOCAL);
    INPUT_CHECK(host != NULL);
    Dl_info host_info;
    INPUT_CHECK(dladdr(dlsym(host, "fgetc"), &host_info) != 0);
    struct input_api host_api = input_api(host, host_info.dli_fbase);
    const struct input_api *output_api = test->output == OUTPUT_FOREIGN ? &host_api : &api;

    unsigned char payload[256];
    for (size_t i = 0; i < sizeof payload; ++i) payload[i] = (unsigned char)('a' + i % 26);
    int input_pipe[2];
    INPUT_CHECK(pipe(input_pipe) == 0);
    INPUT_CHECK(write(input_pipe[1], payload, sizeof payload) == (ssize_t)sizeof payload);
    INPUT_CHECK(close(input_pipe[1]) == 0);
    FILE *input = api.open_fd(input_pipe[0], "r");
    INPUT_CHECK(input != NULL);
    char input_buffer[128];
    INPUT_CHECK(api.buffer(input, input_buffer, test->input_mode, sizeof input_buffer) == 0);
    int wide = test->operation == INPUT_GETWC || test->operation == INPUT_GETWS;

    struct input_cookie cookie = {
        .api = &api, .input = input, .input_fd = input_pipe[0],
        .fail_write = test->fail_write, .reenter = test->reenter,
    };
    char memory[16] = {0};
    char output_buffer[128];
    FILE *output;
    if (test->output == OUTPUT_MEMORY) {
        output = api.open_memory(memory, sizeof memory, "w");
    } else if (test->output == OUTPUT_SELF) {
        output = input;
    } else {
        cookie_io_functions_t functions = {.write = input_write};
        output = output_api->open_cookie(&cookie, "w", functions);
    }
    INPUT_CHECK(output != NULL);
    if (output != input) {
        INPUT_CHECK(output_api->buffer(output, output_buffer, test->output_mode, sizeof output_buffer) == 0);
    }
    /* Warm after opening/configuring output: registry changes invalidate the
     * native input cache. Seed the prompt only after that warm input read. */
    if (test->warm) {
        INPUT_CHECK(wide ? api.get_wchar(input) == (wint_t)'a' : api.get_char(input) == 'a');
    }
    if (output != input) {
        INPUT_CHECK(output_api->put_char('P', output) == 'P');
        INPUT_CHECK(cookie.calls == 0 && memory[0] == 0);
    }
    FILE *saved_output = stdout;
    stdout = output;
    *api.error_slot() = 0;
    unsigned char bytes[129] = {0};
    size_t count = 1;
    char *line = NULL;
    size_t capacity = 0;
    if (test->operation == INPUT_GETC) {
        int result = api.get_char(input);
        INPUT_CHECK(result != EOF);
        bytes[0] = (unsigned char)result;
    } else if (test->operation == INPUT_GETWC) {
        wint_t result = api.get_wchar(input);
        INPUT_CHECK(result != WEOF);
        bytes[0] = (unsigned char)result;
    } else if (test->operation == INPUT_GETS) {
        INPUT_CHECK(api.get_line((char *)bytes, 2, input) == (char *)bytes);
    } else if (test->operation == INPUT_GETWS) {
        wchar_t wide_bytes[2] = {0};
        INPUT_CHECK(api.get_wline(wide_bytes, 2, input) == wide_bytes);
        bytes[0] = (unsigned char)wide_bytes[0];
    } else if (test->operation == INPUT_GETDELIM) {
        INPUT_CHECK(api.get_delim(&line, &capacity, test->warm ? 'b' : 'a', input) == 1);
        bytes[0] = (unsigned char)line[0];
    } else {
        if (test->operation == INPUT_READ_DIRECT) count = 128;
        if (test->operation == INPUT_READ_TAIL) count = 129;
        INPUT_CHECK(api.read_bytes(bytes, 1, count, input) == count);
    }
    int read_errno = *api.error_slot();
    stdout = saved_output;
    INPUT_CHECK(memcmp(bytes, payload + test->warm, count) == 0);
    INPUT_CHECK(api.eof(input) == 0 && api.error(input) == 0);
    int emitted = test->output == OUTPUT_MEMORY ? memory[0] == 'P' : cookie.calls;
    INPUT_CHECK(emitted == test->expect_flush);
    INPUT_CHECK(cookie.reentered == test->reenter);
    int output_error = output_api->error(output) != 0;
    INPUT_CHECK(output_error == test->fail_write);
    if (test->fail_write) INPUT_CHECK(read_errno == ENOSPC);
    if (cookie.calls && !test->fail_write) {
        INPUT_CHECK(cookie.length == 1 && cookie.bytes[0] == 'P');
    }
    /* Keep close-time flushing outside the measured protocol. */
    cookie.reenter = 0;
    cookie.fail_write = 0;
    if (line) api.release(line);
    if (output != input) INPUT_CHECK(output_api->close(output) == 0);
    INPUT_CHECK(api.close(input) == 0);
    dprintf(STDOUT_FILENO, "input-flush:%s:read=%zu:flush=%d:error=%d:reentry=%d\n",
            name, count, emitted, output_error, test->reenter);
    return 0;
}

static void child(void) {
    static char chunk[12000];
    const size_t sizes[] = {1000, 3000, 297, 5000, 4096, 10, 9000, 1, 4095, 12000};
    for (size_t i = 0; i < sizeof sizes / sizeof *sizes; i++) {
        memset(chunk, 'a' + (int)(i % 26), sizes[i]);
        fwrite(chunk, 1, sizes[i], stdout);
        fprintf(stderr, "<E%zu>", i);
    }
    printf("tail");
    fputs("<END>", stderr);
}

int main(int argc, char **argv) {
    if (argc == 4 && strcmp(argv[1], "--input-flush") == 0) {
        return run_input_flush(argv[2], argv[3]);
    }
    if (argc != 1) return 2;
    int p[2];
    if (pipe(p) != 0) return 1;
    // The ~40 KB written below fits the pipe (64 KB), so nothing blocks.
    int saved_out = dup(1), saved_err = dup(2);
    dup2(p[1], 1);
    dup2(p[1], 2);
    close(p[1]);
    // stdout's buffer is sized when first used, here, against the pipe.
    child();
    fflush(stdout);
    dup2(saved_out, 1);
    dup2(saved_err, 2);
    close(saved_out);
    close(saved_err);
    // Summarize the stream: runs of stdout bytes as <count x letter>, markers verbatim.
    char buf[4096];
    char run_ch = 0;
    long run = 0;
    ssize_t n;
    while ((n = read(p[0], buf, sizeof buf)) > 0) {
        for (ssize_t i = 0; i < n; i++) {
            char c = buf[i];
            if (c >= 'a' && c <= 'z' && (c == run_ch || run == 0)) {
                run_ch = c;
                run++;
                continue;
            }
            if (run) {
                printf("[%ld %c]", run, run_ch);
                run = 0;
            }
            if (c >= 'a' && c <= 'z') {
                run_ch = c;
                run = 1;
            } else {
                putchar(c);
            }
        }
    }
    if (run) printf("[%ld %c]", run, run_ch);
    putchar('\n');
    close(p[0]);

    int q[2];
    if (pipe(q) != 0) return 1;
    FILE *f = fdopen(q[1], "w");
    fputc('x', f);
    printf("pipe stream buffer: %zu\n", __fbufsize(f));
    fclose(f);
    close(q[0]);
    f = fopen("/dev/null", "w");
    fputc('x', f);
    printf("/dev/null stream buffer: %zu\n", __fbufsize(f));
    fclose(f);
    f = fopen("/proc/self/status", "r");
    fgetc(f);
    printf("/proc stream buffer: %zu\n", __fbufsize(f));
    fclose(f);
    return 0;
}

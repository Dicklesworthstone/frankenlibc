/* fixture_stdio_globals.c — exported stdin/stdout/stderr sanity under LD_PRELOAD
 * Exit 0 = PASS, nonzero = FAIL with diagnostic to stderr.
 */
#define _GNU_SOURCE 1
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <wchar.h>

/* These symbols contain FILE followed by its vtable, not FILE * variables.
 * The same objects must back both direct references and public pointer cells. */
extern FILE _IO_2_1_stdin_;
extern FILE _IO_2_1_stdout_;
extern FILE _IO_2_1_stderr_;

static int same_file(const char *left, const char *right) {
    struct stat a, b;
    return stat(left, &a) == 0 && stat(right, &b) == 0 &&
           a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

static int check_provider(void) {
    const char *expected = getenv("FRANKENLIBC_STDIO_EXPECT_PROVIDER");
    if (expected == NULL || expected[0] == '\0') {
        fprintf(stderr, "FAIL: missing expected stdio provider\n");
        return 1;
    }
    const char *symbols[] = {
        "fileno", "setvbuf", "fprintf", "fflush", "fmemopen", "fclose",
        "printf", "puts", "getchar", "fgetc", "ungetc", "feof", "ferror",
        "clearerr", "perror", "tmpfile", "open_wmemstream", "fwide",
        "stdin", "stdout", "stderr"
    };
    size_t functions = sizeof(symbols) / sizeof(symbols[0]) - 3;
    for (size_t i = 0; i < functions; ++i) {
        void *symbol = dlsym(RTLD_DEFAULT, symbols[i]);
        Dl_info info;
        /* Data symbols can be copy-relocated into this executable. Verify
         * their definitions through the explicitly opened provider below. */
        if (symbol == NULL || dladdr(symbol, &info) == 0 || !same_file(info.dli_fname, expected)) {
            fprintf(stderr, "FAIL: wrong stdio provider for %s\n", symbols[i]);
            return 1;
        }
    }
    void *handle = dlopen(expected, RTLD_LAZY | RTLD_NOLOAD);
    if (handle == NULL) {
        fprintf(stderr, "FAIL: expected provider is not loaded\n");
        return 1;
    }
    FILE **visible_cells[] = {&stdin, &stdout, &stderr};
    for (size_t i = 0; i < 3; ++i) {
        FILE **cell = (FILE **)dlsym(handle, symbols[functions + i]);
        Dl_info info;
        const ElfW(Sym) *entry = NULL;
        /* With R_*_COPY, the provider's original cell is superseded by the
         * executable's cell. Its stale initial value is not a contract. */
        if (cell == NULL || dladdr1(cell, &info, (void **)&entry, RTLD_DL_SYMENT) == 0 ||
            entry == NULL || entry->st_size != sizeof(FILE *) ||
            !same_file(info.dli_fname, expected) ||
            dlsym(RTLD_DEFAULT, symbols[functions + i]) != visible_cells[i]) {
            fprintf(stderr, "FAIL: wrong provider/global pointer cell for %s\n",
                    symbols[functions + i]);
            dlclose(handle);
            return 1;
        }
    }
    const char *objects[] = {"_IO_2_1_stdin_", "_IO_2_1_stdout_", "_IO_2_1_stderr_"};
    FILE *visible_objects[] = {&_IO_2_1_stdin_, &_IO_2_1_stdout_, &_IO_2_1_stderr_};
    for (size_t i = 0; i < 3; ++i) {
        void *object = dlsym(handle, objects[i]);
        Dl_info info;
        const ElfW(Sym) *entry = NULL;
        if (object == NULL ||
            dladdr1(object, &info, (void **)&entry, RTLD_DL_SYMENT) == 0 ||
            entry == NULL || entry->st_size != 224 ||
            entry->st_size != sizeof(FILE) + sizeof(void *) ||
            !same_file(info.dli_fname, expected) ||
            dlsym(RTLD_DEFAULT, objects[i]) != visible_objects[i] ||
            *visible_cells[i] != visible_objects[i]) {
            fprintf(stderr, "FAIL: %s must be a 224-byte provider FILE object bound to visible object\n",
                    objects[i]);
            fprintf(stderr, "FAIL: wrong provider/size/binding for %s FILE object\n", objects[i]);
            dlclose(handle);
            return 1;
        }
    }
    dlclose(handle);
    return 0;
}

static int check_redirected_globals(void) {
    char input[] = "rd\n";
    char output[128] = {0}, errors[128] = {0};
    FILE *in = fmemopen(input, sizeof(input) - 1, "r");
    FILE *out = fmemopen(output, sizeof(output), "w");
    FILE *err = fmemopen(errors, sizeof(errors), "w");
    if (in == NULL || out == NULL || err == NULL) {
        fprintf(stderr, "FAIL: fmemopen for redirected globals\n");
        if (in != NULL) fclose(in);
        if (out != NULL) fclose(out);
        if (err != NULL) fclose(err);
        return 1;
    }
    FILE *saved_in = stdin, *saved_out = stdout, *saved_err = stderr;
    stdin = in;
    stdout = out;
    stderr = err;
    int failed = printf("redirect:%d\n", 7) != 11;
    failed |= puts("puts") < 0;
    failed |= fprintf(stderr, "redirect-error\n") != 15;
    errno = EACCES;
    perror("redirect");
    failed |= getchar() != 'r';
    failed |= ungetc('r', stdin) != 'r';
    failed |= fgetc(stdin) != 'r';
    failed |= getchar() != 'd';
    failed |= getchar() != '\n';
    failed |= getchar() != EOF || !feof(stdin) || ferror(stdin);
    clearerr(stdin);
    failed |= feof(stdin) != 0 || ferror(stdin) != 0;
    failed |= fflush(stdout) != 0 || fflush(stderr) != 0;
    stdin = saved_in;
    stdout = saved_out;
    stderr = saved_err;
    failed |= fclose(in) != 0;
    failed |= fclose(out) != 0;
    failed |= fclose(err) != 0;
    failed |= strcmp(output, "redirect:7\nputs\n") != 0;
    failed |= strcmp(errors, "redirect-error\nredirect: Permission denied\n") != 0;
    if (failed) fprintf(stderr, "FAIL: redirected globals/output/input/status\n");
    return failed;
}

static int check_perror_position(FILE *stream, int orientation) {
    static const char message[] = "path%: No such file or directory\n";
    if (!stream) return 1;
    FILE *saved = stderr;
    stderr = stream;
    int before = fwide(stream, orientation);
    errno = ENOENT;
    perror("path%");
    int error = errno;
    stderr = saved;
    int after = fwide(stream, 0);
    char bytes[sizeof(message)] = {0};
    int fd = fileno(stream);
    ssize_t visible = pread(fd, bytes, sizeof(bytes), 0);
    int failed = before != orientation || after != orientation || error != ENOENT ||
                 ferror(stream) || visible != (orientation ? 0 : (ssize_t)sizeof(message) - 1);
    failed |= fflush(stream) != 0;
    failed |= pread(fd, bytes, sizeof(bytes), 0) != (ssize_t)sizeof(message) - 1 ||
              memcmp(bytes, message, sizeof(message) - 1) != 0;
    failed |= fclose(stream) != 0;
    if (failed) fprintf(stderr, "FAIL: perror orientation=%d/%d errno=%d visible=%zd\n",
                        before, after, error, visible);
    return failed;
}

static int check_perror_streams(void) {
    void *host = dlopen("libc.so.6", RTLD_NOW | RTLD_LOCAL);
    if (!host) return 1;
    FILE *(*host_tmpfile)(void) = dlsym(host, "tmpfile");
    Dl_info info;
    const char *base;
    if (!host_tmpfile || !dladdr((void *)host_tmpfile, &info) || !info.dli_fname ||
        !(base = strrchr(info.dli_fname, '/')) || strcmp(base + 1, "libc.so.6")) {
        dlclose(host);
        return 1;
    }
    int failed = 0;
    for (int orientation = -1; orientation <= 1; ++orientation) {
        failed |= check_perror_position(tmpfile(), orientation);
        failed |= check_perror_position(host_tmpfile(), orientation);
    }
    dlclose(host);

    wchar_t *output = NULL;
    size_t size = 0;
    FILE *wide = open_wmemstream(&output, &size), *saved = stderr;
    if (!wide) return 1;
    stderr = wide;
    // In the initial C locale an invalid multibyte prefix must produce no
    // partial wide output; the next diagnostic can use the same stream.
    errno = ENOENT;
    perror("bad\xff");
    failed |= errno != EILSEQ;
    errno = ENOENT;
    perror(NULL);
    stderr = saved;
    failed |= fclose(wide) != 0;
    static const wchar_t expected[] = L"No such file or directory\n";
    failed |= !output || size != sizeof(expected) / sizeof(*expected) - 1 ||
              wcscmp(output, expected);
    free(output);

    FILE *read_only = fopen("/dev/null", "r");
    if (!read_only) return 1;
    stderr = read_only;
    errno = ENOENT;
    perror("");
    int error = errno;
    stderr = saved;
    failed |= error != EBADF || !ferror(read_only) || fwide(read_only, 0) >= 0;
    failed |= fclose(read_only) != 0;
    if (failed) fprintf(stderr, "FAIL: perror stream destination, orientation or error\n");
    return failed;
}

static int check_buffering(FILE *stream, int fd, int immediate) {
    int fds[2];
    if (pipe2(fds, O_NONBLOCK | O_CLOEXEC) != 0) return 1;
    int saved = dup(fd);
    if (saved < 0) {
        close(fds[0]);
        close(fds[1]);
        return 1;
    }
    int failed = dup2(fds[1], fd) < 0;
    if (!failed) {
        char bytes[16] = {0};
        failed |= fprintf(stream, "probe") != 5;
        ssize_t count = read(fds[0], bytes, sizeof(bytes));
        if (immediate) {
            failed |= count != 5 || memcmp(bytes, "probe", 5) != 0;
        } else {
            failed |= count != -1 || errno != EAGAIN;
        }
        failed |= fflush(stream) != 0;
        if (!immediate) {
            count = read(fds[0], bytes, sizeof(bytes));
            failed |= count != 5 || memcmp(bytes, "probe", 5) != 0;
        }
    }
    failed |= dup2(saved, fd) < 0;
    close(saved);
    close(fds[0]);
    close(fds[1]);
    if (failed) fprintf(stderr, "FAIL: buffering/flush for standard fd %d\n", fd);
    return failed;
}

int main(void) {
    /* The caller-provided buffer must outlive the stream, including exit. */
    static char user_buf[128];

    if (check_provider() != 0) return 1;

    if (stdin == NULL || stdout == NULL || stderr == NULL) {
        fprintf(stderr, "FAIL: standard stream globals must be non-null\n");
        return 1;
    }
    FILE *streams[] = {stdin, stdout, stderr};
    for (int fd = 0; fd < 3; ++fd) {
        if (fileno(streams[fd]) != fd || streams[fd]->_fileno != fd ||
            ((unsigned int)streams[fd]->_flags & 0xffff0000U) != 0xfbad0000U) {
            fprintf(stderr, "FAIL: standard stream %d is not a real FILE\n", fd);
            return 1;
        }
    }
    /* Correctly declared objects have distinct addresses from the public
     * pointer cells, and the initial pointer cells must resolve directly to
     * the visible _IO_2_1_* objects (including under R_X86_64_COPY).
     * Pointer cells and the exact-size objects have separate addresses. Both
     * a COPY-relocated executable and a GOT-bound executable see one header. */
    if ((void *)&stdin == (void *)&_IO_2_1_stdin_ ||
        (void *)&stdout == (void *)&_IO_2_1_stdout_ ||
        (void *)&stderr == (void *)&_IO_2_1_stderr_) return 1;
    if (stdin != &_IO_2_1_stdin_ ||
        stdout != &_IO_2_1_stdout_ ||
        stderr != &_IO_2_1_stderr_) {
        fprintf(stderr, "FAIL: stdin/stdout/stderr must initially alias visible _IO_2_1_* objects\n");
        return 1;
    }
    if (fileno(&_IO_2_1_stdin_) != STDIN_FILENO ||
        fileno(&_IO_2_1_stdout_) != STDOUT_FILENO ||
        fileno(&_IO_2_1_stderr_) != STDERR_FILENO ||
        _IO_2_1_stderr_._chain != &_IO_2_1_stdout_ ||
        _IO_2_1_stdout_._chain != &_IO_2_1_stdin_ ||
        _IO_2_1_stdin_._chain != NULL) {
        fprintf(stderr, "FAIL: fileno(&_IO_2_1_*) mismatch\n");
        fprintf(stderr, "FAIL: standard FILE objects/pointers/chain disagree\n");
        return 1;
    }
    if (putc('X', &_IO_2_1_stdout_) != 'X' ||
        fwrite("-direct\n", 1, 8, &_IO_2_1_stdout_) != 8 ||
        fflush(&_IO_2_1_stdout_) != 0) {
        fprintf(stderr, "FAIL: direct I/O on &_IO_2_1_stdout_ failed\n");
        return 1;
    }

    if (setvbuf(&_IO_2_1_stdout_, user_buf, _IOFBF, sizeof(user_buf)) != 0) {
        fprintf(stderr, "FAIL: setvbuf(stdout,_IOFBF,user_buf) failed\n");
        return 1;
    }
    /* GNU's inline unlocked path writes through the public FILE window. Its
     * first byte after reconfiguration must survive the next native call. */
    if (putc_unlocked('B', &_IO_2_1_stdout_) != 'B') {
        fprintf(stderr, "FAIL: inline putc_unlocked after setvbuf failed\n");
        return 1;
    }
    if (fprintf(stdout, "stdout-buffered\n") != 16) {
        fprintf(stderr, "FAIL: fprintf(stdout,...) failed in full-buffered mode\n");
        return 1;
    }
    if (fflush(stdout) != 0) {
        fprintf(stderr, "FAIL: fflush(stdout) failed after full buffering\n");
        return 1;
    }

    if (fprintf(stderr, "stderr-immediate\n") != 17) {
        return 1;
    }

    if (check_buffering(&_IO_2_1_stdout_, STDOUT_FILENO, 0) != 0 ||
        check_buffering(&_IO_2_1_stderr_, STDERR_FILENO, 1) != 0) return 1;
    if (check_perror_streams() != 0 || check_redirected_globals() != 0) return 1;
    if (fprintf(stdout, "fixture_stdio_globals: PASS\n") < 0 || fflush(stdout) != 0) {
        return 1;
    }
    return 0;
}

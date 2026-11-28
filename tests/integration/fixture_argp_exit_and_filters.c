/* fixture_argp_exit_and_filters.c — Live GNU differential test for
 * argp_parse, argp_help, argp_state_help, argp_usage, argp_error, argp_failure
 * including child-process exit status parity, child-parser filters, and streams.
 */
#define _GNU_SOURCE
#include <argp.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

const char *argp_program_version = "argp-exit-diff 1.0";
const char *argp_program_bug_address = "<bugs@argp.test>";

static struct argp_option child_opts[] = {
    {"child-opt", 'c', "VAL", 0, "Child option description", 0},
    {0}
};

static char *child_filter(int key, const char *text, void *input) {
    (void)input;
    if (key == ARGP_KEY_HELP_HEADER && text) {
        char *s = malloc(strlen(text) + 16);
        sprintf(s, "%s [cf]", text);
        return s;
    }
    return (char *)text;
}

static error_t child_parse(int key, char *arg, struct argp_state *st) {
    (void)st;
    if (key == 'c') {
        printf("child_got=%s\n", arg ? arg : "(null)");
        return 0;
    }
    return ARGP_ERR_UNKNOWN;
}

static struct argp child_argp = {
    child_opts, child_parse, 0, "child doc", 0, child_filter, 0
};
static struct argp_child children[] = {
    {&child_argp, 0, "Child Group:", 1},
    {0}
};

static struct argp_option root_opts[] = {
    {"trigger-usage", 'u', 0, 0, "Call argp_usage", 0},
    {"trigger-error", 'e', "MSG", 0, "Call argp_error", 0},
    {"trigger-failure", 'f', 0, 0, "Call argp_failure", 0},
    {"trigger-state-ok", 'k', 0, 0, "Call argp_state_help EXIT_OK", 0},
    {"trigger-state-err", 'r', 0, 0, "Call argp_state_help EXIT_ERR", 0},
    {0}
};

static char *root_filter(int key, const char *text, void *input) {
    (void)input;
    if (key == ARGP_KEY_HELP_PRE_DOC && text) {
        char *s = malloc(strlen(text) + 16);
        sprintf(s, "[pre]%s", text);
        return s;
    }
    if (key == ARGP_KEY_HELP_POST_DOC && text) {
        char *s = malloc(strlen(text) + 16);
        sprintf(s, "%s[post]", text);
        return s;
    }
    if (key == ARGP_KEY_HELP_EXTRA) {
        return strdup("Extra filter line.");
    }
    return (char *)text;
}

static error_t root_parse(int key, char *arg, struct argp_state *st) {
    switch (key) {
    case 'u':
        argp_usage(st);
        return 0;
    case 'e':
        argp_error(st, "bad input: %s", arg ? arg : "(null)");
        return 0;
    case 'f':
        argp_failure(st, 7, ENOENT, "cannot open %s", "missing.dat");
        return 0;
    case 'k':
        argp_state_help(st, st->out_stream, ARGP_HELP_SHORT_USAGE | ARGP_HELP_EXIT_OK);
        return 0;
    case 'r':
        argp_state_help(st, st->err_stream, ARGP_HELP_SEE | ARGP_HELP_EXIT_ERR);
        return 0;
    default:
        return ARGP_ERR_UNKNOWN;
    }
}

static struct argp root_argp = {
    root_opts, root_parse, "ITEM...", "Root pre doc\vRoot post doc", children, root_filter, 0
};

static void run_forked(const char *label, unsigned flags, int custom_exit_status,
                       int argc, const char *const *raw_argv) {
    int pfd[2];
    if (pipe(pfd) != 0) {
        perror("pipe");
        exit(2);
    }
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        close(pfd[0]);
        close(pfd[1]);
        exit(3);
    }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], 1);
        dup2(pfd[1], 2);
        close(pfd[1]);
        setvbuf(stdout, NULL, _IONBF, 0);
        setvbuf(stderr, NULL, _IONBF, 0);
        if (custom_exit_status >= 0) {
            argp_err_exit_status = custom_exit_status;
        }
        char *argv[16] = {0};
        for (int i = 0; i < argc; i++) argv[i] = strdup(raw_argv[i]);
        int idx = -1;
        error_t err = argp_parse(&root_argp, argc, argv, flags, &idx, NULL);
        printf("RETURNED err=%d idx=%d\n", err, idx);
        for (int i = 0; i < argc; i++) free(argv[i]);
        _exit(0);
    }
    close(pfd[1]);
    char buf[8192];
    size_t total = 0;
    for (;;) {
        if (total < sizeof(buf) - 1) {
            ssize_t n = read(pfd[0], buf + total, sizeof(buf) - 1 - total);
            if (n <= 0) break;
            total += (size_t)n;
        } else {
            char drain[256];
            if (read(pfd[0], drain, sizeof(drain)) <= 0) break;
        }
    }
    buf[total] = '\0';
    close(pfd[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    printf("== CASE %s exited=%d code=%d ==\n%s== END ==\n",
           label, WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : -1, buf);
}

int main(void) {
    printf("== CASE direct-argp-help ==\n");
    argp_help(&root_argp, stdout, ARGP_HELP_SHORT_USAGE, "demo");
    printf("== END ==\n");

    const char *a_help[] = {"demo", "--help"};
    run_forked("help-exit-ok", 0, -1, 2, a_help);

    const char *a_usage[] = {"demo", "-u"};
    run_forked("argp-usage-default-64", 0, -1, 2, a_usage);
    run_forked("argp-usage-custom-42", 0, 42, 2, a_usage);
    run_forked("argp-usage-no-exit", ARGP_NO_EXIT, -1, 2, a_usage);

    const char *a_err[] = {"demo", "-e", "boom"};
    run_forked("argp-error-default-64", 0, -1, 3, a_err);
    run_forked("argp-error-custom-19", 0, 19, 3, a_err);
    run_forked("argp-error-no-errs", ARGP_NO_ERRS | ARGP_NO_EXIT, -1, 3, a_err);

    const char *a_fail[] = {"demo", "-f"};
    run_forked("argp-failure-exit-7", 0, -1, 2, a_fail);
    run_forked("argp-failure-no-exit", ARGP_NO_EXIT, -1, 2, a_fail);

    const char *a_st_ok[] = {"demo", "-k"};
    run_forked("state-help-exit-ok", 0, -1, 2, a_st_ok);

    const char *a_st_err[] = {"demo", "-r"};
    run_forked("state-help-exit-err", 0, 55, 2, a_st_err);

    const char *a_child[] = {"demo", "-c", "hello"};
    run_forked("child-opt-ok", 0, -1, 3, a_child);

    return 0;
}

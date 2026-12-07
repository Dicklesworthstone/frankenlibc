/* Build with -static or -static-pie. The fixed executable uses linker-defined
 * arrays, while the PIE has dynamic tags. Both must produce the same trace:
 * normal: PIMA21F (status 0), early: PI21F (23), immediate: PIM (24).
 */
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void event(char c) {
    if (write(STDOUT_FILENO, &c, 1) != 1) _Exit(119);
}

static void preinit(int argc, char **argv, char **envp) {
    if (argc != 2 || !argv || !argv[1] || !envp) _Exit(118);
    event('P');
}

__attribute__((used, section(".preinit_array")))
static void (*const preinit_entry)(int, char **, char **) = preinit;

__attribute__((constructor))
static void initialize(int argc, char **argv, char **envp) {
    if (argc != 2 || !argv || !argv[1] || !envp) _Exit(118);
    event('I');
    if (strcmp(argv[1], "early") == 0) exit(23);
}

static void application_exit(void) { event('A'); }
__attribute__((destructor(201))) static void first(void) { event('1'); }
__attribute__((destructor(301))) static void second(void) { event('2'); }

/* Add a body to crti/crtn's _fini, after all .fini_array callbacks. */
__attribute__((used)) static void fini_hook(void) { event('F'); }
#if defined(__x86_64__)
__asm__(".pushsection .fini,\"ax\",@progbits\ncall fini_hook\n.popsection");
#elif defined(__aarch64__)
__asm__(".pushsection .fini,\"ax\",%progbits\nbl fini_hook\n.popsection");
#endif

int main(int argc, char **argv) {
    if (argc != 2 || atexit(application_exit) != 0) return 118;
    event('M');
    if (strcmp(argv[1], "immediate") == 0) _Exit(24);
    return strcmp(argv[1], "normal") != 0;
}

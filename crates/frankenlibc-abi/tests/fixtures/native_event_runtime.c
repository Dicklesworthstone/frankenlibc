/* No libc dependency: sockets, waits and timers must share one native runtime. */
#define _GNU_SOURCE
#include <aio.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/select.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

#define CHECK(test) do { if (!(test)) return __LINE__; } while (0)

/* This historical entry remains exported even when modern feature-test
   macros hide its declaration. Its ABI is the ordinary BSD signal ABI. */
extern void (*bsd_signal(int, void (*)(int)))(int);
extern mqd_t __mq_open_2(const char *, int);

int event_readiness_protocol(void) {
    int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    CHECK(fd >= 0 && fd < FD_SETSIZE);
    struct pollfd watch = {fd, POLLIN, 99};
    CHECK(poll(&watch, 1, 0) == 0 && watch.revents == 0);
    uint64_t value = 7;
    CHECK(write(fd, &value, sizeof(value)) == sizeof(value));
    value = 5;
    CHECK(write(fd, &value, sizeof(value)) == sizeof(value));
    CHECK(poll(&watch, 1, 0) == 1 && (watch.revents & POLLIN));
    const struct timespec zero = {0, 0};
    const sigset_t mask = {0};
    CHECK(ppoll(&watch, 1, &zero, &mask) == 1 && (watch.revents & POLLIN));
    fd_set ready;
    FD_ZERO(&ready); FD_SET(fd, &ready);
    struct timeval timeout = {0, 0};
    CHECK(select(fd + 1, &ready, 0, 0, &timeout) == 1 && FD_ISSET(fd, &ready));
    FD_ZERO(&ready); FD_SET(fd, &ready);
    CHECK(pselect(fd + 1, &ready, 0, 0, &zero, &mask) == 1 && FD_ISSET(fd, &ready));
    value = 0;
    CHECK(read(fd, &value, sizeof(value)) == sizeof(value) && value == 12);
    CHECK(poll(&watch, 1, 0) == 0 && watch.revents == 0);
    errno = 0; value = 91;
    CHECK(read(fd, &value, sizeof(value)) == -1 && errno == EAGAIN && value == 91);
    CHECK(close(fd) == 0);
    watch.fd = -1; watch.revents = 99;
    CHECK(poll(&watch, 1, 0) == 0 && watch.revents == 0);

    fd = eventfd(2, EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC);
    CHECK(fd >= 0);
    CHECK(read(fd, &value, sizeof(value)) == sizeof(value) && value == 1);
    CHECK(read(fd, &value, sizeof(value)) == sizeof(value) && value == 1);
    errno = 0;
    CHECK(read(fd, &value, sizeof(value)) == -1 && errno == EAGAIN);
    CHECK(close(fd) == 0);
    return 0;
}

int event_epoll_socket_protocol(void) {
    int old = epoll_create(1); CHECK(old >= 0 && close(old) == 0);
    errno = 0; CHECK(epoll_create(0) == -1 && errno == EINVAL);
    int ep = epoll_create1(EPOLL_CLOEXEC); CHECK(ep >= 0);
    int ends[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, ends) == 0);
    const uint64_t token = UINT64_C(0xabcdef0123456789);
    struct epoll_event interest = {.events = EPOLLIN | EPOLLONESHOT, .data.u64 = token};
    struct epoll_event output[2] = {0};
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, ends[1], &interest) == 0);
    CHECK(epoll_wait(ep, output, 2, 0) == 0);
    CHECK(send(ends[0], "X", 1, MSG_NOSIGNAL) == 1);
    CHECK(epoll_wait(ep, output, 2, 1000) == 1);
    CHECK((output[0].events & EPOLLIN) && output[0].data.u64 == token);
    /* One-shot readiness must not repeat until explicitly rearmed. */
    CHECK(epoll_wait(ep, output, 2, 0) == 0);
    interest.data.u64 = token + 1;
    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, ends[1], &interest) == 0);
    const sigset_t mask = {0};
    CHECK(epoll_pwait(ep, output, 2, 1000, &mask) == 1);
    CHECK((output[0].events & EPOLLIN) && output[0].data.u64 == token + 1);
    char byte = 0;
    CHECK(recv(ends[1], &byte, 1, 0) == 1 && byte == 'X');
    CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, ends[1], 0) == 0);
    CHECK(send(ends[0], "Y", 1, MSG_NOSIGNAL) == 1);
    CHECK(epoll_pwait(ep, output, 2, 0, &mask) == 0);
    errno = 0;
    CHECK(epoll_wait(-1, output, 2, 0) == -1 && errno == EBADF);
    CHECK(close(ends[0]) == 0 && close(ends[1]) == 0 && close(ep) == 0);
    return 0;
}

int event_timer_protocol(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    CHECK(fd >= 0);
    struct itimerspec setting = {{0, 0}, {1, 0}};
    struct itimerspec old = {{99, 99}, {99, 99}};
    /* A nonzero absolute deadline in the past avoids scheduler-sensitive sleeps. */
    CHECK(timerfd_settime(fd, TFD_TIMER_ABSTIME, &setting, &old) == 0);
    CHECK(old.it_value.tv_sec == 0 && old.it_value.tv_nsec == 0);
    CHECK(old.it_interval.tv_sec == 0 && old.it_interval.tv_nsec == 0);
    struct pollfd watch = {fd, POLLIN, 0};
    CHECK(poll(&watch, 1, 1000) == 1 && (watch.revents & POLLIN));
    uint64_t count = 0;
    CHECK(read(fd, &count, sizeof(count)) == sizeof(count) && count == 1);
    CHECK(timerfd_gettime(fd, &old) == 0);
    CHECK(old.it_value.tv_sec == 0 && old.it_value.tv_nsec == 0);
    setting.it_value.tv_sec = 0;
    CHECK(timerfd_settime(fd, 0, &setting, 0) == 0);
    CHECK(poll(&watch, 1, 0) == 0);
    errno = 0; count = 91;
    CHECK(read(fd, &count, sizeof(count)) == -1 && errno == EAGAIN && count == 91);
    CHECK(close(fd) == 0);
    return 0;
}

int event_signal_sets_protocol(void) {
    sigset_t empty, first, second, combined, full;
    CHECK(sigemptyset(&empty) == 0 && sigisemptyset(&empty) == 1);
    first = empty;
    second = empty;
    CHECK(sigaddset(&first, SIGUSR1) == 0 && sigaddset(&second, SIGUSR2) == 0);
    CHECK(sigorset(&combined, &first, &second) == 0);
    CHECK(sigismember(&combined, SIGUSR1) == 1 && sigismember(&combined, SIGUSR2) == 1);
    CHECK(sigandset(&combined, &combined, &first) == 0);
    CHECK(sigismember(&combined, SIGUSR1) == 1 && sigismember(&combined, SIGUSR2) == 0);
    CHECK(sigdelset(&combined, SIGUSR1) == 0 && sigisemptyset(&combined) == 1);
    CHECK(sigfillset(&full) == 0);
    CHECK(sigismember(&full, SIGUSR1) == 1 && sigismember(&full, SIGUSR2) == 1);
    CHECK(SIGRTMIN > 0 && SIGRTMIN <= SIGRTMAX && sigismember(&full, SIGRTMAX) == 1);
    errno = 0;
    CHECK(sigaddset(&empty, 0) == -1 && errno == EINVAL);
    CHECK(sigisemptyset(&empty) == 1);
    errno = 0;
    CHECK(sigdelset(&first, SIGRTMAX + 1) == -1 && errno == EINVAL);
    CHECK(sigismember(&first, SIGUSR1) == 1);
    const char *name = sigabbrev_np(SIGUSR1);
    CHECK(name && name[0] == 'U' && name[1] == 'S' && name[2] == 'R' && name[3] == '1' && name[4] == 0);
    CHECK(sigdescr_np(SIGUSR1) && sigabbrev_np(0) == 0 && sigdescr_np(0) == 0);
    CHECK(raise(0) == 0 && kill(getpid(), 0) == 0 && tgkill(getpid(), gettid(), 0) == 0);
    errno = 0;
    CHECK(killpg(-1, 0) == -1 && errno == EINVAL);
    return 0;
}

int event_signal_wait_protocol(void) {
    sigset_t selected, original, pending;
    CHECK(sigemptyset(&selected) == 0 && sigaddset(&selected, SIGUSR2) == 0);
    CHECK(sigprocmask(SIG_BLOCK, &selected, &original) == 0);
    CHECK(raise(SIGUSR2) == 0);
    CHECK(sigpending(&pending) == 0 && sigismember(&pending, SIGUSR2) == 1);
    siginfo_t info = {0};
    const struct timespec zero = {0, 0};
    CHECK(sigtimedwait(&selected, &info, &zero) == SIGUSR2);
    CHECK(info.si_signo == SIGUSR2 && info.si_pid == getpid());
    CHECK(sigpending(&pending) == 0 && sigismember(&pending, SIGUSR2) == 0);
    errno = 0;
    CHECK(sigtimedwait(&selected, &info, &zero) == -1 && errno == EAGAIN);
    CHECK(raise(SIGUSR2) == 0 && sigwaitinfo(&selected, &info) == SIGUSR2);
    CHECK(info.si_signo == SIGUSR2 && info.si_pid == getpid());
    CHECK(raise(SIGUSR2) == 0);
    int received = -1;
    errno = 1234;
    CHECK(sigwait(&selected, &received) == 0 && received == SIGUSR2 && errno == 1234);

    /* The signal stays on this thread, so another test-harness thread cannot
       consume it. signalfd must share the selected signal mask and IO domain. */
    int fd = signalfd(-1, &selected, SFD_NONBLOCK | SFD_CLOEXEC);
    CHECK(fd >= 0 && raise(SIGUSR2) == 0);
    struct pollfd watch = {fd, POLLIN, 0};
    CHECK(poll(&watch, 1, 1000) == 1 && (watch.revents & POLLIN));
    struct signalfd_siginfo record = {0};
    CHECK(read(fd, &record, sizeof(record)) == sizeof(record));
    CHECK(record.ssi_signo == SIGUSR2 && record.ssi_pid == (unsigned)getpid());
    errno = 0;
    CHECK(read(fd, &record, sizeof(record)) == -1 && errno == EAGAIN);
    CHECK(close(fd) == 0);
    CHECK(sigprocmask(SIG_SETMASK, &original, 0) == 0);
    return 0;
}

_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "signal fixture needs lock-free atomics");
static _Atomic int signal_seen;
static _Atomic int signal_code;
static _Atomic int signal_value;
static _Atomic int signal_pid;
static _Atomic int signal_on_stack;
static unsigned char signal_stack[65536] __attribute__((aligned(16)));

static void event_signal_handler(int number, siginfo_t *info, void *context) {
    unsigned char marker;
    uintptr_t stack_address = (uintptr_t)&marker;
    (void)context;
    atomic_store_explicit(&signal_code, info ? info->si_code : 0, memory_order_relaxed);
    atomic_store_explicit(&signal_value, info ? info->si_value.sival_int : 0, memory_order_relaxed);
    atomic_store_explicit(&signal_pid, info ? info->si_pid : 0, memory_order_relaxed);
    atomic_store_explicit(&signal_on_stack,
        stack_address >= (uintptr_t)signal_stack &&
        stack_address < (uintptr_t)signal_stack + sizeof(signal_stack), memory_order_relaxed);
    if (number == SIGUSR1) atomic_fetch_add_explicit(&signal_seen, 1, memory_order_release);
}

static void event_simple_handler(int number) {
    if (number == SIGUSR1) atomic_fetch_add_explicit(&signal_seen, 1, memory_order_release);
}

/* Exercising this obsolete API is intentional; all other warnings remain
   errors for the fixture, including ABI declarations and conversions. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
int event_signal_handler_protocol(void) {
    sigset_t selected, original, suspend_mask;
    CHECK(sigemptyset(&selected) == 0 && sigaddset(&selected, SIGUSR1) == 0);
    CHECK(sigprocmask(SIG_UNBLOCK, &selected, &original) == 0);
    stack_t previous_stack, alternate = {signal_stack, 0, sizeof(signal_stack)};
    CHECK(sigaltstack(&alternate, &previous_stack) == 0);
    struct sigaction original_action, action = {0}, observed;
    action.sa_sigaction = event_signal_handler;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    CHECK(sigemptyset(&action.sa_mask) == 0);
    CHECK(sigaction(SIGUSR1, &action, &original_action) == 0);
    atomic_store_explicit(&signal_seen, 0, memory_order_release);
    CHECK(raise(SIGUSR1) == 0);
    CHECK(atomic_load_explicit(&signal_seen, memory_order_acquire) == 1);
    CHECK(atomic_load_explicit(&signal_on_stack, memory_order_relaxed) == 1);

    union sigval value = {.sival_int = 0x123456};
    CHECK(sigqueue(getpid(), SIGUSR1, value) == 0);
    /* The runner blocks SIGUSR1 before exec; this protocol is the only thread
       to unblock it. Queue delivery must finish on this thread before the
       plugin can restore its action and later be unmapped. */
    for (unsigned attempt = 0; atomic_load_explicit(&signal_seen, memory_order_acquire) < 2 && attempt < 2000; ++attempt)
        (void)poll(0, 0, 1);
    CHECK(atomic_load_explicit(&signal_seen, memory_order_acquire) == 2);
    CHECK(atomic_load_explicit(&signal_code, memory_order_relaxed) == SI_QUEUE);
    CHECK(atomic_load_explicit(&signal_value, memory_order_relaxed) == value.sival_int);
    CHECK(atomic_load_explicit(&signal_pid, memory_order_relaxed) == getpid());

    CHECK(sigprocmask(SIG_BLOCK, &selected, &suspend_mask) == 0);
    CHECK(raise(SIGUSR1) == 0 && atomic_load_explicit(&signal_seen, memory_order_acquire) == 2);
    CHECK(sigdelset(&suspend_mask, SIGUSR1) == 0);
    errno = 0;
    CHECK(sigsuspend(&suspend_mask) == -1 && errno == EINTR);
    CHECK(atomic_load_explicit(&signal_seen, memory_order_acquire) == 3);
    CHECK(sigprocmask(SIG_UNBLOCK, &selected, 0) == 0);

    CHECK(siginterrupt(SIGUSR1, 1) == 0);
    CHECK(sigaction(SIGUSR1, 0, &observed) == 0 && !(observed.sa_flags & SA_RESTART));
    CHECK(siginterrupt(SIGUSR1, 0) == 0);
    CHECK(sigaction(SIGUSR1, 0, &observed) == 0 && (observed.sa_flags & SA_RESTART));
    CHECK(signal(SIGUSR1, event_simple_handler) != SIG_ERR && raise(SIGUSR1) == 0);
    CHECK(atomic_load_explicit(&signal_seen, memory_order_acquire) == 4);
    CHECK(bsd_signal(SIGUSR1, event_simple_handler) == event_simple_handler);
    CHECK(raise(SIGUSR1) == 0 && atomic_load_explicit(&signal_seen, memory_order_acquire) == 5);
    /* Restore every callback before dlclose can retire its defining mapping. */
    CHECK(sigaction(SIGUSR1, &original_action, 0) == 0);
    CHECK(sigaltstack(&previous_stack, 0) == 0);
    CHECK(sigprocmask(SIG_SETMASK, &original, 0) == 0);
    return 0;
}

int event_posix_timer_protocol(void) {
    sigset_t selected, original;
    CHECK(sigemptyset(&selected) == 0 && sigaddset(&selected, SIGUSR1) == 0);
    CHECK(sigprocmask(SIG_BLOCK, &selected, &original) == 0);
    struct sigevent event = {0};
    event.sigev_notify = SIGEV_SIGNAL;
    event.sigev_signo = SIGUSR1;
    event.sigev_value.sival_ptr = (void *)(uintptr_t)0x123456789abc;
    timer_t timer;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
    struct itimerspec observed, setting = {{0, 0}, {1, 0}};
    CHECK(timer_gettime(timer, &observed) == 0);
    CHECK(observed.it_value.tv_sec == 0 && observed.it_value.tv_nsec == 0);
    CHECK(timer_settime(timer, TIMER_ABSTIME, &setting, &observed) == 0);
    CHECK(observed.it_value.tv_sec == 0 && observed.it_value.tv_nsec == 0);
    const struct timespec timeout = {2, 0};
    siginfo_t info;
    CHECK(sigtimedwait(&selected, &info, &timeout) == SIGUSR1);
    CHECK(info.si_code == SI_TIMER && info.si_value.sival_ptr == event.sigev_value.sival_ptr);
    CHECK(timer_getoverrun(timer) == 0);
    CHECK(timer_gettime(timer, &observed) == 0);
    CHECK(observed.it_value.tv_sec == 0 && observed.it_value.tv_nsec == 0);
    CHECK(timer_delete(timer) == 0);
    CHECK(sigprocmask(SIG_SETMASK, &original, 0) == 0);

    event.sigev_notify = SIGEV_NONE;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
    setting.it_value.tv_sec = 60;
    CHECK(timer_settime(timer, 0, &setting, 0) == 0);
    setting.it_value.tv_sec = 0;
    CHECK(timer_settime(timer, 0, &setting, &observed) == 0);
    CHECK(observed.it_value.tv_sec > 0 && observed.it_value.tv_sec <= 60);
    CHECK(timer_gettime(timer, &observed) == 0);
    CHECK(observed.it_value.tv_sec == 0 && observed.it_value.tv_nsec == 0);
    CHECK(timer_delete(timer) == 0);
    return 0;
}

static int await_aio(struct aiocb *request) {
    const struct aiocb *waiting[] = {request};
    const struct timespec timeout = {2, 0};
    while (aio_error(request) == EINPROGRESS) {
        int result = aio_suspend(waiting, 1, &timeout);
        CHECK(result == 0 || (result == -1 && errno == EINTR));
    }
    CHECK(aio_error(request) == 0);
    return 0;
}

static int await_aio64(struct aiocb64 *request) {
    const struct aiocb64 *waiting[] = {request};
    const struct timespec timeout = {2, 0};
    while (aio_error64(request) == EINPROGRESS) {
        int result = aio_suspend64(waiting, 1, &timeout);
        CHECK(result == 0 || (result == -1 && errno == EINTR));
    }
    CHECK(aio_error64(request) == 0);
    return 0;
}

int event_aio_protocol(int fd) {
    struct aioinit init = {0};
    init.aio_threads = 2;
    init.aio_num = 8;
    init.aio_idle_time = 1;
    aio_init(&init);
    const char payload[] = "native asynchronous file I/O";
    char output[sizeof(payload)] = {0};
    struct aiocb request = {0};
    request.aio_fildes = fd;
    request.aio_buf = (void *)payload;
    request.aio_nbytes = sizeof(payload);
    request.aio_offset = 4;
    request.aio_sigevent.sigev_notify = SIGEV_NONE;
    CHECK(aio_write(&request) == 0 && await_aio(&request) == 0);
    CHECK(aio_return(&request) == (ssize_t)sizeof(payload));
    CHECK(aio_cancel(fd, &request) == AIO_ALLDONE);

    request.aio_buf = output;
    request.aio_lio_opcode = LIO_READ;
    struct aiocb *list[] = {0, &request};
    CHECK(lio_listio(LIO_WAIT, list, 2, 0) == 0);
    CHECK(aio_error(&request) == 0 && aio_return(&request) == (ssize_t)sizeof(output));
    CHECK(memcmp(output, payload, sizeof(payload)) == 0);
    CHECK(aio_fsync(O_SYNC, &request) == 0 && await_aio(&request) == 0);
    CHECK(aio_return(&request) == 0);
    memset(output, 0, sizeof(output));
    CHECK(aio_read(&request) == 0 && await_aio(&request) == 0);
    CHECK(aio_return(&request) == (ssize_t)sizeof(output));
    CHECK(memcmp(output, payload, sizeof(payload)) == 0);

    struct aiocb64 wide = {0};
    wide.aio_fildes = fd;
    wide.aio_buf = (void *)payload;
    wide.aio_nbytes = sizeof(payload);
    wide.aio_offset = 128;
    wide.aio_sigevent.sigev_notify = SIGEV_NONE;
    CHECK(aio_write64(&wide) == 0 && await_aio64(&wide) == 0);
    CHECK(aio_return64(&wide) == (ssize_t)sizeof(payload));
    CHECK(aio_cancel64(fd, &wide) == AIO_ALLDONE);
    wide.aio_buf = output;
    wide.aio_lio_opcode = LIO_READ;
    struct aiocb64 *wide_list[] = {&wide, 0};
    CHECK(lio_listio64(LIO_WAIT, wide_list, 2, 0) == 0);
    CHECK(aio_error64(&wide) == 0 && aio_return64(&wide) == (ssize_t)sizeof(output));
    CHECK(memcmp(output, payload, sizeof(payload)) == 0);
    CHECK(aio_fsync64(O_DSYNC, &wide) == 0 && await_aio64(&wide) == 0);
    CHECK(aio_return64(&wide) == 0);
    memset(output, 0, sizeof(output));
    CHECK(aio_read64(&wide) == 0 && await_aio64(&wide) == 0);
    CHECK(aio_return64(&wide) == (ssize_t)sizeof(output));
    CHECK(memcmp(output, payload, sizeof(payload)) == 0);
    return 0;
}

int event_mqueue_protocol(const char *name) {
    struct mq_attr requested = {.mq_maxmsg = 3, .mq_msgsize = 64};
    mqd_t queue = mq_open(name, O_CREAT | O_EXCL | O_RDWR | O_NONBLOCK, 0600, &requested);
    CHECK(queue != (mqd_t)-1);
    /* Unlink even if the fortified reopen fails: this regression must not
       leave a named kernel object behind after exposing the original bug. */
    mqd_t reopened = __mq_open_2(name, O_RDWR | O_NONBLOCK);
    int removed = mq_unlink(name);
    CHECK(removed == 0 && reopened != (mqd_t)-1);
    CHECK(mq_close(reopened) == 0);
    errno = 0;
    CHECK(mq_open(name, O_RDWR) == (mqd_t)-1 && errno == ENOENT);
    CHECK((fcntl(queue, F_GETFD) & FD_CLOEXEC) != 0);

    struct mq_attr observed;
    CHECK(mq_getattr(queue, &observed) == 0);
    CHECK((observed.mq_flags & O_NONBLOCK) && observed.mq_maxmsg == 3);
    CHECK(observed.mq_msgsize == 64 && observed.mq_curmsgs == 0);
    const struct timespec past = {0, 0};
    CHECK(mq_send(queue, "low", 4, 1) == 0);
    CHECK(mq_timedsend(queue, "high-a", 7, 9, &past) == 0);
    CHECK(mq_send(queue, "high-b", 7, 9) == 0);
    errno = 0;
    CHECK(mq_send(queue, "full", 5, 2) == -1 && errno == EAGAIN);
    CHECK(mq_getattr(queue, &observed) == 0 && observed.mq_curmsgs == 3);
    char buffer[65] = {0};
    unsigned priority = 0;
    errno = 0;
    CHECK(mq_receive(queue, buffer, 63, &priority) == -1 && errno == EMSGSIZE);
    CHECK(mq_receive(queue, buffer, 64, &priority) == 7 && priority == 9);
    CHECK(memcmp(buffer, "high-a", 7) == 0);
    CHECK(mq_timedreceive(queue, buffer, 64, &priority, &past) == 7 && priority == 9);
    CHECK(memcmp(buffer, "high-b", 7) == 0);
    CHECK(mq_receive(queue, buffer, 64, &priority) == 4 && priority == 1);
    CHECK(memcmp(buffer, "low", 4) == 0);
    errno = 0;
    CHECK(mq_receive(queue, buffer, 64, 0) == -1 && errno == EAGAIN);
    errno = 0;
    CHECK(mq_send(queue, buffer, sizeof(buffer), 0) == -1 && errno == EMSGSIZE);
    CHECK(mq_send(queue, "", 0, 4) == 0);
    CHECK(mq_receive(queue, buffer, 64, &priority) == 0 && priority == 4);

    /* Only the flags change: the creation attributes and queued records
       belong to the existing object, even through its unlinked descriptor. */
    requested.mq_flags = 0;
    requested.mq_maxmsg = 99;
    requested.mq_msgsize = 99;
    CHECK(mq_setattr(queue, &requested, &observed) == 0);
    CHECK((observed.mq_flags & O_NONBLOCK) && observed.mq_maxmsg == 3);
    CHECK(mq_getattr(queue, &observed) == 0 && observed.mq_flags == 0);
    CHECK(observed.mq_maxmsg == 3 && observed.mq_msgsize == 64);
    errno = 0;
    CHECK(mq_timedreceive(queue, buffer, 64, &priority, &past) == -1 && errno == ETIMEDOUT);
    for (int i = 0; i < 3; ++i) CHECK(mq_timedsend(queue, "x", 2, 0, &past) == 0);
    errno = 0;
    CHECK(mq_timedsend(queue, "x", 2, 0, &past) == -1 && errno == ETIMEDOUT);
    for (int i = 0; i < 3; ++i) CHECK(mq_receive(queue, buffer, 64, 0) == 2);

    sigset_t selected, original;
    CHECK(sigemptyset(&selected) == 0 && sigaddset(&selected, SIGUSR1) == 0);
    CHECK(sigprocmask(SIG_BLOCK, &selected, &original) == 0);
    struct sigevent notification = {0};
    notification.sigev_notify = SIGEV_SIGNAL;
    notification.sigev_signo = SIGUSR1;
    notification.sigev_value.sival_ptr = (void *)(uintptr_t)0x123456789abc;
    CHECK(mq_notify(queue, &notification) == 0);
    errno = 0;
    CHECK(mq_notify(queue, &notification) == -1 && errno == EBUSY);
    CHECK(mq_send(queue, "notice", 7, 0) == 0);
    CHECK(mq_send(queue, "once", 5, 0) == 0);
    siginfo_t info;
    const struct timespec timeout = {2, 0};
    CHECK(sigtimedwait(&selected, &info, &timeout) == SIGUSR1);
    CHECK(info.si_code == SI_MESGQ && info.si_value.sival_ptr == notification.sigev_value.sival_ptr);
    errno = 0;
    CHECK(sigtimedwait(&selected, &info, &past) == -1 && errno == EAGAIN);
    CHECK(mq_receive(queue, buffer, 64, 0) == 7 && memcmp(buffer, "notice", 7) == 0);
    CHECK(mq_receive(queue, buffer, 64, 0) == 5 && memcmp(buffer, "once", 5) == 0);
    CHECK(mq_notify(queue, &notification) == 0);
    CHECK(mq_notify(queue, 0) == 0);
    CHECK(mq_send(queue, "removed", 8, 0) == 0);
    errno = 0;
    CHECK(sigtimedwait(&selected, &info, &past) == -1 && errno == EAGAIN);
    CHECK(mq_receive(queue, buffer, 64, 0) == 8 && memcmp(buffer, "removed", 8) == 0);
    CHECK(sigprocmask(SIG_SETMASK, &original, 0) == 0);
    CHECK(mq_close(queue) == 0);
    return 0;
}

void *event_function(unsigned index) {
    switch (index) {
        case 0: return (void *)poll;
        case 1: return (void *)ppoll;
        case 2: return (void *)select;
        case 3: return (void *)pselect;
        case 4: return (void *)epoll_create;
        case 5: return (void *)epoll_create1;
        case 6: return (void *)epoll_ctl;
        case 7: return (void *)epoll_wait;
        case 8: return (void *)epoll_pwait;
        case 9: return (void *)eventfd;
        case 10: return (void *)timerfd_create;
        case 11: return (void *)timerfd_settime;
        case 12: return (void *)timerfd_gettime;
        case 13: return (void *)signal;
        case 14: return (void *)raise;
        case 15: return (void *)kill;
        case 16: return (void *)killpg;
        case 17: return (void *)sigemptyset;
        case 18: return (void *)sigfillset;
        case 19: return (void *)sigaddset;
        case 20: return (void *)sigdelset;
        case 21: return (void *)sigismember;
        case 22: return (void *)sigandset;
        case 23: return (void *)sigorset;
        case 24: return (void *)sigisemptyset;
        case 25: return (void *)sigprocmask;
        case 26: return (void *)sigpending;
        case 27: return (void *)sigsuspend;
        case 28: return (void *)sigaction;
        case 29: return (void *)sigaltstack;
        case 30: return (void *)siginterrupt;
        case 31: return (void *)sigwait;
        case 32: return (void *)sigqueue;
        case 33: return (void *)sigwaitinfo;
        case 34: return (void *)sigtimedwait;
        case 35: return (void *)pause;
        case 36: return (void *)sigabbrev_np;
        case 37: return (void *)sigdescr_np;
        case 38: return (void *)signalfd;
        case 39: return (void *)tgkill;
        case 40: return (void *)__libc_current_sigrtmin;
        case 41: return (void *)__libc_current_sigrtmax;
        case 42: return (void *)bsd_signal;
        case 43: return (void *)timer_create;
        case 44: return (void *)timer_delete;
        case 45: return (void *)timer_settime;
        case 46: return (void *)timer_gettime;
        case 47: return (void *)timer_getoverrun;
        case 48: return (void *)aio_read;
        case 49: return (void *)aio_write;
        case 50: return (void *)aio_error;
        case 51: return (void *)aio_return;
        case 52: return (void *)aio_suspend;
        case 53: return (void *)aio_cancel;
        case 54: return (void *)aio_fsync;
        case 55: return (void *)aio_init;
        case 56: return (void *)lio_listio;
        case 57: return (void *)aio_read64;
        case 58: return (void *)aio_write64;
        case 59: return (void *)aio_error64;
        case 60: return (void *)aio_return64;
        case 61: return (void *)aio_suspend64;
        case 62: return (void *)aio_cancel64;
        case 63: return (void *)aio_fsync64;
        case 64: return (void *)lio_listio64;
        case 65: return (void *)mq_open;
        case 66: return (void *)mq_close;
        case 67: return (void *)mq_unlink;
        case 68: return (void *)mq_send;
        case 69: return (void *)mq_receive;
        case 70: return (void *)mq_getattr;
        case 71: return (void *)mq_setattr;
        case 72: return (void *)mq_timedsend;
        case 73: return (void *)mq_timedreceive;
        case 74: return (void *)mq_notify;
        case 75: return (void *)__mq_open_2;
        default: return 0;
    }
}
#pragma GCC diagnostic pop

void *event_dynamic(const char *name, const char *version, int *error) {
    dlerror();
    void *result = version ? dlvsym(RTLD_DEFAULT, name, version)
                           : dlsym(RTLD_DEFAULT, name);
    *error = dlerror() != 0;
    __asm__ __volatile__("" : "+r"(result));
    return result;
}

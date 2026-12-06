#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use frankenlibc_abi::{
    dlfcn_abi as dl, glibc_internal_abi as internal, inet_abi as inet, resolv_abi as resolv,
    unistd_abi as unistd,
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
type HostCalls = unsafe extern "C" fn(usize, c_int, c_int, c_int) -> c_int;

const HOSTS: &str = "\
192.0.2.10 fl-native-one fl-native-alias\n\
198.51.100.20 fl-native-two\n\
2001:db8::30 fl-native-six fl-native-v6-alias\n";
const NETWORKS: &str = "\
fl-native-net 192.0.2.0 fl-native-net-alias\n\
fl-native-second 198.51.100.0\n\
fl-native-third 198.18.0.0\n";

const SOURCE: &str = r#"#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <fcntl.h>
#include <errno.h>
#include <dlfcn.h>

extern int __nss_readline(FILE *, char *, size_t, off64_t *);
extern int __nss_parse_line_result(FILE *, off64_t, int);
extern FILE *__nss_files_fopen(const char *);

#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)
static const unsigned char v4[] = {192, 0, 2, 10};
static const unsigned char v6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x30};
struct guarded {
    unsigned char before[16];
    _Alignas(void *) char buffer[8192];
    unsigned char after[16];
};
static int guards(const struct guarded *s) {
    for (size_t i = 0; i < 16; ++i)
        if (s->before[i] != 0xA5 || s->after[i] != 0xA5) return 0;
    return 1;
}
static int untouched_after(const struct guarded *s, size_t capacity) {
    if (!guards(s)) return 0;
    for (size_t i = capacity; i < sizeof s->buffer; ++i)
        if ((unsigned char)s->buffer[i] != 0xA5) return 0;
    return 1;
}
static int within(const void *p, const char *buffer, size_t size, size_t width) {
    uintptr_t address = (uintptr_t)p, start = (uintptr_t)buffer;
    return address >= start && address - start <= size && width <= size - (address - start);
}
static int string_in(const char *s, const char *buffer, size_t size) {
    if (!within(s, buffer, size, 1)) return 0;
    return memchr(s, '\0', size - ((uintptr_t)s - (uintptr_t)buffer)) != NULL;
}
static int vector_in(char **vector, size_t count, const char *buffer, size_t size) {
    return (uintptr_t)vector % _Alignof(char *) == 0
        && within(vector, buffer, size, (count + 1) * sizeof(char *))
        && vector[count] == NULL;
}
static int host_in(const struct hostent *h, const char *buffer, size_t size,
                   const char *name, int family, const unsigned char *address,
                   size_t addresses, size_t aliases) {
    size_t length = family == AF_INET ? 4 : 16;
    if (h->h_addrtype != family || h->h_length != (int)length
        || !string_in(h->h_name, buffer, size) || strcmp(h->h_name, name)
        || !vector_in(h->h_addr_list, addresses, buffer, size)
        || !vector_in(h->h_aliases, aliases, buffer, size)) return 0;
    for (size_t i = 0; i < addresses; ++i)
        if (!within(h->h_addr_list[i], buffer, size, length)) return 0;
    for (size_t i = 0; i < aliases; ++i)
        if (!string_in(h->h_aliases[i], buffer, size)) return 0;
    return !memcmp(h->h_addr_list[0], address, length);
}
static int network_in(const struct netent *n, const char *buffer, size_t size,
                      const char *name, uint32_t number, size_t aliases) {
    if (n->n_addrtype != AF_INET || n->n_net != number
        || !string_in(n->n_name, buffer, size) || strcmp(n->n_name, name)
        || !vector_in(n->n_aliases, aliases, buffer, size)) return 0;
    for (size_t i = 0; i < aliases; ++i)
        if (!string_in(n->n_aliases[i], buffer, size)) return 0;
    return 1;
}

int netdb_files(void) {
    struct hostent *h = gethostbyname("fl-native-alias");
    CHECK(h && !strcmp(h->h_name, "fl-native-one") && h->h_addrtype == AF_INET && h->h_length == 4);
    CHECK(h->h_addr_list[0] && !memcmp(h->h_addr_list[0], v4, 4) && h->h_addr_list[1] == NULL);
    h = gethostbyname2("fl-native-v6-alias", AF_INET6);
    CHECK(h && !strcmp(h->h_name, "fl-native-six") && h->h_length == 16);
    CHECK(!memcmp(h->h_addr_list[0], v6, 16));
    h = gethostbyaddr(v4, sizeof v4, AF_INET);
    CHECK(h && !strcmp(h->h_name, "fl-native-one"));
    h_errno = 777;
    CHECK(gethostbyname("fl-native-missing.invalid") == NULL && h_errno == HOST_NOT_FOUND);

    struct guarded storage;
    memset(&storage, 0xA5, sizeof storage);
    struct hostent record, *found = (struct hostent *)(uintptr_t)1;
    int error = 711;
    CHECK(gethostbyname_r("fl-native-one", &record, storage.buffer, 1, &found, &error) == ERANGE);
    CHECK(found == NULL && untouched_after(&storage, 1));
    CHECK(gethostbyname_r("fl-native-one", &record, storage.buffer, sizeof storage.buffer, &found, &error) == 0);
    CHECK(found == &record && error == 0);
    CHECK(host_in(&record, storage.buffer, sizeof storage.buffer, "fl-native-one", AF_INET, v4, 1, 1));
    CHECK(!strcmp(record.h_aliases[0], "fl-native-alias"));
    CHECK(gethostbyname2_r("fl-native-six", AF_INET6, &record, storage.buffer, sizeof storage.buffer, &found, &error) == 0);
    CHECK(found == &record && host_in(&record, storage.buffer, sizeof storage.buffer, "fl-native-six", AF_INET6, v6, 1, 1));
    CHECK(gethostbyaddr_r(v4, sizeof v4, AF_INET, &record, storage.buffer, sizeof storage.buffer, &found, &error) == 0);
    CHECK(found == &record && record.h_addrtype == AF_INET && !strcmp(record.h_name, "fl-native-one"));
    CHECK(gethostbyname_r("fl-native-missing.invalid", &record, storage.buffer, sizeof storage.buffer, &found, &error) == 0);
    CHECK(found == NULL && error == HOST_NOT_FOUND && guards(&storage));

    /* GNU enumeration reports through global h_errno, preserving the argument. */
    sethostent(0);
    memset(&storage, 0xA5, sizeof storage);
    error = 711; h_errno = 619;
    CHECK(gethostent_r(&record, storage.buffer, 1, &found, &error) == ERANGE);
    CHECK(found == NULL && error == 711 && h_errno == NETDB_INTERNAL);
    CHECK(untouched_after(&storage, 1));
    CHECK(gethostent_r(&record, storage.buffer, sizeof storage.buffer, &found, &error) == 0);
    CHECK(found == &record && !strcmp(record.h_name, "fl-native-one") && error == 711);
    CHECK(gethostent_r(&record, storage.buffer, sizeof storage.buffer, &found, &error) == 0);
    CHECK(found == &record && !strcmp(record.h_name, "fl-native-two"));
    CHECK(gethostent_r(&record, storage.buffer, sizeof storage.buffer, &found, &error) == ENOENT && found == NULL);
    CHECK(error == 711); /* A normal IPv6 files row is not part of this AF_INET iterator. */
    endhostent();

    struct netent *n = getnetbyname("fl-native-net-alias");
    CHECK(n && !strcmp(n->n_name, "fl-native-net") && n->n_net == 0xc0000200U);
    n = getnetbyaddr(0xc6336400U, AF_INET);
    CHECK(n && !strcmp(n->n_name, "fl-native-second"));
    h_errno = 777;
    CHECK(getnetbyname("fl-native-missing") == NULL && h_errno == HOST_NOT_FOUND);
    struct netent network, *net_found = (struct netent *)(uintptr_t)1;
    memset(&storage, 0xA5, sizeof storage);
    error = 711;
    CHECK(getnetbyname_r("fl-native-net", &network, storage.buffer, 1, &net_found, &error) == ERANGE);
    CHECK(net_found == NULL && untouched_after(&storage, 1));
    CHECK(getnetbyname_r("fl-native-net-alias", &network, storage.buffer, sizeof storage.buffer, &net_found, &error) == 0);
    CHECK(net_found == &network && network_in(&network, storage.buffer, sizeof storage.buffer, "fl-native-net", 0xc0000200U, 1));
    CHECK(!strcmp(network.n_aliases[0], "fl-native-net-alias"));
    CHECK(getnetbyaddr_r(0xc6336400U, AF_INET, &network, storage.buffer, sizeof storage.buffer, &net_found, &error) == 0);
    CHECK(net_found == &network && network_in(&network, storage.buffer, sizeof storage.buffer, "fl-native-second", 0xc6336400U, 0));
    CHECK(getnetbyname_r("fl-native-missing", &network, storage.buffer, sizeof storage.buffer, &net_found, &error) == 0);
    CHECK(net_found == NULL && error == HOST_NOT_FOUND);
    setnetent(0);
    memset(&storage, 0xA5, sizeof storage);
    error = 711; h_errno = 619;
    CHECK(getnetent_r(&network, storage.buffer, 1, &net_found, &error) == ERANGE);
    CHECK(net_found == NULL && error == 711 && h_errno == NETDB_INTERNAL);
    CHECK(untouched_after(&storage, 1));
    const uint32_t numbers[] = {0xc0000200U, 0xc6336400U, 0xc6120000U};
    for (size_t i = 0; i < 3; ++i) {
        CHECK(getnetent_r(&network, storage.buffer, sizeof storage.buffer, &net_found, &error) == 0);
        CHECK(net_found == &network && network.n_net == numbers[i] && error == 711);
    }
    CHECK(getnetent_r(&network, storage.buffer, sizeof storage.buffer, &net_found, &error) == ENOENT && net_found == NULL);
    CHECK(error == 711 && guards(&storage));
    endnetent();
    return 0;
}

int netdb_errors(void) {
    CHECK(__h_errno_location() != NULL);
    CHECK(!strcmp(hstrerror(HOST_NOT_FOUND), "Unknown host"));
    CHECK(!strcmp(hstrerror(TRY_AGAIN), "Host name lookup failure"));
    int channels[2];
    CHECK(pipe(channels) == 0);
    int saved = dup(STDERR_FILENO);
    if (saved < 0) { close(channels[0]); close(channels[1]); return __LINE__; }
    if (dup2(channels[1], STDERR_FILENO) < 0) {
        close(saved); close(channels[0]); close(channels[1]); return __LINE__;
    }
    close(channels[1]);
    h_errno = HOST_NOT_FOUND;
    herror("native-netdb");
    int restored = dup2(saved, STDERR_FILENO);
    close(saved);
    char output[128];
    ssize_t count = read(channels[0], output, sizeof output);
    close(channels[0]);
    static const char expected[] = "native-netdb: Unknown host\n";
    CHECK(restored == STDERR_FILENO && count == sizeof expected - 1);
    CHECK(!memcmp(output, expected, sizeof expected - 1));
    return 0;
}

int netdb_sources_block_files(void) {
    CHECK(gethostbyname("fl-native-one") == NULL);
    CHECK(getnetbyname("fl-native-net") == NULL);
    return 0;
}

void netdb_reset(void) { sethostent(0); setnetent(0); }
void netdb_end(void) { endhostent(); endnetent(); }
const char *netdb_next_host(void) {
    struct hostent *entry = gethostent();
    return entry ? entry->h_name : NULL;
}
uint32_t netdb_next_network(void) {
    struct netent *entry = getnetent();
    return entry ? entry->n_net : UINT32_MAX;
}
uint32_t netdb_network_number(const struct netent *entry) { return entry->n_net; }
int *netdb_error_cell(void) { return __h_errno_location(); }
int netdb_set_error(int value) { int previous = h_errno; h_errno = value; return previous; }

/* The provider deliberately reports TRY_AGAIN with ERANGE for these large
 * keyed host records. GNU returns EAGAIN, whereas NETDB_INTERNAL would mean
 * a buffer-only ERANGE retry. No private scratch may conceal that distinction. */
int netdb_module_host_calls(size_t capacity, int wanted_result, int wanted_found,
                           int wanted_error) {
    const unsigned char reverse4[] = {192, 0, 2, 42};
    const unsigned char reverse6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42};
    const unsigned char first4[] = {192, 0, 2, 41};
    const unsigned char first6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x41};
    CHECK(capacity <= sizeof ((struct guarded *)0)->buffer);
    for (int operation = 0; operation < 5; ++operation) {
        struct guarded storage;
        memset(&storage, 0xA5, sizeof storage);
        struct hostent host, *found = (struct hostent *)(uintptr_t)1;
        int error = 711, result;
        errno = 619;
        h_errno = 811;
        int family = operation == 2 || operation == 4 ? AF_INET6 : AF_INET;
        if (operation == 0)
            result = gethostbyname_r("fltest-large", &host, storage.buffer, capacity, &found, &error);
        else if (operation < 3)
            result = gethostbyname2_r("fltest-large", family, &host, storage.buffer, capacity, &found, &error);
        else
            result = gethostbyaddr_r(family == AF_INET ? reverse4 : reverse6,
                                    family == AF_INET ? 4 : 16, family, &host,
                                    storage.buffer, capacity, &found, &error);
        CHECK(result == wanted_result && errno == wanted_result && error == wanted_error);
        CHECK(h_errno == 811 && untouched_after(&storage, capacity));
        if (wanted_found) {
            CHECK(found == &host);
            CHECK(host_in(&host, storage.buffer, capacity, "fltest-host.example", family,
                          family == AF_INET ? first4 : first6, 2, 3));
            CHECK(strlen(host.h_aliases[2]) == 3072);
        } else {
            CHECK(found == NULL);
        }
    }
    return 0;
}

/* Large records and enumeration use the same caller-owned storage across retries. */
int netdb_module(void) {
    int check = netdb_module_host_calls(1024, EAGAIN, 0, TRY_AGAIN);
    if (check) return check;
    check = netdb_module_host_calls(8192, 0, 1, NETDB_SUCCESS);
    if (check) return check;
    struct guarded storage;
    memset(&storage, 0xA5, sizeof storage);
    struct hostent host, *found = (struct hostent *)(uintptr_t)1;
    int error = 711;
    const unsigned char address[] = {192, 0, 2, 41};
    struct hostent *published = gethostbyname2("fltest-host", AF_INET6);
    CHECK(published && published->h_addrtype == AF_INET6 && published->h_length == 16);
    CHECK((unsigned char)published->h_addr_list[0][15] == 0x41);
    published = gethostbyaddr(address, sizeof address, AF_INET);
    CHECK(published && !strcmp(published->h_name, "fltest-host.example"));
    struct netent network, *net_found = (struct netent *)(uintptr_t)1;
    memset(&storage, 0xA5, sizeof storage);
    CHECK(getnetbyname_r("fltest-large-network", &network, storage.buffer, 1024, &net_found, &error) == ERANGE && net_found == NULL);
    CHECK(untouched_after(&storage, 1024));
    CHECK(getnetbyname_r("fltest-large-network", &network, storage.buffer, sizeof storage.buffer, &net_found, &error) == 0);
    CHECK(net_found == &network && network_in(&network, storage.buffer, sizeof storage.buffer, "fltest-network", 0xfedcba98U, 3));
    CHECK(strlen(network.n_aliases[2]) == 3072);
    struct netent *net_published = getnetbyaddr(0xdeadbeefU, AF_INET);
    CHECK(net_published && !strcmp(net_published->n_name, "fltest-network"));

    sethostent(0);
    CHECK(gethostent_r(&host, storage.buffer, sizeof storage.buffer, &found, &error) == 0);
    CHECK(found == &host && !strcmp(host.h_name, "fltest-host-small"));
    memset(&storage, 0xA5, sizeof storage);
    error = 711;
    CHECK(gethostent_r(&host, storage.buffer, 1024, &found, &error) == ERANGE && found == NULL);
    CHECK(error == 711 && h_errno == NETDB_INTERNAL);
    CHECK(untouched_after(&storage, 1024));
    CHECK(gethostent_r(&host, storage.buffer, sizeof storage.buffer, &found, &error) == 0);
    CHECK(found == &host && !strcmp(host.h_name, "fltest-host-large") && host.h_addrtype == AF_INET6);
    endhostent();
    setnetent(0);
    CHECK(getnetent_r(&network, storage.buffer, sizeof storage.buffer, &net_found, &error) == 0);
    CHECK(net_found == &network && network.n_net == 0xdeadbeefU);
    memset(&storage, 0xA5, sizeof storage);
    error = 711;
    CHECK(getnetent_r(&network, storage.buffer, 1024, &net_found, &error) == ERANGE && net_found == NULL);
    CHECK(error == 711 && h_errno == NETDB_INTERNAL);
    CHECK(untouched_after(&storage, 1024));
    CHECK(getnetent_r(&network, storage.buffer, sizeof storage.buffer, &net_found, &error) == 0);
    CHECK(net_found == &network && network.n_net == 0xfedcba98U);
    endnetent();
    CHECK(guards(&storage));
    return 0;
}

static int database_names_in(const char *name, char **aliases, const char *expected,
                             size_t count, const char *buffer, size_t size) {
    if (!string_in(name, buffer, size) || strcmp(name, expected)
        || !vector_in(aliases, count, buffer, size)) return 0;
    for (size_t i = 0; i < count; ++i)
        if (!string_in(aliases[i], buffer, size)) return 0;
    return 1;
}
#define DATABASE_RANGE(call, result, capacity) do { \
    memset(&storage, 0xA5, sizeof storage); \
    result = (void *)1; \
    CHECK((call) == ERANGE && result == NULL); \
    CHECK(untouched_after(&storage, capacity)); \
} while (0)

int netdb_databases_module(void) {
    struct guarded storage;
    char *buffer = storage.buffer + 1;
    size_t size = sizeof storage.buffer - 1;
    struct servent service, *s;
    struct protoent protocol, *p;
    struct rpcent rpc, *r;

    s = getservbyname("fltest-svc", "tcp");
    CHECK(s && !strcmp(s->s_name, "fltest-service") && s->s_port == htons(4343));
    s = getservbyport(htons(4344), NULL);
    CHECK(s && !strcmp(s->s_name, "fltest-service") && !strcmp(s->s_proto, "udp"));
    s = getservbyname("fltest-large-service", "tcp");
    CHECK(s && s->s_port == htons(4345) && strlen(s->s_aliases[2]) == 3072);
    DATABASE_RANGE(getservbyname_r("fltest-large-service", "tcp", &service,
                                  storage.buffer, 1, &s), s, 1);
    CHECK(getservbyname_r("fltest-large-service", "tcp", &service, buffer, size, &s) == 0);
    CHECK(s == &service && database_names_in(s->s_name, s->s_aliases,
          "fltest-service", 3, buffer, size));
    CHECK(string_in(s->s_proto, buffer, size) && !strcmp(s->s_proto, "tcp")
          && s->s_port == htons(4345) && strlen(s->s_aliases[2]) == 3072 && guards(&storage));
    CHECK(getservbyport_r(htons(4344), "udp", &service, buffer, size, &s) == 0);
    CHECK(s == &service && database_names_in(s->s_name, s->s_aliases,
          "fltest-service", 2, buffer, size));
    CHECK(string_in(s->s_proto, buffer, size) && !strcmp(s->s_proto, "udp")
          && s->s_port == htons(4344) && guards(&storage));

    p = getprotobyname("fltest-proto");
    CHECK(p && !strcmp(p->p_name, "fltest-protocol") && p->p_proto == 14501);
    p = getprotobynumber(70000);
    CHECK(p && !strcmp(p->p_name, "wide") && p->p_proto == 70000);
    p = getprotobyname("fltest-large-protocol");
    CHECK(p && p->p_proto == 14502 && strlen(p->p_aliases[2]) == 3072);
    DATABASE_RANGE(getprotobyname_r("fltest-large-protocol", &protocol,
                                   storage.buffer, 1, &p), p, 1);
    CHECK(getprotobyname_r("fltest-large-protocol", &protocol, buffer, size, &p) == 0);
    CHECK(p == &protocol && database_names_in(p->p_name, p->p_aliases,
          "fltest-protocol", 3, buffer, size));
    CHECK(p->p_proto == 14502 && strlen(p->p_aliases[2]) == 3072 && guards(&storage));
    CHECK(getprotobynumber_r(-7, &protocol, buffer, size, &p) == 0);
    CHECK(p == &protocol && p->p_proto == -7 && database_names_in(p->p_name,
          p->p_aliases, "negative", 2, buffer, size) && guards(&storage));

    r = getrpcbyname("fltest-rpc");
    CHECK(r && !strcmp(r->r_name, "fltest-rpc-record") && r->r_number == 145001);
    r = getrpcbynumber(2147483647);
    CHECK(r && !strcmp(r->r_name, "wide") && r->r_number == 2147483647);
    r = getrpcbyname("fltest-large-rpc");
    CHECK(r && r->r_number == 145002 && strlen(r->r_aliases[2]) == 3072);
    DATABASE_RANGE(getrpcbyname_r("fltest-large-rpc", &rpc, storage.buffer, 1, &r), r, 1);
    CHECK(getrpcbyname_r("fltest-large-rpc", &rpc, buffer, size, &r) == 0);
    CHECK(r == &rpc && database_names_in(r->r_name, r->r_aliases,
          "fltest-rpc-record", 3, buffer, size));
    CHECK(r->r_number == 145002 && strlen(r->r_aliases[2]) == 3072 && guards(&storage));
    CHECK(getrpcbynumber_r(-7, &rpc, buffer, size, &r) == 0);
    CHECK(r == &rpc && r->r_number == -7 && database_names_in(r->r_name,
          r->r_aliases, "negative", 2, buffer, size) && guards(&storage));

    setservent(1);
    s = getservent();
    CHECK(s && !strcmp(s->s_name, "fltest-enum-small") && s->s_port == htons(4501));
    DATABASE_RANGE(getservent_r(&service, storage.buffer, 1024, &s), s, 1024);
    CHECK(getservent_r(&service, buffer, size, &s) == 0);
    CHECK(s == &service && database_names_in(s->s_name, s->s_aliases,
          "fltest-enum-large", 3, buffer, size));
    CHECK(string_in(s->s_proto, buffer, size) && !strcmp(s->s_proto, "udp")
          && s->s_port == htons(4502) && strlen(s->s_aliases[2]) == 3072 && guards(&storage));
    CHECK(getservent() == NULL);
    setservent(0);
    CHECK(getservent_r(&service, buffer, size, &s) == 0
          && s == &service && !strcmp(s->s_name, "fltest-enum-small"));
    endservent();

    setprotoent(1);
    p = getprotoent();
    CHECK(p && !strcmp(p->p_name, "fltest-proto-small") && p->p_proto == 14501);
    DATABASE_RANGE(getprotoent_r(&protocol, storage.buffer, 1024, &p), p, 1024);
    CHECK(getprotoent_r(&protocol, buffer, size, &p) == 0);
    CHECK(p == &protocol && database_names_in(p->p_name, p->p_aliases,
          "fltest-proto-large", 3, buffer, size));
    CHECK(p->p_proto == 14502 && strlen(p->p_aliases[2]) == 3072 && guards(&storage));
    CHECK(getprotoent() == NULL);
    setprotoent(0);
    CHECK(getprotoent_r(&protocol, buffer, size, &p) == 0
          && p == &protocol && !strcmp(p->p_name, "fltest-proto-small"));
    endprotoent();

    setrpcent(1);
    r = getrpcent();
    CHECK(r && !strcmp(r->r_name, "fltest-rpc-small") && r->r_number == 145001);
    DATABASE_RANGE(getrpcent_r(&rpc, storage.buffer, 1024, &r), r, 1024);
    CHECK(getrpcent_r(&rpc, buffer, size, &r) == 0);
    CHECK(r == &rpc && database_names_in(r->r_name, r->r_aliases,
          "fltest-rpc-large", 3, buffer, size));
    CHECK(r->r_number == 145002 && strlen(r->r_aliases[2]) == 3072 && guards(&storage));
    CHECK(getrpcent() == NULL);
    setrpcent(0);
    CHECK(getrpcent_r(&rpc, buffer, size, &r) == 0
          && r == &rpc && !strcmp(r->r_name, "fltest-rpc-small"));
    endrpcent();
    return 0;
}
#undef DATABASE_RANGE

int netdb_databases_policy(int found) {
    CHECK((getservbyname("fltest-service", "tcp") != NULL) == found);
    CHECK((getservbyport(htons(4343), "tcp") != NULL) == found);
    CHECK((getprotobyname("fltest-protocol") != NULL) == found);
    CHECK((getprotobynumber(14501) != NULL) == found);
    CHECK((getrpcbyname("fltest-rpc-record") != NULL) == found);
    CHECK((getrpcbynumber(145001) != NULL) == found);
    setservent(0);
    CHECK((getservent() != NULL) == found);
    endservent();
    setprotoent(0);
    CHECK((getprotoent() != NULL) == found);
    endprotoent();
    setrpcent(0);
    CHECK((getrpcent() != NULL) == found);
    endrpcent();
    return 0;
}

void *netdb_function(unsigned index) {
    switch (index) {
        case 0: return (void *)__h_errno_location;
        case 1: return (void *)hstrerror;
        case 2: return (void *)herror;
        case 3: return (void *)gethostbyname;
        case 4: return (void *)gethostbyname2;
        case 5: return (void *)gethostbyaddr;
        case 6: return (void *)gethostbyname_r;
        case 7: return (void *)gethostbyname2_r;
        case 8: return (void *)gethostbyaddr_r;
        case 9: return (void *)sethostent;
        case 10: return (void *)gethostent;
        case 11: return (void *)gethostent_r;
        case 12: return (void *)endhostent;
        case 13: return (void *)getnetent;
        case 14: return (void *)getnetent_r;
        case 15: return (void *)getnetbyname;
        case 16: return (void *)getnetbyname_r;
        case 17: return (void *)getnetbyaddr;
        case 18: return (void *)getnetbyaddr_r;
        case 19: return (void *)setnetent;
        case 20: return (void *)endnetent;
        case 21: return (void *)getservbyname;
        case 22: return (void *)getservbyport;
        case 23: return (void *)getservbyname_r;
        case 24: return (void *)getservbyport_r;
        case 25: return (void *)setservent;
        case 26: return (void *)getservent;
        case 27: return (void *)getservent_r;
        case 28: return (void *)endservent;
        case 29: return (void *)getprotobyname;
        case 30: return (void *)getprotobynumber;
        case 31: return (void *)getprotobyname_r;
        case 32: return (void *)getprotobynumber_r;
        case 33: return (void *)setprotoent;
        case 34: return (void *)getprotoent;
        case 35: return (void *)getprotoent_r;
        case 36: return (void *)endprotoent;
        case 37: return (void *)getrpcbyname;
        case 38: return (void *)getrpcbynumber;
        case 39: return (void *)getrpcbyname_r;
        case 40: return (void *)getrpcbynumber_r;
        case 41: return (void *)setrpcent;
        case 42: return (void *)getrpcent;
        case 43: return (void *)getrpcent_r;
        case 44: return (void *)endrpcent;
        default: return NULL;
    }
}
static ssize_t netdb_failed_read(void *cookie, char *buffer, size_t capacity) {
    (void)buffer;
    (void)capacity;
    errno = *(int *)cookie;
    return -1;
}

/* An NSS module must be able to retry the same physical record after either
 * the line reader or its database parser exhausts caller-owned storage. */
int netdb_nss_lines(void) {
    char input[] = "\t# x\n \t\nalpha:beta\nbad\nsecond:record\ntail";
    FILE *stream = fmemopen(input, sizeof input - 1, "r");
    CHECK(stream != NULL);
    flockfile(stream);
    char buffer[64];
    off64_t offset = -9;
    CHECK(__nss_readline(stream, buffer, 2, &offset) == ERANGE);
    CHECK(offset == -1 && ftello64(stream) == 0);
    CHECK(__nss_readline(stream, buffer, 8, &offset) == ERANGE);
    CHECK(offset >= 0 && ftello64(stream) == offset);
    off64_t first = offset;
    errno = 711;
    CHECK(__nss_readline(stream, buffer, sizeof buffer, &offset) == 0);
    CHECK(!strcmp(buffer, "alpha:beta\n") && offset == first && errno == 711);
    off64_t after = ftello64(stream);
    CHECK(__nss_parse_line_result(stream, offset, 1) == 0);
    CHECK(ftello64(stream) == after);
    CHECK(__nss_parse_line_result(stream, offset, 0) == EINVAL);
    CHECK(ftello64(stream) == after);
    CHECK(__nss_parse_line_result(stream, offset, -1) == ERANGE);
    CHECK(ftello64(stream) == first);
    CHECK(__nss_readline(stream, buffer, sizeof buffer, &offset) == 0);
    CHECK(!strcmp(buffer, "alpha:beta\n") && offset == first);
    CHECK(__nss_readline(stream, buffer, sizeof buffer, &offset) == 0);
    CHECK(!strcmp(buffer, "bad\n"));
    CHECK(__nss_parse_line_result(stream, offset, 0) == EINVAL);
    CHECK(__nss_readline(stream, buffer, sizeof buffer, &offset) == 0);
    CHECK(!strcmp(buffer, "second:record\n"));
    CHECK(__nss_readline(stream, buffer, sizeof buffer, &offset) == 0);
    CHECK(!strcmp(buffer, "tail"));
    CHECK(__nss_readline(stream, buffer, sizeof buffer, &offset) == ENOENT);
    funlockfile(stream);
    CHECK(fclose(stream) == 0);

    char exact[] = "ab\n";
    stream = fmemopen(exact, sizeof exact - 1, "r");
    CHECK(stream != NULL);
    flockfile(stream);
    CHECK(__nss_readline(stream, buffer, 4, &offset) == ERANGE);
    CHECK(offset == 0 && ftello64(stream) == 0);
    CHECK(__nss_readline(stream, buffer, 5, &offset) == 0);
    CHECK(!strcmp(buffer, "ab\n"));
    CHECK(__nss_parse_line_result(stream, -1, -1) == ESPIPE);
    CHECK(ferror(stream));
    funlockfile(stream);
    CHECK(fclose(stream) == 0);

    /* A callback's ERANGE is an I/O failure, not a request for more record
     * storage. Otherwise the caller could retry this failure indefinitely. */
    const int failures[] = {ERANGE, EIO, EAGAIN};
    for (unsigned i = 0; i < sizeof failures / sizeof failures[0]; ++i) {
        int failure = failures[i];
        cookie_io_functions_t callbacks = {.read = netdb_failed_read};
        stream = fopencookie(&failure, "r", callbacks);
        CHECK(stream != NULL);
        flockfile(stream);
        int expected = failure == ERANGE ? EINVAL : failure;
        CHECK(__nss_readline(stream, buffer, sizeof buffer, &offset) == expected);
        CHECK(errno == expected && offset == -1 && ferror(stream) && !feof(stream));
        funlockfile(stream);
        CHECK(fclose(stream) == 0);
    }
    return 0;
}

/* GNU BZ #34765: older helpers failed to move the NUL when stripping whitespace.
 * Test
 * canonical native output independently so reference scratch bytes cannot
 * hide a missing terminator or require reproducing that historical defect. */
int netdb_nss_whitespace(void) {
    char input[] = "\t# x\n \t\n \v\falpha:beta\n\tsecond:record\ntail";
    FILE *stream = fmemopen(input, sizeof input - 1, "r");
    CHECK(stream != NULL);
    flockfile(stream);
    struct {
        unsigned char before[8];
        char buffer[64];
        unsigned char after[8];
    } storage;
    memset(&storage, 0xA5, sizeof storage);
    off64_t offset = -1;
    CHECK(__nss_readline(stream, storage.buffer, sizeof storage.buffer, &offset) == 0);
    CHECK(!strcmp(storage.buffer, "alpha:beta\n"));
    CHECK(offset == 8);
    off64_t first = offset;
    CHECK(__nss_parse_line_result(stream, first, -1) == ERANGE);
    CHECK(__nss_readline(stream, storage.buffer, sizeof storage.buffer, &offset) == 0);
    CHECK(!strcmp(storage.buffer, "alpha:beta\n") && offset == first);
    CHECK(__nss_readline(stream, storage.buffer, sizeof storage.buffer, &offset) == 0);
    CHECK(!strcmp(storage.buffer, "second:record\n"));
    CHECK(__nss_readline(stream, storage.buffer, sizeof storage.buffer, &offset) == 0);
    CHECK(!strcmp(storage.buffer, "tail"));
    CHECK(__nss_readline(stream, storage.buffer, sizeof storage.buffer, &offset) == ENOENT);
    for (unsigned i = 0; i < 8; ++i)
        CHECK(storage.before[i] == 0xA5 && storage.after[i] == 0xA5);
    funlockfile(stream);
    CHECK(fclose(stream) == 0);
    return 0;
}

void *netdb_line_function(unsigned index) {
    switch (index) {
        case 0: return (void *)__nss_readline;
        case 1: return (void *)__nss_parse_line_result;
        case 2: return (void *)__nss_files_fopen;
        default: return NULL;
    }
}

void *netdb_nss_open_file(const char *path) {
    return __nss_files_fopen(path);
}

int netdb_nss_consume_file(void *pointer) {
    FILE *stream = pointer;
    CHECK(stream != NULL && ftello64(stream) == 0);
    CHECK(__fsetlocking(stream, FSETLOCKING_QUERY) == FSETLOCKING_BYCALLER);
    int fd = fileno(stream);
    CHECK(fd >= 0);
    CHECK((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0);
    CHECK((fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY);
    flockfile(stream);
    char buffer[128];
    off64_t offset = -1;
    CHECK(__nss_readline(stream, buffer, sizeof buffer, &offset) == 0);
    CHECK(offset == 0 && !strcmp(buffer, "192.0.2.10 fl-native-one fl-native-alias\n"));
    CHECK(__nss_parse_line_result(stream, offset, -1) == ERANGE);
    CHECK(__nss_readline(stream, buffer, sizeof buffer, &offset) == 0);
    CHECK(offset == 0 && !strcmp(buffer, "192.0.2.10 fl-native-one fl-native-alias\n"));
    funlockfile(stream);
    CHECK(fclose(stream) == 0);
    return 0;
}

int netdb_nss_open_failure(const char *path, int expected) {
    FILE *stream = __nss_files_fopen(path);
    if (stream != NULL) {
        fclose(stream);
        return __LINE__;
    }
    CHECK(errno == expected);
    return 0;
}

void *netdb_dynamic(const char *name, const char *version) {
    return version ? dlvsym(RTLD_DEFAULT, name, version) : dlsym(RTLD_DEFAULT, name);
}
"#;

fn symbols() -> [(&'static str, *const ()); 45] {
    [
        (
            "__h_errno_location",
            resolv::__h_errno_location as *const (),
        ),
        ("hstrerror", unistd::hstrerror as *const ()),
        ("herror", unistd::herror as *const ()),
        ("gethostbyname", resolv::gethostbyname as *const ()),
        ("gethostbyname2", unistd::gethostbyname2 as *const ()),
        ("gethostbyaddr", resolv::gethostbyaddr as *const ()),
        ("gethostbyname_r", inet::gethostbyname_r as *const ()),
        ("gethostbyname2_r", unistd::gethostbyname2_r as *const ()),
        ("gethostbyaddr_r", inet::gethostbyaddr_r as *const ()),
        ("sethostent", unistd::sethostent as *const ()),
        ("gethostent", unistd::gethostent as *const ()),
        ("gethostent_r", unistd::gethostent_r as *const ()),
        ("endhostent", unistd::endhostent as *const ()),
        ("getnetent", unistd::getnetent as *const ()),
        ("getnetent_r", unistd::getnetent_r as *const ()),
        ("getnetbyname", unistd::getnetbyname as *const ()),
        ("getnetbyname_r", unistd::getnetbyname_r as *const ()),
        ("getnetbyaddr", unistd::getnetbyaddr as *const ()),
        ("getnetbyaddr_r", unistd::getnetbyaddr_r as *const ()),
        ("setnetent", unistd::setnetent as *const ()),
        ("endnetent", unistd::endnetent as *const ()),
        ("getservbyname", resolv::getservbyname as *const ()),
        ("getservbyport", resolv::getservbyport as *const ()),
        ("getservbyname_r", inet::getservbyname_r as *const ()),
        ("getservbyport_r", inet::getservbyport_r as *const ()),
        ("setservent", unistd::setservent as *const ()),
        ("getservent", unistd::getservent as *const ()),
        ("getservent_r", unistd::getservent_r as *const ()),
        ("endservent", unistd::endservent as *const ()),
        ("getprotobyname", resolv::getprotobyname as *const ()),
        ("getprotobynumber", resolv::getprotobynumber as *const ()),
        ("getprotobyname_r", unistd::getprotobyname_r as *const ()),
        (
            "getprotobynumber_r",
            unistd::getprotobynumber_r as *const (),
        ),
        ("setprotoent", unistd::setprotoent as *const ()),
        ("getprotoent", unistd::getprotoent as *const ()),
        ("getprotoent_r", unistd::getprotoent_r as *const ()),
        ("endprotoent", unistd::endprotoent as *const ()),
        ("getrpcbyname", unistd::getrpcbyname as *const ()),
        ("getrpcbynumber", unistd::getrpcbynumber as *const ()),
        ("getrpcbyname_r", unistd::getrpcbyname_r as *const ()),
        ("getrpcbynumber_r", unistd::getrpcbynumber_r as *const ()),
        ("setrpcent", unistd::setrpcent as *const ()),
        ("getrpcent", unistd::getrpcent as *const ()),
        ("getrpcent_r", unistd::getrpcent_r as *const ()),
        ("endrpcent", unistd::endrpcent as *const ()),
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

    fn open(self, path: &Path) -> *mut c_void {
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        let handle = unsafe { (self.open)(name.as_ptr(), libc::RTLD_NOW) };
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
        let address = unsafe { (self.sym)(handle, name.as_ptr()) };
        assert!(!address.is_null(), "symbol {name:?}");
        address
    }

    fn run(self, handle: *mut c_void, name: &CStr) -> c_int {
        let run: Run = unsafe { std::mem::transmute(self.symbol(handle, name)) };
        unsafe { run() }
    }

    fn configure(self, sources: &CStr) {
        type Configure = unsafe extern "C" fn(*const c_char, *const c_char) -> c_int;
        let configure: Configure = if self.native {
            internal::__nss_configure_lookup
        } else {
            unsafe {
                dlsym_oracle::host_fn(
                    c"__nss_configure_lookup",
                    internal::__nss_configure_lookup as *const (),
                )
            }
        };
        for database in [c"hosts", c"networks", c"services", c"protocols", c"rpc"] {
            assert_eq!(unsafe { configure(database.as_ptr(), sources.as_ptr()) }, 0);
        }
    }
}

struct Fixture {
    dir: PathBuf,
    plt: PathBuf,
    got: PathBuf,
}

impl Fixture {
    fn at(dir: PathBuf) -> Self {
        Self {
            plt: dir.join("netdb.so"),
            got: dir.join("netdb-got.so"),
            dir,
        }
    }

    fn new(module: bool) -> Self {
        let fixture = Self::at(std::env::temp_dir().join(format!(
            "frankenlibc-netdb-runtime-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        )));
        std::fs::create_dir(&fixture.dir).unwrap();
        std::fs::write(fixture.dir.join("hosts"), HOSTS).unwrap();
        std::fs::write(fixture.dir.join("networks"), NETWORKS).unwrap();
        std::fs::write(
            fixture.dir.join("nsswitch.conf"),
            "hosts: files [NOTFOUND=return]\nnetworks: files [NOTFOUND=return]\n",
        )
        .unwrap();
        let source = fixture.dir.join("netdb.c");
        std::fs::write(&source, SOURCE).unwrap();
        for (path, flags) in [(&fixture.plt, &[][..]), (&fixture.got, &["-fno-plt"][..])] {
            compile(&source, path, flags, true);
            let object = ElfLoader::new(0)
                .parse(&std::fs::read(path).unwrap())
                .unwrap();
            assert!(
                object.needed_libraries.is_empty(),
                "client must not import a host runtime"
            );
            for (name, _) in symbols() {
                assert!(
                    object
                        .dynsym
                        .iter()
                        .any(|symbol| object.symbol_name(symbol) == Some(name)),
                    "missing import {name}"
                );
            }
        }
        if module {
            let source = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/integration/fixture_nss_module_lib.c");
            compile(
                &source,
                &fixture.dir.join("libnss_fltest.so.2"),
                &["-DSERVICE=fltest"],
                false,
            );
        }
        fixture
    }
}

fn compile(source: &Path, output: &Path, flags: &[&str], native_client: bool) {
    let mut command = Command::new("gcc");
    command.args([
        "-shared",
        "-fPIC",
        "-O2",
        "-fno-builtin",
        "-Wl,--hash-style=both",
    ]);
    if native_client {
        command.arg("-nostdlib");
    }
    let output = command
        .args(flags)
        .arg(source)
        .arg("-o")
        .arg(output)
        .output()
        .expect("gcc is required");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn isolated(name: &str, native_only: bool, module: bool, scenario: fn(Api, &Fixture)) {
    if let Ok(mode) = std::env::var("FRANKENLIBC_NETDB_CHILD") {
        assert!(matches!(mode.as_str(), "host" | "native"));
        let fixture = Fixture::at(
            std::env::var_os("FRANKENLIBC_NETDB_FIXTURE")
                .unwrap()
                .into(),
        );
        scenario(Api::new(mode == "native"), &fixture);
        return;
    }
    let fixture = Fixture::new(module);
    let modes: &[&str] = if native_only {
        &["native"]
    } else {
        &["host", "native"]
    };
    for mode in modes {
        let mut libraries = vec![fixture.dir.clone()];
        if let Some(previous) = std::env::var_os("LD_LIBRARY_PATH") {
            libraries.extend(std::env::split_paths(&previous));
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env("FRANKENLIBC_NETDB_CHILD", mode)
            .env("FRANKENLIBC_NETDB_FIXTURE", &fixture.dir)
            .env("FRANKENLIBC_HOSTS_PATH", fixture.dir.join("hosts"))
            .env("FRANKENLIBC_NETWORKS_PATH", fixture.dir.join("networks"))
            .env(
                "FRANKENLIBC_NSSWITCH_CONF",
                fixture.dir.join("nsswitch.conf"),
            )
            .env("LD_LIBRARY_PATH", std::env::join_paths(libraries).unwrap())
            .env("FLTEST_STATUS", "")
            .env("FLTEST_HOST_ENUM", "")
            .env("FLTEST_NETWORK_ENUM", "")
            .env("FLTEST_SERVICE_ENUM", "")
            .env("FLTEST_PROTOCOL_ENUM", "")
            .env("FLTEST_RPC_ENUM", "")
            .env_remove("FLTEST_SERVICE_REENTER")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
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
                assert!(
                    String::from_utf8_lossy(&output.stdout)
                        .contains("test result: ok. 1 passed; 0 failed;"),
                    "{name}: {mode}: child did not execute its scenario:\n{}",
                    String::from_utf8_lossy(&output.stdout)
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

fn assert_providers(api: Api, handle: *mut c_void) {
    let imported: Function = unsafe { std::mem::transmute(api.symbol(handle, c"netdb_function")) };
    for (index, (name, expected)) in symbols().into_iter().enumerate() {
        let actual = unsafe { imported(index as u32) };
        assert!(!actual.is_null(), "missing runtime {name}");
        if api.native {
            assert_eq!(actual as usize, expected as usize, "wrong provider: {name}");
        } else {
            let name = CString::new(name).unwrap();
            let host = unsafe { dlsym_oracle::host_addr(&name, expected) };
            assert_eq!(actual, host, "wrong provider: {name:?}");
        }
    }
}

#[test]
fn native_netdb_files_and_source_policies_work_through_plt_and_got() {
    isolated(
        "native_netdb_files_and_source_policies_work_through_plt_and_got",
        true,
        false,
        |api, fixture| {
            for path in [&fixture.plt, &fixture.got] {
                let handle = api.open(path);
                assert_providers(api, handle);
                assert_eq!(api.run(handle, c"netdb_files"), 0);
                assert_eq!(api.run(handle, c"netdb_errors"), 0);
                api.configure(c"frankenlibc_missing_native_netdb [UNAVAIL=return] files");
                assert_eq!(api.run(handle, c"netdb_sources_block_files"), 0);
                api.configure(c"files");
                api.close(handle);
            }
        },
    );
}

#[test]
fn native_netdb_provider_versions_and_error_messages_match_gnu() {
    isolated(
        "native_netdb_provider_versions_and_error_messages_match_gnu",
        false,
        false,
        |api, fixture| {
            let handle = api.open(&fixture.plt);
            assert_providers(api, handle);
            let imported: Function =
                unsafe { std::mem::transmute(api.symbol(handle, c"netdb_function")) };
            let dynamic: Dynamic =
                unsafe { std::mem::transmute(api.symbol(handle, c"netdb_dynamic")) };
            for (index, (name, _)) in symbols().into_iter().enumerate() {
                let name = CString::new(name).unwrap();
                let expected = unsafe { imported(index as u32) };
                for version in [std::ptr::null(), c"GLIBC_2.2.5".as_ptr()] {
                    assert_eq!(unsafe { dynamic(name.as_ptr(), version) }, expected);
                }
                for version in [
                    c"GLIBC_2.34",
                    c"GLIBC_PRIVATE",
                    c"FRANKENLIBC_NO_SUCH_VERSION",
                ] {
                    assert!(
                        unsafe { dynamic(name.as_ptr(), version.as_ptr()) }.is_null(),
                        "unsupported version: {name:?}: {version:?}"
                    );
                }
            }
            assert_eq!(api.run(handle, c"netdb_errors"), 0);
            api.close(handle);
        },
    );
}

#[test]
fn native_nss_line_protocol_preserves_owned_providers_and_retry_offsets() {
    isolated(
        "native_nss_line_protocol_preserves_owned_providers_and_retry_offsets",
        false,
        false,
        |api, fixture| {
            for path in [&fixture.plt, &fixture.got] {
                let handle = api.open(path);
                let imported: Function =
                    unsafe { std::mem::transmute(api.symbol(handle, c"netdb_line_function")) };
                let dynamic: Dynamic =
                    unsafe { std::mem::transmute(api.symbol(handle, c"netdb_dynamic")) };
                for (index, (name, owned)) in [
                    (c"__nss_readline", unistd::__nss_readline as *const ()),
                    (
                        c"__nss_parse_line_result",
                        unistd::__nss_parse_line_result as *const (),
                    ),
                ]
                .into_iter()
                .enumerate()
                {
                    let actual = unsafe { imported(index as u32) };
                    let expected = if api.native {
                        owned as *mut c_void
                    } else {
                        unsafe { dlsym_oracle::host_addr(name, owned) }
                    };
                    assert_eq!(actual, expected, "wrong NSS helper provider: {name:?}");
                    for version in [std::ptr::null(), c"GLIBC_PRIVATE".as_ptr()] {
                        assert_eq!(unsafe { dynamic(name.as_ptr(), version) }, expected);
                    }
                    for version in [
                        c"GLIBC_2.2.5",
                        c"GLIBC_2.34",
                        c"FRANKENLIBC_NO_SUCH_VERSION",
                    ] {
                        assert!(
                            unsafe { dynamic(name.as_ptr(), version.as_ptr()) }.is_null(),
                            "unsupported NSS helper version: {name:?}: {version:?}"
                        );
                    }
                }
                assert_eq!(api.run(handle, c"netdb_nss_lines"), 0);
                if api.native {
                    assert_eq!(api.run(handle, c"netdb_nss_whitespace"), 0);
                }
                api.close(handle);
            }
        },
    );
}

#[test]
fn native_nss_file_open_preserves_ownership_modes_and_seekability() {
    isolated(
        "native_nss_file_open_preserves_ownership_modes_and_seekability",
        false,
        false,
        |api, fixture| {
            type FileOpen = unsafe extern "C" fn(*const c_char) -> *mut c_void;
            type FileConsume = unsafe extern "C" fn(*mut c_void) -> c_int;
            type FileFailure = unsafe extern "C" fn(*const c_char, c_int) -> c_int;
            let hosts = CString::new(fixture.dir.join("hosts").as_os_str().as_bytes()).unwrap();
            let missing =
                CString::new(fixture.dir.join("missing-nss-file").as_os_str().as_bytes()).unwrap();
            for path in [&fixture.plt, &fixture.got] {
                let handle = api.open(path);
                let imported: Function =
                    unsafe { std::mem::transmute(api.symbol(handle, c"netdb_line_function")) };
                let dynamic: Dynamic =
                    unsafe { std::mem::transmute(api.symbol(handle, c"netdb_dynamic")) };
                let provider = unsafe { imported(2) };
                let host_provider = unsafe {
                    dlsym_oracle::host_addr(
                        c"__nss_files_fopen",
                        unistd::__nss_files_fopen as *const (),
                    )
                };
                if api.native {
                    assert_ne!(provider, host_provider, "native NSS must open its own FILE");
                } else {
                    assert_eq!(provider, host_provider);
                }
                for version in [std::ptr::null(), c"GLIBC_PRIVATE".as_ptr()] {
                    assert_eq!(
                        unsafe { dynamic(c"__nss_files_fopen".as_ptr(), version) },
                        provider
                    );
                }
                for version in [c"GLIBC_2.2.5", c"FRANKENLIBC_NO_SUCH_VERSION"] {
                    assert!(
                        unsafe { dynamic(c"__nss_files_fopen".as_ptr(), version.as_ptr()) }
                            .is_null()
                    );
                }
                let open: FileOpen =
                    unsafe { std::mem::transmute(api.symbol(handle, c"netdb_nss_open_file")) };
                let consume: FileConsume =
                    unsafe { std::mem::transmute(api.symbol(handle, c"netdb_nss_consume_file")) };
                let fail: FileFailure =
                    unsafe { std::mem::transmute(api.symbol(handle, c"netdb_nss_open_failure")) };
                let stream = unsafe { open(hosts.as_ptr()) };
                assert!(!stream.is_null());
                assert_eq!(
                    frankenlibc_abi::io_internal_abi::verify_native_file(stream).is_some(),
                    api.native,
                    "the stream must belong to its selected runtime"
                );
                assert_eq!(unsafe { consume(stream) }, 0);
                assert!(frankenlibc_abi::io_internal_abi::verify_native_file(stream).is_none());
                assert_eq!(unsafe { fail(missing.as_ptr(), libc::ENOENT) }, 0);

                let mut fds = [-1; 2];
                assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
                let mut reader: std::fs::File =
                    unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fds[0]) };
                let mut writer: std::fs::File =
                    unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fds[1]) };
                writer.write_all(b"pipe\n").unwrap();
                drop(writer);
                let pipe_path = CString::new(format!("/proc/self/fd/{}", fds[0])).unwrap();
                assert_eq!(unsafe { fail(pipe_path.as_ptr(), libc::ESPIPE) }, 0);
                let mut untouched = Vec::new();
                reader.read_to_end(&mut untouched).unwrap();
                assert_eq!(untouched, b"pipe\n", "failed opener must not consume input");
                api.close(handle);
            }
        },
    );
}

#[test]
fn native_netdb_error_cells_and_cursors_cross_dso_boundaries() {
    isolated(
        "native_netdb_error_cells_and_cursors_cross_dso_boundaries",
        true,
        false,
        |api, fixture| unsafe {
            let first = api.open(&fixture.plt);
            let second = api.open(&fixture.got);
            assert_providers(api, first);
            assert_providers(api, second);
            type Cell = unsafe extern "C" fn() -> *mut c_int;
            type SetError = unsafe extern "C" fn(c_int) -> c_int;
            type Void = unsafe extern "C" fn();
            type NextHost = unsafe extern "C" fn() -> *const c_char;
            type NextNetwork = unsafe extern "C" fn() -> u32;
            type NetworkNumber = unsafe extern "C" fn(*const c_void) -> u32;
            let first_cell: Cell = std::mem::transmute(api.symbol(first, c"netdb_error_cell"));
            let second_cell: Cell = std::mem::transmute(api.symbol(second, c"netdb_error_cell"));
            let first_error: SetError = std::mem::transmute(api.symbol(first, c"netdb_set_error"));
            let second_error: SetError =
                std::mem::transmute(api.symbol(second, c"netdb_set_error"));
            let caller_cell = resolv::__h_errno_location();
            assert_eq!(first_cell(), caller_cell);
            assert_eq!(second_cell(), caller_cell);
            *caller_cell = 1337;
            assert_eq!(first_error(711), 1337);
            assert_eq!(*caller_cell, 711);
            assert_eq!(second_error(619), 711);
            assert_eq!(*caller_cell, 619);

            let reset: Void = std::mem::transmute(api.symbol(second, c"netdb_reset"));
            let end: Void = std::mem::transmute(api.symbol(second, c"netdb_end"));
            let first_host: NextHost = std::mem::transmute(api.symbol(first, c"netdb_next_host"));
            let second_host: NextHost = std::mem::transmute(api.symbol(second, c"netdb_next_host"));
            let first_net: NextNetwork =
                std::mem::transmute(api.symbol(first, c"netdb_next_network"));
            let second_net: NextNetwork =
                std::mem::transmute(api.symbol(second, c"netdb_next_network"));
            let number: NetworkNumber =
                std::mem::transmute(api.symbol(first, c"netdb_network_number"));
            reset();
            let entry = unistd::gethostent().cast::<libc::hostent>();
            assert!(!entry.is_null());
            assert_eq!(CStr::from_ptr((*entry).h_name), c"fl-native-one");
            let name = first_host();
            assert!(!name.is_null());
            assert_eq!(CStr::from_ptr(name), c"fl-native-two");
            assert!(second_host().is_null());
            let entry = unistd::getnetent();
            assert!(!entry.is_null());
            assert_eq!(number(entry), 0xc0000200);
            assert_eq!(first_net(), 0xc6336400);
            assert_eq!(second_net(), 0xc6120000);
            assert_eq!(first_net(), u32::MAX);
            reset();
            let name = second_host();
            assert!(!name.is_null());
            assert_eq!(CStr::from_ptr(name), c"fl-native-one");
            assert_eq!(second_net(), 0xc0000200);
            end();
            api.close(first);
            api.close(second);
        },
    );
}

#[test]
fn native_netdb_selected_nss_module_matches_gnu() {
    isolated(
        "native_netdb_selected_nss_module_matches_gnu",
        false,
        true,
        |api, fixture| {
            for path in [&fixture.plt, &fixture.got] {
                let handle = api.open(path);
                assert_providers(api, handle);
                api.configure(c"fltest");
                assert_eq!(api.run(handle, c"netdb_module"), 0);
                let calls: HostCalls =
                    unsafe { std::mem::transmute(api.symbol(handle, c"netdb_module_host_calls")) };
                for (sources, capacity, result, found, error) in [
                    (c"fltest [TRYAGAIN=return] files", 1024, libc::EAGAIN, 0, 2),
                    (c"fltest [TRYAGAIN=continue] files", 1024, 0, 0, 1),
                    (c"fltest [SUCCESS=continue] files", 8192, 0, 0, 1),
                    (
                        c"fltest [SUCCESS=continue] frankenlibc_missing_netdb_provider",
                        8192,
                        0,
                        1,
                        0,
                    ),
                    (
                        c"fltest frankenlibc_missing_netdb_provider",
                        1024,
                        libc::EAGAIN,
                        0,
                        2,
                    ),
                    (
                        c"frankenlibc_missing_netdb_provider [UNAVAIL=return] fltest",
                        8192,
                        619,
                        0,
                        -1,
                    ),
                ] {
                    api.configure(sources);
                    assert_eq!(
                        unsafe { calls(capacity, result, found, error) },
                        0,
                        "source transition {sources:?}"
                    );
                }
                api.close(handle);
            }
        },
    );
}

#[test]
fn native_netdb_services_protocols_rpc_share_selected_sources() {
    isolated(
        "native_netdb_services_protocols_rpc_share_selected_sources",
        false,
        true,
        |api, fixture| {
            for path in [&fixture.plt, &fixture.got] {
                let handle = api.open(path);
                assert_providers(api, handle);
                api.configure(c"fltest");
                assert_eq!(api.run(handle, c"netdb_databases_module"), 0);
                type Policy = unsafe extern "C" fn(c_int) -> c_int;
                let policy: Policy =
                    unsafe { std::mem::transmute(api.symbol(handle, c"netdb_databases_policy")) };
                for (sources, found) in [
                    (
                        c"frankenlibc_missing_netdb_provider [UNAVAIL=return] fltest",
                        0,
                    ),
                    (
                        c"frankenlibc_missing_netdb_provider [UNAVAIL=continue] fltest",
                        1,
                    ),
                ] {
                    api.configure(sources);
                    assert_eq!(unsafe { policy(found) }, 0, "source transition {sources:?}");
                }
                api.close(handle);
            }
        },
    );
}

const DNS_SOURCE: &str = r#"#define _GNU_SOURCE
#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <resolv.h>
#include <netdb.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <dlfcn.h>

#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)

void *dns_function(unsigned index) {
    void *functions[] = {
        (void *)__res_state, (void *)res_init, (void *)res_ninit,
        (void *)res_nclose, (void *)res_close,
        (void *)res_mkquery, (void *)res_query, (void *)res_querydomain,
        (void *)res_search, (void *)res_send, (void *)res_nmkquery,
        (void *)res_nquery, (void *)res_nquerydomain, (void *)res_nsearch,
        (void *)res_nsend, (void *)dn_comp, (void *)dn_expand, (void *)dn_skipname,
        (void *)ns_initparse, (void *)ns_parserr, (void *)ns_skiprr,
        (void *)ns_msg_getflag, (void *)ns_get16, (void *)ns_get32,
        (void *)ns_put16, (void *)ns_put32
    };
    if (index >= sizeof functions / sizeof functions[0]) return NULL;
    return functions[index];
}

void *dns_dynamic(const char *name, const char *version) {
    return version ? dlvsym(RTLD_DEFAULT, name, version)
                   : dlsym(RTLD_DEFAULT, name);
}

void *dns_state(void) { return __res_state(); }

int dns_wire(void) {
    const char *name = "probe.native.invalid";
    unsigned char encoded[256], query[512], bytes[6];
    char expanded[256];
    int length = dn_comp(name, encoded, sizeof encoded, NULL, NULL);
    CHECK(length > 0);
    CHECK(dn_skipname(encoded, encoded + length) == length);
    CHECK(dn_expand(encoded, encoded + length, encoded,
                    expanded, sizeof expanded) == length);
    CHECK(strcmp(expanded, name) == 0);
    ns_put16(0xabcdU, bytes);
    ns_put32(0x89abcdefUL, bytes + 2);
    CHECK(memcmp(bytes, "\xab\xcd\x89\xab\xcd\xef", sizeof bytes) == 0);
    CHECK(ns_get16(bytes) == 0xabcdU);
    CHECK(ns_get32(bytes + 2) == 0x89abcdefUL);

    struct __res_state state = {0};
    CHECK(res_ninit(&state) == 0);
    int query_length = res_nmkquery(&state, ns_o_query, name, ns_c_in, ns_t_a,
                                    NULL, 0, NULL, query, sizeof query);
    res_nclose(&state);
    CHECK(query_length > NS_HFIXEDSZ);
    ns_msg message;
    ns_rr record;
    CHECK(ns_initparse(query, query_length, &message) == 0);
    CHECK(ns_msg_count(message, ns_s_qd) == 1);
    CHECK(ns_msg_getflag(message, ns_f_qr) == 0);
    CHECK(ns_skiprr(query + NS_HFIXEDSZ, query + query_length, ns_s_qd, 1)
          == query_length - NS_HFIXEDSZ);
    CHECK(ns_parserr(&message, ns_s_qd, 0, &record) == 0);
    CHECK(strcmp(ns_rr_name(record), name) == 0);
    CHECK(ns_rr_type(record) == ns_t_a && ns_rr_class(record) == ns_c_in);
    errno = 0;
    CHECK(ns_initparse(query, NS_HFIXEDSZ - 1, &message) == -1 && errno == EMSGSIZE);
    errno = 0;
    CHECK(dn_expand(encoded, encoded + length, encoded, expanded, 1) == -1
          && errno == EMSGSIZE);
    return 0;
}

int dns_exchange(unsigned short port, int operation, int transport) {
    CHECK(operation >= 0 && operation <= 8);
    CHECK(transport >= 0 && transport <= 2);
    struct __res_state owned = {0};
    int global = operation & 1;
    res_state state = global ? __res_state() : &owned;
    CHECK(state != NULL);
    if (global) {
        CHECK(res_init() == 0);
    } else {
        CHECK(res_ninit(state) == 0);
    }
    res_nclose(state);
    memset(state, 0, sizeof *state);
    state->retrans = 1;
    state->retry = 1;
    state->options = RES_INIT | RES_RECURSE | RES_DEFNAMES | RES_DNSRCH;
    if (transport == 1) state->options |= RES_USEVC;
    state->_vcsock = -1;
    for (int index = 0; index < MAXNS; ++index)
        state->_u._ext.nssocks[index] = -1;
    state->nscount = 1;
    state->nsaddr_list[0].sin_family = AF_INET;
    state->nsaddr_list[0].sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    state->nsaddr_list[0].sin_port = htons(port);
    state->ndots = 1;
    char domain[] = "native.invalid";
    state->dnsrch[0] = domain;
    const char *label = operation == 8 ? "missing"
                      : transport == 2 ? "fallback" : "probe";
    const char *name = operation == 8 ? "missing.native.invalid"
                     : transport == 2 ? "fallback.native.invalid"
                     : "probe.native.invalid";
    unsigned char query[512], answer[1024];
    int length, result;
    switch (operation) {
    case 0:
        result = res_nquery(state, name, ns_c_in, ns_t_a, answer, sizeof answer);
        break;
    case 1:
        result = res_query(name, ns_c_in, ns_t_a, answer, sizeof answer);
        break;
    case 2:
        result = res_nquerydomain(state, label, domain, ns_c_in, ns_t_a,
                                 answer, sizeof answer);
        break;
    case 3:
        result = res_querydomain(label, domain, ns_c_in, ns_t_a, answer, sizeof answer);
        break;
    case 4:
        result = res_nsearch(state, label, ns_c_in, ns_t_a, answer, sizeof answer);
        break;
    case 5:
        result = res_search(label, ns_c_in, ns_t_a, answer, sizeof answer);
        break;
    case 6:
        length = res_nmkquery(state, ns_o_query, name, ns_c_in, ns_t_a,
                             NULL, 0, NULL, query, sizeof query);
        CHECK(length > NS_HFIXEDSZ);
        result = res_nsend(state, query, length, answer, sizeof answer);
        break;
    case 7:
        length = res_mkquery(ns_o_query, name, ns_c_in, ns_t_a,
                            NULL, 0, NULL, query, sizeof query);
        CHECK(length > NS_HFIXEDSZ);
        result = res_send(query, length, answer, sizeof answer);
        break;
    default:
        result = res_nquery(state, name, ns_c_in, ns_t_a, answer, sizeof answer);
        break;
    }
    int error = state->res_h_errno;
    res_nclose(state);
    if (global) res_close();
    if (operation == 8) {
        CHECK(result == -1 && error == HOST_NOT_FOUND);
        return 0;
    }

    CHECK(result > NS_HFIXEDSZ);
    ns_msg message;
    ns_rr record;
    CHECK(ns_initparse(answer, result, &message) == 0);
    CHECK(ns_msg_getflag(message, ns_f_qr) == 1);
    CHECK(ns_msg_getflag(message, ns_f_tc) == 0);
    CHECK(ns_msg_count(message, ns_s_an) == 1);
    CHECK(ns_parserr(&message, ns_s_an, 0, &record) == 0);
    CHECK(strcmp(ns_rr_name(record), name) == 0);
    CHECK(ns_rr_type(record) == ns_t_a && ns_rr_class(record) == ns_c_in);
    CHECK(ns_rr_ttl(record) == 60 && ns_rr_rdlen(record) == 4);
    CHECK(memcmp(ns_rr_rdata(record), "\xc6\x33\x64\x07", 4) == 0);
    return 0;
}
"#;

fn dns_symbols() -> [(&'static str, &'static str, *const ()); 26] {
    [
        (
            "__res_state",
            "GLIBC_2.2.5",
            internal::__res_state as *const (),
        ),
        (
            "__res_init",
            "GLIBC_2.2.5",
            internal::__res_init as *const (),
        ),
        (
            "__res_ninit",
            "GLIBC_2.2.5",
            internal::__res_ninit as *const (),
        ),
        (
            "__res_nclose",
            "GLIBC_2.2.5",
            internal::__res_nclose as *const (),
        ),
        (
            "__res_close",
            "GLIBC_2.2.5",
            resolv::__res_close as *const (),
        ),
        (
            "res_mkquery",
            "GLIBC_2.34",
            internal::res_mkquery as *const (),
        ),
        ("res_query", "GLIBC_2.34", unistd::res_query as *const ()),
        (
            "res_querydomain",
            "GLIBC_2.34",
            internal::res_querydomain as *const (),
        ),
        ("res_search", "GLIBC_2.34", unistd::res_search as *const ()),
        ("res_send", "GLIBC_2.34", internal::res_send as *const ()),
        (
            "res_nmkquery",
            "GLIBC_2.34",
            internal::res_nmkquery as *const (),
        ),
        (
            "res_nquery",
            "GLIBC_2.34",
            internal::res_nquery as *const (),
        ),
        (
            "res_nquerydomain",
            "GLIBC_2.34",
            internal::res_nquerydomain as *const (),
        ),
        (
            "res_nsearch",
            "GLIBC_2.34",
            internal::res_nsearch as *const (),
        ),
        ("res_nsend", "GLIBC_2.34", internal::res_nsend as *const ()),
        ("dn_comp", "GLIBC_2.34", unistd::dn_comp as *const ()),
        ("dn_expand", "GLIBC_2.34", unistd::dn_expand as *const ()),
        (
            "dn_skipname",
            "GLIBC_2.34",
            unistd::dn_skipname as *const (),
        ),
        (
            "ns_initparse",
            "GLIBC_2.9",
            resolv::ns_initparse as *const (),
        ),
        ("ns_parserr", "GLIBC_2.9", resolv::ns_parserr as *const ()),
        ("ns_skiprr", "GLIBC_2.9", resolv::ns_skiprr as *const ()),
        (
            "ns_msg_getflag",
            "GLIBC_2.9",
            resolv::ns_msg_getflag as *const (),
        ),
        ("ns_get16", "GLIBC_2.9", resolv::ns_get16 as *const ()),
        ("ns_get32", "GLIBC_2.9", resolv::ns_get32 as *const ()),
        ("ns_put16", "GLIBC_2.9", resolv::ns_put16 as *const ()),
        ("ns_put32", "GLIBC_2.9", resolv::ns_put32 as *const ()),
    ]
}

fn dns_reply(query: &[u8], tcp: bool) -> Vec<u8> {
    assert!(query.len() >= 12, "complete DNS query header");
    assert_eq!(&query[4..6], &[0, 1], "one DNS question");
    let mut cursor = 12;
    let mut labels = Vec::new();
    loop {
        assert!(cursor < query.len(), "bounded DNS label");
        let length = query[cursor] as usize;
        cursor += 1;
        if length == 0 {
            break;
        }
        assert!(length <= 63 && cursor + length <= query.len());
        labels.push(&query[cursor..cursor + length]);
        cursor += length;
    }
    assert_eq!(labels.len(), 3);
    assert!(labels[0] == b"probe" || labels[0] == b"fallback" || labels[0] == b"missing");
    assert_eq!(labels[1], b"native");
    assert_eq!(labels[2], b"invalid");
    assert_eq!(query.len(), cursor + 4);
    assert_eq!(&query[cursor..], &[0, 1, 0, 1], "A/IN question");
    let missing = labels[0] == b"missing";
    let truncated = labels[0] == b"fallback" && !tcp;
    let flags: u16 = if missing {
        0x8183
    } else if truncated {
        0x8380
    } else {
        0x8180
    };
    let mut response = query.to_vec();
    response[2..4].copy_from_slice(&flags.to_be_bytes());
    response[6..12].fill(0);
    if !missing && !truncated {
        response[7] = 1;
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 7]);
    }
    response
}

struct LoopbackDns {
    port: u16,
    stop: Arc<AtomicBool>,
    udp_count: Arc<AtomicUsize>,
    tcp_count: Arc<AtomicUsize>,
    workers: Vec<std::thread::JoinHandle<()>>,
}

impl LoopbackDns {
    fn new() -> Self {
        let tcp = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = tcp.local_addr().unwrap().port();
        let udp = UdpSocket::bind(("127.0.0.1", port)).unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        tcp.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let udp_count = Arc::new(AtomicUsize::new(0));
        let tcp_count = Arc::new(AtomicUsize::new(0));
        let udp_worker = {
            let stop = stop.clone();
            let count = udp_count.clone();
            std::thread::spawn(move || {
                let mut buffer = [0; 4096];
                while !stop.load(Ordering::Relaxed) {
                    match udp.recv_from(&mut buffer) {
                        Ok((length, sender)) => {
                            let reply = dns_reply(&buffer[..length], false);
                            count.fetch_add(1, Ordering::Relaxed);
                            udp.send_to(&reply, sender).unwrap();
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) => {}
                        Err(error) => panic!("UDP fixture: {error}"),
                    }
                }
            })
        };
        let tcp_worker = {
            let stop = stop.clone();
            let count = tcp_count.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match tcp.accept() {
                        Ok((mut stream, _)) => {
                            stream
                                .set_read_timeout(Some(Duration::from_secs(2)))
                                .unwrap();
                            stream
                                .set_write_timeout(Some(Duration::from_secs(2)))
                                .unwrap();
                            let mut prefix = [0; 2];
                            stream.read_exact(&mut prefix).unwrap();
                            let length = usize::from(u16::from_be_bytes(prefix));
                            assert!((12..=4096).contains(&length));
                            let mut query = vec![0; length];
                            stream.read_exact(&mut query).unwrap();
                            let reply = dns_reply(&query, true);
                            count.fetch_add(1, Ordering::Relaxed);
                            stream
                                .write_all(&(reply.len() as u16).to_be_bytes())
                                .unwrap();
                            stream.write_all(&reply[..7]).unwrap();
                            stream.write_all(&reply[7..]).unwrap();
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(error) => panic!("TCP fixture: {error}"),
                    }
                }
            })
        };
        Self {
            port,
            stop,
            udp_count,
            tcp_count,
            workers: vec![udp_worker, tcp_worker],
        }
    }
}

impl Drop for LoopbackDns {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for worker in self.workers.drain(..) {
            if let Err(panic) = worker.join() {
                if !std::thread::panicking() {
                    std::panic::resume_unwind(panic);
                }
            }
        }
    }
}

#[test]
fn native_dns_clients_parse_packets_and_query_owned_state() {
    const TEST: &str = "native_dns_clients_parse_packets_and_query_owned_state";
    if let Ok(mode) = std::env::var("FRANKENLIBC_NATIVE_DNS_CHILD") {
        assert!(matches!(mode.as_str(), "gnu" | "native"));
        let api = Api::new(mode == "native");
        let directory =
            PathBuf::from(std::env::var_os("FRANKENLIBC_NATIVE_DNS_DIRECTORY").unwrap());
        let server = LoopbackDns::new();
        unsafe {
            // GNU's packet parser symbols live in libresolv. A native child
            // loads no host resolver; every import must bind to this runtime.
            let oracle = if api.native {
                std::ptr::null_mut()
            } else {
                let handle = (api.open)(
                    c"libresolv.so.2".as_ptr(),
                    libc::RTLD_NOW | libc::RTLD_GLOBAL,
                );
                assert!(!handle.is_null(), "GNU resolver oracle unavailable");
                handle
            };
            for name in ["dns-plt.so", "dns-got.so"] {
                let handle = api.open(&directory.join(name));
                let imported: Function = std::mem::transmute(api.symbol(handle, c"dns_function"));
                let dynamic: Dynamic = std::mem::transmute(api.symbol(handle, c"dns_dynamic"));
                for (index, (symbol, version, candidate)) in dns_symbols().into_iter().enumerate() {
                    let symbol = CString::new(symbol).unwrap();
                    let expected = if api.native {
                        candidate.cast_mut().cast::<c_void>()
                    } else {
                        let reference = (api.sym)(oracle, symbol.as_ptr());
                        assert!(!reference.is_null(), "GNU symbol {symbol:?}");
                        assert_ne!(reference as *const (), candidate, "collapsed GNU oracle");
                        reference
                    };
                    assert_eq!(imported(index as u32), expected, "provider {symbol:?}");
                    assert_eq!(
                        dynamic(symbol.as_ptr(), std::ptr::null()),
                        expected,
                        "unversioned {symbol:?}"
                    );
                    let requested = CString::new(version).unwrap();
                    assert_eq!(
                        dynamic(symbol.as_ptr(), requested.as_ptr()),
                        expected,
                        "versioned {symbol:?}"
                    );
                    for rejected in [
                        "GLIBC_2.2.5",
                        "GLIBC_2.9",
                        "GLIBC_2.34",
                        "GLIBC_PRIVATE",
                        "FAKE",
                    ] {
                        if rejected != version {
                            let rejected = CString::new(rejected).unwrap();
                            assert!(
                                dynamic(symbol.as_ptr(), rejected.as_ptr()).is_null(),
                                "{symbol:?} accepted wrong version {rejected:?}"
                            );
                        }
                    }
                }
                type State = unsafe extern "C" fn() -> *mut c_void;
                let state: State = std::mem::transmute(api.symbol(handle, c"dns_state"));
                let expected = if api.native {
                    internal::__res_state()
                } else {
                    let address = (api.sym)(oracle, c"__res_state".as_ptr());
                    assert!(!address.is_null());
                    let state: State = std::mem::transmute(address);
                    state()
                };
                assert_eq!(state(), expected, "public resolver state owner");
                assert_eq!(
                    api.run(handle, c"dns_wire"),
                    0,
                    "{mode}: {name}: wire helpers"
                );
                type Exchange = unsafe extern "C" fn(u16, c_int, c_int) -> c_int;
                let exchange: Exchange = std::mem::transmute(api.symbol(handle, c"dns_exchange"));
                for transport in 0..3 {
                    for operation in 0..8 {
                        assert_eq!(
                            exchange(server.port, operation, transport),
                            0,
                            "{mode}: {name}: operation {operation}, transport {transport}"
                        );
                    }
                }
                assert_eq!(exchange(server.port, 8, 0), 0, "{mode}: {name}: NXDOMAIN");
                api.close(handle);
            }
            assert_eq!(server.udp_count.load(Ordering::Relaxed), 34);
            assert_eq!(server.tcp_count.load(Ordering::Relaxed), 32);
            if !oracle.is_null() {
                api.close(oracle);
            }
        }
        return;
    }

    let directory = std::env::temp_dir().join(format!(
        "frankenlibc-native-dns-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let source = directory.join("dns.c");
    std::fs::write(&source, DNS_SOURCE).unwrap();
    for (name, flags) in [("dns-plt.so", &[][..]), ("dns-got.so", &["-fno-plt"][..])] {
        let path = directory.join(name);
        compile(&source, &path, flags, true);
        let object = ElfLoader::new(0)
            .parse(&std::fs::read(&path).unwrap())
            .unwrap();
        assert!(
            object.needed_libraries.is_empty(),
            "no imported host runtime"
        );
        for (symbol, _, _) in dns_symbols() {
            assert!(
                object
                    .dynsym
                    .iter()
                    .any(|entry| object.symbol_name(entry) == Some(symbol)),
                "{name}: missing import {symbol}"
            );
        }
    }
    for (mode, policy) in [
        ("gnu", "strict"),
        ("native", "strict"),
        ("native", "hardened"),
    ] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .env("FRANKENLIBC_NATIVE_DNS_CHILD", mode)
            .env("FRANKENLIBC_NATIVE_DNS_DIRECTORY", &directory)
            .env("FRANKENLIBC_MODE", policy)
            .env_remove("HOSTALIASES")
            .env_remove("LOCALDOMAIN")
            .env_remove("RES_OPTIONS")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let start = Instant::now();
        loop {
            if child.try_wait().unwrap().is_some() {
                let output = child.wait_with_output().unwrap();
                assert!(
                    output.status.success(),
                    "{mode}/{policy}: {}\nstdout:\n{}\nstderr:\n{}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                assert!(
                    String::from_utf8_lossy(&output.stdout)
                        .contains("test result: ok. 1 passed; 0 failed;"),
                    "{mode}/{policy}: no executed child scenario"
                );
                break;
            }
            if start.elapsed() > Duration::from_secs(30) {
                child.kill().unwrap();
                let _ = child.wait_with_output();
                panic!("{mode}/{policy}: DNS fixture timeout");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

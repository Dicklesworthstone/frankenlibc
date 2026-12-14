#ifndef _FRANKENLIBC_DLFCN_H
#define _FRANKENLIBC_DLFCN_H

#ifdef __cplusplus
extern "C" {
#endif

#define RTLD_LAZY     0x00001
#define RTLD_NOW      0x00002
#define RTLD_NOLOAD   0x00004
#define RTLD_DEEPBIND 0x00008
#define RTLD_GLOBAL   0x00100
#define RTLD_LOCAL    0x00000
#define RTLD_NODELETE 0x01000

#define RTLD_NEXT    ((void *)-1L)
#define RTLD_DEFAULT ((void *)0)

#define LM_ID_BASE   0L
#define LM_ID_NEWLM  (-1L)

typedef struct {
    const char *dli_fname;
    void *dli_fbase;
    const char *dli_sname;
    void *dli_saddr;
} Dl_info;

void *dlopen(const char *filename, int flags);
void *dlmopen(long lmid, const char *filename, int flags);
int dlclose(void *handle);
void *dlsym(void *handle, const char *symbol);
void *dlvsym(void *handle, const char *symbol, const char *version);
char *dlerror(void);
int dladdr(const void *addr, Dl_info *info);

#ifdef __cplusplus
}
#endif

#endif /* _FRANKENLIBC_DLFCN_H */

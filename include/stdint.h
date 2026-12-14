#ifndef _FRANKENLIBC_STDINT_H
#define _FRANKENLIBC_STDINT_H

typedef __INT8_TYPE__   int8_t;
typedef __INT16_TYPE__  int16_t;
typedef __INT32_TYPE__  int32_t;
typedef __INT64_TYPE__  int64_t;

typedef __UINT8_TYPE__  uint8_t;
typedef __UINT16_TYPE__ uint16_t;
typedef __UINT32_TYPE__ uint32_t;
typedef __UINT64_TYPE__ uint64_t;

typedef __INTPTR_TYPE__  intptr_t;
typedef __UINTPTR_TYPE__ uintptr_t;
typedef __INTMAX_TYPE__  intmax_t;
typedef __UINTMAX_TYPE__ uintmax_t;

#define INT8_MIN   (-128)
#define INT8_MAX   127
#define UINT8_MAX  255U
#define INT16_MIN  (-32768)
#define INT16_MAX  32767
#define UINT16_MAX 65535U
#define INT32_MIN  (-2147483647 - 1)
#define INT32_MAX  2147483647
#define UINT32_MAX 4294967295U
#ifdef __INT64_MAX__
#define INT64_MAX  __INT64_MAX__
#define INT64_MIN  (-__INT64_MAX__ - 1)
#else
#define INT64_MAX  9223372036854775807L
#define INT64_MIN  (-9223372036854775807L - 1)
#endif
#ifdef __UINT64_MAX__
#define UINT64_MAX __UINT64_MAX__
#else
#define UINT64_MAX 18446744073709551615UL
#endif

#ifdef __INT64_C
#define INT64_C(c)  __INT64_C(c)
#else
#define INT64_C(c)  c ## L
#endif
#ifdef __UINT64_C
#define UINT64_C(c) __UINT64_C(c)
#else
#define UINT64_C(c) c ## UL
#endif

#ifndef SIZE_MAX
#define SIZE_MAX __SIZE_MAX__
#endif

#endif /* _FRANKENLIBC_STDINT_H */

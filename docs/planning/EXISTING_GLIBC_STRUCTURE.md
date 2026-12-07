# EXISTING_GLIBC_STRUCTURE.md

> Spec extraction baseline from `legacy_glibc_code/glibc` for clean-room Rust implementation.

## 1. Repository Scale Snapshot

Extracted from the local legacy source tree in this repository:

- Total files: `20767`
- Code files (`.c/.S/.s/.cc`): `13510`
- Header files (`.h`): `3495`

Large top-level components by file count include:

- `sysdeps`: `11209`
- `localedata`: `913`
- `elf`: `890`
- `iconvdata`: `681`
- `stdio-common`: `658`
- `math`: `592`
- `nptl`: `357`
- `benchtests`: `358`

## 2. ABI Surface Baseline (Host libc Snapshot)

Host baseline (`/usr/lib/x86_64-linux-gnu/libc.so.6`) exported symbol count:

- Defined dynamic symbols: `3160`

Initial milestone symbol/version seed (string/memory slice):

- `memchr@@GLIBC_2.2.5`
- `memcmp@@GLIBC_2.2.5`
- `memcpy@@GLIBC_2.14`
- `memcpy@GLIBC_2.2.5`
- `memmove@@GLIBC_2.2.5`
- `memrchr@@GLIBC_2.2.5`
- `memset@@GLIBC_2.2.5`
- `rawmemchr@@GLIBC_2.2.5`
- `stpcpy@@GLIBC_2.2.5`
- `stpncpy@@GLIBC_2.2.5`
- `strcat@@GLIBC_2.2.5`
- `strchr@@GLIBC_2.2.5`
- `strcmp@@GLIBC_2.2.5`
- `strcpy@@GLIBC_2.2.5`
- `strlen@@GLIBC_2.2.5`
- `strncat@@GLIBC_2.2.5`
- `strncmp@@GLIBC_2.2.5`
- `strncpy@@GLIBC_2.2.5`
- `strnlen@@GLIBC_2.2.5`
- `strrchr@@GLIBC_2.2.5`
- `strstr@@GLIBC_2.2.5`
- `strtok@@GLIBC_2.2.5`

## 3. String Subsystem Baseline

Legacy source reference:
- `legacy_glibc_code/glibc/string/`
- `legacy_glibc_code/glibc/string/Versions`

`string/Versions` exports include (non-exhaustive by version band):

- `GLIBC_2.0`: `memcpy`, `memmove`, `memset`, `memcmp`, `memchr`, `str*` core set
- `GLIBC_2.1`: `mempcpy`, `rawmemchr`, `strcasestr`, `strverscmp`
- `GLIBC_2.2`: `memrchr`
- `GLIBC_2.25`: `explicit_bzero`
- `GLIBC_2.38`: `strlcat`, `strlcpy`
- `GLIBC_2.43`: `memset_explicit`

## 4. Wide String / Multibyte Baseline

Legacy source reference:
- `legacy_glibc_code/glibc/wcsmbs/`
- `legacy_glibc_code/glibc/wcsmbs/Versions`

Key export groups include:

- Wide string core: `wcscpy`, `wcslen`, `wcscmp`, `wcsncmp`, `wcsxfrm`, etc.
- Wide memory: `wmemcpy`, `wmemmove`, `wmemcmp`, etc.
- Conversion APIs: `mbrtowc`, `wcrtomb`, `c16rtomb`, `c32rtomb`, `mbrtoc16`, `mbrtoc32`, `c8rtomb`, `mbrtoc8`.

## 5. Behavior Extraction Policy

Implementation may only use this extracted spec and subsequent updates to this document.

Rules:

1. Add exact behavior notes before implementing a new API slice.
2. Record edge cases as explicit fixture ids.
3. Record symbol/version requirements per function family.

## 6. Priority Bring-Up Order

1. String/memory primitives (hot path + broad dependency fan-out)
2. `stdio-common` minimal correctness surface
3. `stdlib` and `time`
4. `pthread`/sync and dynamic linker-adjacent surfaces
5. Remaining long-tail APIs and architecture-specific optimization passes

## 7. GNU One-Time Allocation Helper

`__libc_allocate_once_slow@@GLIBC_PRIVATE` has four arguments: a pointer to
the shared pointer slot, an allocation callback, an optional deallocation
callback, and a caller closure. It returns a pointer, not `void`. The callback
signatures are `void *allocate(void *closure)` and
`void deallocate(void *closure, void *allocation)`.

The slow entry invokes the allocator even when another caller has already
published a value. A NULL allocation returns NULL without modifying the slot
or invoking the deallocator; a subsequent call may retry. A successful
allocation is published only if the slot is still NULL. Exactly one allocation
is retained, with release publication and acquire visibility for callers that
observe the winning value. Losing allocations are destroyed with the supplied
closure and deallocator, or with `free` when no deallocator was supplied. Every
successful caller returns the same retained pointer. No global initialization
lock may be held across user callbacks, and callback unwinding must not publish
a partly initialized object.

The contract is extracted from the GNU
[allocate_once header documentation](https://sourceware.org/legacy-ml/glibc-cvs/2018-q2/msg00211.html).
Differential regression cases in `unistd_abi_test::allocate_once_contract` use a
separately resolved host symbol: first publication, competing publication,
allocation failure and retry, default deallocation, synchronized concurrent
constructors, and callback unwinding. These checks qualify the helper itself,
not the outstanding standalone-runtime integration milestone.


## 8. GNU Incremental Netgroup Parser

`_nss_netgroup_parseline@@GLIBC_PRIVATE` consumes one triple or nested group
reference through a mutable line cursor and an existing GNU netgroup state.
A nested group points into the source, replacing its first trailing separator
with NUL. A triple copies the complete parenthesized body, plus its terminal
NUL, into caller scratch. Empty fields are wildcard NULL pointers; nonempty
fields skip leading C whitespace and end at their first C whitespace. The
first two commas delimit fields; additional commas belong to the domain.

Insufficient triple scratch returns TRYAGAIN (-2) with ERANGE through
`errnop`, without changing source, cursor, scratch, or result. Success returns
SUCCESS (1), advances the cursor, and clears the state's first-item flag.
Malformed or exhausted input returns NOTFOUND (0) before the first item and
RETURN (2) after one has been produced. These outcomes leave the error slot
unchanged. Ordinary errno is preserved when it is separate from `errnop`;
when the pointers alias, the explicit error output must remain visible.
Module-private state and inactive union bytes survive every parse.

These behavioral observations come from independent live GNU symbol probes.
The differential fixtures
`native_netgroup_parser_matches_gnu_items_and_scratch` and
`native_netgroup_parser_retries_and_iterates_without_losing_state` compare
status, errors, pointer offsets, source and scratch bytes, and cursor/state
preservation across whitespace, wildcard, nested-group, malformed-input,
capacity-boundary, repeated-retry, and aliased-errno cases.

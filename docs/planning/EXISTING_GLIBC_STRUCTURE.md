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

## 9. Backreference Execution and Resource Errors

The BRE `^\(a*\)\1$` matches an even-length sequence of `a` bytes, with the
first capture covering its first half. Independent live GNU probes confirm
this at lengths 500, 1000, 1018, 1020, 1024, 1200, and 2000. Consuming another
input byte must not count as deeper pattern syntax or silently discard a
valid match. Ordered alternatives, greedy repeats, capture-close positions,
and the established empty-repeat capture rules must survive iterative
execution. When several candidates have the same start, matching retains the
longest overall match and the existing priority among equal-length results.

The GNU [POSIX matching documentation](https://www.gnu.org/software/libc/manual/html_node/Matching-POSIX-Regexps.html)
distinguishes a genuine mismatch (`REG_NOMATCH`) from exhausted matching
storage (`REG_ESPACE`). A bounded executor must report resource exhaustion
explicitly, including when the caller supplies no capture slots or compiles
with `REG_NOSUB`. It must not return a shortened search result produced by
silently dropping states. The GNU
[matching and searching documentation](https://www.gnu.org/software/gnulib/manual/gnulib.pdf#page=998)
specifies `-1` for no match and `-2` for internal errors in `re_match` and
`re_search`; the split-input variants preserve that distinction.

The [rpmatch error contract](https://man7.org/linux/man-pages/man3/rpmatch.3.html)
maps regular-expression compilation or execution failure to `-1`, without a
separate errno diagnostic. Failure while evaluating the affirmative expression
must not be interpreted as a mismatch and then accepted as a negative response.

FrankenLibc bounds the backreference executor independently of pattern nesting.
For input length `n` and estimated NFA size `s`, its shared search work allowance
is `64 * (n + 1) * max(s, 1) + (n + 1)^2`, clamped to `[2^18, 2^28]` units.
Visited instructions, copied capture slots, and compared backreference bytes
consume that allowance. The quadratic term permits straightforward greedy
backreference comparisons on long rejecting inputs. Each attempted start also
limits retained storage to `2^20` continuation nodes, `2^16` deferred threads,
and `2^22` capture slots across active and deferred states. Allocation or budget
failure returns `REG_ESPACE` before publishing match outputs. These are explicit
resource limits, not a claim that arbitrary backreference matching or pattern
compilation has bounded complexity.

## 10. UTF-8 Case-Insensitive Backreferences

Under the UTF-8 locale, `REG_ICASE` backreferences compare captured and
candidate characters after the same single-character uppercase mapping used by
the regular-expression engine. Equal characters need not occupy equal numbers
of input bytes. The matcher advances by the candidate's decoded byte length and
reports all capture and whole-match offsets in bytes.

Independent live GNU probes in `C.UTF-8` establish the following fixtures:
`^(é)\1$` accepts `éÉ`, and `^(.)\1$` accepts `Σσ`, `Σς`, `ςσ`,
`Sſ`, `ſs`, and `Iı`. The multi-character capture
`^(.+)\1$` accepts `éaÉA`. For `^(s)\1$` on `ſS`, the complete
match is `[0, 3)` and capture 1 is `[0, 2)`; for `^(.)\1$` on `Sſ`,
capture 1 is `[0, 1)`. These byte-width-changing matches must not be rejected by
a preliminary byte-length check. GNU rejects the distinct pairs `kK`,
`Kk`, and `iİ`; this is single-character uppercase equivalence, without
multi-character expansions or general Unicode case-folding substitutions.

C-locale byte matching, case-sensitive backreferences, unmatched captures,
empty captures, and capture-priority rules retain their existing contracts.
An undecodable byte compares as an opaque byte, while surrounding valid UTF-8
characters retain case-insensitive scalar matching. Independent GNU probes
confirm this for accented and byte-width-changing pairs adjacent to `FF`.
Decoded comparisons consume the executor's shared work allowance, including
failed comparisons, and continue to propagate `REG_ESPACE` explicitly.

## 11. Locale-Aware Filename Matching

`fnmatch` uses the active `LC_CTYPE` byte tables for character classes and
`FNM_CASEFOLD`, including single-byte encodings. `LC_COLLATE` independently
supplies range ordering and equivalence classes. Thread-local `uselocale`
selection must apply to both categories. `glob` uses these same rules when
matching directory entries, including filenames containing non-UTF-8 bytes.

Independent GNU probes under French ISO-8859-1 establish that `[[:upper:]]`
matches byte `C9` (É), a literal `C9` matches `E9` (é) with `FNM_CASEFOLD`,
and `[a-z]` includes `E9` under French collation. Under Turkish ISO-8859-9,
case-insensitive `I` matches byte `FD` (dotless ı) and does not match `i`.
Turkish UTF-8 likewise rejects case-insensitive ASCII `I` against `i`.
An ASCII byte matcher therefore cannot supply an unconditional successful
result before the selected locale's case tables have been consulted.

The existing C-locale byte path remains available when no distinct byte
classification/case or collation tables are selected. In multibyte locales,
the established byte and decoded-character matching paths remain available;
malformed or incomplete input keeps the byte-path result. Regression fixtures
compare all non-NUL bytes across the twelve POSIX character classes, case
pairs, selected ranges/equivalence classes, thread locale isolation, and actual
pathname expansion against an independently resolved GNU provider.

## 12. Byte-Preserving Word Expansion

Environment values and expanded words are byte strings. An existing environment
variable containing non-UTF-8 bytes must not become undefined or lose bytes
during ordinary, quoted, default-value, or affix expansion. `WRDE_UNDEF` tests
whether the parameter exists, independently of whether its value is valid UTF-8.

Independent GNU probes with `RAW` set to `FF 61 6C 70 68 61 FE` under the C
locale establish that both `$RAW` and `"$RAW"` preserve all seven bytes,
`${RAW#?}` removes only the leading `FF`, and `${#RAW}` produces `7`.
Affix removal compares the original byte slices and must not replace invalid
bytes with a Unicode replacement character. Field splitting and quoting still
apply to the preserved bytes according to their existing rules.

GNU wordexp also counts and removes bytes under UTF-8: with `RAW` equal to
`é猫` (`C3 A9 E7 8C AB`), `"${#RAW}" "${RAW#?}"` yields `5` and
`A9 E7 8C AB`. These results were independently observed with both process
`setlocale` and thread `newlocale`/`uselocale` selecting `C.UTF-8`, with
`CODESET` verified as `UTF-8` and `MB_CUR_MAX` as 6. The runtime therefore
uses byte counts and byte boundaries for these operations. The older
String-based convenience interfaces remain source-compatible; the runtime byte
interface accepts raw environment values without lossy conversion.

Parameter-error diagnostics preserve raw bytes too: without `WRDE_UNDEF`,
`${MISSING:?$RAW}` emits `MISSING: `, the original `RAW` bytes, and a newline,
with success and no output words. With `WRDE_UNDEF`, a genuinely unset named
or positional parameter returns `WRDE_BADVAL` before evaluating any operator
operand or emitting a diagnostic. GNU probes confirm this for plain/braced
references, length, default/alternative/assignment/error operators, and prefix
and suffix removal. A defined but empty parameter remains defined and follows
the operator's ordinary empty-value rules.

## 13. Word Expansion Output Ownership and Allocation Failures

A fresh `wordexp` call owns the output fields it produces. Unless
`WRDE_APPEND` or `WRDE_REUSE` selects an existing result, it must not read or
free an incoming `we_wordv`, or read an incoming `we_wordc`. `we_offs` is input
only when `WRDE_DOOFFS` requests reserved leading vector slots. Independent GNU
probes with a poisoned incoming vector confirm successful replacement without
dereferencing it, with zero offsets normally and the requested NULL prefix
under `WRDE_DOOFFS`.

Fresh syntax, invalid-character, and prohibited-command failures leave the
incoming fields untouched. Append parse failures preserve the previous result, and
successful appends retain the prior words and reserved prefix slots. Reuse
releases the previous words before parsing: a later parse failure leaves a
zero count and NULL vector while preserving the previous offset field.

Vector sizing must check word-count addition, reserved offsets, the NULL
terminator, pointer-size multiplication, and the maximum representable object
size before allocation or pointer arithmetic. A fresh storage-exhaustion result
must be safe to pass to `wordfree`; failure to allocate a replacement append
vector leaves the previous result intact. If later word allocation fails,
already allocated words remain reachable in a correctly terminated partial
result, including retained append words. The caller releases that result with
`wordfree`, as described by the GNU
[word expansion contract](https://www.gnu.org/software/libc/manual/html_node/Calling-Wordexp.html).

Boundary probes that GNU handles safely serve as differential fixtures.
Extreme offset-addition overflow crashes the observed GNU provider, so it is
covered as an explicit FrankenLibc safety assertion in isolation, rather than
being accepted as reference behavior.

## 14. Word Expansion Environment Assignments

`${NAME=word}` assigns when `NAME` is absent; `${NAME:=word}` assigns when it
is absent or empty. The selected operand expands recursively to raw bytes and
is published to the live native environment before its value is returned for
field splitting. An existing value that satisfies the operator skips operand
evaluation, including nested assignments and commands. A leading unquoted
tilde in an assignment operand uses the current home lookup; quoting and
backslash treatment follow the operand context rather than ordinary top-level
tokenization. GNU probes show dollar expansions inside either quote kind,
literal backticks, and preserved backslash-plus-byte pairs in these operands.
Quoted literal `*` and `?` retain their protective backslashes in the stored
value; metacharacters supplied by nested expansion are not escaped this way.

GNU probes confirm immediate visibility to later parameter, home, and command
expansion and to subsequent `wordexp` calls. Completed assignments persist
through a later parse, arithmetic, or prohibited-command failure. Completed
inner assignments likewise survive failure of an outer operand, but the
failing outer assignment is not published. `WRDE_UNDEF` rejects an absent
target before evaluating its operand. The current call retains its original
IFS snapshot even if it assigns a new IFS value. Failed environment
publication returns `WRDE_NOSPACE`. No environment lock may be held while
executing recursive expansion or command substitution.

## 15. Process-Wide Account Enumeration

Passwd, group, shadow, and gshadow enumeration each own a process-wide cursor
and an NSS source-policy snapshot. `set*ent`, `get*ent`, and `end*ent` calls
from different threads reset, advance, and end the same traversal. Reentrant
caller buffers and per-thread nonreentrant result storage remain independent.
Native files-provider cursors obey the same ownership rule; keyed lookups
retain their caches and do not rewind enumeration.

An `ERANGE` retry retains the pending record and source transitions preserve
the existing GNU status-action rules. Provider callbacks execute without the
enumeration-state mutex held. Same-database recursion fails with `EDEADLK`.
Nested calls into an idle different database remain admissible; a caller
already holding an account traversal must not wait for another occupied
traversal, because mutually nested providers would deadlock. Independent
callers wait for the active call. Ownership checks must not introduce a
cross-database mutex acquisition cycle.

Independent GNU cross-thread observations compare shared cursors, concurrent
readers, fresh-thread handoff, short-buffer retry, reset, and end operations.
Quiescent fork preserves the cursor independently in parent and child. The
new traversal and native files mutexes are stabilized around fork, and an
outer lease belonging to a vanished thread is released in the child. The
configuration, module-cache, and owned compat state follow the additional
fork contract below. Arbitrary NSS calls following a multithreaded `_Fork`
remain outside this ordinary-fork contract.

## 16. Secure Startup and Runtime Configuration

Internal runtime configuration from the process environment is admissible
only when startup evidence contains `AT_SECURE=0`. Nonzero or unavailable
evidence keeps the compiled behavior for absent environment controls; current
credentials do not override the kernel's startup decision. Public application
environment access retains its normal contract.

Admission precedes environment-string reads and cached unwind-diagnostic
configuration. Denied unwind tracing and JSONL output must neither print nor
create or append files, including when a diagnostic cache was previously
populated. Startup delegation, thread backend, runtime mode, runtime math,
and runtime log controls use their ordinary defaults when admission fails.
The security check preserves errno, avoids allocation and host-symbol
initialization, and must not wait on an auxiliary-vector initializer that
could be reentered by the check itself. Component tests with synthetic
startup evidence do not qualify execution of an actual privileged binary.

## 17. Stack-Safe Gettext Plural Expressions

Plural expressions retain C-like operator precedence, left-associative binary
operators, unsigned arithmetic, and lazy `&&`, `||`, and `?:` evaluation, as
described by the GNU gettext plural-forms contract. Missing or malformed rules
retain the established default and out-of-range results select form zero.

The syntactic nesting bound must also protect evaluation and destruction.
A flat chain of valid binary operators can be arbitrarily longer than its
parenthesis depth, so it must not create a recursively owned expression tree
or consume one native stack frame per operator. Compile the rule into flat
instructions with explicit branch targets, and evaluate it iteratively with
storage bounded by its computed operand-stack requirement. Normal short
rules use inline operand storage. Parsing failure, cloning, and destruction
must likewise remain independent of flat-chain length on the native stack.
Regression cases separately exercise evaluation, destruction, and malformed
suffix cleanup on a small-stack worker; ordinary rule semantics are compared
with independent GNU catalog lookups where the reference executes safely.

## 18. NSS State Across Ordinary Fork

Ordinary `fork`, `daemon`, and `forkpty` must stabilize NSS configuration and
module-cache publication together with account and owned compat traversal
state. Acquire the complete lock set after loader preparation and before
environment/allocator preparation, retrying partial acquisition without
holding a subset while waiting. Module loading, symbol lookup, and provider
callbacks must execute outside these NSS mutexes.

The child retains complete published cursors and the active compat leases of
the calling thread. Their owner markers are retagged to the child's actual
thread ID. Active markers and lease ownership from vanished threads must not
cause permanent waits or false recursion errors. A vanished thread's leased
cursor was moved out before the fork; clearing its empty slot must not run
that thread's interrupted provider destructor. Surviving active guards remove
their marker using the current thread ID when dropped after the fork.

Preparation and child repair do not wait for foreign callbacks to finish.
Child repair performs no allocation or foreign callback. Regression controls
must distinguish inherited mutex locking, vanished-lease recovery, and a
provider that forks while keeping its own lease alive. This contract covers
owned NSS state around ordinary fork; it does not make arbitrary third-party
provider internals, signal-handler fork, or post-`_Fork` NSS calls safe.

## 19. Initial-Thread C++ TLS Destruction

An initial thread that terminates through owned `pthread_exit` or cancellation
must run its C++ thread-local destructors before its POSIX key destructors,
including when another thread keeps the process alive. This applies to the
startup fallback queue, native-loader queues, and the initial thread's host
TLS queue when a host runtime owns that queue. A clone's teardown must continue
to use its existing handle-owned queues, never its creator's compiler TLS.

Remove each callback before invoking it, release queue borrows and locks across
application code, and consume registrations made by a callback in the same
drain. Drain fallback registrations before a host TLS pass can destroy their
Rust storage. After public POSIX key destruction, consume newly registered
owned callbacks while private runtime keys and caches remain usable. Only
then reclaim private state and publish initial-thread completion to joiners.

Regression evidence must distinguish callback execution during thread exit
from eventual process termination: a surviving worker observes the destructor
order and the initial thread's join result. Source-component evidence does not
qualify the full startup, unwind, clone, or standalone-provider composition.

This owned lifecycle deliberately differs from the observed GNU 2.41 initial
thread `pthread_exit`: the C++ oracle joins successfully with the expected
result but observes only the POSIX-key callback, without the initial thread's
C++ TLS callbacks. The owned path drains those queues consistently with its
managed native threads. Ordinary host-delegated `pthread_exit` retains the
host's behavior; this change is not a GNU-parity claim for initial-thread TLS.

## 20. Recoverable Native Output Buffer Allocation

Materializing a lazy stream buffer or combining pending output with a new
write must not abort the process when allocation fails. Admit the complete
allocation before changing pending bytes or accepting new input. Failure
sets the stream error indicator and reports `ENOMEM` through the public byte
output API, with no success count for unaccepted bytes. Fast output paths
must leave failed buffer admission to this error-reporting path.

Previously accepted output remains available for flushing, and `clearerr`
permits a later retry after memory pressure is relieved. Unbuffered output,
caller-provided storage, and writes that can borrow their input retain their
allocation-free paths. Regression controls deny allocation in both cold and
already-buffered full/line streams and check pending bytes and retry results.
POSIX permits `ENOMEM` for output; GNU can instead use its short-buffer or
direct-write fallback, so this contract does not claim identical allocation
strategy or identical failure points to GNU.

## 21. Byte-Preserving Resolver Names and Interface Zones

Without `AI_IDN`, `getaddrinfo` passes the caller's host key to NSS as bytes.
It must not require UTF-8 before consulting a files or module provider.
Canonical names likewise retain the provider's bytes unless the caller has
requested IDN decoding. A private hosts-file GNU oracle resolves both a
Latin-1 canonical name and a non-UTF-8 alias through IPv4 and IPv6; a missing
key remains a failure and must never become a null-node wildcard result.

Only numeric address syntax requires ASCII parsing. A scoped IPv6 address
can carry a byte-oriented interface name; preserve those zone bytes when
calling the interface resolver. Keep existing family-mismatch precedence,
link/interface scope restrictions, decimal bounds, and `AI_NUMERICHOST`
behavior. `AI_IDN` remains the explicit locale-aware input conversion path,
with its existing encoding errors. Regression controls must distinguish
raw keys, aliases, canonical output, missing names, numeric-only rejection,
and byte-preserving interface lookup.

## 22. Buffered Output Interrupted by Cancellation

A byte-output call that overflows a native stream's full or line buffer must
not destroy output accepted by an earlier successful call when its descriptor
write is cancelled. Until the write completes, retain enough owned state to
restore the unacknowledged pre-call prefix without allocating during unwind.
Record each acknowledged write before the next cancellation point, so cleanup
or a later `fflush` cannot replay bytes already sent. Discard the interrupted
call's speculative buffered tail rather than letting it overtake older output.
Keep the logical offset and published pending-byte count consistent with the
retained prefix and any new bytes that actually reached the descriptor.

This is a recovery guarantee for previously accepted output, including storage
provided by `setvbuf`. It does not require retaining every byte from the
interrupted call: GNU can retain a larger partially filled buffer in that
case. Ordinary write-error returns retain their existing GNU-compatible
discard and short-count rules. Apply the cancellation recovery to every
descriptor-backed byte-output path that uses the shared buffering result,
including `fwrite`, string output, and formatted output. Regression controls
must interrupt both a blocked first write and a write after partial progress,
then flush from a surviving thread and check ordering without duplicated bytes.

## 23. Native Private NSS Action Arrays

Modern private NSS helpers operate on an array of service actions, not a
single service token. Each record contains an opaque module pointer and two
action bits for each NSS status, followed by a null-module terminator. The
database enumeration includes `group_compat`, `passwd_compat`, and
`shadow_compat`; preserve all 17 indices so private callers select the same
database as public NSS dispatch. Build arrays from the shared configuration
engine and retain old immutable generations when an override changes policy,
because module callers can keep raw cursors across those changes.

`__nss_lookup` selects the named callback, tries an optional fallback name,
and skips unavailable callbacks according to the current service's action.
It returns zero when a callback is found, one when the list is exhausted,
and minus one when policy stops traversal while another service remains.
`__nss_next2` takes the result status by value, applies return/continue/merge
and `all_values` rules, and reports exhaustion as minus one. Modern per-database
`lookup2` helpers all take four arguments and initialize the action cursor;
they do not perform an account, hostname, or service query themselves.

Preserve object ownership at the ABI boundary. Interpose callers retain
GNU-owned action arrays; standalone exports and imports resolved by the owned
ELF loader receive native arrays and native traversal functions. Built-in
files and DNS callbacks resolve without loading compatibility DSOs. Other
providers use the existing loader selected for the runtime profile. Do not
hold the action registry across configuration I/O, module loading, or provider
callbacks, and include its mutex in fork stabilization. Validate cursor
membership and alignment before reading native records.

Regression checks must execute actual native functions, inspect all database
indices and array terminators, invoke a selected files callback, and cover
fallback names, status actions, exhaustion, retained generations, and fork.
Those checks do not establish complete standalone third-party module loading
or qualify the remaining legacy files-data and lookup compatibility helpers.

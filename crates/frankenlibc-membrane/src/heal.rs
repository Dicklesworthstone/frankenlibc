//! Self-healing policy engine.
//!
//! When the membrane detects an invalid operation, instead of crashing or
//! invoking undefined behavior, it applies a deterministic healing action.
//! Every libc function has defined healing for every class of invalid input.

#[path = "runtime_log.rs"]
mod runtime_log;
pub use runtime_log::{RuntimeLogSnapshot, next_runtime_log_sequence, runtime_log_snapshot};

use crate::ids::{DecisionId, MEMBRANE_SCHEMA_VERSION};
use crate::util::NoPoisonMutex as Mutex;
use std::collections::VecDeque;
use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicI32, AtomicU8, AtomicU64, AtomicUsize, Ordering};

/// Actions the membrane can take to heal an unsafe operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HealingAction {
    /// Clamp a size/length parameter to fit within known bounds.
    ClampSize { requested: usize, clamped: usize },
    /// Truncate output and ensure null termination for string ops.
    TruncateWithNull { requested: usize, truncated: usize },
    /// Silently ignore a double-free (already freed pointer).
    IgnoreDoubleFree,
    /// Silently ignore a free of a pointer we don't own.
    IgnoreForeignFree,
    /// Treat realloc of a freed/unknown pointer as malloc.
    ReallocAsMalloc { size: usize },
    /// Return a safe default value instead of performing the operation.
    ReturnSafeDefault,
    /// Upgrade a known-unsafe function call to its safe variant.
    /// e.g., strcpy -> strncpy with bounds.
    UpgradeToSafeVariant,
    /// No healing needed — operation is valid.
    None,
}

impl HealingAction {
    /// Returns true if this action represents an actual healing (not None).
    #[must_use]
    pub const fn is_heal(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// Map a concrete healing action onto its policy category.
    #[must_use]
    pub const fn kind(&self) -> Option<HealingActionKind> {
        match self {
            Self::ClampSize { .. } => Some(HealingActionKind::ClampSize),
            Self::TruncateWithNull { .. } => Some(HealingActionKind::TruncateWithNull),
            Self::IgnoreDoubleFree => Some(HealingActionKind::IgnoreDoubleFree),
            Self::IgnoreForeignFree => Some(HealingActionKind::IgnoreForeignFree),
            Self::ReallocAsMalloc { .. } => Some(HealingActionKind::ReallocAsMalloc),
            Self::ReturnSafeDefault => Some(HealingActionKind::ReturnSafeDefault),
            Self::UpgradeToSafeVariant => Some(HealingActionKind::UpgradeToSafeVariant),
            Self::None => None,
        }
    }
}

/// Discriminant for per-action healing policy selection (UCR-33 / bd-fos-ucr-33-xb3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(usize)]
pub enum HealingActionKind {
    ClampSize = 0,
    TruncateWithNull = 1,
    IgnoreDoubleFree = 2,
    IgnoreForeignFree = 3,
    ReallocAsMalloc = 4,
    ReturnSafeDefault = 5,
    UpgradeToSafeVariant = 6,
}

impl HealingActionKind {
    pub const COUNT: usize = 7;

    pub const ALL: [Self; Self::COUNT] = [
        Self::ClampSize,
        Self::TruncateWithNull,
        Self::IgnoreDoubleFree,
        Self::IgnoreForeignFree,
        Self::ReallocAsMalloc,
        Self::ReturnSafeDefault,
        Self::UpgradeToSafeVariant,
    ];

    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClampSize => "ClampSize",
            Self::TruncateWithNull => "TruncateWithNull",
            Self::IgnoreDoubleFree => "IgnoreDoubleFree",
            Self::IgnoreForeignFree => "IgnoreForeignFree",
            Self::ReallocAsMalloc => "ReallocAsMalloc",
            Self::ReturnSafeDefault => "ReturnSafeDefault",
            Self::UpgradeToSafeVariant => "UpgradeToSafeVariant",
        }
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "clampsize" | "clamp_size" => Some(Self::ClampSize),
            "truncatewithnull" | "truncate_with_null" => Some(Self::TruncateWithNull),
            "ignoredoublefree" | "ignore_double_free" | "double_free" => {
                Some(Self::IgnoreDoubleFree)
            }
            "ignoreforeignfree" | "ignore_foreign_free" | "foreign_free" => {
                Some(Self::IgnoreForeignFree)
            }
            "reallocasmalloc" | "realloc_as_malloc" => Some(Self::ReallocAsMalloc),
            "returnsafedefault" | "return_safe_default" | "safe_default" => {
                Some(Self::ReturnSafeDefault)
            }
            "upgradetosafevariant" | "upgrade_to_safe_variant" | "safe_variant" => {
                Some(Self::UpgradeToSafeVariant)
            }
            _ => None,
        }
    }
}

/// Per-action disposition configured for a [`HealingActionKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ActionPolicy {
    /// Apply deterministic repair and continue execution.
    Heal = 1,
    /// Refuse the operation (fail closed / deny instead of healing).
    Deny = 2,
    /// Record diagnostic evidence without applying a mutating repair.
    LogOnly = 3,
    /// Apply repair and force high-severity escalation evidence.
    Escalate = 4,
}

impl ActionPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Heal => "heal",
            Self::Deny => "deny",
            Self::LogOnly => "log_only",
            Self::Escalate => "escalate",
        }
    }

    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Heal),
            2 => Some(Self::Deny),
            3 => Some(Self::LogOnly),
            4 => Some(Self::Escalate),
            _ => None,
        }
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "heal" | "repair" | "allow" => Some(Self::Heal),
            "deny" | "refuse" | "fail_closed" | "abort" => Some(Self::Deny),
            "log_only" | "logonly" | "observe" | "audit" => Some(Self::LogOnly),
            "escalate" | "warn" | "heal_escalate" => Some(Self::Escalate),
            _ => None,
        }
    }
}

/// Explicit provenance attached to a repair evidence row.
///
/// `errno` is the value selected by the repair decision itself. Zero means
/// that the decision selected no errno; the ambient thread-local errno is
/// never sampled or cleared. `address`, when present, is the primary address
/// implicated by the repair. It is intentionally optional because some
/// repairs concern only scalar arguments, and it is not complete provenance
/// for operations involving multiple pointers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairLogContext {
    pub errno: i32,
    pub address: Option<usize>,
}

impl RepairLogContext {
    #[must_use]
    pub const fn new(errno: i32, address: Option<usize>) -> Self {
        Self { errno, address }
    }
}

const HEALING_LOG_CAPACITY: usize = 1024;
const HEALING_BEAD_ID: &str = "bd-32e.4";

thread_local! {
    // Guard the WHOLE evidence operation, not just its final file write.
    // Formatting, ledger initialization, ring growth, and dropping old rows
    // can all enter the interposed allocator/string functions and heal again.
    static EMITTING_HEALING_LOG: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
    static WRITING_RUNTIME_LOG: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
}

// The ABI owns the signal trampoline and its fixed, atomically keyed
// per-thread marker. Keeping only a function pointer here avoids touching
// Rust's global-dynamic TLS while executing a signal handler.
static SIGNAL_CONTEXT_PROBE: AtomicUsize = AtomicUsize::new(0);

const RUNTIME_LOG_BUFFER_BYTES: usize = 1024;

/// Keep signal-time records small. Only the final summary needs two counter sets.
pub type RuntimeLogBuffer = RuntimeLogStorage<RUNTIME_LOG_BUFFER_BYTES>;
pub type RuntimeLogSummaryBuffer = RuntimeLogStorage<{ runtime_log::MAX_RECORD_BYTES }>;

/// Fixed-capacity JSONL record buffer. Formatting through `core::fmt::Write`
/// copies only into these stack bytes; it never grows or allocates.
pub struct RuntimeLogStorage<const N: usize> {
    bytes: [std::mem::MaybeUninit<u8>; N],
    len: usize,
}

impl<const N: usize> RuntimeLogStorage<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            // Leaving the backing bytes uninitialized is load-bearing: zeroing
            // a 1 KiB array lowers to this DSO's interposed `memset`, which can
            // enter validation TLS in a signal handler.
            bytes: [std::mem::MaybeUninit::uninit(); N],
            len: 0,
        }
    }

    #[must_use]
    #[allow(unsafe_code)]
    pub fn as_str(&self) -> &str {
        // SAFETY: `write_str` initializes exactly `0..len` from valid UTF-8
        // fragments and advances `len` only after all bytes are stored.
        let initialized =
            unsafe { std::slice::from_raw_parts(self.bytes.as_ptr().cast::<u8>(), self.len) };
        // SAFETY: concatenating valid UTF-8 fragments remains valid UTF-8.
        unsafe { std::str::from_utf8_unchecked(initialized) }
    }
}

impl<const N: usize> Default for RuntimeLogStorage<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Write for RuntimeLogStorage<N> {
    #[allow(unsafe_code)]
    fn write_str(&mut self, value: &str) -> fmt::Result {
        let Some(end) = self.len.checked_add(value.len()) else {
            return Err(fmt::Error);
        };
        // Keep one byte of headroom for the newline written by writev.
        if end >= self.bytes.len() {
            return Err(fmt::Error);
        }
        // A normal slice copy can lower to this DSO's interposed `memcpy`,
        // which enters validation TLS before it notices signal context. Keep
        // this tiny adverse-event path compiler-proof and leaf-like: volatile
        // byte stores cannot be coalesced into a libc call.
        for (offset, byte) in value.bytes().enumerate() {
            // SAFETY: `end < self.bytes.len()` above proves every indexed byte
            // lies inside the fixed buffer, and `&mut self` gives unique access.
            unsafe {
                std::ptr::write_volatile(
                    self.bytes.as_mut_ptr().add(self.len + offset).cast::<u8>(),
                    byte,
                );
            }
        }
        self.len = end;
        Ok(())
    }
}

/// Write one JSON string, including quotes, without allocating.
pub fn write_runtime_log_json_string(output: &mut impl fmt::Write, value: &str) -> fmt::Result {
    output.write_char('"')?;
    for character in value.chars() {
        match character {
            '"' => output.write_str("\\\"")?,
            '\\' => output.write_str("\\\\")?,
            '\u{08}' => output.write_str("\\b")?,
            '\u{0c}' => output.write_str("\\f")?,
            '\n' => output.write_str("\\n")?,
            '\r' => output.write_str("\\r")?,
            '\t' => output.write_str("\\t")?,
            control if control <= '\u{1f}' => {
                write!(output, "\\u{:04x}", control as u32)?;
            }
            printable => output.write_char(printable)?,
        }
    }
    output.write_char('"')
}

/// What the allocation-free ABI probe knows about the calling context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeSignalContext {
    Outside,
    Inside,
    /// The bounded allocator-slot lookup could not identify the thread.
    Unknown,
}

impl RuntimeSignalContext {
    /// Unknown context takes the same allocation/TLS-free path as a confirmed
    /// signal handler; only `Outside` may enter normal logging machinery.
    #[must_use]
    pub const fn requires_signal_safe_path(self) -> bool {
        !matches!(self, Self::Outside)
    }

    #[must_use]
    const fn is_inside(self) -> bool {
        matches!(self, Self::Inside)
    }

    #[must_use]
    const fn is_known(self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

/// Install the allocation-free ABI probe that classifies whether the calling
/// thread is currently executing a user signal handler. Startup must install
/// it before user code can register or run handlers.
pub fn install_signal_context_probe(probe: fn() -> RuntimeSignalContext) {
    SIGNAL_CONTEXT_PROBE.store(probe as *const () as usize, Ordering::Release);
}

#[inline]
#[allow(unsafe_code)]
fn runtime_signal_context() -> RuntimeSignalContext {
    let address = SIGNAL_CONTEXT_PROBE.load(Ordering::Acquire);
    if address == 0 {
        return RuntimeSignalContext::Outside;
    }
    // SAFETY: `install_signal_context_probe` stores only a live function with
    // this exact signature, and the ABI that installs it remains loaded for
    // the life of this membrane instance.
    let probe = unsafe { std::mem::transmute::<usize, fn() -> RuntimeSignalContext>(address) };
    probe()
}

/// Read the startup-installed signal-context probe without allocation, locks,
/// environment access, or Rust TLS.
#[must_use]
pub fn runtime_log_signal_context() -> RuntimeSignalContext {
    runtime_signal_context()
}

const NATIVE_LOG_REENTRY_SLOTS: usize = 64;
static NATIVE_EMITTING_HEALING_TIDS: [std::sync::atomic::AtomicI32; NATIVE_LOG_REENTRY_SLOTS] =
    [const { std::sync::atomic::AtomicI32::new(0) }; NATIVE_LOG_REENTRY_SLOTS];
static NATIVE_WRITING_RUNTIME_TIDS: [std::sync::atomic::AtomicI32; NATIVE_LOG_REENTRY_SLOTS] =
    [const { std::sync::atomic::AtomicI32::new(0) }; NATIVE_LOG_REENTRY_SLOTS];

#[inline]
#[allow(unsafe_code)]
pub(crate) fn raw_native_tid() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        feature = "owned-tls-cache"
    ))]
    {
        crate::util::fast_tid_or_raw()
    }
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        not(feature = "owned-tls-cache")
    ))]
    {
        let ret: usize;
        // SAFETY: SYS_gettid (186 on x86_64) takes no arguments and never fails.
        unsafe {
            core::arch::asm!(
                "syscall",
                inlateout("rax") 186usize => ret,
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack, preserves_flags),
            );
        }
        ret as i32
    }
    #[cfg(all(
        target_os = "linux",
        target_arch = "aarch64",
        not(feature = "owned-tls-cache")
    ))]
    {
        let ret: usize;
        // SAFETY: SYS_gettid (178 on aarch64) takes no arguments and never fails.
        unsafe {
            core::arch::asm!(
                "svc 0",
                in("x8") 178usize,
                lateout("x0") ret,
                options(nostack),
            );
        }
        ret as i32
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        1
    }
}

/// A thread-bound reentry guard. A rejected nested entry must not clear the
/// outer operation's flag. Drop also restores the flag on an unwind.
struct LogReentryGuard {
    flag: Option<&'static std::thread::LocalKey<std::cell::Cell<bool>>>,
    native_slot: Option<&'static std::sync::atomic::AtomicI32>,
    _not_send: std::marker::PhantomData<*const ()>,
}

impl LogReentryGuard {
    fn enter(flag: &'static std::thread::LocalKey<std::cell::Cell<bool>>) -> Option<Self> {
        if crate::tls_cache::compiler_tls_disabled() {
            let tid = raw_native_tid().max(1);
            let table = if std::ptr::eq(flag, &EMITTING_HEALING_LOG) {
                &NATIVE_EMITTING_HEALING_TIDS
            } else {
                &NATIVE_WRITING_RUNTIME_TIDS
            };
            let start = (tid as u32 as usize) % NATIVE_LOG_REENTRY_SLOTS;
            for i in 0..NATIVE_LOG_REENTRY_SLOTS {
                if table[(start + i) % NATIVE_LOG_REENTRY_SLOTS].load(Ordering::Acquire) == tid {
                    return None;
                }
            }
            for i in 0..NATIVE_LOG_REENTRY_SLOTS {
                let idx = (start + i) % NATIVE_LOG_REENTRY_SLOTS;
                if table[idx]
                    .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return Some(Self {
                        flag: None,
                        native_slot: Some(&table[idx]),
                        _not_send: std::marker::PhantomData,
                    });
                }
                if table[idx].load(Ordering::Acquire) == tid {
                    return None;
                }
            }
            return None;
        }
        flag.try_with(|active| {
            if active.replace(true) {
                None
            } else {
                Some(Self {
                    flag: Some(flag),
                    native_slot: None,
                    _not_send: std::marker::PhantomData,
                })
            }
        })
        .ok()
        .flatten()
    }
}

impl Drop for LogReentryGuard {
    fn drop(&mut self) {
        if let Some(slot) = self.native_slot {
            slot.store(0, Ordering::Release);
        } else if let Some(flag) = self.flag {
            let _ = flag.try_with(|active| active.set(false));
        }
    }
}

/// Policy engine that decides which healing action to apply.
pub struct HealingPolicy {
    /// Recorded healing attempts, including denied and observation-only decisions.
    pub total_heals: AtomicU64,
    /// Size clamps applied.
    pub size_clamps: AtomicU64,
    /// Null truncations applied.
    pub null_truncations: AtomicU64,
    /// Double frees ignored.
    pub double_frees: AtomicU64,
    /// Foreign frees ignored.
    pub foreign_frees: AtomicU64,
    /// Reallocs treated as malloc.
    pub realloc_as_mallocs: AtomicU64,
    /// Safe defaults returned.
    pub safe_defaults: AtomicU64,
    /// Safe variant upgrades.
    pub variant_upgrades: AtomicU64,
    /// Repairs counted but not logged because this thread was already
    /// generating evidence (or its TLS was unavailable during teardown).
    pub healing_log_reentry_drops: AtomicU64,
    /// Structured healing logging: 0 = follow `FRANKENLIBC_HEAL_LOG`
    /// (resolved lazily), 1 = forced off, 2 = forced on.
    healing_logging: AtomicU8,
    /// Lock-free per-action policy slots (0 = unset/default Heal, 1..=4 = [`ActionPolicy`]).
    action_policies: [AtomicU8; HealingActionKind::COUNT],
    /// Environment policy publication. 0 = unopened, 1 = loading, 2 = ready.
    /// Signal handlers must never mistake an in-progress load for default heal.
    action_policies_env_loaded: AtomicU8,
    /// Monotone decision id for healing evidence rows.
    healing_log_decision_seq: AtomicU64,
    /// Bounded JSONL healing evidence ring buffer.
    healing_logs: Mutex<VecDeque<String>>,
}

impl HealingPolicy {
    /// Create a policy without allocating, reading the environment, or
    /// entering libc. It must be usable from the very first allocation heal.
    #[must_use]
    pub const fn new() -> Self {
        // VecDeque::with_capacity here allocated while GLOBAL_POLICY's old
        // LazyLock was initializing. A repair during that allocation tried
        // to initialize the same LazyLock and deadlocked. Allocate the ring
        // only when emitting, after the reentry guard is established.
        Self {
            total_heals: AtomicU64::new(0),
            size_clamps: AtomicU64::new(0),
            null_truncations: AtomicU64::new(0),
            double_frees: AtomicU64::new(0),
            foreign_frees: AtomicU64::new(0),
            realloc_as_mallocs: AtomicU64::new(0),
            safe_defaults: AtomicU64::new(0),
            variant_upgrades: AtomicU64::new(0),
            healing_log_reentry_drops: AtomicU64::new(0),
            healing_logging: AtomicU8::new(0),
            action_policies: [
                AtomicU8::new(0),
                AtomicU8::new(0),
                AtomicU8::new(0),
                AtomicU8::new(0),
                AtomicU8::new(0),
                AtomicU8::new(0),
                AtomicU8::new(0),
            ],
            action_policies_env_loaded: AtomicU8::new(0),
            healing_log_decision_seq: AtomicU64::new(0),
            healing_logs: Mutex::new(VecDeque::new()),
        }
    }

    /// Set the disposition for an individual [`HealingActionKind`].
    pub fn set_action_policy(&self, kind: HealingActionKind, policy: ActionPolicy) {
        self.action_policies[kind.index()].store(policy as u8, Ordering::Release);
    }

    /// Parse a comma/semicolon-separated per-action healing policy specification
    /// into a staged table without mutating `self` unless every token is valid.
    fn parse_action_policy_spec(
        spec: &str,
    ) -> Result<([Option<ActionPolicy>; HealingActionKind::COUNT], usize), &'static str> {
        let mut staged = [None; HealingActionKind::COUNT];
        let mut applied = 0usize;
        for raw in spec.split([',', ';']) {
            let token = raw.trim();
            if token.is_empty() {
                continue;
            }
            let Some((lhs, rhs)) = token.split_once('=') else {
                return Err("healing action policy token missing '='");
            };
            let Some(policy) = ActionPolicy::from_name(rhs) else {
                return Err("unknown healing action disposition");
            };
            let key = lhs.trim();
            if key.eq_ignore_ascii_case("default") || key == "*" {
                staged.fill(Some(policy));
                applied += HealingActionKind::COUNT;
            } else {
                let Some(kind) = HealingActionKind::from_name(key) else {
                    return Err("unknown healing action kind");
                };
                staged[kind.index()] = Some(policy);
                applied += 1;
            }
        }
        Ok((staged, applied))
    }

    /// Parse and apply a comma-separated per-action healing policy specification
    /// such as `"ClampSize=heal,IgnoreDoubleFree=deny,IgnoreForeignFree=escalate"`.
    /// Supports `"default=<policy>"` to set all actions before more specific overrides.
    /// Validation is atomic: an invalid token leaves existing slots unchanged.
    pub fn apply_action_policy_spec(&self, spec: &str) -> Result<usize, &'static str> {
        let (staged, applied) = Self::parse_action_policy_spec(spec)?;
        for (idx, policy) in staged.into_iter().enumerate() {
            if let Some(p) = policy {
                self.action_policies[idx].store(p as u8, Ordering::Release);
            }
        }
        self.action_policies_env_loaded.store(2, Ordering::Release);
        Ok(applied)
    }

    /// Eagerly parse `FRANKENLIBC_HEALING_ACTION_POLICY` (intended for startup
    /// before signal handlers run). Never overwrites programmatic overrides.
    pub fn initialize_action_policy_from_env(&self) {
        self.ensure_action_policy_env_loaded();
    }

    fn ensure_action_policy_env_loaded(&self) {
        if self.action_policies_env_loaded.load(Ordering::Acquire) != 0 {
            return;
        }
        if runtime_signal_context().requires_signal_safe_path() {
            return;
        }
        if self
            .action_policies_env_loaded
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        if let Ok(spec) = std::env::var("FRANKENLIBC_HEALING_ACTION_POLICY")
            && let Ok((staged, _)) = Self::parse_action_policy_spec(&spec)
        {
            // Only populate unset slots (0) so programmatic overrides via
            // `set_action_policy` are never clobbered by lazy env loading.
            for (idx, policy) in staged.into_iter().enumerate() {
                if let Some(p) = policy {
                    let _ = self.action_policies[idx].compare_exchange(
                        0,
                        p as u8,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                }
            }
        }
        self.action_policies_env_loaded.store(2, Ordering::Release);
    }

    /// Read only published policy. No allocation, locks, TLS or environment
    /// access. An unset slot means Heal only after initialization completes.
    #[must_use]
    pub fn published_action_policy(&self, kind: HealingActionKind) -> Option<ActionPolicy> {
        let ready = self.action_policies_env_loaded.load(Ordering::Acquire) == 2;
        let raw = self.action_policies[kind.index()].load(Ordering::Acquire);
        ActionPolicy::from_u8(raw).or_else(|| (ready && raw == 0).then_some(ActionPolicy::Heal))
    }

    /// Query the active disposition for a [`HealingActionKind`].
    #[must_use]
    pub fn action_policy(&self, kind: HealingActionKind) -> ActionPolicy {
        let raw = self.action_policies[kind.index()].load(Ordering::Acquire);
        if let Some(policy) = ActionPolicy::from_u8(raw) {
            return policy;
        }
        self.ensure_action_policy_env_loaded();
        ActionPolicy::from_u8(self.action_policies[kind.index()].load(Ordering::Acquire))
            .unwrap_or(ActionPolicy::Heal)
    }

    /// Query the effective disposition for a concrete [`HealingAction`].
    #[must_use]
    pub fn effective_policy_for(&self, action: &HealingAction) -> ActionPolicy {
        match action.kind() {
            Some(kind) => self.action_policy(kind),
            None => ActionPolicy::Heal,
        }
    }

    /// True if the action is configured to apply repair (`Heal` or `Escalate`).
    #[must_use]
    pub fn should_apply_heal(&self, action: &HealingAction) -> bool {
        matches!(
            self.effective_policy_for(action),
            ActionPolicy::Heal | ActionPolicy::Escalate
        )
    }

    /// True if the action is configured to fail closed (`Deny`).
    #[must_use]
    pub fn should_deny(&self, action: &HealingAction) -> bool {
        matches!(self.effective_policy_for(action), ActionPolicy::Deny)
    }

    /// True if the action requires escalated reporting under either static
    /// severity rules or a per-action `Escalate` override.
    #[must_use]
    pub fn is_escalated_action(&self, action: &HealingAction) -> bool {
        matches!(self.effective_policy_for(action), ActionPolicy::Escalate)
            || healing_action_escalated(action)
    }

    /// Enable or disable structured healing evidence logging.
    pub fn set_healing_logging_enabled(&self, enabled: bool) {
        self.healing_logging
            .store(if enabled { 2 } else { 1 }, Ordering::Relaxed);
    }

    #[inline]
    fn healing_logging_active(&self) -> bool {
        match self.healing_logging.load(Ordering::Relaxed) {
            1 => false,
            2 => true,
            _ => heal_logging_env_enabled(),
        }
    }

    /// This policy's counters and process-wide runtime-file sink counters as
    /// the fields of one JSON object (no braces), also used by exit summaries.
    #[must_use]
    pub fn counters_json_fields(&self) -> String {
        let mut fields = String::new();
        let _ = self.write_counters_json_fields(&mut fields);
        fields
    }

    /// Write the counter fields without requiring a heap-backed destination.
    pub fn write_counters_json_fields(&self, output: &mut impl fmt::Write) -> fmt::Result {
        let _guard = LogReentryGuard::enter(&EMITTING_HEALING_LOG);
        let n = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let sink = runtime_log_snapshot();
        write!(
            output,
            "\"total_heals\":{},\"size_clamps\":{},\"null_truncations\":{},\
\"double_frees\":{},\"foreign_frees\":{},\"realloc_as_mallocs\":{},\
\"safe_defaults\":{},\"variant_upgrades\":{},\"healing_log_reentry_drops\":{},\
\"runtime_log_written_records\":{},\"runtime_log_dropped_records\":{},\
\"runtime_log_rate_limited_records\":{},\"runtime_log_admission_clock_failures\":{},\
\"runtime_log_short_writes\":{},\"runtime_log_write_failures\":{},\
\"runtime_log_open_failures\":{}",
            n(&self.total_heals),
            n(&self.size_clamps),
            n(&self.null_truncations),
            n(&self.double_frees),
            n(&self.foreign_frees),
            n(&self.realloc_as_mallocs),
            n(&self.safe_defaults),
            n(&self.variant_upgrades),
            n(&self.healing_log_reentry_drops),
            sink.written_records,
            sink.dropped_records,
            sink.rate_limited_records,
            sink.admission_clock_failures,
            sink.short_writes,
            sink.write_failures,
            sink.open_failures,
        )
    }

    /// Clear buffered healing evidence rows. A recursive diagnostic request
    /// is ignored rather than attempting to acquire a lock already held here.
    pub fn clear_healing_logs(&self) {
        let Some(_guard) = LogReentryGuard::enter(&EMITTING_HEALING_LOG) else {
            return;
        };
        self.healing_logs.lock().clear();
    }

    /// Export buffered healing evidence as deterministic JSONL. Recursive
    /// export returns an empty snapshot instead of locking the active writer.
    #[must_use]
    pub fn export_healing_log_jsonl(&self) -> String {
        let Some(_guard) = LogReentryGuard::enter(&EMITTING_HEALING_LOG) else {
            return String::new();
        };
        self.healing_logs
            .lock()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Record a healing action.
    ///
    /// @separation-pre: `Owns(HealingCounters) * Action(action)` with frame `F`.
    /// @separation-post: `Owns(HealingCounters')` where only relevant counters advance;
    /// frame `F` is preserved.
    /// @separation-frame: `F` (non-counter memory is untouched).
    /// @separation-alias: `repair_apply`.
    pub fn record(
        &self,
        api_family: &'static str,
        symbol: &'static str,
        action: &HealingAction,
        context: RepairLogContext,
    ) {
        self.record_counters(action);
        self.emit_healing_log(api_family, symbol, action, context, false, None);
    }

    /// Decide a bounded string repair before any payload, padding or NUL
    /// store. Counters track attempts. Use one disposition for both the
    /// decision and its log even if another thread changes the policy.
    #[must_use]
    pub fn record_string_write(
        &self,
        symbol: &'static str,
        mut action: HealingAction,
        address: usize,
    ) -> bool {
        let kind = match action {
            HealingAction::ClampSize { .. } => HealingActionKind::ClampSize,
            HealingAction::TruncateWithNull { .. } => HealingActionKind::TruncateWithNull,
            _ => return false,
        };
        self.ensure_action_policy_env_loaded();
        let policy = self
            .published_action_policy(kind)
            .unwrap_or(ActionPolicy::Deny);
        let allowed = matches!(policy, ActionPolicy::Heal | ActionPolicy::Escalate);
        if !allowed {
            match &mut action {
                HealingAction::ClampSize { clamped, .. } => *clamped = 0,
                HealingAction::TruncateWithNull { truncated, .. } => *truncated = 0,
                _ => return false,
            }
        }
        self.record_counters(&action);
        self.emit_healing_log(
            "string_memory",
            symbol,
            &action,
            RepairLogContext::new(0, Some(address)),
            false,
            Some(policy),
        );
        allowed
    }

    /// Record integrity rejection while allocation/validation state is borrowed.
    /// Only counters and an already-open JSONL sink are used. Heap-backed
    /// diagnostic mirrors and lazy environment/fd initialization would reenter
    /// the allocator while its validation guard is active.
    pub(crate) fn record_allocation_free(
        &self,
        api_family: &'static str,
        symbol: &'static str,
        action: &HealingAction,
        context: RepairLogContext,
    ) {
        self.record_counters(action);
        self.emit_healing_log(api_family, symbol, action, context, true, None);
    }

    fn record_counters(&self, action: &HealingAction) {
        if action.is_heal() {
            self.total_heals.fetch_add(1, Ordering::Relaxed);
        }

        match action {
            HealingAction::ClampSize { .. } => {
                self.size_clamps.fetch_add(1, Ordering::Relaxed);
            }
            HealingAction::TruncateWithNull { .. } => {
                self.null_truncations.fetch_add(1, Ordering::Relaxed);
            }
            HealingAction::IgnoreDoubleFree => {
                self.double_frees.fetch_add(1, Ordering::Relaxed);
            }
            HealingAction::IgnoreForeignFree => {
                self.foreign_frees.fetch_add(1, Ordering::Relaxed);
            }
            HealingAction::ReallocAsMalloc { .. } => {
                self.realloc_as_mallocs.fetch_add(1, Ordering::Relaxed);
            }
            HealingAction::ReturnSafeDefault => {
                self.safe_defaults.fetch_add(1, Ordering::Relaxed);
            }
            HealingAction::UpgradeToSafeVariant => {
                self.variant_upgrades.fetch_add(1, Ordering::Relaxed);
            }
            HealingAction::None => {}
        }
    }

    /// Decide healing for a copy/memory operation with bounds.
    #[inline(always)]
    #[must_use]
    pub fn heal_copy_bounds(
        &self,
        requested: usize,
        src_remaining: Option<usize>,
        dst_remaining: Option<usize>,
    ) -> HealingAction {
        let available = match (src_remaining, dst_remaining) {
            (Some(s), Some(d)) => s.min(d),
            (Some(s), None) => s,
            (None, Some(d)) => d,
            (None, None) => return HealingAction::None,
        };

        if requested > available {
            let clamped = match self.action_policy(HealingActionKind::ClampSize) {
                ActionPolicy::Deny => 0,
                ActionPolicy::Heal | ActionPolicy::LogOnly | ActionPolicy::Escalate => available,
            };
            HealingAction::ClampSize { requested, clamped }
        } else {
            HealingAction::None
        }
    }

    /// Decide healing for a string operation with destination bounds.
    #[inline(always)]
    #[must_use]
    pub fn heal_string_bounds(
        &self,
        src_len: usize,
        dst_remaining: Option<usize>,
    ) -> HealingAction {
        match dst_remaining {
            Some(0) => HealingAction::ClampSize {
                requested: src_len,
                clamped: 0,
            },
            Some(remaining) if src_len >= remaining => {
                let truncated = match self.action_policy(HealingActionKind::TruncateWithNull) {
                    ActionPolicy::Deny => 0,
                    ActionPolicy::Heal | ActionPolicy::LogOnly | ActionPolicy::Escalate => {
                        remaining.saturating_sub(1) // leave room for null
                    }
                };
                HealingAction::TruncateWithNull {
                    requested: src_len,
                    truncated,
                }
            }
            _ => HealingAction::None,
        }
    }

    fn emit_healing_log(
        &self,
        api_family: &'static str,
        symbol: &'static str,
        action: &HealingAction,
        context: RepairLogContext,
        allocation_free: bool,
        selected_policy: Option<ActionPolicy>,
    ) {
        if !action.is_heal() {
            return;
        }
        let signal_context = runtime_signal_context();
        let signal_safe_path = allocation_free || signal_context.requires_signal_safe_path();
        if signal_safe_path {
            match RUNTIME_LOG_FD.load(Ordering::Acquire) {
                0.. => {}
                RUNTIME_LOG_UNINITIALIZED | RUNTIME_LOG_INITIALIZING => {
                    runtime_log::note_dropped();
                    return;
                }
                _ => return,
            }
        }
        // Never touch global-dynamic Rust TLS from a signal handler. Signal
        // records use only their stack buffer, atomics, and one O_APPEND
        // writev; nested/concurrent handlers therefore need no shared guard.
        let _thread_guard = if signal_safe_path {
            None
        } else {
            let guard = LogReentryGuard::enter(&EMITTING_HEALING_LOG);
            if guard.is_none() {
                self.healing_log_reentry_drops
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
            guard
        };
        // FRANKENLIBC_HEAL_LOG controls only the heap-backed diagnostic
        // ledger/ring. The deployed FRANKENLIBC_LOG sink is independent: when
        // configured, it attempts bounded admission even if the mirror is off.
        let mirror_active = !signal_safe_path && self.healing_logging_active();
        let runtime_sink_active = if signal_safe_path {
            true
        } else {
            initialize_runtime_log_fd() >= 0
        };
        if !mirror_active && !runtime_sink_active {
            return;
        }

        let decision_id = DecisionId::from_raw(
            self.healing_log_decision_seq
                .fetch_add(1, Ordering::Relaxed)
                + 1,
        );
        let event_seq = next_runtime_log_sequence();
        let runtime_mode = runtime_mode_label();
        let action_policy = if let Some(selected) = selected_policy {
            selected
        } else if signal_safe_path {
            action
                .kind()
                .and_then(|k| {
                    ActionPolicy::from_u8(self.action_policies[k.index()].load(Ordering::Acquire))
                })
                .unwrap_or(ActionPolicy::Heal)
        } else {
            self.effective_policy_for(action)
        };
        let mut line = RuntimeLogBuffer::new();
        if write_healing_log_line(
            &mut line,
            RepairLogRecord {
                event_seq,
                decision_id,
                api_family,
                symbol,
                action,
                action_policy,
                context,
                runtime_mode,
                signal_context: signal_context.is_inside(),
                signal_context_known: signal_context.is_known(),
            },
        )
        .is_err()
        {
            runtime_log::note_dropped();
            return;
        }
        if runtime_sink_active {
            if signal_safe_path {
                append_to_runtime_log_with_fd(
                    RUNTIME_LOG_FD.load(Ordering::Acquire),
                    line.as_str(),
                    true,
                );
            } else {
                append_to_runtime_log(line.as_str());
            }
        }

        // A signal handler may have interrupted either allocator or evidence
        // lock ownership on this thread. The deployed JSONL record above is
        // complete; do not enter the heap-backed diagnostic mirrors here.
        if signal_safe_path {
            return;
        }

        if mirror_active {
            let trace_id = decision_id.scoped_trace_id("membrane::heal");
            crate::evidence_ledger::global_evidence_ledger().record_healing(
                action,
                trace_id,
                decision_id,
                api_family,
                symbol,
            );
            self.push_healing_log_line(line.as_str().to_owned());
        }
    }

    fn push_healing_log_line(&self, line: String) {
        let mut logs = self.healing_logs.lock();
        while logs.len() >= HEALING_LOG_CAPACITY {
            let _ = logs.pop_front();
        }
        logs.push_back(line);
    }
}

impl Default for HealingPolicy {
    fn default() -> Self {
        Self::new()
    }
}

/// `FRANKENLIBC_HEAL_LOG`, resolved once and reentrancy-safe: a heal recorded
/// while the variable is being read (the read itself runs fl string ops)
/// sees "off" instead of recursing.
// 0 = unresolved, 1 = resolving, 2 = off, 3 = on.
static HEALING_LOG_STATE: AtomicU8 = AtomicU8::new(0);

fn heal_logging_env_enabled() -> bool {
    match HEALING_LOG_STATE.load(Ordering::Acquire) {
        2 | 1 => false,
        3 => true,
        _ => {
            if HEALING_LOG_STATE
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return HEALING_LOG_STATE.load(Ordering::Acquire) == 3;
            }
            let on = heal_logging_enabled_by_default();
            HEALING_LOG_STATE.store(if on { 3 } else { 2 }, Ordering::Release);
            on
        }
    }
}

fn heal_logging_enabled_by_default() -> bool {
    match std::env::var("FRANKENLIBC_HEAL_LOG") {
        Ok(value) => {
            let trimmed = value.trim();
            !(trimmed.eq_ignore_ascii_case("0")
                || trimmed.eq_ignore_ascii_case("false")
                || trimmed.eq_ignore_ascii_case("off")
                || trimmed.eq_ignore_ascii_case("no"))
        }
        Err(_) => true,
    }
}

const RUNTIME_LOG_UNINITIALIZED: i32 = -3;
const RUNTIME_LOG_INITIALIZING: i32 = -2;
const RUNTIME_LOG_DISABLED: i32 = -1;

/// Owned process-wide `FRANKENLIBC_LOG` descriptor. Non-negative values are
/// live descriptors; negative values are explicit initialization states.
#[doc(hidden)]
pub static RUNTIME_LOG_FD: AtomicI32 = AtomicI32::new(RUNTIME_LOG_UNINITIALIZED);

/// Seed the heal-logging toggle and runtime log fd if not yet initialized,
/// avoiding `std::env::var` heap allocations during `.init_array` startup.
pub fn seed_runtime_log_if_unset(heal_log_enabled: bool, disable_log_fd: bool) {
    let _ = HEALING_LOG_STATE.compare_exchange(
        0,
        if heal_log_enabled { 3 } else { 2 },
        Ordering::Release,
        Ordering::Relaxed,
    );
    if disable_log_fd {
        let _ = RUNTIME_LOG_FD.compare_exchange(
            RUNTIME_LOG_UNINITIALIZED,
            RUNTIME_LOG_DISABLED,
            Ordering::Release,
            Ordering::Relaxed,
        );
    }
}

/// Resolve logging controls and open the runtime sink before user code can
/// install a signal handler. Safe to call repeatedly.
pub fn initialize_runtime_log() {
    // Repair rows include runtime_mode and per-action disposition; resolve
    // environment-backed caches here so signal-time formatting is atomic only.
    let _ = crate::config::safety_level();
    global_healing_policy().initialize_action_policy_from_env();
    let _ = heal_logging_env_enabled();
    if initialize_runtime_log_fd() >= 0 {
        let _ = COUNTER_OWNER.compare_exchange(
            0,
            u64::from(runtime_log::process_id()),
            Ordering::Release,
            Ordering::Relaxed,
        );
    }
}

fn initialize_runtime_log_fd() -> i32 {
    let current = RUNTIME_LOG_FD.load(Ordering::Acquire);
    if current != RUNTIME_LOG_UNINITIALIZED {
        return current;
    }
    if RUNTIME_LOG_FD
        .compare_exchange(
            RUNTIME_LOG_UNINITIALIZED,
            RUNTIME_LOG_INITIALIZING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return RUNTIME_LOG_FD.load(Ordering::Acquire);
    }

    let fd = std::env::var_os("FRANKENLIBC_LOG")
        .filter(|path| !path.is_empty())
        .and_then(|path| runtime_log::open_fd(&path))
        .unwrap_or(RUNTIME_LOG_DISABLED);
    RUNTIME_LOG_FD.store(fd, Ordering::Release);
    fd
}

/// Append to a configured regular file. Linux writes borrow the record and
/// newline in one raw writev, rather than allocating another String or calling
/// back into the interposed write/cancellation path. Oversized and failed
/// writes are counted; positive short writes are never retried piecemeal.
fn append_to_runtime_log(line: &str) {
    append_to_runtime_log_with_limit(line, true);
}

fn append_to_runtime_log_with_limit(line: &str, rate_limited: bool) {
    let signal_safe_path = runtime_signal_context().requires_signal_safe_path();
    let fd = if signal_safe_path {
        RUNTIME_LOG_FD.load(Ordering::Acquire)
    } else {
        let Some(_guard) = LogReentryGuard::enter(&WRITING_RUNTIME_LOG) else {
            runtime_log::note_dropped();
            return;
        };
        return append_to_runtime_log_with_fd(initialize_runtime_log_fd(), line, rate_limited);
    };
    append_to_runtime_log_with_fd(fd, line, rate_limited);
}

fn append_to_runtime_log_with_fd(fd: i32, line: &str, rate_limited: bool) {
    match fd {
        0.. if !rate_limited || runtime_log::admit_record() => runtime_log::append_fd(fd, line),
        0.. => {}
        RUNTIME_LOG_DISABLED => runtime_log::note_unavailable(),
        RUNTIME_LOG_UNINITIALIZED | RUNTIME_LOG_INITIALIZING => runtime_log::note_dropped(),
        _ => runtime_log::note_dropped(),
    }
}

/// Append one JSONL record to the `FRANKENLIBC_LOG` file, if one is set:
/// the sink for evidence produced outside the healing policy (membrane
/// denials, the process-exit counter summary).
pub fn append_runtime_log_record(line: &str) {
    append_to_runtime_log(line);
}

/// Append the one process-exit summary without consuming the adverse-event
/// rate budget. This record must remain observable because it reports how many
/// repair/deny rows the limiter suppressed.
pub fn append_runtime_log_summary_record(line: &str) {
    append_to_runtime_log_with_limit(line, false);
}

/// Whether startup opened a live runtime evidence sink.
#[inline(always)]
#[must_use]
pub fn runtime_log_is_configured() -> bool {
    RUNTIME_LOG_FD.load(Ordering::Acquire) >= 0
}

/// Account for a record that could not be formatted or emitted.
pub fn note_runtime_log_drop() {
    runtime_log::note_dropped();
}

/// Reopen an already-initialized runtime evidence sink in a freshly forked
/// child.
///
/// A disabled sink remains disabled. Only an inherited live file is reopened,
/// so the child gets a distinct open file description and observes path
/// rotation independently of the parent. If the configured replacement cannot
/// be opened, the inherited descriptor remains live so evidence is not lost;
/// the open-failure counter makes that fallback visible in the exit summary.
///
/// # Safety
///
/// This must run only in the freshly forked, single-threaded child after the
/// allocator and membrane fork guards have been released. The surviving
/// thread must not be inside [`append_runtime_log_record`] or
/// [`HealingPolicy::record`]. Fork-like callers must keep every blockable signal
/// masked from immediately before clone until this function has replaced the
/// inherited descriptor.
#[allow(unsafe_code)]
pub unsafe fn reopen_runtime_log_in_fork_child() {
    crate::ptr_validator::reset_validation_context_in_fork_child();
    for slot in &NATIVE_EMITTING_HEALING_TIDS {
        slot.store(0, Ordering::Release);
    }
    for slot in &NATIVE_WRITING_RUNTIME_TIDS {
        slot.store(0, Ordering::Release);
    }
    let inherited = RUNTIME_LOG_FD.load(Ordering::Acquire);
    if inherited < 0 {
        return;
    }

    runtime_log::reset_rate_limit_after_fork();
    let Some(path) = std::env::var_os("FRANKENLIBC_LOG").filter(|path| !path.is_empty()) else {
        let replaced = RUNTIME_LOG_FD.swap(RUNTIME_LOG_DISABLED, Ordering::AcqRel);
        runtime_log::close_fd(replaced);
        return;
    };
    let Some(reopened) = runtime_log::open_fd(&path) else {
        return;
    };
    let replaced = RUNTIME_LOG_FD.swap(reopened, Ordering::AcqRel);
    runtime_log::close_fd(replaced);
}

#[cfg(test)]
fn append_line(file: &std::fs::File, line: &str) {
    runtime_log::append_line(file, line);
}

/// Process id used in stack-formatted deployed records.
#[must_use]
pub fn runtime_log_process_id() -> u32 {
    let pid = runtime_log::process_id();
    let owner = COUNTER_OWNER.load(Ordering::Acquire);
    if owner != 0 && owner != u64::from(pid) {
        note_unattributed_runtime_counters();
    }
    pid
}

fn healing_log_level(action: &HealingAction) -> &'static str {
    if healing_action_escalated(action) {
        "warn"
    } else {
        "info"
    }
}

fn healing_action_escalated(action: &HealingAction) -> bool {
    matches!(
        action,
        HealingAction::ReturnSafeDefault | HealingAction::UpgradeToSafeVariant
    )
}

fn runtime_mode_label() -> &'static str {
    match crate::config::safety_level() {
        crate::config::SafetyLevel::Strict => "strict",
        crate::config::SafetyLevel::Hardened => "hardened",
        crate::config::SafetyLevel::Off => "off",
    }
}

fn healing_action_name(action: &HealingAction) -> &'static str {
    match action {
        HealingAction::ClampSize { .. } => "ClampSize",
        HealingAction::TruncateWithNull { .. } => "TruncateWithNull",
        HealingAction::IgnoreDoubleFree => "IgnoreDoubleFree",
        HealingAction::IgnoreForeignFree => "IgnoreForeignFree",
        HealingAction::ReallocAsMalloc { .. } => "ReallocAsMalloc",
        HealingAction::ReturnSafeDefault => "ReturnSafeDefault",
        HealingAction::UpgradeToSafeVariant => "UpgradeToSafeVariant",
        HealingAction::None => "None",
    }
}

fn write_healing_action_details(
    output: &mut impl fmt::Write,
    action: &HealingAction,
) -> fmt::Result {
    match action {
        HealingAction::ClampSize { requested, clamped } => {
            write!(
                output,
                "{{\"requested\":{requested},\"clamped\":{clamped}}}"
            )
        }
        HealingAction::TruncateWithNull {
            requested,
            truncated,
        } => {
            write!(
                output,
                "{{\"requested\":{requested},\"truncated\":{truncated}}}"
            )
        }
        HealingAction::ReallocAsMalloc { size } => {
            write!(output, "{{\"size\":{size}}}")
        }
        HealingAction::IgnoreDoubleFree
        | HealingAction::IgnoreForeignFree
        | HealingAction::ReturnSafeDefault
        | HealingAction::UpgradeToSafeVariant
        | HealingAction::None => output.write_str("{}"),
    }
}

struct RepairLogRecord<'a> {
    event_seq: u64,
    decision_id: DecisionId,
    api_family: &'static str,
    symbol: &'static str,
    action: &'a HealingAction,
    action_policy: ActionPolicy,
    context: RepairLogContext,
    runtime_mode: &'static str,
    signal_context: bool,
    signal_context_known: bool,
}

fn write_healing_log_line(
    output: &mut RuntimeLogBuffer,
    record: RepairLogRecord<'_>,
) -> fmt::Result {
    let RepairLogRecord {
        event_seq,
        decision_id,
        api_family,
        symbol,
        action,
        action_policy,
        context,
        runtime_mode,
        signal_context,
        signal_context_known,
    } = record;
    let escalated = matches!(action_policy, ActionPolicy::Escalate | ActionPolicy::Deny)
        || healing_action_escalated(action);
    let level = match action_policy {
        ActionPolicy::Deny => "error",
        ActionPolicy::Escalate => "warn",
        ActionPolicy::Heal | ActionPolicy::LogOnly => healing_log_level(action),
    };
    let outcome = match action_policy {
        ActionPolicy::Deny => "deny",
        ActionPolicy::LogOnly => "observe",
        ActionPolicy::Heal | ActionPolicy::Escalate => "repair",
    };
    write!(
        output,
        "{{\"event\":\"repair\",\"seq\":{event_seq},\"trace_id\":\"membrane::heal::{:016x}\",\
\"decision_id\":{},\"schema_version\":\"{}\",\"pid\":{},\"bead_id\":\"{HEALING_BEAD_ID}\",\
\"runtime_mode\":\"{}\",\"level\":\"{level}\",\"api_family\":",
        decision_id.as_u64(),
        decision_id.as_u64(),
        MEMBRANE_SCHEMA_VERSION,
        runtime_log_process_id(),
        runtime_mode,
    )?;
    write_runtime_log_json_string(output, api_family)?;
    output.write_str(",\"symbol\":")?;
    write_runtime_log_json_string(output, symbol)?;
    write!(
        output,
        ",\"action\":\"Repair\",\"decision_path\":\"record\",\"outcome\":\"{outcome}\",\
\"healing_action\":\"{}\",\"action_policy\":\"{}\",\"escalated\":{escalated},\"errno\":{}",
        healing_action_name(action),
        action_policy.as_str(),
        context.errno,
    )?;
    if runtime_mode == "hardened"
        && let Some(address) = context.address
    {
        write!(output, ",\"address\":\"{address:#x}\"")?;
    }
    write!(
        output,
        ",\"signal_context\":{signal_context},\"signal_context_known\":{signal_context_known},\"details\":"
    )?;
    write_healing_action_details(output, action)?;
    output.write_str("}")
}

/// Recommended default healing action for a Gröbner canonical root-cause class.
///
/// This maps the reduced root-cause classification from sparse recovery into
/// a deterministic healing suggestion. The mapping is advisory — callers may
/// override based on mode/context. No unsafe semantic changes are made.
#[must_use]
pub fn recommended_healing_for_canonical_class(class_id: u8) -> HealingAction {
    use crate::grobner;

    match class_id {
        grobner::CANONICAL_CLASS_NONE => HealingAction::None,
        // Temporal/provenance faults: stale data → safe defaults.
        grobner::CANONICAL_CLASS_TEMPORAL => HealingAction::ReturnSafeDefault,
        // Congestion: resource pressure → clamp sizes to relieve load.
        grobner::CANONICAL_CLASS_CONGESTION => HealingAction::ClampSize {
            requested: 0,
            clamped: 0,
        },
        // Topological complexity: complex paths → upgrade to safe variant.
        grobner::CANONICAL_CLASS_TOPOLOGICAL => HealingAction::UpgradeToSafeVariant,
        // Regime shift: transitional state → safe defaults until stable.
        grobner::CANONICAL_CLASS_REGIME => HealingAction::ReturnSafeDefault,
        // Numeric exceptional: floating-point edge cases → clamp values.
        grobner::CANONICAL_CLASS_NUMERIC => HealingAction::ClampSize {
            requested: 0,
            clamped: 0,
        },
        // Resource admissibility: constraints → upgrade to safe variant.
        grobner::CANONICAL_CLASS_ADMISSIBILITY => HealingAction::UpgradeToSafeVariant,
        // Compound (multiple irreducible causes): conservative safe default.
        _ => HealingAction::ReturnSafeDefault,
    }
}

/// Global healing policy instance. Static construction must never enter the
/// allocator; even first-use repairs can safely access these zeroed counters.
static GLOBAL_POLICY: HealingPolicy = HealingPolicy::new();

static POLICY_COUNTERS: [(&str, &AtomicU64); 9] = [
    ("total_heals", &GLOBAL_POLICY.total_heals),
    ("size_clamps", &GLOBAL_POLICY.size_clamps),
    ("null_truncations", &GLOBAL_POLICY.null_truncations),
    ("double_frees", &GLOBAL_POLICY.double_frees),
    ("foreign_frees", &GLOBAL_POLICY.foreign_frees),
    ("realloc_as_mallocs", &GLOBAL_POLICY.realloc_as_mallocs),
    ("safe_defaults", &GLOBAL_POLICY.safe_defaults),
    ("variant_upgrades", &GLOBAL_POLICY.variant_upgrades),
    (
        "healing_log_reentry_drops",
        &GLOBAL_POLICY.healing_log_reentry_drops,
    ),
];

const COUNTER_COUNT: usize = POLICY_COUNTERS.len() + runtime_log::SINK_COUNTERS.len();
static INHERITED: [AtomicU64; COUNTER_COUNT] = [const { AtomicU64::new(0) }; COUNTER_COUNT];
static INHERITED_DENIALS: AtomicU64 = AtomicU64::new(0);
static COUNTER_OWNER: AtomicU64 = AtomicU64::new(0);
static COUNTER_PARENT: AtomicU64 = AtomicU64::new(0);
static UNATTRIBUTED: AtomicU8 = AtomicU8::new(0);

fn counters() -> impl Iterator<Item = (&'static str, &'static AtomicU64)> {
    POLICY_COUNTERS
        .iter()
        .chain(&runtime_log::SINK_COUNTERS)
        .copied()
}

/// A separate process sharing these counters (or an untracked child) cannot
/// provide private deltas. This condition sticks through further forks.
pub fn note_unattributed_runtime_counters() {
    UNATTRIBUTED.store(1, Ordering::Release);
}

/// Called once in a private fork child with signals blocked, before reopening
/// the sink. Read the child's frozen copy, never a pre-fork parent estimate.
/// A vanished writer may have updated only part of an event. Subtract each
/// counter independently before checking any cross-counter invariants.
pub fn snapshot_runtime_counters_in_fork_child(denials: u64) {
    let parent = COUNTER_OWNER.load(Ordering::Acquire);
    let child = u64::from(runtime_log::process_id());
    if parent == 0 || parent == child {
        note_unattributed_runtime_counters();
        return;
    }
    for ((_, counter), inherited) in counters().zip(&INHERITED) {
        inherited.store(counter.load(Ordering::Relaxed), Ordering::Relaxed);
    }
    INHERITED_DENIALS.store(denials, Ordering::Relaxed);
    COUNTER_PARENT.store(parent, Ordering::Relaxed);
    COUNTER_OWNER.store(child, Ordering::Release);
}

/// Append attribution for all flat summary counters, which remain cumulative.
pub fn write_runtime_counter_origin(out: &mut impl fmt::Write) -> fmt::Result {
    let pid = u64::from(runtime_log_process_id());
    if pid == 0
        || COUNTER_OWNER.load(Ordering::Acquire) != pid
        || UNATTRIBUTED.load(Ordering::Acquire) != 0
    {
        return out.write_str(",\"counter_scope\":\"unattributed\"");
    }
    write_counter_baseline(
        out,
        COUNTER_PARENT.load(Ordering::Relaxed),
        INHERITED_DENIALS.load(Ordering::Relaxed),
        &INHERITED,
    )
}

fn write_counter_baseline(
    out: &mut impl fmt::Write,
    parent: u64,
    denials: u64,
    inherited: &[AtomicU64; COUNTER_COUNT],
) -> fmt::Result {
    let scope = if parent == 0 { "image" } else { "fork" };
    write!(
        out,
        ",\"counter_scope\":\"{scope}\",\"counter_parent_pid\":{parent},\
\"counter_baseline\":{{\"denials\":{denials}"
    )?;
    for ((name, _), value) in counters().zip(inherited) {
        write!(out, ",\"{name}\":{}", value.load(Ordering::Relaxed))?;
    }
    out.write_str("}")
}

/// Access the global healing policy.
#[must_use]
pub fn global_healing_policy() -> &'static HealingPolicy {
    &GLOBAL_POLICY
}

/// Inspect the policy without starting or waiting for initialization.
/// It is now const-initialized, so diagnostic readers always see a ready
/// policy, possibly with zero counters and an empty, unallocated ring.
#[must_use]
pub fn initialized_healing_policy() -> Option<&'static HealingPolicy> {
    Some(&GLOBAL_POLICY)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn record_test(policy: &HealingPolicy, action: &HealingAction) {
        policy.record(
            "test",
            "healing_policy",
            action,
            RepairLogContext::new(0, None),
        );
    }

    #[test]
    fn string_write_policy_waits_for_publication_without_spinning() {
        let policy = HealingPolicy::new();
        let kind = HealingActionKind::ClampSize;
        assert_eq!(policy.published_action_policy(kind), None);
        policy
            .action_policies_env_loaded
            .store(1, Ordering::Release);
        let action = HealingAction::ClampSize {
            requested: 9,
            clamped: 8,
        };
        assert!(!policy.record_string_write("strncpy", action, 1));
        assert_eq!(policy.published_action_policy(kind), None);
        policy
            .action_policies_env_loaded
            .store(2, Ordering::Release);
        assert_eq!(
            policy.published_action_policy(kind),
            Some(ActionPolicy::Heal)
        );
        assert!(policy.record_string_write("strncpy", action, 1));
        policy.set_action_policy(kind, ActionPolicy::Deny);
        assert!(!policy.record_string_write("strncpy", action, 1));
        assert_eq!(policy.size_clamps.load(Ordering::Relaxed), 3);
    }

    /// The FRANKENLIBC_LOG sink appends whole newline-terminated lines and
    /// keeps what the file already held (bd-rc0923-epic-eeuy4f.16).
    #[test]
    fn runtime_log_appends_whole_lines() {
        let path = std::env::temp_dir().join(format!(
            "frankenlibc-heal-log-{}-{:?}.jsonl",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, "{\"existing\":1}\n").unwrap();
        let file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        append_line(&file, "{\"a\":1}");
        append_line(&file, "{\"b\":2}");
        let written = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(written, "{\"existing\":1}\n{\"a\":1}\n{\"b\":2}\n");
    }

    #[test]
    fn fixed_runtime_record_escapes_json_without_allocation_backing() {
        let mut line = RuntimeLogBuffer::new();
        write_healing_log_line(
            &mut line,
            RepairLogRecord {
                event_seq: 7,
                decision_id: DecisionId::from_raw(42),
                api_family: "string\nmemory",
                symbol: "str\"len\\probe",
                action: &HealingAction::ReturnSafeDefault,
                action_policy: ActionPolicy::Heal,
                context: RepairLogContext::new(0, Some(0xdead_beef)),
                runtime_mode: "hardened",
                signal_context: false,
                signal_context_known: true,
            },
        )
        .unwrap();
        let row: Value = serde_json::from_str(line.as_str()).unwrap();
        assert_eq!(row["trace_id"], "membrane::heal::000000000000002a");
        assert_eq!(row["seq"], 7);
        assert_eq!(row["api_family"], "string\nmemory");
        assert_eq!(row["symbol"], "str\"len\\probe");
        assert_eq!(row["errno"], 0);
        assert_eq!(row["address"], "0xdeadbeef");
        assert_eq!(row["signal_context"], false);
        assert_eq!(row["signal_context_known"], true);
        assert_eq!(row["details"], serde_json::json!({}));
    }

    #[test]
    fn fixed_runtime_record_rejects_overflow() {
        let mut line = RuntimeLogBuffer::new();
        assert!(
            line.write_str(&"x".repeat(RUNTIME_LOG_BUFFER_BYTES))
                .is_err()
        );
        assert!(line.as_str().is_empty());
    }

    #[test]
    fn clamp_size_when_exceeding_bounds() {
        let policy = HealingPolicy::new();
        let action = policy.heal_copy_bounds(1000, Some(500), Some(800));
        assert_eq!(
            action,
            HealingAction::ClampSize {
                requested: 1000,
                clamped: 500
            }
        );
    }

    #[test]
    fn no_heal_when_within_bounds() {
        let policy = HealingPolicy::new();
        let action = policy.heal_copy_bounds(100, Some(500), Some(800));
        assert_eq!(action, HealingAction::None);
    }

    #[test]
    fn no_heal_when_no_bounds_known() {
        let policy = HealingPolicy::new();
        let action = policy.heal_copy_bounds(1000, None, None);
        assert_eq!(action, HealingAction::None);
    }

    #[test]
    fn truncate_string_when_exceeding_dst() {
        let policy = HealingPolicy::new();
        let action = policy.heal_string_bounds(100, Some(50));
        assert_eq!(
            action,
            HealingAction::TruncateWithNull {
                requested: 100,
                truncated: 49
            }
        );
    }

    #[test]
    fn record_increments_counters() {
        let policy = HealingPolicy::new();
        record_test(&policy, &HealingAction::IgnoreDoubleFree);
        record_test(&policy, &HealingAction::IgnoreDoubleFree);
        record_test(
            &policy,
            &HealingAction::ClampSize {
                requested: 10,
                clamped: 5,
            },
        );

        assert_eq!(policy.total_heals.load(Ordering::Relaxed), 3);
        assert_eq!(policy.double_frees.load(Ordering::Relaxed), 2);
        assert_eq!(policy.size_clamps.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn none_is_not_a_heal() {
        assert!(!HealingAction::None.is_heal());
        assert!(HealingAction::IgnoreDoubleFree.is_heal());
        assert!(HealingAction::ReturnSafeDefault.is_heal());
    }

    #[test]
    fn canonical_class_none_yields_no_healing() {
        use crate::grobner::CANONICAL_CLASS_NONE;
        let action = recommended_healing_for_canonical_class(CANONICAL_CLASS_NONE);
        assert_eq!(action, HealingAction::None);
    }

    #[test]
    fn canonical_class_mapping_covers_all_classes() {
        use crate::grobner;
        for class_id in 0..grobner::NUM_CANONICAL_CLASSES as u8 {
            let action = recommended_healing_for_canonical_class(class_id);
            if class_id == grobner::CANONICAL_CLASS_NONE {
                assert!(!action.is_heal());
            } else {
                assert!(
                    action.is_heal(),
                    "Class {} should produce a healing action",
                    class_id
                );
            }
        }
    }

    #[test]
    fn canonical_class_out_of_range_returns_safe_default() {
        let action = recommended_healing_for_canonical_class(255);
        assert_eq!(action, HealingAction::ReturnSafeDefault);
    }

    #[test]
    fn healing_log_export_contains_required_fields() {
        let policy = HealingPolicy::new();
        policy.set_healing_logging_enabled(true);
        policy.clear_healing_logs();

        policy.record(
            "string_memory",
            "memcpy",
            &HealingAction::ClampSize {
                requested: 32,
                clamped: 8,
            },
            RepairLogContext::new(0, Some(0x1234)),
        );

        let jsonl = policy.export_healing_log_jsonl();
        let row: Value = serde_json::from_str(jsonl.trim()).expect("row must be valid JSON");
        assert_eq!(row["bead_id"], HEALING_BEAD_ID);
        assert_eq!(row["event"], "repair");
        assert_eq!(row["action"], "Repair");
        assert_eq!(row["symbol"], "memcpy");
        assert!(row["pid"].as_u64().is_some_and(|pid| pid > 0));
        assert_eq!(row["api_family"], "string_memory");
        assert_eq!(row["decision_path"], "record");
        assert_eq!(row["outcome"], "repair");
        assert_eq!(row["healing_action"], "ClampSize");
        assert_eq!(row["errno"], 0);
        assert_eq!(row["level"], "info");
        assert_eq!(row["details"]["requested"], 32);
        assert_eq!(row["details"]["clamped"], 8);
        assert!(
            row["trace_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("membrane::heal::"))
        );
        assert!(row["decision_id"].as_u64().is_some_and(|id| id > 0));
        assert_eq!(row["schema_version"].as_str(), Some("1.0"));
    }

    #[test]
    fn escalated_healing_actions_emit_warn_level() {
        let policy = HealingPolicy::new();
        policy.set_healing_logging_enabled(true);
        policy.clear_healing_logs();

        record_test(&policy, &HealingAction::ReturnSafeDefault);

        let jsonl = policy.export_healing_log_jsonl();
        let row: Value = serde_json::from_str(jsonl.trim()).expect("row must be valid JSON");
        assert_eq!(row["healing_action"], "ReturnSafeDefault");
        assert_eq!(row["level"], "warn");
        assert_eq!(row["escalated"], true);
    }

    #[test]
    fn none_action_does_not_emit_healing_log_row() {
        let policy = HealingPolicy::new();
        policy.set_healing_logging_enabled(true);
        policy.clear_healing_logs();

        record_test(&policy, &HealingAction::None);

        assert!(
            policy.export_healing_log_jsonl().trim().is_empty(),
            "HealingAction::None should not produce evidence rows"
        );
    }

    #[test]
    fn healing_log_capacity_is_bounded() {
        let policy = HealingPolicy::new();
        policy.set_healing_logging_enabled(true);
        policy.clear_healing_logs();

        for i in 0..(HEALING_LOG_CAPACITY + 32) {
            record_test(&policy, &HealingAction::ReallocAsMalloc { size: i });
        }

        let row_count = policy
            .export_healing_log_jsonl()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count();
        assert_eq!(row_count, HEALING_LOG_CAPACITY);
    }

    // ═══════════════════════════════════════════════════════════════
    // FORMAL PROOF: Healing Never Produces UB
    //
    // Theorem: Every healing action's output satisfies the
    // invariant that the effective parameters are SAFE —
    // clamped sizes never exceed bounds, truncated strings have
    // null termination room, and no action can widen a buffer.
    //
    // This is the core hardened-mode safety property: healing
    // prevents UB propagation by construction.
    // ═══════════════════════════════════════════════════════════════

    #[test]
    fn proof_healing_never_widens_bounds() {
        let policy = HealingPolicy::new();

        // For any requested > available, ClampSize.clamped <= available
        let test_pairs = [
            (100usize, Some(50usize), Some(80usize)), // min(50,80) = 50
            (100, Some(200), Some(30)),               // 30
            (100, Some(50), None),                    // 50
            (100, None, Some(30)),                    // 30
            (usize::MAX, Some(0), Some(0)),           // 0
            (0, Some(100), Some(100)),                // no clamp needed
        ];

        for &(requested, src_rem, dst_rem) in &test_pairs {
            let action = policy.heal_copy_bounds(requested, src_rem, dst_rem);
            match action {
                HealingAction::ClampSize { clamped, .. } => {
                    let available = match (src_rem, dst_rem) {
                        (Some(s), Some(d)) => s.min(d),
                        (Some(s), None) => s,
                        (None, Some(d)) => d,
                        (None, None) => unreachable!(),
                    };
                    assert!(
                        clamped <= available,
                        "Clamp widened: clamped={clamped}, available={available}"
                    );
                }
                HealingAction::None => {
                    // No healing needed means requested <= available
                }
                _ => panic!("Unexpected healing action: {action:?}"),
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════
    // FORMAL PROOF: String Truncation Preserves Null-Termination Room
    //
    // Theorem: heal_string_bounds() always truncates to at most
    // remaining-1 bytes, leaving room for the null terminator.
    // This prevents buffer overflow in string operations.
    // ═══════════════════════════════════════════════════════════════

    #[test]
    fn proof_string_truncation_leaves_null_room() {
        let policy = HealingPolicy::new();

        for remaining in 0..=100usize {
            for src_len in [0, 1, remaining, remaining + 1, remaining + 100, usize::MAX] {
                let action = policy.heal_string_bounds(src_len, Some(remaining));
                match action {
                    HealingAction::TruncateWithNull { truncated, .. } => {
                        if remaining > 0 {
                            assert!(
                                truncated < remaining,
                                "Truncated ({truncated}) must be < remaining ({remaining}) \
                                 for null terminator room"
                            );
                        }
                    }
                    HealingAction::ClampSize { clamped, .. } => {
                        assert_eq!(remaining, 0, "ClampSize should only occur for remaining=0");
                        assert_eq!(clamped, 0);
                    }
                    HealingAction::None => {
                        // No healing means src_len < remaining
                        assert!(
                            src_len < remaining,
                            "None healing but src_len={src_len} >= remaining={remaining}"
                        );
                    }
                    _ => panic!("Unexpected action: {action:?}"),
                }
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════
    // FORMAL PROOF: Healing Action Exhaustiveness
    //
    // Theorem: Every HealingAction variant has a corresponding
    // counter in HealingPolicy, and record() increments exactly
    // the right counter. No action goes untracked.
    // ═══════════════════════════════════════════════════════════════

    #[test]
    fn proof_healing_counter_exhaustiveness() {
        let actions = [
            HealingAction::ClampSize {
                requested: 10,
                clamped: 5,
            },
            HealingAction::TruncateWithNull {
                requested: 20,
                truncated: 15,
            },
            HealingAction::IgnoreDoubleFree,
            HealingAction::IgnoreForeignFree,
            HealingAction::ReallocAsMalloc { size: 64 },
            HealingAction::ReturnSafeDefault,
            HealingAction::UpgradeToSafeVariant,
        ];

        let policy = HealingPolicy::new();
        policy.set_healing_logging_enabled(false); // avoid log noise

        for action in &actions {
            record_test(&policy, action);
        }

        // Each counter should be exactly 1
        assert_eq!(policy.size_clamps.load(Ordering::Relaxed), 1);
        assert_eq!(policy.null_truncations.load(Ordering::Relaxed), 1);
        assert_eq!(policy.double_frees.load(Ordering::Relaxed), 1);
        assert_eq!(policy.foreign_frees.load(Ordering::Relaxed), 1);
        assert_eq!(policy.realloc_as_mallocs.load(Ordering::Relaxed), 1);
        assert_eq!(policy.safe_defaults.load(Ordering::Relaxed), 1);
        assert_eq!(policy.variant_upgrades.load(Ordering::Relaxed), 1);

        // total_heals should be 7 (all actions are heals)
        assert_eq!(policy.total_heals.load(Ordering::Relaxed), 7);

        // HealingAction::None should NOT increment any counter
        let before_total = policy.total_heals.load(Ordering::Relaxed);
        record_test(&policy, &HealingAction::None);
        assert_eq!(
            policy.total_heals.load(Ordering::Relaxed),
            before_total,
            "None should not increment total_heals"
        );
    }

    // ═══════════════════════════════════════════════════════════════
    // FORMAL PROOF: Healing Evidence Monotone Decision IDs
    //
    // Theorem: Each healing evidence row has a strictly increasing
    // decision_id. This ensures deterministic replay: the evidence
    // log can be replayed in order to reconstruct the exact
    // sequence of healing decisions.
    // ═══════════════════════════════════════════════════════════════

    #[test]
    fn proof_healing_evidence_monotone_decision_ids() {
        let policy = HealingPolicy::new();
        policy.set_healing_logging_enabled(true);
        policy.clear_healing_logs();

        let actions = [
            HealingAction::ClampSize {
                requested: 10,
                clamped: 5,
            },
            HealingAction::IgnoreDoubleFree,
            HealingAction::ReturnSafeDefault,
            HealingAction::TruncateWithNull {
                requested: 20,
                truncated: 15,
            },
            HealingAction::ReallocAsMalloc { size: 128 },
        ];

        for action in &actions {
            record_test(&policy, action);
        }

        let jsonl = policy.export_healing_log_jsonl();
        let mut prev_id = 0u64;
        for (i, line) in jsonl.lines().filter(|l| !l.trim().is_empty()).enumerate() {
            let row: Value = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("Invalid JSON at row {i}: {e}"));
            let decision_id = row["decision_id"]
                .as_u64()
                .unwrap_or_else(|| panic!("Missing decision_id at row {i}"));
            assert!(
                decision_id > prev_id,
                "Decision IDs not monotone: row {i} has id={decision_id}, prev={prev_id}"
            );
            prev_id = decision_id;
        }
        assert_eq!(
            prev_id as usize,
            actions.len(),
            "Should have all decision IDs"
        );
    }

    #[test]
    fn every_healing_action_variant_emits_dispatch_evidence() {
        let policy = HealingPolicy::new();
        policy.set_healing_logging_enabled(true);
        policy.clear_healing_logs();

        let actions = [
            HealingAction::ClampSize {
                requested: 7,
                clamped: 3,
            },
            HealingAction::TruncateWithNull {
                requested: 16,
                truncated: 15,
            },
            HealingAction::IgnoreDoubleFree,
            HealingAction::IgnoreForeignFree,
            HealingAction::ReallocAsMalloc { size: 64 },
            HealingAction::ReturnSafeDefault,
            HealingAction::UpgradeToSafeVariant,
        ];

        for action in &actions {
            record_test(&policy, action);
        }

        let rows = policy
            .export_healing_log_jsonl()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str::<Value>(line).expect("row must be valid JSON"))
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), actions.len());
        for row in rows {
            assert_eq!(row["outcome"], "repair");
            assert_eq!(row["api_family"], "test");
            assert!(
                row["healing_action"]
                    .as_str()
                    .is_some_and(|name| !name.is_empty())
            );
            assert!(matches!(row["level"].as_str(), Some("info" | "warn")));
        }
    }

    #[test]
    fn healing_policy_const_initialization_has_no_ring_allocation() {
        static POLICY: HealingPolicy = HealingPolicy::new();
        assert_eq!(POLICY.healing_logs.lock().capacity(), 0);
        assert_eq!(POLICY.total_heals.load(Ordering::Relaxed), 0);
        assert!(std::ptr::eq(
            initialized_healing_policy().unwrap(),
            global_healing_policy()
        ));
    }

    #[test]
    fn nested_heal_counts_without_relocking_the_evidence_ring() {
        let policy = HealingPolicy::new();
        policy.set_healing_logging_enabled(true);
        {
            let _guard = LogReentryGuard::enter(&EMITTING_HEALING_LOG).unwrap();
            let logs = policy.healing_logs.lock();
            record_test(&policy, &HealingAction::IgnoreDoubleFree);
            record_test(&policy, &HealingAction::None);
            assert_eq!(policy.total_heals.load(Ordering::Relaxed), 1);
            assert_eq!(policy.double_frees.load(Ordering::Relaxed), 1);
            assert_eq!(policy.healing_log_reentry_drops.load(Ordering::Relaxed), 1);
            assert_eq!(policy.healing_log_decision_seq.load(Ordering::Relaxed), 0);
            assert!(logs.is_empty());
            assert!(policy.export_healing_log_jsonl().is_empty());
            policy.clear_healing_logs();
        }
        record_test(&policy, &HealingAction::ReturnSafeDefault);
        let rows = policy.export_healing_log_jsonl();
        let row: Value = serde_json::from_str(&rows).unwrap();
        assert_eq!(row["healing_action"], "ReturnSafeDefault");
        assert_eq!(row["decision_id"], 1);
    }

    #[test]
    fn reentry_guard_covers_distinct_policies_on_the_same_thread() {
        let first = HealingPolicy::new();
        let second = HealingPolicy::new();
        first.set_healing_logging_enabled(true);
        second.set_healing_logging_enabled(true);
        let guard = LogReentryGuard::enter(&EMITTING_HEALING_LOG).unwrap();
        record_test(&first, &HealingAction::IgnoreDoubleFree);
        record_test(&second, &HealingAction::IgnoreForeignFree);
        assert!(LogReentryGuard::enter(&EMITTING_HEALING_LOG).is_none());
        assert_eq!(first.healing_log_reentry_drops.load(Ordering::Relaxed), 1);
        assert_eq!(second.healing_log_reentry_drops.load(Ordering::Relaxed), 1);
        drop(guard);
        assert!(LogReentryGuard::enter(&EMITTING_HEALING_LOG).is_some());
    }

    #[test]
    fn log_reentry_guards_restore_flags_after_unwind() {
        for flag in [&EMITTING_HEALING_LOG, &WRITING_RUNTIME_LOG] {
            let result = std::panic::catch_unwind(|| {
                let _guard = LogReentryGuard::enter(flag).unwrap();
                assert!(LogReentryGuard::enter(flag).is_none());
                panic!("injected diagnostic failure");
            });
            assert!(result.is_err());
            assert!(LogReentryGuard::enter(flag).is_some());
        }
    }

    #[test]
    fn healing_log_guard_does_not_suppress_other_threads() {
        let _guard = LogReentryGuard::enter(&EMITTING_HEALING_LOG).unwrap();
        let rows = std::thread::spawn(|| {
            let policy = HealingPolicy::new();
            policy.set_healing_logging_enabled(true);
            record_test(&policy, &HealingAction::IgnoreForeignFree);
            assert_eq!(policy.healing_log_reentry_drops.load(Ordering::Relaxed), 0);
            policy.export_healing_log_jsonl()
        })
        .join()
        .unwrap();
        let row: Value = serde_json::from_str(&rows).unwrap();
        assert_eq!(row["healing_action"], "IgnoreForeignFree");
    }

    #[test]
    fn counter_summary_baseline_covers_all_fields_at_full_width() {
        let fields = GLOBAL_POLICY.counters_json_fields();
        let totals: Value = serde_json::from_str(&format!("{{{fields}}}")).unwrap();
        let mut line = RuntimeLogSummaryBuffer::new();
        let max = u64::MAX;
        write!(
            line,
            "{{\"event\":\"exit_summary\",\"schema_version\":\"{MEMBRANE_SCHEMA_VERSION}\",\
\"symbol\":\"process\",\"runtime_mode\":\"hardened\",\"seq\":{max},\"pid\":{},\"denials\":{max}",
            u32::MAX
        )
        .unwrap();
        for field in totals.as_object().unwrap().keys() {
            write!(line, ",\"{field}\":{max}").unwrap();
        }
        let inherited = [const { AtomicU64::new(u64::MAX) }; COUNTER_COUNT];
        write_counter_baseline(&mut line, 123, max, &inherited).unwrap();
        line.write_str("}").unwrap();
        let row: Value = serde_json::from_str(line.as_str()).unwrap();
        let baseline = &row["counter_baseline"];
        assert_eq!(row["counter_scope"], "fork");
        assert_eq!(row["counter_parent_pid"], 123);
        assert_eq!(baseline["denials"], max);
        assert_eq!(baseline["seq"], max);
        assert_eq!(
            baseline.as_object().unwrap().len(),
            totals.as_object().unwrap().len() + 2
        );
        for field in totals.as_object().unwrap().keys() {
            assert_eq!(baseline[field], max, "{field}");
        }
    }

    #[test]
    fn counter_summary_reports_reentry_and_sink_losses() {
        let policy = HealingPolicy::new();
        let fields = policy.counters_json_fields();
        let value: Value = serde_json::from_str(&format!("{{{fields}}}")).unwrap();
        for field in [
            "healing_log_reentry_drops",
            "runtime_log_written_records",
            "runtime_log_dropped_records",
            "runtime_log_rate_limited_records",
            "runtime_log_admission_clock_failures",
            "runtime_log_short_writes",
            "runtime_log_write_failures",
            "runtime_log_open_failures",
        ] {
            assert!(value[field].as_u64().is_some(), "missing counter {field}");
        }
    }

    #[test]
    fn per_action_healing_policy_overrides_independently() {
        let policy = HealingPolicy::new();
        // Default disposition for every action is Heal
        for kind in HealingActionKind::ALL {
            assert_eq!(policy.action_policy(kind), ActionPolicy::Heal);
        }
        policy.set_action_policy(HealingActionKind::IgnoreDoubleFree, ActionPolicy::Deny);
        policy.set_action_policy(HealingActionKind::ClampSize, ActionPolicy::Escalate);
        policy.set_action_policy(HealingActionKind::ReturnSafeDefault, ActionPolicy::LogOnly);

        let df = HealingAction::IgnoreDoubleFree;
        let clamp = HealingAction::ClampSize {
            requested: 64,
            clamped: 32,
        };
        let safe = HealingAction::ReturnSafeDefault;
        let foreign = HealingAction::IgnoreForeignFree;

        assert!(policy.should_deny(&df));
        assert!(!policy.should_apply_heal(&df));
        assert!(policy.should_apply_heal(&clamp));
        assert!(policy.is_escalated_action(&clamp));
        assert_eq!(policy.effective_policy_for(&safe), ActionPolicy::LogOnly);
        assert!(!policy.should_apply_heal(&safe));
        assert!(!policy.should_deny(&safe));
        assert_eq!(policy.effective_policy_for(&foreign), ActionPolicy::Heal);
    }

    #[test]
    fn per_action_healing_policy_parses_spec_and_rejects_invalid_tokens() {
        let policy = HealingPolicy::new();
        let count = policy
            .apply_action_policy_spec(
                "default=log_only,ClampSize=heal,double_free=deny,foreign_free=escalate",
            )
            .expect("valid spec");
        assert_eq!(count, HealingActionKind::COUNT + 3);
        assert_eq!(
            policy.action_policy(HealingActionKind::ClampSize),
            ActionPolicy::Heal
        );
        assert_eq!(
            policy.action_policy(HealingActionKind::IgnoreDoubleFree),
            ActionPolicy::Deny
        );
        assert_eq!(
            policy.action_policy(HealingActionKind::IgnoreForeignFree),
            ActionPolicy::Escalate
        );
        assert_eq!(
            policy.action_policy(HealingActionKind::TruncateWithNull),
            ActionPolicy::LogOnly
        );

        assert!(policy.apply_action_policy_spec("missing_equals").is_err());
        assert!(policy.apply_action_policy_spec("ClampSize=bogus").is_err());
        assert!(policy.apply_action_policy_spec("UnknownKind=deny").is_err());

        // Atomic validation: malformed later token must NOT mutate earlier valid tokens.
        let atomic_err = policy.apply_action_policy_spec("ClampSize=deny,UnknownKind=deny");
        assert!(atomic_err.is_err());
        assert_eq!(
            policy.action_policy(HealingActionKind::ClampSize),
            ActionPolicy::Heal,
            "failed spec parse must not partially mutate earlier action slots"
        );
    }

    #[test]
    fn per_action_healing_policy_drives_bounds_and_structured_logs() {
        let policy = HealingPolicy::new();
        policy.set_healing_logging_enabled(true);
        policy.clear_healing_logs();
        policy.set_action_policy(HealingActionKind::ClampSize, ActionPolicy::Deny);
        policy.set_action_policy(HealingActionKind::TruncateWithNull, ActionPolicy::Deny);
        policy.set_action_policy(HealingActionKind::IgnoreDoubleFree, ActionPolicy::Escalate);
        policy.set_action_policy(HealingActionKind::IgnoreForeignFree, ActionPolicy::LogOnly);

        // Deny disposition clamps copy/string bounds to 0 (fail-closed)
        assert_eq!(
            policy.heal_copy_bounds(64, Some(32), Some(32)),
            HealingAction::ClampSize {
                requested: 64,
                clamped: 0
            }
        );
        assert_eq!(
            policy.heal_string_bounds(64, Some(32)),
            HealingAction::TruncateWithNull {
                requested: 64,
                truncated: 0
            }
        );

        // Structured healing log reflects deny / escalate / log_only dispositions
        record_test(
            &policy,
            &HealingAction::ClampSize {
                requested: 64,
                clamped: 0,
            },
        );
        record_test(&policy, &HealingAction::IgnoreDoubleFree);
        record_test(&policy, &HealingAction::IgnoreForeignFree);

        let rows: Vec<Value> = policy
            .export_healing_log_jsonl()
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid healing jsonl"))
            .collect();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["action_policy"], "deny");
        assert_eq!(rows[0]["outcome"], "deny");
        assert_eq!(rows[0]["level"], "error");
        assert_eq!(rows[0]["escalated"], true);

        assert_eq!(rows[1]["action_policy"], "escalate");
        assert_eq!(rows[1]["outcome"], "repair");
        assert_eq!(rows[1]["level"], "warn");
        assert_eq!(rows[1]["escalated"], true);

        assert_eq!(rows[2]["action_policy"], "log_only");
        assert_eq!(rows[2]["outcome"], "observe");
        assert_eq!(rows[2]["level"], "info");
        assert_eq!(rows[2]["escalated"], false);
    }
}

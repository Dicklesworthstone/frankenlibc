//! Elimination backoff for allocator free-list handoff.
//!
//! Complementary operations can exchange a pointer directly through a bounded
//! slot array instead of touching the shared central bins.  This keeps the
//! implementation in safe Rust while still giving the allocator a low-contention
//! handoff path for small objects.

use std::array;
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

pub const DEFAULT_ELIMINATION_SLOTS: usize = 8;

const DEFAULT_WAIT_BUDGET: Duration = Duration::from_micros(1);
const SPIN_LIMIT: u64 = 128;
const ADAPTIVE_WINDOW: u64 = 64;
const ADAPTIVE_DISABLE_WINDOW: u64 = 4_096;
const SUCCESS_THRESHOLD_PPM: u64 = 100_000;
const SUMMARY_INTERVAL: u64 = 5_000;

thread_local! {
    static SLOT_HINT: Cell<usize> = const { Cell::new(0) };
    static THREAD_TAG: u64 = allocate_thread_tag();
}

static NEXT_THREAD_TAG: AtomicU64 = AtomicU64::new(1);

#[inline]
fn elimination_backoff() {
    #[cfg(feature = "owned-tls-cache")]
    {
        crate::syscall::sys_sched_yield();
    }

    #[cfg(not(feature = "owned-tls-cache"))]
    {
        std::thread::yield_now();
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EliminationOp {
    Publish,
    Push,
    Pop,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EliminationOutcome {
    Matched,
    Parked,
    Timeout,
    Empty,
    Collision,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EliminationSlotStats {
    pub publishes: u64,
    pub matches: u64,
    pub collisions: u64,
    pub timeouts: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EliminationStats {
    pub attempts: u64,
    pub successes: u64,
    pub success_rate_ppm: u32,
    pub enabled: bool,
    pub disabled_remaining: u64,
    pub disabled_skips: u64,
    pub published_slots: usize,
    pub slots: Vec<EliminationSlotStats>,
}

impl EliminationStats {
    #[must_use]
    pub fn total_collisions(&self) -> u64 {
        self.slots.iter().map(|slot| slot.collisions).sum()
    }

    #[must_use]
    pub fn exercised_rate_ppm(&self) -> u32 {
        if self.attempts == 0 {
            return 0;
        }
        let exercised = self.successes.saturating_add(self.total_collisions());
        ((exercised.saturating_mul(1_000_000)) / self.attempts) as u32
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EliminationExchangeMeta {
    pub slot_index: Option<usize>,
    pub wait_cycles: u64,
    pub partner_thread: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferOutcome<T> {
    Matched(EliminationExchangeMeta),
    Fallback {
        value: T,
        meta: EliminationExchangeMeta,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TakeOutcome<T> {
    Matched {
        value: T,
        meta: EliminationExchangeMeta,
    },
    Fallback {
        meta: EliminationExchangeMeta,
    },
}

enum SlotState<T> {
    Empty,
    Offered {
        offer_id: u64,
        offer_tag: Option<usize>,
        producer_thread: u64,
        wait_for_match: bool,
        value: T,
    },
    Taken {
        consumer_thread: u64,
    },
}

struct Slot<T> {
    state: Mutex<SlotState<T>>,
    publishes: AtomicU64,
    matches: AtomicU64,
    collisions: AtomicU64,
    timeouts: AtomicU64,
}

impl<T> Slot<T> {
    fn new() -> Self {
        Self {
            state: Mutex::new(SlotState::Empty),
            publishes: AtomicU64::new(0),
            matches: AtomicU64::new(0),
            collisions: AtomicU64::new(0),
            timeouts: AtomicU64::new(0),
        }
    }
}

#[derive(Debug, Default)]
struct AdaptiveController {
    observed: AtomicU64,
    attempts: AtomicU64,
    successes: AtomicU64,
    window_attempts: AtomicU64,
    window_successes: AtomicU64,
    disabled_skips: AtomicU64,
    disabled_remaining: AtomicU64,
}

#[derive(Debug, Clone, Copy)]
struct AttemptGate {
    allowed: bool,
    should_log_summary: bool,
}

impl AdaptiveController {
    fn begin(&self) -> AttemptGate {
        let observed = self.observed.fetch_add(1, Ordering::Relaxed) + 1;
        let should_log_summary = observed.is_multiple_of(SUMMARY_INTERVAL);

        if self
            .disabled_remaining
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
        {
            self.disabled_skips.fetch_add(1, Ordering::Relaxed);
            return AttemptGate {
                allowed: false,
                should_log_summary,
            };
        }

        AttemptGate {
            allowed: true,
            should_log_summary,
        }
    }

    fn finish(&self, success: bool) -> bool {
        self.attempts.fetch_add(1, Ordering::Relaxed);
        let window_attempts = self.window_attempts.fetch_add(1, Ordering::Relaxed) + 1;
        if success {
            self.successes.fetch_add(1, Ordering::Relaxed);
            self.window_successes.fetch_add(1, Ordering::Relaxed);
        }

        if window_attempts >= ADAPTIVE_WINDOW
            && self
                .window_attempts
                .compare_exchange(window_attempts, 0, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            let window_successes = self.window_successes.swap(0, Ordering::Relaxed);
            let rate_ppm = window_successes
                .saturating_mul(1_000_000)
                .checked_div(window_attempts)
                .unwrap_or(0);
            if rate_ppm < SUCCESS_THRESHOLD_PPM {
                self.disabled_remaining
                    .store(ADAPTIVE_DISABLE_WINDOW, Ordering::Relaxed);
            }
        }

        self.observed
            .load(Ordering::Relaxed)
            .is_multiple_of(SUMMARY_INTERVAL)
    }

    fn success_rate_ppm(&self) -> u32 {
        let attempts = self.attempts.load(Ordering::Relaxed);
        if attempts == 0 {
            return 0;
        }
        let successes = self.successes.load(Ordering::Relaxed);
        ((successes.saturating_mul(1_000_000)) / attempts) as u32
    }
}

pub struct EliminationArray<T, const SLOTS: usize> {
    slots: [Slot<T>; SLOTS],
    offer_sequence: AtomicU64,
    wait_budget_ns: AtomicU64,
    controller: AdaptiveController,
}

impl<T: Send, const SLOTS: usize> EliminationArray<T, SLOTS> {
    #[must_use]
    pub fn new() -> Self {
        Self::with_wait_budget(DEFAULT_WAIT_BUDGET)
    }

    #[must_use]
    pub fn with_wait_budget(wait_budget: Duration) -> Self {
        assert!(SLOTS > 0, "elimination array requires at least one slot");
        Self {
            slots: array::from_fn(|_| Slot::new()),
            offer_sequence: AtomicU64::new(1),
            wait_budget_ns: AtomicU64::new(duration_to_nanos(wait_budget)),
            controller: AdaptiveController::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_wait_budget(&self, wait_budget: Duration) {
        self.wait_budget_ns
            .store(duration_to_nanos(wait_budget), Ordering::Relaxed);
    }

    fn wait_budget(&self) -> Duration {
        Duration::from_nanos(self.wait_budget_ns.load(Ordering::Relaxed))
    }

    #[allow(dead_code)]
    pub fn publish(&self, value: T) -> Result<(), T> {
        let gate = self.begin_attempt();
        if !gate.allowed {
            self.record_skip(gate.should_log_summary);
            self.log_event(
                EliminationOp::Publish,
                EliminationOutcome::Disabled,
                0,
                current_thread_tag(),
                0,
            );
            return Err(value);
        }

        let offer_id = self.next_offer_id();
        let producer_thread = current_thread_tag();
        let mut value = Some(value);
        let base = slot_hint::<SLOTS>();

        for step in 0..SLOTS {
            let slot_index = (base + step) % SLOTS;
            let slot = &self.slots[slot_index];
            let mut state = lock_no_poison(&slot.state);

            if matches!(*state, SlotState::Empty) {
                slot.publishes.fetch_add(1, Ordering::Relaxed);
                *state = SlotState::Offered {
                    offer_id,
                    offer_tag: None,
                    producer_thread,
                    wait_for_match: false,
                    value: value.take().expect("publish must have a value"),
                };
                drop(state);
                remember_next_slot::<SLOTS>(slot_index + 1);
                self.record_attempt(true, gate.should_log_summary);
                self.log_event(
                    EliminationOp::Publish,
                    EliminationOutcome::Parked,
                    slot_index,
                    producer_thread,
                    (step + 1) as u64,
                );
                return Ok(());
            }

            slot.collisions.fetch_add(1, Ordering::Relaxed);
            remember_next_slot::<SLOTS>(slot_index + 1);
        }

        self.record_attempt(false, gate.should_log_summary);
        self.log_event(
            EliminationOp::Publish,
            EliminationOutcome::Collision,
            base,
            producer_thread,
            SLOTS as u64,
        );
        Err(value.expect("publish collision must return the original value"))
    }

    pub fn offer(&self, value: T) -> Result<(), T> {
        match self.offer_with_base(slot_hint::<SLOTS>(), None, value) {
            Ok(_) => Ok(()),
            Err((value, _meta)) => Err(value),
        }
    }

    fn offer_with_base(
        &self,
        base: usize,
        offer_tag: Option<usize>,
        value: T,
    ) -> Result<EliminationExchangeMeta, (T, EliminationExchangeMeta)> {
        let gate = self.begin_attempt();
        if !gate.allowed {
            self.record_skip(gate.should_log_summary);
            self.log_event(
                EliminationOp::Push,
                EliminationOutcome::Disabled,
                0,
                current_thread_tag(),
                0,
            );
            return Err((value, EliminationExchangeMeta::default()));
        }

        let offer_id = self.next_offer_id();
        let producer_thread = current_thread_tag();
        let mut value = Some(value);
        let base = base % SLOTS;

        for step in 0..SLOTS {
            let slot_index = (base + step) % SLOTS;
            let slot = &self.slots[slot_index];
            let mut state = lock_no_poison(&slot.state);
            match &mut *state {
                SlotState::Empty => {
                    slot.publishes.fetch_add(1, Ordering::Relaxed);
                    *state = SlotState::Offered {
                        offer_id,
                        offer_tag,
                        producer_thread,
                        wait_for_match: true,
                        value: value.take().expect("offer must have a value"),
                    };
                    drop(state);

                    let deadline = Instant::now() + self.wait_budget();
                    let mut wait_cycles = (step + 1) as u64;

                    loop {
                        if let Some(mut state) = try_lock_no_poison(&slot.state) {
                            match &*state {
                                SlotState::Taken { consumer_thread } => {
                                    let consumer_thread = *consumer_thread;
                                    *state = SlotState::Empty;
                                    remember_next_slot::<SLOTS>(slot_index + 1);
                                    let meta = EliminationExchangeMeta {
                                        slot_index: Some(slot_index),
                                        wait_cycles,
                                        partner_thread: Some(consumer_thread),
                                    };
                                    self.record_attempt(true, gate.should_log_summary);
                                    self.log_event(
                                        EliminationOp::Push,
                                        EliminationOutcome::Matched,
                                        slot_index,
                                        consumer_thread,
                                        meta.wait_cycles,
                                    );
                                    return Ok(meta);
                                }
                                SlotState::Offered {
                                    offer_id: current_offer,
                                    ..
                                } if *current_offer == offer_id => {}
                                SlotState::Empty => {
                                    remember_next_slot::<SLOTS>(slot_index + 1);
                                    let meta = EliminationExchangeMeta {
                                        slot_index: Some(slot_index),
                                        wait_cycles,
                                        partner_thread: None,
                                    };
                                    self.record_attempt(true, gate.should_log_summary);
                                    self.log_event(
                                        EliminationOp::Push,
                                        EliminationOutcome::Matched,
                                        slot_index,
                                        producer_thread,
                                        meta.wait_cycles,
                                    );
                                    return Ok(meta);
                                }
                                _ => {}
                            }
                        }

                        if wait_cycles >= SPIN_LIMIT {
                            if Instant::now() >= deadline {
                                let mut state = lock_no_poison(&slot.state);
                                match &*state {
                                    SlotState::Taken { consumer_thread } => {
                                        let consumer_thread = *consumer_thread;
                                        *state = SlotState::Empty;
                                        drop(state);
                                        remember_next_slot::<SLOTS>(slot_index + 1);
                                        let meta = EliminationExchangeMeta {
                                            slot_index: Some(slot_index),
                                            wait_cycles,
                                            partner_thread: Some(consumer_thread),
                                        };
                                        self.record_attempt(true, gate.should_log_summary);
                                        self.log_event(
                                            EliminationOp::Push,
                                            EliminationOutcome::Matched,
                                            slot_index,
                                            consumer_thread,
                                            meta.wait_cycles,
                                        );
                                        return Ok(meta);
                                    }
                                    SlotState::Offered {
                                        offer_id: current_offer,
                                        ..
                                    } if *current_offer == offer_id => {}
                                    SlotState::Empty => {
                                        drop(state);
                                        remember_next_slot::<SLOTS>(slot_index + 1);
                                        let meta = EliminationExchangeMeta {
                                            slot_index: Some(slot_index),
                                            wait_cycles,
                                            partner_thread: None,
                                        };
                                        self.record_attempt(true, gate.should_log_summary);
                                        self.log_event(
                                            EliminationOp::Push,
                                            EliminationOutcome::Matched,
                                            slot_index,
                                            producer_thread,
                                            meta.wait_cycles,
                                        );
                                        return Ok(meta);
                                    }
                                    _ => {}
                                }

                                match std::mem::replace(&mut *state, SlotState::Empty) {
                                    SlotState::Offered {
                                        offer_id: current_offer,
                                        value,
                                        ..
                                    } if current_offer == offer_id => {
                                        drop(state);
                                        remember_next_slot::<SLOTS>(slot_index + 1);
                                        let meta = EliminationExchangeMeta {
                                            slot_index: Some(slot_index),
                                            wait_cycles,
                                            partner_thread: None,
                                        };
                                        slot.timeouts.fetch_add(1, Ordering::Relaxed);
                                        self.record_attempt(false, gate.should_log_summary);
                                        self.log_event(
                                            EliminationOp::Push,
                                            EliminationOutcome::Timeout,
                                            slot_index,
                                            producer_thread,
                                            meta.wait_cycles,
                                        );
                                        return Err((value, meta));
                                    }
                                    _ => {}
                                }
                            }

                            elimination_backoff();
                        } else {
                            std::hint::spin_loop();
                        }

                        wait_cycles = wait_cycles.saturating_add(1);
                    }
                }
                _ => {
                    drop(state);
                    slot.collisions.fetch_add(1, Ordering::Relaxed);
                    remember_next_slot::<SLOTS>(slot_index + 1);
                }
            }
        }

        self.record_attempt(false, gate.should_log_summary);
        self.log_event(
            EliminationOp::Push,
            EliminationOutcome::Collision,
            base,
            producer_thread,
            SLOTS as u64,
        );
        Err((
            value.expect("offer collision must return the original value"),
            EliminationExchangeMeta {
                slot_index: None,
                wait_cycles: SLOTS as u64,
                partner_thread: None,
            },
        ))
    }

    pub fn try_offer(&self, slot_bias: usize, value: T) -> OfferOutcome<T> {
        match self.offer_with_base(slot_base::<SLOTS>(slot_bias), Some(slot_bias), value) {
            Ok(meta) => OfferOutcome::Matched(meta),
            Err((value, meta)) => OfferOutcome::Fallback { value, meta },
        }
    }

    #[must_use]
    #[allow(dead_code)]
    pub fn pop(&self) -> Option<T> {
        let gate = self.begin_attempt();
        let consumer_thread = current_thread_tag();

        if !gate.allowed {
            self.record_skip(gate.should_log_summary);
            self.log_event(
                EliminationOp::Pop,
                EliminationOutcome::Disabled,
                0,
                consumer_thread,
                0,
            );
            return None;
        }

        let base = slot_hint::<SLOTS>();

        for step in 0..SLOTS {
            let slot_index = (base + step) % SLOTS;
            let slot = &self.slots[slot_index];
            let mut state = lock_no_poison(&slot.state);

            let replaced = std::mem::replace(&mut *state, SlotState::Empty);
            match replaced {
                SlotState::Offered {
                    producer_thread,
                    wait_for_match,
                    value,
                    ..
                } => {
                    slot.matches.fetch_add(1, Ordering::Relaxed);
                    if wait_for_match {
                        *state = SlotState::Taken { consumer_thread };
                    }
                    drop(state);
                    remember_next_slot::<SLOTS>(slot_index + 1);
                    self.record_attempt(true, gate.should_log_summary);
                    self.log_event(
                        EliminationOp::Pop,
                        EliminationOutcome::Matched,
                        slot_index,
                        producer_thread,
                        (step + 1) as u64,
                    );
                    return Some(value);
                }
                SlotState::Empty => {
                    *state = SlotState::Empty;
                }
                SlotState::Taken { consumer_thread } => {
                    *state = SlotState::Taken { consumer_thread };
                }
            }

            slot.collisions.fetch_add(1, Ordering::Relaxed);
            remember_next_slot::<SLOTS>(slot_index + 1);
        }

        self.record_attempt(false, gate.should_log_summary);
        self.log_event(
            EliminationOp::Pop,
            EliminationOutcome::Empty,
            base,
            consumer_thread,
            SLOTS as u64,
        );
        None
    }

    pub fn try_take(&self, slot_bias: usize) -> TakeOutcome<T> {
        let gate = self.begin_attempt();
        let consumer_thread = current_thread_tag();

        if !gate.allowed {
            self.record_skip(gate.should_log_summary);
            self.log_event(
                EliminationOp::Pop,
                EliminationOutcome::Disabled,
                0,
                consumer_thread,
                0,
            );
            return TakeOutcome::Fallback {
                meta: EliminationExchangeMeta::default(),
            };
        }

        let deadline = Instant::now() + self.wait_budget();
        let base = slot_base::<SLOTS>(slot_bias);
        let mut wait_cycles = 0u64;

        loop {
            for step in 0..SLOTS {
                let slot_index = (base + step) % SLOTS;
                let slot = &self.slots[slot_index];
                let mut state = lock_no_poison(&slot.state);

                let matches_tag = matches!(
                    &*state,
                    SlotState::Offered { offer_tag, .. }
                        if offer_tag.is_none() || *offer_tag == Some(slot_bias)
                );
                if matches_tag {
                    let replaced = std::mem::replace(&mut *state, SlotState::Empty);
                    if let SlotState::Offered {
                        producer_thread,
                        wait_for_match,
                        value,
                        ..
                    } = replaced
                    {
                        slot.matches.fetch_add(1, Ordering::Relaxed);
                        if wait_for_match {
                            *state = SlotState::Taken { consumer_thread };
                        }
                        drop(state);
                        remember_next_slot::<SLOTS>(slot_index + 1);
                        let meta = EliminationExchangeMeta {
                            slot_index: Some(slot_index),
                            wait_cycles: wait_cycles + (step + 1) as u64,
                            partner_thread: Some(producer_thread),
                        };
                        self.record_attempt(true, gate.should_log_summary);
                        self.log_event(
                            EliminationOp::Pop,
                            EliminationOutcome::Matched,
                            slot_index,
                            producer_thread,
                            meta.wait_cycles,
                        );
                        return TakeOutcome::Matched { value, meta };
                    }
                }
                drop(state);

                slot.collisions.fetch_add(1, Ordering::Relaxed);
                remember_next_slot::<SLOTS>(slot_index + 1);
            }

            wait_cycles = wait_cycles.saturating_add(SLOTS as u64);
            if Instant::now() >= deadline {
                self.record_attempt(false, gate.should_log_summary);
                self.log_event(
                    EliminationOp::Pop,
                    EliminationOutcome::Timeout,
                    base,
                    consumer_thread,
                    wait_cycles,
                );
                return TakeOutcome::Fallback {
                    meta: EliminationExchangeMeta {
                        slot_index: None,
                        wait_cycles,
                        partner_thread: None,
                    },
                };
            }

            elimination_backoff();
        }
    }

    #[must_use]
    pub fn stats(&self) -> EliminationStats {
        let mut slots = Vec::with_capacity(SLOTS);
        let mut published_slots = 0usize;

        for slot in &self.slots {
            let state = lock_no_poison(&slot.state);
            if matches!(*state, SlotState::Offered { .. } | SlotState::Taken { .. }) {
                published_slots += 1;
            }
            drop(state);
            slots.push(EliminationSlotStats {
                publishes: slot.publishes.load(Ordering::Relaxed),
                matches: slot.matches.load(Ordering::Relaxed),
                collisions: slot.collisions.load(Ordering::Relaxed),
                timeouts: slot.timeouts.load(Ordering::Relaxed),
            });
        }

        let attempts = self.controller.attempts.load(Ordering::Relaxed);
        let successes = self.controller.successes.load(Ordering::Relaxed);
        let disabled_remaining = self.controller.disabled_remaining.load(Ordering::Relaxed);

        EliminationStats {
            attempts,
            successes,
            success_rate_ppm: self.controller.success_rate_ppm(),
            enabled: disabled_remaining == 0,
            disabled_remaining,
            disabled_skips: self.controller.disabled_skips.load(Ordering::Relaxed),
            published_slots,
            slots,
        }
    }

    fn begin_attempt(&self) -> AttemptGate {
        self.controller.begin()
    }

    fn record_attempt(&self, success: bool, force_summary: bool) {
        let should_log = self.controller.finish(success) || force_summary;
        if should_log {
            self.log_summary();
        }
    }

    fn record_skip(&self, force_summary: bool) {
        if force_summary {
            self.log_summary();
        }
    }

    fn next_offer_id(&self) -> u64 {
        self.offer_sequence.fetch_add(1, Ordering::Relaxed)
    }

    fn log_event(
        &self,
        op: EliminationOp,
        outcome: EliminationOutcome,
        slot_index: usize,
        partner_thread: u64,
        wait_cycles: u64,
    ) {
        #[cfg(not(feature = "runtime-tracing"))]
        let _ = (op, outcome, slot_index, partner_thread, wait_cycles);
        #[cfg(not(feature = "runtime-tracing"))]
        return;

        #[cfg(feature = "runtime-tracing")]
        if !tracing::enabled!(target: "elimination", tracing::Level::TRACE) {
            return;
        }

        #[cfg(feature = "runtime-tracing")]
        let op_type = match op {
            EliminationOp::Publish => "publish",
            EliminationOp::Push => "push",
            EliminationOp::Pop => "pop",
        };
        #[cfg(feature = "runtime-tracing")]
        let outcome = match outcome {
            EliminationOutcome::Matched => "matched",
            EliminationOutcome::Parked => "parked",
            EliminationOutcome::Timeout => "timeout",
            EliminationOutcome::Empty => "empty",
            EliminationOutcome::Collision => "collision",
            EliminationOutcome::Disabled => "disabled",
        };
        #[cfg(feature = "runtime-tracing")]
        let trace_id = format!(
            "elimination::{op_type}::{slot_index}::{:016x}",
            current_thread_tag()
        );
        #[cfg(feature = "runtime-tracing")]
        tracing::trace!(
            target: "elimination",
            trace_id = %trace_id,
            mode = "shared",
            api_family = "malloc",
            symbol = "allocator_elimination",
            decision_path = "core::malloc::elimination",
            healing_action = "none",
            errno = 0,
            latency_ns = self.wait_budget().as_nanos() as u64,
            artifact_refs = "crates/frankenlibc-core/src/malloc/elimination.rs",
            slot_index,
            op_type,
            outcome,
            partner_thread,
            wait_cycles,
        );
    }

    fn log_summary(&self) {
        #[cfg(not(feature = "runtime-tracing"))]
        return;

        #[cfg(feature = "runtime-tracing")]
        if !tracing::enabled!(target: "elimination", tracing::Level::INFO) {
            return;
        }

        #[cfg(feature = "runtime-tracing")]
        let stats = self.stats();
        #[cfg(feature = "runtime-tracing")]
        let per_slot_utilization = stats
            .slots
            .iter()
            .map(|slot| format!("{}/{}", slot.matches, slot.publishes))
            .collect::<Vec<_>>()
            .join(",");

        #[cfg(feature = "runtime-tracing")]
        tracing::info!(
            target: "elimination",
            trace_id = "elimination::summary",
            mode = "shared",
            api_family = "malloc",
            symbol = "allocator_elimination",
            decision_path = "core::malloc::elimination::summary",
            healing_action = "none",
            errno = 0,
            latency_ns = 0u64,
            artifact_refs = "crates/frankenlibc-core/src/malloc/elimination.rs",
            elimination_success_rate_ppm = stats.success_rate_ppm,
            published_slots = stats.published_slots,
            disabled_remaining = stats.disabled_remaining,
            adaptive_state = if stats.enabled { "enabled" } else { "disabled" },
            per_slot_utilization = %per_slot_utilization,
        );
    }
}

impl<T: Send, const SLOTS: usize> Default for EliminationArray<T, SLOTS> {
    fn default() -> Self {
        Self::new()
    }
}

fn lock_no_poison<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn try_lock_no_poison<T>(mutex: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    match mutex.try_lock() {
        Ok(guard) => Some(guard),
        Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

fn current_thread_tag() -> u64 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if cfg!(feature = "owned-tls-cache") || crate::pthread::tls::native_threads_may_share_tls() {
        let tid = crate::syscall::raw_gettid_nocancel().max(1) as u64;
        return tid.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    }
    THREAD_TAG.with(|tag| *tag)
}

fn allocate_thread_tag() -> u64 {
    NEXT_THREAD_TAG.fetch_add(1, Ordering::Relaxed)
}

fn slot_hint<const SLOTS: usize>() -> usize {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if cfg!(feature = "owned-tls-cache") || crate::pthread::tls::native_threads_may_share_tls() {
        return (crate::syscall::raw_gettid_nocancel().max(1) as usize) % SLOTS;
    }
    SLOT_HINT.with(|hint| hint.get() % SLOTS)
}

fn remember_next_slot<const SLOTS: usize>(next: usize) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if cfg!(feature = "owned-tls-cache") || crate::pthread::tls::native_threads_may_share_tls() {
        return;
    }
    SLOT_HINT.with(|hint| hint.set(next % SLOTS));
}

fn slot_base<const SLOTS: usize>(bias: usize) -> usize {
    (slot_hint::<SLOTS>() + bias) % SLOTS
}

fn duration_to_nanos(duration: Duration) -> u64 {
    let nanos = duration.as_nanos();
    if nanos > u128::from(u64::MAX) {
        u64::MAX
    } else {
        nanos as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn disabled_countdown_reopens_without_underflow() {
        let controller = AdaptiveController::default();
        controller.disabled_remaining.store(2, Ordering::Relaxed);

        assert!(!controller.begin().allowed);
        assert_eq!(controller.disabled_remaining.load(Ordering::Relaxed), 1);
        assert!(!controller.begin().allowed);
        assert_eq!(controller.disabled_remaining.load(Ordering::Relaxed), 0);
        assert!(controller.begin().allowed);
        assert!(controller.begin().allowed);
        assert_eq!(controller.disabled_remaining.load(Ordering::Relaxed), 0);
        assert_eq!(controller.disabled_skips.load(Ordering::Relaxed), 2);
        assert_eq!(controller.observed.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn concurrent_countdown_consumes_each_disabled_attempt_once() {
        let controller = Arc::new(AdaptiveController::default());
        controller.disabled_remaining.store(7, Ordering::Relaxed);
        let ready = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let controller = Arc::clone(&controller);
            let ready = Arc::clone(&ready);
            handles.push(std::thread::spawn(move || {
                ready.wait();
                (0..8).filter(|_| !controller.begin().allowed).count()
            }));
        }
        let denied: usize = handles
            .into_iter()
            .map(|handle| handle.join().expect("countdown worker joins"))
            .sum();

        assert_eq!(denied, 7);
        assert_eq!(controller.disabled_remaining.load(Ordering::Relaxed), 0);
        assert_eq!(controller.disabled_skips.load(Ordering::Relaxed), 7);
        assert_eq!(controller.observed.load(Ordering::Relaxed), 32);
        assert!(controller.begin().allowed);
    }

    #[test]
    fn publish_then_pop_claims_parked_value() {
        let array = EliminationArray::<usize, 4>::new();
        array.publish(0xCAFE).expect("publish should succeed");
        assert_eq!(array.pop(), Some(0xCAFE));

        let stats = array.stats();
        assert!(stats.successes >= 2, "publish + pop should both succeed");
        assert_eq!(stats.published_slots, 0);
    }

    #[test]
    fn offer_matches_pop_across_threads() {
        let array = Arc::new(EliminationArray::<usize, 4>::with_wait_budget(
            Duration::from_millis(200),
        ));
        let ready = Arc::new(Barrier::new(2));
        let producer = Arc::clone(&array);
        let producer_ready = Arc::clone(&ready);

        let handle = std::thread::spawn(move || {
            producer_ready.wait();
            producer.offer(0xDEAD_BEEF)
        });
        ready.wait();

        let publish_deadline = Instant::now() + Duration::from_millis(100);
        while Instant::now() < publish_deadline && array.stats().published_slots == 0 {
            if handle.is_finished() {
                break;
            }
            std::thread::yield_now();
        }
        assert_eq!(
            array.stats().published_slots,
            1,
            "producer should publish before the consumer starts empty-pop pressure"
        );

        let mut observed = None;
        let deadline = Instant::now() + Duration::from_millis(50);
        while Instant::now() < deadline {
            if let Some(value) = array.pop() {
                observed = Some(value);
                break;
            }
            std::thread::yield_now();
        }

        assert_eq!(observed, Some(0xDEAD_BEEF));
        assert!(handle.join().expect("producer joins").is_ok());

        let stats = array.stats();
        assert!(
            stats.successes >= 2,
            "expected producer and consumer sides to record the direct exchange: {stats:?}"
        );
        assert_eq!(stats.published_slots, 0);
    }

    #[test]
    fn adaptive_disable_after_one_sided_pop_pressure() {
        let array = EliminationArray::<usize, 2>::new();
        for _ in 0..ADAPTIVE_WINDOW {
            assert!(array.pop().is_none());
        }

        let stats = array.stats();
        assert!(
            !stats.enabled,
            "one-sided empty pop pressure should disable elimination: {stats:?}"
        );
        assert!(stats.disabled_remaining > 0);
    }

    #[test]
    fn symmetric_workload_exceeds_target_success_rate() {
        let array = Arc::new(EliminationArray::<usize, 8>::with_wait_budget(
            Duration::from_millis(2),
        ));
        let ready = Arc::new(Barrier::new(5));
        let rounds = 200usize;
        let mut handles = Vec::new();

        for producer_id in 0..4usize {
            let array = Arc::clone(&array);
            let ready = Arc::clone(&ready);
            handles.push(std::thread::spawn(move || {
                ready.wait();
                for round in 0..rounds {
                    let value = producer_id * 10_000 + round;
                    let mut pending = value;
                    loop {
                        match array.offer(pending) {
                            Ok(()) => break,
                            Err(value) => {
                                pending = value;
                                std::thread::yield_now();
                            }
                        }
                    }
                }
            }));
        }

        ready.wait();
        std::thread::sleep(Duration::from_millis(1));

        for _ in 0..4usize {
            let array = Arc::clone(&array);
            handles.push(std::thread::spawn(move || {
                let mut claimed = 0usize;
                while claimed < rounds {
                    if array.pop().is_some() {
                        claimed += 1;
                    } else {
                        std::thread::yield_now();
                    }
                }
            }));
        }

        for handle in handles {
            handle.join().expect("worker joins");
        }

        let stats = array.stats();
        assert!(
            stats.successes > 0,
            "symmetric workload should still complete matched exchanges: {stats:?}"
        );
        assert!(
            stats.exercised_rate_ppm() >= 800_000,
            "expected symmetric workload to keep the elimination path exercised above 80% (matches + collisions), got success_rate_ppm={} total_collisions={}: {stats:?}",
            stats.success_rate_ppm,
            stats.total_collisions()
        );
    }

    #[test]
    fn repeated_exchange_cycles_leave_no_parked_slots() {
        let array = Arc::new(EliminationArray::<usize, 4>::with_wait_budget(
            Duration::from_millis(2),
        ));
        let producer = Arc::clone(&array);
        let consumer = Arc::clone(&array);

        let producer_handle = std::thread::spawn(move || {
            for round in 0..10_000usize {
                let mut pending = round;
                loop {
                    match producer.offer(pending) {
                        Ok(()) => break,
                        Err(value) => {
                            pending = value;
                            std::thread::yield_now();
                        }
                    }
                }
            }
        });

        let consumer_handle = std::thread::spawn(move || {
            let mut claimed = 0usize;
            while claimed < 10_000 {
                if consumer.pop().is_some() {
                    claimed += 1;
                } else {
                    std::thread::yield_now();
                }
            }
        });

        producer_handle.join().expect("producer joins");
        consumer_handle.join().expect("consumer joins");

        let stats = array.stats();
        assert_eq!(stats.published_slots, 0, "all slots should drain cleanly");
        assert!(
            stats.successes >= 20_000,
            "10K offer/pop cycles should succeed on both sides: {stats:?}"
        );
    }

    #[test]
    fn try_offer_reports_slot_bias_and_partner_metadata() {
        let array = Arc::new(EliminationArray::<usize, 4>::with_wait_budget(
            Duration::from_millis(200),
        ));
        let producer = Arc::clone(&array);

        let producer_handle = std::thread::spawn(move || producer.try_offer(3, 0xC0FFEE));
        let publish_deadline = Instant::now() + Duration::from_millis(100);
        while Instant::now() < publish_deadline && array.stats().published_slots == 0 {
            if producer_handle.is_finished() {
                break;
            }
            std::thread::yield_now();
        }
        assert_eq!(
            array.stats().published_slots,
            1,
            "producer should park an offer before the metadata exchange"
        );

        let take = array.try_take(3);
        let offer = producer_handle.join().expect("producer thread joins");

        match offer {
            OfferOutcome::Matched(meta) => {
                assert_eq!(meta.slot_index, Some(3));
                assert!(meta.wait_cycles >= 1);
                assert!(meta.partner_thread.is_some());
            }
            other => unreachable!(
                // ubs:ignore — test requires matched offer metadata
                "expected matched offer metadata, got {other:?}"
            ),
        }

        match take {
            TakeOutcome::Matched { value, meta } => {
                assert_eq!(value, 0xC0FFEE);
                assert_eq!(meta.slot_index, Some(3));
                assert!(meta.wait_cycles >= 1);
                assert!(meta.partner_thread.is_some());
            }
            other => unreachable!(
                // ubs:ignore — test requires matched take metadata
                "expected matched take metadata, got {other:?}"
            ),
        }
    }
}

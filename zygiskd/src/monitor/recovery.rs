#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! Bounded 2-tick observation and retry state machine for missed Zygote startups,
//! plus continuous missed-Zygote watch and automatic `ptrace` fallback signaling.
//!
//! `ZygoteRecovery` state machine based on XiaoTong6666/NeoZygisk.

use crate::constants::RearmResult;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

pub type Attempt = u64;

const RECOVERY_WINDOW: Duration = Duration::from_secs(20);
const WATCH_POLL_INTERVAL: Duration = Duration::from_secs(2);
const MAX_RECOVERY_ROUNDS_PER_PID: u32 = 3;

#[derive(Debug, Default)]
pub struct ZygoteRecovery {
    deadline: Option<Instant>,
    idle: BTreeSet<i32>,
    generation: Attempt,
    attempting: bool,
}

impl ZygoteRecovery {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn schedule(&mut self, now: Instant) -> bool {
        if self.active(now) && !self.attempting {
            return false;
        }
        self.generation = self.generation.wrapping_add(1);
        self.deadline = Some(now + RECOVERY_WINDOW);
        self.idle.clear();
        self.attempting = false;
        true
    }

    pub fn cancel(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.deadline = None;
        self.idle.clear();
        self.attempting = false;
    }

    pub fn active(&mut self, now: Instant) -> bool {
        if let Some(dl) = self.deadline
            && now >= dl
        {
            self.cancel();
        }
        self.deadline.is_some()
    }

    /// Requires two consecutive idle observations of the same PID before starting an attempt.
    pub fn observe(&mut self, now: Instant, idle: BTreeSet<i32>) -> Option<Attempt> {
        if !self.active(now) || self.attempting {
            return None;
        }
        let ready = idle.iter().any(|pid| self.idle.contains(pid));
        self.idle = idle;
        if !ready {
            return None;
        }
        self.attempting = true;
        Some(self.generation)
    }

    pub fn complete(
        &mut self,
        attempt: Attempt,
        result: RearmResult,
        still_pending: bool,
        now: Instant,
    ) {
        if attempt != self.generation {
            return;
        }
        self.attempting = false;
        self.idle.clear();
        if !self.active(now) {
            return;
        }
        match result {
            RearmResult::Deferred | RearmResult::NoZygote => {
                // Keep original deadline; retries never extend the 20-second window.
            }
            RearmResult::Injecting => {
                if !still_pending {
                    self.cancel();
                }
            }
            RearmResult::AlreadyHooked | RearmResult::Failed => {
                self.cancel();
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchAction {
    /// Poll interval not elapsed, no bare Zygotes, awaiting second consecutive sighting,
    /// or all confirmed bare Zygotes have already exhausted their retry budget.
    None,
    /// Known bare Zygote(s) (pre-existing at bootstrap or already reported by the bridge)
    /// observed twice; open another bounded recovery window.
    ScheduleRecovery { pids: BTreeSet<i32> },
    /// Retry budget exhausted for known bare Zygote(s); log error once and keep `Agent` mode
    /// so an injection failure never exposes PID 1 `TracerPid != 0`.
    GiveUp { pids: BTreeSet<i32> },
    /// Bridge missed a live post-bootstrap Zygote spawn (never reported by bridge);
    /// switch to `ptrace` fallback and schedule recovery attach for the missed Zygote.
    FallbackToPtrace { pids: BTreeSet<i32> },
}

/// Persistent watchdog in `Agent` mode that detects untraced, uninjected Zygote processes
/// missed by `libsys_bridge.so` (even after the initial 20s recovery window expires).
#[derive(Debug, Default)]
pub struct MissedZygoteWatch {
    bootstrap_existing: BTreeSet<i32>,
    reported_zygotes: BTreeSet<i32>,
    exhausted_pids: BTreeSet<i32>,
    last_check: Option<Instant>,
    prev_seen: BTreeSet<i32>,
    recovery_rounds: BTreeMap<i32, u32>,
    fallback_triggered: bool,
}

impl MissedZygoteWatch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_bootstrap_existing(&mut self, pids: BTreeSet<i32>) {
        self.bootstrap_existing = pids;
    }

    pub fn record_reported_zygote(&mut self, pid: i32) {
        if pid > 1 {
            self.reported_zygotes.insert(pid);
        }
    }

    pub fn prune_dead(&mut self, live_zygotes: &BTreeSet<i32>) {
        self.bootstrap_existing
            .retain(|pid| live_zygotes.contains(pid));
        self.reported_zygotes
            .retain(|pid| live_zygotes.contains(pid));
        self.exhausted_pids.retain(|pid| live_zygotes.contains(pid));
        self.recovery_rounds
            .retain(|pid, _| live_zygotes.contains(pid));
    }

    pub fn reset_observation(&mut self) {
        self.prev_seen.clear();
    }

    pub fn should_poll(&self, now: Instant) -> bool {
        if self.fallback_triggered {
            return false;
        }
        self.last_check
            .is_none_or(|prev| now.saturating_duration_since(prev) >= WATCH_POLL_INTERVAL)
    }

    pub fn poll(&mut self, now: Instant, bare_pids: BTreeSet<i32>) -> WatchAction {
        if self.fallback_triggered {
            return WatchAction::None;
        }
        self.last_check = Some(now);

        if bare_pids.is_empty() {
            self.prev_seen.clear();
            return WatchAction::None;
        }

        let confirmed: BTreeSet<i32> = bare_pids
            .iter()
            .copied()
            .filter(|pid| self.prev_seen.contains(pid))
            .collect();
        self.prev_seen = bare_pids;

        if confirmed.is_empty() {
            return WatchAction::None;
        }

        let missed_pids: BTreeSet<i32> = confirmed
            .iter()
            .copied()
            .filter(|pid| {
                !self.bootstrap_existing.contains(pid) && !self.reported_zygotes.contains(pid)
            })
            .collect();
        if !missed_pids.is_empty() {
            self.fallback_triggered = true;
            self.prev_seen.clear();
            return WatchAction::FallbackToPtrace { pids: missed_pids };
        }

        let active_known: BTreeSet<i32> = confirmed
            .into_iter()
            .filter(|pid| !self.exhausted_pids.contains(pid))
            .collect();
        if active_known.is_empty() {
            return WatchAction::None;
        }

        let mut to_recover = BTreeSet::new();
        let mut newly_exhausted = BTreeSet::new();
        for pid in active_known {
            let rounds = self.recovery_rounds.get(&pid).copied().unwrap_or(0);
            if rounds < MAX_RECOVERY_ROUNDS_PER_PID {
                self.recovery_rounds.insert(pid, rounds.saturating_add(1));
                to_recover.insert(pid);
            } else {
                self.exhausted_pids.insert(pid);
                newly_exhausted.insert(pid);
            }
        }
        self.prev_seen.clear();

        if !to_recover.is_empty() {
            WatchAction::ScheduleRecovery { pids: to_recover }
        } else {
            WatchAction::GiveUp {
                pids: newly_exhausted,
            }
        }
    }
}

/// Splits the Zygotes that are already running when the init bridge finishes bootstrapping
/// into `(preexisting, spawned_during_bootstrap)` for diagnostics and initial recovery.
///
/// - `preexisting`: Zygotes whose start ticks are `<=` the monitor's start ticks (or unknown),
///   meaning they were already running before this monitor existed (hot install, late load,
///   soft reboot).
/// - `spawned_during_bootstrap`: Zygotes whose start ticks are strictly newer (`>`) than the
///   monitor's start ticks, meaning `init` spawned them while `--init-agent` was still arming
///   `libsys_bridge.so`.
///
/// Both sets are passed together to `MissedZygoteWatch::record_bootstrap_existing()` so a
/// bootstrap race retries via bounded `--recover` live-attach while keeping the init bridge
/// active; only a *subsequent* unreported Zygote spawned after bootstrap escalates to ptrace.
pub fn classify_bootstrap_zygotes<F>(
    zygotes: &BTreeSet<i32>,
    monitor_start: Option<u64>,
    start_of: F,
) -> (BTreeSet<i32>, BTreeSet<i32>)
where
    F: Fn(i32) -> Option<u64>,
{
    let mut preexisting = BTreeSet::new();
    let mut spawned_during_bootstrap = BTreeSet::new();
    for pid in zygotes.iter().copied() {
        match (monitor_start, start_of(pid)) {
            (Some(monitor), Some(zygote)) if zygote > monitor => {
                spawned_during_bootstrap.insert(pid);
            }
            _ => {
                preexisting.insert(pid);
            }
        }
    }
    (preexisting, spawned_during_bootstrap)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    #[test]
    fn bounded_two_tick_state_machine_transitions() {
        let t0 = Instant::now();
        let mut rec = ZygoteRecovery::new();

        assert!(!rec.active(t0));
        assert!(rec.schedule(t0));
        assert!(rec.active(t0));
        // Re-scheduling while active and not attempting does not reset or extend deadline.
        assert!(!rec.schedule(t0 + Duration::from_secs(3)));

        // Needs 2 consecutive idle observations for the same PID.
        assert!(
            rec.observe(t0 + Duration::from_secs(1), BTreeSet::from([100]))
                .is_none()
        );
        // PID changed -> resets observation.
        assert!(
            rec.observe(t0 + Duration::from_secs(2), BTreeSet::from([200]))
                .is_none()
        );
        let attempt = rec
            .observe(t0 + Duration::from_secs(3), BTreeSet::from([200]))
            .expect("second consecutive idle tick must trigger attempt");

        // Deferred retry keeps original deadline (t0 + 20s).
        rec.complete(
            attempt,
            RearmResult::Deferred,
            true,
            t0 + Duration::from_secs(4),
        );
        assert!(rec.active(t0 + Duration::from_secs(19)));

        // Stale generation attempt must be ignored after cancel + schedule.
        rec.cancel();
        assert!(!rec.active(t0 + Duration::from_secs(5)));
        assert!(rec.schedule(t0 + Duration::from_secs(6)));
        rec.complete(
            attempt,
            RearmResult::Failed,
            false,
            t0 + Duration::from_secs(7),
        );
        assert!(rec.active(t0 + Duration::from_secs(7)));

        // Completing Injecting with still_pending == false stops recovery.
        assert!(
            rec.observe(t0 + Duration::from_secs(8), BTreeSet::from([300]))
                .is_none()
        );
        let attempt2 = rec
            .observe(t0 + Duration::from_secs(9), BTreeSet::from([300]))
            .unwrap();
        rec.complete(
            attempt2,
            RearmResult::Injecting,
            false,
            t0 + Duration::from_secs(10),
        );
        assert!(!rec.active(t0 + Duration::from_secs(10)));

        // 20-second bounded timeout expiry.
        assert!(rec.schedule(t0));
        assert!(!rec.active(t0 + Duration::from_secs(20)));
    }

    #[test]
    fn missed_watch_triggers_ptrace_fallback_on_live_post_bootstrap_spawn() {
        let t0 = Instant::now();
        let mut watch = MissedZygoteWatch::new();
        watch.record_bootstrap_existing(BTreeSet::new());

        assert!(watch.should_poll(t0));
        assert_eq!(watch.poll(t0, BTreeSet::from([1349])), WatchAction::None);
        assert!(!watch.should_poll(t0 + Duration::from_secs(1)));
        assert!(watch.should_poll(t0 + Duration::from_secs(2)));

        assert_eq!(
            watch.poll(t0 + Duration::from_secs(2), BTreeSet::from([1349])),
            WatchAction::FallbackToPtrace {
                pids: BTreeSet::from([1349]),
            }
        );
        // Once fallback triggered, watch stops polling.
        assert!(!watch.should_poll(t0 + Duration::from_secs(10)));
    }

    #[test]
    fn missed_watch_retries_preexisting_zygote_up_to_budget_then_gives_up() {
        let t0 = Instant::now();
        let mut watch = MissedZygoteWatch::new();
        watch.record_bootstrap_existing(BTreeSet::from([500]));

        let mut now = t0;
        for _round in 0..MAX_RECOVERY_ROUNDS_PER_PID {
            assert_eq!(watch.poll(now, BTreeSet::from([500])), WatchAction::None);
            now += WATCH_POLL_INTERVAL;
            assert_eq!(
                watch.poll(now, BTreeSet::from([500])),
                WatchAction::ScheduleRecovery {
                    pids: BTreeSet::from([500]),
                }
            );
            now += WATCH_POLL_INTERVAL;
        }

        // Budget exhausted: next confirmed pair emits GiveUp once and stays in Agent mode.
        assert_eq!(watch.poll(now, BTreeSet::from([500])), WatchAction::None);
        now += WATCH_POLL_INTERVAL;
        assert_eq!(
            watch.poll(now, BTreeSet::from([500])),
            WatchAction::GiveUp {
                pids: BTreeSet::from([500]),
            }
        );

        // Subsequent sightings of the already-exhausted PID are ignored without falling back.
        now += WATCH_POLL_INTERVAL;
        assert_eq!(watch.poll(now, BTreeSet::from([500])), WatchAction::None);
        now += WATCH_POLL_INTERVAL;
        assert_eq!(watch.poll(now, BTreeSet::from([500])), WatchAction::None);
        assert!(watch.should_poll(now + WATCH_POLL_INTERVAL));
    }

    #[test]
    fn missed_watch_does_not_fallback_on_reported_zygote_injection_failure() {
        let t0 = Instant::now();
        let mut watch = MissedZygoteWatch::new();
        watch.record_bootstrap_existing(BTreeSet::new());

        // Bridge caught post-bootstrap PID 1500, handed it off to injector, and injection failed.
        watch.record_reported_zygote(1500);

        let mut now = t0;
        for _round in 0..MAX_RECOVERY_ROUNDS_PER_PID {
            assert_eq!(watch.poll(now, BTreeSet::from([1500])), WatchAction::None);
            now += WATCH_POLL_INTERVAL;
            assert_eq!(
                watch.poll(now, BTreeSet::from([1500])),
                WatchAction::ScheduleRecovery {
                    pids: BTreeSet::from([1500]),
                }
            );
            now += WATCH_POLL_INTERVAL;
        }

        // After retries exhaust, emits GiveUp once and stays in Agent mode (never FallbackToPtrace).
        assert_eq!(watch.poll(now, BTreeSet::from([1500])), WatchAction::None);
        now += WATCH_POLL_INTERVAL;
        assert_eq!(
            watch.poll(now, BTreeSet::from([1500])),
            WatchAction::GiveUp {
                pids: BTreeSet::from([1500]),
            }
        );

        now += WATCH_POLL_INTERVAL;
        assert_eq!(watch.poll(now, BTreeSet::from([1500])), WatchAction::None);
        now += WATCH_POLL_INTERVAL;
        assert_eq!(watch.poll(now, BTreeSet::from([1500])), WatchAction::None);

        // If Zygote later restarts with an unreported PID 1900, watch catches it and falls back.
        watch.prune_dead(&BTreeSet::from([1900]));
        now += WATCH_POLL_INTERVAL;
        assert_eq!(watch.poll(now, BTreeSet::from([1900])), WatchAction::None);
        now += WATCH_POLL_INTERVAL;
        assert_eq!(
            watch.poll(now, BTreeSet::from([1900])),
            WatchAction::FallbackToPtrace {
                pids: BTreeSet::from([1900]),
            }
        );
    }

    #[test]
    fn missed_watch_resets_when_zygote_restarts_with_new_pid() {
        let t0 = Instant::now();
        let mut watch = MissedZygoteWatch::new();
        watch.record_bootstrap_existing(BTreeSet::from([500]));

        // First sighting of 500, then replaced by new unreported PID 777.
        assert_eq!(watch.poll(t0, BTreeSet::from([500])), WatchAction::None);
        assert_eq!(
            watch.poll(t0 + WATCH_POLL_INTERVAL, BTreeSet::from([777])),
            WatchAction::None
        );
        assert_eq!(
            watch.poll(t0 + WATCH_POLL_INTERVAL * 2, BTreeSet::from([777])),
            WatchAction::FallbackToPtrace {
                pids: BTreeSet::from([777]),
            }
        );
    }

    #[test]
    fn bootstrap_zygotes_classify_preexisting_vs_spawned_during_bootstrap() {
        let zygotes = BTreeSet::from([900, 950]);
        // Monitor started at tick 800: 900 and 950 were spawned while bootstrap was running.
        let (preexisting, during_bootstrap) =
            classify_bootstrap_zygotes(&zygotes, Some(800), |_| Some(900));
        assert!(preexisting.is_empty());
        assert_eq!(during_bootstrap, BTreeSet::from([900, 950]));

        // Equal start tick (<= monitor) and older Zygotes stay classified as "preexisting".
        let (preexisting, during_bootstrap) =
            classify_bootstrap_zygotes(&zygotes, Some(900), |_| Some(900));
        assert_eq!(preexisting, zygotes);
        assert!(during_bootstrap.is_empty());

        let (preexisting, during_bootstrap) =
            classify_bootstrap_zygotes(&zygotes, Some(1000), |_| Some(900));
        assert_eq!(preexisting, zygotes);
        assert!(during_bootstrap.is_empty());

        // Unknown start times default conservatively to "preexisting".
        let (preexisting, during_bootstrap) =
            classify_bootstrap_zygotes(&zygotes, Some(1000), |_| None);
        assert_eq!(preexisting, zygotes);
        assert!(during_bootstrap.is_empty());
        let (preexisting, during_bootstrap) =
            classify_bootstrap_zygotes(&zygotes, None, |_| Some(5));
        assert_eq!(preexisting, zygotes);
        assert!(during_bootstrap.is_empty());
    }

    #[test]
    fn bootstrap_zygotes_retry_without_ptrace_escalation_while_new_missed_spawns_escalate() {
        let t0 = Instant::now();
        let at_bootstrap = BTreeSet::from([1349]);
        let (preexisting, during_bootstrap) =
            classify_bootstrap_zygotes(&at_bootstrap, Some(1200), |_| Some(1349));
        assert!(preexisting.is_empty());
        assert_eq!(during_bootstrap, BTreeSet::from([1349]));

        // Recording all bootstrap-observed zygotes allows bounded --recover retries
        // without forcing permanent ptrace on PID 1 just because bootstrap raced zygote-start.
        let mut watch = MissedZygoteWatch::new();
        watch.record_bootstrap_existing(at_bootstrap.clone());
        assert_eq!(watch.poll(t0, at_bootstrap.clone()), WatchAction::None);
        assert_eq!(
            watch.poll(t0 + WATCH_POLL_INTERVAL, at_bootstrap),
            WatchAction::ScheduleRecovery {
                pids: BTreeSet::from([1349]),
            }
        );

        // A genuinely new unreported zygote spawned after bootstrap still escalates to ptrace.
        let post_bootstrap = BTreeSet::from([1900]);
        watch.prune_dead(&post_bootstrap);
        assert_eq!(
            watch.poll(t0 + WATCH_POLL_INTERVAL * 2, post_bootstrap.clone()),
            WatchAction::None
        );
        assert_eq!(
            watch.poll(t0 + WATCH_POLL_INTERVAL * 3, post_bootstrap),
            WatchAction::FallbackToPtrace {
                pids: BTreeSet::from([1900]),
            }
        );
    }
}

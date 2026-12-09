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
    /// Poll interval not elapsed, no bare Zygotes, or awaiting second consecutive sighting.
    None,
    /// Pre-existing bare Zygote(s) observed twice; open another bounded recovery window.
    ScheduleRecovery { pids: BTreeSet<i32> },
    /// Bridge missed a live post-bootstrap Zygote spawn or exhausted recovery retries;
    /// switch to `ptrace` fallback (and optionally recover the bare Zygote).
    FallbackToPtrace {
        pids: BTreeSet<i32>,
        missed_live_spawn: bool,
        attempt_recovery: bool,
    },
}

/// Persistent watchdog in `Agent` mode that detects untraced, uninjected Zygote processes
/// missed by `libsys_bridge.so` (even after the initial 20s recovery window expires).
#[derive(Debug, Default)]
pub struct MissedZygoteWatch {
    bootstrap_existing: BTreeSet<i32>,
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
        self.recovery_rounds
            .retain(|pid, _| bare_pids.contains(pid));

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

        let missed_live = confirmed
            .iter()
            .any(|pid| !self.bootstrap_existing.contains(pid));
        if missed_live {
            self.fallback_triggered = true;
            self.prev_seen.clear();
            return WatchAction::FallbackToPtrace {
                pids: confirmed,
                missed_live_spawn: true,
                attempt_recovery: true,
            };
        }

        let any_has_budget = confirmed.iter().any(|pid| {
            self.recovery_rounds.get(pid).copied().unwrap_or(0) < MAX_RECOVERY_ROUNDS_PER_PID
        });
        if any_has_budget {
            for &pid in &confirmed {
                let entry = self.recovery_rounds.entry(pid).or_insert(0);
                if *entry < MAX_RECOVERY_ROUNDS_PER_PID {
                    *entry = entry.saturating_add(1);
                }
            }
            self.prev_seen.clear();
            WatchAction::ScheduleRecovery { pids: confirmed }
        } else {
            self.fallback_triggered = true;
            self.prev_seen.clear();
            WatchAction::FallbackToPtrace {
                pids: confirmed,
                missed_live_spawn: false,
                attempt_recovery: false,
            }
        }
    }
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
                missed_live_spawn: true,
                attempt_recovery: true,
            }
        );
        // Once fallback triggered, watch stops polling.
        assert!(!watch.should_poll(t0 + Duration::from_secs(10)));
    }

    #[test]
    fn missed_watch_retries_preexisting_zygote_up_to_budget_then_falls_back() {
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

        // Budget exhausted: next confirmed pair must trigger ptrace fallback.
        assert_eq!(watch.poll(now, BTreeSet::from([500])), WatchAction::None);
        now += WATCH_POLL_INTERVAL;
        assert_eq!(
            watch.poll(now, BTreeSet::from([500])),
            WatchAction::FallbackToPtrace {
                pids: BTreeSet::from([500]),
                missed_live_spawn: false,
                attempt_recovery: false,
            }
        );
    }

    #[test]
    fn missed_watch_resets_when_zygote_restarts_with_new_pid() {
        let t0 = Instant::now();
        let mut watch = MissedZygoteWatch::new();
        watch.record_bootstrap_existing(BTreeSet::from([500]));

        // First sighting of 500, then replaced by new PID 777 (not pre-existing).
        assert_eq!(watch.poll(t0, BTreeSet::from([500])), WatchAction::None);
        assert_eq!(
            watch.poll(t0 + WATCH_POLL_INTERVAL, BTreeSet::from([777])),
            WatchAction::None
        );
        assert_eq!(
            watch.poll(t0 + WATCH_POLL_INTERVAL * 2, BTreeSet::from([777])),
            WatchAction::FallbackToPtrace {
                pids: BTreeSet::from([777]),
                missed_live_spawn: true,
                attempt_recovery: true,
            }
        );
    }
}

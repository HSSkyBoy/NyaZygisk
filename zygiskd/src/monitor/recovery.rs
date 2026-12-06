#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! Bounded 2-tick observation and retry state machine for missed Zygote startups.

use crate::constants::RearmResult;
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

pub type Attempt = u64;

const RECOVERY_WINDOW: Duration = Duration::from_secs(20);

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
}

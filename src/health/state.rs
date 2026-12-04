//! Pure backend health state machine and expected-status matcher.

use std::fmt;
use std::ops::RangeInclusive;

use http::StatusCode;

/// Observed health state of a single backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum HealthStatus {
    /// No probe has completed yet (or threshold not yet reached).
    Unknown = 0,
    /// Backend passed `rise` consecutive probes.
    Healthy = 1,
    /// Backend failed `fall` consecutive probes.
    Unhealthy = 2,
}

impl HealthStatus {
    /// Decode a [`HealthStatus`] from its `u8` representation.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Healthy,
            2 => Self::Unhealthy,
            _ => Self::Unknown,
        }
    }

    /// Returns `true` if a backend in this state is eligible for traffic.
    #[must_use]
    pub const fn is_eligible(self, start_healthy: bool) -> bool {
        match self {
            Self::Healthy => true,
            Self::Unhealthy => false,
            Self::Unknown => start_healthy,
        }
    }

    /// Static lowercase label for logs and metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Healthy => "healthy",
            Self::Unhealthy => "unhealthy",
        }
    }
}

impl fmt::Display for HealthStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Emitted when a backend transitions between distinct [`HealthStatus`] values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthTransition {
    /// Previous health status.
    pub from: HealthStatus,
    /// New health status.
    pub to: HealthStatus,
}

/// Pure `rise`/`fall` hysteresis state machine for active health probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthStateMachine {
    status: HealthStatus,
    rise: u8,
    fall: u8,
    consecutive_successes: u8,
    consecutive_failures: u8,
}

impl HealthStateMachine {
    /// Create a new state machine starting in [`HealthStatus::Unknown`].
    ///
    /// `rise` and `fall` are clamped to at least `1`.
    #[must_use]
    pub const fn new(rise: u8, fall: u8) -> Self {
        Self {
            status: HealthStatus::Unknown,
            rise: if rise == 0 { 1 } else { rise },
            fall: if fall == 0 { 1 } else { fall },
            consecutive_successes: 0,
            consecutive_failures: 0,
        }
    }

    /// Current health status.
    #[must_use]
    pub const fn status(&self) -> HealthStatus {
        self.status
    }

    /// Record a successful probe, returning `Some(HealthTransition)` if status changed.
    pub fn record_success(&mut self) -> Option<HealthTransition> {
        self.consecutive_failures = 0;
        self.consecutive_successes = self.consecutive_successes.saturating_add(1);

        match self.status {
            HealthStatus::Unknown | HealthStatus::Unhealthy
                if self.consecutive_successes >= self.rise =>
            {
                let from = self.status;
                self.status = HealthStatus::Healthy;
                Some(HealthTransition {
                    from,
                    to: HealthStatus::Healthy,
                })
            }
            HealthStatus::Unknown | HealthStatus::Healthy | HealthStatus::Unhealthy => None,
        }
    }

    /// Record a failed probe, returning `Some(HealthTransition)` if status changed.
    pub fn record_failure(&mut self) -> Option<HealthTransition> {
        self.consecutive_successes = 0;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);

        match self.status {
            HealthStatus::Unknown | HealthStatus::Healthy
                if self.consecutive_failures >= self.fall =>
            {
                let from = self.status;
                self.status = HealthStatus::Unhealthy;
                Some(HealthTransition {
                    from,
                    to: HealthStatus::Unhealthy,
                })
            }
            HealthStatus::Unknown | HealthStatus::Healthy | HealthStatus::Unhealthy => None,
        }
    }
}

/// Compiled matcher for `health_check.expected_status` expressions
/// (e.g. `"200"`, `"200-299"`, `"200,204"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusMatcher {
    ranges: Vec<RangeInclusive<u16>>,
}

impl StatusMatcher {
    /// Parse an `expected_status` expression.
    ///
    /// Invalid expressions fall back to `200..=299` (config validation rejects
    /// invalid expressions before runtime).
    #[must_use]
    pub fn parse(expr: &str) -> Self {
        let mut ranges = Vec::new();
        for part in expr.trim().split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((lo_s, hi_s)) = p.split_once('-') {
                if let (Ok(lo), Ok(hi)) = (lo_s.trim().parse::<u16>(), hi_s.trim().parse::<u16>())
                    && (100..=599).contains(&lo)
                    && (100..=599).contains(&hi)
                    && lo <= hi
                {
                    ranges.push(lo..=hi);
                }
            } else if let Ok(code) = p.parse::<u16>()
                && (100..=599).contains(&code)
            {
                ranges.push(code..=code);
            }
        }
        if ranges.is_empty() {
            ranges.push(200..=299);
        }
        Self { ranges }
    }

    /// Returns `true` if `status` matches any configured code or range.
    #[must_use]
    pub fn matches(&self, status: StatusCode) -> bool {
        let code = status.as_u16();
        self.ranges.iter().any(|r| r.contains(&code))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn rise_and_fall_thresholds_require_consecutive_results() {
        let mut sm = HealthStateMachine::new(2, 3);
        assert_eq!(sm.status(), HealthStatus::Unknown);

        assert_eq!(sm.record_success(), None);
        assert_eq!(sm.status(), HealthStatus::Unknown);

        assert_eq!(
            sm.record_success(),
            Some(HealthTransition {
                from: HealthStatus::Unknown,
                to: HealthStatus::Healthy,
            })
        );
        assert_eq!(sm.status(), HealthStatus::Healthy);

        // Single failure blip does not flip Healthy -> Unhealthy.
        assert_eq!(sm.record_failure(), None);
        assert_eq!(sm.status(), HealthStatus::Healthy);

        // A success resets the consecutive failure streak.
        assert_eq!(sm.record_success(), None);
        assert_eq!(sm.record_failure(), None);
        assert_eq!(sm.record_failure(), None);
        assert_eq!(
            sm.record_failure(),
            Some(HealthTransition {
                from: HealthStatus::Healthy,
                to: HealthStatus::Unhealthy,
            })
        );
        assert_eq!(sm.status(), HealthStatus::Unhealthy);

        // Single success blip does not flip Unhealthy -> Healthy.
        assert_eq!(sm.record_success(), None);
        assert_eq!(sm.status(), HealthStatus::Unhealthy);
        assert_eq!(sm.record_failure(), None);
        assert_eq!(sm.record_success(), None);
        assert_eq!(
            sm.record_success(),
            Some(HealthTransition {
                from: HealthStatus::Unhealthy,
                to: HealthStatus::Healthy,
            })
        );
    }

    #[test]
    fn start_healthy_governs_unknown_eligibility() {
        assert!(HealthStatus::Unknown.is_eligible(true));
        assert!(!HealthStatus::Unknown.is_eligible(false));
        assert!(HealthStatus::Healthy.is_eligible(false));
        assert!(!HealthStatus::Unhealthy.is_eligible(true));
    }

    #[test]
    fn status_matcher_supports_singles_lists_and_ranges() {
        let m = StatusMatcher::parse("200, 204, 301-302");
        assert!(m.matches(StatusCode::OK));
        assert!(m.matches(StatusCode::NO_CONTENT));
        assert!(m.matches(StatusCode::MOVED_PERMANENTLY));
        assert!(m.matches(StatusCode::FOUND));
        assert!(!m.matches(StatusCode::CREATED));
        assert!(!m.matches(StatusCode::SERVICE_UNAVAILABLE));
    }

    proptest! {
        #[test]
        fn single_blip_never_flips_and_streaks_always_converge(
            rise in 2u8..=10,
            fall in 2u8..=10,
            probes in prop::collection::vec(any::<bool>(), 0..100),
        ) {
            let mut sm = HealthStateMachine::new(rise, fall);

            for ok in probes {
                let prev = sm.status();
                let transition = if ok {
                    sm.record_success()
                } else {
                    sm.record_failure()
                };

                if let Some(t) = transition {
                    prop_assert_eq!(t.from, prev);
                    prop_assert_eq!(t.to, sm.status());
                    prop_assert_ne!(t.from, t.to);
                } else {
                    prop_assert_eq!(sm.status(), prev);
                }
            }

            // Feeding `rise` consecutive successes always converges to Healthy.
            for _ in 0..rise {
                let _ = sm.record_success();
            }
            prop_assert_eq!(sm.status(), HealthStatus::Healthy);

            // A single failure blip from Healthy never flips when fall >= 2.
            prop_assert_eq!(sm.record_failure(), None);
            prop_assert_eq!(sm.status(), HealthStatus::Healthy);

            // Feeding `fall` consecutive failures always converges to Unhealthy.
            for _ in 0..fall {
                let _ = sm.record_failure();
            }
            prop_assert_eq!(sm.status(), HealthStatus::Unhealthy);

            // A single success blip from Unhealthy never flips when rise >= 2.
            prop_assert_eq!(sm.record_success(), None);
            prop_assert_eq!(sm.status(), HealthStatus::Unhealthy);
        }
    }
}

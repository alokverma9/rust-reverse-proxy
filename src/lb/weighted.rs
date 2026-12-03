//! Lock-free smooth weighted round-robin load-balancing strategy.

use std::sync::atomic::{AtomicUsize, Ordering};

use crate::upstream::backend::Weight;

/// Smooth weighted round-robin balancer.
///
/// Precomputes the Nginx-style smooth weighted schedule at construction time
/// so every request-path pick is lock-free.
#[derive(Debug)]
pub struct WeightedRr {
    schedule: Vec<usize>,
    cursor: AtomicUsize,
}

impl WeightedRr {
    /// Build a smooth weighted round-robin schedule from backend weights.
    #[must_use]
    pub fn new(weights: &[Weight]) -> Self {
        let schedule = build_smooth_schedule(weights);
        Self {
            schedule,
            cursor: AtomicUsize::new(0),
        }
    }

    /// Pick the next eligible backend index according to the smooth schedule.
    ///
    /// Returns `None` if `eligible` is empty.
    #[must_use]
    pub fn pick(&self, eligible: &[usize]) -> Option<usize> {
        if eligible.is_empty() {
            return None;
        }
        if self.schedule.is_empty() {
            let step = self.cursor.fetch_add(1, Ordering::Relaxed);
            return Some(eligible[step % eligible.len()]);
        }

        let len = self.schedule.len();
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % len;

        // Fast path: when all backends are eligible, schedule[start] is always valid.
        let direct = self.schedule[start];
        if eligible.contains(&direct) {
            return Some(direct);
        }

        // Scan the remainder of one full cycle for an eligible backend.
        for offset in 1..len {
            let candidate = self.schedule[(start + offset) % len];
            if eligible.contains(&candidate) {
                return Some(candidate);
            }
        }

        // Fallback if `eligible` contains indexes outside the precomputed schedule.
        Some(eligible[start % eligible.len()])
    }
}

/// Generate the Nginx smooth weighted round-robin sequence of length `sum(weights)`.
fn build_smooth_schedule(weights: &[Weight]) -> Vec<usize> {
    if weights.is_empty() {
        return Vec::new();
    }

    let effective: Vec<i64> = weights.iter().map(|w| i64::from(w.get())).collect();
    let total: i64 = effective.iter().sum();
    if total <= 0 {
        return Vec::new();
    }

    let total_usize = usize::try_from(total).unwrap_or(usize::MAX);
    let mut current = vec![0_i64; weights.len()];
    let mut schedule = Vec::with_capacity(total_usize);

    for _ in 0..total_usize {
        let mut best_idx = 0;
        let mut best_weight = i64::MIN;
        for (idx, (&eff, cur)) in effective.iter().zip(current.iter_mut()).enumerate() {
            *cur += eff;
            if *cur > best_weight {
                best_weight = *cur;
                best_idx = idx;
            }
        }
        current[best_idx] -= total;
        schedule.push(best_idx);
    }

    schedule
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smooth_schedule_matches_nginx_sequence_for_5_1_1() {
        let wrr = WeightedRr::new(&[Weight::new(5), Weight::new(1), Weight::new(1)]);
        let eligible = [0, 1, 2];
        let picks: Vec<_> = (0..7).filter_map(|_| wrr.pick(&eligible)).collect();
        // Standard Nginx smooth WRR sequence for (5, 1, 1): [0, 0, 1, 0, 2, 0, 0]
        assert_eq!(picks, vec![0, 0, 1, 0, 2, 0, 0]);
    }

    #[test]
    fn skips_ineligible_backends_proportionally() {
        let wrr = WeightedRr::new(&[Weight::new(3), Weight::new(1), Weight::new(1)]);
        let eligible = [0, 2];
        let picks: Vec<_> = (0..4).filter_map(|_| wrr.pick(&eligible)).collect();
        assert!(picks.iter().all(|p| eligible.contains(p)));
        assert_eq!(picks.iter().filter(|&&p| p == 0).count(), 3);
        assert_eq!(picks.iter().filter(|&&p| p == 2).count(), 1);
    }
}

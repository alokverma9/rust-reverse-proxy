//! Lock-free round-robin load-balancing strategy.

use std::sync::atomic::{AtomicUsize, Ordering};

/// Round-robin balancer using a wrapping atomic cursor.
#[derive(Debug, Default)]
pub struct RoundRobin {
    cursor: AtomicUsize,
}

impl RoundRobin {
    /// Create a new [`RoundRobin`] balancer starting at index `0`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cursor: AtomicUsize::new(0),
        }
    }

    /// Pick the next index from `eligible`. Returns `None` if `eligible` is empty.
    #[must_use]
    pub fn pick(&self, eligible: &[usize]) -> Option<usize> {
        if eligible.is_empty() {
            return None;
        }
        let step = self.cursor.fetch_add(1, Ordering::Relaxed);
        Some(eligible[step % eligible.len()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cycles_deterministically_and_handles_empty() {
        let rr = RoundRobin::new();
        assert_eq!(rr.pick(&[]), None);

        let eligible = [0, 2, 5];
        let picks: Vec<_> = (0..6).filter_map(|_| rr.pick(&eligible)).collect();
        assert_eq!(picks, vec![0, 2, 5, 0, 2, 5]);
    }
}

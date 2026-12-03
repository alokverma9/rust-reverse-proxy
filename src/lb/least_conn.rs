//! Least-connections load-balancing strategy with rotating tie-breaking.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::upstream::backend::Backend;

/// Least-connections balancer that picks the eligible backend with the fewest
/// active in-flight requests, rotating the scan start index to avoid herding
/// when multiple backends are tied.
#[derive(Debug, Default)]
pub struct LeastConn {
    cursor: AtomicUsize,
}

impl LeastConn {
    /// Create a new [`LeastConn`] balancer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cursor: AtomicUsize::new(0),
        }
    }

    /// Pick the eligible backend index with the minimum `inflight_count()`.
    ///
    /// Returns `None` if `eligible` is empty.
    #[must_use]
    pub fn pick(&self, backends: &[Arc<Backend>], eligible: &[usize]) -> Option<usize> {
        if eligible.is_empty() {
            return None;
        }
        let len = eligible.len();
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % len;

        let mut best_idx = None;
        let mut best_inflight = usize::MAX;

        for offset in 0..len {
            let candidate = eligible[(start + offset) % len];
            let Some(backend) = backends.get(candidate) else {
                continue;
            };
            let inflight = backend.inflight_count();
            if inflight < best_inflight {
                best_inflight = inflight;
                best_idx = Some(candidate);
                if inflight == 0 {
                    // Cannot beat zero in-flight; rotating start already broke ties.
                    break;
                }
            }
        }

        best_idx
    }
}

#[cfg(test)]
mod tests {
    use crate::config::model::BackendConfig;

    use super::*;

    fn test_backend(port: u16) -> Arc<Backend> {
        let cfg = BackendConfig {
            url: format!("http://127.0.0.1:{port}"),
            weight: None,
        };
        Arc::new(Backend::from_config(&cfg, None).unwrap())
    }

    #[test]
    fn picks_backend_with_lowest_inflight_and_rotates_ties() {
        let b0 = test_backend(9001);
        let b1 = test_backend(9002);
        let b2 = test_backend(9003);
        let backends = vec![Arc::clone(&b0), Arc::clone(&b1), Arc::clone(&b2)];
        let eligible = [0, 1, 2];

        let lc = LeastConn::new();
        // When all have 0 in-flight, rotating tie-break distributes across 0, 1, 2.
        assert_eq!(lc.pick(&backends, &eligible), Some(0));
        assert_eq!(lc.pick(&backends, &eligible), Some(1));
        assert_eq!(lc.pick(&backends, &eligible), Some(2));

        // Hold 2 in-flight on b0 and 1 on b1; b2 has 0 -> b2 must be chosen.
        let _g0a = b0.acquire_inflight();
        let _g0b = b0.acquire_inflight();
        let _g1 = b1.acquire_inflight();
        assert_eq!(lc.pick(&backends, &eligible), Some(2));
        assert_eq!(lc.pick(&backends, &eligible), Some(2));
    }
}

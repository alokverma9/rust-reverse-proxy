//! RAII guard tracking active in-flight requests on a backend.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::upstream::backend::BackendShared;

/// RAII guard that increments a backend's in-flight request counter on
/// creation and decrements it on drop (including client aborts).
#[derive(Debug)]
pub struct InflightGuard {
    shared: Arc<BackendShared>,
}

impl InflightGuard {
    /// Increment `shared.inflight` and return a guard that decrements it on drop.
    #[must_use]
    pub(crate) fn acquire(shared: Arc<BackendShared>) -> Self {
        shared.inflight.fetch_add(1, Ordering::AcqRel);
        Self { shared }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.shared.inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_increments_and_decrements_on_drop() {
        let shared = Arc::new(BackendShared::new());
        assert_eq!(shared.inflight_count(), 0);

        let g1 = InflightGuard::acquire(Arc::clone(&shared));
        assert_eq!(shared.inflight_count(), 1);

        let g2 = InflightGuard::acquire(Arc::clone(&shared));
        assert_eq!(shared.inflight_count(), 2);

        drop(g1);
        assert_eq!(shared.inflight_count(), 1);

        drop(g2);
        assert_eq!(shared.inflight_count(), 0);
    }
}

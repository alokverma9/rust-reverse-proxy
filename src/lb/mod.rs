//! Load-balancing strategies with zero-allocation enum dispatch.

pub mod least_conn;
pub mod round_robin;
pub mod weighted;

use std::sync::Arc;

use crate::config::model::LbAlgorithm;
use crate::upstream::backend::{Backend, Weight};
use least_conn::LeastConn;
use round_robin::RoundRobin;
use weighted::WeightedRr;

/// Load-balancing strategy selected per upstream pool.
#[derive(Debug)]
#[non_exhaustive]
pub enum Balancer {
    /// Round-robin over eligible backends.
    RoundRobin(RoundRobin),
    /// Least active in-flight connections with rotating tie-break.
    LeastConn(LeastConn),
    /// Smooth weighted round-robin based on configured backend weights.
    Weighted(WeightedRr),
}

impl Balancer {
    /// Construct a [`Balancer`] for the configured [`LbAlgorithm`] and backend weights.
    #[must_use]
    pub fn from_algorithm(algorithm: LbAlgorithm, weights: &[Weight]) -> Self {
        match algorithm {
            LbAlgorithm::RoundRobin => Self::RoundRobin(RoundRobin::new()),
            LbAlgorithm::LeastConnections => Self::LeastConn(LeastConn::new()),
            LbAlgorithm::WeightedRoundRobin => Self::Weighted(WeightedRr::new(weights)),
        }
    }

    /// Return the static algorithm name for this balancer.
    #[must_use]
    pub const fn algorithm_name(&self) -> &'static str {
        match self {
            Self::RoundRobin(_) => "round_robin",
            Self::LeastConn(_) => "least_connections",
            Self::Weighted(_) => "weighted_round_robin",
        }
    }

    /// Pick one index from `eligible` (indexes into `backends`).
    ///
    /// Never panics; returns `None` if `eligible` is empty.
    #[must_use]
    pub fn pick(&self, backends: &[Arc<Backend>], eligible: &[usize]) -> Option<usize> {
        match self {
            Self::RoundRobin(rr) => rr.pick(eligible),
            Self::LeastConn(lc) => lc.pick(backends, eligible),
            Self::Weighted(wrr) => wrr.pick(eligible),
        }
    }
}

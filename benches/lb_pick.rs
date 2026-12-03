//! Criterion micro-benchmarks for load-balancer selection.
#![allow(
    clippy::unwrap_used,
    missing_docs,
    reason = "criterion benchmark harness"
)]

use std::hint::black_box;
use std::sync::Arc;

use criterion::{Criterion, criterion_group, criterion_main};
use ferrogate::config::model::BackendConfig;
use ferrogate::lb::Balancer;
use ferrogate::lb::least_conn::LeastConn;
use ferrogate::lb::round_robin::RoundRobin;
use ferrogate::lb::weighted::WeightedRr;
use ferrogate::upstream::backend::{Backend, Weight};

fn make_backends(n: usize) -> Vec<Arc<Backend>> {
    (0..n)
        .map(|i| {
            let cfg = BackendConfig {
                url: format!("http://127.0.0.1:{}", 9000 + i),
                weight: Some(u32::try_from(i + 1).unwrap()),
            };
            Arc::new(Backend::from_config(&cfg, None).unwrap())
        })
        .collect()
}

fn bench_lb_pick(c: &mut Criterion) {
    let backends = make_backends(8);
    let eligible: Vec<usize> = (0..8).collect();
    let weights: Vec<Weight> = backends.iter().map(|b| b.weight).collect();

    let rr = Balancer::RoundRobin(RoundRobin::new());
    let lc = Balancer::LeastConn(LeastConn::new());
    let wrr = Balancer::Weighted(WeightedRr::new(&weights));

    c.bench_function("lb_pick_round_robin_8", |b| {
        b.iter(|| rr.pick(black_box(&backends), black_box(&eligible)));
    });

    c.bench_function("lb_pick_least_conn_8", |b| {
        b.iter(|| lc.pick(black_box(&backends), black_box(&eligible)));
    });

    c.bench_function("lb_pick_weighted_rr_8", |b| {
        b.iter(|| wrr.pick(black_box(&backends), black_box(&eligible)));
    });
}

criterion_group!(benches, bench_lb_pick);
criterion_main!(benches);

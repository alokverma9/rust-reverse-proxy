//! Round-robin distribution, concurrency stress, and LB property tests.
#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test assertions")]

mod common;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use common::{BackendMode, EchoPayload, TestBackend, TestProxy, send_request};
use ferrogate::config::Config;
use ferrogate::config::model::{
    BackendConfig, CircuitBreakerConfig, HealthCheckConfig, LbAlgorithm, PoolConfig, RetryConfig,
    RouteConfig, TimeoutOverrides, TransformConfig, UpstreamConfig,
};
use ferrogate::lb::Balancer;
use ferrogate::lb::least_conn::LeastConn;
use ferrogate::lb::round_robin::RoundRobin;
use ferrogate::lb::weighted::WeightedRr;
use ferrogate::proxy::client::UpstreamClient;
use ferrogate::upstream::backend::{Backend, Weight};
use ferrogate::upstream::pool::Pool;
use http::{Request, StatusCode};
use http_body_util::Empty;
use proptest::prelude::*;

#[tokio::test]
async fn round_robin_distributes_sequential_requests_evenly() {
    let b1 = TestBackend::start(BackendMode::Echo);
    let b2 = TestBackend::start(BackendMode::Echo);
    let b3 = TestBackend::start(BackendMode::Echo);

    let mut cfg = Config::default();
    cfg.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.logging.access_log = false;
    cfg.upstreams = vec![UpstreamConfig {
        name: "api".to_owned(),
        algorithm: LbAlgorithm::RoundRobin,
        backends: vec![
            BackendConfig {
                url: format!("http://{}", b1.addr),
                weight: None,
            },
            BackendConfig {
                url: format!("http://{}", b2.addr),
                weight: None,
            },
            BackendConfig {
                url: format!("http://{}", b3.addr),
                weight: None,
            },
        ],
        timeouts: TimeoutOverrides::default(),
        pool: PoolConfig::default(),
        tls: None,
        health_check: HealthCheckConfig::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
        retry: RetryConfig::default(),
    }];
    cfg.routes = vec![RouteConfig {
        name: "root".to_owned(),
        host: None,
        path_prefix: "/".to_owned(),
        upstream: "api".to_owned(),
        strip_prefix: None,
        rewrite_prefix: None,
        max_request_body_bytes: None,
        timeouts: TimeoutOverrides::default(),
        rate_limit: None,
        auth: None,
        transform: TransformConfig::default(),
    }];

    let proxy = TestProxy::start_with_config(&cfg);
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();

    for _ in 0..30 {
        let req = Request::builder()
            .method("GET")
            .uri("/")
            .body(Empty::new())
            .unwrap();
        let (status, _, body) = send_request(proxy.addr, req).await;
        assert_eq!(status, StatusCode::OK);
        let echo: EchoPayload = serde_json::from_slice(&body).unwrap();
        *counts.entry(echo.headers["host"][0].clone()).or_default() += 1;
    }

    assert_eq!(counts.get(&b1.addr.to_string()), Some(&10));
    assert_eq!(counts.get(&b2.addr.to_string()), Some(&10));
    assert_eq!(counts.get(&b3.addr.to_string()), Some(&10));

    proxy.shutdown().await;
    b1.shutdown().await;
    b2.shutdown().await;
    b3.shutdown().await;
}

#[tokio::test]
async fn concurrent_pool_selections_never_leak_inflight_counts() {
    let backends: Vec<Arc<Backend>> = (0..4)
        .map(|i| {
            let cfg = BackendConfig {
                url: format!("http://127.0.0.1:{}", 9100 + i),
                weight: None,
            };
            Arc::new(Backend::from_config(&cfg, None).unwrap())
        })
        .collect();

    let pool = Arc::new(Pool::from_parts(
        "stress",
        backends,
        Balancer::LeastConn(LeastConn::new()),
        UpstreamClient::new(
            &PoolConfig::default(),
            None,
            std::time::Duration::from_secs(3),
        )
        .unwrap(),
    ));

    let mut handles = Vec::new();
    for _ in 0..8 {
        let pool = Arc::clone(&pool);
        handles.push(tokio::spawn(async move {
            for _ in 0..1000 {
                let sel = pool.select(&[]).unwrap();
                tokio::task::yield_now().await;
                sel.breaker.success();
            }
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    for b in pool.backends() {
        assert_eq!(b.inflight_count(), 0);
    }
}

fn make_backends(inflights: &[usize]) -> Vec<Arc<Backend>> {
    inflights
        .iter()
        .enumerate()
        .map(|(i, &count)| {
            let cfg = BackendConfig {
                url: format!("http://127.0.0.1:{}", 9200 + i),
                weight: Some(u32::try_from(i + 1).unwrap()),
            };
            let b = Arc::new(Backend::from_config(&cfg, None).unwrap());
            for _ in 0..count {
                // Intentionally leak guard in synthetic unit fixture to pin inflight count.
                std::mem::forget(b.acquire_inflight());
            }
            b
        })
        .collect()
}

proptest! {
    #[test]
    fn balancer_invariants_hold_for_all_eligible_subsets(
        inflights in prop::collection::vec(0usize..20, 1..=8),
        mask in prop::collection::vec(any::<bool>(), 1..=8),
    ) {
        let n = inflights.len().min(mask.len());
        let backends = make_backends(&inflights[..n]);
        let eligible: Vec<usize> = (0..n).filter(|&i| mask[i]).collect();

        let rr = Balancer::RoundRobin(RoundRobin::new());
        let lc = Balancer::LeastConn(LeastConn::new());
        let weights: Vec<Weight> = backends.iter().map(|b| b.weight).collect();
        let wrr = Balancer::Weighted(WeightedRr::new(&weights));

        for balancer in [&rr, &lc, &wrr] {
            let picked = balancer.pick(&backends, &eligible);
            if eligible.is_empty() {
                prop_assert_eq!(picked, None);
            } else {
                let idx = picked.expect("non-empty eligible must yield Some");
                prop_assert!(eligible.contains(&idx));
            }
        }

        if !eligible.is_empty() {
            let min_inflight = eligible.iter().map(|&i| backends[i].inflight_count()).min().unwrap();
            let lc_pick = lc.pick(&backends, &eligible).unwrap();
            prop_assert_eq!(backends[lc_pick].inflight_count(), min_inflight);
        }
    }
}

//! Criterion micro-benchmarks for path normalization and route matching.
#![allow(
    clippy::unwrap_used,
    missing_docs,
    reason = "criterion benchmark harness"
)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use ferrogate::config::model::{RouteConfig, TimeoutOverrides, TransformConfig};
use ferrogate::routing::{Router, normalize_path};

fn make_route(name: &str, host: Option<&str>, path_prefix: &str) -> RouteConfig {
    RouteConfig {
        name: name.to_owned(),
        host: host.map(str::to_owned),
        path_prefix: path_prefix.to_owned(),
        upstream: "api".to_owned(),
        strip_prefix: None,
        rewrite_prefix: None,
        max_request_body_bytes: None,
        timeouts: TimeoutOverrides::default(),
        rate_limit: None,
        auth: None,
        transform: TransformConfig::default(),
    }
}

fn bench_route_match(c: &mut Criterion) {
    let router = Router::from_routes(&[
        make_route("r1", Some("api.example.com"), "/v1/users"),
        make_route("r2", Some("api.example.com"), "/v1"),
        make_route("r3", Some("*.example.com"), "/"),
        make_route("r4", None, "/healthz"),
        make_route("r5", None, "/api/v2"),
        make_route("r6", None, "/"),
    ]);

    c.bench_function("normalize_path_clean", |b| {
        b.iter(|| normalize_path(black_box("/api/v1/users/42")));
    });

    c.bench_function("normalize_path_encoded", |b| {
        b.iter(|| normalize_path(black_box("/%61pi//v1/./users/42")));
    });

    c.bench_function("router_match_exact_host", |b| {
        b.iter(|| {
            router.match_request(
                black_box(Some("api.example.com")),
                black_box("/v1/users/42"),
            )
        });
    });

    c.bench_function("router_match_any_host", |b| {
        b.iter(|| router.match_request(black_box(Some("other.org")), black_box("/api/v2/items")));
    });
}

criterion_group!(benches, bench_route_match);
criterion_main!(benches);

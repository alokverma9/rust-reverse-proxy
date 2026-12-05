//! Active HTTP health-probe task per upstream pool.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Method, Request, Uri};
use http_body_util::Empty;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{error, info, warn};

use crate::config::model::{HealthCheckConfig, UpstreamTlsConfig};
use crate::health::state::{HealthStateMachine, HealthStatus, StatusMatcher};
use crate::observability::metrics::{HealthCheckResult, record_health_check, set_backend_healthy};
use crate::proxy::client::BackendTarget;
use crate::tls::{TlsError, build_upstream_connector};
use crate::upstream::Pool;

const MAX_CONCURRENT_PROBES: usize = 8;
const HEALTH_USER_AGENT: &str = concat!("ferrogate-health/", env!("CARGO_PKG_VERSION"));

type ProbeClient = Client<HttpsConnector<HttpConnector>, Empty<Bytes>>;

/// Active health checker for a single upstream [`Pool`].
///
/// Uses a dedicated HTTP client so probes bypass request-path policies,
/// rate limiting, circuit breakers, and in-flight load-balancing counters.
#[derive(Debug)]
pub struct HealthChecker {
    pool: Arc<Pool>,
    config: HealthCheckConfig,
    matcher: StatusMatcher,
    client: ProbeClient,
    machines: Vec<HealthStateMachine>,
    rng_state: u64,
}

impl HealthChecker {
    /// Create a [`HealthChecker`] for `pool`.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if building the upstream TLS probe connector fails.
    pub fn try_new(pool: Arc<Pool>) -> Result<Self, TlsError> {
        let config = pool.health_check().clone();
        let matcher = StatusMatcher::parse(&config.expected_status);

        let connector = build_upstream_connector(pool.tls(), config.timeout)?;

        let client = Client::builder(TokioExecutor::new())
            .timer(TokioTimer::new())
            .pool_idle_timeout(config.interval.saturating_mul(2))
            .build(connector);

        let machines = (0..pool.backends().len())
            .map(|_| HealthStateMachine::new(config.rise, config.fall))
            .collect();

        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0x9e37_79b9_7f4a_7c15, |d| {
                u64::try_from(d.as_nanos()).unwrap_or(0x9e37_79b9_7f4a_7c15)
            })
            ^ (Arc::as_ptr(&pool) as usize as u64);

        Ok(Self {
            pool,
            config,
            matcher,
            client,
            machines,
            rng_state: if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            },
        })
    }

    /// Run the periodic probe loop until `cancel` is triggered.
    pub async fn run(mut self, cancel: CancellationToken) {
        loop {
            self.run_round(&cancel).await;
            if cancel.is_cancelled() {
                break;
            }

            let delay = jittered_interval(self.config.interval, &mut self.rng_state);
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                () = tokio::time::sleep(delay) => {}
            }
        }
    }

    /// Execute one bounded-concurrency probe round across all backends in the pool.
    pub async fn run_round(&mut self, cancel: &CancellationToken) {
        let backends = self.pool.backends();
        if backends.is_empty() || cancel.is_cancelled() {
            return;
        }

        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));
        let mut join_set = JoinSet::new();

        for (idx, backend) in backends.iter().enumerate() {
            let permit = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    join_set.abort_all();
                    return;
                }
                res = semaphore.clone().acquire_owned() => match res {
                    Ok(permit) => permit,
                    Err(_) => break,
                },
            };
            let client = self.client.clone();
            let target = backend.target.clone();
            let path = self.config.path.clone();
            let timeout = self.config.timeout;
            let matcher = self.matcher.clone();

            join_set.spawn(async move {
                let _permit = permit;
                let res = probe_backend(&client, &target, &path, timeout, &matcher).await;
                (idx, res)
            });
        }

        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    join_set.abort_all();
                    return;
                }
                res = join_set.join_next() => {
                    let Some(joined) = res else {
                        break;
                    };
                    if let Ok((idx, res)) = joined {
                        self.apply_probe_result(idx, res);
                    }
                }
            }
        }
    }

    fn apply_probe_result(&mut self, idx: usize, result: HealthCheckResult) {
        let Some(machine) = self.machines.get_mut(idx) else {
            return;
        };
        let Some(backend) = self.pool.backends().get(idx) else {
            return;
        };

        record_health_check(self.pool.name(), &backend.url, result);
        let ok = result == HealthCheckResult::Ok;
        let transition = if ok {
            machine.record_success()
        } else {
            machine.record_failure()
        };

        if let Some(t) = transition {
            backend.shared.set_health_status(t.to);
            set_backend_healthy(
                self.pool.name(),
                &backend.url,
                t.to == HealthStatus::Healthy,
            );
            if t.to == HealthStatus::Healthy {
                self.pool.clear_all_unhealthy_logged();
                info!(
                    upstream = %self.pool.name(),
                    backend = %backend.url,
                    from = %t.from,
                    to = %t.to,
                    "backend health status changed"
                );
            } else {
                warn!(
                    upstream = %self.pool.name(),
                    backend = %backend.url,
                    from = %t.from,
                    to = %t.to,
                    "backend health status changed"
                );
            }
        }
    }
}

/// Spawn one [`HealthChecker`] task per upstream pool on `tracker`.
pub fn spawn_health_checkers<'a>(
    pools: impl IntoIterator<Item = &'a Arc<Pool>>,
    tracker: &TaskTracker,
    cancel: &CancellationToken,
) {
    for pool in pools {
        let checker = match HealthChecker::try_new(Arc::clone(pool)) {
            Ok(checker) => checker,
            Err(err) => {
                error!(upstream = %pool.name(), error = %err, "failed to initialize health checker");
                continue;
            }
        };
        let task_cancel = cancel.clone();
        tracker.spawn(async move {
            checker.run(task_cancel).await;
        });
    }
}

#[derive(Debug, PartialEq, Eq)]
struct CheckerFingerprint {
    backend_urls: Vec<Arc<str>>,
    health_check: HealthCheckConfig,
    tls: Option<UpstreamTlsConfig>,
}

impl CheckerFingerprint {
    fn from_pool(pool: &Pool) -> Self {
        Self {
            backend_urls: pool.backends().iter().map(|b| Arc::clone(&b.url)).collect(),
            health_check: pool.health_check().clone(),
            tls: pool.tls().cloned(),
        }
    }
}

#[derive(Debug)]
struct ActiveChecker {
    fingerprint: CheckerFingerprint,
    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

/// Manages active [`HealthChecker`] tasks across configuration reloads,
/// cancelling removed/changed upstreams, starting new ones, and keeping unchanged ones.
#[derive(Debug)]
pub struct HealthCheckerSupervisor {
    tracker: TaskTracker,
    parent_cancel: CancellationToken,
    active: Mutex<HashMap<Arc<str>, ActiveChecker>>,
}

impl HealthCheckerSupervisor {
    /// Create a supervisor spawning checker tasks onto `tracker` under `parent_cancel`.
    #[must_use]
    pub fn new(tracker: TaskTracker, parent_cancel: CancellationToken) -> Self {
        Self {
            tracker,
            parent_cancel,
            active: Mutex::new(HashMap::new()),
        }
    }

    /// Spawn initial [`HealthChecker`] tasks synchronously at startup.
    pub fn start_initial<'a>(&self, pools: impl IntoIterator<Item = &'a Arc<Pool>>) {
        let _ = self.reconcile_inner(pools);
    }

    /// Reconcile running health checkers against the reloaded `pools`:
    /// cancel removed or modified upstreams, keep unchanged upstreams running,
    /// and start checkers for newly added or modified upstreams.
    pub async fn reconcile<'a>(&self, pools: impl IntoIterator<Item = &'a Arc<Pool>>) {
        let cancelled = self.reconcile_inner(pools);
        for handle in cancelled {
            let _ = handle.await;
        }
    }

    /// Return the sorted list of upstream names with an active checker task.
    #[must_use]
    pub fn active_upstreams(&self) -> Vec<String> {
        let guard = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        let mut names: Vec<String> = guard.keys().map(|name| name.as_ref().to_owned()).collect();
        names.sort();
        names
    }

    fn reconcile_inner<'a>(
        &self,
        pools: impl IntoIterator<Item = &'a Arc<Pool>>,
    ) -> Vec<JoinHandle<()>> {
        let desired: HashMap<Arc<str>, (Arc<Pool>, CheckerFingerprint)> = pools
            .into_iter()
            .map(|pool| {
                (
                    Arc::clone(pool.name()),
                    (Arc::clone(pool), CheckerFingerprint::from_pool(pool)),
                )
            })
            .collect();

        let mut guard = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next_active = HashMap::with_capacity(desired.len());
        let mut cancelled_handles = Vec::new();

        for (name, entry) in guard.drain() {
            if let Some((_, desired_fp)) = desired.get(&name)
                && entry.fingerprint == *desired_fp
            {
                next_active.insert(name, entry);
                continue;
            }
            entry.cancel.cancel();
            cancelled_handles.push(entry.handle);
        }

        for (name, (pool, fingerprint)) in desired {
            if next_active.contains_key(&name) {
                continue;
            }
            let checker = match HealthChecker::try_new(pool) {
                Ok(checker) => checker,
                Err(err) => {
                    error!(upstream = %name, error = %err, "failed to initialize health checker");
                    continue;
                }
            };
            let cancel = self.parent_cancel.child_token();
            let task_cancel = cancel.clone();
            let handle = self.tracker.spawn(async move {
                checker.run(task_cancel).await;
            });
            next_active.insert(
                name,
                ActiveChecker {
                    fingerprint,
                    cancel,
                    handle,
                },
            );
        }

        *guard = next_active;
        cancelled_handles
    }
}

async fn probe_backend(
    client: &ProbeClient,
    target: &BackendTarget,
    path: &str,
    timeout: Duration,
    matcher: &StatusMatcher,
) -> HealthCheckResult {
    let Some(uri) = build_probe_uri(target, path) else {
        return HealthCheckResult::Fail;
    };

    let Ok(req) = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(http::header::USER_AGENT, HEALTH_USER_AGENT)
        .body(Empty::<Bytes>::new())
    else {
        return HealthCheckResult::Fail;
    };

    match tokio::time::timeout(timeout, client.request(req)).await {
        Ok(Ok(resp)) if matcher.matches(resp.status()) => HealthCheckResult::Ok,
        Ok(_) => HealthCheckResult::Fail,
        Err(_) => HealthCheckResult::Timeout,
    }
}

fn build_probe_uri(target: &BackendTarget, path: &str) -> Option<Uri> {
    let p_and_q = if path.starts_with('/') {
        path.parse::<http::uri::PathAndQuery>().ok()?
    } else {
        format!("/{path}").parse::<http::uri::PathAndQuery>().ok()?
    };

    Uri::builder()
        .scheme(target.scheme().clone())
        .authority(target.authority_ref().clone())
        .path_and_query(p_and_q)
        .build()
        .ok()
}

/// Compute `base` with ±20 % uniform jitter using a `SplitMix64` step.
#[must_use]
pub fn jittered_interval(base: Duration, rng_state: &mut u64) -> Duration {
    let r = next_u64(rng_state);
    // Range [-2000, +2000] basis points => [0.80, 1.20].
    let offset_bps = i128::from(r % 4001) - 2000;
    let scale_bps = 10_000_i128 + offset_bps;

    let base_nanos = i128::try_from(base.as_nanos()).unwrap_or(i128::MAX / 12_000);
    let jittered_nanos = (base_nanos.saturating_mul(scale_bps)) / 10_000;
    let clamped = u64::try_from(jittered_nanos.max(1)).unwrap_or(u64::MAX);
    Duration::from_nanos(clamped)
}

const fn next_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jittered_interval_stays_within_twenty_percent() {
        let base = Duration::from_secs(5);
        let min = Duration::from_secs(4);
        let max = Duration::from_secs(6);
        let mut state = 42_u64;

        for _ in 0..500 {
            let d = jittered_interval(base, &mut state);
            assert!(d >= min && d <= max, "jittered {d:?} outside [4s, 6s]");
        }
    }

    #[tokio::test]
    async fn supervisor_reconcile_keeps_unchanged_cancels_removed_and_starts_new() {
        use crate::config::model::{
            BackendConfig, CircuitBreakerConfig, LbAlgorithm, PoolConfig, RetryConfig,
            TimeoutDefaults, TimeoutOverrides, UpstreamConfig,
        };

        let make_pool = |name: &str, url: &str| {
            let cfg = UpstreamConfig {
                name: name.to_owned(),
                algorithm: LbAlgorithm::RoundRobin,
                backends: vec![BackendConfig {
                    url: url.to_owned(),
                    weight: None,
                }],
                timeouts: TimeoutOverrides::default(),
                pool: PoolConfig::default(),
                tls: None,
                health_check: HealthCheckConfig {
                    interval: Duration::from_secs(60),
                    ..HealthCheckConfig::default()
                },
                circuit_breaker: CircuitBreakerConfig::default(),
                retry: RetryConfig::default(),
            };
            Arc::new(Pool::from_config(&cfg, &TimeoutDefaults::default()).unwrap())
        };

        let tracker = TaskTracker::new();
        let cancel = CancellationToken::new();
        let supervisor = HealthCheckerSupervisor::new(tracker.clone(), cancel.clone());

        let pool_a = make_pool("alpha", "http://127.0.0.1:9");
        let pool_b = make_pool("beta", "http://127.0.0.1:9");
        supervisor.start_initial([&pool_a, &pool_b]);
        assert_eq!(supervisor.active_upstreams(), vec!["alpha", "beta"]);

        let pool_a_same = make_pool("alpha", "http://127.0.0.1:9");
        let pool_c = make_pool("gamma", "http://127.0.0.1:9");
        supervisor.reconcile([&pool_a_same, &pool_c]).await;
        assert_eq!(supervisor.active_upstreams(), vec!["alpha", "gamma"]);

        cancel.cancel();
        tracker.close();
        tracker.wait().await;
    }

    #[test]
    fn max_concurrent_probes_matches_security_bound() {
        assert_eq!(MAX_CONCURRENT_PROBES, 8);
    }
}

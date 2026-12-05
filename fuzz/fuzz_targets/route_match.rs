#![no_main]

use ferrogate::config::model::{RouteConfig, TimeoutOverrides, TransformConfig};
use ferrogate::routing::{Router, matches_prefix, normalize_path, validate_host_authority};
use libfuzzer_sys::fuzz_target;

fn route(name: &str, host: Option<&str>, path_prefix: &str, upstream: &str) -> RouteConfig {
    RouteConfig {
        name: name.to_owned(),
        host: host.map(str::to_owned),
        path_prefix: path_prefix.to_owned(),
        upstream: upstream.to_owned(),
        strip_prefix: None,
        rewrite_prefix: None,
        max_request_body_bytes: None,
        timeouts: TimeoutOverrides::default(),
        rate_limit: None,
        auth: None,
        transform: TransformConfig::default(),
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut parts = text.splitn(2, '\n');
    let raw_host = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");

    let router = Router::from_routes(&[
        route("root", None, "/", "u_root"),
        route("api", None, "/api", "u_api"),
        route("api_v2", None, "/api/v2", "u_api_v2"),
        route("wild", Some("*.example.com"), "/api", "u_wild"),
        route("exact", Some("vip.example.com"), "/api", "u_exact"),
    ]);

    let host_opt = if raw_host.is_empty() {
        None
    } else {
        let _ = validate_host_authority(raw_host);
        Some(raw_host)
    };

    if let Ok(norm_path) = normalize_path(raw_path)
        && let Some(matched) = router.match_request(host_opt, &norm_path)
    {
        assert!(matches_prefix(&matched.path_prefix, &norm_path));
    }
});

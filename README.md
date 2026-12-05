# Ferrogate

A production-grade reverse proxy and API gateway written in Rust.

**Status: under active development**

## Current verified capabilities

- Forwards HTTP/1.1 requests with streaming bodies
- Round-robin and least-connections load balancing
- Host and path-prefix routing
- Connect / response-header / idle timeouts
- Active health checks with automatic failover
- Per-backend circuit breaker
- Per-route rate limiting
- API-key authentication
- Header / path transformations
- TLS termination (rustls), HTTP/2 via ALPN
- HTTPS upstream with certificate verification
- Prometheus metrics + structured JSON logs

## Quick start

1. Start a local upstream backend on port `3000` (in one terminal):

```bash
python3 -m http.server 3000
```

2. Validate the minimal configuration:

```bash
cargo run -- check --config examples/ferrogate.minimal.toml
```

3. Start Ferrogate (listens on `0.0.0.0:8080` by default):

```bash
cargo run -- run --config examples/ferrogate.minimal.toml
```

4. Send a request through the proxy (in another terminal):

```bash
curl -i http://127.0.0.1:8080/
```

See [docs/configuration.md](docs/configuration.md) for the full configuration reference and [examples/ferrogate.full.toml](examples/ferrogate.full.toml) for a complete example.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

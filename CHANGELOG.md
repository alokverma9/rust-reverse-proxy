# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-03

### Added

- Initial repository skeleton, toolchain pin, lint configuration, and documentation.
- Strict TOML configuration loader, semantic validation (`V-01`..`V-30`), secret redaction, and CLI (`run`, `check`, `print-config`, `version`).
- Core HTTP/1.1 reverse proxy with bounded connection acceptance, request IDs, hop-by-hop header sanitization, pooled upstream forwarding, streaming body observation, and structured JSON error responses.
- Path normalization, host/longest-prefix routing, atomic `ArcSwap` runtime state, and round-robin, least-connections, and smooth weighted round-robin load balancing.

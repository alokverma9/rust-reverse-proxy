//! Request path normalization and host/prefix routing.

pub mod matcher;
pub mod normalize;

pub use matcher::{
    CompiledRoute, HostPattern, Router, ValidatedHost, extract_request_host, matches_prefix,
    validate_host_authority, validate_request_host,
};
pub use normalize::{PathError, normalize_path};

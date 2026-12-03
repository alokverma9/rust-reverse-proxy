//! Request path normalization and host/prefix routing.

pub mod matcher;
pub mod normalize;

pub use matcher::{CompiledRoute, HostPattern, Router, extract_request_host, matches_prefix};
pub use normalize::{PathError, normalize_path};

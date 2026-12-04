//! Admin HTTP plane: health/readiness probes, Prometheus `/metrics`, and `/admin/v1/*`.

pub mod auth;
pub mod handlers;
pub mod router;

use std::net::SocketAddr;
use std::path::PathBuf;

use thiserror::Error;

pub use auth::{MIN_ADMIN_TOKEN_LEN, load_admin_token, verify_bearer_token};
pub use handlers::AdminState;
pub use router::{ADMIN_MAX_BODY_BYTES, build_admin_router, start_admin_server};

use crate::server::listener::ServerError;

/// Errors returned while configuring or starting the admin plane.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AdminError {
    /// Non-loopback admin listener configured without an authentication token.
    #[error("non-loopback admin listen address `{addr}` requires a bearer token")]
    NonLoopbackRequiresToken {
        /// Configured non-loopback socket address.
        addr: SocketAddr,
    },

    /// Configured `auth_token_env` environment variable is missing or unreadable.
    #[error("admin auth token environment variable `{env_name}` is not set")]
    MissingTokenEnv {
        /// Name of the missing environment variable.
        env_name: String,
    },

    /// Configured `auth_token_file` could not be read.
    #[error("failed to read admin auth token file `{}`: {source}", path.display())]
    TokenFileRead {
        /// Path to the token file.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Admin bearer token is shorter than the required minimum length.
    #[error("admin bearer token must be at least {min_len} characters")]
    TokenTooShort {
        /// Minimum required token length in bytes.
        min_len: usize,
    },

    /// Failed to bind the admin TCP listener.
    #[error("failed to bind admin listener on `{addr}`: {source}")]
    Bind {
        /// Configured socket address.
        addr: SocketAddr,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Underlying server socket setup error.
    #[error(transparent)]
    Server(#[from] ServerError),
}

//! Lightweight OIDC issuer for Rust integration tests.
//!
//! Embed in a tokio test, point an OIDC client at the returned URL, exercise
//! authorisation and token flows against deterministic fixtures.

#![forbid(unsafe_code)]

use std::net::SocketAddr;

/// A running mock OIDC issuer.
///
/// Implementation lands incrementally; the type and shape are committed
/// up-front so consumers can write the integration scaffolding ahead of the
/// endpoint behaviour.
pub struct MockIssuer {
    addr: SocketAddr,
}

impl MockIssuer {
    /// Returns the issuer base URL — the value clients should use for OIDC
    /// discovery (`<issuer>/.well-known/openid-configuration`).
    #[must_use]
    pub fn issuer(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Returns the bound socket address.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

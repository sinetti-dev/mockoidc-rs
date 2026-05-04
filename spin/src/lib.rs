//! `mockoidc-spin` — Spin HTTP component exposing mockoidc.
//!
//! Wasm-targeted entry point that wraps the kit's pure-logic
//! surface (no axum, no tokio) behind a Spin
//! `#[http_component]` macro. Slice B scope is the scaffold:
//! one stub handler that compiles to `wasm32-wasip1`,
//! exercising:
//!
//! - The Spin SDK's component-export macro.
//! - The kit's `--no-default-features` build path (pure
//!   crypto + claim builders only).
//!
//! Endpoint dispatch, KV-backed keypair persistence, and the
//! actual OIDC handlers land in slice C.

#![forbid(unsafe_code)]

use spin_sdk::http::{IntoResponse, Request, Response};
use spin_sdk::http_component;

/// Spin HTTP entry point. Currently returns 200 with a body
/// that confirms the component is wired up; slice C will
/// replace this with method+path dispatch over discovery,
/// JWKS, userinfo, `/mint`, and `/token`. The return type
/// drops to `impl IntoResponse` (no `Result`) because the
/// scaffold has no fallible operations; slice C will
/// reintroduce `anyhow::Result` once endpoints can fail.
#[http_component]
fn handle(_req: Request) -> impl IntoResponse {
	Response::builder()
		.status(200)
		.header("content-type", "text/plain")
		.body("mockoidc-spin scaffold; endpoints land in the next slice")
		.build()
}

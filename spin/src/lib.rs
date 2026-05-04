//! `mockoidc-spin` — Spin HTTP component exposing mockoidc.
//!
//! Wasm entry point that wraps the kit's pure-logic surface
//! (`Signer`, `discovery::discovery_document`,
//! `userinfo::strip_jwt_only_claims`, `mint_id_token`) behind a
//! Spin `#[http_component]` macro. Implements the same endpoint
//! set as the native `MockIssuer`:
//!
//! - `GET /.well-known/openid-configuration`
//! - `GET /jwks`
//! - `GET /userinfo` (bearer in `Authorization` header)
//! - `POST /userinfo` (bearer in header or `access_token` form
//!   field per RFC 6750 §2.2)
//! - `POST /mint` (admin-bearer-protected; only registered when
//!   the `admin_secret` Spin variable is set non-empty)
//! - `POST /token` (RFC 8693 token exchange)
//! - `GET /authorize` (501 placeholder)
//!
//! Configuration is read once per invocation via
//! `spin_sdk::variables`:
//!
//! - `issuer_url` (required) — externally advertised issuer
//!   URL embedded in discovery and the `iss` claim.
//! - `audience` (default `mockoidc`) — default `aud` claim
//!   for tokens minted via `/mint` and `/token` exchange.
//! - `admin_secret` (default empty = disabled) — bearer
//!   secret for `POST /mint`. Empty disables the route.
//!
//! State persistence: the RSA keypair is stored in Spin KV
//! (`mockoidc_kid` and `mockoidc_private_key_pkcs1_der`) so it
//! survives across cold starts. Deleting either key triggers a
//! fresh keypair on the next invocation, which is the
//! "rotation" gesture downstream tests can exercise.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::time::SystemTime;

use anyhow::{Context, Result, anyhow};
use mockoidc_kit::discovery::discovery_document;
use mockoidc_kit::userinfo::strip_jwt_only_claims;
use mockoidc_kit::{
	DEFAULT_AUDIENCE, DEFAULT_KID, DEFAULT_LIFETIME, Signer, TokenSpec, mint_id_token,
};
use serde::Deserialize;
use serde_json::{Value, json};
use spin_sdk::http::{Method, Request, Response};
use spin_sdk::http_component;
use spin_sdk::key_value::Store;
use spin_sdk::variables;

/// KV key storing the active key identifier (`kid`).
const KV_KID: &str = "mockoidc_kid";

/// KV key storing the active signing key in PKCS#1 DER form.
const KV_PRIVATE_KEY: &str = "mockoidc_private_key_pkcs1_der";

/// Spin variable holding the externally advertised issuer URL.
const VAR_ISSUER_URL: &str = "issuer_url";

/// Spin variable overriding the default `aud` claim for minted
/// tokens. Optional; falls back to `mockoidc-kit`'s
/// `DEFAULT_AUDIENCE`.
const VAR_AUDIENCE: &str = "audience";

/// Spin variable holding the admin bearer secret. When unset
/// or empty, `POST /mint` returns 404.
const VAR_ADMIN_SECRET: &str = "admin_secret";

/// RFC 8693 §2.1 grant-type identifier.
const GRANT_TYPE_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// RFC 8693 §3 token-type identifier; the kit only emits JWTs.
const TOKEN_TYPE_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";

/// JWT-lifecycle claim names dropped before propagating
/// claims from the inbound subject token to the freshly
/// minted token in `/token` exchange.
const JWT_LIFECYCLE_CLAIMS: &[&str] = &["iss", "aud", "exp", "iat", "nbf", "jti", "sub"];

/// Spin HTTP entry point. Reads configuration, loads or
/// generates the persistent keypair, and dispatches to a
/// per-endpoint handler. Unmatched routes return 404.
///
/// `needless_pass_by_value` is allowed because Spin's
/// `#[http_component]` macro generates a wasm export that
/// calls this function with an owned `Request`; taking
/// `&Request` would not match the macro's expectation.
#[http_component]
#[allow(clippy::needless_pass_by_value)]
fn handle(request: Request) -> Result<Response> {
	let issuer_url = variables::get(VAR_ISSUER_URL)
		.with_context(|| format!("reading required Spin variable `{VAR_ISSUER_URL}`"))?;
	let audience = variables::get(VAR_AUDIENCE).unwrap_or_else(|_| DEFAULT_AUDIENCE.to_string());
	let admin_secret = variables::get(VAR_ADMIN_SECRET)
		.ok()
		.filter(|secret| !secret.is_empty());

	let signer = load_or_create_signer().context("loading signer from KV")?;

	let response = match (request.method(), request.path()) {
		(Method::Get, "/.well-known/openid-configuration") => {
			json_ok(&discovery_document(&issuer_url))?
		}
		(Method::Get, "/jwks") => json_ok(&signer.jwks())?,
		(Method::Get, "/userinfo") => userinfo_get(&request, &signer, &issuer_url)?,
		(Method::Post, "/userinfo") => userinfo_post(&request, &signer, &issuer_url)?,
		(Method::Post, "/mint") => mint(
			&request,
			&signer,
			&issuer_url,
			&audience,
			admin_secret.as_deref(),
		)?,
		(Method::Post, "/token") => token_exchange(&request, &signer, &issuer_url, &audience)?,
		(Method::Get, "/authorize") => status(501),
		_ => status(404),
	};
	Ok(response)
}

/// Loads the active signing key from Spin KV, generating a
/// fresh one (and persisting it) if the KV slot is empty. The
/// kid is also persisted so a downstream verifier sees the
/// same `kid` across invocations until an operator
/// deliberately clears the KV entries.
fn load_or_create_signer() -> Result<Signer> {
	let store = Store::open_default().context("opening Spin default KV store")?;

	let kid = if let Some(bytes) = store.get(KV_KID).context("KV get kid")? {
		String::from_utf8(bytes).context("kid is not utf-8")?
	} else {
		let kid = DEFAULT_KID.to_string();
		store.set(KV_KID, kid.as_bytes()).context("KV set kid")?;
		kid
	};

	if let Some(der) = store.get(KV_PRIVATE_KEY).context("KV get signing key")? {
		Signer::from_pkcs1_der(kid, &der).map_err(|err| anyhow!("restoring signer from KV: {err}"))
	} else {
		let signer = Signer::new(kid).map_err(|err| anyhow!("generating signer: {err}"))?;
		let der = signer
			.to_pkcs1_der()
			.map_err(|err| anyhow!("exporting signer to KV: {err}"))?;
		store
			.set(KV_PRIVATE_KEY, &der)
			.context("KV set signing key")?;
		Ok(signer)
	}
}

/// Wraps a `serde_json::Value` in a `200 OK` response with
/// `Content-Type: application/json`. The kit's pure-logic
/// builders return `Value` directly, so most successful
/// responses funnel through here.
fn json_ok(value: &Value) -> Result<Response> {
	let body = serde_json::to_vec(value).context("serialise json response")?;
	Ok(Response::builder()
		.status(200)
		.header("content-type", "application/json")
		.body(body)
		.build())
}

/// Builds a body-less response with the given status code.
/// Used for 404, 501, and the bearerless 401 cases.
fn status(code: u16) -> Response {
	Response::builder().status(code).body(()).build()
}

/// Returns 401 with the spec-mandated `WWW-Authenticate:
/// Bearer` challenge header (RFC 6750 §3).
fn unauthorized() -> Response {
	Response::builder()
		.status(401)
		.header("www-authenticate", "Bearer realm=\"mockoidc\"")
		.body(())
		.build()
}

/// Builds an OAuth 2.0 error response per RFC 6749 §5.2 with
/// the supplied status and `error` identifier. Used by the
/// `/token` endpoint to surface the standard error shapes
/// (`unsupported_grant_type`, `invalid_request`,
/// `invalid_grant`).
fn oauth_error(status_code: u16, error: &'static str) -> Result<Response> {
	let body = serde_json::to_vec(&json!({ "error": error })).context("oauth error body")?;
	Ok(Response::builder()
		.status(status_code)
		.header("content-type", "application/json")
		.body(body)
		.build())
}

/// Extracts the bearer token from the `Authorization` header.
/// Returns `None` if the header is absent, malformed, or
/// carries a non-`Bearer` scheme.
fn extract_bearer(request: &Request) -> Option<&str> {
	let header = request.header("authorization")?.as_str()?;
	let (scheme, token) = header.split_once(' ')?;
	if scheme.eq_ignore_ascii_case("bearer") {
		Some(token.trim())
	} else {
		None
	}
}

/// `GET /userinfo`: bearer-only in the `Authorization` header.
fn userinfo_get(request: &Request, signer: &Signer, issuer_url: &str) -> Result<Response> {
	let Some(token) = extract_bearer(request) else {
		return Ok(unauthorized());
	};
	let Ok(mut claims) = signer.verify(token, issuer_url) else {
		return Ok(unauthorized());
	};
	strip_jwt_only_claims(&mut claims);
	json_ok(&claims)
}

/// `POST /userinfo`: bearer in header or `access_token` form
/// field. Per OIDC Core 1.0 §5.3 + RFC 6750 §2.2, both
/// transmission methods are required. Header takes
/// precedence if both are present.
fn userinfo_post(request: &Request, signer: &Signer, issuer_url: &str) -> Result<Response> {
	let header_token = extract_bearer(request).map(str::to_owned);
	let form_token = parse_userinfo_form(request.body()).and_then(|form| form.access_token);
	let Some(token) = header_token.or(form_token) else {
		return Ok(unauthorized());
	};
	let Ok(mut claims) = signer.verify(&token, issuer_url) else {
		return Ok(unauthorized());
	};
	strip_jwt_only_claims(&mut claims);
	json_ok(&claims)
}

/// `POST /mint`: admin-bearer-protected token minting. When
/// `admin_secret` is `None` (Spin variable unset or empty),
/// returns 404 — the route is "not registered" from a client
/// perspective, mirroring the kit's behaviour.
fn mint(
	request: &Request,
	signer: &Signer,
	issuer_url: &str,
	default_audience: &str,
	admin_secret: Option<&str>,
) -> Result<Response> {
	let Some(secret) = admin_secret else {
		return Ok(status(404));
	};
	let Some(bearer) = extract_bearer(request) else {
		return Ok(unauthorized());
	};
	if bearer != secret {
		return Ok(unauthorized());
	}

	let Ok(mint_request) = serde_json::from_slice::<MintRequest>(request.body()) else {
		return Ok(status(400));
	};

	let lifetime = mint_request
		.expires_in_secs
		.map_or(DEFAULT_LIFETIME, std::time::Duration::from_secs);
	let spec = TokenSpec {
		sub: mint_request.sub,
		audience: mint_request
			.audience
			.unwrap_or_else(|| default_audience.to_string()),
		issued_at: SystemTime::now(),
		lifetime,
		claims: mint_request.claims,
	};
	let token = mint_id_token(signer, issuer_url, spec);
	json_ok(&json!({ "token": token }))
}

/// `POST /token`: RFC 8693 token exchange. Validates the
/// inbound `subject_token` against the issuer's signing key,
/// propagates non-JWT-lifecycle claims, and mints a fresh
/// token for the requested audience.
fn token_exchange(
	request: &Request,
	signer: &Signer,
	issuer_url: &str,
	default_audience: &str,
) -> Result<Response> {
	let Ok(form) = parse_token_form(request.body()) else {
		return oauth_error(400, "invalid_request");
	};
	if form.grant_type != GRANT_TYPE_TOKEN_EXCHANGE {
		return oauth_error(400, "unsupported_grant_type");
	}
	let Some(subject_token) = form.subject_token else {
		return oauth_error(400, "invalid_request");
	};
	if form.subject_token_type.is_none() {
		return oauth_error(400, "invalid_request");
	}

	let Ok(original) = signer.verify(&subject_token, issuer_url) else {
		return oauth_error(400, "invalid_grant");
	};

	let sub = original
		.get("sub")
		.and_then(Value::as_str)
		.unwrap_or_default()
		.to_string();
	let custom_claims = carry_forward_claims(&original);
	let audience = form
		.audience
		.unwrap_or_else(|| default_audience.to_string());

	let spec = TokenSpec {
		sub,
		audience,
		issued_at: SystemTime::now(),
		lifetime: DEFAULT_LIFETIME,
		claims: custom_claims,
	};
	let access_token = mint_id_token(signer, issuer_url, spec);

	json_ok(&json!({
		"access_token": access_token,
		"issued_token_type": TOKEN_TYPE_JWT,
		"token_type": "Bearer",
		"expires_in": DEFAULT_LIFETIME.as_secs(),
	}))
}

/// Filters the inbound subject token's claims down to the
/// non-JWT-lifecycle subset that should travel onto the new
/// token. Mirrors the same-named helper in the kit's native
/// `/token` handler so both backends produce identical
/// exchange semantics.
fn carry_forward_claims(original: &Value) -> BTreeMap<String, Value> {
	let Value::Object(map) = original else {
		return BTreeMap::new();
	};
	map.iter()
		.filter(|(key, _)| !JWT_LIFECYCLE_CLAIMS.contains(&key.as_str()))
		.map(|(key, value)| (key.clone(), value.clone()))
		.collect()
}

/// `POST /userinfo` form body shape per RFC 6750 §2.2.
#[derive(Debug, Default, Deserialize)]
struct UserinfoForm {
	access_token: Option<String>,
}

/// Convenience wrapper around `serde_urlencoded::from_bytes`;
/// `None` on parse failure keeps the call site short.
fn parse_userinfo_form(body: &[u8]) -> Option<UserinfoForm> {
	serde_urlencoded::from_bytes(body).ok()
}

/// `POST /token` form body shape. RFC 8693 §2.1 makes
/// `grant_type`, `subject_token`, and `subject_token_type`
/// required; we model them as `String` / `Option<String>`
/// and let the handler enforce which combinations are valid.
#[derive(Debug, Deserialize)]
struct TokenForm {
	grant_type: String,
	#[serde(default)]
	subject_token: Option<String>,
	#[serde(default)]
	subject_token_type: Option<String>,
	#[serde(default)]
	audience: Option<String>,
}

/// `POST /token` form parser. Returns the same struct shape
/// the native `/token` handler builds internally—the two
/// backends share the kit's `mint_id_token`, so divergence
/// would only show up at this layer if the wire formats
/// drifted.
fn parse_token_form(body: &[u8]) -> Result<TokenForm> {
	serde_urlencoded::from_bytes(body).context("parse /token form body")
}

/// `POST /mint` JSON body shape. Mirrors the native `/mint`
/// handler's `MintRequest`; both backends accept the same
/// JSON so non-Rust clients can switch backends without
/// changing payloads.
#[derive(Debug, Deserialize)]
struct MintRequest {
	sub: String,
	#[serde(default)]
	audience: Option<String>,
	#[serde(default)]
	expires_in_secs: Option<u64>,
	#[serde(default)]
	claims: BTreeMap<String, Value>,
}

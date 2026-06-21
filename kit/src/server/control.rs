//! Native-only test-control affordances.
//!
//! Levers a test pulls on a running `MockIssuer` to drive failure
//! and timing scenarios: outage injection (force an endpoint to a
//! configured fault response), discovery tampering (mutate the
//! served metadata so its hash no longer matches a pinned value),
//! and synchronisation (per-endpoint hit counters plus a
//! next-request await). All of it is inert until a test arms it,
//! and none of it changes the OIDC contract.
//!
//! Gated behind the `control` feature so the wasm / Spin build
//! never sees it. The fault check and hit accounting run in one
//! middleware layered ahead of the route table; tampering is
//! applied inside the discovery handler, which already builds the
//! document `Value`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use serde_json::Value;
use tokio::sync::Notify;
use tokio::sync::futures::Notified;

/// A discovery-document mutation: rewrites the metadata `Value`
/// in place before it is served. Boxed so it can be stored and
/// swapped at runtime.
type TamperFn = Box<dyn Fn(&mut Value) + Send + Sync>;

/// A served endpoint that the control surface can fault, count, or
/// wait on. Keyed to a (method, path) pair on the router.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Endpoint {
	/// `GET /.well-known/openid-configuration`.
	OidcDiscovery,
	/// `GET /.well-known/oauth-authorization-server` (RFC 8414).
	Rfc8414Discovery,
	/// `GET /jwks`.
	Jwks,
	/// `GET` or `POST /userinfo`.
	Userinfo,
	/// `POST /token`.
	Token,
	/// `POST /mint`.
	Mint,
	/// `POST /introspect`.
	Introspect,
}

impl Endpoint {
	/// Every endpoint the control surface tracks. Used to
	/// pre-populate the per-endpoint hit trackers so counting and
	/// awaiting never need to insert under a lock.
	const ALL: [Self; 7] = [
		Self::OidcDiscovery,
		Self::Rfc8414Discovery,
		Self::Jwks,
		Self::Userinfo,
		Self::Token,
		Self::Mint,
		Self::Introspect,
	];

	/// Maps a request's method and path to the endpoint it hits,
	/// or `None` for a path the control surface does not track
	/// (e.g. `/authorize`).
	fn from_route(method: &Method, path: &str) -> Option<Self> {
		match (method, path) {
			(&Method::GET, "/.well-known/openid-configuration") => Some(Self::OidcDiscovery),
			(&Method::GET, "/.well-known/oauth-authorization-server") => {
				Some(Self::Rfc8414Discovery)
			}
			(&Method::GET, "/jwks") => Some(Self::Jwks),
			(&Method::GET | &Method::POST, "/userinfo") => Some(Self::Userinfo),
			(&Method::POST, "/token") => Some(Self::Token),
			(&Method::POST, "/mint") => Some(Self::Mint),
			(&Method::POST, "/introspect") => Some(Self::Introspect),
			_ => None,
		}
	}
}

/// The response an armed endpoint serves instead of its normal
/// output. Status and body are both configurable, so a test can
/// drive a 503 outage, a 429 rate-limit page, a malformed body, or
/// anything else a resilient client must cope with.
#[derive(Debug, Clone)]
pub struct FaultResponse {
	status: u16,
	body: Vec<u8>,
	content_type: String,
}

impl FaultResponse {
	/// A fault with the given status code and an empty body.
	#[must_use]
	pub fn new(status: u16) -> Self {
		Self {
			status,
			body: Vec::new(),
			content_type: "text/plain; charset=utf-8".to_string(),
		}
	}

	/// Sets the fault's body and `Content-Type`, for tests that
	/// assert on the error payload a client receives.
	#[must_use]
	pub fn with_body(mut self, body: impl Into<Vec<u8>>, content_type: impl Into<String>) -> Self {
		self.body = body.into();
		self.content_type = content_type.into();
		self
	}

	/// Renders the fault into an HTTP response. An out-of-range
	/// status falls back to 500 rather than panicking.
	fn render(&self) -> Response {
		let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
		Response::builder()
			.status(status)
			.header(header::CONTENT_TYPE, &self.content_type)
			.body(Body::from(self.body.clone()))
			.expect("fault response is well-formed")
	}
}

/// Per-endpoint hit accounting: a monotonic counter plus a
/// notifier that wakes `next_request` awaiters.
struct Tracker {
	count: AtomicU64,
	notify: Notify,
}

impl Tracker {
	fn new() -> Self {
		Self {
			count: AtomicU64::new(0),
			notify: Notify::new(),
		}
	}
}

/// Shared mutable state behind the control surface. Held in the
/// app state (for the middleware and discovery handler) and on the
/// `MockIssuer` handle (for the arming methods) as the same `Arc`.
pub(super) struct ControlState {
	/// Armed faults by endpoint. Absent endpoint = serves normally.
	faults: Mutex<HashMap<Endpoint, FaultResponse>>,
	/// Optional mutation applied to the discovery document before
	/// it is served, on both well-known paths.
	tamper: Mutex<Option<TamperFn>>,
	/// Pinned `/introspect` responses by exact token string, with
	/// an optional catch-all default. A match here overrides the
	/// honest key-ring verdict.
	introspection: Mutex<IntrospectionOverrides>,
	/// Hit accounting, one tracker per endpoint (all present from
	/// construction, so reads never insert).
	trackers: HashMap<Endpoint, Tracker>,
}

/// Test-pinned introspection responses: a per-token map plus an
/// optional catch-all for tokens without a specific entry.
#[derive(Default)]
struct IntrospectionOverrides {
	by_token: HashMap<String, Value>,
	default: Option<Value>,
}

impl ControlState {
	/// Builds an inert control state: no faults, no tamper, all
	/// counters at zero.
	pub(super) fn new() -> Arc<Self> {
		let trackers = Endpoint::ALL
			.into_iter()
			.map(|endpoint| (endpoint, Tracker::new()))
			.collect();
		Arc::new(Self {
			faults: Mutex::new(HashMap::new()),
			tamper: Mutex::new(None),
			introspection: Mutex::new(IntrospectionOverrides::default()),
			trackers,
		})
	}

	/// Records a hit on `endpoint`: bumps its counter and wakes any
	/// `next_request` awaiters. Called by the middleware for every
	/// tracked request, faulted or not.
	fn record_hit(&self, endpoint: Endpoint) {
		let tracker = &self.trackers[&endpoint];
		tracker.count.fetch_add(1, Ordering::SeqCst);
		tracker.notify.notify_waiters();
	}

	/// The armed fault for `endpoint`, if any (cloned so the lock
	/// is released before the response is rendered).
	fn fault_for(&self, endpoint: Endpoint) -> Option<FaultResponse> {
		self.faults
			.lock()
			.expect("control lock is not poisoned")
			.get(&endpoint)
			.cloned()
	}

	/// Arms a fault on `endpoint`, replacing any previous one.
	pub(super) fn arm_fault(&self, endpoint: Endpoint, fault: FaultResponse) {
		self.faults
			.lock()
			.expect("control lock is not poisoned")
			.insert(endpoint, fault);
	}

	/// Clears any fault on `endpoint`.
	pub(super) fn clear_fault(&self, endpoint: Endpoint) {
		self.faults
			.lock()
			.expect("control lock is not poisoned")
			.remove(&endpoint);
	}

	/// Installs the discovery mutation, replacing any previous one.
	pub(super) fn set_tamper(&self, mutation: TamperFn) {
		*self.tamper.lock().expect("control lock is not poisoned") = Some(mutation);
	}

	/// Removes the discovery mutation, restoring the canonical
	/// document.
	pub(super) fn clear_tamper(&self) {
		*self.tamper.lock().expect("control lock is not poisoned") = None;
	}

	/// Applies the armed discovery mutation to `document` in place,
	/// or leaves it untouched if none is armed. Called by the
	/// discovery handler for both well-known paths.
	pub(super) fn apply_tamper(&self, document: &mut Value) {
		if let Some(mutation) = self
			.tamper
			.lock()
			.expect("control lock is not poisoned")
			.as_ref()
		{
			mutation(document);
		}
	}

	/// Pins the `/introspect` response for an exact token string,
	/// overriding the honest verdict for that token.
	pub(super) fn set_introspection(&self, token: String, response: Value) {
		self.introspection
			.lock()
			.expect("control lock is not poisoned")
			.by_token
			.insert(token, response);
	}

	/// Pins a catch-all `/introspect` response for any token
	/// without a specific override.
	pub(super) fn set_introspection_default(&self, response: Value) {
		self.introspection
			.lock()
			.expect("control lock is not poisoned")
			.default = Some(response);
	}

	/// Clears all introspection overrides, restoring the honest
	/// default behaviour.
	pub(super) fn clear_introspection(&self) {
		*self
			.introspection
			.lock()
			.expect("control lock is not poisoned") = IntrospectionOverrides::default();
	}

	/// The pinned `/introspect` response for `token`, if any: a
	/// per-token entry takes precedence over the catch-all
	/// default. `None` means the handler should answer honestly.
	pub(super) fn introspection_override(&self, token: &str) -> Option<Value> {
		let overrides = self
			.introspection
			.lock()
			.expect("control lock is not poisoned");
		overrides
			.by_token
			.get(token)
			.or(overrides.default.as_ref())
			.cloned()
	}

	/// The number of requests seen on `endpoint` so far.
	pub(super) fn count(&self, endpoint: Endpoint) -> u64 {
		self.trackers[&endpoint].count.load(Ordering::SeqCst)
	}

	/// A future that resolves on the next hit to `endpoint`. Poll
	/// it (await it) before triggering the request you want to
	/// observe: it wakes on the next `record_hit` after it starts
	/// waiting.
	pub(super) fn notified(&self, endpoint: Endpoint) -> Notified<'_> {
		self.trackers[&endpoint].notify.notified()
	}
}

/// Arms a fault for the lifetime of the guard, clearing it on
/// drop. Returned by `MockIssuer::fail_scoped` so a test cannot
/// leak a fault into the next case.
#[must_use = "the fault is cleared when the guard is dropped; bind it to a variable"]
pub struct FaultGuard {
	control: Arc<ControlState>,
	endpoint: Endpoint,
}

impl FaultGuard {
	pub(super) fn new(control: Arc<ControlState>, endpoint: Endpoint) -> Self {
		Self { control, endpoint }
	}
}

impl Drop for FaultGuard {
	fn drop(&mut self) {
		self.control.clear_fault(self.endpoint);
	}
}

/// Middleware layered ahead of the route table: records the hit
/// and, if a fault is armed for the endpoint, short-circuits with
/// it before the real handler runs. Untracked paths pass straight
/// through.
pub(super) async fn control_middleware(
	State(control): State<Arc<ControlState>>,
	request: Request,
	next: Next,
) -> Response {
	if let Some(endpoint) = Endpoint::from_route(request.method(), request.uri().path()) {
		control.record_hit(endpoint);
		if let Some(fault) = control.fault_for(endpoint) {
			return fault.render();
		}
	}
	next.run(request).await
}

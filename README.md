# mockoidc-rs

Lightweight OIDC issuer for Rust integration tests. Single crate publishing both a library and a binary.

## Use

As a library, embedded in a tokio test:

```rust
let issuer = mockoidc::MockIssuer::start().await?;
let token = issuer.user("alice").id_token();
```

As a binary, run as a sidecar / container:

```sh
mockoidc serve --listen 127.0.0.1:9090
```

## Endpoints

`/.well-known/openid-configuration`, `/jwks`, `/authorize`, `/token`, `/userinfo`, `/end_session`.

## License

LGPL-3.0 — see [`LICENSE.txt`](LICENSE.txt).

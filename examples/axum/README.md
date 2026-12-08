# axum example

An axum API that accepts only post-quantum access tokens (ML-DSA, FIPS 204), with its issuer on
the same port: the [axum quick start](https://latticegate.dev/docs/start/axum) as a program.
`GET /api/orders` answers only a token from that issuer with the scope `orders:read`, with the
token's subject; the issuer's public key is at `/.well-known/jwks.json`. Experimental and unaudited.

```sh
cargo run -- keygen   # makes the development signing key in .latticegate/ (ignored by git)
cargo test            # tests/orders.rs: tokens from TestIssuer (the `testing` feature), no key needed
cargo run             # serves http://localhost:3000; then, in another terminal:
curl -i http://localhost:3000/api/orders
# HTTP/1.1 401 Unauthorized
curl -i -H "Authorization: Bearer $(cargo run -q -- token)" http://localhost:3000/api/orders
# HTTP/1.1 200 OK ... {"user":"user-123"}
```

It is a member of the repository's Cargo workspace and is never published. Copied out of the
repository, delete `path = "../../crates/tower", ` from both lines of `Cargo.toml`.

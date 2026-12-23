# latticegate for Go

Post-quantum access tokens for Go services, on the standard library alone:
ML-DSA signed JWTs (FIPS 204, as [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)
puts them in JOSE), AKP JWKs and JWK Sets, an access-token issuer, a cached
remote JWK Set, `net/http` middleware and the policy profiles, with the
rules, the order of checks and the error codes of the Rust crates and the
npm package. The module has no dependencies and no cgo; ML-DSA comes from
Go's own `crypto/mldsa`.

The module is new in 0.2.0. Its versions are the tags `go/v<version>` of
this repository, the first `go/v0.2.0`.

latticegate is experimental and unaudited. See
[compliance](../docs/compliance.md) for what the project claims, and the
[decision record](../docs/decisions/0015-go-module.md) for why the module is
built the way it is.

## Install

```sh
go get github.com/BetaBots-LLC/latticegate/go@latest
```

It needs **Go 1.27** or later: `crypto/mldsa` is new in Go 1.27. Import
the root package as `latticegate`:

```go no-run
import latticegate "github.com/BetaBots-LLC/latticegate/go"
```

| Package | What it is |
| --- | --- |
| `latticegate` | Keys (`GenerateKey`, `ParsePrivateJWK`, `ParsePublicJWK`, `JWKSet`), `Sign`, `SignJWS`, `VerifyJWS`, and the `Verifier` |
| `latticegate/middleware` | `net/http` middleware: `New`, `Authenticator.Handler`, `FromContext` |
| `latticegate/issuer` | Access tokens (`at+jwt`) and the JWK Set that verifies them, with key rotation |
| `latticegate/jwks` | The issuer's JWK Set, fetched over https and cached |
| `latticegate/policy` | The policy profiles and their dated decisions |
| `latticegate/latticegatetest` | A test issuer whose tokens only a verifier built from it accepts |

## Protect an API in five minutes

`middleware.New` checks the configuration (a mistake fails here, at
start-up); `Handler` answers every request that lacks a valid token itself,
before the body is read, and passes the verified token to your handler in
the request's context. In production, point `JWKSURI` at your issuer's JWK
Set instead of passing its keys.

<!-- tested by go/middleware/example_test.go: Example -->
```go
// The issuer (in production another service, or your sign-in route).
key, err := latticegate.GenerateKey(latticegate.MLDSA65)
if err != nil {
	log.Fatal(err)
}
tokens, err := issuer.New(issuer.Config{
	Issuer:   "https://id.example.com",
	Audience: []string{"orders-api"},
	Key:      key,
})
if err != nil {
	log.Fatal(err)
}

// The API.
auth, err := middleware.New(middleware.Config{
	Issuer:   "https://id.example.com",
	Audience: []string{"orders-api"},
	Keys:     tokens.JWKSet(), // in production: JWKSURI: "https://id.example.com/.well-known/jwks.json"
	Scopes:   []string{"orders:read"},
})
if err != nil {
	log.Fatal(err)
}
mux := http.NewServeMux()
mux.Handle("/orders", auth.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	token, _ := middleware.FromContext(r.Context())
	fmt.Fprintf(w, "orders of %s", token.Claims.Subject())
})))

// A request with a token, and one without.
token, err := tokens.Sign(issuer.Claims{Subject: "user-123", Scope: "orders:read"}, nil)
if err != nil {
	log.Fatal(err)
}
for _, header := range []string{"Bearer " + token, ""} {
	request := httptest.NewRequest(http.MethodGet, "/orders", nil)
	if header != "" {
		request.Header.Set("Authorization", header)
	}
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	fmt.Println(response.Code, response.Header().Get("WWW-Authenticate"), response.Body)
}
// Output:
// 200  orders of user-123
// 401 Bearer {"error":"unauthorized","message":"Authentication required."}
```

`middleware.FromContext` returns only a token the middleware verified: an
`*Auth` that another handler builds and puts in the context is never taken
for one.

A request reaches your handler only with exactly one
`Authorization: Bearer <token>` header whose token was signed with ML-DSA
by a key of the configured issuer, for this API (`aud`), typed as an access
token (`at+jwt`), not expired, and granting the required scopes. The
algorithms accepted are those of the `pq-web` profile (ML-DSA-65 and
ML-DSA-44) unless you set `Algorithms` or `Profile`.

Every other request gets an answer without a reason, and `OnError` gets
the error with its stable code:

| Request | Status | `WWW-Authenticate` | Code in `OnError` |
| --- | --- | --- | --- |
| no `Authorization` header, or another scheme | 401 | `Bearer` | `ERR_BEARER_MISSING` |
| two headers, or two credentials in one | 400 | `Bearer error="invalid_request"` | `ERR_BEARER_MULTIPLE` |
| a header that is not `Bearer <b64token>` | 400 | `Bearer error="invalid_request"` | `ERR_BEARER_MALFORMED` |
| a token that fails a check | 401 | `Bearer error="invalid_token"` | `ERR_JWT_*` |
| a valid token without a required scope | 403 | `Bearer error="insufficient_scope", scope="..."` | `ERR_INSUFFICIENT_SCOPE` |
| the issuer's keys cannot be fetched | 503, with `Retry-After` | none | `ERR_JWKS_UNAVAILABLE`, `ERR_JWKS_INVALID` |
| a configuration mistake found at request time | 500 | none | `ERR_CONFIGURATION` |

Every refusal carries `Cache-Control: no-store` and a short JSON body,
`{"error":"invalid_token","message":"The access token is not valid."}`, the
same as the npm package's middleware. Log the code:

<!-- tested by go/middleware/example_test.go: ExampleConfig_onError -->
```go
key, _ := latticegate.GenerateKey(latticegate.MLDSA65)
auth, err := middleware.New(middleware.Config{
	Issuer:   "https://id.example.com",
	Audience: []string{"orders-api"},
	Keys:     latticegate.NewJWKSet(key.PublicKey()),
	OnError: func(err error, r *http.Request) {
		fmt.Println("refused", r.URL.Path, latticegate.CodeOf(err))
	},
})
if err != nil {
	log.Fatal(err)
}
request := httptest.NewRequest(http.MethodGet, "/orders", nil)
request.Header.Set("Authorization", "Bearer not-a-token")
response := httptest.NewRecorder()
auth.Handler(http.NotFoundHandler()).ServeHTTP(response, request)
fmt.Println(response.Code, response.Header().Get("WWW-Authenticate"))
// Output:
// refused /orders ERR_JWT_MALFORMED
// 401 Bearer error="invalid_token"
```

## chi, gin and echo

The middleware is `net/http` middleware, so chi takes it as it is, echo
wraps it, and gin needs a handler of a few lines. These adapters are in a
module of their own ([examples](examples)), so that this module has no
dependency; its tests run the same 57 request cases against each of them.

chi:

<!-- tested by go/examples/chi.go: func ChiRouter -->
```go
func ChiRouter(auth *middleware.Authenticator, orders http.Handler) http.Handler {
	r := chi.NewRouter()
	r.Use(auth.Handler)
	r.Handle("/api/orders", orders) // in the handler: middleware.FromContext(r.Context())
	return r
}
```

echo:

<!-- tested by go/examples/echo.go: func EchoRouter -->
```go
func EchoRouter(auth *middleware.Authenticator, orders http.Handler) http.Handler {
	e := echo.New()
	e.Use(echo.WrapMiddleware(auth.Handler))
	e.Any("/api/orders", echo.WrapHandler(orders)) // in the handler: middleware.FromContext(c.Request().Context())
	return e
}
```

gin (call `r.Use(Gin(auth))` before you register routes: gin gives a route
the middleware in place at that moment, so a route registered earlier stays
open):

<!-- tested by go/examples/gin.go: func Gin -->
```go
func Gin(auth *middleware.Authenticator) gin.HandlerFunc {
	return func(c *gin.Context) {
		token, err := auth.Authenticate(c.Request)
		if err != nil {
			auth.WriteFailure(c.Writer, err)
			c.Abort()
			return
		}
		c.Request = c.Request.WithContext(middleware.NewContext(c.Request.Context(), token))
		c.Next()
	}
}
```

## Issue tokens

An `issuer.Issuer` signs access tokens and publishes the JWK Set that
verifies them. It sets `iss`, `aud`, `iat`, `exp` and a random `jti` itself
and refuses claims that name them; the lifetime is five minutes unless you
set another, at most a day. Keep the private JWK in a secret store, and
read it with `latticegate.ParsePrivateJWK`.

<!-- tested by go/issuer/example_test.go: Example -->
```go
key, err := latticegate.GenerateKey(latticegate.MLDSA65)
if err != nil {
	log.Fatal(err)
}
tokens, err := issuer.New(issuer.Config{
	Issuer:   "https://id.example.com",
	Audience: []string{"orders-api"},
	Key:      key,
})
if err != nil {
	log.Fatal(err)
}
token, err := tokens.Sign(issuer.Claims{Subject: "user-123", Scope: "orders:read"}, nil)
if err != nil {
	log.Fatal(err)
}
mux := http.NewServeMux()
mux.Handle("GET /.well-known/jwks.json", tokens.JWKSHandler())

response := httptest.NewRecorder()
mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
fmt.Println(strings.Count(token, "."), response.Code, response.Header().Get("Cache-Control"))
// Output: 2 200 public, max-age=300
```

To rotate the key, publish the next key before its first token and keep
the previous one until its last token has expired:

<!-- tested by go/issuer/example_test.go: Example_rotation -->
```go
current, _ := latticegate.GenerateKey(latticegate.MLDSA65)
next, _ := latticegate.GenerateKey(latticegate.MLDSA65)
tokens, err := issuer.New(issuer.Config{
	Issuer:   "https://id.example.com",
	Audience: []string{"orders-api"},
	Key:      current,
	NextKeys: []*latticegate.PublicKey{next.PublicKey()},
})
if err != nil {
	log.Fatal(err)
}
fmt.Println(tokens.JWKSet().Len())
// Output: 2
```

## Keys

A private key is its 32-byte seed
([ADR 0004](../docs/decisions/0004-seed-only-private-keys.md)); its JWK
(`kty` `AKP`, RFC 9964) carries the seed in `priv`. A key's ID is its
RFC 9964 thumbprint unless the JWK names another. A `PrivateKey` never
prints its seed: `fmt`, `log/slog` and `encoding/json` show only its
algorithm and key ID. The module never hands out its `crypto/mldsa` private
key (printed with `fmt`, a `*mldsa.PrivateKey` shows its seed);
`PrivateKeyFromMLDSA` takes one in, and `PublicKey.MLDSAKey` hands out the
public key for `crypto/x509` or `crypto/tls`.

<!-- tested by go/example_test.go: ExampleGenerateKey -->
```go
key, err := latticegate.GenerateKey(latticegate.MLDSA65)
if err != nil {
	log.Fatal(err)
}
privateJWK, err := key.MarshalPrivateJWK() // a secret: never log it
if err != nil {
	log.Fatal(err)
}
publicJWK, err := json.Marshal(key.PublicKey())
if err != nil {
	log.Fatal(err)
}

again, err := latticegate.ParsePrivateJWK(privateJWK)
if err != nil {
	log.Fatal(err)
}
fmt.Println(again.KeyID() == key.KeyID(), len(publicJWK) > 2600, len(key.KeyID()))
fmt.Println(key.Algorithm(), strings.HasSuffix(fmt.Sprint(key), "seed redacted}"))
// Output:
// true true 43
// ML-DSA-65 true
```

## Verify tokens yourself

`latticegate.Verifier` makes every check of the middleware but the header
and the scopes. The algorithms, the issuer and the audience come from its
configuration, never from the token.

<!-- tested by go/example_test.go: Example -->
```go
key, err := latticegate.GenerateKey(latticegate.MLDSA65)
if err != nil {
	log.Fatal(err)
}
token, err := latticegate.Sign(key, map[string]any{
	"iss": "https://id.example.com",
	"sub": "user-123",
	"aud": "orders-api",
}, nil)
if err != nil {
	log.Fatal(err)
}

verifier, err := latticegate.NewVerifier(latticegate.VerifierConfig{
	Algorithms: []latticegate.Algorithm{latticegate.MLDSA65},
	Issuer:     "https://id.example.com",
	Audience:   []string{"orders-api"},
	Keys:       latticegate.NewJWKSet(key.PublicKey()),
})
if err != nil {
	log.Fatal(err)
}
verified, err := verifier.Verify(context.Background(), token)
if err != nil {
	log.Fatal(err)
}
fmt.Println(verified.Claims.Subject(), verified.Algorithm)
// Output: user-123 ML-DSA-65
```

The checks run in the order of the Rust core and the npm package: length,
compact form, header (`alg`, `kid`, `typ`, `crit`, `b64`), the allowed
algorithms, `typ`, the claims (read strictly: a name twice, invalid UTF-8 or
nesting deeper than 127 levels is malformed), `iss`, the key by `alg` and
`kid`, the signature, `exp`, `nbf`, `iat`, `aud`. The error's code names
the first that failed; match on it, never on the message:

<!-- tested by go/example_test.go: ExampleCodeOf -->
```go
key, _ := latticegate.GenerateKey(latticegate.MLDSA44)
verifier, _ := latticegate.NewVerifier(latticegate.VerifierConfig{
	Algorithms: []latticegate.Algorithm{latticegate.MLDSA44},
	Issuer:     "https://id.example.com",
	Audience:   []string{"orders-api"},
	Keys:       latticegate.NewJWKSet(key.PublicKey()),
})
_, err := verifier.Verify(context.Background(), "not.a.token")
switch latticegate.CodeOf(err) {
case latticegate.CodeJWTMalformed:
	fmt.Println("malformed:", latticegate.KindOf(latticegate.CodeOf(err)))
default:
	fmt.Println(err)
}
// Output: malformed: malformed
```

## The issuer's JWK Set

`jwks.New` fetches the issuer's JWK Set and keeps it current: https only
(plain http for loopback hosts), no redirects unless allowed and then on the
same origin, one fetch at a time, a cache of five minutes refreshed early,
one refetch for an unknown `kid` per cool-down of 30 seconds, at most
128 KiB and 32 keys, a set with private key material refused whole, and a
cached set never used past its lifetime. It reads no proxy from the
environment (`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`): the keys come from
where the URL says. To go through a proxy, pass a transport that uses one
(`jwks.Options.Transport`). `middleware.Config.JWKSURI` makes one for you;
make it yourself to set its options.

<!-- tested by go/jwks/example_test.go: Example -->
```go
key, _ := latticegate.GenerateKey(latticegate.MLDSA65)
tokens, _ := issuer.New(issuer.Config{Issuer: "https://id.example.com", Audience: []string{"orders-api"}, Key: key})
server := httptest.NewServer(tokens.JWKSHandler())
defer server.Close()

keys, err := jwks.New(server.URL+"/.well-known/jwks.json", nil)
if err != nil {
	log.Fatal(err)
}
verifier, err := latticegate.NewVerifier(latticegate.VerifierConfig{
	Algorithms: []latticegate.Algorithm{latticegate.MLDSA65},
	Issuer:     "https://id.example.com",
	Audience:   []string{"orders-api"},
	Keys:       keys,
	Type:       issuer.AccessTokenType,
})
if err != nil {
	log.Fatal(err)
}
token, _ := tokens.Sign(issuer.Claims{Subject: "user-123"}, nil)
verified, err := verifier.Verify(context.Background(), token)
if err != nil {
	log.Fatal(err)
}
fmt.Println(verified.Claims.Subject())
// Output: user-123
```

## Testing

`latticegatetest` makes a test issuer with a key that exists only in
memory, and the configuration of the one middleware that accepts its
tokens. Every other verifier refuses them (`ERR_JWT_TEST_TOKEN`), so a test
issuer wired into production code by mistake lets nothing in.

<!-- tested by go/latticegatetest/latticegatetest_test.go: func TestOrdersRoute -->
```go
func TestOrdersRoute(t *testing.T) {
	tokens := latticegatetest.NewIssuer(t, latticegatetest.Config{Audience: []string{"orders-api"}})
	config := tokens.MiddlewareConfig(t)
	config.Scopes = []string{"orders:read"}
	auth, err := middleware.New(config)
	if err != nil {
		t.Fatal(err)
	}
	orders := auth.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := middleware.FromContext(r.Context())
		_, _ = io.WriteString(w, "orders of "+token.Claims.Subject())
	}))
	claims := issuer.Claims{Subject: "alice", Scope: "orders:read"}
	for name, c := range map[string]struct {
		token  string
		status int
	}{
		"valid":          {tokens.Token(t, claims), http.StatusOK},
		"expired":        {tokens.Token(t, claims, latticegatetest.Expired()), http.StatusUnauthorized},
		"other audience": {tokens.Token(t, claims, latticegatetest.ForWrongAudience()), http.StatusUnauthorized},
		"other issuer":   {tokens.Token(t, claims, latticegatetest.FromWrongIssuer()), http.StatusUnauthorized},
		"tampered":       {tokens.Token(t, claims, latticegatetest.Tampered()), http.StatusUnauthorized},
		"classical":      {tokens.Token(t, claims, latticegatetest.Classical()), http.StatusUnauthorized},
		"no scope":       {tokens.Token(t, issuer.Claims{Subject: "alice"}), http.StatusForbidden},
	} {
		request := httptest.NewRequest(http.MethodGet, "/orders", nil)
		request.Header.Set("Authorization", "Bearer "+c.token)
		response := httptest.NewRecorder()
		orders.ServeHTTP(response, request)
		if response.Code != c.status {
			t.Errorf("%s: %d, want %d", name, response.Code, c.status)
		}
	}
}
```

For a unit test of a handler alone, without a token or a middleware in
front of it, `latticegatetest.WithAuth(t, request, claims)` puts a verified
token with those claims in the request's context. Like the test issuer, it
runs only in a test binary.

## Policy profiles

The six built-in profiles of [profiles.md](../docs/profiles.md) and their
dated decisions, from the same TOML files as the Rust crate:

<!-- tested by go/policy/example_test.go: ExampleCheck -->
```go
decision, err := policy.Check("nist-default", "ES256", policy.Verify, time.Date(2031, 6, 1, 0, 0, 0, 0, time.UTC))
if err != nil {
	log.Fatal(err)
}
fmt.Println(decision.Decision, decision.Until, decision.Quantum)
// Output: deprecated 2035-12-31 vulnerable
```

## Not in Go

The token exchange (`latticegate/exchange`), classical verification during
a migration (`latticegate-jose`'s `classical` feature), sessions, telemetry,
SLH-DSA, the ML-KEM APIs, custom policy profiles in TOML and token size
budgets are in the Rust crates and the npm package, not in Go. See
[parity](../docs/parity.md#go-the-same-behaviour-on-the-standard-library).

## Errors

Every error is a `*latticegate.Error` (possibly wrapped) with a stable
`Code`, a `Kind` and a message that says what to change. `latticegate.CodeOf(err)`
returns the code, and `Error.Docs()` the URL of its section in the
[error reference](../docs/errors.md#in-go).

## Development

```sh
cd go
gofmt -l . && go vet ./... && go test -race ./...
go test -run='^$' -fuzz=FuzzVerify -fuzztime=20s .     # also FuzzParseJWK; FuzzParse in ./internal/strictjson; FuzzBearerToken in ./middleware
python3 ../scripts/build-go-policy.py --check          # policy/profiles.json is the TOML profiles' copy
cd examples && go test -race ./...                     # chi, gin and echo
```

The middleware's tests run the npm package's adapter-kit cases
([vectors/adapter-cases](../vectors/README.md#adapter-cases)) against a
real `net/http` server, and `scripts/interop.sh` crosses tokens and JWKs
between Go, Rust and TypeScript in every direction.

## Licence

MIT or Apache-2.0, at your option.

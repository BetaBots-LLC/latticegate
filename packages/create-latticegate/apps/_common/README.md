# {{name}}

A {{framework}} app made by `npm create latticegate`. Its issuer signs post-quantum access tokens
(ML-DSA, FIPS 204) and publishes its public key at `/.well-known/jwks.json`; `GET /api/orders`
answers only a token from that issuer with the scope `orders:read`, with the token's subject.
Experimental and unaudited. **Not in 0.1.1:** it needs latticegate 0.2.0, which is not released yet.

```sh
{{commands}}
```

What each file does, and what changes before production: {{quickStart}}

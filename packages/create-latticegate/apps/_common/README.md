# {{name}}

A {{framework}} app made by `npm create latticegate`. Its issuer signs post-quantum access tokens
(ML-DSA, FIPS 204) and publishes its public key at `/.well-known/jwks.json`; `GET /api/orders`
answers only a token from that issuer with the scope `orders:read`, with the token's subject.
Experimental and unaudited.

```sh
{{commands}}
```

What each file does, and what changes before production: {{quickStart}}

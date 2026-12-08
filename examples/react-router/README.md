# react-router

A React Router app made by `npm create latticegate`. Its issuer signs post-quantum access tokens
(ML-DSA, FIPS 204) and publishes its public key at `/.well-known/jwks.json`; `GET /api/orders`
answers only a token from that issuer with the scope `orders:read`, with the token's subject.
Experimental and unaudited. **Not in 0.1.1:** it needs latticegate 0.2.0, which is not released yet.

```sh
npm install
npm create latticegate  # makes the development signing key in .latticegate/, if it is not there
npm test                # the route's test, with tokens from latticegate/testing
npm run dev             # serves http://localhost:5173; then, in another terminal:
curl -i http://localhost:5173/api/orders
# HTTP/1.1 401 ... {"error":"unauthorized","message":"Authentication required."}
curl -i -H "Authorization: Bearer $(npm run -s token)" http://localhost:5173/api/orders
# HTTP/1.1 200 ... {"user":"user-123"}
```

What each file does, and what changes before production: https://latticegate.dev/docs/start/react-router

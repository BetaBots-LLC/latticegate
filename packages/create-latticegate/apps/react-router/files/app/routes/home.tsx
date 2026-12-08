// Written by create-latticegate.
export default function Home() {
  return (
    <main>
      <h1>Post-quantum tokens with latticegate</h1>
      <p>
        <code>GET /api/orders</code> accepts only an ML-DSA access token from this app's issuer, which publishes its
        keys at <a href="/.well-known/jwks.json">/.well-known/jwks.json</a>.
      </p>
    </main>
  );
}

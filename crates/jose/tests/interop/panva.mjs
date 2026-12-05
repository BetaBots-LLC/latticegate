// Interoperability driver using panva/jose (pinned in package.json), which
// implements RFC 9964 on top of WebCrypto. Install with
// `npm ci --prefix tests/interop` (test-only; nothing ships with the crate).
//
//   node panva.mjs verify <file>    verifies JWTs made by latticegate
//   node panva.mjs sign             makes keys and JWTs for latticegate
import { readFileSync } from 'node:fs';
import { SignJWT, calculateJwkThumbprint, exportJWK, generateKeyPair, importJWK, jwtVerify } from 'jose';

const ALGS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];

async function verifyOne({ public_jwk: jwk, token, issuer, audience }) {
  const key = await importJWK(jwk, jwk.alg);
  let valid = false;
  let sub = null;
  try {
    const { payload } = await jwtVerify(token, key, { algorithms: [jwk.alg], issuer, audience });
    valid = true;
    sub = payload.sub ?? null;
  } catch {
    valid = false;
  }
  return { valid, sub, thumbprint: await calculateJwkThumbprint(jwk) };
}

async function signOne(alg) {
  const { publicKey, privateKey } = await generateKeyPair(alg, { extractable: true });
  const public_jwk = await exportJWK(publicKey);
  const private_jwk = await exportJWK(privateKey);
  const kid = await calculateJwkThumbprint(public_jwk);
  const token = await new SignJWT({ scope: 'interop' })
    .setProtectedHeader({ alg, kid, typ: 'JWT' })
    .setIssuer('https://panva.example')
    .setSubject(`panva-${alg}`)
    .setAudience('interop')
    .setIssuedAt()
    .setExpirationTime('10m')
    .sign(privateKey);
  return { alg, public_jwk, private_jwk, kid, token };
}

const [mode, file] = process.argv.slice(2);
if (mode === 'verify') {
  const cases = JSON.parse(readFileSync(file, 'utf8'));
  const results = [];
  for (const entry of cases) results.push(await verifyOne(entry));
  process.stdout.write(JSON.stringify(results));
} else if (mode === 'sign') {
  const results = [];
  for (const alg of ALGS) results.push(await signOne(alg));
  process.stdout.write(JSON.stringify(results));
} else {
  process.stderr.write('usage: panva.mjs verify <file> | sign\n');
  process.exit(2);
}

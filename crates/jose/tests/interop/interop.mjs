// Interoperability driver for tests/node_interop.rs. Uses only Node's
// built-in node:crypto and WebCrypto (OpenSSL underneath), an ML-DSA and
// JOSE implementation independent of latticegate.
//
//   node interop.mjs probe            exits 0 if this Node has ML-DSA
//   node interop.mjs verify <file>    verifies tokens made by latticegate
//   node interop.mjs sign             makes keys and tokens for latticegate
import { createHash, createPublicKey, generateKeyPairSync, sign, verify, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';

const ALGS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];
const b64u = (bytes) => Buffer.from(bytes).toString('base64url');

// RFC 7638 with the AKP member set of RFC 9964, Section 6, written here
// independently of the Rust code: {"alg","kty","pub"} in that order.
const thumbprint = (jwk) =>
  b64u(createHash('sha256').update(JSON.stringify({ alg: jwk.alg, kty: jwk.kty, pub: jwk.pub })).digest());

async function verifyToken({ public_jwk: jwk, token }) {
  const [header64, payload64, signature64] = token.split('.');
  const header = JSON.parse(Buffer.from(header64, 'base64url'));
  const payload = JSON.parse(Buffer.from(payload64, 'base64url'));
  const input = Buffer.from(`${header64}.${payload64}`);
  const signature = Buffer.from(signature64, 'base64url');
  // node:crypto, importing the AKP JWK.
  const key = createPublicKey({ key: jwk, format: 'jwk' });
  const viaNode = header.alg === jwk.alg && verify(null, input, key, signature);
  // WebCrypto, importing the same JWK.
  const cryptoKey = await webcrypto.subtle.importKey('jwk', jwk, { name: jwk.alg }, false, ['verify']);
  const viaWebCrypto = await webcrypto.subtle.verify({ name: jwk.alg }, cryptoKey, signature, input);
  return {
    node: viaNode,
    webcrypto: viaWebCrypto,
    thumbprint_matches_kid: thumbprint(jwk) === header.kid,
    sub: payload.sub ?? null,
  };
}

function makeToken(alg) {
  const { publicKey, privateKey } = generateKeyPairSync(alg.toLowerCase());
  const public_jwk = publicKey.export({ format: 'jwk' });
  const private_jwk = privateKey.export({ format: 'jwk' });
  const kid = thumbprint(public_jwk);
  const now = Math.floor(Date.now() / 1000);
  const header = { alg, kid, typ: 'JWT' };
  const claims = { iss: 'https://node.example', sub: `node-${alg}`, aud: 'interop', iat: now, exp: now + 600 };
  const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(claims))}`;
  const signature = sign(null, Buffer.from(input), privateKey);
  return { alg, public_jwk, private_jwk, kid, token: `${input}.${b64u(signature)}` };
}

const [mode, file] = process.argv.slice(2);
if (mode === 'probe') {
  for (const alg of ALGS) generateKeyPairSync(alg.toLowerCase());
  await webcrypto.subtle.generateKey({ name: 'ML-DSA-44' }, false, ['sign', 'verify']);
  process.stdout.write(`${process.version} OpenSSL ${process.versions.openssl}\n`);
} else if (mode === 'verify') {
  const cases = JSON.parse(readFileSync(file, 'utf8'));
  const results = [];
  for (const entry of cases) results.push(await verifyToken(entry));
  process.stdout.write(JSON.stringify(results));
} else if (mode === 'sign') {
  process.stdout.write(JSON.stringify(ALGS.map(makeToken)));
} else {
  process.stderr.write('usage: interop.mjs probe | verify <file> | sign\n');
  process.exit(2);
}

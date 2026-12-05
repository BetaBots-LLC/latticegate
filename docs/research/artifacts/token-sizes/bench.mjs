import crypto from 'node:crypto';
const b64u = b => Buffer.from(b).toString('base64url');
const payload = {
  iss: 'https://login.example.com', sub: '248289761001', aud: 'client-app-12345',
  exp: 1796500000, iat: 1796496400, nbf: 1796496400, jti: crypto.randomUUID(),
  scope: 'openid profile email api:read api:write', sid: crypto.randomUUID(),
  email: 'jane.doe@example.com', name: 'Jane Doe', auth_time: 1796496000, azp: 'client-app-12345'
};
const algs = [
  ['HS256', null], ['RS256', ['rsa', {modulusLength: 2048}]], ['ES256', ['ec', {namedCurve: 'P-256'}]],
  ['Ed25519', ['ed25519', {}]], ['ML-DSA-44', ['ml-dsa-44', {}]], ['ML-DSA-65', ['ml-dsa-65', {}]], ['ML-DSA-87', ['ml-dsa-87', {}]],
];
const N = Number(process.argv[2] || 2000);
const rows = [];
for (const [alg, kp] of algs) {
  const header = { alg, typ: 'JWT', kid: 'k-2026-12-04-01' };
  const input = b64u(JSON.stringify(header)) + '.' + b64u(JSON.stringify(payload));
  let sign, verify, pubLen = 0, jwkLen = 0;
  if (alg === 'HS256') {
    const key = crypto.randomBytes(32);
    sign = () => crypto.createHmac('sha256', key).update(input).digest();
    verify = s => crypto.timingSafeEqual(crypto.createHmac('sha256', key).update(input).digest(), s);
  } else {
    const { publicKey, privateKey } = crypto.generateKeyPairSync(kp[0], kp[1]);
    const jwk = publicKey.export({ format: 'jwk' });
    jwkLen = JSON.stringify({ ...jwk, kid: header.kid, alg, use: 'sig' }).length;
    const hash = (alg === 'RS256' || alg === 'ES256') ? 'sha256' : null;
    const opts = alg === 'ES256' ? { key: privateKey, dsaEncoding: 'ieee-p1363' } : privateKey;
    const vopts = alg === 'ES256' ? { key: publicKey, dsaEncoding: 'ieee-p1363' } : publicKey;
    sign = () => crypto.sign(hash, Buffer.from(input), opts);
    verify = s => crypto.verify(hash, Buffer.from(input), vopts, s);
  }
  const sig = sign();
  if (!verify(sig)) throw new Error('verify failed ' + alg);
  let t = process.hrtime.bigint();
  for (let i = 0; i < N; i++) sign();
  const signUs = Number(process.hrtime.bigint() - t) / N / 1000;
  t = process.hrtime.bigint();
  for (let i = 0; i < N; i++) verify(sig);
  const verUs = Number(process.hrtime.bigint() - t) / N / 1000;
  const jwt = input + '.' + b64u(sig);
  rows.push({ alg, sigBytes: sig.length, sigB64u: b64u(sig).length, jwtBytes: jwt.length, bearerHeader: ('Authorization: Bearer ' + jwt).length, jwkJsonBytes: jwkLen, signUs: signUs.toFixed(1), verifyUs: verUs.toFixed(1) });
}
console.log('node', process.version, 'openssl', process.versions.openssl, 'arch', process.arch, 'N', N);
console.table(rows);

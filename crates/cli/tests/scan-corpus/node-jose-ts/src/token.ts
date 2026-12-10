import { SignJWT, jwtVerify, importPKCS8, importSPKI, createRemoteJWKSet } from 'jose';

const JWKS = createRemoteJWKSet(new URL('https://id.example.com/.well-known/jwks.json'));

export async function signer(pem: string) {
  const key = await importPKCS8(pem, 'ES256');
  return (claims: Record<string, unknown>) =>
    new SignJWT(claims)
      .setProtectedHeader({ alg: 'ES256', typ: 'at+jwt' })
      .setExpirationTime('5m')
      .sign(key);
}

export async function partnerKey(spki: string) {
  // Partners still send RS256; see docs/partners.md.
  return importSPKI(spki, 'RS256');
}

export async function verify(token: string) {
  const { payload } = await jwtVerify(token, JWKS, {
    issuer: 'https://id.example.com',
    algorithms: ['ES256', 'PS256'],
  });
  return payload;
}

export const fallbackAlg: string = 'RS384';
const label = `uses ${'RS512'} for nothing`;
export const message = 'Accepting RS256 tokens is deprecated';

import { createIssuer } from 'latticegate/issuer';
import { jwtVerify } from 'jose';

// Migrated from RS256 in 2026: every token is ML-DSA now.
export const issuer = await createIssuer({
  issuer: 'https://id.example.com',
  algorithm: 'ML-DSA-65',
});

export const verifyOptions = {
  algorithms: ['ML-DSA-65', 'ML-DSA-44'],
  audience: 'orders-api',
};

export async function verify(token: string, key: CryptoKey) {
  return jwtVerify(token, key, { algorithms: ['ML-DSA-65'] });
}

// Sessions are opaque references protected with HMAC, not tokens.
export const session = { algorithm: 'HS256', cookie: 'sid' };
export const composite = { alg: 'ML-DSA-65-ES256' };

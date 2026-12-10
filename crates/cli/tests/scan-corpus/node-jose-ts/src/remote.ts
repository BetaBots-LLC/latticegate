import * as jose from 'jose';
import { jwtVerify } from 'jose';

const JWKS = jose.createRemoteJWKSet(new URL('https://id.example.com/.well-known/jwks.json'));

export const any = (token: string) => jwtVerify(token, JWKS);
export const issuerOnly = (token: string) => jose.jwtVerify(token, JWKS, { issuer: 'https://id.example.com' });
export const pinned = (token: string) => jwtVerify(token, JWKS, { algorithms: ['ML-DSA-65'] });
export const passedOn = (token: string, options: jose.JWTVerifyOptions) => jwtVerify(token, JWKS, options);

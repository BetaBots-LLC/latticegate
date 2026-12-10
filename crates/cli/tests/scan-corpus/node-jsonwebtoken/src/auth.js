'use strict';
// Signs and verifies session tokens.
const fs = require('node:fs');
const jwt = require('jsonwebtoken');

const privateKey = fs.readFileSync(process.env.JWT_PRIVATE_KEY_FILE);
const publicKey = fs.readFileSync(process.env.JWT_PUBLIC_KEY_FILE);

// TODO: move from RS256 to ML-DSA-65 once every client can verify it.
const ALGORITHM = 'RS256';

function issue(claims) {
  return jwt.sign(claims, privateKey, { algorithm: 'RS256', expiresIn: '10m' });
}

function check(token) {
  return jwt.verify(token, publicKey, {
    algorithms: ['RS256', 'ES256'],
    audience: 'orders-api',
  });
}

/* A legacy option set that nothing calls:
   jwt.sign(claims, key, { algorithm: 'PS512' }) */
const legacyOptions = { algorithm: 'ES384', issuer: 'https://id.example.com' };

module.exports = { issue, check, ALGORITHM, legacyOptions };

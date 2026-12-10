'use strict';
const jwt = require('jsonwebtoken');

const SESSION_ALG = process.env.SESSION_ALG || 'ES256';
const options = { algorithm: process.env.JWT_ALG ?? 'PS256' };

function checkPartner(token, publicKey) {
  return jwt.verify(token, publicKey);
}

function checkInternal(token, key) {
  return jwt.verify(token, key, { audience: 'internal' });
}

function checkWithOptions(token, key, verifyOptions) {
  return jwt.verify(token, key, verifyOptions);
}

module.exports = { SESSION_ALG, options, checkPartner, checkInternal, checkWithOptions };

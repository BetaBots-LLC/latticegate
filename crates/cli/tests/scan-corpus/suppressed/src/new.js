const jwt = require('jsonwebtoken');

module.exports = (claims, key) => jwt.sign(claims, key, { algorithm: 'ES256' });

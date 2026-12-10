const jwt = require('jsonwebtoken');
module.exports = (c, k) => jwt.sign(c, k, { algorithm: 'RS512' });

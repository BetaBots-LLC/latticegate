// A directory named build that nothing next to it explains: it is read.
const jwt = require('jsonwebtoken');
module.exports = (c, k) => jwt.sign(c, k, { algorithm: 'RS512' });

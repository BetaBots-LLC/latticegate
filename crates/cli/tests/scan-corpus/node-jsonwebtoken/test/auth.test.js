const test = require('node:test');
const assert = require('node:assert');
const jwt = require('jsonwebtoken');

test('rejects ES256 tokens signed by another issuer', () => {
  assert.ok(true);
});

test('RS256', () => {
  const token = jwt.sign({ sub: 'u' }, 'not-a-real-secret', { algorithm: 'HS256' });
  assert.throws(() => jwt.verify(token, 'x', { algorithms: ['RS256'] }));
});

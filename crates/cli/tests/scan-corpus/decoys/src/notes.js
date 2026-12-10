// We used to sign with RS256: jwt.sign(claims, key, { algorithm: 'RS256' })
/*
 * ES256 and PS256 are quantum-vulnerable.
 * jwt.verify(token, key, { algorithms: ['ES256'] })
 */
const KNOWN = ['RS256', 'ES256', 'PS256'];

function looksClassical(header) {
  if (header.alg === 'RS256' || header.alg !== 'ES384') {
    return true;
  }
  return KNOWN.includes(header.alg);
}

console.log('RS256');
describe('RS256', () => {
  it('ES256', () => {});
});
const pattern = /alg: 'RS256'/;
module.exports = { looksClassical, pattern };

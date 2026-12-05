import crypto from 'node:crypto';
const b64u = b => Buffer.from(b).toString('base64url');
const out=[];
for (const [alg,type,opts] of [['ES256','ec',{namedCurve:'P-256'}],['Ed25519','ed25519',{}],['ML-DSA-44','ml-dsa-44',{}],['ML-DSA-65','ml-dsa-65',{}],['ML-DSA-87','ml-dsa-87',{}]]) {
  const {publicKey, privateKey} = crypto.generateKeyPairSync(type, opts);
  const jwk = publicKey.export({format:'jwk'});
  const h = {typ:'dpop+jwt', alg, jwk};
  const p = {jti: crypto.randomUUID(), htm:'POST', htu:'https://api.example.com/v1/resource', iat: 1796496400, ath: b64u(crypto.randomBytes(32))};
  const input = b64u(JSON.stringify(h))+'.'+b64u(JSON.stringify(p));
  const hash = alg==='ES256'?'sha256':null;
  const sig = crypto.sign(hash, Buffer.from(input), alg==='ES256'?{key:privateKey,dsaEncoding:'ieee-p1363'}:privateKey);
  const dpop = input+'.'+b64u(sig);
  // JWKS with 3 keys (current, next, previous)
  const jwks = JSON.stringify({keys:[0,1,2].map(i=>({...jwk,kid:'k'+i,use:'sig',alg}))});
  out.push({alg, dpopHeaderBytes: ('DPoP: '+dpop).length, jwks3KeysBytes: jwks.length});
}
// composite estimate: ML-DSA-44 + ES256 signature concatenated
const comp = 2420+64; out.push({alg:'ML-DSA-44-ES256 (sig only, est.)', dpopHeaderBytes: Math.ceil(comp*4/3), jwks3KeysBytes: '-'});
const comp2 = 3309+64; out.push({alg:'ML-DSA-65-ES256 (sig only, est.)', dpopHeaderBytes: Math.ceil(comp2*4/3), jwks3KeysBytes: '-'});
console.table(out);

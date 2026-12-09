// Cross-checks latticegate-mlkem, latticegate-mldsa and latticegate-slhdsa
// against Node.js `node:crypto` (OpenSSL's ML-KEM, ML-DSA and SLH-DSA) by
// exchanging JSON case files with the Rust harness in ../src/exchange.rs.
//
//   node interop.mjs check CASES.json RESULTS.json         recompute latticegate's cases with Node
//   node interop.mjs emit CASES.json [N [SLH_F SLH_S]]     write N Node-computed ML-KEM and ML-DSA
//                                                          cases per parameter set, and SLH_F (SLH_S)
//                                                          SLH-DSA cases per "f" ("s") parameter set
//
// What node:crypto cannot express, and is therefore reported as not
// supported: deterministic (derandomized) ML-KEM encapsulation, deterministic
// or injected-randomness ML-DSA and SLH-DSA signing, HashML-DSA, HashSLH-DSA
// and external mu. ML-KEM and ML-DSA keys are imported and exported as seeds
// ('raw-seed') and raw public keys ('raw-public'); Node has no expanded
// private-key format for these types. SLH-DSA keys have no seed format in
// Node; they travel as the 4n-byte private key, which Node exports
// ('raw-private') and imports here as PKCS#8, and the public key, imported as
// SPKI, both DER-encoded by this script with the RFC 9909 OIDs.
// Node imports any 4n bytes as an SLH-DSA private key without the PK.root
// check of FIPS 205, Section 3.1, so its verdict on a private key is whether a
// signature made with it verifies under the key's own public part.
//
// No dependencies beyond the Node.js standard library. Exit status: 0 when
// every check agreed, 1 on any disagreement, 2 on a usage or I/O error.

import crypto from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import os from 'node:os';

// SLH-DSA signs for up to a second; asynchronous signing runs on libuv's
// thread pool, which has 4 threads unless this is set before its first use.
process.env.UV_THREADPOOL_SIZE ??= String(Math.min(64, os.availableParallelism()));

const CASES_FORMAT = 'latticegate-interop-cases/v1';
const RESULTS_FORMAT = 'latticegate-interop-results/v1';
const IMPLEMENTATION = `Node.js ${process.version} node:crypto (OpenSSL ${process.versions.openssl})`;

const OP = {
  keygenEk: 'keygen(seed): encapsulation key',
  encapsDet: 'encaps(ek, m) deterministic: ciphertext and K',
  decapsValid: 'decaps of a valid ciphertext',
  decapsForeign: "decaps of the other side's random encapsulation",
  decapsRandom: 'decaps of a random ciphertext (implicit rejection)',
  decapsFlipped: 'decaps of a bit-flipped ciphertext (implicit rejection)',
  ekVerdict: 'encapsulation-key check verdict (mutated keys)',
  keygenPk: 'keygen(seed): public key',
  signDetEmpty: 'sign deterministic, empty context',
  signDetCtx: 'sign deterministic, 1-255 byte context',
  verifyOurs: 'verifies latticegate signatures',
  verdictSig: 'verify verdict, mutated signature',
  verdictPk: 'verify verdict, mutated public key',
};

// SLH-DSA rows; they must equal those of ../src/slhdsa.rs (module op).
const SLH_OP = {
  skImport: 'private-key check verdict (valid and mutated 4n-byte keys)',
  signDetEmpty: 'sign deterministic, empty context',
  signDetCtx: 'sign deterministic, 1-255 byte context',
  signHedged: 'sign hedged with injected addrnd',
  verifyOurs: 'verifies latticegate signatures',
  verdictSig: 'verify verdict, mutated signature (R, FORS, HT, last byte, truncated, extended)',
  verdictInput: 'verify verdict, wrong message, context, key or mode',
  prehashSign: 'HashSLH-DSA sign (deterministic or injected addrnd)',
  prehashVerify: 'HashSLH-DSA verify, both directions',
  keyConsistent: "signs with latticegate's private key; verifies under its public key",
  derEncoding: 'SPKI and PKCS#8 DER of its keys = RFC 9909 encoding',
};

// FIPS 205, Table 2 (signature layout R (n) || FORS (k (1 + a) n) ||
// HT (d (2n + 3 + h') n)), and the last arc of the RFC 9909 OID
// 2.16.840.1.101.3.4.3.x.
const SLH = {
  'SLH-DSA-SHAKE-128s': { type: 'slh-dsa-shake-128s', oid: 26, n: 16, k: 14, a: 12, d: 7, h: 9, slow: true },
  'SLH-DSA-SHAKE-128f': { type: 'slh-dsa-shake-128f', oid: 27, n: 16, k: 33, a: 6, d: 22, h: 3, slow: false },
  'SLH-DSA-SHAKE-192s': { type: 'slh-dsa-shake-192s', oid: 28, n: 24, k: 17, a: 14, d: 7, h: 9, slow: true },
  'SLH-DSA-SHAKE-192f': { type: 'slh-dsa-shake-192f', oid: 29, n: 24, k: 33, a: 8, d: 22, h: 3, slow: false },
  'SLH-DSA-SHAKE-256s': { type: 'slh-dsa-shake-256s', oid: 30, n: 32, k: 22, a: 14, d: 8, h: 8, slow: true },
  'SLH-DSA-SHAKE-256f': { type: 'slh-dsa-shake-256f', oid: 31, n: 32, k: 35, a: 9, d: 17, h: 4, slow: false },
};
const forsLen = (p) => p.k * (1 + p.a) * p.n;
const htLen = (p) => p.d * (2 * p.n + 3 + p.h) * p.n;
const sigLen = (p) => p.n + forsLen(p) + htLen(p);

const KEM = { 'ML-KEM-512': ['ml-kem-512', 768, 2], 'ML-KEM-768': ['ml-kem-768', 1088, 3], 'ML-KEM-1024': ['ml-kem-1024', 1568, 4] };
const DSA = { 'ML-DSA-44': 'ml-dsa-44', 'ML-DSA-65': 'ml-dsa-65', 'ML-DSA-87': 'ml-dsa-87' };

// ---------------------------------------------------------------- report

class Report {
  constructor() {
    this.format = RESULTS_FORMAT;
    this.rows = [];
  }
  row(operation, parameterSet) {
    let row = this.rows.find((r) => r.operation === operation && r.parameter_set === parameterSet);
    if (!row) {
      row = { implementation: IMPLEMENTATION, operation, parameter_set: parameterSet, agreed: 0, documented: 0, disagreed: 0, unsupported: null, note: null, failures: [] };
      this.rows.push(row);
    }
    return row;
  }
  check(operation, parameterSet, ok, describe) {
    const row = this.row(operation, parameterSet);
    if (ok) {
      row.agreed += 1;
    } else {
      row.disagreed += 1;
      if (row.failures.length < 10) row.failures.push(describe());
    }
  }
  unsupported(operation, parameterSet, reason) {
    this.row(operation, parameterSet).unsupported = reason;
  }
  note(operation, parameterSet, note) {
    this.row(operation, parameterSet).note = note;
  }
  merge(other) {
    for (const incoming of other.rows) {
      const row = this.row(incoming.operation, incoming.parameter_set);
      row.agreed += incoming.agreed;
      row.disagreed += incoming.disagreed;
      row.unsupported = incoming.unsupported ?? row.unsupported;
      row.note = incoming.note ?? row.note;
      for (const failure of incoming.failures) if (row.failures.length < 10) row.failures.push(failure);
    }
  }
  toJSON() {
    return { format: this.format, rows: this.rows };
  }
}

// ---------------------------------------------------------------- helpers

const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (field, s) => {
  if (typeof s !== 'string' || !/^([0-9a-f]{2})*$/.test(s)) throw new Error(`${field}: not lowercase hex`);
  return Buffer.from(s, 'hex');
};
const attempt = (f) => {
  try {
    return { ok: true, value: f() };
  } catch (error) {
    return { ok: false, error };
  }
};
const randomInt = (n) => crypto.randomInt(n);

const kemPrivate = (type, seed) => crypto.createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: type });
const kemPublic = (type, raw) => crypto.createPublicKey({ key: raw, format: 'raw-public', asymmetricKeyType: type });
const rawPublic = (key) => crypto.createPublicKey(key).export({ format: 'raw-public' });
// The verdict on an encapsulation key: imported and usable for encapsulation.
const ekAccepted = (type, raw) => attempt(() => crypto.encapsulate(kemPublic(type, raw))).ok;
const verify = (publicKey, msg, ctx, sig) =>
  attempt(() => crypto.verify(null, msg, ctx.length > 0 ? { key: publicKey, context: ctx } : { key: publicKey }, sig)).value === true;
const signAsync = (privateKey, msg, ctx) =>
  new Promise((resolve, reject) =>
    crypto.sign(null, msg, ctx.length > 0 ? { key: privateKey, context: ctx } : { key: privateKey }, (error, sig) =>
      error ? reject(error) : resolve(sig)));
const okWord = (accepts) => (accepts ? 'accepts' : 'rejects');

// ------------------------------------------------------- SLH-DSA encodings

// DER: a definite length, short or long form.
const derLength = (len) => (len < 0x80 ? [len] : len < 0x100 ? [0x81, len] : [0x82, len >> 8, len & 0xff]);
const der = (tag, body) => Buffer.concat([Buffer.from([tag, ...derLength(body.length)]), body]);
// AlgorithmIdentifier { id-slh-dsa-shake-* } with absent parameters (RFC 9909).
const slhAlgorithm = (oid) => der(0x30, Buffer.from([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, oid]));
// SubjectPublicKeyInfo: the BIT STRING holds PK.seed || PK.root.
const slhSpki = (oid, pk) => der(0x30, Buffer.concat([slhAlgorithm(oid), der(0x03, Buffer.concat([Buffer.from([0]), pk]))]));
// OneAsymmetricKey v0: the privateKey OCTET STRING holds the raw 4n bytes.
const slhPkcs8 = (oid, sk) => der(0x30, Buffer.concat([Buffer.from([0x02, 0x01, 0x00]), slhAlgorithm(oid), der(0x04, sk)]));
const slhPublic = (p, pk) => crypto.createPublicKey({ key: slhSpki(p.oid, pk), format: 'der', type: 'spki' });
const slhPrivate = (p, sk) => crypto.createPrivateKey({ key: slhPkcs8(p.oid, sk), format: 'der', type: 'pkcs8' });
const slhVerify = (p, pk, msg, ctx, sig) => {
  const key = attempt(() => slhPublic(p, pk));
  return key.ok && verify(key.value, msg, ctx, sig);
};
// Node's verdict on a 4n-byte private key: it imports any 4n bytes, so the
// verdict is whether a signature made with the key verifies under the key's
// own public part (false exactly when PK.root does not match).
async function slhConsistent(p, sk) {
  try {
    const key = slhPrivate(p, sk);
    const empty = Buffer.alloc(0);
    return verify(crypto.createPublicKey(key), empty, empty, await signAsync(key, empty, empty));
  } catch {
    return false;
  }
}

// A mutation of (pk, msg, ctx, sig) in the format of Mutation in
// ../src/slhdsa.rs, applied in the same order.
const mutationRow = (m) => (m.msg != null || m.ctx != null || m.pk != null ? SLH_OP.verdictInput : SLH_OP.verdictSig);
function describeMutation(m) {
  const parts = [m.kind];
  if (m.flip_byte != null && m.flip_mask != null) parts.push(`signature byte ${m.flip_byte} ^= 0x${m.flip_mask.toString(16).padStart(2, '0')}`);
  if (m.truncate != null) parts.push(`signature truncated to ${m.truncate} bytes`);
  if (m.append != null) parts.push(`signature extended by ${m.append}`);
  for (const name of ['msg', 'ctx', 'pk']) if (m[name] != null) parts.push(`${name} ${m[name]}`);
  return parts.join(', ');
}
function applyMutation(m, pk, msg, ctx, sig) {
  const out = {
    pk: m.pk != null ? unhex('mutation pk', m.pk) : Buffer.from(pk),
    msg: m.msg != null ? unhex('mutation msg', m.msg) : Buffer.from(msg),
    ctx: m.ctx != null ? unhex('mutation ctx', m.ctx) : Buffer.from(ctx),
    sig: Buffer.from(sig),
  };
  if (m.flip_byte != null || m.flip_mask != null) {
    if (!Number.isSafeInteger(m.flip_byte) || !Number.isInteger(m.flip_mask) || m.flip_mask < 1 || m.flip_mask > 255) {
      throw new Error('flip_byte needs a non-zero flip_mask and the reverse');
    }
    if (m.flip_byte < 0 || m.flip_byte >= out.sig.length) throw new Error(`flip_byte ${m.flip_byte} is beyond the ${out.sig.length}-byte signature`);
    out.sig[m.flip_byte] ^= m.flip_mask;
  }
  if (m.truncate != null) {
    if (!Number.isSafeInteger(m.truncate) || m.truncate < 0 || m.truncate >= out.sig.length) {
      throw new Error(`truncate ${m.truncate} does not shorten the ${out.sig.length}-byte signature`);
    }
    out.sig = out.sig.subarray(0, m.truncate);
  }
  if (m.append != null) {
    const extra = unhex('mutation append', m.append);
    if (extra.length === 0) throw new Error('append is empty');
    out.sig = Buffer.concat([out.sig, extra]);
  }
  if (out.pk.equals(pk) && out.msg.equals(msg) && out.ctx.equals(ctx) && out.sig.equals(sig)) {
    throw new Error(`mutation ${JSON.stringify(m.kind)} changes nothing`);
  }
  return out;
}

// ------------------------------------------------------------------ check

async function checkFile(file, inputName) {
  const report = new Report();
  for (const set of file.mlkem ?? []) {
    const ps = set.parameter_set;
    const kem = KEM[ps];
    if (!kem) {
      report.check('unknown parameter set', ps, false, () => `${inputName}: unknown ML-KEM parameter set`);
      continue;
    }
    const [type] = kem;
    report.unsupported(OP.encapsDet, ps, 'node:crypto has no derandomized (deterministic) encapsulation');
    for (const c of set.cases) {
      const at = (what) => `${inputName} ${ps} case ${c.case}: ${what}`;
      const priv = attempt(() => kemPrivate(type, unhex('seed', c.seed)));
      if (!priv.ok) {
        report.check(OP.keygenEk, ps, false, () => at(`Node rejects the seed: ${priv.error.message}`));
        continue;
      }
      if (c.ek != null) {
        const ek = hex(rawPublic(priv.value));
        report.check(OP.keygenEk, ps, ek === c.ek, () => at(`Node ek ${ek}`));
      }
      for (const [op, ct, ss] of [
        [OP.decapsValid, c.det_ct, c.det_ss],
        [OP.decapsForeign, c.enc_ct, c.enc_ss],
        [OP.decapsRandom, c.random_ct, c.random_ss],
        [OP.decapsFlipped, c.flipped_ct, c.flipped_ss],
      ]) {
        if (ct == null || ss == null) continue;
        const out = attempt(() => hex(crypto.decapsulate(priv.value, unhex('ciphertext', ct))));
        report.check(op, ps, out.ok && out.value === ss, () => at(`Node decapsulates ${ct} to ${out.value ?? out.error.message}`));
      }
      if (c.mutated_ek != null && c.mutated_ek_valid != null) {
        const raw = attempt(() => unhex('mutated_ek', c.mutated_ek));
        const accepted = raw.ok && ekAccepted(type, raw.value);
        report.check(OP.ekVerdict, ps, raw.ok && accepted === c.mutated_ek_valid, () =>
          at(`Node ${accepted ? 'accepts' : 'rejects'}, producer ${c.mutated_ek_valid ? 'accepts' : 'rejects'} ek ${c.mutated_ek}`));
      }
    }
  }
  for (const set of file.mldsa ?? []) {
    const ps = set.parameter_set;
    const type = DSA[ps];
    if (!type) {
      report.check('unknown parameter set', ps, false, () => `${inputName}: unknown ML-DSA parameter set`);
      continue;
    }
    report.unsupported(OP.signDetEmpty, ps, 'node:crypto signs ML-DSA only hedged, with its own randomness');
    report.unsupported(OP.signDetCtx, ps, 'node:crypto signs ML-DSA only hedged, with its own randomness');
    for (const c of set.cases) {
      const at = (what) => `${inputName} ${ps} case ${c.case}: ${what}`;
      const parsed = attempt(() => ({
        priv: crypto.createPrivateKey({ key: unhex('seed', c.seed), format: 'raw-seed', asymmetricKeyType: type }),
        msg: unhex('msg', c.msg),
        ctx: unhex('ctx', c.ctx),
      }));
      if (!parsed.ok) {
        report.check(OP.keygenPk, ps, false, () => at(parsed.error.message));
        continue;
      }
      const { priv, msg, ctx } = parsed.value;
      const pub = crypto.createPublicKey(priv);
      if (c.pk != null) {
        const pk = hex(pub.export({ format: 'raw-public' }));
        report.check(OP.keygenPk, ps, pk === c.pk, () => at(`Node pk ${pk}`));
      }
      if (c.sig == null) continue;
      const sig = attempt(() => unhex('sig', c.sig));
      report.check(OP.verifyOurs, ps, sig.ok && verify(pub, msg, ctx, sig.value), () => at('Node rejects the signature'));
      if (c.mutated_sig != null && c.mutated_sig_valid != null) {
        const bad = attempt(() => unhex('mutated_sig', c.mutated_sig));
        const accepted = bad.ok && verify(pub, msg, ctx, bad.value);
        report.check(OP.verdictSig, ps, bad.ok && accepted === c.mutated_sig_valid, () =>
          at(`Node ${accepted ? 'accepts' : 'rejects'}, producer ${c.mutated_sig_valid ? 'accepts' : 'rejects'} signature ${c.mutated_sig}`));
      }
      if (c.mutated_pk != null && c.mutated_pk_valid != null && sig.ok) {
        const key = attempt(() => crypto.createPublicKey({ key: unhex('mutated_pk', c.mutated_pk), format: 'raw-public', asymmetricKeyType: type }));
        const accepted = key.ok && verify(key.value, msg, ctx, sig.value);
        report.check(OP.verdictPk, ps, accepted === c.mutated_pk_valid, () =>
          at(`Node ${accepted ? 'accepts' : 'rejects'}, producer ${c.mutated_pk_valid ? 'accepts' : 'rejects'} public key ${c.mutated_pk}`));
      }
    }
  }
  // SLH-DSA: every case on its own report, merged in file order.
  const slhJobs = [];
  for (const set of file.slhdsa ?? []) {
    const ps = set.parameter_set;
    const p = SLH[ps];
    if (!p) {
      report.check('unknown parameter set', ps, false, () => `${inputName}: unknown SLH-DSA parameter set; Node is checked on the six SHAKE sets`);
      continue;
    }
    for (const reason of [
      [SLH_OP.signDetEmpty, 'node:crypto signs SLH-DSA only hedged, with its own randomness'],
      [SLH_OP.signDetCtx, 'node:crypto signs SLH-DSA only hedged, with its own randomness'],
      [SLH_OP.signHedged, 'node:crypto takes no injected addrnd'],
      [SLH_OP.prehashSign, 'node:crypto has no HashSLH-DSA'],
      [SLH_OP.prehashVerify, 'node:crypto has no HashSLH-DSA'],
    ]) {
      report.unsupported(reason[0], ps, reason[1]);
    }
    report.note(SLH_OP.skImport, ps, "Node imports any 4n bytes as a private key (no PK.root check, FIPS 205 Section 3.1); its verdict is whether a signature made with the key verifies under the key's own public part");
    for (const c of set.cases) slhJobs.push(checkSlhCase(ps, p, c, inputName));
  }
  for (const caseReport of await Promise.all(slhJobs)) report.merge(caseReport);
  return report;
}

async function checkSlhCase(ps, p, c, inputName) {
  const report = new Report();
  const at = (what) => `${inputName} ${ps} case ${c.case}: ${what}`;
  const parsed = attempt(() => ({
    msg: unhex('msg', c.msg),
    ctx: unhex('ctx', c.ctx),
    pk: unhex('pk', c.pk),
    sk: c.sk == null ? null : unhex('sk', c.sk),
    sig: c.sig == null ? null : unhex('sig', c.sig),
  }));
  if (!parsed.ok) {
    report.check(SLH_OP.verifyOurs, ps, false, () => at(parsed.error.message));
    return report;
  }
  const { msg, ctx, pk, sk, sig } = parsed.value;
  const pub = attempt(() => slhPublic(p, pk));
  if (!pub.ok) {
    report.check(SLH_OP.verifyOurs, ps, false, () => at(`Node rejects the SPKI public key: ${pub.error.message}`));
    return report;
  }
  if (sk != null) {
    // OpenSSL's own DER export of the raw keys equals the encoding above.
    const encoded = attempt(() =>
      crypto.createPublicKey({ key: pk, format: 'raw-public', asymmetricKeyType: p.type }).export({ format: 'der', type: 'spki' }).equals(slhSpki(p.oid, pk)) &&
      crypto.createPrivateKey({ key: sk, format: 'raw-private', asymmetricKeyType: p.type }).export({ format: 'der', type: 'pkcs8' }).equals(slhPkcs8(p.oid, sk)));
    report.check(SLH_OP.derEncoding, ps, encoded.ok && encoded.value, () => at(`Node's DER differs from RFC 9909 (${encoded.error?.message ?? 'different bytes'})`));
    // Node signs with latticegate's private key (PKCS#8); the signature
    // verifies under latticegate's public key (SPKI) only if PK.root is the
    // root that SK.seed and PK.seed generate.
    let consistent = false;
    try {
      consistent = verify(pub.value, msg, ctx, await signAsync(slhPrivate(p, sk), msg, ctx));
    } catch {}
    report.check(SLH_OP.keyConsistent, ps, consistent, () => at("Node's signature with the private key does not verify under the public key"));
  }
  for (const [name, signature] of [['sig', sig], ['hedged_sig', c.hedged_sig]]) {
    if (signature == null) continue;
    const bytes = attempt(() => (typeof signature === 'string' ? unhex(name, signature) : signature));
    report.check(SLH_OP.verifyOurs, ps, bytes.ok && verify(pub.value, msg, ctx, bytes.value), () => at(`Node rejects ${name}`));
  }
  if ((c.mutated ?? []).length > 0 && sig == null) {
    report.check(SLH_OP.verdictSig, ps, false, () => at('mutations without the signature they edit; add sig'));
  } else {
    for (const m of c.mutated ?? []) {
      const row = mutationRow(m);
      const applied = attempt(() => applyMutation(m, pk, msg, ctx, sig));
      if (!applied.ok || typeof m.valid !== 'boolean') {
        report.check(row, ps, false, () => at(`malformed mutation ${describeMutation(m)}: ${applied.error?.message ?? 'no verdict (valid)'}`));
        continue;
      }
      const a = applied.value;
      const accepted = slhVerify(p, a.pk, a.msg, a.ctx, a.sig);
      report.check(row, ps, accepted === m.valid, () => at(`${describeMutation(m)}: Node ${okWord(accepted)} / producer ${okWord(m.valid)}`));
    }
  }
  if (c.mutated_sk != null && c.mutated_sk_valid != null) {
    const bad = attempt(() => unhex('mutated_sk', c.mutated_sk));
    const consistent = bad.ok && (await slhConsistent(p, bad.value));
    report.check(SLH_OP.skImport, ps, bad.ok && consistent === c.mutated_sk_valid, () =>
      at(`Node's signature with private key ${c.mutated_sk} ${consistent ? 'verifies' : 'does not verify'}; producer ${okWord(c.mutated_sk_valid)} the key`));
  }
  return report;
}

// ------------------------------------------------------------------- emit

function flipBit(buffer) {
  const out = Buffer.from(buffer);
  const bit = randomInt(out.length * 8);
  out[bit >> 3] ^= 1 << (bit & 7);
  return out;
}

// Forces one 12-bit coefficient of the t-hat part of an encapsulation key to a
// value in [q, 4095], which the FIPS 203 Section 7.2 modulus check rejects.
function forceCoefficient(ek, k) {
  const out = Buffer.from(ek);
  const index = randomInt(256 * k);
  const value = 3329 + randomInt(4096 - 3329);
  const base = 3 * (index >> 1);
  if (index % 2 === 0) {
    out[base] = value & 0xff;
    out[base + 1] = (out[base + 1] & 0xf0) | (value >> 8);
  } else {
    out[base + 1] = (out[base + 1] & 0x0f) | ((value & 0x0f) << 4);
    out[base + 2] = value >> 4;
  }
  return out;
}

function message() {
  const choice = randomInt(6);
  const length = choice === 0 ? 0 : choice === 1 ? 1 : choice === 2 ? 4096 + randomInt(4096) : randomInt(300);
  return crypto.randomBytes(length);
}

// Mirrors mutations() of ../src/slhdsa.rs with Node's randomness.
function slhMutations(p, pk, msg, ctx) {
  const flip = (kind, byte) => ({ kind, flip_byte: byte, flip_mask: 1 << randomInt(8) });
  const len = sigLen(p);
  const wrongMsg = msg.length === 0 ? Buffer.from([0]) : flipBit(msg);
  const wrongCtx = ctx.length < 255 ? Buffer.concat([ctx, Buffer.from([0])]) : ctx.subarray(0, 254);
  return [
    flip('R bit', randomInt(p.n)),
    flip('FORS bit', p.n + randomInt(forsLen(p))),
    flip('HT bit', p.n + forsLen(p) + randomInt(htLen(p))),
    flip('last byte', len - 1),
    { kind: 'truncated', truncate: len - 1 - randomInt(p.n) },
    { kind: 'extended', append: hex(crypto.randomBytes(1 + randomInt(p.n))) },
    { kind: 'wrong message', msg: hex(wrongMsg) },
    { kind: 'wrong context', ctx: hex(wrongCtx) },
    { kind: 'wrong key', pk: hex(flipBit(pk)) },
  ];
}

async function emitSlhCase(p, i) {
  const { publicKey, privateKey } = await new Promise((resolve, reject) =>
    crypto.generateKeyPair(p.type, {}, (error, publicKey, privateKey) => (error ? reject(error) : resolve({ publicKey, privateKey }))));
  const pk = publicKey.export({ format: 'raw-public' });
  const sk = privateKey.export({ format: 'raw-private' });
  const msg = message();
  const ctx = i % 2 === 0 ? Buffer.alloc(0) : crypto.randomBytes(1 + randomInt(255));
  const sig = await signAsync(privateKey, msg, ctx);
  const mutated = slhMutations(p, pk, msg, ctx).map((m) => {
    const a = applyMutation(m, pk, msg, ctx, sig);
    return { ...m, valid: slhVerify(p, a.pk, a.msg, a.ctx, a.sig) };
  });
  // One bit flipped in SK.seed, SK.prf, PK.seed or PK.root, by case.
  const badSk = Buffer.from(sk);
  const bit = randomInt(p.n * 8);
  badSk[(i % 4) * p.n + (bit >> 3)] ^= 1 << (bit & 7);
  return {
    case: i,
    seed: hex(sk.subarray(0, 3 * p.n)),
    sk: hex(sk),
    pk: hex(pk),
    msg: hex(msg),
    ctx: hex(ctx),
    sig: hex(sig),
    deterministic: false,
    mutated,
    mutated_sk: hex(badSk),
    mutated_sk_valid: await slhConsistent(p, badSk),
  };
}

async function emit(n, slhF, slhS) {
  const file = { format: CASES_FORMAT, producer: IMPLEMENTATION, mlkem: [], mldsa: [], slhdsa: [] };
  for (const [ps, [type, ctLen, k]] of Object.entries(KEM)) {
    const cases = [];
    for (let i = 0; i < n; i++) {
      const { publicKey, privateKey } = crypto.generateKeyPairSync(type);
      const ek = publicKey.export({ format: 'raw-public' });
      const { sharedKey, ciphertext } = crypto.encapsulate(publicKey);
      const randomCt = crypto.randomBytes(ctLen);
      const flipped = flipBit(ciphertext);
      const mutated = i % 2 === 0 ? flipBit(ek) : forceCoefficient(ek, k);
      cases.push({
        case: i,
        seed: hex(privateKey.export({ format: 'raw-seed' })),
        ek: hex(ek),
        enc_ct: hex(ciphertext),
        enc_ss: hex(sharedKey),
        random_ct: hex(randomCt),
        random_ss: hex(crypto.decapsulate(privateKey, randomCt)),
        flipped_ct: hex(flipped),
        flipped_ss: hex(crypto.decapsulate(privateKey, flipped)),
        mutated_ek: hex(mutated),
        mutated_ek_valid: ekAccepted(type, mutated),
      });
    }
    file.mlkem.push({ parameter_set: ps, cases });
  }
  for (const [ps, type] of Object.entries(DSA)) {
    const cases = [];
    for (let i = 0; i < n; i++) {
      const { publicKey, privateKey } = crypto.generateKeyPairSync(type);
      const pk = publicKey.export({ format: 'raw-public' });
      const msg = message();
      const ctx = i % 2 === 0 ? Buffer.alloc(0) : crypto.randomBytes(1 + randomInt(255));
      const sig = crypto.sign(null, msg, ctx.length > 0 ? { key: privateKey, context: ctx } : { key: privateKey });
      const badSig = flipBit(sig);
      const badPk = flipBit(pk);
      const badKey = attempt(() => crypto.createPublicKey({ key: badPk, format: 'raw-public', asymmetricKeyType: type }));
      cases.push({
        case: i,
        seed: hex(privateKey.export({ format: 'raw-seed' })),
        pk: hex(pk),
        msg: hex(msg),
        ctx: hex(ctx),
        sig: hex(sig),
        deterministic: false,
        mutated_sig: hex(badSig),
        mutated_sig_valid: verify(publicKey, msg, ctx, badSig),
        mutated_pk: hex(badPk),
        mutated_pk_valid: badKey.ok && verify(badKey.value, msg, ctx, sig),
      });
    }
    file.mldsa.push({ parameter_set: ps, cases });
  }
  const sets = Object.entries(SLH).map(([ps, p]) => {
    const count = p.slow ? slhS : slhF;
    return Promise.all(Array.from({ length: count }, (_, i) => emitSlhCase(p, i))).then((cases) => ({ parameter_set: ps, cases }));
  });
  file.slhdsa = await Promise.all(sets);
  return file;
}

// ------------------------------------------------------------------- main

function usage() {
  console.error('usage: node interop.mjs check CASES.json RESULTS.json | node interop.mjs emit CASES.json [N [SLH_F SLH_S]]');
  process.exit(2);
}

// Exit status 1 means "a disagreement was found and written to the results
// file"; a crash must not look like that, so anything uncaught exits with 2
// ("the step could not run"), as scripts/interop.sh expects.
function crash(error) {
  console.error(`interop.mjs: ${error?.stack ?? error}`);
  process.exit(2);
}
process.on('uncaughtException', crash);
process.on('unhandledRejection', crash);

const [command, a, b, ...rest] = process.argv.slice(2);
if (command === 'check' && a && b) {
  let file;
  try {
    file = JSON.parse(readFileSync(a, 'utf8'));
  } catch (error) {
    console.error(`${a}: ${error.message}`);
    process.exit(2);
  }
  if (file?.format !== CASES_FORMAT) {
    console.error(`${a}: not a ${CASES_FORMAT} file`);
    process.exit(2);
  }
  let report;
  try {
    report = await checkFile(file, a);
    writeFileSync(b, JSON.stringify(report, null, 2));
  } catch (error) {
    crash(error);
  }
  process.exit(report.rows.some((r) => r.disagreed > 0) ? 1 : 0);
} else if (command === 'emit' && a && (rest.length === 0 || rest.length === 2)) {
  const [n, slhF, slhS] = [b ?? '100', rest[0] ?? '8', rest[1] ?? '2'].map((v) => (/^[0-9]+$/.test(v) ? Number.parseInt(v, 10) : Number.NaN));
  if (![n, slhF, slhS].every((v) => Number.isSafeInteger(v) && v >= 0)) usage();
  writeFileSync(a, JSON.stringify(await emit(n, slhF, slhS), null, 2));
} else {
  usage();
}

// Cross-checks latticegate-mlkem and latticegate-mldsa against Node.js
// `node:crypto` (OpenSSL's ML-KEM and ML-DSA) by exchanging JSON case files
// with the Rust harness in ../src/exchange.rs.
//
//   node interop.mjs check CASES.json RESULTS.json   recompute latticegate's cases with Node
//   node interop.mjs emit CASES.json [N]             write N Node-computed cases per parameter set
//
// What node:crypto cannot express, and is therefore reported as not
// supported: deterministic (derandomized) ML-KEM encapsulation, deterministic
// or injected-randomness ML-DSA signing, HashML-DSA and external mu. Keys are
// imported and exported as seeds ('raw-seed') and raw public keys
// ('raw-public'); Node has no expanded private-key format for these types.
//
// No dependencies beyond the Node.js standard library. Exit status: 0 when
// every check agreed, 1 on any disagreement, 2 on a usage or I/O error.

import crypto from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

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

// ------------------------------------------------------------------ check

function checkFile(file, inputName) {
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

function emit(n) {
  const file = { format: CASES_FORMAT, producer: IMPLEMENTATION, mlkem: [], mldsa: [] };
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
  return file;
}

// ------------------------------------------------------------------- main

function usage() {
  console.error('usage: node interop.mjs check CASES.json RESULTS.json | node interop.mjs emit CASES.json [N]');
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

const [command, a, b] = process.argv.slice(2);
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
    report = checkFile(file, a);
    writeFileSync(b, JSON.stringify(report, null, 2));
  } catch (error) {
    crash(error);
  }
  process.exit(report.rows.some((r) => r.disagreed > 0) ? 1 : 0);
} else if (command === 'emit' && a) {
  const n = b === undefined ? 100 : Number.parseInt(b, 10);
  if (!Number.isSafeInteger(n) || n < 0) usage();
  writeFileSync(a, JSON.stringify(emit(n), null, 2));
} else {
  usage();
}

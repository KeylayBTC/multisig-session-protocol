'use strict';
// SPDX-License-Identifier: MIT
// Test keys, a test wallet and test transactions for fuzz.js, checks.js and demos.js. Never fund.
const nc = require('node:crypto');
const C = require('./crypto');
const Code = require('./code');
const W = require('./wallet');
const P = require('./psbt');
const HARD = W.HARD;

function rng(seed) { // mulberry32; every random choice of a run comes from here
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), a | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
  return { next, range: (lo, hi) => lo + (hi - lo) * next(), chance: (p) => next() < p, bytes: (n) => Buffer.from(Array.from({ length: n }, () => Math.floor(next() * 256))) };
}

// ---------------------------------------------------------------- test keys and a test transaction
function makeSigner(rand) {
  const k = { secret: rand.bytes(32), chain: rand.bytes(32), fingerprint: rand.bytes(4) };
  k.pub = C.publicFromSecret(k.secret);
  const raw = Buffer.concat([Buffer.from('043587cf', 'hex'), C.u8(4), rand.bytes(4), C.u32be(HARD + 2), k.chain, k.pub]);
  k.text = `[${k.fingerprint.toString('hex')}/48h/1h/0h/2h]${C.base58check(raw)}`;
  return k;
}
function childSecret(k, branch, index) {
  let { secret, chain } = k;
  for (const i of [branch, index]) {
    const I = C.hmacSha512(chain, Buffer.concat([C.publicFromSecret(secret), C.u32be(i)]));
    secret = C.to32(C.mod(C.toBig(I.subarray(0, 32)) + C.toBig(secret), C.N));
    chain = I.subarray(32);
  }
  return secret;
}
function signEcdsa(secret, preimage) { // DER with low S
  const der = Buffer.concat([Buffer.from('302e0201010420', 'hex'), secret, Buffer.from('a00706052b8104000a', 'hex')]);
  const key = nc.createPrivateKey({ key: der, format: 'der', type: 'sec1' });
  const sig = nc.sign('sha256', C.sha256(preimage), key);
  const { r, s } = C.parseDer(sig);
  const int = (v) => { let h = v.toString(16); if (h.length % 2) h = '0' + h; if (parseInt(h[0], 16) > 7) h = '00' + h; const b = Buffer.from(h, 'hex'); return Buffer.concat([C.u8(2), C.u8(b.length), b]); };
  const body = Buffer.concat([int(r), int(s > C.N / 2n ? C.N - s : s)]);
  return Buffer.concat([C.u8(0x30), C.u8(body.length), body, C.u8(1)]);
}
// One payment, one change output. Each previous transaction carries `padding` extra bytes, and the
// first one `more` on top; `count` is the number of inputs.
function makeRequest(wallet, rand, padding = 0, more = 0, count = 2) {
  const places = Array.from({ length: count }, (_, i) => (i === 0 ? W.at(wallet, 0, 3) : i === 1 ? W.at(wallet, 1, 8) : W.at(wallet, 0, 10 + i)));
  const change = W.at(wallet, 1, 9);
  const version = C.u32le(2);
  const prev = places.map((p, i) => ({ version, locktime: 0, inputs: [{ txid: rand.bytes(32), vout: 0, script: Buffer.alloc(0), sequence: 0xffffffff }], outputs: [{ amount: 100000n, script: p.scriptPubKey }, { amount: 0n, script: Buffer.alloc(padding + (i ? 0 : more), 0x6a) }] }));
  const tx = {
    version, locktime: 0, inputs: prev.map((t) => ({ txid: P.txidOf(t), vout: 0, script: Buffer.alloc(0), sequence: 0xfffffffd })),
    outputs: [{ amount: BigInt(count) * 100000n - 50000n, script: Buffer.concat([Buffer.from([0, 20]), rand.bytes(20)]) }, { amount: 49000n, script: change.scriptPubKey }],
  };
  const origins = (m, type, place) => { for (const k of place.members) P.setField(m, Buffer.concat([C.u8(type), k.pubkey]), k.origin); };
  const p = { global: new Map(), tx, inputs: prev.map(() => new Map()), outputs: [new Map(), new Map()] };
  P.setField(p.global, C.u8(0), P.serializeTx(tx));
  p.inputs.forEach((m, n) => { P.setField(m, C.u8(0), P.serializeTx(prev[n])); P.setField(m, C.u8(1), P.txOut(prev[n].outputs[0])); P.setField(m, C.u8(5), places[n].witnessScript); origins(m, 6, places[n]); });
  origins(p.outputs[1], 2, change);
  return P.serialize(p);
}
function signPsbt(bytes, wallet, signer) { // what a signing device would do
  const req = P.checkRequest(bytes, wallet, { skipRoom: true });
  req.inputs.forEach(({ place, amount }, n) => {
    const secret = childSecret(signer, place.branch, place.index);
    const pub = C.publicFromSecret(secret);
    P.setField(req.psbt.inputs[n], Buffer.concat([C.u8(2), pub]), signEcdsa(secret, P.sighashPreimage(req.psbt.tx, n, place.witnessScript, amount)));
  });
  return P.serialize(req.psbt);
}
// One fixed cast for each group size: keys, wallet, request, signatures.
const casts = new Map();
function cast(n) {
  if (casts.has(n)) return casts.get(n);
  const rand = rng(n);
  const signers = Array.from({ length: n }, () => makeSigner(rand));
  const m = Math.floor(n / 2) + 1;
  const wallet = W.assemble(m, 0, 1, signers.map((s) => W.parseKey(s.text, 1)));
  const psbt = signPsbt(makeRequest(wallet, rand), wallet, signers[0]); // the requester has signed already
  const c = { signers, m, wallet, psbt, signed: signers.map((s, i) => (i ? signPsbt(psbt, wallet, s) : null)), code: Code.generate(n, '7k4m2xqtb9') };
  casts.set(n, c);
  return c;
}

module.exports = { rng, makeRequest, signPsbt, cast, makeSigner };

'use strict';
// SPDX-License-Identifier: MIT
// PSBT version 0 (BIP-174), the BIP-143 digest, and the checks of §6.7.
// A map of a PSBT is a JS Map from the key in hex to { key, value }.
const C = require('./crypto');
const W = require('./wallet');
const MAGIC = Buffer.from('70736274ff', 'hex');
const HARD = W.HARD;

const IN = { NON_WITNESS_UTXO: 0, WITNESS_UTXO: 1, PARTIAL_SIG: 2, SIGHASH: 3, REDEEM: 4, WITNESS: 5, BIP32: 6, FINAL_SIG: 7, FINAL_WITNESS: 8 };
const OUT = { REDEEM: 0, WITNESS: 1, BIP32: 2 };
const need = (ok, why) => { if (!ok) throw new Error(why); };

// ---------------------------------------------------------------- reading and writing
class Reader {
  constructor(buf) { this.buf = buf; this.at = 0; }
  take(n) { need(n <= this.buf.length - this.at, 'truncated'); return this.buf.subarray(this.at, this.at += n); }
  u32() { return this.take(4).readUInt32LE(); }
  u64() { return this.take(8).readBigUInt64LE(); }
  size() { // CompactSize, shortest form only
    const b = this.take(1)[0];
    if (b < 253) return b;
    const n = b === 253 ? this.take(2).readUInt16LE() : b === 254 ? this.u32() : Number(this.u64());
    need(n >= (b === 253 ? 253 : b === 254 ? 0x10000 : 0x100000000), 'length not in shortest form');
    return n;
  }
  bytes() { return this.take(this.size()); }
  get done() { return this.at === this.buf.length; }
}
function size(n) {
  if (n < 253) return C.u8(n);
  if (n < 0x10000) { const b = Buffer.alloc(3); b[0] = 253; b.writeUInt16LE(n, 1); return b; }
  return Buffer.concat([C.u8(254), C.u32le(n)]);
}
const vec = (b) => Buffer.concat([size(b.length), b]);

// ---------------------------------------------------------------- transactions
function parseTx(buf, allowWitness) {
  const r = new Reader(buf);
  const tx = { version: r.take(4), inputs: [], outputs: [] };
  let segwit = false;
  if (allowWitness && buf[4] === 0 && buf[5] === 1) { segwit = true; r.take(2); }
  for (let i = r.size(); i > 0; i--) tx.inputs.push({ txid: r.take(32), vout: r.u32(), script: r.bytes(), sequence: r.u32() });
  for (let i = r.size(); i > 0; i--) tx.outputs.push({ amount: r.u64(), script: r.bytes() });
  if (segwit) for (const _ of tx.inputs) for (let k = r.size(); k > 0; k--) r.bytes();
  tx.locktime = r.u32();
  need(r.done, 'bytes after the transaction');
  return tx;
}
const outpoint = (i) => Buffer.concat([i.txid, C.u32le(i.vout)]);
const txOut = (o) => Buffer.concat([C.u64le(o.amount), vec(o.script)]);
function serializeTx(tx, scriptOf = (i) => i.script) { // without witnesses
  return Buffer.concat([tx.version, size(tx.inputs.length),
    ...tx.inputs.flatMap((i, n) => [outpoint(i), vec(scriptOf(i, n)), C.u32le(i.sequence)]),
    size(tx.outputs.length), ...tx.outputs.map(txOut), C.u32le(tx.locktime)]);
}
const txidOf = (tx, scriptOf) => C.hash256(serializeTx(tx, scriptOf)); // in hashing order

// BIP-143 preimage for SIGHASH_ALL.
function sighashPreimage(tx, n, scriptCode, amount) {
  const i = tx.inputs[n];
  tx.common ??= [C.hash256(Buffer.concat(tx.inputs.map(outpoint))),
    C.hash256(Buffer.concat(tx.inputs.map((x) => C.u32le(x.sequence)))),
    C.hash256(Buffer.concat(tx.outputs.map(txOut)))];
  const [prevouts, sequences, outputs] = tx.common;
  return Buffer.concat([tx.version, prevouts, sequences, outpoint(i), vec(scriptCode), C.u64le(amount),
    C.u32le(i.sequence), outputs, C.u32le(tx.locktime), C.u32le(1)]);
}

// ---------------------------------------------------------------- PSBT container
function readMap(r) {
  const m = new Map();
  for (;;) {
    const key = r.bytes();
    if (key.length === 0) return m;
    const id = key.toString('hex');
    need(!m.has(id), 'duplicate key in a PSBT map');
    m.set(id, { key, value: r.bytes() });
  }
}
const writeMap = (m) => Buffer.concat([
  ...[...m.values()].sort((a, b) => Buffer.compare(a.key, b.key)).flatMap((f) => [vec(f.key), vec(f.value)]), C.u8(0)]);

function parse(buf) {
  need(buf.subarray(0, 5).equals(MAGIC), 'not a PSBT');
  const r = new Reader(buf.subarray(5));
  const global = readMap(r);
  need(global.has('00'), 'no unsigned transaction');
  const version = global.get('fb');
  need(!version || version.value.equals(C.u32le(0)), 'PSBT version is not 0');
  const tx = parseTx(global.get('00').value, false);
  need(tx.inputs.length > 0 && tx.outputs.length > 0, 'transaction without inputs or outputs');
  need(tx.inputs.every((i) => i.script.length === 0), 'unsigned transaction has a scriptSig');
  const p = { global, tx, inputs: tx.inputs.map(() => readMap(r)), outputs: tx.outputs.map(() => readMap(r)) };
  need(r.done, 'bytes after the PSBT');
  return p;
}
const serialize = (p) => Buffer.concat([MAGIC, ...[p.global, ...p.inputs, ...p.outputs].map(writeMap)]);
const clone = (p) => ({ ...p, inputs: p.inputs.map((m) => new Map(m)) });
const fields = (m, type) => [...m.values()].filter((f) => f.key[0] === type);
const single = (m, type) => m.get(type.toString(16).padStart(2, '0'))?.value;
const setField = (m, key, value) => m.set(key.toString('hex'), { key, value });
const sameMap = (a, b, skip = () => false) => {
  const x = [...a.values()].filter((f) => !skip(f)), y = [...b.values()].filter((f) => !skip(f));
  return x.length === y.length && x.every((f) => b.get(f.key.toString('hex'))?.value.equals(f.value));
};

// ---------------------------------------------------------------- the wallet's fields at one path
function readOrigin(value) {
  need(value.length >= 4 && value.length % 4 === 0, 'derivation field');
  const path = [];
  for (let i = 4; i < value.length; i += 4) path.push(value.readUInt32LE(i));
  return { fingerprint: value.subarray(0, 4), path };
}
// The address in `wallet` whose derivation fields are exactly `list`, or throws.
function placeInWallet(wallet, list) {
  need(list.length === wallet.keys.length, 'derivation fields are not those of the wallet');
  const { path } = readOrigin(list[0].value);
  need(path.length >= 2, 'derivation path');
  const [branch, index] = path.slice(-2);
  need(branch <= 1 && index < HARD, 'not branch 0 or 1');
  const place = W.at(wallet, branch, index);
  for (const m of place.members) {
    const f = list.find((x) => x.key.subarray(1).equals(m.pubkey));
    need(f && f.value.equals(m.origin), 'derivation fields are not those of the wallet');
  }
  return place;
}
// §6.7 (c): a derivation field claims the wallet when its fingerprint is that of a key of the
// wallet and its path is that key's origin path followed by exactly two more steps.
function claimsWallet(wallet, field) {
  const { fingerprint, path } = readOrigin(field.value);
  return wallet.keys.some((k) => k.fingerprint.equals(fingerprint) && path.length === k.path.length + 2
    && k.path.every((s, i) => s === path[i]));
}

function verifyPartial(tx, n, place, amount, field) {
  const pub = field.key.subarray(1);
  return place.members.some((m) => m.pubkey.equals(pub)) && verifySig(tx, n, place, amount, pub, field.value);
}
function verifySig(tx, n, place, amount, pub, sig) {
  return sig.length > 1 && sig.at(-1) === 1
    && C.ecdsaVerify(pub, sighashPreimage(tx, n, place.witnessScript, amount), sig.subarray(0, -1));
}

// §6.7 (f): the keys of the wallet that signed at least one input but not all of them.
// `places` has the wallet's address at each input; `sigs` the signature fields of each input.
const ownerOf = (place, field) => place.members.find((k) => k.pubkey.equals(field.key.subarray(1)))?.owner;
function partSigned(places, sigs) {
  const count = new Map();
  sigs.forEach((list, n) => list.forEach((f) => { const o = ownerOf(places[n], f); if (o !== undefined) count.set(o, (count.get(o) ?? 0) + 1); }));
  return new Set([...count].filter(([, k]) => k < places.length).map(([o]) => o));
}
// The requester's side of (f): removes the signatures of a key that signed only some inputs.
function removePartSigned(bytes, wallet) {
  const p = parse(bytes);
  const places = p.inputs.map((m) => placeInWallet(wallet, fields(m, IN.BIP32)));
  const part = partSigned(places, p.inputs.map((m) => fields(m, IN.PARTIAL_SIG)));
  p.inputs.forEach((m, n) => { for (const f of fields(m, IN.PARTIAL_SIG)) if (part.has(ownerOf(places[n], f))) m.delete(f.key.toString('hex')); });
  return serialize(p);
}

// ---------------------------------------------------------------- §6.7 mandatory checks (b) to (g)
// Returns what the approval screen needs; throws with a reason on any failure.
const ROOM = 261000, PER_SIGNATURE = 110; // §6.7 (g)
// `skipRoom` is for test tools that sign an oversized request on purpose.
function checkRequest(bytes, wallet, { skipRoom = false } = {}) {
  const p = parse(bytes);
  // (g) room for every later message
  need(skipRoom || bytes.length + PER_SIGNATURE * wallet.keys.length * p.inputs.length <= ROOM, 'request too large to answer');
  const seen = new Set();
  let total = 0n;
  const inputs = p.inputs.map((m, n) => {
    const txin = p.tx.inputs[n];
    const op = outpoint(txin).toString('hex');
    need(!seen.has(op), 'an input appears twice');
    seen.add(op);
    // (f) nothing finalized
    need(!single(m, IN.FINAL_SIG) && !single(m, IN.FINAL_WITNESS), 'input already finalized');
    // (e) amount from the whole previous transaction
    const prevRaw = single(m, IN.NON_WITNESS_UTXO);
    need(prevRaw, 'no previous transaction');
    const prev = parseTx(prevRaw, true);
    need(txidOf(prev).equals(txin.txid), 'previous transaction does not match');
    const spent = prev.outputs[txin.vout];
    need(spent, 'no such output');
    const claimed = single(m, IN.WITNESS_UTXO);
    need(!claimed || claimed.equals(txOut(spent)), 'witness UTXO disagrees');
    total += spent.amount;
    // (b) spends from this wallet
    const place = placeInWallet(wallet, fields(m, IN.BIP32));
    need(place.scriptPubKey.equals(spent.script), 'input is not from this wallet');
    const ws = single(m, IN.WITNESS), rs = single(m, IN.REDEEM);
    need(!ws || ws.equals(place.witnessScript), 'wrong witness script');
    need(!rs || (place.redeemScript && rs.equals(place.redeemScript)), 'wrong redeem script');
    // (d) SIGHASH_ALL
    const type = single(m, IN.SIGHASH);
    need(!type || type.equals(C.u32le(1)), 'signature type is not SIGHASH_ALL');
    // (f) signatures already present
    for (const f of fields(m, IN.PARTIAL_SIG)) need(verifyPartial(p.tx, n, place, spent.amount, f), 'bad signature present');
    return { place, amount: spent.amount };
  });
  need(partSigned(inputs.map((i) => i.place), p.inputs.map((m) => fields(m, IN.PARTIAL_SIG))).size === 0, 'a key has signed some inputs and not others');
  // (c) outputs
  let out = 0n;
  const outputs = p.outputs.map((m, n) => {
    const o = p.tx.outputs[n];
    out += o.amount;
    const list = fields(m, OUT.BIP32);
    if (!list.some((f) => claimsWallet(wallet, f))) return { external: true, script: o.script, amount: o.amount };
    const place = placeInWallet(wallet, list);
    need(place.scriptPubKey.equals(o.script), 'change does not belong to the wallet');
    const ws = single(m, OUT.WITNESS), rs = single(m, OUT.REDEEM);
    need(!ws || ws.equals(place.witnessScript), 'wrong witness script on change');
    need(!rs || (place.redeemScript && rs.equals(place.redeemScript)), 'wrong redeem script on change');
    return { external: false, place, amount: o.amount };
  });
  need(total >= out, 'outputs exceed inputs');
  return { psbt: p, wallet, inputs, outputs, fee: total - out };
}

// ---------------------------------------------------------------- signatures: signer and requester
const isSig = (f) => f.key[0] === IN.PARTIAL_SIG;
const newSigs = (reqMap, map) => fields(map, IN.PARTIAL_SIG).filter((f) => !reqMap.has(f.key.toString('hex')));

// The signer's response: the request's PSBT plus the new signatures found in
// whatever the device returned (§6.7, PSBT_RESPONSE). A key that did not sign every input
// is left out, because a response that carried it would be rejected.
function buildResponse(req, deviceBytes) {
  const dev = parse(deviceBytes);
  need(dev.global.get('00').value.equals(req.psbt.global.get('00').value), 'the device signed another transaction');
  const res = clone(req.psbt), places = req.inputs.map((i) => i.place);
  const add = res.inputs.map((m, n) => newSigs(m, dev.inputs[n]));
  add.forEach((list, n) => { for (const f of list) need(verifyPartial(req.psbt.tx, n, places[n], req.inputs[n].amount, f), 'signature does not verify'); });
  const part = partSigned(places, add);
  res.inputs.forEach((m, n) => {
    const whole = add[n].filter((f) => !part.has(ownerOf(places[n], f)));
    need(whole.length > 0, 'an input was not signed');
    for (const f of whole) m.set(f.key.toString('hex'), f);
  });
  return serialize(res);
}
// Everything but input signatures equals the request; every signature of the
// request is still there; the rest are valid. Returns the new ones per input.
function newValidSignatures(req, p) {
  need(sameMap(p.global, req.psbt.global) && p.outputs.every((m, n) => sameMap(m, req.psbt.outputs[n])), 'a field was changed');
  return p.inputs.map((m, n) => {
    const r = req.psbt.inputs[n];
    need(sameMap(m, r, isSig), 'an input field was changed');
    need(fields(r, IN.PARTIAL_SIG).every((f) => m.get(f.key.toString('hex'))?.value.equals(f.value)), 'a signature was removed or changed');
    const add = newSigs(r, m);
    need(add.every((f) => verifyPartial(req.psbt.tx, n, req.inputs[n].place, req.inputs[n].amount, f)), 'signature does not verify');
    return add;
  });
}
function checkResponse(req, bytes) {
  const add = newValidSignatures(req, parse(bytes));
  need(add.every((a) => a.length > 0), 'an input gained no signature');
  need(partSigned(req.inputs.map((i) => i.place), add).size === 0, 'a key signed some inputs and not others');
  return add;
}

// ---------------------------------------------------------------- combining, §6.7 PSBT_COMBINE
const isUtxo = (f) => f.key[0] === IN.NON_WITNESS_UTXO || f.key[0] === IN.WITNESS_UTXO;
// `responses` is a list of results of checkResponse. Returns { psbt, txid? }.
function combine(req, responses) {
  const p = clone(req.psbt);
  for (const r of responses) {
    r.forEach((add, n) => {
      for (const f of add) { const id = f.key.toString('hex'); if (!p.inputs[n].has(id)) p.inputs[n].set(id, f); }
    });
  }
  const { m: threshold } = req.wallet;
  if (p.inputs.some((m) => fields(m, IN.PARTIAL_SIG).length < threshold)) return { psbt: serialize(p) };
  p.inputs = p.inputs.map((m, n) => {
    const { place } = req.inputs[n];
    const sigs = place.members.map((k) => m.get('02' + k.pubkey.toString('hex'))).filter(Boolean).slice(0, threshold);
    const stack = [Buffer.alloc(0), ...sigs.map((f) => f.value), place.witnessScript];
    const out = new Map([...m].filter(([, f]) => isUtxo(f)));
    if (place.redeemScript) setField(out, C.u8(IN.FINAL_SIG), vec(place.redeemScript)); // one push of 34 bytes
    setField(out, C.u8(IN.FINAL_WITNESS), Buffer.concat([size(stack.length), ...stack.map(vec)]));
    return out;
  });
  return { psbt: serialize(p), txid: finalTxid(req) };
}
const finalTxid = (req) => txidOf(req.psbt.tx, (_, n) => {
  const { redeemScript } = req.inputs[n].place;
  return redeemScript ? vec(redeemScript) : Buffer.alloc(0);
});

// What a signer checks in PSBT_COMBINE.
function checkCombine(req, bytes, txid) {
  const p = parse(bytes);
  if (!txid) {
    const add = newValidSignatures(req, p), all = p.inputs.map((m) => fields(m, IN.PARTIAL_SIG));
    need(add.some((a) => a.length > 0), 'no new signature');
    need(partSigned(req.inputs.map((i) => i.place), all).size === 0, 'a key signed some inputs and not others');
    need(all.some((a) => a.length < req.wallet.m), 'enough signatures, but not finalized');
    return;
  }
  need(sameMap(p.global, req.psbt.global) && p.outputs.every((m, n) => sameMap(m, req.psbt.outputs[n])), 'a field was changed');
  p.inputs.forEach((m, n) => {
    const { place, amount } = req.inputs[n];
    // Exactly the fields allowed: the request's UTXO fields, the final witness, and the
    // final script only where the wallet has one (P2SH-P2WSH).
    const want = new Map([...req.psbt.inputs[n]].filter(([, f]) => isUtxo(f)));
    if (place.redeemScript) setField(want, C.u8(IN.FINAL_SIG), vec(place.redeemScript));
    need(sameMap(m, want, (f) => f.key.length === 1 && f.key[0] === IN.FINAL_WITNESS), 'fields of a finalized input');
    const raw = single(m, IN.FINAL_WITNESS);
    need(raw, 'input is not finalized');
    const r = new Reader(raw);
    const stack = Array.from({ length: Math.min(r.size(), 100) }, () => r.bytes());
    need(r.done && stack.length === req.wallet.m + 2, 'witness');
    need(stack[0].length === 0 && stack.at(-1).equals(place.witnessScript), 'witness');
    let k = 0; // signatures must follow the order of the keys
    for (const sig of stack.slice(1, -1)) {
      while (k < place.members.length && !verifySig(req.psbt.tx, n, place, amount, place.members[k].pubkey, sig)) k++;
      need(k++ < place.members.length, 'witness signature');
    }
  });
  need(finalTxid(req).equals(txid), 'transaction id');
}

module.exports = {
  parse, serialize, parseTx, serializeTx, txidOf, txOut, sighashPreimage, setField, vec, size, IN, OUT,
  checkRequest, removePartSigned, buildResponse, checkResponse, combine, checkCombine,
};

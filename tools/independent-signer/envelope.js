'use strict';
// SPDX-License-Identifier: MIT
// Hello (§5.3), envelope (§6.1 to §6.4) and the table of bodies (§6.2, §6.3, §6.6 to §6.9).
const C = require('./crypto');
const { encodeMap, decodeMap, isUint } = require('./cbor');

// ---------------------------------------------------------------- hello, §5.3
const MAGIC = C.ascii('MSP-HELLO');
const ROLL_CALL = 0x8000;
const commitment = (pk, r) => C.sha256(C.ascii('MSP-V1-SAS-COMMIT'), pk, r);
function makeHello(kCode, pk, cm, caps) {
  const body = Buffer.concat([MAGIC, C.u8(1), C.u16be(caps), C.u8(1), pk, cm]);
  return Buffer.concat([body, C.hmacSha256(kCode, body)]);
}
const isHello = (msg) => msg.subarray(0, 9).equals(MAGIC);
// { pk, cm, rollCall }, or { ignore: 'length' | 'mac' | 'incompatible' }.
function readHello(kCode, msg) {
  if (msg.length < 13) return { ignore: 'length' };
  if (msg[9] !== 1 || msg[12] !== 1) return { ignore: 'incompatible' };
  if (msg.length !== 109) return { ignore: 'length' };
  if (!C.equal(C.hmacSha256(kCode, msg.subarray(0, 77)), msg.subarray(77))) return { ignore: 'mac' };
  return { pk: Buffer.from(msg.subarray(13, 45)), cm: Buffer.from(msg.subarray(45, 77)), rollCall: (msg.readUInt16BE(10) & ROLL_CALL) !== 0 };
}

// ---------------------------------------------------------------- message types, §6.2
const T = { SESSION_INIT: 1, KEY_CONTRIBUTION: 2, DESCRIPTOR_CONFIRM: 3, PSBT_REQUEST: 6, PSBT_RESPONSE: 7, PSBT_COMBINE: 8, SAS_REVEAL: 9, ERROR: 17, ABORT: 18 };
const CARRIES_RE = new Set([T.PSBT_RESPONSE, T.PSBT_COMBINE, T.ERROR]);

const bytes = (n) => (v) => Buffer.isBuffer(v) && (n === undefined || v.length === n);
const text = (v) => typeof v === 'string';
const bool = (v) => typeof v === 'boolean';
const people = (v) => text(v) && Buffer.byteLength(v) <= 280 && !/[\u0000-\u001f\u007f]/.test(v); // §6.3
const opt = (f) => Object.assign((v) => f(v), { optional: true });
const BODIES = {
  [T.SESSION_INIT]: { 0: opt(people), 1: isUint, 2: isUint, 3: isUint, 5: isUint, 6: isUint },
  [T.KEY_CONTRIBUTION]: { 0: opt(people), 1: text, 2: bool },
  [T.DESCRIPTOR_CONFIRM]: { 1: bytes(32), 2: text, 4: isUint },
  [T.PSBT_REQUEST]: { 0: opt(people), 1: bytes(), 2: bytes(32), 3: isUint },
  [T.PSBT_RESPONSE]: { 1: bytes() },
  [T.PSBT_COMBINE]: { 1: bytes(), 2: opt(bytes(32)) },
  [T.SAS_REVEAL]: { 1: bytes(32) },
  [T.ERROR]: { 1: isUint, 2: opt(people) },
  [T.ABORT]: { 1: isUint, 2: opt(people) },
};
// Decodes a body strictly against its type; returns a plain object or throws.
function decodeBody(t, plaintext) {
  const spec = BODIES[t], m = decodeMap(plaintext);
  for (const k of m.keys()) if (!Object.hasOwn(spec, String(k))) throw new Error(`unknown key ${k}`);
  for (const k of Object.keys(spec)) {
    const v = m.get(Number(k));
    if (v === undefined ? !spec[k].optional : !spec[k](v)) throw new Error(`key ${k}`);
  }
  return Object.fromEntries(m);
}

// ---------------------------------------------------------------- envelope, §6.1 and §6.4
const keyId = (pk) => C.sha256(pk).subarray(0, 8);
const messageId = (channelId, pkSender, t, round = 0) =>
  C.sha256(C.ascii('MSP-V1-MID'), channelId, pkSender, C.u8(t), C.u32be(round)).subarray(0, 16);

const header = (h) => ({ 1: 1, 2: h.t, 3: h.sid, 4: h.from, 5: h.to, 6: h.ctr, 8: h.re, 10: h.round });
const nonceFor = (sender, recipient, ctr) =>
  Buffer.concat([C.u8(Buffer.compare(sender, recipient) < 0 ? 0 : 1), Buffer.alloc(3), C.u64be(ctr)]);

function seal({ key, channelId, sender, recipient, t, ctr, re, plaintext }) {
  const h = header({ t, sid: channelId.subarray(0, 8), from: keyId(sender), to: keyId(recipient), ctr, re, round: 0 });
  const aad = encodeMap(h), nonce = nonceFor(sender, recipient, ctr);
  return { aad, nonce, envelope: encodeMap({ ...h, 9: C.gcmSeal(key, nonce, aad, plaintext) }) };
}
// Structure only: the parsed envelope, or null if it has to be dropped (step 1).
function readEnvelope(msg) {
  let m;
  try { m = decodeMap(msg); } catch { return null; }
  const FIELDS = { 1: isUint, 2: isUint, 3: bytes(8), 4: bytes(8), 5: bytes(8), 6: isUint, 9: bytes(), 10: isUint };
  for (const k in FIELDS) if (!m.has(Number(k)) || !FIELDS[k](m.get(Number(k)))) return null;
  const e = { t: m.get(2), sid: m.get(3), from: m.get(4), to: m.get(5), ctr: m.get(6), re: m.get(8), body: m.get(9), round: m.get(10) };
  if (m.size !== (e.re === undefined ? 8 : 9) || (e.re !== undefined && !bytes(16)(e.re))) return null;
  if (m.get(1) !== 1 || !(e.t >= 1 && e.t <= 255) || e.ctr < 1 || !(e.round < 2 ** 32) || e.body.length < 16) return null;
  if (CARRIES_RE.has(e.t) !== (e.re !== undefined)) return null;
  return e;
}
// Step 3: the plaintext, or null if authentication fails.
const open = (e, key, sender, recipient) =>
  C.gcmOpen(key, nonceFor(sender, recipient, e.ctr), encodeMap(header(e)), e.body);

module.exports = { ROLL_CALL, commitment, makeHello, isHello, readHello, T, decodeBody, keyId, messageId, seal, readEnvelope, open };

'use strict';
// SPDX-License-Identifier: MIT
// Key expressions, descriptors, addresses and import (§6.6, §6.6a).
const C = require('./crypto');
const HARD = 0x80000000;

// ---------------------------------------------------------------- BIP-380 checksum
const INPUT = '0123456789()[],\'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#"\\ ';
const GEN = [0xf5dee51989n, 0xa9fdca3312n, 0x1bab10e32dn, 0x3706b1677an, 0x644d626ffdn];
function descriptorChecksum(text) {
  let c = 1n, cls = 0, count = 0;
  const step = (v) => {
    const top = c >> 35n;
    c = ((c & 0x7ffffffffn) << 5n) ^ BigInt(v);
    for (let i = 0; i < 5; i++) if ((top >> BigInt(i)) & 1n) c ^= GEN[i];
  };
  for (const ch of text) {
    const p = INPUT.indexOf(ch);
    if (p < 0) throw new Error('character not allowed in a descriptor');
    step(p & 31);
    cls = cls * 3 + (p >> 5);
    if (++count === 3) { step(cls); cls = 0; count = 0; }
  }
  if (count) step(cls);
  for (let i = 0; i < 8; i++) step(0);
  c ^= 1n;
  let s = '';
  for (let i = 0; i < 8; i++) s += C.BECH[Number((c >> BigInt(5 * (7 - i))) & 31n)];
  return s;
}
const withChecksum = (text) => `${text}#${descriptorChecksum(text)}`;

// ---------------------------------------------------------------- key expressions, step 1
const XPUB = '0488b21e', TPUB = '043587cf';
const VERSIONS = { // SLIP-132 prefixes -> standard version bytes
  [XPUB]: XPUB, '049d7cb2': XPUB, '04b24746': XPUB, '0295b43f': XPUB, '02aa7ed3': XPUB, //  xpub ypub zpub Ypub Zpub
  [TPUB]: TPUB, '044a5262': TPUB, '045f1cf6': TPUB, '024289ef': TPUB, '02575483': TPUB, //  tpub upub vpub Upub Vpub
};
const versionFor = (network) => (network === 0 ? XPUB : TPUB);
const pathText = (path) => path.map((p) => '/' + (p >= HARD ? `${p - HARD}h` : p)).join('');

// Parses `[fingerprint/path]xpub` in any common spelling. `text` in the result is canonical.
function parseKey(input, network) {
  const m = /^\[([0-9a-fA-F]{8})((?:\/(?:0|[1-9]\d*)['hH]?)*)\]([1-9A-HJ-NP-Za-km-z]+)$/.exec(input);
  if (!m) throw new Error('key expression');
  const path = m[2].split('/').slice(1).map((s) => {
    const n = parseInt(s, 10);
    if (n >= HARD) throw new Error('path step too large');
    return /\d$/.test(s) ? n : n + HARD;
  });
  const raw = C.base58checkDecode(m[3]);
  if (raw.length !== 78) throw new Error('extended key length');
  const version = VERSIONS[raw.toString('hex', 0, 4)];
  if (!version) throw new Error('not an extended public key');
  if (version !== versionFor(network)) throw new Error('network');
  const pubkey = Buffer.from(raw.subarray(45));
  C.decodePoint(pubkey); // throws if it is not a point
  const std = Buffer.concat([Buffer.from(version, 'hex'), raw.subarray(4)]);
  const fingerprint = Buffer.from(m[1], 'hex');
  return {
    text: `[${fingerprint.toString('hex')}${pathText(path)}]${C.base58check(std)}`,
    fingerprint, path, pubkey, chainCode: Buffer.from(raw.subarray(13, 45)),
    depth: raw[4], childNumber: raw.readUInt32BE(9),
  };
}

// ---------------------------------------------------------------- terms, §6.6
function checkTerms(t, participants) {
  const bad = (why) => { throw new Error(why); };
  if (t.n !== participants) bad('n is not the participant count');
  if (!(t.m >= 1 && t.m <= t.n)) bad('threshold');
  if (t.script_type !== 0 && t.script_type !== 2) bad('script type');
  if (![0, 1, 2].includes(t.network)) bad('network');
  if (!(t.account >= 0 && t.account < HARD)) bad('account');
}
const termsPath = (t) =>
  [48, t.network === 0 ? 0 : 1, t.account, t.script_type === 0 ? 2 : 1].map((n) => n + HARD);

function checkOriginAgrees(key) {
  if (key.depth !== key.path.length) throw new Error('depth does not agree with the path');
  if (key.depth && key.childNumber !== key.path.at(-1)) throw new Error('child number does not agree with the path');
}
// Converts a device's export for these terms (the sender's side).
function keyForTerms(input, terms) {
  const key = parseKey(input, terms.network);
  if (pathText(key.path) !== pathText(termsPath(terms))) throw new Error('path is not the one the terms require');
  checkOriginAgrees(key);
  return key;
}
// Accepts only canonical text (the receiver's side).
function receiveContribution(text, terms) {
  const key = keyForTerms(text, terms);
  if (key.text !== text) throw new Error('not canonical');
  return key;
}

// ---------------------------------------------------------------- assembly, steps 2 to 6
const byText = (a, b) => Buffer.compare(Buffer.from(a.text), Buffer.from(b.text));
const wrap = (scriptType, inner) => (scriptType === 0 ? `wsh(${inner})` : `sh(wsh(${inner}))`);

// A wallet: { m, scriptType, network, keys (sorted), descriptor, hash }.
function assemble(m, scriptType, network, keyList) {
  const keys = [...keyList].sort(byText);
  if (new Set(keys.map((k) => k.pubkey.toString('hex'))).size !== keys.length) throw new Error('duplicate key');
  const inner = (list, tail) => wrap(scriptType, `sortedmulti(${[m, ...list.map((k) => k + tail)].join(',')})`);
  const texts = keys.map((k) => k.text);
  const descriptor = withChecksum(inner(texts, '/<0;1>/*'));
  const w = { m, scriptType, network, keys, descriptor, hash: C.sha256(C.ascii(descriptor)), derived: new Map() };
  w.policy = inner(texts.map((_, i) => `@${i}`), '/**');
  w.bsms = () => ['BSMS 1.0', withChecksum(inner(texts, '/**')), '/0/*,/1/*', at(w, 0, 0).address, ''].join('\n');
  return w;
}

// ---------------------------------------------------------------- derivation, scripts, addresses
function ckdPub(pubkey, chainCode, index) { // BIP-32 public derivation
  const I = C.hmacSha512(chainCode, Buffer.concat([pubkey, C.u32be(index)]));
  if (C.toBig(I.subarray(0, 32)) >= C.N) throw new Error('invalid child');
  const tweak = C.decodePoint(C.publicFromSecret(I.subarray(0, 32)));
  return { pubkey: C.encodePoint(C.addPoints(tweak, C.decodePoint(pubkey))), chainCode: I.subarray(32) };
}
const pushNumber = (n) => (n <= 16 ? Buffer.from([0x50 + n]) : Buffer.from([1, n]));

// Everything about the wallet's address at /branch/index.
function at(w, branch, index) {
  const id = `${branch}/${index}`;
  let d = w.derived.get(id);
  if (d) return d;
  const members = w.keys.map((k, owner) => { // owner: which key of the wallet this public key comes from
    const b = ckdPub(k.pubkey, k.chainCode, branch);
    const pubkey = ckdPub(b.pubkey, b.chainCode, index).pubkey;
    // the BIP-174 derivation value: fingerprint, then each step little-endian
    return { owner, pubkey, origin: Buffer.concat([k.fingerprint, ...[...k.path, branch, index].map(C.u32le)]) };
  }).sort((a, b) => Buffer.compare(a.pubkey, b.pubkey));
  const witnessScript = Buffer.concat([pushNumber(w.m), ...members.flatMap((x) => [C.u8(33), x.pubkey]),
    pushNumber(members.length), C.u8(0xae)]);
  const program = Buffer.concat([Buffer.from([0, 32]), C.sha256(witnessScript)]);
  d = { branch, index, members, witnessScript };
  if (w.scriptType === 0) {
    d.redeemScript = null;
    d.scriptPubKey = program;
    d.address = C.segwitV0Address(w.network === 0 ? 'bc' : 'tb', program.subarray(2));
  } else {
    d.redeemScript = program;
    d.scriptPubKey = Buffer.concat([Buffer.from([0xa9, 20]), C.hash160(program), C.u8(0x87)]);
    d.address = C.base58check(Buffer.concat([C.u8(w.network === 0 ? 0x05 : 0xc4), C.hash160(program)]));
  }
  w.derived.set(id, d);
  return d;
}

// ---------------------------------------------------------------- import for signing
function parseDescriptor(input, network) {
  let text = input.trim();
  const hashAt = text.indexOf('#');
  if (hashAt >= 0) {
    if (descriptorChecksum(text.slice(0, hashAt)) !== text.slice(hashAt + 1)) throw new Error('checksum');
    text = text.slice(0, hashAt);
  }
  const m = /^(wsh|sh\(wsh)\(sortedmulti\(([1-9]\d?),([^()]+)\)\)(\)?)$/.exec(text);
  if (!m || (m[1] === 'wsh') !== (m[4] === '')) throw new Error('script');
  const scriptType = m[1] === 'wsh' ? 0 : 2;
  const threshold = Number(m[2]);
  const tails = new Set();
  const keys = m[3].split(',').map((expr) => {
    const e = /^(\[[^\]]*\][^/]+)(\/.*)$/.exec(expr);
    if (!e) throw new Error('key without origin information');
    tails.add(e[2]);
    return parseKey(e[1], network);
  });
  if (keys.length > (scriptType === 0 ? 20 : 15)) throw new Error('too many keys');
  if (threshold > keys.length) throw new Error('threshold');
  if (tails.size !== 1) throw new Error('branches');
  return { wallet: assemble(threshold, scriptType, network, keys), tail: [...tails][0] };
}
// `texts` is one descriptor, or a receive and change pair.
function importWallet(texts, network) {
  const parts = (Array.isArray(texts) ? texts : [texts]).map((t) => parseDescriptor(t, network));
  if (parts.length === 1) {
    if (!['/**', '/<0;1>/*'].includes(parts[0].tail)) throw new Error('branches');
  } else if (parts.length !== 2 || parts.map((p) => p.tail).sort().join() !== '/0/*,/1/*'
    || parts[0].wallet.descriptor !== parts[1].wallet.descriptor) throw new Error('branches');
  return parts[0].wallet;
}

module.exports = {
  HARD, descriptorChecksum, parseKey, checkTerms, termsPath, keyForTerms, receiveContribution, assemble, at, importWallet, pathText,
};

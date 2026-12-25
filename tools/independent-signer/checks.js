'use strict';
// SPDX-License-Identifier: MIT
// Targeted checks for rules that the vectors do not reach, or not at their edge: node checks.js
// Exit code 1 if anything fails.
const P = require('./psbt');
const E = require('./envelope');
const C = require('./crypto');
const W = require('./wallet');
const Code = require('./code');
const { T } = E;
const { encodeMap } = require('./cbor');
const { Session } = require('./session');
const { rng, makeRequest, signPsbt, cast } = require('./testkit');

let passed = 0, failed = 0;
const check = (name, ok, detail = '') => { if (ok) passed++; else { failed++; console.log(`  FAIL ${name} ${detail}`); } };
const refusal = (fn) => { try { fn(); return null; } catch (x) { return x.message; } };
const title = (t) => console.log(t);
const LIMIT = 262144;

// Two or more people with a code of their own, who hold the wallet of `c`. No delay on the wire.
function session(n, c) {
  const rand = rng(7), code = cast(n).code;
  const people = Array.from({ length: n }, (_, i) => new Session({ code, sk: rand.bytes(32), r: rand.bytes(32), wallets: [c.wallet], initiator: i === 0 }));
  const net = { people, drop: null };
  net.pass = (from, out) => {
    for (const [, b] of out.send) for (const s of people) if (s !== from && s.state !== 'NEW' && !net.drop?.(from, s, b)) net.pass(s, s.receive(b));
    return out;
  };
  net.all = (fn) => people.forEach((s) => net.pass(s, fn(s)));
  net.wait = (t) => net.all((s) => s.tick(t));
  net.all((s) => s.joined());
  net.wait(10);
  net.compare = () => net.all((s) => s.sasMatch());
  return net;
}
const forge = (net, from, to, t, body, re) => net.pass(from, from.run(() => from.sendTo(from.members().find((p) => p.pk.equals(to.pk)), t, body, re)));
const envelopeSize = (body, t) => E.seal({ key: Buffer.alloc(32), channelId: Buffer.alloc(32), sender: Buffer.alloc(32, 1), recipient: Buffer.alloc(32, 2), t, ctr: 9, re: Buffer.alloc(16), plaintext: encodeMap(body) }).envelope.length;

// ---------------------------------------------------------------- §6.7 (g)
title('Request size, §6.7 (g): length + 110 for each key on each input, at most 261,000');
// [keys in the wallet, inputs]; always two people in the session, so counting people instead of keys would show
for (const [keys, inputs] of [[2, 1], [2, 2], [3, 2], [5, 7], [15, 2], [15, 12]]) {
  const c = cast(keys), { wallet, signers } = c, allowance = 110 * keys * inputs, target = 261000 - allowance;
  const guess = Math.floor(target / inputs) - 40 - 100 * keys; // any padding that needs the longest length prefix
  const base = guess >= 70000 ? guess : Math.max(1000, guess);
  const make = (more) => makeRequest(wallet, rng(9), base, more, inputs);
  const start = make(2000).length, at = (length) => make(2000 + length - start);
  for (const [delta, passes] of [[-1, true], [0, true], [1, false]]) {
    const bytes = at(target + delta), name = `${keys} keys, ${inputs} inputs, sum ${261000 + delta}`;
    check(`${name}: length`, bytes.length === target + delta, bytes.length);
    const why = refusal(() => P.checkRequest(bytes, wallet));
    check(`${name}: check`, passes ? why === null : why === 'request too large to answer', why);
    // The requester cannot send it, and a signer that gets it anyway ends refused.
    const own = session(2, c);
    own.compare();
    check(`${name}: requester`, (refusal(() => own.people[0].request(bytes, wallet.descriptor, 1)) === null) === passes);
    const net = session(2, c), [a, b] = net.people;
    net.compare();
    forge(net, a, b, T.PSBT_REQUEST, { 1: bytes, 2: wallet.hash, 3: 1 });
    check(`${name}: signer`, passes ? b.outcome === null && b.released === false : b.outcome?.outcome === 'refused' && b.outcome.code === 'validation_failure', JSON.stringify(b.outcome));
    if (delta !== 0) continue;
    // At the limit, with every key signing, the later messages still fit the transport's limit.
    const req = P.checkRequest(bytes, wallet);
    const everyKey = signers.reduce((x, k) => signPsbt(x, wallet, k), bytes);
    const response = P.buildResponse(req, everyKey);
    const final = P.combine(req, [P.checkResponse(req, response)]);
    const sizes = { request: envelopeSize({ 0: 'x'.repeat(280), 1: bytes, 2: wallet.hash, 3: 1 }, T.PSBT_REQUEST), response: envelopeSize({ 1: response }, T.PSBT_RESPONSE), final: envelopeSize({ 1: final.psbt, 2: final.txid }, T.PSBT_COMBINE) };
    for (const [k, v] of Object.entries(sizes)) check(`${name}: ${k} fits`, v <= LIMIT, v);
    console.log(`  ${keys} keys, ${inputs} inputs: psbt ${bytes.length} + ${allowance} = 261000 passes; 260999 passes; 261001 fails. Envelopes at the limit: request ${sizes.request}, response with every key ${sizes.response}, final ${sizes.final} (of ${LIMIT})`);
  }
}

// ---------------------------------------------------------------- §6.7: a key signs every input or none
title('A key that has signed one input has signed them all, §6.7');
{
  const c = cast(3), { wallet, signers } = c;
  const unsigned = makeRequest(wallet, rng(4)), base = signPsbt(unsigned, wallet, signers[0]);
  const partOf = (psbt, k) => { // psbt with signer k's signature on input 0 only
    const p = P.parse(psbt), full = P.parse(signPsbt(psbt, wallet, signers[k]));
    for (const [id, f] of full.inputs[0]) if (!p.inputs[0].has(id)) p.inputs[0].set(id, f);
    return P.serialize(p);
  };
  check('a request with part of a key fails', refusal(() => P.checkRequest(partOf(base, 1), wallet)) !== null);
  check('the requester removes that part, and only that', P.removePartSigned(partOf(base, 1), wallet).equals(base));
  check('nothing to remove changes nothing', P.removePartSigned(base, wallet).equals(base));
  const req = P.checkRequest(base, wallet), one = signPsbt(base, wallet, signers[1]);
  check('a response with one whole key and part of another fails', refusal(() => P.checkResponse(req, partOf(one, 2))) !== null);
  check('a response with one whole key passes', refusal(() => P.checkResponse(req, one)) === null);
  check('the signer leaves out a key that its device used on some inputs only', P.buildResponse(req, partOf(one, 2)).equals(one));
  check('the signer builds no response from part of one key', refusal(() => P.buildResponse(req, partOf(base, 1))) !== null);
}

// ---------------------------------------------------------------- §6.7: fields of a finalized input
title('A finalized input carries exactly its UTXO fields and final script fields, §6.7');
{
  const c = cast(3), { wallet, psbt } = c, req = P.checkRequest(psbt, wallet);
  const good = P.combine(req, [P.checkResponse(req, c.signed[1])]);
  const change = (fn) => { const p = P.parse(good.psbt); fn(p.inputs[1]); return P.serialize(p); };
  const why = (b) => refusal(() => P.checkCombine(req, b, good.txid));
  check('as built', why(good.psbt) === null);
  check('a witness UTXO that the request had is missing', why(change((m) => m.delete('01'))) !== null);
  check('the previous transaction is missing', why(change((m) => m.delete('00'))) !== null);
  check('the witness script is kept', why(change((m) => m.set('05', req.psbt.inputs[1].get('05')))) !== null);
  check('a proprietary field is added', why(change((m) => P.setField(m, C.u8(0xfc), Buffer.from('00')))) !== null);
  check('an empty final scriptSig under P2WSH', why(change((m) => P.setField(m, C.u8(7), Buffer.alloc(0)))) !== null);
}

{
  // P2SH-P2WSH: the final scriptSig is required, and must be the right one.
  const c = cast(3), { signers } = c, wallet = W.assemble(2, 2, 1, signers.map((s) => W.parseKey(s.text, 1)));
  const psbt = signPsbt(makeRequest(wallet, rng(11)), wallet, signers[0]), req = P.checkRequest(psbt, wallet);
  const good = P.combine(req, [P.checkResponse(req, signPsbt(psbt, wallet, signers[1]))]);
  const why = (fn) => { const p = P.parse(good.psbt); fn(p.inputs[1]); return refusal(() => P.checkCombine(req, P.serialize(p), good.txid)); };
  check('P2SH-P2WSH: as built', why(() => {}) === null);
  check('P2SH-P2WSH: no final scriptSig', why((m) => m.delete('07')) !== null);
  check('P2SH-P2WSH: an empty final scriptSig', why((m) => P.setField(m, C.u8(7), Buffer.alloc(0))) !== null);
}
{
  // PSBT_COMBINE without txid.
  const c = cast(5), { wallet, psbt, signers } = c, req = P.checkRequest(psbt, wallet); // 3 of 5; one has signed
  const one = signPsbt(psbt, wallet, signers[1]), p = P.parse(one);
  const extra = [...P.parse(signPsbt(psbt, wallet, signers[2])).inputs[0]].find(([k]) => k.startsWith('02') && !p.inputs[0].has(k));
  check('PSBT_COMBINE without txid passes', refusal(() => P.checkCombine(req, one)) === null);
  p.inputs[0].set(...extra);
  check('and fails with part of a key', refusal(() => P.checkCombine(req, P.serialize(p))) !== null);
  check('one that adds no signature fails', refusal(() => P.checkCombine(req, psbt)) === 'no new signature');
  const two = signPsbt(one, wallet, signers[2]);
  check('one with exactly the threshold fails', refusal(() => P.checkCombine(req, two)) === 'enough signatures, but not finalized');
  check('and one with more than the threshold', refusal(() => P.checkCombine(req, signPsbt(two, wallet, signers[3]))) !== null);
}

// ---------------------------------------------------------------- timers and endings
title('Timers and endings, §5.3, §6.7, §6.8, §8.2');
{
  const c = cast(3);
  const net = session(3, c), [a, b, d] = net.people;
  net.compare();
  net.pass(a, a.request(c.psbt, c.wallet.descriptor, 1));
  net.wait(600);
  net.pass(b, b.approve(c.signed[1]));
  net.wait(29.9 * 60);
  check('a signer that signed outlives the idle limit; one that did not ends', b.live && d.outcome?.code === 'timeout', `${b.state} ${d.state}`);
  net.wait(10);
  check('and learns the result when the requester\'s idle limit makes it combine', a.outcome.outcome === 'finalized' && b.outcome?.outcome === 'finalized', JSON.stringify([a.outcome, b.outcome]));
}
{
  const c = cast(3), net = session(3, c), [a, b, d] = net.people;
  net.compare();
  net.pass(a, a.request(c.psbt, c.wallet.descriptor, 1));
  net.pass(b, b.decline());
  net.pass(d, d.approve(c.signed[2]));
  check('one that declined ignores PSBT_COMBINE', b.outcome.outcome === 'declined' && d.outcome.outcome === 'finalized');
}
{
  const c = cast(2), rand = rng(3);
  const make = () => new Session({ code: c.code, sk: rand.bytes(32), r: rand.bytes(32) });
  const a = make(), others = [make(), make()];
  const waiting = a.joined();
  check('the waiting screen says what to do if others are comparing', waiting.events.some(([e]) => e === 'waiting_screen'));
  const hellos = others.map((s) => s.joined().send[0][1]);
  for (const h of [...hellos, ...hellos]) a.receive(h);
  const end = a.tick(10);
  check('too many answers: the user is told, nothing is sent', end.outcome?.code === 'unexpected_participant' && end.send.length === 0 && end.events.some(([e]) => e === 'tell_the_others'));
  check('no afterglow for an outcome before the freeze', a.state === 'OVER' && a.receive(hellos[0]).send.length === 0 && a.rejoined().send.length === 0);
  const w = make();
  w.joined();
  const no = w.sasDiffer();
  check('someone still waiting can choose "does not match"; it ends silently', no.outcome?.code === 'sas_mismatch' && no.send.length === 0);
}
{
  // §6.2: a reserved type ahead of a gap waits like any other envelope.
  const c = cast(2), net = session(2, c), [a, b] = net.people;
  const p = a.members()[0], skip = (t, ctr) => E.seal({ key: p.key, channelId: a.channelId, sender: a.pk, recipient: p.pk, t, ctr, plaintext: encodeMap({}) }).envelope;
  const out = b.receive(skip(20, 3));
  check('a reserved type ahead of a gap asks for a resend', !b.outcome && out.send.length === 1 && E.isHello(out.send[0][1]));
  check('the same type in its turn is an ABORT', b.receive(skip(20, 2)).outcome?.code === 'unsupported_type');
}

{
  // §6.2: the check opens step 6, before the body is decoded and before the round rule.
  const c = cast(2);
  const raw = (t, round, plaintext) => { // seal() writes only round 0, so this envelope is built by hand
    const net = session(2, c), [a, b] = net.people, p = a.members()[0], ctr = 2;
    const header = { 1: 1, 2: t, 3: a.channelId.subarray(0, 8), 4: a.id, 5: b.id, 6: ctr, 10: round };
    const nonce = Buffer.concat([C.u8(Buffer.compare(a.pk, b.pk) < 0 ? 0 : 1), Buffer.alloc(3), C.u64be(ctr)]);
    return b.receive(encodeMap({ ...header, 9: C.gcmSeal(p.key, nonce, encodeMap(header), plaintext) })).outcome?.code;
  };
  const empty = encodeMap({}), broken = Buffer.from('ff', 'hex');
  check('a reserved type with a body that does not decode', raw(20, 0, broken) === 'unsupported_type');
  check('a reserved type with another round', raw(20, 1, empty) === 'unsupported_type');
  check('for comparison, a known type with each fault', raw(18, 0, broken) === 'decode_failure' && raw(18, 1, encodeMap({ 1: 4 })) === 'validation_failure');
}
{
  // §8.2: sending a new envelope restarts the sender's idle clock; a resend does not.
  const c = cast(3), MIN = 60;
  const start = () => { const net = session(3, c); net.compare(); return net; };
  let net = start(), [a, b, d] = net.people;
  net.wait(20 * MIN);
  net.pass(a, a.request(c.psbt, c.wallet.descriptor, 1));
  net.wait(24 * MIN);
  check('44 minutes after the comparison, 24 after the request: all still there', a.live && b.live && d.live);
  net.wait(MIN);
  check('25 minutes after the request: the signers stop asking, the requester is still there', a.live && [b, d].every((s) => s.outcome?.code === 'timeout' && s.outcome.signature_may_have_been_sent === false));
  check('and can no longer approve', refusal(() => b.approve(c.signed[1])) !== null);
  net.wait(5 * MIN);
  check('30 minutes after the request: the requester stops', a.outcome?.outcome === 'incomplete');

  net = start(); [a, b, d] = net.people;
  net.wait(29 * MIN);
  check('a signer that has no request yet keeps the 30 minutes', b.live);

  // A request that passes its checks but comes after 110 minutes is never shown.
  net = start(); [a, b, d] = net.people;
  for (let i = 0; i < 5; i++) { net.wait(20 * MIN); net.all((s) => s.run(() => s.sendAll(200, {}))); net.all((s) => { for (const p of s.held.values()) p.types.clear(); return { send: [] }; }); }
  net.wait(11 * MIN);
  check('without a request a joiner is still there at 111 minutes', b.live);
  const late = b.receive(a.run(() => a.sendTo(a.members().find((p) => p.pk.equals(b.pk)), T.PSBT_REQUEST, { 1: c.psbt, 2: c.wallet.hash, 3: 1 })).send[0][1]);
  check('a request that comes then is not shown, and nothing is sent', late.outcome?.outcome === 'incomplete' && late.send.length === 0 && !late.events.some(([e]) => e === 'show_request'));

  net = start(); [a, b, d] = net.people;
  net.wait(20 * MIN);
  a.rejoined();                              // a resend that reaches nobody
  net.all((s) => s.tick(10 * MIN));
  check('a resend does not restart the idle clock', a.outcome?.code === 'timeout');

  // §8.2: no request later than 90 minutes after the freeze.
  net = start(); [a, b, d] = net.people;
  const talk = (n) => { for (let i = 0; i < n; i++) { net.wait(18 * MIN); net.all((s) => s.run(() => s.sendAll(200, {}))); net.all((s) => { for (const p of s.held.values()) p.types.clear(); return { send: [] }; }); } };
  talk(4); net.wait(17 * MIN); a.tick(2 * MIN);
  check('a request at 91 minutes is refused by the requester itself', a.live && /too late/.test(refusal(() => a.request(c.psbt, c.wallet.descriptor, 1)) ?? ''));

  // §8.2: the total limit is 115 minutes for a requester and 120 for everyone else.
  const alive = (n, who, x) => { for (let i = 0; i < n; i++) { net.wait(20 * MIN); net.pass(who, who.run(() => who.sendTo(who.members().find((p) => p.pk.equals(x.pk)), 200, {}))); } };
  net = start(); [a, b, d] = net.people;
  net.pass(a, a.request(c.psbt, c.wallet.descriptor, 1));
  net.pass(b, b.approve(c.signed[1]));
  alive(5, d, a);
  net.wait(14 * MIN);
  check('the requester still waits at 114 minutes', a.live && b.live);
  net.wait(MIN);
  check('it finishes at 115, and the signer that waited has the result', a.outcome?.outcome === 'finalized' && b.outcome?.outcome === 'finalized' && a.outcome.txid === b.outcome.txid);

  net = start(); [a, b, d] = net.people;
  net.pass(a, a.request(c.psbt, c.wallet.descriptor, 1));
  net.pass(b, b.approve(c.signed[1]));
  net.drop = (from) => from === a;           // the result never arrives
  b.tick(119.8 * MIN);                       // each clock also holds the 10 seconds before the freeze
  check('a signer that signed waits past 115 minutes', b.live);
  b.tick(MIN);
  check('and stops at 120', b.outcome?.code === 'timeout' && b.outcome.signature_may_have_been_sent);

  net = start(); [a, b, d] = net.people;
  net.pass(a, a.openSetup({ m: 2, script_type: 0, network: 1, account: 0 }));
  alive(5, d, a);
  net.wait(16 * MIN);
  check('the initiator of a setup is no requester: still there at 116 minutes', a.live);

  net = start(); [a, b, d] = net.people;
  alive(5, d, a);
  net.wait(16 * MIN);
  check('no request can be opened once no signer may answer it (this client\'s reading)', a.live && refusal(() => a.request(c.psbt, c.wallet.descriptor, 1)) !== null);
}
{
  // §6.8: "does not match" is there from joining until an outcome.
  const c = cast(2), one = () => { const net = session(2, c); return [net, ...net.people]; };
  const ended = (s) => s.outcome?.outcome === 'aborted' && s.outcome.code === 'sas_mismatch';
  {
    const rand = rng(5), [a, b] = [0, 1].map(() => new Session({ code: c.code, sk: rand.bytes(32), r: rand.bytes(32) }));
    const [, hb] = [a, b].map((s) => s.joined().send[0][1]);
    a.receive(hb); a.receive(hb);
    const out = a.sasDiffer();
    check('after the freeze and before the string: an ABORT goes out', ended(a) && out.send.length === 1 && !E.isHello(out.send[0][1]));
  }
  {
    const [net, a, b] = one();
    net.compare();
    net.pass(b, b.sasDiffer());
    check('after "matches", before anything is opened', ended(a) && ended(b));
  }
  {
    const [net, a, b] = one();
    net.compare();
    net.pass(a, a.openSetup({ m: 2, script_type: 0, network: 1, account: 0 }));
    net.pass(b, b.sasDiffer());
    check('in the middle of a setup', ended(a) && ended(b));
    check('not after any other outcome', refusal(() => b.sasDiffer()) !== null);
  }
  {
    const agreed = () => {
      const [net, a, b] = one(), keys = c.signers.map((k) => k.text);
      net.compare();
      net.pass(a, a.openSetup({ m: 2, script_type: 0, network: 1, account: 0 }));
      net.pass(a, a.contribute(keys[0], false));
      net.pass(b, b.contribute(keys[1], false));
      return [net, a, b];
    };
    let [net, a, b] = agreed();
    check('both agreed on the wallet', a.outcome?.outcome === 'wallet_agreed' && b.outcome?.outcome === 'wallet_agreed');
    net.wait(119);
    net.pass(b, b.sasDiffer());
    check('in the afterglow of "wallet agreed": both end aborted', ended(a) && ended(b) && a.outcome.by === 'peer' && b.outcome.by === 'self');
    check('and only once', refusal(() => b.sasDiffer()) !== null);
    [net, a, b] = agreed();
    net.wait(120);
    check('not after the afterglow', refusal(() => b.sasDiffer()) !== null && b.outcome.outcome === 'wallet_agreed');
  }
  {
    const [net, a, b] = one();
    net.compare();
    net.pass(a, a.request(c.psbt, c.wallet.descriptor, 1));
    net.drop = (from) => from === b;         // the response is lost; the ABORT too
    b.approve(c.signed[1]);
    b.sasDiffer();
    check('after a signature: aborted, and the record of the signature stays', ended(b) && b.outcome.signature_may_have_been_sent === true);
  }
  {
    const c3 = cast(3), net = session(3, c3), [a, b] = net.people;
    net.compare();
    net.pass(a, a.request(c3.psbt, c3.wallet.descriptor, 1));
    net.pass(b, b.approve(c3.signed[1]));
    const out = net.pass(a, a.sasDiffer());
    check('a requester that holds a signature aborts and does not combine', ended(a) && ended(b) && out.send.every(([, m]) => E.readEnvelope(m).t === T.ABORT));
  }
}

// ---------------------------------------------------------------- §5.1, §5.1a: codes
title('Supplied codes, §5.1a');
{
  const rand = rng(12), ALL = 'abcdefghijklmnopqrstuvwxyz0123456789', reads = (s) => refusal(() => Code.parse(s)) === null;
  const some = (n) => [...rand.bytes(n)].map((b) => ALL[b % 36]).join('');
  const like = (c) => '01ilo'.includes(c) ? Code.SET['01ilo'.indexOf(c)] : c; // the character with the same value modulo 31
  const slips = { substitutions: 0, unseen: new Set(), swaps: 0, unseenSwaps: [] };
  for (let n = 10; n <= 64; n++) {
    const { code } = Code.supply(n === 40 ? ALL + 'q0o2' : some(n), 2 + n % 14), L = code.length;
    for (let i = 0; i < L; i++) {
      for (const c of ALL) {
        if (c === code[i]) continue;
        slips.substitutions++;
        if (reads(code.slice(0, i) + c + code.slice(i + 1))) slips.unseen.add([c, code[i]].sort().join(''));
      }
      if (i + 1 === L || code[i] === code[i + 1]) continue;
      slips.swaps++;
      if (reads(code.slice(0, i) + code[i + 1] + code[i] + code.slice(i + 2)) && like(code[i]) !== like(code[i + 1])) slips.unseenSwaps.push(`${L}:${i + 1}`);
    }
  }
  check('one wrong character passes only as 0/2, 1/3, i/4, l/5 or o/6', [...slips.unseen].sort().join() === '02,13,4i,5l,6o', [...slips.unseen].sort().join());
  check('swapped neighbors always show, the last character of the secret and the check included', slips.unseenSwaps.length === 0, slips.unseenSwaps.join());
  // The random codes above rarely end in a pair where both characters may be a check character; here every such pair, at every length.
  let ends = 0, missed = 0;
  for (let n = 10; n <= 64; n++) {
    const body = 'u3' + some(n - 1);
    for (const a of Code.SET) {
      const b = [...Code.SET].find((c) => reads(body + a + c));
      if (a !== b) { ends++; if (reads(body + b + a)) missed++; }
    }
  }
  check('the last two characters, swapped, at every length', ends > 1500 && missed === 0, `${missed} of ${ends}`);
  console.log(`  ${slips.substitutions} substitutions, ${slips.swaps} swaps, codes of 13 to 67 characters`);

  const reason = (fn) => refusal(fn) ?? 'accepted';
  check('secrets of 9, 10, 64 and 65 characters', [9, 10, 64, 65].map((n) => reason(() => Code.supply(some(n), 3))).join() === 'length,accepted,accepted,length');
  const body = (n) => 'u3' + some(n); // some check character fits, if the length does
  check('codes of 12, 13, 67 and 68 characters that begin with u', [9, 10, 64, 65].map((n) => { const b = body(n); return [...Code.SET].filter((c) => reads(b + c)).length; }).join() === '0,1,1,0');
  const why = (code) => reason(() => Code.parse(code));
  check('too short or too long is said as such, whatever else is wrong', ['u', 'u2bitcoin202', body(9) + 'o', 'uz' + some(9), body(65) + '2', 'uz' + some(66)].every((x) => why(x) === 'length'));
  check('then the count, then a check character outside the set, then a wrong one', ['uzriverstone88lampo', 'u3riverstone88lampo', 'u3riverstone88lampm'].map(why).join() === 'count,character,check');
  check('counts of 1 and 16', [1, 16].every((n) => reason(() => Code.supply('riverstone88', n)) === 'count'));
  let both = 0;
  for (let i = 0; i < 5000; i++) { const g = Code.generate(2 + i % 14), p = Code.parse(g); if (g[0] === 'u' || 'secret' in p || g.length !== 12) both++; }
  check('no generated code reads as a supplied one', both === 0 && ![...Code.SET].slice(0, 14).includes('u'));
  check('what normalization took out of a secret is reported', Code.supply('caf\u00e9 river-stone 88', 3).lost === '\u00e9' && Code.supply("river-stone, '88'\n", 3).lost === '');
  let short; try { Code.supply('река lamp 88', 3); } catch (x) { short = x; }
  check('also when too little is left', short?.message === 'length' && short.lost.length === 4 && short.secret === 'lamp88');
  check('a whole code typed as the secret is noticed', ['u3-riverstone88lamp-n', '37k4-m2xq-tb9a'].every((x) => Code.supply(x, 3).isCode) && !Code.supply('riverstone88lamp', 3).isCode);
  // The same word typed on two systems, as one code point or as two: two rooms (§5.1a, joining with secret and number).
  check('an accented letter gives two codes, by how the system writes it', new Set(['NFC', 'NFD'].map((f) => Code.supply('caf\u00e9 riverstone'.normalize(f), 3).code)).size === 2);
}
title('The easy-to-guess alert, §5.1a');
{
  // Left-out characters still take part in later runs and steps, and an earlier run may overlap: `ababa` counts 4.
  check('a run that overlaps the earlier one', Code.counted('abaxababa') === 7 && Code.counted('ababa') === 4);
  check('left-out characters still count as neighbors', Code.counted('abcdx') === 3 && Code.counted('abcdef') === 2);
  check('steps up, down, by two and by none', ['123', 'cba', '246', 'aaa'].every((s) => Code.counted(s) === 2));
  const digits = '35162645132466152433', c = cast(2);
  check('20 digits pass, and a word with them; 19 and a word do not', !Code.easyToGuess('02238755421427269120') && !Code.easyToGuess('x02238755421427269120dice') && Code.easyToGuess('0223875542142726912') && Code.easyToGuess('0223875542142726912dice'));
  check('only counted digits are digits: 20 of them, one left out', Code.counted(digits.slice(0, 19) + '3') === 19 && Code.easyToGuess(digits.slice(0, 19) + '3' + 'lamp'));
  const at = (code, more) => new Session({ code, wallets: [c.wallet], ...more }), told = (out) => out.events.map(([e]) => e).join();
  const { code } = Code.supply('river stone 88 lamp', 2), dice = Code.supply('3516264513246615243314562', 2).code;
  const s = at(Code.display(code)), first = s.prepare();
  check('the user is told before the program connects', told(first) === 'easy_to_guess' && first.send.length === 0 && s.state === 'NEW' && !told(s.joined()).includes('easy_to_guess'));
  check('a supplied code cannot be joined without that step', [code, dice].every((x) => refusal(() => at(x).joined()) !== null) && refusal(() => at(c.code).joined()) === null);
  check('no alert: a joiner is still told that a person made the code', told(at(dice).prepare()) === 'made_by_a_person');
  check('and whoever starts with it, or uses a generated code, is not', told(at(dice, { initiator: true }).prepare()) === '' && told(at(c.code).prepare()) === '');
  check('a code built from secret and number: told that these may differ, and no initiator', (() => { const x = at(dice, { built: true }); x.prepare(); return told(x.joined()).includes('code_may_differ') && !x.initiator; })());
  // §5.1a against §6.8: two people who agreed on a secret in person may both press "start".
  const [a, b] = [0, 1].map(() => new Session({ code, initiator: true, wallets: [c.wallet] })), events = [];
  const pass = (from, out) => { const to = from === a ? b : a; events.push(...out.events.map(([e]) => e)); for (const [, m] of out.send) if (to.state !== 'NEW') pass(to, to.receive(m)); };
  for (const x of [a, b]) { x.prepare(); pass(x, x.joined()); }
  for (const x of [a, b]) pass(x, x.sasMatch());
  pass(a, a.openSetup({ m: 2, script_type: 0, network: 1, account: 0 }));
  check('two starters: nobody is asked to type the string, and the opening aborts both', !events.includes('type_string_heard') && [a, b].every((x) => x.outcome?.code === 'role_conflict'));
}

console.log(`checks: ${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;

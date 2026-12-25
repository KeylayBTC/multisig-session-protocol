'use strict';
// SPDX-License-Identifier: MIT
// Message sequences for spec problems (FINDINGS-round1.md to FINDINGS-round5.md).
// R1 to R7 replay round 1's problems, N1 to N5 round 2's, T1 and T2 round 3's, F1 and F2 round 4's;
// G1 and G2 are new in round 5. F3 of round 4 is gone: the text has closed that case.
// Each runs the clients of this directory, which follow the text, and prints what happens.
const P = require('./psbt');
const E = require('./envelope');
const { T } = E;
const { encodeMap } = require('./cbor');
const { Session } = require('./session');
const { rng, makeRequest, signPsbt, cast } = require('./testkit');

// A relay without delay. room.people: name -> session; room.log: every message, as a relay sees it.
function room(n, names, options = {}) {
  const c = cast(n), rand = rng(99), people = {}, log = [];
  const deliver = (from, out) => {
    for (const [, bytes] of out.send) {
      log.push([from, bytes]);
      if (r.drop?.(from, bytes)) continue;
      for (const [name, s] of Object.entries(people)) if (name !== from) deliver(name, s.receive(bytes));
    }
  };
  const r = {
    c, people, log, deliver, drop: null,
    join(name, initiator = name === 'A' && !options.noInitiator) {
      people[name] = new Session({ code: c.code, sk: rand.bytes(32), r: rand.bytes(32), wallets: [c.wallet], initiator });
      deliver(name, people[name].joined());
    },
    all(fn) { for (const [name, s] of Object.entries(people)) deliver(name, fn(s, name)); },
    wait(seconds) { this.all((s) => s.tick(seconds)); },
    say(name, out) { deliver(name, out); },
    show() { return Object.entries(people).map(([name, s]) => `${name}: ${s.outcome ? s.outcome.outcome + (s.outcome.code ? '/' + s.outcome.code : '') : s.state}`).join(', '); },
  };
  for (const name of names) r.join(name);
  r.wait(10); // the roll call that the last arrival opened
  return r;
}
const sasAll = (r) => r.all((s) => (s.state === 'COMPARING' ? s.sasMatch() : { send: [], events: [] }));
// Sends any body as `s`, the way a client that breaks the rules could.
const forge = (s, to, t, body, re) => s.run(() => s.sendTo(s.members().find((p) => p.pk.equals(to.pk)), t, body, re));
const title = (t) => console.log(`\n${t}`);

title('R1. A requester asks two signers for two different transactions (§6.7): still possible; the text now says so');
{
  const r = room(3, 'ABC'), { A, B, C: D } = r.people, { wallet, signers } = r.c;
  sasAll(r);
  const txs = [1, 2].map((seed) => signPsbt(makeRequest(wallet, rng(seed)), wallet, signers[0]));
  [B, D].forEach((s, i) => r.say('A', forge(A, s, T.PSBT_REQUEST, { 1: txs[i], 2: wallet.hash, 3: 1 })));
  const ids = [B, D].map((s) => P.txidOf(s.req.psbt.tx).reverse().toString('hex').slice(0, 16));
  console.log(`   B is shown txid ${ids[0]}…, C is shown txid ${ids[1]}…: only a spoken comparison of the txid (a SHOULD) catches it`);
}

title('R2. The initiator reloads in the waiting room (§6.8): the user now says "I started this session"');
{
  const r = room(2, 'A');
  delete r.people.A; r.join("A'", true); // the new page, told by its user that they started it
  r.join('B'); r.wait(10); sasAll(r);
  r.say("A'", r.people["A'"].openSetup({ m: 2, script_type: 0, network: 1, account: 0 }));
  console.log(`   ${r.show()}`);
}

title('R3. A reload while a roll call is open (§5.3, §8.3): three people');
{
  const r = room(3, 'A');
  r.join('C'); delete r.people.C; r.join("C'");                  // C reloads before anyone has frozen
  console.log(`   A holds ${r.people.A.held.size} others and is ${r.people.A.state}; the new arrival reopened the roll call`);
  r.join('B'); r.wait(10);
  console.log(`   B joins, 10 s later: ${r.show()}; A's members: ${r.people.A.members().length}`);
}

title('R4. A relay without the code replays the hello of a page that reloaded (§5.3)');
{
  const r = room(2, 'AB');
  const stale = new Session({ code: r.c.code, sk: rng(5).bytes(32), r: rng(6).bytes(32) }).joined().send[0][1];
  sasAll(r);
  r.deliver('relay', { send: [['*', stale]] });
  console.log(`   ${r.show()}; the text now says this may be a replay, not only someone with the code`);
}

title('R5. A reserved type (§6.2): now an ABORT, so no second ERROR is ever needed');
{
  const r = room(2, 'AB'), { A } = r.people;
  sasAll(r);
  r.say('A', A.run(() => {
    const p = A.members()[0];
    const { envelope } = E.seal({ key: p.key, channelId: A.channelId, sender: A.pk, recipient: p.pk, t: 20, ctr: ++p.ctrOut, plaintext: encodeMap({}) });
    A.out.send.push([p.id, envelope]);
  }));
  console.log(`   ${r.show()}`);
}

title('R6. A request too large for the responses (§6.7 g)');
{
  const r = room(2, 'AB'), { A, B } = r.people, { wallet, signers } = r.c;
  sasAll(r);
  const psbt = signPsbt(makeRequest(wallet, rng(3), 130380), wallet, signers[0]);
  let why;
  try { A.request(psbt, wallet.descriptor, 1); } catch (x) { why = x.message; }
  console.log(`   ${psbt.length} bytes: the requester's own checks refuse it ("${why}"); B would end refused`);
  void B;
}

title('R7. A signer whose key has signed already: ERROR nothing_to_add (§6.7)');
{
  const r = room(2, 'AB'), { A, B } = r.people, { wallet, psbt } = r.c;
  sasAll(r);
  r.say('A', A.request(psbt, wallet.descriptor, 1));
  r.say('B', B.decline('nothing_to_add'));
  console.log(`   ${r.show()}`);
}

title('N1. The requester combines when its idle timer runs out (§6.7): a signer that signed now waits for it (§8.2)');
{
  const r = room(3, 'ABC'), { A, B } = r.people, { wallet, psbt, signed } = r.c;
  sasAll(r);
  r.say('A', A.request(psbt, wallet.descriptor, 1));
  r.wait(10);
  r.say('B', B.approve(signed[1]));     // B answers at 10 s; C's user is still reading
  r.wait(1795);
  console.log(`   after 30 minutes from the request: ${r.show()}`);
  r.wait(10);
  console.log(`   10 s later: ${r.show()}; B's record: signature may have been sent = ${B.outcome.signature_may_have_been_sent}`);
  console.log('   B learns that the payment is final; C, who never answered, had stopped on its own idle timer');
}

title('N2. A key that has signed some inputs but not all (§6.7 f): the requester removes its signatures first');
{
  const r = room(2, 'AB'), { A, B } = r.people, { wallet, signers } = r.c;
  sasAll(r);
  // The request carries B's signature on input 0 only, from an earlier session.
  const base = signPsbt(makeRequest(wallet, rng(4)), wallet, signers[0]);
  const both = P.parse(signPsbt(base, wallet, signers[1])), req = P.parse(base);
  for (const [k, f] of both.inputs[0]) if (!req.inputs[0].has(k)) req.inputs[0].set(k, f);
  const partial = P.serialize(req);
  r.say('A', A.request(partial, wallet.descriptor, 1));
  r.say('B', B.approve(signPsbt(base, wallet, signers[1])));
  console.log(`   request sent without them: ${P.serialize(A.req.psbt).equals(base)}; B signs again on every input: ${r.show()}`);
}

title('N3. A relay without the code makes a participant abort before the freeze (§5.3, ten seconds)');
{
  const r = room(2, 'A');
  const ghost = new Session({ code: r.c.code, sk: rng(7).bytes(32), r: rng(8).bytes(32) }).joined().send[0][1]; // A's page before a reload
  const toB = (b) => r.deliver('B', r.people.B.receive(b));
  r.drop = (from) => from === 'A';              // the relay holds A's messages back for a moment
  r.join('B');
  toB(ghost);                                   // the old hello is new to B, so B opens a roll call
  r.drop = null;
  toB(r.people.A.hello);                        // A's answer, late: one more arrival, the roll call opens again
  toB(ghost);                                   // a replayed hello counts as the ghost's answer
  r.deliver('A', { send: [['*', r.people.A.hello]] });
  r.wait(10);
  console.log(`   ${r.show()}: B ends before its freeze and tells its user that someone else holds the code or a hello was replayed, and to tell A`);
  r.wait(1800);
  console.log(`   30 minutes later: ${r.show()}`);
}

title('N4. A finalized PSBT_COMBINE that keeps the other fields: too large, and now forbidden (§6.7)');
{
  const n = 15, c = cast(n), { wallet, signers } = c;
  const unpadded = signPsbt(makeRequest(wallet, rng(9), 0), wallet, signers[0]).length;
  const pad = Math.floor((261000 - 110 * n * 2 - unpadded) / 2);
  const reqBytes = signPsbt(makeRequest(wallet, rng(9), pad), wallet, signers[0]);
  const req = P.checkRequest(reqBytes, wallet, { skipRoom: true });
  const allSigned = P.parse(signers.slice(1).reduce((b, k) => signPsbt(b, wallet, k), reqBytes));
  const fin = P.parse(P.combine(req, [P.checkResponse(req, P.serialize(allSigned))]).psbt);
  // A requester that keeps every field (which the text now forbids) adds the final ones.
  fin.inputs.forEach((m, i) => { for (const [k, f] of m) allSigned.inputs[i].set(k, f); });
  const kept = P.serialize(allSigned);
  const env = E.seal({ key: Buffer.alloc(32), channelId: Buffer.alloc(32), sender: Buffer.alloc(32, 1), recipient: Buffer.alloc(32, 2), t: T.PSBT_COMBINE, ctr: 3, re: Buffer.alloc(16), plaintext: encodeMap({ 1: kept, 2: Buffer.alloc(32) }) }).envelope;
  console.log(`   request ${reqBytes.length} bytes passes (g); finalized COMBINE that keeps the rest: envelope ${env.length} bytes (limit 262144); a signer now refuses such an input`);
}

title('N5. A gap at a requester that holds a response: it combines, and §6.5, §6.7 and §8.2 now agree');
{
  const r = room(3, 'ABC'), { A, B, C: D } = r.people, { wallet, psbt, signed } = r.c;
  sasAll(r);
  r.say('A', A.request(psbt, wallet.descriptor, 1));
  r.say('B', B.approve(signed[1]));
  // A broken relay loses C's private message, every time, and passes C's ERROR, which is ahead of the gap.
  r.drop = (from, b) => from === 'C' && !E.isHello(b) && E.readEnvelope(b)?.t === 200;
  r.say('C', D.run(() => D.sendTo(D.members().find((p) => p.pk.equals(A.pk)), 200, {})));
  r.say('C', D.decline());
  r.wait(61);
  console.log(`   ${r.show()}`);
}

title('T1. The total limit (§8.2): a requester now stops at 115 minutes, so the signer that signed learns the result');
{
  const r = room(3, 'ABC'), { A, B } = r.people, { wallet, psbt, signed } = r.c;
  r.wait(84 * 60);                      // 84 minutes on the call before the comparison is done
  sasAll(r);
  r.wait(5 * 60);                       // 89 minutes: a request may be sent until 90
  r.say('A', A.request(psbt, wallet.descriptor, 1));
  r.wait(20 * 60);
  r.say('B', B.approve(signed[1]));     // 109 minutes after the freeze, the last at which it can; C never answers
  const late = [];                      // the relay holds A's message for four minutes
  r.drop = (from, b) => { if (from === 'A') late.push(b); return from === 'A'; };
  r.wait(6 * 60);
  r.drop = null;
  r.wait(4 * 60);
  for (const b of late) r.deliver('B', B.receive(b));
  console.log(`   ${r.show()}; B's record: signature may have been sent = ${B.outcome.signature_may_have_been_sent}`);
}

title('T2. Sending now restarts the idle clock (§8.2): a requester no longer stops before its signers do');
{
  const r = room(2, 'AB'), { A, B } = r.people, { wallet, psbt, signed } = r.c;
  sasAll(r);
  r.wait(20 * 60);                      // the requester's user takes 20 minutes to choose the payment
  r.say('A', A.request(psbt, wallet.descriptor, 1));
  r.wait(11 * 60);                      // B reads for 11 minutes, well inside its own 25
  console.log(`   before B answers: ${r.show()}`);
  r.say('B', B.approve(signed[1]));
  console.log(`   B approves: ${r.show()}`);
}

title('F1. PSBT_COMBINE without txid that adds no signature (§6.7): now an ABORT');
{
  const r = room(2, 'AB'), { A, B } = r.people, { wallet, psbt } = r.c;
  sasAll(r);
  r.say('A', A.request(psbt, wallet.descriptor, 1));
  r.say('A', forge(A, B, T.PSBT_COMBINE, { 1: psbt }, A.requestMid));
  console.log(`   ${r.show()}`);
}

title('F2. A requester that holds a signature chooses "does not match" (§6.8): the text now says that this discards it');
{
  const r = room(3, 'ABC'), { A, B } = r.people, { wallet, psbt, signed } = r.c;
  sasAll(r);
  r.say('A', A.request(psbt, wallet.descriptor, 1));
  r.say('B', B.approve(signed[1]));
  r.say('A', A.sasDiffer());
  console.log(`   ${r.show()}; B's record: signature may have been sent = ${B.outcome.signature_may_have_been_sent}`);
}

title('G1. A signer that was offline when the request was sent (§8.2): its 25 minutes can still end after the requester\'s 30');
{
  const r = room(2, 'AB'), { A, B } = r.people, { wallet, psbt, signed } = r.c;
  sasAll(r);
  r.drop = () => true;                  // B's connection is down
  r.say('A', A.request(psbt, wallet.descriptor, 1));
  r.wait(10 * 60);
  r.drop = null;
  r.say('B', B.rejoined());             // A resends; its idle clock runs on, B's starts now
  r.wait(21 * 60);
  console.log(`   31 minutes after the request: ${r.show()}`);
  r.say('B', B.approve(signed[1]));
  r.wait(120 * 60);
  console.log(`   B approves, to nobody: ${r.show()}; B's record: signature may have been sent = ${B.outcome.signature_may_have_been_sent}`);
}

title('G2. A signer that froze later than the requester (§8.2): the last moment for a request, 90 minutes, now lets its idle limit end first');
{
  const r = room(2, 'A'), { A } = r.people, { wallet, psbt, signed } = r.c;
  r.drop = (from) => from === 'A';      // A hears B, but B hears nothing for ten minutes
  r.join('B');
  const { B } = r.people;
  r.deliver('B', { send: [['*', B.rollCall]] }); // B's page asks again: the answer to A's roll call
  r.wait(10 * 60);
  console.log(`   A is ${A.state}, B is ${B.state}`);
  r.drop = null;
  r.say('B', B.rejoined());
  r.wait(10);
  r.wait(74 * 60);                      // on the call
  sasAll(r);
  r.wait(5 * 60);
  r.say('A', A.request(psbt, wallet.descriptor, 1));
  r.wait(27 * 60);
  console.log(`   116 minutes after A froze: ${r.show()}`);
  console.log(`   B's record: signature may have been sent = ${B.outcome?.signature_may_have_been_sent ?? false}`);
}

title('H1. Secrets that a person might choose, and that set off no alert (§5.1a)');
{
  const Code = require('./code');
  const show = (list) => { for (const [s, why] of list) { const { secret, easy } = Code.supply(s, 3); console.log(`   ${easy ? 'ALERT ' : 'silent'} ${Code.counted(secret)} of ${secret.length} counted: ${s} (${why})`); } };
  show([
    ['1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', 'the address in bitcoin\'s first block'],
    ['000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f', 'the hash of that block'],
    ['legal winner thank year wave sausage worth useful legal winner thank yellow', 'a published BIP-39 test phrase: 12 recovery words can fit'],
    ['1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p', 'columns of the keyboard'],
    ['1984-07-04 1987-12-25 2015-06-20', 'three dates in a family'],
    ['our secret code for the wallet is bitcoin2024', 'words around a poor secret'],
    ['351626451324661524331456341256 lamp', '30 rolls of a die and a word: a good one; it set the alert off under the first text of §5.1a'],
  ]);
  console.log('   and sensible ones that do set it off:');
  show([['e7c4faebdb0f1c4adbea34dc59bf6e5a', '128 random bits, written in hexadecimal: this happens to about half of them'], ['correct horse battery staple', 'four words, though everyone knows these']]);
}

title('H2. A relay that has guessed a supplied code and puts itself in the middle (§7.4, §5.1a), before anyone compares');
{
  const { code } = require('./code').supply('river stone 88 lamp', 2);
  const [a, m1, m2, b] = [true, false, true, false].map((initiator) => new Session({ code, initiator }));
  for (const [x, y] of [[a, m1], [m2, b]]) {
    const go = (from, out) => { const to = from === x ? y : x; for (const [, m] of out.send) if (to.state !== 'NEW') go(to, to.receive(m)); };
    for (const s of [x, y]) { s.prepare(); go(s, s.joined()); }
  }
  console.log(`   A sees ${a.sas}, B sees ${b.sas}; the relay holds both strings (${m1.sas === a.sas && m2.sas === b.sas}) and both people's nonces (${[m1, m2].every((m) => m.members()[0].nonce !== null)})`);
}

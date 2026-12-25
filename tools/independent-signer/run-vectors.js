'use strict';
// SPDX-License-Identifier: MIT
// Runs every file of the test vectors: node run-vectors.js [directory]
// Without a directory: ../../vectors/v1 next to this script, or else ../vectors/v1.
// Exit code 1 if anything fails.
const fs = require('node:fs');
const path = require('node:path');
const { isDeepStrictEqual } = require('node:util');
const C = require('./crypto');
const Code = require('./code');
const Cbor = require('./cbor');
const E = require('./envelope');
const W = require('./wallet');
const { Session } = require('./session');

const hex = (s) => Buffer.from(s, 'hex');
const near = path.join(__dirname, '../../vectors/v1');
const dir = process.argv[2] ?? (fs.existsSync(near) ? near : path.join(__dirname, '../vectors/v1'));

let passed, failures;
const short = (v) => { const s = JSON.stringify(v) ?? 'undefined'; return s.length > 260 ? s.slice(0, 260) + '…' : s; };
function check(name, fn) {
  try { fn(); passed++; } catch (x) { failures.push(`${name}: ${x.message}`); }
}
function same(name, got, want) {
  check(name, () => {
    const g = Buffer.isBuffer(got) ? got.toString('hex') : got;
    if (!isDeepStrictEqual(g, want)) throw new Error(`got ${short(g)}, want ${short(want)}`);
  });
}
function refuses(name, fn) {
  check(name, () => { try { fn(); } catch { return; } throw new Error('accepted'); });
}

// ---------------------------------------------------------------- one function for each file
const files = {
  'code.json'(v) {
    same('alphabet', Code.SET, v.alphabet);
    for (const g of v.generate) same(`generate ${g.participants}`, Code.generate(g.participants, g.random10), g.code);
    for (const i of v.accept.inputs) check(`accept ${JSON.stringify(i)}`, () => same('parse', Code.parse(i), { code: v.accept.code, participants: v.accept.participants }));
    const reason = (fn) => { try { fn(); return 'accepted'; } catch (x) { return x.message; } };
    for (const r of v.refuse) same(`refuse ${r.why}`, reason(() => Code.parse(r.input)), r.reason);
    const d = C.deriveFromCode(v.derive.code);
    same('salt_v1', C.SALT_V1, v.derive.salt_v1);
    same('K_code', d.kCode, v.derive.K_code);
    same('channel_id', d.channelId, v.derive.channel_id);
    // §5.1a. A made code has to survive its own display, and the alert has to be the same for its maker and for a joiner.
    const { make, accept, refuse_secret, derive, alert, no_alert } = v.supplied;
    for (const m of make) {
      const got = Code.supply(m.typed, m.participants), read = Code.parse(m.shown);
      same(`make ${m.shown}`, [got.code, Code.display(got.code), got.easy], [m.code, m.shown, m.easy_to_guess]);
      same(`join ${m.shown}`, [read.code, read.participants, Code.easyToGuess(read.secret)], [m.code, m.participants, m.easy_to_guess]);
    }
    for (const i of accept.inputs) check(`accept ${JSON.stringify(i)}`, () => { const { code, participants } = Code.parse(i); same('parse', { code, participants }, { code: accept.code, participants: accept.participants }); });
    for (const r of refuse_secret) same(`refuse secret: ${r.why}`, reason(() => Code.supply(r.secret, 3)), r.reason);
    const s = C.deriveFromCode(derive.code);
    same('supplied: K_code and channel_id', [s.kCode, s.channelId].map((b) => b.toString('hex')), [derive.K_code, derive.channel_id]);
    for (const [list, easy] of [[alert, true], [no_alert, false]]) for (const a of list) same(`${easy ? 'alert' : 'no alert'}: ${a.why}`, [Code.counted(a.secret), Code.easyToGuess(a.secret)], [a.counted, easy]);
  },
  'hello.json'(v) {
    const k = hex(v.K_code), pk = hex(v.pk), cm = E.commitment(pk, hex(v.r));
    same('commitment', cm, v.cm);
    const h = E.makeHello(k, pk, cm, v.caps);
    same('MAC input', h.subarray(0, 77), v.mac_input);
    same('MAC', h.subarray(77), v.mac);
    same('plain hello', h, v.hello);
    same('roll call', E.makeHello(k, pk, cm, E.ROLL_CALL), v.reply_requested);
    for (const [name, rollCall] of [['hello', false], ['reply_requested', true], ['accept_unknown_capability_bits', false]]) {
      same(`read ${name}`, E.readHello(k, hex(v[name])), { pk, cm, rollCall });
    }
    for (const i of v.ignore) {
      const m = hex(i.hello);
      same(`ignore ${i.why}`, E.isHello(m) ? E.readHello(k, m).ignore : 'not_hello', i.result);
    }
  },
  'pair.json'(v) {
    const [ska, skb, pka, pkb] = [v.a.sk, v.b.sk, v.a.pk, v.b.pk].map(hex);
    const k = hex(v.K_code), ch = hex(v.channel_id);
    same('public a', C.x25519Public(ska), v.a.pk);
    same('public b', C.x25519Public(skb), v.b.pk);
    same('shared, a', C.x25519(ska, pkb), v.shared_secret);
    same('shared, b', C.x25519(skb, pka), v.shared_secret);
    same('info', C.pairInfo(ch, pkb, pka), v.info);
    same('K_AB', C.pairKey(hex(v.shared_secret), k, ch, pka, pkb), v.K_AB);
    for (const p of v.refuse_all_zero_shared_secret) same(`low-order ${p.slice(0, 8)}`, C.x25519(ska, hex(p)), null);
  },
  'envelope.json'(v) {
    const pk = { a: hex(v.a), b: hex(v.b) }, other = { a: 'b', b: 'a' };
    const key = hex(v.K_AB), channelId = hex(v.channel_id);
    for (const m of v.mids) same(`mid ${m.sender} ${m.type}`, E.messageId(channelId, pk[m.sender], m.type, m.round), m.mid);
    for (const s of v.seal) {
      const [sender, recipient] = [pk[s.sender], pk[other[s.sender]]];
      const r = E.seal({ key, channelId, sender, recipient, t: s.type, ctr: s.ctr, re: s.re ? hex(s.re) : undefined, plaintext: hex(s.plaintext) });
      same(`${s.name}: nonce`, r.nonce, s.nonce);
      same(`${s.name}: AAD`, r.aad, s.aad);
      same(`${s.name}: envelope`, r.envelope, s.envelope);
      check(`${s.name}: opens`, () => same('plaintext', E.open(E.readEnvelope(hex(s.envelope)), key, sender, recipient), s.plaintext));
    }
    for (const d of v.drop) {
      check(`drop ${d.why}`, () => {
        const e = E.readEnvelope(hex(d.envelope));
        let stage = 'accepted';
        if (!e) stage = 'structure';
        else {
          const from = e.from.equals(E.keyId(pk.a)) ? 'a' : 'b';
          if (E.open(e, key, pk[from], pk[other[from]]) === null) stage = 'authentication';
        }
        if (stage !== d.stage) throw new Error(`got ${stage}, want ${d.stage}`);
      });
    }
    for (const m of v.malformed_body) refuses(`body ${m.why}`, () => Cbor.decodeMap(hex(m.body)));
  },
  'sas.json'(v) {
    const ch = hex(v.channel_id);
    for (const c of v.cases) {
      const n = c.participants.length;
      const people = c.participants.map((p) => ({ pk: hex(p.pk), r: hex(p.r) })).reverse(); // order must not matter
      c.participants.forEach((p, i) => same(`${n}: commitment ${i}`, E.commitment(hex(p.pk), hex(p.r)), p.cm));
      const pre = Code.sasPreimage(ch, people);
      if (c.preimage) same(`${n}: preimage`, pre, c.preimage);
      same(`${n}: hash`, C.sha256(pre), c.preimage_sha256);
      same(`${n}: string`, Code.sasString(ch, people), c.sas);
    }
  },
  'assembly.json'(v) {
    for (const a of v.assemble) {
      check(a.name, () => {
        const keys = a.keys_as_exported.map((k) => W.keyForTerms(k, { ...a, account: 0 }));
        same(`${a.name}: canonical keys`, keys.map((k) => k.text), a.keys_canonical);
        for (const k of a.keys_canonical) W.receiveContribution(k, { ...a, account: 0 });
        const w = W.assemble(a.m, a.script_type, a.network, keys);
        same(`${a.name}: descriptor`, w.descriptor, a.descriptor);
        same(`${a.name}: hash`, w.hash, a.descriptor_hash);
        same(`${a.name}: addresses`, [W.at(w, 0, 0), W.at(w, 1, 0), W.at(w, 0, 7)].map((x) => x.address), [a.first_address, a.first_change_address, a.address_0_7]);
        same(`${a.name}: BIP-388`, [w.policy, w.keys.map((k) => k.text)], [a.bip388_policy, a.bip388_keys]);
        same(`${a.name}: BSMS`, w.bsms(), a.bsms_round2);
        same(`${a.name}: import`, W.importWallet([w.descriptor], a.network).descriptor, a.descriptor);
      });
    }
    for (const i of v.import_accept.inputs) check(`import ${i.why}`, () => same('hash', W.importWallet(i.texts, v.import_accept.network).hash, v.import_accept.descriptor_hash));
    const o = v.import_other_paths;
    check('import other paths', () => {
      const w = W.importWallet(o.texts, o.network);
      same('import other paths: descriptor', w.descriptor, o.descriptor);
      same('import other paths: hash', w.hash, o.descriptor_hash);
    });
    for (const r of v.import_refuse) refuses(`import refuse ${r.why}`, () => W.importWallet(r.texts, r.network));
    for (const r of v.contribution_refuse) refuses(`contribution refuse ${r.why}`, () => W.receiveContribution(r.key, { n: 3, ...r.terms }));
  },
  'sessions.json'(v) {
    for (const s of v.sessions) for (const p of s.participants) {
      check(`${s.name} / ${p.name}`, () => runScript(p, s.result));
      const told = new Session({ code: p.private.code, initiator: p.private.initiator }).prepare().events.some(([e]) => e === 'easy_to_guess');
      if (told || s.easy_to_guess) same(`${s.name} / ${p.name}: told that the code is easy to guess`, told, s.easy_to_guess);
    }
  },
  'refusals.json'(v) {
    for (const c of v.cases) check(`${c.name} (${c.purpose})`, () => runScript(c));
  },
};

// ---------------------------------------------------------------- session scripts
function runScript({ private: secret, steps, outcome }, result) {
  const wallets = secret.wallets.map((w) => W.importWallet([w.descriptor], w.network));
  const s = new Session({ code: secret.code, sk: hex(secret.sk), r: hex(secret.r), initiator: secret.initiator, wallets });
  if (s.pk.toString('hex') !== secret.pk) throw new Error('public key');
  s.prepare();
  const perform = {
    joined: () => s.joined(),
    rejoined: () => s.rejoined(),
    recv: (x) => s.receive(hex(x.msg)),
    tick: (x) => s.tick(x.seconds),
    sas_match: () => s.sasMatch(),
    sas_differ: () => s.sasDiffer(),
    open_setup: (x) => s.openSetup(x.terms, x.note),
    contribute: (x) => s.contribute(x.key, x.bridged),
    request: (x) => s.request(hex(x.psbt), x.wallet, x.network, x.note),
    approve: (x) => s.approve(hex(x.psbt)),
    decline: (x) => s.decline(x.reason),
  };
  steps.forEach((step, i) => {
    const where = `step ${i} (${step.do})`;
    let out;
    try { out = perform[step.do](step); } catch (x) { throw new Error(`${where}: threw ${x.message}`); }
    const got = { send: out.send.map(([to, b]) => [to, b.toString('hex')]), sas: out.sas, outcome: out.outcome };
    const want = { send: step.send ?? [], sas: step.sas, outcome: step.outcome };
    for (const k of ['send', 'sas', 'outcome']) {
      if (isDeepStrictEqual(got[k], want[k])) continue;
      const show = (m) => (k !== 'send' ? short(m) : `${m.length} [${m.map(([to, b]) => describe(s, to, b)).join(', ')}]`);
      throw new Error(`${where}: ${k}: got ${show(got[k])}, want ${show(want[k])}; events ${short(out.events.map((e) => e[0] + (typeof e[1] === 'string' ? ': ' + e[1] : '')))}`);
    }
  });
  if (!isDeepStrictEqual(s.outcome, outcome ?? null)) throw new Error(`final outcome: got ${short(s.outcome)}, want ${short(outcome)}`);
  if (result?.descriptor && s.wallet && s.wallet.descriptor !== result.descriptor) throw new Error('descriptor differs from the result');
}
function describe(s, to, b) {
  const m = hex(b);
  if (E.isHello(m)) return m[10] & 0x80 ? 'roll call' : 'hello';
  const e = E.readEnvelope(m);
  return e ? `type ${e.t} ctr ${e.ctr} to ${to.slice(0, 6)}` : 'unreadable';
}

// ----------------------------------------------------------------
console.log(`vectors: ${path.resolve(dir)}`);
let bad = 0;
for (const [name, run] of Object.entries(files)) {
  passed = 0;
  failures = [];
  const started = Date.now();
  try { run(JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'))); } catch (x) { failures.push(`stopped: ${x.stack}`); }
  console.log(`${name}: ${passed} passed, ${failures.length} failed (${((Date.now() - started) / 1000).toFixed(1)} s)`);
  for (const f of failures) console.log(`  FAIL ${f}`);
  bad += failures.length;
}
process.exitCode = bad ? 1 : 0;

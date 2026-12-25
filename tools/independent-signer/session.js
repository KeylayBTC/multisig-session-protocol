'use strict';
// SPDX-License-Identifier: MIT
// One participant's side of a session: the state machine of §5.3, §6 and §8 of
// MSP v0.1-draft.4 (revised). It does no input or output. Every call returns what
// the caller has to do:
//   { send: [[to, bytes]], sas?, outcome?, events: [...] }
// where `to` is '*' for the whole channel or a member's public key in hex.
// Time passes only through tick(seconds), so a run can be repeated exactly.
const C = require('./crypto');
const Code = require('./code');
const E = require('./envelope');
const W = require('./wallet');
const P = require('./psbt');
const { encodeMap } = require('./cbor');
const { T } = E;

const CODES = { // §6.9
  1: 'version_mismatch', 2: 'unsupported_type', 3: 'decode_failure', 4: 'validation_failure', 6: 'descriptor_mismatch',
  7: 'timeout', 8: 'unexpected_participant', 9: 'identity_conflict', 10: 'commit_mismatch', 11: 'role_conflict',
  12: 'counter_gap', 13: 'user_declined', 14: 'sas_mismatch', 15: 'nothing_to_add',
};
const NUMBER = Object.fromEntries(Object.entries(CODES).map(([n, name]) => [name, Number(n)]));
const INTERFERENCE = ['descriptor_mismatch', 'unexpected_participant', 'commit_mismatch', 'sas_mismatch'];
const CORE = new Set(Object.values(T));

const MAX_MESSAGE = 262144;                  // §7.1
const ROLL = 10, GAP = 60, GAP_CALL = 5;     // §5.3, §6.5
const WAITING = 24 * 3600, IDLE = 30 * 60, TOTAL = 120 * 60, AFTERGLOW = 120; // §8.2
const TOTAL_REQUESTER = 115 * 60;            // §8.2: its result still reaches signers who wait for it
const IDLE_ASKING = 25 * 60, TOTAL_ASKING = 110 * 60, LAST_REQUEST = 90 * 60; // §8.2: a signer with an unanswered request stops first
const WRONG_ENTRIES = 3;                     // §6.8

class Session {
  // code: any spelling; sk, r: 32 random bytes each; initiator: did this client
  // generate the code, or does its user say that they started the session (§6.8);
  // built: this client made the code from a secret and a number in order to join (§5.1a), which makes nobody the initiator;
  // wallets: result of W.importWallet for each wallet held.
  constructor({ code, sk = C.random(32), r = C.random(32), initiator = false, built = false, wallets = [] }) {
    const parsed = Code.parse(code);
    this.n = parsed.participants;
    this.supplied = parsed.secret !== undefined;                                    // §5.1a
    this.easyCode = this.supplied && Code.easyToGuess(parsed.secret);
    this.built = built;
    Object.assign(this, C.deriveFromCode(parsed.code));
    this.sk = Buffer.from(sk);
    this.r = Buffer.from(r);
    this.pk = C.x25519Public(this.sk);
    this.id = E.keyId(this.pk);
    this.initiator = initiator;
    this.wallets = wallets;
    this.cm = E.commitment(this.pk, this.r);
    this.hello = E.makeHello(this.kCode, this.pk, this.cm, 0);
    this.rollCall = E.makeHello(this.kCode, this.pk, this.cm, E.ROLL_CALL);

    this.now = 0;
    this.state = 'NEW';                      // then the states of §8.1, and OVER once erased
    this.frozen = false;
    this.held = new Map();                   // pk hex -> peer; the members, after the freeze
    this.rollOpenedAt = null;                // null while no roll call of this participant is open
    this.sent = [];                          // every envelope sent, for resending (§8.3)
    this.inbox = [];                         // accepted messages waiting for their moment (§6.8)
    this.kind = null;                        // 'setup' or 'signing' once opened
    this.opener = null;                      // the peer who opened it; null if this participant did
    this.wrongEntries = 0;
    this.outcome = null;
    this.out = null;
  }

  // Runs one input to completion; §6.4 wants messages handled one at a time.
  run(fn) {
    this.out = { send: [], events: [] };
    fn();
    const { out } = this;
    this.out = null;
    return out;
  }
  need(ok, why) { if (!ok) throw new Error(why); }
  event(name, detail) { this.out.events.push([name, detail]); }
  // A signer whose user has a request on the screen and has not answered it (§8.2).
  get asking() { return this.live && this.released === false; }
  get live() { return !['NEW', 'DONE', 'OVER'].includes(this.state); }
  // This participant's view of who is in the session: its own key and the members'.
  memberSet() { return [this.pk, ...this.members().map((p) => p.pk)].map((b) => b.toString('hex')).sort().join(','); }

  // -------------------------------------------------------------- inputs from the transport
  // §5.1a: call this before connecting, because joining already gives the relay the channel_id. An 'easy_to_guess' event is a
  // warning with a choice to leave; 'made_by_a_person' is only a notice. joined() refuses a supplied code without this call.
  prepare() {
    return this.run(() => {
      this.need(this.state === 'NEW', 'already joined');
      this.prepared = true;
      if (this.easyCode) this.event('easy_to_guess', 'someone could guess this code, and then only the comparison of the string protects this session; you can still leave, and a generated code is better');
      else if (this.supplied && !this.initiator) this.event('made_by_a_person', 'a person made this code up, and no program can tell how hard it is to guess');
    });
  }
  joined() {
    return this.run(() => {
      this.need(this.state === 'NEW', 'already joined');
      this.need(this.prepared || !this.supplied, 'call prepare() before connecting');
      this.state = 'WAITING';
      this.joinedAt = this.now = 0;
      this.broadcast(this.rollCall);         // a request only; it opens nothing (§5.3)
      // §6.8: the waiting screen has to say this.
      this.event('waiting_screen', 'if the others are already comparing a string, someone has taken your seat: everyone chooses "does not match"');
      if (this.built) this.event('code_may_differ', 'if nobody arrives, the secret or the number of people may differ from what the others typed');
    });
  }
  // §8.3: the connection was made again and the state is intact.
  rejoined() {
    return this.run(() => {
      if (this.state === 'NEW' || this.state === 'OVER') return;
      if (this.state === 'WAITING' && this.held.size >= this.n - 1) this.openRoll();
      else this.broadcast(this.rollCall);
      const pk = (hex) => Buffer.from(hex, 'hex');
      const byRecipient = this.sent.map((s, i) => [s, i])
        .sort(([a, i], [b, j]) => Buffer.compare(pk(a[0]), pk(b[0])) || i - j).map(([s]) => s);
      this.out.send.push(...byRecipient);
    });
  }
  receive(msg) {
    return this.run(() => {
      if (this.state === 'NEW' || this.state === 'OVER' || msg.length > MAX_MESSAGE) return;
      if (E.isHello(msg)) this.onHello(msg);
      else this.onEnvelope(msg);
    });
  }

  // -------------------------------------------------------------- time, §8.2
  tick(seconds) {
    return this.run(() => {
      const until = this.now + seconds;
      for (;;) {
        const due = this.deadlines().filter(([at]) => at <= until).sort((a, b) => a[0] - b[0])[0];
        if (!due) break;
        this.now = Math.max(this.now, due[0]);
        due[1]();
      }
      this.now = until;
    });
  }
  deadlines() {
    if (this.state === 'NEW' || this.state === 'OVER') return [];
    if (this.state === 'DONE') return [[this.doneAt + AFTERGLOW, () => this.erase()]];
    const list = [...this.held.values()].filter((p) => p.gap).map((p) => [p.gap.since + GAP, () => this.timeUp('counter_gap')]);
    if (this.state === 'WAITING') {
      list.push([this.joinedAt + WAITING, () => this.timeUp('timeout')]);
      if (this.rollOpenedAt !== null) list.push([this.rollOpenedAt + ROLL, () => this.closeRoll()]);
    } else {
      // §8.2: the idle clock stops while people compare, and never ends a signer that has sent
      // a signature; that one waits for the total limit.
      const idle = this.asking ? IDLE_ASKING : IDLE;
      const total = this.asking ? TOTAL_ASKING : this.kind === 'signing' && this.initiator ? TOTAL_REQUESTER : TOTAL;
      if (this.state !== 'COMPARING' && !this.released) list.push([this.lastActive + idle, () => this.timeUp('timeout')]);
      list.push([this.frozenAt + total, () => this.timeUp('timeout')]);
    }
    return list;
  }
  // §8.2, and §6.7: a requester that holds a released signature finishes with it.
  timeUp(code) {
    if (this.kind === 'signing' && this.initiator && this.answers && [...this.answers.values()].some(Boolean)) {
      this.event('finishing_on_timer', code);
      this.combine();
    } else this.finish({ outcome: 'incomplete', code });
  }

  // -------------------------------------------------------------- hello and membership, §5.3
  broadcast(bytes) { this.out.send.push(['*', bytes]); }
  openRoll() {
    for (const p of this.held.values()) p.answered = false;
    this.rollOpenedAt = this.now;
    this.broadcast(this.rollCall);
  }
  closeRoll() {
    this.rollOpenedAt = null;
    for (const [id, p] of this.held) if (!p.answered) this.drop(id);
    if (this.held.size >= this.n) {
      this.event('tell_the_others', 'someone else holds the code, or the relay replayed an old hello; no message can reach the others, so tell them');
      this.abort('unexpected_participant');
    }
    else if (this.held.size === this.n - 1) this.freeze();
  }
  drop(id) { // a held participant that did not answer goes, with all it sent
    const p = this.held.get(id);
    this.held.delete(id);
    this.inbox = this.inbox.filter((m) => m.peer !== p);
    this.event('dropped', id.slice(0, 8));
  }

  onHello(msg) {
    const h = E.readHello(this.kCode, msg);
    if (h.ignore === 'incompatible') { if (this.live) this.event('incompatible_version_seen'); return; }   // step 2
    if (h.ignore || h.pk.equals(this.pk)) return;                                                         // steps 3, 4
    const id = h.pk.toString('hex');
    let peer = this.held.get(id);
    if (peer && !peer.cm.equals(h.cm)) return;                                                            // step 4

    if (this.frozen) {
      if (peer) {
        // A member's roll call asks for a resend, also in the afterglow (§8.2).
        if (!h.rollCall) return;
        this.broadcast(this.hello);
        this.out.send.push(...this.sent.filter(([to]) => to === id));
      } else if (this.live) this.abort('unexpected_participant'); // it passed steps 1 to 4
      return;
    }
    if (this.state !== 'WAITING') return;    // ended before its freeze: nobody to answer

    let isNew = false;
    if (!peer) {                                                                                           // step 5
      const shared = C.x25519(this.sk, h.pk);
      if (!shared) return; // §5.4, all-zero output
      peer = {
        id, pk: h.pk, cm: h.cm, key: C.pairKey(shared, this.kCode, this.channelId, this.pk, h.pk), keyId: E.keyId(h.pk),
        ctrIn: 0, ctrOut: 0, types: new Set(), nonce: null, gap: null, gapCalledAt: null, erred: false, answered: false,
      };
      this.held.set(id, peer);
      isNew = true;
    } else if (this.rollOpenedAt !== null) peer.answered = true;
    if (h.rollCall) this.broadcast(this.hello);  // the answer to the newcomer's own roll call goes first
    if (isNew && this.held.size >= this.n - 1) this.openRoll();
    else this.freezeIfComplete();
  }

  freezeIfComplete() {
    const all = [...this.held.values()];
    if (this.rollOpenedAt !== null && all.length === this.n - 1 && all.every((p) => p.answered)) this.freeze();
  }
  freeze() {
    this.rollOpenedAt = null;
    this.frozen = true;
    this.state = 'FROZEN';
    this.frozenAt = this.lastActive = this.now;
    this.sk.fill(0);
    this.sendAll(T.SAS_REVEAL, { 1: this.r });
    this.showSasIfReady();
  }

  // -------------------------------------------------------------- envelopes
  members() { return [...this.held.values()].sort((a, b) => Buffer.compare(a.pk, b.pk)); }
  sendTo(peer, t, body, re) {
    const { envelope } = E.seal({
      key: peer.key, channelId: this.channelId, sender: this.pk, recipient: peer.pk, t, ctr: ++peer.ctrOut, re, plaintext: encodeMap(body),
    });
    this.lastActive = this.now;              // §8.2: a new envelope counts, a resend does not
    this.sent.push([peer.id, envelope]);
    this.out.send.push([peer.id, envelope]);
  }
  sendAll(t, body, re) { for (const p of this.members()) this.sendTo(p, t, body, re); }
  sendError(peer, code, re) { // §6.9: the rules never call for a second one
    if (peer.erred) return;
    peer.erred = true;
    this.sendTo(peer, T.ERROR, { 1: NUMBER[code] }, re);
  }
  midOf(peer, t, round = 0) { return E.messageId(this.channelId, peer ? peer.pk : this.pk, t, round); }

  onEnvelope(msg) {
    // §6.4, step 1: structure and addressing
    const e = E.readEnvelope(msg);
    if (!e || !e.sid.equals(this.channelId.subarray(0, 8)) || !e.to.equals(this.id)) return;
    const peer = [...this.held.values()].find((p) => p.keyId.equals(e.from));
    if (!peer || !peer.key) return;          // keys are erased at an outcome other than wallet agreed
    if (e.ctr <= peer.ctrIn) return;                                    // step 2
    const plaintext = E.open(e, peer.key, peer.pk, this.pk);            // step 3
    if (!plaintext) return;
    if (e.ctr > peer.ctrIn + 1) { this.onGap(peer, e.ctr); return; }    // step 4
    peer.ctrIn = e.ctr;                                                 // step 5
    if (peer.gap && e.ctr >= peer.gap.high - 1) peer.gap = null;
    this.lastActive = this.now;
    if (this.state === 'DONE') { this.afterglow(peer, e, plaintext); return; }

    // step 6: type, body, round, one message per type
    if (e.t >= 128) return;                                             // private use: no rule applies
    if (!CORE.has(e.t)) { this.abort('unsupported_type'); return; }    // reserved or withdrawn: this check opens step 6 (§6.2)
    let body;
    try { body = E.decodeBody(e.t, plaintext); } catch (x) { this.event('bad_body', x.message); this.abort('decode_failure'); return; }
    if (e.round !== 0) { this.abort('validation_failure'); return; }
    if (peer.types.has(e.t)) { this.abort('identity_conflict'); return; }
    peer.types.add(e.t);

    // step 7: act, or hold
    if (e.t === T.ABORT) { this.onAbort(body); return; }
    if (e.t === T.SAS_REVEAL) { this.onReveal(peer, body); return; }
    // §6.8 hold rule: the first envelope of a sender is its SAS_REVEAL.
    if (!peer.nonce) { this.event('before_reveal', e.t); this.abort('validation_failure'); return; }
    this.inbox.push({ peer, t: e.t, body, re: e.re });
    this.pump();
  }
  onGap(peer, ctr) { // §6.5
    if (this.state === 'DONE') return;
    peer.gap ??= { since: this.now, high: ctr };
    if (ctr > peer.gap.high) peer.gap.high = ctr;
    if (peer.gapCalledAt !== null && this.now - peer.gapCalledAt < GAP_CALL) return;
    peer.gapCalledAt = this.now;
    this.broadcast(this.rollCall);           // a request only; it opens nothing
  }
  // §8.2: in the afterglow only an ABORT after wallet agreed still counts.
  afterglow(peer, e, plaintext) {
    if (e.t !== T.ABORT || this.outcome.outcome !== 'wallet_agreed' || e.round !== 0) return;
    try { this.onAbort(E.decodeBody(e.t, plaintext)); } catch { /* acts on nothing else */ }
  }
  onAbort(body) {
    if (body[2] !== undefined) this.event('peer_words', body[2]);
    this.finish({ outcome: 'aborted', code: CODES[body[1]] ?? `code ${body[1]}`, by: 'peer' });
  }

  // -------------------------------------------------------------- the string, §6.8
  onReveal(peer, body) {
    if (!E.commitment(peer.pk, body[1]).equals(peer.cm)) { this.abort('commit_mismatch'); return; }
    peer.nonce = body[1];
    this.showSasIfReady();
  }
  showSasIfReady() {
    if (this.state !== 'FROZEN' || !this.members().every((p) => p.nonce)) return;
    this.state = 'COMPARING';
    this.sas = Code.sasString(this.channelId, [this, ...this.members()].map((p) => ({ pk: p.pk, r: p === this ? this.r : p.nonce })));
    this.out.sas = this.sas;
    // The initiator's program shows the string; every other program asks for it first.
    this.event(this.initiator ? 'read_string_aloud' : 'type_string_heard', this.n);
  }
  // A joiner's user typed what they heard. result: 'right', 'again' or 'does not match'.
  typeSas(typed) {
    let result;
    const out = this.run(() => {
      this.need(this.state === 'COMPARING' && !this.initiator, 'nothing to type');
      if (Code.sasDigits(typed) === this.sas.replace(/ /g, '')) { this.typedRight = true; result = 'right'; this.event('show_string', this.sas); return; }
      if (++this.wrongEntries < WRONG_ENTRIES) { result = 'again'; this.event('ask_to_hear_again_slowly'); return; }
      result = 'does not match';
      this.abort('sas_mismatch');
    });
    return { ...out, result };
  }
  // The user says that everyone said theirs matched. A UI calls it for a joiner only after
  // a right entry; the vectors do not script typing, so it is not enforced here.
  sasMatch() {
    return this.run(() => {
      this.need(this.state === 'COMPARING', 'no string to compare');
      this.state = 'VERIFIED';
      this.confirmed = true;
      this.lastActive = this.now;            // the idle clock does not run while people compare
      this.r.fill(0);
      this.pump();
    });
  }
  sasDiffer() {
    return this.run(() => {
      // §6.8: from joining until an outcome, so also in the waiting room (that end is silent) and
      // after "matches", because a friend may speak up late; and through the afterglow of wallet agreed.
      this.need(this.live || (this.state === 'DONE' && this.outcome.outcome === 'wallet_agreed'), 'the session is over');
      this.abort('sas_mismatch');
    });
  }

  // -------------------------------------------------------------- ceremony messages
  // Handles every message whose moment has come, in order of arrival, until none is left.
  pump() {
    if (!this.confirmed) return;
    for (let i = 0; i < this.inbox.length && this.live;) {
      const m = this.inbox[i], when = this.when(m);
      if (when === 'conflict') { this.abort('role_conflict'); return; }
      if (when === 'later') { i++; continue; }
      this.inbox.splice(i, 1);
      this.act(m);
      i = 0; // the state may have changed, so look at the held ones again
    }
  }
  // §6.8, "Who opens": is this message lawful here, and is it time for it?
  when({ peer, t }) {
    const { kind, opener, initiator } = this;
    switch (t) {
      case T.ERROR: return 'now';
      case T.SESSION_INIT:
      case T.PSBT_REQUEST: return initiator || opener ? 'conflict' : 'now';
      case T.KEY_CONTRIBUTION:
        if (kind === 'signing') return 'conflict';
        return kind ? 'now' : 'later';
      case T.DESCRIPTOR_CONFIRM:
        if (kind === 'signing') return 'conflict';
        return this.wallet ? 'now' : 'later';
      case T.PSBT_RESPONSE:
        if (!initiator || kind === 'setup') return 'conflict';
        return kind ? 'now' : 'later';
      case T.PSBT_COMBINE:
        if (initiator || kind === 'setup' || (opener && opener !== peer)) return 'conflict';
        return kind ? 'now' : 'later';
      default: throw new Error('unreachable');
    }
  }
  act(m) {
    switch (m.t) {
      case T.ERROR: return this.onError(m);
      case T.SESSION_INIT: return this.onInit(m);
      case T.KEY_CONTRIBUTION: return this.onContribution(m);
      case T.DESCRIPTOR_CONFIRM: return this.onConfirm(m);
      case T.PSBT_REQUEST: return this.onRequest(m);
      case T.PSBT_RESPONSE: return this.onResponse(m);
      default: return this.onCombine(m);
    }
  }
  open(kind, opener) {
    this.kind = kind;
    this.opener = opener;
    this.state = 'CEREMONY';
  }

  // -------------------------------------------------------------- setup, §6.6
  openSetup({ m, script_type, network, account }, note) {
    return this.run(() => {
      this.need(this.state === 'VERIFIED' && this.initiator, 'only a verified initiator opens');
      this.terms = { m, n: this.n, script_type, network, account };
      W.checkTerms(this.terms, this.n);
      this.open('setup', null);
      this.keys = new Map();
      this.sendAll(T.SESSION_INIT, { 0: note, 1: m, 2: this.n, 3: script_type, 5: network, 6: account });
      this.pump();
    });
  }
  onInit({ peer, body }) {
    const terms = { m: body[1], n: body[2], script_type: body[3], network: body[5], account: body[6] };
    try { W.checkTerms(terms, this.n); } catch (x) { this.event('bad_terms', x.message); this.abort('validation_failure'); return; }
    this.terms = terms;
    this.keys = new Map();
    this.open('setup', peer);
    this.event('show_terms', { terms, note: body[0] });
  }
  // The user accepted the terms and gave a key as its device exported it.
  contribute(exported, bridged, note) {
    return this.run(() => {
      this.need(this.state === 'CEREMONY' && this.kind === 'setup' && !this.keys.has('self'), 'no terms to accept');
      const key = W.keyForTerms(exported, this.terms); // a wrong key is this user's to fix, so it throws
      if (!this.addKey('self', key)) return;           // a collision: the ABORT and not the contribution
      this.sendAll(T.KEY_CONTRIBUTION, { 0: note, 1: key.text, 2: bridged });
      this.assembleIfComplete();
      this.pump();
    });
  }
  // Checked as it arrives, without waiting for this user to accept the terms (§6.6).
  onContribution({ peer, body }) {
    let key;
    try { key = W.receiveContribution(body[1], this.terms); } catch (x) { this.event('bad_key', x.message); this.abort('validation_failure'); return; }
    if (this.addKey(peer.id, key)) this.assembleIfComplete();
  }
  addKey(from, key) {
    if ([...this.keys.values()].some((k) => k.pubkey.equals(key.pubkey))) { this.abort('validation_failure'); return false; }
    if ([...this.keys.values()].some((k) => k.fingerprint.equals(key.fingerprint))) this.event('same_fingerprint', key.fingerprint.toString('hex'));
    this.keys.set(from, key);
    return true;
  }
  assembleIfComplete() {
    if (this.keys.size !== this.n) return;
    const { m, script_type, network } = this.terms;
    this.wallet = W.assemble(m, script_type, network, [...this.keys.values()]);
    this.confirmations = new Set();
    this.sendAll(T.DESCRIPTOR_CONFIRM, { 1: this.wallet.hash, 2: W.at(this.wallet, 0, 0).address, 4: network });
  }
  onConfirm({ peer, body }) {
    const same = body[1].equals(this.wallet.hash) && body[2] === W.at(this.wallet, 0, 0).address && body[4] === this.terms.network;
    if (!same) { this.abort('descriptor_mismatch'); return; }
    this.confirmations.add(peer.id);
    if (this.confirmations.size === this.n - 1) this.finish({ outcome: 'wallet_agreed' });
  }

  // -------------------------------------------------------------- signing, the requester's side, §6.7
  request(psbt, descriptor, network, note) {
    return this.run(() => {
      this.need(this.state === 'VERIFIED' && this.initiator, 'only a verified initiator opens');
      // No request later than 90 minutes after the freeze (§8.2).
      this.need(this.now <= this.frozenAt + LAST_REQUEST, 'too late in this session to ask');
      const wallet = this.wallets.find((w) => w.descriptor === descriptor && w.network === network);
      this.need(wallet, 'not a wallet of this participant');
      // Its own request has to pass the checks; part of a key's signatures goes first (§6.7 f).
      this.req = P.checkRequest(P.removePartSigned(psbt, wallet), wallet);
      this.answers = new Map();              // peer id -> new signatures, or null
      this.open('signing', null);
      this.sendAll(T.PSBT_REQUEST, { 0: note, 1: P.serialize(this.req.psbt), 2: wallet.hash, 3: network });
      this.pump();
    });
  }
  get requestMid() { return this.midOf(this.opener, T.PSBT_REQUEST); }
  onResponse({ peer, body, re }) {
    if (this.answers.has(peer.id)) return; // the first answer counts
    let signatures = null;
    try {
      this.need(re.equals(this.requestMid), 'answers another message');
      signatures = P.checkResponse(this.req, body[1]);
    } catch (x) {
      this.event('bad_response', x.message);
      this.sendError(peer, 'validation_failure', this.midOf(peer, T.PSBT_RESPONSE));
    }
    this.answered(peer, signatures);
  }
  onError({ peer, body, re }) {
    this.event('peer_error', { code: CODES[body[1]] ?? body[1], detail: body[2] });
    if (this.kind === 'signing' && this.initiator && re.equals(this.requestMid) && !this.answers.has(peer.id)) this.answered(peer, null);
  }
  answered(peer, signatures) {
    this.answers.set(peer.id, signatures);
    if (this.answers.size === this.n - 1) this.combine();
  }
  finishWithoutRest() { // the requester's user stops waiting
    return this.run(() => {
      this.need(this.live && this.kind === 'signing' && this.initiator, 'nothing to finish');
      this.combine();
    });
  }
  combine() {
    const got = [...this.answers.values()].filter(Boolean);
    if (!got.length) { this.finish({ outcome: 'incomplete' }); return; }
    const { psbt, txid } = P.combine(this.req, got);
    this.result = psbt;
    this.sendAll(T.PSBT_COMBINE, { 1: psbt, 2: txid }, this.requestMid);
    this.finish(signingOutcome(txid));
  }

  // -------------------------------------------------------------- signing, the signer's side, §6.7
  onRequest({ peer, body }) {
    this.open('signing', peer);
    try {
      const wallet = this.wallets.find((w) => w.hash.equals(body[2]) && w.network === body[3]); // check (a)
      this.need(wallet, 'not a wallet of this participant');
      this.req = P.checkRequest(body[1], wallet);                                             // checks (b) to (g)
    } catch (x) {
      this.event('refused', x.message);
      this.sendError(peer, 'validation_failure', this.requestMid);
      this.finish({ outcome: 'refused', code: 'validation_failure' });
      return;
    }
    this.released = false; // no signature has left yet
    if (this.now >= this.frozenAt + TOTAL_ASKING) { this.timeUp('timeout'); return; } // §8.2: too late to ask the user
    this.event('show_request', { request: this.req, note: body[0] });
  }
  // The user approved; `devicePsbt` is what the signing device returned.
  approve(devicePsbt) {
    return this.run(() => {
      this.need(this.asking, 'no request to approve');
      const response = P.buildResponse(this.req, devicePsbt);
      this.released = true;                  // recorded before the hand-over, §4.2
      this.event('signature_may_have_been_sent');
      this.sendTo(this.opener, T.PSBT_RESPONSE, { 1: response }, this.requestMid);
    });
  }
  // The user said no to terms or a request, or (reason 'nothing_to_add') has no signature to give.
  decline(reason = 'user_declined') {
    return this.run(() => {
      this.need(this.state === 'CEREMONY', 'nothing to decline');
      if (this.kind === 'setup') { this.abort('user_declined'); return; }
      this.need(this.released === false, 'no request to decline');
      this.sendError(this.opener, reason === 'nothing_to_add' ? 'nothing_to_add' : 'user_declined', this.requestMid);
      this.finish({ outcome: 'declined' });
    });
  }
  // Also reached by a signer whose user has not answered yet: it checks, takes the outcome and stops asking.
  onCombine({ body, re }) {
    try {
      this.need(re.equals(this.requestMid), 'answers another message');
      P.checkCombine(this.req, body[1], body[2]);
    } catch (x) {
      this.event('bad_combine', x.message);
      this.abort('validation_failure');
      return;
    }
    if (this.released === false) this.event('stop_asking');
    this.result = body[1];
    this.finish(signingOutcome(body[2]));
  }

  // -------------------------------------------------------------- endings, §6.9, §8.2, §8.4
  abort(code) {
    if (this.frozen) this.sendAll(T.ABORT, { 1: NUMBER[code] }); // before the freeze: silently
    this.finish({ outcome: 'aborted', code, by: 'self' });
  }
  finish(outcome) {
    if (this.released !== undefined) outcome.signature_may_have_been_sent = this.released;
    if (this.state === 'FROZEN') this.event('possible_interference', 'stopped after the freeze and before the string');
    else if (INTERFERENCE.includes(outcome.code)) this.event('possible_interference', outcome.code);
    this.outcome = outcome;
    this.out.outcome = outcome;
    this.state = 'DONE';
    this.doneAt = this.now;
    this.sk.fill(0);
    this.r.fill(0);
    this.inbox = [];
    if (!this.frozen) { this.erase(); return; } // §8.2: no afterglow for an outcome before the freeze
    // The pairwise keys go at once unless the wallet was agreed; the afterglow needs only the cache.
    if (outcome.outcome !== 'wallet_agreed') for (const p of this.held.values()) { p.key?.fill(0); p.key = null; }
  }
  erase() {
    this.state = 'OVER';
    for (const p of this.held.values()) p.key?.fill(0);
    this.held.clear();
    this.sent = [];
    this.kCode = this.channelId = null;
  }
}
const signingOutcome = (txid) => (txid
  ? { outcome: 'finalized', txid: Buffer.from(txid).reverse().toString('hex') } : { outcome: 'signatures_collected' });

module.exports = { Session, CODES };

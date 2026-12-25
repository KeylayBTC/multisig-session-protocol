# Findings, round 2: updating the client to MSP v0.1-draft.3 (revised)

Sources: `spec.md` (read in full), `spec-changes.diff`, `vectors/README.md`, `vectors/v1/*.json`, and this
directory, including `FINDINGS-round1.md`. Nothing outside the isolated working directory was opened.

What I had seen of the vectors when I wrote section 1: `vectors/README.md`, and the `name` and `purpose` of every
case in `sessions.json` and `refusals.json`. I had not looked at any expected bytes, string, or outcome. Where a
purpose line informed a guess, the guess says so.

## 1. Guesses and contradictions, written before the first run

### 1.1 Places where the text is silent or ambiguous

1. §5.3 A hello from a member, after the freeze, that carries a low-order point cannot occur (the member's key was
   already accepted). A hello from a *new* key with a valid MAC and a low-order point after the freeze: the text says
   "passes steps 1 to 4", and the zero check is in step 5, so it causes ABORT (`unexpected_participant`). Round 1 guessed
   "ignore". The purpose of `low-order-key` ("are ignored") is about the waiting room, I think.
2. §5.3 A hello from a held participant that arrives while the room is full and no roll call is open changes nothing:
   only a *new* hello opens one. (Can only happen after a rejoin or a close; see 4.)
3. §5.3 / §6.9 The ten-second clock ends with `n` or more answers before the freeze: the participant ends *aborted*
   (`unexpected_participant`, by self) and sends nothing, because before its freeze "it has no agreed recipients".
4. §5.3 After a roll call closes with fewer than `n - 1` answers, the participant waits. If a dropped participant's
   hello comes again it is new, and a new hello that fills the room opens a roll call.
5. §6.5 The 5-second limit counts only roll calls sent for a gap from that same sender; the roll call of the join does
   not count. Nothing repeats the call on a timer: it is sent only when an envelope ahead of the gap arrives.
   (The `counter-gap` purpose, "not again within 5 seconds", fits this reading.)
6. §6.5 A gap is closed when every counter below the highest seen ahead of it has arrived (as in round 1).
7. §6.2 / §6.8 An authentic envelope of a reserved type from a sender whose reveal has not arrived: §6.4 step 6
   dispatches on type before anything else, so it is `unsupported_type`, not the hold rule's `validation_failure`.
8. §6.8 hold rule: "a ceremony message or an ERROR from a sender whose nonce the receiver does not yet have MUST cause
   ABORT". An ABORT from such a sender is not covered and is honored. Private types are ignored before this check.
9. §8.2 Idle timer "not while the people are comparing the string": the clock restarts when this user chooses
   *matches* (it is not resumed with the time already spent).
10. §8.2 Afterglow of an outcome reached before the freeze: there are no members, so no roll call is answered.
11. §8.2 Afterglow after an outcome other than *wallet agreed*: the pairwise keys are gone, so every envelope that
    arrives is dropped at step 3 (an ABORT after *finalized* cannot even be read, which fits "no other outcome
    changes"). Member roll calls are answered with the plain hello and the cached envelopes.
12. §8.3 A participant in the afterglow whose connection drops rejoins and resends, as in any other state.
13. §6.7 / §8.4 *nothing to add*: ERROR code 15, outcome *declined* without a `code` label, and
    `signature_may_have_been_sent` false, because its checks passed (README). The purpose of `request-nothing-to-add`
    says it "is not reported as having refused".
14. §6.7 (c) "all but the last two steps of its path are those of a key of the wallet": the path has exactly two more
    steps than the key's origin path. A field with a deeper or shallower path does not claim the wallet and its output
    is external.
15. §6.7 (g) The requester runs the same checks on its own request, so it cannot send one that fails (g). A signer that
    finds (g) broken ends *refused* (`validation_failure`).
16. §6.7 A finalized input in PSBT_COMBINE: the signer checks `PSBT_IN_FINAL_SCRIPTSIG` (P2SH-P2WSH only) and
    `PSBT_IN_FINAL_SCRIPTWITNESS`, and ignores every other field there, including whether the UTXO fields were kept.
17. §6.8 Typed string: only the digits of what the user typed are compared. The count of wrong entries is per session;
    the third is *does not match* (ABORT `sas_mismatch`). The initiator types nothing.
18. §6.8 The vectors do not script typing, so `sasMatch()` does not require a right entry first; a UI must.
19. §6.6 A KEY_CONTRIBUTION that arrives before SESSION_INIT waits until the terms are known, and is then checked at
    once, whether or not this user has accepted the terms.
20. §6.7 The ERROR with which a requester rejects a response has `re` = the `mid` of that PSBT_RESPONSE (sender = the
    signer, type 7).
21. §6.7 A requester whose signers all answered with ERROR ends *incomplete* without a `code`.
22. §6.7 A PSBT_COMBINE that reaches a signer that already ended *declined* or *refused* is dropped (its keys are gone).
23. §6.8 "Who opens": the constructor's `initiator` flag is set either because this client generated the code or
    because the user said that they started the session.
24. README outcome labels as in round 1: `code` on *aborted*, *refused*, and an *incomplete* caused by a timer; `by`
    on *aborted*.

### 1.2 Places where the text contradicts itself

1. **§6.7 against §8.2, the gap timer at a requester.** §6.7: "If a timer runs out (§8.2) while the requester holds
   at least one valid response, the requester finishes with what it has ... It MUST NOT discard a signature that
   someone has released." §8.2's table gives that exception for *idle* and *total* only; the gap row says *incomplete*
   (`counter_gap`). I follow §6.7 for every timer, because of its MUST NOT.
2. **§6.7 response rule against *nothing to add*.** A response needs "one or more new partial signatures on every
   input". A signer whose key already signed *some* inputs has something to add but no lawful response, and "nothing
   to add" is not true either. The text has no answer for it; this client refuses to build such a response.
3. **§6.8 several smaller calls against the typed comparison.** Only the initiator's program shows the string before
   anything is typed. In a call between two joiners that comes before either has spoken with the initiator, neither
   program may show a string, so neither can read one. Not a contradiction if the initiator's calls come first, but
   the text does not say so.
4. **§6.7 PSBT_COMBINE "to every signer, answered or not" against §8.2 erasure.** A signer that declined or refused
   has erased its pairwise keys, so the COMBINE sent to it cannot be read. Harmless, but the sentence promises more
   than it delivers.
5. **§8.2 idle timer against §6.7's combine on a timer.** A signer's idle clock starts when the request arrives; the
   requester's starts again at each response. So the signers who answered always time out first, before the
   requester's timer makes it combine, and never learn the result. (To be checked with a demo.)

## 2. First run, before any code change after the update

`node run-vectors.js ../vectors/v1`, run once after the update above and before any other change:

| File | Passed | Failed |
|---|---|---|
| code.json | 29 | 0 |
| hello.json | 16 | 0 |
| pair.json | 13 | 0 |
| envelope.json | 54 | 0 |
| sas.json | 28 | 0 |
| assembly.json | 59 | 0 |
| sessions.json | 23 | 0 |
| refusals.json | 60 | 0 |

## 3. Classification

No failure on the first run, so nothing to classify as (a) my bug, (b) text silent and settled by a vector, or
(c) vector against the text. Round 1's one case (c), `counter-gap`, is gone: the revised §6.5 limits the 5 seconds to
calls for a gap from the same sender, and the vector now expects the roll call at the gap. The `gapLimit` option
existed only for that vector and has been removed, as have `recall` (the call "about once a minute" is no longer in
the text) and `freshRoll` (round 1's proposed repair is now the rule).

A pass says only that the vectors do not contradict my guesses. To see which guesses they actually test, I changed
the client one guess at a time and reran every file (copies in a scratch directory; not part of this tree):

Settled by a vector (the change makes at least one case fail):
- the gap's roll call is not suppressed by the roll call of the join (`counter-gap`, `counter-gap-filled`);
- *nothing to add* is ERROR code 15 (`request-nothing-to-add`);
- the afterglow after an outcome that is not a success still resends (`declined-then-asked-to-resend`);
- a new hello that fills the room opens a roll call again even if one is open (`wait-quick-reload`, `waiting-too-many`);
- a ceremony message before the sender's reveal is an ABORT, not held (`ceremony-before-reveal`);
- a reserved type is an ABORT (`unknown-core-type`);
- a requester with a response combines when the idle timer runs out (`requester-timeout-keeps-signatures`).

Not settled (the change passes every vector), so two implementations can differ here and both pass:
- guess 1, low-order key after the freeze: ABORT or ignore;
- the gap limit per sender or per session;
- guess 7, reserved type before the reveal: `unsupported_type` or `validation_failure`;
- guess 9, the idle clock after comparing: restart or resume; and whether it runs while comparing at all;
- contradiction 1, the gap timer at a requester that holds a response;
- guess 14, what "claims" means for the path length in check (c);
- check (g) as a whole: removing it fails nothing;
- guess 10, the afterglow of an outcome reached before the freeze;
- whether the roll call of the join opens a clock (round 1's rule) or not (the revised rule);
- whether a rejoin into a full waiting room opens a roll call (§8.3 says it does).

## 4. Final run

Unchanged from the first: every file passes (29, 16, 13, 54, 28, 59, 23, 60), with no option in the harness.

## 5. Fuzz run

`node fuzz.js table honest` (3,000 sessions, about 23 s) and `node fuzz.js table attack` (3,600 sessions, about 16 s),
100 seeds in each cell, three worker processes. The simulation is round 1's (delays from 0.02 to about 6 s, order kept
per sender and receiver), with one change: people now compare as §6.8 says. The initiator reads its string; every
other person types what they hear; each chooses *matches* only after every other person has said theirs matched; and
if anyone's program stopped or anyone said no, everyone chooses *does not match*.

| Disturbance (as expected, of 100; n = 2, 3, 5) | Round 1 | Round 2 |
|---|---|---|
| clean, setup and signing | 100, 100, 100 | 100, 100, 100 |
| signers decline (now 30% of declines are *nothing to add*) | 100, 100, 100 | 100, 100, 100 |
| up to two dropped connections each, setup and signing | 100, 100, 100 | 100, 100, 100 |
| declines and dropped connections | 100, 95, 93 | 100, 100, 100 |
| reloads before anyone has frozen | 99, 82, 59 | 100, 99, 92 |
| (round 1, with its proposed fresh roll call) | 100, 99, 91 | (now the rule) |
| mishearing: each entry wrong with probability 0.35 (new) | | 98, 90, 84 |

Setup and signing give the same numbers in each row because the random draws before the ceremony are the same.

Causes of what still fails:
- **Reloads** (1 at n = 3; 8 at n = 5). Every trace I read is the exception §8.3 now admits: a page that answered and
  then left, and others froze around it. With slow links the window is not "a second or two" but the roll call's
  round trip, several seconds. Those who froze abort (`unexpected_participant`) when the new page arrives; those who
  had not frozen hold the aborted participants' keys, cannot read their ABORT, and wait (up to 24 hours) until
  their users give up.
- **Mishearing** fails exactly at the rate the model sets (1 - (1 - 0.35^3)^(n-1)): three wrong entries end the session
  as *does not match*, with the warning about interference. This is the text working as written.
- **Declines and dropped connections** now complete: the afterglow after every outcome (§8.2) resends a lost ERROR.

Attacker who holds the code and runs the relay (attack failed = no honest person chose *matches* with one of the
attacker's keys in its view; 100 seeds per cell, setup and signing, n = 2, 3, 5):

| Attack | Attack failed | How the sessions ended |
|---|---|---|
| interpose: two views, the attacker's keys in each | 100% | everyone *aborted* (`sas_mismatch`) after three wrong entries; all warned |
| interpose and withhold its reveals | 100% | all *incomplete* (timeout, some `counter_gap`), all told "may have been interference" |
| join as an extra seat over an honest relay | 100% | `unexpected_participant`; those not yet frozen keep waiting |
| hide one person and give them a view of attacker seats | 100% | everyone *aborted* (`sas_mismatch`) |
| hide one person and leave them alone | 100% | the others' strings all match and the voice count is right; nobody confirms only because the hidden person cannot say "matches". Sessions sit in *comparing* (the idle timer is off there) |
| replay old hellos (no seat), with reloads | completion 76/78, 65/63, 41/41 | the rest *aborted* `unexpected_participant`: a replayed hello of a reloaded page |

Safety held in all 6,600 sessions: no two honest participants that chose *matches* had different strings or member
sets, and none held different wallets or finalized transactions.

What the fuzz run does not show: the strings' strength (a 2^-40 match never happens in 6,600 tries), and agreement with
any other implementation. These clients share one author and one reading of the text.

## 6. Round 1's ten problems against the revised text

`node demos.js` replays them (R1 to R7) and shows the new ones (N1 to N5).

1. Different transactions to different signers (§6.7): **not closed, now stated.** The text admits it, forbids telling
   signers that the others saw the same payment, and asks (SHOULD) for the txid to be shown for comparison (R1).
2. Initiator reloads in the waiting room (§6.8): **closed.** The user can say that they started the session (R2).
3. Reload while a roll call is open (§5.3): **closed** by reopening on every new hello that fills the room (R3), except
   the window §8.3 now admits (section 5: 100, 99, 92 against 99, 82, 59).
4. `unexpected_participant` caused by a relay without the code: **wording closed, behavior unchanged.** The text now
   says it may be a replay (R4). The same replay can also end a participant before the freeze (N3).
5. One ERROR per recipient: **closed.** A reserved type is now an ABORT, and no rule calls for a second ERROR (R5).
6. Size limit: **closed** for requests and responses by check (g) (R6); one residue for a finalized COMBINE (N4).
7. Nothing to add: **closed** with ERROR code 15 (R7); one residue for a key that signed some inputs (N2).
8. Last message not repeated: **closed** by the afterglow after every outcome (fuzz: 100, 100, 100).
9. Retyping the same code gives another try: **not closed, now stated** in §6.8. No client can refuse a code it has erased.
10. Relay limits against client rules: **closed.** No closing for silence, 20 connections, retry after `full`.

## 7. New problems and remaining ambiguities, by severity

1. **Medium. §6.8, §4.1: a hidden person is caught only by their silence, not by the count.** The relay hides one person
   and gives their seat to the attacker. Everyone else's strings match, and the number of voices equals the number on
   the screen, because the hidden person is on the call. Only the rule "chooses *matches* only after hearing every other
   participant say so" stops it, and the hidden person's program shows only a waiting room. §4.1 and §12 credit the voice
   count. Proposed: "If anyone's program is still waiting when the others are comparing, everyone chooses *does not
   match*. A program in the waiting room MUST say that, if the others are already comparing a string, this session is
   not safe." And in §4.1: "caught because the person whose seat was taken has no string to confirm."
2. **Medium. §6.7 against §8.2: the combine on a timer reaches no signer (N1).** A signer's idle clock starts when the
   request arrives; the requester's restarts at each response. The signers time out first, erase their keys, and never
   read the PSBT_COMBINE; a signer that signed is left with "signature may have been sent" while the payment is final.
   Proposed, §8.2 idle row: "not while the people are comparing the string, and not for a signer that has sent
   PSBT_RESPONSE, which waits for PSBT_COMBINE until the total timer."
3. **Medium. §6.7 against §8.2: the gap timer at a requester (contradiction 1, N5).** §6.7 says any timer, with a MUST
   NOT discard; §8.2's gap row says *incomplete*. No vector decides. Proposed, §8.2 gap row: "*incomplete*
   (`counter_gap`), or §6.7 for a requester that holds a signature."
4. **Medium-low. §6.7: a key that has signed some inputs (N2).** It has something to add and no lawful response.
   Proposed: "...with one or more new partial signatures on every input that this signer's keys had not already signed,
   and on at least one input", and for code 15: "because its keys have already signed every input, or are not at hand."
5. **Low. §5.3: a relay without the code can end a participant before its freeze (N3).** A replayed hello of a page
   that reloaded counts as an answer, so the ten-second rule finds `n` answers and ends silently with "someone else holds
   the code"; the others are never told and wait. Proposed, the ten-second rule: "end it (`unexpected_participant`), and
   tell the user that someone else may hold the code or the relay may be replaying an earlier arrival, and that the
   others must be told to stop."
6. **Low. §6.7 (g): a finalized COMBINE can exceed the limit (N4).** Dropping the other fields of a finalized input is a
   SHOULD; at n = 15 with every key signed, keeping them gives 263,058 bytes. Proposed: "A finalized input MUST carry only
   its UTXO fields and its final script fields."
7. **Low. §6.8: several smaller calls with the typed comparison (contradiction 3).** Two joiners who speak before either
   has spoken with the initiator have no string to read. Proposed: "When the comparison is split into several calls, the
   initiator's calls come first; a participant reads the string to others only after its own right entry."
8. **Low. §8.3: "the second or two after it has answered".** With slow links the window is one round trip of the roll
   call, several seconds (section 5). Proposed: "in the few seconds after it has answered (one round trip)".
9. **Low. §6.7: PSBT_COMBINE "to every signer, answered or not" (contradiction 4).** Signers that declined or refused have
   erased their keys. Proposed: "to every signer that has not ended *declined* or *refused*."
10. **Ambiguity. §5.3: a low-order key after the freeze.** "Passes steps 1 to 4" makes it an ABORT; the zero check is in
    step 5. Proposed: "A hello whose key is one of the low-order points of RFC 7748 §6.1 is ignored in every state."
11. **Ambiguity. §6.4 step 6 against §6.8: a reserved type before the sender's reveal.** `unsupported_type` (dispatch
    first) or `validation_failure` (hold rule). Proposed, hold rule: "a core message other than SAS_REVEAL and ABORT,
    of any type, from a sender whose nonce..."
12. **Ambiguity. §8.2: the idle clock and the comparison.** Whether it restarts or resumes after *matches*. Proposed:
    "restarts when this user chooses *matches*." Note that with problem 1 a session can then sit in *comparing* until
    the 120-minute total.
13. **Ambiguity. §8.2: the afterglow of an outcome reached before the freeze.** Nothing to resend and no members; say so:
    "An outcome before the freeze has no afterglow."
14. **Ambiguity. §6.7 (c): "all but the last two steps".** I read it as exactly two more steps than the key's origin path;
    a vector with a deeper path that names a wallet key would settle it.

Nothing in the revised roll-call rule, hold rule, typed comparison, or three-entry limit let the attacker in the fuzz
run get an honest confirmation with its key in view, in 3,000 sessions with attacker seats.

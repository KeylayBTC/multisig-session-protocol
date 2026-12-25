# Findings, round 5: the final text of MSP v0.1-draft.3

Sources: `spec.md`, `spec-changes-round5.diff`, `vectors/`, and this directory; nothing else was opened. The unchanged code had
been run on the new vectors first, so its failures were known. The diff answers all seven problems in `FINDINGS-round4.md`.

## Counts

| | Before | After |
|---|---|---|
| `run-vectors.js` | 302 passed, 5 failed | 307 passed, 0 failed |
| of these, `refusals.json` | 78 passed, 5 failed | 83 passed, 0 failed |
| `checks.js` | 136 passed | 147 passed, 0 failed |

The five were `signer-stops-asking`, `signer-stops-asking-total`, `does-not-match-after-agreement`, `combine-nothing-new`, and
`combine-complete-without-txid`: the text's rule had changed each time. No vector contradicts the text.

**Fuzz:** `node fuzz.js`, 6,600 sessions, three processes, 35 s. Cases where two honest people confirmed or got different things:
0. The completion table is that of round 3. These sessions are too short to reach the new limits, and nobody in them speaks up
after *wallet agreed*; the vectors and `checks.js` test those.

## What changed in the code

- §8.2: a signer with an unanswered request stops at 25 minutes idle and 110 in total, and cannot approve after that.
- §6.7: PSBT_COMBINE without `txid` needs a new signature, and is refused if the threshold is reached.
- §6.8: *does not match* works through the afterglow of *wallet agreed*, and sends the ABORT.
- My own readings: a request that arrives after 110 minutes is not shown, and the requester does not send one that late.
- `demos.js`: F3 is gone, because the text closed that case. G1 and G2 replay item 1 below.

Undoing each of the three rules makes its vector fail. For the two readings of my own there is no vector.

## Still open in the changed sentences

None of these lets anyone take money.

1. **§8.2. A signer can still outlive the requester.** "25 minutes idle and 110 in total ... Otherwise a signature could leave for a
   requester that has already gone." Each side counts on its own clock, and three things use up the 5 minutes. A signer that was
   offline for 10 minutes when the request was sent starts its 25 when the resend arrives, and the requester's 30 have run since it
   sent (G1). A signer that froze 10 minutes after the requester reaches its 110 five minutes after the requester's 115 (G2). And a
   requester "MAY use shorter limits", which the signer is not told. The signer's record stays true: a signature may have been sent.
   Proposed: say that the rule makes this rare and does not exclude it, and that a requester SHOULD NOT shorten its limits.
2. **§8.2. A request sent between 110 and 115 minutes.** Nothing forbids it, but signers whose clocks agree with the requester's must
   end at once. Proposed: "An initiator MUST NOT send PSBT_REQUEST later than 110 minutes after its freeze", or somewhat earlier,
   so that people have time to read.
3. **§8.2 and §8.1 against §6.8.** §6.8 now keeps *does not match* "through the afterglow of *wallet agreed*". §8.2 still says of the
   afterglow: "After *wallet agreed* it also accepts an ABORT (§6.6). It acts on nothing else, and no other outcome changes." The DONE row
   in §8.1 has only "resend requests, for 2 minutes", and FROZEN, VERIFIED, and CEREMONY do not list the choice either. I follow §6.8.
4. **§6.8. An ABORT late in the afterglow.** Others whose two minutes have already ended do not get it and keep *wallet agreed*. The text
   does not have the program say so. Proposed: it tells its user to tell the others, on the call, not to fund the wallet.

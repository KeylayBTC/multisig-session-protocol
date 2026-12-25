# Test vectors

Known-answer tests for the Multisig Session Protocol, v0.1-draft.4. Each file gives inputs, the values in between, and the exact result, so that an implementer can check their bytes before they talk to anyone else's software.

All byte strings are lowercase hexadecimal. All keys, seeds, and nonces are fixed test values. **Never fund any wallet in these files.**

## Files in `v1/`

| File | Spec | What it covers |
|---|---|---|
| `code.json` | §5.1, §5.1a, §5.2 | Generation from a participant count and ten characters; spellings that normalize to one code; inputs to refuse, with the reason; `salt_v1`, `K_code`, `channel_id`. Under `supplied`: codes built from a person's secret, secrets to refuse, and secrets that must (`alert`) and must not (`no_alert`) raise the easy-to-guess alert, with the number of characters counted. |
| `hello.json` | §5.3 | The commitment, the 77 bytes under the MAC, the MAC, the plain hello, the roll call (`reply_requested`), and hellos to ignore. |
| `pair.json` | §5.4 | X25519, the HKDF `info`, `K_AB`, and the public keys whose output is all zero. |
| `envelope.json` | §6.1 to §6.4 | `mids`; `seal` (nonce, AAD, and whole envelope for five messages); `drop` (envelopes to ignore, by the stage that catches them: `structure` before decryption, `authentication` at decryption); `malformed_body` (plaintexts that strict decoding refuses). |
| `sas.json` | §6.8 | The string for two, three, and fifteen participants, with the preimage or its hash. |
| `assembly.json` | §6.6a | Four wallets from keys as devices export them; every form of descriptor to accept on import; ten to refuse; six key contributions to refuse. |
| `sessions.json` | §5 to §8 | Eleven whole sessions, each from the side of every participant who has a script. |
| `refusals.json` | §5 to §8 | 83 scripts in which one participant meets a hostile, broken, or unwilling peer. |

A stricter alert than the one in §5.1a is allowed. An implementation that has one passes `alert` in full and may differ on `no_alert` and `counted`.

`reason` strings in `code.json` and `assembly.json` belong to the test tools. An implementation has to refuse the input; it need not use the same word.

## Session scripts

A script is one participant's side of a session. Feed its steps, in order, to an implementation that has been given the values in `private`, and compare what it sends and concludes. Two implementations that pass every script would interoperate in those sessions, because every byte either would receive is there.

`private` holds what a real client would draw at random or already have: `code`, `sk`, `pk` (derived from `sk`), `r`, `initiator`, and `wallets`, the wallets it holds (canonical descriptor and `network`).

Each step has `do` and may have `send`, `sas`, and `outcome`:

| `do` | Meaning | Other fields |
|---|---|---|
| `joined` | the relay answered `joined` for the first time | |
| `rejoined` | the connection was lost and made again, with state intact | |
| `recv` | a binary message arrives | `msg` |
| `tick` | time passes | `seconds` |
| `sas_match`, `sas_differ` | the comparison ends in *matches* or *does not match* (§6.8); typing and wrong entries are not scripted | |
| `open_setup` | the initiator's user opens a setup | `terms` (`m`, `script_type`, `network`, `account`), `note` |
| `contribute` | the user accepts the terms and gives a key | `key`, `bridged` |
| `request` | the initiator's user asks for signatures | `psbt`, `wallet`, `network`, `note` |
| `approve` | the user approves; the PSBT is the request with this signer's new signatures already merged into it | `psbt` |
| `decline` | the user says no to the terms or the request, or has no signature to give | `reason`, only when it is `nothing_to_add` |

- **`send`** is everything the participant must send in answer to the step, in order, and nothing else; if it is absent, the participant must send nothing. Each item is `[to, bytes]`, where `to` is `"*"` for a message to the whole channel or the recipient's public key.
- **`sas`** appears on the step at which the string is first known.
- **`outcome`** appears on the step at which it is reached, or changes. A script's last field repeats the final outcome, or `null` if the script stops first. The labels are the test tools' own: outcome names have underscores (`wallet_agreed`), and an implementation need not report them. `code`, the name of the error (§6.9), appears on *aborted*, on *refused*, and on an *incomplete* that a timer caused. `by`, which is `self` or `peer`, appears on *aborted* only. `signature_may_have_been_sent` appears for a signer whose checks passed (§4.2). `txid` is in the order that explorers print.

**Choices that the scripts pin.** The specification leaves a few things open. To make the bytes comparable, the scripts fix them as follows. An implementation that differs on these alone is not wrong, and a test harness may compare without them.

1. A message to everyone goes to the recipients in ascending order of public key.
2. A participant answers every roll call at once, without the optional limit of §5.3.
3. No ABORT or ERROR carries `detail`.
4. Fields of a PSBT are written in ascending byte order of their keys, within each map.
5. The requester combines as soon as every signer has answered.
6. When one hello calls for several messages, the plain hello goes first, then a roll call or the reveals. When a participant rejoins, its roll call goes first, then its stored envelopes, grouped by recipient in ascending order of public key.

## Running

```
python3 tools/verify-vectors.py            # every file
python3 tools/verify-vectors.py sas.json   # one file
```

Python 3.9 or later, standard library only. Exit code 0 means that every check passed.

## Regenerating

```
python3 vectors/gen-vectors.py           # writes v1/
python3 vectors/gen-vectors.py --check   # fails if v1/ differs from what it would write
```

The output is the same on every run. Regenerate only when a normative change alters a value, and record the change in `CHANGELOG.md`.

## What these do and do not show

The generator and the verifier share one model of the protocol (`tools/msplib.py` and `tools/mspsession.py`). When the verifier passes, the files match that model, and nothing more. `tools/independent-signer/` is a second program, written from the specification's text and these files without sight of the model; its README says how it was made and what it does not prove. Neither replaces an implementation by someone else, which §13 requires before the freeze.

Not covered: what a screen must show, limits on roll-call answers, the request size limit (check (g) of §6.7), the relay's own rules, the 24-hour limit, the 90-minute limit on asking for signatures, the comparison between people, and the pre-funding checkpoint. `spec/conformance-suite-spec-v0.1-draft.md` has procedures for those.

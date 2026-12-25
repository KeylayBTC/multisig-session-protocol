# Multisig Session Protocol

**An encrypted session layer for remote bitcoin multisig setup and signing.**
Draft specification · `v0.1-draft.4` (2026-12-25) · not frozen · no conforming implementation yet · not reviewed by a cryptographer

[![vectors](https://github.com/KeylayBTC/msp/actions/workflows/vectors.yml/badge.svg)](https://github.com/KeylayBTC/msp/actions/workflows/vectors.yml) · [Specification](spec/msp-spec-v0.1-draft.md) · [Explainer](spec/msp-explainer.md) · [Test vectors](vectors/) · [Review questions](spec/review-questions.md) · [Discussion on Delving Bitcoin](https://delvingbitcoin.org/t/multisig-session-protocol-draft-spec-for-remote-multisig-setup-and-signing-needs-review/3103) · [Changelog](CHANGELOG.md)

---

## What this is

BIP-129 (BSMS) standardized the file that a multisig setup produces. It does not say how cosigners in different places exchange that file, or the PSBTs that follow. Several tools now carry this exchange. Each admits a participant on the strength of a link, an invitation file, or a server's word. None that we have found specifies a check that the person on the other end is who the others think.

That check is what the Multisig Session Protocol adds. Two to fifteen people share a short code and join one live multisig session. One of them gives the others twelve digits and they type them in, over any channel that shows who is answering: in the same room, on a call, by voice message, or in a chat where they have verified each other. If the digits match for everyone, nobody has slipped in between them, and only then does anything about the wallet move.

The protocol defines three things:

1. **Sessions**: how people who share a code form a private channel over a relay they do not trust, and how each of them knows exactly who is in it.
2. **Messages**: typed, authenticated envelopes for a setup and for a signing, and the checks each step requires. In a setup, everyone sends a key to everyone, every program builds the wallet itself, and all confirm that they built the same one. Nobody hands out a descriptor, so there is no coordinator to compromise. In a signing, each signer refuses a transaction that does not spend from a wallet it holds, checks every amount against the full previous transaction, and shows its user every payment.
3. **Transports**: a WebSocket relay that stores nothing, QR codes and files across an air gap, and an outline for Nostr.

It defines no payload formats, no wallet, and no identity system.

## Documents

| Read this | If you want |
|---|---|
| [**Specification**](spec/msp-spec-v0.1-draft.md), `v0.1-draft.4`, 2026-12-25 | The normative text: sessions (§5), messages (§6), transports (§7), lifecycle (§8), test vectors (§10), the differences from Keylay (§14), and later extensions (Appendix A). Read §1.3, *Limitations of this draft*, first. |
| [**Explainer**](spec/msp-explainer.md) | The reason behind each decision in plain language, with matching section numbers. |
| [**Review questions**](spec/review-questions.md) | The four open cryptographic questions, each with what the author believes. Issues #1 to #4. |
| [**Changelog**](CHANGELOG.md) | Every normative change, dated. |
| [`vectors/`](vectors/) and [`tools/`](tools/) | Known-answer tests, whole sessions byte for byte, refusal scripts, and the programs that make and check them. |
| [`tools/independent-signer/`](tools/independent-signer/) | A second program, written from the specification's text without sight of the first. What it found is in its `FINDINGS` files. |
| [**Conformance procedures**](spec/conformance-suite-spec-v0.1-draft.md) | How to test an implementation, including what vectors cannot show. |
| [`spec/notes/`](spec/notes/) and [`spec/defects/`](spec/defects/) | Design studies and the author's defect reports against earlier drafts. |

## What runs today

No program implements this draft in full. [Keylay](https://app.keylay.org) ([source](https://github.com/KeylayBTC/keylay), MIT) is a browser application and the intended first implementation.

- **Keylay 0.10** connects two people with its own handshake. It has no string comparison, and its messages are not this protocol's. The spec's §14 lists the differences.
- **Keylay 0.11** was built from this draft for sessions and setup. It had not been released when this was written, on December 25, 2026. Its session code passes the test vectors. It does not claim either role of §9: it has no field for choosing a relay, which §7.1 requires, and it cannot set up a P2SH-P2WSH wallet. Its `security.md` lists the known gaps. Nobody outside the project has reviewed it.

## Threat model in one paragraph

The relay is the adversary. It sees ciphertext, a meeting-point identifier, message types, addresses, timing, and sizes, and it may drop, delay, repeat, reorder, or inject. There is no coordinator: the participant who starts proposes terms that everyone must accept, and has no other power. The session code is a secret shared outside the session. If it is stolen, comparing the string is what catches the thief. The protocol does not defend against a compromised device, a compromised website that serves the client, one person who takes two seats among friends who do not count voices, or what the relay can see. The full statement is in spec §4.

## Limitations of this draft

Read these before the spec. Spec §1.3 states them at greater length.

- **Not reviewed by a cryptographer.** The string, the commitment behind it, and the membership rules are the author's own arrangement of known parts, for two people and for groups. Review is a condition of the freeze ([#1](https://github.com/KeylayBTC/msp/issues/1)). Until then, use test networks.
- **The code can be guessed offline** by whoever runs the relay, at the cost of a slow hash per guess. A generated code has 49.5 random bits against that. A code that a person makes up is allowed, is not recommended, and sets off an alert when it is easy to guess; with a guessed code, comparing the 12 digits is the only defense left. A password-authenticated join would remove the problem and is not adopted ([#3](https://github.com/KeylayBTC/msp/issues/3)).
- **Everyone must be online at the same time**, and able to reach each other over a channel that shows who is answering. A phone that reloads the page after the comparison begins ends the session for all.
- **Requests are large**, because every input carries its whole previous transaction. Limits on real signing devices have not been measured ([#5](https://github.com/KeylayBTC/msp/issues/5)).
- **No Taproot multisig, no post-quantum protection, and no hiding of addresses from the relay.**

## Test vectors

```
python3 vectors/gen-vectors.py --check      # the files are what the generator writes
python3 tools/verify-vectors.py             # the reference model agrees with them
node tools/independent-signer/run-vectors.js   # so does the second program
```

Python 3.9 or later and Node.js 22, with nothing to install. All three run on every push. The vectors cover every derivation, eleven whole sessions from every participant's side, and 83 scripts in which one participant meets a hostile or broken peer. See [`vectors/README.md`](vectors/README.md).

Both programs were written with an AI system's help for the same author, so their agreement shows that the text can be implemented consistently. It does not show that the design is right, and it does not meet the freeze condition of two implementations by different people.

## Status and process

- Every normative change is dated in [`CHANGELOG.md`](CHANGELOG.md).
- **Freeze** (spec §13) needs a published external cryptographic review with its findings resolved, two interoperating implementations of the signer role by different people, and 90 days with no normative change. Until then nothing may be called a reference implementation of the protocol or "compliant" with it.
- The venue (a BIP, a document of its own, or another body) is undecided until a second implementation exists.
- What is left before the freeze is in the spec's Appendix B. Defects are filed in [`spec/defects/`](spec/defects/) and in Issues.

## Related work

Facts about other projects are from their public pages and repositories as read in December 2026. Spec §4.4 says more.

- **Signing Room** (S. Carlin, 2026): a live, account-free product with a CC0 draft specification. It began with signing. Version 5 adds Descriptor Rooms, where a coordinator fixes the policy, cosigners add keys, and each attests to the descriptor that results. It supports Taproot and people who are not online together; this protocol does neither. Whoever holds the link is a member.
- **RoundTable** (Cofund Research): 2 to 20 participants over public Nostr relays at different times, with published test vectors, for test funds only. A participant is admitted by an invitation file.
- **Nunchuk, Bitcoin Keeper, Liana Business, and Bitcoin Safe** coordinate among users of one wallet. **Coldcard Key Teleport** moves keys and PSBTs between devices whose wallet is already set up.
- **R. Turon** (2026): what a transport must guarantee for PSBT and MuSig2 rounds over relays that deliver at least once. This protocol takes its message identity and sequencing from there.
- **C. Raw** (draft BIP, bitcoin/bips pull request 2422): the canonical descriptor text that this protocol uses.
- BSMS, PSBT, BIP-48, BC-UR, GSTP, Hubert, NIP-46, X3DH, CPace, ZRTP, and MLS: spec §4.4.

## How to get involved

- **Review** the open constructions ([#1](https://github.com/KeylayBTC/msp/issues/1) to [#4](https://github.com/KeylayBTC/msp/issues/4)). This is the most valuable thing a reader with a cryptography background can do. Each issue states what the author believes, so a reviewer can answer yes or no, with reasons.
- **Implement the signer role** in any language against `vectors/`. A partial implementation that fails a vector is more useful than agreement in prose. Please do not start from the code in `tools/`: the point is to test the text.
- **Hardware-wallet and coordinator maintainers:** tell us what payload-size and frame-count limits your device reads reliably ([#5](https://github.com/KeylayBTC/msp/issues/5)); spec §7.3 needs the numbers.
- **Ask.** Issues and Discussions are open. Delving Bitcoin thread: [link](https://delvingbitcoin.org/t/multisig-session-protocol-draft-spec-for-remote-multisig-setup-and-signing-needs-review/3103).

Presented at Blockchain Commons' Gordian Developers meeting (August 2026) and TABConf 8 (October 2026).
Contact: Stan Reeves · contact@keylay.org · [@onedigitmoney](https://github.com/onedigitmoney)

## License

Specification text and explainer: [CC0-1.0](LICENSE-CC0). Test vectors and tooling: [MIT](LICENSE-MIT).

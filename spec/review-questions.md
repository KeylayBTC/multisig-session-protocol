# Multisig Session Protocol: questions for cryptographic review

*Restated 2026-12-25 for `v0.1-draft.4`. Section references are to `msp-spec-v0.1-draft.md`. Each question says what the author believes, so that a reviewer can answer yes or no, with reasons, rather than start from nothing. The author is not a cryptographer. Nothing here has been reviewed. Each question has a GitHub issue, #1 to #4. Q1 is the one the freeze waits for.*

---

## Background in one page

Two to fifteen people share a code out of band. A generated code has 12 characters: one gives the number of participants `n`, ten are random (49.5 bits), and one is a check. A person may instead supply the secret, which can be weak; the program adds the count and the check and warns when the secret is easy to guess (§5.1a). Each program stretches the code with PBKDF2 to `K_code` and derives a public room name, `channel_id`. Each sends a **hello** to the room: a fresh X25519 key `pk`, a commitment `cm = SHA-256("MSP-V1-SAS-COMMIT" || pk || r)` to a fresh 32-byte nonce `r`, and an HMAC of these under `K_code` (§5.3).

When a program holds `n - 1` other hellos it calls the roll. When exactly those `n - 1` have answered within ten seconds, it **freezes** its list of members, erases its private key, and sends its nonce `r` to each member, encrypted under a pairwise key from X25519 and HKDF, with `K_code` as salt (§5.4). Programs freeze separately, at slightly different moments. When a program holds every nonce and each opens its commitment, it computes

```
SAS = SHA-256("MSP-V1-SAS" || channel_id || uint8(n) || sorted (pk_i || r_i) || 0x0000)  mod 10^12
```

One person gives the 12 digits to the others, over a channel that shows who is answering, and every other person types them (§6.8). Until its own user confirms, a program sends nothing but nonces and aborts, and acts on nothing else. The wallet's terms, keys, confirmations, and transactions follow under the pairwise keys.

The adversary runs the relay. The case that matters most is an adversary that runs the relay **and** holds the code.

---

## Q1. Is the string sound, for two people and for groups?

**What the author believes.** The adversary splits the honest participants into two or more views with its own keys in each. Take an honest participant X. Everything the adversary chooses in X's view is a key or a nonce behind a commitment, and all of it is fixed in hellos that X held at its freeze. X reveals `r_X` only after the freeze. So the last input to X's string is 256 random bits that the adversary did not know when it fixed the rest. Of two honest participants with different views, the one that freezes last has a string that is unpredictable at a time when the other's is at best known. They agree with probability about 10^-12, or 2^-39.9, for each session on which the adversary can interpose. No computation improves this. The adversary has to make *all* honest views agree, so the bound does not grow with `n`.

This follows the structure of Vaudenay's SAS protocols and the group protocols of Laur and Pasini. The schedule is the author's own: pairwise and not broadcast reveals, separate freezes, and a roll call.

**What is asked.**

1. Is "reveal only after holding `n - 1` commitments, with membership then frozen" sufficient, given that participants freeze at different moments and that reveals are pairwise? Does the argument hold for `n` parties as stated?
2. Does the roll call open anything? It adds a phase before the freeze in which a hello may be dropped and accepted again under the same key and commitment. A relay can replay hellos of people who left.
3. The adversary learns each honest nonce as it is sent, so it can tell that the strings will differ and withhold its own. The session then stalls instead of showing a mismatch (§6.8, "A failed try can look like a fault"). The draft counts this as one try and tells users to change the code and the channel. Is that enough?
4. Is it sound to leave the wallet out of the string, given that key contributions and confirmations travel later under the authenticated pairwise keys?
5. Are 12 decimal digits enough for an attack that allows one try per session? ZRTP and Bluetooth use about 20 bits with a similar structure. Draft.2 used 59.
6. Can a stranger who holds the code and takes a seat, without interposing, gain anything beyond what §4.1 and §6.8 say? The string does not catch this case. The count of people and the displaced person's screen are meant to.

The November study of the alternatives is in `notes/sas-commitment-study-2026-11-07.md`. It covers two participants and an earlier schedule.

## Q2. What should people compare when they are never online together? *(asynchronous profile, A.6; not part of v0.1)*

**What we believe.** Without a live moment there is no commitment that everyone holds before anyone reveals, and the adversary has unlimited time. A short string is therefore useless. A value too long to search, compared later over a verified text channel, needs no commitment. The wallet's first address alone would reveal a substituted key and would miss an interposer that relays everything honestly and only reads. So the value must also cover the session's key material.

**What is asked.**

1. Is a comparison over `descriptor_hash` and a hash of the prekey bundles that were used sufficient, given that each participant checks that its own key is present (§6.6a)?
2. How long must that value be, and can people still compare it over text?
3. Do signatures by the contributed keys over the channel, the descriptor hash, the network, and an expiry add anything that the comparison does not?

## Q3. Is the join safe against offline guessing, and does the split-code proposal fix it?

**What we believe.** The join is not a standard PAKE (password-authenticated key exchange). Everything the relay sees that comes from the code, meaning `channel_id` and every hello MAC, is an offline oracle on it. Security therefore rests on the entropy of the code times the cost of PBKDF2, which is 49.5 random bits for a generated code and can be next to nothing for one that a person made up, and a fixed public salt means that one search covers every session the relay logs. Supplied codes are allowed with an alert (§5.1a), on the belief that a guessed code then leaves exactly one defense, the string of §6.8, and that this defense does not depend on the code being secret. Forward secrecy holds, so a code recovered after a session yields nothing. One recovered during a session, which with 24 hours to gather can be a day, enables interposition, and the string is then the defense.

Proposed fix: split the code into a short public **rendezvous segment**, the only part hashed into `channel_id`, and a **secret segment** used only as the password in CPace. The relay would then learn nothing offline about the secret; each join attempt would test one guess, online and visibly.

**What we want from the reviewer.**
1. Does the split-code + CPace design eliminate offline guessing on the secret segment?
2. Does the rendezvous segment leak anything we have not considered, for example correlation across sessions if users reuse rendezvous segments?
3. Is CPace the right PAKE for an n-party setting built from pairwise channels, or does running it pairwise introduce a weakness a group PAKE would avoid?
4. A practical consequence we want confirmed: under the PAKE, user-chosen memorable codes would face only online guessing, so a code of ~25–30 bits could be acceptable where today's join needs ~50. Is that reasoning sound, and what guess-rate assumption should the spec state?
5. Is the belief about supplied codes right? With the code known to the attacker from the start, does the string alone still limit an interposer to one chance in 10^12 per session, and does §5.1a miss anything that a guessed code gives away?
6. With a PAKE in place, is the SAS still necessary? (We believe yes, because no PAKE helps if the code itself was intercepted, but want that confirmed.)
7. The online-only claim requires that **nothing** derived from the code is published. Appendix A.2 lists five values: `channel_id`, the hello's MAC, the salt of the pairwise keys, the salt of the session key in A.1, and any MAC on a bundle. Is the list complete?

## Q4. How can the first asynchronous message be authenticated? *(asynchronous profile, A.1; not part of v0.1)*

**What we believe.** Earlier drafts authenticated prekey bundles with a MAC under `K_code`. Draft.3 no longer relies on that, because such a MAC on a stored bundle is one more offline oracle on the code. Until an asynchronous password-authenticated exchange has completed a round trip, a bundle is unauthenticated, and nothing about the wallet may be sent to its owner.

**What is asked.** Is there a sound way to authenticate a first bundle before any exchange has completed? If not, is "send nothing about the wallet until it has" the right rule?

---

## Not in scope for this review

The descriptor-assembly function (§6.6a) is a byte-exactness problem settled by test vectors, not cryptography. Transport bindings (WebSocket, Nostr, QR) do not affect the security of the session layer. Post-quantum protection is out of scope for v0.1 and is stated as a limitation (§1.3).

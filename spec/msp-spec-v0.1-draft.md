# Multisig Session Protocol, Draft Specification v0.1

```
  Title:    Multisig Session Protocol: encrypted sessions for remote
            multisig setup and signing
  Author:   Stan Reeves <contact@keylay.org>
  Status:   Draft
  Type:     Standards Track (informational until a second implementation exists)
  Created:  2026-08-29 (first complete draft); published 2026-11-21 as v0.1-draft.2
  License:  CC0-1.0 (text), MIT (test vectors and tools)
  Version:  0.1-draft.4 (2026-12-25). Incompatible on the wire with draft.2;
            see CHANGELOG.md.
  Implementations: none yet. Keylay (app.keylay.org, MIT) is the intended
            first one; see section 14.
```

**Abstract.** The Multisig Session Protocol lets 2 to 15 people who are not in the same place set up a bitcoin multisig wallet, or sign a transaction from one, in one live session: a multisig session. They share a short code. From it their programs derive a meeting point and a set of pairwise keys, and commit to random values. One of them gives the others a 12-digit string, some way that shows who is speaking, and the others type it. If it matches everywhere, no one is interposed. Only then does anything about the wallet move: terms, keys, confirmations, or a partially signed transaction (PSBT). Every participant receives every key directly from its contributor, builds the wallet itself, and confirms that everyone else built the same one, so no coordinator can substitute a key. Every signer checks that a transaction spends from a wallet it holds, verifies every amount, and approves the destinations itself. The relay that carries the session is treated as hostile. It sees who connects, when, and how much, and the types of the messages; it learns no key, no wallet, and no transaction, and it stores nothing. The protocol defines sessions and messages. The payloads are existing standards: key expressions and descriptors (BIP-380, BIP-383, BIP-389), and PSBTs (BIP-174).

**Status.** A complete draft for review and trial implementation. Not frozen, and **not reviewed by a cryptographer**. Read §1.3 before the normative text.

**Companions.** `msp-explainer.md` gives the reasons in plain language, with matching section numbers. `CHANGELOG.md` records what changed and when. `conformance-suite-spec-v0.1-draft.md` says how to test an implementation. `review-questions.md` asks for outside review.

---

## 0. Motivation

BIP-129 (BSMS) standardized the file that a multisig setup produces. It does not say how cosigners in different places exchange that file, or the PSBTs that follow. Several tools now carry the exchange. Each admits a participant on the strength of a link, an invitation file, or a server's word. None that we have found specifies a check that the person on the other end is who the others think.

That gap is where multisig fails. Each signer knows its own key and learns the others' from somewhere. Whoever controls that somewhere can substitute a key at setup, and every signer then faithfully verifies addresses of the wrong wallet. The attack was described in 2020 ("How nearly all personal hardware wallet multisig setups are insecure," BitBox).

The Multisig Session Protocol closes it with one live session among the people themselves. A short string that they read to each other authenticates everyone's session keys at once, before anything is disclosed. Keys then go from each participant to each other participant, and every program assembles the wallet by the same exact rules. Nobody distributes keys or descriptors, so nobody can swap one without the others seeing it.

The protocol is narrow on purpose. It defines no payload formats, no wallet, and no identity system.

---

## 1. Purpose and scope

The protocol defines the three things that the payload standards leave open for people in different places:

1. **Sessions**: how people who share a short code form a private channel and know who is in it (Layer 1, §5).
2. **Messages**: typed, authenticated envelopes for the steps of a setup and of a signing, and the checks each step requires (Layer 2, §6).
3. **Transports**: how envelopes travel over a relay, Nostr, or QR codes (Layer 3, §7).

The envelope is the same on every transport, and no particular party's infrastructure is needed.

**Sessions are for groups.** A session has 2 to 15 participants. One profile covers all sizes: a two-person session is the group session with `n = 2`, not a separate protocol. Fifteen is the most keys a P2SH-P2WSH multisig can hold and more people than are likely to be online together.

### 1.1 Non-goals for v0.1

- **People taking part at different times.** Everyone is present at once. A setup needs a live comparison to be safe, and a signing can already be split into several sessions (§6.7). An asynchronous profile is outlined in Appendix A.1, is the target for version 2, and is not implementable from this document.
- **Several people proposing terms.** One participant opens; the rest accept or refuse. Types 64 to 127 are reserved (A.3).
- **One participant contributing several keys.** Each contributes exactly one. Someone who holds two keys of a wallet takes part twice, from two clients, and the others see two seats.
- **Group encryption such as MLS** (A.5), **Taproot multisig** (§1.3), and **post-quantum key exchange** (§1.3).
- **Wallet functions.** No balances, coin selection, or broadcasting. The assembly rules (§6.6a) and signing checks (§6.7) are here only because the protocol's claims are false without them.

### 1.2 Requirement language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

### 1.3 Limitations of this draft

- **No external cryptographic review.** The author is not a cryptographer. The commitment and membership rules in §5.3, the string in §6.8, and the outline in A.1 have not been reviewed. Draft.1's string had a flaw that let an attacker search offline for a match; the commitment fixes that flaw in the author's judgment, and the group form and the 12-digit length are newer still. Review is a condition of the freeze (§13), not of publishing or testing this draft. `review-questions.md` states what is asked.
- **The code can be guessed offline.** The channel identifier and the hello's MAC let anyone who holds them test guesses. The defense is a slow hash and the secret itself, 49.5 random bits in a generated code, and not the protocol's structure. A code that a person made up can have almost no such defense. It is allowed with an alert (§5.1a), and then the string comparison stands alone. A password-authenticated key exchange would remove it (A.2, review question Q3).
- **Everyone must be online**, and after the comparison begins a participant that loses its memory, such as a phone that reloads the page, ends the session for all (§8.3).
- **No post-quantum protection.** Recorded traffic is exposed to a future quantum computer, and descriptors stay sensitive for decades. Capability bit 3 is reserved for a hybrid exchange.
- **Taproot multisig is refused.** `script_type` 1 is reserved until there is a settled convention for `sortedmulti_a` descriptors that hardware signers follow.
- **New wallets use BIP-48 paths** (§6.6). Existing wallets with other paths can be signed for (§6.6a).
- **Relay metadata is visible** (§7.4). Hiding addresses takes Tor or something like it.
- **Requests can be large.** Every input carries its whole previous transaction (§6.7). Frame counts on real signing devices have not been measured.
- **No conforming implementation exists**, and the test vectors come from the author's own tools (§10).

---

## 2. Terms

- **Session**: one encrypted meeting, made from one code, in which one ceremony takes place.
- **Session code**: the secret that names the session, authenticates arrivals, and states how many people to expect. It is 12 generated characters (§5.1), or longer when a person supplies the secret (§5.1a).
- **Participant**: one client in a session, holding one session key. In a setup it contributes one wallet key. In a signing it is one of the people present.
- **Initiator**: the participant whose user started the session, so that its client made the code. (A client that has lost its state cannot remember this, so its user says so; §6.8.) It opens the ceremony by sending its first message. It has no power that the others lack: it cannot change a key, a wallet, or what another signer approves.
- **Requester**: the initiator of a signing session. **Signer**: any other participant in one.
- **Held**: said of a participant whose hello has been accepted and whose messages are being authenticated and kept (§5.3).
- **Freeze**: the moment a participant's list of members becomes final, just before it reveals its nonce (§5.3).
- **Short authentication string (SAS)**: 12 digits that everyone's program computes and the people compare over a channel that shows who is answering (§6.8).
- **Ceremony**: a setup or a signing.
- **Bridge**: a participant that carries payloads to and from a signing device that is not itself in the session (§7.3).
- **Relay**: whatever forwards messages among participants. Trusted for nothing but effort.

**Abbreviations.** AAD: additional authenticated data. AEAD: authenticated encryption with associated data. BSMS: Bitcoin Secure Multisig Setup (BIP-129). CBOR: Concise Binary Object Representation (RFC 8949). HKDF: HMAC-based key derivation (RFC 5869). HMAC: RFC 2104. KDF: key derivation function. MAC: message authentication code. PAKE: password-authenticated key exchange. PBKDF2: RFC 8018. PSBT: partially signed bitcoin transaction (BIP-174). UR and BBQr: multi-part QR encodings.

---

## 3. Primitives and conventions (normative)

| Function | Primitive | Where |
|---|---|---|
| Hash | SHA-256 | throughout |
| Code stretching | PBKDF2-HMAC-SHA512, 300,000 iterations, 32 bytes | §5.2 |
| Key agreement | X25519, fresh for each participant and session | §5.4 |
| Key derivation | HKDF-SHA256 | §5.4 |
| Encryption | AES-256-GCM, 96-bit deterministic nonce, 128-bit tag | §6.4 |
| Hello authentication | HMAC-SHA256 | §5.3 |
| Encoding | deterministic CBOR (RFC 8949 §4.2) | §6.3 |

**Labels.** Every hash, MAC input, and derivation starts with, or takes as its HKDF `info`, a fixed public ASCII label naming its purpose. The labels in use are `MSP-V1-KDF-SALT`, `MSP-V1-CHANNEL`, `MSP-V1-PAIR`, `MSP-V1-SAS-COMMIT`, `MSP-V1-SAS`, `MSP-V1-MID`, and, for §7.2, `MSP-V1-NOSTR-TAG`. The hello starts with `MSP-HELLO`, which has no version so that any version can recognize another's hello. Changing a primitive or a label needs a new wire version. The one hash without a label is `descriptor_hash` (§6.6a), which is over text that names itself. The letters `MSP` come from an earlier abbreviation of the protocol's name. The labels are fixed bytes, and they stay as they are.

**Concatenation.** `||` joins byte strings of stated, fixed width. Labels are raw ASCII with no terminator or length. Where the number of items varies, an explicit count comes first, so that two different inputs never give the same bytes. `uint16_be`, `uint32_be`, and `uint64_be` are big-endian integers of 2, 4, and 8 bytes, and `uint8` is one byte.

---

## 4. Trust and threat model

### 4.1 What the protocol defends against

- A relay, or anyone on the network path, that reads, changes, injects, reorders, drops, or replays traffic.
- Someone who holds the session code and interposes: caught by the string before anything but random numbers has been sent to them (§6.8).
- Someone who holds the code and simply joins: caught because the number of participants is fixed by the code (§5.3), because the people count who answers, and because anyone whose seat was taken is left waiting or holds a different string (§6.8).
- Someone who learns the code afterward: past traffic stays unreadable (§5.4).
- A dishonest participant, the initiator included, who tries to substitute a key, give different people different wallets, list one key twice, or get a signature for something the signer did not see.

### 4.2 What it does not defend against

- **A compromised device or program** at the end that holds the plaintext (§4.3).
- **Refusal.** Any participant, or the relay, can stall or stop a session.
- **Metadata** (§7.4).
- **One person in two seats.** Keys and seats do not prove different people. Someone who controls two of the clients in a 2-of-3 setup controls the wallet. Only the people can notice, by knowing whom they invited and counting who answers.
- **An invited person who is dishonest later.** That is what the wallet's threshold is for.

**What each participant is guaranteed (normative).** The guarantees are for each participant separately, because participants can be in different states when a session stops, and a sent message cannot be recalled.

- **No wrong wallet.** A participant imports or funds a wallet only after its own checks pass (§6.6). A setup can end complete for one participant and not for another. No one can infer another's state from its own.
- **No unapproved signature.** No signer releases a signature its user did not approve (§6.7).
- **No false comfort about released signatures.** Once a PSBT_RESPONSE is handed to the transport, the requester may have it, whatever happens next. A signer's implementation MUST record "signature may have been sent" before handing it over, MUST show that state, and MUST NOT describe a session that later failed as having produced no signature. A verified PSBT_COMBINE or a broadcast transaction settles what happened. Nothing else does.

### 4.3 What each participant still trusts

After a session in which every check passed, each participant is still trusting:

1. **Its own program**, to show the string, the terms, the address, and the transaction as they are, and to keep the wallet private. For a browser application that includes the site that served it. If the relay's operator also serves the page, that operator is trusted with everything, whatever this document says about the relay. The remedies are published builds that others can reproduce and check, and self-hosting.
2. **Every other participant's program, for privacy.** Any one of them can disclose the whole wallet's history and future addresses.
3. **Its signing device**, where it has one. The device's screen is what stands between the user and their own program for the key, the address, and the transaction. Without one, the program is trusted for those too.
4. **The channels used outside the session**: to share the code, to compare the string, and to compare the address.
5. **The other people**, to be who they appear to be and to have contributed keys they control.

No participant is trusted for the integrity of the wallet, the initiator included. An implementation's documentation for users MUST state this list.

### 4.4 Prior and related work

Facts about other projects are from their public pages and repositories as read in December 2026, and may have changed.

**Signing Room** (S. Carlin; Delving Bitcoin, April 2026; version 5.0.0, December 17, 2026) is a live, account-free product with a CC0 draft specification that predates this one. It began with signing only. Version 5 adds Descriptor Rooms, in which a coordinator fixes the policy, cosigners add keys, and the coordinator publishes a descriptor that each cosigner attests to. It supports Taproot and more script types than this protocol. Its revised draft binds ciphertext to its room and field and keeps a hash-chained log. Access rests on a room key carried in the link, so holding the link is membership; the draft has no per-session key agreement, and so no forward secrecy, and no step in which the people check who else is there. This protocol has no coordinator and makes that step mandatory. Signing Room serves people who are not online together; v0.1 of this protocol does not.

**RoundTable** (Cofund Research; MIT) coordinates 2 to 20 participants through public Nostr relays, at different times, with published test vectors. It is for test funds only and holds keys in the browser. A participant is admitted by an invitation file.

**Wallets with their own coordination.** Nunchuk's group wallets, Bitcoin Keeper's collaborative wallets, Liana Business, and Bitcoin Safe's synchronization over Nostr work among users of one wallet and, except for the last, through its maker's server. **Coldcard Key Teleport** moves keys and PSBTs between devices whose wallet is already set up. This protocol is meant to work among different wallets.

**Message identity.** R. Turon's analysis of PSBT and MuSig2 coordination over relays that deliver at least once (Delving Bitcoin, September 2026) argues for identities bound to session, round, and signer, for sequence numbers per session, and for nonce state used once. §6.1 and §6.5 adopt the first two. The protocol carries no MuSig2 or FROST rounds.

**Canonical descriptors.** C. Raw's draft BIP (bitcoin/bips pull request 2422) fixes one text for a descriptor. §6.6a uses its form.

**BSMS (BIP-129)** defines the files of a setup. This protocol does not carry its Round-1 record, because common wallets do not export signed ones, and generates its Round-2 file locally for import. BSMS's first-address check is the model for the pre-funding checkpoint.

**Blockchain Commons.** BC-UR is a QR encoding for the bridge (§7.3). BCR-2024-004 and GSTP pair requests with responses (§6.10). Gordian Envelope and GSTP sealing were not adopted, because they seal to long-term keys. Hubert (BCR-2025-006) is a dead-drop layer to study for version 2.

**Nostr.** NIP-46 and NIP-44 derive from long-term identity keys, which give a relay a durable identifier and give up forward secrecy. This protocol runs its own handshake inside events (§7.2).

**Cryptographic antecedents.** Commit-then-reveal short strings are due to Vaudenay, with group versions by Laur and Pasini; ZRTP (RFC 6189) and Bluetooth numeric comparison are deployed relatives. X3DH and PQXDH shape Appendix A.1, CPace is the exchange named in A.2, and MLS (RFC 9420) was considered in A.5. Magic Wormhole is the best-known use of a short code with an online-only guessing bound.

---

## 5. Layer 1: session establishment

### 5.1 Session code

There are two kinds of session code. A **generated code** is the default and the recommended kind. A **supplied code** carries a secret that a person made up (§5.1a). Every implementation MUST accept both. The kinds differ in how they are written and checked, and in nothing after that.

**Generated code.** 12 characters from the 31-character **unambiguous set** `23456789abcdefghjkmnpqrstuvwxyz` (the digits and lowercase letters without `0`, `1`, `i`, `l`, and `o`). The position of a character in that string, 0 to 30, is its value. The client that starts a session generates the code. It is displayed in lowercase as `xxxx-xxxx-xxxx`.

| Characters | Content |
|---|---|
| 1 | **Count character.** The number of participants `n`, from 2 to 15, as the character with value `n - 2`: `2` for two people, `3` for three, and `f` for fifteen. |
| 2 to 11 | **Secret.** Ten characters, each chosen uniformly from the set by a cryptographically secure random source with rejection sampling (discard byte values of 248 and above before reducing modulo 31). About 49.5 bits. |
| 12 | **Check character.** The character with value `(1*v1 + 2*v2 + ... + 11*v11) mod 31`, where `v1` to `v11` are the values of characters 1 to 11. |

**The count is part of the secret's derivation, not a hint.** Every character of the code feeds the key derivation in §5.2, so two clients that disagree about the count never meet. This is how every participant knows how many people to expect before it reveals anything (§5.3).

**The check character** catches every single wrong character and every swap of two characters, because 31 is prime and the weights differ. It costs an attacker nothing and saves an honest person from waiting in an empty room.

**Normalization (normative).** Before any derivation, in this order:

1. Map the ASCII letters `A` to `Z` to lowercase. Map nothing else: an implementation MUST NOT use locale-dependent or full Unicode case mapping.
2. Remove every character that is not in `[a-z0-9]`.
3. If the result begins with `u`, it is a supplied code: apply the checks of §5.1a. Otherwise it is a generated code: refuse it, and tell the user, if the length is not 12, if any character is outside the unambiguous set, if the first character's value is above 13, or if the check character is wrong.

No generated code begins with `u`, and no supplied code is 12 characters long, so the two cannot be confused. An implementation MUST NOT silently change a look-alike character into another; it reports the bad character and lets the person fix it.

**Lifetime and exposure.** A code of either kind is used for one session. An implementation MUST NOT reuse it after the session ends for any reason, and MUST NOT put it in a log, in a URL (its fragment included), or in any field a transport can see.

### 5.1a Codes that a person supplies

Some people do not want to trust a program's random numbers, and some want to agree on a code in person, before anyone opens a program. Supplied codes serve both. They are allowed and **not recommended**: a relay can test guesses at a code (§5.2), and what people make up is far easier to guess than it feels.

The person supplies only the **secret**. The program adds the rest.

| Characters | Content |
|---|---|
| 1 | The letter `u`. |
| 2 | The count character, as in §5.1. |
| 3 to L-1 | **Secret.** 10 to 64 characters from `a` to `z` and `0` to `9`, after steps 1 and 2 of the normalization. |
| L, the last | **Check character** from the unambiguous set, with value `(w1*v1 + w2*v2 + ... + w(L-1)*v(L-1)) mod 31`. |

The weight of character `i`, counted from 1, is `wi = ((i - 1) mod 29) + 1`, which for the first 29 characters is the weight of §5.1. The values are those of §5.1, and `0`, `1`, `i`, `l`, and `o` have the values 31 to 35. The check catches every single wrong character and every swap of neighbors, except where the two characters are one of the pairs `0`/`2`, `1`/`3`, `i`/`4`, `l`/`5`, and `o`/`6`, whose values are equal modulo 31. It keeps the characters that people confuse, such as `0` and `o`, apart.

The code is displayed in lowercase as `u`, count, hyphen, secret, hyphen, check: `u3-riverstone88lamp-n`. All of it is the password in §5.2.

**Checks (normative).** Refuse a supplied code, and tell the user, if it is not 13 to 67 characters long (`length`: say that the code is incomplete or too long), if the count character is not in the unambiguous set or its value is above 13 (`count`), if the last character is not in the unambiguous set (`character`), or if the check character is wrong (`check`).

**Making one (normative).** A program that starts a session offers a generated code first. It SHOULD let the user supply a secret instead, as a second choice. Then:

- Refuse a secret with fewer than 10 or more than 64 characters after normalization.
- If normalization removed anything that is not ASCII, say so, also when refusing the length, and do not go on until the secret has been typed again with only the letters `a` to `z` and digits. A secret in another alphabet would otherwise lose most of itself in silence, and an accented letter can be stored in two ways that leave different text behind.
- Tell the user **never to type a wallet's recovery words, a PIN, or a password that is used anywhere else**. Everyone in the session sees the code, and a relay can test guesses at it. A bitcoin program that asks for a secret looks like one that asks for a seed.
- Tell the user that a name, a date, a quotation, a verse, or anything used before is a poor secret, and that dice are the best way to make one: 30 rolls, typed as digits.
- Tell the user that a secret is spent after one session, even one that failed. The program forgets it (§8.2) and cannot check. After a failed session, offer a generated code, and MUST NOT put the old secret back.
- Apply the alert below.

An implementation MAY let a joiner type the secret and the number of people in place of the whole code. It then builds the code itself, and the result is the same. The rule above about characters that are not ASCII applies here too. If what was typed as a secret is itself a valid code, the program MUST ask whether it was meant as one. A typing slip is not caught this way, so an implementation that offers it MUST say, while nobody else has arrived, that the secret or the number may differ from the others'.

People who agree on a secret beforehand also have to agree on who starts (§6.8). A program that starts with a supplied secret MUST say that only one person starts and the others join. It too asks about a secret that is itself a valid code.

**The easy-to-guess alert (normative).** No program can tell that a secret is strong. It can only notice that nothing suggests so. For a supplied code, count the characters of the secret, leaving out each character, from the third on, that does one of the following. (A character that is left out still takes part in later runs and steps.)

- It completes a run of three characters that began earlier in the secret. The two runs may overlap: `ababa` counts 4.
- It continues a step: its ASCII code minus that of the character before it equals the difference before that, as in `aaa`, `123`, `cba`, and `246`.

The secret is **easy to guess** if fewer than 20 of the counted characters are digits and fewer than 34 are counted in all. An implementation MAY use a stricter test. It MUST alert on every secret that this one catches.

The numbers credit a digit with 2.5 bits and any other character with 1.5, about what ordinary text carries, against a target of 50 bits, the strength of a generated code. The two limits are separate; the credits are not added up. The test uses no word list, so it treats every language written in these letters alike and catches `b1tc01n2024` as surely as `bitcoin2024`. It has two known faults, both accepted. It flags secrets that some other program made at random, up to about 36 characters long, and coin flips of any length. And it misses long secrets that are not secret: quotations, addresses, transaction ids, keyboard patterns, lists of dates, and a poor secret with words around it. So an implementation MUST NOT call any supplied secret strong, safe, or good.

When the test catches a secret:

- **The person who supplies it** MUST be told, before the code is shown or used, that someone could guess it, and what that would let them do (below). The program offers a generated code as the default answer. Going on takes a separate, deliberate choice, asked for every time and never remembered.
- **Every person who joins with it** MUST be told the same before the program connects to the channel, because joining already gives the relay `channel_id`, and offered the choice to leave. They did not pick the code, and the risk is theirs too.

When the test does not catch it, a joiner MUST still be told that a person made this code up and that no program can tell how hard it is to guess.

**What a guessed code gives an attacker.** The salt is fixed and public (§5.2), so a list of likely secrets has to be stretched only once for each number of people, and then serves against every session, for good. A million guesses is about a night's work for one ordinary computer, and less for a graphics card. Whoever runs the relay, or has its records, knows a listed secret the moment the first person joins. Anyone else can wait in the rooms of the secrets at the top of the list, at an honest relay, and see who comes.

It gives the attacker:

- *A place in the middle*, if it runs the relay. It can put itself between the participants. The string comparison (§6.8) then fails for it, except with a chance of 1 in 10^12 per session. But the comparison is now the **only** defense. If the people skip it, or press on after a mismatch, the attacker reads everything and can substitute keys in a new wallet.
- *A seat.* It can join as one of the `n`. The strings then agree, because nobody is interposed. Only counting the people who answer, and the waiting screen of the person who was left out, show it (§6.8). People who do not count give a stranger the terms, the keys, the addresses, and in a setup a key in their wallet.
- *Disruption at will.* It can end the session, and any later one with the same code.
- *Recognition.* It can tell that a session used this code, and link every session that did.

It does not give the attacker:

- *Past sessions.* Traffic that was recorded cannot be decrypted with the code (§5.4).
- *Anything about the wallet before the comparison.* Until its user confirms, a program sends nothing but nonces (§6.8).
- *The power to spend.* No private key of a wallet is ever in a session.

With a generated code an attacker must first obtain the code from a person. With a guessable one it need not, so a mistake at the comparison becomes a loss with nothing else in the way. An implementation MUST NOT offer supplied codes without the comparison of §6.8.

Two groups that make up the same secret for the same number of people meet in one room. Their sessions fail, or strangers fill each other's seats, which the count of people shows.

### 5.2 Derived values

```
salt_v1    = SHA-256("MSP-V1-KDF-SALT")
K_code     = PBKDF2-HMAC-SHA512(password = the normalized code, ASCII,
                                 salt     = salt_v1,
                                 iterations = 300000,
                                 length   = 32 bytes)
channel_id = SHA-256("MSP-V1-CHANNEL" || K_code)             // 32 bytes
```

`channel_id` names the rendezvous point. It and the hello's MAC (§5.3) are the only code-derived values a transport sees, and both are **offline oracles**: whoever holds one can test guesses at the code, at one PBKDF2 evaluation per guess. Against the 49.5 random bits of a generated code, a search takes on average 2^48.5 evaluations. Against a supplied code it takes as many as the secret deserves, which can be very few (§5.1a). The salt is public and the same for everyone, so one evaluation tests a guess against every session an attacker has recorded; the expected work to break *some* one of N recorded sessions falls by a factor of N. Two facts bound the damage. A code recovered after the session ends decrypts nothing (§5.4). A code recovered while the session is open lets an attacker interpose, which the string comparison detects (§6.8).

`kdf = 1` names this function. v0.1 defines no other, and the byte does not make a later change painless: two clients that stretch a code differently arrive at different channels and never see each other's hello. A second KDF needs a discovery rule that this document does not define.

### 5.3 Hello and membership

On joining, each participant generates a fresh X25519 key pair `(sk, pk)` and a fresh 32-byte random **nonce** `r`, both from a cryptographically secure source and both for this session only. `r` MUST NOT be derived from `sk`.

**Encoding.** The hello is a fixed-width 109-byte string. It is the one message a participant accepts from a stranger, so it can be authenticated without being parsed.

```
hello (109 bytes) =
    ASCII("MSP-HELLO")         // offset  0,  9 bytes, the magic
 || uint8(v)                   // offset  9,  1 byte   wire version: 1
 || uint16_be(caps)            // offset 10,  2 bytes  capability bits (§5.5)
 || uint8(kdf)                 // offset 12,  1 byte   1 = the function in §5.2
 || pk                         // offset 13, 32 bytes  X25519 public key
 || cm                         // offset 45, 32 bytes  commitment
 || mac                        // offset 77, 32 bytes

cm  = SHA-256("MSP-V1-SAS-COMMIT" || pk || r)
mac = HMAC-SHA256(key = K_code, message = hello[0..77))
```

A participant has two hellos, with the same `pk` and `cm`: a **plain hello**, with capability bit 15 clear, and a **roll call**, with bit 15 set, which asks everyone who hears it to answer.

**Receiving (normative), in this order:**

1. If the message does not begin with the magic, it is an envelope (§6.4). An envelope's first byte is a CBOR map header (0xA0 to 0xBF), so the two never collide.
2. If `v` or `kdf` is not 1, send nothing, derive nothing, and tell the user that someone in the session may be running an incompatible version. Nothing has authenticated that message, so the notice MUST NOT end the session or advise an update from any particular place. A message too short to hold both bytes is ignored.
3. If the length is not 109, or the MAC does not verify in constant time, ignore the message silently. An answer would confirm to a guesser that the channel is live.
4. Ignore a hello that carries the receiver's own `pk`. Ignore a hello whose `pk` is already held with a different `cm`: the first commitment under a key is the only one.
5. If membership is not frozen and `pk` is new, compute the X25519 output. If it is 32 zero bytes, ignore the hello (§5.4). Otherwise the sender is now **held**: derive the pairwise key, and from this point authenticate and keep what it sends (§6.8, hold rule).

**Membership (normative).** A client sees only its own connection to a relay that may be hostile, so it decides for itself who is present. The rules below end with every participant holding exactly the same `n` keys, or not proceeding.

- **Joining.** On joining the channel, a participant sends a roll call.
- **Answering.** A participant that receives a roll call sends its plain hello to the channel. It never answers a plain hello, so answers cannot loop.
- **The room is full** when a participant holds `n - 1` or more others. Whenever a *new* hello arrives and leaves the room full, the participant marks everyone it holds as unanswered, the newcomer included, and **opens** a roll call: it sends one and starts a 10-second clock, or starts the clock again if one was running. This check, made each time the room seems full, is what tells a live participant from one that left or reloaded its page. The answer to the newcomer's own roll call goes out first.
- **An answer** is any acceptable hello, plain or roll call, from a held participant that arrives while a roll call is open.
- **Freezing.** Membership freezes when a roll call is open, exactly `n - 1` others are held, and all of them have answered it. The participant then erases `sk` and sends its SAS_REVEAL (§6.8) to each of them. From then on its set of keys and commitments never changes.
- **Ten seconds.** When the clock runs out, held participants that have not answered are dropped, with anything they sent. If `n` or more others answered, there are more keys in the session than its code allows: end it (`unexpected_participant`), and tell the user that either someone else holds the code or the relay has replayed an old hello, and that the others have to be told, because no message can reach them. If exactly `n - 1` answered, freeze. Otherwise the roll call is closed, and the participant keeps waiting. Someone who was dropped can come back; their next hello is a new one.
- **Other roll calls.** A roll call sent on joining, on rejoining into a room that is not full (§8.3), or to fill a gap (§6.5) is only a request. It opens nothing.
- **After the freeze.** A hello that passes steps 1 to 4, from a key outside the set, a low-order one included, MUST cause ABORT (`unexpected_participant`) in any participant that has not yet reached an outcome. Either someone else holds the code, or the relay has replayed the hello of someone who left. The participant cannot tell which, and the first is the event the users most need to hear about. A roll call from a member is a request to resend: answer it with the plain hello and with every envelope already sent to that member, byte for byte (§8.3).

A participant SHOULD limit how often it answers roll calls, for example by answering several that arrive within a second with one hello, and MUST NOT let the limit exceed 2 seconds.

The nonce `r` is revealed only after the freeze. Until then, an attacker who holds the code can waste the participants' time but cannot learn an honest nonce, so it cannot search for values that would make the strings match. §6.8 gives the argument.

A hello proves that its sender held the code, not that the sender is still there. A hostile relay can replay the hello of someone who left and make a session freeze around an absent participant. No reveal then arrives and the session ends *incomplete*. The relay can always stop a session; this is one more way, and it discloses nothing.

**Why not trust the relay's count?** Because the relay is the adversary (§4). Its connection limit (§7.1) is a courtesy that keeps strangers from crowding out friends. The rules above hold when the relay ignores it.

### 5.4 Pairwise keys

For each pair of participants A and B:

```
shared = X25519(sk_A, pk_B)                 // = X25519(sk_B, pk_A)
K_AB   = HKDF-SHA256(
            ikm    = shared,
            salt   = K_code,
            info   = "MSP-V1-PAIR" || channel_id || lower(pk_A, pk_B) || higher(pk_A, pk_B),
            length = 32 bytes)
```

`lower` and `higher` compare the 32-byte strings byte by byte. The salt means that a man in the middle who does not know the code derives nothing. The two public keys and the channel in `info` mean that a key moved to another pair or session is useless.

**All-zero output (normative).** X25519 returns 32 zero bytes when the peer sent one of a few low-order points, whatever the private key (RFC 7748 §6.1). A participant MUST NOT derive a key from that output. It ignores the hello that carried the point, and SHOULD make the comparison in constant time.

**Forward secrecy.** A participant MUST erase `sk` once it has derived all `n - 1` pairwise keys and membership is frozen. No one can then rebuild the pairwise keys from recorded traffic, even with the code. The pairwise keys themselves are erased when the session is over (§8.2).

### 5.5 Versions and capabilities

`v` is the wire version, 1 in this document. v0.1 pins one suite: `v = 1`, `kdf = 1`, and AES-256-GCM. There is nothing to negotiate, and no rule here describes a negotiation. `caps` bits:

| Bit | Meaning |
|---|---|
| 0 | ChaCha20-Poly1305 supported (for a later version) |
| 1 | Asynchronous profile (Appendix A.1) |
| 2 | In-session ratchet (Appendix A.4) |
| 3 | Reserved for a hybrid post-quantum key exchange |
| 4 to 14 | Reserved |
| 15 | Roll call: the receiver is asked to answer (§5.3) |

A sender of this version MUST set bits 0 to 14 to zero. A receiver MUST ignore them.

### 5.6 Sharing the code (out of band)

- The code SHOULD travel over an end-to-end encrypted channel or in person. It MUST NOT travel over the transport the session uses.
- An implementation MAY prepare a message for the user to send that holds the application's address and the code as separate text. The code MUST NOT be part of a link: links are fetched by previewers, kept in histories, and forwarded as a unit.
- The string in §6.8 SHOULD be compared over a different channel from the one that carried the code. It exists to catch a stolen code, and whoever stole the code may control the channel it was stolen from.

---

## 6. Layer 2: envelopes and messages

### 6.1 Envelope

Every message after the hello is one deterministic-CBOR map:

```
envelope = {
  1:  v        uint        wire version, 1
  2:  t        uint        message type, 1 to 255 (§6.2)
  3:  sid      bytes(8)    first 8 bytes of channel_id
  4:  from     bytes(8)    first 8 bytes of SHA-256(sender's pk)
  5:  to       bytes(8)    first 8 bytes of SHA-256(recipient's pk)
  6:  ctr      uint        counter for this sender and recipient, starting at 1
  8:  re       bytes(16)   identity of the message this one answers; types 7, 8, and 17 only
  9:  body     bytes       ciphertext followed by the 16-byte tag
  10: round    uint        below 2^32; 0 in this version
}
```

Every field but 9 is the **header**: authenticated, not encrypted. `re` MUST be present on PSBT_RESPONSE, PSBT_COMBINE, and ERROR, and MUST be absent from every other type. Key 7 is withdrawn and MUST NOT appear.

**Everything is pairwise.** A message to all participants is `n - 1` envelopes with the same plaintext, each under its own key and counter.

**Message identity.** A message is identified by what it is, not by a random number:

```
mid = first 16 bytes of
      SHA-256("MSP-V1-MID" || channel_id || pk_sender || uint8(t) || uint32_be(round))
```

`mid` is computed by both sides and never sent as such. `re` carries the `mid` of the message being answered. A sender sends each type at most once per session to each recipient, so in this version `round` is always 0; a receiver MUST ABORT (`validation_failure`) on an authentic envelope with any other value. The field is on the wire, rather than inferred, so that a later version with several rounds does not depend on two parties counting alike.

**One message per type (normative).** If a receiver has already accepted a message of type `t` from a sender and an authentic one arrives with a new counter, the sender has issued two messages under one identity, and the receiver MUST ABORT (`identity_conflict`). A resend is never re-encrypted (§8.3), so an honest sender cannot cause this.

### 6.2 Message types

| `t` | Name | From, to | Used in |
|---|---|---|---|
| 0 | HELLO | everyone, channel | §5.3; not an envelope |
| 1 | SESSION_INIT | initiator, all | setup; opens it |
| 2 | KEY_CONTRIBUTION | each, all | setup |
| 3 | DESCRIPTOR_CONFIRM | each, all | setup |
| 4, 5 | withdrawn | | |
| 6 | PSBT_REQUEST | initiator, all | signing; opens it |
| 7 | PSBT_RESPONSE | signer, initiator | signing |
| 8 | PSBT_COMBINE | initiator, all | signing |
| 9 | SAS_REVEAL | each, all | every session; always first |
| 17 | ERROR | any | control |
| 18 | ABORT | any | control |
| 10 to 16, 19 to 127 | reserved (64 to 127 for A.3) | | |
| 128 to 255 | private use | | |

A receiver MUST ABORT (`unsupported_type`) on an authentic message of a reserved or withdrawn type, because no conforming program sends one. This check opens step 6 of §6.4: it comes before the body is decoded and before any rule about round, identity, or order, but an envelope ahead of a gap still waits, whatever its type. It ignores a private type that it does not recognize; the round rule and the one-message rule do not apply to private types. Private messages are outside every guarantee in this document, and an implementation MUST NOT describe what they carry as protected by more than the envelope.

### 6.3 Encoding

Envelopes and bodies use the core deterministic encoding of RFC 8949 §4.2: shortest integers and lengths, definite lengths, and map keys in ascending order. The only types used are unsigned integers, byte strings, UTF-8 text strings, booleans, and one flat map with unsigned integer keys.

**Decoding is strict (normative).** A receiver MUST reject a duplicate key, unsorted keys, an integer or length that is not in its shortest form, an indefinite length, a type not listed above, text that is not valid UTF-8, and any byte after the map. It MUST reject a body with a key its type does not define, without a key its type requires, or with a value of the wrong type or width. A bad envelope is dropped before decryption. A bad body can only come from an authenticated participant, and the receiver MUST ABORT (`decode_failure`). A value of the right type and width that is out of its permitted range is a `validation_failure` instead, except for the limits on text below, which are part of decoding.

**Text for people.** The optional `note` in SESSION_INIT, KEY_CONTRIBUTION, and PSBT_REQUEST and the optional `detail` in ERROR and ABORT are each at most 280 bytes of UTF-8 with no control characters (U+0000 to U+001F and U+007F). An implementation MUST show them as another person's words, MUST NOT render markup or links in them, and MUST NOT let them hide or replace anything it is required to show.

### 6.4 Encryption and receiver steps

`body` is AES-256-GCM under the pairwise key:

```
dir   = 0x00 if the sender's pk is byte-wise lower than the recipient's, else 0x01
nonce = dir || 0x000000 || uint64_be(ctr)                     // 12 bytes
AAD   = deterministic CBOR of the header map (all fields present, except 9)
body  = ciphertext || tag                                     // full 16-byte tag
```

`(key, dir, ctr)` never repeats, so a nonce never repeats: the key belongs to one pair in one session, `dir` separates the two directions, and `ctr` only rises. A sender MUST NOT encrypt twice under one counter value. After a crash it cannot know which values it used, which is why state lost is session lost (§8.3).

**Receiver steps (normative), in order.** For each message that is not a hello:

1. Decode the envelope strictly. Drop it silently if it is malformed, if `v`, `sid`, or `to` is not this session's and this participant's, if `from` is not a held participant, or if `re` is present or absent against §6.1.
2. Drop it silently if `ctr` is not greater than the last value accepted from this sender. This is a replay or a resend already received.
3. Rebuild the nonce and AAD, and decrypt. Drop it silently if authentication fails.
4. If `ctr` is more than one above the last value accepted, a message is missing: do not act on this one, do not advance, and follow §6.5.
5. Advance the stored counter.
6. Dispatch on type (§6.2), reserved types first. Decode the body strictly (§6.3). Check `round`, then the one-message rule (§6.1).
7. Act, or hold (§6.8).

Nothing that fails to authenticate changes any state or draws any answer. An implementation MUST process messages one at a time per session, so that two arrivals cannot race through steps 2 to 5.

### 6.5 Counters, replays, and gaps

A sender's counter toward a recipient starts at 1 and rises by exactly 1 for each new message. A resend repeats the old bytes, counter included.

**Gap (normative).** On an authentic envelope that skips a counter, the receiver sends a roll call, which asks for a resend (§5.3), unless it has already sent one for a gap from the same sender in the last 5 seconds. If the missing envelope has not arrived 60 seconds after the gap was first seen, the session ends *incomplete* (`counter_gap`), except as §6.7 says for a requester that holds a signature. A receiver MUST NOT act on a message that is ahead of a gap, or keep it to act on later; the resend will bring it again in order. An envelope ahead of a gap does not count as activity for the timers in §8.2.

A relay that forwards in order never causes a gap, so one means a broken or hostile transport.

### 6.6 Setup

A setup creates one wallet with `n` keys, one from each participant. Every participant receives every key directly from its contributor, builds the wallet itself, and confirms with every other participant that they built the same one. No one sends anyone a descriptor.

**Order (normative).**

1. Hellos, freeze, SAS_REVEAL, and the comparison (§5.3, §6.8).
2. SESSION_INIT from the initiator.
3. Each user accepts the terms. Then KEY_CONTRIBUTION from each participant to all.
4. Each participant assembles the wallet (§6.6a) and sends DESCRIPTOR_CONFIRM to all.
5. When every confirmation matches, the session has done its work: *wallet agreed*.
6. The pre-funding checkpoint, which is local and may outlast the session.

**SESSION_INIT** body:

```
{ 0: note?, 1: m, 2: n, 3: script_type, 5: network, 6: account }
```

| Field | Rule |
|---|---|
| `m` | signatures required; 1 to `n` |
| `n` | keys in the wallet; MUST equal the session's participant count |
| `script_type` | `0` P2WSH, `2` P2SH-P2WSH. `1` is reserved for Taproot and MUST be refused |
| `network` | `0` mainnet, `1` testnet, `2` signet |
| `account` | BIP-48 account number, 0 to 2^31 - 1, not hardened here |

Key 4 is withdrawn. The derivation path follows from the terms: `48h/Ch/Ah/Sh`, where `C` is 0 on mainnet and 1 otherwise, `A` is `account`, and `S` is 2 for P2WSH and 1 for P2SH-P2WSH. Terms that break a rule in the table MUST cause ABORT (`validation_failure`).

**Consent (normative).** Before it sends a key, an implementation MUST show its user the terms in words, for example "2 of 3 keys can spend. Native SegWit (P2WSH), mainnet, account 0," and MUST wait for an explicit yes. If the threshold is 1, it MUST say that any one of the keys can spend everything alone. If the threshold equals `n` and is more than 1, it MUST say that losing any one key loses the money. Declining is an ABORT (`user_declined`). The string comparison does not do this job: it shows who is present, not what they are being asked to agree to. The terms never change within a session.

**KEY_CONTRIBUTION** body:

```
{ 0: note?, 1: key: text, 2: bridged: bool }
```

`key` is the participant's key expression in the canonical text of §6.6a step 1, without a wildcard. The sender converts whatever its signing device exports; a receiver accepts only the canonical text. `bridged` is true when the key came from a device that is not itself in the session (§7.3). A participant contributes exactly one key.

A receiver MUST ABORT (`validation_failure`) if `key` is not canonical, if its path is not the one the terms require, if its version bytes do not fit the network, or if it is not a well-formed extended public key whose depth and last child number agree with the path. It MUST also ABORT if any two contributions, its own included, have the same 33-byte public key. It makes these checks as contributions arrive, without waiting for its own user to accept the terms; if its own key collides, it sends the ABORT and not its contribution. The comparison is on the key, because the same key can be written with a different fingerprint or chain code, and a wallet that lists one key twice has a lower threshold than it claims.

Different keys do not prove different holders (§4.2). An implementation SHOULD tell its user when two keys carry the same fingerprint, because they probably live on one device.

**DESCRIPTOR_CONFIRM** body:

```
{ 1: descriptor_hash: bytes(32), 2: first_address: text, 4: network }
```

Key 3 is reserved for a signature in the asynchronous profile (A.6). A participant sends this as soon as it has assembled the wallet. If any of the three values received from anyone differs from its own, it MUST ABORT (`descriptor_mismatch`). `network` is here because testnet and signet wallets with the same keys have the same hash and the same address; without it, an initiator could tell two participants different networks and nobody would see it.

A participant that holds a matching confirmation from every other participant has reached the outcome *wallet agreed*. It MUST NOT import or fund the wallet before that. If an ABORT then arrives from a participant while the session still answers (§8.2), the outcome becomes *aborted* and the wallet MUST NOT be funded: someone saw a mismatch.

**Pre-funding checkpoint (normative).** Agreement among the online programs is not proof against one's own online program. Before an implementation presents a wallet as ready to fund, it MUST walk its user through these steps and record the result:

1. **Register** the wallet on the user's signing device, and confirm on the device's screen that the device's own key is in it.
2. **Read the full first receive address** from the device's screen, and compare it with the address every other participant reads from theirs, over the channel used for the string or one at least as good. The full address, not its ends: an attacker who controls one key can search for an address with chosen ends.
3. **Record** one of three results. *Device-verified*: both steps were done on a device screen. *Software-only*: this user's device cannot show the address, so the address came from the online program; this protects against the others' software but not one's own, and the implementation MUST say so. *Not done*.

"Ready to fund" MUST NOT appear while the result is *not done*. A mismatch means that the wallet MUST be discarded, and the implementation SHOULD show the recovery guidance in A.6. The checkpoint needs no message and no open session, so participants may do it later that day. The implementation MUST make the wallet file available for registration while the result is still *not done*, labeled as not yet checked.

**Test spend (recommended).** Nothing here proves that a contributed key can sign. Before funding the wallet with an amount that matters, the participants SHOULD fund it with a small amount and spend it with a signature from every one of the `n` keys, checked on the combined PSBT before it is finalized; a finalized transaction carries only `m` signatures and says nothing about the rest. They SHOULD also open the wallet in software other than the implementation that made it, to show that the file alone recovers it.

### 6.6a Descriptor assembly (normative)

Two conforming implementations MUST produce the same bytes from the same terms and keys. The text follows the canonical form in the draft BIP by C. Raw (bitcoin/bips pull request 2422) as it stood in December 2026. That draft can still change, so the rules here stand on their own.

1. **Key expression.** `[fingerprint/path]xpub`. The fingerprint is 8 lowercase hex digits. The path has no leading `m`, and each hardened step is marked `h`. There is no whitespace. The extended key carries the standard version bytes, `xpub` (`0488b21e`) on mainnet and `tpub` (`043587cf`) on testnet and signet. A key exported with another prefix (`ypub`, `zpub`, `Ypub`, `Zpub`, `upub`, `vpub`, `Upub`, `Vpub`) is converted by decoding Base58Check, checking the checksum, replacing the four version bytes, and encoding again. Changing the leading letters of the text is not a conversion.
2. **Order.** Sort the key expressions in ascending byte order of their text.
3. **Descriptor.** Append `/<0;1>/*` to each key expression and join them with commas:
   - `script_type` 0: `wsh(sortedmulti(m,K1,...,Kn))`
   - `script_type` 2: `sh(wsh(sortedmulti(m,K1,...,Kn)))`
4. **Checksum.** Append `#` and the 8-character checksum of BIP-380. The result is the **canonical descriptor**.
5. **Hash.** `descriptor_hash = SHA-256(canonical descriptor, ASCII, with the # and checksum)`.
6. **First address.** The address at `/0/0`, encoded for the network.

`descriptor_hash` is an identifier inside this protocol. It is not a wallet identifier for other software, and an implementation SHOULD NOT present it as one.

An implementation MUST ABORT if its own key is not in the list it assembled.

**What to hand to other software.** An implementation MUST let the user save the canonical descriptor. It SHOULD also offer the BIP-388 policy and key list, and the BIP-129 (BSMS) Round-2 file: `BSMS 1.0`, the descriptor with `/**` in place of `/<0;1>/*` and its own checksum, `/0/*,/1/*`, and the first address, each line ending in LF. These are renderings of the same wallet; only the canonical descriptor is hashed. (The trailing LF has not been checked against files that other software exports.)

**Import for signing (normative).** A signing session can concern a wallet made elsewhere. The implementation MUST rebuild the canonical descriptor from the wallet as it holds it. It accepts one descriptor ending in `/**` or `/<0;1>/*`, or a pair ending in `/0/*` and `/1/*` that describe the same keys and threshold. Any origin path is allowed, because the path in step 1 is a rule for wallets made here. The depth and child number inside an extended key are not checked against the path on import, because some software writes keys without them, and refusing would shut people out of wallets they already use. Up to 20 keys are allowed under P2WSH and 15 under P2SH-P2WSH. It MUST refuse a wallet it cannot rebuild this way, including one with an order-dependent `multi`, a key without origin information, a repeated key, other branches, or a wrong checksum. It MUST NOT guess.

### 6.7 Signing

A signing session asks everyone present to sign one transaction from a wallet they all hold. The code's count is the number of people present, which need not be the number of keys or the threshold: two holders of a 2-of-3 use a two-person code. A wallet that needs more signatures than one session gathers is signed in several sessions, because a PSBT accumulates signatures.

**Order (normative).**

1. Hellos, freeze, SAS_REVEAL, and the comparison (§5.3, §6.8).
2. PSBT_REQUEST from the initiator, who is the **requester**, to all.
3. Each signer checks the request, shows it to its user, and answers the requester once, with PSBT_RESPONSE or ERROR. If both arrive, the first counts.
4. When every signer has answered, or when its user chooses to finish without the rest, the requester combines what it has and sends PSBT_COMBINE to all, once.

A session carries one request. Another payment is another session.

**PSBT_REQUEST** body: `{ 0: note?, 1: psbt: bytes, 2: descriptor_hash: bytes(32), 3: network }`.

`psbt` is a BIP-174 PSBT, version 0. For every input it MUST carry the **full previous transaction** (`PSBT_IN_NON_WITNESS_UTXO`) and the BIP-32 derivation fields of all the wallet's keys. For every output that belongs to the wallet it MUST carry the BIP-32 derivation fields of all the wallet's keys. It SHOULD also carry the witness UTXO and the witness script, which some signing devices need.

**Mandatory checks (normative).** Before it asks its user to approve, a signer MUST verify all of the following, and refuse if any fails:

- (a) **Wallet.** `descriptor_hash` and `network` name a wallet the signer holds.
- (b) **Inputs.** Every input spends from that wallet: its derivation fields are exactly those of the wallet's keys at one path on branch 0 or 1, and the script they give is the script of the output being spent. If a witness script or redeem script is present, it is the right one. No input appears twice.
- (c) **Outputs.** A derivation field *claims* this wallet when its fingerprint is that of a key of the wallet and its path is that key's origin path followed by exactly two more steps. Every output with such a field belongs to the wallet at the stated path on branch 0 or 1, with exactly the wallet's fields and the wallet's script. Every other output is an external payment and is shown as one.
- (d) **Signature type.** Every input asks for `SIGHASH_ALL`, by an explicit `PSBT_IN_SIGHASH_TYPE` of 1 or by its absence.
- (e) **Amounts.** For every input, the previous transaction's id equals the input's, and the amount is read from it. A witness UTXO that disagrees is a refusal. The fee is the sum of these amounts less the sum of the outputs, and is not negative.
- (f) **State.** No input is finalized. Every partial signature already present belongs to a key of the wallet at that input and verifies. Here and below, a signature verifies only if it is strict DER with a low S value (BIP-146), because nodes do not relay a transaction with any other. A key that has signed one input has signed them all; a requester whose PSBT holds part of a key's signatures removes them before it sends the request.
- (g) **Room.** The length of `psbt`, plus 110 bytes for every key of the wallet on every input, is at most 261,000 bytes. Every later message then fits the transport's limit (§7.1), whoever signs. A larger payment has to be split.

Check (a) binds the request to a wallet. Check (b) stops a request for a different wallet from borrowing an authenticated session. Check (c) stops change from being sent to an attacker while the screen shows a small payment, which is how multisig wallets are drained in practice. Check (d) makes the signature cover what the user approved. Check (e) needs the whole previous transaction because a witness UTXO is only a claim: a signer's own signature commits to the amount of its own input and to no other, so a false amount on another input hides a fee. No exception is made for a signer that can look amounts up elsewhere. An exception would make one request acceptable to one participant and unacceptable to another.

An implementation SHOULD warn when change goes to an index far beyond any the wallet has used, because software that scans a limited range will not find it.

**Mandatory approval (normative).** Passing the checks shows that the request is a well-formed spend from the right wallet, not that the user wants it. Before a signature leaves, the signer MUST show its user, and the user MUST approve: every external output's full address (or its script, if it has no address) and amount; the total leaving the wallet; the fee; and the note, as the requester's words. Change that passed check (c) MAY be summarized. Where a signing device with a screen is used, the approval MUST be made on the device, and the online display is a preview. Where the signer is software only, the implementation MUST say so on the approval screen. Approving and refusing MUST be equally prominent.

A signer that fails a check sends ERROR (`validation_failure`) and ends *refused*. A signer whose user says no sends ERROR (`user_declined`) and ends *declined*. So does a signer whose request passed but who has no signature to give, because its key has already signed or is not at hand; it sends ERROR (`nothing_to_add`). Each carries `re` set to the request's `mid`, and none ends the session for the others.

**PSBT_RESPONSE** body: `{ 1: psbt: bytes }`, to the requester only, with `re` set to the request's `mid`. The response is the request's PSBT with new partial signatures by at least one key, on every input, and **nothing else changed**: no field removed, added, or altered, and no input finalized. Signing devices often return a PSBT with fields stripped or added. The implementation in front of the device MUST take the new signatures from what the device returned and put them into the request's PSBT, rather than forward the device's file.

Before it hands the response to the transport, the signer MUST record that a signature may have been sent (§4.2).

**What the requester checks (normative).** For each response: that it differs from the request only by new partial signatures; that every input gained at least one; that each is by a key of the wallet at that input which had not signed it; that a key which signed one input signed them all; and that each signature verifies. A response that fails is answered with ERROR (`validation_failure`), `re` set to the response's `mid`, and is not combined. That signer's part is then over; the others' signatures still count.

A new valid signature shows which **key** signed. It does not show which participant did, because nothing in the protocol ties a key to a person. An implementation MUST NOT say that a named person signed unless its own wallet gives that key that person's name.

**PSBT_COMBINE** body: `{ 1: psbt: bytes, 2: txid?: bytes(32) }`, to every signer, answered or not, with `re` set to the request's `mid`.

- If every input has at least `m` signatures, the requester finalizes, computes the transaction id from the finalized transaction, and sends the finalized PSBT with `txid`. The outcome is **finalized**. `txid` is in the byte order in which it is hashed, which is the reverse of the order that explorers print.
- If some input is short but at least one valid signature was collected, it sends the combined PSBT without `txid`. The outcome is **signatures collected**, and no transaction id may be reported.
- If none was collected, it sends nothing. The outcome is *incomplete*.

If a timer runs out (§8.2) while the requester holds at least one valid response, the requester finishes with what it has, as if its user had chosen to. No timer may make it discard a signature that someone has released. Only a person's *does not match*, or an ABORT, does that.

Finalizing puts exactly `m` signatures, in the order of the keys in the witness script, in each witness. When there are more, the finalizer uses those that come first in that order. A finalized input MUST carry its UTXO fields as the request had them, `PSBT_IN_FINAL_SCRIPTWITNESS`, under P2SH-P2WSH also `PSBT_IN_FINAL_SCRIPTSIG`, and nothing else. Under P2WSH a final scriptSig field is an error even if it is empty.

**What a signer checks in PSBT_COMBINE (normative).** That the unsigned transaction and every other global and output field are the request's; and either, without `txid`, that every input holds what the request held plus only valid signatures by the wallet's keys, that there is at least one new one, that a key which signed one input signed them all, and that the threshold is not yet reached; or, with `txid`, that every input carries exactly the fields allowed above, that its final witness is complete and valid for this wallet, and that the transaction id computed from it equals `txid`. A failure is an ABORT (`validation_failure`); it does not undo a signature already sent. A signer whose user has not answered yet makes the same checks, takes the outcome, and stops asking. One that has already refused or declined has ended, and ignores the message.

**Signers do not compare requests.** The protocol does not show a signer what the others were sent. A dishonest requester can send two signers two different transactions. It gains nothing that it could not get from two separate sessions: each signature is still on what its own signer approved, and a transaction still needs `m` signatures over the same bytes. But an implementation MUST NOT tell a signer that the others were asked to approve the same payment. It SHOULD show the transaction id, which is fixed before anyone signs, so that people can compare it.

Broadcasting is outside the protocol. Any participant that holds the finalized transaction can broadcast it.

### 6.8 Short authentication string (mandatory)

The short authentication string (SAS) is the check that catches someone who holds the code and should not. Every participant's program computes a string from every participant's key and nonce. The people compare it with each other. If nobody is interposed, all the strings are the same.

**SAS_REVEAL** (type 9) body: `{ 1: nonce: bytes(32) }` and nothing else. Each participant sends it to every other participant at the freeze (§5.3). It is the first envelope anyone sends, it is the same in both kinds of session, and it says nothing about what the session is for. On receipt, a participant recomputes `cm` from the nonce and the sender's `pk` and MUST ABORT (`commit_mismatch`) if it differs from the one in the sender's hello.

**Computation.** When a participant holds every other participant's verified nonce:

```
sas_input = SHA-256(
      "MSP-V1-SAS"
   || channel_id                          // 32 bytes
   || uint8(n)                            // participants, this one included
   || (pk || r) of each participant,      // 64 bytes each, in ascending
      ordered by pk                       //   byte order of pk
   || uint16_be(0))                       // reserved

SAS = sas_input as a 256-bit big-endian integer, modulo 10^12,
      written as 12 decimal digits, zero-padded, shown as 0000 0000 0000
```

10^12 is about 2^39.9.

**What the program does (normative).** The initiator's program shows the string, asks its user to give it to the others, and asks whether everyone said that it matched. Every other program shows an entry field and asks its user to type what they were given; it MUST NOT show its own string until the user has typed the same one. Software makes the comparison because people who are shown two strings and a button often press the button.

- Every program shows the number of participants, in words that ask the user to count the people who answer, for example "3 people, you included. You should hear from 2 others."
- *Does not match* MUST be as prominent as any other choice, and MUST be available from the moment the string can be compared until this participant has an outcome, and through the afterglow of *wallet agreed*: during the comparison and after *matches*, because a friend may speak up late. There MUST be no way past the comparison.
- Before there is a string, a user cannot say that it does not match, and a button with that label confuses people. The user MUST still be able to end the session at any moment. The waiting screen MUST also ask whether the others are already comparing, and offer an answer that means yes. That answer has the effect of *does not match*: it ends the session locally as *aborted*, with nothing sent, and the program gives the same guidance and tells the user to warn the others.
- Mishearing or mistyping is the usual cause of a wrong entry. The first two wrong entries SHOULD be answered with a request to ask for the digits again. The third MUST be treated as *does not match*.
- After a right entry the program shows the string, so that this user can read it to others, and asks whether everyone else said that theirs matched. Only that answer is the choice *matches*.
- For users who cannot type what they are given, an implementation MAY offer, on request and never by default, to show the string for comparison by eye.
- The screen MUST NOT show the kind of session, any terms, or any wallet, because the program does not yet know them.

**How people compare (normative for the instructions shown).**

- The channel MUST show who is answering. In person, a live voice or video call, voice messages between people who know each other's voices, and a messenger in which the people have verified each other's contacts all qualify. SMS, ordinary email, and unverified contacts MUST NOT be used. The channel need not be private.
- An implementation MUST say in plain words what qualifies and what does not. "A verified channel" alone is not enough, because people take a familiar phone number for verification.
- One conversation with everyone in it is best: one room, one call, or one group chat. In a chat, that means that every two people in it have verified each other. One person gives the string, again if asked. Everyone else types it and says whether it matched.
- In voice messages or a chat, each person who answers sends the string back, not only "it matches". The string is new in every session, so an old message cannot serve as the answer.
- Several smaller conversations are allowed if **every pair of participants** communicates directly. For three people that is one conversation more. The initiator's conversations come first, because only the initiator starts with a string to give. A starter who speaks to the others one at a time, and reports to each that the rest matched, is not enough: everyone would then trust the starter for who the others are, and removing that trust is the purpose of this protocol.
- Each user chooses *matches* only after **every** other participant has said so. The string of someone who stays silent may differ. If anyone's program is still waiting for people while the others compare, someone has taken that person's seat: everyone chooses *does not match*, and the waiting screen MUST say so.
- They count the people who answer. The string is the same for everyone even if one of the participants is a stranger who joined with a stolen code and took a seat, and the string alone does not show it. If the seat was empty, the count does: the number of people heard from MUST equal the number on the screen. If the stranger took the seat of someone who is in the conversation, the count is right, and it shows in the program of the person left out, which is still waiting or shows a different string.
- The channels are not equally strong. Whoever controls a member's phone or messenger account can answer as that member in a chat, and voices can be imitated. If the session code went through the same chat, one compromised device exposes the code and can also forge the answers. People SHOULD compare the string over a different channel from the one that carried the code.
- The string is not secret, but the conversation can be sensitive. An ordinary phone call or video call that is not end-to-end encrypted authenticates the speakers, and also records who spoke with whom, and may expose the wallet's address if it is read out. A group that may be under surveillance SHOULD use an end-to-end encrypted application, and an implementation SHOULD tell its users so. This is advice about privacy; the check does not depend on it.

If anyone's string differs, everyone chooses *does not match*. The program MUST send ABORT (`sas_mismatch`) if it has frozen, MUST say that either the string was passed on wrongly or someone is in the middle, and MUST tell the user to begin again with a new code sent another way.

**Nothing before the comparison (normative).** Until its own user has chosen *matches*, a participant MUST NOT send any envelope but SAS_REVEAL and ABORT, MUST NOT put `detail` in an ABORT, and MUST NOT act on any ceremony message.

**Hold rule (normative).** Users confirm at different moments, and memberships freeze at different moments. A participant therefore MUST authenticate and keep every lawful message that arrives early, from the moment it holds the sender's hello, at most one of each type from each sender, and process what it holds once the state allows. A SAS_REVEAL is checked against its commitment when it arrives and used at the receiver's own freeze; ceremony messages wait for the user's confirmation. In a setup, a participant's KEY_CONTRIBUTION and DESCRIPTOR_CONFIRM can both arrive before a slower participant's user has looked up, and SESSION_INIT can arrive after another participant's KEY_CONTRIBUTION. Neither is an error. But a sender's first envelope is always its SAS_REVEAL, and counters keep the order, so a ceremony message or an ERROR from a sender whose nonce the receiver does not yet have MUST cause ABORT (`validation_failure`).

**Who opens (normative).** The participant whose user chose to start the session, and whose client therefore made the code, is the **initiator**, and only the initiator sends SESSION_INIT or PSBT_REQUEST. Building a code from a secret and a number in order to join (§5.1a) does not make a client the initiator. When a code is typed in, an implementation MUST let the user say that they started this session, because a page that was reloaded in the waiting room has forgotten; the user is then the initiator. Its first message names the kind of session, so a joiner does not choose one in advance. A participant MUST ABORT (`role_conflict`) if it is the initiator and receives an opening message, if two participants open, or if a message arrives that belongs to the other kind of session or to the other role.

**Why the search fails.** Suppose an attacker holds the code and controls the relay. It splits the honest participants into two or more views, presenting its own keys in each. For the strings to agree, two different inputs must give the same value modulo 10^12. Take any honest participant X. Everything the attacker can choose in X's view, which is the keys and the nonces behind the commitments, is fixed in hellos that X held at its freeze. X reveals its own nonce only after that. So the last input to X's string is 256 random bits that the attacker did not know when it fixed the rest, and X's string is unpredictable to it. Of two honest participants with different views, one freezes last, and at that moment the other's string is at best already known. The chance that they agree is about 1 in 10^12, or 2^-39.9, and no computation raises it. To go unnoticed the attacker needs all the honest views to agree, so the bound does not grow with `n`. Each session that the attacker can interpose on is one more try at the same odds.

**A failed try can look like a fault.** The attacker sees every honest nonce as soon as it is sent, so it can work out that the strings will differ before it sends its own reveals, and withhold them. The honest participants then see a session that stalls, not strings that differ. Therefore a session that ends after the freeze and before the string is shown is not an ordinary failure: the implementation MUST say that it may have been interference, and MUST tell the user to send the next code another way. People who retype the old code instead give the attacker another try, and a program that has erased its state cannot stop them.

**This argument is the author's. No cryptographer has reviewed it, for two participants or for more.** It follows the commit-then-reveal structure of Vaudenay's SAS protocols and of the group protocols of Laur and Pasini, but the schedule here, with pairwise reveals, separate freezes, and a roll call, is this document's own (`review-questions.md`, Q1). Until a review is published, an implementation MUST tell its users that the check has not been independently reviewed.

**Why 12 digits.** The attack is online: one try per session. Twelve digits give one chance in 10^12. Draft.2's 12 mixed characters gave 2^-59.4 and were longer than people compare with care. Eight mixed characters would have about the strength of 12 digits, but letters that sound alike on a poor line, and alphabets that differ among users, make them harder to say. Everyone has digits. The length is part of the review question.

**Why the wallet is not in the string.** Anything the attacker can influence after the nonces are out reopens the search. The descriptor depends on key contributions, which are sent later. Once the string has authenticated the pairwise keys, the contributions and confirmations travel under them, and DESCRIPTOR_CONFIRM shows any disagreement.

**Nonce hygiene (normative).** A nonce is used in one session. A participant erases `r` when its user has confirmed or the session ends, whichever is first. It keeps the encrypted SAS_REVEAL envelopes, not the nonce, in case they must be sent again.

### 6.9 Errors and aborts

**ERROR** body: `{ 1: code: uint, 2: detail?: text }`, with `re` naming the message it is about. An ERROR ends nothing by itself. It tells one participant that another did not accept or will not act on a message. The rules above never call for a second ERROR from one participant to another in a session, and a second would have the same identity as the first (§6.1).

**ABORT** body: `{ 1: code: uint, 2: detail?: text }`. An ABORT ends the session for the sender and for everyone who receives it. A participant that aborts after its freeze sends the ABORT to every other member. Before its freeze it has no agreed recipients and ends silently.

| Code | Name | Meaning |
|---|---|---|
| 1 | `version_mismatch` | reserved; an incompatible hello is reported locally (§5.3) |
| 2 | `unsupported_type` | a reserved or withdrawn message type |
| 3 | `decode_failure` | a body that breaks §6.3 |
| 4 | `validation_failure` | a well-formed message that breaks a rule |
| 5 | | withdrawn |
| 6 | `descriptor_mismatch` | the wallets or first addresses differ |
| 7 | `timeout` | a timer ran out; local, never sent |
| 8 | `unexpected_participant` | a key that does not belong here: someone else holds the code, or an old hello was replayed (§5.3) |
| 9 | `identity_conflict` | two messages under one identity |
| 10 | `commit_mismatch` | a nonce does not open its commitment |
| 11 | `role_conflict` | a message from the wrong role or the wrong kind of session |
| 12 | `counter_gap` | a message was lost and not resent; local, never sent |
| 13 | `user_declined` | a person said no |
| 14 | `sas_mismatch` | the strings differ |
| 15 | `nothing_to_add` | a signer has no signature to give |

A receiver treats an unknown code as a plain error or abort. After an ABORT the code is dead (§8.2). For codes 6, 8, 10, and 14 the implementation MUST tell the user that something may be interfering with the session, not that a technical fault occurred.

### 6.10 Compatibility profile: BCR-2024-004 / GSTP (non-normative in v0.1)

The protocol's vocabulary deliberately mirrors Blockchain Commons Request/Response semantics so a future bridge is a mapping, not a rewrite:

| This protocol | BCR-2024-004 |
|---|---|
| `mid` and `re` | ARID request/response pairing |
| `note` body field | request `note` assertion |
| PSBT_REQUEST / PSBT_RESPONSE | `signPSBT` (function 102) |
| KEY_CONTRIBUTION (as answer to SESSION_INIT) | `getKey` (101) response semantics |
| DESCRIPTOR_CONFIRM (the locally assembled descriptor, confirmed rather than proposed) | `getOutputDescriptor` (103) response semantics |

A future capability MAY define `body` payloads that are GSTP-sealed Gordian Envelopes carried opaquely inside the protocol's envelopes. That would protect a message across hops the session does not control. It is not required in v0.1 because no browser-native Envelope/GSTP implementation exists; requiring it would shut out browser applications. Whether to register function numbers for it is an open question to the Gordian community.

---

## 7. Layer 3: transport bindings

An envelope is transport-independent bytes. A binding defines how `channel_id` maps to a place, how messages are framed, and what the transport inevitably sees.

### 7.1 WebSocket relay (normative)

- **Join.** The client's first message is a text message of exactly the 64 lowercase hexadecimal characters of `channel_id`. The relay answers with one text message: `joined`; `full`, if the channel has no room; or `invalid`, for anything else, a second join included. After `full` or `invalid` the relay closes the connection. A client that was told `full` when rejoining SHOULD try again every few seconds. A client that receives any other answer MUST give up on that connection.
- **Framing.** After `joined`, every message in both directions is binary, and one hello or one envelope is one complete WebSocket message after reassembly (RFC 6455 §5.4). The largest is 262,144 bytes. A relay closes a connection that sends a larger one; a client ignores one.
- **The relay forwards** each binary message, unchanged, to every other connection in the channel, in the order it received them from that sender. It sends nothing of its own after `joined`, and a client MUST ignore any text message after `joined`. In particular a relay has no message for "someone left," because a client could not believe it.
- **The relay keeps nothing.** It MUST NOT store a message after forwarding it, for a later joiner or for any other reason. Finding out who is present is the clients' job (§5.3).
- **Limits.** A relay enforces a maximum number of connections per channel, 20 unless configured otherwise: 15 people, and room for connections that have died without the relay noticing. It SHOULD limit joins and messages per address and per connection. The limits MUST leave room for a full session: a group of `n` sends up to `n - 1` envelopes at once for each message to all, one roll-call answer from every member can arrive together, and a rejoin resends everything a member has sent. It SHOULD send WebSocket pings and close connections that do not answer. It MUST NOT close a channel for silence, because people may wait for each other for a day (§8.2), and MAY close one 27 hours after its first connection. None of these limits is a security control.
- **Logs.** At most truncated addresses, message sizes, and message types.
- **Self-hosting** MUST need configuration only: clients have a field for the relay's address.

### 7.2 Nostr (specified in outline; not part of v0.1 conformance)

- The protocol's own encryption runs inside the event. NIP-44's conversation key is a static agreement between identity keys and has no forward secrecy, so a multisig session MUST NOT rely on it.
- Each participant signs with a Nostr key made for this session and erased with it, never a key the user is known by.
- Events use an **ephemeral** kind (20000 to 29999), which relays forward and do not store. The channel is found by one tag, `SHA-256("MSP-V1-NOSTR-TAG" || channel_id)` in hexadecimal. The content is one hello or envelope in base64. The tag is a third offline oracle on the code, no better than the two in §5.2.
- A client uses several relays at once. Copies of one message are harmless: a repeated hello changes nothing, and a repeated envelope is dropped by its counter.
- No binding that stores messages may ship before the ratchet in A.4 is specified and built.

The kind number, relay selection, and test vectors are open (Appendix B). Because this version needs no message to outlive its delivery, nothing in §5 or §6 changes.

### 7.3 QR and file bridge (normative)

- An envelope crosses an air gap as `ur:bytes` or BBQr, or as a binary `.msp` file. When the device cannot handle envelopes, the payload crosses in its own format, a key export or a PSBT, and the online participant wraps it.
- When the key in a KEY_CONTRIBUTION came from a device this way, `bridged` MUST be true. The bridge vouches only that it copied faithfully, and nothing in the message can prove that. The proof is on the device: the user registers the wallet there and finds the device's own key in it (§6.6).
- In signing, the bridge passes the request's PSBT to the device with every field intact, because a device blinded by a missing field cannot check anything. On the way back it takes the new signatures and puts them into the request's PSBT (§6.7).
- A profile in which the device itself handles envelopes, so that the bridge sees only ciphertext, is Appendix A.7.

### 7.4 What the transport sees (all transports)

An implementation's security documentation MUST state this for each transport it offers.

| | WebSocket relay | Nostr relay |
|---|---|---|
| IP addresses, unless hidden by Tor or similar | yes | yes |
| When each participant connects and sends; sizes; counts | yes | yes |
| That these connections belong together | yes, by `channel_id` | yes, by the tag |
| Every hello field: version, capabilities, `kdf`, session public key, commitment | yes | yes |
| Every envelope header field: type, the two 8-byte key ids, counter, `round`, `re` | yes | yes |
| How many people take part, and who sent what to whom, by session key | yes | yes |
| Whether it is a setup or a signing session, who started it, and how far it got | yes, from the types | yes |
| Rough size of the transaction | yes, from sizes | yes |
| A key that links one session to another | no | no, if session keys are used as required |
| The code, `K_code`, the nonces, the string | no | no |
| Terms, keys, descriptor, hash, addresses, PSBTs, transaction ids, notes | no | no |

For a supplied code that can be guessed (§5.1a), assume that the relay knows the code and `K_code`, and that it can link sessions that used the same one. The other rows hold for a relay that only watches. One that puts itself in the middle also sees the nonces and each side's string and, if the people skip the comparison, everything else.

The header is in the clear so that a relay, a bridge, and a receiver can handle messages without decrypting them. Hiding the message type was considered and declined: the pattern of sizes and turns gives most of it away.

### 7.5 Transports considered and not specified (non-normative)

Recorded so that a reviewer can see what was evaluated and why, and so that a future binding starts from the analysis rather than repeating it. The envelope (§6.1) is transport-independent; adding any of these later is a new §7 binding, not a protocol change.

**Lightning onion messages.** Lightning's onion messages (the payment-less, onion-routed messages introduced with BOLT 12 offers) are the right primitive if the protocol is ever carried over Lightning: they cost nothing, need no payment to succeed, and route through several hops so that no single hop learns both sender and recipient, with the recipient able to hide its node behind a blinded path. That is a network-level privacy property no other binding in this section provides: the WebSocket relay and every Nostr relay see participant IP addresses (§7.4). Payments carrying custom data (keysend-style records) and direct peer messages were rejected: the first costs sats and fails like a payment, the second works only between directly connected nodes.

Onion messages are not specified for v0.1 because (a) every participant must run, or delegate to, a Lightning node, which a browser cannot do and which delegation would reintroduce as a trusted party; (b) a node's public key is a long-lived identifier, so sessions run from the same node are linkable across sessions, which is what fresh session keys avoid, and blinded paths only partly mitigate this; (c) a node with channels has an on-chain footprint, so coordinating a multisig ceremony from a funded node can correlate the ceremony with on-chain funds (§7.4); (d) delivery is best-effort with no store-and-forward, so it serves neither offline participants nor the asynchronous profile (A.1); (e) forwarding support differs across node implementations; and (f) message size is bounded at tens of kilobytes, so large PSBTs would require chunking. The natural future audience is wallets that already embed a Lightning node: for two such wallets, an onion-message binding would give the protocol onion-routed transport without a relay. A binding MUST NOT reuse a node's long-lived identity key for session authentication; the §5 handshake runs unchanged inside the messages, exactly as it does inside Nostr events (§7.2).

**Oblivious HTTP (RFC 9458).** Rejected. OHTTP encapsulates single, stateless request/response exchanges and requires a relay and a gateway run by non-colluding operators; an interactive session is outside its model, and the `channel_id` would let the gateway link a session's requests regardless. IP privacy for the live relay is better obtained from Tor or an onion-service relay, which carry the existing binding unchanged.

---

## 8. Session lifecycle

### 8.1 States

| State | Entered when | Acts on |
|---|---|---|
| WAITING | the client joined and sent a roll call | hellos; reveals and early messages are authenticated and held |
| FROZEN | `n - 1` others answered a roll call; `sk` erased; SAS_REVEAL sent | SAS_REVEAL; hellos per §5.3 |
| COMPARING | every nonce has opened its commitment; the string is shown | the user's choice; ceremony messages are held |
| VERIFIED | this user chose *matches* | the opening message |
| CEREMONY | the opening message was sent or accepted | the ceremony's messages |
| DONE | an outcome was reached | resend requests, for 2 minutes; after *wallet agreed*, also ABORT and *does not match* |

In every state from WAITING to CEREMONY the user can also end the session. From the moment the string can be compared, that includes *does not match*; while waiting, it includes the answer that the others are already comparing (§6.8).

Each participant keeps its own state, and participants are routinely one state apart. The initiator MUST NOT send an opening message before it is VERIFIED.

### 8.2 Timers and erasure

| Timer | Length | On expiry |
|---|---|---|
| Waiting for people | 24 hours from joining | *incomplete* (`timeout`) |
| Roll call | 10 seconds | §5.3 |
| Idle, after the freeze | 30 minutes in which this participant neither accepts an envelope from anyone nor sends a new one (a resend does not count). It stops while the people compare the string and starts afresh when this user chooses *matches*. It does not run for a signer that has sent a signature, which waits for the total limit to learn what became of it | *incomplete* (`timeout`), or §6.7 for a requester that holds a signature |
| Total, after the freeze | 120 minutes; 115 for a requester, so that its result still reaches the signers who are waiting for it | the same |
| Gap | 60 seconds | *incomplete* (`counter_gap`), or §6.7 likewise |
| Afterglow | 2 minutes after any outcome reached after the freeze; none before it | erase and close |

An implementation MAY use shorter limits for waiting, idle, and total, and MUST NOT use longer ones. A requester SHOULD NOT shorten its own, because its signers are not told.

**A signer stops asking first (normative).** A signer whose user has a request on the screen and has not answered it uses limits 5 minutes shorter than the requester's: 25 minutes idle and 110 in total. It then ends *incomplete* and MUST NOT send a signature. This makes it rare, not impossible, that a signature leaves for a requester that has already gone: clocks start at each participant's own freeze, and a resent request arrives late. An initiator becomes a requester when it sends PSBT_REQUEST. It MUST NOT send one later than 90 minutes after its freeze, so that there is time to sign.

In the afterglow the participant answers a member's roll call with its cached envelopes, so that someone whose connection dropped at the last step can still finish, or learn that this participant refused. After *wallet agreed* it also accepts an ABORT (§6.6) and its own user's *does not match* (§6.8). It acts on nothing else, and no other outcome changes. An ABORT sent this late may miss someone whose afterglow has ended, so the implementation MUST ask its user to tell everyone not to fund the wallet.

Session state, meaning the code, `K_code`, keys, nonces, counters, and cached envelopes, MUST be kept in volatile memory only. It MUST be erased when the afterglow ends. The pairwise keys MUST be erased as soon as the outcome is reached, unless it is *wallet agreed*; the cached envelopes do not need them. What an implementation keeps afterward is the user's own result: the wallet, the PSBT, and the outcome.

### 8.3 Dropped connections

A participant that loses its connection but still holds its state joins again with the same key: it sends a roll call and then every envelope it has sent in this session, byte for byte, in order. If it has not frozen and its room is full, that roll call is an opened one (§5.3). The others answer with their hello and every envelope they have sent to that participant. Everyone drops what they already have by its counter, and the session goes on. This is the only retransmission mechanism. A sender MUST keep each envelope it has sent until the afterglow ends, and MUST NOT encrypt a message again.

A roll call from a member proves only that someone replayed or sent that member's hello. Answering it reveals nothing, because the envelopes are ciphertext that the transport has already carried.

A participant that has lost its state, by a crash or a page reload, cannot return after the freeze. Its new hello carries a new key, and that ends the session for everyone (§5.3). It MUST NOT resume with guessed counters. Before the freeze a reload usually costs nothing: the new hello is one more arrival, and the old key fails to answer the roll call that the arrival opens. The exception is a page that leaves just after it has answered, before every other participant has frozen or called again, which takes about one round trip; the others may freeze around the old key.

An implementation SHOULD keep the device awake from the freeze on where the platform allows it, and SHOULD warn a user who is about to leave.

### 8.4 Outcomes

Every session ends for each participant in exactly one local outcome.

| Outcome | Meaning |
|---|---|
| *wallet agreed* | every confirmation matched. Not yet *ready to fund* (§6.6) |
| *finalized* | the transaction is complete and checked |
| *signatures collected* | at least one new signature; more are needed |
| *refused* | this signer's checks failed |
| *declined* | this signer gave no signature: the user said no, or had none to give |
| *aborted* | this participant, or another, sent an ABORT or found a reason to |
| *incomplete* | the exchange stopped before this participant had what it needed |

An outcome describes this participant's exchange and says nothing about the others'. A signer's record MUST also say whether a signature may have been sent. If it was, no outcome erases that, and the implementation MUST keep showing it (§4.2). A requester that ends *incomplete* without a response does not know whether anyone signed, and MUST NOT say that no one did.

---

## 9. Conformance

- **Signer role.** Layer 1; the envelope with every receiver step; SAS_REVEAL, the string, and the comparison screen; the terms screen, KEY_CONTRIBUTION, assembly, DESCRIPTOR_CONFIRM, and the pre-funding checkpoint; canonical import; the request checks, the approval screen, PSBT_RESPONSE, and the PSBT_COMBINE checks; resends; outcomes; and the WebSocket binding.
- **Initiator role.** The signer role, plus generating the code, SESSION_INIT, and PSBT_REQUEST with the requester's checks and PSBT_COMBINE.
- **Device role.** For the future (A.7). Not part of v0.1.

An implementation MUST support every participant count from 2 to 15 in the roles it claims, and MUST accept both kinds of code (§5.1, §5.1a). It MAY limit the counts it offers to its own users, and MUST say so when it refuses a code. A claim of conformance names the role and the document version, and rests on the vectors in §10 and the procedures in `conformance-suite-spec-v0.1-draft.md`.

## 10. Test vectors

The vectors are in `vectors/v1/` and `vectors/README.md` describes their formats. `vectors/gen-vectors.py` makes them and `tools/verify-vectors.py` checks them. Where this document and a vector disagree, that is a defect in one of them, to be reported, and neither wins by default.

| File | Covers |
|---|---|
| `code.json` | §5.1, §5.1a, §5.2: both kinds of code, normalization, refusals, the easy-to-guess alert, derivation |
| `hello.json` | §5.3: commitment, MAC, both hellos, refusals |
| `pair.json` | §5.4: X25519, HKDF, low-order points |
| `envelope.json` | §6.1 to §6.4: identities, nonces, AAD, sealing, structures to drop, bodies to refuse |
| `sas.json` | §6.8: two, three, and fifteen participants |
| `assembly.json` | §6.6a: canonical text, order, checksum, hash, addresses, exports, import, refusals |
| `sessions.json` | whole sessions from every participant's side, byte for byte |
| `refusals.json` | one participant against a hostile or broken peer, one rule at a time |

**A worked example.** All bytes are hexadecimal.

```
code (as typed, any grouping or case)   37k4-m2xq-tb9a        three participants
K_code      = b08940145bde4d764631aae6c1a0891f4579e390852f1b44820964015e2ca3e0
channel_id  = 8d551155dc69efb9098f6af5b87d10930bf28e205c8170e6c0a4a20cf327eb65

participant a
  sk        = 2bd4f151a49ceb37565b088702cf0626a9b6850fe78ac070e81ac6223712bc80
  pk        = 47e2b23ba201e1a1565c89403c92644a845e64c3e53a8a3fb891bc15d7f0ee38
participant b
  sk        = 8d68140e4838f061ea7b97d8ded6e626daddb7dd143e79a0caf5580404422853
  pk        = c8c36d7d511a9b2c63a9e5efe617711e000c42bdf5b1edaf0b0b2ef712c4f972

X25519      = 0ca1b66a8defcd8ac5d51118f4f4e025d23b7b9caaf5ec0563fb218bddd7961d
K_AB        = 216e12c5deeacfc518179a8e5fdec7fd720481caa0b7129f1dec5a17d44600b4

SAS_REVEAL from a to b, ctr 1
  plaintext = a10158201ef8a7a89b068499806fb16d4dc6db4966d5e1717447ad50c58e3556c143bb5d
  nonce     = 000000000000000000000001
  AAD       = a70101020903488d551155dc69efb90448430ab754ad58f00405482556c96f7da7
              c54006010a00
  envelope  = a80101020903488d551155dc69efb90448430ab754ad58f00405482556c96f7da7
              c54006010958349df2e66a5b6426c26e4c89ff8ea3f6600d7568eca01a3c84d839
              b28b9f61f83ee182c50401543f2cd7b380d6f564e3910543c6170a00

2-of-3 P2WSH, mainnet, from the three keys in assembly.json
  descriptor_hash = 8a4f46e0e45af213589e7f7952c12f2a68967fb65bb9a9508ee7dbebc6bf6f15
  first address   = bc1qcre8wm7a5mwls0dn5e8mxk4fnphmy2r2zasnpmd9ajppj64xm6cqn4as5j
```

**What the vectors are not.** They were made and checked by code that shares an author with this document, so they show that the text can be implemented consistently, not that it is right. Two independent implementations are a freeze condition (§13).

## 11. Registries

Message types (§6.2), error codes (§6.9), script types and networks (§6.6), `kdf` ids (§5.2), capability bits (§5.5), and wire versions. Until the freeze this document is the registry. Afterward, additions follow the venue chosen in §13.

## 12. Security considerations (summary)

| Threat | Where it is answered |
|---|---|
| A stolen code used to interpose | the string, before anything else is sent (§6.8); a stall before the string is reported as possible interference |
| A stolen code used to take a seat | the count of people, and the waiting screen of whoever was displaced (§6.8); a surplus arrival aborts (§5.3) |
| Guessing the code from what a relay sees | 49.5 random bits and PBKDF2 for a generated code (§5.1, §5.2). For a supplied code, an alert when it is easy to guess, and then only the string comparison (§5.1a, §6.8). Forward secrecy bounds the gain in both cases (§5.4) |
| Reflection, replay, reordering, loss | direction in the nonce, `to` and `from` under authentication, counters, gap rule (§6.4, §6.5) |
| Two messages where one is expected | identity rule (§6.1) |
| A participant who tells different people different things | everyone assembles; DESCRIPTOR_CONFIRM, network included (§6.6) |
| One key counted twice | the public-key comparison (§6.6) |
| One's own online program lying | the device's screen (§6.6, §6.7); otherwise nothing (§4.3) |
| A request for another wallet, false change, a hidden fee, a loose signature type | checks (a) to (f) (§6.7) |
| A signature sent before an abort | the release record (§4.2) |
| Traffic recorded for a future quantum computer | nothing in this version (§1.3) |

## 13. Venue, freeze, and claims

The venue (a BIP, a versioned document of its own, or another body) is deferred until someone other than the author has implemented the protocol.

**Freeze** requires all of the following: the external cryptographic review in Appendix B is published and its findings are resolved; two implementations by different people, neither derived from the other's code, interoperate in the signer role over a relay and pass the vectors; and 90 days pass with no normative change.

Until the freeze:

- No one may call an implementation a "reference implementation" of this protocol or claim that it is "compliant" with it. "Implements the Multisig Session Protocol, v0.1-draft.4" is accurate if it is true.
- An implementation that offers multisig sessions MUST tell its users that the protocol has not been independently reviewed. Until the review in Appendix B is published it SHOULD offer them on test networks only, and MUST ask for a separate confirmation if it offers mainnet.

## 14. Relationship to Keylay

The protocol grew out of Keylay (app.keylay.org, MIT), and Keylay is its intended first implementation. Keylay v0.10.0 (2026-12-23) does not implement this document. It connects two people per session with its own handshake and message format. It already does the following in the way this document asks: X25519 with an erased private key, PBKDF2 with the same function and cost, AES-256-GCM, local assembly of the wallet by each side with a comparison of the results, a duplicate-key check, and import of keys from several signing devices.

| Area | This document | Keylay v0.10.0 |
|---|---|---|
| Code | 12 generated characters with a count and a check; or a person's own secret with both added, and an alert when it is easy to guess | 10 generated characters, or a user's own |
| Participants | 2 to 15, enforced by clients | 2, one sender and one receiver, set by the relay |
| Handshake | 109-byte hello with commitment; roll call; freeze | JSON hello repeated every 2 seconds, no commitment |
| String comparison | mandatory, first | none |
| Labels and channel | `MSP-V1-...`; 32-byte channel | `keylay-v2-...`; 16-byte channel |
| Messages | CBOR envelopes with addresses, direction, and strict decoding | JSON, random nonce, no direction or address |
| Loss | consecutive counters and resend | rising counters, no detection of loss |
| Terms and consent | SESSION_INIT and an explicit yes | a plan message in the app's own format |
| Descriptor | canonical text with `h`, hash with checksum | same structure with `'` |
| Signing | checks, approval, defined response and combine | PSBTs carried as files |
| Relay | text join, binary forwarding, nothing stored | JSON messages, roles, `peer_left` notices |
| Session length | 24 hours to gather, then 30 and 120 minutes | 15 minutes idle, 60 minutes total |

All the wire changes belong in one release, because each of them breaks compatibility with older copies of the app.

---

# Appendix A: extensions (outlined, not part of v0.1)

Nothing in this appendix can be implemented from this text. It records the direction, so that v0.1 does not close it off, and the conditions each part must meet.

## A.1 Asynchronous setup

**Goal.** Participants need not be online together, and forward secrecy survives.

**Shape.** Each participant posts a bundle with a signed prekey and one-time prekeys. A sender combines a fresh ephemeral key with them, in the manner of X3DH, encrypts, publishes, and erases the ephemeral key at once. The receiver erases the one-time prekey after use. Forward secrecy comes from those two erasures.

**What must be settled first.**

- *The first bundle has no one to vouch for it.* A MAC under `K_code` would be another offline oracle on the code. Until an asynchronous password-authenticated exchange (A.2) has completed a round trip, a bundle is unauthenticated, and the profile must say what may be sent in that time: nothing about the wallet.
- *Byte layout* of the bundle, by the conventions of §3, with counts and widths.
- *Where prekeys live.* Browsers do not promise erasure of stored data. The proposal is a pending-session file that the user keeps and destroys. "Nothing is stored" would then no longer be true, and the documentation must say so.
- *Exhaustion, expiry, and replay*: refuse rather than downgrade, enforce the expiry, and never accept an older bundle.
- *Evidence* (A.6) and the ratchet (A.4).

## A.2 Password-authenticated join

CPace, or another reviewed exchange, would let an attacker test one guess per attempt, online, instead of any number offline. The claim holds only if **nothing** derived from the code is published. Five values are derived from it today or in this appendix: `channel_id`, the hello's MAC, the salt of the pairwise keys (§5.4), the salt of the session key in A.1, and any MAC on a bundle. All five must go or be re-derived from the exchange's output. The proposal (review question Q3):

- Split the code into a **locator**, which is generated, used once, and long enough that two sessions do not collide, and a **secret**, which never leaves the exchange.
- Run the exchange pairwise. A failed run ends the code. In a group, an insider gets up to `n - 1` guesses per session.
- Salt later derivations from the exchange's output.

This would allow a shorter secret. It would not replace the string (§6.8), because an attacker who has the code is not guessing.

## A.3 Several initiators

Message types 64 to 127 are reserved for terms proposed by more than one participant. Assembly is already symmetric, so only the terms are at stake.

## A.4 Ratchet (required before any transport that stores messages)

Each pair and direction has its own chain: `CK0 = HKDF(K_AB, "MSP-V1-CK-ROOT" || dir)`, after which `K_AB` is erased; then a message key and the next chain key come from each chain key under different labels, and both are erased after use. With stored and possibly repeated delivery, the nonce should be 96 fresh random bits carried in the header under the authentication, with `ctr` kept for order only, so that a restart from old state cannot repeat a nonce. The window for skipped messages, their lifetime, and the behavior after a restart are open. The ratchet gives no recovery after a compromise; a new key agreement does, and must be required after a stated number of messages or hours.

## A.5 MLS

MLS (RFC 9420) is the standard for group secrecy with recovery after compromise. It was not adopted: sessions last minutes, a dozen pairwise keys cost nothing, and a full implementation would dwarf the rest of a client that one person can read. Revisit it if the protocol ever needs long-lived groups whose members change.

## A.6 Evidence without a live comparison

In an asynchronous setup there is no moment at which everyone is present, so the string cannot be compared before keys are sent. Two things replace it.

- **Signed confirmations.** Each participant signs, with its contributed key, a label, the channel, `descriptor_hash`, the network, and an expiry. A participant imports the wallet only with a valid signature for every key in it. This shows that the holders of the keys agreed, and not merely the holders of the code. Many signing devices cannot sign such a message with a multisig key, and those devices would be excluded.
- **A comparison that covers the keys as well as the wallet.** The people compare a value over `descriptor_hash` and a hash of the bundles that were used. The wallet's address alone would show a substituted key but not an interposer that only read. The comparison can be days later. With no commitment and no time limit, the value must be long enough to resist a search, so it is not a short string (review question Q2).

**After an interposer is found (any profile, including v0.1).** Discard the wallet and import nothing from it. Use a new code, sent over a **different** channel. Contribute **new** account keys, from another BIP-48 account: the exposed ones cannot be used to steal, but they let the attacker watch a wallet rebuilt from them. An implementation SHOULD show this guidance whenever a comparison fails.

## A.7 Signing devices as participants

**Goal.** A device takes part itself, and the online program that carries its QR codes becomes a courier that sees only what a relay sees.

The device holds the code and every key, runs §5 and §6, and displays the string and count, the terms, its own key's presence, the first address, and the transaction. The code is typed on the device or generated there, never scanned from the courier's screen. The courier joins the channel with `channel_id` only.

A setup takes these passes, each a QR sequence: hellos out and in; reveals out and in; terms in, or out for an initiator; contributions out and in; confirmations out and in.

**What must be settled first.**

- *A container* for several envelopes in one pass, because encryption is pairwise.
- *The roll call.* Ten seconds is far too short for a person carrying QR codes. The profile needs a longer limit, which every participant must know of, or a courier trusted to answer for the device.
- *Payload sizes*, measured on real devices, with whole previous transactions.
- *The cost of PBKDF2* on a microcontroller. A cheaper function for devices would make guessing cheaper for everyone.
- *Volatile state* across passes that take minutes.

---

# Appendix B: what is left before the freeze

| # | Item | Kind |
|---|---|---|
| 1 | **External cryptographic review** of §5.3, §6.8, and their use of §5.4, for 2 to 15 participants: whether the freeze and reveal rules suffice with pairwise reveals and separate freezes, whether the roll call opens anything, whether 12 digits suffice, and whether leaving the wallet out of the string is sound (Q1). Then Q3, on the join. Q2 and Q4 wait for the asynchronous profile. | needs a cryptographer |
| 2 | **A second implementation by someone else.** | needs another person |
| 3 | **Payload sizes** and QR frame counts on named signing devices, for each message in §6. | needs devices |
| 4 | **BSMS file**: whether other software writes and accepts a trailing LF. | needs a test |
| 5 | **Nostr binding**: event kind, relay selection, and vectors (§7.2). Not needed to freeze §§5 and 6. | later profile |
| 6 | **The canonical descriptor BIP.** If its text changes before the freeze, decide whether to follow it. | outside dependency |
| 7 | **Usability evidence**: that groups of three or more, untrained, finish a setup and stop when a stranger takes a seat. | needs people |

Closed since draft.2: test vectors for every construction and for whole sessions; more than two participants, membership, and how signers are chosen (§5.1, §5.3, §6.7); the metadata table (§7.4).

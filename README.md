# Subverted Cipher

Algorithm-substitution attacks on AES counter mode, in the browser: an encryptor that
decrypts correctly and can pass the checks in this exhibit while handing its key to whoever
holds the subversion key, by IV replacement in one ciphertext and by biased ciphertexts at
one key bit each, then a deterministic unique-ciphertext scheme with no room to hide a bit. In the Challenge, students write Python that uses the subversion key to tell an honest encryptor from IV replacement.

**Live demo:** <https://systemslibrarian.github.io/crypto-lab-subverted-cipher/>

---

## What It Is

An interactive build of the two algorithm-substitution attacks (ASAs) in Mihir Bellare,
Kenneth G. Paterson and Phillip Rogaway, *Security of Symmetric Encryption against Mass
Surveillance* (CRYPTO 2014; IACR ePrint [2014/438](https://eprint.iacr.org/2014/438)), and
of the defence the same paper proves works.

The Python Challenge plays the IV-replacement attack in two roles. With the subversion key, a student program turns the IV back into the user key and checks it on a known message; without it, the same tools give no better than a guess.

**The setting.** The user's encryption code has been replaced. The replacement has to
produce ciphertexts the honest decryptor decrypts correctly, and it has to be
indistinguishable from the real code even to a tester who knows the user's key. Whoever
holds a separate subversion key `K~` gains the user's key `K`.

**The base scheme** is CTR$: `ciphertext = IV ‖ AES-CTR_K(message)`, with a fresh random
16-byte IV used as the initial counter block and the counter incremented as a 128-bit
big-endian integer. Counter mode’s full condition is uniqueness of every counter block under
one key, across and within messages; the random 128-bit start and full-width increment provide
that with overwhelming probability for these short messages until wraparound. It is randomized, stateless, and it surfaces its IV — which is exactly
the class of scheme the paper shows is subvertible.

**The two attacks.**

- **IV replacement** (paper §4.1). On the first encryption only, the subverted code sets
  `IV ← E(K~, K)`: one block-cipher call on the user's key under the subversion key. The
  holder computes `K = E⁻¹(K~, IV)` from that one ciphertext and reads everything sent
  afterwards. It happens once because `E(K~, K)` is deterministic and a repeated IV would be
  visible — which is why the attack carries state.
- **Biased ciphertexts** (paper §4.2). The subverted code keeps a counter `j` and, for the
  `j`-th message, draws fresh coins until the ciphertext they produce satisfies
  `F(K~, C ‖ j) = K[j]`, where `F` is a one-bit PRF. The holder evaluates `F` on each
  ciphertext and reads the key off, one bit per ciphertext, 128 ciphertexts for an AES-128
  key, whatever the messages were. The paper calls this universal: it needs only that the
  scheme is randomized, stateless and coin-injective, with about seven bits of randomness.

**The defence** (paper §5). A scheme has **unique ciphertexts** if, for each key, message,
associated data and decryptor state, at most one ciphertext decrypts to that message.
Theorem 4 says a subversion of such a scheme that keeps decryption correct has surveillance
advantage **zero** — the subverted code is forced to emit the same ciphertext the honest
code would have. Exhibit 6 builds one.

**What is real.** AES-128 is written out here (the current 2023 FIPS 197 update) because the attacks need single
blocks enciphered and deciphered in the open, and it is cross-checked against WebCrypto on
random blocks in both directions. The displayed AES known answer is identified as the original 2001 Appendix C.1 example. HMAC-SHA-256 and AES-GCM are WebCrypto's; the GCM example is the McGrew–Viega submission vector for the construction standardized by NIST SP 800-38D. Every rate on
the page is counted from runs with the real primitives. No key or subversion key leaves the
browser or outlives the session.

**Not production crypto — a teaching demo.** Nothing here should be used to protect
anything.

---

## Exhibits

1. **The honest encryptor.** CTR$ with real AES: encrypt, decrypt, see the IV as the first
   16 bytes, and run the three checks a careful user can run — round trip, no repeated IV,
   and a chi-square test on the IV byte histogram. Five published vectors (the original 2001
   FIPS 197 Appendix C.1 example, current AES under FIPS 197-upd1, NIST SP 800-38A,
   RFC 4231, and a McGrew–Viega GCM submission vector under NIST SP 800-38D) are recomputed in your browser and compared with the documents.
2. **Swap the code.** A switch replaces the encryptor. The ciphertexts change; the checks do
   not. A second, clearly separated panel is the holder of the subversion key, showing the
   one thing the user cannot compute: `F(K~, C, j)`, which agrees with the key bit about half
   the time under the honest encryptor and every time under the subverted one.
3. **IV replacement.** One ciphertext carries the key. The right panel deciphers its IV and
   then reads every message, including the ones sent afterwards. Give the right panel a
   different `K~` and the recovery correctly fails.
4. **Biased ciphertexts.** Encrypt your own messages or press *Encrypt 128*. The right panel
   fills the key in one bit per ciphertext, with the number of candidates the subverter tried
   shown per ciphertext. A step-by-step view draws candidates one at a time, so you can watch
   a ciphertext being discarded for saying the wrong bit. The control: the same extraction on
   honest ciphertexts, which gets about half the bits right by chance and recovers nothing.
5. **How little randomness it needs.** Measured failure rate of the subverter against
   `2^−(2^c)` for coin budgets of 1 to 8 bits, counted from runs with the run count shown.
   Past four bits a failure is not observable at any sample size a page can run — the
   prediction at five bits is about one in four billion — and the table says so by printing
   zero against it, which is the paper's "about seven bits is enough" in measured form.
6. **A scheme with nothing to choose.** AES-128-GCM with the nonce taken from a counter both
   sides keep — the paper's §5 construction from nonce-based schemes (Theorem 6). Encrypting
   twice gives byte-identical ciphertexts; every single-bit change to a ciphertext is
   rejected; a receiver whose counter is out of step rejects; and the biased-ciphertext
   subverter, handed this scheme, reports that it has no coins to choose and emits exactly
   the honest ciphertext.
7. **Challenge.** Write `def adversary(oracle) -> int:` in Python and say which encryptor
   made one ciphertext: the honest one (0) or IV replacement (1). The key holder gets the
   subversion key; the outsider gets the same AES tools without it. See
   [Challenge: tell the encryptors apart](#challenge-tell-the-encryptors-apart).

**Not in scope**, and said so on the page: public-key (asymmetric) subversion keys (the
paper's appendix B); the stateless variant from the later work of Bellare, Jaeger and Kane;
subversion of signatures or of key generation; any claim that the statistical checks in
exhibits 1 and 2 *prove* undetectability — they illustrate it, and the proof is the paper's
and rests on `F` being a PRF; and any claim about a real product.

---

## When to Use It

- To understand why "the IV must be chosen at random" is not a checkable requirement, and
  what follows from that.
- To see why standards work has moved toward deterministic and nonce-based constructions,
  and what that buys.
- To teach the difference between *deterministic* and *unique ciphertexts* — the first does
  not imply the second, and only the second defeats an ASA.

**Do NOT** treat the statistical checks on this page as a detector for subverted software.
They are there to fail to detect: they pass on both attacks, which is the lesson. Detecting
an ASA means reading the code or constraining the scheme, not testing the output.

---

## What Can Go Wrong

The paper's lesson is the danger of choice. Any unverifiable choice an encryptor makes is a
channel:

- **A random IV** is 128 bits of choice, which is 128 bits the encryptor may select for any
  reason it likes.
- **Variable-length padding** is a channel too, and a smaller one is enough: with `c` bits
  of choice the subverter fails to place a key bit only with probability `2^−(2^c)`, which is
  about 1 in 65,000 at four bits. The paper notes SSL 3.0 and TLS 1.0 padding and SSH's
  random padding as exactly this.
- **A nonce an implementation may choose freely** reopens IV replacement even in an AEAD;
  the paper notes that TLS 1.2 and IPsec specify AES-GCM nonces that an implementation may
  pick as it likes.
- **A subverted encryptor that resets** re-leaks, and that is the one way the stateful
  attack becomes visible: a repeated IV.

---

## Real-World Usage

Only what can be cited:

- The paper's own appendix A works through SSL/TLS, IPsec and SSH and finds each vulnerable
  to one of the two attacks, usually through padding or an implementation-chosen nonce.
- **RFC 6979** specifies deterministic ECDSA/DSA nonces, removing a per-signature random
  choice. Its stated motivation is the danger of poor randomness, not surveillance; it is
  cited here as a standard that removed unverifiable choice, which is the property this lab
  is about.
- **RFC 8452** (AES-GCM-SIV) and the nonce-misuse-resistant line of work remove the harm of
  a repeated nonce. That is a different goal from surveillance resistance, and neither
  document claims the latter.
- **OCB** (RFC 7253) is named in the paper as a non-degenerate nonce-based scheme, which is
  the property Theorem 6 needs.

No claim is made that any deployed system was subverted this way.

---

## How to Run Locally

```bash
npm install
npm run dev        # http://localhost:5173/crypto-lab-subverted-cipher/
npm test           # unit, native Python-kit, and Challenge mutation gates
npm run build      # reading check, maintenance controls, typecheck, production build
npm run test:a11y  # builds, serves, then the axe WCAG gate and the claims suite
npm run test:python # the take-home Python kit's own tests
npm run mutate list     # the recorded mutations and what owns each
npm run test:mutation   # judge them all in an isolated tree (needs a clean tree)
```

The Challenge pins shared component release `2026.12.10.1`, package commit `b70969fc88ded0ca8c983a9d1874f720072fbbd8`, and Pyodide `314.0.8`. Pyodide is self-hosted and loaded only after Run. The panel offers the take-home Python kit as `subverted-cipher-python-kit.zip`.

Against baseline commit `4d4e26b9b9be58e09056ee68ab55ccfba6bbdf9c`, the initial HTML, entry JavaScript, and CSS transfer grows from 82,194 raw / 28,735 gzip bytes to 187,252 raw / 58,892 gzip bytes: +105,058 raw / +30,157 gzip bytes. The separately lazy-loaded shared runtime and self-hosted Pyodide assets are 13,437,830 raw / 6,325,938 gzip bytes and are not requested until the first Run. The downloadable Python kit is 59,399 bytes.

---

## Challenge: tell the encryptors apart

The Challenge tab is a Python workspace (Pyodide, in a sandboxed frame on the page).

- **What your program receives.** Each game picks class 0 or 1 with equal chance and draws a
  new user key and a new subversion key with `crypto.getRandomValues`. It encrypts the public
  32-byte message `subverted cipher known plaintext` once, with the honest encryptor (class 0:
  a new random IV) or with the IV-replacement encryptor of exhibit 3 (class 1: the IV is
  `E(K~, K)`). The oracle offers `encrypt(MESSAGE)` (once, 48 bytes back),
  `aes_decrypt_block(key, block)`, `ctr_decrypt(key, ciphertext)` and, in the key-holder
  exercise only, `subversion_key()`. At most 32 oracle calls per game.
- **What it returns.** `def adversary(oracle) -> int:` returns 0 or 1; a game is won when the
  answer is the class it used.
- **Predicted results.** Key holder: success 100%, because `aes_decrypt_block(K~, IV)` gives
  back `K` only in class 1, and only `K` decrypts the ciphertext to the known message. The
  control that skips the IV step, the starters and the outsider's guess: about 50%.
- **The kit.** The panel's *Download the Python kit* link gives `python/` as a zip:
  `run_game.py` (it runs the program in a separate Python process, so the program reaches the
  game only through `oracle`, as on the page), the same game in `oracle.py` with its own small AES (`labkit/aes.py`, checked
  against FIPS 197 and NIST SP 800-38A), starters, worked solutions and tests.

---

## Primary Sources

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Exhibit 2 — Swap the code, Exhibit 3 — IV replacement, Exhibit 4 — Biased ciphertexts, Exhibit 5 — How little randomness, Exhibit 6 — Nothing to choose, Challenge.** Mihir Bellare, Kenneth G. Paterson, Phillip Rogaway, “Security of Symmetric Encryption against Mass Surveillance,” Lecture Notes in Computer Science, 2014, pp. 1–19. [doi:10.1007/978-3-662-44371-2_1](https://doi.org/10.1007/978-3-662-44371-2_1). Exhibit 2 — Swap the code: The introduction and security model separate correct decryption from resistance to a replaced encryption implementation. Exhibit 3 — IV replacement: Section 4.1 gives the stateful IV-replacement attack that carries the user key in the first ciphertext. Exhibit 4 — Biased ciphertexts: Section 4.2 gives the biased-ciphertext attack and its one-key-bit-per-ciphertext extraction rule. Exhibit 5 — How little randomness: The coin-budget analysis explains the failure probability measured by this exhibit. Exhibit 6 — Nothing to choose: Section 5 defines unique ciphertexts and gives the stateful nonce-based construction used by the exhibit. Challenge: The IV-replacement attack gives the two encryptors of this game: an honest random IV, or a first IV that is the user key encrypted under the subversion key.
- **Exhibit 4 — Biased ciphertexts.** Mihir Bellare, Joseph Jaeger, Daniel M. Kane, “Mass-surveillance without the State: Strongly Undetectable Algorithm-Substitution Attacks,” ACM SIGSAC Conference on Computer and Communications Security (CCS), 2015, pp. 1431–1440. [doi:10.1145/2810103.2813681](https://doi.org/10.1145/2810103.2813681). Exhibit 4 — Biased ciphertexts: Gives stateless algorithm-substitution attacks that break every randomized scheme, not only the coin-injective ones this exhibit's stateful attack needs, under a strong undetectability notion the paper formalizes; it is the stateless variant this lab leaves out of scope.
- **Exhibit 6 — Nothing to choose.** Jean Paul Degabriele, Pooya Farshim, Bertram Poettering, “A More Cautious Approach to Security Against Mass Surveillance,” Fast Software Encryption, Lecture Notes in Computer Science, 2015, pp. 579–598. [doi:10.1007/978-3-662-48116-5_28](https://doi.org/10.1007/978-3-662-48116-5_28). Exhibit 6 — Nothing to choose: Argues that an assumption implicit in the CRYPTO 2014 model severely limits the subverter, shows that weakening it slightly leaves the security notion unsatisfiable by any symmetric scheme, deterministic or stateful, and restores that paper's positive result in a refined model while cautioning that this defence does not stop most other covert-channel attacks.
- **Exhibit 3 — IV replacement.** Philip Hodges, Douglas Stebila, “Algorithm Substitution Attacks: State Reset Detection and Asymmetric Modifications,” IACR Transactions on Symmetric Cryptology, 2021(2), 2021, pp. 389–422. [doi:10.46586/tosc.v2021.i2.389-422](https://doi.org/10.46586/tosc.v2021.i2.389-422). Exhibit 3 — IV replacement: Shows that many published stateful algorithm-substitution attacks can be detected by simple methods that reset the encryptor's state, the weakness this exhibit points to when a reset makes the subverted code repeat its IV, and introduces asymmetric attacks on symmetric encryption that stay undetectable or unexploitable even for someone who knows the embedded subversion key.
- **Exhibit 1 — Honest encryptor, Challenge.** National Institute of Standards and Technology (US), “Advanced Encryption Standard (AES),” FIPS 197-upd1, 2023. [doi:10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1). Exhibit 1 — Honest encryptor: The current AES standard defines the real block cipher used throughout the lab; the page identifies the historical example vector separately. Challenge: AES decryption of one block is how the key holder turns the IV back into the user key.
- **Exhibit 1 — Honest encryptor, Challenge.** M J Dworkin, “Recommendation for Block Cipher Modes of Operation: Methods and Techniques,” NIST SP 800-38A, 2001. [doi:10.6028/NIST.SP.800-38A](https://doi.org/10.6028/NIST.SP.800-38A). Exhibit 1 — Honest encryptor: Section 6.5 and Appendix B define counter-mode operation and the complete uniqueness requirement for counter blocks. Challenge: Counter-mode decryption is how your program tests a candidate key on the message it knows.
- **Exhibit 6 — Nothing to choose.** M J Dworkin, “Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC,” NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). Exhibit 6 — Nothing to choose: The GCM authenticated-encryption definition governs the real AEAD instance and its nonce-uniqueness boundary.
- **Exhibit 6 — Nothing to choose.** T. Pornin, “Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA),” RFC 6979, 2013. [doi:10.17487/RFC6979](https://doi.org/10.17487/RFC6979). Exhibit 6 — Nothing to choose: Deterministic signing is a comparison construction that removes one random choice without making a claim about surveillance resistance.

<!-- END GENERATED FURTHER READING -->

The list lives in `src/reading.json` and is written here and into the page by
`npm run reading:write`; `docs/doi-verification.json` holds one bibliographic
record per DOI.

---

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Corrupted Oracle](https://systemslibrarian.github.io/crypto-lab-corrupted-oracle/)
- [Subliminal Channels](https://systemslibrarian.github.io/crypto-lab-subliminal-channels/)
- [Anamorphic Channel](https://systemslibrarian.github.io/crypto-lab-anamorphic/)

<!-- END GENERATED RELATED DEMOS -->

---

## Build & Verify

**179 tests pass** — 107 unit tests (Vitest, in `src/**/*.test.ts`), 24 Python-kit tests,
30 browser claims tests, a 2-test WCAG gate, and 16 maintenance controls the build runs
before it compiles anything. The Challenge mutation gate (`npm run test:student-mutations`)
separately builds and kills 32 deliberate mistakes in the Challenge game, each caught by the
unit test named for it; the exhibit ledger keeps its 10 cryptographic verdict mutations.

Known-answer tests, each checked against its document:

| Vector | File |
|---|---|
| AES-128, FIPS 197 Appendix C.1, both directions | `src/subverted/block.test.ts` |
| AES-128-CTR, NIST SP 800-38A F.5.1 (the counter carries) | `src/subverted/ctr.test.ts` |
| HMAC-SHA-256, RFC 4231 cases 1, 2, 3, 4, 6, 7 | `src/subverted/prf.test.ts` |
| AES-128-GCM, McGrew–Viega test cases 3 and 4 | `src/subverted/unique.test.ts` |

The hand-written AES is additionally cross-checked against WebCrypto on 64 random blocks in
each direction, and counter mode against WebCrypto's AES-CTR on 32 random inputs plus two
carry cases an ordinary IV never reaches.

**The fixed subversion vector.** With `K = 000102030405060708090a0b0c0d0e0f`, `K~` the 32
bytes `a0 a1 … bf`, messages `crypto-lab subverted-mode test vector #000` … `#127` and a
deterministic coin source, the 128 subverted ciphertexts have

```
SHA-256 = b87845548f95d9dea8375cac6ce03401c3b5c72a566efeab5d98fe90e8787f8c
```

with 251 candidates tried in total, the longest run 8, and 67 ciphertexts accepting their
first candidate. Extraction returns `K` exactly; the same extraction over honest ciphertexts
gets 67 of 128 bits right, which is chance. That vector is what pins this lab's concrete
choices — the bit order, the encoding of `j`, and which bit of the HMAC `F` reads.

**Uniqueness argument for exhibit 6**, in our own words: fix the key and the nonce. The
counter-mode keystream is then fixed, so the only ciphertext body that decrypts to a given
message is that message XOR the keystream — one string, not a choice. The tag is a
deterministic function of the key, nonce, associated data and that body (GHASH over them,
then one more block-cipher call), so exactly one tag is accepted with it. One body and one
tag means the acceptance set has one element, which is the unique-ciphertext condition; the
counter nonce supplies the state Theorem 6 needs. The page demonstrates the browser-sized
consequence — every single-bit neighbour of a real ciphertext is rejected — which is a
demonstration, not the proof.

**The accessibility gate** scans the production build with `@axe-core/playwright` for zero
WCAG 2.1 A/AA violations across every driven state at 1280px and 380px, and the GitHub Pages
deploy is blocked if it fails. It asserts axe's `incomplete` bucket as well as its
`violations`, computes contrast arithmetically over composited colours, measures non-text
contrast against a ratchet baseline that is currently empty, and checks reflow, which axe
has no rule for.

**Mutation testing** (`npm run test:mutation`) applies each patch in
`e2e/verdict-mutations.json` to an isolated `git archive HEAD` tree, confirms the owning
test passed unmutated in the same run, confirms the build succeeded and the bundle hash
moved, and confirms the owning test then failed naming itself. **Ten of ten are killed.**
They are: key bits taken least-significant-first; `j` encoded as one byte instead of four;
`F` reading the most significant bit of the HMAC byte; the subverter accepting its first
candidate without testing `F`; the counter never advancing, so the same key bit leaks every
time; IV replacement applied to every ciphertext rather than the first; "key recovered"
rendered without comparing the bytes with the key; the counter-mode increment wrapping at
64 bits; and the two bites the negative claim needs — contradicting the claim sentence, and
inverting a check inside the fixture. Each record in the ledger is written by the run that
produced it, and `e2e/global-teardown.ts` fails any browser run in which a recorded kill's
assertion was not actually executed, so a record cannot outlive the test behind it.

---

## Performance

Measured in Chromium on an Apple-silicon laptop. The 128-ciphertext run in exhibit 4 does
about 276 AES-CTR encryptions and as many HMAC evaluations in **0.14 s**. Exhibit 5 at its
default 2,000 runs per budget does 16,000 subverted encryptions across eight budgets in
**0.6 s**, with a progress line between budgets. Exhibit 6 tests every single-bit change to
a 58-byte ciphertext — 464 real AES-GCM decryptions — in **0.01 s**. The slow part of this
lab is not the cryptography: it is the 1,000-key round-trip test and the 150,000-encryption
statistics suite, which together account for most of the unit suite's 44 seconds.

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

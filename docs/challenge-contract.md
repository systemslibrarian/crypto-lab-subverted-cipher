# Subverted Cipher Challenge contract

Research was completed in the hub’s `distinguish-2` batch before implementation. The five-source cap selected EP2014-0438, CL11485, CL11473, CL11469 and CL21398. Crossref verified all five DOI records on 12 December 2026.

## Game

- Objective: distinguish honest CTR$ from the stateful IV-replacement attack in Bellare, Paterson and Rogaway section 4.1.
- Entry point: `def adversary(oracle) -> int:`.
- Return schema: Python integer `0` for honest encryption or `1` for IV replacement. Python booleans follow the shared bit-runner convention and normalize to those integers; every other value fails closed.
- Success event: the returned class equals the fresh fair hidden bit.
- `encrypt(message)` accepts the exact public 32-byte message once and returns one copied 48-byte ciphertext: a 16-byte initial counter plus 32 ciphertext bytes.
- In the key-holder scenario only, `holder_open(ciphertext)` accepts that exact issued ciphertext once. It applies the holder’s subversion-key operation to the IV, uses the resulting candidate as the AES-CTR key and returns the copied 32-byte result. This is the capability of a party holding the separate subversion key; the key itself is never exposed to Python or the transcript.
- The outsider scenario exposes only `encrypt`. Wrong messages, altered ciphertexts, repeat queries, unavailable methods, calls out of order, calls after completion and calls after any failure are rejected. Failures are sticky.

## Sampling and measurement

Every browser trial samples a fresh fair class, AES-128 user key and AES-128 subversion key. The honest world also samples a fresh 128-bit initial counter. The subverted world runs the existing `IvReplacementEncryptor` for its first ciphertext, so the IV is the AES encryption of the user key under the subversion key. The real counter implementation increments across all 128 bits.

The chance success baseline is one half. The panel reports success, signed distinguishing advantage `2 * success - 1`, and the shared runner’s Wilson success interval with its transformed advantage interval. The outsider constant-zero control is exactly one half over a paired fair prior.

The key-holder program requests the known message, applies `holder_open` and returns one iff the returned bytes equal that message. The subverted classification is exact. In the honest world a full-message accidental match is negligible rather than impossible, so the predicted success is one minus that negligible event. The deterministic fixture pins both worlds and was generated independently with Node WebCrypto; production trials use fresh randomness.

## Source and claim boundary

Bellare, Paterson and Rogaway section 4.1 defines the attack. FIPS 197-upd1 governs AES and NIST SP 800-38A governs counter mode. The Challenge measures the role separation in this toy construction; the outsider result does not replace the paper’s computational proof.

The accuracy pass states the complete counter-block uniqueness condition rather than only “fresh IV,” identifies the original 2001 FIPS 197 Appendix C.1 example separately from the current 2023 standard and the McGrew–Viega submission vector separately from NIST SP 800-38D, and makes exact byte equality the verdict while treating `TextDecoder` output as display only. Cryptographic logic and existing KATs are unchanged.

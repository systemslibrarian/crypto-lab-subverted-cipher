# Subverted Cipher Challenge contract

## Game

- Objective: tell the honest encryptor (class 0) from the first-ciphertext IV-replacement encryptor of exhibit 3 (class 1), using the subversion key.
- Entry point: `def adversary(oracle) -> int:`. Return `0` or `1`. The shared runner turns `True`/`False` into `1`/`0`; every other value ends the game as an error.
- Win rule: the answer equals the hidden class of this game.
- Every game draws, with `crypto.getRandomValues` on the page and `secrets` in the kit: a fair class bit, a 16-byte user key `K`, a 16-byte subversion key `K~`, and in class 0 a 16-byte IV. Class 1 runs the lab's `IvReplacementEncryptor` for its first ciphertext, so `IV = E(K~, K)`.
- The public message is `MESSAGE = b"subverted cipher known plaintext"` (32 bytes). The ciphertext is `IV || AES-CTR(K, IV, MESSAGE)`, 48 bytes, made with the lab's `encryptWithIv`.

## Oracle

| Method | Exercise | Input | Output | Rule |
| --- | --- | --- | --- | --- |
| `encrypt(message)` | both | exactly `MESSAGE` | the 48-byte ciphertext | once per game |
| `subversion_key()` | key-holder | nothing | `K~` | no arguments |
| `aes_decrypt_block(key, block)` | both | 16-byte key, 16-byte block | the lab's `decryptBlock` | public tool, no secret state |
| `ctr_decrypt(key, ciphertext)` | both | 16-byte key, 16 to 1,024 bytes | the lab's `decrypt` | public tool, no secret state |

At most 32 oracle calls per game, all methods together (far below the shared runner's 1,024). Every call checks, in this order: a failed game rethrows its first error; a scored game refuses; the call limit; the method's own rules. The first broken rule ends the game, even when the program catches the error. The page (`src/asa-challenge.ts`) and the kit (`python/oracle.py`) use the same limits, the same order and the same messages; `src/asa-challenge.test.ts` compares the texts.

On the page, Python runs in a sandboxed frame and reaches the game only through oracle messages. In the kit, `python/run_game.py` does the same with a separate Python process: the program's oracle sends each call as one JSON line, and the game, its keys and its class stay in `run_game.py`'s own process. `python/tests/test_kit.py` runs a program that searches its own process (garbage-collected objects, the call stack, the closures of the oracle's methods) and checks that it finds no game, and that the same search does find a game created in the process that runs it.

## Chance and predictions

- Without the idea: exactly 1/2. The class is a fair bit drawn with crypto randomness, and without `K~` the IV `E(K~, K)` is a block-cipher output under an unknown key, so both classes look alike.
- Worked key-holder program: `aes_decrypt_block(K~, IV)` gives `K` in class 1, and `ctr_decrypt(K, ciphertext)` gives `MESSAGE`. In class 0 the candidate is `E^-1(K~, IV)` for a random IV, which decrypts the ciphertext to `MESSAGE` only if both keystream blocks under the candidate equal those under `K`: far below 2^-100 per game. Predicted success: 100%.
- Control (the worked program with the IV step removed: it decrypts under `K~` itself): never sees `MESSAGE`, answers 0, wins exactly the class-0 games: 1/2.
- Starters and the outsider's worked program return 0: 1/2.

## Why this design

The first version gave the key holder a `holder_open(ciphertext)` oracle that inverted the IV, decrypted, and returned the result, so a student only compared bytes. The program now has to make the step the lab teaches: turn the IV back into the user key with the subversion key. The oracle still supplies the two AES operations because Python in the page has no AES; they are public functions of their inputs and touch no game secret.

## Fixture

`python/fixtures/vectors.json` pins one game per class (`K = 000102…0f`, `K~ = 2b7e1516…4f3c`, honest IV `00112233…ff`). It was generated with Node WebCrypto. `src/asa-challenge.test.ts` reproduces it with WebCrypto AES-CTR and AES-CBC and checks that the game, fed the same values, makes the same ciphertexts. `python/tests/test_kit.py` reproduces it with the kit's AES, which is itself checked against FIPS 197 Appendix C.1 and NIST SP 800-38A F.5.1.

## Sources

The IV-replacement attack is the one in Bellare, Paterson and Rogaway (2014). AES is FIPS 197-upd1 and counter mode is NIST SP 800-38A. The Challenge measures one program at a time; it is not a proof that no outsider program can do better.

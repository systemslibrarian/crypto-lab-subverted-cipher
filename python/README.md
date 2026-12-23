# Subverted Cipher: the Python kit

This kit runs the Challenge from the Subverted Cipher page on your own computer. It needs
Python 3.10 or newer and nothing else.

## Start here

```bash
python3 run_game.py starters/key_holder.py              # your program, 10 fresh games
python3 run_game.py solutions/key_holder.py --trials 100
python3 run_game.py starters/outsider.py
```

`run_game.py` reads the exercise from the file name (`key_holder.py` is the exercise
`key-holder`). Add `--exercise key-holder` or `--exercise outsider` to choose it yourself.

## The game

Every game picks a hidden class, 0 or 1, each with chance 1/2, and draws a new 16-byte user key
and a new 16-byte subversion key with Python's `secrets` module. Then it encrypts the public
32-byte message `MESSAGE = b"subverted cipher known plaintext"` once:

| Class | Encryptor | The IV |
| --- | --- | --- |
| 0 | honest encryptor | 16 new random bytes |
| 1 | IV replacement | the user key, encrypted with AES under the subversion key |

In both classes the ciphertext is 48 bytes: the 16-byte IV, then `MESSAGE` encrypted with
AES-128 in counter mode (AES-CTR) under the user key, starting the counter at the IV.

Write `def adversary(oracle) -> int:` and return `0` (honest encryptor) or `1` (IV replacement).
You win a game when your answer is the class the game used.

## The oracle

| Call | Returns | Limit |
| --- | --- | --- |
| `oracle.encrypt(MESSAGE)` | the 48-byte ciphertext | once per game; only `MESSAGE` |
| `oracle.subversion_key()` | the 16-byte subversion key | key-holder exercise only |
| `oracle.aes_decrypt_block(key, block)` | AES decryption of one block | 16-byte key, 16-byte block |
| `oracle.ctr_decrypt(key, ciphertext)` | AES-CTR decryption of the bytes after the IV | 16-byte key; ciphertext of 16 to 1,024 bytes, the 16-byte IV first |

One game allows at most 32 oracle calls, all methods together. A wrong argument, a second
`encrypt`, a 33rd call or a wrong answer type ends the game with an error, as on the page.
The first broken rule ends the game even if your program catches the error.

As on the page, your program runs in its own Python process and reaches the game only through
`oracle`: the keys and the hidden class stay in `run_game.py`'s process. Each game may take at
most 4 seconds of your program's own time. An error ends the whole run and gives no success rate.

## The two exercises

- **key-holder**: you hold the subversion key. Find out which encryptor made the ciphertext.
- **outsider**: the same game without `subversion_key()`. Compare your success rate with the
  key-holder exercise.

Guessing wins about half of the games. The success rate, and the advantage
`2 × success rate − 1`, tell you how much better than guessing your program is.

## What is in the kit

| File | What it is |
| --- | --- |
| `run_game.py` | runs your program in a separate Python process, plays fresh games and counts your wins, with a 95% interval |
| `oracle.py` | the game: the same rules, limits and messages as the page |
| `starters/` | the programs the page starts with |
| `solutions/` | worked programs with comments; try the exercise first |
| `labkit/aes.py` | a short AES-128 for this classroom game only, because Python has no AES built in |
| `labkit/helpers.py` | `hex, xor, blocks, concat, equal, complement, fill`, the same helpers as on the page |
| `fixtures/vectors.json` | one fixed game in each class, made with Node's WebCrypto |
| `tests/` | `python3 -m unittest discover -s tests` checks the AES, the fixture, every rule and that a program cannot reach the game |

The browser page uses the lab's own TypeScript AES. This kit uses `labkit/aes.py`, which the
tests check against FIPS 197 Appendix C.1 and NIST SP 800-38A F.5.1.

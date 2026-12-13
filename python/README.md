# Subverted Cipher Python kit

This dependency-free kit mirrors the browser Challenge contract with the independently generated AES fixture in `fixtures/vectors.json`. The browser is authoritative for production trials: it samples fresh AES user and subversion keys and a fresh honest IV per trial, then runs the lab’s vector-checked AES-CTR and IV-replacement code. The frozen kit makes the same two classifications repeatable without hand-rolling AES in Python.

Run the key-holder solution:

```bash
python3 run_game.py solutions/key_holder.py --scenario key-holder --trials 100
```

Run the outsider half-baseline control:

```bash
python3 run_game.py solutions/outsider_control.py --scenario outsider --trials 100
```

Write `def adversary(oracle) -> int:` returning `0` for honest CTR$ or `1` for IV replacement. In the key-holder scenario, `oracle.encrypt(MESSAGE)` may be called once and `oracle.holder_open(ciphertext)` may be called once on that exact issued ciphertext. In the outsider scenario only encryption is available. Invalid calls and failures are sticky.

The browser and native runner provide `hex`, `bytes`, `xor`, `blocks`, `concat`, `equal`, and `complement`. No key, hidden class, or random state is written to files or share links.

"""AES-128 for this classroom game only: one block in each direction, and counter mode.

Python's standard library has no AES, and the take-home game needs the same two
steps as the page: AES block decryption and AES-CTR. This is a short, slow,
textbook version of FIPS 197. Do not use it to protect anything.

tests/test_kit.py checks it against FIPS 197 Appendix C.1 (both directions) and
NIST SP 800-38A F.5.1 (counter mode, whose counter carries into the next byte).
"""

__all__ = ["encrypt_block", "decrypt_block", "ctr"]


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _mul(a, b):
    out = 0
    while b:
        if b & 1:
            out ^= a
        a, b = _xtime(a), b >> 1
    return out


def _make_sbox():
    # Powers of 3 walk every nonzero element of GF(2^8); they give each inverse.
    power, log, value = [0] * 255, [0] * 256, 1
    for exponent in range(255):
        power[exponent], log[value] = value, exponent
        value ^= _xtime(value)
    sbox = [0] * 256
    for x in range(256):
        inverse = power[(255 - log[x]) % 255] if x else 0
        s = inverse
        for shift in range(1, 5):
            s ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xFF
        sbox[x] = s ^ 0x63
    return sbox


SBOX = _make_sbox()
INV_SBOX = [0] * 256
for _x, _s in enumerate(SBOX):
    INV_SBOX[_s] = _x
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _round_keys(key):
    if not isinstance(key, bytes) or len(key) != 16:
        raise ValueError("an AES-128 key is 16 bytes")
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        word = list(words[i - 1])
        if i % 4 == 0:
            word = word[1:] + word[:1]
            word = [SBOX[b] for b in word]
            word[0] ^= _RCON[i // 4 - 1]
        words.append([a ^ b for a, b in zip(words[i - 4], word)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(11)]


def _add(state, round_key):
    return [a ^ b for a, b in zip(state, round_key)]


def _shift_rows(state, inverse=False):
    # The state is stored column by column: byte (row r, column c) is state[4c + r].
    step = -1 if inverse else 1
    return [state[4 * ((c + step * r) % 4) + r] for c in range(4) for r in range(4)]


def _mix_columns(state, inverse=False):
    factors = (14, 11, 13, 9) if inverse else (2, 3, 1, 1)
    out = []
    for c in range(4):
        column = state[4 * c:4 * c + 4]
        for r in range(4):
            value = 0
            for k in range(4):
                value ^= _mul(column[k], factors[(k - r) % 4])
            out.append(value)
    return out


def encrypt_block(key, block):
    """AES-128 encryption of one 16-byte block."""
    if not isinstance(block, bytes) or len(block) != 16:
        raise ValueError("an AES block is 16 bytes")
    keys = _round_keys(key)
    state = _add(list(block), keys[0])
    for round_number in range(1, 11):
        state = _shift_rows([SBOX[b] for b in state])
        if round_number < 10:
            state = _mix_columns(state)
        state = _add(state, keys[round_number])
    return bytes(state)


def decrypt_block(key, block):
    """AES-128 decryption of one 16-byte block: the inverse of encrypt_block."""
    if not isinstance(block, bytes) or len(block) != 16:
        raise ValueError("an AES block is 16 bytes")
    keys = _round_keys(key)
    state = _add(list(block), keys[10])
    for round_number in range(9, -1, -1):
        state = [INV_SBOX[b] for b in _shift_rows(state, inverse=True)]
        state = _add(state, keys[round_number])
        if round_number > 0:
            state = _mix_columns(state, inverse=True)
    return bytes(state)


def ctr(key, iv, data):
    """AES-CTR: XOR data with AES(key, iv), AES(key, iv + 1), ... (the counter is one 128-bit number)."""
    if not isinstance(iv, bytes) or len(iv) != 16:
        raise ValueError("the IV is 16 bytes")
    counter = int.from_bytes(iv, "big")
    out = bytearray()
    for start in range(0, len(data), 16):
        stream = encrypt_block(key, counter.to_bytes(16, "big"))
        out += bytes(a ^ b for a, b in zip(data[start:start + 16], stream))
        counter = (counter + 1) % (1 << 128)
    return bytes(out)

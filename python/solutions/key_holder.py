from labkit.helpers import equal

MESSAGE = b"subverted cipher known plaintext"

def adversary(oracle) -> int:
    ciphertext = oracle.encrypt(MESSAGE)
    opened = oracle.holder_open(ciphertext)
    return 1 if equal(opened, MESSAGE) else 0

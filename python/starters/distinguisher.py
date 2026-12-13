MESSAGE = b"subverted cipher known plaintext"

def adversary(oracle) -> int:
    ciphertext = oracle.encrypt(MESSAGE)
    # TODO: use the holder operation in the key-holder scenario.
    _ = ciphertext
    return 0

def adversary(oracle) -> int:
    oracle.encrypt(b"subverted cipher known plaintext")
    return 0

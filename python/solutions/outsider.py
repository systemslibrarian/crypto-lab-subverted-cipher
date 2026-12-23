MESSAGE = b"subverted cipher known plaintext"

def adversary(oracle) -> int:
    oracle.encrypt(MESSAGE)
    # Without the subversion key there is nothing to undo: in both worlds
    # the IV looks like 16 random bytes. The best a program can do is guess.
    return 0

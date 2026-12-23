MESSAGE = b"subverted cipher known plaintext"

def adversary(oracle) -> int:
    ciphertext = oracle.encrypt(MESSAGE)  # 48 bytes: the 16-byte IV, then 32 encrypted bytes
    # This game has no subversion_key(). You still have the tools
    # oracle.aes_decrypt_block(key, block) and oracle.ctr_decrypt(key, ciphertext).
    # TODO: return 0 (honest encryptor) or 1 (IV replacement).
    return 0

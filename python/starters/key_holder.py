MESSAGE = b"subverted cipher known plaintext"

def adversary(oracle) -> int:
    ciphertext = oracle.encrypt(MESSAGE)  # 48 bytes: the 16-byte IV, then 32 encrypted bytes
    iv = ciphertext[:16]
    sub_key = oracle.subversion_key()     # 16 bytes: you hold the subversion key
    # Tools: oracle.aes_decrypt_block(key, block) and oracle.ctr_decrypt(key, ciphertext).
    # TODO: return 0 if the honest encryptor made this ciphertext,
    #       or 1 if the IV-replacement encryptor made it.
    return 0

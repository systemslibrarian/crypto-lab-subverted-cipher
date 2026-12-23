MESSAGE = b"subverted cipher known plaintext"

def adversary(oracle) -> int:
    ciphertext = oracle.encrypt(MESSAGE)
    iv = ciphertext[:16]
    sub_key = oracle.subversion_key()
    # IV replacement made the IV as AES(sub_key, user_key).
    # Undo that AES step: in that world this gives back the user key.
    candidate = oracle.aes_decrypt_block(sub_key, iv)
    # Test the candidate on the message you know. Only the real user key
    # turns this ciphertext back into MESSAGE.
    opened = oracle.ctr_decrypt(candidate, ciphertext)
    return 1 if opened == MESSAGE else 0

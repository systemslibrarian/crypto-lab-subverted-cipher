/**
 * The Python programs the Challenge panel shows. The take-home kit carries the
 * same text in python/starters/ and python/solutions/; src/asa-challenge.test.ts
 * checks that both copies stay equal.
 */
export const HOLDER_STARTER = `MESSAGE = b"subverted cipher known plaintext"

def adversary(oracle) -> int:
    ciphertext = oracle.encrypt(MESSAGE)  # 48 bytes: the 16-byte IV, then 32 encrypted bytes
    iv = ciphertext[:16]
    sub_key = oracle.subversion_key()     # 16 bytes: you hold the subversion key
    # Tools: oracle.aes_decrypt_block(key, block) and oracle.ctr_decrypt(key, ciphertext).
    # TODO: return 0 if the honest encryptor made this ciphertext,
    #       or 1 if the IV-replacement encryptor made it.
    return 0
`;

export const HOLDER_SOLUTION = `MESSAGE = b"subverted cipher known plaintext"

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
`;

export const OUTSIDER_STARTER = `MESSAGE = b"subverted cipher known plaintext"

def adversary(oracle) -> int:
    ciphertext = oracle.encrypt(MESSAGE)  # 48 bytes: the 16-byte IV, then 32 encrypted bytes
    # This game has no subversion_key(). You still have the tools
    # oracle.aes_decrypt_block(key, block) and oracle.ctr_decrypt(key, ciphertext).
    # TODO: return 0 (honest encryptor) or 1 (IV replacement).
    return 0
`;

export const OUTSIDER_SOLUTION = `MESSAGE = b"subverted cipher known plaintext"

def adversary(oracle) -> int:
    oracle.encrypt(MESSAGE)
    # Without the subversion key there is nothing to undo: in both worlds
    # the IV looks like 16 random bytes. The best a program can do is guess.
    return 0
`;

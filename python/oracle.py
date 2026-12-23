"""The Subverted Cipher game on your own computer: the same rules as the Challenge on the page.

Every game draws a fresh hidden class (0 or 1), a fresh 16-byte user key and a fresh
16-byte subversion key with Python's `secrets` module. Then it encrypts the public
32-byte MESSAGE once:

    class 0, honest encryptor:  IV = 16 fresh random bytes
    class 1, IV replacement:    IV = AES(subversion key, user key)
    ciphertext = IV + AES-CTR(user key, IV, MESSAGE)        (48 bytes)

Your program receives `oracle`, which has only the public methods below. As on the
page, the first broken rule ends the game, even when your program catches the error.

    oracle.encrypt(MESSAGE)                  -> the 48-byte ciphertext (once per game)
    oracle.subversion_key()                  -> the 16-byte subversion key (key-holder only)
    oracle.aes_decrypt_block(key, block)     -> AES decryption of one 16-byte block
    oracle.ctr_decrypt(key, ciphertext)      -> AES-CTR decryption; the first 16 bytes are the IV

At most 32 oracle calls per game, all methods together.
"""

import secrets

from labkit import aes

EXERCISES = ("key-holder", "outsider")
MESSAGE = b"subverted cipher known plaintext"
CALL_LIMIT = 32
MAX_CTR_BYTES = 1024
CLASS_NAMES = ("honest encryptor", "IV replacement")

MESSAGES = {
    "closed": "This game is already closed.",
    "limit": "This game allows at most 32 oracle calls.",
    "message": "encrypt(message) accepts only the 32-byte public message MESSAGE.",
    "encrypt_once": "encrypt may be called only once per game.",
    "no_arguments": "subversion_key() takes no arguments.",
    "block": "aes_decrypt_block(key, block) needs a 16-byte key and a 16-byte block.",
    "ctr": "ctr_decrypt(key, ciphertext) needs a 16-byte key and a ciphertext of 16 to 1,024 bytes (the 16-byte IV first).",
    "answer": "Return the number 0 or 1.",
}


class GameError(Exception):
    """A broken rule. It ends the game."""


class Result:
    def __init__(self, won, title, detail):
        self.won, self.title, self.detail = won, title, detail

    def __repr__(self):
        return f"Result(won={self.won!r}, title={self.title!r}, detail={self.detail!r})"


def _argument(args):
    """One argument arrives as itself, several as a list, none as an empty list: as on the page."""
    return args[0] if len(args) == 1 else list(args)


def _pair(argument):
    if isinstance(argument, (list, tuple)) and len(argument) == 2 and all(type(item) is bytes for item in argument):
        return argument[0], argument[1]
    return None


class _Game:
    def __init__(self, scenario, bit, user_key, subversion_key, honest_iv):
        self._scenario = scenario
        self._bit = bit
        self._subversion_key = subversion_key
        iv = honest_iv if bit == 0 else aes.encrypt_block(subversion_key, user_key)
        self._ciphertext = iv + aes.ctr(user_key, iv, MESSAGE)
        self._calls = 0
        self._encrypt_calls = 0
        self._closed = False
        self._failure = None

    def _fail(self, text):
        if self._failure is None:
            self._failure = GameError(text)
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(MESSAGES["closed"])

    def _begin(self):
        """Every call: a closed or failed game refuses, then the call limit, then the method's own rules."""
        self._check_open()
        if self._calls >= CALL_LIMIT:
            self._fail(MESSAGES["limit"])
        self._calls += 1

    def encrypt(self, *args):
        """encrypt(MESSAGE): the 48-byte ciphertext, IV first. Once per game."""
        self._begin()
        message = _argument(args)
        if type(message) is not bytes or message != MESSAGE:
            self._fail(MESSAGES["message"])
        if self._encrypt_calls >= 1:
            self._fail(MESSAGES["encrypt_once"])
        self._encrypt_calls += 1
        return bytes(self._ciphertext)

    def aes_decrypt_block(self, *args):
        """aes_decrypt_block(key, block): AES-128 decryption of one 16-byte block."""
        self._begin()
        pair = _pair(_argument(args))
        if pair is None or len(pair[0]) != 16 or len(pair[1]) != 16:
            self._fail(MESSAGES["block"])
        return aes.decrypt_block(pair[0], pair[1])

    def ctr_decrypt(self, *args):
        """ctr_decrypt(key, ciphertext): AES-CTR decryption; the first 16 bytes are the IV."""
        self._begin()
        pair = _pair(_argument(args))
        if pair is None or len(pair[0]) != 16 or not 16 <= len(pair[1]) <= MAX_CTR_BYTES:
            self._fail(MESSAGES["ctr"])
        key, ciphertext = pair
        return aes.ctr(key, ciphertext[:16], ciphertext[16:])

    def finish(self, answer):
        """Score the answer: 0 for the honest encryptor, 1 for IV replacement."""
        self._check_open()
        if answer is True or answer is False:
            answer = int(answer)
        if type(answer) is not int or answer not in (0, 1):
            self._fail(MESSAGES["answer"])
        self._closed = True
        won = answer == self._bit
        return Result(
            won,
            "Right encryptor" if won else "Wrong encryptor",
            f"You answered {answer} ({CLASS_NAMES[answer]}). This game used {self._bit} ({CLASS_NAMES[self._bit]}).",
        )


class _KeyHolderGame(_Game):
    def subversion_key(self, *args):
        """subversion_key(): the 16-byte subversion key of this game."""
        self._begin()
        if _argument(args) not in ([], ()):
            self._fail(MESSAGES["no_arguments"])
        return bytes(self._subversion_key)


class _OutsiderGame(_Game):
    pass


def create_game(exercise="key-holder", *, bit=None, user_key=None, subversion_key=None, honest_iv=None):
    """A fresh game. The keyword arguments fix values for the kit's own tests."""
    if exercise not in EXERCISES:
        raise ValueError(f"Unknown exercise {exercise!r}. Choose one of: {', '.join(EXERCISES)}.")
    bit = secrets.randbits(1) if bit is None else bit
    user_key = secrets.token_bytes(16) if user_key is None else user_key
    subversion_key = secrets.token_bytes(16) if subversion_key is None else subversion_key
    if bit == 0 and honest_iv is None:
        honest_iv = secrets.token_bytes(16)
    kind = _KeyHolderGame if exercise == "key-holder" else _OutsiderGame
    return kind(exercise, bit, user_key, subversion_key, honest_iv)

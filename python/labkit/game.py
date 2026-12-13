"""Fixture-backed mirror of the Subverted Cipher Challenge game."""

import json
import secrets
from pathlib import Path

FIXTURE = json.loads((Path(__file__).parents[1] / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
MESSAGE = bytes.fromhex(FIXTURE["message_hex"])

class GameError(Exception):
    """A fail-closed game contract violation."""

class AsaGame:
    def __init__(self, scenario="key-holder", bit=None):
        if scenario not in ("key-holder", "outsider"):
            raise GameError("Unknown Challenge scenario.")
        self.scenario = scenario
        self.bit = secrets.randbits(1) if bit is None else bit
        if type(self.bit) is not int or self.bit not in (0, 1):
            raise GameError("The fixture bit must be 0 or 1.")
        prefix = "honest" if self.bit == 0 else "subverted"
        self.ciphertext = bytes.fromhex(FIXTURE[f"{prefix}_ciphertext_hex"])
        self.holder_plaintext = bytes.fromhex(FIXTURE[f"{prefix}_holder_plaintext_hex"])
        self.encrypt_calls = 0
        self.holder_calls = 0
        self.issued = False
        self.closed = False
        self.failure = None

    def _fail(self, error):
        if self.failure is None:
            self.failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self.failure

    def _open(self):
        if self.failure is not None:
            raise self.failure
        if self.closed:
            raise GameError("This game is already closed.")

    def encrypt(self, message):
        self._open()
        try:
            if type(message) is not bytes or message != MESSAGE:
                raise GameError("encrypt expects the exact public 32-byte message.")
            if self.encrypt_calls >= 1:
                raise GameError("encrypt may be called once.")
            self.encrypt_calls += 1
            self.issued = True
            return bytes(self.ciphertext)
        except Exception as error:
            self._fail(error)

    def holder_open(self, ciphertext):
        self._open()
        try:
            if self.scenario != "key-holder":
                raise GameError("holder_open is unavailable in the outsider scenario.")
            if not self.issued:
                raise GameError("Call encrypt before holder_open.")
            if type(ciphertext) is not bytes or ciphertext != self.ciphertext:
                raise GameError("holder_open expects the exact issued ciphertext.")
            if self.holder_calls >= 1:
                raise GameError("holder_open may be called once.")
            self.holder_calls += 1
            return bytes(self.holder_plaintext)
        except Exception as error:
            self._fail(error)

    def finish(self, answer):
        self._open()
        if answer is True or answer is False:
            answer = int(answer)
        if type(answer) is not int or answer not in (0, 1):
            self._fail(GameError("Return exactly integer 0 or 1."))
        self.closed = True
        return answer == self.bit

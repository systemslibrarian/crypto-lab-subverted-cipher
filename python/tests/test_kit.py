import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from labkit.game import AsaGame, FIXTURE, GameError, MESSAGE
from solutions.key_holder import adversary as holder

class KitTests(unittest.TestCase):
    def test_fixture_schema_and_widths(self):
        self.assertEqual(bytes.fromhex(FIXTURE["message_hex"]), MESSAGE)
        self.assertEqual(len(MESSAGE), 32)
        for name in ("honest_ciphertext_hex", "subverted_ciphertext_hex"):
            self.assertEqual(len(bytes.fromhex(FIXTURE[name])), 48)

    def test_holder_solution_is_exact_and_outsider_constant_is_half(self):
        known = sum(AsaGame("key-holder", bit).finish(holder(AsaGame("key-holder", bit))) for bit in (0, 1))
        constant = sum(AsaGame("outsider", bit).finish(0) for bit in (0, 1))
        self.assertEqual(known, 2)
        self.assertEqual(constant, 1)

    def test_query_contract_and_sticky_failures(self):
        changed = AsaGame("key-holder", 1)
        with self.assertRaisesRegex(GameError, "exact public"):
            changed.encrypt(b"different")
        with self.assertRaisesRegex(GameError, "exact public"):
            changed.encrypt(MESSAGE)
        before = AsaGame("key-holder", 1)
        with self.assertRaisesRegex(GameError, "Call encrypt before"):
            before.holder_open(before.ciphertext)
        outsider = AsaGame("outsider", 0)
        ciphertext = outsider.encrypt(MESSAGE)
        with self.assertRaisesRegex(GameError, "unavailable"):
            outsider.holder_open(ciphertext)

    def test_types_and_closed_state_fail_closed(self):
        self.assertTrue(AsaGame("key-holder", 1).finish(True))
        for answer in (-1, 2, "0", None):
            with self.assertRaisesRegex(GameError, "integer 0 or 1"):
                AsaGame("key-holder", 0).finish(answer)
        closed = AsaGame("key-holder", 0)
        closed.finish(0)
        with self.assertRaisesRegex(GameError, "already closed"):
            closed.encrypt(MESSAGE)

if __name__ == "__main__":
    unittest.main()

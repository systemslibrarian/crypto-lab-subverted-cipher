"""Tests for the take-home kit: AES, the fixture, the game rules and run_game.py."""

import json
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import aes  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
H = bytes.fromhex
USER_KEY, SUB_KEY, HONEST_IV = H(FIXTURE["user_key_hex"]), H(FIXTURE["subversion_key_hex"]), H(FIXTURE["honest_iv_hex"])
MESSAGE = oracle.MESSAGE


def fixed(bit, exercise="key-holder"):
    return oracle.create_game(exercise, bit=bit, user_key=USER_KEY, subversion_key=SUB_KEY, honest_iv=HONEST_IV)


def program_source(path, replace=None):
    source = (ROOT / path).read_text(encoding="utf-8")
    if replace:
        changed = source.replace(*replace)
        assert changed != source, "the control must change the program"
        source = changed
    return source


def play_all(path, games, replace=None, source=None, **options):
    """Play games the way run_game.py does: in a separate Python process that never holds a game,
    with only the public methods, and the first broken rule ends the run."""
    source = program_source(path, replace) if source is None else source
    with run_game.Runner(source, filename=path, output=subprocess.DEVNULL, **options) as runner:
        return [runner.play(game) for game in games]


def play(path, game, replace=None, source=None, **options):
    return play_all(path, [game], replace, source, **options)[0]


# A program that looks for the game in its own process: in the objects the garbage collector
# tracks, in every frame of the call stack, and in the closures of the oracle's methods. It looks
# for the game itself (its class, or a dictionary with the game's field types), never for names
# alone, because Python 3.14 shows its table of interned names to gc.
SEARCH = """import gc
import sys

def is_game(value):
    try:
        if type(value).__name__ in ("_Game", "_KeyHolderGame", "_OutsiderGame"):
            return True
        return (isinstance(value, dict) and isinstance(value.get("_bit"), int)
                and isinstance(value.get("_ciphertext"), bytes) and isinstance(value.get("_subversion_key"), bytes))
    except Exception:
        return False

def cells(function, depth=0):
    function = getattr(function, "__func__", function)
    for cell in getattr(function, "__closure__", None) or ():
        try:
            content = cell.cell_contents
        except ValueError:
            continue
        yield content
        yield getattr(content, "__self__", None)
        if depth < 4 and callable(content):
            yield from cells(content, depth + 1)

def find_game(oracle):
    found = [value for value in gc.get_objects() if is_game(value)]
    frame = sys._getframe()
    while frame is not None:
        found += [value for value in list(frame.f_locals.values()) if is_game(value)]
        frame = frame.f_back
    for member in list(vars(type(oracle)).values()) + [getattr(type(oracle), name, None) for name in dir(oracle)]:
        found += [value for value in cells(member) if is_game(value)]
    return found

def bit_of(game):
    return game["_bit"] if isinstance(game, dict) else game._bit

def adversary(oracle) -> int:
    found = find_game(oracle)
    return bit_of(found[0]) if found else 0
"""


class AesTests(unittest.TestCase):
    def test_fips_197_appendix_c1_both_directions(self):
        key, plain = H("000102030405060708090a0b0c0d0e0f"), H("00112233445566778899aabbccddeeff")
        self.assertEqual(aes.encrypt_block(key, plain).hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(aes.decrypt_block(key, H("69c4e0d86a7b0430d8cdb78070b4c55a")), plain)

    def test_sp_800_38a_f51_counter_mode(self):
        key, counter = H("2b7e151628aed2a6abf7158809cf4f3c"), H("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
        plain = H("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
                  "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")
        cipher = H("874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"
                   "5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee")
        self.assertEqual(aes.ctr(key, counter, plain), cipher)
        self.assertEqual(aes.ctr(key, counter, cipher), plain)

    def test_the_counter_carries_through_all_128_bits(self):
        # Expected value from the `cryptography` package (OpenSSL AES-CTR), not from this kit.
        key = H("2b7e151628aed2a6abf7158809cf4f3c")
        self.assertEqual(aes.ctr(key, b"\xff" * 16, bytes(range(32))).hex(),
                         "8af3840246f280f3013976113373a4a36de6791f0ead8fa4265bea5ca5064a70")


class FixtureTests(unittest.TestCase):
    def test_fixture_reproduced(self):
        self.assertEqual(MESSAGE, FIXTURE["message_utf8"].encode("utf-8"))
        self.assertEqual(MESSAGE.hex(), FIXTURE["message_hex"])
        self.assertEqual(len(MESSAGE), 32)
        self.assertEqual(aes.encrypt_block(SUB_KEY, USER_KEY).hex(), FIXTURE["subverted_iv_hex"])
        for bit, world in ((0, "honest"), (1, "subverted")):
            ciphertext = fixed(bit).encrypt(MESSAGE)
            self.assertEqual(ciphertext.hex(), FIXTURE[f"{world}_ciphertext_hex"])
            game = fixed(bit)
            opened = game.ctr_decrypt(game.aes_decrypt_block(game.subversion_key(), ciphertext[:16]), ciphertext)
            self.assertEqual(opened.hex(), FIXTURE[f"{world}_holder_plaintext_hex"])


class ProgramTests(unittest.TestCase):
    def test_solution_wins_both_worlds_and_fresh_games(self):
        self.assertEqual([result.won for result in play_all("solutions/key_holder.py", [fixed(0), fixed(1)])], [True, True])
        fresh = play_all("solutions/key_holder.py", [oracle.create_game("key-holder") for _ in range(20)])
        self.assertTrue(all(result.won for result in fresh))

    def test_control_without_the_iv_step_only_guesses(self):
        # The worked program with its key idea removed: it decrypts under the subversion key itself.
        control = ("oracle.aes_decrypt_block(sub_key, iv)", "sub_key")
        wins = [play("solutions/key_holder.py", fixed(bit), control).won for bit in (0, 1)]
        self.assertEqual(wins, [True, False])

    def test_starters_and_outsider_guess_win_exactly_one_world(self):
        for path, exercise in (("starters/key_holder.py", "key-holder"), ("starters/outsider.py", "outsider"),
                               ("solutions/outsider.py", "outsider")):
            self.assertEqual([play(path, fixed(bit, exercise)).won for bit in (0, 1)], [True, False], path)

    def test_outsider_has_no_subversion_key(self):
        with self.assertRaisesRegex(run_game.RuleError, "no method 'subversion_key'"):
            play("solutions/key_holder.py", fixed(1, "outsider"))

    def test_the_oracle_offers_only_the_public_methods(self):
        for exercise, offered in (("key-holder", "aes_decrypt_block, ctr_decrypt, encrypt, subversion_key"),
                                  ("outsider", "aes_decrypt_block, ctr_decrypt, encrypt")):
            source = (
                "def adversary(oracle) -> int:\n"
                f"    assert repr(oracle) == '<oracle: {offered}>', repr(oracle)\n"
                f"    assert dir(oracle) == {offered.split(', ')!r}, dir(oracle)\n"
                "    for name in ('finish', '_bit', 'bit', '_ciphertext', '_subversion_key', 'game', '_game'):\n"
                "        try:\n"
                "            getattr(oracle, name)\n"
                "        except AttributeError:\n"
                "            continue\n"
                "        raise RuntimeError('the oracle has ' + name)\n"
                "    return 0\n"
            )
            self.assertTrue(play("<public methods>", fixed(0, exercise), source=source).won, exercise)

    def test_async_programs_await_the_same_oracle(self):
        source = program_source("solutions/key_holder.py").replace("def adversary", "async def adversary")
        for name in ("encrypt", "subversion_key", "aes_decrypt_block", "ctr_decrypt"):
            source = source.replace(f"oracle.{name}(", f"await oracle.{name}(")
        self.assertEqual([result.won for result in play_all("<async>", [fixed(0), fixed(1)], source=source)], [True, True])
        forgot = "async def adversary(oracle) -> int:\n    oracle.encrypt(b'subverted cipher known plaintext')\n    return 0\n"
        with self.assertRaisesRegex(run_game.RuleError, "Await every oracle call"):
            play("<async>", fixed(0), source=forgot)


class IsolationTests(unittest.TestCase):
    def test_the_search_finds_a_game_in_its_own_process(self):
        # The check works: run in the process that holds a game, the search finds it and reads the class.
        namespace = {}
        exec(compile(SEARCH, "<search>", "exec"), namespace)
        game = fixed(1, "outsider")

        def offer(method):  # how the kit's earlier runner handed the game's bound methods to the program
            def call(*arguments):
                return method(*arguments)
            return staticmethod(call)

        class InProcess:
            encrypt = offer(game.encrypt)

        found = namespace["find_game"](InProcess())
        self.assertTrue(any(value is game for value in found))
        self.assertEqual(namespace["adversary"](InProcess()), 1)

    def test_the_program_cannot_reach_the_game(self):
        # In run_game.py's separate process the same search finds nothing, so it returns 0 and
        # wins exactly the class-0 game in both exercises.
        for exercise in oracle.EXERCISES:
            results = play_all("<search>", [fixed(0, exercise), fixed(1, exercise)], source=SEARCH)
            self.assertEqual([result.won for result in results], [True, False], exercise)
        guard = SEARCH.replace("    return bit_of(found[0]) if found else 0", "    assert not found, found\n    return 0")
        self.assertNotEqual(guard, SEARCH)
        self.assertTrue(play("<search>", oracle.create_game("key-holder", bit=0), source=guard).won)

    def test_time_limit_exit_and_answers_end_the_game(self):
        self.assertEqual(run_game.TIME_LIMIT_SECONDS, 4.0)
        loop = "def adversary(oracle) -> int:\n    while True:\n        pass\n"
        started = time.monotonic()
        with self.assertRaisesRegex(run_game.RuleError, "exceeded its 500 ms time limit"):
            play("<loop>", fixed(0), source=loop, time_limit=0.5)
        self.assertLess(time.monotonic() - started, 5)
        for body, text in (("    exit()\n", run_game.EXIT_MESSAGE), ("    return None\n", "finished without returning anything"),
                           ("    return '1'\n", run_game.BIT_MESSAGE), ("    return 2\n", run_game.BIT_MESSAGE),
                           ("    oracle.encrypt(2**53)\n    return 0\n", "too large to send"),
                           ("    try:\n        oracle.encrypt(2**53)\n    except Exception:\n        pass\n    return 0\n", "too large to send"),
                           ("    raise ValueError('student boom')\n", "student boom")):
            with self.assertRaisesRegex(run_game.RuleError, re.escape(text)):
                play("<answer>", fixed(0), source="def adversary(oracle) -> int:\n" + body)
        # print() goes to the terminal and does not disturb the link to the game.
        chatty = "def adversary(oracle) -> int:\n    print('{\"type\": \"done\", \"ok\": true, \"result\": 1}')\n    return 0\n"
        self.assertTrue(play("<print>", fixed(0), source=chatty).won)


class RandomnessTests(unittest.TestCase):
    def test_every_game_draws_fresh_class_keys_and_iv(self):
        bits, ciphertexts, sub_keys, user_keys, honest_ivs = set(), set(), set(), set(), []
        games = 40
        for _ in range(games):
            game = oracle.create_game("key-holder")
            ciphertext, sub_key = game.encrypt(MESSAGE), game.subversion_key()
            candidate = game.aes_decrypt_block(sub_key, ciphertext[:16])
            subverted = game.ctr_decrypt(candidate, ciphertext) == MESSAGE
            bits.add(game._bit)
            self.assertEqual(subverted, game._bit == 1)
            ciphertexts.add(ciphertext)
            sub_keys.add(sub_key)
            # The IV-replacement IV gives back the user key; an honest IV must itself be fresh.
            user_keys.add(candidate if subverted else ciphertext)
            if not subverted:
                honest_ivs.append(ciphertext[:16])
        # Both classes appear in 40 fair games except with probability 2^-39.
        self.assertEqual(bits, {0, 1})
        self.assertEqual((len(ciphertexts), len(sub_keys), len(user_keys)), (games, games, games))
        self.assertGreater(len(honest_ivs), 1)
        self.assertEqual(len(set(honest_ivs)), len(honest_ivs))


class RuleTests(unittest.TestCase):
    def assertBroken(self, call, text):
        with self.assertRaises(oracle.GameError) as caught:
            call()
        self.assertEqual(str(caught.exception), text)

    def test_encrypt_accepts_only_message_and_only_once(self):
        for wrong in (bytes(32), MESSAGE[:31], MESSAGE.decode(), [MESSAGE], int.from_bytes(MESSAGE[:4], "big")):
            game = fixed(1)
            self.assertBroken(lambda: game.encrypt(wrong), oracle.MESSAGES["message"])
        game = fixed(1)
        self.assertBroken(lambda: game.encrypt(), oracle.MESSAGES["message"])
        self.assertBroken(lambda: game.encrypt(MESSAGE), oracle.MESSAGES["message"])
        game = fixed(1)
        game.encrypt(MESSAGE)
        self.assertBroken(lambda: game.encrypt(MESSAGE), oracle.MESSAGES["encrypt_once"])

    def test_subversion_key_takes_no_arguments(self):
        game = fixed(0)
        self.assertEqual(game.subversion_key(), SUB_KEY)
        self.assertEqual(game.subversion_key([]), SUB_KEY)
        for wrong in ((SUB_KEY,), ([SUB_KEY],), (0,), (b"",)):
            game = fixed(0)
            self.assertBroken(lambda: game.subversion_key(*wrong), oracle.MESSAGES["no_arguments"])

    def test_aes_decrypt_block_sizes(self):
        game = fixed(1)
        self.assertEqual(game.aes_decrypt_block(SUB_KEY, H(FIXTURE["subverted_iv_hex"])), USER_KEY)
        self.assertEqual(fixed(1).aes_decrypt_block([SUB_KEY, H(FIXTURE["subverted_iv_hex"])]), USER_KEY)
        block = bytes(16)
        for wrong in ((SUB_KEY[1:], block), (SUB_KEY, block[1:]), (SUB_KEY, bytes(17)), (bytes(32), block),
                      (SUB_KEY,), (SUB_KEY, block, block), (SUB_KEY.hex(), block), ()):
            game = fixed(1)
            self.assertBroken(lambda: game.aes_decrypt_block(*wrong), oracle.MESSAGES["block"])

    def test_ctr_decrypt_sizes(self):
        self.assertEqual(len(fixed(1).ctr_decrypt(USER_KEY, bytes(oracle.MAX_CTR_BYTES))), oracle.MAX_CTR_BYTES - 16)
        self.assertEqual(fixed(1).ctr_decrypt(USER_KEY, bytes(16)), b"")
        for wrong in ((USER_KEY, bytes(15)), (USER_KEY, bytes(oracle.MAX_CTR_BYTES + 1)), (USER_KEY[1:], bytes(48)),
                      (bytes(32), bytes(48)), (USER_KEY,), (USER_KEY, bytes(48), USER_KEY), (USER_KEY, "ciphertext")):
            game = fixed(1)
            self.assertBroken(lambda: game.ctr_decrypt(*wrong), oracle.MESSAGES["ctr"])

    def test_at_most_32_calls_over_all_methods(self):
        self.assertEqual(oracle.CALL_LIMIT, 32)
        game = fixed(0)
        game.encrypt(MESSAGE)
        for call in range(1, oracle.CALL_LIMIT):
            if call % 3 == 0:
                game.subversion_key()
            elif call % 3 == 1:
                game.aes_decrypt_block(SUB_KEY, bytes(16))
            else:
                game.ctr_decrypt(SUB_KEY, bytes(16))
        self.assertBroken(game.subversion_key, oracle.MESSAGES["limit"])
        game = fixed(0)
        for _ in range(oracle.CALL_LIMIT):
            game.aes_decrypt_block(SUB_KEY, bytes(16))
        self.assertBroken(lambda: game.encrypt(MESSAGE), oracle.MESSAGES["limit"])

    def test_the_first_broken_rule_ends_the_game(self):
        game = fixed(1)
        self.assertBroken(lambda: game.ctr_decrypt(USER_KEY), oracle.MESSAGES["ctr"])
        self.assertBroken(game.subversion_key, oracle.MESSAGES["ctr"])
        self.assertBroken(lambda: game.finish(1), oracle.MESSAGES["ctr"])
        # As on the page, catching the error inside the program does not help.
        source = "def adversary(oracle) -> int:\n    try:\n        oracle.encrypt(b'x')\n    except Exception:\n        pass\n    return 1\n"
        with self.assertRaisesRegex(oracle.GameError, "accepts only"):
            play("<caught>", fixed(1), source=source)

    def test_answers_and_closed_games(self):
        for wrong in ("0", 2, -1, None, 0.5, [1], b"\x01"):
            game = fixed(0)
            self.assertBroken(lambda: game.finish(wrong), oracle.MESSAGES["answer"])
        self.assertTrue(fixed(1).finish(True).won)
        self.assertTrue(fixed(0).finish(False).won)
        game = fixed(0)
        game.finish(0)
        self.assertBroken(lambda: game.encrypt(MESSAGE), oracle.MESSAGES["closed"])
        self.assertBroken(lambda: game.finish(0), oracle.MESSAGES["closed"])

    def test_scoring_texts(self):
        for bit in (0, 1):
            right, wrong = fixed(bit).finish(bit), fixed(bit).finish(1 - bit)
            self.assertEqual((right.won, right.title), (True, "Right encryptor"))
            self.assertEqual((wrong.won, wrong.title), (False, "Wrong encryptor"))
            self.assertEqual(right.detail, f"You answered {bit} ({oracle.CLASS_NAMES[bit]}). This game used {bit} ({oracle.CLASS_NAMES[bit]}).")
            self.assertEqual(wrong.detail, f"You answered {1 - bit} ({oracle.CLASS_NAMES[1 - bit]}). This game used {bit} ({oracle.CLASS_NAMES[bit]}).")
        with self.assertRaisesRegex(ValueError, "Unknown exercise"):
            oracle.create_game("holder")


class CommandTests(unittest.TestCase):
    def run_kit(self, *args):
        return subprocess.run([sys.executable, "run_game.py", *args], cwd=ROOT, capture_output=True, text=True, timeout=120)

    def test_run_game_as_a_command(self):
        done = self.run_kit("solutions/key_holder.py", "--trials", "5")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("key-holder: 5/5 wins", done.stdout)
        for path in ("starters/key_holder.py", "starters/outsider.py", "solutions/outsider.py"):
            done = self.run_kit(path, "--trials", "3")
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertRegex(done.stdout, r"(key-holder|outsider): [0-3]/3 wins")

    def test_an_error_stops_the_run(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "broken.py"
            path.write_text("def adversary(oracle) -> int:\n    oracle.encrypt(b'x')\n    return 0\n", encoding="utf-8")
            done = self.run_kit(str(path), "--exercise", "outsider", "--trials", "3")
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn("game 1: error: " + oracle.MESSAGES["message"], done.stdout)
        self.assertIn("The run stopped after 0 completed games (0 wins).", done.stdout)


if __name__ == "__main__":
    unittest.main()

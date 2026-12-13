"""Public factory for the fixture-backed take-home oracle."""

from labkit.game import AsaGame

def create_game(scenario="key-holder", bit=None):
    return AsaGame(scenario, bit)

"""Helpers available to browser and take-home Challenge programs."""

__all__ = ["hex", "bytes", "xor", "blocks", "concat", "equal", "complement"]

def hex(value):
    return value.hex()

def bytes(value):
    return __builtins__["bytes"].fromhex(value)

def xor(left, right):
    if len(left) != len(right):
        raise ValueError("xor inputs must have equal length")
    return __builtins__["bytes"](a ^ b for a, b in zip(left, right))

def blocks(value, width=16):
    if type(width) is not int or width < 1:
        raise ValueError("block width must be positive")
    return [value[index:index + width] for index in range(0, len(value), width)]

def concat(*values):
    return b"".join(values)

def equal(left, right):
    return left == right

def complement(value):
    return __builtins__["bytes"](byte ^ 0xff for byte in value)

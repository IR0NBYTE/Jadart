"""A second module for the tests: imported inside functions and handed on as a value."""
from __future__ import annotations

BASE = 100
NAMES = ("x", "y", "z")


def twice(v):
    return v * 2


def cmp_imm(ops, k):
    return ops[0] == k

"""Disassembly baseline: the planted words themselves, stepped one instruction at a time."""
from ir import Dialect


class Disasm(Dialect):
    name = "disasm"
    asm = True
    callee = {"callee"}


DIALECT = Disasm()

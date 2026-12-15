"""Jadart's `export -t 3 --dart` spelling: the text that parses as Dart. It is read
through the reverse map, `jadart.dartspell.unspell`, so that it is scored by the one
parser the default text has, and a difference between the two rows is a fault of the
map."""
import core  # noqa: F401 (puts this checkout's framework on the path)
from jadart.dartspell import unspell
from .jadart import Jadart


class JadartDart(Jadart):
    name = "jadart_dart"

    def body_lines(self, text):
        return super().body_lines("\n".join(unspell(text.split("\n"))))


DIALECT = JadartDart()

"""The exception base every jadart failure derives from, and the errors more than one
layer raises.

It is a module of its own, and not part of `__init__.py`, because modules below the
package root in the import order raise these and would otherwise import upward to reach
them.

A caller can write

    except jadart.JadartError:

and catch everything this library raises on a file it cannot handle, without matching on
messages or listing class names.

An error that one module raises is defined in that module. The ones defined here are
raised from several.
"""
from __future__ import annotations


class JadartError(Exception):
    """Base for every error jadart raises on input it cannot handle.

    Catch this to mean "jadart could not process this file". Catch a subclass to
    distinguish why: `UnknownEpoch` for a Dart release with no registered grammar,
    `UnsupportedTarget` for a known release on an architecture that has none, `InputError`
    for something that is not a Flutter snapshot at all, `MissingDisassembler` when
    instruction-level work is asked for without capstone.

    A bug in this library is not raised as a subclass, so an `except JadartError` meant to
    skip a bad file does not hide it.
    """


class ContainerError(JadartError):
    """A malformed or unreadable ELF, Mach-O, APK or IPA.

    Defined here because elf.py and macho.py raise it as well as container.py, and should
    not have to import container.py for it. `jadart.ContainerError` and
    `jadart.container.ContainerError` are the same object.
    """


class InputError(JadartError):
    """The path is not something jadart can work with: not a Flutter app, no snapshot in
    it, or nothing there at all.

    Defined here because the snapshot layer raises it for "this file has no Dart snapshot"
    and cannot import export.py, the output layer, to do so.
    """


class MissingSymbol(ContainerError):
    """A named symbol is not in this container.

    A class of its own because absence is sometimes an answer: `parse_libapp` tries the vm
    and isolate symbols in turn and falls back to a magic scan when neither is present. It
    must not confuse that with a symbol that is present but points outside the file.
    """


class NotReadYet(InputError, ContainerError):
    """A kind of file jadart recognises from its first bytes and does not read yet.

    There are four, each recognised by the bytes docs/whats-coming.md gives for it: a
    module snapshot from the modular AOT compiler, an arm64e build, a Dart bytecode file
    and a Windows PE file. `what` is the short name of the kind ("module snapshot",
    "arm64e", "bytecode", "windows").

    It is an InputError, and a ContainerError too so that an `except ContainerError`
    written when two of the four were refused as one still skips them.
    """

    def __init__(self, what: str, said: str, plural: str):
        self.what = what
        super().__init__(f"this is {said}. Jadart does not read {plural} yet; see "
                         f"docs/whats-coming.md")

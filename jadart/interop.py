"""Hand what Jadart recovers to IDA, Ghidra, radare2 and Frida, on addresses they can use.

Every address is the exported symbol the isolate instructions image starts at, plus
Jadart's pc_offset. A disassembler shows that address, and at run time it is where the
export was loaded plus the same offset (InstrImage in disasm.py).

The generated scripts carry no absolute addresses. Each one resolves the anchor symbol
inside the tool, compares a few bytes of known code with what it expects, and applies
nothing if either fails. So a rebased database still lines up, and a script run against
the wrong build refuses.

Names are made safe per tool, because Dart names are not identifiers: they carry `@`, `:`,
`|`, `-`, `+`, and a stripped build's symbol table adds spaces. IDA refuses those unless
told otherwise, and radare2 runs a shell for `|` and writes a file for `>` when a name
reaches its command line unquoted. So those two get a name reduced to `[A-Za-z0-9_]` after
a prefix. Ghidra rejects only whitespace and control characters, so its names keep the
punctuation. Every name carries the virtual address, which keeps it unique where Dart
repeats one. The Dart name, escaped and cut, is in the comment, and travels as base64.

The Frida output only observes: it logs what a function is called with and what it
returns, and changes nothing.
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass

from .errors import InputError
from .fill import NAME_CUT, visible  # hooks imports visible from here too

#: Raised whenever a field of the `symbols` JSON changes meaning or goes away.
FORMAT_VERSION = 1

FORMATS = ("json", "ida", "ghidra", "r2")


@dataclass
class CodeSymbol:
    """One code range, with its addresses and where its name came from."""
    pc_offset: int              # into the isolate instructions image, as everywhere in Jadart
    size: int
    va: int                     # anchor value + pc_offset: what a disassembler shows
    file_offset: int
    entry_offset: int | None    # bytes from va to the entry calls land on; None = no entry
    name: str                   # "" when the snapshot and the symbol table have none
    origin: str                 # snapshot | shared | symtab | signature | anonymous
    owner: str                  # the class the code belongs to, when the snapshot says
    library: str
    kind: str                   # the Function kind (RegularFunction, ClosureFunction, ...)
    static: bool | None         # None when the static bit could not be calibrated
    #: Why `entry_offset` is None, when the reason is this binary. Empty with a None entry
    #: means AOT_ENTRY_OFFSET has no offset for the architecture, which is a limit of
    #: Jadart. The two are reported in different words.
    entry_error: str = ""
    #: `Class.name` of each Function this body is the code of, when it is the code of
    #: several (disasm.shared_bodies). `owner`, `library`, `kind` and `static` then say
    #: only what all of them agree on.
    shared_by: tuple = ()
    #: The name a reader gave the function, with its mark, and what they wrote of it
    #: (notes.py). `name` stays what the binary says.
    given: str = ""
    note: str = ""

    @property
    def entry_va(self) -> int | None:
        return None if self.entry_offset is None else self.va + self.entry_offset

    @property
    def qualified(self) -> str:
        if not self.name:
            return ""
        # A top-level function's owner is its library's unnamed scope class, so it has none.
        return f"{self.owner}.{self.name}" if self.owner else self.name

    def as_json(self) -> dict:
        """The symbol as JSON, names as written. `name`, `owner` and `library` are each
        cut at NAME_CUT characters, and `qualified` is the cut owner and name joined.
        `cut`, present only when something was cut, gives the full length of each such
        field.

        A class name is repeated in every function of the class and a library url in
        every function of the library, so one long name printed whole would multiply
        the size of the document (#94)."""
        cut = {}

        def part(field, text):
            if len(text) <= NAME_CUT:
                return text
            cut[field] = len(text)
            return text[:NAME_CUT]

        name, owner = part("name", self.name), part("owner", self.owner)
        out = {"pc_offset": self.pc_offset, "va": self.va,
               "file_offset": self.file_offset, "size": self.size,
               "entry_va": self.entry_va, "entry_error": self.entry_error, "name": name,
               "qualified": f"{owner}.{name}" if name and owner else name,
               "origin": self.origin, "owner": owner,
               "library": part("library", self.library), "kind": self.kind,
               "static": self.static}
        if self.name and ("name" in cut or (self.owner and "owner" in cut)):
            cut["qualified"] = len(self.name) + (len(self.owner) + 1 if self.owner else 0)
        if self.shared_by:
            out["shared_by"] = [n[:NAME_CUT] for n in self.shared_by]
        if self.given:
            out["given"] = self.given
        if self.note:
            out["note"] = self.note
        if cut:
            out["cut"] = cut
        return out


def code_symbols(image, fr, hdr, sigs: str | None = None, notes: list | None = None) -> list:
    """Every code range as a CodeSymbol, sorted by address. Raises InputError when the
    binary has no anchor symbol, or when every range starts outside the instructions
    image.

    Names and origins are those of `jadart functions`. Libraries can differ: this reaches
    the class through the Code object's owner and through PatchClass, so patched library
    code keeps its class, and a range `functions` leaves without a library can have one
    here.

    A range that starts outside the image is dropped, so the list can be shorter than
    `image.all_ranges`. How many were dropped is appended to `notes` when one is
    passed."""
    if image.anchor_va is None:
        raise InputError(
            f"this binary has no {image.anchor_symbol} symbol, so there is no anchor to "
            f"give addresses against")
    from .disasm import function_name_by_pc, shared_bodies, shared_names
    from .program import build_program, static_bit, _FUNCTION_KINDS
    from .signatures import MARK

    # As written: each is escaped where it is printed.
    names = function_name_by_pc(image, fr, raw=True)
    from .identifiers import FRESH
    snapshot_pcs, recovered_pcs = set(), set()
    for ref, name_ref, _ow, _kt in fr.functions:
        cr = image.code_ranges.get(ref)
        if cr is not None and fr.strings.get(name_ref, ""):
            # A name the identifier dictionary gave is not one the snapshot states.
            (recovered_pcs if name_ref >= FRESH else snapshot_pcs).add(cr.pc_offset)
    symtab = dict(image.symbol_names or {})
    matched = {}
    if sigs:
        from .signatures import library_for, match
        matched = match(image, fr, library_for(fr, sigs))

    prog = build_program(fr, hdr, raw=True)
    by_ref = {k.ref: k for k in prog.classes}
    func = {ref: (ow, kt) for ref, _nr, ow, kt in fr.functions}
    sbit = static_bit(fr)

    def klass(ref):
        return by_ref.get(ref) or by_ref.get(fr.patch_class.get(ref, -1))

    shared = shared_bodies(image, fr)

    def agreed(pc, what):
        """`what(owner, kind tag)` of the Functions that share the body at `pc`, where
        it is one value for all of them, else None."""
        got = [what(*func[ref]) for ref in shared[pc]]
        return got[0] if all(g is got[0] or g == got[0] for g in got) else None

    out = []
    dropped = 0
    for cr in image.all_ranges:
        pc = cr.pc_offset
        nm = names.get(pc, "")
        if nm and pc in shared and pc not in shared.named:
            origin = "shared"
        elif nm and pc in snapshot_pcs:
            origin = "snapshot"
        elif nm and pc in recovered_pcs:
            origin = "identifier"
        elif nm and pc in symtab:
            origin = "symtab"
        elif pc in matched:
            nm, origin = matched[pc].name + MARK, "signature"
        else:
            origin = "snapshot" if nm else "anonymous"
        owner = library = kind = ""
        static = None
        if pc in shared:
            # Only what every function of the body says is said of the body.
            k = agreed(pc, lambda ow, kt: klass(ow))
            if k is not None:
                owner = k.name
            library = agreed(pc, lambda ow, kt: getattr(klass(ow), "library", "")) or ""
            idx = agreed(pc, lambda ow, kt: kt & 0x1F)
            if idx is not None and idx < len(_FUNCTION_KINDS):
                kind = _FUNCTION_KINDS[idx]
            static = shared.static.get(pc)
        elif cr.owner_ref in func:
            ow, kt = func[cr.owner_ref]
            k = klass(ow)
            if k is not None:
                owner, library = k.name, k.library
            idx = kt & 0x1F
            kind = _FUNCTION_KINDS[idx] if idx < len(_FUNCTION_KINDS) else ""
            static = bool((kt >> sbit) & 1) if sbit is not None else None
        elif cr.owner_ref in by_ref:
            # The Code object belongs to a class and not to a function. What the code does
            # is not named here.
            k = by_ref[cr.owner_ref]
            owner, library = k.name, k.library
        # Absent means no monomorphic entry. For a range with a Code object that is the
        # payload_info bit. For a range without one (an obfuscated build discards most
        # Code objects) it rests on DiscardCodeObjects keeping the Code of everything in
        # functions_called_dynamically_. That has been checked on obfuscated arm64 only,
        # not on arm32 or iOS.
        entry = (image.entry_offsets or {}).get(pc, 0)
        # A range that starts outside the image has no address in this binary. Giving it
        # one would put a name, and an r2 or IDA command, on an address the image does not
        # cover.
        if not 0 <= pc < len(image.text):
            dropped += 1
            continue
        # Sizes come from the snapshot, and a crafted one can run past the end of the
        # image. It is cut there, so that no tool is told to read or name bytes outside
        # the image.
        size = min(cr.size, len(image.text) - pc)
        # The entry offset comes from the snapshot as well and can be impossible. The
        # message then names the numbers that make it so, unlike the one for an
        # architecture with no known offset.
        entry_error = ""
        if entry:
            if entry >= size:
                entry_error = (f"the snapshot puts its entry 0x{entry:x} into a range of "
                               f"{size} bytes, so the entry is outside its own code")
            elif pc + entry >= len(image.text):
                entry_error = (f"the snapshot puts its entry at 0x{pc + entry:x}, past the "
                               f"end of the {len(image.text)}-byte instructions image")
            if entry_error:
                entry = None
        out.append(CodeSymbol(pc_offset=pc, size=size, va=image.anchor_va + pc,
                              file_offset=image.anchor_file_offset + pc, entry_offset=entry,
                              name=nm, origin=origin, owner=owner, library=library,
                              kind=kind, static=static, entry_error=entry_error,
                              shared_by=tuple(shared_names(image, fr, pc, raw=True))))
    if dropped and not out:
        raise InputError(
            f"all {dropped} code ranges this snapshot declares start outside the "
            f"{len(image.text)}-byte instructions image that "
            f"{image.anchor_symbol} covers, so none of them has an address in this "
            f"binary")
    if dropped and notes is not None:
        notes.append(f"{dropped} of {dropped + len(out)} code ranges start outside the "
                     f"instructions image and are not listed")
    out.sort(key=lambda s: s.pc_offset)
    return out


def binary_info(image, hdr, label: str) -> dict:
    """What a consumer needs to compute its own addresses."""
    return {
        "file": label,
        "container": image.container,
        "arch": hdr.arch.name if hdr.arch is not None else "",
        "dart": hdr.epoch.dart if hdr.epoch is not None else "",
        "epoch": hdr.epoch.name if hdr.epoch is not None else "",
        "version_hash": hdr.version_hash,
        "anchor": {"symbol": image.anchor_symbol, "va": image.anchor_va,
                   "file_offset": image.anchor_file_offset, "size": len(image.text)},
        # dlsym on Apple prepends the underscore itself, so the runtime name drops it
        "runtime_symbol": (image.anchor_symbol[1:] if image.container == "macho"
                           else image.anchor_symbol),
    }


def symbols_document(image, hdr, syms: list, label: str, version: str) -> dict:
    return {
        "ok": True,
        "format": "jadart-symbols",
        "format_version": FORMAT_VERSION,
        "jadart": version,
        "binary": binary_info(image, hdr, label),
        "address_rule": ("va = anchor.va + pc_offset; file_offset = anchor.file_offset + "
                         "pc_offset; at run time, the address of runtime_symbol + pc_offset. "
                         "entry_va is where calls land when it differs from va."),
        "count": len(syms),
        "named": sum(1 for s in syms if s.name),
        "functions": [s.as_json() for s in syms],
    }


# ---------------------------------------------------------------------------
# Names and embedded data
# ---------------------------------------------------------------------------

_UNSAFE = re.compile(r"[^A-Za-z0-9_]+")
_PRINTABLE_ONLY = re.compile(r"[^\x20-\x7e]")


def _shown(text: str) -> str:
    """A name from the binary as a comment, a Ghidra symbol or a message shows it:
    escaped, and cut at NAME_CUT. Whoever built the binary chose the length, so without
    the cut one name could make a script any size (#94)."""
    return visible(text, limit=NAME_CUT)


def _shown_name(sym: CodeSymbol) -> str:
    """`sym`'s qualified name as _shown() prints it, with the MARK of a `--sigs` name
    kept after the cut: it is the only sign on the line that the name was inferred
    (#94)."""
    from .signatures import MARK
    q = sym.qualified or sym.name
    if sym.origin == "signature" and q.endswith(MARK):
        return _shown(q[:-len(MARK)]) + MARK
    return _shown(q)


def called(sym: CodeSymbol) -> str:
    """What a listing or a message calls `sym`: the name a reader gave it, with the
    binary's behind it, or the binary's alone. "" where there is neither."""
    own = _shown_name(sym)
    return f"{sym.given} ({own})" if sym.given and own else sym.given or own


def safe_name(sym: CodeSymbol, prefix: str) -> str:
    """`prefix` + the name reduced to [A-Za-z0-9_] + the virtual address.

    The address makes it unique. The prefix keeps it off IDA's dummy prefixes (sub_,
    loc_) and off a leading digit. A name a reader gave has the prefix `given`, since
    the mark it ends in is no character of such a name."""
    if sym.given:
        return f"given{prefix[-1]}{_UNSAFE.sub('', sym.given)}_{sym.va:x}"
    core = _UNSAFE.sub("_", sym.qualified or sym.name).strip("_")[:180] or "anon"
    return f"{prefix}{core}_{sym.va:x}"


def entry_label(sym: CodeSymbol, prefix: str, sep: str = "_") -> str:
    """The label for the entry inside a range with a monomorphic entry. An anonymous
    range gets its address in the label too, since a tool would refuse the second of
    two equal labels."""
    if sym.name or sym.given:
        return f"{safe_name(sym, prefix)}{sep}entry"
    return f"{prefix}anon_{sym.va:x}{sep}entry"


def _comment(sym: CodeSymbol) -> str:
    parts = [f"given by a reader: {sym.given}"] if sym.given else []
    if sym.note:
        parts += [f"^ {visible(ln, backslash=False)}" for ln in sym.note.split("\n")]
    if not sym.name:
        return "\n".join(parts)
    parts.append(f"Dart: {_shown_name(sym)}")
    if sym.library:
        parts.append(f"library: {_shown(sym.library)}")
    if sym.shared_by:
        names = list(dict.fromkeys(sym.shared_by))
        parts.append(f"one body of {len(sym.shared_by)} functions: "
                     + ", ".join(_shown(n) for n in names[:6])
                     + (", ..." if len(names) > 6 else ""))
    parts.append(f"name from: {sym.origin}")
    if sym.kind:
        parts.append(f"kind: {sym.kind}")
    if sym.entry_offset:
        parts.append(f"calls enter at +0x{sym.entry_offset:x}; the range starts on the "
                     f"monomorphic miss handler")
    return "\n".join(parts)


def _blob(obj) -> str:
    """JSON as base64. A name from a hostile binary can hold a quote, a backslash or a
    newline, and inside base64 none of them can end the string literal that carries it."""
    raw = json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return base64.b64encode(raw).decode("ascii")


def _checks(image, syms: list, n: int = 3) -> list:
    """Up to `n` ranges whose first bytes a script compares before applying anything.

    A pick needs 8 readable bytes inside the image: sizes come from the snapshot, and a
    short slice would weaken the check. Raises InputError when no range qualifies,
    since the script would then check nothing."""
    ok = [s for s in syms
          if s.size >= 8 and s.pc_offset >= 0 and s.pc_offset + 8 <= len(image.text)]
    pool = [s for s in ok if s.name] or ok
    if not pool:
        raise InputError(
            "no code range in this binary has 8 bytes inside the instructions image, so "
            "a generated script would have nothing to check the binary against")
    picks = sorted({0, len(pool) // 2, len(pool) - 1})[:n]
    return [{"off": pool[i].pc_offset,
             "hex": image.text[pool[i].pc_offset:pool[i].pc_offset + 8].hex()}
            for i in picks]


def _header(tool: str, info: dict, count: int, named: int, version: str) -> list:
    """Comment lines for the top of a script. The label can hold an archive member
    name, which the APK's author chose, and a line break in it would end the comment
    and run the rest as a command. So everything outside printable ASCII becomes `?`."""
    lines = [
        f"Jadart {version} symbols for {tool}: {named} named of {count} code ranges.",
        f"Binary: {info['file']}, Dart {info['dart']} ({info['epoch']}), "
        f"{info['arch']} {info['container']}.",
        f"Every offset is relative to {info['anchor']['symbol']}, so a rebased load still "
        f"lines up; the script checks known code bytes first and applies nothing on a "
        f"mismatch.",
    ]
    return [_PRINTABLE_ONLY.sub("?", line) for line in lines]


# ---------------------------------------------------------------------------
# radare2
# ---------------------------------------------------------------------------

def render_r2(image, hdr, syms: list, label: str, version: str) -> str:
    """A radare2 script: `r2 -i jadart.r2 libapp.so`, or `. jadart.r2` inside a session.

    The anchor is a flag: obj.* on ELF, where the symbol is an OBJECT, and sym.* on
    Mach-O. `?=` and `?==` set $? and `??` runs a command when it is nonzero. `?e`
    resets $?, so each test is computed again before the `q!!` that stops the script.
    Every name on a command line is the reduced one, and the readable Dart name goes in
    as a base64 comment."""
    info = binary_info(image, hdr, label)
    flag = ("sym." if image.container == "macho" else "obj.") + image.anchor_symbol
    named = [s for s in syms if s.name or s.given]
    lines = [f"# {h}" for h in _header("radare2", info, len(syms), len(named), version)]
    # radare2 has to open the shared object itself, never the apk, ipa or directory it
    # came from: `r2 -i script app.apk` would analyse the zip. A label that is not a
    # shared object is printed as libapp.so.
    member = info["file"].split("!")[-1].split("/")[-1]
    if not member.lower().endswith((".so", ".dylib")):
        member = "libapp.so"
    lines.append(f"# Run: r2 -i <this file> {_PRINTABLE_ONLY.sub('?', member)}")
    lines += [f"?= {flag}",
              f"?! ?e jadart: {flag} not found, nothing applied",
              f"?= {flag}",
              "?! q!!"]
    if image.container == "elf":
        size = len(image.text)
        lines += [f"?= `fl @ {flag}` - {size}",
                  f"?? ?e jadart: {flag} is not {size} bytes, wrong binary, nothing applied",
                  f"?= `fl @ {flag}` - {size}",
                  "?? q!!"]
    # The bytes are compared as p8 text. A [4:addr] read in an expression can return the
    # value of an earlier read (radare2 6.0.9), which would refuse a correct binary.
    # The bytes read come last on the line: radare2 5.5.0, the one in Ubuntu 24.04,
    # leaves a space after a substitution that more text follows, and then no binary
    # compares equal.
    for c in _checks(image, syms):
        where = f"{flag}+0x{c['off']:x}"
        test = f"?== {c['hex']} `p8 {len(c['hex']) // 2} @ {where}`"
        lines += [test,
                  f"?? ?e jadart: code bytes at {where} differ, wrong binary, nothing applied",
                  test,
                  "?? q!!"]
    # Each range is analysed inside its own bounds. Unbounded, af follows calls and runs
    # past a range that ends in a call to a stub that does not return. Functions an
    # earlier analysis (aaa) left in the instructions are removed first, since af does not
    # start inside one and they cross the range bounds. This also makes it harmless to run
    # the script twice.
    lo, hi = f"`?v {flag}-1`", f"`?v {flag}+{len(image.text)}`"
    lines += [f"af- @@c:afl,addr/gt/{lo},addr/lt/{hi},addr/cols,:quiet",
              "fs+jadart", "e anal.limits=true"]
    for s in syms:
        where = f"{flag}+0x{s.pc_offset:x}"
        lines += [f"e anal.from={where}",
                  f"e anal.to={where}+{s.size}"]
        if s.name or s.given:
            nm = safe_name(s, "dart.")
            lines.append(f"f {nm} {s.size} @ {where}")
            lines.append(f"af {nm} @ {where}")
        else:
            lines.append(f"af @ {where}")
        if s.name or s.given or s.note:
            text = base64.b64encode(_comment(s).encode("utf-8")).decode("ascii")
            lines.append(f"CCu base64:{text} @ {where}")
        if s.entry_offset:
            entry = f"{flag}+0x{s.pc_offset + s.entry_offset:x}"
            lines.append(f"f {entry_label(s, 'dart.', '.')} 1 @ {entry}")
            if s.entry_offset < s.size:
                lines += _r2_whole_range(where, entry, s.size - s.entry_offset)
                if s.name or s.given:
                    # af left the flag as long as the function it made.
                    lines.append(f"f {safe_name(s, 'dart.')} {s.size} @ {where}")
    lines.append("e anal.limits=false")
    lines.append("fs-")
    lines.append(f"?e jadart: named {len(named)} functions, defined {len(syms)} ranges")
    return "\n".join(lines) + "\n"


def _r2_whole_range(where: str, entry: str, body: int) -> list:
    """The lines that make the function at `where` hold all of a range whose normal
    entry is `entry`, `body` bytes before its end.

    Such a range starts with the jump to the monomorphic miss handler, then the class
    check that branches back to it, then the entry. `af` follows the code from the
    start and stops at that jump: radare2 5.5.0, and 6.0.8 on x86_64, leave a function
    of the jump alone, 7 or 8 bytes, with the name on it and the body outside any
    function. The function is the range, as in the Ghidra and IDA scripts: it starts
    where the range starts, the name is there, and the entry is a flag inside it.

    `$FE` is where the function ends. Where `af` stopped before the entry, the check
    is added as one block and the body as another; `?-` runs a command when the last
    `?=` was negative. Where `af` reached the body (6.0.8 on arm64), nothing is added
    and its own blocks stay."""
    start = f"`?v {where}`"
    return [f"?= $FE-({entry}) @ {where}",
            f"?- afb+ {start} `?v $FE @ {where}` `?v {entry}-$FE @ {where}` {start} "
            f"`?v {entry}`",
            f"?= $FE-({entry})-1 @ {where}",
            f"?- afb+ {start} `?v {entry}` {body}"]


# ---------------------------------------------------------------------------
# Ghidra
# ---------------------------------------------------------------------------

_GHIDRA = '''# -*- coding: utf-8 -*-
# {header}
# Ghidra 12 runs Python only when started through pyghidraRun (the GUI, or -H for headless):
#   pyghidraRun -H <project dir> <project name> -import <binary> -postScript <this file>
# Ghidra 11 and older run it as Jython from the Script Manager or analyzeHeadless.
import base64
import json

from ghidra.program.model.symbol import SourceType
from ghidra.program.model.address import AddressSet
from ghidra.program.model.data import Undefined
from ghidra.app.cmd.function import CreateFunctionCmd
from java.lang import Throwable

DATA = json.loads(base64.b64decode("{blob}").decode("ascii"))
ANCHOR = DATA["anchor"]


def hexbytes(addr, n):
    return "".join("%02x" % (b & 0xff) for b in getBytes(addr, n))


def clean(name):
    # Ghidra rejects only whitespace and control characters in a name
    return "".join(c if ord(c) > 0x20 else "_" for c in name)[:1900] or "anon"


def find_anchor():
    anchors = getSymbols(ANCHOR, None)
    if len(anchors) != 1:
        return None, "expected one %s symbol, found %d" % (ANCHOR, len(anchors))
    base = anchors[0].getAddress()
    for c in DATA["checks"]:
        got = hexbytes(base.add(c["off"]), len(c["hex"]) // 2)
        if got != c["hex"]:
            return None, "bytes at %s+0x%x are %s, expected %s: wrong binary" % (
                ANCHOR, c["off"], got, c["hex"])
    return base, None


def apply(base):
    # The ELF loader types a sized OBJECT symbol as one undefined1[N] array, and inside
    # it disassemble() and createFunction() quietly do nothing. Clear it once.
    covering = getDataContaining(base)
    if covering is not None and Undefined.isUndefinedArray(covering.getDataType()):
        clearListing(covering.getAddress(), covering.getMaxAddress())
    done = labels = failed = 0
    for s in DATA["syms"]:
        ea = base.add(s["off"])
        name = clean(s["name"]) if s["name"] else None
        try:
            if getInstructionAt(ea) is None:
                disassemble(ea)
            fn = getFunctionAt(ea)
            if fn is None:
                body = AddressSet(ea, ea.add(max(s["size"], 1) - 1))
                CreateFunctionCmd(name, ea, body, SourceType.USER_DEFINED).applyTo(currentProgram, monitor)
                fn = getFunctionAt(ea)
            if fn is not None:
                if name:
                    fn.setName(name, SourceType.USER_DEFINED)
                done += 1
            elif name:
                createLabel(ea, name, True, SourceType.USER_DEFINED)
                labels += 1
            if s.get("cmt"):
                setPlateComment(ea, s["cmt"])
            if s.get("entry"):
                createLabel(base.add(s["off"] + s["entry"]), clean(s["entry_name"]), False,
                            SourceType.USER_DEFINED)
        except (Exception, Throwable) as e:  # Jython does not route Java exceptions to Exception
            failed += 1
            printerr("jadart: %s at %s: %s" % (name, ea, e))
    println("jadart: anchor %s, functions=%d labels=%d failed=%d" % (base, done, labels, failed))


BASE, ERROR = find_anchor()
if ERROR:
    printerr("jadart: " + ERROR + ", nothing applied")
else:
    apply(BASE)
'''


def ghidra_name(sym: CodeSymbol) -> str:
    """The name given to Ghidra. It keeps the punctuation the reduced names lose, and the
    address is appended to make it unique.

    Without the address the Symbol Tree could not tell apart the many ranges that share
    a name, and a crafted name could be made identical to a real one. The plate comment
    has the name without it."""
    name = sym.given or _shown_name(sym)
    return f"{name}_{sym.va:x}" if name else f"anon_{sym.va:x}"


def ghidra_entry(sym: CodeSymbol) -> str:
    return ghidra_name(sym) + "_entry"


def render_ghidra(image, hdr, syms: list, label: str, version: str) -> str:
    info = binary_info(image, hdr, label)
    named = sum(1 for s in syms if s.name or s.given)
    data = {"anchor": image.anchor_symbol, "checks": _checks(image, syms),
            "syms": [{"off": s.pc_offset, "size": s.size,
                      "name": ghidra_name(s) if s.name or s.given else "",
                      "cmt": _comment(s), "entry": s.entry_offset or 0,
                      "entry_name": ghidra_entry(s) if s.entry_offset else ""}
                     for s in syms]}
    header = " ".join(_header("Ghidra", info, len(syms), named, version))
    return _GHIDRA.replace("{blob}", _blob(data)).replace("{header}", header)


# ---------------------------------------------------------------------------
# IDA
# ---------------------------------------------------------------------------

_IDA = '''# -*- coding: utf-8 -*-
# {header}
# IDA Pro 7.x to 9.x. GUI: File > Script file. Batch: idat -A -S"<this file> --exit" <binary>
# Not run against IDA itself: no IDA licence was available where this was built, so this
# script was checked against a model of ida_funcs/ida_name/ida_bytes that enforces IDA's
# rules (no overlapping functions, get_func containment, get_next_func ordering) over the
# real file bytes. The radare2 and Ghidra scripts were run against those tools for real.
# Uses ida_name, ida_funcs, ida_bytes, ida_ua and idc only: nothing from ida_struct, which IDA 9 removed.
from __future__ import print_function

import base64
import binascii
import json

import ida_bytes
import ida_funcs
import ida_idaapi
import ida_name
import ida_ua
import idc

DATA = json.loads(base64.b64decode("{blob}").decode("ascii"))
ANCHOR = DATA["anchor"]
BADADDR = ida_idaapi.BADADDR
# Names are already reduced to [A-Za-z0-9_] and unique; SN_NOCHECK is a second guard.
SN_FLAGS = ida_name.SN_NOCHECK | ida_name.SN_NOWARN


def resolve_anchor():
    ea = ida_name.get_name_ea(BADADDR, ANCHOR)
    if ea == BADADDR:
        print("jadart: %s not found in this database, nothing applied" % ANCHOR)
        return None
    for c in DATA["checks"]:
        raw = ida_bytes.get_bytes(ea + c["off"], len(c["hex"]) // 2)
        got = binascii.hexlify(raw).decode("ascii") if raw else ""
        if got != c["hex"]:
            print("jadart: bytes at %s+0x%x are %r, expected %s: wrong binary, nothing applied"
                  % (ANCHOR, c["off"], got, c["hex"]))
            return None
    return ea


def ensure_function(ea, size):
    end = ea + max(size, 1)
    fn = ida_funcs.get_func(ea)
    if fn is not None and fn.start_ea != ea:
        # Auto analysis ran another function on into this range, or made this range a
        # tail chunk of one. Remove it; one that started earlier is put back ending here.
        start = fn.start_ea
        ida_funcs.del_func(start)
        if start < ea:
            ida_funcs.add_func(start, ea)
    # A function auto analysis started inside the range cuts this one short. Calls into a
    # Code object with a monomorphic entry land 24 bytes in, so IDA starts one there.
    nxt = ida_funcs.get_next_func(ea)
    while nxt is not None and nxt.start_ea < end:
        start = nxt.start_ea
        ida_funcs.del_func(start)
        nxt = ida_funcs.get_next_func(start)
    fn = ida_funcs.get_func(ea)
    if fn is None:
        if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
            ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, size)
            ida_ua.create_insn(ea)
        ida_funcs.add_func(ea, end)
    elif fn.end_ea != end:
        ida_funcs.set_func_end(ea, end)
    fn = ida_funcs.get_func(ea)
    return fn is not None and fn.start_ea == ea and fn.end_ea == end


def main():
    base = resolve_anchor()
    if base is None:
        return 1
    funcs = inexact = named = failed = 0
    for s in DATA["syms"]:
        ea = base + s["off"]
        if ensure_function(ea, s["size"]):
            funcs += 1
        else:
            inexact += 1
        if s["name"]:
            if ida_name.set_name(ea, s["name"], SN_FLAGS):
                named += 1
            else:
                failed += 1
                print("jadart: could not name 0x%x as %s" % (ea, s["name"]))
            if ida_funcs.get_func(ea) is not None:
                idc.set_func_cmt(ea, s["cmt"], 1)
            else:
                idc.set_cmt(ea, s["cmt"], 1)
{noted}        if s.get("entry"):
            ida_name.set_name(ea + s["entry"], s["entry_name"], SN_FLAGS)
    print("jadart: anchor 0x%x, functions=%d not_exact=%d named=%d failed=%d"
          % (base, funcs, inexact, named, failed))
    return 0 if failed == 0 else 2


rc = main()
if "--exit" in getattr(idc, "ARGV", []):
    idc.qexit(rc)
'''


#: The branch of main() for a function that has a reader's comment and no name. It is in
#: the script only where there is one, so that every other script stays as it was.
_IDA_NOTED = '''\
        elif s["cmt"]:
            if ida_funcs.get_func(ea) is not None:
                idc.set_func_cmt(ea, s["cmt"], 1)
            else:
                idc.set_cmt(ea, s["cmt"], 1)
'''


def render_ida(image, hdr, syms: list, label: str, version: str) -> str:
    info = binary_info(image, hdr, label)
    named = sum(1 for s in syms if s.name or s.given)
    data = {"anchor": image.anchor_symbol, "checks": _checks(image, syms),
            "syms": [{"off": s.pc_offset, "size": s.size,
                      "name": safe_name(s, "dart_") if s.name or s.given else "",
                      "cmt": _comment(s), "entry": s.entry_offset or 0,
                      "entry_name": entry_label(s, "dart_") if s.entry_offset else ""}
                     for s in syms]}
    header = " ".join(_header("IDA", info, len(syms), named, version))
    noted = any(s.note and not (s.name or s.given) for s in syms)
    return _IDA.replace("{noted}", _IDA_NOTED if noted else "").replace(
        "{blob}", _blob(data)).replace("{header}", header)


RENDERERS = {"ida": render_ida, "ghidra": render_ghidra, "r2": render_r2}

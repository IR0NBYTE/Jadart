"""Identifiers of an obfuscated build, recovered from reference builds.

Dart's obfuscator keeps one map for the whole program: every identifier gets one new
name, whatever it names and wherever it is used (precompiler.cc:3853-3862 RenameImpl,
:3907-3928 NextName, dart-lang/sdk 3.12.2). So one pair (new name, old name) learned in
library code decodes that identifier everywhere, the app's own code included.

A pair is learned from a function that the target and a reference both hold with the
same instructions. Its pool operands then line up one to one, and where the reference's
operand states a class or an argument name, the target's operand states the same
identifier under its new name. Such a lined-up operand pair is a witness.

Nothing here is a guess that is printed as a fact. An identifier is recovered only where
  - at least WITNESSES witnesses, in as many different functions, name one identifier,
  - no witness of any reference names another,
  - and no second identifier of the target is recovered as the same one, since the
    obfuscator's map is one to one.
Whatever fails one of these is dropped, and a recovered name is marked where printed.

No name of the target enters a digest. An arguments descriptor counts as its shape: its
pairs are stored sorted by name (dart_entry.h), which the obfuscator changes.
"""
from __future__ import annotations

import hashlib
import re
from array import array
from dataclasses import dataclass, field

#: Witnesses an identifier needs, each in a different function of the target.
WITNESSES = 2
#: A shorter function is not paired: too many are alike.
MIN_WORDS = 8
#: How many levels of callees the deep digest folds in.
ROUNDS = 6
_SIZE = 8

CLASS, ARGUMENT = "class", "argument"
#: How a witness saw the identifier: as a pool operand of a paired function, as the
#: class of the allocation or type testing stub a paired function calls, as an argument
#: name of a call in one, or as the superclass of a class recovered before.
OPERAND, STUB, SUPER = "operand", "stub", "superclass"
_PLAIN = re.compile(r"[^\s,=\x00-\x1f\x7f]+")
_AT = re.compile(r"@\d+")


def _h(*parts) -> bytes:
    h = hashlib.blake2b(digest_size=_SIZE)
    for p in parts:
        h.update(p)
    return h.digest()


def _masked(w: int):
    """`w` without its immediate, where the immediate can be a class id: add, sub and
    cmp with an immediate, and movz, movn and movk. None for any other word. Class ids
    are numbered per program, so two builds of one function differ in them."""
    top = w & 0x1F800000
    if top in (0x11000000, 0x11800000):
        return w & 0xFF8003FF
    if top == 0x12800000:
        return w & 0xFFE0001F
    return None


#: Registers whose offsets are the same in every program of a release: the stack and
#: frame pointers (x15, x29, sp) and the thread (x26).
_FIXED = frozenset((15, 26, 29, 31))


@dataclass
class Record:
    """One reference function: its digests, strictest first (None where another
    function of the build has the same), and its witnesses as (pool operand index,
    kind, value)."""
    digests: tuple
    witnesses: tuple


@dataclass
class Reference:
    """What one reference build gives: where it is from and its records."""
    source: str = ""
    version: str = ""            # the snapshot's version hash
    flutter: str = ""            # the Flutter release, "" where not known
    records: list = field(default_factory=list)
    #: class name -> (its layout, its superclass's name, that one's layout), for the
    #: names one class of the build has.
    supers: dict = field(default_factory=dict)


class Shapes:
    """One build's functions, digested for pairing across programs."""

    def __init__(self, side, reference: bool = False):
        from . import diff
        #: Set for a reference build: the classes that may not witness, by library url.
        #: Its own code is no reference for another app. Two apps started from one
        #: template hold the same instructions for a root widget that each named itself.
        self._own = _own_code(side) if reference else None
        words, n4, cands = side.words()
        side.find_static_table(words, cands)
        side.shapes(words, n4, cands, side.static_offset)
        self.side = side
        self._slot, self._call = diff._SLOT, diff._CALL
        self._stub_owner = None
        self._smis = set(side.fr.smi_values.values())
        self._tok = {}
        self._layouts = {}
        self._cid_of = {ref: cid for ref, _nr, cid, _sup in side.fr.classes}
        both = [self._body(i) for i in range(side.n)]
        #: With every immediate as it is, and with those that can be a class id masked.
        self.exact = [e for e, _b in both]
        self.body = [b for _e, b in both]
        deep, at, xr = self.body, side._at, side._xr
        for _ in range(ROUNDS):
            deep = [deep[i] if at[i] == at[i + 1] else
                    _h(self.body[i], *[deep[x] for x in xr[at[i]:at[i + 1]]])
                    for i in range(side.n)]
        self.deep = deep
        self.big = [not side.starts[i] & 3 and
                    side.ends[i] - side.starts[i] >= 4 * MIN_WORDS
                    for i in range(side.n)]

    def _descriptor(self, ref: int):
        from .disasm import _args_desc
        got = _args_desc(self.side.fr, ref, self._smis)
        return None if got is None else got[0]

    def _token(self, idx: int) -> bytes:
        got = self._tok.get(idx)
        if got is None:
            kind, val = self.side.fr.pool[idx]
            desc = self._descriptor(val) if kind == "ref" else None
            if desc is None:
                got = self.side.token(idx)[0]
            else:
                tlen, count, size, names = desc
                got = ("D%s,%s,%s,%s" % (tlen, count, size, "".join(
                    "n" if n else "p" for n in names))).encode()
            self._tok[idx] = got
        return got

    def _body(self, i: int) -> tuple:
        s = self.side
        a, b = s.starts[i], s.ends[i]
        if a & 3 or b - a < 4:
            return s.code[i][:_SIZE], s.code[i][:_SIZE]
        out = array("I", s._norm[a >> 2:b >> 2])
        rest = (s._xb[s._xat[i]:s._xat[i + 1]],
                *[self._token(v) for kind, v, _w in s.ops(i) if kind == self._slot])
        exact = _h(b"E", out.tobytes(), *rest)
        for k, w in enumerate(out):
            m = _masked(w)
            if m is not None and (w >> 5) & 31 not in _FIXED:
                out[k] = m
        return exact, _h(out.tobytes(), *rest)

    def _class_of(self, ref: int):
        """The name of the class an object states: a Class, an instance's, a Type's."""
        s = self.side
        if ref not in s._class:
            inst = (s.fr.instances or {}).get(ref) if ref >= s.first_ref else None
            cid = inst[0] if inst is not None else s.fr.types.get(ref)
            ref = s._cid.get(cid & 0xFFFFFFFF) if cid is not None else None
        key = s._class.get(ref)
        if not key or not key[1]:
            return None
        if self._own is not None and self._own(
                s.fr.library_urls.get(s.fr.class_library.get(ref), "") or ""):
            return None
        return key[1], self._layout(ref)

    def _layout(self, ref: int) -> str:
        """A digest of the instance size of a class and of each class above it. Two
        builds of one release give one class one layout, and sibling classes, whose
        methods can be the same instructions, mostly differ in it."""
        got = self._layouts.get(ref)
        if got is None:
            s, sizes, at = self.side, [], ref
            while at in self._cid_of and len(sizes) < 64:
                sizes.append(s.fr.class_sizes.get(self._cid_of[at], "?"))
                at = s.class_of_type(s._super.get(at))
            got = self._layouts[ref] = _h(repr(sizes).encode())[:4].hex()
        return got

    def witnesses(self, i: int) -> tuple:
        """Range i's witnesses: (pool operand index, kind, value). The value is a class
        name and its layout, or a descriptor's names by argument position, "" for a
        positional one."""
        out, k, s = [], 0, self.side
        for kind, v, _w in s.ops(i):
            if kind != self._slot:
                continue
            what, ref = s.fr.pool[v]
            if what == "ref":
                desc = self._descriptor(ref)
                if desc is not None:
                    names = tuple(_AT.sub("", n) if n else "" for n in desc[3])
                    if any(names) and all(_plain(n) for n in names if n):
                        out.append((k, ARGUMENT, names))
                else:
                    got = self._class_of(ref)
                    if got and _plain(got[0]) and ":" not in got[0]:
                        out.append((k, CLASS, got))
            k += 1
        # The stub a call lands in was made for one class (diff.Side.owners): an
        # allocation stub for the class it allocates, a type testing stub for its type.
        if self._stub_owner is None:
            self._stub_owner = s.owners()
        k = 0
        for kind, v, _w in s.ops(i):
            if kind != self._call:
                continue
            owner = self._stub_owner.get(v)
            got = self._class_of(owner) if owner is not None else None
            if got and _plain(got[0]) and ":" not in got[0]:
                out.append((k, STUB, got))
            k += 1
        return tuple(out)

    def supers(self) -> dict:
        """class name -> (layout, superclass name, its layout) for each name one class
        has, where `_class_of` lets both be named. A name with `&` is left out: it is
        an anonymous mixin application, and the compiler merges equal ones under the
        name of whichever it met first, which differs from program to program."""
        s, by = self.side, {}
        for ref, (_lib, name) in s._class.items():
            if name:
                by.setdefault(name, []).append(ref)
        out = {}
        for name, refs in by.items():
            if len(refs) != 1 or "&" in name or not _plain(name) or ":" in name:
                continue
            sup = s.class_of_type(s._super.get(refs[0]))
            mine = self._class_of(refs[0])
            theirs = self._class_of(sup) if sup is not None else None
            if mine and theirs and "&" not in theirs[0] and _plain(theirs[0]) \
                    and ":" not in theirs[0]:
                out[name] = (mine[1], theirs[0], theirs[1])
        return out

    def unique(self) -> tuple:
        """digest -> range for the exact, the deep and the body digests, each for the
        digests that one function of this build has."""
        got = getattr(self, "_unique", None)
        if got is not None:
            return got
        out = []
        for hs in (self.exact, self.deep, self.body):
            seen = {}
            for i, h in enumerate(hs):
                if self.big[i]:
                    seen[h] = i if h not in seen else -1
            out.append({h: i for h, i in seen.items() if i >= 0})
        self._unique = tuple(out)
        return self._unique


def _own_code(side):
    """A test of a library url: whether a class of that library is the app's own in the
    build `side`. The app's own package is the one whose library has the top-level
    `main`. Where that is not one package, everything but the Dart and Flutter
    libraries counts as the app's own."""
    fr, libs = side.fr, set()
    for _ref, name_ref, owner, _kt in fr.functions:
        if fr.strings.get(name_ref) == "main" and \
                side._class.get(owner, ("", "?"))[1] in ("", "::"):
            libs.add(fr.library_urls.get(fr.class_library.get(owner), "") or "")
    lib = libs.pop() if len(libs) == 1 else ""
    package = re.match(r"package:[^/]+/", lib)
    own = package.group(0) if package else lib
    if own and not own.startswith(("dart:", "package:flutter/")):
        return lambda url: url.startswith(own)
    return lambda url: not url.startswith(("dart:", "package:flutter/"))


def _plain(name: str) -> bool:
    """Whether a name can be written to a signature file as it is."""
    return _PLAIN.fullmatch(name) is not None


def reference(side, flutter: str = "") -> Reference:
    """The records of the reference build `side`, a diff.Side. A build the obfuscator
    ran on gives none: its names are not the source's."""
    ref = Reference(source=side.src.label, version=side.version or "", flutter=flutter)
    if side.obfuscated:
        return ref
    shapes = Shapes(side, reference=True)
    tables = shapes.unique()
    for i in range(side.n):
        mine = tuple(hs[i] if table.get(hs[i]) == i else None for hs, table in
                     zip((shapes.exact, shapes.deep, shapes.body), tables))
        if not any(mine):
            continue
        wit = shapes.witnesses(i)
        if wit:
            ref.records.append(Record(mine, wit))
    ref.supers = shapes.supers()
    return ref


@dataclass
class Identifier:
    """One recovered identifier and the evidence for it."""
    name: str                    # as the target has it
    recovered: str
    kind: str                    # CLASS or ARGUMENT: what the witnesses saw it name
    witnesses: int
    references: int
    evidence: tuple = ()         # how they saw it: OPERAND, STUB, ARGUMENT, SUPER


@dataclass
class Recovered:
    names: dict = field(default_factory=dict)      # target identifier -> Identifier
    used: int = 0                                  # references that gave witnesses
    refused: list = field(default_factory=list)    # (source, why)
    unchecked: int = 0           # used references whose Flutter release is not known
    dropped: int = 0             # identifiers with witnesses that disagree
    paired: int = 0              # functions paired with a reference function
    skipped: str = ""            # why nothing was looked for, where nothing was


#: Why a build with names gets no identifier.
NAMED = ("no identifier was looked for: the obfuscator did not run on this build, so "
         "its names are its own")


def refusal(target_version: str, target_flutter: str, ref: Reference):
    """Why `ref` may not name the target's identifiers, or None. Another Dart or
    Flutter release compiles other framework source to code that can still look the
    same."""
    if ref.version != target_version:
        return "it is of another Dart release"
    if target_flutter and ref.flutter and target_flutter != ref.flutter:
        return f"it is of Flutter {ref.flutter} and this app of {target_flutter}"
    return None


def votes(shapes: Shapes, ref: Reference, k: int, into: dict) -> int:
    """Add reference k's witnesses to `into`: target name -> {(kind, name in the
    reference): {(k, target range, how it was seen)}}. Returns how many functions
    were paired."""
    tables = shapes.unique()
    paired = 0
    mine = {}
    for rec in ref.records:
        # Each level names at most one range. Two levels that name different ranges
        # contradict each other, and the record then pairs with nothing.
        hits = {table[h] for h, table in zip(rec.digests, tables)
                if h is not None and h in table}
        if len(hits) != 1:
            continue
        j = hits.pop()
        got = mine.get(j)
        if got is None:
            got = mine[j] = {(w[0], w[1]): w for w in shapes.witnesses(j)}
        paired += 1
        for at, kind, theirs in rec.witnesses:
            w = got.get((at, kind))
            if w is None:
                continue
            how = OPERAND if kind == CLASS else kind
            if kind in (CLASS, STUB):
                # Another layout is another class, or another release of it.
                if w[2][1] != theirs[1]:
                    continue
                kind, pairs = CLASS, ((w[2][0], theirs[0]),)
            elif len(w[2]) != len(theirs) or any(
                    bool(x) != bool(y) for x, y in zip(w[2], theirs)):
                continue
            else:
                pairs = [(x, y) for x, y in zip(w[2], theirs) if x]
            for x, y in pairs:
                into.setdefault(x, {}).setdefault((kind, y), set()).add((k, j, how))
    return paired


def decide(found: dict, identity: bool = False) -> tuple:
    """({target identifier: Identifier}, how many were dropped) from votes().

    `identity` keeps an identifier recovered as itself, which a caller that measures
    this on a build with names needs. Otherwise it is left out: it was never renamed."""
    names, dropped = {}, 0
    for x, said in found.items():
        if len({y for _kind, y in said}) != 1:
            dropped += 1
            continue
        sites = set().union(*said.values())
        if len({j for _k, j, _how in sites}) < WITNESSES:
            continue
        kind, y = max(said, key=lambda key: len(said[key]))
        names[x] = Identifier(x, y, kind, len(sites), len({k for k, _j, _h in sites}),
                              tuple(sorted({how for _k, _j, how in sites})))
    taken = {}
    for x, ident in names.items():
        taken.setdefault(ident.recovered, []).append(x)
    for y, xs in taken.items():
        if len(xs) > 1:
            dropped += len(xs)
            for x in xs:
                del names[x]
    if not identity:
        names = {x: i for x, i in names.items() if i.recovered != x}
    return names, dropped


def _superclasses(found: dict, names: dict, mine: dict, usable) -> int:
    """Add to `found` what the class hierarchy says: where a class is recovered and a
    reference knows the class of that name with the same layout, the superclass here
    is the superclass there, if their layouts agree too. One release compiles one
    hierarchy. Returns how many witnesses were added.

    Such a witness counts as two functions: it stands on the two or more that
    recovered the class below."""
    added = 0
    for x, ident in names.items():
        own = mine.get(x)
        if ident.kind != CLASS or own is None:
            continue
        for k, ref in usable:
            theirs = ref.supers.get(ident.recovered)
            if theirs is None or theirs[0] != own[0] or theirs[2] != own[2]:
                continue
            sites = found.setdefault(own[1], {}).setdefault((CLASS, theirs[1]), set())
            for half in (0, 1):
                site = (k, (SUPER, x, half), SUPER)
                if site not in sites:
                    sites.add(site)
                    added += 1
    return added


def recover(side, refs, flutter: str = "", force: bool = False) -> Recovered:
    """The identifiers of the build `side` that the references name."""
    out = Recovered()
    if not refs:
        return out
    if not side.obfuscated:
        out.skipped = NAMED
        return out
    usable = []
    for k, ref in enumerate(refs):
        why = None if force else refusal(side.version or "", flutter, ref)
        if why is not None:
            out.refused.append((ref.source, why))
        elif ref.records:
            usable.append((k, ref))
            out.unchecked += not (flutter and ref.flutter)
    if not usable:
        return out
    shapes = Shapes(side)
    found = {}
    for k, ref in usable:
        out.paired = max(out.paired, votes(shapes, ref, k, found))
    out.used = len(usable)
    mine = shapes.supers()
    # Up the hierarchy until nothing is added. A class that kept its name is a step
    # too, so the names are decided with those in, and they are left out at the end.
    for _ in range(64):
        names, _dropped = decide(found, identity=True)
        if not _superclasses(found, names, mine, usable):
            break
    out.names, out.dropped = decide(found)
    return out


# ---------------------------------------------------------------------------
# In a signature file
# ---------------------------------------------------------------------------

#: Both start with `#`, which a reader of the signature format skips, so a file with
#: these lines is still read by a version that does not know them.
BUILD, RECORD, SUPERCLASS = "# build", "# id", "# class"
_HEX = re.compile(r"[0-9a-f]{%d}|-" % (2 * _SIZE))
_WITNESS = re.compile(r"(\d{1,6})=([cas]):(.+)")
_TAGS = {CLASS: "c", STUB: "s"}


def lines(ref: Reference):
    """`ref` as the lines of a signature file."""
    yield f"{BUILD}\t{ref.version or '-'}\t{ref.flutter or '-'}\t{len(ref.records)}"
    for rec in ref.records:
        parts = [RECORD] + [h.hex() if h else "-" for h in rec.digests]
        for at, kind, value in rec.witnesses:
            parts.append(f"{at}=a:{','.join(value)}" if kind == ARGUMENT else
                         f"{at}={_TAGS[kind]}:{value[0]}:{value[1]}")
        yield "\t".join(parts)
    for name, (layout, sup, sup_layout) in sorted(ref.supers.items()):
        yield f"{SUPERCLASS}\t{name}\t{layout}\t{sup}\t{sup_layout}"


def read_line(line: str, refs: list) -> bool:
    """Take one line of a signature file into `refs`. False where the line is not one
    of these, or is not well formed: it then names nothing."""
    cells = line.split("\t")
    if cells[0] == BUILD and len(cells) == 4:
        refs.append(Reference(version="" if cells[1] == "-" else cells[1],
                              flutter="" if cells[2] == "-" else cells[2]))
        return True
    if cells[0] == SUPERCLASS and refs and len(cells) == 5:
        if not all(_plain(c) and ":" not in c for c in cells[1:]):
            return False
        refs[-1].supers[cells[1]] = (cells[2], cells[3], cells[4])
        return True
    if cells[0] != RECORD or not refs or len(cells) < 5:
        return False
    if not all(_HEX.fullmatch(c) for c in cells[1:4]):
        return False
    wit = []
    for cell in cells[4:]:
        m = _WITNESS.fullmatch(cell)
        if m is None:
            return False
        at, kind, value = int(m.group(1)), m.group(2), m.group(3)
        if kind in "cs":
            name, _, layout = value.rpartition(":")
            if not _plain(name) or ":" in name or not _plain(layout):
                return False
            wit.append((at, CLASS if kind == "c" else STUB, (name, layout)))
        else:
            names = tuple(value.split(","))
            if not all(_plain(n) for n in names if n):
                return False
            wit.append((at, ARGUMENT, names))
    refs[-1].records.append(Record(
        tuple(None if c == "-" else bytes.fromhex(c) for c in cells[1:4]), tuple(wit)))
    return True


# ---------------------------------------------------------------------------
# On a build that was read
# ---------------------------------------------------------------------------

#: The mark of a recovered identifier, the one a `--sigs` name has: it was inferred
#: from another binary.
MARK = "~"
#: Synthetic refs start here, above any ref a snapshot can hold.
FRESH = 1 << 48


def _marked(found: Recovered, name: str):
    """`name` with each recovered identifier in it replaced and marked, or None."""
    if not name:
        return None
    head = ""
    for p in ("get:", "set:"):
        if name.startswith(p):
            head, name = p, name[len(p):]
    hit = []

    def swap(m):
        got = found.names.get(m.group())
        if got is None:
            return m.group()
        hit.append(got)
        return got.recovered + MARK
    out = re.sub(r"[A-Za-z_$][A-Za-z0-9_$]*", swap, name)
    return head + out if hit else None


def renamed(fr, found: Recovered):
    """A copy of the FillResult `fr` in which every class, function, field and
    argument name that holds a recovered identifier reads as recovered and marked.

    A name is replaced where it is used as a name and nowhere else: the object that
    carries it gets a string of its own. The snapshot's strings stay as read, because a
    literal can have the letters of an identifier and is the same String object."""
    import copy
    from .disasm import _args_desc
    out = copy.copy(fr)
    out.recovered = found
    if not found.names:
        return out
    strings = dict(fr.strings)
    fresh = {}

    def name_ref(ref):
        got = fresh.get(ref, 0)
        if got == 0:
            text = _marked(found, fr.strings.get(ref))
            got = None
            if text is not None:
                got = FRESH + len(fresh)
                strings[got] = text
            fresh[ref] = got
        return ref if got is None else got

    out.classes = [(r, name_ref(n), c, s) for r, n, c, s in fr.classes]
    out.functions = [(r, name_ref(n), o, k) for r, n, o, k in fr.functions]
    out.fields = [(r, name_ref(n), o) for r, n, o in fr.fields]
    arrays = getattr(fr, "arrays", None)
    if arrays:
        smis = set(fr.smi_values.values())
        swapped = {}
        for kind, ref in fr.pool:
            if kind != "ref" or ref in swapped or ref not in arrays:
                continue
            if _args_desc(fr, ref, smis) is None:
                continue
            elems = list(arrays[ref])
            for at in range(4, len(elems) - 1, 2):
                elems[at] = name_ref(elems[at])
            swapped[ref] = type(arrays[ref])(elems)
        if swapped:
            out.arrays = {**arrays, **swapped}
    out.strings = strings
    return out


def spellings(fr, asked: str) -> list:
    """The ways to look `asked` up in `fr`, the one typed first.

    A recovered identifier is printed as `State~`. A person may type that, or `State`,
    or the name the binary has (`Xy`, which the output of another tool or of a run
    without `--sigs` shows). Each reads as the printed spelling, part by part, so
    `Xy.build` and `State.build` both ask for `State~.build`. Without recovered
    identifiers this is `[asked]`."""
    found = getattr(fr, "recovered", None)
    out = [asked]
    if found is None or not found.names or not asked:
        return out
    back = {i.recovered for i in found.names.values()}

    def mark(text):
        return re.sub(r"[A-Za-z_$][A-Za-z0-9_$]*(?!~)(?![A-Za-z0-9_$])",
                      lambda m: m.group() + MARK if m.group() in back else m.group(),
                      text)
    for other in (mark(asked), _marked(found, asked)):
        if other and other not in out:
            out.append(other)
            more = mark(other)
            if more not in out:
                out.append(more)
    return out


def listing(fr) -> list:
    """Every recovered identifier of `fr` with its evidence, for a document: the name
    in this binary, the recovered one, what the witnesses saw it name, how many
    functions agree and how many reference builds they are from."""
    found = getattr(fr, "recovered", None)
    if found is None:
        return []
    return [{"name": i.name, "recovered": i.recovered, "kind": i.kind,
             "witnesses": i.witnesses, "references": i.references,
             "evidence": list(i.evidence), "origin": "identifier"}
            for i in sorted(found.names.values(), key=lambda i: i.recovered)]


def apply(src, image, fr, hdr, refs, force: bool = False):
    """`fr` with the identifiers the references name, as renamed() gives it. Its
    `recovered` says what was found and what was refused."""
    from .diff import Side, UnsupportedArch
    from .engine import KNOWN, flutter_release
    from .source import open_source
    from .fillwalk import obfuscated
    if not refs or not any(r.records for r in refs):
        return renamed(fr, Recovered())             # a file with no witnesses
    if not obfuscated(fr):
        return renamed(fr, Recovered(skipped=NAMED))
    src = open_source(src)
    try:
        side = Side(src, loaded=(image, fr, hdr))
    except UnsupportedArch:
        return renamed(fr, Recovered())
    release = flutter_release(src, getattr(hdr, "epoch", None))
    flutter = "/".join(release["releases"]) if release["status"] == KNOWN else ""
    return renamed(fr, recover(side, refs, flutter, force))

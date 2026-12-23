"""Tier 3.4: the global dispatch table (GDT) -> virtual-call selector NAMES.

Dart AOT resolves a virtual/interface call through a class-id-indexed table held in
X21 (`ldr target, [x21, (cid + offset), lsl #3]; blr target`). Tier 3.3 recovers the
receiver and that `offset`, which is a stable per-selector id but not a name. This
module recovers the name.

How it works
------------
The table is serialized at the very end of the isolate snapshot stream, after the fill
pass and the roots (Deserializer::ReadDispatchTable, app_snapshot.cc:9631). Its
entries encode a `code_index`, and the SAME index space is used by every Function's
serialized `code_index`, so a table slot identifies a concrete function rather than
just an address. Concretely (GetCodeAndEntryPointByIndex):

    instructions-table slot = code_index - 1

which is the slot jadart already maps to an owning function (disasm.py).

Locating the table needs no guessing. The serializer writes the Code cluster's first
ref id immediately after the length (`WriteUnsigned(code_cluster_->first_ref())`), and
jadart derives that same number independently from the alloc walk. So the right start
offset is the one whose second varint equals it. That's an exact anchor, not a heuristic.

Naming a selector
-----------------
The dispatch table register points at `&array[kOriginElement]`, so a call site's
immediate `off` and the array index `k` of the row for class `cid` relate as

    k = cid + selector_offset,   off = selector_offset - kOriginElement

A method F defined in a concrete class C (class id c) occupies C's own row, so
`selector_offset = k - c` for that row. Every class that defines the same selector must
agree on that number, which both identifies the offset and self-checks it: a name is
accepted only when at least two independent defining classes agree, and an offset
claimed by more than one name goes to the one more classes agree on. An abstract class
has no row; its functions fill their concrete subclasses' (_placements). And an offset
other selectors may share is not named at all (#128). Unrecovered selectors keep the
`sel_0x<off>` rendering rather than a guess.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from itertools import islice

from .keep import kept
from .stream import ReadStream, TruncatedSnapshot

# Serialization constants (app_snapshot.cc; identical across the supported epochs).
_RECENT_COUNT = 64
_RECENT_MASK = 63
_MAX_REPEAT = 63
_INDEX_BASE = 64

# DispatchTable::kOriginElement, the array element the dispatch register points at
# (runtime/vm/dispatch_table.h). ARM64 = "max consecutive sub immediate value".
ORIGIN_ELEMENT_ARM64 = 4096
#: The same on x86_64, `call [rax + rcx*8 + disp]`: "Max negative byte offset / 8", 16 in
#: dispatch_table.h at 2.19.6, 3.12.2 and 3.13.0 (#589).
ORIGIN_ELEMENT = {"arm64": ORIGIN_ELEMENT_ARM64, "x64": 16}

# Accepting a name needs this many independent defining classes to agree on the offset.
MIN_AGREEING_CLASSES = 2


def _decode_entries(st: ReadStream, length: int, max_code_index: int) -> list:
    """Decode `length` dispatch entries -> list of code_index (None = no target).
    Mirrors Deserializer::ReadDispatchTable. Raises ValueError on an implausible
    stream so a wrong start offset fails fast instead of producing junk."""
    entries = [None] * length
    recent = [None] * _RECENT_COUNT
    recent_index = 0
    value = None
    repeat = 0
    for i in range(length):
        if repeat > 0:
            entries[i] = value
            repeat -= 1
            continue
        enc = st.read_int()
        if enc == 0:
            value = None                       # DispatchTableNullError entry
        elif enc < 0:
            r = ~enc
            if r >= _RECENT_COUNT:
                raise ValueError(f"recent index {r} out of range")
            value = recent[r]
        elif enc <= _MAX_REPEAT:
            repeat = enc - 1                   # repeat the previous value
        else:
            ci = enc - _INDEX_BASE
            if ci < 0 or ci > max_code_index:
                raise ValueError(f"code_index {ci} out of range")
            value = ci
            recent[recent_index] = value
            recent_index = (recent_index + 1) & _RECENT_MASK
        entries[i] = value
    return entries


def find_dispatch_table(data: bytes, start: int, end: int, code_first_ref: int,
                        max_code_index: int, max_length: int = 1 << 22):
    """Locate + decode the dispatch table in the post-fill region [start, end).

    Anchored on the serializer's own invariant: the varint right after the table
    length is the Code cluster's first ref id, which we already know. Returns
    (offset, entries, end_pos) or None when the snapshot carries no table."""
    if code_first_ref < 0:
        return None
    for p in range(start, max(start, end)):
        st = ReadStream(data, p)
        try:
            length = st.read_unsigned()
            if length == 0 or length > max_length:
                continue
            if st.read_unsigned() != code_first_ref:
                continue                        # not the table: cheap rejection
            entries = _decode_entries(st, length, max_code_index)
        except (TruncatedSnapshot, ValueError, IndexError):
            continue
        return p, entries, st.pos
    return None


def _slot_names(fr, image) -> dict:
    """instructions-table slot -> the selector name of the function that owns it.

    The ELF .symtab name wins where present: on a default `flutter build --release`
    (dwarf_stack_traces_mode) the snapshot keeps only short hash tokens, while the
    symbol table still carries the real `Class.method`, whose trailing component is the
    selector. Falls back to the snapshot name, which is what clean builds carry."""
    out = {}
    from .fill import NAME_CUT, visible
    syms = image.symbol_names or {}
    if syms:
        for slot, pc in enumerate(image.pcs):
            nm = syms.get(pc)
            if nm:
                # a name, as printed (#74, #94)
                out[slot] = visible(nm.rsplit(".", 1)[-1], limit=NAME_CUT)
    fname = {ref: fr.names.get(nr, "") for ref, nr, _ow, _kt in fr.functions}
    for _code_ref, owner_ref, ci in fr.codes:
        slot = image.first_code + ci
        if slot not in out:
            nm = fname.get(owner_ref)
            if nm:
                out[slot] = nm
    return out


#: How many names the last build_selector_map call dropped because their top two
#: candidate offsets tied, for a caller that wants to say why a name is missing. Module
#: state because the return type is the public contract and stays a dict.
LAST_AMBIGUOUS = 0


#: Class::kAbstractBit in UntaggedClass::state_bits_, after kConstBit, kImplementedBit
#: and the two-bit finalized and loading fields. Checked on 2.19.6, 3.4.4, 3.10.9 and
#: 3.12.2: set on every class upstream declares abstract that was looked at (`Widget`,
#: `State`, `RenderObject`, `Element`, `ShapeBorder`, `MapView`, ...) and clear on every
#: concrete one (`Text`, `Size`, `Color`, `Focus`, `SystemTextScaler`, ...).
_ABSTRACT = 1 << 6


def _selector(name: str) -> str:
    """`get:_foo@0150898` -> `_foo`: a name as the selector it spells, whichever of the
    snapshot and the symbol table wrote it."""
    return name.split(":", 1)[-1].split("@", 1)[0]


class Selectors(dict):
    """selector offset (or, from recover_selectors, call-site immediate) -> name, and
    what a call site needs to check the name against: `impls`, the functions the table
    places under each, and `doubles`, the ones whose implementations hand back a double
    in d0 (recover_selectors). `families` has (offset, name) for each of those
    functions that _one_selector shows to share one selector with the others of that
    name there, and `entries` the entry pcs of each family, smallest first, for
    peers(). `reach` has, for each offset, named or not, the functions a call through it
    may run, by the selector they implement (_reachable), and is empty where the
    snapshot does not say. A plain dict to every reader that does not ask."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.impls: dict = {}
        self.doubles: frozenset = frozenset()
        self.reach: dict = {}
        self.families: dict = {}
        self.entries: dict = {}
        self._under = None

    def peers(self, pc, limit=None) -> list:
        """The entry pcs of the other implementations of the selector the table places
        the function at `pc` under (`families`), smallest first, at most `limit` of
        them."""
        if self._under is None or self._under[0] is not self.entries:
            under: dict = {}
            for key, pcs in self.entries.items():
                for p in pcs:
                    under.setdefault(p, []).append(key)
            self._under = (self.entries, under)
        return list(islice((p for key in self._under[1].get(pc, ())
                            for p in self.entries.get(key, ()) if p != pc), limit))


def _placements(fr, rows, func_slot, slot_name, class_cid) -> tuple:
    """({offset: (name, class id, slot, function) of each function the table places
    there}, the same for each function that fits there and at another offset too,
    {class id: its superclass's}, {class id: the names its functions have}).

    A function F defined in class C fills, at its selector's offset, the row of every
    concrete class at or below C that inherits it, and no other row: an abstract class
    has none (dispatch_table_generator.cc only fills a concrete class's cells), and a
    class that defines F's name again, or sits below one that does, has its own. So F's
    offset is the one at which all of those classes have F in their row. Placing F at
    the least `row - cid(C)` instead put every function of an abstract class above its
    offset, beside selectors it does not share a row with.
    """
    parent = {}
    for _ref, _n, cid, sref in fr.classes:
        sup = fr.types.get(sref)
        if sup is not None and (sup & 0xFFFFFFFF) != (cid & 0xFFFFFFFF):
            parent[cid & 0xFFFFFFFF] = sup & 0xFFFFFFFF
    kids = defaultdict(list)
    for c, p in parent.items():
        kids[p].append(c)
    state = getattr(fr, "class_state", None) or {}
    concrete = {c for c in class_cid.values() if not state.get(c, 0) & _ABSTRACT}
    defines = defaultdict(set)                  # class id -> the names it defines
    owned = []
    patched = getattr(fr, "patch_class", None) or {}
    for ref, name_ref, owner_ref, _kt in fr.functions:
        # A patch class's functions are its class's: Object's `==` lives in one.
        cid = class_cid.get(owner_ref, class_cid.get(patched.get(owner_ref)))
        if cid is None:
            continue
        slot = func_slot.get(ref)
        nm = (slot_name.get(slot) if slot is not None else None) or fr.names.get(
            name_ref, "")
        defines[cid].add(nm)
        if slot is not None and rows.get(slot):
            owned.append((cid, nm, slot, ref))
    out, maybe = defaultdict(list), defaultdict(list)
    for cid, nm, slot, ref in owned:
        heirs = _heirs(cid, nm, defines, kids, concrete)
        if not heirs:
            continue
        # Identical code is shared between functions, so a slot's rows can be several
        # functions' rows: the offset is one at which every heir has its row, and where
        # more than one fits the function is not placed at all.
        ks, low = set(rows[slot]), min(heirs)
        fits = [k - low for k in sorted(ks) if all(h + k - low in ks for h in heirs)]
        if len(fits) == 1:
            out[fits[0]].append((nm, cid, slot, ref))
        else:
            for off in fits:                    # it may be at any of them
                maybe[off].append((nm, cid, slot, ref))
    return out, maybe, parent, defines


def _heirs(cid, nm, defines, kids, concrete) -> list:
    """The concrete classes whose row holds the function named `nm` that class `cid`
    defines: those at or below it with no other definition of the name in between."""
    heirs, stack, seen = [], [cid], set()
    while stack:
        c = stack.pop()
        if c in seen:
            continue
        seen.add(c)
        if c != cid and nm and nm in defines.get(c, ()):
            continue                            # defines it again: its own row
        if c in concrete:
            heirs.append(c)
        stack.extend(kids.get(c, ()))
    return heirs


def _reachable(entries, fr, rows, class_cid, concrete) -> dict:
    """{selector offset: the functions the table may place there, as a tuple of
    selectors, each a tuple of (function ref, instructions slot)} (#571).

    What a call through an offset hands over is what the function it reaches takes, and
    the call does not say which that is: selectors whose classes never meet share an
    offset, and the busiest one of the clean build has `moveNext`, `contains` and some
    thirty more. So every function that may be there counts.

    Which ones may be at an offset is what _placements says, over the slot each
    Function's own code_index names and not only the one its Code names back: two
    functions with the same code share a slot, and the Code keeps one of them. One that
    fits no offset has a class below it whose own definition the snapshot dropped, for
    `toString` and `==` hundreds of them. Such a class still has a function in its cell,
    so that one may be at any offset where no cell of its row is empty and one is its
    own. A function every class that inherits it was dropped with is at none: no object
    of a class the snapshot does not have can be the receiver.

    Two functions of one name at one offset, one's class a supertype of the other's, are
    one selector: table_selector_assigner.dart gives a class one selector for a name,
    and the one each of its supertypes has for that name is the same. All the functions
    of a selector are handed the same registers, since unboxing_info.dart decides that
    for the selector, so what one of them says of the call the others say too.

    A selector is missing where the snapshot dropped every function of it, as it does
    with one whose code is another's: getters of one field offset, or methods that
    return a constant. Nothing in the table tells their cells from the rest
    (expr.Lifter._sent allows for it).

    A build that drops its Functions, an obfuscated one, leaves slots in the table with
    no Function at all, 2,511 of 2,563 on the fixture. Nothing says what those take or
    where they are, so nothing is given there."""
    from .program import _CLOSURE_KINDS, static_function_refs
    code = getattr(fr, "func_code_index", None) or {}
    patched = getattr(fr, "patch_class", None) or {}
    static = static_function_refs(fr)
    slots, owned, known = {}, {}, set()
    for ref, name_ref, owner_ref, kind in fr.functions:
        slot = code.get(ref, 0) - 1
        if slot not in rows:
            continue
        nm = fr.names.get(name_ref, "")
        cid = class_cid.get(owner_ref, class_cid.get(patched.get(owner_ref)))
        if not nm or cid is None:
            return {}
        known.add(slot)
        if ref not in static and (kind & 0x1F) not in _CLOSURE_KINDS:
            slots[ref] = slot
            owned[ref] = (nm, cid)
    if not known.issuperset(rows):
        return {}
    placed, maybe, parent, defines = _placements(fr, rows, slots, {}, class_cid)
    at, homes = defaultdict(dict), set()
    for where in (placed, maybe):
        for off, fs in where.items():
            for _nm, _cid, _slot, ref in fs:
                homes.add(ref)
                at[off][ref] = None
    kids = defaultdict(list)
    for c, p in parent.items():
        kids[p].append(c)
    full = None                                 # the cells that hold a function
    for ref, (nm, cid) in owned.items():
        if ref in homes:
            continue
        heirs = _heirs(cid, nm, defines, kids, concrete)
        if not heirs:
            continue
        # The offsets where no cell of its row is empty and one is its own, lowest first.
        # The cells are the bits of one integer, so a shift tries every offset at once.
        if full is None:
            full = int("".join("0" if e is None else "1" for e in reversed(entries)), 2)
        mine, low = 0, min(heirs)
        for k in rows.get(slots[ref], ()):
            mine |= 1 << k
        every, some = -1, 0
        for h in heirs:
            every &= full >> h - low
            some |= mine >> h - low
        fit = every & some
        while fit:
            bit = fit & -fit
            at[bit.bit_length() - 1 - low][ref] = None
            fit ^= bit
    faces, arrays = getattr(fr, "class_interfaces", None) or {}, getattr(
        fr, "arrays", None) or {}
    ups = {c: [p] for c, p in parent.items()}   # class id -> the ones it is under
    for ref, _n, cid, _s in fr.classes:
        for t in arrays.get(faces.get(ref)) or ():
            if t in fr.types:
                ups.setdefault(cid & 0xFFFFFFFF, []).append(fr.types[t] & 0xFFFFFFFF)
    over: dict = {}                             # class id -> it and those above it

    def above(cid):
        if cid not in over:
            up, todo = set(), [cid]
            while todo:
                c = todo.pop()
                if c not in up:
                    up.add(c)
                    todo += ups.get(c, ())
            over[cid] = up
        return over[cid]

    out = {}
    for off, refs in at.items():
        named = defaultdict(list)
        for ref in refs:
            named[owned[ref][0]].append(ref)
        got = []
        for same in named.values():
            sets: list = []                     # [class ids, refs] of one selector each
            for ref in same:
                cid = owned[ref][1]
                mine = [{cid}, [ref]]
                for o in [o for o in sets if any(
                        cid in above(c) or c in above(cid) for c in o[0])]:
                    sets.remove(o)
                    mine = [mine[0] | o[0], mine[1] + o[1]]
                sets.append(mine)
            got += [tuple((r, slots[r]) for r in sorted(o[1])) for o in sets]
        out[off] = tuple(got)
    return out


def build_selector_map(entries: list, fr, image,
                       min_agree: int = MIN_AGREEING_CLASSES) -> dict:
    """selector_offset -> selector name.

    For every function placed in the table, each row holding its code yields the
    candidate `row - owner_class_id`; the defining class's own row gives the true
    offset, so the value that the most defining classes agree on wins. Names backed by
    fewer than `min_agree` classes, and offsets claimed by more than one name, are
    dropped rather than guessed. So is a name whose own top two candidates tie, because
    a tie is not agreement: Counter.most_common would break it by insertion order."""
    global LAST_AMBIGUOUS
    LAST_AMBIGUOUS = 0
    slot_name = _slot_names(fr, image)
    class_cid = {ref: cid & 0xFFFFFFFF for ref, _n, cid, _s in fr.classes}

    rows = defaultdict(list)                    # instructions slot -> array indices
    for k, ci in enumerate(entries):
        if ci is not None:
            rows[ci - 1].append(k)
    if not rows:
        return Selectors()

    func_slot = {}                              # function ref -> instructions slot
    for _code_ref, owner_ref, ci in fr.codes:
        func_slot[owner_ref] = image.first_code + ci

    votes = defaultdict(Counter)                # name -> Counter(candidate offset)
    for ref, name_ref, owner_ref, _kt in fr.functions:
        slot = func_slot.get(ref)
        cid = class_cid.get(owner_ref)
        if slot is None or cid is None:
            continue
        nm = slot_name.get(slot) or fr.names.get(name_ref, "")
        if not nm:
            continue
        for k in rows.get(slot, ()):
            votes[nm][k - cid] += 1

    best, ambiguous = {}, 0
    for nm, cnt in votes.items():
        top = cnt.most_common(2)
        off, n = top[0]
        # A tie is not agreement. Counter.most_common breaks one by insertion order, which
        # is a coin flip dressed as a result: on the clean corpus 46 of 246 accepted names
        # had a tied top vote, and each printed at its call sites as a real method name.
        # `contains` had offsets 0 and 2 with three votes each. Dropping the name leaves
        # `sel_0x<off>`, which is the honest rendering and what the reader can act on.
        if len(top) > 1 and top[1][1] == n:
            ambiguous += 1
            continue
        if n >= min_agree:
            best[nm] = (off, n)

    claimed = {}
    for nm, (off, n) in best.items():
        prev = claimed.get(off)
        if prev is None or n > prev[1]:
            claimed[off] = (nm, n)
        elif n == prev[1]:
            claimed[off] = (None, n)            # tie -> ambiguous, drop below
    # Nor is an offset that other selectors share. The table is packed by row
    # displacement, so selectors whose classes never meet can take the same offset, and
    # the immediate at a call site does not say which of them it calls: the clean
    # build's 0x9c0e8 tests a bool and printed `.textScaleFactor`, whose offset
    # `Focus._usingExternalFocus` has too (#128). So an offset is named only where every
    # function the table places there has that one name.
    # A name is compared as the selector it spells: the symbol table writes `hashCode`
    # and `_foo` where the snapshot writes `get:hashCode` and `get:_foo@0150898`. A
    # function with no name is another selector as far as anything here can tell: nine
    # sit where `perform` was voted, iterables' `length` getters among them, and 122
    # calls of `.length` printed `.perform()`. So is a function that fits more than one
    # offset, at each of them.
    placed, maybe, parent, defines = _placements(fr, rows, func_slot, slot_name,
                                                 class_cid)
    # A function that fits more than one offset is at the one its own selector's vote
    # gives, where that is among them: `MapMixin.toString` fits six, and `toString`'s 67
    # defining classes say which. At that offset itself it still counts, as another
    # name may have won it.
    voted = {_selector(nm): off for nm, (off, _n) in best.items()}
    fits = defaultdict(set)
    for off, fs in maybe.items():
        for f in fs:
            fits[f[3]].add(off)
    def elsewhere(f, off):
        own = voted.get(_selector(f[0])) if f[0] else None
        return own is not None and own != off and own in fits[f[3]]
    maybe = {off: [f for f in fs if not elsewhere(f, off)] for off, fs in maybe.items()}
    kids = defaultdict(list)
    for c, p in parent.items():
        kids[p].append(c)
    state = getattr(fr, "class_state", None) or {}
    concrete = {c for c in class_cid.values() if not state.get(c, 0) & _ABSTRACT}
    budget = [_MAX_FAMILY]
    out = Selectors()
    for off, (nm, _n) in claimed.items():
        if nm is None:
            continue
        sel = _selector(nm)
        own = [f for f in placed.get(off, ()) if f[0] and _selector(f[0]) == sel]

        def under(cid, sel=sel):
            seen = set()
            while cid is not None and cid not in seen:
                if any(n and _selector(n) == sel for n in defines.get(cid, ())):
                    return True
                seen.add(cid)
                cid = parent.get(cid)
            return False
        # A function with no name is the selector where a class at or above its own
        # defines the selector: that class's cell at the selector's offset is the
        # selector's.
        if any(not f[0] and not under(f[1]) or f[0] and _selector(f[0]) != sel
               for f in placed.get(off, ())):
            continue
        if any(not f[0] or _selector(f[0]) != sel for f in maybe.get(off, ())):
            continue
        out[off] = nm
        out.impls[off] = [f[3] for f in own]
        spelled = defaultdict(list)
        for f in own:
            spelled[f[0]].append(f)
        for name, fs in spelled.items():
            if len(fs) > 1 and _one_selector(fs, off, entries, parent, kids, concrete,
                                             budget):
                out.families.update((f[3], (off, name)) for f in fs)
    out.reach = _reachable(entries, fr, rows, class_cid, concrete)
    LAST_AMBIGUOUS = ambiguous
    return out


#: How many classes _one_selector walks, over every offset of one table, before it says
#: no to the rest. The real builds walk a few thousand.
_MAX_FAMILY = 1 << 20


def _one_selector(fs, off, entries, parent, kids, concrete, budget) -> bool:
    """Whether the functions `fs`, placed at offset `off` under one name, implement one
    selector, so that what one returns in says what all do (expr.make_return_resolver's
    by_table).

    Selectors whose classes never meet can share an offset, and a name:
    `Animatable.transform` and `ParametricCurve.transform` could sit together, and
    `_selector` drops a private name's library, so `fs` share one spelling. `budget`, a
    one-item list, is what is left of _MAX_FAMILY. One selector is introduced by one
    class, and its functions all sit under it, but the snapshot need not hold that
    class's own function: `ParametricCurve.transformInternal` is not in the clean
    build, every class below overrides it. So the functions have to share a class below
    the top of the hierarchy, and every concrete class at or below the lowest one they
    share has to hold one of them in its row at `off`. Implementations that meet only
    through an interface or a mixin share no class below the top, and are left out. Two
    selectors introduced apart, in classes that meet only higher up, leave the rows of
    the classes beside theirs to something else; where theirs are the only concrete
    classes there, nothing here tells them apart."""
    # The lowest class they share: the first one's line up, then each other one's up to
    # where it meets that line. Every step is charged to the budget.
    line, at, cid = [], {}, fs[0][1]
    while cid is not None and cid not in at:
        budget[0] -= 1
        if budget[0] < 0:
            return False
        at[cid] = len(line)
        line.append(cid)
        cid = parent.get(cid)
    meet = 0
    for f in fs[1:]:
        cid = f[1]
        while cid is not None and cid not in at:   # a crafted cycle runs out the budget
            budget[0] -= 1
            if budget[0] < 0:
                return False
            cid = parent.get(cid)
        if cid not in at:
            return False
        meet = max(meet, at[cid])
    low = line[meet]
    if parent.get(low) is None:
        return False
    slots = {f[2] for f in fs}
    stack, seen = [low], set()
    while stack:
        c = stack.pop()
        if c in seen:
            continue
        seen.add(c)
        budget[0] -= 1
        if budget[0] < 0:
            return False
        if c in concrete:
            k = c + off
            cell = entries[k] if 0 <= k < len(entries) else None
            if cell is None or cell - 1 not in slots:
                return False
        stack.extend(kids.get(c, ()))
    return True


def origin_element(image) -> int:
    """DispatchTable::kOriginElement for `image`'s machine: what a call site's immediate
    is short of the row's own number by."""
    return ORIGIN_ELEMENT.get(getattr(getattr(image, "arch", None), "name", None),
                              ORIGIN_ELEMENT_ARM64)


@kept
def recover_selectors(image, fr, hdr) -> dict:
    """Public entry: call-site immediate -> selector name.

    The lifter sees the immediate added to the class id, so the map is keyed that way
    (`selector_offset - kOriginElement`). Returns {} when the snapshot has no dispatch
    table or nothing clears the agreement bar. Callers then keep `sel_0x<off>`."""
    if not image.data or not image.data_length:
        return {}
    origin = origin_element(image)
    found = find_dispatch_table(image.data, fr.end_pos, image.data_length,
                                fr.code_first_ref, len(image.pcs) + 1)
    if not found:
        return {}
    _pos, entries, _end = found
    sel = build_selector_map(entries, fr, image)
    out = Selectors({off - origin: nm for off, nm in sel.items()})
    out.doubles = frozenset(off - origin for off in _doubles(image, sel.impls))
    out.reach = {off - origin: tuple(tuple((r, image.pcs[k]) for r, k in one)
                                     for one in fns)
                 for off, fns in sel.reach.items()}
    out.families = {f: (off - origin, nm) for f, (off, nm) in sel.families.items()}
    groups = defaultdict(list)
    for f, key in out.families.items():
        cr = image.code_ranges.get(f)
        if cr is not None:
            groups[key].append(cr)
    for key, crs in groups.items():
        crs.sort(key=lambda c: (c.size or 1 << 30, c.pc_offset))
        out.entries[key] = tuple(cr.pc_offset for cr in crs)
    return out


def _doubles(image, impls: dict) -> set:
    """The offsets whose selector returns a double in d0, read off the smallest function
    placed under each. Every override of a selector shares its return convention, so one
    says it for all; one that cannot be decided says nothing."""
    from .disasm import MissingDisassembler, UnsupportedArch, disassemble_range
    from .expr import _callee_rows, returns_in_d0
    out = set()
    for off, fns in impls.items():
        crs = [cr for cr in (image.code_ranges.get(f) for f in fns) if cr is not None]
        if not crs:
            continue
        cr = min(crs, key=lambda c: (c.size or 1 << 30, c.pc_offset))
        try:
            dis = disassemble_range(image, cr)
        except (MissingDisassembler, UnsupportedArch):    # no capstone: no tier 3 to tell
            return set()
        if dis and returns_in_d0(_callee_rows(image, dis, None)):
            out.add(off)
    return out

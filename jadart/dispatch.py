"""Names for virtual-call selectors, recovered from the global dispatch table.

Dart AOT resolves a virtual or interface call through a table indexed by class id and held
in X21 (`ldr target, [x21, (cid + offset), lsl #3]; blr target`). The lifter recovers the
receiver and that `offset`, which identifies the selector and does not name it.
`recover_selectors` maps the offset to a name.

The table is serialized at the very end of the isolate snapshot stream, after the fill
pass and the roots (Deserializer::ReadDispatchTable, app_snapshot.cc:9631). Its entries
encode a `code_index`, in the index space every Function's serialized `code_index` uses,
so an entry identifies a function and not only an address (GetCodeAndEntryPointByIndex):

    instructions-table slot = code_index - 1

disasm.py already maps that slot to the function that owns it.

The table is located by an exact anchor. The serializer writes the Code cluster's first
ref id right after the length (`WriteUnsigned(code_cluster_->first_ref())`), and the alloc
walk gives the same number independently, so the table starts at the offset whose second
varint equals it.

The dispatch table register points at `&array[kOriginElement]`, so a call site's immediate
`off` and the array index `k` of the row for class `cid` relate as

    k = cid + selector_offset,   off = selector_offset - kOriginElement

A method defined in a concrete class with id c occupies that class's own row, where
`selector_offset = k - c`. Every class that defines the selector must give the same
number, so a name is accepted only when at least two defining classes agree, and an offset
claimed by more than one name goes to the one more classes agree on. An abstract class has
no row; its functions fill the rows of its concrete subclasses (_placements). An offset
that other selectors may share is not named at all (#128). A selector with no name keeps
the `sel_0x<off>` rendering.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from itertools import islice
from typing import NamedTuple

from .keep import in_memory, kept, settled
from .stream import ReadStream, TruncatedSnapshot

# Serialization constants (app_snapshot.cc; identical across the supported epochs).
_RECENT_COUNT = 64
_RECENT_MASK = 63
_MAX_REPEAT = 63
_INDEX_BASE = 64

# DispatchTable::kOriginElement, the array element the dispatch register points at
# (runtime/vm/dispatch_table.h). ARM64 = "max consecutive sub immediate value".
ORIGIN_ELEMENT_ARM64 = 4096
#: The same on x86_64, `call [rax + rcx*8 + disp]`: "Max negative byte offset / 8", which
#: is 16 in dispatch_table.h at 2.19.6, 3.12.2 and 3.13.0 (#589).
ORIGIN_ELEMENT = {"arm64": ORIGIN_ELEMENT_ARM64, "x64": 16}

# Accepting a name needs this many independent defining classes to agree on the offset.
MIN_AGREEING_CLASSES = 2


def _decode_entries(st: ReadStream, length: int, max_code_index: int) -> list:
    """Decode `length` dispatch entries into a list of code_index, None where there is no
    target. Mirrors Deserializer::ReadDispatchTable.

    Raises ValueError on an implausible stream, so that a wrong start offset fails at
    once."""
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
    """Locate and decode the dispatch table in the post-fill region [start, end). Returns
    (offset, entries, end_pos), or None when the snapshot carries no table.

    The anchor is the varint right after the table length, which the serializer sets to
    the Code cluster's first ref id (`code_first_ref`)."""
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

    The ELF .symtab name wins where present: a default `flutter build --release`
    (dwarf_stack_traces_mode) keeps only short hash tokens in the snapshot, while the
    symbol table still has the real `Class.method`, whose last component is the
    selector. Otherwise the snapshot's name is used."""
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


#: How many names the last build_selector_map call dropped because their top two candidate
#: offsets tied, for a caller that wants to say why a name is missing. Module state,
#: because the return type is the public contract and stays a dict.
LAST_AMBIGUOUS = 0


#: Class::kAbstractBit in UntaggedClass::state_bits_, after kConstBit, kImplementedBit and
#: the two-bit finalized and loading fields. Checked on 2.19.6, 3.4.4, 3.10.9 and 3.12.2
#: against classes that upstream declares abstract and concrete.
_ABSTRACT = 1 << 6


def _selector(name: str) -> str:
    """`get:_foo@0150898` -> `_foo`: a name as the selector it spells, whichever of the
    snapshot and the symbol table wrote it."""
    return name.split(":", 1)[-1].split("@", 1)[0]


class Selectors(dict):
    """selector offset (or, from recover_selectors, call-site immediate) -> name, with
    what a call site needs to check the name against. A plain dict to every reader that
    does not ask for more.

    - `impls`: the functions the table places under each offset.
    - `doubles`: the offsets whose implementations return a double in d0.
    - `families`: (offset, name) for each of those functions that _one_selector
      shows to share one selector with the others of that name there.
    - `entries`: the entry pcs of each family, smallest function first, for peers().
    - `reach`: for each offset, named or not, the functions a call through it may
      run, by the selector they implement (_reachable). Empty where the snapshot
      does not say."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.impls: dict = {}
        self.doubles: frozenset = frozenset()
        self.reach: dict = {}
        self.families: dict = {}
        self.entries: dict = {}
        self._under = None

    def __getstate__(self):
        return {**vars(self), "_under": None}   # worked out again where it is asked

    def peers(self, pc, limit=None) -> list:
        """The entry pcs of the other implementations of the selector the table places
        the function at `pc` under (`families`), smallest function first, at most
        `limit` of them."""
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
    there}, the same for each function that fits there and at another offset too, {class
    id: its superclass's}, {class id: the names its functions have}).

    A function F defined in class C fills, at its selector's offset, the row of every
    concrete class at or below C that inherits it, and no other row. An abstract class has
    none (dispatch_table_generator.cc only fills a concrete class's cells), and a class
    that defines F's name again, or sits below one that does, has its own. So F's offset
    is the one at which all of those classes have F in their row. The least `row - cid(C)`
    would be wrong for a function of an abstract class: it lies above the function's real
    offset.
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
        # Functions with identical code share a slot, so a slot's rows can belong to
        # several functions. The offset is one at which every heir has its row, and a
        # function that fits more than one is not placed at all.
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


def _reachable(entries, fr, rows, class_cid, concrete, partly=False) -> dict:
    """{selector offset: the functions the table may place there, as a tuple of selectors,
    each a tuple of (function ref, instructions slot)} (#571).

    What a call through an offset passes is what the function it reaches takes, and the
    call does not say which that is, because selectors whose classes never meet share an
    offset. So every function that may be there counts.

    _placements says which may be at an offset, over the slot each Function's own
    code_index names and not only the one its Code names back: two functions with the same
    code share a slot, and the Code keeps one of them. A function that fits no offset has
    a class below it whose own definition the snapshot dropped, which is common for
    `toString` and `==`. Such a class still has a function in its cell, so the one above
    may be at any offset where no cell of its row is empty and one is its own. A function
    whose inheriting classes were all dropped is at no offset, since no object of a class
    the snapshot does not have can be the receiver.

    Two functions of one name at one offset, one's class a supertype of the other's, are
    one selector: table_selector_assigner.dart gives a class one selector for a name, the
    same one each of its supertypes has for it. All the functions of a selector are passed
    the same registers, since unboxing_info.dart decides that for the selector, so what
    one of them says of the call holds for the others.

    A selector is missing where the snapshot dropped every function of it, as it does with
    one whose code is another's: getters of one field offset, or methods that return a
    constant. Nothing in the table tells their cells from the rest (expr.Lifter._sent
    allows for it).

    Empty when any slot in the table has no Function, or one with no name or class, as
    in an obfuscated build that drops its Functions: nothing says what those take or
    where they are. With `partly` the functions that are there are placed all the same,
    for a reader that counts the cells left over (landings)."""
    from .program import _SELECTOR_KINDS, static_function_refs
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
        if (not nm or cid is None) and not partly:
            return {}
        if cid is None:
            continue
        known.add(slot)
        if ref not in static and (kind & 0x1F) in _SELECTOR_KINDS:
            slots[ref] = slot
            owned[ref] = (nm, cid)
    if not known.issuperset(rows) and not partly:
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
    above = _above(fr, parent)
    out = {}
    for off, refs in at.items():
        named = defaultdict(list)
        for ref in refs:
            named[owned[ref][0]].append(ref)
        got = []
        for nm, same in named.items():
            if len(same) == 1 or not nm:        # no name joins nothing
                got += [((r, slots[r]),) for r in same]
                continue
            # Functions whose classes are one above the other, directly or through
            # others of them, are one selector. Each class asks which of the classes
            # above it are here, so the cost follows the classes, not their pairs.
            first: dict = {}                    # class id -> the first of `same` in it
            head = list(range(len(same)))       # union-find over positions in `same`

            def top(i):
                while head[i] != i:
                    head[i] = i = head[head[i]]
                return i
            for i, ref in enumerate(same):
                head[top(i)] = top(first.setdefault(owned[ref][1], i))
            for cid, i in first.items():
                for c in above(cid):
                    j = first.get(c)
                    if j is not None:
                        head[top(i)] = top(j)
            # A selector stands where its last function does, as when each function
            # was joined to the ones before it in turn.
            sets: dict = {}
            for i, ref in enumerate(same):
                t = top(i)
                sets[t] = sets.pop(t, []) + [ref]
            got += [tuple((r, slots[r]) for r in sorted(o)) for o in sets.values()]
        out[off] = tuple(got)
    return out


def build_selector_map(entries: list, fr, image,
                       min_agree: int = MIN_AGREEING_CLASSES) -> dict:
    """selector_offset -> selector name.

    For every function placed in the table, each row holding its code yields the
    candidate `row - owner_class_id`. The defining class's own row gives the true
    offset, so the value the most defining classes agree on wins. Dropped are names
    backed by fewer than `min_agree` classes, names whose own top two candidates tie,
    offsets that two names claim with equal votes, and offsets another selector may
    share."""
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
        # A tie is not agreement, and Counter.most_common would settle it by insertion
        # order. Dropping the name leaves `sel_0x<off>`.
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
    # An offset is named only where every function the table places there has that one
    # name. The table is packed by row displacement, so selectors whose classes never meet
    # can take the same offset, and the immediate at a call site does not say which of
    # them it calls (#128).
    #
    # Names are compared as the selector they spell: the symbol table writes `hashCode`
    # and `_foo` where the snapshot writes `get:hashCode` and `get:_foo@0150898`. A
    # function with no name counts as another selector, since nothing here can tell, and
    # so does a function that fits more than one offset, at each of them.
    placed, maybe, parent, defines = _placements(fr, rows, func_slot, slot_name,
                                                 class_cid)
    # A function that fits more than one offset is at the one its own selector's vote
    # gives, where that is among them, and is passed over at the others. At that offset
    # itself it still counts, as another name may have won it.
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


#: How many classes _one_selector walks, over every offset of one table, before it answers
#: no for the rest. A real build needs a few thousand.
_MAX_FAMILY = 1 << 20


def _one_selector(fs, off, entries, parent, kids, concrete, budget) -> bool:
    """Whether the functions `fs`, placed at offset `off` under one name, implement one
    selector, so that what one returns in says what all do (expr.make_return_resolver's
    by_table). `budget`, a one-item list, is what is left of _MAX_FAMILY; False once it
    runs out.

    The name alone does not settle it. Selectors whose classes never meet can share an
    offset and a name, as `Animatable.transform` and `ParametricCurve.transform` could,
    and `_selector` drops a private name's library, so `fs` share one spelling.

    One selector is introduced by one class, and its functions all sit under it, but the
    snapshot need not hold that class's own function when every class below overrides it.
    So the functions have to share a class below the top of the hierarchy, and every
    concrete class at or below the lowest one they share has to hold one of them in its
    row at `off`. Implementations that meet only through an interface or a mixin share no
    class below the top, and are left out.

    Two selectors introduced apart, in classes that meet only higher up, leave the rows
    of the classes beside theirs to something else. Where theirs are the only concrete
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


def table_entries(image, fr) -> list | None:
    """The dispatch table of the image, a code_index or None for each cell, or None
    where the snapshot has no table.

    Through 2.15 the table is written with the index of a Code in its cluster, one short
    of the code_index later releases write (Deserializer::ReadDispatchTable,
    app_snapshot.cc:7498 at 2.15.1, against GetEntryPointByCodeIndex at 2.16.0). They
    are given here as the later ones."""
    if not image.data or not image.data_length:
        return None
    found = find_dispatch_table(image.data, fr.end_pos, image.data_length,
                                fr.code_first_ref, len(image.pcs) + 1)
    if not found:
        return None
    if getattr(getattr(image, "epoch", None), "code_text_inline", False):
        return [None if ci is None else ci + 1 for ci in found[1]]
    return found[1]


@kept
def recover_selectors(image, fr, hdr) -> dict:
    """Call-site immediate -> selector name, for the whole image.

    The lifter sees the immediate added to the class id, so the map is keyed that way
    (`selector_offset - kOriginElement`). Empty when the snapshot has no dispatch table
    or no name has enough agreement; callers then keep `sel_0x<off>`."""
    origin = origin_element(image)
    entries = table_entries(image, fr)
    if not entries:
        return {}
    sel = build_selector_map(entries, fr, image)
    out = Selectors({off - origin: nm for off, nm in sel.items()})
    out.doubles = settled(frozenset(
        off - origin for off in _doubles(image, sel.impls)))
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
    """The offsets whose selector returns a double in d0, read off the smallest
    function placed under each. Every override of a selector shares its return
    convention, so one answers for all. An offset whose function cannot be decided is
    left out."""
    from .disasm import MissingDisassembler, UnsupportedArch, disassemble_range
    from .expr import _callee_rows, arm64_release, returns_in_d0
    out = set()
    with arm64_release(image):
        for off, fns in impls.items():
            crs = [cr for cr in (image.code_ranges.get(f) for f in fns)
                   if cr is not None]
            if not crs:
                continue
            cr = min(crs, key=lambda c: (c.size or 1 << 30, c.pc_offset))
            try:
                dis = disassemble_range(image, cr)
            except (MissingDisassembler, UnsupportedArch):    # no capstone: no tier 3
                return set()
            if dis and returns_in_d0(_callee_rows(image, dis, None)):
                out.add(off)
    return out


# ---------------------------------------------------------------------------
# What a call through one offset can land on
# ---------------------------------------------------------------------------

def spelled(imm: int) -> str:
    """How tier 3 prints a call through the immediate `imm` whose selector has no
    name."""
    return f"sel_0x{imm:x}" if imm >= 0 else f"sel_m0x{-imm:x}"


_SPELLED = re.compile(r"(?<!\w)sel_(m?)0x([0-9a-f]{1,8})(?!\w)")


def spelled_in(text: str) -> list:
    """The call-site immediates `text` spells as `spelled` does, each once, in order. A
    whole printed line may be given, which can hold more than one call."""
    return list(dict.fromkeys(int(h, 16) * (-1 if m else 1)
                              for m, h in _SPELLED.findall(text)))


def named_in(selectors: dict, text: str) -> list:
    """The immediates of `selectors` that go by the name `text`: as `selectors` prints
    it (`get:value`), or as a line of tier 3 does, `x.value`, `x.value = ...` or
    `x.build(a1)`. A private name may leave out its library key."""
    from .disasm import same_name
    want, called, _args = text.strip().partition("(")
    want, sets, _value = want.partition(" = ")
    if not want.startswith(("get:", "set:")) and want not in ("==", "[]", "[]="):
        want = want.rsplit(".", 1)[-1]
        kinds = ("set:",) if sets else ("",) if called else ("", "get:", "set:")
    else:
        kinds = ("",)
    # `--dart` spells the library key of a private name `$123` (dartspell.py).
    want = re.sub(r"\$(?=\d+\Z)", "@", want.strip())
    asked = [k + want for k in kinds] if want else []
    return sorted(imm for imm, nm in selectors.items()
                  if any(same_name(a, nm) for a in asked))


class Landing(NamedTuple):
    """What the dispatch table says of a call through one offset (landings)."""
    imm: int               # the immediate at the call site
    offset: int            # the selector offset: imm + kOriginElement
    #: One list for each selector in reach, each of (function ref, pc, class ids it
    #: runs for here).
    selectors: list
    #: pc -> ([class ids], [class ids]): the code of every other cell. The first are the
    #: classes whose cell lies in the row of a function that fits another offset only,
    #: the second the ones nothing explains.
    rest: dict
    cells: dict            # class id -> pc, for every class with a filled cell
    empty: int             # concrete classes with no function here


def _above(fr, parent):
    """A function: a class id -> the set of it and every class it is under, by `extends`
    (`parent`), `implements` or `with`."""
    faces, arrays = getattr(fr, "class_interfaces", None) or {}, getattr(
        fr, "arrays", None) or {}
    ups = {c: [p] for c, p in parent.items()}
    for ref, _n, cid, _s in fr.classes:
        for t in arrays.get(faces.get(ref)) or ():
            if t in fr.types:
                ups.setdefault(cid & 0xFFFFFFFF, []).append(fr.types[t] & 0xFFFFFFFF)
    over: dict = {}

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
    return above


def _lines(fr, arch) -> tuple:
    """({class id: its superclass's}, [the concrete class ids], {root class ids}) of the
    classes in the class table. A top-level class has a number past the table's
    (ClassTable::kTopLevelCidOffset, class_table.h: what a header's class id cannot
    reach)."""
    top = 1 << getattr(arch, "cid_tag_bits", 20)
    parent, own = {}, set()
    for _ref, _n, cid, sref in fr.classes:
        cid &= 0xFFFFFFFF
        if cid >= top:
            continue
        own.add(cid)
        sup = fr.types.get(sref)
        if sup is not None and sup & 0xFFFFFFFF != cid:
            parent[cid] = sup & 0xFFFFFFFF
    state = getattr(fr, "class_state", None) or {}
    concrete = sorted(c for c in own if not state.get(c, 0) & _ABSTRACT)
    return parent, concrete, own - set(parent)


def at_or_above(cid, parent) -> list:
    """`cid` and the ids of its superclasses, nearest first."""
    out = []
    while cid is not None and cid not in out:
        out.append(cid)
        cid = parent.get(cid)
    return out


def below_classes(fr, image, asked: list) -> list | None:
    """The class ids of the concrete classes that are, extend, mix in or implement a class
    that goes by the first of the names `asked` that names one, or None where none does.
    The class a receiver is known by is often an interface, as `List` is."""
    from .disasm import same_name
    parent, concrete, _roots = _lines(fr, getattr(image, "arch", None))
    above = _above(fr, parent)
    for name in asked:
        tops = {cid & 0xFFFFFFFF for _r, nr, cid, _s in fr.classes
                if same_name(name, fr.names.get(nr, ""))}
        if tops:
            return [c for c in concrete if not tops.isdisjoint(above(c))]
    return None


@in_memory
def offsets_of(image, fr, hdr) -> dict:
    """{pc: {a call-site immediate: how many names the functions at its offset have}},
    for each offset a call may reach the function there through. They are the ones where
    `landings` lists it. Selectors whose classes never meet can share an offset, so a
    call through one with more than one name may be of another selector."""
    reach = getattr(recover_selectors(image, fr, hdr), "reach", None)
    if not reach:
        tables = _landing_tables(image, fr, hdr)
        reach = tables[1] if tables else {}
    name = {ref: fr.names.get(nr, "") for ref, nr, _ow, _kt in fr.functions}
    out: dict = {}
    for imm, selectors in reach.items():
        fits = [f for one in selectors for f in one]
        names = len({name.get(ref, "") for ref, _pc in fits})
        for _ref, pc in fits:
            out.setdefault(pc, {})[imm] = names
    return out


@in_memory
def _landing_tables(image, fr, hdr) -> tuple | None:
    """What `landings` asks of a whole snapshot, whichever calls it is asked about."""
    entries = table_entries(image, fr)
    if not entries:
        return None
    npc = len(image.pcs)
    rows = defaultdict(list)
    for k, ci in enumerate(entries):
        if ci is not None and 0 < ci <= npc:
            rows[ci - 1].append(k)
    class_cid = {ref: cid & 0xFFFFFFFF for ref, _n, cid, _s in fr.classes}
    parent, concrete, roots = _lines(fr, getattr(image, "arch", None))
    origin = origin_element(image)
    known = recover_selectors(image, fr, hdr)
    reach = getattr(known, "reach", None)
    if not reach:
        at = _reachable(entries, fr, rows, class_cid, set(concrete), partly=True)
        reach = {off - origin: tuple(tuple((r, image.pcs[k]) for r, k in one)
                                     for one in fns) for off, fns in at.items()}
    code, patched = getattr(fr, "func_code_index", None) or {}, getattr(
        fr, "patch_class", None) or {}
    slots, home = {}, {}
    from .program import _SELECTOR_KINDS, static_function_refs
    static = static_function_refs(fr)
    for ref, _nr, owner, kind in fr.functions:
        cid = class_cid.get(owner, class_cid.get(patched.get(owner)))
        slot = code.get(ref, 0) - 1
        if (cid is not None and slot in rows and ref not in static
                and (kind & 0x1F) in _SELECTOR_KINDS):
            slots[ref], home[ref] = slot, cid
    epoch = getattr(hdr, "epoch", None)
    predefined = (getattr(epoch, "num_predefined_cids", 0) or getattr(
        getattr(epoch, "cid_table", None), "num_predefined", 0) or 0)
    held = set(class_cid.values())
    vm_only = [c for c in range(1, predefined) if c not in held]
    placed = _placements(fr, rows, slots, {}, class_cid)[0]
    ups = {c: at_or_above(c, parent) for c in concrete}
    # A cell -> the offsets of the functions that fit one offset and have it in their row.
    fits = defaultdict(set)
    under = defaultdict(list)
    for c, line in ups.items():
        for d in line:
            under[d].append(c)
    for off, fs in placed.items():
        for _nm, cid, slot, _ref in fs:
            for c in under[cid]:
                k = c + off
                if 0 <= k < len(entries) and entries[k] == slot + 1:
                    fits[k].add(off)
    return entries, reach, slots, home, concrete, vm_only, roots, ups, fits


def landings(image, fr, hdr, imms) -> list | None:
    """A Landing for each call-site immediate of `imms`, or None where the snapshot has
    no dispatch table.

    A call jumps to `entries[cid of the receiver + offset]` and to nothing else, so the
    cells of the classes that can have an instance are the whole answer, and `cells` holds
    every one. Those are the concrete classes of the snapshot, and the predefined classes
    it holds no Class for (Null's is in the vm snapshot). The precompiler drops another
    class only where no instance of it was ever made (Precompiler::DropClasses,
    precompiler.cc, 3.12.2).

    The cells say more than the call can do. The table is packed, a cell belongs to one
    selector alone, and most cells at an offset belong to selectors of other offsets. So
    each cell goes to the first of these that holds:

    - `selectors`: a function `_reachable` puts at this offset, defined by the class of
      the cell or by one above it.
    - `rest`, first: the cell lies in the row of a function that fits one other offset
      and no more, and no class above it defines a function listed here, whose selector
      the cell would be. That is strong and no proof: where two functions have the same
      code the snapshot may hold only one of them, and the cell can be the other's.
    - `rest`, second: nothing the snapshot holds explains the cell."""
    tables = _landing_tables(image, fr, hdr)
    if tables is None:
        return None
    entries, reach, slots, home, concrete, vm_only, roots, ups, fits = tables
    origin, npc = origin_element(image), len(image.pcs)
    out = []
    for imm in imms:
        off = imm + origin
        by_pc = defaultdict(list)               # pc -> (group, ref) of those listed
        homes = {home[r] for one in reach.get(imm, ()) for r, _pc in one if r in home}
        for g, one in enumerate(reach.get(imm, ())):
            for ref, pc in one:
                by_pc[pc].append((g, ref))
        runs, rest, cells, empty = defaultdict(list), {}, {}, 0
        for c in concrete + vm_only:
            k = c + off
            ci = entries[k] if 0 <= k < len(entries) else None
            if ci is None or not 0 < ci <= npc:
                empty += c in ups
                continue
            pc = cells[c] = image.pcs[ci - 1]
            line = ups.get(c) or roots          # Null is right under Object
            mine = {}                           # group -> [(how far above c, ref)]
            for g, r in by_pc.get(pc, ()):
                if home[r] in line:
                    at = line.index(home[r]) if c in ups else 0
                    mine.setdefault(g, []).append((at, r))
            if mine:
                # Of one selector's functions a class runs the nearest. Two selectors
                # whose functions share their code are told apart by nothing.
                for g, fs in mine.items():
                    runs[g, min(fs)[1]].append(c)
                continue
            elsewhere, loose = rest.setdefault(pc, ([], []))
            (elsewhere if fits.get(k, set()) - {off} and homes.isdisjoint(line)
             else loose).append(c)
        groups = defaultdict(list)
        for (g, r), cs in runs.items():
            groups[g].append((r, image.pcs[slots[r]], cs))
        got = [sorted(fs, key=lambda f: (f[1], f[0])) for fs in groups.values()]
        got.sort(key=lambda fs: (-sum(len(cs) for _r, _pc, cs in fs), fs[0][:2]))
        out.append(Landing(imm, off, got, rest, cells, empty))
    return out

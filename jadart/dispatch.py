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


#: How many classes _above lists, over every class it is asked about. A real app needs a
#: tenth of it.
_MAX_ABOVE = 1 << 21


def _supertypes(fr, parent) -> dict:
    """{class id: [the ids of what it is directly under]}, by `extends` (`parent`),
    `implements` or `with`."""
    faces, arrays = getattr(fr, "class_interfaces", None) or {}, getattr(
        fr, "arrays", None) or {}
    ups = {c: [p] for c, p in parent.items()}
    for ref, _n, cid, _s in fr.classes:
        for t in arrays.get(faces.get(ref)) or ():
            if t in fr.types:
                ups.setdefault(cid & 0xFFFFFFFF, []).append(fr.types[t] & 0xFFFFFFFF)
    return ups


def _above(fr, parent):
    """A function: a class id -> the set of it and every class it is under."""
    ups = _supertypes(fr, parent)
    over: dict = {}
    left = [_MAX_ABOVE]

    def above(cid):
        if cid not in over:
            if left[0] < 0:
                return {cid}                    # a crafted chain: join nothing more
            up, todo = set(), [cid]
            while todo:
                c = todo.pop()
                if c not in up:
                    up.add(c)
                    todo += ups.get(c, ())
            left[0] -= len(up)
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
    for name in asked:
        todo = [cid & 0xFFFFFFFF for _r, nr, cid, _s in fr.classes
                if same_name(name, fr.names.get(nr, ""))]
        if todo:
            subs, under = defaultdict(list), set()
            for c, ups in _supertypes(fr, parent).items():
                for up in ups:
                    subs[up].append(c)
            while todo:
                c = todo.pop()
                if c not in under:
                    under.add(c)
                    todo += subs.get(c, ())
            return [c for c in concrete if c in under]
    return None


#: How many cells and classes a Placement may look at, over all it is asked. The largest
#: app read so far needs a fiftieth of it.
_MAX_STEPS = 1 << 26


class Placement:
    """Which offsets of the dispatch table each function can be at, worked out for the
    functions that are asked about.

    A selector has one offset. There the cell of each concrete class at or below a class
    that defines it holds the nearest definition with code, and no cell belongs to two
    selectors (SelectorRow::FillTable, dispatch_table_generator.cc, 3.12.2). Functions of
    one name are one selector where the class of one is above the class of the other, by
    `extends`, `implements` or `with`: a class takes the selector of a name from each of
    its supertypes (table_selector_assigner.dart).

    So a function can be at an offset only where each function of its selector has its
    code in the cell of every class that inherits it. Where a selector has no such
    offset, the snapshot dropped a definition further down, as it may with one whose code
    is another function's. Then a function can be at an offset where

    - no concrete class at or below a class that defines its selector has an empty cell,
      and
    - a class that inherits the function has its code there.

    Two things stay unsaid. Selectors whose classes never meet can share an offset, and a
    function can fit more offsets than the one it is at. And of functions with the same
    code the snapshot may hold one, so a cell can run it under a name that is not here
    (`twins`)."""

    def __init__(self, entries, fr, image):
        from .program import _SELECTOR_KINDS, static_function_refs
        self.entries, self.left = entries, _MAX_STEPS
        self.rows = rows = {}                   # instructions slot -> its cells
        npc = len(image.pcs)
        for k, ci in enumerate(entries):
            if ci is not None and 0 < ci <= npc:
                rows.setdefault(ci - 1, []).append(k)
        self.parent, concrete, self.roots = _lines(fr, getattr(image, "arch", None))
        self._above = _above(fr, self.parent)
        self._number(set(concrete))
        class_cid = {ref: cid & 0xFFFFFFFF for ref, _n, cid, _s in fr.classes}
        self.held = set(class_cid.values())     # the class ids the snapshot has
        self.top = max(self.live, default=0)
        code = getattr(fr, "func_code_index", None) or {}
        patched = getattr(fr, "patch_class", None) or {}
        static = static_function_refs(fr)
        self.fns = fns = {}                     # function -> (name, class id, slot)
        self._by_name, self._of_slot = {}, {}
        known, blank = set(), set()
        for ref, nr, owner, kind in fr.functions:
            slot = code.get(ref, 0) - 1
            if slot < 0:
                continue                        # no code: the cell keeps what is above
            name = fr.names.get(nr, "")
            cid = class_cid.get(owner, class_cid.get(patched.get(owner)))
            if not name or cid is None:
                blank.add(slot)
                continue
            known.add(slot)
            if ref not in static and (kind & 0x1F) in _SELECTOR_KINDS:
                fns[ref] = (name, cid, slot)
                self._by_name.setdefault(name, []).append(ref)
                if slot in rows:
                    self._of_slot.setdefault(slot, []).append(ref)
        #: The slots in the table whose code no function with a name and a class has.
        self.unknown = rows.keys() - known
        self._half = rows.keys() & known & blank
        self._one: dict = {}    # function -> [its selector's functions, {one: offsets}]
        self._heirs: dict = {}  # function -> the classes that inherit it
        self._filled = self._every = self._gone = None

    def _number(self, concrete) -> None:
        """Number the classes from the top down, so that the ones at or below a class are
        a stretch of them. `live` lists the concrete ones in that order. `_span` has each
        class's number, the number past the last one below it, and the two places in
        `live` that go with them."""
        kids = defaultdict(list)
        for c, p in self.parent.items():
            kids[p].append(c)
        self.live, self._span, met = [], {}, 0
        todo = sorted((concrete | kids.keys()) - self.parent.keys(), reverse=True)
        while todo:
            c = todo.pop()
            if c < 0:                           # all below it are numbered
                n, lo = self._span[~c]
                self._span[~c] = (n, met, lo, len(self.live))
                continue
            self._span[c] = (met, len(self.live))
            met += 1
            if c in concrete:
                self.live.append(c)
            todo.append(~c)
            todo += kids.get(c, ())

    def _name(self, name) -> None:
        """Work out the selectors of one name, and who inherits each function of it."""
        span, live = self._span, self.live
        first: dict = {}                        # class id -> its functions of the name
        for ref in self._by_name[name]:
            first.setdefault(self.fns[ref][1], []).append(ref)
        # A class inherits from the nearest class above it that defines the name: of a
        # class's stretch of `live`, what the next ones down that define it do not take.
        below, line = defaultdict(list), []
        for c in sorted((c for c in first if c in span), key=span.get):
            while line and span[line[-1]][1] <= span[c][0]:
                line.pop()
            if line:
                below[line[-1]].append(c)
            line.append(c)
        head = {c: c for c in first}            # union-find over those classes

        def top(c):
            while head[c] != c:
                head[c] = c = head[head[c]]
            return c
        for c, refs in first.items():
            _n, _past, lo, hi = span.get(c, (0, 0, 0, 0))
            heirs = []
            for d in below.get(c, ()):
                heirs += live[lo:span[d][2]]
                lo = span[d][3]
            heirs += live[lo:hi]
            self.left -= len(heirs) + len(refs)
            self._heirs.update(dict.fromkeys(refs, heirs))
            if len(first) > 1:
                for d in self._above(c) & first.keys():
                    head[top(c)] = top(d)
        sets: dict = {}
        for c, refs in first.items():
            sets.setdefault(top(c), []).extend(refs)
        for refs in sets.values():
            self._one.update(dict.fromkeys(refs, [refs, None]))

    def placed(self, slots) -> list:
        """The functions with a name and a class whose code is at one of `slots`."""
        return [ref for s in slots for ref in self._of_slot.get(s, ())]

    def selector(self, ref) -> list:
        """[the functions of the selector `ref` is of, {one of them: the offsets it can
        be at} or None where they are not worked out yet]."""
        if ref not in self._one:
            self._name(self.fns[ref][0])
        return self._one[ref]

    def offsets(self, ref) -> frozenset:
        """The offsets the function can be at."""
        one = self.selector(ref)
        if one[1] is None:
            one[1] = {} if self.over else self._settle(one[0])
        return one[1].get(ref, frozenset())

    @property
    def over(self) -> bool:
        """Whether the work passed its bound, as it can on a crafted file alone: what was
        asked last is then not worked out, and no function can be called unplaced."""
        return self.left < 0

    def _settle(self, refs) -> dict:
        """{each of `refs` that can be in the table: its offsets}, for the functions of
        one selector."""
        rows, fns, heirs = self.rows, self.fns, self._heirs
        here = sorted((r for r in refs if heirs[r] and fns[r][2] in rows),
                      key=lambda r: len(rows[fns[r][2]]))
        at = None                               # where each so far has all its cells
        for r in here:
            cells, under = rows[fns[r][2]], heirs[r]
            self.left -= len(cells)
            if len(cells) < len(under):
                at = []
                break
            if at is None:
                at = [k - under[0] for k in cells]
                if len(under) == 1:
                    continue
            held = set(cells)
            for c in under[:4]:
                at = [off for off in at if c + off in held]
            self.left -= len(at) * len(under)
            if self.over:
                return {}
            at = [off for off in at if held.issuperset([c + off for c in under])]
            if not at:
                break
        if at:
            # A function whose code is in no cell leaves its classes something else there.
            full, n = self.entries, len(self.entries)
            rest = [c for r in refs if fns[r][2] not in rows for c in heirs[r]]
            self.left -= len(at) * len(rest)
            at = [off for off in at if not rest or all(
                0 <= c + off < n and full[c + off] is not None for c in rest)]
        if at:
            return dict.fromkeys(here, frozenset(at))
        return self._loose(here, sorted({c for r in refs for c in heirs[r]}))

    def _loose(self, here, every) -> dict:
        """{each of `here`: the offsets where no class of `every`, lowest first, has an
        empty cell and one of its own has its code}. The cells are the bits of one
        number, so that a shift tries every offset at once."""
        n = len(self.entries)
        self.left -= (2 * len(every) + len(here)) * (1 + (n >> 12))
        if not here or self.over:
            return {}
        if self._filled is None:
            self._filled = self._bits(k for k, ci in enumerate(self.entries)
                                      if ci is not None)
        low, fit, out = every[0], -1, {}
        for c in every:
            fit &= self._filled >> c - low
            if not fit:
                return {}
        for r in here:
            mine, some = self._bits(self.rows[self.fns[r][2]]), 0
            for c in self._heirs[r]:
                some |= mine >> c - low
            got, at = fit & some, []
            while got and not self.over:
                bit = got & -got
                at.append(bit.bit_length() - 1 - low)
                got ^= bit
                self.left -= 1 + (n >> 12)
            out[r] = frozenset(at)
        return out

    def _bits(self, cells) -> int:
        """One number with a bit for each cell of the table, set for those of `cells`."""
        row = bytearray(len(self.entries) // 8 + 1)
        for k in cells:
            row[k >> 3] |= 1 << (k & 7)
        return int.from_bytes(row, "little")

    def at(self, off) -> dict:
        """{each function that can be at the offset: the class ids that run it there}."""
        entries, span, n = self.entries, self._span, len(self.entries)
        near: dict = {}
        for c in self.live:
            k = c + off
            ci = entries[k] if 0 <= k < n else None
            for ref in self._of_slot.get(ci - 1, ()) if ci is not None else ():
                own = span.get(self.fns[ref][1])
                if own is not None and own[0] <= span[c][0] < own[1]:
                    near.setdefault(ref, []).append(c)
        out = {}
        for ref, cids in near.items():
            if off in self.offsets(ref):
                out[ref] = sorted(set(cids).intersection(self._heirs[ref]))
        return {ref: cids for ref, cids in out.items() if cids}

    def fitting(self, offs) -> dict:
        """{offset: [the functions that can be at it]} for those of `offs` that have
        one."""
        if self._every is None and len(offs) <= _FEW_OFFSETS:
            found = {off: list(self.at(off)) for off in offs}
            return {off: refs for off, refs in found.items() if refs}
        if self._every is None:
            self._every = every = {}
            for refs in self._of_slot.values():
                for ref in refs:
                    for off in self.offsets(ref):
                        every.setdefault(off, []).append(ref)
        return {off: self._every[off] for off in offs if off in self._every}

    def away(self, off, cells) -> set:
        """Which of `cells` lie in the row of a function that fits one offset and no
        more, and not this one."""
        entries, out = self.entries, set()
        for slot in {entries[k] - 1 for k in cells}:
            for ref in self._of_slot.get(slot, ()):
                offs = self.offsets(ref)
                if len(offs) == 1 and off not in offs:
                    (own,) = offs
                    out.update(c + own for c in self._heirs[ref])
        return {k for k in cells if k in out}

    def found(self, offs, vm_only, slots) -> set:
        """Which of `slots` have a cell that a call through one of `offs` finds for some
        class that can have an instance. A call lands on no other."""
        if not slots:
            return set()
        n, seen = len(self.entries), 0
        ids = {*self.live, *vm_only}
        low, high = self._bits(c for c in ids if c < n), [c for c in ids if c >= n]
        for off in offs:
            self.left -= 1 + (n >> 12) + len(high)
            if off >= n or self.over:           # past the table, whatever the class is
                continue
            seen |= low << off if off >= 0 else low >> -off
            for c in high:
                seen |= 1 << c + off if 0 <= c + off < n else 0
        row = (seen & (1 << n) - 1).to_bytes(n // 8 + 1, "little")
        return {s for s in slots
                if any(row[k >> 3] >> (k & 7) & 1 for k in self.rows[s])}

    def through(self, offs, vm_only, slots) -> set | None:
        """Through which of `offs` a class that can have an instance finds the code at
        one of `slots`, or None where that is too much work (`over`)."""
        n, out = len(self.entries), set()
        ours = {k for s in slots for k in self.rows.get(s, ())}
        ids = {*self.live, *vm_only}
        low, high = self._bits(c for c in ids if c < n), [c for c in ids if c >= n]
        row = self._bits(ours)
        for off in offs:
            self.left -= 1 + (n >> 12) + len(high)
            if self.over:
                return None
            if (row >> off & low if off >= 0 else low >> -off & row) or any(
                    c + off in ours for c in high):
                out.add(off)
        return out

    def alone(self, off, vm_only=()) -> int | None:
        """The slot of the code every filled cell at the offset holds, over the classes
        that can have an instance, or None where they hold none or more than one. A call
        through the offset runs that code and no other, whatever its name is."""
        entries, n, got = self.entries, len(self.entries), None
        for cids in (self.live, vm_only):
            if self.over:
                return None
            for i, c in enumerate(cids):
                ci = entries[c + off] if 0 <= c + off < n else None
                if ci is not None and ci != got:
                    if got is not None:
                        self.left -= i
                        return None
                    got = ci
            self.left -= len(cids)
        return None if got is None or got - 1 not in self.rows else got - 1

    def twins(self, slot) -> bool:
        """Whether the code at `slot` was most likely that of more functions than the
        snapshot names, so that a call may land there and be listed nowhere. It is where
        functions of two selectors have it, and where the table holds it in more cells
        than its functions explain. A cell of a class that was dropped is explained where
        the class would be at or below theirs: no object of it was ever made."""
        refs = self._of_slot.get(slot, ())
        if slot in self._half or len({id(self.selector(r)) for r in refs}) > 1:
            return True
        cells, one = self.rows.get(slot, ()), {self.fns[r][1]: r for r in refs}
        held, said = set(cells), {}
        for ref in one.values():
            for off in self.offsets(ref):
                said[off] = said.get(off, 0) + sum(c + off in held
                                                   for c in self._heirs[ref])
        if max(said.values(), default=0) >= len(cells):
            return False
        size = len(self.entries)
        if self._gone is None:
            self._gone = self._bits(c for c in range(1, min(self.top + 1, size))
                                    if c not in self.held)
        row = self._bits(cells)
        return all(n + bin((row >> off if off >= 0 else row << min(-off, size))
                           & self._gone).count("1") < len(cells)
                   for off, n in said.items())


#: Up to how many offsets Placement.fitting reads by themselves. Past it, working out
#: where every function is costs less.
_FEW_OFFSETS = 64


@in_memory
def placement(image, fr) -> Placement | None:
    """The Placement of the image, or None where the snapshot has no dispatch table."""
    entries = table_entries(image, fr)
    return Placement(entries, fr, image) if entries else None


def vm_classes(fr, epoch) -> list:
    """The ids of the predefined classes the snapshot holds no Class for, which are in the
    vm snapshot: Null's is one."""
    predefined = (getattr(epoch, "num_predefined_cids", 0) or getattr(
        getattr(epoch, "cid_table", None), "num_predefined", 0) or 0)
    held = {cid & 0xFFFFFFFF for _r, _n, cid, _s in fr.classes}
    return [c for c in range(1, predefined) if c not in held]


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

    - `selectors`: a function that can be at this offset (Placement) and that the class
      of the cell inherits.
    - `rest`, first: the cell lies in the row of a function that fits one other offset
      and no more, and no class above it defines a function listed here, whose selector
      the cell would be. That is strong and no proof: where two functions have the same
      code the snapshot may hold only one of them, and the cell can be the other's.
    - `rest`, second: nothing the snapshot holds explains the cell."""
    place = placement(image, fr)
    if place is None:
        return None
    entries, origin, npc = place.entries, origin_element(image), len(image.pcs)
    vm_only = vm_classes(fr, getattr(hdr, "epoch", None))
    live = set(place.live)
    out = []
    for imm in imms:
        off = imm + origin
        here = place.at(off)
        homes = {place.fns[ref][1] for ref in here}
        runs = {c for cids in here.values() for c in cids}
        away = place.away(off, [c + off for c in place.live + vm_only if c not in runs
                                and 0 <= c + off < len(entries)
                                and 0 < (entries[c + off] or 0) <= npc])
        rest, cells, empty = {}, {}, 0
        for c in sorted(live) + vm_only:
            k = c + off
            ci = entries[k] if 0 <= k < len(entries) else None
            if ci is None or not 0 < ci <= npc:
                empty += c in live
                continue
            pc = cells[c] = image.pcs[ci - 1]
            if c in runs:
                continue
            if c not in live:                   # Null is right under Object
                mine = [ref for ref in here if place.fns[ref][2] == ci - 1
                        and place.fns[ref][1] in place.roots]
                for ref in mine:
                    here[ref].append(c)
                if mine:
                    continue
            elsewhere, loose = rest.setdefault(pc, ([], []))
            line = at_or_above(c, place.parent) if c in live else place.roots
            (elsewhere if k in away and homes.isdisjoint(line) else loose).append(c)
        groups: dict = {}                       # by selector
        for ref, cids in here.items():
            groups.setdefault(id(place.selector(ref)), []).append(
                (ref, image.pcs[place.fns[ref][2]], cids))
        got = [sorted(fs, key=lambda f: (f[1], f[0])) for fs in groups.values()]
        got.sort(key=lambda fs: (-sum(len(cs) for _r, _pc, cs in fs), fs[0][:2]))
        out.append(Landing(imm, off, got, rest, cells, empty))
    return out

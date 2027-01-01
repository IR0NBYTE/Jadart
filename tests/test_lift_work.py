"""Tier 3: work a lift does once. Each test here holds what a shortcut rests on, so that
the text cannot change where the shortcut is taken."""
import dis
import random
import sys

import pytest

from jadart import expr

from helpers import (
    CLEAN, _ann, _image_of, _lift_485, _lift_asm, _lift_rows, _needs_capstone,
    _ordinary_346, _x64_fixture,
)


def test_the_address_of_a_load_is_parsed_once_for_every_pass_that_asks():
    # Every pass that follows the frame or the heap asked `_addr` of the same operands
    # again, three times for each instruction lifted. It is a memo now: the second
    # asking is a lookup, and gives the very tuple the first one made.
    ops = expr._split_ops("x0, [x1, #0x10]")
    expr._ADDR_CACHE.pop(ops, None)
    asked, parse = [], expr._ADDR_CACHE.of
    expr._ADDR_CACHE.of = lambda o: asked.append(o) or parse(o)
    try:
        first = expr._addr(ops)
        again = expr._addr(expr._split_ops("x0, [x1, #0x10]"))
    finally:
        expr._ADDR_CACHE.of = parse
    assert first == (("x1", 0x10, None, 0, False), 0) and again is first, (first, again)
    assert asked == [ops], asked
    # What it keeps is what the parser says, for each shape of operand.
    for op in ("x2, [x4], #8", "x16, [x2, #8]!", "x0, x1", "x1, [x15, w0, sxtw #2]",
               "x0, x1, [x29, #-0x10]", "x2, [x4], x9"):
        ops = expr._split_ops(op)
        assert expr._addr(ops) == expr._addr_uncached(ops), op
    assert expr._addr(expr._split_ops("x2, [x4], x9"))[1] is expr._BAD_POST


def test_the_addresses_kept_are_one_target_s():
    # `sp` is x15 on arm64 and the hardware stack pointer elsewhere, so an answer kept
    # under one target must not be read under another: the memo is emptied with the
    # target, and filled again as it was on the way out.
    ops = expr._split_ops("x0, [sp, #8]")
    here = expr._addr(ops)
    assert here[0][0] == "x15", here
    with expr.use_target(expr.X64):
        assert ops not in expr._ADDR_CACHE
    assert expr._ADDR_CACHE[ops] is here
    assert expr._ADDR_CACHE in expr._ROW_FACTS


def test_a_function_that_stores_through_a_register_still_lifts_with_the_memo():
    # The memo's key is the tuple `_split_ops` made, which every caller hands over.
    body = _lift_asm([("ldur", "x1, [x0, #7]"), ("stur", "x1, [x2, #0xf]"),
                      ("ldr", "x3, [x4], #8"), ("mov", "x0, x3"), ("ret", "")])
    assert "field_0x10 = " in body and "return" in body, body


def test_only_a_trap_or_a_call_is_asked_whether_it_ends_a_path(monkeypatch):
    # `_ends_path` was called for every row of every function, by each pass that builds
    # a graph. It can say yes to a trap and to a `bl` alone, so the passes look the
    # mnemonic up first. That rests on its answer for any other row being False whatever
    # the note says, which is held here.
    throws = "-> _iso_stub_ThrowStub"
    assert expr._ends_path("bl", throws) and expr._ends_path("brk", "")
    assert expr.TRAPS <= expr._MAY_END and "bl" in expr._MAY_END
    for mn in ("b", "blr", "br", "ret", "mov", "ldr", "stur", "nop", "b.eq", "tbz",
               "cbz", "stp", "add", "fmov", "csel"):
        assert mn not in expr._MAY_END
        assert expr._ends_path(mn, throws) is False, mn
    asked, ends = [], expr._ends_path
    monkeypatch.setattr(expr, "_ends_path",
                        lambda mn, note: asked.append(mn) or ends(mn, note))
    rows = [(0, "mov", "x0, x1", ""), (4, "bl", "#0x40", throws),
            (8, "bl", "#0x80", "-> sub_0x80"), (12, "b", "#0x40", throws),
            (16, "brk", "#0", ""), (20, "ret", "", "")]
    assert expr._path_ends(rows) == frozenset({4, 16})
    assert asked == ["bl", "bl", "brk"], asked


def test_the_passes_over_every_row_read_what_a_row_writes_without_a_call(monkeypatch):
    # `_def_use` only looks its answer up, and nine passes that ask it of every row
    # called it for that: twelve calls for each ordinary body, four now. The answer is
    # the same object either way (`_DEFUSE_CACHE[mn][op]`).
    bodies = [_ordinary_346(i) for i in range(8)]
    for b in bodies:
        expr.lift_function(b)
    asked, real = [0], expr._def_use

    def counted(mn, op):
        asked[0] += 1
        return real(mn, op)
    monkeypatch.setattr(expr, "_def_use", counted)
    for b in bodies:
        expr.lift_function(b)
    assert asked[0] <= 6 * len(bodies), asked[0]
    assert real("ldr", "x16, [x4], #8") is expr._DEFUSE_CACHE["ldr"]["x16, [x4], #8"]


def test_the_temporaries_of_a_line_seen_before_are_looked_up_without_a_call():
    # The passes over a printed body ask `_temps_in` of every line, three times for each
    # instruction lifted. A line asked again costs a lookup, and the memo is emptied at
    # the same size as before, so it holds no more than one body's lines.
    line = "    var t7 = t3.field_0x8 + t12; // t9"
    assert expr._temps_in(line) == ("t7", "t3", "t12", "t9")
    assert expr._temps_in(line) is expr._LINE_TEMPS[line]
    assert expr._temps_in("return x0;") == ()
    assert expr._temps_in.__self__ is expr._LINE_TEMPS       # a subscript, not a call
    expr._LINE_TEMPS.clear()
    for i in range(expr._LINE_TEMPS_MAX):
        expr._temps_in(f"t{i} = 0;")
    assert len(expr._LINE_TEMPS) == expr._LINE_TEMPS_MAX
    assert expr._temps_in("t1 = t2;") == ("t1", "t2") and len(expr._LINE_TEMPS) == 1


def test_a_value_both_paths_hold_as_one_object_joins_to_itself():
    # A join asked `_joined` of every register either arm holds, and most are the one
    # object neither arm wrote. `_merge` and `_phi` keep those without asking, which is
    # right only while `_joined(v, v)` is `v` for every kind of value.
    V = expr.V
    kinds = [V("x1"), V("t0"), expr._came_in("x2"), V("x1 + 8", expr.P_ADD, calc=True),
             V("t3", smi=expr._SMI_TAG), V("x0", wide=V("x0 + x1", expr.P_ADD)),
             V("t1", bits=32, sext=33), V("d0", fp=True),
             V("t2", at=("x1", 8, False, 0x40)), V("0", calc=True)]
    for v in kinds:
        assert expr._same_joins(v), v
    # And the join itself: a register only one arm writes is named, the rest are kept.
    body = _lift_asm([("ldur", "x3, [x1, #7]"), ("ldur", "x5, [x1, #0xf]"),
                      ("cbz", "x2, #0x14"), ("add", "x3, x3, #2"),
                      ("add", "x0, x3, x5"), ("ret", "")])
    assert "field_0x10" in body and "return" in body, body


def test_a_key_one_path_alone_holds_is_not_held_alike_whatever_it_holds():
    # The shortcut reads the other path's map with a default no map can hold. With
    # None for a default, a slot that held None on one path and was absent from the
    # other would have passed for one both hold.
    a, b, dst = expr.State(), expr.State(), expr.State()
    a.slot["x29-8"] = None
    a.slot["x29-16"] = b.slot["x29-16"] = expr.V("t3")
    expr._merge(dst, a, b)
    assert "x29-8" not in dst.slot and dst.slot["x29-16"].text == "t3", dict(dst.slot)


def test_a_join_asks_only_about_the_registers_an_arm_wrote(monkeypatch):
    # Counted: the registers held before the `if` and written by neither arm are not
    # handed to `_joined`.
    rows = [("ldur", f"x{i}, [x1, #{7 + 8 * i}]") for i in (3, 5, 6, 7, 8, 9)]
    rows += [("cbz", "x2, #0x24"), ("add", "x3, x3, #2"),
             ("add", "x0, x3, x5"), ("add", "x0, x0, x6"), ("add", "x0, x0, x7"),
             ("add", "x0, x0, x8"), ("add", "x0, x0, x9"), ("ret", "")]
    asked, real = [], expr._joined
    monkeypatch.setattr(expr, "_joined", lambda a, b: asked.append(a) or real(a, b))
    body = _lift_asm(rows)
    assert "return" in body, body
    assert all(a.text != f"x1.field_0x{8 * i + 8:x}" for a in asked for i in (5, 6, 7)), [
        a.text for a in asked]
    assert len(asked) <= 6, [a.text for a in asked]


def test_a_row_with_no_flags_to_note_and_a_register_the_state_holds_cost_no_call(
        monkeypatch):
    # Each row asked `_note_flags`, which does nothing while no comparison is in hand
    # for a row that sets no flags, and each operand read went through `State.get`. A
    # row is now asked only where there is something to note, and a register the state
    # holds is read from it. Both hold what they rest on here.
    assert expr.ARM64.pairs == (expr.ARM64.word < 8)
    for tgt in (expr.ARM64, expr.X64):
        with expr.use_target(tgt):
            for r in list(tgt.aliases) + list(tgt.aliases.values()) + [
                    "w3", "x3", "s1", "d1", "v2.d[0]", "q0", " x7 "]:
                assert expr.canon(expr.canon(r)) == expr.canon(r), r
    noted, got = [], []
    note, get = expr.Lifter._note_flags, expr.State.get
    monkeypatch.setattr(expr.Lifter, "_note_flags", lambda self, st, mn, *a: (
        noted.append(mn), note(self, st, mn, *a))[1])
    monkeypatch.setattr(expr.State, "get", lambda self, reg: (
        got.append(reg), get(self, reg))[1])
    body = _lift_asm([("ldur", "x3, [x1, #7]"), ("add", "x4, x3, #2"),
                      ("mov", "x5, x4"), ("cmp", "x5, x2"), ("mov", "x6, x5"),
                      ("b.eq", "#0x20"), ("add", "x6, x6, x3"), ("mov", "x7, xzr"),
                      ("add", "x0, x6, x7"), ("ret", "")])
    assert "return" in body, body
    # the compare, and the rows after it in its block while its flags are in hand
    assert noted[:1] == ["cmp"] and "ldur" not in noted and "add" in noted, noted
    assert len(noted) <= 5, noted
    # x5 is held each time a row reads it. The zero register and a register nothing
    # wrote are still asked of the state, as are the reads that are no operand's.
    assert "x5" not in got and "xzr" in got and "x2" in got, got
    assert len(got) <= 12, got                  # 27 with a call for each operand


def _state_436(seed):
    """A state with a random part of everything `State.forget` looks at. One seed in
    two has only what most calls find: values, and a few elements, pool bases and
    lost registers."""
    rnd = random.Random(seed)
    V, st = expr.V, expr.State()
    regs = [f"x{i}" for i in range(31)] + [f"d{i}" for i in range(32)]
    plain = seed % 2 == 0
    if not plain:
        regs += [f"q{i}" for i in range(4)] + ["v1.16b", "v2.2d"]
    for r in rnd.sample(regs, rnd.randint(0, 40)):
        k = rnd.random()
        if plain and r[0] == "d":
            st.reg[r] = V(r)            # a write of a double marks its other views
        elif k < 0.5:
            st.set(r, V(f"t{rnd.randint(0, 9)}"))
        elif k < 0.7:
            st.reg[r] = V(r)
        else:
            st.set(r, V("x1 + 8", expr.P_ADD, calc=True))
    for r in rnd.sample(regs[:31], rnd.randint(0, 4)):
        st.elem[r] = (V("x1"), V("x2"), 3)
    for r in rnd.sample(regs[:31], rnd.randint(0, 3)):
        st.poolbase[r] = 0x1000
    st.lost.update(rnd.sample(regs[:31], rnd.randint(0, 4)))
    if plain:
        return st, rnd, regs
    if rnd.random() < 0.3:
        st.pair["x3"] = "x2"
    st.stale.update(rnd.sample(regs[:31], rnd.randint(0, 3)))
    if rnd.random() < 0.4:
        st.slot["x29-8"] = V("x5")
        st.lost_slot["x29-8"] = "x5"
    if rnd.random() < 0.4:
        st.fp_unknown(str(rnd.randint(0, 5)))
    if rnd.random() < 0.3:
        st.zero_fp(str(rnd.randint(0, 5)))
    return st, rnd, regs


def _held_436(st):
    return (sorted((r, sorted(vars(v).items(), key=str)) for r, v in st.reg.items()),
            sorted(st.elem), sorted(st.poolbase), sorted(st.pair.items()),
            sorted(st.lost), sorted(st.stale), sorted(st.opaque), sorted(st.slot),
            sorted(st.lost_slot.items()),
            sorted((n, sorted(v)) for n, v in st.views.items()),
            sorted((st.fpview or {}).items()), st.result)


def test_a_call_forgets_its_registers_in_one_pass_that_leaves_what_forget_leaves():
    # A call forgets every volatile register the state holds, thirty in a long
    # function, and did so one `State.forget` at a time. `forget_each` is that loop
    # with what does nothing left out. It must leave the state `forget` leaves,
    # whatever the state holds, and give each register a value of its own.
    forgets, short = 0, 0
    for seed in range(400):
        a, rnd, regs = _state_436(seed)
        b, _rnd, _regs = _state_436(seed)
        assert _held_436(a) == _held_436(b)
        todo = sorted(rnd.sample(regs, rnd.randint(0, len(regs))))
        # the short way through `forget_each` and the long one are both taken
        short += not (b.pair or b.lost_slot or b.stale or b.fpview or b.views) and all(
            map(expr._one_view, todo))
        for r in todo:
            a.forget(r)
        was = dict(b.reg)
        b.forget_each(todo)
        assert _held_436(a) == _held_436(b), (seed, todo)
        left = [r for r in todo if r in b.reg]      # a later one may drop a spelling
        for r in left:
            assert type(b.reg[r]) is expr.V and b.reg[r] is not was.get(r), r
        assert len({id(b.reg[r]) for r in left}) == len(left)
        forgets += len(todo)
    assert forgets > 10000 and 150 < short < 250, (forgets, short)
    assert expr._one_view("x3") and expr._one_view("d3") and not expr._one_view("q3")
    assert not expr._one_view("v3.16b") and not expr._one_view("v3")


def test_a_call_makes_one_call_to_forget_its_registers(monkeypatch):
    # Counted on a body: no `State.forget` and no `V.__init__` for a clobbered register.
    rows = [("ldur", f"x{i}, [x1, #{7 + 8 * i}]") for i in (2, 3, 5, 6, 7)]
    rows += [("bl", "#0x400"), ("bl", "#0x400"), ("bl", "#0x400"), ("ret", "")]
    one, each = [0], [0]
    forget, forget_each = expr.State.forget, expr.State.forget_each
    monkeypatch.setattr(expr.State, "forget", lambda self, r: (
        one.__setitem__(0, one[0] + 1), forget(self, r))[1])
    monkeypatch.setattr(expr.State, "forget_each", lambda self, regs: (
        each.__setitem__(0, each[0] + 1), forget_each(self, regs))[1])
    body = _lift_asm(rows)
    assert body.count("sub_0x400(") == 3, body
    assert each[0] == 3 and one[0] == 0, (each, one)


def test_the_bit_of_one_register_is_the_mask_of_it_alone():
    # The walk asks whether one register is live with `_bit`, a lookup, where it called
    # `_reg_mask` on a tuple of one. Both must name the same bit under every spelling,
    # with the table empty and filled, and under another target's names.
    spelled = ["x0", "w0", "x15", "sp", "x29", "fp", "x30", "lr", "d1", "s1", "q1", "v1",
               "v1.16b", "v2.2d", "h3", "b4", "xzr", "wzr", "rax", "eax", "r13", "xmm2",
               "not_a_register_at_all"]
    for tgt in (expr.ARM64, expr.X64):
        with expr.use_target(tgt):
            for cold in (True, False):
                if cold:
                    expr._SPELLED_BIT.clear()
                for r in spelled:
                    assert expr._bit(r) == expr._reg_mask((r,)), (tgt, r, cold)
            # the spellings of one machine register share a bit, as liveness has them
            assert expr._bit("v1.16b") == expr._bit("d1") == expr._bit("q1")
            assert expr._bit("x0") != expr._bit("d1")
    assert "not_a_register_at_all" not in expr._SPELLED_BIT


def test_asking_whether_a_register_is_live_is_a_lookup():
    # What it is for: a spelling seen before is read from the table, and one not seen
    # is asked of `_reg_bit` once.
    assert expr._bit.__self__ is expr._SPELLED_BIT          # a subscript, not a call
    asked, real = [], expr._reg_bit
    expr._SPELLED_BIT.pop("x7", None)
    expr._reg_bit = lambda r: asked.append(r) or real(r)
    try:
        got = {expr._bit("x7") for _ in range(50)}
    finally:
        expr._reg_bit = real
    assert asked == ["x7"] and got == {expr._reg_mask(("x7",))}, (asked, got)


def test_a_branch_put_together_from_its_word_is_the_one_the_readers_of_a_word_give():
    # `_known_rows` works out a branch's key and target itself, where it called
    # `_branch_key`, `word_target` and `_printed_target` for each. The three say what
    # it must print, for every shape of branch, offsets of either sign, and targets
    # that print in decimal, in hex and wrapped below zero.
    import struct

    from jadart import disasm
    from jadart.branches import B54, CALL, CJUMP, JUMP, word_target
    rnd = random.Random(596)
    tops = {0x14: JUMP, 0x17: JUMP, 0x94: CALL, 0x97: CALL, 0x54: B54, 0x34: CJUMP,
            0xB4: CJUMP, 0xB5: CJUMP, 0x36: CJUMP, 0xB7: CJUMP}
    was = dict(disasm._A64_BRANCH), dict(disasm._A64_TEXT)
    disasm._A64_BRANCH.clear()
    disasm._A64_TEXT.clear()
    try:
        words = [0x14000000, 0x17FFFFFF, 0x54000000 | 0x7FFFF << 5, 0x36000000,
                 0x36000000 | 0x3FFF << 5, 0xB4000000 | 0x40000 << 5]
        words += [top << 24 | rnd.getrandbits(24) for top in tops for _ in range(200)]
        shown = set()
        for w in words:
            cls = disasm._A64_CLASS[w >> 24]
            assert cls == tops[w >> 24], hex(w)
            disasm._A64_BRANCH[disasm._branch_key(w, cls)] = "mn", "op, #"
        for addr in (0, 4, 0x1000, 0x7FFFFFC):
            got = disasm._known_rows(struct.pack(f"<{len(words)}I", *words), addr,
                                     len(words))
            want = [(addr + 4 * i, "mn", "op, #" + disasm._printed_target(word_target(
                "arm64", w, addr + 4 * i, disasm._A64_CLASS[w >> 24])))
                for i, w in enumerate(words)]
            assert got == want, addr
            shown.update(r[2][5:] for r in got)
        # a target in decimal, in hex, and one below zero wrapped to 64 bits
        assert {"0", "4", "0x1000"} <= shown and any(
            t.startswith("0xffffffff") and len(t) == 18 for t in shown), sorted(shown)[:9]
        # a word of no class that names a code address is not put together
        assert disasm._known_rows(struct.pack("<I", 0x10000040), 0, 1) is None
    finally:
        disasm._A64_BRANCH.clear()
        disasm._A64_BRANCH.update(was[0])
        disasm._A64_TEXT.update(was[1])


def _window_words_596(rnd, n):
    """`n` arm64 words: moves, loads, adds, branches of each kind, and junk."""
    tops = (0x91, 0xD2, 0xF9, 0xAA, 0x8B, 0x14, 0x97, 0x54, 0xB4, 0x36, 0xF8)
    return [rnd.choice(tops) << 24 | rnd.getrandbits(24) if rnd.random() < 0.9
            else rnd.getrandbits(32) for _ in range(n)]


@pytest.fixture
def no_words_kept():
    """The words capstone printed before, put away for a test and back after it."""
    from jadart import disasm
    was = dict(disasm._A64_BRANCH), dict(disasm._A64_TEXT)
    disasm._A64_BRANCH.clear()
    disasm._A64_TEXT.clear()
    yield disasm._A64_TEXT
    disasm._A64_BRANCH.clear()
    disasm._A64_TEXT.clear()
    disasm._A64_BRANCH.update(was[0])
    disasm._A64_TEXT.update(was[1])


def test_the_rows_after_a_call_decoded_as_they_are_read_are_the_window_s(
        monkeypatch, no_words_kept):
    # What a call's result is read from is in the next row or two, so the sixteen rows
    # after a call are made as a reader comes to them: from a word capstone printed
    # before, else decoded four at a time. The rows are the ones the whole window
    # decodes to, junk words among them, whether the words were seen before or not.
    _needs_capstone()
    from jadart.disasm import CodeRange, disassemble_range
    rnd = random.Random(502)
    for trial in range(80):
        words = _window_words_596(rnd, rnd.randrange(1, 40))
        image, _all = _image_of(words)
        for pc in range(0, 4 * len(words), 4 * rnd.randrange(1, 5)):
            n = min(expr._AFTER_CALL, len(words) - pc // 4)
            if trial % 2:
                no_words_kept.clear()
                got = list(expr._a64_rows_as_read(image, pc, n))
                whole = disassemble_range(image, CodeRange(pc, n * 4, -1), max_insns=n)
            else:
                whole = disassemble_range(image, CodeRange(pc, n * 4, -1), max_insns=n)
                got = list(expr._a64_rows_as_read(image, pc, n))
            assert len(whole) == n and got == whole, (words, pc)
    # A file cut short in the window: the rows of the words it holds, seen or not.
    image, _all = _image_of([0xD2800000 | k << 5 for k in range(40, 50)])
    object.__setattr__(image, "text", image.text[:30])
    for unseen in (False, True):
        for pc, n in ((16, 6), (0, 16), (24, 2), (28, 3), (32, 2)):
            if unseen:
                no_words_kept.clear()
                got = list(expr._a64_rows_as_read(image, pc, n))
            whole = disassemble_range(image, CodeRange(pc, n * 4, -1), max_insns=n)
            if not unseen:
                got = list(expr._a64_rows_as_read(image, pc, n))
            assert len(whole) == max(0, min(n, (28 - pc) // 4)), (pc, whole)
            assert got == whole, (pc, unseen)
    # Nothing past the first rows is decoded for a reader that stops there, and
    # nothing at all where the words were printed before.
    from jadart import disasm
    asked, real = [], disasm.disassemble_range
    monkeypatch.setattr(disasm, "disassemble_range", lambda image, cr, max_insns: (
        asked.append((cr.pc_offset, max_insns)) or real(image, cr, max_insns)))
    no_words_kept.clear()
    image, _all = _image_of([0xD2800000 | k << 5 for k in range(16)])   # mov x0, #k
    rows = expr._a64_rows_as_read(image, 0, 16)
    assert next(rows)[0] == 0 and asked == [(0, expr._AFTER_FIRST)], asked
    assert [r[0] for r in rows][-1] == 60
    assert asked == [(0, 4), (16, 4), (32, 4), (48, 4)], asked
    again = list(expr._a64_rows_as_read(image, 0, 16))
    assert again == real(image, CodeRange(0, 64, -1), 16) and len(asked) == 4, asked
    row_at = expr._a64_caller_rows(image, 0, 64)
    assert [row_at(pc) for pc in range(0, 64, 4)] == [r[1:] for r in again]
    assert len(asked) == 4, asked


def _eager_row_at_502(image, lo, hi):
    """`row_at` as it was, each window of sixteen decoded when it is come to."""
    from jadart.disasm import CodeRange, disassemble_range
    rows = {}

    def row_at(pc):
        if pc not in rows:
            if pc is None or not lo <= pc < hi or len(rows) >= expr._SECOND_ROWS:
                return None
            n = min(expr._AFTER_CALL, (hi - pc) // 4)
            for (a, mn, op) in disassemble_range(
                    image, CodeRange(pc, n * 4, -1), max_insns=n):
                rows.setdefault(a, (mn, op))
        return rows.get(pc)
    return row_at


def test_a_caller_s_rows_read_a_few_at_a_time_are_the_rows_and_the_bound_as_before(
        no_words_kept):
    # The walk past a call asks for rows by address, in any order, and no more than
    # `_SECOND_ROWS` are read for it. Making each row as it is asked for must give the
    # same row for every address asked in every order, and say None at the same
    # askings: out of the range, and once sixty-four rows have been read. On every
    # other trial the row is asked for before capstone has printed its word. On every
    # third the file is cut short inside the range, in a word or between two: the
    # words it does not hold have no row, and never counted toward the sixty-four.
    _needs_capstone()
    rnd = random.Random(596)
    refused = cut_short = 0
    for trial in range(240):
        no_words_kept.clear()
        words = _window_words_596(rnd, rnd.randrange(1, 200))
        image, _all = _image_of(words)
        lo = 4 * rnd.randrange(0, max(1, len(words) // 3))
        hi = 4 * len(words) - (0 if trial % 7 else rnd.randrange(0, 4))
        cut = trial % 3 == 2
        if cut:
            hi = 4 * len(words) + 4 * rnd.randrange(1, 400)
            object.__setattr__(image, "text", image.text[:len(image.text) - (
                rnd.randrange(0, 4) if len(words) > 1 else 0)])
        lazy = expr._a64_caller_rows(image, lo, hi)
        eager = _eager_row_at_502(image, lo, hi)
        pc = lo
        for _step in range(rnd.randrange(1, 120)):
            k = rnd.random()
            if k < 0.7:
                pc += 4                                  # the next row
            elif k < 0.9:
                pc = lo + 4 * rnd.randrange(0, len(words) + 2)   # a branch, or out
            elif cut and k < 0.97:
                pc = len(image.text) // 4 * 4 + 4 * rnd.randrange(-2, 300)  # past the cut
            elif k < 0.95:
                pc = hi - rnd.randrange(1, 4)            # off the grid at the end
            else:
                pc = None
            if trial % 2:
                got, want = lazy(pc), eager(pc)
            else:
                want, got = eager(pc), lazy(pc)
            assert got == want, (trial, pc, lo, hi)
            refused += want is None
            cut_short += cut and want is not None
            if pc is None:
                pc = lo + 4 * rnd.randrange(0, len(words))
    assert refused > 100 and cut_short > 100


def test_a_range_with_a_new_word_asks_capstone_for_that_word_alone():
    # A range is read for its own lift, for what a call to it reads and for each of
    # its callers, and capstone printed all of it whenever one word was new. Now the
    # words seen before come from what was kept and capstone is handed the others,
    # each run of them where it stands. The rows are the ones of the whole range.
    _needs_capstone()
    from jadart import disasm
    from jadart.disasm import CodeRange, disassemble_range
    seen = [0xAA0003E0 | k << 16 for k in range(1, 13)]        # mov x0, x1 .. x12
    adr, fresh, jump = 0x10000040, 0xD2800540, 0x14000003      # adr, mov x0, #42, b
    mixed = seen[:2] + [adr] + seen[2:4] + [fresh] + seen[4:7] + [jump] + seen[7:]
    disasm._decoder("arm64")
    real = disasm._MD["arm64"]
    asked = []

    class Counted:
        def disasm_lite(self, code, *rest):
            asked.append(len(code))
            return real.disasm_lite(code, *rest)

    def whole(image):
        return [(a, mn, op) for (a, _sz, mn, op) in real.disasm_lite(image.text, 0)]

    was = dict(disasm._A64_BRANCH), dict(disasm._A64_TEXT)
    disasm._A64_BRANCH.clear()
    disasm._A64_TEXT.clear()
    disasm._MD["arm64"] = Counted()
    try:
        image, cr = _image_of(seen)
        assert disassemble_range(image, cr) == whole(image)
        assert asked == [48, 48], asked                 # all of it, and again elsewhere
        del asked[:]
        image, cr = _image_of(mixed)
        want = whole(image)
        assert [want[i][1] for i in (2, 5, 9)] == ["adr", "mov", "b"], want
        assert disassemble_range(image, cr) == want
        # the three new words each by itself, then the one that may be kept again
        assert asked == [4, 4, 4, 4], asked
        del asked[:]
        # `adr` names an address by its own place: never kept, and asked for alone
        assert disassemble_range(image, cr) == want and asked == [4], asked
        # a word capstone rejects among the new ones: the range is read as it was
        del asked[:]
        image, cr = _image_of(seen[:3] + [0xD2800560, 0xFFFFFFFF] + seen[3:])
        rows = disassemble_range(image, cr)
        assert [r[1] for r in rows].count(".word") == 1 and len(rows) == 14, rows
        assert rows[:4] == whole(image)[:4] and rows[4][1:] == (".word", "0xffffffff")
        assert rows[5:] == [(a, mn, op) for (a, _sz, mn, op)
                            in real.disasm_lite(image.text[20:], 20)]
    finally:
        disasm._MD["arm64"] = real
        disasm._A64_BRANCH.clear()
        disasm._A64_TEXT.clear()
        disasm._A64_BRANCH.update(was[0])
        disasm._A64_TEXT.update(was[1])


def test_where_an_x86_64_row_jumps_and_the_flags_it_reads_are_worked_out_once():
    # Each pass of the translator asked a row where it jumps and what flags its
    # mnemonic reads, and both were worked out of the text at every asking. They are
    # made of the row alone, so they are kept: the first by the row's place, which
    # rests on nothing changing a row or its operands once the translator has them,
    # and the second by mnemonic.
    _needs_capstone()
    from jadart import x64lift
    from jadart.branches import row_kinds
    from jadart.disasm import annotate, disassemble_range
    from jadart.vmstubs import thread_slots
    image, _fr, _hdr = _x64_fixture()
    ranges = sorted(image.all_ranges, key=lambda cr: cr.pc_offset)
    x64lift._reads_flags.cache_clear()
    seen, jumps = set(), 0
    for cr in ranges[40:1200:13]:
        dis = disassemble_range(image, cr)
        if not dis:
            continue
        ann = annotate(dis, {}, None, kinds=row_kinds(image, dis))
        ann.thread_slots = thread_slots(image)
        tr = x64lift._Tr(ann)
        assert tr.run() == x64lift.bare(image, dis)
        for i, (r, ops) in enumerate(zip(tr.ann, tr.ops)):
            assert ops == x64lift._split(r[2])
            want = (x64lift._number(ops[0])
                    if x64lift._jumps(r[1]) and len(ops) == 1 else None)
            assert tr._target(i) == want and tr._jump_to(i) == tr.index.get(want)
            jumps += tr._jump_to(i) is not None
            seen.add(r[1])
    asked = x64lift._reads_flags.cache_info()
    assert jumps > 100 and 0 < asked.misses <= len(seen) < asked.hits, (jumps, asked)
    for mn in seen:
        assert x64lift._reads_flags(mn) == x64lift._reads_flags.__wrapped__(mn), mn


def test_what_a_function_hands_on_is_read_off_the_rows_its_entry_was_read_from(
        monkeypatch):
    # A call asks what its callee reads at its entry and then what the callee hands
    # on, and each asking decoded the callee, and on x86_64 translated it. The rows
    # made for the first serve the second, and give the answers they gave.
    _needs_capstone()
    from jadart import disasm
    from jadart.disasm import load_instructions
    asked, real = [], disasm.disassemble_range
    monkeypatch.setattr(disasm, "disassemble_range", lambda image, cr, *a, **kw: (
        asked.append(cr.pc_offset) or real(image, cr, *a, **kw)))
    for image in (load_instructions(CLEAN)[0], _x64_fixture()[0]):
        arity, apart = expr.make_arity_resolver(image), expr.make_arity_resolver(image)
        ranges = sorted(image.all_ranges, key=lambda cr: cr.pc_offset)
        once = 0
        for cr in ranges[300:1500:40]:
            pc = cr.pc_offset
            del asked[:]
            entry = arity.entry(pc)
            assert asked == [pc], (pc, asked)
            handed = arity.forwards(pc)
            once += asked.count(pc) == 1
            # as one that is asked the two the other way round, each from rows of its own
            assert apart.forwards(pc) == handed and apart.entry(pc) == entry, hex(pc)
        assert once >= 27, once


def _sorted_by(monkeypatch):
    """{function of expr.py: each list it hands to `sorted`}, filled as the lifter runs;
    of a list of (key, value) pairs the keys."""
    seen = {}

    def spy(items, **kw):
        items = list(items)
        seen.setdefault(sys._getframe(1).f_code.co_name, []).append(
            [x[0] if type(x) is tuple else x for x in items])
        return sorted(items, **kw)
    monkeypatch.setattr(expr, "sorted", spy, raising=False)
    return seen


#: Seven values a body holds in registers a call destroys, and the rows that read them.
_HELD_778 = [("ldur", f"x{i}, [x1, #{7 + 8 * i}]") for i in (5, 6, 9, 10, 11, 12, 13)]
_READ_778 = [("add", f"x0, x0, x{i}") for i in (5, 6, 9, 10, 11, 12, 13)]


def test_a_pin_sorts_the_values_it_may_name_and_no_others(monkeypatch):
    # Before a register moves, at a call and at a store, the values that would go
    # stale are named in the order of their registers, so that the numbers of the
    # names depend on nothing else. Each sorted the whole register map for it, forty
    # entries in a long function for the two it names. What an entry alone rules out
    # is left out before the sort now, and the rest come in the order they came in.
    seen = _sorted_by(monkeypatch)
    # x4 moves on: of nine values held, the two this row loaded are read off it, and
    # the one in x16 is named first though x17 was written first
    body = _lift_asm(_HELD_778 + [("ldp", "x17, x16, [x4], #16"), ("add", "x0, x16, x17")]
                     + _READ_778 + [("ret", "")]).split("\n")
    assert body[:3] == ["  var t0 = x4.field_0x9;", "  var t1 = x4.field_0x1;",
                        "  x4 += 16;"], body
    assert seen.pop("_pin") == [["x17", "x16"]], seen
    # a call: it destroys the registers of seven of the nine
    body = _lift_asm(_HELD_778 + [("ldur", "x21, [x1, #0xf]"), ("ldur", "x20, [x1, #7]"),
                                  ("bl", "#0x400"), ("add", "x0, x20, x21"),
                                  ("ret", "")]).split("\n")
    assert body[:3] == ["  var t0 = x1.field_0x8;", "  var t1 = x1.field_0x10;",
                        "  sub_0x400(...);"], body
    assert seen.pop("_pin_call") == [["x21", "x20"]], seen
    # a store: a register the call left holding its own name has nothing to keep
    seen.clear()
    body = _lift_asm(_HELD_778[:3] + [
        ("bl", "#0x400"), ("ldur", "x21, [x3, #7]"), ("ldur", "x20, [x5, #7]"),
        ("stur", "x2, [x4, #7]"), ("add", "x0, x20, x21"), ("ret", "")]).split("\n")
    at = body.index("  x4_unknown.field_0x8 = x2_unknown;")
    assert body[at - 2:at] == ["  var t4 = x5_unknown.field_0x8;",
                               "  var t5 = x3_unknown.field_0x8;"], body
    assert seen.pop("_pin_mem") == [["x5", "x2", "x3", "x4", "x21", "x20"]], seen


#: Six values held, and an `if` whose one arm writes x9, x3 and x0 in that order.
_JOIN_778 = [("ldur", f"x{i}, [x1, #{7 + 8 * i}]") for i in (9, 3, 5, 6, 7, 8)] + [
    ("cbz", "x2, #0x28"), ("add", "x9, x9, #2"), ("add", "x3, x3, #2"),
    ("add", "x0, x3, x5"), ("add", "x0, x0, x6"), ("add", "x0, x0, x7"),
    ("add", "x0, x0, x8"), ("add", "x0, x0, x9"), ("ret", "")]


def test_a_join_sorts_the_registers_its_arms_left_apart_and_no_others(monkeypatch):
    # A join sorted every register either arm holds, to name the few the arms left
    # holding different values in the order of their names, and to put the ones they
    # do not agree on into the joined map in that order. The registers both arms hold
    # as one object are most of them and take no part, so they are left out before
    # the sort.
    seen = _sorted_by(monkeypatch)
    body = _lift_asm(_JOIN_778).split("\n")
    # x0 takes its name before x9, which the arm wrote first
    assert body[:2] == ["  var t0 = x0;", "  var t1;"] and (
        "    t1 = x1.field_0x50 + 2;" in body), body
    assert seen.pop("_phi") == [["x9", "x3", "x0"]], seen
    assert seen.pop("_merge") == [["x9", "x3", "x0"]], seen
    # The join of two maps alone: what the arms do not agree on goes in after what
    # they agree on, in the order of the names.
    V = expr.V
    a, b, dst = expr.State(), expr.State(), expr.State()
    for i in range(3, 20):
        a.reg[f"x{i}"] = b.reg[f"x{i}"] = V(f"x1.field_{i}")
    a.reg["x9"] = V("t1")                           # written on one way
    a.reg["x20"], b.reg["x20"] = V("t3"), V("t4")   # and on both
    b.reg["x21"] = V("t2")                          # held on one way alone
    expr._merge(dst, a, b)
    assert seen.pop("_merge") == [["x9", "x20", "x21"]], seen
    assert list(dst.reg)[-3:] == ["x20", "x21", "x9"] and len(dst.reg) == 19, dst.reg
    assert [dst.reg[r].text for r in ("x20", "x21", "x9")] == ["x20", "x21", "x9"]
    assert all(dst.reg[f"x{i}"] is a.reg[f"x{i}"] for i in range(3, 20) if i != 9)


def _joins_checked_778(monkeypatch):
    """Makes every `_phi` check that it leaves alone the registers its arms hold as one
    object going in. Returns [joins, names given], counted as they are made."""
    real, joins = expr.Lifter._phi, [0, 0]

    def phi(self, st, a, b, *rest):
        alike = [(r, v) for r, v in a.reg.items() if b.reg.get(r) is v]
        out = real(self, st, a, b, *rest)
        assert all(a.reg.get(r) is v and b.reg.get(r) is v for r, v in alike), alike
        joins[0] += 1
        joins[1] += len(out[0])
        return out
    monkeypatch.setattr(expr.Lifter, "_phi", phi)
    return joins


def test_a_join_writes_into_an_arm_s_map_the_register_in_hand_alone(monkeypatch):
    # `_phi` leaves out the registers its arms hold as one object before it starts.
    # That is its loop's own test only while no turn of the loop changes what an arm
    # holds for another register. Held over ordinary bodies, over a join that names
    # two registers with four more held alike, and over one where an arm's map is
    # written: one arm wrote d0, which leaves q0 a value nobody knows, and the join
    # gives that a name in the arm's map (`State.stale_view`).
    joins = _joins_checked_778(monkeypatch)
    for i in range(40):
        expr.lift_function(_ordinary_346(i))
    assert joins[0] >= 16, joins
    assert "var t1;" in _lift_asm(_JOIN_778) and joins[1] >= 2, joins
    joins[:] = [0, 0]
    named, mint = [], expr.Lifter._mint_view
    monkeypatch.setattr(expr.Lifter, "_mint_view", lambda self, st: (
        named.append(1), mint(self, st))[1])
    out = _lift_485("""
        stp x29, x30, [x15, #-16]!
        mov x29, x15
        sub x15, x15, #64
        stur q0, [x29, #-56]
        cbz x5, L0
        ldur q0, [x29, #-56]
        b L1
        L0:
        fmov d0, #1.0
        L1:
        cbz x2, L2
        ldur q0, [x20, #39]
        L2:
        stur q0, [x20, #7]
        mov x15, x29
        ldp x29, x30, [x15], #16
        ret
        """)
    assert "if (x5 == 0) {" in out and joins[0] >= 2 and joins[1] >= 1 and named, (
        out, joins, named)


def test_the_joins_of_a_program_leave_alone_what_their_arms_hold_alike(monkeypatch):
    # The same over the joins of real code: every thirteenth function of the fixture.
    _needs_capstone()
    from jadart.disasm import (build_pool_map, disassemble_range, function_name_by_pc,
                               load_instructions)
    joins = _joins_checked_778(monkeypatch)
    image, fr, _hdr = load_instructions(CLEAN)
    names, pool = function_name_by_pc(image, fr), build_pool_map(fr, image.arch)
    for cr in sorted(image.all_ranges, key=lambda c: c.pc_offset)[::13]:
        rows = disassemble_range(image, cr)
        if rows:
            expr.lift_function(_ann(image, rows, names, pool), pool)
    assert joins[0] > 300 and joins[1] > 100, joins


def test_the_width_of_an_access_is_looked_up_in_tables_made_once():
    # Every pass over the frame asks how wide each load and store it meets is, and
    # each asking went down three tuples of mnemonics and built a dict of six
    # registers. Two tables made once say the same as that rule, written out here.
    def rule(mn, reg):
        if mn in ("strb", "sturb", "ldrb", "ldurb", "ldrsb", "ldursb"):
            return 1
        if mn in ("strh", "sturh", "ldrh", "ldurh", "ldrsh", "ldursh"):
            return 2
        if mn in ("ldrsw", "ldursw", "ldpsw"):
            return 4
        return {"x": 8, "d": 8, "w": 4, "s": 4, "h": 2, "b": 1}.get(reg.strip()[:1], 16)
    mns = sorted(expr._WIDTH_BY_MN) + ["ldr", "str", "ldur", "stur", "ldp", "stp",
                                       "ldar", "ldrb ", "LDRB", "mov", ""]
    regs = ["x0", " x1", "w2", "d3", "s4", "h5", "b6", "q7", "v8.16b", "", " ", "sp",
            "wzr", "X0", "\tw9"]
    for mn in mns:
        for reg in regs:
            assert expr._access_width(mn, reg) == rule(mn, reg), (mn, reg)
    assert len(expr._WIDTH_BY_MN) == 15, expr._WIDTH_BY_MN
    made = {i.opname for i in dis.get_instructions(expr._access_width)}
    assert not made & {"BUILD_MAP", "BUILD_CONST_KEY_MAP", "BUILD_TUPLE"}, made

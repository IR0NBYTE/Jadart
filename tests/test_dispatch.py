"""The dispatch table and selector names."""
from helpers import (
    CLEAN, _DISPATCH_358, OBF, _POOL_358, _ann, _ar_571, _capstone_available, _fresh,
    _lift_361, _lift_502, _lift_noted, _needs_capstone, _pair_502, _pool_358, _rows_485,
    _rows_at, _skip,
)


def test_the_object_store_root_run_ends_where_the_dispatch_table_begins():
    """The binary's own confirmation of the root count.

    The count comes from a generated table (tools/gen_objstore.py), so something has to
    check it against the binary. After `count` refs and the two initial-field tables the
    stream must be exactly at the dispatch table, which `dispatch.find_dispatch_table`
    locates from an unrelated invariant: the varint after the table length is the Code
    cluster's first ref id. Two independent anchors agreeing is what makes the count a
    measurement rather than a transcription (#234)."""
    from jadart.disasm import load_instructions
    from jadart.dispatch import find_dispatch_table
    from jadart.stream import ReadStream
    for lib in (CLEAN, OBF):
        image, fr, hdr = load_instructions(lib)
        st = ReadStream(image.data, fr.end_pos)
        for _ in range(hdr.epoch.roots.count):
            st.read_ref_id()
        for _ in range(2):          # the initial field table, then the shared one
            for _ in range(st.read_unsigned()):
                st.read_ref_id()
        found = find_dispatch_table(image.data, fr.end_pos, image.data_length,
                                    fr.code_first_ref, len(image.pcs) + 1)
        assert found is not None, lib
        assert found[0] == st.pos, (lib, found[0], st.pos)


def test_tier34_dispatch_table_is_located_exactly():
    # The serialized dispatch table is anchored, not guessed: the serializer writes the
    # Code cluster's first ref id right after the table length
    # (Serializer::WriteDispatchTable), and jadart derives that same id independently from
    # the alloc walk. Finding a position where they agree pins the table exactly.
    from jadart.disasm import load_instructions
    from jadart.dispatch import find_dispatch_table, _decode_entries
    from jadart.stream import ReadStream
    image, fr, _ = load_instructions(CLEAN)
    assert fr.code_first_ref > 0, "Code cluster first ref not recovered"
    found = find_dispatch_table(image.data, fr.end_pos, image.data_length,
                                fr.code_first_ref, len(image.pcs) + 1)
    assert found is not None, "dispatch table not found"
    pos, entries, end = found
    # the anchor really is the Code cluster's first ref
    st = ReadStream(image.data, pos)
    assert st.read_unsigned() == len(entries)
    assert st.read_unsigned() == fr.code_first_ref
    # The table is the last thing ReadRoots reads, so it runs EXACTLY to the end of the
    # stream. This is exact only because data_length uses Snapshot::length() = stored + 4;
    # it is a byte-exact acceptance gate for a new epoch, not an approximation.
    assert end == image.data_length, (end, image.data_length)
    assert len(entries) > 1000
    assert sum(1 for e in entries if e is not None) > 100
    # every decoded entry indexes a real instructions-table slot
    for e in entries:
        assert e is None or 0 <= e - 1 < len(image.pcs)


def test_tier34_recovers_known_selector_names():
    # Selector names are self-checking: every class that defines a selector must agree on
    # the same offset. The Flutter lifecycle selectors are defined by dozens of independent
    # classes, so their offsets are corroborated many times over.
    from jadart.disasm import load_instructions
    from jadart.dispatch import recover_selectors, ORIGIN_ELEMENT_ARM64
    image, fr, hdr = load_instructions(CLEAN)
    sel = recover_selectors(image, fr, hdr)
    assert len(sel) > 100, f"too few selectors recovered: {len(sel)}"
    names = set(sel.values())
    for expected in ("build", "toString", "createState", "get:hashCode",
                     "initState", "dispose", "paint", "createRenderObject"):
        assert expected in names, f"selector {expected!r} not recovered"
    # a name maps to exactly one offset, and offsets are keyed by the call-site immediate
    assert len(set(sel.keys())) == len(sel)
    build_imm = [k for k, v in sel.items() if v == "build"]
    assert len(build_imm) == 1
    assert build_imm[0] + ORIGIN_ELEMENT_ARM64 > 0


def test_tier34_names_virtual_calls_in_bodies():
    # End to end: a dispatch call whose offset is recovered renders with the source
    # selector name instead of sel_0x<off>.
    if not _capstone_available():
        _skip("  SKIP test_tier34_names_virtual_calls_in_bodies (no capstone)")
    from jadart.disasm import (load_instructions, disassemble_range, function_name_by_pc,
                               build_pool_map)
    from jadart.expr import lift_function, make_arity_resolver
    from jadart.dispatch import recover_selectors
    image, fr, hdr = load_instructions(CLEAN)
    sel = recover_selectors(image, fr, hdr)
    pc_to_name = function_name_by_pc(image, fr)
    pool_map = build_pool_map(fr)
    arity = make_arity_resolver(image)
    fname = {ref: fr.strings.get(nr, "") for ref, nr, ow, kt in fr.functions}

    def lifted(name, pc=None):
        for ref, cr in image.code_ranges.items():
            if fname.get(ref) == name and pc in (None, cr.pc_offset):
                return "\n".join(lift_function(
                    _ann(image, disassemble_range(image, cr), pc_to_name, pool_map),
                    pool_map, receiver={"x1": "this"}, arity=arity, selectors=sel))
        raise AssertionError(f"{name} not present in the corpus")
    # A `build` that hands its work to a builder held in a field: one virtual call.
    hit = lifted("build", 0x14a2f0)
    assert "this.field_0x40.build(" in hit, hit
    assert "sel_" not in hit, hit
    # findRenderObject is `RenderObject? findRenderObject() => renderObject;` upstream,
    # and it was named so until #128: its offset is also the offset of `handleTapUp`,
    # `encodeMethodCall` and `get:notify`, which the table packs into rows of other
    # classes, so the immediate alone does not say which one it calls.
    hit = lifted("findRenderObject")
    assert "this.sel_" in hit and ".renderObject" not in hit, hit


def test_tier34_degrades_honestly_when_names_are_stripped():
    # --obfuscate removes the identifiers the vote needs, so there is nothing to corroborate
    # and jadart must fall back to sel_0x<off> rather than invent names.
    from jadart.disasm import load_instructions
    from jadart.dispatch import recover_selectors
    image, fr, hdr = load_instructions(OBF)
    sel = recover_selectors(image, fr, hdr)
    assert len(sel) < 20, f"obfuscated build should yield almost no names, got {len(sel)}"


def test_tier3_no_crash_over_sample():
    # The full annotate + strip + build_cfg + structure + lift pipeline must not raise on
    # any real function (register reuse, bare loads, indirect calls, irreducible regions).
    if not _capstone_available():
        _skip("  SKIP test_tier3_no_crash_over_sample (no capstone)")
    from jadart.disasm import (load_instructions, disassemble_function,
                               function_name_by_pc, build_pool_map)
    from jadart.expr import lift_function, make_arity_resolver
    from jadart.dispatch import recover_selectors
    image, fr, hdr = load_instructions(CLEAN)
    pc_to_name = function_name_by_pc(image, fr)
    pool_map = build_pool_map(fr)
    arity = make_arity_resolver(image)
    selectors = recover_selectors(image, fr, hdr)
    ran = 0
    for ref, nr, ow, kt in fr.functions:
        dis = disassemble_function(image, ref)
        if not dis:
            continue
        lift_function(_ann(image, dis, pc_to_name, pool_map), pool_map, arity=arity,
                      selectors=selectors)
        ran += 1
        if ran >= 1500:
            break
    assert ran >= 1000, "sample too small to be meaningful"


    # ...and the list is printed now that the inner `if` names what it loaded (#409):
    # it printed `sub_0x200(x1, t0)`, the x1 the function came in with, and then
    # `sub_0x200(...)` (#358).


def test_a_dispatch_offset_other_selectors_share_is_not_named():
    # The dispatch table is packed by row displacement, so selectors whose classes never
    # meet can take the same offset, and a call site's immediate does not say which of
    # them it calls. The clean build's 0x9c0e8 tests a bool and printed
    # `.textScaleFactor`, a double getter (#128).
    from jadart.disasm import (load_instructions, disassemble_range, function_name_by_pc,
                               build_pool_map)
    from jadart.expr import lift_function, make_arity_resolver
    from jadart.program import EntryNames
    from jadart import dispatch as D
    image, fr, hdr = load_instructions(CLEAN)
    sel = D.recover_selectors(image, fr, hdr)
    # 133 before the vm snapshot was read (#364): `==`, `[]` and `[]=` are its strings.
    assert len(sel) == 136 and "build" in sel.values()
    assert (sel[0], sel[-0xfc2], sel[-0xdc5]) == ("==", "[]", "[]=")
    # `renderObject` shares -0xff2 with `handleTapUp`, `encodeMethodCall` and
    # `get:notify`, each defined in a class whose only row is there; `controller.stream`
    # printed `.maximumSize`, as `_StreamController.stream`, defined in an abstract class,
    # which has no row of its own, is at that offset too.
    assert -0xff2 not in sel and "get:maximumSize" not in sel.values()
    # A function of an abstract class fills its subclasses' rows, not one above its
    # offset: these names were dropped for a sharer that was not there. And a function
    # that fits more than one offset is at its own selector's where the vote gives one.
    for nm in ("get:side", "get:alpha", "isScheme", "updateDependencies", "dispose",
               "didUpdateWidget"):
        assert nm in sel.values(), nm
    # A sharer with no name, or one that fits more than one offset, is a sharer: 122
    # calls of `.length` printed `.perform()`, `table._checkSum` `.visitChildren`,
    # `delegate.isSupported` `.asByteData`, `observer.didChangeTextScaleFactor` `.mount`.
    for nm in ("perform", "decodeMethodCall", "visitChildren", "asByteData", "mount"):
        assert nm not in sel.values(), nm
    # -0xfeb is also a Focus getter whose code is a `return false` another function
    # owns, invisible to the table's functions. The double getter's name is kept, and a
    # call site that reads the result from x0 is not given it.
    assert sel.get(-0xfeb) == "get:textScaleFactor"
    # The placement, on a table small enough to read: A (abstract, cid 10) defines f,
    # its subclass C (cid 12) overrides f, B (cid 11) inherits it. f fills B's row only,
    # at offset 5, where g, defined in D (cid 20), sits too; h, in E (cid 30), alone.
    from types import SimpleNamespace
    fr0 = SimpleNamespace(
        classes=[(1, 0, 10, 101), (2, 0, 11, 102), (3, 0, 12, 102), (4, 0, 20, 0),
                 (5, 0, 30, 0)],
        types={102: 10}, class_state={10: D._ABSTRACT},
        functions=[(50, 60, 1, 0), (51, 60, 3, 0), (52, 61, 4, 0), (53, 62, 5, 0)],
        names={60: "get:f@1", 61: "g", 62: "h"})
    rows0 = {0: [16], 1: [17], 2: [25], 3: [37]}
    slots0 = {50: 0, 51: 1, 52: 2, 53: 3}
    cids0 = {ref: cid for ref, _n, cid, _s in fr0.classes}
    placed0, _maybe0, _parents0, _defines0 = D._placements(fr0, rows0, slots0, {}, cids0)
    assert {f[0] for f in placed0[5]} == {"get:f@1", "g"}, dict(placed0)
    assert {f[0] for f in placed0[7]} == {"h"}, dict(placed0)
    assert sorted(f[3] for f in placed0[5] if f[0] == "get:f@1") == [50, 51]
    # A function with no name is another selector, unless a class above it defines the
    # one at that offset: get:n in N1 (10) and N2 (11) at offset 5 shares it with one in
    # U (20); M3 (32), below M1, overrides get:m (offset 3) with one.
    fr1 = SimpleNamespace(
        classes=[(1, 0, 10, 0), (2, 0, 11, 0), (3, 0, 20, 0), (4, 0, 30, 0),
                 (5, 0, 31, 0), (6, 0, 32, 106)],
        types={106: 30}, class_state={}, patch_class={},
        functions=[(50, 60, 1, 0), (51, 60, 2, 0), (52, 61, 3, 0), (53, 62, 4, 0),
                   (54, 62, 5, 0), (55, 61, 6, 0)],
        names={60: "get:n", 61: "", 62: "get:m"},
        codes=[(0, ref, ci) for ci, ref in enumerate(range(50, 56))])
    cells = [None] * 40
    for k, slot in ((15, 0), (16, 1), (25, 2), (33, 3), (34, 4), (35, 5)):
        cells[k] = slot + 1
    assert dict(D.build_selector_map(
        cells, fr1, SimpleNamespace(symbol_names={}, pcs=[], first_code=0))) == {
        3: "get:m"}
    # and the symbol table's spelling of a name is the snapshot's selector
    assert D._selector("get:_foo@0150898") == D._selector("_foo") == "_foo"
    assert D._selector("hashCode") == D._selector("get:hashCode")
    if not _capstone_available():
        _skip("  SKIP the call-site half of the shared offset test (no capstone)")
    assert -0xfeb in sel.doubles
    cr = next(c for c in image.code_ranges.values() if c.pc_offset == 0x9c0a8)
    # what each function at the offset is comes from its Function, through EntryNames,
    # which every command that lifts makes over the resolver
    arity = make_arity_resolver(image)
    EntryNames(image, fr, hdr.epoch, arity)
    body = "\n".join(lift_function(
        _ann(image, disassemble_range(image, cr), function_name_by_pc(image, fr),
             build_pool_map(fr)),
        build_pool_map(fr), receiver={"x1": "this"}, arity=arity, selectors=sel))
    # Every function at the offset is a getter, so the call hands over no argument; it
    # printed `(...)` while the table was not asked (#571).
    assert ".sel_m0xfeb() >> 4" in body and "textScaleFactor" not in body, body


def test_a_function_that_hands_back_its_double_argument_returns_d0():
    # `Curve.transform` returns its argument where it is 0.0 or 1.0, and never writes d0
    # itself, so no rule of the function's own code applied and it printed `return x0;`
    # (#127). Its callers read d0, and no call comes before that `ret`.
    from jadart.expr import lift_function

    def lift(said):
        rows = [("fcmp", "d0, #0.0", ""), ("b.eq", "#0x10", ""),
                ("bl", "#0x100", "  ; -> foo"), ("ret", "", ""), ("ret", "", "")]
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, n) for i, (mn, op, n) in enumerate(rows)],
            returns=lambda pc: said)]
    assert lift("d0") == ["if (d0 != 0.0) {", "return foo(...);", "} else {",
                          "return d0;", "}"]
    # Without the callers' word it is not decided.
    assert "return x0;" in lift(None)
    from jadart import expr as E
    from jadart.cfg import build_cfg

    def decide(rows):
        blocks, entry = build_cfg(_rows_at(rows, 0), traps=())
        return E._return_registers(blocks, entry, lambda: "d0")
    # A `ret` a path with a call also reaches, here the second to arrive, is not decided;
    # a stub that gives every register back is no call.
    assert decide([("fcmp", "d0, #0.0"), ("b.eq", "#0x10"), ("nop", ""), ("b", "#0x18"),
                   ("bl", "#0x100"), ("nop", ""), ("ret", "")]) == {}
    assert decide([("fcmp", "d0, #0.0"), ("b.eq", "#0x14"), ("bl", "#0x100"),
                   ("cmp", "x1, #0"), ("b.ne", "#0x8"), ("ret", "")]) == {}
    assert decide([("fcmp", "d0, #0.0"),
                   ("bl", "#0x100", "  ; -> stub _iso_stub_WriteBarrierWrappersStub"),
                   ("ret", "")]) == {8: "d0"}
    # Code the instruction cut left undecoded could hold a call, so a function cut short
    # gets none; and the question is arm64's.
    cut = [("fcmp", "d0, #0.0"), ("b.eq", "#0x40"), ("ret", "")]
    assert decide(cut) == {8: "d0"}
    blocks, entry = build_cfg(_rows_at(cut, 0), traps=(), cut_end=0x100)
    assert E._return_registers(blocks, entry, lambda: "d0") == {}
    blocks, entry = build_cfg(_rows_at([("ret", "")], 0), traps=())
    with E.use_target(E.ARM32):
        assert E._return_registers(blocks, entry, lambda: "d0") == {}

    # A function only the dispatch table calls has no callers to ask, and the other
    # implementations of its selector speak for it: `_Linear.transformInternal` is
    # `mov v1.16b, v0.16b; ret`. They are asked only where the callers say nothing.
    blocks, entry = build_cfg(_rows_at([("mov", "v1.16b, v0.16b"), ("ret", "")], 0),
                              traps=())
    asked = []

    def table(said):
        return lambda: asked.append(1) or said
    def ret_of(said, table):
        return E._return_registers(blocks, entry, lambda: said, None, table)
    assert ret_of(None, table("d0")) == {4: "d0"}
    assert ret_of(None, table("x0")) == {} and ret_of(None, table(None)) == {}
    asked.clear()
    assert ret_of("x0", table("d0")) == {} and not asked
    from jadart.dispatch import Selectors

    def lift_alone(by_table, selectors):
        def returns(pc):
            return None
        if by_table is not None:
            returns.by_table = by_table
        return [ln.strip() for ln in lift_function(
            [(0x40, "mov", "v1.16b, v0.16b", ""), (0x44, "ret", "", "")],
            selectors=selectors, returns=returns)]
    sels = Selectors({0x9c0: "transformInternal"})
    seen = []
    assert lift_alone(lambda pc, s: seen.append((pc, s)) or "d0", sels) == ["return d0;"]
    assert seen and seen[0] == (0x40, sels), seen
    assert lift_alone(lambda pc, s: "x0", sels) == ["return x0;"]
    assert lift_alone(None, sels) == ["return x0;"]
    assert lift_alone(lambda pc, s: "d0", None) == ["return x0;"]       # no table

    # Selectors.peers: the other functions of the family (`entries` key) the one asked
    # about is in, smallest first, at most `limit` of them. One of another family, at
    # the same offset or not, is not a peer.
    sels.entries = {(0x9c0, 1): (0x80, 0x00, 0x40), (0x9c8, 1): (0x00, 0x100),
                    (0x9c0, 2): (0x200,)}
    assert sels.peers(0x00) == [0x80, 0x40, 0x100]
    assert sels.peers(0x00, 1) == [0x80]
    assert sels.peers(0x80) == [0x00, 0x40] and sels.peers(0x200) == []
    assert sels.peers(0x300) == []
    sels.entries = {(0x9d0, 3): (0x00, 0x300)}          # new entries are read anew
    assert sels.peers(0x00) == [0x300]
    # build_selector_map says which functions at an offset share one selector. B (6)
    # and C (7), below the abstract A (5), both define `get:t`, at offset 10, and every
    # concrete class below A holds one of them there: they do. A concrete D (8) below A
    # whose row holds nothing there says they need not; nor do two classes that meet only
    # at the top, Object (1), the way `Animatable` and `ParametricCurve` do.
    from types import SimpleNamespace
    from jadart import dispatch as D

    def families(classes, fns, other=None, abstract=(5,)):
        # fns: (class ref, name) of each function, each with its own code, placed at
        # offset 10 in its class's row; or (class ref, name, offset).
        cid = {ref: c for ref, _n, c, _s in classes}
        fns = [f if len(f) == 3 else (*f, 10) for f in fns]
        fr2 = SimpleNamespace(
            classes=classes, types={101: 1, 102: 5, 103: 6},
            class_state={c: D._ABSTRACT for c in abstract}, patch_class={},
            names={60 + i: nm for i, (_o, nm, _k) in enumerate(fns)},
            functions=[(50 + i, 60 + i, o, 0) for i, (o, _n, _k) in enumerate(fns)],
            codes=[(0, 50 + i, i) for i in range(len(fns))])
        cells = [None] * 40
        for i, (o, _nm, k) in enumerate(fns):
            cells[cid[o] + k] = i + 1
        if other is not None:
            cells[other] = 40                   # a function no class here has
        got = D.build_selector_map(cells, fr2,
                                   SimpleNamespace(symbol_names={}, pcs=[], first_code=0))
        assert got.get(10) == fns[0][1], dict(got)
        return got.families
    below_a = [(1, 0, 1, 0), (2, 0, 5, 101), (3, 0, 6, 102), (4, 0, 7, 102)]
    b_c = [(3, "get:t"), (4, "get:t")]
    assert families(below_a, b_c) == {50: (10, "get:t"), 51: (10, "get:t")}
    assert families(below_a + [(5, 0, 8, 102)], b_c) == {}
    assert families(below_a + [(5, 0, 8, 102)], b_c, other=18) == {}      # D's cell
    at_top = [(1, 0, 1, 0), (2, 0, 5, 101), (3, 0, 6, 101), (4, 0, 7, 101)]
    assert families(at_top, b_c) == {}
    assert families(at_top, b_c, abstract=(1, 5)) == {}     # though every row holds one
    assert families([(1, 0, 1, 0), (2, 0, 5, 101), (3, 0, 6, 0), (4, 0, 7, 0)],
                    b_c) == {}                                 # they share none at all
    # The lowest class they all share, not the lowest two of them do: E (9), below B,
    # meets B at B and C at A, and D's empty row under A says no.
    deep = below_a + [(5, 0, 8, 102), (6, 0, 9, 103)]
    assert families(deep, [(6, "get:t"), (4, "get:t"), (3, "get:t")]) == {}
    # A crafted cycle of superclasses ends, whichever function is on it.
    loop, none = {6: 7, 7: 6}, [None] * 40
    for fs in ([("f", 6, 0, 50), ("f", 9, 1, 51)], [("f", 9, 0, 50), ("f", 6, 1, 51)]):
        assert not D._one_selector(fs, 10, none, loop, {}, set(), [100])
    # A private name keeps its library here: `_t` of two libraries is two selectors,
    # though the offset is named for one.
    assert families(below_a + [(5, 0, 8, 102)],
                    [(3, "_t@1"), (4, "_t@1"), (5, "_t@2")]) == {}
    # The walk is bounded over the whole table: up from B to the top (3 classes) and
    # from C to A (1), then down from A (3).
    old = D._MAX_FAMILY
    try:
        D._MAX_FAMILY = 7
        assert families(below_a, b_c) == {50: (10, "get:t"), 51: (10, "get:t")}
        D._MAX_FAMILY = 6
        assert families(below_a, b_c) == {}
        # ...over every offset: `get:u` at 20 would walk them again.
        b_c_u = b_c + [(3, "get:u", 20), (4, "get:u", 20)]
        D._MAX_FAMILY = 13
        assert len(families(below_a, b_c_u)) == 2
        D._MAX_FAMILY = 14
        assert len(families(below_a, b_c_u)) == 4
    finally:
        D._MAX_FAMILY = old

    # by_table on a made-up image: a peer whose caller reads d0 after the call, and one
    # with no callers whose own code hands back d0, say d0; a peer whose caller reads x0
    # disagrees, and then nothing is said. Nor is the table asked for a function whose
    # own callers read a register, even where they disagree.
    import types
    from jadart.disasm import CodeRange
    from jadart.expr import make_return_resolver

    def bl(pc, to):
        return 0x94000000 | (((to - pc) >> 2) & 0x3FFFFFF)
    RET, NOP, MOV_X1_X0 = 0xD65F03C0, 0xD503201F, 0xAA0003E1
    FMOV_D1_D0, FMOV_D0_D1, MOV_V1_V0 = 0x1E604001, 0x1E604020, 0x4EA01C01
    words = [NOP] * 0x90
    for at, w in ((0x00, RET), (0x04, NOP),                         # A, read as d0
                  (0x40, bl(0x40, 0x00)), (0x44, FMOV_D1_D0), (0x48, RET),
                  (0x80, FMOV_D0_D1), (0x84, RET),                  # B, its own d0
                  (0xC0, RET), (0xC4, NOP),                         # C, read as x0
                  (0x100, bl(0x100, 0xC0)), (0x104, MOV_X1_X0), (0x108, RET),
                  (0x140, MOV_V1_V0), (0x144, RET),                 # asked about
                  (0x180, MOV_V1_V0), (0x184, RET),                 # H, read as both
                  (0x1C0, bl(0x1C0, 0x180)), (0x1C4, FMOV_D1_D0), (0x1C8, RET),
                  (0x200, bl(0x200, 0x180)), (0x204, MOV_X1_X0), (0x208, RET)):
        words[at // 4] = w
    made_up = types.SimpleNamespace(
        arch=None, text=b"".join(w.to_bytes(4, "little") for w in words),
        all_ranges=[CodeRange(0x00, 8, -1), CodeRange(0x40, 12, -1),
                    CodeRange(0x80, 8, -1), CodeRange(0xC0, 8, -1),
                    CodeRange(0x100, 12, -1), CodeRange(0x140, 8, -1),
                    CodeRange(0x180, 8, -1), CodeRange(0x1C0, 12, -1),
                    CodeRange(0x200, 12, -1)])
    _needs_capstone()
    res = make_return_resolver(made_up)
    assert res(0x00) == "d0" and res(0xC0) == "x0" and res(0x140) is None
    assert res(0x180) is None
    sels = Selectors({0x9c0: "transformInternal"})
    sels.entries = {(0x9c0, 1): (0x140, 0x00, 0x80)}
    assert res.by_table(0x140, sels) == "d0"
    sels.entries = {(0x9c0, 1): (0x140, 0x80)}
    assert res.by_table(0x140, sels) == "d0"                       # its own code
    sels.entries = {(0x9c0, 1): (0x140, 0x00, 0x80, 0xC0)}
    assert res.by_table(0x140, sels) is None
    sels.entries = {(0x9c0, 1): (0x140, 0x80), (0x9c0, 2): (0xC0,)}
    assert res.by_table(0x140, sels) == "d0"                       # C is not a peer
    sels.entries = {(0x9c0, 1): (0x180, 0x80), (0x9c8, 1): (0x00, 0x80)}
    fresh = make_return_resolver(made_up)
    assert fresh.by_table(0x180, sels) is None                     # its callers spoke
    assert fresh.by_table(0x00, sels) is None
    # So have more than _MAX_SITES callers, read or not.
    old = E._MAX_SITES
    E._MAX_SITES = 1
    try:
        assert make_return_resolver(made_up).by_table(0x180, sels) is None
    finally:
        E._MAX_SITES = old
    # At most _MAX_SITES of them are asked, the smallest first.
    old = E._MAX_SITES
    E._MAX_SITES = 1
    try:
        sels.entries = {(0x9c0, 1): (0x80, 0xC0, 0x140)}
        assert res.by_table(0x140, sels) == "d0"
    finally:
        E._MAX_SITES = old
    sels.entries = {(0x9c0, 1): (0x140,)}
    assert res.by_table(0x140, sels) is None                       # nobody to ask
    assert res.by_table(0x140, {0x9c0: "transformInternal"}) is None   # a plain dict

    # And on the clean fixture, where `_Linear.transformInternal` printed `return x0;`.
    import jadart
    from jadart.disasm import load_instructions
    from jadart.dispatch import recover_selectors
    image, fr, hdr = load_instructions(CLEAN)
    at = image.anchor_va
    res = make_return_resolver(image)
    assert res(0x28a6c4 - at) is None                  # nothing calls it directly
    sels = recover_selectors(image, fr, hdr)
    assert len(sels.peers(0x28a6c4 - at)) == 5, sels.peers(0x28a6c4 - at)
    assert res.by_table(0x28a6c4 - at, sels) == "d0"
    assert sels.entries and {off for off, _c in sels.entries} <= set(sels)
    size = {cr.pc_offset: cr.size for cr in image.all_ranges}
    for pcs in sels.entries.values():
        assert [size[p] for p in pcs] == sorted(size[p] for p in pcs), pcs
    assert jadart.decompile(CLEAN, "0x28a6c4")[0]["body"] == ["return d0;"]
    body = [ln.strip() for ln in jadart.decompile(CLEAN, "0x177bdc")[0]["body"]]
    # Curve.transform, whose two compares are one condition (#592)
    assert body == ["if (d0 != 0.0 && d0 != 1.0) {",
                    "return ParametricCurve#transform(this);",
                    "} else {", "return d0;", "}"], body


def test_the_callers_a_resolver_reads_say_a_call_hands_back_two_values():
    """Where the resolver says the callee hands back two values, the first is `.$1`
    even where nothing in this function reads the second, and a read of x1 past a
    label is the second value, which nothing in the block says (#502)."""
    two = _pair_502({0x9000})
    got = _lift_502("bl CALL\nstur x0, [x20, #23]\nmov x0, x22\nret\n", two)
    assert got == ["x20.field_0x18 = foo(...).$1;", "return NULL;"], got
    src = ("bl CALL\ncbz x2, L1\nmov x3, #1\nL1:\nstur x1, [x20, #23]\nmov x0, x22\n"
           "ret\n")
    got = _lift_502(src, two)
    assert got == ["x20.field_0x18 = foo(...).$2;", "return NULL;"], got
    # A callee the resolver says can hand back two, read in the block: a site its
    # index does not reach. One it says cannot, a stub's code, is read as before.
    src = "bl CALL\nmov x3, x1\nstur x3, [x20, #23]\nmov x0, x22\nret\n"
    got = _lift_502(src, _pair_502((), {0x9000}))
    assert got == ["x20.field_0x18 = foo(...).$2;", "return NULL;"], got
    got = _lift_502(src, _pair_502((), ()))
    assert got == ["var x1_unknown;", "foo(...);", "x20.field_0x18 = x1_unknown;",
                   "return NULL;"], got
    # The second value handed straight to the next call as its argument: that call
    # prints it, and so the first call is named though no row reads x0 or x1.
    rows = [("bl", "#0x9000", "  ; -> foo"), ("bl", "#0xa000", "  ; -> bar"),
            ("stur", "x0, [x20, #23]"), ("ret", "")]
    got = _lift_noted(rows, returns=two, arity=lambda pc: 1 if pc == 0xa000 else 0)
    assert got == ["var t0 = foo();", "var t1 = bar(t0.$2);", "x20.field_0x18 = t1;",
                   "return t1;"], got
    # The dispatch table speaks for a callee too: another implementation of its
    # selector hands back two, so this one does, though no direct caller of it reads
    # the second.
    from jadart.dispatch import Selectors
    table = Selectors({0x40: "split"})
    by_table = _pair_502()
    by_table.pair_by_table = lambda pc, sel: sel is table and pc == 0x9000
    rows = _rows_485("bl CALL\nstur x0, [x20, #23]\nmov x0, x22\nret\n")
    got = _lift_noted(rows, 0x1000, returns=by_table, selectors=table)
    assert got == ["x20.field_0x18 = foo(...).$1;", "return NULL;"], got
    got = _lift_noted(rows, 0x1000, returns=by_table)
    assert got == ["x20.field_0x18 = foo(...);", "return NULL;"], got
    # Not for a callee that cannot hand back two, whatever the table places beside it.
    by_table.may_pair = lambda pc: False
    got = _lift_noted(rows, 0x1000, returns=by_table, selectors=table)
    assert got == ["x20.field_0x18 = foo(...);", "return NULL;"], got


def test_a_dispatch_call_that_hands_back_two_values_reads_the_second_as_a_field():
    """A call through the dispatch table reads the same registers whatever it lands
    on, and the rows after it reading x1 say it hands back two values (#502)."""
    got = _lift_noted(_DISPATCH_358 + [("mov", "x3, x1"), ("stur", "x3, [x20, #23]"),
                                       ("mov", "x0, x22"), ("ret", "")])
    assert got == ["x20.field_0x18 = x1.sel_0x40(...).$2;", "return NULL;"], got
    got = _lift_noted(_DISPATCH_358 + [("stur", "x0, [x20, #23]"), ("mov", "x0, x22"),
                                       ("ret", "")])
    assert got == ["x20.field_0x18 = x1.sel_0x40(...);", "return NULL;"], got
    # A getter hands back what its function does. A setter hands back nothing, so x1
    # read after one is a register the call destroyed, with the name that says so.
    from jadart.dispatch import Selectors
    tail = [("mov", "x3, x1"), ("stur", "x3, [x20, #23]"), ("mov", "x0, x22"),
            ("ret", "")]
    got = _lift_noted(_DISPATCH_358 + tail, selectors=Selectors({0x40: "get:value"}))
    assert got == ["x20.field_0x18 = x1.value.$2;", "return NULL;"], got
    got = _lift_noted(_DISPATCH_358 + tail, selectors=Selectors({0x40: "set:value"}))
    assert got == ["var x1_unknown;", "x1.value = ...;", "x20.field_0x18 = x1_unknown;",
                   "return NULL;"], got
    # A call through the table with no receiver to print.
    got = _lift_noted(_DISPATCH_358[2:] + tail)
    assert got == ["var t0 = dispatch(...);   // virtual dispatch",
                   "x20.field_0x18 = t0.$2;", "return NULL;"], got


def test_a_function_that_hands_back_two_values_returns_both():
    """benchMakePair, `(int, String) benchMakePair(int id, String name) => (id, name)`,
    is `mov x0, x1; mov x1, x2; lsl x2, x0, #1; mov x0, x2; ret` and printed `return
    a0 << 1;`: the second value was dropped. Where the function hands back two, its
    `ret` reads x1 too, so a value written there is live up to it on every path, and
    the return prints both (#502)."""
    me = _pair_502({0x1000})
    got = _lift_502("mov x0, x1\nmov x1, x2\nlsl x2, x0, #1\nmov x0, x2\nret\n", me)
    assert got == ["return (x1 << 1, x2);"], got
    # Live up to the `ret`: the two arms each write x1, and the join takes a name.
    src = "cbz x3, L1\nmov x1, #1\nb L2\nL1:\nmov x1, #2\nL2:\nmov x0, x22\nret\n"
    got = _lift_502(src, me)
    assert got == ["var t0;", "if (x3 != 0) {", "t0 = 1;", "} else {", "t0 = 2;", "}",
                   "return (NULL, t0);"], got
    assert _lift_502(src) == ["return NULL;"]
    # A load the next row overwrites the field of is named before the store.
    got = _lift_502("ldur x1, [x2, #7]\nstur xzr, [x2, #7]\nmov x0, x22\nret\n", me)
    assert got == ["var t0 = x2.field_0x8;", "x2.field_0x8 = 0;",
                   "return (NULL, t0);"], got
    # A function that writes d0 has the register of each `ret` decided, and one
    # decided for x0 reads x1 beside it all the same. One decided for d0 hands back
    # that double: the two values are x0 and x1.
    join = "cbz x4, L1\nmov x1, #1\nb L2\nL1:\nmov x1, #2\nL2:\n"
    got = _lift_502("scvtf d0, x3\nstur d0, [x20, #7]\n" + join + "mov x0, x22\nret\n",
                    me)
    assert got == ["x20.field_0x8 = x3.toDouble();", "var t0;", "if (x4 != 0) {",
                   "t0 = 1;", "} else {", "t0 = 2;", "}", "return (NULL, t0);"], got
    got = _lift_502(join + "scvtf d0, x3\nret\n", me)
    assert got == ["return x3.toDouble();"], got
    # No direct caller, as for a function only the dispatch table reaches: the callers
    # of another implementation of its selector say it, where the table is at hand.
    from jadart.dispatch import Selectors
    table = Selectors({0x40: "split"})

    def peers(pc):
        return None
    peers.pair = lambda pc: False
    peers.pair_by_table = lambda pc, sel: sel is table and pc == 0x1000
    rows = _rows_485("mov x0, x1\nmov x1, x2\nlsl x2, x0, #1\nmov x0, x2\nret\n")
    got = _lift_noted(rows, 0x1000, returns=peers, selectors=table)
    assert got == ["return (x1 << 1, x2);"], got
    assert _lift_noted(rows, 0x1000, returns=peers) == ["return x1 << 1;"]


#: A call through the dispatch table at offset 0x40, its result tested by bit 4, the
#: bit that tells false (NULL + 0x30) from true (NULL + 0x20), and a store on one way.
_EQ_361 = """
    ldur x9, [x1, #-1]
    ubfx x9, x9, #0xc, #0x14
    add x30, x9, #0x40
    ldr x30, [x21, x30, lsl #3]
    blr x30
    tbnz w0, #4, L1
    mov x0, x22
    ret
    L1:
    stur x2, [x20, #0x83]
    mov x0, x22
    ret
"""


def test_a_test_of_bit_4_of_what_operator_eq_hands_back_reads_as_the_bool():
    """`set:selectionColor` printed `if ((this.field_0x84.==(a1) >> 4) & 1 == 0)`
    for `if (this.field_0x84 == a1)`: compiled code tests a bool by bit 4, which
    is clear in true and set in false. operator == hands back a bool, so a test
    of bit 4 of its result is the result, `!` of it where the bit is set. A call
    of any other selector is not known to hand back a Bool, and keeps the bit,
    as does a field, whose type the snapshot does not keep (#361)."""
    from jadart.dispatch import Selectors
    eq = Selectors({0x40: "=="})
    body = _lift_361(_EQ_361, selectors=eq)
    assert body[1:3] == ["if (x1.==(...)) {", "return NULL;"], body
    body = _lift_361(_EQ_361.replace("tbnz", "tbz"), selectors=eq)
    assert body[1:3] == ["if (!x1.==(...)) {", "return NULL;"], body
    for sel, shown in ((Selectors({0x40: "get:isEmpty"}), "x1.isEmpty"),
                       (None, "x1.sel_0x40(...)")):
        body = _lift_361(_EQ_361, selectors=sel)
        assert body[1] == f"if (({shown} >> 4) & 1 == 0) {{", body
    body = _lift_361("""
        ldur w0, [x1, #0x83]
        add x0, x0, x28, lsl #32
        tbz w0, #4, L1
        stur x2, [x20, #0x83]
        L1:
        mov x0, x22
        ret
    """)
    assert body[0] == "if ((x1.field_0x84 >> 4) & 1 != 0) {", body


#: A dispatch call through offset 0x40 with its receiver in x1, the class id read last.
_VIA_571 = [("ldur", "x0, [x1, #-1]"), ("ubfx", "x0, x0, #0xc, #0x14"),
            ("add", "x30, x0, #0x40"), ("ldr", "x30, [x21, x30, lsl #3]"),
            ("blr", "x30")]
#: A call to a Dart function whose result is read from x0, which leaves no argument
#: register set, and the result as the receiver of the call after it.
_CALL_571 = [("bl", "#0x9000", "  ; -> foo"), ("mov", "x1, x0")]


def _sent_571(rows, via=_VIA_571, alone=None, fns=None, tail=(), name=None, **kw):
    """What the dispatch call after `rows` prints between its brackets. `fns` is what
    Selectors.reach holds for its offset, a list of selectors, each one a list of (what
    EntryNames._takes says of a function, its entry pc). `alone` is a getter there and,
    for each pc, a function nothing is said of. `tail` is rows past the return and `name`
    the offset's."""
    from jadart.dispatch import Selectors
    table = Selectors({0x40: name} if name else {})
    if alone is not None:
        fns = [[((1, 0), 0x400)]] + [[((6, 6), pc)] for pc in alone]
    kw.setdefault("arity", _ar_571())
    if fns is not None:
        takes, sels = [], []
        for one in fns:
            sels.append(tuple((len(takes) + i, pc) for i, (_t, pc) in enumerate(one)))
            takes += [t for t, _pc in one]
        table.reach = {0x40: tuple(sels), 0x48: ()}
        kw["arity"].takes = takes.__getitem__
    body = _lift_noted(list(rows) + via + [("mov", "x0, x22"), ("ret", "")] + list(tail),
                       selectors=table, **kw)
    call = f".{name or 'sel_0x40'}("
    got = [ln for ln in body if call in ln]
    assert len(got) == 1, body
    return got[0].split(call, 1)[1].rsplit(")", 1)[0]


def test_a_dispatch_call_lists_what_its_block_wrote_for_it():
    """#571: a call through the dispatch table printed `(...)` as soon as an argument
    register was written for it. After a call no register holds anything, so what the
    block writes and nothing reads is the whole list, where nothing past it is set."""
    two = [("ldur", "x2, [x1, #7]")]
    assert _sent_571(_CALL_571 + two) == "t0.field_0x8"
    assert _sent_571(_CALL_571 + two + [("mov", "x3, #6")]) == "t0.field_0x8, 6"
    # the last one written says those before it are arguments too
    assert _sent_571(_CALL_571 + [("add", "x2, x1, #8"), ("ldur", "x3, [x2, #7]")]
                     ).count(",") == 1
    # a constant and a value read back from the frame, past an instruction that is not
    # the allocator's
    assert _sent_571([("stur", "x2, [x29, #-8]")] + _CALL_571
                     + [("ldur", "x2, [x29, #-8]")]) == "x2"
    assert _sent_571(_CALL_571 + [("add", "x2, x22, #0x20")]) == "true"
    # doubles, counted apart
    assert _sent_571(_CALL_571 + [("ldur", "d0, [x1, #7]")]) == "t0.field_0x8"
    # nothing set and nothing written: the receiver alone
    assert _sent_571(_CALL_571) == ""


def test_guard_a_dispatch_call_whose_block_does_not_say_keeps_the_dots():
    """The other side of #571: a list one short, or with a leftover in it, is worse than
    `(...)`."""
    load = ("ldur", "x2, [x1, #7]")
    # nothing took the registers the function was handed: x3 may be handed on (#573)
    assert _sent_571([load]) == "..."
    assert _sent_571([]) == "..."
    # a copy may be the allocator moving a value out of the way, as `evaluate` does
    assert _sent_571(_CALL_571 + [("mov", "x2, x0")]) == "..."
    # x2 has a value and was not written here for this call
    assert _sent_571(_CALL_571 + [load, ("stur", "x2, [x29, #-8]")]) == "..."
    # the flags may be what is wanted of it
    assert _sent_571(_CALL_571 + [("subs", "x2, x0, #8")]) == "..."
    # an x and a V register: which comes first is not said (#155)
    assert _sent_571(_CALL_571 + [load, ("ldur", "d0, [x1, #0xf]")]) == "..."
    # all six: there may be more on the stack
    fill = [("ldur", f"x{r}, [x1, #{8 * r - 1}]") for r in (2, 3, 5, 6, 7)]
    assert _sent_571(_CALL_571 + fill[:4]).count(",") == 3
    assert _sent_571(_CALL_571 + fill) == "..."
    # before 3.4 a register carries no argument
    old = _ar_571()
    old.convention = "stack"
    assert _sent_571(_CALL_571 + [load], arity=old) == "..."
    # a register that is set and past the one written: x3 on one way in only is no
    # argument, on both it may be one
    arms = lambda one: _CALL_571 + [
        ("stur", "x1, [x29, #-8]"), ("cbz", "x0, #0x1018"),
        ("mov", "x3, #1"), ("b", "#0x101c"), one,
        ("ldur", "x1, [x29, #-8]"), load]
    assert _sent_571(arms(("nop", ""))) == "t0.field_0x8"
    assert _sent_571(arms(("mov", "x3, #2"))) == "..."


def test_guard_a_move_at_the_start_of_a_block_is_not_an_argument():
    """#571: the register allocator divides a value's life where a block starts, so a
    constant or a value read back from the frame that only moves precede may be put in
    a register there and read by nothing. `flushLayout` puts `false` in x2 so, in front
    of a call to `get:iterator`. Past any other instruction it is the call's."""
    head = _CALL_571 + [("stur", "x1, [x29, #-8]"), ("cbz", "x0, #0x1010")]
    recv = ("ldur", "x1, [x29, #-8]")
    for row, shown in ((("add", "x2, x22, #0x30"), "false"),
                       (("ldur", "x2, [x29, #-8]"), "t0")):
        assert _sent_571(head + [row, recv]) == "...", row
        assert _sent_571(head + [recv, row]) == "...", row
        late = _VIA_571[:2] + [row] + _VIA_571[2:]
        assert _sent_571(head + [recv], via=late) == shown, row
    # an instruction is one wherever it is
    assert _sent_571(head + [recv, ("ldur", "x2, [x1, #7]")]) == "t0.field_0x8"


def test_guard_only_a_call_that_takes_the_registers_leaves_them_empty():
    """#571: a stub of the VM may keep every register, and one that tests a type keeps
    x1 and x2, so past those x3 or x2 may still hold what the function was handed. The
    double a call hands back is in d0, and may be handed straight on."""
    after = [("ldur", "x1, [x0, #7]"), ("ldur", "x2, [x1, #7]")]
    assert _sent_571([("bl", "#0x9000")] + after) == "t0.field_0x8.field_0x8"
    stub = ("bl", "#0x9000", "  ; -> _iso_stub_WriteBarrierStub")
    assert _sent_571([stub] + after) == "..."
    assert _sent_571([("bl", "#0xa000")] + after) == "..."     # owned by no Function
    assert _sent_571([("ldr", "x9, [x26, #0x258]"), ("blr", "x9")] + after[:1]) == "..."
    # d0 read first, or neither: it may be the result, and an argument
    kept = [("stur", "x1, [x29, #-8]"), ("bl", "#0x9000", "  ; -> foo"),
            ("ldur", "x1, [x29, #-8]")]
    assert _sent_571(kept) == "..."
    via = [("ldur", "x9, [x1, #-1]"), ("ubfx", "x9, x9, #0xc, #0x14"),
           ("add", "x30, x9, #0x40")] + _VIA_571[3:]
    assert _sent_571(kept, via=via) == "..."


def test_a_dispatch_call_whose_offset_takes_the_receiver_alone_lists_nothing():
    """#571: where every function the table places at the offset is a getter, a call
    through it hands over the receiver, and printed `(...)` all the same. A function
    there that takes more is out where the call cannot be to it."""
    assert _sent_571([], alone=()) == ""
    assert _sent_571([("mov", "x2, x1")], alone=()) == ""
    # one that reads a descriptor: the call loaded none
    assert _sent_571([], alone=(0x500,),
                     arity=_ar_571({0x500: (("x1", "x2"), True, None)})) == ""
    # one that reads x3, or d0, which hold nothing at the call
    late = [("stur", "x1, [x29, #-8]")] + _CALL_571
    for reads in ((("x1", "x3"), False, False), (("x1",), False, ("d0",))):
        ar = _ar_571({0x500: reads})
        assert _sent_571(late + [("mov", "x2, x0")], alone=(0x500,), arity=ar) == ""
        assert _sent_571([], alone=(0x500,), arity=ar) == "..."


def test_guard_an_offset_that_may_take_more_than_the_receiver_keeps_the_dots():
    """#571: a function at the offset that reads nothing past x1 may still take an
    argument it ignores, one that is not read says nothing, and what the call's block
    wrote for it is an argument whatever the table says."""
    assert _sent_571([], alone=()) == ""
    assert _sent_571([], alone=(0x500,)) == "..."
    ar = _ar_571()
    ar.entry = lambda pc: None
    assert _sent_571([], alone=(0x500,), arity=ar) == "..."
    assert _sent_571([("ldur", "x2, [x1, #7]")], alone=()) == "..."
    assert _sent_571([("ldur", "d0, [x1, #7]")], alone=()) == "..."
    # pushed words are arguments, and a descriptor counts some
    assert _sent_571([("stp", "x3, x1, [x15]")], alone=()) == "x3"
    assert _sent_571([("ldr", "x4, [x27, #0x10]")], alone=()) == "..."


def test_every_function_an_offset_may_reach_is_named_by_selector():
    """#571: Selectors.reach. An offset has every function that may be placed there,
    those of one name together where one's class is a supertype of the other's. No offset
    is there where a slot of the table has no Function."""
    from types import SimpleNamespace as NS
    from jadart import dispatch as D
    from jadart.program import _KIND_INDEX as K
    # A (5) has B (6) and C (7) below it
    classes = [(1, 0, 1, 0), (2, 0, 5, 101), (3, 0, 6, 102), (4, 0, 7, 102)]
    GET, REG = K["GetterFunction"], K["RegularFunction"]

    def reach(fns, cells=(), drop=(), faces=None):
        """`fns`: (owner, name, offset, kind); a cell is filled for each owner. The
        answer has each function by its index in `fns`."""
        cid = {r: c for r, _n, c, _s in classes}
        index = {50 + i: i + 1 for i in range(len(fns))}
        fr = NS(classes=classes, types={101: 1, 102: 5, 103: 6}, class_state={},
                patch_class={}, names={60 + i: f[1] for i, f in enumerate(fns)},
                functions=[(50 + i, 60 + i, f[0], f[3]) for i, f in enumerate(fns)
                           if i not in drop],
                codes=[(0, 50 + i, i) for i in range(len(fns))], func_code_index=index,
                class_interfaces=faces or {}, arrays={200: (103,)})
        table = [None] * 40
        for i, f in enumerate(fns):
            table[cid[f[0]] + f[2]] = index[50 + i]
        for at, i in cells:
            table[at] = i + 1
        got = D.build_selector_map(table, fr, NS(
            symbol_names={}, pcs=[], first_code=0)).reach
        return {off: sorted("".join(str(r - 50) for r, _k in one) for one in sels)
                for off, sels in got.items()}
    # B's and C's `t` override nothing of each other's: two selectors, for all this knows
    b, c, a = (3, "get:t", 10, GET), (4, "get:t", 10, GET), (2, "get:t", 10, GET)
    assert reach([b, c]) == {10: ["0", "1"]}
    # A's joins them, and so does an interface
    assert reach([b, c, a]) == {10: ["012"]}
    assert reach([b, c], faces={4: 200}) == {10: ["01"]}
    # another name at the offset is another selector
    m = (4, "take", 10, REG)
    assert reach([b, m]) == {10: ["0", "1"]}
    # a dropped Function: nothing says what the slot takes, or where it is
    assert reach([b, c], drop=(1,)) == {}
    # A's `take` fits no offset, C's cell in its row being another function's, whose
    # own `take` was dropped: it may be anywhere its row is full and holds it
    a = (2, "take", 10, REG)
    assert reach([b, a, (4, "other", 20, GET)], cells=[(17, 2)])[10] == [
        "0", "1", "2"]


def _reach_of_siblings(n, joined=()):
    """Selectors.reach of a table where `n` classes under one abstract class each define
    `get:t` at offset 10, as the positions of the functions in each selector. `joined`
    are positions whose classes share an interface, the class of position 0."""
    from types import SimpleNamespace as NS
    from jadart import dispatch as D
    from jadart.program import _KIND_INDEX as K
    # class refs 1000.., class ids 100.., each one's supertype (type 500) is class id 5
    classes = [(1, 0, 5, 0)] + [(1000 + i, 0, 100 + i, 500) for i in range(n)]
    fr = NS(classes=classes, types={500: 5, 501: 100}, class_state={5: D._ABSTRACT},
            patch_class={}, names={3000 + i: "get:t" for i in range(n)},
            functions=[(2000 + i, 3000 + i, 1000 + i, K["GetterFunction"])
                       for i in range(n)],
            codes=[(0, 2000 + i, i) for i in range(n)],
            func_code_index={2000 + i: i + 1 for i in range(n)},
            class_interfaces={1000 + i: 600 for i in joined}, arrays={600: (501,)})
    table = [None] * (n + 200)
    for i in range(n):
        table[100 + i + 10] = i + 1
    got = D.build_selector_map(table, fr, NS(symbol_names={}, pcs=[], first_code=0))
    return [[r - 2000 for r, _k in one] for one in got.reach[10]]


def test_selectors_of_one_name_are_grouped_in_the_order_their_last_function_has():
    """Functions of one name at one offset are one selector where their classes are one
    above the other, also through a third. A selector stands where the last function
    joined to it does, which is what the tuple order in Selectors.reach was when every
    function was compared with every selector before it."""
    assert _reach_of_siblings(4) == [[0], [1], [2], [3]]
    # 2 implements the class of 0: they are one selector, placed where 2 is
    assert _reach_of_siblings(4, joined=(2,)) == [[1], [0, 2], [3]]
    assert _reach_of_siblings(5, joined=(1, 4)) == [[2], [3], [0, 1, 4]]


def test_grouping_an_offsets_functions_does_not_compare_every_pair():
    """An offset many unrelated classes share under one name, as `toString` and `==`
    do in a large app: the grouping asks each class for the ones above it, once. Counted
    in calls, which doubled with the classes four times over when every pair was
    compared."""
    import sys

    def calls(n):
        seen = [0]

        def count(frame, event, arg):
            seen[0] += event == "call"
        sys.setprofile(count)
        try:
            got = _reach_of_siblings(n)
        finally:
            sys.setprofile(None)
        assert got == [[i] for i in range(n)]
        return seen[0]
    small, large = calls(100), calls(400)
    assert large < 6 * small, (small, large)


def test_the_fixtures_dispatch_calls_agree_with_what_their_offsets_take():
    """#571 on the binaries: `get:current` and `get:iterator` take the receiver alone,
    the offset `[]`, `contains` and `moveNext` share does not, and the obfuscated build
    dropped the Functions that would say."""
    _needs_capstone()
    from jadart.disasm import load_instructions
    from jadart.dispatch import recover_selectors
    sel = recover_selectors(*load_instructions(CLEAN))
    image, fr, hdr = load_instructions(CLEAN)
    name = {r: fr.names.get(n, "") for r, n, _o, _k in fr.functions}
    at = lambda off: {name[one[0][0]] for one in sel.reach[off]}
    assert at(-0xfdb) == {"get:current", "get:fontFamily"}
    assert at(0x975) == {"get:iterator"}
    assert at(-0xfec) == {"get:value", "get:isEmpty", "handleTapCancel"}
    assert at(-0x1000) >= {"moveNext", "[]", "contains"}
    assert recover_selectors(*load_instructions(OBF)).reach == {}


def test_an_offsets_functions_say_how_many_a_dispatch_call_hands_over():
    """#571: what every function the table may place at the offset takes, met with what
    the way in allows. `getRange` is called with x2 and x3 as the function got them and
    printed `(...)`, though each `getRange` reads both and is handed no more."""
    reads = {0x500: (("x1", "x2", "x3"), False, False),
             0x600: (("x1", "x2"), False, False)}
    ar = lambda: _ar_571(dict(reads))
    named = {"name": "getRange"}
    assert _sent_571([], fns=[[((3, 0), 0x500)]], arity=ar(), **named) == "x2, x3"
    # the other functions of its selector say it for one that reads less
    assert _sent_571([], fns=[[((6, 6), 0x500), ((3, 0), 0x600)]],
                     arity=ar(), **named) == "x2, x3"
    # where nothing names the offset a getter may be missing there: the snapshot drops a
    # function whose code another has. What the block wrote is still handed over
    assert _sent_571([], fns=[[((3, 0), 0x500)]], arity=ar()) == "..."
    load = [("ldur", "x9, [x1, #7]"), ("ldur", "x2, [x9, #7]")]
    assert _sent_571(load, fns=[[((2, 0), 0x600)]],
                     arity=ar()) == "x1.field_0x8.field_0x8"
    assert _sent_571(load, fns=[[((3, 0), 0x500)]], arity=ar()) == "..."
    # two selectors that take different lists: the way in has to rule one out
    fns = [[((3, 0), 0x500)], [((2, 0), 0x600)]]
    assert _sent_571([], fns=fns, arity=ar(), **named) == "..."
    late = [("stur", "x1, [x29, #-8]")] + _CALL_571
    assert _sent_571(late + [("mov", "x2, x0")], fns=fns, arity=ar(), **named) == "t0"
    assert _sent_571(late + [("ldur", "x3, [x1, #7]"), ("ldur", "x2, [x29, #-8]")],
                     fns=fns, arity=ar()) == "x1, t0.field_0x8"
    # a setter takes one, in the register of either class
    fns = [[((2, 1), 0x700)]]
    assert _sent_571(_CALL_571 + [("ldur", "d0, [x1, #7]")], fns=fns) == "t0.field_0x8"
    assert _sent_571([], fns=fns) == "..."
    assert _sent_571(late + [("mov", "x2, x0")], fns=fns, **named) == "t0"
    # what a direct call leaves in x3 is no bound: it may be to another function, one with
    # the same code that the snapshot dropped
    returns = lambda pc: None
    returns.handed = lambda pc, arity, allocs: (3, 0)
    assert _sent_571([], fns=[[((6, 6), 0x500)]], arity=ar(), returns=returns,
                     **named) == "..."


def test_guard_functions_that_disagree_with_a_dispatch_call_list_nothing():
    """#571: where no function at the offset can be handed what the block wrote for the
    call, one of the two is not what it was taken for. Where none is there the snapshot
    dropped it, and what the block shows is all there is."""
    load = ("ldur", "x2, [x1, #7]")
    assert _sent_571(_CALL_571 + [load], fns=[[((2, 0), 0x500)]]) == "t0.field_0x8"
    assert _sent_571(_CALL_571 + [load], fns=[[((1, 0), 0x500)]]) == "..."
    assert _sent_571(_CALL_571 + [load], fns=[]) == "t0.field_0x8"
    assert _sent_571([load], fns=[]) == "..."
    # one that takes six may be handed more on the stack, and which of an x and a V
    # register comes first is not said (#155)
    ar = _ar_571({0x500: (("x1", "x7"), False, False),
                  0x600: (("x1", "x2"), False, ("d0",))})
    for fns in [[((6, 0), 0x500)]], [[((2, 1), 0x600)]]:
        assert _sent_571([], fns=fns, arity=ar, name="take") == "..."


def test_a_register_past_what_a_function_is_handed_holds_nothing_at_its_entry():
    """#571: a closure is called through the stack, so no argument register holds a value
    when it is entered, and a getter has its receiver alone. A call through the table
    printed `(...)` in both, for what might have been handed on."""
    def ar(*most):
        got = _ar_571()
        got.entered = lambda pc: most
        return got
    load = [("ldur", "x9, [x1, #0xf]"), ("ldur", "x2, [x1, #7]")]
    assert _sent_571(load) == "..."
    assert _sent_571(load, arity=ar(1, 0)) == "x1.field_0x8"
    assert _sent_571([], arity=ar(1, 0)) == ""
    assert _sent_571([], arity=ar(1, 1)) == "..."           # it may hand d0 on
    assert _sent_571(load, arity=ar(3, 0)) == "..."         # or x3
    # and by the calls made to it, where its code is no other function's too
    def returns(pc):
        return None
    returns.handed = lambda pc, arity, allocs: (1, 0)
    for alone in (True, False):
        got = ar(6, 6)
        got.alone = lambda pc: alone
        assert _sent_571([], arity=got, returns=returns) == ("" if alone else "...")


def test_a_stub_that_is_a_call_to_the_allocator_leaves_no_register_set():
    """#571: a closure, a list or a record is made by a stub no value is kept in a
    register over, so what is not written after it is no argument. The stubs a slow path
    calls save what is live."""
    after = [("ldur", "x1, [x29, #-8]"), ("ldur", "x9, [x1, #0xf]"),
             ("ldur", "x2, [x1, #7]")]
    for stub, shown in (("AllocateClosureTA", True), ("AllocateArray", True),
                        ("AllocateFloat64Array", True), ("AllocateRecord2", True),
                        ("InitLateStaticField", True), ("CloneContext", True),
                        ("AllocateContext", False), ("AllocateDouble", False),
                        ("AllocateMintSharedWithoutFPURegs", False),
                        ("StackOverflowSharedWithFPURegs", False)):
        rows = [("stur", "x1, [x29, #-8]"),
                ("bl", "#0x9000", f"  ; -> _iso_stub_{stub}Stub")] + after
        assert (_sent_571(rows) != "...") == shown, stub


def test_a_copy_this_call_leaves_nowhere_is_an_argument():
    """#571: a value the block made, moved to an argument register and kept nowhere else,
    is for the call, which destroys it. One the frame holds too, or another argument
    register, may be a value moved out of the way."""
    recv = ("ldur", "x1, [x29, #-8]")
    head = [("stur", "x1, [x29, #-8]")] + _CALL_571[:1]
    assert _sent_571(head + [("mov", "x2, x0"), recv]) == "foo(...)"
    assert _sent_571(head + [("ldur", "x9, [x0, #7]"), ("mov", "x2, x9"), recv]
                     ) == "foo(...).field_0x8"
    assert _sent_571(head + [("stur", "x0, [x29, #-0x10]"), ("mov", "x2, x0"), recv]
                     ) == "..."
    assert _sent_571(head + [("ldur", "x9, [x0, #7]"), ("stur", "x9, [x29, #-0x10]"),
                             ("mov", "x2, x9"), recv]) == "..."
    assert _sent_571(_CALL_571 + [("mov", "x2, x0")]) == "..."
    # read before the call, or a constant, which is as cheap to make again
    assert _sent_571(head + [("mov", "x2, x0"), ("ldur", "x9, [x2, #7]"),
                             ("stur", "x9, [x0, #0xf]"), recv]) == "..."
    # a stub that keeps x0 made nothing
    keeps = ("bl", "#0x9000", "  ; -> _iso_stub_WriteBarrierStub")
    ar = _ar_571()
    ar.entered = lambda pc: (1, 0)
    assert _sent_571([("stur", "x1, [x29, #-8]"), keeps, ("mov", "x2, x0"), recv],
                     arity=ar) == "..."


def test_a_move_right_before_the_call_fills_one_of_its_registers():
    """#571: past the last instruction before a call stand only the moves that put its
    inputs where it takes them. One out of a register the call takes nothing in is an
    argument. One out of another argument register, or a scratch register, may make room
    for them, and one no instruction stands in front of may be of the block before."""
    head = [("stur", "x1, [x29, #-8]")] + _CALL_571[:1] + [
        ("ldur", "x9, [x0, #7]"), ("stur", "x9, [x29, #-0x10]"),
        ("ldur", "x1, [x29, #-8]")]
    late = lambda *rows: _VIA_571[:2] + list(rows) + _VIA_571[2:]
    assert _sent_571(head, via=late(("mov", "x2, x9"))) == "foo(...).field_0x8"
    assert _sent_571(head + [("mov", "x2, x9")]) == "..."      # an instruction after it
    for src, dst in (("x2", "x3"), ("x16", "x2")):
        rows = [(m, op.replace("x9", src)) for m, op, *_ in head[2:]]
        via = late(("mov", f"{dst}, {src}"))
        assert _sent_571(head[:2] + rows, via=via) == "...", src
    # no instruction between the start of the block and the move
    via = [("mov", "x2, x9")] + _VIA_571[2:]
    split = [("ldur", "x0, [x1, #-1]"), ("ubfx", "x0, x0, #0xc, #0x14"),
             ("cbz", "x9, #0x1020")]
    assert _sent_571(head + split, via=via) == "..."


def test_x4_the_body_left_a_value_in_is_no_arguments_descriptor():
    """#571: a class id read into x4 for one dispatch call was taken for the descriptor of
    the call, which printed `get:current(...)`. The compiler loads one from the pool."""
    own = ("ldur", "x4, [x1, #7]")
    assert _sent_571(_CALL_571 + [own], alone=()) == ""
    assert _sent_571([own], alone=()) == ""
    assert _sent_571([("ldr", "x4, [x27, #0x10]")], alone=()) == "..."
    far = [("add", "x4, x27, #9, lsl #12"), ("ldr", "x4, [x4, #0x830]")]
    assert _sent_571(far, alone=()) == "..."
    assert _sent_571([("mov", "x4, #0x40"), ("ldr", "x4, [x27, x4]")], alone=()) == "..."


def test_a_descriptors_count_is_x1_up_where_no_double_can_be_among_them():
    """#571: the descriptor of a dispatch call says two arguments are in registers. They
    are x1 and x2 where d0 holds nothing, whether or not x2 was seen written for the
    call: with a value of its own past the call it printed `(...)`."""
    pool, desc = _pool_358(*_POOL_358), [("ldr", "x4, [x27, #0x48]")]
    kept = [("ldur", "x2, [x1, #7]"), ("stur", "x2, [x29, #-8]")]
    shown = lambda rows: _sent_571(rows + desc, pool_map=pool)
    assert shown(_CALL_571 + kept) == "t0.field_0x8"
    # d0 may be a second argument, and nothing says x2 is no leftover
    assert shown(kept) == "..."
    # x2 holds nothing: the count is not what it was taken for
    assert shown(_CALL_571) == "..."
    # and one past the count is written
    assert shown(_CALL_571 + kept + [("ldur", "x3, [x1, #0xf]")]) == "..."


def test_a_function_that_catches_has_blocks_no_label_starts():
    """#571: a try starts a block with nothing to show for it, and the register allocator
    reads a value back there that is wanted long after. `txnUpdateWhere` of a published
    app reads `this` back into x3 past an `await`, and calls `get:iterator`."""
    late = [("stur", "x1, [x29, #-8]")] + _CALL_571
    catch = [("sub", "x15, x29, #0x20"), ("mov", "x0, x22"), ("ret", "")]
    back = [("mov", "x2, x0"), ("stur", "x2, [x29, #-0x10]"), ("ldur", "x3, [x29, #-8]")]
    copy = [("ldur", "x8, [x1, #7]"), ("stur", "x8, [x29, #-0x10]")]
    moved = _VIA_571[:-1] + [("mov", "x2, x8")] + _VIA_571[-1:]
    made = [("ldur", "x2, [x1, #7]")]
    for rows, via, plain, caught in (
            (back, _VIA_571, "t0, x1", "..."), (copy, moved, "t0.field_0x8", "..."),
            (made, _VIA_571, "t0.field_0x8", "t0.field_0x8")):
        assert _sent_571(late + rows, via=via) == plain
        assert _sent_571(late + rows, via=via, tail=catch) == caught


# ---------------------------------------------------------------------------
# What a call through one offset can land on (`selectors FILE SELECTOR`)
# ---------------------------------------------------------------------------

_FIXTURES = {"arm64": CLEAN, "obf": OBF,
             "x64": CLEAN.replace("clean/", "clean-x64/").replace("arm64-v8a", "x86_64")}


def test_a_selector_is_read_back_from_how_a_call_prints_it():
    from jadart.dispatch import named_in, spelled, spelled_in
    for imm in (0, 1, 0x4def, -0xe6c, -0x1000, 0x12345):
        assert spelled_in(spelled(imm)) == [imm]
    assert (spelled(-0xe6c), spelled(0x4def)) == ("sel_m0xe6c", "sel_0x4def")
    assert spelled_in("var t1 = this.sel_m0xe6c(a1.sel_0x4def(), t2);") == [
        -0xe6c, 0x4def]
    for bad in ("sel_zz", "sel_0x", "sel_m0xe6cq", "xsel_0x10", "build", ""):
        assert spelled_in(bad) == [], bad
    names = {1: "get:value", 2: "set:value", 3: "build", 4: "_go@123", 5: "==", 6: "[]"}
    for text, want in (("get:value", [1]), ("x.value", [1, 2]), ("value", [1, 2]),
                       ("t1.value = ...;", [2]), ("a1.build(t0)", [3]), ("build", [3]),
                       ("x._go(...)", [4]), ("_go@123", [4]), ("_go$123(a1)", [4]),
                       ("_go@999", []), ("==", [5]), ("[]", [6]), ("value(t1)", []),
                       ("uild", []), ("", []), ("(", [])):
        assert named_in(names, text) == want, text


def test_every_cell_a_call_can_jump_to_is_listed_or_counted():
    """The answer of `selectors FILE SELECTOR` against the dispatch table itself: at an
    offset, each concrete class whose cell is filled is under one function that is the
    cell's code and that the class has, or in the rest under that code, and in one of
    the two only. No cell is left out of both."""
    from jadart import dispatch as D
    from jadart.disasm import load_instructions
    for what, lib in _FIXTURES.items():
        image, fr, hdr = load_instructions(lib)
        entries, origin = D.table_entries(image, fr), D.origin_element(image)
        assert origin == (16 if what == "x64" else 4096)
        top = 1 << image.arch.cid_tag_bits
        concrete = {c & 0xFFFFFFFF for _r, _n, c, _s in fr.classes
                    if (c & 0xFFFFFFFF) < top
                    and not fr.class_state.get(c & 0xFFFFFFFF, 0) & D._ABSTRACT}
        up = {c & 0xFFFFFFFF: (fr.types.get(s) or 0) & 0xFFFFFFFF
              for _r, _n, c, s in fr.classes}
        cid = {r: c & 0xFFFFFFFF for r, _n, c, _s in fr.classes}
        home = {r: cid.get(o, cid.get(fr.patch_class.get(o)))
                for r, _n, o, _k in fr.functions}
        listed = left = 0
        imms = [*range(-origin, len(entries) - origin, 97), 0, -0xe6c, 0x4def]
        for got in D.landings(image, fr, hdr, imms):
            want = {c: image.pcs[entries[c + got.offset] - 1] for c in concrete
                    if 0 <= c + got.offset < len(entries)
                    and entries[c + got.offset] is not None}
            seen = {}
            for one in got.selectors:
                for ref, pc, cids in one:
                    assert image.pcs[fr.func_code_index[ref] - 1] == pc
                    for c in cids:
                        seen[c] = pc
                        if c not in up:             # Null's, right under Object
                            assert up[home[ref]] == 0
                            continue
                        while up[c] and c != home[ref]:
                            c = up[c]
                        assert c == home[ref]
            listed += len(seen)
            for pc, (elsewhere, loose) in got.rest.items():
                for c in elsewhere + loose:
                    assert c not in seen
                    seen[c] = pc
                    left += 1
            assert seen == got.cells
            # What is over is a class the vm snapshot holds.
            assert {c: pc for c, pc in seen.items() if c in cid.values()} == want
            assert all(c < hdr.epoch.cid_table.num_predefined
                       for c in seen.keys() - want.keys())
        assert listed > 500 and left > 10000, (what, listed, left)


def test_guard_the_cell_of_a_dropped_twin_is_counted_and_not_explained():
    """`remove` and `removeLast` of one class have the same code, and the snapshot keeps
    `removeLast` alone, which fits offset 20 and no other. The cell at offset 10 is
    `remove`'s: it is no function the list can name, so it has to be counted. The next
    cell is the one `add` of class 6 fills at offset 11, so it is not offset 10's."""
    from types import SimpleNamespace as NS
    from unittest import mock
    from jadart import dispatch as D
    from jadart.program import _KIND_INDEX as K
    kind = K["RegularFunction"]
    # Object (1) has List (5), which Fixed (6) and Growable (7) are under
    classes = [(1, 81, 1, 0), (2, 82, 5, 101), (3, 83, 6, 102), (4, 84, 7, 102)]
    fr = NS(classes=classes, types={101: 1, 102: 5}, class_state={}, patch_class={},
            names={60: "removeLast", 61: "add"},
            functions=[(50, 60, 2, kind), (51, 61, 3, kind)],
            codes=[(0, 50, 0), (0, 51, 1)], func_code_index={50: 1, 51: 2},
            class_interfaces={}, arrays={})
    table = [None] * 60
    for cid in (5, 6, 7):
        table[cid + 20] = 1                         # removeLast, inherited by both
    table[6 + 10] = 1                               # `remove`, which Fixed alone has
    table[7 + 10] = 2                               # Fixed's `add`, at offset 11
    image = NS(pcs=[0x100, 0x200], symbol_names={}, first_code=0, arch=None)
    with mock.patch.object(D, "table_entries", return_value=table):
        at20, at10 = D.landings(image, fr, NS(epoch=None), [20 - 4096, 10 - 4096])
    assert at20.selectors == [[(50, 0x100, [5, 6, 7])]] and not at20.rest
    assert at10.selectors == []
    assert at10.rest == {0x100: ([], [6]), 0x200: ([7], [])}
    assert at10.cells == {6: 0x100, 7: 0x200} and at10.empty == 2


def _placed(rows, classes, functions, faces=None):
    """The Placement of a made-up snapshot, and its functions as {(name, class id): ref}.
    `rows` has {(class id, offset): code_index} for each filled cell, `classes` {class
    id: that of its superclass or None}, an abstract one with a minus, `functions` [(name,
    class id, code_index)] and `faces` {class id: [what it implements]}."""
    from types import SimpleNamespace as NS
    from jadart.dispatch import _ABSTRACT, Placement
    from jadart.program import _KIND_INDEX as K
    table = [None] * 100
    for (cid, off), ci in rows.items():
        assert table[cid + off] in (None, ci), "a cell belongs to one selector"
        table[cid + off] = ci
    up = {abs(c): s for c, s in classes.items()}
    fr = NS(classes=[(100 + c, 0, c, 200 + (s or 0)) for c, s in up.items()],
            types={200 + c: c for c in up}, patch_class={},
            class_state={-c: _ABSTRACT for c in classes if c < 0},
            names={300 + i: fn[0] for i, fn in enumerate(functions)},
            functions=[(400 + i, 300 + i, 100 + fn[1], K["RegularFunction"])
                       for i, fn in enumerate(functions)],
            func_code_index={400 + i: fn[2] for i, fn in enumerate(functions)},
            class_interfaces={100 + c: 500 + c for c in faces or ()},
            arrays={500 + c: [200 + i for i in its] for c, its in (faces or {}).items()})
    image = NS(pcs=list(range(0x100, 0x1000, 0x100)), arch=None)
    return Placement(table, fr, image), {
        fn[:2]: 400 + i for i, fn in enumerate(functions)}


def test_a_function_is_only_where_its_whole_selector_can_be():
    """List (2) defines `add`, and Fixed (3) below it has its own. Their selector is at
    offset 10: at 20 and at 40 List's cell holds its code too, as part of other rows, but
    at 20 Fixed has an empty cell, and at 40 one with code that is not its `add`. Each of
    the two alone fits 40 or 50. And `add` of Set (4), which is above neither and under
    neither, is another selector, whose place tells nothing about theirs."""
    rows = {(2, 10): 1, (3, 10): 2, (2, 20): 1, (2, 40): 1, (3, 40): 9, (3, 50): 2,
            (2, 50): 9, (4, 30): 3}
    fns = [("add", 2, 1), ("add", 3, 2), ("add", 4, 3)]
    place, refs = _placed(rows, {1: None, 2: 1, 3: 2, 4: 1}, fns)
    assert {key: place.offsets(ref) for key, ref in refs.items()} == {
        ("add", 2): {10}, ("add", 3): {10}, ("add", 4): {30}}
    assert place.at(10) == {400: [2], 401: [3]} and place.at(20) == place.at(40) == {}
    assert place.fitting([10, 20, 30, 40, 50]) == {10: [400, 401], 30: [402]}
    # Set implements List: a class takes the selector from each of its supertypes, so the
    # three are one selector, and it has no offset. Then only an empty cell rules one out.
    place, refs = _placed(rows, {1: None, 2: 1, 3: 2, 4: 1}, fns, {4: [2]})
    assert place.selector(400) is place.selector(402)
    rows = {(2, 10): 1, (3, 10): 2, (4, 10): 3, (2, 20): 1, (3, 20): 2, (2, 40): 1}
    place, refs = _placed(rows, {1: None, 2: 1, 3: 2, 4: 1}, fns, {4: [2]})
    assert {place.offsets(ref) for ref in refs.values()} == {frozenset([10])}
    place, refs = _placed(rows, {1: None, 2: 1, 3: 2, 4: 1}, fns)
    assert [place.offsets(ref) for ref in (400, 401, 402)] == [{10, 20}, {10, 20}, {10}]


def test_a_definition_the_snapshot_dropped_takes_no_method_from_its_place():
    """The snapshot holds `add` of List (2) alone, and the cell of Fixed (3) below it has
    code that no function is named for: Fixed's own `add`, dropped. No offset has List's
    code in both cells. What is left is where neither cell is empty, and that is both the
    right one and one that is not. It is never nowhere."""
    rows = {(2, 10): 1, (3, 10): 9, (2, 20): 1, (2, 40): 1, (3, 40): 8}
    place, refs = _placed(rows, {1: None, 2: 1, 3: 2}, [("add", 2, 1)])
    assert place.offsets(400) == {10, 40}
    assert place.at(10) == place.at(40) == {400: [2]}
    # Code of a function with no name is no function the list can say a word about.
    assert place.unknown == {7, 8}
    # A function that is in no cell leaves its class something else there, or nothing.
    place, refs = _placed({(2, 10): 1, (3, 10): 9, (2, 20): 1}, {1: None, 2: 1, 3: 2},
                          [("add", 2, 1), ("add", 3, 5)])
    assert place.offsets(400) == {10} and place.offsets(401) == frozenset()


def test_the_code_of_more_functions_than_are_named_is_said_to_be():
    """Functions with the same code are one Code in the table, and the snapshot may hold
    one of them. So where a name is at fewer cells than the code is in, or two selectors
    have it, calls may land there that no list has. A cell of a class that was dropped is
    no sign of it: nothing of that class was ever made."""
    line = {1: None, 2: 1, 3: 2, 5: 1, 8: 1}
    for rows, fns, twins in (
            ({(2, 10): 1, (3, 10): 1}, [("add", 2, 1)], False),
            ({(2, 10): 1, (3, 10): 1, (5, 40): 1}, [("add", 2, 1)], True),
            ({(2, 10): 1, (3, 10): 1}, [("add", 2, 1), ("put", 2, 1)], True),
            ({(2, 10): 1, (3, 10): 1}, [("add", 2, 1), ("", 2, 1)], True),
            ({(2, 10): 1, (3, 10): 1, (4, 10): 1}, [("add", 2, 1)], False),  # no class 4
            ({(2, 10): 1, (3, 10): 2, (5, 20): 2}, [("add", 2, 1), ("add", 3, 2),
                                                    ("put", 5, 3)], False)):
        place, _refs = _placed(rows, line, fns)
        assert place.twins(0) is twins, (rows, fns)


def test_a_call_lands_on_one_function_only_where_every_cell_is_it():
    """At offset 10 each class that can have an object runs the code at slot 0, whatever
    it is called, and at 20 one of them runs other code. A class of the vm snapshot is one
    that can, and a cell past the instructions is no code."""
    rows = {(2, 10): 1, (3, 10): 1, (2, 20): 1, (3, 20): 7, (4, 30): 90, (7, 10): 2}
    for fns in ([("add", 2, 1)], []):
        place, _refs = _placed(rows, {1: None, 2: 1, 3: 2, 4: 1}, fns)
        assert [place.alone(off) for off in (10, 20, 30, 50)] == [0, None, None, None]
        assert place.alone(10, [5, 6]) == 0 and place.alone(10, [5, 7]) is None


def test_the_functions_of_an_offset_are_the_ones_the_rule_gives():
    """Each function of three fixtures, against Placement's own text worked out the slow
    way: who inherits it, which functions are of its selector, and every offset its code
    is at tried cell by cell. The few selectors with the most cells are left out."""
    from jadart import dispatch as D
    from jadart.disasm import load_instructions
    for lib in (CLEAN, OBF, CLEAN.replace("fixtures/clean", "fixtures/deferred")):
        image, fr, _hdr = load_instructions(lib)
        entries, place = D.table_entries(image, fr), D.placement(image, fr)
        want, left = _by_the_rule(entries, fr, image)
        assert len(want) > 60 and left < 8, (lib, len(want), left)
        for ref, offs in want.items():
            assert place.offsets(ref) == offs, (lib, ref)
        every = place.fitting(range(-5000, len(entries)))
        for off in sorted({off for offs in want.values() for off in offs})[::97]:
            assert sorted(place.at(off)) == sorted(every[off]), (lib, off)


def _by_the_rule(entries, fr, image, most=300_000) -> tuple:
    from collections import defaultdict
    from jadart.dispatch import _ABSTRACT
    from jadart.program import _SELECTOR_KINDS, static_function_refs
    cid = {r: c & 0xFFFFFFFF for r, _n, c, _s in fr.classes}
    top = 1 << image.arch.cid_tag_bits
    up = {cid[r]: fr.types[s] & 0xFFFFFFFF for r, _n, _c, s in fr.classes
          if s in fr.types and cid[r] < top}
    concrete = [c for c in cid.values() if c < top
                and not fr.class_state.get(c, 0) & _ABSTRACT]
    faces = {cid[r]: [fr.types[t] & 0xFFFFFFFF for t in fr.arrays.get(
        fr.class_interfaces.get(r)) or () if t in fr.types] for r in cid}

    def over(c) -> set:
        out, todo = set(), [c]
        while todo:
            d = todo.pop()
            if d not in out:
                out.add(d)
                todo += ([up[d]] if d in up else []) + faces.get(d, [])
        return out

    def line(c) -> list:
        out = []
        while c is not None and c not in out:
            out.append(c)
            c = up.get(c)
        return out
    static, named, fns = static_function_refs(fr), defaultdict(list), {}
    for ref, nr, owner, kind in fr.functions:
        slot, c = fr.func_code_index.get(ref, 0) - 1, cid.get(
            owner, cid.get(fr.patch_class.get(owner)))
        if slot >= 0 and fr.names.get(nr) and c is not None and ref not in static \
                and (kind & 0x1F) in _SELECTOR_KINDS:
            fns[ref] = (c, slot)
            named[fr.names[nr]].append(ref)
    cells = defaultdict(set)
    for k, ci in enumerate(entries):
        cells[None if ci is None else ci - 1].add(k)
    filled = set(range(len(entries))) - cells.pop(None)
    lines, above = {c: line(c) for c in concrete}, {c: over(c) for c, _s in fns.values()}
    out, left = {}, 0
    for refs in named.values():
        homes, heirs = {fns[r][0] for r in refs}, defaultdict(list)
        for c in concrete:
            near = next((d for d in lines[c] if d in homes), None)
            for r in refs if near is not None else ():
                if fns[r][0] == near:
                    heirs[r].append(c)
        todo = set(refs)
        while todo:
            one, edge = [], [todo.pop()]
            while edge:                         # the functions of one selector
                one.append(edge.pop())
                c = fns[one[-1]][0]
                near = {q for q in todo if fns[q][0] in above[c] or c in above[fns[q][0]]}
                todo -= near
                edge += near
            here = [r for r in one if heirs[r] and fns[r][1] in cells]
            if sum(len(cells[fns[r][1]]) * len(heirs[r]) for r in here) > most:
                left += 1
                continue
            may = {k - c for r in here for k in cells[fns[r][1]] for c in heirs[r]}
            may = [o for o in may if all(c + o in filled for r in one for c in heirs[r])]
            full = {o for o in may if all(c + o in cells[fns[r][1]]
                                          for r in here for c in heirs[r])}
            for r in here:
                out[r] = full or {o for o in may if any(c + o in cells[fns[r][1]]
                                                        for c in heirs[r])}
    return out, left


def test_the_calls_through_an_offset_are_the_ones_the_graph_has():
    _needs_capstone()
    from jadart.callgraph import build_index, selector_sites, selectors_called
    from jadart.disasm import load_instructions
    image, fr, _hdr = load_instructions(CLEAN)
    sites = {}
    for caller, found in build_index(image, fr).sites.items():
        for at, off in found:
            sites.setdefault(off, {}).setdefault(caller, []).append(at)
    for off in (*sorted(sites)[::40], 0, -0x1000, -0xe6c, 0x4def):
        assert selector_sites(image, off) == (
            {pc: sorted(at) for pc, at in sites[off].items()}, []), off
    assert selector_sites(image, 0x123456) == ({}, [])
    # Many at once are answered from one pass over the code.
    asked = {*sorted(sites)[::3], *range(40), 0x123456}
    assert selectors_called(image, asked) == asked & sites.keys() != asked


def test_the_calls_through_an_offset_of_x86_64_are_the_ones_tier_3_prints():
    """x86_64 calls `[table + cid * 8 + disp]` in one instruction, and its table starts
    16 cells in."""
    _needs_capstone()
    from jadart.callgraph import selector_sites, selectors_called
    from jadart.disasm import load_instructions, va_of
    from jadart.dispatch import spelled
    lib = _FIXTURES["x64"]
    image, _fr, _hdr = load_instructions(lib)
    assert selectors_called(image, {0x276e, 0x2e84, 0xd, -0xc, 0x123456}) == {
        0x276e, 0x2e84, 0xd, -0xc}
    for imm in (0x276e, 0x2e84, 0xd, -0xc):
        found, bad = selector_sites(image, imm)
        assert found and not bad
        pc = min(found)
        _rc, text, _err = _fresh(["lift", lib, hex(va_of(image, pc))])
        assert text.count(spelled(imm) + "(") >= len(found[pc]), (hex(imm), text)


def test_a_crafted_chain_of_classes_is_not_listed_without_end():
    """Each class of a chain has all before it above it, so a file with 100,000 in a row
    asks for five billion. Past a bound a class lists itself alone. Which classes are at
    or below one is read downwards, and is complete for any chain."""
    from types import SimpleNamespace as NS
    from jadart import dispatch as D
    n = 3000
    fr = NS(classes=[(20_000 + c, 30_000 + c, c, 10_000 + c - 1) for c in range(1, n)],
            types={10_000 + c: c for c in range(1, n)}, class_state={},
            names={30_000 + c: f"C{c}" for c in range(1, n)})
    above = D._above(fr, D._lines(fr, None)[0])
    assert above(40) == set(range(1, 41))
    assert sum(len(above(c)) for c in range(1, n)) < 3_000_000
    for top in (1, n - 9):
        assert D.below_classes(fr, NS(arch=None), ["none", f"C{top}"]) == list(
            range(top, n))
    assert D.below_classes(fr, NS(arch=None), ["none"]) is None


def test_the_table_of_an_old_release_counts_its_code_from_zero():
    """Through 2.15 a cell holds the index of a Code in its cluster, and from 2.16 on the
    code_index, one more (ReadDispatchTable at 2.15.1 and 2.16.0). Read alike, every
    cell of an old build named the function before its own."""
    from types import SimpleNamespace as NS
    from unittest import mock
    from jadart import dispatch as D
    fr = NS(end_pos=0, code_first_ref=1)
    for old, want in ((True, [1, None, 4]), (False, [0, None, 3])):
        image = NS(data=b"x", data_length=1, pcs=[], epoch=NS(code_text_inline=old))
        with mock.patch.object(D, "find_dispatch_table",
                               return_value=(0, [0, None, 3], 1)):
            assert D.table_entries(image, fr) == want

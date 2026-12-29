"""Field names, offsets and types."""
import re
import types

import jadart

from helpers import (
    CLEAN, OBF, _RETURN_ASYNC, _WAYS_425, _ann, _async_lift, _capstone_available,
    _double_408, _lift_358, _lift_485, _lift_json, _lift_noted, _needs_capstone,
    _noted_509, _rows_485, _skip, _thread_365, _without_vm_snapshot,
)


def test_instance_fields_survive_aot_with_their_offsets():
    # The project documented the opposite, "all 401 surviving Field objects are statics"
    # and acted on it by never looking. On the 3.12.2 corpus binary 245 of the 420
    # Field objects are INSTANCE fields, each carrying Smi::New(Field::TargetOffsetOf)
    # (app_snapshot.cc:2238), which is the byte offset in compressed words.
    from jadart.disasm import load_instructions
    from jadart.fields import recover_fields
    image, fr, hdr = load_instructions(CLEAN)
    layout = recover_fields(fr, hdr.arch)
    assert layout.refused == "", layout.refused
    assert layout.placed >= 200, layout.placed
    assert layout.out_of_range == 0, layout.out_of_range
    # _Closure's layout is fixed by the VM (raw_object.h UntaggedClosure), so it is the one
    # class whose recovered offsets can be checked against something other than itself:
    # instantiator/function/delayed type arguments, function, context, hash, in that order.
    closure = next((m for ref, m in layout.by_class.items()
                    if layout.class_name[ref].startswith("_Closure@")), None)
    assert closure is not None
    got = {off: fi.name.split("@")[0] for off, fi in closure.items()}
    assert got.get(0x8) == "_instantiator_type_arguments", got
    assert got.get(0x18) == "_context", got


def test_a_field_offset_outside_its_class_refuses_the_whole_map():
    # Teeth. The offset and the class's instance size are serialised by different clusters,
    # so a field placed outside its own object means one of the two is being misread, and
    # the offsets that DID land inside came out of the same read, so none of them can be
    # trusted either. Shrinking one class's next_field_offset must refuse everything.
    from jadart.disasm import load_instructions
    from jadart.fields import recover_fields
    image, fr, hdr = load_instructions(CLEAN)
    good = recover_fields(fr, hdr.arch)
    assert good.placed > 0
    victim = next(ref for ref in good.by_class if good.by_class[ref])
    cid = next(c & 0xFFFFFFFF for r, _n, c, _s in fr.classes if r == victim)
    saved = fr.class_sizes[cid]
    fr.class_sizes[cid] = (saved[0], hdr.arch.instance_header_words)   # no fields at all
    try:
        bad = recover_fields(fr, hdr.arch)
    finally:
        fr.class_sizes[cid] = saved
    assert bad.placed == 0 and bad.out_of_range > 0, (bad.placed, bad.out_of_range)
    assert "outside" in bad.refused, bad.refused


def test_implicit_getters_load_the_offset_their_field_records():
    # G14, and the reason printing the NAME is defensible rather than merely
    # self-consistent: an ImplicitGetter's body is one load of the field its Function.data
    # points at, so the code generator and the serialiser encode the same number twice.
    if not _capstone_available():
        _skip("  SKIP test_implicit_getters_load_the_offset_their_field_records")
    from jadart.verify import verify_file
    rep = verify_file(CLEAN)
    g = next(g for g in rep.gates if g.gate.startswith("G14"))
    assert g.passed and g.checks >= 20, (g.status, g.checks, g.detail)
    # Teeth: move every recovered offset one slot along and the gate must fire.
    import jadart.fields as F
    saved = F.recover_fields

    def shifted(fr, arch):
        lay = saved(fr, arch)
        for ref in list(lay.offset_of):
            lay.offset_of[ref] += arch.compressed_word_size
        return lay
    # G14 reads fr.smi_values directly, so the perturbation goes there instead.
    from jadart.disasm import load_instructions
    from jadart.verify import run_gates
    from jadart.clusters import walk_alloc
    from jadart.stream import ReadStream
    image, fr, hdr = load_instructions(CLEAN)
    st = ReadStream(image.data, 52)
    st.read_cstring()
    for _ in range(5):
        st.read_unsigned()
    clusters = walk_alloc(st, hdr.num_base_objects, hdr.num_objects, hdr.num_clusters,
                          epoch=hdr.epoch, is_root_unit=True, arch=hdr.arch)
    for k in list(fr.smi_values):
        fr.smi_values[k] += 1
    gates = run_gates(clusters, fr, hdr, image=image)
    g2 = next(g for g in gates if g.gate.startswith("G14"))
    assert not g2.passed, "shifting every field offset by one slot went unnoticed"


def test_every_allocation_stub_carries_its_owner_classs_own_class_id():
    # The fact the allocation rendering rests on. `Code::owner()` is a Function, a Class
    # or an AbstractType, and the VM makes a CLASS the owner of exactly one kind of
    # code: that class's allocation stub. The stub's body says so independently, because
    # it loads the header word the new object will carry, and bits 12..31 of that word
    # are the class id. Both fixtures: 921 stubs, 921 agreements, 0 disagreements.
    from jadart.disasm import load_instructions
    from jadart.fields import recover_allocations, recover_fields
    for path in (CLEAN, OBF):
        image, fr, hdr = load_instructions(path)
        layout = recover_fields(fr, hdr.arch)
        a = recover_allocations(image, fr, layout)
        assert a.refused == "", a.refused
        assert a.stubs == 921, a.stubs
        assert a.confirmed == a.stubs and a.disagreed == 0, (a.confirmed, a.disagreed)
        assert a.unreadable == 0 and a.size_disagreed == 0 and a.ambiguous == 0, a
        assert len(a.by_pc) >= 900, len(a.by_pc)
        # and the size tag in the same word is the owner's instance size, read from the
        # Class cluster: a second agreement, from a different half of the serialiser
        assert all(s.instance_size % 4 == 0 and s.instance_size >= 8
                   for s in a.by_pc.values())


def test_one_allocation_stub_naming_another_class_refuses_the_whole_map():
    # Teeth, and the same argument `recover_fields` makes about an offset outside its
    # owner: the owner relation is read the same way for all 921, so a stub whose header
    # word names a class other than its owner says the relation is not what this reads it
    # to mean, and the ones that did agree agreed by arithmetic that is equally suspect.
    from jadart.disasm import load_instructions
    from jadart.fields import recover_allocations, recover_fields
    image, fr, hdr = load_instructions(CLEAN)
    layout = recover_fields(fr, hdr.arch)
    good = recover_allocations(image, fr, layout)
    pc = min(good.by_pc)
    word = int.from_bytes(image.text[pc:pc + 4], "little")
    assert word & 0xFF800000 == 0xD2800000, hex(word)       # the MOVZ of the tags word
    bumped = (word ^ (1 << 17)).to_bytes(4, "little")       # imm16 bit 12: class id bit 0
    image.text = image.text[:pc] + bumped + image.text[pc + 4:]
    bad = recover_allocations(image, fr, layout)
    assert bad.disagreed == 1, bad.disagreed
    assert bad.by_pc == {} and "class id" in bad.refused, bad.refused


def test_a_field_is_named_off_an_allocation_and_off_nothing_else():
    # The refusal, which is the half that has to hold. A base the snapshot does not
    # place in a class keeps its byte offset however ordinary the offset looks, and an
    # access OUTSIDE the allocated class drops the attribution for that base entirely
    # rather than naming the one access it could still look up.
    from jadart.expr import lift_function
    from jadart.fields import AllocLayout, AllocSite
    site = AllocSite(class_ref=1, name="Point", fields={8: "x", 0xc: "y"},
                     instance_size=0x10)
    allocs = AllocLayout(by_pc={0x100: site})
    #  bl 0x100  -> new Point();  then a store into each of its two fields, four bytes
    #  each, which is what a tagged slot is on a compressed-pointer target.
    #  bl 0x200  -> an unnamed call, whose result is a base nothing places in a class
    rows = [("bl", "#0x100"), ("stur", "x1, [x0, #7]"), ("stur", "w2, [x0, #0xb]"),
            ("bl", "#0x200"), ("stur", "x3, [x0, #7]"), ("ret", "")]
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
    out = "\n".join(lift_function(ann, allocs=allocs))
    assert "new Point()" in out, out
    assert re.search(r"\bt\d+\.x = ", out) and re.search(r"\bt\d+\.y = ", out), out
    assert re.search(r"\bt\d+\.field_0x8 = ", out), out       # the unnamed call's result
    # Without the map the body is exactly what it was, byte offsets and a `sub_` label.
    plain = "\n".join(lift_function(ann))
    assert "sub_0x100" in plain and ".x" not in plain, plain
    # An offset past `instance_size` cannot be a field of this class. It prints its
    # offset AND the attribution goes, so the in-range store after it prints one too.
    rows = [("bl", "#0x100"), ("stur", "x1, [x0, #0x27]"), ("stur", "x2, [x0, #7]"),
            ("ret", "")]
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
    dropped = "\n".join(lift_function(ann, allocs=allocs))
    assert "new Point()" in dropped, dropped
    assert ".field_0x28 = " in dropped and ".field_0x8 = " in dropped, dropped
    assert ".x" not in dropped and ".y" not in dropped, dropped


def _cast_body(rows, casts):
    from jadart.expr import lift_function
    ann = [(i * 4, r[0], r[1], r[2] if len(r) > 2 else "") for i, r in enumerate(rows)]
    return "\n".join(lift_function(ann, casts=casts, arch="arm64"))


def _cast_rows(cid=5, head=(), tail=(), after_ret=(),
               stub="-> _iso_stub_DefaultTypeTestStub"):
    """`x2 = x1.field_0x14`, then `x1 as Box`: an inline class-id check that jumps past
    the type-testing stub at 0x400, the Type loaded into x8 off the pool, the stub, and
    after the join `tail`, then both values stored where the body prints them, through
    x20, which the stub does not lose (#510).
    `after_ret` is code no path from the entry reaches. A call to a specialised stub
    carries no name, `stub=""`, as on the fixtures."""
    rows = list(head) + [("ldur", "x2, [x1, #0x13]"), ("mov", "x0, x1"),
                         ("ldur", "x4, [x0, #-1]"), ("ubfx", "x4, x4, #0xc, #0x14"),
                         ("cmp", f"x4, #{cid}")]
    join = (len(rows) + 4) * 4
    rows += [("b.eq", f"#{join:#x}"), ("ldr", "x8, [x27, #0x10]"),
             ("ldr", "x3, [x27, #0x18]"), ("bl", "#0x400", stub)]
    return rows + list(tail) + [("stur", "x2, [x20, #7]"), ("stur", "x5, [x20, #0xf]"),
                                ("ret", "")] + list(after_ret)


def _cast_layout(**kw):
    """Box, class id 5, extended by 6; 7 extends neither, 9 is abstract, 2 is a VM class
    this snapshot does not describe and 30 an id the table leaves unused. The stub at
    0x400 is the shared default one unless `tts` says it is specialised."""
    from jadart.fields import CastClass, CastLayout
    box = CastClass(class_ref=1, name="Box", cid=5, fields={0x14: "next"},
                    subclasses=frozenset({5, 6}), bound=0x20)
    d = dict(by_class={1: box}, pool={0x10: (100, box)}, tts={},
             defaults=frozenset({0x400}), free=frozenset({9}),
             known=frozenset({5, 6, 7, 9}), predefined=4, smi_cid=60, null_cid=3)
    d.update(kw)
    return CastLayout(**d)


def test_a_cast_names_the_fields_of_the_value_it_let_through():
    # The third base whose class is read rather than guessed. A type-testing stub returns
    # only if x0 is assignable to the Type in x8, and an inline check that jumps to the
    # same place proves it for the classes it accepts, so on the edges after the cast,
    # and only there, the value's slots have the class's names. A read BEFORE the cast of
    # the very same slot keeps its offset (#240). x0 is a copy of x1 and the stub gives it
    # back, so the value past the cast prints as x1.
    after = [("ldur", "x5, [x0, #0x13]")]
    out = _cast_body(_cast_rows(tail=after), _cast_layout())
    assert "x20.field_0x8 = x1.field_0x14;" in out, out
    assert "x20.field_0x10 = x1.next;" in out, out
    # A cid no instance can have, an abstract class's, is no counterexample, and nor is
    # one the class table leaves unused above the VM's own.
    for cid in (9, 30):
        out = _cast_body(_cast_rows(cid=cid, tail=after), _cast_layout())
        assert "x1.next" in out, (cid, out)
    # Through a frame slot the value is spilled to across a call, and back.
    out = _cast_body(_cast_rows(head=[("stur", "x1, [x29, #-8]")],
                                tail=[("bl", "#0x800"), ("ldur", "x0, [x29, #-8]")]
                                + after), _cast_layout())
    assert ".next;" in out, out
    # A stub specialised for one type is a Code that Type owns, and the Type has to be
    # the one in x8.
    out = _cast_body(_cast_rows(tail=after, stub=""),
                     _cast_layout(tts={0x400: {100}}, defaults=frozenset()))
    assert ".next;" in out, out
    # A stack check's slow path is cut out of the CFG and rejoins the loop it guards,
    # and its stub gives every live register back, so the join keeps what it knew.
    loop, slow = 0x24, 0x44
    out = _cast_body(_cast_rows(tail=[
        ("ldr", "x16, [x26, #0x38]"), ("cmp", "x15, x16"), ("b.ls", f"#{slow:#x}"),
        ("ldur", "x5, [x0, #0x13]"), ("cbnz", "x5, #0x24")], after_ret=[
        ("bl", "#0x900", "-> _iso_stub_StackOverflowSharedWithoutFPURegsStub"),
        ("b", f"#{loop:#x}")]), _cast_layout())
    assert ".next" in out, out


def test_a_cast_names_nothing_it_does_not_prove():
    # Every refusal leaves the byte offset, which is what the body printed before.
    after = [("ldur", "x5, [x0, #0x13]")]
    join = 0x24
    refused = {
        # an inline check accepting a class that does not extend Box: a counterexample,
        # so the cast seeds nothing at all, not even past its stub
        "outside": _cast_body(_cast_rows(cid=7, tail=after), _cast_layout()),
        # ...and so is an id below the user classes that the table does not hold
        "VM class": _cast_body(_cast_rows(cid=2, tail=after), _cast_layout()),
        # a Type whose class some class implements, which `recover_casts` leaves out
        "implemented": _cast_body(_cast_rows(tail=after), _cast_layout(pool={})),
        # x0 redefined after the cast
        "redefined": _cast_body(_cast_rows(tail=[("mov", "x0, x7")] + after),
                                _cast_layout()),
        # a call between, which may change x0
        "call": _cast_body(_cast_rows(tail=[("bl", "#0x800")] + after), _cast_layout()),
        # a second way into the join that proves nothing about x0
        "join": _cast_body(_cast_rows(head=[("cbz", "x9, #0x28")], tail=after),
                           _cast_layout()),
        # a way in from code the entry does not reach, a catch handler or an unchecked
        # entry, which the runtime enters with registers this cannot see
        "unreached": _cast_body(_cast_rows(tail=after, after_ret=[
            ("mov", "x0, x7"), ("b", f"#{join:#x}")]), _cast_layout()),
        # a specialised stub owned by another Type than the one in x8
        "stub": _cast_body(_cast_rows(tail=after, stub=""),
                           _cast_layout(tts={0x400: {101}}, defaults=frozenset())),
        # a call to a shared stub whose code did not read as a type-testing stub
        "unread stub": _cast_body(_cast_rows(tail=after),
                                  _cast_layout(defaults=frozenset())),
    }
    for why, out in refused.items():
        assert ".next" not in out and ".field_0x14;" in out, (why, out)
    # The box-or-tag check's Mint path is cut too, and it rejoins with x1 overwritten.
    out = _cast_body(_cast_rows(tail=[
        ("mov", "x1, x0"), ("sbfiz", "x3, x4, #1, #0x1f"), ("cmp", "x4, x3, asr #1"),
        ("b.eq", "#0x38"),
        ("bl", "#0x900", "-> _iso_stub_AllocateMintSharedWithoutFPURegsStub"),
        ("ldur", "x5, [x1, #0x13]")]), _cast_layout())
    assert ".next" not in out, out
    # A type-testing stub hands back four registers, whether or not it proves anything,
    # so a copy of the value in x7 is not the value past a second one.
    out = _cast_body(_cast_rows(tail=[
        ("mov", "x7, x0"), ("bl", "#0x900", "-> _iso_stub_TopTypeTypeTestStub"),
        ("ldur", "x5, [x7, #0x13]")]), _cast_layout())
    assert ".next" not in out, out


def test_a_cast_through_the_stub_its_type_holds_names_too():
    # A destination with type arguments is called through the entry point its Type
    # holds, `ldr x9, [x8, #7]; ldr x3, [PP, #k]; blr x9` (GenerateIndirectTTSCall);
    # offset 7 is AbstractType::type_test_stub_entry_point_. A type parameter's resolved
    # type is in x4 and x8 holds the TypeParameter, which is no pool Type, so that call
    # proves nothing; nor does one through x8 when x8 was not read off the pool.
    def rows(load_x8=("ldr", "x8, [x27, #0x10]"), via="x8"):
        out = _cast_rows(tail=[("ldur", "x5, [x0, #0x13]")])
        k = next(i for i, r in enumerate(out) if r[0] == "bl")
        out[k - 2] = load_x8
        out[k - 1] = ("ldr", f"x9, [{via}, #7]")
        out[k] = ("blr", "x9")
        return out

    # The lifter prints the `blr` as a call whose result x0 holds, so the base is a
    # temporary; the name is what the cast proves about the access.
    out = _cast_body(rows(), _cast_layout())
    assert ".next;" in out, out
    for why, r in {"type parameter": rows(via="x4"),
                   "not a pool Type": rows(load_x8=("ldur", "x8, [x7, #0x17]"))}.items():
        out = _cast_body(r, _cast_layout())
        assert ".next" not in out and ".field_0x14;" in out, (why, out)


def test_a_cast_on_each_path_names_the_value_the_join_holds():
    # Two paths that each cast a value of their own into x0 meet with x0 a different
    # value on each, but proven the same class on both, so the join holds a value
    # proven that class. One path that proves nothing leaves nothing proven.
    def cast(load, cid):
        return [load, ("mov", "x0, x2"), ("ldur", "x4, [x0, #-1]"),
                ("ubfx", "x4, x4, #0xc, #0x14"), ("cmp", f"x4, #{cid}")]

    def body(second):
        # 0x00 cbz to the second cast at 0x28; the first at 0x04 joins at 0x24, past
        # its stub, and goes on to the second's join at 0x48.
        rows = [("cbz", "x9, #0x28")] + cast(("ldur", "x2, [x1, #0x13]"), 5) + [
            ("b.eq", "#0x24"), ("ldr", "x8, [x27, #0x10]"),
            ("bl", "#0x400", "-> _iso_stub_DefaultTypeTestStub"), ("b", "#0x48")]
        rows += second + [("b.eq", "#0x48"), ("ldr", "x8, [x27, #0x10]"),
                          ("bl", "#0x400", "-> _iso_stub_DefaultTypeTestStub")]
        assert len(rows) == 18, len(rows)
        return rows + [("ldur", "x5, [x0, #0x13]"), ("stur", "x5, [x20, #7]"),
                       ("ret", "")]

    both = _cast_body(body(cast(("ldur", "x2, [x1, #0x1b]"), 6)), _cast_layout())
    assert "x20.field_0x8 = " in both and ".next;" in both, both
    one = _cast_body(body([("ldur", "x2, [x1, #0x1b]"), ("mov", "x0, x2"),
                           ("ldur", "x4, [x0, #-1]"), ("ubfx", "x4, x4, #0xc, #0x14"),
                           ("cmp", "x4, #7")]), _cast_layout())
    assert ".next" not in one, one


def test_a_cast_name_is_not_printed_in_a_block_a_section_prints_again():
    # #266 prints a block of the body that leads nowhere once more under a section no
    # edge leads into, lifted from the section's own state. Cast names are keyed by
    # address, so a copy would carry the body's name onto a way in no cast proved. It
    # cannot: the copy is a block the section jumps into, a join with a way in the
    # entry does not reach, and such a join knows nothing. Neither the body nor the
    # copy names it, and without the cast the same body names nothing either.
    stub = ("bl", "#0x400", "-> _iso_stub_DefaultTypeTestStub")
    rows = [("ldr", "x8, [x27, #0x10]"), stub,
            ("ldur", "x5, [x0, #0x13]"), ("stur", "x5, [x6, #7]"), ("ret", ""),
            ("sub", "x15, x29, #0x20"), ("b", "#0x8")]
    out = _cast_body(rows, _cast_layout())
    body, _, section = out.partition("// reached by no edge")
    assert section.count("x0.field_0x14") == 1, out
    assert ".next" not in out and "x0.field_0x14" in body, out
    # The same block with no way in from the section is named: the join is the reason.
    named = _cast_body(rows[:5], _cast_layout())
    assert ".next" in named, named


def _cast_loop(n):
    """`x0 as Box` in a loop n times over: each turn casts again, reads a field off the
    value and branches back to the top, so the top is a join of n paths and each brings
    a proof from a cast of its own. The shape that once made each update re-meet every
    path with every cast's provenance, cubic in n."""
    stub = ("bl", "#0x400", "-> _iso_stub_DefaultTypeTestStub")
    rows = [("ldr", "x8, [x27, #0x10]"), stub]
    for _ in range(n):
        rows += [("ldr", "x8, [x27, #0x10]"), stub,
                 ("ldur", "x1, [x0, #0x13]"), ("stur", "x1, [x6, #7]"),
                 ("cbnz", "x3, #0x8")]
    return rows + [("ret", "")]


def test_the_cast_analysis_costs_a_fixed_multiple_of_the_body():
    # Measured against the same body lifted with no cast layout, so the number is the
    # analysis's own share and not the machine's speed. Before the walk swept in reverse
    # postorder and stopped carrying every proving cast, this body took 13.9 s against
    # the plain lift's 0.028 s, 490 times, and now about the same as the plain lift.
    import time
    rows = _cast_loop(200)
    assert len(rows) == 1003, len(rows)

    def cpu(casts):
        best = None
        for _ in range(3):
            t = time.process_time()
            out = _cast_body(rows, casts)
            t = time.process_time() - t
            best = t if best is None else min(best, t)
        return best, out

    plain, _ = cpu(None)
    cast, out = cpu(_cast_layout())
    assert ".next" in out, out[:400]
    assert cast < 4 * plain + 0.05, (cast, plain)


def test_a_body_over_the_cast_work_budget_names_nothing():
    # The guarantee behind the cost: a body that spends its budget is declined whole,
    # which prints the byte offsets the lift printed before and is never wrong.
    from jadart import fields
    after = [("ldur", "x5, [x0, #0x13]")]
    assert ".next" in _cast_body(_cast_rows(tail=after), _cast_layout())
    saved = fields._CAST_WORK_PER_INSN
    try:
        fields._CAST_WORK_PER_INSN = 1
        out = _cast_body(_cast_rows(tail=after), _cast_layout())
    finally:
        fields._CAST_WORK_PER_INSN = saved
    assert ".next" not in out and ".field_0x14;" in out, out


def test_a_type_testing_stub_is_read_for_what_it_accepts():
    # `recover_casts` reads every specialised stub's own code, and one that lets through
    # a class outside its class's subclasses refuses that class: the compiler built it
    # from a hierarchy that has a subtype this one does not. The bodies are the clean
    # fixture's FocusNode stub (0x3b910) and its two shared stubs.
    from jadart.fields import _stub_accepts
    focus = [(0x0, "tbz", "w0, #0, #0x1c"), (0x4, "ldur", "x9, [x0, #-1]"),
             (0x8, "ubfx", "x9, x9, #0xc, #0x14"), (0xc, "sub", "x9, x9, #0x431"),
             (0x10, "cmp", "x9, #2"), (0x14, "b.hi", "#0x1c"), (0x18, "ret", ""),
             (0x1c, "cmp", "w0, w22"), (0x20, "b.ne", "#0x28"), (0x24, "ret", ""),
             (0x28, "ldr", "x16, [x26, #0x280]"), (0x2c, "br", "x16")]
    assert _stub_accepts(focus, 60, 171) == ((171, 171), (0x431, 0x433))
    nullable = [(0x0, "cmp", "w0, w22"), (0x4, "b.eq", "#0x14"),
                (0x8, "ldr", "x24, [x26, #0x1d8]"), (0xc, "ldur", "x16, [x24, #7]"),
                (0x10, "br", "x16"), (0x14, "ret", "")]
    assert _stub_accepts(nullable, 60, 171) == ((171, 171),)
    assert _stub_accepts(nullable[2:5], 60, 171) == ()
    # A bias or a class id too wide for an immediate: dev.labplus.app's Shader stub
    # moves it into a register, com.predidit.kazumi's NextFocusIntent stub shifts it.
    shader = [(0x0, "tbz", "w0, #0, #0x20"), (0x4, "ldur", "x9, [x0, #-1]"),
              (0x8, "ubfx", "x9, x9, #0xc, #0x14"), (0xc, "mov", "x17, #-0x1229"),
              (0x10, "add", "x9, x9, x17"), (0x14, "cmp", "x9, #3"),
              (0x18, "b.hi", "#0x20"), (0x1c, "ret", ""),
              (0x20, "ldr", "x16, [x26, #0x278]"), (0x24, "br", "x16")]
    assert _stub_accepts(shader, 60, 171) == ((0x1229, 0x122c),)
    intent = [(0x0, "tbz", "w0, #0, #0x18"), (0x4, "ldur", "x9, [x0, #-1]"),
              (0x8, "ubfx", "x9, x9, #0xc, #0x14"), (0xc, "cmp", "x9, #1, lsl #12"),
              (0x10, "b.ne", "#0x18"), (0x14, "ret", ""),
              (0x18, "ldr", "x16, [x26, #0x280]"), (0x1c, "br", "x16")]
    assert _stub_accepts(intent, 60, 171) == ((4096, 4096),)
    # The top type's stub returns for anything, and a stub that calls out or writes a
    # register TypeTestABI preserves is not read at all.
    assert _stub_accepts([(0x0, "ret", "")], 60, 171) == ((0, (1 << 20) - 1),)
    assert _stub_accepts([(0x0, "bl", "#0x80"), (0x4, "ret", "")], 60, 171) is None
    assert _stub_accepts([(0x0, "mov", "x1, x9"), (0x4, "ret", "")], 60, 171) is None


def test_the_implemented_bit_agrees_with_every_interface_the_table_names():
    # `MarkImplemented` (class_finalizer.cc) sets Class::is_implemented on every class
    # named as an interface or a mixin and on each of its superclasses. The bit is what
    # the channel reads; the interfaces arrays are a second encoding of it, and one class
    # they name without the bit would refuse the whole channel. So would a class that
    # owns an allocation stub and carries the abstract bit, or a specialised stub that
    # lets through a class outside its own.
    _needs_capstone()                   # load_instructions reads the specialised stubs
    from jadart.disasm import load_instructions
    from jadart.fields import recover_casts, recover_fields
    # 237 and 235 before the vm snapshot was read (#364): a class is cast to by name,
    # and one more closed class on clean and two on obf have theirs from it.
    for path, stubs in ((CLEAN, 238), (OBF, 237)):
        image, fr, hdr = load_instructions(path)
        c = recover_casts(image, fr, recover_fields(fr, hdr.arch))
        assert c.refused == "" and c.contradicted == 0, (c.refused, c.contradicted)
        assert c.iface_checked == 598 and c.iface_unread == 0, c
        assert c.implemented == 333 and c.allocated == 921, (c.implemented, c.allocated)
        assert c.stats == {"stubs of a closed class read": stubs,
                           "classes refused by their own stub": 0}, c.stats
        assert len(c.tts) == stubs and len(c.defaults) == 2, (len(c.tts), c.defaults)


def test_the_recovered_layout_spaces_unboxed_slots_eight_bytes_apart():
    # The strongest evidence that the offsets AND the bitmap are being read right, and it
    # needs no second tool: on a compressed target a tagged slot is 4 bytes and an unboxed
    # double is 8, so the gaps between consecutive recovered offsets of one class have to
    # follow the bitmap. PointerEvent is the case to check because it is mostly doubles:
    # distance@0x58, distanceMax@0x60, ... tilt@0x98, then the tagged tail 0xa0/0xa4/0xa8.
    from jadart.disasm import load_instructions
    from jadart.fields import recover_fields
    image, fr, hdr = load_instructions(CLEAN)
    if hdr.arch.compressed_word_size == hdr.arch.word_size:
        _skip("  SKIP: uncompressed target, every slot is one word")
    layout = recover_fields(fr, hdr.arch)
    ref = next(r for r, n in layout.class_name.items() if n == "PointerEvent")
    own = sorted((off, fi) for off, fi in layout.by_class[ref].items() if not fi.inherited)
    assert len(own) >= 15, len(own)
    checked = 0
    for (a, fa), (b, _fb) in zip(own, own[1:]):
        need = hdr.arch.word_size if fa.unboxed else hdr.arch.compressed_word_size
        # >= and not ==, because a field whose own Field object was tree-shaken leaves a
        # hole; what cannot happen is two fields closer together than the first one's size.
        assert b - a >= need, f"{fa.name}@0x{a:x} unboxed={fa.unboxed} then 0x{b:x}"
        checked += 1
    assert checked >= 14, checked
    names = {fi.name: (off, fi.unboxed) for off, fi in own}
    assert names["distance"] == (0x58, True), names["distance"]
    assert names["transform"][1] is False, names["transform"]


def _accessor_rows(rs):
    return [(0x1000 + i * 4, mn, op) for i, (mn, op) in enumerate(rs)]


def test_the_receiver_is_followed_from_the_entry_convention_and_nowhere_else():
    # #258. The old setter rule took "a store off x1 or x2" for a store into the receiver,
    # and named the slot after the setter. `RenderAnimatedSize.set:reverseDuration` loads
    # its controller into x2 and stores into THAT, and `_DelayedDone.set:next` stores into
    # an error it has just allocated; neither touches its receiver at the offset it wrote.
    # The reader follows parameter 0 from where the convention puts it: x1, or the first
    # pushed argument at entry-SP + 8 * (nargs - 1), through copies, spills and reloads.
    if not _capstone_available():
        _skip("  SKIP test_the_receiver_is_followed_from_the_entry_convention")
    from jadart.fields import _receiver_accesses as acc
    # register convention: a getter that is the load, and one that decompresses it
    assert acc(_accessor_rows([("ldur", "x0, [x1, #7]"), ("ret", "")]), 1) == {("ld", 8)}
    assert acc(_accessor_rows([("ldur", "w0, [x1, #0x17]"),
                               ("add", "x0, x0, x28, lsl #32"), ("ret", "")]), 1) \
        == {("ld", 0x18)}
    # stack convention, frameless: a getter's receiver at [SP], a setter's at [SP + 8]
    assert acc(_accessor_rows([("ldr", "x1, [x15]"), ("ldur", "w0, [x1, #0x17]"),
                               ("ret", "")]), 1) == {("ld", 0x18)}
    assert acc(_accessor_rows([("ldr", "x0, [x15]"), ("ldr", "x1, [x15, #8]"),
                               ("stur", "w0, [x1, #0xf]"), ("ret", "")]), 2) \
        == {("st", 0x10)}
    # with a frame, spilled across a call and reloaded: Tween.set:end's shape
    tween = [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15"),
             ("sub", "x15, x15, #0x10"), ("stur", "x1, [x29, #-8]"),
             ("stur", "x2, [x29, #-0x10]"), ("blr", "x9"),
             ("ldur", "x0, [x29, #-0x10]"), ("ldur", "x1, [x29, #-8]"),
             ("stur", "w0, [x1, #0xf]"), ("mov", "x15, x29"),
             ("ldp", "x29, x30, [x15], #0x10"), ("ret", "")]
    assert acc(_accessor_rows(tween), 2) == {("st", 0x10)}
    # NOT the receiver: a register loaded out of it (set:reverseDuration's shape) ...
    assert acc(_accessor_rows([("ldur", "w2, [x1, #0x67]"),
                               ("add", "x2, x2, x28, lsl #32"),
                               ("stur", "w22, [x2, #0x2b]"), ("ret", "")]), 2) \
        == {("ld", 0x68)}
    # ... the result of an allocation (set:next's shape) ...
    assert acc(_accessor_rows([("bl", "#0x2000"), ("stur", "w2, [x0, #7]"),
                               ("ret", "")]), 2) == set()
    # ... x1 after a call has clobbered it, with nothing reloading it ...
    assert acc(_accessor_rows([("bl", "#0x2000"), ("stur", "w2, [x1, #7]"),
                               ("ret", "")]), 2) == set()
    # ... and a register that holds the receiver on one path into a join only.
    joined = [("cbz", "x3, #0x100c"), ("mov", "x1, x4"), ("stur", "w2, [x1, #7]"),
              ("ret", "")]
    assert acc(_accessor_rows(joined), 2) == set()
    # A receiver access it cannot place is no answer at all, rather than a partial one.
    assert acc(_accessor_rows([("ldr", "w0, [x1, x3]"), ("ret", "")]), 1) is None
    # An offset too big for the displacement goes through a constant register.
    assert acc(_accessor_rows([("mov", "x17, #0x15f"), ("ldr", "w0, [x1, x17]"),
                               ("ret", "")]), 1) == {("ld", 0x160)}


def test_a_hand_written_setter_does_not_name_the_slot_it_stores_to():
    # #258. `set capacity(int value) { _capacity = value; ... }`: Dart forbids a field
    # and a setter of one name in one class, so a hand-written setter's name is not its
    # slot's. main printed `this.capacity = x2;` inside `_Channel.set:capacity`, and 56
    # of the 61 offsets the old rule named on the clean fixture came from such setters.
    # Every name the channel gives now has an IMPLICIT accessor of that name whose own
    # Field is at that offset in that class.
    _needs_capstone()
    from jadart.disasm import load_instructions
    from jadart.fields import recover_accessors, recover_fields
    from jadart.program import _FUNCTION_KINDS
    # Read without the vm snapshot: with it every such Field names itself and the
    # channel has no name left to give on this fixture (#364).
    with _without_vm_snapshot():
        image, fr, hdr = load_instructions(CLEAN)
    layout = recover_fields(fr, hdr.arch)
    acc = recover_accessors(image, fr, layout)
    assert not acc.refused, acc.refused
    channel = next(r for r, n in layout.class_name.items() if n.startswith("_Channel@"))
    assert (acc.by_class.get(channel) or {}).get(0x10) is None, acc.by_class.get(channel)
    for cls in (r for r, n in layout.class_name.items() if n == "TextPainter"):
        got = set((acc.by_class.get(cls) or {}).values())
        assert not got & {"locale", "ellipsis"}, got
    offset_of = {}
    for fref, (kb, vref) in fr.field_meta.items():
        if fr.smi_values.get(vref) is not None and not (kb >> 1) & 1:
            offset_of[fref] = fr.smi_values[vref] * hdr.arch.compressed_word_size
    implicit = {}
    for ref, nr, ow, kt in fr.functions:
        kind = _FUNCTION_KINDS[kt & 0x1F]
        if kind in ("ImplicitGetter", "ImplicitSetter"):
            off = offset_of.get(fr.func_data.get(ref))
            implicit.setdefault((ow, off), set()).add(fr.names.get(nr, "")[4:])
    named = [(cls, off, nm) for cls, offs in acc.by_class.items()
             for off, nm in offs.items()]
    assert len(named) == acc.added >= 5, (len(named), acc.added)
    for cls, off, nm in named:
        assert nm in implicit.get((cls, off), ()), (layout.class_name[cls], off, nm)


def test_an_implicit_accessor_names_its_own_fields_slot():
    # The positive half, and two things the old rule could not reach. An implicit
    # accessor's `data` IS its Field (KernelLoader::GenerateFieldAccessors calls
    # set_accessor_field), and the slots this names are the ones whose Field survives
    # with an offset but whose name is a VM-snapshot string the isolate snapshot never
    # writes. dart:ui's `Color` declares `final double a, r, g, b` in that order, which
    # puts r, g and b at 0x10, 0x18 and 0x20; `_ConstantTickerModeDataListenable`'s only
    # field is `value`, read by a getter whose body is more than the load.
    _needs_capstone()
    from jadart.disasm import load_instructions
    from jadart.fields import recover_accessors, recover_fields
    with _without_vm_snapshot():
        image, fr, hdr = load_instructions(CLEAN)
    layout = recover_fields(fr, hdr.arch)
    acc = recover_accessors(image, fr, layout)
    by_name = {layout.class_name[c]: offs for c, offs in acc.by_class.items()}
    assert by_name.get("Color") == {0x10: "r", 0x18: "g", 0x20: "b"}, by_name.get("Color")
    tick = next(v for k, v in by_name.items()
                if k.startswith("_ConstantTickerModeDataListenable@"))
    assert tick == {0x8: "value"}, tick
    stream = next(v for k, v in by_name.items()
                  if k.startswith("_AsyncStarStreamController@"))
    assert stream == {0xc: "controller", 0x10: "asyncStarBody"}, stream
    # With the vm snapshot read those Fields name themselves (#364): the layout holds
    # the same names before the channel is asked, and the channel has none to add.
    image, fr, hdr = load_instructions(CLEAN)
    layout = recover_fields(fr, hdr.arch)
    color = next(c for c, n in layout.class_name.items() if n == "Color")
    own = {off: fi.name for off, fi in layout.by_class[color].items()}
    assert {off: own.get(off) for off in (0x10, 0x18, 0x20)} == by_name["Color"], own
    acc = recover_accessors(image, fr, layout)
    assert (acc.added, acc.agreed, acc.refused) == (0, 164, ""), acc


def test_the_accessor_names_agree_with_every_field_object_that_speaks():
    # What says the channel reads names rather than inventing them, twice over. Where an
    # implicit accessor's Field names itself, the two names are equal (145 of 145 on the
    # clean fixture, 78 of 78 on the obf one); and the body reaches the receiver at the
    # Field's own offset (84 on clean). The obf fixture names nothing, because the
    # accessor names are obfuscated there too.
    _needs_capstone()
    from jadart.disasm import load_instructions
    from jadart.fields import recover_accessors, recover_fields
    for lib, wants in ((CLEAN, True), (OBF, False)):
        image, fr, _h = load_instructions(lib)
        layout = recover_fields(fr, getattr(image, "arch", None))
        acc = recover_accessors(image, fr, layout)
        assert acc.disagreed == 0 and not acc.refused, f"{lib}: {acc.refused}"
        assert acc.agreed >= 75, (lib, acc.agreed)
        if wants:
            assert acc.agreed >= 140 and acc.body_agreed >= 80, (acc.agreed,
                                                                 acc.body_agreed)
            merged = recover_fields(fr, getattr(image, "arch", None))
            assert merged.add_accessor_names(acc) == acc.added
            base = recover_fields(fr, getattr(image, "arch", None))
            for cls, offs in acc.by_class.items():
                for off in offs:
                    assert off not in (base.by_class.get(cls) or {}), (cls, off)
        else:
            assert acc.added == 0, f"{acc.added} names off an obfuscated build"


def test_one_contradicted_accessor_refuses_the_whole_channel():
    # Teeth, for both encodings. Moving one implicit accessor's Field to another slot
    # makes its body disagree with it, and renaming one Field makes its accessor's name
    # disagree with it; either one has to refuse every name, the rule `recover_fields`
    # applies to an offset outside its owner.
    _needs_capstone()
    from jadart.disasm import load_instructions
    from jadart.fields import recover_accessors, recover_fields
    from jadart.program import _FUNCTION_KINDS
    with _without_vm_snapshot():        # with it the channel adds no name here (#364)
        image, fr, hdr = load_instructions(CLEAN)
    layout = recover_fields(fr, hdr.arch)
    assert recover_accessors(image, fr, layout).added > 0
    getter = next(ref for ref, nr, ow, kt in fr.functions
                  if _FUNCTION_KINDS[kt & 0x1F] == "ImplicitGetter"
                  and fr.names.get(nr, "") == "get:g"
                  and layout.class_name.get(ow) == "Color")
    field = fr.func_data[getter]
    kb, vref = fr.field_meta[field]
    # Point this one Field at the Smi of the next slot along. The Smi itself is shared by
    # every Field at that offset, so it is the Field's ref that moves, not the number.
    nxt = next(r for r, v in fr.smi_values.items() if v == fr.smi_values[vref] + 1)
    fr.field_meta[field] = (kb, nxt)
    try:
        moved = recover_accessors(image, fr, layout)
    finally:
        fr.field_meta[field] = (kb, vref)
    assert moved.disagreed == 1 and moved.added == 0 and "reaches" in moved.refused, moved
    at = next(i for i, (ref, _n, _o) in enumerate(fr.fields)
              if fr.names.get(_n, "") and any(fr.func_data.get(f) == ref
                                              for f, _nr, _ow, kt in fr.functions
                                              if _FUNCTION_KINDS[kt & 0x1F]
                                              == "ImplicitSetter"))
    other = next(n for _r, n, _o in fr.fields if fr.names.get(n, "")
                 and fr.names.get(n) != fr.names.get(fr.fields[at][1]))
    saved_field = fr.fields[at]
    fr.fields[at] = (saved_field[0], other, saved_field[2])
    try:
        renamed = recover_accessors(image, fr, layout)
    finally:
        fr.fields[at] = saved_field
    assert renamed.disagreed == 1 and renamed.added == 0, renamed
    assert "names an implicit accessor after its own Field" in renamed.refused, renamed


# -- #240: the class `this` is, for a method whose owner is a PatchClass --


def _patch_owned(fr, lay):
    """(ref, name, wrapped class ref, kind_tag) of every Function a PatchClass owns."""
    classes = set(lay.class_name)
    return [(ref, fr.names.get(nr, ""), fr.patch_class[ow], kt)
            for ref, nr, ow, kt in fr.functions
            if ow not in classes and fr.patch_class.get(ow) in classes]


def test_a_method_owned_by_a_patch_class_is_given_the_class_it_wraps():
    # `Function.owner` is a Class or a PatchClass, and `Function::Owner` (object.cc:11358)
    # resolves the second to the class it wraps. A PatchClass owns a member whose script
    # is not its class's: what a mixin application takes from its mixin, and what a patch
    # file adds to a core class. Reading the owner as a Class only left those methods
    # with no receiver class, so nothing off `this` in them could carry a name.
    from jadart.disasm import load_instructions
    from jadart.fields import recover_fields
    image, fr, hdr = load_instructions(CLEAN)
    lay = recover_fields(fr, hdr.arch)
    owned = _patch_owned(fr, lay)
    # SemanticsAnnotationsMixin's own source says what the slot is: `late bool
    # _container`, read by describeSemanticsConfiguration, whose owner is a PatchClass.
    ref, cls = next((ref, cls) for ref, nm, cls, _kt in owned
                    if nm == "describeSemanticsConfiguration"
                    and "SemanticsAnnotationsMixin" in lay.class_name[cls])
    names = lay.for_function(ref)
    assert names.get(0x58, "").startswith("_container@"), names
    assert lay.patch_refused == "", lay.patch_refused
    assert lay.patched >= 350, lay.patched
    placed = [f for f in owned if f[0] in lay.func_owner]
    assert len(placed) == lay.patched, (len(placed), lay.patched)
    assert all(lay.func_owner[r] == c for r, _n, c, _kt in placed)
    _needs_capstone()                   # the layout half above is stdlib; the body is not
    cr = image.code_ranges[ref]
    at = f"{image.anchor_va + cr.pc_offset:#x}"
    body = "\n".join(jadart.decompile(CLEAN, at)[0]["body"])
    assert "this._container@" in body and "this._explicitChildNodes@" in body, body
    assert "this.field_0x58" not in body, body
    # A slot of the same object whose Field was tree-shaken keeps its offset, and so does
    # every base that is not the receiver: the hop names a class, not a register.
    assert "a1.field_0x18 = this._explicitChildNodes@" in body, body


def test_a_patch_owner_is_followed_only_for_a_function_that_takes_a_receiver():
    # The hop is a statement about `this`, so it needs the function to have one. A static
    # method or a factory says so in its StaticBit; a closure's first argument is the
    # closure and a forwarder takes its arguments off the stack, which the kind says.
    from jadart.disasm import load_instructions
    from jadart.fields import _RECEIVER_KINDS, recover_fields
    from jadart.program import _FUNCTION_KINDS, static_bit
    for lib in (CLEAN, OBF):
        image, fr, hdr = load_instructions(lib)
        lay = recover_fields(fr, hdr.arch)
        sb = static_bit(fr)
        assert sb is not None
        declined = 0
        for ref, _nm, _cls, kt in _patch_owned(fr, lay):
            takes = (not (kt >> sb) & 1) and _FUNCTION_KINDS[kt & 0x1F] in _RECEIVER_KINDS
            assert (ref in lay.func_owner) == takes, (lib, ref, kt)
            assert bool(lay.for_function(ref)) <= takes, (lib, ref)
            declined += not takes
        assert declined == lay.patch_declined and declined >= 600, (lib, declined)


def test_no_patch_owner_is_followed_where_the_static_bit_does_not_calibrate():
    # The refusal that two of six real apps take. `program.static_bit` solves for the bit
    # and returns None when no single bit fits its witnesses; every caller then treats
    # every function as an instance method, which is the direction that prints a
    # receiver's field name off a static function's first argument. The hop must not add
    # to that: with no bit there is nothing saying which functions take a receiver.
    from jadart.disasm import load_instructions
    from jadart.fields import recover_fields
    from jadart.program import _KIND_INDEX, static_bit
    image, fr, hdr = load_instructions(CLEAN)
    good = recover_fields(fr, hdr.arch)
    assert any(good.for_function(r) for r, *_ in _patch_owned(fr, good)), (
        "nothing is placed with the bit calibrated, so the refusal below says nothing")
    sb = static_bit(fr)
    at = next(i for i, (_r, _n, _o, kt) in enumerate(fr.functions)
              if (kt & 0x1F) == _KIND_INDEX["ImplicitGetter"])
    saved = fr.functions[at]
    fr.functions[at] = saved[:3] + (saved[3] | (1 << sb),)   # one witness contradicts it
    try:
        assert static_bit(fr) is None
        bad = recover_fields(fr, hdr.arch)
        owned = _patch_owned(fr, bad)
    finally:
        fr.functions[at] = saved
    assert bad.patched == 0 and "static bit" in bad.patch_refused, bad.patch_refused
    assert owned and not any(ref in bad.func_owner for ref, _n, _c, _kt in owned)
    assert not any(bad.for_function(ref) for ref, _n, _c, _kt in owned)
    # and the functions a Class owns are where they were, which is all that is left
    class_owned = {ref: ow for ref, _n, ow, _kt in fr.functions if ow in good.class_name}
    assert bad.func_owner == {r: c for r, c in class_owned.items() if c in bad.class_name}
    assert set(good.func_owner) - set(bad.func_owner) == {r for r, *_ in owned
                                                          if r in good.func_owner}


def test_one_patch_owner_its_own_signature_contradicts_places_none_of_them():
    # Teeth, and the second encoding. An instance function's `parameter_types[0]` is its
    # receiver's own type, written by the FunctionType cluster and resolved through a
    # Type's class id, so it shares nothing with `PatchClass.wrapped_class` but the
    # answer. Pointing ONE PatchClass at another class must refuse every hop, on the
    # argument `recover_fields` makes for an offset outside its owner: they were all
    # read the same way.
    from jadart.disasm import load_instructions
    from jadart.fields import _receiver_type_class, recover_fields
    image, fr, hdr = load_instructions(CLEAN)
    good = recover_fields(fr, hdr.arch)
    by_cid = {cid & 0xFFFFFFFF: ref for ref, _n, cid, _s in fr.classes}
    owner_of = {ref: ow for ref, _n, ow, _kt in fr.functions}
    victim = next(ref for ref in good.func_owner
                  if owner_of[ref] in fr.patch_class
                  and _receiver_type_class(fr, ref, by_cid) == good.func_owner[ref])
    patch = owner_of[victim]
    saved = fr.patch_class[patch]
    other = next(ref for ref in good.by_class if ref != saved)
    fr.patch_class[patch] = other
    try:
        bad = recover_fields(fr, hdr.arch)
        owned = _patch_owned(fr, bad)
    finally:
        fr.patch_class[patch] = saved
    assert bad.patch_disagreed >= 1 and bad.patched == 0, bad
    assert "another class" in bad.patch_refused, bad.patch_refused
    assert len(owned) > 300 and not any(bad.for_function(r) for r, _n, _c, _kt in owned)


def test_every_patch_owner_agrees_with_the_receiver_its_signature_declares():
    # N of N on both fixtures, and a control that says the comparison is reading what it
    # claims to: a function a CLASS owns has to agree with its signature as well, which
    # pins `Epoch.ftype_params_index` (one slot off reads result_type or the parameter
    # names, and nothing would agree).
    from jadart.disasm import load_instructions
    from jadart.fields import _RECEIVER_KINDS, _receiver_type_class, recover_fields
    from jadart.program import _FUNCTION_KINDS, static_bit
    for lib, want, control in ((CLEAN, 20, 350), (OBF, 15, 190)):
        image, fr, hdr = load_instructions(lib)
        lay = recover_fields(fr, hdr.arch)
        assert lay.patch_disagreed == 0 and not lay.patch_refused, (lib, lay)
        assert lay.patch_agreed >= want, (lib, lay.patch_agreed)
        sb = static_bit(fr)
        by_cid = {cid & 0xFFFFFFFF: ref for ref, _n, cid, _s in fr.classes}
        agree = differ = 0
        for ref, _nr, ow, kt in fr.functions:
            if ow not in by_cid.values() or (kt >> sb) & 1:
                continue
            if _FUNCTION_KINDS[kt & 0x1F] not in _RECEIVER_KINDS:
                continue
            said = _receiver_type_class(fr, ref, by_cid)
            if said is not None:
                agree += said == ow
                differ += said != ow
        assert differ == 0 and agree >= control, (lib, agree, differ)


# --- a closure names its function and its context (#442) -------------------------------

_CLOSURE_STUB = "  ; -> _iso_stub_AllocateClosureStub"
#: Pool slots that hold a Function, as fields.closure_functions hands them to the lifter:
#: a named one, an anonymous one behind a far load, one with no code, one with no name.
_CLOSURE_SLOTS = {0x20: ("_onTap@77", 0x400), 0x9758: ("<anonymous closure>", 0x500),
                  0x30: ("<anonymous closure>", None), 0x38: ("", 0x600)}


def _closure_slots():
    """An AllocLayout that knows those slots and nothing else."""
    from jadart.fields import AllocLayout
    allocs = AllocLayout()
    allocs.closures = dict(_CLOSURE_SLOTS)
    return allocs


def _closure_lift(rows, pool=None, stub=_CLOSURE_STUB):
    """Tier 3 of `rows` and then a `bl` to a closure allocation stub and a `ret`."""
    from jadart.expr import lift_function
    rows = [(*r, "")[:3] for r in rows] + [("bl", "#0x200", stub), ("ret", "", "")]
    ann = [(i * 4, mn, op, note) for i, (mn, op, note) in enumerate(rows)]
    return [ln.strip() for ln in lift_function(ann, pool, allocs=_closure_slots())]


def test_a_closure_prints_the_function_its_pool_slot_holds_and_its_context():
    # `return new Closure();` named neither the code the closure runs nor what it
    # captured (#442). The stub takes the Function in x1, loaded from the pool, and the
    # context in x2. By name where the Function has one of its own.
    null = ("mov", "x2, x22")
    assert _closure_lift([null, ("ldr", "x1, [x27, #0x20]")]) == [
        "return new Closure(_onTap@77, NULL);"]
    # An anonymous closure is named by where its code is, and so is one with no name.
    # The far load is the form past 0x7ff8, which is where a closure's slot usually is.
    far = [("add", "x1, x27, #9, lsl #12"), ("ldr", "x1, [x1, #0x758]")]
    assert _closure_lift([null] + far) == ["return new Closure(sub_0x500, NULL);"]
    assert _closure_lift([null, ("ldr", "x1, [x27, #0x38]")]) == [
        "return new Closure(sub_0x600, NULL);"]
    # The label a pool map gives the slot is what the walk holds, and is the same slot.
    assert _closure_lift([null] + far, pool={0x9758: "&<anonymous closure>"}) == [
        "return new Closure(sub_0x500, NULL);"]
    # The context the body built, which is what a closure that captures has, and one
    # read out of an object.
    assert _closure_lift([("bl", "#0x100", "  ; -> _iso_stub_AllocateContextStub"),
                          ("mov", "x2, x0"), ("ldr", "x1, [x27, #0x20]")]) == [
        "var t0 = new Context();", "return new Closure(_onTap@77, t0);"]
    assert _closure_lift([("ldur", "w2, [x5, #0xf]"), ("ldr", "x1, [x27, #0x20]")]) == [
        "return new Closure(_onTap@77, x5.field_0x10);"]
    # Each half on its own. A context that prints as a register is not printed: nothing
    # in the body set it, or it came off a slot the walk does not follow, and a register
    # names nothing. Neither is a function with no name and no code.
    for ctx in ([], [("mov", "x2, x5")], [("ldr", "x2, [x29, #0x10]")],
                [("ldur", "x2, [x29, #-8]")]):
        assert _closure_lift(ctx + [("ldr", "x1, [x27, #0x20]")]) == [
            "return new Closure(_onTap@77, ...);"], ctx
    assert _closure_lift([null, ("ldr", "x1, [x27, #0x30]")]) == [
        "return new Closure(..., NULL);"]
    assert _closure_lift([]) == ["return new Closure(...);"]


def test_a_closure_names_a_context_a_loop_left_in_its_register():
    """The loop reloads x2 from a slot on every trip and reads it nowhere, so no line
    says what it leaves there. x2 is copied and put back for the closure, whose reading it
    as its context was not counted, so the loop set no name and the closure said
    `new Closure(_onTap@77, ...)`. A context no loop wrote is still not named."""
    rows = [("stur", "x5, [x29, #-8]"), ("mov", "x9, #3"), ("ldur", "x2, [x29, #-8]"),
            ("sub", "x9, x9, #1"), ("cbnz", "x9, #8"), ("mov", "x3, x2"),
            ("mov", "x2, x3"), ("ldr", "x1, [x27, #0x20]")]
    out = _closure_lift(rows)
    assert "t0 = x5;" in out and out[-1] == "return new Closure(_onTap@77, t0);", out
    rows[2] = ("ldur", "x4, [x29, #-8]")
    out = _closure_lift(rows)
    assert out[-1] == "return new Closure(_onTap@77, ...);", out


def test_a_closure_function_is_printed_only_where_the_block_loads_it():
    # The function is proven by one row: the last write of x1 in the call's own block,
    # a whole load of a pool slot that holds a Function. Anything else is `...`.
    def fn(rows, **kw):
        out = _closure_lift(rows, **kw)
        assert len(out) >= 1 and "new Closure(" in out[-1], out
        return out[-1].split("new Closure(", 1)[1].rstrip(");").split(", ")[0]
    load = ("ldr", "x1, [x27, #0x20]")
    assert fn([load]) == "_onTap@77"
    for rows in (
            [load, ("mov", "x1, x3")],                      # written since
            [load, ("add", "x1, x1, #8")],
            [("ldr", "w1, [x27, #0x20]")],                  # half of the slot
            [("ldr", "x1, [x27], #0x20")],                  # the base moves
            [("ldr", "x1, [x27, x3]")],                     # no slot named
            [("ldr", "x1, [x27, #0x28]")],                  # a slot with no Function
            [("ldr", "x1, [x3, #0x20]")],                   # not the pool
            [("add", "x1, x3, #9, lsl #12"), ("ldr", "x1, [x1, #0x758]")],
            [("add", "x1, x27, #9, lsl #12"), ("mov", "x1, x3"),
             ("ldr", "x1, [x1, #0x758]")],
            [("ldr", "x2, [x27, #0x20]")],                  # another register
            [load, ("bl", "#0x300")],                       # a call destroys x1
    ):
        assert fn(rows) == "...", rows
    # A load in another block proves nothing here, on one way in or on both of them.
    from jadart.expr import lift_function
    rows = [("ldr", "x1, [x27, #0x20]", ""), ("cbz", "x3, #0xc", ""),
            ("ldr", "x1, [x27, #0x20]", ""), ("bl", "#0x200", _CLOSURE_STUB),
            ("ret", "", "")]
    out = "\n".join(lift_function([(i * 4, *r) for i, r in enumerate(rows)],
                                  allocs=_closure_slots()))
    assert "new Closure(...)" in out and "_onTap" not in out, out


def test_a_closure_context_is_read_from_the_register_its_stub_takes_it_in():
    # Through 3.12 the context is in x2 for all four stubs. 3.13 passes the closure's
    # length and flags there and the context in x3, and has a stub for each size
    # (AllocateClosureABI, constants_arm64.h). The stub's name says which.
    rows = [("mov", "x2, x22"), ("ldur", "w3, [x5, #0xf]"), ("ldr", "x1, [x27, #0x20]")]
    for name in ("AllocateClosure", "AllocateClosureGeneric", "AllocateClosureTA",
                 "AllocateClosureTAGeneric"):
        assert _closure_lift(rows, stub=f"  ; -> _iso_stub_{name}Stub") == [
            "return new Closure(_onTap@77, NULL);"], name
    for n in range(1, 5):
        assert _closure_lift(rows, stub=f"  ; -> _iso_stub_AllocateClosure{n}Stub") == [
            "return new Closure(_onTap@77, x5.field_0x10);"], n
    # A symbol table spells the stub with a prefix, and it is the same stub.
    assert _closure_lift(rows, stub="  ; -> stub _iso_stub_AllocateClosureStub") == [
        "return new Closure(_onTap@77, NULL);"]
    # A register a call wrote is not the context the function came in with: x1 past
    # the call is the second value it hands back (#502).
    assert _closure_lift([("bl", "#0x300"), ("mov", "x2, x1"),
                          ("ldr", "x1, [x27, #0x20]")])[-1] == (
        "return new Closure(_onTap@77, t0.$2);")


def test_closure_functions_reads_each_function_slot_and_bounds_its_code_index():
    # pool offset -> (name, pc): the Function a slot holds and the instructions-table
    # entry its own code_index names, slot code_index - 1, none for 0 (no code) and
    # none for an index the table does not have, which is the file's to claim.
    from types import SimpleNamespace
    from jadart.fields import closure_functions
    fr = SimpleNamespace(
        functions=[(50, 7, 0, 0), (51, 8, 0, 0), (52, 9, 0, 0), (53, 7, 0, 0)],
        names={7: "<anonymous closure>", 8: "tap\\n(x)"},
        pool=[("ref", 50), ("imm", 51), ("ref", 51), ("ref", 99), ("ref", 52),
              ("ref", 53)],
        func_code_index={50: 2, 51: 1, 52: 0, 53: 4})
    image = SimpleNamespace(pcs=[0x10, 0x40, 0x80], arch=None)
    from jadart.disasm import pool_byte_offset as at
    assert closure_functions(image, fr) == {
        at(0): ("<anonymous closure>", 0x40), at(2): ("tap\\n(x)", 0x10),
        at(4): ("", None), at(5): ("<anonymous closure>", None)}


def test_a_block_of_closures_scans_each_row_once():
    # The scan for the row that loaded x1 stops at a call, and each allocation is one,
    # so a block of n of them reads its rows once and not n times. Counted, not timed.
    from jadart import expr

    def work(n):
        rows = []
        for _ in range(n):
            rows += [("mov", "x4, x5"), ("ldr", "x1, [x27, #0x20]")]
        calls = [0]
        real = expr.Lifter._last_def

        def counted(self, reg, before):
            got = real(self, reg, before)
            calls[0] += before - (got if got is not None else -1)
            return got
        expr.Lifter._last_def = counted
        try:
            from jadart.expr import lift_function
            ann = []
            for mn, op in rows:
                ann.append((len(ann) * 4, mn, op, ""))
                if mn == "ldr":
                    ann.append((len(ann) * 4, "bl", "#0x200", _CLOSURE_STUB))
            ann.append((len(ann) * 4, "ret", "", ""))
            out = lift_function(ann, allocs=_closure_slots())
        finally:
            expr.Lifter._last_def = real
        assert sum("new Closure(_onTap@77" in ln for ln in out) == n, out[:4]
        return calls[0]
    a, b = work(200), work(400)
    assert a <= 4 * 200 and b <= 2 * a + 8, (a, b)


# --- a jump out of a function, by the name disasm gives its target (#359) ---

#: The rows a class's allocation stub opens with, which build the new instance's tags
#: in x2, the word they build, and the note of the jump to the stub that allocates by it.
_BUILD_359 = (("mov", "x2, #0x311c"), ("movk", "x2, #0x3b, lsl #16"))
_TAGS_359 = 0x3b311c
_ALLOC_359 = "  ; -> _iso_stub_AllocateObjectStub"


def _site_359(at=0x1000, **kw):
    """The map that says the range at `at` is the allocation stub of `Matrix4`."""
    from jadart.fields import AllocLayout, AllocSite
    says = dict(class_ref=1, name="Matrix4", fields={}, instance_size=0x10,
                tags=_TAGS_359)
    return AllocLayout(by_pc={at: AllocSite(**{**says, **kw})})


def test_rows_built_by_hand_do_not_raise_where_a_jump_is_named():
    """Rows `annotate` cannot write, which a caller of the library can: a row with no
    operands before the jump of an allocation stub, and a note that is not text on a
    row that leaves the function. Both print the jump (#359)."""
    from jadart.cfg import render_function
    from jadart.expr import lift_function
    jump = ("b", "#0x9000", _ALLOC_359)
    for row in (("mov", ""), ("movk", ""), ("mov", "   "), ("mov", ",")):
        got = _lift_noted((row, jump), allocs=_site_359())
        assert got[-1] == "return AllocateObject(...);", (row, got)      # #588
    for note in (None, b"  ; -> x"):
        rows = [(0x1000, "cbz", "x1, #0x9000", note), (0x1004, "ret", "", "")]
        for lines in (render_function(rows, show=None), lift_function(rows)):
            assert "goto sub_0x9000;" in [ln.strip() for ln in lines], (note, lines)
        rows = [(0x1000, "mov", "x3, x22", ""), (0x1004, "b", "#0x9000", note)]
        assert render_function(rows, show=None)[-1].strip() == "goto sub_0x9000;", note


def test_a_class_allocation_stub_prints_the_class_it_allocates():
    """A class's allocation stub is three rows: the tags of the new instance into x2 and
    a jump to the shared stub that allocates by them. It printed `goto sub_0x2d43e4;`
    and nothing else, 916 ranges on each fixture. Where the Code's owner is a class
    whose id the tags carry, the range prints what a call to it prints, as its return
    (#359)."""
    from jadart.expr import lift_function
    for stub in ("AllocateObject", "AllocateObjectParameterized"):
        jump = ("b", "#0x9000", f"  ; -> _iso_stub_{stub}Stub")
        rows = _noted_509(_BUILD_359 + (jump,), 0x1000)
        body = lift_function(rows, allocs=_site_359())
        assert [ln.strip() for ln in body] == ["return new Matrix4();"], list(body)
        assert body.calls == (("Matrix4", "alloc", 0x9000, 1),), body.calls
    # The tags built in w2 are the same word, and one `mov` builds a short one.
    rows = (("mov", "w2, #0x311c"), ("movk", "w2, #0x3b, lsl #16"),
            ("b", "#0x9000", _ALLOC_359))
    assert _lift_noted(rows, allocs=_site_359()) == ["return new Matrix4();"]
    rows = (("mov", "x2, #0x311c"), ("b", "#0x9000", _ALLOC_359))
    assert _lift_noted(rows, allocs=_site_359(tags=0x311c)) == ["return new Matrix4();"]


def test_a_range_that_is_more_than_an_allocation_stub_keeps_its_goto():
    """What `return new Matrix4();` rests on, each piece taken away in turn: the owner
    that names the class, the word in x2, the stub jumped to, and rows that leave the
    link register and the stack as the caller set them. Without any one of them the
    range prints the jump, by the stub's name (#359)."""
    jump = ("b", "#0x9000", _ALLOC_359)
    goto, new = "return AllocateObject(...);", "return new Matrix4();"    # #588
    assert _lift_noted(_BUILD_359 + (jump,), allocs=_site_359()) == [new]
    # No owner says so: no map, a map for another range, a site with no tags word, and
    # a site whose word is another one.
    assert _lift_noted(_BUILD_359 + (jump,)) == [goto]
    for allocs in (_site_359(at=0x2000), _site_359(tags=None),
                   _site_359(tags=_TAGS_359 + 0x1000)):
        assert _lift_noted(_BUILD_359 + (jump,), allocs=allocs) == [goto], allocs
    # x2 holds another word at the jump, or no word the rows say.
    for build in ((("mov", "x2, #0x311c"), ("movk", "x2, #0x3c, lsl #16")),
                  (("mov", "x2, #0x311c"),), (("mov", "x2, x5"),), ()):
        assert _lift_noted(build + (jump,), allocs=_site_359()) == [goto], build
    # Another stub, a function, and an address with no name.
    for note, text in (("  ; -> _iso_stub_AllocateArrayStub", "return new List();"),
                       ("  ; -> _iso_stub_AllocateObjectSlowStub",
                        "return AllocateObjectSlow(...);"),
                       ("  ; -> AllocateObject", "return AllocateObject(...);"),
                       ("", "return sub_0x9000(...);")):
        got = _lift_noted(_BUILD_359 + (("b", "#0x9000", note),), allocs=_site_359())
        assert got == [text], (note, got)
    # A row that is not part of the tags: one that sets the link register, one that
    # moves the stack with x2 as its operand, one that writes another register, a call.
    for row in (("mov", "x30, x5"), ("str", "x2, [x15, #-8]!"), ("mov", "x1, x5"),
                ("bl", "#0x400", "  ; -> foo")):
        got = _lift_noted(_BUILD_359 + (row, jump), allocs=_site_359())
        assert got[-1] == goto and new not in got, (row, got)
    # The jump under a condition: where it is not taken the range runs on.
    # It stays the jump: only a `b` is printed as the tail call it is (#588).
    got = _lift_noted(_BUILD_359 + (("b.eq", "#0x9000", _ALLOC_359),), allocs=_site_359())
    assert "goto AllocateObject;" in got and new not in got, got
    # Rows past the jump, which no path from the entry reaches: a second set of the same
    # rows that changes the link register first must not read as the stub the first is.
    got = _lift_noted(_BUILD_359 + (jump,) + _BUILD_359 + (("mov", "x30, x5"), jump),
                      allocs=_site_359())
    assert new not in got and goto in got, got


def test_the_fixtures_allocation_stubs_print_their_class():
    """On the clean fixture the snapshot names 921 allocation stubs. 916 are the three
    rows that jump to a shared stub and print the class; the other five reach the slow
    stub through a thread slot and print as they did. Tier 2 names the stub in its
    jump (#359)."""
    if not _capstone_available():
        _skip("  SKIP test_the_fixtures_allocation_stubs_print_their_class (no capstone)")
    from jadart.cfg import render_function
    from jadart.disasm import (load_instructions, disassemble_range,
                               function_name_by_pc, build_pool_map, rebaser)
    from jadart.expr import lift_function
    from jadart.fields import lift_tables
    image, fr, _ = load_instructions(CLEAN)
    p2n, pm = function_name_by_pc(image, fr), build_pool_map(fr)
    allocs = lift_tables(image, fr, True)[1]
    by_pc = {cr.pc_offset: cr for cr in image.all_ranges}
    assert len(allocs.by_pc) == 921
    printed = named = 0
    for pc, site in allocs.by_pc.items():
        ann = _ann(image, disassemble_range(image, by_pc[pc]), p2n, pm)
        body = [ln.strip() for ln in lift_function(ann, pm, allocs=allocs,
                                                   show=rebaser(image))]
        if body == [f"return new {site.name}();"]:
            printed += 1
            two = render_function(ann, show=rebaser(image))[-1].strip()
            named += two in ("goto _iso_stub_AllocateObjectStub;",
                             "goto _iso_stub_AllocateObjectParameterizedStub;")
        else:
            assert body[-1].startswith("br x4"), (hex(pc), body)
    assert (printed, named) == (916, 916), (printed, named)


#: The rows tier 3 is handed for a Double boxed in line, as `removeViewInsets` has them:
#: the bump of the thread's top, the header the code builds, the barrier, and the slow
#: path, which saves q1 and calls the stub. `{bump}` reserves the bytes and makes the
#: pointer, `{lo}` and `{hi}` are the header word's halves and `{store}` its store;
#: `{mid}` runs before the join.
_INLINE_360 = """
    {bump}
    mov x4, #{lo}
    movk x4, #{hi}, lsl #16
    {store}
    {mid}
    JOIN:
    stur d1, [x2, #7]
    mov x0, x2
    ret
    SLOW:
    str q1, [x15, #-0x10]!
    bl {stub}
    mov x2, x0
    ldr q1, [x15], #0x10
    b JOIN
"""
#: The two ways the pointer is made: off the new top less the size, as an inline
#: allocation does, and off the old top plus the tag, as the allocation stubs do.
_BUMPS_360 = ("""ldp x2, x4, [x26, #0x60]
    add x2, x2, #0x10
    cmp x4, x2
    b.ls SLOW
    str x2, [x26, #0x60]
    sub x2, x2, #0xf""", """ldr x2, [x26, #0x60]
    add x5, x2, #0x10
    ldr x4, [x26, #0x68]
    cmp x4, x5
    b.ls SLOW
    str x5, [x26, #0x60]
    add x2, x2, #1""")


def _inline_360(bump=_BUMPS_360[0], lo="0xe19c", hi="3", store="stur x4, [x2, #-1]",
                mid="dmb ishst", stub="DOUBLE", allocs=None):
    """Tier 3 of `_INLINE_360`, with the cid table of 3.12 unless `allocs` says what
    to hand the lifter, False for nothing."""
    src = _INLINE_360.format(bump=bump, lo=lo, hi=hi, store=store, mid=mid, stub=stub)
    return _lift_360(src, allocs)


def _lift_360(src, allocs=None):
    """`src` lifted as `_inline_360` lifts its tier, a call of DOUBLE or COLOR to that
    class's allocation stub."""
    from jadart.cidtables import ERA_3_9
    from jadart.fields import AllocLayout
    rows = [(r[0], r[1], "  ; -> _iso_stub_AllocateDoubleStub") if r[1] == "DOUBLE"
            else (r[0], "#0x9100", "  ; -> Color") if r[1] == "COLOR" else r
            for r in _rows_485(src)]
    if allocs is None:
        allocs = AllocLayout()
        allocs.cid_table = ERA_3_9
    return _lift_noted(rows, 0x1000, allocs=allocs or None)


def test_an_object_allocated_in_line_prints_as_the_new_its_header_names():
    """A Double boxed in line bumps the thread's top and writes its own header, and
    printed that as a field store with a Smi note and the barrier as a raw line,
    `(t0 - 15).tags = 0x3e19c;   // 127182 if Smi` and `dmb ishst`, beside a slow
    path that prints `new double()`: 570 header stores on each fixture. The pointer is
    proven an inline allocation's (#329), and the word at its offset 0 is the header,
    class id 62 in bits 12 and up and the size tag 1, sixteen bytes, which is what the
    bump reserved. So the store is the `new` of the class the cid table names, the
    barrier that publishes it prints nothing, and the join reads one name either way
    the pointer is made. With no cid table the class id prints (#360)."""
    for bump in _BUMPS_360:
        body = _inline_360(bump=bump)
        fast = body[body.index("THR.field_0x60 += 16;") + 1:body.index("} else {")]
        slow = body[body.index("} else {") + 1:]
        made = re.fullmatch(r"var (t\d+) = new double\(\);", fast[0])
        join = re.fullmatch(r"(t\d+) = (t\d+);", fast[-1])
        assert made and len(fast) == 2 and join.group(2) == made.group(1), body
        assert re.fullmatch(r"var t\d+ = new double\(\);", slow[0]), body
        assert body[-2:] == [f"{join.group(1)}.field_0x8 = d1;",
                             f"return {join.group(1)};"], body
        assert not [ln for ln in body if ".tags" in ln or "dmb" in ln], body
    body = _inline_360(allocs=False)
    assert re.fullmatch(r"var t\d+ = new cid62\(\);",
                        body[body.index("THR.field_0x60 += 16;") + 1]), body


def test_a_header_word_that_does_not_fit_the_allocation_keeps_its_line():
    """The store at offset 0 of an object allocated in line is the `new` only where
    the word reads as its header (#360): a size tag of two, 32 bytes, over a bump of
    16, a tag of 0, which says the size does not fit four bits, over 16, no class id,
    a 32-bit store, and a word from a register keep the store, and the barrier after
    it."""
    for kw in (dict(hi="3", lo="0xe29c"), dict(lo="0xe09c"), dict(hi="0", lo="0x19c"),
               dict(store="stur w4, [x2, #-1]"), dict(store="stur x3, [x2, #-1]")):
        body = _inline_360(**kw)
        tags = [ln for ln in body if ".tags = " in ln]
        assert len(tags) == 1 and "if Smi" not in tags[0], (kw, body)
        assert "dmb ishst" in body and "new double();" not in " ".join(
            body[:body.index("} else {")]), (kw, body)


def test_only_the_barrier_right_after_the_header_store_prints_nothing():
    """The `dmb ishst` that publishes an object allocated in line prints nothing
    (#360). One a row further on is not that barrier, and prints as it did, after
    the header or after that barrier."""
    for mid in ("mov x5, #1\n    dmb ishst", "dmb ishst\n    mov x5, #1\n    dmb ishst"):
        body = _inline_360(mid=mid)
        assert body.count("dmb ishst") == 1, body
        assert re.fullmatch(r"var t\d+ = new double\(\);",
                            body[body.index("THR.field_0x60 += 16;") + 1]), body


def test_an_object_of_a_program_class_allocated_in_line_names_its_fields():
    """A header whose class id is no class the VM predefines names the class whose
    allocation stub builds the same word (fields.recover_allocations), so the `new`
    reads as the slow path's call to that stub and a field stored off it is named
    from the class's map. With no class to name, the class id prints (#360)."""
    from jadart.fields import AllocLayout, AllocSite
    from jadart.cidtables import ERA_3_9
    lay = AllocLayout()
    lay.cid_table = ERA_3_9
    lay.by_pc[0x9100] = AllocSite(class_ref=1, name="Color", fields={8: "value"},
                                  instance_size=16, tags=(800 << 12) | (1 << 8))
    kw = dict(lo="0x19c", hi="0x32", stub="COLOR",
              mid="dmb ishst\n    stur d1, [x2, #7]")
    body = _inline_360(allocs=lay, **kw)
    at = body.index("THR.field_0x60 += 16;") + 1
    name = re.fullmatch(r"var (t\d+) = new Color\(\);", body[at])
    assert name and body[at + 1] == f"{name.group(1)}.value = d1;", body
    assert re.fullmatch(r"var t\d+ = new Color\(\);",
                        body[body.index("} else {") + 1]), body
    lay.by_pc.clear()
    body = _inline_360(allocs=lay, **kw)
    assert re.fullmatch(r"var t\d+ = new cid800\(\);",
                        body[body.index("THR.field_0x60 += 16;") + 1]), body


def test_a_class_the_vm_predefines_is_spelled_as_its_stub_call_is():
    """The `new` an inline allocation's header names reads as the slow path's call
    of the class's allocation stub does (`_classify_stub`): a Mint is `int`, a
    growable array a `List` and a Float64 typed data array a `Float64List`, and
    Float32x4 is itself (#360)."""
    for cid, size, name in ((61, 16, "int"), (92, 32, "List"), (152, 48, "Float64List"),
                            (64, 32, "Float32x4")):
        bump = _BUMPS_360[0].replace("#0x10", f"#{size:#x}").replace(
            "#0xf", f"#{size - 1:#x}")
        tags = cid << 12 | size // 16 << 8 | 0x9c
        body = _inline_360(bump=bump, lo=hex(tags & 0xFFFF), hi=hex(tags >> 16))
        at = body.index(f"THR.field_0x60 += {size};") + 1
        assert re.fullmatch(rf"var t\d+ = new {name}\(\);", body[at]), (name, body)


def test_the_new_object_is_one_value_however_the_body_reads_it():
    """The store of an inline allocation's header is the `new` of its class (#360),
    and what follows reads that object: a copy of the pointer made before the header
    is the object too, a value nothing reads is the `new` alone, with no name, and
    one the next line returns is returned, as a call's result is."""
    copy = _BUMPS_360[0] + "\n    mov x3, x2"
    body = _inline_360(bump=copy, mid="dmb ishst\n    stur d1, [x3, #7]")
    at = body.index("THR.field_0x60 += 16;") + 1
    made = re.fullmatch(r"var (t\d+) = new double\(\);", body[at])
    assert made and body[at + 1] == f"{made.group(1)}.field_0x8 = d1;", body
    body = _inline_360(mid="dmb ishst\n    mov x2, #0")
    assert body[body.index("THR.field_0x60 += 16;") + 1] == "new double();", body
    body = _inline_360(mid="dmb ishst\n    mov x0, x2\n    ret")
    assert body[body.index("THR.field_0x60 += 16;") + 1] == "return new double();", body


def test_a_header_stored_through_a_reloaded_spill_is_the_new():
    """The pointer of an object allocated in line, stored to a frame slot and read
    back into another register, is the object as a copy made by `mov` is. Its first
    header store, through the reloaded copy, printed raw, `(t0 - 15).tags =
    0x3e19c;`, and the second, through the pointer itself, as the `new`. The first
    is now the `new` and the second a store to it. Where anything may have written
    the slot between, a store over any of it, a store off a copy of FP or one at an
    index, a call or a write of FP, the reload is not the object, and the store
    through the pointer is the `new` as before (#576)."""
    spill = _BUMPS_360[0] + "\n    stur x2, [x29, #-8]\n    ldur x3, [x29, #-8]"
    both = "stur x4, [x3, #-1]\n    stur x4, [x2, #-1]"
    body = _inline_360(bump=spill, store=both)
    at = body.index("THR.field_0x60 += 16;") + 1
    made = re.fullmatch(r"var (t\d+) = new double\(\);", body[at])
    assert made and body[at + 1] == f"{made.group(1)}.tags = 0x3e19c;", body
    assert not [ln for ln in body if re.search(r"\(t\d+ - 15\)\.tags", ln)], body
    for between in ("stur x5, [x29, #-8]", "stur w5, [x29, #-4]",
                    "stp x5, x6, [x29, #-0x10]", "mov x6, x29\n    stur x5, [x6, #-8]",
                    "str x5, [x29, x6]", "mov x29, x15", "bl SOVF"):
        bump = spill.replace("ldur x3", between + "\n    ldur x3")
        body = _inline_360(bump=bump, store=both)
        raw = [i for i, ln in enumerate(body) if ln.endswith(".tags = 0x3e19c;")]
        assert len(raw) == 1 and re.fullmatch(r"var t\d+ = new double\(\);",
                                              body[raw[0] + 1]), (between, body)
    bump = spill.replace("ldur x3, [x29, #-8]", "ldur x3, [x29, #-16]")
    body = _inline_360(bump=bump, store="stur x4, [x3, #-1]")
    assert sum("new double()" in ln for ln in body) == 1, body


def test_a_slot_holding_a_new_object_reads_as_the_object():
    """A slot the pointer was spilled to before the header was stored kept the text of
    the pointer's arithmetic, so the object read back from it was one nothing made,
    `new double(); return t0 - 15;`, and the `new` one nothing used. The slot is the
    object from the header on, whichever register that is stored through, until
    something writes it (#576)."""
    bump = _BUMPS_360[0] + "\n    stur x2, [x29, #-8]"
    back = "dmb ishst\n    ldur x0, [x29, #-8]\n    ret"
    for more, store in (("", "stur x4, [x2, #-1]"),
                        ("\n    ldur x3, [x29, #-8]", "stur x4, [x3, #-1]")):
        body = _inline_360(bump=bump + more, store=store, mid=back)
        assert "return new double();" in body and "- 15" not in "".join(body), body
    over = back.replace("ldur", "stur x5, [x29, #-8]\n    ldur")
    body = _inline_360(bump=bump, mid=over)
    at = body.index("new double();")
    assert body[at + 1] == "return x5;", body
    # Once it is made, a reload is the object and no longer the pointer the rows made,
    # wherever the spill was: `(t1 + 8 - 8).field_0x8` where that was kept.
    read = ("    ldur x3, [x29, #-8]\n    add x5, x3, #8\n    sub x6, x5, #8\n"
            "    ldur d3, [x6, #7]\n    stur d3, [x7, #0xf]")
    for body in (_inline_360(mid="dmb ishst\n    stur x2, [x29, #-8]\n" + read),
                 _inline_360(bump=bump, mid="dmb ishst\n" + read)):
        assert re.search(r"x7\.field_0x10 = t\d+\.field_0x8;", "\n".join(body)), body


#: The slow path of the hand-written bodies below: the stub's call of `_INLINE_360`.
_SLOW_360 = """
    JOIN:
    stur d1, [x2, #7]
    mov x0, x2
    ret
    SLOW:
    str q1, [x15, #-0x10]!
    bl DOUBLE
    mov x2, x0
    ldr q1, [x15], #0x10
    b JOIN
"""
_HDR_360 = """
    mov x4, #{lo}
    movk x4, #{hi}, lsl #16
    stur x4, [{reg}, #-1]
    dmb ishst"""


def _hdr_360(lo="0xe19c", hi="3", reg="x2"):
    return _HDR_360.format(lo=lo, hi=hi, reg=reg)


def test_guard_a_header_stored_on_each_trip_of_a_loop_is_no_new():
    """A guard, which passes on main: the store of a header is an object's birth
    only where the bump that reserved it comes before it on every way in, with no
    loop's head between (#360). One object reserved before a loop and its header
    written on each trip is not a new object per trip, and printed as one, with a
    field stored off a name nothing read after the loop. So the store keeps its line,
    and only the slow path is a `new`."""
    loop = _BUMPS_360[0] + """
    mov x10, #0
    LP:
    cmp x10, x11
    b.ge LE""" + _hdr_360() + """
    stur x10, [x2, #7]
    add x10, x10, #1
    b LP
    LE:"""
    for tail in ("mov x0, x2\n    ret\n    SLOW:\n    bl DOUBLE\n    ret", _SLOW_360):
        body = _lift_360(loop + "\n    " + tail)
        tags = [ln for ln in body if ".tags = 0x3e19c" in ln]
        assert len(tags) == 1 and "dmb ishst" in body, body
        assert sum("new double()" in ln for ln in body) == 1, body
        assert "new double()" in " ".join(body[body.index("} else {"):]), body


def test_guard_a_second_header_word_through_a_made_object_is_no_new():
    """A guard, which passes on main: an object is born once, at the first word
    stored at offset 0 after its bump (#360). A second header word through the same
    pointer, or through it after a later bump made another object, printed a `new`
    per word, of a class whose size tag the reserve did not have (Float32x4, 32
    bytes, over 16). It keeps its line."""
    twice = _BUMPS_360[0] + _hdr_360() + _hdr_360(lo="0xd19c") + _SLOW_360
    older = (_BUMPS_360[0] + _hdr_360() + "\n    " + _BUMPS_360[0].replace(
        "x2", "x3") + _hdr_360(lo="0xd19c", reg="x3")
        + _hdr_360(lo="0x29c", hi="4") + "\n    stur x3, [x2, #7]" + _SLOW_360)
    for src, word, name in ((twice, "0x3d19c", "int"), (older, "0x4029c", "Float32x4")):
        body = _lift_360(src)
        assert [ln for ln in body if f".tags = {word}" in ln], body
        assert not [ln for ln in body if f"new {name}()" in ln], body


def test_guard_a_header_over_no_one_reserve_is_no_new():
    """A guard, which passes on main: the size tag of a header is checked against
    the bytes its bump reserved, and where the rows do not say one amount there is
    nothing to check it against (#360): a bump of a register, or two ways in that
    reserved 16 and 32 bytes. Two ways in that each reserved 16 bytes are two bumps,
    and a store after them is the birth of neither, and one where a way in made no
    bump is not that bump's. The store keeps its line."""
    reg = _BUMPS_360[1].replace("#0x10", "x7")
    sizes = """ldr x2, [x26, #0x60]
    cbz x1, BIG
    add x3, x2, #0x10
    str x3, [x26, #0x60]
    b J2
    BIG:
    add x3, x2, #0x20
    str x3, [x26, #0x60]
    J2:
    add x2, x2, #1"""
    end = _hdr_360() + "\n    mov x0, x2\n    ret"
    for src, slow in ((reg + _hdr_360() + _SLOW_360, 1), (sizes + end, 0),
                      (sizes.replace("#0x20", "#0x10") + end, 0),
                      (sizes.replace("add x3, x2, #0x20\n    str x3, [x26, #0x60]",
                                     "mov x2, x5") + end, 0)):
        body = _lift_360(src)
        assert [ln for ln in body if " = 0x3e19c;" in ln], body
        assert sum("new double()" in ln for ln in body) == slow, body


def test_a_copy_of_the_new_pointer_moved_away_and_back_is_the_new_object():
    """The header stored through a copy of an inline allocation's pointer, moved off
    it and back, is that object's `new` (#360), and every register holding the
    pointer then holds the object: the join after it read the pointer the store had
    left behind, a value detached from the `new` printed beside it."""
    src = _BUMPS_360[0] + """
    mov x3, x2
    add x3, x3, #0x10
    sub x3, x3, #0x10""" + _hdr_360(reg="x3") + _SLOW_360
    body = _lift_360(src)
    at = body.index("THR.field_0x60 += 16;") + 1
    made = re.fullmatch(r"var (t\d+) = new double\(\);", body[at])
    assert made and re.fullmatch(rf"t\d+ = {made.group(1)};", body[at + 1]), body
    assert not [ln for ln in body if ".tags" in ln or "dmb" in ln], body


def test_a_store_at_an_index_off_the_reserve_is_not_its_header():
    """Only a store at offset 0 of the reserve, with no index, is its header word
    (#360): one through the top before the tag is added, at a register's index, is
    some word further in, and the header stored after it is still the object's
    `new`."""
    bump = _BUMPS_360[1].replace("add x2, x2, #1",
                                 "str xzr, [x2, x6]\n    add x2, x2, #1")
    body = _inline_360(bump=bump)
    at = body.index("THR.field_0x60 += 16;")
    assert [ln for ln in body[at:] if re.fullmatch(r"var t\d+ = new double\(\);", ln)
            ][:1] and not [ln for ln in body if ".tags" in ln], body


def test_guard_a_header_stored_after_a_loop_is_no_new():
    """A guard, which passes on main: no loop's head is between an object's bump
    and its birth (#360). A header stored after a loop the bump came before keeps
    its line, as one stored inside it does."""
    src = _BUMPS_360[0] + """
    mov x10, #0
    LP:
    add x10, x10, #1
    cmp x10, x11
    b.lt LP""" + _hdr_360() + _SLOW_360
    body = _lift_360(src)
    assert [ln for ln in body if ".tags = 0x3e19c" in ln], body
    assert sum("new double()" in ln for ln in body) == 1, body


def test_a_word_stored_into_the_object_before_its_header_is_not_its_birth():
    """The birth is the first word stored at offset 0 of the reserve (#360): a field
    of the object stored before its header is not, and the header after it is still
    the object's `new`."""
    body = _inline_360(bump=_BUMPS_360[0] + "\n    stur xzr, [x2, #7]")
    at = body.index("THR.field_0x60 += 16;")
    assert [ln for ln in body[at:] if re.fullmatch(r"var t\d+ = new double\(\);", ln)
            ][:1] and not [ln for ln in body if ".tags" in ln], body


def test_each_copy_of_a_row_is_read_as_its_own_way_in_leaves_it():
    """The lifter keeps what it proves of a row by the row's address, and copies that
    shared one answered for each other: the class a cast proved on one way named the
    field on both, and a call listed an argument only one way had set, or left it out on
    the way that had. Each copy has rows at addresses of its own (#425)."""
    cast = ("ldur x2, [x1, #0x13]\nmov x0, x1\nldur x4, [x0, #-1]\n"
            "ubfx x4, x4, #0xc, #0x14\ncmp x4, #5\nb.eq LC\nldr x8, [x27, #0x10]\n"
            "ldr x3, [x27, #0x18]\nbl #0x400\nLC:")
    stub = "-> _iso_stub_DefaultTypeTestStub"
    for a, b in ((cast, "nop"), ("nop", cast)):
        src = _WAYS_425.format(a=a, b=b, tail="ldur x0, [x0, #0x13]")
        out = _cast_body([(mn, op, stub) if mn == "bl" else (mn, op)
                          for mn, op in _rows_485(src, 0)], _cast_layout())
        # (past the cast x0 is the x1 it was copied from; the other way never set it)
        assert out.count("return x1.next;") == 1, (a, out)
        assert out.count("return x0.field_0x14;") == 1, (a, out)

    state = _double_408((), ("d0",), False)
    for a, b in (("mov x1, x9", "nop"), ("nop", "mov x1, x9")):
        src = _WAYS_425.format(a=a, b=b, tail="fmov d0, #1.0\nbl #0x100")
        got = _lift_358(_rows_485(src, 0), None, state)
        assert got.count("return sub_0x100(1.0);") == 1, (a, got)
        assert got.count("return sub_0x100(...);") == 1, (a, got)

    # SP moved on one way only: the slot the return reads is another one there.
    slots = "\n".join(f"stur x{i}, [x29, #{-8 * i}]" for i in (1, 2, 3))
    for a, b in (("sub x29, x29, #8", "nop"), ("nop", "sub x29, x29, #8")):
        got = _lift_485("stp x29, x30, [x15, #-16]!\nmov x29, x15\nsub x15, x15, #0x20\n"
                        + slots + "\n"
                        + _WAYS_425.format(a=a, b=b, tail="ldur x0, [x29, #-8]"))
        read = [ln for ln in got if ln in ("return x1;", "return x2;")]
        assert read == (["return x1;", "return x2;"] if b == "nop"
                        else ["return x2;", "return x1;"]), (a, got)


def test_a_thread_slot_jump_prints_the_call_to_the_stub_it_holds():
    """A `br` through a Thread slot that holds a stub's entry is the tail call to that
    stub (#359, #365), and prints as the call, `return SlowTypeTest(...);`. A class's
    allocation stub that reaches the allocation stub this way, its tags in x2 and the
    type arguments in x1, prints the class, as one ending in a `b` does (#588)."""
    thread = _thread_365()

    def lift(src, **kw):
        return _lift_noted(_rows_485(src), thread=thread, **kw)
    for src, want in (("ldr x16, [x26, #0x280]\nbr x16\n", "SlowTypeTest"),
                      ("ldr x16, [x26, #0x258]\nbr x16\n", "SwitchableCallMiss"),
                      ("ldr x3, [x26, #0x228]\nbr x3\n", "AllocateObject"),
                      ("ldr x4, [x26, #0x238]\nbr x4\n", "AllocateObjectSlow")):
        assert lift(src) == [f"return {want}(...);"], (src, lift(src))
    got = lift("cbz x0, L1\nldr x16, [x26, #0x280]\nbr x16\nL1:\nret\n")
    assert got == ["if (x0 != 0) {", "return SlowTypeTest(...);", "} else {",
                   "return x0;", "}"], got
    build = "mov x2, #0x311c\nmovk x2, #0x3b, lsl #16\nmov x1, x22\n"
    for off in ("0x228", "0x238"):
        src = build + f"ldr x4, [x26, #{off}]\nbr x4\n"
        assert lift(src, allocs=_site_359()) == ["return new Matrix4();"], off
        # Another word in x2, and no owner, are the call to the stub.
        got = lift(src, allocs=_site_359(tags=_TAGS_359 + 0x1000))
        assert got[-1].startswith("return Allocate") and "Matrix4" not in got[-1]
        assert lift(src)[-1].startswith("return Allocate"), lift(src)
    # A row that is not one of the stub's own, and the slot of another stub.
    got = lift(build + "mov x5, x1\nldr x4, [x26, #0x238]\nbr x4\n",
               allocs=_site_359())
    assert "return new Matrix4();" not in got, got
    got = lift(build + "ldr x4, [x26, #0x280]\nbr x4\n", allocs=_site_359())
    assert got[-1] == "return SlowTypeTest(...);", got


def test_guard_an_async_return_and_an_allocation_stub_print_as_before():
    """What #588 leaves as it was: an async function's jump to its return stub is the
    return of its value (#462), a class's allocation stub ending in a `b` is the class
    (#359), and a jump to an address the walk cannot resolve, or past the cut, is the
    goto it was."""
    assert _async_lift([("mov", "x0, x22"), ("b", "#0x400", _RETURN_ASYNC)]) == [
        "return NULL;"]
    rows = _BUILD_359 + (("b", "#0x9000", _ALLOC_359),)
    assert _lift_noted(rows, allocs=_site_359()) == ["return new Matrix4();"]
    # A branch out under a condition is no call the rows set up, and stays a goto.
    got = _lift_noted([("mov", "x1, #2"), ("cbz", "x0, #0x9000"), ("ret", "")])
    assert "goto sub_0x9000;" in got, got


#: An allocation stub's body for an object of a size it works out (#577), as
#: AllocateUint8ArrayStub is laid out: `{size}` leaves the bytes in x2, `{bump}`
#: reserves them, `{tag}` is the compare and the rows that shift the size into the tag,
#: `{lo}` and `{hi}` the constant's halves, `{store}` the header's store and `{fill}`
#: what is stored after it.
_SIZED_577 = """
    {size}
    {bump}
    {tag}
    mov x16, #{lo}
    movk x16, #{hi}, lsl #16
    orr x2, x2, x16
    {store}
    dmb ishst
    {fill}
    ret
    SLOW:
    mov x0, #0
    ret
"""
_BUMP_577 = """ldr x0, [x26, #0x60]
    adds x1, x0, x2
    b.hs SLOW
    ldr x6, [x26, #0x68]
    cmp x1, x6
    b.hs SLOW
    str x1, [x26, #0x60]
    add x0, x0, #1"""
#: The four ways the 26 sites of each fixture make the size tag: the typed data stubs,
#: the string intrinsics, the context and array stubs, and the record and suspend state
#: ones.
_TAGS_577 = ("cmp x2, #0xf0\nlsl x2, x2, #4\ncsel x2, xzr, x2, hi",
             "cmp x2, #0xf0\nlsl x2, x2, #4\ncsel x2, x2, xzr, ls",
             "cmp x2, #0xf0\nlsl x16, x2, #4\ncsel x2, x16, x2, ls\ncsel x2, xzr, x2, hi",
             "cmp x2, #0xf0\nb.hi BIG\nlsl x2, x2, #4\nb TAG\nBIG:\nmov x2, #0\nTAG:")
_SMI_577 = "mov x2, x4\ntbnz w2, #0, SLOW\nsbfx x2, x2, #1, #0x1f\n"
_ROUND_577 = "add x2, x2, #0x{0:x}\nand x2, x2, #0xfffffffffffffff0"


def _sized_577(size=_SMI_577 + _ROUND_577.format(39), bump=_BUMP_577, tag=_TAGS_577[0],
               cid=116, store="stur x2, [x0, #-1]", fill="stur w4, [x0, #0x13]",
               low=0x1c, compressed=True):
    """Tier 3 of `_SIZED_577`, with the cid table of 3.12."""
    from jadart.cidtables import ERA_3_9
    from jadart.fields import AllocLayout
    lay = AllocLayout()
    lay.cid_table = ERA_3_9
    word = cid << 12 | low
    src = _SIZED_577.format(size=size, bump=bump, tag=tag, lo=hex(word & 0xFFFF),
                            hi=hex(word >> 16), store=store, fill=fill)
    arch = types.SimpleNamespace(name="arm64", compressed=compressed)
    return _lift_noted(_rows_485(src), allocs=lay, arch=arch)


def _raw_577(body):
    """Whether `body` prints the header as a store and makes no object."""
    return bool([ln for ln in body if ".tags = " in ln]) and "new " not in " ".join(body)


def test_an_object_of_a_size_the_rows_work_out_is_the_new_its_header_names():
    """An allocation stub's header is a class id or'd with a size tag it makes of the
    size, 0 where that is over 0xf0, and printed as a raw `csel` and
    `(t0 + 1).tags = x2 | 0x7401c;`. Whichever of the four ways makes the tag, the store
    is the `new` of the class the constant names, with the length the size was worked
    out from, the rows that made the tag print nothing, and what is stored after it is
    off that object. The barrier is a row of the stub and stays (#577)."""
    for tag in _TAGS_577:
        body = _sized_577(tag=tag)
        at = next(i for i, ln in enumerate(body) if "new " in ln)
        made = re.fullmatch(r"var (t\d+) = new Uint8Array\(x4\.toSigned\(32\) >> 1\);",
                            body[at])
        assert made, (tag, body)
        assert body[at + 1:at + 4] == ["dmb ishst", f"{made.group(1)}.field_0x14 = x4;",
                                       f"return {made.group(1)};"], (tag, body)
        assert "THR.field_0x60 += " in body[at - 1], (tag, body)
        text = "\n".join(body)
        assert not re.search(r"csel|\.tags|0xf0\b|<< 4", text), (tag, body)


def test_the_length_of_a_new_object_is_the_one_its_size_and_its_field_agree_on():
    """What prints is a length only where the size is the class's for it, the bytes
    ahead of its first element and those of each element, rounded up, and the rows store
    that length where the class keeps it (#577). A string's Smi is twice its length, so
    a TwoByteString adds the Smi itself, and an array twice it at 32 bits, where the
    rows check its low bit and its bound. A context counts variables, no Smi."""
    chk = "mov x17, #0x3fff0\ncmp w2, w17\nb.hi SLOW\n"
    string = "sxtw x2, w3\ntbnz w2, #0, SLOW\n" + chk + "mov x8, x2\n"
    keep = "stur xzr, [x0, #7]\nstur w8, [x0, #7]"
    array = ("mov w9, w3\ntbnz w9, #0, SLOW\nmov x17, #0x1fff8\ncmp w9, w17\nb.hi SLOW\n"
             "mov x2, #0x1f\nadd w2, w2, w9, lsl #1\nand x2, x2, #0xfffffffffffffff0")
    untag = r"\(?x3 << 32 >> 32\)? >> 1|x3\.toSigned\(32\) >> 1"
    for kw, want in (
            (dict(size=string + "sbfx x2, x2, #1, #0x1f\n" + _ROUND_577.format(31),
                  cid=94, fill=keep, low=0x9c), rf"new OneByteString\(({untag})\)"),
            (dict(size=string + _ROUND_577.format(31), cid=95, fill=keep, low=0x9c),
             rf"new TwoByteString\(({untag})\)"),
            (dict(size=array, cid=90, fill="stur w9, [x0, #0xb]"),
             r"new List\(x3(\.toUnsigned\(32\))?\.toSigned\(32\) >> 1\)"),
            (dict(size="mov x2, #0x1f\nadd x2, x2, x3, lsl #2\n"
                  "and x2, x2, #0xfffffffffffffff0", cid=29, fill="stur w3, [x0, #7]"),
             r"new Context\(x3\)"),
            (dict(size=_SMI_577 + "lsl x2, x2, #4\n" + _ROUND_577.format(39), cid=164),
             r"new Float64x2Array\(x4\.toSigned\(32\) >> 1\)")):
        text = "\n".join(_sized_577(**kw))
        assert re.search(want, text) and ".tags" not in text, (want, text)


def test_a_length_the_size_does_not_prove_is_not_printed():
    """The class is the constant's to say and the length is not (#577). Where the
    bytes ahead of the elements or those of an element are another class's, the length
    is stored nowhere, elsewhere, or is another value, a Smi's low bit or bound is not
    checked, pointers are not compressed, or the class has no length, `...` prints."""
    odd = ("sxtw x2, w3\nmov x17, #0x3fff0\ncmp w2, w17\nb.hi SLOW\nmov x8, x2\n"
           + _ROUND_577.format(31))
    wide = "sxtw x2, w3\ntbnz w2, #0, SLOW\nmov x8, x2\n" + _ROUND_577.format(31)
    keep = "stur w8, [x0, #7]"
    for kw, name in (
            (dict(size=_SMI_577 + _ROUND_577.format(31)), "Uint8Array"),
            (dict(size=_SMI_577 + "lsl x2, x2, #1\n" + _ROUND_577.format(39)),
             "Uint8Array"),
            (dict(cid=124), "Int16Array"),
            (dict(fill="mov x7, #0"), "Uint8Array"),
            (dict(fill="stur w4, [x0, #0xf]"), "Uint8Array"),
            (dict(fill="stur w5, [x0, #0x13]"), "Uint8Array"),
            (dict(fill="stur w4, [x0, #0x13]\nstr xzr, [x0, #0xf]"), "Uint8Array"),
            (dict(size=odd, cid=95, fill=keep), "TwoByteString"),
            (dict(size=wide, cid=95, fill=keep), "TwoByteString"),
            (dict(compressed=False), "Uint8Array"),
            (dict(cid=78), "SuspendState"), (dict(cid=67), "Record")):
        text = "\n".join(_sized_577(**kw))
        assert f"new {name}(...)" in text and ".tags" not in text, (kw, text)
    assert "new cid800(...)" in "\n".join(_sized_577(cid=800))


def test_guard_a_word_that_is_no_size_tag_over_a_constant_keeps_its_rows():
    """A guard, which passes on main: the class id is the constant's only where the
    register adds nothing to it (#577). Another limit, shift or way out of the compare,
    a constant with a size tag of its own or with no class id, a row that keeps the size
    or the tag in another register, and a header stored at 32 bits keep the store, and
    the rows that made the word print as they did."""
    good = _TAGS_577[0]
    for kw in (dict(tag=good.replace("#0xf0", "#0x1f0")),
               dict(tag=good.replace("#4", "#5")),
               dict(tag=good.replace("xzr, x2, hi", "x2, xzr, hi")),
               dict(tag=good.replace("hi", "ge")),
               dict(tag=good.replace("xzr", "x7")),
               dict(tag=good + "\nadd x2, x2, #1"),
               dict(tag=good + "\nmov x5, x2", fill="stur x5, [x0, #0x17]"),
               dict(tag=_TAGS_577[2].rsplit("\n", 1)[0]),
               dict(tag=_TAGS_577[3].replace("mov x2, #0\n", "mov x2, #0x20\n")),
               dict(low=0x11c), dict(cid=0), dict(store="stur w2, [x0, #-1]")):
        body = _sized_577(**kw)
        assert _raw_577(body), (kw, body)


def test_guard_a_size_that_is_not_the_one_reserved_keeps_its_rows():
    """A guard, which passes on main: the size in the tag has to be the bytes the bump
    reserved (#577). Another register's, one changed since, one not rounded to 16, a
    top something may have written before it went back, a pointer to somewhere else in
    the object, a label another branch reaches and a jump through a register, which may
    reach any row, keep the store."""
    size = _SMI_577 + _ROUND_577.format(39)
    for kw in (dict(bump=_BUMP_577.replace("x0, x2", "x0, x7")),
               dict(bump=_BUMP_577 + "\n    add x2, x2, #0x10"),
               dict(size=size.replace("fff0", "fff8")),
               dict(bump=_BUMP_577.replace("ldr x6", "str x5, [x7]\n    ldr x6")),
               dict(bump=_BUMP_577.replace("#0x60]\n    add x0", "#0x70]\n    add x0")),
               dict(bump=_BUMP_577.replace("x0, x0, #1", "x0, x0, #0x11")),
               dict(tag="cbz x9, IN\n" + _TAGS_577[0].replace("lsl", "IN:\nlsl")),
               dict(tag="cbz x9, IN\nIN:\n" + _TAGS_577[0]),
               dict(fill="stur w4, [x0, #0x13]\nbr x9")):
        text = "\n".join(_sized_577(**kw))
        assert "new " not in text and "csel x2, xzr, x2, hi" in text, (kw, text)


def test_the_header_word_read_after_its_store_is_the_word():
    """AllocateContextStub saves the register that held the header word round a barrier
    the null it stores never takes. The rows that made the word print nothing, so what
    reads it after the store reads all of it, and the constant's register still holds
    the constant (#577)."""
    body = _sized_577(fill="stur w4, [x0, #0x13]\nstr x2, [x8]\nstr x16, [x8, #8]")
    text = "\n".join(body)
    size = r"\(x4\.toSigned\(32\) >> 1\) \+ 39 & 0xfffffffffffffff0"
    assert re.search(rf"= \(\(?{size}\)? u<= 0xf0 \? \(?{size}\)? << 4 : 0\) \| "
                     r"0x7401c;", text), body
    assert re.search(r"= 0x7401c;", text) and "new Uint8Array(x4" in text, body


def test_a_header_no_birth_is_known_for_prints_its_whole_word():
    """The `new` also takes `_addr_facts` having the store as the object's birth. Where
    it does not, the store prints the word it stores, from the size, and not the
    register the folded rows left the size in (#577)."""
    from jadart import expr
    real = expr._addr_facts
    expr._addr_facts = lambda *a: real(*a)[:2] + ({},)
    try:
        body = _sized_577()
    finally:
        expr._addr_facts = real
    line = next(ln for ln in body if ".tags = " in ln)
    assert line.endswith(" << 4 : 0) | 0x7401c;") and " u<= 0xf0 ? " in line, body


def _static_lift(rows, names, table=0x78):
    """Tier 3 of `rows` and a `ret`, with those statics named off the Thread's slot."""
    from jadart.expr import lift_function
    from jadart.fields import AllocLayout, StaticLayout
    allocs = AllocLayout()
    allocs.statics = StaticLayout(table=table, names=dict(names))
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows + [("ret", "")])]
    return [ln.strip() for ln in lift_function(ann, allocs=allocs)]


def test_a_static_field_is_read_and_written_by_its_name():
    # `THR.field_0x78.field_0x6a1` named nothing a reader could look up, and the class
    # listed the field with no id. The word is `id * 8` off the table the Thread points
    # at (FieldTable::OffsetOf, runtime_api.cc:1001), and 0x6a0 is id 212.
    names = {212: "Zone._current@5", 3: "_seed"}
    load = [("ldr", "x0, [x26, #0x78]"), ("ldr", "x0, [x0, #0x6a0]")]
    assert _static_lift(load, names) == ["return Zone._current@5;"]
    # A field of a library has no class to print.
    assert _static_lift([("ldr", "x0, [x26, #0x78]"), ("ldr", "x0, [x0, #0x18]")],
                        names) == ["return _seed;"]
    assert _static_lift([("ldr", "x2, [x26, #0x78]"), ("str", "x1, [x2, #0x6a0]"),
                         ("mov", "x0, x22")], names) == [
        "Zone._current@5 = x1;", "return NULL;"]
    # A field of the value keeps its offset after the name.
    assert _static_lift(load + [("ldur", "w0, [x0, #0xf]")], names) == [
        "return Zone._current@5.field_0x10;"]


def test_a_static_is_named_only_at_its_own_word_of_its_own_table():
    names = {212: "Zone._current@5"}
    slot = "THR.field_0x78.field_0x6a1"
    load = [("ldr", "x0, [x26, #0x78]"), ("ldr", "x0, [x0, #0x6a0]")]
    # No Field kept for the id: the precompiler drops one and leaves its word.
    assert _static_lift(load, {7: "A.b"}) == [f"return {slot};"]
    # Another slot of the Thread, as the table of shared fields is, counts its own ids.
    assert _static_lift([("ldr", "x0, [x26, #0x80]"), ("ldr", "x0, [x0, #0x6a0]")],
                        names) == ["return THR.field_0x80.field_0x6a1;"]
    assert _static_lift(load, names, table=0x68) == [f"return {slot};"]
    # Not at a word of the table, and not a word wide.
    assert _static_lift([("ldr", "x0, [x26, #0x78]"), ("ldr", "x0, [x0, #0x6a4]")],
                        names) == ["return THR.field_0x78.field_0x6a5;"]
    assert "Zone" not in " ".join(_static_lift(
        [("ldr", "x0, [x26, #0x78]"), ("ldrb", "w0, [x0, #0x6a0]")], names))
    # No table for the release: nothing is named.
    assert _static_lift(load, names, table=None) == [f"return {slot};"]


def test_a_string_that_spells_a_static_slot_is_left_alone():
    from jadart.expr import _name_statics
    from jadart.fields import StaticLayout
    st = StaticLayout(table=0x78, names={1: "A.b"})
    line = '  f("THR.field_0x78.field_0x9", THR.field_0x78.field_0x9);'
    assert _name_statics([line], st) == ['  f("THR.field_0x78.field_0x9", A.b);']
    assert _name_statics(["  t0 = THR.field_0x78.field_0x91;"], st) == [
        "  t0 = THR.field_0x78.field_0x91;"]


def _statics_fr(fields, classes=((20, "Zone"), (21, "::")), patch=None):
    """A fill of static Fields, each (ref, name, owner, id, kind bits)."""
    from jadart.fillwalk import FillResult
    strings = {100 + ref: name for ref, name in classes}
    strings.update({200 + f[0]: f[1] for f in fields})
    fr = FillResult(strings=strings, functions=[],
                    fields=[(f[0], 200 + f[0], f[2]) for f in fields],
                    classes=[(ref, 100 + ref, 5 + ref, 0) for ref, _n in classes],
                    types={}, codes=[], pool=[], end_pos=0, first_ref=10)
    fr.field_meta = {f[0]: (f[4], 300 + f[0]) for f in fields}
    fr.smi_values = {300 + f[0]: f[3] for f in fields}
    fr.patch_class = dict(patch or {})
    return fr


def _hdr(dart="3.12.2"):
    return types.SimpleNamespace(epoch=types.SimpleNamespace(dart=dart))


def test_a_static_is_named_only_where_one_field_holds_its_id():
    from jadart.fields import recover_statics
    static, shared, instance = 0b10, 0b10 | 1 << 15, 0
    got = recover_statics(_hdr(), _statics_fr([
        (40, "_current@5", 20, 212, static), (41, "_seed", 21, 3, static),
        # Two at one id: the ids were not read as the VM wrote them.
        (42, "a", 20, 9, static), (43, "b", 20, 9, static),
        # A shared field's id counts in the isolate group's table (il.cc:4548).
        (44, "_shared", 20, 0, shared),
        # An instance field's number is an offset. A field of a PatchClass is its
        # class's, and one whose owner is unknown has no name to print.
        (45, "x", 20, 2, instance), (46, "_p", 30, 4, static), (47, "q", 31, 5, static),
    ], patch={30: 20}))
    assert got.names == {212: "Zone._current@5", 3: "_seed", 4: "Zone._p"}
    assert (got.declared, got.shared, got.clashed, got.unnamed) == (7, 1, 2, 1)
    assert got.slot(40) == 212 * 8 and got.slot(44) is None and got.slot(42) is None
    # A header alone gives the ids and no table, so a lift names nothing by it.
    assert got.table is None and got.refused == ""
    # Before 3.5 there is no shared bit, and bit 15 is another's.
    old = recover_statics(_hdr("3.4.4"), _statics_fr([(44, "_s", 20, 0, shared)]))
    assert old.names == {0: "Zone._s"}
    # A release whose Field bits were not read names nothing.
    new = recover_statics(_hdr("9.9.9"), _statics_fr([(40, "c", 20, 1, static)]))
    assert new.names == {} and new.ids == {} and new.refused


def test_a_static_whose_name_reads_as_the_lifters_own_keeps_its_slot():
    from jadart.fields import recover_statics
    got = recover_statics(_hdr(), _statics_fr(
        [(40, "x", 20, 1, 2), (41, "t0", 21, 2, 2), (42, "ok", 21, 3, 2),
         (43, "y", 22, 4, 2), (44, "this", 21, 5, 2), (45, "z", 23, 6, 2)],
        classes=((20, "a1"), (21, "::"), (22, "t3"), (23, "")),
    ))
    # `a1.x` would read as a field of the first argument, and `t0` as a temporary.
    assert got.names == {3: "ok"} and got.unnamed == 5


def test_two_statics_of_one_spelling_keep_their_slots():
    # Two plugins each generate a class PigeonInstanceManager with a static
    # `instance` (org.digiagriapp has the pair at words 0x1be8 and 0x2818). One
    # name for both would read as one variable.
    from jadart.fields import recover_statics
    fr = _statics_fr(
        [(40, "instance", 20, 3, 2), (41, "instance", 22, 9, 2), (42, "other", 22, 4, 2)],
        classes=((20, "Pigeon"), (21, "::"), (22, "Pigeon")))
    st = recover_statics(_hdr(), fr)
    assert st.names == {4: "Pigeon.other"} and st.same_name == 2
    # The listing joins on the id, which each still has.
    assert (st.slot(40), st.slot(41)) == (3 * 8, 9 * 8)


def test_a_release_that_writes_a_statics_value_names_none():
    # Through 2.17 the ref after a static Field's scalars is its first value, and the
    # static `retries = 3` would have been called the field at word 3.
    from jadart import versions
    from jadart.fields import recover_statics
    rows = [(40, "retries", 20, 3, 2)]
    assert recover_statics(_hdr("2.18.6"), _statics_fr(rows)).names
    old = {e.dart: e for e in versions.known_epochs() if not e.statics_in_roots}
    assert sorted(old) == ["2.13.4", "2.14.4", "2.15.1", "2.16.2", "2.17.6"]
    for epoch in old.values():
        got = recover_statics(types.SimpleNamespace(epoch=epoch), _statics_fr(rows))
        assert not got.names and not got.ids and got.refused


def _static_code(rows, sizes, table=0x78):
    """An arm64 image of functions of `sizes` instructions, from `rows`: a
    ("read" | "write" | "walk", register, word) pair of instructions, or "nop"."""
    import struct
    words = []
    for row in rows:
        if row == "nop":
            words.append(0xD503201F)
            continue
        what, reg, word = row
        words.append(0xF9400340 | (table // 8) << 10 | reg)   # ldr xR, [x26, #table]
        words.append({"read": 0xF9400000 | (word // 8) << 10 | reg << 5 | 1,
                      "write": 0xF9000000 | (word // 8) << 10 | reg << 5 | 1,
                      "walk": 0x8B040863}[what])              # add x3, x3, x4, lsl #2
    ranges, at = [], 0
    for n in sizes:
        ranges.append(types.SimpleNamespace(pc_offset=at, size=4 * n))
        at += 4 * n
    from jadart.versions import Arch
    return types.SimpleNamespace(
        text=struct.pack(f"<{len(words)}I", *words), all_ranges=ranges,
        arch=Arch(name="arm64", word_size=8, compressed=True))


def test_the_readers_and_the_writers_of_a_static_are_told_apart():
    from jadart.fields import static_xrefs
    image = _static_code(
        [("read", 0, 0x6a0), "nop", ("write", 16, 0x6a0),      # function 0: both
         ("read", 1, 0x6a0), ("read", 2, 0x10),                # function 1: two reads
         ("write", 16, 0x10), "nop", "nop"],                   # function 2: a write
        sizes=(5, 4, 4))
    hits, unread = static_xrefs(image, 0x78)
    assert hits == {0x6a0: ({0, 1}, {0}), 0x10: ({1}, {2})} and unread == 0
    # Another slot of the Thread is another table: none of these is a read of it.
    assert static_xrefs(image, 0x80) == ({}, 0)


def test_a_load_of_the_static_table_that_reads_no_word_is_counted_not_guessed():
    # The stub that initializes a late static indexes the table by a register. A
    # load whose second instruction is in the next function is no pair either, and
    # neither is one whose second instruction goes through another register.
    from jadart.fields import static_xrefs
    image = _static_code([("walk", 3, 0), "nop", ("read", 0, 0x20)], sizes=(3, 1, 1))
    assert static_xrefs(image, 0x78) == ({}, 2)
    image = _static_code([("read", 0, 0x20)], sizes=(2,))
    import struct
    other = bytearray(image.text)
    struct.pack_into("<I", other, 4, 0xF9401021)              # ldr x1, [x1, #0x20]
    image.text = bytes(other)
    assert static_xrefs(image, 0x78) == ({}, 1)
    image.arch = types.SimpleNamespace(name="arm")
    from jadart.disasm import UnsupportedArch
    try:
        static_xrefs(image, 0x78)
    except UnsupportedArch as e:
        assert "arm64 and x64" in str(e)
    else:
        raise AssertionError("arm32 was scanned as arm64")


def test_a_static_is_asked_for_by_name_by_field_or_by_word():
    from jadart.cli import _static_matches
    from jadart.fields import recover_statics
    fr = _statics_fr(
        [(40, "_current@5048458", 20, 212, 2), (41, "instance", 22, 3, 2),
         (42, "instance", 23, 9, 2), (43, "_cache@7", 20, 5, 2 | 1 << 15),
         (44, "t0", 20, 6, 2)],
        classes=((20, "Zone"), (21, "::"), (22, "Pigeon"), (23, "Pigeon")))
    st = recover_statics(_hdr(), fr)
    for needle in ("Zone._current@5048458", "Zone._current", "_current",
                   "_current@5048458", "0x6a0", "1696"):
        assert _static_matches(st, needle) == ([(0x6a0, "Zone._current@5048458")], [])
    # Two statics of one spelling are two words, and both are listed.
    assert _static_matches(st, "Pigeon.instance") == (
        [(0x18, "Pigeon.instance"), (0x48, "Pigeon.instance")], [])
    # The lifter keeps the slot of a static named like a temporary; it is found here.
    assert _static_matches(st, "Zone.t0") == ([(0x30, "Zone.t0")], [])
    # A shared static is named and has no word of this table.
    assert _static_matches(st, "_cache") == ([], ["Zone._cache@7"])
    assert _static_matches(st, "Zone") == ([], []) == _static_matches(st, "current")
    # A word with no Field is still a word.
    assert _static_matches(st, "0x100") == ([(0x100, "")], [])
    for bad in ("0x6a4", "-8"):
        try:
            _static_matches(st, bad)
        except ValueError:
            continue
        raise AssertionError(bad)


def _xrefs_field(path, *argv):
    import contextlib
    import io
    import json
    from jadart import cli
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(["xrefs", path, "field", *argv])
    text = out.getvalue()
    return rc, (json.loads(text) if "-j" in argv else text), err.getvalue()


def test_xrefs_lists_who_reads_and_who_writes_a_static_of_the_fixture():
    # sdk/lib/async/zone.dart at 3.12.2: only `Zone._enter` and `Zone._leave` store
    # `Zone._current`, and both are inlined. Their callers are `_rootRun`,
    # `_rootRunUnary` and `_rootRunBinary` there and `_propagateToListeners` in
    # future_impl.dart. `_RootZone.run` only compares it with the root zone.
    _needs_capstone()
    rc, doc, _err = _xrefs_field(CLEAN, "Zone._current", "-j")
    assert rc == 0 and doc["ok"] and doc["kind"] == "field" and doc["count"] == 1
    assert doc["table"] == 0x78 and doc["shared"] == []
    (entry,) = doc["entries"]
    assert entry["field"] == "Zone._current@5048458" and entry["word"] == 0x6a0
    writers = sorted(r["name"] for r in entry["written_by"])
    assert writers == ["_propagateToListeners@5048458", "_rootRun@5048458",
                       "_rootRunBinary@5048458", "_rootRunUnary@5048458"], writers
    readers = {(r["class"], r["name"]) for r in entry["read_by"]}
    assert ("_RootZone@5048458", "run") in readers and set(writers) <= {
        n for _c, n in readers}
    assert ("_RootZone@5048458", "run") not in {
        (r["class"], r["name"]) for r in entry["written_by"]}
    # The two the scan cannot attribute are the two stubs that walk the table.
    assert doc["unattributed_loads"] == 2
    # What the text of a reader says is what the list says.
    body = "\n".join(jadart.decompile(CLEAN, "_rootRun@5048458")[0]["body"])
    assert "Zone._current@5048458 = " in body
    rc, text, _err = _xrefs_field(CLEAN, "0x6a0")
    assert rc == 0 and text.startswith("// static @0x6a0  Zone._current@5048458\n")
    assert "//   read by\n" in text and "//   written by\n" in text
    assert text.index("read by") < text.index("written by")


def test_xrefs_field_refuses_what_it_cannot_list():
    _needs_capstone()
    # A shared static counts in the isolate group's table: named, and not searched.
    rc, doc, _err = _xrefs_field(CLEAN, "_cacheThreadLocal", "-j")
    assert rc == 0 and doc["entries"] == [] and doc["shared"] == [
        "_Double@0150898._cacheThreadLocal@0150898"]
    rc, text, _err = _xrefs_field(CLEAN, "_cacheThreadLocal")
    assert "is a shared static" in text and "read by" not in text
    rc, doc, _err = _xrefs_field(CLEAN, "noSuchField", "-j")
    assert rc == 1 and not doc["ok"] and doc["count"] == 0
    rc, _text, err = _xrefs_field(CLEAN, "0x6a4")
    assert rc == 2 and "multiple of 8" in err
    rc, _text, err = _xrefs_field(CLEAN, "Zone._current", "--class", "Zone")
    assert rc == 2 and "--class is not supported for field xrefs" in err
    # A word whose Field the compiler dropped is listed without a name.
    rc, text, _err = _xrefs_field(CLEAN, "0x8")
    assert rc == 0 and "(its Field was not kept)" in text


def test_xrefs_field_reads_x86_64_as_it_reads_arm64():
    _needs_capstone()
    from helpers import CLEAN_X64
    rc, doc, _err = _xrefs_field(CLEAN_X64, "Zone._current", "-j")
    assert rc == 0 and doc["count"] == 1
    (entry,) = doc["entries"]
    assert sorted(r["name"] for r in entry["written_by"]) == [
        "_propagateToListeners@5048458", "_rootRun@5048458", "_rootRunBinary@5048458",
        "_rootRunUnary@5048458"]
    assert ("_RootZone@5048458", "run") in {
        (r["class"], r["name"]) for r in entry["read_by"]}
    assert doc["unattributed_loads"] == 2


def test_every_registered_release_has_its_shared_bit():
    # A release with no row names no static, silently, so a release that is
    # registered without one has to fail here and not in someone's output.
    from jadart import versions
    from jadart.fields import SHARED_BIT
    from jadart.vmstubs import THREAD_SLOTS
    missing = sorted({e.dart for e in versions.known_epochs()} - set(SHARED_BIT))
    assert not missing, f"run tools/gen_field_bits.py for {missing}"
    assert set(SHARED_BIT) == set(THREAD_SLOTS)
    # The bit came with 3.5 and has not moved.
    assert {SHARED_BIT[r] for r in SHARED_BIT if r.startswith(("2.", "3.0", "3.1.",
            "3.2", "3.3", "3.4"))} == {None}
    assert SHARED_BIT["3.5.4"] == SHARED_BIT["3.15.0-235.1.beta"] == 15


def _votes_image(pairs, release="3.12.2"):
    """An arm64 image whose code reads a static at each (Thread offset, table word) of
    `pairs` and then loads pool slot 0x20, which holds Field 40 with id 212."""
    import struct
    words = []
    for thr, word in pairs:
        words += [0xF9400340 | (thr // 8) << 10,              # ldr x0, [x26, #thr]
                  0xF9400000 | (word // 8) << 10,             # ldr x0, [x0, #word]
                  0xEB10001F,                                 # cmp x0, x16
                  0xF9400362 | (0x20 // 8) << 10,             # ldr x2, [x27, #0x20]
                  0xD503201F]                                 # nop
    from jadart.versions import Arch
    return types.SimpleNamespace(
        text=struct.pack(f"<{len(words)}I", *words),
        arch=Arch(name="arm64", word_size=8, compressed=True),
        epoch=types.SimpleNamespace(dart=release, tag=None, cid_table=None))


def test_the_code_of_the_binary_has_to_read_statics_off_the_releases_slot():
    # The Thread offset of the table is the release's. Where a function hands a late
    # static's Field to the stub that initializes it, the read of that static sits just
    # above, and its Thread offset is the binary's own word on the matter.
    from jadart.disasm import pool_byte_offset
    from jadart.fields import recover_statics
    assert pool_byte_offset(2) == 0x20

    def got(pairs):
        fr = _statics_fr([(40, "_current@5", 20, 212, 2), (41, "_seed", 21, 3, 2)])
        fr.pool = [("imm", 0), ("imm", 0), ("ref", 40)]
        return recover_statics(_votes_image(pairs), fr)
    st = got([(0x78, 0x6a0), (0x78, 0x6a0)])
    assert (st.table, st.proved, st.refused) == (0x78, 2, "") and len(st.names) == 2
    # No site at all proves nothing and refuses nothing: the release's offset stands.
    st = got([])
    assert (st.table, st.proved) == (0x78, 0) and len(st.names) == 2
    # Another word of the table above the load is another field's read: no vote.
    st = got([(0x80, 0x18)])
    assert (st.table, st.proved) == (0x78, 0) and len(st.names) == 2
    # This field's own word read off another slot: the release's table is not this
    # binary's, and no static is named.
    for pairs in ([(0x80, 0x6a0)], [(0x78, 0x6a0), (0x68, 0x6a0)]):
        st = got(pairs)
        assert st.names == {} and st.ids == {} and st.table is None and st.refused


def test_the_statics_of_the_fixture_read_as_the_sdk_declares_them(clean_loaded):
    # sdk/lib/async/zone.dart at 3.12.2: `static _Zone _current = _rootZone;` in Zone,
    # and `_rootRun` is
    #     if (identical(Zone._current, zone)) return f();
    #     _Zone old = Zone._enter(zone);
    #     try { return f(); } finally { Zone._leave(old); }
    # where `_enter` reads `_current`, stores the zone there and returns the old one,
    # and `_leave` stores it back.
    _needs_capstone()
    from jadart.fields import recover_statics
    image, fr, _hdr = clean_loaded
    st = recover_statics(image, fr)
    assert st.refused == "" and st.clashed == 0 and st.table == 0x78
    assert st.proved == 409, st.proved
    assert st.names[0x6a0 // 8] == "Zone._current@5048458"
    assert st.shared == 15 and len(st.names) == 160, (st.shared, len(st.names))
    body = _lift_json("_rootRun@5048458")["body"]
    text = "\n".join(body)
    cur = "Zone._current@5048458"
    assert f"t1 = {cur};" in text
    call = r"t\d+ = t\d+\.field_0x20\(t\d+\);"
    assert re.search(rf"{re.escape(cur)} = t2;\n(?:.*\n)*?.*{call}\n\s*"
                     rf"{re.escape(cur)} = t1;", text), text
    assert "THR.field_0x78." not in text


def test_a_class_lists_a_static_with_its_word_of_the_table(capsys):
    # The listing gave a static no place at all, so a read below tier 3,
    # `ldr x0, [x0, #0x6a0]` off the table, could not be joined to it by hand.
    from jadart import cli
    assert cli.main(["classes", CLEAN, "-f", "Zone"]) == 0
    out = capsys.readouterr().out
    assert "  _current@5048458;   // static @0x6a0\n" in out
    # A shared static is in another table, whose word is not known here.
    assert "  _printClosure@10040228;   // static\n" in out
    from jadart.dartspell import spell, unspell
    lines = ["class Zone {", "  _current@5048458;   // static @0x6a0", "  s;   // static",
             "}"]
    dart = spell(lines)
    assert dart[1] == "  var _current$5048458;   // static @0x6a0", dart
    assert unspell(dart) == lines


def _init_lift(rows, stub, slots=None, arch=None):
    """Tier 3 of `rows`, a `bl` to the stub `stub` and a `ret`, with those pool slots
    holding a Field."""
    from jadart.expr import lift_function
    from jadart.fields import AllocLayout
    allocs = AllocLayout()
    allocs.field_slots = dict({0x20: "Zone._current@5", 0x9758: "_seed", 0x30: "A._b"}
                              if slots is None else slots)
    rows = [(*r, "")[:3] for r in rows] + [
        ("bl", "#0x200", f"  ; -> _iso_stub_{stub}Stub"), ("ret", "", "")]
    ann = [(i * 4, mn, op, note) for i, (mn, op, note) in enumerate(rows)]
    return [ln.strip() for ln in lift_function(ann, allocs=allocs, arch=arch)]


def test_a_late_field_stub_prints_the_field_it_initializes():
    # `InitLateStaticField(...)` did not say which field. The stub takes the Field in
    # x2, loaded from the pool (InitStaticFieldABI::kFieldReg, constants_arm64.h:283).
    near = [("ldr", "x2, [x27, #0x20]")]
    assert _init_lift(near, "InitLateStaticField") == [
        "return InitLateStaticField(Zone._current@5);"]
    far = [("add", "x2, x27, #9, lsl #12"), ("ldr", "x2, [x2, #0x758]")]
    for stub in ("InitLateFinalStaticField", "InitSharedLateStaticField",
                 "InitSharedLateFinalStaticField", "InitStaticField"):
        assert _init_lift(far, stub) == [f"return {stub}(_seed);"], stub
    # One for an instance field takes the instance in x1 as well. It prints where it is
    # a value, and `...` where it is only a register.
    field = [("ldr", "x2, [x27, #0x30]")]
    assert _init_lift([("ldur", "w1, [x5, #0xf]")] + field, "InitLateInstanceField") == [
        "return InitLateInstanceField(x5.field_0x10, A._b);"]
    assert _init_lift([("mov", "x1, x22")] + field, "InitLateFinalInstanceField") == [
        "return InitLateFinalInstanceField(NULL, A._b);"]
    for obj in ([], [("mov", "x1, x5")], [("ldr", "x1, [x29, #0x10]")]):
        assert _init_lift(obj + field, "InitLateInstanceField") == [
            "return InitLateInstanceField(..., A._b);"], obj


def test_a_late_field_stub_prints_no_field_the_rows_do_not_prove():
    near = [("ldr", "x2, [x27, #0x20]")]
    unknown = ["return InitLateStaticField(...);"]
    # A slot that holds no Field with a name, and a register nothing here loaded.
    assert _init_lift([("ldr", "x2, [x27, #0x28]")], "InitLateStaticField") == unknown
    assert _init_lift([], "InitLateStaticField") == unknown
    assert _init_lift(near, "InitLateStaticField", slots={}) == unknown
    # The register was written again after the load, or loaded from an object.
    assert _init_lift(near + [("mov", "x2, x3")], "InitLateStaticField") == unknown
    assert _init_lift([("ldr", "x2, [x5, #0x20]")], "InitLateStaticField") == unknown
    # The field of another register's load is not this call's.
    assert _init_lift([("ldr", "x3, [x27, #0x20]")], "InitLateStaticField") == unknown
    # A stub with another ABI keeps its dots, whatever x2 holds.
    assert _init_lift(near, "InitAsync") == ["return InitAsync(...);"]
    assert _init_lift(near, "CloneContext") == ["return CloneContext(...);"]


def test_a_late_field_stub_reads_the_field_from_rdx_on_x86_64():
    # InitStaticFieldABI::kFieldReg is RDX there (constants_x64.h:249). The fixture's
    # `Zone.current` getter reads `static _Zone _current = _rootZone;`
    # (sdk/lib/async/zone.dart), whose initializer runs the first time.
    _needs_capstone()
    from helpers import CLEAN_X64
    from jadart import cli
    import contextlib
    import io
    want = "InitLateStaticField(Zone._current@5048458)"
    assert want in "\n".join(_lift_json("runGuarded")["body"])
    if not _capstone_available():
        return _skip("  SKIP the x86_64 half (no capstone)")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert cli.main(["lift", CLEAN_X64, "runGuarded"]) == 0
    assert want in buf.getvalue()


def test_the_field_a_pool_slot_holds_is_named_as_a_static_is():
    from jadart.disasm import pool_byte_offset
    from jadart.fields import field_slots
    fr = _statics_fr([(40, "_current@5", 20, 212, 2), (41, "_seed", 21, 3, 2),
                      (42, "_b", 20, 2, 0), (43, "x", 22, 1, 2)],
                     classes=((20, "Zone"), (21, "::"), (22, "t0")))
    fr.pool = [("ref", 40), ("imm", 41), ("ref", 41), ("ref", 42), ("ref", 43),
               ("ref", 999)]
    image = types.SimpleNamespace(arch=None)
    assert field_slots(image, fr) == {
        pool_byte_offset(0): "Zone._current@5", pool_byte_offset(2): "_seed",
        pool_byte_offset(3): "Zone._b"}


def _pool_call(rows, slots=None, pool=None):
    """Tier 3 of `rows`, a `blr x30` and a `ret`, with those pool slots holding the
    Code of a stub."""
    from jadart.expr import lift_function
    from jadart.fields import AllocLayout
    allocs = AllocLayout()
    allocs.stub_slots = dict({0x20: "InstanceOf", 0x9758: "DoubleToInteger"}
                             if slots is None else slots)
    rows = list(rows) + [("blr", "x30"), ("ret", "")]
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
    return [ln.strip() for ln in lift_function(ann, pool, allocs=allocs)]


def _converted(pops=("x1, x2", "q0, q1"), stub="DoubleToInteger"):
    """Tier 3 of a double made an int, `d0.floor()`, with x1, x2, d0 and d1 = 2.0 saved
    round the call its slow path makes, and all four read after it."""
    from jadart.expr import lift_function
    from jadart.fields import AllocLayout
    size = {"x": 0x10, "q": 0x20}
    rows = [("fmov", "d1, #2.0"), ("fcmp", "d0, d0"), ("b.vs", "#0x34"),
            ("fcvtms", "x3, d0"), ("asr", "x16, x3, #0x1e"),
            ("cmp", "x16, x3, asr #63"), ("b.ne", "#0x34"), ("lsl", "x3, x3, #1"),
            ("stur", "d1, [x2, #7]"), ("stur", "d0, [x2, #15]"),
            ("stur", "x3, [x2, #0x17]"), ("mov", "x0, x1"), ("ret", ""),
            ("stp", "q0, q1, [x15, #-0x20]!"), ("stp", "x1, x2, [x15, #-0x10]!"),
            ("fmov", "d0, d1"), ("mov", "x0, #0x46"), ("ldr", "x30, [x27, #0x20]"),
            ("ldur", "x30, [x30, #7]"), ("blr", "x30"), ("mov", "x3, x0"),
            *(("ldp", f"{p}, [x15], #{size[p[0]]:#x}") for p in pops), ("b", "#0x20")]
    allocs = AllocLayout()
    allocs.stub_slots = {0x20: stub}
    return [ln.strip() for ln in lift_function(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)], None, allocs=allocs)]


def test_a_value_saved_round_a_conversion_s_call_is_what_it_was():
    """The slow path of a double made an int saves the live registers, calls
    DoubleToInteger through the pool and puts them back (DoubleToIntegerSlowPath,
    il_arm64.cc). It loads the call over d0 and x0 after saving them, so the pops were
    read as loads of unknown words: `x2.field_0x8 = d1;`, the d1 the function came in
    with, for a store of 2.0, and `t7 = SP.field_0x0` for x1."""
    got = _converted()
    assert got[-4:] == ["x2.field_0x8 = 2.0;", "x2.field_0x10 = d0;",
                        "x2.field_0x18 = t1;", "return x1;"], got
    assert not any("SP" in ln or "_unknown" in ln for ln in got), got


def test_guard_only_a_pop_that_mirrors_its_push_past_such_a_stub_gives_a_value_back():
    """A pop into other registers than were pushed gives back something else, and a stub
    that runs code of the program may write the fields a saved value reads. Neither puts
    back what was there before."""
    got = _converted(pops=("x2, x1", "q0, q1"))
    assert "x2.field_0x8 = 2.0;" not in got and "return x1;" not in got, got
    got = _converted(stub="Await")
    assert "x2.field_0x8 = 2.0;" not in got and "return x1;" not in got, got
    assert not any(re.search(r"= d[01];", ln) for ln in got), got


def test_a_stub_called_through_its_code_in_the_pool_prints_its_name():
    # `pool_0x2650.field_0x8(...)` was a stub the snapshot names: the pool slot holds
    # its Code and the call goes through the word at 7, the entry point.
    near = [("ldr", "x30, [x27, #0x20]"), ("ldur", "x30, [x30, #7]")]
    assert _pool_call(near) == ["return InstanceOf(...);"]
    far = [("add", "x17, x27, #9, lsl #12"), ("ldr", "x30, [x17, #0x758]"),
           ("ldur", "x30, [x30, #7]")]
    assert _pool_call(far) == ["return DoubleToInteger(...);"]
    # The Code in one register and its entry point in another.
    assert _pool_call([("ldr", "x24, [x27, #0x20]"), ("ldur", "x30, [x24, #7]")]) == [
        "return InstanceOf(...);"]
    # Under the label a pool map gives the slot, which is the same slot.
    assert _pool_call(near, pool={0x20: "&stub"}) == ["return InstanceOf(...);"]


def test_a_call_through_the_pool_is_named_only_as_a_stubs_entry_point():
    near = [("ldr", "x30, [x27, #0x20]"), ("ldur", "x30, [x30, #7]")]
    # A slot that holds no stub's Code, and no table at all.
    assert _pool_call([("ldr", "x30, [x27, #0x28]"), ("ldur", "x30, [x30, #7]")]) == [
        "return pool_0x28.field_0x8(...);"]
    assert _pool_call(near, slots={}) == ["return pool_0x20.field_0x8(...);"]
    # Another word of the Code is another entry, or no entry.
    assert _pool_call([("ldr", "x30, [x27, #0x20]"), ("ldur", "x30, [x30, #0xf]")]) == [
        "return pool_0x20.field_0x10(...);"]
    # The Code came out of an object, and not from the pool.
    assert _pool_call([("ldr", "x30, [x5, #0x20]"), ("ldur", "x30, [x30, #7]")]) == [
        "return x5.field_0x21.field_0x8(...);"]
    # The register that held the Code was written again before the entry was read.
    got = _pool_call([("ldr", "x24, [x27, #0x20]"), ("mov", "x24, x3"),
                      ("ldur", "x30, [x24, #7]")])
    assert got == ["return x3.field_0x8(...);"], got


def test_the_stubs_the_fixture_calls_through_the_pool_are_named():
    # double.round is `roundToDouble().toInt()` (sdk/lib/_internal/vm/lib/double.dart),
    # and the conversion's slow path calls the DoubleToInteger stub through the pool
    # (DoubleToIntegerInstr, il_arm64.cc).
    _needs_capstone()
    from helpers import CLEAN_X64
    from jadart.disasm import load_instructions
    from jadart.fields import stub_slots
    image, fr, _hdr = load_instructions(CLEAN)
    slots = stub_slots(image, fr)
    assert slots[0x2650] == "DoubleToInteger" and slots[0x268] == "InstanceOf"
    assert len(slots) == 18, sorted(slots.values())
    fn = _lift_json("0x2cc314")
    assert fn["name"] == "round", fn["name"]
    assert any("= DoubleToInteger(...);" in ln for ln in fn["body"]), fn["body"]
    assert {"name": "DoubleToInteger", "kind": "stub"} in fn["calls"], fn["calls"]
    assert not any(".field_0x8(" in ln for ln in fn["body"])
    if not _capstone_available():
        return _skip("  SKIP the x86_64 half (no capstone)")
    image, fr, _hdr = load_instructions(CLEAN_X64)
    assert sorted(stub_slots(image, fr).values()) == sorted(slots.values())

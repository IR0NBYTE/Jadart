"""Tier 3 on Dart 2.18, whose header has the class id in its upper two bytes."""
import types

import pytest

from jadart import versions

from helpers import _INLINE_509, _MONO_ROWS, _lift_rows, _noted_509, _rows_485, _slots_509

_FEATURES = "product no-code_comments {} android compressed-pointers null-safety"
_TABLE_CALL = [("ldr", "x30, [x21, x30, lsl #3]"), ("blr", "x30"), ("ret", "")]
#: The load of x2's class id as 2.18 writes it, and as 2.19 and later do.
_SHORT = [("ldur", "x2, [x1, #0xf]"), ("ldurh", "w0, [x2, #1]")]
_LONG = [("ldur", "x2, [x1, #0xf]"), ("ldur", "x0, [x2, #-1]"),
         ("ubfx", "x0, x0, #0xc, #0x14")]


def _arch(dart, machine="arm64"):
    h = next(h for h, e in versions._EPOCHS.items() if e.dart == dart)
    features = _FEATURES.format(machine)
    if machine == "arm":
        features = features.replace("compressed-pointers", "no-compressed-pointers")
    return versions.resolve(h, features).arch


def _lift(src, dart, base=0x1000):
    """Tier 3 of `src` (`_rows_485`) as rows of an arm64 snapshot of `dart`."""
    from jadart.expr import lift_function
    ann = _slots_509(_noted_509(_rows_485(src, base), base), dart)
    return [ln.strip() for ln in lift_function(ann, arch=_arch(dart))]


def test_a_class_id_load_is_read_by_the_header_of_the_release():
    """2.19 and later load a class id in two rows, the header word and then 20 bits of
    it from bit 12. 2.18 has the id in the upper two bytes of the tags and loads it in
    one (LoadClassId, assembler_arm64.cc:1397-1405 at 2.18.6). One function reads both,
    by the release, and each form names nothing under the other's header: read as 2.19,
    2.18's row is a field at offset 2, and 2.19's bits under 2.18's header are half
    size tag."""
    from jadart import expr
    short, tags, take = (("ldurh", ("w16", "[x0, #1]")), ("ldur", ("x16", "[x0, #-1]")),
                         ("ubfx", ("x16", "x16", "#0xc", "#0x14")))
    assert expr.target_of(_arch("2.19.6")) is expr.ARM64
    assert expr.target_of("arm64") is expr.ARM64
    assert [expr.class_id_step(*r) for r in (short, tags, take)] == [
        None, ("tags", "x0"), ("cid", "x16")]
    assert expr.header_parts(0x3d19c) == (0x3d, 1)
    old = expr.target_of(_arch("2.18.6"))
    assert old is expr.ARM64_CID16 and (old.cid_pos, old.cid_bits, old.size_bits) == (
        16, 16, 8)
    assert expr.target_of(_arch("2.18.0")) is old
    with expr.use_target(old):
        assert [expr.class_id_step(*r) for r in (short, tags, take)] == [
            ("load", "x0"), ("tags", "x0"), None]
        assert expr.header_parts(0x3b019c) == (0x3b, 1)
        # not with an index, a base that moves, another offset or another width
        for mn, ops in (("ldrh", ("w16", "[x0, x1]")), ("ldrh", ("w16", "[x0, #1]!")),
                        ("ldurh", ("w16", "[x0, #3]")), ("ldurb", ("w16", "[x0, #1]")),
                        ("ldursh", ("w16", "[x0, #1]"))):
            assert expr.class_id_step(mn, ops) is None, (mn, ops)


def test_a_dispatch_call_of_dart_2_18_names_its_selector():
    """A call through the dispatch table adds the selector's offset to the receiver's
    class id. With the load 2.18 writes not read, every virtual call of a 2.18 app
    printed as `dispatch(...)`, no receiver and no selector."""
    from jadart.expr import ARM64_CID16, detect_dispatch, use_target
    old, new = _arch("2.18.6"), _arch("2.19.6")
    call = [("sub", "x30, x0, #0xfd8"), *_TABLE_CALL]
    named = ["return x1.field_0x10.sel_m0xfd8(...);"]
    none = ["var t0 = dispatch(...);   // virtual dispatch", "return t0;"]
    assert _lift_rows([*_SHORT, *call], arch=old) == named
    assert _lift_rows([*_LONG, *call], arch=new) == named
    assert _lift_rows([*_SHORT, *call], arch=new) == none
    assert _lift_rows([*_LONG, *call], arch=old) == none
    rows = [(i * 4, mn, op, "") for i, (mn, op) in enumerate([*_SHORT, *call])]
    assert detect_dispatch(rows) == {0x10: (None, None)}
    with use_target(ARM64_CID16):
        assert detect_dispatch(rows) == {0x10: ("x2", -0xfd8)}
        # the id of an untagged base is no object's, and a write of the register ends it
        thr = [(a, mn, op.replace("[x2, #1]", "[x26, #1]"), n) for a, mn, op, n in rows]
        assert detect_dispatch(thr) == {0x10: (None, None)}
        lost = rows[:2] + [(8, "ldurh", "w0, [x2, #3]", "")] + [
            (a + 4, mn, op, n) for a, mn, op, n in rows[2:]]
        assert detect_dispatch(lost) == {0x14: (None, None)}


def test_the_normal_entry_of_dart_2_18_is_twelve_bytes_past_the_monomorphic_one():
    """The class check of a monomorphic entry is three rows there and not four
    (kPolymorphicEntryOffsetAOT is 20, object.h:5497-5498 at 2.18.6). Read with 2.19's
    sixteen bytes the normal entry is taken to be a row into the body, the check is no
    guard of it, and the note names the wrong place."""
    from jadart.expr import MONOMORPHIC_ENTRY
    miss = "br x16   // x16 holds THR.field_0x288"
    rows = [("ldr", "x16, [x26, #0x288]"), ("br", "x16"), ("ldurh", "w16, [x0, #1]"),
            ("cmp", "w5, w16, lsl #1"), ("b.ne", "#0x1000"), ("ldur", "x0, [x1, #7]"),
            ("ret", "")]
    note = MONOMORPHIC_ENTRY.replace("24 bytes in", "20 bytes in")
    assert note != MONOMORPHIC_ENTRY
    body = _lift_rows(rows, 0x1000, receiver={"x1": "this"}, mono=0x1008,
                      arch=_arch("2.18.6"))
    assert body == [miss, "// " + note, "L_0x1008:",
                    "if (x5.toUnsigned(32) != (x0.field2_0x2 << 1)) {", miss, "}",
                    "return x1.field_0x8;"], body
    # 2.19's own rows under its own header, as before
    body = _lift_rows(_MONO_ROWS, 0x1000, receiver={"x1": "this"}, mono=0x1008,
                      arch=_arch("2.19.6"))
    assert body[1] == "// " + MONOMORPHIC_ENTRY and body[-1] == "return x1.field_0x8;"


#: `_INLINE_509` with the header a Mint has in 2.18.6: class id 59 from bit 16, a size
#: tag of one unit from bit 8.
_INLINE_218 = _INLINE_509.replace("mov x3, #0xd19c\nmovk x3, #0x3, lsl #16",
                                  "mov x3, #0x19c\nmovk x3, #0x3b, lsl #16")
_SLOW = "bl MINT1\nmov x1, x0\n"


def test_an_inline_allocation_of_dart_2_18_is_the_class_its_header_names():
    """The header an inline allocation stores is a constant: the class id, and the size
    in units of sixteen bytes. Taken apart as 2.19's, 2.18's header for a double read
    `new cid960()`, the id shifted by four bits, which in a large app is some class's
    name. By its own header it is the class, where the size tag is the bytes the rows
    reserved, and any other word stays a store to the header."""
    assert _INLINE_218 != _INLINE_509
    got = _lift(_INLINE_218 % ("", _SLOW), "2.18.6")
    assert "var t1 = new cid59();" in got and not [ln for ln in got if ".tags" in ln], got
    # 3.12's header for a Mint, under 2.18's: its size tag there is 0xd1 units
    got = _lift(_INLINE_509 % ("", _SLOW), "2.18.6")
    assert "(t0 - 15).tags = 0x3d19c;" in got and "new cid" not in " ".join(got), got
    # and 2.18's under 3.12's is the wrong class this is about: 59 shifted by four bits
    got = _lift(_INLINE_218 % ("", _SLOW), "3.12.2")
    assert "var t1 = new cid944();" in got, got
    got = _lift(_INLINE_509 % ("", _SLOW), "3.12.2")
    assert "var t1 = new cid61();" in got, got


def test_no_call_of_dart_2_18_hands_back_a_second_value():
    """kSecondReturnReg is kNoRegister at 2.18.6 (constants_arm64.h:557), so x1 read
    after a call is not the second field of what it returned."""
    from helpers import _lift_noted
    rows = _rows_485("bl CALL\nstur x1, [x20, #23]\nmov x0, x22\nret\n")
    assert _lift_noted(rows, 0x1000, arch=_arch("2.19.6")) == [
        "x20.field_0x18 = foo(...).$2;", "return NULL;"]
    got = _lift_noted(rows, 0x1000, arch=_arch("2.18.6"))
    assert "$2" not in " ".join(got) and got[-1] == "return NULL;", got


def test_a_type_testing_stub_of_dart_2_18_is_read_for_what_it_accepts():
    """The stub's class check loads the id as the release does. 2.18's one row was
    taken for a class id under every release, where from 2.19 on it reads bits 8 to 23
    of the header."""
    from jadart.expr import ARM64_CID16, use_target
    from jadart.fields import _stub_accepts
    tail = [("sub", "x9, x9, #0x431"), ("cmp", "x9, #2"), ("b.hi", "#NO"), ("ret", ""),
            ("cmp", "w0, w22"), ("b.ne", "#MISS"), ("ret", ""),
            ("ldr", "x16, [x26, #0x280]"), ("br", "x16")]

    def stub(load):
        rows = [("tbz", "w0, #0, #NO"), *load, *tail]
        at = {"NO": (len(load) + 5) * 4, "MISS": (len(load) + 8) * 4}
        return [(i * 4, mn, op.replace("#NO", hex(at["NO"])).replace(
            "#MISS", hex(at["MISS"]))) for i, (mn, op) in enumerate(rows)]
    short = stub([("ldurh", "w9, [x0, #1]")])
    long = stub([("ldur", "x9, [x0, #-1]"), ("ubfx", "x9, x9, #0xc, #0x14")])
    want = ((171, 171), (0x431, 0x433))
    # A compare of what is no class id lets every class through, and a stub that does
    # proves nothing of the value (`recover_casts`).
    wide = lambda smi: ((0, smi - 1), (smi + 1, 0xFFFFF), (171, 171))  # noqa: E731
    assert _stub_accepts(long, 60, 171) == want
    assert _stub_accepts(short, 60, 171) == wide(60)
    with use_target(ARM64_CID16):
        assert _stub_accepts(short, 58, 171) == want
        assert _stub_accepts(long, 58, 171) == wide(58)


def test_tier_3_reads_dart_2_18_on_arm64_and_refuses_it_on_x86_64_with_the_reason():
    """The lifter reads 2.18 through a table of arm64 as that release compiles for it.
    On x86_64 it still reads a class id as 2.19 writes one, so there it refuses and
    says why; arm has no register roles at any release."""
    from jadart.disasm import UnsupportedArch
    from jadart.expr import _args_convention, lift_function, require_liftable
    arm64 = _arch("2.18.6")
    assert arm64.not_lifted == "" and arm64.cid_tag_bits == 16
    assert require_liftable(arm64) == "arm64"
    assert [ln.strip() for ln in lift_function([(0, "ret", "", "")], arch=arm64)] == [
        "return x0;"]
    x64 = _arch("2.18.6", "x64")
    assert "on x86_64 the lifter reads class ids" in x64.not_lifted
    for arch, why in ((x64, "not built for this release"), (_arch("2.18.6", "arm"),
                                                            "register roles")):
        with pytest.raises(UnsupportedArch) as e:
            require_liftable(arch)
        assert why in str(e.value), str(e.value)
    assert _arch("2.19.6").cid_tag_bits == 20 and _arch("2.19.6", "x64").not_lifted == ""
    assert _arch("2.17.6").not_lifted.startswith("Dart 2.17 ")
    # every argument is pushed, as from 2.19 to 3.3: the file that hands some of them
    # over in registers does not exist at 2.18.6
    assert _args_convention("2.18.6") == _args_convention("2.19.6") == "stack"
    assert _args_convention("2.17.6") is None


def test_an_allocation_stub_is_read_by_the_header_of_its_release():
    """A class's allocation stub loads the header its objects get, and the class id in
    it has to be the owner's. Where the class id is depends on the release
    (Epoch.cid_tag_shift), and read at 2.19's place every stub of a 2.18 app named
    another class, so the whole map was refused and no `new` and no field off one was
    named. The fixture is 3.12's, so under 2.18's header it is the one refused."""
    import dataclasses
    from helpers import CLEAN, _needs_capstone  # noqa: F401
    from jadart.disasm import load_instructions
    from jadart.fields import recover_allocations, recover_fields
    image, fr, hdr = load_instructions(CLEAN)
    layout = recover_fields(fr, hdr.arch)
    assert recover_allocations(image, fr, layout).disagreed == 0
    image.epoch = dataclasses.replace(image.epoch, cid_tag_shift=16, cid_tag_bits=16)
    bad = recover_allocations(image, fr, layout)
    assert bad.disagreed and bad.by_pc == {} and "class id" in bad.refused, bad.refused


def test_an_inline_mint_of_dart_2_18_is_one_by_its_header():
    """The rows that box an int in line are a box where the header they store is a
    Mint's. The release's header says where the class id is in it
    (vmstubs.thread_slots)."""
    from types import SimpleNamespace as NS
    from jadart.vmstubs import thread_slots
    epoch = next(e for e in versions._EPOCHS.values() if e.dart == "2.18.6")
    slots = thread_slots(NS(epoch=epoch, arch=NS(name="arm64", compressed=True)))
    assert slots.mint == (16, 16, 59)
    assert slots.mint_header(0x3b019c) and not slots.mint_header(0x3d19c)

"""The program model and the tier 0 output."""
import os
import re

import jadart
from jadart.program import emit_tier0, recover_program

from helpers import (
    CLEAN, CLEAN_X64, CORPUS, EPOCH_HASHES, _EXTRA, IOS_DYLIB, _capstone_available,
    _needs_capstone, _skip,
)


def test_tier0_resolves_method_to_owner_class():
    # Structural (not flat-string) recovery: benchWithdraw is a METHOD of BenchAccount.
    prog = recover_program(CLEAN)
    ba = [k for k in prog.user_classes() if k.name == "BenchAccount"]
    assert ba, "BenchAccount class not recovered"
    assert any(m.name == "benchWithdraw" for m in ba[0].members)


def test_tier0_recovers_flutter_superclass_hierarchy():
    # Superclass resolution via Type.type_class_id: the real Flutter hierarchy.
    prog = recover_program(CLEAN)
    byname = {k.name: k for k in prog.user_classes()}
    assert byname["FluBenchApp"].super_name == "StatelessWidget"
    assert byname["FluBenchPage"].super_name == "StatefulWidget"
    assert byname["StatelessWidget"].super_name == "Widget"


def test_tier0_emit_contains_app_classes():
    prog = recover_program(CLEAN)
    skeleton = emit_tier0(prog, name_filter="Bench")
    assert "class BenchAccount {" in skeleton
    assert "class FluBenchApp extends StatelessWidget {" in skeleton


def test_unified_decompile_view():
    # The end-to-end JADX-for-Flutter view: Tier 0 header + Tier 1 body with a
    # control-flow label.
    if not _capstone_available():
        _skip("  SKIP test_unified_decompile_view (no capstone)")
    from jadart.program import decompile_class
    out = decompile_class(CLEAN, "BenchAccount", structured=False)
    assert "class BenchAccount {" in out
    assert "benchWithdraw()" in out
    assert "L0:" in out          # a basic-block label (branch structure)
    assert "ret" in out


def test_tier2_decompile_view_is_structured():
    if not _capstone_available():
        _skip("  SKIP test_tier2_decompile_view_is_structured (no capstone)")
    from jadart.program import decompile_class
    out = decompile_class(CLEAN, "BenchAccount", tier=2)      # explicit Tier 2 view
    assert "if (x2 > x3) {" in out and "} else {" in out
    assert "L0:" not in out               # structured mode has no raw labels here


def test_tier3_decompile_view_reads_as_dart():
    # The default decompile view is Tier 3; class members get `this` as the receiver.
    if not _capstone_available():
        _skip("  SKIP test_tier3_decompile_view_reads_as_dart (no capstone)")
    from jadart.program import decompile_class
    out = decompile_class(CLEAN, "BenchAccount")      # default tier=3
    assert "Tier 3 expressions" in out
    # receiver `this`, amount `a1` (#255)
    assert "this.field_0x8 -= a1;" in out
    assert "return false;" in out and "return true;" in out
    assert "L0:" not in out


SHAPES = next((p for p in _EXTRA if "shapes_oop" in p), "/nonexistent/shapes_oop/libapp.so")


def test_library_recovery_works_across_epochs_and_targets():
    # The same mechanism has to hold on every version and both pointer models, otherwise it
    # is a trick that happens to fit one build.
    from jadart.program import recover_program
    checked = []
    for dart in EPOCH_HASHES:
        path = os.path.join(CORPUS, dart, "libapp.so")
        if not os.path.exists(path):
            continue
        libs = recover_program(path).libraries()
        assert len(libs) > 100, f"dart {dart}: only {len(libs)} libraries"
        assert any(u.startswith("package:") for u in libs), f"dart {dart}: no package: urls"
        checked.append(dart)
    if os.path.exists(IOS_DYLIB):                       # uncompressed pointers, Mach-O
        libs = recover_program(IOS_DYLIB).libraries()
        assert any(u.startswith("package:") for u in libs), "iOS: no package: urls"
        checked.append("ios")
    if len(checked) < 2:
        _skip("  SKIP test_library_recovery_works_across_epochs_and_targets (thin corpus)")


def test_fp_function_bodies_read_as_source():
    if not os.path.exists(SHAPES):
        _skip("  SKIP test_fp_function_bodies_read_as_source (no shapes_oop fixture)")
    if not _capstone_available():
        _skip("  SKIP test_fp_function_bodies_read_as_source (no capstone)")
    from jadart.program import decompile_class
    out = decompile_class(SHAPES, "Triangle")
    # Newton's method: `g = (g + x / g) / 2`, 24 iterations. The guess is loop-carried, so
    # it reads as one named variable throughout instead of as `d2`; what this pins is the
    # ITERATION, which is the thing a reader is trying to recognise.
    # `x` and the `2.0` are NOT carried: the loop never assigns them, so their phi is
    # trivial and collapses back to the value itself rather than becoming a variable.
    assert re.search(r"(t\d+) = \(\1 \+ \w+ / \1\) / 2\.0", out), out
    # a double-returning function returns the value the loop produced, not x0
    assert re.search(r"return t\d+;", out), out
    # the fcmp feeding a branch is consumed by the condition, not printed as a statement
    assert "fcmp" not in out, out
    # Heron's formula survives, with perimeter() inlined by AOT
    assert "/ 2.0" in out and out.count("this.field_0x") >= 6, out


def test_function_kind_table_matches_the_sdk_enum():
    """Function.kind_tag carries an index into FOR_EACH_RAW_FUNCTION_KIND, and the labels
    and the receiver witnesses are derived from that list by name. The list was fetched
    from raw_object.h for all 19 registered releases and is identical in every one, which
    is what makes a module constant defensible here. This pins the derived numbers to the
    values the lifter has always used, so a reordering of the list, or a release that
    inserts a kind, shows up as a failure rather than as constructors printing as methods."""
    from jadart.program import _FUNCTION_KINDS, _KIND_INDEX, _FN_KIND, _KIND_INSTANCE, _KIND_STATIC
    assert len(_FUNCTION_KINDS) == 17
    assert _FUNCTION_KINDS[0] == "RegularFunction"
    assert _FUNCTION_KINDS[-1] == "RecordFieldGetter"
    assert len(set(_FUNCTION_KINDS)) == 17, "a kind is listed twice"
    # the numbers the rest of the module and the corpus tests have always relied on
    assert _FN_KIND == {5: "ctor", 3: "getter", 4: "setter"}
    assert _KIND_INSTANCE == frozenset({6, 7, 10, 11, 12, 14, 16})
    assert _KIND_STATIC == frozenset({8})
    # every witness set names a real kind, and the two sets do not overlap
    assert not (_KIND_INSTANCE & _KIND_STATIC)
    assert _KIND_INDEX["ImplicitStaticGetter"] in _KIND_STATIC


def test_user_classes_uses_the_epoch_boundary():
    # cids.py is generated from a newer SDK and reports 176 predefined cids where this
    # epoch has 175, which silently dropped the class at cid 175 from every Tier 0 listing.
    from jadart.program import recover_program
    prog = recover_program(CLEAN)
    assert prog.num_predefined_cids == 175
    names = {k.name for k in prog.user_classes()}
    assert "Vector4" in names, "class at the epoch cid boundary is being dropped"


def test_a_class_the_vm_predefines_can_be_decompiled():
    """`export` prints `class Object {` with the three methods compiled for it, and
    `decompile F Object` said no class of that name was recovered: it looked among the
    classes past the predefined ids only. Those come first still."""
    if not _capstone_available():
        _skip("capstone")
    from jadart.program import classes_named, decompile_class
    prog = recover_program(CLEAN)
    user = {k.ref for k in prog.user_classes()}
    for name, methods in (("Object", ["hash("]), ("Null", ["toString("]),
                          ("_GrowableList", ["[]("])):
        hit = classes_named(prog, name)
        assert len(hit) == 1 and hit[0].ref not in user, name
        text = decompile_class(CLEAN, name)
        assert text.splitlines()[1].startswith(f"class {hit[0].name}")
        for m in methods:
            assert f"\n  {m}" in text, (name, m)
    assert classes_named(prog, "NoSuchClassHere") == []
    assert decompile_class(CLEAN, "NoSuchClassHere") is None
    # A class of the app is found as before, and alone.
    assert [k.ref in user for k in classes_named(prog, "BenchAccount")] == [True]


def test_this_is_not_bound_for_a_static_function():
    """`receiver={'x1': 'this'}` was passed unconditionally, so ~450 static and top-level
    functions printed a receiver they were never handed; x1 there is the first real
    parameter, so field accesses were attributed to a `this` that does not exist."""
    import types
    from jadart.program import instance_function_refs, receiver_for
    assert receiver_for(7, instance_refs=frozenset({9})) == {}
    assert receiver_for(9, instance_refs=frozenset({9})) == {"x1": "this"}
    # An unresolvable bit falls back to treating every FUNCTION as an instance method,
    # never to guessing which is which. Two RegularFunctions are no witness for the bit.
    fr = types.SimpleNamespace(functions=[(1, 0, 0, 0), (2, 0, 0, 1 << 16)])
    assert instance_function_refs(fr) == frozenset({1, 2})
    assert receiver_for(2, instance_refs=instance_function_refs(fr)) == {"x1": "this"}
    # ...and never to code no Function owns (#259).
    assert receiver_for(-1, instance_refs=instance_function_refs(fr)) == {}
    assert receiver_for(3, instance_refs=instance_function_refs(fr)) == {}


def test_tier0_prints_where_each_field_lives():
    # The offset is what a reader needs when the receiver is a bare register and no name
    # can be substituted: `x2.field_0x18` is looked up in this table.
    from jadart.program import recover_program, emit_tier0
    prog = recover_program(CLEAN)
    out = emit_tier0(prog, "_Future@")
    assert re.search(r"^\s+_state@\d+;\s+// @0x[0-9a-f]+( unboxed)?$", out, re.M), out[:800]


def test_the_decompiler_prints_code_addresses_as_virtual_addresses():
    """Tiers 1, 2 and 3 print a call, branch or `adr` target as the virtual address
    `disasm` prints, not capstone's pc_offset (#43).

    Every method header is a virtual address since #34, and the body under it printed
    `bl #0x19ebf0`, a pc_offset inside the image window: pasted back, it answers with a
    different function, exit 0. These are the issue's own examples on the clean
    fixture."""
    import io
    import contextlib
    if not _capstone_available() or not os.path.exists(CLEAN):
        _skip("  SKIP test_the_decompiler_prints_code_addresses_as_virtual_addresses"
              " (no capstone, or no clean fixture)")
    from jadart import cli
    from jadart.program import decompile_class
    # Tier 1 annotates the call, tier 2 prints a named callee as a call and so shows no
    # address for it at all, which is what naming the stubs changed (#234). The rule under
    # test is the same either way, so tier 2 checks it on a call with no name of its own:
    # an entry into the middle of the write-barrier wrappers stub, whose start is named.
    stub = "bl 0x2d5670 ; -> _iso_stub_StackOverflowSharedWithoutFPURegsStub"
    for tier, want in ((1, (stub, "bl 0x1ee6e0 ; -> _run@310063981")),
                       (2, ("call _iso_stub_StackOverflowSharedWithoutFPURegsStub();",
                            "bl 0x2d3bf0"))):
        out = decompile_class(CLEAN, "_FluBenchPageState@310063981", tier=tier)
        body = {" ".join(line.split()) for line in out.splitlines()}
        missing = [w for w in want if w not in body]
        assert not missing, (tier, missing, out)
        assert "bl #0x19ebf0" not in body, (tier, out)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert cli.main(["lift", CLEAN, "0x2d933c"]) == 0
    lines = {" ".join(line.split()) for line in buf.getvalue().splitlines()}
    assert "adr x10, 0x2d93f8" in lines, buf.getvalue()


def test_decompile_prints_every_method_of_a_class():
    """It printed the first 40 by name and stopped without a word: RenderObject has 47
    methods, and the ones from `showOnScreen` on were missing. `export` prints them
    all, and so does this now. A caller's own limit is said in the class."""
    if not _capstone_available():
        _skip("capstone")
    from jadart.program import decompile_class
    head = re.compile(r"^  \S.*\{  // 0x[0-9a-f]+, \d+ bytes", re.M)
    full = decompile_class(CLEAN, "RenderObject", tier=1)
    names = head.findall(full)
    # one of the 44 is behind a PatchClass
    assert len(names) == 44 and len(set(names)) == 44
    assert "\n  showOnScreen(" in full and "more methods left out" not in full
    cut = decompile_class(CLEAN, "RenderObject", tier=1, max_methods=40)
    assert head.findall(cut) == names[:36]          # four of the 40 have no code
    assert cut.splitlines()[-2:] == [
        "  // 8 more methods left out: max_methods is 40", "}"]
    small = decompile_class(CLEAN, "BenchAccount", max_methods=40)
    assert "left out" not in small and small == decompile_class(CLEAN, "BenchAccount")


def test_an_incoming_argument_is_named_by_the_register_it_arrived_in():
    """The body read its arguments as the registers they came in, `if (x2 > ...)`, while
    the arity pass already knew x2 was the second register argument. The source is in
    tests/fixtures/app/lib/constructs.dart, so each name below has a right answer."""
    if not _capstone_available():
        _skip("test_an_incoming_argument_is_named_by_the_register_it_arrived_in"
              " (no capstone)")
    got = {f["name"]: f for f in jadart.decompile(CLEAN, "benchWithdraw")}
    f = got["benchWithdraw"]                   # bool benchWithdraw(int amount)
    assert f["params"] == "a1", f
    assert "if (a1 > this.field_0x8) {" in f["body"], f["body"]
    assert "this.field_0x8 -= a1;" in f["body"], f["body"]
    # a static function's first register argument is a0, not `this`
    f = jadart.decompile(CLEAN, "benchCheckSecret")[0]       # (String input)
    assert f["params"] == "a0" and f["body"] == [
        'return a0.==("FLUBENCH{str_literal_compare}");'], f
    f = jadart.decompile(CLEAN, "benchMakePair")[0]          # (int id, String name)
    assert f["params"] == "a0, a1", f
    # a generic function takes its arguments on the stack: no register is named and the
    # list says it was not read, the spelling a call whose list is not read already has
    f = jadart.decompile(CLEAN, "benchFirstOrDefault")[0]
    assert f["params"] == "...", f
    assert not any(re.search(r"\ba[0-5]\b", ln) for ln in f["body"]), f["body"]
    # ...and the names are declared where the body is shown
    from jadart.program import decompile_class
    out = decompile_class(CLEAN, "BenchAccount")
    assert "  benchWithdraw(a1) {  //" in out, out
    assert "if (a1 > this.field_0x8) {" in out, out
    # The other tiers print the machine's registers, so their brackets stay empty.
    assert "  benchWithdraw() {  //" in decompile_class(CLEAN, "BenchAccount", tier=2)


def test_guard_entry_names_is_built_once_in_a_session():
    """`entry_names` is session work (keep.kept): a helper added above it took the
    decorator and left it rebuilt on every request of a `jadart serve` (#408)."""
    from jadart.program import entry_names
    assert getattr(entry_names, "__wrapped__", None) is not None


def test_a_method_behind_a_patch_class_is_a_member_of_the_class_it_patches():
    """Function.owner is a Class or a PatchClass. `classes` and `decompile` listed
    only the functions whose owner is the Class itself, so StackTrace had no member
    while `functions` and `export` showed StackTrace.get:current."""
    from helpers import CLEAN_X64, OBF
    from jadart.callgraph import owner_class
    from jadart.program import build_program, classes_named
    from jadart.clusters import walk_alloc
    from jadart.fillwalk import walk_fill
    from jadart.macho import open_container
    from jadart.baseobjects import base_objects
    from jadart.snapshot import images, parse_blob
    from jadart.source import read_binary
    from jadart.stream import ReadStream

    def read(path):
        src = read_binary(path)
        container = open_container(src.data)
        blob = container.symbol_bytes(images(container, src.label).data)
        hdr = parse_blob(blob, "isolate", strict=True)
        st = ReadStream.at_clusters(hdr.epoch, blob)
        clusters = walk_alloc(st, hdr.num_base_objects, hdr.num_objects,
                              hdr.num_clusters, epoch=hdr.epoch, is_root_unit=True,
                              arch=hdr.arch)
        fr = walk_fill(st, clusters, hdr.epoch, arch=hdr.arch,
                       base=base_objects(container, hdr, src.data))
        return fr, build_program(fr, hdr)

    for path, least in ((CLEAN, 1000), (CLEAN_X64, 1000), (OBF, 500)):
        fr, prog = read(path)
        by_ref = {k.ref: k for k in prog.classes}
        classes = set(by_ref)
        behind = 0
        for _ref, name_ref, owner, _kind in fr.functions:
            name = fr.names.get(name_ref)
            # an owner is a class or a patch class of one: nothing else, so no
            # function is given a class that is not proven
            assert owner in classes or fr.patch_class.get(owner) in classes
            if owner in classes or not name:
                continue
            behind += 1
            k = by_ref[owner_class(fr, owner)]
            assert any(m.name == name for m in k.members), (k.name, name)
        assert behind >= least, path

    prog = recover_program(CLEAN)
    (trace,) = classes_named(prog, "StackTrace")
    assert [m.name for m in trace.members if m.kind != "field"] == ["get:current"]
    out = emit_tier0(prog, name_filter="StackTrace")
    assert "class StackTrace {\n  get current;\n}" in out
    # a function is a member once, of one class
    seen = {}
    for k in prog.classes:
        for m in k.members:
            if m.kind != "field":
                seen[k.ref, m.name, m.kind] = seen.get((k.ref, m.name, m.kind), 0) + 1
    fr, _prog = read(CLEAN)
    assert sum(seen.values()) == sum(1 for _r, nr, _o, _k in fr.functions
                                     if fr.names.get(nr))


def test_decompile_prints_the_methods_behind_a_patch_class():
    from helpers import _needs_capstone
    _needs_capstone()
    from jadart.program import decompile_class
    out = decompile_class(CLEAN, "StackTrace", tier=1)
    assert out.splitlines()[1] == "class StackTrace {"
    assert re.search(r"^  current\(\) \{  // 0x[0-9a-f]+, \d+ bytes", out, re.M)
    # the same function `disasm` finds under the class
    from jadart.disasm import load_instructions, named_ranges
    image, fr, _hdr = load_instructions(CLEAN)
    ((_name, cr),) = named_ranges(image, fr, "StackTrace.get:current")
    assert f"0x{image.anchor_va + cr.pc_offset:x}, {cr.size} bytes" in out


def test_two_classes_of_one_name_are_listed_and_a_library_picks_one():
    """dart:ui and the painting library each declare a TextStyle. `decompile TextStyle`
    printed one of them and did not say that there is another."""
    import io
    import json
    from contextlib import redirect_stderr, redirect_stdout
    from helpers import _needs_capstone
    _needs_capstone()
    from jadart import cli
    from jadart.program import SeveralClasses, decompile_class

    def run(*argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["decompile", CLEAN, *argv, "-t", "1"])
        return code, out.getvalue(), err.getvalue()
    painting = "package:flutter/src/painting/text_style.dart"
    code, out, err = run("TextStyle")
    assert code == cli.EXIT_MISS and out == ""
    assert ("'TextStyle' is the name of 2 classes, and none is chosen: TextStyle in "
            f"dart:ui, TextStyle in {painting}. -l/--library") in err
    code, out, _err = run("TextStyle", "-j")
    doc = json.loads(out)
    assert code == cli.EXIT_MISS and doc["ok"] is False and doc["lines"] == []
    assert doc["matches"] == ["TextStyle in dart:ui", f"TextStyle in {painting}"]
    assert doc["libraries"] == ["dart:ui", painting]

    texts = {}
    for library in ("dart:ui", painting, "painting"):
        code, out, err = run("TextStyle", "-l", library)
        assert code == 0 and err == "", library
        texts[library] = out
    assert texts["dart:ui"].splitlines()[1] == "class TextStyle {"
    assert texts[painting].splitlines()[1].startswith("class TextStyle extends ")
    assert texts["painting"] == texts[painting] != texts["dart:ui"]
    # every library the listing names picks one, and no part of a url picks two
    for name in ("TextStyle", "Symbol"):
        try:
            decompile_class(CLEAN, name, tier=1)
        except SeveralClasses as e:
            assert e.same and len(e.libraries) == 2
            for library in e.libraries:
                assert decompile_class(CLEAN, name, tier=1, library=library)
        else:
            raise AssertionError(name)
    code, out, err = run("Symbol", "-l", "dart:")
    assert code == cli.EXIT_MISS and "is the name of 2 classes" in err
    code, out, err = run("TextStyle", "-l", "nowhere")
    assert code == cli.EXIT_MISS and out == ""
    assert "no class named 'TextStyle' recovered in a library matching 'nowhere'" in err
    # a class with a name of its own is printed as before, with or without -l
    alone = run("BenchAccount")
    assert alone[0] == 0 and alone[1] == run("BenchAccount", "-l", "flubench")[1]
    assert run("BenchAccount", "-l", "dart:ui")[0] == cli.EXIT_MISS


def test_decompile_binds_the_lifters_tables_for_the_bodies_of_a_class(monkeypatch):
    """As `export`: a class of an x86_64 library bound the lifter's tables at each of
    its methods, and at each question a method's header asks between two of them."""
    _needs_capstone()
    from jadart import expr
    from jadart.program import decompile_class
    use, lift, seen = expr.use_target, expr.lift_function, []

    def binding(tgt):
        if tgt is not expr._T:
            seen.append("bound")
        return use(tgt)

    def lifting(ann, *a, **kw):
        seen.append("body")
        return lift(ann, *a, **kw)

    monkeypatch.setattr(expr, "use_target", binding)
    monkeypatch.setattr(expr, "lift_function", lifting)
    text = decompile_class(CLEAN_X64, "Offset")
    assert text.count(") {  // 0x") > 9 and seen.count("body") > 9, text
    first, last = seen.index("body"), len(seen) - seen[::-1].index("body")
    assert "bound" not in seen[first:last], seen[first:last]
    # And nothing is left bound: the next command may read another machine's code.
    assert expr._T is expr.ARM64

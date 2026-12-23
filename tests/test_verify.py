"""The gates of `jadart verify`."""
import os
import re

from helpers import (
    CLEAN, CORPUS, DART_3_13, DART_3_14_BETA, EPOCH_HASHES, FLUFFYCHAT, IOS_DYLIB, OBF,
    _capstone_available, _dart_3_13_snapshot, _needs_capstone, _skip,
)


def test_every_corpus_binary_passes_the_gates():
    # The support rule: a target counts as supported only when every Tier-A gate passes on
    # real binaries. This walks whatever the corpus builder has produced, so it tightens
    # automatically as more versions are collected.
    if not _capstone_available():
        _skip("  SKIP test_every_corpus_binary_passes_the_gates (no capstone)")
    from jadart.macho import open_container
    from jadart.verify import verify_file
    checked = 0
    for dart, want_hash in EPOCH_HASHES.items():
        path = os.path.join(CORPUS, dart, "libapp.so")
        if not os.path.exists(path):
            continue
        blob = open_container(open(path, "rb").read()).symbol_bytes(
            "_kDartIsolateSnapshotData")
        assert blob[20:52].decode("ascii") == want_hash, (
            f"corpus binary for {dart} does not carry the expected hash")
        rep = verify_file(path)
        ran = [g for g in rep.tier_a if not g.skipped]
        bad = [g.gate for g in ran if not g.passed]
        assert not bad, f"dart {dart}: Tier A failures {bad}"
        assert len(ran) >= 8, f"dart {dart}: only {len(ran)} gates ran"
        checked += 1
    if checked == 0:
        _skip("  SKIP test_every_corpus_binary_passes_the_gates (no corpus built)")
    else:
        assert checked >= 2, "expected the corpus to cover more than one epoch"


def test_uncompressed_grammar_passes_the_gates():
    # The gates are the objective test that a new target's grammar is right, rather than
    # merely not crashing, which the alloc self-check alone would have allowed.
    if not os.path.exists(IOS_DYLIB):
        _skip("  SKIP test_uncompressed_grammar_passes_the_gates (no fixture)")
    if not _capstone_available():
        _skip("  SKIP test_uncompressed_grammar_passes_the_gates (no capstone)")
    from jadart.verify import verify_file
    rep = verify_file(IOS_DYLIB)
    assert "uncompressed" in rep.arch
    ran = [g for g in rep.tier_a if not g.skipped]
    bad = [g.gate for g in ran if not g.passed]
    assert not bad, f"iOS Tier A failures: {bad}"
    assert len(ran) >= 7, f"only {len(ran)} Tier A gates ran on iOS"
    # the ROData-specific gate must be one of them, so uncompressed targets do not quietly
    # lose the string-pinning check that G4 provides on compressed ones
    assert any(g.gate.startswith("G4b") and g.passed for g in ran)


def _walk_for_gates(path):
    from jadart.disasm import load_instructions
    from jadart.clusters import walk_alloc
    from jadart.stream import ReadStream
    image, fr, hdr = load_instructions(path)
    st = ReadStream(image.data, 52)
    st.read_cstring()
    for _ in range(5):
        st.read_unsigned()
    clusters = walk_alloc(st, hdr.num_base_objects, hdr.num_objects, hdr.num_clusters,
                          epoch=hdr.epoch, is_root_unit=True)
    return clusters, fr, hdr, image


def test_acceptance_gates_pass_on_the_corpus():
    if not _capstone_available():
        _skip("  SKIP test_acceptance_gates_pass_on_the_corpus (no capstone)")
    from jadart.verify import verify_file
    for path, label in ((CLEAN, "clean"), (OBF, "obfuscated")):
        rep = verify_file(path)
        ran = [g for g in rep.tier_a if not g.skipped]
        bad = [g.gate for g in ran if not g.passed]
        assert not bad, f"{label}: Tier A gates failed: {bad}"
        assert len(ran) >= 8, f"{label}: only {len(ran)} Tier A gates ran"
        assert rep.supported


def test_acceptance_gates_detect_a_wrong_grammar():
    # The point of the suite is discriminating power, not passing on good input: the
    # alloc-pass self-check already passes on a mismatched profile. Each perturbation below
    # is the shape of a real grammar error, and must be caught by its specific gate.
    if not _capstone_available():
        _skip("  SKIP test_acceptance_gates_detect_a_wrong_grammar (no capstone)")
    import copy
    from jadart.verify import run_gates
    clusters, fr, hdr, image = _walk_for_gates(CLEAN)

    def failing(cl, f, h):
        return {g.gate.split()[0] for g in run_gates(cl, f, h, image=image)
                if g.tier == "A" and not g.skipped and not g.passed}

    assert not failing(clusters, fr, hdr), "baseline must be clean"

    # a cid renumbering between SDK releases (exactly what the main-vs-3.12.2 table was)
    shifted = copy.deepcopy(clusters)
    for cl in shifted:
        if cl.predefined_cids:
            cl.predefined_cids = [c + 1 for c in cl.predefined_cids]
    assert "G3" in failing(shifted, fr, hdr)

    # instance geometry disagreeing, what a wrong pointer model would produce
    geom = copy.deepcopy(clusters)
    for cl in geom:
        if cl.instance_size:
            cl.instance_size += 1
            break
    assert "G6" in failing(geom, fr, hdr)

    # a wrong Function fill spec, shifting code_index
    fr2 = copy.copy(fr)
    fr2.func_code_index = {k: v + 1 for k, v in fr.func_code_index.items()}
    assert "G7" in failing(clusters, fr2, hdr)

    # a miscounted header varint
    hdr2 = copy.copy(hdr)
    hdr2.instr_table_len += 1
    assert "G8" in failing(clusters, fr, hdr2)

    # the alloc and fill passes disagreeing about one string's length, which is what a
    # one-byte slip at the alloc/fill boundary produces. G4 could not fail at all until
    # this was measured: its pass condition was `total > 0`, where total counted the
    # lengths ALLOC had recorded and nothing ever compared them to what FILL read. So the
    # gate reported thousands of checks it was not making, and the CI verdict leaned on it.
    fr3 = copy.copy(fr)
    fr3.string_lengths = {k: list(v) for k, v in fr.string_lengths.items()}
    for idx, pairs in fr3.string_lengths.items():
        if pairs:
            pairs[0] = (pairs[0][0] + 1, pairs[0][1])
            break
    assert "G4" in failing(clusters, fr3, hdr)

    # and the counts disagreeing, which is the other half of the same slip
    fr4 = copy.copy(fr)
    fr4.string_lengths = {k: list(v)[:-1] for k, v in fr.string_lengths.items() if v}
    assert "G4" in failing(clusters, fr4, hdr)


def test_the_three_late_identified_epochs_pass_the_gates_on_their_own_app():
    """Registering a hash claims the format; the gates are what earns it.

    These three came out of running tools/sdk_source.py --identify over every stable tag
    and then every beta, for hashes the corpus sweep turned up and nothing matched. Two are
    betas, which is the point: Flutter's beta channel pins a Dart build that is a release
    of its own, and an app published from it carries that hash for ever.

    Skipped rather than failed when the app is not cached, because the sweep fetches over
    the network and a fresh clone has not run it."""
    import os
    if not _capstone_available():
        _skip("  SKIP test_the_three_late_identified_epochs_pass_the_gates_on_their_own_app")
    from jadart.verify import verify_file
    from jadart.snapshot import parse_libapp

    cache = os.path.expanduser("~/.cache/jadart-appsweep/libapps")
    want = {"at.finderlein.noe": "3.0.1",
            "nl.viter.glider": "3.3.0-174.2.beta",
            "de.jbservices.nc_passwords_app": "2.19.0-444.2.beta"}
    ran_any = False
    for app, dart in want.items():
        path = os.path.join(cache, app + ".so")
        if not os.path.exists(path):
            continue
        ran_any = True
        assert parse_libapp(path)["isolate"].epoch.dart == dart, f"{app} placed elsewhere"
        rep = verify_file(path)
        ran = [g for g in rep.tier_a if not g.skipped]
        bad = [g.gate for g in ran if not g.passed]
        assert rep.supported and not bad, f"{app} ({dart}): Tier A gates failed: {bad}"
        assert len(ran) >= 8, f"{app}: only {len(ran)} Tier A gates ran"
    if not ran_any:
        _skip("  SKIP test_the_three_late_identified_epochs (no appsweep cache)")


def test_the_getter_reader_handles_a_register_offset_load():
    # The defect G14 found in ITSELF, kept as a case. `atk` on xyz.deepdaikon.xeonjia sits
    # at 0x160, past the 9-bit displacement an ldur can carry, so the compiler materialises
    # the offset in x17 first. A reader that only understands `[x1, #imm]` skips that load
    # and takes the NEXT one, which is the payload of the boxed double it just fetched,
    # reporting field 0x8 for a field at 0x160 and failing the gate on a correct parse.
    from jadart.verify import getter_field_load
    boxed_double_at_0x160 = [(0, "ldr", "x0, [x15]"),
                             (4, "mov", "x17, #0x15f"),
                             (8, "ldr", "w1, [x0, x17]"),
                             (12, "add", "x1, x1, x28, lsl #32"),
                             (16, "ldur", "d0, [x1, #7]"),
                             (20, "ret", "")]
    assert getter_field_load(boxed_double_at_0x160) == (0x160, False)
    # the receiver arrives in x1 and is often read straight out of it
    assert getter_field_load([(0, "ldur", "d0, [x1, #0x57]"), (4, "ret", "")]) == (0x58, True)
    # ...or spilled and reloaded through the frame first
    assert getter_field_load([(0, "ldr", "x1, [x15]"),
                              (4, "ldur", "w0, [x1, #0x17]"),
                              (8, "ret", "")]) == (0x18, False)
    # ...or copied
    assert getter_field_load([(0, "mov", "x0, x1"),
                              (4, "ldur", "w2, [x0, #0xb]"),
                              (8, "ret", "")]) == (0xc, False)
    # and a shape it cannot read is None, never a guess: a gate must not score a case it
    # did not understand.
    assert getter_field_load([(0, "ldr", "w0, [x1, x9]"), (4, "ret", "")]) is None


#: The root run _dart_3_13_snapshot writes after its fill, as a layout: LazyCompile and
#: UnknownDartCode at 1 and 3, the class table from 4, for the Classes of cids 5 and 4000.
#: Small on purpose, and not the 3.13.0 one, which needs 1,689 roots and every predefined
#: class; it is the same shape, read by the same code.
def _small_roots():
    from jadart.objstore import RootLayout
    return RootLayout(count=6, stubs={1: "LazyCompile", 3: "UnknownDartCode"},
                      class_base=4, class_cids=(5, 4000))


def _gates_3_13(hdr_base: int = 7, epoch=None, **knobs):
    """run_gates over _dart_3_13_snapshot(**knobs) with _small_roots for a layout, and
    the image and header a real file would give, cut to what the gates read."""
    import dataclasses
    from types import SimpleNamespace
    from jadart import versions
    from jadart.clusters import walk_alloc
    from jadart.fillwalk import walk_fill
    from jadart.stream import ReadStream
    from jadart.verify import run_gates

    e = epoch or dataclasses.replace(versions._EPOCHS[DART_3_13], roots=_small_roots())
    blob, _stream, (base, objects, nclusters, _end) = _dart_3_13_snapshot(**knobs)
    arch = versions.Arch("arm64", 8, True)
    st = ReadStream(blob, 52)
    st.read_cstring()
    for _ in range(5):
        st.read_unsigned()
    clusters = walk_alloc(st, base, objects, nclusters, epoch=e, arch=arch)
    fr = walk_fill(st, clusters, e, arch=arch)
    image = SimpleNamespace(data=blob, first_code=0, pcs=[0, 16, 32], text=bytes(48))
    hdr = SimpleNamespace(epoch=e, arch=arch, num_objects=objects,
                          num_base_objects=hdr_base, instr_table_len=3)
    gates = {g.gate.split()[0]: g for g in run_gates(clusters, fr, hdr, image=image)}
    return gates, image, fr, e


def test_the_dart_3_13_gates_run_without_a_real_app():
    """The four gates 3.13 changed or added, each with a case that has to fail.

    They ran only on FluffyChat, which CI does not have, so putting any of them back
    as it was left every test green there (#254 review). The layout is _small_roots
    rather than the 3.13.0 one, whose run is 1,689 refs and every predefined class
    long; the gates read either the same way."""
    import dataclasses
    from jadart.objstore import RootLayout, stub_names

    gates, image, fr, e = _gates_3_13()
    ran = [g for g in gates.values() if g.tier == "A" and not g.skipped]
    assert all(g.passed for g in ran), [(g.gate, g.detail) for g in ran if not g.passed]
    want = {"G3": ("G3 class table roots vs class ids", 2),
            "G16": ("G16 stub roots vs Code fill refs", 2),
            "G17": ("G17 sized alloc/fill lengths", 4),
            "G13": ("G13 base objects vs fixed roots", 1)}
    for key, (name, checks) in want.items():
        g = gates[key]
        assert (g.gate, g.checks, g.passed, g.skipped) == (name, checks, True, ""), g
    assert stub_names(image, fr, e) == {16: "_iso_stub_LazyCompileStub",
                                        32: "_iso_stub_UnknownDartCodeStub"}

    # G3: the class-table roots in the wrong order. The message counts them.
    g = _gates_3_13(roots=(1, 26, 1, 27, 15, 14))[0]["G3"]
    assert not g.passed and g.detail == (
        "2 of 2 roots are not the Class of the cid read for them; first at cid 5")

    # G16: a stub list with the two names the Code fill reads in each other's place,
    # and one with a stub more ahead of them. Either moves a stub onto a neighbour's
    # root, the gate fails, and the stubs are not named at all rather than wrongly.
    for stubs in ({1: "UnknownDartCode", 3: "LazyCompile"},
                  {1: "Extra", 2: "LazyCompile", 3: "UnknownDartCode"}):
        layout = RootLayout(count=6, stubs=stubs, class_base=4, class_cids=(5, 4000))
        moved = dataclasses.replace(e, roots=layout)
        gates, image, fr, _e = _gates_3_13(epoch=moved)
        assert not gates["G16"].passed and "disagree" in gates["G16"].detail, stubs
        assert stub_names(image, fr, moved) == {}, stubs

    # G17: the alloc pass says the second closure holds 3, and the fill reads 2. The
    # fill sizes its reads by its own copy, so nothing else notices.
    g = _gates_3_13(closure_alloc=(0, 3))[0]["G17"]
    assert not g.passed and "alloc 3, fill 2" in g.detail, g.detail

    # G13: seven base objects, and a header stating eight.
    assert not _gates_3_13(hdr_base=8)[0]["G13"].passed


def test_dart_3_13_passes_the_gates_on_a_real_app():
    """Registering the hash claims the format; the gates on a real binary earn it.

    FluffyChat's F-Droid build is the only 3.13 snapshot there is to check against, and
    it is a stranger's file, so it is read where tools/appsweep.py caches it and this
    skips where it is not. Beyond the gates it pins the things 3.13 moved that no gate
    reads: the root run ends exactly where the field tables begin and those end on the
    dispatch table, the Code-typed roots are the 173 stub handles and nothing else, and
    a stub named as a throw has no `ret` in it."""
    if not os.path.exists(FLUFFYCHAT):
        _skip("  SKIP test_dart_3_13_passes_the_gates_on_a_real_app (no appsweep cache)")
    if not _capstone_available():
        _skip("  SKIP test_dart_3_13_passes_the_gates_on_a_real_app (no capstone)")
    from jadart.disasm import disassemble_range, load_instructions
    from jadart.dispatch import find_dispatch_table
    from jadart.expr import _classify_stub
    from jadart.objstore import stub_names
    from jadart.snapshot import parse_libapp_with_anchor, walk_isolate
    from jadart.stream import ReadStream
    from jadart.verify import verify_file

    heads, anchor = parse_libapp_with_anchor(FLUFFYCHAT)
    assert list(heads) == ["isolate"], "one snapshot, and no vm one"
    hdr = heads["isolate"]
    assert (hdr.version_hash, hdr.epoch.dart, hdr.kind_name) == (
        DART_3_13, "3.13.0", "kFullAOT")
    assert hdr.num_base_objects == 7 and anchor["symbol"] == "_kDartSnapshotText"

    rep = verify_file(FLUFFYCHAT)
    ran = [g for g in rep.tier_a if not g.skipped]
    bad = [g.gate for g in ran if not g.passed]
    assert rep.supported and not bad, f"Tier A gates failed: {bad}"
    assert len(ran) == 13, [g.gate for g in rep.tier_a if g.skipped]
    checks = {g.gate: g.checks for g in ran}
    assert checks["G3 class table roots vs class ids"] == 161
    assert checks["G16 stub roots vs Code fill refs"] == 2
    assert checks["G17 sized alloc/fill lengths"] == 456      # 454 closures, 2 empties
    tier_b = [g for g in rep.gates if g.tier == "B"]
    assert len(tier_b) == 3 and all(g.passed and not g.skipped for g in tier_b)

    image, fr, hdr = load_instructions(FLUFFYCHAT)
    assert image.anchor_symbol == "_kDartSnapshotText" and image.first_code == 0
    assert len(image.pcs) == hdr.instr_table_len == 88618
    assert len(fr.classes) == 10713
    # Nine small clusters sit ahead of the canonical String one, and the pool the code
    # indexes is the second ObjectPool: the first is the empty pool, with no entries.
    assert len(fr.strings) == 106075 and len(fr.pool) == 81174
    assert len(walk_isolate(FLUFFYCHAT)["strings"]) == 106038

    # Roots, the two field tables, then the dispatch table, with no byte between them.
    layout = hdr.epoch.roots
    st = ReadStream(image.data, fr.end_pos)
    roots = [st.read_ref_id() for _ in range(layout.count)]
    for _table in range(2):
        for _ in range(st.read_unsigned()):
            st.read_ref_id()
    found = find_dispatch_table(image.data, fr.end_pos, image.data_length,
                                fr.code_first_ref, len(image.pcs) + 1)
    assert found is not None and st.pos == found[0]
    codes = {ref for ref, _owner, _ci in fr.codes}
    assert {i for i, ref in enumerate(roots) if ref in codes} == set(layout.stubs)

    names = stub_names(image, fr, hdr.epoch)
    assert len(names) == 173 and len(set(names.values())) == 173
    ranges = {cr.pc_offset: cr for cr in image.all_ranges}
    seen = {}
    for pc, nm in sorted(names.items()):
        kind = _classify_stub(nm)[0]
        seen[kind] = seen.get(kind, 0) + 1
        mns = [mn for _a, mn, _op in disassemble_range(image, ranges[pc])]
        if kind in ("throw", "rethrow", "throw_err"):
            assert "ret" not in mns, (nm, "named as a throw and it returns")
    assert (seen["throw"], seen["rethrow"], seen["throw_err"]) == (1, 1, 15)
    assert _classify_stub("_iso_stub_AllocateClosure2Stub") == ("alloc", "Closure")

    # 3.13 no longer writes the `_iso_stub_` spelling into a symbol table, so where a
    # build keeps one the roots' name has to win, or the lifter stops seeing the stub.
    # This build keeps none, so one is put there the way 3.13 would spell it.
    from jadart.disasm import function_name_by_pc
    throw = next(pc for pc, nm in names.items() if nm == "_iso_stub_ThrowStub")
    image.symbol_names = {throw: "stub Throw"}
    assert function_name_by_pc(image, fr)[throw] == "_iso_stub_ThrowStub"


CORPUS_3_14 = os.path.join(CORPUS, "3.14.0-315.3.beta", "libapp.so")


def test_dart_3_14_beta_passes_the_gates_on_its_own_build():
    """The corpus app built by Flutter 3.50.0-0.4.pre, Dart 3.14.0-315.3.beta (#449).

    Every gate that applies passes, the 176 stub roots are the Code the fill reads, and
    the four Thread slots the stubs jump through are the ones the code loads and calls.
    On main the hash is unknown, and with only the cids registered the Function fill
    desyncs because every Code reads as discarded."""
    import collections
    from jadart.disasm import disassemble_range, load_instructions
    from jadart.dispatch import find_dispatch_table
    from jadart.objstore import stub_names
    from jadart.snapshot import parse_libapp_with_anchor
    from jadart.stream import ReadStream
    from jadart.verify import verify_file
    from jadart.vmstubs import THREAD_JUMPS

    if not os.path.exists(CORPUS_3_14):
        _skip("no 3.14 corpus build: build_corpus.py --build 3.50.0-0.4.pre")
    _needs_capstone()
    heads, anchor = parse_libapp_with_anchor(CORPUS_3_14)
    hdr = heads["isolate"]
    assert list(heads) == ["isolate"] and anchor["symbol"] == "_kDartSnapshotText"
    assert (hdr.version_hash, hdr.epoch.dart, hdr.kind_name, hdr.num_base_objects) == (
        DART_3_14_BETA, "3.14.0-315.3.beta", "kFullAOT", 7)

    rep = verify_file(CORPUS_3_14)
    ran = [g for g in rep.tier_a if not g.skipped]
    assert rep.supported and not [g.gate for g in ran if not g.passed]
    assert len(ran) == 13, [g.gate for g in rep.tier_a if g.skipped]
    checks = {g.gate: g.checks for g in ran}
    assert checks["G3 class table roots vs class ids"] == 162
    assert checks["G16 stub roots vs Code fill refs"] == 2
    tier_b = [g for g in rep.gates if g.tier == "B"]
    assert len(tier_b) == 3 and all(g.passed and not g.skipped for g in tier_b)

    image, fr, hdr = load_instructions(CORPUS_3_14)
    assert len(image.pcs) == hdr.instr_table_len == len(fr.codes) == 9050
    layout = hdr.epoch.roots
    st = ReadStream(image.data, fr.end_pos)
    roots = [st.read_ref_id() for _ in range(layout.count)]
    for _table in range(2):
        for _ in range(st.read_unsigned()):
            st.read_ref_id()
    found = find_dispatch_table(image.data, fr.end_pos, image.data_length,
                                fr.code_first_ref, len(image.pcs) + 1)
    assert found is not None and st.pos == found[0], "1698 roots, then the tables"
    codes = {ref for ref, _owner, _ci in fr.codes}
    assert {i for i, ref in enumerate(roots) if ref in codes} == set(layout.stubs)
    names = stub_names(image, fr, hdr.epoch)
    assert len(names) == 176 == len(set(names.values()))

    # Each slot is loaded off THR (x26) and branched to within three instructions.
    called = collections.Counter()
    for cr in image.all_ranges:
        ins = list(disassemble_range(image, cr))
        for k, (_a, mn, op) in enumerate(ins):
            m = re.match(r"(x\d+), \[x26, #(0x[0-9a-f]+)\]$", op) if mn == "ldr" else None
            if m and any(mn2 in ("blr", "br") and op2 == m.group(1)
                         for _a2, mn2, op2 in ins[k + 1:k + 4]):
                called[int(m.group(2), 16)] += 1
    slow_tt, miss, alloc, alloc_slow = THREAD_JUMPS[hdr.epoch.dart][0]
    assert (called[slow_tt], called[miss], called[alloc], called[alloc_slow]) == (
        345, 100, 1, 8)

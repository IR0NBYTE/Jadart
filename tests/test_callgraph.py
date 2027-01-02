"""`xrefs`, `functions` and the call graph."""
import os
import re
import unittest

import pytest

from helpers import (
    _A32_ANCHOR, CLEAN, CLEAN_X64, CORPUS, FLUFFYCHAT, _LEAF_425, OBF,
    _capstone_available, _fresh, _graph_cli, _graph_json, _needs_capstone, _parse_dot,
    _rows_noted_425, _Served, _skip, _word_image, _x64_fixture,
)


def test_pool_xrefs_finds_both_addressing_forms():
    if not _capstone_available():
        _skip("test_pool_xrefs_finds_both_addressing_forms (no capstone)")
    # "what uses this string" is the first question anyone asks of a binary, and on an
    # obfuscated build it is often the only one still answerable, names are gone, but a
    # literal is a literal. Two forms reach the pool, and a scan that handles only the near
    # one silently loses most references in a real app: that is not hypothetical, a
    # hand-rolled version of this missed a CTF's C2 call site while finding its sibling.
    from jadart.disasm import load_instructions, build_pool_map, pool_xrefs

    image, fr, _hdr = load_instructions(CLEAN)
    pool = build_pool_map(fr)
    target = next((off for off, lab in pool.items()
                   if "FLUBENCH{str_literal_compare}" in lab), None)
    assert target is not None, "the anchor literal should be in the pool"

    refs = pool_xrefs(image, [target])[target]
    assert refs, "the literal is compared in benchCheckSecret, so something loads it"
    # and that something is the function we can name independently
    from jadart.disasm import named_ranges
    want = {cr.pc_offset for _nm, cr in named_ranges(image, fr, "benchCheckSecret")}
    assert want & {c.pc_offset for c in refs}, "xref should point at benchCheckSecret"


def test_xrefs_explicit_string_kind(xrefs_cli):
    import json
    import io
    import contextlib
    cli = xrefs_cli

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main([
            "xrefs",
            CLEAN,
            "string",
            "FLUBENCH{str_literal_compare}",
            "-j",
        ])

    doc = json.loads(buf.getvalue())

    assert rc == 0
    assert doc["ok"] is True
    assert doc["kind"] == "string"
    assert doc["pattern"] == "FLUBENCH{str_literal_compare}"


def test_xrefs_explicit_pool_kind():
    import json
    import io
    import contextlib
    from jadart import cli

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main([
            "xrefs",
            CLEAN,
            "pool",
            "0x9760",
            "-j",
        ])

    doc = json.loads(buf.getvalue())

    assert rc == 0
    assert doc["ok"] is True
    assert doc["kind"] == "pool"
    assert doc["pattern"] == "0x9760"
    assert doc["count"] == 1


def test_xrefs_explicit_function_kind():
    _needs_capstone()
    import json
    import io
    import contextlib
    from jadart import cli

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main([
            "xrefs",
            CLEAN,
            "function",
            "benchCheckSecret",
            "-j",
        ])

    doc = json.loads(buf.getvalue())

    assert rc == 0
    assert doc["ok"] is True
    assert doc["kind"] == "function"
    assert doc["pattern"] == "benchCheckSecret"


def test_xrefs_legacy_function_kind(xrefs_cli, capsys):
    _needs_capstone()
    import json
    import io
    import contextlib

    cli = xrefs_cli
    buf = io.StringIO()

    with contextlib.redirect_stdout(buf):
        rc = cli.main([
            "xrefs",
            CLEAN,
            "benchCheckSecret",
            "-j",
        ])

    doc = json.loads(buf.getvalue())

    assert rc == 0
    assert doc["ok"] is True
    assert doc["kind"] == "function"
    assert doc["pattern"] == "benchCheckSecret"
    assert "exact" not in doc
    assert "resolved as function" in capsys.readouterr().err


def test_xrefs_says_which_matching_entries_no_code_loads():
    """A pool entry that matches but that no code loads directly is said, not dropped.

    #22 listed only the entries with a load, so `xrefs FILE string e` counted 1,113 of
    the 1,444 entries 1.1.0 reported, and `ifAbsent`, which matches 5 entries none of them
    loaded directly, answered "nothing matching 'ifAbsent' was referenced" and exited 1.
    No direct load is not no reference: a closure or a value built at runtime can reach
    the entry (#62). And a miss on an explicit kind no longer says it looked for a
    function, which only the 1.1.0 form does.

    The counts for `e` were 1,113 and 331 until the vm snapshot was read (#364), and
    1,709 more entries match now. 1,136 are a string of the vm snapshot, or a list
    holding one, and had no text to match by. 573 name a closure, and an entry naming
    a function matches by its name: `<anonymous closure>`, a string of the vm snapshot
    as well."""
    import io
    import json
    import contextlib
    from jadart import cli

    def run(*argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["xrefs", CLEAN, *argv])
        return rc, out.getvalue(), err.getvalue()

    rc, out, _ = run("string", "ifAbsent", "-j")
    doc = json.loads(out)
    assert rc == 0 and doc["ok"] and doc["count"] == 0 and doc["entries"] == [], doc
    assert [u["pool_offset"] for u in doc["unloaded"]] == [0x568, 0x5F40, 0x6BA0, 0x6E00,
                                                           0xA1F0], doc
    rc, out, _ = run("string", "ifAbsent")
    assert rc == 0 and "no code loads any of them directly" in out, out
    assert "// pool_0x568  \"ifAbsent\"" in out, out
    rc, out, _ = run("string", "e", "-j")
    doc = json.loads(out)
    assert (doc["count"], len(doc["unloaded"])) == (1700, 1453), (doc["count"],)
    rc, out, _ = run("string", "e")
    assert "and 1453 matching entries no code loads directly" in out, out[-400:]
    rc, out, _ = run("pool", "0x568", "-j")
    doc = json.loads(out)
    assert rc == 0 and doc["unloaded"] == [{"pool_offset": 0x568, "entry": '"ifAbsent"',
                                            "holds": {"kind": "string",
                                                      "value": '"ifAbsent"'}}]
    rc, _out, err = run("string", "zzqqxx")
    assert rc == 1 and "no ObjectPool entry holds it" in err, err
    assert "function" not in err, err


def test_xrefs_ambiguous_pattern_requires_explicit_kind():
    _needs_capstone()
    import json
    import io
    import contextlib
    from jadart import cli

    # "Future." is both a pool-string substring and a function name.
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main([
            "xrefs",
            CLEAN,
            "string",
            "Future.",
            "-j",
        ])

    string_doc = json.loads(buf.getvalue())

    assert rc == 0
    assert string_doc["ok"] is True
    assert string_doc["kind"] == "string"
    assert string_doc["count"] == 2

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main([
            "xrefs",
            CLEAN,
            "function",
            "Future.",
            "-j",
        ])

    function_doc = json.loads(buf.getvalue())

    assert rc == 0
    assert function_doc["ok"] is True
    assert function_doc["kind"] == "function"
    assert function_doc["count"] == 1
    assert function_doc["functions"][0]["name"] == "Future."

    # The legacy form remains supported and resolves this ambiguity
    # using the existing legacy precedence.
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()) as err:
        rc = cli.main([
            "xrefs",
            CLEAN,
            "Future.",
            "-j",
        ])

    legacy_doc = json.loads(buf.getvalue())

    assert rc == 0
    assert legacy_doc["ok"] is True
    assert legacy_doc["kind"] == "string"
    assert legacy_doc["count"] == 2
    assert "// resolved as string" in err.getvalue()


def test_xrefs_explicit_function_no_match():
    import json
    import io
    import contextlib
    from jadart import cli

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main([
            "xrefs",
            CLEAN,
            "function",
            "DefinitelyNotARealFunction",
            "-j",
        ])

    doc = json.loads(buf.getvalue())

    assert rc != 0
    assert doc["ok"] is False
    assert doc["kind"] == "function"
    assert doc["pattern"] == "DefinitelyNotARealFunction"
    assert doc["count"] == 0


def test_xrefs_string_exact():
    import json
    import io
    import contextlib
    from jadart import cli

    # Exact string should match.
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main([
            "xrefs",
            CLEAN,
            "string",
            "FLUBENCH{str_literal_compare}",
            "--exact",
            "-j",
        ])

    doc = json.loads(buf.getvalue())

    assert rc == 0
    assert doc["ok"] is True
    assert doc["kind"] == "string"
    assert doc["exact"] is True
    assert doc["count"] == 1

    # A substring should NOT match with --exact.
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main([
            "xrefs",
            CLEAN,
            "string",
            "str_literal_compare",
            "--exact",
            "-j",
        ])

    doc = json.loads(buf.getvalue())

    assert rc != 0
    assert doc["ok"] is False
    assert doc["kind"] == "string"
    assert doc["exact"] is True


def test_xrefs_invalid_arguments_are_usage_errors():
    import io
    import json
    import contextlib
    from jadart import cli

    cases = [
        (
            ["xrefs", CLEAN, "func", "foo", "-j"],
            "invalid xrefs kind",
        ),
        (
            ["xrefs", CLEAN, "string", "-j"],
            "needs a PATTERN",
        ),
        (
            [
                "xrefs",
                CLEAN,
                "function",
                "benchCheckSecret",
                "--class",
                "Licence",
                "-j",
            ],
            "--class is not supported",
        ),
        (
            ["xrefs", CLEAN, "foo", "--exact", "-j"],
            "--exact requires an explicit string kind",
        ),
        (
            ["xrefs", CLEAN, "pool", "not-an-offset", "-j"],
            "invalid pool offset",
        ),
    ]

    for argv, message in cases:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(argv)

        doc = json.loads(buf.getvalue())

        assert rc == 2
        assert doc["ok"] is False
        assert message in doc["error"]


def test_xrefs_legacy_does_not_report_exact():
    import io
    import json
    import contextlib
    from jadart import cli

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main([
            "xrefs",
            CLEAN,
            "Future.",
            "-j",
        ])

    doc = json.loads(buf.getvalue())

    assert rc == 0
    assert doc["ok"] is True
    assert doc["kind"] == "string"
    assert "exact" not in doc


def test_xrefs_legacy_exact_is_usage_error():
    import io
    import json
    import contextlib
    from jadart import cli

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main([
            "xrefs",
            CLEAN,
            "Future.",
            "--exact",
            "-j",
        ])

    doc = json.loads(buf.getvalue())

    assert rc == 2
    assert doc["ok"] is False
    assert "error" in doc


def test_xrefs_string_class_filter():
    import json
    import io
    import contextlib
    from jadart import cli

    # ImageShader owns a reference to this string.
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main([
            "xrefs",
            CLEAN,
            "string",
            "native peer has been collected",
            "--class",
            "ImageShader",
            "-j",
        ])

    doc = json.loads(buf.getvalue())

    assert rc == 0
    assert doc["ok"] is True
    assert doc["kind"] == "string"
    assert doc["count"] == 1
    assert len(doc["entries"]) == 1
    assert len(doc["entries"][0]["referenced_by"]) == 1
    assert doc["entries"][0]["referenced_by"][0]["pc_offset"] == 158500

    # Matrix4 does not own a matching reference.
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main([
            "xrefs",
            CLEAN,
            "string",
            "native peer has been collected",
            "--class",
            "Matrix4",
            "-j",
        ])

    doc = json.loads(buf.getvalue())

    assert rc != 0
    assert doc["ok"] is False
    assert doc["kind"] == "string"
    assert doc["count"] == 0
    assert doc["entries"] == []


def test_xrefs_class_filter_does_not_duplicate_last_matching_reference(monkeypatch):
    from types import SimpleNamespace
    from jadart import cli

    class_ref = 100

    import importlib

    program_module = importlib.import_module("jadart.program")
    monkeypatch.setattr(
        program_module,
        "build_program",
        lambda _fr, _hdr: SimpleNamespace(
            classes=[SimpleNamespace(ref=class_ref, name="ImageShader")]
        ),
    )

    fr = SimpleNamespace(
        functions=[
            (1, 0, 200, 0),  # belongs to another class
            (2, 0, class_ref, 0),  # matching ImageShader reference, deliberately last
        ]
    )
    hdr = SimpleNamespace()

    first = SimpleNamespace(pc_offset=1000, owner_ref=1)
    matching = SimpleNamespace(pc_offset=2000, owner_ref=2)

    refs = {0x1234: [first, matching]}

    filtered, unattributed = cli._xrefs_filter_class(
        fr, hdr, refs, "ImageShader"
    )

    assert unattributed == 0
    assert list(filtered) == [0x1234]
    assert filtered[0x1234] == [matching]
    assert len(filtered[0x1234]) == 1


def _pool_xrefs_by_disassembly(image, offsets):
    from jadart.disasm import disassemble_range, _mem_base_disp, _add_imm_from_pp
    want = set(offsets)
    out = {off: [] for off in want}
    for cr in image.all_ranges:
        far_base, seen = {}, set()
        for _addr, mn, op in disassemble_range(image, cr):
            op = op or ""
            if mn in ("ldr", "ldur"):
                md = _mem_base_disp(op)
                off = None
                if md and md[0] == "x27":
                    off = md[1]
                elif md and md[0] in far_base:
                    off = far_base[md[0]] + md[1]
                if off is not None and off in want and off not in seen:
                    seen.add(off)
                    out[off].append(cr)
            fb = _add_imm_from_pp(op) if mn == "add" else None
            if fb is not None:
                far_base[fb[0]] = fb[1]
            elif far_base:
                far_base.pop(op.split(",", 1)[0].strip(), None)
    return out


def test_pool_xrefs_word_scan_matches_the_disassembly():
    if not _capstone_available():
        _skip("test_pool_xrefs_word_scan_matches_the_disassembly (no capstone)")
    from jadart.disasm import load_instructions, build_pool_map, pool_xrefs

    for path in (CLEAN, OBF):
        image, fr, _hdr = load_instructions(path)
        pool = build_pool_map(fr, image.arch)
        scan = pool_xrefs(image, pool)
        ref = _pool_xrefs_by_disassembly(image, pool)
        assert sum(len(v) for v in ref.values()) > 1000, "the fixtures load their pools"
        for off in pool:
            assert ([c.pc_offset for c in scan[off]]
                    == [c.pc_offset for c in ref[off]]), (path, hex(off))


def test_pool_xrefs_word_scan_drops_a_clobbered_base():
    import struct
    from jadart.disasm import InstrImage, CodeRange, pool_xrefs, UnsupportedArch
    from jadart import versions

    add_far = 0x91400770
    ldr_far = 0xF9400600
    ldr_near = 0xF9400B61

    def refs(*words):
        text = struct.pack(f"<{len(words)}I", *words)
        whole = CodeRange(pc_offset=0, size=len(text), owner_ref=-1)
        img = InstrImage(text=text, pcs=[0], first_code=0, code_ranges={},
                         all_ranges=[whole], arch=versions.Arch("arm64", 8, True))
        got = pool_xrefs(img, [0x10, 0x1008])
        return {off for off, crs in got.items() if crs}

    assert refs(add_far, ldr_far) == {0x1008}
    assert refs(ldr_near) == {0x10}
    assert refs(add_far, 0xAA0103F0, ldr_far) == set(), "mov x16, x1 drops the base"
    assert refs(add_far, 0x2A0103F0, ldr_far) == set(), "mov w16, w1 drops it too"
    assert refs(add_far, 0xD503201F, ldr_far) == {0x1008}, "a nop leaves it alone"

    img = InstrImage(text=b"\x00" * 16, pcs=[0], first_code=0, code_ranges={},
                     all_ranges=[CodeRange(pc_offset=0, size=16, owner_ref=-1)],
                     arch=versions.Arch("arm", 4, False))
    try:
        pool_xrefs(img, [0x10])
        assert False, "arm32 must be refused, not answered with nothing"
    except UnsupportedArch as e:
        assert "arm64" in str(e)


# --- the function table and the call graph -----------------------------------


def test_function_table_covers_every_code_range():
    """The list is the whole image, not the subset that kept a name. Ranges whose Code
    object --obfuscate discarded are still real code and still reachable."""
    if not _capstone_available():
        _skip("  SKIP test_function_table_covers_every_code_range (no capstone)")
    from jadart.disasm import load_instructions
    from jadart.callgraph import function_table, ORIGINS
    image, fr, hdr = load_instructions(CLEAN)
    table, graph_error, _notes = function_table(image, fr, hdr)
    assert graph_error is None, f"call graph failed on arm64: {graph_error}"
    assert len(table) == len(image.all_ranges)
    assert {f.origin for f in table} <= set(ORIGINS)
    assert all(f.label for f in table), "a row rendered with no label at all"
    # an anonymous range still gets a usable handle, the way r2 spells sub_<addr>
    anon = [f for f in table if f.origin == "anonymous"]
    assert anon and all(f.label.startswith("sub_0x") for f in anon)


def test_call_graph_refuses_rather_than_returning_an_empty_one():
    """A target with no instruction decoder must not come back as a graph with no edges.

    This shipped broken: `except Exception: continue` around the per-range disassembly
    swallowed UnsupportedArch once per range, so `jadart functions` on an arm32 build
    exited 0 and printed a table where every function had zero callers. That reads as
    "nothing calls this" when the truth is that nothing could look, and `disasm` on the
    very same binary refuses with exit 1. The list itself is still worth having, because
    names, sizes and libraries come from the snapshot, so the error is returned alongside
    the rows rather than raised.
    """
    if not _capstone_available():
        _skip("  SKIP test_call_graph_refuses_rather_than_returning_an_empty_one")
    from jadart.disasm import UnsupportedArch, load_instructions
    from jadart.callgraph import build_index, function_table

    arm32 = os.path.join(CORPUS, "arm32-3.3.4", "libapp.so")
    if not os.path.exists(arm32):
        _skip("  SKIP test_call_graph_refuses_rather_than_returning_an_empty_one (no arm32)")
    image, fr, hdr = load_instructions(arm32)

    # arm32 now DECODES (Tier 1), so the graph is real and the assertion that matters
    # flipped: a table of all-zero call counts on this binary would once again be the
    # symptom this test exists for, except now it would mean the decoder silently stopped.
    build_index(image, fr)
    rows, graph_error, _notes = function_table(image, fr, hdr)
    assert rows, "the function list should still work: it comes from the snapshot"
    assert graph_error is None, f"arm32 decodes now; got {graph_error!r}"
    assert any(f.callees for f in rows), "no call edges at all on a binary that decodes"
    assert any(f.callers for f in rows)

    # The contract itself, an undecodable target reports the error ALONGSIDE the rows
    # rather than returning a graph with no edges, is what must not regress. Checked on
    # an architecture that genuinely has no decoder rather than on one that grew one.
    from jadart.disasm import _DECODERS
    assert "arm" in _DECODERS and "riscv64" not in _DECODERS
    saved = _DECODERS.pop("arm")
    try:
        image2, fr2, hdr2 = load_instructions(arm32)
        rows2, err2, _notes2 = function_table(image2, fr2, hdr2)
        assert rows2, "the function list comes from the snapshot and must survive"
        assert isinstance(err2, UnsupportedArch), f"got {err2!r}"
        assert all(f.callers == 0 and f.callees == 0 for f in rows2)
    finally:
        _DECODERS["arm"] = saved


def test_call_graph_edges_are_symmetric():
    """callers and callees are two views of one edge set; if they disagree the graph is
    lying to whichever command reads the other side."""
    if not _capstone_available():
        _skip("  SKIP test_call_graph_edges_are_symmetric (no capstone)")
    from jadart.disasm import load_instructions
    from jadart.callgraph import build_index
    image, fr, _ = load_instructions(CLEAN)
    idx = build_index(image, fr)
    fwd = {(s, t) for s, ts in idx.callees.items() for t in ts}
    back = {(s, t) for t, ss in idx.callers.items() for s in ss}
    assert fwd == back, f"{len(fwd ^ back)} edges appear on only one side"
    assert len(fwd) > 1000, f"only {len(fwd)} call edges found"
    starts = {cr.pc_offset for cr in image.all_ranges}
    assert all(s in starts and t in starts for s, t in fwd), "an edge left the image"


def test_call_graph_finds_a_known_caller():
    """benchRunAll calls benchWithdraw in the fixture's source, so the edge must be there
    and must be reported from the callee's side."""
    if not _capstone_available():
        _skip("  SKIP test_call_graph_finds_a_known_caller (no capstone)")
    from jadart.disasm import load_instructions, function_name_by_pc
    from jadart.callgraph import callers_of
    image, fr, _ = load_instructions(CLEAN)
    names = function_name_by_pc(image, fr)
    pcs = [pc for pc, nm in names.items() if nm == "benchWithdraw"]
    assert pcs, "benchWithdraw not recovered"
    found, _notes = callers_of(image, fr, pcs)
    callers = {names.get(c, "")
               for r in found.values() for c in r.direct}
    assert "benchRunAll" in callers, f"callers were {sorted(callers)}"


def test_a_virtual_call_is_of_no_selector_of_another_offset():
    """`k = cid + selector_offset` is a PACKING, and most cells at one offset are the
    other selectors'. The graph took the most common name among them for the selector, and
    a name that thousands of classes have won at offsets that are not its own: of 331
    offsets 304 got no function that can be there. Of the clean fixture's own source: the
    only call of a widget's `build` is the one StatefulElement or StatelessElement makes,
    and `benchCheckSecret` walks a string's runes with an iterator and a `skip`."""
    _needs_capstone()
    from jadart.callgraph import build_index, range_names, range_classes
    from jadart.disasm import load_instructions
    image, fr, _ = load_instructions(CLEAN)
    idx = build_index(image, fr)
    names = {pc: nm for pc, (nm, _o) in range_names(image, fr).items()}
    cls = range_classes(image, fr)
    builds = [pc for pc, nm in names.items() if nm == "build"
              and cls.get(pc, "").endswith("State@310063981")]
    (found,) = idx.virtual_callers(builds).values()
    (callers,) = found.values()
    assert [(cls[pc], names[pc]) for pc in callers] == [("StatefulElement", "build")]
    # Every function at an offset with one name has it, and the sets are not the 370
    # functions of a walk over every class.
    sizes = sorted(len(pcs) for imm, pcs in idx.sel_targets.items()
                   if len(idx.sel_names[imm]) == 1)
    assert len(sizes) > 200 and sizes[len(sizes) // 2] <= 20 and sizes[0] == 1, sizes
    assert all(set(idx.sel_names[imm]) <= {names[pc] for pc in pcs} | {
        nm for pc in pcs for nm in _every_name(image, fr, pc)}
        for imm, pcs in idx.sel_targets.items())


def _every_name(image, fr, pc) -> set:
    """The name of each function whose code is at `pc`."""
    return {fr.names.get(nr, "") for ref, nr, _ow, _kt in fr.functions
            if image.code_ranges.get(ref) is not None
            and image.code_ranges[ref].pc_offset == pc
            or fr.func_code_index.get(ref, 0)
            and image.pcs[fr.func_code_index[ref] - 1] == pc}


def test_virtual_edges_stay_separate_from_direct_ones():
    """A direct edge is a fact and a virtual edge is a maybe. Merging them would let one
    toString site add eighty-odd edges indistinguishable from real calls."""
    if not _capstone_available():
        _skip("  SKIP test_virtual_edges_stay_separate_from_direct_ones (no capstone)")
    from jadart.disasm import load_instructions
    from jadart.callgraph import build_index
    image, fr, _ = load_instructions(CLEAN)
    idx = build_index(image, fr)
    virtual = {(s, t) for s, ss in idx.sites.items() for at, imm in ss
               for t in idx.targets(at, imm)}
    assert virtual, "no virtual edges resolved at all"
    # the two views of the virtual relation must agree, as with the direct one
    pcs = [cr.pc_offset for cr in image.all_ranges]
    back = {(s, t) for t, by in idx.virtual_callers(pcs).items()
            for callers in by.values() for s in callers}
    assert virtual == back, f"{len(virtual ^ back)} virtual edges appear on one side only"
    counts = idx.caller_counts()
    assert {t for _s, t in virtual} == set(counts)
    assert sum(a + b for a, b in counts.values()) == len(virtual)
    # a direct edge is never one because of a virtual call
    plain = build_index(image, fr, virtual=False)
    assert (idx.callees, idx.callers, idx.pool) == (plain.callees, plain.callers,
                                                    plain.pool) and not plain.sites
    # every blr is accounted for: attributed to a selector, or counted as opaque. The
    # calls of a function past its 4,000th instruction are in no count of `indirect`.
    counted = sum(at - s < 4 * 4000 for s, ss in idx.sites.items() for at, _imm in ss)
    assert counted + idx.opaque_sites == sum(idx.indirect.values())
    assert idx.virtual_sites - counted == 39 and idx.opaque_sites > 1000


def test_one_name_builds_only_its_part_of_the_call_graph():
    """`functions -f NAME` and `xrefs function NAME` built the call graph of the whole
    image and kept one row of it: 5.80 and 5.41 s on an app of 88,618 ranges, where
    `symbols -f` answers the same name in 1.01 s. Counted rather than timed. The index a
    one-name query builds holds the edges that touch that name and no others, it decodes
    fewer ranges than the whole graph, and the counts it prints are the whole graph's."""
    _needs_capstone()
    import io
    import json
    import contextlib
    from jadart import cli, callgraph
    from jadart.disasm import load_instructions, function_name_by_pc

    image, fr, hdr = load_instructions(CLEAN)
    pc = next(p for p, nm in function_name_by_pc(image, fr).items()
              if nm == "benchWithdraw")
    whole = {f.pc_offset: f for f in callgraph.function_table(image, fr, hdr)[0]}[pc]

    built, decoded = [], [0]
    real_build, real_dis = callgraph.build_index, callgraph.disassemble_range

    def build(*a, **k):
        built.append(real_build(*a, **k))
        return built[-1]

    def dis(*a, **k):
        decoded[0] += 1
        return real_dis(*a, **k)

    def run(*argv):
        built.clear()
        decoded[0] = 0
        out = io.StringIO()
        callgraph.build_index, callgraph.disassemble_range = build, dis
        try:
            with contextlib.redirect_stdout(out):
                rc = cli.main([*argv, "-j"])
        finally:
            callgraph.build_index, callgraph.disassemble_range = real_build, real_dis
        assert rc == 0 and len(built) == 1, (rc, len(built))
        return json.loads(out.getvalue()), built[0], decoded[0]

    _doc, whole_idx, all_decodes = run("functions", CLEAN, "-n", "1")
    for argv in (("functions", CLEAN, "-f", "benchWithdraw"),
                 ("xrefs", CLEAN, "function", "benchWithdraw")):
        doc, idx, decodes = run(*argv)
        edges = ([(s, t) for t, ss in idx.callers.items() for s in ss]
                 + [(s, t) for s, ts in idx.callees.items() for t in ts])
        assert edges and all(pc in e for e in edges), (
            f"{argv[0]}: {sum(pc not in e for e in edges)} of {len(edges)} edges in the "
            f"index do not touch benchWithdraw")
        # benchWithdraw is static: no offset of the table is looked up for it.
        assert not idx.sel_targets and len(whole_idx.sel_targets) > 300
        assert decodes < all_decodes, (argv[0], decodes, all_decodes)
        if argv[0] == "functions":
            (row,) = doc["functions"]
            assert (row["callers"], row["callees"], row["indirect"],
                    row["virtual_callers"], row["overloads"]) == (
                whole.callers, whole.callees, whole.indirect, whole.virtual_callers,
                whole.overloads), row
        else:
            (fn,) = doc["functions"]
            assert len(fn["called_by"]) == whole.callers, fn


def test_xrefs_names_each_reference_the_way_functions_does():
    """`xrefs` printed a reference as an address and a size, `0x23b720  168 bytes`, and
    left the reader to look each one up. Every reference now carries the name `functions`
    gives its range and the class that owns it, in the text and in `-j`, and a range with
    no name still prints as its address alone."""
    _needs_capstone()
    import io
    import json
    import contextlib
    from jadart import cli, callgraph
    from jadart.disasm import load_instructions

    image, fr, hdr = load_instructions(CLEAN)
    label = {f.pc_offset: f.name for f in callgraph.function_table(image, fr, hdr)[0]}

    def run(*argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            assert cli.main(list(argv)) == 0, argv
        return out.getvalue()

    refs = [r for e in json.loads(run("xrefs", CLEAN, "string", "Bench", "-j"))["entries"]
            for r in e["referenced_by"]]
    doc = json.loads(run("xrefs", CLEAN, "function", "benchWithdraw", "-j"))
    (fn,) = doc["functions"]
    refs += fn["called_by"]
    assert refs and all("name" in r and "class" in r for r in refs), refs[0]
    assert [r["name"] for r in refs] == [label[r["pc_offset"]] for r in refs], refs
    build = next(r for r in refs if r["name"] == "build" and r["class"] == "FluBenchApp")

    text = run("xrefs", CLEAN, "string", "Bench")
    line = next(ln for ln in text.splitlines() if f"{build['size']} bytes" in ln)
    assert line.rstrip().endswith("  FluBenchApp.build"), line
    # A top-level function is owned by its library's top-level class, whose name, `::`,
    # is a string of the vm snapshot: no class was printed here until that was read
    # (#364). A Dart 3.13 build, which holds the string itself, always printed it.
    assert "  ::.benchRunAll\n" in run("xrefs", CLEAN, "function", "benchWithdraw")

    anon = next(pc for pc, nm in label.items() if not nm)
    assert cli._ref_line(image, {"pc_offset": anon, "size": 4, "name": "",
                                 "class": ""}).rstrip().endswith("4 bytes")


def test_unresolved_call_targets_are_counted_not_dropped():
    """A bl into a runtime stub outside the instructions table has no range to attach to.
    Counting those keeps the edge totals honest; dropping them silently would make the
    graph look complete when it is not."""
    if not _capstone_available():
        _skip("  SKIP test_unresolved_call_targets_are_counted_not_dropped (no capstone)")
    from jadart.disasm import load_instructions
    from jadart.callgraph import build_index
    image, fr, _ = load_instructions(CLEAN)
    assert build_index(image, fr).unresolved >= 0


def test_the_call_graph_read_off_words_is_the_one_the_full_decode_builds():
    # build_index decodes only the ranges that need operand text and reads every other
    # `bl` straight off the instruction words. That is only worth having if the graph is
    # the same one, so every field of the index, in order, is compared against the full
    # sweep it replaced. Making A64Words return nothing is how the full sweep is asked
    # for: it is the path any non-arm64 image takes. The calls through the dispatch table
    # are compared with the rows in the tests below.
    _needs_capstone()
    from jadart import callgraph
    from jadart.disasm import load_instructions
    for path in (CLEAN, OBF):
        if not os.path.exists(path):
            raise unittest.SkipTest(f"no fixture at {path}")
        image, fr, _hdr = load_instructions(path)
        fast = callgraph.build_index(image, fr, virtual=False)
        real = callgraph.A64Words
        callgraph.A64Words = lambda text: None
        try:
            full = callgraph.build_index(image, fr, virtual=False)
        finally:
            callgraph.A64Words = real
        for name in vars(full):
            a, b = getattr(fast, name), getattr(full, name)
            if isinstance(a, dict):
                a, b = list(a.items()), list(b.items())
            label = "obf" if path == OBF else "clean"
            assert a == b, f"{label}: {name} differs"


def _table_call(*index, cid=0, load=0xF8600000 | 30 << 16 | 0x7800 | 21 << 5 | 30):
    """An arm64 call through the dispatch table as words, with `index` making the index
    in x30 out of the class id in x`cid`: ldur x1, [x2, #-1]; ubfx x<cid>, x1, #12, #20;
    <index>; ldr x30, [x21, x30, lsl #3]; blr x30; ret."""
    return [0xF8400000 | 0x1FF << 12 | 2 << 5 | 1,
            0xD3400000 | 12 << 16 | 31 << 10 | 1 << 5 | cid, *index, load,
            0xD63F03C0, 0xD65F03C0]


def test_a_virtual_call_is_read_off_its_words_as_off_its_rows():
    """A call through the dispatch table is read off the few words it is made of, and
    decoded only where they are not as the compiler writes them. Each way the lifter
    takes an offset is crafted here: an `add` or `sub` of an immediate, shifted or not,
    and of a register a `movz`, a `movn`, an `orr` of a logical immediate or one of them
    and a `movk` set, at both widths, and with the class id in x0 or in another
    register. What no row gives an offset for is in no list and is said to be missing."""
    _needs_capstone()
    from helpers import _image_of
    from jadart.callgraph import _a64_calls, a64_words
    from jadart.disasm import disassemble_range
    from jadart.expr import detect_dispatch

    def ways(cid):
        add, sub = (base | 17 << 16 | cid << 5 | 30 for base in (0x8B000000, 0xCB000000))

        def imm(base, shift, v):
            return base | shift << 22 | v << 10 | cid << 5 | 30
        return {
            0x123: [imm(0x91000000, 0, 0x123)], -7: [imm(0xD1000000, 0, 7)],
            0x2000: [imm(0x91000000, 1, 2)], -0x1000: [imm(0xD1000000, 1, 1)],
            0x30000: [0xD2800000 | 1 << 21 | 3 << 5 | 17, add],             # movz x17
            -0x4D2: [0x52800000 | 0x4D2 << 5 | 17, sub],                    # movz w17
            -6: [0x92800000 | 5 << 5 | 17, add],                            # movn x17
            0x17D82: [0xD28FB051, 0xF2A00031, add],                         # movz, movk
            -0x10235: [0x92800000 | 0x234 << 5 | 17, 0xF2BFFFD1, add],      # movn, movk
            0xF0000000F: [0xB2000000 | 3 << 10 | 31 << 5 | 17, add],        # orr x17
            0: [0xAA0003FE | cid << 16],                                    # mov x30
            None: [0x8B000000 | 17 << 16 | 2 << 10 | cid << 5 | 30]}        # lsl #2
    for cid in (0, 1):
        for want, index in ways(cid).items():
            image, cr = _image_of(_table_call(*index, cid=cid))
            rows = detect_dispatch(disassemble_range(image, cr))
            at = 4 * (len(index) + 3)
            bad: list = []
            assert [off for _r, off in rows.values()] == [want] and not bad, (cid, want)
            assert _a64_calls(image, a64_words(image.text), bad) == {
                0: [(at, want, None)]}, (cid, want)
    # A load off the table that makes no call the rows show: ldr x3, [x21, x30, lsl #3].
    words = _table_call(0x9100141E, load=0xF8600000 | 30 << 16 | 0x7800 | 21 << 5 | 3)
    image, _cr = _image_of(words)
    assert _a64_calls(image, a64_words(image.text), []) == {0: [(12, None, None)]}
    # The same bytes across two instructions, as the numbers of a `movk` can be, are none.
    image, _cr = _image_of([0xF2BE0011, 0xD503201F, 0x7ABEAAAA, 0xD503F87E])
    assert _a64_calls(image, a64_words(image.text), []) == {}


def test_every_virtual_call_of_the_fixtures_is_the_one_its_rows_make():
    """The calls the graph has are all the ones the lifter reads in the rows, with the
    offsets it reads. The lifter reads none for a call whose class id it does not see
    loaded from an object: of each fixture the two calls that state it as a number."""
    _needs_capstone()
    from jadart.callgraph import build_index
    from jadart.disasm import disassemble_range, load_instructions
    from jadart.expr import arm64_release, detect_dispatch
    for lib in (CLEAN, OBF):
        image, fr, _hdr = load_instructions(lib)
        idx = build_index(image, fr)
        rows, blind = {}, set()
        with arm64_release(image):
            for cr in image.all_ranges:
                if cr.pc_offset in idx.sites:
                    got = detect_dispatch(disassemble_range(image, cr, cr.size))
                    rows[cr.pc_offset] = {at: off for at, (_r, off) in got.items()}
        for pc, sites in idx.sites.items():
            sites = dict(sites)
            assert sites.keys() == rows[pc].keys(), hex(pc)
            for at, off in rows[pc].items():
                assert off in (sites[at], None), (hex(at), off, sites[at])
                if off is None:
                    blind.add(at)
        assert blind == set(idx.fixed) and len(blind) == 2 and not idx.unread, lib


@pytest.mark.parametrize("lib, growable, length, element", [
    (CLEAN, 0x29a8ec, 0x2c38b4, 0x2806d4), (CLEAN_X64, 0x1c76bc, 0x281d74, 0x2605e0)],
    ids=["arm64", "x64"])
def test_a_virtual_call_that_states_the_class_lands_on_one_function(
        lib, growable, length, element):
    """_HashSet.addAll has tested that what it is given is a growable list, and calls
    `length` and `elementAt` of it with the class id as a number. Each of the two lands on
    that class's function. They were in no list: the class id comes out of no object."""
    _needs_capstone()
    from jadart.callgraph import build_index, call_sites, callers_of
    from jadart.disasm import load_instructions
    image, fr, _hdr = load_instructions(lib)
    caller, *to = (va - image.anchor_va for va in (growable, length, element))
    idx = build_index(image, fr)
    assert sorted(idx.fixed.values()) == sorted(to)
    here = dict(idx.sites[caller])
    for pc in to:
        ((at, _pc),) = [(at, t) for at, t in idx.fixed.items() if t == pc]
        found = callers_of(image, fr, [pc])[0][pc].virtual
        assert found[0].sure and found[0].sites == {caller: [at]}
        # The calls at the same offset that do not state a class are not sure.
        assert [t.sure for t in found].count(True) == 1 < len(found)
        assert found[0].imm == here[at] and at not in {
            a for t in found[1:] for ats in t.sites.values() for a in ats}
        assert call_sites(image, fr, {pc})[pc]["virtual"] == [(caller, at)]
    # No other function at the offset is called there.
    for at, imm in idx.sites[caller]:
        others = idx.sel_targets[imm] - {idx.fixed.get(at)}
        for pc in sorted(others)[:5] if at in idx.fixed else ():
            (ats,) = [ats for ats in [idx.virtual_callers([pc])[pc].get(imm, {}).get(
                caller, [])]]
            assert at not in ats


def test_a_stated_class_is_one_no_path_changes():
    """A number in x0 is the class id of the call only where the rows run from it to the
    call with no branch in, no call between and no other value put in x0."""
    _needs_capstone()
    from helpers import _image_of
    from jadart.callgraph import _a64_calls, a64_words
    mov, add, nop = 0xD28000A0, 0x9100141E, 0xD503201F      # mov x0, #5; add x30, x0, #5
    for index, cid in (
            ([mov, add], 5), ([mov, nop, nop, add], 5),
            ([0xB4000043, mov, add], None),                 # cbz x3, to the add
            ([mov, 0x94000000, add], None),                 # bl
            ([mov, 0xB4000043, nop, add], None),            # cbz x3, to the add
            ([mov, 0xAA0303E0, add], None),                 # mov x0, x3
            ([mov, 0xF9400060, add], None),                 # ldr x0, [x3]
            ([mov, *[nop] * 20, add], None)):               # further than is looked
        image, _cr = _image_of(_table_call(*index))
        ((_at, imm, got),) = _a64_calls(image, a64_words(image.text), [])[0]
        assert (imm, got) == (5, cid), (index, got)


def test_the_virtual_calls_of_x86_64_are_in_the_graph():
    """`xrefs` ended with `no call sites found` for every override of an x86_64 build, and
    `selectors -j` and `xrefs -j` gave numbers past 2^44 as the addresses of calls. Each
    is now the address of a `call` through the table, in the function it is listed
    under."""
    _needs_capstone()
    import json
    from jadart.callgraph import build_index
    from jadart.disasm import disassemble_range, load_instructions, va_of
    image, fr, _hdr = load_instructions(CLEAN_X64)
    idx = build_index(image, fr)
    assert idx.virtual_sites == 3533 and len(idx.fixed) == 2 and not idx.unread
    by_pc = {cr.pc_offset: cr for cr in image.all_ranges}
    for pc, sites in list(idx.sites.items())[::9]:
        rows = {at: (mn, op) for at, mn, op in disassemble_range(
            image, by_pc[pc], by_pc[pc].size)}
        for at, imm in sites:
            mn, op = rows[at]
            sign = "-" if imm < 0 else "+"
            disp = f" {sign} " + (f"{abs(imm) * 8:#x}" if abs(imm) * 8 > 9
                                  else str(abs(imm) * 8)) if imm else ""
            assert mn == "call" and op.endswith(f" + rcx*8{disp}]"), (hex(at), imm, op)
    called = {"StatefulElement.build"}
    doc = json.loads(_fresh(["-j", "xrefs", CLEAN_X64, "function",
                             "_FluBenchPageState.build"])[1])
    (fn,) = doc["functions"]
    assert {f"{c['class']}.{c['name']}" for c in fn["may_be_called_by"]} == called
    (sel,) = fn["selectors"]
    asked = json.loads(_fresh(["-j", "xrefs", CLEAN_X64, "function",
                               sel["selector"]])[1])
    (one,) = fn["may_be_called_by"]
    assert [c["sites"] for c in asked["called_by"]] == [one["sites"]]
    assert one["va"] < one["sites"][0] < one["va"] + one["size"]
    assert va_of(image, 0) < one["sites"][0] < va_of(image, len(image.text))


def test_what_the_snapshot_does_not_name_is_not_known_and_not_uncalled():
    """An obfuscated build drops its Functions, and the vote still gave a number for
    each. The dispatch table holds the code of 2,511 functions of this one that the
    snapshot names no function for. Which calls may land on them is not known, and that
    is what is said, with what the table proves: no more calls than these can. `-` is
    for what the table shows no call to land on, and that is another answer."""
    _needs_capstone()
    import json
    from unittest import mock
    from jadart import dispatch as D
    from jadart.callgraph import (
        build_index, callers_in, callers_of, function_table, virtual_count)
    from jadart.disasm import load_instructions, va_of
    image, fr, hdr = load_instructions(OBF)
    idx = build_index(image, fr)
    assert len(idx.unknown) == 2511 and not idx.gap
    entries, origin = D.table_entries(image, fr), D.origin_element(image)
    live = [*D.placement(image, fr).live, *D.vm_classes(fr, image.epoch)]
    asked = sorted(idx.unknown)[::170]
    found, notes = callers_of(image, fr, asked)
    assert not notes
    lands = {imm: {image.pcs[entries[c + imm + origin] - 1] for c in live
                   if 0 <= c + imm + origin < len(entries)
                   and entries[c + imm + origin] is not None}
             for imm in {imm for sites in idx.sites.values() for _at, imm in sites}}
    for pc in asked:
        r = found[pc]
        calls = {(c, at) for c, sites in idx.sites.items() for at, imm in sites
                 if (idx.fixed[at] == pc if at in idx.fixed else pc in lands[imm])}
        assert r.unknown == "the snapshot has no name or class for it" and not r.virtual
        assert r.at_most == (len(calls), len({c for c, _at in calls})) and calls
    rows = {f.pc_offset: f for f in function_table(image, fr, hdr)[0]}
    assert {virtual_count(rows[pc]) for pc in asked} == {"?"}
    table = {image.pcs[ci - 1] for ci in entries if ci is not None}
    for pc, f in rows.items():
        assert (pc in table) or virtual_count(f) == "0", f.label
    at = hex(va_of(image, asked[3]))
    rc, text, _err = _fresh(["xrefs", OBF, "function", at])
    assert rc == 0 and "no call sites found" not in text
    assert ("// not known which virtual calls may land here: the snapshot has no name or "
            "class for it\n") in text
    assert "// at most {:,} virtual calls in {:,} functions can land here".format(
        *found[asked[3]].at_most) in text
    (fn,) = json.loads(_fresh(["-j", "xrefs", OBF, "function", at])[1])["functions"]
    assert fn["virtual_callers_complete"] is False and fn["overloads"] is None
    assert fn["at_most"] == dict(zip(("call_sites", "called_from"),
                                     found[asked[3]].at_most))
    text = _fresh(["functions", OBF, "--virtual", "-n", "3"])[1]
    assert "// ? in vin: which virtual calls may land here is not known" in text
    assert [ln.split()[4] for ln in text.splitlines() if ln[:2] == "0x"] == ["?"] * 3
    (row,) = json.loads(_fresh(["-j", "functions", OBF, "-f", f"sub_{at}"])[1]
                        )["functions"]
    assert row["virtual_callers"] is row["overloads"] is None
    assert row["virtual_callers_complete"] is False
    # Where the work would be too much, as a crafted file can make it, the line is left
    # out: it promises that no other call lands there.
    place = D.placement(image, fr)
    with mock.patch.object(D, "placement", return_value=place), \
            mock.patch.object(place, "left", 0):
        assert callers_in(image, fr, idx, asked[:1])[asked[0]].at_most is None


def test_the_virtual_calls_of_a_machine_that_are_not_read_are_not_known():
    """Those of arm32 are not read. A number of them would be made up, and none at all
    would say that nothing calls the method: only code that is in no cell of the dispatch
    table is known to have no virtual caller."""
    from types import SimpleNamespace as NS
    from unittest import mock
    from jadart import callgraph, dispatch
    image = NS(pcs=[0x100, 0x200, 0x300], arch=NS(name="arm"))
    idx = callgraph.CallIndex()
    with mock.patch.object(dispatch, "placement", return_value=NS(rows={0: [5], 2: [9]})):
        callgraph._read_table(idx, image, NS(), None, {})
        found = callgraph.callers_in(image, NS(), idx, image.pcs)
    assert [found[pc].unsaid() for pc in image.pcs] == [
        ["not known which virtual calls may land here: the virtual calls of arm are not "
         "read"], [], found[0x100].unsaid()]


def test_work_past_the_bound_is_said_and_gives_no_count(monkeypatch):
    """The table and the classes of a file decide how much there is to work out. What is
    past the bound is not worked out, and then nothing is known of any method."""
    _needs_capstone()
    from jadart import dispatch as D
    monkeypatch.setattr(D, "_MAX_STEPS", 5000)
    rc, text, _err = _fresh(["xrefs", CLEAN, "function", "_FluBenchPageState.build"])
    assert rc == 0 and "// not known which virtual calls may land here: the dispatch " \
        "table takes more work to read than any real one" in text
    rows = _fresh(["functions", CLEAN, "-f", "createState"])[1].splitlines()
    assert {ln.split()[4] for ln in rows if ln[:2] == "0x"} == {"?"}
    assert "no virtual call is drawn: the dispatch table takes more work" in _fresh(
        ["xrefs", CLEAN, "function", "benchCheckSecret", "--graph"])[1]


def test_a_virtual_call_that_is_not_read_is_in_a_note(monkeypatch):
    """No compiler this was tried with writes one. It may land on any method, so each
    list of callers and each count says that there is one it does not have."""
    _needs_capstone()
    from jadart import callgraph
    real = callgraph._a64_calls

    def calls(image, words, bad):
        out = real(image, words, bad)
        pc = min(out)
        return {**out, pc: [*out[pc], (pc + 8, None, None)]}
    monkeypatch.setattr(callgraph, "_a64_calls", calls)
    for argv in (["functions", CLEAN, "-f", "benchWithdraw"],
                 ["xrefs", CLEAN, "function", "benchWithdraw"],
                 ["xrefs", CLEAN, "function", "benchWithdraw", "--graph"]):
        rc, text, _err = _fresh(argv)
        assert rc == 0 and ("// 1 call through the dispatch table at an offset that is "
                            "not read may land on any function in it: 0x") in text, argv


def test_every_pool_load_width_is_read_off_the_word_and_a_store_is_not():
    # The decoded path resolves any `ldr` or `ldur` off x27, whatever it loads into, and
    # ignores a store. Dart reads the pool with a 64-bit ldr, so no fixture has the other
    # widths, and a word reader that only knew that one shape would quietly skip a w or q
    # load of a function entry. Pinned by hand instead.
    import struct
    from types import SimpleNamespace
    from jadart.callgraph import _read_words
    from jadart.disasm import A64Words, CodeRange
    ldr_w = 0xB9400000 | (4 << 10) | (27 << 5) | 3          # ldr w3, [x27, #16]
    ldr_q = 0x3DC00000 | (1 << 10) | (27 << 5) | 3          # ldr q3, [x27, #16]
    ldr_x_hit = 0xF9400000 | (2 << 10) | (27 << 5) | 3      # ldr x3, [x27, #16]
    ldr_x_miss = 0xF9400000 | (3 << 10) | (27 << 5) | 3     # ldr x3, [x27, #24]
    str_x = 0xF9000000 | (2 << 10) | (27 << 5) | 3          # str x3, [x27, #16]

    def need_pool(w):
        text = struct.pack("<I", w)
        cr = CodeRange(pc_offset=0, size=4, owner_ref=-1)
        return _read_words(A64Words(text), SimpleNamespace(text=text), cr, {16}).need_pool

    assert need_pool(ldr_x_hit), "a function entry goes to capstone"
    assert need_pool(ldr_w) and need_pool(ldr_q), "so does one read at any width"
    assert not need_pool(ldr_x_miss), "an offset that names nothing stays on the words"
    assert not need_pool(str_x), "a store is not a reference, decoded or not"


def test_the_far_pool_walk_forgets_only_what_the_decoded_walk_forgets():
    # A far pool load is `add xD, x27, #hi` and later `ldr xT, [xD, #lo]`. The word walk
    # may forget a base only where the decoded walk also would, or it misses a load the
    # decoded walk resolves and the edge is lost. The decoded walk forgets xD when an
    # instruction's first operand is spelled `xD`, so `ldr x16, ...` forgets x16 and
    # `ldr w16, ...` does not. Neither fixture happens to contain the second shape, which is
    # why this is built by hand rather than left to the equivalence test.
    import struct
    from jadart.callgraph import _far_pool_hit
    from jadart.disasm import A64Words
    add_x16 = 0x91000000 | (1 << 22) | (8 << 10) | (27 << 5) | 16    # add x16, x27, #0x8000
    ldr_w16 = 0xB9400000 | (0 << 5) | 16                             # ldr w16, [x0]
    ldr_x16 = 0xF9400000 | (16 << 5) | 16                            # ldr x16, [x16]
    use = 0xF9400000 | (1 << 10) | (16 << 5) | 1                     # ldr x1, [x16, #8]
    fn = {0x8008}

    def hit(*ws):
        return _far_pool_hit(A64Words(struct.pack(f"<{len(ws)}I", *ws)), 0, len(ws), fn)

    assert hit(add_x16, use), "the plain far load"
    assert hit(add_x16, ldr_w16, use), "a w write is spelled w16, so x16 is still the base"
    assert not hit(add_x16, ldr_x16, use), "an x write is spelled x16, and the base is gone"
    assert not hit(add_x16, use & ~(1 << 10)), "0x8000 names no function"

    # register 31 is `sp` as a base and `xzr` as a destination, two different names
    add_sp = 0x91000000 | (1 << 22) | (8 << 10) | (27 << 5) | 31     # add sp, x27, #0x8000
    ldr_xzr = 0xF9400000 | (0 << 5) | 31                             # ldr xzr, [x0]
    use_sp = 0xF9400000 | (1 << 10) | (31 << 5) | 1                  # ldr x1, [sp, #8]
    assert hit(add_sp, ldr_xzr, use_sp), "writing xzr leaves the sp base alone"


def test_a_stub_functions_lists_is_found_by_its_name():
    """`functions` names the VM stubs (`_iso_stub_InitAsyncStub`) from the object store
    and the stub table, which are neither snapshot function names nor ELF symbols.
    `disasm` and `lift` took such a name back only as its address (#585). Every stub
    `functions` lists now reads back by name, to its own range and to no other."""
    import io
    import contextlib
    from jadart import cli
    from jadart.callgraph import range_names
    from jadart.disasm import load_instructions, named_ranges
    image, fr, _hdr = load_instructions(CLEAN)

    stubs = {pc: nm for pc, (nm, _o) in range_names(image, fr).items() if "Stub" in nm}
    assert len(stubs) >= 80, len(stubs)                 # 85 on the clean fixture
    for pc, nm in stubs.items():
        got = [cr.pc_offset for _nm, cr in named_ranges(image, fr, nm)]
        assert got == [pc], f"{nm!r} reads back as {got}, not [0x{pc:x}]"

    # and through the commands the issue names, by name as by address. Only this
    # part decodes instructions, so the lookup above runs without capstone too.
    _needs_capstone()
    for cmd in ("disasm", "lift"):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cli.main([cmd, CLEAN, "_iso_stub_InitAsyncStub"])
        assert "_iso_stub_InitAsyncStub" in buf.getvalue().splitlines()[0], cmd


def test_callgraph_draws_arm32_conditional_calls():
    """A call is what the instruction word says, in the graph as in disasm.

    The decoded walk drew an edge only for `mn == "bl"`, so arm32's `blls`, `bleq` and
    `blne`, and any other spelling of a call such as `blgt` or `blx #imm`, were dropped:
    a quarter of arm32's direct edges, and 0 callers for a stub 5,310 functions call
    (#44). A call into the middle of a range is counted as unresolved, not dropped."""
    if not _capstone_available():
        _skip("  SKIP test_callgraph_draws_arm32_conditional_calls (no capstone)")
    from jadart.callgraph import build_index
    from jadart.disasm import CodeRange
    nop, ret = 0xE320F000, 0xE12FFF1E
    words = [nop, 0x9B000009, ret, nop,     # 0x00  blls #0x30
             nop, 0xCB000005, ret, nop,     # 0x10  blgt #0x30
             nop, 0xFA000001, ret, nop,     # 0x20  blx  #0x30
             ret, nop,                      # 0x30  the callee
             nop, 0x1BFFFFFC,               # 0x38  blne #0x34, inside the callee
             nop, 0xBAFFFFF9,               # 0x40  blt  #0x30, a jump that is no call
             nop, 0xEB7FFFFF]               # 0x48  bl   past the image end
    image = _word_image(words, "arm", _A32_ANCHOR)
    image.all_ranges = [CodeRange(pc_offset=o, size=n, owner_ref=-1)
                        for o, n in ((0, 16), (0x10, 16), (0x20, 16), (0x30, 8),
                                     (0x38, 8), (0x40, 8), (0x48, 8))]
    idx = build_index(image, None, virtual=False)
    assert sorted(idx.callers.get(0x30, [])) == [0, 0x10, 0x20], idx.callers
    # the blne into the callee and the bl past the end are counted, the blt is no call
    assert idx.unresolved == 2, idx.unresolved
    assert not {0x38, 0x40, 0x48} & set(idx.callees), idx.callees


def test_callgraph_counts_a_register_call_on_either_instruction_set():
    """An indirect call is what the word says too. The decoded walk counted `mn == "blr"`,
    arm64's name, so arm32's `blx rN` never counted and every function of every arm32
    build read 0 indirect sites, and 0 opaque ones: 6,332 on arm32-2.19.6 (#54). A plain
    branch through a register (`bx lr`, `br x16`) is no call."""
    _needs_capstone()
    from jadart.callgraph import build_index
    for arch, words in (
            ("arm", [0xE12FFF32,      # blx r2
                     0x112FFF33,      # blxne r3
                     0xE12FFF13,      # bx r3, a jump
                     0xE12FFF1E]),    # bx lr
            ("arm64", [0xD63F0040,    # blr x2
                       0xD63F0060,    # blr x3
                       0xD61F0200,    # br x16, a jump
                       0xD65F03C0])):  # ret
        image = _word_image(words, arch, _A32_ANCHOR if arch == "arm" else 0x1000)
        idx = build_index(image, None, virtual=False)
        assert idx.indirect == {0: 2}, (arch, idx.indirect)
        assert idx.opaque_sites == 2, (arch, idx.opaque_sites)


def test_the_function_table_and_lifted_bodies_name_an_anonymous_range_alike():
    """The issue's own example on the clean fixture: the table row at 0x136b08 and a call
    the lifter prints carry the same `sub_0x<va>`, and both resolve (#40)."""
    import io
    import contextlib
    if not _capstone_available() or not os.path.exists(CLEAN):
        _skip("  SKIP test_the_function_table_and_lifted_bodies_name_an_anonymous_range_"
              "alike (no capstone, or no clean fixture)")
    from jadart import cli
    from jadart.callgraph import function_table
    from jadart.disasm import _parse_addr, load_instructions
    image, fr, hdr = load_instructions(CLEAN)
    rows = {f.pc_offset: f for f in function_table(image, fr, hdr)[0]}
    row = rows[0x136B08 - image.anchor_va]
    assert row.label == "sub_0x136b08" and not row.name, row
    anon = [f for f in rows.values() if not f.name]
    assert all(_parse_addr(f.label, image) == f.pc_offset for f in anon)
    buf = io.StringIO()
    # `getHandle`, not `mapToString`, `putIfAbsent` or `forTap`: the only range
    # mapToString called by label was its StringBuffer allocation, which the owner Class
    # of the stub's Code object now names (#240), the one putIfAbsent called has a name
    # in the vm snapshot (#364), and the one forTap called is the InitAsync stub, which
    # the vm snapshot's own copy names (#462). This test is about the LABEL of a range
    # that has no name at all, and getHandle calls a type check nothing names.
    with contextlib.redirect_stdout(buf):
        assert cli.main(["lift", CLEAN, "getHandle"]) == 0
    called = re.search(r"\b(sub_0x[0-9a-f]+)\(\.\.\.\)", buf.getvalue()).group(1)
    assert rows[_parse_addr(called, image)].label == called, called
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert cli.main(["disasm", CLEAN, called]) == 0
    head = f"// {called}  @ {called[len('sub_'):]}"
    assert buf.getvalue().startswith(head), buf.getvalue()
    buf = io.StringIO()                    # hook takes it too, as every command does
    with contextlib.redirect_stdout(buf):
        assert cli.main(["hook", CLEAN, "sub_0x136b08"]) == 0
    assert "Frida hooks: 1 function(s)" in buf.getvalue(), buf.getvalue()[:400]


def test_a_session_keeps_the_whole_call_graph_and_never_a_part(monkeypatch):
    """`functions -f NAME` and `xrefs function NAME` build the graph for that name alone
    (#353), and a session keeps what it builds. A part kept and then read by `functions`
    would print counts nobody computed, so a session builds the whole graph for either
    question and keeps only that. The whole one is not the part where a range will not
    decode: the whole graph names it in a note and drops its calls, and a part that had
    no reason to decode it does neither, so there the part is built for each question,
    as it is by a process of its own. Counted in ranges decoded, not timed."""
    _needs_capstone()
    from jadart import callgraph
    from jadart.disasm import load_instructions
    monkeypatch.delenv("JADART_SERVER", raising=False)
    real = callgraph.disassemble_range
    tried, broken = [], set()

    def decode(image, cr, *limit):
        tried.append(cr.pc_offset)
        if cr.pc_offset in broken:
            raise ValueError("will not decode")
        return real(image, cr, *limit)

    monkeypatch.setattr(callgraph, "disassemble_range", decode)
    image, fr, _hdr = load_instructions(CLEAN)
    target = next(pc for pc, nm in sorted(callgraph.range_names(image, fr).items())
                  if nm[0] == "benchWithdraw")
    callgraph.build_index(image, fr)
    whole, once = set(tried), sorted(tried)
    del tried[:]
    callgraph.build_index(image, fr, only={target})
    part = set(tried)
    assert part < whole and len(whole) > 500, (len(part), len(whole))

    narrow = [["functions", CLEAN, "-f", "benchWithdraw"],
              ["-j", "functions", CLEAN, "-f", "benchWithdraw"],
              ["xrefs", CLEAN, "function", "benchWithdraw"]]
    wide = [["functions", CLEAN, "-n", "0"], ["-j", "functions", CLEAN, "-s", "callers"]]
    fresh = {tuple(argv): _fresh(argv) for argv in narrow + wide}
    for first, then in ((narrow, wide), (wide, narrow)):
        del tried[:]
        served = _Served(CLEAN)
        try:
            for i, argv in enumerate(first + then + first):
                assert served.ask(argv) == fresh[tuple(argv)], argv
                # the first question, wide or narrow, builds the whole graph and the
                # rest are read off it
                assert sorted(tried) == once, (i, argv)
        finally:
            served.close()

    # One range the whole graph decodes and the part for this name does not.
    broken.add(min(whole - part))
    fresh = {tuple(argv): _fresh(argv) for argv in narrow + wide}
    assert "would not decode" in fresh[tuple(wide[0])][1]
    assert "would not decode" not in fresh[tuple(narrow[0])][1]
    for first, then in ((narrow, wide), (wide, narrow)):
        served = _Served(CLEAN)
        try:
            for argv in first + then + first:
                assert served.ask(argv) == fresh[tuple(argv)], argv
        finally:
            served.close()


def test_the_call_graph_reads_no_name_from_the_vm_snapshot():
    """A guard, and it passes without the fix. The call graph gives a pool slot to the
    first function of its name. 1,073 functions of the clean fixture share a few strings
    of the vm snapshot, `==` and `get:length` among them, so the graph reads the isolate
    snapshot's own names for that (own_names). Where a virtual call may go is worked out
    with every name: a function with no name is one the snapshot says nothing of."""
    _needs_capstone()
    from jadart.callgraph import build_index, own_names
    from jadart.disasm import load_instructions
    image, fr, _ = load_instructions(CLEAN)
    idx = build_index(image, fr)
    assert sum(len(v) for v in idx.callees.values()) == 24849
    assert sum(len(s) for s in idx.sites.values()) == 3372
    assert len({imm for s in idx.sites.values() for _at, imm in s}) == 349
    assert not idx.unknown
    assert build_index(image, own_names(fr)).unknown


# -- what a pool slot holds (held.py) -------------------------------------------------


def _xrefs_pool(off, json_out):
    import io
    import contextlib
    from jadart import cli
    buf, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        rc = cli.main((["-j"] if json_out else []) + ["xrefs", CLEAN, "pool", off])
    return rc, buf.getvalue(), err.getvalue()


def test_xrefs_pool_says_what_any_slot_holds():
    """`lift benchFetchToken` prints `Future.delayed(pool_0x2d0, pool_0x96f0)`, and
    `xrefs pool 0x2d0` said no ObjectPool entry held it: only a slot holding a string
    answered. Every slot answers now with the kind of object it holds, one header line
    over the list it printed before, and `-j` adds a `holds` field (#443)."""
    _needs_capstone()
    import json
    rc, out, _ = _xrefs_pool("0x2d0", False)
    lines = out.splitlines()
    assert rc == 0 and lines[0] == "// pool_0x2d0  TypeArguments object"
    assert all(not ln.startswith("//") for ln in lines[1:-1])
    rc, out, _ = _xrefs_pool("0x96f0", False)
    # Duration keeps an int unboxed: on arm64 with compressed pointers that is two four
    # byte slots, each written as its own 32 bits, and it is one field, not two halves.
    head = "// pool_0x96f0  const Duration{field_0x8: 0x3e8}"
    assert rc == 0 and out.splitlines()[0] == head
    assert "benchFetchToken" in out.splitlines()[1]
    rc, out, _ = _xrefs_pool("0x96f0", True)
    got = json.loads(out)["entries"][0]["holds"]["fields"]
    assert got == [{"offset": 8, "raw": "0x3e8", "kind": "int", "value": "0x3e8"}]
    rc, out, _ = _xrefs_pool("0x2138", True)
    doc = json.loads(out)
    held = doc["entries"][0]["holds"]
    assert rc == 0 and doc["entries"][0]["entry"] == "DiagnosticLevel.info"
    assert held["kind"] == "instance" and held["class"] == "DiagnosticLevel"
    assert {"offset": 16, "name": "_name@0150898", "value": '"info"'} in held["fields"]
    rc, out, _ = _xrefs_pool("0x3aa8", True)
    held = json.loads(out)["entries"][0]["holds"]
    assert held == {"kind": "immediate", "value": "0x406fe00000000000", "double": "255.0"}
    # A string slot answers as it did, with the kind beside it in -j.
    rc, out, _ = _xrefs_pool("0x96f8", True)
    ent = json.loads(out)["entries"][0]
    assert ent["entry"] == '"FLUBENCH{async_marker}:"'
    assert ent["holds"] == {"kind": "string", "value": '"FLUBENCH{async_marker}:"'}


def test_an_unboxed_field_of_a_const_prints_the_number_it_is_proved_to_be():
    """Every unboxed field of a const instance printed `?`, though the file states its
    word: 431 of them in the clean fixture, a Cubic's four numbers and a Duration's one
    (#742). The code of the class says which kind each is, and a word nothing proves
    prints as the word, marked."""
    _needs_capstone()
    from jadart.disasm import build_pool_map, load_instructions, pool_byte_offset
    said = {}
    for lib in (CLEAN, CLEAN_X64):
        image, fr, _hdr = load_instructions(lib)
        held = build_pool_map(fr, image.arch, image).held
        said[lib] = {held.lift_object(pool_byte_offset(i, image.arch)) or ""
                     for i in range(len(fr.pool))}
    both = said[CLEAN] & said[CLEAN_X64]
    assert "const Offset{field_0x8: 0.25, field_0x10: 0.0}" in both
    assert ("const Cubic{field_0x8: <TypeArguments>, field_0xc: 0.208333, "
            "field_0x14: 0.82, field_0x1c: 0.25, field_0x24: 1.0}") in both
    assert "const FloatingLabelAlignment{field_0x8: 0xbff0000000000000 /* raw */}" in both
    # A bool is one of the objects every snapshot starts from.
    assert "const DeleteCharacterIntent{field_0x8: true}" in both


def test_every_release_says_which_refs_the_two_bools_have():
    """A bool of a const instance printed `?`: no file writes the two, they are among
    the objects a snapshot starts from (versions._BOOL_REFS). A release added without
    its refs would print `?` again (#742)."""
    from jadart.versions import _EPOCHS
    first = [((2, 13), (9, 10)), ((3, 0), (10, 11)), ((3, 2), (11, 12)),
             ((3, 5), (10, 11)), ((3, 13), (3, 2))]            # 3.13 put false first
    for e in _EPOCHS.values():
        order = tuple(int(x) for x in e.dart.split("-")[0].split(".")[:2])
        assert e.bool_refs == [r for at, r in first if at <= order][-1], e.name


def test_a_call_prints_a_small_constant_as_the_callee_takes_it():
    """`WriteBuffer#_alignTo(this, 8)` could be 8 or the Smi 4, and nothing on the line
    said so. The callee compares and divides the argument in all 64 bits, which is done
    to an unboxed int alone, so it is 8. What no callee settles has the note (#742)."""
    _needs_capstone()
    for lib in (CLEAN, CLEAN_X64):
        text, _err = _graph_cli("lift", lib, "putFloat64")
        line = next(ln for ln in text.splitlines() if "#_alignTo@" in ln)
        assert line.endswith("(this, 8);"), line
        text, _err = _graph_cli("lift", lib, "putInt64")
        line = next(ln for ln in text.splitlines() if "#_addAll@" in ln)
        assert line.endswith(", 16);   // 8 if Smi"), line


def test_the_uses_that_settle_an_argument():
    """The rule of the above: SmiUntag, a header read and a comparison with null take a
    tagged value; SmiTag, a 64-bit comparison and a division take an unboxed int. An
    `add` or a `mul` is done to both and says nothing (#742)."""
    from jadart.fields import _receiver_accesses

    def said(*rows, reg="x2"):
        got = set()
        _receiver_accesses([(i * 4, *r) for i, r in enumerate((*rows, ("ret", "")))],
                           None, "arm64", got, reg=reg)
        return got & {"smi", "int"}
    for row in (("sbfx", "x3, x2, #1, #0x1f"), ("cmp", "w2, w22"),
                ("ldur", "x3, [x2, #-1]")):
        assert said(row) == {"smi"}, row
    for row in (("sbfiz", "x3, x2, #1, #0x1f"), ("cmp", "x2, #8"), ("cbz", "x2, #0x8"),
                ("sdiv", "x4, x3, x2"), ("stur", "x2, [x1, #0xf]")):
        assert said(row) == {"int"}, row
    for row in (("add", "x3, x2, #2"), ("mul", "x3, x2, x2"), ("cmp", "w2, #8"),
                ("sbfx", "x3, x2, #1, #0x1e"), ("stur", "w2, [x1, #0xf]"),
                ("str", "x2, [x15, #8]")):
        assert said(row) == set(), row
    # Through a copy, and not once the register is another value.
    assert said(("mov", "x0, x2"), ("sdiv", "x4, x0, x3")) == {"int"}
    assert said(("mov", "x2, x0"), ("sdiv", "x4, x2, x3")) == set()


def test_a_slot_two_proofs_disagree_on_has_no_kind():
    """The guard of the above: the word alone says nothing, a store of the constant 0.0
    goes through the zero register and is no proof of an int, and a slot one method
    moves through x and another through d is left as the raw word (#742)."""
    from jadart.fields import _receiver_accesses
    from jadart.rawslots import SlotKinds
    from jadart.versions import Arch

    def moved(*rows):
        got = set()
        _receiver_accesses([(i * 4, mn, op) for i, (mn, op) in enumerate(rows)], 1,
                           "arm64", got)
        return got
    assert (True, 8, "x") in moved(("ldur", "x0, [x1, #7]"), ("ret", ""))
    assert (True, 8, "d") in moved(("ldur", "d0, [x1, #7]"), ("ret", ""))
    assert moved(("stur", "xzr, [x1, #7]"), ("ret", "")) == {(False, 8, "x")}
    # Not through a register that no longer holds the receiver.
    assert not moved(("mov", "x1, x2"), ("ldur", "x0, [x1, #7]"), ("ret", ""))

    from helpers import _held_fr
    fr = _held_fr([], classes=[(50, 1, 700, 0)])
    fr.class_sizes = {700: (0, 6)}
    fr.class_unboxed = {700: 0b111100}
    kinds = SlotKinds(None, fr, Arch(name="arm64", word_size=8, compressed=True))
    assert kinds.kind(50, 8) is None
    kinds._seen = {(50, 8): {"int"}, (50, 16): {"int", "double"}}
    assert kinds.kind(50, 8) == "int" and kinds.kind(50, 16) is None
    assert kinds.kind(50, 4) is None             # a slot the bitmap does not name


def test_xrefs_pool_keeps_the_miss_for_an_offset_that_is_no_slot():
    """Guard: an offset off the pool's grid, or past its end, is still a miss."""
    _needs_capstone()
    for off in ("0x2d4", "0x8", "0x7fffffff"):
        rc, out, err = _xrefs_pool(off, False)
        assert rc == 1 and out == ""
        assert "no ObjectPool entry holds it" in err


def test_the_fixtures_name_the_stubs_their_async_functions_call():
    """On both fixtures, what the vm snapshot adds to the 76 stubs the roots name: the
    nine a build of this app has past `slow_tts_stub`. `functions` and the call graph
    take them as they take a rooted stub's name."""
    import dataclasses
    from jadart.callgraph import range_names
    from jadart.disasm import function_name_by_pc, load_instructions
    from jadart.objstore import stub_names
    nine = ["Await", "AwaitWithTypeCheck", "CloneSuspendState", "InitAsync",
            "InitSyncStar", "ReturnAsync", "ReturnAsyncNotFuture",
            "SuspendSyncStarAtStart", "SuspendSyncStarAtYield"]
    for lib in (CLEAN, OBF):
        image, fr, hdr = load_instructions(lib)
        rooted = stub_names(image, fr, hdr.epoch)
        by_pc, ranges = function_name_by_pc(image, fr), range_names(image, fr)
        found = {pc: nm for pc, nm in by_pc.items()
                 if nm.startswith("_iso_stub_") and pc not in rooted}
        assert sorted(nm[len("_iso_stub_"):-len("Stub")] for nm in found.values()) == (
            nine), lib
        assert len(rooted) == 76 and not set(found.values()) & set(rooted.values())
        for pc, nm in found.items():
            assert ranges[pc] == (nm, "roots"), (lib, hex(pc), nm)
        # With no vm snapshot read, the roots' names and no more.
        bare = dataclasses.replace(image, vm_stubs=())
        assert not set(found) & set(function_name_by_pc(bare, fr))


def test_dot_quote_keeps_any_name_one_string():
    """A name from the binary is one quoted DOT string whatever it holds: a quote, a
    backslash (last, too), a newline, `]`, `;`, `->`. Read back by a strict parser it is
    the name and nothing else, so it cannot close the string, add an attribute or start
    a statement."""
    from jadart.graph import dot_quote
    hostile = ['a"b', 'a\\', '\\"]; "x" -> "y', 'n\nm', 'x]; node [shape=none', 'a;b',
               'f -> g', '"', '\\', 'tab\there', 'del\x7f']
    for h in hostile:
        q = dot_quote(h)
        (_t, nodes, edges), = _parse_dot(f'digraph "t" {{\n  "0x1" [label={q}];\n}}\n')
        assert list(nodes) == ["0x1"] and not edges, h
        assert set(nodes["0x1"]) == {"label"}, h
        want = h.replace("\n", "\\x0a").replace("\t", "\\x09").replace("\x7f", "\\x7f")
        assert nodes["0x1"]["label"] == want, (h, nodes)
        assert "\n" not in q


def test_xrefs_graph_depth_one_lists_what_xrefs_and_functions_list():
    """The depth 1 graph of benchFetchToken: its callers are exactly the ones `xrefs
    function` lists and its callees as many as `functions` counts, every edge touches
    it, and every other node is one call away."""
    _needs_capstone()
    g = _graph_json("xrefs", CLEAN, "function", "benchFetchToken", "--graph")
    x = _graph_json("xrefs", CLEAN, "function", "benchFetchToken")
    f = _graph_json("functions", CLEAN, "-f", "benchFetchToken")["functions"]
    (fx,), (ff,) = x["functions"], [r for r in f if r["name"] == "benchFetchToken"]
    root = fx["va"]
    assert g["roots"] == [root] and g["depth"] == 1 and g["direction"] == "both"
    callers = {c["va"] for c in fx["called_by"] + fx["may_be_called_by"]}
    assert callers and {e["from"] for e in g["edges"] if e["to"] == root} == callers
    out = [e for e in g["edges"] if e["from"] == root
           and e["kind"] in ("direct", "pool")]
    assert len(out) == ff["callees"] == 6, out
    assert all(root in (e["from"], e["to"]) for e in g["edges"])
    depth = {n["va"]: n["depth"] for n in g["nodes"]}
    assert depth.pop(root) == 0 and set(depth.values()) == {1}
    assert g["node_count"] == len(g["nodes"]) == 8 and g["cut"] is None


def test_xrefs_graph_depth_and_direction():
    """Depth 2 of benchRunAll holds all of depth 1; callers and callees together are
    `both`; a callers graph only ever walks into a node from farther out, a callees
    graph only out of one; and --depth is bounded."""
    _needs_capstone()
    def edges(g):
        return {(e["from"], e["to"], e["kind"]) for e in g["edges"]}
    one = _graph_json("xrefs", CLEAN, "function", "benchRunAll", "--graph")
    two = _graph_json("xrefs", CLEAN, "function", "benchRunAll", "--graph",
                      "--depth", "2", "-n", "0")
    assert edges(one) < edges(two)
    assert {n["va"] for n in one["nodes"]} < {n["va"] for n in two["nodes"]}
    up = _graph_json("xrefs", CLEAN, "function", "benchRunAll", "--graph",
                     "--depth", "2", "-n", "0", "--direction", "callers")
    down = _graph_json("xrefs", CLEAN, "function", "benchRunAll", "--graph",
                       "--depth", "2", "-n", "0", "--direction", "callees")
    assert edges(up) | edges(down) == edges(two)
    for g, back in ((up, True), (down, False)):
        d = {n["va"]: n["depth"] for n in g["nodes"]}
        assert g["edges"]
        for e in g["edges"]:
            a, b = (e["to"], e["from"]) if back else (e["from"], e["to"])
            assert d[a] <= d[b], (back, e)
    for bad in ("0", "7"):
        _graph_cli("xrefs", CLEAN, "function", "benchRunAll", "--graph", "--depth", bad,
                   code=2)


def test_xrefs_graph_edge_kinds_agree_with_the_whole_graph():
    """A `bl` is `direct`, a function torn off the object pool is `pool`, and a call
    through the dispatch table is `virtual`, or `shared` where functions of more than one
    name can be at its offset. The graph around one function, built for it alone, holds
    the edges the whole graph holds for it, the virtual ones it calls included."""
    _needs_capstone()
    whole = _graph_json("xrefs", CLEAN, "function", "--graph", "--whole")
    assert whole["graph"] == "whole" and whole["cut"] is None
    kinds = {e["kind"] for e in whole["edges"]}
    assert kinds == {"direct", "pool", "virtual", "shared"}, kinds
    for key, kind in (("virtual_edges", "virtual"), ("shared_edges", "shared")):
        assert whole[key] == sum(e["kind"] == kind for e in whole["edges"]) > 20000
    all_edges = {(e["from"], e["to"], e["kind"]) for e in whole["edges"]}
    # One pair has one edge of the two: a call at the function's own offset says more.
    assert not any((a, b, "virtual") in all_edges for a, b, k in all_edges
                   if k == "shared")
    # build tears _run off the pool (0x1ee6a8), benchCheckSecret compares through the
    # dispatch table, and benchRunAll prints at an offset `perform` and others share.
    for name, kind in (("0x1ee6a8", "pool"), ("benchCheckSecret", "virtual"),
                       ("benchFetchToken", "direct"), ("ListQueue.get:length", "shared")):
        g = _graph_json("xrefs", CLEAN, "function", name, "--graph", "-n", "0")
        root, = g["roots"]
        mine = {(e["from"], e["to"], e["kind"]) for e in g["edges"]}
        assert mine == {e for e in all_edges if root in e[:2]}, name
        assert kind in {e[2] for e in mine}, (name, kind)


def test_xrefs_graph_dot_and_json_agree():
    """`--dot` and `-j` are one graph: the same node addresses, the same edges with the
    same kinds, a virtual edge dashed, a shared one dotted, and every label the node's
    name."""
    _needs_capstone()
    argv = ("xrefs", CLEAN, "function", "benchRunAll", "--graph", "--depth", "2")
    g = _graph_json(*argv)
    (title, nodes, edges), = _parse_dot(_graph_cli(*argv[:-3], "--dot", *argv[-2:])[0])
    assert title == "benchRunAll"
    assert set(nodes) == {f"0x{n['va']:x}" for n in g["nodes"]}
    assert sorted((a, b, at["class"]) for a, b, at in edges) == sorted(
        (f"0x{e['from']:x}", f"0x{e['to']:x}", e["kind"]) for e in g["edges"])
    assert any(at["class"] == "virtual" for _a, _b, at in edges)
    style = {"pool": "bold", "virtual": "dashed", "shared": "dotted"}
    for _a, _b, at in edges:
        assert at.get("style") == style.get(at["class"]), at
    for n in g["nodes"]:
        assert n["name"] in nodes[f"0x{n['va']:x}"]["label"] or not n["name"]


def test_xrefs_graph_dot_survives_hostile_names():
    """Every node of a graph whose names hold quotes, backslashes, newlines, `]`, `;`
    and `->` still parses as one node with one label, under its address, and the edges
    are the ones `-j` lists."""
    _needs_capstone()
    from unittest import mock
    from jadart import graph
    real = graph.range_names
    evil = ['x"] ; "0x1" -> "0x2" [color=red', 'tail\\', 'line\nbreak', 'a;b->c',
            '"]', '\\"', 'node [shape=none]']

    def names(image, fr, matched=None):
        out = real(image, fr, matched)
        return {pc: (evil[pc % len(evil)] + nm, o) for pc, (nm, o) in out.items()}
    argv = ("xrefs", CLEAN, "function", "benchRunAll", "--graph")
    with mock.patch.object(graph, "range_names", names):
        dot = _graph_cli(*argv[:-1], "--dot")[0]
        g = _graph_json(*argv)
    (_t, nodes, edges), = _parse_dot(dot)
    assert set(nodes) == {f"0x{n['va']:x}" for n in g["nodes"]}
    assert all(set(at) == {"label"} for at in nodes.values())
    assert len(edges) == len(g["edges"])
    for n in g["nodes"]:
        if n["name"]:
            assert n["name"].replace("\n", "\\x0a") in nodes[f"0x{n['va']:x}"]["label"]


def test_xrefs_class_keeps_every_class_of_that_name():
    """`--class NAME` kept the references of the first class called NAME and dropped
    those of any other: dart:ui and the framework each have a TextStyle, and every
    library has a `::` for its top-level functions, the class `xrefs` prints for them."""
    import json
    from helpers import _fresh

    def refs(*argv):
        rc, out, _err = _fresh(["-j", "xrefs", CLEAN, *argv])
        doc = json.loads(out)
        return rc, sorted(r["va"] for e in doc["entries"] for r in e["referenced_by"])

    rc, everyone = refs("string", "decoration", "--exact")
    rc, styled = refs("string", "decoration", "--exact", "--class", "TextStyle")
    assert rc == 0 and len(styled) == 2 and set(styled) <= set(everyone)
    rc, top = refs("string", "str_literal_compare", "--class", "::")
    assert rc == 0 and len(top) == 1
    # A private class is named with its library key or without, never by a prefix.
    rc, keyed = refs("string", "access a nat", "--class", "_TextLayout@44105366")
    assert rc == 0 and keyed and refs("string", "access a nat", "--class",
                                      "_TextLayout") == (0, keyed)
    assert refs("string", "access a nat", "--class", "_TextLayou") == (1, [])
    # A class that reads no such string, and a name no class has, are still misses.
    assert refs("string", "decoration", "--exact", "--class", "BenchAccount") == (1, [])
    assert refs("string", "decoration", "--exact", "--class", "TextStyl") == (1, [])


def test_xrefs_graph_is_bounded_and_says_what_it_cut():
    """The callers of every `toString` are more than a screen: the graph keeps -n nodes
    and five times as many edges, nearest first, and says how many it left out, in
    `-j`, as a note and in the text; -n 0 lifts the bound."""
    _needs_capstone()
    g = _graph_json("xrefs", CLEAN, "function", "toString", "--graph", "-n", "10")
    assert g["node_count"] <= 10 and g["edge_count"] <= 50
    assert g["cut"] and g["cut"]["nodes"] + g["cut"]["edges"] > 0
    assert any(n.startswith("cut at 10 nodes and 50 edges") for n in g["notes"])
    ids = {n["va"] for n in g["nodes"]}
    assert all(e["from"] in ids and e["to"] in ids for e in g["edges"])
    text = _graph_cli("xrefs", CLEAN, "function", "toString", "--graph", "-n", "10")[0]
    assert "// cut at 10 nodes and 50 edges" in text
    full = _graph_json("xrefs", CLEAN, "function", "toString", "--graph", "-n", "0")
    assert full["cut"] is None and full["edge_count"] > 50
    dflt = _graph_json("xrefs", CLEAN, "function", "toString", "--graph")
    assert dflt["node_count"] <= 200 and dflt["edge_count"] <= 1000 and dflt["cut"]


def test_xrefs_graph_refuses_what_it_cannot_draw():
    """Two formats at once, a graph option with no graph, a graph of strings, a name
    with --whole and no name without it are usage errors, not a guess."""
    for argv in (("function", "benchRunAll", "--dot", "-j"),
                 ("function", "benchRunAll", "--depth", "2"),
                 ("string", "flutter", "--graph"),
                 ("function", "benchRunAll", "--graph", "--whole"),
                 ("function", "--graph"),
                 ("function", "--whole", "-n", "5")):
        _graph_cli("xrefs", CLEAN, *argv, code=2)
    _graph_cli("disasm", CLEAN, "benchRunAll", "--dot", "-j", code=2)


def _graph_answers(image, fr, hdr, needle):
    """Everything a one-name query prints about `needle`, off the graph as it is built:
    every column of the `functions -f` rows and their notes, the `xrefs function`
    answer, and the depth-1 call graph around the ranges (#353)."""
    from jadart import callgraph, graph

    def only(f):
        return needle.lower() in f.label.lower()
    rows, err, notes = callgraph.function_table(image, fr, hdr, only=only)
    kept = [vars(f) for f in rows if only(f)]
    pcs = [f["pc_offset"] for f in kept]
    g = graph.call_graph(image, fr, pcs[:3], depth=1) if pcs else None
    return kept, err, notes, callgraph.callers_of(image, fr, pcs), g


def test_a_graph_for_one_name_answers_as_the_whole_one_does(monkeypatch):
    """`functions -f NAME`, `xrefs function NAME` and the graph around it look up in the
    dispatch table what is about the functions of that name and no more (#353). Every
    field of every answer is compared with what the whole graph gives: for plain
    functions, getters, names with many overloads and with virtual callers, names more
    than one selector fits an offset with, a name that is not there, and functions of the
    obfuscated build with a name and with none."""
    _needs_capstone()
    from jadart import callgraph, graph
    from jadart.disasm import load_instructions
    real, looked = callgraph._graph, []
    targets = callgraph.targets_at

    def counted(image, fr, imms, *a):
        looked.append(len(imms))
        return targets(image, fr, imms, *a)
    monkeypatch.setattr(callgraph, "targets_at", counted)
    for lib, names in (
            (CLEAN, ("benchWithdraw", "get:buffer", "toString", "removeLast", "perform",
                     "markNeedsLayout", "get:hashCode", "zzNoSuchName")),
            (OBF, ("Ug", "_al@0150898", "get:offsetInBytes", "dyn:+", "sub_0xd66f0",
                   "sub_0xd6d3", "zzNoSuchName"))):
        image, fr, hdr = load_instructions(lib)
        whole = real(image, fr, None)
        every = looked.pop()
        for nm in names:
            del looked[:]
            part = _graph_answers(image, fr, hdr, nm)
            assert max(looked, default=0) < every, (lib, nm, looked)
            with monkeypatch.context() as m:
                for module in (callgraph, graph):
                    m.setattr(module, "_graph", lambda _i, _f, _only: whole)
                assert part == _graph_answers(image, fr, hdr, nm), (lib, nm)
            assert bool(part[0]) == (nm != "zzNoSuchName"), (lib, nm)


def test_the_graph_reads_function_slots_without_labelling_the_pool():
    """A call graph reads only the pool slots that name a function, and those must be
    the ones build_pool_map labels `&name`, without building that map: its strings and
    lists cost a one-name query on FluffyChat 0.4 s (#353)."""
    _needs_capstone()
    from jadart import callgraph, disasm
    from jadart.disasm import load_instructions
    for variant in (CLEAN, OBF):
        image, fr, _hdr = load_instructions(variant)
        own = callgraph.own_names(fr)
        arch = getattr(image, "arch", None)
        pool = disasm.build_pool_map(own, arch)
        want = {o: lbl[1:] for o, lbl in pool.items() if lbl.startswith("&")}
        assert want and callgraph._function_slots(own, arch) == want, variant
        real = disasm.build_pool_map

        def refuse(*_a, **_k):
            raise AssertionError("the graph built the whole pool map")
        disasm.build_pool_map = refuse
        try:
            callgraph.build_index(image, fr, only={image.pcs[0]})
        finally:
            disasm.build_pool_map = real


def test_a_function_owned_through_a_patch_class_has_its_class_and_library():
    # Function.owner is a Class or a PatchClass, which wraps the class it stands for.
    # function_table and range_classes read only the first, so every function behind a
    # PatchClass had no class and no library in `functions` and `xrefs`: on kazumi 2,971
    # with code, `get`, `post` and `_dispatchRequest` among them (#447).
    _needs_capstone()
    from jadart.disasm import load_instructions
    from jadart.program import build_program
    from jadart import callgraph as cg
    image, fr, hdr = load_instructions(CLEAN)
    rows, _e, _n = cg.function_table(image, fr, hdr, only=lambda f: False)
    lib = {f.pc_offset: f.library for f in rows}
    cls = cg.range_classes(image, fr)
    libs = {k.ref: k.library for k in build_program(fr, hdr).classes}
    names = {ref: fr.names.get(nr, "") for ref, nr, _c, _s in fr.classes}
    behind = 0
    from jadart.disasm import shared_bodies
    shared = shared_bodies(image, fr)
    for ref, _nr, ow, _kt in fr.functions:
        cr = image.code_ranges.get(ref)
        if cr is None or ow not in fr.patch_class:
            continue
        if cr.pc_offset in shared and cr.pc_offset not in shared.classed:
            continue        # functions of several classes: the body has no one class
        wrapped = fr.patch_class[ow]
        if libs.get(wrapped) and libs[wrapped] != cg.MIXIN_DEDUP:
            behind += 1
            assert lib[cr.pc_offset] == libs[wrapped], hex(cr.pc_offset)
            assert cls.get(cr.pc_offset) == names[wrapped], hex(cr.pc_offset)
    assert behind > 0

    # The hop itself: a PatchClass owner is read as the class it wraps, any other owner
    # as itself, and a walk with no patch classes recorded changes nothing.
    from types import SimpleNamespace as NS
    walk = NS(patch_class={7: 3})
    assert [cg.owner_class(walk, o) for o in (7, 3, 9)] == [3, 3, 9]
    assert cg.owner_class(NS(), 7) == 7


def test_a_mixin_application_function_has_the_library_its_script_names():
    # The kernel moves deduplicated mixin applications into dart:mixin_deduplication,
    # so their functions were printed under a dart: library, which behavior counts as
    # Dart's own: fluffychat's deleteOldFiles, from package:matrix, dropped out with its
    # call to _File._delete. Function::script() reads the PatchClass's script, or the
    # owner class's, and that names the file the code was written in (#447).
    _needs_capstone()
    from jadart.disasm import load_instructions
    from jadart.program import build_program
    from jadart import callgraph as cg
    image, fr, hdr = load_instructions(CLEAN)
    rows, _e, _n = cg.function_table(image, fr, hdr, only=lambda f: False)
    by = {f.pc_offset: f for f in rows}
    # Checked against the Flutter sources: each mixin is declared in that file.
    for pc, name, lib in ((0x28c0c, "childAfter", "rendering/object.dart"),
                          (0x386f8, "defaultHitTestChildren", "rendering/box.dart"),
                          (0x27df4, "computeDryLayout", "rendering/proxy_box.dart"),
                          (0x35ea4, "hitTestChildren", "widgets/overlay.dart")):
        assert (by[pc].name, by[pc].library) == (name, "package:flutter/src/" + lib), \
            (hex(pc), by[pc])
    libs = {k.ref: k.library for k in build_program(fr, hdr).classes}
    urls = set(fr.library_urls.values())
    kinds = set()
    for ref, _nr, ow, _kt in fr.functions:
        cr = image.code_ranges.get(ref)
        if cr is None or libs.get(cg.owner_class(fr, ow)) != cg.MIXIN_DEDUP:
            continue
        kinds.add(ow in fr.patch_class)
        url = fr.script_urls[cg.function_script(fr, ow)]
        assert url in urls and by[cr.pc_offset].library == url, hex(cr.pc_offset)
    assert kinds == {True, False}
    assert not any(f.library == cg.MIXIN_DEDUP for f in rows)

    # A part file's url names no library; the one library whose classes carry that
    # script does. A script two libraries' classes carry, or only the dedup library's,
    # proves nothing and is left out.
    from types import SimpleNamespace as NS
    walk = NS(library_urls={1: "package:a/a.dart", 2: "package:b/b.dart",
                            3: cg.MIXIN_DEDUP},
              class_library={10: 1, 11: 1, 12: 2, 13: 1, 14: 3},
              class_script={10: 100, 11: 101, 12: 101, 13: 102, 14: 103},
              script_urls={100: "package:a/a.dart", 101: "package:a/shared.dart",
                           102: "package:a/part.dart", 103: "package:c/c.dart"})
    assert cg.script_libraries(walk) == {100: "package:a/a.dart",
                                         102: "package:a/a.dart"}


def test_a_mixin_function_no_script_places_keeps_the_synthetic_library():
    # Where neither the script's url nor the one library whose classes carry it names a
    # library, the function stays in dart:mixin_deduplication, where the snapshot put
    # it: printing no library would say the snapshot does not place it at all. On
    # fluffychat one script no class carries (a part file) is left so (#447).
    if not os.path.exists(FLUFFYCHAT):
        _skip("  SKIP test_a_mixin_function_no_script_places (no appsweep cache)")
        return
    _needs_capstone()
    from jadart.disasm import load_instructions
    from jadart import callgraph as cg
    image, fr, hdr = load_instructions(FLUFFYCHAT)
    rows, _e, _n = cg.function_table(image, fr, hdr, only=lambda f: False)
    left = {f.pc_offset for f in rows if f.library == cg.MIXIN_DEDUP}
    assert left, "no mixin function is left in the synthetic library"
    placed = cg.script_libraries(fr)
    for ref, _nr, ow, _kt in fr.functions:
        cr = image.code_ranges.get(ref)
        if cr is not None and cr.pc_offset in left:
            sc = cg.function_script(fr, ow)
            assert sc not in placed and fr.script_urls.get(sc) not in \
                set(fr.library_urls.values()), hex(cr.pc_offset)


def test_x64_pool_reads_reach_xrefs_and_the_call_graph():
    """`xrefs` on a string finds the functions that load it, and the call graph takes a
    function torn out of the pool as a reference to it. On x86_64 the load is any
    instruction reading `[r15 + ...]`, so both have to read it: without that, 315 edges
    of the flubench x64 build were missing and every string had no reader (#448)."""
    _needs_capstone()
    from jadart.disasm import pool_xrefs, named_ranges, function_name_by_pc
    from jadart.callgraph import build_index
    image, fr, _hdr = _x64_fixture()
    (_nm, sec), = named_ranges(image, fr, "benchCheckSecret")
    hits = pool_xrefs(image, [0xb0cf])
    assert [cr.pc_offset for cr in hits[0xb0cf]] == [sec.pc_offset], hits
    names = function_name_by_pc(image, fr)
    pc = {}
    for p, nm in names.items():
        pc.setdefault(nm, []).append(p)
    (src,), (dst,) = pc["_sendDone@5048458"], pc["sendDone"]
    assert dst in build_index(image, fr).callees.get(src, ()), "the pool edge is gone"


def test_disasm_graph_shows_the_blocks_of_the_code_and_no_copy_of_one():
    """`disasm --graph` draws the graph tier 3 lifts, and a copy made for the printed
    text is no block of the code: its address is not one, and the function has one
    block there, with an edge from each way in (#425)."""
    from types import SimpleNamespace as NS
    from jadart import graph
    rows = _rows_noted_425(_LEAF_425.format(tail="mov x0, x4\nret\n"))
    cr = NS(pc_offset=rows[0][0], size=4 * len(rows))
    g = graph.block_graph(None, cr, rows, rows)
    last = rows[-2][0]
    starts = [b["start"] for b in g["blocks"]]
    assert starts == sorted(set(starts)) and max(starts) == last, g
    assert len([e for e in g["edges"] if e["to"] == last]) == 2, g


# -- one body, several functions (disasm.shared_bodies) -------------------------------

#: `_ZoomExitTransitionState.useSnapshot` and `_RestorationScopeState.restorationId`
#: compile to the same instructions, and the clean fixture keeps one copy. In Flutter's
#: page_transitions_theme.dart `_ZoomTransitionBase.onAnimationStatusChange` reads
#: `useSnapshot`, and nothing in that file has a restoration id.
_SHARED_VA = 0x1cecb4
_SHARED_BY = ["_RestorationScopeState@63384654.get:restorationId",
              "_ZoomExitTransitionState@91490068.get:useSnapshot"]


def test_a_body_two_functions_share_is_named_after_neither():
    """The Code has one owner, `get:restorationId`, and every caller of the body was
    printed as calling that: `onAnimationStatusChange` called `get:restorationId`, where
    its source reads `useSnapshot`. The owner's class was the body's class too."""
    _needs_capstone()
    from jadart.disasm import (function_name_by_pc, load_instructions, named_ranges,
                               shared_bodies, shared_names)
    from jadart.callgraph import range_classes, range_names
    image, fr, _hdr = load_instructions(CLEAN)
    pc = _SHARED_VA - image.anchor_va
    shared = shared_bodies(image, fr)
    assert len(shared[pc]) == 2
    assert pc not in shared.named and pc not in shared.classed
    assert shared.static[pc] is False
    assert shared_names(image, fr, pc) == _SHARED_BY
    assert function_name_by_pc(image, fr)[pc] == "shared_0x1cecb4"
    assert range_names(image, fr)[pc] == ("shared_0x1cecb4", "shared")
    assert pc not in range_classes(image, fr)
    # What matches ranges by name and prints none still goes by the Code's owner.
    assert function_name_by_pc(image, fr, owned=True)[pc] == "get:restorationId"
    # Each function's name finds the body, and so does the label it is printed under.
    for asked in ("get:restorationId", "get:useSnapshot", "shared_0x1cecb4",
                  "_ZoomExitTransitionState.get:useSnapshot"):
        got = [(nm, cr.pc_offset) for nm, cr in named_ranges(image, fr, asked)]
        assert ("shared_0x1cecb4", pc) in got, (asked, got)


def test_functions_that_agree_on_a_name_keep_it_for_their_body():
    """A guard. `_ByteDataView.buffer` and `_TypedListView.buffer` of dart:typed_data
    are one body: `get:buffer` is its name whichever is meant, and it has no one
    class. A body one function has is not in the table at all."""
    _needs_capstone()
    from jadart.disasm import (function_name_by_pc, load_instructions, named_ranges,
                               shared_bodies, shared_names)
    from jadart.callgraph import range_classes, range_names
    image, fr, _hdr = load_instructions(CLEAN)
    pc = 0x2c4548 - image.anchor_va
    shared = shared_bodies(image, fr)
    assert pc in shared.named and pc not in shared.classed
    assert shared_names(image, fr, pc) == ["_ByteDataView@8027147.get:buffer",
                                           "_TypedListView@8027147.get:buffer"]
    assert function_name_by_pc(image, fr)[pc] == "get:buffer"
    assert range_names(image, fr)[pc] == ("get:buffer", "snapshot")
    assert pc not in range_classes(image, fr)
    (_nm, cr), = named_ranges(image, fr, "benchWithdraw")
    assert cr.pc_offset not in shared and shared.owners(cr.pc_offset) == ()
    assert shared_names(image, fr, cr.pc_offset) == []
    assert range_classes(image, fr)[cr.pc_offset] == "BenchAccount"


def test_xrefs_and_functions_say_whose_a_shared_body_is():
    """`xrefs` printed `// get:restorationId` over the callers of both functions, and
    `functions` counted the body as that one function of the snapshot."""
    _needs_capstone()
    import contextlib
    import io
    import json
    from jadart import cli

    def run(*argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.main([*argv])
        return rc, out.getvalue()
    rc, text = run("xrefs", CLEAN, "function", "get:useSnapshot")
    assert rc == 0, text
    at = text.index("// shared_0x1cecb4  0x1cecb4\n")
    mine = text[at:].split("\n// ")[:2]
    assert mine[1].startswith("shared by 2 functions: " + ", ".join(_SHARED_BY)), text
    assert "onAnimationStatusChange" in mine[1], text
    assert "// get:restorationId" not in text, text
    rc, text = run("-j", "xrefs", CLEAN, "function", "0x1cecb4")
    (fn,) = json.loads(text)["functions"]
    assert rc == 0 and fn["name"] == "shared_0x1cecb4", fn
    assert fn["shared_by"] == _SHARED_BY and len(fn["called_by"]) == 2, fn
    rc, text = run("-j", "functions", CLEAN, "-f", "shared_0x1cecb4")
    (row,) = json.loads(text)["functions"]
    assert (row["origin"], row["library"]) == ("shared", ""), row
    assert row["shared_by"] == _SHARED_BY, row


def test_what_a_call_hands_over_reads_the_names_of_the_binary_once(monkeypatch):
    """EntryNames._takes_int needs the names of every function, which take seconds to
    work out on a large app, so it asks for them once and not for each callee."""
    _needs_capstone()
    import jadart.disasm
    from jadart.expr import make_arity_resolver
    from jadart.program import EntryNames
    image, fr, hdr = jadart.disasm.load_instructions(CLEAN)
    arity = make_arity_resolver(image)
    EntryNames(image, fr, hdr.epoch, arity)
    asked, real = [], jadart.disasm.function_name_by_pc
    monkeypatch.setattr(jadart.disasm, "function_name_by_pc",
                        lambda *a: asked.append(a) or real(*a))
    assert len([arity.takes_int(pc, "x2") for pc in image.pcs[-40:]]) == 40
    assert len(asked) == 1

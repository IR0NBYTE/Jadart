"""Who may call a method through the dispatch table.

`xrefs`, its graph, `functions`, `behavior`, `context` and the index of an export all say
it, and `selectors` and `lift` say what a call goes through. One place knows it
(callgraph.CallIndex, on dispatch.Placement). These tests hold the answers together."""
import json
import os

import pytest

from helpers import CLEAN, CLEAN_X64, OBF, ROOT, _fresh, _needs_capstone, _Served

DEFERRED = os.path.join(ROOT, "tests/fixtures/deferred/lib/arm64-v8a/libapp.so")
OBF_X64 = os.path.join(ROOT, "tests/fixtures/obf-x64/lib/x86_64/libapp.so")


@pytest.mark.parametrize("lib, calls, offsets", [
    (CLEAN, 3372, 349), (OBF, 3368, 349), (DEFERRED, 368, 49), (CLEAN_X64, 3533, 435),
    (OBF_X64, 3526, 435)], ids=["clean", "obf", "deferred", "clean-x64", "obf-x64"])
def test_lift_selectors_and_xrefs_agree_about_every_virtual_call(lib, calls, offsets):
    """`xrefs function` of a widget's `build` said 313 virtual calls, where `selectors`
    finds 1 and `lift` calls the 313 `length` and `[]=`. For each call of each fixture:
    the functions `selectors` lists at its offset are those whose `xrefs` have it, and no
    other function's have it. The name `lift` prints for it is one of theirs. A call that
    states the class it is made on lands on one function, which is the only one that
    has it."""
    _needs_capstone()
    from jadart.callgraph import build_index, callers_in
    from jadart.disasm import load_instructions
    from jadart.dispatch import _selector, landings, recover_selectors
    image, fr, hdr = load_instructions(lib)
    idx = build_index(image, fr)
    at_imm = {at: imm for sites in idx.sites.values() for at, imm in sites}
    assert len(at_imm) == idx.virtual_sites == calls
    imms = sorted(set(at_imm.values()))
    lifted = recover_selectors(image, fr, hdr)
    assert len(imms) == offsets and lifted.keys() & set(imms)
    there = {one.imm: {pc for sel in one.selectors for _ref, pc, _cids in sel}
             for one in landings(image, fr, hdr, imms)}
    assert there == {imm: set(idx.sel_targets.get(imm, ())) for imm in imms}
    for imm in imms:
        if imm in lifted and there[imm]:
            assert _selector(lifted[imm]) in map(_selector, idx.sel_names[imm]), imm
    # The functions of an obfuscated build that are not known have no list to compare.
    asked = [cr.pc_offset for cr in image.all_ranges if cr.pc_offset not in idx.unknown]
    asked += [pc for pc in idx.fixed.values() if pc in idx.unknown]
    listed: dict = {at: set() for at in at_imm}
    for pc, found in callers_in(image, fr, idx, asked).items():
        for one in found.virtual:
            for caller, ats in one.sites.items():
                assert {at_imm[at] for at in ats} == {one.imm}
                assert set(ats) <= {at for at, _imm in idx.sites[caller]}
                assert one.sure == (one.imm in idx.lone or ats[0] in idx.fixed)
                for at in ats:
                    listed[at].add(pc)
    for at, imm in at_imm.items():
        if at in idx.fixed:
            assert listed[at] == {idx.fixed[at]}, hex(at)
        else:
            assert listed[at] == there[imm], (hex(at), imm)


def test_lift_prints_a_virtual_call_by_what_xrefs_lists_it_under():
    """The same by the text of the commands, for functions that call through offsets with
    a name and with none: each `sel_0x..` a body prints is an offset the function has a
    call at, and the `xrefs` of that selector have the function."""
    _needs_capstone()
    from jadart.disasm import load_instructions, va_of
    from jadart.dispatch import recover_selectors, spelled, spelled_in
    served = _Served(CLEAN)
    try:
        image, fr, hdr = load_instructions(served.src)
        from jadart.callgraph import build_index
        idx, lifted = build_index(image, fr), recover_selectors(image, fr, hdr)
        seen = set()
        for pc, sites in sorted(idx.sites.items())[::60]:
            at = hex(va_of(image, pc))
            text = served.ask(["lift", CLEAN, at])[1]
            plain = {imm for at, imm in sites
                     if imm not in lifted and at not in idx.fixed}
            assert set(spelled_in(text)) == plain, at
            for imm in sorted(plain - seen)[:2]:
                seen.add(imm)
                doc = json.loads(served.ask(["-j", "xrefs", CLEAN, "function",
                                             spelled(imm)])[1])
                (mine,) = [c for c in doc["called_by"] if c["pc_offset"] == pc]
                assert mine["sites"] == [va_of(image, a) for a, i in sites if i == imm]
        assert len(seen) > 5
    finally:
        served.close()


#: The address of a method: what there is to say of its callers. `own` and `shared` are
#: calls at an offset of its name alone and of more names, `sure` those that land there
#: and nowhere else, `twin` more that may, and `unknown` that the snapshot does not say.
_KINDS = {
    CLEAN: {"0x1ee3e4": "own",                  # _FluBenchPageState.build
            "0x1a943c": "shared",               # clearSemantics
            "0x291ef0": "own shared",           # putIfAbsent
            "0x2c38b4": "sure shared twin",     # length, of a list of a stated class
            "0x1904cc": "own twin",             # describeSemanticsConfiguration
            "0x214c5c": "",                     # runtimeType: no call finds it
            "0x1ee830": ""},                    # benchRunAll: in no cell of the table
    OBF: {"0xd66f0": "unknown", "0x1e2c34": "sure unknown", "0x2649d8": "own"},
    CLEAN_X64: {"0x1db880": "own", "0x1eb9ac": "shared", "0x281d74": "sure own twin"},
}


@pytest.mark.parametrize("lib", list(_KINDS), ids=["clean", "obf", "clean-x64"])
def test_every_command_names_the_same_virtual_callers(lib):
    """`xrefs` of a method, the graph around it, `functions`, `behavior`, `context` and
    the index of an export, for a method of each kind. The first four went by the most
    common name at an offset, and the last two by another rule."""
    _needs_capstone()
    from jadart import context, treeindex
    from jadart.callgraph import call_sites, callers_of
    from jadart.disasm import load_instructions, va_of
    served = _Served(lib)
    try:
        image, fr, hdr = load_instructions(served.src)
        ranges = {cr.pc_offset: cr for cr in image.all_ranges}

        def ask(*argv):
            rc, out, err = served.ask(["-j", *argv])
            assert (rc, err) == (0, ""), argv
            return json.loads(out)
        for at, kind in _KINDS[lib].items():
            pc = int(at, 16) - image.anchor_va
            (fn,) = ask("xrefs", lib, "function", at)["functions"]
            callers = {c["va"]: c for c in fn["may_be_called_by"]}
            own = {va for va, c in callers.items() if not c["shared"]}
            sels = fn["selectors"]
            sure = [s for s in sels if s["lands_here"]]
            assert sum(s["call_sites"] for s in sels) == sum(
                len(c["sites"]) for c in callers.values())
            assert kind.split() == [word for word, so in (
                ("sure", sure), ("own", any(not s["shared"] for s in sels
                                            if not s["lands_here"])),
                ("shared", any(s["shared"] for s in sels)),
                ("twin", "not_known" not in fn and not fn["virtual_callers_complete"]),
                ("unknown", "not_known" in fn)) if so], (at, sels)
            # the graph
            g = ask("xrefs", lib, "function", at, "--graph", "--direction", "callers",
                    "-n", "0")
            assert {(e["from"], e["kind"]) for e in g["edges"]
                    if e["kind"] in ("virtual", "shared")} == {
                (va, "shared" if c["shared"] else "virtual")
                for va, c in callers.items()}, (at, kind)
            assert any("is not known" in n for n in g["notes"]) == ("not_known" in fn)
            # functions: the JSON, the column and the filter
            rows = {r["pc_offset"]: r for r in ask("functions", lib, "-n", "0")[
                "functions"]}
            some = {r["pc_offset"] for r in ask("functions", lib, "--virtual", "-n", "0")[
                "functions"]}
            row = rows[pc]
            assert (pc in some) == (kind != "") and len(some) < len(rows), (at, kind)
            assert row["virtual_callers"] == (None if kind == "unknown" else len(own))
            assert row["virtual_callers_shared"] == len(callers) - len(own)
            assert row["virtual_callers_complete"] == fn["virtual_callers_complete"]
            assert row["overloads"] == fn["overloads"], (at, kind)
            more = len(callers) > len(own) or not fn["virtual_callers_complete"]
            vin = "?" if kind == "unknown" else f"{len(own)}{'+' if more else ''}"
            text = served.ask(["functions", lib, "-f", row["label"], "-n", "0"])[1]
            (line,) = [ln for ln in text.splitlines() if ln.startswith(at + " ")]
            assert line.split()[4] == (vin if vin != "0" else "-"), line
            # context
            doc = ask("context", lib, at, "--budget", "0")
            assert doc["counts"]["virtual_callers"] == len(sels), (at, kind)
            assert [(v["spelled"], v["names"], v["count"]) for v in doc[
                "virtual_callers"]] == [
                (s["selector"], len(s["names"]) if s["shared"] else 1, s["called_from"])
                for s in sels][:context.MOST["virtual_callers"]], (at, kind)
            assert {c["va"] for v in doc["virtual_callers"] for c in v["callers"]} <= set(
                callers)
            # the index of an export
            (one,) = treeindex.gather(image, fr, hdr, [
                ("sources/a.dart", 1, 1, None, "f", ranges[pc], "", [], 0)])
            assert one["virtual_callers"] == vin, (at, kind)
            # behavior names the calls that land there and nowhere else
            found = callers_of(image, fr, [pc])[0][pc]
            lands = [(c, a) for t in found.virtual if t.sure
                     for c, ats in t.sites.items() for a in ats]
            assert call_sites(image, fr, {pc})[pc]["virtual"] == lands
            assert len(lands) == sum(s["call_sites"] for s in sure)
            # and the notes say the same of what is open
            for note in found.unsaid():
                assert note in doc["notes"] and note in served.ask(
                    ["xrefs", lib, "function", at])[1], (at, note)
    finally:
        served.close()


def test_xrefs_of_a_method_says_what_each_offset_means():
    """One heading for each offset: what the calls there are for certain, of this name,
    or of this name or another. The JSON has the same in fields."""
    _needs_capstone()
    text = _fresh(["xrefs", CLEAN, "function", "_FluBenchPageState.build"])[1]
    assert text == (
        "// build  0x1ee3e4\n"
        "  1 virtual call in 1 function  (sel_0x4778: one of 48 implementations of build "
        "the snapshot has there)\n"
        "    0x280d70       88 bytes  StatefulElement.build\n")
    doc = json.loads(_fresh(["-j", "xrefs", CLEAN, "function",
                             "_FluBenchPageState.build"])[1])
    assert (doc["call_sites"], doc["virtual_call_sites"], doc["shared_call_sites"]) == (
        0, 1, 0)
    assert doc["functions"][0]["selectors"] == [{
        "selector": "sel_0x4778", "selector_offset": 0x4778 + 4096,
        "call_site_imm": 0x4778, "names": ["build"], "shared": False,
        "implementations": 48, "lands_here": False, "call_sites": 1, "called_from": 1}]
    text = _fresh(["xrefs", CLEAN, "function", "0x2c38b4"])[1].splitlines()
    heads = [ln for ln in text if ln.startswith("  ") and ln[2] != " "]
    assert heads == [
        "  1 virtual call in 1 function  (sel_m0xe6c: every one of them lands here)",
        "  141 virtual calls in 107 functions  (sel_m0xe6c: an offset 2 names share, so "
        "they may be calls of another: get:length (19 functions), perform (3 functions))"]
    assert sum(int(ln.split()[-2]) if ln.endswith(" calls") else 1
               for ln in text[text.index(heads[1]) + 1:-1]) == 141
    assert text[-1] == ("// more virtual calls may land here: a function with the same "
                        "code may have lost its name")
    # What a static function is called by is known: nothing through the table.
    text = _fresh(["xrefs", CLEAN, "function", "benchRunAll"])[1]
    assert "virtual" not in text and "1 direct call site\n" in text

"""The `diff` command."""
import json
import re
import struct
import sys

from helpers import CLEAN, OBF, _needs_capstone


_D_RET, _D_NOP = 0xD65F03C0, 0xD503201F


def _d_mov(imm, rd=0):
    return 0xD2800000 | imm << 5 | rd                    # mov xRD, #imm


def _d_leaf(k, n=8, op=0x91000000):
    """A function that is nothing but its own words: `mov x0, #k`, n adds, `ret`."""
    return [_d_mov(k)] + [op | j << 10 for j in range(1, n + 1)] + [_D_RET]


def _d_load(idx, rt=0):
    return 0xF9400360 | ((0x10 + idx * 8) >> 3) << 10 | rt   # ldr xRT, [x27, #slot]


def _d_build(funcs, pool=(), strings=None, lib="package:app/main.dart", codes=()):
    """One build for `jadart diff`, laid out in the order given. `funcs` is
    [(name or None, words)]; a word may be ("bl", k) or ("b", k), a call of or a jump
    to function k. The named ones are top-level functions of one library. `codes` is
    [(Code ref, owner ref, k)], a Code object for function k."""
    from jadart.disasm import InstrImage, CodeRange
    from jadart.fillwalk import FillResult
    at, pc = [], 0
    for _name, words in funcs:
        at.append(pc)
        pc += 4 * len(words)
    text, ranges, code_ranges, functions = b"", [], {}, []
    strs = {10: "::", **(strings or {})}
    for k, (name, words) in enumerate(funcs):
        here = at[k]
        code = b""
        for i, w in enumerate(words):
            if isinstance(w, tuple):
                w = ((0x94000000 if w[0] == "bl" else 0x14000000)
                     | ((at[w[1]] - here - 4 * i) >> 2) & 0x3FFFFFF)
            code += struct.pack("<I", w)
        cr = CodeRange(pc_offset=here, size=len(code), owner_ref=1000 + k)
        ranges.append(cr)
        text += code
        if name is not None:
            strs[2000 + k] = name
            functions.append((1000 + k, 2000 + k, 5, 0))
            code_ranges[1000 + k] = cr
    image = InstrImage(text=text, pcs=list(at), first_code=0, code_ranges=code_ranges,
                       all_ranges=ranges, symbol_names={})
    image.arch = type("Arch", (), {"name": "arm64", "compressed": True, "word_size": 8,
                                   "instance_header_words": 2})()
    image.anchor_va = 0x10000
    fr = FillResult(strings=strs, functions=functions, fields=[],
                    classes=[(5, 10, 77, 0)], types={}, codes=list(codes),
                    pool=list(pool), end_pos=0, class_library={5: 6},
                    library_urls={6: lib},
                    func_code_index={1000 + k: k + 1 for k in range(len(funcs))})
    return image, fr, None


def _d_with(build, strings=(), classes=(), owners=(), fields=(), data=(), arrays=(),
            libs=(), types=(), instances=(), statics=(), order=()):
    """The crafted build with more in its snapshot: `classes` [(ref, name ref, class
    id, superclass Type ref or 0)] of its library, `owners` {function k: class ref},
    `fields` [(ref, name ref, class ref)], `data` {function k: the ref its Function
    holds as data}, `arrays` {ref: [refs]}, `libs` {ref: url}, `types` {Type ref:
    class id}, `instances` {ref: (class id, bitmap, [refs])}, `statics` {Field ref:
    its index in the static field table} and `order` {class ref: [its Field refs]}."""
    _image, fr, _hdr = build
    fr.strings.update(strings)
    fr.types.update(types)
    fr.instances.update(instances)
    for ref, name, cid, sup in classes:
        fr.classes.append((ref, name, cid, sup))
        fr.class_library[ref] = 6
    owners = dict(owners)
    fr.functions[:] = [(f, name, owners.get(f - 1000, owner), kind)
                       for f, name, owner, kind in fr.functions]
    fr.fields.extend(fields)
    fr.func_data.update({1000 + k: ref for k, ref in dict(data).items()})
    fr.arrays = {**(fr.arrays or {}), **dict(arrays)}
    fr.library_urls.update(libs)
    for n, (ref, index) in enumerate(dict(statics).items()):
        fr.smi_values[9000 + n] = index
        fr.field_meta[ref] = (2, 9000 + n)      # the StaticBit, then the index
    for n, (cls, refs) in enumerate(dict(order).items()):
        fr.class_fields[cls] = 9100 + n
        fr.arrays[9100 + n] = list(refs)
    return build


def _d_compare(monkeypatch, tmp_path, old, new):
    """diff.compare over two crafted builds, and the two paths `jadart diff` takes."""
    from jadart import diff, disasm
    paths = []
    for name in ("old.so", "new.so"):
        path = tmp_path / name
        path.write_bytes(name.encode())
        paths.append(str(path))
    builds = {b"old.so": old, b"new.so": new}
    monkeypatch.setattr(disasm, "load_instructions", lambda src: builds[src.data])
    return diff.compare(*paths), paths


def _d_cli(*argv):
    import contextlib
    import io
    from jadart import cli
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(["diff", *argv])
    return rc, out.getvalue(), err.getvalue()


def test_diff_reports_one_changed_instruction_and_nothing_else(monkeypatch, tmp_path):
    """One instruction of one function differs between two builds. That function is
    `changed` with the reason `code`, every other one is `unchanged`, and nothing is
    `undecided`: in text, in -j, and on the fixture with one word of one function
    flipped (#445)."""
    from jadart import diff
    other = _d_leaf(2)
    other[4] = 0xD1000000 | 4 << 10                     # a sub where an add was
    old = _d_build([("alpha", _d_leaf(1)), ("beta", _d_leaf(2)), ("gamma", _d_leaf(3))])
    new = _d_build([("alpha", _d_leaf(1)), ("beta", other), ("gamma", _d_leaf(3))])
    d, paths = _d_compare(monkeypatch, tmp_path, old, new)
    assert d.changed == [(1, 1, ("code",), -1)]
    assert (d.unchanged, d.undecided, d.removed, d.added) == ([0, 2], [], [], [])
    c = d.counts()
    assert c["matched_by"]["name"] == 3 and c["changed_by"]["code"] == 1
    rc, out, _err = _d_cli(*paths)
    assert rc == 0 and ("// matched 3  unchanged 2  changed 1  undecided 0  removed 0  "
                        "added 0") in out, out
    assert "// changed in code 1, call 0, pool 0, static 0" in out
    row = [ln for ln in out.splitlines() if ln.endswith("beta")]
    assert len(row) == 1 and row[0].split()[:2] == ["0x10028", "0x10028"], out
    doc = json.loads(_d_cli(*paths, "-j")[1])
    assert doc["ok"] and doc["summary"] == c
    assert [(r["reasons"], r["matched_by"], r["old"]["name"], r["new"]["va"])
            for r in doc["changed"]] == [(["code"], "name", "beta", 0x10028)]
    assert doc["undecided"] == doc["removed"] == doc["added"] == []
    # A number in an instruction is part of the instruction.
    new = _d_build([("alpha", _d_leaf(1)), ("beta", _d_leaf(9)), ("gamma", _d_leaf(3))])
    d, _paths = _d_compare(monkeypatch, tmp_path, old, new)
    assert d.changed == [(1, 1, ("code",), -1)] and d.unchanged == [0, 2]
    # The same instructions loading another string: `pool`, at the word that loads it.
    loads = [("alpha", _d_leaf(1)), ("beta", _d_leaf(2) + [_d_load(0), _D_RET])]
    old = _d_build(loads, pool=[("ref", 30)], strings={30: "yes"})
    new = _d_build(loads, pool=[("ref", 30)], strings={30: "no"})
    d, _paths = _d_compare(monkeypatch, tmp_path, old, new)
    assert d.changed == [(1, 1, ("pool",), 10)] and d.unchanged == [0]
    # With no name to go by, a function with another instruction in it is nothing's
    # partner: one is gone and one has come, and neither is called changed.
    old = _d_build([(None, _d_leaf(1)), (None, _d_leaf(2))], lib="ab")
    new = _d_build([(None, _d_leaf(1)), (None, _d_leaf(9))], lib="ab")
    d, _paths = _d_compare(monkeypatch, tmp_path, old, new)
    assert (d.changed, d.undecided, d.removed, d.added) == ([], [], [1], [1])
    # The fixture, with another immediate in one instruction of one function.
    monkeypatch.undo()
    src = diff.Side(CLEAN)
    i = next(k for k, pc in enumerate(src.starts) if src.raw.get(pc) == "benchRunAll")
    data = bytearray(open(CLEAN, "rb").read())
    base = src.image.anchor_file_offset
    words = struct.unpack_from(f"<{(src.ends[i] - src.starts[i]) // 4}I",
                               src.image.text, src.starts[i])
    at = src.starts[i] + 4 * next(
        k for k, w in enumerate(words)       # add or sub, off neither x26 nor x27
        if (w & 0x1F000000) == 0x11000000 and (w >> 5) & 31 not in (26, 27))
    assert data[base + at:base + at + 4] == bytes(src.image.text[at:at + 4])
    struct.pack_into("<I", data, base + at,
                     struct.unpack_from("<I", data, base + at)[0] ^ 1 << 10)
    path = tmp_path / "patched.so"
    path.write_bytes(data)
    d = diff.compare(CLEAN, str(path))
    assert not d.identical and d.changed == [(i, i, ("code",), -1)]
    assert len(d.unchanged) == d.old.n - 1 and d.undecided == []
    assert (d.removed, d.added, d.groups) == ([], [], [])


def test_diff_of_a_build_with_itself_changes_nothing_and_guesses_nothing():
    """A build against itself: every function is itself and unchanged, none changed,
    none undecided, none left over. Two files with the same bytes are not matched at
    all; with the matching run anyway it comes to the same answer, for the build that
    kept its names and for the obfuscated one, where no name helps (#445)."""
    from jadart import diff
    for path in (CLEAN, OBF):
        d = diff.compare(path, path)
        c = d.counts()
        assert d.identical and c["matched_by"]["identical"] == d.old.n == c["unchanged"]
        d = diff.compare(path, path, shortcut=False)
        c = d.counts()
        assert not d.identical and c["matched"] == c["unchanged"] == d.old.n, c
        assert (d.changed, d.undecided, d.removed, d.added, d.groups) == (
            [], [], [], [], []), c
        assert all(d.pair_old[i] == i for i in range(d.old.n))
        assert c["matched_by"]["identical"] == 0 and not d.proof_spent
        assert d.old.static_offset == 0x78
        assert d.sets()["strings"] == ([], [])
    assert d.old.obfuscated and c["matched_by"]["name"] < c["matched_by"]["shape"]
    rc, out, err = _d_cli(OBF, OBF)
    assert rc == 0 and "the two snapshots are the same bytes" in err
    assert "unchanged 8188  changed 0  undecided 0  removed 0  added 0" in out


def test_diff_reports_nothing_when_functions_only_moved(monkeypatch, tmp_path):
    """Two builds of one source with another link order and another pool order: every
    function is somewhere else, every call and every pool load is encoded differently,
    and nothing changed. With names and without."""
    def build(order, pool, named):
        # caller: loads "left", calls a, loads "right", calls b, branches back in itself.
        a, b = order.index("a") + 1, order.index("b") + 1
        caller = ([_d_load(pool.index("left")), ("bl", a),
                   _d_load(pool.index("right"), 1), ("bl", b)] + [_D_NOP] * 6
                  + [0x17FFFFFE, _D_RET])                  # b .-8, inside the range
        bodies = {"a": _d_leaf(1) + [_d_load(pool.index("right"))],
                  "b": _d_leaf(2) + [_d_load(pool.index("left"))]}
        funcs = [("main" if named else None, caller)]
        funcs += [(nm if named else None, bodies[nm]) for nm in order]
        refs = {"left": 30, "right": 31}
        return _d_build(funcs, pool=[("ref", refs[p]) if p in refs else ("imm", 7)
                                     for p in pool],
                        strings={30: "left", 31: "right"},
                        lib="package:app/main.dart" if named else "ab")
    for named in (True, False):
        old = build(["a", "b"], ["left", "right", "pad"], named)
        new = build(["b", "a"], ["pad", "right", "left"], named)
        assert old[0].text != new[0].text
        d, paths = _d_compare(monkeypatch, tmp_path, old, new)
        c = d.counts()
        assert (d.unchanged, d.changed, d.undecided) == ([0, 1, 2], [], []), c
        assert list(d.pair_old) == [0, 2, 1] and not (d.removed or d.added)
        assert c["matched_by"]["name" if named else "shape"] == 3, c
    # And it is the content of a slot that is compared: the same loads of a pool that
    # holds another string are a change.
    old = build(["a", "b"], ["left", "right", "pad"], True)
    new = list(build(["a", "b"], ["left", "right", "pad"], True))
    new[1].strings[31] = "wrong"
    d, _paths = _d_compare(monkeypatch, tmp_path, old, tuple(new))
    assert sorted(d.old.label(i) for i, _j, _w, _k in d.changed) == ["a", "main"]
    assert {w for _i, _j, w, _k in d.changed} == {("pool",)} and d.unchanged == [2]


def test_diff_does_not_prove_a_caller_by_the_pair_its_own_call_made(monkeypatch,
                                                                    tmp_path):
    """The review's case (#445). A caller whose call moved to a look-alike of what it
    called has the same words, and the call site pairs the old callee with the new
    one. That pair is not what proves the caller: the two callees call two functions,
    so the pair is undecided and the caller with it. Nothing is called changed either,
    since a function nothing pins may as well be another function."""
    from jadart import diff

    def build(callee):
        return _d_build([(None, [_D_NOP] * 8 + [("bl", callee), _D_RET]),
                         (None, [_d_mov(5), ("bl", 3), _D_RET]),
                         (None, [_d_mov(5), ("bl", 4), _D_RET]),
                         (None, _d_leaf(1)), (None, _d_leaf(2))], lib="ab")
    d, paths = _d_compare(monkeypatch, tmp_path, build(1), build(2))
    assert list(d.pair_old) == [0, 2, -1, 3, 4]
    assert [diff.BY.get(how) for how in d.by] == ["shape", "callsite", None, "shape",
                                                  "shape"]
    assert d.unchanged == [3, 4] and d.changed == []
    assert d.undecided == [(0, 0, ("call",), -1), (1, 2, ("call",), 1)]
    assert d.groups == [([2], [1])] and not (d.removed or d.added)
    rc, out, _err = _d_cli(*paths)
    assert rc == 0 and "unchanged 2  changed 0  undecided 2  removed 0  added 0" in out
    assert "// undecided in call 2, pool 0, static 0" in out
    doc = json.loads(_d_cli(*paths, "-j", "--only", "undecided")[1])
    assert [(r["reasons"], r["matched_by"]) for r in doc["undecided"]] == [
        (["call"], "shape"), (["call"], "callsite")]
    assert doc["changed"] == [] and doc["summary"]["undecided"] == 2
    # The same call in both builds: the callee is the one the site says, it is shown
    # unchanged, and so is the caller. The look-alike nothing calls stays unpaired.
    d, _paths = _d_compare(monkeypatch, tmp_path, build(1), build(1))
    assert d.unchanged == [0, 1, 3, 4] and d.undecided == [] and d.changed == []
    assert d.groups == [([2], [2])]


def test_diff_reads_where_a_cleared_word_sits(monkeypatch, tmp_path):
    """`b .` is the word a branch out of a function is cleared to, and `bl .` the one
    a call is. A function that loops where the other jumps away, and calls where the
    other loops, has the same words once those are cleared and the same list of what
    was cleared. Where each one sits tells them apart (#445)."""
    old = _d_build([("f", [_D_NOP] * 3 + [0x14000000, _D_NOP, ("bl", 1)]
                     + [_D_NOP] * 3 + [_D_RET]), ("t", _d_leaf(1))])
    new = _d_build([("f", [_D_NOP] * 3 + [("b", 1), _D_NOP, 0x94000000]
                     + [_D_NOP] * 3 + [_D_RET]), ("t", _d_leaf(1))])
    d, _paths = _d_compare(monkeypatch, tmp_path, old, new)
    assert d.changed == [(0, 0, ("code",), -1)] and d.unchanged == [1]
    assert d.undecided == []


def test_diff_says_undecided_where_nothing_shows_either_way(monkeypatch, tmp_path):
    """A pool slot holding an object of a kind that is not read is neither the same
    nor another: the function that loads it is `undecided`, never `unchanged` and
    never `changed`. So is every function left when the bound on comparing pool
    objects is reached, and the output says that it was (#445)."""
    from jadart import diff
    funcs = [("f", _d_leaf(1) + [_d_load(0), _D_RET]), ("g", _d_leaf(2))]
    old = _d_build(funcs, pool=[("ref", 900)])
    d, _paths = _d_compare(monkeypatch, tmp_path, old, old)
    assert d.undecided == [(0, 0, ("pool",), 10)]
    assert d.unchanged == [1] and d.changed == [] and not d.proof_spent
    old = _d_build(funcs, pool=[("ref", 30)], strings={30: "text"})
    d, paths = _d_compare(monkeypatch, tmp_path, old, old)
    assert d.unchanged == [0, 1] and d.undecided == []
    monkeypatch.setattr(diff, "_PROOF_TOTAL", 0)
    d, paths = _d_compare(monkeypatch, tmp_path, old, old)
    assert d.undecided == [(0, 0, ("pool",), 10)] and d.unchanged == [1]
    assert d.proof_spent
    rc, _out, err = _d_cli(*paths)
    assert rc == 0 and "the bound on comparing pool objects (0 of them)" in err
    doc = json.loads(_d_cli(*paths, "-j")[1])
    assert any("bound on comparing pool objects" in n for n in doc["notes"])


def test_diff_compares_a_code_object_by_the_range_it_is(monkeypatch, tmp_path):
    """A pool slot can hold a Code, which is how a build that kept its Code objects
    names a stub. It is the same where the two ranges are a pair and another where
    they are pinned to two functions; a 26 MB app has 7054 functions that load one
    and were undecided against themselves before this (#445)."""
    funcs = [("f", _d_leaf(1) + [_d_load(0), _D_RET]), ("t", _d_leaf(2)),
             ("u", _d_leaf(3))]
    codes = [(7001, 1, 1), (7002, 1, 2)]
    old = _d_build(funcs, pool=[("ref", 7001), ("imm", 3)], codes=codes)
    new = _d_build(funcs, pool=[("ref", 7001), ("imm", 3)], codes=codes)
    d, _paths = _d_compare(monkeypatch, tmp_path, old, new)
    assert d.unchanged == [0, 1, 2] and d.undecided == [] and d.changed == []
    new = _d_build(funcs, pool=[("ref", 7002), ("imm", 3)], codes=codes)
    d, _paths = _d_compare(monkeypatch, tmp_path, old, new)
    assert d.changed == [(0, 0, ("pool",), 10)] and d.unchanged == [1, 2]


def test_diff_prints_hostile_names_escaped_and_cut(monkeypatch, tmp_path):
    """Every name in the output is out of one of two binaries nobody vouches for."""
    from jadart.fill import NAME_CUT
    evil = "run\x1b[31m\nrm -rf‮\x07"
    long = "L" * 50_000
    old = _d_build([(evil, _d_leaf(1)), (long, _d_leaf(2)), ("gone" + evil, _d_leaf(3))],
                   pool=[("ref", 30)], strings={30: "s\x1b]0;x\x07" + "q" * 9000})
    new = _d_build([(evil, _d_leaf(7)), (long, _d_leaf(8)), ("came" + evil, _d_leaf(4))],
                   pool=[("ref", 30)], strings={30: "t\x1b[2J "})
    _d, paths = _d_compare(monkeypatch, tmp_path, old, new)
    rc, out, err = _d_cli(*paths)
    assert rc == 0
    for text in (out, err):
        assert not re.search(r"[\x00-\x09\x0b-\x1f\x7f‮ ]", text), text[:400]
    assert "\\u001b" in out and "\\u202e" in out
    assert max(len(ln) for ln in out.splitlines()) < 2 * NAME_CUT + 200
    assert len(out) < 6000, len(out)
    rc, out, _err = _d_cli(*paths, "-j")
    doc = json.loads(out)
    assert rc == 0 and len(out) < 8000
    names = [r["old"]["name"] for r in doc["changed"]] + [doc["removed"][0]["name"],
                                                         doc["added"][0]["name"]]
    assert len(names) == 4 and all(len(n) <= NAME_CUT + 20 for n in names), names
    assert not re.search(r"[\x00-\x1f\x7f‮]", "".join(names))
    assert all(len(s) < 120 for s in doc["strings"]["removed_names"])


def _d_lines(fn):
    """How many lines of diff.py run inside fn(): work counted, not timed."""
    from jadart import diff
    seen = [0]

    def line(_frame, event, _arg):
        seen[0] += event == "line"
        return line

    def call(frame, _event, _arg):
        return line if frame.f_code.co_filename == diff.__file__ else None
    sys.settrace(call)
    try:
        fn()
    finally:
        sys.settrace(None)
    return seen[0]


def test_diff_is_linear_in_what_a_crafted_pair_gives_it(monkeypatch, tmp_path):
    """Four pairs made to cost the most: every function the same few instructions, one
    function that is the whole image, two builds with nothing in common, and every
    function a stub with the same code made for another object. Each at a size and at
    twice it, by lines run: twice the input is twice the work (#445)."""
    from jadart import diff, disasm

    def tiny(n, _side):
        return _d_build([(None, [_d_mov(1), _D_RET])] * n, lib="ab")

    def giant(n, _side):
        body = []
        for k in range(n):
            body += [_d_load(k % 3), 0xF9403F40, 0xF9400000 | 5 << 10, 0x14000001]
        return _d_build([(None, body + [_D_RET]), (None, _d_leaf(1))],
                        pool=[("imm", 1), ("ref", 30), ("ref", 31)],
                        strings={30: "a", 31: "b"}, lib="ab")

    def strangers(n, side):
        callee = [(None, _d_leaf(k + 7 * side, op=0x91000000 if side else 0xD1000000))
                  for k in range(n)]
        calls = [(None, [_D_NOP] * 8 + [("bl", k), _D_RET]) for k in range(n)]
        return _d_build(callee + calls, lib="ab")

    def stubs(n, _side):
        return _d_build([(None, [_d_mov(1), _D_RET])] * n, lib="ab",
                        codes=[(7000 + k, 20000 + k, k) for k in range(n)])
    for make, small in ((tiny, 1500), (giant, 3000), (strangers, 600), (stubs, 400)):
        cost = []
        for n in (small, 2 * small):
            pair = [make(n, 0), make(n, 1)]
            monkeypatch.setattr(disasm, "load_instructions", lambda src: pair.pop(0))
            path = tmp_path / "x.so"
            path.write_bytes(b"x")
            got = []
            cost.append(_d_lines(lambda: got.append(
                diff.compare(str(path), str(path), shortcut=False))))
            c = got[0].counts()
            if make is strangers:
                # The callers are one code on both sides, which pairs nothing.
                assert c["matched"] == 0 and c["removed"] == c["added"] == n, c
                assert c["lookalike"] == {"groups": 1, "old": n, "new": n}, c
            else:
                assert c["changed"] == c["removed"] == c["added"] == 0, c
        assert cost[1] < 2.3 * cost[0], (make.__name__, cost)


def test_diff_lists_are_bounded_and_say_what_is_left(monkeypatch, tmp_path):
    """Each list stops at -n and says how many rows it left out, as `functions` does;
    -n 0 lists all, -f and --only narrow, and the summary counts everything either way."""
    old = _d_build([(f"f{k}", _d_leaf(k)) for k in range(120)]
                   + [(f"old{k}", _d_leaf(200 + k)) for k in range(70)])
    new = _d_build([(f"f{k}", _d_leaf(k + 300)) for k in range(120)]
                   + [(f"new{k}", _d_leaf(500 + k)) for k in range(80)])
    _d, paths = _d_compare(monkeypatch, tmp_path, old, new)
    rc, out, _err = _d_cli(*paths)
    assert rc == 0 and ("// matched 120  unchanged 0  changed 120  undecided 0  "
                        "removed 70  added 80") in out
    assert [ln for ln in out.splitlines() if ln.startswith("...")] == [
        "... 70 more (raise with -n, or -n 0 for all)",
        "... 20 more (raise with -n, or -n 0 for all)",
        "... 30 more (raise with -n, or -n 0 for all)"]
    assert len(out.splitlines()) < 3 * 50 + 20
    doc = json.loads(_d_cli(*paths, "-j", "-n", "7")[1])
    assert [len(doc[k]) for k in ("changed", "removed", "added")] == [7, 7, 7]
    assert doc["listed"] == {"changed": 120, "undecided": 0, "removed": 70,
                             "added": 80, "lookalike": 0}
    assert doc["summary"]["changed"] == 120
    doc = json.loads(_d_cli(*paths, "-j", "-n", "0", "--only", "added", "-f", "NEW7")[1])
    assert [r["name"] for r in doc["added"]] == ["new7"] + [f"new7{k}" for k in range(10)]
    assert doc["changed"] == [] and doc["removed"] == [] and doc["summary"]["added"] == 80
    rc, out, _err = _d_cli(*paths, "--only", "unchanged")
    assert rc == 0 and "unchanged 0  changed 120" in out
    assert not [ln for ln in out.splitlines() if not ln.startswith("//")], out


def test_diff_app_lists_only_what_is_declared_outside_dart_and_flutter(monkeypatch,
                                                                       tmp_path):
    """Between two releases of an app a new Flutter changes thousands of functions of
    dart:core and package:flutter, and the lists open with them. `--app` keeps a
    function declared in any other library, the rule of `libraries -a`, and its first
    line says how many each list leaves out. The summary still counts everything."""
    def build(shift, mine, core):
        b = _d_build([(f"app{k}", _d_leaf(k + shift)) for k in range(3)]
                     + [(f"core{k}", _d_leaf(40 + k + shift)) for k in range(5)]
                     + [(f"ui{k}", _d_leaf(60 + k + shift)) for k in range(2)]
                     + [(mine, _d_leaf(80 + shift)), (core, _d_leaf(90 + shift)),
                        (None, _d_leaf(100 + shift))])
        b = _d_with(b, strings={20: "Core", 21: "Ui"},
                    classes=[(7, 20, 78, 0), (8, 21, 79, 0)],
                    owners={**{k: 7 for k in (3, 4, 5, 6, 7, 11)}, 8: 8, 9: 8})
        fr = b[1]
        fr.class_library.update({7: 60, 8: 61})
        fr.library_urls.update({60: "dart:core", 61: "package:flutter/widgets.dart"})
        return b
    _d, paths = _d_compare(monkeypatch, tmp_path, build(0, "gone", "coreGone"),
                           build(300, "came", "coreCame"))
    rc, out, _err = _d_cli(*paths)
    assert rc == 0 and "--app" not in out
    assert "changed 10" in out and "Core.core0" in out and "Ui.ui1" in out, out
    rc, out, _err = _d_cli(*paths, "--app")
    lines = out.splitlines()
    assert rc == 0 and lines[0] == (
        "// --app lists a function declared outside dart: and package:flutter, and "
        "leaves out 7 of 10 changed, 0 of 0 undecided, 2 of 3 removed, 2 of 3 added, "
        "0 of 0 lookalike. The counts below are of every function"), lines[0]
    assert "// matched 10  unchanged 0  changed 10  " in out, out
    assert "changed 3" in lines and "removed 1" in lines and "added 1" in lines, out
    rows = [ln.split()[-1] for ln in lines if ln.startswith("0x")]
    assert rows == ["app0", "app1", "app2", "gone", "came"], rows
    doc = json.loads(_d_cli(*paths, "-j", "--app")[1])
    assert doc["listed"] == {"changed": 3, "undecided": 0, "removed": 1, "added": 1,
                             "lookalike": 0}, doc["listed"]
    assert doc["app"]["changed"] == {"left_out": 7, "of": 10}, doc["app"]
    assert doc["app"]["removed"] == {"left_out": 2, "of": 3}, doc["app"]
    assert doc["summary"]["changed"] == 10
    assert "app" not in json.loads(_d_cli(*paths, "-j")[1])
    # With -f the count is of what -f would list, and --only empties no count. The
    # function with no name is in no library, so it is not shown to be the app's.
    rc, out, _err = _d_cli(*paths, "-a", "-f", "0", "--only", "added")
    assert out.splitlines()[0].startswith(
        "// --app lists a function declared outside dart: and package:flutter, and "
        "leaves out 2 of 3 changed, 0 of 0 undecided, 1 of 1 removed, 1 of 1 added"), out
    assert not [ln for ln in out.splitlines() if ln.startswith("0x")], out


def test_diff_refuses_what_it_cannot_compare(monkeypatch, tmp_path):
    """A typed error for a file that is not there and for an architecture whose code is
    not compared, as text and as a document, and never a traceback."""
    missing = str(tmp_path / "nope.so")
    rc, out, err = _d_cli(CLEAN, missing)
    assert rc == 2 and out == "" and "no such file" in err and "Traceback" not in err
    rc, out, _err = _d_cli(missing, CLEAN, "-j")
    doc = json.loads(out)
    assert rc == 2 and doc["ok"] is False and doc["type"] == "InputError"
    arm = _d_build([("f", _d_leaf(1))])
    arm[0].arch.name = "arm"
    from jadart import disasm
    monkeypatch.setattr(disasm, "load_instructions", lambda src: arm)
    rc, out, _err = _d_cli(CLEAN, CLEAN, "-j")
    doc = json.loads(out)
    assert rc == 2 and doc["type"] == "UnsupportedArch" and "arm64" in doc["error"]
    assert doc["exit"] == 2
    # `diff` is a command word, so `jadart diff a b` is not read as the old form.
    from jadart import cli
    assert "diff" in cli._COMMANDS and not cli._looks_legacy(["diff", "a", "b"])


def test_diff_finds_the_apps_own_functions_in_the_obfuscated_build():
    """The clean and the obfuscated fixture are one source. The obfuscated build names
    nothing, so each bench function is found by its code, and none is called changed:
    a pair the two builds' code pins that differs is a renamed constant, and the rest
    of what cannot be shown is undecided. A function whose proof goes through a class
    nothing names is unchanged by position and says what it rests on, in the text,
    in the count line at the end and in `-j`; plain unchanged is what is left (#445)."""
    from jadart import diff
    d = diff.compare(CLEAN, OBF)
    names = ["benchFetchToken", "benchRunAll", "benchMakePair", "benchDecodeFlag",
             "benchWithdraw", "benchFirstOrDefault", "benchMakeAdder",
             "benchComputeChecksum", "benchCheckSecret"]
    at = {d.old.raw.get(pc): i for i, pc in enumerate(d.old.starts)}
    changed = {i for i, _j, _w, _k in d.changed}
    placed = {i: why for i, _j, why, _k in d.by_position}
    open_ = {i: why for i, _j, why, _k in d.undecided}
    verdict = {}
    for name in names:
        i = at[name]
        assert d.pair_old[i] >= 0 and i not in changed, name
        assert d.new.label(d.pair_old[i]).startswith("sub_0x"), name
        verdict[name] = ("unchanged" if i in d.unchanged
                         else placed.get(i) or ("undecided",) + open_[i])
    # The two that hold a class of the app in their pool rest on its class id; the
    # one whose callee nothing pairs is undecided; the other six are proven.
    assert verdict == {
        "benchFetchToken": ("class id",), "benchRunAll": ("class id",),
        "benchDecodeFlag": ("undecided", "call"), "benchMakePair": "unchanged",
        "benchWithdraw": "unchanged", "benchFirstOrDefault": "unchanged",
        "benchMakeAdder": "unchanged", "benchComputeChecksum": "unchanged",
        "benchCheckSecret": "unchanged"}, verdict
    # benchCheckSecret is the one function that loads the flag, in either build.
    j = d.pair_old[at["benchCheckSecret"]]
    assert d.new.starts[j] + d.new.image.anchor_va == 0x159098
    c = d.counts()
    assert not d.named and not d.identical and c["matched"] > 0.9 * d.old.n, c
    rests = c["unchanged_by_position"]
    assert c["unchanged"] + rests > 0.75 * d.old.n and c["changed_by"]["code"] == 0, c
    assert c["unchanged"] > 0.6 * d.old.n and rests == len(d.by_position) > 0, c
    assert c["unchanged"] + rests + c["changed"] + c["undecided"] == c["matched"]
    assert not set(d.unchanged) & set(placed)
    # Each rests on a place that is named, and a pair is counted under each of its.
    on = c["unchanged_by_position_on"]
    assert set(on) == set(diff.PLACES.values()) and on["class id"] > 0.8 * rests, on
    assert on["superclass"] > 0 and on["field offset"] > 0, on
    assert all(why and set(why) <= set(on) for why in placed.values())
    assert sum(on.values()) == sum(len(why) for why in placed.values())
    # A static field taken by position passes that on to the function that reads it.
    reads = [i for i in range(d.old.n)
             if any(k == diff._STATIC and v in d.splace for k, v, _w in d.old.ops(i))]
    assert d.splace and reads and not set(reads) & set(d.unchanged)
    # A build against itself rests on nothing: its names are its own in both.
    again = diff.compare(OBF, OBF, shortcut=False)
    assert again.by_position == [] and len(again.unchanged) == again.old.n
    assert c["matched"] + c["removed"] + c["lookalike"]["old"] == d.old.n
    assert c["matched"] + c["added"] + c["lookalike"]["new"] == d.new.n
    # No pair made by where it sits is called changed.
    assert all(d.by[i] in diff._PINNED for i, _j, _w, _k in d.changed)
    rc, out, err = _d_cli(CLEAN, OBF, "--only", "unchanged", "-f", "benchCheckSecret")
    assert rc == 0 and "names are obfuscated in new" in err
    lines = out.splitlines()
    assert lines[-2].split() == ["0x1eedb4", "0x159098", "76", "shape",
                                 "benchCheckSecret", "->", "sub_0x159098"], out
    # The count line is the last thing said, whatever was listed.
    assert lines[-1].startswith(f"// unchanged by position {rests}: ") and (
        f"{on['class id']} on a class taken by its class id" in lines[-1]
        and "Class ids shift between versions of an app" in lines[-1]), lines[-1]
    assert f"unchanged {c['unchanged']}  unchanged by position {rests}  changed" in out
    rc, out, _err = _d_cli(CLEAN, OBF, "--only", "unchanged", "-f", "benchRunAll")
    assert rc == 0 and "benchRunAll" not in out
    rc, out, _err = _d_cli(CLEAN, OBF, "--only", "position", "-f", "benchRunAll")
    lines = out.splitlines()
    assert rc == 0 and lines[-5] == "unchanged by position 1" and "rests on" in lines[-3]
    assert lines[-2].split() == ["0x1ee830", "0x158b2c", "428", "class", "id", "shape",
                                 "benchRunAll", "->", "sub_0x158b2c"], out
    doc = json.loads(_d_cli(CLEAN, OBF, "-j", "--only", "position", "-f",
                            "benchRunAll")[1])
    assert [(r["basis"], r["matched_by"], r["old"]["name"])
            for r in doc["unchanged_by_position"]] == [
        (["class id"], "shape", "benchRunAll")]
    assert doc["summary"]["unchanged_by_position"] == rests and (
        doc["summary"]["unchanged_by_position_on"] == on
        and doc["listed"]["unchanged_by_position"] == 1)
    assert any("Class ids shift between versions" in n for n in doc["notes"])
    doc = json.loads(_d_cli(CLEAN, OBF, "-j", "--only", "unchanged", "-f",
                            "benchCheckSecret")[1])
    assert [r["basis"] for r in doc["unchanged"]] == [["proof"]]


def test_diff_says_what_an_unchanged_pair_rests_on(monkeypatch, tmp_path):
    """A class nothing names and no pinned function owns is paired as the superclass
    of a pair, which is where it sits and not what it is. Every result that goes
    through it is `unchanged by position` and names the place: the function that
    holds the class, the one that holds an object holding it, a stub made for it,
    a look-alike a call site pairs and the caller whose call that pair is. What
    does not go through it stays plain unchanged: a part of that object that holds
    no class, a caller of a function a name pins, the stub of a named class (#445)."""
    from jadart import diff

    def build():
        return _d_with(
            _d_build([("f", _d_leaf(2) + [_d_load(0), _D_RET]),
                      ("g", _d_leaf(3) + [_d_load(1), _D_RET]),
                      ("h", _d_leaf(4) + [_d_load(2), _D_RET]),
                      ("k", _d_leaf(5) + [("bl", 0), _D_RET]),
                      (None, _d_leaf(9) + [_d_load(0), _D_RET]),
                      (None, _d_leaf(9) + [_d_load(0), _D_RET]),
                      ("c1", [_D_NOP] * 8 + [("bl", 4), _D_RET]),
                      ("c2", [_D_NOP] * 9 + [("bl", 5), _D_RET]),
                      (None, _d_leaf(7)), (None, _d_leaf(7))],
                     pool=[("ref", 21), ("ref", 80), ("ref", 81)],
                     codes=[(7001, 21, 8), (7002, 20, 9)]),
            strings={30: "A", 31: "", 32: "text"},
            classes=[(20, 30, 78, 70), (21, 31, 79, 0)], types={70: 79},
            instances={80: (77, 0, [21, 81]), 81: (77, 0, [32])})
    d, paths = _d_compare(monkeypatch, tmp_path, build(), build())
    assert list(d.pair_old) == list(range(10)) and not d.identical
    assert [diff.BY.get(how) for how in d.by] == [
        "name", "name", "name", "name", "callsite", "callsite", "name", "name",
        "owner", "owner"]
    assert d.cmap == {5: 5, 20: 20, 21: 21} and d.cplace == {21: (diff._BY_SUPER,)}
    rests = [(i, i, ("superclass",), -1) for i in (0, 1, 4, 5, 6, 7, 8)]
    assert d.by_position == rests
    assert d.unchanged == [2, 3, 9] and d.changed == [] and d.undecided == []
    c = d.counts()
    assert c["unchanged"] == 3 and c["unchanged_by_position"] == 7
    assert c["unchanged_by_position_on"] == {"class id": 0, "superclass": 7,
                                             "field offset": 0, "field order": 0}
    rc, out, _err = _d_cli(*paths)
    lines = out.splitlines()
    assert rc == 0 and "unchanged 3  unchanged by position 7  changed 0" in out
    assert lines[-1].startswith("// unchanged by position 7: ") and (
        "7 on a class taken as the superclass of a pair" in lines[-1]
        and "Class ids shift between versions of an app" in lines[-1]), lines[-1]
    assert "rests on" not in out            # listed only when asked for
    rc, out, _err = _d_cli(*paths, "--only", "position", "-f", "c1")
    assert rc == 0 and out.splitlines()[-2].split()[2:] == ["40", "superclass", "name",
                                                            "c1"], out
    doc = json.loads(_d_cli(*paths, "-j", "--only", "position")[1])
    assert [(r["basis"], r["matched_by"]) for r in doc["unchanged_by_position"]] == [
        (["superclass"], by) for by in ("name", "name", "callsite", "callsite", "name",
                                        "name", "owner")]
    doc = json.loads(_d_cli(*paths, "-j", "--only", "unchanged")[1])
    assert [(r["basis"], r["old"]["name"]) for r in doc["unchanged"]][:2] == [
        (["proof"], "h"), (["proof"], "k")]
    assert doc["summary"]["unchanged"] == 3 and "unchanged_by_position" not in doc


def test_diff_passes_the_place_of_a_static_field_to_what_reads_it(monkeypatch,
                                                                 tmp_path):
    """A static field is the partner of the other build's by its Field. Where that
    Field has no name and no accessor and is taken by its order among the fields of
    its class, a function that only reads the static, and holds neither the Field
    nor the class, has the same words and reads the partner: that rests on the order
    and on nothing else, so it is unchanged by position. Give the field a name and
    the same function is proven (#445)."""
    from jadart import diff
    table = [0xF9400340 | (0x78 >> 3) << 10 | 1,          # ldr x1, [x26, #0x78]
             0xF9400000 | 3 << 10 | 1 << 5 | 2]           # ldr x2, [x1, #3 * 8]

    def build(name):
        # The first function is what the table is found by: it reads the static and
        # then loads its Field, as code does before the stub that initialises it.
        return _d_with(
            _d_build([("p", (table + [_d_load(0, 3)]) * 8 + [_D_RET]),
                      ("r", _d_leaf(2) + table + [_D_RET]), ("q", _d_leaf(3))],
                     pool=[("ref", 40)]),
            strings={30: "A", 34: name, 35: "first"}, classes=[(20, 30, 78, 0)],
            fields=[(40, 34, 20)], statics={40: 3}, order={20: [40]})
    # What the field starts with is in the roots, which a crafted build states.
    _d_roots(monkeypatch)
    crafted = build

    def build(name):
        got = crafted(name)
        got[1].d_initial = (35, 35, 35, 35)
        return got
    d, paths = _d_compare(monkeypatch, tmp_path, build(""), build(""))
    assert d.old.static_offset == d.new.static_offset == 0x78
    assert d.fmap == {40: 40} and d.fplace == {40: (diff._BY_ORDER,)}
    assert d.smap == {3: 3} and d.splace == {3: (diff._BY_ORDER,)}
    assert [k for k, _v, _w in d.old.ops(1)] == [diff._STATIC]
    assert d.by_position == [(0, 0, ("field order",), -1), (1, 1, ("field order",), -1)]
    assert d.unchanged == [2] and d.changed == [] and d.undecided == []
    rc, out, _err = _d_cli(*paths)
    assert rc == 0 and out.splitlines()[-1].startswith(
        "// unchanged by position 2: ") and (
        "2 on a field taken by its order in its class" in out.splitlines()[-1])
    d, _paths = _d_compare(monkeypatch, tmp_path, build("s"), build("s"))
    assert d.fmap == {40: 40} and d.fplace == {} and d.splace == {}
    assert d.unchanged == [0, 1, 2] and d.by_position == []


def test_diff_votes_a_class_and_a_field_only_by_pinned_pairs(monkeypatch, tmp_path):
    """A class is the partner of another by the functions it owns, and a field by its
    accessors, only where a name or the code pins those functions. A pair a call site
    made says where two look-alikes sit: here each build calls the other's, so heard
    as votes the two pairs would cross the two classes and the two fields, and a
    function that holds one class in OLD and the other in NEW would be proven
    unchanged by them. It is undecided (#445)."""
    from jadart import diff

    def build(first, second, names, cls, fld):
        return _d_with(
            _d_build([(None, [_D_NOP] * 8 + [("bl", first), _D_RET]),
                      (None, [_D_NOP] * 9 + [("bl", second), _D_RET]),
                      (names[0], _d_leaf(9)), (names[1], _d_leaf(9)),
                      (None, _d_leaf(1) + [_d_load(0), _D_RET]),
                      (None, _d_leaf(2) + [_d_load(1), _D_RET])],
                     pool=[("ref", cls), ("ref", fld)], lib="ab"),
            strings={30: "Ka", 31: "Kb", 32: "xa", 33: "xb"},
            classes=[(20, 30, 78, 0), (21, 31, 79, 0)], owners={2: 20, 3: 21},
            fields=[(40, 32, 20), (41, 33, 21)], data={2: 40, 3: 41})
    d, _paths = _d_compare(monkeypatch, tmp_path, build(2, 3, ("p", "q"), 20, 40),
                           build(3, 2, ("r", "s"), 21, 41))
    assert not d.names and list(d.pair_old) == [0, 1, 3, 2, 4, 5]
    assert [diff.BY.get(how) for how in d.by] == ["shape", "shape", "callsite",
                                                  "callsite", "shape", "shape"]
    assert 20 not in d.cmap and 21 not in d.cmap and 40 not in d.fmap
    assert d.undecided == [(4, 4, ("pool",), 10), (5, 5, ("pool",), 10)]
    assert d.unchanged == [0, 1, 2, 3] and d.changed == [] and d.by_position == []


def test_diff_does_not_hear_where_a_class_sits_over_its_name(monkeypatch, tmp_path):
    """Where names are comparable, two names are two classes and two fields. A
    closure has no name of its own, so the code pins it whatever its class is
    called: one that sits in class A in OLD and in class B in NEW votes the two one
    class, and one whose data is field x in OLD and y in NEW the two one field.
    Neither vote is heard over the names, so a function that holds the class or the
    field is changed, not proven unchanged by the vote (#445)."""
    closure = "<anonymous closure>"

    def build(cls, fld):
        return _d_with(
            _d_build([(closure, _d_leaf(1)), (closure, _d_leaf(2)),
                      ("f", _d_leaf(3) + [_d_load(0), _D_RET]),
                      ("g", _d_leaf(4) + [_d_load(1), _D_RET])],
                     pool=[("ref", 20), ("ref", 40)]),
            strings={30: cls, 32: fld}, classes=[(20, 30, 78, 0)], owners={0: 20},
            fields=[(40, 32, 5)], data={1: 40})
    old = build("A", "x")
    d, _paths = _d_compare(monkeypatch, tmp_path, old, build("B", "y"))
    assert d.names and list(d.pair_old) == [0, 1, 2, 3]
    assert 20 not in d.cmap and 40 not in d.fmap
    assert d.changed == [(2, 2, ("pool",), 10), (3, 3, ("pool",), 10)]
    assert d.unchanged == [0, 1] and d.undecided == [] and d.by_position == []
    # The same names: the same class and the same field, and nothing changed.
    d, _paths = _d_compare(monkeypatch, tmp_path, old, build("A", "x"))
    assert d.cmap.get(20) == 20 and d.fmap.get(40) == 40
    assert d.unchanged == [0, 1, 2, 3] and d.changed == [] and d.by_position == []


def test_diff_compares_a_library_by_its_url(monkeypatch, tmp_path):
    """A pool slot can hold a library, which is what a deferred import's prefix names.
    Where names are comparable it is its url: the same where each build has one
    library of that url, another where the urls differ, and not known where two
    libraries of a build share the url. A 26 MB app has 60 functions that load one
    and were undecided against themselves before this (#445)."""
    funcs = [("f", _d_leaf(1) + [_d_load(0), _D_RET]), ("g", _d_leaf(2))]

    def build(held, other="package:app/other.dart"):
        return _d_with(_d_build(funcs, pool=[("ref", held)]), libs={7: other})
    d, _paths = _d_compare(monkeypatch, tmp_path, build(6), build(6))
    assert d.unchanged == [0, 1] and d.undecided == [] and d.changed == []
    d, _paths = _d_compare(monkeypatch, tmp_path, build(6), build(7))
    assert d.changed == [(0, 0, ("pool",), 10)] and d.unchanged == [1]
    twice = "package:app/main.dart"
    d, _paths = _d_compare(monkeypatch, tmp_path, build(6, twice), build(6, twice))
    assert d.undecided == [(0, 0, ("pool",), 10)] and d.unchanged == [1]
    assert d.changed == []


def test_diff_reads_a_native_slot_for_each_function_that_loads_it(monkeypatch, tmp_path):
    """A pool slot the VM fills with a native entry point holds what the function
    that loads it names, so one slot is two things to two loaders. Another name is a
    difference of the loader that states it and is not remembered for the next. The
    slot itself is bound to the native of whichever loader runs first, so it is the
    same slot only where every loader names what its partner names: here the first
    names one native in both builds, the second another in each, the third none, and
    neither the first nor the third is shown unchanged (#445)."""
    def build(second):
        return _d_with(
            _d_build([("f", _d_leaf(1) + [_d_load(0), _D_RET]),
                      ("g", _d_leaf(2) + [_d_load(0), _D_RET]),
                      ("h", _d_leaf(3) + [_d_load(0), _D_RET])],
                     pool=[("native", 0)]),
            strings={60: "File_read", 61: second}, data={0: 50, 1: 51},
            arrays={50: [60], 51: [61]})
    d, _paths = _d_compare(monkeypatch, tmp_path, build("File_write"),
                           build("File_close"))
    assert list(d.pair_old) == [0, 1, 2] and d.unchanged == []
    assert d.changed == [(1, 1, ("pool",), 10)]
    assert d.undecided == [(0, 0, ("pool",), 10), (2, 2, ("pool",), 10)]
    d, _paths = _d_compare(monkeypatch, tmp_path, build("File_write"),
                           build("File_write"))
    assert d.unchanged == [] and d.changed == []
    assert d.undecided == [(k, k, ("pool",), 10) for k in range(3)]


def test_diff_shows_a_changed_body_as_a_bounded_diff(monkeypatch, tmp_path):
    """--body lifts the two sides of a changed function and prints one unified diff.
    Only then is anything lifted, and at most BODIES functions and BODY_LINES lines of
    each."""
    _needs_capstone()
    from jadart import diff
    lifted = []
    real = diff.Bodies.lines
    monkeypatch.setattr(diff.Bodies, "lines",
                        lambda self, i: lifted.append(i) or real(self, i))
    rc, out, _err = _d_cli(CLEAN, OBF, "-n", "3")
    assert rc == 0 and lifted == [] and "@@" not in out
    doc = json.loads(_d_cli(CLEAN, OBF, "-j", "--body", "-n", "0")[1])
    assert len(doc["bodies"]) == diff.BODIES < len(doc["changed"])
    assert len(lifted) == 2 * diff.BODIES
    assert all(len(b["diff"]) <= diff.BODY_LINES for b in doc["bodies"])
    # A function with no name in OLD reads as its match in NEW, so only what differs
    # is a line of the diff.
    d = diff.compare(OBF, OBF)
    shower = diff.BodyDiff(d)
    i = next(i for i in range(d.old.n) if d.old.ends[i] - d.old.starts[i] > 400)
    assert shower.lines(i, i) == ([], 0)
    assert shower._rewrite(["  old_sub_0x1(sub_0xffffffff);"]) == [
        "  old_sub_0x1(sub_0xffffffff);"]


def _d_roots(monkeypatch):
    """Lets a crafted build state the end of its roots: `fr.d_initial`, what each
    static field starts with, and `fr.d_dispatch`, the dispatch table."""
    from jadart import diff
    monkeypatch.setattr(diff.Side, "_roots_tail", lambda self, _epoch: (
        getattr(self.fr, "d_initial", None), getattr(self.fr, "d_dispatch", None)))


def test_diff_takes_a_slot_the_vm_patches_as_the_sites_that_load_it(monkeypatch,
                                                                    tmp_path):
    """A pool slot the VM fills in while the program runs states its kind and nothing
    else: what it comes to hold is decided by the code that goes through it. Two
    functions that each had their own and now share one are not unchanged, though
    every word and every slot's kind is the same: one of them now reads what the
    other left there. So such a slot is the sites that load it, for the empty kind
    and for a native's (#445)."""
    def build(kind, shared, second="B"):
        got = _d_with(
            _d_build([("f", _d_leaf(1) + [_d_load(0), _D_RET]),
                      ("g", _d_leaf(2) + [_d_load(0 if shared else 1), _D_RET]),
                      ("h", _d_leaf(3))], pool=[(kind, 0), (kind, 0)]),
            strings={60: "A", 61: second}, data={0: 50, 1: 51},
            arrays={50: [60], 51: [61]})
        got[1].pool_behavior = {0: 1, 1: 1}
        return got
    for kind in ("empty", "native"):
        for shared in (False, True):
            d, _paths = _d_compare(monkeypatch, tmp_path, build(kind, shared),
                                   build(kind, shared))
            assert d.unchanged == [0, 1, 2] and d.undecided == [], (kind, shared)
        for one, other in ((False, True), (True, False)):
            d, _paths = _d_compare(monkeypatch, tmp_path, build(kind, one),
                                   build(kind, other))
            assert d.unchanged == [2] and d.changed == [], (kind, one)
            assert [(i, why) for i, _j, why, _w in d.undecided] == [
                (0, ("pool",)), (1, ("pool",))], (kind, one)
    # Its own slot, and another native named: that function changed, and only it.
    d, _paths = _d_compare(monkeypatch, tmp_path, build("native", False),
                           build("native", False, "C"))
    assert d.unchanged == [0, 2] and d.changed == [(1, 1, ("pool",), 10)]
    # A slot of another behaviour is another slot.
    new = build("empty", False)
    new[1].pool_behavior = {0: 1, 1: 2}
    d, _paths = _d_compare(monkeypatch, tmp_path, build("empty", False), new)
    assert d.unchanged == [0, 2] and d.changed == [(1, 1, ("pool",), 10)]


def test_diff_leans_a_shared_slot_on_every_function_that_loads_it(monkeypatch,
                                                                 tmp_path):
    """The sites that load a patched slot are the same sites only where the functions
    they are in are the same functions. One that is paired by where it is called
    from is that only while its own pair stands: here two such load a second slot
    nothing can be said of, so they are undecided, and the named function that
    shares the first slot with them goes with them, for the slot and not for a call
    (#445)."""
    def build(behaviors):
        shares = (None, _d_leaf(9) + [_d_load(0), _d_load(1), _D_RET])
        got = _d_build([("f", _d_leaf(1) + [_d_load(0), _D_RET]), shares, shares,
                        ("c1", [_D_NOP] * 8 + [("bl", 1), _D_RET]),
                        ("c2", [_D_NOP] * 9 + [("bl", 2), _D_RET]),
                        ("h", _d_leaf(3))], pool=[("empty", 0), ("empty", 0)])
        got[1].pool_behavior = dict(behaviors)
        return got
    from jadart import diff
    d, _paths = _d_compare(monkeypatch, tmp_path, build({0: 1, 1: 1}),
                           build({0: 1, 1: 1}))
    assert [diff.BY.get(how) for how in d.by] == [
        "name", "callsite", "callsite", "name", "name", "name"]
    assert d.unchanged == list(range(6)) and d.undecided == []
    d, _paths = _d_compare(monkeypatch, tmp_path, build({0: 1}), build({0: 1}))
    assert d.unchanged == [5] and d.changed == []
    assert [(i, why) for i, _j, why, _w in d.undecided] == [
        (0, ("pool",)), (1, ("pool",)), (2, ("pool",)), (3, ("call",)),
        (4, ("call",))]


def test_diff_compares_what_a_static_field_starts_with(monkeypatch, tmp_path):
    """A static field both builds name alike is one field, and a function that reads
    it reads the same field. What the field holds before anything is stored to it is
    in the snapshot and not in the function: where the two builds start it with
    another value its readers changed, and where the first values were not read
    nothing is said of them (#445)."""
    table = [0xF9400340 | (0x78 >> 3) << 10 | 1,          # ldr x1, [x26, #0x78]
             0xF9400000 | 3 << 10 | 1 << 5 | 2]           # ldr x2, [x1, #3 * 8]

    def build(first, roots=True):
        got = _d_with(
            _d_build([("p", (table + [_d_load(0, 3)]) * 8 + [_D_RET]),
                      ("r", _d_leaf(2) + table + [_D_RET]), ("q", _d_leaf(3))],
                     pool=[("ref", 40)]),
            strings={30: "A", 34: "s", 35: first}, classes=[(20, 30, 78, 0)],
            fields=[(40, 34, 20)], statics={40: 3}, order={20: [40]})
        if roots:
            got[1].d_initial = (35, 35, 35, 35)
        return got
    _d_roots(monkeypatch)
    d, _paths = _d_compare(monkeypatch, tmp_path, build("one"), build("one"))
    assert d.smap == {3: 3} and d.unchanged == [0, 1, 2]
    d, paths = _d_compare(monkeypatch, tmp_path, build("one"), build("two"))
    assert d.smap == {3: 3} and d.unchanged == [2] and d.undecided == []
    assert [(i, why) for i, _j, why, _w in d.changed] == [
        (0, ("static",)), (1, ("static",))]
    rc, out, _err = _d_cli(*paths)
    assert rc == 0 and "// changed in code 0, call 0, pool 0, static 2" in out
    d, paths = _d_compare(monkeypatch, tmp_path, build("one"), build("one", False))
    assert d.unchanged == [2] and d.changed == []
    assert [(i, why) for i, _j, why, _w in d.undecided] == [
        (0, ("static",)), (1, ("static",))]
    rc, _out, err = _d_cli(*paths)
    assert rc == 0 and "new: the first values of the static fields were not read" in err


def test_diff_says_what_the_dispatch_table_holds(monkeypatch, tmp_path):
    """A call through the dispatch table carries an offset and is compared as that
    number, so a table that holds another function at an entry leaves every caller
    unchanged. The two tables are compared entry by entry and the result is printed
    beside the counts, with what an unchanged function does not cover, and not at
    all where the two are not the same length (#445)."""
    def build(table):
        got = _d_build([("f", _d_leaf(1)), ("g", _d_leaf(2)), ("h", _d_leaf(3))])
        got[1].d_dispatch = table
        return got
    _d_roots(monkeypatch)
    d, paths = _d_compare(monkeypatch, tmp_path, build([1, 0, 2, 3]),
                          build([1, 0, 3, 3]))
    assert d.unchanged == [0, 1, 2]
    table = d.table_diff()
    assert [table[k] for k in ("compared", "same", "differ", "undecided")] == [
        4, 3, 1, 0] and table["first"] == (2, 1, 2)
    rc, out, _err = _d_cli(*paths)
    assert rc == 0 and ("// dispatch table: 4 entries, 3 hold the same function, "
                        "1 another, 0 not shown either way  (first entry 2: g -> h). "
                        "A call through the table is compared by the offset it "
                        "carries, not by what the table holds there") in out
    doc = json.loads(_d_cli(*paths, "-j")[1])
    assert doc["dispatch_table"]["differ"] == 1 and (
        doc["dispatch_table"]["first_differing"]["entry"] == 2)
    assert doc["dispatch_table"]["first_differing"]["new"]["name"] == "h"
    assert "compared by the offset it carries, not by what the table holds" in (
        doc["dispatch_table"]["compares"])
    d, paths = _d_compare(monkeypatch, tmp_path, build([1, 0, 2, 3]),
                          build([1, 0, 2, 3]))
    assert d.table_diff()["same"] == 4
    out = _d_cli(*paths)[1]
    assert ("// dispatch table: 4 entries, 4 hold the same function, 0 another, "
            "0 not shown either way\n") in out and "offset it carries" not in out
    # An entry that held nothing and now holds a function, and two lengths.
    d, _paths = _d_compare(monkeypatch, tmp_path, build([1, 0, 2, 3]),
                           build([1, 2, 2, 3]))
    assert d.table_diff()["first"] == (1, None, 1)
    d, paths = _d_compare(monkeypatch, tmp_path, build([1, 0, 2, 3]), build([1, 0]))
    assert d.table_diff()["compared"] == 0
    out = _d_cli(*paths)[1]
    assert ("// dispatch table: not compared (old 4 entries, new 2 entries). A call "
            "through the table is compared by the offset it carries") in out


def test_diff_keeps_a_place_once_up_a_chain_of_superclasses(monkeypatch, tmp_path):
    """A class taken as the superclass of a pair rests on what that pair rests on.
    Kept as one more entry a level, the places of a chain n deep are n * n / 2
    entries, 256 MB for 8000 classes a crafted snapshot states in a few kilobytes.
    Each place is said once, so a class rests on four things at most (#445)."""
    n = 400

    def build():
        return _d_with(
            _d_build([("f", _d_leaf(2) + [_d_load(0), _D_RET])],
                     pool=[("ref", 5000 + n - 1)]),
            strings={30: "A", 31: ""},
            classes=[(20, 30, 78, 3000)] + [
                (5000 + k, 31, 10000 + k, 3001 + k if k + 1 < n else 0)
                for k in range(n)],
            types={3000 + k: 10000 + k for k in range(n)})
    d, _paths = _d_compare(monkeypatch, tmp_path, build(), build())
    assert len(d.cplace) == n and d.cmap[5000 + n - 1] == 5000 + n - 1
    assert sum(map(len, d.cplace.values())) == n
    assert d.by_position == [(0, 0, ("superclass",), -1)]


def test_diff_pays_for_a_look_at_an_object_it_has_already_compared(monkeypatch,
                                                                  tmp_path):
    """Every look at an object is paid for out of the one budget a comparison has,
    whether the object was compared before or not. Free, the looks at remembered
    objects were what a crafted pair spent: k * k pairs of const objects that share
    m fields are k * k * m looks for k * k objects paid. Paid, the work stops where
    the budget does and what is left is undecided (#445)."""
    from jadart import diff
    k, m, total = 12, 1000, 20_000

    def build(new):
        funcs = [(f"f{i}_{j}", _d_leaf(1) + [_d_load(j if new else i), _D_RET])
                 for i in range(k) for j in range(k)]
        return _d_with(
            _d_build(funcs, pool=[("ref", 40000 + i) for i in range(k)]),
            strings={50000 + x: f"s{x}" for x in range(m)},
            instances={40000 + i: (77, 0, [50000 + x for x in range(m)])
                       for i in range(k)})
    looks = [0]
    real = diff.Diff._eq

    def counted(self, *args, **kwargs):
        looks[0] += 1
        return real(self, *args, **kwargs)
    monkeypatch.setattr(diff.Diff, "_eq", counted)
    d, _paths = _d_compare(monkeypatch, tmp_path, build(False), build(True))
    assert d.unchanged == list(range(k * k)) and not d.proof_spent
    assert looks[0] == k * k * (m + 1)
    looks[0] = 0
    monkeypatch.setattr(diff, "_PROOF_TOTAL", total)
    d, _paths = _d_compare(monkeypatch, tmp_path, build(False), build(True))
    assert d.proof_spent and looks[0] <= total + k * k, looks
    assert 0 < len(d.unchanged) < total // m and d.changed == []
    assert len(d.undecided) == k * k - len(d.unchanged)
    assert {why for _i, _j, why, _w in d.undecided} == {("pool",)}


def test_diff_does_not_follow_the_pool_through_another_register(monkeypatch,
                                                               tmp_path):
    """A pool load is found by its base register, x27. Code that copies x27 into
    another register, stores it, or writes it reads the pool where no load is seen,
    or reads something else where one is: `mov x16, x27; ldr x0, [x16, #0x98]` loaded
    another string in two builds and its function was unchanged. A function that
    uses x27 as anything but the base of a load is not shown unchanged, and a slot
    it is seen to load is not shown changed either. The one write that is the VM's,
    the reload from the thread, is left alone while the image has one such (#445)."""
    from jadart import diff
    reload_ = [0xF940035B | (0x6F0 >> 3) << 10, 0xD100077B]   # ldr x27, [x26, #..]; sub
    odd = {"copy": [0xAA1B03F0, 0xF9404E00],         # mov x16, x27; ldr x0, [x16, #0x98]
           "push": [0xF81F8DFB],                     # str x27, [x15, #-8]!
           "write": [0x9100237B],                    # add x27, x27, #8
           "index": [0xF87B6A00],                    # ldr x0, [x16, x27]
           "lone": reload_[:1]}                      # the load with no untag after it

    def build(text, more=()):
        funcs = [(name, _d_leaf(k + 1) + words + [_d_load(0), _D_RET])
                 for k, (name, words) in enumerate(odd.items())]
        funcs += [("plain", _d_leaf(20) + [_d_load(0), _d_load(1), _D_RET]),
                  ("reload", _d_leaf(21) + reload_ + [_d_load(1), _D_RET])]
        funcs += list(more)
        return _d_build(funcs, pool=[("ref", 30), ("ref", 31)],
                        strings={30: text, 31: "kept"})
    n = len(odd)
    d, _paths = _d_compare(monkeypatch, tmp_path, build("a"), build("a"))
    assert all(d.old.odd[i] & diff._ODD_POOL for i in range(n))
    assert not d.old.odd[n] and not d.old.odd[n + 1]
    assert d.unchanged == [n, n + 1] and d.changed == []
    assert [i for i, _j, why, _w in d.undecided if "pool" in why] == list(range(n))
    # The slot differs: changed where x27 is the pool, undecided where it may not be.
    d, _paths = _d_compare(monkeypatch, tmp_path, build("a"), build("b"))
    assert d.unchanged == [n + 1] and d.changed == [(n, n, ("pool",), 10)]
    assert [i for i, _j, _why, _w in d.undecided] == list(range(n))
    # Two offsets to reload the pool from: one of them is not the pool.
    other = ("other", _d_leaf(22) + [0xF940035B | (0x6F8 >> 3) << 10, 0xD100077B,
                                     _d_load(1), _D_RET])
    d, _paths = _d_compare(monkeypatch, tmp_path, build("a", [other]),
                           build("a", [other]))
    assert d.unchanged == [n] and [i for i, _j, _why, _w in d.undecided] == (
        list(range(n)) + [n + 1, n + 2])


def test_diff_compares_code_word_for_word_where_the_digests_agree(monkeypatch,
                                                                 tmp_path):
    """Two functions are the same code where their words are, not where a digest of
    the words is: a digest can be made to collide, and eight bytes of one in about
    2^32 tries. With a digest that is only the length of what it was given, so that
    any two functions of one length collide, a function with another instruction is
    still changed, and a nameless one is still not paired as the same code (#445)."""
    import types
    from jadart import diff

    class Flat:
        def __init__(self, data=b"", digest_size=8, **_kw):
            self.size, self.n = digest_size, len(data)

        def update(self, data):
            self.n += len(data)

        def digest(self):
            return self.n.to_bytes(self.size, "little")
    assert diff._DIGEST >= 16
    monkeypatch.setattr(diff, "hashlib", types.SimpleNamespace(blake2b=Flat))

    def build(op):
        return _d_build([("f", _d_leaf(1, op=op)), ("g", _d_leaf(2, n=9)),
                         (None, _d_leaf(3, n=12, op=op)), ("c", _d_leaf(4, n=10))])
    d, _paths = _d_compare(monkeypatch, tmp_path, build(0x91000000), build(0x91000000))
    assert d.unchanged == [0, 1, 2, 3] and d.by[2] == diff.SHAPE
    d, _paths = _d_compare(monkeypatch, tmp_path, build(0x91000000), build(0xD1000000))
    assert d.old.code[0] == d.new.code[0] and d.old.code[2] == d.new.code[2]
    assert d.changed == [(0, 0, ("code",), -1)] and d.unchanged == [1, 3]
    assert d.by[2] != diff.SHAPE and 2 not in d.unchanged


def test_diff_says_the_same_bytes_of_the_snapshot_and_not_of_the_files(tmp_path):
    """Two APKs with one libapp.so are not the same bytes where one has a library the
    other has not, and only the snapshot was read. The note says what was compared:
    the snapshots, and that nothing else in the two files was (#445)."""
    import zipfile
    _needs_capstone()
    paths = []
    for name, more in (("a.apk", ()), ("b.apk", ("lib/arm64-v8a/libadded.so",))):
        path = tmp_path / name
        with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as z:
            z.write(CLEAN, "lib/arm64-v8a/libapp.so")
            for member in more:
                z.writestr(member, b"\x7fELF not in the other")
        paths.append(str(path))
    rc, out, err = _d_cli(*paths)
    assert rc == 0 and "matched by identical" in out
    assert "the two builds are the same bytes" not in err
    assert ("the two snapshots are the same bytes: every function is itself. Only "
            "the snapshot was read out of what was given: what else the two hold is "
            "not compared") in err
    rc, _out, err = _d_cli(CLEAN, CLEAN)
    assert rc == 0 and "the two snapshots are the same bytes" in err
    assert "Only the snapshot was read" not in err


def test_diff_compares_the_stub_and_the_hash_a_type_holds(monkeypatch, tmp_path):
    """A Type holds the stub that tests a value against it and a hash the VM made
    from it. Neither is part of what the Type is, so pairing does not read them, and
    a proof skipped them too: a build whose `String` Type holds another stub answers
    `is String` another way, and every function that loads the Type was unchanged.
    A proof compares both, the stub by the range it is and the hash by its value.
    Another one is not known to be another thing, since both are made from class ids
    two builds need not share: the function is undecided, never changed (#445)."""
    def build(stub, hash_=9000, args_hash=3):
        got = _d_build([("f", _d_leaf(1) + [_d_load(0), _D_RET]),
                        ("g", _d_leaf(2) + [_d_load(1), _D_RET]),
                        (None, _d_leaf(7)), (None, _d_leaf(8, n=9))],
                       pool=[("ref", 70), ("ref", 72)],
                       codes=[(7001, 70, 2), (7002, 71, 3)])
        fr = got[1]
        fr.objects = {70: ("TypeCid", (77 << 3,), [stub, hash_, 1]),
                      72: ("TypeArgumentsCid", (1, args_hash), [1, 32])}
        fr.strings[32] = "text"
        fr.smi_values.update({9000: 5, 9001: 6})
        fr.spans = [(7001, 7003, 0, "CodeCid")]
        return got
    from jadart import diff
    d, _paths = _d_compare(monkeypatch, tmp_path, build(7001), build(7001))
    assert [diff.BY.get(how) for how in d.by] == ["name", "name", "shape", "shape"]
    assert d.unchanged == [0, 1, 2, 3]
    d, _paths = _d_compare(monkeypatch, tmp_path, build(7001), build(7002))
    assert d.unchanged == [1, 2, 3] and d.changed == []
    assert d.undecided == [(0, 0, ("pool",), 10)]
    d, _paths = _d_compare(monkeypatch, tmp_path, build(7001), build(7001, 9001))
    assert d.unchanged == [1, 2, 3] and d.changed == []
    assert d.undecided == [(0, 0, ("pool",), 10)]
    # The hash a TypeArguments states is the same kind of thing.
    d, _paths = _d_compare(monkeypatch, tmp_path, build(7001), build(7001, 9000, 4))
    assert d.unchanged == [0, 2, 3] and d.undecided == [(1, 1, ("pool",), 10)]
    # Pairing still takes the Type for itself, whatever it holds there.
    d._proving = False
    d._forget()
    assert d.obj_eq(70, 70) == (diff._SAME, ())


def test_diff_compares_a_stub_of_the_vm_snapshot_by_its_place_and_its_code():
    """Most Types hold one of a few stubs of the vm snapshot. Two builds with two vm
    snapshots number those their own way, so a ref says nothing, and the stub is the
    same where it is the same entry of the release's list with the same instructions,
    none of them reading the pool. Without that no function that loads a Type could
    be unchanged between a clean and an obfuscated build (#445)."""
    from jadart import diff
    _needs_capstone()
    d = diff.compare(CLEAN, OBF)
    old, new = d.old, d.new
    assert old.vm_id != new.vm_id and old.version == new.version
    held = sorted({rs[0] for name, _xs, rs in old.objects.values()
                   if name == "TypeCid" and 1 < rs[0] < old.first_ref})
    assert len(held) >= 3
    for ref in held:
        place, code, free = old.vm_stub(ref)
        assert free and code and new.vm_stub(ref)[:2] == (place, code)
        assert d._eq1(ref, ref, 0) == diff._SAME
    assert d._eq1(held[0], held[1], 0) == diff._DIFF
    ret = "c0 03 5f d6"
    assert diff._alone(bytes.fromhex(ret))
    assert not diff._alone(bytes.fromhex("60 0b 40 f9" + ret))  # ldr x0, [x27, #16]
    assert not diff._alone(bytes.fromhex("f0 03 1b aa" + ret))  # mov x16, x27
    assert diff._alone(bytes.fromhex("01 00 00 14" + ret))      # b to the ret
    assert not diff._alone(bytes.fromhex("02 00 00 94" + ret))  # bl past the end
    assert not diff._alone(bytes.fromhex("ff ff ff 17" + ret))  # b to before it
    assert not diff._alone(bytes.fromhex("00 00 00 90" + ret))  # adrp
    c = d.counts()
    assert c["unchanged"] > 5000 and c["undecided_by"]["pool"] < 400, c


def test_diff_holds_what_a_proof_leans_on_once(monkeypatch, tmp_path):
    """An object that holds m functions paired by where they are called from is the
    same object only while those m pairs stand, and so is every function that loads
    it. Handed to each loader, that was k * m entries for k loaders, 1 GB for 16000
    and 2000. The m are held once and each loader leans on that one thing: it still
    falls when one of them does (#445)."""
    from jadart import diff
    k, m = 300, 200

    def build(more=()):
        funcs = [("g", _d_leaf(0) + list(more)) for _ in range(m)]
        funcs.append(("F", [("bl", x) for x in range(m)] + [_D_RET]))
        funcs += [(f"f{i}", [_d_mov(i), _d_load(0), _D_RET]) for i in range(k)]
        got = _d_with(_d_build(funcs, pool=[("ref", 40000), ("empty", 0)]),
                      instances={40000: (77, 0, [1000 + x for x in range(m)])})
        return got
    leaned = [0]
    real = diff.Diff.prove

    def counted(self, i, j):
        got = real(self, i, j)
        leaned[0] += len(got[3])
        return got
    monkeypatch.setattr(diff.Diff, "prove", counted)
    d, _paths = _d_compare(monkeypatch, tmp_path, build(), build())
    assert d.counts()["matched_by"]["callsite"] == m
    assert d.unchanged == list(range(m + 1 + k)) and leaned[0] <= 2 * (m + 1 + k)
    # The callees load a slot nothing can be said of: none of them stands, so the
    # object does not, and no loader does.
    d, _paths = _d_compare(monkeypatch, tmp_path, build([_d_load(1)]),
                           build([_d_load(1)]))
    assert d.unchanged == [] and d.changed == []
    assert [i for i, _j, _why, _w in d.undecided] == list(range(m + 1 + k))


def test_diff_asks_what_a_stub_rests_on_the_way_it_was_paired(monkeypatch, tmp_path):
    """A stub with no name and a look-alike is paired by its owner and rests on what
    the owner was taken by. The owner of a type test stub is a Type, which holds that
    stub and a hash, and pairing reads neither. Asked again the way a proof asks, a
    Type whose hash is another is not shown the same, and the stub lost what it rests
    on: it read unchanged where its class is only where it sits (#445)."""
    from jadart import diff

    def build(hash_):
        got = _d_with(
            _d_build([("f", _d_leaf(2)), (None, _d_leaf(7)), (None, _d_leaf(7))],
                     codes=[(7001, 71, 1), (7002, 20, 2)]),
            strings={30: "A", 31: ""},
            classes=[(20, 30, 78, 70), (21, 31, 79, 0)], types={70: 79})
        fr = got[1]
        fr.objects = {71: ("TypeCid", (79 << 3,), [7001, 9000, 1])}
        fr.smi_values[9000] = hash_
        fr.spans = [(7001, 7003, 0, "CodeCid")]
        return got
    d, _paths = _d_compare(monkeypatch, tmp_path, build(5), build(6))
    assert [diff.BY.get(how) for how in d.by] == ["name", "owner", "owner"]
    assert d.cplace == {21: (diff._BY_SUPER,)}
    assert d.by_position == [(1, 1, ("superclass",), -1)]
    assert d.unchanged == [0, 2] and d.changed == [] and d.undecided == []

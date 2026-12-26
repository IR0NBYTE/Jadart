"""Tier 1: the instructions image, disassembly and pool annotation."""
import os
import random
import re
import struct
import sys
import unittest

import pytest

from helpers import (
    CLEAN, CORPUS, DART_3_13, DART_3_14_BETA, KNOWN_HASH, OBF, _POOL_358, ROOT, _ann,
    _capstone_available, _held_fr, _image_of, _needs_capstone, _pool_358, _skip,
    _thread_365, _word_image,
)


def test_elf_backfill_recovers_real_names_on_real_app():
    # Portable real-app check: point JADART_REALAPP_LIB at an unstripped
    # dwarf_stack_traces_mode libapp.so (e.g. a Flutter build intermediate). The snapshot
    # alone has no real app names; the ELF .symtab backfill must recover them and resolve
    # at least one to a code range.
    lib = os.environ.get("JADART_REALAPP_LIB")
    if not lib or not os.path.exists(lib):
        _skip("  SKIP test_elf_backfill_recovers_real_names_on_real_app "
              "(set JADART_REALAPP_LIB to an unstripped dwarf-mode libapp.so)")
    from jadart.disasm import load_instructions, named_ranges
    image, fr, _ = load_instructions(lib)
    assert image.symbol_names, "no ELF symbols backfilled from a dwarf-mode build"
    # ELF symbols must align to recovered code ranges (not every symbol is a table entry,
    # e.g. stubs, but many are), and a resolved name must map back to a code range.
    range_pcs = {cr.pc_offset for cr in image.all_ranges}
    aligned = sorted(set(image.symbol_names) & range_pcs)
    assert aligned, "no ELF symbol aligned to a recovered code range"
    nm = image.symbol_names[aligned[0]]
    assert named_ranges(image, fr, nm), f"could not resolve {nm!r} to a code range"


def test_tier1_disassembles_benchwithdraw():
    if not _capstone_available():
        _skip("  SKIP test_tier1_disassembles_benchwithdraw (no capstone)")
    from jadart.disasm import load_instructions, disassemble_function
    image, fr, _ = load_instructions(CLEAN)
    refs = [ref for ref, nr, ow, kt in fr.functions if fr.strings.get(nr) == "benchWithdraw"]
    assert refs, "benchWithdraw not recovered"
    dis = disassemble_function(image, refs[0])
    assert dis, "no code range for benchWithdraw"
    mnems = [m for _a, m, _o in dis]
    # if (amount > balance) return false; balance -= amount; return true;
    assert "cmp" in mnems and "sub" in mnems and "ret" in mnems
    assert "stur" in mnems   # the balance store-back


def test_tier1_call_targets_resolve_to_recovered_names():
    if not _capstone_available():
        _skip("  SKIP test_tier1_call_targets (no capstone)")
    from jadart.disasm import (load_instructions, disassemble_function,
                               function_name_by_pc)
    image, fr, _ = load_instructions(CLEAN)
    refs = [ref for ref, nr, ow, kt in fr.functions if fr.strings.get(nr) == "benchRunAll"]
    assert refs, "benchRunAll not recovered"
    dis = disassemble_function(image, refs[0])
    ann = _ann(image, dis, function_name_by_pc(image, fr))
    called = {note.split("-> ")[1] for _a, _m, _o, note in ann if "-> " in note}
    # benchRunAll invokes the bench functions in sequence
    for expect in ("benchWithdraw", "benchCheckSecret", "benchComputeChecksum"):
        assert expect in called, f"{expect} not resolved as a call target"


def test_disasm_coverage_full_image_including_obfuscated():
    # The instruction table covers the WHOLE image, including --obfuscate-discarded
    # functions (table entries [0, first_code) with no Code object). Disassembling only
    # recovered owners collapsed obf coverage to ~4%; all_ranges must reach ~100% on
    # BOTH builds with no overlaps.
    from jadart.disasm import load_instructions
    for path in (CLEAN, OBF):
        image, fr, _ = load_instructions(path)
        img = len(image.text)
        covered = sum(cr.size for cr in image.all_ranges)
        assert covered >= 0.99 * img, f"coverage {covered/img:.1%} < 99% for {path}"
        srt = image.all_ranges
        overlaps = [i for i in range(len(srt) - 1)
                    if srt[i].pc_offset + srt[i].size > srt[i + 1].pc_offset]
        assert not overlaps, f"{len(overlaps)} overlapping ranges (wrong sizes) in {path}"
    # obf: the discarded functions have no owner but must still be disassemblable
    image, fr, _ = load_instructions(OBF)
    anon = [cr for cr in image.all_ranges if cr.owner_ref == -1]
    assert len(anon) > 5000, "obf discarded functions not exposed for disassembly"
    if _capstone_available():
        from jadart.disasm import disassemble_range
        dis = disassemble_range(image, anon[len(anon) // 2])
        assert dis and all(len(t) == 3 for t in dis), "anonymous range did not disassemble"


def test_tier1_objectpool_loads_resolve_to_strings():
    # benchCheckSecret's whole body is `return input == 'FLUBENCH{str_literal_compare}';`,
    # so it loads exactly one string constant. That literal lives past the 12-bit direct
    # ldr range, so it is reached by a FAR load (add xD,x27,#hi; ldr [xD,#lo]) and its
    # pool offset is 0x10 + idx*8. This is the byte-exact regression guard for the
    # ObjectPool offset (element_offset = 0x10 + idx*8, PP untagged) + far-load handling.
    if not _capstone_available():
        _skip("  SKIP test_tier1_objectpool_loads (no capstone)")
    from jadart.disasm import (load_instructions, disassemble_function,
                               function_name_by_pc, build_pool_map)
    image, fr, _ = load_instructions(CLEAN)
    pool_map = build_pool_map(fr)
    assert len(pool_map) > 100, "ObjectPool string/function map suspiciously small"
    refs = [ref for ref, nr, ow, kt in fr.functions if fr.strings.get(nr) == "benchCheckSecret"]
    assert refs, "benchCheckSecret not recovered"
    dis = disassemble_function(image, refs[0])
    ann = _ann(image, dis, function_name_by_pc(image, fr), pool_map)
    notes = " ".join(note for _a, _m, _o, note in ann)
    assert '"FLUBENCH{str_literal_compare}"' in notes, \
        "far ObjectPool string load did not resolve to the unique flag literal"


def test_a_root_layout_that_does_not_describe_the_binary_names_nothing():
    """Naming a stub after its neighbour is worse than leaving it `sub_0x...`, so a layout
    that does not fit refuses rather than guessing (#234).

    The hazard is a field inserted or dropped ahead of the stub block in a release the
    bundled table was not generated from: every later index shifts by one and each stub
    takes its neighbour's name. The layout says which roots are Code-typed, and the reader
    checks every one of them against the Code objects the fill pass recovered, so a shift
    lands a non-Code where a Code is declared and the whole map is dropped."""
    from types import SimpleNamespace
    from jadart.disasm import load_instructions
    from jadart.objstore import RootLayout, stub_names
    image, fr, hdr = load_instructions(CLEAN)
    real = hdr.epoch.roots
    assert len(stub_names(image, fr, SimpleNamespace(roots=real))) == 76
    shifted = RootLayout(count=real.count + 1,
                         stubs={i + 1: nm for i, nm in real.stubs.items()},
                         unnamed=frozenset(i + 1 for i in real.unnamed))
    claims_a_class = RootLayout(count=real.count, unnamed=real.unnamed,
                                stubs={**real.stubs, 0: "Throw"})
    for bad in (shifted, claims_a_class):
        assert stub_names(image, fr, SimpleNamespace(roots=bad)) == {}
    # and nothing to name with is not an error either: that is every epoch before #234
    assert stub_names(image, fr, None) == {}
    assert stub_names(image, fr, SimpleNamespace(roots=None)) == {}


def test_32_bit_target_resolves_and_sizes_correctly():
    # armeabi-v7a is claimed now. Three quantities follow the word size rather than being
    # constants, and each one silently corrupts a different pass when it is wrong.
    from jadart import versions
    p = versions.resolve(KNOWN_HASH, "product arm android no-compressed-pointers")
    assert p is not None and p.arch.word_size == 4 and not p.arch.compressed

    a32, a64c, a64u = p.arch, versions.Arch("arm64", 8, True), versions.Arch("arm64", 8, False)

    # the header is one machine word, so a 32-bit instance has one header slot, not two;
    # too many slots eats the object's first fields
    assert (a32.instance_header_words, a64c.instance_header_words,
            a64u.instance_header_words) == (1, 2, 1)

    # ReadWordWith32BitReads loops kBitsPerWord/kBitsPerInt32, reading two 32-bit words
    # on a 32-bit target overruns every unboxed field by four bytes
    assert (a32.read32_per_word, a64c.read32_per_word) == (1, 2)

    # objects align to two words
    assert (a32.object_alignment_log2, a64c.object_alignment_log2) == (3, 4)

    # and a heap String's data starts after a header that is rounded up to a word: the
    # 64-bit compressed case is 16 because of that rounding, not because of field widths
    from jadart.disasm import _string_header_size
    assert _string_header_size(8, 4) == 16
    assert _string_header_size(8, 8) == 16
    assert _string_header_size(4, 4) == 12


def test_symbol_lookup_accepts_what_a_person_types():
    # Two things a CTF actually needs, both found by using the tool on real challenges.
    from jadart.disasm import _parse_addr

    # An address, because AOT emits closures anonymously: the lambda passed to `map` has
    # no name anywhere, and in one challenge it was the function holding the transform.
    assert _parse_addr("0xfea30") == 0xfea30
    assert _parse_addr(".text+0xfea30") == 0xfea30
    assert _parse_addr("1044") == 1044
    # and a name is not an address, whatever it looks like
    for s in ("computeFlag", "0xzz", "", "main", "_onButtonPressed@19445826"):
        assert _parse_addr(s) is None

    # A bare private name. Dart mangles library-private identifiers with a per-library
    # suffix, so the handler is `_onButtonPressed@19445826` and nobody can guess 19445826.
    # The stem must match it, without `foo` also matching `foobar`.
    import re
    stem = "_onButtonPressed"
    assert re.match(re.escape(stem) + r"@", "_onButtonPressed@19445826")
    assert not "_onButtonPressedTwice".startswith(stem + "@")


def test_snapshot_kind_matches_the_vm_enum():
    """Every Flutter release snapshot is kFullAOT, and jadart called them all kModule.

    Snapshot::Kind (snapshot.h) is kFull, kFullCore, kFullJIT, kFullAOT, then kModule in
    3.11 and kNone below it. The table here omitted kFullCore, so every value from 1 up
    was shifted by one and kind 3 printed as "kModule" in `info`, in the export header and
    in anything quoting them.

    The mislabel also misleads about the format itself. LibraryPrefix serialises `name`
    and `imports` under kFullAOT but is UNREACHABLE under kModule (raw_object.h:2891), so
    reading the label at face value makes that cluster's grammar look underivable. It is
    how the missing grammar stayed missing.
    """
    from jadart import versions
    from jadart.snapshot import KIND, KIND_MERGED, SnapshotHeader
    assert KIND[0] == "kFull"
    assert KIND[1] == "kFullCore"
    assert KIND[2] == "kFullJIT"
    assert KIND[3] == "kFullAOT"
    # Index 4 is kModule from 3.11 and kNone before it. Reporting either would be a guess
    # on half the supported range, and no release binary reaches it.
    assert 4 not in KIND

    def named(k, epoch):
        return SnapshotHeader("isolate", 0, k, "", "", 0, 0, 0, 0, 0, None,
                              epoch).kind_name
    old = versions._EPOCHS[KNOWN_HASH]
    assert named(3, old) == "kFullAOT"
    assert named(4, old).startswith("?"), "an ambiguous kind must not be given a name"

    # Dart 3.13 dropped kFullCore with the vm snapshot it described (snapshot.h at
    # 3.13.0), so a release AOT snapshot is kind 2 there, the number that meant kFullJIT
    # in every release before it. Naming it from the older enum called a real app's
    # snapshot a JIT one.
    new = versions._EPOCHS["0451907c2eaa8467e848c0067bfe8ed4"]
    assert KIND_MERGED == {0: "kFull", 1: "kFullJIT", 2: "kFullAOT", 3: "kModule"}
    assert (named(2, new), named(3, new)) == ("kFullAOT", "kModule")
    assert named(2, old) == "kFullJIT"
    # With no epoch (`info --lenient` on a hash nothing has placed) the number settles a
    # name only where both enums give it the same one.
    assert [named(k, None) for k in range(5)] == ["kFull", "?1", "?2", "?3", "?4"]

    # And the binaries agree: a Flutter release AOT snapshot is kind 3, on every epoch.
    if not os.path.exists(CLEAN):
        _skip("  SKIP kind-vs-binary half (no corpus)")
    from jadart.disasm import load_instructions
    _img, _fr, hdr = load_instructions(CLEAN)
    assert hdr.kind == 3 and hdr.kind_name == "kFullAOT", hdr.kind_name


def test_a_const_list_in_the_pool_resolves_to_its_elements():
    """A table lookup is only half an answer without the table.

    The fill pass reads every element of every Array to stay in step with the stream and
    used to drop them, so a decompiled loop showed the arithmetic over `pool_0xb970[i]`
    and nothing anywhere said what was in it. For const DATA, a keystream, an S-box, a
    table of magic constants, that is the half that matters, and Dart puts all of it in
    Arrays, so keeping the refs covers the general case rather than one shape.

    Pinned on two lists the Dart SDK itself carries, so the expectation does not depend on
    anything we wrote."""
    if not _capstone_available():
        _skip("  SKIP test_a_const_list_in_the_pool_resolves_to_its_elements")
    from jadart.disasm import load_instructions, const_lists

    image, fr, _hdr = load_instructions(CLEAN)
    lists = const_lists(fr, getattr(image, "arch", None))
    assert lists, "no const list resolved at all"
    found = list(lists.values())
    assert ["ANY", "IPv4", "IPv6", "Unix"] in found, (
        f"InternetAddressType's names did not come back: {found}")
    assert ["method", "getter", "setter", "getter or setter", "variable"] in found, found
    ints = [v for v in found if v and all(isinstance(x, int) for x in v)]
    assert ints, "no all-int table resolved"


def test_a_const_list_with_an_element_it_cannot_name_resolves_to_nothing():
    """All or nothing, per list.

    An element that is neither an int nor a string is an object this cannot name, and a
    list printed with holes in it invites the reader to read the holes as zeroes. Refusing
    the whole list says the honest thing instead."""
    from jadart.disasm import _const_elems

    class Fr:
        arrays = {1: (10, 11), 2: (10, 99), 3: ()}
        smi_values = {10: 7}
        strings = {11: "x"}

    fr = Fr()
    assert _const_elems(fr, 1) == [7, "x"], "a resolvable list did not come back"
    assert _const_elems(fr, 2) is None, "ref 99 names nothing, so the list must be refused"
    assert _const_elems(fr, 3) is None, "an empty array is not a table"
    assert _const_elems(fr, 4) is None, "a ref that is not an array at all"


def test_a_long_const_list_is_named_rather_than_spelled_at_every_use():
    """Inlining the table was tried and is worse than not resolving it.

    A 47-byte keystream printed in full at each of the three places the loop indexed it
    turned a readable body into three copies of the data. Short lists stay inline, because
    a five-element list IS the answer; past that the label carries the length and the pool
    offset, and `jadart.constants()` hands back the elements under that same offset."""
    from jadart.disasm import _const_list, _LIST_INLINE

    class Fr:
        arrays = {1: tuple(range(100, 100 + _LIST_INLINE)),
                  2: tuple(range(100, 100 + _LIST_INLINE + 1))}
        smi_values = {k: k - 100 for k in range(100, 200)}
        strings = {}

    fr = Fr()
    short = _const_list(fr, 1, 0x40)
    assert short.startswith(f"const[{_LIST_INLINE}]{{") and "@" not in short, short
    assert str(_LIST_INLINE - 1) in short, f"the last element is missing: {short}"

    long_ = _const_list(fr, 2, 0xb9b0)
    assert long_.startswith(f"const[{_LIST_INLINE + 1}] @0xb9b0{{"), long_
    assert long_.endswith(", ...}"), long_
    assert len(long_) < len(", ".join(str(i) for i in range(_LIST_INLINE + 1))) + 40, (
        f"the long form is not actually shorter: {long_}")


_LISTED = re.compile(r'"((?:[^"\\]|\\.)*)"|(-?0x[0-9a-f]+)')
_ESCAPE = re.compile(r'\\(?:x([0-9a-f]{2})|u([0-9a-f]{4})|U([0-9a-f]{8})|(.))')
_SIMPLE = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"'}


def _unescape(s):
    """printable() and quoted() undone: the text the binary holds."""
    def one(m):
        code = m.group(1) or m.group(2) or m.group(3)
        if code:
            return chr(int(code, 16))
        assert m.group(4) in _SIMPLE, f"no such escape: {m.group(0)!r}"
        return _SIMPLE[m.group(4)]
    return _ESCAPE.sub(one, s)


def _read_listing(body):
    """A `constants` line's elements with strings unescaped, or an AssertionError."""
    out, pos = [], 0
    while True:
        m = _LISTED.match(body, pos)
        assert m, f"no element starts at column {pos}: {body!r}"
        s, n = m.groups()
        out.append(_unescape(s) if s is not None else int(n, 16))
        pos = m.end()
        if pos == len(body):
            return out
        assert body.startswith(", ", pos), f"no separator at column {pos}: {body!r}"
        pos += 2


def test_a_const_list_listing_keeps_its_elements_apart():
    """`constants` and constants.txt print each string element quoted, as the label does.

    They printed strings bare, so `["a, b"]` read as two elements, `"0x10"` as the int
    0x10, and an empty string as a gap. The count in front could show a mismatch, but no
    reader, and no agent, could get the elements back."""
    import contextlib
    import io
    import tempfile
    from types import SimpleNamespace
    from unittest import mock
    from jadart import cli, disasm

    crafted = ["a, b", "0x10", "", 'say "hi", x', 0x10, -3, "Unix",
               'a\\", "b', "\\", "tab\tand\nline\u202e\ud800"]
    loaded = (SimpleNamespace(arch=None), None, None)
    with mock.patch.object(disasm, "load_instructions", lambda _p: loaded), \
            mock.patch.object(disasm, "const_lists", lambda *_: {0x40: crafted}):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["constants", CLEAN])
    assert rc == 0, buf.getvalue()
    off, count, body = buf.getvalue().rstrip("\n").split("\t")
    assert (off, count) == ("0x40", f"[{len(crafted)}]"), buf.getvalue()
    assert _read_listing(body) == crafted, body

    if not _capstone_available():
        _skip("  SKIP the constants.txt half (no capstone)")
    from jadart.export import export
    real = disasm.const_lists
    with tempfile.TemporaryDirectory() as out, \
            mock.patch.object(disasm, "const_lists",
                              lambda fr, arch=None: {**real(fr, arch), 0x1: crafted}):
        export(CLEAN, out, tier=1)
        lines = open(os.path.join(out, "constants.txt"), encoding="utf-8").read()
    rows = [ln.split("\t") for ln in lines.splitlines()]
    got = {off: _read_listing(body) for off, _n, body in rows}
    assert got["0x1"] == crafted, got["0x1"]
    assert got["0x5610"] == ["ANY", "IPv4", "IPv6", "Unix"], got["0x5610"]
    for off, n, _body in rows:
        assert n == f"[{len(got[off])}]", f"{off} says {n} but lists {len(got[off])}"


def test_a_crafted_pool_resolves_each_const_list_once():
    """A pool naming one Array from every slot cost slots times elements to resolve, in
    `constants` and in every command that labels the pool (#91).

    No Array in the fixtures or the corpus is named from two slots, but nothing in the
    stream stops it: 3,000 slots reaching one 3,000-element Array took 0.34s to label,
    and the time grew as the product. Each Array is resolved once now, and the slots
    reaching it share it."""
    from types import SimpleNamespace
    from jadart.disasm import build_pool_map, const_lists

    class Counted(dict):
        reads = 0

        def get(self, k, d=None):
            Counted.reads += 1
            return dict.get(self, k, d)

    P = N = 300
    fr = SimpleNamespace(pool=[("ref", 1)] * P, arrays={1: tuple(range(10, 10 + N))},
                         smi_values=Counted({k: k for k in range(10, 10 + N)}),
                         strings={}, functions=[], names={})
    lists = const_lists(fr)
    assert len(lists) == P and Counted.reads == N, Counted.reads
    first = next(iter(lists.values()))
    assert all(v is first for v in lists.values()), "slots reaching one Array share it"
    Counted.reads = 0
    assert len(build_pool_map(fr)) == P and Counted.reads == N, Counted.reads


def _rodata_fill(blob: bytes, *offset_lists):
    """walk_fill over one RO data String cluster per offset list, and nothing else."""
    from types import SimpleNamespace
    from jadart.clusters import RODATA, Cluster
    from jadart.fillwalk import walk_fill

    clusters, ref = [], 100
    for i, offsets in enumerate(offset_lists):
        clusters.append(Cluster(index=i, cid=80, canonical=False, immutable=True,
                                pattern=RODATA, count=len(offsets), start_ref=ref,
                                stop_ref=ref + len(offsets), alloc_start=0, alloc_end=0,
                                rodata_offsets=list(offsets), name="OneByteStringCid"))
        ref += len(offsets)
    epoch = SimpleNamespace(num_predefined_cids=1, fill_overrides=None,
                            cid_table=SimpleNamespace(num_predefined=1,
                                                      cid=lambda name: 81))
    return walk_fill(SimpleNamespace(data=blob, pos=0), clusters, epoch).strings


def _rodata_image(*strings):
    """A file whose RO data image (at 64) holds each (offset, length, claimed) String:
    its tags and its claimed length at `offset`, its characters after the header."""
    import struct
    from jadart.disasm import _string_header_size
    head = _string_header_size(8, 8)
    blob = bytearray(64 + max(off + head + n for off, n, _c in strings))
    struct.pack_into("<q", blob, 4, 64 - 4)          # Snapshot::length(), image at 64
    for off, n, claimed in strings:
        blob[64 + off + head:64 + off + head + n] = b"A" * n
    for off, n, claimed in strings:                  # headers last: they may overlap
        struct.pack_into("<I", blob, 64 + off, 80 << 12)
        struct.pack_into("<Q", blob, 64 + off + 8, claimed << 1)
    return bytes(blob), head


def test_refs_on_one_rodata_string_share_one_decode():
    """A RO data String cluster gives its offsets as deltas, and 0 is a valid one, so a
    crafted cluster can put any number of refs on one long string. Each ref decoded its
    own copy: 3,000 refs on one 20,000 character string made a 60 MB fill from 23 KB, and
    the once-per-string caches downstream saw 3,000 strings (#91). One decode per
    offset now, shared by the refs and across the clusters of one fill."""
    blob, _head = _rodata_image((0, 5000, 5000))
    strings = _rodata_fill(blob, [0] * 300, [0] * 300)
    assert len(strings) == 600 and strings[100] == "A" * 5000, len(strings)
    assert len({id(v) for v in strings.values()}) == 1, (
        f"{len({id(v) for v in strings.values()})} copies of one string")


def test_rodata_strings_that_overlap_are_refused():
    """Strings 16 bytes apart, each claiming to run to the end of the image, decoded the
    same bytes once per string: a 33 KB file filled 34M characters and `constants` on
    one list of them printed 127 MB (#91). Strings that do not overlap cannot come to
    more characters than the file has bytes, so past that the fill refuses the file."""
    import pytest
    from jadart.fillwalk import FillError

    n = 2048
    blob, head = _rodata_image(*[(16 * k, n - 16 * k, n - 16 * k) for k in range(64)])
    with pytest.raises(FillError, match="RO data strings overlap"):
        _rodata_fill(blob, [16 * k for k in range(64)])
    # The same image read as strings that do not overlap is fine.
    apart = _rodata_fill(blob, [0])
    assert apart[100] == blob[64 + head:64 + head + n].decode("latin-1"), len(apart[100])


def test_a_list_label_cuts_a_long_string_like_a_literal():
    """A string in a `const[N]{...}` label was printed whole, where the same string in its
    own slot is cut at 200, so one long string cost its length at every slot and every
    use site that named the list (#92)."""
    from types import SimpleNamespace
    from jadart.disasm import build_pool_map
    from jadart.fill import quoted

    long_ = "L" * 5000
    fr = SimpleNamespace(pool=[("ref", 1), ("ref", 2), ("ref", 3)],
                         arrays={2: (1, 10), 3: (1,) * 7}, strings={1: long_},
                         smi_values={10: 3}, functions=[], names={})
    cut = quoted(long_, 200)
    assert build_pool_map(fr) == {0x10: cut, 0x18: f"const[2]{{{cut}, 3}}",
                                  0x20: f"const[7] @0x20{{{cut}, {cut}, {cut}, ...}}"}


def test_static_bit_is_calibrated_not_hardcoded():
    """StaticBit sits at ModifierBits::kNextBit, three derived widths deep, so a hardcoded
    position would silently mislabel every method if any of them moved. It is solved for
    instead, against function kinds whose staticness the SDK fixes by definition."""
    from jadart.disasm import load_instructions
    from jadart.program import static_bit, static_function_refs
    for path in (CLEAN, OBF):
        _img, fr, _h = load_instructions(path)
        b = static_bit(fr)
        assert b == 16, f"{path}: calibrated to {b}, expected 16 on this corpus"
        refs = static_function_refs(fr)
        assert refs, "no static functions identified at all"
        assert len(refs) < len(fr.functions), "every function came back static"


def test_only_a_function_without_the_static_bit_is_handed_this():
    """The rule over every range of both fixtures, as every surface asks it: `this` for a
    range whose Code a non-static Function owns, and for nothing else. 1,345 ranges of
    the clean fixture have another owner (a Class, a type or null, the stubs) and 7,950
    of the obf one, which adds the 6,421 with no Code object and the 185 whose owner is
    the Smi left for a dropped Function."""
    from jadart.disasm import load_instructions
    from jadart.program import (instance_function_refs, receiver_for,
                                static_function_refs)
    for path, others in ((CLEAN, 1345), (OBF, 7950)):
        image, fr, _h = load_instructions(path)
        funcs = {r for r, _n, _o, _k in fr.functions}
        static = static_function_refs(fr)
        inst = instance_function_refs(fr)
        assert inst == funcs - static and static
        n = 0
        for cr in image.all_ranges:
            got = receiver_for(cr.owner_ref, instance_refs=inst)
            if cr.owner_ref in funcs:
                assert got == ({} if cr.owner_ref in static else {"x1": "this"}), cr
            else:
                assert got == {}, cr
                n += 1
        assert n == others, (path, n)


def test_capstone_decodes_every_word_the_word_reader_reads():
    # The word reader is exact on two facts, both measured on sixteen arm64 binaries from
    # Dart 2.19.6 to 3.12.2 and held here on the fixtures. Capstone decodes every word of
    # every range: were it to stop early, a `bl` after that point would be in the words and
    # missing from the old graph. And _word_load and _word_add_pp say exactly what the
    # decoded path reads out of capstone's text, for every instruction, in both directions.
    _needs_capstone()
    import struct
    from jadart.disasm import (load_instructions, disassemble_range, MAX_INSNS, _word_load,
                               _word_add_pp, _mem_base_disp, _add_imm_from_pp)
    reg = {**{f"x{i}": i for i in range(31)}, "sp": 31}
    for path in (CLEAN, OBF):
        if not os.path.exists(path):
            raise unittest.SkipTest(f"no fixture at {path}")
        image, _fr, _hdr = load_instructions(path)
        for cr in image.all_ranges:
            span = len(image.text[cr.pc_offset:cr.pc_offset + (cr.size or 512)])
            dis = disassemble_range(image, cr)
            assert len(dis) == min(span // 4, MAX_INSNS), cr
            for addr, mn, op in dis:
                w = struct.unpack_from("<I", image.text, addr)[0]
                md = _mem_base_disp(op or "") if mn in ("ldr", "ldur") else None
                assert _word_load(w) == ((reg[md[0]], md[1]) if md else None), (hex(addr), op)
                fa = _add_imm_from_pp(op or "") if mn == "add" else None
                assert _word_add_pp(w) == ((reg[fa[0]], fa[1]) if fa else None), (hex(addr), op)


def test_the_word_reader_finds_what_a_full_scan_finds():
    # A64Words finds its candidates with byte slicing and a regex rather than a loop, which
    # is the whole speed of it and also the easy place to be off by one byte. Checked
    # against the obvious word by word scan, and the load offsets against hand encodings.
    import struct
    from jadart.disasm import load_instructions, A64Words, _word_loads_x
    if not os.path.exists(CLEAN):
        raise unittest.SkipTest("no fixture")
    image, _fr, _hdr = load_instructions(CLEAN)
    words = A64Words(image.text)
    every = struct.unpack_from(f"<{len(image.text) // 4}I", image.text)
    want = [i for i, w in enumerate(every)
            if (w & 0xFC000000) == 0x94000000 or (w >> 24) == 0xD6
            or ((w >> 5) & 31) in (21, 27)]
    assert list(words.candidates) == want
    assert list(words.words) == list(every)

    # the far-base forget rule keys on the first operand capstone prints, `xN` or not
    ldr_x = 0xF9400000 | (3 << 10) | (27 << 5) | 1          # ldr x1, [x27, #24]
    ldur_x = 0xF8400000 | (0x1F8 << 12) | (16 << 5) | 2     # ldur x2, [x16, #-8]
    ldr_d = 0xFD400000 | (2 << 10) | (16 << 5) | 0          # ldr d0, [x16, #16]
    ldr_w = 0xB9400000 | (1 << 10) | (27 << 5) | 3          # ldr w3, [x27, #4]
    str_x = 0xF9000000 | (3 << 10) | (27 << 5) | 1          # str x1, [x27, #24]
    assert _word_loads_x(ldr_x) and _word_loads_x(ldur_x)
    assert not (_word_loads_x(ldr_d) or _word_loads_x(ldr_w) or _word_loads_x(str_x))


# ── addresses: what gets printed, and what is accepted back ──────────────────────

def test_lift_and_disasm_print_all_of_a_long_function(monkeypatch):
    """`hash` is 4,790 instructions. `export` cuts it at 4,000 and says TRUNCATED, and
    `lift` and `disasm` cut it at the same place and said nothing, so no command
    printed its last 790 instructions. The one function asked for is printed whole."""
    _needs_capstone()
    import json
    import jadart
    from helpers import CLEAN_X64, _fresh
    from jadart.disasm import MAX_INSNS, every_insn, load_instructions
    image, _fr, _hdr = load_instructions(CLEAN)
    cr = next(c for c in image.all_ranges if c.size == 19160)
    assert cr.size // 4 == 4790 > MAX_INSNS and every_insn(cr) > 4790
    at = hex(image.anchor_va + cr.pc_offset)
    last = image.anchor_va + cr.pc_offset + cr.size - 4
    rc, out, _err = _fresh(["-j", "disasm", CLEAN, at])
    rows = json.loads(out)["functions"][0]["instructions"]
    assert rc == 0 and len(rows) == 4790 and rows[-1]["va"] == last
    rc, out, _err = _fresh(["disasm", CLEAN, at])
    assert out.count("\n") == 4792 and f"  0x{last:x}  " in out
    rc, out, _err = _fresh(["lift", CLEAN, at])
    assert rc == 0 and "TRUNCATED" not in out and len(out.splitlines()) > 1800
    whole = jadart.decompile(CLEAN, at)[0]["body"]
    assert whole == [ln.strip() for ln in out.splitlines()[1:-1]]
    rc, out, _err = _fresh(["disasm", CLEAN, at, "--graph"])
    assert f"..0x{last + 4:x}" in out
    # x86_64 rows are of any length: the last one ends where the range does.
    image, _fr, _hdr = load_instructions(CLEAN_X64)
    cr = max(image.all_ranges, key=lambda c: c.size)
    at = hex(image.anchor_va + cr.pc_offset)
    rows = json.loads(_fresh(["-j", "disasm", CLEAN_X64, at])[1]
                      )["functions"][0]["instructions"]
    assert len(rows) > MAX_INSNS
    end = image.anchor_va + cr.pc_offset + cr.size
    assert rows[-1]["va"] < end <= rows[-1]["va"] + 15
    # A class listing keeps the cut, and now says how to see the rest.
    import sys
    program = sys.modules["jadart.program"]   # jadart.program is a function too
    head = "  hash(...) {  // 0x224384, 19160 bytes, TRUNCATED: 4000 of 4790 instructions"
    text = "\n".join(["class Object {", head, "    return;", "  }",
                      "  f() {  // 0x1000, 8 bytes", "    g(\"// 0x1, 2 bytes, "
                      "TRUNCATED: 1 of 2 instructions\");", "  }", "}"])
    monkeypatch.setattr(program, "decompile_class", lambda *a, **kw: text)
    rc, out, err = _fresh(["decompile", CLEAN, "Object"])
    assert rc == 0 and out == text + "\n"
    assert "// 1 body is cut at 4,000 instructions" in err and " 0x224384` prints" in err
    assert json.loads(_fresh(["-j", "decompile", CLEAN, "Object"])[1])["cut"] == [
        "0x224384"]
    monkeypatch.setattr(program, "decompile_class", lambda *a, **kw: "class A {\n}")
    rc, out, err = _fresh(["decompile", CLEAN, "A"])
    assert err == "" and json.loads(_fresh(["-j", "decompile", CLEAN, "A"])[1]
                                    )["cut"] == []


def test_printed_address_is_the_virtual_address_not_a_text_offset():
    """The address every command prints is `anchor + pc_offset`.

    It used to print `.text+<pc_offset>`, and the number was never an offset into `.text`:
    that section also holds the VM instructions image in front of the isolate one, so the
    label named code 0x16a80 earlier on the clean fixture, inside a different function.
    Pasting it into IDA, Ghidra, radare2 or Frida landed in the wrong place."""
    _needs_capstone()
    import io
    import contextlib
    from jadart import cli
    from jadart.disasm import load_instructions
    image, _fr, _hdr = load_instructions(CLEAN)
    assert image.anchor_va == 0x136A80

    for argv in (["functions", CLEAN, "-n", "5"],
                 ["disasm", CLEAN, "benchWithdraw"],
                 ["lift", CLEAN, "benchWithdraw"],
                 ["decompile", CLEAN, "BenchAccount"]):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(argv)
        out = buf.getvalue()
        assert rc == cli.EXIT_OK, out
        assert ".text+" not in out, f"{argv[0]} still prints a .text+ label:\n{out[:400]}"
    # benchWithdraw's real address, and the bytes there are its prologue
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        cli.main(["disasm", CLEAN, "benchWithdraw"])
    out = buf.getvalue()
    assert "0x1eebac" in out, out
    assert "ldur" in out and "x3, [x1, #7]" in out.replace("  ", " "), out


def test_branch_targets_inside_disasm_are_addresses_too():
    """A branch target in the listing is an address someone reads off and uses, so it is
    the virtual address. capstone renders it as a pc_offset, which next to virtual
    addresses would read as one."""
    from jadart.disasm import load_instructions, rebase_operand
    image, _fr, _hdr = load_instructions(CLEAN)
    base = image.anchor_va
    # real rows of the clean fixture: benchWithdraw's b.le, benchRunAll's bl
    assert rebase_operand(image, 0xB8134, "#0xb8140") == f"0x{base + 0xB8140:x}"
    assert rebase_operand(image, 0xB7DCC, "#0x10dd4") == f"0x{base + 0x10DD4:x}"
    # a register branch and a non-branch are left as capstone printed them
    assert rebase_operand(image, 0xB7E5C, "x2") == "x2"
    assert rebase_operand(image, 0xB8138, "x0, x22, #0x30") == "x0, x22, #0x30"
    # the word at 0xb8134 names 0xb8140; a printed number that disagrees is not trusted
    assert rebase_operand(image, 0xB8134, "#0xb8144") == "#0xb8144"


def test_a_printed_address_reads_back_as_the_thing_it_named():
    """Anything jadart prints can be pasted back and reaches what it named.

    The pc_offset and virtual-address readings of a bare number overlap, because the image
    is longer than the address it starts at: 2506 of the clean fixture's addresses sit in
    that window. Preferring the pc_offset there meant `disasm` printed `0x13ef44` inside
    `FormatException.` and pasting it back returned `sub_0x13ee74`, a different function,
    with nothing saying so. That is the defect this whole change exists to remove, so the
    address reading wins inside the image and the prefixes keep meaning the pc_offset."""
    _needs_capstone()
    import io
    import contextlib
    import re as _re
    from jadart import cli
    from jadart.disasm import load_instructions, _parse_addr, named_ranges
    from jadart.errors import InputError
    image, fr, _hdr = load_instructions(CLEAN)

    # the exact case the reviewer found: an instruction address in the middle of a range
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        cli.main(["disasm", CLEAN, "FormatException."])
    out = buf.getvalue()
    printed = [int(m, 16) for m in _re.findall(r"^  0x([0-9a-f]+)", out, _re.M)]
    assert len(printed) > 2
    head = named_ranges(image, fr, "FormatException.")[0][1]
    for addr in printed[:5]:
        got = named_ranges(image, fr, f"0x{addr:x}")
        assert got and got[0][1].pc_offset == head.pc_offset, (
            f"0x{addr:x} was printed inside FormatException. but reads back as "
            f"pc_offset 0x{got[0][1].pc_offset:x}")

    # and every range start round-trips through the address it is printed as
    for cr in list(image.all_ranges)[:400]:
        assert _parse_addr(f"0x{image.anchor_va + cr.pc_offset:x}", image) == cr.pc_offset

    # the older spellings still mean a pc_offset, so anything written against them works
    want = 0xB812C
    for spelling in (f".text+0x{want:x}", f"isolate+0x{want:x}", f"+0x{want:x}"):
        assert _parse_addr(spelling, image) == want, spelling
    # `va+` forces the address reading, and refuses a number outside the image
    assert _parse_addr(f"va+0x{image.anchor_va + want:x}", image) == want
    with pytest.raises(InputError):
        _parse_addr("va+0x10", image)
    # a number below the image is only ever a pc_offset
    assert _parse_addr("0x2414", image) == 0x2414


def test_json_carries_va_beside_every_pc_offset():
    """Anything with a `pc_offset` also has the `va` for it, so a caller never has to know
    about the anchor to get an address."""
    _needs_capstone()
    import io
    import json as _json
    import contextlib
    from jadart import cli
    from jadart.disasm import load_instructions
    image, _fr, _hdr = load_instructions(CLEAN)

    def walk(node, out):
        if isinstance(node, dict):
            if "pc_offset" in node:
                out.append(node)
            for v in node.values():
                walk(v, out)
        elif isinstance(node, list):
            for v in node:
                walk(v, out)

    for argv in (["functions", CLEAN, "-n", "5", "-j"],
                 ["disasm", CLEAN, "benchWithdraw", "-j"],
                 ["lift", CLEAN, "benchWithdraw", "-j"],
                 ["xrefs", CLEAN, "function", "benchWithdraw", "-j"],
                 ["xrefs", CLEAN, "string", "flag", "-j"]):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cli.main(argv)
        found = []
        walk(_json.loads(buf.getvalue()), found)
        assert found, argv
        for node in found:
            assert "va" in node, f"{argv[0]}: a pc_offset with no va: {node}"
            assert node["va"] == image.anchor_va + node["pc_offset"], argv


def test_an_undecodable_word_does_not_hide_the_rest_of_a_range():
    """capstone stops at a word it cannot decode; the range must not stop with it.

    Everything after such a word used to be gone from `disasm`, `lift`, `decompile`,
    `export` and the call graph, with nothing marking the cut, so a range whose second
    word was junk read as a complete one-instruction function. The word is emitted as
    `.word 0x...` and decoding continues after it, which is what objdump does and what the
    lifter already does with an instruction it cannot model."""
    if not _capstone_available():
        _skip("  SKIP test_an_undecodable_word_does_not_hide_the_rest_of_a_range (no capstone)")
    from jadart.disasm import disassemble_range, UNDECODABLE
    # the issue's reproduction: bl, a word capstone rejects, bl, ret
    image, cr = _image_of([0x94000004, 0xFFFFFFFF, 0x94000005, 0xD65F03C0])
    out = disassemble_range(image, cr)
    assert len(out) == 4, out
    assert [mn for _a, mn, _o in out] == ["bl", UNDECODABLE, "bl", "ret"], out
    assert out[1] == (4, UNDECODABLE, "0xffffffff"), out[1]
    # both calls are present, which is the whole point: the second one used to vanish
    assert sum(1 for _a, mn, _o in out if mn == "bl") == 2

    # several bad words, including one at the very start and two in a row
    image, cr = _image_of([0xFFFFFFFF, 0xFFFFFFFF, 0xD65F03C0])
    out = disassemble_range(image, cr)
    assert [mn for _a, mn, _o in out] == [UNDECODABLE, UNDECODABLE, "ret"], out

    # a range that is entirely undecodable comes back as words, not as nothing
    image, cr = _image_of([0xFFFFFFFF] * 3)
    out = disassemble_range(image, cr)
    assert len(out) == 3 and all(mn == UNDECODABLE for _a, mn, _o in out), out

    # the addresses stay the range's own pc_offsets, one word apart
    assert [a for a, _m, _o in out] == [0, 4, 8]


def test_the_cap_still_applies_across_undecodable_words():
    """MAX_INSNS bounds the output however many bad words the range holds.

    The resynchronisation loop is driven by a count out of the snapshot, so a crafted
    range of nothing but bad words must not be able to make it emit more rows than the cap
    every other path obeys."""
    if not _capstone_available():
        _skip("  SKIP test_the_cap_still_applies_across_undecodable_words (no capstone)")
    from jadart.disasm import disassemble_range
    image, cr = _image_of([0xFFFFFFFF] * 50)
    assert len(disassemble_range(image, cr, max_insns=10)) == 10
    # and a mixture, so the cap is reached from inside the loop rather than the first pass
    image, cr = _image_of([0xD503201F, 0xFFFFFFFF] * 25)      # nop, bad, nop, bad, ...
    assert len(disassemble_range(image, cr, max_insns=7)) == 7


def test_a_tail_shorter_than_one_word_is_not_an_instruction():
    """A range whose size is not a whole number of words stops at the last whole one."""
    if not _capstone_available():
        _skip("  SKIP test_a_tail_shorter_than_one_word_is_not_an_instruction (no capstone)")
    from jadart.disasm import disassemble_range, InstrImage, CodeRange, UNDECODABLE
    image, _cr = _image_of([0xFFFFFFFF, 0xD65F03C0])
    short = CodeRange(pc_offset=0, size=6, owner_ref=-1)       # one word and a half
    out = disassemble_range(image, short)
    assert out == [(0, UNDECODABLE, "0xffffffff")], out


def test_real_binaries_that_carry_an_undecodable_word():
    """Three arm32 corpus builds hold one such word each, in the middle of real code.

    The issue expected none of the corpus to contain one, which holds for the arm64
    fixtures this repo ships. It is not true of arm32: `0xe7100c13` appears in
    2.19.6, 3.0.6 and 3.1.5, and everything after it in those functions was being
    dropped. Skips when the corpus is not checked out."""
    if not _capstone_available():
        _skip("  SKIP test_real_binaries_that_carry_an_undecodable_word (no capstone)")
    import glob
    from jadart.disasm import load_instructions, disassemble_range, UNDECODABLE
    found = sorted(glob.glob(os.path.join(CORPUS, "arm32-2.19.6", "libapp.so")))
    if not found:
        _skip("  SKIP test_real_binaries_that_carry_an_undecodable_word (no corpus)")
    image, _fr, _hdr = load_instructions(found[0])
    hits = []
    for cr in image.all_ranges:
        rows = disassemble_range(image, cr)
        bad = [i for i, (_a, mn, _o) in enumerate(rows) if mn == UNDECODABLE]
        if bad:
            hits.append((cr, rows, bad))
    assert hits, "arm32-2.19.6 carries undecodable words"
    for cr, rows, bad in hits:
        # the range decodes to exactly its own length, not to the first bad word
        assert len(rows) == cr.size // 4, (hex(cr.pc_offset), len(rows), cr.size // 4)
        # and there is real code after the bad word, which is what used to be lost
        assert bad[0] < len(rows) - 1


def test_a_container_listing_escapes_the_names_it_was_given(tmp_path):
    """A container's member paths, its ABI directories and the package names in NOTICES
    are the container's to choose, and assets.txt, container.txt and dependencies.txt
    listed them as they were (#78)."""
    import gzip
    import zipfile
    import unicodedata
    from jadart import cli
    _needs_capstone()                    # export decodes the code as well
    if not os.path.exists(CLEAN):
        _skip("  SKIP test_a_container_listing_escapes_the_names_it_was_given"
              " (no fixture)")
    apk = tmp_path / "app.apk"
    notices = ("pkg\x1b[31m\u202e\n\nlicence\n" + "-" * 80 + "\nother\n\nlicence\n")
    with zipfile.ZipFile(apk, "w") as z:
        z.write(CLEAN, "lib/arm64-v8a/libapp.so")
        z.writestr("lib/x86\u202e_64/libapp.so", b"not read")
        z.writestr("assets/flutter_assets/evil\x1b[31m.txt", b"hello")
        # a key by its header, so summary.txt lists it under "worth a look"
        z.writestr("assets/flutter_assets/a\u202egnp.key\x1b[31m",
                   b"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n")
        z.writestr("assets/flutter_assets/NOTICES.Z", gzip.compress(notices.encode()))
    out = tmp_path / "out"
    assert cli.main(["export", str(apk), "-o", str(out), "-q", "-t", "1"]) == 0
    listed = {}
    for path in out.rglob("*.txt"):
        if path.name in ("assets.txt", "container.txt", "dependencies.txt",
                         "summary.txt"):
            listed[path.name] = path.read_text(encoding="utf-8")
    assert set(listed) == {"assets.txt", "container.txt", "dependencies.txt",
                           "summary.txt"}, sorted(listed)
    for name, text in listed.items():
        assert not [c for c in text if unicodedata.category(c)[0] == "C"
                    and c not in "\n\t"], name
    # An asset is written under a name a filesystem can hold, as a library is (#104),
    # and assets.txt says what it was called.
    assets = listed["assets.txt"]
    assert "evil\\u001b[31m.txt -> evil_[31m.txt" in assets, assets
    assert "x86\\u202e_64" in listed["container.txt"], listed["container.txt"]
    assert "pkg\\u001b[31m\\u202e" in listed["dependencies.txt"]
    assert "a\\u202egnp.key_[31m" in listed["summary.txt"], listed["summary.txt"]


def test_an_address_pasted_without_0x_is_read_as_one_and_said():
    """`disasm F 1eebac` said "no function named", and `disasm F 224384` printed the
    function decimal 224384 is in, another one, without a word."""
    _needs_capstone()
    import json
    import jadart
    from helpers import _fresh
    from jadart.disasm import bare_hex, load_instructions, named_ranges
    assert [bare_hex(t) for t in ("1eebac", " 1EEBAC ", "224384", "0x1eebac", "add",
                                  "addr", "", "f" * 17)] == [
        0x1eebac, 0x1eebac, None, None, 0xadd, None, None, None]
    image, fr, _hdr = load_instructions(CLEAN)
    want = named_ranges(image, fr, "0x1eebac")
    assert want[0][0] == "benchWithdraw"
    for cmd in ("disasm", "lift"):
        for text in ("1eebac", "1EEBAC", "1eebb4"):         # the last is inside it
            rc, out, err = _fresh([cmd, CLEAN, text])
            assert rc == 0 and "benchWithdraw" in out.splitlines()[0], (cmd, text)
            assert err == (f"jadart: no function is named {text!r}: read as the number "
                           f"0x{text.lower()}\n")
            assert out == _fresh([cmd, CLEAN, "0x" + text])[1]
        # Not an address of this binary: said, with where the code is.
        rc, out, err = _fresh([cmd, CLEAN, "ffeebac"])
        assert rc == 1 and out == "" and err == (
            "jadart: no function named 'ffeebac' recovered; as an address, 0xffeebac is "
            f"not in the code, which runs from 0x{image.anchor_va:x} to "
            f"0x{image.anchor_va + len(image.text):x}\n")
        # A name that is not hex digits gets no such tail, and 0x forms no note.
        rc, out, err = _fresh([cmd, CLEAN, "noSuchFunctionHere"])
        assert rc == 1 and err == (
            "jadart: no function named 'noSuchFunctionHere' recovered\n")
        assert _fresh([cmd, CLEAN, "0x1eebac"])[2] == ""
        assert _fresh([cmd, CLEAN, "benchWithdraw"])[2] == ""
        # Decimal stays decimal, as documented, but says where the hex reading starts.
        rc, out, err = _fresh([cmd, CLEAN, "224384"])
        assert rc == 0 and "copyInverse" in out.splitlines()[0]
        assert err == ("jadart: 224384 is read as a decimal number and is inside the "
                       "function at 0x16d234; write 0x224384 for the function that "
                       "starts at that address\n")
        assert _fresh([cmd, CLEAN, "128"])[::2] == (0, "")  # 0x128 starts nothing
    # A function whose name is hex digits is found by its name first.
    names = {fr.names.get(nr) for _ref, nr, _ow, _kt in fr.functions}
    hexy = sorted(n for n in names if n and bare_hex(n) is not None)
    assert "add" in hexy
    assert all(nm.split(".")[-1] == "add" for nm, _cr in named_ranges(image, fr, "add"))
    assert json.loads(_fresh(["-j", "lift", CLEAN, "1eebac"])[1])["functions"][0][
        "va"] == 0x1eebac
    assert jadart.decompile(CLEAN, "1eebac")[0]["name"] == "benchWithdraw"


def test_a_range_with_no_name_is_labelled_by_its_address_and_read_back():
    """`sub_0x<n>` carries the address the rest of the output prints for the range, and
    the label, or the number in it, reaches that range.

    It carried the pc_offset, so a label whose number fell inside the image window named a
    different function when pasted back: 799 of the clean fixture's 2,254 (#40). With no
    anchor every address prints as a pc_offset, and so does the label."""
    from jadart.disasm import CodeRange, _parse_addr, rebaser, sub_label
    image = _word_image([0xD503201F] * 64, "arm64", 0x40)   # the window: 0x40 to 0x140
    image.all_ranges = [CodeRange(pc_offset=o, size=0x20, owner_ref=-1)
                        for o in range(0, 0x100, 0x20)]
    for cr in image.all_ranges:
        label = sub_label(image, cr.pc_offset)
        assert label == f"sub_0x{0x40 + cr.pc_offset:x}"
        assert rebaser(image).label(cr.pc_offset) == label
        assert _parse_addr(label, image) == cr.pc_offset, label
        assert _parse_addr(label[len("sub_"):], image) == cr.pc_offset, label
        shouted = label.upper().replace("SUB_0X", "sub_0X")    # any case reads back
        assert _parse_addr(shouted, image) == cr.pc_offset
    # the old label of the range at 0x60 was sub_0x60, which the window reads as 0x20
    assert _parse_addr("0x60", image) == 0x20
    image.anchor_va = None
    assert sub_label(image, 0x60) == "sub_0x60" and _parse_addr("sub_0x60", image) == 0x60


def test_code_target_arm64_forms():
    """Every arm64 PC-relative code form is rebased; pages, literals and anything outside
    the image are left as capstone printed them."""
    from jadart.disasm import rebase_operand, target_va
    words = [0xD503201F] * 4 + [
        0x54000040,   # 0x10 b.eq  #0x18
        0x14000002,   # 0x14 b     #0x1c
        0x94000001,   # 0x18 bl    #0x1c
        0xB4000040,   # 0x1c cbz   x0, #0x24
        0x37000040,   # 0x20 tbnz  w0, #0, #0x28
        0x10000040,   # 0x24 adr   x0, #0x2c
        0x90000000,   # 0x28 adrp  x0, #0         (a page: left as printed)
        0x58000040,   # 0x2c ldr   x0, #0x34      (a literal, data: left as printed)
        0x17FFFFFC,   # 0x30 b     #0x20          (backward, in image)
        0x14000100,   # 0x34 b     past the image end: left as printed
        0x3607FF40,   # 0x38 tbz   w0, #0, #0x20  (backward)
        0x30FFFFC0,   # 0x3c adr   x0, #0x35      (backward, and immlo is not 0)
        0x30000001,   # 0x40 adr   x1, #0x41      (immlo is not 0)
    ]
    image = _word_image(words, "arm64", 0x136A80)
    assert rebase_operand(image, 0x10, "#0x18") == "0x136a98"
    assert rebase_operand(image, 0x14, "#0x1c") == "0x136a9c"
    assert rebase_operand(image, 0x18, "#0x1c") == "0x136a9c"
    assert rebase_operand(image, 0x1C, "x0, #0x24") == "x0, 0x136aa4"
    assert rebase_operand(image, 0x20, "w0, #0, #0x28") == "w0, #0, 0x136aa8"
    assert rebase_operand(image, 0x24, "x0, #0x2c") == "x0, 0x136aac"
    assert rebase_operand(image, 0x28, "x0, #0") == "x0, #0"
    assert rebase_operand(image, 0x2C, "x0, #0x34") == "x0, #0x34"
    assert target_va(image, 0x2C, "x0, #0x34") is None
    assert rebase_operand(image, 0x30, "#0x20") == "0x136aa0"
    assert rebase_operand(image, 0x34, "#0x434") == "#0x434"
    assert rebase_operand(image, 0x38, "w0, #0, #0x20") == "w0, #0, 0x136aa0"
    assert rebase_operand(image, 0x3C, "x0, #0x35") == "x0, 0x136ab5"
    assert rebase_operand(image, 0x40, "x1, #0x41") == "x1, 0x136ac1"


def _sleb(n):
    out = bytearray()
    while True:
        byte, n = n & 0x7F, n >> 7
        if (n == 0 and not byte & 0x40) or (n == -1 and byte & 0x40):
            return bytes(out + bytes([byte]))
        out.append(byte | 0x80)


def _descriptors(*entries):
    """PcDescriptors bytes for (pc, try index, yield index) entries of kind Other."""
    out, prev = b"", 0
    for pc, try_index, yield_index in entries:
        packed = 7 | (try_index + 1) << 3 | (yield_index + 1) << 13
        out += _sleb(packed) + _sleb(pc - prev)
        prev = pc
    return out


def _handlers_of(rows, data=b"", release="3.12.2", size=64, arch="arm64"):
    """recover_handlers over one Code at 0x1000 with those handler rows."""
    import types
    from jadart.handlers import recover_handlers
    NS = types.SimpleNamespace
    image = NS(pcs=[0x1000], first_code=0, arch=NS(name=arch), epoch=NS(dart=release),
               all_ranges=[NS(pc_offset=0x1000, size=size)])
    fr = NS(codes=[(50, 0, 0)], code_tables={50: (60, 70)},
            handlers={60: (False, tuple(rows))},
            descriptors={} if data is None else {70: data})
    return recover_handlers(image, fr)


def test_pc_descriptors_decode_as_the_precompiler_writes_them():
    # Two SLEB128 numbers an entry: the kind's shift with the try index plus one and
    # the yield index plus one above it, and the pc as a difference
    # (code_descriptors.cc:53-58, raw_object.h:2281-2309 at 3.12.2).
    from jadart.handlers import DescriptorError, decode_descriptors
    data = _descriptors((8, 0, -1), (300, 1, -1), (304, -1, 2), (4096, 1022, 5))
    assert decode_descriptors(data, 3, 10) == [
        (8, 128, 0, -1), (300, 128, 1, -1), (304, 128, -1, 2), (4096, 128, 1022, 5)]
    assert decode_descriptors(b"", 3, 10) == []
    for cut in (data[:-1], data + b"\x80", b"\x07"):
        with pytest.raises(DescriptorError):
            decode_descriptors(cut, 3, 10)


def test_every_registered_release_has_its_descriptor_bits():
    # A release with no row has no covered calls, silently.
    from jadart import versions
    from jadart.handlers import DESCRIPTOR_BITS
    missing = sorted({e.dart for e in versions.known_epochs()} - set(DESCRIPTOR_BITS))
    assert not missing, f"run tools/gen_descriptor_bits.py for {missing}"
    assert set(DESCRIPTOR_BITS.values()) == {(3, 10)}


def test_the_handlers_of_a_code_are_believed_only_where_its_tables_agree():
    ok = _handlers_of([(40, -1, 1, 1, 0), (20, 0, 0, 0, 1)],
                      _descriptors((8, 1, -1), (12, 0, -1), (16, 1, -1), (60, -1, 3)))
    assert (ok.read, ok.proved, ok.refused_handlers, ok.refused) == (2, 2, 0, {})
    code = ok.codes[0x1000]
    outer, inner = code.handlers
    assert (outer.pc, outer.outer, outer.calls, outer.generated) == (40, -1, (12,), False)
    assert (inner.pc, inner.outer, inner.calls, inner.generated) == (20, 0, (8, 16), True)
    assert inner.needs_stacktrace is False and outer.catch_all is True
    # A call of the inner try is the outer one's too.
    assert code.covering(1) == (1, 0) and code.covering(0) == (0,) and code.listed

    def why(rows, data=b"", **kw):
        got = _handlers_of(rows, data, **kw)
        assert got.codes == {} and got.proved == 0, got
        assert got.refused_handlers == got.read == sum(1 for r in rows if r[0])
        return got.refused[0x1000]
    assert "outside the function" in why([(64, -1, 1, 1, 0)])
    assert "outside the function" in why([(22, -1, 1, 1, 0)])       # not an instruction
    assert "two tries have their handler" in why([(20, -1, 1, 1, 0), (20, -1, 1, 1, 0)])
    assert "and there are 1" in why([(20, 3, 1, 1, 0)])
    assert "in a circle" in why([(20, 1, 1, 1, 0), (24, 0, 1, 1, 0)])
    assert "names try 2, and there are 1" in why([(20, -1, 1, 1, 0)],
                                                 _descriptors((8, 2, -1)))
    assert "a descriptor is at 0x44" in why([(20, -1, 1, 1, 0)],
                                            _descriptors((68, 0, -1)))
    assert "do not decode" in why([(20, -1, 1, 1, 0)], b"\x87")
    # x86_64 has no instruction size to hold a pc to.
    assert _handlers_of([(21, -1, 1, 1, 0)], arch="x64").proved == 1


def test_a_suspend_point_is_not_a_return_address_of_its_try():
    # An await writes two entries: one with a yield index at the `bl` of the suspend
    # stub, before the call is emitted, and the call's own at its return address
    # (SuspendInstr::EmitNativeCode, il.cc:8925-8927 at 3.12.2). Counting both names
    # one call twice, and the first is no return address.
    got = _handlers_of([(40, -1, 1, 1, 0)],
                       _descriptors((8, 0, -1), (16, 0, 32), (20, 0, -1), (28, -1, 7)))
    h = got.codes[0x1000].handlers[0]
    assert h.calls == (8, 20) and h.yields == (16,)


def test_a_code_cannot_state_more_tries_than_a_descriptor_can_number():
    # The try index is stored plus one in ten bits, so 1023 is the most a Code of
    # these releases can have. A damaged file that states more is refused before any
    # walk, and the walk outward is linear: 1023 tries each inside the one before.
    import time
    deep = [(4 * (k + 1), k - 1, 1, 1, 0) for k in range(1023)]
    t0 = time.process_time()
    got = _handlers_of(deep, _descriptors((4, 1022, -1)), size=4096)
    code = got.codes[0x1000]
    assert got.proved == 1023 and len(code.covering(1022)) == 1023
    assert code.inner[5] == [6] and 1022 not in code.inner
    more = _handlers_of(deep + [(4092, 1022, 1, 1, 0)], size=4096)
    assert more.proved == 0 and more.refused[0x1000] == (
        "it states 1024 tries, and a descriptor can number 1023")
    ring = [(4 * (k + 1), (k + 1) % 1023, 1, 1, 0) for k in range(1023)]
    assert "in a circle" in _handlers_of(ring, size=4096).refused[0x1000]
    assert time.process_time() - t0 < 1.0


def _covered_kinds(path):
    """What stands before each address in `Handler.calls` of the binary at `path`."""
    import collections
    from jadart.disasm import disassemble_range, load_instructions
    from jadart.handlers import recover_handlers
    image, fr, _hdr = load_instructions(path)
    table = recover_handlers(image, fr)
    by = {cr.pc_offset: cr for cr in image.all_ranges}
    kinds = collections.Counter()
    for start, code in table.codes.items():
        rows = [(r[0], r[1], r[2]) for r in disassemble_range(image, by[start])]
        at = {a: n for n, (a, _m, _o) in enumerate(rows)}
        shift = rows[0][0] - start
        for h in code.handlers:
            for pc in h.calls:
                n = at.get(start + pc + shift)
                if n is None:
                    assert pc == by[start].size, (hex(start), hex(pc))
                    kinds["the end of the function"] += 1
                    continue
                mn, ops = rows[n - 1][1], rows[n - 1][2]
                if mn in ("bl", "blr", "call"):
                    kinds["after a call"] += 1
                elif mn in ("adr", "lea") and (f"{rows[n][0]:#x}" in ops or "rip" in ops):
                    kinds["stored as a return address"] += 1
                elif mn == "ret" and rows[n - 2][1] in ("pop", "leave"):
                    kinds["after the epilogue of a suspend"] += 1
                else:
                    kinds[f"after {mn}"] += 1
            kinds["suspend points"] += len(h.yields)
            for pc in h.yields:
                assert rows[at[start + pc + shift]][1] in ("bl", "call"), hex(start + pc)
    return dict(kinds)


def test_every_covered_address_of_the_fixtures_is_a_return_address():
    # A call returns to it, a call into C code stores it in the frame as one (`adr
    # x10` or `lea` of the next instruction), it is the end of the function after a
    # call that does not return, or, on x86_64, it follows the `ret` of the epilogue
    # a suspend point has after its call (il.cc:8950-8962 at 3.12.2). Nine of the 465
    # entries of the arm64 fixture are suspend points, each at its own `bl`.
    _needs_capstone()
    assert _covered_kinds(CLEAN) == {
        "after a call": 384, "stored as a return address": 58,
        "the end of the function": 14, "suspend points": 9}
    from helpers import CLEAN_X64
    got = _covered_kinds(CLEAN_X64)
    assert set(got) == {"after a call", "stored as a return address",
                        "after the epilogue of a suspend", "the end of the function",
                        "suspend points"}, got
    assert got["suspend points"] == got["after the epilogue of a suspend"] == 11


def test_a_try_with_no_handler_is_the_compilers_placeholder_or_refused():
    # ExceptionHandlerList::AddPlaceHolder (code_descriptors.h:87-95 at 3.12.2): pc 0,
    # no try around it, made by the compiler. org.tutorlanguage.app has one as try 3
    # of five.
    place = (0, -1, 0, 0, 1)
    got = _handlers_of([(40, -1, 1, 1, 0), place], _descriptors((8, 0, -1)))
    assert (got.read, got.proved, got.refused) == (1, 1, {})
    assert [h.pc for h in got.codes[0x1000].handlers] == [40, 0]
    for rows, data in (([(40, -1, 1, 1, 0), (0, 0, 0, 0, 1)], b""),
                       ([(40, -1, 1, 1, 0), (0, -1, 1, 0, 1)], b""),
                       ([(40, 1, 1, 1, 0), place], b""),
                       ([(40, -1, 1, 1, 0), place], _descriptors((8, 1, -1)))):
        got = _handlers_of(rows, data)
        assert got.proved == 0 and "no handler" in got.refused[0x1000], got


def test_handlers_without_descriptors_are_kept_and_say_so():
    # A Code whose descriptors the snapshot does not hold, and a release whose
    # descriptors are not read: the catch entries are the handlers table's all the
    # same, and what they cover is stated as not listed, not as nothing.
    rows = [(40, -1, 1, 1, 0)]
    got = _handlers_of(rows, None)
    assert got.no_descriptors == "the snapshot holds no descriptors"
    assert (got.proved, got.unlisted) == (1, 1)
    assert got.codes[0x1000].listed is False and got.codes[0x1000].handlers[0].calls == ()
    got = _handlers_of(rows, _descriptors((8, 0, -1)), release="9.9.9")
    assert got.no_descriptors == "no descriptor layout for this release"
    assert got.codes[0x1000].listed is False and got.unlisted == 1


def test_the_handlers_of_the_fixtures_are_all_read_and_proved():
    from jadart.disasm import load_instructions
    from jadart.handlers import recover_handlers
    image, fr, _hdr = load_instructions(CLEAN)
    got = recover_handlers(image, fr)
    assert (got.read, got.proved, got.refused_handlers, got.unlisted) == (172, 172, 0, 0)
    assert len(got.codes) == 160 and got.no_descriptors == ""
    hs = [h for code in got.codes.values() for h in code.handlers]
    assert sum(h.generated for h in hs) == 81 and sum(h.outer >= 0 for h in hs) == 4
    assert sum(bool(c.asynchronous) for c in got.codes.values()) == 11
    # Every covered call is a return address in its function, and no try is empty.
    assert all(h.calls for h in hs)


def test_a_branch_to_pc_offset_0_to_9_is_rebased_and_labelled():
    """capstone prints a target below 10 in decimal (`bl #8`, `b.ne #4`) and the rest in
    hex, and the check against the word read only `#0x` numbers, so a branch, call or
    `adr` into pc_offset 0 to 9 kept its pc_offset among virtual addresses, got
    `target_va: null` under -j, and lost its tier 1 callee name and block label (#46)."""
    if not _capstone_available():
        _skip("  SKIP test_a_branch_to_pc_offset_0_to_9_is_rebased_and_labelled"
              " (no capstone)")
    from jadart.branches import row_kinds
    from jadart.disasm import disassemble_range, rebase_operand, render_body, target_va
    a64 = [0xD503201F, 0xD503201F,
           0x97FFFFFE,   # 0x08 bl    #0
           0x54FFFFC1,   # 0x0c b.ne  #4
           0x3607FFA0,   # 0x10 tbz   w0, #0, #4
           0x30FFFF61,   # 0x14 adr   x1, #1
           0xD503201F, 0xD65F03C0]
    a32 = [0xE320F000, 0xE320F000,
           0xEBFFFFFC,   # 0x08 bl    #0
           0x1AFFFFFC,   # 0x0c bne   #4
           0xE320F000, 0xE12FFF1E]
    for arch, words, anchor, want in (
            ("arm64", a64, 0x136A80,
             {0x08: ("call", 0, "0x136a80"), 0x0C: ("cjump", 4, "0x136a84"),
              0x10: ("cjump", 4, "w0, #0, 0x136a84"),
              0x14: (None, None, "x1, 0x136a81")}),
            ("arm", a32, 0x154E00,
             {0x08: ("call", 0, "0x154e00"), 0x0C: ("cjump", 4, "0x154e04")})):
        image = _word_image(words, arch, anchor)
        dis = disassemble_range(image, image.all_ranges[0])
        kinds = dict(zip((pc for pc, _mn, _op in dis), row_kinds(image, dis)))
        ops = {pc: op for pc, _mn, op in dis}
        for pc, (kind, t, rebased) in want.items():
            if kind is not None:
                assert kinds[pc] == (kind, t), (arch, hex(pc), kinds[pc])
            assert rebase_operand(image, pc, ops[pc]) == rebased, (arch, hex(pc))
            va = int(rebased.rpartition(" ")[2], 16)     # the address it now prints
            assert target_va(image, pc, ops[pc]) == va, (arch, hex(pc))
        body = [" ".join(line.split()) for line in
                render_body(dis, {0: "entry"}, None, kinds=row_kinds(image, dis),
                            show=None)]
        assert "bl #0 ; -> entry" in body, (arch, body)
        assert ("b.ne L0" if arch == "arm64" else "bne L0") in body, (arch, body)
        assert "L0:" in body, (arch, body)
        if arch == "arm64":
            assert "tbz w0, #0, L0" in body, body


def test_row_kinds_reads_b_al_as_a_jump_with_its_b_cond_target():
    """`b.al` and `b.nv` always branch, so they are jumps, but their word is B.cond's.

    The kind was decided first and the target then read as if the word were a `b`, whose
    immediate is 26 bits where B.cond's is 19: the target came out wrong, the check
    against capstone's number refused it, and the branch lost its target silently.
    `bc.eq` (FEAT_HBC) is read like `b.eq`."""
    from jadart.branches import row_kinds
    words = [0xD503201F] * 4 + [0x54000040, 0x5400004E, 0x5400004F, 0x54000050] \
        + [0xD503201F] * 4
    image = _word_image(words, "arm64", 0x136A80)
    rows = [(0x10, "b.eq", "#0x18"), (0x14, "b.al", "#0x1c"),
            (0x18, "b.nv", "#0x20"), (0x1C, "bc.eq", "#0x24")]
    assert row_kinds(image, rows) == [("cjump", 0x18), ("jump", 0x1C),
                                      ("jump", 0x20), ("cjump", 0x24)]


def test_branch_class_tables_follow_the_field_layout():
    """Every top byte's class is what the architecture's field layout says it is.

    The tables replace a list of mnemonic spellings, so their soundness is the fix. They
    were checked against capstone over all 2^32 words of each instruction set when
    written; this pins the layout, and with capstone installed it also samples each byte
    through the decoder at two bases: the operand moves if and only if the table names a
    PC-relative code or data class."""
    import random
    import struct as _struct
    from jadart import branches as B
    a32, a64 = B.CLASS["arm"], B.CLASS["arm64"]
    for tb in range(256):
        cond, op = tb >> 4, tb & 0xF
        if op == 0xA:
            want = B.JUMP if cond == 0xE else B.CALL if cond == 0xF else B.CJUMP
        elif op == 0xB:
            want = B.CALL if cond >= 0xE else B.CCALL
        else:
            want = B.NONE
        assert a32[tb] == want, hex(tb)
    assert {tb for tb in range(256) if a64[tb] in (B.JUMP, B.CALL)} == \
        {0x14, 0x15, 0x16, 0x17, 0x94, 0x95, 0x96, 0x97}
    assert [tb for tb in range(256) if a64[tb] == B.B54] == [0x54]
    assert {tb for tb in range(256) if a64[tb] == B.CJUMP} == \
        {0x34, 0x35, 0x36, 0x37, 0xB4, 0xB5, 0xB6, 0xB7}
    if not _capstone_available():
        return
    import capstone
    pcrel = {"arm": {B.JUMP, B.CJUMP, B.CALL, B.CCALL},
             "arm64": {B.JUMP, B.CJUMP, B.CALL, B.B54, B.ADR, B.ADRP, B.LIT}}
    cs = {"arm": capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
          "arm64": capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)}
    rng = random.Random(37)
    for arch, md in cs.items():
        for tb in range(256):
            for _ in range(8):
                w = (tb << 24) | rng.getrandbits(24)
                raw = _struct.pack("<I", w)
                d0 = list(md.disasm_lite(raw, 0))
                d1 = list(md.disasm_lite(raw, 0x10000))
                if not d0 or not d1:
                    continue
                moved = d0[0][3] != d1[0][3]
                named = B.CLASS[arch][tb] in pcrel[arch]
                assert moved == named, (arch, hex(w), d0[0][2], d0[0][3], d1[0][3])


#: The listing of every 32nd range of each arm64 fixture, text then `-j`, hashed. Recorded
#: on main before #37 and unchanged by it: the fix may change arm32 output only. When a
#: change is meant to alter arm64 disasm output, regenerate these and say so in the
#: CHANGELOG, which is the rule these exist to enforce. Recorded with the capstone 5.0.9
#: wheel, whose `capstone.__version__` reads 5.0.7; another build may print differently.
#: Regenerated for #40, which moved only the label of a range with no name, from
#: `sub_0x<pc_offset>` to `sub_0x<va>`: 514 and 512 lines of the samples, nothing else.
#: Regenerated for #83, which escapes a quote inside a quoted literal: 6 and 2 lines of the
#: samples, each a pool note holding a `"`, in text and in `-j`, nothing else.
#: Regenerated for #234, which names the runtime stubs from the snapshot's object-store
#: roots: 1,126 lines of the clean sample and 1,198 of the obf one, each a `bl` to a stub
#: that gained a `; -> _iso_stub_...Stub` note, half of them that note in `-j`. Checked
#: line by line: both samples keep their line count and nothing else differs.
#: Regenerated for compact `-j` off a terminal: the `-j` half of each sample is one line
#: now. Re-indenting that half by two spaces gives back the previous sha for both
#: samples, so the text listing and the parsed `-j` value did not move.
#: Regenerated for #406, which names a range asked for by address as `functions` does:
#: 181 headers and 181 `-j` names of the clean sample and 8 and 8 of the obf one went from
#: `sub_0x...` to that name. Checked line by line: same line count, nothing else differs.
#: Regenerated for #364, which reads the base objects out of the vm snapshot: 101 lines
#: of the clean text sample and 30 of the obf one change. 28 and 1 are a header that went
#: from `sub_0x...` to the name the range now has, 42 and 5 gained `; -> name` on a call
#: and 31 and 24 `; = value` on a pool load, and `-j` carries the same names. Checked
#: line by line: both samples keep their line count, 14,085 and 15,675, and nothing else
#: differs.
#: Regenerated for #462, which names the stubs an async or sync* function calls: 2 rows
#: of the clean text sample and 7 of the obf one gained `; -> _iso_stub_...Stub` on a
#: `bl` or `b` to InitAsync, Await, ReturnAsync, ReturnAsyncNotFuture, InitSyncStar or
#: a SuspendSyncStar stub, and `-j` carries the same 2 and 7 notes. Checked line by
#: line and key by key: both samples keep their line count, 14,342 and 15,931, and
#: nothing else differs.
#: Regenerated for the pool load read off x27 only: 5 rows of the obf text sample,
#: each `ldr x27, [x26, #0x6e0]`, lost `; = "cX"`, a note taken from the x27 it writes,
#: and `-j` lost the same 5 notes. Checked line by line and key by key: the obf sample
#: keeps its 15,931 lines and nothing else differs; the clean sample does not move.
#: Both moved once since: a body several functions share is listed as shared, which is
#: 2 headers and 1 callee note of the clean sample, 2 headers of the obf one, and the
#: `-j` record of each.
_ARM64_DISASM_SAMPLE_SHA = {
    "clean": "9c3e6d629cc58c5343308848076ce2b5f406e0fd2bcb1c7e5bdd86b00b63f562",
    "obf": "27b004741434ec3fffe5f022ed6920da27639a7b703eff73ab9c07c8d78e4d99",
}


def _arm64_disasm_sample_sha(key):
    import io
    import hashlib
    import contextlib
    from jadart import cli, disasm, signatures
    # Before anything below is replaced. `disasm` by address imports jadart.callgraph
    # on demand (#406), and callgraph takes `build_pool_map` from disasm by name:
    # imported for the first time while the replacement stood, it kept the
    # replacement, and this fixture's pool map in it, for every call graph built
    # later in the process. 301 direct edges of the clean fixture went missing in a
    # test that ran after the obf listing (#466).
    from jadart import callgraph  # noqa: F401
    lib = os.path.join(ROOT, f"tests/fixtures/{key}/lib/arm64-v8a/libapp.so")
    loaded = disasm.load_instructions(lib)
    image = loaded[0]
    real_load = disasm.load_instructions
    real_nws, real_pool = signatures.names_with_signatures, disasm.build_pool_map
    memo = {}

    def once(key, make):
        if key not in memo:
            memo[key] = make()
        return memo[key]
    disasm.load_instructions = lambda p: loaded
    signatures.names_with_signatures = \
        lambda im, f, s: once("nws", lambda: real_nws(im, f, s))
    disasm.build_pool_map = (
        lambda f, arch=None, image=None: once("pool", lambda: real_pool(f, arch, image)))
    stand_ins = (disasm.load_instructions, signatures.names_with_signatures,
                 disasm.build_pool_map)
    try:
        h = hashlib.sha256()
        for cr in image.all_ranges[::32]:
            for extra in ((), ("-j",)):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    va = f"0x{image.anchor_va + cr.pc_offset:x}"
                    cli.main(["disasm", lib, va, *extra])
                h.update(buf.getvalue().encode())
        return h.hexdigest()
    finally:
        disasm.load_instructions = real_load
        signatures.names_with_signatures, disasm.build_pool_map = real_nws, real_pool
        # Whatever was imported while they stood must not have kept one (#466).
        kept = [f"{m}.{a}" for m, mod in list(sys.modules.items())
                if m.startswith("jadart") and mod is not None
                for a, v in list(vars(mod).items()) if any(v is f for f in stand_ins)]
        assert not kept, kept


def test_arm64_disasm_listing_unchanged_clean():
    """#37 changes what arm32 prints; the arm64 listing must not move by a byte."""
    if not _capstone_available():
        _skip("  SKIP test_arm64_disasm_listing_unchanged_clean (no capstone)")
    assert _arm64_disasm_sample_sha("clean") == _ARM64_DISASM_SAMPLE_SHA["clean"]


def test_arm64_disasm_listing_unchanged_obf():
    """The same on the --obfuscate build."""
    if not _capstone_available():
        _skip("  SKIP test_arm64_disasm_listing_unchanged_obf (no capstone)")
    assert _arm64_disasm_sample_sha("obf") == _ARM64_DISASM_SAMPLE_SHA["obf"]


def test_the_listing_helper_leaves_no_stand_in_behind():
    """The listing helper stands three functions in for the real ones while it runs
    and puts the real ones back. A module imported for the first time in between, and
    taking one of them by name, kept the stand-in: jadart.callgraph did, since `disasm`
    by address imports it on demand (#406), and every call graph built later in that
    process used the obf fixture's pool map (#466). In a process of its own, where
    nothing has imported callgraph first, as a worker under xdist may not have."""
    if not _capstone_available():
        _skip("  SKIP test_the_listing_helper_leaves_no_stand_in_behind (no capstone)")
    import subprocess
    prog = ("import sys; sys.path.insert(0, 'tests'); import test_disasm as T; "
            "T._arm64_disasm_sample_sha('obf'); "
            "from jadart import callgraph, disasm; "
            "assert getattr(callgraph, 'build_pool_map', disasm.build_pool_map)"
            " is disasm.build_pool_map")
    out = subprocess.run([sys.executable, "-c", prog], capture_output=True, text=True,
                         cwd=ROOT)
    assert out.returncode == 0, out.stderr[-600:]


def test_an_arguments_descriptor_is_read_from_its_array_in_full_or_not_at_all():
    """#358: what `build_pool_map` keeps of a descriptor, and what it refuses. A number
    the VM snapshot holds is a base ref, and its value is the one the rest leaves."""
    from jadart import disasm
    descs = _pool_358(*_POOL_358).descs
    assert descs[0x10] == (0, 5, 3, (None, None, "left", "top", "right"))
    assert descs[0x20] == (1, 2, 2, (None, "onError"))
    assert descs[0x48] == (0, 2, 0, (None, None))
    assert descs[0x18] == disasm.CACHED_DESC and 0x30 not in descs
    # Not read: a name that is no identifier or longer than one, a position twice, a
    # count past the cap, a size past the count, and no null at the end.
    for bad in ((0, 2, 1, (("a b", 1),)), (0, 2, 1, (("a" * 65, 1),)),
                (0, 3, 1, (("a", 2), ("b", 2))), (0, 256, 256, ()),
                [105, 102, 103, 102, 1], [105, 102, 102, 102, 105]):
        assert not _pool_358(bad).descs, bad
    # Without a second descriptor to say what the base Smi is, a type_args_len that
    # names it is not known; and a base ref is no value this snapshot has a Smi for.
    assert _pool_358((0, 2, 1, (("n", 1),))).descs[0x10][0] is None
    assert list(_pool_358((0, 2, 0, ()), [101, 102, 102, 5, 1]).descs) == [0x10]
    # Each Array once, however many slots name it (#91).
    calls, was = [0], disasm._args_desc

    def counted(*a):
        calls[0] += 1
        return was(*a)
    disasm._args_desc = counted
    try:
        many = _pool_358(*[_POOL_358[0]] * 2).descs
        again = disasm.build_pool_map(__import__("types").SimpleNamespace(
            functions=[], names={}, strings={}, first_ref=10, smi_values={101: 1, 102: 2},
            pool=[("ref", 200)] * 4000, arrays={200: (5, 102, 5, 102, 1)}))
    finally:
        disasm._args_desc = was
    assert len(many) == 2 and len(again.descs) == 4000 and calls[0] <= 6, calls


def test_dart_3_13_is_registered_for_what_was_checked_and_nothing_else(monkeypatch):
    """The epoch claims the three targets its binaries passed the gates on.

    Compressed arm64 is FluffyChat's build. The uncompressed grammar, which iOS and
    arm32 use, is claimed since the Dart 3.13.7 gen_snapshot built three programs for
    linux arm and arm64 and each passed. A target held back for a release is still
    refused by name, with the missing evidence as the reason."""
    import dataclasses
    from jadart import versions
    from jadart.cidtables import ERA_3_9, ERA_3_13
    from jadart.objstore import LAYOUTS

    epoch = versions._EPOCHS[DART_3_13]
    feats = "product no-dwarf_stack_traces_mode arm64 android compressed-pointers"
    got = versions.resolve(DART_3_13, feats)
    assert got.epoch is epoch and str(got.arch) == "arm64/compressed-pointers"
    for h in (DART_3_13, DART_3_14_BETA):
        assert versions._EPOCHS[h].grammars == versions._ALL_GRAMMARS
        for target, arch in (("arm64 ios", "arm64"), ("arm android", "arm"),
                             ("arm64 macos", "arm64")):
            got = versions.resolve(h, f"product {target} no-compressed-pointers")
            assert str(got.arch) == f"{arch}/uncompressed-pointers"
            assert got.arch.rodata_clusters
        # 32-bit compressed is a grammar nothing has.
        with pytest.raises(versions.UnsupportedTarget):
            versions.resolve(h, "product riscv32 linux compressed-pointers")
    held = dataclasses.replace(epoch, grammars=frozenset({(8, True)}))
    monkeypatch.setitem(versions._EPOCHS, DART_3_13, held)
    for target, arch in (("arm64 ios", "arm64"), ("arm android", "arm")):
        with pytest.raises(versions.UnsupportedTarget) as e:
            versions.resolve(DART_3_13, f"product {target} no-compressed-pointers")
        # The reason is the missing evidence, not a missing reader: the uncompressed
        # grammar is the one every older epoch uses on iOS and arm32.
        assert (f"No {arch}/uncompressed-pointers build of Dart 3.13.0 has passed the "
                f"acceptance gates") in str(e.value), str(e.value)
        assert "RODataDeserializationCluster" not in str(e.value)
    monkeypatch.setitem(versions._EPOCHS, DART_3_13, epoch)
    order = versions.known_epochs()
    assert [e.dart for e in order[order.index(epoch) + 1:]] == [
        "3.14.0-315.3.beta", "3.15.0-118.1.beta", "3.15.0-235.1.beta"], (
        "3.14 and the two 3.15 betas follow 3.13")

    # The cid table is 3.12's with LinkedHashBase given a cid at 96 and everything from
    # there up one higher (class_id.h at 3.13.0, through tools/gen_cids.py).
    assert ERA_3_13.num_predefined == ERA_3_9.num_predefined + 1 == 176
    assert ERA_3_13.names[96] == "LinkedHashBaseCid"
    for cid, name in ERA_3_9.names.items():
        assert ERA_3_13.names[cid if cid < 96 else cid + 1] == name
    assert (epoch.td_int8_cid, epoch.td_byte_data_view_cid) == (113, 169) == (
        ERA_3_13.cid("TypedDataInt8ArrayCid"), ERA_3_13.cid("ByteDataViewCid"))

    # The root layout is the generated one, and it hangs together without the SDK: the
    # 173 stubs are one run that ends where the six API handles begin, the class table
    # follows them, and it holds every predefined cid from Class up but the eleven
    # IsAbsentCid names.
    roots = LAYOUTS["3.13.0"]
    assert epoch.roots is roots and roots.count == 1689 and not roots.unnamed
    assert sorted(roots.stubs) == list(range(1178, 1351))
    assert roots.class_base == max(roots.stubs) + 1 + 6 == 1357
    absent = {"ObjectCid", "ErrorCid", "CallSiteDataCid", "AbstractTypeCid",
              "FinalizerBaseCid", "TypedDataBaseCid", "TypedDataCid",
              "ExternalTypedDataCid", "TypedDataViewCid", "StringCid", "FfiStructCid"}
    assert list(roots.class_cids) == [c for c in range(ERA_3_13.cid("ObjectCid"), 176)
                                      if ERA_3_13.names[c] not in absent]
    assert len(roots.class_cids) == 161
    assert roots.class_base + 161 + 171 == roots.count, "then the 171 ObjectStore fields"
    # Before 3.13 the roots hold no class table, and the layouts say so.
    assert all(l.class_base == -1 and not l.class_cids
               for dart, l in LAYOUTS.items() if versions._release_order(dart)
               < versions._release_order("3.13.0"))


def test_a_descriptor_is_not_worked_out_where_the_vm_snapshot_was_read():
    """An arguments descriptor names its numbers by ref, and without the vm snapshot a
    base ref among them was worked out from the rest of the descriptor, and any other
    base object in a pool slot was taken for one of the VM's cached descriptors. Both
    are for a snapshot read alone. Where the vm snapshot was read its Smis and Arrays
    are stated, so a number that is still no Smi is not one, and only an object older
    than the vm snapshot can be a cached descriptor (#364)."""
    from types import SimpleNamespace
    from jadart.disasm import CACHED_DESC, build_pool_map

    def descs(base_first_ref):
        # 0x10: a base object the vm snapshot holds. 0x18: one it does not. 0x20: a
        # descriptor whose type_args_len is the base ref 50. 0x28: one read in full.
        fr = SimpleNamespace(
            pool=[("ref", 50), ("ref", 30), ("ref", 120), ("ref", 60)],
            arrays={120: (50, 61, 61, 61, 1), 60: (70, 61, 61, 61, 1)},
            smi_values={61: 2, 70: 1}, strings={}, functions=[], names={},
            first_ref=100, base_first_ref=base_first_ref)
        return build_pool_map(fr).descs

    whole = (1, 2, 2, (None, None))
    assert descs(0) == {0x10: CACHED_DESC, 0x18: CACHED_DESC,
                        0x20: (None, 2, 2, (None, None)), 0x28: whole}
    assert descs(40) == {0x18: CACHED_DESC, 0x28: whole}


# The stubs an async function calls, named by the vm snapshot's copy (#462).

#: The release the made-up images below say they are, and stubs of its list that the
#: isolate roots never name.
_VM_RELEASE = "3.12.2"
_ASYNC_STUBS = ("InitAsync", "Await", "ReturnAsync")


def _stub_words(i: int, off: int = 0x80) -> bytes:
    """Forty bytes no other stub has: a load of the pool slot at `off`, then nine
    instructions that carry `i`."""
    return struct.pack("<10I", 0xF9400360 | (off // 8 << 10) | 5,
                       *(0xD2800000 | (i << 5) | k for k in range(9)))


def _stub_image(anchors: int = 40):
    """(image, rooted, at, put): an image whose vm snapshot has one stub for each name
    of the release's list, whose isolate roots name the first `anchors` of them, and
    which holds a copy of each of _ASYNC_STUBS that the roots do not name, at `at[name]`.
    `put(code, owner)` adds a range and returns where it is."""
    from types import SimpleNamespace
    from jadart.disasm import CodeRange
    from jadart.vmstubs import NULL_REF, VM_STUBS
    names = VM_STUBS[_VM_RELEASE]
    code = [_stub_words(i) for i in range(len(names))]
    text, ranges, rooted, at = bytearray(), [], {}, {}

    def put(body, owner=NULL_REF):
        ranges.append(CodeRange(len(text), len(body), owner))
        text.extend(body)
        return ranges[-1].pc_offset
    for i in range(anchors):
        rooted[put(code[i])] = f"_iso_stub_{names[i]}Stub"
    put(b"\x1f\x20\x03\xd5" * 10, owner=700)            # a function of the program
    for nm in _ASYNC_STUBS:
        assert names.index(nm) >= anchors
        at[nm] = put(code[names.index(nm)])
    image = SimpleNamespace(text=text, all_ranges=ranges, vm_stubs=tuple(code),
                            epoch=SimpleNamespace(dart=_VM_RELEASE),
                            arch=SimpleNamespace(name="arm64"))
    return image, rooted, at, put


def test_a_stub_the_roots_leave_out_takes_the_name_of_the_vm_snapshots_copy():
    """The isolate roots stop naming stubs at `slow_tts_stub`, and the ones an async
    function calls come after it, so `bl 0x157418` was a call to nothing (#462). The vm
    snapshot holds the same stubs in the order of the release's VM_STUB_CODE_LIST. An
    isolate stub is given a name only where its bytes are those of one stub of that
    list, and only after the stubs the roots do name are found at their positions in
    it; anything short of that names nothing."""
    from types import SimpleNamespace
    from jadart.vmstubs import MIN_ANCHORS, VM_STUBS, vm_stub_names
    names = VM_STUBS[_VM_RELEASE]
    image, rooted, at, put = _stub_image()
    want = {at[nm]: f"_iso_stub_{nm}Stub" for nm in _ASYNC_STUBS}
    assert vm_stub_names(image, rooted) == want
    # A root that names a stub the list does not have is no anchor and no refusal.
    rooted[put(_stub_words(900))] = "_iso_stub_NotInTheListStub"
    assert vm_stub_names(image, rooted) == want

    # The same stub against another object pool: one `ldr xN, [x27, #off]` whose
    # offset differs. Named on arm64, where that is the whole difference, and left
    # alone on arm32, whose pool load is not looked for.
    yield_ = names.index("YieldAsyncStar")
    pc = put(_stub_words(yield_, off=0x1238))
    assert vm_stub_names(image, rooted) == {**want, pc: "_iso_stub_YieldAsyncStarStub"}
    image.arch = SimpleNamespace(name="arm")
    assert vm_stub_names(image, rooted) == want

    def left_out(change):
        """What is named after `change(image, rooted, at, put)`."""
        made = _stub_image()
        change(*made)
        return vm_stub_names(made[0], made[1])

    # One byte of the copy differs somewhere that is not a pool offset.
    def one_byte(image, rooted, at, put):
        image.text[at["Await"] + 9] ^= 1
    got = left_out(one_byte)
    assert sorted(got.values()) == [
        "_iso_stub_InitAsyncStub", "_iso_stub_ReturnAsyncStub"]
    # A Code a function owns is not a stub, whatever its bytes are.
    def owned(image, rooted, at, put):
        put(_stub_words(yield_), owner=700)
    assert left_out(owned) == want
    # Two ranges with one stub's bytes: neither is named.
    def twice(image, rooted, at, put):
        put(_stub_words(names.index("Await")))
    assert sorted(left_out(twice).values()) == [
        "_iso_stub_InitAsyncStub", "_iso_stub_ReturnAsyncStub"]
    # Two stubs of the list with the same bytes: a copy of them is neither's.
    def alike(image, rooted, at, put):
        code = list(image.vm_stubs)
        code[names.index("ReturnAsyncNotFuture")] = code[names.index("ReturnAsync")]
        image.vm_stubs = tuple(code)
    assert sorted(left_out(alike).values()) == [
        "_iso_stub_AwaitStub", "_iso_stub_InitAsyncStub"]
    # A stub of a few instructions is too short to be told from its like.
    def short(image, rooted, at, put):
        code = list(image.vm_stubs)
        code[yield_] = code[yield_][:28]
        image.vm_stubs = tuple(code)
        put(code[yield_])
    assert left_out(short) == want

    # The refusals: each leaves every stub as it was.
    def fewer(image, rooted, at, put):
        image.vm_stubs = image.vm_stubs[:-1]
    def other_release(image, rooted, at, put):
        image.epoch = SimpleNamespace(dart="3.8.1")
    def no_vm_snapshot(image, rooted, at, put):
        image.vm_stubs = ()
    def no_roots(image, rooted, at, put):
        rooted.clear()
    def anchor_differs(image, rooted, at, put):
        image.text[sorted(rooted)[7] + 12] ^= 1
    def anchor_longer(image, rooted, at, put):
        i = next(i for i, cr in enumerate(image.all_ranges) if cr.pc_offset in rooted)
        cr = image.all_ranges[i]
        image.all_ranges[i] = type(cr)(cr.pc_offset, cr.size + 4, cr.owner_ref)
    def list_one_out(image, rooted, at, put):
        for pc, i in zip(sorted(rooted), range(len(rooted))):
            rooted[pc] = f"_iso_stub_{names[i + 1]}Stub"
    for change in (fewer, other_release, no_vm_snapshot, no_roots, anchor_differs,
                   anchor_longer, list_one_out):
        assert left_out(change) == {}, change.__name__
    assert "3.8.1" not in VM_STUBS and "3.13.0" not in VM_STUBS
    # Too few of the rooted stubs found is not a build.
    for n, named in ((MIN_ANCHORS - 1, False), (MIN_ANCHORS, True)):
        image, rooted, at, put = _stub_image(anchors=n)
        assert bool(vm_stub_names(image, rooted)) is named, n


def test_naming_a_stub_by_its_bytes_reads_each_candidate_once(monkeypatch):
    """The ranges come from the file, so what is done to them is counted. A range is
    copied only where it is as long as a stub that still wants a name, and its pool
    loads are blanked once: a file of ownerless ranges costs their number, and those of
    any other length cost nothing."""
    import jadart.vmstubs as vmstubs
    real, calls = vmstubs._pool_blind, []
    monkeypatch.setattr(vmstubs, "_pool_blind", lambda c: calls.append(len(c)) or real(c))

    def cost(alike, others):
        image, rooted, at, put = _stub_image()
        for k in range(alike):
            put(_stub_words(1000 + k))
        for k in range(others):
            put(_stub_words(1000 + k) + b"\x1f\x20\x03\xd5")
        put(b"\x00" * (vmstubs.MAX_SIZE + 4))
        del calls[:]
        assert len(vmstubs.vm_stub_names(image, rooted)) == len(_ASYNC_STUBS)
        return len(calls), max(calls)
    base, longest = cost(0, 0)
    assert longest == 40
    assert cost(1000, 0) == (base + 1000, 40)
    assert cost(2000, 0) == (base + 2000, 40)
    assert cost(1000, 5000) == (base + 1000, 40)


def test_annotate_reads_which_code_a_pool_slot_holds():
    """A pool slot holding a Code gets no label, so a call through it has no note.
    annotate reads the slot's ref and the Code's pc (`Names.codes`) and says the
    name at that pc beside the rows (`Annotated.code_at`), near load or far; a slot
    holding anything else, or rows with no pool, say nothing (#509)."""
    from jadart import held as H
    from jadart.disasm import Names, PoolMap, annotate
    from jadart.versions import Arch
    fr = _held_fr([("ref", 50), ("ref", 51), ("imm", 3), ("ref", 52)],
                  strings={52: "s"})
    names = Names({0x9000: "_iso_stub_AllocateMintStub", 0x9100: "foo"})
    names.codes = {50: 0x9000, 51: 0x9100, 53: 0x9000}
    pool = PoolMap({0x28: '"s"'})
    pool.held = H.Holdings(fr, Arch(name="arm64", word_size=8, compressed=True))
    dis = [(0, "ldr", "x30, [x27, #0x10]"), (4, "ldr", "x30, [x27, #0x18]"),
           (8, "ldr", "x30, [x27, #0x20]"), (12, "ldr", "x30, [x27, #0x28]"),
           (16, "add", "x30, x27, #0, lsl #12"), (20, "ldr", "x30, [x30, #0x10]")]
    ann = annotate(dis, names, pool, kinds=[(None, None)] * len(dis))
    assert ann.code_at == {0: "_iso_stub_AllocateMintStub", 4: "foo",
                           20: "_iso_stub_AllocateMintStub"}
    assert annotate(dis, names, None, kinds=[(None, None)] * len(dis)).code_at == {}
    assert annotate(dis, dict(names), pool, kinds=[(None, None)] * len(dis)).code_at == {}


def test_function_name_by_pc_says_where_each_code_starts():
    """`Names.codes` is each Code's ref and its pc, read from the snapshot, and the
    stub that allocates a Mint is among them by its name (#509)."""
    if not _capstone_available():
        _skip("  SKIP test_function_name_by_pc_says_where_each_code_starts (no capstone)")
    from jadart.disasm import load_instructions, function_name_by_pc
    image, fr, _ = load_instructions(CLEAN)
    names = function_name_by_pc(image, fr)
    assert 0 < len(names.codes) <= len(fr.codes)
    got = {names.get(pc) for pc in names.codes.values()}
    assert "_iso_stub_AllocateMintSharedWithoutFPURegsStub" in got


def test_a_thread_slot_is_named_for_the_release_and_pointer_model_of_the_binary():
    """The Thread's layout moves from release to release: 0x280 is SlowTypeTest's slot
    in 3.12.2 compressed, 0x278 in 3.6.2 and in 3.12.2 uncompressed, where 0x280 holds
    other words, and 0x2c8 in 2.19.6. The table is read off
    runtime_offsets_extracted.h at each release's tag and has a row for every release
    versions.py registers; each slot is named for a stub of the release's list. An
    unknown release, a target other than arm64 or an unknown pointer model has none
    (#365)."""
    from jadart.versions import known_epochs
    from jadart.vmstubs import THREAD_JUMPS, THREAD_JUMP_STUBS, VM_STUBS
    tts = lambda **kw: {s: o for o, s in (_thread_365(**kw) or {}).items()}.get(
        "SlowTypeTest")
    assert tts() == 0x280 and tts(dart="3.6.2") == 0x278 == tts(compressed=False)
    assert tts(dart="2.19.6") == 0x2c8 == tts(dart="2.19.6", compressed=False)
    assert tts(dart="3.8.1") == 0x270 < tts(dart="3.7.2")
    assert _thread_365() == {0x280: "SlowTypeTest", 0x258: "SwitchableCallMiss",
                             0x228: "AllocateObject", 0x238: "AllocateObjectSlow"}
    for kw in ({"dart": "3.99.0"}, {"arch": "arm"}, {"compressed": None}):
        assert _thread_365(**kw) is None, kw
    assert {e.dart for e in known_epochs()} <= set(THREAD_JUMPS)
    for dart, row in THREAD_JUMPS.items():
        for offs in row:
            assert len(set(offs)) == len(offs) == len(THREAD_JUMP_STUBS), dart
            assert all(o % 8 == 0 for o in offs), dart
        if dart in VM_STUBS:
            assert {s for _slot, s in THREAD_JUMP_STUBS} <= set(VM_STUBS[dart]), dart


def test_the_fixture_jumps_through_thread_slots_its_release_names():
    """Every `ldr xN, [x26, #off]; br xN` on the clean fixture, 426 of them, is through
    a slot the table names for its release, and the type-testing stub of the issue
    prints its tail call through each surface that lifts: the API, `lift` and
    `decompile`, and `export` and `ffi` below (#365). Since #425 it is the else of the
    one condition the stub's tests join into."""
    _needs_capstone()
    import contextlib, io, struct
    import jadart
    from jadart import cli
    from jadart.disasm import load_instructions
    from jadart.program import decompile_class
    from jadart.vmstubs import thread_jumps
    image = load_instructions(CLEAN)[0]
    thread = thread_jumps(image)
    words = struct.unpack_from(f"<{len(image.text) // 4}I", bytes(image.text))
    seen = {}
    for x, y in zip(words, words[1:]):
        if x & 0xFFC003E0 == 0xF9400340 and y == 0xD61F0000 | (x & 31) << 5:
            off = (x >> 10 & 0xFFF) * 8
            seen[off] = seen.get(off, 0) + 1
    assert sum(seen.values()) == 426 and set(seen) <= set(thread), seen
    want = "return SlowTypeTest(...);"                                  # #588
    assert jadart.decompile(CLEAN, "0x136b3c")[0]["body"][-2:] == [want, "}"]
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert cli.main(["lift", "--color", "never", CLEAN, "0x136b3c"]) == 0
    assert out.getvalue().splitlines()[-3].strip() == want, out.getvalue()
    text = decompile_class(CLEAN, "Offset")
    assert "return SwitchableCallMiss(...);" in text and "THR.field_0x258" not in text


def test_a_patch_class_script_is_its_last_ref_where_origin_class_comes_before_it():
    # From 2.19 to 3.1 a PatchClass carries origin_class between the class it wraps and
    # its Script (versions.py _FILL_OVERRIDES), so the Script is its last ref, not its
    # second. Read as the second, every one of xeonjia's (2.19) came back as a Class,
    # and no mixin code could be placed by its script on those releases (#447).
    path = os.path.expanduser(
        "~/.cache/jadart-appsweep/libapps/xyz.deepdaikon.xeonjia.so")
    if not os.path.exists(path):
        _skip("  SKIP test_a_patch_class_script_is_its_last_ref (no appsweep cache)")
        return
    from jadart.disasm import load_instructions
    _image, fr, _hdr = load_instructions(path)
    assert len(fr.patch_script) >= 700, len(fr.patch_script)
    lost = [s for s in fr.patch_script.values() if not fr.script_urls.get(s)]
    assert not lost, len(lost)


def test_dart_3_14_beta_is_registered_with_its_shifted_class_ids():
    """Dart 3.14 made LocalVarDescriptor a class of its own at cid 28 (#449).

    Every cid from 28 up is one higher than in 3.13, so reading a 3.14 snapshot with the
    3.13 table names every class from there on wrongly, and the roots grew by nine."""
    from jadart import versions
    from jadart.cidtables import ERA_3_13, ERA_3_14
    from jadart.objstore import LAYOUTS
    from jadart.vmstubs import THREAD_JUMPS, THREAD_SLOTS

    epoch = versions._EPOCHS[DART_3_14_BETA]
    assert (epoch.name, epoch.dart) == ("objectheader-3.14", "3.14.0-315.3.beta")
    assert epoch.cid_table is ERA_3_14 and len(ERA_3_14.names) == 177
    assert ERA_3_14.names[28] == "LocalVarDescriptorCid"
    assert all(ERA_3_14.names[c] == ERA_3_13.names[c] for c in range(28))
    assert all(ERA_3_14.names[c + 1] == ERA_3_13.names[c]
               for c in range(28, 176)), "one insertion, nothing else"
    assert epoch.td_int8_cid == ERA_3_13.cid("TypedDataInt8ArrayCid") + 1 == 114
    assert epoch.td_byte_data_view_cid == 170 and epoch.tag.immutable_bit == 7
    assert epoch.merged and epoch in versions.known_epochs()
    assert epoch.function_kind_map() is None, "seventeen kinds, as since 2.19"
    # No ReadFill an AOT snapshot reaches changed, so every switch 3.13 needed holds.
    e13 = versions._EPOCHS[DART_3_13]
    assert epoch.fill_sized == e13.fill_sized and "ClosureCid" in epoch.fill_sized
    assert epoch.fill_overrides == e13.fill_overrides and epoch.code_stub_refs
    assert epoch.closure_sized and not epoch.class_alloc_predefined

    got = versions.resolve(DART_3_14_BETA,
                           "product no-dwarf_stack_traces_mode arm64 android "
                           "compressed-pointers")
    assert got.epoch is epoch and str(got.arch) == "arm64/compressed-pointers"
    got = versions.resolve(DART_3_14_BETA, "product arm64 ios no-compressed-pointers")
    assert got.epoch is epoch and str(got.arch) == "arm64/uncompressed-pointers"

    roots = LAYOUTS["3.14.0-315.3.beta"]
    assert epoch.roots is roots and roots.count == 1698 == LAYOUTS["3.13.0"].count + 9
    assert len(roots.stubs) == 176 and roots.class_base == 1365
    assert len(roots.class_cids) == 162
    assert ERA_3_14.cid("LocalVarDescriptorCid") in roots.class_cids
    assert roots.class_base + 162 + 171 == roots.count
    # The Thread fields the stubs read sit below the ones 3.14 moved.
    assert THREAD_JUMPS[epoch.dart] == THREAD_JUMPS["3.13.0"]
    assert THREAD_SLOTS[epoch.dart] == THREAD_SLOTS["3.13.0"]


def test_x64_pool_is_r15_tagged_and_read_by_any_instruction():
    """PP is r15 and holds the pool TAGGED, so entry i is `[r15 + 0x10 + i*8 - 1]`,
    where arm64's untagged x27 reads it at `#0x10 + i*8` (constants_x64.h). Any
    instruction can read it, `mov`, `cmp` and `push` alike; `lea` takes the address and
    reads nothing, and an indexed operand is no pool slot (#448)."""
    from jadart.disasm import pool_byte_offset, x64_pool_offset, POOL64_TAG
    from jadart import versions
    x64 = versions.Arch("x64", 8, True)
    arm64 = versions.Arch("arm64", 8, True)
    assert POOL64_TAG == 1
    assert pool_byte_offset(0x20, x64) == 0x10f
    assert pool_byte_offset(0x20, arm64) == 0x110
    assert x64_pool_offset("mov", "rax, qword ptr [r15 + 0x10f]") == 0x10f
    assert x64_pool_offset("cmp", "rax, qword ptr [r15 + 7]") == 7
    assert x64_pool_offset("push", "qword ptr [r15 + 0x47]") == 0x47
    assert x64_pool_offset("lea", "rax, [r15 + 0x10f]") is None
    assert x64_pool_offset("mov", "rax, qword ptr [r15 + rcx*8 + 7]") is None
    assert x64_pool_offset("mov", "rax, qword ptr [r14 + 0x10f]") is None


def _as_capstone_596(code, addr, limit):
    """The rows capstone prints for `code` at `addr`, asked of capstone alone."""
    from jadart.disasm import _decoder
    return [(a, mn, op) for (a, _s, mn, op)
            in _decoder("arm64").disasm_lite(code, addr, limit)]


def test_an_arm64_word_is_decoded_once_however_often_its_range_is_read():
    """Tier 3 reads a range when it lifts it, for what a call to it reads, and after
    each call in it: 1.46 million rows on the clean fixture for 457,622 instructions.
    Each word is handed to capstone the first time and put together from what it
    printed after that, the target of a branch from the word (#596)."""
    _needs_capstone()
    from jadart import disasm
    from jadart.disasm import CodeRange, disassemble_range
    ret, nop = 0xD65F03C0, 0xD503201F
    words = [0xAA0103E0, 0x94000002, 0xB4000040, 0x54FFFFC1, 0x37180041, nop,
             0x17FFFFFA, ret]             # mov, bl, cbz, b.ne, tbnz, nop, b, ret
    # the same words at another place, so every branch names another target
    image, _all = _image_of(words + [nop] * 3 + words)
    first, second = CodeRange(0, 32, -1), CodeRange(44, 32, -1)
    asked = []
    disasm._decoder("arm64")
    real = disasm._MD["arm64"]

    class Counted:
        def disasm_lite(self, code, *rest):
            asked.append(len(code))
            return real.disasm_lite(code, *rest)

    disasm._A64_TEXT.clear()
    disasm._A64_BRANCH.clear()
    disasm._MD["arm64"] = Counted()
    try:
        got = disassemble_range(image, first)
        assert asked, "capstone was not asked for words it never saw"
        del asked[:]
        again, moved = disassemble_range(image, first), disassemble_range(image, second)
        assert asked == []
    finally:
        disasm._MD["arm64"] = real
    text = image.text
    assert got == again == _as_capstone_596(text[:32], 0, 8)
    assert moved == _as_capstone_596(text[44:76], 44, 8)
    assert [r[2] for r in moved[1:3]] == ["#0x38", "x0, #0x3c"]
    # Each answer is a list of its own: one a caller writes to is not the next one's.
    again[0] = None
    again.append(None)
    assert disassemble_range(image, first) == got


def test_rows_put_together_from_words_are_the_rows_capstone_prints():
    """Every class of word that names an address by its own place, at places where
    capstone spells the target in decimal, in hex and as a negative number, and words
    drawn at random, junk among them: what is put together the second time is what
    capstone prints, whatever `max_insns` and wherever the range starts (#596)."""
    _needs_capstone()
    from jadart import disasm
    from jadart.disasm import CodeRange, disassemble_range
    rng = random.Random(596)
    near = [0x17FFFFFF, 0x97FFFFFE, 0x54FFFFE0, 0x54FFFFCE, 0xB4FFFFE1, 0x35FFFFA2,
            0x36FFFFE3, 0xB7FFFF84, 0x14000001, 0x94000002, 0x5400002F, 0x34000025,
            0x10000040, 0x90000001, 0x58000042, 0x18FFFFE3, 0x98000044, 0xD8000020]
    pick = lambda: rng.choice(near) if rng.random() < 0.4 else (            # noqa: E731
        rng.choice((0x91, 0xD2, 0xF9, 0xAA, 0x8B, 0x14, 0x97, 0x54, 0xB4, 0x36)) << 24
        | rng.getrandbits(24)) if rng.random() < 0.95 else rng.getrandbits(32)
    disasm._A64_TEXT.clear()
    disasm._A64_BRANCH.clear()
    junk = 0
    for _ in range(300):
        words = [pick() for _ in range(rng.randrange(1, 9))]
        image, _all = _image_of([0] * 4 + words)
        for start in (0, 16):
            cr = CodeRange(start, 16 + 4 * len(words) - start, -1)
            for most in (1, 3, 5000):
                want, at = [], start
                while at < len(image.text) and len(want) < most:
                    want += _as_capstone_596(image.text[at:], at, most - len(want))
                    at = start + 4 * len(want)
                    if at < len(image.text) and len(want) < most:
                        w = int.from_bytes(image.text[at:at + 4], "little")
                        want.append((at, ".word", f"0x{w:08x}"))
                        at, junk = at + 4, junk + 1
                for _again in range(2):
                    assert disassemble_range(image, cr, most) == want, words
        kept = [w for w in words if w in disasm._A64_TEXT]
        for w in kept:
            for at in (0, 0x1234):
                assert [disasm._A64_TEXT[w]] == [r[1:] for r in _as_capstone_596(
                    w.to_bytes(4, "little"), at, 1)]
    assert junk and disasm._A64_TEXT and len(disasm._A64_BRANCH) > 8
    # `adr`, `adrp` and the literal loads print an address no rule here makes
    assert not {0x10000040, 0x90000001, 0x58000042} & set(disasm._A64_TEXT)


def test_the_words_kept_are_bounded():
    _needs_capstone()
    from jadart import disasm
    from jadart.disasm import CodeRange, disassemble_range
    was = disasm._A64_TEXT_MAX
    disasm._A64_TEXT.clear()
    disasm._A64_TEXT_MAX = 8
    try:
        for i in range(40):
            image, _all = _image_of([0xD2800000 | (i * 4 + k) << 5 for k in range(4)])
            for _again in range(2):
                rows = disassemble_range(image, CodeRange(0, 16, -1))
                assert rows == _as_capstone_596(image.text, 0, 4)
            assert 0 < len(disasm._A64_TEXT) <= 8
    finally:
        disasm._A64_TEXT_MAX = was


def test_a_decoder_that_does_not_import_keeps_no_frame_of_its_importer():
    # disasm.py kept the exception that capstone's import raised, to say it in the
    # refusal. An exception holds the frame it was raised in and every frame under it,
    # so whoever imported the module first was never freed. Where that was a lift, at
    # held.py's read of a pool slot, its graph and walk stayed for the life of the
    # process, and the test below counted them or not by which test had run before it
    # in a run without capstone. The text is kept now, and the refusal reads the same.
    import subprocess
    code = ("import gc, sys, weakref\n"
            "sys.modules['capstone'] = None\n"
            "class Held:\n"
            "    pass\n"
            "def first():\n"
            "    mine = Held()\n"
            "    from jadart import disasm\n"
            "    return weakref.ref(mine)\n"
            "ref = first()\n"
            "gc.collect()\n"
            "import jadart\n"
            "from jadart import disasm\n"
            "try:\n"
            "    disasm.require_decoder(None)\n"
            "except jadart.MissingDisassembler as e:\n"
            "    said = str(e)\n"
            "assert 'the import failed with: ModuleNotFoundError(' in said, said\n"
            "print('kept' if ref() is not None else 'ok')\n")
    top = os.path.join(os.path.dirname(__file__), "..")
    out = subprocess.run([sys.executable, "-c", code],
                         env=dict(os.environ, PYTHONPATH=top), capture_output=True,
                         text=True, timeout=120)
    assert out.stdout == "ok\n", out.stdout + out.stderr[-2000:]


def test_dart_3_15_beta_is_registered_with_its_function_kinds():
    """Dart 3.15 removed IrregexpFunction from the function kinds, so the three kinds
    behind it are one lower and the kind field is four bits wide where it was five.

    Nothing in the stream changes length and every gate passed on thirty builds of each
    beta read the 3.14 way, which took some fifty functions of a small program for
    record field getters and found no static bit. So the list is on the Epoch, and the
    fill pass hands every reader the numbering and the layout they already know."""
    from types import SimpleNamespace
    from jadart import fillwalk, versions
    from jadart.objstore import LAYOUTS
    from jadart.vmstubs import THREAD_JUMPS, THREAD_SLOTS, X64_THREAD

    usual = versions.FUNCTION_KINDS
    assert len(usual) == 17 and usual[13] == "IrregexpFunction"
    e14 = versions._EPOCHS[DART_3_14_BETA]
    betas = {"3d20a5ddcccc3190bf086bc37d678162": "3.15.0-118.1.beta",
             "413824795eb22e1d23e2f5b9bec5c0f8": "3.15.0-235.1.beta"}
    for h, tag in betas.items():
        epoch = versions._EPOCHS[h]
        assert (epoch.name, epoch.dart) == ("objectheader-3.15", tag)
        assert epoch.cid_table is e14.cid_table and epoch.merged
        assert epoch.fill_sized == e14.fill_sized
        assert epoch.fill_overrides == e14.fill_overrides
        assert epoch.function_kinds == usual[:13] + usual[14:]
        bits, to = epoch.function_kind_map()
        assert bits == 4 and len(to) == 16
        assert to[:13] == tuple(range(13)) and to[13:] == (14, 15, 16)
        assert [usual[i] for i in to[13:]] == [
            "DynamicInvocationForwarder", "FfiTrampoline", "RecordFieldGetter"]
        roots = LAYOUTS[tag]
        assert epoch.roots is roots and roots.count == 1694 == e14.roots.count - 4
        assert len(roots.stubs) == 176 and roots.class_base == 1361
        assert roots.class_cids == e14.roots.class_cids
        assert THREAD_JUMPS[tag] == THREAD_JUMPS[e14.dart]
        assert THREAD_SLOTS[tag] == THREAD_SLOTS[e14.dart]
        assert X64_THREAD[tag] == X64_THREAD[e14.dart]
        for features in ("product arm64 android compressed-pointers",
                         "product x64 android compressed-pointers",
                         "product arm android no-compressed-pointers"):
            assert versions.resolve(h, features).epoch is epoch
        assert h not in versions._NOT_READ
    assert versions.known_epochs()[-1].dart == "3.15.0-235.1.beta"

    class Stream:
        def __init__(self, values):
            self.values = list(values)

        def take(self):
            return self.values.pop(0)
        read_ref_id = read_unsigned = read_int = take

    def kind_tags(epoch, written):
        """What the fill pass records for Functions written with these kind_tags."""
        stream = []
        for tag in written:
            stream += [1, 2, 3, 4, 0, tag]      # four refs, code_index, kind_tag
        cl = SimpleNamespace(name="FunctionCid", count=len(written), start_ref=10)
        functions = []
        fillwalk._fill_refs(Stream(stream), cl, fillwalk._REFS["FunctionCid"],
                            functions, [], None, None,
                            {"epoch": epoch, "fdata": {}, "fsig": {}, "ftparams": {}})
        return [kt for _ref, _name, _owner, kt in functions]

    epoch = versions._EPOCHS["413824795eb22e1d23e2f5b9bec5c0f8"]
    above = 0b1011 << 4                        # what 3.15 writes above its four bits
    assert kind_tags(epoch, [above | 14, above | 13, 12, 15, 0b1 << 4]) == [
        0b1011 << 5 | 15, 0b1011 << 5 | 14, 12, 16, 0b1 << 5]
    # A release with the usual list is recorded as written.
    assert kind_tags(e14, [above | 14, 16]) == [above | 14, 16]


def test_a_code_of_the_vm_snapshot_is_named_only_once_its_list_is_proved():
    """A stub called through its Code in the pool is the vm snapshot's own object,
    whose ref is one of those the vm roots end with, in the order of the release's
    list. The ref is named under the proof a stub named by its bytes has, and by
    nothing less: a list one entry out would name every such call wrongly."""
    from jadart.vmstubs import MIN_ANCHORS, VM_STUBS, vm_stub_refs
    names = VM_STUBS[_VM_RELEASE]
    refs = tuple(range(2000, 2000 + len(names)))
    image, rooted, _at, _put = _stub_image()
    image.vm_stub_refs = refs
    got = vm_stub_refs(image, rooted)
    assert got == dict(zip(refs, names)) and got[2000 + names.index("InstanceOf")]
    # As many refs as the list has names, or none of them is named.
    image.vm_stub_refs = refs[:-1]
    assert vm_stub_refs(image, rooted) == {}
    image.vm_stub_refs = ()
    assert vm_stub_refs(image, rooted) == {}
    # Too few anchors, an anchor whose bytes differ, a release with no list.
    image, rooted, _at, _put = _stub_image(anchors=MIN_ANCHORS - 1)
    image.vm_stub_refs = refs
    assert vm_stub_refs(image, rooted) == {}
    image, rooted, _at, _put = _stub_image()
    image.vm_stub_refs = refs
    pc = sorted(rooted)[3]
    image.text[pc + 4:pc + 8] = b"\x1f\x20\x03\xd5"
    assert vm_stub_refs(image, rooted) == {}
    image, rooted, _at, _put = _stub_image()
    image.vm_stub_refs, image.epoch.dart = refs, "3.8.1"
    assert vm_stub_refs(image, rooted) == {}

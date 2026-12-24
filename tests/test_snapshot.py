"""The snapshot: header, releases, the alloc and fill passes."""
import os
import re
import struct

import pytest

import jadart
from jadart.program import recover_program
from jadart.snapshot import UnknownEpoch, parse_blob, parse_libapp, walk_isolate

from helpers import (
    CLEAN, DART_3_13, DART_3_14_BETA, EPOCH_HASHES, IOS_DYLIB, _IOS_HOWTO, KNOWN_HASH,
    OBF, ROOT, _bits, _dart_3_13_snapshot, _held_fr, _held_pool_map, _merged_elf,
    _minimal_elf64, _needs_capstone, _skip, _wref, _ws, _wu,
)


def test_parses_both_snapshots():
    s = parse_libapp(CLEAN)
    assert set(s) == {"vm", "isolate"}


def test_version_hash_and_epoch():
    s = parse_libapp(CLEAN)
    assert s["isolate"].version_hash == KNOWN_HASH
    assert s["isolate"].epoch is not None
    assert s["isolate"].epoch.dart == "3.12.2"
    # Was pinned to "kModule", which is what made the mislabel durable: Snapshot::Kind
    # omitted kFullCore, every value from 1 up shifted, and the test locked the result in.
    # A Flutter release snapshot is kFullAOT. See test_snapshot_kind_matches_the_vm_enum.
    assert s["isolate"].kind_name == "kFullAOT"


def test_base_objects_invariant():
    # the isolate snapshot's base objects are the vm snapshot's objects
    s = parse_libapp(CLEAN)
    assert s["isolate"].num_base_objects == s["vm"].num_objects


def test_counts_sane():
    s = parse_libapp(CLEAN)
    iso = s["isolate"]
    assert iso.num_objects > 40000
    assert iso.num_clusters > 300
    assert 0 <= iso.first_cluster_cid < 4096  # sane predefined cid range


def test_obfuscation_does_not_change_format():
    # The FORMAT is identical (same epoch); the object POPULATION is not, because
    # obfuscation strips name strings, removing String objects and reclustering.
    c = parse_libapp(CLEAN)["isolate"]
    o = parse_libapp(OBF)["isolate"]
    assert c.version_hash == o.version_hash
    assert c.epoch.name == o.epoch.name
    assert o.num_objects > 20000 and o.num_clusters > 300  # still parses sanely
    # ~43% of objects vanish under obfuscation: those are the stripped name
    # strings, which is exactly why name recovery drops to 0%.
    assert o.num_objects < c.num_objects * 0.75


def test_fail_loud_on_unknown_epoch():
    # length has to be inside the blob: parse_blob rejects an impossible one before it
    # ever reaches the epoch lookup, and this test is about the epoch lookup.
    body = (b"deadbeef" * 4) + b"\x00" + bytes([0x80, 0x80, 0x80, 0x80, 0x80])
    fake = (struct.pack("<I", 0xDCDCF5F5) + struct.pack("<q", len(body))
            + struct.pack("<q", 2) + body)
    try:
        parse_blob(bytes(fake), "test", strict=True)
    except UnknownEpoch:
        return
    raise AssertionError("did not fail loud on unknown epoch")


def test_truncated_snapshot_fails_loud():
    # A truncated/malformed blob must raise TruncatedSnapshot, not a bare IndexError
    # or ValueError leaking from the stream.
    from jadart.stream import TruncatedSnapshot
    # (a) features C-string with no terminator
    b1 = (struct.pack("<I", 0xDCDCF5F5) + struct.pack("<q", 44) + struct.pack("<q", 2)
          + b"a" * 32 + b"no-null-here")
    try:
        parse_blob(b1, "isolate", strict=False)
        raise AssertionError("unterminated features string did not fail loud")
    except TruncatedSnapshot:
        pass
    # (b) blob ends before the count varints
    b2 = (struct.pack("<I", 0xDCDCF5F5) + struct.pack("<q", 1) + struct.pack("<q", 2)
          + b"a" * 32 + b"feat\x00")
    try:
        parse_blob(b2, "isolate", strict=False)
        raise AssertionError("blob truncated before counts did not fail loud")
    except TruncatedSnapshot:
        pass


def test_non_flutter_elf_fails_loud_not_silent():
    # A valid ELF with no Dart snapshot must raise (was: return {} -> CLI printed
    # nothing and exited 0).
    import tempfile
    from jadart.snapshot import parse_libapp
    with tempfile.NamedTemporaryFile(suffix=".so", delete=False) as f:
        f.write(_minimal_elf64())
        path = f.name
    try:
        parse_libapp(path)
        raise AssertionError("non-Flutter ELF returned silently instead of failing loud")
    except jadart.InputError:
        # The documented type, not a bare ValueError. A caller writing the `except
        # jadart.JadartError` the package docstring promises has to be able to catch this,
        # which is the whole point of the taxonomy.
        pass
    finally:
        os.unlink(path)


# FluBench ground truth (tests/fixtures/ground_truth.json)
GT_CLASSES = ["BenchAccount"]
GT_FUNCS = ["BenchAccount", "benchCheckSecret", "benchComputeChecksum", "benchDecodeFlag",
            "benchFetchToken", "benchFirstOrDefault", "benchMakeAdder", "benchMakePair",
            "benchWithdraw"]


def test_alloc_walk_completes_clean():
    # The alloc walk asserts assigned refs == num_objects internally; reaching here
    # (no AllocError) means every one of the 356 clusters' read patterns is byte-exact.
    r = walk_isolate(CLEAN)
    assert len(r["clusters"]) == r["header"].num_clusters == 356
    assert r["header"].num_objects == 54145


def test_alloc_walk_completes_obf():
    r = walk_isolate(OBF)
    assert len(r["clusters"]) == r["header"].num_clusters
    assert r["header"].num_objects == 30969


def test_name_recovery_clean_matches_ground_truth():
    strings = set(walk_isolate(CLEAN)["strings"])
    assert all(c in strings for c in GT_CLASSES), "class name recall < 100% on clean"
    assert all(f in strings for f in GT_FUNCS), "function name recall < 100% on clean"


def test_obfuscation_strips_names():
    # --obfuscate removes the identifier strings from the snapshot; recall drops to 0.
    strings = set(walk_isolate(OBF)["strings"])
    assert not any(c in strings for c in GT_CLASSES)
    assert not any(f in strings for f in GT_FUNCS)


def test_fill_walk_byte_exact_clean():
    # recover_program runs the whole fill pass; walk_fill validates internally by
    # landing on the roots offset. 2350 Class objects recovered == byte-exact reach.
    prog = recover_program(CLEAN)
    assert len(prog.classes) == 2350


def test_full_string_pool_recovers_noncanonical_literal():
    # The non-canonical string literal lives in a late String cluster; only a full
    # fill walk reaches it.
    prog = recover_program(CLEAN)
    assert "FLUBENCH{str_literal_compare}" in set(prog.strings.values())


def test_fill_walk_completes_obf():
    # Obfuscated build fill walk must also complete byte-exactly (fewer named funcs).
    prog = recover_program(OBF)
    assert len(prog.classes) > 2000
    assert "FLUBENCH{str_literal_compare}" in set(prog.strings.values())


ARM32 = os.path.join(ROOT, "tests/fixtures/app/build/app/intermediates/flutter/release/"
                           "armeabi-v7a/app.so")


def _isolate_blob_by_magic(path):
    """Read a snapshot blob without the ELF reader (the arm32 build is ELF32)."""
    raw = open(path, "rb").read()
    offs = [i for i in range(0, len(raw) - 4)
            if struct.unpack_from("<I", raw, i)[0] == 0xDCDCF5F5]
    return raw[offs[-1]:] if offs else None


def test_multiple_epochs_resolve():
    # Six format epochs, spanning Dart 3.8 to 3.12. Each is keyed on the hash a build from
    # that release carries, and each declares the grammars it was validated against.
    from jadart import versions
    for dart, h in EPOCH_HASHES.items():
        epoch = versions._EPOCHS.get(h)
        assert epoch is not None, f"dart {dart} not registered"
        assert epoch.dart == dart
        assert epoch.grammars, f"{dart} claims no grammar"
        p = versions.resolve(h, "product arm64 android compressed-pointers")
        assert p is not None and p.epoch.dart == dart


def test_uncompressed_pointers_parse_end_to_end():
    # iOS is no-compressed-pointers: String/PcDescriptors/CodeSourceMap/CompressedStackMaps
    # route through RODataDeserializationCluster, whose ReadFill is empty and whose payload
    # lives in the RO data image. Getting the object graph AND the identifier pool out of a
    # target with a different cluster routing is the whole point of the profile split.
    if not os.path.exists(IOS_DYLIB):
        _skip(f"  SKIP test_uncompressed_pointers_parse_end_to_end ({_IOS_HOWTO})")
    from jadart.program import recover_program
    from jadart.clusters import RODATA
    prog = recover_program(IOS_DYLIB)
    names = {k.name for k in prog.user_classes()}
    assert len(names) > 1000, f"only {len(names)} user classes recovered"
    # the same app built for Android recovers these; iOS must not silently come back empty
    assert "LicenseVault" in names and "VaultPage" in names
    lv = next(k for k in prog.classes if k.name == "LicenseVault")
    assert {m.name for m in lv.members} >= {"withdraw", "checksum", "checkSecret",
                                            "classify", "scoreKey"}
    # the identifier pool is read out of the data image, not the stream
    assert len(prog.strings) > 5000
    assert any("JADART{" in s for s in prog.strings.values())


def test_cid_table_matches_the_epoch():
    # The cid table must come from the SAME SDK release as the binaries being parsed. It was
    # previously expanded from SDK main, which inserted a predefined class at cid 96 and
    # shifted the whole tail by one: cid 112 read as FfiStructCid when the 3.12.2 truth is
    # TypedDataInt8ArrayCid, so the anchor of the typed-data range was routed as an FFI
    # instance. These assertions tie the table to the epoch constants, which were derived
    # independently (empirically, from the corpus) and so form a real cross-check.
    from jadart import cids as C, versions
    from jadart.clusters import routing
    epoch = versions.resolve(KNOWN_HASH, "product arm64 android compressed-pointers").epoch
    table = epoch.cid_table
    assert C.NUM_PREDEFINED_CIDS == epoch.num_predefined_cids == table.num_predefined == 175
    assert table.name(epoch.td_int8_cid) == "TypedDataInt8ArrayCid"
    assert table.name(epoch.td_byte_data_view_cid) == "ByteDataViewCid"
    assert C.kTypedDataInt8ArrayCid == epoch.td_int8_cid
    # the typed-data anchor must not be swallowed by the FFI instance routing
    assert epoch.td_int8_cid not in routing(epoch).ffi_instance
    assert epoch.typed_data_kind(epoch.td_int8_cid) == "internal"
    assert table.name(96).startswith("Ffi")
    # constants are resolved through the table, so they cannot drift from it
    assert C.kStringCid == C.NAME_TO_CID["StringCid"]


def test_cid_numbering_is_per_epoch():
    # The cid behind a class name is not stable across the supported range, so each epoch
    # carries its own table. Two moves happened inside it, and both are silent: 3.4/3.5
    # predate Bytecode at cid 19 so their whole tail sits one lower, and 3.6-3.8 order
    # UnlinkedCall / MonomorphicSmiableCall / CallSiteData differently from 3.9+.
    from jadart import versions
    by_dart = {e.dart: e for e in versions.known_epochs()}
    e34, e38, e312 = by_dart["3.4.4"], by_dart["3.8.1"], by_dart["3.12.2"]

    assert e34.cid_table.num_predefined == 174
    assert e38.cid_table.num_predefined == e312.cid_table.num_predefined == 175
    # the shift: String moves with the tail, which is why 3.4 reports first_cid 92
    assert e34.cid_table.cid("StringCid") == 92
    assert e312.cid_table.cid("StringCid") == 93

    # The dangerous one. Both names route as FIXED clusters so the alloc pass survives the
    # swap, and only the fill pass would notice, because their layouts differ (2 refs and a
    # byte against no refs and two varints). A binary carrying either cluster used to
    # desync while every acceptance gate stayed green.
    assert e38.cid_table.cid("UnlinkedCallCid") != e312.cid_table.cid("UnlinkedCallCid")
    for epoch in (e34, e38, e312):
        t = epoch.cid_table
        assert t.name(t.cid("UnlinkedCallCid")) == "UnlinkedCallCid"
        assert t.name(t.cid("MonomorphicSmiableCallCid")) == "MonomorphicSmiableCallCid"


def test_cluster_tag_packing_changed_at_3_4():
    # Dart 3.4 replaced the cluster tag rather than moving a bit in it. Before it,
    # ReadCluster read a uint64 of `cid << 1 | is_canonical` with no immutable flag; from
    # 3.4 the tag IS an object header word. Decoding one as the other yields cid 0 on the
    # very first cluster, which is what the epoch names are distinguishing.
    from jadart import versions
    by_dart = {e.dart: e for e in versions.known_epochs()}
    old, new = by_dart["3.3.4"].tag, by_dart["3.4.4"].tag
    assert old.packing == "cid_and_canonical" and old.wide
    assert new.packing == "objectheader" and not new.wide

    # 0xB9 is a real first-cluster tag from the 3.3 corpus binary: canonical String.
    assert old.decode(0xB9) == (92, True, False)
    # the same bytes under the 3.4 layout decode to nothing usable
    assert new.decode(0xB9)[0] == 0
    # and a real 3.4 tag: 0x5c042 -> cid 92, canonical. 3.4 reads the immutable flag at bit
    # 6 (0x40 is set here); 3.12 moved it to bit 7, which is the 0x5c082 spelling.
    assert new.decode(0x0005C042) == (92, True, True)
    assert by_dart["3.12.2"].tag.decode(0x0005C082) == (92, True, True)


def test_objectpool_entry_bits_changed_at_3_3():
    # A separate boundary one release earlier, which is the point: the format's moving
    # parts do not change together. 3.3 added SnapshotBehaviorBits and narrowed TypeBits to
    # four bits with PatchableBit at 4; before that TypeBits was seven bits wide with
    # PatchableBit at 7. Reading an older pool the new way makes every patchable entry look
    # like a non-zero behavior, which skips its value and desyncs the fill.
    from jadart import versions
    by_dart = {e.dart: e for e in versions.known_epochs()}
    assert by_dart["3.2.6"].objpool_has_behavior is False
    assert by_dart["3.3.4"].objpool_has_behavior is True
    assert by_dart["3.12.2"].objpool_has_behavior is True


def test_unvalidated_epoch_is_identified_but_refused():
    # An epoch whose grammar has not passed the gates on a real binary must refuse, not
    # guess. The alloc pass would otherwise "succeed" and return a plausible wrong graph.
    # Tested against a synthetic epoch so it keeps holding as real versions get gated.
    from jadart import versions
    fake = "0" * 32
    versions._EPOCHS[fake] = versions.Epoch(
        name="test-ungated", dart="9.9.9", grammars=frozenset(),
        notes="identified, no validated cluster grammar")
    try:
        versions.resolve(fake, "product arm64 android compressed-pointers")
    except versions.UnsupportedTarget as exc:
        assert "no validated cluster grammar" in str(exc)
    else:
        raise AssertionError("an ungated epoch must refuse rather than parse")
    finally:
        del versions._EPOCHS[fake]


def test_dart_3_1_object_pool_and_patchclass_deltas():
    # 3.1 needs two things nothing in app_snapshot.cc reports, and both are invisible to a
    # byte-count diff of the serializer.
    from jadart import versions
    by_dart = {e.dart: e for e in versions.known_epochs()}
    e31, e32 = by_dart["3.1.5"], by_dart["3.2.6"]

    # ObjectPool::EntryType numbered kTaggedObject first until 3.2 swapped it with
    # kImmediate. Same shape, so every length check still agrees; a tagged entry is just
    # spelled 0x80 rather than 0x81, and reading it the other way round consumes a signed
    # immediate where a ref id was written.
    assert e31.objpool_tagged_first is True
    assert e32.objpool_tagged_first is False

    # PatchClass serialized three refs in 3.1 (patched_class, origin_class, script) and two
    # from 3.2 (wrapped_class, script). The cutoff lives in raw_object.h's
    # to_snapshot(kFullAOT), not in the serializer, so the fill silently under-read one ref
    # per object, 440 of them, which is the 785 bytes the walk arrived early by.
    assert e31.fill_overrides["PatchClassCid"][0] == 3
    assert not e32.fill_overrides
    from jadart.fillwalk import _REFS
    assert _REFS["PatchClassCid"][0] == 2, "the base table stays the 3.2+ shape"


def test_dart_2_19_and_3_0_deltas():
    # The two oldest epochs need changes that live outside the serializer entirely.
    from jadart import versions
    by_dart = {e.dart: e for e in versions.known_epochs()}
    e219, e30, e31 = by_dart["2.19.6"], by_dart["3.0.6"], by_dart["3.1.5"]

    # Record stored a field count plus a field_names array until 3.0 packed the count into
    # a RecordShape and dropped the array. Same leading varint, different meaning, and one
    # fewer ref per record.
    assert e219.record_has_field_names is True
    assert e30.record_has_field_names is False and e31.record_has_field_names is False

    # TypeRef was a class of its own before 3.1 folded it away, so those epochs need both a
    # cid for it and a fill spec; later ones simply have no such name in their table.
    for e in (e219, e30):
        assert e.cid_table.get("TypeRefCid") > 0
        assert e.fill_overrides["TypeRefCid"] == (2, [], -1, -1)
    assert e31.cid_table.get("TypeRefCid") == -1

    # TypeParameter stays three refs across the boundary, but for different reasons: 2.19
    # is type_test_stub + hash + bound, and 3.1 is type_test_stub + hash + owner because
    # `hash` moved up into UntaggedAbstractType. Only the scalars give it away.
    assert e219.fill_overrides["TypeParameterCid"][0] == 3
    assert e219.fill_overrides["TypeParameterCid"][1] == ["T", "B", "B", "B"]
    assert e30.fill_overrides["TypeParameterCid"][1] == ["T", "T", "T", "B"]
    from jadart.fillwalk import _REFS
    assert _REFS["TypeParameterCid"] == (3, ["T", "T", "B"], -1, -1)


def test_library_prefix_has_a_fill_grammar():
    """`import ... deferred as x` is a cluster the corpus never produced.

    FluffyChat 1.29 (dart 3.12.2, 22.9 MB of Dart) failed at cluster #1080 of 1090 with
    "no fill grammar for cluster cid 46 (LibraryPrefixCid)". No binary in flubench has one,
    because flubench is a single app we wrote and it never used a deferred import. That is
    the corpus being narrow rather than the format being hard.

    The grammar is fixed by the VM: WriteFromTo runs `name` through to_snapshot(kind),
    which for kFullAOT is `imports_`, so the importer is NOT written and there are two
    refs, not the three the field list suggests, then num_imports_ as Write<uint16_t>
    and is_deferred_load_ as Write<bool> (app_snapshot.cc:4711).
    """
    from jadart.fillwalk import _REFS, T, B
    assert "LibraryPrefixCid" in _REFS, "a real app cannot be parsed without it"
    num_refs, scalars, name_idx, owner_idx = _REFS["LibraryPrefixCid"]
    assert num_refs == 2, "kFullAOT stops at imports_; importer_ is not serialised"
    assert scalars == [T, B], "uint16 num_imports then bool is_deferred_load"
    assert name_idx == 0, "name is the first ref, so a prefix can be named"
    assert owner_idx == -1, "the importing library is not in the AOT stream to point at"


def test_a_simd_constant_is_read_as_its_sixteen_bytes():
    """A const Float64x2, Float32x4 or Int32x4 has a cluster from Dart 3.4 on, and its
    fill is the 16 bytes of each value (Simd128DeserializationCluster::ReadFill,
    app_snapshot.cc:5823-5835 at 3.13.0). jadart had no grammar for it, so the one app
    in 215 that holds such a constant was refused whole. Before 3.4 no release can
    write the cluster, and a snapshot that claims one is still refused."""
    from jadart import versions
    from jadart.clusters import FIXED, Cluster
    from jadart.fillwalk import FillError, walk_fill
    from jadart.stream import ReadStream

    values = struct.pack("<2d", 0.0, 1.0) + struct.pack("<4f", 1, 2, 3, 4)
    blob = values + b"\x80"

    def fill(dart, name="Float64x2Cid"):
        epoch = next(e for e in versions.known_epochs() if e.dart == dart)
        cl = Cluster(index=0, cid=epoch.cid_table.cid(name), canonical=True,
                     immutable=True, pattern=FIXED, count=2, start_ref=7, stop_ref=9,
                     alloc_start=0, alloc_end=0, name=name)
        return walk_fill(ReadStream(blob, 0), [cl], epoch)

    for dart in ("3.4.4", "3.13.0"):
        for name in ("Float64x2Cid", "Float32x4Cid", "Int32x4Cid"):
            fr = fill(dart, name)
            assert fr.end_pos == 32, (dart, name)
            assert fr.simd128 == {7: values[:16], 8: values[16:]}
    for dart in ("3.3.4", "2.19.6"):
        with pytest.raises(FillError, match="no fill grammar .*Float64x2Cid"):
            fill(dart)


def test_recovered_strings_are_line_safe():
    # Dart literals are arbitrary text. Written raw, one string holding a newline becomes
    # two lines, `file` calls the whole dump binary, and grep then skips it SILENTLY, so a
    # string that was recovered perfectly well reads as missing. That cost real time once.
    from jadart.fill import printable
    assert printable("plain") == "plain"
    assert printable("two\nlines") == "two\\nlines"
    assert printable("tab\there") == "tab\\there"
    assert printable("nul\x00byte") == "nul\\x00byte"
    assert printable("back\\slash") == "back\\\\slash"
    # not ASCII newlines, but several tools still break lines on them
    for cp in (0x85, 0x2028, 0x2029):
        assert "\n" not in printable("a" + chr(cp) + "b")
        assert printable("a" + chr(cp) + "b") != "a" + chr(cp) + "b"
    # a lone surrogate from a split UTF-16 pair must not reach the output either
    assert printable("a\ud800b") == "a\\ud800b"
    # and the property that matters: no output line ever contains a newline
    for s in ("a\nb", "a\r\nb", "x" * 10, "\x1b[31m"):
        assert "\n" not in printable(s)


def test_a_lone_surrogate_in_a_string_is_kept_and_printed_as_an_escape(tmp_path, capsys):
    # A Dart string is UTF-16 code units, and nothing makes them pair up: half a pair
    # is a legal string. Decoded with "replace", every such unit became U+FFFD, so two
    # different strings read as one, and both read as a string that really holds
    # U+FFFD. The fixture has one of those and a one character string, U+2026, whose
    # two bytes are patched here to the unit D800.
    import json
    from jadart import cli
    from jadart.fill import printable, read_string_cluster_fill
    from jadart.fillwalk import _rodata_string
    from jadart.stream import ReadStream

    clean = recover_program(CLEAN).strings
    ref, = (r for r, s in clean.items() if s == "\u2026")
    real, = (r for r, s in clean.items() if s == "\ufffd")
    data = bytearray(open(CLEAN, "rb").read())
    # the length and width of the string, 1 << 1 | 1 as one byte, then its unit
    at = data.index(b"\x83\x26\x20")
    data[at + 1:at + 3] = b"\x00\xd8"
    path = tmp_path / "libapp.so"
    path.write_bytes(data)
    got = recover_program(str(path)).strings
    assert got[ref] == "\ud800" and got[real] == "\ufffd"
    assert {r for r in clean if clean[r] != got[r]} == {ref}
    assert (printable(got[ref]), printable(got[real])) == ("\\ud800", "\ufffd")

    # It reaches the output as the escape, on a stream that could not encode it raw.
    assert cli.main(["strings", "-p", str(path)]) == 0
    lines = capsys.readouterr().out.split("\n")
    assert "\\ud800" in lines and "\ufffd" in lines
    assert cli.main(["strings", "-j", str(path)]) == 0
    out = capsys.readouterr().out
    out.encode("utf-8")
    assert "\ud800" in json.loads(out)["strings"]

    # The three readers of two-byte text agree: the stream's two, and the one for
    # strings in the read-only data image. A pair still makes its one character.
    units = b"\x00\xd8" + b"\x3d\xd8\x00\xde" + b"\x00\xdc"
    want = "\ud800\U0001f600\udc00"

    class Cluster:
        name, count = "StringCid", 1

    stream = bytes([0x80 + (4 << 1 | 1)]) + units
    assert read_string_cluster_fill(ReadStream(stream), Cluster) == [want]

    class Table:
        @staticmethod
        def cid(name):
            return 95

    blob = struct.pack("<QQ", 95 << 12, 4 << 1) + units
    assert _rodata_string(blob, 0, 16, 8, "<Q", Table) == want


def test_the_root_of_an_app_with_deferred_components_is_filled_to_its_end(capsys):
    # An app with deferred components (Play feature delivery) has loading units: the
    # root libapp.so and a libapp.so-N.part.so for each. The root's Code cluster holds
    # the Code of every unit, and its fill has the deferred ones after the root's own
    # (CodeDeserializationCluster::ReadFill, app_snapshot.cc:2995-3064 at 3.14.5).
    # The walk read the root's own only, so every such app ended "the stream is
    # desynced". tests/fixtures/deferred is one, built as the README there says.
    from jadart import cli
    from jadart.clusters import Cluster
    from jadart.disasm import load_instructions
    from jadart.fillwalk import _fill_code
    from jadart.stream import ReadStream
    from helpers import _capstone_available
    root = os.path.join(ROOT, "tests/fixtures/deferred/lib/arm64-v8a/libapp.so")

    prog = recover_program(root)
    names = {c.name for c in prog.classes}
    assert {"RootAccount", "Vault", "Ledger"} <= names
    # A unit's own constants are in its own file, with its code.
    texts = set(prog.strings.values())
    assert "root account " in texts and "deferred: short by " not in texts
    _image, fr, _hdr = load_instructions(root)
    by_ref = {ref: fr.strings.get(name) for ref, name, _owner, _kind in fr.functions}
    deferred = {by_ref.get(ref) for ref in fr.deferred_owners}
    assert {"withdrawDeferred", "describeDeferred", "deferredNames", "moreGreeting",
            "total"} <= deferred, sorted(map(str, deferred))
    owners = {owner for _ref, owner, _index in fr.codes}
    assert "rootDescribe" in {by_ref.get(ref) for ref in owners}
    assert "rootDescribe" not in deferred and not owners & fr.deferred_owners

    # The gates hold on it, and a method of a deferred unit says where its code is.
    if _capstone_available():
        assert cli.main(["verify", root]) == 0
        assert "Tier A 13/13" in capsys.readouterr().out
        assert cli.main(["decompile", root, "Vault"]) == 0
        out = capsys.readouterr().out
        assert ("  withdrawDeferred();  // its code is in a deferred unit, not in "
                "this file\n") in out
        assert cli.main(["decompile", root, "RootAccount"]) == 0
        assert '"root account "' in capsys.readouterr().out

    # The fill alone, on a cluster of one Code of the root unit and two deferred: a
    # payload_info for the first only, and six refs for each.
    cl = Cluster(index=0, cid=0, canonical=False, immutable=False, pattern="code",
                 name="CodeCid", count=1, start_ref=50, stop_ref=53, alloc_start=0,
                 alloc_end=0, main_count=1)
    one = bytes([0x80 + n for n in range(1, 7)])
    st = ReadStream(bytes([0x80 + 9]) + one * 3 + b"\xff")
    codes, later = [], []
    _fill_code(st, cl, codes, [0], {}, False, later)
    assert st.pos == 1 + 18, "the fill of the two deferred Code was not read"
    assert codes == [(50, 1, 0)] and later == [1, 1]

    # A unit's own file is refused as what it is.
    assert cli.main(["info", root + "-2.part.so"]) == 2
    said = capsys.readouterr().err
    assert "this reads as a deferred loading unit of an app" in said
    assert "13599 base objects, which are the root unit's" in said


def test_routing_follows_the_epoch_not_the_bundled_table():
    # Routing rules are written against class NAMES; the cid map they produce must be
    # rebuilt per epoch, or an older binary gets 3.12's numbering applied to it.
    from jadart import versions
    from jadart.clusters import routing, FIXED, STRING, CLASS
    by_dart = {e.dart: e for e in versions.known_epochs()}
    for dart in ("3.4.4", "3.8.1", "3.12.2"):
        epoch = by_dart[dart]
        t, r = epoch.cid_table, routing(by_dart[dart])
        assert r.switch[t.cid("StringCid")] == STRING
        assert r.switch[t.cid("ClassCid")] == CLASS
        assert r.switch[t.cid("UnlinkedCallCid")] == FIXED
        assert r.instance_cid == t.cid("InstanceCid")
        # FfiTrampolineData has its own FIXED cluster and must never be routed as an
        # FFI instance, in any epoch (this desynced the whole pass when it was).
        assert t.cid("FfiTrampolineDataCid") not in r.ffi_instance


def test_profile_key_includes_arch_and_pointer_model():
    # The hash alone does not identify a parse profile: the same version hash covers
    # compressed and uncompressed targets, which use different cluster routing.
    from jadart import versions
    p = versions.resolve(KNOWN_HASH, "product arm64 android compressed-pointers")
    assert p is not None and p.epoch.dart == "3.12.2"
    assert p.arch.name == "arm64" and p.arch.compressed and p.arch.word_size == 8
    assert p.arch.rodata_clusters is False
    # x64 android shares the grammar key with arm64, which is why it parses unmodified
    x = versions.resolve(KNOWN_HASH, "product x64 android compressed-pointers")
    assert x.arch.grammar_key == p.arch.grammar_key
    # an unknown hash still returns None so the caller raises UnknownEpoch
    assert versions.resolve("0" * 32, "product arm64 android compressed-pointers") is None


def test_uncompressed_target_is_rejected_before_parsing():
    # Regression for a silent-wrongness bug: the arm32 build carries the SAME version hash
    # but is no-compressed-pointers, which routes String/PcDescriptors/CodeSourceMap/
    # CompressedStackMaps through RODataDeserializationCluster (app_snapshot.cc:9391).
    # jadart has no grammar for that, yet the alloc-pass self-check (assigned ==
    # num_objects) PASSES on it, so the walk used to "succeed" and only fail later in fill.
    from jadart import versions
    # 64-bit uncompressed (iOS) and 32-bit arm are both implemented now. The epoch must
    # claim exactly what it has a grammar for (no more, no less) so a word size nothing
    # has been gated on still has to be refused.
    assert versions.resolve(KNOWN_HASH, "product arm64 ios no-compressed-pointers")
    assert versions.resolve(KNOWN_HASH, "product arm android no-compressed-pointers")
    for features in ("product riscv32 linux compressed-pointers",    # 32-bit COMPRESSED:
                                                                     # no such grammar
                     "product ia32 linux compressed-pointers"):
        try:
            versions.resolve(KNOWN_HASH, features)
            assert False, f"target should be rejected: {features}"
        except versions.UnsupportedTarget as e:
            assert "uncompressed" in str(e)
    if os.path.exists(ARM32):
        blob = _isolate_blob_by_magic(ARM32)
        assert blob is not None, "no snapshot magic in the arm32 build"
        # rejected before any snapshot bytes are consumed, and --lenient does not bypass it
        for strict in (True, False):
            try:
                parse_blob(blob, "isolate", strict=strict)
                assert False, f"arm32 blob parsed with strict={strict}"
            except versions.UnsupportedTarget:
                pass


def test_ref_id_is_bounded():
    # datastream.h ReadRefId expands STAGE exactly four times (28 bits) and then asserts.
    # Unbounded, a desynced stream silently scans for the next high-bit byte instead of
    # failing loud.
    from jadart.stream import ReadStream, TruncatedSnapshot, REF_ID_MAX_BYTES
    assert REF_ID_MAX_BYTES == 4
    assert ReadStream(bytes([0x81])).read_ref_id() == 1                    # 1-byte
    assert ReadStream(bytes([0x01, 0x81])).read_ref_id() == (1 << 7) + 1   # 2-byte
    try:
        ReadStream(bytes([0x01] * 8)).read_ref_id()
        assert False, "unterminated ref id should raise"
    except TruncatedSnapshot as e:
        assert "desync" in str(e)


def test_a_prerelease_epoch_does_not_break_the_unknown_epoch_message():
    """The fail-loud path has to survive every version string the map can hold.

    `known_epochs` sorted on `[int(p) for p in dart.split(".")]`, which is fine while every
    registered epoch is a stable release and raises ValueError the moment one is not. The
    handler that builds the unknown-epoch message calls it, so registering the first beta
    turned "this binary carries a hash I do not know" into a bare ValueError from inside
    the reporting code, the one place that must not fail, because it is what a user gets
    instead of a wrong answer."""
    from jadart.versions import known_epochs, _release_order

    got = [e.dart for e in known_epochs()]
    assert got == sorted(got, key=_release_order), "known_epochs is not in release order"
    assert _release_order("3.3.0-174.2.beta") < _release_order("3.3.0"), (
        "a beta carries the version it is working towards, so it comes first")
    assert _release_order("3.0.1") < _release_order("3.0.6") < _release_order("3.1.0")
    assert len(got) == len(set(zip(got, range(len(got))))), "sort was not total"


def test_an_epoch_switch_keys_on_the_family_not_the_release():
    """Two releases of one era must get the same profile.

    Every per-epoch switch used to test the version STRING, `_dart in ("2.19.6",
    "3.0.6", ...)`, so registering 3.0.1 beside 3.0.6 silently turned four of them off
    and built a profile for an era that does not exist. They key on the family name now,
    and this is the property that says so."""
    from jadart.versions import _EPOCHS
    from collections import defaultdict

    by_family = defaultdict(list)
    for e in _EPOCHS.values():
        by_family[e.name].append(e)
    shared = {n: v for n, v in by_family.items() if len(v) > 1}
    assert shared, "no era has two releases registered, so this proves nothing"
    for name, group in sorted(shared.items()):
        for field in ("objpool_has_behavior", "objpool_tagged_first",
                      "record_has_field_names", "type_class_id_shift", "fill_overrides",
                      "num_predefined_cids", "td_int8_cid", "grammars"):
            vals = {repr(getattr(e, field)) for e in group}
            assert len(vals) == 1, (
                f"{name}: {field} differs across releases of one era: {vals}")


def test_a_cut_literal_is_read_no_further_than_its_cut():
    """quoted(s, limit) escaped all of `s` before cutting it, so a pool naming one long
    string from every slot cost slots times its length (#91). It reads `limit + 1`
    characters now, and cuts exactly where it did."""
    import random
    from unittest import mock
    from jadart import fill

    def before(s, limit):
        body = fill.printable(s).replace('"', '\\"')
        if not limit or len(body) <= limit:
            return f'"{body}"'
        out, n = [], 0
        for ch in s:
            piece = fill.printable(ch).replace('"', '\\"')
            if n + len(piece) > limit - 3:
                break
            out.append(piece)
            n += len(piece)
        return '"' + "".join(out) + '..."'

    rng = random.Random(91)
    alphabet = 'ab"\\\n\x01\u202e\U0001f600 ,'
    for _ in range(3000):
        limit = rng.choice([0, 5, 10, 200])
        s = "".join(rng.choice(alphabet)
                    for _ in range(rng.randint(0, 2 * (limit or 20) + 5)))
        assert fill.quoted(s, limit) == before(s, limit), (s, limit)

    read = []
    real = fill.printable
    with mock.patch.object(fill, "printable", lambda t: read.append(len(t)) or real(t)):
        fill.quoted("A" * 10**6, 200)
    assert sum(read) <= 2 * 201, f"read {sum(read)} characters to cut at 200"


def test_type_class_id_shift_follows_the_nullability_width():
    """UntaggedAbstractType.flags_ puts TypeClassIdBits above nullability, and nullability
    narrowed from 2 bits to 1 at Dart 3.5 (raw_object.h: NullabilityBits vs
    NullabilityBit). So the shift is 4 through 3.4 and 3 from 3.5. Hardcoding 3 decoded
    every Type one bit off on six of the fifteen epochs, which showed up as fewer resolved
    superclasses rather than as an error.

    Stated as the rule and not as a list of releases. It was a list once, and it went stale
    the first time a second release of an existing era was registered: 3.0.1 is pre-3.5 and
    wants the same shift as 3.0.6, and an enumeration has no way to know that."""
    from jadart.versions import _EPOCHS, _release_order
    by_dart = {ep.dart: ep.type_class_id_shift for ep in _EPOCHS.values()}
    for d, shift in by_dart.items():
        want = 4 if _release_order(d) < _release_order("3.5.0") else 3
        assert shift == want, f"dart {d}: shift {shift}, expected {want}"
    assert any(v == 4 for v in by_dart.values()), "no epoch uses the pre-3.5 shift"
    assert any(v == 3 for v in by_dart.values()), "no epoch uses the 3.5+ shift"


def test_readstream_decoders_are_byte_exact_and_fail_loud():
    """The varint decoders index the buffer directly and turn IndexError into
    TruncatedSnapshot, so the bound is checked by CPython rather than by an explicit
    comparison. Failing loud on a truncated snapshot is a promise this project makes, and
    the interesting inputs are the short ones, so every input of up to two bytes is tried
    from every start position: value, resulting stream position and failure must all
    match a decoder written the obvious way, one bounds-checked byte at a time."""
    from jadart.stream import (ReadStream, TruncatedSnapshot, END_BYTE_MARKER,
                               END_UNSIGNED_BYTE_MARKER)

    def reference(data, pos, meth):
        def byte():
            nonlocal pos
            if pos >= len(data):
                raise TruncatedSnapshot("read past end")
            b = data[pos]
            pos += 1
            return b

        if meth == "read_ref_id":
            result = 0
            for _ in range(4):
                b = byte()
                result = (b & 0x7F) + (result << 7)
                if b & 0x80:
                    return result, pos
            raise TruncatedSnapshot("ref id did not terminate")
        marker = END_UNSIGNED_BYTE_MARKER if meth == "read_unsigned" else END_BYTE_MARKER
        b = byte()
        if b > 127:
            return b - marker, pos
        r = s = 0
        while b <= 127:
            r |= b << s
            s += 7
            b = byte()
        return r | ((b - marker) << s), pos

    cases = trunc = 0
    for n in (0, 1, 2):
        for v in range(256 ** n):
            data = v.to_bytes(n, "big") if n else b""
            for start in range(n + 1):
                for meth in ("read_unsigned", "read_int", "read_ref_id"):
                    st = ReadStream(data, start)
                    try:
                        got = (getattr(st, meth)(), st.pos)
                    except TruncatedSnapshot:
                        got, trunc = None, trunc + 1
                    try:
                        want = reference(data, start, meth)
                    except TruncatedSnapshot:
                        want = None
                    assert got == want, f"{meth} {data.hex()}@{start}: {got} != {want}"
                    cases += 1
    assert cases > 500000 and trunc > 1000, f"{cases} cases, {trunc} truncations"


def test_a_name_from_the_binary_prints_escaped_and_reads_back(monkeypatch):
    """Function, class and field names come out of the same strings as literals, so a
    crafted snapshot can put an escape sequence, a carriage return, a bidi override or a
    zero width space in one. Literals went through printable(); names reached every
    surface raw, and a terminal ran the escape sequence (#74). They print escaped now,
    and the escaped spelling is what a command takes back."""
    _needs_capstone()
    import io
    import importlib
    import contextlib
    import unicodedata
    from jadart import cli, fillwalk
    program_module = importlib.import_module("jadart.program")
    real = fillwalk.walk_fill

    def crafted(*a, **k):
        fr = real(*a, **k)
        for ref, s in list(fr.strings.items()):
            if s in ("BenchAccount", "benchWithdraw"):
                fr.strings[ref] = s + "\x1b[31m\r\u202e\u200b"
        return fr
    monkeypatch.setattr(fillwalk, "walk_fill", crafted)
    monkeypatch.setattr(program_module, "walk_fill", crafted)
    shown = "\\u001b[31m\\u000d\\u202e\\u200b"
    for argv, want in ((["functions", CLEAN, "-n", "100000"], "benchWithdraw"),
                       (["classes", CLEAN], "BenchAccount"),
                       (["decompile", CLEAN, "BenchAccount" + shown], "benchWithdraw"),
                       (["xrefs", CLEAN, "function", "benchWithdraw" + shown],
                        "benchWithdraw"),
                       (["disasm", CLEAN, "benchWithdraw" + shown], "benchWithdraw"),
                       # the script holds it in a JavaScript string, backslash doubled
                       (["hook", CLEAN, "benchWithdraw" + shown], None)):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(argv)
        text = out.getvalue() + err.getvalue()
        assert rc == 0, (argv[0], rc, err.getvalue()[:200])
        raw = {hex(ord(c)) for c in text
               if unicodedata.category(c)[0] == "C" and c not in "\n\t"}
        assert not raw, (argv[0], sorted(raw))
        assert want is None or want + shown in text, (argv[0], want)


def test_visible_escapes_what_hides_a_character_and_leaves_a_name_alone():
    """The escaping names get: controls, format characters such as a bidi override,
    separators, blank-rendering letters, and a backslash so that the result reads back.
    A plain name comes back as the same object. `backslash=False` is for text that may
    already be escaped. `FillResult.names` is `strings` through it, and is rebuilt when
    `strings` is replaced, so a copy never reads another's cache (#74)."""
    import copy
    from jadart.fill import visible
    from jadart.fillwalk import FillResult
    plain = "_FluBenchPageState@310063981.build"
    assert visible(plain) is plain
    assert visible("a b") == "a b"                       # a space is no escape
    assert visible("x\x1by") == "x\\u001by"
    assert visible("x\u202ey\u200bz\u3164") == "x\\u202ey\\u200bz\\u3164"
    assert visible("a\\b") == "a\\\\b" and visible("a\\b", backslash=False) == "a\\b"
    assert visible("\U000e0001") == "\\U000e0001"            # a tag character, astral
    fr = FillResult(strings={1: "ok", 2: "bad\x1b"}, functions=[], fields=[], classes=[],
                    types={}, codes=[], pool=[], end_pos=0)
    assert dict(fr.names) == {1: "ok", 2: "bad\\u001b"} and fr.names.get(3, "") == ""
    other = copy.copy(fr)
    other.strings = {2: "fine"}
    assert other.names[2] == "fine" and fr.names[2] == "bad\\u001b"


def _read_name(text):
    """A name as visible() prints it, read back left to right: its characters, and its
    length as written when it was cut, else None."""
    out, i = [], 0
    while i < len(text):
        if text[i] != "\\":
            out.append(text[i])
            i += 1
        elif text[i + 1:i + 2] == "\\":
            out.append("\\")
            i += 2
        elif text[i + 1:i + 2] in ("u", "U"):
            n = 4 if text[i + 1] == "u" else 8
            out.append(chr(int(text[i + 2:i + 2 + n], 16)))
            i += 2 + n
        else:
            m = re.fullmatch(r"\\\.\.\. \((\d+) chars\)", text[i:])
            assert m, f"a backslash that is neither an escape nor a cut: {text[i:]!r}"
            return "".join(out), int(m.group(1))
    return "".join(out), None


def test_a_long_name_is_cut_after_an_escape_and_says_how_long_it_was():
    """visible() with a limit: a name whose escaped text is longer is cut at the end of
    an escape, and `\\... (N chars)` follows, N its length as written. Read left to right
    it is the only backslash that starts no escape, so no name can spell a cut, and only
    `limit + 1` characters of a long name are read (#94)."""
    import random
    from unittest import mock
    from jadart.fill import uncut, visible
    assert visible("a" * 200, limit=200) == "a" * 200
    assert visible("a" * 201, limit=200) == "a" * 200 + "\\... (201 chars)"
    cut = visible("x" * 196 + chr(0x1f) + "z", limit=200)      # not half of `\\u001f`
    assert cut == "x" * 196 + "\\... (198 chars)", cut
    spelled = "a\\... (5 chars)"                      # a name that spells a cut
    assert _read_name(visible(spelled, limit=200)) == (spelled, None)
    assert uncut(visible(spelled, limit=200)) == visible(spelled)

    rng = random.Random(94)
    alphabet = "ab.\\ (5)" + chr(1) + chr(0x202e) + chr(0xe0001)
    for _ in range(3000):
        limit = rng.choice([1, 5, 12, 200])
        s = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 2 * limit + 5)))
        shown = visible(s, limit=limit)
        head, n = _read_name(shown)
        if n is None:
            assert head == s and shown == visible(s) and len(shown) <= limit, (s, limit)
            assert uncut(shown) == shown, (s, limit)
        else:
            assert uncut(shown) == visible(head), (s, limit, shown)
            # the longest start of the name that fits once escaped, and its whole length
            assert n == len(s) and s.startswith(head), (s, limit, shown)
            more = visible(s[:len(head) + 1])
            assert len(visible(head)) <= limit < len(more), (s, limit)

    from jadart import fill
    read = []
    real = fill.visible
    for big, most in (("A" * 10**6, 201), (chr(1) * 10**6, 2 * 201)):
        read.clear()                 # a name needing no escape is cut from its head
        def counted(t, *a, **k):
            read.append(len(t))
            return real(t, *a, **k)
        with mock.patch.object(fill, "visible", counted):
            assert fill.visible(big, limit=200).endswith("\\... (1000000 chars)")
        assert sum(read[1:]) <= most, f"read {sum(read[1:])} characters to cut at 200"


def test_names_escape_a_string_once_however_many_refs_name_it():
    """`FillResult.names` kept an escaped copy per ref, and refs on one RO data string
    share one object since #91: 3,000 of them on one 20,000 character name that needs
    escaping made 3,000 copies, 60M characters. It keeps one per string now, cut (#94)."""
    from jadart.fillwalk import FillResult
    s = chr(1) + "A" * 19999
    fr = FillResult(strings={100 + k: s for k in range(3000)}, functions=[], fields=[],
                    classes=[], types={}, codes=[], pool=[], end_pos=0)
    shown = {id(fr.names[100 + k]) for k in range(3000)}
    assert len(shown) == 1, f"{len(shown)} copies of one name"
    assert fr.names[100] == "\\u0001" + "A" * 194 + "\\... (20000 chars)"

    class Compared(str):             # counts the whole comparisons a lookup makes
        calls = 0

        def __eq__(self, other):
            Compared.calls += 1
            return str.__eq__(self, other)
        __hash__ = str.__hash__
    first, second = Compared("B" * 10**5), Compared("B" * 10**5)
    fr.strings.update({1: first, 2: second})
    for _ in range(300):             # a second equal copy is looked up by itself
        fr.names[1], fr.names[2]
    assert Compared.calls == 0, f"{Compared.calls} whole comparisons for 600 lookups"


def test_a_literal_escapes_what_a_name_does():
    """printable() escaped C0 controls, DEL, surrogates and NEL/LS/PS, and let C1 controls
    and format characters through: 150 C1 characters and a bidi embedding went out raw in
    the clean fixture's strings.txt, and a literal holding U+202E reversed the line it was
    printed on (#78). It escapes what a name does now, in its own spelling."""
    from jadart.fill import printable
    plain = "Withdraw $1,000 now"
    assert printable(plain) is plain
    assert printable("a\nb\tc\rd\\e") == "a\\nb\\tc\\rd\\\\e"           # as before
    assert printable("\x00\x7f\x85\x9f") == "\\x00\\x7f\\x85\\x9f"
    assert printable("\u202ehi\u200b") == "\\u202ehi\\u200b"
    assert printable("1\u00a0000\u3164") == "1\\xa0000\\u3164"
    assert printable("\U000e0001x\ud800") == "\\U000e0001x\\ud800"
    assert printable("\U0001f600 caf\u00e9") == "\U0001f600 caf\u00e9"    # text stays


def test_dart_3_13_reads_the_clusters_the_merged_snapshot_changed():
    """Four reads differ between 3.12 and 3.13, and each is its own switch.

    Class alloc is one count where it was a predefined list and a count, a Closure
    carries a length in both passes, the Code fill opens with two stub refs, and
    ContextScope, LocalVarDescriptors and the four error classes reach an AOT snapshot
    for the first time because the vm snapshot that held them is gone. Each switch is
    put back in turn to show the walk needs it."""
    import dataclasses
    from jadart import versions
    from jadart.clusters import walk_alloc
    from jadart.fillwalk import FillError, walk_fill
    from jadart.stream import ReadStream

    epoch = versions._EPOCHS[DART_3_13]
    arch = versions.Arch("arm64", 8, True)
    assert (epoch.name, epoch.dart, epoch.merged) == ("objectheader-3.13", "3.13.0", True)
    _blob, stream, (base, objects, nclusters, fill_end) = _dart_3_13_snapshot()
    assert base == epoch.base_objects == 7

    def walk(e, data=stream):
        st = ReadStream(data, 0)
        clusters = walk_alloc(st, base, objects, nclusters, epoch=e, arch=arch)
        return clusters, walk_fill(st, clusters, e, arch=arch)

    clusters, fr = walk(epoch)
    assert fr.end_pos == fill_end, "the fill did not end where the roots begin"
    assert [(c.name[:-3], c.count, c.start_ref) for c in clusters] == [
        ("Mint", 1, 8), ("ObjectPool", 1, 9), ("ObjectPool", 1, 10), ("String", 3, 11),
        ("Class", 3, 14), ("Closure", 2, 17), ("ContextScope", 1, 19),
        ("LocalVarDescriptors", 1, 20), ("ApiError", 1, 21), ("UnwindError", 1, 22),
        ("LanguageError", 1, 23), ("UnhandledException", 1, 24), ("Code", 3, 25)]
    by_name = {c.name: c for c in clusters}
    assert by_name["ClassCid"].predefined_cids is None
    assert by_name["ClassCid"].main_count == 0
    assert by_name["ClosureCid"].lengths == [0, 2]
    assert [c & 0xFFFFFFFF for _r, _n, c, _s in fr.classes] == [5, 4000, (1 << 20) + 3]
    assert set(fr.class_unboxed) == {5, 4000}, "a top-level class has no bitmap to read"
    assert fr.codes == [(25, 9, 0), (26, 1, 1), (27, 1, 2)], (
        "a code's owner is the first ref after its payload info, past the two stubs")
    assert fr.code_stub_refs == [(26, 27)]
    assert fr.sized_lengths == {5: [0, 2], 6: [0], 7: [0]}
    assert fr.pool == [("ref", 11), ("ref", 11)], "the global pool, and only it"

    # Each switch back at its 3.12 value: the stream no longer walks, or no longer ends
    # where it ends.
    for off in ({"class_alloc_predefined": True}, {"closure_sized": False},
                {"code_stub_refs": False}, {"fill_sized": {}}, {"fill_overrides": {}}):
        older = dataclasses.replace(epoch, **off)
        try:
            ended = walk(older)[1].end_pos
        except jadart.JadartError:
            continue
        assert ended != fill_end, f"{off} changed nothing this stream can see"

    # And 3.12.2 itself refuses these bytes rather than reading them some other way.
    with pytest.raises(jadart.JadartError):
        walk(versions._EPOCHS[KNOWN_HASH])

    # Every pool_0x offset indexes the global pool, so a second pool with entries is
    # refused: read on, its entries would sit in front of the global pool's and shift
    # every index, and nothing in the stream says which pool the code uses.
    _blob, two, _counts = _dart_3_13_snapshot(second_pool=1)
    with pytest.raises(FillError) as e:
        walk(epoch, two)
    assert "ObjectPools with entries to 2" in str(e.value)

    # A ContextScope or LocalVarDescriptors with anything in it is refused too. A
    # product AOT snapshot holds only the empty singleton of each, so no binary has
    # shown what the source says a longer one holds, and this one is written the way
    # the source describes it: reading it would be taking that on trust.
    _blob, scoped, _counts = _dart_3_13_snapshot(scope_vars=1)
    with pytest.raises(FillError) as e:
        walk(epoch, scoped)
    assert "ContextScope of length 1" in str(e.value)


def test_a_dart_3_13_library_reads_end_to_end(tmp_path, monkeypatch):
    """The same snapshot inside the container a 3.13 build ships: one data symbol, one
    text symbol, no vm snapshot. This is what runs on a checkout with no real 3.13 app.

    It stops at the commands that read the stream. The blob has no data image behind
    it, so there is no instructions table for the others to find."""
    import contextlib
    import dataclasses
    import io
    import json
    from jadart import cli, versions
    from jadart.program import recover_program
    from jadart.snapshot import parse_libapp_with_anchor, walk_isolate

    blob, _stream, _counts = _dart_3_13_snapshot()
    path = tmp_path / "libapp.so"
    path.write_bytes(_merged_elf(blob))

    heads, anchor = parse_libapp_with_anchor(str(path))
    assert list(heads) == ["isolate"]
    hdr = heads["isolate"]
    assert (hdr.epoch.dart, hdr.kind, hdr.kind_name) == ("3.13.0", 2, "kFullAOT")
    assert (hdr.num_base_objects, hdr.num_clusters) == (7, 13)
    assert anchor["symbol"] == "_kDartSnapshotText" and anchor["size"] == 16

    prog = recover_program(str(path))
    assert (prog.epoch_name, prog.dart) == ("objectheader-3.13", "3.13.0")
    assert [(k.name, k.class_id & 0xFFFFFFFF) for k in prog.classes] == [
        ("Class", 5), ("Foo", 4000), ("", (1 << 20) + 3)]
    assert [k.name for k in prog.user_classes()] == ["Foo"]

    # The canonical String cluster is the fourth here and the tenth in a real app. The
    # quick path used to answer "no strings" whenever it was not the first.
    assert walk_isolate(str(path))["strings"] == ["Foo", "Class", "bar"]
    assert walk_isolate(str(path), full=True)["strings"] == ["Class", "Foo", "bar"]
    # Only on a 3.13 epoch, though. An older one keeps the quick path's answer for a
    # first cluster that is not String, which is none, so a crafted pre-3.13 file is
    # read as before. Its header numbers kFullAOT as every release before 3.13 does,
    # 3, or the kind check refuses it before the walk (#260).
    older = dataclasses.replace(hdr.epoch, merged=False)
    monkeypatch.setitem(versions._EPOCHS, DART_3_13, older)
    pre = tmp_path / "pre_3_13.so"
    pre.write_bytes(_merged_elf(_dart_3_13_snapshot(kind=3)[0]))
    assert walk_isolate(str(pre))["strings"] == []
    monkeypatch.setitem(versions._EPOCHS, DART_3_13, hdr.epoch)

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert cli.main(["-j", "info", str(path)]) == 0
    doc = json.loads(buf.getvalue())
    assert doc["snapshots"]["isolate"]["kind"] == "kFullAOT"
    assert doc["snapshots"]["isolate"]["dart"] == "3.13.0"
    assert doc["anchor"]["symbol"] == "_kDartSnapshotText"
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert cli.main(["classes", str(path)]) == 0
    assert "class Foo" in buf.getvalue()


@pytest.mark.parametrize("word", (8, 4))


@pytest.mark.parametrize("release", (DART_3_13, DART_3_14_BETA,
                                     "3d20a5ddcccc3190bf086bc37d678162",
                                     "413824795eb22e1d23e2f5b9bec5c0f8"))


def test_an_uncompressed_dart_3_13_or_3_14_library_reads_end_to_end(tmp_path, word,
                                                                    release):
    """Dart 3.13, 3.14 and the 3.15 betas as an iOS or an arm32 build writes them
    (uncompressed).

    The strings are not in the stream there: the String cluster is a
    RODataDeserializationCluster, an offset per object into the data image
    (app_snapshot.cc:9391). The clusters 3.13 changed sit after it and are read as on
    android. The real builds this rests on are not committed: three programs built by
    the Dart 3.13.7 and 3.14.4 gen_snapshot for linux arm and arm64, as ELF and as
    Mach-O, all of which pass `verify` (docs/support.md)."""
    from jadart import versions
    from jadart.clusters import RODATA, walk_alloc
    from jadart.fillwalk import walk_fill
    from jadart.snapshot import parse_libapp_with_anchor
    from jadart.stream import ReadStream

    blob, stream, (base, objects, nclusters, fill_end) = _dart_3_13_snapshot(
        uncompressed=word, version_hash=release)
    path = tmp_path / "libapp.so"
    path.write_bytes(_merged_elf(blob))
    hdr = parse_libapp_with_anchor(str(path))[0]["isolate"]
    assert hdr.version_hash == release and not hdr.arch.compressed
    assert (hdr.arch.word_size, hdr.arch.name) == (word, "arm64" if word == 8 else "arm")

    st = ReadStream(stream, 0)
    clusters = walk_alloc(st, base, objects, nclusters, epoch=hdr.epoch, arch=hdr.arch)
    strings = [c for c in clusters if c.name == "StringCid"]
    assert [c.pattern for c in strings] == [RODATA]
    unit = 2 * word
    assert strings[0].rodata_offsets[0] == 0
    assert all(o % unit == 0 for o in strings[0].rodata_offsets)
    assert walk_fill(st, clusters, hdr.epoch, arch=hdr.arch).end_pos == fill_end

    assert walk_isolate(str(path), full=True)["strings"] == ["Class", "Foo", "bar"]
    prog = recover_program(str(path))
    assert prog.epoch_name == hdr.epoch.name
    assert [k.name for k in prog.user_classes()] == ["Foo"]

    # The same bytes read with compressed pointers do not walk: the String cluster's
    # offsets are taken for lengths, and the characters are not in the stream.
    packed = versions.Arch("arm64", 8, True)
    st = ReadStream(stream, 0)
    try:
        cl = walk_alloc(st, base, objects, nclusters, epoch=hdr.epoch, arch=packed)
        ended = walk_fill(st, cl, hdr.epoch, arch=packed).end_pos
    except jadart.JadartError:
        ended = None
    assert ended != fill_end


def test_a_dart_3_13_header_the_vm_would_not_load_is_refused(tmp_path):
    """A 3.13 header is read only as what the VM would load it as: an app's AOT
    snapshot, kind 2, with seven base objects.

    The kind range check was written for the older enum, where 3 is kFullAOT. In the
    3.13 enum 3 is kModule, so a kModule header passed it and parsed as a program, and
    with every gate passing (#254 review). The base objects are what every ref is
    counted from, and the VM FATALs on a count other than the one it provides; read on,
    a count of 8 shifted every ref by one and `classes` still exited 0."""
    import contextlib
    import io
    import json
    from jadart import cli

    path = tmp_path / "libapp.so"
    for knobs, says in (({"kind": 3}, "kind 3 (kModule)"),
                        ({"kind": 1}, "kind 1 (kFullJIT)"),
                        ({"kind": 0}, "kind 0 (kFull)"),
                        ({"base": 8}, "8 base objects")):
        blob, _stream, _counts = _dart_3_13_snapshot(**knobs)
        path.write_bytes(_merged_elf(blob))
        for strict in (True, False):           # --lenient knows this release too
            with pytest.raises(jadart.InputError) as e:
                parse_libapp(str(path), strict=strict)
            assert says in str(e.value), (knobs, str(e.value))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            assert cli.main(["-j", "info", str(path)]) == 2
        assert json.loads(buf.getvalue())["type"] == "InputError"

    blob, _stream, _counts = _dart_3_13_snapshot()
    path.write_bytes(_merged_elf(blob))
    hdr = parse_libapp(str(path))["isolate"]
    assert (hdr.kind_name, hdr.num_base_objects) == ("kFullAOT", 7)


def test_parameter_types_is_read_from_the_slot_each_release_keeps_it_in():
    # `hash` is UntaggedFunctionType's last pointer through 3.0.6 and
    # UntaggedAbstractType's second from 3.1.5, so the four pointers after it sit one
    # slot later from 3.1 on. Read off raw_object.h for all nineteen registered releases,
    # and checked here by the RELEASE each epoch is, not by the family name the table
    # is keyed on, so a family registered under the wrong name fails.
    from jadart import versions
    seen = set()
    for ep in versions._EPOCHS.values():
        major, minor = (int(x) for x in re.match(r"(\d+)\.(\d+)", ep.dart).groups())
        early = (major, minor) < (3, 1)
        assert ep.ftype_params_index == (3 if early else 4), (ep.name, ep.dart)
        seen.add(early)
    assert seen == {True, False}


def test_a_types_vector_is_the_flattened_one_through_dart_3_0():
    # dart-lang/sdk 7247a1b3b7 made a Type's `arguments` the class's own type
    # parameters. It is in 3.1.0-63.1.beta, the first 3.1 tag, and not in 3.0.7:
    # object.cc has Type::GetInstanceTypeArguments from that beta on. By the release
    # each epoch is, as the test above.
    from jadart import versions
    seen = set()
    for ep in versions._EPOCHS.values():
        major, minor = (int(x) for x in re.match(r"(\d+)\.(\d+)", ep.dart).groups())
        assert ep.type_args_flat == ((major, minor) < (3, 1)), (ep.name, ep.dart)
        seen.add(ep.type_args_flat)
    assert seen == {True, False}
    from jadart.disasm import load_instructions
    _image, fr, _hdr = load_instructions(CLEAN)
    assert not fr.type_args_flat and len(fr.class_type_args) == len(fr.classes)
    total = {n for _params, n in fr.class_type_args.values()}
    assert min(total) >= -1 and max(total) < 16 and len(total) > 3, total


def test_a_slot_holding_a_crafted_instance_prints_bounded_and_escaped():
    """Everything here comes out of the binary. An instance that names itself, one that
    holds a long string with control characters in it, and a chain of a thousand
    instances each print within the bound, escaped, and spell at most _DEPTH + 1 of the
    instances they reach, whatever the chain's length (#443, #363)."""
    from jadart import held as H
    from jadart.versions import Arch
    arch = Arch(name="arm64", word_size=8, compressed=True)
    s = "a\x1b[2J\n\u202e" + "x" * 5000
    chain = {200 + k: (600, 0, (200 + k + 1, 11)) for k in range(1000)}
    inst = {100: (600, 0, (100, 11, 100)), **chain}
    fr = _held_fr([("ref", 100), ("ref", 200), ("imm", 0x3ff0000000000000)],
                  instances=inst, strings={11: s, 12: "Lo\x07op"},
                  classes=[(50, 12, 600, 0)])
    h = H.Holdings(fr, arch)
    text = h.lift_object(0x10)
    assert text.startswith("const Lo\\u0007op{field_0x8: const Lo\\u0007op{")
    assert len(text) <= H._CUT and text.isprintable() and "\x1b" not in text
    spelled = []
    real = H.Holdings._spell

    def count(self, ref, depth):
        spelled.append(ref)
        return real(self, ref, depth)
    H.Holdings._spell = count
    try:
        alone = _held_fr([("ref", 200)], instances=inst, strings={11: s, 12: "Lo\x07op"},
                         classes=[(50, 12, 600, 0)])
        text = H.Holdings(alone, arch).lift_object(0x10)
    finally:
        H.Holdings._spell = real
    assert len(spelled) <= H._DEPTH + 1 and len(text) <= H._CUT
    assert h.slot(0x20) == {"kind": "immediate", "value": "0x3ff0000000000000",
                            "double": "1.0"}
    assert h.slot(0x28) is None and h.slot(0x14) is None


def test_the_fill_keeps_no_entry_for_each_object_a_cluster_declares():
    """A crafted instance cluster declares 200,000 objects with no fields, which cost
    the stream nothing. The fill kept a tuple for each, 40 MB here and 781 MB at four
    million; it keeps their shape and reads one back when asked (#443)."""
    import tracemalloc
    import types
    from jadart import fillwalk as F
    from jadart.stream import ReadStream
    cl = types.SimpleNamespace(count=200_000, next_field_offset=2, cid=5000,
                               start_ref=1_000_000)
    st = ReadStream(bytes([0x80]) + b"\x00" * 16)       # bitmap 0, nothing else
    store = F.Instances(st.data) if hasattr(F, "Instances") else {}
    tracemalloc.start()
    try:
        F._fill_instance(st, cl, None, store)
        _now, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert st.pos == 1 and len(store) == 200_000
    assert peak < 64 * 1024, peak
    assert store[1_000_005] == (5000, 0, ()) and 1_200_000 not in store


def test_a_slot_naming_a_base_object_the_vm_snapshot_states_says_what_it_is():
    """Where the vm snapshot was read (#460), a base object from its first ref on is a
    string, a Smi or an Array it states, and says so; one the VM makes before any
    snapshot, below that ref, is a vm object, and so is a base object it states as
    something else, since what is kept of it is no more than its ref."""
    from jadart import held as H
    from jadart.versions import Arch
    fr = _held_fr([("ref", 50), ("ref", 120), ("ref", 121), ("ref", 130)],
                  strings={120: "add"})
    fr.first_ref, fr.spans = 200, [(200, 10_000, 600, "LoopCid")]
    fr.base_first_ref = 100
    fr.smi_values = {121: 2}
    h = H.Holdings(fr, Arch(name="arm64", word_size=8, compressed=True))
    assert [h.object(r)["kind"] for r in (50, 120, 121, 130)] == [
        "vm object", "string", "int", "vm object"]
    assert h.object(120)["value"] == '"add"'
    fr.base_first_ref = 0
    h = H.Holdings(fr, Arch(name="arm64", word_size=8, compressed=True))
    assert h.object(120)["kind"] == "vm object"


def test_an_instance_read_back_from_the_stream_is_the_one_the_fill_read():
    """Each object of a cluster with fields reads back as the fill read it, wherever it
    sits between two of the positions the fill keeps: a ref, and an unboxed word made
    of two 32-bit reads, low half first (#443)."""
    from jadart import fillwalk as F
    from jadart.stream import ReadStream
    import types
    n = 40
    body = b"".join(bytes([0x80 | (i + 1), 0xC0 + i, 0xC0 + (i % 3)]) for i in range(n))
    st = ReadStream(bytes([0x88]) + body + b"\x00")   # slot 3 of 2 + 2 is unboxed
    cl = types.SimpleNamespace(count=n, next_field_offset=4, cid=600, start_ref=50)
    store = F.Instances(st.data)
    F._fill_instance(st, cl, None, store)
    assert st.pos == 1 + 3 * n and len(store) == n and 50 + n not in store
    for i in (39, 0, 15, 16, 21, 17):
        assert store[50 + i] == (600, 8, (i + 1, i | (i % 3) << 32)), i
    assert store.get(49) is None and sorted(store)[:2] == [50, 51]


def test_a_double_reads_back_to_the_bits_the_slot_holds():
    """The text is for a reader to take as the number: `float()` of it gives back the
    same 64 bits, -0.0 and the smallest subnormal among them, NaN prints as the one NaN
    Dart spells and any other payload prints nothing, since no literal gives it (#362)."""
    import math
    import random
    import struct
    from jadart.held import double_text
    rnd = random.Random(362)
    cases = [0.0, -0.0, 1.0, 255.0, -2.5, 1e16, 1e-7, 5e-324, 1.7976931348623157e308,
             0.1, 0.040449936, float("inf"), float("-inf")]
    cases += [struct.unpack("<d", struct.pack("<Q", rnd.getrandbits(64)))[0]
              for _ in range(2000)]
    for x in cases:
        if math.isnan(x):
            continue
        text = double_text(_bits(x))
        if math.isinf(x):
            assert text == ("-double.infinity" if x < 0 else "double.infinity")
            continue
        assert _bits(float(text)) == _bits(x), (x, text)
    assert double_text(_bits(-0.0)) == "-0.0" and double_text(_bits(1e16)) == "1e+16"
    assert double_text(0x7FF8000000000000) == "double.nan"
    assert double_text(0x7FF0000000000001) is None
    assert double_text(0xFFF8000000000000) is None
    assert double_text(0x7FF0000000000000) == "double.infinity"


def test_a_const_instance_slot_spells_only_its_own_class_siblings():
    """Whether a slot's text is one more than one object spells is asked of the slots
    whose class has the same name, and only of those; a lift that asks for one slot
    reads one class's instances, not the pool's (#363)."""
    fr = _held_fr([("ref", 100), ("ref", 101), ("ref", 102), ("ref", 103)],
                  instances={100: (600, 0, (11,)), 101: (600, 0, (12,)),
                             102: (601, 0, (11,)), 103: (601, 0, (12,))},
                  strings={11: "hi", 12: "Loop", 13: "Other"},
                  classes=[(50, 12, 600, 0), (51, 13, 601, 0)])
    h = _held_pool_map(fr).held
    asked = []
    real = h._inst_text

    def counted(ref, depth):
        asked.append(ref)
        return real(ref, depth)
    h._inst_text = counted
    assert h.lift_object(16) == 'const Loop{field_0x8: "hi"}'
    assert sorted(set(asked)) == [100, 101], asked


def test_code_state_bits_do_not_decide_the_code_fill():
    """A Code's state_bits word says nothing about how much of its fill is written (#449).

    The serializer allocates no discarded Code from 2.19 on, so every Code in the cluster
    has payload info and six refs. 3.14 put CanBeDeoptimizedBit in front of AliveBit and
    DiscardedBit, so bit 3, once DiscardedBit, is AliveBit and is set on every live
    Code. Read as DiscardedBit it cut each fill to one ref and the Function cluster
    after it desynced on the first 3.14 build."""
    from jadart import versions
    from jadart.clusters import walk_alloc
    from jadart.fillwalk import walk_fill
    from jadart.stream import ReadStream

    epoch = versions._EPOCHS[DART_3_14_BETA]
    arch = versions.Arch("arm64", 8, True)
    alive, optimized = 1 << 3, 1 << 0
    tag = _ws(epoch.cid_table.cid("CodeCid") << 12)
    # Codes 8 and 9, none deferred; they are also the two stubs the fill opens with.
    alloc = tag + _wu(2) + _ws(alive) + _ws(alive | optimized) + _wu(0)
    code = lambda owner: _wref(owner) + _wref(1) * 5           # noqa: E731
    fill = _wref(8) + _wref(9) + _wu(0) + code(2) + _wu(1) + code(3)
    st = ReadStream(alloc + fill + b"\xff" * 8, 0)
    clusters = walk_alloc(st, 7, 9, 1, epoch=epoch, arch=arch)
    assert [(c.name, c.count, c.main_count) for c in clusters] == [("CodeCid", 2, 2)]
    fr = walk_fill(st, clusters, epoch, arch=arch)
    assert fr.end_pos == len(alloc + fill), "the fill did not end where it was written"
    assert fr.codes == [(8, 2, 0), (9, 3, 1)], "a live Code was read as discarded"
    assert fr.code_stub_refs == [(8, 9)] and fr.code_payload_info == {0: 0, 1: 1}


def test_every_entry_names_the_stable_releases_that_write_its_hash():
    """`--version` prints the stable releases behind each hash, first to last.

    A user holds an app built with Dart 3.13.5 or 3.0.2, and a row that says 3.13.0 or
    3.0.1 does not tell them it is read. The ranges are held to the recorded hash of
    every tag (tools/tagwatch_hashes.json), so a new patch release that keeps a hash
    fails here until its row says so. `dart` stays the build an entry was registered
    from, which is what the stub and root tables are keyed on."""
    import io
    import contextlib
    import json
    from jadart import cli, versions

    with open(os.path.join(ROOT, "tools", "tagwatch_hashes.json")) as fh:
        recorded = json.load(fh)["hashes"]
    stable = {}
    for tag, h in recorded.items():
        if "-" not in tag:
            stable.setdefault(h, []).append(tag)
    order = versions._release_order
    for h, epoch in versions._EPOCHS.items():
        tags = sorted(stable.get(h, []), key=order)
        want = ("" if not tags else tags[0] if len(tags) == 1
                else f"{tags[0]} to {tags[-1]}")
        assert epoch.releases == want, (epoch.dart, epoch.releases, want)
        assert not tags or epoch.dart in tags or "-" in epoch.dart, epoch.dart
    # Every Dart a Flutter stable release from 3.7.0 on has shipped is in a row: 3.7.0
    # ships 2.19.0, whose hash is the last 2.19 beta's.
    assert versions._EPOCHS["501ef5cbd64ca70b6b42672346af6a8a"].releases == "2.19.0"
    epoch = versions._EPOCHS[DART_3_14_BETA]
    assert epoch.releases == "3.14.0 to 3.14.5" and epoch.dart == "3.14.0-315.3.beta"
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        try:
            cli.main(["--version"])
        except SystemExit:
            pass
    rows = buf.getvalue().splitlines()
    row = [ln for ln in rows if "objectheader-3.14" in ln]
    assert len(row) == 1 and "dart 3.14.0 to 3.14.5" in row[0], row
    assert "6b959e99" in row[0]
    assert any("dart 3.0.0 to 3.0.2" in ln and "aa64af18" in ln for ln in rows), rows
    assert any("dart 3.3.0-174.2.beta" in ln for ln in rows), "a beta-only hash"
    feats = ("product no-asan no-msan no-tsan no-shared_data no-code_comments "
             "no-dwarf_stack_traces arm64 macos no-compressed-pointers")
    # What the Dart SDK's own gen_snapshot writes for a Mach-O dylib, which is read.
    assert str(versions.resolve(DART_3_14_BETA, feats).arch) == (
        "arm64/uncompressed-pointers")


def test_an_unknown_version_says_which_release_it_is_and_what_to_do(tmp_path,
                                                                    monkeypatch):
    """The refusal of a hash with no entry names the release where the hash is a known
    one, and gives commands that can be run as printed.

    It named a script with `<candidate SDK tags>` to fill in, which an installed
    package does not have, for a hash the repository itself had recorded as a 3.15
    beta before 3.15 was read. Only what the tables prove is said: "newer than every
    release read" when every tag of the hash is, never for a hash no tag writes."""
    import json
    from jadart import cli, versions
    from helpers import _merged_elf

    with open(os.path.join(ROOT, "tools", "tagwatch_hashes.json")) as fh:
        recorded = json.load(fh)["hashes"]
    unread = {}
    for tag, h in recorded.items():
        if h not in versions._EPOCHS:
            unread.setdefault(h, []).append(tag)
    assert {h: t.split() for h, t in versions._NOT_READ.items()} == unread
    assert versions.NEWEST_TAG_KNOWN == max(recorded, key=versions._release_order)

    def refusal(version_hash):
        blob = bytearray(struct.pack("<Iqq", 0xDCDCF5F5, 0, 2) + version_hash.encode()
                         + b"product arm64 android compressed-pointers\x00"
                         + b"\x87\x90\x81\x80\x80" + bytes(64))
        struct.pack_into("<q", blob, 4, len(blob) - 4)
        path = tmp_path / "libapp.so"
        path.write_bytes(_merged_elf(bytes(blob)))
        with pytest.raises(UnknownEpoch) as e:
            parse_libapp(str(path))
        assert cli.main(["info", str(path)]) == 2
        text = str(e.value)
        assert version_hash in text and "<" not in text, text
        assert "jadart reads Dart 2.13.0 through 3.15." in text
        return text

    # Every recorded hash newer than what is read is read today, so a made-up one
    # stands for the next beta.
    monkeypatch.setitem(versions._NOT_READ, "ab" * 16,
                        "3.16.0-10.1.beta 3.16.0-10.2.beta")
    newer = refusal("ab" * 16)
    assert "Dart 3.16.0-10.1.beta or 3.16.0-10.2.beta" in newer
    assert "newer than every release this jadart reads" in newer
    assert versions.REPOSITORY in newer and "sdk_source" not in newer
    monkeypatch.delitem(versions._NOT_READ, "ab" * 16)

    between = refusal("7a1ea3f6f5cf1089a7f6e55d7f20dbfd")
    assert "Dart 3.14.0-95.1.beta or 3.14.0-95.2.beta" in between
    assert "newer than" not in between and "between two releases" in between

    # Dart 2.12.4, the Dart of Flutter 2.0.6: a stable release older than any read.
    older = refusal("5b97292b25f0a715613b7a28e0734f77")
    assert "This build is Dart 2.12.0 to 2.12.4, older than every release" in older
    assert "before 2.2.0" in older and "newer than" not in older
    assert "sdk_source" not in older and "Get the newest jadart" not in older
    assert not set(versions._OLDER) & (set(versions._NOT_READ)
                                       | set(versions.known_hashes()))
    assert all(versions._release_order(t) < versions._release_order("2.13.0")
               for tags in versions._OLDER.values() for t in tags.split(" to "))

    nowhere = refusal("0123456789abcdef0123456789abcdef")
    assert "newer than" not in nowhere and "This build is Dart" not in nowhere
    assert "No stable or beta Dart release from 2.13.0 to 3.15.0-235.2.beta" in nowhere
    assert ("python3 tools/sdk_source.py --identify 0123456789abcdef0123456789abcdef  "
            in nowhere)
    assert "Seen before" in refusal("853774151675607809640123f1ab2cab")
    assert "not 32 hex digits" in "\n".join(versions.place_unknown("zz" * 16))
    # A hash that is read never gets here.
    assert all(h not in versions._NOT_READ for h in versions.known_hashes())


from jadart import versions  # noqa: E402

DART_2_18_6 = "b6d0a1f034d158b0d37b51d559379697"
DART_2_18_0 = "b0e899ec5a90e4661501f0b69e9dd70f"


def test_dart_2_18_is_registered_with_its_own_tables():
    """Dart 2.18.0 to 2.18.7 (Flutter 3.3) was refused as unknown, and 5 of 215
    published apps counted by hash carry it. Each table is read at tag 2.18.6 and
    differs from 2.19 where the sources do: 159 class ids with three typed data
    classes to an element type, a 16 bit class id from bit 16 of the header, a data
    image aligned to 16, 212 roots and the Thread 0x18 shorter ahead of its stubs."""
    from jadart import objstore, vmstubs
    for h, dart in ((DART_2_18_6, "2.18.6"), (DART_2_18_0, "2.18.0")):
        e = versions._EPOCHS[h]
        assert (e.name, e.dart) == ("cidcanonical-2.18", dart)
        t = e.cid_table
        assert t.num_predefined == 159 and "RecordCid" not in t.by_name
        assert (e.td_int8_cid, e.td_byte_data_view_cid, e.td_stride) == (111, 153, 3)
        assert t.cid("TypedDataInt8ArrayCid") == 111 and t.cid("ByteDataViewCid") == 153
        assert t.names[111 + 3] == "TypedDataUint8ArrayCid"
        # The four hash classes are keyed by the names 2.19 gave them.
        assert [t.names[c] for c in (83, 84, 85, 86)] == [
            "MapCid", "ConstMapCid", "SetCid", "ConstSetCid"]
        assert (e.cid_tag_shift, e.cid_tag_bits, e.data_image_align) == (16, 16, 16)
        assert e.type_class_id_own and not e.string_hash_first
        assert e.roots is objstore.LAYOUTS[dart] and e.roots.count == 212
        assert e.roots.stubs[211] == "SlowTypeTest"
        assert vmstubs.THREAD_SLOTS[dart][0][:3] == (0x270, 0x278, 0x38)
        assert vmstubs.THREAD_JUMPS[dart][0] == (0x2b0, 0x288, 0x258, 0x268)
        assert len(vmstubs.VM_STUBS[dart]) == 151
        # Android builds are what passed the gates, so an iOS one is refused by name.
        assert e.grammars == {(8, True), (4, False)}
        with pytest.raises(versions.UnsupportedTarget) as refused:
            versions.resolve(h, "product arm64 ios no-compressed-pointers")
        assert "No arm64/uncompressed-pointers build of Dart" in str(refused.value)
    e219 = next(e for e in versions.known_epochs() if e.dart == "2.19.6")
    assert (e219.cid_tag_shift, e219.cid_tag_bits, e219.data_image_align,
            e219.td_stride, e219.type_class_id_own) == (12, 20, 64, 4, False)


def test_a_dart_2_18_type_and_a_top_level_class_are_read_as_2_18_wrote_them():
    """Two scalars follow a 2.18 Type's refs, its class id and a byte of state, where
    2.19 writes one flags word (app_snapshot.cc:4178-4183 at 2.18.6). A top-level
    class is one whose id is 1 << 16 or more (class_table.h:444), and it has no
    unboxed fields bitmap. Read the 2.19 way, the 590 classes of a small program came
    to two bytes less than were written, and the walk went on into other objects."""
    from jadart.clusters import walk_alloc
    from jadart.fillwalk import walk_fill
    from jadart.stream import ReadStream

    epoch = versions._EPOCHS[DART_2_18_6]
    arch = versions.Arch("arm64", 8, True)
    cid = epoch.cid_table.cid
    types = _ws(cid("TypeCid") << 1) + _wu(2)
    classes = _ws(cid("ClassCid") << 1) + _wu(0) + _wu(2)
    one_type = lambda c, state: _wref(1) * 3 + _wu(c) + bytes([state])  # noqa: E731
    numbers = _ws(16) + _ws(16) + _ws(-1) + _ws(0) + _ws(0) + _ws(0)

    def one_class(c, bitmap):
        return _wref(1) * 13 + _ws(c) + numbers + (_wu(5) if bitmap else b"")

    fill = (one_type(300, 0x9) + one_type(4000, 0x4)
            + one_class(0x10000, False) + one_class(300, True))
    data = types + classes + fill
    st = ReadStream(data + b"\xff" * 8, 0)
    clusters = walk_alloc(st, 7, 11, 2, epoch=epoch, arch=arch)
    assert [(c.name, c.count) for c in clusters] == [("TypeCid", 2), ("ClassCid", 2)]
    fr = walk_fill(st, clusters, epoch, arch=arch)
    assert fr.end_pos == len(data), "the fill did not end where it was written"
    assert fr.types == {8: 300, 9: 4000}
    # Read back for `diff`, a Type has both scalars.
    assert fr.objects[9] == ("TypeCid", (4000, 0x4), (1, 1, 1))
    assert [c[2] for c in fr.classes] == [0x10000, 300]


def test_a_dart_2_18_string_in_the_data_image_is_found_and_measured():
    """On a target that keeps its strings in the RO data image, 2.18 differs from
    2.19 three ways: the image starts at the snapshot's length rounded up to 16 and
    not 64 (snapshot.h:86), the class id is bits 16 to 31 of the header, and a 32-bit
    String has its length ahead of its hash (raw_object.h:2838-2848). An arm32 build
    of 2.18 read 28,930 characters out of a 24,224 byte file before any of the
    three."""
    from jadart.clusters import RODATA, Cluster
    from jadart.fillwalk import _rodata_strings

    epoch = versions._EPOCHS[DART_2_18_6]
    arch = versions.Arch("arm", 4, False)
    two_byte = epoch.cid_table.cid("TwoByteStringCid")
    blob = bytearray(96)
    struct.pack_into("<q", blob, 4, 40 - 4)              # Snapshot::length() is 40
    at = 48 + 16                                         # image at 48, the object 16 in
    struct.pack_into("<III", blob, at, two_byte << 16 | 2 << 8, 5 << 1, 0x7FFFFFFE)
    blob[at + 12:at + 22] = "hello".encode("utf-16-le")
    cl = Cluster(index=0, cid=two_byte, canonical=False, immutable=True, pattern=RODATA,
                 count=1, start_ref=100, stop_ref=101, alloc_start=0, alloc_end=0,
                 rodata_offsets=[16], name="TwoByteStringCid")
    out = {}
    _rodata_strings(bytes(blob), cl, out, epoch.cid_table, arch, None, epoch)
    assert out == {100: "hello"}, out


def test_tier_3_is_refused_on_dart_2_18_x86_64_with_the_reason():
    """2.18 loads a class id with a two byte read and its header has the id 4 bits
    higher than 2.19's. Lifted as 2.19, a virtual call printed as an unnamed dispatch
    and an inline `new double()` as `new cid960()`, which in a large app is another
    class's name. On x86_64 the lifter still reads 2.19's forms only, so tier 3 refuses
    the release there and says why, and the tiers below it and the snapshot layer read
    it. On arm64 it reads 2.18 by its own header (tests/test_lift_cid16.py)."""
    from jadart.disasm import UnsupportedArch
    from jadart.expr import lift_function, require_liftable

    features = "product no-code_comments x64 android compressed-pointers null-safety"
    arch = versions.resolve(DART_2_18_6, features).arch
    assert "class id in bits 16 to 31" in arch.not_lifted
    assert arch == versions.Arch("x64", 8, True), "the reason is no part of the target"
    for ask in (lambda: require_liftable(arch), lambda: lift_function([], arch=arch)):
        with pytest.raises(UnsupportedArch) as e:
            ask()
        assert "not built for this release" in str(e.value)
        assert "Tier 1 and tier 2" in str(e.value)
    newer = next(h for h, e in versions._EPOCHS.items() if e.dart == "2.19.6")
    assert versions.resolve(newer, features).arch.not_lifted == ""
    assert require_liftable(versions.resolve(newer, features).arch) == "x64"


DART_2_14 = "9cf77f4405212c45daf608e1cd646852"


def test_dart_2_14_is_registered_with_its_own_tables_and_pointer_model():
    """Dart 2.14.0 to 2.14.4 (Flutter 2.5) was refused as too old. Its features say
    `compressed` or nothing (dart.cc:1025 at 2.14.4), and no Flutter release built it
    with compressed pointers, so a 64-bit one is read with full-width pointers. The
    class ids, the roots, the stubs and the Thread offsets are its own."""
    from jadart import objstore, vmstubs
    e, e215 = versions._EPOCHS[DART_2_14], versions._EPOCHS[DART_2_15]
    assert (e.name, e.dart, e.releases) == ("cidcanonical-2.14", "2.14.4",
                                            "2.14.0 to 2.14.4")
    assert (e.type_class_id_ref, e.pointer_model_stated,
            e.objpool_native_wrapper) == (True, False, True)
    assert (e215.type_class_id_ref, e215.pointer_model_stated,
            e215.objpool_native_wrapper) == (False, True, False)
    for field in ("code_text_inline", "header_counts", "ref_ids", "handlers_packed",
                  "statics_in_roots", "fill_overrides", "cid_tag_shift", "td_stride",
                  "data_image_align", "type_class_id_own", "string_hash_first"):
        assert getattr(e, field) == getattr(e215, field), field
    t, t215 = e.cid_table, e215.cid_table
    assert t.num_predefined == 152 and sorted(t.names) == list(range(152))
    assert set(t215.by_name) - set(t.by_name) == {
        "NativePointer", "ConstMapCid", "ConstSetCid", "FfiBoolCid"}
    assert set(t.by_name) - set(t215.by_name) == {"FfiPointerCid",
                                                  "FfiDynamicLibraryCid"}
    assert t.cid("BoolCid") + 1 == t.cid("GrowableObjectArrayCid") == 57
    assert (t.cid("TypeCid"), t.cid("StringCid"), t.cid("FfiPointerCid")) == (46, 81, 86)
    assert (e.td_int8_cid, e.td_byte_data_view_cid) == (104, 146)
    assert t.cid("TypedDataInt8ArrayCid") == 104 and t.cid("ByteDataViewCid") == 146
    assert e.roots is objstore.LAYOUTS["2.14.4"] and e.roots.count == 202
    assert e.roots.stubs[201] == "SlowTypeTest"
    assert vmstubs.THREAD_SLOTS["2.14.4"][0][2:6] == (0x40, 0x68, 0x70, 0x88)
    assert len(vmstubs.VM_STUBS["2.14.4"]) == 125
    plain = "product use_bare_instructions arm64-sysv null-safety"
    arch = versions.resolve(DART_2_14, plain).arch
    assert (arch.name, arch.compressed) == ("arm64", False)
    assert arch.not_lifted.startswith("Dart 2.14 ")
    assert versions.resolve(DART_2_14, plain.replace("arm64-sysv", "arm-eabi softfp")
                            ).arch.grammar_key == (4, False)
    with pytest.raises(versions.UnsupportedTarget, match="uncompressed pointers only"):
        versions.resolve(DART_2_14, plain + " compressed")
    # 2.15 states the pointer model, and one that does not is still refused.
    with pytest.raises(versions.UnsupportedTarget, match="pointer model"):
        versions.resolve(DART_2_15, plain)
    assert DART_2_14 not in versions._OLDER


def test_a_dart_2_14_type_names_its_class_through_a_smi():
    """Two things 2.15 changed in what a snapshot writes, read at tag 2.14.4. A Type
    has four pointers, its class id being a Smi it points at, and then the byte of
    state (raw_object.h:2519-2530, clustered_snapshot.cc:3868-3877). The fourth kind
    of ObjectPool entry is a native function's wrapper, which writes nothing
    (object_pool_builder.h:28-33), where 2.15 has a call's entry point."""
    from jadart.clusters import walk_alloc
    from jadart.fillwalk import FillError, walk_fill
    from jadart.stream import ReadStream

    epoch = versions._EPOCHS[DART_2_14]
    arch = versions.Arch("arm64", 8, False)
    cid = epoch.cid_table.cid

    def snapshot(class_ref, last_entry):
        alloc = (_ws(cid("MintCid") << 1) + _wu(2) + _ws(300) + _ws(4000)
                 + _ws(cid("TypeCid") << 1) + _wu(2)
                 + _ws(cid("ObjectPoolCid") << 1) + _wu(1) + _wu(4))
        # Refs 8 and 9 are the Smis, 10 and 11 the Types, 12 the pool.
        types = (_wu(1) + _wu(9) + _wu(1) * 2 + bytes([0x9])
                 + _wu(1) + _wu(class_ref) + _wu(1) * 2 + bytes([0x4]))
        pool = (_wu(4) + bytes([0]) + _wu(10) + bytes([0x81]) + _ws(5)
                + bytes([2]) + bytes([last_entry]))
        data = alloc + types + pool
        st = ReadStream.of(epoch, data + b"\xff" * 8, 0)
        clusters = walk_alloc(st, 7, 12, 3, epoch=epoch, arch=arch)
        return data, st, clusters

    data, st, clusters = snapshot(8, 3)
    assert [(c.name, c.count) for c in clusters] == [
        ("MintCid", 2), ("TypeCid", 2), ("ObjectPoolCid", 1)]
    fr = walk_fill(st, clusters, epoch, arch=arch)
    assert fr.end_pos == len(data), "the fill did not end where it was written"
    assert fr.types == {10: 4000, 11: 300}
    assert fr.objects[10] == ("TypeCid", (0x9,), (1, 9, 1, 1))
    assert fr.pool == [("ref", 10), ("imm", 5), ("native", 0), ("native", 0)]
    assert fr.pool_behavior == {}

    # A class id that is no Smi of the snapshot is refused, and so is a fifth kind
    # of pool entry.
    _, st, clusters = snapshot(12, 3)
    with pytest.raises(FillError, match="names ref 12 as its class id"):
        walk_fill(st, clusters, epoch, arch=arch)
    _, st, clusters = snapshot(8, 4)
    with pytest.raises(FillError, match="objpool bad type 4"):
        walk_fill(st, clusters, epoch, arch=arch)


def test_hook_says_a_dart_2_18_snapshot_names_no_os_and_gets_its_class_id_shift():
    """Through 2.18 the features end in an ABI, `arm64-sysv`, and name no OS
    (dart.cc:1144-1149 at 2.18.6). `hook` told the owner of an Android app that it
    was built for another OS. And the script was told a class id is 20 bits from bit
    12 of the header on every release, which 2.18's is not."""
    from types import SimpleNamespace
    from jadart import hooks
    from jadart.errors import InputError

    arch = versions.Arch("arm64", 8, True)
    image = SimpleNamespace(container="elf")
    old = SimpleNamespace(arch=arch, features="product no-asserts arm64-sysv "
                          "compressed-pointers null-safety")
    with pytest.raises(InputError) as e:
        hooks.check_target(image, old)
    assert "does not say which OS" in str(e.value) and "another OS" not in str(e.value)
    with pytest.raises(InputError) as e:
        hooks.check_target(image, SimpleNamespace(
            arch=arch, features="product arm64 linux compressed-pointers"))
    assert "another OS" in str(e.value)
    hooks.check_target(image, SimpleNamespace(
        arch=arch, features="product arm64 android compressed-pointers"))
    e218 = versions._EPOCHS[DART_2_18_6]
    assert (e218.cid_tag_shift, (1 << e218.cid_tag_bits) - 1) == (16, 0xFFFF)


DART_2_17 = "1441d6b13b8623fa7fbf61433abebd31"


def test_dart_2_17_is_registered_with_its_own_tables():
    """Dart 2.17.0 to 2.17.7 (Flutter 3.0) was refused as too old. It is 2.18 without
    SuspendState, so every later class id is one lower, with 194 roots, 131 vm stubs
    and a Thread 0x38 shorter ahead of its stubs. What the two share of the header and
    the data image is the same text in the sources of both."""
    from jadart import objstore, vmstubs
    e, e218 = versions._EPOCHS[DART_2_17], versions._EPOCHS[DART_2_18_6]
    assert (e.name, e.dart, e.releases) == ("cidcanonical-2.17", "2.17.6",
                                            "2.17.0 to 2.17.7")
    t = e.cid_table
    assert t.num_predefined == 158 and "SuspendStateCid" not in t.by_name
    assert e218.cid_table.cid("SuspendStateCid") == 75
    assert all(t.names[c - (c > 75)] == n for c, n in e218.cid_table.names.items()
               if n != "SuspendStateCid")
    assert (e.td_int8_cid, e.td_byte_data_view_cid, e.td_stride) == (110, 152, 3)
    assert t.cid("TypedDataInt8ArrayCid") == 110 and t.cid("ByteDataViewCid") == 152
    assert (e.cid_tag_shift, e.cid_tag_bits, e.data_image_align) == (16, 16, 16)
    assert e.type_class_id_own and not e.string_hash_first
    # What 2.18 changed.
    assert (e.header_counts, e.ref_ids, e.handlers_packed, e.statics_in_roots) == (
        6, False, False, False)
    assert (e218.header_counts, e218.ref_ids, e218.handlers_packed,
            e218.statics_in_roots) == (5, True, True, True)
    assert e.roots is objstore.LAYOUTS["2.17.6"] and e.roots.count == 194
    assert e.roots.stubs[193] == "SlowTypeTest"
    assert vmstubs.THREAD_SLOTS["2.17.6"][0][:3] == (0x238, 0x240, 0x38)
    assert vmstubs.THREAD_JUMPS["2.17.6"][0] == (0x278, 0x250, 0x220, 0x230)
    assert len(vmstubs.VM_STUBS["2.17.6"]) == 131
    assert e.grammars == {(8, True), (4, False)}
    with pytest.raises(versions.UnsupportedTarget):
        versions.resolve(DART_2_17, "product arm64 ios no-compressed-pointers")
    arch = versions.resolve(DART_2_17, "product arm64-sysv compressed-pointers").arch
    assert "async function" in arch.not_lifted
    assert DART_2_17 not in versions._OLDER


def test_a_dart_2_17_snapshot_is_read_as_2_17_wrote_it():
    """Five things 2.18 changed in what a snapshot writes, each read at tag 2.17.7. A
    ref is an unsigned like any other (app_snapshot.h:676). The header has a sixth
    count, the static field table's (app_snapshot.cc:8135-8140). A Function writes
    its packed fields ahead of its kind tag (:1021-1022). A static Field writes its
    value and then its id (:1456-1464). An ExceptionHandlers writes its entry count
    alone (:3083). Read as 2.18, each of them moves every byte after it."""
    from jadart.clusters import walk_alloc
    from jadart.fillwalk import walk_fill
    from jadart.stream import ReadStream

    epoch = versions._EPOCHS[DART_2_17]
    arch = versions.Arch("arm64", 8, True)
    cid = epoch.cid_table.cid
    alloc = (_ws(cid("FunctionCid") << 1) + _wu(1)
             + _ws(cid("FieldCid") << 1) + _wu(2)
             + _ws(cid("ExceptionHandlersCid") << 1) + _wu(1) + _wu(2))
    # Refs past 127 are two bytes either way, and a different number each way.
    function = _wu(300) + _wu(301) + _wu(1) * 2 + _wu(5) + _ws(0x1234) + _ws(0x21)
    static = _wu(302) + _wu(303) + _wu(1) * 2 + _ws(0b10) + _wu(304) + _wu(9)
    instance = _wu(305) + _wu(306) + _wu(1) * 2 + _ws(0) + _wu(400)
    entry = _ws(0x40) + _ws(-1) + bytes([1, 0, 1])
    handlers = _wu(2) + _wu(1) + entry * 2
    data = alloc + function + static + instance + handlers
    st = ReadStream.of(epoch, data + b"\xff" * 8, 0)
    clusters = walk_alloc(st, 7, 11, 3, epoch=epoch, arch=arch)
    assert [(c.name, c.count) for c in clusters] == [
        ("FunctionCid", 1), ("FieldCid", 2), ("ExceptionHandlersCid", 1)]
    fr = walk_fill(st, clusters, epoch, arch=arch)
    assert fr.end_pos == len(data), "the fill did not end where it was written"
    assert fr.functions == [(8, 300, 301, 0x21)]
    assert fr.fields == [(9, 302, 303), (10, 305, 306)]
    assert fr.field_meta == {9: (0b10, 304), 10: (0, 400)}
    # Read back for `diff`, a static Field has its id and an instance one has none.
    assert fr.objects[9][1] == (0b10, 304, 9) and fr.objects[10][1] == (0, 400)
    assert fr.objects[9][2][:2] == (302, 303)

    # The header: base objects, objects, clusters, static fields, and then the two
    # counts of the instructions table.
    counts = _wu(7) + _wu(11) + _wu(3) + _wu(40) + _wu(21) + _wu(0x1230)
    blob = bytearray(struct.pack("<Iqq", 0xDCDCF5F5, 0, 3) + DART_2_17.encode()
                     + b"product arm64-sysv compressed-pointers null-safety\x00"
                     + counts + data + bytes(64))
    struct.pack_into("<q", blob, 4, len(blob) - 4)
    hdr = parse_blob(bytes(blob), "isolate")
    assert (hdr.num_base_objects, hdr.num_objects, hdr.num_clusters) == (7, 11, 3)
    assert (hdr.instr_table_len, hdr.instr_table_rodata_offset) == (21, 0x1230)
    at = ReadStream.at_clusters(epoch, bytes(blob))
    assert bytes(blob[at.pos:at.pos + len(alloc)]) == alloc
    assert at.read_ref_id == at.read_unsigned
    e218 = versions._EPOCHS[DART_2_18_6]
    # Read as 2.18 the counts end one count early, two bytes short.
    assert ReadStream.at_clusters(e218, bytes(blob)).pos == at.pos - 2


DART_2_16 = "d56742caf7b3b3f4bd2df93a9bbb5503"


def test_dart_2_16_is_read_with_the_grammar_of_2_17_and_its_own_tables():
    """Dart 2.16.0 to 2.16.2 (Flutter 2.10) was refused as too old. app_snapshot.cc at
    2.16.2 has every WriteAlloc and WriteFill of 2.17.7, so the two share one grammar.
    The class ids differ: 2.16 has no Finalizer classes and no WeakReference, and it
    has an FFI IntPtr class that 2.17 dropped. So do the roots, the stubs and the
    Thread offsets, each generated from the tag."""
    from jadart import objstore, vmstubs
    e, e217 = versions._EPOCHS[DART_2_16], versions._EPOCHS[DART_2_17]
    assert (e.name, e.dart, e.releases) == ("cidcanonical-2.16", "2.16.2",
                                            "2.16.0 to 2.16.2")
    for field in ("header_counts", "ref_ids", "handlers_packed", "statics_in_roots",
                  "fill_overrides", "cid_tag_shift", "cid_tag_bits", "td_stride",
                  "data_image_align", "type_class_id_own", "string_hash_first",
                  "grammars", "objpool_has_behavior"):
        assert getattr(e, field) == getattr(e217, field), field
    t, t217 = e.cid_table, e217.cid_table
    assert t.num_predefined == 154 and t217.num_predefined == 158
    gone = {"FinalizerBaseCid", "FinalizerCid", "NativeFinalizerCid",
            "FinalizerEntryCid", "WeakReferenceCid"}
    assert set(t217.by_name) - set(t.by_name) == gone
    assert set(t.by_name) - set(t217.by_name) == {"FfiIntPtrCid"}
    assert t.names[47] == "TypeCid" and t.names[48] == "FunctionTypeCid"
    assert t.cid("FfiDoubleCid") + 1 == t.cid("FfiIntPtrCid") == 100
    assert (e.td_int8_cid, e.td_byte_data_view_cid) == (106, 148)
    assert t.cid("TypedDataInt8ArrayCid") == 106 and t.cid("ByteDataViewCid") == 148
    assert sorted(t.names) == list(range(154))
    assert e.roots is objstore.LAYOUTS["2.16.2"] and e.roots.count == 184
    assert e.roots.stubs[183] == "SlowTypeTest"
    assert vmstubs.THREAD_SLOTS["2.16.2"][0][:3] == (0x240, 0x248, 0x38)
    assert vmstubs.THREAD_JUMPS["2.16.2"][0] == (0x280, 0x258, 0x228, 0x238)
    assert len(vmstubs.VM_STUBS["2.16.2"]) == 129
    arch = versions.resolve(DART_2_16, "product arm64-sysv compressed-pointers").arch
    assert arch.not_lifted.startswith("Dart 2.16 ")
    with pytest.raises(versions.UnsupportedTarget):
        versions.resolve(DART_2_16, "product arm64 ios no-compressed-pointers")
    assert DART_2_16 not in versions._OLDER


DART_2_15 = "adf563436d12ba0d50ea5beb7f3be1bb"


def test_dart_2_15_is_registered_with_its_own_tables():
    """Dart 2.15.0 and 2.15.1 (Flutter 2.8) were refused as too old. Against 2.16 the
    class ids differ in one place, IntPtr among the FFI classes (class_id.h:143-154
    at 2.15.1), and the roots, the stubs and one Thread offset differ."""
    from jadart import objstore, vmstubs
    e, e216 = versions._EPOCHS[DART_2_15], versions._EPOCHS[DART_2_16]
    assert (e.name, e.dart, e.releases) == ("cidcanonical-2.15", "2.15.1",
                                            "2.15.0 to 2.15.1")
    assert (e.code_text_inline, e.header_counts) == (True, 5)
    assert (e216.code_text_inline, e216.header_counts) == (False, 6)
    for field in ("ref_ids", "handlers_packed", "statics_in_roots", "fill_overrides",
                  "cid_tag_shift", "cid_tag_bits", "td_stride", "data_image_align",
                  "type_class_id_own", "string_hash_first", "grammars",
                  "td_int8_cid", "td_byte_data_view_cid"):
        assert getattr(e, field) == getattr(e216, field), field
    t, t216 = e.cid_table, e216.cid_table
    assert t.num_predefined == 154 and set(t.by_name) == set(t216.by_name)
    moved = {n for n in t.by_name if t.cid(n) != t216.cid(n)}
    assert moved == {"FfiIntPtrCid", "FfiFloatCid", "FfiDoubleCid"}
    assert t.cid("FfiUint64Cid") + 1 == t.cid("FfiIntPtrCid") == 98
    assert e.roots is objstore.LAYOUTS["2.15.1"] and e.roots.count == 182
    assert e.roots.stubs[181] == "SlowTypeTest"
    assert vmstubs.THREAD_JUMPS["2.15.1"][0] == (0x278, 0x258, 0x228, 0x238)
    assert vmstubs.X64_THREAD["2.15.1"][0][-2:] == (0x2a8, 0x2b0)
    assert len(vmstubs.VM_STUBS["2.15.1"]) == 127
    ok = "product use_bare_instructions arm64-sysv compressed-pointers"
    assert versions.resolve(DART_2_15, ok).arch.not_lifted.startswith("Dart 2.15 ")
    with pytest.raises(versions.UnsupportedTarget, match="bare instructions"):
        versions.resolve(DART_2_15, ok.replace("use_bare", "no-use_bare"))
    with pytest.raises(versions.UnsupportedTarget):
        versions.resolve(DART_2_15, ok.replace("compressed", "no-compressed"))
    assert DART_2_15 not in versions._OLDER


def test_a_dart_2_15_snapshot_gives_each_code_its_address():
    """2.15 has no instructions table, read at tag 2.15.1. The header states the
    table's length and no offset (app_snapshot.cc:7839-7843). Each Code of the root
    unit writes how far its instructions start after the last one's, and its
    payload_info (:6686-6705). A discarded Code is in the cluster, marked in the
    state bits of the alloc pass (object.h:6683), and fills in only its stack maps
    (:2026-2041). A Function names its Code by ref (:1109). A CompressedStackMaps
    writes its flags and size word and then the bytes that word counts."""
    from jadart.clusters import walk_alloc
    from jadart.fillwalk import FillError, walk_fill
    from jadart.stream import ReadStream

    epoch = versions._EPOCHS[DART_2_15]
    arch = versions.Arch("arm64", 8, True)
    cid = epoch.cid_table.cid

    def alloc(map_length):
        return (_ws(cid("FunctionCid") << 1) + _wu(2)
                + _ws(cid("CodeCid") << 1) + _wu(3) + _ws(0) + _ws(1 << 3) + _ws(4)
                + _wu(1) + _ws(0)
                + _ws(cid("CompressedStackMapsCid") << 1) + _wu(1) + _wu(map_length))

    # Refs 8 and 9 are the Functions, 10 to 12 the Code of the root unit, 13 a
    # deferred Code and 14 the stack maps. 5 is a stub of the vm isolate.
    functions = (_wu(300) + _wu(301) + _wu(1) * 2 + _wu(12) + _ws(0) + _ws(0x21)
                 + _wu(302) + _wu(303) + _wu(1) * 2 + _wu(5) + _ws(0) + _ws(0x22))
    code = (_wu(0x40) + _wu(9) + _wu(8) + _wu(1) * 6
            + _wu(0x20) + _wu(0) + _wu(14)                  # discarded
            + _wu(0) + _wu(0) + _wu(9) + _wu(1) * 6         # merged with the last
            + _wu(8) + _wu(1) * 6)                          # deferred: no address
    maps = _wu(3 << 2 | 0b10) + b"abc"
    data = alloc(3) + functions + code + maps
    st = ReadStream.of(epoch, data + b"\xff" * 8, 0)
    clusters = walk_alloc(st, 7, 14, 3, epoch=epoch, arch=arch)
    assert [(c.name, c.count) for c in clusters] == [
        ("FunctionCid", 2), ("CodeCid", 3), ("CompressedStackMapsCid", 1)]
    assert (clusters[1].start_ref, clusters[1].stop_ref) == (10, 14)
    assert clusters[1].lengths == [False, True, False]
    fr = walk_fill(st, clusters, epoch, arch=arch)
    assert fr.end_pos == len(data), "the fill did not end where it was written"
    assert fr.code_offsets == [0x40, 0x60, 0x60]
    assert fr.codes == [(10, 8, 0), (12, 9, 2)]
    assert fr.code_payload_info == {0: 9, 1: 0, 2: 0}
    # The Function whose Code is ref 12 has the third address, and the one whose
    # Code is a stub of the vm isolate has none.
    assert fr.func_code_index == {8: 3, 9: 0}

    # A release with a table gives no addresses here.
    e216 = versions._EPOCHS[DART_2_16]
    assert walk_fill(ReadStream.of(e216, b"", 0), [], e216).code_offsets is None

    # Stack maps whose two lengths disagree are refused.
    bad = alloc(4) + functions + code + maps
    st = ReadStream.of(epoch, bad + b"\xff" * 8, 0)
    clusters = walk_alloc(st, 7, 14, 3, epoch=epoch, arch=arch)
    with pytest.raises(FillError, match="4 bytes in the alloc pass and 3"):
        walk_fill(st, clusters, epoch, arch=arch)

    # The header: base objects, objects, clusters, static fields and the length of
    # the instructions table, and then the clusters.
    counts = _wu(7) + _wu(14) + _wu(3) + _wu(40) + _wu(3)
    blob = bytearray(struct.pack("<Iqq", 0xDCDCF5F5, 0, 3) + DART_2_15.encode()
                     + b"product use_bare_instructions arm64-sysv "
                       b"compressed-pointers null-safety\x00"
                     + counts + data + bytes(64))
    struct.pack_into("<q", blob, 4, len(blob) - 4)
    hdr = parse_blob(bytes(blob), "isolate")
    assert (hdr.num_base_objects, hdr.num_objects, hdr.num_clusters) == (7, 14, 3)
    assert (hdr.instr_table_len, hdr.instr_table_rodata_offset) == (3, 0)
    at = ReadStream.at_clusters(epoch, bytes(blob))
    assert bytes(blob[at.pos:at.pos + len(alloc(3))]) == alloc(3)
    # Read as 2.16 the counts end one count late.
    assert ReadStream.at_clusters(e216, bytes(blob)).pos > at.pos


DART_2_13 = "e4a09dbf2bb120fe4674e0576617a0dc"


def test_dart_2_13_is_registered_with_its_own_tables():
    """Dart 2.13.0 to 2.13.4 (Flutter 2.2) was refused as too old. It is read as 2.14
    with the differences its Epoch names, and with its own class ids, roots, stubs and
    fills, each read at tag 2.13.4."""
    from jadart import objstore, vmstubs
    e, e214 = versions._EPOCHS[DART_2_13], versions._EPOCHS[DART_2_14]
    assert (e.name, e.dart, e.releases) == ("cidcanonical-2.13", "2.13.4",
                                            "2.13.0 to 2.13.4")
    own = ("canonical_clusters_first", "code_state_in_fill", "class_user_name",
           "wsr_cluster_bare")
    assert [getattr(e, f) for f in own] == [True] * 4
    assert [getattr(e214, f) for f in own] == [False] * 4
    for field in ("code_text_inline", "header_counts", "type_class_id_ref",
                  "pointer_model_stated", "objpool_native_wrapper", "ref_ids",
                  "statics_in_roots", "cid_tag_shift", "td_stride"):
        assert getattr(e, field) == getattr(e214, field), field
    t, t214 = e.cid_table, e214.cid_table
    assert t.num_predefined == 148 and sorted(t.names) == list(range(148))
    assert set(t214.by_name) - set(t.by_name) == {
        "TypeParametersCid", "InstructionsTableCid", "SentinelCid", "SetCid"}
    assert t.cid("MirrorReferenceCid") + 1 == t.cid("MapCid")
    assert (e.td_int8_cid, e.td_byte_data_view_cid) == (100, 142)
    assert t.cid("TypedDataInt8ArrayCid") == 100 and t.cid("ByteDataViewCid") == 142
    assert e.roots is objstore.LAYOUTS["2.13.4"] and e.roots.count == 185
    assert len(vmstubs.VM_STUBS["2.13.4"]) == 119
    fills = e.fill_overrides
    assert fills["FunctionCid"] == (5, ["U", "T", "T"], 0, 1)
    assert fills["ClosureDataCid"] == (3, ["U"], -1, -1)
    assert fills["TypeParameterCid"] == (5, ["T", "T", "T", "B"], -1, -1)
    assert fills["FunctionTypeCid"] == (6, ["B", "T"], -1, -1)
    assert fills["ScriptCid"] == (1, ["T", "T", "T"], 0, -1)
    assert "FunctionTypeCid" not in e214.fill_overrides
    plain = "product use_bare_instructions arm64-sysv null-safety"
    arch = versions.resolve(DART_2_13, plain).arch
    assert (arch.name, arch.compressed) == ("arm64", False)
    assert arch.not_lifted.startswith("Dart 2.13 ")
    with pytest.raises(versions.UnsupportedTarget, match="uncompressed pointers only"):
        versions.resolve(DART_2_13, plain + " compressed")
    assert DART_2_13 not in versions._OLDER


def test_a_dart_2_13_snapshot_is_walked_as_2_13_wrote_it():
    """What 2.14 changed in the layout of a snapshot, read at tag 2.13.4
    (clustered_snapshot.cc). The header counts the canonical clusters apart and they
    come first; a cluster opens with its class id alone (:7532-7591, :7094). Only
    Type's canonical set says how many objects it leaves out (:565-579). The
    WeakSerializationReference cluster is its id and nothing else (:2394-2396). A
    Class has 15 pointers and its token positions (:321-322). A Function has five
    pointers, a FunctionType one packed word. A Code has nothing in the alloc pass
    and its state bits in the fill, where a discarded one stops (:2099-2134)."""
    from jadart.clusters import walk_alloc
    from jadart.fillwalk import FillError, walk_fill
    from jadart.stream import ReadStream

    epoch = versions._EPOCHS[DART_2_13]
    arch = versions.Arch("arm64", 8, False)
    cid = epoch.cid_table.cid

    def snapshot(type_parameters=9):
        alloc = (
            # canonical: 8 is a TypeParameter, 9 a TypeArguments of two, 10 a Type
            # that is not in the set, 11 a FunctionType
            _ws(cid("TypeParameterCid")) + _wu(1) + _wu(8) + _wu(0)
            + _ws(cid("TypeArgumentsCid")) + _wu(1) + _wu(2) + _wu(8) + _wu(0)
            + _ws(cid("TypeCid")) + _wu(1) + _wu(8) + _wu(1)
            + _ws(cid("FunctionTypeCid")) + _wu(1) + _wu(8) + _wu(0)
            # the others: 12 a Class, 13 a Function, 14 to 16 Code, the last deferred,
            # and 17 the Smi 300
            + _ws(cid("ClassCid")) + _wu(0) + _wu(1)
            + _ws(cid("FunctionCid")) + _wu(1)
            + _ws(cid("WeakSerializationReferenceCid"))
            + _ws(cid("CodeCid")) + _wu(2) + _wu(1)
            + _ws(cid("MintCid")) + _wu(1) + _ws(300))
        fill = (
            _wu(1) * 5 + _ws(-1) + _ws(0) + _ws(0) + bytes([0])
            + _wu(2) + _ws(0) + _wu(0) + _wu(1) + _wu(8) + _wu(8)
            + _wu(1) + _wu(17) + _wu(1) + _wu(1) + bytes([0x4])
            # FunctionType: one implicit and two more fixed, one optional, named
            + _wu(1) + _wu(type_parameters) + _wu(1) * 4 + bytes([0x5])
            + _ws(1 << 20 | 3 << 10 | 3 << 8 | 7)
            # Class 5000: name is ref 300 and the superclass's type ref 10
            + _wu(300) + _wu(301) + _wu(1) * 8 + _wu(10) + _wu(1) * 4
            + _ws(5000) + _ws(3) + _ws(3) + _ws(-1) + _ws(0) + _ws(0)
            + _ws(77) + _ws(78) + _ws(0) + _wu(0)
            # Function: name, owner, parameter_names, signature, data, then its Code
            + _wu(302) + _wu(12) + _wu(1) + _wu(11) + _wu(1) + _wu(15)
            + _ws(0) + _ws(0x21)
            # Code: text offset, payload_info, stack maps, state bits and six refs
            + _wu(0x40) + _wu(9) + _wu(1) + _ws(1 << 3)                # discarded
            + _wu(0x20) + _wu(0) + _wu(1) + _ws(0) + _wu(13) + _wu(1) * 5
            + _wu(1) + _ws(0) + _wu(13) + _wu(1) * 5)                  # deferred
        data = alloc + fill
        st = ReadStream.of(epoch, data + b"\xff" * 8, 0)
        st.canonical_clusters = 4
        return data, st, walk_alloc(st, 7, 17, 9, epoch=epoch, arch=arch)

    data, st, clusters = snapshot()
    assert [(c.name, c.count, c.canonical) for c in clusters] == [
        ("TypeParameterCid", 1, True), ("TypeArgumentsCid", 1, True),
        ("TypeCid", 1, True), ("FunctionTypeCid", 1, True), ("ClassCid", 1, False),
        ("FunctionCid", 1, False), ("WeakSerializationReferenceCid", 0, False),
        ("CodeCid", 2, False), ("MintCid", 1, False)]
    # The table's length, the objects left out where that is written, and the gaps.
    assert [c.csl for c in clusters[:4]] == [
        (8, 0, [0]), (8, 0, [0]), (8, 1, []), (8, 0, [0])]
    assert (clusters[7].start_ref, clusters[7].stop_ref) == (14, 17)
    fr = walk_fill(st, clusters, epoch, arch=arch)
    assert fr.end_pos == len(data), "the fill did not end where it was written"
    assert fr.types == {10: 300}
    assert [(c[0], c[1], c[2]) for c in fr.classes] == [(12, 300, 5000)]
    assert fr.functions == [(13, 302, 12, 0x21)]
    assert fr.func_signature == {13: 11}
    # The counts as 2.14 writes them: implicit, named, three fixed and one
    # optional; seven type arguments of the parent and two type parameters.
    assert fr.ftype_counts == {11: (1 << 16 | 3 << 2 | 3, 2 << 8 | 7)}
    assert fr.code_offsets == [0x40, 0x60]
    assert fr.codes == [(15, 13, 1)]
    assert fr.func_code_index == {13: 2}

    # Type parameters that are no TypeArguments are refused.
    _, st, clusters = snapshot(type_parameters=12)
    with pytest.raises(FillError, match="neither null nor a TypeArguments"):
        walk_fill(st, clusters, epoch, arch=arch)

    # The header: base objects, objects, canonical clusters, the other clusters and
    # the static fields. Then the first cluster's class id.
    counts = _wu(7) + _wu(17) + _wu(4) + _wu(5) + _wu(40)
    blob = bytearray(struct.pack("<Iqq", 0xDCDCF5F5, 0, 3) + DART_2_13.encode()
                     + b"product use_bare_instructions arm64-sysv null-safety\x00"
                     + counts + data + b"\xff" * 8)
    struct.pack_into("<q", blob, 4, len(blob) - 4)
    hdr = parse_blob(bytes(blob), "isolate", strict=True)
    assert (hdr.num_base_objects, hdr.num_objects, hdr.num_clusters) == (7, 17, 9)
    assert (hdr.instr_table_len, hdr.instr_table_rodata_offset) == (0, 0)
    assert hdr.first_cluster_cid == cid("TypeParameterCid")
    st = ReadStream.at_clusters(epoch, bytes(blob))
    assert st.canonical_clusters == 4
    assert st.data[st.pos:st.pos + len(data)] == data

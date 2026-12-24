"""Containers: ELF, Mach-O, APK and IPA."""
import os
import re
import struct
import sys

import pytest

import jadart
from jadart.snapshot import UnknownEpoch, parse_blob, parse_libapp

from helpers import (
    CLEAN, IOS_DYLIB, _IOS_HOWTO, OBF, _dart_3_13_snapshot, _merged_elf, _merged_layout,
    _merged_macho, _minimal_elf64, _needs_capstone, _skip, _vm_snapshot_of,
    _with_vm_snapshot, _wu,
)


def test_symbol_backfill_maps_pc_to_qualified_names():
    # dwarf_stack_traces_mode strips Dart names from the snapshot but leaves them in the
    # ELF .symtab; pc_name_map / CoveringNames recover pc_offset -> qualified name.
    from jadart.symbols import pc_name_map, CoveringNames, ISO_INSTR
    from jadart.elf import Symbol

    class FakeElf:
        def __init__(self, syms):
            self.symbols = syms

        def function_symbols(self, lo, hi):
            return sorted((s for s in self.symbols.values() if s.size > 0 and lo <= s.value < hi),
                          key=lambda s: s.value)

    base = 0x1000
    syms = {
        ISO_INSTR: Symbol(ISO_INSTR, base, 0),
        "A.foo": Symbol("A.foo", base + 0x40, 0x20),
        "A.bar": Symbol("A.bar", base + 0x80, 0x10),
        "far": Symbol("far", base + 0x9000000, 0x10),   # beyond the image
    }
    elf = FakeElf(syms)
    assert pc_name_map(elf, 0x1000) == {0x40: "A.foo", 0x80: "A.bar"}
    cov = CoveringNames(elf, 0x1000)
    assert cov.at(0x48) == "A.foo"
    assert cov.at(0x88) == "A.bar"
    assert cov.at(0x200) is None          # in a gap between symbols
    # a stripped .so (no symtab / no instr symbol) yields an empty map, no crash
    assert pc_name_map(FakeElf({}), 0x1000) == {}


def test_container_dispatch_is_fail_loud():
    # One entry point picks the container, and the two we cannot read yet say so
    # specifically rather than surfacing as a confusing parse error later on.
    #
    # ContainerError, not ValueError. `open_container` is the only door into a container,
    # so it is where the typed-failure promise is kept: it used to let elf.py's ValueError
    # and struct.error through unchanged, which no documented `except` clause names.
    import struct as _s
    from jadart.container import ContainerError
    from jadart.macho import open_container, MachO64
    from jadart.elf import Elf64

    elf64 = b"\x7fELF" + bytes([2, 1]) + b"\x00" * 58
    try:
        open_container(elf64)
    except Exception as e:
        assert not isinstance(e, ValueError) or "ELF32" not in str(e)

    # ELF32 is read now (armeabi-v7a), so the dispatch must accept it rather than refuse.
    # A 58-byte tail is not a parsable ELF32, but it must fail on its CONTENT, not on its
    # class byte.
    elf32 = b"\x7fELF" + bytes([1, 1]) + b"\x00" * 58
    try:
        open_container(elf32)
    except Exception as e:
        assert "ELF32" not in str(e), f"ELF32 must not be refused outright: {e}"

    # a big-endian ELF is still refused, and says why
    try:
        open_container(b"\x7fELF" + bytes([1, 2]) + b"\x00" * 58)
        assert False, "big-endian ELF should be rejected"
    except ContainerError as e:
        assert "little-endian" in str(e)

    # A universal (fat) Mach-O was refused whole. One slice of it is read now
    # (test_a_macho_is_read_as_the_loader_maps_it), so what is refused is one with
    # no slice to read. Its header is big endian: ca fe ba be on disk.
    fat = _s.pack(">II", 0xCAFEBABE, 0) + b"\x00" * 60
    try:
        open_container(fat)
        assert False, "a universal Mach-O with no slices should be rejected"
    except ContainerError as e:
        assert "a universal Mach-O with no arm64 or x86_64 slice" in str(e)

    # MZ is named now, as a Windows PE file (test_four_kinds_jadart_does_not_read_...);
    # bytes that name nothing are still an unrecognised container.
    try:
        open_container(b"\x00\x01\x02\x03" + b"\x00" * 60)
        assert False, "an unknown container should be rejected"
    except ContainerError as e:
        assert "unrecognised container" in str(e)


def test_macho_container_reads_ios_snapshot():
    # iOS App.framework is built by gen_snapshot's own Mach-O writer since Flutter 3.44.4,
    # so a production-identical artifact needs no Xcode. The blobs sit in __TEXT,__const and
    # __TEXT,__text under the same _kDart* names ELF uses.
    if not os.path.exists(IOS_DYLIB):
        _skip(f"  SKIP test_macho_container_reads_ios_snapshot ({_IOS_HOWTO})")
    import struct as _s
    from jadart.macho import open_container, MachO64
    from jadart.stream import ReadStream
    m = open_container(open(IOS_DYLIB, "rb").read())
    assert isinstance(m, MachO64)
    assert any(s.name == "__TEXT,__const" for s in m.sections)
    blob = m.symbol_bytes("_kDartIsolateSnapshotData")
    assert _s.unpack_from("<I", blob, 0)[0] == 0xDCDCF5F5
    # the instructions blob must run to the end of its section, NOT to the next symbol -
    # thousands of function symbols live inside it and would truncate it to one function
    text = m.symbol_bytes("_kDartIsolateSnapshotInstructions")
    assert len(text) > 1_000_000, f"instructions truncated to {len(text)} bytes"
    st = ReadStream(blob, 52)
    feats = st.read_cstring()
    assert "arm64" in feats and "ios" in feats and "no-compressed-pointers" in feats


def test_a_container_asks_for_no_temp_file_and_answers_the_same_as_the_binary():
    # The snapshot used to be copied out of the apk into a temp directory that an atexit
    # hook removed, so a sandbox with no writable temp could not run the tool at all and
    # every SIGKILL leaked a full copy of someone's app. Two ways of testing that do NOT
    # work, both tried here first: counting leftover jadart-* directories passes on the old
    # code because the hook does run on a clean exit, and pointing TMPDIR at an unwritable
    # directory passes because tempfile quietly falls back to another one. What the claim
    # actually is, is that no temp file is ever ASKED for, so the test takes the three
    # functions that could ask and makes them raise. The old path dies on the first of
    # them. Every command then has to answer exactly what it answers for the binary on its
    # own, byte for byte. The member is STORED, which is how a real release apk carries a
    # .so and the reason it can be read in place at all.
    _needs_capstone()
    import subprocess
    import tempfile
    import zipfile
    with open(CLEAN, "rb") as fh:
        raw = fh.read()
    with tempfile.TemporaryDirectory() as tmp:
        apk = os.path.join(tmp, "app.apk")
        with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_STORED) as z:
            z.writestr("lib/arm64-v8a/libapp.so", raw)
            z.writestr("AndroidManifest.xml", b"")
        assert zipfile.ZipFile(apk).getinfo("lib/arm64-v8a/libapp.so").compress_type == 0

        probe = ("import sys, tempfile\n"
                 "def refuse(*a, **k):\n"
                 "    raise AssertionError('jadart asked for a temp file')\n"
                 "tempfile.mkdtemp = refuse\n"
                 "tempfile.mkstemp = refuse\n"
                 "tempfile.NamedTemporaryFile = refuse\n"
                 "from jadart.cli import main\n"
                 "sys.exit(main(sys.argv[1:]))\n")
        env = dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(__file__)))
        for argv in (["info"], ["classes"], ["strings"], ["verify"],
                     ["decompile", "BenchAccount"], ["xrefs", "flutter"]):
            base = [sys.executable, "-c", probe, argv[0]]
            from_apk = subprocess.run(base + [apk] + argv[1:], capture_output=True, env=env)
            assert from_apk.returncode == 0, (argv, from_apk.stderr[-600:])
            direct = subprocess.run(base + [CLEAN] + argv[1:], capture_output=True, env=env)
            assert from_apk.stdout == direct.stdout, f"{argv[0]} differs apk vs .so"


def test_the_label_names_something_the_reader_can_open():
    # Every message a command prints about its input, and the `file` field of --json, come
    # from Source.label. It used to be the temp path the snapshot had been copied to, which
    # named a directory that no longer existed by the time anyone read it. The rule now is
    # that the label is a real path wherever a real file exists, and only says
    # `container!member` when the bytes live nowhere else.
    import json
    import tempfile
    import zipfile
    from jadart.source import open_source
    direct = open_source(CLEAN)
    assert direct.label == CLEAN and direct.path == CLEAN and direct.member is None

    from_dir = open_source(os.path.dirname(os.path.dirname(os.path.dirname(CLEAN))))
    assert from_dir.label == CLEAN, "a directory resolves to the file it found"
    assert from_dir.member == os.path.join("lib", "arm64-v8a", "libapp.so")

    with open(CLEAN, "rb") as fh:
        raw = fh.read()
    with tempfile.TemporaryDirectory() as tmp:
        apk = os.path.join(tmp, "app.apk")
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("lib/arm64-v8a/libapp.so", raw)
        src = open_source(apk)
        assert src.path is None, "a zip member has no file of its own"
        assert src.label == f"{apk}!lib/arm64-v8a/libapp.so"

        # an IPA keeps it somewhere else entirely, and that has to be found too
        ipa = os.path.join(tmp, "app.ipa")
        with zipfile.ZipFile(ipa, "w") as z:
            z.writestr("Payload/App.app/Frameworks/App.framework/App", raw)
        assert open_source(ipa).member.endswith("App.framework/App")

        # and the label is what --json reports, so a caller gets the same string
        import subprocess
        env = dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(__file__)))
        out = subprocess.run([sys.executable, "-m", "jadart", "-j", "info", apk],
                             capture_output=True, env=env)
        assert json.loads(out.stdout)["file"] == src.label


def test_a_member_is_inflated_under_a_bound_not_after_one():
    # zipfile's read() with no argument asks zlib for up to a gigabyte before truncating to
    # the size the container declared, so a member that declares four bytes and holds a
    # 200 MB deflate stream spends the memory first and consults the declaration after. A
    # 199 KB archive reached 422 MB of resident memory that way. The member is read in
    # bounded pieces now, so the cost tracks what was declared rather than what was hidden.
    import struct
    import subprocess
    import tempfile
    import zlib
    payload = b"\0" * (64 * 1024 * 1024)
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    blob = co.compress(payload) + co.flush()
    name = b"lib/arm64-v8a/libapp.so"
    crc = zlib.crc32(b"AAAA") & 0xffffffff
    lie = 4
    lh = struct.pack("<IHHHHHIIIHH", 0x04034b50, 20, 0, 8, 0, 0,
                     crc, len(blob), lie, len(name), 0) + name
    body = lh + blob
    cd = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014b50, 20, 20, 0, 8, 0, 0,
                     crc, len(blob), lie, len(name), 0, 0, 0, 0, 0, 0) + name
    eocd = struct.pack("<IHHHHIIH", 0x06054b50, 0, 0, 1, 1, len(cd), len(body), 0)
    import zipfile
    with tempfile.TemporaryDirectory() as tmp:
        bomb = os.path.join(tmp, "bomb.apk")
        with open(bomb, "wb") as fh:
            fh.write(body + cd + eocd)
        assert os.path.getsize(bomb) < 200_000, "the archive itself has to stay small"
        # An absolute ceiling would be a test of the interpreter's own footprint, which
        # moves with the Python version. The control is a container of the same shape
        # carrying nothing: whatever that costs, the bomb must cost about the same.
        plain = os.path.join(tmp, "plain.apk")
        with zipfile.ZipFile(plain, "w") as z:
            z.writestr("lib/arm64-v8a/libapp.so", b"AAAA")
        probe = ("import sys, resource, jadart\n"
                 "try: jadart.header(sys.argv[1])\n"
                 "except jadart.JadartError: pass\n"
                 "print(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)")
        env = dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(__file__)))

        def peak_mb(target):
            out = subprocess.run([sys.executable, "-c", probe, target],
                                 capture_output=True, env=env, text=True)
            assert out.returncode == 0, out.stderr[-400:]
            raw = int(out.stdout.split()[-1])
            return raw / (1 << 20) if sys.platform == "darwin" else raw / 1024

        control, bombed = peak_mb(plain), peak_mb(bomb)
        assert bombed < control + len(payload) / 4e6, (
            f"bomb peaked at {bombed:.0f} MB against {control:.0f} MB for the same archive "
            f"holding nothing, so the {len(payload) / 1e6:.0f} MB payload was inflated")


def test_a_deflated_member_and_an_oversized_one():
    # Android has stored native libraries since AGP 3.6 so the loader can map them, and
    # every apk in the corpus does. A container that deflates one anyway still has to
    # work, and a container that claims a member far larger than any real snapshot has to
    # be refused before the read rather than while this process grows.
    import tempfile
    import zipfile
    from jadart import source
    from jadart.errors import InputError
    with tempfile.TemporaryDirectory() as tmp:
        apk = os.path.join(tmp, "deflated.apk")
        with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("lib/arm64-v8a/libapp.so", b"compress me" * 4096)
        assert zipfile.ZipFile(apk).getinfo("lib/arm64-v8a/libapp.so").compress_type == 8
        assert source.open_source(apk).data == b"compress me" * 4096

        old = source.MAX_SNAPSHOT_BYTES
        try:
            source.MAX_SNAPSHOT_BYTES = 100
            try:
                source.open_source(apk)
                assert False, "should refuse a member over the cap"
            except InputError as e:
                assert "limit for a snapshot" in str(e)
        finally:
            source.MAX_SNAPSHOT_BYTES = old


def test_a_member_whose_compressed_bytes_are_damaged_is_refused(tmp_path, capsys):
    # zipfile raises its own errors for a broken directory, and lets the decoder's error
    # through for broken data: zlib.error for a deflate stream with a wrong byte, which
    # is what a cut download looks like, and lzma.LZMAError for a member that says
    # method 14. Neither is an OSError, so both left open_source as they were, and the
    # command line printed a Python traceback and exited with 1.
    import zipfile
    import zlib
    from jadart import cli
    from jadart.errors import InputError
    from jadart.source import open_source

    name = "lib/arm64-v8a/libapp.so"
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, bytes(range(256)) * 4096)
    good = apk.read_bytes()
    assert open_source(str(apk)).data == bytes(range(256)) * 4096
    data_at = 30 + len(name)

    def refused(archive):
        apk.write_bytes(archive)
        with pytest.raises(InputError) as e:
            open_source(str(apk))
        assert "cannot read this archive" in str(e.value), e.value
        assert cli.main(["info", str(apk)]) == 2
        assert "cannot read this archive" in capsys.readouterr().err

    # a wrong byte at the start of the deflate stream: an invalid block type
    broken = bytearray(good)
    broken[data_at] = 0xFF
    with pytest.raises(zlib.error):
        zlib.decompressobj(-15).decompress(bytes(broken[data_at:data_at + 64]))
    refused(broken)

    # the same bytes declared as LZMA, in the local header and in the directory
    for at in (8, good.index(b"PK\x01\x02") + 10):
        assert struct.unpack_from("<H", good, at)[0] == 8
    lzma = bytearray(good)
    for at in (8, good.index(b"PK\x01\x02") + 10):
        struct.pack_into("<H", lzma, at, 14)
    pytest.importorskip("lzma")
    refused(lzma)


def test_the_member_read_is_the_one_the_platform_loads(tmp_path):
    # Any member whose name ended in `libapp.so` was a candidate, ranked by an ABI name
    # anywhere in its path and then by its place in the directory, so
    # `lib/arm64-v8a/notlibapp.so` or `assets/arm64-v8a/libapp.so` ahead of the real
    # library was read in its place. A name that is in the archive twice gave its last
    # copy, which is zipfile's choice and not Android's.
    import warnings
    import zipfile
    from jadart.errors import InputError
    from jadart.source import open_source

    real, decoy = b"\x7fELF" + b"real" * 8, b"\x7fELF" + b"decoy" * 8
    apk = tmp_path / "app.apk"

    def read(*members):
        with zipfile.ZipFile(apk, "w") as z, warnings.catch_warnings():
            warnings.simplefilter("ignore")              # zipfile warns of a duplicate
            for name, data in members:
                z.writestr(name, data)
        return open_source(str(apk))

    lib = "lib/arm64-v8a/libapp.so"
    for other in ("lib/arm64-v8a/notlibapp.so", "assets/arm64-v8a/libapp.so",
                  "lib/arm64-v8a/x/libapp.so", "arm64-v8a/libapp.so",
                  "base/lib/arm64-v8a/libapp.so", "lib/arm64-v8a/libapp.so.bak"):
        for members in ([(other, decoy), (lib, real)], [(lib, real), (other, decoy)]):
            src = read(*members)
            assert (src.member, src.data) == (lib, real), other
    # the ABI still decides between two libraries in the right place
    src = read(("lib/x86_64/libapp.so", decoy), (lib, real),
               ("lib/armeabi-v7a/libapp.so", decoy))
    assert (src.member, src.data) == (lib, real)
    # an app bundle, a zip of a lib/ folder, an IPA and a zipped macOS bundle
    for name in ("base/lib/arm64-v8a/libapp.so", "arm64-v8a/libapp.so", "libapp.so",
                 "Payload/Runner.app/Frameworks/App.framework/App"):
        assert read(("classes.dex", decoy), (name, real)).member == name
    link = zipfile.ZipInfo("X.app/Contents/Frameworks/App.framework/App")
    link.external_attr = 0o120777 << 16
    binary = "X.app/Contents/Frameworks/App.framework/Versions/A/App"
    src = read((link, b"Versions/Current/App"), (binary, real))
    assert (src.member, src.data) == (binary, real)

    def refused(said, *members):
        with pytest.raises(InputError) as e:
            read(*members)
        assert said in str(e.value), e.value

    # Refused, not picked: one name twice, in either order, and two members that stand
    # equally. A member that only ends in the name is no snapshot at all.
    refused("is in this archive 2 times", (lib, real), (lib, decoy))
    refused("is in this archive 2 times", (lib, decoy), (lib, real))
    refused("2 members could each be the snapshot",
            ("base/lib/arm64-v8a/libapp.so", real),
            ("extra/lib/arm64-v8a/libapp.so", decoy))
    refused("2 members could each be the snapshot", ("a/libapp.so", real),
            ("b/libapp.so", decoy))
    refused("no Flutter snapshot", ("lib/arm64-v8a/notlibapp.so", real))
    refused("no Flutter snapshot", ("xApp.framework/App", real))


def test_a_library_with_an_archive_appended_is_read_as_the_library(tmp_path):
    # is_zipfile looks for a zip's end record at the end of the file and nowhere else,
    # and open_source asked it first. So the fixture with a small zip after its last
    # byte, which loads as before, was "a zip with no Flutter snapshot in it. Not a
    # Flutter app?" to every command.
    import io
    import zipfile
    from jadart.errors import InputError
    from jadart.source import open_source

    d = open(CLEAN, "rb").read()
    tail = io.BytesIO()
    with zipfile.ZipFile(tail, "w") as z:
        z.writestr("readme.txt", b"hello")
    lib = tmp_path / "libapp.so"
    lib.write_bytes(d + tail.getvalue())
    assert zipfile.is_zipfile(lib)
    src = open_source(str(lib))
    assert (src.path, src.member, src.data) == (str(lib), None, d + tail.getvalue())
    assert list(parse_libapp(str(lib))) == ["vm", "isolate"]
    # the same for a Mach-O, which is read as one and refused for what it lacks
    macho = tmp_path / "App"
    macho.write_bytes(struct.pack("<I", 0xFEEDFACF) + bytes(60) + tail.getvalue())
    assert open_source(str(macho)).path == str(macho)
    with pytest.raises(InputError) as e:
        parse_libapp(str(macho))
    assert "no Dart snapshot found" in str(e.value)

    # An archive is still an archive: one with bytes in front of it that are no
    # library's, and one that holds a library.
    for front in (b"", b"#!/bin/sh\n", b"\x7fEL"):
        apk = tmp_path / "app.apk"
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as z:
            z.writestr("lib/arm64-v8a/libapp.so", d)
        apk.write_bytes(front + inner.getvalue())
        got = open_source(str(apk))
        assert (got.path, got.member) == (None, "lib/arm64-v8a/libapp.so"), front
    with pytest.raises(InputError) as e:
        lib.write_bytes(b"PK\x03\x04" + tail.getvalue())
        open_source(str(lib))
    assert "no Flutter snapshot" in str(e.value)


def test_a_split_bundle_is_read_through_the_apk_that_holds_the_library(tmp_path, capsys):
    # A store mirror ships a large app as an XAPK, APKM or APKS file: a zip of APKs,
    # the library in `config.arm64_v8a.apk` and the assets in `base.apk`. The outer zip
    # has no libapp.so of its own, so jadart said "a zip with no Flutter snapshot in
    # it. Not a Flutter app?".
    import io
    import tempfile
    import zipfile
    from jadart import cli, source
    from jadart.container import unpack
    from jadart.engine import flutter_release
    from jadart.errors import InputError
    from jadart.source import open_source

    d = open(CLEAN, "rb").read()
    lib = "lib/arm64-v8a/libapp.so"

    def archive(members, method=zipfile.ZIP_STORED):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=method) as z:
            for name, data in members:
                z.writestr(name, data)
        return buf.getvalue()

    base = [("AndroidManifest.xml", b"\x03\x00\x08\x00"), ("classes.dex", b"dex\n035"),
            ("assets/flutter_assets/AssetManifest.json", b'{"a.png":["a.png"]}'),
            ("assets/flutter_assets/a.png", b"\x89PNG\r\n\x1a\n"),
            ("res/drawable/icon.png", b"\x89PNG")]
    arm64 = [(lib, d), ("lib/arm64-v8a/libflutter.so", _engine(_E_3_44_4))]
    x64 = [("lib/x86_64/libapp.so", b"\x7fELF other abi")]
    plain = tmp_path / "plain.apk"
    plain.write_bytes(archive(base + arm64 + x64))

    def bundle(parts, method=zipfile.ZIP_STORED, extra=(("manifest.json", b"{}"),)):
        path = tmp_path / "app.xapk"
        path.write_bytes(archive([(n, archive(m)) for n, m in parts] + list(extra),
                                 method))
        return str(path)

    layouts = {
        "xapk": [("com.example.app.apk", base), ("config.arm64_v8a.apk", arm64),
                 ("config.x86_64.apk", x64)],
        "apkm": [("base.apk", base), ("split_config.x86_64.apk", x64),
                 ("split_config.arm64_v8a.apk", arm64)],
        "apks": [("splits/base-master.apk", base), ("splits/base-x86_64.apk", x64),
                 ("splits/base-arm64_v8a.apk", arm64)],
    }
    want = unpack(str(plain), str(tmp_path / "plain.out"))
    assert want["assets"] == 2 and sorted(want["abis"]) == ["arm64-v8a", "x86_64"]
    for kind, parts in layouts.items():
        holder = next(n for n, m in parts if m is arm64)
        for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            path = bundle(parts, method)
            src = open_source(path)
            assert (src.inner, src.member, src.path) == (holder, lib, None), kind
            assert src.data == d
            assert src.label == f"{path}!{holder}!{lib}"
            # the engine beside it, in the same inner APK, names the release
            flutter = flutter_release(src)
            assert flutter["releases"] == ["3.44.4"], flutter
            assert flutter["engine_file"] == \
                f"{path}!{holder}!lib/arm64-v8a/libflutter.so"
            # the assets and the Android side come out as they do for one APK, and
            # the bundle's own file is one more member
            out = tmp_path / f"{kind}{method}.out"
            got = unpack(path, str(out))
            for key in ("assets", "assets_bytes", "notable", "declared_assets"):
                assert got[key] == want[key], (kind, key)
            assert sorted(got["abis"]) == sorted(want["abis"])
            assert got["members"] == want["members"] + 1
            groups = dict(got["groups"])
            n, size = groups["other"]
            groups["other"] = (n - 1, size - 2)
            assert {g: v for g, v in groups.items() if v[0]} == want["groups"], kind
            for rel in ("assets/a.png", "assets/AssetManifest.json", "assets.txt"):
                assert (out / rel).read_bytes() == \
                    (tmp_path / "plain.out" / rel).read_bytes(), rel
    # `info` says which APK of the bundle the library came out of, and -j the label
    assert cli.main(["info", path]) == 0
    assert "// lib/arm64-v8a/libapp.so from splits/base-arm64_v8a.apk in app.xapk\n" \
        in capsys.readouterr().err

    # Nothing is unpacked to disk for it.
    def no_temp(*a, **k):
        raise AssertionError("asked for a temp file")
    saved = tempfile.mkdtemp, tempfile.mkstemp, tempfile.NamedTemporaryFile
    tempfile.mkdtemp = tempfile.mkstemp = tempfile.NamedTemporaryFile = no_temp
    try:
        assert open_source(bundle(layouts["xapk"], zipfile.ZIP_DEFLATED)).data == d
    finally:
        tempfile.mkdtemp, tempfile.mkstemp, tempfile.NamedTemporaryFile = saved

    def refused(said, parts, **kw):
        with pytest.raises(InputError) as e:
            open_source(bundle(parts, **kw))
        assert said in str(e.value), e.value
        return str(e.value)

    # One level only: an APK inside an inner APK is not opened.
    deep = [("base.apk", base), ("outer.apk", [("config.arm64_v8a.apk", archive(arm64))])]
    refused("a bundle of APKs, and none of them holds a Flutter snapshot", deep)
    refused("a bundle of APKs, and none of them holds", [("base.apk", base)])
    # Two inner APKs with a library of the same standing are not chosen between, and
    # an inner APK that is no archive is not passed over.
    refused("2 of the APKs in this bundle hold a snapshot of equal standing",
            [("a.apk", arm64), ("b.apk", arm64)])
    # The ABI is the folder the library is in, not a word in the APK's name.
    named = open_source(bundle([("config.arm64_v8a.apk", x64),
                                ("config.x86.apk", arm64)]))
    assert (named.inner, named.member) == ("config.x86.apk", lib)
    refused("an APK inside this bundle", [("base.apk", base)],
            extra=(("config.arm64_v8a.apk", b"PK\x03\x04 not an archive"),))
    # An archive with a library of its own is not a bundle, whatever else it holds.
    own = tmp_path / "own.apk"
    own.write_bytes(archive([(lib, d), ("assets/extra.apk", archive(x64))]))
    assert (open_source(str(own)).inner, open_source(str(own)).member) == (None, lib)

    # The size limit is on the sum of what is unpacked into memory: an inner APK that
    # has to be inflated counts, and one read where it lies does not.
    old = source.MAX_SNAPSHOT_BYTES
    try:
        source.MAX_SNAPSHOT_BYTES = len(d) + 1000
        assert open_source(bundle(layouts["xapk"])).data == d
        said = refused("already unpacked from", layouts["xapk"],
                       method=zipfile.ZIP_DEFLATED)
        assert "limit for a snapshot" in said
        source.MAX_SNAPSHOT_BYTES = len(d) - 1
        refused("limit for a snapshot", layouts["xapk"])
    finally:
        source.MAX_SNAPSHOT_BYTES = old


def test_a_header_whose_kind_is_not_the_releases_aot_kind_is_refused(tmp_path):
    """Every registered release is read as one snapshot kind, kFullAOT, and no other.

    Through 3.12 the kind was checked only against the range of the enum, so a kFull,
    kFullCore or kFullJIT header was read with the AOT grammar: the clean fixture with
    its isolate header set to 0 or 2 printed that kind in `info` and verified 11/11
    (#260). kFullAOT is 3 at every registered tag from 2.19.0-444.2.beta to 3.12.2 and 2
    at 3.13.0, which dropped kFullCore (snapshot.h at each tag), so the number refused
    depends on the release. 3.13 already refused this way (#254)."""
    import contextlib
    import io
    import json
    from jadart import cli, versions
    from jadart.elf import Elf
    from jadart.snapshot import DART_MAGIC, KIND, KIND_MERGED

    def header(version_hash, kind, base):
        # magic, length, kind, the hash, an arm64 features string and the counts the
        # release states, the cluster count 0 so nothing past the header is read
        known = versions._EPOCHS.get(version_hash)
        counts = known.header_counts if known else 5
        body = (version_hash.encode() + b"product arm64 android compressed-pointers\x00"
                + _wu(base) + _wu(0) * (counts - 1))
        return struct.pack("<Iqq", DART_MAGIC, 16 + len(body), kind) + body

    first_merged = versions._release_order("3.13.0")
    seen = set()
    for version_hash, e in versions._EPOCHS.items():
        aot = 2 if versions._release_order(e.dart) >= first_merged else 3
        names = KIND_MERGED if aot == 2 else KIND
        seen.add(aot)
        base = e.base_objects or 0
        for strict in (True, False):           # --lenient knows these releases too
            hdr = parse_blob(header(version_hash, aot, base), "isolate", strict=strict)
            assert hdr.kind_name == "kFullAOT", (e.dart, hdr.kind_name)
            for kind in sorted(set(range(4)) - {aot}):
                with pytest.raises(jadart.InputError) as err:
                    parse_blob(header(version_hash, kind, base), "isolate", strict=strict)
                says = (f"isolate: header declares snapshot kind {kind} ({names[kind]}), "
                        f"and a Dart {e.dart} app's AOT snapshot is kind {aot} "
                        f"(kFullAOT)")
                assert str(err.value).startswith(says), (e.dart, str(err.value))
    assert seen == {2, 3}
    # A release nothing has placed numbers its kind by an enum nobody knows, so the
    # range is all it is held to, and --lenient still prints its header.
    hdr = parse_blob(header("0" * 32, 0, 0), "isolate", strict=False)
    assert (hdr.epoch, hdr.kind_name) == (None, "kFull")

    # The same on a real 3.12.2 library, through the commands, for both its headers.
    if not os.path.exists(CLEAN):
        _skip("  SKIP fixture half (no clean fixture)")
    data = open(CLEAN, "rb").read()
    elf = Elf(data)
    path = tmp_path / "libapp.so"
    for which, sym in (("vm", "_kDartVmSnapshotData"),
                       ("isolate", "_kDartIsolateSnapshotData")):
        at = elf.va_to_offset(elf.symbols[sym].value)
        assert struct.unpack_from("<q", data, at + 12)[0] == 3
        for kind, name in ((0, "kFull"), (2, "kFullJIT")):
            out = bytearray(data)
            struct.pack_into("<q", out, at + 12, kind)
            path.write_bytes(bytes(out))
            for argv in (["-j", "info"], ["-j", "info", "--lenient"], ["-j", "verify"]):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    code = cli.main(argv + [str(path)])
                doc = json.loads(buf.getvalue())
                assert code == 2, (which, kind, argv, code)
                assert doc["type"] == "InputError", doc
                assert doc["error"].startswith(
                    f"{which}: header declares snapshot kind {kind} ({name}), and a Dart "
                    f"3.12.2 app's AOT snapshot is kind 3 (kFullAOT)"), doc["error"]


def test_container_finds_assets_and_attributes_the_rest():
    # Only the Flutter asset bundle is extracted, it is the one part jadart leaves more
    # readable than the zip did. Everything else is attributed to the tool that owns it
    # rather than copied, because a worse `unzip` helps nobody.
    from jadart.container import asset_path, group_of, abi_of

    # asset routing is on path segments, so an APK and an IPA need no special-casing
    assert asset_path("assets/flutter_assets/AssetManifest.bin") == "AssetManifest.bin"
    assert asset_path("assets/flutter_assets/assets/cert.cer") == "assets/cert.cer"
    assert asset_path(
        "Payload/Runner.app/Frameworks/App.framework/flutter_assets/x.json") == "x.json"
    assert asset_path("assets/flutter_assets/") is None
    assert asset_path("classes.dex") is None
    assert asset_path("lib/arm64-v8a/libapp.so") is None

    # a crafted member must not climb out of the output directory
    escaped = asset_path("assets/flutter_assets/../../../etc/passwd")
    assert escaped is None or ".." not in escaped, f"traversal survived: {escaped!r}"

    # The three kinds of native code must not collapse into one bucket. The app's own
    # library is the one worth naming a tool for: on BrunnerCTF 2025 "Brod_and_Co." the
    # coupon check lives in an 18 KB libnative.so and nowhere in the Dart, and while it
    # sat in `other` the report said "nothing here" about the file that mattered most.
    for member, group in [("lib/arm64-v8a/libapp.so", "dart snapshot"),
                          ("lib/arm64-v8a/libflutter.so", "flutter engine"),
                          ("Payload/R.app/Frameworks/Flutter.framework/Flutter",
                           "flutter engine"),
                          ("Payload/R.app/Frameworks/App.framework/App", "dart snapshot"),
                          ("lib/arm64-v8a/libnative.so", "native library"),
                          ("lib/x86/libsqlite3_flutter_libs.so", "native library"),
                          ("Payload/R.app/Frameworks/sqlite3.framework/sqlite3",
                           "native library"),
                          ("Payload/R.app/Frameworks/x.dylib", "native library"),
                          ("classes.dex", "java/kotlin"),
                          ("AndroidManifest.xml", "manifest"),
                          ("res/drawable/x.png", "android resources"),
                          ("resources.arsc", "android resources"),
                          ("META-INF/CERT.RSA", "signing"),
                          ("kotlin/kotlin.kotlin_builtins", "other")]:
        assert group_of(member) == group, f"{member} -> {group_of(member)}, want {group}"

    assert abi_of("lib/armeabi-v7a/libapp.so") == "armeabi-v7a"
    assert abi_of("classes.dex") is None


def test_asset_manifest_bin_decodes():
    # Flutter stopped shipping AssetManifest.json after 3.10, so on any current app the
    # StandardMessageCodec blob is the ONLY index of what the app declares as an asset.
    from jadart.container import decode_asset_manifest, ContainerError

    def s(text):
        b = text.encode()
        return bytes([7, len(b)]) + b

    blob = bytes([13, 1]) + s("assets/cert.cer") + bytes([12, 1]) + s("assets/cert.cer")
    assert decode_asset_manifest(blob) == {"assets/cert.cer": ["assets/cert.cer"]}

    for bad in (bytes([13, 1]) + s("k") + bytes([99]), bytes([7, 200]) + b"short"):
        try:
            decode_asset_manifest(bad)
        except ContainerError:
            pass
        else:
            raise AssertionError("a malformed manifest should raise, not return a guess")


def test_notices_packages_and_asset_sniffing():
    # NOTICES.Z is gzip, and inside is every package the build links, a dependency
    # inventory nobody thinks to gunzip.
    from jadart.container import notice_packages, sniff

    text = ("abseil-cpp\nabseil\n\nApache License...\n" + "-" * 80
            + "\nsqlite\n\nPublic domain...\n" + "-" * 80 + "\nzlib\n\nzlib licence\n")
    assert notice_packages(text) == ["abseil-cpp", "abseil", "sqlite", "zlib"]

    for name, head, kind, notable in [
        ("assets/cert.cer", b"-----BEGIN CERTIFICATE-----", "PEM key/certificate", True),
        ("img.png", b"\x89PNG\r\n\x1a\n", "png", False),
        ("api_config.json", b'{"a":1}', "json", True),
        ("f.otf", b"OTTO", "otf font", False),
    ]:
        k, n = sniff(name, head)
        assert k == kind, f"{name}: sniffed {k}, expected {kind}"
        assert n is notable, f"{name}: notable={n}, expected {notable}"


def test_info_says_what_to_run_next_on_an_obfuscated_build(tmp_path, capsys):
    """The Flutter release the reference has to be built with, and the commands. With
    no engine beside the snapshot it is the releases that ship the snapshot's Dart."""
    import json
    import zipfile
    from jadart import cli
    apk = str(tmp_path / "obf.apk")
    with zipfile.ZipFile(apk, "w") as z:
        z.write(OBF, "lib/arm64-v8a/libapp.so")
        z.writestr("lib/arm64-v8a/libflutter.so", _engine(_E_3_44_4))
    assert cli.main(["info", apk]) == 0
    out = capsys.readouterr().out
    assert "[names]\n  this build is obfuscated." in out
    assert "  1. build any app with Flutter 3.44.4:\n" in out
    assert ("       jadart signatures ref/build/app/outputs/flutter-apk/app-release.apk "
            "-o flutter-3.44.4.sig\n") in out
    assert "       jadart symbols APP --sigs flutter-3.44.4.sig --identifiers\n" in out
    assert cli.main(["info", OBF]) == 0
    out = capsys.readouterr().out
    assert "  1. build any app with one of Flutter 3.44.1 to 3.44.9 (no engine" in out
    assert "-o reference.sig\n" in out
    assert cli.main(["info", "-j", OBF]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["obfuscated"] is True and len(doc["next"]) >= 10


def test_the_next_step_names_the_flutter_releases_of_dart_2_13_to_2_18(tmp_path):
    """The engine table began at Flutter 3.7.0, so for a snapshot of Dart 2.13 to 2.18
    no release was named and `info` printed no next step."""
    from jadart import versions
    from jadart.engine import KNOWN, candidates, flutter_release, next_steps
    from jadart.source import open_source
    want = {"2.13": ("2.2.0", "2.2.3"), "2.14": ("2.5.0", "2.5.3"),
            "2.15": ("2.8.0", "2.8.1"), "2.16": ("2.10.0", "2.10.5"), "2.17": ("3.0.0", "3.0.5")}
    seen = set()
    for epoch in versions.known_epochs():
        ends = want.get((epoch.dart or "")[:4])
        if ends is None or "-" in epoch.dart:
            continue
        seen.add(epoch.dart[:4])
        some = candidates(epoch)
        assert (some[0], some[-1]) == ends, epoch.dart
    assert seen == set(want)
    # 2.18 has two hashes: 2.18.0 to 2.18.5 and 2.18.6 on
    both = [candidates(e) for e in versions.known_epochs()
            if (e.dart or "").startswith("2.18.") and "-" not in e.dart]
    assert sorted((c[0], c[-1]) for c in both) == [("3.3.0", "3.3.9"),
                                                   ("3.3.10", "3.3.10")]
    epoch = next(e for e in versions.known_epochs() if (e.dart or "")[:4] == "2.17")
    src = open_source(_apk(tmp_path, None))
    lines = next_steps(src, flutter_release(src, epoch), epoch)
    assert "1. build any app with one of Flutter 3.0.0 to 3.0.5 (no engine" in lines[2]
    # the engine of Flutter 3.0.5, as bin/internal/engine.version has it at the tag
    src = open_source(_apk(tmp_path, _engine("e85ea0e79c6d894c120cda4ee8ee10fe6745e187"),
                           name="old.apk"))
    release = flutter_release(src, epoch)
    assert release["status"] == KNOWN and release["releases"] == ["3.0.5"]
    assert release["dart"] == "2.17.6"
    lines = next_steps(src, release, epoch)
    assert lines[2] == "1. build any app with Flutter 3.0.5:"
    assert "     jadart symbols APP --sigs flutter-3.0.5.sig --identifiers" in lines
    # tier 3 is not built for Dart 2.17, so `export` would only refuse: not printed
    assert "     jadart symbols APP --sigs flutter-3.0.5.sig" in lines
    assert not any("export" in line for line in lines)
    # 2.18 is lifted on arm64 and on no other machine
    old = next(e for e in versions.known_epochs() if e.dart == "2.18.6")
    said = {m: any("jadart export" in line for line in next_steps(
        src, flutter_release(src, old), old, m)) for m in ("arm64", "x64", "arm")}
    assert said == {"arm64": True, "x64": False, "arm": False}, said
    new = next(e for e in versions.known_epochs() if e.dart == "3.12.2")
    assert "     jadart export APP -o out --sigs reference.sig" in next_steps(
        open_source(_apk(tmp_path, None)), flutter_release(open_source(
            _apk(tmp_path, None)), new), new)


def test_info_gives_no_next_step_where_names_were_not_obfuscated(tmp_path, capsys):
    import json
    from jadart import cli
    from jadart.engine import candidates
    for target in (CLEAN, _apk(tmp_path, _engine(_E_3_44_4))):
        assert cli.main(["info", target]) == 0
        assert "[names]" not in capsys.readouterr().out
        assert cli.main(["info", "-j", target]) == 0
        doc = json.loads(capsys.readouterr().out)
        assert doc["obfuscated"] is False and doc["next"] == []
    assert candidates(None) == []


def test_overlapping_tables_cannot_make_a_container_cost_more_than_its_size(tmp_path):
    # A name, a symbol table and a segment's sections are each found by an offset or a
    # count the file gives, and nothing stops them from overlapping (#95). One long name
    # with a symbol at each of its bytes kept 200M characters from a 500 KB ELF, 2,000
    # section headers on one symbol table read it 2,000 times, and a 304 KB Mach-O made
    # 4M sections out of 2,000 load commands. Tables that do not overlap cannot cost
    # more than the file has bytes, so each kind is refused past that, as a
    # ContainerError, and a symbol on a name offset already read is skipped.
    import contextlib
    import io
    import json
    import struct as _s
    from jadart import cli
    from jadart.errors import ContainerError
    from jadart.macho import open_container

    def elf(strtab, syms, tables=1, bits=64, shstr=b"\x00", table_names=None,
            stride=None, also=()):
        # the section names, the symbol names, `tables` symbol tables that all read the
        # one run of entries, `stride` bytes apart, and for each of `also` a string
        # table and a symbol table of its own
        if bits == 64:
            eh, sh, shfmt, ent = 64, 64, "<IIQQQQIIQQ", 24
            pack = lambda n, v: _s.pack("<IBBHQQ", n, 0, 0, 0, v, 4)    # noqa: E731
        else:
            eh, sh, shfmt, ent = 52, 40, "<IIIIIIIIII", 16
            pack = lambda n, v: _s.pack("<IIIBBH", n, v, 4, 0, 0, 0)    # noqa: E731
        gap = b"\x00" * ((stride or ent) - ent)
        blobs, heads = [], []
        at = eh + (2 + tables + 2 * len(also)) * sh

        def put(blob):
            nonlocal at
            blobs.append(blob)
            at += len(blob)
            return at - len(blob)

        heads.append((0, 3, put(shstr), len(shstr), 0, 0))
        heads.append((0, 3, put(strtab), len(strtab), 0, 0))
        run = gap.join(pack(n, v) for n, v in syms)
        where = put(run)
        for i in range(tables):
            heads.append(((table_names or [0] * tables)[i], 2, where,
                          len(syms) * (stride or ent), 1, stride or ent))
        for st, sy in also:
            heads.append((0, 3, put(st), len(st), 0, 0))
            run = b"".join(pack(n, v) for n, v in sy)
            heads.append((0, 11, put(run), len(run), len(heads) - 1, ent))
        h = bytearray(eh)
        h[0:7] = b"\x7fELF" + bytes([2 if bits == 64 else 1, 1, 1])
        if bits == 64:
            _s.pack_into("<Q", h, 0x28, eh)
            _s.pack_into("<HHH", h, 0x3A, sh, len(heads), 0)
        else:
            _s.pack_into("<I", h, 0x20, eh)
            _s.pack_into("<HHH", h, 0x2E, sh, len(heads), 0)
        return (bytes(h) + b"".join(_s.pack(shfmt, nm, ty, 0, 0, off, size, link, 0, 0,
                                            es)
                                    for nm, ty, off, size, link, es in heads)
                + b"".join(blobs))

    def macho(strtab, syms, tables=1, segments=(), also=()):
        # `segments` load commands of 72 bytes each claiming that many sections, which
        # are read out of whatever follows, `tables` LC_SYMTABs on one run of entries,
        # and for each of `also` an LC_SYMTAB with a string table of its own
        cmds = b""
        for nsects in segments:
            c = bytearray(72)
            _s.pack_into("<II", c, 0, 0x19, 72)
            _s.pack_into("<I", c, 64, nsects)
            cmds += bytes(c)
        at = 32 + len(cmds) + 24 * (tables + len(also))
        rest = b""
        for st, sy, times in [(strtab, syms, tables)] + [(st, sy, 1) for st, sy in also]:
            where = at + len(rest)
            cmds += _s.pack("<IIIIII", 2, 24, where + len(st), len(sy), where,
                            len(st)) * times
            rest += st + b"".join(_s.pack("<IBBHQ", n, 0x0E, 1, 0, v) for n, v in sy)
        h = _s.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 6,
                    len(segments) + tables + len(also), len(cmds), 0, 0)
        return h + cmds + rest + b"\x00" * (80 * max(segments, default=0))

    def refused(data, what):
        try:
            c = open_container(data)
        except ContainerError as e:
            assert str(e).startswith(f"{what} overlap: "), e
            # refused at the file's size, by the one read that went past it
            total, size = map(int, re.search(r"came to (\d+) bytes in a (\d+) byte file",
                                             str(e)).groups())
            assert size == len(data) < total <= size + 80 * 200, e
            return
        raise AssertionError(f"{len(data)} byte file read to {len(c.symbols)} symbols, "
                             f"{sum(map(len, c.symbols))} characters of names, "
                             f"{len(c.sections)} sections: {what} not refused")

    long = b"A" * 4000
    names, tables, sections = ("names in the string tables", "symbol tables",
                               "section headers")
    # a symbol at every byte of one name, in either ELF class and in Mach-O
    one_name_each_byte = [(1 + i, 0x1000 + i) for i in range(len(long))]
    refused(elf(b"\x00" + long + b"\x00", one_name_each_byte), names)
    refused(elf(b"\x00" + long + b"\x00", one_name_each_byte, bits=32), names)
    # ahead of them a Mach-O symbol whose name starts past its table, which reads
    # nothing and must not be charged less than nothing to make room
    refused(macho(b"\x00" + long + b"\x00", [(0xFFFF0000, 0x1000)] + one_name_each_byte),
            names)
    # with no NUL in the table no Mach-O name is kept, and each scan still costs
    refused(macho(b"\x00" + long, one_name_each_byte), names)
    # section names are read from offsets too
    refused(elf(b"\x00", [], tables=2000, shstr=b"\x00" + long + b"\x00",
                table_names=[1 + i for i in range(2000)]), names)
    # many headers on one symbol table, in both containers
    short = b"\x00" + b"".join(b"s%d\x00" % i for i in range(500))
    starts = [1 + sum(len(b"s%d" % j) + 1 for j in range(i)) for i in range(500)]
    syms = [(at, 0x1000 + i) for i, at in enumerate(starts)]
    refused(elf(short, syms, tables=200), tables)
    refused(macho(short, syms, tables=200), tables)
    # load commands that claim sections they do not hold
    refused(macho(b"\x00", [], tables=0, segments=[200] * 200), sections)

    # The limit is the file's size: a file whose names come to exactly that is read.
    few = elf(b"\x00" + long + b"\x00", one_name_each_byte[:10])
    spent = open_container(few + bytes(10 ** 5))._budget.spent[names]
    assert open_container(few + bytes(spent - len(few)))._budget.spent[names] == spent
    refused(few + bytes(spent - 1 - len(few)), names)

    # A table that runs past the end of the file says so, where it did not overlap
    # anything; one whose last entry ends where the file does is read, as it always was.
    data = bytearray(elf(short, syms))
    _s.pack_into("<Q", data, 64 + 2 * 64 + 32, 10 ** 6)        # the table's sh_size
    with pytest.raises(ContainerError, match="past the end of the file"):
        open_container(bytes(data))
    data = bytearray(elf(short, syms))          # no whole entry, so nothing read
    _s.pack_into("<QQ", data, 64 + 2 * 64 + 24, 10 ** 9, 8)    # sh_offset, sh_size
    assert open_container(bytes(data)).symbols == {}
    data = elf(short, syms, stride=32)          # the last 8 bytes of padding not there
    c = open_container(data)
    assert len(c.symbols) == 500 and c._budget.spent[tables] == 500 * 24  # bytes read
    data = macho(b"", [], tables=0, segments=[1])[:32 + 72 + 52]
    assert [s.name for s in open_container(data).sections] == [","]
    with pytest.raises(ContainerError, match="past the end of the file"):
        open_container(data[:-1])
    # a Mach-O string table said to run on past the file, with no NUL in it: the scan
    # stops at the end of the file, and so does what it is charged
    at = 32 + 24
    c = open_container(_s.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 6, 1, 24, 0, 0)
                       + _s.pack("<IIIIII", 2, 24, at, 1, at + 16, 10 ** 6)
                       + _s.pack("<IBBHQ", 1, 0x0E, 1, 0, 0x1000) + b"\x00" + b"A" * 100)
    assert c.symbols == {} and c._budget.spent[names] == 100
    # a Mach-O symbol table runs on past the file and is read as far as it goes
    data = bytearray(macho(short, syms))
    _s.pack_into("<I", data, 32 + 12, 0xFFFFFFFF)          # nsyms
    assert len(open_container(bytes(data)).symbols) == 500

    # Every symbol on one offset is one name, read and charged once, and costs nothing
    # after: the lookups for every symbol on it cost its length each, so they are not
    # made. In Mach-O its `_` alias too, and in either one a second copy of the name.
    for build, under in ((elf, b""), (macho, b"_")):
        twice = b"\x00" + under + long + b"\x00" + under + long + b"\x00"
        second = 1 + len(under) + len(long) + 1
        c = open_container(build(twice, [(1, 0x1000)] + [(second, 0x1000)] * 4000))
        assert sorted(map(len, c.symbols)) == [4000, 4001][:1 + len(under)], build
        # each name and its NUL, and in the ELF the empty section name's NUL; and every
        # byte of the entries
        assert c._budget.spent == {names: 2 * (len(under) + 4001) + (build is elf),
                                   tables: 4001 * (24 if build is elf else 16)}, build
    # and a name offset is a file offset: two tables can each have a name at 1
    for build in (elf, macho):
        c = open_container(build(b"\x00foo\x00", [(1, 0x10)],
                                 also=[(b"\x00bar\x00", [(1, 0x20)])]))
        assert {n: s.value for n, s in c.symbols.items()} == {"foo": 0x10, "bar": 0x20}

    # A real build is nowhere near: the fixtures name a few hundred bytes. 4,537 ELF and
    # Mach-O files measured came to at most 0.45 of the file for names, 0.68 for tables.
    for lib in (CLEAN, OBF):
        with open(lib, "rb") as f:
            d = f.read()
        c = open_container(d)
        assert sorted(c.symbols) == ["_kDartIsolateSnapshotData",
                                     "_kDartIsolateSnapshotInstructions",
                                     "_kDartSnapshotBuildId", "_kDartVmSnapshotData",
                                     "_kDartVmSnapshotInstructions"]
        assert [s.name for s in c.sections] == [
            "", ".note.gnu.build-id", ".dynstr", ".dynsym", ".hash", ".rodata",
            ".eh_frame", ".text", ".dynamic", ".bss", ".shstrtab"]
        assert c._budget.spent == {names: 222, tables: 144}

    # The extent of a Mach-O snapshot blob looked its section up again for every
    # boundary symbol, which cost symbols times sections. Now one lookup however
    # many, the blob's own. Its file offset is found through the segments, as the
    # loader maps the file, so the image symbol is an external one here and the
    # segment maps its address.
    many = b"\x00_kDartIsolateSnapshotData\x00"
    syms = [(1, 0x100000)]
    for i in range(300):
        syms.append((len(many), 0x100001 + 299 - i))   # each one nearer, so each counts
        many += b"_kDartX%d\x00" % i
    seg = bytearray(152)                 # one segment, one section at 0x100000
    _s.pack_into("<II", seg, 0, 0x19, 152)
    _s.pack_into("<QQQQ", seg, 24, 0x100000, 0x100000, 64, 0x100)
    _s.pack_into("<I", seg, 64, 1)
    seg[72:74] = b"s\x00"
    _s.pack_into("<QQI", seg, 72 + 32, 0x100000, 0x100000, 64)
    at = 32 + 152 + 24
    m = open_container(
        _s.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 6, 2, 152 + 24, 0, 0) + bytes(seg)
        + _s.pack("<IIIIII", 2, 24, at + len(many), len(syms), at, len(many)) + many
        + b"".join(_s.pack("<IBBHQ", n, 0x0F if n == 1 else 0x0E, 1, 0, v)
                   for n, v in syms))
    looked = []
    find = m._section_of
    m._section_of = lambda va: looked.append(va) or find(va)
    assert m.symbol_bytes("_kDartIsolateSnapshotData") == m.data[64:65]
    assert len(looked) == 1, f"{len(looked)} section lookups for one blob"

    # and through the command line, a typed failure that says what overlapped
    path = tmp_path / "overlap.so"
    path.write_bytes(elf(b"\x00" + long + b"\x00", one_name_each_byte))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert cli.main(["info", str(path), "-j"]) == 2
    doc = json.loads(buf.getvalue())
    assert doc["type"] == "ContainerError" and doc["error"].startswith(names), doc


def test_the_magic_scan_refuses_more_snapshots_than_a_library_holds(
        tmp_path, monkeypatch):
    # A binary with no _kDart*SnapshotData symbols is read by scanning for the snapshot
    # magic, and each hit was parsed out of a copy of the rest of the file: a file of
    # small headers cost hits times its size, 9.7s for 16 MB and four times that for
    # each doubling, and `info` listed every one (#99). A library holds two snapshots at
    # most, the vm and the isolate one.
    import contextlib
    import dataclasses
    import io
    import json
    from jadart import cli
    from jadart import snapshot
    from jadart.elf import Elf, find_magic
    from jadart.macho import MachO64, open_container
    from jadart.stream import ReadStream

    d = open(CLEAN, "rb").read()
    real = parse_libapp(CLEAN)

    # The fixture with its section headers and its program headers gone has no symbols
    # to find the snapshots by (the dynamic table alone would name them), and the scan
    # finds the same two headers they name.
    bare = bytearray(d)
    struct.pack_into("<HHH", bare, 0x3A, 0, 0, 0)
    struct.pack_into("<H", bare, 0x38, 0)                          # e_phnum
    path = tmp_path / "stripped.so"
    path.write_bytes(bare)
    got = parse_libapp(str(path))
    assert list(got) == ["blob0", "blob1"]
    assert dataclasses.replace(got["blob0"], which="vm") == real["vm"]
    assert dataclasses.replace(got["blob1"], which="isolate") == real["isolate"]

    # The fixture's vm header up to its counts, the five counts zero, and a length that
    # is its own size, so a copy of it is a whole snapshot header on its own.
    vm = Elf(d).symbol_bytes("_kDartVmSnapshotData")
    st = ReadStream(vm, 52)
    st.read_cstring()
    hdr = bytearray(vm[:st.pos]) + bytes([0x80] * 5)
    struct.pack_into("<q", hdr, 4, len(hdr))
    hdr = bytes(hdr)

    def elf(body):
        eh = bytearray(64)
        eh[0:4] = b"\x7fELF"; eh[4] = 2; eh[5] = 1; eh[6] = 1
        return bytes(eh) + body             # no section headers, so no symbols

    def macho(body):
        mh = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 6, 0, 0, 0, 0)
        return mh + body                    # no load commands, so no symbols

    calls, asked = [], []
    real_parse = snapshot.parse_blob

    def counted(blob, which, **kw):
        calls.append(which)
        return real_parse(blob, which, **kw)

    monkeypatch.setattr(snapshot, "parse_blob", counted)
    # The scan has to be asked for three, not made to find them all and cut to three:
    # that refused the same files and still took a file of nothing but the magic to
    # 396 MB.
    for cls in (Elf, MachO64):
        def scan(self, limit=None, real=cls.find_snapshot_magic):
            asked.append(limit)
            return real(self, limit)
        monkeypatch.setattr(cls, "find_snapshot_magic", scan)

    magic = struct.pack("<I", 0xDCDCF5F5)
    for build, at in ((elf, 64), (macho, 32)):
        # Two are what a library holds, and read as before.
        path.write_bytes(build(hdr * 2))
        calls.clear(); asked.clear()
        got = parse_libapp(str(path))
        assert list(got) == ["blob0", "blob1"] and calls == ["blob0", "blob1"]
        assert asked == [3]
        for h in got.values():
            assert (h.length, h.version_hash, h.features, h.num_objects) == (
                len(hdr), real["vm"].version_hash, real["vm"].features, 0)
        # and a release nothing has vetted is refused unless asked to be lenient
        unknown = hdr[:20] + b"0" * 32 + hdr[52:]
        path.write_bytes(build(unknown * 2))
        with pytest.raises(UnknownEpoch):
            parse_libapp(str(path))
        assert [h.epoch for h in parse_libapp(str(path), strict=False).values()] == [
            None, None]

        # A third is refused before any is parsed, and the scan stops at it.
        # Nothing but the magic, one every four bytes, is refused at the third as well.
        for body, step in ((hdr * 3, len(hdr)), (hdr * 2000, len(hdr)),
                           (magic * 1000, 4)):
            path.write_bytes(build(body))
            calls.clear(); asked.clear()
            with pytest.raises(jadart.InputError) as e:
                parse_libapp(str(path))
            offs = ", ".join(hex(at + i * step) for i in range(3))
            assert f"magic is at 3 or more file offsets ({offs}). " in str(e.value)
            assert calls == [], f"{len(calls)} headers parsed before refusing"
            assert asked == [3]
            assert open_container(path.read_bytes()).find_snapshot_magic(3) == [
                at + i * step for i in range(3)]

    # The scan itself holds only what it is asked for.
    assert find_magic(magic * 1000, 3) == [0, 4, 8]
    assert find_magic(magic * 1000) == list(range(0, 4000, 4))
    assert find_magic(b"\x00" + magic * 2, 3) == [1, 5]
    assert find_magic(b"", 3) == []
    for build in (elf, macho):
        assert open_container(build(magic * 1000)).find_snapshot_magic(limit=3) == [
            len(build(b"")) + i for i in (0, 4, 8)]

    # and through the command line, a typed failure that says why
    path.write_bytes(elf(hdr * 3))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert cli.main(["info", str(path), "-j"]) == 2
    doc = json.loads(buf.getvalue())
    assert doc["type"] == "InputError" and "A Flutter library holds at most 2 " in (
        doc["error"]), doc


def test_a_features_string_is_read_only_as_long_as_a_real_one_can_be(tmp_path):
    # The features string was read to its NUL however far away that was, kept whole and
    # given to `info -j` whole: a 16.8 MB file of two headers whose features were the real
    # flags and 8 MB of 0xff each printed 100 MB of JSON, every byte a six-character
    # escape (#101). A real one from an AOT build is under 160 bytes; past 4096 it is
    # refused.
    import contextlib
    import io
    import json
    from jadart import cli
    from jadart.elf import Elf
    from jadart.stream import ReadStream

    d = open(CLEAN, "rb").read()
    vm = Elf(d).symbol_bytes("_kDartVmSnapshotData")
    st = ReadStream(vm, 52)
    feat = st.read_cstring().encode()
    assert len(feat) < 200

    def header(features):
        h = bytearray(vm[:52]) + features + b"\x00" + bytes([0x80] * 5)
        struct.pack_into("<q", h, 4, len(h))
        return bytes(h)

    real = parse_blob(vm, "vm")
    # 4096 bytes of features is read, the real flags first so the target still resolves
    longest = feat + b" " + b"x" * (4096 - len(feat) - 1)
    got = parse_blob(header(longest), "vm")
    assert got.features == longest.decode() and got.epoch == real.epoch
    # one more is refused, whether it ends later or never does
    for blob in (header(longest + b"x"), header(feat + b" " + b"\xff" * (1 << 20)),
                 vm[:52] + b"\xff" * (1 << 20)):
        with pytest.raises(jadart.InputError) as e:
            parse_blob(blob, "vm")
        assert str(e.value).startswith("vm: the features string is longer than 4096 ")
    # A header that ends with no NUL is truncated, as before, unless it ran past the bound
    # first: 4096 bytes and the end of the blob is the one, 4097 the other.
    for n, said in ((100, "unterminated C-string"), (4096, "unterminated C-string"),
                    (4097, "is longer than 4096 bytes")):
        short = bytearray(vm[:52]) + b"x" * n
        struct.pack_into("<q", short, 4, len(short))
        with pytest.raises(jadart.JadartError) as e:
            parse_blob(bytes(short), "vm")
        assert said in str(e.value), (n, str(e.value))

    # and through the command line, on a stripped ELF holding two such headers
    def elf(body):
        eh = bytearray(64)
        eh[0:4] = b"\x7fELF"; eh[4] = 2; eh[5] = 1; eh[6] = 1
        return bytes(eh) + body

    path = tmp_path / "long.so"
    for features, rc in ((feat, 0), (feat + b" " + b"\xff" * (1 << 20), 2)):
        path.write_bytes(elf(header(features) * 2))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            assert cli.main(["info", str(path), "-j"]) == rc
        doc = json.loads(buf.getvalue())
        assert len(buf.getvalue()) < 10_000, len(buf.getvalue())
        if rc:
            assert doc["type"] == "InputError" and "4096 bytes" in doc["error"], doc
        else:
            assert doc["snapshots"]["blob0"]["features"] == feat.decode()
    # The fixtures' own read as before.
    assert parse_libapp(CLEAN)["vm"].features == feat.decode()


def test_a_macho_is_read_as_the_loader_maps_it(tmp_path, capsys):
    # A section header's file offset, a local symbol and a symbol table entry that the
    # export trie contradicts are all things dyld does not go by: it copies each
    # segment's file bytes to its address (dyld-1042.1 MachOAnalyzer.cpp:428) and
    # finds a symbol in the export trie (Loader.cpp:2396-2451), or among the external
    # symbols where there is no trie (MachOLoaded.cpp:362-372). jadart went by the
    # first three, so a file could run one snapshot and show an analyst another.
    from jadart import cli
    from jadart.errors import ContainerError, MissingSymbol, NotReadYet
    from jadart.macho import open_container

    real = b"\xf5\xf5\xdc\xdc" + b"REAL" * 60
    decoy = b"\xf5\xf5\xdc\xdc" + b"DECOY" * 48
    data_sym = "_kDartIsolateSnapshotData"
    arm, x64 = 0x0100000C, 0x01000007

    def uleb(n):
        out = b""
        while True:
            b, n = n & 0x7F, n >> 7
            out += bytes([b | (0x80 if n else 0)])
            if not n:
                return out

    def trie(exports):
        # the root, and one edge from it for each name
        kids, body = b"", b""
        root = 2 + sum(len(n) + 2 for n, _v in exports)
        for name, value in exports:
            node = uleb(0) + uleb(value)
            kids += name.encode() + b"\x00" + uleb(root + len(body))
            body += uleb(len(node)) + node + b"\x00"
        return b"\x00" + bytes([len(exports)]) + kids + body

    def macho(syms=((data_sym, 0x0F, 0x5000),), exports=None, const_off=0x5000,
              extra=b"", n_extra=0, text=(0, 0x8000, 0, 0x8000), more=(), cpu=arm,
              sub=0, sym_at=0x8000, raw_trie=None):
        # __TEXT maps the file's first 0x8000 bytes at address 0. The real image is
        # at 0x5000 and a decoy at 0x6000, both inside __const.
        names, table = b"\x00", b""
        for name, n_type, value in syms:
            table += struct.pack("<IBBHQ", len(names), n_type, 1, 0, value)
            names += name.encode() + b"\x00"
        tr = raw_trie or (trie(exports) if exports is not None else b"")
        at_str = sym_at + len(table)

        def segment(name, vm, vmsize, off, size, sections=()):
            c = struct.pack("<II", 0x19, 72 + 80 * len(sections))
            c += name.ljust(16, b"\x00")
            c += struct.pack("<QQQQIIII", vm, vmsize, off, size, 5, 5, len(sections), 0)
            for sname, addr, ssize, soff in sections:
                c += (sname.ljust(16, b"\x00") + name.ljust(16, b"\x00")
                      + struct.pack("<QQI", addr, ssize, soff) + bytes(28))
            return c

        cmds = [segment(b"__TEXT", *text, sections=(
                    (b"__text", 0x4000, 0x1000, 0x4000),
                    (b"__const", 0x5000, 0x2000, const_off)))]
        cmds += [segment(*seg) for seg in more]
        cmds.append(segment(b"__LINKEDIT", 0x8000, 0x1000, 0x8000, 0x1000))
        cmds.append(struct.pack("<IIIIII", 2, 24, sym_at, len(syms), at_str, len(names)))
        if tr:
            cmds.append(struct.pack("<IIII", 0x80000033, 16, at_str + len(names),
                                    len(tr)))
        count = len(cmds) + n_extra
        cmds = b"".join(cmds) + extra
        out = bytearray(0x9000)
        out[:32] = struct.pack("<IIIIIIII", 0xFEEDFACF, cpu, sub, 6, count, len(cmds),
                               0, 0)
        out[32:32 + len(cmds)] = cmds
        out[0x5000:0x5000 + len(real)] = real
        out[0x6000:0x6000 + len(decoy)] = decoy
        blob = table + names + tr
        out[sym_at:sym_at + len(blob)] = blob
        return bytes(out)

    def fat(slices, count=None):
        # `count` under the number of slices leaves the last one past the count
        head = struct.pack(">II", 0xCAFEBABE, len(slices) if count is None else count)
        body, at = b"", 0x4000
        for cpu, sub, data in slices:
            head += struct.pack(">IIIII", cpu, sub, at, len(data), 14)
            body += data
            at += len(data)
        return head.ljust(0x4000, b"\x00") + body

    def read(data):
        c = open_container(data)
        got = c.symbol_bytes(data_sym)
        assert got[:len(real)] == real, got[:16]
        # the offset is one in the file that was given
        at = c.va_to_offset(c.symbols[data_sym].value)
        assert data[at:at + len(real)] == real
        assert c.symbols["kDartIsolateSnapshotData"].value == c.symbols[data_sym].value
        return c

    def refused(data, said, kind=ContainerError):
        with pytest.raises(kind) as e:
            open_container(data).symbol_bytes(data_sym)
        assert said in str(e.value), e.value

    read(macho())
    # Each of these four read the decoy.
    read(macho(const_off=0x6000))
    read(macho(syms=((data_sym, 0x0F, 0x6000),), exports=((data_sym, 0x5000),)))
    read(macho(syms=((data_sym, 0x0E, 0x6000), (data_sym, 0x0F, 0x5000))))
    read(macho(syms=((data_sym, 0x2F, 0x6000), (data_sym, 0x0F, 0x5000))))
    # What leaves the image open is refused, and a symbol nothing exports is no symbol.
    refused(macho(syms=((data_sym, 0x0F, 0x6000), (data_sym, 0x0F, 0x5000))),
            "exports _kDartIsolateSnapshotData twice, at 0x5000 and 0x6000")
    refused(macho(syms=((data_sym, 0x0E, 0x5000),)), "no symbol", MissingSymbol)
    refused(macho(exports=(("_other", 0x5000),)), "no symbol", MissingSymbol)
    refused(macho(raw_trie=b"\x00\x01\x00\x04" * 2), "no symbol", MissingSymbol)
    refused(macho(more=((b"__DECOY", 0x5000, 0x1000, 0x6000, 0x1000),)),
            "VA 0x5000 is in two segments, at file offsets 0x5000 and 0x6000")
    refused(macho(sym_at=0x7000), "a symbol table at file offset 0x7000 is outside "
            "the __LINKEDIT segment")
    refused(macho(text=(0, 0x8000, 0, 0x5800)), "past what its segment or the file "
            "holds")
    # Load commands are held to the loader's rules (MachOFile.cpp:1015-1058).
    refused(macho(extra=struct.pack("<II", 0x1B, 4) * 8, n_extra=8),
            "bad load command size 4")
    refused(macho(n_extra=1 << 30), "load commands, where jadart reads at most")
    refused(macho(n_extra=3), "runs past the end of the load commands")

    # An App Store binary is encrypted, and says so in a load command of its own.
    def crypt(cryptid):
        return macho(extra=struct.pack("<IIIIII", 0x2C, 24, 0x4000, 0x2000, cryptid, 0),
                     n_extra=1)
    read(crypt(0))
    refused(crypt(1), "encrypted with FairPlay")
    path = tmp_path / "App"
    path.write_bytes(crypt(1))
    assert cli.main(["info", str(path)]) == 2
    said = capsys.readouterr().err
    assert "bytes 0x4000 to 0x6000 of the file are ciphertext" in said
    assert "Dump the decrypted binary" in said and "Traceback" not in said

    # A universal file: one slice is read, arm64 before x86_64, found as dyld finds
    # them (MachOFile.cpp:146-215), the slice past the count included.
    intel, hostile = macho(cpu=x64, sub=3), macho(const_off=0x6000)
    c = read(fat([(x64, 3, intel), (arm, 0, macho())]))
    assert (c.cputype, c.slice) == (arm, "arm64, the slice at file offset 0xd000 of a "
                                         "universal Mach-O")
    assert read(fat([(x64, 3, intel)])).cputype == x64
    assert read(fat([(x64, 3, intel), (arm, 0, macho())], count=1)).cputype == arm
    assert read(fat([(x64, 3, intel)])).find_snapshot_magic() == [0x9000, 0xa000]
    refused(fat([(arm, 0, macho()), (arm, 0, hostile)]), "has 2 arm64 slices")
    refused(fat([(arm, 0, macho()), (arm, 0, hostile)], count=1), "2 arm64 slices")
    refused(fat([(arm, 0x80000002, macho(sub=0x80000002))]), "arm64e", NotReadYet)
    refused(fat([(arm, 0, macho())])[:-0x1000], "no arm64 or x86_64 slice that can")
    refused(fat([(x64, 3, macho())]), "no arm64 or x86_64 slice that can be read")
    refused(b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + bytes(200), "runs past the end")


def test_assets_are_written_one_to_a_file_and_failures_name_the_right_side(tmp_path):
    # An archive's assets went where their names said: two that differ only in case were
    # one file on macOS and Windows, so one was lost and the other's name labelled its
    # contents, and a file where another needed a directory refused the whole archive
    # after the sources were written. A failure writing the output blamed the archive
    # (#104). Assets take the library rule now (#96), and each side owns its failures.
    import gzip
    import warnings
    import zipfile
    from jadart import container

    fa = "assets/flutter_assets/"
    members = [("Logo.txt", b"upper"), ("logo.txt", b"lower"),
               ("zz", b"file"), ("zz/inner", b"inner"),
               ("NOTICES.Z", gzip.compress(b"pkg\n\nMIT\n")),
               ("dependencies.txt", b"mine"), ("n" * 300 + ".txt", b"long"),
               ("con.txt", b"device"), ("dup.txt", b"first"), ("dup.txt", b"second"),
               ("Icon.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 8), ("icon.png", b"{}")]
    apk = tmp_path / "app.apk"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")              # the duplicate name, on purpose
        with zipfile.ZipFile(apk, "w") as z:
            for name, data in members:
                z.writestr(fa + name, data)
            z.writestr("lib/arm64-v8a/libapp.so", b"\x7fELF")

    out = tmp_path / "out"
    stats = container.unpack(str(apk), str(out))
    moved = {("logo.txt", "logo~2.txt"), ("zz", "zz~2"),
             ("dependencies.txt", "dependencies~2.txt"), ("con.txt", "_con.txt"),
             ("dup.txt", "dup~2.txt"), ("n" * 300 + ".txt", "n" * 119),
             ("icon.png", "icon~2.png")}
    assert {tuple(p) for p in stats["renamed"]} == moved, stats["renamed"]
    assert stats["assets"] == len(members)
    # every member is on disk under the name it was given, with its own bytes
    got = {"Logo.txt": b"upper", "logo~2.txt": b"lower", "zz~2": b"file",
           "zz/inner": b"inner", "dependencies~2.txt": b"mine", "n" * 119: b"long",
           "_con.txt": b"device", "dup.txt": b"first", "dup~2.txt": b"second"}
    for path, data in got.items():
        assert (out / "assets" / path).read_bytes() == data, path
    # and jadart's own files beside them keep their names
    assert (out / "assets" / "dependencies.txt").read_text().startswith("# ")
    inv = (out / "assets.txt").read_text()
    assert "7 written under another name" in inv and "  logo.txt -> logo~2.txt" in inv
    assert "logo~2.txt" in inv.split("\n\n")[1]
    # what each is, read from its own bytes, under the name it was written to
    rows = [ln[2:].split() for ln in inv.split("\n\n")[1].splitlines()]
    kinds = {r[0]: " ".join(r[2:]) for r in rows}
    assert (kinds["Icon.png"], kinds["icon~2.png"]) == ("png", "json"), kinds

    # The output's failures are the output's: InputError naming the directory.
    blocked = tmp_path / "blocked"
    blocked.mkdir()
    (blocked / "assets").write_text("x")
    with pytest.raises(jadart.InputError) as e:
        container.unpack(str(apk), str(blocked))
    assert str(e.value).startswith(f"{blocked}: cannot write the export there")
    if os.geteuid() != 0:
        ro = tmp_path / "ro"
        (ro / "assets").mkdir(parents=True)
        (ro / "assets").chmod(0o555)
        try:
            with pytest.raises(jadart.InputError) as e:
                container.unpack(str(apk), str(ro))
        finally:
            (ro / "assets").chmod(0o755)
        assert "Permission denied" in str(e.value)
    # and the archive's are the archive's: a member whose bytes fail their CRC
    with zipfile.ZipFile(apk) as z:
        info = next(i for i in z.infolist() if i.filename == fa + "Logo.txt")
    raw = bytearray(apk.read_bytes())
    raw[info.header_offset + 30 + len(info.filename.encode()) + len(info.extra)] ^= 0xFF
    bad = tmp_path / "bad.apk"
    bad.write_bytes(bytes(raw))
    with pytest.raises(jadart.ContainerError) as e:
        container.unpack(str(bad), str(tmp_path / "out2"))
    assert "Bad CRC-32" in str(e.value) and str(e.value).startswith(f"{bad}: ")
    # and a read of it that fails part way, though the copy is writing at the time
    import errno
    real_read = zipfile.ZipExtFile.read

    def failing(self, n=-1):
        raise OSError(errno.EIO, "Input/output error")

    zipfile.ZipExtFile.read = failing
    try:
        with pytest.raises(jadart.ContainerError) as e:
            container.unpack(str(apk), str(tmp_path / "out4"))
    finally:
        zipfile.ZipExtFile.read = real_read
    assert "Input/output error" in str(e.value)

    # Many copies of one name: each its own file, the numbering counting on rather than
    # trying every number again for each copy, which took 41s for 32,000 of them.
    import importlib
    ex = importlib.import_module("jadart.export")

    def archive(path, names):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with zipfile.ZipFile(path, "w") as z:
                for name, data in names:
                    z.writestr(fa + name, data)
        return str(path)

    folds = []
    real_fold = ex._fold
    ex._fold = lambda r: folds.append(r) or real_fold(r)
    try:
        stats = container.unpack(archive(tmp_path / "dups.apk",
                                         [("a.txt", b"%d" % i) for i in range(2000)]),
                                 str(tmp_path / "dups"))
    finally:
        ex._fold = real_fold
    assert len(folds) < 8 * 2000, f"{len(folds)} folds for 2000 copies"
    assert sorted(os.listdir(tmp_path / "dups" / "assets")) == sorted(
        ["a.txt"] + [f"a~{n}.txt" for n in range(2, 2001)])
    assert (tmp_path / "dups" / "assets" / "a~2000.txt").read_bytes() == b"1999"

    # jadart's own files come from the members named exactly as Flutter names them, so a
    # case variant is an asset like any other, on every platform; and where an asset
    # needs one of jadart's names as a directory, jadart does without that file.
    notices = gzip.compress(b"pkg\n\nMIT\n")
    manifest = b"\x0d\x02\x07\x01a\x00\x07\x01b\x00"     # {"a": null, "b": null}
    for name, extra, keeps in (
            ("cased", [("notices.z", notices), ("NOTICES", b"mine-notices"),
                       ("dependencies.txt", b"mine-deps")],
             {"NOTICES": b"mine-notices", "dependencies.txt": b"mine-deps"}),
            ("dir", [("NOTICES.Z", notices), ("NOTICES/readme", b"a dir")],
             {"NOTICES/readme": b"a dir"}),
            # the NOTICES.Z that is read is the one written under that name, the first
            ("twice", [("NOTICES.Z", notices), ("NOTICES.Z", gzip.compress(b"other\n"))],
             {"NOTICES": b"pkg\n\nMIT\n"}),
            ("binary", [("AssetManifest.bin", manifest),
                        ("AssetManifest.bin/readme", b"a dir"),
                        ("AssetManifest.decoded.json/x", b"a dir")],
             {"AssetManifest~2.bin": manifest, "AssetManifest.bin/readme": b"a dir",
              "AssetManifest.decoded.json/x": b"a dir"})):
        out = tmp_path / name
        got = container.unpack(archive(tmp_path / f"{name}.apk", extra), str(out))
        for path, data in keeps.items():
            assert (out / "assets" / path).read_bytes() == data, (name, path)
        if name == "binary":
            # read from where it was written, and counted though its decoded copy is not
            assert got["declared_assets"] == 2, got

    # Every member is checked before any is written.
    with zipfile.ZipFile(apk) as z:
        sizes = [i.file_size for i in z.infolist()]
    old = container.MAX_MEMBER
    container.MAX_MEMBER = max(sizes) - 1
    try:
        with pytest.raises(jadart.ContainerError):
            container.unpack(str(apk), str(tmp_path / "out3"))
    finally:
        container.MAX_MEMBER = old
    assert not (tmp_path / "out3" / "assets").exists()


# The two symbol layouts a library names its snapshot with (#253).

#: A hash no release reproduces, for a header that has to be refused for its epoch.
_NO_SUCH_EPOCH = b"0" * 28 + b"0253"


def test_a_merged_layout_library_is_refused_for_its_epoch_by_every_command(tmp_path):
    # Dart 3.13 writes one snapshot, exported as _kDartSnapshotData and
    # _kDartSnapshotText. `info` found it by its magic and named the unknown epoch, and
    # every other command asked for _kDartIsolateSnapshotData by name and refused with
    # "the snapshot is in libapp.so, not here" about the libapp.so (#253). The reason a
    # file cannot be read is one thing, whichever command is asked.
    import contextlib
    import io
    import json
    from jadart import cli
    from jadart.disasm import load_instructions
    from jadart.program import recover_program
    from jadart.snapshot import walk_isolate
    from jadart.stream import ReadStream
    from jadart.verify import verify_file

    path = tmp_path / "libapp.so"
    path.write_bytes(_merged_layout(open(CLEAN, "rb").read(), _NO_SUCH_EPOCH))
    out = tmp_path / "out"

    for door in (parse_libapp, recover_program, load_instructions, walk_isolate,
                 verify_file, jadart.program, jadart.verify, jadart.strings):
        with pytest.raises(UnknownEpoch):
            door(str(path))

    said = {}
    for argv in (["info"], ["verify"], ["classes"], ["libraries"], ["functions"],
                 ["strings"], ["symbols"], ["selectors"], ["constants"], ["ffi"],
                 ["decompile", "BenchAccount"], ["lift", "benchWithdraw"],
                 ["disasm", "benchWithdraw"], ["hook", "benchWithdraw"],
                 ["xrefs", "benchWithdraw"], ["export", "-o", str(out)]):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["-j", argv[0], str(path), *argv[1:]])
        doc = json.loads(buf.getvalue())
        assert (rc, doc["type"], doc["exit"]) == (2, "UnknownEpoch", 2), (argv, doc)
        said[argv[0]] = doc["error"]
    assert len(set(said.values())) == 1, said
    assert _NO_SUCH_EPOCH.decode() in said["info"] and "not here" not in said["info"]
    assert not out.exists(), "export wrote something for a file it refused"

    # The same on the Mach-O side, where the pair is spelled the same way.
    d = open(CLEAN, "rb").read()
    blob = jadart.elf.Elf(d).symbol_bytes("_kDartIsolateSnapshotData")
    st = ReadStream(blob, 52)
    st.read_cstring()
    header = bytearray(blob[:st.pos]) + bytes([0x80] * 5)
    struct.pack_into("<q", header, 4, len(header))
    header[20:52] = _NO_SUCH_EPOCH
    dylib = tmp_path / "App"
    dylib.write_bytes(_merged_macho(bytes(header)))
    for door in (parse_libapp, recover_program, load_instructions):
        with pytest.raises(UnknownEpoch):
            door(str(dylib))
    from jadart.snapshot import parse_libapp_with_anchor
    heads, anchor = parse_libapp_with_anchor(str(dylib), strict=False)
    assert list(heads) == ["isolate"] and heads["isolate"].epoch is None
    assert (anchor["symbol"], anchor["container"], anchor["size"]) == (
        "_kDartSnapshotText", "macho", 16)


def test_an_elf_is_read_by_its_segments_and_its_dynamic_table(tmp_path):
    # Once a library is mapped, the loader finds everything through the PT_LOAD
    # segments and the table PT_DYNAMIC names (bionic, linker/linker_phdr.cpp:1141 and
    # linker/linker.cpp:2865 at android-14.0.0_r1). jadart followed the section
    # headers, so a file could run one program and show another: with the .rodata
    # header moved to a copy of the data in which one name was changed, verify passed
    # 11 of 11 and `classes` printed the changed name. bionic checks that there are
    # section headers and that the SHT_DYNAMIC one agrees with PT_DYNAMIC
    # (linker_phdr.cpp:365, :392), and neither check looks at .rodata or .dynsym.
    from jadart.elf import Elf
    from jadart.errors import ContainerError
    from jadart.macho import open_container
    from jadart.program import recover_program
    from jadart.verify import verify_file

    d = open(CLEAN, "rb").read()
    path = tmp_path / "libapp.so"
    shoff, = struct.unpack_from("<Q", d, 0x28)
    names = [s.name for s in Elf(d).sections]
    rodata, dynsym, spare = (shoff + 64 * names.index(n)
                             for n in (".rodata", ".dynsym", ".eh_frame"))
    _n, _t, _f, ro_addr, ro_off, ro_size = struct.unpack_from("<IIQQQQ", d, rodata)
    decoy = bytearray(d[ro_off:ro_off + ro_size])
    at = decoy.index(b"benchWithdraw")
    decoy[at:at + 13] = b"DECOYDECOYDEC"

    def methods(data):
        path.write_bytes(data)
        prog = recover_program(str(path))
        return {m.name for k in prog.classes if k.name == "BenchAccount"
                for m in k.members}

    assert methods(d) == {"benchWithdraw"}

    # a section header that puts the data image somewhere else
    moved = bytearray(d) + bytes(-len(d) % 64)
    struct.pack_into("<Q", moved, rodata + 24, len(moved))
    moved += decoy
    assert methods(bytes(moved)) == {"benchWithdraw"}

    # a .dynsym section header on another symbol table, whose data symbols are in a
    # section of the decoy; DT_SYMTAB still names the real one
    other = bytearray(d) + bytes(-len(d) % 64)
    at_decoy = len(other)
    other += decoy
    _n, _t, _f, _a, sym_off, sym_size = struct.unpack_from("<IIQQQQ", d, dynsym)
    table = bytearray(d[sym_off:sym_off + sym_size])
    for i in range(1, sym_size // 24):
        name, info, vis, _ndx, value, size = struct.unpack_from("<IBBHQQ", table, 24 * i)
        if ro_addr <= value < ro_addr + ro_size:
            struct.pack_into("<IBBHQQ", table, 24 * i, name, info, vis,
                             names.index(".eh_frame"), 0x400000 + value, size)
    struct.pack_into("<IIQQQQ", other, spare, 0, 1, 2, 0x400000 + ro_addr, at_decoy,
                     ro_size)
    struct.pack_into("<Q", other, dynsym + 24, len(other))
    other += table
    assert methods(bytes(other)) == {"benchWithdraw"}
    assert Elf(bytes(other)).symbols["_kDartIsolateSnapshotData"].value == \
        Elf(d).symbols["_kDartIsolateSnapshotData"].value

    # No section headers at all. bionic does not load such a file
    # (linker_phdr.cpp:365), but a dump of a loaded library looks like this and other
    # loaders take it. Everything is still read, and the gates pass.
    bare = bytearray(d)
    struct.pack_into("<Q", bare, 0x28, 0)
    struct.pack_into("<HHH", bare, 0x3A, 0, 0, 0)
    assert methods(bytes(bare)) == {"benchWithdraw"}
    assert Elf(bytes(bare)).sections == []
    assert list(parse_libapp(str(path))) == ["vm", "isolate"]
    assert verify_file(str(path)).supported

    # Refused, not guessed: an address two segments map from different places, a
    # symbol that runs out of its segment, and a dynamic table with no symbol table
    # or no hash table (the loader could look nothing up in either).
    str_off = struct.unpack_from("<Q", d, shoff + 64 * names.index(".dynstr") + 24)[0]

    def refused(data, said):
        with pytest.raises(ContainerError) as e:
            c = open_container(bytes(data))
            c.symbol_bytes("_kDartIsolateSnapshotData")
        assert said in str(e.value), e.value

    loads = [64 + 56 * i for i in range(7)
             if struct.unpack_from("<I", d, 64 + 56 * i)[0] == 1]
    twice = bytearray(d)
    # the text segment made a second mapping of the data segment's addresses
    struct.pack_into("<QQ", twice, loads[1] + 8, 0x120000, 0)
    refused(twice, "is in two loadable segments")
    short = bytearray(d)
    struct.pack_into("<QQ", short, loads[0] + 32, 0x8000, 0x8000)     # filesz, memsz
    refused(short, "bytes of the file from there")
    dyn_at = shoff + 64 * names.index(".dynamic")
    _n, _t, _f, _a, dyn_off, dyn_size = struct.unpack_from("<IIQQQQ", d, dyn_at)
    for tag, said in ((6, "names no symbol table"), (4, "neither DT_HASH nor")):
        cut = bytearray(d)
        for e in range(dyn_off, dyn_off + dyn_size, 16):
            if struct.unpack_from("<q", d, e)[0] == tag:
                struct.pack_into("<q", cut, e, 0x6FFFFFFF)            # a tag nobody reads
        refused(cut, said)

    # Where the file leaves open which table or which symbol the loader would use,
    # it is refused. PT_DYNAMIC's file offset is what bionic reads before mapping
    # and its address what it reads after (linker_phdr.cpp:409 and :1147), so the
    # two must be one place:
    heads = [64 + 56 * i for i in range(7)]
    (pt_dynamic,) = [h for h in heads if struct.unpack_from("<I", d, h)[0] == 2]
    moved = bytearray(d) + bytes(-len(d) % 16)
    struct.pack_into("<Q", moved, pt_dynamic + 8, len(moved))            # p_offset
    moved += d[dyn_off:dyn_off + dyn_size]
    refused(moved, "names two dynamic tables")
    # a second PT_DYNAMIC somewhere else (bionic uses the first in one place and the
    # last in another, linker_phdr.cpp:1147 and :409)
    (pt_note,) = [h for h in heads if struct.unpack_from("<I", d, h)[0] == 4]
    second = bytearray(d)
    second[pt_note:pt_note + 56] = d[pt_dynamic:pt_dynamic + 56]
    assert methods(bytes(second)) == {"benchWithdraw"}                  # the same one
    struct.pack_into("<Q", second, pt_note + 16, 0x1000)                 # p_vaddr
    refused(second, "two PT_DYNAMIC program headers")
    # a tag given twice: prelink_image keeps the last value (linker.cpp:2865-2916)
    entries = {struct.unpack_from("<q", d, e)[0]: e
               for e in range(dyn_off, dyn_off + dyn_size, 16)}
    assert {4, 5, 6, 10, 11} <= set(entries)
    again = bytearray(d)
    again[entries[11]:entries[11] + 16] = d[entries[6]:entries[6] + 16]  # DT_SYMTAB
    assert methods(bytes(again)) == {"benchWithdraw"}                   # the same value
    struct.pack_into("<Q", again, entries[11] + 8, 0x400000)
    refused(again, "gives DT_SYMTAB twice")
    # An image symbol defined twice. A lookup takes the first its hash chain reaches
    # (linker_soinfo.cpp:385-407), which is not the first in the table.
    by_name = {}
    for i in range(1, sym_size // 24):
        name, = struct.unpack_from("<I", d, sym_off + 24 * i)
        end = d.index(b"\x00", str_off + name)
        by_name[d[str_off + name:end].decode()] = sym_off + 24 * i
    spare, data = by_name["_kDartSnapshotBuildId"], by_name["_kDartIsolateSnapshotData"]
    twice = bytearray(d)
    twice[spare:spare + 4] = d[data:data + 4]                # the same name offset
    refused(twice, "defines _kDartIsolateSnapshotData twice")
    twice[spare:spare + 24] = d[data:data + 24]              # and the same place: one
    assert methods(bytes(twice)) == {"benchWithdraw"}
    local = bytearray(d)
    local[spare:spare + 4] = d[data:data + 4]
    local[spare + 4] &= 0x0F                                 # STB_LOCAL: not dlsym's
    assert methods(bytes(local)) == {"benchWithdraw"}
    # the same name spelled a second time in the string table
    spelled = bytearray(d)
    at = d.index(b"_kDartSnapshotBuildId\x00")
    spelled[at:at + 22] = b"_kDartVmSnapshotData\x00\x00"
    refused(spelled, "defines _kDartVmSnapshotData twice")

    # A file with no program header is not one a loader takes, and is read by its
    # sections as before (the hand-written libraries of this suite are such files).
    blob = _dart_3_13_snapshot()[0]
    assert open_container(_merged_elf(blob)).symbol_bytes("_kDartSnapshotData") == blob


def test_a_library_with_no_snapshot_symbol_is_told_what_is_true(tmp_path):
    # "If this is a Flutter app, the snapshot is in libapp.so, not here" was said to
    # every file the isolate symbol was missing from, and for two of these three it
    # was false: a stripped libapp.so IS the file, and so is one that names its
    # snapshot both ways.
    import contextlib
    import io
    import json
    from jadart import cli
    from jadart.disasm import load_instructions
    from jadart.errors import ContainerError, MissingSymbol
    from jadart.program import recover_program
    from jadart.snapshot import walk_isolate

    d = open(CLEAN, "rb").read()
    path = tmp_path / "libapp.so"

    def refused(kind, *doors):
        errors = []
        for door in doors or (recover_program, load_instructions, walk_isolate):
            with pytest.raises(kind) as e:
                door(str(path))
            errors.append(str(e.value))
        assert len(set(errors)) == 1, errors
        return errors[0]

    # Its section headers and its dynamic table gone, the fixture has no symbols and
    # still holds the snapshot: the header is readable from the magic, the images are
    # not locatable. (The section headers alone are not needed: see
    # test_an_elf_is_read_by_its_segments_and_its_dynamic_table.)
    bare = bytearray(d)
    struct.pack_into("<HHH", bare, 0x3A, 0, 0, 0)
    dynamic = [64 + 56 * i for i in range(7)
               if struct.unpack_from("<I", d, 64 + 56 * i)[0] == 2]
    assert len(dynamic) == 1
    struct.pack_into("<I", bare, dynamic[0], 0)                    # PT_NULL
    path.write_bytes(bare)
    assert list(parse_libapp(str(path))) == ["blob0", "blob1"]
    said = refused(MissingSymbol)
    assert "a Dart snapshot starts at file offset 0x340" in said, said
    assert "not here" not in said and "_kDartSnapshotData" in said

    # A library with no snapshot at all is the one case the old hint was right about.
    path.write_bytes(_minimal_elf64())
    said = refused(MissingSymbol)
    assert "no Dart snapshot here" in said and "libapp.so" in said, said

    # Both layouts at once: the vm symbol kept, the isolate pair renamed. No engine
    # loads the two families together, so which snapshot is the program is not in the
    # file, and `info` refuses it as well.
    both = bytearray(_merged_layout(d))
    at = both.index(b"_kGoneVmSnapshotData\x00")
    both[at:at + 21] = b"_kDartVmSnapshotData\x00"
    path.write_bytes(both)
    said = refused(ContainerError, recover_program, load_instructions, walk_isolate,
                   parse_libapp)
    assert "exports both snapshot layouts" in said, said
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert cli.main(["-j", "info", str(path)]) == 2
    assert json.loads(buf.getvalue())["type"] == "ContainerError"


def test_a_data_symbol_that_ends_before_its_instructions_table_is_refused(
        tmp_path, clean_loaded):
    """The InstructionsTable is read out of the data symbol's bytes, at offsets the
    snapshot header gives, and nothing bounded the one by the other. The clean fixture
    with _kDartIsolateSnapshotData's st_size cut from 1,142,672 to 938,140, the
    header's own Snapshot::length(), still parses its header, and `verify` and
    `functions` exited 3 with a struct.error from parse_instructions_table (#256). Each
    cut is a typed failure now that names the symbol."""
    import contextlib
    import io
    import json
    from jadart import cli
    from jadart.disasm import load_instructions
    from jadart.elf import Elf
    from jadart.stream import TruncatedSnapshot

    d = open(CLEAN, "rb").read()
    sym = Elf(d).symbols["_kDartIsolateSnapshotData"]
    # st_value then st_size, side by side in the symbol's .dynsym entry
    record = struct.pack("<QQ", sym.value, sym.size)
    assert d.count(record) == 1
    at = d.index(record) + 8

    def cut(size):
        out = bytearray(d)
        struct.pack_into("<Q", out, at, size)
        path = tmp_path / f"cut-{size}.so"
        path.write_bytes(out)
        return str(path)

    def refused(path, said):
        with pytest.raises(TruncatedSnapshot) as e:
            load_instructions(path)
        assert str(e.value) == said
        for cmd in ("verify", "functions"):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["-j", cmd, path])
            doc = json.loads(buf.getvalue())
            assert (rc, doc["type"], doc["error"]) == (2, "TruncatedSnapshot", said), (
                cmd, doc)

    # The data image starts at 938,176, the table object at 938,240 and its 8,194
    # entries end at 1,003,824. Cut before the four-word preamble, after it and before
    # the last entry, and a byte short of the end.
    name = "_kDartIsolateSnapshotData: the symbol is"
    assert sym.size == 1142672
    refused(cut(938140), f"{name} 938140 bytes, and its snapshot header puts the "
                         f"InstructionsTable at 938240..938272, past the symbol's end.")
    for size in (938300, 1003823):
        refused(cut(size), f"{name} {size} bytes, and the InstructionsTable at 938240 "
                           f"declares 8194 entries, which end at 1003824, past the "
                           f"symbol's end.")
    # `info` reads only the header, which is all there.
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert cli.main(["-j", "info", cut(938140)]) == 0
    # A symbol that ends where the table does holds all of it.
    image, _fr, _hdr = load_instructions(cut(1003824))
    assert (image.pcs, image.first_code) == (clean_loaded[0].pcs,
                                            clean_loaded[0].first_code)

    # A Dart 3.13 library names its data symbol _kDartSnapshotData, and the one this
    # writes has no data image behind the stream, so its table starts past the end.
    blob, _stream, _counts = _dart_3_13_snapshot()
    path = tmp_path / "libapp.so"
    path.write_bytes(_merged_elf(blob))
    start = (len(blob) + 63) & ~63
    refused(str(path), f"_kDartSnapshotData: the symbol is {len(blob)} bytes, and its "
                       f"snapshot header puts the InstructionsTable at "
                       f"{start}..{start + 32}, past the symbol's end.")


def test_a_code_symbol_that_ends_before_its_image_is_refused(tmp_path, clean_loaded):
    """The instructions image says how long it is in its first word (ImageSize), and the
    symbol that holds it is sized by the container. The clean fixture with
    _kDartIsolateSnapshotInstructions' st_size cut to 0 exited 0 from every command:
    `verify` said "Grammar consistent" on Tier A 9/9, `functions` listed 8,193 ranges
    with no bytes behind them, `lift` printed nothing and `decompile` said "no code"
    (#267). Each cut is a typed failure now that names the symbol."""
    import contextlib
    import io
    import json
    from jadart import cli
    from jadart.disasm import load_instructions
    from jadart.elf import Elf
    from jadart.stream import TruncatedSnapshot

    d = open(CLEAN, "rb").read()
    elf = Elf(d)
    sym = elf.symbols["_kDartIsolateSnapshotInstructions"]
    record = struct.pack("<QQ", sym.value, sym.size)
    assert d.count(record) == 1 and sym.size == 1833776
    at = d.index(record) + 8
    word = elf.va_to_offset(sym.value)
    assert struct.unpack_from("<Q", d, word)[0] == sym.size   # ImageSize, as written

    def craft(size=None, image_size=None):
        out = bytearray(d)
        if size is not None:
            struct.pack_into("<Q", out, at, size)
        if image_size is not None:
            struct.pack_into("<Q", out, word, image_size)
        path = tmp_path / f"cut-{size}-{image_size}.so"
        path.write_bytes(out)
        return str(path)

    name = "_kDartIsolateSnapshotInstructions: the symbol is"

    def refused(path, said):
        with pytest.raises(TruncatedSnapshot) as e:
            load_instructions(path)
        assert str(e.value) == said
        for argv in (["verify", path], ["functions", path],
                     ["lift", path, "benchWithdraw"]):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["-j"] + argv)
            doc = json.loads(buf.getvalue())
            assert (rc, doc["type"], doc["error"]) == (2, "TruncatedSnapshot", said), (
                argv, doc)

    for size in (0, 4):
        refused(craft(size), f"{name} {size} bytes, too short to hold the "
                             f"instructions image's own header.")
    # Past the last range's start too: the table cannot say where the last function
    # ends, the image can.
    for size in (1000000, 1833376 + 4, 1833775):
        refused(craft(size), f"{name} {size} bytes, and the instructions image it "
                             f"holds says it is 1833776.")
    # An image that says it ends before the code the table places in it.
    refused(craft(image_size=1000000),
            "_kDartIsolateSnapshotInstructions: the InstructionsTable places code at "
            "offset 1833376, and the instructions image ends at 1000000.")
    # `info` reads only the data symbol's header.
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert cli.main(["-j", "info", craft(0)]) == 0
    # The whole symbol is the image, and loads as it did.
    image, _fr, _hdr = load_instructions(craft(1833776))
    assert (image.pcs, len(image.text)) == (clean_loaded[0].pcs, 1833776)


def test_a_count_the_stream_cannot_pay_for_is_refused_before_any_loop():
    """A cluster of instances with no field reads nothing for each object, in the alloc
    pass or in the fill, so its count cost time and no bytes: about 215 bytes that
    declare 16,000,000 of them took 0.43 s to walk, and the count is a varint the file
    chooses (#451). The walk now holds what the header counts to the bytes left, before
    it reads a cluster. Not timed: on the tree before this the first refusal below is a
    walk that returns, and the counts after it are ones no loop comes back from."""
    from jadart.clusters import AllocError, walk_alloc
    from jadart.fillwalk import walk_fill
    from jadart.macho import open_container
    from jadart.snapshot import parse_blob
    from jadart.stream import ReadStream

    def uv(v):                         # WriteUnsigned: 7 bits a byte, the last one +128
        out = bytearray()
        while v > 127:
            out.append(v & 127)
            v >>= 7
        return bytes(out + bytes([v + 128]))

    def sv(v):                         # Write<int32_t>: the last byte +192
        out = bytearray()
        while v > 63:
            out.append(v & 127)
            v >>= 7
        return bytes(out + bytes([v + 192]))

    iso = open_container(open(CLEAN, "rb").read()).symbol_bytes(
        "_kDartIsolateSnapshotData")
    real = parse_blob(iso, "isolate")
    st = ReadStream(iso, 52)
    st.read_cstring()
    head, base = iso[:st.pos], real.num_base_objects
    cid = real.epoch.num_predefined_cids          # the first class a program declares

    def stream(n):
        b = bytearray(head) + uv(base) + uv(base + n) + uv(1) + uv(0) + uv(0)
        at = len(b)
        b += sv(cid << 12) + uv(n) + sv(0) + sv(0)    # one cluster: n, no field, size 0
        b += uv(0) + b"\x81"                          # its fill, one bitmap, and a root
        struct.pack_into("<q", b, 4, len(b) - 4)
        return bytes(b), at

    def walk(n):
        b, at = stream(n)
        h = parse_blob(b, "isolate")
        st = ReadStream(b, at)
        try:
            clusters = walk_alloc(st, h.num_base_objects, h.num_objects, h.num_clusters,
                                  epoch=h.epoch, arch=h.arch)
        except AllocError:
            assert st.pos == at, "refused before a byte of the first cluster was read"
            raise
        walk_fill(st, clusters, h.epoch, arch=h.arch)
        return clusters, len(b) - at

    # As many objects as bytes is the most that is walked, and one more is refused.
    most = next(n for n in range(1, 64) if len(stream(n)[0]) - stream(n)[1] == n)
    clusters, left = walk(most)
    assert [(cl.name, cl.count, cl.next_field_offset) for cl in clusters] == [
        ("cid%d" % cid, most, 0)] and left == most, (clusters, left)
    for n in (most + 1, 1 << 20, 16_000_000, 1 << 40, 1 << 62):
        with pytest.raises(AllocError, match="bytes are left to describe"):
            walk(n)
    assert len(stream(16_000_000)[0]) < 256


def _read_base(blob, hdr):
    """`read_base_objects` for the isolate header `hdr` beside the vm snapshot `blob`."""
    from types import SimpleNamespace
    from jadart.baseobjects import read_base_objects
    return read_base_objects(SimpleNamespace(symbol_bytes=lambda _name: bytes(blob)), hdr)


def test_a_base_ref_reads_what_the_vm_snapshot_states():
    """An isolate snapshot numbers its objects after the vm snapshot's, and an object
    the vm snapshot holds is written in it as that number and nothing else. Nothing read
    the vm snapshot, so `==`, `[]=`, `add` and `<anonymous closure>` were no name at
    all: 1,073 functions of the clean fixture printed as `sub_0x...` and 388 of its
    classes were left out of `classes`, each for a name the file states (#364).

    The vm snapshot is read with the isolate snapshot's grammar and its ref N is base
    ref N. Its own base objects, refs 1 to 99 here, are in no file and stay unread."""
    from jadart.program import recover_program
    p = recover_program(CLEAN)
    assert len(p.user_classes()) == 2231, len(p.user_classes())       # 1,843 before
    # A library is known by its url where the snapshot has it, and `dart:core` is a
    # string of the vm snapshot: its name, `dart.core`, was all there was to print.
    assert "dart:core" in p.libraries() and "dart.core" not in p.libraries()
    # `strings` lists what the isolate snapshot holds, which is what it listed.
    assert len(p.strings) == 9013 and min(p.strings) == 1082
    for lib in (CLEAN, OBF):
        with open(lib, "rb") as f:
            hdr, blob = _vm_snapshot_of(f.read())
        b = _read_base(blob, hdr)
        assert (b.first_ref, b.stop_ref) == (100, 1082) == (
            b.first_ref, hdr.num_base_objects + 1)
        assert (len(b.strings), min(b.strings), max(b.strings)) == (804, 100, 903)
        assert [b.strings[r] for r in (328, 407, 411, 653, 894)] == [
            "dart:core", "[]=", "<anonymous closure>", "add", "=="]
        # The Smis a vm snapshot holds differ by release. Here they are 0 and the size
        # of its symbol table, and an arguments descriptor's 0 is the first of them.
        assert (b.smi_values, b.arrays) == ({904: 0, 905: 804}, {})


def test_a_vm_snapshot_that_does_not_hold_together_is_refused(tmp_path):
    """A wrong table of base objects puts a neighbour's name on every function that
    has one, so the vm snapshot is used whole or not at all (#364). It has to be the
    one the isolate snapshot was written against, walk to the last byte its header
    counts, and end on the roots the VM reads there: every string as a predefined
    symbol or none of them, the symbol table or null, then every stub once. Anything
    else is a BaseObjectsError out of
    `read_base_objects`, or the typed error of the walk that met it, and the commands
    read the file as they did before the vm snapshot was read: its base refs blank."""
    import dataclasses
    from types import SimpleNamespace
    from jadart.baseobjects import BaseObjectsError, base_objects, read_base_objects
    from jadart.clusters import AllocError, walk_alloc
    from jadart.errors import JadartError, MissingSymbol
    from jadart.fillwalk import walk_fill
    from jadart.program import recover_program
    from jadart.snapshot import parse_blob
    from jadart.stream import ReadStream
    from jadart.versions import known_epochs, known_hashes, resolve
    with open(CLEAN, "rb") as f:
        d = f.read()
    hdr, blob = _vm_snapshot_of(d)
    end = len(blob)
    whole = _read_base(blob, hdr)

    def refused(b, says, h=hdr):
        with pytest.raises(BaseObjectsError) as err:
            _read_base(b, h)
        assert says in str(err.value), str(err.value)
        there = SimpleNamespace(symbol_bytes=lambda _name: bytes(b))
        assert base_objects(there, h) is None

    # The isolate snapshot counts one base object more or fewer than the vm one holds.
    for n in (hdr.num_base_objects - 1, hdr.num_base_objects + 1, 0, 1 << 40):
        refused(blob, "holds 1081 objects",
                dataclasses.replace(hdr, num_base_objects=n))
    # The vm snapshot of another release.
    b = bytearray(blob)
    b[20:52] = next(h for h in known_hashes() if h != hdr.version_hash
                    and not resolve(h, hdr.features).epoch.merged).encode()
    refused(b, "The base objects of one are not the objects of the other.")
    # The last stub named twice, and a string where the symbol table is. A stub's ref
    # is two bytes here, and there are 173 of them behind the table's.
    b = bytearray(blob)
    b[end - 2:end] = b[end - 4:end - 2]
    refused(b, "the roots are not predefined symbols")
    twice = bytes(b)
    b = bytearray(blob)
    b[end - 2 * 173 - 2:end - 2 * 173] = bytes([0x07, 0x87])           # ref 903
    refused(b, "the roots are not predefined symbols")

    # The roots, set out again. What a real build has is read: null where the symbol
    # table is (every arm32 build), no symbol at all (before 3.9), the stubs in any
    # order (no build has them rising). The symbols in another order are read too,
    # since their order is not looked up.
    vm = parse_blob(blob, "vm")
    st = ReadStream(blob, 52)
    feats_end = len(st.read_cstring()) + 53
    for _ in range(5):
        st.read_unsigned()
    walk_fill(st, walk_alloc(st, vm.num_base_objects, vm.num_objects, vm.num_clusters,
                             epoch=vm.epoch, arch=vm.arch, vm=True), vm.epoch,
              arch=vm.arch)
    fill_end, roots = st.pos, []
    while st.pos < end:
        roots.append(st.read_ref_id())
    sym, table, stubs = roots[:-174], roots[-174], roots[-173:]
    assert (len(sym), len(set(sym)), table) == (806, 804, 1081)

    def ref(v):                        # WriteRefId: 7 bits a byte from the top, last +128
        out = [(v & 127) | 128]
        while v > 127:
            v >>= 7
            out.insert(0, v & 127)
        return bytes(out)

    def ending(*rs):
        b = bytearray(blob[:fill_end]) + b"".join(ref(r) for r in rs)
        struct.pack_into("<q", b, 4, len(b) - 4)
        return b
    assert ending(*roots) == blob
    for rs in ((*sym, 1, *stubs), (table, *stubs), (*sym, table, *stubs[::-1]),
               (*sym[::-1], table, *stubs)):
        got = _read_base(ending(*rs), hdr)
        assert (got.strings, got.smi_values) == (whole.strings, whole.smi_values)
    # What no build has is refused: five of the 806 symbols, one symbol 806 times, a
    # stub short, a stub twice, a Smi or ref 0 where the table is.
    for rs in ((*sym[:5], table, *stubs), (*[sym[0]] * 806, table, *stubs),
               (*sym, table, *stubs[:-1]), (*sym, table, *stubs, stubs[0]),
               (*sym, 904, *stubs), (*sym, 0, *stubs)):
        refused(ending(*rs), "the roots are not predefined symbols")

    # A vm snapshot of one cluster, instances with no field, and both headers counting
    # them: about 215 bytes that had the walk loop once for each, 0.55 s for 16,000,000
    # and no end for 2^40. The walk refuses the count before it loops (#451), so a
    # crafted vm snapshot costs its length here as well.
    def uv(v):                         # WriteUnsigned: 7 bits a byte, the last one +128
        out = bytearray()
        while v > 127:
            out.append(v & 127)
            v >>= 7
        return bytes(out + bytes([v + 128]))
    cid = (hdr.epoch.num_predefined_cids << 12) | 0xc0          # the tag, as an int32
    for n in (16_000_000, 1 << 40):
        base = vm.num_base_objects
        b = bytearray(blob[:feats_end]) + uv(base) + uv(base + n) + uv(1) + uv(0) + uv(0)
        b += uv(cid)[:-1] + bytes([uv(cid)[-1] + 64]) + uv(n) + b"\xc0\xc0\x80\x81"
        struct.pack_into("<q", b, 4, len(b) - 4)
        assert len(b) < 256
        counts = dataclasses.replace(hdr, num_base_objects=base + n)
        with pytest.raises(AllocError, match="bytes are left to describe"):
            _read_base(b, counts)
        there = SimpleNamespace(symbol_bytes=lambda _name, b=b: bytes(b))
        assert base_objects(there, counts) is None

    # A header that counts fewer bytes than the roots take, or more than there are.
    for delta in (-1, -2, -2 * 174, 1, 2, 1 << 20):
        b = bytearray(blob) + bytes(4)
        struct.pack_into("<q", b, 4, end - 4 + delta)
        with pytest.raises(JadartError):
            _read_base(b, hdr)
    # Cut anywhere, it is a typed error, never an IndexError out of a reader.
    for cut in range(0, end, 97):
        with pytest.raises(JadartError):
            _read_base(blob[:cut], hdr)
    # One byte changed anywhere. A changed character of a string is a snapshot that
    # states another string, and is read; a changed count is not. Either way the refs
    # are the ones the two headers agree on, or nothing is returned.
    read = 0
    for i in range(52, end, 13):
        b = bytearray(blob)
        b[i] ^= 0x55
        try:
            got = _read_base(b, hdr)
        except JadartError:
            continue
        read += 1
        assert (got.first_ref, got.stop_ref) == (100, 1082)
        assert set(got.strings) == set(whole.strings), i
    assert 0 < read < len(range(52, end, 13))

    # No vm snapshot to read is no error: a library that names none, and Dart 3.13,
    # whose one snapshot has seven fixed base objects and whose container is not asked.
    def gone(name):
        raise MissingSymbol(name)
    assert read_base_objects(SimpleNamespace(symbol_bytes=gone), hdr) is None
    merged = next(e for e in known_epochs() if e.merged)
    assert read_base_objects(None, dataclasses.replace(hdr, epoch=merged)) is None

    # Through a file: the refused vm snapshot costs the names it held and no more.
    path = _with_vm_snapshot(tmp_path, d, twice)
    p = recover_program(path)
    assert len(p.user_classes()) == 1843 and "dart.core" in p.libraries()
    assert len(p.strings) == 9013


def test_the_roots_of_a_vm_snapshot_cost_one_lookup_each():
    """Reading the vm snapshot adds its roots to what a file can make a command do, and
    a root is checked against the clusters: which one allocated the ref it names. Many
    roots over many clusters must not cost their product (#364). The work is counted: a
    vm snapshot with n more predefined symbols costs n more refs read and n more
    lookups, each a bisection, and nothing else."""
    from unittest import mock
    from jadart import baseobjects
    from jadart.clusters import walk_alloc
    from jadart.fillwalk import walk_fill
    from jadart.snapshot import parse_blob
    from jadart.stream import ReadStream
    with open(CLEAN, "rb") as f:
        hdr, blob = _vm_snapshot_of(f.read())
    vm = parse_blob(blob, "vm")
    st = ReadStream(blob, 52)
    st.read_cstring()
    for _ in range(5):
        st.read_unsigned()
    walk_fill(st, walk_alloc(st, vm.num_base_objects, vm.num_objects, vm.num_clusters,
                             epoch=vm.epoch, arch=vm.arch, vm=True), vm.epoch,
              arch=vm.arch)
    roots = st.pos
    assert (roots, len(blob)) == (13551, 15483)
    whole = _read_base(blob, hdr)

    def work(n):
        b = bytearray(blob[:roots]) + bytes([0x07, 0x87]) * n + blob[roots:]
        struct.pack_into("<q", b, 4, len(b) - 4)
        refs, looks = [], []
        read_ref_id, bisect_right = ReadStream.read_ref_id, baseobjects.bisect_right

        def counted_ref(self):
            refs.append(1)
            return read_ref_id(self)

        def counted_bisect(a, x):
            looks.append(1)
            return bisect_right(a, x)

        with mock.patch.object(ReadStream, "read_ref_id", counted_ref), \
                mock.patch.object(baseobjects, "bisect_right", counted_bisect):
            assert _read_base(b, hdr) == whole
        return len(refs), len(looks)

    none = work(0)
    assert none[1] == 980, none         # 806 symbols, the table and 173 stubs
    for n in (1000, 2000, 4000, 8000):
        assert work(n) == (none[0] + n, none[1] + n), n

    # And the lookup is right about clusters that hold nothing, which a crafted
    # snapshot can have any number of.
    spans = baseobjects._Spans()
    for i in range(0, 4000, 4):
        spans.add(i, i + 2)
        spans.add(i + 2, i + 2)
    assert (spans.refs, len(spans.starts)) == (2000, 1000)
    assert all((r in spans) == (r % 4 < 2) for r in range(4000))
    assert -1 not in spans and 4000 not in spans and 1 << 40 not in spans


def test_the_vm_snapshots_stub_code_is_read_whole_or_not_at_all(monkeypatch):
    """`read_stub_code` hands back the instructions of every stub the vm snapshot's
    roots list, in their order, or nothing: where the release's list is not as long as
    the roots, a stub has no instructions of its own, or the instructions are not all
    there. None of it is fatal, and the base objects read as they did."""
    from types import SimpleNamespace
    import jadart.baseobjects as baseobjects
    import jadart.vmstubs as vmstubs
    from jadart.errors import MissingSymbol
    from jadart.macho import open_container
    from jadart.snapshot import parse_blob
    with open(CLEAN, "rb") as f:
        c = open_container(f.read())
    hdr = parse_blob(c.symbol_bytes("_kDartIsolateSnapshotData"), "isolate")
    seen = []

    def spy(*args):
        seen.append(args)
        return vmstubs.read_stub_code(*args)
    monkeypatch.setattr(baseobjects, "read_stub_code", spy)
    whole = baseobjects.read_base_objects(c, hdr)
    names = vmstubs.VM_STUBS[hdr.epoch.dart]
    assert len(whole.stub_code) == len(names) == 173
    assert all(len(code) % 4 == 0 and code for code in whole.stub_code)
    text = c.symbol_bytes(vmstubs.VM_INSTRUCTIONS)
    assert sum(map(len, whole.stub_code)) <= len(text)

    def with_text(get):
        there = SimpleNamespace(symbol_bytes=lambda name: (
            get() if name == vmstubs.VM_INSTRUCTIONS else c.symbol_bytes(name)))
        got = baseobjects.read_base_objects(there, hdr)
        assert got == whole
        return got.stub_code

    def missing():
        raise MissingSymbol(vmstubs.VM_INSTRUCTIONS)
    assert with_text(lambda: text) == whole.stub_code
    assert with_text(missing) == ()
    assert with_text(lambda: text[:len(text) // 2]) == ()
    # The arguments of the real call, one of them changed at a time.
    container, blob, end, vm, codes, refs, offsets = seen[0]
    assert offsets is None, "3.12 has an instructions table, and it is read"
    read = vmstubs.read_stub_code
    assert read(container, blob, end, vm, codes, refs) == whole.stub_code
    refs = list(refs)
    for bad in (refs[:-1], refs + [refs[0]], refs[:-1] + [refs[0]],
                refs[:-1] + [1 << 40]):
        assert read(container, blob, end, vm, codes, bad) == (), bad[-2:]
    far = [(ref, owner, (1 << 40) if ref == refs[5] else ci) for ref, owner, ci in codes]
    assert read(container, blob, end, vm, far, refs) == ()
    monkeypatch.setitem(vmstubs.VM_STUBS, hdr.epoch.dart, names[:-1])
    assert read(container, blob, end, vm, codes, refs) == ()
    monkeypatch.delitem(vmstubs.VM_STUBS, hdr.epoch.dart)
    assert read(container, blob, end, vm, codes, refs) == ()


# --- the Flutter release, from the engine beside the snapshot ----------------------


def _engine(*commits) -> bytes:
    return b"\x7fELF" + b"".join(b"\0pad\0" + c.encode() + b"\0" for c in commits)


def _apk(tmp_path, engine: bytes, name="app.apk", deflate=False):
    import zipfile
    path = str(tmp_path / name)
    how = zipfile.ZIP_DEFLATED if deflate else zipfile.ZIP_STORED
    with zipfile.ZipFile(path, "w", how) as z:
        z.write(CLEAN, "lib/arm64-v8a/libapp.so")
        if engine is not None:
            z.writestr("lib/arm64-v8a/libflutter.so", engine)
    return path


_E_3_44_4 = "a10d8ac38de835021c8d2f920dbf50a920ccc030"     # Dart 3.12.2, the fixture's
_E_3_27_4 = "82bd5b7209295a5b7ff8cae0df96e7870171e3a5"     # Dart 3.6.2
_E_3_7_12 = "1a65d409c7a1438a34d21b60bf30a6fd5db59314"     # also 3.7.11


def test_info_names_the_flutter_release_from_the_engine_in_the_apk(tmp_path, capsys):
    """The engine holds the commit its Flutter tag pins, beside other commits (Skia's,
    Dart's) that the table does not have."""
    import json
    from jadart import cli
    other = "e9ed4fc9f1544c58d8a9347c1fc9471d8dd7c465"
    for deflate in (False, True):
        apk = _apk(tmp_path, _engine(other, _E_3_44_4), deflate=deflate)
        assert cli.main(["info", apk]) == 0
        out = capsys.readouterr().out
        assert ("[flutter]\n  release         3.44.4  (Dart 3.12.2)\n"
                f"  engine          {_E_3_44_4}\n[addresses]") in out
        assert cli.main(["info", "-j", apk]) == 0
        got = json.loads(capsys.readouterr().out)["flutter"]
        assert got == {"status": "known", "releases": ["3.44.4"], "dart": "3.12.2",
                       "engine": _E_3_44_4, "reason": None,
                       "engine_file": apk + "!lib/arm64-v8a/libflutter.so"}


def test_the_flutter_release_is_unknown_where_the_engine_does_not_say(tmp_path, capsys):
    """No engine, a commit the table lacks, two releases' commits in one engine, and an
    engine of another Dart release than the snapshot's: each is unknown, with why."""
    from jadart import cli
    from jadart.engine import flutter_release
    from jadart.source import open_source
    from jadart.snapshot import parse_libapp
    epoch = parse_libapp(CLEAN)["isolate"].epoch
    cases = (
        (None, "no libflutter.so beside it"),
        (_engine("0123456789abcdef0123456789abcdef01234567"), "holds no commit of the"),
        (_engine(_E_3_44_4, "83675ed27633283e7fc296c8bca22e841224c096"),
         "the commits of more than one release"),
        (_engine(_E_3_27_4), "the engine is Flutter 3.27.4 (Dart 3.6.2) and the "
                             "snapshot is Dart 3.12.1 to 3.12.2"),
        # 41 digits is not a commit
        (_engine(_E_3_44_4 + "a"), "holds no commit of the"),
    )
    for k, (engine, why) in enumerate(cases):
        apk = _apk(tmp_path, engine, name=f"c{k}.apk")
        got = flutter_release(open_source(apk), epoch)
        assert got["status"] == "unknown" and got["releases"] == [], (k, got)
        assert why in got["reason"], (k, got["reason"])
        assert cli.main(["info", apk]) == 0
        assert "  release         unknown: " in capsys.readouterr().out
    # a bare library has no engine beside it
    got = flutter_release(open_source(CLEAN), epoch)
    assert got["status"] == "unknown" and got["reason"] == "no libflutter.so beside it"


def test_the_flutter_release_of_a_directory_an_ipa_and_a_shared_engine(tmp_path):
    import shutil
    import zipfile
    from jadart.engine import engine_name, flutter_release
    from jadart.source import Source, open_source
    d = tmp_path / "lib" / "arm64-v8a"
    d.mkdir(parents=True)
    shutil.copy(CLEAN, d / "libapp.so")
    (d / "libflutter.so").write_bytes(_engine(_E_3_44_4))
    for target in (str(tmp_path), str(d / "libapp.so")):
        assert flutter_release(open_source(target))["releases"] == ["3.44.4"]
    # An IPA keeps both in Frameworks. No iOS snapshot is committed, so the Source is
    # made by hand: only its member name and its archive are read.
    app = "Payload/Runner.app/Frameworks/App.framework/App"
    assert engine_name(app) == "Payload/Runner.app/Frameworks/Flutter.framework/Flutter"
    ipa = str(tmp_path / "a.ipa")
    with zipfile.ZipFile(ipa, "w") as z:
        z.writestr(app, b"")
        z.writestr(engine_name(app), _engine(_E_3_7_12))
    got = flutter_release(Source(data=b"", origin=ipa, member=app))
    # two tags pin this engine: both are named, neither is chosen
    assert got["status"] == "known" and got["releases"] == ["3.7.11", "3.7.12"]
    assert got["dart"] == "2.19.6"


def test_a_broken_engine_member_is_unknown_and_not_a_traceback(tmp_path):
    import zipfile
    from jadart.engine import flutter_release
    from jadart.source import open_source
    apk = _apk(tmp_path, _engine(_E_3_44_4) * 400, deflate=True)
    with zipfile.ZipFile(apk) as z:
        info = z.getinfo("lib/arm64-v8a/libflutter.so")
    raw = bytearray(open(apk, "rb").read())
    at = info.header_offset + 30 + len(info.filename) + 20
    raw[at:at + 40] = b"\xff" * 40                  # inside the deflate stream
    open(apk, "wb").write(bytes(raw))
    got = flutter_release(open_source(apk))
    assert got["status"] == "unknown" and "cannot read" in got["reason"]


def test_a_commit_across_two_chunks_is_found_once():
    from jadart.engine import commits_in
    blob = b"x" * 70 + b"\0" + _E_3_44_4.encode() + b"\0" + b"y" * 70
    for cut in range(60, 125):
        assert commits_in([blob[:cut], blob[cut:]]) == [_E_3_44_4], cut
    assert commits_in([_E_3_44_4.encode()]) == [_E_3_44_4]
    assert commits_in([_E_3_44_4.encode(), b"a"]) == []


def test_a_kind_3_snapshot_through_3_12_is_still_read_and_only_the_module_bytes_refuse():
    """Kind 3 is kFullAOT through Dart 3.12, so kind alone must not refuse: the clean
    fixture, 3.12.2 with kind 3, reads as before. Its own header with byte 20 made 0x81
    and an architecture word after it is the module test, and only that refuses."""
    from jadart.errors import NotReadYet
    from jadart.snapshot import images
    from jadart.macho import open_container
    hdr = parse_libapp(CLEAN)["isolate"]
    assert hdr.kind == 3 and hdr.kind_name == "kFullAOT" and hdr.epoch is not None
    blob = bytearray(open_container(open(CLEAN, "rb").read()).symbol_bytes(
        "_kDartIsolateSnapshotData"))
    blob[20:28] = b"\x81arm64\x00\x00"
    with pytest.raises(NotReadYet, match="module snapshot"):
        parse_blob(bytes(blob), "isolate", strict=False)
    blob[21:27] = b"zzzzz\x00"                 # 0x81 without a CPU name: not a module
    with pytest.raises(UnknownEpoch):
        parse_blob(bytes(blob), "isolate")


def test_a_members_name_reaches_no_output_with_its_control_characters(tmp_path):
    """An archive names its own members, so the name of the snapshot's is text out of the
    file. Printed raw, an escape code in it drove the terminal from the first line of
    every command, and a newline in it forged a line of the report."""
    import zipfile
    from jadart import source
    from jadart.errors import InputError
    from helpers import _fresh
    # The text is in a folder's name: a member whose own name only ends in `libapp.so`
    # is not read as the snapshot (test_the_member_read_is_the_one_the_platform_loads).
    member = "lib/arm64-v8a/\x1b[2J\x1b]0;x\x07\u202eab\nline /libapp.so"
    apk = str(tmp_path / "app.apk")
    with open(CLEAN, "rb") as fh, zipfile.ZipFile(apk, "w") as z:
        z.writestr(member, fh.read())
    src = source.open_source(apk)
    assert src.member == member                 # the name itself, to read the archive by

    def clean(text):
        return not re.search("[\x00-\x09\x0b-\x1f\x7f-\x9f\u202e]", text) and \
            "\nline /libapp.so" not in text

    assert clean(src.label) and "\\u001b[2J" in src.label
    for argv in (["info", apk], ["verify", apk], ["diff", apk, apk]):
        rc, out, err = _fresh(argv)
        assert rc == 0 and clean(out) and clean(err), argv
        # A command that names the member prints its path in the archive, escaped.
        assert "libapp.so from app.apk" in err or argv[0] == "diff", argv
        assert "\\u001b[2J" in err or argv[0] == "diff", argv
    # The refusal of a member past the size limit names it too.
    old = source.MAX_SNAPSHOT_BYTES
    try:
        source.MAX_SNAPSHOT_BYTES = 100
        with pytest.raises(InputError) as e:
            source.open_source(apk)
    finally:
        source.MAX_SNAPSHOT_BYTES = old
    assert clean(str(e.value)) and "\\u001b[2J" in str(e.value)
    # A plain name is printed as it was.
    plain = str(tmp_path / "plain.apk")
    with open(CLEAN, "rb") as fh, zipfile.ZipFile(plain, "w") as z:
        z.writestr("lib/arm64-v8a/libapp.so", fh.read())
    assert source.open_source(plain).label == plain + "!lib/arm64-v8a/libapp.so"
    assert _fresh(["info", plain])[2] == "// lib/arm64-v8a/libapp.so from plain.apk\n"
    # An APK with a library per ABI: the line says which one was read.
    both = str(tmp_path / "both.apk")
    with open(CLEAN, "rb") as fh, zipfile.ZipFile(both, "w") as z:
        z.writestr("lib/x86_64/libapp.so", b"not read")
        z.writestr("lib/arm64-v8a/libapp.so", fh.read())
    assert _fresh(["info", both])[2] == "// lib/arm64-v8a/libapp.so from both.apk\n"

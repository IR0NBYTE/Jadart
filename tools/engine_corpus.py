#!/usr/bin/env python3
"""Build small Dart programs with the gen_snapshot of a Flutter release, with no
Flutter install, and run the gates on each.

tools/build_corpus.py builds the test app with `flutter build`, which needs the Flutter
SDK, the Android toolchain and a JDK for each release. The support rule asks for less:
binaries built by the release's own compiler. Three downloads give that for any Flutter
release, stable or beta, on a Linux x64 machine:

  * the Dart SDK the release pins, from the dart-archive (about 250 MB), for the front
    end that turns Dart into kernel;
  * `flutter_patched_sdk_product.zip` of the release's engine, the platform file that
    has dart:ui in it;
  * `android-{arm,arm64,x64}-release/linux-x64.zip` of the engine, each one a
    gen_snapshot that writes the snapshot an Android build of that ABI ships.

android-arm is uncompressed and 32-bit, android-arm64 and android-x64 compressed, so one
run covers three targets. The uncompressed 64-bit grammar of iOS is not among them: the
darwin gen_snapshot runs on macOS only. The Dart SDK's own
`gen_snapshot_linux_x64_linux_arm64` in the dart-archive writes that pointer model, as
ELF or as a Mach-O dylib (`--snapshot_kind=app-aot-macho-dylib`), from Dart 3.13 on.

The programs are tests/fixtures/programs/*.dart. They are written at language level
2.19 so that every release from 2.19 on compiles them, and an older Dart is given a
copy that states level 2.12 (source_for). Each is built plain, with --obfuscate
when `--obfuscate` names it, and with --dwarf-stack-traces when `--dwarf` does: that
is what `flutter build --split-debug-info` passes. They are Dart programs, not Flutter
apps: a widget tree, package:flutter and deferred components are not in them.

    python3 tools/engine_corpus.py 3.50.4                  # build, verify, compare
    python3 tools/engine_corpus.py 3.50.4 3.47.9 --out DIR --keep
    python3 tools/engine_corpus.py --registered            # one release per entry

A build that passes the gates is then held to what the source of its program
declares (EXPECT below): the kind of each function, static or not, its async modifier,
the parameters of each closure, three class flags, the static bit of fields, and the
literals the pool holds. The gates compare the snapshot with itself and cannot see a
renumbered enum; this can. `--check FILE PROGRAM` does that for a build made earlier.

About 900 MB of temporary disk per release, removed after each unless --keep.

DEV-TIME ONLY: nothing under jadart/ imports this. It downloads and runs compilers from
storage.googleapis.com/dart-archive and storage.googleapis.com/flutter_infra_release.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PROGRAMS = os.path.join(ROOT, "tests", "fixtures", "programs")
RELEASES = ("https://storage.googleapis.com/flutter_infra_release/releases/"
            "releases_linux.json")
DART_SDK = ("https://storage.googleapis.com/dart-archive/channels/{channel}/release/"
            "{dart}/sdk/dartsdk-linux-x64-release.zip")
ENGINE = "https://storage.googleapis.com/flutter_infra_release/flutter/{engine}/{name}"
ENGINE_VERSION = ("https://raw.githubusercontent.com/flutter/flutter/{flutter}/bin/"
                  "internal/engine.version")
#: target -> the flags flutter_tools adds for it (build.dart, AOTSnapshotter.build).
TARGETS = {"arm": ["--no-sim-use-hardfp", "--no-use-integer-division"],
           "arm64": [], "x64": []}
_BUILD = re.compile(r"build ([^)]+)\)")


def dart_of(row: dict) -> str:
    """The Dart tag a row of the Flutter release list names.

    A stable row says `3.14.4`; a beta row says `3.15.0 (build 3.15.0-235.1.beta)`, and
    the build is the tag."""
    text = row.get("dart_sdk_version", "")
    m = _BUILD.search(text)
    return m.group(1) if m else text.split()[0] if text else ""


def channel_of(dart: str) -> str:
    return "beta" if dart.endswith(".beta") else "dev" if "-" in dart else "stable"


def flutter_for(releases: list, dart: str) -> str | None:
    """The newest Flutter release that ships exactly this Dart tag."""
    rows = [r for r in releases if dart_of(r) == dart]
    rows.sort(key=lambda r: r.get("release_date", ""))
    return rows[-1]["version"] if rows else None


def kernel_command(sdk: str, platform: str, source: str, dill: str) -> list:
    """The front end run, as flutter_tools runs it for a release build. From Dart 3.x
    the SDK ships the front end as an AOT snapshot, before that as a JIT one."""
    bin_ = os.path.join(sdk, "bin")
    aot = os.path.join(bin_, "snapshots", "gen_kernel_aot.dart.snapshot")
    runner = ([os.path.join(bin_, "dartaotruntime"), aot] if os.path.exists(aot) else
              [os.path.join(bin_, "dart"),
               os.path.join(bin_, "snapshots", "gen_kernel.dart.snapshot")])
    return runner + ["--target=flutter", "--platform", platform, "--aot", "--tfa",
                     "-Ddart.vm.product=true", "-o", dill, source]


def snapshot_command(gen_snapshot: str, target: str, dill: str, out: str,
                     obfuscate: bool, dwarf: bool = False) -> list:
    """`dwarf` is what `flutter build --split-debug-info` adds: the compiler then
    leaves out the Code object of every function nothing needs one for."""
    return ([gen_snapshot, "--deterministic", "--snapshot_kind=app-aot-elf",
             "--elf=" + out, "--strip"] + TARGETS[target]
            + (["--obfuscate"] if obfuscate else [])
            + (["--dwarf-stack-traces"] if dwarf else []) + [dill])


def _get(url: str, dest: str) -> str:
    with urllib.request.urlopen(url, timeout=600) as resp, open(dest, "wb") as fh:
        shutil.copyfileobj(resp, fh)
    return dest


def _unzip(archive: str, dest: str) -> str:
    """Extract with the mode bits, which zipfile drops and the compilers need."""
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            path = z.extract(info, dest)
            mode = info.external_attr >> 16
            if mode and not os.path.isdir(path):
                os.chmod(path, mode & 0o777)
    os.remove(archive)
    return dest


#: The language level the programs state, and the one a Dart from before it is given:
#: 2.12 is the first with null safety, which the programs need, so every release from
#: 2.12 to 2.18 compiles them at it.
LEVEL, OLD_LEVEL = "2.19", "2.12"


#: What a program loses for a Dart from before the release named, whose dart:ui has no
#: such member: (release, the source line, the string literal that goes with it).
#: PlatformDispatcher.onError came with Flutter 3.3, and the compilers of 3.0 refuse it.
DROPPED = {
    "ui": [("2.18", "  PlatformDispatcher.instance.onError = (e, st) "
                    "{ print('err $e'); return true; };\n", "err ")],
}

#: What a program says another way for a Dart from before the release named:
#: (release, the text, what stands for it). An enum value has `name` from 2.15 on, and
#: before that only the `toString` every release from before 2.19 keeps (BEFORE_2_19).
#: Object.hash is there from 2.14 on.
REWORDED = {
    "classic": [("2.15", "c.name: c.index", "'$c': c.index")],
    "natives": [("2.14", "Object.hash(x, y)", "x.hashCode ^ y.hashCode")],
}


def _order(dart: str) -> tuple:
    return tuple(int(n) for n in re.findall(r"\d+", dart)[:2])


def source_for(dart: str, source: str, work: str) -> str:
    """The file `dart` compiles for the program in `source`: the program itself, or
    for a Dart from before the level it states a copy that states OLD_LEVEL, lacks the
    lines DROPPED names for that Dart, says what REWORDED names its way, and is
    otherwise the same text. The copy keeps
    the file's name, which is how a reading finds its library."""
    if _order(dart) >= _order(LEVEL):
        return source
    marker = f"// @dart = {LEVEL}\n"
    with open(source, encoding="utf-8") as fh:
        text = fh.read()
    if text.count(marker) != 1:
        raise ValueError(f"{source}: no `{marker.strip()}` line to lower")
    for since, line, _literal in DROPPED.get(os.path.basename(source)[:-5], ()):
        if _order(dart) < _order(since):
            if text.count(line) != 1:
                raise ValueError(f"{source}: the line to drop is not in it once")
            text = text.replace(line, "")
    for since, old, new in REWORDED.get(os.path.basename(source)[:-5], ()):
        if _order(dart) < _order(since):
            if text.count(old) != 1:
                raise ValueError(f"{source}: the text to reword is not in it once")
            text = text.replace(old, new)
    folder = os.path.join(work, "level-" + OLD_LEVEL)
    os.makedirs(folder, exist_ok=True)
    lowered = os.path.join(folder, os.path.basename(source))
    with open(lowered, "w", encoding="utf-8") as fh:
        fh.write(text.replace(marker, f"// @dart = {OLD_LEVEL}\n"))
    return lowered


def build(flutter: str, releases: list, out: str, work: str, obfuscate=(),
          keep: bool = False, dwarf=()) -> list:
    """Build every program for every target with `flutter`'s compilers.
    Returns [(file or program, "ok" or the failure)]."""
    row = next((r for r in releases if r["version"] == flutter), None)
    if row is None:
        return [(flutter, "not in the Flutter release list")]
    dart = dart_of(row)
    engine = urllib.request.urlopen(ENGINE_VERSION.format(flutter=flutter),
                                    timeout=60).read().decode().strip()
    w = os.path.join(work, flutter)
    os.makedirs(w, exist_ok=True)
    os.makedirs(out, exist_ok=True)
    results = []
    try:
        sdk = os.path.join(_unzip(_get(
            DART_SDK.format(channel=channel_of(dart), dart=dart),
            os.path.join(w, "dart.zip")), os.path.join(w, "dart")), "dart-sdk")
        platform = os.path.join(_unzip(_get(
            ENGINE.format(engine=engine, name="flutter_patched_sdk_product.zip"),
            os.path.join(w, "sdk.zip")), os.path.join(w, "sdk")),
            "flutter_patched_sdk_product", "platform_strong.dill")
        gen = {}
        for target in TARGETS:
            name = f"android-{target}-release/linux-x64.zip"
            gen[target] = os.path.join(_unzip(_get(
                ENGINE.format(engine=engine, name=name),
                os.path.join(w, target + ".zip")), os.path.join(w, target)),
                "gen_snapshot")
            os.chmod(gen[target], 0o755)
        for source in sorted(os.listdir(PROGRAMS)):
            if not source.endswith(".dart"):
                continue
            prog = source[:-5]
            dill = os.path.join(w, prog + ".dill")
            r = subprocess.run(kernel_command(
                sdk, platform, source_for(dart, os.path.join(PROGRAMS, source), w),
                dill), capture_output=True, text=True)
            if r.returncode or not os.path.exists(dill):
                results.append((prog, "kernel: " + (r.stdout + r.stderr)[-300:]))
                continue
            kinds = ([""] + (["-obf"] if prog in obfuscate else [])
                     + (["-dwarf"] if prog in dwarf else []))
            for kind in kinds:
                for target in TARGETS:
                    path = os.path.join(out, f"{dart}_{flutter}_{prog}{kind}_{target}.so")
                    r = subprocess.run(snapshot_command(gen[target], target, dill,
                                                        path, kind == "-obf",
                                                        kind == "-dwarf"),
                                       capture_output=True, text=True)
                    results.append((path, "ok" if os.path.exists(path) else
                                    "gen_snapshot: " + (r.stdout + r.stderr)[-300:]))
    finally:
        if not keep:
            shutil.rmtree(w, ignore_errors=True)
    return results


def gates(path: str) -> str:
    """"pass" when every Tier A gate that ran on `path` passed, or what failed."""
    r = subprocess.run([sys.executable, "-m", "jadart.cli", "-j", "verify", path],
                       capture_output=True, text=True, cwd=ROOT)
    try:
        doc = json.loads(r.stdout)
    except ValueError:
        return "no answer: " + (r.stderr or r.stdout).strip()[-120:]
    ran = [g for g in doc.get("gates", [])
           if g.get("tier") == "A" and g.get("status") != "SKIP"]
    failed = [g["gate"] for g in ran if not g.get("passed")]
    if doc.get("ok") and ran and not failed:
        return "pass"
    return ("gate fails: " + failed[0] if failed else
            str(doc.get("error", "no Tier A gate ran")).split("\n")[0][:120])


# ---------------------------------------------------------------------------------
# What the source of each program declares, for the readings no gate checks.
#
# A gate compares two things the snapshot says. A renumbered enum or a narrowed
# bitfield leaves all of them in agreement: Dart 3.15 took one function kind out, and
# every gate passed while some fifty functions of each of these programs were read as
# record field getters. Only the source says what a function is, so it is written
# down here, by hand from tests/fixtures/programs, and `disagreements` holds a build
# to it. A function the compiler dropped is not a disagreement; one it kept and
# jadart reads as something else is.

_R, _G, _C = "RegularFunction", "GetterFunction", "Constructor"
_TEAR = "ImplicitClosureFunction"
MODIFIERS = ("", "async", "sync*", "async*")     # UntaggedFunction::AsyncModifier


def _f(kind, static=False, modifier="", params=None):
    return (kind, static, modifier, params)


#: program -> what its source declares.
#:   classes    name -> the flags of Class.state_bits jadart reads, of "abstract",
#:              "implemented" (some class implements it or mixes it in) and "const"
#:              (it has a const constructor)
#:   functions  (class or "" for the top level, name) -> the readings the source
#:              allows: (kind, static, modifier, declared parameters or None where
#:              the compiler keeps no signature to count them in)
#:   closures   class or "" -> the parameter counts its function literals declare
#:   strings    literals the code loads from the object pool as tagged entries
#:   kept       what every release so far has kept at least one of. A check that
#:              found nothing to compare must not pass for that reason.
EXPECT = {
    "classic": {
        "classes": {"Shape": "abstract", "Named": "abstract implemented", "Circle": "",
                    "Box": "", "Person": "", "Cell": "", "Ledger": "", "Tone": ""},
        "functions": {
            ("", "main"): [_f(_R, True, "async", 1), _f(_TEAR, True, "", 1)],
            ("", "later"): [_f(_R, True, "async")],
            ("", "counter"): [_f(_R, True, "async*")],
            ("", "fib"): [_f(_R, True)],
            ("Shape", "get:label"): [_f(_G)], ("Circle", "get:label"): [_f(_G)],
            ("Circle", "area"): [_f(_R)], ("Box", "area"): [_f(_R)],
            ("Cell", "map"): [_f(_R)],
            ("Ledger", "Ledger."): [_f(_C)],
            ("Ledger", "Ledger.named"): [_f(_C, True)],
            ("Ledger", "deposit"): [_f(_R)],
            ("Ledger", "get:cents"): [_f(_G)],
            ("Ledger", "get:log"): [_f(_G, False, "sync*")],
        },
        "closures": {"": {1}},
        "strings": ["circle", "shape", "hello ", "dep:", "snapshot test data", "Dana"],
        "kept": [_R, _G, _C, _TEAR, "closure", "static", "instance", "async", "async*",
                 "sync*"],
    },
    "natives": {
        "classes": {"Expr": "abstract", "Num": "", "Add": "", "Mul": "", "Neg": "",
                    "Node": "", "Vec": "const"},
        "functions": {
            ("", "main"): [_f(_R, True, "async"), _f(_TEAR, True, "", 1)],
            ("", "worker"): [_f(_R, True), _f(_TEAR, True, "", 1)],
            ("", "fact"): [_f(_R, True)], ("", "compose"): [_f(_R, True)],
            # An extension member is a static function of the library. Its signature
            # reads as no parameters on every release, where the source has `this`:
            # not explained, so the count is not held to anything.
            ("", "Twice|get#twice"): [_f(_R, True)],
            ("Add", "eval"): [_f(_R)], ("Mul", "eval"): [_f(_R)],
            ("Neg", "eval"): [_f(_R)], ("Num", "eval"): [_f(_R)],
            ("Node", "add"): [_f(_R)], ("Node", "walk"): [_f(_R, False, "sync*")],
            ("Vec", "+"): [_f(_R)], ("Vec", "=="): [_f(_R)],
            ("Vec", "toString"): [_f(_R)], ("Vec", "get:len"): [_f(_G)],
            ("Vec", "get:hashCode"): [_f(_G)],
        },
        "closures": {"": {0, 1, 2}},
        "strings": ["libc.so.6", "strlen", "no ffi", "tel 555-1234", "HOME", "Vec("],
        "kept": [_R, _TEAR, "closure", "static", "instance", "async", "sync*"],
    },
    "ui": {
        "classes": {"Sprite": "", "Scene": ""},
        "functions": {
            ("", "main"): [_f(_R, True, "", 0), _f(_TEAR, True, "", 0)],
            ("Scene", "Scene."): [_f(_C)],
            ("Scene", "tick"): [_f(_R)], ("Scene", "collisions"): [_f(_R)],
            ("Scene", "blend"): [_f(_R)],
            ("Sprite", "Sprite."): [_f(_C)], ("Sprite", "get:bounds"): [_f(_G)],
            ("Sprite", "hits"): [_f(_R)], ("Sprite", "moved"): [_f(_R)],
        },
        "closures": {"": {2}, "Scene": {2}},
        "strings": ["err "],
        "kept": [_R, _G, _C, _TEAR, "closure", "static", "instance"],
    },
}
#: Class::ConstBit, ImplementedBit and AbstractBit of UntaggedClass::state_bits_
#: (object.h), where jadart reads them (dispatch._ABSTRACT, fields._IMPLEMENTED).
_CLASS_FLAGS = (("const", 1 << 0), ("implemented", 1 << 1), ("abstract", 1 << 6))
#: Names the compiler makes up inside a library. They are closures by kind.
_SYNTHETIC = ("<anonymous closure>", "#")


def reading(path: str, source: str) -> dict:
    """What jadart reads, in the library whose url ends in `source`, of everything
    EXPECT states, and of the fields at the top level of every library."""
    sys.path.insert(0, ROOT)
    from jadart import program as _unused      # noqa: F401  (loads the package)
    import importlib
    prog = importlib.import_module("jadart.program")
    from jadart import versions
    from jadart.baseobjects import base_objects
    from jadart.clusters import walk_alloc
    from jadart.fillwalk import walk_fill
    from jadart.macho import open_container
    from jadart.snapshot import images, parse_blob
    from jadart.source import read_binary
    from jadart.stream import ReadStream

    src = read_binary(path)
    container = open_container(src.data)
    blob = container.symbol_bytes(images(container, src.label).data)
    hdr = parse_blob(blob, "isolate", strict=True)
    st = ReadStream.at_clusters(hdr.epoch, blob)
    clusters = walk_alloc(st, hdr.num_base_objects, hdr.num_objects, hdr.num_clusters,
                          epoch=hdr.epoch, is_root_unit=True, arch=hdr.arch)
    fr = walk_fill(st, clusters, hdr.epoch, arch=hdr.arch,
                   base=base_objects(container, hdr, src.data))

    names, kinds = fr.strings, versions.FUNCTION_KINDS
    mine = {}
    out = {"static_bit": prog.static_bit(fr), "classes": {}, "functions": {},
           "strings": {names.get(v) for k, v in fr.pool if k == "ref"},
           "dart": hdr.epoch.dart}
    for ref, name_ref, cid, _super in fr.classes:
        url = fr.library_urls.get(fr.class_library.get(ref, -1), "")
        if url.endswith("/" + source):
            name = names.get(name_ref, "")
            mine[ref] = "" if name == "::" else name
            state = fr.class_state.get(cid & 0xFFFFFFFF)
            out["classes"][mine[ref]] = None if state is None else " ".join(
                sorted(flag for flag, bit in _CLASS_FLAGS if state & bit))
    # A field of a library's top level is static in any library, the SDK's too, and
    # few of a program's own fields outlive the compiler. Field::StaticBit is bit 1
    # of kind_bits (fields._STATIC_BIT).
    top = {ref for ref, name_ref, _cid, _super in fr.classes
           if names.get(name_ref) == "::"}
    bits = [fr.field_meta[ref][0] for ref, _name, owner in fr.fields
            if ref in fr.field_meta
            and (owner in top or fr.patch_class.get(owner, -1) in top)]
    out["top_level_fields"] = (len(bits), sum(1 for b in bits if not b >> 1 & 1))
    bit = out["static_bit"]
    for ref, name_ref, owner_ref, kind_tag in fr.functions:
        owner = owner_ref if owner_ref in mine else fr.patch_class.get(owner_ref, -1)
        if owner not in mine:
            continue
        kind = kind_tag & 0x1F
        counts = fr.ftype_counts.get(fr.func_signature.get(ref, -1))
        params = None
        if counts is not None:
            # packed_parameter_counts as program.stack_params reads it: bit 0 says the
            # first parameter is the receiver or the closure, the fixed count is 14
            # bits from bit 2, the optional count 14 bits from bit 16.
            packed = counts[0]
            params = ((packed >> 2) & 0x3FFF) - (packed & 1)
            if (packed >> 16) & 0x3FFF or counts[1]:
                params = ("optional or generic", packed, counts[1])
        out["functions"].setdefault((mine[owner], names.get(name_ref, "")), []).append(
            (kinds[kind] if kind < len(kinds) else f"kind {kind}",
             None if bit is None else bool(kind_tag >> bit & 1),
             # ModifierBits is the two bits under StaticBit (object.h, kind_tag).
             None if bit is None else MODIFIERS[kind_tag >> (bit - 2) & 3],
             params))
    return out


#: What a front end from before Dart 2.19 writes that the source does not spell out,
#: by program: a `toString` for each enum, which returns "Tone." and the value's name
#: (seen in the code of every 2.18 build). 2.19 moved that into _Enum.
BEFORE_2_19 = {
    "classic": {("Tone", "toString"): [_f(_R)]},
}


#: And what one from before Dart 2.18 writes for a function that suspends: the body of
#: an async or async* function as a closure `:async_op` of the result and the stack
#: trace, and that of a sync* one as `:sync_op` of the iterator, the exception and the
#: stack trace, made by `:sync_op_gen` (kernel's continuation transformer). 2.18 keeps
#: the body in the function and suspends it with a SuspendState.
_CLOSURE = "ClosureFunction"
BEFORE_2_18 = {
    "classic": {("", ":async_op"): [_f(_CLOSURE, True, "", 2)],
                ("Ledger", ":sync_op"): [_f(_CLOSURE, False, "", 3)],
                ("Ledger", ":sync_op_gen"): [_f(_CLOSURE, False, "", 0)]},
    "natives": {("", ":async_op"): [_f(_CLOSURE, True, "", 2)],
                ("Node", ":sync_op"): [_f(_CLOSURE, False, "", 3)],
                ("Node", ":sync_op_gen"): [_f(_CLOSURE, False, "", 0)]},
}


#: Before 2.17 `:async_op` takes the result, the exception and the stack trace as
#: three optional parameters: one fixed, the closure, in the 14 bits from bit 2 with
#: bit 0 set for it, and 3 in the 14 bits from bit 16.
_ASYNC_OP_2_16 = _f(_CLOSURE, True, "", ("optional or generic", 3 << 16 | 1 << 2 | 1, 0))


#: And what a build from before Dart 2.15 keeps, seen in each 2.14 build: the getter
#: of the `index` field every enum class then declared for itself (2.15 moved the
#: field into _Enum), and the initializer of a static field that starts as a
#: constant, which is two instructions returning the constant.
BEFORE_2_15 = {
    "classic": {("Tone", "get:index"): [_f("ImplicitGetter", False, "", None)],
                ("Ledger", "init:opened"): [_f("FieldInitializer", True, "", 0)]},
}


#: And what one from before Dart 2.14 keeps in a class that extends Struct, seen in
#: each 2.13 build: the constructor the FFI transformer adds to make one from typed
#: data, and the initializer of the `#sizeOf` field it adds.
BEFORE_2_14 = {
    "natives": {("Pt", "Pt.#fromTypedDataBase"): [_f(_C, False, "", 1)],
                ("Pt", "init:#sizeOf"): [_f("FieldInitializer", True, "", 0)]},
}


def disagreements(read: dict, program: str) -> list:
    """Where a reading is not what the source of `program` declares. Empty when every
    class, function, closure and string that is there reads as declared, and each
    thing under "kept" was seen at least once."""
    want, out, seen = EXPECT[program], [], set()
    dart = read.get("dart") or LEVEL
    if _order(dart) < _order(LEVEL):
        gone = {literal for since, _line, literal in DROPPED.get(program, ())
                if _order(dart) < _order(since)}
        older = dict(BEFORE_2_18.get(program, {}) if _order(dart) < (2, 18) else {})
        if ("", ":async_op") in older and _order(dart) < (2, 17):
            older["", ":async_op"] = [_ASYNC_OP_2_16]
        if _order(dart) < (2, 15):
            older.update(BEFORE_2_15.get(program, {}))
        if _order(dart) < (2, 14):
            older.update(BEFORE_2_14.get(program, {}))
        want = dict(want, functions={**want["functions"],
                                     **BEFORE_2_19.get(program, {}), **older},
                    strings=[s for s in want["strings"] if s not in gone])
    if read["static_bit"] is None:
        out.append("no one bit of kind_tag separates static functions from instance "
                   "ones")
    fields, instance = read["top_level_fields"]
    if not fields or instance:
        out.append(f"{instance} of {fields} top-level fields read as instance fields"
                   if fields else "no top-level field found to read the static bit of")
    for name, flags in want["classes"].items():
        got = read["classes"].get(name)
        if name not in read["classes"]:
            out.append(f"class {name}: not found")
        elif got != " ".join(sorted(flags.split())):
            out.append(f"class {name}: declared [{flags}], read [{got}]")
    for (owner, name), got in sorted(read["functions"].items()):
        where = f"{owner}.{name}" if owner else name
        if name.startswith(_SYNTHETIC):
            allowed = want["closures"].get(owner, set())
            for kind, static, modifier, params in got:
                seen.add("closure")
                if kind != "ClosureFunction" or params not in allowed:
                    out.append(f"{where}: a function literal of {sorted(allowed)} "
                               f"parameters, read as {kind} with {params}")
            continue
        declared = want["functions"].get((owner, name))
        if declared is None:
            if "@" not in name and "&" not in owner:
                out.append(f"{where}: read as {got}, and the source declares none")
            continue
        for kind, static, modifier, params in got:
            seen.update((kind, "static" if static else "instance", modifier))
            if not any((kind, static, modifier) == d[:3]
                       and (params is None or d[3] is None or params == d[3])
                       for d in declared):
                out.append(f"{where}: declared {declared}, read "
                           f"{(kind, static, modifier, params)}")
    out += [f"nothing read as {what!r}, which every build so far has kept"
            for what in sorted(set(want["kept"]) - seen)]
    out += [f"string {s!r}: not a tagged entry of the object pool"
            for s in want["strings"] if s not in read["strings"]]
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("flutter", nargs="*", help="Flutter versions, stable or beta")
    ap.add_argument("--registered", action="store_true",
                    help="one Flutter release for the Dart of every registered entry")
    ap.add_argument("--out", help="where the snapshots go (default: a temporary "
                                  "folder, removed at the end)")
    ap.add_argument("--work", help="where the compilers are unpacked")
    ap.add_argument("--keep", action="store_true", help="keep the compilers")
    ap.add_argument("--obfuscate", nargs="*", default=["classic", "ui"],
                    help="programs to build a second time with --obfuscate")
    ap.add_argument("--dwarf", nargs="*", default=["classic"],
                    help="programs to build once more with --dwarf-stack-traces")
    ap.add_argument("--no-verify", action="store_true")
    ap.add_argument("--check", nargs=2, metavar=("FILE", "PROGRAM"),
                    help="hold a build made earlier to the source of PROGRAM")
    ap.add_argument("--source", help="with --check: the file name the build was made "
                                     "from, where it is not PROGRAM.dart")
    args = ap.parse_args(argv)
    if args.check:
        path, program = args.check
        wrong = disagreements(reading(path, args.source or program + ".dart"), program)
        for line in wrong:
            print(line)
        print(f"engine_corpus: {len(wrong)} readings differ from the source")
        return 1 if wrong else 0

    with urllib.request.urlopen(RELEASES, timeout=60) as resp:
        releases = json.load(resp)["releases"]
    wanted = list(args.flutter)
    if args.registered:
        sys.path.insert(0, ROOT)
        from jadart import versions
        for epoch in versions.known_epochs():
            fv = flutter_for(releases, epoch.dart)
            if fv is None:
                print(f"no Flutter release ships Dart {epoch.dart}")
            elif fv not in wanted:
                wanted.append(fv)
    if not wanted:
        ap.print_help()
        return 2
    tmp = None if args.out and args.work else tempfile.mkdtemp(prefix="jadart-engine-")
    out = args.out or os.path.join(tmp, "out")
    work = args.work or os.path.join(tmp, "work")
    bad = 0
    try:
        for flutter in wanted:
            try:
                results = build(flutter, releases, out, work, args.obfuscate, args.keep,
                                args.dwarf)
            except Exception as e:      # one release must not hide the rest
                results = [(flutter, f"{type(e).__name__}: {e}")]
            for path, status in results:
                if status == "ok" and not args.no_verify:
                    status = gates(path)
                    program = os.path.basename(path).split("_")[2]
                    if status == "pass" and program in EXPECT:
                        # An obfuscated build has no names to hold to the source.
                        wrong = disagreements(reading(path, program + ".dart"), program)
                        if wrong:
                            status = (f"gates pass, {len(wrong)} readings differ "
                                      f"from the source: " + "; ".join(wrong[:3]))
                bad += status not in ("ok", "pass")
                print(f"{os.path.basename(path):<44} {status}", flush=True)
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    print(f"engine_corpus: {bad} not passing")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())

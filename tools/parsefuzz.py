#!/usr/bin/env python3
"""Mutation fuzzer for the readers: damages a library or an APK and runs commands on it.

A hostile file must end in a refusal: exit code 0, 1 or 2, within seconds and in bounded
memory. This script takes one good library, makes seeded mutants of it and reports every
mutant on which a command

  crash   raised something that is not a JadartError (exit code 3), or died on a signal
  hang    ran past --timeout seconds
  memory  took more than --max-rss megabytes
  slow    ran more than --slow times as long as the same command on the good file

    python3 tools/parsefuzz.py tests/fixtures/clean/lib/arm64-v8a/libapp.so \\
        --seed 1 --seconds 60

The same seed gives the same mutants. `--layer` picks what is damaged: the ELF tables, a
Mach-O load commands, symbols and export trie, a snapshot header, a cluster stream, the
data image, or the zip around the library (`--layer zip`, which also makes split
bundles). A layer the file does not have is passed over. `--keep DIR` writes each
reported mutant there, and `--replay N` makes mutant N again and prints the traceback.

`--accepted` also lists the mutants every gate of `verify` passed although `classes` or
`strings` printed something else than for the good file. Most are a changed name, which
is a different valid file. One that is not is a parse the gates do not catch.

Each mutant runs in a forked child, so this needs a POSIX system.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import random
import resource
import signal
import struct
import sys
import tempfile
import time
import traceback
import zipfile
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

COMMANDS = ("info", "verify", "classes", "strings")
ELF_LAYERS = ("ehdr", "phdr", "shdr", "sym", "str")
MACHO_LAYERS = ("mhdr", "lcmd", "msym", "mstr", "trie")
SNAPSHOT_LAYERS = ("vmhead", "vmstream", "head", "stream", "rodata", "code", "cut")
LAYERS = ELF_LAYERS + MACHO_LAYERS + SNAPSHOT_LAYERS + ("zip",)

#: Values that sit on the edge of what a width holds, a count or a length.
_INTS = (0, 1, 2, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0x10000,
         0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x100000000, 0x7FFFFFFFFFFFFFFF,
         0x8000000000000000, 0xFFFFFFFFFFFFFFFF)
#: Bytes that matter to the varints of datastream.h: the two end markers and their
#: neighbours.
_BYTES = (0x00, 0x01, 0x3F, 0x40, 0x7F, 0x80, 0x81, 0xBF, 0xC0, 0xC1, 0xFE, 0xFF)


# ------------------------------------------------------------------ the regions

def _elf_tables(data: bytes) -> dict:
    from jadart.elf import Elf
    e = Elf(data)
    out = {"ehdr": [(0, 64 if e.bits == 64 else 52, 1)]}
    if e.bits == 64:
        phoff, = struct.unpack_from("<Q", data, 0x20)
        shoff, = struct.unpack_from("<Q", data, 0x28)
        phent, phnum, shent, shnum = struct.unpack_from("<HHHH", data, 0x36)
    else:
        phoff, shoff = struct.unpack_from("<II", data, 0x1C)
        phent, phnum, shent, shnum = struct.unpack_from("<HHHH", data, 0x2A)
    out["phdr"] = [(phoff, phoff + phent * phnum, phent)]
    out["shdr"] = [(shoff, shoff + shent * shnum, shent)]
    out["sym"] = [(s.offset, s.offset + s.size, 24 if e.bits == 64 else 16)
                  for s in e.sections if s.sh_type in (2, 11)]
    out["str"] = [(s.offset, s.offset + s.size, 1)
                  for s in e.sections if s.sh_type == 3]
    return out


def _macho_tables(data: bytes) -> dict:
    """The tables of a thin Mach-O 64: its header, its load commands, and what
    LC_SYMTAB and the export trie commands point at."""
    ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
    out = {"mhdr": [(0, 32, 4)], "lcmd": [(32, 32 + sizeofcmds, 8)],
           "msym": [], "mstr": [], "trie": []}
    off = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, off)
        if cmd == 0x02:
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, off + 8)
            out["msym"].append((symoff, symoff + nsyms * 16, 16))
            out["mstr"].append((stroff, stroff + strsize, 1))
        elif cmd == 0x80000033:
            at, n = struct.unpack_from("<II", data, off + 8)
            out["trie"].append((at, at + n, 1))
        elif cmd in (0x22, 0x80000022):
            at, n = struct.unpack_from("<II", data, off + 40)
            out["trie"].append((at, at + n, 1))
        off += size
    return out


def regions(data: bytes) -> dict:
    """Where each layer of a library is: name -> list of (start, stop, stride). A
    stride above 1 says the region is a table of that entry size."""
    from jadart.macho import open_container
    from jadart.stream import ReadStream
    out = _elf_tables(data) if data[:4] == b"\x7fELF" else _macho_tables(data)
    e = open_container(data)

    def size_of(sym):
        # Mach-O records no size, and there the image is measured.
        return e.symbols[sym].size or len(e.symbol_bytes(sym))

    for sym, head, stream, rest in (
            ("_kDartVmSnapshotData", "vmhead", "vmstream", None),
            ("_kDartIsolateSnapshotData", "head", "stream", "rodata"),
            ("_kDartSnapshotData", "head", "stream", "rodata")):
        s = e.symbols.get(sym)
        if s is None:
            continue
        at = e.va_to_offset(s.value)
        length, = struct.unpack_from("<q", data, at + 4)
        st = ReadStream(data, at + 52)
        st.read_cstring()
        for _ in range(5):
            st.read_unsigned()
        out[head] = [(at, st.pos, 1)]
        out[stream] = [(st.pos, at + 4 + length, 1)]
        if rest:
            out[rest] = [(at + 4 + length, at + size_of(sym), 1)]
    for sym in ("_kDartIsolateSnapshotInstructions", "_kDartSnapshotText"):
        s = e.symbols.get(sym)
        if s is not None:
            at = e.va_to_offset(s.value)
            out["code"] = [(at, at + min(size_of(sym), 4096), 1)]
    out["cut"] = [(0, len(data), 1)]
    out = {k: [r for r in v if r[1] > r[0]] for k, v in out.items()}
    return {k: v for k, v in out.items() if v}


# ------------------------------------------------------------------ the mutations

def _pick(rng, spans):
    start, stop, stride = rng.choice(spans)
    return start, stop, stride


def mutate(data: bytes, layer: str, spans, rng) -> tuple:
    """One mutant of `data` in `layer`: (bytes, a line that says what was done)."""
    if layer == "cut":
        at = rng.choice((rng.randrange(len(data)), rng.randrange(min(4096, len(data))),
                         len(data) - rng.randrange(1, 4096)))
        at = max(0, min(len(data) - 1, at))
        return data[:at], f"cut at {at:#x}"
    out = bytearray(data)
    said = []
    for _ in range(rng.choice((1, 1, 1, 2, 3))):
        start, stop, stride = _pick(rng, spans)
        if stride > 1:
            said.append(_table_field(out, start, stop, stride, rng))
        else:
            said.append(_stream_bytes(out, start, stop, rng))
    return bytes(out), f"{layer}: " + "; ".join(said)


def _table_field(out, start, stop, stride, rng) -> str:
    """Overwrite one field of one table entry with an edge value."""
    n = (stop - start) // stride
    entry = start + stride * rng.randrange(n)
    width = rng.choice((1, 2, 4, 4, 8, 8))
    at = entry + width * rng.randrange(max(1, stride // width))
    at = min(at, len(out) - width)
    v = rng.choice(_INTS + (len(out), len(out) - 1, len(out) + 1, stop, start,
                            rng.getrandbits(8 * width)))
    v &= (1 << (8 * width)) - 1
    out[at:at + width] = v.to_bytes(width, "little")
    return f"{width}-byte field at {at:#x} = {v:#x}"


def _stream_bytes(out, start, stop, rng) -> str:
    """Damage a run of bytes: the stream has no fields at fixed places."""
    # Early bytes are worth more: counts and tags sit at the front of every region.
    span = stop - start
    at = start + (rng.randrange(span) if rng.random() < 0.5
                  else rng.randrange(min(span, 1 << rng.randrange(1, 14))))
    op = rng.randrange(9)
    if op == 0:
        bit = rng.randrange(8)
        out[at] ^= 1 << bit
        return f"bit {bit} flipped at {at:#x}"
    if op in (1, 2):
        v = rng.choice(_BYTES)
        out[at] = v
        return f"byte at {at:#x} = {v:#x}"
    if op == 3:
        n = min(rng.choice((2, 4, 9, 10, 11, 64, 4096)), stop - at)
        out[at:at + n] = bytes([0x7F]) * n
        return f"{n} continuation bytes at {at:#x}"
    if op == 4:
        n = min(rng.choice((1, 4, 16, 256, 4096)), stop - at)
        out[at:at + n] = bytes(n)
        return f"{n} zero bytes at {at:#x}"
    if op == 5:
        # A big unsigned varint where a small count was: five groups, about 2**34.
        v = rng.choice((0xFFFFFFF, 0x7FFFFFFF, 0xFFFFFFFF, 1 << 34, (1 << 63) - 1))
        enc = bytearray()
        while v > 127:
            enc.append(v & 0x7F)
            v >>= 7
        enc.append(v + 128)
        n = min(len(enc), stop - at)
        out[at:at + n] = enc[:n]
        return f"varint {bytes(enc).hex()} at {at:#x}"
    if op == 6:
        # Remove bytes and pad the region's end, so that everything after it stays put.
        n = min(rng.choice((1, 1, 2, 3, 8)), stop - at)
        out[at:stop] = out[at + n:stop] + bytes(n)
        return f"{n} bytes removed at {at:#x}"
    if op == 7:
        n = min(rng.choice((1, 1, 2, 3, 8)), stop - at)
        fill = bytes(rng.choice(_BYTES) for _ in range(n))
        out[at:stop] = fill + out[at:stop - n]
        return f"{n} bytes {fill.hex()} inserted at {at:#x}"
    n = min(rng.choice((2, 8, 64, 512)), stop - at)
    src = start + rng.randrange(max(1, span - n))
    out[at:at + n] = out[src:src + n]
    return f"{n} bytes copied from {src:#x} to {at:#x}"


# ------------------------------------------------------------------ the zip layer

def _zip_of(members, comment=b"") -> bytes:
    """A zip written by hand, so that every field can lie. `members` is a list of dicts:
    name, data (as stored in the file), method, flags, crc, csize, usize, and `local`, a
    dict of the same keys for the local header where it differs."""
    out = bytearray()
    central = bytearray()
    for m in members:
        name = m["name"].encode() if isinstance(m["name"], str) else m["name"]
        loc = dict(m, **m.get("local", {}))
        lname = loc["name"].encode() if isinstance(loc["name"], str) else loc["name"]
        at = len(out) if m.get("offset") is None else m["offset"]
        out += struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, loc["flags"], loc["method"],
                           0, 0x21, loc["crc"] & 0xFFFFFFFF, loc["csize"] & 0xFFFFFFFF,
                           loc["usize"] & 0xFFFFFFFF, len(lname), 0) + lname
        out += m["data"]
        central += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, m["flags"],
                               m["method"], 0, 0x21, m["crc"] & 0xFFFFFFFF,
                               m["csize"] & 0xFFFFFFFF, m["usize"] & 0xFFFFFFFF,
                               len(name), 0, 0, 0, 0, m.get("attr", 0), at) + name
    cd = len(out)
    out += central
    out += struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(members), len(members),
                       len(central), cd, len(comment)) + comment
    return bytes(out)


def _member(name, payload: bytes, deflate=False) -> dict:
    data = payload
    if deflate:
        c = zlib.compressobj(6, zlib.DEFLATED, -15)
        data = c.compress(payload) + c.flush()
    return {"name": name, "data": data, "method": 8 if deflate else 0, "flags": 0,
            "crc": zlib.crc32(payload), "csize": len(data), "usize": len(payload)}


def _zip_inner(payload: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        z.writestr("lib/arm64-v8a/libapp.so", payload)
        z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
    return buf.getvalue()


def zip_tricks(payload: bytes):
    """Yields (what, bytes) for each archive layout a reader has to answer for, each
    made when it is asked for. `payload` is the good library."""
    lib = "lib/arm64-v8a/libapp.so"
    good = _member(lib, payload)
    small = payload[:4096]

    def add(what, members, **kw):
        return what, _zip_of(members, **kw)

    yield add("stored", [good])
    yield add("deflated", [_member(lib, payload, deflate=True)])
    yield add("two entries of one name, the decoy last", [good, _member(lib, small)])
    yield add("two entries of one name, the decoy first", [_member(lib, small), good])
    yield add("local header names another file",
              [dict(good, local={"name": "x" * len(lib)})])
    yield add("local header says deflated", [dict(good, local={"method": 8})])
    yield add("unknown compression method 99", [dict(good, method=99)])
    yield add("method 14 (lzma)", [dict(good, method=14)])
    yield add("method 12 (bzip2), not bzip2 data", [dict(good, method=12)])
    yield add("encryption flag set", [dict(good, flags=1)])
    yield add("strong encryption flag set", [dict(good, flags=0x41)])
    yield add("data descriptor flag, sizes zero in the local header",
        [dict(good, flags=8, local={"crc": 0, "csize": 0, "usize": 0})])
    yield add("wrong crc", [dict(good, crc=good["crc"] ^ 1)])
    yield add("declared size 4 GB - 1", [dict(good, usize=0xFFFFFFFF)])
    yield add("declared size 2 GB, deflated", [dict(_member(lib, payload, deflate=True),
                                              usize=0x7FFFFFFF)])
    yield add("declared size 0", [dict(good, usize=0, csize=0)])
    yield add("declared size one short", [dict(good, usize=len(payload) - 1,
                                         csize=len(payload) - 1)])
    yield add("compressed size past the end", [dict(good, csize=len(payload) * 2,
                                              usize=len(payload) * 2)])
    yield add("local header offset past the end", [dict(good, offset=0x7FFFFFF0)])
    bomb = zlib.compressobj(9, zlib.DEFLATED, -15)
    zeros = bomb.compress(bytes(64 << 20)) + bomb.flush()
    yield add("deflate bomb, 64 MB of zeros declared as 64 MB",
        [{"name": lib, "data": zeros, "method": 8, "flags": 0, "crc": 0,
          "csize": len(zeros), "usize": 64 << 20}])
    yield add("deflate bomb declared as the library's size",
        [{"name": lib, "data": zeros, "method": 8, "flags": 0,
          "crc": zlib.crc32(payload), "csize": len(zeros), "usize": len(payload)}])
    yield add("several ABIs", [_member("lib/x86_64/libapp.so", small),
                         _member("lib/armeabi-v7a/libapp.so", small), good])
    yield add("a decoy named notlibapp.so first",
              [_member("lib/arm64-v8a/notlibapp.so", small), good])
    yield add("a decoy under assets",
              [_member("assets/arm64-v8a/libapp.so", small), good])
    yield add("renamed library", [_member("lib/arm64-v8a/libfoo.so", payload),
                            _member("lib/arm64-v8a/libflutter.so", small)])
    yield add("an AAB", [_member("base/lib/arm64-v8a/libapp.so", payload),
                   _member("BundleConfig.pb", b"\x0a\x00")])
    inner = _zip_inner(payload)
    yield add("an XAPK: the library in a split inside",
        [_member("base.apk", _zip_of([_member("AndroidManifest.xml", b"\x03\x00")])),
         _member("config.arm64_v8a.apk", inner),
         _member("manifest.json", b"{}")])
    yield add("an APKM: the split deflated",
        [_member("split_config.arm64_v8a.apk", inner, deflate=True),
         _member("info.json", b"{}")])
    yield add("an IPA",
              [_member("Payload/Runner.app/Frameworks/App.framework/App", payload)])
    yield add("a macOS app: App is a link to Versions/A/App",
        [dict(_member("X.app/Contents/Frameworks/App.framework/App",
                      b"Versions/Current/App"), attr=0o120777 << 16),
         _member("X.app/Contents/Frameworks/App.framework/Versions/A/App", payload)])
    yield add("an empty name", [_member("", payload), good])
    yield add("a comment that holds an end record", [good],
        comment=struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0, 0, 0, 0, 0))
    yield add("page aligned: 4 KB of padding before the data",
        [dict(good, data=good["data"])])
    yield add("no members", [])
    many = [_member(f"lib/arm64-v8a/{i:05d}libapp.so", b"") for i in range(60000)]
    yield add("60000 empty members that end in libapp.so", many)
    yield "bytes before the archive", b"\x7fELF" + bytes(60) + _zip_of([good])
    yield "a library with a zip appended", payload + _zip_of(
        [_member("readme.txt", b"hello")])


def zip_mutant(payload: bytes, rng) -> tuple:
    """A random field of the directory, a local header or the end record of a good
    archive overwritten."""
    good = _zip_of([_member("lib/arm64-v8a/libapp.so", payload,
                            deflate=rng.random() < 0.5),
                    _member("assets/flutter_assets/AssetManifest.json", b"{}")])
    out = bytearray(good)
    eocd = good.rindex(b"PK\x05\x06")
    cd = good.index(b"PK\x01\x02")
    heads = [(0, 30 + 23, "local header"), (cd, eocd, "directory"),
             (eocd, len(good), "end record")]
    said = []
    for _ in range(rng.choice((1, 1, 2))):
        start, stop, what = rng.choice(heads)
        width = rng.choice((1, 2, 2, 4, 4))
        at = rng.randrange(start, stop - width + 1)
        v = rng.choice(_INTS + (len(good), cd, eocd, rng.getrandbits(8 * width)))
        v &= (1 << (8 * width)) - 1
        out[at:at + width] = v.to_bytes(width, "little")
        said.append(f"{what} +{at - start}: {width} bytes = {v:#x}")
    return bytes(out), "zip: " + "; ".join(said)


# ------------------------------------------------------------------ running one

def _child(path, commands, wfd, max_rss_mb, out_dir):
    """Run each command on `path` and write what happened as one JSON line."""
    os.environ["JADART_DEBUG"] = "1"
    os.environ.pop("JADART_SERVER", None)
    limit = (max_rss_mb * 4) << 20
    try:
        # Above the reporting line, so that a mutant just over it is measured and one
        # far over it is stopped before the machine pays for it.
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    except (ValueError, OSError):
        pass
    from jadart import cli
    devnull = os.open(os.devnull, os.O_WRONLY)
    os.dup2(devnull, 2)
    rows = []
    for cmd in commands:
        capture = os.path.join(out_dir, f"out.{os.getpid()}")
        fd = os.open(capture, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.dup2(fd, 1)
        os.close(fd)
        sys.stdout = os.fdopen(os.dup(1), "w", errors="backslashreplace")
        sys.stderr = os.fdopen(os.dup(2), "w", errors="backslashreplace")
        row = {"cmd": cmd}
        t0 = time.perf_counter()
        try:
            row["code"] = cli.main([cmd, path])
        except SystemExit as e:
            row["code"] = e.code if isinstance(e.code, int) else 2
        except BaseException as e:                              # noqa: BLE001
            tb = traceback.extract_tb(e.__traceback__)
            own = [f for f in tb if os.sep + "jadart" + os.sep in f.filename] or tb
            last = own[-1]
            row["code"] = 3
            row["error"] = type(e).__name__
            row["where"] = f"{os.path.basename(last.filename)}:{last.lineno}"
            row["message"] = str(e)[:200]
            row["trace"] = "".join(traceback.format_exception(type(e), e,
                                                              e.__traceback__))[-3000:]
        row["seconds"] = round(time.perf_counter() - t0, 3)
        try:
            sys.stdout.flush()
        except Exception:                                       # noqa: BLE001
            pass
        with open(capture, "rb") as fh:
            row["out"] = hashlib.sha256(fh.read()).hexdigest()[:16]
        os.unlink(capture)
        rows.append(row)
        if row["code"] == 2 and cmd == "info":
            break                # the header was refused; no command gets further
    os.write(wfd, json.dumps(rows).encode())
    os._exit(0)


def run_one(path, commands, timeout, max_rss_mb, out_dir) -> dict:
    """{rows, seconds, rss_mb, hang, signal} for one file, run in a child."""
    rfd, wfd = os.pipe()
    t0 = time.perf_counter()
    pid = os.fork()
    if pid == 0:
        os.close(rfd)
        try:
            _child(path, commands, wfd, max_rss_mb, out_dir)
        finally:
            os._exit(70)
    os.close(wfd)
    hang = False
    deadline = t0 + timeout
    while True:
        done, status, usage = os.wait4(pid, os.WNOHANG)
        if done:
            break
        if time.perf_counter() > deadline:
            os.kill(pid, signal.SIGKILL)
            _, status, usage = os.wait4(pid, 0)
            hang = True
            break
        time.sleep(0.005)
    chunks = []
    while True:
        b = os.read(rfd, 1 << 16)
        if not b:
            break
        chunks.append(b)
    os.close(rfd)
    try:
        rows = json.loads(b"".join(chunks) or b"[]")
    except ValueError:
        rows = []
    return {"rows": rows, "seconds": time.perf_counter() - t0,
            # Linux counts it in kilobytes, macOS in bytes.
            "rss_mb": usage.ru_maxrss // (1 << 20 if sys.platform == "darwin" else 1024),
            "hang": hang,
            "signal": os.WTERMSIG(status) if os.WIFSIGNALED(status) and not hang else 0}


def judge(res, base, timeout, max_rss_mb, slow) -> list:
    """The findings of one run: (kind, key, detail). `key` groups equal faults."""
    found = []
    if res["hang"]:
        cmd = COMMANDS[min(len(res["rows"]), len(COMMANDS) - 1)]
        found.append(("hang", f"hang in {cmd}", f"over {timeout} s"))
    if res["signal"]:
        found.append(("crash", f"signal {res['signal']}", "the child died"))
    if res["rss_mb"] > max_rss_mb:
        found.append(("memory", "memory", f"{res['rss_mb']} MB"))
    for row in res["rows"]:
        if row["code"] not in (0, 1, 2):
            key = f"{row.get('error', 'exit')} at {row.get('where', row['code'])}"
            found.append(("crash", key, f"{row['cmd']}: {row.get('message', '')}"))
        ref = base.get(row["cmd"])
        if ref and row["seconds"] > max(2.0, slow * ref["seconds"]):
            found.append(("slow", f"slow {row['cmd']}",
                          f"{row['seconds']} s against {ref['seconds']} s"))
    return found


def accepted_differently(res, base) -> bool:
    by = {r["cmd"]: r for r in res["rows"]}
    if by.get("verify", {}).get("code") != 0:
        return False
    return any(by[c]["code"] == 0 and by[c]["out"] != base[c]["out"]
               for c in ("classes", "strings") if c in by and c in base)


# ------------------------------------------------------------------ the loop

def mutants(data: bytes, layers, seed: int):
    """An endless, seeded stream of (number, what, bytes, suffix)."""
    spans = regions(data)
    usable = [name for name in layers if name == "zip" or name in spans]
    if not usable:
        raise SystemExit(f"none of the layers {', '.join(layers)} is in this file")
    tricks = zip_tricks(data)
    n = 0
    while True:
        rng = random.Random(f"{seed}:{n}")
        layer = usable[n % len(usable)]
        if layer == "zip":
            trick = next(tricks, None)
            if trick is not None:
                yield n, f"zip trick: {trick[0]}", trick[1], ".apk"
            else:
                blob, what = zip_mutant(data, rng)
                yield n, what, blob, ".apk"
        else:
            blob, what = mutate(data, layer, spans[layer], rng)
            yield n, what, blob, ".so"
        n += 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("library", help="a good libapp.so to damage")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--seconds", type=float, default=60, help="how long to run")
    ap.add_argument("--count", type=int, help="stop after this many mutants")
    ap.add_argument("--layer", action="append", choices=LAYERS,
                    help="what to damage; may be given more than once (default: all "
                         "but zip)")
    ap.add_argument("--commands", default=",".join(COMMANDS))
    ap.add_argument("--timeout", type=float, default=30,
                    help="seconds one mutant may take for all commands")
    ap.add_argument("--max-rss", type=int, default=1024, help="megabytes")
    ap.add_argument("--slow", type=float, default=8,
                    help="report a command this many times slower than on the good file")
    ap.add_argument("--keep", help="write each reported mutant to this directory")
    ap.add_argument("--replay", type=int, help="make this mutant again and show it")
    ap.add_argument("--accepted", action="store_true",
                    help="list mutants that pass verify and print something else")
    ap.add_argument("-j", "--json", action="store_true")
    args = ap.parse_args(argv)

    with open(args.library, "rb") as fh:
        data = fh.read()
    layers = tuple(args.layer or LAYERS[:-1])
    commands = tuple(c for c in args.commands.split(",") if c)
    work = tempfile.mkdtemp(prefix="parsefuzz.")
    try:
        return _loop(args, data, layers, commands, work)
    finally:
        for name in os.listdir(work):
            os.unlink(os.path.join(work, name))
        os.rmdir(work)


def _loop(args, data, layers, commands, work) -> int:
    base_res = run_one(args.library, commands, args.timeout, args.max_rss, work)
    base = {r["cmd"]: r for r in base_res["rows"]}
    if any(r["code"] != 0 for r in base_res["rows"]) or len(base) != len(commands):
        print(f"{args.library}: not a good file to start from: "
              f"{[(r['cmd'], r['code']) for r in base_res['rows']]}", file=sys.stderr)
        return 2

    groups: dict = {}
    accepted = []
    codes: dict = {}
    ran = 0
    stop_at = time.perf_counter() + args.seconds
    for n, what, blob, suffix in mutants(data, layers, args.seed):
        if args.replay is not None:
            if n < args.replay:
                continue
            if n > args.replay:
                break
        elif (args.count is not None and ran >= args.count) or (
                args.count is None and time.perf_counter() > stop_at):
            break
        path = os.path.join(work, "mutant" + suffix)
        with open(path, "wb") as fh:
            fh.write(blob)
        res = run_one(path, commands, args.timeout, args.max_rss, work)
        ran += 1
        last = res["rows"][-1]["code"] if res["rows"] else "none"
        codes[last] = codes.get(last, 0) + 1
        found = judge(res, base, args.timeout, args.max_rss, args.slow)
        if args.replay is not None:
            print(f"mutant {n}: {what}")
            for row in res["rows"]:
                print(f"  {row['cmd']}: exit {row['code']} in {row['seconds']} s")
                if row.get("trace"):
                    print(row["trace"])
            print(f"  {res['rss_mb']} MB" + (", hang" if res["hang"] else ""))
        for kind, key, detail in found:
            g = groups.setdefault((kind, key), {"kind": kind, "key": key, "count": 0,
                                                "first": n, "what": what,
                                                "detail": detail})
            g["count"] += 1
            if args.keep and g["count"] == 1:
                os.makedirs(args.keep, exist_ok=True)
                with open(os.path.join(args.keep, f"s{args.seed}-{n}{suffix}"),
                          "wb") as fh:
                    fh.write(blob)
        if args.accepted and accepted_differently(res, base):
            accepted.append({"mutant": n, "what": what})
        os.unlink(path)

    report = {"seed": args.seed, "mutants": ran, "last_exit_codes": codes,
              "findings": sorted(groups.values(), key=lambda g: (g["kind"], g["key"]))}
    if args.accepted:
        report["accepted"] = accepted
    if args.json:
        print(json.dumps(report, indent=1, sort_keys=True))
    else:
        print(f"{ran} mutants, seed {args.seed}; exit code of the last command run: "
              + ", ".join(f"{k}: {v}" for k, v in sorted(codes.items(), key=str)))
        for g in report["findings"]:
            print(f"{g['kind']:6} {g['key']}  x{g['count']}\n"
                  f"       first: mutant {g['first']} ({g['what']})\n"
                  f"       {g['detail']}")
        for a in accepted:
            print(f"accepted, prints something else: mutant {a['mutant']} "
                  f"({a['what']})")
        if not report["findings"]:
            print("no crash, hang, memory or slow finding")
    return 1 if groups else 0


if __name__ == "__main__":
    sys.exit(main())

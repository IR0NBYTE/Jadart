"""plant.py: write generated arm64 programs over real function bodies of a copy of the
clean fixture, so that every decompiler reads them and the truth is exact.

  plant.py gen SEED N OUTDIR      N non-throwing programs from gen.py, seed SEED (needs
                                  a clang that assembles arm64 Mach-O, so macOS)
  plant.py replay PROGRAMS OUTDIR the programs of programs/seed_*.json.gz, already
                                  assembled, planted at the hosts their rows record
                                  (no clang, so any machine)
  plant.py calib OUTDIR           the calibration plants (calibrate.py reads them)

OUTDIR gets libapp.so (the planted copy) and planted.json: one row per body with the
host pc, host size, host name, program source, its machine code (hex, calls still
pointing at the placeholder) and the callee pc every `bl` was pointed at. The original
fixture is never written. Calls are pointed at one real, small function of the fixture.
"""
import sys, os, struct, json, random, pickle, subprocess, gzip
HERE = os.path.dirname(os.path.abspath(__file__))
FW = os.environ.get("JADART_FW", os.path.join(HERE, "..", "framework"))
sys.path.insert(0, FW)
from jadart.disasm import load_instructions
FIXTURE = os.path.join(HERE, "..", "flubench", "artifacts", "clean", "lib", "arm64-v8a", "libapp.so")
BRK = struct.pack("<I", 0xD4200000)
BL = 0x94000000


def calib_programs():
    """Each calibration plant isolates one spelling: a register, a load, a store, a call."""
    P = []
    for n in list(range(0, 15)) + [16, 17, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28]:
        P.append((f"reg_x{n}", f"mov x0, x{n}\nret"))
    for b in (1, 5, 6, 20):
        for k in (7, 0xf, 0x17, 0x1f, 0x27):
            P.append((f"load_x{b}_{k:#x}", f"ldur x0, [x{b}, #{k}]\nret"))
            P.append((f"store_x{b}_{k:#x}", f"stur x2, [x{b}, #{k}]\nret"))
    pro, epi = "stp x29, x30, [x15, #-16]!\nmov x29, x15\n", "mov x15, x29\nldp x29, x30, [x15], #16\n"
    P.append(("call_noarg", pro + "bl STUB\n" + epi + "ret"))
    P.append(("call_x1", pro + "mov x1, x3\nbl STUB\n" + epi + "ret"))
    P.append(("call_ret", pro + "mov x1, x3\nbl STUB\nmov x19, x0\n" + epi + "mov x0, x19\nret"))
    P.append(("call_two", pro + "bl STUB\nmov x23, x0\nmov x1, x23\nbl STUB\n" + epi + "add x0, x23, x0\nret"))
    P.append(("add_imm", "add x0, x1, #8\nret"))
    P.append(("add_reg", "add x0, x1, x2\nret"))
    P.append(("eor_reg", "eor x0, x1, x2\nret"))
    P.append(("and_imm", "and x0, x1, #3\nret"))
    P.append(("mov_imm", "mov x0, #7\nret"))
    P.append(("cbz", "cbz x1, L1\nmov x0, x2\nret\nL1:\nmov x0, x3\nret"))
    P.append(("cbnz", "cbnz x1, L1\nmov x0, x2\nret\nL1:\nmov x0, x3\nret"))
    P.append(("tbz", "tbz w1, #3, L1\nmov x0, x2\nret\nL1:\nmov x0, x3\nret"))
    for c in ("eq", "ne", "lt", "ge"):
        P.append((f"cmp_{c}", f"cmp x1, x2\nb.{c} L1\nmov x0, x3\nret\nL1:\nmov x0, x4\nret"))
    P.append(("loop", "and x19, x1, #3\nmov x0, #0\nL1:\ncbz x19, L2\nsub x19, x19, #1\nadd x0, x0, x2\nb L1\nL2:\nret"))
    P.append(("store_loop", "and x19, x1, #3\nL1:\ncbz x19, L2\nsub x19, x19, #1\nstur x19, [x20, #7]\nb L1\nL2:\nret"))
    return [dict(src=s.replace("L1", f"Lc{i}_1").replace("L2", f"Lc{i}_2"), throws=[], label=lab)
            for i, (lab, s) in enumerate(P)]


def assemble(progs, wd):
    sys.path.insert(0, HERE)
    from asm import assemble as asm
    os.makedirs(wd, exist_ok=True)
    codes = asm([p["src"].replace("bl STUB", ".long 0x94000000") for p in progs], wd)
    for p, c in zip(progs, codes):
        p["code"] = c


def _fixture():
    """(image, its bytes to plant into, where its text starts in them, function names)."""
    image, fr, hdr = load_instructions(FIXTURE)
    data = bytearray(open(FIXTURE, "rb").read())
    text = bytes(image.text)
    base = bytes(data).find(text[:4096])
    assert base > 0 and bytes(data).find(text[:4096], base + 1) < 0, "text not located uniquely"
    named = {ref: fr.names.get(nr, "") for ref, nr, ow, kt in fr.functions}
    return image, data, base, named


def _put(data, base, code, pc, size, callee):
    """Write `code` over the body at `pc`, each `bl` pointed at `callee`, then brk."""
    code = bytearray(code)
    for k in range(0, len(code), 4):
        if struct.unpack_from("<I", code, k)[0] == BL:
            delta = (callee - (pc + k)) // 4
            struct.pack_into("<I", code, k, BL | (delta & 0x03FFFFFF))
    data[base + pc: base + pc + size] = bytes(code) + BRK * ((size - len(code)) // 4)


def _write(outdir, data, planted):
    os.makedirs(outdir, exist_ok=True)    # a replay that stops makes no folder
    lib = os.path.join(outdir, "libapp.so")
    open(lib, "wb").write(data)
    json.dump(planted, open(os.path.join(outdir, "planted.json"), "w"), indent=0)
    return lib


def plant(progs, outdir):
    image, data, base, named = _fixture()
    hosts = sorted((cr for ref, cr in image.code_ranges.items() if named.get(ref) and cr.size >= 400),
                   key=lambda c: c.pc_offset)
    callee = min((cr for ref, cr in image.code_ranges.items() if named.get(ref) and 16 <= cr.size <= 64),
                 key=lambda c: c.pc_offset)
    assert len(progs) <= len(hosts), (len(progs), len(hosts))
    step = len(hosts) // len(progs)
    planted = []
    for i, (p, cr) in enumerate(zip(progs, hosts[::step])):
        assert len(p["code"]) + 4 <= cr.size
        _put(data, base, p["code"], cr.pc_offset, cr.size, callee.pc_offset)
        planted.append(dict(id=i, pc=cr.pc_offset, size=cr.size, name=named[cr.owner_ref],
                            owner=cr.owner_ref, src=p["src"], code=p["code"].hex(),
                            label=p.get("label", ""), callee=callee.pc_offset,
                            callee_name=named[callee.owner_ref], text_file_offset=base))
    lib = _write(outdir, data, planted)
    print(f"planted {len(planted)} bodies in {lib}; calls go to {callee.pc_offset:#x} {named[callee.owner_ref]}")
    return planted


class ReplayError(Exception):
    """A recorded row whose host is no longer where, or what, the row says."""


def replay(rows, outdir):
    """Plant recorded rows where they say: each at its own pc, size and callee.

    Working the hosts out again, every named range of 400 bytes or more and then every
    Nth, made any change to the loader that adds, drops or renames one code range move
    every host after it, and the recorded seeds could not be scored at all (#598). So
    each host is checked instead: a range of the recorded size, under the recorded
    name, still starts at the recorded pc of this fixture, and so does the callee. The
    first row that does not hold is named, and nothing is written. planted.json is the
    recorded rows themselves."""
    image, data, base, named = _fixture()
    starts = {}                      # pc -> {(size, name)}: two functions may share code
    for cr in image.code_ranges.values():
        starts.setdefault(cr.pc_offset, set()).add((cr.size, named.get(cr.owner_ref, "")))

    def at(pc, size, name):
        there = starts.get(pc)
        if not there:
            return "no code range starts there"
        if any(nm == name and size in (None, sz) for sz, nm in there):
            return None
        return "the range there is " + ", ".join(f"{nm!r}, {sz} bytes"
                                                 for sz, nm in sorted(there))

    if not rows:
        raise ReplayError("no rows to plant")
    keys = ("id", "name", "pc", "size", "code", "callee", "callee_name",
            "text_file_offset")
    planted = {}                     # pc -> id of the row planted there
    for i, r in enumerate(rows):
        lost = [k for k in keys if k not in r]
        if lost:
            raise ReplayError(f"row {i} of the file has no {', '.join(lost)}")
        where = f"row {r['id']}: {r['name']!r} at {r['pc']:#x}, {r['size']} bytes"
        if r["pc"] in planted:
            raise ReplayError(f"{where}: row {planted[r['pc']]} is planted there too")
        planted[r["pc"]] = r["id"]
        if r["text_file_offset"] != base:
            raise ReplayError(f"{where}: text recorded at file offset "
                              f"{r['text_file_offset']:#x}, this fixture has it at "
                              f"{base:#x}")
        why = at(r["pc"], r["size"], r["name"])
        if why:
            raise ReplayError(f"{where}: {why}")
        why = at(r["callee"], None, r["callee_name"])
        if why:
            raise ReplayError(f"{where}: callee {r['callee_name']!r} at "
                              f"{r['callee']:#x}: {why}")
        try:
            code = bytes.fromhex(r["code"])
        except ValueError:
            raise ReplayError(f"{where}: its code is not hex") from None
        if len(code) % 4:
            raise ReplayError(f"{where}: {len(code)} bytes of code are not whole words")
        if len(code) + 4 > r["size"]:
            raise ReplayError(f"{where}: {len(code)} bytes of code do not fit")
        _put(data, base, code, r["pc"], r["size"], r["callee"])
    lib = _write(outdir, data, rows)
    print(f"planted {len(rows)} recorded bodies in {lib}")
    return rows


def main():
    mode = sys.argv[1]
    if mode == "replay":
        rows = json.load(gzip.open(sys.argv[2], "rt"))
        out = sys.argv[3]
        try:
            replay(rows, out)
        except ReplayError as e:
            sys.exit(f"plant.py replay: {e}")
        return
    if mode == "calib":
        out = sys.argv[2]
        os.makedirs(out, exist_ok=True)
        progs = calib_programs()
        assemble(progs, os.path.join(out, "asm"))
    else:
        seed, n, out = int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
        os.makedirs(out, exist_ok=True)
        pk = os.path.join(out, f"gen_{seed}.pkl")
        # gen.py draws throwing programs too; ask for enough to keep N without a throw
        subprocess.run([sys.executable, os.path.join(HERE, "gen.py"), str(seed), str(int(n * 2.2)), pk], check=True)
        progs = [p for p in pickle.load(open(pk, "rb")) if not p["throws"] and len(p["code"]) <= 380][:n]
        assert len(progs) == n, len(progs)
    plant(progs, out)


if __name__ == "__main__":
    main()

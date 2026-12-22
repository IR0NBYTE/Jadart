"""Find each planted function's text in a tool's whole-library output. One function per
tool; each returns {planted id: text} and leaves out the ids it cannot find, so a
function the tool never printed is counted missing, not skipped."""
import os, re, glob


def _block(lines, i):
    """Lines i.. up to the brace that closes the one opened on line i."""
    depth, out = 0, []
    for ln in lines[i:]:
        out.append(ln)
        # Strings and comments in one pass: `"://"` opens no comment (#600).
        code = re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|//.*", "''", ln)
        depth += code.count("{") - code.count("}")
        if depth <= 0 and len(out) > 0 and "{" in "".join(out):
            break
    return "\n".join(out)


def _files(root, ext):
    return sorted(glob.glob(os.path.join(root, "**", "*" + ext), recursive=True))


def jadart(outdir, rows, text_va):
    """Also the tree `export --dart` writes, whose header says `async` of a body that
    awaits: the text comes back as printed, which is what fmt.py parses."""
    want = {p["pc"] + text_va: p["id"] for p in rows}
    got = {}
    hdr = re.compile(r"^\s*\S.*\)(?: async)? \{  // 0x([0-9a-f]+), (\d+) bytes")
    for f in _files(os.path.join(outdir, "sources"), ".dart"):
        lines = open(f, errors="replace").read().split("\n")
        for i, ln in enumerate(lines):
            m = hdr.match(ln)
            if m and int(m.group(1), 16) in want:
                got[want[int(m.group(1), 16)]] = _block(lines, i)
    return got


def aotopsy(outdir, rows, text_va):
    want = {p["pc"]: p["id"] for p in rows}
    got = {}
    hdr = re.compile(r"^\s*dynamic [\w$]*?_([0-9a-f]+)\(")
    for f in _files(os.path.join(outdir, "dart"), ".dart"):
        lines = open(f, errors="replace").read().split("\n")
        for i, ln in enumerate(lines):
            m = hdr.match(ln)
            if m and int(m.group(1), 16) in want:
                got[want[int(m.group(1), 16)]] = _block(lines, i)
    return got


def dae(outdir, rows, text_va):
    """dae prints no address on a body's header. Each body is preceded, in the same file,
    by a `// NAME` / `// raw disassembly:` block whose first line carries the entry
    address; the k-th such block of a name belongs to the k-th body of that name."""
    want = {p["pc"] + text_va: p for p in rows}
    got = {}
    for f in _files(os.path.join(outdir), ".dart"):
        lines = open(f, errors="replace").read().split("\n")
        raw = {}
        for i in range(len(lines) - 2):
            if lines[i + 1] == "// raw disassembly:" and lines[i].startswith("// "):
                m = re.match(r"^//  (0x[0-9a-f]+):", lines[i + 2])
                if m:
                    raw.setdefault(lines[i][3:].strip(), []).append(int(m.group(1), 16))
        seen = {}
        for i, ln in enumerate(lines):
            m = re.match(r"^dynamic ([\w$]+)\(.*\) \{$", ln)
            if not m:
                continue
            name = m.group(1)
            k = seen.get(name, 0)
            seen[name] = k + 1
            vas = raw.get(name, [])
            if k < len(vas) and vas[k] in want:
                got[want[vas[k]]["id"]] = _block(lines, i)
    return got


def flutterdec(outdir, rows, text_va):
    want = {p["pc"] + text_va: p["id"] for p in rows}
    got = {}
    for f in glob.glob(os.path.join(outdir, "pseudocode", "*_sub_*.dartpseudo")):
        va = int(f.rsplit("_sub_", 1)[1].split(".")[0], 16)
        if va in want:
            got[want[va]] = open(f, errors="replace").read()
    return got


def flutterdec_blutter(outdir, rows, text_va):
    """With names from Blutter a file is called `ID_NAME.dartpseudo` and no address is in
    it. `--emit-asm` writes `asm/ID_NAME.s` too, whose first line starts with one."""
    want = {p["pc"] + text_va: p["id"] for p in rows}
    got = {}
    for f in _files(os.path.join(outdir, "asm"), ".s"):
        with open(f, errors="replace") as fh:
            m = re.match(r"0x([0-9a-f]+): ", fh.readline())
        if m and int(m.group(1), 16) in want:
            body = os.path.join(outdir, "pseudocode",
                                os.path.basename(f)[:-2] + ".dartpseudo")
            got[want[int(m.group(1), 16)]] = open(body, errors="replace").read()
    return got


def disasm(outdir, rows, text_va):
    """The baseline needs no tool output: it is the planted words, disassembled."""
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    got = {}
    for p in rows:
        code = bytes.fromhex(p["code"])
        got[p["id"]] = "\n".join(f"{i.address:#x}: {i.mnemonic} {i.op_str}".rstrip()
                                 for i in md.disasm(code, p["pc"] + text_va))
    return got


TOOLS = dict(jadart=jadart, jadart_dart=jadart, aotopsy=aotopsy, dae=dae,
             flutterdec=flutterdec, flutterdec_default=flutterdec,
             flutterdec_blutter=flutterdec_blutter,
             flutterdec_blutter_default=flutterdec_blutter, disasm=disasm)

"""Find each planted function's text in a tool's whole-library output. One function per
tool; each returns {planted id: text} and leaves out the ids it cannot find, so a
function the tool never printed is counted missing, not skipped."""
import os, re, glob
from adapters.aotopsy import FIELDS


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
    code = {p["pc"]: p.get("code", "") for p in rows}
    got = {}
    hdr = re.compile(r"^\s*dynamic [\w$]*?_([0-9a-f]+)\(")
    for f in _files(os.path.join(outdir, "dart"), ".dart"):
        lines = open(f, errors="replace").read().split("\n")
        for i, ln in enumerate(lines):
            m = hdr.match(ln)
            if m and int(m.group(1), 16) in want:
                pc = int(m.group(1), 16)
                got[want[pc]] = aotopsy_fields(_block(lines, i), pc, code)
    return got


def _touched(code):
    """The displacements of the `ldur` and `stur` of a 64-bit register in `code` (hex)."""
    words = [int.from_bytes(bytes.fromhex(code[k:k + 8]), "little")
             for k in range(0, len(code), 8)]
    return {w >> 12 & 0x1FF for w in words if w & 0xFFA00C00 == 0xF8000000}


def aotopsy_fields(text, pc, code):
    """AOTopsy's text with a field it prints by name as `fN`, the way it prints the rest:
    N is the one place the field of that name can be at that the program touches and the
    text does not give by number. Where there is none or more than one the name stays and
    is unknown. `code`: pc -> hex, of the planted programs; an accessor planted over
    touches what is planted there (#600)."""
    here = _touched(code[pc])

    def offset(m):
        at = re.search(r"[^_]_([0-9a-f]{2,6})$", m.group(1))
        at = int(at.group(1), 16) if at else None
        may = _touched(code[at]) if at in code else FIELDS.get(m.group(1), ())
        may = here & set(may)
        base = re.search(r"[\w.]*$", text[max(0, m.start() - 80):m.start()]).group()
        if len(may) > 1 and base:
            may -= {int(n or 7) for n in re.findall(
                rf"(?<![\w.]){re.escape(base)}\.(?:f(\d+)|type_arguments_field)\b", text)}
        return f".f{may.pop()}" if len(may) == 1 else m.group()
    return re.sub(r"\.(\w+)\b(?!\()", offset, text)


def dae(outdir, rows, text_va):
    """dae prints no address on a body's header. Each body is preceded, in the same file,
    by a `// NAME` / `// raw disassembly:` block whose first line carries the entry
    address; the k-th such block of a name belongs to the k-th body of that name."""
    want = {p["pc"] + text_va: p for p in rows}
    got = {}
    for f in _files(os.path.join(outdir), ".dart"):
        lines = open(f, errors="replace").read().split("\n")
        raw, listed = {}, {}
        for ln in lines:
            m = re.match(r"^//  (0x[0-9a-f]+): (\S+)", ln)
            if m:
                listed[int(m.group(1), 16)] = m.group(2)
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
                got[want[vas[k]]["id"]] = dae_jumps(_block(lines, i), listed)
    return got


def dae_jumps(text, listed):
    """dae's text with a jump to an instruction that prints nothing, folded into a later
    line or dead, sent on to the next line of the code that is printed. A branch is not
    passed: the text leaves out where it goes. `listed`: address -> mnemonic (#600)."""
    tags = {int(x, 16) for x in re.findall(r"// (0x[0-9a-f]+)\s*$", text, re.M)}

    def on(m):
        at = int(m.group(1), 16)
        while at not in tags and re.match(r"(?!b|cbn?z|tbn?z|ret)\w", listed.get(at, "")):
            at += 4
        return f"gotoLabel({at:#x})" if at in tags else m.group()
    return re.sub(r"gotoLabel\((0x[0-9a-f]+)\)", on, text)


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

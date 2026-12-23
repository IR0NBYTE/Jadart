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


TOOLS = dict(jadart=jadart, jadart_dart=jadart, disasm=disasm)

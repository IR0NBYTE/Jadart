"""Assemble arm64 text with the host clang; return list of functions as word lists.
Functions are separated in the source by a line `.long 0xdeadbeef`."""
import subprocess, struct, os, tempfile, sys
SEP = 0xDEADBEEF
def assemble(funcs, workdir):
    """funcs: list of asm text (one per function). Returns list of bytes."""
    src = os.path.join(workdir, "batch.s"); obj = os.path.join(workdir, "batch.o")
    with open(src, "w") as f:
        f.write(".text\n")
        for i, t in enumerate(funcs):
            f.write(t.rstrip("\n") + "\n.long 0xdeadbeef\n")
    r = subprocess.run(["clang", "-c", "-arch", "arm64", src, "-o", obj], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(r.stderr[:3000])
    data = open(obj, "rb").read()
    text = _text(data)
    out, cur = [], []
    for k in range(0, len(text), 4):
        w = struct.unpack_from("<I", text, k)[0]
        if w == SEP:
            out.append(b"".join(struct.pack("<I", x) for x in cur)); cur = []
        else:
            cur.append(w)
    assert len(out) == len(funcs), (len(out), len(funcs))
    return out
def _text(data):
    # Mach-O 64 object: find __text section
    magic, cpu, sub, ftype, ncmds, sizecmds, flags, _r = struct.unpack_from("<IiiIIIII", data, 0)
    assert magic == 0xFEEDFACF
    off = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, off)
        if cmd == 0x19:
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            so = off + 72
            for _s in range(nsects):
                name = data[so:so+16].rstrip(b"\0")
                addr, sz, foff = struct.unpack_from("<QQI", data, so + 32)
                if name == b"__text":
                    return data[foff:foff+sz]
                so += 80
        off += size
    raise RuntimeError("no __text")

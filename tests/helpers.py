"""Paths, constants and helpers that more than one test file uses."""
import functools
import os
import re
import struct
import sys
import unittest


ROOT = os.path.join(os.path.dirname(__file__), "..")
CLEAN = os.path.join(ROOT, "tests/fixtures/clean/lib/arm64-v8a/libapp.so")
OBF = os.path.join(ROOT, "tests/fixtures/obf/lib/arm64-v8a/libapp.so")
KNOWN_HASH = "ace654289f5abc240509fc941453ebc5"


def _minimal_elf64() -> bytes:
    # smallest ELF64 that Elf64 parses: header + one STRTAB section (no Dart symbols)
    shstr = b"\x00"
    shoff = 64
    sh = struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, shoff + 64, len(shstr), 0, 0, 0, 0)
    eh = bytearray(64)
    eh[0:4] = b"\x7fELF"; eh[4] = 2; eh[5] = 1; eh[6] = 1
    struct.pack_into("<Q", eh, 0x28, shoff)          # e_shoff
    struct.pack_into("<HHH", eh, 0x3A, 64, 1, 0)     # e_shentsize, e_shnum, e_shstrndx
    return bytes(eh) + sh + shstr


# The isolate fill section ends here (roots start).
CLEAN_FILL_END = 0x0e0394


# --- Tier 1: instructions image + annotated disassembly -----------------------


def _skip(reason):
    """Skip for real, instead of printing and returning.

    Seventy tests used to `print("  SKIP ...")` and return, which pytest counts as a PASS
    and whose print it captures, so the suite reported 192 passing while 131 had actually
    run. If disasm.py had ever failed to import, about forty tests would have gone green
    saying nothing. unittest.SkipTest is stdlib, pytest reports it as a skip, and the
    runner at the bottom of this file counts it separately."""
    raise unittest.SkipTest(reason)


def _ann(image, dis, pc_to_name, pool_map=None):
    """annotate() with the row kinds it requires, read from the same image."""
    from jadart.branches import row_kinds
    from jadart.disasm import annotate
    return annotate(dis, pc_to_name, pool_map, kinds=row_kinds(image, dis))


def _capstone_available():
    try:
        import capstone  # noqa: F401
        return True
    except Exception:
        return False


def _reads_frame(lines, store):
    """Whether `store` is assigned the name a frame read gave on the line before it.

    A reload the walk cannot answer says the read it is, under a fresh name, rather than
    keeping the load's own register, which the printed body reads as the value the
    function came in with (#198). Matched by shape: the number depends on how many names
    are minted before it, and that moves whenever another emitter mints one first.

    The store's own BASE is matched the same way, because a call DEFINES each volatile
    register it destroyed that liveness says is read again, so a store after one is based
    on the name the call declared and not on a bare register (#176). It can be a FIELD
    expression as well, because a register the loop never wrote keeps the value a line
    before the loop loaded into it (#228) where main forgot it and printed the bare
    register. What these cases are about is the value the reload gives, never the base.
    """
    base, _, fld = store.partition(".")
    want = re.compile(r"(?:%s(?:\.field\d*_0x[0-9a-fA-F]+)*|t\d+|x\d+_unknown)\.%s = "
                      r"(t\d+);" % (re.escape(base), re.escape(fld)))
    for a, b in zip(lines, lines[1:]):
        m = re.fullmatch(r"\s*var (t\d+) = \(?(?:FP|SP)[^;]*;", a)
        n = want.fullmatch(b.strip())
        if m and n and n.group(1) == m.group(1):
            return True
    return False


def _stores(line, rhs):
    """Whether `line` stores `rhs` into field 0x8 of x2, however x2 is spelled.

    A call DEFINES each volatile register it destroyed that liveness says is read again,
    so the base of a store that comes after one is the name the call declared for x2 and
    not a bare x2, which would read as the value the function came in with (#176). The
    cases that use this are about the value stored, never about the base.
    """
    return bool(re.fullmatch(r"\s*(?:x2|x2_unknown|t\d+)\.field_0x8 = %s;"
                             % re.escape(rhs), line))


def _gotos_kept(test):
    """`test` with no short block copied to the gotos that reach it (#425): it is about
    what a goto hands its label or a label reads, and the blocks it lifts are short enough
    to copy, which would leave neither. A longer one keeps its label."""
    @functools.wraps(test)
    def run(*args, **kw):
        from unittest import mock
        from jadart import expr
        with mock.patch.object(expr, "_TAIL_COPY", 0), \
                mock.patch.object(expr, "_TAIL_TRIES", 0):
            return test(*args, **kw)
    return run


def _jumps_to(lines, label) -> list:
    """Where the lines that jump to `label` stand, however the jump is spelled:
    `goto L;`, or `break L;` and `continue L;` where Dart has the statement
    (expr.label_breaks)."""
    return [i for i, ln in enumerate(lines)
            if re.match(rf"\s*(goto|break|continue) {label};", ln)]


def _lands_at(lines, label) -> int:
    """The line a jump to `label` goes on with: the one after the line `L:`, or, where
    a statement carries the label and the jump is a `break L;`, the one after the brace
    that closes it."""
    own = [i for i, ln in enumerate(lines) if ln.strip() == label + ":"]
    if own:
        return own[0] + 1
    at = next(i for i, ln in enumerate(lines) if ln.strip().startswith(label + ": "))
    depth = 0
    for i in range(at, len(lines)):
        ln = lines[i].strip()
        depth += ln.endswith("{") - ln.startswith("}")
        if not depth:
            return i + 1
    raise AssertionError(f"{label} is on a statement that does not close")


def _needs_capstone():
    """Skip the calling test, by name, when capstone is not installed. CI runs the suite
    with no capstone, and every test that decodes an instruction has to skip there, not
    fail. The two-line form the older tests use does not fit the longer names in 90
    columns."""
    if not _capstone_available():
        _skip(f"  SKIP {sys._getframe(1).f_code.co_name} (no capstone)")


def _without_vm_snapshot():
    """A context in which a file is read as it was before its vm snapshot was (#364):
    its base refs blank. For a test of what is read where there is none to read, and for
    comparing a fixture with a copy of itself that exports no vm snapshot."""
    from unittest import mock
    from jadart import baseobjects
    return mock.patch.object(baseobjects, "read_base_objects", lambda *a, **k: None)


# --- Tier 3: expression reconstruction ---------------------------------------

def _lift(name):
    from jadart.disasm import (load_instructions, disassemble_function,
                               function_name_by_pc, build_pool_map)
    from jadart.expr import lift_function
    image, fr, _ = load_instructions(CLEAN)
    refs = [ref for ref, nr, ow, kt in fr.functions if fr.strings.get(nr) == name]
    assert refs, f"{name} not recovered"
    ann = _ann(image, disassemble_function(image, refs[0]),
               function_name_by_pc(image, fr), build_pool_map(fr))
    return "\n".join(lift_function(ann, build_pool_map(fr)))


#: Spills the very next statement reads, and how that statement has to read once the
#: name folds back into it (#64). The precedence table has no `/` or `>>>` to ask, and
#: a sign folded in after a sign would read as a decrement, `--x20.field_0x8`.
_FOLDS = [
    ([("ldur", "w4, [x20, #0xb]"), ("add", "x4, x4, #1"), ("stur", "x4, [x29, #-0x10]"),
      ("mul", "x5, x4, x6"), ("str", "x5, [x23, #7]")],
     "x23.field_0x8 = (x20.field_0xc + 1) * x6;"),
    ([("ldur", "d0, [x20, #7]"), ("ldur", "d1, [x20, #0xf]"), ("fdiv", "d2, d0, d1"),
      ("stur", "d2, [x29, #-0x10]"), ("ldur", "d4, [x20, #0x17]"), ("fdiv", "d5, d4, d2"),
      ("stur", "d5, [x20, #0x1f]")],
     "x20.field_0x20 = x20.field_0x18 / (x20.field_0x8 / x20.field_0x10);"),
    ([("ldur", "x4, [x20, #7]"), ("lsr", "x4, x4, #3"), ("stur", "x4, [x29, #-0x10]"),
      ("add", "x5, x4, #1"), ("stur", "x5, [x20, #0xf]")],
     "x20.field_0x10 = (x20.field_0x8 >>> 3) + 1;"),
    ([("ldur", "x4, [x20, #7]"), ("neg", "x4, x4"), ("stur", "x4, [x29, #-0x10]"),
      ("neg", "x5, x4"), ("stur", "x5, [x20, #0xf]")],
     "x20.field_0x10 = -(-x20.field_0x8);"),
]

#: A loop that keeps its counter in a frame slot, as #109 gives it: x0 starts at 1, the
#: slot counts up to 10 and the function returns it.
_SLOT_LOOP = [(0xD2800020, "mov x0, #1"), (0xF81F83A0, "stur x0, [x29, #-8]"),
              (0xF85F83A1, "ldur x1, [x29, #-8]"), (0x91000421, "add x1, x1, #1"),
              (0xF81F83A1, "stur x1, [x29, #-8]"), (0xF100283F, "cmp x1, #0xa"),
              (0x54FFFF8B, "b.lt #8"), (0xAA0103E0, "mov x0, x1"), (0xD65F03C0, "ret")]

#: #572's shape: a loop counts in x3 and stores it to a frame slot at the top of each
#: trip, and the code after it returns the slot. `{top}` runs at the top of the trip.
_SLOT_572 = """
stp x29, x30, [x15, #-16]!
mov x29, x15
sub x15, x15, #16
mov x3, #0
L1:
{top}
ldur x1, [x1, #0xf]
cbz x1, L2
add x3, x3, #1
b L1
L2:
ldur x0, [x29, #-8]
mov x15, x29
ldp x29, x30, [x15], #16
ret
"""


def _slot_572(top="", body=None):
    """The lines of `_SLOT_572` with `top` at the head of its loop, or of `body` in the
    same frame, and the names its lines start at 0."""
    src = _SLOT_572 if body is None else _SLOT_572[:_SLOT_572.index("mov x3")] + (
        body + _SLOT_572[_SLOT_572.index("ldur x0"):])
    lines = _lift_485(src.replace("{top}", top))
    return lines, [m.group(1) for m in map(
        re.compile(r"var (t\d+) = 0;").fullmatch, lines) if m]


CORPUS = os.path.join(ROOT, "tests", "corpus")


EPOCH_HASHES = {
    "3.12.2": "ace654289f5abc240509fc941453ebc5",
    "3.12.0": "41be3daaabd524b8aa7423bc24584957",
    "3.11.5": "78da37fed6bf1489361a312568249f3f",
    "3.10.9": "1ce86630892e2dca9a8543fdb8ed8e22",
    "3.9.2": "97ff04a728735e6b6b098bdf983faaba",
    "3.8.1": "830f4f59e7969c70b595182826435c19",
}

# Optional fixtures that are not committed: JADART_EXTRA_BINARIES is a colon-separated list
# of paths (the same variable tools/measure.py reads). The first Mach-O dylib in it is the
# iOS fixture; the first path containing "shapes_oop" is the x64 OOP fixture. Absent means
# the tests that need them skip and say so.
_EXTRA = [os.path.expanduser(p) for p in os.environ.get("JADART_EXTRA_BINARIES", "").split(":") if p]
IOS_DYLIB = next((p for p in _EXTRA if p.endswith(".dylib")), "/nonexistent/vault_ios.dylib")
_IOS_HOWTO = ("build one with the cached iOS gen_snapshot (no Xcode needed): "
              "$FLUTTER/bin/cache/artifacts/engine/ios-release/gen_snapshot_arm64 "
              "--deterministic --snapshot_kind=app-aot-macho-dylib --macho=<out>.dylib "
              "<app.dill>")


def _lift_asm(rows):
    """Lift a hand-written instruction list: (mn, operands) from address 0."""
    from jadart.expr import lift_function
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
    return "\n".join(lift_function(ann))


#: .text+0x1050 of the 3.12.2 clean build, trimmed to the shape that matters: a variadic
#: entry reading three incoming arguments off the frame, a branch that jumps over one arm
#: into the block after it, and a store at the join. Both defects below were found here and
#: are reproduced by these twenty-two instructions alone.
_JOIN_ASM = [
    ("add",  "x1, x29, w2, sxtw #2"),   # 0x00  frame address of an incoming argument
    ("ldr",  "x1, [x1, #0x18]"),        # 0x04  argument at slot +0x18
    ("add",  "x3, x29, w2, sxtw #2"),   # 0x08
    ("ldr",  "x3, [x3, #0x10]"),        # 0x0c  a DIFFERENT argument, slot +0x10
    ("cmp",  "w2, #2"),                 # 0x10
    ("b.lt", "#0x40"),                  # 0x14
    ("add",  "x4, x29, w2, sxtw #2"),   # 0x18
    ("ldr",  "x4, [x4, #8]"),           # 0x1c  a third, slot +8
    ("cmp",  "w2, #4"),                 # 0x20
    ("b.lt", "#0x38"),                  # 0x24
    ("add",  "x5, x29, w2, sxtw #2"),   # 0x28
    ("ldr",  "x5, [x5]"),               # 0x2c
    ("mov",  "x0, x4"),                 # 0x30
    ("b",    "#0x4c"),                  # 0x34  jumps straight to the join
    ("mov",  "x2, x4"),                 # 0x38
    ("b",    "#0x44"),                  # 0x3c
    ("mov",  "x2, x22"),                # 0x40  the other path leaves NULL in x2
    ("mov",  "x0, x2"),                 # 0x44
    ("mov",  "x4, x22"),                # 0x48
    ("stur", "w0, [x1, #0x13]"),        # 0x4c  the join: x0 came from one of two paths
    ("stur", "w3, [x1, #0xf]"),         # 0x50
    ("ret",  ""),                       # 0x54
]


def _rows_at(rows, base=0):
    """(addr, mn, op, note) from (mn, op) or (mn, op, note) rows, starting at `base`."""
    return [(base + i * 4, r[0], r[1], r[2] if len(r) > 2 else "")
            for i, r in enumerate(rows)]


#: `Rect.topRight` on the 3.4.4 corpus build (0x249ef4), frame stripped: the two doubles
#: are read and parked in the frame, the Offset is allocated, and they are stored in it.
_TOP_RIGHT = [("ldur", "d0, [x1, #0x17]"), ("stur", "d0, [x29, #-0x10]"),
              ("ldur", "d1, [x1, #0xf]"), ("stur", "d1, [x29, #-8]"),
              ("bl", "#0x9528", "-> new Offset"),
              ("ldur", "d0, [x29, #-0x10]"), ("stur", "d0, [x0, #7]"),
              ("ldur", "d0, [x29, #-8]"), ("stur", "d0, [x0, #0xf]"), ("ret", "")]


def _unicorn_available():
    try:
        import unicorn  # noqa: F401
        return True
    except Exception:
        return False


def _stc_pool_map():
    """A pool for #490: a SubtypeTestCache at 0x18 and, far, at 0x1010, an object of
    another class at 0x20, and a vm object, the stub's Code, in every other slot."""
    pool = [("ref", 5)] * 0x210
    pool[1], pool[2], pool[0x200] = ("ref", 12), ("ref", 22), ("ref", 13)
    fr = _held_fr(pool)
    fr.spans = [(10, 20, 38, "SubtypeTestCacheCid"), (20, 30, 600, "LoopCid")]
    return _held_pool_map(fr)


#: The call of a subtype test cache stub through its Code (`GenerateCallSubtypeTestStub`)
#: and the compare `GenerateBoolToJump` makes of its answer with null, after `head`.
_STC_CALL = [("ldr", "x30, [x27, #0x10]"), ("ldur", "x30, [x30, #7]"), ("blr", "x30")]


def _stc_rows(head, test="w7", call=_STC_CALL, read="x7"):
    rows = head + call + [("cmp", f"{test}, w22")]
    rows += [("b.eq", f"#0x{(len(rows) + 3) * 4:x}"), ("mov", f"x0, {read}"),
             ("ret", ""), ("mov", "x0, #0"), ("ret", "")]
    return _lift_rows(rows, pool_map=_stc_pool_map())


# ── undecodable words: a bad word must not hide the rest of a function ────────

def _image_of(words, arch="arm64"):
    """A one-range InstrImage over the given 32-bit words, for decoder tests."""
    import struct as _struct
    from jadart.disasm import InstrImage, CodeRange
    code = b"".join(_struct.pack("<I", w) for w in words)
    image = InstrImage(text=code, pcs=[0], first_code=0, code_ranges={},
                       all_ranges=[CodeRange(pc_offset=0, size=len(code), owner_ref=-1)],
                       symbol_names={})
    image.arch = type("Arch", (), {"name": arch, "compressed": True, "word_size": 8})()
    return image, image.all_ranges[0]


_A32_ANCHOR = 0x154E00


def _word_image(words, arch, anchor):
    """A one-range InstrImage over 32-bit words, anchored so addresses are virtual."""
    import struct as _struct
    from jadart.disasm import InstrImage, CodeRange
    code = b"".join(_struct.pack("<I", w) for w in words)
    image = InstrImage(text=code, pcs=[0], first_code=0, code_ranges={},
                       all_ranges=[CodeRange(pc_offset=0, size=len(code), owner_ref=-1)],
                       symbol_names={})
    image.arch = type("Arch", (), {"name": arch, "compressed": arch == "arm64",
                                   "word_size": 8 if arch == "arm64" else 4})()
    image.anchor_va = anchor
    return image


def _lift_rows(rows, base=0, **kw):
    """Tier 3 of `rows`, (mnemonic, operands) or (mnemonic, operands, note), laid out 4
    bytes apart from `base`."""
    from jadart.expr import lift_function
    return [ln.strip() for ln in lift_function(_noted_509(rows, base), **kw)]


#: The note of a call to the stub that allocates a Mint, as `annotate` writes it.
_MINT_509 = "  ; -> _iso_stub_AllocateMintSharedWithoutFPURegsStub"


def _noted_509(rows, base=0):
    """`rows` as `lift_function` takes them, 4 bytes apart from `base`, the third piece
    of a row its note."""
    return [(base + i * 4, r[0], r[1], r[2] if len(r) > 2 else "")
            for i, r in enumerate(rows)]


def _box_509(src="x3", into=None):
    """The rows compiled code boxes or tags `src` with: the tag into x0, the test that
    it fits, and where it does not the call that allocates a Mint and the store of the
    value into it. They take five rows, and a sixth moves the result to `into`."""
    return [("sbfiz", f"x0, {src}, #1, #0x1f"), ("cmp", f"{src}, x0, asr #1"),
            ("b.eq", "#0x14"), ("bl", "#0x900", _MINT_509),
            ("stur", f"{src}, [x0, #7]")] + ([("mov", f"{into}, x0")] if into else [])


#: The layout MonomorphicCheckedEntryAOT emits (assembler_arm64.cc:1941-1962 at 3.12.2):
#: the miss handler at +0, the class check at +8, and the body from +0x18 on, which here
#: returns a field of its receiver register.
_MONO_ROWS = [("ldr", "x16, [x26, #0x258]"), ("br", "x16"), ("ldur", "x16, [x0, #-1]"),
              ("ubfx", "x16, x16, #0xc, #0x14"), ("cmp", "w5, w16, lsl #1"),
              ("b.ne", "#0x1000"), ("ldur", "x0, [x1, #7]"), ("ret", "")]


def _nested_ifs(base, n):
    """`n` conditionals nested in each other from `base`, each `cbz` to the same `ret`:
    a section of 2n + 1 rows that `structure` nests n deep. Each test is followed by a
    store, which no fold may step inside a condition, so the tests stay apart (#425)."""
    end = base + 8 * n
    rows = []
    for i in range(n):
        rows += [("cbz", f"x{i % 8}, #{end:#x}"), ("str", "x9, [x10]")]
    return rows + [("ret", "")]


def _at_default_limit(fn):
    """`fn()` at Python's default recursion limit, the CLI's, which no test may leave
    changed."""
    old = sys.getrecursionlimit()
    sys.setrecursionlimit(1000)
    try:
        return fn()
    finally:
        sys.setrecursionlimit(old)


#: An `if` arm that calls the runtime through THR + 0x210 on a negative x2 and has a
#: `brk` after the call, the shape of `_indexSizeToHashMask` at 0x145cb0 on the clean
#: fixture, nested so that `t0 = 0` follows the `if` as code after the join (#594).
_NORETURN_594 = [("cbz", "x4, #0x1020"), ("tbz", "x2, #0x3f, #0x1018"),
                 ("str", "x2, [x26, #0x8a0]"), ("ldr", "x30, [x26, #0x210]"),
                 ("blr", "x30"), ("brk", "#0"), ("mov", "x0, #0"), ("b", "#0x1024"),
                 ("mov", "x0, #1"), ("add", "x0, x0, #2"), ("ret", "")]

#: For test_a_goto_target_reads_what_the_jump_left: name -> (the code as (word, mnemonic,
#: operands), the arguments to run it on a CPU with or None, the lines that end the way
#: out, a line the target has to print, and one it must not). The text is what capstone
#: prints for the words.
_GOTO_SHAPES = {
    # One loop, two ways out. The goto's target reads the register the write-back just
    # copied into t0, so the target has to read t0, not `t0 + 1` over again. x8 and the
    # slot it is spilled to hold `t0 + 5` and nothing past the goto reads either.
    "renamed": ([(0xd2800003, "mov", "x3, #0"), (0x91001468, "add", "x8, x3, #5"),
                 (0xf81f03a8, "stur", "x8, [x29, #-0x10]"),
                 (0x91000463, "add", "x3, x3, #1"), (0xeb01007f, "cmp", "x3, x1"),
                 (0x540000a0, "b.eq", "#0x28"), (0xf100247f, "cmp", "x3, #9"),
                 (0x54ffff41, "b.ne", "#4"), (0xd2800000, "mov", "x0, #0"),
                 (0xd65f03c0, "ret", ""), (0x91019060, "add", "x0, x3, #0x64"),
                 (0xd65f03c0, "ret", "")],
                {"x1": 3}, ["t0 += 1;", "goto L_0x28;"], "return t0 + 100;",
                "return t0 + 1 + 100;"),
    # The same goto to a block another path reaches too: that block is a join, and x1
    # has a name there which this way in sets before the write-back, since x1 holds
    # the t0 from before it. Set after it, the name was one more than the CPU's (#414).
    "joined": ([(0xd2800003, "mov", "x3, #0"), (0xb4000122, "cbz", "x2, #0x28"),
                (0xaa0303e1, "mov", "x1, x3"), (0x91000463, "add", "x3, x3, #1"),
                (0xeb04007f, "cmp", "x3, x4"), (0x540000a0, "b.eq", "#0x28"),
                (0xf100247f, "cmp", "x3, #9"), (0x54ffff61, "b.ne", "#8"),
                (0xd2800000, "mov", "x0, #0"), (0xd65f03c0, "ret", ""),
                (0xaa0103e0, "mov", "x0, x1"), (0xd65f03c0, "ret", "")],
               # No `t0 += 1;`: the label returns x1 and reads no x3 (#504).
               {"x2": 1, "x4": 3}, ["} else {", "t1 = t0;", "goto L_0x28;"],
               "return t1;", "return x1;"),
    # x1 holds t0 from before the write-back and is the argument of the call there,
    # which liveness does not count as a read. Not run: the printed call has no value.
    "call_arg": ([(0xd2800003, "mov", "x3, #0"), (0xaa0303e1, "mov", "x1, x3"),
                  (0x91000463, "add", "x3, x3, #1"), (0xeb02007f, "cmp", "x3, x2"),
                  (0x540000a0, "b.eq", "#0x24"), (0xf100247f, "cmp", "x3, #9"),
                  (0x54ffff61, "b.ne", "#4"), (0xd2800000, "mov", "x0, #0"),
                  (0xd65f03c0, "ret", ""), (0x94000037, "bl", "#0x100"),
                  (0xd65f03c0, "ret", "")],
                 # `t1` is read at the goto target, outside the block `_arrive` pins it
                 # in, so its declaration is hoisted and the assignment stays here (#204).
                 # No `t0 += 1;`: the target reads x1 and not x3 (#504).
                 None, ["} else {", "t1 = t0;", "goto L_0x24;"],
                 "return sub_0x100(t1);", "return sub_0x100(t0 + 1);"),
    # The target reads x4 and x6, which hold t0 from BEFORE the write-back, and reloads
    # `t0 + 2` from a frame slot: each value is written out once, while it still means
    # that, and the target reads the copies. x5 holds `t0 + 3` and nothing reads it, so
    # it is not written out.
    "pinned": ([(0xd2800003, "mov", "x3, #0"), (0xaa0303e4, "mov", "x4, x3"),
                (0xaa0303e6, "mov", "x6, x3"), (0x91000c65, "add", "x5, x3, #3"),
                (0x91000868, "add", "x8, x3, #2"), (0xf81f83a8, "stur", "x8, [x29, #-8]"),
                (0x91000463, "add", "x3, x3, #1"), (0xeb01007f, "cmp", "x3, x1"),
                (0x540000a0, "b.eq", "#0x34"), (0xf100247f, "cmp", "x3, #9"),
                (0x54fffee1, "b.ne", "#4"), (0xd2800000, "mov", "x0, #0"),
                (0xd65f03c0, "ret", ""), (0xf85f83a9, "ldur", "x9, [x29, #-8]"),
                (0x8b060080, "add", "x0, x4, x6"), (0x8b090000, "add", "x0, x0, x9"),
                (0xd65f03c0, "ret", "")],
               {"x1": 3},
               # Both are read at the goto target, so both declarations hoist (#204).
               # No `t0 += 1;`: the target reads no x3 (#504).
               ["} else {", "t1 = t0;", "t2 = t0 + 2;", "goto L_0x34;"],
               "return t1 + t1 + t2;", "return t0 + t0 + (t0 + 2);"),
    # The inner loop's `break` writes t2 back, then the outer loop's goto leaves: the
    # shape parsePartialString has, where no write-back sits next to the goto at all.
    "via_break": ([(0xd2800003, "mov", "x3, #0"), (0x14000005, "b", "#0x18"),
                   (0xd28000e0, "mov", "x0, #7"), (0xd65f03c0, "ret", ""),
                   (0x910190a0, "add", "x0, x5, #0x64"), (0xd65f03c0, "ret", ""),
                   (0xb4ffff82, "cbz", "x2, #8"), (0xd2800005, "mov", "x5, #0"),
                   (0x910004a5, "add", "x5, x5, #1"), (0xeb0100bf, "cmp", "x5, x1"),
                   (0x54ffff40, "b.eq", "#0x10"), (0xf1000cbf, "cmp", "x5, #3"),
                   (0x54ffff81, "b.ne", "#0x20"), (0x91000463, "add", "x3, x3, #1"),
                   (0xf100107f, "cmp", "x3, #4"), (0x54fffee1, "b.ne", "#0x18"),
                   (0x17fffff2, "b", "#8")],
                  # t2: the loop no longer carries a register it does not write
                  # (#228), and the outer loop's head, which the goto back reaches, is
                  # a join whose name for x3 comes first (#504).
                  {"x1": 2, "x2": 1}, ["t2 += 1;", "break;"], "return t2 + 100;",
                  "return t2 + 1 + 100;"),
    # The same, but the break leaves before the increment and writes nothing back, so
    # x6, the copy of t2 the state past the loop has lost, still reads as t2.
    "via_break_kept": ([(0xd2800003, "mov", "x3, #0"), (0x14000005, "b", "#0x18"),
                        (0xd28000e0, "mov", "x0, #7"), (0xd65f03c0, "ret", ""),
                        (0x910190c0, "add", "x0, x6, #0x64"), (0xd65f03c0, "ret", ""),
                        (0xb4ffff82, "cbz", "x2, #8"), (0xd2800005, "mov", "x5, #0"),
                        (0xaa0503e6, "mov", "x6, x5"), (0xeb0100bf, "cmp", "x5, x1"),
                        (0x54ffff40, "b.eq", "#0x10"), (0x910004a5, "add", "x5, x5, #1"),
                        (0xf1000cbf, "cmp", "x5, #3"), (0x54ffff61, "b.ne", "#0x20"),
                        (0x91000463, "add", "x3, x3, #1"), (0xf100107f, "cmp", "x3, #4"),
                        (0x54fffec1, "b.ne", "#0x18"), (0x17fffff1, "b", "#8")],
                       {"x1": 2, "x2": 1}, ["} else {", "break;"], "return t2 + 100;",
                       "return x6 + 100;"),
}


def _pool_358(*descs):
    """A pool map over a crafted fill result: slot i names descriptor i, given as
    (type_args_len, count, size, ((name, position), ...)), a base object for None, or
    the Array whose refs are listed. Smi v is ref 100 + v, except 0, which the VM
    snapshot holds: base ref 5. Refs below 10 are base objects and 1 is null."""
    import types
    from jadart.disasm import build_pool_map
    strings, arrays, pool = {}, {}, []
    smi = lambda v: 5 if v == 0 else 100 + v
    for i, d in enumerate(descs):
        if d is None:
            pool.append(("ref", 6))
            continue
        if isinstance(d, list):
            arrays[200 + i] = tuple(d)
        else:
            tlen, count, size, named = d
            elems = [smi(tlen), smi(count), smi(size), smi(count - len(named))]
            for name, pos in sorted(named):
                strings[300 + len(strings)] = name
                elems += [299 + len(strings), smi(pos)]
            arrays[200 + i] = tuple(elems + [1])
        pool.append(("ref", 200 + i))
    fr = types.SimpleNamespace(functions=[], names={}, strings=strings, pool=pool,
                               arrays=arrays, first_ref=10,
                               smi_values={100 + v: v for v in range(1, 300)})
    return build_pool_map(fr)


def _callee_358(k, regs=(), desc=False, fpu=False, convention="reg"):
    """A resolver that answers for one callee as make_arity_resolver does: `k` its
    arity, and what a call site asks, the argument registers it reads, whether it
    reads x4 and whether a V register, under `convention`."""
    ar = lambda pc: k
    ar.args = lambda pc: () if k is None else regs
    ar.entry = lambda pc: (regs, desc, fpu)
    ar.convention = convention
    return ar


def _lift_358(rows, pool=None, ar=None):
    from jadart.expr import lift_function
    return [ln.strip() for ln in lift_function(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows + [("ret", "")])],
        pool, arity=ar)]


#: Pool slots 0x10 up: three named after two positional, a base object, a generic
#: call's, one named after the receiver, an Array that is no descriptor, one all on
#: the stack, three positional with one pushed, and one all in registers, whose size
#: is the base Smi and so says that Smi is 0.
_POOL_358 = [(0, 5, 3, (("left", 2), ("top", 3), ("right", 4))), None,
             (1, 2, 2, (("onError", 1),)), (0, 2, 1, (("colorSpace", 1),)),
             [105, 5, 5], (0, 2, 2, (("n", 1),)), (0, 3, 1, ()), (0, 2, 0, ())]
_REGS_358 = [("mov", "x1, #7"), ("mov", "x2, #9")]
_PUSH3_358 = [("stp", "x22, x22, [x15, #8]"), ("str", "x22, [x15]")]
#: A dispatch-table call on the receiver in x1.
_DISPATCH_358 = [("ldur", "x9, [x1, #-1]"), ("ubfx", "x9, x9, #0xc, #0x14"),
                 ("add", "x30, x9, #0x40"), ("ldr", "x30, [x21, x30, lsl #3]"),
                 ("blr", "x30")]

#: A switchable call as EmitInstanceCallAOT emits it before 3.4: one word pushed, x4
#: cleared, the receiver read back off the stack and the pool pair loaded near.
_SWITCH_427 = [("ldr", "x16, [x29, #0x10]"), ("str", "x16, [x15, #-8]!"),
               ("mov", "x4, #0"), ("ldr", "x0, [x15]"), ("ldp", "x5, x30, [x27, #0x40]"),
               ("blr", "x30")]
#: The same through a far pool slot, as xeonjia's _defaultToEncodable has it.
_FAR_427 = _SWITCH_427[:4] + [("add", "x16, x27, #1, lsl #12"),
                              ("add", "x16, x16, #0xdc0"), ("ldp", "x5, x30, [x16]"),
                              ("blr", "x30")]


def _switch_427(rows):
    """`_call_sites`'s switchable-call (count, lead) for each call in `rows`."""
    from jadart.expr import _call_sites
    return [v[4] for v in _call_sites([(i * 4, mn, op, "") for i, (mn, op)
                                       in enumerate(rows)]).values()]


def _w_field(rows):
    """The body of `rows` and what its store to `x3.field_0x10` prints."""
    body = _lift_asm(rows + [("ret", "")])
    m = re.search(r"x3\.field_0x10 = ([^;]+);", body)
    assert m, body
    return body, m.group(1)


def _merged_layout(d: bytes, version_hash: bytes = None) -> bytes:
    """The clean fixture as a Dart 3.13 container names it: the program's two images
    under _kDartSnapshotData and _kDartSnapshotText, and no vm symbol. Each name sits
    once in .dynstr, and the new spelling is shorter, so it is written over the old one
    in place and the symbol table needs no other change."""
    out = bytearray(d)
    for old, new in ((b"_kDartIsolateSnapshotData", b"_kDartSnapshotData"),
                     (b"_kDartIsolateSnapshotInstructions", b"_kDartSnapshotText"),
                     (b"_kDartVmSnapshotData", b"_kGoneVmSnapshotData"),
                     (b"_kDartVmSnapshotInstructions", b"_kGoneVmSnapshotInstructions")):
        assert d.count(old + b"\x00") == 1, old
        at = d.index(old + b"\x00")
        out[at:at + len(new) + 1] = new + b"\x00"
    if version_hash is not None:
        from jadart.elf import Elf
        e = Elf(d)
        at = e.va_to_offset(e.symbols["_kDartIsolateSnapshotData"].value)
        out[at + 20:at + 52] = version_hash
    return bytes(out)


def _merged_macho(header: bytes) -> bytes:
    """A Mach-O that exports the merged pair: one __TEXT segment whose __const holds
    `header` and whose __text holds a word of code, and an LC_SYMTAB naming both."""
    names = b"\x00_kDartSnapshotData\x00_kDartSnapshotText\x00"
    code = b"\xc0\x03\x5f\xd6" * 4
    seg = 72 + 2 * 80
    body = 32 + seg + 24
    at_const, at_text = body, body + len(header)
    at_sym = at_text + len(code)
    at_str = at_sym + 2 * 16
    va = 0x4000

    def section(name, addr, size, off):
        return (name.ljust(16, b"\x00") + b"__TEXT".ljust(16, b"\x00")
                + struct.pack("<QQI", addr, size, off) + bytes(28))

    out = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 6, 2, seg + 24, 0, 0)
    out += struct.pack("<II", 0x19, seg) + b"__TEXT".ljust(16, b"\x00")
    out += struct.pack("<QQQQIIII", va, 0x4000, 0, at_sym, 5, 5, 2, 0)
    out += section(b"__const", va + at_const, len(header), at_const)
    out += section(b"__text", va + at_text, len(code), at_text)
    out += struct.pack("<IIIIII", 0x02, 24, at_sym, 2, at_str, len(names))
    assert len(out) == body
    out += header + code
    out += struct.pack("<IBBHQ", 1, 0x0F, 1, 0, va + at_const)
    out += struct.pack("<IBBHQ", 20, 0x0F, 2, 0, va + at_text)
    return out + names


# Dart 3.13: one snapshot per library, and the reads that changed with it (#254).

DART_3_13 = "0451907c2eaa8467e848c0067bfe8ed4"
#: The one 3.13 binary there is to check against: FluffyChat's F-Droid build, pulled by
#: tools/appsweep.py. Not committed, so what needs it skips on a fresh clone.
FLUFFYCHAT = os.path.expanduser(
    "~/.cache/jadart-appsweep/libapps/chat.fluffy.fluffychat.so")


def _wu(v: int) -> bytes:
    """WriteUnsigned, datastream.h: 7-bit groups, the last one carrying the marker."""
    out = bytearray()
    while v > 127:
        out.append(v & 0x7F)
        v >>= 7
    return bytes(out) + bytes([v + 128])


def _ws(v: int) -> bytes:
    """Write<T>: the same groups with the signed marker, so the last is -64..63."""
    out = bytearray()
    while not -64 <= v <= 63:
        out.append(v & 0x7F)
        v >>= 7
    return bytes(out) + bytes([v + 192])


def _wref(v: int) -> bytes:
    """WriteRefId: 7-bit groups most significant first, the last with its high bit."""
    groups = [v & 0x7F]
    while v > 127:
        v >>= 7
        groups.append(v & 0x7F)
    groups.reverse()
    return bytes(groups[:-1]) + bytes([groups[-1] | 0x80])


def _merged_elf(blob: bytes) -> bytes:
    """An ELF64 that exports `blob` as _kDartSnapshotData and four words of code as
    _kDartSnapshotText, which is all a Dart 3.13 library names."""
    names = b"\x00_kDartSnapshotData\x00_kDartSnapshotText\x00"
    code = b"\xc0\x03\x5f\xd6" * 4
    at = 64 + 5 * 64
    offs = []
    for part in (names, None, blob, code):
        offs.append(at)
        at += 3 * 24 if part is None else len(part)      # None: the three symbols
    syms = (bytes(24) + struct.pack("<IBBHQQ", 1, 0x11, 0, 3, offs[2], len(blob))
            + struct.pack("<IBBHQQ", 20, 0x11, 0, 4, offs[3], len(code)))
    heads = [(0, 0, 0, 0, 0, 0),
             (3, 0, offs[0], len(names), 0, 0),              # the one string table
             (11, 0, offs[1], len(syms), 1, 24),             # .dynsym
             (1, offs[2], offs[2], len(blob), 0, 0),         # .rodata, loaded in place
             (1, offs[3], offs[3], len(code), 0, 0)]         # .text
    eh = bytearray(64)
    eh[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<Q", eh, 0x28, 64)
    struct.pack_into("<HHH", eh, 0x3A, 64, len(heads), 1)
    return (bytes(eh) + b"".join(struct.pack("<IIQQQQIIQQ", 0, ty, 0, addr, off, size,
                                             link, 0, 0, ent)
                                 for ty, addr, off, size, link, ent in heads)
            + names + syms + blob + code)


def _dart_3_13_snapshot(second_pool: int = 0, scope_vars: int = 0, kind: int = 2,
                        base: int = 7, closure_alloc=(0, 2), roots=None,
                        uncompressed: int = 0, version_hash: str = None):
    """(blob, stream, (base, objects, clusters, fill_end)) for a small Dart 3.13 program
    snapshot, written by hand from app_snapshot.cc at 3.13.0: no 3.13 fixture can be
    built with the 3.12.2 SDK this repository pins. It holds one cluster of everything
    3.13 reads differently, in the order the serializer writes them: the roots' own
    small clusters first, so the canonical String cluster is not the first one. After
    the fill comes a root run in the shape of _small_roots, then two empty field tables.

    The knobs each make one thing wrong: `second_pool` gives the empty pool entries,
    `scope_vars` the empty ContextScope variables, `kind` and `base` the header's kind
    and base-object count, `closure_alloc` the lengths the alloc pass states for the two
    closures (the fill still reads 0 and 2), and `roots` the root run's refs.

    `uncompressed` is a word size, 8 or 4, and gives the snapshot an iOS or an arm32
    build writes: without DART_COMPRESSED_POINTERS the String cluster is a
    RODataDeserializationCluster (app_snapshot.cc:9391), so its alloc holds an offset
    per string, its fill is empty, and the strings are heap objects in the data image
    behind the stream. `version_hash` writes another release's hash and class ids."""
    from jadart import versions
    version_hash = version_hash or DART_3_13
    table = versions._EPOCHS[version_hash].cid_table

    def tag(name, canonical=False):
        return _ws(table.cid(name) << 12 | (2 if canonical else 0))

    refs = lambda n: _wref(1) * n                              # noqa: E731
    scalars = lambda n: _ws(0) * n                             # noqa: E731
    text = ("Foo", "Class", "bar")
    # base objects are refs 1..7; then Mint 8, the pools 9 and 10, the strings 11..13,
    # the Classes 14..16 and, last, the three Code objects 25..27
    foo, klass_name = 11, 12

    def klass(cid, name, bitmap=True):
        # 13 refs, name first; then id, sizes and state as int32s; the unboxed-fields
        # bitmap for every class that is not a library's top-level one
        return (_wref(name) + refs(12) + _ws(cid) + _ws(2) + _ws(2) + scalars(4)
                + (_wu(0) if bitmap else b""))

    # A String in the data image is its tags word, the hash as a field of its own on a
    # 32-bit target (globals.h, HASH_IN_OBJECT_HEADER), the length as a Smi and the
    # characters, padded to two words.
    image = []
    for t in text if uncompressed else ():
        word = uncompressed
        obj = (struct.pack("<I", table.cid("OneByteStringCid") << 12).ljust(word, b"\0")
               + bytes(8 - word) + struct.pack("<I", len(t) << 1).ljust(word, b"\0")
               + t.encode())
        image.append(obj + bytes(-len(obj) % (2 * word)))

    pool = lambda n: _wu(n) + (b"\x01" + _wref(foo)) * n       # noqa: E731
    code = lambda owner: _wu(0) + _wref(owner) + refs(5)        # noqa: E731
    alloc = [
        tag("MintCid", True) + _wu(1) + _ws(0),
        tag("ObjectPoolCid") + _wu(1) + _wu(second_pool),      # the empty pool
        tag("ObjectPoolCid") + _wu(1) + _wu(2),                # the global one
        # an offset delta per string, in units of two words (ReadAlloc shifts each by
        # kObjectAlignmentLog2)
        tag("StringCid", True)
        + (_wu(3) + _wu(0) + b"".join(_wu(len(o) // (2 * uncompressed))
                                      for o in image[:-1]) if uncompressed else
           b"".join([_wu(3)] + [_wu(len(t) << 1) for t in text]))
        + _wu(6) + _wu(0) + _wu(0) * 3,                        # the canonical set
        tag("ClassCid") + _wu(3),                              # ReadAllocFixedSize
        tag("ClosureCid") + _wu(2) + b"".join(_wu(n) for n in closure_alloc),
        tag("ContextScopeCid") + _wu(1) + _wu(scope_vars),     # the empty singletons
        tag("LocalVarDescriptorsCid") + _wu(1) + _wu(0),
        tag("ApiErrorCid") + _wu(1),
        tag("UnwindErrorCid") + _wu(1),
        tag("LanguageErrorCid") + _wu(1),
        tag("UnhandledExceptionCid") + _wu(1),
        tag("CodeCid") + _wu(3) + _ws(0) * 3 + _wu(0),         # three, none deferred
    ]
    fill = [
        b"",
        pool(second_pool),
        pool(2),
        b"" if uncompressed else
        b"".join(_wu(len(t) << 1) + t.encode() for t in text),
        klass(table.cid("ClassCid"), klass_name) + klass(4000, foo)
        + klass((1 << 20) + 3, 1, bitmap=False),
        _wu(0) + refs(3) + _wu(2) + refs(5),                   # length, then 3 + length
        _wu(scope_vars) + b"\x00" + refs(10 * scope_vars),     # length, is_implicit
        _wu(0),                                                # length, and no entries
        refs(1),
        refs(1) + b"\x01",                                     # is_user_initiated
        refs(4) + _ws(-1) + b"\x00\x02",                       # token pos, bool, kind
        refs(2),
        # the LazyCompile and UnknownDartCode stubs, which are Code 26 and 27, then
        # each code's payload info and six refs, the owner first
        _wref(26) + _wref(27) + code(9) + code(1) + code(1),
    ]
    run = roots if roots is not None else (1, 26, 1, 27, 14, 15)
    fill_end = len(b"".join(alloc) + b"".join(fill))
    stream = (b"".join(alloc) + b"".join(fill) + b"".join(_wref(r) for r in run)
              + _wu(0) + _wu(0))
    objects = 7 + 1 + 2 + 3 + 3 + 2 + 1 + 1 + 1 + 1 + 1 + 1 + 3
    target = {0: b"arm64 android compressed-pointers",
              8: b"arm64 ios no-compressed-pointers",
              4: b"arm android no-compressed-pointers"}[uncompressed]
    head = (struct.pack("<Iqq", 0xDCDCF5F5, 0, kind) + version_hash.encode()
            + b"product no-dwarf_stack_traces_mode " + target + b"\x00"
            + _wu(base) + _wu(objects) + _wu(len(alloc)) + _wu(0) + _wu(0))
    blob = bytearray(head + stream)
    struct.pack_into("<q", blob, 4, len(blob) - 4)
    if uncompressed:
        # The data image starts at the next 64 byte boundary (Snapshot::length rounded
        # up to kObjectStartAlignment).
        blob += bytes(-len(blob) % 64) + b"".join(image)
    return bytes(blob), stream, (7, objects, len(alloc), fill_end)


# -- incoming arguments named by the register they arrived in (#255) ----------------

def _rows(rows):
    """(addr, mn, op, note) from (mn, op) or (mn, op, note) rows, from address 0."""
    return [(i * 4, r[0], r[1], r[2] if len(r) > 2 else "") for i, r in enumerate(rows)]


def _graphs_282():
    """(name, rows, base, mono, tier 3) for #282's two tests: loops in a row, nested
    loops, a cycle with two ways in, a monomorphic entry rooting a second tree with a
    loop and a join in its body and a section after it that no edge reaches, and a loop
    one way into which traps, built with no block ending there: `_ridom`, the forest
    of the graph where it does, has the loop's head under the other way in."""
    row = []
    for _ in range(4):
        row += [("add", "x2, x2, #1"), ("cmp", "x2, x1"), ("b.lt", f"#{len(row) * 4:#x}")]
    nest = [("add", f"x{2 + i}, x{2 + i}, #1") for i in range(4)]
    for i in range(4):
        nest += [("cmp", "x2, x1"), ("b.lt", f"#{(3 - i) * 4:#x}")]
    two_ways = [("cbz", "x0, #0x10"), ("add", "x1, x1, #1"), ("cmp", "x1, x2"),
                ("b.ge", "#0x1c"), ("add", "x3, x3, #1"), ("cmp", "x3, x4"),
                ("b.lt", "#0x4")]
    mono = _MONO_ROWS[:6] + [
        ("mov", "x2, #0"), ("add", "x2, x2, #1"), ("cmp", "x2, x1"), ("b.lt", "#0x101c"),
        ("cbz", "x2, #0x1034"), ("mov", "x0, x2"), ("ret", ""), ("mov", "x0, #1"),
        ("ret", ""), ("add", "x5, x5, #1"), ("cmp", "x5, x1"), ("b.lt", "#0x103c")]
    trap = [("cbz", "x0, #0xc"), ("brk", "#0"), ("b", "#0x14"), ("add", "x1, x1, #1"),
            ("add", "x2, x2, #1"), ("sub", "x9, x9, #1"), ("cbnz", "x9, #0x14")]
    return [("in a row", row + [("ret", "")], 0, None, True),
            ("nested", nest + [("ret", "")], 0, None, True),
            ("two ways in", two_ways + [("ret", "")], 0, None, True),
            ("second root", mono + [("ret", "")], 0x1000, 0x1008, True),
            ("trap", trap + [("ret", "")], 0, None, False)]


_FORMS_333 = ("plain", "loop", "mono")


def _rows_333(n, form):
    """(rows, base, mono) of #333's shape: `n` conditionals that each jump over their own
    block and the next conditional, so every join's immediate dominator is the first
    one; `loop` wraps them in a loop, `mono` puts them behind a monomorphic entry."""
    base, mono, rows = (0x1000, 0x1008, list(_MONO_ROWS[:6])) if form == "mono" else (
        0, None, [])
    start = base + len(rows) * 4
    for i in range(n):
        h = base + len(rows) * 4
        rows += [("cbz", f"x{i % 8}, #{h + 12:#x}"), ("add", "x2, x2, #1")]
    rows.append(("add", "x2, x2, #1"))
    if form == "loop":
        rows += [("cmp", "x2, x1"), ("b.lt", f"#{start:#x}")]
    return rows + [("ret", "")], base, mono


def _untag_text(rows, reg="x0"):
    """The value tier 3 gives `reg` after `rows`, by the store the body ends with."""
    from jadart.expr import lift_function
    body = lift_function(_noted_509(
        list(rows) + [("stur", f"{reg}, [x9, #7]"), ("ret", "")]))
    line = next(ln.strip() for ln in body if ln.strip().startswith("x9.field_0x8 = "))
    return line.split(" = ", 1)[1].rstrip(";")


def _dart_int(text, env):
    """`text` evaluated as Dart's 64-bit ints over `env`, the low 64 bits returned. A
    `.toSigned(n)` or `.toUnsigned(n)` becomes a call on the operand before it, a name or
    a bracketed group, left to right. `~/` truncates toward zero, as Dart's does, where
    Python's `//` floors; it has `//`'s precedence."""
    import ast
    def signed(v, n):
        v &= (1 << n) - 1
        return v - (1 << n) if v >> (n - 1) & 1 else v
    conv = re.compile(r"\.to(Signed|Unsigned)\((\d+)\)")
    while (m := conv.search(text)):
        i = m.start()
        if text[i - 1] == ")":
            depth, j = 0, i - 1
            while True:
                depth += {")": 1, "(": -1}.get(text[j], 0)
                if depth == 0:
                    break
                j -= 1
        else:
            j = re.search(r"\w+\Z", text[:i]).start()
        fn = "_s" if m.group(1) == "Signed" else "_u"
        text = f"{text[:j]}{fn}({text[j:i]}, {m.group(2)}){text[m.end():]}"

    class Trunc(ast.NodeTransformer):
        def visit_BinOp(self, node):
            self.generic_visit(node)
            if not isinstance(node.op, ast.FloorDiv):
                return node
            return ast.Call(ast.Name("_td", ast.Load()), [node.left, node.right], [])
    tree = ast.fix_missing_locations(Trunc().visit(ast.parse(text.replace("~/", "//"),
                                                            mode="eval")))
    return eval(compile(tree, "<dart>", "eval"),
                {"_s": signed, "_u": lambda v, n: v & ((1 << n) - 1),
                 "_td": lambda a, b: abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1),
                 **{k: signed(v, 64) for k, v in env.items()}}) & ((1 << 64) - 1)


def _lift_329(*rows):
    return _lift_rows([*rows, ("ret", "")])


_PRO_346 = [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15"),
            ("sub", "x15, x15, #0x20")]
_EPI_346 = [("mov", "x15, x29"), ("ldp", "x29, x30, [x15], #0x10"), ("ret", "")]


def _ordinary_346(i):
    """Body `i` of a corpus of ordinary code, as `lift_function` takes it: a frame, a
    field read off an argument, and by `i` a class id tested, calls with their results
    kept in the frame, a counted loop over an array, an object allocated and its fields
    stored, or Smi arithmetic and a test."""
    f, g, cid = 7 + 8 * (i % 4), 0xf + 8 * (i % 3), 0x40 + i
    rows = _PRO_346 + [("ldr", "x1, [x29, #0x10]"), ("ldur", f"x2, [x1, #{f:#x}]")]
    at, kind = len(rows) * 4, i % 5
    if kind == 0:
        rows += [("ldur", "x3, [x2, #-1]"), ("ubfx", "x3, x3, #0xc, #0x14"),
                 ("cmp", f"x3, #{cid:#x}"), ("b.ne", f"#{at + 24:#x}"),
                 ("ldur", f"x0, [x2, #{g:#x}]"), ("stur", "x0, [x1, #0x2f]"),
                 ("mov", "x0, x2")]
    elif kind == 1:
        rows += [("mov", "x0, x2"), ("bl", f"#{0x9000 + 0x40 * i:#x}"),
                 ("stur", "x0, [x29, #-8]"), ("ldr", "x1, [x29, #0x10]"),
                 ("ldur", f"x0, [x1, #{g:#x}]"), ("bl", f"#{0xa000 + 0x40 * i:#x}"),
                 ("ldur", "x1, [x29, #-8]"), ("stur", f"x0, [x1, #{f:#x}]")]
    elif kind == 2:
        rows += [("ldur", "x3, [x2, #0xf]"), ("mov", "x4, #0"), ("mov", "x0, #0"),
                 ("cmp", "x4, x3"), ("b.ge", f"#{at + 40:#x}"),
                 ("add", "x16, x2, x4, lsl #2"), ("ldur", "x5, [x16, #0x17]"),
                 ("add", "x0, x0, x5"), ("add", "x4, x4, #2"),
                 ("b", f"#{at + 12:#x}")]
    elif kind == 3:
        rows += [("stur", "x2, [x29, #-8]"), ("bl", f"#{0xb000 + 0x40 * i:#x}"),
                 ("ldur", "x2, [x29, #-8]"), ("stur", f"x2, [x0, #{f:#x}]"),
                 ("ldr", "x3, [x29, #0x18]"), ("stur", f"x3, [x0, #{g:#x}]"),
                 ("ldur", "x4, [x3, #-1]"), ("ubfx", "x4, x4, #0xc, #0x14"),
                 ("stur", "x4, [x0, #0x2f]")]
    else:
        rows += [("ldur", f"x3, [x1, #{g:#x}]"), ("asr", "x2, x2, #1"),
                 ("asr", "x3, x3, #1"), ("add", "x4, x2, x3"),
                 ("cmp", f"x4, #{cid:#x}"), ("b.le", f"#{at + 28:#x}"),
                 ("sub", "x4, x4, x2"), ("lsl", "x0, x4, #1")]
    return [(k * 4, mn, op, "") for k, (mn, op) in enumerate(rows + _EPI_346)]


def _lift_340(rows):
    return _lift_rows(rows + [("ret", "")])


# -- jadart serve: the setup is done once, and the answer is the fresh one (#352) --

def _fresh(argv, tty=False):
    """(exit code, stdout, stderr) of one command line answered by a process of its
    own, which is what `cli.main` is with no server named. `tty` is whether its stdout
    says it is a terminal."""
    import contextlib
    import io
    from jadart import cli

    class Out(io.StringIO):
        def isatty(self):
            return tty

    out, err = Out(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(list(argv))
    return rc, out.getvalue(), err.getvalue()


class _Served:
    """What `jadart serve` does with each request, without the socket: one session on
    one binary, and serve._reply for every command line."""

    def __init__(self, path):
        from jadart import cli, keep, serve
        from jadart.source import open_source
        self.src = open_source(path)
        self.sha = serve.digest(self.src.data)
        self.parser = cli.build_parser()
        self.session = keep.open_session(self.src.data)

    def reply(self, line, **over):
        import json
        from jadart import cli, serve
        req = {"build": serve.build_id(), "sha256": self.sha, "argv": line,
               "origin": self.src.origin, "path": self.src.path,
               "member": self.src.member, "color": [False, False],
               "tty": [False, False], "room": serve.headroom()}
        req.update(over)
        return serve._reply(self.src, self.sha, json.dumps(req).encode("ascii"),
                            lambda a, s, c, r: cli._answer(self.parser, a, s, c, r))

    def ask(self, argv, **over):
        r = self.reply(argv, **over)
        assert r["ok"] is True, (argv, r)
        return (r["exit"], "".join(t for fd, t in r["out"] if fd == 1),
                "".join(t for fd, t in r["out"] if fd == 2))

    def close(self):
        from jadart import keep
        keep.close_session()


def _dispatch_rows(*mid, recv="x2"):
    """A dispatch-table call on the object in `recv`: the class id read, `mid`, which
    makes the row out of it in x30, and the call through the table."""
    return [("ldur", f"x0, [{recv}, #-1]"), ("ubfx", "x0, x0, #0xc, #0x14"), *mid,
            ("ldr", "x30, [x21, x30, lsl #3]"), ("blr", "x30"), ("ret", "")]


def _flags_371(setter, a, b):
    """N, Z, C and V as an arm64 CPU leaves them after `cmp a, b` (or `subs`) and
    after `cmn a, b` (or `adds`), for two 64-bit values."""
    m = (1 << 64) - 1
    y, carry = ((~b) & m, 1) if setter in ("cmp", "subs") else (b, 0)
    total = a + y + carry
    r = total & m
    return (r >> 63, int(r == 0), total >> 64,
            int((a >> 63) == (y >> 63) and (r >> 63) != (a >> 63)))


_HOLDS_371 = {
    "hs": lambda n, z, c, v: c == 1, "lo": lambda n, z, c, v: c == 0,
    "hi": lambda n, z, c, v: c == 1 and z == 0,
    "ls": lambda n, z, c, v: c == 0 or z == 1}


def _reads_371(cond, env):
    """What a printed condition says for the register values `env`: Dart's 64-bit
    wrapping arithmetic either side of one comparison, signed unless the operator
    carries the unsigned mark."""
    m = (1 << 64) - 1
    lhs, rel, rhs = re.fullmatch(r"(.+) (u?(?:[<>]=?)|[=!]=) (.+)", cond).groups()
    a, b = (eval(side, {}, env) & m for side in (lhs, rhs))
    if not rel.startswith("u"):
        a, b = (v - (1 << 64) if v >> 63 else v for v in (a, b))
    return {"==": a == b, "!=": a != b, "<": a < b, "<=": a <= b, ">": a > b,
            ">=": a >= b}[rel.lstrip("u")]


def _sx(v, n):
    """The low `n` bits of `v`, sign-extended."""
    v &= (1 << n) - 1
    return v - (1 << n) if v >> (n - 1) else v


#: Entry values that tell a 32-bit read from a 64-bit one: each half at its edges.
_W_EDGE = (0, 1, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0x7fffffff, 0x80000000,
           0xffffffff, 0x100000000, 0x17fffffff, 0x180000000, 0xffffffff00000000,
           0xffffffff7fffffff, 0xffffffff80000000, (1 << 63) - 1, 1 << 63, (1 << 64) - 1)


def _w_env(rng, regs=("x5", "x6")):
    """Random 64-bit register values, weighted to `_W_EDGE` and to two registers that
    agree in their low half and differ above it."""
    env = {r: rng.choice((rng.getrandbits(64), rng.getrandbits(32), rng.choice(_W_EDGE)))
           for r in regs}
    if len(regs) > 1 and rng.random() < 0.2:
        env[regs[1]] = env[regs[0]] & 0xffffffff | rng.choice(_W_EDGE) >> 32 << 32
    return env


# Base objects, read out of the vm snapshot (#364).

def _vm_snapshot_of(d: bytes):
    """(isolate header, the vm snapshot up to the last byte its header counts) of the
    library `d`."""
    from jadart.macho import open_container
    from jadart.snapshot import parse_blob
    c = open_container(d)
    blob = c.symbol_bytes("_kDartVmSnapshotData")
    return (parse_blob(c.symbol_bytes("_kDartIsolateSnapshotData"), "isolate"),
            blob[:struct.unpack_from("<q", blob, 4)[0] + 4])


def _with_vm_snapshot(tmp_path, d: bytes, blob: bytes) -> str:
    """The path of a copy of the library `d` whose vm snapshot starts with `blob`."""
    from jadart.elf import Elf
    elf = Elf(d)
    at = elf.va_to_offset(elf.symbols["_kDartVmSnapshotData"].value)
    path = tmp_path / "libapp.so"
    path.write_bytes(d[:at] + bytes(blob) + d[at + len(blob):])
    return str(path)


def _lift_json(target):
    """The one function `lift CLEAN <target> -j` prints."""
    import contextlib
    import io
    import json
    from jadart import cli
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main(["lift", CLEAN, target, "-j"])
    doc = json.loads(buf.getvalue())
    assert rc == 0 and doc["ok"] is True, doc
    fns = doc["functions"]
    assert all("calls" in f and "strings" in f for f in fns), target
    return fns[0]


def _rows_485(src, base=0x1000):
    """The rows of `src`, a row a line as an assembler takes them: `L:` names the next
    row and a branch to it takes its address, `bl SOVF` calls the stack overflow stub
    and `bl SOVFF` the one that keeps the FPU registers, `bl TTS` a type-testing one,
    `bl WB` and `bl AWB` the write barriers, `bl MINT` and `bl MINT1` the stubs that
    allocate a Mint, `bl CALL` a function, and `bl THROW` and `bl RANGE` the stubs that
    throw, and `bl DBL` the one that boxes a double."""
    notes = {"SOVF": _STACK_424, "TTS": "  ; -> _iso_stub_DefaultTypeTestStub",
             "SOVFF": "  ; -> _iso_stub_StackOverflowSharedWithFPURegsStub",
             "WB": "  ; -> _iso_stub_WriteBarrierWrappersStub", "CALL": "  ; -> foo",
             "AWB": "  ; -> _iso_stub_ArrayWriteBarrierStub", "MINT": _MINT_509,
             "MINT1": "  ; -> _iso_stub_AllocateMintStub",
             "MINTF": "  ; -> _iso_stub_AllocateMintSharedWithFPURegsStub",
             "THROW": "  ; -> _iso_stub_ThrowStub",
             "RANGE": "  ; -> _iso_stub_RangeErrorSharedWithoutFPURegsStub",
             "DBL": "  ; -> _iso_stub_AllocateDoubleStub"}
    at, rows = {}, []
    for ln in filter(None, (ln.strip() for ln in src.splitlines())):
        if ln.endswith(":"):
            at[ln[:-1]] = base + 4 * len(rows)
        else:
            rows.append(ln)
    out = []
    for ln in rows:
        mn, _, op = ln.partition(" ")
        head, sep, last = op.rpartition(", ")
        if op in notes:
            out.append((mn, "#0x9000", notes[op]))
        else:
            out.append((mn, f"{head}{sep}#0x{at[last]:x}" if last in at else op))
    return out


def _lift_485(src, base=0x1000, dart="3.12.2"):
    """Tier 3 of `src`, read as `_rows_485` reads it, as rows of a snapshot of the
    release `dart` (`_slots_509`)."""
    from jadart.expr import lift_function
    ann = _slots_509(_noted_509(_rows_485(src, base), base), dart)
    return [ln.strip() for ln in lift_function(ann)]


def _slots_509(rows, dart="3.12.2", compressed=True):
    """`rows` as `annotate` hands them on for an arm64 snapshot of the release `dart`,
    with the Thread offsets the release has (`vmstubs.thread_slots`); none where
    `dart` is None or the tree has no table."""
    from types import SimpleNamespace as NS
    from jadart import disasm, versions
    ann = disasm.Annotated(rows)
    try:
        from jadart.vmstubs import thread_slots
    except ImportError:                    # a tree from before the table (#509)
        return ann
    epoch = next((e for e in versions._EPOCHS.values() if e.dart == dart), None)
    image = NS(epoch=epoch, arch=NS(name="arm64", compressed=compressed))
    ann.thread_slots = thread_slots(image)
    return ann


def _cut_509(src, dart="3.12.2"):
    """The mnemonics of the rows of `src` that strip_boilerplate blanks or rewrites: a
    cut stack check gives its `b.ls`, a barrier its `tst`, a box its `b.eq`."""
    from jadart.expr import strip_boilerplate
    rows = _slots_509(_noted_509(_rows_485(src), 0x1000), dart)
    return [a[1] for a, b in zip(rows, strip_boilerplate(rows)) if a[1:3] != b[1:3]]


#: A loop that runs `%s` on each of its x4 & 3 trips, and where it leaves to.
_FIRST_485 = ("and x4, x4, #3\nmov x5, #0\nL1:\ncmp x5, x4\nb.ge L2\n%s\n"
              "add x5, x5, #1\nb L1\nL2:\n")
#: The stack check a loop opens with, and its slow path, which stands past the `ret`.
_CHECK_485 = "ldr x16, [x26, #0x48]\ncmp x15, x16\nb.ls LS6\nLB7:\n"
_SLOW_485 = "LS6:\nbl %s\nb LB7\n"
_STORE_485 = "stur x12, [x8, #0x17]\n"


def _second_485(inside="", after="", slow="SOVF"):
    """A second loop of one trip that runs `inside`, then `after` and the `ret`. With
    `slow` it opens with the stack check, whose slow path calls that."""
    return ("mov x5, #0\nL4:\n" + (_CHECK_485 if slow else "") + "cmp x5, #1\nb.ge L5\n"
            + inside + "add x5, x5, #1\nb L4\nL5:\n" + after + "ret\n"
            + (_SLOW_485 % slow if slow else ""))


def _checks_485(src, on=True):
    """`src` with a stack check where each `CHECK` row stands, as a loop opens with one,
    and the slow paths after its last row. With `on` false, the same rows and no check."""
    slow = []

    def one(_m):
        n = len(slow)
        slow.append(f"LS{n}:\nbl SOVF\nb LB{n}\n")
        return f"ldr x16, [x26, #0x48]\ncmp x15, x16\nb.ls LS{n}\nLB{n}:\n"
    return re.sub(r"CHECK\n", one if on else "", src) + "".join(slow)


#: A loop first in an `if` arm that counts a register up to x19 and adds three to x6
#: on each trip: the counter, the loop's stack check, one more row of a trip, and the
#: rows between the loop and the return.
_COUNT_505 = ("mov x%d, #0\nmov x6, #0\ncbz x20, LT0\nL1:\n%scmp x%d, x19\nb.ge LX\n"
              "add x6, x6, #3\n%sadd x%d, x%d, #1\nb L1\nLX:\n%sadd x0, x6, x%d\nret\n"
              "LT0:\nbl THROW\n")


def _count_505(reg=5, check="CHECK\n", row="", after=""):
    return _COUNT_505 % (reg, check, reg, row, reg, reg, after, reg)


def _tag_read(at, reg="w6"):
    """Rows that compare `reg` with 0x44 at address `at` and return 1 or 2, and the
    lines the lifter closes that `if` with."""
    rows = [("cmp", f"{reg}, #0x44"), ("b.ge", f"#{at + 16:#x}"), ("mov", "x0, #1"),
            ("ret", ""), ("mov", "x0, #2"), ("ret", "")]
    return rows, ["return 1;", "} else {", "return 2;", "}"]


def _held_fr(pool, instances=None, strings=None, classes=(), doubles=None):
    from jadart.fillwalk import FillResult
    fr = FillResult(strings=dict(strings or {}), functions=[], fields=[],
                    classes=list(classes), types={}, codes=[], pool=list(pool),
                    end_pos=0, first_ref=10)
    fr.instances = dict(instances or {})
    fr.doubles = dict(doubles or {})
    fr.spans = [(10, 10_000, 600, "LoopCid")]
    return fr


def _bits(x):
    import struct
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def _held_pool_map(fr):
    from jadart import held as H
    from jadart.versions import Arch

    class PoolMap(dict):
        held = H.Holdings(fr, Arch(name="arm64", word_size=8, compressed=True))
    return PoolMap()


_RETURN_ASYNC = "  ; -> _iso_stub_ReturnAsyncStub"


def _async_lift(rows, **kw):
    """Tier 3 of `rows`, each (mnemonic, operands) or (mnemonic, operands, note)."""
    from jadart.expr import lift_function
    ann = [(i * 4, *(tuple(r) + ("",))[:3]) for i, r in enumerate(rows)]
    return [ln.strip() for ln in lift_function(ann, **kw)]


# graphs: the call graph and one function's blocks written out (#446)

def _graph_cli(*argv, code=0):
    """Run the CLI in this process; (stdout, stderr). Asserts the exit code."""
    import io
    import contextlib
    from jadart import cli
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main([*argv])
    assert rc == code, (argv, rc, err.getvalue()[-400:])
    return out.getvalue(), err.getvalue()


def _graph_json(*argv):
    import json
    return json.loads(_graph_cli(*argv, "-j")[0])


_DOT_TOKEN = re.compile(r'\s+|//[^\n]*|"(?:[^"\\\n]|\\.)*"|->|[{}\[\];,=]'
                        r'|[A-Za-z_][A-Za-z0-9_]*|-?\d+(?:\.\d+)?')


def _parse_dot(text):
    """A strict parser for the DOT Jadart writes, and nothing more: `digraph "id" {`,
    `node [a=v, ...];`, `"id" [a=v, ...];`, `"id" -> "id" [a=v, ...];`, `//` comments
    and `}`. Anything else, a character outside a token, an attribute with no value, an
    edge to an undeclared node or a node declared twice, fails. Returns [(title, nodes,
    edges)], nodes {id: attrs} and edges [(from, to, attrs)], strings unescaped."""
    toks, pos = [], 0
    while pos < len(text):
        m = _DOT_TOKEN.match(text, pos)
        assert m and m.end() > pos, f"stray text at {pos}: {text[pos:pos + 40]!r}"
        t = m.group()
        pos = m.end()
        if not t.isspace() and not t.startswith("//"):
            toks.append(t)

    def unq(t):
        assert t.startswith('"') and t.endswith('"'), t
        return re.sub(r'\\(.)', lambda m: m.group(1) if m.group(1) in '"\\'
                      else "\\" + m.group(1), t[1:-1])

    i, graphs = 0, []

    def take(want=None):
        nonlocal i
        assert i < len(toks), "ran out of tokens"
        t = toks[i]
        i += 1
        if want is not None:
            assert t == want, (want, t, i)
        return t

    def attrs():
        take("[")
        out = {}
        while True:
            k = take()
            assert re.fullmatch(r"[A-Za-z_]\w*", k), k
            take("=")
            v = take()
            assert v not in "[]{};,=" and v != "->", v
            assert k not in out, k
            out[k] = unq(v) if v.startswith('"') else v
            sep = take()
            if sep == "]":
                return out
            assert sep == ",", sep

    while i < len(toks):
        take("digraph")
        title = unq(take())
        take("{")
        nodes, edges = {}, []
        while toks[i] != "}":
            t = take()
            if t == "node":
                attrs()
            else:
                a = unq(t)
                if toks[i] == "->":
                    take("->")
                    b = unq(take())
                    edges.append((a, b, attrs()))
                else:
                    assert a not in nodes, a
                    nodes[a] = attrs()
            take(";")
        take("}")
        for a, b, _at in edges:
            assert a in nodes and b in nodes, (a, b)
        graphs.append((title, nodes, edges))
    return graphs


#: What `annotate` writes after a call to a stub that throws, by which tier 3 knows the
#: call does not return (#424).
_RANGE_424 = "  ; -> _iso_stub_RangeErrorSharedWithoutFPURegsStub"

_THROW_424 = "  ; -> _iso_stub_ThrowStub"
_STACK_424 = "  ; -> _iso_stub_StackOverflowSharedWithoutFPURegsStub"


def _lift_noted(rows, base=0x1000, **kw):
    """Tier 3 of `rows`, (mnemonic, operands) or (mnemonic, operands, note), laid out 4
    bytes apart from `base`."""
    from jadart.expr import lift_function
    ann = [(base + i * 4, r[0], r[1], r[2] if len(r) > 2 else "")
           for i, r in enumerate(rows)]
    return [ln.strip() for ln in lift_function(ann, **kw)]


#: Rows for the tests of #509. A stack check with x12 set to 7 before it and stored
#: after it, the slow path a test gives, and what that prints where the check is cut,
#: or where the register stored is one the cut loses. A frame pushed and popped around
#: a call, and a call through the thread. A write barrier's test and branch around the
#: rows given, and LR spilled around its call. A Smi box of x2 into x0 with the rows
#: given on its fall through.
_CHECK_509 = "ldr x16, [x26, #0x48]\ncmp x15, x16\nb.ls LS\nLB:\n"
_CUT_509 = "mov x12, #7\n" + _CHECK_509 + "stur x12, [x20, #0x17]\nret\nLS:\n%sb LB\n"
_KEPT_509 = ["x20.field_0x18 = 7;", "return x0;"]


def _lost(reg, ret="x0"):
    """What a store of `reg` to x20 and a `ret` print where nobody knows `reg`."""
    return [f"var {reg}_unknown;", f"x20.field_0x18 = {reg}_unknown;", f"return {ret};"]


_FRAMED_509 = ("stp x29, x30, [x15, #-0x10]!\nmov x29, x15\nbl %s\nmov x15, x29\n"
               "ldp x29, x30, [x15], #0x10\n")
_THREAD_509 = "ldr x30, [x26, #0x240]\nblr x30\n"

_BARRIER_509 = "tst x16, x28, lsr #32\nb.eq LA\n%sLA:\n"
_SPILL_509 = "str x30, [x15, #-8]!\nbl WB\nldr x30, [x15], #8\n"
_SMI_509 = "sbfiz x0, x2, #1, #31\ncmp x2, x0, asr #1\nb.eq LE\n%sLE:\n"
_STORE_509 = "stur x12, [x20, #0x17]\nret\n"

#: A call to the Code a far pool slot holds, as a deferred unit calls a stub of the
#: root unit, and the note annotate gives the stub that allocates a Mint.
_POOL_509 = ("add x30, x27, #0x45, lsl #12\nldr x30, [x30, #0xef8]\n"
             "ldur x30, [x30, #7]\nblr x30\n")


def _lift_pooled_509(src, held="_iso_stub_AllocateMintSharedWithoutFPURegsStub"):
    """Tier 3 of `src`, read as `_rows_485` reads it, where annotate read that the
    pool slot each `ldr x30, [x30, ...]` loads holds the Code named `held`
    (`Annotated.code_at`); with `held` None it read nothing there."""
    from jadart.disasm import Annotated
    from jadart.expr import lift_function
    ann = Annotated(_noted_509(_rows_485(src), 0x1000))
    if held:
        ann.code_at = {r[0]: held for r in ann if r[1:3] == ("ldr", "x30, [x30, #0xef8]")}
    return [ln.strip() for ln in lift_function(ann)]


#: A Mint allocated in line into x1 for the value in x2, as a Smi box has it where it
#: calls no stub: the bump off the thread's top, the header, the store of the value,
#: the rows given after the box and, after the function's last row, the slow path of
#: the bump as given. That path pushes what is live, calls the stub, moves the Mint
#: over and pops: the value alone, or the value and more, one or two to a row.
_INLINE_509 = ("sbfiz x1, x2, #1, #31\ncmp x2, x1, asr #1\nb.eq LE\n"
               "ldp x1, x3, [x26, #0x60]\nadd x1, x1, #0x10\ncmp x3, x1\nb.ls LS\n"
               "str x1, [x26, #0x60]\nsub x1, x1, #0xf\nmov x3, #0xd19c\n"
               "movk x3, #0x3, lsl #16\nstur x3, [x1, #-1]\nLK:\nstur x2, [x1, #7]\n"
               "LE:\n%smov x0, x1\nret\nLS:\n%sb LK\n")
_SAVE_509 = "str x2, [x15, #-8]!\nbl MINT1\nmov x1, x0\nldr x2, [x15], #8\n"


def _saves_509(n):
    """The slow path that pushes x4 and x2 as a pair and then `n` registers more."""
    regs = [f"x{r}" for r in range(5, 5 + n)]
    return ("stp x4, x2, [x15, #-0x10]!\n"
            + "".join(f"str {r}, [x15, #-8]!\n" for r in regs) + "bl MINT1\nmov x1, x0\n"
            + "".join(f"ldr {r}, [x15], #8\n" for r in reversed(regs))
            + "ldp x4, x2, [x15], #0x10\n")


_SAVES_509 = _saves_509(1)


def _pair_502(pair=(), may=None):
    """A return resolver that knows nothing of which register a call's result is read
    from, and says the functions at `pair` hand back two values and those at `may`,
    every one where it is None, can."""
    def res(pc):
        return None
    res.pair = lambda pc: pc in pair
    res.may_pair = (lambda pc: pc in may) if may is not None else (lambda pc: True)
    return res


def _lift_502(src, returns=None):
    """Tier 3 of `src` as `_rows_485` reads it, `bl CALL` landing at 0x9000."""
    return _lift_noted(_rows_485(src), 0x1000, returns=returns)


def _unset_502(body):
    """The names of `body` declared with no value that no line sets but a line reads."""
    out = []
    for ln in body:
        m = re.fullmatch(r"var (t\d+);", ln.strip())
        if not m:
            continue
        name = m.group(1)
        sets = any(re.match(rf"\s*{name} [-+*/|&^]?= ", other) for other in body)
        reads = any(re.search(rf"\b{name}\b", other) for other in body if other != ln)
        if reads and not sets:
            out.append(name)
    return out


def _image_502(words, ranges):
    """An image of `words`, {address: instruction word} over nops, cut into `ranges`,
    (start, size, owner ref) each."""
    import types
    from jadart.disasm import CodeRange
    text = [0xD503201F] * (max(a + n for a, n, _o in ranges) // 4)
    for at, w in words.items():
        text[at // 4] = w
    return types.SimpleNamespace(
        arch=None, text=b"".join(w.to_bytes(4, "little") for w in text),
        all_ranges=[CodeRange(a, n, o) for a, n, o in ranges])


#: A count up to a field read above the loop. One way out of the loop is a goto to a
#: label, and the other runs the rows put in for `%s` on its way to the same label.
_LABEL_506 = ("ldur x11, [x3, #0x17]\nmov x12, #0\nL1:\nCHECK\ncmp x12, x11\nb.ge LX\n"
              "cbz x2, LJ\nadd x12, x12, #2\nb L1\nLX:\n%sLJ:\nadd x0, x12, x11\n"
              "cbz x4, LT\nret\nLT:\nbl THROW\n")


def _local_x4_426(rows):
    """`rows`, then x4 reloaded from the frame and a call: the shape of #426."""
    return rows + [("ldur", "x4, [x29, #-0x10]"), ("bl", "#0x100")]


#: A stack check as a function opens with one, the slow path it branches to at `S`.
_CHECK_423 = "ldr x16, [x26, #0x38]\ncmp x15, x16\nb.ls S\nB:\n"


def _thread_365(dart="3.12.2", compressed=True, arch="arm64"):
    """The Thread slots `vmstubs.thread_jumps` gives an image of that release and
    target."""
    from types import SimpleNamespace as NS
    from jadart.vmstubs import thread_jumps
    image = NS(epoch=NS(dart=dart), arch=NS(name=arch, compressed=compressed))
    return thread_jumps(image)


def _lift_361(src, **kw):
    return _lift_noted(_rows_485(src), 0x1000, **kw)


#: Pool slots whose offsets hold the text `x27`, and one a far load reaches.
_POOL_PP = {0x270: '""', 0x278: '"seven"', 0x27f8: '"far"', 0x60: '"sixty"',
            0x8270: '"farhi"'}


def _annotate_pp(rows):
    """annotate() of `rows`, (mnemonic, operands), 4 bytes apart, over `_POOL_PP`."""
    from jadart.disasm import annotate
    dis = [(0x1000 + 4 * i, mn, op) for i, (mn, op) in enumerate(rows)]
    return annotate(dis, {}, _POOL_PP, kinds=[(None, None)] * len(dis))


def _double_408(regs, fpu, receiver):
    """A resolver for one callee that reads the x registers `regs` and the V registers
    `fpu` on entry, and takes a receiver where `receiver` says so (None: not known)."""
    ar = _callee_358(None, regs, fpu=fpu)
    ar.receiver = lambda pc: receiver
    return ar


def _frame_497(saves, after, n=20, **kw):
    """Tier 3 of a frame of `n` saves that read no memory and then one save of each
    of `saves`, `after`, and a reload of each of `saves` stored to a field: past
    `_PIN_FEW` slots, as a store asks by `_Slots.heads` (#497)."""
    src = []
    for i in range(n):
        src += [f"add x7, x1, #{i}", f"stur x7, [x29, #-{8 * (i + 1)}]"]
    for j, s in enumerate(saves):
        src += s.split("; ") + [f"stur x7, [x29, #-{8 * (n + j + 1)}]"]
    src += after.split("; ")
    for j in range(len(saves)):
        src += [f"ldur x5, [x29, #-{8 * (n + j + 1)}]", "stur x5, [x4, #0x107]"]
    return _lift_noted(_rows_485("\n".join(src + ["ret"])), **kw)


#: Two tests that go to one tail, the shape of #425: a Smi test and two class-id tests
#: at 0x189f4 on the clean fixture, with the stub tail a store and a `ret` here.
_TAIL_425 = ("tbz w0, #0, LT\nldur x9, [x3, #7]\ncmp x5, #1\nb.eq LS\ncmp x5, #2\n"
             "b.ne LT\nLS:\nstur x9, [x3, #0xf]\nret\nLT:\nstur x6, [x3, #0x17]\nret\n")


def _rows_noted_425(src):
    """The rows of `src` as build_cfg takes them, at 0x1000."""
    return [(0x1000 + 4 * i, mn, op, "") for i, (mn, op) in enumerate(_rows_485(src))]


def _ahead_486(body):
    """The names `body` declares with no value, `var tN;`."""
    return {m.group(1) for ln in body
            if (m := re.fullmatch(r"\s*var (t\d+);", ln)) is not None}


def _lift_415(src, compressed=True, dart="3.12.2", receiver=None):
    """Tier 3 of `src` as `_lift_485` lifts it, for an arm64 build whose pointers are
    `compressed` or not, of the release `dart`, with `receiver` its register names."""
    from types import SimpleNamespace as NS
    from jadart.expr import lift_function
    ann = _slots_509(_noted_509(_rows_485(src), 0x1000), dart, compressed)
    arch = NS(name="arm64", compressed=compressed)
    return [ln.strip() for ln in lift_function(ann, receiver=receiver, arch=arch)]


def _cmp_415(a, b):
    """Rows that compare `a` with `b` in 32 bits and return one of two numbers."""
    return (a + b + "cmp w0, w16\nb.ne L\nmov x0, #1\nret\nL:\nmov x0, #2\nret\n")


_SENTINEL_415 = "ldr x16, [x26, #0x90]\n"


def _cmp_417(head, cmp="cmp w5, #3\nb.ne L\n"):
    """`head`, then a 32-bit compare of x5 that picks which of 1 and 2 to return."""
    return _lift_485(head + cmp + "mov x0, #1\nret\nL:\nmov x0, #2\nret\n")


def _tag_418(head, cmp="cmp w6, #0x44\nb.ne L\n"):
    """`head`, then a 32-bit compare of x6 that picks which of 1 and 2 to return."""
    return _lift_485(head + cmp + "mov x0, #1\nret\nL:\nmov x0, #2\nret\n")


_NAMED_418 = "ldur x2, [x1, #7]\nand x8, x2, #0xff\nstur x6, [x1, #7]\nlsl x6, x8, #1\n"

DART_3_14_BETA = "6b959e9909a17b8e29b0663a6d99e646"


def _signed_408(regs, fpu, receiver, params):
    """`_double_408` for a callee that kept its signature: `params` what
    EntryNames._param_kinds says of it, (implicit first parameter, kinds)."""
    ar = _double_408(regs, fpu, receiver)
    ar.params = lambda pc: params
    return ar


# x86_64 at tier 1 (#448). The fixture is tests/fixtures/app built for android-x64-release by
# tools/build_corpus.py with Flutter 3.44.0 (Dart 3.12.0); the obfuscated twin is the
# same build with --obfuscate.
CLEAN_X64 = os.path.join(ROOT, "tests/fixtures/clean-x64/lib/x86_64/libapp.so")


def _x64_fixture(path=None):
    """The x64 fixture loaded, or a skip by the caller's name when it is not there."""
    from jadart.disasm import load_instructions
    path = path or CLEAN_X64
    if not os.path.exists(path):
        _skip(f"  SKIP {sys._getframe(1).f_code.co_name} (no x64 fixture)")
    return load_instructions(path)


#: Registers of arm64 and of the rows x64lift.py writes, none of them x86_64's.
_ROW_REG = re.compile(r"(?<![\w.$@#\"])(?:[xw](?:[0-9]|[12][0-9]|3[01])|[dq][0-9]+)"
                      r"(?![\w$(:])")

#: Two tests in different arms that both go to LR, a block that returns or jumps out.
_LEAF_425 = ("cmp x5, #1\nb.eq LA\ncmp x6, #2\nb.eq LR\nstur x6, [x3, #0x17]\nb LJ\nLA:\n"
             "cmp x7, #3\nb.eq LR\nstur x7, [x3, #0xf]\nLJ:\nstur x5, [x3, #0x1f]\nret\n"
             "LR:\n{tail}")


def _no_gotos_425(got):
    return not [ln for ln in got if ln.startswith(("goto L_", "L_0x"))]


#: A test, a store and a second test that both leave to LF, whose rows are `tail`.
_VALUE_425 = ("cbz x1, LF\nldur x4, [x2, #0xf]\nstur x4, [x2, #0x17]\ncbz x4, LF\n"
              "mov x0, #1\nb LJ\nLF:\n{tail}LJ:\nstur x0, [x2, #7]\nret\n")

#: Two arms that each do `a` or `b` and then leave to LR, whose rows are `tail`.
_WAYS_425 = ("cmp x5, #1\nb.eq LA\n{b}\ncbz x19, LR\nstur x6, [x20, #0x17]\nb LJ\nLA:\n"
             "{a}\ncbz x23, LR\nstur x7, [x20, #0xf]\nLJ:\nstur x5, [x20, #0x1f]\nret\n"
             "LR:\n{tail}\nret\n")

#: The line over a body in an exported tree: the address, the size, the cut.
_BODY_LINE = re.compile(r"^(  )?(\S.*)\(.*\) \{  // (?:isolate\+)?0x([0-9a-f]+), "
                        r"(\d+) bytes(?:, TRUNCATED: (\d+) of (\d+) instructions)?"
                        r"(?:, the code of \d+ functions)?$")


def _exported(out) -> tuple:
    """({address: (file, name, bytes, instructions cut)}, lines marked no code, text of
    each file) of an exported tree, read from what it prints and nothing else."""
    src, bodies, empty, texts = os.path.join(str(out), "sources"), {}, 0, {}
    for d, _dirs, files in os.walk(src):
        for f in files:
            rel = os.path.relpath(os.path.join(d, f), src).replace(os.sep, "/")
            with open(os.path.join(d, f), encoding="utf-8") as fh:
                texts[rel] = fh.read()
            for ln in texts[rel].split("\n"):
                m = _BODY_LINE.match(ln)
                if m:
                    at = int(m[3], 16)
                    assert at not in bodies, (rel, bodies[at], ln)
                    bodies[at] = (rel, m[2], int(m[4]), int(m[6] or 0) - int(m[5] or 0))
                empty += "();  // no code (" in ln
    return bodies, empty, texts


#: A double boxed in line. `{slow}` is the arm for when there is no room, where d1, d2,
#: x2 and x6 are live: the rows the compiler puts there save them, call the stub, and
#: pop them.
_BOX_ROOM = """
    ldur d1, [x1, #7]
    ldur x5, [x1, #0xf]
    fadd d2, d1, d0
    add x6, x5, #1
    ldp x3, x4, [x26, #0x60]
    add x3, x3, #0x10
    cmp x4, x3
    b.ls LS
    str x3, [x26, #0x60]
    sub x3, x3, #0xf
    LB:
    stur d1, [x3, #7]
    stur d2, [x2, #0x17]
    stur x6, [x2, #0x1f]
    stur x0, [x2, #0x27]
    ret
    LS:
    {slow}
    b LB
    """
_PUSH_BOX = "stp q1, q2, [x15, #-0x20]!\nstp x2, x6, [x15, #-0x10]!\n"
_POP_BOX = "ldp x2, x6, [x15], #0x10\nldp q1, q2, [x15], #0x20"


def _box_room(slow):
    """(whether d1 and d2, whether x2 and x6 read after the two arms as before them, the
    lines) for `_BOX_ROOM` with `slow` as its slow path."""
    got = _lift_485(_BOX_ROOM.format(slow=slow))
    after = got[len(got) - got[::-1].index("}"):]
    return ("x1.field_0x8 + d0" in " ".join(after),
            "x2.field_0x20 = x1.field_0x10 + 1;" in after, got)


def _dart_tokens_left(lines) -> list:
    """The lines of respelled text that still hold a spelling the Dart parser refuses,
    by their tokens: what stands in for `dart format` where there is no dart."""
    from jadart import dartspell
    bad = []
    for ln in lines:
        code = dartspell._split(ln)[0]
        toks = [t for k, t in dartspell._tokens(code, dartspell._DART)
                if k not in ("ws", "str")]
        text = " ".join(toks)
        if ("@" in toks or " u< " in f" {text} " or "( ... )" in text or ", ... )" in text
                or re.search(r"[\w$)] ~ ", text)       # a mark, and no operator
                or "goto" in toks and "goto (" not in text
                or code.strip() and code.rstrip()[-1] not in ";{}"):
            bad.append(ln)
    return bad


def _unknown_591(out, name):
    """Whether `name` is declared in `out` and never assigned: a value nobody knows."""
    return f"var {name};" in out and not any(ln.startswith(f"{name} = ") for ln in out)


#: A frame round `%s`, the stores of #580's calls and the calls.
_FRAME_580 = ("stp x29, x30, [x15, #-16]!\nmov x29, x15\n%s\n"
              "mov x15, x29\nldp x29, x30, [x15], #16\nret\n")
#: Two words pushed for a call, x1 the first.
_TWO_580 = "str x1, [x15, #-8]!\nstr x2, [x15, #-8]!\n"

#: A loop that calls out three times, and leaves at its head (#574).
_LOOP_574 = "mov x19, #3\nL1:\ncbz x19, L2\nsub x19, x19, #1\nbl CALL\nb L1\nL2:\n"


def _chain_584(n, row="mov x%d, x%d"):
    """`n` loops of two trips, each setting its own register from the one before it by
    `row`, the first from x0, and x0 set after them to the last one plus 1."""
    regs = [1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 19, 20]
    return "mov x1, x0\n" + "".join(
        f"mov x9, #2\nL{i}:\n{row % (regs[i + 1], regs[i])}\nsub x9, x9, #1\n"
        f"cbnz x9, L{i}\n" for i in range(n)) + f"add x0, x{regs[n]}, #1\nret\n"


#: #590's program: a loop whose body leaves by a `break`, a goto or a `return` on every
#: path, in a loop two gotos make.
_LEFT_590 = """
and x24, x25, #3
L4:
and x25, x19, #3
L7:
cbz x25, L8
and x19, x6, #3
L9:
cbz x3, L13
ret
L13:
ldur x6, [x20, #7]
tbz w6, #3, L5
cbz x19, L10
b L9
L10:
b L7
L8:
cbz x24, L5
sub x24, x24, #1
b L4
L5:
ret
"""


def _ar_571(entry=None, dart=(0x9000,)):
    """A resolver for _sent_571: `entry` maps a pc to what the function there reads, and
    `dart` are the pcs of functions; any other target is code no Function owns. A
    function below 0x9000 reads no argument off the stack."""
    ar = lambda pc: None if pc >= 0x9000 else 0
    ar.entry = lambda pc: (entry or {}).get(pc, ((), False, False))
    ar.owner = lambda pc: 7
    ar.receiver = lambda pc: True if pc in dart else None
    ar.convention = "reg"
    return ar


def _two_walks_596():
    """A body walked twice: a read saved to a slot whose field is stored to before the
    reload (#481), after a call that takes an argument and before a loop."""
    rows = [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15"),
            ("sub", "x15, x15, #0x20"), ("mov", "x1, x2"), ("bl", "#0x9000"),
            ("ldur", "x7, [x0, #7]"), ("stur", "x7, [x29, #-8]"),
            ("stur", "x0, [x0, #7]"), ("cmp", "x0, #3"), ("b.eq", "#0x30"),
            ("ldur", "x3, [x29, #-8]"), ("stur", "x3, [x0, #0xf]"),
            ("add", "x0, x0, #1"), ("cmp", "x0, #9"), ("b.lt", "#0x30"),
            ("mov", "x15, x29"), ("ldp", "x29, x30, [x15], #0x10"), ("ret", "")]
    return [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]


#: A frame of 0x20 and its epilogue, for the tests that move SP in between (#581).
_FRAME_581 = "stp x29, x30, [x15, #-0x10]!\nmov x29, x15\nsub x15, x15, #0x20\n"
_LEAVE_581 = "mov x15, x29\nldp x29, x30, [x15], #0x10\nret\n"

#: A switchable call of two arguments, from `mov x4, #0` on (#581, #579).
_SWITCH_RUN_581 = [("mov", "x4, #0"), ("ldr", "x0, [x15, #8]"),
                   ("ldp", "x5, x30, [x27, #0x10]"), ("blr", "x30")]


def _spilled_579(rows, ar=None):
    """The lines of a body with a slot of 8 bytes at FP - 8 that `rows` works on and that
    is what it returns (#579)."""
    frame = [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15"),
             ("sub", "x15, x15, #8")]
    leave = [("ldur", "x0, [x29, #-8]"), ("mov", "x15, x29"),
             ("ldp", "x29, x30, [x15], #0x10")]
    return _lift_358(frame + rows + leave, _pool_358(*_POOL_358),
                     ar or _callee_358(None, convention="stack"))


#: A loop that keeps x5 in a slot and takes it back each trip, left by a jump through a
#: register and from its head for code that reads the slot and not x5.
_KEPT_575 = """stp x29, x30, [x15, #-0x10]!
mov x29, x15
sub x15, x15, #0x20
mov x4, #0
mov x5, %s
LH:
stur x5, [x29, #-0x10]
stur x4, [x29, #-8]
cmp x4, #9
b.eq LO
ldr x6, [x1, x4, lsl #3]
cbz x6, LJ
%sldur x4, [x29, #-8]
ldur x5, [x29, #-0x10]
LT:
add x4, x4, #1
b LH
LJ:
br x3
%sLO:
cbz x2, LP
ldur x0, [x29, #-0x10]
stur x0, [x1, #7]
LP:
mov x0, x22
mov x15, x29
ldp x29, x30, [x15], #0x10
ret
"""

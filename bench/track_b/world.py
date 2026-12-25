"""The world a real body runs in: where the object pool, the thread, the heap and the
frame are, what each word of memory holds before the run, and what a call hands back.

One World is one entry state of one function. The CPU, the disassembly baseline and every
tool's text read the same World, so a load at one address, or the second call to one
function, gives each of them the same value. Everything is drawn from the seed; what the
snapshot states (the pool, and the constants in it) is not drawn. RULES.md, track B, says
why each part is as it is."""
import random
import struct

M64 = (1 << 64) - 1
HEAP = 0x5                               # the compressed heap's upper word (x28)
H = HEAP << 32
NULL = H | 0x00100001
TRUE, FALSE = NULL + 0x20, NULL + 0x30   # as the VM lays them out: bit 4 is set in false
CELLS, NCELL, CELL = H | 0x01000000, 4096, 0x100
STATIC = H | 0x02000000                  # what the thread's words point at
CONST = H | 0x04000000                   # the constants of the pool
FRESH = H | 0x08000000                   # what allocation stubs hand back
ARGDESC = H | 0x0C000001
THREAD = 0x600000000
POOL = 0x610000000
DISPATCH = 0x620000000
SELECT = 0x660000000                     # what an entry of the dispatch table points at
ENTRY = 0x670000000                      # the entry points of the pool's stubs and types
TEXT = 0x700000000                       # where the app's instructions image is mapped
SP0 = 0x7F0000000
STACK = (SP0 - 0x100000, SP0 + 0x10000)
END = 0x6F0000000
PAGE = 0x1000


# Where the thread keeps null and the two booleans, by release (the SDK's
# runtime_offsets_extracted.h, arm64 with compressed pointers).
def thread_words(dart):
    v = tuple(int(x) for x in dart.split(".")[:2])
    null = 0xD0 if v < (3, 0) else 0x70 if v < (3, 5) else 0x78 if v < (3, 10) else 0x88
    true = null + (0x10 if v >= (3, 11) else 8)
    return {null: NULL, true: TRUE, true + 8: FALSE}


def number(rng):
    """A 64 bit integer as Dart code meets them: mostly small, sometimes anything."""
    r = rng.random()
    if r < 0.60:
        return rng.randrange(0, 12)
    if r < 0.75:
        return rng.randrange(0, 1000)
    if r < 0.85:
        return -rng.randrange(1, 300) & M64
    if r < 0.93:
        return rng.getrandbits(32)
    return rng.getrandbits(64)


def real(rng):
    r = rng.random()
    if r < 0.35:
        return float(rng.randrange(-4, 20))
    if r < 0.9:
        return round(rng.uniform(-500.0, 500.0), 3)
    return rng.uniform(-1e9, 1e9)


def bits(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


class World:
    def __init__(self, app, seed, hints=()):
        self.app, self.seed = app, seed
        self.hints = tuple(hints)       # class ids and small constants the body compares
        self.pages = {}                 # page -> its bytes before the run
        self.patch = {}                 # address -> bytes drawn again (see machine.py)
        self.given = {}                 # register or call result drawn again
        self.fresh = {}                 # (stub, n) -> the object it hands back
        self.box = {}                   # object -> "int" or "double", for number boxes
        self.where = {}                 # ref of a pool constant -> its address
        self.objs = {}                  # address -> ref
        rng = random.Random(f"{seed}:regs")
        self.regs = {}
        for i in range(31):
            self.regs[i] = self.value(rng) if 1 <= i <= 7 else number(rng)
        self.regs.update({4: ARGDESC, 15: SP0, 21: DISPATCH, 22: NULL, 26: THREAD,
                          27: POOL, 28: HEAP, 29: SP0 + 0x400, 30: END})
        self.fregs = {i: bits(real(rng)) for i in range(32)}

    # --- drawing one value
    def pointer(self, rng):
        return CELLS + CELL * rng.randrange(NCELL) + 1

    def value(self, rng):
        """A tagged value in a register or a stack slot."""
        r = rng.random()
        if r < 0.62:
            return self.pointer(rng)
        if r < 0.80:
            return 2 * rng.randrange(0, 12)
        if r < 0.88:
            return NULL
        if r < 0.96:
            return rng.choice((TRUE, FALSE))
        return 2 * number(rng) & 0xFFFFFFFE

    def kind(self, what, rng):
        """A value of the kind the code turned out to need."""
        return {"pointer": self.pointer, "number": number,
                "address": lambda r: self.pointer(r) - 1,
                "small": lambda r: r.randrange(0, r.choice((12, 12, 1000))),
                "bool": lambda r: r.choice((TRUE, FALSE)),
                "double": lambda r: bits(real(r))}[what](rng)

    def tags(self, rng):
        """An object's header word: a class id at bit 12, no garbage collector bits."""
        r = rng.random()
        if self.hints and r < 0.5:
            cid = max(1, rng.choice(self.hints) + rng.choice((0, 0, 0, 1, -1)))
        else:
            cid = rng.choice(self.cids)
        return (cid & 0xFFFFF) << 12 | 0x200

    @property
    def cids(self):
        got = self.__dict__.get("_cids")
        if got is None:
            got = self._cids = sorted(self.app.cids) or [100]
        return got

    # --- memory before the run
    def page(self, at):
        """The bytes of the page at `at`, drawn on first use."""
        got = self.pages.get(at)
        if got is None:
            got = self.pages[at] = bytes(self._page(at))
        return got

    def _page(self, at):
        out = bytearray(PAGE)
        rng = random.Random(f"{self.seed}:page:{at:x}")
        if POOL <= at < DISPATCH:
            for k in range(0, PAGE, 8):
                struct.pack_into("<Q", out, k, self.slot(at + k - POOL))
        elif THREAD <= at < POOL:
            # Each word points at an object of its own, a lower one the higher the
            # offset: the stack limit is below SP and the inline allocator is full.
            for k in range(0, PAGE, 8):
                n = (at - THREAD + k) // 8
                v = thread_words(self.app.dart).get(at - THREAD + k)
                struct.pack_into("<Q", out, k, v if v is not None else
                                 (STATIC + 0x4000 * (0x7FF - n % 0x800)) | 1)
        elif STACK[0] <= at < STACK[1]:
            for k in range(0, PAGE, 8):
                struct.pack_into("<Q", out, k, self.value(rng))
        elif STATIC <= at < CONST:
            for k in range(1, PAGE - 8, 8):     # static fields: whole pointers
                struct.pack_into("<Q", out, k, self.value(rng))
        elif DISPATCH <= at < TEXT:
            for k in range(0, PAGE, 8):
                struct.pack_into("<Q", out, k, SELECT + (at + k - DISPATCH) // 2)
        elif CONST <= at < FRESH:
            self._words(out, rng)
            for base in range(at - 0x1000, at + PAGE, 0x40):
                self._constant(out, at, base)
        elif FRESH <= at < ARGDESC - 1:
            for k in range(0, PAGE, 4):
                struct.pack_into("<I", out, k, NULL & 0xFFFFFFFF)
            for k in range(0, PAGE, CELL):
                struct.pack_into("<Q", out, k, self.tags(rng))
        elif at == ARGDESC - 1:
            n = rng.randrange(1, 5)
            for k in range(0x10, PAGE, 4):
                struct.pack_into("<I", out, k, NULL & 0xFFFFFFFF)
            struct.pack_into("<Q4I", out, 8, 10, 0, 2 * n, 2 * n, 2 * n)
        else:
            self._words(out, rng)
        for a, b in self.patch.items():
            for i, c in enumerate(b):
                if at <= a + i < at + PAGE:
                    out[a + i - at] = c
        return out

    def _words(self, out, rng):
        """Heap: compressed references and small integers, a header every CELL bytes. No
        integer here is negative: a text that prints a 32 bit read seldom says whether
        it is signed, and the two readings then agree."""
        for k in range(0, PAGE, 4):
            v = self.value(rng) & 0xFFFFFFFF
            struct.pack_into("<I", out, k, v if v & 1 or v < 1 << 31 else -v & 0xFFFFFFFF)
        for k in range(0, PAGE, CELL):
            struct.pack_into("<Q", out, k, self.tags(rng))

    # --- the pool and its constants, as the snapshot states them
    def slot(self, off):
        kind, val = self.app.pool.get(off, ("empty", None))
        if kind == "imm":
            return val & M64
        return self.constant(val) if kind == "ref" else 0

    def constant(self, ref):
        """What a register holds after loading constant `ref`: an address, or a Smi."""
        kind = self.app.objects.get(ref, ("other", 0))
        if kind[0] == "null":
            return NULL
        if kind[0] == "bool":
            return TRUE if kind[1] == "true" else FALSE
        if kind[0] == "int" and -(1 << 30) <= kind[1] < 1 << 30:
            return 2 * kind[1] & 0xFFFFFFFF
        at = self.where.get(ref)
        if at is None:
            size = 0x40
            if kind[0] == "array":
                size = 0x10 + 4 * len(kind[1])
            elif kind[0] == "string":
                size = 0x10 + 2 * min(len(kind[1]), 0x400)
            elif kind[0] == "instance":
                size = 8 + 4 * len(kind[3])
            size = min(size + 0x3F & ~0x3F, 0x1000)
            top = self.__dict__.setdefault("_top", CONST)
            if (top & 0xFFF) + size > 0x1000:     # no constant crosses a page
                top = (top + 0xFFF) & ~0xFFF
            self._top = top + size
            at = self.where[ref] = top + 1
            self.objs[at] = ref
            self.pages.pop(top & ~0xFFF, None)
        return at

    def _constant(self, out, page, base):
        ref = self.objs.get(base + 1)
        if ref is None or not page <= base < page + PAGE:
            return
        o, at = self.app.objects.get(ref, ("other", 0)), base - page
        lay = lambda k, fmt, v: at + k + struct.calcsize(fmt) <= PAGE and \
            struct.pack_into(fmt, out, at + k, v)
        if o[0] == "type" or ref in self.app.code_refs:
            for k in range(4):              # its entry points, told apart by address
                lay(8 + 8 * k, "<Q", ENTRY + 0x40 * ref + 8 * k)
        elif o[0] == "double":
            lay(8, "<Q", o[1])
        elif o[0] == "int":
            lay(8, "<Q", o[1] & M64)
        elif o[0] == "string":
            lay(8, "<Q", 2 * len(o[1]))
            for i, c in enumerate(o[1][:0x400]):
                lay(16 + i, "<B", ord(c) & 0xFF)
        elif o[0] == "array":
            lay(12, "<I", 2 * len(o[1]))
            for i, r in enumerate(o[1]):
                lay(16 + 4 * i, "<I", self.constant(r) & 0xFFFFFFFF)
        elif o[0] == "instance":
            lay(0, "<Q", (o[1] & 0xFFFFF) << 12 | 0x200)
            for i, v in enumerate(o[3]):
                raw = o[2] >> (i + 2) & 1
                lay(8 + 4 * i, "<I", (v if raw else self.constant(v)) & 0xFFFFFFFF)

    # --- what a call hands back
    def result(self, key, n, part="x0"):
        """Register `part` after the n-th call of `key`, the same whoever makes it."""
        got = self.given.get((key, n, part))
        if got is None:
            rng = random.Random(f"{self.seed}:{key}:{n}:{part}")
            if part[0] == "d":
                got = bits(real(rng))
            elif key == ("is",):
                got = rng.choice((TRUE, FALSE))
            else:
                got = self.value(rng)
            self.given[key, n, part] = got
        return got

    def allocate(self, key, n, box=None):
        """The object the n-th call of an allocation stub hands back: all its fields
        null, as the stub leaves them, and no other pointer reaches it."""
        at = self.fresh.get((key, n))
        if at is None:
            at = self.fresh[key, n] = FRESH + 0x2000 * len(self.fresh) + 1
            if box:
                self.box[at] = box
        return at


class Memory:
    """What one run sees of a World: the pages as they were, and its own writes."""

    def __init__(self, world):
        self.w, self.own, self.unknown = world, {}, set()

    def read(self, at, size):
        at &= M64
        p = at & ~(PAGE - 1)
        if p == (at + size - 1) & ~(PAGE - 1):
            b = self.own.get(p) or self.w.page(p)
            return int.from_bytes(b[at - p:at - p + size], "little")
        return sum(self.read(at + i, 1) << 8 * i for i in range(size))

    def write(self, at, size, val):
        at &= M64
        for i in range(size):
            p = at + i & ~(PAGE - 1)
            b = self.own.get(p)
            if b is None:
                b = self.own[p] = bytearray(self.w.page(p))
            b[at + i - p] = val >> 8 * i & 0xFF

"""gen.py SEED N OUT.pkl [profile]: N random arm64 bodies with loops, ifs, forward joins,
shared tails, calls, stores and throws; assembled once, so both trees lift the same words."""
import sys, os, random, pickle, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from asm import assemble
T = ["x0", "x1", "x2", "x3", "x4", "x5", "x6"]
SURV = ["x19", "x23", "x24", "x25"]
OFFS = [7, 0xf, 0x17, 0x1f, 0x27]


class Gen:
    def __init__(self, rng, throws, calls, big):
        self.r = rng
        self.rows = []
        self.nl = 0
        self.throws, self.calls = throws, calls
        self.throw_rows = []
        self.busy = set()
        self.loops, self.fwd, self.tails = [], [], []
        self.budget = rng.randint(30, 110) if big else rng.randint(10, 45)
        pool = T + SURV
        self.hot = rng.sample(pool, rng.randint(2, 4))
        self.dead = False

    def L(self):
        self.nl += 1
        return f"L{self.nl}"

    def I(self, t, term=False):
        self.rows.append(("I", t))
        self.budget -= 1
        self.dead = term

    def lab(self, n):
        self.rows.append(("L", n))
        self.dead = False

    def src(self):
        r = self.r
        return r.choice(self.hot) if r.random() < 0.7 else r.choice(T + SURV)

    def dst(self):
        r = self.r
        c = [x for x in self.hot if x not in self.busy]
        if c and r.random() < 0.7:
            return r.choice(c)
        return r.choice([x for x in T + SURV if x not in self.busy])

    def call(self):
        r = self.r
        if r.random() < 0.4:
            self.I(f"mov x1, {self.src()}")
        self.I("bl STUB")
        if r.random() < 0.8:
            self.I(f"mov {self.dst()}, x0")

    def simple(self):
        r = self.r
        k = r.random()
        if k < 0.20:
            self.I(f"mov {self.dst()}, {self.src()}")
        elif k < 0.36:
            self.I(f"add {self.dst()}, {self.src()}, #{r.choice([1, 2, 4, 8, 16])}")
        elif k < 0.46:
            self.I(f"add {self.dst()}, {self.src()}, {self.src()}")
        elif k < 0.52:
            self.I(f"eor {self.dst()}, {self.src()}, {self.src()}")
        elif k < 0.66:
            self.I(f"ldur {self.dst()}, [x20, #{r.choice(OFFS)}]")
        elif k < 0.70:
            self.I(f"ldur {self.dst()}, [{r.choice(['x5', 'x6'])}, #{r.choice(OFFS)}]")
        elif k < 0.82:
            self.I(f"stur {self.src()}, [x20, #{r.choice(OFFS)}]")
        elif self.calls:
            self.call()
        else:
            self.I(f"mov {self.dst()}, #{r.randint(0, 9)}")

    def cond_branch(self, target):
        r = self.r
        a = self.src()
        k = r.random()
        if k < 0.4:
            self.I(f"cbz {a}, {target}")
        elif k < 0.7:
            self.I(f"cbnz {a}, {target}")
        elif k < 0.85:
            self.I(f"tbz w{a[1:]}, #{r.randint(0, 5)}, {target}")
        else:
            self.I(f"cmp {a}, {self.src()}")
            self.I(f"b.{r.choice(['eq', 'ne', 'lt', 'ge'])} {target}")

    def ret(self):
        if self.r.random() < 0.8:
            self.I(f"mov x0, {self.src()}")
        if self.calls:
            self.I("mov x15, x29")
            self.I("ldp x29, x30, [x15], #16")
        self.I("ret", True)

    def throw(self):
        k = self.r.random()
        if k < 0.35 and self.calls:
            self.I("bl STUB")
        elif k < 0.7:
            self.I(f"mov x0, {self.src()}")
        self.throw_rows.append(sum(1 for t, _ in self.rows if t == "I"))
        self.I("bl STUB", True)

    def exit_(self):
        if self.throws and self.r.random() < 0.6:
            self.throw()
        else:
            self.ret()

    def block(self, depth):
        for _ in range(self.r.randint(1, 5)):
            if self.budget <= 0 or self.dead:
                break
            self.stmt(depth)

    def stmt(self, depth):
        r = self.r
        k = r.random()
        free = [c for c in SURV if c not in self.busy]
        if depth < 4 and k < 0.20:
            self.if_(depth)
        elif depth < 3 and k < 0.36 and free:
            self.loop(depth, r.choice(free))
        elif k < 0.44 and (self.loops or self.fwd or self.tails):
            self.jump()
        elif k < 0.48:
            skip = self.L()
            self.cond_branch(skip)
            if r.random() < 0.5:
                self.simple()
            self.exit_()
            self.lab(skip)
        elif k < 0.55 and depth < 4:
            j = self.L()
            self.fwd.append(j)
            self.block(depth)
            self.fwd.remove(j)
            self.lab(j)
        else:
            self.simple()

    def if_(self, depth):
        e = self.L()
        self.cond_branch(e)
        self.block(depth + 1)
        if self.r.random() < 0.55:
            d = self.L()
            if not self.dead:
                self.I(f"b {d}", True)
            self.lab(e)
            self.block(depth + 1)
            self.lab(d)
        else:
            self.lab(e)

    def loop(self, depth, ctr):
        r = self.r
        self.I(f"and {ctr}, {self.src()}, #3")
        h, x = self.L(), self.L()
        self.busy.add(ctr)
        if r.random() < 0.7:
            self.lab(h)
            self.I(f"cbz {ctr}, {x}")
            self.I(f"sub {ctr}, {ctr}, #1")
            self.loops.append((h, x))
            self.block(depth + 1)
            self.loops.pop()
            if not self.dead:
                self.I(f"b {h}", True)
        else:
            c = self.L()
            self.lab(h)
            self.loops.append((c, x))
            self.block(depth + 1)
            self.loops.pop()
            self.lab(c)
            self.I(f"cbz {ctr}, {x}")
            self.I(f"sub {ctr}, {ctr}, #1")
            self.I(f"b {h}", True)
        self.lab(x)
        self.busy.discard(ctr)

    def jump(self):
        r = self.r
        opts = []
        if self.loops:
            opts += [self.loops[-1][1], self.loops[-1][0]]
        if len(self.loops) > 1:
            opts += [self.loops[0][1]]
        opts += self.fwd + self.fwd + self.tails
        t = r.choice(opts)
        if r.random() < 0.75:
            self.cond_branch(t)
        else:
            self.I(f"b {t}", True)

    def build(self):
        r = self.r
        if self.calls:
            self.I("stp x29, x30, [x15, #-16]!")
            self.I("mov x29, x15")
        for _ in range(r.choice([0, 0, 1, 1, 2])):
            self.tails.append(self.L())
        while self.budget > 0:
            self.block(0)
            if self.dead:
                self.lab(self.L())
        if not self.dead:
            self.ret()
        for t in self.tails:
            self.lab(t)
            for _ in range(r.randint(0, 2)):
                self.simple()
            self.exit_()
        return self


def text(g, idx):
    out = []
    for kind, t in g.rows:
        out.append(f"{t}:" if kind == "L" else t)
    s = "\n".join(out)
    return re.sub(r"\bL(\d+)\b", lambda m: f"Lp{idx}_{m.group(1)}", s)


if __name__ == "__main__":
    seed, n, outp = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    rng = random.Random(seed)
    progs = []
    for i in range(n):
        throws = rng.random() < 0.4
        calls = rng.random() < 0.7 or throws
        g = Gen(rng, throws, calls, rng.random() < 0.3).build()
        progs.append(dict(src=text(g, i), throws=g.throw_rows, small=[], bases=[5, 6, 20]))
    wd = os.path.join(os.path.dirname(outp), f"asm_{seed}")
    os.makedirs(wd, exist_ok=True)
    codes = assemble([p["src"].replace("bl STUB", ".long 0x94000000") for p in progs], wd)
    for p, c in zip(progs, codes):
        p["code"] = c
    pickle.dump(progs, open(outp, "wb"))
    print(len(progs), "programs,", sum(1 for p in progs if p["throws"]), "with throws,",
          sum(len(p["code"]) // 4 for p in progs), "rows")

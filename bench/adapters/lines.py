"""What both tracks have to know of a tool's text before its lines are read one by one."""
import re


def vector(e):
    """A whole vector register is the double in it, and one XORed with itself is 0.0."""
    e = re.sub(r"\bv(\d+)_16b \^ v\1_16b\b|\(v(\d+)_16b\) \^ \(v\2_16b\)", "0.0", e)
    return re.sub(r"\bv(\d+)_16b\b", r"d\1", re.sub(r"\(0\.0\) \^ \(0\.0\)", "0.0", e))


def at_once(lines):
    """dae's text with a run of register writes put back in the order of the code. It
    folds a block's definitions into one another and prints what is left by the name of
    the register (docs/DECOMPILER.md, "Statement order does not follow address order");
    each line ends in its address. A register folded into a later line that way is the one
    from before a line between them that sets it anew: that value gets a name here."""
    out, run, last = [], [], ""

    def family(n):
        return f"[{'wx' if n[0] in 'wx' else 'ds'}]{n[1:]}" if n[1:].isdigit() else n

    def parts(e):
        return [e] + re.findall(r"\([^()]*\)", e)

    def close():
        # The scratch register's constant, set twice, is printed once with the later
        # address. Where a line reads it that comes before that address but after it in
        # print, print order is right.
        at = [int(r[3], 16) for r in run]
        for k, (_s, n, e, _a) in enumerate(run):
            reads = [at[j] for j in range(k + 1, len(run))
                     if at[j] < at[k] and re.search(rf"\b{family(n)}\b", run[j][2])]
            if reads and n == "BARRIER" and re.fullmatch(r"-?\d\w*", e) and not any(
                        at[j] < min(reads) for j in range(len(run)) if run[j][1] == n):
                at[k] = min(reads) - 1
        run[:] = [run[k] for k in sorted(range(len(run)), key=lambda k: at[k])]
        save, body = {}, []                  # line of the run -> what is named before it
        for k, (s, n, e, a) in enumerate(run):
            for j in range(k):
                old = rf"\b{family(run[j][1])}\b"
                if re.search(old, e) and any(re.search(old, p) and p in e
                                             for r in run[:j + 1] if r[3] != a
                                             for p in parts(r[2])):
                    name = f"at_{j}"
                    save[j] = f"{s}var {name} = {run[j][1]}; // {run[j][3]}"
                    e = re.sub(old, name, e)
            body.append(f"{s}{n} = {e}; // {a}")
        for k, ln in enumerate(body):
            out.extend([save[k]] if k in save else [])
            out.append(ln)
        run.clear()

    for ln in lines:
        m = re.fullmatch(r"(\s*(?:// frame: )?)"
                         r"([wxds]\d+|v\d+_16b|BARRIER|CODE_REG|LR|SP|FP) = (.*?);?"
                         r"(?: /\*.*\*/ )?\s*// (0x[0-9a-f]+)\s*", ln)
        if not m or run and last >= m.group(2):
            close()
        if m:
            last = m.group(2)
            run.append((m.group(1), vector(last), vector(m.group(3)), m.group(4)))
        else:
            out.append(ln)
    close()
    return out


def results(lines):
    """AOTopsy's text with the names it lost. It numbers the calls of a text t1, t2 and
    on; a call it folds into a store, `local_m8 = f();`, keeps its number in what comes
    after, `if (t1 == null)`, and is called t1 nowhere. It is here."""
    text = "\n".join(lines)
    lost = set(re.findall(r"\bt\d+\b", text)) - set(re.findall(r"\b(t\d+) = ", text))
    out, n = [], 0
    for ln in lines:
        m = re.fullmatch(r"(?:final )?(?:[\w<>, ?]+ )?(.+?) = ([^=].*\));", ln.strip())
        if not m or not re.search(r"[\w>]\(", m.group(2)) or m.group(2)[0] == "(":
            out.append(ln)
            continue
        k = re.fullmatch(r"t(\d+)", m.group(1))
        n = int(k.group(1)) if k else n + 1
        if not k and f"t{n}" in lost:
            out += [f"t{n} = {m.group(2)};", f"{m.group(1)} = t{n};"]
        else:
            out.append(ln)
    return out

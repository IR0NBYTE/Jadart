"""`jadart context`: one function and what a reader needs beside its body, in one answer.

To explain one function a reader ran `lift`, then `lift` again for the closures it makes
and the callees whose names said too little, `xrefs` for the callers and `lift` for the
line that calls. Most of each answer was not needed. `gather` reads those parts once and
returns them as plain data. `answer` keeps what a budget of characters holds, in the
order of ORDER, and returns the lines to print, and `document` does the same for `-j`.
What does not fit is named with the command that prints it, and no line is cut.

The body is the text `lift` prints: `Tables.lift` is the same call with the same tables.
Every other line is a line of another function's body, quoted whole under the number
`lift` gives it, or a fact another command prints: a name, a size and a library
(`functions`), a call site (`xrefs`), what a selector may reach (`selectors`), a constant
(`constants`). So this never says something those commands do not.

What a reader gave the binary (notes.py) goes on over finished text, here as everywhere.
Lines are searched as they are without it and printed as they are with it
(`Tables.shown`), so what is found and counted is the same whatever a thing is called.

What a binary holds can be text written for whoever reads the answer. A name comes out
of the tables escaped (fill.visible), a string is a quoted literal (fill.quoted), and a
line of a body is the lifter's. No size or count from the file decides how much work is
done: ROOM and MOST do.
"""
from __future__ import annotations

import json
import re
from bisect import bisect_right

from .keep import in_memory
from .outline import as_entries, kept, outline, render

#: The characters of an answer where `--budget` is not given, and the least it may be. Of
#: 275 functions from the packages of twelve apps 263 have their whole body in 8,000, and
#: 242 have everything there is to say.
BUDGET = 8000
LEAST = 1000

#: How many bytes of other functions are lifted for each part of an answer. A lift
#: reads about 30,000 bytes of code a second.
ROOM = {"made_in": 24_000, "callers": 16_000, "makers": 16_000, "closures": 16_000,
        "setters": 12_000, "callees": 16_000}

#: How many functions a part describes at most. What is over that is counted.
MOST = {"made_in": 6, "callers": 24, "makers": 100, "closures": 40, "callees": 60,
        "setters": 100, "virtual_callers": 8, "type_checks": 8}

#: The longest body of another function that is printed whole, in lines. A longer closure
#: comes after what takes a line each.
SHORT_BODY = 24

#: What an answer spends its budget on after the body, in this order: (part, form, how
#: many things of the part there may be after this step, 0 for all). `line` is what names
#: a thing, `body` puts its whole body there if that is short, and `long` if it is not.
#: The order comes from reading 35 functions of twelve published apps beside their
#: sources, and from counting, for 275, the names in the source that the body lacks. The
#: closures were needed for each function that had one: they are its own source, and hold
#: most of those names. The lines that call it said when it runs and with what, and are
#: short. With all closures before them an answer held 3 to 7 in a hundred more names, and
#: in up to 34 more functions nothing said where they are called or made.
ORDER = (("made_in", "line", 0), ("callers", "line", 3), ("makers", "line", 2),
         ("closures", "line", 0), ("closures", "body", 0), ("virtual", "line", 0),
         ("data", "line", 0), ("callees", "line", 0), ("setters", "line", 2),
         ("closures", "long", 0), ("callees", "body", 0), ("setters", "line", 0),
         ("callers", "line", 0), ("makers", "line", 0), ("virtual_callers", "line", 0))

#: The parts in the order they are printed in.
PARTS = ("made_in", "callers", "makers", "closures", "callees", "setters", "virtual",
         "data", "virtual_callers")

#: How many strings and callees a line about a function names, how many characters of a
#: string it shows, how many lines it quotes for one field, how deep a closure in a
#: closure is followed, and how many targets of a virtual call are named one by one.
_STRINGS, _CALLS, _STRING_CUT, _SETTERS, _DEEP, _FEW = 3, 6, 48, 3, 4, 4

#: How many functions that may reach this one by a virtual call are named, of its own
#: package, and of others where none of those does.
_NEAR, _FAR = 6, 2

#: How many callers have the lines that fill the arguments beside the one that calls, how
#: many makers the lines that fill the object, and how many of those lines there are.
_FULL_CALLERS, _FULL_MAKERS, _FILLS = 3, 2, 6

#: How many names stand for all where there are more: of the functions of a behaviour, and
#: of what is not in an answer.
_FIRST, _GONE = 3, 4

#: A double-quoted literal as tier 3 prints one (fill.quoted): a quote inside it is
#: written after a backslash.
_LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"')
_KEY = re.compile(r"@\d+")
_TEMP = re.compile(r"\bt\d+\b")
_SETS = r" (?:[-+*/%&|^~]|<<|>>>?)?= "
_ASSIGNS = re.compile(r"\s*(?:var )?(t\d+)" + _SETS)
_CLOSURE = re.compile(r"\bnew Closure\(([^\s,()]+), ([^\s,()]+)\)")
_THIS = re.compile(r"\bthis\.([\w$@]+)(?![\w$@(])")
_STORE = re.compile(r"\s*(this|t\d+)\.([\w$@]+)" + _SETS)
_FILL = re.compile(r"\s*(t\d+)\.(\w+) = ")
_MADE = re.compile(r"\s*(?:var )?(t\d+) = new ([\w$@&]+)\(")
_SLOT = re.compile(r"\bfield\d*_0x[0-9a-f]+\b")
_NOTHING = re.compile(r"(?:NULL|pool_0x[0-9a-f]+|THR\.field_0x[0-9a-f]+);")
_RETURN = re.compile(r"\s*return (.+);\Z")
_LABEL = re.compile(r"\bpool_0x[0-9a-f]+\b")
#: What comes before the operand byte of an x86_64 instruction that reads memory and
#: writes none: MOV to a register, LEA, CMP, MOVSXD, MOVZX and MOVSX.
_X64_READS = frozenset(b"\x8b\x8d\x3b\x39\x63\xb6\xb7\xbe\xbf")
#: The kinds of object that own a type testing stub.
_TYPES = ("TypeCid", "FunctionTypeCid", "RecordTypeCid", "TypeParameterCid")

_encode = json.JSONEncoder(separators=(",", ":"), default=str).encode


def _code(line: str) -> str:
    """`line` with each string literal emptied, so that what a string holds is never read
    as code."""
    return _LITERAL.sub('""', line)


class Tables:
    """The tables `lift` builds before it lifts a body, built once for all the bodies of
    an answer. Each is a kept table (keep.py), so `jadart serve` builds them for its
    first command and for no later one."""

    def __init__(self, image, fr, hdr, sigs=None, given=None):
        from .callgraph import range_classes, range_names
        from .disasm import build_pool_map, rebaser
        from .dispatch import recover_selectors
        from .expr import make_arity_resolver, make_return_resolver
        from .fields import lift_tables
        from .program import entry_names
        from .signatures import library_for, match, names_with_signatures
        from .vmstubs import thread_jumps
        self.image, self.fr, self.hdr = image, fr, hdr
        self.names, self.signote = names_with_signatures(image, fr, sigs)
        self.pool = build_pool_map(fr, getattr(image, "arch", None), image)
        self.arity = make_arity_resolver(image)
        self.entry = entry_names(image, fr, hdr, self.arity)
        self.returns = make_return_resolver(image, fr)
        self.selectors = recover_selectors(image, fr, hdr)
        self.layout, self.allocs, self.casts = lift_tables(image, fr, True)
        self.thread = thread_jumps(image)
        self.show = rebaser(image, fr)
        self.matched = match(image, fr, library_for(fr, sigs)) if sigs else None
        self.named = range_names(image, fr, self.matched)
        #: What a reader gave it (notes.Given) or None, the names the headings of `lift`
        #: have where no given one stands there, and pc -> the lines `lift` prints.
        self.given, self.shown = given, {}
        self.headed = self.named if given is None or self.matched is None else (
            range_names(image, fr))
        self.classes = range_classes(image, fr)
        self.by_pc, self.functions, self.refs, self.libraries = _who_is_who(image, fr)
        self.room = 0
        self._types = [(a, b) for a, b, _cid, name in fr.spans if name in _TYPES]
        self._lifted = {}
        self._data = None

    def lift(self, cr):
        """(the rows of `cr`, its Body) as `lift` makes them: every instruction of the
        range, and the same arguments to the lifter (cli.cmd_lift). The Body has no given
        name in it, and `shown` the lines with them."""
        from .branches import row_kinds
        from .disasm import annotate, disassemble_range, every_insn, monomorphic_entry
        from .expr import lift_function
        image, given = self.image, self.given
        dis = disassemble_range(image, cr, every_insn(cr))
        if not dis:
            return dis, None
        body = lift_function(
            annotate(dis, self.names, self.pool, kinds=row_kinds(image, dis)), self.pool,
            receiver=self.entry.names(cr), arity=self.arity, selectors=self.selectors,
            arch=getattr(image, "arch", None),
            fields=self.layout.for_function(cr.owner_ref), allocs=self.allocs,
            casts=self.casts, show=self.show if given is None else given.printer(
                self.show, self.names), cut_end=None, returns=self.returns,
            mono=monomorphic_entry(image, cr), stack=self.entry.stack(cr),
            thread=self.thread)
        self.shown[cr.pc_offset] = body
        if given is not None:
            self.shown[cr.pc_offset] = given.lines(
                body, given.receiver(self.layout, cr.owner_ref))
            body = given.without(body)
        return dis, body

    def other(self, pc: int):
        """(rows, Body) of another function than the one asked for, or None where the
        part that asks has no room left for it (ROOM)."""
        if pc not in self._lifted:
            cr = self.by_pc[pc]
            if cr.size > self.room:
                return None
            self.room -= cr.size
            self._lifted[pc] = self.lift(cr)
        return self._lifted[pc]

    def who(self, pc: int) -> dict:
        """The function at `pc` as every list here names one: its name, with its class
        where the snapshot states one, its address and size, and its library. A closure
        has no name, and `in` is the function it is written in. `given` is the name a
        reader gave it."""
        from .behavior import qualified
        from .disasm import sub_label, va_of
        cr = self.by_pc.get(pc)
        name = self.named.get(pc, ("",))[0]
        out = {"name": qualified(self.classes.get(pc, ""), name)
               or sub_label(self.image, pc),
               "va": va_of(self.image, pc), "pc_offset": pc,
               "size": cr.size if cr is not None else 0,
               "library": self.libraries.get(pc, ""), **self.gave(pc)}
        inside = self.written_in(pc) if name == "<anonymous closure>" else ""
        return {**out, "in": inside} if inside else out

    def gave(self, pc: int, whole: bool = False) -> dict:
        """The fields of a record that hold what a reader gave the function at `pc`, and
        with `whole` what was written of it and of its lines."""
        return {} if self.given is None else self.given.record(pc, whole)

    def gave_word(self, word: str) -> dict:
        """`gave` for a selector or a slot of the pool, by what the output prints for one
        with no name."""
        return {} if self.given is None else self.given.record_word(word)

    def parent(self, ref):
        """The Function the closure `ref` was made in, or None: its ClosureData names it,
        and null there, as in most of an obfuscated build, is no Function."""
        ref = self.fr.closure_parent.get(self.fr.func_data.get(ref))
        return ref if ref in self.functions else None

    def written_in(self, pc: int) -> str:
        """The name of the function a closure is written in, the outermost one where it is
        a closure in a closure, "" where the snapshot does not say."""
        refs = self.refs.get(pc, ())
        ref, seen = self.parent(refs[0]) if len(refs) == 1 else None, set()
        while ref is not None and ref not in seen:
            seen.add(ref)
            name, up = self.functions[ref][0], self.parent(ref)
            if up is None:
                return name
            ref = up
        return ""

    def tear_offs(self, pc: int) -> set:
        """The pcs of the tear-offs of the function at `pc`: the small function the
        compiler makes where a method is used as a value (`onPressed: _save`), which does
        nothing but call it. One names its method as the function it is made in. Where
        that is null it is the one of the same name in the same class."""
        from .callgraph import owner_class
        from .program import _KIND_INDEX

        def key(ref):
            name, owner, _kind = self.functions[ref]
            return name, owner_class(self.fr, owner)

        mine = [r for r in self.refs.get(pc, ()) if r in self.functions]
        keys, kind = {key(r) for r in mine}, _KIND_INDEX["ImplicitClosureFunction"]
        out = set()
        for ref, (_name, _owner, k) in self.functions.items():
            if k == kind and ref in self.image.code_ranges:
                up = self.parent(ref)
                if up in mine or up is None and key(ref) in keys:
                    out.add(self.image.code_ranges[ref].pc_offset)
        return out - {pc}

    def torn_off(self, pc: int):
        """The pc of the method that the tear-off at `pc` calls, or None where the code
        there is no tear-off, or the snapshot does not say of what."""
        from .program import _KIND_INDEX
        refs = [r for r in self.refs.get(pc, ()) if r in self.functions]
        if len(refs) != 1 or self.functions[refs[0]][2] != (
                _KIND_INDEX["ImplicitClosureFunction"]):
            return None
        cr = self.image.code_ranges.get(self.parent(refs[0]))
        return None if cr is None else cr.pc_offset

    def closure_names(self, pc: int) -> list:
        """How a body may name the closure at `pc` where it makes one: a tear-off by the
        name of its method, with the class or without, any other by its address."""
        name = self.named.get(pc, ("",))[0]
        return [x for x in ("" if name == "<anonymous closure>" else name,
                            self.show.callee(pc), self.show.label(pc)) if x]

    def checks(self, pc: int):
        """The type a type testing stub checks for, "" where the snapshot does not state
        it, None for any other code: the VM gives such a stub its type for an owner."""
        ref = self.by_pc[pc].owner_ref
        if not any(a <= ref < b for a, b in self._types):
            return None
        held = getattr(self.pool, "held", None)
        return (held.type_text(ref) if held is not None else None) or ""

    def rank(self, mine: dict, pc: int) -> int:
        """How near the function at `pc` was written to the one asked for: 0 in the same
        library, 1 in the same package, 2 in another, 3 in Dart or Flutter, 4 in none the
        snapshot names. What a reader has to be told about is the code written with the
        function. That of the framework is known by its name."""
        return _rank(mine["library"], self.libraries.get(pc, ""))

    def first(self, pc: int) -> int:
        """The number of the first line of the body in what `lift FILE ADDRESS` prints:
        the heading is over it, the line that says who shares the body, and the lines a
        reader gave."""
        from .disasm import shared_note
        said = () if self.given is None else self.given.under(
            pc, self.headed.get(pc, ("",))[0])
        return (3 if shared_note(self.image, self.fr, pc) else 2) + len(said)

    def quote(self, pc: int, at) -> list:
        """The lines at the indexes `at` of the body at `pc`, in order, as `lift` prints
        them and with the numbers it gives them."""
        lines, first = self.shown[pc], self.first(pc)
        return [{"line": first + i, "text": lines[i].strip()} for i in sorted(at)]

    def loads(self, rows) -> list:
        """The pool offsets the rows load, in order and once each, as disasm.annotate
        finds them: a near load off the pool register, or a far one off a register an
        `add` gave the high part."""
        from .disasm import _add_imm_from_pp, pool_load_offset, x64_pool_offset
        x64 = getattr(self.pool, "x64", False)
        far, out = {}, {}
        for _addr, mn, op in rows or ():
            op, off = op or "", None
            if x64:
                off = x64_pool_offset(mn, op)
            elif mn in ("ldr", "ldur"):
                off = pool_load_offset(op, far)
            if off is not None:
                out.setdefault(off, None)
            high = _add_imm_from_pp(op) if mn == "add" and not x64 else None
            if high is not None:
                far[high[0]] = high[1]
            elif far:
                far.pop(op.split(",", 1)[0].strip(), None)
        return list(out)

    def behavior(self, body) -> list:
        """The categories `behavior` lists the functions `body` calls under, by the
        library and class they were declared in: each with how many it calls and the names
        of the first ones."""
        from .behavior import _member, load
        self._data = data = self._data or load()
        out = {}
        for _nm, _kind, pc, _n in getattr(body, "calls", ()):
            lib = self.libraries.get(pc, "")
            cls, name = self.classes.get(pc, ""), self.named.get(pc, ("",))[0]
            for cat in data["categories"] if lib else ():
                if any(_member(e, lib, cls, name) for e in cat["entries"]):
                    out.setdefault(cat["id"], []).append(self.who(pc)["name"])
        named = {k: list(dict.fromkeys(v)) for k, v in out.items()}
        return [{"category": k, "count": len(v), "first": v[:_FIRST]}
                for k, v in named.items()]


@in_memory
def _who_is_who(image, fr) -> tuple:
    """(pc -> its CodeRange, function ref -> (name, owner ref, kind), pc -> the refs of
    the functions with that code, pc -> the url of the library the function there was
    declared in, where the snapshot says: its class names the library). A body that
    several functions share has no library, as under a heading of `lift` (cli._whose)."""
    from .callgraph import owner_class
    from .disasm import shared_bodies
    by_pc = {cr.pc_offset: cr for cr in image.all_ranges}
    functions, refs, libraries = {}, {}, {}
    for ref, cr in image.code_ranges.items():
        refs.setdefault(cr.pc_offset, []).append(ref)
    for ref, nr, ow, kt in fr.functions:
        functions[ref] = fr.names.get(nr, ""), ow, kt & 0x1F
        cr = image.code_ranges.get(ref)
        url = fr.library_urls.get(fr.class_library.get(owner_class(fr, ow)), "")
        if cr is not None and url:
            libraries[cr.pc_offset] = url
    for pc in shared_bodies(image, fr):
        libraries.pop(pc, None)
    return by_pc, functions, refs, libraries


def _rank(mine: str, url: str) -> int:
    from .export import is_framework

    def package(u):
        m = re.match(r"package:[^/]+/", u)
        return m.group(0) if m else u

    if not url:
        return 4
    if url == mine:
        return 0
    if mine and package(url) == package(mine):
        return 1
    return 3 if is_framework(url) else 2


# ------------------------------------------------------------------ lines of a body

def _around(lines: list, hits, uses: int = 0) -> set:
    """The indexes `hits`, and with them the line that sets each temporary those lines
    read, where only one line of the body sets it, and the first `uses` lines that read
    the temporary a hit sets. They are what tells the arguments of a call from their
    names, and what becomes of its result."""
    code = [_code(ln) for ln in lines]
    sets: dict = {}
    names: dict = {}
    for i, ln in enumerate(code):
        m = _ASSIGNS.match(ln)
        if m:
            sets.setdefault(m.group(1), []).append(i)
        for t in set(_TEMP.findall(ln)):
            names.setdefault(t, []).append(i)
    out = set(hits)
    for i in hits:
        m = _ASSIGNS.match(code[i])
        for t in set(_TEMP.findall(code[i])):
            if m and t == m.group(1):
                after = bisect_right(names[t], i)
                out.update(names[t][after:after + uses])
            elif len(sets.get(t, ())) == 1 and sets[t][0] < i:
                out.add(sets[t][0])
    return out


def _calling(lines: list, spelling: str, count: int) -> list:
    """The indexes of the lines that call `spelling`, where they make up `count` calls,
    and [] where they do not: a name that is also the end of another one, or a body that
    prints the call some other way, is not guessed at."""
    want = re.compile(r"(?<![\w$@#.&:])" + re.escape(spelling) + r"\(")
    hits = [(i, len(want.findall(_code(ln)))) for i, ln in enumerate(lines)]
    return [i for i, n in hits if n] if sum(n for _i, n in hits) == count else []


def _making(lines: list, names: list, slots) -> set:
    """The indexes of the lines that say how a body makes the closure that has one of the
    `names` there: the line that makes it, the ones that use it, and the ones that fill
    the slots of the context it is given which it reads (`slots`, None for all)."""
    code = [_code(ln) for ln in lines]
    hits = _naming(code, names)
    # Twice: what the closure is given to is told by the other things it is given.
    out = _around(lines, _around(lines, hits, uses=3))
    contexts = {context for i in hits for made, context in _CLOSURE.findall(code[i])
                if made in names}
    return out | _around(lines, [
        j for j, m in enumerate(map(_FILL.match, code)) if m and m.group(1) in contexts
        and (slots is None or m.group(2) in slots)])


def _naming(code: list, names: list) -> list:
    """The indexes of the lines that make the closure which has one of `names` there, or
    that hold the constant it is."""
    want = re.compile(r"\b(?:Closure\(|Closure\{function: &)(?:"
                      + "|".join(map(re.escape, names)) + r")[,}]")
    return [i for i, ln in enumerate(code) if want.search(ln)]


# ------------------------------------------------------------------ what is collected

def meant(image, fr, ranges: list) -> list:
    """`ranges` (disasm.named_ranges) without the tear-offs, where there is something
    else: a tear-off has the name of its method and does nothing but call it, so a name
    that both have means the method."""
    if len(ranges) < 2:
        return ranges
    from .program import _KIND_INDEX
    kind = _KIND_INDEX["ImplicitClosureFunction"]
    torn = {image.code_ranges[ref].pc_offset for ref, _n, _o, kt in fr.functions
            if kt & 0x1F == kind and ref in image.code_ranges}
    return [(nm, cr) for nm, cr in ranges if cr.pc_offset not in torn] or ranges


def gather(image, fr, hdr, cr, name, sigs=None, given=None) -> dict:
    """Everything `context` may say about the function at the code range `cr`, which
    `name` names, as plain lists and dicts. `answer` and `document` choose among them.
    `given` is what a reader gave the binary (notes.Given), or None.

    `function` is the function and `body` its lines as `lift` prints them. For a closure
    `made_in` has the functions that make it. `callers` are the direct callers with the
    lines that call, and `virtual_callers` the selectors a call through the dispatch
    table may reach it by, with who calls them. Where nothing calls it by name, `makers`
    has the functions that make an object it runs on (`instance`). `closures` are the
    closures it makes and those they make, and `callees` the functions of its own package
    it calls, and any with no name but the stubs that check a type (`type_checks`).
    `fields` are the fields of `this` it uses and `setters` the functions with lines that
    set them, `virtual` the calls through the dispatch table that need a word, and `data`
    the constants and strings no line shows whole. `counts` has how many there are, also
    of what is not listed."""
    from .callgraph import _graph
    from .disasm import MissingDisassembler, UnsupportedArch, shared_note
    t = Tables(image, fr, hdr, sigs, given)
    pc = cr.pc_offset
    rows, body = t.lift(cr)
    body = body if body is not None else []
    who = t.who(pc)
    ref = t.layout.func_owner.get(cr.owner_ref)
    twins = t.tear_offs(pc)
    mine = {**who, "name": name, "qualified": who["name"], "extends": _extends(t, ref),
            "params": t.entry.params(cr, body), "instructions": len(rows or ()),
            "line": t.first(pc), "lines": len(body), "behavior": t.behavior(body),
            **t.gave(pc, whole=True)}
    shared = shared_note(image, fr, pc)
    if shared:
        mine["shared"] = shared
    out = {"function": mine, "body": list(t.shown.get(pc, ())), "counts": {},
           "notes": [t.signote] if t.signote else []}
    shown = _shown(t, ref)
    stubs = {c: {p for p, site in t.allocs.by_pc.items() if site.class_ref == c}
             for c in {ref, shown} - {None}}
    try:
        idx = _graph(image, fr, {p: m.name for p, m in t.matched.items()}
                     if t.matched else None, {pc}.union(twins, *stubs.values()))
    except (MissingDisassembler, UnsupportedArch) as e:
        idx = None
        out["notes"].append(f"no call graph, so no callers: {e}")
    counts = out["counts"]
    out["made_in"] = _made_in(t, mine, body, idx, counts)
    out["callers"] = _callers(t, mine, idx, twins, counts)
    of = ref if shown is None else shown
    out["makers"] = _makers(t, mine, idx, of, stubs.get(of, set()), counts) if (
        idx is not None and of is not None
        and not out["callers"] and not out["made_in"]) else []
    out["instance"] = {"class": t.layout.class_name.get(of, ""),
                       "widget": shown is not None}
    out["virtual_callers"] = _virtual_callers(t, mine, idx, counts)
    out["closures"] = _closures(t, mine, rows, body, counts)
    out["callees"], out["type_checks"] = _callees(t, mine, body, counts)
    out["fields"], out["setters"] = _fields(
        t, cr, body, idx, stubs.get(ref, ()),
        {one["pc_offset"] for one in out["makers"][:_FULL_MAKERS]}, counts)
    out["virtual"] = _virtual(t, mine, cr, counts)
    # A closure is part of the source of the function, so its constants are too.
    held = [t.other(one["pc_offset"]) for one in out["closures"]
            if "body" in one and "tear_off" not in one]
    out["data"] = _data(t, [(rows, body), *held])
    return out


def _super(t: Tables, ref):
    """(the ref of the Type the class `ref` extends, the ref of its class), or Nones."""
    up = next((s for r, _n, _c, s in t.fr.classes if r == ref), None)
    cid = t.fr.types.get(up)
    if cid is None:
        return None, None
    return up, next((r for r, _n, c, _s in t.fr.classes
                     if c & 0xFFFFFFFF == cid & 0xFFFFFFFF), None)


def _extends(t: Tables, ref) -> str:
    """The superclass of the class `ref`, `State<Login>` where the snapshot states the
    types, "" where it names none: that it is a `State` or a `ChangeNotifier` says when
    the code runs."""
    up, cls = _super(t, ref)
    held = getattr(t.pool, "held", None)
    text = held.type_text(up) if held is not None and up is not None else None
    text = text or t.layout.class_name.get(cls, "")
    return "" if text == "Object" else text


def _shown(t: Tables, ref):
    """The class ref of the widget `W` where the class `ref` is a `State<W>` of the
    widgets library, else None. The framework makes the State, for each place a W stands
    in, so what makes a W says where the code runs."""
    held = getattr(t.pool, "held", None)
    for _ in range(8):
        up, cls = _super(t, ref)
        if cls is None or held is None:
            return None
        lib = t.fr.library_urls.get(t.fr.class_library.get(cls), "")
        if t.layout.class_name.get(cls) == "State" and lib == (
                "package:flutter/src/widgets/framework.dart"):
            cid = t.fr.types.get((held.type_args(up) or (None,))[0])
            return None if cid is None else next(
                (r for r, _n, c, _s in t.fr.classes
                 if c & 0xFFFFFFFF == cid & 0xFFFFFFFF), None)
        ref = cls
    return None


def _about(t: Tables, pc: int) -> dict:
    """A function this one makes or calls: who it is and, where there is room to lift it,
    what its own body says of it: its parameters, what it returns, the first strings it
    prints and the first functions it calls, each with how many there are."""
    one = {**t.who(pc), **t.gave(pc, whole=True)}
    got = t.other(pc)
    body = got[1] if got is not None else None
    one["params"] = t.entry.params(t.by_pc[pc], body)
    if body is None:
        return one

    def returned(lines):
        return list(dict.fromkeys(m.group(1) for m in map(_RETURN.match, lines) if m))

    says, shown = returned(body), t.shown[pc]
    said = [s for _off, s in getattr(body, "strings", ()) if s != '""']
    calls: dict = {}
    for nm, kind, to, _n in getattr(body, "calls", ()):
        if kind in ("direct", "tail", "virtual") and not nm.startswith(("sub_", "sel_")):
            nm = _KEY.sub("", nm)
            calls.setdefault(nm, t.gave(to).get("given", nm))
    one.update(lines=len(body), behavior=[b["category"] for b in t.behavior(body)],
               returns=returned(shown) if len(says) <= 3 and all(
                   len(r) <= 60 and not _TEMP.fullmatch(r) for r in says) else [],
               returns_total=len(says),
               strings=[_short(s) for s in said[:_STRINGS]], strings_total=len(said),
               calls=list(calls.values())[:_CALLS], calls_total=len(calls),
               body=list(shown))
    return one


def _nearest(t: Tables, mine: dict, pcs) -> list:
    """`pcs` with the nearest library first, and of one library the smallest function:
    where the room for lifting ends, the ones a reader most needs are done."""
    return sorted(pcs, key=lambda p: (t.rank(mine, p), t.by_pc[p].size, p))


def _made_in(t: Tables, mine: dict, body, idx, counts: dict) -> list:
    """The functions that load a reference to this one, with the lines that say what it
    is made with and what becomes of it."""
    pc = mine["pc_offset"]
    refs = {src for src, _addr in idx.pool_refs.get(pc, ()) if src in t.by_pc
            } if idx is not None else ()
    counts["made_in"] = len(refs)
    slots = {s for ln in body for s in _SLOT.findall(_code(ln))} or None
    out = []
    t.room = ROOM["made_in"]
    for src in _nearest(t, mine, refs)[:MOST["made_in"]]:
        one, got = t.who(src), t.other(src)
        if got is not None and got[1]:
            one["lines"] = len(got[1])
            one["at"] = t.quote(src, _making(got[1], t.closure_names(pc), slots))
        out.append(one)
    return out


def _callers(t: Tables, mine: dict, idx, twins: set, counts: dict) -> list:
    """The functions that call this one, each with the first lines that do (`at`), how
    many calls it has (`count`) and how many of them are quoted (`quoted`). The first few
    have the lines that set the arguments too. For a tear-off (`twins`) it is the
    functions that hand it on, with the lines that make it and say where it goes
    (`tear_off`)."""
    if idx is None:
        return []
    pc = mine["pc_offset"]
    spelling = (t.show.callee(pc) or t.named.get(pc, ("",))[0] or t.show.label(pc))
    # A pair the graph made by name is a load of some function of that name, which may be
    # another one (callgraph.CallIndex.pool). `made_in` has the loads of this one.
    found = {c for c in idx.callers.get(pc, ()) if (c, pc) not in idx.pool
             and c in t.by_pc and c not in twins}
    handed = {src: twin for twin in sorted(twins)
              for src, _addr in idx.pool_refs.get(twin, ()) if src in t.by_pc}
    counts["callers"] = len(found) + len(handed)
    out = []
    t.room = ROOM["callers"]
    for src in _nearest(t, mine, [*found, *(s for s in handed if s not in found)]
                        )[:MOST["callers"]]:
        one, got = t.who(src), t.other(src)
        if src in handed and src not in found:
            one["tear_off"] = True
            if got is not None and got[1]:
                one["lines"] = len(got[1])
                one["at"] = t.quote(src, _making(
                    got[1], t.closure_names(handed[src]), ()))
            out.append(one)
            continue
        if got is not None and got[1]:
            lines = got[1]
            n = sum(k for _nm, kind, to, k in lines.calls
                    if to == pc and kind in ("direct", "tail"))
            hits = _calling(lines, spelling, n) if n else []
            hits = hits[:2 if len(out) < _FULL_CALLERS else 1]
            said = sum(_code(lines[i]).count(spelling + "(") for i in hits)
            one.update(lines=len(lines), count=n, quoted=said)
            one["at"] = t.quote(src, _around(lines, hits, uses=1)
                                if len(out) < _FULL_CALLERS else hits)
        out.append(one)
    return out


def _makers(t: Tables, mine: dict, idx, ref: int, stubs, counts: dict) -> list:
    """The functions that make an object of the class `ref`, which this one runs on, or
    load a constant one, with the first line that does, in how many lines they do
    (`count`), and for the first ones what they put into it and where it goes. The
    framework calls `build` and `initState`, so no code of the app does by name."""
    from .disasm import pool_xrefs
    found = {src for s in stubs for src in idx.callers.get(s, ())}
    held = _constants_of(t, ref)
    if held:
        found |= {cr.pc_offset for crs in pool_xrefs(t.image, held).values()
                  for cr in crs}
    found = {src for src in found if src in t.by_pc and src != mine["pc_offset"]}
    counts["makers"] = len(found)
    name = re.escape(t.layout.class_name.get(ref, ""))
    want = re.compile(rf"\bnew {name}\(|\bconst {name}\{{")
    out = []
    t.room = ROOM["makers"]
    for src in _nearest(t, mine, found)[:MOST["makers"]]:
        one, got = t.who(src), t.other(src)
        if got is not None and got[1]:
            hits = [i for i, ln in enumerate(got[1]) if want.search(_code(ln))]
            one.update(lines=len(got[1]), count=len(hits), quoted=len(hits[:1]))
            hits = hits[:1]
            if len(out) < _FULL_MAKERS:
                hits = _around(got[1], _around(got[1], hits, uses=_FILLS))
            one["at"] = t.quote(src, hits)
        out.append(one)
    return out


def _constants_of(t: Tables, ref: int) -> list:
    """The offsets of the pool slots that hold a constant object of the class `ref`: a
    `const LoginPage()` is made by no code."""
    from .disasm import pool_byte_offset
    made = getattr(t.fr, "instances", None) or {}
    cid = next((c for r, _n, c, _s in t.fr.classes if r == ref), None)
    of = getattr(made, "cid_of", None) or (lambda v: made[v][0])
    return [pool_byte_offset(i, getattr(t.image, "arch", None))
            for i, (kind, v) in enumerate(t.fr.pool)
            if kind == "ref" and v in made and of(v) == cid]


def _virtual_callers(t: Tables, mine: dict, idx, counts: dict) -> list:
    """The selectors a call may reach this function by, which is where `selectors` lists
    it, each with the functions that call through it: the nearest by name (`callers`),
    and how many there are (`count`) and are of its own package (`near`). `names` is how
    many names of functions fit the offset of the selector. Where that is more than one
    the call may be of another function, and the reader is told so.

    The virtual callers of the call graph are not used. It gives an offset to the most
    common name of all the rows there, and most of those are another offset's."""
    from .callgraph import callers_through
    from .dispatch import offsets_of, spelled
    fits = offsets_of(t.image, t.fr, t.hdr).get(mine["pc_offset"], {})
    asked = sorted(fits, key=lambda imm: (fits[imm], imm))[:MOST["virtual_callers"]]
    found = callers_through(t.image, t.fr, asked) if idx is not None else {}
    out = []
    for imm in asked:
        if imm not in found:                    # nothing calls through it
            continue
        pcs = _nearest(t, mine, found[imm])
        near = sum(t.rank(mine, p) <= 1 for p in pcs)
        out.append({"selector": t.selectors.get(imm) or spelled(imm),
                    "spelled": spelled(imm), **t.gave_word(spelled(imm)),
                    "names": fits[imm], "count": len(pcs),
                    "near": near,
                    "callers": [t.who(p) for p in pcs[:min(near, _NEAR) or _FAR]]})
    counts["virtual_callers"] = len(out) + len(fits) - len(asked)
    return out


def _closures(t: Tables, mine: dict, rows, body, counts: dict) -> list:
    """The closures this function makes, and the ones those make: they are part of its
    source. Each has the line that makes it (`at`), and `inside` names the closure it is
    made in. A tear-off stands for its method (`tear_off`), which is what will run. They
    are found level by level, so that the room goes to the outer ones, and listed in the
    order of the source."""
    held = getattr(t.allocs, "closures", None) or {}
    seen, found = {mine["pc_offset"]}, []
    level = [((), "", rows, body, mine["line"])]
    t.room = ROOM["closures"]
    for _ in range(_DEEP):
        below = []
        for path, inside, its_rows, its_body, first in level:
            code = [_code(ln) for ln in its_body]
            for n, off in enumerate(t.loads(its_rows)):
                pc = held[off][1] if off in held else None
                if pc not in t.by_pc or pc in seen:
                    continue
                names, method = t.closure_names(pc), t.torn_off(pc)
                # One of the framework that is torn off by its name says enough by it.
                if len(names) > 1 and t.rank(mine, pc) > 1:
                    continue
                seen.add(pc)
                if len(found) >= MOST["closures"]:
                    continue
                one = _about(t, pc if method is None else method)
                one["as"] = names[0]
                one["at"] = [first + i for i in _naming(code, names)]
                if method is not None:
                    one["tear_off"] = True
                if inside:
                    one["inside"] = inside
                found.append((path + (n,), one))
                if "body" in one and method is None:
                    below.append((path + (n,), one["as"], *t.other(pc), t.first(pc)))
        level = below
    counts["closures"] = len(seen) - 1
    return [one for _path, one in sorted(found, key=lambda x: x[0])]


def _callees(t: Tables, mine: dict, body, counts: dict) -> tuple:
    """(the functions of its own package this one calls and the ones with no name, the
    stubs that check a type and the type of each). The others are counted: the body names
    them, and what `LinkedHashMap.of` does is known."""
    from .disasm import sub_label
    found, far = {}, set()
    for nm, kind, pc, n in getattr(body, "calls", ()):
        if kind not in ("direct", "tail") or pc not in t.by_pc or (
                pc == mine["pc_offset"]):
            continue
        spelled = t.show.callee(pc) or nm
        if t.rank(mine, pc) > 1 and spelled != sub_label(t.image, pc):
            far.add(pc)
            continue
        found[pc] = (spelled, kind, n + (found[pc][2] if pc in found else 0))
    checks = [{"as": found[pc][0], "type": t.checks(pc), **t.gave(pc)} for pc in found
              if t.checks(pc) is not None]
    for c in {c["as"] for c in checks}:
        found = {pc: f for pc, f in found.items() if f[0] != c}
    out = []
    t.room = ROOM["callees"]
    for pc in _nearest(t, mine, found)[:MOST["callees"]]:
        spelled, kind, n = found[pc]
        out.append({**_about(t, pc), "as": spelled, "kind": kind, "count": n})
    counts.update(callees=len(found), other_callees=len(far), type_checks=len(checks))
    return out, checks[:MOST["type_checks"]]


def _virtual(t: Tables, mine: dict, cr, counts: dict) -> list:
    """The selectors this function calls through that a reader needs a word about: one
    with no name, and one that may reach a few functions of its own package. The rest is
    counted: `==` may reach any."""
    from .callgraph import table_calls
    from .dispatch import landings, spelled
    sites: dict = {}
    for imm in table_calls(t.image, cr).values():
        sites[imm] = sites.get(imm, 0) + 1
    names, out = None, []
    for one in (landings(t.image, t.fr, t.hdr, sorted(sites)) or ()) if sites else ():
        names = names or {ref: t.fr.names.get(nr, "")
                          for ref, nr, _ow, _kt in t.fr.functions}
        reach = {}
        for group in one.selectors:
            for ref, to, classes in group:
                r = reach.setdefault(names.get(ref, ""), {"classes": 0, "near": []})
                r["classes"] += len(classes)
                if t.rank(mine, to) <= 1:
                    r["near"].append({**t.who(to), "classes": len(classes)})
        name = t.selectors.get(one.imm)
        near = sum(len(r["near"]) for r in reach.values())
        if name is not None and not 0 < near <= _FEW:
            continue
        out.append({"selector": name or spelled(one.imm), "spelled": spelled(one.imm),
                    **t.gave_word(spelled(one.imm)), "count": sites[one.imm],
                    "reach": [{"name": nm, **r} for nm, r in sorted(
                        reach.items(), key=lambda x: (not x[1]["near"],
                                                      -x[1]["classes"], x[0]))],
                    "unexplained_classes": sum(len(b) for _a, b in one.rest.values())})
    counts.update(virtual=len(sites), other_virtual=len(sites) - len(out))
    return sorted(out, key=lambda v: (v["selector"] != v["spelled"], v["spelled"]))


def _fields(t: Tables, cr, body, idx, stubs, said: set, counts: dict) -> tuple:
    """(the fields of `this` the body reads and sets in the order it names them, the
    functions with lines that set them). A field has no name in most release builds, and
    what is put into it says what it is. Those lines are in the class's own code, or in
    the code that makes such an object where the constructor is compiled into it. Three
    lines for each field are quoted, and one that puts null there is the last of them.
    `count` is how many there are in a function and `sets` the fields. One with no line
    to quote is named after the others, and then one that was not read and has a store
    that may be to such a field. The functions in `said` are makers whose lines are there
    already."""
    found: dict = {}
    for ln in map(_code, body):
        put = _STORE.match(ln)
        for i, nm in enumerate(_THIS.findall(ln)):
            f = found.setdefault(nm, {"field": nm, "offset": None, "reads": 0,
                                      "writes": 0})
            f["writes" if put and put.group(1) == "this" and i == 0 else "reads"] += 1
    if not found:
        return [], []
    at = {nm: off for off, nm in t.layout.for_function(cr.owner_ref).items()}
    given = {} if t.given is None else t.given.receiver(t.layout, cr.owner_ref)
    for nm, f in found.items():
        m = re.fullmatch(r"field\d*_0x([0-9a-f]+)", nm)
        f["offset"] = int(m.group(1), 16) if m else at.get(nm)
        if nm in given:
            f["given"] = given[nm]
    offsets = {f["offset"] for f in found.values()} - {None}
    ref = t.layout.func_owner.get(cr.owner_ref)
    own = {t.image.code_ranges[r].pc_offset for r, o in t.layout.func_owner.items()
           if o == ref and r in t.image.code_ranges} - {cr.pc_offset}
    makers = {src for s in stubs for src in (idx.callers.get(s, ()) if idx else ())}
    cls = t.layout.class_name.get(ref, "")

    def first_of_all(pc):
        # Where a field gets its first value: a constructor, the code that makes the
        # object where the constructor is compiled into it, and `initState`.
        name = _KEY.sub("", t.named.get(pc, ("",))[0])
        early = pc in makers or name == "initState" or name.startswith(
            _KEY.sub("", cls) + ".")
        return (not early, t.by_pc[pc].size, pc)

    may = sorted((p for p in (own | makers) - said if p in t.by_pc
                  and _may_store(t.image, t.by_pc[p], offsets)), key=first_of_all)
    t.room, stores, unread = ROOM["setters"], {nm: [] for nm in found}, set()
    sets: dict = {}
    for n, pc in enumerate(may):
        got = t.other(pc)
        if got is None:
            unread.add(n)
        for i, nm, null in _stores(got[1] if got is not None else (), cls, pc in own):
            if nm in stores:
                stores[nm].append((null, n, i))
                sets.setdefault(n, []).append(nm)
    lines: dict = {}
    for those in stores.values():
        for _null, n, i in sorted(those)[:_SETTERS]:
            lines.setdefault(n, set()).add(i)
    counts["setters"], out = len(sets) + len(unread), []
    for n in [*sorted(lines), *sorted(set(sets) - set(lines)), *sorted(unread)][
            :MOST["setters"]]:
        one = t.who(may[n])
        if n in sets:
            body = t.other(may[n])[1]
            one.update(lines=len(body), sets=sorted(set(sets[n])), count=len(sets[n]),
                       quoted=len(lines.get(n, ())))
            one["at"] = t.quote(may[n], _around(body, lines.get(n, ())))
        out.append(one)
    return list(found.values()), out


def _stores(lines, cls: str, own: bool) -> list:
    """(index, field, whether it puts nothing there) of each line that sets a field of
    `this`, where `own` says the body is the class's, or of an object of the class `cls`
    that the body makes. Nothing is null, or the mark of a late field with no value."""
    made, out = set(), []
    for i, ln in enumerate(map(_code, lines or ())):
        m = _MADE.match(ln)
        if m and m.group(2) == cls:
            made.add(m.group(1))
        m = _STORE.match(ln)
        if m and (own if m.group(1) == "this" else m.group(1) in made):
            out.append((i, m.group(2), _NOTHING.match(ln, m.end()) is not None))
    return out


def _may_store(image, cr, offsets: set) -> bool:
    """Whether the code at `cr` may store to one of the field offsets, which are one less
    from a tagged pointer. On arm64 it does where it has a store at that distance (STUR of
    any width), and on x86_64 it may where it has an operand there that is not of an
    instruction that only reads. On another target every function may."""
    arch = getattr(getattr(image, "arch", None), "name", "")
    code = image.text[cr.pc_offset:cr.pc_offset + cr.size]
    if arch == "x64":
        for k in range(1, len(code) - 2):
            # A base register and a distance of one byte, which off rsp and r12 comes
            # after one more byte.
            if 0x40 <= code[k] < 0x80 and code[k - 1] not in _X64_READS and (
                    code[k + (2 if code[k] & 7 == 4 else 1)] + 1 in offsets):
                return True
        return any(o > 128 for o in offsets)
    if arch != "arm64":
        return True
    for k in range(0, len(code) - 3, 4):
        w = int.from_bytes(code[k:k + 4], "little")
        if (w & 0x3BE00C00 == 0x38000000 or w & 0xFFE00C00 == 0x3C800000) and (
                (w >> 12) & 0x1FF) + 1 in offsets:
            return True
    return any(o > 255 for o in offsets)


def _data(t: Tables, bodies: list) -> list:
    """What the bodies, each (rows, Body), load from the object pool that no line of them
    shows whole: a const list of more elements than a label spells, a string a label cut,
    and what a `pool_0x..` label stands for. Where the snapshot states no value for that
    it is the kind of thing it is, as an empty list or a call into the VM, and comes after
    the others. Each has the offset `constants` and `xrefs FILE pool` take."""
    from .disasm import _LIST_INLINE, _LITERAL_CUT, _const_elems
    from .fill import quoted
    held = getattr(t.pool, "held", None)
    text = "\n".join(ln for _rows, body in bodies for ln in body or ())
    labels, out, bare = set(_LABEL.findall(text)), [], []
    for off in dict.fromkeys(o for rows, _body in bodies for o in t.loads(rows)):
        ref = held.ref(off) if held is not None else None
        s = t.fr.strings.get(ref) if ref is not None else None
        elems = _const_elems(t.fr, ref) if ref is not None and s is None else None
        gave = t.gave_word(f"pool_0x{off:x}")
        if s is not None:
            whole = quoted(s)
            if len(whole) - 2 > _LITERAL_CUT and t.pool.get(off, "") in text:
                out.append({"kind": "string", "pool": off, "length": len(s),
                            "value": whole, **gave})
        elif elems is not None and len(elems) > _LIST_INLINE:
            out.append({"kind": "list", "pool": off, "length": len(elems),
                        "value": ", ".join(hex(v) if isinstance(v, int) else quoted(v)
                                           for v in elems), **gave})
        elif held is not None and f"pool_0x{off:x}" in labels:
            said, slot = _constant(held, off), held.slot(off)
            if said:
                out.append({"pool": off, **said, **gave})
            elif slot:
                size = f" of length {slot['length']}" if "length" in slot else ""
                bare.append({"pool": off, "kind": slot["kind"],
                             "value": held.text(off) + size, **gave})
    return out + bare


def _constant(held, off: int) -> dict:
    """What `xrefs FILE pool` says the slot at `off` holds, {} where that is a kind and
    no value. An instance is its class and the fields that are not null. A raw number of
    64 bits has no type, so it is given as it is, and as the double it may be."""
    got = held.slot(off) or {}
    if got.get("fields"):
        said = [f"{f.get('name') or 'field_0x%x' % f['offset']}: "
                f"{f.get('value', f.get('raw'))}" for f in got["fields"]
                if f.get("value") != "null"]
        null = len(got["fields"]) - len(said) + got.get("more_fields", 0)
        return {"kind": "instance", "value": f"const {got['class']}{{{', '.join(said)}}}"
                + (f", {null} more fields null or not read" if null else "")}
    if got.get("value") is None or got["kind"] == "immediate" and "double" not in got:
        return {}
    return {"kind": got["kind"], "value": got["value"] + (
        f" ({got['double']} as a double)" if "double" in got else "")}


# ------------------------------------------------------------------ what an answer holds

class _Item:
    """One thing an answer holds or leaves out: the lines that name it, the lines with
    its whole body where it has one, its value in a `-j` document and what comes to that
    with the body (`more`), how it is named where it is left out and the command that
    prints it. `long` is whether its body is over SHORT_BODY, and `deep` how many
    closures it is inside of."""
    __slots__ = ("part", "line", "whole", "value", "more", "what", "command", "long",
                 "deep")

    def __init__(self, part, line, value, what, command, whole=None, more=None,
                 long=False, deep=0):
        self.part, self.line, self.whole, self.value = part, line, whole, value
        self.more, self.what, self.command = more, what, command
        self.long, self.deep = long, deep


def _choose(items: list, room, cost, chosen: dict) -> None:
    """Add to `chosen` ({index of an item: whether its whole body is there}) what `room`
    more characters hold, in the order of ORDER, each thing whole or not at all: one that
    does not fit is left for a smaller one after it. `cost(i, form)` is what one adds,
    and None for the room is no bound."""
    for part, form, most in ORDER:
        mine = [i for i, it in enumerate(items) if it.part == part]
        # The outer closures first: what they hold is nearer to the function.
        for i in sorted(mine, key=lambda i: items[i].deep):
            it = items[i]
            if form == "line":
                if i in chosen:
                    continue
                if most and sum(1 for j in mine if j in chosen) >= most:
                    break
            elif chosen.get(i) is not False or it.whole is None or (
                    it.long != (form == "long")):
                continue
            more = cost(i, form, chosen)
            if room is None or more <= room:
                room = room if room is None else room - more
                chosen[i] = form != "line"


def _address(one: dict) -> str:
    return f"0x{one['va']:x}" if one.get("va") is not None else (
        f"isolate+0x{one['pc_offset']:x}")


def _named(one: dict, name: str) -> str:
    """What a line calls a thing that the binary calls `name`: that, behind the name a
    reader gave it if one did."""
    if "given" not in one:
        return name
    from .notes import behind
    return behind(one["given"], name)


def _said(one: dict, pad: str, lines: bool = True) -> list:
    """The lines a reader wrote of a thing and, with `lines`, of the instructions of a
    function, as they stand over its body in `lift`."""
    if "note" not in one and "line_notes" not in one:
        return []
    from .notes import Given
    out = Given.comment(one["note"], pad) if "note" in one else []
    for at in one.get("line_notes", ()) if lines else ():
        out += Given.comment(f"{_address(at)}: {at['note']}", pad)
    return out


def _some(items: list, most: int, total: int = 0) -> str:
    """The first `most` of `items`, and how many more there are. `total` is how many
    there are where `items` holds only the first of them, and it may hold fewer than
    `most`."""
    shown = items[:most]
    more = max(len(items), total) - len(shown)
    return ", ".join(shown) + (f" and {more} more" if more > 0 else "")


def _short(literal: str) -> str:
    """A string literal as a line about a function shows it: whole, or its first
    characters and `..."`, cut before a backslash so that no escape is halved."""
    if len(literal) <= _STRING_CUT:
        return literal
    head = literal[:_STRING_CUT - 4]
    return head[:len(head.rstrip("\\"))] + '..."'


def _where(one: dict, mine: dict) -> str:
    """The library of a function, where it is not the one of the function asked for."""
    from .fill import visible
    lib = one.get("library", "")
    return visible(lib) if lib and lib != mine["library"] else ""


def _sized(one: dict) -> str:
    n = one.get("lines")
    return f"{one['size']} bytes" + ("" if n is None else
                                     f", {n} line{'' if n == 1 else 's'}")


def _site_lines(part: str, one: dict, mine: dict, fields=()) -> list:
    """A function that calls, makes or sets, and under it the lines that do. What those
    lines do not show is said beside its size: that there are more of them, that it hands
    the function on and does not call it, and that there was no room to read it.
    `fields` are those of `this`, which a reader can have named."""
    inside, n = f" in {one['in']}" if "in" in one else "", one.get("count", 0)
    facts = [_sized(one)]
    if "lines" not in one:
        facts.append("may set one, not read" if part == "setters" else "not read")
    elif one.get("tear_off"):
        facts.append("takes it as a value")
    elif part == "setters" and not one["quoted"]:
        called = {f["field"]: _named(f, f["field"]) for f in fields}
        facts.append("sets " + ", ".join(called.get(nm, nm) for nm in one["sets"]))
    elif n > one.get("quoted", n):
        facts.append({"callers": f"{n} call{'' if n == 1 else 's'}",
                      "makers": f"makes {n}"}.get(part, f"{n} such lines"))
    out = [f"  {_address(one)}  {_named(one, one['name'])}{inside}  "
           f"({', '.join(facts)})  "
           f"{_where(one, mine)}".rstrip()]
    return out + [f"      {x['line']}: {x['text']}" for x in one.get("at") or ()]


def _function_line(one: dict, mine: dict, body: bool, given: dict) -> str:
    """A function this one makes or calls on one line: where it is, its name with its
    parameters, its size, and what its own body says of it unless that is under it.
    `given` has the names a reader gave the closures it can be inside of."""
    facts, name = [_sized(one)], one.get("given", one["as"])
    if _named(one, one["as"]) != name:
        facts.append(f"the binary calls it {one['as']}")
    if one.get("at"):
        facts.append("line " + _some(list(map(str, one["at"])), 4)
                     + (f" of {given.get(one['inside'], one['inside'])}"
                        if "inside" in one else "")
                     + (" takes it as a value" if one.get("tear_off") else ""))
    if one.get("count", 1) > 1:
        facts.append(f"called {one['count']} times")
    if one.get("behavior"):
        facts.append("behavior " + ", ".join(one["behavior"]))
    if "lines" not in one:
        facts.append("not read, for its size")
    elif not body:
        if one["returns"]:
            facts.append("returns " + " or ".join(one["returns"]))
        if one["strings"]:
            facts.append("strings " + _some(one["strings"], _STRINGS,
                                            one["strings_total"]))
        if one["calls"]:
            facts.append("calls " + _some(one["calls"], _CALLS, one["calls_total"]))
    facts += [x for x in (_where(one, mine),) if x]
    at = "" if _labelled(one) else f"{_address(one)}  "
    return f"  {at}{name}({one['params']})  " + "; ".join(facts) + (":" if body else "")


def _labelled(one: dict) -> bool:
    """Whether a line calls a function by the label of one with no name, which holds its
    address."""
    return "given" not in one and one["as"].startswith("sub_")


def _items(parts: dict, file: str) -> list:
    """Every item an answer may hold beside the body. In a command a word in capitals is
    for the reader to fill in, and one that needs none names the file as it was given."""
    mine, out = parts["function"], []
    here = _address(mine)
    for part, command in (("made_in", f"xrefs {file} function {here}"),
                          ("callers", f"xrefs {file} function {here}"),
                          ("makers", "lift FILE ADDRESS"),
                          ("setters", "lift FILE ADDRESS")):
        for one in parts[part]:
            out.append(_Item(part, _site_lines(part, one, mine, parts["fields"]), one,
                             f"{_address(one)} {_named(one, one['name'])}", command))
    given = {one["as"]: one["given"] for one in parts["closures"] if "given" in one}
    for part in ("closures", "callees"):
        depth = {}
        for one in parts[part]:
            deep = depth[one["as"]] = depth.get(one.get("inside"), -1) + 1
            value = {k: v for k, v in one.items() if k not in ("body", "line_notes")}
            whole = more = None
            if one.get("lines") and (part == "closures" or one["lines"] <= SHORT_BODY):
                whole = [_function_line(one, mine, True, given), *_said(one, "    "),
                         *(f"    {ln}" for ln in one["body"])]
                more = {k: v for k, v in one.items() if k == "line_notes"}
                more["body"] = [ln.strip() for ln in one["body"]]
            out.append(_Item(
                part, [_function_line(one, mine, False, given),
                       *_said(one, "      ", lines=False)], value,
                one["as"] if _labelled(one) else
                f"{_address(one)} {_named(one, one['as'])}", "lift FILE ADDRESS",
                whole, more, one.get("lines", 0) > SHORT_BODY, deep))
    for one in parts["virtual"]:
        out.append(_Item("virtual", [_virtual_line(one), *_said(one, "      ")], one,
                         _named(one, one["selector"]), "selectors FILE SELECTOR"))
    for one in parts["virtual_callers"]:
        out.append(_Item("virtual_callers", [_through_line(one), *_said(one, "      ")],
                         one, one["spelled"], "xrefs FILE function SELECTOR"))
    for one in parts["data"]:
        n, at = one.get("length"), f"0x{one['pool']:x}"
        listed = one["kind"] == "list" and n
        what = f"const[{n}] @{at}" if listed else (
            _named(one, f"pool_{at}") + (f", {n} characters" if n else ""))
        out.append(_Item("data", [f"  {what}: {one['value']}", *_said(one, "      ")],
                         one, what, "constants FILE OFFSET" if listed
                         else "xrefs FILE pool OFFSET"))
    return out


def _virtual_line(one: dict) -> str:
    """A selector the function calls through, and the names of the functions it may
    reach: a few of its own package one by one, else by how many classes run them."""
    said = []
    for r in one["reach"]:
        near = r["near"] if len(r["near"]) <= _FEW else []
        said += [f"{_named(f, f['name'])} {_address(f)}" for f in near]
        rest = r["classes"] - sum(f["classes"] for f in near)
        if rest:
            said.append(f"{r['name'] or '(no name)'} of {rest} "
                        f"{'other ' if near else ''}class{'' if rest == 1 else 'es'}")
    times = f", {one['count']} calls" if one["count"] > 1 else ""
    return (f"  {_named(one, one['selector'])}{times}: "
            + (_some(said, 5) or "no function the snapshot names"))


def _through_line(one: dict) -> str:
    """A selector a virtual call may reach this function by, and the functions with such
    a call: those of its own package by name and the others by how many, or a few of any
    where none is known to be of its package."""
    spelled, n = one["spelled"], one["names"]
    name = one.get("given", one["selector"])
    near, far = one["near"], one["count"] - one["near"]
    said = _some([f"{_named(f, f['name'])} {_address(f)}" for f in one["callers"]],
                 _NEAR, near or far)
    return (f"  {name}" + (f" ({spelled})" if name != spelled else "")
            + (f", an offset shared by {n} names" if n > 1 else "") + f": {said}"
            + (" in its own package" + (f", and {far} other{'' if far == 1 else 's'}"
                                        if far else "") if near else ""))


def _titles(parts: dict) -> dict:
    """What stands over each part. Before a colon it is the name of the part, which the
    list of what is left out repeats."""
    made, short = parts["instance"], _KEY.sub("", parts["instance"]["class"])
    nameless = [one["as"].startswith("sub_") for one in parts["callees"]]
    some, of = len(parts["virtual"]), parts["counts"].get("virtual", 0)
    return {
        "made_in": "made in",
        "callers": "called by",
        "makers": "nothing calls it by name; " + (
            f"its widget {short} is made in" if made["widget"] else
            f"an object of its class {short} is made in"),
        "closures": "closures it makes",
        "setters": "lines that set the fields of `this` it uses",
        "callees": "calls in its own package" + (
            ", and of functions with no name" if any(nameless) else "")
        if not all(nameless) else "calls of functions with no name",
        "virtual": "calls through the dispatch table: the named functions each may reach"
                   + (f" ({some} of the {of} selectors it calls through)"
                      if some < of else ""),
        "data": "loads, whole",
        "virtual_callers": "virtual calls that may land here: the selector, and the "
                           "functions that call it",
    }


def heading(parts: dict) -> list:
    """The lines over the body: the heading `lift` prints, and under it the class and the
    library with the name the binary has, or the functions that share the body, then what
    a reader wrote of it, and the behaviours it calls into."""
    from .fill import visible
    mine = parts["function"]
    out = [f"// {mine.get('given', mine['name'])}({mine['params']})  {_address(mine)}  "
           f"({mine['size']} bytes)"]
    if mine.get("shared"):
        out.append(f"// {mine['shared']}")
    else:
        up = f" (extends {mine['extends']})" if mine["extends"] else ""
        inside = f" in {mine['in']}" if "in" in mine else ""
        out.append(f"//   {mine['qualified']}{inside}{up}  {visible(mine['library'])}"
                   .rstrip())
    out += _said(mine, "")
    if mine["behavior"]:
        out.append("//   behavior: " + "; ".join(
            f"{b['category']} ({_some(b['first'], _FIRST, b['count'])})"
            for b in mine["behavior"]))
    checks = [f"{_named(c, c['as'])} for {c['type'] or 'a type'}"
              for c in parts["type_checks"]]
    if checks:
        out.append(f"//   type checks: "
                   f"{_some(checks, len(checks), parts['counts']['type_checks'])}")
    return out + [f"// {n}" for n in parts["notes"]]


def _bounded(parts: dict, budget: int, file: str) -> tuple:
    """(`parts` with what a reader wrote of the function as far as a third of `budget`
    holds it, each note whole or not at all; the entry of `left` for the rest, or None).
    A note can have 2,000 characters, and every instruction can have one."""
    mine, room, gone = parts["function"], budget // 3, 0
    if budget <= 0 or _size(_said(mine, "")) <= room:
        return parts, None
    stay = {k: v for k, v in mine.items() if k not in ("note", "line_notes")}
    for k, v in [("note", mine.get("note")), *(
            ("line_notes", [x]) for x in mine.get("line_notes", ()))]:
        size = _size(_said({k: v}, "")) if v else 0
        if size > room:
            gone += 1
        elif v:
            room -= size
            stay[k] = stay.get(k, []) + v if k == "line_notes" else v
    return {**parts, "function": stay}, {
        "part": "reader_notes", "count": gone, "first": [],
        "command": f"jadart notes {file} -f {_address(mine)}"}


def _left(parts: dict, items: list, chosen: dict, file: str, names: int) -> list:
    """What an answer does not hold, one entry for each part: how many, the names of the
    first ones, at most `names`, and the command that prints them."""
    counts, here = parts["counts"], _address(parts["function"])
    out = []
    for part in PARTS:
        gone = [it for i, it in enumerate(items) if it.part == part and i not in chosen]
        # What was counted and never read, for there are too many.
        over = 0 if part == "virtual" else max(
            0, counts.get(part, 0) - len(parts[part]))
        if not gone and not over:
            continue
        command = gone[0].command if gone else (
            f"xrefs {file} function {here}" if part in ("callers", "made_in") else
            "xrefs FILE function SELECTOR" if part == "virtual_callers" else
            "xrefs FILE function STUB" if part == "makers" else
            "decompile FILE CLASS" if part == "setters" else
            f"lift {file} {here}")
        out.append({"part": part, "count": len(gone) + over,
                    "first": [it.what for it in gone[:names]],
                    "command": f"jadart {command}"})
    return out


def _names_left(parts: dict, items: list, file: str, budget: int, size) -> int:
    """How many names what is left out may have in each part: _GONE, and fewer where all
    of it would take more than a third of the budget."""
    names = _GONE
    while budget > 0 and names and size(
            _left(parts, items, {}, file, names)) > budget // 3:
        names -= 1
    return names


def _unnamed(items: list, chosen: dict, names: int) -> bool:
    """Whether a thing that an answer with no bound has, and this one has not, goes
    without a name too, and so with no address to give to the command for its part."""
    gone = [it.part for i, it in enumerate(items) if i not in chosen]
    return any(gone.count(part) > names for part in set(gone))


def _body_left(parts: dict, file: str, count=None, lines: str = "") -> dict:
    """What the list of what is left out says of the body: how many of its lines, and the
    command that prints the ones `lines` names. Without these it is the longest it can
    be, which is the room to keep for it."""
    mine, n = parts["function"], len(parts["body"])
    return {"part": "body", "count": n if count is None else count, "first": [],
            "command": f"jadart lift {file} {_address(mine)} --lines "
                       f"{lines or '%d: --outline' % (mine['line'] + n)}"}


def _form(parts: dict, file: str, room: int, more: int, size) -> tuple:
    """(how the body is given, the rows of the outline that is in its place, what of the
    body is left or None): `whole` where it fits, `outline` where that does, and else the
    `start` of the outline. `size(rows)` is what the body or an outline takes, and `more`
    what the line about the rest of the body does."""
    mine, body = parts["function"], parts["body"]
    if size(None) <= room:
        return "whole", [], None
    rows, room = outline(body, mine["line"]), room - more
    if size(rows) <= room:
        return "outline", rows, _body_left(parts, file, len(body) - kept(rows), "A:B")
    k, step = 0, len(rows)
    while step:                         # the most rows that take two thirds of the room
        while k + step <= len(rows) and size(rows[:k + step]) <= room * 2 // 3:
            k += step
        step //= 2
    given = sum(x if m is None else 1 for m, x in rows[:k])
    return "start", rows[:k], _body_left(parts, file, len(body) - given,
                                         f"{mine['line'] + given}: --outline")


# ------------------------------------------------------------------ an answer as text

def _size(lines) -> int:
    return sum(len(ln) + 1 for ln in lines)


def answer(parts: dict, budget: int = BUDGET, file: str = "FILE", whole=None,
           short: str = "FILE") -> dict:
    """What an answer of at most `budget` characters says of `parts`, as `gather`
    returned them; 0 is no bound. `file` is how the commands in it name the file, as a
    shell takes it, and `short` how they do where a long path would leave no room for
    what they are for. `whole` is how long the answer with no bound is, where that is
    known.

    Returns {"lines": the text, "size": its characters with a newline each, "form": how
    the body is given, "left": what is not there}.

    The body comes first and whole where it fits, since nothing else explains a function
    without it, and then what ORDER says. Where a body is long its outline is there, or
    the start of that, and a third of the room is for the rest. Where a thing that is not
    there is not named either, the last line is the command for the whole answer."""
    full = parts
    if whole is None:
        whole = answer(full, 0, file)["size"] if budget > 0 else 0
    parts, over = _bounded(full, budget, file)
    head, items, titles = heading(parts), _items(parts, file), _titles(parts)
    beside = {"body": "lines of the body", "reader_notes": "notes of a reader"}

    def left_lines(left, unnamed):
        out = ["", "// not shown, and the command for it"] if left else []
        for x in left:
            what = beside.get(x["part"]) or (
                f"of `{titles[x['part']].split(':')[0]}`")
            said = _some(x["first"], len(x["first"]), x["count"]) if x["first"] else ""
            out.append(f"//   {x['count']} {what}: {x['command']}"
                       + (f"  ({said})" if said else ""))
        if whole and unnamed:
            out.append(f"//   the whole answer, {whole} characters: jadart context "
                       f"{file} {_address(parts['function'])} --budget 0")
        return out

    def body_lines(rows):
        if rows is None:
            return parts["body"]
        return [f"// outline: {kept(rows)} lines, each after the number `lift` gives it, "
                f"and `... N lines` for what is left out"] + render(rows)

    def cost(i, form, chosen):
        if form != "line":
            return _size(items[i].whole) - _size(items[i].line)
        part = items[i].part
        return _size(items[i].line) + (0 if any(items[j].part == part for j in chosen)
                                       else len(titles[part]) + 5)

    def compose(chosen):
        out = list(head)
        out += body_lines(rows if form != "whole" else None)
        for part in PARTS:
            mine = [i for i, it in enumerate(items) if it.part == part and i in chosen]
            if mine:
                out += ["", f"// {titles[part]}"]
            for i in mine:
                out += items[i].whole if chosen[i] else items[i].line
        left = [x for x in (over, body_left) if x] + _left(
            parts, items, chosen, file, names)
        return out + left_lines(left, _unnamed(items, chosen, names)), left

    names = _names_left(parts, items, file, budget,
                        lambda x: _size(left_lines(x, True)))
    form, rows, body_left = "whole", [], None
    if budget > 0:
        # What may be left out is said at its longest from the start: a thing that is
        # taken only makes that list shorter.
        spare, body_left = _size(compose({})[0]), _body_left(parts, file)
        more, body_left = _size(compose({})[0]) - spare, None
        form, rows, body_left = _form(
            parts, file, budget - spare + _size(parts["body"]), more,
            lambda r: _size(body_lines(r)))
    chosen: dict = {}
    for _ in range(3):
        before = dict(chosen)
        _choose(items, None if budget <= 0 else budget - _size(compose(chosen)[0]),
                cost, chosen)
        if chosen == before:
            break
    lines, left = compose(chosen)
    while budget > 0 and chosen and _size(lines) > budget:
        chosen.popitem()
        lines, left = compose(chosen)
    if 0 < budget < _size(lines) and file != short:
        return answer(full, budget, short, whole, short)
    return {"lines": lines, "size": _size(lines), "form": form, "left": left}


# ------------------------------------------------------------------ an answer as `-j`

def document(parts: dict, budget: int = BUDGET, file: str = "FILE", whole=None,
             short: str = "FILE") -> dict:
    """The `-j` form of an answer, at most `budget` characters as a pipe gets it unless
    the function and what `left` says are more by themselves: the function, its `body` or
    the rows of its `outline`, and under the name of each part what there is room for.
    `left` names the rest as `answer` does, and where it cannot name each thing `whole`
    is the command for the whole answer."""
    full = parts
    if whole is None:
        whole = len(_encode(document(full, 0, file))) if budget > 0 else 0
    parts, over = _bounded(full, budget, file)
    items = _items(parts, file)
    body = [ln.strip() for ln in parts["body"]]

    def build(chosen):
        doc = {"ok": True, "function": parts["function"], "budget": budget, "form": form}
        if form == "whole":
            doc["body"] = body
        else:
            doc["outline"] = as_entries(rows, parts["function"]["line"])
        for part in PARTS:
            doc[part] = [
                {**it.value, **it.more} if chosen[i] else it.value
                for i, it in enumerate(items) if it.part == part and i in chosen]
        doc.update(type_checks=parts["type_checks"], instance=parts["instance"],
                   counts=parts["counts"], left=[x for x in (over, body_left) if x]
                   + _left(parts, items, chosen, file, names))
        if whole and _unnamed(items, chosen, names):
            doc["whole"] = {"characters": whole, "command":
                            f"jadart context {file} {_address(parts['function'])} "
                            "-j --budget 0"}
        if parts["notes"]:
            doc["notes"] = parts["notes"]
        return doc

    def cost(i, form, _chosen):
        it = items[i]
        return len(_encode(it.value)) + 9 if form == "line" else len(_encode(it.more))

    names = _names_left(parts, items, file, budget, lambda x: len(_encode(x)))
    form, rows, body_left = "whole", [], None
    if budget > 0:
        spare, body_left = len(_encode(build({}))), _body_left(parts, file)
        more, body_left = len(_encode(build({}))) - spare, None
        # `outline` is longer than `body`, and so may the word for the form be.
        form, rows, body_left = _form(
            parts, file, budget - spare + len(_encode(body)), more + 9,
            lambda r: len(_encode(
                body if r is None else as_entries(r, parts["function"]["line"]))))
    chosen: dict = {}
    for _ in range(3):
        before = dict(chosen)
        _choose(items, None if budget <= 0 else budget - len(_encode(build(chosen))),
                cost, chosen)
        if chosen == before:
            break
    while budget > 0 and chosen and len(_encode(build(chosen))) > budget:
        chosen.popitem()
    doc = build(chosen)
    if 0 < budget < len(_encode(doc)) and file != short:
        return document(full, budget, short, whole, short)
    # How often it reads and sets each field is the least of it, and has what is left.
    fields = {"fields": parts["fields"]}
    if budget <= 0 or len(_encode({**doc, **fields})) <= budget:
        doc.update(fields)
    return doc

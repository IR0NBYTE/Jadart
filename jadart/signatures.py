"""Names library code whose names were stripped, by matching its shape against reference
builds where the names survived.

An `--obfuscate` build renames dart:core and the Flutter framework along with the app, so
names like `toRadixString` are absent from the binary. The code of those functions is
still there, and it is the same code every app of that Dart release ships.

A signature is made from the first instructions of a function (`WINDOW`) and holds three
hashes, matched strongest first:

  * `ctx`: the pooled hash plus the shapes of the functions it calls directly;
  * `pooled`: the instructions with what each object-pool load
    (`ldr xN, [x27, #off]`) reads added to it. A string literal survives obfuscation, so
    `[PP:"time of request: "]` is the strongest evidence on the builds that need it;
  * `body`: the instructions alone, with the operands that move between builds masked.

It refuses what cannot be told apart: a function with too few distinctive instructions
(`MIN_SCORE`), a wrapper that jumps through a native pool entry, a compiler-generated
forwarder, and any hash that two names claim. Many Dart calls are indirect jumps through a
pool entry and not a `bl`, so `ctx` often has few callees to add.

Only library code gets a name. An app's own functions appear in no reference build and
stay anonymous.

A matched name is inferred from a different binary, not read from this one, and every
caller must keep the two apart: `Match.level` says how it was reached, and `MARK` ends the
name wherever it is printed.

The idea is that of Ghidra's Function ID. See docs/dev/architecture.md.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import copy
import os
import re
import stat

from .fill import NAME_CUT, shown_path, visible
from .disasm import (MAX_INSNS, MissingDisassembler, UnsupportedArch, build_pool_map,
                     disassemble_range, function_name_by_pc, pool_byte_offset,
                     _add_imm_from_pp, pool_load_offset)

# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------

_IMM = re.compile(r"#-?(?:0x[0-9a-f]+|\d+)")

# A call or a branch scores nothing towards a function being distinctive: a body made of
# calls looks like every other body made of calls.
_UNSCORED = frozenset(("bl", "blr", "b", "br", "ret", "nop", "b.eq", "b.ne", "b.lt",
                       "b.le", "b.gt", "b.ge", "b.hi", "b.hs", "b.lo", "b.ls", "b.mi",
                       "b.pl", "b.vs", "b.vc", "b.al"))

# A function that only sets up an arguments descriptor and jumps through a native pool
# entry has no shape of its own. dart:core generates the same wrapper for many natives,
# and the pool entry that would tell them apart holds a null that the runtime patches on
# load. These never enter a library.
_NATIVE_KINDS = frozenset(("native", "empty"))

# How many instructions of a function to look at. Enough to be distinctive, and few enough
# that a difference in the tail, such as a callee only one build inlined, does not lose
# the match.
WINDOW = 24

# The fewest scored instructions a function must have to be signed.
MIN_SCORE = 10


def _pool_kinds(fr) -> dict:
    """ObjectPool byte offset -> a stable description of what the entry holds.

    build_pool_map labels only strings and function names. An immediate's value and an
    entry's kind are also stable across builds of the same source, and for some functions
    they are the only difference.
    """
    out = {}
    for idx, (kind, val) in enumerate(fr.pool):
        off = pool_byte_offset(idx)
        out[off] = f"imm:{val}" if kind == "imm" else kind
    return out


def normalise(dis, pool_map: dict, pool_kinds: dict, window: int = WINDOW):
    """Turn a disassembled range into (body, pooled, score, calls, is_native_thunk).

    `body` masks every operand that moves between two builds of the same source:
    pc-relative branch displacements, and pool offsets, since the pool is laid out
    differently in every build. `pooled` is `body` with what each pool reference points at
    added to it. `score` counts the instructions that are not calls or branches, and
    `calls` are the targets of the direct ones.
    """
    body, pooled, score, calls = [], [], 0, []
    far_base = {}
    native_thunk = False

    for _addr, mn, op in dis[:window]:
        masked = _IMM.sub("#I", op)
        ref = None

        if mn in ("ldr", "ldur"):
            off = pool_load_offset(op, far_base)
            if off is not None:
                ref = pool_map.get(off) or pool_kinds.get(off)
                if pool_kinds.get(off) in _NATIVE_KINDS:
                    native_thunk = True

        # Track the far-load base registers as annotate() does, and drop one as soon as
        # anything overwrites it. A missed overwrite would turn a later load into a
        # reference to a pool entry that was never read.
        fb = _add_imm_from_pp(op) if mn == "add" else None
        if fb is not None:
            far_base[fb[0]] = fb[1]
        elif far_base:
            far_base.pop(op.split(",", 1)[0].strip(), None)

        body.append(f"{mn} {masked}")
        pooled.append(f"{mn} {masked}" + (f" |{ref}" if ref else ""))
        if mn not in _UNSCORED:
            score += 1
        if mn == "bl" and op.startswith("#"):
            try:
                calls.append(int(op[1:], 16))
            except ValueError:
                pass

    return tuple(body), tuple(pooled), score, calls, native_thunk


def _h(parts) -> int:
    """FNV-1a over the joined parts.

    Python's hash() is salted per process for strings, so a library written in one run
    would match nothing in the next. A signature file has to mean the same thing in every
    run on every machine.
    """
    h = 0xCBF29CE484222325
    for b in "\n".join(str(p) for p in parts).encode("utf-8", "surrogatepass"):
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


# ---------------------------------------------------------------------------
# Signatures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Sig:
    body: int          # shape alone, operands masked
    pooled: int        # shape plus what its pool references point at
    ctx: int           # pooled plus the shapes of the functions it calls
    score: int


def signatures(image, fr, window: int = WINDOW, min_score: int = MIN_SCORE) -> dict:
    """pc_offset -> Sig for every range in the image worth signing.

    Two passes, because a context hash needs its callees' body hashes: the first signs
    every range on its own, and the second adds the callees. One level deep only: at the
    second level the callees are mostly the same runtime stubs for every function.
    """
    pool_map = build_pool_map(fr, getattr(image, "arch", None), image)
    kinds = _pool_kinds(fr)

    first, edges = {}, {}
    for cr in image.all_ranges:
        try:
            dis = disassemble_range(image, cr, max_insns=window)
        except (MissingDisassembler, UnsupportedArch):
            # Not skipped like the errors below: caught per range, this would give an
            # empty signature set, and `--sigs` on such a target would match nothing
            # without an error. callgraph.build_index does the same.
            raise
        except Exception:
            continue
        if len(dis) < 4:
            continue
        body, pooled, score, calls, thunk = normalise(dis, pool_map, kinds, window)
        if score < min_score or thunk:
            continue
        first[cr.pc_offset] = (_h(body), _h(pooled), score)
        edges[cr.pc_offset] = calls

    out = {}
    for pc, (b, p, score) in first.items():
        kids = sorted(first[t][0] for t in edges.get(pc, ()) if t in first)
        out[pc] = Sig(body=b, pooled=p, ctx=_h((p,) + tuple(kids)), score=score)
    return out


# ---------------------------------------------------------------------------
# The library
# ---------------------------------------------------------------------------

_AT = re.compile(r"@\d+")     # per-build private-library id, not part of the source name

#: Compiler-generated forwarders, excluded from every library. `dyn:+`, `dyn:-` and
#: `dyn:*` are the dynamic-invocation forwarders for those operators. They come from one
#: template and differ only in an operand that is masked here, so their shapes carry more
#: than one name. The name would only say "dynamic call forwarder", which the call site
#: already shows.
_GENERATED = ("dyn:",)


def is_signable(name: str) -> bool:
    # save() puts each name raw on a line of its own, so a name with a line break would
    # split the entry and load() would refuse the whole file (#49). A name past NAME_CUT
    # is left out too: one string can name any number of functions, and the library writes
    # it once for each (#94).
    return (not name.startswith(_GENERATED) and "\n" not in name and "\r" not in name
            and len(name) <= NAME_CUT)


def base_name(n: str) -> str:
    """The name without the per-build id of the private library that owns it:
    `_debugPrintTask@126110992` and `_debugPrintTask@114110992` are the same function.
    The id differs between two builds of identical source and must not count as a
    disagreement."""
    return _AT.sub("", n)


@dataclass
class Library:
    """Signatures from one or more reference builds, indexed for lookup.

    A hash that more than one name claims is dropped. More than one reference helps to
    find these: in a single build only one of two functions with the same shape may have
    survived tree-shaking.
    """
    by_ctx: dict = field(default_factory=dict)
    by_pooled: dict = field(default_factory=dict)
    by_body: dict = field(default_factory=dict)
    sources: list = field(default_factory=list)
    dropped: int = 0
    #: One identifiers.Reference per build that gave witnesses for the identifiers of
    #: an obfuscated build.
    identifiers: list = field(default_factory=list)

    def __len__(self):
        return len(self.by_body)


def _index(pairs) -> tuple:
    """Collapse (hash, name) pairs to {hash: the one name}, dropping every hash that
    more than one name claims. Also returns how many were dropped."""
    seen = {}
    for h, name in pairs:
        seen.setdefault(h, set()).add(name)
    keep = {h: next(iter(v)) for h, v in seen.items() if len(v) == 1}
    return keep, sum(1 for v in seen.values() if len(v) > 1)


def build(paths, window: int = WINDOW, min_score: int = MIN_SCORE,
          progress=None) -> Library:
    """Build a signature library from reference binaries whose names survive."""
    from .disasm import load_instructions
    from .source import open_source as _resolve

    from . import identifiers
    from .diff import Side, UnsupportedArch
    from .engine import KNOWN, flutter_release
    ctx_p, pool_p, body_p, sources, witnesses = [], [], [], [], []
    for path in paths:
        if progress:
            progress(path)
        src = _resolve(path)
        image, fr, hdr = load_instructions(src)
        release = flutter_release(src, hdr.epoch)
        try:
            ref = identifiers.reference(
                Side(src, loaded=(image, fr, hdr)),
                "/".join(release["releases"]) if release["status"] == KNOWN else "")
        except UnsupportedArch:
            # Code is compared on arm64 only. The names below are still taken.
            ref = None
        if ref is not None and (ref.records or ref.supers):
            witnesses.append(ref)
        # As written in the binary. Whatever prints a name escapes it there (merge, the
        # call graph), so it is never escaped twice.
        names = function_name_by_pc(image, fr, raw=True, owned=True)
        sigs = signatures(image, fr, window, min_score)
        n = 0
        for cr in image.all_ranges:
            nm = names.get(cr.pc_offset)
            sig = sigs.get(cr.pc_offset)
            if not nm or sig is None or not is_signable(nm):
                continue
            b = base_name(nm)
            ctx_p.append((sig.ctx, b))
            pool_p.append((sig.pooled, b))
            body_p.append((sig.body, b))
            n += 1
        sources.append((path, hdr.epoch.dart if hdr.epoch else "?", n))

    by_ctx, d1 = _index(ctx_p)
    by_pooled, d2 = _index(pool_p)
    by_body, d3 = _index(body_p)
    return Library(by_ctx=by_ctx, by_pooled=by_pooled, by_body=by_body,
                   sources=sources, dropped=d1 + d2 + d3, identifiers=witnesses)


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Match:
    name: str
    level: str      # "context" | "pool" | "shape", strongest first
    score: int


#: How a match was reached, strongest first. `context` agreed on the shape, on everything
#: its pool entries point at and on the shapes of the functions it calls. `pool` agreed on
#: the first two, and `shape` on the masked instruction sequence alone.
LEVELS = ("context", "pool", "shape")


def match(image, fr, lib: Library, window: int = WINDOW,
          min_score: int = MIN_SCORE, min_level: str = "shape") -> dict:
    """pc_offset -> Match for every range this library can name."""
    cutoff = LEVELS.index(min_level)
    out = {}
    for pc, sig in signatures(image, fr, window, min_score).items():
        for i, (level, table, key) in enumerate((
                ("context", lib.by_ctx, sig.ctx),
                ("pool", lib.by_pooled, sig.pooled),
                ("shape", lib.by_body, sig.body))):
            if i > cutoff:
                break
            nm = table.get(key)
            if nm:
                out[pc] = Match(name=nm, level=level, score=sig.score)
                break
    return out


# ---------------------------------------------------------------------------
# Folding matches into the names a binary carries itself
# ---------------------------------------------------------------------------

#: Marks a name this binary does not contain. A name without it was read out of the
#: snapshot or the ELF symbol table. A name with it was inferred from a different binary
#: with the same code, and can be wrong, so renderers must not strip the mark.
MARK = "~"


def merge(pc_to_name: dict, matches: dict) -> tuple:
    """Fold matched names into recovered ones. Returns (merged, added). A name the binary
    carries always wins over a matched one, even when they disagree.
    """
    merged = copy.copy(pc_to_name)      # and what a disasm.Names holds beside them
    added = 0
    for pc, m in matches.items():
        if pc in merged:
            continue
        # escaped and cut as a name (#74, #94); kept raw in m
        merged[pc] = visible(m.name, limit=NAME_CUT) + MARK
        added += 1
    return merged, added


def names_with_signatures(image, fr, sigs_path: str | None) -> tuple:
    """(pc_to_name, note): the pc -> name map every renderer uses, with the signature
    library at `sigs_path` folded in when one is given. `note` is a one-line summary
    for the output header, or None when no library was used."""
    pc_to_name = function_name_by_pc(image, fr)
    if not sigs_path:
        return pc_to_name, None
    lib = library_for(fr, sigs_path)
    merged, added = merge(pc_to_name, match(image, fr, lib))
    refs = ", ".join(sorted({d for _s, d, _n in lib.sources})) or "?"
    note = (f"{added} names matched against {len(lib)} reference shapes (dart {refs}); "
            f"they end in {MARK} and are inferred, not read from this binary")
    more = identifier_note(fr)
    return merged, note + more if more else note


def library_for(fr, sigs_path: str) -> Library:
    """The library at `sigs_path`: the one already read for `fr` where it was, so that
    a library given as a pipe is read once."""
    held = getattr(fr, "signature_library", None)
    if held is not None and held[0] == sigs_path:
        return held[1]
    return load(sigs_path)


def with_identifiers(src, image, fr, hdr, sigs_path: str, force: bool = False):
    """`fr` with the identifiers of an obfuscated build that the library's references
    name (identifiers.py), each marked. `fr` itself is not changed."""
    from . import identifiers
    lib = load(sigs_path)
    out = identifiers.apply(src, image, fr, hdr, lib.identifiers, force)
    out.signature_library = (sigs_path, lib)
    return out


def identifier_note(fr):
    """What to say of the recovered identifiers of `fr`, or None."""
    found = getattr(fr, "recovered", None)
    if found is None or not (found.names or found.refused or found.skipped):
        return None
    parts = [found.skipped] if found.skipped else []
    if found.names:
        parts.append(
            f"{len(found.names)} identifiers recovered from reference builds "
            f"({found.used}), each by two or more functions that agree, or as the "
            f"superclass of such a class, and by none that does not; they end in "
            f"{MARK} too, and `symbols --identifiers` "
            f"lists each with its witnesses")
        if found.unchecked:
            parts.append("the Flutter release of this app or of a reference is not "
                         "known, so only the Dart release was compared")
    if found.refused:
        parts.append(f"reference builds ({len(found.refused)}) named no identifier "
                     f"because of their release ({found.refused[0][1]}); "
                     f"--sigs-any-release uses them")
    return "; " + "; ".join(parts)


# ---------------------------------------------------------------------------
# On-disk form
# ---------------------------------------------------------------------------

FORMAT = "jadart-signatures-1"


def check_out(path: str, refs=()) -> None:
    """Refuse a path save() cannot write to, or must not, with an InputError before
    anything is built, since building reads every reference first (#97). `refs` are the
    references, which the library must not overwrite. What cannot be seen here, such as
    a missing write permission, is the same InputError from save()."""
    said = shown_path(path)
    from .errors import InputError
    if not path:
        raise InputError("-o is empty: it names the file to write the library to")
    if os.path.isdir(path):
        raise InputError(f"{said}: is a directory, not a file to write the library to")
    parent = os.path.dirname(path) or "."
    try:
        st = os.stat(parent)
    except OSError as exc:
        raise InputError(f"{said}: cannot write the library there: "
                         f"{shown_path(parent)}: {exc.strerror or exc}") from None
    if not stat.S_ISDIR(st.st_mode):
        raise InputError(f"{said}: cannot write the library there: "
                         f"{shown_path(parent)} is not a directory")
    # A reference can be given as a directory, so `-o` is also compared with the binary
    # inside it.
    from .source import binary_path
    if os.path.exists(path):
        for ref in refs:
            try:
                same = os.path.samefile(path, binary_path(ref) or ref)
            except OSError:
                continue
            if same:
                raise InputError(f"{said}: is one of the references, and writing the "
                                 f"library there would overwrite it")


def save(lib: Library, path: str) -> None:
    """Write `lib` to `path`. A failure to write is an InputError naming the path
    (#97)."""
    said = shown_path(path)
    from .errors import InputError
    try:
        f = open(path, "w", encoding="utf-8")
    except OSError as exc:
        raise InputError(f"{said}: cannot write the library there: "
                         f"{exc.strerror or exc}") from exc
    # A descriptor of its own, so that the file written can still be reached once `f` is
    # closed, whatever the path names by then.
    fd = os.dup(f.fileno())
    try:
        with f:
            f.write(f"# {FORMAT}\n")
            for src, dart, n in lib.sources:
                # The source is a path that is shown and never matched on. A line break in
                # it is escaped so that it cannot end the line, and so is a byte that is
                # not UTF-8, which could not be written.
                src = src.encode("utf-8", "backslashreplace").decode("utf-8")
                src = src.replace("\r", "\\r").replace("\n", "\\n")
                f.write(f"# from\t{dart}\t{n}\t{src}\n")
            for tag, table in (("c", lib.by_ctx), ("p", lib.by_pooled),
                               ("b", lib.by_body)):
                for h, nm in sorted(table.items()):
                    f.write(f"{tag}\t{h:016x}\t{nm}\n")
            from . import identifiers
            for ref in lib.identifiers:
                for line in identifiers.lines(ref):
                    f.write(line + "\n")
    except BaseException as exc:
        _discard(fd, path)
        if isinstance(exc, OSError):
            raise InputError(f"{said}: writing the library failed: "
                             f"{exc.strerror or exc}") from exc
        raise
    finally:
        os.close(fd)


def _discard(fd: int, path: str) -> None:
    """Undo a library save() could not finish, on a full disk or at Ctrl-C.

    A library cut short would load as a smaller one with no error. So the file is
    emptied through its own descriptor, which also reaches it behind a symlink or a
    hard link, and load() refuses an empty file. Then it is removed, but only while the
    path still names that same plain file: a pipe, a device, a link or a file put there
    since is not ours to remove."""
    try:
        os.ftruncate(fd, 0)
    except OSError:
        pass
    try:
        here, ours = os.lstat(path), os.fstat(fd)
        if stat.S_ISREG(here.st_mode) and (here.st_dev, here.st_ino) == (ours.st_dev,
                                                                          ours.st_ino):
            os.unlink(path)
    except OSError:
        pass


#: A body line as save() writes it: a table tag, the shape hash as 16 hex digits, a name.
#: int(h, 16) alone would also take `+1`, ` 1` or `1_0`. A name can be empty: base_name()
#: gives '' for a name that is only `@<digits>`.
_ENTRY = re.compile(r"([cpb])\t([0-9a-f]{16})\t(.*)")
#: A `# from` line. The count is bounded because int() refuses a string of more than
#: 4300 digits with a ValueError of its own.
_SOURCE = re.compile(r"# from\t([^\t]*)\t([0-9]{1,18})\t(.*)")
#: The longest line load() reads. A name or a path is far shorter, and without a bound an
#: endless line after a valid header would be read until memory ran out (#49).
MAX_LINE = 1 << 20


def load(path: str) -> Library:
    """Read a library save() wrote. Anything wrong with the file is an InputError
    naming the path and, for a bad line, its number."""
    said = shown_path(path)
    from .errors import InputError
    try:
        st = os.stat(path)
    except FileNotFoundError:
        raise InputError(f"{said}: no such file or directory") from None
    except OSError as exc:
        raise InputError(f"{said}: cannot read this file: {exc.strerror}") from exc
    if stat.S_ISDIR(st.st_mode):
        raise InputError(f"{said}: is a directory, not a signature file")
    from . import identifiers
    _WITNESS_LINES = tuple(tag + "\t" for tag in (
        identifiers.BUILD, identifiers.RECORD, identifiers.SUPERCLASS))
    lib = Library()
    tables = {"c": lib.by_ctx, "p": lib.by_pooled, "b": lib.by_body}
    header = f"# {FORMAT}".encode()
    try:
        # Bytes, decoded a line at a time, so that a line that is not UTF-8 can be named.
        # A pipe (`--sigs <(zcat lib.sig.gz)`) reads like a file.
        with open(path, "rb") as f:
            # No more of the first line than the header and its line end, so that a file
            # without the header, even an endless one, is refused without being read to
            # its end.
            head = f.readline(len(header) + 2)
            if head.rstrip(b"\r\n") != header:
                raise InputError(f"{said}: not a jadart signature file (it starts "
                                 f"{head!r}, not '# {FORMAT}')")
            n = 1
            while True:
                raw = f.readline(MAX_LINE + 1)
                if not raw:
                    break
                n += 1
                if len(raw) > MAX_LINE and not raw.endswith(b"\n"):
                    raise InputError(f"{said}:{n}: a line longer than {MAX_LINE} bytes, "
                                     f"which no signature library holds")
                try:
                    line = raw.rstrip(b"\r\n").decode("utf-8")
                except UnicodeDecodeError:
                    raise InputError(f"{said}:{n}: not UTF-8 text") from None
                if line.startswith("# from\t"):
                    m = _SOURCE.fullmatch(line)
                    if m is None:
                        raise InputError(f"{said}:{n}: a '# from' line needs a Dart "
                                         f"version, a count and a source, tab separated")
                    lib.sources.append((m.group(3), m.group(1), int(m.group(2))))
                    continue
                if line.startswith(_WITNESS_LINES):
                    # A line of these that is not well formed names nothing, as any
                    # other `#` line does.
                    identifiers.read_line(line, lib.identifiers)
                    continue
                if line.startswith("#") or not line.strip():
                    continue
                m = _ENTRY.fullmatch(line)
                if m is None:
                    raise InputError(f"{said}:{n}: not a signature line: it needs a tag "
                                     f"(c, p or b), 16 hex digits and a name, tab "
                                     f"separated (got {line[:40]!r})")
                # As written. A name is escaped where it is printed (merge, the call
                # graph, symbols and hook), so a library anyone can write still prints
                # only escapes (#74).
                tables[m.group(1)][int(m.group(2), 16)] = m.group(3)
    except OSError as exc:
        raise InputError(f"{said}: cannot read this file: {exc.strerror}") from exc
    return lib

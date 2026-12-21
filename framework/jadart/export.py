"""Whole-binary export: point it at an app, get a browsable source tree.

Every other command needs you to already know a name. That is backwards for a first look
at an unknown binary, which is what a decompiler is usually for. This takes an APK, an IPA,
a libapp.so or an iOS App binary and writes out everything it can recover.

The layout follows the tools people already use, rather than inventing one:

  jadx -d out app.apk        ->  out/sources/<package path>/Class.java
  blutter <dir> out          ->  out/asm/<library path>.dart, out/pp.txt, out/objs.txt

Both put decompiled code in a directory tree that mirrors the program's own package
structure, and both drop supporting dumps beside it. So:

    out/
      sources/                    one file per library, mirroring its url
        myapp/main.dart           package:myapp/main.dart
        flutter/src/widgets/...   package:flutter/src/widgets/...
        dart/core.dart            dart:core
        _ranges/0x1eebac.dart     code no library is known for, by address
        _ranges/stubs.dart        the VM stubs the snapshot names
      assets/                     the Flutter asset bundle, unwrapped and decoded
      assets.txt                  what each asset is, and which are worth opening
      container.txt               what else is in the container, and what reads it
      strings.txt                 the recovered identifier and literal pool
      pool.txt                    ObjectPool entries that resolve to a name
      constants.txt               the elements behind each const[N] label
      selectors.txt               virtual-dispatch selector offsets -> names
      summary.txt                 what was recovered, and what was not

jadx's split between what it decompiles and what it merely extracts is the idea worth
borrowing; copying its output is not. Only the Flutter asset bundle is written out, because
it is the only part jadart leaves more readable than the zip did, it decodes the gzipped
NOTICES and the binary AssetManifest. Everything else is inventoried in container.txt and
attributed to the tool that owns it.

The url -> path mapping is Blutter's (DartLibrary::CreatePath): strip `package:`, put
`dart:core` under `dart/core.dart`, and give an obfuscated library its token as a filename.
Matching it means output from the two tools can be diffed directly.
"""
from __future__ import annotations

from .errors import InputError, JadartError
from .fill import visible
from .fillwalk import own_strings

import contextlib
import os
import re
import sys
import unicodedata
from typing import NamedTuple

#: Every text file jadart writes is UTF-8 with LF endings, on every platform.
#: Without the explicit encoding Python uses the locale one, and a Windows console
#: at cp1252 aborted an export partway through on the first recovered string it
#: could not represent. Recovered text is arbitrary bytes out of someone else's
#: binary, so it is escaped rather than allowed to fail, and the newline is pinned
#: so the same input exports to the same bytes wherever it runs.
TEXT_OUT = {"encoding": "utf-8", "errors": "backslashreplace", "newline": "\n"}


def is_framework(url: str) -> bool:
    """True for a library that ships with Dart or Flutter rather than with the app.

    Both spellings have to be matched. A library the snapshot names by url gives
    "dart:core", but the internal patch libraries carry no url at all and are identified by
    their dotted name instead ("dart.core", "dart._internal"). Matching only the colon form
    lets several hundred VM classes through a filter that claims to show app code."""
    return (url.startswith("dart:") or url.startswith("dart.")
            or url.startswith("package:flutter"))


def library_path(url: str) -> str:
    """Library url -> relative file path, following Blutter's DartLibrary::CreatePath."""
    if url.startswith("package:"):
        rel = url[len("package:"):]
    elif url.startswith("dart:"):
        rel = "dart/" + url[len("dart:"):] + ".dart"
    elif url.startswith("file:///"):
        i = url.find("/.dart_tool/")
        rel = url[i + 1:] if i >= 0 else url.rsplit("/", 1)[-1]
    elif re.fullmatch(r"dart\.[\w.]+", url):
        # Internal patch libraries carry a NAME and no url, in dotted form: dart.core,
        # dart._internal. They own the private VM classes (_RegExp, _SendPort), so skipping
        # them the way blutter does would drop several hundred classes. Land them beside
        # their dart: siblings.
        rel = "dart/" + url[len("dart."):].replace(".", "/") + ".dart"
    else:
        # obfuscated builds reduce the url to a token with no path in it
        rel = re.sub(r"[^\w.\-]", "_", url) + ".dart"
    if not rel.endswith(".dart"):
        rel += ".dart"
    return _safe_relpath(rel)


#: Windows treats these as devices whatever the extension, so a library called `con`
#: would produce a file that cannot be created or opened. COM0, LPT0 and the superscript
#: digits are among them too.
_WIN_RESERVED = frozenset(
    ["con", "prn", "aux", "nul"]
    + [f"{d}{i}" for d in ("com", "lpt") for i in "0123456789\u00b9\u00b2\u00b3"])
#: Illegal in a Windows filename; the control range is illegal everywhere worth caring,
#: and a lone surrogate is no character at all, so no filesystem can name a file with it.
_BAD_CHARS = re.compile(r'[<>:"|?*\x00-\x1f\ud800-\udfff]')
#: A component longer than this is refused by most filesystems, and the library url is
#: attacker-controlled text out of the snapshot. In UTF-8 bytes, which is what ext4
#: counts: 120 characters of a four-byte script came to 480, past its 255.
_MAX_COMPONENT = 120
#: The longest relative path a library is written to, in UTF-8 bytes. A url nests as
#: deep as it likes, and with the output directory a long one passed the 1024 bytes
#: macOS takes in one path (#96). Real ones come to 71 at most; see _safe_relpath for
#: what gives way.
_MAX_PATH = 400
#: The most directories a library path goes down. Real ones go 3 deep at most, and each
#: directory is one more thing to make on disk and to remember while paths are checked.
_MAX_DEPTH = 16


def _safe_relpath(rel: str, fallback: str = "unnamed.dart") -> str:
    """A library url turned into a relative path that cannot leave the output directory.
    An asset's name too (#104), with a `fallback` of its own for a name that comes to
    nothing.

    Splitting on "/" alone was POSIX-only thinking: on Windows a backslash is also a
    separator, so `package:foo\\..\\..\\evil` kept its `..` as part of a single
    component here and then escaped once the OS resolved it. Everything else below is the
    same class of problem, a name coming out of an untrusted binary and being trusted as
    a filename.
    """
    parts = []
    raws = re.split(r"[/\\]", rel)
    for i, raw in enumerate(raws):
        if raw in ("", ".", ".."):
            continue
        p = _BAD_CHARS.sub("_", raw)
        # a drive letter or a trailing dot/space, both of which Windows strips silently
        p = p.rstrip(". ")
        if len(p.encode("utf-8")) > _MAX_COMPONENT - 1:
            # cut on a character, and the cut can leave a dot or a space at the end; one
            # byte short of the bound, for the `_` below
            p = p.encode("utf-8")[:_MAX_COMPONENT - 1].decode("utf-8", "ignore")
            p = p.rstrip(". ")
        if not p:
            continue
        # After the cut, which can leave a bare `nul` where there was more
        stem = p.split(".", 1)[0].lower()
        if stem in _WIN_RESERVED:
            p = "_" + p
        parts.append(p)
        last = i == len(raws) - 1
    if not parts:
        return fallback
    if not last:
        # The file's own name came to nothing, and the directory above it is not a file.
        parts.append(fallback)
    # Too deep or too long: the deepest directories give way and the file keeps its name,
    # so the package it is in still leads the path. Counted as it goes, since a url can
    # hold a great many components and joining them again for each one dropped is
    # quadratic.
    room = _MAX_PATH - len(parts[-1].encode("utf-8"))
    keep = []
    for p in parts[:-1][:_MAX_DEPTH]:
        room -= len(p.encode("utf-8")) + 1
        if room < 0:
            break
        keep.append(p)
    return os.path.join(*keep, parts[-1])


def _fold(rel: str) -> str:
    """The form two paths are the same file under somewhere: macOS and Windows ignore
    case, and macOS also ignores how an accented character is composed. Unicode's
    canonical caseless match, which composed forms are not: `\u0391\u0342\u0345` and
    `\u0391\u0342\u0399` are one file on APFS, and composed they fold apart."""
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", rel).casefold())


def unique_paths(rels, reserved=()) -> dict:
    """Each path, mapped to the path it is written to. `reserved` are paths jadart writes
    itself beside them, which a path that lands on one gives way to (#104).

    Two libraries can need one file, and one can need for a file what another needs for a
    directory. Obfuscation names libraries by short tokens, and `Ahd` and `ahd` are one
    file on macOS and Windows: the second overwrote the first, and the obfuscated fixture
    lost 99 of its 307 libraries without a word. `package:a/b` writes `a/b.dart`, and
    `package:a/b.dart/c` then needs `a/b.dart` as a directory, which ended the export
    with exit 3 (#96). So every path is held to be unique under _fold, the first in
    sorted order keeps its own, a path some library needs as a directory keeps it for
    that, and the file that gives way takes `~N` before `.dart` (or its last extension),
    never a name another has. Same output on every platform, since the rule ignores which
    one it is. Assets take the same rule: an APK's `Logo.txt` and `logo.txt` were one file
    too."""
    rels = sorted(set(rels))
    return dict(zip(rels, unique_each(rels, reserved)))


def needed_dirs(rels) -> set:
    """Every directory the paths need, folded (see _fold)."""
    dirs = set()
    for r in rels:
        d = os.path.dirname(r)
        while d and _fold(d) not in dirs:
            dirs.add(_fold(d))
            d = os.path.dirname(d)
    return dirs


def unique_each(rels, reserved=()) -> list:
    """unique_paths for a list that can hold one path more than once, as an archive's
    members can: the result is in the list's order, and each copy after the first, in
    the list's order, is a file of its own."""
    names = {_fold(r) for r in rels} | {_fold(r) for r in reserved}
    dirs = needed_dirs(set(rels))
    taken, nxt = {_fold(r) for r in reserved}, {}
    out = [None] * len(rels)
    for i in sorted(range(len(rels)), key=lambda i: rels[i]):    # stable: the first keeps
        r = rels[i]
        k = _fold(r)
        new = r
        if k in taken or k in dirs:
            head, name = os.path.split(r)
            stem, ext = ((name[:-5], ".dart") if name.endswith(".dart")
                         else os.path.splitext(name))
            # Each base counts on from where it got to: ten thousand spellings of one
            # name in different cases, or ten thousand copies of it, would otherwise try
            # every number again each time.
            base = _fold(os.path.join(head, stem))
            n = nxt.get(base, 2)
            while True:
                new = os.path.join(head, f"{stem}~{n}{ext}")
                k = _fold(new)
                n += 1
                if k not in taken and k not in names and k not in dirs:
                    break
            nxt[base] = n
        taken.add(k)
        out[i] = new
    return out


#: Every name an export writes at the top of its directory (the layout above, and
#: container.py's assets). The writers only ever add files, so a second export into one
#: directory kept the first one's files beside its own, readable names of a clean build
#: next to an obfuscated tree, with nothing saying which run wrote which (#595).
EXPORT_NAMES = ("sources", "assets", "assets.txt", "container.txt", "strings.txt",
                "pool.txt", "constants.txt", "selectors.txt", "summary.txt")


def _previous_export(outdir: str) -> list:
    """The names of EXPORT_NAMES that `outdir` already holds, in that order."""
    if not os.path.isdir(outdir):
        return []
    return [n for n in EXPORT_NAMES if os.path.lexists(os.path.join(outdir, n))]


def _wrote_summary(outdir: str) -> bool:
    """Whether `outdir` holds the summary.txt an export writes: its first line names the
    source and its second the epoch, as `export` writes them. Only that proves the names
    beside it are an export's. A directory holding `assets/` or `sources/` without one is
    someone else's, a Flutter project say, and `--replace` must not remove them."""
    try:
        with open(os.path.join(outdir, "summary.txt"), encoding="utf-8",
                  errors="replace") as fh:
            head = [fh.readline() for _ in range(2)]
    except OSError:
        return False
    return head[0].startswith("source ") and head[1].startswith("epoch ")


def _remove_previous(outdir: str, names: list) -> None:
    """Take away what an earlier export wrote, and only that. Anything else the
    directory holds is the user's and stays."""
    import shutil
    for n in names:
        p = os.path.join(outdir, n)
        try:
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p)
            else:
                os.remove(p)
        except OSError as exc:
            raise InputError(f"{outdir}: cannot replace the export there: "
                             f"{exc.strerror or exc}: {exc.filename or p}") from exc


def _check_outdir(outdir: str, replace: bool = False) -> list:
    """Refuse an output directory that cannot be one, before anything is recovered.

    It is user input, and a file in its place, or under it, raised the OSError from
    os.makedirs only once the binary had been read, which the CLI calls a bug in jadart
    (#96). Anything this cannot see, a directory it may not write say, is caught where
    the files are written and is the same InputError.

    A directory that already holds an export is refused too, unless `replace` says to
    write over it (#595), and only when its summary.txt says an export wrote it: the
    names alone may be the user's (`_wrote_summary`). Returns what the earlier export
    left, for the caller to take away just before it writes the first file, so a bad
    input never costs the old tree."""
    if os.path.lexists(outdir) and not os.path.isdir(outdir):
        raise InputError(f"{outdir}: is not a directory, so jadart cannot export into it")
    old = _previous_export(outdir)
    if old and not _wrote_summary(outdir):
        raise InputError(f"{outdir}: holds {', '.join(old)} but no summary.txt of an "
                         "export, so jadart cannot tell they are its own; give another "
                         "directory with -o")
    if old and not replace:
        raise InputError(f"{outdir}: already holds an export ({', '.join(old)}); give "
                         "--replace to write over it, or another directory with -o")
    up = os.path.dirname(os.path.abspath(outdir))
    while not os.path.lexists(up):
        parent = os.path.dirname(up)
        if parent == up:
            # the root itself is missing: a drive or a share that is not there
            raise InputError(f"{outdir}: cannot export there: {up} does not exist")
        up = parent
    if not os.path.isdir(up):
        raise InputError(f"{outdir}: cannot export there: {up} is not a directory")
    return old


@contextlib.contextmanager
def _writing(outdir: str, path: str):
    """open(path, "w") for a file of the export, with a failure to write it (permission,
    a full disk) an InputError naming the output directory rather than a bug report."""
    try:
        with open(path, "w", **TEXT_OUT) as fh:
            yield fh
    except OSError as exc:
        raise InputError(f"{outdir}: cannot write the export there: "
                         f"{exc.strerror or exc}: {exc.filename or path}") from exc


def _makedirs(outdir: str, path: str) -> None:
    try:
        os.makedirs(path, exist_ok=True)
    except OSError as exc:
        raise InputError(f"{outdir}: cannot write the export there: "
                         f"{exc.strerror or exc}: {exc.filename or path}") from exc


#: Bytes of code a worker has to have for itself to be worth starting: about a third of
#: a second of lifting.
_JOB_CODE = 64 << 10


#: How many code ranges a file of sources/_ranges/ holds.
_FILE_RANGES = 300


class _Code(NamedTuple):
    """A function printed outside its class, or a code range no function is known for."""
    name: str
    ref: int            # the owner of its Code, -1 where there is none
    cr: object          # its CodeRange, None for a function without code
    note: str           # what the snapshot says it belongs to


def _function_notes(fr):
    """(owner ref, function ref) -> the comment over a function printed outside its
    class: the class, and for a closure the functions it is written in, outermost last.

    A ClosureData names the function its closure was made in (raw_object.h,
    parent_function), and an obfuscated build keeps null there for most."""
    from .callgraph import owner_class
    from .program import _KIND_INDEX
    S = fr.names
    classes = {ref: S.get(nr, "") for ref, nr, _cid, _s in fr.classes}
    funcs = {ref: (S.get(nr, ""), kt & 0x1F) for ref, nr, _ow, kt in fr.functions}
    tear_off = _KIND_INDEX["ImplicitClosureFunction"]

    def note(owner, ref) -> str:
        out = []
        cls = classes.get(owner_class(fr, owner))
        if cls and cls != "::":                 # the class of a library's top level
            out.append(f"class {cls}")
        seen = {ref}
        while True:
            kind = funcs.get(ref, ("", -1))[1]
            ref = fr.closure_parent.get(fr.func_data.get(ref))
            if ref not in funcs or ref in seen or not funcs[ref][0]:
                return ", ".join(out)
            seen.add(ref)
            out.append(("tear-off of " if kind == tear_off else "in ") + funcs[ref][0])
    return note


def _stub_notes(fr):
    """Owner ref -> what a Code that no Function owns is: the VM gives an allocation stub
    its Class for owner and a type testing stub its type."""
    S = fr.names
    classes = {ref: S.get(nr, "") for ref, nr, _cid, _s in fr.classes}
    kinds = ("TypeCid", "FunctionTypeCid", "RecordTypeCid", "TypeParameterCid")
    types = [(a, b) for a, b, _cid, name in fr.spans if name in kinds]

    def note(ref) -> str:
        if ref in classes:
            return "allocation stub" + (f" of {classes[ref]}" if classes[ref] else "")
        return ("type testing stub" if any(a <= ref < b for a, b in types) else "")
    return note


def _kept(lines, spans) -> dict:
    """{helper: {"lines", "bodies"}} for each of dartspell.KEPT: the lines of the bodies
    at `spans` (start, end) of `lines` that call it, and how many bodies hold any. Per
    piece, and added up in order, so the counts are the same whatever `jobs` is."""
    from .dartspell import KEPT, kept
    out = {w: {"lines": 0, "bodies": 0} for w in KEPT}
    for a, b in spans:
        seen = set()
        for ln in lines[a:b]:
            w = kept(ln)
            if w:
                out[w]["lines"] += 1
                seen.add(w)
        for w in seen:
            out[w]["bodies"] += 1
    return out


def _rendered(render_piece, ks: list, size, jobs):
    """Yield for each item of `ks`, in order, what a worker process rendered of it, and
    None where it is the caller's to render: every one where a single process is asked
    for, or is all there can be. An item is a class, or a _Code.

    The items go out in runs of about the same amount of code, as many as there can be
    (workers.MAX_PIECES), so that no worker is left with a long one at the end."""
    from .workers import MAX_PIECES, automatic, can_fork, spread
    if jobs is None:
        jobs = automatic()
    if jobs > 1 and can_fork():
        sizes = [size(k) for k in ks]
        total = sum(sizes)
        jobs = min(jobs, total // _JOB_CODE)
        pieces, at = [[]], 0
        for k, n in zip(ks, sizes):
            if len(pieces) < MAX_PIECES and at * MAX_PIECES >= total * len(pieces):
                pieces.append([])
            pieces[-1].append(k)
            at += n
        if jobs > 1:
            yield from spread(render_piece, pieces, jobs)
            return
    for _k in ks:
        yield None


def export(path, outdir: str, tier: int = 3, app_only: bool = False,
           max_methods: int = None, progress=None, label: str = None,
           container: str = None, sigs: str = None, jobs: int = 1,
           dart: bool = False, replace: bool = False) -> dict:
    """Recover everything and write it to `outdir`. Returns a stats dict.

    Every code range of the binary is printed once. A function its class does not list,
    because the snapshot gives it a PatchClass for owner, comes after the classes of its
    library, and what no library is known for goes to sources/_ranges/ by address.
    `max_methods` cuts each class there, which the class and summary.txt then say.

    `jobs` is how many processes render them, None for as many as suit the machine
    (workers.automatic). The tree is the same whatever it is: this process does all the
    writing, in order, and renders itself what a worker could not.

    `dart` prints tier 3 in the spelling the Dart parser takes (dartspell): the same
    text, token for token, and `dartspell.unspell` gives the default tree back.

    `container` is the apk/ipa the snapshot came out of, when there was one. The Dart is
    one file out of a hundred in a shipped app, and the assets beside it, pinned
    certificates, backend config, bundled models, are usually the next thing anyone
    wants, so they are unpacked too. See container.py for the layout.

    An `outdir` that already holds an export is refused, unless `replace` is given: then
    what the earlier export wrote (EXPORT_NAMES) is removed just before the first file
    is written, so the directory holds what this one writes and nothing of the last
    (#595)."""
    from .branches import exits, row_kinds
    from .vmstubs import thread_jumps
    from .disasm import (load_instructions, disassemble_range, build_pool_map,
                         render_body, annotate, truncated_by, addr_label, rebaser,
                         cut_end, monomorphic_entry, MAX_INSNS, sub_label,
                         va_of)
    from .signatures import names_with_signatures
    from .cfg import render_function
    from .expr import lift_function, make_arity_resolver, make_return_resolver
    from .dispatch import recover_selectors, ORIGIN_ELEMENT_ARM64
    from .fields import (recover_accessors, recover_allocations, recover_casts,
                         recover_fields)
    from .program import build_program
    from .serve import headroom

    if dart:
        from .dartspell import KEPT, PREAMBLE, spell
    old = _check_outdir(outdir, replace)
    image, fr, hdr = load_instructions(path)
    from .disasm import require_tier
    require_tier(image, tier)                   # x86_64 reads tier 1 (#448)
    prog = build_program(fr, hdr)
    S = fr.names                         # names, as printed (#74)

    # Load once. decompile_class re-reads the whole snapshot per class, which is fine for
    # one class and unusable for seventeen hundred.
    pc_to_name, signote = names_with_signatures(image, fr, sigs)
    pool_map = build_pool_map(fr, getattr(image, "arch", None))
    arity = make_arity_resolver(image) if tier >= 3 else None
    returns = make_return_resolver(image, fr) if tier >= 3 else None
    selectors = recover_selectors(image, fr, hdr) if tier >= 3 else None
    from .program import EntryNames
    entry = EntryNames(image, fr, hdr.epoch, arity) if tier >= 3 else None
    layout = recover_fields(fr, getattr(image, "arch", None))
    layout.add_accessor_names(recover_accessors(image, fr, layout))
    allocs = recover_allocations(image, fr, layout) if tier >= 3 else None
    casts = recover_casts(image, fr, layout) if tier >= 3 else None
    thread = thread_jumps(image)

    methods: dict = {}
    for ref, nr, ow, kt in fr.functions:
        nm = S.get(nr, "")
        if nm:
            methods.setdefault(ow, []).append((nm, ref, kt))

    def render(k) -> tuple:
        """(text, bodies in it, bytes of code they print, what of it is kept as text)
        for a class or a _Code. The last is _kept's count with `dart`, else None."""
        if isinstance(k, _Code):
            out, rows = [f"// {k.note}"] if k.note else [], [k]
            # Nothing else prints this code, so it is not cut at MAX_INSNS.
            pad, depth, most = "", 1, (k.cr.size or 512) + 1 if k.cr else 0
        else:
            out, rows = class_head(k), class_rows(k)
            pad, depth, most = "  ", 2, MAX_INSNS
        bodies = printed = 0
        spans = []                       # where each body's lines are in `out`
        for disp, ref, cr, _note in rows:
            dis = disassemble_range(image, cr, most) if cr is not None else None
            if not dis:
                out.append(f"{pad}{disp}();  // no code (inlined, abstract, or no range)")
                continue
            cut = truncated_by(cr, dis, most)
            end = getattr(dis, "end", None)     # the rows of x86_64 are of any length
            bodies += 1
            printed += min(cr.size, 4 * len(dis) if end is None else end - cr.pc_offset)
            note = f", TRUNCATED: {len(dis)} of {len(dis) + cut} instructions" if cut else ""
            body = None
            if tier >= 3:
                ann = annotate(dis, pc_to_name, pool_map, kinds=row_kinds(image, dis))
                body = lift_function(ann, pool_map,
                                     receiver=entry.names(cr),
                                     arity=arity, indent="  ", depth=depth,
                                     selectors=selectors,
                                     arch=getattr(image, "arch", None),
                                     fields=layout.for_function(ref),
                                     allocs=allocs, casts=casts,
                                     show=rebaser(image), cut_end=cut_end(cr, dis, most),
                                     returns=returns,
                                     mono=monomorphic_entry(image, cr),
                                     stack=entry.stack(cr), thread=thread)
            # As program.decompile_class: the tier 3 body's own names, else empty.
            params = entry.params(cr, body) if entry is not None else ""
            out.append(f"{pad}{disp}({params}) {{  // {addr_label(image, cr.pc_offset)}, "
                       f"{cr.size} bytes{note}")
            at = len(out)
            if body is not None:
                out.extend(body)
            elif tier == 2:
                ann = annotate(dis, pc_to_name, pool_map, kinds=row_kinds(image, dis))
                out.extend(render_function(ann, exits=exits(image, dis),
                                           cut_end=cut_end(cr, dis, most), indent="  ",
                                           depth=depth, show=rebaser(image)))
            else:
                out.extend(render_body(dis, pc_to_name, pool_map, indent=pad + "    ",
                                       kinds=row_kinds(image, dis),
                                       show=rebaser(image)))
            spans.append((at, len(out)))
            out.append(pad + "}")
        if not isinstance(k, _Code):
            left = len(methods.get(k.ref, [])) - len(rows)
            if left:
                out.append(f"  // {left} more methods left out: max_methods is "
                           f"{max_methods}")
            out.append("}")
        held = None
        if dart:
            out = spell(out)            # line for line, so `spans` still holds
            held = _kept(out, spans)
        return "\n".join(out), bodies, printed, held

    def class_rows(k) -> list:
        out = []
        for nm, ref, _kt in sorted(methods.get(k.ref, []))[:max_methods]:
            disp = (nm.split(":", 1)[1] if nm.startswith(("get:", "set:"))
                    else nm.rstrip("."))
            out.append(_Code(disp, ref, image.code_ranges.get(ref), ""))
        return out

    def class_head(k) -> list:
        head = f"class {k.name}"
        if k.super_name and k.super_name != "Object":
            head += f" extends {k.super_name}"
        out = [head + " {"]
        # By offset, not by name: a reader arriving from `x2.field_0x18` in a body wants to
        # scan the column of offsets, and the order the fields sit in the object is also
        # the order they were declared in.
        seen_f = {}
        for m in k.members:
            if m.kind == "field":
                seen_f.setdefault(m.name, m)
        fields = sorted(seen_f.values(), key=lambda m: (m.offset < 0, m.offset, m.name))
        for m in fields:
            where = (f"   // @0x{m.offset:x}" + (" unboxed" if m.unboxed else "")
                     if m.offset >= 0 else "")
            out.append(f"  {m.name};{where}")
        if fields:
            out.append("")
        return out

    libs = prog.libraries()
    named = [k for k in prog.classes if k.name and not k.name.startswith("<")]
    attributed = {id(k) for ks in libs.values() for k in ks}
    orphans = [k for k in named if id(k) not in attributed]
    anonymous = len(prog.classes) - len(named)
    unattributed = None
    if orphans and not app_only:
        # A class with no library at all still gets written, in its own file. Silently
        # dropping classes from a tree that looks complete is the worst option here. A
        # library whose url is `_unattributed` lost its classes to these (#96).
        libs = dict(libs)
        unattributed, n = "_unattributed", 2
        while unattributed in libs:
            unattributed, n = f"_unattributed~{n}", n + 1
        libs[unattributed] = orphans
    if app_only:
        libs = {u: ks for u, ks in libs.items() if not is_framework(u)}

    # What the classes above do not list. Function.owner can be a PatchClass, and a
    # function behind one goes after the classes of its library, which is its class's or,
    # for what the kernel moved, its script's (callgraph). It is not put in the class: the
    # snapshot keeps it out, and what is printed there is the class's own list.
    from .callgraph import (MIXIN_DEDUP, function_script, owner_class, range_names,
                            script_libraries)
    everywhere, by_script = prog.libraries(), script_libraries(fr)
    library_of = {k.ref: url for url, ks in everywhere.items() for k in ks}
    listed = {k.ref for k in named}
    # Classes that get printed. `-a` leaves out dart:mixin_deduplication, whose classes
    # can hold functions of the app's own scripts: no class there lists those.
    shown = {k.ref for ks in libs.values() for k in ks} & listed
    note = _function_notes(fr)
    beside: dict = {}                           # library url -> its _Codes
    homeless = []                               # functions no library is known for
    home = {}                                   # owner of a Code -> its library
    placed = set()                              # the ranges a library's file has or cut
    for ref, nr, ow, _kt in fr.functions:
        url = library_of.get(owner_class(fr, ow))
        if url == MIXIN_DEDUP:
            by = by_script.get(function_script(fr, ow))
            url = by if by in everywhere else url
        cr = image.code_ranges.get(ref)
        if url:
            home[ref] = url
        elif ow in listed and unattributed:
            url = unattributed
        nm = S.get(nr, "")
        if url not in libs:
            if not url and not app_only:
                homeless.append(_Code(nm, ref, cr, note(ow, ref)))
            continue
        if cr is not None:
            placed.add(cr.pc_offset)
        if ow not in shown or not nm:
            nm = nm or (sub_label(image, cr.pc_offset) if cr else "")
            if nm:
                beside.setdefault(url, []).append(_Code(nm, ref, cr, note(ow, ref)))
    for codes in beside.values():
        codes.sort(key=lambda c: (c.note.split(", ")[0], c.name, c.ref))

    # The rest has an address and perhaps a name, the one `lift` gives it. Under `-a` what
    # belongs to a library of the app is kept, its allocation stubs, and no other.
    names = range_names(image, fr)
    lost = {c.ref: c.note for c in homeless}
    stub_note = _stub_notes(fr)
    stubs, rest = [], []
    unknown = [0, 0]                            # ranges and bytes `-a` leaves out
    for cr in image.all_ranges:
        if cr.pc_offset in placed:
            continue
        url = home.get(cr.owner_ref) or library_of.get(cr.owner_ref)
        if app_only and url not in libs:
            if not url:
                unknown[0] += 1
                unknown[1] += cr.size
            continue
        nm, origin = names.get(cr.pc_offset, ("", ""))
        (stubs if origin == "roots" else rest).append(_Code(
            nm or sub_label(image, cr.pc_offset), cr.owner_ref, cr,
            lost.get(cr.owner_ref) or stub_note(cr.owner_ref)))
    nowhere = sum(c.cr is None for c in homeless)

    # The earlier export goes only now, before the first file is written and after every
    # input (`--sigs` too) has been read and the program recovered, so neither a bad input
    # nor a failure on the way costs the old tree (#595).
    _remove_previous(outdir, old)
    src = os.path.join(outdir, "sources")
    _makedirs(outdir, src)

    # Group by output path before writing. Two library objects can map to one path: an
    # internal patch library (name "dart.core") is the same logical library as its public
    # side (url "dart:core"), so they belong in one file rather than clobbering each other.
    # A cut url is named after what is left of it: the mark ends in `\... (N chars)`,
    # whose backslash _safe_relpath splits on, which made a directory where another url
    # had made a file (#94).
    from .fill import uncut
    by_path: dict = {}
    for url, ks in sorted(libs.items()):
        by_path.setdefault(library_path(uncut(url)), []).append((url, ks))
    written = unique_paths(by_path)

    # (file, its libraries, how it begins, what it prints)
    todo = []
    for want, entries in sorted(by_path.items()):
        ks = [k for _url, ks in entries for k in sorted(ks, key=lambda x: x.name)
              if k.name and not k.name.startswith("<")]
        todo.append((written[want], len(entries),
                     [f"// lib: {url}" for url, _ks in entries],
                     ks + [c for url, _ks in entries for c in beside.get(url, ())]))
    # A library's file keeps its name, so the directory gives way where one wants it.
    ranges, n = "_ranges", 2
    taken = needed_dirs(written.values()) | {_fold(r) for r in written.values()}
    while _fold(ranges) in taken:
        ranges, n = f"_ranges~{n}", n + 1
    if stubs:
        todo.append((os.path.join(ranges, "stubs.dart"), 0,
                     ["// VM stubs the snapshot names, by address"], stubs))
    wide = len(f"{va_of(image, rest[-1].cr.pc_offset) or rest[-1].cr.pc_offset:x}"
               ) if rest else 0
    for i in range(0, len(rest), _FILE_RANGES):
        run = rest[i:i + _FILE_RANGES]
        first, last = (c.cr.pc_offset for c in (run[0], run[-1]))
        at = first if image.anchor_va is None else va_of(image, first)
        todo.append((os.path.join(ranges, f"0x{at:0{wide}x}.dart"), 0,
                     [f"// code ranges {addr_label(image, first)} to "
                      f"{addr_label(image, last)}, by address"], run))

    def size(k) -> int:
        """How much code `render(k)` reads, for sharing the work out."""
        rows = [k] if isinstance(k, _Code) else class_rows(k)
        return sum(c.cr.size or 0 for c in rows if c.cr is not None)

    room = headroom() if jobs != 1 else 0

    def render_piece(ks) -> list:
        # In a worker. Tier 3 prints a body flat when its recursion runs out, so the
        # limit moves by the calls between here and where `render` is called
        # below, and a body has the depth it would have had there (cli._answer).
        sys.setrecursionlimit(sys.getrecursionlimit() + room - headroom())
        out = []
        for k in ks:
            out.append(render(k))
        return out

    ready = _rendered(render_piece, [k for _f, _n, _h, ks in todo for k in ks], size,
                      jobs)
    stats = {"libraries": 0, "classes": 0, "methods": 0, "no_code": 0, "cut_methods": 0,
             "ranges": 0, "bodies": 0, "bytes_printed": 0,
             "bytes_total": sum(cr.size for cr in image.all_ranges), "files": [],
             "renamed": {r: w for r, w in written.items() if r != w}}
    if dart:
        stats["kept"] = {w: {"lines": 0, "bodies": 0} for w in KEPT}
    with contextlib.closing(ready):
        for i, (rel, entries, heads, ks) in enumerate(todo):
            dest = os.path.join(src, rel)
            _makedirs(outdir, os.path.dirname(dest) or src)
            body = [f"// jadart tier {tier}, epoch {prog.epoch_name}, dart {prog.dart}",
                    *heads, *(PREAMBLE if dart else ()), ""]
            for k in ks:
                text, bodies, printed, held = next(ready) or render(k)
                body += (text, "")
                for w, n in (held or {}).items():
                    for what in ("lines", "bodies"):
                        stats["kept"][w][what] += n[what]
                stats["bodies"] += bodies
                stats["bytes_printed"] += printed
                rows = 1
                if not isinstance(k, _Code):
                    rows = len(class_rows(k))
                    stats["classes"] += 1
                    stats["cut_methods"] += len(methods.get(k.ref, [])) - rows
                stats["methods" if entries else "ranges"] += rows
                stats["no_code"] += rows - bodies
            stats["libraries"] += entries
            with _writing(outdir, dest) as fh:
                fh.write("\n".join(body))
            stats["files"].append(rel)
            if progress:
                progress(i + 1, len(todo), rel)

    from .fill import printable
    with _writing(outdir, os.path.join(outdir, "strings.txt")) as fh:
        # Escaped, so one recovered string is one line. Literals contain newlines and NULs,
        # and writing them raw makes the dump binary as far as grep is concerned.
        # The literals as read, not the names view `S` is: printable() escapes them.
        for s in sorted(set(own_strings(fr))):
            fh.write(printable(s) + "\n")
    with _writing(outdir, os.path.join(outdir, "pool.txt")) as fh:
        for off, entry in sorted(pool_map.items()):
            fh.write(f"0x{off:x}\t{entry}\n")
    # The elements behind every `const[N] @0xOFF{...}` label pool.txt and the lifted
    # bodies print. Without this the label is a pointer to nothing: a reader following
    # `const[200] @0x60d8` into pool.txt found the same truncated label again, and the 200
    # values existed only behind the Python API. A table lookup is half an answer without
    # the table.
    from .disasm import const_lists, const_listing
    consts = const_lists(fr, getattr(image, "arch", None))
    if consts:
        with _writing(outdir, os.path.join(outdir, "constants.txt")) as fh:
            for off, n, body in const_listing(consts):
                fh.write(f"0x{off:x}\t[{n}]\t{body}\n")
    if selectors:
        with _writing(outdir, os.path.join(outdir, "selectors.txt")) as fh:
            for imm, name in sorted(selectors.items(), key=lambda kv: kv[1]):
                fh.write(f"{name}\tselector_offset={imm + ORIGIN_ELEMENT_ARM64}\t"
                         f"call_site_imm={imm}\n")

    stats["ranges_left_out"], stats["bytes_left_out"] = unknown
    # Rounded down, so that 100.0 is all of it.
    stats["percent"] = (1000 * stats["bytes_printed"]
                        // (stats["bytes_total"] or 1)) / 10
    stats["classes_named"] = len(named)
    stats["classes_anonymous"] = anonymous
    stats["classes_total"] = len(prog.classes)
    stats["orphans"] = len(orphans)
    stats["strings"] = len(set(own_strings(fr)))
    stats["selectors"] = len(selectors or {})

    from .container import unpack
    # A directory resolves to a "container" that holds nothing to unpack. Reporting
    # `0 files` three times reads as a failure; having no container is not one.
    #
    # `members` is the test because it is the same one container.py uses to decide whether
    # to write container.txt, and the summary block below is what points the reader at
    # that file. Gating the two on different things is how you get a summary that describes
    # a file nobody wrote, or a file nothing mentions. The previous test read `resources`
    # and `native`, which no version of unpack has ever returned. A container with assets
    # never noticed, because `or` stops at the first truthy value; a directory, or an apk
    # carrying no flutter_assets, reached the second name and exited 3, which claims a bug
    # in jadart rather than naming the input.
    c = unpack(container, outdir) if container else None
    stats["container"] = c if c and c["members"] else None

    with _writing(outdir, os.path.join(outdir, "summary.txt")) as fh:
        fh.write(f"source      {label or path}\n")
        fh.write(f"epoch       {prog.epoch_name} (dart {prog.dart})\n")
        fh.write(f"target      {hdr.arch}\n")
        fh.write(f"tier        {tier}\n")
        if dart:
            fh.write("spelling    --dart: spelled to parse as Dart; it is not a "
                     "program, and dartspell.unspell gives the default text back\n")
            # What of it a Dart tool cannot read, so a change to the printer that sends
            # lines through the fallback shows here and not only to a grep (#602).
            what = {"asm": "instructions the lifter does not model",
                    "verbatim": "lines with no spelling, kept as printed"}
            for w in KEPT:                  # a helper with no line here is a KeyError
                n, b = stats["kept"][w]["lines"], stats["kept"][w]["bodies"]
                where = f" in {b} bod{'y' if b == 1 else 'ies'}" if n else ""
                fh.write(f"            {w}(...) {n} line{'' if n == 1 else 's'}{where}: "
                         f"{what[w]}\n")
        fh.write(f"libraries   {stats['libraries']}\n")
        fh.write(f"classes     {stats['classes']} written\n")
        fh.write(f"            {stats['classes_total']} in the snapshot: "
                 f"{stats['classes_named']} named, {stats['classes_anonymous']} anonymous\n")
        if stats["orphans"] and unattributed:
            went = written[library_path(unattributed)].replace(os.sep, "/")
            fh.write(f"            {stats['orphans']} had no library and went to "
                     f"sources/{went}\n")
        elif stats["orphans"]:
            # `-a` keeps the app's own libraries, so these are not written; saying they
            # went to a file pointed at one that does not exist.
            fh.write(f"            {stats['orphans']} had no library and are left out "
                     f"with the framework (-a)\n")
        if stats["renamed"]:
            fh.write(f"renamed     {len(stats['renamed'])} library files, so that no "
                     f"two are one file on a disk that ignores case and none is where "
                     f"another needs a directory; the `// lib:` line in each names its "
                     f"library\n")
            for want, rel in sorted(stats["renamed"].items()):
                want, rel = want.replace(os.sep, "/"), rel.replace(os.sep, "/")
                fh.write(f"              {visible(want)} -> {visible(rel)}\n")
        fh.write(f"methods     {stats['methods']} in the files of their libraries\n")
        if stats["cut_methods"]:
            fh.write(f"            {stats['cut_methods']} more left out: max_methods is "
                     f"{max_methods} a class\n")
        if nowhere:
            fh.write(f"            {nowhere} more have no code and no known library, and "
                     f"are not listed\n")
        if stats["ranges"]:
            fh.write(f"ranges      {stats['ranges']} more pieces of code, in "
                     f"sources/{ranges}/\n")
        if unknown[0]:
            fh.write(f"            {unknown[0]} more left out, {unknown[1]} bytes: no "
                     f"library is known for them (-a)\n")
        fh.write(f"bodies      {stats['bodies']} printed; the other {stats['no_code']} "
                 f"are marked `no code`\n")
        fh.write(f"code        {stats['bytes_printed']} of {stats['bytes_total']} bytes "
                 f"in the instruction table printed ({stats['percent']}%)\n")
        fh.write(f"strings     {stats['strings']}\n")
        fh.write(f"selectors   {stats['selectors']}\n")
        if signote:
            fh.write(f"signatures  {signote}\n")

        c = stats.get("container")
        if c:
            fh.write(f"\nContainer:  {c['members']} "
                     f"member{'' if c['members'] == 1 else 's'}, "
                     f"{c['bytes'] / 1e6:.1f} MB uncompressed\n")
            # assets/ is only created when something is written into it, so naming it
            # here on a container that carried none sends the reader to a path that does
            # not exist. `jadart export` prints the same summary to the terminal and has
            # always guarded it this way; this is the file catching up.
            if c["assets"]:
                fh.write(f"  assets      {c['assets']} files "
                         f"({c['assets_bytes'] / 1e6:.1f} MB) -> assets/\n")
                if c["renamed"]:
                    fh.write(f"              {len(c['renamed'])} written under another "
                             f"name; assets.txt lists them\n")
                if c["declared_assets"]:
                    fh.write(f"              {c['declared_assets']} declared in "
                             f"AssetManifest\n")
                if c["packages"]:
                    fh.write(f"  packages    {c['packages']} third-party packages named in "
                             f"NOTICES -> assets/dependencies.txt\n")
            if c["notable"]:
                notable = ", ".join(visible(n) for n in c["notable"][:6])   # (#78)
                fh.write(f"  worth a look: {notable}"
                         f"{' ...' if len(c['notable']) > 6 else ''}\n")
            fh.write(f"  the rest    left in the container and attributed to the tool "
                     f"that reads it -> container.txt\n")

        fh.write("\nNot recovered, and why:\n")
        fh.write(f"  anonymous     {stats['classes_anonymous']} classes have no name in the "
                 f"snapshot at all (mixin applications and similar); there is nothing to "
                 f"call them\n")
        fh.write("  field names   AOT tree-shakes the metadata; fields render by byte "
                 "offset\n")
        unread = "unknownArgs" if dart else "..."
        fh.write("  arguments     shown only where the callee's register arity is known; "
                 f"stack-convention calls render as ({unread})\n")
        fh.write("  unmodelled    any instruction the lifter does not model is emitted as "
                 "its arm64 line rather than guessed\n")
    return stats

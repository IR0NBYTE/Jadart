"""The jadart command line: one subcommand per view of a Dart AOT snapshot.

A command line is a command word, then the file, then what to look at in it. `-j` prints
JSON, the shared options are global, and each command has its own `--help`. The older flag
form (`jadart <libapp> --tier0`) still runs: `_translate_legacy` rewrites it into the new
argv and hands it to the same parser, so no command has two implementations.

Exit codes are part of the interface:
  0  the command produced its output
  1  the thing asked for isn't in this binary, or the acceptance gates failed
  2  bad usage, or the file could not be parsed as a snapshot
  3  a bug in jadart, not a problem with the input
  130  interrupted (Ctrl-C)
"""
from __future__ import annotations

import argparse
import errno
import os
import re
import sys

from . import console
from .errors import InputError, JadartError
from .console import bold, comment, dim, error, heading
from .fill import shown_path
from .pattern import READ_AS, expression, having, in_another_case
from .snapshot import parse_libapp, walk_isolate

EXIT_OK = 0
EXIT_MISS = 1        # nothing recovered under that name, or a Tier-A gate failed
EXIT_USAGE = 2       # argparse rejected the command line, or the snapshot won't parse
EXIT_INTERNAL = 3    # a bug in jadart, not a problem with the input

_COMMANDS = ("info", "libraries", "classes", "disasm", "lift", "decompile",
             "selectors", "strings", "constants", "verify", "export", "xrefs",
             "signatures",
             "functions", "ffi", "symbols", "hook", "serve", "diff", "behavior",
             "mcp", "context", "rename", "note", "notes")

#: The commands whose answer can be long, and which `--budget` and `--lines` cut.
_CUTTABLE = ("libraries", "classes", "disasm", "lift", "decompile", "selectors",
             "strings", "constants", "xrefs", "functions", "ffi", "behavior")

#: The bounds of `xrefs --graph`, kept here for the help text; graph.py holds them.
_GRAPH_MAX_DEPTH, _GRAPH_NODES, _GRAPH_EDGES = 6, 200, 5

_EXAMPLES = """\
examples:
  jadart info libapp.so                    header, epoch, target, object counts
  jadart classes libapp.so -f Bench        Tier 0 skeleton, names matching Bench
  jadart disasm libapp.so benchWithdraw    annotated machine code for one symbol
  jadart context libapp.so benchWithdraw   the function, who calls it, what it calls
  jadart decompile libapp.so BenchAccount  class header plus reconstructed bodies
  jadart decompile libapp.so Foo -t 2      same class, control-flow view
  jadart selectors libapp.so               virtual-dispatch selector names
  jadart selectors libapp.so sel_m0xe6c    the functions that call can land on
  jadart functions libapp.so --uses utf-8  the functions that load that text
  jadart ffi libapp.so                     native libraries and the symbols read out
  jadart behavior libapp.so                network, crypto, files... and who calls them
  jadart strings libapp.so -g flutter      the identifier and string pool
  jadart verify libapp.so                  byte-exact acceptance gates
  jadart symbols libapp.so --format r2     radare2 script naming every function (also ida, ghidra)
  jadart hook app.apk Foo.bar > hook.js    Frida script logging one function's calls
  jadart diff old.apk new.apk              what changed between two builds of one app
  jadart serve libapp.so --socket ~/.jadart/s   keep the binary loaded for the
  jadart --server ~/.jadart/s lift libapp.so f    commands that name the socket

Exit code is `0` on success, `1` when nothing in the binary matched what you asked for
or an acceptance gate failed, `2` when the input will not parse or the command line is
wrong, `3` when jadart itself has a bug, which is never your file's fault, and `130`
when interrupted.

`jadart <command> --help` documents one command.
`python3 -m jadart` and `python3 -m jadart.cli` are the same entry point.
"""


def emit(obj, code: int = EXIT_OK) -> int:
    """Write one JSON document to stdout and return `code`.

    A run prints one object, never a stream of them, so a caller can `json.load` the whole
    of stdout. The caller passes the exit code because a document that says `"ok": false`
    must exit with the code the same command gives without `-j`.

    A document that is an object carries the notice of a refused vm snapshot in its
    `notes`, beside whatever the command put there (`_vm_note`)."""
    said = [n for n in (_vm_note(), _notes_note()) if n]
    if said and isinstance(obj, dict):
        obj = {**obj, "notes": [*obj.get("notes", ()), *said]}
    _write_json(obj)
    return code


def _terminal(stream) -> bool:
    """Whether `stream` is a terminal. A closed one, or one that cannot say, is not."""
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False


def _write_json(obj) -> None:
    """Write one JSON document and a newline to stdout.

    A terminal gets two-space indentation. A pipe or a file gets the same value with no
    whitespace between tokens, which is a good deal smaller for a script to read."""
    import json
    if _terminal(sys.stdout):
        json.dump(obj, sys.stdout, indent=2, sort_keys=False, default=str)
    else:
        json.dump(obj, sys.stdout, separators=(",", ":"), sort_keys=False, default=str)
    sys.stdout.write("\n")


def _json_error(exc, code: int) -> int:
    """Print a failure as a JSON document and return `code`."""
    _write_json({"ok": False, "error": str(exc), "type": type(exc).__name__,
                 "exit": code})
    return code


_JSON = [False]          # set once from argv, so _fail need not be passed it
_SOURCE = [None]         # the Source the running command reads, set by _run
_NOTES = [None]          # what its notes file holds (notes.Notes), set by _run
_GIVEN = [None]          # the same checked against it (notes.Given), set by _load
_PROCESS = [False]       # whether main answers for a process of its own, and ends it


def _vm_note() -> str:
    """What a command says about a vm snapshot it could not read, or "".

    The file is still read without it. A name only the vm snapshot states (`==`, `add`,
    `<anonymous closure>`) is then left out, and nothing in a listing shows that, so
    each command says it once: on stderr, and in the `notes` of a `-j` document."""
    from .baseobjects import refusal
    why = refusal(getattr(_SOURCE[0], "data", None))
    return why and ("the vm snapshot is not read, so what only it names is left "
                    f"unnamed: {why}")


def _fail(exc) -> int:
    """Report a snapshot that would not load and return `EXIT_USAGE`: an unknown epoch,
    an unsupported target, or a container that is neither ELF nor Mach-O."""
    if _JSON[0]:
        return _json_error(exc, EXIT_USAGE)
    error(exc)
    return EXIT_USAGE


# ----------------------------------------------------------------- commands

def cmd_info(args) -> int:
    """Header summary for both snapshots in the library."""
    # One read of the container gives both the headers and where the isolate instructions
    # image sits, so a caller can turn any pc_offset jadart prints into an address. A
    # separate read would hold the file twice, and `info` has to stay fast and small.
    from .fill import visible
    from .engine import KNOWN, flutter_release
    from .snapshot import parse_libapp_with_anchor
    from .source import open_source
    try:
        src = open_source(args.libapp)
        snaps, anchor = parse_libapp_with_anchor(src, strict=not args.lenient)
    except JadartError as e:    # UnknownEpoch, truncated/malformed, or not-a-Dart-lib
        return _fail(e)
    last = next(reversed(list(snaps.values())), None)
    epoch = last.epoch if last is not None else None
    flutter = flutter_release(src, epoch)
    from .engine import next_steps, obfuscated
    hidden = obfuscated(src) if epoch is not None else None
    steps = (next_steps(src, flutter, epoch, getattr(last, "arch", None))
             if hidden else [])
    given = _NOTES[0]                   # so that a new session finds what is known

    if getattr(args, "json", False):
        return emit({"ok": True, "file": str(args.libapp),
                     "anchor": anchor,
                     "flutter": {k: flutter[k] for k in (
                         "status", "releases", "dart", "engine", "engine_file",
                         "reason")},
                     "obfuscated": hidden,
                     "next": steps,
                     **({"reader_notes": {"file": given.path, "entries": len(given)}}
                        if given else {}),
                     "address_rule": ("va = anchor.va + pc_offset; file_offset = "
                                      "anchor.file_offset + pc_offset")
                                     if anchor else None,
                     "snapshots": {
            which: {
                "kind": h.kind_name,
                "version_hash": h.version_hash,
                "epoch": h.epoch.name if h.epoch else None,
                "dart": h.epoch.dart if h.epoch else None,
                "target": str(h.arch) if h.arch else None,
                "arch": h.arch.name if h.arch else None,
                "word_size": h.arch.word_size if h.arch else None,
                "compressed_pointers": h.arch.compressed if h.arch else None,
                "features": h.features,
                "base_objects": h.num_base_objects,
                "objects": h.num_objects,
                "clusters": h.num_clusters,
                "instr_table_len": h.instr_table_len,
                "first_cid": h.first_cluster_cid,
            } for which, h in snaps.items()}})

    for which, h in snaps.items():
        print(heading(f"[{which}] snapshot"))
        print(f"  kind            {h.kind_name}")
        print(f"  version_hash    {visible(h.version_hash)}")
        epoch = h.epoch.name if h.epoch else "UNKNOWN (lenient)"
        dart = h.epoch.dart if h.epoch else "?"
        print(f"  epoch           {epoch}  (dart {dart})")
        print(f"  target          {h.arch if h.arch else 'unresolved'}")
        # Both come out of the file, and --lenient prints a hash nothing has vetted (#78).
        print(f"  features        {visible(h.features[:72])}"
              f"{'...' if len(h.features) > 72 else ''}")
        print(f"  base_objects    {h.num_base_objects}")
        print(f"  objects         {h.num_objects}")
        print(f"  clusters        {h.num_clusters}")
        print(f"  instr_table_len {h.instr_table_len}")
        print(f"  first_cid       {h.first_cluster_cid}")
    print(heading("[flutter]"))
    if flutter["status"] == KNOWN:
        dart = f"  (Dart {flutter['dart']})" if flutter["dart"] else ""
        print(f"  release         {' or '.join(flutter['releases'])}{dart}")
        print(f"  engine          {flutter['engine']}")
    else:
        print(f"  release         unknown: {visible(flutter['reason'])}")
    if steps:
        print(heading("[names]"))
        for line in steps:
            print(f"  {line}")
    if given:
        print(heading("[notes]"))
        print(f"  {_count(len(given), 'entry', 'entries')} a reader gave this binary: "
              "`jadart notes` lists them")
    if anchor:
        print(heading("[addresses]"))
        print(f"  anchor          {anchor['symbol']}")
        print(f"  anchor va       0x{anchor['va']:x}  "
              f"(file offset 0x{anchor['file_offset']:x}, {anchor['size']} bytes)")
        if anchor.get("slice"):
            print(f"  slice           {anchor['slice']}")
        print(f"  rule            the address jadart prints is this plus the pc_offset")
    return EXIT_OK


def _read_as(pattern: bool) -> dict:
    """What a `-j` document says of a filter that was read as a regular expression."""
    return {"read_as": READ_AS} if pattern else {}


def _matched(n: int, pattern: bool) -> str:
    """How many rows a filter left, and how it was read where not as the text it is."""
    return f"{n} match the filter" + (
        f", read as a {READ_AS}: nothing has it in it as typed" if pattern else "")


def _instead(cased: int, *others) -> str:
    """What is said of a filter that left nothing: how many rows have it in another case,
    and `others`, (how many, what they are, the option that finds them)."""
    said = [(cased, "in another case", "-i"), *others]
    return "".join(f"; {n} {what} ({option})" for n, what, option in said if n)


def cmd_classes(args) -> int:
    """Tier 0: the recovered class and member skeleton."""
    from .budget import shell_word
    from .program import build_program, recover_program, emit_tier0
    note = None
    try:
        if getattr(args, "sigs", None):
            # with the identifiers a reference names, as every other listing has them
            from .signatures import identifier_note
            _image, fr, hdr = _load(args)
            prog = build_program(fr, hdr)
            note = identifier_note(fr)
            from .identifiers import spellings
            asked = spellings(fr, args.filter) if args.filter else []
            if len(asked) > 1:
                # A recovered name typed unmarked, or as the binary has it, reads as
                # the printed one. A filter is a part of a name, so the first spelling
                # that is a whole name of a class decides; else it stays as typed.
                whole = {k.name for k in prog.user_classes()}
                from .disasm import bare_name
                whole |= {bare_name(n) for n in whole}
                args.filter = next((s for s in asked if s in whole), args.filter)
        elif _NOTES[0] is not None:             # they are checked against the binary
            prog = build_program(*_load(args)[1:])
        else:
            prog = recover_program(args.libapp)
    except JadartError as e:
        return _fail(e)
    given = _GIVEN[0]

    if args.library:
        # A copy with fewer classes, not the program with some removed: a session hands
        # the same program to the next command (#352).
        from dataclasses import replace
        prog = replace(prog, classes=[k for k in prog.classes
                                      if args.library in k.library])
    ucs = prog.user_classes()
    nmembers = sum(len(k.members) for k in ucs)
    fold = args.ignore_case

    def names(k) -> list:
        """What -f looks in: the name of a class and those of its members. The document
        of `-j` is asked for classes by their own name."""
        if getattr(args, "json", False):
            return [k.name or ""]
        return [k.name, *(m.name for m in k.members), *(
            given.record_of(m.ref).get("given", "") for m in k.members if given)]
    shown, pattern = (having(ucs, args.filter, names, fold) if args.filter
                      else (ucs, False))
    if getattr(args, "json", False):
        return emit({"ok": True, "epoch": prog.epoch_name, "dart": prog.dart,
                     "count": len(shown), **_read_as(pattern),
                     **({"notes": [note.lstrip("; ")]} if note else {}),
                     "classes": [{"name": k.name, "superclass": k.super_name,
                                  "library": k.library,
                                  **(given.class_record(k.ref) if given else {}),
                                  "members": [
                                      {"name": m.name, "kind": m.kind, **(
                                          given.record_of(m.ref) if given else {})}
                                      for m in k.members]} for k in shown]})
    print(comment(f"// jadart Tier 0 skeleton  "
                  f"(epoch {prog.epoch_name}, dart {prog.dart})"))
    if note:
        print(comment("// " + note.lstrip("; ")))
    print(comment(f"// {len(ucs)} named classes, {nmembers} members, "
                  f"{len(prog.strings)} strings recovered"))
    if args.filter and (pattern or not shown):
        # An empty list reads as "the app has none": say where there may be one.
        said = "" if shown else _instead(
            0 if fold else in_another_case(ucs, args.filter, names),
            (sum(args.filter in k.library for k in ucs),
             "in a library with it in its url", f"-l {shell_word(args.filter)}"))
        print(comment("// " + _matched(len(shown), pattern) + said))
    print()
    if args.filter:
        from dataclasses import replace
        prog = replace(prog, classes=shown)
    print(emit_tier0(prog, libraries=getattr(args, "verbose", False), given=given))
    return EXIT_OK


#: The help text of `--dart`, for `export` and for `lift`.
_DART_HELP = ("spell tier 3 so that it parses as Dart: f(unknownArgs) for f(...), "
              "_x$123 for _x@123, ult(a, b) for a u< b, goto(#L) for goto L. The text "
              "means the same and is not a program")


def cmd_export(args) -> int:
    """Decompile the whole binary to a source tree, one file per library."""
    from .export import export
    if getattr(args, "dart", False) and args.tier != 3:
        return _fail(JadartError("--dart spells tier 3; leave out -t, or give -t 3"))
    # main() has already turned an apk/ipa/directory into a snapshot path.
    seen = [0]
    # Progress goes to stdout, so in JSON mode it would land inside the document. The bare
    # newlines below are conditional for the same reason.
    as_json = getattr(args, "json", False)
    quiet = args.quiet or as_json

    def progress(done, total, url):
        if done == total or done - seen[0] >= 25:
            seen[0] = done
            print(f"\r  {done}/{total} files", end="", flush=True)

    try:
        stats = export(args.libapp, args.out, tier=args.tier, app_only=args.app,
                       progress=None if quiet else progress,
                       label=getattr(args, "container", None) or str(args.libapp),
                       container=getattr(args, "container", None),
                       sigs=getattr(args, "sigs", None), jobs=args.jobs,
                       dart=getattr(args, "dart", False),
                       replace=getattr(args, "replace", False), index=args.index,
                       sigs_any_release=getattr(args, "sigs_any_release", False),
                       notes=_NOTES[0])
    except JadartError as e:
        if not quiet:
            print()
        return _fail(e)
    except KeyboardInterrupt:
        if not quiet:
            print()                     # end the progress line before the last word
        raise
    if as_json:
        return emit({"ok": True, "out": args.out, "tier": args.tier, **stats})
    if not quiet:
        print()
    # The directory as the report shows it: it is the user's own name for it, and a
    # name can hold a newline or an escape code.
    from .fill import visible
    out = visible(str(args.out), backslash=False)
    print(comment(f"// wrote {stats['libraries']} libraries, {stats['classes']} classes, "
                  f"{stats['methods']} methods to {out}/"))
    print(f"  {out}/sources/     decompiled tree, one file per library")
    pad = " " * (len(out) + 16)           # under the description above
    if stats["ranges"]:
        print(f"{pad}{stats['ranges']} more pieces of code no library lists, by address")
    print(f"{pad}{stats['percent']}% of the bytes of code printed")
    if stats["renamed"]:
        print(f"{pad}{len(stats['renamed'])} renamed so that each has a file of its own; "
              f"summary.txt lists them")
    c = stats.get("container")
    if c and c["assets"]:
        extra = f", {c['packages']} packages named" if c["packages"] else ""
        print(f"  {out}/assets/      {c['assets']} files, "
              f"{c['assets_bytes'] / 1e6:.1f} MB{extra}")
        if c["renamed"]:
            pad = " " * (len(out) + 16)       # under the descriptions above
            print(f"{pad}{len(c['renamed'])} written under another name; assets.txt "
                  f"lists them")
        if c["notable"]:
            print(f"  {out}/assets.txt   what each asset is; "
                  + bold(f"{len(c['notable'])} worth opening first"))
        else:
            print(f"  {out}/assets.txt   what each asset is")
    if c and c["members"]:
        print(f"  {out}/container.txt  the other {c['members'] - c['assets']} members, "
              f"and what reads them")
    print(f"  {out}/strings.txt  {stats['strings']} strings")
    print(f"  {out}/pool.txt     resolved ObjectPool entries")
    if stats["selectors"]:
        print(f"  {out}/selectors.txt  {stats['selectors']} dispatch selectors")
    if args.index:
        print(f"  {out}/index.txt    {stats['indexed']} functions, one a line: where "
              f"each is, who calls it, its strings")
    if _NOTES[0] is not None:
        print(f"  {out}/reader_notes.txt  the {len(_NOTES[0])} entries a reader gave")
    print(f"  {out}/summary.txt  what was recovered, and what was not")
    return EXIT_OK


def _packages(rows, main: str) -> list:
    """The libraries `rows` ((url, classes)) by package, the app's own first and then the
    ones with the most classes. A library outside a package stands for itself. `main` is
    the library that declares the app's `main` (Program.app_library)."""
    def package(url):
        head, slash, _path = url.partition("/")
        return head + slash if slash and url.startswith("package:") else url
    out: dict = {}
    for url, ks in rows:
        p = out.setdefault(package(url), {"package": package(url), "libraries": 0,
                                          "classes": 0, "app": False})
        p["libraries"] += 1
        p["classes"] += len(ks)
    if package(main) in out:
        out[package(main)]["app"] = True
    return sorted(out.values(),
                  key=lambda p: (not p["app"], -p["classes"], p["package"]))


def cmd_libraries(args) -> int:
    """Which libraries the snapshot was built from, and how many classes each declares.

    This is how to find the application's own code. Every class records the library it
    was declared in, so an app's classes sit under its own package
    (`package:myapp/main.dart`) among the framework's. It is read from the snapshot and
    needs no reference binary."""
    from .program import recover_program
    try:
        prog = recover_program(args.libapp)
    except JadartError as e:
        return _fail(e)
    libs = prog.libraries()
    rows = sorted(libs.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    pattern = False
    if args.app:
        from .export import is_framework
        rows = [(u, k) for u, k in rows if not is_framework(u)]
    if args.grep:
        # a url is printed escaped (#74), so a pattern matches as typed or escaped alike
        from .fill import visible
        rows, pattern = having(rows, args.grep, lambda row: (row[0], visible(row[0])),
                               args.ignore_case)
    packages = _packages(rows, prog.app_library()) if args.packages else None
    if getattr(args, "json", False):
        if packages is not None:
            return emit({"ok": True, "epoch": prog.epoch_name, "dart": prog.dart,
                         "count": len(packages), **_read_as(pattern),
                         "packages": packages},
                        EXIT_OK if rows else EXIT_MISS)
        return emit({"ok": True, "epoch": prog.epoch_name, "dart": prog.dart,
                     **_read_as(pattern),
                     "libraries": [{"url": u, "classes": len(ks),
                                    "names": sorted(k.name for k in ks if k.name)}
                                   for u, ks in rows]}, EXIT_OK if rows else EXIT_MISS)
    if not rows:
        cased = 0 if args.ignore_case or not args.grep else in_another_case(
            libs, args.grep, lambda url: (url,))
        print("jadart: no libraries matched" + _instead(cased), file=sys.stderr)
        return EXIT_MISS
    if pattern:
        print(comment(f"// {args.grep!r} read as a {READ_AS}: no url has it in it as "
                      "typed"))
    if packages is not None:
        own = [p["package"] for p in packages if p["app"]]
        print(comment(f"// {len(rows)} libraries in {len(packages)} packages  "
                      f"(epoch {prog.epoch_name}, dart {prog.dart})"))
        print(comment(f"// {own[0]} declares main, so it is the app's own\n" if own else
                      "// no package of these declares main, so none is known as the "
                      "app's own\n"))
        print(heading(f"{'classes':>7} {'libraries':>9}  package"))
        for p in packages:
            print(f"{p['classes']:>7} {p['libraries']:>9}  {p['package']}")
        return EXIT_OK
    print(comment(f"// {len(rows)} libraries  (epoch {prog.epoch_name}, dart {prog.dart})\n"))
    for url, ks in rows:
        print(f"{len(ks):5d}  {url}")
    return EXIT_OK


#: How many functions one name may print before `lift` and `disasm` list them instead.
#: A method and its tear-off, or the overrides of a small hierarchy, fit; `build` in a
#: Flutter app is hundreds.
MANY_MATCHES = 8


def _whose(image, fr, ranges) -> list:
    """(pc_offset, Class.name, library url) of each of `ranges`, by address: what tells
    functions of one name apart."""
    from .behavior import qualified
    from .callgraph import range_classes, owner_class
    from .disasm import shared_bodies
    classes = range_classes(image, fr)
    lib_of = {}
    for ref, _nr, ow, _kt in fr.functions:
        cr = image.code_ranges.get(ref)
        if cr is not None:
            lib_of[cr.pc_offset] = fr.library_urls.get(
                fr.class_library.get(owner_class(fr, ow)), "")
    for pc in shared_bodies(image, fr):
        # Functions of several libraries may run it, and it is no one's (shared_note).
        lib_of.pop(pc, None)
    return sorted(((cr.pc_offset, qualified(classes.get(cr.pc_offset, ""), nm),
                    lib_of.get(cr.pc_offset, "")) for nm, cr in ranges))


def _whose_lines(image, fr, ranges) -> dict:
    """For a name that printed several functions, the comment line that goes under the
    heading of each, by pc_offset: its class and library. Empty for one function,
    whose heading the person asked for by a name that already picks it."""
    if len(ranges) < 2:
        return {}
    from .fill import visible
    return {pc: comment(f"//   {q}  {visible(lib)}".rstrip())
            for pc, q, lib in _whose(image, fr, ranges)}


def _many_matches(args, image, fr, ranges, most=MANY_MATCHES, budget=0):
    """The exit code for a name that matches more than `most` functions, after listing
    them, or None where the command should print them: there are few, or `--all` was
    given. With a `budget` a `-j` document has as many as that many characters hold, and
    `more` counts the rest.

    The list goes where a miss goes, stderr or the `-j` document, and the exit code is
    the one of a miss, as `hook` answers a name that picks no single function."""
    if len(ranges) <= most or getattr(args, "all", False):
        return None
    from .disasm import addr_label, va_of
    from .fill import visible
    rows = _whose(image, fr, ranges)
    why = (f"{args.symbol!r} names {len(rows)} functions: give Class.name or an "
           f"address" + (", or --all for every one" if hasattr(args, "all") else ""))
    if getattr(args, "json", False):
        doc = {"ok": False, "symbol": args.symbol, "count": len(rows),
               "functions": [], "error": why,
               "matches": [{"va": va_of(image, pc), "pc_offset": pc, "name": q,
                            **_gave(pc), "library": lib} for pc, q, lib in rows]}
        if budget:
            from .budget import head_of_list
            head_of_list(doc, "matches", budget)
        return emit(doc, EXIT_MISS)
    shown = rows[:40]
    lines = [f"  {addr_label(image, pc):<10}  {_called(pc, q)}  {visible(lib)}"
             for pc, q, lib in shown]
    if len(rows) > len(shown):
        lines.append(f"  ... {len(rows) - len(shown)} more; "
                     f"{'-j' if most == MANY_MATCHES else 'lift -j'} lists them all")
    error("\n".join([why + ":"] + lines))
    return EXIT_MISS


def _shared_by(image, fr, cr) -> dict:
    """`{"shared_by": [...]}` for a `-j` record of a body several functions run, with
    the `Class.name` of each, and {} for any other (disasm.shared_bodies)."""
    from .disasm import shared_names
    names = shared_names(image, fr, cr.pc_offset)
    return {"shared_by": names} if names else {}


def _no_such_address(image, text: str) -> str:
    """What to add to "no function named" when `text` is hex digits without `0x`: it
    was tried as an address, and no code is there."""
    from .disasm import bare_hex
    n = bare_hex(text)
    if n is None or image.anchor_va is None:
        return _given_to(text)
    lo = image.anchor_va
    return (f"; as an address, 0x{n:x} is not in the code, which runs from 0x{lo:x} to "
            f"0x{lo + len(image.text):x}")


def _say_how_read(image, text: str, ranges) -> None:
    """A line on stderr where a number without `0x` was read in a way its writer may
    not expect: as hex since no function has that name, or as decimal where the same
    digits in hex are where a function starts."""
    from .disasm import bare_hex, va_of, _parse_addr
    t = text.strip()
    if _GIVEN[0] is not None and _GIVEN[0].ranges(t) == ranges:
        return                          # a name a reader gave, `facade`, not a number
    if bare_hex(t) is not None and len(ranges) == 1 and ranges[0][0] != t:
        error(f"no function is named {t!r}: read as the number 0x{bare_hex(t):x}")
    elif t.isdigit() and len(ranges) == 1 and image.anchor_va is not None:
        as_hex = _parse_addr("0x" + t, image)
        cr = ranges[0][1]
        if as_hex != cr.pc_offset and any(c.pc_offset == as_hex
                                          for c in image.all_ranges):
            error(f"{t} is read as a decimal number and is inside the function at "
                  f"0x{va_of(image, cr.pc_offset):x}; write 0x{t} for the function "
                  f"that starts at that address")


def cmd_lift(args) -> int:
    """Tier 3 for a single function, including top-level ones that belong to no class."""
    from .disasm import (load_instructions, disassemble_range, annotate,
                         build_pool_map, addr_label, va_of, monomorphic_entry)
    from .branches import row_kinds
    from .disasm import rebaser, every_insn, body_reads, shared_note
    from .signatures import names_with_signatures
    from .expr import lift_function, make_arity_resolver, make_return_resolver
    from .dispatch import recover_selectors
    from .fields import lift_tables
    from .vmstubs import thread_jumps
    from .disasm import require_tier
    try:
        image, fr, hdr = _load(args)
        require_tier(image, 3)
    except JadartError as e:
        return _fail(e)
    ranges = _ranges(image, fr, args.symbol)
    if not ranges:
        if getattr(args, "json", False):
            return emit({"ok": False, "symbol": args.symbol, "count": 0,
                         "functions": [], "error": "no function of that name recovered"},
                        EXIT_MISS)
        error(f"no function named {args.symbol!r} recovered"
              + _no_such_address(image, args.symbol))
        return EXIT_MISS
    _say_how_read(image, args.symbol, ranges)
    many = _many_matches(args, image, fr, ranges)
    if many is not None:
        return many
    whose = _whose_lines(image, fr, ranges)
    try:
        pc_to_name, signote = names_with_signatures(image, fr, getattr(args, "sigs", None))
    except JadartError as e:
        return _fail(e)
    if signote and not getattr(args, "json", False):
        print(comment(f"// {signote}"))
    pool_map = build_pool_map(fr, getattr(image, "arch", None), image)
    from .program import entry_names
    arity = make_arity_resolver(image)
    entry = entry_names(image, fr, hdr, arity)
    returns = make_return_resolver(image, fr)
    selectors = recover_selectors(image, fr, hdr)
    layout, allocs, casts = lift_tables(image, fr, True)
    thread = thread_jumps(image)
    given = _GIVEN[0]
    out = []
    starts, at = None, 1 + bool(signote)        # the next line's number in the text
    for nm, cr in ranges:
        # The one function asked for, so all of it (disasm.every_insn).
        dis = disassemble_range(image, cr, every_insn(cr))
        if not dis:
            continue
        show = rebaser(image, fr)
        if given is not None:
            show = given.printer(show, pc_to_name)
        body = lift_function(annotate(dis, pc_to_name, pool_map,
                                      kinds=row_kinds(image, dis)), pool_map,
                             receiver=entry.names(cr),
                             arity=arity, selectors=selectors,
                             arch=getattr(image, "arch", None),
                             fields=layout.for_function(cr.owner_ref),
                             allocs=allocs, casts=casts,
                             show=show, cut_end=None,
                             returns=returns, mono=monomorphic_entry(image, cr),
                             stack=entry.stack(cr), thread=thread)
        # The names the body reads its arguments by, so that every `a1` in it is declared.
        params = entry.params(cr, body)
        shown, said, own = body, (), nm
        if given is not None:           # over the finished text (notes.py)
            shown = given.lines(body, given.receiver(layout, cr.owner_ref))
            nm, said = given.head(cr.pc_offset, nm), given.under(cr.pc_offset, nm)
        text = None
        if getattr(args, "dart", False):
            # As `export --dart` prints it: the function under its header, respelled.
            from .dartspell import PREAMBLE, parameters, spell
            text = spell([f"{nm}({params}) {{  // {addr_label(image, cr.pc_offset)}, "
                          f"{cr.size} bytes", *shown, "}"])
        shared = shared_note(image, fr, cr.pc_offset)
        under = [comment(f"// {shared}")] if shared else []
        noted = [comment(ln) for ln in said]
        if text:
            head = [*(() if out else (*PREAMBLE, "")), *under, *noted, text[0]]
            rows, tail = text[1:-1], [text[-1], ""]
        else:
            head = [comment(f"// {nm}({params})  {addr_label(image, cr.pc_offset)}  "
                            f"({cr.size} bytes)")]
            if under or cr.pc_offset in whose:
                head += under or [whose[cr.pc_offset]]
            head += noted
            rows, tail = shown, [""]
        if getattr(args, "json", False):
            if starts is None:
                starts = frozenset(c.pc_offset for c in image.all_ranges)
            out.append({"name": own, "pc_offset": cr.pc_offset,
                        "va": va_of(image, cr.pc_offset), "size": cr.size,
                        **_gave(cr.pc_offset, whole=True),
                        **_shared_by(image, fr, cr),
                        "instructions": len(dis),
                        "params": parameters(params) if text else params,
                        # The number its first line has in the text, for a part of it.
                        **({"line": at + len(head)} if _is_cut(args) else {}),
                        "body": [ln.strip() for ln in rows],
                        **({"dart": True} if text else {}),
                        **(given.reads if given else dict)(
                            body_reads(body, image, starts))})
            at += len(head) + len(rows) + len(tail)
            continue
        out.append(nm)
        print("\n".join([*head, *rows, *tail]))
    if getattr(args, "json", False):
        return emit({"ok": bool(out), "symbol": args.symbol, "count": len(out),
                     "functions": out}, EXIT_OK if out else EXIT_MISS)
    return EXIT_OK


def cmd_context(args) -> int:
    """One function with what a reader needs beside its body, inside a budget: who calls
    it, what it calls, its closures and fields (context.py)."""
    from .budget import shell_word
    from .context import answer, document, gather, meant
    from .disasm import require_tier
    try:
        image, fr, hdr = _load(args)
        require_tier(image, 3)
        ranges = _ranges(image, fr, args.symbol)
        if not ranges:
            why = f"no function named {args.symbol!r} recovered" + _no_such_address(
                image, args.symbol)
            if getattr(args, "json", False):
                return emit({"ok": False, "symbol": args.symbol, "error": why}, EXIT_MISS)
            error(why)
            return EXIT_MISS
        _say_how_read(image, args.symbol, ranges)
        ranges = meant(image, fr, ranges)
        many = _many_matches(args, image, fr, ranges, most=1, budget=args.budget)
        if many is not None:
            return many
        name, cr = ranges[0]
        parts = gather(image, fr, hdr, cr, name, getattr(args, "sigs", None), _GIVEN[0])
    except JadartError as e:
        return _fail(e)
    # The commands in the answer count lines, a reader's among them, so what the command
    # line says of those is part of each.
    file, short = shell_word(getattr(args.libapp, "origin", args.libapp)), "FILE"
    if getattr(args, "no_notes", False):
        file, short = file + " --no-notes", "FILE --no-notes"
    elif getattr(args, "notes", None):
        file, short = f"{file} --notes {shell_word(args.notes)}", "FILE --notes NOTES"
    if getattr(args, "json", False):
        return emit(document(parts, args.budget, file, short=short))
    print("\n".join(comment(ln) if ln.startswith("//") else ln
                    for ln in answer(parts, args.budget, file, short=short)["lines"]))
    return EXIT_OK


def cmd_disasm(args) -> int:
    """Tier 1: annotated machine code for every code range under one name."""
    from .branches import row_kinds
    from .disasm import (load_instructions, disassemble_range,
                         annotate, build_pool_map, addr_label, rebase_operand, va_of,
                         target_va, every_insn, shared_note)
    from .signatures import names_with_signatures
    try:
        image, fr, _hdr = _load(args)
    except JadartError as e:
        return _fail(e)

    as_json = getattr(args, "json", False)
    graph = getattr(args, "graph", False) or getattr(args, "dot", False)
    if as_json and getattr(args, "dot", False):
        return _xrefs_usage(args, "--dot and -j are two spellings of one graph: "
                                  "pass one of them")
    ranges = _ranges(image, fr, args.symbol)
    if not ranges:
        if as_json:
            return emit({"ok": False, "symbol": args.symbol, "count": 0, "functions": [],
                         "error": "no function of that name recovered"}, EXIT_MISS)
        error(f"no function named {args.symbol!r} recovered"
              + _no_such_address(image, args.symbol))
        return EXIT_MISS
    _say_how_read(image, args.symbol, ranges)
    many = _many_matches(args, image, fr, ranges)
    if many is not None:
        return many
    whose = _whose_lines(image, fr, ranges)
    try:
        pc_to_name, signote = names_with_signatures(image, fr, getattr(args, "sigs", None))
    except JadartError as e:
        return _fail(e)
    if signote and not as_json and not getattr(args, "dot", False):
        print(comment(f"// {signote}"))
    pool_map = build_pool_map(fr, getattr(image, "arch", None), image)
    if graph:
        return _disasm_graph(args, image, ranges, pc_to_name, pool_map)
    given = _GIVEN[0]
    if given is not None and not as_json:
        pc_to_name = given.listed(pc_to_name)       # here a name is only printed
    printed, out = 0, []
    for nm, cr in ranges:
        dis = disassemble_range(image, cr, every_insn(cr))
        if not dis:
            continue
        ann = annotate(dis, pc_to_name, pool_map, kinds=row_kinds(image, dis))
        printed += 1
        if as_json:
            out.append({"name": nm, "pc_offset": cr.pc_offset,
                        "va": va_of(image, cr.pc_offset), "size": cr.size,
                        **_gave(cr.pc_offset, whole=True),
                        **_shared_by(image, fr, cr),
                        # `addr` is the pc_offset every other field is keyed on, and `va`
                        # is the same instruction's virtual address. `operands` is what
                        # capstone rendered, unchanged, for consumers that parse it. Where
                        # that operand is a code address, `target_va` carries it as a
                        # virtual address, which is what the text listing shows.
                        "instructions": [{"addr": a, "va": va_of(image, a), "mnemonic": mn,
                                          "operands": op,
                                          "target_va": target_va(image, a, op),
                                          "note": note.strip().lstrip("; ").strip()}
                                         for a, mn, op, note in ann]})
            continue
        print(dim("// ") + bold(nm if given is None else given.head(cr.pc_offset, nm))
              + dim(f"  @ {addr_label(image, cr.pc_offset)}  ({cr.size} bytes)"))
        shared = shared_note(image, fr, cr.pc_offset)
        if shared:
            print(comment(f"// {shared}"))
        elif cr.pc_offset in whose:
            print(whose[cr.pc_offset])
        beside = {}
        if given is not None:
            for ln in given.under(cr.pc_offset, nm, lines=False):
                print(comment(ln))
            beside = given.beside(cr.pc_offset)
        for addr, mn, op, note in ann:
            for ln in beside.get(addr, ()):
                print("  " + comment(ln))
            print("  " + dim(addr_label(image, addr))
                  + f"  {mn:<7} {rebase_operand(image, addr, op)}" + dim(note))
        print()
    if as_json:
        return emit({"ok": bool(out), "symbol": args.symbol, "count": len(out),
                     "functions": out}, EXIT_OK if out else EXIT_MISS)
    if not printed:
        error(f"{args.symbol} has no resolvable code range")
        return EXIT_MISS
    return EXIT_OK


def _disasm_graph(args, image, ranges, pc_to_name, pool_map) -> int:
    """`disasm --graph`: each range's blocks and edges, from the CFG the lifter builds
    (graph.block_graph), as an edge list, `-j` or DOT."""
    from .branches import row_kinds
    from .disasm import (disassemble_range, annotate, addr_label, va_of,
                         monomorphic_entry, every_insn)
    from .expr import TooDeep
    from .graph import block_graph, block_graph_dot, dot_quote
    from .disasm import require_tier
    as_json, as_dot = getattr(args, "json", False), getattr(args, "dot", False)
    try:
        require_tier(image, 2)                  # blocks are tier 2 (#448)
    except JadartError as e:
        return _fail(e)
    out = []
    for nm, cr in ranges:
        dis = disassemble_range(image, cr, every_insn(cr))
        if not dis:
            continue
        ann = annotate(dis, pc_to_name, pool_map, kinds=row_kinds(image, dis))
        try:
            g, err = block_graph(image, cr, dis, ann, monomorphic_entry(image, cr)), None
        except TooDeep as e:
            g, err = None, str(e)
        out.append((nm, cr, g, err))
    if as_json:
        fns = []
        for nm, cr, g, err in out:
            doc = {"name": nm, "pc_offset": cr.pc_offset,
                   "va": va_of(image, cr.pc_offset), "size": cr.size,
                   **_gave(cr.pc_offset)}
            if g is None:
                doc.update(blocks=None, edges=None,
                           error=err or "no instructions make a block")
            else:
                doc.update(entry=va_of(image, g["entry"]),
                           blocks=[{"start": va_of(image, b["start"]),
                                    "end": va_of(image, b["end"]),
                                    "instructions": b["instructions"]}
                                   for b in g["blocks"]],
                           edges=[{"from": va_of(image, e["from"]),
                                   "to": va_of(image, e["to"]), "kind": e["kind"]}
                                  for e in g["edges"]])
            fns.append(doc)
        return emit({"ok": bool(fns), "symbol": args.symbol, "count": len(fns),
                     "functions": fns}, EXIT_OK if fns else EXIT_MISS)
    if not out:
        error(f"{args.symbol} has no resolvable code range")
        return EXIT_MISS
    for nm, cr, g, err in out:
        nm = _called(cr.pc_offset, nm)
        if g is None:
            why = err or "no instructions make a block"
            if as_dot:
                print(f"// {addr_label(image, cr.pc_offset)}: {why}")
            else:
                print(comment(f"// {nm}  @ {addr_label(image, cr.pc_offset)}: {why}"))
            continue
        if as_dot:
            print("\n".join(block_graph_dot(g, image, nm)))
            continue
        print(dim("// ") + bold(nm) + dim(f"  @ {addr_label(image, cr.pc_offset)}  "
                                          f"{len(g['blocks'])} blocks, "
                                          f"{len(g['edges'])} edges"))
        succ = {}
        for e in g["edges"]:
            succ.setdefault(e["from"], []).append(e)
        for b in g["blocks"]:
            tail = "  ".join(f"{e['kind']} {addr_label(image, e['to'])}"
                             for e in succ.get(b["start"], ()))
            print(f"  {addr_label(image, b['start'])}..{addr_label(image, b['end'])}"
                  f"  {b['instructions']:>4}" + (f"  -> {tail}" if tail else ""))
        print()
    return EXIT_OK


def _xrefs_graph(args) -> int:
    """`xrefs FILE function NAME --graph`: the call graph around NAME, or with --whole
    every function's, as an edge list, `-j` or DOT (graph.call_graph)."""
    from .disasm import load_instructions, addr_label, va_of
    from .graph import call_graph, call_graph_dot, MAX_DEPTH, NODE_LIMIT
    as_json, as_dot = getattr(args, "json", False), getattr(args, "dot", False)
    whole = getattr(args, "whole", False)
    depth, direction, limit = args.depth, args.direction, args.limit
    if as_json and as_dot:
        return _xrefs_usage(args, "--dot and -j are two spellings of one graph: "
                                  "pass one of them")
    if not (args.graph or as_dot or whole):
        return _xrefs_usage(args, "--depth, --direction and -n shape a graph: "
                                  "add --graph")
    if args.kind_or_pattern != "function":
        return _xrefs_usage(args, "--graph draws calls: "
                                  "`xrefs FILE function NAME --graph`")
    if args.exact or args.class_name:
        return _xrefs_usage(args, "--exact and --class do not apply to --graph")
    if whole:
        if args.pattern is not None:
            return _xrefs_usage(args, "--whole draws every function: leave out NAME")
        if depth is not None or direction is not None or limit is not None:
            return _xrefs_usage(args, "--whole has no depth, direction or bound")
    elif args.pattern is None:
        return _xrefs_usage(args, "--graph needs a function NAME, or --whole")
    depth = 1 if depth is None else depth
    if not 1 <= depth <= MAX_DEPTH:
        return _xrefs_usage(args, f"--depth is 1 to {MAX_DEPTH}")
    direction = direction or "both"
    limit = NODE_LIMIT if limit is None else limit
    if limit < 0:
        return _xrefs_usage(args, "-n is 0 or more")
    try:
        image, fr, _hdr = _load(args)
    except JadartError as e:
        return _fail(e)
    roots = []
    if not whole:
        try:
            roots = sorted({cr.pc_offset for _nm, cr in
                            _ranges(image, fr, args.pattern)})
        except JadartError:
            roots = []
        if not roots:
            return _xrefs_miss(args, args.pattern, "function",
                               f"nothing matching {args.pattern!r}: "
                               "no function goes by that name or address")
    try:
        g = call_graph(image, fr, roots, depth, direction, whole, limit,
                       getattr(args, "sigs", None))
    except JadartError as e:
        return _fail(e)
    virt, both = (sum(e["kind"] == k for e in g["edges"]) for k in ("virtual", "shared"))
    for n in g["nodes"]:
        n["label"] = _called(n["pc_offset"], n["label"])
    if as_json:
        return emit({"ok": True, "pattern": args.pattern, "kind": "function",
                     "graph": "whole" if whole else "around",
                     "depth": None if whole else depth,
                     "direction": None if whole else direction,
                     "roots": [va_of(image, r) for r in roots],
                     "node_count": len(g["nodes"]), "edge_count": len(g["edges"]),
                     "virtual_edges": virt, "shared_edges": both, "cut": g["cut"],
                     "notes": g["notes"],
                     "nodes": [{"va": n["va"], "pc_offset": n["pc_offset"],
                                "name": n["name"], "class": n["class"],
                                **_gave(n["pc_offset"]),
                                "depth": n["depth"]} for n in g["nodes"]],
                     "edges": [{"from": va_of(image, e["from"]),
                                "to": va_of(image, e["to"]), "kind": e["kind"]}
                               for e in g["edges"]]})
    title = "callgraph" if whole else args.pattern
    if as_dot:
        lines = call_graph_dot(g, image, title)
        # Notes are jadart's own words and addresses, never a name from the binary, so
        # they are safe in a DOT comment.
        print("\n".join([lines[0], *(f"  // {n}" for n in g["notes"]), *lines[1:]]))
        return EXIT_OK
    label = {n["pc_offset"]: n["label"] for n in g["nodes"]}
    what = ("the whole call graph" if whole else
            f"call graph around {args.pattern}  depth {depth}, "
            + ("both directions" if direction == "both" else direction))
    print(comment(f"// {what}: {len(g['nodes'])} functions, {len(g['edges'])} calls"))
    if virt:
        print(comment(f"// {virt} virtual: a call through the dispatch table that may "
                      "land on the target"))
    if both:
        print(comment(f"// {both} shared: one at an offset where functions of other "
                      "names can be too, so it may be a call of those"))
    for n in g["notes"]:
        print(comment(f"// {n}"))
    for e in g["edges"]:
        print(f"{addr_label(image, e['from']):<10} -> {addr_label(image, e['to']):<10} "
              f"{e['kind']:<8} {label.get(e['from'], '')} -> {label.get(e['to'], '')}")
    return EXIT_OK


def cmd_decompile(args) -> int:
    """One class: its Tier 0 header with each method body at the chosen tier. Or a
    source file, by its url or the end of its path: each class it declares."""
    from .program import SeveralClasses, decompile_class, decompile_library, \
        libraries_named
    how = {"structured": args.tier >= 2, "tier": args.tier,
           "sigs": getattr(args, "sigs", None),
           "sigs_any_release": getattr(args, "sigs_any_release", False),
           "notes": _NOTES[0]}
    try:
        out = decompile_class(args.libapp, args.klass, library=args.library, **how)
        if out is None and not args.library:
            urls = libraries_named(args.libapp, args.klass)
            if len(urls) > 1:
                why = f"{args.klass!r} ends the path of {len(urls)} source files: " \
                      + ", ".join(urls)
                if getattr(args, "json", False):
                    return emit({"ok": False, "class": args.klass, "tier": args.tier,
                                 "lines": [], "error": why, "matches": urls}, EXIT_MISS)
                error(why)
                return EXIT_MISS
            if urls:
                out = decompile_library(args.libapp, urls[0], **how)
    except JadartError as e:
        return _fail(e)
    except SeveralClasses as e:
        why = (f"{args.klass!r} names {len(e.names)} classes: give one with its key, "
               + ", ".join(e.names))
        more = {}
        if e.same:
            from .identifiers import MARK
            what = "recovered name" if MARK in e.names[0].split(" in ")[0] else "name"
            why = (f"{args.klass!r} is the {what} of {len(e.names)} classes, "
                   f"and none is chosen: " + ", ".join(e.names)
                   + ". -l/--library with a part of its library picks one")
            more = {"libraries": e.libraries}
        if getattr(args, "json", False):
            return emit({"ok": False, "class": args.klass, "tier": args.tier,
                         "lines": [], "error": why, "matches": e.names, **more},
                        EXIT_MISS)
        error(why)
        return EXIT_MISS

    where = f" in a library matching {args.library!r}" if args.library else ""
    if getattr(args, "json", False):
        # The body is a source listing, so it is sent as lines and `jq '.lines[]'` works.
        return emit({"ok": out is not None, "class": args.klass, "tier": args.tier,
                     "lines": out.splitlines() if out else [],
                     "cut": _cut_bodies(out or ""),
                     **({} if out is not None
                        else {"error": "no class of that name recovered" + where})},
                    EXIT_OK if out is not None else EXIT_MISS)
    if out is None:
        error(f"no class named {args.klass!r} recovered" + where
              + (", and no source file" if args.klass.endswith(".dart") else "")
              + _given_to(args.klass))
        return EXIT_MISS
    print(out)
    cut = _cut_bodies(out)
    if cut:
        print(comment(f"// {len(cut)} bod{'y is' if len(cut) == 1 else 'ies are'} cut "
                      f"at 4,000 instructions and marked TRUNCATED; `jadart lift "
                      f"{shown_path(args.libapp)} {cut[0]}` prints one whole"),
              file=sys.stderr)
    return EXIT_OK


def _cut_bodies(text: str) -> list:
    """The addresses of the bodies a class listing cut, read from the line over each
    (program.decompile_class). A name cannot spell that line's end, and a comment, which
    a reader's note could make look like it, is passed over."""
    import re
    return re.findall(r"^ *(?!//| ).*\{  // ((?:isolate\+)?0x[0-9a-f]+), \d+ bytes, "
                      r"TRUNCATED: "
                      r"\d+ of \d+ instructions(?:, the code of \d+ functions)?$", text, re.M)


def _functions_using(args, image, fr) -> tuple:
    """({pc: its uses} of `functions --uses` (callgraph.users), the texts that were read
    as regular expressions), or (None, what to say where no function uses all of it)."""
    from .callgraph import users
    matched = None
    if getattr(args, "sigs", None):
        from .signatures import library_for, match
        matched = match(image, fr, library_for(fr, args.sigs))
    read: list = []
    used, count = users(image, fr, args.uses, args.depth or 0, matched,
                        _GIVEN[0].names if _GIVEN[0] is not None else None, read)
    if used:
        return used, read
    if len(args.uses) == 1:
        return None, (f"no function loads a string or a constant with {args.uses[0]!r} "
                      "in it, or calls a function so named")
    each = ", ".join(f"{p!r} {n}" for p, n in zip(args.uses, count))
    return None, (f"no function uses all of them. Functions that use each: {each}. "
                  "`--depth` counts what the functions it calls use")


def _no_use(args, why) -> int:
    if getattr(args, "json", False):
        return emit({"ok": False, "uses": args.uses, "matched": 0, "functions": [],
                     "error": why}, EXIT_MISS)
    error(why)
    return EXIT_MISS


def _use_lines(uses, label) -> list:
    """What a row of `functions --uses` prints under itself: for each pattern, the way to
    the nearest thing that has it in it."""
    from .fill import visible
    out = []
    for found in uses:
        u = found[0]
        what = (u.what if u.kind == "loads" else            # a label is visible
                _called(u.at, visible(u.what)))
        what = what if len(what) <= 80 else what[:77] + "..."
        way = f"through {', '.join(map(label, u.through))}: " if u.through else ""
        where = f"  pool_0x{u.at:x}" if u.kind == "loads" else ""
        more = f"  and {len(found) - 1} more" if len(found) > 1 else ""
        out.append(f"    {way}{u.kind} {what}{where}{more}")
    return out


def cmd_functions(args) -> int:
    """List every code range in the image, with its size, its name and its call counts."""
    from .budget import shell_word
    from .disasm import load_instructions, addr_label, va_of, shared_names
    from .callgraph import function_table, virtual_count, ORIGINS

    # The filters that need no call graph pick the rows first, and the graph is built for
    # those rows alone, so asking for one name does not build the whole graph (#353).
    def wanted(f):
        name = _called(f.pc_offset, f.label)
        nameless = f.origin == "anonymous" and name == f.label
        return ((not args.filter or (pattern.search(name) if pattern else
                                     args.filter.lower() in name.lower()))
                and (not args.library
                     or args.library.lower() in (f.library or "").lower())
                and (not args.named or not nameless)
                and (not args.anonymous or nameless)
                and (used is None or f.pc_offset in used))
    used = pattern = None
    if args.depth is not None and (args.depth < 0 or not args.uses):
        return _xrefs_usage(args, "--depth is a number of calls, 0 or more, and needs "
                            "--uses TEXT")
    if args.uses and not all(args.uses):
        return _xrefs_usage(args, "--uses needs a text to look for")
    narrowed = (args.filter or args.library or args.named or args.anonymous
                or args.uses)
    try:
        image, fr, hdr = _load(args)
        if args.uses:
            used, read = _functions_using(args, image, fr)
            if used is None:
                return _no_use(args, read)
        table, graph_error, notes = function_table(image, fr, hdr,
                                            sigs=getattr(args, "sigs", None),
                                            only=wanted if narrowed else None)
        rows = [f for f in table if wanted(f)] if narrowed else table
        pattern = expression(args.filter or "", fold=True) if not rows else None
        if pattern:
            table, graph_error, notes = function_table(
                image, fr, hdr, sigs=getattr(args, "sigs", None), only=wanted)
            rows = [f for f in table if wanted(f)]
    except JadartError as e:
        return _fail(e)
    if args.called:
        rows = [f for f in rows if f.callers]
    if args.virtual:                    # what is not known is kept: None is no 0
        rows = [f for f in rows if f.virtual_callers != 0 or f.virtual_shared
                or f.virtual_open]
    keys = {"addr": lambda f: f.pc_offset, "size": lambda f: -f.size,
            "callers": lambda f: -(f.callers + (f.virtual_callers or 0)),
            "name": lambda f: _called(f.pc_offset, f.label).lower()}
    if used is not None and not rows:
        return _no_use(args, f"{len(used)} functions use it, and none of them passes "
                       "the other filters")
    if used is not None:                        # the nearest to what was asked for first
        keys[None] = lambda f: (sum(len(u[0].through) for u in used[f.pc_offset]),
                                f.pc_offset)
    rows = sorted(rows, key=keys[args.sort or (None if used is not None else "addr")])
    shown = rows if args.limit <= 0 else rows[:args.limit]

    if getattr(args, "json", False):
        return emit({"ok": True, "total": len(table), "matched": len(rows),
                     **_read_as(bool(pattern and rows or used is not None and read)),
                     "call_graph": None if graph_error else "built",
                     "call_graph_error": str(graph_error) if graph_error else None,
                     "notes": notes,
                     "functions": [{"pc_offset": f.pc_offset,
                                    "va": va_of(image, f.pc_offset), "size": f.size,
                                    "name": f.name, "label": f.label,
                                    **_gave(f.pc_offset, whole=True), "origin": f.origin,
                                    "library": f.library, "callers": f.callers,
                                    "callees": f.callees, "indirect": f.indirect,
                                    "virtual_callers": f.virtual_callers,
                                    "virtual_callers_shared": f.virtual_shared,
                                    "virtual_callers_complete": not f.virtual_open,
                                    "overloads": f.overloads,
                                    **({"shared_by": shared_names(image, fr, f.pc_offset)}
                                       if f.origin == "shared" else {}),
                                    **({"uses": [
                                        [{"kind": u.kind, "what": u.what,
                                          "pool_offset" if u.kind == "loads" else "va":
                                              u.at if u.kind == "loads"
                                              else va_of(image, u.at),
                                          **(_gave(u.at) if u.kind != "loads" else {}),
                                          "through": [va_of(image, pc)
                                                      for pc in u.through]}
                                         for u in one] for one in used[f.pc_offset]]}
                                       if used is not None else {})}
                                   for f in shown]})

    from collections import Counter
    by_origin = Counter(f.origin for f in table)
    print(comment(f"// {len(table)} code ranges  "
                  + "  ".join(f"{k} {by_origin[k]}" for k in ORIGINS if by_origin[k])))
    # Say what the address column is: an offset into the isolate instructions image. It is
    # not an offset into `.text`, which starts before the image.
    if image.anchor_va is not None:
        print(comment(f"// address = 0x{image.anchor_va:x} "
                      f"({image.anchor_symbol}) + pc_offset"))
    if len(rows) != len(table):
        said = "" if rows or not args.filter else _instead(0, (
            sum(args.filter.lower() in (f.library or "").lower() for f in table),
            "in a library with it in its url", f"-l {shell_word(args.filter)}"))
        print(comment(f"// {_matched(len(rows), bool(pattern and rows))}{said}"))
    if used is not None:
        for text in read:
            print(comment(f"// {text!r} read as a {READ_AS}: nothing used has it in it "
                          "as typed"))
        print(comment("// what a call through the dispatch table or a register may reach "
                      "is not followed, so others may use it"))
        label = {f.pc_offset: _called(f.pc_offset, f.label) for f in table}.get
    if graph_error:
        # The list is real and the edge columns are not. A 0 for every function would read
        # as "nothing calls this" when no call graph could be built.
        print(comment(f"// no call graph: {graph_error}"))
        print(comment("// the calls/in/vin columns are omitted rather than shown as 0"))
    for note in notes:
        print(comment(f"// {note}"))
    # `vin` counts the functions with a call through the dispatch table that may land on
    # this one. It is a possibility, so it is never added to the direct `in` column.
    vin = {f.pc_offset: virtual_count(f) for f in shown} if not graph_error else {}
    if any(v.endswith("+") for v in vin.values()):
        print(comment("// N+ in vin: N functions have a virtual call that may land here, "
                      "and more may (`xrefs FILE function ADDRESS`)"))
    if "?" in vin.values():
        print(comment("// ? in vin: which virtual calls may land here is not known"))
    if graph_error:
        print(heading(f"{'address':<14} {'size':>7}  name"))
    else:
        print(heading(f"{'address':<14} {'size':>7} {'calls':>6} {'in':>5} {'vin':>5}  name"))
    for f in shown:
        lib = dim(f"   {f.library}") if f.library and args.verbose else ""
        if graph_error:
            print(f"{addr_label(image, f.pc_offset):<14} {f.size:>7}  "
                  f"{_called(f.pc_offset, f.label)}{lib}")
            continue
        n = vin[f.pc_offset]
        print(f"{addr_label(image, f.pc_offset):<14} {f.size:>7} {f.callees:>6} "
              f"{f.callers:>5} {dim('-') if n == '0' else n:>5}  "
              f"{_called(f.pc_offset, f.label)}{lib}")
        if used is not None:
            print("\n".join(map(dim, _use_lines(used[f.pc_offset], label))))
    if args.limit > 0 and len(rows) > args.limit:
        print(dim(f"... {len(rows) - args.limit} more (raise with -n, or -n 0 for all)"))
    return EXIT_OK


def cmd_diff(args) -> int:
    """What changed between two builds of one app: the functions matched across the two,
    and of those the ones shown to differ and the ones not shown either way (diff.py)."""
    from . import diff as D
    from .disasm import UnsupportedArch, addr_label
    from .fill import quoted
    try:
        d = D.compare(args.old, args.new)
    except UnsupportedArch:
        raise                   # caught where every command's is
    except JadartError as e:
        return _fail(e)
    old, new = d.old, d.new
    as_json = getattr(args, "json", False)
    notes = [f"{which}: the vm snapshot is not read, so what only it names is left "
             f"unnamed: {side.vm_refused}"
             for which, side in (("old", old), ("new", new)) if side.vm_refused]
    if not d.named:
        notes.append("names are obfuscated in " + " and ".join(
            w for w, s in (("old", old), ("new", new)) if s.obfuscated)
            + ": matched by code, never by a name alone")
    if d.identical:
        # Said of the snapshot, which is all that was read: two APKs can share a libapp.so
        # and differ in another library (#445).
        said = "the two snapshots are the same bytes: every function is itself"
        if any(side.src.member for side in (old, new)):
            said += (". Only the snapshot was read out of what was given: what else "
                     "the two hold is not compared")
        notes.append(said)
    else:
        for which, side in (("old", old), ("new", new)):
            if side.static_offset is None:
                notes.append(f"{which}: the static field table was not found, so a "
                             f"function that reads a static field is listed undecided")
            elif side.initial is None:
                notes.append(f"{which}: the first values of the static fields were "
                             f"not read, so a function that reads a static field is "
                             f"listed undecided")
        if old.vm_id != new.vm_id:
            notes.append("the two vm snapshots differ, so an object only they hold is "
                         "never shown equal, a runtime stub with the same place and "
                         "instructions apart: a function that loads one is listed "
                         "undecided")
        if not d.cids_agree:
            notes.append("class ids are not shown to be the same numbers in both "
                         "builds: an instruction that holds one is compared as the "
                         "number it holds")
        if d.proof_spent:
            notes.append(f"the bound on comparing pool objects ({D._PROOF_TOTAL} of "
                         f"them) was reached: the functions left are listed undecided")
    given = _given_to_builds(args, (old, new))

    def called(side, i):
        """What the report calls function `i`, by the name a reader gave it if any."""
        name = side.label(i)
        return given[side].label(side.starts[i], name) if side in given else name

    def gave(side, i):
        return given[side].record(side.starts[i]) if side in given else {}
    want = (args.filter or "").lower()
    rank = {r: k for k, r in enumerate(D.REASONS)}

    only_app = getattr(args, "app", False)
    from .export import is_framework

    def own(side, i):
        """Whether function `i` is declared in a library that is not Dart's or
        Flutter's, the rule of `libraries -a`. Code the snapshot places in no library
        is not shown to be the app's."""
        lib = side.owner.get(side.starts[i], ("", ""))[0] if i >= 0 else ""
        return bool(lib) and not is_framework(lib)

    def named(i, j):
        """No filter, or it is in either side's name."""
        return (not want or (i >= 0 and want in called(old, i).lower())
                or (j >= 0 and want in called(new, j).lower()))

    def keep(i, j):
        """Whether the pair is listed: by -f, and with --app by either side's
        library, since an obfuscated build names none."""
        return named(i, j) and (not only_app or own(old, i) or own(new, j))
    changed = sorted(((i, j, why) for i, j, why, _w in d.changed if keep(i, j)),
                     key=lambda c: (rank[c[2][0]], old.starts[c[0]]))
    undecided = sorted(((i, j, why) for i, j, why, _w in d.undecided if keep(i, j)),
                       key=lambda c: (rank[c[2][0]], old.starts[c[0]]))
    placed = []
    removed = [i for i in d.removed if keep(i, -1)]
    added = [j for j in d.added if keep(-1, j)]
    groups = [(a, b) for a, b in d.groups
              if any(keep(i, -1) for i in a) or any(keep(-1, j) for j in b)]
    left_out = None
    if only_app:
        # How much --app took out of each list, counted before --only empties any.
        whole = {"changed": sum(named(i, j) for i, j, _w, _k in d.changed),
                 "undecided": sum(named(i, j) for i, j, _w, _k in d.undecided),
                 "removed": sum(named(i, -1) for i in d.removed),
                 "added": sum(named(-1, j) for j in d.added),
                 "lookalike": sum(any(named(i, -1) for i in a)
                                  or any(named(-1, j) for j in b)
                                  for a, b in d.groups)}
        kept = {"changed": len(changed), "undecided": len(undecided),
                "removed": len(removed), "added": len(added),
                "lookalike": len(groups)}
        left_out = {k: {"left_out": whole[k] - kept[k], "of": whole[k]} for k in whole}
    same = []
    if args.only:
        changed = changed if args.only == "changed" else []
        undecided = undecided if args.only == "undecided" else []
        removed = removed if args.only == "removed" else []
        added = added if args.only == "added" else []
        groups = groups if args.only == "lookalike" else []
        if args.only == "unchanged":
            same = [i for i in d.unchanged if keep(i, d.pair_old[i])]
        if args.only == "position":
            placed = [(i, j, why) for i, j, why, _w in d.by_position if keep(i, j)]
    cut = (lambda rows: rows) if args.limit <= 0 else (lambda rows: rows[:args.limit])
    counts, sets = d.counts(), d.sets()
    # A call through the dispatch table is compared by the offset it carries. What the
    # table holds is reported here, apart from the counts, which do not include it (#445).
    table = d.table_diff()
    if not table["compared"]:
        tabled = "dispatch table: not compared (" + ", ".join(
            f"{which} " + ("not read" if n is None else f"{n} entries")
            for which, n in (("old", table["old_entries"]),
                             ("new", table["new_entries"]))) + ")"
    else:
        tabled = (f"dispatch table: {table['compared']} entries, {table['same']} "
                  f"hold the same function, {table['differ']} another, "
                  f"{table['undecided']} not shown either way")
        if table["first"] is not None:
            k, x, y = table["first"]
            tabled += (f"  (first entry {k}: "
                       f"{'nothing' if x is None else called(old, x)} -> "
                       f"{'nothing' if y is None else called(new, y)})")
    if table["same"] != table["compared"] or not table["compared"]:
        tabled += (". A call through the table is compared by the offset it carries, "
                   "not by what the table holds there: an unchanged function can "
                   "reach other code through an entry that is not the same")
    # Wherever a count of functions unchanged by position is shown, what that means is
    # said too: the number alone reads as a proof (#445).
    rests = counts["unchanged_by_position"]
    if rests:
        taken = {"class id": "a class taken by its class id",
                 "superclass": "a class taken as the superclass of a pair",
                 "field offset": "a field taken by its offset",
                 "field order": "a field taken by its order in its class"}
        on = [f"{n} on {taken[place]}"
              for place, n in counts["unchanged_by_position_on"].items() if n]
        resting = (f"unchanged by position {rests}: the same instructions, resting on "
                   "what no name and no matched function identifies, "
                   + ", ".join(on) + ". Class ids shift between versions of an app, "
                   "so these are unchanged only where the two builds number their "
                   "classes alike")
        if as_json:
            notes.append(resting)
    bodies = []
    if args.body:
        shower = D.BodyDiff(d)
        for i, j, _w in cut(changed)[:D.BODIES]:
            lines, more = shower.lines(i, j)
            bodies.append((i, j, lines, more))

    def one(side, i):
        return {"name": side.label(i), **side.row(i), **gave(side, i)}

    if as_json:
        doc = {"ok": True,
               "old": {"file": old.src.label, "dart": old.dart, "functions": old.n,
                       "obfuscated": old.obfuscated},
               "new": {"file": new.src.label, "dart": new.dart, "functions": new.n,
                       "obfuscated": new.obfuscated},
               "summary": counts,
               "dispatch_table": {
                   **{k: v for k, v in table.items() if k != "first"},
                   # What the counts leave out is said in the document itself (#445).
                   "compares": "the two tables entry by entry. A call through the "
                               "table is compared by the offset it carries, not by "
                               "what the table holds there: an unchanged function "
                               "can reach other code through an entry that is not "
                               "the same",
                   "first_differing": None if table["first"] is None else {
                       "entry": table["first"][0],
                       "old": None if table["first"][1] is None
                       else one(old, table["first"][1]),
                       "new": None if table["first"][2] is None
                       else one(new, table["first"][2])}},
               "listed": {"changed": len(changed), "undecided": len(undecided),
                          "removed": len(removed), "added": len(added),
                          "lookalike": len(groups)},
               "changed": [{"reasons": list(why), "matched_by": D.BY[d.by[i]],
                            "old": one(old, i), "new": one(new, j)}
                           for i, j, why in cut(changed)],
               "undecided": [{"reasons": list(why), "matched_by": D.BY[d.by[i]],
                              "old": one(old, i), "new": one(new, j)}
                             for i, j, why in cut(undecided)],
               "removed": [one(old, i) for i in cut(removed)],
               "added": [one(new, j) for j in cut(added)],
               "lookalike": [{"old_count": len(a), "new_count": len(b),
                              "old": [one(old, i) for i in cut(a)],
                              "new": [one(new, j) for j in cut(b)]}
                             for a, b in cut(groups)]}
        if left_out is not None:
            doc["app"] = {
                "keeps": "a function declared in a library that is not dart: or "
                         "package:flutter, in either build. The summary counts every "
                         "function",
                **left_out}
        if args.only == "unchanged":
            doc["listed"]["unchanged"] = len(same)
            doc["unchanged"] = [{"basis": ["proof"], "matched_by": D.BY[d.by[i]],
                                 "old": one(old, i), "new": one(new, d.pair_old[i])}
                                for i in cut(same)]
        if args.only == "position":
            doc["listed"]["unchanged_by_position"] = len(placed)
            doc["unchanged_by_position"] = [
                {"basis": list(why), "matched_by": D.BY[d.by[i]], "old": one(old, i),
                 "new": one(new, j)} for i, j, why in cut(placed)]
        for what, (gone, came) in sets.items():
            doc[what] = {"removed": len(gone), "added": len(came),
                         "removed_names": [quoted(s, D.TEXT_CUT) for s in cut(gone)],
                         "added_names": [quoted(s, D.TEXT_CUT) for s in cut(came)]}
        if args.body:
            doc["bodies"] = [{"old": one(old, i), "new": one(new, j), "diff": lines,
                              "more_lines": more} for i, j, lines, more in bodies]
        doc["notes"] = notes
        return emit(doc)

    for note in notes:
        print(comment(f"// {note}"), file=sys.stderr)
    if left_out is not None:
        print(comment(
            "// --app lists a function declared outside dart: and package:flutter, "
            "and leaves out " + ", ".join(
                f"{v['left_out']} of {v['of']} {k}" for k, v in left_out.items())
            + ". The counts below are of every function"))
    for which, side in (("old", old), ("new", new)):
        print(comment(f"// {which}  {shown_path(side.src.label)}  Dart {side.dart}  "
                      f"{side.n} functions"))
    by = counts["matched_by"]
    alike = counts["lookalike"]
    print(comment(f"// matched {counts['matched']}  unchanged {counts['unchanged']}  "
                  + (f"unchanged by position {rests}  " if rests else "")
                  + f"changed {counts['changed']}  undecided {counts['undecided']}  "
                  f"removed {counts['removed']}  added {counts['added']}  look-alike "
                  f"{alike['old']} old, {alike['new']} new in {alike['groups']} groups"))
    print(comment("// matched by " + ", ".join(f"{k} {v}" for k, v in by.items() if v)))
    for word in ("changed", "undecided"):
        if counts[word]:
            print(comment(f"// {word} in " + ", ".join(
                f"{k} {v}" for k, v in counts[word + "_by"].items())))
    print(comment(f"// {tabled}"))

    def more(rows):
        if args.limit > 0 and len(rows) > args.limit:
            print(dim(f"... {len(rows) - args.limit} more (raise with -n, or -n 0 for "
                      f"all)"))
    for name, (gone, came) in sets.items():
        some = [f"{word} {quoted(rows[0], D.TEXT_CUT)}"
                for word, rows in (("removed", gone), ("added", came)) if rows]
        print(comment(f"// {name}: {len(gone)} removed, {len(came)} added"
                      + (f"  (first {', '.join(some)})" if some else "")))
    for title, rows, said in (
            ("changed", changed, ""),
            ("undecided", undecided, "the same instructions, with an operand not shown "
                                     "to be the same thing or another: not counted "
                                     "unchanged, not counted changed")):
        if not rows:
            continue
        print(heading(f"{title} {len(rows)}"))
        if said:
            print(dim(said))
        print(heading(f"{'old':<14} {'new':<14} {'size':>7} {'new size':>8}  "
                      f"{'why':<16} {'by':<8}  name"))
        for i, j, why in cut(rows):
            a, b = called(old, i), called(new, j)
            print(f"{addr_label(old.image, old.starts[i]):<14} "
                  f"{addr_label(new.image, new.starts[j]):<14} "
                  f"{old.ends[i] - old.starts[i]:>7} {new.ends[j] - new.starts[j]:>8}  "
                  f"{','.join(why):<16} {D.BY[d.by[i]]:<8}  {a}"
                  + ("" if a == b else f" -> {b}"))
        more(rows)
    if same:
        print(heading(f"unchanged {len(same)}"))
        print(heading(f"{'old':<14} {'new':<14} {'size':>7}  {'by':<8}  name"))
        for i in cut(same):
            j = d.pair_old[i]
            a, b = called(old, i), called(new, j)
            print(f"{addr_label(old.image, old.starts[i]):<14} "
                  f"{addr_label(new.image, new.starts[j]):<14} "
                  f"{old.ends[i] - old.starts[i]:>7}  {D.BY[d.by[i]]:<8}  {a}"
                  + ("" if a == b else f" -> {b}"))
        more(same)
    if placed:
        print(heading(f"unchanged by position {len(placed)}"))
        print(dim("the same instructions, resting on a class or field taken by where "
                  "it sits: not counted unchanged"))
        print(heading(f"{'old':<14} {'new':<14} {'size':>7}  {'rests on':<24} "
                      f"{'by':<8}  name"))
        for i, j, why in cut(placed):
            a, b = called(old, i), called(new, j)
            print(f"{addr_label(old.image, old.starts[i]):<14} "
                  f"{addr_label(new.image, new.starts[j]):<14} "
                  f"{old.ends[i] - old.starts[i]:>7}  {','.join(why):<24} "
                  f"{D.BY[d.by[i]]:<8}  {a}" + ("" if a == b else f" -> {b}"))
        more(placed)
    for title, side, rows in (("removed", old, removed), ("added", new, added)):
        if not rows:
            continue
        print(heading(f"{title} {len(rows)}"))
        print(heading(f"{'address':<14} {'size':>7}  name"))
        for i in cut(rows):
            print(f"{addr_label(side.image, side.starts[i]):<14} "
                  f"{side.ends[i] - side.starts[i]:>7}  {called(side, i)}")
        more(rows)
    if groups:
        print(heading(f"look-alike {len(groups)}"))
        print(dim("the same code on both sides with nothing to say which is which: "
                  "not paired, not counted unchanged"))
        print(heading(f"{'old':>4} {'new':>4} {'size':>7}  names"))
        for a, b in cut(groups):
            names = sorted({called(old, i) for i in a} | {called(new, j) for j in b})
            print(f"{len(a):>4} {len(b):>4} {old.ends[a[0]] - old.starts[a[0]]:>7}  "
                  + ", ".join(names[:3]) + (dim(f" and {len(names) - 3} more")
                                             if len(names) > 3 else ""))
        more(groups)
    for i, j, lines, cutoff in bodies:
        print()
        if not lines:
            print(comment(f"// {called(old, i)}: the two bodies read the same at tier 3; "
                          f"the difference is in what an operand points at"))
        for ln in lines:
            print(ln)
        if cutoff:
            print(dim(f"... {cutoff} more lines"))
    if rests:
        print(comment(f"// {resting}"))
    return EXIT_OK


def cmd_symbols(args) -> int:
    """Every code range with its virtual address, or a script that names them."""
    from . import __version__, interop
    from .disasm import load_instructions
    label = getattr(args, "container", None) or str(args.libapp)
    fmt = args.format or ("json" if getattr(args, "json", False) else None)
    # `--format json` asks for JSON on stdout as much as `-j` does, so a failure has to be
    # a document too.
    if fmt == "json":
        _JSON[0] = True
    try:
        image, fr, hdr = _load(args)
        from . import identifiers
        from .signatures import identifier_note
        notes: list = []
        more = identifier_note(fr)
        if more:
            notes.append(more[2:])
        syms = interop.code_symbols(image, fr, hdr, sigs=getattr(args, "sigs", None),
                                    notes=notes)
        if _GIVEN[0] is not None:
            _GIVEN[0].symbols(syms)
    except JadartError as e:
        return _fail(e)
    if fmt in interop.RENDERERS:
        # A script names every range, whatever the filters say: it also sets each range's
        # bounds, and a range left out would be analysed into its neighbour.
        script = interop.RENDERERS[fmt](image, hdr, syms, label, __version__)
        if getattr(args, "json", False):
            # With -j the whole of stdout is one JSON document, so the script travels
            # inside it.
            #
            # A script covers every range, so there is no filtered page here and no
            # `count`. `total` and `named` are over the whole binary, as `total` is in the
            # symbols document.
            return emit({"ok": True, "format": f"jadart-script-{fmt}",
                         "format_version": interop.FORMAT_VERSION,
                         "binary": interop.binary_info(image, hdr, label),
                         "total": len(syms), "named": sum(1 for s in syms if s.name),
                         "script": script})
        sys.stdout.write(script)
        return EXIT_OK

    rows, pattern = syms, False
    if args.filter:
        # Matched as written or as printed: a name is escaped where it is shown (#74), and
        # cut when it is long (#94).
        rows, pattern = having(rows, args.filter, lambda s: (
            s.qualified, interop.visible(s.qualified), interop.called(s)), fold=True)
    if args.named:
        rows = [s for s in rows if s.name or s.given]
    shown = rows if args.limit <= 0 else rows[:args.limit]
    if fmt == "json":
        doc = interop.symbols_document(image, hdr, shown, label, __version__)
        doc.update({"total": len(syms), "matched": len(rows), **_read_as(pattern),
                    "notes": notes,
                    "identifiers": identifiers.listing(fr),
                    "identifiers_skipped":
                        getattr(getattr(fr, "recovered", None), "skipped", "") or None})
        return emit(doc)
    if getattr(args, "identifiers", False):
        found = identifiers.listing(fr)
        why = getattr(getattr(fr, "recovered", None), "skipped", "")
        if why:
            print(comment(f"// {why}"))
        print(comment(f"// {len(found)} identifiers recovered from the reference "
                      f"builds of --sigs. Each is named by `witnesses` functions that "
                      f"this binary shares with `refs` reference builds, and by none "
                      f"that names another"))
        print(heading(f"{'name':<12} {'recovered':<40} {'kind':<9} "
                      f"{'witnesses':>9} {'refs':>4}  evidence"))
        for i in found:
            print(f"{interop.visible(i['name']):<12} "
                  f"{interop.visible(i['recovered']) + '~':<40} "
                  f"{i['kind']:<9} {i['witnesses']:>9} {i['references']:>4}  "
                  f"{', '.join(i['evidence'])}")
        return EXIT_OK

    info = interop.binary_info(image, hdr, label)
    a = info["anchor"]
    print(comment(f"// {len(syms)} code ranges, {sum(1 for s in syms if s.name)} named"))
    print(comment(f"// va = 0x{a['va']:x} ({a['symbol']}) + pc_offset; "
                  f"file offset = 0x{a['file_offset']:x} + pc_offset"))
    if len(rows) != len(syms):
        print(comment(f"// {_matched(len(rows), pattern)}"))
    for note in notes:
        print(comment(f"// {note}"))
    print(heading(f"{'va':<12} {'file_off':<10} {'size':>7} {'entry':>6}  name"))
    for s in shown:
        entry = ("?" if s.entry_offset is None else
                 f"+0x{s.entry_offset:x}" if s.entry_offset else "")
        name = interop.called(s) or dim("(anonymous)")
        lib = (f"   {interop._shown(s.library)}"
               if getattr(args, "verbose", False) and s.library else "")
        print(f"0x{s.va:<10x} 0x{s.file_offset:<8x} {s.size:>7} {entry:>6}  {name}{lib}")
    if args.limit > 0 and len(rows) > args.limit:
        print(dim(f"... {len(rows) - args.limit} more (raise with -n, or -n 0 for all)"))
    return EXIT_OK


def cmd_hook(args) -> int:
    """A Frida script that logs calls to the named functions, placed at their real entry."""
    from . import __version__, hooks, interop
    from .disasm import load_instructions
    label = getattr(args, "container", None) or str(args.libapp)
    try:
        image, fr, hdr = _load(args)
        hooks.check_target(image, hdr)
        syms = interop.code_symbols(image, fr, hdr, sigs=getattr(args, "sigs", None))
        if _GIVEN[0] is not None:
            _GIVEN[0].symbols(syms)
        notes = []
        chosen, problems = hooks.select(syms, args.targets, args.all, notes)
        if problems:
            if getattr(args, "json", False):
                return emit({"ok": False, "error": "\n".join(problems),
                             "type": "NotFound", "exit": EXIT_MISS}, EXIT_MISS)
            for p in problems:
                # hooks.select has already escaped what came out of the binary. The
                # newlines left are the ones it put between candidates, and escaping again
                # would double every backslash.
                error(p)
            return EXIT_MISS
        planned = hooks.plan(image, hdr, fr, chosen)
        script = hooks.render_frida(image, hdr, fr, syms, planned, label, __version__)
    except JadartError as e:
        return _fail(e)
    if getattr(args, "json", False):
        return emit({"ok": True, "binary": interop.binary_info(image, hdr, label),
                     "hooks": [{k: h[k] for k in ("name", "given", "va", "entry_va",
                                                  "size", "kind", "convention", "static",
                                                  "library") if k in h}
                               for h in planned],
                     "script": script, **({"notes": notes} if notes else {})})
    for note in notes:
        error(note)
    sys.stdout.write(script)
    return EXIT_OK


def cmd_signatures(args) -> int:
    """Build a signature library from reference binaries whose names survived."""
    from . import signatures as sig
    quiet = getattr(args, "quiet", False) or getattr(args, "json", False)
    try:
        sig.check_out(args.out, args.refs)
        lib = sig.build(args.refs,
                        progress=None if quiet else
                        (lambda p: print(comment(f"// reading {shown_path(p)}"),
                                         file=sys.stderr)))
        sig.save(lib, args.out)
    except JadartError as e:
        return _fail(e)

    refs = [{"path": s, "dart": d, "named": n} for s, d, n in lib.sources]
    if getattr(args, "json", False):
        return emit({"ok": True, "out": args.out, "shapes": len(lib),
                     "dropped": lib.dropped, "references": refs,
                     "identifier_builds": [
                         {"version": r.version, "flutter": r.flutter or None,
                          "functions": len(r.records)} for r in lib.identifiers]})
    print(comment(f"// wrote {len(lib)} shapes to {shown_path(args.out)}"))
    for r in refs:
        print(f"  {r['named']:6d} named functions   dart {r['dart']:<9} "
              f"{shown_path(r['path'])}")
    # Not a warning: a shape that references disagree about names nothing, and dropping it
    # is why several references are passed.
    print(comment(f"// {lib.dropped} shapes dropped: more than one function has them, so "
                  f"they name nothing"))
    for r in lib.identifiers:
        print(comment(f"// {len(r.records)} functions can witness the identifiers of "
                      f"an obfuscated build of Flutter "
                      f"{r.flutter or '(not known: no engine beside the reference)'}"))
    return EXIT_OK


def _selector_sites(image, imm) -> tuple:
    """(callgraph.selector_sites of `imm`, "") or (None, why they are not read)."""
    from .callgraph import selector_sites
    from .disasm import MissingDisassembler, UnsupportedArch
    try:
        return selector_sites(image, imm), ""
    except (MissingDisassembler, UnsupportedArch) as e:
        return None, str(e)


def _named_elsewhere(image, fr, names, asked) -> str:
    """Which selectors with no name may reach a function called `asked`, of those a call
    goes through, as the end of a message."""
    from .dispatch import named_in, origin_element, placement, spelled
    place = placement(image, fr)
    if place is None:
        return ""
    near = named_in({ref: fn[0] for ref, fn in place.fns.items()}, asked)
    near = sorted({off - origin_element(image) for ref in near
                   for off in place.offsets(ref)} - names.keys())
    if len(near) <= 16:                         # each is one read of the calls
        near = [imm for imm in near if (_selector_sites(image, imm)[0] or ({},))[0]]
    if not near:
        return ""
    return (". Functions called so may be reached through "
            + ", ".join(map(spelled, near[:8]))
            + (f" and {len(near) - 8} more" if len(near) > 8 else ""))


def _count(n, one, many=None) -> str:
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def _selector_query(args) -> int:
    """`selectors FILE SELECTOR`: what a call printed as SELECTOR can land on."""
    from .callgraph import owner_class
    from .disasm import addr_label, va_of
    from .dispatch import (ORIGIN_ELEMENT, landings, named_in, recover_selectors,
                           spelled, spelled_in)
    from .fill import visible
    from .identifiers import spellings
    as_json = getattr(args, "json", False)
    asked = args.selector

    def miss(message):
        if as_json:
            return emit({"ok": False, "selector": asked, "count": 0, "matches": [],
                         "error": message}, EXIT_MISS)
        error(message)
        return EXIT_MISS
    imms = spelled_in(asked)
    if re.fullmatch(r"m?0x[0-9a-fA-F]+", asked):
        # The number of a printed `sel_m0xf64` alone. It may be either sign's, and only
        # what a call of this binary goes through is listed.
        imms = spelled_in(f"sel_{asked} sel_m{asked}")
    if not imms and re.search(r"(?<!\w)sel_", asked) or not asked.strip():
        return _xrefs_usage(args, f"{asked!r} spells no selector; one with no name is "
                            "printed as sel_0x4def or sel_m0xe6c")
    try:
        image, fr, hdr = _load(args)
        arch = getattr(getattr(image, "arch", None), "name", None)
        if arch not in ORIGIN_ELEMENT:
            return _xrefs_usage(args, f"the virtual calls of {arch} are not read, so no "
                                "line prints a selector of this binary")
        names = recover_selectors(image, fr, hdr)
        if not imms:
            imms = sorted({i for s in spellings(fr, asked) for i in named_in(names, s)})
        if not imms:                    # a name a reader gave one, `validate^`
            imms = spelled_in(_spelled(asked, ("sel",)))
        sites = {imm: _selector_sites(image, imm) for imm in imms}
        also = ""
        if not spelled_in(asked) and not any(h and h[0] for h, _why in sites.values()):
            also = _named_elsewhere(image, fr, names, asked)
        if not imms:
            return miss(f"no selector named {asked!r} was recovered"
                        f"{also or _given_to(asked)}")
        found = landings(image, fr, hdr, imms)
        if found is None:
            return miss("this snapshot has no dispatch table")
        matched = None
        if getattr(args, "sigs", None):
            from .signatures import library_for, match
            matched = match(image, fr, library_for(fr, args.sigs))
    except JadartError as e:
        return _fail(e)

    who = _ref_namer(image, fr, matched)
    size = {cr.pc_offset: cr.size for cr in image.all_ranges}
    klass, lib = {}, {}
    for ref, nr, cid, _s in fr.classes:
        klass[cid & 0xFFFFFFFF] = (fr.names.get(nr, ""),
                                   fr.library_urls.get(fr.class_library.get(ref), ""))
        lib[ref] = klass[cid & 0xFFFFFFFF]
    predefined = getattr(getattr(hdr.epoch, "cid_table", None), "names", None) or {}
    fns = {ref: (fr.names.get(nr, ""), *lib.get(owner_class(fr, ow), ("", "")))
           for ref, nr, ow, _kt in fr.functions}

    def class_name(cid):
        return klass[cid][0] if cid in klass else predefined.get(cid) or f"class {cid}"

    def place(pc):
        return {"pc_offset": pc, "va": va_of(image, pc), "size": size.get(pc, 0)}

    under = None
    if getattr(args, "class_name", None):
        from .dispatch import below_classes
        under = below_classes(fr, image, spellings(fr, args.class_name))
        if under is None:
            return miss(f"class {args.class_name!r} was not found")
    out = []
    for one in found:
        hits, why = sites[one.imm]
        name = names.get(one.imm)
        listed = {c for sel in one.selectors for _r, _pc, cs in sel for c in cs}
        elsewhere = sum(len(a) for a, _b in one.rest.values())
        entry = {
            "selector": name or spelled(one.imm), "name": name,
            **_gave_word(spelled(one.imm)),
            "selector_offset": one.offset, "call_site_imm": one.imm,
            "functions": [
                {"selector": n, "name": fns[r][0], "class": fns[r][1],
                 "library": fns[r][2], **place(pc), "classes": len(cs)}
                for n, sel in enumerate(one.selectors) for r, pc, cs in sel],
            "selectors_in_reach": len(one.selectors),
            "cells": {"filled": len(one.cells), "listed": len(listed),
                      "fit_another_offset": elsewhere,
                      "unexplained": len(one.cells) - len(listed) - elsewhere},
            "call_sites": None if hits is None else sum(map(len, hits[0].values())),
            "called_from": None if hits is None else len(hits[0])}
        if hits is not None and not hits[0] and not hits[1] and name is None:
            continue                            # no line of this binary prints it
        if under is None:
            entry["other_code"] = [
                {**place(pc), **who(pc), "fit_another_offset": list(map(class_name, a)),
                 "unexplained": list(map(class_name, b))}
                for pc, (a, b) in sorted(one.rest.items())]
        else:
            exact = {c: r for sel in one.selectors for r, _pc, cs in sel for c in cs}
            runs = {}
            for c in under:
                if c in one.cells:
                    pc = one.cells[c]
                    away = c not in exact and c in one.rest[pc][0]
                    runs.setdefault((pc, exact.get(c), away), []).append(c)
            if not runs:
                continue
            entry["receiver"] = args.class_name
            entry["runs"] = [
                {**place(pc), **({"name": fns[r][0], "class": fns[r][1]}
                                 if r is not None else who(pc)),
                 "explained": r is not None,
                 "fit_another_offset": r is None and cs[0] in one.rest[pc][0],
                 "classes": list(map(class_name, cs))}
                for (pc, r, _away), cs in sorted(
                    runs.items(), key=lambda kv: (kv[1][0], kv[0][0]))]
        if why:
            entry["calls_not_read"] = why
        out.append(entry)
    if not out and under is not None:
        return miss(f"no object of class {args.class_name!r} has a function at "
                    f"{', '.join(map(spelled, imms))}")
    if not out:
        return miss(f"no call of this binary goes through "
                    f"{', '.join(map(spelled, imms))}")
    if as_json:
        return emit({"ok": True, "selector": asked, "count": len(out), "matches": out,
                     **({"notes": [also.lstrip(". ")]} if also else {})})
    for n, e in enumerate(out):
        if n:
            print()
        print(comment(f"// {_named_word(e, visible(e['selector']))}: selector_offset="
                      f"{e['selector_offset']}, call-site imm={e['call_site_imm']}"
                      + ("" if e["name"] else ", no name recovered")))
        _print_note(e)
        if under is None:
            _print_landings(image, e)
        else:
            _print_runs(image, args.class_name, e)
        if e["call_sites"] == 0:
            print(comment("// no call goes through it. The table has rows for the "
                          "selectors the compiler saw called,"))
            print(comment(f"//   so this name may be a chance fit{also}"))
        elif e["call_sites"] is not None:
            print(comment(f"// {_count(e['call_sites'], 'call')} in "
                          f"{_count(e['called_from'], 'function')} "
                          f"{'goes' if e['call_sites'] == 1 else 'go'} through it"
                          f"; `jadart xrefs FILE function "
                          f"{spelled(e['call_site_imm'])}` lists them"))
        elif e.get("calls_not_read"):
            why = e["calls_not_read"].splitlines()[0]
            print(comment(f"// its calls are not read: {why}"))
    return EXIT_OK


def _landing_line(image, f, tail) -> str:
    """One function of `selectors FILE SELECTOR`: a line of `xrefs`, and `tail`."""
    return _ref_line(image, f) + (f"  {dim(tail)}" if tail else "")


def _print_landings(image, e) -> None:
    """The functions one selector may reach, under a heading for each name, and what of
    the table they leave unexplained."""
    from .fill import visible
    by_name: dict = {}
    for f in e["functions"]:
        by_name.setdefault(f["name"], []).append(f)
    if len(by_name) > 1:
        print(comment(f"// functions of {len(by_name)} names may be here: selectors "
                      "whose classes never meet can share an offset,"))
        print(comment("//   and the call does not say which it is"))
    for name, fs in by_name.items():
        print(heading(f"  {visible(name) or '(no name)'}")
              + dim(f"  ({_count(len(fs), 'function')})"))
        for f in sorted(fs, key=lambda f: f["pc_offset"]):
            print(_landing_line(image, f, f"{visible(f['library'])}  for "
                                          f"{_count(f['classes'], 'class', 'classes')}"))
    c = e["cells"]
    other, loose = c["fit_another_offset"], c["unexplained"]
    print(comment(f"// {_count(c['filled'], 'class has', 'classes have')} a function "
                  f"at this offset; {c['listed']:,} of them run one listed here"))
    if other:
        print(comment(f"// {other:,} run one that fits another offset, so it is most "
                      "likely not this call's"))
    if loose:
        print(comment(f"// {loose:,} run one nothing explains: another selector's, or "
                      "this one's under a name that was dropped"))
    if other or loose:
        print(comment("//   (of functions with the same code the snapshot may keep one). "
                      "`-j` lists their code, and"))
        print(comment("//   `--class NAME` says what an object of one class runs"))


def _print_runs(image, receiver, e) -> None:
    """What each class at or below `--class` runs for one selector."""
    from .fill import visible
    print(comment(f"// what an object of {visible(receiver)}, or of a class that extends "
                  "or implements it, runs, read from its cell"))
    away = sum(len(f["classes"]) for f in e["runs"] if f["fit_another_offset"])
    if away:
        print(comment(f"// for {_count(away, 'class', 'classes')} the cell fits "
                      "another offset, so an object of one is most likely never "
                      "called through this"))
    for f in e["runs"]:
        if f["fit_another_offset"]:
            continue
        some = ", ".join(map(visible, f["classes"][:4]))
        more = len(f["classes"]) - 4
        print(_landing_line(image, f, ("" if f["explained"] or not f["name"] else
                                       "(or one with the same code)  ")
                            + f"for {some}" + (f" and {more} more" if more > 0 else "")))


def _xrefs_to_selector(args, image, fr, hdr, needle) -> int:
    """`xrefs` of a selector as tier 3 prints one with no name: the calls that go
    through it. What they land on is `selectors`' to say."""
    from .disasm import va_of
    from .dispatch import origin_element, spelled, spelled_in
    asked = args.pattern or args.kind_or_pattern
    imms = spelled_in(needle)
    if len(imms) != 1:
        return _xrefs_usage(args, f"{needle!r} names more than one selector")
    imm = imms[0]
    hits, why = _selector_sites(image, imm)
    if hits is None:
        return _fail(JadartError(why))
    found, bad = hits
    if not found:
        return _xrefs_miss(args, asked, "function", f"nothing matching {asked!r}: no "
                           "call of this binary goes through that selector")
    who = _ref_namer(image, fr)
    size = {cr.pc_offset: cr.size for cr in image.all_ranges}
    refs = [{"pc_offset": pc, "va": va_of(image, pc), "size": size.get(pc, 0),
             **who(pc), "sites": [va_of(image, a) for a in at]}
            for pc, at in sorted(found.items())]
    total = sum(len(r["sites"]) for r in refs)
    word = _gave_word(spelled(imm))
    if getattr(args, "json", False):
        return emit({"ok": True, "pattern": asked, "kind": "selector", **word,
                     "count": len(refs), "call_sites": total, "call_site_imm": imm,
                     "selector_offset": imm + origin_element(image), "called_by": refs,
                     "undecodable": len(bad)})
    print(comment(f"// {_named_word(word, spelled(imm))}: "
                  f"{_count(total, 'virtual call')} in "
                  f"{_count(len(refs), 'function')}; `jadart selectors FILE "
                  f"{spelled(imm)}` lists what they can land on"))
    _print_note(word)
    for r in refs:
        n = len(r["sites"])
        print(_ref_line(image, r) + (dim(f"  {n} calls") if n > 1 else ""))
    if bad:
        print(comment(f"// {_count(len(bad), 'code range')} would not decode, so a call "
                      "in one is missing"))
    return EXIT_OK


def cmd_selectors(args) -> int:
    """Tier 3: selector names recovered from the serialized dispatch table, or what a
    call through one selector can land on."""
    if getattr(args, "selector", None) is not None:
        return _selector_query(args)
    if getattr(args, "class_name", None):
        return _xrefs_usage(args, "--class needs the SELECTOR to look up")
    from .disasm import load_instructions
    from .dispatch import recover_selectors, origin_element
    try:
        image, fr, hdr = _load(args)
        sel = recover_selectors(image, fr, hdr)
    except JadartError as e:
        return _fail(e)
    origin = origin_element(image)

    if getattr(args, "json", False):
        return emit({"ok": bool(sel), "origin_element": origin, "count": len(sel),
                     "selectors": [{"name": nm, "selector_offset": imm + origin,
                                    "call_site_imm": imm}
                                   for imm, nm in sorted(sel.items(), key=lambda kv: kv[1])]},
                    EXIT_OK if sel else EXIT_MISS)
    if not sel:
        error("no dispatch-table selector names recovered "
              "(no table, or the snapshot's names are stripped)")
        return EXIT_MISS
    print(comment(f"// {len(sel)} virtual-dispatch selectors recovered "
                  f"(selector_offset = call-site immediate + {origin})"))
    for imm, nm in sorted(sel.items(), key=lambda kv: kv[1]):
        print(f"  {nm:<40} "
              + dim(f"selector_offset={imm + origin:<7} call-site imm={imm}"))
    return EXIT_OK


def cmd_constants(args) -> int:
    """The const lists in the object pool, with all their elements.

    `decompile` prints `const[47] @0xb9b0{0xed, 0xba, 0x2a, ...}` for a table too long to
    spell at every use site. This prints the whole of it under the same offset.
    """
    from .disasm import load_instructions, const_lists, const_listing, const_entries
    try:
        image, fr, _hdr = _load(args)
        lists = const_lists(fr, getattr(image, "arch", None))
    except JadartError as e:
        return _fail(e)
    as_json = getattr(args, "json", False)
    wanted = getattr(args, "offset", None)
    if wanted is not None:
        # The one list a body names, by the `@0xb9b0` it printed. It is listed on its own
        # so that it is whole: in the full listing, a slot that shares another's list, or
        # a long string listed before, is given as an offset, which this run would not
        # print.
        try:
            off = int(wanted[1:] if wanted.startswith("@") else wanted, 0)
        except ValueError:
            return _xrefs_usage(args, f"invalid pool offset: {wanted!r}")
        if off not in lists:
            message = f"no const list at pool offset {hex(off)}"
            if as_json:
                return emit({"ok": False, "offset": off, "count": 0, "constants": [],
                             "error": message}, EXIT_MISS)
            error(message)
            return EXIT_MISS
        lists = {off: lists[off]}
    if as_json:
        return emit({"ok": True, "count": len(lists), "constants": const_entries(lists)})
    if not lists:
        print("no const list in the object pool resolves to elements this can name")
        return 0
    for off, n, body in const_listing(lists):
        print(f"0x{off:x}\t[{n}]\t{body}")
    return 0


def cmd_strings(args) -> int:
    """Walk the isolate snapshot and print an inventory of the strings recovered from
    it."""
    from .fill import printable, quoted
    try:
        r = walk_isolate(args.libapp, full=True)
    except JadartError as e:    # UnknownEpoch or AllocError
        return _fail(e)

    h, strings = r["header"], r["strings"]

    def texts(s):
        """`s` as it is and as it is printed: a string is escaped where it is shown
        (#78), and a quote in it too where it is shown as a literal (#83)."""
        yield s
        yield printable(s)
        if '"' in s:
            yield quoted(s)[1:-1]
    hits, pattern = (having(strings, args.grep, texts, args.ignore_case) if args.grep
                     else (strings, False))
    # A search that finds nothing is a miss, as with every other command and with grep.
    found = EXIT_OK if hits or not args.grep else EXIT_MISS
    # Case is told apart, so what is there in another case is not found, and said.
    cased = (0 if found == EXIT_OK or args.ignore_case else
             in_another_case(set(strings), args.grep, texts))
    if getattr(args, "json", False):
        vals = sorted(set(hits))
        return emit({"ok": True, "epoch": h.epoch.name if h.epoch else None,
                     "count": len(vals), **_read_as(pattern),
                     **({"in_another_case": cased} if cased else {}),
                     "strings": vals}, found)
    said = (f"{cased} in another case (-i)" if cased else
            f"read as a {READ_AS}: no string has it in it as typed" if pattern else "")
    if args.plain:
        # One string per line and nothing else, for grep, sort and wc.
        for s in sorted(set(hits)):
            print(printable(s))
        if said:
            print(f"jadart: {args.grep!r}: {said}", file=sys.stderr)
        return found
    print(f"epoch {h.epoch.name} (dart {h.epoch.dart}); {h.num_clusters} clusters, "
          f"{h.num_objects} objects; {len(strings)} interned strings recovered")
    if not args.grep:
        # The overview. A search prints its hits and not this: fifty lines that are
        # the same for every pattern stood between the question and its answer.
        print("\n" + heading("top clusters by object count:"))
        for name, cnt in list(r["cid_histogram"].items())[:12]:
            print(f"  {cnt:>7}  {name}")
        # Strings that look like identifiers: the names of classes, methods and fields.
        idents = sorted({s for s in strings
                         if s and (s[0].isalpha() or s[0] == "_") and 2 <= len(s) <= 60
                         and all(c.isalnum() or c in "_$." for c in s)})
        print("\n" + heading(f"{len(idents)} identifier-like names. sample:"))
        for s in idents[:40]:
            print(f"  {printable(s)}")
    if args.grep:
        print("\n" + heading(f"grep '{args.grep}': {len(hits)} hits")
              + (f", {said}" if said else ""))
        for s in sorted(hits)[:40]:
            print(f"  {printable(s)}")
        if len(hits) > 40:
            # The count above is of all of them, so say that the list is not.
            print(dim(f"  ... {len(hits) - 40} more (-p prints every one, and nothing "
                      f"else)"))
    return found


def _ref_namer(image, fr, matched=None):
    """A function that names a referencing range the way `functions` does: its name and
    the class that owns it, each "" where the snapshot has none, and the name a reader
    gave it where there is one."""
    from .callgraph import range_classes, range_names
    names, classes = range_names(image, fr, matched), range_classes(image, fr)
    return lambda pc: {"name": names.get(pc, ("",))[0], "class": classes.get(pc, ""),
                       **_gave(pc)}


def _ref_line(image, ref) -> str:
    """One reference: its address and size, then Class.name when it has a name."""
    from .disasm import addr_label
    who = ".".join(x for x in (ref.get("class"), ref.get("name")) if x) if ref.get(
        "name") else ""
    who = _called(ref["pc_offset"], who)
    return (f"    {addr_label(image, ref['pc_offset']):<14} "
            f"{dim(str(ref['size']) + ' bytes')}" + (f"  {who}" if who else ""))


def _xrefs_to_function(args, image, fr, pattern=None) -> int | None:
    """`xrefs` when the pattern names a function and not a pool entry: report the call
    sites. Returns an exit code, or None if the pattern names no function.

    It answers `xrefs` asked for a function by kind. Asked with no kind, a pool entry is
    tried first, and this runs only when none matches.
    """
    from .disasm import addr_label, va_of
    pattern = args.pattern if pattern is None else pattern

    from .disasm import shared_names, shared_note
    from .callgraph import callers_of
    from .dispatch import ORIGIN_ELEMENT, spelled
    try:
        ranges = _ranges(image, fr, pattern)
    except JadartError:
        # The pattern names nothing in this binary. Any other exception is a bug in
        # named_ranges and goes to main's internal-error path.
        return None
    if not ranges:
        return None

    targets = {cr.pc_offset: nm for nm, cr in ranges}
    # A name matched by shape names a caller. It is no proof of what a call lands on.
    matched = None
    sigs = getattr(args, "sigs", None)
    if sigs:
        from .signatures import library_for, match
        matched = match(image, fr, library_for(fr, sigs))
    found, notes = callers_of(image, fr, list(targets))
    who = _ref_namer(image, fr, matched)
    size = {cr.pc_offset: cr.size for cr in image.all_ranges}
    origin = ORIGIN_ELEMENT.get(getattr(getattr(image, "arch", None), "name", None), 0)

    def ref(pc):
        return {"pc_offset": pc, "va": va_of(image, pc), "size": size.get(pc, 0),
                **who(pc)}
    fns = []
    for pc in sorted(targets):
        r, may = found[pc], {}
        for t in r.virtual:
            for c, ats in t.sites.items():
                one = may.setdefault(c, {**ref(c), "sites": [], "shared": True})
                one["sites"] += [va_of(image, at) for at in ats]
                one["shared"] &= t.shared
        fns.append({
            "name": targets[pc], "pc_offset": pc, "va": va_of(image, pc),
            **_gave(pc, whole=True),
            **({"shared_by": shared_names(image, fr, pc)}
               if shared_names(image, fr, pc) else {}),
            "overloads": None if r.unknown and not r.virtual else max(
                (t.implementations for t in r.virtual), default=0),
            "called_by": [ref(c) for c in r.direct if c in size],
            "may_be_called_by": [may[c] for c in sorted(may) if c in size],
            "virtual_callers_complete": not (r.unknown or r.twins),
            "selectors": [
                {"selector": spelled(t.imm), **_gave_word(spelled(t.imm)),
                 "selector_offset": t.imm + origin, "call_site_imm": t.imm,
                 "names": list(t.names), "shared": t.shared,
                 "implementations": t.implementations, "lands_here": t.sure,
                 "call_sites": sum(map(len, t.sites.values())),
                 "called_from": len(t.sites)} for t in r.virtual],
            **({"not_known": r.unknown} if r.unknown else {}),
            **({"at_most": {"call_sites": r.at_most[0], "called_from": r.at_most[1]}}
               if r.at_most else {}),
        })
    total = sum(len(f["called_by"]) for f in fns)
    virt, both = (sum(s["call_sites"] for f in fns for s in f["selectors"]
                      if s["shared"] is k) for k in (False, True))
    if getattr(args, "json", False):
        return emit({"ok": True, "pattern": pattern, "kind": "function",
                     "count": len(fns), "call_sites": total, "virtual_call_sites": virt,
                     "shared_call_sites": both, "functions": fns,
                     **({"notes": notes} if notes else {})})
    for note in notes:
        print(comment(f"// {note}"))
    for f in fns:
        pc = f["pc_offset"]
        r = found[pc]
        print(comment(f"// {_called(pc, f['name'])}  {addr_label(image, pc)}"))
        if shared_note(image, fr, pc):
            print(comment(f"// {shared_note(image, fr, pc)}"))
        if f["called_by"]:
            n = len(f["called_by"])
            print(heading(f"  {n} direct call site{'' if n == 1 else 's'}"))
            for c in f["called_by"]:
                print(_ref_line(image, c))
        for t in r.virtual:
            _print_through(image, t, ref)
        if not f["called_by"] and not r.virtual and not r.unknown:
            # This does not mean unused: a closure is reached through a captured context
            # and leaves no edge a static pass can see.
            print(dim("    no call sites found (may be reached through a closure, "
                      "or only from the runtime)"))
        for line in r.unsaid():
            print(comment(f"// {line}"))
    return EXIT_OK


def _print_through(image, t, ref) -> None:
    """The calls at one offset of the dispatch table that may land on a function, `t` a
    callgraph.Through. With one implementation in the snapshot the table can still hold
    code of another, so only calls that land nowhere else are said to land here."""
    from .dispatch import spelled
    from .fill import visible
    n, names = sum(map(len, t.sites.values())), list(t.names)
    if t.sure:
        what = "every one of them lands here"
    elif t.shared:
        some = [visible(nm) + (f" ({t.names[nm]:,} functions)" if t.names[nm] > 1 else "")
                for nm in names[:5]]
        what = (f"an offset {len(names)} names share, so they may be calls of another: "
                + ", ".join(some)
                + (f" and {len(names) - 5} more" if len(names) > 5 else ""))
    else:
        every = t.names[names[0]]
        what = ((f"one of {every:,} implementations of " if every > 1 else
                 "the only implementation of ") + visible(names[0])
                + " the snapshot has there")
    word = spelled(t.imm)
    print(heading(f"  {_count(n, 'virtual call')} in {_count(len(t.sites), 'function')}")
          + dim(f"  ({_named_word(_gave_word(word), word)}: {what})"))
    for c, ats in t.sites.items():
        print(_ref_line(image, ref(c)) + (dim(f"  {len(ats)} calls") if len(ats) > 1
                                          else ""))


#: What a native library is called on the platforms Flutter builds for: an ELF `.so`, a
#: Mach-O `.dylib`, a Windows `.dll`, or a path into a `.framework`. Only the string is
#: matched. Jadart can see that the literal is there and which code reads it, and cannot
#: see that `DynamicLibrary.open` was the reader, so the report says "named in the object
#: pool" and never "loaded".
_SONAME_RE = None


def _soname_re():
    global _SONAME_RE
    if _SONAME_RE is None:
        import re
        _SONAME_RE = re.compile(
            r'^"(?:[^"/]*/)*[\w.+-]+\.(?:so|dylib|dll)(?:\.\d+)*"$|\.framework/')
    return _SONAME_RE


#: A quoted literal inside a lifted line. The symbol name looked up is an argument to the
#: resolver call. Where the lifter cannot reconstruct it the line reads `(...)`, and there
#: is nothing to print.
_LITERAL_RE = None


def _literal_re():
    global _LITERAL_RE
    if _LITERAL_RE is None:
        import re
        _LITERAL_RE = re.compile(r'"(?:[^"\\]|\\.)*"')
    return _LITERAL_RE


def cmd_ffi(args) -> int:
    """The native boundary: which shared objects the Dart code names, and what it looks
    up.

    For an app that keeps its logic in C, this gives the name of each library, the symbols
    looked up in it, and the address of the code that does the looking.
    """
    from .disasm import addr_label, va_of
    from .disasm import (load_instructions, build_pool_map, pool_xrefs, disassemble_range,
                         annotate, monomorphic_entry)
    from .branches import row_kinds
    from .disasm import rebaser, require_tier, sub_label
    from .signatures import names_with_signatures
    from .expr import (lift_function, make_arity_resolver, make_return_resolver,
                       require_liftable)
    from .dispatch import recover_selectors
    from .fields import lift_tables
    from .vmstubs import thread_jumps
    from .program import entry_names
    try:
        image, fr, hdr = _load(args)
        # What a library is asked for is read off the lifted code. With no lifter for the
        # target, every library would print as asking for nothing, so ffi refuses the
        # target by name, as decompile does (#448).
        require_tier(image, 3)
        require_liftable(getattr(image, "arch", None))
    except JadartError as e:
        return _fail(e)
    pool = build_pool_map(fr, getattr(image, "arch", None), image)
    rx = _soname_re()
    libs = {off: lab for off, lab in pool.items() if rx.search(lab)}
    refs = pool_xrefs(image, libs) if libs else {}

    # One function can name several libraries and lifting is the expensive step, so each
    # is lifted once and reported under every library it names.
    by_fn: dict = {}
    for off, crs in refs.items():
        for cr in crs:
            by_fn.setdefault(cr.pc_offset, cr)
    bodies: dict = {}
    if by_fn:
        pc_to_name, _note = names_with_signatures(image, fr, getattr(args, "sigs", None))
        arity = make_arity_resolver(image)
        entry = entry_names(image, fr, hdr, arity)
        returns = make_return_resolver(image, fr)
        selectors = recover_selectors(image, fr, hdr)
        layout, allocs, casts = lift_tables(image, fr, True)
        thread = thread_jumps(image)
        lit = _literal_re()
        for pc, cr in by_fn.items():
            dis = disassemble_range(image, cr)
            if not dis:
                continue
            show = rebaser(image, fr)
            if _GIVEN[0] is not None:
                show = _GIVEN[0].printer(show, pc_to_name)
            try:
                body = lift_function(annotate(dis, pc_to_name, pool,
                                              kinds=row_kinds(image, dis)), pool,
                                     receiver=entry.names(cr),
                                     arity=arity, selectors=selectors,
                                     arch=getattr(image, "arch", None),
                                     fields=layout.for_function(cr.owner_ref),
                                     allocs=allocs, casts=casts,
                                     show=show, returns=returns,
                                     mono=monomorphic_entry(image, cr),
                                     stack=entry.stack(cr), thread=thread)
            except JadartError:
                # The target was checked above. A function the lifter declines is reported
                # without its symbols, and the command goes on. Any other exception is a
                # defect and goes to main's internal-error path.
                body = []
            if _GIVEN[0] is not None:
                body = _GIVEN[0].lines(body, _GIVEN[0].receiver(layout, cr.owner_ref))
            keep = [ln.strip() for ln in body if lit.search(ln)]
            bodies[pc] = {"name": pc_to_name.get(pc), "size": cr.size,
                          "lines": keep if getattr(args, "full", False) is False
                          else [ln.rstrip() for ln in body]}

    entries = []
    for off in sorted(libs):
        entries.append({
            "pool_offset": off,
            # The label's text between its quotes. strip('"') would also take an escaped
            # quote.
            "library": libs[off][1:-1] if libs[off][:1] == '"' else libs[off],
            "referenced_by": [
                {"pc_offset": cr.pc_offset, "va": va_of(image, cr.pc_offset),
                 "name": bodies.get(cr.pc_offset, {}).get("name"), **_gave(cr.pc_offset),
                 "size": cr.size, "lines": bodies.get(cr.pc_offset, {}).get("lines", [])}
                for cr in sorted(refs.get(off, ()), key=lambda c: c.pc_offset)],
        })
    if getattr(args, "json", False):
        return emit({"ok": bool(entries), "count": len(entries), "libraries": entries},
                    EXIT_OK if entries else EXIT_MISS)
    if not entries:
        error("no shared-object name in the ObjectPool, so nothing here says this "
              "snapshot reaches native code. That is evidence, not proof: a name built "
              "at runtime, or passed in from the Java side, leaves no literal to find")
        return EXIT_MISS
    ep = hdr.epoch
    print(comment(f"// jadart FFI boundary  (epoch {ep.name if ep else '?'}, "
                  f"dart {ep.dart if ep else '?'})"))
    print(comment("// shared-object names in the ObjectPool, and the code that reads them"))
    for e in entries:
        print()
        print(bold(e["library"]) + dim(f"   pool_0x{e['pool_offset']:x}"))
        if not e["referenced_by"]:
            print(dim("    no direct loads found "
                      "(reached through a closure, or built at runtime)"))
        for r in e["referenced_by"]:
            nm = r["name"] or sub_label(image, r["pc_offset"])
            print(f"  {heading(_called(r['pc_offset'], nm))}  "
                  f"{addr_label(image, r['pc_offset'])}  "
                  f"{dim(str(r['size']) + ' bytes')}")
            for ln in r["lines"]:
                print(f"      {ln}")
            if not r["lines"]:
                print(dim("      no literal reached a call site here"))
    print()
    print(dim("Symbol names are string arguments the lifter could attribute to a call. "
              "A call it could not read prints (...) and is not listed."))
    return EXIT_OK


def cmd_behavior(args) -> int:
    """What the app does, for a security review: library code by category, and the
    app functions that call it (#447). behavior.py says what counts and why."""
    from .behavior import load, report, plain, qualified, stated_hosts
    from .callgraph import call_sites, function_table, range_classes, range_names
    from .disasm import (addr_label, build_pool_map, load_instructions, pool_xrefs,
                         pool_byte_offset, sub_label, va_of)
    try:
        image, fr, hdr = _load(args)
    except JadartError as e:
        return _fail(e)
    # The table is built only for its names and libraries. The graph is built below, for
    # the functions the categories name and nothing else.
    rows, graph_error, notes = function_table(image, fr, hdr, only=lambda f: False)
    classes = range_classes(image, fr)
    names, libs = range_names(image, fr), {f.pc_offset: f.library for f in rows}

    # The shared objects `ffi` reports, with the functions that load their names.
    arch = getattr(image, "arch", None)
    pool = build_pool_map(fr, arch, image)
    sos = {off: lab for off, lab in pool.items() if _soname_re().search(lab)}

    # Code may be impossible to read here: capstone is an optional extra, and not every
    # architecture has a decoder. Who loads or calls what is then None, which is printed
    # as not known. An empty list says that nothing does.
    load_error = None

    def loads_of(slots):
        nonlocal load_error
        try:
            return pool_xrefs(image, slots) if slots else {}
        except JadartError as e:
            load_error = e
            return None

    def loaders(refs, off):
        if refs is None:
            return None
        return [{"name": qualified(classes.get(cr.pc_offset, ""),
                                   names.get(cr.pc_offset, ("",))[0]),
                 "library": libs.get(cr.pc_offset, ""), "pc_offset": cr.pc_offset,
                 "va": va_of(image, cr.pc_offset)}
                for cr in sorted(refs.get(off, ()), key=lambda c: c.pc_offset)]

    refs = loads_of(sos)
    sonames = [{"library": sos[off][1:-1] if sos[off][:1] == '"' else sos[off],
                "pool_offset": off, "referenced_by": loaders(refs, off)}
               for off in sorted(sos)]

    # The hosts the snapshot states, with the functions that load each string, or the
    # constant it is in.
    hosts = stated_hosts(fr, pool.held, lambda i: pool_byte_offset(i, arch))
    slots = {h["pool_offset"] for row in hosts for st in row["strings"]
             for h in st["held_by"]}
    loads = loads_of(slots)
    for row in hosts:
        for st in row["strings"]:
            for h in st["held_by"]:
                h["referenced_by"] = loaders(loads, h["pool_offset"])

    def sites_of(pcs):
        nonlocal graph_error
        if graph_error is not None:
            return None
        try:
            return call_sites(image, fr, pcs)
        except (MissingDisassembler, UnsupportedArch) as e:
            graph_error = e
            return None

    from .disasm import MissingDisassembler, UnsupportedArch
    doc = report(rows, classes, sites_of, load(), lambda pc: va_of(image, pc), sonames,
                 hosts)
    if _GIVEN[0] is not None:
        _GIVEN[0].into(doc)
    notes = list(notes)
    if load_error is not None:
        notes.append(f"the hosts and the shared objects are listed without the functions "
                     f"that load them: {load_error}")
    if graph_error is not None:
        notes.append(f"no call graph, so no callers are listed: {graph_error}")
    notes += doc.pop("notes")
    ep = hdr.epoch
    if getattr(args, "json", False):
        return emit({"ok": True, "epoch": ep.name if ep else None,
                     "dart": ep.dart if ep else None, **doc, "notes": notes})

    def label(r):
        return _called(r["pc_offset"], r["name"] or sub_label(image, r["pc_offset"]))

    print(comment(f"// jadart behavior  (epoch {ep.name if ep else '?'}, "
                  f"dart {ep.dart if ep else '?'})"))
    print(comment("// library code by category, and who calls it from outside Dart and "
                  "Flutter"))
    root = doc.get("app_package")
    print(comment(f"// the app's own code: {root}, where the top-level main is declared"
                  if root else "// no function row the snapshot places carries a "
                  "top-level main, so no caller is called the app's"))
    for c in doc["categories"]:
        print()
        print(bold(c["title"]) + dim(f"   {c['about']}"))
        sos_here = c.get("shared_objects") or []
        hosts_here = c.get("hosts") or []
        if not c["present"] and not sos_here and not hosts_here:
            # This does not say "absent": on an --obfuscate build its libraries may be
            # here under no name, which the notes at the end count.
            print(dim("  no function the snapshot places in its libraries"))
            continue
        by_entry: dict = {}
        for r in c["present"]:
            by_entry.setdefault(r["entry"], {}).setdefault(
                plain(r["class"]) if not r["entry"].endswith("/") else "", []).append(r)
        for entry, groups in by_entry.items():
            n = sum(len(v) for v in groups.values())
            what = ", ".join(f"{k} {len(v)}" for k, v in sorted(groups.items()) if k)
            print(f"  {entry}  " + dim(f"{n} function{'' if n == 1 else 's'}")
                  + (f"  {what}" if what else ""))
            if getattr(args, "full", False):
                for r in sorted((r for v in groups.values() for r in v),
                                key=lambda r: r["pc_offset"]):
                    print(f"      {addr_label(image, r['pc_offset']):<9} {label(r)}")
        for so in sos_here:
            print(f"  {so['library']}" + dim(f"   pool_0x{so['pool_offset']:x}"))
            for r in so["referenced_by"] or ():
                print(f"      {addr_label(image, r['pc_offset']):<9} {label(r)}"
                      + (dim(f"  {r['library']}") if r["library"] else ""))
            if so["referenced_by"] is None:
                print(dim("      which functions load the name is not known here"))
        groups = {"app": "app", "package": "other packages", "unknown": "callers"}
        for call in c["calls"] or ():
            r = call["callee"]
            print(f"  {heading(label(r))}  {addr_label(image, r['pc_offset'])}")
            last = None
            for k in call["callers"]:
                if k["group"] != last:
                    last = k["group"]
                    print(dim(f"    {groups[last]}"))
                at = k["site_pc_offset"]
                at = addr_label(image, at) if at is not None else None
                what = {"direct": f"call at {at}" if at else "call, site not read",
                        "virtual": f"virtual call at {at}, it can land nowhere else",
                        "reference": f"loads a reference at {at}"}[k["kind"]]
                print(f"      {addr_label(image, k['pc_offset']):<9} {label(k)}  "
                      + dim(f"{k['library']}  {what}"))
        if c["calls"] is None:
            print(dim("  who calls them is not known here: there is no call graph"))
        elif not c["calls"]:
            print(dim("  no call or reference from outside Dart, Flutter and its own "
                      "libraries"))
        if hosts_here:
            n = len(hosts_here)
            print(f"  {heading('hosts')}  " + dim(
                f"{n} that a string of the snapshot states, by the form of the string"))
        for row in hosts_here:
            print(f"    {row['host']}")
            for st in row["strings"]:
                # A URL says more than its host. A name alone is the line above.
                shown = "" if st["value"] == row["host"] else f'"{st["value"]}"  '
                if not st["held_by"]:
                    print(f"      {shown}" + dim("in no pool slot, so no function is "
                                                 "shown to load it"))
                for h in st["held_by"]:
                    where = f"pool_0x{h['pool_offset']:x}"
                    if h["constant"] is not None:
                        where = f"inside {h['constant']}  {where}"
                    print(f"      {shown}" + dim(where))
                    for r in h["referenced_by"] or ():
                        print(f"        {addr_label(image, r['pc_offset']):<9} {label(r)}"
                              + (dim(f"  {r['library']}") if r["library"] else ""))
                    if h["referenced_by"] is None:
                        print(dim("        which functions load this slot is not known "
                                  "here"))
                    elif not h["referenced_by"]:
                        print(dim("        no function loads this slot by itself"))
        if c["callers_without_library"]:
            n, named = c["callers_without_library"], c["callers_without_library_named"]
            print(dim(f"  {n} call{'' if n == 1 else 's'} or reference"
                      f"{'' if n == 1 else 's'} from code the snapshot links to no "
                      f"library, {named} of them named"))
        if c["unnamed"]:
            n = c["unnamed"]
            print(dim(f"  {n} of its functions carr{'ies' if n == 1 else 'y'} no name"))
    import textwrap
    for n in notes:
        print()
        # Wrapped, so a note reads in a terminal and quotes into a document as it is.
        for ln in textwrap.wrap(n, 86):
            print(comment(f"// {ln}"))
    return EXIT_OK


def _xrefs_usage(args, message):
    if getattr(args, "json", False):
        return emit({"ok": False, "error": message}, EXIT_USAGE)
    error(message)
    return EXIT_USAGE


def _xrefs_miss(args, needle, kind, message, exact=None, unattributed=0,
                in_snapshot=0):
    if getattr(args, "json", False):
        result = {
            "ok": False,
            "pattern": needle,
            "kind": kind,
            "count": 0,
            "entries": [],
        }
        if kind == "string" and exact is not None:
            result["exact"] = exact
        if unattributed:
            result["unattributed"] = unattributed
        if in_snapshot:
            # Strings of the snapshot that match and no pool entry holds.
            result["in_snapshot"] = in_snapshot
        return emit(result, EXIT_MISS)
    error(message)
    return EXIT_MISS


def _xrefs_exact(args, kind, legacy):
    return getattr(args, "exact", False) if kind == "string" and not legacy else None


def _xrefs_pool_matches(pool, kind, needle, exact=False, fold=False):
    if kind == "pool":
        try:
            addr = int(needle.removeprefix("pool_"), 0)     # as typed, or as printed
        except (TypeError, ValueError):
            raise ValueError(f"invalid pool offset: {needle!r}")
        # Any slot answers with what it holds, labelled or not: the lifter prints an
        # unlabelled one as `pool_0x2d0`, and that offset has to be found here (#443).
        held = getattr(pool, "held", None)
        text = held.text(addr, pool.get(addr)) if held is not None else pool.get(addr)
        return ({addr: text} if text is not None else {}), addr

    if kind == "string":
        # A label is the string as printed (fill.quoted), so a pattern matches as typed
        # or as printed: escaping it the same way covers the raw spelling (#78, #83).
        from .fill import printable, quoted
        spellings = {needle, printable(needle), quoted(needle)[1:-1]}
        if exact:
            return (
                {
                    off: lab for off, lab in pool.items()
                    if any(lab in (n, f'"{n}"') for n in spellings)
                },
                None,
            )
        if fold:
            spellings = {n.lower() for n in spellings}
            return ({off: lab for off, lab in pool.items()
                     if any(n in lab.lower() for n in spellings)}, None)
        return (
            {off: lab for off, lab in pool.items() if any(n in lab for n in spellings)},
            None,
        )

    try:
        addr = int(needle, 0)
    except (TypeError, ValueError):
        addr = None

    if addr is not None:
        return {off: lab for off, lab in pool.items() if off == addr}, addr

    return {off: lab for off, lab in pool.items() if needle in lab}, None


def _xrefs_filter_class(fr, hdr, refs, class_name):
    from .program import build_program

    from .callgraph import owner_class
    from .disasm import same_name

    prog = build_program(fr, hdr)
    # Every class of that name, not the first: two libraries can each have a `Row`, and
    # each library has a `::` for its top-level functions, which is the class `xrefs`
    # prints for them. A private name counts with its library key or without.
    from .identifiers import spellings
    class_refs = set()
    for spelled in spellings(fr, class_name):
        class_refs = {k.ref for k in prog.classes
                      if k.name and same_name(spelled, k.name)}
        if class_refs:
            break
    if not class_refs:
        return None, 0

    # The class a PatchClass stands for is the owner, as `xrefs` names it.
    owner_by_ref = {
        ref: owner_class(fr, owner_ref)
        for ref, _name_ref, owner_ref, _kind_tag in fr.functions
    }

    filtered = {}
    unattributed = 0

    for off, ranges in refs.items():
        keep = []

        for cr in ranges:
            if cr.owner_ref < 0:
                unattributed += 1
                continue

            owner = owner_by_ref.get(cr.owner_ref)
            if owner is None:
                unattributed += 1
            elif owner in class_refs:
                keep.append(cr)

        if keep:
            filtered[off] = keep

    return filtered, unattributed


def _xrefs_entries(matches, refs, image, fr=None, sigs=None, held=None):
    from .disasm import va_of
    matched = None
    if sigs:
        from .signatures import library_for, match
        matched = match(image, fr, library_for(fr, sigs))
    who = _ref_namer(image, fr, matched)
    return [
        {
            "pool_offset": off,
            "entry": matches[off],
            **_gave_word(f"pool_0x{off:x}"),
            **({"holds": held.slot(off)} if held is not None else {}),
            "referenced_by": [
                {"pc_offset": cr.pc_offset, "va": va_of(image, cr.pc_offset),
                 "size": cr.size, **who(cr.pc_offset)}
                for cr in refs.get(off, ())
            ],
        }
        for off in sorted(matches)
        if refs.get(off)
    ]


_LIBRARY_KEY = re.compile(r"@\d+")


def _static_matches(statics, needle: str) -> tuple:
    """(words, shared): the words of the static table `needle` asks about, as (byte
    offset, `Class.field` or ""), and the shared statics it names, which are in another
    table. A number is a word of the table; a name is `Class.field` or the field alone,
    with or without the library keys (`_current` for `Zone._current@5048458`). A body
    prints one with no name as `THR.field_0x68.field_0x1231`, and that is its word."""
    printed = re.fullmatch(r"THR\.field_0x([0-9a-f]+)\.field_0x([0-9a-f]+)", needle)
    if printed and int(printed.group(1), 16) != statics.table:
        raise ValueError(f"{needle!r} is not in the table of the static fields, which "
                         f"is THR.field_0x{statics.table:x}")
    try:
        off = int(printed.group(2), 16) - 1 if printed else int(needle, 0)
    except ValueError:
        off = None
    if off is not None:
        if off < 0 or off % 8:
            raise ValueError(f"a word of the static table is a multiple of 8: {needle!r}")
        return [(off, statics.labels.get(off // 8, ""))], []

    def named(label):
        return needle in {label, _LIBRARY_KEY.sub("", label), label.rsplit(".", 1)[-1],
                          _LIBRARY_KEY.sub("", label.rsplit(".", 1)[-1])}
    return (sorted((fid * 8, label) for fid, label in statics.labels.items()
                   if named(label)),
            sorted(label for label in statics.shared_labels if label and named(label)))


def _xrefs_to_static(args, image, fr, needle) -> int:
    """`xrefs FILE field NAME`: the functions that read and that write a static field.

    Every static that goes by the name is listed with its word, so two classes of one
    name in two libraries stay two entries. A shared static is named and not searched:
    its id counts in the isolate group's table, which this scan does not read."""
    from .disasm import UnsupportedArch, va_of
    from .fields import recover_statics, static_xrefs
    asked = args.pattern or args.kind_or_pattern
    statics = recover_statics(image, fr)
    if statics.table is None:
        why = statics.refused or "no Thread layout for its release"
        return _xrefs_miss(args, asked, "field",
                           f"the statics of this binary are not read: {why}")
    try:
        words, shared = _static_matches(statics, needle)
        if not words and not shared:            # a name a reader gave one, `pinCache^`
            words, shared = _static_matches(statics, _spelled(needle, ("static",)))
    except ValueError as e:
        return _xrefs_usage(args, str(e))
    if not words and not shared:
        return _xrefs_miss(args, asked, "field",
                           f"nothing matching {asked!r}: no static field goes by that "
                           f"name{_given_to(asked)}")
    try:
        hits, unread = static_xrefs(image, statics.table)
    except UnsupportedArch as e:
        return _fail(e)
    who = _ref_namer(image, fr)
    ranges = image.all_ranges

    def refs(idx):
        return [{"pc_offset": cr.pc_offset, "va": va_of(image, cr.pc_offset),
                 "size": cr.size, **who(cr.pc_offset)}
                for cr in (ranges[i] for i in sorted(idx))]
    entries = [{"field": label or None, "word": off,
                **_gave_word(f"THR.field_0x{statics.table:x}.field_0x{off + 1:x}"),
                "read_by": refs(hits.get(off, ((), ()))[0]),
                "written_by": refs(hits.get(off, ((), ()))[1])}
               for off, label in words]
    if getattr(args, "json", False):
        return emit({"ok": True, "pattern": asked, "kind": "field",
                     "count": len(entries), "entries": entries, "shared": shared,
                     "table": statics.table, "unattributed_loads": unread})
    for e in entries:
        own = e["field"] or "its Field was not kept"
        own = _named_word(e, own) if e["field"] or "given" in e else f"({own})"
        print(comment(f"// static @0x{e['word']:x}  {own}"))
        _print_note(e)
        for what, key in (("read by", "read_by"), ("written by", "written_by")):
            if e[key]:
                print(comment(f"//   {what}"))
            for ref in e[key]:
                print(_ref_line(image, ref))
        if not e["read_by"] and not e["written_by"]:
            print(comment("//   no function reads or writes this word directly"))
    for label in shared:
        print(comment(f"// {label} is a shared static, in the isolate group's table: "
                      "its reads are not listed"))
    if unread:
        print(comment(f"// {unread} load{'' if unread == 1 else 's'} of the table in "
                      "this binary went to no word this scan could read"))
    return EXIT_OK


def _xrefs_reading(image, fr, kind, text) -> tuple:
    """(KIND, PATTERN) of what `xrefs` is asked for. A static and a pool slot that have
    no name are taken as a body prints them. A name a reader gave is taken with its mark
    before anything of the binary, and without it where the binary has nothing of that
    name (notes.Given.find)."""
    from .disasm import build_pool_map
    given, marked = _GIVEN[0], text.endswith("^")
    if given is None or not given.has(text):
        pass
    elif kind == "pool":
        text = _spelled(text, ("pool",))
    elif kind == "function" or kind is None and (marked or not _xrefs_pool_matches(
            build_pool_map(fr, getattr(image, "arch", None), image), None, text)[0]):
        if not _ranges(image, fr, text):
            text = _spelled(text, ("sel",) if kind else ("sel", "pool", "static"))
        elif marked:
            kind = "function"
    if kind is None and re.fullmatch(r"THR\.field_0x[0-9a-f]+\.field_0x[0-9a-f]+", text):
        kind = "field"
    elif kind is None and re.fullmatch(r"pool_0x[0-9a-f]+", text):
        kind = "pool"
    return kind, text


def cmd_xrefs(args) -> int:
    """Which functions load a string/pool entry, call a function, or read a static."""
    from .budget import shell_word
    from .disasm import (load_instructions, build_pool_map, pool_xrefs, addr_label,
                         va_of)

    kinds = ("string", "pool", "function", "field")
    exact = getattr(args, "exact", False)
    fold = getattr(args, "ignore_case", False)
    class_name = getattr(args, "class_name", None)

    if (getattr(args, "graph", False) or getattr(args, "dot", False)
            or getattr(args, "whole", False) or getattr(args, "depth", None) is not None
            or getattr(args, "direction", None) is not None
            or getattr(args, "limit", None) is not None):
        return _xrefs_graph(args)

    if args.kind_or_pattern is None:
        return _xrefs_usage(args, "xrefs needs a PATTERN or KIND PATTERN")

    legacy = args.pattern is None
    kind = None if legacy else args.kind_or_pattern
    needle = args.kind_or_pattern if legacy else args.pattern

    if legacy:
        if needle in kinds:
            return _xrefs_usage(
                args, f"xrefs kind {needle!r} needs a PATTERN"
            )
        if exact:
            return _xrefs_usage(
                args, "--exact requires an explicit string kind"
            )
    else:
        if kind not in kinds:
            word = shell_word(needle)
            file = ("" if not needle.endswith(".dart") else
                    f". What a source file declares: `decompile FILE {word}`, and with "
                    f"its callers `functions FILE -l {word}`")
            return _xrefs_usage(
                args,
                f"invalid xrefs kind {kind!r}; choose string, pool, function, "
                f"or field{file}",
            )
        if exact and kind != "string":
            return _xrefs_usage(
                args, "--exact is only valid with xrefs kind string"
            )
        if fold and (exact or kind != "string"):
            return _xrefs_usage(
                args, "--ignore-case is only valid with xrefs kind string, without "
                      "--exact")
        if class_name and kind in ("function", "field"):
            return _xrefs_usage(
                args, f"--class is not supported for {kind} xrefs"
            )

    try:
        image, fr, hdr = _load(args)
    except JadartError as e:
        return _fail(e)

    asked = needle
    kind, needle = _xrefs_reading(image, fr, kind, needle)
    legacy = kind is None

    if kind == "field":
        return _xrefs_to_static(args, image, fr, needle)

    if kind in (None, "function"):
        from .dispatch import spelled_in
        if spelled_in(needle):
            return _xrefs_to_selector(args, image, fr, hdr, needle)

    if kind == "function":
        rc = _xrefs_to_function(args, image, fr, needle)
        return rc if rc is not None else _xrefs_miss(
            args,
            asked,
            "function",
            f"nothing matching {asked!r}: "
            f"no function goes by that name or address{_given_to(asked)}",
        )

    pool = build_pool_map(fr, getattr(image, "arch", None), image)

    try:
        matches, addr = _xrefs_pool_matches(pool, kind, needle, exact, fold)
    except ValueError as e:
        return _xrefs_usage(args, f"{e}{_given_to(asked)}")

    if not matches and legacy:
        rc = _xrefs_to_function(args, image, fr, needle)
        if rc is not None:
            print(comment("// resolved as function"), file=sys.stderr)
            return rc

    resolved_kind = (
        kind if kind is not None else "pool" if addr is not None else "string"
    )
    pattern = None
    if not matches and resolved_kind == "string" and not exact:
        # Not there as typed: `login|auth` (pattern.py). `^` and `$` are about the string
        # and not about the quotes a label prints it in.
        pattern = expression(needle, fold)
        if pattern is not None:
            matches = {off: lab for off, lab in pool.items() if pattern.search(
                lab[1:-1] if lab[:1] == lab[-1:] == '"' else lab)}

    if not matches:
        # Only the form with no KIND goes on to look for a function.
        tail = ", and no function goes by that name or address" if legacy else ""
        held = 0
        if resolved_kind == "string":
            # `strings` lists every string of the snapshot, the pool holds only the
            # ones code loads by itself. Say which of the two the miss is.
            is_hit = ((lambda v: v == needle) if exact else (
                lambda v: bool(having([v], needle, lambda s: (s,), fold)[0])))
            try:
                # The list `strings` prints, read the way it reads it.
                listed = walk_isolate(args.libapp, full=True)["strings"]
            except JadartError:
                listed = ()
            held = len({v for v in listed if is_hit(v)})
        if held:
            tail += (f". `strings -g` lists {held} string{'' if held == 1 else 's'} of "
                     f"the snapshot that match{'es' if held == 1 else ''}, but none "
                     f"is a pool entry, so no code loads one by itself: such a string "
                     f"is a name, or part of another object such as a constant")
        cased = (0 if exact or fold or resolved_kind != "string" else
                 in_another_case(pool.values(), needle, lambda lab: (lab,)))
        if cased:
            tail += f". In another case {cased} {'does' if cased == 1 else 'do'} (-i)"
        return _xrefs_miss(
            args,
            asked,
            resolved_kind,
            f"nothing matching {asked!r}: no ObjectPool entry holds it{tail}",
            exact=_xrefs_exact(args, resolved_kind, legacy),
            in_snapshot=held,
        )

    refs = pool_xrefs(image, matches)
    # A matching entry no code loads directly is still in the pool: a closure, or a value
    # built at runtime, can reach it without a load this scan sees. The listing keeps to
    # the entries with loads and reports the others apart (#62).
    #
    # `xrefs pool` says what the slot holds in `-j` as well (#443); the other kinds do
    # not.
    held = getattr(pool, "held", None) if resolved_kind == "pool" and not legacy else None
    unloaded = [{"pool_offset": off, "entry": matches[off],
                 **_gave_word(f"pool_0x{off:x}"),
                 **({"holds": held.slot(off)} if held is not None else {})}
                for off in sorted(matches) if not refs.get(off)]

    if legacy:
        print(comment(f"// resolved as {resolved_kind}"), file=sys.stderr)

    unattributed = 0
    if class_name:
        refs, unattributed = _xrefs_filter_class(
            fr, hdr, refs, class_name
        )
        if refs is None:
            return _xrefs_miss(
                args,
                needle,
                resolved_kind,
                f"class {class_name!r} was not found",
                exact=_xrefs_exact(args, resolved_kind, legacy),
            )

    entries = _xrefs_entries(matches, refs, image, fr, getattr(args, "sigs", None),
                             held)

    if not entries and unloaded and not class_name:
        if getattr(args, "json", False):
            result = {"ok": True, "pattern": asked, "kind": resolved_kind, "count": 0,
                      "entries": []}
            if resolved_kind == "string" and not legacy:
                result["exact"] = exact
            result["unloaded"] = unloaded
            return emit(result)
        print(comment(_xrefs_unloaded_note(len(unloaded), alone=True)))
        for u in unloaded:
            word = _named_word(u, f"pool_0x{u['pool_offset']:x}")
            print(comment(f"// {word}  {u['entry']}"))
            _print_note(u)
        return EXIT_OK

    if not entries:
        if class_name and unattributed:
            message = (
                f"{unattributed} matching reference"
                f"{'' if unattributed == 1 else 's'} could not be "
                f"attributed to class {class_name!r}"
            )
        elif class_name:
            message = (
                f"nothing matching {needle!r} is referenced by "
                f"class {class_name!r}"
            )
        else:
            message = f"nothing matching {needle!r} was referenced"

        return _xrefs_miss(
            args,
            needle,
            resolved_kind,
            message,
            exact=_xrefs_exact(args, resolved_kind, legacy),
            unattributed=unattributed if class_name else 0,
        )

    if getattr(args, "json", False):
        result = {
            "ok": True,
            "pattern": asked,
            **_read_as(pattern is not None),
            "kind": resolved_kind,
            "count": len(entries),
            "entries": entries,
        }
        if resolved_kind == "string" and not legacy:
            result["exact"] = exact
        if class_name:
            result["unattributed"] = unattributed
        if unloaded and not class_name:
            result["unloaded"] = unloaded
        return emit(result)

    if pattern is not None:
        print(comment(f"// read as a {READ_AS}: no entry has {asked!r} in it as typed"))
    for entry in entries:
        word = _named_word(entry, f"pool_0x{entry['pool_offset']:x}")
        print(comment(f"// {word}  {entry['entry']}"))
        _print_note(entry)
        for ref in entry["referenced_by"]:
            print(_ref_line(image, ref))

    if class_name and unattributed:
        print(
            dim(
                f"    {unattributed} reference"
                f"{'' if unattributed == 1 else 's'} could not be "
                "attributed to a class"
            )
        )
    if unloaded and not class_name:
        print(comment(_xrefs_unloaded_note(len(unloaded), alone=False)))

    return EXIT_OK


def _xrefs_unloaded_note(n, alone):
    """What to say about matching pool entries no code loads directly."""
    what = "1 matching entry" if n == 1 else f"{n} matching entries"
    it = "it" if n == 1 else "them"
    if alone:
        return (f"// {what} in the ObjectPool, and no code loads "
                f"{'it' if n == 1 else 'any of them'} directly: a closure or a value "
                f"built at runtime can still reach {it}")
    return (f"// and {what} no code loads directly (a closure or a value built at "
            f"runtime can still reach {it}); -j lists {it} under \"unloaded\"")


# ------------------------------------------------------ what a reader gives (notes.py)

def _notes_file(args, src):
    """The file that holds what a reader gave this binary (notes.py), or None. Where
    nobody gave anything, this reads the names in one directory and nothing else: the
    binary is hashed only when a file made for its length is there."""
    at = getattr(args, "notes_at", None)
    if at is not None or src is None:
        return at or None
    named = getattr(args, "notes", None) or os.environ.get("JADART_NOTES") or ""
    if getattr(args, "no_notes", False) or named.strip().lower() in (
            "0", "off", "no", "false"):
        return None
    if named and not os.path.isdir(named):
        return os.path.abspath(named) if os.path.exists(named) else None
    where = named
    if not where:
        base = os.environ.get("XDG_DATA_HOME") or ""
        if not os.path.isabs(base):
            base = os.path.join(os.path.expanduser("~"), ".local", "share")
        where = os.path.join(base, "jadart", "notes")
    try:
        if not os.path.isabs(where) and not named or not any(
                n.startswith(f"{len(src.data)}-") for n in os.listdir(where)):
            return None
    except OSError:
        return None
    from .notes import file_name
    path = os.path.join(os.path.abspath(where), file_name(src))
    return path if os.path.exists(path) else None


def _read_notes(args, src) -> None:
    """Before a command runs: read what a reader gave its binary. The commands that
    write the file read it themselves."""
    _NOTES[0] = _GIVEN[0] = None
    if src is None or args.command in ("rename", "note", "notes"):
        return
    path = _notes_file(args, src)
    if path:
        from .notes import read
        _NOTES[0] = read(path, src) or None


def _notes_note() -> str:
    """What a command says about entries of the notes it could not use, or ""."""
    n = _NOTES[0].unused if _NOTES[0] is not None else 0
    return n and (f"{n} of the notes {'is' if n == 1 else 'are'} not used: `jadart "
                  "notes` says which and why") or ""


def _given_to_builds(args, sides) -> dict:
    """{side: what a reader gave it (notes.Given)} for the two builds of a comparison.
    Each has a file of its own, so one that --notes names is of one of them."""
    out, fits, other = {}, False, None
    for side in sides:
        path = _notes_file(args, side.src)
        if path:
            from .notes import OtherBinary, read
            try:
                got = read(path, side.src)
            except OtherBinary as e:
                other = e
                continue
            fits = True
            if got:
                out[side] = got.on(side.image, side.fr, side.hdr)
                if got.unused:
                    _NOTES[0] = got         # said at the end, as for every command
    if other is not None and not fits:
        raise other
    return out


def _ranges(image, fr, text) -> list:
    """disasm.named_ranges for a name off the command line, which can be a given one."""
    from .disasm import named_ranges
    given = _GIVEN[0]
    return named_ranges(image, fr, text) if given is None else given.find(text)


def _spelled(text, kinds=("sel", "pool", "static")):
    """`text` off the command line, or where a reader gave that name to one thing of
    `kinds`, what the output prints for it without the name."""
    return text if _GIVEN[0] is None else _GIVEN[0].spelled(text, kinds)


def _given_to(text) -> str:
    """What to add to a message that nothing goes by the name `text`: what a reader gave
    it to, where that is of a kind the command does not take."""
    return "" if _NOTES[0] is None else _NOTES[0].holder(text)


def _called(pc, name="") -> str:
    """What a row of a listing calls the function at `pc`, whose name is `name`."""
    return name if _GIVEN[0] is None else _GIVEN[0].label(pc, name)


def _gave(pc, whole=False) -> dict:
    """The fields of a `-j` record that hold what a reader gave the function at `pc`."""
    return {} if _GIVEN[0] is None else _GIVEN[0].record(pc, whole)


def _gave_word(word) -> dict:
    """`_gave` for a selector, a static or a pool slot, by what the output prints for it
    where it has no name."""
    return {} if _GIVEN[0] is None else _GIVEN[0].record_word(word)


def _named_word(rec, word) -> str:
    """`word`, behind the given name in `rec`, a `_gave_word`, if there is one."""
    return f"{rec['given']} ({word})" if "given" in rec else word


def _print_note(rec) -> None:
    if "note" in rec:
        print("\n".join(map(comment, _GIVEN[0].comment(rec["note"]))))


def _note_command(args, work) -> int:
    """Run `work(notes module, the file, Given)` for a command that reads or writes
    the notes, and answer what it raises: a target that names nothing is a miss,
    anything else of the file or the binary a failure."""
    from . import notes
    from .disasm import load_instructions
    try:
        path = notes.place(args, args.libapp)
        image, fr, hdr = load_instructions(args.libapp)
        return work(notes, path, notes.read(path, args.libapp).on(image, fr, hdr))
    except notes.Missing as e:
        if _JSON[0]:
            return _json_error(e, EXIT_MISS)
        error(e)
        return EXIT_MISS
    except JadartError as e:
        return _fail(e)


def _note_set(args, name, note) -> int:
    def work(notes, path, given):
        keys = given.target(args.target, line=name is None)
        said = given.check(keys, name)
        made = not given.notes.exists
        before, after = notes.set_entry(path, args.libapp, keys, name, note,
                                        getattr(args, "add", False))
        row = notes.after(given, keys, before, after)
        if _JSON[0]:
            return emit({"ok": True, "file": path, **row,
                         **({"notes": said} if said else {})})
        for line in notes.told(row, note is not None) + said + (
                [f"kept in {shown_path(path)}"] if made else []):
            print(comment(f"// {line}"))
        return EXIT_OK
    return _note_command(args, work)


def cmd_rename(args) -> int:
    """Give what a target names a name of the reader's, kept in the notes file."""
    return _note_set(args, args.name, None)


def cmd_note(args) -> int:
    """Put a comment of the reader's on a target, kept in the notes file."""
    text = sys.stdin.read() if args.text == "-" else args.text
    return _note_set(args, None, text.strip("\n"))


def _notes_port(args, got, left_line) -> int:
    """Say what `notes OLD --port NEW` carried over, and what it left and why."""
    count = {k: len(got[k]) for k in ("carried", "same", "left")}
    code = EXIT_OK if count["carried"] or count["same"] else EXIT_MISS
    lines = got.pop("lines")
    if _JSON[0] and not args.export:
        return emit({"ok": code == EXIT_OK, "old": args.libapp.label, **got}, code)
    out = sys.stdout
    if args.export:                   # the file is what is asked for, so the rest is said
        out = sys.stderr
        sys.stdout.write("\n".join(lines) + "\n")
    said = (f"// {_count(count['carried'], 'entry', 'entries')} carried over, "
            f"{count['same']} there before, {count['left']} left")
    print(comment(said + (f"; {shown_path(got['file'])}" if got["file"] else "")),
          file=out)
    for row in got["left"]:
        print(left_line(row), file=out)
    return code


def cmd_notes(args) -> int:
    """List what a reader gave this binary, or remove, take in, write out or carry over
    to the next build entries of it."""
    def work(notes, path, given):
        if args.port:
            return _notes_port(args, notes.port(args, given), notes.left_line)
        src, done, changed = args.libapp, None, []
        if args.remove:
            keys = [given.target(t, line=True) for t in args.remove]
            done = {"removed": len(notes.remove(path, src, keys))}
        elif args.take:
            try:
                text = (sys.stdin.read() if args.take == "-" else
                        open(args.take, encoding="utf-8").read(notes.FILE_MAX))
            except (OSError, ValueError) as e:
                raise InputError(f"{shown_path(args.take)}: cannot be read "
                                 f"({getattr(e, 'strerror', None) or e})") from None
            done, changed = notes.set_many(path, src,
                                           notes.taken_in(text, given, args.take))
        if done is not None:
            given = notes.read(path, src).on(given.image, given.fr, given.hdr)
        if args.export:
            sys.stdout.write("\n".join(given.notes.lines()) + "\n")
            return EXIT_OK
        rows = [r for r in notes.listing(given)
                if not args.filter or notes.holds(r, args.filter)]
        code = EXIT_OK if any((done or {"rows": rows}).values()) else EXIT_MISS
        if _JSON[0]:
            return emit({"ok": code == EXIT_OK, "file": path,
                         "sha256": given.notes.sha, **(done or {}),
                         **({"changes": [{"before": a, "after": b}
                                         for a, b in changed]} if changed else {}),
                         "count": len(rows), "entries": rows}, code)
        if done:
            print(comment("// " + ", ".join(f"{n} {w}" for w, n in done.items())))
        for a, b in changed:
            print(comment(f"//   {given.shown(a)}: {notes.put_short(a)} -> "
                          f"{notes.put_short(b)}"))
        print(comment(f"// {_count(len(rows), 'entry', 'entries')} in "
                      f"{shown_path(path)}"))
        for r in rows:
            first, *more = notes.row_lines(r)
            print("\n".join([first, *map(comment, more)]))
        return code
    return _note_command(args, work)


#: The commands a server does not answer. `export` writes a tree to a path that is
#: relative to the caller's directory; `serve` and `mcp` are the servers; the three that
#: write a reader's notes name their file by the caller's own directory and environment.
_UNSERVED = ("export", "serve", "mcp", "rename", "note", "notes")


def _servable(args) -> bool:
    """Whether a `jadart serve` process may answer this command line (serve.py)."""
    return bool(getattr(args, "libapp", None)
                and getattr(args, "command", None) not in _UNSERVED
                and not getattr(args, "sigs", None))


def _answer(parser, argv, src, color, room):
    """Run one command line a client sent, inside the server, on the server's copy of the
    binary. Returns its exit code, or None for a line this server does not take. The
    parser and `_run` are the ones a process answering for itself uses.

    `room` is how many calls deep the client could have gone from where it would have
    run the command. Tier 3 prints a body flat when its recursion runs out, and the
    server stands a few frames deeper, so the recursion limit moves by the difference
    and the output is the same."""
    _JSON[0] = False                  # a line refused here is the client's to refuse
    try:
        asked = parser.parse_args(argv)
    except SystemExit:
        return None                   # the client parsed it first, so not its line
    if not _servable(asked):
        return None
    return _run_with(asked, src, color, room)


def _run_with(asked, src, color, room, say_member=True):
    """`_run` in a server, with the colours of the process that asked and as many calls
    left as it had (`_answer`)."""
    from .serve import headroom
    console.force(*color)
    _JSON[0] = bool(getattr(asked, "json", False))
    limit = sys.getrecursionlimit()
    try:
        # One more than the difference: `_run` is called from here, and from `main`
        # in the client, where `_ask_server` measured one call below `main`.
        sys.setrecursionlimit(limit + room - headroom() + 1)
        return _run(asked, src, say_member)
    finally:
        sys.setrecursionlimit(limit)


def cmd_serve(args) -> int:
    """Hold one binary and answer commands about it until stopped (#352)."""
    from .serve import serve
    parser = build_parser()
    try:
        return serve(args.libapp, args.socket, args.idle,
                     lambda argv, src, color, room: _answer(parser, argv, src,
                                                            color, room))
    except JadartError as e:
        return _fail(e)


def cmd_mcp(args) -> int:
    """Answer a client of the Model Context Protocol on stdin and stdout until it
    leaves."""
    from .mcp import serve
    try:
        return serve(args.files, args.root, args.out, args.timeout, args.max_open)
    except JadartError as e:
        return _fail(e)


def cmd_verify(args) -> int:
    """Run the acceptance gates, which say whether this snapshot is parsed with the
    right grammar."""
    from .verify import verify_file
    try:
        rep = verify_file(args.libapp)
    except JadartError as e:
        return _fail(e)

    if getattr(args, "json", False):
        return emit({"ok": rep.supported, "epoch": rep.epoch, "target": str(rep.arch),
                     "gates": [{"gate": g.gate, "tier": g.tier, "status": g.status,
                                "passed": g.passed, "checks": g.checks,
                                "detail": g.detail, "skipped": g.skipped}
                               for g in rep.gates],
                     "passed": sum(1 for g in rep.gates if g.passed and not g.skipped),
                     "failed": [g.gate for g in rep.gates
                                if not g.passed and not g.skipped]},
                    EXIT_OK if rep.supported else EXIT_MISS)

    print(rep.render(verbose=getattr(args, "verbose", False)))
    return EXIT_OK if rep.supported else EXIT_MISS


# ----------------------------------------------------------------- version

def _version_text() -> str:
    """The text of `--version`: the tool version and the epochs, which decide whether a
    given libapp.so can be opened at all.

    versions.py exports only known_hashes(), so the epoch table is read directly. With
    getattr, `--version` still works if that private name moves.
    """
    from . import __version__, versions

    lines = [f"jadart {__version__}"]
    table = getattr(versions, "_EPOCHS", None)
    if not table:
        return lines[0]

    def release_order(ep):
        # Sort by release number: as strings, 3.10 comes before 3.4.
        return [int(part) for part in ep.dart.split(".") if part.isdigit()]

    supported, identified = [], []
    for h, ep in sorted(table.items(), key=lambda kv: release_order(kv[1])):
        row = f"  {ep.name:<19} dart {ep.releases or ep.dart:<17} {h[:8]}"
        if ep.grammars:
            grammars = ", ".join(f"{w * 8}-bit {'compressed' if c else 'uncompressed'}"
                                 for w, c in sorted(ep.grammars))
            supported.append(f"{row}  {grammars}")
        else:
            identified.append(row)
    if supported:
        lines += ["", f"supported epochs ({len(supported)}), oldest first:"] + supported
    if identified:
        lines += ["", "identified, no validated cluster grammar yet:"] + identified
    return "\n".join(lines)


class _VersionAction(argparse.Action):
    """Like argparse's built-in version action, but the text is built on demand so
    every other command avoids importing versions.py just to build the parser."""

    def __init__(self, option_strings, dest=argparse.SUPPRESS, help=None):
        super().__init__(option_strings=option_strings, dest=dest,
                         default=argparse.SUPPRESS, nargs=0, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        print(_version_text())
        parser.exit(EXIT_OK)


# ----------------------------------------------------------------- parser

def _seconds(text) -> float:
    """How long to wait for a server: a number of seconds above 0, at most a day."""
    import math
    try:
        value = float(text)
    except (TypeError, ValueError):
        value = math.nan
    if not 0 < value <= 86400:        # false for nan as well
        raise argparse.ArgumentTypeError(f"is {text!r}, not a time in seconds from "
                                         f"above 0 to 86400")
    return value


def _jobs(text) -> int:
    """How many processes `export` may decompile with."""
    try:
        value = int(text)
    except (TypeError, ValueError):
        value = 0
    if value < 1:
        raise argparse.ArgumentTypeError(f"is {text!r}, not a number of processes from 1")
    return value


def _minutes(text) -> float:
    """How long a server may sit idle: minutes, 0 for no limit, at most a year."""
    import math
    try:
        value = float(text)
    except (TypeError, ValueError):
        value = math.nan
    if not 0 <= value <= 525600:      # false for nan as well, and for inf
        raise argparse.ArgumentTypeError(f"is {text!r}, not a time in minutes from 0 "
                                         f"(no limit) to 525600")
    return value


def _characters(text) -> int:
    """How long an answer may be (budget.py)."""
    from .budget import LEAST
    try:
        value = int(text)
    except (TypeError, ValueError):
        value = 0
    if value < LEAST:
        raise argparse.ArgumentTypeError(f"is {text!r}, not a number of characters "
                                         f"from {LEAST}")
    return value


def _context_budget(text) -> int:
    """How long an answer of `context` may be, 0 for no bound."""
    from .context import LEAST
    try:
        value = int(text)
    except ValueError:
        value = -1
    if value and value < LEAST:
        raise argparse.ArgumentTypeError(f"is {text!r}, not a number of characters "
                                         f"from {LEAST}, or 0 for no bound")
    return value


def _line_range(text) -> tuple:
    """Which lines of an answer to print: (first, last), last None for the end."""
    from .budget import parse_lines
    try:
        return parse_lines(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"is {text!r}, not a range of lines such as "
                                         f"120:180, 120: or :180") from None


class _Parser(argparse.ArgumentParser):
    """An ArgumentParser whose refusal of a command line is a JSON document when the
    line asks for JSON, as every other failure is."""

    def error(self, message):
        if not _JSON[0]:
            super().error(message)
        _write_json({"ok": False, "error": f"{self.prog}: {message}",
                     "type": "UsageError", "exit": EXIT_USAGE})
        self.exit(EXIT_USAGE)


#: Stands for a `--` that is a word of its own, in _Command. No command line can hold it.
_DASHES = "\0--"


class _Command(_Parser):
    """The parser of one command. The first `--` of a line ends the options, and another
    one after it is a name like any other. argparse took one from the words of every
    argument until Python 3.12.5: the name in `lift FILE -- --` was an empty list, and
    `selectors FILE -- --` was read as no selector at all."""

    def parse_known_args(self, args=None, namespace=None):
        args = list(sys.argv[1:] if args is None else args)
        if args.count("--") < 2:
            return super().parse_known_args(args, namespace)

        def back(value):
            if isinstance(value, list):
                return [back(v) for v in value]
            return "--" if value == _DASHES else value
        first = args.index("--") + 1
        out, rest = super().parse_known_args(
            args[:first] + [_DASHES if a == "--" else a for a in args[first:]],
            namespace)
        for name, value in list(vars(out).items()):
            setattr(out, name, back(value))
        return out, back(rest)


def _flag_first(argv: list) -> list:
    """`-g -i login` as `-i -g login`. grep takes its flags in any order, so they are
    typed that way, and -g would be refused for having no text behind it."""
    out = list(argv)
    for k in range(len(out) - 2):
        if out[k] == "--":
            break
        if (out[k] in ("-g", "--grep", "-f", "--filter")
                and out[k + 1] in ("-i", "--ignore-case")):
            out[k], out[k + 1] = out[k + 1], out[k]
    return out


def _asks_json(argv) -> bool:
    """Whether a command line that has not been parsed yet carries `-j` or `--json` as
    a word of its own, before any `--`."""
    for a in argv:
        if a == "--":
            return False
        if a in ("-j", "--json"):
            return True
    return False


def _common() -> argparse.ArgumentParser:
    """Options accepted both before and after the command word.

    default=SUPPRESS is required. A subparser writes its own defaults over what the
    top-level parser already stored, so without it `jadart --color never info x` would
    lose the flag. SUPPRESS leaves the attribute unset unless it is typed.
    """
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--color", choices=("auto", "always", "never"),
                   default=argparse.SUPPRESS, metavar="WHEN",
                   help="colourise output: auto (default, only on a tty), always, never")
    p.add_argument("-j", "--json", action="store_true", default=argparse.SUPPRESS,
                   help="emit JSON on stdout instead of a report, for scripting. Errors "
                        "become JSON too, so a caller never has to read stderr")
    p.add_argument("--server", default=argparse.SUPPRESS, metavar="SOCKET",
                   help="ask the `jadart serve` process listening on SOCKET, which keeps "
                        "this binary loaded, and print its answer: the same bytes, "
                        "without the setup. Falls back to answering here, with a line "
                        "on stderr, when it cannot. JADART_SERVER sets it for every "
                        "command")
    p.add_argument("--no-cache", action="store_true", default=argparse.SUPPRESS,
                   help="neither read nor write the tables kept on disk between "
                        "commands on one binary (under ~/.cache/jadart, or "
                        "JADART_CACHE_DIR). JADART_CACHE=0 does it for every command")
    p.add_argument("--server-wait", type=_seconds, default=argparse.SUPPRESS,
                   metavar="SECONDS",
                   help="how long to wait for the server's answer before answering "
                        "here instead (default 10). JADART_SERVER_WAIT sets it for "
                        "every command")
    p.add_argument("--notes", default=argparse.SUPPRESS, metavar="PATH",
                   help="the file of names and comments a reader gave this binary "
                        "(`jadart rename`, `note`), or a directory with one file for "
                        "each binary. Default JADART_NOTES, else "
                        "~/.local/share/jadart/notes. A given name ends in ^")
    p.add_argument("--no-notes", action="store_true", default=argparse.SUPPRESS,
                   help="print what the binary says alone, with no given name or "
                        "comment. JADART_NOTES=0 does it for every command")
    # What a client found, for the server that answers it: a file, or "" for none.
    p.add_argument("--notes-at", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    return p


def _add(sub, common, name: str, summary: str) -> argparse.ArgumentParser:
    p = sub.add_parser(name, parents=[common], help=summary, description=summary)
    p.add_argument("libapp", metavar="<libapp.so>",
                   help="an APK, an IPA, a directory, libapp.so, or the iOS App binary")
    return p


def _load(args):
    """load_instructions for a command, with the identifiers a `--sigs` library
    recovers on an obfuscated build put in place (signatures.with_identifiers)."""
    from .disasm import load_instructions
    image, fr, hdr = load_instructions(args.libapp)
    sigs = getattr(args, "sigs", None)
    if sigs:
        from .signatures import with_identifiers
        fr = with_identifiers(args.libapp, image, fr, hdr, sigs,
                              getattr(args, "sigs_any_release", False))
    if _NOTES[0] is not None:
        _GIVEN[0] = _NOTES[0].on(image, fr, hdr)
    return image, fr, hdr


def _add_fold(p, always: bool = False) -> None:
    """The option of grep that is typed without asking whether there is one. `always` is
    for a command that never tells case apart, and takes it all the same."""
    p.add_argument("-i", "--ignore-case", action="store_true",
                   help="do not tell upper from lower case" + (
                       ", which this command never does" if always else ""))


def _add_sigs(p) -> None:
    """The --sigs option, for the commands that render function names."""
    p.add_argument("--sigs", metavar="FILE",
                   help="name library code by matching its shape against a signature "
                        "file built with `jadart signatures`. Matched names end in ~ "
                        "because they are inferred from another binary, not read from "
                        "this one. Worth it on --obfuscate builds, where the names are "
                        "genuinely absent. On such a build the file also names "
                        "identifiers: classes and arguments that two or more "
                        "functions shared with a reference agree on")
    p.add_argument("--sigs-any-release", action="store_true",
                   help="let a reference of another Dart or Flutter release than this "
                        "app name its identifiers. Without this such a reference only "
                        "names library functions")


def build_parser() -> argparse.ArgumentParser:
    common = _common()
    ap = _Parser(
        prog="jadart", parents=[common],
        description="Reverse-engineering toolkit for Flutter/Dart AOT snapshots.",
        epilog=_EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action=_VersionAction,
                    help="print the tool version and the format epochs it can parse")
    sub = ap.add_subparsers(title="commands", metavar="<command>", dest="command",
                            required=True, parser_class=_Command)

    p = _add(sub, common, "info", "header, epoch, target and object counts")
    p.add_argument("--lenient", action="store_true",
                   help="do not fail on an unknown format epoch (unsafe)")
    p.set_defaults(func=cmd_info)

    p = _add(sub, common, "export", "decompile the whole binary to a source tree")
    p.add_argument("-o", "--out", default="jadart-out", metavar="DIR",
                   help="output directory (default jadart-out)")
    p.add_argument("--replace", action="store_true",
                   help="write over an earlier export in DIR; only the files an export "
                        "writes are removed")
    p.add_argument("-t", "--tier", type=int, choices=(1, 2, 3), default=3,
                   help="1 machine code, 2 control flow, 3 pseudo-Dart (default)")
    p.add_argument("-a", "--app", action="store_true",
                   help="only the app's own libraries, skipping dart: and package:flutter")
    p.add_argument("-q", "--quiet", action="store_true", help="no progress output")
    p.add_argument("--jobs", type=_jobs, metavar="N",
                   help="the most processes to decompile with (default one per CPU, up "
                        "to 64 and to a quarter of the memory); the output is the same")
    p.add_argument("--dart", action="store_true", help=_DART_HELP)
    p.add_argument("--index", action="store_true",
                   help="write index.txt too: one line for each function with its "
                        "address, file and line, size, callers and callees by count, "
                        "behaviours and strings")
    _add_sigs(p)
    p.set_defaults(func=cmd_export)

    p = _add(sub, common, "libraries", "libraries the snapshot was built from")
    p.add_argument("-g", "--grep", metavar="STR", help="keep only matching urls")
    _add_fold(p)
    p.add_argument("-a", "--app", action="store_true",
                   help="hide dart: and package:flutter libraries")
    p.add_argument("--packages", action="store_true",
                   help="one line for each package instead of each library, the app's "
                        "own first: the one whose library declares main")
    p.set_defaults(func=cmd_libraries)

    p = _add(sub, common, "classes", "Tier 0 class and member skeleton")
    p.add_argument("-f", "--filter", metavar="STR", help="keep only matching names")
    _add_fold(p)
    p.add_argument("-l", "--library", metavar="URL",
                   help="keep only classes declared in a matching library")
    p.add_argument("-v", "--verbose", action="store_true", help="show the owning library")
    _add_sigs(p)
    p.set_defaults(func=cmd_classes)

    p = _add(sub, common, "functions", "every function in the image, with call counts")
    p.add_argument("-f", "--filter", metavar="STR", help="keep only matching names")
    _add_fold(p, always=True)
    p.add_argument("-l", "--library", metavar="URL",
                   help="keep only functions owned by a matching library")
    p.add_argument("-s", "--sort", choices=("addr", "size", "callers", "name"),
                   help="order (default addr; with --uses, the nearest use first)")
    p.add_argument("--uses", action="append", metavar="TEXT",
                   help="keep only functions that load a string or a constant with TEXT "
                        "in it, or call a function so named. Give it again for "
                        "functions that use both")
    p.add_argument("--depth", type=int, metavar="N",
                   help="with --uses: count what the functions it calls use, up to N "
                        "direct calls away (default 0)")
    p.add_argument("-n", "--limit", type=int, default=200, metavar="N",
                   help="show at most N (default 200; 0 for all)")
    p.add_argument("--named", action="store_true", help="only functions with a name")
    p.add_argument("--anonymous", action="store_true",
                   help="only the ones with no name, which is what is left after a match "
                        "pass and therefore where an app's own code is")
    p.add_argument("--called", action="store_true",
                   help="only functions something calls directly")
    p.add_argument("--virtual", action="store_true",
                   help="only functions a call through the dispatch table may land on")
    p.add_argument("-v", "--verbose", action="store_true", help="show the owning library")
    _add_sigs(p)
    p.set_defaults(func=cmd_functions)

    p = sub.add_parser("diff", parents=[common],
                       help="what changed between two builds of one app",
                       description="Match the functions of two builds of one app and "
                                   "list the pairs shown to differ, the pairs that "
                                   "could not be shown either way, the functions only "
                                   "OLD has and the ones only NEW has. A pair is made "
                                   "by a qualified name both builds have once, by code "
                                   "no other function has, or by where it sits (a call "
                                   "site, an owner, a dispatch table entry); identical "
                                   "code nothing pairs is a look-alike group. Unchanged "
                                   "is a proof: every word is the same and every "
                                   "operand that moves is shown equal, a call by its "
                                   "partner, a pool slot by its content, a static "
                                   "field by its partner and its first value. A call "
                                   "through the dispatch table is compared by the "
                                   "offset it carries: what the two tables hold is "
                                   "compared apart and printed on its own line. "
                                   "Changed is a difference that "
                                   "was read, with the reason code, call, pool or "
                                   "static, and only for a pair made by name or by "
                                   "code. Unchanged by position is the same "
                                   "instructions resting on a class or field taken by "
                                   "its number, which two versions of an app need not "
                                   "share. Undecided is none of these. arm64 only.")
    p.add_argument("old", metavar="<old>",
                   help="the earlier build: libapp.so, APK or IPA")
    p.add_argument("new", metavar="<new>", help="the later build")
    p.add_argument("-f", "--filter", metavar="STR",
                   help="list only functions whose name in either build matches")
    p.add_argument("-a", "--app", action="store_true",
                   help="list only functions declared outside dart: and "
                        "package:flutter, as `libraries -a` does; the first line says "
                        "how many each list leaves out")
    p.add_argument("--only", choices=("changed", "undecided", "added", "removed",
                                      "unchanged", "position", "lookalike"),
                   help="list only one group: changed, undecided, added, removed, "
                        "lookalike, unchanged, or position (paired by position "
                        "alone); the last two are where a function of OLD went in NEW")
    p.add_argument("-n", "--limit", type=int, default=50, metavar="N",
                   help="list at most N of each (default 50; 0 for all)")
    p.add_argument("--body", action="store_true",
                   help="also diff the two tier 3 bodies of the changed functions "
                        "listed, the first 5 of them and 200 lines of each. Narrow "
                        "with -f. Needs capstone, which nothing else here does")
    p.set_defaults(func=cmd_diff)

    p = _add(sub, common, "symbols",
             "every function with the addresses IDA, Ghidra, radare2 and Frida use")
    p.add_argument("--format", choices=("json", "ida", "ghidra", "r2"),
                   help="print a script that names every function in that tool (ida, "
                        "ghidra, r2) or the JSON document. A script covers every range "
                        "and ignores -f, --named and -n")
    p.add_argument("-f", "--filter", metavar="STR", help="keep only matching names")
    _add_fold(p, always=True)
    p.add_argument("--named", action="store_true", help="only ranges with a name")
    p.add_argument("--identifiers", action="store_true",
                   help="with --sigs on an obfuscated build: list the identifiers the "
                        "reference builds recovered, each with its witnesses")
    p.add_argument("-n", "--limit", type=int, default=200, metavar="N",
                   help="show at most N (default 200; 0 for all)")
    p.add_argument("-v", "--verbose", action="store_true", help="show the owning library")
    _add_sigs(p)
    p.set_defaults(func=cmd_symbols)

    p = _add(sub, common, "hook",
             "a Frida script that logs calls to functions, on Android arm64")
    p.add_argument("targets", nargs="+", metavar="FUNCTION",
                   help="a function name, Owner.name, or the 0x address `symbols` "
                        "prints for it")
    p.add_argument("--all", action="store_true",
                   help="hook every function a name matches instead of refusing")
    _add_sigs(p)
    p.set_defaults(func=cmd_hook)

    p = _add(sub, common, "lift", "Tier 3 pseudo-Dart for one function")
    p.add_argument("symbol", help="a function name, Class.name, or an address such "
                        "as 0x1eebac. A private name may leave out its @key")
    p.add_argument("--dart", action="store_true", help=_DART_HELP)
    p.add_argument("--all", action="store_true",
                   help=f"print every function the name matches. Without it a name "
                        f"that matches more than {MANY_MATCHES} is answered with the "
                        f"list of them")
    _add_sigs(p)
    p.set_defaults(func=cmd_lift)

    p = _add(sub, common, "context",
             "one function and what a reader needs beside it, in one answer")
    p.add_argument("symbol", metavar="FUNCTION",
                   help="a function name, Class.name, or an address such as 0x1eebac. A "
                        "name that several functions have is answered with the list")
    p.add_argument("--budget", type=_context_budget, default=8000, metavar="N",
                   help="print at most N characters (default 8000, 0 for no bound). The "
                        "body comes first, then who makes or calls it, its closures, "
                        "what it calls, its fields. What does not fit is named with the "
                        "command for it")
    _add_sigs(p)
    p.set_defaults(func=cmd_context)

    p = _add(sub, common, "disasm", "annotated machine code for one symbol")
    p.add_argument("symbol", metavar="SYMBOL",
                   help="a function name, Class.name or an address, or an ELF .symtab "
                        "name on dwarf builds. A private name may leave out its @key")
    p.add_argument("--all", action="store_true",
                   help=f"print every function the name matches. Without it a name "
                        f"that matches more than {MANY_MATCHES} is answered with the "
                        f"list of them")
    p.add_argument("--graph", action="store_true",
                   help="write the function's basic blocks and the edges between them, "
                        "from the graph the lifter structures, instead of its "
                        "instructions")
    p.add_argument("--dot", action="store_true",
                   help="write that block graph as Graphviz DOT")
    _add_sigs(p)
    p.set_defaults(func=cmd_disasm)

    p = _add(sub, common, "decompile", "class header plus reconstructed method bodies")
    p.add_argument("klass", metavar="CLASS",
                   help="name of a recovered class. A private name may leave out "
                        "its @key. Or a source file by its url or the end of its path, "
                        "login.dart, for every class of it")
    p.add_argument("-t", "--tier", type=int, choices=(1, 2, 3), default=3,
                   help="3=expressions (default), 2=control flow, 1=instructions")
    p.add_argument("-l", "--library", metavar="URL",
                   help="the class declared in a matching library, where more than "
                        "one class has the name")
    _add_sigs(p)
    p.set_defaults(func=cmd_decompile)

    p = sub.add_parser("signatures", parents=[common],
                       help="build a signature library from reference binaries",
                       description="Build a signature library from reference binaries "
                                   "whose function names survived, so that a stripped or "
                                   "--obfuscate build can be named by shape. Pass several "
                                   "references: a shape they disagree about is dropped "
                                   "rather than guessed at, and one reference cannot "
                                   "disagree with itself.")
    p.add_argument("refs", nargs="+", metavar="<reference>",
                   help="one or more normal builds of the same Dart release")
    p.add_argument("-o", "--out", required=True, metavar="FILE",
                   help="where to write the signature library")
    p.add_argument("-q", "--quiet", action="store_true", help="no progress output")
    p.set_defaults(func=cmd_signatures)

    p = _add(sub, common, "selectors",
             "recovered virtual-dispatch selector names, or what one can reach")
    p.add_argument("selector", nargs="?", metavar="SELECTOR",
                   help="list the functions a call through this selector can land on. "
                        "Give it as a body prints it: sel_m0xe6c, sel_0x4def, a name "
                        "such as createElement, or the whole call")
    p.add_argument("--class", dest="class_name", metavar="NAME",
                   help="with SELECTOR: only what an object of this class, or of one "
                        "under it, runs")
    _add_sigs(p)
    p.set_defaults(func=cmd_selectors)

    p = _add(sub, common, "constants",
             "the const lists in the object pool, elements and all")
    p.add_argument("offset", nargs="?", metavar="OFFSET",
                   help="print only the list at this pool offset, as a body names it: "
                        "`const[47] @0xb9b0{...}` is 0xb9b0 or @0xb9b0")
    p.set_defaults(func=cmd_constants)

    p = _add(sub, common, "strings", "the recovered identifier and string pool")
    p.add_argument("-g", "--grep", metavar="PATTERN",
                   help="keep only strings containing PATTERN. Where none does, it is "
                        "read as a regular expression: login|sign.?in")
    _add_fold(p)
    p.add_argument("-p", "--plain", action="store_true",
                   help="one string per line and nothing else, for piping. A character "
                        "that would break the line, or hide or reorder text, is written "
                        "as \\xNN, \\uNNNN or \\UNNNNNNNN, and a backslash as two, "
                        "so each string stays on one line and shows what it holds")
    p.set_defaults(func=cmd_strings)

    p = _add(sub, common, "xrefs",
             "what references a string, a pool entry, a function or a static field")
    p.add_argument(
        "kind_or_pattern",
        metavar="KIND",
        help="string, pool, function, or field",
    )
    p.add_argument(
        "pattern",
        nargs="?",
        metavar="PATTERN",
        help="string, pool offset, function name/address, or static field "
             "(Class.field, or its word of the static table)",
    )
    p.add_argument(
        "--exact",
        action="store_true",
        help="for string, match the pool entry exactly",
    )
    p.add_argument("-i", "--ignore-case", action="store_true",
                   help="for string, do not tell upper from lower case")
    p.add_argument(
        "--class",
        dest="class_name",
        metavar="NAME",
        help="keep only references owned by this class",
    )
    p.add_argument("--graph", action="store_true",
                   help="with function NAME: write the call graph around it, its "
                        "callers and callees to --depth, as an edge list (or nodes and "
                        "edges with -j)")
    p.add_argument("--depth", type=int, metavar="N",
                   help=f"how many calls away from NAME the graph reaches (default 1, "
                        f"at most {_GRAPH_MAX_DEPTH})")
    p.add_argument("--direction", choices=("both", "callers", "callees"),
                   help="follow what calls NAME, what NAME calls, or both (default)")
    p.add_argument("--dot", action="store_true",
                   help="write the graph as Graphviz DOT; virtual calls are dashed, "
                        "because they are possible targets, not proven ones, and dotted "
                        "where they may be calls of another name")
    p.add_argument("--whole", action="store_true",
                   help="the whole call graph instead of the part around NAME, with no "
                        "bound on its size: `xrefs FILE function --graph --whole`")
    p.add_argument("-n", "--limit", type=int, metavar="N",
                   help=f"cut the graph around NAME at N functions and {_GRAPH_EDGES}N "
                        f"calls, nearest first (default {_GRAPH_NODES}; 0 for no bound)")
    _add_sigs(p)
    p.set_defaults(func=cmd_xrefs)

    p = _add(sub, common, "ffi",
             "the native boundary: shared objects and what is read out")
    p.add_argument(
        "--full",
        action="store_true",
        help="print the whole lifted body of each referencing function, not "
             "only the lines carrying a string literal",
    )
    _add_sigs(p)
    p.set_defaults(func=cmd_ffi)

    p = _add(sub, common, "behavior",
             "what the app does: network, crypto, files, channels and more, by caller")
    p.add_argument("--full", action="store_true",
                   help="list every library function of each category with its address, "
                        "not only a count per class")
    p.set_defaults(func=cmd_behavior)

    p = _add(sub, common, "verify",
             "byte-exact acceptance gates for the parse")
    p.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="print every gate, not just the verdict",
    )
    p.set_defaults(func=cmd_verify)

    p = _add(sub, common, "rename",
             "give a function, a field or a selector a name of your own")
    p.add_argument("target", metavar="TARGET",
                   help="what to name, as the other commands print it: an address, "
                        "sub_0x..., a function name or Class.name, sel_0x..., "
                        "pool_0x..., THR.field_0x....field_0x..., Class.field_0x... "
                        "for a field of `this`, or a name given before")
    p.add_argument("name", metavar="NAME",
                   help="the name, one identifier. It is printed with ^ after it, "
                        "so it is never taken for a name of the binary. \"\" takes "
                        "the given name away")
    p.set_defaults(func=cmd_rename)

    p = _add(sub, common, "note", "put a comment of your own on a function or a line")
    p.add_argument("target", metavar="TARGET",
                   help="as for `rename`, an address inside a function for a comment "
                        "on that instruction, or \"class NAME\" for one on a class")
    p.add_argument("text", metavar="TEXT",
                   help="the comment: what you found and what shows it. - reads "
                        "stdin, \"\" takes the comment away")
    p.add_argument("--add", action="store_true",
                   help="put TEXT under the comment that is there instead of in its "
                        "place")
    p.set_defaults(func=cmd_note)

    p = _add(sub, common, "notes",
             "the names and comments given to this binary: list, remove, import")
    p.add_argument("-f", "--filter", metavar="TEXT",
                   help="list the entries with TEXT in the target, the name or the "
                        "comment")
    p.add_argument("--remove", nargs="+", metavar="TARGET",
                   help="take the entries of these targets out of the file")
    p.add_argument("--import", dest="take", metavar="FILE",
                   help="take in many entries at once: one JSON object a line, an "
                        "entry of a notes file or {\"target\": ..., \"name\": ..., "
                        "\"note\": ...}. - reads stdin. Nothing is taken if a line "
                        "is wrong")
    p.add_argument("--export", action="store_true",
                   help="write the file itself to stdout: a header and one entry a "
                        "line, sorted")
    p.add_argument("--port", metavar="NEW",
                   help="carry the entries over to NEW, the next build of the app, "
                        "where `jadart diff` proves that they are about the same "
                        "thing there. The rest is listed with the reason and the "
                        "place in NEW to look at. What NEW has stays. With --export "
                        "NEW's file goes to stdout and nothing is written")
    p.set_defaults(func=cmd_notes)

    p = _add(sub, common, "serve",
             "keep one binary loaded and answer commands sent with --server")
    p.add_argument("--socket", required=True, metavar="SOCKET",
                   help="path of the unix socket to create and listen on, in a "
                        "directory only you can write. It is the only thing written, "
                        "mode 0600, and is removed on exit")
    p.add_argument("--idle", type=_minutes, default=30.0, metavar="MINUTES",
                   help="stop after this long with no request (default 30, 0 never)")
    p.set_defaults(func=cmd_serve)

    what = "answer an agent's questions over the Model Context Protocol (stdin, stdout)"
    p = sub.add_parser("mcp", parents=[common], help=what, description=what)
    p.add_argument("files", nargs="*", metavar="<libapp.so>",
                   help="the apps to answer about: an APK, an IPA, a directory, "
                        "libapp.so or the iOS App binary. No other app is opened, "
                        "but for those under --root")
    p.add_argument("--root", metavar="DIR",
                   help="answer about any app under DIR as well, named by its path in it")
    p.add_argument("--out", metavar="DIR",
                   help="let the client write there: an export of an app, or the output "
                        "of a command, always under a new name. Without it nothing is "
                        "written")
    p.add_argument("--timeout", type=_seconds, default=300.0, metavar="SECONDS",
                   help="give up on a question after this long (default 300)")
    p.add_argument("--max-open", type=_jobs, default=2, metavar="N",
                   help="keep at most N apps loaded, each in a process of its own "
                        "(default 2)")
    p.set_defaults(func=cmd_mcp)

    for name in _CUTTABLE:
        p = sub.choices[name]
        p.add_argument("--lines", type=_line_range, metavar="A:B",
                       help="print only the lines A to B of the answer, counted from 1 "
                            "as the command prints them without this (A: to the end)")
        p.add_argument("--budget", type=_characters, metavar="N",
                       help="print at most N characters: whole lines, and a last line "
                            "that says how many are left and the command that goes on")
        if name in ("lift", "decompile"):
            p.add_argument("--outline", action="store_true",
                           help="print what the code does without its arithmetic: the "
                                "conditions, the calls, the strings, the returns, each "
                                "after the number `--lines` takes, and `... N lines` "
                                "for what is left out")
        # What spells the command for the rest again (budget.command_line).
        p.set_defaults(parser=p)

    return ap


# ----------------------------------------------------------------- legacy form

def _legacy_parser() -> argparse.ArgumentParser:
    """The flag set from before subcommands. Hidden from --help, still fully supported.

    add_help=False because `-h` is intercepted before this parser runs, and someone asking
    for help should not get the legacy usage line.
    """
    ap = _Parser(prog="jadart", add_help=False)
    ap.add_argument("libapp")
    ap.add_argument("--lenient", action="store_true")
    ap.add_argument("--names", action="store_true")
    ap.add_argument("--grep", metavar="STR")
    ap.add_argument("--tier0", action="store_true")
    ap.add_argument("--filter", metavar="STR")
    ap.add_argument("--disasm", metavar="FUNC")
    ap.add_argument("--decompile", metavar="CLASS")
    ap.add_argument("--tier", type=int, choices=(1, 2, 3), default=3)
    ap.add_argument("--selectors", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--color", choices=("auto", "always", "never"))
    return ap


def _looks_legacy(argv: list[str]) -> bool:
    """True for the old form, `jadart <libapp> --flag`.

    The test is positional. In the new form the first word is always a command name or
    an option; in the old form it's always a path. The one ambiguous case is a file
    actually named `info` or `verify`, which `./info` disambiguates.
    """
    if not argv:
        return False
    head = argv[0]
    return not (head.startswith("-") or head in _COMMANDS)


def _mistyped_command(head: str) -> bool:
    """Whether the first word of a line that names no command is a command typed wrong
    and not the file of the older form: a bare word, with no dot and no separator, that
    is not there as a file. The older form with such a file missing reports the file."""
    return (head.isidentifier() and head.isascii() and not os.path.lexists(head))


def _unknown_command(argv: list[str]) -> int:
    """Refuse a line whose first word is no command, naming the nearest ones. The
    older form's usage, which is what its parser prints, names no command at all."""
    import difflib
    near = difflib.get_close_matches(argv[0].lower(), _COMMANDS, n=3, cutoff=0.5)
    hint = ("did you mean " + " or ".join(near) + "?" if near
            else "the commands are " + ", ".join(sorted(_COMMANDS)))
    message = (f"unknown command {argv[0]!r}; {hint} "
               f"(`jadart --help` lists them)")
    if _JSON[0]:
        _write_json({"ok": False, "error": message, "type": "UsageError",
                     "exit": EXIT_USAGE})
        return EXIT_USAGE
    error(message)
    return EXIT_USAGE


def _pos(name: str) -> list[str]:
    """Guard a rewritten positional whose value could start with a dash."""
    return ["--", name] if name.startswith("-") else [name]


def _translate_legacy(argv: list[str]) -> list[str]:
    """Rewrite an old-style command line into the subcommand form.

    The order of the ifs is the old CLI's precedence: it tested --verify first and fell
    through to the header summary, so `--verify --tier0` runs verify.
    """
    args = _legacy_parser().parse_args(argv)
    lib = args.libapp
    pre = ["--color", args.color] if args.color else []

    if args.verify:
        return pre + ["verify", lib]
    if args.selectors:
        return pre + ["selectors", lib]
    if args.decompile:
        return pre + ["decompile", lib, "-t", str(args.tier)] + _pos(args.decompile)
    if args.disasm:
        return pre + ["disasm", lib] + _pos(args.disasm)
    if args.tier0:
        return pre + ["classes", lib] + (["-f", args.filter] if args.filter else [])
    if args.names:
        return pre + ["strings", lib] + (["-g", args.grep] if args.grep else [])
    return pre + ["info", lib] + (["--lenient"] if args.lenient else [])


# ----------------------------------------------------------------- entry point

def main(argv=None) -> int:
    # Recovered text is arbitrary bytes from the binary. A console that cannot represent
    # them, cp1252 for one, would otherwise raise UnicodeEncodeError partway through the
    # output.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError, OSError):
            pass                      # not a real stream (a StringIO in the tests), fine
    _PROCESS[0] = argv is None
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        # The parser is inside too: its help, its version and its refusal of a line
        # under `-j` are written to the same stdout as an answer.
        code = _parse_and_answer(argv)
        # Here, where a failure can still be reported: a short answer sits in the buffer
        # until the interpreter exits, which would say "Exception ignored" and exit 120.
        try:
            sys.stdout.flush()
        except (AttributeError, ValueError):
            pass                      # no stdout, or a closed one
        return code
    except BrokenPipeError:
        # `jadart classes lib | head` closes the pipe, which is not a failure. stdout is
        # pointed at devnull so that the interpreter's flush at exit has somewhere to go;
        # otherwise Python prints "Exception ignored".
        _drop_stdout()
        return EXIT_OK
    except OSError as e:
        if e.errno not in _NO_ROOM:
            raise
        # `jadart classes lib > file` on a full disk. No document goes with `-j`: stdout
        # is what failed.
        _drop_stdout()
        error(f"cannot write the output: {e.strerror or e}")
        return EXIT_USAGE
    except KeyboardInterrupt:
        error("interrupted")
        return 130


def _parse_and_answer(argv: list) -> int:
    """Parse one command line and return the exit code of its command. A line the
    parser refuses, or answers itself (`--help`), leaves by SystemExit."""
    parser = build_parser()
    # Before the line is parsed: a line the parser refuses is answered in JSON too.
    _JSON[0] = _asks_json(argv)

    if not argv:
        parser.print_help(sys.stderr)
        return EXIT_USAGE
    if _looks_legacy(argv):
        if "-h" in argv or "--help" in argv:
            parser.print_help()
            return EXIT_OK
        if _mistyped_command(argv[0]):
            return _unknown_command(argv)
        argv = _translate_legacy(argv)

    argv = _flag_first(argv)
    args = parser.parse_args(argv)
    console.configure(getattr(args, "color", "auto"))
    _JSON[0] = bool(getattr(args, "json", False))
    if _JSON[0]:
        console.configure("never")      # escape codes would corrupt the document
    return _answer_here_or_ask(args, argv)


def _answer_here_or_ask(args, argv) -> int:
    """Read the file the command names and return the command's exit code, from a
    server where one is named and answers, else from this process.

    Every command accepts a container, since an APK or IPA is what a user has. It is
    read in place: nothing is written to disk, so nothing is left behind if this process
    is killed."""
    src = None
    if getattr(args, "libapp", None):
        from .source import open_source
        try:
            src = open_source(args.libapp)
        except InputError as e:
            return _fail(e)
        code = _ask_server(args, argv, src)
        if code is not None:
            return code
    return _run(args, src)


#: What a write to stdout fails with when there is no room for it: a full disk, a quota,
#: a file size limit. Nothing else a command does can: the input is read before it runs,
#: and `export` and `signatures` report their own files (InputError).
_NO_ROOM = tuple(getattr(errno, n) for n in ("ENOSPC", "EDQUOT", "EFBIG")
                 if hasattr(errno, n))


def _drop_stdout() -> None:
    """Point stdout at devnull, so that what is left in its buffer goes nowhere when the
    interpreter flushes it at exit. A stream with no descriptor has no such flush."""
    try:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    except (OSError, ValueError, AttributeError):
        pass


def _ask_server(args, argv, src):
    """The exit code of a command a `jadart serve` process answered, its output already
    printed, or None when this process is to answer it (serve.py).

    JADART_DEBUG asks for this process's own traceback, so it answers here too."""
    path = getattr(args, "server", None) or os.environ.get("JADART_SERVER")
    if not path or not _servable(args) or os.environ.get("JADART_DEBUG"):
        return None
    from .serve import ANSWER_SECONDS, ask, headroom
    wait = getattr(args, "server_wait", None)
    if wait is None:
        try:
            wait = _seconds(os.environ.get("JADART_SERVER_WAIT") or ANSWER_SECONDS)
        except argparse.ArgumentTypeError as e:
            error(f"server at {shown_path(path)} not used, JADART_SERVER_WAIT {e}; "
                  f"answering without it")
            return None
    argv = ["--notes-at", _notes_file(args, src) or "", *argv]
    code, out = ask(path, argv, src, (console.enabled(), console.enabled(True)),
                    headroom(), wait, (_terminal(sys.stdout), _terminal(sys.stderr)))
    if code is None:
        error(f"server at {shown_path(path)} not used, {out}; answering without it")
        return None
    for fd, text in out:
        (sys.stdout if fd == 1 else sys.stderr).write(text)
    return code


def _is_cut(args) -> bool:
    """Whether a part of the answer was asked for, and not the whole (_cut_answer)."""
    return getattr(args, "parser", None) is not None and bool(
        args.budget or args.lines or getattr(args, "outline", False))


def _cut_answer(args, file: str) -> int:
    """Run a command that was given `--budget`, `--lines` or `--outline`. It makes its
    whole answer as it does without them, and the part asked for is printed (budget.py,
    outline.py). `file` is what the command line names as the file, for the command that
    goes on."""
    import io
    import json
    from . import outline
    from .budget import (Ask, NoSuchLines, command_line, cut_document, cut_text,
                         has_rows)
    asked = argparse.Namespace(**vars(args))        # a command may change its own
    real, sys.stdout = sys.stdout, io.StringIO()
    try:
        code = args.func(args)
        text = sys.stdout.getvalue()
    finally:
        sys.stdout = real
    ask = Ask(*(args.lines or (1, None)), args.budget)
    outlined = getattr(args, "outline", False)

    def command(part):
        return command_line(asked.parser, asked, file, part)

    try:
        if getattr(args, "json", False):
            doc = json.loads(text)
            if outlined:
                doc = outline.outline_document(doc, ask.first, ask.last)
            # A miss is a line or a list, `lift build -j` one of 900 functions. A
            # document with no list to cut is given as it is.
            _write_json(cut_document(doc, ask, command)
                        if doc.get("ok", True) or has_rows(doc) else doc)
        elif text:
            rows = list(enumerate(text.split("\n")[:-1], 1))
            if outlined:
                rows = outline.outline_text([x for _n, x in rows], ask.first, ask.last)
            lines, last, _page = cut_text(rows, ask, command, args.command)
            print("\n".join([*lines, comment(last)]))
    except NoSuchLines as e:
        if getattr(args, "json", False):
            return _json_error(e, EXIT_MISS)
        error(e)
        return EXIT_MISS
    return code


def _run(args, src=None, say_member=True) -> int:
    """Run one parsed command and return its exit code: `main` for a process answering
    for itself, and a server for each command line it is sent. `say_member` is off where
    the reader has been told which member of the container is read."""
    if src is not None:
        if src.member:
            from .fill import visible
            from .source import shown
            inner = f"{shown(src.inner)} in " if src.inner else ""
            # The path in the archive: an APK can hold one library per ABI, and which
            # one was read decides every address printed.
            if say_member:
                print(comment(f"// {shown(src.member)} from {inner}"
                              f"{visible(os.path.basename(src.origin), backslash=False)}"),
                      file=sys.stderr)
            # Keep the container itself: `export` unpacks the assets and the Android side
            # out of it, and the Source carries only the member it read.
            args.container = src.origin
        args.libapp = src

    _SOURCE[0] = src
    from . import keep
    if src is not None and not getattr(args, "no_cache", False):
        keep.open_disk(src.data)
    done = False
    try:
        _read_notes(args, src)
        code = (_cut_answer(args, src.origin if src is not None else "")
                if _is_cut(args) else args.func(args))
        done = True
        return code
    except (BrokenPipeError, KeyboardInterrupt):
        _SOURCE[0] = None             # nothing more is said to a reader that left
        raise                         # main's to handle, and a server's to stop on
    except Exception as e:
        if isinstance(e, OSError) and e.errno in _NO_ROOM:
            raise                     # main's: the output has nowhere to go
        from .disasm import UnsupportedArch, MissingDisassembler
        if isinstance(e, MissingDisassembler):
            return _fail(e)
        if isinstance(e, UnsupportedArch):
            # The snapshot parsed and only the machine-code layer is out of reach, so say
            # which commands still work. This is input the command does not take, so the
            # code is the one `decompile`, `export`, `ffi` and `verify` give when they
            # catch it themselves. EXIT_MISS is for a name that is not there, which a
            # caller answers by asking for another.
            if _JSON[0]:
                return _json_error(e, EXIT_USAGE)
            error(e)
            print("  try: jadart classes / libraries / strings / info / verify",
                  file=sys.stderr)
            return EXIT_USAGE
        if isinstance(e, JadartError):
            return _fail(e)
        # Anything left is a bug in jadart. It has its own exit code and wording, because
        # `_fail` would blame the file, and it says how to get the traceback a report
        # needs.
        if _JSON[0]:
            _write_json({"ok": False, "error": str(e), "type": type(e).__name__,
                         "internal": True, "exit": EXIT_INTERNAL})
            return EXIT_INTERNAL
        if os.environ.get("JADART_DEBUG"):
            raise
        error(f"internal error: {type(e).__name__}: {e}")
        print("  This is a bug in jadart, not a problem with your file.\n"
              "  Re-run with JADART_DEBUG=1 for the traceback, and please report it:\n"
              "  https://github.com/IR0NBYTE/Jadart/issues", file=sys.stderr)
        return EXIT_INTERNAL
    finally:
        for note in (_vm_note(), _notes_note()):
            if note:
                print(comment(f"// {note}"), file=sys.stderr)
        _NOTES[0] = _GIVEN[0] = None
        # After the output, so that nothing printed waits for the files. A command that
        # failed leaves none.
        try:
            if done:
                sys.stdout.flush()
        except (OSError, ValueError):
            done = False
        keep.close_disk(write=done, detach=_PROCESS[0])


if __name__ == "__main__":
    raise SystemExit(main())

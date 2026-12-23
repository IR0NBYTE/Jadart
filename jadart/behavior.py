"""What an app does, for a security review: library code by category, and its callers.

The report says whether an app opens sockets, which crypto it carries, and whether it
touches files, the clipboard, a webview, a platform channel or native code (#447). It
comes from two things: the library every function's class was declared in
(callgraph.function_table) and who calls it (callgraph.call_sites, the graph `xrefs`
reads).

The categories are data, in behavior.json beside this module. Each names libraries by URI
and, where a library does more than one thing (dart:io), the classes or functions that
belong to the category, with the API reference that documents them. A function belongs to
a category only when the snapshot says it was declared in a library the list names, never
because its name looks right, and a caller is listed only where the graph has an
instruction that reaches it.

What the snapshot does not say is counted in the report and not guessed. On an --obfuscate
build package URIs are renamed, and most code has no Function object left, so it has no
class and no library. dart:io still names File and Directory there, but nothing links
their code to them, so dart: entries fail to match as package ones do.

The app's own code is the package of the one library that declares a top-level `main`.
Where there is no such single library, callers are grouped by library and none is called
the app's.
"""
from __future__ import annotations

import json
import os
import re

#: The private-name key Dart appends to a library-private identifier, `_File@16069316`.
#: The lists name classes and functions as the source spells them.
_KEY = re.compile(r"@\d+")
#: A library URI the snapshot keeps as written. An --obfuscate build renames package URIs
#: (`Dnd`), and a renamed one cannot be matched against a list.
_URI = re.compile(r"(?:dart|package|file):|dart\.")
#: Libraries the kernel makes up rather than reads from a file. A mixin application
#: deduplicated into one has code from the mixin's own library, so a caller still placed
#: there, whose script proves no library, counts as unplaced and not as Dart's (#447).
SYNTHETIC = frozenset({"dart:mixin_deduplication"})

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "behavior.json")


def load(path: str = DATA) -> dict:
    """The category data, with each entry's source expanded to its full URL. The file
    keeps the base URLs once, in `sources`."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    bases = data.get("sources", {})
    for cat in data["categories"]:
        for e in cat["entries"]:
            key, _, page = e["source"].partition("/")
            if key in bases:
                e["source"] = bases[key] + page
    return data


def plain(name: str) -> str:
    """A name without its private-library keys."""
    return _KEY.sub("", name or "")


def in_entry(entry: dict, library: str) -> bool:
    """Whether `library` is the library an entry names, or inside the package it names."""
    want = entry["library"]
    return library.startswith(want) if want.endswith("/") else library == want


def _member(entry: dict, library: str, cls: str, name: str) -> bool:
    if not library or not in_entry(entry, library):
        return False
    classes, functions = entry.get("classes"), entry.get("functions")
    if classes is None and functions is None:
        return True
    return plain(cls) in (classes or ()) or plain(name) in (functions or ())


def qualified(cls: str, name: str) -> str:
    """`Class.name` the way `xrefs` prints a caller, without doubling a constructor's
    class, which the snapshot already writes into its name (`Directory.fromRawPath`)."""
    if not name:
        return ""
    # `::` is the class of a library's top-level functions and names nothing.
    if not cls or cls == "::" or name.startswith(cls + ".") or name == cls:
        return name
    return f"{cls}.{name}"


def app_package(rows, classes: dict):
    """The package of the library that declares the top-level `main`, as "package:x/", or
    the library itself when it is not in a package. A Dart program starts at its root
    library's `main`, so the code under it is the app's own and every other package is a
    dependency.

    None when the function rows do not place a top-level main in exactly one library.
    On obfuscated builds the name can be in the snapshot with no function row (#447)."""
    libs = {f.library for f in rows
            if f.name == "main" and classes.get(f.pc_offset) == "::" and f.library}
    if len(libs) != 1:
        return None
    (lib,) = libs
    m = re.match(r"package:[^/]+/", lib)
    return m.group(0) if m else lib


def report(rows, classes: dict, sites_of, data: dict, va_of, sonames=()) -> dict:
    """The behaviour report as one JSON-ready document.

    `rows` are function_table's Funcs, `classes` maps a pc to its owning class name
    (range_classes), `sites_of` takes a set of pcs to call_sites' answer, and `va_of`
    maps a pc to its virtual address or None. `sonames` lists the shared-object names
    in the pool with the functions that load them, which `native code` reports beside
    dart:ffi."""
    framework = tuple(data.get("framework", ()))
    root = app_package(rows, classes)
    by_pc = {f.pc_offset: f for f in rows}
    cats = data["categories"]
    members = []
    for cat in cats:
        found = {}
        for f in rows:
            cls = classes.get(f.pc_offset, "")
            for i, e in enumerate(cat["entries"]):
                if _member(e, f.library, cls, f.name):
                    found[f.pc_offset] = i
                    break
        members.append(found)
    wanted = set().union(*members) if members else set()
    sites = sites_of(wanted) if wanted else {}

    def who(pc):
        f = by_pc.get(pc)
        cls = classes.get(pc, "")
        nm = f.name if f is not None else ""
        return {"name": qualified(cls, nm), "library": f.library if f is not None else "",
                "pc_offset": pc, "va": va_of(pc)}

    out = []
    for cat, found in zip(cats, members):
        entries = cat["entries"]

        def outside(library):
            # A caller is reported only when the snapshot places it in a library that is
            # neither Dart's or Flutter's nor one this category lists. A listed package
            # calling a listed library is that package's own business.
            return (library and not library.startswith(framework)
                    and not any(in_entry(e, library) for e in entries))

        present, calls, unnamed, unplaced, unplaced_named = [], [], 0, 0, 0
        for pc in sorted(found):
            e = entries[found[pc]]
            f = by_pc[pc]
            row = {**who(pc), "class": classes.get(pc, ""), "entry": e["library"]}
            present.append(row)
            if not f.name:
                unnamed += 1
            s = sites.get(pc) or {}
            callers = []
            for kind in ("direct", "virtual", "reference"):
                for c, at in s.get(kind, ()):
                    w = who(c)
                    # A synthetic dart: library is not where the code was written, so it
                    # counts as no library and never as Dart's own (#447).
                    lib = "" if w["library"] in SYNTHETIC else w["library"]
                    if not outside(lib):
                        if not lib:
                            unplaced += 1
                            unplaced_named += bool(w["name"])
                        continue
                    group = ("unknown" if root is None else
                             "app" if w["library"].startswith(root) else "package")
                    callers.append({**w, "kind": kind, "group": group,
                                    "site_pc_offset": at,
                                    "site_va": None if at is None else va_of(at)})
            if callers:
                callers.sort(key=lambda c: (c["group"] != "app", c["library"],
                                            c["pc_offset"], c["site_pc_offset"] or 0))
                calls.append({"callee": row, "callers": callers})
        item = {"id": cat["id"], "title": cat["title"], "about": cat["about"],
                "present": present, "calls": calls, "unnamed": unnamed,
                # Callers whose code the snapshot links to no library, so they cannot be
                # placed as the app's or anyone else's. Only how many there are, and how
                # many carry a name, is reported.
                "callers_without_library": unplaced,
                "callers_without_library_named": unplaced_named,
                "sources": [{"library": e["library"], "source": e["source"]}
                            for e in entries]}
        if cat["id"] == "native":
            item["shared_objects"] = list(sonames)
        out.append(item)

    nameless = sum(1 for f in rows if not f.name and not f.library)
    renamed = sorted({f.library for f in rows if f.library and not _URI.match(f.library)})
    notes = []
    if nameless:
        notes.append(f"{nameless} of {len(rows)} functions have neither a name nor a "
                     f"library, so no category, dart: ones included, can claim them or "
                     f"rule them out")
    if renamed:
        notes.append(f"{len(renamed)} library URIs are renamed (not dart:, package: or "
                     f"file:), as an --obfuscate build leaves them, so no package list "
                     f"can match the functions declared in them")
    return {"categories": out, "app_package": root,
            "functions": len(rows), "nameless": nameless,
            "renamed_libraries": len(renamed), "notes": notes}

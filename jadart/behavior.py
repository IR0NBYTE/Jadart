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


#: A URL whose authority names a host: `scheme://[user@]host[:port]` and whatever
#: follows. The host is a name, an IPv4 address or a bracketed IPv6 one.
_URL = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{0,31})://(?:[^/?#@\s]*@)?"
                  r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::\d{1,5})?(?:[/?#]\S*)?\Z")
#: A host name written alone: lowercase labels, a letters-only last one, maybe a port.
_BARE = re.compile(r"((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+)([a-z]{2,24})"
                   r"(?::\d{1,5})?\Z")
#: Schemes whose `//` part is not a host on a network.
_LOCAL_SCHEMES = frozenset({"file", "package", "dart", "asset", "assets", "content",
                            "android.resource", "res", "data", "about", "blob"})
#: The schemes under which a name with no dot is a host (`http://localhost:3000`). An
#: app's own scheme has a route there: `myapp://settings/theme`.
_NET_SCHEMES = frozenset({"http", "https", "ws", "wss", "ftp"})
#: The last labels a name alone may end in. Dotted lowercase words are also how an app
#: writes the keys of its translations and settings (`shared.buttons.add`,
#: `common.dates.today`), by the hundred, and most English words of a menu are a
#: top-level domain by now (`.today`, `.search`, `.help`, `.link`). So only the old
#: generic ones count, and the two-letter country codes below.
_GENERIC = frozenset("com net org edu gov mil int io dev xyz biz".split())
#: The country codes of https://data.iana.org/TLD/tlds-alpha-by-domain.txt (version
#: 2026122400), less the ones a key or a file name ends in as a word of its own:
#: `user.id`, `dialog.no`, `time.pm`, `duration.ms`, `README.md`, `libapp.so`.
_COUNTRY = frozenset("""
    ac ad ae af ag ai al ao aq ar au aw ax az ba bb bd bf bg bh bi bj bm bn bo br bs bt
    bv bw bz ca cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm dz ec ee
    eg er es et eu fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu
    gw gy hk hm hn hr ht hu ie il im iq ir je jm jo jp ke kg kh ki km kn kp kr kw ky kz
    la lb lc li lk lr ls lt lu lv ly ma mc mg mh mk ml mm mn mo mp mq mr mt mu mv mw mx
    mz na nc ne nf ng ni nl np nr nu nz om pa pe pf pg ph pk pl pn pr ps pt pw qa re ro
    ru rw sa sb sc sd se sg si sj sk sl sm sn sr ss st su sv sx sy sz tc td tf tg th tj
    tk tl tm tn tr tt tw tz ua ug uk uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw
""".split())
#: First labels of a reversed domain, the way a package, a channel or a bundle id is
#: written (`com.example.app`, `io.flutter.plugins`, `dev.fluttercommunity.plus`).
_REVERSED = frozenset("""
    com org net io dev app edu gov me co de fr uk ru it es nl ch at be se no dk fi pl cz
    br in jp cn kr au ca us eu info xyz tech flutter plugins dart android androidx java
    javax kotlin
""".split())


def host_of(text: str):
    """The host `text` states, lowercased, or None. Only the form of the string counts.

    A URL counts whatever its scheme, but for the schemes that name no host (`file:`,
    `package:`). A host with no dot counts under http, https, ws, wss and ftp only. The
    whole string must be the URL: a sentence with a link in it is text for a person
    and is not listed.

    A name alone counts where it is all lowercase, has a dot and ends in a top-level
    domain of `_GENERIC` or `_COUNTRY`. It does not count where it starts the way a
    reversed domain does (`com.example.app`), or where every label is one letter
    repeated, which is a date or time pattern (`mm.ss`, `dd.mm.yyyy`: `.ss` and `.mm`
    are country codes). `localhost`, an address in digits (`10.0.2.2`, which a version
    number looks like too) and a name with a capital (`Uri.parse`) are listed only
    inside a URL, and so is a name under any other top-level domain."""
    if len(text) > 2048:
        return None
    m = _URL.match(text)
    if m is not None:
        host = m.group(2).lower().rstrip(".")
        scheme = m.group(1).lower()
        if scheme in _LOCAL_SCHEMES or not host or host.startswith("-"):
            return None
        if not host.startswith("[") and not re.search(r"[a-z0-9]", host):
            return None
        if "." not in host and ":" not in host and scheme not in _NET_SCHEMES:
            return None
        return host
    m = _BARE.match(text)
    if m is None or len(text) > 253:
        return None
    labels = m.group(1).rstrip(".").split(".")
    tld = m.group(2)
    if tld not in _GENERIC and tld not in _COUNTRY or labels[0] in _REVERSED:
        return None
    if all(len(set(lab)) == 1 for lab in labels + [tld]):
        return None
    return f"{m.group(1)}{tld}"


#: How many levels of constants are climbed from a string to the pool slot that holds
#: it, and how many constants one string may be found under: a crafted snapshot can
#: nest its constants without end, or name one string from every one of them.
_HOST_DEPTH = 8
_HOST_HOLDERS = 2000


def stated_hosts(fr, held, offset_of) -> list:
    """Every host the snapshot states, with the pool slots that hold each string.

    A row is {"host", "strings": [{"value", "held_by": [{"pool_offset", "constant"}]}]},
    hosts by name. `constant` is None where the slot is the string itself, and else the
    constant the slot holds, as `xrefs pool` spells it, the string somewhere inside it:
    a field of a const instance, an element of a const list, or deeper. A string no
    slot leads to has an empty `held_by`: it is in the snapshot, and what reads it is
    not a load from the pool.

    `held` is the pool map's Holdings and `offset_of` gives a slot's offset from its
    index (disasm.pool_byte_offset)."""
    from .fill import printable
    found = {}
    for ref, text in fr.strings.items():
        host = host_of(text)
        if host is not None:
            found[ref] = host
    if not found:
        return []
    # Which constants name each object, read once: every instance and list is walked
    # one time, however many strings are hosts.
    parents = {}
    for ref, (_cid, bitmap, fields) in (getattr(fr, "instances", None) or {}).items():
        for _off, raw, v in held._slots(bitmap, fields):
            if not raw:
                parents.setdefault(v, []).append(ref)
    for ref, elems in (getattr(fr, "arrays", None) or {}).items():
        for v in elems:
            if isinstance(v, int):
                parents.setdefault(v, []).append(ref)
    slots = {}
    for idx, (kind, val) in enumerate(fr.pool):
        if kind == "ref":
            slots.setdefault(val, []).append(offset_of(idx))

    def holders(ref):
        """(pool offset, in a constant) for each slot that leads to the string."""
        out = [(off, False) for off in slots.get(ref, ())]
        seen, level = {ref}, [ref]
        for _ in range(_HOST_DEPTH):
            above = []
            for r in level:
                for p in parents.get(r, ()):
                    if p not in seen and len(seen) <= _HOST_HOLDERS:
                        seen.add(p)
                        above.append(p)
                        out += [(off, True) for off in slots.get(p, ())]
            level = above
        return sorted(set(out))[:_HOST_HOLDERS]

    by_host = {}
    for ref, host in found.items():
        by_host.setdefault(host, {}).setdefault(fr.strings[ref], set()).update(
            holders(ref))
    rows = []
    for host in sorted(by_host):
        strings = []
        for text in sorted(by_host[host]):
            held_by = [{"pool_offset": off,
                        "constant": held.text(off) if const else None}
                       for off, const in sorted(by_host[host][text])]
            strings.append({"value": printable(text), "held_by": held_by})
        rows.append({"host": host, "strings": strings})
    return rows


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


def report(rows, classes: dict, sites_of, data: dict, va_of, sonames=(),
           hosts=()) -> dict:
    """The behaviour report as one JSON-ready document.

    `rows` are function_table's Funcs, `classes` maps a pc to its owning class name
    (range_classes), `sites_of` takes a set of pcs to call_sites' answer, or to None
    where there is no call graph, and `va_of` maps a pc to its virtual address or None.
    Without a graph the calls of a category and the counts of its callers are None: an
    empty list and a 0 say that nothing calls it. `sonames` lists the shared-object names
    in the pool with the functions that load them, which `native code` reports beside
    dart:ffi, and `hosts` the hosts the snapshot states (stated_hosts), which `network`
    reports."""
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
            s = (sites or {}).get(pc) or {}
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
        if sites is None:
            calls = unplaced = unplaced_named = None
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
        if cat["id"] == "network":
            item["hosts"] = list(hosts)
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

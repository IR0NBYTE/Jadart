"""The `behavior` and `ffi` commands."""
import os
import re

import jadart

from helpers import (CLEAN, CLEAN_X64, OBF, _capstone_available, _needs_capstone, _skip,
                     _x64_fixture)


def test_ffi_trampoline_data_is_not_an_ffi_instance():
    # FfiTrampolineData starts with "Ffi" but is an ordinary VM object with its own FIXED
    # cluster, not one of the FFI native types that ReadCluster hands to the generic
    # instance cluster. Routing it as an instance reads two extra varints and desyncs the
    # alloc pass. It stayed hidden because the 3.12.2 corpus contains no such cluster, and
    # it is what blocked every other Dart version.
    from jadart.clusters import routing, _pattern_for, FIXED, INSTANCE
    from jadart import versions
    arch = versions.Arch("arm64", 8, True)
    # every epoch, not just 3.12.2: the routing is rebuilt per cid table, so each one has
    # to make the same distinction under its own numbering.
    for epoch in versions.known_epochs():
        ffi = routing(epoch).ffi_instance
        cid = epoch.cid_table.cid("FfiTrampolineDataCid")
        assert cid not in ffi, epoch.dart
        assert _pattern_for(cid, epoch, arch, True) == FIXED, epoch.dart
        # the genuine FFI native types still route to the instance cluster
        native = epoch.cid_table.cid("FfiNativeFunctionCid")
        assert native in ffi, epoch.dart
        assert _pattern_for(native, epoch, arch, True) == INSTANCE, epoch.dart


def test_ffi_names_a_shared_object_only_where_the_pool_holds_one():
    # `jadart ffi` exists because a Flutter app that pushes its interesting code into C
    # turns the Dart half into a map rather than the answer, and the three things an
    # analyst then needs, the library name, the symbols read out of it, and the address
    # of the code doing the reading, were spread across `strings`, `xrefs` and `lift`.
    #
    # What it must NOT do is turn "there is a literal here" into "this app loads native
    # code". The classifier decides on the filename shape and nothing else, and the report
    # says so; a binary with no such literal gets a refusal and EXIT_MISS, not an empty
    # table that reads like a clean bill of health.
    import io
    import contextlib
    import json
    from jadart import cli

    rx = cli._soname_re()
    for good in ('"libnative.so"', '"libcrypto.so.1.1"', '"/data/app/lib/libfoo.so"',
                 '"libswiftCore.dylib"', '"ole32.dll"',
                 '"Frameworks/Foo.framework/Foo"'):
        assert rx.search(good), good
    for bad in ('"process_data_complete"', '"assets/config.json"', '"so"',
                '"a.sofa"', '&someFunction', '"lib.so.bak"'):
        assert not rx.search(bad), bad

    # The corpus app calls no native code, so the honest answer is a refusal.
    buf, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        rc = cli.main(["ffi", CLEAN])
    assert rc == cli.EXIT_MISS, (rc, buf.getvalue(), err.getvalue())
    assert "no shared-object name" in err.getvalue(), err.getvalue()
    assert "evidence, not proof" in err.getvalue(), err.getvalue()

    # ...and it is JSON on the same terms, so a script never has to read stderr.
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        rc = cli.main(["ffi", CLEAN, "-j"])
    doc = json.loads(buf.getvalue())
    assert doc["ok"] is False and doc["count"] == 0 and doc["libraries"] == []
    assert rc == cli.EXIT_MISS


def test_ffi_reports_the_native_boundary_of_a_real_app():
    # BrunnerCTF 2025 "Brod and Co." is the case this was built for: the flag is not in the
    # Dart at all, it is inside an 18KB libnative.so the app reaches over FFI. jadart's job
    # ends at that boundary, and this is the command that says where the boundary is.
    #
    # The APK lives in the ctfbench cache rather than the repo, so the test skips when it
    # is not there rather than pinning a download into the suite.
    import io
    import contextlib
    import zipfile
    if not _capstone_available():
        _skip("  SKIP test_ffi_reports_the_native_boundary_of_a_real_app (no capstone)")
    cache = os.path.expanduser("~/.cache/jadart-ctfbench")
    apk = next((os.path.join(cache, n) for n in sorted(os.listdir(cache))
                if "Brod_and_Co" in n and n.endswith(".apk")), None) \
        if os.path.isdir(cache) else None
    if not apk:
        _skip("  SKIP test_ffi_reports_the_native_boundary_of_a_real_app (no cached APK)")
    import tempfile
    from jadart import cli
    with zipfile.ZipFile(apk) as z, tempfile.TemporaryDirectory() as td:
        so = os.path.join(td, "libapp.so")
        with open(so, "wb") as f:
            f.write(z.read("lib/arm64-v8a/libapp.so"))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["ffi", so])
    out = buf.getvalue()
    assert rc == cli.EXIT_OK, out
    assert "libnative.so" in out, out
    # The two symbols really are exported by that libnative.so (nm -D confirms both), and
    # `process_data_complete` is the one the challenge turns on.
    assert "process_data_complete" in out, out
    assert "get_client_version" in out, out
    # The address is the virtual one, not the old `.text+0x166370`. That label was an
    # offset into the isolate instructions image, and this binary's image starts at
    # 0x1b6880, so `.text+0x166370` named an address 0x1b6880 short of the real function.
    assert "0x31cbf0" in out, out
    assert ".text+" not in out, out


def test_the_ffi_sequence_on_the_clean_fixture_reads_the_thread_as_written():
    """#273 as reported, through the library API and `lift`: the closure at 0x1390ac
    copies x26 into x25, spills the copy, and reads Thread+0x7d0 through it and
    Thread+0x7d8 through its reload, and both print as the offsets they are."""
    _needs_capstone()
    import contextlib
    import io
    from jadart import cli
    body = [ln.strip() for ln in jadart.decompile(CLEAN, "0x1390e8")[0]["body"]]
    assert "THR.field_0x6c8 = THR.field_0x7d0;" in body, body
    assert "THR.field_0x6c8 = THR.field_0x7d8;" in body, body
    odd = [ln for ln in body for m in re.findall(r"\bTHR\.field\d*_0x([0-9a-f]+)", ln)
           if int(m, 16) & 1]
    assert not odd, odd
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert cli.main(["lift", CLEAN, "0x1390e8"]) == 0
    assert "var t3 = THR.field_0x7d0(...);" in out.getvalue(), out.getvalue()


def test_get_ffi_native_resolver_on_the_clean_fixture_calls_the_code_entry_point():
    """#280 as reported: 0x25a0 on the clean fixture calls two pool Codes through their
    entry points, the first through LR and the second through x8, and both read Code+8.
    Through the library API and `lift`."""
    _needs_capstone()
    import contextlib
    import io
    from jadart import cli
    body = [ln.strip() for ln in jadart.decompile(CLEAN, "0x25a0")[0]["body"]]
    # The first argument is NULL, a slot or a pool object by the way in (#409).
    assert "pool_0x13e0.field_0x8(t1, NULL);" in body, body
    assert "pool_0x13e8.field_0x8(...);" in body, body
    assert not [ln for ln in body if ".field_0x7(" in ln], body
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert cli.main(["lift", CLEAN, "0x25a0"]) == 0
    assert "pool_0x13e0.field_0x8(t1, NULL);" in out.getvalue(), out.getvalue()


def test_ffi_full_prints_a_thread_slot_jump_as_the_tail_call_it_is():
    """`ffi --full` prints the whole lifted body of each function that reads a library
    name, lifted with the binary's Thread slots. No fixture names a library, so the
    test hands `ffi` one pool entry as a library and the type-testing stub of #365 as
    the code that reads it: its body ends in `return SlowTypeTest(...);` (#365, #588),
    the else of the one condition its three tests join into since #425."""
    _needs_capstone()
    import contextlib, importlib, io, json
    from jadart import cli
    disasm = importlib.import_module("jadart.disasm")
    soname, xrefs = cli._soname_re, disasm.pool_xrefs
    cli._soname_re = lambda: re.compile(".")
    disasm.pool_xrefs = lambda image, libs: {min(libs): [
        next(cr for cr in image.all_ranges if cr.pc_offset == 0xbc)]}
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            assert cli.main(["ffi", CLEAN, "--full", "-j"]) == 0
    finally:
        cli._soname_re, disasm.pool_xrefs = soname, xrefs
    refs = [r for e in json.loads(out.getvalue())["libraries"]
            for r in e["referenced_by"]]
    assert len(refs) == 1 and refs[0]["pc_offset"] == 0xbc, refs
    tail = [ln.strip() for ln in refs[0]["lines"][-2:]]
    assert tail == ["return SlowTypeTest(...);", "}"], refs             # #588


def test_behavior_data_names_a_library_and_an_api_reference_for_every_entry():
    # `jadart behavior` (#447) sorts library code into categories a security review asks
    # about. The categories are data, not code, so each entry has to say which library
    # it means and where that library's API is documented: a reviewer who doubts that
    # `set:badCertificateCallback` belongs under TLS checks the source, not the
    # classifier. The file is read from the installed package, so it must ship with it.
    import json
    import re
    from jadart import behavior
    data = behavior.load()
    cats = data["categories"]
    ids = [c["id"] for c in cats]
    assert len(ids) == len(set(ids)), ids
    assert {"network", "tls", "crypto", "files", "storage", "webview", "channels",
            "native", "location", "camera", "biometrics", "clipboard"} <= set(ids)
    docs = ("https://api.dart.dev/", "https://api.flutter.dev/",
            "https://pub.dev/documentation/")
    for c in cats:
        assert c["title"] and c["about"] and c["entries"], c["id"]
        for e in c["entries"]:
            lib = e["library"]
            assert re.match(r"(dart:[a-z_]+$|package:[a-z0-9_]+/)", lib), lib
            assert e["source"].startswith(docs), (c["id"], e)
            if lib.startswith("package:"):
                # A package's reference is the package's own page on pub.dev.
                pkg = lib[len("package:"):].split("/")[0]
                assert pkg in e["source"] or "api.flutter.dev" in e["source"], e
            for key in ("classes", "functions"):
                assert isinstance(e.get(key, []), list), e
    # Dart's and Flutter's own code is never the app, whatever it calls.
    assert "dart:" in data["framework"] and "package:flutter/" in data["framework"]
    # The file names each base URL once, and every source starts with one of its keys.
    with open(behavior.DATA) as f:
        text = f.read()
    raw = json.loads(text)
    assert all(len(ln) <= 90 for ln in text.splitlines())
    assert all(e["source"].split("/", 1)[0] in raw["sources"]
               for c in raw["categories"] for e in c["entries"])
    toml = os.path.join(os.path.dirname(os.path.dirname(behavior.__file__)),
                        "pyproject.toml")
    if os.path.exists(toml):
        line = [ln for ln in open(toml) if ln.startswith("package-data")]
        assert line and "behavior.json" in line[0], line


def test_behavior_report_counts_only_app_code_as_a_caller():
    # The app rule (#447): dio calling dart:_http is dio's business, Flutter calling a
    # channel is Flutter's, and a closure the snapshot ties to no library cannot be
    # placed. Only the rest is reported, with its call site. A private class matches by
    # its plain name (`_File@16069316` is `_File`), and a renamed URI is noted rather
    # than read as a package.
    from jadart import behavior
    from jadart.callgraph import Func
    data = {"framework": ["dart:", "package:flutter/"], "categories": [
        {"id": "network", "title": "network", "about": "", "entries": [
            {"library": "dart:_http", "classes": ["_HttpClient"], "source": "s"},
            {"library": "package:dio/", "source": "s"}]}]}
    rows = [Func(0x100, 4, "getUrl", "snapshot", "dart:_http"),
            Func(0x104, 4, "fetch", "snapshot", "package:dio/src/dio.dart"),
            Func(0x108, 4, "load", "snapshot", "package:flutter/src/image.dart"),
            Func(0x10c, 4, "sync", "snapshot", "package:app/sync.dart"),
            Func(0x110, 4, "", "anonymous", ""),
            Func(0x114, 4, "open", "snapshot", "dart:_http"),
            Func(0x118, 4, "x", "snapshot", "Dnd"),
            Func(0x11c, 4, "main", "snapshot", "package:app/main.dart"),
            Func(0x124, 4, "init:uid", "snapshot", ""),
            Func(0x128, 4, "deleteOldFiles", "snapshot", "dart:mixin_deduplication")]
    classes = {0x100: "_HttpClient@15463476", 0x114: "_HttpServer@15463476",
               0x11c: "::"}

    def sites_of(pcs):
        assert pcs == {0x100, 0x104}, pcs
        return {0x100: {"direct": [(0x104, 0x104), (0x108, 0x108), (0x10c, 0x10c),
                                   (0x110, 0x110), (0x124, 0x124), (0x128, 0x128)],
                        "virtual": [],
                        "reference": [(0x11c, 0x120)]},
                0x104: {"direct": [(0x10c, None)], "virtual": []}}

    doc = behavior.report(rows, classes, sites_of, data, lambda pc: 0x1000 + pc)
    assert doc["app_package"] == "package:app/"
    cat = doc["categories"][0]
    assert [p["pc_offset"] for p in cat["present"]] == [0x100, 0x104]
    assert cat["present"][0]["name"] == "_HttpClient@15463476.getUrl"
    got = [(k["callee"]["pc_offset"],
            [(c["name"], c["kind"], c["group"], c["site_va"]) for c in k["callers"]])
           for k in cat["calls"]]
    assert got == [(0x100, [("main", "reference", "app", 0x1120),
                            ("sync", "direct", "app", 0x110c)]),
                   (0x104, [("sync", "direct", "app", None)])], got
    # The synthetic dedup library is where no code was written: its caller is counted
    # as unplaced, not dropped as Dart's own.
    assert cat["callers_without_library"] == 3
    assert cat["callers_without_library_named"] == 2
    # With no function row carrying a top-level main, no caller is called the app's.
    doc = behavior.report([f for f in rows if f.name != "main"], classes, sites_of,
                          data, lambda pc: pc)
    assert doc["app_package"] is None
    assert {c["group"] for k in doc["categories"][0]["calls"] for c in k["callers"]} \
        == {"unknown"}
    assert doc["nameless"] == 1 and doc["renamed_libraries"] == 1
    assert any("renamed" in n for n in doc["notes"]), doc["notes"]


def test_behavior_on_the_clean_fixture_reports_the_one_api_its_app_calls():
    # The corpus app's own code reaches one categorised API: benchDecodeFlag decodes a
    # base64 literal. Sockets, files and channels are linked in too, but only Dart and
    # Flutter call them, so a report that put them under the app would send a reviewer
    # after code that is not there (#447).
    _needs_capstone()
    import io
    import contextlib
    import json
    from jadart import cli
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        rc = cli.main(["behavior", CLEAN, "-j"])
    assert rc == 0
    doc = json.loads(buf.getvalue())
    cats = {c["id"]: c for c in doc["categories"]}
    present = {i for i, c in cats.items() if c["present"]}
    assert present == {"network", "tls", "encoding", "files", "channels", "native"}, \
        present
    called = {i: c["calls"] for i, c in cats.items() if c["calls"]}
    assert list(called) == ["encoding"], list(called)
    (k,) = called["encoding"]
    assert k["callee"]["name"] == "Base64Codec.decode", k["callee"]
    (c,) = k["callers"]
    assert c["name"] == "benchDecodeFlag" and c["kind"] == "direct", c
    assert c["library"] == "package:flubench_corpus/constructs.dart", c
    assert c["group"] == "app" and doc["app_package"] == "package:flubench_corpus/", c
    # The site is the bl itself, inside the caller, not the caller's entry.
    assert (c["va"], c["site_va"]) == (0x1ee9f0, 0x1eea10), c

    # The same answer as text, with the site where a reviewer would set a breakpoint.
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        rc = cli.main(["behavior", CLEAN])
    text = buf.getvalue()
    assert rc == 0 and "call at 0x1eea10" in text, text[:2000]


def test_a_host_is_a_string_that_is_one_by_its_form():
    # The network part lists the hosts the snapshot states. Only the form of a string
    # decides: a file name, a package, a version and a locale tag have dots too, and a
    # reviewer sent after `main.dart` stops reading the list. The keys of an app's
    # translations are the worst of them: one published app holds 318 strings like
    # `shared.buttons.add`, and `.today`, `.search` and `.help` are top-level domains.
    from jadart.behavior import host_of
    for text, host in (
            ("https://api.example.com/v1/login", "api.example.com"),
            ("http://Example.COM", "example.com"),
            ("wss://push.example.com:8443/ws?x=1", "push.example.com"),
            ("https://user:pw@example.com/", "example.com"),
            ("http://10.0.2.2:8080/api", "10.0.2.2"),
            ("http://localhost:3000", "localhost"),
            ("https://[2001:db8::1]:443/", "[2001:db8::1]"),
            ("http://schemas.android.com/apk/res/android", "schemas.android.com"),
            ("api.example.com", "api.example.com"),
            ("secure.shippingapis.com", "secure.shippingapis.com"),
            ("https://shop.example.today/", "shop.example.today"),
            ("tile.osm.org", "tile.osm.org"),
            ("myapp://192.168.1.100:44040?name=Server", "192.168.1.100"),
            ("mqtt://broker.example.com:1883", "broker.example.com"),
            ("example.co.uk", "example.co.uk"),
            ("example.org:8443", "example.org")):
        assert host_of(text) == host, text
    for text in ("main.dart", "libapp.so", "config.json", "index.html", "README.md",
                 "com.example.app", "io.flutter.plugins.sharedpreferences",
                 "dev.fluttercommunity.plus/package_info", "plugins.flutter.io/path",
                 "3.12.2", "1.0.0+4", "10.0.2.2", "en_US", "en-US", "zh.Hant",
                 "shared.buttons.add", "common.dates.today", "common.search",
                 "settings.mcp.port", "values.length", "document.body", "user.id",
                 "dialog.no", "time.pm", "mm.ss", "m.ss", "dd.mm.yyyy", "hh.mm",
                 "tone1.oga", "shop.example.today", "myapp://settings/theme",
                 "myapp://artifacts/{id}",
                 "Uri.parse", "Foo.bar", "e.g.", "a.b", "localhost", "example",
                 "file:///data/user/0/app.db", "package:http/http.dart",
                 "dart:io", "assets://fonts/a.ttf", "see https://example.com now",
                 "https://", "http:///path", "", "..", "a..com", "-a.com",
                 "x" * 3000 + ".com"):
        assert host_of(text) is None, text


def test_behavior_lists_each_host_with_the_functions_that_load_it(monkeypatch):
    # An analyst's first question about a network app is which servers it talks to.
    # `strings -g http` answered with the strings and `xrefs string` with the readers
    # of one of them, one command for each. `behavior` gives both under `network`: the
    # host, the string that states it, and who loads that string. A string held in a
    # const instance is found too, with the constant named, since the function then
    # loads the constant and never the string.
    #
    # The corpus app states no host, so two of its strings are set to one here: a
    # string a function loads from its own pool slot, and the language code inside
    # the const Locale at pool_0xc28.
    _needs_capstone()
    import io
    import contextlib
    import json
    from jadart import cli
    from jadart.disasm import (build_pool_map, load_instructions, pool_byte_offset,
                               pool_xrefs)
    image, fr, hdr = load_instructions(CLEAN)
    held = build_pool_map(fr, image.arch).held
    inst = fr.instances[held.ref(0xc28)]
    (locale,) = [v for _o, raw, v in held._slots(inst[1], inst[2])
                 if not raw and fr.strings.get(v) == "und"]
    direct = next(
        (pool_byte_offset(i, image.arch), v) for i, (k, v) in enumerate(fr.pool)
        if k == "ref" and fr.strings.get(v) == "flags")
    loaders = pool_xrefs(image, {direct[0], 0xc28})
    assert loaders[direct[0]] and loaders[0xc28]

    def run(*argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.main(["behavior", CLEAN, *argv])
        assert rc == 0
        return buf.getvalue()

    # As it is, the app states none, and the document says so with an empty list.
    doc = json.loads(run("-j"))
    assert {c["id"]: c.get("hosts") for c in doc["categories"]}["network"] == []
    assert "hosts" not in run()

    fr.strings[direct[1]] = "https://api.example.com/v1/login"
    fr.strings[locale] = "cdn.example.net"
    monkeypatch.setattr(cli, "_load", lambda args: (image, fr, hdr))
    doc = json.loads(run("-j"))
    for c in doc["categories"]:
        assert ("hosts" in c) == (c["id"] == "network"), c["id"]
    hosts = {c["id"]: c for c in doc["categories"]}["network"]["hosts"]
    assert [h["host"] for h in hosts] == ["api.example.com", "cdn.example.net"], hosts
    (url,), (bare,) = hosts[0]["strings"], hosts[1]["strings"]
    assert url["value"] == "https://api.example.com/v1/login", url
    (slot,) = url["held_by"]
    assert slot["pool_offset"] == direct[0] and slot["constant"] is None, slot
    assert [r["pc_offset"] for r in slot["referenced_by"]] == sorted(
        cr.pc_offset for cr in loaders[direct[0]]), slot
    assert all(r["va"] is not None and r["name"] for r in slot["referenced_by"]), slot
    (slot,) = bare["held_by"]
    assert slot["pool_offset"] == 0xc28, slot
    assert slot["constant"].startswith("const Locale{"), slot
    assert [r["pc_offset"] for r in slot["referenced_by"]] == [
        cr.pc_offset for cr in loaders[0xc28]], slot

    text = run()
    lines = text.splitlines()
    at = next(i for i, ln in enumerate(lines) if ln.strip().startswith("hosts"))
    assert "2 that a string of the snapshot states" in lines[at], lines[at]
    assert lines[at + 1].strip() == "api.example.com", lines[at + 1]
    assert '"https://api.example.com/v1/login"' in lines[at + 2], lines[at + 2]
    assert f"pool_0x{direct[0]:x}" in lines[at + 2], lines[at + 2]
    assert lines[at + 3].split()[1] == url["held_by"][0]["referenced_by"][0]["name"]
    rest = "\n".join(lines[at:])
    assert "cdn.example.net" in rest and "inside const Locale{" in rest, rest[:1500]
    # The host list belongs to the network part and ends before the next heading.
    assert text.index("hosts") < text.index("TLS and certificates"), text[:3000]


def test_behavior_gives_a_virtual_call_only_when_it_can_land_on_one_target():
    # A virtual site is a call to the target only when every row of the dispatch table
    # at its selector offset is that target. The graph's own set keeps the name that
    # wins a vote, and a nameless row never votes: all 27 one-target offsets of the
    # clean fixture also hold rows of other, nameless functions, so the receiver may
    # land on any of them and none is reported (#447).
    _needs_capstone()
    from jadart.disasm import load_instructions
    from jadart.dispatch import ORIGIN_ELEMENT_ARM64
    from jadart import callgraph as cg
    image, fr, _hdr = load_instructions(CLEAN)
    pcs = {cr.pc_offset for cr in image.all_ranges}
    got = cg.call_sites(image, fr, pcs)
    idx = cg._graph(image, fr, None, pcs)
    entries, _n, cids, _s, _r = cg._selector_ctx(image, fr, None)

    def rows(off):
        sel = off + ORIGIN_ELEMENT_ARM64
        return {image.pcs[entries[c + sel] - 1] for c in cids
                if 0 <= c + sel < len(entries) and entries[c + sel] is not None
                and 0 < entries[c + sel] <= len(image.pcs)}

    voted = {off for off, t in idx.sel_targets.items() if len(t) == 1}
    assert len(voted) == 27 and all(len(rows(off)) > 1 for off in voted)
    for t, s in got.items():
        for c, a in s["virtual"]:
            offs = [off for x, off in idx.sites[c] if x == a]
            assert offs and all(rows(off) == {t} for off in offs), (hex(t), hex(c))
    assert not any(s["virtual"] for s in got.values())
    # Every direct edge has its bl on arm64, and the bl is inside the caller.
    ranges = {cr.pc_offset: cr for cr in image.all_ranges}
    for t, s in got.items():
        for c, a in s["direct"]:
            assert a is not None and c <= a < c + ranges[c].size, (hex(t), hex(c), a)

    # A crafted table, where the accepting path has something to accept. Both of C's
    # sites have T as the graph's only target; at offset 8 every class's row is T, at
    # offset 16 one class's row is a nameless U. Only the site at offset 8 is T's.
    from types import SimpleNamespace as NS
    from unittest import mock
    C, T, U = 0x100, 0x200, 0x300
    fake = NS(all_ranges=[NS(pc_offset=p, size=16) for p in (C, T, U)],
              text=bytes(0x400), pcs=[C, T, U])
    idx = NS(callers={}, pool=set(), pool_refs={}, may_be_called_by={T: [C]},
             sites={C: [(0x104, 8), (0x108, 16)]}, sel_targets={8: {T}, 16: {T}})
    table = [None] * (ORIGIN_ELEMENT_ARM64 + 32)
    for cid, (at8, at16) in enumerate(((2, 2), (2, 3))):
        table[ORIGIN_ELEMENT_ARM64 + 8 + cid] = at8
        table[ORIGIN_ELEMENT_ARM64 + 16 + cid] = at16
    with mock.patch.object(cg, "_graph", lambda *a: idx), \
            mock.patch.object(cg, "_selector_ctx",
                              lambda *a: (table, {}, [0, 1], {0, 1}, None)), \
            mock.patch.object(cg, "arch_name", lambda image: "arm64"):
        crafted = cg.call_sites(fake, None, {T})
    assert crafted[T]["virtual"] == [(C, 0x104)], crafted


def test_behavior_reads_a_pool_load_by_the_slot_object_and_never_as_a_call():
    # The graph gives a pool slot to the first function of the slot's name, so a getter
    # that tears off its own `equals` was listed as calling drift's Expression.equals
    # (tsdm), and a load is a reference anyway, not a call. call_sites keeps the two
    # apart: a direct caller has a `bl` to the target, and a reference is a load of a
    # slot whose own Function is the target (#447). On the clean fixture 115 of the
    # graph's 312 name-matched pool pairs are not the slot's object.
    _needs_capstone()
    import struct
    from jadart.disasm import load_instructions
    from jadart import callgraph as cg
    image, fr, _hdr = load_instructions(CLEAN)
    pcs = {cr.pc_offset for cr in image.all_ranges}
    got = cg.call_sites(image, fr, pcs)
    for t, s in got.items():
        for c, a in s["direct"]:
            w = struct.unpack_from("<I", image.text, a)[0]
            assert w >> 26 == 0x25, (hex(t), hex(c), hex(a))
            imm = w & 0x03FFFFFF
            imm -= (imm & 0x02000000) << 1
            assert a + imm * 4 == t, (hex(t), hex(c), hex(a))
    idx = cg._graph(image, fr, None, pcs)
    slot_pc = cg._function_slot_pcs(image, fr, getattr(image, "arch", None))
    byobj = {(c, t) for t, loads in idx.pool_refs.items() for c, _a in loads}
    wrong = {(c, t) for c, t in idx.pool if (c, t) not in byobj}
    assert len(wrong) >= 100, len(wrong)
    for t, s in got.items():
        for c, a in s["reference"]:
            assert (c, t) not in wrong and (c, t) in byobj, (hex(t), hex(c))
    assert sum(len(s["reference"]) for s in got.values()) > 700
    # One site decoded by hand, not by pool_refs: 0x9ff20 in 0x9febc is
    # `ldr x1, [x27, #0x2658]`, PP (x27) untagged, entries 8 bytes from 0x10, so it reads
    # pool entry 0x4c9, a ref to the Function whose code starts at 0xa0024.
    w = struct.unpack_from("<I", image.text, 0x9ff20)[0]
    assert (w & 0xFFC00000, (w >> 5) & 31, w & 31) == (0xF9400000, 27, 1), hex(w)
    assert ((w >> 10) & 0xFFF) * 8 == 0x2658
    fn = {cr.pc_offset: ref for ref, cr in image.code_ranges.items()}[0xa0024]
    assert fr.pool[(0x2658 - 0x10) // 8] == ("ref", fn)
    assert (0x9febc, 0x9ff20) in got[0xa0024]["reference"]
    assert set(slot_pc.values()) >= {t for t, s in got.items() if s["reference"]}

    # Asked about one function, the graph decodes only the ranges that can reach it,
    # chosen by the slots that hold it, not by the slots that share its name.
    shadowed = sorted({t for c, t in byobj if (c, t) not in idx.pool})[:4]
    assert shadowed
    for t in shadowed:
        one = cg.call_sites(image, fr, {t})[t]
        assert one["reference"] == got[t]["reference"], hex(t)

    # A target whose words are not arm64's has its sites read off the decoded rows, and
    # they are the ones the words give (#448).
    from unittest import mock
    with mock.patch.object(cg, "arch_name", lambda image: "arm"):
        rows = cg.call_sites(image, fr, pcs)
        assert {t: sorted(s["direct"]) for t, s in rows.items()} == {
            t: sorted(s["direct"]) for t, s in got.items()}

        # Where no row gives the call, a caller is given without a site, and a pair the
        # graph has from a pool load is not given as a call: nothing read says one
        # follows it.
        with mock.patch.object(cg, "_graph", lambda *a: idx), mock.patch.object(
                cg, "row_kinds", lambda image, dis: [(None, None)] * len(dis)):
            blind = cg.call_sites(image, fr, pcs)
    calls = {(c, t) for t, s in got.items() for c, _a in s["direct"]}
    seen = {(c, t) for t, s in blind.items() for c, a in s["direct"]}
    assert all(a is None for s in blind.values() for _c, a in s["direct"])
    assert calls - idx.pool <= seen <= calls
    assert not seen & idx.pool, len(seen & idx.pool)


def test_behavior_on_the_obf_fixture_says_what_it_could_not_name():
    # On an --obfuscate build package URIs are renamed and most functions lose name and
    # library, so no category can claim them. The report must say that, and must not
    # print "absent" for a category whose code may be here under no name (#447).
    _needs_capstone()
    import io
    import contextlib
    import json
    from jadart import cli
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        rc = cli.main(["behavior", OBF, "-j"])
    assert rc == 0
    doc = json.loads(buf.getvalue())
    assert doc["nameless"] > doc["functions"] // 2, (doc["nameless"], doc["functions"])
    assert doc["renamed_libraries"] > 0
    assert any("neither a name nor a library" in n and "dart: ones included" in n
               for n in doc["notes"]), doc["notes"]
    assert doc["app_package"] is None
    assert any("renamed" in n for n in doc["notes"]), doc["notes"]
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        cli.main(["behavior", OBF])
    text = buf.getvalue()
    assert "in this binary" not in text and "absent" not in text, text[:1500]
    assert text.count("no function the snapshot places in its libraries") == \
        sum(1 for c in doc["categories"] if not c["present"]), text[:1500]
    assert "neither a name nor a library" in text, text[-1500:]
    # `main` is a name in the snapshot; what is missing is a function row for it.
    assert "no function row the snapshot places carries a top-level main" in text, \
        text[:400]


def test_ffi_refuses_a_target_the_lifter_does_not_model(monkeypatch):
    """`ffi` says what each native library is asked for, and that is read off the lifted
    code. On a target with no lifter it caught the refusal and printed every library as
    asking for nothing, which no code was read to say. It refuses by name instead, as
    `decompile` does (#448). arm32 stands for such a target, x86_64 having a lifter now
    (#589): the refusal comes before any code is read, so a build called arm says it."""
    import io
    import contextlib
    from jadart import cli, disasm, versions
    if not os.path.exists(CLEAN):
        _skip("  SKIP test_ffi_refuses_a_target_the_lifter_does_not_model (no fixture)")
    image, fr, hdr = disasm.load_instructions(CLEAN)
    monkeypatch.setattr(image, "arch", versions.Arch("arm", 4, False))
    monkeypatch.setattr(disasm, "load_instructions", lambda _path: (image, fr, hdr))
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(["ffi", CLEAN])
    assert rc != 0 and "this snapshot is arm" in err.getvalue(), err.getvalue()
    assert "no literal" not in out.getvalue(), out.getvalue()


def _behavior(*argv):
    """What `jadart behavior` prints for these arguments, which has to succeed."""
    import contextlib
    import io
    from jadart import cli
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        rc = cli.main(["behavior", *argv])
    assert rc == 0, rc
    return buf.getvalue()


def test_behavior_without_a_call_graph_does_not_say_that_nothing_calls():
    # With no capstone there is no call graph. Every category said "no call or reference
    # from outside Dart, Flutter and its own libraries" all the same, the one the app
    # calls too, and `calls` was an empty list: nobody had looked (#784).
    import json
    from unittest import mock
    from jadart.disasm import MissingDisassembler
    with mock.patch("jadart.callgraph.call_sites",
                    side_effect=MissingDisassembler("no capstone")):
        text, doc = _behavior(CLEAN), json.loads(_behavior(CLEAN, "-j"))
    assert "no call or reference" not in text, text
    unknown = "  who calls them is not known here: there is no call graph\n"
    present = [c for c in doc["categories"] if c["present"]]
    assert len(present) == 6 and text.count(unknown) == 6, text
    assert "// no call graph, so no callers are listed: " in text
    for c in doc["categories"]:
        assert c["calls"] is None, c["id"]
        assert c["callers_without_library"] is None, c["id"]
        assert c["callers_without_library_named"] is None, c["id"]


def test_behavior_without_code_to_read_lists_hosts_and_objects_and_not_their_users():
    # Who loads a string is read off the instructions too. Where they cannot be read, a
    # host said "no function loads this slot by itself", and a shared object in the pool
    # ended the command. The fixtures state no host and name no library, so one is put in
    # for the host, and two strings of the app stand in for the libraries.
    import json
    from unittest import mock
    from jadart import cli
    from jadart.disasm import UnsupportedArch

    def one_host(_fr, _held, offset_of):
        return [{"host": "api.example.com", "strings": [
            {"value": "https://api.example.com/v1",
             "held_by": [{"pool_offset": offset_of(5), "constant": None}]}]}]

    for path in (CLEAN, CLEAN_X64):
        with mock.patch("jadart.disasm.pool_xrefs",
                        side_effect=UnsupportedArch("no decoder here")), \
                mock.patch("jadart.behavior.stated_hosts", one_host), \
                mock.patch.object(cli, "_soname_re",
                                  lambda: re.compile(r'^"FLUBENCH')):
            text, doc = _behavior(path), json.loads(_behavior(path, "-j"))
        cats = {c["id"]: c for c in doc["categories"]}
        objects = cats["native"]["shared_objects"]
        assert objects and all(o["referenced_by"] is None for o in objects), objects[:2]
        (host,) = cats["network"]["hosts"]
        assert host["strings"][0]["held_by"][0]["referenced_by"] is None, host
        assert "no function loads this slot" not in text, text
        assert text.count("which functions load this slot is not known here\n") == 1
        assert text.count("which functions load the name is not known here\n") == \
            len(objects)
        assert "// the hosts and the shared objects are listed without the functions " \
            "that load" in text


def test_behavior_gives_the_address_of_a_call_on_x86_64():
    # call_sites read arm64 words only, so behavior printed "call, site not read" for
    # every direct call of an x86_64 or arm32 build whose rows jadart decodes. A site
    # is the call row itself: it branches to the target, inside the caller (#448).
    _needs_capstone()
    image, fr, _hdr = _x64_fixture()
    from jadart.branches import CALL, x64_branch
    from jadart.callgraph import build_index, call_sites
    idx = build_index(image, fr, virtual=False)
    by_pc = {cr.pc_offset: cr for cr in image.all_ranges}
    targets = sorted(idx.callers, key=lambda t: (-len(idx.callers[t]), t))[40:80]
    sites = call_sites(image, fr, targets)
    n = 0
    for t in targets:
        direct = sites[t]["direct"]
        assert {c for c, _at in direct} >= {c for c in idx.callers[t]
                                            if (c, t) not in idx.pool}, hex(t)
        for c, at in direct:
            assert at is not None and c <= at < c + by_pc[c].size, (hex(c), at)
            assert x64_branch(image.text, at) == (CALL, t), (hex(at), hex(t))
            n += 1
    assert n >= 400, n

"""choose.py: the apps of track B, worked out from pool.json.gz by the rule in RULES.md.

  choose.py apps DIR      take the apps, download each into DIR and write apps.json
  choose.py fetch DIR     download the APKs of apps.json again, checking each sha256;
                          DIR/PACKAGE/libapp.so is kept and the APK removed

Nothing here runs a decompiler, and nothing it reads came from one: the pool holds what
F-Droid's index and the first bytes of each libapp.so say."""
import gzip
import hashlib
import json
import os
import shutil
import sys
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
SEED = "track-b-1"
APPS, PER_RELEASE = 12, 2
LIB_SIZE = (2_000_000, 20_000_000)
LIB = "lib/arm64-v8a/libapp.so"
FRAMEWORK = b"package:flutter/src/widgets/framework.dart"
LICENCES = {"0BSD", "AGPL-3.0-only", "AGPL-3.0-or-later", "Apache-2.0", "BSD-2-Clause",
            "BSD-3-Clause", "CC0-1.0", "EUPL-1.2", "GPL-2.0-only", "GPL-2.0-or-later",
            "GPL-3.0-only", "GPL-3.0-or-later", "ISC", "LGPL-2.1-only",
            "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later", "MIT", "MPL-2.0",
            "Unlicense"}
# The snapshot hashes that every one of the four tools lists by name, and the release each
# is known by. Read out of: Jadart framework/jadart/versions.py; AOTopsy 1.6.0
# internal/snapshot/version.go; dae 0.1.17 profiles/sdk/version_hashes.json; flutterdec
# 0.1.0-alpha.4 data/dart-profiles.json. 3.0.6, 3.1.5 and 3.12.0 are not in dae's table,
# 3.13.0 is not in flutterdec's, and 3.14 is in Jadart's alone.
RELEASES = {
    "adb4292f3ec25074ca70abcd2d5c7251": "2.19.6",
    "aa64af18e7d086041ac127cc4bc50c5e": "3.0.1",
    "f71c76320d35b65f1164dbaa6d95fe09": "3.2.6",
    "ee1eb666c76a5cb7746faf39d0b97547": "3.3.4",
    "d20a1be77c3d3c41b2a5accaee1ce549": "3.4.4",
    "80a49c7111088100a233b2ae788e1f48": "3.5.4",
    "f956f595844a2f845a55707faaaa51e4": "3.6.2",
    "d91c0e6f35f0eb2e44124e8f42aa44a7": "3.7.2",
    "830f4f59e7969c70b595182826435c19": "3.8.1",
    "97ff04a728735e6b6b098bdf983faaba": "3.9.2",
    "1ce86630892e2dca9a8543fdb8ed8e22": "3.10.9",
    "78da37fed6bf1489361a312568249f3f": "3.11.5",
    "ace654289f5abc240509fc941453ebc5": "3.12.2",
}


def author(source):
    """host/owner of a source URL: two apps of one author often share their code."""
    parts = source.split("://", 1)[-1].lower().split("/")
    return "/".join(parts[:2])


def eligible(app):
    """Why an app is out before the draw, or None."""
    f = app["features"].split()
    if app["licence"] not in LICENCES:
        return "licence"
    if app["dart_hash"] not in RELEASES:
        return "a Dart release one of the tools does not list"
    if "compressed-pointers" not in f or "product" not in f or f[0] != "product":
        return "not a release build with compressed pointers"
    if "dwarf_stack_traces_mode" in f or "dwarf_stack_traces" in f:
        return "names moved out of the snapshot (dwarf_stack_traces)"
    if not LIB_SIZE[0] <= app["libapp_size"] <= LIB_SIZE[1]:
        return "size of libapp.so"
    return None


def choose(apps, unnamed=()):
    """(taken, {package: why not}) over the whole pool, in the order of the draw.
    `unnamed`: packages whose libapp.so was read and does not name the framework's
    libraries, so was built with --obfuscate."""
    key = lambda a: hashlib.sha256(f"{SEED}:{a['package']}".encode()).hexdigest()
    taken, out, per, authors = [], {}, {}, set()
    for a in sorted(apps, key=key):
        why = eligible(a)
        if why is None and a["package"] in unnamed:
            why = "built with --obfuscate"
        if why is None and per.get(a["dart_hash"], 0) >= PER_RELEASE:
            why = f"{PER_RELEASE} apps of its Dart release are in"
        if why is None and author(a["source"]) in authors:
            why = "an app of the same author is in"
        if why is None and len(taken) == APPS:
            why = f"{APPS} apps are in"
        if why:
            out[a["package"]] = why
            continue
        per[a["dart_hash"]] = per.get(a["dart_hash"], 0) + 1
        authors.add(author(a["source"]))
        taken.append(dict(a, dart=RELEASES[a["dart_hash"]]))
    return taken, out


def pool():
    return json.load(gzip.open(os.path.join(HERE, "pool.json.gz"), "rt"))


def fetch(app, root):
    """root/PACKAGE/libapp.so out of the APK with the recorded sha256."""
    from pool import REPOS
    dst = os.path.join(root, app["package"])
    lib = os.path.join(dst, "libapp.so")
    if os.path.exists(lib) and sha(lib) == app.get("libapp_sha256"):
        return lib
    os.makedirs(dst, exist_ok=True)
    apk = os.path.join(dst, "app.apk")
    hosts = REPOS + tuple(h[:-4] + "archive" for h in REPOS)   # old files move there
    for host in hosts:
        try:
            with urllib.request.urlopen(f"{host}/{app['file']}", timeout=60) as r, \
                    open(apk, "wb") as f:
                shutil.copyfileobj(r, f)
        except OSError:
            continue
        if sha(apk) == app["sha256"]:
            break
    else:
        raise SystemExit(f"{app['package']}: no mirror sent the file with sha256 "
                         f"{app['sha256']}")
    with zipfile.ZipFile(apk) as z, open(lib, "wb") as f:
        f.write(z.read(LIB))
    os.remove(apk)
    if app.get("libapp_sha256") not in (None, sha(lib)):
        raise SystemExit(f"{app['package']}: libapp.so is not the one recorded")
    return lib


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for part in iter(lambda: f.read(1 << 20), b""):
            h.update(part)
    return h.hexdigest()


def main():
    path = os.path.join(HERE, "apps.json")
    if sys.argv[1] == "fetch":
        for a in json.load(open(path)):
            print(a["package"], fetch(a, sys.argv[2]), flush=True)
        return
    unnamed = set()
    while True:                      # an obfuscated app shows only once it is here
        taken, out = choose(pool()["apps"], unnamed)
        bad = set()
        for a in taken:
            lib = fetch(a, sys.argv[2])
            a["libapp_sha256"] = sha(lib)
            if FRAMEWORK not in open(lib, "rb").read():
                bad.add(a["package"])
        if not bad:
            break
        unnamed |= bad
    json.dump(taken, open(path, "w"), indent=1)
    for a in taken:
        print(a["dart"], a["package"], a["version"], a["licence"], a["libapp_size"])
    why = {}
    for w in out.values():
        why[w] = why.get(w, 0) + 1
    for w, n in sorted(why.items(), key=lambda t: -t[1]):
        print(f"{n:4d} out: {w}")


if __name__ == "__main__":
    main()

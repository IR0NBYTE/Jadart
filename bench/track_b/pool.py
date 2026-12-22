"""pool.py INDEX OUT: every F-Droid package whose arm64-v8a build is a Flutter app, with
the facts the selection rule (RULES.md, track B) reads and nothing else.

INDEX is F-Droid's index-v2.json. Of each package the arm64-v8a file with the highest
version code is looked at over HTTP range requests: the archive's directory says whether
lib/arm64-v8a/libapp.so and libflutter.so are in it, and the start of libapp.so holds the
Dart snapshot header, whose 32 hex digits name the Dart release. No tool is run and no
APK is downloaded whole. The requests go to mirrors the index itself lists, because
f-droid.org slows a client down after a few of them; `choose.py fetch` checks the sha256
of every file it keeps, so which host sent it does not matter."""
import concurrent.futures as cf
import json
import re
import struct
import sys
import time
import urllib.request
import zlib

REPOS = ("https://plug-mirror.rcac.purdue.edu/fdroid/repo",
         "https://mirror.fcix.net/fdroid/repo",
         "https://mirrors.dotsrc.org/fdroid/repo",
         "https://ftp.gwdg.de/pub/android/fdroid/repo",
         "https://f-droid.org/repo")
LIB = b"lib/arm64-v8a/libapp.so"
ENGINE = b"lib/arm64-v8a/libflutter.so"
HEADER = re.compile(rb"\xf5\xf5\xdc\xdc.{16}([0-9a-f]{32})([ -~]*)\x00", re.S)


def newest_arm64(index):
    """(package, version, licence, file row) of each package with an arm64-v8a file."""
    out = []
    for name, p in sorted(index["packages"].items()):
        rows = [v for v in p["versions"].values()
                if "arm64-v8a" in v["manifest"].get("nativecode", [])]
        if rows:
            v = max(rows, key=lambda v: (v["manifest"]["versionCode"], v["file"]["name"]))
            out.append((name, v["manifest"], p["metadata"].get("license", ""), v["file"],
                        p["metadata"].get("sourceCode", "")))
    return out


def ranged(path, lo, hi):
    """Bytes lo to hi of a repository file, from the first mirror that sends them."""
    start = sum(path.encode()) % 2
    for host in REPOS[start:] + REPOS[:start]:
        try:
            q = urllib.request.Request(host + path, headers={"Range": f"bytes={lo}-{hi}"})
            with urllib.request.urlopen(q, timeout=20) as r:
                data = r.read()
                if r.status == 206 and len(data) == hi - lo + 1:
                    return data
        except OSError:
            time.sleep(0.5)
    raise OSError(f"no mirror sent {path}")


def directory(path, size):
    """{name: (method, packed size, size, header offset)} of a remote zip."""
    tail_at = max(0, size - 65536)
    tail = ranged(path, tail_at, size - 1)
    end = tail.rfind(b"PK\x05\x06")
    if end < 0:
        raise ValueError("no end of central directory")
    n, length, at = struct.unpack_from("<HII", tail, end + 10)
    data = tail[at - tail_at:] if at >= tail_at else ranged(path, at, at + length - 1)
    out, k = {}, 0
    for _ in range(n):
        if data[k:k + 4] != b"PK\x01\x02":
            raise ValueError("central directory row")
        method, = struct.unpack_from("<H", data, k + 10)
        packed, full = struct.unpack_from("<II", data, k + 20)
        a, b, c = struct.unpack_from("<HHH", data, k + 28)
        head, = struct.unpack_from("<I", data, k + 42)
        out[data[k + 46:k + 46 + a]] = (method, packed, full, head)
        k += 46 + a + b + c
    return out


def look(row):
    name, man, licence, file, source = row
    path = file["name"]
    d = directory(path, file["size"])
    if LIB not in d or ENGINE not in d:
        return None
    method, packed, full, head = d[LIB]
    raw = ranged(path, head, min(file["size"], head + min(packed, 262144) + 512) - 1)
    a, b = struct.unpack_from("<HH", raw, 26)
    body = raw[30 + a + b:]
    if method == 8:
        body = zlib.decompressobj(-15).decompress(body)
    m = HEADER.findall(body)
    return dict(package=name, version=man["versionName"], code=man["versionCode"],
                licence=licence, source=source, file=file["name"].lstrip("/"),
                sha256=file["sha256"], apk_size=file["size"], libapp_size=full,
                dart_hash=m[0][0].decode() if m else "",
                features=m[-1][1].decode() if m else "")


def main():
    index = json.load(open(sys.argv[1]))
    rows, out, bad = newest_arm64(index), [], []
    with cf.ThreadPoolExecutor(8) as ex:
        jobs = {ex.submit(look, r): r[0] for r in rows}
        for i, j in enumerate(cf.as_completed(jobs)):
            try:
                r = j.result()
                if r:
                    out.append(r)
            except Exception as e:
                bad.append([jobs[j], f"{type(e).__name__}: {e}"])
            if i % 200 == 0:
                print(i, len(out), len(bad), file=sys.stderr, flush=True)
    out.sort(key=lambda r: r["package"])
    json.dump(dict(index_timestamp=index["repo"]["timestamp"], arm64_packages=len(rows),
                   unreadable=sorted(bad), apps=out), open(sys.argv[2], "w"), indent=0)
    print(len(rows), "packages,", len(out), "Flutter,", len(bad), "unreadable")


if __name__ == "__main__":
    main()

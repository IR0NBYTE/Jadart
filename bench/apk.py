"""apk.py LIBAPP LIBFLUTTER OUT.apk: the planted library as an app would ship it, for a
tool that wants a whole APK (flutterdec with its Blutter backend, #599).

The archive is the least an arm64 Flutter APK can be: a compiled AndroidManifest.xml and
the two libraries under lib/arm64-v8a/. It holds no Java code and says so
(android:hasCode="false"), and it is not signed: it is read here, never installed. The
bytes depend only on the two libraries."""
import struct
import sys
import zipfile

ANDROID = "http://schemas.android.com/apk/res/android"
#: The attribute ids of android.R.attr that the manifest below uses.
ATTR_IDS = {"hasCode": 0x0101000c, "minSdkVersion": 0x0101020c,
            "versionCode": 0x0101021b, "targetSdkVersion": 0x01010270}
#: (tag, [(android attribute or `package`, value)], children), the package being the one
#: of flubench/app, which the fixture was built from.
MANIFEST = ("manifest", [("versionCode", 1), ("package", "com.yinko.flubench_corpus")], [
    ("uses-sdk", [("minSdkVersion", 24), ("targetSdkVersion", 36)], []),
    ("application", [("hasCode", False)], [])])


def axml(root):
    """`root` as the binary XML of an APK (AOSP ResourceTypes.h)."""
    names = [*ATTR_IDS]                       # an attribute's id is found by its string's
    none = 0xFFFFFFFF                         # index, so these come first

    def s(text):
        if text not in names:
            names.append(text)
        return names.index(text)

    def chunk(kind, header, body):
        return struct.pack("<HHI", kind, 8 + len(header),
                           8 + len(header) + len(body)) + header + body

    def node(kind, body):
        return chunk(kind, struct.pack("<II", 1, none), body)       # line 1, no comment

    def value(v):
        if isinstance(v, str):
            return s(v), 0x03, s(v)
        if isinstance(v, bool):
            return none, 0x12, 0xFFFFFFFF if v else 0
        return none, 0x10, v

    def element(tag, attrs, children):
        out = b""
        for name, v in attrs:
            raw, kind, data = value(v)
            out += struct.pack("<IIIHBBI", s(ANDROID) if name in ATTR_IDS else none,
                               s(name), raw, 8, 0, kind, data)
        yield node(0x0102, struct.pack("<IIHHHHHH", none, s(tag), 20, 20, len(attrs),
                                       0, 0, 0) + out)
        for child in children:
            yield from element(*child)
        yield node(0x0103, struct.pack("<II", none, s(tag)))

    scope = struct.pack("<II", s("android"), s(ANDROID))
    body = b"".join([node(0x0100, scope), *element(*root), node(0x0101, scope)])
    at, text = [], b""
    for n in names:                           # UTF-16, each with its length and a NUL
        at.append(len(text))
        text += struct.pack("<H", len(n)) + n.encode("utf-16-le") + b"\0\0"
    text += b"\0" * (-len(text) % 4)
    pool = chunk(0x0001, struct.pack("<5I", len(names), 0, 0, 28 + 4 * len(names), 0),
                 struct.pack(f"<{len(names)}I", *at) + text)
    ids = chunk(0x0180, b"", struct.pack(f"<{len(ATTR_IDS)}I", *ATTR_IDS.values()))
    return chunk(0x0003, b"", pool + ids + body)


def pack(libapp, libflutter, out):
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        libs = "lib/arm64-v8a/"
        for name, data in (("AndroidManifest.xml", axml(MANIFEST)),
                           (libs + "libapp.so", open(libapp, "rb").read()),
                           (libs + "libflutter.so", open(libflutter, "rb").read())):
            entry = zipfile.ZipInfo(name)                     # dated 1980, whoever packs
            entry.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(entry, data)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    pack(*sys.argv[1:])

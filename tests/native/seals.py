"""seals.py LIB: a file that is not the engine its seal describes is never loaded.

Each case is a copy of LIB and its seal with something changed, loaded in a child,
since what the seal guards against ends the process. Prints a line a case and the
count of those that did not go as wanted; the exit status is 1 if there is one.
"""
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..")]

from jadart import native  # noqa: E402


def load(path, alone=None):
    """What loading `path` does, from a child: the first line of what it said. With
    `alone`, through a copy of the loader that stands in that folder by itself."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            pkg = native
            if alone:
                sys.path.insert(0, alone)
                import native as pkg                    # noqa: F811
            eng = pkg.Engine(path, check_source=False)
            text = "loaded, %d exports" % eng.lib.jd_nexports()
        except RuntimeError as e:
            text = "refused: %s" % e
        except BaseException as e:                      # noqa: B902
            # Not what a caller that falls back on RuntimeError would catch.
            text = "RAISED %s: %s" % (type(e).__name__, e)
        os.write(w, text.encode()[:4000])
        os._exit(0)
    os.close(w)
    text = os.read(r, 4096).decode()
    os.close(r)
    _, status = os.waitpid(pid, 0)
    return "DIED OF SIGNAL %d" % (status & 127) if status & 127 else text


def main(lib):
    bad = 0
    size = os.path.getsize(lib)
    with tempfile.TemporaryDirectory() as d:
        copy = os.path.join(d, "libjd.so")

        def case(name, want, make, alone=None):
            nonlocal bad
            shutil.copy(lib, copy)
            shutil.copy(lib + ".seal", copy + ".seal")
            make()
            got = load(copy, alone)
            ok = got.startswith(want)
            bad += not ok
            print("%s %-34s %s" % ("ok " if ok else "BAD", name, got[:110]))

        def cut(n):
            def make():
                with open(copy, "r+b") as f:
                    f.truncate(n)
            return make

        def flip(at):
            def make():
                with open(copy, "r+b") as f:
                    f.seek(at)
                    b = f.read(1)
                    f.seek(at)
                    f.write(bytes([b[0] ^ 1]))
            return make

        case("as built", "loaded", lambda: None)
        for n in (0, 1, 63, 64, 4095, 4096, 65536, size // 3, size // 2, size - 4096,
                  size - 1):
            case("cut to %d bytes" % n, "refused", cut(n))
        for at in (0, 24, 4096, size // 3, size // 2, size - 1):
            case("a bit changed at %d" % at, "refused", flip(at))
        case("no seal", "refused", lambda: os.remove(copy + ".seal"))
        case("an empty seal", "refused", lambda: open(copy + ".seal", "w").close())
        case("a seal of another file", "refused",
             lambda: open(copy + ".seal", "w").write(
                 '{"bytes": 1, "sha256": "", "made_with": ""}'))
        case("a longer file", "refused", lambda: open(copy, "ab").write(b"\0"))
        seal = open(lib + ".seal").read()

        def reseal(text):
            def make():
                with open(copy + ".seal", "w") as f:
                    f.write(text)
            return make

        def other(data):
            # Another file under the engine's name, with a seal written for it.
            def make():
                with open(copy, "wb") as f:
                    f.write(data)
                native.seal(copy)
            return make

        case("a seal nested 100000 deep", "refused", reseal("[" * 100000 + "]" * 100000))
        case("a seal of 5000 bytes", "refused", reseal(" " * 5000 + seal))
        case("a seal that is a list", "refused", reseal("[" + seal + "]"))
        case("a seal that is not text", "refused", reseal("\xff\xfe" + seal))
        case("a length that is a float", "refused",
             reseal(seal.replace('"bytes": %d' % size, '"bytes": %d.0' % size)))
        case("a length that is true", "refused",
             reseal(seal.replace('"bytes": %d' % size, '"bytes": true')))
        case("text, sealed as an engine", "refused", other(b"not a library\n" * 100))
        # A real library that is no engine, where this system has one at hand.
        for name in ("/lib/x86_64-linux-gnu/libm.so.6",
                     "/lib/x86_64-linux-gnu/libz.so.1"):
            if os.path.exists(name):
                with open(name, "rb") as f:
                    data = f.read()
                case("%s, sealed as an engine" % os.path.basename(name), "refused",
                     other(data))
        # The loader with no rt/ beside it: what it is made with cannot be told.
        alone = os.path.join(d, "alone")
        os.makedirs(os.path.join(alone, "native"))
        for name in ("__init__.py", "wire.py", "check.py"):
            shutil.copy(os.path.join(os.path.dirname(native.__file__), name),
                        os.path.join(alone, "native", name))
        case("a loader without its runtime", "refused", lambda: None, alone)
        # A checkout with other line ends is the same source.
        crlf = os.path.join(d, "crlf")
        shutil.copytree(os.path.dirname(native.__file__), os.path.join(crlf, "native"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        for folder, _dirs, files in os.walk(os.path.join(crlf, "native")):
            for name in files:
                if name.endswith((".h", ".cpp", ".inc", ".json")):
                    p = os.path.join(folder, name)
                    with open(p, "rb") as f:
                        data = f.read()
                    with open(p, "wb") as f:
                        f.write(data.replace(b"\n", b"\r\n"))
        case("a checkout with CRLF line ends", "loaded", lambda: None, crlf)
    print("%d cases not as wanted" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))

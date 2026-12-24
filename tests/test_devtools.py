"""The other scripts in tools/: fencecheck, measure, bench, tagwatch, the generators."""
import os
import re
import sys
import unittest

import pytest

from helpers import CLEAN, DART_3_13, DART_3_14_BETA, KNOWN_HASH, _needs_capstone, _skip


def test_hashed_file_list_is_read_per_version():
    # The hash input is itself version-dependent. The 15 files are the same, but Dart 3.8
    # lists the seven headers before the eight sources while 3.12 is plain alphabetical, and
    # MD5 is order-sensitive. Hardcoding 3.12's order silently produced a hash no 3.8 binary
    # carries, which looked exactly like "that version is unidentifiable".
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    from sdk_source import snapshot_files, VM_SNAPSHOT_FILES
    cache = os.path.join(os.path.dirname(__file__), "..", ".sdkcache")
    old = os.path.join(cache, "b04011c77cd93e6ab9144af37976733b558d716c")
    if not (os.path.isdir(old) or os.environ.get("JADART_SDK_FETCH")):
        _skip("  SKIP test_hashed_file_list_is_read_per_version (no .sdkcache)")
    files = snapshot_files("b04011c77cd93e6ab9144af37976733b558d716c")
    assert len(files) == 15
    assert sorted(files) == sorted(VM_SNAPSHOT_FILES), "same files, different order"
    assert files != VM_SNAPSHOT_FILES, "3.8 ordering should differ from the 3.12 fallback"
    assert files[0].endswith(".h") and files[-1].endswith(".cc")


def test_snapshot_hash_is_md5_of_fifteen_vm_files():
    # The version hash is not opaque: tools/make_version.py MakeSnapshotHashString is an MD5
    # over the raw bytes of exactly 15 files in runtime/vm/, concatenated in a fixed order.
    # That makes hash -> SDK source a lookup rather than a guess, which is what lets an epoch
    # profile be generated for a version we do not have a binary for yet.
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import hashlib
    from sdk_source import VM_SNAPSHOT_FILES, snapshot_hash, FetchError
    assert len(VM_SNAPSHOT_FILES) == 15
    assert VM_SNAPSHOT_FILES[0] == "app_snapshot.cc" and VM_SNAPSHOT_FILES[-1] == "symbols.h"

    # Offline half: the hash must DISCRIMINATE between SDK versions. JADART_DART_VM
    # names the runtime/vm folder of a checkout of SDK main, so hashing it must not
    # produce the corpus hash. If it did, the hash would be telling us nothing about which
    # grammar to use. Without that folder this half is left out.
    local = os.environ.get("JADART_DART_VM", "")
    if os.path.isdir(local) and all(os.path.exists(os.path.join(local, f))
                                    for f in VM_SNAPSHOT_FILES):
        h = hashlib.md5()
        for f in VM_SNAPSHOT_FILES:
            with open(os.path.join(local, f), "rb") as fh:
                h.update(fh.read())
        assert h.hexdigest() != KNOWN_HASH, (
            "the SDK checkout in JADART_DART_VM hashes to the corpus hash; the version hash "
            "would then not discriminate between SDK versions")

    # Networked half: only if the fetch cache is already warm (it is gitignored), so the
    # suite stays offline-safe. Set JADART_SDK_FETCH=1 to allow a cold fetch.
    cache = os.path.join(os.path.dirname(__file__), "..", ".sdkcache", "3.12.2")
    if not (os.path.isdir(cache) or os.environ.get("JADART_SDK_FETCH")):
        _skip("  SKIP snapshot-hash fetch half (no .sdkcache; set JADART_SDK_FETCH=1)")
    try:
        assert snapshot_hash("3.12.2") == KNOWN_HASH, "3.12.2 source must reproduce the hash"
    except FetchError as e:
        _skip(f"  SKIP snapshot-hash fetch half (network: {e})")


def test_fencecheck_reports_fences_that_do_not_pair_up(tmp_path, capsys):
    """tools/fencecheck.py, which check.sh runs over the Markdown files (#39).

    A missing closing fence inverts the fences after it, and the file still reads right in
    an editor, so the check has to find both shapes that do it: a block left open to the
    end of the file (SKILL.md from #22), and a fence with an info string standing where a
    closing fence was needed, which cannot close anything and, when the total stays even,
    passes a count. Outside a small dialect it refuses rather than guesses: fences other
    than three backticks, fences in lists or quotes, fences in HTML, and HTML beyond a
    few plain tags or holding Markdown syntax, where renderers disagree. Lines end only
    where CommonMark ends them and only spaces and tabs are trimmed, so an invisible
    character cannot make content look like a closing fence."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    from fencecheck import (_ALLOWED, _ALLOWED_ATTRS, _CLOSE_ON_LINE, _INLINE,
                            _STAYS_OPEN, check, main)
    full_check = check

    def check(text):
        # Many of these leave a table or a div open on purpose, to test something else;
        # an element left open to the end of the file is tested on its own (#48).
        return [p for p in full_check(text)
                if "with no end tag" not in p[2] and "opened last" not in p[2]]

    def kinds(text):
        return [k for _n, k, _m in check(text)]

    swallowed = ("```text\njadart xrefs a\n\nprose\n\n## Workflows\n\n"
                 "```\njadart info\n```\n")
    assert [(n, k) for n, k, _m in check(swallowed)] == [(10, "unclosed")]
    assert check(swallowed)[0][2].endswith("(earlier blocks opened at lines 1)")
    assert check(swallowed.replace("xrefs a\n", "xrefs a\n```\n")) == []

    run_on = "```\none\n```bash\ntwo\n```python\nthree\n```\n"     # 4 fences, even
    assert [(n, k) for n, k, _m in check(run_on)] == [(3, "opener"), (5, "opener")]
    assert "inside the block opened at line 1," in check(run_on)[0][2]
    after = check("```\na\n```\n\n```\nb\n```bash\nc\n```\n")
    assert [(n, k) for n, k, _m in after] == [(7, "opener")]
    assert "opened at line 5," in after[0][2]
    assert after[0][2].endswith("(earlier blocks opened at lines 1)")

    def closed(n):
        return "".join("```\nx\n```\n" for _ in range(n)) + "```\n"
    assert check(closed(10))[0][2].endswith(
        "(the last 8 of 10 earlier blocks opened at lines 7, 10, 13, 16, 19, 22, 25, 28)")
    assert check(closed(9))[0][2].endswith(
        "(the last 8 of 9 earlier blocks opened at lines 4, 7, 10, 13, 16, 19, 22, 25)")
    assert check(closed(8))[0][2].endswith(
        "(earlier blocks opened at lines 1, 4, 7, 10, 13, 16, 19, 22)")

    assert check("```\nx\n   ```\n") == []           # a closing fence may be indented
    assert kinds("```\nx\n    ```\n") == ["unclosed"]  # four spaces is content
    assert kinds("```\nx\n\t```\n") == ["unclosed"]    # and so is a tab
    assert check("```\nx\n```\t\n") == []             # and followed by a tab
    assert kinds("``\n\n```\nx\n") == ["unclosed"]     # two backticks are not a fence
    assert check("```x``` inline\n- a list item that wraps onto\n"
                 "  ```x``` inline\n") == []

    # a longer or a tilde fence could close a block a missing fence left open, so the
    # dialect has none: without that rule the last one reads as a clean file
    for other in ("````\nx\n````\n", "~~~\nx\n~~~\n", "```\nx\n````\n", "```\n~~~\n```\n",
                  "~~~ `x`\ntext\n",                  # a tilde info string may hold `
                  "```\njadart info\n\n## Next\n\n````\n```\n````\n"):
        assert "unsupported" in kinds(other), other

    for container in ("- step\n\n   ```bash\n   x\n   ```\n", "> ```\n> x\n> ```\n",
                      "- ```bash\n  x\n", "1. ```bash\n   x\n", "- - ```\nx\n",
                      "1. - ```bash\nx\n", "> - ```\nx\n", ">\t```bash\nx\n",
                      "* ```bash\nx\n", "+ ```\nx\n", "1) ```bash\nx\n",
                      "10. ```bash\nx\n", "- ~~~\nx\n", "<div>\n- ```\nx\n",
                      "-\t```bash\nx\n", "1.\t```bash\nx\n",
                      "Run it.[^1]\n\n[^1]: ```bash\n    x\n\n    More.\n\nNext.\n",
                      "[^flags]:```bash\nx\n"):
        assert set(kinds(container)) == {"nested"}, container

    # any line opening with `<` starts HTML that runs to the next blank line, and a fence
    # in it is refused. GitHub's renderer or markdown-it hides the first fence under each
    # of these starts except the ones in a list, a quote or a footnote, which the walk
    # refuses without telling them apart: there HTML ends with the container
    for start in ("<div>text", "<div/> x", "</div> x", "<div\falign=x>",
                  '<p align="center"><img src="a.png">', "<table>", "<tr><td>",
                  "<P ALIGN=center>", "</table>", "<h1>Jadart</h1>", "   <hr> x",
                  "- <br>", "1. <br>", ">\t<br>", "> <hr>", "+ <br>",
                  "-\t<br>", "1) <br>", "1.\t<br>", "10. <br>", "- - <br>",
                  "1. - <br>", "> - <br>"):
        doc = f"{start}\n```\n\n```\nleft open\n"
        assert kinds(doc) == ["nested", "unclosed"], doc
    # and refused as well: Markdown syntax, or a block left open in a container
    for start in ("* <div>", "[^1]: <div>", "[^note]:<div>", "   <DIV> x", "- <div>",
                  "> <p>", "1. - <div>"):
        doc = f"{start}\n```\n\n```\nleft open\n"
        assert kinds(doc) == ["unsupported", "nested", "unclosed"], doc
    assert set(kinds("<div>\n\u00a0\n```\nx\n```\n")) == {"nested"}   # not a blank line
    assert set(kinds("<div>\n>\n```\nx\n```\n")) == {"nested"}        # nor is a lone >
    assert set(kinds("<div>\n\v\n```\nx\n```\n")) == {"nested"}       # nor \v
    assert set(kinds("<div>\n\f\n```\nx\n```\n")) == {"nested"}       # nor \f
    assert check('<p align="center"><img src="a.png" width="160"></p>\n\n'
                 "```\nx\n```\n") == []
    assert check("<table><tr><th>a</th><td><code>b</code></td></tr></table>\n") == []
    # only the table structure, div and p may stay open past their line: an inline or
    # heading element left open can wrap the rest, and GitHub shrinks each level it nests
    assert check("<table>\n<tr><td>\n\ntext\n\n</td></tr></table>\n") == []
    assert check('<div>\n\n<p align="center">\n') == []
    for left_open in ("Intro.\n\n" + "<code>\n" * 12 + "\n## Install\n", "<h6><b>\n",
                      "<a href=u>link\n", "<sub>x\n", "<b>x</b><i>\n", "<b><i>x</i>\n",
                      "<SUB>x\n", "<div><sub>x</b>\n", "<sub><sub>x</sub>\n"):
        assert "unsupported" in kinds(left_open), left_open
    closes_on_line = ("a b code em h1 h2 h3 h4 h5 h6 i kbd picture span strong sub "
                      "sup").split()
    assert _CLOSE_ON_LINE == set(closes_on_line)
    left_open = "element left open at the end of its line"   # the 'open' message only
    for tag in closes_on_line:
        assert left_open in check(f"<{tag}>x\n")[0][2], tag
    assert check("<b>x<i>y</b></i>\n") == []
    # a block tag inside an open inline element can make a browser or GitHub ignore or
    # undo the element's closer, and a closer holding more than its name can be text to
    # CommonMark: either way the element can stay open over the rest of the page
    inline = "a b br code em i img kbd picture source span strong sub sup".split()
    assert _INLINE == set(inline)
    assert _ALLOWED == set("a b br code div em h1 h2 h3 h4 h5 h6 hr i img kbd p picture "
                           "source span strong sub sup table tbody td th thead "
                           "tr".split())
    assert _ALLOWED_ATTRS == set(
        "align alt height href media src srcset title width".split())
    for tag in sorted(_ALLOWED - _INLINE):
        assert "unsupported" in kinds(f"<div><code><{tag}></code></div>\n"), tag
    for kept_open in ("<div><code><div></code></div>\n",
                      "<code><table><tr><td></code></td></tr></table>\n",
                      "<h1><table><tr><td></h1></td></tr></table>\n",
                      "<div><code><b>x</b><div></code></div>\n",
                      "<div><code><tr></code></div>\n", "<a href=u>x</a title=y>\n",
                      "<code>x</code/>\n", '<b>x</b title="y">\n', "<b>x</b\f>\n"):
        assert "unsupported" in kinds(kept_open), kept_open
    assert "unsupported" in kinds("<b><p>x</p></b>\n")   # even where it would not leak
    assert check("<code>x <b>y</b> <img src=a.png> <br></code> z\n") == []
    assert check("<b>x</b >\n<i>y</i\t>\n") == []   # spaces may end a closer
    # Markdown's inline syntax can open emphasis, a link or a code span around a block
    # tag or a closer, from this line or another of its paragraph, or from inside a tag
    # CommonMark reads as text, so HTML holds none of it outside a comment block
    for syntax in ("<br> <hr>~~<div>~~\n", '<img src="a.png"> <hr>*see <table>*\n',
                   "<br> _<div>_\n", "<br> [<div>](u)\n", "- <br> *<br>*\n",
                   "<br> *<br><div>*\n", "<br> *<!-- c --><div>*\n",
                   "<code>x \\</code>\n", "<b>x `</b>`\n", "<code>[a](</code>)\n",
                   "<b>x [y][</b>]\n", "<b>x ![a</b>](a.png)\n", "<br> `z` <b>x</b>\n",
                   '<img src="a.png" / alt="*"> <table><tr><td>x*</td></tr></table>\n',
                   "<br> <!-- *x ---> <table><tr><td>y*</td></tr></table>\n",
                   "<br> *a\n<br> <table><tr><td>b*</td></tr></table>\n",
                   "<br> <table><tr><td>x\ny*</td></tr></table>\n",
                   "<br> <table><tr><td>b\n](u)</td></tr></table>\n",
                   "<br> <table><tr><td>x\n    >* y</td></tr></table>\n",
                   "<b>Note</b> read this\n[^<b>`]: x </b> y\n",
                   '<img alt="a_b">\n', "<br><b>*x*</b>\n", "<br> [x\n", "<br> ~x\n",
                   "  <!-- a list item's, perhaps --> *x*\n"):
        assert "Markdown syntax" in check(syntax)[0][2], syntax
    # HTML goes on from no line of Markdown, whose emphasis, link, title or reference
    # definition could reach into it; a comment block may, since it ends the paragraph
    for joined in ("Some *text\n<br> <table><tr><td>x</td></tr></table>\n",
                   "[a\n<br> <table><tr><td>b</td></tr></table>\n",
                   "> quote *a\n> <br> <table><tr><td>b</td></tr></table>\n",
                   'See [the logo](a.png "\n<img src=logo.png alt=Jadart>\n") here\n',
                   '[x]: /u "\n<img src=logo.png>\n"\n', "# Title\n<div>\n",
                   "- item\n  <b>x</b>\n", "```\nx\n```\n<div>\n"):
        assert "blank line" in check(joined)[0][2], joined
    for ws in ("\f", "\v", "\u00a0", "    >"):             # none of which is blank
        joined = f'See [the logo](a.png "\n{ws}\n<img src=logo.png>\n") here\n'
        assert "blank line" in check(joined)[0][2], ascii(ws)
    assert check("Text.\n<!-- note -->\n<div>\n\n<!-- a -->\n<br>\n") == []
    # an ATX line is a heading of what it holds, and a setext underline makes the HTML
    # above it one; either holds any block that HTML left open and, its closer lost
    # there, can wrap everything after it
    for heading in ("<br> <div>\n===\n", "<b>x</b> y\n## <div>\n", "<br> <div>\n=\n",
                    "<br> <table><tr><td>\n===\n", "<br> <table><tr><td>\n==\n",
                    "<br> <table><tr><td>\n-\n", "<br> <table><tr><td>\n- \n",
                    "<br> x\n#\n", "<br> x\n  --- \n", "- <br> x\n  ===\n",
                    "> <br> x\n> ---\n", "<br> x\n- # <div>\n",
                    "<br> <table><tr><td>\n=== \n", "<br> <table><tr><td>\n=\t\n",
                    "<br> <table><tr><td>\n---\t\n"):
        assert "heading" in check(heading)[0][2], heading
    assert check("<br>\n-->x\n+ a\n1. b\n==x\n= =\n") == []   # none of these is one
    assert check("<!-- a\n# b\n===\n-->\n") == []             # nor in a comment block
    # a list, a quote or an indent ends, and its closer, landing inside a block its HTML
    # left open, can be ignored, so no block may stay open there, on any of its lines
    for contained in ("- <br> <table><tr><td>x\n", "> <table><tr><td>x\n",
                      "- item\n\n  <div>x\n", "1. <p>x\n", "+ <table><tr><td>x\n",
                      "1) <p>x\n", "- item\n\n\t<div>x\n",
                      "- <br>\ntext <table><tr><td>\n", "<br> x\n- <table><tr><td>y\n",
                      "<br> x\n> <div>y\n"):
        assert "list, a quote" in check(contained)[0][2], contained
    for inline in ("- <b>x\n", "> <h2>x\n"):                   # and no inline one
        assert left_open in check(inline)[0][2], inline
    stays_open = "div p table tbody td th thead tr".split()
    assert _STAYS_OPEN == set(stays_open)
    for tag in stays_open:
        assert "list, a quote" in check(f"- <{tag}>x\n")[0][2], tag
    assert "list, a quote" in check("- <div><b>x\n")[0][2]   # the first one left open
    assert check("- <table><tr><td>x</td></tr></table>\n> <div><p>x</p></div>\n") == []
    assert check("- <br>\n\n<div>\n\n</div>\n") == []      # a new HTML block, at the top
    assert check("<b>x</b><div>y</div>\n") == []             # once the element is closed
    assert check("<table><tr><td>\n\n- x\n\n</td></tr></table>\n") == []
    # a comment block, from `<!--` at column 0 to the line holding its `-->`, is not
    # Markdown, and the lines after it are Markdown again
    assert check("<!-- a_b *c* [d] -->\n| `info` | x |\n```\ncode\n```\n") == []
    assert check("<!-- a\n*b* `c`\nd_e --> *f*\n```\ncode\n```\n") == []
    assert kinds("<!-- a --> <b>x\n") == ["unsupported"]    # its HTML is still checked
    for marker in ("* <b>note</b> the flags\n", "[^1]: <br> see\n",
                   "<br> <table><tr><td>b\n[^a*]: </td></tr></table>\n"):
        assert "`*` bullet or a footnote" in check(marker)[0][2], marker
    assert "or for a comment block to its `-->`" in check("<!-- a\n\n```\n-->\n")[0][2]
    assert kinds("<br> <!-- a -->\n```\nx\n```\n") == ["nested", "nested"]
    assert kinds("<div>\n<!-- a -->\n```\nx\n```\n") == ["nested", "nested"]
    assert "unquoted" in check("<!-- a --> <img alt=`x>\n")[0][2]
    assert check("> - <b>x</b>\n> + 1. <br>y\n") == []   # no syntax in these markers
    assert check('<h1 align="center"><img src="a.png" alt="J" width="600"></h1>\n') == []
    assert check('<img alt="Jadart logo" src="a.png">\n') == []   # a quoted value spans
    assert check("<br/>\n") == []
    assert check("x\n\n<div>\n```\n")[0][:2] == (4, "nested")
    assert check("a\n\n<p>\n<select>\n")[0][:2] == (4, "unsupported")
    assert check("# T\n\n<!-- open\n")[0][:2] == (3, "unsupported")
    assert "attribute quote" in check('<p align="center\n')[0][2]
    assert "'b\\x0bx'" in check("<b\vx>\n")[0][2]      # a name from the file is escaped
    assert "unsupported" in kinds('<b title="x"\valt="y">\n')    # \v is not whitespace
    assert "unsupported" in kinds('<b alt=\u00a0"><select>">\n')  # nor is NBSP
    assert "unquoted" in check('<div align=center\u00a0x>\n')[0][2]   # a space to some
    assert "cannot read" in check("<div align=>\n")[0][2]
    assert "cannot read" in check("<div =x>\n")[0][2]
    assert "'\\x0b'" in check("<b \v>\n")[0][2]         # an attribute name is escaped too
    assert check('<img src="a.png" / alt="x">\n') == []   # a `/` does not end a tag
    assert check("<img alt=\"it's\" src=\"a.png\">\n") == []   # ends at its own quote
    assert check("<!-- bench:start -->\n") == []
    assert check("<img width=600 src=a.png>\n") == []           # a plain unquoted value
    assert check("<img alt='Jadart logo' src=a.png>\n") == []   # single quotes read too
    assert "unquoted" in check("<b alt=x\vy>\n")[0][2]         # \v is a space to cmark
    assert "unquoted" in check("<b alt=x=y>\n")[0][2]
    assert check("a\nb\x00c\n")[0][:2] == (2, "unsupported")   # GitHub drops Markdown
    assert kinds("<div>\n```x``` y\n</div>\n") == ["unsupported"]   # code, no fence

    # beyond a short list of plain tags, HTML is refused: renderers disagree on where the
    # rest starts or ends, and one left open hides everything after it, fences included
    for other in ("<pre>\nsample output\n\n## Workflows\n", "<PRE>\n", "<pre class=x>\n",
                  "<script>\n", "<SCRIPT src=a.js>\n", '<style type="text/css">\n',
                  "<textarea rows=3>\n", "<select>\n", "<div> <title>\n", "<x-y>\n",
                  "<search>\n", "<source src=a.mp4> x\n", "<?php\n", "<!DOCTYPE html>\n",
                  "<!doctype html>\n", "<![CDATA[\n", "<div> <![CDATA[ x ]]>\n",
                  "<div> <script><!--<script></script>\n",
                  '<p align="center"><select>\n\n```bash\njadart info x\n```\n',
                  "<details>\n\n## Install\n", "<summary>S</summary>\n", "<div\n",
                  '<img src="a.png"\n', "<div hidden>\n", '<p style="display:none">\n',
                  "<div onclick=x>\n", "<div class=x>\n", "<div>\n</ x\n",
                  "<script\nsrc=a.js>\n", "<textarea\frows=3>\n",
                  '<p align="center"><img alt="<!--" width="6"><select> -->\n',
                  '<div title="<!--"><script> -->\n', "<img alt='<!--'><textarea> -->\n",
                  "<div title=<!--x><select> -->\n", "<div\n\n<!-- a>\n<select>\n-->\n",
                  '<p align="center\n\n## Install\n', "<!-- a --> <textarea> -->\n",
                  "<!-- a --!> <textarea> -->\n", "<style>\n", "<select/>\n",
                  # a browser reads the whole run to whitespace, `/` or `>` as the tag
                  # name, and only space, tab, LF, FF and CR as whitespace
                  '<div><x:y alt="<b title=">x<!--">\n', "<div><x:y hidden>\n",
                  "<https://example.com>\n", "<a@b.c> mail\n", "<div> <a=\thidden>\n",
                  'intro\n\n<b\vtitle="><select>">\n', '<b\u00a0alt="><select>">\n',
                  '<img\u3000src="a.png"\u3000alt="><script>">\n',
                  # attributes: unquoted values end at whitespace, both quotes close
                  "<div align=center hidden>\n", "<p align='center>\n",
                  '</div title="x>\n', "<div align hidden>\n", "<div \"a='b>\n",
                  "<div align=>\n",
                  # a comment ends at its first `-->` whatever quotes it holds
                  '<!-- <img alt="--> <select>">\n', "<!---!> <textarea> -->\n",
                  "<div / hidden>\n", "<div align=center / hidden>\n",
                  "<b alt=\"x' title=\"><select>'>\n", '<img alt=""><select>">\n',
                  # a line opening with an inline tag and going on past it is a
                  # paragraph, where CommonMark's grammar, code spans and escapes decide
                  # which `<` are tags, so no `<` may sit inside a tag or a comment, and
                  # an unquoted value keeps to CommonMark's grammar, with no character
                  # one reader takes as a space and another does not
                  "Intro.\n\n<b>note</b> <!-- <select> --->\n",
                  '<b title="x"alt="<details>">\n', '<b>`<b title="`<select>">\n',
                  '<img src="a.png"> <!-- was: <details> --->\n',
                  '</b title="<select>">\n', '<div/title="<select>">\n',
                  '<b/title="<select>">\n', "<b title=a<select>>\n",
                  '<b>x</b> \\<b title="<select>">\n',
                  '<b title="x"alt="y><select>">\n', '<b/title="><select>">\n',
                  "<b>note</b> <!--<select> --->\n",
                  "intro\n\n<img alt=\u00a0'x\" title=\"'>tail\">\n",
                  "intro\n\n<img alt=\v'x\" title=\"'>tail\">\n",
                  "intro\n\n<img alt=\u3000'x\" title=\"'>tail\">\n",
                  '<img alt=x"y>\n', "<img alt=x'y>\n", "<img alt=x=y>\n",
                  "<img alt=`x>\n",
                  # U+FEFF is a space to JavaScript markdown-it, not to a browser, and
                  # U+0080 is a control character
                  "intro\n\n<img alt=\ufeff'x\" title=\"'>tail\">\n",
                  "<img alt=x\ufeffy>\n", "<img alt=x\x80y>\n",
                  # a `<` that starts no tag is text, and the scan goes on past it
                  "<div>a <<select>\n", "<td>1 < 2</td> <select>\n"):
        assert "unsupported" in kinds(other), other

    # a comment closes on the line that opens it, except one that starts a new HTML
    # block at column 0, which every renderer runs to its first `-->`, blank lines
    # included; tags in it are not scanned, but a fence or a `--!>` in it is refused
    assert check("<!-- note -->\n\n```\nx\n```\n") == []
    assert check("<!-->\n\n```\nx\n```\n") == []
    assert check("<!-- a\nb\n\n-->\n\n```\nx\n```\n") == []
    assert check("text\n<!-- a\nb -->\n\n```\nx\n```\n") == []
    assert check("<!-- a\nb <script> -->\n\n```\nx\n```\n") == []   # commented out
    assert kinds("<!--\n\n```\n-->\n\n```\nleft open\n") == ["nested", "unclosed"]
    for left_open in ("<div> <!-- note\n\n```\nx\n```\n",
                      "<div>\nnote <!-- hidden\n\n```\nx\n",
                      "<!-- a --> <!--\n\n```\nx\n```\n",
                      "<!-- a\nb --> <!-- c\n\n```\nx\n```\n",
                      "<!-- a\nb -->\n<div> <!-- x\n\n```\ny\n```\n",
                      "<!-- a\n\n<!-- x --><!-- c\nd -->\n\n```\ncode\n```\n",
                      '<p align="center"><img src="a.png"></p> <!-- logo\n\n'
                      "## Install\n\n```bash\npip install jadart\n```\n",
                      '<p align="center"><img src="a.png"></p>\n<!-- Badges are off\n'
                      "[![a](b)](c)\n\n[![d](e)](f)\n-->\n## Install\n\n```\nx\n```\n",
                      "<!-- logo --> <!-- badges,\ngenerated -->\n\n## Install\n\n"
                      "```\nx\n```\n",
                      "- <!-- hidden note\n-->\n\n```\ncode\n```\n",
                      "> <!-- note\n-->\n\n```\nx\n```\n",
                      "  <!-- indented\n-->\n\n```\nx\n```\n",
                      "- step one\n\n  <!-- TODO: explain\nthe flags -->\n\n"
                      "```\nx\n```\n",
                      "- item\n  <!-- a\n\n  b -->\n\n```\ncode\n```\n",
                      "<div> 1 < 2 <!-- note\n\n```\nx\n```\n",
                      "<div>\n<!-- a\nb -->\n\n```\nx\n```\n",
                      "<br>\n<!--\n\n<div>\n-->\n```\nx\n\n```\ny\n",
                      "<!-- a --!> <textarea>\nc -->\n\n```\ncode\n```\n",
                      "<!-- a\nb --!> <select>\nc -->\n\n```\ncode\n```\n",
                      "<!-- a\nb --> <textarea> -->\n\n```\nx\n```\n",
                      "<!-- a\nb --!> <textarea> -->\n\n```\nx\n```\n",
                      "# Title\n\n<!-- TODO: the next section\n\n## Workflows\n"):
        assert "unsupported" in kinds(left_open), left_open

    assert kinds("```x``` inline\n\n```\nleft open\n") == ["unclosed"]
    assert check("```text\nx\n")[0][2].endswith("or to an earlier block")
    assert "<select>" in check("<!-- note --><select>\n")[0][2]
    assert kinds("```\ncode\n```\u00a0\n\n## Heading\n") == ["unclosed", "opener"]
    assert kinds("```\ncode\ntext\u2028```\n\n## Heading\n") == ["unclosed"]
    assert kinds("```\ncode\n```\f\n\n## Heading\n") == ["unclosed", "opener"]
    assert kinds("```\ncode\n```\v\n\n## Heading\n") == ["unclosed", "opener"]
    assert kinds("```\ncode\ntext\x85```\n\n## Heading\n") == ["unclosed"]
    assert kinds("\ufeff```\na\n") == ["unclosed", "unsupported"]   # a byte order mark
    assert kinds("```\nx\n```\n\nprose\r```\n\n## H\n") == ["unclosed"]  # a lone CR
    assert check("```\r\nx\r\n```\r\n") == []            # ends a line, and so does CRLF
    assert check("a\r\n```\r\nx\r\n")[0][:2] == (2, "unclosed")      # as one line end
    assert kinds("<div>\r\n```\r\nx\r\n```\r\n") == ["nested", "nested"]

    good, bad, gone = tmp_path / "good.md", tmp_path / "bad.md", tmp_path / "gone.md"
    latin, folder = tmp_path / "latin.md", tmp_path / "folder.md"
    bom = tmp_path / "bom.md"
    good.write_text("```\nx\n```\n")
    bad.write_text("```text\nx\n")
    latin.write_bytes(b"caf\xe9\n")
    bom.write_bytes(b"\xef\xbb\xbf# T\n")
    folder.mkdir()
    assert main([str(good)]) == 0
    capsys.readouterr()
    listed = [str(p) for p in (good, bad, gone, latin, folder, bom)]
    assert main(listed) == 1
    out = capsys.readouterr().out
    for line in (f"{bad}:1: unclosed", f"{gone}:0: missing", f"{latin}:0: unreadable",
                 f"{folder}:0: unreadable", f"{bom}:1: unsupported"):
        assert line in out, out
    assert main([]) == 2                 # nothing to check is a failure, not a pass


def test_fencecheck_reads_a_picture_that_serves_a_logo_for_dark_mode():
    """The README serves one logo in light mode and another in dark with a `<picture>`,
    the way GitHub documents it, and tools/fencecheck.py refused both tags, so every
    pull request failed the step (#411). A `<picture>` is read like any inline element:
    it closes on the line that opens it and may stand in a heading. A `<source>` is read
    only inside one, where the `<img>` beside it is what a renderer falls back to; on
    its own it is still the media tag renderers disagree about."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    from fencecheck import check
    logo = ('<h1 align="center"><picture><source media="(prefers-color-scheme: dark)" '
            'srcset="a-dark.png"><img src="a.png" alt="Jadart" width="600"></picture>'
            "</h1>\n")
    assert check(logo + "\n```\nx\n```\n") == []
    spread = ('<h1 align="center">\n  <picture>\n    <source media="(prefers-color-'
              'scheme: dark)" srcset="a-dark.png">\n    <img src="a.png" alt="Jadart">\n'
              "  </picture>\n</h1>\n")
    assert check(spread), "a heading and a picture left open past their lines"
    for alone in ('<p><source srcset="a.png"></p>\n', '<source srcset="a.png">\n',
                  '<picture></picture><source srcset="a.png">\n'):
        assert "unsupported" in [k for _n, k, _m in check(alone)], alone
    assert "left open at the end of its line" in check("<picture><img src=a.png>\n")[0][2]
    for attr in ("style", "onload", "sizes", "type"):
        bad = f'<picture><source {attr}="x" srcset="a.png"><img src="a.png"></picture>\n'
        assert "unsupported" in [k for _n, k, _m in check(bad)], attr


def test_fencecheck_reads_a_heading_after_a_quote_in_a_list():
    """A quote marker after a list marker, `- > # x`, still makes the line a heading,
    which holds what the HTML above it left open. _HEADING skipped quote markers only
    before a list marker, so it passed (#48)."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    from fencecheck import check
    for line in ("- > # x", "1. > # x", "- > - > # x", "- >> ===", "+ > ---"):
        found = check(f"<br> x\n{line}\n")
        assert [(n, k) for n, k, _m in found] == [(2, "unsupported")], (line, found)
        assert "heading" in found[0][2], (line, found)
    assert check("<br> x\n- # x\n") != []                  # as before
    assert check("<br> x\n\n- > x\n") == []                # not a heading


def test_fencecheck_runs_in_linear_time_on_container_markers():
    """check.sh runs the check on every Markdown file, so no line may make it slow. Two
    alternatives of the container pattern once matched the same spaces, and a 114-byte
    line of footnote markers took ten seconds, each marker tripling it.

    The budget is RELATIVE to a linear pass measured in this process, and in CPU time,
    because the claim is about this code's complexity and an absolute wall-clock second
    measures the machine. It cost 0.24 seconds here and 1.3 to 1.7 on all three CI
    runners, which run the suite under `pytest -n auto`, so the gate failed on hardware
    rather than on a defect; which worker it shares a core with also moves it, and that
    changes whenever a test is added anywhere. Against the reference the cases sit at
    4.6x to 4.9x on this machine, the bound is 20x, and the defect above was about 200x,
    so the headroom is four times the spread and the defect is still caught."""
    import time
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    from fencecheck import check
    # A linear scan over a comparable amount of plain text, as the unit of "fast".
    ref = time.process_time()
    for _ in range(3):
        check("x " + "a " * 200000 + "\n")
    ref = time.process_time() - ref
    start = time.process_time()
    check("[^a]:  " * 14 + "x\n")
    check("[^a]:" + " " * 20000 + "x\n")
    check("- " * 5000 + "x\n")
    check("<b>" * 20000 + "</i>" * 20000 + "\n")    # the open tags kept per name
    check("<b>" * 40000 + "</b>" * 40000 + "\n")    # and popped per name
    check("<br>" + " x<" * 100000 + "\n")           # a `<` that starts no tag
    check("<br>\n" + "- " * 20000 + "x\n")          # list markers against an underline
    check("- " * 20000 + "<br>\n")
    check("<br>\n" + "1. - " * 10000 + "x\n")
    check("<br>\n" + "- > " * 10000 + "x\n")       # quote markers after list markers
    check("<br>\n" + "1. >> " * 10000 + "-" * 10000 + "\n")
    check("<table>" * 20000 + "</div>" * 20000 + "\n")   # one stack of open elements
    check("x " + "` " * 40000 + "<b>\n")                # backtick runs, each paired once
    check("x " + "".join("`" * k + " " for k in range(1, 600)) + "<b>\n")
    check("x " + "| `<b>` " * 30000 + "\n")              # a table row, cell by cell
    check("x `a\n" + "`<b>`\n" * 20000)                 # one report per paragraph
    check("x " + "](" * 40000 + "`<b>`\n")               # link tails, each to the end
    check("x " + "[a](b) " * 20000 + "`<b>`\n")
    took = time.process_time() - start
    assert took < 20 * max(ref, 0.001), f"{took:.3f}s against a {ref:.3f}s linear pass"


def test_fencecheck_refuses_html_in_a_line_of_markdown():
    """HTML was checked only on a line opening with `<`. Later in any other line it was
    not, so `# <br> <table><tr><td>` put the rest of the page in a heading and `* [<b>]`
    left a bold element open over it (#48). No HTML may stand in a line of Markdown now,
    outside a code span, an autolink or an escape. A code span is read on its line, so a
    paragraph is refused where an earlier line leaves a run of backticks to pair with a
    later one, or a link's destination or title takes a backtick, before `<` markup in a
    code span; and a table row is read cell by cell too. YAML front matter is Markdown to
    markdown-it, so it is read as such."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    from fencecheck import check

    def lines(text):
        return [(n, k) for n, k, _m in check(text)]
    for text in ("# <br> <table><tr><td>\n\ntext\n", "* [<b>]\n", "x <b>y</b> z\n",
                 "- x </div>\n", "a <!-- c --> b\n", "a <?x?>\n", "a <!x>\n",
                 "| a | <table> |\n", "\\\\<b> after an escaped backslash\n",
                 "`a` <div> `b`\n", "``a`` ` <div>\n",
                 "\\`` `<div>` ``\n"):    # an escaped backtick, then code `` ` ``
        assert lines(text) == [(1, "unsupported")], text
    found = check("# <br> <table>\n")
    assert "`<br` in a line of Markdown" in found[0][2], found
    for text in ("`<table>` in code, ``a ` <div> `` too\n", "x <https://a.example/b> y\n",
                 "mail <a@b.example>\n", "\\<table> is text\n", "a < b and a<1\n",
                 "`` `<div>` ``\n", "[x](y) `<b>`\n", "[x](/y 't') `<b>`\n",
                 "[x](a(b)c) `<b>`\n", "`<b>` [x](/u \"`\")\n",   # the code span is first
                 "- a `x\n- `<div>` b`\n",           # a bullet starts a block of its own
                 "a `x\n\n`<div>` b`\n"):           # and a blank line ends a paragraph
        assert check(text) == [], text
    # The paragraph reads `x\n` as code and `<div>` as HTML, the line alone as code.
    found = check("a `x\n`<div>` b`\n")
    assert [(n, k) for n, k, _m in found] == [(1, "unsupported")], found
    assert "at line 2" in found[0][2], found
    # A table row: GFM splits cells first, so `<div>` stands outside a code span.
    assert lines("| `a | <div> | b` |\n") == [(1, "unsupported")]
    # A link's destination or title takes the backtick this reading would pair, on its
    # line or on the next, and the HTML after it renders.
    for text in ('[x](/u "`") <table><tr><td>`\n', "[x](`) <table>`\n", "[x](<`>) <b>`\n",
                 "![x](/u '`') <div>`\n", '[x](/u "a\n`") <table><tr><td>`\n',
                 "[x](\n`y`) `<b>`\n",
                 "[x][a`b] <div>`\n\n[a`b]: /u\n"):   # GitHub reads the label raw
        assert lines(text) == [(1, "unsupported")], text
    assert lines("---\ntitle: <table><tr><td>\n---\n\nrest\n") == [(2, "unsupported")]


def test_the_engine_table_is_what_its_generator_writes():
    """jadart/enginetable.py is generated: tools/gen_engines.py renders the committed
    rows to the committed bytes, and each row is a release, a commit and a Dart
    release."""
    import importlib.util
    import re
    from jadart.enginetable import RELEASES
    root = os.path.join(os.path.dirname(__file__), "..")
    spec = importlib.util.spec_from_file_location(
        "gen_engines", os.path.join(root, "tools", "gen_engines.py"))
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    with open(os.path.join(root, "jadart", "enginetable.py"), encoding="ascii") as f:
        assert f.read() == gen.render(RELEASES)
    assert len(RELEASES) >= 162
    for release, (commit, dart) in RELEASES.items():
        assert re.fullmatch(r"\d+\.\d+\.\d+", release), release
        assert re.fullmatch(r"[0-9a-f]{40}", commit), release
        assert re.fullmatch(r"\d+\.\d+\.\d+", dart), release
    listing = {"releases": [
        {"channel": "stable", "version": "3.44.4", "dart_sdk_version": "3.12.2"},
        {"channel": "stable", "version": "v3.7.0", "dart_sdk_version": "2.19.0 (x)"},
        {"channel": "beta", "version": "3.45.0-0.1.pre", "dart_sdk_version": "3.13.0"},
        {"channel": "stable", "version": "2.5.0", "dart_sdk_version": "2.14.0"},
        {"channel": "stable", "version": "2.2.3", "dart_sdk_version": "2.13.4"},
        {"channel": "stable", "version": "2.0.6", "dart_sdk_version": "2.12.3"},
    ]}
    assert gen.stable_releases(listing) == {"3.44.4": "3.12.2", "3.7.0": "2.19.0",
                                            "2.5.0": "2.14.0", "2.2.3": "2.13.4"}


def test_the_engine_table_reaches_back_to_the_first_dart_that_is_read():
    """The table began at Flutter 3.7.0 while snapshots are read from Dart 2.13.0, so
    `info` named no release and printed no next step for Dart 2.13 to 2.18."""
    import re
    from jadart import versions
    from jadart.engine import _dart_agrees, _version_key
    from jadart.enginetable import RELEASES
    assert min(RELEASES, key=_version_key) == "2.2.0"
    assert RELEASES["2.2.0"][1] == "2.13.0" and RELEASES["3.3.10"][1] == "2.18.6"
    old = {r: row for r, row in RELEASES.items() if _version_key(r) < (3, 7, 0)}
    assert len(old) == 33
    # no engine below 3.7.0 is the engine of a later release, and the three that two
    # releases share (2.10.4/5, 3.3.5/6, 3.3.7/8) are of one Dart
    assert not {c for c, _d in old.values()} & {
        c for r, (c, _d) in RELEASES.items() if r not in old}
    assert len(set(old.values())) == 30 == len({c for c, _d in old.values()})
    # each stable Dart that is read has a Flutter release that ships it
    stable = [e for e in versions.known_epochs()
              if re.fullmatch(r"\d+\.\d+\.\d+", e.dart or "")]
    assert len(stable) >= 20
    for epoch in stable:
        assert any(_dart_agrees(d, epoch) for _c, d in RELEASES.values()), epoch.dart


def test_fencecheck_refuses_a_block_element_left_open():
    """A top-level table, div or p left open to the end of the file holds the rest of the
    page, and nothing reported it (#48). Each of them now ends with its own end tag, in
    the order they opened, since a browser closes some on its own (a cell at the next, a
    `p` at a block) and ignores others (a `</div>` while a table is open). One stack of
    open elements keeps that linear: a stack per name let a balanced `<div></div>` in a
    list cancel a `<div>` left open at the top. An end tag closes one opened on an earlier
    line only where it is sure to be HTML, since `    </div>` after a blank line, or a
    list item after a paragraph opening with `<b>`, is an indented code block."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    from fencecheck import check

    def lines(text):
        return [(n, k) for n, k, _m in check(text)]
    assert lines("<div>\n\ntext\n") == [(1, "unsupported")]
    assert "`<div>` with no end tag" in check("<div>\n\ntext\n")[0][2]
    assert lines("<div>\n\n- <div></div>\n\npara\n") == [(1, "unsupported")]
    assert lines("<p>a\n<p>b</p>\n") == [(1, "unsupported")]
    assert lines("<!--> <table>\n") == [(1, "unsupported")]    # `<!-->` is a comment
    assert lines("<table><table>\n") == [(1, "unsupported")]   # one report a line
    for closer in ("    </div>", "\t</div>", "- a\n\n      </div>", "-     </div>",
                   "- </div>", "> </div>"):
        assert lines(f"<div>\n\n{closer}\n\nrest\n") == [(1, "unsupported")], closer
    # `<b>x</b> <div>` is a paragraph, which a list item, a quote or a comment breaks
    # into, and then the closer is code. A block a block tag opens is HTML to its end.
    for closer in ("-     </div>", "1.     </div>", ">     </div>",
                   "-     y\n      </div>", ">     y\n    </div>", "<!-- c -->\n    </div>"):
        found = lines(f"<b>x</b> <div>\n{closer}\n\nrest\n")
        assert (1, "unsupported") in found, (closer, found)
    assert check("<div>\n-     y\n      </div>\n") == []
    for text in ("<table>\n<tr><td>a<td>b</tr>\n</table>\n", "</div>\n",
                 "<div><table></div></table>\n", "<div>\n\n<table>\n</div>\n</table>\n"):
        found = check(text)
        assert any("opened last" in m for _n, _k, m in found), (text, found)
    for text in ("<table>\n<tr><td>a</td></tr>\n</table>\n", "<div>\n\ntext\n\n</div>\n",
                 "<table>\n  <tr><td>x</td></tr>\n    </table>\n",   # one HTML block
                 "<!-- x --> <div></div>\n", "<!--\n<div>\n-->\n",
                 "<p>a</p> <br> <b>c</b>\n"):
        assert check(text) == [], text


def test_fencecheck_tracked_includes_a_doc_not_yet_added(tmp_path, monkeypatch):
    """A contributor runs check.sh before committing a new doc, so --tracked has to read
    the Markdown git would track once added, not only what it tracks already, and skip a
    tracked one they have deleted but not yet staged."""
    import shutil
    import subprocess
    import importlib.util
    if shutil.which("git") is None:
        _skip("  SKIP test_fencecheck_tracked_includes_a_doc_not_yet_added (no git)")
    for key in [k for k in os.environ if k.startswith("GIT_")]:
        monkeypatch.delenv(key)
    repo = tmp_path / "repo"
    tools = repo / "tools"
    tools.mkdir(parents=True)
    shutil.copy(os.path.join(os.path.dirname(__file__), "..", "tools", "fencecheck.py"),
                tools / "fencecheck.py")
    (repo / "new.md").write_text("```\nnever closed\n")
    (repo / ".gitignore").write_text("ignored.md\n")
    (repo / "ignored.md").write_text("```\n")
    (repo / "gone.md").write_text("x\n")
    (repo / "Guide.MD").write_text("x\n")          # GitHub renders both of these (#48)
    (repo / "notes.markdown").write_text("x\n")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "gone.md"], check=True)
    (repo / "gone.md").unlink()          # deleted, not staged: not reported as missing
    spec = importlib.util.spec_from_file_location("fencecheck_new",
                                                  tools / "fencecheck.py")
    copy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(copy)
    listed = {os.path.basename(p) for p in copy.tracked()}
    assert "new.md" in listed and "ignored.md" not in listed, listed
    assert "gone.md" not in listed, listed
    assert {"Guide.MD", "notes.markdown"} <= listed, listed


def test_fencecheck_tracked_refuses_a_copy_inside_another_repository(tmp_path,
                                                                      monkeypatch):
    """A copy of the tree inside some other git repository must not be read as this one:
    git would apply that repository's index and ignore rules, so a copy whose Markdown it
    ignores in part would pass on the rest."""
    import shutil
    import subprocess
    import importlib.util
    if shutil.which("git") is None:
        _skip("  SKIP test_fencecheck_tracked_refuses_a_copy_inside_another_repository "
              "(no git)")
    for key in [k for k in os.environ if k.startswith("GIT_")]:
        monkeypatch.delenv(key)      # a hook's GIT_INDEX_FILE must not receive the add
    outer = tmp_path / "outer"
    tools = outer / "inner" / "tools"
    tools.mkdir(parents=True)
    shutil.copy(os.path.join(os.path.dirname(__file__), "..", "tools", "fencecheck.py"),
                tools / "fencecheck.py")
    (outer / "inner" / "good.md").write_text("```\nx\n```\n")
    (outer / "inner" / "bad.md").write_text("```\nnever closed\n")
    (outer / ".gitignore").write_text("inner/bad.md\n")
    subprocess.run(["git", "init", "-q", str(outer)], check=True)
    subprocess.run(["git", "-C", str(outer), "add", "inner/good.md"], check=True)
    spec = importlib.util.spec_from_file_location("fencecheck_copy",
                                                  tools / "fencecheck.py")
    copy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(copy)
    try:
        copy.tracked()
    except SystemExit as exc:
        assert "not a git checkout of this repository" in str(exc)
    else:
        raise AssertionError("tracked() read part of another repository as this one")


def test_bench_compare_fails_only_past_the_tolerance_and_the_floor():
    # ./check.sh --full guards the benchmark through this comparison, so the tolerances are
    # pinned here rather than discovered by a flaky afternoon: a ratio inside the limit
    # passes, a ratio past it with a tiny absolute delta passes (that is noise on a 40 ms
    # workload), a real regression fails with a line naming workload, baseline and value.
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import bench
    base = {"workloads": {"xrefs": {"median_s": 0.800, "peak_rss_mb": 60.0},
                          "info": {"median_s": 0.080, "peak_rss_mb": 29.0}}}
    inside = {"xrefs": {"median_s": 1.100, "peak_rss_mb": 72.0},
              "info": {"median_s": 0.110, "peak_rss_mb": 33.0}}
    rows, failures = bench.compare(base, inside)
    assert failures == [] and [t for _n, _b, _g, t in rows] == [["ok"], ["ok"]]

    slower = {"xrefs": {"median_s": 1.400, "peak_rss_mb": 60.0},
              "info": {"median_s": 0.080, "peak_rss_mb": 29.0}}
    _rows, failures = bench.compare(base, slower)
    assert len(failures) == 1 and "xrefs" in failures[0]
    assert "1.400s" in failures[0] and "0.800s" in failures[0]

    # 1.6x but only 18 ms more: under the floor, so not a regression
    tiny = {"workloads": {"info": {"median_s": 0.030, "peak_rss_mb": 29.0}}}
    assert bench.compare(tiny, {"info": {"median_s": 0.048, "peak_rss_mb": 29.0}})[1] == []

    bigger = {"xrefs": {"median_s": 0.800, "peak_rss_mb": 80.0},
              "info": {"median_s": 0.080, "peak_rss_mb": 29.0}}
    _rows, failures = bench.compare(base, bigger)
    assert len(failures) == 1 and "peak RSS" in failures[0] and "80.0MB" in failures[0]

    # the cold start budget is absolute: a baseline that was itself slow does not excuse
    # 250 ms, even though 1.39x of it is inside the ratio
    slow_base = {"workloads": {"info": {"median_s": 0.180, "peak_rss_mb": 29.0}}}
    _rows, failures = bench.compare(slow_base, {"info": {"median_s": 0.250, "peak_rss_mb": 29.0}})
    assert len(failures) == 1 and "cold start" in failures[0]

    # a workload this checkout could not run is reported as skipped, never as a failure
    rows, failures = bench.compare(base, {"xrefs": inside["xrefs"]})
    assert failures == [] and rows[1][3] == ["skip"]


def test_the_descriptor_bit_tool_reads_both_spellings_of_the_widths():
    """tools/gen_descriptor_bits.py reads the width of a PcDescriptors entry's kind and
    of its try index: two constants in the older releases of raw_object.h, BitFields
    over the number of kinds in the newer."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import gen_descriptor_bits as g
    kinds = "".join(f"  V({k}, 1)  \\\n" for k in (
        "Deopt", "IcCall", "UnoptStaticCall", "RuntimeCall", "OsrEntry", "Rewind",
        "BSSRelocation", "Other"))
    head = ("class UntaggedPcDescriptors : public UntaggedObject {\n"
            "#define FOR_EACH_RAW_PC_DESCRIPTOR(V)  \\\n" + kinds
            + "  V(AnyKind, -1)\n\n")
    tail = "  RAW_HEAP_OBJECT_IMPLEMENTATION(PcDescriptors);\n};\n"
    old = head + ("    static const intptr_t kKindShiftSize = 3;\n"
                  "    static const intptr_t kTryIndexSize = 10;\n") + tail
    assert g.descriptor_bits(old) == (3, 10)
    new = head + (
        "    using KindShiftBits =\n        BitField<uint32_t, intptr_t, 0,\n"
        "            Utils::BitLength(Utils::ShiftForPowerOfTwo<int>(kLastKind))>;\n"
        "    using TryIndexBits =\n"
        "        BitField<uint32_t, intptr_t, KindShiftBits::kNextBit, 12>;\n") + tail
    assert g.descriptor_bits(new) == (3, 12)
    # Nine kinds need a fourth bit, and a constant too narrow for them is refused.
    nine = new.replace("  V(AnyKind", "  V(Extra, 1)  \\\n  V(AnyKind")
    assert g.descriptor_bits(nine) == (4, 12)
    with pytest.raises(ValueError):
        g.descriptor_bits(old.replace("  V(AnyKind", "  V(Extra, 1)  \\\n  V(AnyKind"))
    writes = ("void DescriptorList::AddDescriptor(intptr_t pc_offset) {\n"
              "  if (!FLAG_precompiled_mode || try_index != -1) {\n"
              "    encoded_data_.WriteSLEB128(kind_and_metadata);\n"
              "    encoded_data_.WriteSLEB128(pc_offset - prev_pc_offset);\n"
              "    if (!FLAG_precompiled_mode) {\n"
              "      encoded_data_.WriteSLEB128(deopt_id - prev_deopt_id);\n"
              "    }\n  }\n}\n")
    assert g.writes_two_sleb(writes)
    assert not g.writes_two_sleb(writes.replace("WriteSLEB128(kind", "WriteLEB128(kind"))


def test_bench_check_does_not_judge_the_time_of_a_workload_spread_over_every_core():
    # `export` and `exportobf` run one process per core, so their time follows whatever
    # else the machine runs: a change to README.md alone failed --check at 2.4x and 3.1x
    # while test loops ran beside it (#603). Their time is no verdict now, their memory
    # still is, and `lift`, which does the same work in one process, is still held.
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import bench
    assert set(bench.SPREAD) == {"export", "exportobf"} <= set(bench.GUARDED)
    assert "lift" in bench.GUARDED and "lift" not in bench.SPREAD
    base = {"workloads": {"export": {"median_s": 4.72, "peak_rss_mb": 80.0},
                          "exportobf": {"median_s": 4.25, "peak_rss_mb": 67.0},
                          "lift": {"median_s": 23.73, "peak_rss_mb": 113.0}}}
    loaded = {"export": {"median_s": 4.72 * 3.1, "peak_rss_mb": 80.0},
              "exportobf": {"median_s": 4.25 * 2.4, "peak_rss_mb": 67.0},
              "lift": {"median_s": 23.73, "peak_rss_mb": 113.0}}
    rows, failures = bench.compare(base, loaded)
    assert failures == [] and [t for _n, _b, _g, t in rows] == [["ok"]] * 3
    # memory is the one process's own, and load does not move it
    bigger = dict(loaded, export={"median_s": 4.72, "peak_rss_mb": 120.0})
    _rows, failures = bench.compare(base, bigger)
    assert len(failures) == 1 and "export peak RSS" in failures[0], failures
    # and work that got slower still fails, through lift
    slower = dict(loaded, lift={"median_s": 23.73 * 1.6, "peak_rss_mb": 113.0})
    _rows, failures = bench.compare(base, slower)
    assert len(failures) == 1 and failures[0].startswith("bench: lift median"), failures


def test_parsefuzz_is_seeded_and_reports_what_is_not_a_refusal(tmp_path):
    """tools/parsefuzz.py damages a library, or the archive around it, and runs commands
    on each mutant. A short run on the ELF fixture, a Mach-O and the zip layer is part
    of the suite, so a reader that starts to crash on damaged input is seen here."""
    import hashlib
    import json
    import struct
    import subprocess
    import jadart.elf
    from jadart.stream import ReadStream
    from helpers import _merged_macho
    if not hasattr(os, "fork"):
        _skip("  SKIP no fork on this platform")
    root = os.path.join(os.path.dirname(__file__), "..")
    sys.path.insert(0, os.path.join(root, "tools"))
    try:
        import parsefuzz
    finally:
        sys.path.pop(0)
    data = open(CLEAN, "rb").read()

    # The same seed makes the same mutants, and another seed makes others.
    def first(seed, layers=("ehdr", "phdr", "sym", "head", "stream", "cut"), count=6):
        made = []
        for n, what, blob, _suffix in parsefuzz.mutants(data, layers, seed):
            if n == count:
                return made
            made.append((what, hashlib.sha256(blob).hexdigest()))
    assert first(1) == first(1) != first(2)
    assert len({digest for _what, digest in first(1)}) == 6

    # A Mach-O has its own tables: the fixture's header under the merged names.
    blob = jadart.elf.Elf(data).symbol_bytes("_kDartIsolateSnapshotData")
    st = ReadStream(blob, 52)
    st.read_cstring()
    header = bytearray(blob[:st.pos]) + bytes([0x80] * 5)
    struct.pack_into("<q", header, 4, len(header))
    dylib = tmp_path / "App"
    dylib.write_bytes(_merged_macho(bytes(header)))
    assert {"mhdr", "lcmd", "msym", "mstr", "head"} <= set(
        parsefuzz.regions(dylib.read_bytes()))
    assert {"ehdr", "phdr", "shdr", "sym", "str", "vmhead", "stream", "rodata"} <= set(
        parsefuzz.regions(data))

    def run(*argv, plant=""):
        # In a process of its own: the tool forks a child for every mutant.
        code = (f"import sys; sys.path.insert(0, {os.path.join(root, 'tools')!r})\n"
                f"import parsefuzz\n{plant}\nsys.exit(parsefuzz.main(sys.argv[1:]))\n")
        out = subprocess.run(
            [sys.executable, "-c", code, *argv, "--seed", "1", "--commands", "info",
             "--slow", "5000", "-j"],
            env=dict(os.environ, PYTHONPATH=root), capture_output=True, text=True,
            timeout=300)
        return out.returncode, json.loads(out.stdout)

    for target, count, layers in (
            (CLEAN, 10, ("phdr", "sym", "head", "stream", "zip")),
            (str(dylib), 24, ())):
        rc, report = run(target, "--count", str(count),
                         *(a for layer in layers for a in ("--layer", layer)))
        assert (rc, report["mutants"], report["findings"]) == (0, count, []), report
        # some mutants are refused and some are read: the run is not all one answer
        assert len(report["last_exit_codes"]) == 2, report

    # A reader that raises something of its own is a finding, named by where it rose.
    rc, report = run(CLEAN, "--count", "3", "--layer", "cut", plant=(
        "import jadart.snapshot as snap\n"
        "real = snap.open_container\n"
        "def boom(data):\n"
        f"    if len(data) != {len(data)}: raise KeyError('planted')\n"
        "    return real(data)\n"
        "snap.open_container = boom\n"))
    assert rc == 1
    (found,) = report["findings"]
    assert (found["kind"], found["count"]) == ("crash", 3)
    assert found["key"].startswith("KeyError at ")


def test_guard_bench_holds_a_run_to_the_last_release():
    # The per change baseline is retaken by every change that moves a number, so ten
    # steps of 1.3x each pass it and `lift` went 6.1 s to 18.4 s between two releases.
    # The release file moves only at a release: a run inside the limit of the baseline
    # but past it against the release fails, naming the release; on another machine the
    # release is not judged at all, and says so.
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import bench
    here = {"cpu": "Test CPU", "arch": "arm64", "system": "x"}
    release = {"jadart": "1.5.0", "python": "3.14.7", "machine": dict(here),
               "workloads": {"lift": {"median_s": 6.0, "peak_rss_mb": 80.0},
                             "info": {"median_s": 0.048, "peak_rss_mb": 28.5}}}
    step = {"workloads": {"lift": {"median_s": 14.0, "peak_rss_mb": 100.0}}}
    now = {"lift": {"median_s": 18.0, "peak_rss_mb": 100.0}}
    assert bench.compare(step, now)[1] == []
    failures, note = bench.compare_release(release, now, here, "3.14.2")
    assert note is None and len(failures) == 1, failures
    assert "release 1.5.0" in failures[0] and "18.000s" in failures[0]
    assert bench.compare_release(release, {"lift": {"median_s": 7.0, "peak_rss_mb": 80.0}},
                                 here, "3.14.7") == ([], None)
    # export spreads over every core and is too noisy for a fixed number; lift holds it
    spread = {"export": {"median_s": 9.0, "peak_rss_mb": 80.0}}
    assert bench.compare_release(dict(release, workloads={"export": {
        "median_s": 4.0, "peak_rss_mb": 80.0}}), spread, here, "3.14.7") == ([], None)
    failures, note = bench.compare_release(release, now, dict(here, cpu="Other"), "3.14.7")
    assert failures == [] and "not checked" in note
    failures, note = bench.compare_release(release, now, here, "3.13.1")
    assert failures == [] and "not checked" in note
    # the committed release file is a baseline the check can read
    if os.path.exists(bench.RELEASE):
        assert bench.load_baseline(bench.RELEASE)["workloads"]


def test_bench_baseline_round_trip_and_the_check_cli():
    # check.sh runs the gate as a subprocess, so the paths that decide its exit code are
    # exercised the way the shell sees them: a fresh baseline passes, a baseline naming a
    # workload this checkout does not have is refused with a sentence, so is a file that is
    # not a baseline, and --baseline refuses a workload name so one habit cannot overwrite
    # the committed file with a single row. `classes` is the workload because it has no
    # absolute budget, so a slow machine cannot fail this on its own.
    import json
    import subprocess
    import tempfile
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import bench
    if not os.path.exists(bench.CLEAN):
        raise unittest.SkipTest("no flubench fixture")
    tool = os.path.join(os.path.dirname(__file__), "..", "tools", "bench.py")

    def run(*args):
        p = subprocess.run([sys.executable, tool, *args], capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr

    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "b.json")
        measured = {"classes": {"median_s": 2.0, "best_s": 2.0, "peak_rss_mb": 200.0, "last": ""}}
        bench.write_baseline(path, bench.workloads(d), measured, 1)
        doc = bench.load_baseline(path)
        assert doc["workloads"]["classes"]["median_s"] == 2.0 and doc["machine"]["cpu"]
        assert set(doc["fixtures_mb"]) == {"clean", "obf"}

        rc, out = run("--check", "--file", path, "-n", "1", "--release", "none")
        assert rc == 0 and "nothing slower" in out, out
        # The release is judged whatever baseline --file names: check.sh always names
        # one, so a release check tied to the default path would never have run. Only
        # that it is judged is asserted here: one timing on a loaded machine is no
        # verdict.
        if os.path.exists(bench.RELEASE):
            rc, out = run("--check", "--file", path, "-n", "1")
            assert f"release {bench.load_baseline(bench.RELEASE)['jadart']}:" in out, out

        doc["workloads"]["gone"] = doc["workloads"].pop("classes")
        with open(path, "w") as f:
            json.dump(doc, f)
        rc, out = run("--check", "--file", path, "-n", "1")
        assert rc == 2 and "no such workload" in out, out

        with open(path, "w") as f:
            f.write('{"jadart": "1.1.0"}')
        rc, out = run("--check", "--file", path)
        assert rc == 2 and "missing" in out, out

        rc, out = run("classes", "--baseline", "--file", path)
        assert rc == 2 and "takes no names" in out, out


def test_lift_prints_a_monomorphic_closure_as_it_reads_from_its_entry():
    """The clean fixture's 868-byte `dyn:call` at 0x2f5198, the case #278 reports. Its
    section tested `x9 == NULL` where the value was named, and printed the loop that
    follows as gotos whose counter nothing assigned. Lifted as a body from its entry it
    reads as the same rows do from +8: the null test on a name and the loop as a loop, and
    the only bare registers in it are the class check's. The miss handler reads as its
    tail call to SwitchableCallMiss (#365)."""
    _needs_capstone()
    import io
    import contextlib
    from jadart import cli
    from jadart.expr import MONOMORPHIC_ENTRY
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    from quality import _REG_RE
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert cli.main(["lift", CLEAN, "0x2f5198", "--color", "never"]) == 0
    lines = [ln.strip() for ln in buf.getvalue().splitlines()]
    sec = lines[lines.index("// " + MONOMORPHIC_ENTRY) + 1:]
    assert sum(ln == "while (true) {" for ln in sec) == 1, sec
    assert "goto L_0x1be920;" not in sec, sec
    assert any(re.fullmatch(r"if \(t\d+ == NULL\) \{", ln) for ln in sec), sec
    regs = [ln for ln in sec if _REG_RE.search(ln.split("//")[0])]
    assert regs == [
        "if (x5.toUnsigned(32) != (((x0.tags >> 12) & 0xfffff) << 1)) {"], regs
    assert "return SwitchableCallMiss(...);" in sec, sec    # its tail call (#588)


def _offsets_509(so, comp, n):
    """Made-up rows of runtime_offsets_extracted.h: the nine constants gen_thread_slots
    reads, from `so`, for `comp` "1" or "0", and `n` rows of a slot it does not."""
    names = ("stack_overflow_shared_without_fpu_regs_entry_point", "end",
             "stack_overflow_shared_with_fpu_regs_entry_point", "stack_limit", "top",
             "field_table_values", "object_null", "write_barrier_entry_point",
             "call_to_runtime_entry_point")
    less = 8 * (comp == "0")
    vals = (so, 0x68 - less, so + 8, 0x48, 0x60 - less, 0x78 - less, 0x88 - less,
            0x200 - less, 0x210 - less)
    rows = [f"static constexpr dart::word AOT_Thread_{a}_offset = {v:#x};"
            for a, v in zip(names, vals)]
    rows.insert(2, "static constexpr dart::word AOT_Thread_isolate_offset =\n    0x10;")
    other = f"static constexpr dart::word AOT_Thread_vm_tag_offset = {n};"
    return "\n".join(rows + [other])


def test_a_build_is_held_to_what_its_source_declares():
    """tools/engine_corpus.py states, for each of its programs, what the source
    declares of the things no gate checks: a function's kind, whether it is static,
    its async modifier, a closure's parameters, three class flags, and the literals
    the pool holds as tagged entries.

    Dart 3.15 removed a function kind, and every gate passed on builds whose functions
    were read as another kind with no static bit found. Only the source can say that
    reading is wrong. The tables are held to the sources here, and the comparison to
    made-up readings; a real build needs the compilers, so the tool runs it."""
    import copy
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import engine_corpus as ec

    def as_declared(program):
        """The reading of a build that kept everything and is read right."""
        want = ec.EXPECT[program]
        read = {"static_bit": 16, "strings": set(want["strings"]) | {"other"},
                "top_level_fields": (13, 0),
                "classes": {n: " ".join(sorted(f.split()))
                            for n, f in want["classes"].items()},
                "functions": {k: list(v) for k, v in want["functions"].items()}}
        for owner, counts in want["closures"].items():
            read["functions"][(owner, "<anonymous closure>")] = [
                ("ClosureFunction", owner == "", "", n) for n in sorted(counts)]
        return read

    for program, want in ec.EXPECT.items():
        with open(os.path.join(ec.PROGRAMS, program + ".dart")) as fh:
            source = fh.read()
        for name in want["classes"]:
            assert re.search(rf"\b(class|mixin|enum) {name}\b", source), name
        for owner, name in want["functions"]:
            bare = name.split(":")[-1].split("|")[0].split(".")[-1] or owner
            assert bare in source, (program, owner, name)
        for literal in want["strings"]:
            assert literal in source.replace("\\", ""), (program, literal)
        assert ec.disagreements(as_declared(program), program) == []

    def wrong(change, program="classic"):
        read = copy.deepcopy(as_declared(program))
        change(read)
        return ec.disagreements(read, program)

    # What 3.15 read with the 3.14 kinds looked like: no static bit, another kind.
    def like_3_15(read):
        read["static_bit"] = None
        read["functions"][("", "fib")] = [("RecordFieldGetter", None, None, None)]
    got = wrong(like_3_15)
    assert any("no one bit of kind_tag" in line for line in got), got
    assert any(line.startswith("fib: declared") and "RecordFieldGetter" in line
               for line in got), got

    def one(change, said, program="classic"):
        got = wrong(change, program)
        assert len(got) == 1 and said in got[0], got

    one(lambda r: r["functions"].update({("Ledger", "Ledger.named"): [
        ("Constructor", False, "", None)]}), "Ledger.Ledger.named: declared")
    one(lambda r: r["functions"].update({("", "later"): [
        ("RegularFunction", True, "async*", None)]}), "later: declared")
    one(lambda r: r["functions"].update({("", "main"): [
        ("RegularFunction", True, "async", 2),
        ("ImplicitClosureFunction", True, "", 1)]}), "main: declared")
    one(lambda r: r["functions"].update({("", "<anonymous closure>"): [
        ("ClosureFunction", True, "", 3)]}), "a function literal of [1] parameters")
    one(lambda r: r["functions"].update({("", "helper"): [
        ("RegularFunction", True, "", None)]}), "the source declares none")
    one(lambda r: r["classes"].update({"Shape": ""}),
        "class Shape: declared [abstract], read []")
    one(lambda r: r["classes"].update({"Vec": ""}), "class Vec: declared [const]",
        "natives")
    one(lambda r: r["classes"].pop("Box"), "class Box: not found")
    one(lambda r: r["strings"].discard("circle"), "string 'circle'")
    one(lambda r: r.update(top_level_fields=(13, 2)),
        "2 of 13 top-level fields read as instance fields")
    one(lambda r: r.update(top_level_fields=(0, 0)), "no top-level field found")
    # A function the compiler dropped is no disagreement, until none of its sort is
    # left to compare.
    assert wrong(lambda r: r["functions"].pop(("Ledger", "deposit"))) == []
    one(lambda r: [r["functions"].pop(k) for k in list(r["functions"])
                   if r["functions"][k][0][2] == "sync*"], "nothing read as 'sync*'")
    # Names the compiler makes up for a mixin application or a private helper are
    # not in the table and not held to it.
    made_up = [("RegularFunction", False, "", None)]
    assert wrong(lambda r: r["functions"].update({
        ("_Person&Object&Named@13159464", "hello"): made_up,
        ("Tone", "_enumToString@0150898"): made_up})) == []


def test_the_thread_slot_tool_reads_both_layouts_of_the_offsets_header():
    """tools/gen_thread_slots.py reads the PRODUCT arm64 offsets of a release out of
    runtime_offsets_extracted.h. To 3.1 PRODUCT is an outer #if/#else around every
    target, and from 3.2 on it is in each section's own condition; rows of other
    targets, of the non-PRODUCT build and of the JIT stand beside them (#509)."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import gen_thread_slots as g
    want = {True: (0x240, 0x248, 0x48, 0x60, 0x68, 0x78, 0x88, 0x200, 0x210),
            False: (0x238, 0x240, 0x48, 0x58, 0x60, 0x70, 0x80, 0x1f8, 0x208)}
    old = "\n".join([
        "#if !defined(PRODUCT)",
        "#if defined(TARGET_ARCH_ARM64) && !defined(DART_COMPRESSED_POINTERS)",
        _offsets_509(0x700, "0", 1), "#endif",
        "#else  // !defined(PRODUCT)",
        "#if defined(TARGET_ARCH_ARM) && !defined(DART_COMPRESSED_POINTERS)",
        _offsets_509(0x100, "0", 2), "#endif",
        "#if defined(TARGET_ARCH_ARM64) && !defined(DART_COMPRESSED_POINTERS)",
        _offsets_509(0x238, "0", 3), "#endif",
        "#if defined(TARGET_ARCH_ARM64) && defined(DART_COMPRESSED_POINTERS)",
        _offsets_509(0x240, "1", 4), "#endif",
        "#endif  // !defined(PRODUCT)"])
    new = "\n".join([
        "#if defined(TARGET_ARCH_ARM64) && !defined(DART_COMPRESSED_POINTERS) && \\",
        "    !defined(PRODUCT)", _offsets_509(0x700, "0", 1),
        "#elif defined(TARGET_ARCH_ARM64) && !defined(DART_COMPRESSED_POINTERS) && \\",
        "    defined(PRODUCT)", _offsets_509(0x238, "0", 3), "#endif",
        "#if defined(TARGET_ARCH_X64) && defined(PRODUCT)",
        _offsets_509(0x300, "1", 2), "#endif",
        "#if !defined(PRODUCT)",
        "#if defined(TARGET_ARCH_ARM64) && defined(DART_COMPRESSED_POINTERS)",
        _offsets_509(0x710, "1", 1), "#endif", "#endif",
        "#if defined(TARGET_ARCH_ARM64) && defined(DART_COMPRESSED_POINTERS) && "
        "defined(PRODUCT)", _offsets_509(0x240, "1", 4), "#endif"])
    for text in (old, new):
        assert g.parse(text) == want, g.parse(text)
    # A model with a constant missing is left out, and one given twice must agree.
    assert g.parse(new.replace("AOT_Thread_top_offset", "AOT_Thread_x_offset")) == {}
    with pytest.raises(ValueError):
        g.parse(old + "\n" + old.replace("0x240;", "0x250;"))
    line = g.row("3.12.2", want)
    assert " ".join(line.split()) == (
        "'3.12.2': ((0x240, 0x248, 0x48, 0x60, 0x68, 0x78, 0x88, 0x200, 0x210), "
        "(0x238, 0x240, 0x48, 0x58, 0x60, 0x70, 0x80, 0x1f8, 0x208)),"), line
    # What it prints is what the table holds, for the release the tool was run on.
    from jadart.vmstubs import THREAD_SLOTS
    assert THREAD_SLOTS["3.12.2"] == (want[True], want[False])


def _tagwatch():
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import tagwatch
    return tagwatch


def _tagwatch_run(argv, **kw):
    import io
    import contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        rc = _tagwatch().main(argv, **kw)
    return rc, buf.getvalue()


def test_tagwatch_names_every_tag_whose_hash_is_not_registered(tmp_path, monkeypatch):
    """A Dart release that moves the format must be a named failure, not a user's
    UnknownEpoch. tagwatch reads hashes from a recorded table and never touches the
    network for a tag the table holds, so this runs offline."""
    import json
    import urllib.request

    def no_network(*a, **k):
        raise AssertionError("tagwatch reached for the network")
    monkeypatch.setattr(urllib.request, "urlopen", no_network)
    tw = _tagwatch()

    # Betas sort before the stable release they lead to, and the floor drops 2.13.0's.
    assert tw.since(["3.15.0", "3.15.0-118.1.beta", "3.14.3", "2.19.0-444.2.beta",
                     "2.19.6", "2.19.0", "2.18.7", "2.18.0-271.7.beta", "2.17.7",
                     "2.17.0-266.7.beta", "2.16.2", "2.13.0-211.14.beta", "2.15.1",
                     "2.14.4", "2.12.4", "latest", "45692"]) == [
        "2.14.4", "2.15.1", "2.16.2", "2.17.0-266.7.beta", "2.17.7",
        "2.18.0-271.7.beta", "2.18.7",
        "2.19.0-444.2.beta", "2.19.0", "2.19.6", "3.14.3", "3.15.0-118.1.beta",
        "3.15.0"]

    # A registered tag passes, an acknowledged one passes, a new unknown one fails and
    # is named with its hash.
    table = tmp_path / "hashes.json"
    table.write_text(json.dumps({
        "acknowledged": {"3.14.0-95.1.beta": "beta superseded by registered 3.14.0"},
        "hashes": {"3.14.0": "a" * 32, "3.14.0-95.1.beta": "d" * 32,
                   "3.15.0-118.1.beta": "b" * 32}}))
    rc, out = _tagwatch_run(["--offline", "--table", str(table)], registered={"a" * 32})
    assert rc == 1, out
    assert "NOT REGISTERED  3.15.0-118.1.beta" in out and "b" * 32 in out, out
    assert out.count("NOT REGISTERED") == 1 and "1 acknowledged" in out, out
    rc, out = _tagwatch_run(["--offline", "--table", str(table)], registered={"a" * 32},
                            tags=["3.14.0", "3.14.0-95.1.beta"])
    assert rc == 0 and "NOT REGISTERED" not in out, out
    rc, out = _tagwatch_run(["--offline", "--table", str(table)],
                            registered={"a" * 32, "b" * 32})
    assert rc == 0, out

    # A tag the table lacks is hashed by `compute` and, with --update, recorded; with no
    # way to hash it the run says so and does not pass.
    seen = []
    rc, out = _tagwatch_run(["--table", str(table), "--update"], registered={"a" * 32},
                            tags=["3.14.0", "3.15.1"],
                            compute=lambda t: seen.append(t) or "c" * 32)
    assert seen == ["3.15.1"] and rc == 1 and "3.15.1" in out, (seen, out)
    saved = json.loads(table.read_text())
    assert saved["hashes"]["3.15.1"] == "c" * 32
    assert saved["acknowledged"] == {
        "3.14.0-95.1.beta": "beta superseded by registered 3.14.0"}
    rc, out = _tagwatch_run(["--offline", "--table", str(table)], registered={"a" * 32},
                            tags=["3.16.0"])
    assert rc == 2 and "NOT HASHED      3.16.0" in out, out


def test_tagwatch_recorded_table_matches_the_registry():
    """The shipped table covers every stable and beta tag from 2.13.0 up and records the
    stable 3.14 releases under the registered 3.14 hash. Every tag versions.py cannot
    read is acknowledged with a reason, the three 3.15 betas are read, and a run today
    passes. A new Dart tag that moves the format fails it by name."""
    from jadart import versions
    tw = _tagwatch()
    table, acked = tw.load_table(), tw.load_acknowledged()
    for tag in ("3.14.0", "3.14.1", "3.14.2", "3.14.3", "3.14.4", "3.14.5",
                "3.14.0-315.3.beta"):
        assert table[tag] == DART_3_14_BETA, tag
    assert table["3.13.0"] == DART_3_13 and table["2.19.6"]
    # Flutter 3.7.0 to 3.7.8 ship Dart 2.19.0 to 2.19.5, which the floor now covers,
    # and Flutter 3.3 ships Dart 2.18.0 to 2.18.6, and Flutter 3.0 2.17.0 to 2.17.6.
    assert tw.FLOOR == "2.13.0" and table["2.19.0"] in versions.known_hashes()
    assert all(table[f"2.16.{n}"] in versions.known_hashes() for n in range(3))
    assert table["2.15.0"] == table["2.15.1"] == "adf563436d12ba0d50ea5beb7f3be1bb"
    assert {table[f"2.14.{n}"] for n in range(5)} == {
        "9cf77f4405212c45daf608e1cd646852"}
    assert {table[f"2.13.{n}"] for n in (0, 1, 3, 4)} == {
        "e4a09dbf2bb120fe4674e0576617a0dc"}
    assert all(table[f"2.17.{n}"] in versions.known_hashes() for n in (0, 1, 3, 5, 6, 7))
    assert all(table[f"2.18.{n}"] in versions.known_hashes() for n in range(8))
    assert all(table[f"2.19.{n}"] == table["2.19.6"] for n in range(1, 6))
    known = set(versions.known_hashes())
    for tag, why in acked.items():
        assert why.strip() and tag in table and table[tag] not in known, (tag, why)
    assert "3.15.0-118.1.beta" not in acked
    assert table["3.15.0-118.1.beta"] == "3d20a5ddcccc3190bf086bc37d678162"
    assert (table["3.15.0-235.1.beta"] == table["3.15.0-235.2.beta"]
            == "413824795eb22e1d23e2f5b9bec5c0f8")
    assert {table[t] for t in table if t.startswith("3.15.")} <= known
    rc, out = _tagwatch_run(["--offline"])
    assert rc == 0 and "NOT REGISTERED" not in out and " 0 not registered" in out, out


def test_the_thread_slot_tool_reads_what_x86_64_keeps_in_the_thread():
    """`gen_thread_slots --x64` reads null, true, false, the heap base and the dispatch
    table, which arm64 keeps in registers, from the x86_64 section, where no heap base
    is an empty cell and any other missing slot leaves the model out (#589)."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import gen_thread_slots as g
    from jadart.vmstubs import THREAD_SLOTS, X64_THREAD, X64_THREAD_NAMES
    assert g.X64_COLUMNS == X64_THREAD_NAMES
    at = {n: 0x88 + 8 * i for i, n in enumerate(g.X64_SLOTS)}

    def section(comp, skip=()):
        head = f"#if defined(TARGET_ARCH_X64) && defined(PRODUCT) && {comp}"
        return "\n".join([head] + [
            f"static constexpr dart::word AOT_{n} = {v:#x};" for n, v in at.items()
            if n not in skip] + ["#endif"])
    text = "\n".join([section("defined(DART_COMPRESSED_POINTERS)"),
                      section("!defined(DART_COMPRESSED_POINTERS)",
                              ("Thread_heap_base_offset",))])
    got = g.parse(text, "X64", g.X64_SLOTS, g.X64_COLUMNS)
    assert got[True] == tuple(at.values())
    assert got[False] == tuple(None if n == "Thread_heap_base_offset" else v
                               for n, v in at.items())
    assert "None" in g.row("3.12.2", got)
    assert g.parse(text) == {}                      # none of it is arm64's
    # The two tables are of the same releases, and null is where arm64 has it cached.
    assert set(X64_THREAD) == set(THREAD_SLOTS)
    assert X64_THREAD["3.12.2"][0][:5] == (0x88, 0x98, 0xa0, 0x58, 0x70)


def test_bench_the_release_holds_the_memory_of_a_workload_spread_over_every_core():
    # Load moves the time of `export` and not its peak RSS, so the release file holds
    # that as it holds lift's: growth that adds up across a release fails there too.
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import bench
    here = {"cpu": "Test CPU", "arch": "arm64", "system": "x"}
    release = {"jadart": "1.5.0", "python": "3.14.7", "machine": dict(here),
               "workloads": {"export": {"median_s": 4.72, "peak_rss_mb": 80.0},
                             "exportobf": {"median_s": 4.25, "peak_rss_mb": 67.0}}}
    loaded = {"export": {"median_s": 14.6, "peak_rss_mb": 80.0},
              "exportobf": {"median_s": 10.2, "peak_rss_mb": 67.0}}
    assert bench.compare_release(release, loaded, here, "3.14.7") == ([], None)
    bigger = dict(loaded, exportobf={"median_s": 4.25, "peak_rss_mb": 90.0})
    failures, note = bench.compare_release(release, bigger, here, "3.14.7")
    assert note is None and len(failures) == 1, failures
    assert failures[0].startswith("bench: exportobf peak RSS"), failures
    assert "release 1.5.0" in failures[0], failures


def test_identify_needs_no_list_of_tags(monkeypatch, capsys):
    """`sdk_source.py --identify HASH` alone looks the hash up in the recorded table,
    with no network, before it hashes anything. The refusal of an unknown version
    prints this command, so it has to run as printed."""
    import urllib.request
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import sdk_source

    def no_network(*a, **k):
        raise AssertionError("identify reached for the network")
    monkeypatch.setattr(urllib.request, "urlopen", no_network)
    assert sdk_source.main(["--identify", "413824795eb22e1d23e2f5b9bec5c0f8"]) == 0
    assert capsys.readouterr().out.split("\n")[:2] == [
        "Dart 3.15.0-235.1.beta", "Dart 3.15.0-235.2.beta"]
    assert sdk_source.identify_anywhere(KNOWN_HASH, online=False) == [
        "Dart 3.12.1", "Dart 3.12.2"]
    assert sdk_source.identify_anywhere("5b97292b25f0a715613b7a28e0734f77",
                                        online=False) == [
        "Dart 2.12.0 to 2.12.4, older than jadart reads"]
    assert sdk_source.main(["--identify", "0" * 32, "--offline"]) == 1
    assert "--flutter VERSION" in capsys.readouterr().out


def test_the_app_sweep_reads_the_gates_and_not_the_wording_of_the_report(tmp_path):
    """`tools/appsweep.py --verify` counts a snapshot as passing when every Tier A gate
    that ran passed. It matched the report line by a pattern, the line was reworded,
    and the sweep said that none of the apps pass. It reads the JSON now."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import appsweep

    assert appsweep.place(CLEAN) == ("pass", "3.12.2")
    cut = tmp_path / "cut.so"
    with open(CLEAN, "rb") as fh:
        cut.write_bytes(fh.read(3000))
    status, dart = appsweep.place(str(cut))
    assert status != "pass" and dart == "-"

    def gate(tier="A", status="PASS"):
        return {"gate": "G5 ref ids in range", "tier": tier, "status": status,
                "passed": status == "PASS"}

    def answers(doc):
        return lambda args: doc if args[0] == "verify" else {
            "snapshots": {"isolate": {"dart": "3.9.2"}}}
    ok = {"ok": True, "gates": [gate(), gate(status="SKIP"), gate("B", "FAIL")]}
    assert appsweep.place("x", answers(ok)) == ("pass", "3.9.2")
    # Nothing ran, or one gate failed: not a pass, whatever `ok` says.
    assert appsweep.place("x", answers({"ok": True, "gates": [gate(status="SKIP")]}))[
        0] == "no Tier A gate ran"
    bad = {"ok": False, "gates": [gate(), gate(status="FAIL")]}
    assert appsweep.place("x", answers(bad)) == ("gate fails: G5 ref ids in range", "-")
    unknown = {"ok": False, "type": "UnknownEpoch",
               "error": "unknown format epoch: version_hash='" + "ab" * 16 + "'"}
    assert appsweep.place("x", answers(unknown)) == ("unknown epoch abababab", "-")
    grammar = {"ok": False, "type": "FillError",
               "error": "no fill grammar for cid 51 (LibraryPrefixCid)"}
    assert appsweep.place("x", answers(grammar))[0] == "missing grammar: LibraryPrefixCid"


def test_the_engine_corpus_tool_builds_what_a_flutter_release_builds(monkeypatch):
    """tools/engine_corpus.py names the Dart tag of a Flutter release, stable or beta,
    and runs the front end and gen_snapshot with the flags flutter_tools gives a
    release build. Its programs stay at language level 2.19, which every registered
    release compiles. Nothing here touches the network."""
    import urllib.request
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import engine_corpus as ec

    def no_network(*a, **k):
        raise AssertionError("engine_corpus reached for the network")
    monkeypatch.setattr(urllib.request, "urlopen", no_network)

    rows = [{"version": "3.50.3", "dart_sdk_version": "3.14.3",
             "release_date": "2026-12-10"},
            {"version": "3.50.4", "dart_sdk_version": "3.14.4",
             "release_date": "2026-12-21"},
            {"version": "3.50.2", "dart_sdk_version": "3.14.3",
             "release_date": "2026-12-05"},
            {"version": "3.52.0-0.2.pre", "release_date": "2026-12-19",
             "dart_sdk_version": "3.15.0 (build 3.15.0-235.1.beta)"}]
    assert [ec.dart_of(r) for r in rows] == [
        "3.14.3", "3.14.4", "3.14.3", "3.15.0-235.1.beta"]
    assert ec.dart_of({}) == ""
    assert ec.channel_of("3.14.4") == "stable"
    assert ec.channel_of("3.15.0-235.1.beta") == "beta"
    assert ec.flutter_for(rows, "3.14.3") == "3.50.3", "the newest that ships it"
    assert ec.flutter_for(rows, "3.15.0-235.1.beta") == "3.52.0-0.2.pre"
    assert ec.flutter_for(rows, "3.14.0") is None

    cmd = ec.kernel_command("/sdk", "/p/platform_strong.dill", "a.dart", "a.dill")
    assert cmd[0] == "/sdk/bin/dart", "no AOT front end in this made-up SDK"
    assert cmd[2:] == ["--target=flutter", "--platform", "/p/platform_strong.dill",
                       "--aot", "--tfa", "-Ddart.vm.product=true", "-o", "a.dill",
                       "a.dart"]
    arm = ec.snapshot_command("gs", "arm", "a.dill", "a.so", True)
    assert arm == ["gs", "--deterministic", "--snapshot_kind=app-aot-elf",
                   "--elf=a.so", "--strip", "--no-sim-use-hardfp",
                   "--no-use-integer-division", "--obfuscate", "a.dill"]
    assert "--obfuscate" not in ec.snapshot_command("gs", "x64", "a.dill", "a.so", False)
    # What `flutter build --split-debug-info` passes, which leaves Code objects out.
    dwarf = ec.snapshot_command("gs", "x64", "a.dill", "a.so", False, True)
    assert dwarf[-2:] == ["--dwarf-stack-traces", "a.dill"]
    assert "--dwarf-stack-traces" not in arm

    programs = sorted(f for f in os.listdir(ec.PROGRAMS) if f.endswith(".dart"))
    assert programs == ["classic.dart", "natives.dart", "ui.dart"]
    for name in programs:
        with open(os.path.join(ec.PROGRAMS, name)) as fh:
            assert "// @dart = 2.19\n" in fh.read(), name


def test_a_dart_from_before_2_19_gets_the_programs_at_a_level_it_compiles(tmp_path):
    """The three programs of tools/engine_corpus.py state language level 2.19, which
    Dart 2.18 refuses to compile. A release from before it is given a copy that states
    2.12 and is the same text otherwise, and the committed programs stay as they are.
    Such a front end also writes a `toString` for each enum, which the source does not
    spell out: every 2.18 build has `Tone.toString`, and 2.19 builds have none."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import engine_corpus as ec

    for source in sorted(os.listdir(ec.PROGRAMS)):
        path = os.path.join(ec.PROGRAMS, source)
        with open(path) as fh:
            text = fh.read()
        for dart in ("2.19.0", "2.19.6", "3.0.6", "3.15.0-235.1.beta"):
            assert ec.source_for(dart, path, str(tmp_path)) == path, dart
        low = text.replace("// @dart = 2.19\n", "// @dart = 2.12\n")
        for dart in ("2.18.6", "2.18.0"):
            lowered = ec.source_for(dart, path, str(tmp_path))
            assert lowered != path and os.path.basename(lowered) == source
            with open(lowered) as fh:
                assert fh.read() == low
        # Flutter 3.0 has no PlatformDispatcher.onError, the one line ui.dart loses.
        for dart in ("2.17.6", "2.15.1"):
            with open(ec.source_for(dart, path, str(tmp_path))) as fh:
                older = fh.read()
            gone = [ln for ln in low.splitlines() if ln not in older.splitlines()]
            assert gone == ([ln for ln in low.splitlines() if ".onError = " in ln]
                            if source == "ui.dart" else []), (source, gone)
            assert len(older.splitlines()) == len(low.splitlines()) - len(gone)
        # An enum value has no `name` before 2.15, the one thing classic.dart says
        # another way for such a Dart.
        for dart in ("2.14.4", "2.12.0"):
            with open(ec.source_for(dart, path, str(tmp_path))) as fh:
                oldest = fh.read()
            changed = [(a, b) for a, b in zip(older.splitlines(), oldest.splitlines())
                       if a != b]
            assert len(oldest.splitlines()) == len(older.splitlines())
            if source == "classic.dart":
                (was, now), = changed
                assert was.replace("c.name: c.index", "'$c': c.index") == now != was
            elif source == "natives.dart" and dart == "2.12.0":
                # And Object.hash is there from 2.14 on.
                (was, now), = changed
                assert was.replace("Object.hash(x, y)",
                                   "x.hashCode ^ y.hashCode") == now != was
            else:
                assert changed == []
        with open(path) as fh:
            assert fh.read() == text and "// @dart = 2.19\n" in text
    with pytest.raises(ValueError):
        other = tmp_path / "plain.dart"
        other.write_text("void main() {}\n")
        ec.source_for("2.18.6", str(other), str(tmp_path))

    want = ec.EXPECT["classic"]
    read = {"static_bit": 16, "strings": set(want["strings"]),
            "top_level_fields": (13, 0),
            "classes": {n: " ".join(sorted(f.split()))
                        for n, f in want["classes"].items()},
            "functions": {k: list(v) for k, v in want["functions"].items()}}
    for owner, counts in want["closures"].items():
        read["functions"][(owner, "<anonymous closure>")] = [
            ("ClosureFunction", owner == "", "", n) for n in sorted(counts)]
    read["functions"][("Tone", "toString")] = [("RegularFunction", False, "", None)]
    assert ec.disagreements(dict(read, dart="2.18.6"), "classic") == []
    for dart in ("2.19.6", "3.12.2", None):
        assert ec.disagreements(dict(read, dart=dart), "classic") == [
            "Tone.toString: read as [('RegularFunction', False, '', None)], and the "
            "source declares none"], dart
    # Before 2.18 a function that suspends has its body in closures the source does
    # not spell out. They are allowed there and nowhere later.
    read["functions"][("Tone", "toString")] = [("RegularFunction", False, "", None)]
    read["functions"][("", ":async_op")] = [("ClosureFunction", True, "", 2)] * 3
    read["functions"][("Ledger", ":sync_op")] = [("ClosureFunction", False, "", 3)]
    read["functions"][("Ledger", ":sync_op_gen")] = [("ClosureFunction", False, "", 0)]
    assert ec.disagreements(dict(read, dart="2.17.6"), "classic") == []
    assert len(ec.disagreements(dict(read, dart="2.18.6"), "classic")) == 3
    read["functions"][("", ":async_op")] = [
        ("ClosureFunction", True, "", ("optional or generic", 0x30005, 0))]
    assert len(ec.disagreements(dict(read, dart="2.17.6"), "classic")) == 1
    # And before 2.17 `:async_op` has three optional parameters, not two fixed ones.
    assert ec.disagreements(dict(read, dart="2.16.2"), "classic") == []
    assert len(ec.disagreements(dict(read, dart="2.17.6"), "classic")) == 1
    read["functions"][("", ":async_op")] = [("ClosureFunction", True, "", 2)]
    assert len(ec.disagreements(dict(read, dart="2.16.2"), "classic")) == 1
    # Before 2.15 an enum has its own `index`, and a static field that starts as a
    # constant keeps its initializer.
    read["functions"][("", ":async_op")] = [
        ("ClosureFunction", True, "", ("optional or generic", 0x30005, 0))]
    read["functions"][("Tone", "get:index")] = [("ImplicitGetter", False, "", None)]
    read["functions"][("Ledger", "init:opened")] = [("FieldInitializer", True, "", 0)]
    assert ec.disagreements(dict(read, dart="2.14.4"), "classic") == []
    assert len(ec.disagreements(dict(read, dart="2.15.1"), "classic")) == 2
    del read["functions"][("Tone", "get:index")]
    del read["functions"][("Ledger", "init:opened")]
    for name in (":async_op", ":sync_op", ":sync_op_gen"):
        del read["functions"][("Ledger" if name.startswith(":sync") else "", name)]
    # Before 2.14 a Struct class keeps two things the FFI transformer added.
    nat = ec.EXPECT["natives"]
    read_nat = {"static_bit": 16, "strings": set(nat["strings"]),
                "top_level_fields": (13, 0),
                "classes": {n: " ".join(sorted(f.split()))
                            for n, f in nat["classes"].items()},
                "functions": {k: list(v) for k, v in nat["functions"].items()}}
    base = ec.disagreements(dict(read_nat, dart="2.13.4"), "natives")
    read_nat["functions"][("Pt", "Pt.#fromTypedDataBase")] = [
        ("Constructor", False, "", 1)]
    read_nat["functions"][("Pt", "init:#sizeOf")] = [
        ("FieldInitializer", True, "", 0)]
    assert ec.disagreements(dict(read_nat, dart="2.13.4"), "natives") == base
    assert len(ec.disagreements(dict(read_nat, dart="2.14.4"), "natives")) == len(
        ec.disagreements(dict(read_nat, dart="2.14.4", functions={
            k: v for k, v in read_nat["functions"].items() if k[0] != "Pt"
            or k in nat["functions"]}), "natives")) + 2
    # The literal of the dropped line is not asked of a build that never had it.
    ui = ec.EXPECT["ui"]
    read_ui = {"static_bit": 16, "strings": set(), "top_level_fields": (13, 0),
               "classes": {n: " ".join(sorted(f.split()))
                           for n, f in ui["classes"].items()},
               "functions": {k: list(v) for k, v in ui["functions"].items()}}
    read_ui["functions"][("Scene", "<anonymous closure>")] = [
        ("ClosureFunction", False, "", 2)]
    assert ec.disagreements(dict(read_ui, dart="2.17.6"), "ui") == []
    assert ec.disagreements(dict(read_ui, dart="2.18.6"), "ui") == [
        "string 'err ': not a tagged entry of the object pool"]
    # The older front end is allowed its own function and nothing else.
    read["functions"][("Tone", "toString")] = [("RegularFunction", True, "", None)]
    assert len(ec.disagreements(dict(read, dart="2.18.6"), "classic")) == 1


def test_the_field_bit_tool_reads_both_spellings_of_the_kind_bits():
    """tools/gen_field_bits.py counts Field's kind bits from ConstBit at 0: an enum in
    the older releases of object.h and a chain of BitField aliases in the newer. A
    field two bits wide moves every bit after it."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import gen_field_bits as g
    old = "\n".join([
        "class Field : public Object {", "  enum {", "    kConstBit = 0,",
        "    kStaticBit,", "    kFinalBit,  // not kSharedBit", "    kIsLateBit,",
        "  };", "};", "class Script : public Object {",
        "  enum { kConstBit = 0, kSharedBit };"])
    assert g.field_bits(old) == {"ConstBit": (0, 1), "StaticBit": (1, 1),
                                 "FinalBit": (2, 1), "IsLateBit": (3, 1)}
    kb = "BitField<decltype(UntaggedField::kind_bits_)"
    new = "\n".join([
        "class Field : public Object {",
        f"  using ConstBit = {kb}, bool>;",
        f"  using StaticBit =\n      {kb}, bool, ConstBit::kNextBit>;",
        f"  using GuardBits = {kb},\n      intptr_t,\n      StaticBit::kNextBit,\n"
        "      2>;",
        f"  using SharedBit = {kb}, bool, GuardBits::kNextBit>;", "};",
        "class Script : public Object {"])
    got = g.field_bits(new)
    assert got["StaticBit"] == (1, 1) and got["SharedBit"] == (4, 1), got


#: The header word as raw_object.h declares it: an enum to Dart 3.8 (here 3.4.4, :162),
#: BitFields that chain from 3.9 (here 3.12.2, :182 to :311), and before 3.0 an enum
#: with another order (2.14.4, :159).
_HEADER_ENUM = """
  enum TagBits {
    kCardRememberedBit = 0,
    kCanonicalBit = 1,
    kNotMarkedBit = 2,            // Incremental barrier target.
    kNewBit = 3,                  // Generational barrier target.
    kAlwaysSetBit = 4,            // Incremental barrier source.
    kOldAndNotRememberedBit = 5,  // Generational barrier source.
    kImmutableBit = 6,
    kReservedBit = 7,

    kSizeTagPos = kReservedBit + 1,  // = 8
    kSizeTagSize = 4,
    kClassIdTagPos = kSizeTagPos + kSizeTagSize,  // = 12
    kClassIdTagSize = 20,
    kHashTagPos = kClassIdTagPos + kClassIdTagSize,  // = 32
    kHashTagSize = 32,
  };
  class ClassIdTag : public BitField<uword,
                                     ClassIdTagType,
                                     kClassIdTagPos,
                                     kClassIdTagSize> {};
"""
_HEADER_USING = """
  using CardRememberedBit = BitField<decltype(tags_), bool>;
  using CanonicalBit =
      BitField<decltype(tags_), bool, CardRememberedBit::kNextBit>;
  static constexpr intptr_t kCanonicalBit = CanonicalBit::shift();
  using NotMarkedBit = BitField<decltype(tags_), bool, CanonicalBit::kNextBit>;
  using NewOrEvacuationCandidateBit =
      BitField<decltype(tags_), bool, NotMarkedBit::kNextBit>;
  using AlwaysSetBit =
      BitField<decltype(tags_), bool, NewOrEvacuationCandidateBit::kNextBit>;
  using OldAndNotRememberedBit =
      BitField<decltype(tags_), bool, AlwaysSetBit::kNextBit>;
  // Whether the object is shallowly immutable: BitField<decltype(tags_), bool, 9>;
  using ShallowImmutableBit =
      BitField<decltype(tags_), bool, OldAndNotRememberedBit::kNextBit>;
  using DeeplyImmutableBit =
      BitField<decltype(tags_), bool, ShallowImmutableBit::kNextBit>;
  using SizeTagBits = BitField<decltype(tags_), intptr_t, kBitsPerInt8, 4>;
  using ClassIdTag =
      BitField<decltype(tags_), ClassIdTagType, SizeTagBits::kNextBit, 20>;
  using HashTag = BitField<decltype(tags_), uint32_t, kBitsPerInt32>;
  using DartSchemeBit = BitField<decltype(flags_), bool>;
"""
_READ_3_3 = """
DeserializationCluster* Deserializer::ReadCluster() {
  const uint64_t cid_and_canonical = Read<uint64_t>();
  const intptr_t cid = (cid_and_canonical >> 1) & kMaxUint32;
  const bool is_canonical = (cid_and_canonical & 0x1) == 0x1;
  Zone* Z = zone_;
}
"""
_READ_3_4 = """
DeserializationCluster* Deserializer::ReadCluster() {
  const uint32_t tags = Read<uint32_t>();
  const intptr_t cid = UntaggedObject::ClassIdTag::decode(tags);
  const bool is_canonical = UntaggedObject::CanonicalBit::decode(tags);
  const bool is_immutable = UntaggedObject::ImmutableBit::decode(tags);
  Zone* Z = zone_;
}
"""
_READ_3_12 = """
DeserializationCluster* Deserializer::ReadCluster() {
  const uint32_t tags = Read<uint32_t>();
  const intptr_t cid = UntaggedObject::ClassIdTag::decode(tags);
  const bool is_canonical = UntaggedObject::CanonicalBit::decode(tags);
  const bool is_deeply_immutable =
      UntaggedObject::DeeplyImmutableBit::decode(tags);
  Zone* Z = zone_;
}
"""


def _gen_epoch():
    import importlib.util
    root = os.path.join(os.path.dirname(__file__), "..", "tools")
    sys.path.insert(0, root)
    spec = importlib.util.spec_from_file_location(
        "gen_epoch_under_test", os.path.join(root, "gen_epoch.py"))
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    return gen


def test_gen_epoch_reads_the_tag_layout_of_every_way_the_header_declares_it(
        monkeypatch):
    """gen_epoch found the tag layout of no release: it looked for constants the header
    never wrote that way, and from Dart 3.9 the fields are BitFields that chain. It
    printed canonical_bit=1 and immutable_bit=7 as constants, while the immutable flag
    is bit 6 from 3.4 to 3.11."""
    gen = _gen_epoch()
    old = gen.header_fields(_HEADER_ENUM)
    assert old["ClassIdTag"] == (12, 20) and old["CanonicalBit"] == (1, 1)
    assert old["ImmutableBit"] == (6, 1) and old["SizeTag"] == (8, 4)
    new = gen.header_fields(_HEADER_USING)
    assert new["ClassIdTag"] == (12, 20) and new["CanonicalBit"] == (1, 1)
    assert new["ShallowImmutableBit"] == (6, 1) and new["DeeplyImmutableBit"] == (7, 1)
    assert new["HashTag"] == (32, 32)
    assert "DartSchemeBit" not in new                # a field of another word
    # Dart 2.14: the canonical flag is bit 5 and the class id is 16 bits at 16
    v214 = gen.header_fields(
        "enum TagBits { kCardRememberedBit = 0, kCanonicalBit = 5, kReservedTagPos = 6,"
        " kReservedTagSize = 2, kSizeTagPos = kReservedTagPos + kReservedTagSize,"
        " kSizeTagSize = 8, kClassIdTagPos = kSizeTagPos + kSizeTagSize,"
        " kClassIdTagSize = 16, };")
    assert v214["ClassIdTag"] == (16, 16) and v214["CanonicalBit"] == (5, 1)
    assert gen.header_fields("class UntaggedObject {};") == {}

    assert gen.cluster_tag(_READ_3_3) == ("cid_and_canonical", None)
    assert gen.cluster_tag(_READ_3_4) == (
        "objectheader", ("ClassIdTag", "CanonicalBit", "ImmutableBit"))
    assert gen.cluster_tag(_READ_3_12) == (
        "objectheader", ("ClassIdTag", "CanonicalBit", "DeeplyImmutableBit"))
    assert gen.cluster_tag("void f() {}") == (None, None)
    unknown = _READ_3_4.replace("Read<uint32_t>", "Read<uint16_t>")
    assert gen.cluster_tag(unknown) == (None, None)

    source = {}
    monkeypatch.setattr(gen, "snapshot_files",
                        lambda tag: ["app_snapshot.cc", "raw_object.h"])
    monkeypatch.setattr(gen, "fetch", lambda tag, name: source[name].encode())
    for header, reader, want in (
            (_HEADER_ENUM, _READ_3_3, 'packing="cid_and_canonical"'),
            (_HEADER_ENUM, _READ_3_4,
             "cid_shift=12, cid_bits=20, canonical_bit=1, immutable_bit=6"),
            (_HEADER_USING, _READ_3_12,
             "cid_shift=12, cid_bits=20, canonical_bit=1, immutable_bit=7"),
            # a flag the header does not declare is not guessed
            (_HEADER_USING, _READ_3_4, None),
            (_HEADER_ENUM, "void f() {}", None)):
        source.update({"raw_object.h": header, "app_snapshot.cc": reader})
        assert gen.tag_layout("x") == want


def test_gen_epoch_prints_the_layout_it_read_and_says_when_it_read_none(
        monkeypatch, capsys):
    gen = _gen_epoch()
    source = {"raw_object.h": _HEADER_USING, "app_snapshot.cc": _READ_3_12}
    monkeypatch.setattr(gen, "snapshot_files", lambda tag: ["app_snapshot.cc"])
    monkeypatch.setattr(gen, "fetch", lambda tag, name: source[name].encode())
    monkeypatch.setattr(gen, "snapshot_hash", lambda tag: "0" * 32)
    monkeypatch.setattr(gen, "cid_names_for_tag", lambda tag: {
        4: "ClassCid", 110: "TypedDataInt8ArrayCid", 170: "ByteDataViewCid"})
    assert gen.main(["--tag", "3.12.2"]) == 0
    out = capsys.readouterr().out
    assert ("        tag=TagLayout(cid_shift=12, cid_bits=20, canonical_bit=1, "
            "immutable_bit=7),\n") in out
    assert '        name="objectheader-3.12",\n' in out
    assert "the tag layout did not parse" not in out
    source["app_snapshot.cc"] = _READ_3_3
    assert gen.main(["--tag", "3.3.4"]) == 0
    out = capsys.readouterr().out
    assert '        tag=TagLayout(packing="cid_and_canonical"),\n' in out
    assert '        name="cidcanonical-3.3",\n' in out
    source["app_snapshot.cc"] = "void f() {}"
    assert gen.main(["--tag", "3.99.0"]) == 0
    out = capsys.readouterr().out
    assert "TagLayout(" not in out and "the tag layout did not parse" in out


def test_the_app_sweep_takes_the_abi_and_sweeps_arm64_as_it_did(tmp_path, monkeypatch,
                                                                capsys):
    """The sweep asked for lib/arm64-v8a/libapp.so alone. F-Droid builds one APK per
    ABI for many apps and lists the x86_64 one as the newest version, so half of the
    apps came back as "member outside the tail". No network: the APKs are made here
    and served by range."""
    import io
    import json
    import zipfile
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import appsweep

    def apk(*abis, deflate=False):
        buf = io.BytesIO()
        how = zipfile.ZIP_DEFLATED if deflate else zipfile.ZIP_STORED
        with zipfile.ZipFile(buf, "w", how) as z:
            z.writestr("assets/flutter_assets/x.bin", os.urandom(300))
            for abi in abis:
                z.writestr(f"lib/{abi}/libflutter.so", b"engine " + abi.encode())
                z.writestr(f"lib/{abi}/libapp.so", (b"snapshot " + abi.encode()) * 40)
        return buf.getvalue()
    files = {"fat_3.apk": apk("arm64-v8a", "armeabi-v7a", "x86_64", deflate=True),
             "split_13.apk": apk("x86_64"), "split_12.apk": apk("arm64-v8a"),
             "split_11.apk": apk("armeabi-v7a"), "plain_1.apk": apk()}
    asked = []

    def get(url, start=None, length=None, suffix=None, timeout=120):
        data = files[url[len(appsweep.REPO):]]
        asked.append((url, start, length, suffix))
        if suffix is not None:
            return data[-suffix:]
        return data if start is None else data[start:start + length]
    monkeypatch.setattr(appsweep, "_get", get)
    monkeypatch.setattr(appsweep, "CACHE", str(tmp_path))
    monkeypatch.setattr(appsweep, "MIN_APK", 0)

    def version(name, *abis):
        return {"apkName": name, "size": len(files[name]), "nativecode": list(abis)}
    (tmp_path / "index-v1.json").write_text(json.dumps({"packages": {
        "org.fat": [version("fat_3.apk", "arm64-v8a", "armeabi-v7a", "x86_64")],
        "org.split": [version("split_13.apk", "x86_64"),
                      version("split_12.apk", "arm64-v8a"),
                      version("split_11.apk", "armeabi-v7a")],
        "org.plain": [version("plain_1.apk")]}}))

    def names(rows):
        return sorted((pn, name) for pn, name, _size in rows)
    # arm64 is the default and takes the newest version, as it always did
    assert names(appsweep.index()) == names(appsweep.index(abi="arm64-v8a")) == [
        ("org.fat", "fat_3.apk"), ("org.plain", "plain_1.apk"),
        ("org.split", "split_13.apk")]
    assert names(appsweep.index(abi="x86_64")) == [
        ("org.fat", "fat_3.apk"), ("org.split", "split_13.apk")]
    assert names(appsweep.index(abi="armeabi-v7a")) == [
        ("org.fat", "fat_3.apk"), ("org.split", "split_11.apk")]

    assert appsweep.main(["--probe", "9", "--fetch", "9"]) == 0
    out = capsys.readouterr().out
    assert "probed 3, flutter 2" in out
    assert json.loads((tmp_path / "flutter.json").read_text())
    assert (tmp_path / "libapps" / "org.fat.so").read_bytes() == (
        b"snapshot arm64-v8a" * 40)
    assert "member outside the tail" in out            # org.split, as before
    assert not (tmp_path / "libapps" / "org.split.so").exists()
    assert sorted(os.listdir(tmp_path)) == ["flutter.json", "index-v1.json", "libapps"]

    for abi in ("x86_64", "armeabi-v7a"):
        assert appsweep.main(["--probe", "9", "--fetch", "9", "--abi", abi]) == 0
        out = capsys.readouterr().out
        assert "probed 2, flutter 2" in out and "outside the tail" not in out
        for pn in ("org.fat", "org.split"):
            got = tmp_path / f"libapps-{abi}" / (pn + ".so")
            assert got.read_bytes() == (b"snapshot " + abi.encode()) * 40, (abi, pn)
        assert len(json.loads((tmp_path / f"flutter-{abi}.json").read_text())) == 2
    # the arm64 sweep is where it was
    assert sorted(os.listdir(tmp_path / "libapps")) == ["org.fat.so"]
    # only ranges were asked for: no APK was fetched whole
    assert all(suffix is not None or start is not None
               for _url, start, _length, suffix in asked)
    # verify reads the directory of the ABI it is given
    seen = []
    monkeypatch.setattr(appsweep, "place",
                        lambda path, ask=None: (seen.append(path), ("pass", "3.9.2"))[1])
    assert appsweep.verify("x86_64") == 0
    assert "2 real apps: 2 pass" in capsys.readouterr().out
    assert all(os.sep + "libapps-x86_64" + os.sep in p for p in seen) and len(seen) == 2
    assert appsweep.verify() == 0
    assert "1 real apps: 1 pass" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        appsweep.main(["--abi", "mips"])

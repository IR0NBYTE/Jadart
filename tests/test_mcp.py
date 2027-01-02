"""`jadart mcp`: the protocol, the pages, and that a tool gives the text of the shell."""
import argparse
import json
import os
import queue
import re
import shlex
import shutil
import subprocess
import sys
import threading

import pytest

from helpers import CLEAN, OBF, ROOT, _capstone_available, _fresh, _needs_capstone

from jadart.mcp import HANDSHAKE, STATELESS, page
from jadart.mcptools import INSTRUCTIONS, LINES, PROMPTS, Refused, Said, pages


class _Client:
    """A client written by hand: a `jadart mcp` process, one JSON message a line. One
    that is not `patient` reads in the caller's thread, with no limit of time, so that
    its end of the pipe can be closed."""

    def __init__(self, *args, version="2025-11-25", patient=True):
        self.process = subprocess.Popen(
            [sys.executable, "-m", "jadart", "mcp", *args],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "PYTHONPATH": ROOT})
        self.lines: queue.Queue = queue.Queue() if patient else None
        if patient:
            threading.Thread(target=self._read, daemon=True).start()
        self.n = 0
        if version:
            self.hello = self.ask("initialize", protocolVersion=version, capabilities={},
                                  clientInfo={"name": "test", "version": "0"})["result"]
            self.write({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _read(self):
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def write(self, message):
        raw = message if isinstance(message, bytes) else json.dumps(message).encode()
        self.process.stdin.write(raw + b"\n")
        self.process.stdin.flush()

    def next(self, seconds=60):
        """The next message, which has to be one line of ASCII JSON, or None at the
        end."""
        line = (self.lines.get(timeout=seconds) if self.lines else
                self.process.stdout.readline())
        if not line:
            return None
        assert line.endswith(b"\n") and line.isascii(), line
        return json.loads(line)

    def post(self, method, **params):
        self.n += 1
        self.write({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params})
        return self.n

    def ask(self, method, **params):
        n = self.post(method, **params)
        got = self.next()
        assert got["jsonrpc"] == "2.0" and got["id"] == n, got
        return got

    def call(self, tool, **args):
        """(text, whether it is an error) of one tool call."""
        got = self.ask("tools/call", name=tool, arguments=args)["result"]
        (part,) = got["content"]
        assert part["type"] == "text"
        return part["text"], got.get("isError", False)

    def close(self):
        """Close stdin and return the exit code, once the process has ended."""
        self.process.stdin.close()
        code = self.process.wait(30)
        self.process.stdout.close()
        self.process.stderr.close()
        return code


@pytest.fixture(scope="module")
def client():
    c = _Client(CLEAN)
    yield c
    assert c.close() == 0


def _body(text):
    """An answer without the line of ours that says which part it is."""
    return text.partition("\n")[2]


# ------------------------------------------------------------------ the protocol

def test_the_handshake_answers_in_the_revision_the_client_speaks():
    c = _Client(CLEAN, version=None)
    try:
        assert c.ask("ping")["result"] == {}                    # before the handshake too
        assert c.ask("tools/list")["error"]["code"] == -32602
        assert c.ask("initialize")["error"]["code"] == -32602   # no protocolVersion
        for asked in (*HANDSHAKE, "2023-01-01", "2099-01-01"):
            got = c.ask("initialize", protocolVersion=asked, capabilities={},
                        clientInfo={"name": "t", "version": "0"})["result"]
            speaks = asked if asked in HANDSHAKE else HANDSHAKE[-1]
            assert got["protocolVersion"] == speaks
            assert got["serverInfo"]["name"] == "jadart"
            assert got["capabilities"] == {"tools": {}, "resources": {}, "prompts": {}}
            assert got["instructions"] == INSTRUCTIONS
            # a field is sent only to a client whose revision has it
            tools = c.ask("tools/list")["result"]["tools"]
            for t in tools:
                assert ("annotations" in t) == (speaks >= "2025-03-26"), (speaks, t)
                assert ("title" in t) == (speaks >= "2025-06-18"), (speaks, t)
                assert t["inputSchema"]["type"] == "object"
                assert set(t["inputSchema"]["required"]) <= set(
                    t["inputSchema"]["properties"])
            assert [t["name"] for t in tools][:2] == ["overview", "search"]
    finally:
        assert c.close() == 0


def test_a_message_that_is_none_gets_the_error_of_the_protocol(client):
    for raw, code in ((b"{", -32700), (b"\xff\xfe", -32700), (b"[" * 200_000, -32700),
                      (b'{"id": NaN}', -32700), (b'{"id": 1e999}', -32700),
                      (b"7", -32600), (b"null", -32600), (b"[]", -32600),
                      (b'[{"jsonrpc": "2.0", "id": 1, "method": "ping"}]', -32600),
                      (b'{"id": 1, "method": "ping"}', -32600),
                      (b'{"jsonrpc": "2.0", "id": 5}', -32600),
                      (b'{"jsonrpc": "2.0", "id": null, "method": "ping"}', -32600),
                      (b'{"jsonrpc": "2.0", "id": true, "method": "ping"}', -32600),
                      (b'{"jsonrpc": "2.0", "id": 5, "method": "nope"}', -32601),
                      (b'{"jsonrpc": "2.0", "id": 5, "method": "tools/call",'
                       b' "params": []}', -32602),
                      (b'{"jsonrpc": "2.0", "id": 5, "method": "tools/call",'
                       b' "params": {"name": "nope"}}', -32602),
                      (b'{"jsonrpc": "2.0", "id": 5, "method": "tools/call",'
                       b' "params": {"name": "search", "arguments": [1]}}', -32602)):
        client.write(raw)
        got = client.next()
        assert got["error"]["code"] == code, (raw[:80], got)
        assert got.get("id") == (5 if b'"id": 5' in raw or b'"id": 1, ' in raw
                                 and code != -32600 else got.get("id")), got
    # what is no request gets no answer: a notification, whatever it says, an answer to
    # a request nobody made, an empty line
    for raw in (b'{"jsonrpc": "2.0", "method": "nope"}', b"", b"  \r",
                b'{"jsonrpc": "2.0", "method": "tools/call", "params": 7}',
                b'{"jsonrpc": "2.0", "method": "notifications/cancelled"}',
                b'{"jsonrpc": "2.0", "id": 9, "result": {}}'):
        client.write(raw)
    assert client.ask("ping")["result"] == {}


def test_a_batch_is_answered_in_the_one_revision_that_has_them():
    c = _Client(CLEAN, version="2025-03-26")
    try:
        c.write([{"jsonrpc": "2.0", "id": "a", "method": "ping"},
                 {"jsonrpc": "2.0", "method": "notifications/initialized"},
                 {"jsonrpc": "2.0", "id": "b", "method": "tools/call",
                  "params": {"name": "read_class",
                             "arguments": {"class": "BenchAccount"}}},
                 {"jsonrpc": "2.0", "id": "c", "method": "initialize"}, 7])
        got = c.next()
        by_id = {m["id"]: m for m in got}
        assert len(got) == 4 and by_id["a"]["result"] == {}
        assert "benchWithdraw" in by_id["b"]["result"]["content"][0]["text"]
        assert by_id["c"]["error"]["code"] == by_id[None]["error"]["code"] == -32600
        c.write([{"jsonrpc": "2.0", "method": "notifications/initialized"}])  # no answer
        c.write([])
        assert c.next()["error"]["code"] == -32600
    finally:
        assert c.close() == 0


def test_requests_out_of_a_file_are_all_answered():
    """The end of stdin is the end of the questions, not of the answers: a client that
    still reads gets what it asked for, and then the process ends."""
    asked = [{"jsonrpc": "2.0", "id": 0, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18"}}]
    asked += [{"jsonrpc": "2.0", "id": n, "method": "tools/call",
               "params": {"name": "read_class", "arguments": {"class": name}}}
              for n, name in enumerate(("BenchAccount", "FluBenchApp"), 1)]
    done = subprocess.run(
        [sys.executable, "-m", "jadart", "mcp", CLEAN], capture_output=True, timeout=60,
        input="\n".join(map(json.dumps, asked)).encode(),       # and no last newline
        env={**os.environ, "PYTHONPATH": ROOT})
    got = {m["id"]: m for m in map(json.loads, done.stdout.splitlines())}
    assert done.returncode == 0 and sorted(got) == [0, 1, 2], done.stderr
    assert "class FluBenchApp extends" in got[2]["result"]["content"][0]["text"]


#: What each request of the stateless revision carries, less the client's name.
_META = "io.modelcontextprotocol/"
_SAYS = {_META + "protocolVersion": STATELESS, _META + "clientCapabilities": {}}


def test_the_stateless_revision_takes_each_request_by_itself():
    c = _Client(CLEAN, version=None)
    try:
        got = c.ask("server/discover", _meta=_SAYS)["result"]
        assert got["resultType"] == "complete" and got["instructions"] == INSTRUCTIONS
        assert got["supportedVersions"] == [STATELESS, *reversed(HANDSHAKE)]
        assert got["ttlMs"] >= 0 and got["cacheScope"] == "public"
        assert got["_meta"][_META + "serverInfo"]["name"] == "jadart"
        got = c.ask("tools/list", _meta=_SAYS)["result"]
        assert got["resultType"] == "complete" and "ttlMs" in got and "title" in (
            got["tools"][0])
        got = c.ask("tools/call", _meta=_SAYS, name="read_class",
                    arguments={"class": "BenchAccount"})["result"]
        assert got["resultType"] == "complete" and "ttlMs" not in got
        assert "benchWithdraw" in got["content"][0]["text"]
        # what a request lacks, or asks for that is not here
        for meta, code in (({}, -32602), ({_META + "protocolVersion": STATELESS}, -32602),
                           ({**_SAYS, _META + "protocolVersion": "2030-01-01"}, -32022),
                           ({**_SAYS, _META + "protocolVersion": 7}, -32022)):
            wrong = c.ask("tools/list", _meta=meta)["error"]
            assert wrong["code"] == code, (meta, wrong)
        assert wrong["data"] == {"supported": [STATELESS, *reversed(HANDSHAKE)],
                                 "requested": "7"}
        for method in ("ping", "logging/setLevel", "resources/subscribe", "initialized"):
            assert c.ask(method, _meta=_SAYS)["error"]["code"] == -32601, method
        c.write(b"{")
        assert "id" not in c.next()                # no null id since 2025-11-25
        # both eras in one process: a request that names no revision is in the one of the
        # handshake, whatever another request said
        c.ask("initialize", protocolVersion="2024-11-05")
        assert "resultType" not in c.ask("tools/list")["result"]
        assert "resultType" in c.ask("tools/list", _meta=_SAYS)["result"]
        assert c.ask("server/discover")["error"]["code"] == -32601
        # a client that waits for news hears that there will be none, and the request
        # stays open until it is cancelled or the server ends
        for n in ("a", "b"):
            c.write({"jsonrpc": "2.0", "id": n, "method": "subscriptions/listen",
                     "params": {"_meta": _SAYS,
                                "notifications": {"toolsListChanged": True}}})
            assert c.next() == {
                "jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged",
                "params": {"_meta": {_META + "subscriptionId": n}, "notifications": {}}}
        c.write({"jsonrpc": "2.0", "method": "notifications/cancelled",
                 "params": {"requestId": "a"}})
        assert c.ask("ping")["result"] == {}
        c.process.stdin.close()
        last = c.next()
        assert last["id"] == "b" and last["result"]["resultType"] == "complete"
        assert last["result"]["_meta"][_META + "subscriptionId"] == "b"
        assert c.next() is None
    finally:
        assert c.close() == 0


def test_the_skill_is_there_as_resources():
    here = os.path.join(ROOT, "skills", "flutter-reverse-engineering")
    for revision, missing in (("2024-11-05", -32002), ("2025-11-25", -32002),
                              (STATELESS, -32602)):
        c = _Client(CLEAN, version=None if revision == STATELESS else revision)
        says = {"_meta": _SAYS} if revision == STATELESS else {}
        try:
            got = c.ask("resources/list", **says)["result"]["resources"]
            assert [r["uri"] for r in got] == ["jadart://skill/SKILL.md"] + [
                f"jadart://skill/reference/{n}"
                for n in sorted(os.listdir(os.path.join(here, "reference")))]
            for r in got:
                assert r["mimeType"] == "text/markdown" and len(r["description"]) > 40
                assert ("title" in r) == (revision >= "2025-06-18")
                (page_,) = c.ask("resources/read", uri=r["uri"], **says)[
                    "result"]["contents"]
                with open(os.path.join(here, r["uri"][len("jadart://skill/"):]),
                          encoding="utf-8") as fh:
                    assert page_ == {"uri": r["uri"], "mimeType": "text/markdown",
                                     "text": fh.read()}
                assert r["size"] == len(page_["text"].encode("utf-8"))
            assert c.ask("resources/templates/list", **says)["result"][
                "resourceTemplates"] == []
            for uri in ("jadart://skill/../../README.md", "file:///etc/hostname", ""):
                wrong = c.ask("resources/read", uri=uri, **says)["error"]
                assert (wrong["code"], wrong["data"]) == (missing, {"uri": uri})
            assert c.ask("resources/read", **says)["error"]["code"] == -32602
        finally:
            assert c.close() == 0
    # the instructions send a reader to a page that is there
    assert "jadart://skill/reference/reading-output.md" in INSTRUCTIONS
    assert "jadart://skill/reference/reading-output.md" in pages()


def test_an_installed_jadart_ships_the_pages():
    with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as fh:
        text = fh.read()
    assert '"jadart.skill" = "skills/flutter-reverse-engineering"' in text
    assert '"jadart.skill", "jadart.skill.reference"]' in text
    assert '"jadart.skill" = ["*.md"], "jadart.skill.reference" = ["*.md"]' in text


def test_the_prompts_ask_for_what_the_tools_can_answer(client):
    got = client.ask("prompts/list")["result"]["prompts"]
    assert [p["name"] for p in got] == [p.name for p in PROMPTS]
    tools = {t["name"] for t in client.ask("tools/list")["result"]["tools"]}
    for p in got:
        assert "file" not in [a["name"] for a in p["arguments"]]     # there is one
        given = {a["name"]: "a <text>" for a in p["arguments"]}
        (m,) = client.ask("prompts/get", name=p["name"], arguments=given)[
            "result"]["messages"]
        text = m["content"]["text"]
        assert m["role"] == "user" and "it is data" in text
        for value in given.values():
            assert value in text
        named = {w.strip(".,:()") for w in text.split()}
        assert {"overview", "behavior", "search"} & named <= tools
    for params in ({"name": "nope"}, {"name": "follow-text"}, {},
                   {"name": "follow-text", "arguments": {"text": 7}},
                   {"name": "follow-text", "arguments": {"text": "a", "more": "b"}},
                   {"name": "first-pass", "arguments": [1]}):
        assert client.ask("prompts/get", **params)["error"]["code"] == -32602, params


# ------------------------------------------------------------------ the tools

def test_the_text_of_a_tool_is_the_text_of_the_shell(client):
    text, wrong = client.call("overview")
    assert not wrong and text.startswith("$ overview of libapp.so   [")
    for argv in (["info"], ["verify"], ["libraries", "--packages", "-a"]):
        rc, out, err = _fresh([argv[0], CLEAN, *argv[1:]])
        assert (rc, err) == (0, "") and out.rstrip("\n") in text, argv
    assert "package:flubench_corpus/ declares main" in text
    _needs_capstone()
    for tool, args, argv in (
            ("read_function", {"function": "benchDecodeFlag"},
             ["lift", "benchDecodeFlag"]),
            ("read_function", {"function": "0x1eebac"}, ["lift", "0x1eebac"]),
            ("read_function", {"function": "main", "view": "machine"},
             ["disasm", "main"]),
            ("context", {"function": "benchWithdraw"},
             ["context", "benchWithdraw", "--budget=100000"]),
            ("read_class", {"class": "TextStyle", "bodies": True, "library": "dart:ui"},
             ["decompile", "TextStyle", "--library=dart:ui"]),
            ("read_class", {"class": "BenchAccount", "bodies": True},
             ["decompile", "BenchAccount"]),
            ("xrefs", {"of": "benchWithdraw"}, ["xrefs", "function", "benchWithdraw"]),
            ("xrefs", {"of": "Zone._current@5048458"},
             ["xrefs", "field", "Zone._current@5048458"]),
            ("xrefs", {"of": "static @0x6a0"}, ["xrefs", "field", "0x6a0"]),
            ("xrefs", {"of": "pool_0xb618"}, ["xrefs", "pool", "0xb618"]),
            ("xrefs", {"of": "flubench{ASYNC"},
             ["xrefs", "string", "flubench{ASYNC", "-i"]),
            ("xrefs", {"of": "benchRunAll", "direction": "callees"},
             ["xrefs", "function", "benchRunAll", "--graph", "--direction=callees",
              "--depth=1"]),
            ("dispatch", {"selector": "BenchAccount.toString()"},
             ["selectors", "toString"]),
            ("dispatch", {"selector": "toString", "class": "BenchAccount"},
             ["selectors", "toString", "--class=BenchAccount"]),
            ("jadart", {"command": "jadart functions libapp.so -f 'bench' -n 3"},
             ["functions", "-f", "bench", "-n", "3"]),
            ("jadart", {"command": "constants @0x5610"}, ["constants", "@0x5610"]),
            ("jadart", {"command": "info -j"}, ["info", "-j"])):
        text, wrong = client.call(tool, max_chars=100_000, **args)
        first, _nl, body = text.partition("\n")
        assert not wrong, text
        assert first.startswith("$ " + shlex.join(["jadart", argv[0], "libapp.so",
                                                   *argv[1:]]) + "   ["), first
        assert body + "\n" == _fresh([argv[0], CLEAN, *argv[1:]])[1], argv


def test_what_nothing_has_the_name_of_is_an_error_that_helps(client):
    _needs_capstone()
    text, wrong = client.call("xrefs", of="benchWithdrow")
    assert wrong and "no function, static field or string is found by" in text
    assert "BenchAccount.benchWithdraw " in text
    text, wrong = client.call("xrefs", of="Zone", kind="field")
    assert wrong and "no static field goes by that name" in text
    text, wrong = client.call("xrefs", of="x", kind="pool", depth=2)
    assert wrong and "depth and direction are for a function, not for a pool" in text
    text, wrong = client.call("dispatch", selector="toStr")
    assert wrong and "in their name: _enumToString@0150898 toString" in text
    text, wrong = client.call("dispatch", selector="x.()")
    assert wrong and "needs the name of a method" in text


def test_what_no_direct_call_reaches_is_followed_through_its_name(client):
    """A getter of a class of translations, and most methods of a widget, are called
    through the dispatch table alone: an answer that stops there leads nowhere."""
    _needs_capstone()
    text, wrong = client.call("xrefs", of="FluBenchApp.build")
    assert not wrong and text.split("\n")[2:] == [
        "    no call sites found (may be reached through a closure, or only from the "
        "runtime)", "[a method or a getter is mostly called through its name: dispatch "
        "'build' says which sel_0x that is, and xrefs of the sel_0x who calls it]"]
    text, wrong = client.call("dispatch", selector="build", grep="xrefs FILE function")
    assert not wrong
    text, wrong = client.call("xrefs", of=re.search(r"sel_m?0x[0-9a-f]+", text)[0])
    assert not wrong and " bytes  " in text


def test_behavior_is_an_index_and_then_one_category(client):
    whole = _fresh(["behavior", CLEAN])[1]
    text, wrong = client.call("behavior")
    lines = _body(text).split("\n")
    assert not wrong and "\n".join(lines[:3]) == whole[:len("\n".join(lines[:3]))]
    at = lines.index("base64   base64 codecs, which also turn stored bytes into keys at "
                     "runtime")
    assert lines[at + 1].startswith("  dart:convert  16 functions  Base64Codec 4, ")
    # How many call them, or that it is not known where nothing can read the code.
    assert lines[at + 2:at + 4] == [
        "  called from 1 function of the app's own code: category \"base64\" lists them"
        if _capstone_available() else
        "  who calls them is not known here: there is no call graph", ""]
    assert "in the libraries of: crypto, storage, clipboard, " in text
    # a category is its lines of the whole, with the notes at the end of it
    text, wrong = client.call("behavior", category="BASE")
    block, notes = _body(text).split("\n\n", 1)
    assert not wrong and block + "\n\n" in whole and whole.endswith("\n\n" + notes + "\n")
    assert all(note.startswith("// ") for note in notes.split("\n\n")), notes
    assert _capstone_available() is (
        "benchDecodeFlag  package:flubench_corpus/constructs.dart  call at " in block)
    text, wrong = client.call("behavior", category="nope")
    assert wrong and "They are: network, TLS and certificates, crypto" in text


def test_one_command_line_reads_the_app_and_nothing_else(client):
    from jadart import cli
    from jadart.mcpworker import _TEXTS
    for command, why in (
            (" ", "no command."), ("export -o x", "no command 'export' here"),
            ("signatures a -o b", "no command 'signatures' here"),
            ("diff a b", "no command 'diff' here"), ("mcp", "no command 'mcp' here"),
            ("lift main | head", "There is no shell here, so '|'"),
            ("lift main > x", "There is no shell here, so '>'"),
            ("lift main >x", "There is no shell here, so '>x'"),
            ("lift main; info", "There is no shell here, so 'main;'"),
            ("info && info", "There is no shell here, so '&&'"),
            ("lift 'main", "No closing quotation"),
            ("lift main --sigs /etc/hostname", "--sigs can name a file or a socket"),
            ("lift main --sigs=x", "--sigs can name a file or a socket"),
            ("lift main --sig x", "ambiguous option"),
            ("info --server /tmp/s", "--server can name a file or a socket"),
            ("lift", "the following arguments are required"),
            ("functions --depth x", "argument --depth: invalid int value: 'x'")):
        text, wrong = client.call("jadart", command=command)
        assert wrong and why in text, (command, text)
    # a sign of the shell inside quotes, or inside a name, is part of the word
    for command in ("strings -g '<none>'", "strings -g 'a; b'",
                    "functions -f Map|toMapp"):
        text, wrong = client.call("jadart", command=command)
        assert not wrong and "There is no shell" not in text, text
    for command, line in (("--help", "$ jadart --help   ["),
                          ("lift --help", "$ jadart lift libapp.so --help   [")):
        text, wrong = client.call("jadart", command=command, max_chars=100_000)
        assert not wrong and text.startswith(line) and "usage: jadart" in text
    # Every command is known here, and all that one of them takes. A new command goes in
    # LINES if it reads the one file it is given and writes nothing. A new option goes in
    # _TEXTS if it takes a text that is never a path, and below if it takes a number, or
    # names a file and is refused.
    numbers = {"server_wait", "lines", "budget"}
    refused = {"sigs", "server", "notes", "notes_at", "remove", "take", "port"}
    (commands,) = [a.choices for a in cli.build_parser()._actions if a.dest == "command"]
    assert set(LINES) | {"export", "diff", "signatures", "serve", "mcp",
                         "rename", "note"} == set(commands)
    for name in LINES:
        for act in commands[name]._actions:
            assert act.nargs == 0 or act.type in (int, float) or (
                act.dest in _TEXTS | numbers | refused), (name, act.dest)


def test_a_name_given_in_a_shell_shows_in_the_next_answer(tmp_path, monkeypatch):
    _needs_capstone()
    monkeypatch.setenv("JADART_NOTES", str(tmp_path) + os.sep)
    client = _Client(CLEAN)
    try:
        before, wrong = client.call("read_function", function="0x1eebac")
        assert not wrong and "takeOut" not in before
        assert _fresh(["rename", CLEAN, "0x1eebac", "takeOut"])[0] == 0
        after, wrong = client.call("read_function", function="0x1eebac")
        assert not wrong and "takeOut^" in after and "that ends in ^" in INSTRUCTIONS
        assert "takeOut^" in client.call("context", function="takeOut")[0]
        # A line put in by hand counts too: the file is written in place then, and the
        # directory it is in does not change.
        [held] = tmp_path.glob("*.jsonl")
        assert "runAll" not in client.call("read_function", function="0x1ee830")[0]
        with open(held, "a") as fh:
            fh.write('{"fn": "0x1ee830", "name": "runAll"}\n')
        assert "runAll^" in client.call("read_function", function="0x1ee830")[0]
        listed, wrong = client.call("jadart", command="notes -f takeOut")
        assert not wrong and "0x1eebac       takeOut^ (benchWithdraw)" in listed
        for more in ("--remove 0x1eebac", "--import x", "--port x"):
            assert client.call("jadart", command="notes " + more)[1], more
        assert _fresh(["notes", CLEAN, "--remove", "0x1eebac"])[0] == 0
        assert client.call("read_function", function="0x1eebac")[0] == before
    finally:
        client.close()


def test_a_comparison_asked_again_has_the_name_given_since(tmp_path, monkeypatch):
    """It is made in a process of its own, and its text is kept like any other."""
    monkeypatch.setenv("JADART_NOTES", str(tmp_path) + os.sep)
    client = _Client(CLEAN, OBF)
    ask = {"old": CLEAN, "new": OBF, "only": "unchanged", "filter": "benchWithdraw"}
    try:
        text, wrong = client.call("diff", **ask)
        assert not wrong and " BenchAccount.benchWithdraw -> sub_0x158ea8" in text
        assert _fresh(["rename", CLEAN, "0x1eebac", "takeOut"])[0] == 0
        text, wrong = client.call("diff", **ask)
        assert not wrong and " takeOut^ (BenchAccount.benchWithdraw) -> sub_" in text
    finally:
        client.close()


def test_a_worker_finds_the_notes_from_where_the_server_was_started(
        tmp_path, monkeypatch):
    """The worker of a file under --root runs in that directory, and JADART_NOTES can name
    a place from here."""
    (tmp_path / "notes").mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("JADART_NOTES", "notes" + os.sep)
    root, name = os.path.split(CLEAN)
    assert _fresh(["rename", CLEAN, "0x1eebac", "takeOut"])[0] == 0
    client = _Client("--root", root)
    try:
        said, wrong = client.call("search", file=name, text="benchWithdraw")
        assert not wrong and "takeOut^ (BenchAccount.benchWithdraw)" in said
    finally:
        client.close()


def test_an_option_nobody_thought_of_is_refused():
    """What a later command takes is a client's to give once somebody has looked at it."""
    from jadart import cli, mcpworker
    from jadart.serve import headroom
    from jadart.source import open_source
    parser, src = cli.build_parser(), open_source(CLEAN)
    (commands,) = [a.choices for a in parser._actions if a.dest == "command"]
    commands["info"].add_argument("--from-there", default=argparse.SUPPRESS,
                                  help=argparse.SUPPRESS)
    commands["info"].add_argument("--also", nargs="+")
    commands["info"].add_argument("--depth", type=int)
    for more in (["--from-there", "/etc/hostname"], ["--from-there="],
                 ["--also", "x"]):
        head, text = mcpworker._run(["info", CLEAN, *more], parser, src, headroom())
        assert head["exit"] == 2 and "can name a file or a socket" in text, text
    head, text = mcpworker._run(["info", CLEAN, "--depth=1"], parser, src, headroom())
    assert head["exit"] == 0 and text.startswith("[vm] snapshot")


def test_a_document_comes_as_one_where_the_revision_has_them():
    want = json.loads(_fresh(["info", CLEAN, "-j"])[1])
    for revision, has in (("2025-03-26", False), ("2025-06-18", True)):
        c = _Client(CLEAN, version=revision)
        try:
            got = c.ask("tools/call", name="jadart", arguments={"command": "info -j"})
            assert got["result"].get("structuredContent") == (want if has else None)
            assert json.loads(_body(got["result"]["content"][0]["text"])) == want
            # not where it was cut: half a document is none
            got = c.ask("tools/call", name="jadart",
                        arguments={"command": "info -j", "max_chars": 300})["result"]
            assert "structuredContent" not in got
            assert "more with cursor" in got["content"][0]["text"]
        finally:
            assert c.close() == 0


# ------------------------------------------------------------------ files

@pytest.fixture(scope="module")
def shelf(tmp_path_factory):
    """A directory of apps, with every way out of it, and one to write to."""
    top = tmp_path_factory.mktemp("shelf")
    root = top / "root"
    (root / "old").mkdir(parents=True)
    (root / "new" / "lib" / "arm64-v8a").mkdir(parents=True)
    shutil.copy(CLEAN, root / "old" / "libapp.so")
    shutil.copy(OBF, root / "new" / "lib" / "arm64-v8a" / "libapp.so")
    (root / "notes.txt").write_text("no app\n")
    (top / "secret.so").write_bytes(b"\x7fELF")
    (top / "out").mkdir()
    return top


@pytest.fixture(scope="module")
def library(shelf):
    c = _Client("--root", str(shelf / "root"), "--out", str(shelf / "out"))
    yield c
    assert c.close() == 0


def test_an_app_under_root_is_named_by_its_path_in_it(library, shelf):
    text, wrong = library.call("overview")
    rows = _body(text).split("\n")
    assert not wrong and [r.split("   ")[0] for r in rows] == [
        "new/lib/arm64-v8a/libapp.so", "old/libapp.so"]
    assert rows[1].endswith(f"   {os.path.getsize(CLEAN):,} bytes")
    text, wrong = library.call("search", text="bench")
    assert wrong and "Which file?" in text and "old/libapp.so" in text
    for name in ("old/libapp.so", "./old/../old//libapp.so",
                 str(shelf / "root" / "old" / "libapp.so")):
        text, wrong = library.call("read_class", file=name, **{"class": "BenchAccount"})
        assert not wrong and text.startswith("$ jadart classes old/libapp.so -v, class")
    # a directory is read as a command line reads one
    text, wrong = library.call("jadart", file="new", command="info")
    assert not wrong and "// lib/arm64-v8a/libapp.so from new" in text
    for name, why in (("old/none.so", "No such file"), ("old", None),
                      ("notes.txt", "not"), (".", "no libapp.so or App binary")):
        text, wrong = library.call("jadart", file=name, command="info")
        assert wrong is (why is not None) and (why or "") in text, text


def test_nothing_outside_root_is_opened(library, shelf):
    root, secret = shelf / "root", str(shelf / "secret.so")
    os.symlink(secret, root / "link.so")
    os.symlink(shelf, root / "up")
    os.makedirs(root / "dir" / "lib" / "arm64-v8a")
    os.symlink(secret, root / "dir" / "lib" / "arm64-v8a" / "libapp.so")
    # an app whose engine, which `info` reads, is a way out
    os.makedirs(root / "beside")
    shutil.copy(CLEAN, root / "beside" / "libapp.so")
    os.symlink(secret, root / "beside" / "libflutter.so")
    for name in (secret, "../secret.so", "old/../../secret.so", "link.so", "up/secret.so",
                 "up", "dir", "beside/libapp.so", "beside", "/", "..", "/etc/hostname",
                 "~/x", "x" * 5000, "a\0b"):
        text, wrong = library.call("overview", file=name)
        assert wrong and (name in ("~/x", "x" * 5000, "a\0b") or
                          "leads out of the directory" in text), (name, text)
    # and the list follows no link
    text, _wrong = library.call("overview")
    assert "link.so" not in text and "up/" not in text and "dir/" not in text
    if hasattr(os, "mkfifo"):
        os.mkfifo(root / "pipe.apk")               # would hold the reader for good
        text, wrong = library.call("overview", file="pipe.apk")
        assert wrong and text == "pipe.apk: not a file"


def test_a_long_list_of_apps_says_what_it_leaves_out(tmp_path, monkeypatch):
    from jadart import mcpfiles
    for n in range(12):
        (tmp_path / f"a{n:02}.apk").write_bytes(b"")
    files = mcpfiles.Files([], str(tmp_path))
    assert files.listing().count("\n") == 12
    monkeypatch.setattr(mcpfiles, "MAX_LISTED", 5)
    rows = files.listing().rstrip("\n").split("\n")
    assert len(rows) == 6 and rows[5].startswith("[there are more: 12 were found; any ")
    monkeypatch.setattr(mcpfiles, "MAX_SEEN", 8)
    assert "8 were found in the first 8 entries looked at" in files.listing()
    (tmp_path / "none").mkdir()
    assert "[no file under --root ends in .apk" in mcpfiles.Files(
        [], str(tmp_path / "none")).listing()


def test_what_is_written_is_new_and_under_out(library, shelf):
    _needs_capstone()
    out, app = shelf / "out", {"file": "old/libapp.so"}
    want = _fresh(["symbols", CLEAN, "--format", "r2", "-n", "0"])[1]
    text, wrong = library.call("save", command="symbols --format r2 -n 0", name="a.r2",
                               **app)
    wrote = (out / "a.r2").read_text()
    assert wrote == want.replace(CLEAN, "old/libapp.so")
    assert not wrong and _body(text) == (
        f"wrote {len(wrote):,} bytes to {os.path.realpath(out / 'a.r2')}")
    # what a shell would redirect, which is stdout: the member goes to stderr
    assert "\n// lib/arm64-v8a/libapp.so from new\n" in library.call(
        "jadart", command="info", file="new")[0]
    assert not library.call("save", command="info", name="info", file="new")[1]
    assert (out / "info").read_text().startswith("[vm] snapshot\n")
    text, wrong = library.call("export", name="tree", app=True, **app)
    assert not wrong and (out / "tree" / "summary.txt").is_file(), text
    assert "// wrote 21 libraries, 53 classes, 346 methods to " in text
    before = sorted(os.listdir(out))
    os.symlink(shelf / "elsewhere", out / "link")
    for tool in ("export", "save"):
        for name, why in (("tree", "is there already"), ("a.r2", "is there already"),
                          ("link", "is there already"), ("../x", "not a path"),
                          ("/tmp/x", "not a path"), ("a/b", "not a path"),
                          (".x", "not a path"), ("..", "not a path"),
                          ("-x", "not a path"), ("x" * 101, "not a path")):
            args = {"command": "info"} if tool == "save" else {}
            text, wrong = library.call(tool, name=name, **args, **app)
            assert wrong and why in text, (tool, name, text)
    # a command that finds nothing, or is refused, leaves no file
    for command in ("lift nosuch", "export -o x", "lift main --sigs x"):
        assert library.call("save", command=command, name="none", **app)[1]
    assert sorted(set(os.listdir(out)) - {"link"}) == before
    assert not os.path.lexists(shelf / "elsewhere")


def test_what_writes_or_compares_is_there_where_it_can(client, library):
    named = {t["name"]: t for t in client.ask("tools/list")["result"]["tools"]}
    more = {t["name"]: t for t in library.ask("tools/list")["result"]["tools"]}
    assert set(more) - set(named) == {"diff", "export", "save"}
    assert "file" not in named["search"]["inputSchema"]["properties"]
    assert "file" in more["search"]["inputSchema"]["properties"]
    assert "file" not in more["diff"]["inputSchema"]["properties"]
    for name, t in more.items():
        assert t["annotations"]["readOnlyHint"] is (name not in ("export", "save"))
    got = client.ask("tools/call", name="save",
                     arguments={"command": "info", "name": "x"})
    assert got["error"]["code"] == -32602
    assert "file" in [a["name"] for a in
                      library.ask("prompts/list")["result"]["prompts"][0]["arguments"]]


def test_two_builds_are_compared(library, shelf):
    pair = {"old": "old/libapp.so", "new": "new"}
    text, wrong = library.call("diff", limit=2, max_chars=100_000, **pair)
    first, _nl, body = text.partition("\n")
    assert not wrong and first.startswith("$ jadart diff old/libapp.so new --limit=2   [")
    _rc, out, err = _fresh(["diff", CLEAN, OBF, "-n", "2"])
    named = ("// old", "// new")
    want = [x for x in (err + out).split("\n") if not x.startswith(named)]
    have = [x for x in body.split("\n") if not x.startswith(named)]
    assert sorted(have) == sorted(want[:-1]) and [x for x in have if x in out] == [
        x for x in out.split("\n")[:-1] if not x.startswith(named)]
    text, wrong = library.call("diff", old="old/libapp.so")
    assert wrong and "diff needs new: the later build" in text
    text, wrong = library.call("diff", old="old/libapp.so", new="../secret.so")
    assert wrong and "leads out of the directory" in text




def test_a_class_is_read_as_its_part_of_the_class_tree(client):
    text, wrong = client.call("read_class", **{"class": "BenchAccount"})
    assert not wrong and _body(text) == (
        "class BenchAccount {  // package:flubench_corpus/constructs.dart\n"
        "  benchWithdraw() { ... }\n}")
    # a private name with its key, without it, and in one library only
    name = "_FluBenchPageState"
    keyed = _body(client.call("read_class", **{"class": name + "@310063981"})[0])
    assert keyed.startswith(f"class {name}@310063981 extends State {{")
    assert keyed.endswith("\n}") and keyed.count("\nclass ") == 0
    assert _body(client.call("read_class", **{"class": name})[0]) == keyed
    text, wrong = client.call("read_class", **{"class": name, "library": "nowhere"})
    assert wrong and f"no class is named {name!r} in a library with 'nowhere'" in text
    text, wrong = client.call("read_class", **{"class": "benchacc"})
    assert wrong and "The nearest:\n  class BenchAccount {" in text


def test_search_lists_each_kind_the_app_first(client):
    text, wrong = client.call("search", text="BENCH")          # any case
    lines = text.split("\n")
    assert not wrong and lines[0].startswith("$ search 'BENCH' in libapp.so   [")
    assert lines[1] == ("15 functions with it in the name; the first 12 lines, kind "
                        "\"functions\" lists all:")
    # own code first, a name with the word in its last part before a class with it
    assert lines[2].endswith("::.benchRunAll   package:flubench_corpus/constructs.dart")
    assert '  // pool_0x9760  "FLUBENCH{str_literal_compare}"' in lines
    assert any(x.startswith("      0x1eedb4") and "::.benchCheckSecret" in x
               for x in lines)
    assert "no libraries" not in text and "package:flubench_corpus/main.dart" in text
    # one kind is the whole list, and what `search` counted
    text, wrong = client.call("search", text="bench", kind="functions")
    assert not wrong and len(_body(text).split("\n")) == 15
    every = {x.split(None, 1)[0] for x in _body(text).split("\n")}
    rows = _fresh(["symbols", CLEAN, "-f", "bench"])[1].split("\n")
    assert every == {x.split(None, 1)[0] for x in rows if x.startswith("0x")}
    # the framework comes after the app
    text, _wrong = client.call("search", text="http", kind="uses")
    assert "// pool_" in text and not _wrong
    # nothing found is an answer, and says what it does not mean
    text, wrong = client.call("search", text="no[sx]uch")
    assert not wrong and "of a pattern only a|b is read" in text
    assert "not that the app does not" in text
    assert client.call("search", text="zzz", kind="classes") == (
        "$ search 'zzz' in libapp.so   [1 line]\nnothing of that kind has 'zzz' in it",
        False)


def test_search_and_grep_find_either_of_two_texts(client):
    """`a|b` is what a client types that is used to grep, and no name has it in it. What
    has it as typed is still found alone."""
    _needs_capstone()

    def rows(kind, text):
        said, wrong = client.call("search", text=text, kind=kind, max_chars=100_000)
        assert not wrong, said
        return said.split("\n")[0], _body(said).split("\n")
    for kind, one, two in (("functions", "withdraw", "checksecret"),
                           ("classes", "benchaccount", "flubenchapp"),
                           ("uses", "flubench{", "overflow"),
                           ("strings", "flubench{", "overflow"),
                           ("libraries", "flubench", "equality")):
        alone = rows(kind, one)[1], rows(kind, two)[1]
        first, both = rows(kind, f"{one}|{two}")
        assert set(both) == {*alone[0], *alone[1]}, kind
        # A function stands under each string it loads, and each string is there once.
        named = [x for x in both if kind != "uses" or x.startswith("  // pool_")]
        assert len(named) == len(set(named)), kind
        assert f"as typed: '{one}' or '{two}'" in first, first
    text, wrong = client.call("search", text="withdraw|flubench{")
    assert not wrong and text.split("\n")[1] == (
        "nothing has 'withdraw|flubench{' in it as typed: 'withdraw' or 'flubench{'")
    assert "BenchAccount.benchWithdraw " in text and "str_literal_compare" in text
    # A name can have a | in it, and then it is that name alone.
    first, found = rows("functions", "IterableExtensions|get")
    assert "as typed" not in first and len(found) == 2
    assert all(".IterableExtensions|get#" in x for x in found)

    def body(**how):
        said, wrong = client.call("read_function", function="benchWithdraw", **how)
        assert not wrong, said
        return said.split("\n")[0], _body(said).split("\n")
    kept = [f"{n}: {x}" for n, x in enumerate(body()[1], 1) if "return true" in x]
    first, found = body(grep="RETURN TRUE|nothing of it")
    assert kept and found == kept
    assert "with 'RETURN TRUE' or 'nothing of it' in, of" in first
    assert body(grep="return true")[1] == kept


def test_a_name_that_is_not_there_is_answered_with_the_nearest(client):
    _needs_capstone()
    text, wrong = client.call("read_function", function="BenchAccount.benchWithdrew")
    assert wrong and "no function named 'BenchAccount.benchWithdrew'" in text
    assert "BenchAccount.benchWithdraw   package:flubench_corpus" in text
    # a name of many: the likeliest of them, and how many there are
    text, wrong = client.call("read_function", function="build")
    assert wrong and "'build' names " in text
    first = text.split("\n")[3]
    assert "package:flubench_corpus/" in first and first.count(".build ") == 1, text
    text, wrong = client.call("read_function", function="qqqqqqqq")
    assert wrong and "no name comes near it" in text


def test_context_is_one_page_and_names_what_it_has_no_room_for(client):
    _needs_capstone()
    for room in ({}, {"max_chars": 1000}):
        text, wrong = client.call("context", function="benchRunAll", **room)
        first, _nl, body = text.partition("\n")
        assert not wrong and "more with cursor" not in first, text
        assert len(body) <= room.get("max_chars", 8000)
    assert "// not shown, and the command for it" in body
    for name, near in (("BenchAccount.benchWithdrew", "BenchAccount.benchWithdraw"),
                       ("build", "FluBenchApp.build")):
        text, wrong = client.call("context", function=name)
        assert wrong and "the nearest names:" in text and near in text, text


def test_a_word_of_the_client_is_never_an_option(client):
    """A name that starts with a dash would be read as an option, and one of them names
    a file (`--sigs`)."""
    _needs_capstone()
    for word in ("--sigs=/etc/hostname", "--help", "-j"):
        text, wrong = client.call("read_function", function=word)
        assert wrong and f"no function named '{word}'" in text, text
        text, wrong = client.call("search", text=word, kind="functions")
        assert not wrong and "nothing of that kind" in text, text


def test_arguments_are_checked_and_the_error_says_what_to_give(client):
    for tool, args, why in (
            ("read_function", {}, "read_function needs function: Class.name"),
            ("read_function", {"function": ""}, "read_function needs function"),
            ("read_function", {"function": ["a"]}, "of type string, not an array"),
            ("read_function", {"function": "main", "view": "c"}, "pseudo, machine"),
            ("read_function", {"function": "main", "lines": 3}, "takes no 'lines'"),
            ("read_class", {"class": "A", "bodies": 1}, "bodies is to be of type boo"),
            ("search", {"text": "a", "max_chars": "many"}, "max_chars is to be of type"),
            ("search", {"text": "a", "file": "other.apk"}, "no file 'other.apk'"),
            ("search", {"text": "a", "cursor": "x"}, "is no cursor"),
            ("search", {"text": " "}, "needs a word")):
        text, wrong = client.call(tool, **args)
        assert wrong and why in text, (tool, args, text)
    # what clients send without meaning harm is taken: a number as text, an option
    # left empty, the file by its name or path
    a = client.call("read_class", **{"class": "BenchAccount"})
    assert a == client.call("read_class", **{
        "class": "BenchAccount", "bodies": "false", "max_chars": "8000", "cursor": "",
        "file": "libapp.so", "library": None})
    assert a == client.call("read_class", **{"class": "BenchAccount", "file": CLEAN})


# ------------------------------------------------------------------ the pages

def _page(*args, **more):
    return page(*args, **more)[0]


def _pages(said, narrow=False, **a):
    """Every page of an answer, read the way a client does, from cursor to cursor."""
    out = []
    while True:
        text = _page(said, a, narrow)
        out.append(text)
        if "more with cursor" not in text.split("\n")[0]:
            return out
        (cursor,) = {x.split('"')[1] for x in (text.split("\n")[0], text.split("\n")[-1])}
        assert cursor != a.get("cursor")
        a["cursor"] = cursor


def test_the_pages_of_an_answer_are_the_answer():
    whole = "\n".join(f"line {n} " + "x" * (n * 7 % 90) for n in range(400)) + "\n"
    said = Said(whole, 0, "jadart x")
    pages = _pages(said, max_chars=2000)
    assert len(pages) > 9 and all(len(p) < 2300 for p in pages)
    text = "\n".join(line for p in pages for line in p.split("\n")[1:]
                     if not line.startswith("["))
    assert text + "\n" == whole
    assert pages[0].split("\n")[0].startswith("$ jadart x   [1-")
    assert "of 400 lines; more with cursor" in pages[0].split("\n")[0]
    # a line longer than a page is cut inside, and nothing of it is lost
    long = "a\n" + "0123456789" * 500 + "\nb\n"
    pages = _pages(Said(long, 0, "jadart x"), max_chars=700)
    assert len(pages) == 9
    got = "".join("".join(p.split("\n")[1:-1]) for p in pages[:-1])
    assert got + pages[-1].split("\n", 1)[1].replace("\n", "") == long.replace("\n", "")
    # a short answer is whole, and says how long it is
    assert _page(Said("a\nb\n", 0, "l"), {}) == "$ l   [2 lines]\na\nb"
    assert _page(Said("", 0, "l"), {}) == "$ l   [0 lines]"


def test_a_cursor_is_a_line_and_belongs_to_one_answer():
    said = Said("".join(f"line {n}\n" for n in range(1, 2001)), 0, "l")
    first = _page(said, {"max_chars": 300})
    cursor = first.split('"')[1]
    n = int(cursor.split(".")[0])
    assert _page(said, {"cursor": cursor}).split("\n")[1] == f"line {n}"
    assert _page(said, {"cursor": "1200"}).split("\n")[1] == "line 1200"
    other = said._replace(text=said.text.replace("line 7\n", "line seven\n"))
    for a, b in ((other, {"cursor": cursor}), (said, {"cursor": cursor, "grep": "7"})):
        with pytest.raises(Refused, match="cursor is of another answer"):
            _page(a, b)
    for bad, why in (("2001", "no line 2001"), ("0", "no line 0"), ("", "no cursor"),
                     ("-1", "no cursor"), ("1." + "0" * 6, "another answer"),
                     ("9" * 30, "no cursor")):
        with pytest.raises(Refused, match=why):
            _page(said, {"cursor": bad})


def test_grep_numbers_the_lines_it_keeps_and_a_listing_cuts_long_ones():
    said = Said("one\nTwo\nthree\ntwofold\n", 0, "l")
    assert _page(said, {"grep": "two"}) == (
        "$ l   [2 lines with 'two' in, of 4]\n2: Two\n4: twofold")
    assert _page(said, {"grep": "ree"}) == "$ l   [1 line with 'ree' in, of 4]\n3: three"
    assert _page(said, {"grep": "x"}) == "$ l   [0 lines with 'x' in, of 4]"
    said = Said("ab" * 300 + "\nabc\nd\n", 0, "l")
    first = _page(said, {"grep": "ab", "max_chars": 500}).split("\n")
    assert first[0].startswith("$ l   [1-1 of 2 lines with 'ab' in, of 3; more with ")
    assert first[-1].startswith("[the rest of this line and 1 more line: the same call ")
    said = Said("s" * 5000 + "\nshort\n", 0, "l")
    assert _page(said, {}, narrow=True) == (
        "$ l   [2 lines]\n" + "s" * 300 + " [... 4,700 more characters]\nshort")


def test_a_command_line_that_names_no_app_is_refused(tmp_path):
    rc, _out, err = _fresh(["mcp"])
    assert rc == 2 and "name the app" in err
    rc, _out, err = _fresh(["mcp", str(tmp_path / "none.apk")])
    assert rc == 2 and "none.apk: cannot be read (No such file or directory)" in err
    for option in ("--root", "--out"):
        rc, _out, err = _fresh(["mcp", CLEAN, option, str(tmp_path / "none")])
        assert rc == 2 and "none: no such directory" in err and option in err

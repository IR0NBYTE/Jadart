# Scripting, JSON, the cache, and the server

A large app exports to a hundred-thousand-plus lines, and every command parses the binary
again. The levers that keep a scripted or repeated analysis fast and machine-readable are
`-j`, the on-disk cache, and `jadart serve`. The rule throughout: query for what you need;
never bring a whole export into context.

```
F=tests/fixtures/clean/lib/arm64-v8a/libapp.so
```

## JSON: `-j`

`-j` prints one JSON document on stdout for any command (one compact line through a pipe,
indented only on a terminal). A failure is JSON too, so a script never reads stderr:

```
$ jadart -j lift $F no_such_symbol
{"ok":false,"symbol":"no_such_symbol","count":0,"functions":[],"error":"no function of that name recovered"}
```

`lift -j` adds `calls` and `strings` beside `body`, taken from what the lifter resolved, so
you do not grep the body for them:

```
"calls":[{"name":"InitAsync","kind":"stub","va":1406556},
         {"name":"Future.delayed","kind":"direct","va":1840620},
         {"name":"List","kind":"alloc","va":2970980}],
"strings":[{"text":"\"FLUBENCH{async_marker}:\"","pool":"0x96f8"}]
```

`calls` is one entry per callee in order of first use, with `kind` (`direct`, `alloc`,
`stub`, `tail`, `virtual`, `runtime`, `indirect`), `va` where the callee is a range in this
binary, and `count` when it is called more than once. `strings[].pool` is the slot
`xrefs FILE pool` takes. Every `-j` record with a `pc_offset` also carries its `va`.

## Exit codes, for branching

| code | meaning |
|---|---|
| 0 | success |
| 1 | nothing in the binary matched (a miss), or an acceptance gate failed |
| 2 | the input will not parse, or the command line is wrong |
| 3 | a bug in jadart (never your file's fault) |
| 130 | interrupted |

A miss is `1`, not `2`: branch on that. Every exception the library raises derives from
`JadartError`, so a batch scan over a directory can `except jadart.JadartError` and move to
the next file instead of dying on the first bad one.

## The cache

A command's time is mostly tables that depend on the binary alone. The first command that
builds one leaves it on disk; later commands on the same binary read it back. Output, exit
code and stderr are byte-for-byte those of a command with no cache.

- **Where**: `~/.cache/jadart`, or `$XDG_CACHE_HOME/jadart`, or `jadart` under the directory
  `JADART_CACHE_DIR` names. One directory per binary and per build of jadart.
- **What**: the parsed snapshot and tables: names, strings and code of the app you
  analysed. Treat it as you treat the binary; it is private to you (mode 0700).
- **Off**: `--no-cache` on a command, or `JADART_CACHE=0` in the environment. The Python API
  never uses it. `JADART_CACHE_MB` bounds total size (default keeps it under ~1 GB,
  evicting the least-recently-used binary).
- **Never stale**: a table is keyed on a hash of the binary's bytes and of the program, so a
  changed binary or another jadart starts fresh. There is no cache on Windows.

The cache makes the second command fast; a server makes it instant.

## The server: `serve`

A server keeps one binary loaded in memory and answers commands sent to its socket.

```
mkdir -m 700 -p ~/.jadart
jadart serve $F --socket ~/.jadart/app.sock >/dev/null 2>&1 &
jadart --server ~/.jadart/app.sock lift $F benchWithdraw
jadart --server ~/.jadart/app.sock xrefs $F function benchWithdraw
```

The answer is identical to the same command without `--server`, so everything else in this
skill applies unchanged. First call that needs a table builds it; later calls take about
0.1 s.

- The socket must be in a directory only you can write (not `/tmp`); jadart refuses a shared
  one. `JADART_SERVER` does what `--server` does for every command.
- One server holds one binary and all its tables (hundreds of MB once every kind of command
  has run). For a second binary, a second socket.
- A call waits 10 s for the server, then answers the slow way with a line on stderr
  (`--server-wait SECONDS`; give the first `functions`/`xrefs function` a longer wait, as it
  builds the whole call graph). The server stops after 30 min idle (`--idle MINUTES`, 0 for
  never); `kill` it when done to free the memory.
- `export` and anything with `--sigs` never use the server.

Use the server when you expect more than a handful of commands on one binary; use the cache
(it is on by default) the rest of the time.

## When you do want the whole tree: `export`

```
$ jadart export $F -o out/ -q
$ cat out/summary.txt
methods     7892 in the files of their libraries
ranges      1345 more pieces of code, in sources/_ranges/
bodies      8194 printed; the other 1043 are marked `no code`
            1 of them cut at 4000 instructions and marked `TRUNCATED`
code        1830488 of 1833648 bytes in the instruction table printed (99.8%)
```

`export` writes one `.dart` file per library under `sources/` (code with no known library
goes to `sources/_ranges/`), plus `strings.txt`, `constants.txt`, `pool.txt`,
`selectors.txt` and `summary.txt`; from an APK/IPA it also decodes `assets/` and writes
`container.txt`. Read `summary.txt` first, which says how much was recovered, then open the
one library file you need rather than pulling the tree into context. `-a` writes only the
app's own libraries, `-t N` picks the tier, `--dart` respells so the files parse as Dart
([reading-output.md](reading-output.md)), `--replace` overwrites an earlier export. An obfuscated
build drops most function records, so most of its code lands in `sources/_ranges/`.

## Cost discipline

Prefer `lift <symbol>` over `decompile <Class>` over `export`. Always filter `strings -g`
and `classes -f`. Read `constants` lengths and offsets before pulling a table. On a 26 MB
app a single `lift`/`disasm`/`xrefs string` is 0.8-1.6 s cold, `functions` and
`xrefs function` a few seconds (they build the call graph); the cache and the server cut the
repeats to ~0.1 s. Your context is the scarcer budget: a big app's export is 100 MB, so
search first and read narrowly.

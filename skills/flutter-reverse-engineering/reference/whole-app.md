# Taking a whole app apart

The other files answer one question each. This one is for "tell me how this app works": a
binary with hundreds of the app's own functions, and an account of it at the end that
somebody can check. Reading everything does not get there. Working from a list, and
writing down what each claim rests on, does.

```
F=tests/fixtures/clean/lib/arm64-v8a/libapp.so
```

## Keep two lists from the first command

**The ledger**, one row for every claim:

| claim | rests on | kind |
|---|---|---|
| the token call waits 1 ms | `lift F benchFetchToken`: `const Duration{field_0x8: 0x3e8}` | derived: a `Duration` counts microseconds, and 0x3e8 is 1000 |
| the argument is compared with a literal | `lift F benchCheckSecret` | read |
| the page calls the token call | `xrefs F function benchFetchToken`: 1 direct call site | read |

*Read* means a line of output says it. *Derived* means it follows from lines you quote,
and you say how. The first row shows why: 1000 looks like a second, and is a thousandth of
one. There is no third kind. What you only suspect goes on the other list.

**The open list**: each gap you met, and what would close it. `a call through
dispatch(...) in 0x1ee3e4, receiver unknown: hook`. An unanswered question belongs in the
report. A guess does not, and a guess you wrote down as a claim is hard to find again.

Both lists can live on the code they are about, where the next command prints them:

```
$ jadart note $F benchFetchToken "waits 1 ms: const Duration{field_0x8: 0x3e8}, in us"
// 0x1ee7b8 has the note now
$ jadart note $F 0x1ee3e4 "OPEN: a call through dispatch(...), receiver unknown. Hook it."
// 0x1ee3e4 has the note now
$ jadart notes $F -f OPEN
function  0x1ee3e4       build
    //^ OPEN: a call through dispatch(...), receiver unknown. Hook it.
$ jadart lift $F benchFetchToken
// benchFetchToken(a0)  0x1ee7b8  (120 bytes)
//^ waits 1 ms: const Duration{field_0x8: 0x3e8}, in us
```

A function the binary has no name for gets one with `jadart rename` once a claim is
shown, and never before. So does a field, by the class of the method that prints it:

```
$ jadart rename $F BenchAccount.field_0x8 balance
// BenchAccount.field_0x8 is balance^ now
$ jadart note $F BenchAccount.field_0x8 "benchWithdraw takes a1 off it"
// BenchAccount.field_0x8 has the note now
$ jadart decompile $F BenchAccount
class BenchAccount {
  //^ field_0x8 is balance^: benchWithdraw takes a1 off it
...
      this.balance^ -= a1;
```

`jadart notes $F` is then the ledger.

## 1. Size the job

```
$ jadart libraries -a $F
// 21 libraries  (epoch objectheader-3.12, dart 3.12.2)
$ jadart functions $F -l package:flubench_corpus -s size --limit 3
// 17 match the filter
address           size  calls    in   vin  name
0x1ee3e4           488     13     0     1  build
0x1ee830           428     17     1     -  benchRunAll
0x1ee9f0           272      5     1     -  benchDecodeFlag
```

The library of `main` is the app. The rest of `libraries -a` is packages, and most of
their source is public: read a package's role from its name, and its body only where the
app's behaviour depends on it. The count under `match the filter` is your worklist.

Up to a few hundred functions, write the app's own code to disk and search it there:

```
jadart export $F -a -o out/ -q --index     # the app and its packages, no framework
```

`out/index.txt` has a line for each function, with its file, its callers, its behaviours
and its strings ([scripting.md](scripting.md)): it is the worklist, and what to grep
first. `out/sources/<package>/` mirrors the source tree. Grep it, open one file at a time,
and do not load it whole. `out/sources/_ranges/` holds code no library lists, closures
among it. Past that size, stay with `context` and the server
([scripting.md](scripting.md)).

## 2. Walk in from the edges

An app is reached from few places. Start at each of them and stop at the framework:

- **`main`**: `xrefs $F function main --graph --depth 2 -j` gives the calls around it as
  nodes and edges. What runs before `runApp` is the set-up: storage, crash reports, keys.
- **Screens**: `functions $F -f build -l package:<app>` lists every `build` method. A
  `build` is large, called by nobody directly and full of closures. The closures are the
  buttons: `new Closure(sub_0x1eee7c, t0)` is what a tap runs. `context` prints the body
  of each under the function that makes it.
- **The outside**: `behavior $F --budget 8000` names who in the app touches the network,
  files, crypto and channels. Each caller it prints is a place to start.
- **What a person sees**: any text on a screen, any error message. `strings -g`, then
  `xrefs string` ([investigation.md](investigation.md)).

## 3. Follow one path to its end

Take one user action and follow it down before you widen. `context` on each function of
the path gives its callers, closures and helpers beside it
([investigation.md](investigation.md)). On the test app, with the two commands it stands
for:

```
$ jadart xrefs $F function benchFetchToken
  1 direct call site
    0x1ee6e0       216 bytes  _FluBenchPageState@310063981._run@310063981
$ jadart lift $F 0x1ee6e0
  var t3 = benchRunAll(t2);
  t0.field_0x14 = t3;
  var t4 = benchFetchToken(t2);
  var t5 = await t4;
  t0.field_0x18 = t5;
  State#setState(this, new Closure(sub_0x1eee7c, t0));
```

What it says: the page's state object computes a report, awaits a token for the same
input, keeps both and rebuilds. `t0` is a `Context`, the variables a closure shares with
the function that made it. **Offsets join functions**: `field_0x14` of this `t0` is the
same variable as `field_0x14` of the context in `sub_0x1eee7c`. The same holds for the
fields of one class across its methods. So keep a table per class, `offset, written by,
read by`, and let the writes say what a field is. That is evidence. A field's position is
not.

What crosses a call is worth writing down too: `benchRunAll(t2)` tells you what `a0` is
inside it, which its own body cannot.

## 4. Recover what the app speaks

**Its API.** Paths and header names are strings, and the function that loads one builds
the request. List them, then lift each loader once:

```
jadart strings $F -g /api          # and the host, "Bearer", "Content-Type"
jadart functions $F --uses /api --depth 1
```

A body prints the map it builds as a list of keys and values stored in turn, and a call
whose arguments were not read says what its registers held: `// x2 holds "id"`.
A verb, a path, the keys and the function that reads the reply make one row of an API
table. A path the app joins from parts has one row per part, and says so.

**Its data.** `fromJson` and `toJson`, where the names survive, give a class as the server
sees it: the string key beside the field offset it lands in. That names a field from the
binary, which is the one honest way to name it.

**Its storage and channels.** Preference keys, table names and `MethodChannel` names are
strings as well. The native side of a channel is not in this file.

**Its arithmetic.** For a check, a checksum or a decoder, write the function again in a
few lines of any language, and run it on a value you know. A port that gives the right
answer is the strongest evidence there is, and one that does not has found your
misreading.

## 5. Cover the rest

Go down the worklist by size and mark each function *read*, *skimmed* or *left*, with the
reason for the last. A large function nobody calls directly is a callback, a `build` or
dead code: `functions -v` shows its library, `xrefs` who can reach it. Say in the report
how much of the list you read. "31 of 214 functions read, chosen from the login path" is
worth more than silence about the other 183.

If several workers share the job, split it by library, give each the ledger's columns, and
start one `jadart serve` for all. Notes on the code are shared as they are written: each
worker sees what the others have proved in the next command, and writes at the same time
as they do. Merge the ledgers, not the prose.

## 6. Check yourself before you report

Run the claims again. It takes a minute and finds what reading does not:

1. **Every quoted line is still printed** by the command beside it.
2. **Every name in the report is in the binary**, or marked as yours. `strings -g`,
   `classes -f` or `functions -f` finds it. A name ending in `~` came from a reference,
   and one ending in `^` from a reader. `--no-notes` prints the binary alone.
3. **No claim rests on a gap.** Search your notes for `(...)`, `?`, `_unknown`,
   `field_0x`, `sel_0x` and `sub_0x`: each is on the open list, or the claim holds without
   it.
4. **"Never" and "only" have been asked for.** A function without a direct caller can be
   reached by a virtual call, a closure or a tear-off. Say "no direct caller", and of the
   virtual calls what `xrefs` says: none, which ones, or not known.
5. **The other reading fails.** For each finding that matters, name what else the lines
   could mean and the line that rules it out. If none does, it is not derived yet.

The report then has four parts: what the app does, path by path; the tables (API, storage,
classes); the open list, with what would close each entry; and how much was read.

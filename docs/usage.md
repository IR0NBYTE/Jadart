# Using Jadart

Every command takes the app first: an APK, an IPA, an extracted `lib/` folder or a bare
`libapp.so` or iOS `App` binary. A split bundle (an XAPK, APKM or APKS file, which holds
the app as several APKs) is read too: the library comes out of the APK that holds it,
and `export` takes the assets from the base APK. Nothing is unpacked to disk.

`jadart <command> --help` lists the options of one command. The examples use the test
app in `tests/fixtures/`, written `libapp.so` for short. [output.md](output.md) explains
the text the commands print.

## Which build is this: `info`

`info` prints the Dart release the snapshot states, the target and the object counts.
Given an APK, an IPA or a folder that also holds the engine (`libflutter.so`, or
`Flutter.framework/Flutter` on iOS), it prints the Flutter release too:

```
[flutter]
  release         3.44.4  (Dart 3.12.2)
  engine          a10d8ac38de835021c8d2f920dbf50a920ccc030
```

The engine holds the commit it was built from, and each Flutter tag pins one commit.
Jadart ships the commits of the stable releases from 2.2.0 on, the first with Dart
2.13. Several Flutter releases share one Dart release, so this line says more than the
version hash does: it names the framework source the app was compiled with.

On a build the obfuscator ran on, `info` then prints under `[names]` what to run next:
the Flutter release to build a reference with, and the `signatures` and `--sigs`
commands that use it ([below](#obfuscated-builds-signatures-and---sigs)). `info -j`
has `obfuscated` and the same lines under `next`.
For Dart 2.13 to 2.17, and for Dart 2.18 on x86_64 and arm, the lines name `symbols`
and not `export`: tier 3 is not built for those, and `export` writes tier 3.

`release unknown:` and a reason is printed where there is no engine beside the snapshot,
where its commit is not in the table (a newer release, a beta, an engine built
elsewhere), and where the engine belongs to another Dart release than the snapshot. Two
tags that pin the same engine are both named. The release is what the file states, as
the version hash is: nothing else in the bytes confirms it. `info -j` has the same under
`flutter`.

## Export the whole app

```
jadart export app.apk -o out/
```

```
out/
  sources/        decompiled Dart, one file per library
    _ranges/      code that belongs to no known library, by address
  assets/         the Flutter asset bundle, decoded
  assets.txt      what each asset is, with the ones to open first marked
  container.txt   what else the APK or IPA holds, and which tool reads it
  constants.txt   the constant lists, with their elements
  strings.txt     identifiers and string literals
  pool.txt        object pool entries that resolve to a name
  selectors.txt   virtual call offsets and their names
  index.txt       one line for each function, with --index
  reader_notes.txt  the names and comments you gave, if any (see below)
  summary.txt     what was recovered and what was not
```

- `-a`, `--app` leaves out the framework and writes the app's own libraries.
- `-t N` chooses the tier; 3 is the default.
- `--jobs N` sets the most processes to start. The default is one per CPU up to 64, and
  no more than fit in a quarter of the memory. In a container it is the CPU time and the
  memory the container is given that count. Fewer are started where there is little
  code: one for each 16 KB of it. The files are the same whatever the number.
- `--index` adds [index.txt](#one-line-for-each-function---index). The other files are
  the same with it and without it.
- A folder that already holds an export is refused. `--replace` removes the earlier
  export first, and only the names listed above.
- An export that was stopped, by Ctrl-C or a full disk, leaves a `summary.txt` that says
  `unfinished`. Run it again with `--replace`.

Every piece of code in the binary is printed once. Code with no function, or with no
known library, goes to `sources/_ranges/`, 300 bodies to a file named after its first
address. An obfuscated build drops the record of most functions, so most of its code is
there. `summary.txt` says how much was printed:

```
methods     1602 in the files of their libraries
ranges      7950 more pieces of code, in sources/_ranges/
bodies      8188 printed; the other 1364 are marked `no code`
code        1832736 of 1832736 bytes in the instruction table printed (100.0%)
```

Jadart writes only what it makes more readable. The Android resources, the manifest, the
Java code and the Flutter engine are listed in `container.txt` with the tool that reads
each. Two Flutter formats are decoded, because a copy would leave them unreadable:
`NOTICES.Z` (gzip; the licences of every package the app links, with the package names
in `assets/dependencies.txt`) and `AssetManifest.bin` (the index of the declared
assets).

### One line for each function: `--index`

A tree of 100 MB is searched, not read. A search in it answers with lines of bodies, and
it takes more searches to see which function each is in and who calls that. With
`--index` an export also writes `index.txt`, where each function is one line that says
so:

```
$ jadart export libapp.so -o out/ --index
$ grep benchDecodeFlag out/index.txt
0x1ee9f0	sources/flubench_corpus/constructs.dart:27	27	benchDecodeFlag	272	1	0	5	encoding	"int"
```

The columns are between tabs: the address, the file and the line where the function
starts, how many lines it has there, its name, its bytes, how many functions call it
directly, how many may call it through the dispatch table, how many it calls, what
`behavior` lists it under, and its strings. `-` stands for none, `?` for a number that is
not known, and `no code` for a function without a body. In the dispatch table column `2+`
is for two and maybe more, as in the `vin` of [`functions`](#functions). A line has at
most 240 characters of strings, and `+3` says that three more are in the body. A name of
your own ([see below](#names-and-comments-of-your-own-rename-note-notes)) stands before
the one the binary has: `drain^ (BenchAccount.benchWithdraw)`.

```
awk -F'\t' '$9 ~ /network/' out/index.txt    # the functions `behavior` has under network
grep '"https:' out/index.txt                 # the functions with such a string
sed -n 27,53p out/sources/flubench_corpus/constructs.dart    # one of them, whole
```

### Text that parses as Dart

Tier 3 prints some things that are not Dart: `f(...)`, `name@123`, `a u< b`, `goto L;`.
`export --dart` and `lift --dart` print the same text with those respelled, so that an
editor or a script built on a Dart parser can read it.

| default | `--dart` | what it is |
|---|---|---|
| `f(...)` | `f(unknownArgs)` | an argument list that was not recovered |
| `?` | `unknown` | a value that was not recovered |
| `_list@4220832` | `_list$4220832` | a private name with its library key |
| `get:iterator(x)` | `get$_iterator(x)` | an accessor |
| `==(a, b)` | `$eq$(a, b)` | a function named after an operator |
| `<anonymous closure>` | `$anonymous_closure$` | a closure |
| `a u< b` | `ult(a, b)` | an unsigned compare; also `ule`, `ugt`, `uge` |
| `goto L_0x248;` | `goto(#L_0x248);` | a jump |
| `break L_0x248;` | `break L_0x248;` | a jump Dart has a statement for, kept as it is |
| `L_0x248:` | `L_0x248:;` | a label |
| `csel x2, x16, x2, ls` | `asm("csel x2, x16, x2, ls");` | an instruction not modelled |
| `const C{f: v}` | `const C(f: v)` | a constant object |
| `const C{...}` | `const C(more)` | a constant object cut for length |
| `C.(a)` | `C.new(a)` | the unnamed constructor |
| `&f` | `$and$f` | the function of a const closure |
| `f~(a)` | `f$sig$(a)` | a name inferred with `--sigs` |
| `f^(a)` | `f$given$(a)` | a name a reader gave with `rename` |
| `x;` in a class | `var x;` | a field |
| `f();  // no code` | `external f();  // no code` | a function with no body |

The claim is that the text parses: every body of both test fixtures goes through
`dart format`. It is not a program, and `dart analyze` reports errors, because a class
lists only what the binary keeps and no file imports another. Every unknown is still a
word to count: `grep -c unknownArgs`, `unknown`, `asm(`.
`jadart.dartspell.unspell(lines)` gives back the default text.

## Classes, libraries, strings, constants

```
$ jadart classes libapp.so -f BenchAccount
// jadart Tier 0 skeleton  (epoch objectheader-3.12, dart 3.12.2)
// 2231 named classes, 7853 members, 9013 strings recovered

class BenchAccount {
  benchWithdraw() { ... }
}
```

- `classes -f STR` filters by name and `-l URL` by library, and `-v` prints the library
  of each class. `-l` takes any part of the url, such as a source file's name. A field
  whose name survived is listed with its offset, `distance;   // @0x58 unboxed`, and a
  static with its word of the static field table, `_current@5048458;   // static @0x6a0`.
- `libraries` lists the libraries the app was built from. `--app` leaves the framework
  out, which is the quickest way to see what the app itself contains. `--packages`
  prints one line for each package, the app's own first: it is the one that declares
  `main`.
- `strings -g PATTERN` lists the identifiers and literals that contain PATTERN. `-p`
  prints them bare. Without `-g` it prints an overview of the pool. A pattern no string
  contains is exit code 1.
- `constants` prints the constant lists in the object pool with their elements, and
  `constants @0xOFF` one of them.
- `selectors` prints the virtual call offsets that have a name, and `selectors FILE
  SELECTOR` what a call through one can land on ([below](#what-a-virtual-call-can-reach)).

### How a search reads its text

As text first: `[]`, `get:` and `?` find what has them in it. Where nothing has the text
in it as typed, it is read as a regular expression, and the answer says so:

```
$ jadart strings libapp.so -g 'Deposit|Withdraw'
epoch objectheader-3.12 (dart 3.12.2); 356 clusters, 54145 objects; 9013 interned strings recovered

grep 'Deposit|Withdraw': 1 hits, read as a regular expression: no string has it in it as typed
  benchWithdraw
```

`strings -g`, `classes -f`, `libraries -g`, `functions -f` and `--uses`, `symbols -f` and
`xrefs string` all read it so. With `-j` the document has `"read_as": "regular
expression"` then, and not otherwise. `functions` and `symbols` do not tell upper from
lower case. The others do unless `-i` is given, and a search that finds nothing says how
much there is in another case.

## Functions

```
$ jadart functions libapp.so -f bench -n 3
// 8194 code ranges  snapshot 6849  roots 85  anonymous 1260
// address = 0x136a80 (_kDartIsolateSnapshotInstructions) + pc_offset
// 9 match the filter
address           size  calls    in   vin  name
0x1ee7b8           120      6     1     -  benchFetchToken
0x1ee830           428     17     1     -  benchRunAll
0x1ee9dc            20      0     1     -  benchMakePair
```

The table covers every code range, named or not. `in` is the number of direct callers.
`vin` is the number of functions with a virtual call that may land on this one: `-` is
none, `2+` two and maybe more, and `?` that the binary does not say. A line above the
table explains the last two where they are in it, and
[`xrefs`](#cross-references-and-the-call-graph) of the function says what is behind them.
`-s` sorts, `-l` groups by library, `-v` adds the library, `--named` and `--anonymous`
filter, and `--virtual` keeps what a virtual call may land on. After a `--sigs` pass,
`--anonymous` is what no reference could name: the code written for this app.

With `-j` `virtual_callers` is null for the `?`. `virtual_callers_shared` counts the
functions whose call may be of a selector with another name, and
`virtual_callers_complete` is false where there may be more.

### Finding a function by what it does

An obfuscated build drops the names of functions and keeps the strings: the app's own,
and the error messages and channel names of Dart and Flutter, which say what the library
code around them is. `--uses TEXT` keeps the functions that load a string or a constant
with TEXT in it, or call a function so named. `--uses` given twice asks for both, and
`--depth N` counts what the functions it calls use, up to N direct calls away. Which
function decodes base64 into text?

```
$ jadart functions obfuscated.so --uses "multiple of four" --uses utf-8 --depth 3
// 8188 code ranges  snapshot 236  shared 2  roots 85  anonymous 7865
// address = 0xb6a80 (_kDartIsolateSnapshotInstructions) + pc_offset
// 1 match the filter
// what a call through the dispatch table or a register may reach is not followed, so others may use it
address           size  calls    in   vin  name
0x158cec           272      5     1     -  sub_0x158cec
    through sub_0x158dfc, sub_0x1cbebc, sub_0x1cbf9c: loads "Invalid length, must be multiple of four"  pool_0x6b10
    through sub_0xbd734, sub_0x1cd248, sub_0x1cd2d4: loads "Invalid UTF-8 byte"  pool_0x700  and 1 more
```

The nearest use comes first, and the line under a function is the way to it. TEXT is
found in any case, and as `strings -g` prints it. With `--sigs` the names of a signature
file count too. What a virtual call may reach is not followed: it would give a function
the uses of every override. So a function that is listed has the instructions, and one
that is not may still do it. No match is exit code 1, with how many functions use each
TEXT. With `-j` each function has `uses`, one list per TEXT.

## One function

```
jadart lift libapp.so benchWithdraw        # tier 3 pseudo-Dart
jadart decompile libapp.so BenchAccount    # a class with its method bodies; -t 1, -t 2
jadart disasm libapp.so benchWithdraw      # annotated machine code
```

A function is given by name, by `Class.method`, or by an address Jadart printed. A
private name may leave out the key after its `@`: `_HomeState.build` finds
`_HomeState@1234.build`. A name that more than 8 functions carry, `build` for one, is
answered with the list of them and their addresses, and exit code 1; `--all` prints every
one. `xrefs`, `hook` and `decompile` take the same spellings. An address pasted without
its `0x` (`1eebac`) is a name first; where no function has that name, `lift`, `disasm`
and `hook` read it as the address and say so on stderr. A body that several
functions share ([output.md](output.md#names)) is found by the name of any of them.
`disasm --graph` prints the blocks of one function and the edges between them, and
`--dot` the same as Graphviz.

Two libraries can each declare a class of one name: `dart:ui` and Flutter's painting
library both have a `TextStyle`. `decompile TextStyle` then prints neither, lists them
with their libraries and ends with exit code 1. `-l URL` picks one by a part of its
library url, as `classes -l` filters: `decompile libapp.so TextStyle -l dart:ui`. With
`-j` the answer has the list under `matches` and the urls under `libraries`.

`decompile` takes a source file too, by its url or by the end of its path: `decompile
libapp.so constructs.dart` prints the classes and the top-level functions that `export`
writes to `sources/flubench_corpus/constructs.dart`. Where several files end so, it lists
their urls and ends with exit code 1.

`lift -j` adds two lists to each function, taken from what the lifter resolved and not
from the text:

- `calls`: one entry per callee, with `kind` (`direct`, `alloc`, `stub`, `tail`,
  `virtual`, `runtime` or `indirect`), a `count` when it is more than one, and the `va`
  of a callee that is code in this binary.
- `strings`: one entry per string literal the body prints, with the pool offset that
  `xrefs FILE pool` takes.

### What is around it: `context`

To explain a function takes more than its body: the closures it makes, the lines that
call it, the helpers it calls, the lines that fill its fields. `context` gives them in
one answer, where `lift` and `xrefs` take a command for each:

```
$ jadart context libapp.so benchWithdraw
// benchWithdraw(a1)  0x1eebac  (36 bytes)
//   BenchAccount.benchWithdraw  package:flubench_corpus/constructs.dart
  if (a1 > this.field_0x8) {
    return false;
  } else {
    this.field_0x8 -= a1;
    return true;
  }

// called by
  0x1ee830  benchRunAll  (428 bytes, 29 lines)
      10: var t4 = a0.field_0x8;
      18: var t9 = new BenchAccount();
      20: var t10 = BenchAccount#benchWithdraw(t9, (t4.toSigned(32) >> 1) ~/ 2);

// lines that set the fields of `this` it uses
  0x1ee830  benchRunAll  (428 bytes, 29 lines)
      10: var t4 = a0.field_0x8;
      18: var t9 = new BenchAccount();
      19: t9.field_0x8 = t4.toSigned(32) >> 1;
```

The number before a line is the one `lift` gives it, so
`jadart lift libapp.so 0x1ee830 --lines 15:25` prints what is around line 20. The parts,
where there is something to say:

- **The body**, as `lift` prints it, under its class, its library and what `behavior`
  lists it under.
- **made in**: for a closure, the function that makes it, with the line.
- **called by**: each direct caller with the first line that calls, and for the nearest
  three the lines that fill the arguments. `5 calls` beside a caller says that there are
  more, `takes it as a value` that it hands the function on and does not call it, and
  `not read` that there was no room to look for the line. Where nothing calls it by name,
  as with the `build` of a widget, it is the functions that make an object of its class
  instead.
- **closures it makes**: each with the line that makes it, and its body.
- **calls in its own package**, and of functions with no name: a line for each, with its
  size, its arguments, what it returns, its strings and behaviours, and the whole body of
  a short one. The body names the others.
- **lines that set the fields of `this` it uses**, in any function, three for a field.
- **calls through the dispatch table**: what a selector with no name may reach, and one
  that may reach up to four functions of its own package.
- **loads, whole**: a string or a list that the body shows cut, and what it shows as
  `pool_0x1234`.
- **virtual calls that may land here**: the selector, and the functions that call it, as
  [`xrefs`](#cross-references-and-the-call-graph) has them. Selectors can share an offset
  of the table. A call through a shared one may be of another function, and the line says
  how many names share it. Where there may be more, a line at the top says so.

An answer has at most 8,000 characters. `--budget N` sets another bound, and `--budget 0`
none. What tells most comes first, and no line is cut. What does not fit is counted at
the end, with the command that prints it. `context libapp.so benchRunAll --budget 2000`
ends so:

```
// not shown, and the command for it
//   5 of `calls in its own package`: jadart lift FILE ADDRESS  (0x1eebac BenchAccount#benchWithdraw, 0x1eec2c benchMakeAdder, 0x1eedb4 benchCheckSecret, 0x1eebdc benchFirstOrDefault and 1 more)
//   the whole answer, 2759 characters: jadart context libapp.so 0x1ee830 --budget 0
```

`FILE` is the file you asked about, and the words in capitals after it take one of those
in the brackets. A path too long for the budget is `FILE` in every command there, and the
file of `--notes` is `NOTES`. Most functions of an app fit whole. A body that does not fit
is given as its [outline](#a-long-function---outline). Where something that is left out
has no address there, the last line is the command that prints the whole answer.

[Names and comments of your own](#names-and-comments-of-your-own-rename-note-notes) are
there as `lift` prints them, in the lines that are quoted too, and what you wrote of a
function it calls or a list it loads is under the line about that. What is found and
counted does not change with them. Your comments on the function take a third of the
budget at most, and the command that prints the others is at the end.

A name of several functions is answered with the list of them, and exit code 1. `-j` has
the parts as fields, `counts` with how many there are of each, and `left` for what is not
there. The fields that are always there can take 1,500 characters, so give it a budget of
2,000 or more.

### A long function: `--outline`

`lift --outline` prints what a function does without its arithmetic: the conditions, the
loops, the calls with their arguments, the strings and the returns. Each line has the
number that `--lines` takes, and `... 2 lines` stands where lines were left out:

```
$ jadart lift libapp.so TextPainter.paint --outline
  1  // paint(a1, a2)  0x19dfb8  (572 bytes)
     ... 1 line
  3    if (t0 != NULL) {
  4      var t1 = _TextPainterLayoutCacheWithOffset@44105366#get:paintOffset(t0);
  5      if (!(isInfinite(t1.field_0x8)) && !(isNaN(t1.field_0x8))) {
  6        var t2 = _TextPainterLayoutCacheWithOffset@44105366#get:paintOffset(t0);
  7        if (!(isInfinite(t2.field_0x10)) && !(isNaN(t2.field_0x10))) {
  8          if ((this.field_0xc >> 4) & 1 == 0) {
     ... 2 lines
 11            if (this.field_0x10 != NULL) {
...
$ jadart lift libapp.so TextPainter.paint --lines 8:12
```

What is left out is a closing brace, a declaration, and an assignment that only moves or
computes: no call, no string, no name, no choice. On real apps that is a little under
half of the lines. `decompile` takes `--outline` too.

## Cross references and the call graph

```
jadart xrefs libapp.so string sourdough            # code that loads a matching string
jadart xrefs libapp.so string sourdough --exact
jadart xrefs libapp.so string sourdough -i         # in upper or lower case
jadart xrefs libapp.so pool 0xb618                 # code that loads a pool entry
jadart xrefs libapp.so function Licence.check      # call sites of a function
jadart xrefs libapp.so function 0x1a2b40
jadart xrefs libapp.so field Zone._current         # who reads and writes a static field
jadart xrefs libapp.so field 0x6a0                 # the same, by its word of the table
```

```
$ jadart xrefs libapp.so function benchWithdraw
// benchWithdraw  0x1eebac
  1 direct call site
    0x1ee830       428 bytes  ::.benchRunAll
```

The virtual calls that may land on a function are listed apart from the direct ones, for
each offset of the dispatch table where the function can be:

```
$ jadart xrefs libapp.so function _FluBenchPageState.build
// build  0x1ee3e4
  1 virtual call in 1 function  (sel_0x4778: one of 48 implementations of build the snapshot has there)
    0x280d70       88 bytes  StatefulElement.build
```

The class of the receiver decides at run time which of the 48 runs. The brackets can also
say:

- `an offset 2 names share, so they may be calls of another: get:length (19 functions),
  perform (3 functions)`. Two selectors can have one offset, and a call does not say
  which of them it is of.
- `every one of them lands here`. The table holds no other code at this offset, or the
  call states the class of its receiver.

Where the list may be short, the output says so, and it never counts as none. What ties a
function to its offsets is its name and its class, and an obfuscated build drops most:

```
$ jadart xrefs obfuscated.so function 0xb6b00
// sub_0xb6b00  0xb6b00
// not known which virtual calls may land here: the snapshot has no name or class for it
// at most 12 virtual calls in 10 functions can land here
```

The last line counts the calls that find this code in the table for some class. No other
can land on it. `more virtual calls may land here: a function with the same code may have
lost its name` stands under a list that may be short: such functions are one body, and
the snapshot may hold one of them. The virtual calls of a 32-bit ARM build are not read,
and a line says that too.

With `-j` each function has `selectors`, an entry for each offset with its `names`, how
many `implementations` are there, and its calls. `shared` is true where a call may be of
another name, and `lands_here` where it can land nowhere else. `may_be_called_by` has the
functions with these calls and their `sites`. `virtual_callers_complete` is false where
there may be more, and `not_known` says why and `at_most` how many.

`xrefs FILE function sel_0x4def` lists the calls through a selector that has no name.

A string can match and have no load the scan sees, when a closure or a value built at
run time reaches it. The output ends with how many there are and `-j` lists them under
`unloaded`.

For a static field the functions that read it and the ones that write it are listed
apart, under the word of the static table a class listing gives it:

```
$ jadart xrefs libapp.so field Zone._current
// static @0x6a0  Zone._current@5048458
//   read by
    0x1398b4       184 bytes  _RootZone@5048458.run
    0x13996c       196 bytes  ::._rootRun@5048458
//   written by
    0x13996c       196 bytes  ::._rootRun@5048458
```

The name is `Class.field` or the field alone, with or without the library key. Every
static that goes by it is listed, so two classes of one name are two entries with two
words. A read or a write is the pair of instructions the compiler emits for one, on
arm64 and x86_64. A load of the table followed by anything else is counted in the last
line and given to no field: in the Flutter builds read so far those are the two stubs
that initialize a late static. A shared static is named and not searched, since its
word is in the isolate group's table. `-j` gives `read_by` and `written_by` per entry,
`shared`, `table` and `unattributed_loads`.

`--graph` prints the call graph around a function: `--depth N` levels (1 to 6),
`--direction callers|callees|both`, `--dot` for Graphviz, `-j` for nodes and edges. It
stops at 200 nodes unless `-n` says otherwise. `--whole` writes the graph of the whole
binary. An edge is `direct`, `pool` where the caller loads the function as a value,
`virtual` for a call that may land there, or `shared` for one that may also be of a
selector with another name. In DOT the last two are dashed and dotted. Notes say how many
virtual calls have no edge, and how many functions may have more callers.

```
jadart xrefs libapp.so function benchRunAll --graph --dot | dot -Tsvg > calls.svg
```

## What a virtual call can reach

A body prints a virtual call whose selector has no name as `t1.sel_0x4def(a1)`.
`selectors` takes that spelling, its number alone (`0x4def`), the whole call, or a
recovered name, and lists the functions the call can land on, on arm64 and x86_64:

```
$ jadart selectors libapp.so sel_m0xe6c
// sel_m0xe6c: selector_offset=404, call-site imm=-3692, no name recovered
// functions of 2 names may be here: selectors whose classes never meet can share an offset,
//   and the call does not say which it is
  get:length  (19 functions)
    0x2959e0       80 bytes  ListQueue.get:length  dart:collection  for 1 class
    0x295a30       216 bytes  SubListIterable.get:length  dart:_internal  for 1 class
    ...
  perform  (3 functions)
    0x296acc       116 bytes  _DelayedData@5048458.perform  dart:async  for 1 class
    ...
// 840 classes have a function at this offset; 94 of them run one listed here
// 515 run one that fits another offset, so it is most likely not this call's
// 231 run one nothing explains: another selector's, or this one's under a name that was dropped
//   (of functions with the same code the snapshot may keep one). `-j` lists their code, and
//   `--class NAME` says what an object of one class runs
// 142 calls in 108 functions go through it; `jadart xrefs FILE function sel_m0xe6c` lists them
```

The call jumps to the cell of the dispatch table at the receiver's class id plus the
offset, so the filled cells of the classes that can have an instance are everything it
can reach. Each is in one of the three counts:

- **Listed**: a function that fits this offset, in the row of its own class or of one
  under it. It fits where each definition of the method, this one and those it overrides
  or that override it, has its code in the cells of the classes that inherit it. Where
  there is no such offset the snapshot has dropped a definition, and then it is enough
  that none of these cells is empty. This is more than one call can reach. Two selectors
  can share an offset, and the receiver's type rules out most classes, but the binary
  states neither.
- **Fits another offset**: the table is packed, and most cells at an offset belong to
  other selectors. The function in the cell fits one other offset and no more. That is
  strong and not proof: two functions with the same code are one body, and the snapshot
  may hold only one of the two. A cell under a class that defines a listed function is
  this selector's own, and counts as unexplained.
- **Unexplained**: no function the snapshot holds explains the cell. An obfuscated build
  has many, since most of its Function objects are gone.

`--class NAME` reads the cells of one class and of the classes that extend, mix in or
implement it, which answers a call whose receiver you know:
`selectors libapp.so sel_m0xe6c --class List`. A name that
no call goes through is said to be a possible chance fit. `--sigs FILE` names the code of
the cells. With `-j` each match has `functions`, `cells` with the counts, `call_sites`,
and under `other_code` the code of every cell that is not listed, with its classes. Exit
code 1 means that no call goes through the selector or that no selector has the name, and
2 that the spelling is not one.

## Native code: `ffi`

`ffi` lists the shared-object names in the object pool (`.so`, `.dylib`, `.dll`, a path
into a `.framework`), the functions that read each, and the lines of those functions that
carry a string literal, which is where looked-up symbol names appear. `--full` prints the
whole bodies.

It reports a literal and its readers. It does not claim that a library was loaded. A
binary with no such literal is refused with that reason; a name built at run time leaves
nothing to find.

## What the app does: `behavior`

`behavior` sorts library code into categories (network, crypto, files, base64, platform
channels and so on) and lists who calls into each from outside Dart and Flutter:

```
base64   base64 codecs, which also turn stored bytes into keys at runtime
  dart:convert  16 functions  Base64Codec 4, Base64Decoder 1, Base64Encoder 1, ...
  Base64Codec.decode  0x1eeb00
    app
      0x1ee9f0  benchDecodeFlag  package:flubench_corpus/constructs.dart  call at 0x1eea10
```

Callers come in two groups: `app`, the package that declares `main`, and other
packages. Each caller line has the address of the instruction and says whether it is a
call or a load of a reference to the function. The categories are data,
`jadart/behavior.json`, matched on exact library URIs and class names.

On an obfuscated build most code has no library, so the report says how many functions
it could not place. It never says a category is absent. Without capstone it cannot read
who calls a category and says that this is not known; with `-j`, `calls` is then `null`.

The network part ends with the hosts the snapshot states, each with the strings that
state it and the functions that load them:

```
  hosts  2 that a string of the snapshot states, by the form of the string
    api.example.com
      "https://api.example.com/v1/login"  pool_0x47b8
        0x2e2018  ApiClient.login  package:shop/api.dart
    cdn.example.net
      inside const Endpoint{name: "cdn.example.net", port: 443}  pool_0xc28
        0x13811c  Loader.fetch  package:shop/loader.dart
```

Only the form of a string decides whether it is a host:

- A URL: the whole string is `scheme://host` with or without a user, a port, a path
  and a query. Any scheme counts but the ones that name no host (`file:`, `package:`,
  `dart:`, `asset:`, `content:`, `data:`). A host with no dot (`http://localhost`)
  counts under `http`, `https`, `ws`, `wss` and `ftp` only: under an app's own scheme
  that place holds a route (`myapp://settings/theme`). A sentence with a link in it
  is not a URL.
- A name alone: lowercase labels joined by dots, with or without a port, that ends
  in `com`, `net`, `org`, `edu`, `gov`, `mil`, `int`, `io`, `dev`, `xyz`, `biz` or a
  two-letter country code. The country codes that are also a word a key or a file name
  ends in do not count (`user.id`, `dialog.no`, `README.md`, `libapp.so`), nor does a
  name whose first label starts a reversed domain, as a package or a channel is
  written (`com.example.app`, `plugins.flutter.io/path`), nor a date pattern
  (`mm.ss`, `dd.mm.yyyy`).
- Under any other ending a name is a host only inside a URL, and so are `localhost`,
  an address in digits and a name with a capital letter. The keys of an app's
  translations look like host names (`shared.buttons.add`, `common.dates.today`), and
  `10.0.2.2` alone reads the same as a version number.

So a host an app builds at run time from parts is not in the list, and a string of the
right form is, whatever the app does with it: the XML namespace
`http://schemas.android.com/apk/res/android` is listed like any API. A string held by a
const instance or a const list is listed with that constant, and the functions are
the ones that load the constant. A string no pool slot leads to is listed with that
said. With `-j` the list is `hosts` in the `network` category.

## Names for other tools: `symbols` and `hook`

```bash
jadart symbols app.apk                       # a table: va, file offset, size, entry, name
jadart symbols app.apk -v                    # and the library of each
jadart symbols app.apk --format r2 > a.r2    # a radare2 script
jadart symbols app.apk --format ghidra > a.py
jadart symbols app.apk --format ida > a.py
```

```
r2 -i a.r2 libapp.so
pyghidraRun -H proj p -import libapp.so -postScript a.py
idat -A -S"a.py --exit" libapp.so
```

- Every offset in a script is relative to the exported instructions symbol, so a rebased
  load lines up.
- A script checks the size of the image and the bytes of three functions, and applies
  nothing to a binary it was not made for.
- Each function gets the start and end the snapshot records. A function with a
  monomorphic entry gets a second label where calls land: the function still starts
  where its range starts, on the jump to the miss handler, and holds the class check
  and the body. In radare2 the size of other functions is what its own analysis
  reaches, which leaves out code no branch of the function leads to.
- Names are reduced to `[A-Za-z0-9_]` plus the address. The Dart name travels as a
  comment.

The radare2 and Ghidra scripts were run in those tools. The IDA script was checked
against a model of its API and says so in its header.

```bash
jadart hook app.apk Vault.unlock > hook.js
frida -U -p $(pidof com.example.app) -l hook.js
```

`hook` writes a Frida script that logs the calls to the functions named. It waits for
`libapp.so`, checks the bytes, and attaches where calls land. It reads arguments where
that Dart release passes them: in `x1, x2, x3, x5, x6, x7` from Dart 3.4 for most
functions, and on the Dart stack before that and for closures. It only logs. Android
arm64 only.

## Obfuscated builds: `signatures` and `--sigs`

`--obfuscate` renames the Dart core library and the Flutter framework along with the
app, so on such a build about 3% of functions keep a name. The library code is the same
code every app of that Dart release ships, so its names can come from a build where they
survived:

```bash
jadart signatures ref1/libapp.so ref2/libapp.so ref3/libapp.so -o dart33.sig
jadart lift TheTimer.apk 0x739c8 --sigs dart33.sig
```

- A matched name ends in `~`. It was inferred from another binary. A name read from
  this binary always wins over a matched one.
- A shape two functions share names nothing, which is why several references are better
  than one.
- The app's own code is in no reference and its functions stay unnamed.

### Identifiers

The same file does a second thing on an obfuscated build. The obfuscator gives every
identifier one new name for the whole program, so a pair learned in library code holds
in the app's own code too. Where a function of the app and a function of a reference
are the same instructions, their operands line up, and a class or an argument name the
reference states there is the one the app states under its new name.

```bash
jadart symbols TheTimer.apk --sigs dart33.sig --identifiers
```

```
name         recovered                 kind      witnesses refs  evidence
yQ           AnimationController~      class             5    2  operand, stub
tD           Listenable~               class             2    1  superclass
ha           alignment~                argument          3    2  argument
```

- An identifier is recovered when two or more functions agree on it, no function of
  any reference names another, the class has the same layout in both builds, and no
  second identifier is recovered as the same name. Anything else is left as it is.
  Nothing is shown that is only likely.
- `evidence` says how the functions saw it: as an `operand`, as the class of the
  allocation or type testing `stub` they call, as an `argument` name of a call. A
  `superclass` was not seen by a function: it is the class above a recovered class in
  the reference, taken where the layouts of both classes agree. Anonymous mixin
  applications (`_A&B&C`) are never taken this way.
- A recovered identifier ends in `~` wherever it is printed: as a class, in a function
  or field name, as an argument name at a call. `symbols -j` lists each under
  `identifiers` with its `witnesses` and `references`, and gives a function named this
  way the origin `identifier`. `hook` takes the same names.
- Every command that takes `--sigs` prints it so: `classes`, `decompile`, `lift`,
  `disasm`, `xrefs`, `functions`, `symbols` and `export`. A recovered name can be asked
  for three ways, and each finds the same thing: as printed (`State~`), without the
  mark (`State`), and as the binary has it (`Xy`). The same holds for the class in
  `Class.name` and for `xrefs --class`. A name as typed is tried first, so a class
  that is really called `State` is not hidden by a recovered one.
- The obfuscator gives a name one word wherever it is declared, so two classes of one
  name in two libraries are recovered as one name. `decompile` then lists them with
  their libraries and prints neither, as for two classes of one name on any build, and
  `-l URL` picks one.
- A string is never changed. Only the name of a class, function, field or argument is.
- A reference witnesses no class of its own app, the package of its `main`. Two apps
  started from one template hold the same code for a root widget each named itself.
- A reference names identifiers only when it is of the same Dart release as the app,
  and of the same Flutter release where the engine was beside both (`info` shows it).
  `--sigs-any-release` lifts this. The header of the output says which was compared.
- On a build with names nothing is looked for, and the output says so; `symbols -j`
  has the reason under `identifiers_skipped`. The obfuscator is known to have run
  when a library or a source file of the build has a renamed word for its url. An app
  can keep the url of every library of its own (a library with an entry point
  pragma keeps it), but the source files of the Dart core libraries are always
  renamed.
- References are builds with names, on arm64. A file written by an older Jadart has no
  witnesses: build it again.

Measured on the obfuscated test app with the four published apps of its Dart release
that were at hand as references: 353 identifiers, of them 326 class names of 2,298 and
27 argument names. All 346 that the clean build of the test app can check are right.
On 27 published apps of five Dart releases, the names of one hidden and the others of
its release the references: 28,475 identifiers, none wrong. One reference recovers
about 60% of what eight do.

On an app that was in no reference, three references matched 4,440 functions and 99.3%
of the names were right (measured at 1.1.0). A reference of a nearby Dart release still
matches: 3.12.2 against 3.10.9 was 98.8% right.

## Names and comments of your own: `rename`, `note`, `notes`

You work out what `sub_0x159098` does. Say so once, and every command prints it from
then on, today and next week, for you and for anyone who reads the same file:

```bash
jadart rename libapp.so sub_0x159098 checkSecret
jadart note libapp.so checkSecret "true when a0 is the literal; nothing else loads it"
jadart note libapp.so 0x1590bc "the literal it is compared with"
```

```
$ jadart lift libapp.so checkSecret
// checkSecret^(a0)  0x159098  (76 bytes)
//^ true when a0 is the literal; nothing else loads it
//^ 0x1590bc: the literal it is compared with
  return a0.==("FLUBENCH{str_literal_compare}");
```

**The mark.** A name you gave ends in `^` wherever it is printed, and a line you wrote
begins with `//^ `. Nothing the binary says can look like that, so what somebody worked
out is never taken for what was read. A `~` still marks a name inferred with `--sigs`.
Where the binary has a name of its own both are printed: `drain^ (benchWithdraw)` in a
list, and `// the binary calls it benchWithdraw` under the header of a body.

**What can have a name.** A function, by its address or by any name it goes by. Where
the binary has no name for it, also a selector (`sel_0x4def`), a static field
(`THR.field_0x78.field_0xad1`), a pool entry (`pool_0xb18`) and a field of a class
(`BenchAccount.field_0x8`), spelled as the output spells them. A comment can go on each
of these, and on one instruction by its address. A name is one identifier of at most 64
characters. A class has a comment and no name of yours, since its own name stands in many
lines that do not say they mean the class: `jadart note libapp.so "class BenchAccount"
"holds the balance"`.

**A field of a class.** `this.field_0x8` is another field in each class, so say the class
in place of `this`. It is the one that `decompile` and `export` print the method under:

```bash
jadart rename libapp.so BenchAccount.field_0x8 balance
```

Every method of the class, and of the classes that extend it, then prints
`this.balance^`. A field that the class has from a class above it gets its name there,
and the answer says which class that is. The offset stays where the name could be wrong:
on another object (`a1.field_0x8`), because no line says what class it is of, and in a
body that several classes share, unless the field has that name in all of them. Two
classes of one name are told apart by number, `cid1240.field_0x8`. The comments of a
class and of its fields are printed at the head of the class, in `classes`, `decompile`
and `export`.

A body has to say `this` for that. In a build with no names few functions are known to be
of a class, and the rest print `a0`. Up to Dart 3.3 the receiver comes on the stack, and
no body says `this`.

**Where it works.** A given name is taken wherever a function, a selector, a static field
or a pool entry is asked for: `lift`, `context`, `disasm`, `xrefs`, `functions -f` and
`--uses`, `selectors`, `hook`, `symbols -f`, `diff -f`. With the mark, `checkSecret^`, the
given names are searched first. Without it a name the binary has comes first. The scripts
of `symbols --format` have given names and comments too, marked as they are here.
`diff` names the functions of each build by the file of that build, and prints the bodies
of `--body` without given names.

An export has the names in its bodies and in `index.txt`, and the whole list in
`reader_notes.txt`. So it differs from an export made before the names were given: to
compare two trees, make both with `--no-notes`, which writes what the binary says alone.

**It changes the text and nothing else.** The analysis goes by what the binary says.
Take the given names and your lines out of a body and it is, byte for byte, the body
without them. In `-j` the binary's name stays in its field and yours is beside it:
`given`, `note` and `line_notes`.

`jadart notes libapp.so` lists what was given. `-f TEXT` lists the entries with the text
in the target, the name or the comment, and with the address of a function the comments on
its lines too. `--remove TARGET...` takes entries out. `rename` with `""` takes a name
away and `note` with `""` a comment. `note --add` puts a line under the comment that is
there, and `-` reads the comment from stdin.

### Where it is kept

In one file for each binary, `~/.local/share/jadart/notes/<bytes>-<hash>.jsonl`, or below
`$XDG_DATA_HOME`. The name comes from the bytes of the library and not from its path: the
same `libapp.so` finds its notes wherever it is unpacked, and inside the APK too. A file
is never used for another binary.

- `--notes PATH`, or `JADART_NOTES` in the environment, names another place: a file, or a
  directory that has one file for each binary. Keep that directory in git to share it. A
  file has one entry a line, sorted, so the work of two people merges line by line. Where
  a merge leaves two entries that disagree, neither is used, and every command says so
  until `rename` or `note` settles it.
- Several commands can write at once, and none loses the entry of another. On a file
  system that cannot lock a directory, such as NFS, a `.lock` file stands beside the notes
  while one writes.
- `--no-notes`, or `JADART_NOTES=0`, prints what the binary says alone.
- A damaged line stops the command and is named, and the file is never rewritten. An
  entry that names nothing in the binary is not used, and `notes` lists it with the
  reason.
- `jadart serve`, `jadart mcp` and the cache need nothing: a name shows in the next
  answer.

A notes file is what somebody wrote. Read a claim in it as one, whoever sent it.

### Many at once

`notes --import FILE` takes one JSON object a line, and `-` is stdin. A target is spelled
as on a command line. Every line is checked first, and nothing is taken if one is wrong:

```
{"target": "sub_0x159098", "name": "checkSecret", "note": "compares a0 with a literal"}
{"target": "sel_0x4def", "name": "validate"}
```

`notes --export` writes the file itself, which `--import` takes for the same binary.

### The next build

`jadart notes old.apk --port new.apk` carries the entries over:

```
// 2 entries carried over, 0 there before, 2 left; /home/me/.local/share/jadart/...
function  0x1ee830       runAll^: unchanged only by position (class id); look at 0x158b2c
field     BenchAccount.field_0x8 balance^: its class is not shown to be the same
```

An entry goes over only where `jadart diff` proves that it is about the same thing: a
function that is `unchanged`, an instruction of one, a static field or a pool entry that
such functions use in the same place, a class proven the same and a field of it that such
a method uses, a selector where a call through it reaches the same functions. The rest is
listed with the reason, and with the function of the new build to look at where there is
one. A likely match is not a proof, so giving that name is yours to do. What the new
build has already stays. `--export` writes the new file to stdout and changes nothing.
arm64 only, as `diff` is.

A comment with a number in it, an address say, gets a line that says which build the
number is of.

## Two builds: `diff`

`jadart diff OLD NEW` pairs the functions of two builds of one app and reports what
changed. Addresses and pool offsets move whenever one function grows, so the code is
compared with those taken out: a call is the function it reaches, and a pool load is what
the slot holds.

- `unchanged`: the same instructions, and every call, constant and static field in them
  proven the same.
- `unchanged by position`: the same instructions, resting on a class or a field that is
  identified only by its id or offset.
- `changed`: different instructions (`code`), or the same instructions reaching another
  function (`call`), constant (`pool`) or static field (`static`).
- `undecided`: the same instructions with something in them that could be shown neither
  the same nor different. Read the function before relying on it either way.
- `removed`, `added`: no partner in the other build.

Two builds of one source number their classes alike, so there `unchanged by position` is
as good as unchanged. Across two versions of an app it is not known. A new Dart or
Flutter release renumbers class ids and offsets, so across releases many functions are
`changed` for that reason alone.

`-a`, `--app` lists only the functions declared outside `dart:` and `package:flutter`,
in either build, as `libraries -a` does. A new Flutter release changes thousands of
framework functions, and without `--app` the lists open with them. The first line then
says how many each list leaves out, and the counts under it are still of every
function. Code the snapshot places in no library is left out too, which on an
obfuscated build is most of it.

`-f STR` narrows by name, `--only LIST` picks one list, `-n` bounds each list, and
`--body` prints a diff of the tier 3 bodies of the first five changed functions. With a
clean and an obfuscated build of one source, `--only position` and `--only unchanged`
show where each named function went. arm64 only.

## An answer that fits: `--budget` and `--lines`

Some answers are long. On an 18 MB app `behavior` prints 470,000 characters, and one
function can be 1,600 lines. `lift`, `decompile`, `disasm`, `functions`, `xrefs`,
`strings`, `constants`, `classes`, `libraries`, `selectors`, `ffi` and `behavior` take
two options for a reader who has no room for that:

- `--budget N` prints at most N characters, 300 or more.
- `--lines A:B` prints only those lines of the answer. `A:` goes to the end, and `A`
  alone is one line.

```
$ jadart behavior libapp.so --budget 1000
// jadart behavior  (epoch objectheader-3.12, dart 3.12.2)
// library code by category, and who calls it from outside Dart and Flutter
...
// lines 1-15 of 77, 62 left (base64 16, files 22, storage 26, clipboard 29, webview 32, platform channels 35, native code 39, and 11 more): jadart behavior libapp.so --lines 16: --budget 1000
```

- Only whole lines are printed. The last line is Jadart's: which lines these are, how
  many are left, where the next headings are, and the command that goes on.
- The parts of an answer joined, without those last lines, are the uncut answer, byte
  for byte.
- A line has the number it has in the uncut answer. They are the numbers that `context`,
  `--outline` and `grep -n` give.
- A line longer than the budget is not cut. The last line says how long it is, and has
  the command that prints it.
- The last line is there when nothing is left too, and says so. A string in a binary can
  look like such a line, and it is then not the last one.
- With `-j` the entries of the lists count as lines. `page` has `first`, `last`, `total`,
  `left` and `next`, which is the command, and `page.cut` names each list that is not
  whole. An entry that fits no answer, such as a function with 500 callers, is cut
  inside its own lists.

The command makes its whole answer and prints a part of it, so a budget saves reading and
no time. A [server](#many-commands-on-one-binary-serve) saves the time.

## The second command on a binary: the cache

A command's time is mostly tables that depend on the binary alone: the snapshot walk, the
pool map, the selector map, the call graph. The first command that builds one leaves it
on disk, and later commands on the same binary read it back. Output, exit code and stderr
are those of a command with no cache, byte for byte.

- **Where.** `~/.cache/jadart`, or `$XDG_CACHE_HOME/jadart`, or a directory `jadart` in
  the one `JADART_CACHE_DIR` names. One directory per binary and per build of Jadart,
  one file per table.
- **What is in it.** The parsed snapshot and tables made from it, so the names and
  strings of the app you analysed, and its code. Treat the directory as you treat the
  binary. It is private to you (0700, files 0600).
- **How large.** Up to four or five times the size of `libapp.so`; 38 MB after one `lift`
  on an 18 MB library. The whole cache stays under 1 GB (`JADART_CACHE_MB` sets another
  bound); the binaries used longest ago go first.
- **Turning it off.** `--no-cache` on a command, or `JADART_CACHE=0` in the environment,
  neither reads nor writes it. Only the `jadart` command uses it: the Python API reads and
  writes none.
- **What it deletes.** Only what it made: over the bound, the tables of the binaries
  used longest ago, and at any time a half-written table more than an hour old. It
  looks only into directories named as it names a binary's (48 hex digits with a dash)
  and removes there only files named as its own (`<32 hex digits>.tbl`, the same with
  `.<pid>.tmp`, `writer.lock`); such a directory goes once it is empty. Any other file
  or directory in the cache's place is never counted or touched.
- **Deleting it.** Remove `~/.cache/jadart` at any time. Nothing else refers to it.
- **Never stale.** A table is found only under a hash of the binary's bytes and of the
  program itself: a changed binary, another Jadart, another Python or another capstone
  start afresh. A file that is cut, changed, not yours, writable by others or behind a
  link is not read, and the command builds its tables as if there were none.
- **Not in the way.** The files are written by a process that outlives the command by a
  moment, so the first command ends when its answer is out (`JADART_CACHE=wait` writes
  before it ends, for a script that runs the next command at once). That process runs at
  low priority and stops after five minutes whatever it has written. Of many commands
  started together on a new binary, one writes and the others write nothing. Where the
  directory cannot be written the command runs as it does without it. There is no cache
  on Windows.
- **Under sudo.** A directory is made only below one that the running user owns. As root
  with another user's `HOME` nothing is made in that home and there is no cache.
- **`jadart serve`.** A server keeps its tables in memory and neither reads nor writes
  the cache, and a command answered by a server does not either.

## A faster `export`: the native engine

    python3 -m jadart.native.build

builds an optional library that lifts the bodies of an `export` in place of Python. It is
made from the same source, the lifter translated to C++, and the files are the same byte
for byte. An app of 9.6 MB takes 18 s on 4 CPUs where it takes 42 without
([performance.md](performance.md#export-with-the-native-engine)). Nothing needs it: an
install is pure Python until the command is run, and stays so where it cannot be.

- **What it takes.** Linux, a C++20 compiler (it was tried with `g++` 13 and `clang++`
  18), 1.5 GB of memory and two to three minutes, once for an install. The library is
  14 MB and lands in the package. Run the command outside a checkout of Jadart, or it
  builds for the checkout; it says so.
- **What uses it.** `export`, from the next run on, with no option. The other commands
  lift a few functions and do not ask it.
- **After an update of Jadart** run it again. The library fits the exact source it was
  built from. One that does not is not used: `export` says so in one line on stderr and
  lifts in Python.
- **Memory.** Each process that `export` lifts in has a second one beside it, which takes
  up to 512 MB before a new one takes its place, and less where together they would come
  to more than a quarter of the machine's memory. With 4 processes an export of a small
  app came to 2.1 GB where it took 0.3 without.
- **Turning it off.** `JADART_NATIVE=0` in the environment.
- **Where it helps less, or not yet.** An x86_64 library gains a fifth of the time. An
  export of little code, a small app's own with `-a`, takes 0.1 to 0.2 s longer, since the
  library is loaded and handed its tables first. On macOS and Windows, and under PyPy, the
  command says that it cannot build and changes nothing. On Linux on arm64 the library
  compiles and nobody has run it: from a checkout,
  `JADART_NATIVE_TESTS=1 python -m pytest tests/test_native_cases.py` holds it to Python
  there.

[dev/native.md](dev/native.md) says how it works and what keeps its text Python's.

## Many commands on one binary: `serve`

A command reads the binary from the start, which on a large app is most of its time. The
cache above saves most of that; a server saves the rest, the reading back included.
`jadart serve` keeps one binary loaded and answers commands sent to its socket:

```bash
mkdir -m 700 -p ~/.jadart
jadart serve app.apk --socket ~/.jadart/app.sock >/dev/null 2>&1 &
jadart --server ~/.jadart/app.sock lift app.apk Vault.unlock
```

- `JADART_SERVER` in the environment does what `--server` does.
- The output, the exit code and stderr are those of the command on its own.
- The socket must be in a directory only you can write, which `/tmp` is not. Jadart
  refuses otherwise.
- The server answers only a command that read the same bytes (it compares a SHA-256)
  with the same build of Jadart. Otherwise the command says why on stderr and runs by
  itself.
- A command waits 10 seconds for the server (`--server-wait SECONDS`) and then runs by
  itself.
- The server stops after 30 minutes without a request (`--idle MINUTES`, 0 for never).
- `export`, any command with `--sigs`, and `rename`, `note` and `notes` always run by
  themselves.
- It needs unix sockets, so it does not run on Windows.

[performance.md](performance.md) has the timings with and without a server.

## For an agent: `mcp`

`jadart mcp` answers questions about an app over the Model Context Protocol: for an agent
without a shell, or one that has many questions about the same app. The agent's client
starts it and talks to it over stdin and stdout. Most clients take the command in this
form, with full paths, since they may start it in any directory:

```json
{
  "mcpServers": {
    "jadart": {"command": "jadart", "args": ["mcp", "/path/to/app.apk"]}
  }
}
```

| tool | what it answers |
|---|---|
| `overview` | what the app is, whether the parse was checked, its packages |
| `search` | where a word occurs: in names, in strings with the code that loads them |
| `context` | one function and what is around it, as [`context`](#what-is-around-it-context) |
| `read_function`, `read_class` | one function; a class in outline or with its bodies |
| `xrefs` | who uses a function, a string, a constant, a static field; the call graph |
| `dispatch` | what a virtual call can land on |
| `behavior` | network, crypto, storage and so on: an index, or one category |
| `jadart` | any other command line that reads the app and prints |
| `diff` | what changed between two builds, where it was given several files |
| `export`, `save` | the tree of files, or one answer in a file, where it may write |

An answer is the text the command prints, under a line that names the command and says
how many lines there are. The pages of the skill are there as resources, and there are
three prompts: a first look at an app, the way from a text to the code that decides about
it, and a security review.

- **Long answers.** An answer ends after 8,000 characters, or `max_chars`. Its first and
  last lines then give a cursor, and the same call with that cursor goes on from there.
  `grep` keeps the lines with a text in them.
- **What it opens.** The files on its command line, and as every command does the engine
  library beside one. With `--root DIR` it also opens any app under that directory. A
  path that leads out of it, by `..` or by a link, is refused.
- **What it writes.** Nothing. With `--out DIR` the tools `export` and `save` write there,
  and only under a name that is not taken.
- **Names and comments of a reader.** One given in a shell
  ([`rename`, `note`](#names-and-comments-of-your-own-rename-note-notes)) shows in the
  next answer, and `notes` lists them through the tool `jadart`. The server takes none
  itself, since it writes nothing.
- **What it keeps.** Each app in use is loaded in a process of its own, two at a time
  (`--max-open N`): about 460 MB of memory for a `libapp.so` of 18 MB. After the first
  answer that process prepares, whenever the client is quiet, what most questions need.
  An app that changes on disk is read again, and the next answer says so. All of them end
  with the client.
- **How long it takes.** A question is given up after 300 seconds (`--timeout SECONDS`).
- **Revisions of the protocol.** 2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25 and
  2026-07-28.

It can be tried without a client:

```bash
jadart mcp app.apk <<'EOF'
{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}
{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "overview"}}
EOF
```

## JSON and exit codes

`-j` prints one JSON document on stdout from any command. A failure is JSON too, with the
same exit code, so a script never has to read stderr.

Exit code is `0` on success, `1` when nothing in the binary matched what you asked for or
an acceptance gate failed, `2` when the input will not parse or the command line is wrong,
`3` when jadart itself has a bug, which is never your file's fault, and `130` when
interrupted.

A path you gave is printed as a name from the binary is: a newline, an escape code or
another character that would not show is written as `\u000a`, `\u001b` and so on, in
refusals and in the lines that name the file read. A backslash stays as typed.

Output that cannot be written, to a full disk say, is one line on stderr and exit code
`2`, with `-j` too: stdout is what failed.

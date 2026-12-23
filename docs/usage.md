# Using Jadart

The command walkthroughs, moved out of the README so the landing page stays a landing
page. `jadart <command> --help` documents any one command; this is the narrative version.

## Unpacking the whole app

jadx separates what it decompiles from what it merely extracts. That idea is worth
borrowing; copying the output is not. A Flutter APK holds **two** programs: `libapp.so` is
the Dart, `classes.dex` is the Android embedding and its plugins, so Jadart writes out only
the part it makes more readable, and tells you what reads the rest.

```
jadart export app.apk -o out/
```

```
out/
  sources/        decompiled Dart, one file per library
    _ranges/      the code no library is known for, by address
  assets/         the Flutter asset bundle, unwrapped and decoded
  assets.txt      what each asset is, and which are worth opening first
  container.txt   what else is in the container, and what reads it
  constants.txt   the embedded data tables, elements and all
  strings.txt     the recovered identifier and literal pool
  pool.txt        ObjectPool entries that resolve to a name
  selectors.txt   virtual-dispatch selector offsets -> names
  summary.txt     what was recovered, and what was not
```

A directory that already holds an export is refused rather than written over, since the
files of two builds side by side cannot be told apart. `--replace` takes the earlier
export away first: only the names above (and `constants.txt`), never anything else the
directory holds. An export is known by the `summary.txt` it writes, so a directory that
holds one of those names without it, a Flutter project's `assets/` say, is refused even
with `--replace`: jadart cannot tell they are its own.

Each library goes where its url says, unless that file is already
another library's on a disk that ignores case, or a directory another library needs. Then
it takes `~2` (or the next free number) before `.dart`, the same on every platform, and
`summary.txt` lists each one it moved. Obfuscated builds need this: their library tokens
come in pairs like `Ahd` and `ahd`. Assets take the same rule, and `assets.txt` lists the
ones it moved.

Every piece of code in the binary is printed once. After the classes of a library come the
functions the snapshot keeps apart from them, closures and field initializers for the most
part. The comment over each gives its class, and the function a closure is written in
where the snapshot says:

```
// class NoSuchMethodError, in toString
<anonymous closure>(a0, a1, a2) {  // 0x208cb8, 324 bytes
```

What has no function, or none whose library is known, goes to `sources/_ranges/`, 300 to a
file. Each file is named after the address it starts at, and each body is called what
`lift` calls it there, `sub_0x...` for most. `stubs.dart` holds the VM stubs the snapshot
names. Jadart does not guess an owner, so in an obfuscated build, which drops the record
of most functions, nearly all the code is here. With `--app` only the allocation stubs of
the app's own classes are: the rest may be the framework's, and is left out.

`summary.txt` says how much of the code that is:

```
methods     1602 in the files of their libraries
ranges      7950 more pieces of code, in sources/_ranges/
bodies      8188 printed; the other 1364 are marked `no code`
code        1832736 of 1832736 bytes in the instruction table printed (100.0%)
```

Methods and ranges add up to the bodies and the `no code` lines. What falls short of 100%
is the end of a method of more than 4,000 instructions, whose first line says `TRUNCATED`,
and under `--app` the framework and the code no library is known for. The second has a
line of its own: `424 more left out, 38840 bytes: no library is known for them (-a)`.

All of it is decompiled in several processes, one per CPU up to eight and to a quarter of
the memory of the machine or the container. `--jobs N` sets the number: each process
holds about two thirds of what one alone does, 370 MB on a large app. The files are the
same bytes whatever it is. Windows has no `fork`, so there it is always one.

### Text the Dart parser takes: `--dart`

Tier 3 is pseudo-Dart, and some of what it prints is not Dart: `f(...)`, `name@123`,
`a u< b`, `goto L;`. An editor, a formatter or a script built on a Dart parser stops at
the first of them. `export --dart` and `lift --dart` print the same text with those
respelled, token for token:

| default | `--dart` | what it is |
|---|---|---|
| `f(...)` | `f(unknownArgs)` | an argument list that was not recovered |
| `?` | `unknown` | a value that was not recovered |
| `_list@4220832` | `_list$4220832` | a private name with its library key |
| `get:iterator(x)` | `get$_iterator(x)` | an accessor: `$_` is the `:` |
| `==(a, b)`, `[]=(a, i, v)` | `$eq$(a, b)`, `$indexset$(a, i, v)` | a function named after an operator |
| `<anonymous closure>` | `$anonymous_closure$` | a closure |
| `a u< b` | `ult(a, b)` | an unsigned compare, with `ule`, `ugt`, `uge` |
| `goto L_0x248;` | `goto(#L_0x248);` | a jump |
| `L_0x248:` | `L_0x248:;` | a label |
| `csel x2, x16, x2, ls` | `asm("csel x2, x16, x2, ls");` | an instruction the lifter does not model |
| `const C{f: v}` | `const C(f: v)` | a constant object |
| `const C{...}`, `const C{f: v, ...}` | `const C(more)`, `const C(f: v, more)` | a constant object cut for length: the binary holds the rest |
| `const[200] @0x60d8{a, ...}` | `constList(200, 0x60d8, [a, ...more])` | a constant list, here printed in part |
| `C.(a)` | `C.new(a)` | the unnamed constructor |
| `x;` in a class | `var x;` | a field |
| `f();  // no code` | `external f();  // no code` | a function with no body in the binary |

A function whose body awaits gets `async` after its parameters, and a `$` in a string
is written `\$`. A name that is a word Dart reserves, which an obfuscated build can have,
ends in `$n$`: `new if$n$()`. A word is a keyword only in the shape the printer writes
it, `if (`, `return x;`, `new C(`, and a name anywhere else. A part of what a call
returned, `t8.$1`, is what Dart calls the field of a record, and stays. Every file
begins with the declarations of the words above, so each stands alone.

What it claims is that the text **parses as Dart**. On the clean fixture all 8,194
printed bodies go through `dart format -o none`, against 1,581 in the default
spelling, and on the obfuscated one all 8,188 against 2,519. It is not a program, and
`dart analyze` still reports errors, about 87,000 on the clean fixture (warnings are
not counted). Two in five are a register or a word of the VM the text names, `NULL`,
`THR`, `x0`. The rest are names no file declares: a class here lists the fields and
functions the binary keeps and no more, and no file imports another. Declaring every
such name `dynamic` would bring the count to zero and say nothing true, so the mode
stops at the words it adds.

What the text means is the same in both spellings:

- Every unknown is still a word you can count: `grep -c unknownArgs`, `unknown`,
  `asm(`. None became an empty argument list, which would read as a call that takes
  nothing. `more` is not one of them: it stands for what a constant holds and the
  printer cut for length, in an object as in a list, so the binary has it.
- Dart has no jump. `goto(#L_0x248);` is a call to a function declared `Never`, so a
  Dart reader also knows that control does not go on to the next line. The label stays
  where it was, as `L_0x248:;`.
- `jadart.dartspell.unspell(lines)` gives back the default text of what
  `spell(lines)` printed, character for character, for every body of both fixtures.
  `spell` checks that of every line of a body as it writes it. A line that would not
  read back is kept whole, as `verbatim("...")`: the printer writes no such line, and
  neither fixture has one. A brace that opens or closes a block stays outside the
  string, `if (verbatim("...")) {` and `} verbatim("...");`, so the braces still pair.
  Anything that reads the default text keeps doing so through it.
- `summary.txt` says how much of the tree is kept as text rather than spelled: the
  lines that call `asm(...)` and `verbatim(...)`, and how many bodies hold any, under
  `spelling`. The numbers are the same whatever `--jobs` is.

Without `--dart` the tree is the same bytes as before. The flag is for tier 3.

There is no `resources/` or `native/`. Unpacking `res/`, `META-INF/` and three copies of a
10 MB Flutter engine would add nothing to bytes you already have, and `unzip` and apktool do
that better. On the app above it was the difference between 41 MB of output and 3.2 MB.
What you get instead is orientation:

```
Also in here, and what reads it
  flutter engine         3 files   29.6 MB  the Flutter runtime itself, not this app's code
  java/kotlin            1 file     0.7 MB  the Flutter embedding and any plugins: `jadx -d out-java <app>`
  manifest               1 file     0.0 MB  binary AXML (permissions, exported components): `apktool d <app>`
  android resources     40 files    0.1 MB  `apktool d <app>`
  signing               23 files    0.0 MB  `apksigner verify -v <app>`
```

Two Flutter formats are **decoded**, not copied, because copying either leaves it unreadable:

- **`NOTICES.Z` is gzip.** Inside is every licence of every package the build links, a
  complete third-party dependency inventory, and usually the fastest way to learn that an
  app bundles a particular crypto or analytics library. It lands as `assets/NOTICES` with
  the package names pulled out into `assets/dependencies.txt` (82 and 98 packages on the
  two apps in the corpus).
- **`AssetManifest.bin` is Flutter's `StandardMessageCodec`.** This one is not optional:
  Flutter stopped shipping the readable `AssetManifest.json` after 3.10, so on any current
  app the binary blob is the *only* index of what the app declares as an asset.

`assets.txt` sniffs each asset by magic bytes and marks the ones worth opening first: a
certificate, a key, a database, a model, or a name suggesting configuration:

```
9 files in the Flutter asset bundle. `*` marks ones worth opening first:

* assets/cert.cer                     1,814  PEM key/certificate
  assets/hivehex.png                206,670  png
  fonts/MaterialIcons-Regular.otf     1,324  otf font
```

Asset routing is on path segments rather than container type, so an APK's
`assets/flutter_assets/...` and an IPA's `Frameworks/App.framework/flutter_assets/...` are
handled by one rule with neither special-cased.

## What it recovers, tier by tier

| tier | what you get | honest fallback |
|------|--------------|-----------------|
| 0 | class / method / field skeleton with the resolved superclass hierarchy (`FluBenchApp extends StatelessWidget`). 2231 named classes, 6730 members, 9013 strings on the clean corpus | classes whose names were stripped keep their structure |
| 1 | per-function arm64, x86_64 or arm32 with direct call targets named and ObjectPool constants resolved to their string or function, including far pool loads (`add xD, x27, #hi; ldr [xD, #lo]`) | unresolved pool slots print their raw offset |
| 2 | `if`/`else` and loops reconstructed as pseudo-Dart from the CFG, using forward and post-dominators, plus a Cifuentes follow node for the 38.5% of conditionals whose arms each end in their own `return` and so post-dominate at the virtual exit | 423 of the clean fixture's 8,194 functions (5.2%) print at least one `goto`, and 201 (2.5%) hold a region that is genuinely irreducible, where no `goto`-free rendering exists at all. `tools/cfgcheck.py` reads the structured tree back as a program and checks, for every block in the image, that the rendering claims exactly the successors the CFG has |
| 3 | expressions, by abstract interpretation over the register file: field load/store, arithmetic, `bool`/`null`/int constants, element access, compound `-=`, `return <expr>`, and scalar floating point (including int-to-double and double-to-int conversions, and `math.max`) | any instruction the lifter doesn't model prints as the machine's own line |
| 3.1 | call arguments from the callee's register arity, read at the target address and so not dependent on the callee having a recovered name (`benchWithdraw(t9, (t4.toSigned(32) >> 1) ~/ 2)`). A call whose result is read gets that result named, so the value can be followed to its use. The function being lifted is read the same way: an argument register its body reads before writing is named by its slot, `a1`, and the signature lists them, `checksum(a1)` | the stack convention, an arguments descriptor, and a target outside the image print `(...)` rather than a guess, at the call and in the signature alike |
| 3.2 | VM runtime stubs rendered as source operations: `throw`, `throw NullCastError()`, `new List()`. A stub is identified by its index in the snapshot's object-store roots, so this works on a plain `--release` build, which keeps no symbol and no `Function` for one: 85 stubs named on the clean fixture. A closure allocation prints the function it runs and the context it captured, `new Closure(sub_0x1eec70, t0)`, each where the rows prove it and `...` where they do not: all 946 on the clean fixture print the function and 919 the context. An `await` prints as one, `var t5 = await t4;`, and an async function's branch to its return stub as `return v;`. Through Dart 3.12 the roots stop short of the stubs behind those, and each takes its name from the vm snapshot's copy of the same code, on the releases whose stub list was checked on a real build: 40 awaits and 77 returns on the clean fixture, none left as an address. Pure machinery is stripped so it never reaches output: frame setup, the stack-overflow check, the write barrier, type tests, and the Smi box-or-tag idiom, which surfaces as a bogus `if (x != x)` if you leave it in | anything else stays a named `bl` |
| 3.3 | virtual and interface calls attributed to a receiver plus a stable selector offset, `x1.sel_0xb34(...)`. 3,325 of the clean fixture's 3,333 dispatch sites recover both (99.8%) | the rest print `sel_0x49df(args);   // virtual dispatch` with no receiver, or `dispatch(args)` where the offset was not read either |
| 3.4 | that offset resolved to a **source selector name**: `x2.toString()`, `x2.addListener(...)`. 136 selectors on the clean fixture, naming 1,744 of its 3,333 dispatch sites (52.3%) | names need two agreeing classes, an untied vote AND an offset no other function is known to be placed at, so the rest keep `sel_0x<off>` |

**On x86_64** the same tiers print the same way, with that machine's names: a bare
register is `rax` or `xmm1`, and an instruction that stays raw is the x86_64 one.
Arguments arrive in rdi, rsi, rdx, rbx, r8, r9, so `a1` is what arrived in rsi, and a
result leaves in rax or xmm0. Three spellings are more common there. A shift by a register
prints the masking the machine does, `x << (t1 & 63)`. A compare of doubles says that
neither is NaN, `!(isNaN(a) || isNaN(b)) && a == b`, where the code tests for it. A 32-bit
value prints `& 0xffffffff` or `.toUnsigned(32)` where a write cleared the upper half and
the value was not known to fit. arm32 stops at tier 2 ([support.md](support.md)).

**Reading an argument.** `a1` is the value the function was entered with in the second
of its argument registers, x1, x2, x3, x5, x6, x7 counted from 0, so `a0` is the slot an
instance method's `this` sits in and `a1` is always what arrived in x2. That is its
position in the list a direct call to the function prints, and nothing more: a double is
passed in a V register beside these, so it is not a position in the Dart parameter list,
and the parameter's name and type are not in the binary. The signature lists the
registers the body reads, `classify(a1)`, without the receiver; `f()` reads none, and
`f(...)` is a function whose list the lifter did not read, because it takes an arguments
descriptor, reads its arguments off the stack, or is handed a double, the spelling a
call prints where it cannot read its callee's list. A name is printed only while the
register still holds the entry value on every path to the line: after a write, a call, a
join that disagreed or a loop that rewrites it the register reads as the lifter always
read it, bare or by a fresh name, and a raw machine line reads the machine's register as
it is. An argument the caller pushed on the stack is named the same way where the
snapshot states how many parameters the function takes: the first at the highest slot,
so `ldr x0, [x29, #0x10]` in a function of three reads `a2`, and the signature then
lists every parameter, `f(a0, a1, a2)`, whichever the body reads. `lift`, `export` and
the Python API all name them. Where the count is missing, or the list has optional or
type parameters, or the function has no frame of its own, writes the slots, lets FP or
SP go into another register, or reads past the slots the count names, the read stays a
frame read, `var t0 = FP.field_0x10;`, and the signature is what it was. So does a read
in code a catch entry reaches, since the runtime writes the slots back as it unwinds.

**A call that hands back two values.** A function whose return type is a record of two
fields hands them back unboxed, in two registers, and a call to it reads as one name
with two fields, `t0.$1` and `t0.$2`. They are in the order the VM lays the fields out,
positional first and then named by name, since the field names are not in the snapshot.
Such a function prints `return (a, b);`.

**A register read after a call.** A call destroys most registers and says nothing of
what it leaves in them. Where the code reads one of those before it writes it again, the
name says so: `x4_unknown` is whatever x4 holds there. `var x4_unknown;` declares it and
no line sets it. What a second call leaves is `x4_unknown_2`. A stub that answers in a
register of its own prints one too, as a subtype check does with its answer in x7.

**Reading a frame slot.** A load from the frame that the lifter cannot answer prints the
read it is, under a name: `var t0 = (FP - 8).field_0x0;`. The address is the base
expression, and `.field_0x0` is the read at it. The frame is no heap object, so its
offsets carry no tag bias: `ldr x0, [x29, #0x10]` reads `FP.field_0x10`, offset 0x10
exactly, as `THR.field_0x68` is offset 0x68 of the thread. That is the same spelling you
get when the address is held in a register first, `sub x0, x29, #0x40; ldur x3, [x0,
#8]` printing `(FP - 64).field_0x8`. A field of a heap object does carry the bias, so
`x1.field_0x8` is the word at machine offset 7 off the tagged pointer. A plain field read
is eight bytes, the word this machine spills and loads, and any other width says itself:
`(FP - 32).field16_0x0` for sixteen, `.field2_0x0` and `.field1_0x0` for a halfword and a
byte. Four is the exception and keeps the plain
spelling, because this target compresses pointers, so a four-byte read is what a reference
field read looks like and the lifter prints the pointer it becomes. A sign-extending load
adds the shift pair that says so, `.field2_0x0 << 48 >> 48`, since the width alone does
not. In the floating-point file an access narrower than eight declines rather than claim a
width it cannot spell. `x1.tags` is offset 0 of the object `x1` points at, its header
word, and it is printed only off a value that holds an object pointer: a register or a
name no arithmetic made, a field or element read, a call's result, a value a Smi check
found the tag bit set on, and the pointer an inline allocation makes. An address the
lifter computed is not one, under a name or past a join as much as in a sum, so an access
at offset 0 off it is the read at its address in the spelling above, the constants of the
sum made one: `add x0, x0, #1; add x5, x0, x5, lsl #2; stur w1, [x5, #-1]` prints
`(x0 + (x5 << 2)).field_0x1 = x1;`, and `sub x0, x2, #15; stur x1, [x0, #-1]` prints
`(x2 - 16).field_0x1 = x1;` as `stur x1, [x2, #-16]` does. A sum that comes back to its
base is the base, so `add x0, x1, #8; sub x0, x0, #8; ldur x3, [x0, #-1]` reads `x1.tags`.
Off the thread there is no tag bias and no header: `add x0, x26, #1; ldur x3, [x0, #-1]`
reads `THR.field_0x0`. An inline allocation is the one sum that is an object pointer, and
the rows have to prove it: top loaded from a field of the thread, bumped, stored back to
that same field on every way in, then tagged, after which `(t0 + 1).tags = 0x5e09c;` is
the new object's header store.

`SP` and `FP` in a text are the frame registers at the line the text is printed on. `SP`
is x15 at that line. `FP` is the frame pointer of the frame in force at that line, where
x29 was when that frame began: a function's frame begins at its prologue and ends at its
epilogue's restore, and a move of x29 by an amount the frame analysis does not follow
begins another. Inside a frame one address has one spelling. An FFI call gives the C
call a frame of its own, `str x29, [x15, #-8]!; mov x29, x15` to `ldr x29, [x15], #8`,
and what is read or built through x29 there is written off the FP of the function's
frame: under 0x40 bytes of locals that frame is 72 bytes down, so `ldr x0, [x29, #8]`
reads `(FP - 64).field_0x0` and `add x0, x29, #8` is `FP - 64`.

A value is printed only on lines where its text is right, so one that names a frame
register does not cross a move of that register as it stands. Where the value is the
register plus a constant and the row says how far the register moves, the constant
takes the move: `add x0, x15, #0x238; sub x15, x15, #0x20; ret` prints
`return SP + 0x258;`, and a push, a pop and a pair with write-back move it the same way.
Any other value is declared under a name on the line before the move, where its text
is still right, and read by the name after: `var t0 = SP + (x2 << 3);` before a push,
`var t0 = SP + 0x238;` before `and x15, x15, #0xfffffffffffffff0`, which does not say
how far SP goes, and `var t0 = FP + 8;` before a row that begins or ends a frame. A
slot holds such a value by name, and a loop that moves the register names it before
the loop. Where two ways into a join moved the register apart and no name was written,
the register is printed bare. x15 itself is `SP` on every line and is never carried
through a join as a variable, but for one case: a row printed raw that writes it, `mrs
x15, nzcv`, leaves `x15`, and a value spelled with that is named before the next move
as one spelled with `SP` is.

Past a row that puts anything but the frame pointer in x29, a load into it or a move
from another register, an access through x29 is spelled off the value it holds, as
through any other register, and claims no slot. A read still written off `SP` is one
whose place in the frame the analysis could not fix: it is declared on the line of the
load, where `SP` is SP at that line, and two such reads of different addresses can print
the same text. The name is what carries the value; the text says where it came from.

**Reading a comparison.** `<`, `<=`, `>` and `>=` between two integers are Dart's, and
Dart's are signed. `u<`, `u<=`, `u>` and `u>=` compare the same two 64 bit words as
unsigned numbers. Dart has no operator for that, so the spelling is the signed operator
with a `u` in front of it. The two differ whenever exactly one side has its top bit set,
and the bounds check is where that matters: `cmp x1, x2; b.hs` ahead of a range error
prints `if (x1 u>= x2) {` over `throw RangeError();`, which throws for an index of -1
where `x1 >= x2` would let it through. The conditions `hs`, `lo`, `hi` and `ls` print
these after `cmp` and `subs`. After `adds` and `cmn`, `hs` and `lo` read the carry of the
sum, so `adds x1, x5, x6; cset x0, hs` is `(x5 + x6) u< x5 ? 1 : 0`, true where the sum
wrapped. A condition that is not one comparison of what the rows show, `hi` after `cmn`
or `lo` after `tst`, prints `?` on a branch, `if (? u<= ?) {`, and leaves a select as
the raw instruction. Between doubles the operators are the plain ones. So are they
between `w` registers: the four compare the low halves, which print zero-extended and
are never negative, so `cmp w5, w6; cset x0, lo` is
`x5.toUnsigned(32) < x6.toUnsigned(32) ? 1 : 0` and the signed operator says it exactly.

Two things sit outside the tier ladder and matter a lot in practice.

**Full-image disassembly coverage.** Fixing the instruction-table walk to size a
function by the next table entry, across all entries rather than only recovered owners,
took obfuscated builds from 4% to 100% of the instruction image. Functions discarded by
`--obfuscate` keep their instructions and lose only their Code object.

**ELF and DWARF name backfill.** A default `flutter build --release` turns on
`dwarf_stack_traces_mode`, which strips Dart names out of the snapshot and emits them into
the ELF `.symtab` instead. Snapshot-only recovery on such a build yields short hash tokens
like `AB` and `Aba`. Jadart maps each recovered code range back to the covering symbol. On
a real third-party app that recovered **9666 real function names** the snapshot no longer
held, alongside 7225 string literals and 100% disassembly coverage over 11052 ranges. This
needs a `.so` that still has a symbol table: an unstripped build intermediate, a debug
`.so`, or a matching `--split-debug-info` file. A fully stripped shipped `.so` has lost
those names.

Selector naming is not a heuristic. A method defined in class `C` occupies `C`'s own
dispatch row, so `selector_offset = k - cid(C)`, and every class defining that same
selector must independently produce the same number. On the corpus `get:hashCode` is
corroborated by 127 distinct defining classes, `toString` by 67, `build` by 48,
`createState` by 46, `createRenderObject` by 42, `dispose` by 40. That is the whole
Flutter widget lifecycle, each at its own offset. A name needs at least two agreeing
classes, and an offset claimed by two different names is dropped.

## Addresses

Every address Jadart prints is a virtual address: the value of the exported symbol
`_kDartIsolateSnapshotInstructions` plus the offset of the code inside the isolate
instructions image. That is the address IDA, Ghidra, radare2 and a debugger all show, so it
can be pasted straight into one. `jadart info` prints the anchor, and `info -j` carries it
with the rule, so a caller holding only a `pc_offset` can do the arithmetic itself.

A build from Dart 3.13 on exports one instructions image, as `_kDartSnapshotText`, and
that is the anchor there. Read it from `info` rather than assuming either name; the
scripts `symbols` and `hook` write already carry the one their binary exports.

```
$ jadart info libapp.so | tail -4
[addresses]
  anchor          _kDartIsolateSnapshotInstructions
  anchor va       0x136a80  (file offset 0x136a80, 1833776 bytes)
  rule            the address jadart prints is this plus the pc_offset
```

Older versions printed `.text+0x..`. That label was wrong: the number is an offset into the
isolate instructions image, and `.text` starts earlier because it also holds the VM
instructions image. On the clean fixture the gap is 0x16a80, and it differs per build, so
the label named an address inside a different function. Both spellings are still accepted as
input, along with a bare offset, so anything written against the old output keeps working:

```
jadart disasm libapp.so 0x1eebac          # the virtual address, as printed
jadart disasm libapp.so .text+0xb812c     # the old label
jadart disasm libapp.so isolate+0xb812c   # the same number, said correctly
jadart disasm libapp.so va+0x1393dc       # force the address reading
```

A bare number is read as a virtual address when it lands inside the image, which is the form
every command prints, so anything jadart printed can be pasted back and reach what it named.
The prefixes mean the pc_offset, for anything written against the older output.

In `-j`, every record that has a `pc_offset` also has the `va` for it.

A range with no name prints as `sub_0x<address>`, the virtual address it is printed at,
spelled the same way in the function table, in lifted bodies and in a `goto`, and every
command that takes a symbol accepts it back. One thing still carries the offset: a block
label in tiers 2 and 3 is `L_0x<pc_offset>`, a name inside one function rather than an
address.

## The function table, and what calls what

`jadart functions` is the listing every disassembler opens on: radare2's `afl`, IDA's
Functions window, Ghidra's Symbol Tree. It covers **every** code range, not the subset
that kept a name, because `--obfuscate` discards a function's `Code` object while leaving
its instructions in place, and those ranges are real and reachable.

```
$ jadart functions libapp.so -s callers -n 5
// 8194 code ranges  snapshot 6849  roots 85  anonymous 1260
// address = 0x136a80 (_kDartIsolateSnapshotInstructions) + pc_offset
address           size  calls    in   vin  name
0x2d5670           128      0  5093     -  _iso_stub_StackOverflowSharedWithoutFPURegsStub
0x2d5d00            76      0   884     -  _iso_stub_NullCastErrorSharedWithoutFPURegsStub
0x2d4848           220      0   611     -  _iso_stub_AllocateClosureStub
0x2d57f0           184      0   605     -  _iso_stub_AllocateMintSharedWithoutFPURegsStub
0x2c4548            48      1     1   522  get:buffer
... 8189 more (raise with -n, or -n 0 for all)
```

`vin` is the number of virtual call sites that could reach the function through the
dispatch table, and `-` where there is none.

The list also says two things a native disassembler has no way to know:

**Where the name came from.** `snapshot` was serialised into the binary, `symtab` was
backfilled from the ELF symbol table on a dwarf build, `roots` is a runtime stub placed by
its index in the snapshot's object-store root run, and `signature` was matched against a
reference and is an inference. IDA and Ghidra show one name column; conflating four
strengths of evidence is exactly the thing this tool refuses to do elsewhere.

**The owning library.** A Dart function belongs to a library url, so `-l` groups by
`package:myapp/main.dart` and app code separates from framework code with no reference
binary and no list of known packages.

`--anonymous` is the one to reach for after a signature pass: what no reference could name
is, by construction, the code somebody wrote for this app.

### What one lifted body calls and reads: `calls` and `strings` in `lift -j`

Each function `lift -j` prints carries two lists beside `body`, so a script does not have
to grep the text for them. Both come from what the lifter resolved while it printed that
body, never from reading the text back.

`calls` has one entry per callee, in the order it first appears. `count` is the number of
times the body calls it, given only where that is more than once. `kind` is `direct`,
`alloc` (an allocation stub or site), `stub` (a runtime stub: `throw`, `rethrow`,
`NullCastError` and the like), `tail` (the call a body leaves by, printed `return
f(...);`, or as a `goto` where that cannot be written; under the name the body prints: a
stub's, a function's, or `sub_0x...` for an address with none), `virtual` (a dispatch,
named by its selector as printed: `build`, `sel_0xf0a`, a getter `field`, a setter
`field=`), `runtime` (a call into the VM runtime through the CallToRuntime stub, named
`runtime_0x470` by the Thread slot its entry is read from) or `indirect` (a call through a
value, named by the expression it calls, or by its register in a body printed flat). An
entry whose callee is a code range in this binary also has its `va`, the address `lift`
and `disasm` take; a virtual or indirect one has none. A call printed with its arguments
cut, `Positioned.directional(...)`, counts like any other.

`strings` has one entry per pool slot the body prints a String from: `text`, the
literal as the body prints it, and `pool`, the slot's offset as `xrefs <path> pool`
takes it. A String the lifter loaded but no line prints is not listed.

```
$ jadart lift libapp.so benchFetchToken -j | jq -c '.functions[0] | {calls, strings}'
{"calls":[{"name":"InitAsync","kind":"stub","va":1406556}, ...
{"name":"_interpolate@0150898","kind":"direct","va":1298772}],
"strings":[{"text":"\"FLUBENCH{async_marker}:\"","pool":"0x96f8"}]}
```

Names and strings are the very text `body` prints, escaped and cut by the same code, so a
name from the binary is never printed two ways. Neither list can outgrow the body: an
entry is a callee or a slot that a line of `body` prints, and repeats only raise
`count`. A body printed flat, because it was too deep to structure, still has both
fields, read off its rows. `decompile -j` prints classes, not functions, and has neither
field; `jadart.decompile()` has both.

### xrefs now answers for functions too

Explicit kinds are supported for strings, pool entries, and functions:

```text
jadart xrefs libapp.so string <pattern>
jadart xrefs libapp.so string <pattern> --exact
jadart xrefs libapp.so pool <offset>
jadart xrefs libapp.so function <name-or-address>
jadart xrefs libapp.so string <pattern> --class <Class>

jadart xrefs libapp.so string sourdough
jadart xrefs libapp.so string sourdough --exact
jadart xrefs libapp.so pool 0xb618
jadart xrefs libapp.so function Licence.check
jadart xrefs libapp.so function 0x1a2b40
jadart xrefs libapp.so string sourdough --class Licence
```

`jadart xrefs` used to resolve ObjectPool entries only. On the clean fixture that is 312
pool references against **34,979 direct calls**, so it answered about one call site in a
hundred. It now also takes a function name or address and reports its call sites, the way
r2 spells `axt`:

```
$ jadart xrefs libapp.so benchWithdraw
// resolved as function
// benchWithdraw  0x1eebac
  1 direct call site
    0x1ee830       428 bytes  ::.benchRunAll
```

A string or pool entry can match and still have no load in the code that the scan sees,
when a closure or a value built at runtime reaches it. Those are not listed with the
others, and not dropped either: the text output ends with how many there are, `-j` lists
them under `"unloaded"`, and a pattern that matches only such entries says so and exits 0.

### The call graph around a function, and one function's blocks

`--graph` turns `xrefs ... function` into a graph: the function, what calls it and what it
calls, `--depth N` levels out (1 to 6, default 1), `--direction callers|callees|both`.
`-j` gives `nodes` and `edges` with a `kind` of `direct`, `pool` or `virtual`; `--dot`
writes Graphviz, with node ids that are addresses and names only in quoted labels. A
virtual edge is a call that may land there, drawn dashed. The graph stops at 200 nodes
(`-n` changes it, `-n 0` for all) and says what it left out; `--whole` writes every
function, 8194 nodes and 47358 edges on the clean fixture, in 0.8 s. The kind has to be
written: `xrefs FILE NAME --graph` is refused.

```
$ jadart xrefs libapp.so function benchFetchToken --graph
// call graph around benchFetchToken  depth 1, both directions: 8 functions, 7 calls
...
0x1ee7b8   -> 0x157418   direct   benchFetchToken -> _iso_stub_AwaitStub
0x1ee7b8   -> 0x15765c   direct   benchFetchToken -> _iso_stub_InitAsyncStub
...
$ jadart xrefs libapp.so function benchRunAll --depth 2 --dot | dot -Tsvg > calls.svg
```

`disasm --graph` (or `--dot`) prints the blocks the lifter builds for one function, each
with its start, end and instruction count, and the edges between them: `fall`, `taken`
for the arm a conditional branches to, `jump`:

```
$ jadart disasm libapp.so benchComputeChecksum --graph
// benchComputeChecksum  @ 0x1eecc0  9 blocks, 10 edges
  0x1eecc0..0x1eece4     9  -> fall 0x1eece4
  0x1eecf0..0x1eecf8     2  -> taken 0x1eed40  fall 0x1eecf8
  ...
```

### ffi: where the Dart stops being the answer

Some apps put nothing interesting in Dart at all. BrunnerCTF 2025's "Brod and Co." is one:
the flag is not in the snapshot, it is inside an 18KB `libnative.so` the app reaches over
FFI, and the Dart half is a map to it rather than the answer. Jadart already recovered
every piece of that map, the library name from `strings`, the reading code from `xrefs`,
the looked-up symbols from `lift`, and made the analyst assemble it. `jadart ffi` puts the
three on one page (this output is from 1.1.0, and cut at the `...`):

```
$ jadart ffi libapp.so
// jadart FFI boundary  (epoch objectheader-3.8, dart 3.8.1)
// shared-object names in the ObjectPool, and the code that reads them

libnative.so   pool_0xd650
  initialize  0x31cbf0  476 bytes
      var t2 = lookup(pool_0xd658, t0, "process_data_complete");
      var t5 = lookup(pool_0xd670, THR.field_0x68.field_0x13b9, "get_client_version");
      printToConsole("Native library loaded successfully");
      printToConsole("Main function: process_data_complete");
      printToConsole("VULNERABILITIES ACTIVE: Buffer overflow, weak crypto, format string");
  ...
  _open@9050071  0x31cf50  136 bytes
      pool_0xd6d8.field_0x8("libnative.so", NULL);
```

`nm -D` on that `libnative.so` exports both names, and `process_data_complete` is the one
the challenge turns on. `--full` prints the whole lifted body of each function instead of
only the lines carrying a literal.

What the command does NOT claim is that anything was loaded. It classifies a pool literal
by its **filename shape** (`.so`, `.dylib`, `.dll`, a path into a `.framework`) and
reports which code reads it. That a `DynamicLibrary.open` was the reader is a separate
fact, and where Jadart can see it, it is visible in the lifted line rather than asserted in
the header. A binary with no such literal is refused outright, with the reason:

```
$ jadart ffi libapp.so
jadart: no shared-object name in the ObjectPool, so nothing here says this snapshot
reaches native code. That is evidence, not proof: a name built at runtime, or passed in
from the Java side, leaves no literal to find
```

### behavior: what the app does, by category

A security review starts with a short list of questions. Does the app talk to the
network, and does it check certificates? Does it store secrets, read the clipboard, open
a WebView, call into native code, ask for location or the camera? Each answer was already
in Jadart, spread over `classes`, `strings`, `xrefs` and `ffi`. `jadart behavior` asks
them all at once:

```
$ jadart behavior libapp.so
// jadart behavior  (epoch objectheader-3.12, dart 3.12.2)
// library code by category, and who calls it from outside Dart and Flutter
// the app's own code: package:flubench_corpus/, where the top-level main is declared

network   sockets, HTTP and WebSocket clients and servers
  dart:io  8 functions  _InternetAddress 8
  no call or reference from outside Dart, Flutter and its own libraries
...
base64   base64 codecs, which also turn stored bytes into keys at runtime
  dart:convert  16 functions  Base64Codec 4, Base64Decoder 1, Base64Encoder 1, ...
  Base64Codec.decode  0x1eeb00
    app
      0x1ee9f0  benchDecodeFlag  package:flubench_corpus/constructs.dart  call at 0x1eea10
```

Each category says which of its libraries is linked in, then who calls into them from
outside Dart, Flutter and the category's own packages, so `dio` calling `dart:_http` is
not a line, but code calling `dio` is. The callers come in two groups. **app** is the
package of the one library that declares a top-level `main`, the entry point the snapshot
keeps for every app; **other packages** is everything else, plugins and dependencies,
grouped by library. Where no function row the snapshot places carries a top-level
`main`, no caller is called the app's.

Each caller line gives the address of the instruction, the place for a breakpoint or a
Frida hook, and says what it is:

- `call at` is a `bl` to the function.
- `loads a reference at` is a load of the function out of the object pool: a tear-off
  or a closure's function, which may be called later or never. It is matched by the
  pool slot's own object, not by its name, which many functions share.
- `virtual call at` is a dispatch whose table rows, named and nameless, all hold this one
  function. On the binaries tried so far none qualifies, since nameless rows share almost
  every selector offset, so virtual calls are declined rather than guessed.

`--full` lists every function a category found rather than a count per class, and `-j`
gives the same report as JSON.

The categories are data, not code: `jadart/behavior.json` names each library by its URI,
the classes and functions that count, and the API reference that says what they do. It
matches exact library URIs and class names, never a substring of a name, so a class
called `NetworkImage` does not make an app a network client.

What it cannot see, it says. A caller whose code the snapshot links to no library is
counted, with how many of those carry a name, and placed nowhere. On an `--obfuscate`
build the package URIs are renamed, and most code has no Function object left, so no
class and no library: `dart:io` still names `File` and `Directory`, but nothing links
their code to them. The report prints "no function the snapshot places in its
libraries" rather than "absent", and ends with the count of what it could not name:

```
// 7865 of 8188 functions have neither a name nor a library, so no category, dart: ones
// included, can claim them or rule them out

// 13 library URIs are renamed (not dart:, package: or file:), as an --obfuscate build
// leaves them, so no package list can match the functions declared in them
```

### Virtual calls are resolved, not just labelled

Call edges come in three kinds and only the first is a plain `bl`: direct (34,979 sites on
the clean fixture), indirect through a register (5,370), and pool-mediated (312, a
function torn out of the pool and called later). The indirect ones are where a Dart image
differs most from native code, and they are not left as "indirect": a virtual call goes
through the dispatch-table register, and the serialized dispatch table says which classes
implement that selector. So **58% of indirect sites (3,095) resolve to a concrete set of
possible targets**, and the rest are counted as opaque, which is what a closure call
through a captured context genuinely is.

```
$ jadart xrefs libapp.so function createElement
// createElement  0x235e18
  13 virtual call sites  (one of 18 implementations of this selector)
    0x190a64       636 bytes  AttributedString.+
    ...
```

`overloads` is the honest part. One implementation means the site can only land here and
the edge is as good as a direct call; eighteen means this is one candidate and the
receiver's runtime class decides. Direct and virtual edges never merge, because one
`toString` site would otherwise add eighty-odd edges indistinguishable from real calls.

**A subtlety worth recording.** `row = cid + selector_offset` is a packing, not a matrix:
two different (class, selector) pairs legitimately share a row. Walking every class id at
one offset therefore returns real implementations mixed with unrelated collisions, and
taken raw the median selector came back with **370** targets, which is nonsense for a
method a few dozen classes override. The filter is the one Tier 3.4 already trusts for
naming: every real implementation carries the same method name, so the modal name is the
selector. That takes the median to 4 and `toString` from 649 candidates to 82.

Which means the pass needs names, so on an `--obfuscate` build it collapses on its own.
Feeding it `--sigs` composes the two features: on the 24hCTF binary, functions reachable
through a resolved virtual call go from **19 to 729** (measured at 1.1.0).

## Many commands on one binary

`jadart serve` reads a binary once and answers commands about it over a socket. The
socket has to be in a directory only you can write:

```bash
mkdir -m 700 -p ~/.jadart
jadart serve libapp.so --socket ~/.jadart/s &
jadart --server ~/.jadart/s lift libapp.so benchWithdraw
```

The binary is named in every command, as without a server. `JADART_SERVER` can hold the
socket path instead of the flag. The socket is removed when the server stops.

## Exit codes

Exit code is `0` on success, `1` when nothing in the binary matched what you asked for or
an acceptance gate failed, `2` when the input will not parse or the command line is wrong,
`3` when jadart itself has a bug, which is never your file's fault, and `130` when
interrupted. A miss is `1`, not `2`: the file was fine and the name is not in it. With
`-j` the error is JSON too, so you never have to parse stderr.

## Taking the names into IDA, Ghidra, radare2 and Frida

`jadart symbols` gives every code range the addresses another tool needs, and writes a
script that applies the names inside it.

```bash
jadart symbols app.apk                       # a table: va, file offset, size, entry, name
jadart symbols app.apk --format r2 > a.r2    # radare2 script
jadart symbols app.apk --format ghidra > a.py
jadart symbols app.apk --format ida > a.py
jadart symbols app.apk -j                    # the same as JSON, for your own tooling
```

```
r2 -i a.r2 libapp.so                                 # radare2
pyghidraRun -H proj p -import libapp.so -postScript a.py   # Ghidra 12 (11 and older: analyzeHeadless)
idat -A -S"a.py --exit" libapp.so                    # IDA, or File > Script file
```

**Addresses come from the export, not from `.text`.** Every offset in a script is relative
to `_kDartIsolateSnapshotInstructions` (`_kDartSnapshotText` from Dart 3.13 on), so a
rebased load lines up on its own: an ELF loaded at its own base, the same file at `-B
0x7000000000`, and a Ghidra import with `-loader-imagebase` all land on the same
instruction. `.text` would not, because it also holds the VM instructions image in front
of the isolate one; on the clean fixture that is 0x16a80 bytes, so a `.text`-relative
address is inside a different function. The `va` and `file_offset` columns are absolute,
and the rule is printed above the table.

**A script refuses a binary it was not made for.** Each one resolves the anchor, checks its
size and then the bytes of three known functions, and applies nothing at all on a mismatch.
Running the clean fixture's script against the obfuscated build stops with
`is not 1833776 bytes, wrong binary, nothing applied`; flipping a single byte inside a
checked function stops it too.

**Ranges are bounded, not guessed.** The snapshot knows where every function starts and
ends, which an analyser does not: a Dart range often ends in a call to a stub that never
returns, so analysis runs on into the next function. On the clean fixture's 8194 ranges:

| radare2 on the clean fixture | starts found | runs past its range | body shorter | never found |
|---|---|---|---|---|
| `aaa` alone | 6707 | 652 | 40 | 1487 |
| this script | 8194 | 0 | 65 | 0 |

Every range is found and none runs past its end. The 65 shorter bodies are ones radare2
ends at a return it can see; the range is still flagged from its start, and the code in
between is not attributed to the wrong function. That holds on a fresh session, after a
full `aaa`, and when the script is applied twice. Ghidra and IDA are bounded the same way:
Ghidra gives 8194 functions with the exact recorded body.

**Where calls actually enter.** A Code object with a monomorphic entry does not start where
its range starts: the range opens on the switchable-call miss handler, and calls land 24
bytes in on arm64. Those 78 ranges (clean fixture; 83 on iOS) get a second label at the
real entry, and the plate comment says so. Every one of them has the miss handler's
`br x16` at +4, which is what makes it checkable rather than assumed.

Names are reduced to `[A-Za-z0-9_]` plus the address, so they are unique and cannot be
read as anything else by a tool that takes a name on a command line. The Dart name as
written travels as a base64 comment, and anything invisible in it (a bidi override, a zero
width character, a newline) is escaped to `\uXXXX` rather than rendered. A name longer
than 200 characters is cut there and ends in `\... (N chars)`, N its whole length. `-j`
keeps names as written, with `name`, `owner` and `library` cut at 200 characters,
`qualified` the two cut ones joined, and each whole length under `cut`.

### hook: a Frida script on the right address, reading the right registers

```bash
jadart hook app.apk Vault.unlock > hook.js
frida -U -p $(pidof com.example.app) -l hook.js
```

The script waits for `libapp.so` with `Process.attachModuleObserver`, resolves the anchor
as an export, checks the bytes, and attaches at the entry calls actually land on. It only
logs: `onEnter` and `onLeave` print, and nothing is written to the process.

**It reads arguments where this Dart release puts them.** From Dart 3.4 the fixed
parameters of most functions arrive in `x1, x2, x3, x5, x6, x7`, with the receiver first;
before 3.4, and for closures, tear-offs, `dyn:` forwarders, dispatchers, method extractors,
FFI trampolines, field initializers and irregexp functions in every release, they are on
the Dart stack at `x15`, **last argument first**. The snapshot pins the release and the
function kind, so the script picks the source rather than guessing, and prints the stack
slots either way because whether the global type flow analysis kept a particular function
on the stack is not recorded in the snapshot.

Values print raw, with both readings where the snapshot cannot settle it: an even word is
a Smi or an unboxed int and is shown as both, `x22` is named as null, and an odd word is
named as an object only when it lies in the compressed heap (its upper half matches `x28`)
and its header's class id is one the snapshot has a class for.

On a live app, hooking `FlagGate.open` in a small CTF build logs the receiver in `x1` and
the submitted string in `x2` as `_OneByteString`, and `FlagGate.accepts` returning a `Bool`.

Android arm64 only, and it says so rather than emitting a script for a target whose
convention it has not established.

**What was run against the real tool.** The radare2 script was applied in radare2 6.0.9 and
the Ghidra script imported and run headless under Ghidra 12.1.4. IDA was not available
here, so its script was checked against a model of the IDA API over the real file bytes,
and its header says so.

## Naming library code that was obfuscated away

On an ordinary build Jadart reads **83.6%** of function names straight out of the snapshot
(6,849 of the clean fixture's 8,194). A `--obfuscate` build collapses that to **2.9%**
(238 of 8,188), because Dart's obfuscator renames dart:core and the Flutter framework too:
`toRadixString` and `padLeft` are not hidden in the file, they are absent from it. No
parser recovers them.

The code, however, is the same code every app of that Dart release ships. So the names can
come from a reference build where they survived. That is what `jadart signatures` builds
and `--sigs` applies. The idea is Ghidra's Function ID, adapted rather than copied: hash
each function with its operands masked, then disambiguate what is left using the call
graph and mark undiscriminating entries so they never match.

```bash
# build a library from normal builds of the same Dart release
jadart signatures corpus/3.3.4/libapp.so corpus/3.2.6/libapp.so corpus/3.4.4/libapp.so \
       -o dart33.sig

# apply it to an obfuscated app
jadart lift TheTimer.apk 0x739c8 --sigs dart33.sig
```

This output predates the change that labels an unnamed range by its virtual address, so
the `sub_0x` numbers in the left column are pc_offsets.

```
  while (true) {                          |    while (true) {
    if (x5 < x3) {                        |      if (x5 < x3) {
      x2.sel_m0x1(x5);                    |        x2.sel_m0x1(x5);
      x1.sel_m0x1(x5);                    |        x1.sel_m0x1(x5);
      sub_0x24860(...);                   |        _toPow2String~(...);
      sub_0x1cad5c(...);                  |        padLeft~(...);
```

**Where it departs from a direct port.** Ghidra masks constant operands because it
cannot say what they mean. We can: an arm64 Dart function reaches its constants through
the object pool, and Jadart already resolves that offset to the string or function it
names. So a masked immediate becomes a *resolved referent*, `[PP:"time of request: "]`.
String literals survive obfuscation untouched, which makes them the strongest signal
available on exactly the builds that need it most.

**Measured**, on an application in no reference, with ground truth for every function:

| | matched | precision |
|---|---|---|
| three references, unseen app | 4440 | **99.3%** |
| ...of those, `context` level | 4297 | 99.4% |
| ...`pool` level | 81 | 93.8% |
| ...`shape` level | 62 | 96.8% |
| one reference only | 4087 | 99.1% |
| reference 3.12.2, target 3.10.9 | 3457 | 98.8% |

Cross-version holding at ~99% means one library covers a range of releases, not one per
release. On the obfuscated 24hCTF binary the effect is 204 named ranges becoming **4354**,
2.2% to 47.3% (measured at 1.1.0).

**Two rules keep it honest.**

A matched name ends in `~`, always. It was inferred from a different binary and is right
about 99% of the time rather than always; a name without the mark was read out of this
binary and is a fact. A recovered name always wins over a matched one.

A shape that two functions share names nothing and is dropped, which is the reason to pass
several references: one build cannot disagree with itself. Three references drop 1251
shapes on that ground. Two classes are excluded outright, the way Ghidra's Auto Fail
excludes known-undiscriminating entries: dart:core's native-call thunks, which are
generated from one template and differ only in a pool slot the runtime patches to null,
and the `dyn:` invocation forwarders, where `dyn:+` and `dyn:-` collide even inside a
single reference build.

**What it will never do** is name the app's own code, which appears in no reference. That
is the useful half of the split: after a match pass, what is still anonymous is the part
somebody wrote. On the CTF binary the flag builder and its XOR routine both correctly come
back unnamed.

## What changed between two builds

`jadart diff OLD NEW` matches the functions of two builds of one app and sorts each
pair into unchanged, unchanged by position, changed or undecided, then lists the
functions only OLD has and the ones only NEW has. Addresses, pool offsets and
`sub_0x...` names all move when one function grows by an instruction, so the code is
compared with what moves taken out: a call is the function it reaches, a pool load is
what the slot holds, a static field is the field and what it starts with. A rebuild
that only moved things reports nothing.

```
$ jadart diff clean/lib/arm64-v8a/libapp.so obf/lib/arm64-v8a/libapp.so \
    -f benchFetch --only position
// names are obfuscated in new: matched by code, never by a name alone
// the two vm snapshots differ, so an object only they hold is never shown equal, a runtime stub with the same place and instructions apart: a function that loads one is listed undecided
// old  clean/lib/arm64-v8a/libapp.so  Dart 3.12.2  8194 functions
// new  obf/lib/arm64-v8a/libapp.so  Dart 3.12.2  8188 functions
// matched 7505  unchanged 5061  unchanged by position 1554  changed 47  undecided 843  removed 65  added 61  look-alike 624 old, 622 new in 333 groups
// matched by name 301, shape 5722, callsite 1366, owner 116
// changed in code 0, call 0, pool 47, static 0
// undecided in call 422, pool 372, static 49
// dispatch table: 29190 entries, 27417 hold the same function, 2 another, 1771 not shown either way  (first entry 9814: _ZoomExitTransition.createState -> sub_0x19e634). A call through the table is compared by the offset it carries, not by what the table holds there: an unchanged function can reach other code through an entry that is not the same
// strings: 6227 removed, 3262 added  (first removed "#action#initializer", added "ADb")
unchanged by position 1
the same instructions, resting on a class or field taken by where it sits: not counted unchanged
old            new               size  rests on                 by        name
0x1ee7b8       0x25fbbc           120  class id                 shape     benchFetchToken -> sub_0x25fbbc
// unchanged by position 1554: the same instructions, resting on what no name and no matched function identifies, 1461 on a class taken by its class id, 100 on a class taken as the superclass of a pair, 125 on a field taken by its offset. Class ids shift between versions of an app, so these are unchanged only where the two builds number their classes alike
```

That is the clean fixture against the obfuscated build of the same source: nothing in
the second has a name, 7505 of 8194 functions are paired anyway, and `benchFetchToken`
is at `0x25fbbc` there with the same instructions. It holds a class of the app, which
the obfuscated build does not name, so the class is taken by its id and the result
says so.

What the words mean:

- The same function: a qualified name each build has once, else code that one
  function on each side has, else where it sits (the same call site of a pair with the
  same code, the same owner, the same dispatch table entries). The `by` column says
  which. Identical code that nothing pairs is a look-alike group, counted and not
  paired.
- `unchanged` is proven: the same instructions, and every direct call, pool slot and
  static field in them shown to be the same thing in both builds. A call through the
  dispatch table is compared by the offset it carries and not by what the table
  holds there: see the `dispatch table` line below.
- `unchanged by position` is the same instructions where that proof goes through a
  class or a field no name and no matched function identifies, taken by its class id,
  as the superclass of a pair, or by its offset or order in a class. `rests on` names
  which. Two builds of one source number their classes alike, so there it is as good
  as unchanged. Two versions of an app need not: a class added in front of others
  moves their ids, so across versions read it as not known. The last line of the
  output counts these by what they rest on.
- `changed` is a difference that was read: other instructions (`code`), or the same
  instructions reaching another function (`call`), holding another constant (`pool`)
  or reading another static field or one that starts with another value (`static`).
  Only a pair made by name or by code is ever changed.
- `undecided` is the rest: the same instructions with something in them that could be
  shown neither the same nor another. It is not a quieter `changed` and not a weaker
  `unchanged`; read the function before you lean on it either way.
- `removed` and `added` have no partner. A function with no name whose instructions
  changed shows as one of each.

A number inside an instruction (a class id, a dispatch table offset, a field offset)
is compared as that number. A new release of Dart or of the framework renumbers them,
so across releases many functions are `code` for that reason alone.

The `dispatch table` line compares the two tables entry by entry: how many entries
hold the same function, how many another, how many could not be shown either way,
and the first that holds another. A virtual call is unchanged where its offset is,
so where the line counts an entry that holds another function, an unchanged caller
can reach other code through it. Which calls reach which entry is not worked out.
Between a clean and an obfuscated build of one source it counts the classes whose
ids moved.

A function that uses the pool register for anything but a pool load (copies it,
stores it, writes it) is undecided, never unchanged: what it reads from the pool
cannot be seen. A constant is compared with everything it holds, and that takes in
what the VM keeps in it for itself: the stub that tests a type, a cached hash. Where
one of those is another and nothing else is, the function that loads the constant is
undecided, not changed: both are made from class ids, which two builds need not
number alike. Two files with the same snapshot are reported as the same snapshot;
what else two APKs hold is not compared.

`-f STR` narrows by name, `--only
changed|undecided|added|removed|unchanged|position|lookalike` picks one list
(`unchanged` and `position` are where a function of OLD went in NEW, which names an
obfuscated build from a clean one of the same source), `-n` bounds each list, and
`--body` prints a unified diff of the two tier 3 bodies of the first 5 changed
functions listed. `-j` carries the same rows with `pc_offset`, `va` and `size` for both
sides, `reasons` and `matched_by` for each changed or undecided pair, and `basis` for
each unchanged one: `["proof"]`, or the places an unchanged by position pair rests on.
`dispatch_table` holds the counts of the table line, its first differing entry, and
under `compares` what the counts are not: a call through the table is compared by
the offset it carries, not by what the table holds there.
arm64 only. DESIGN.md section 14 states the rules exactly.

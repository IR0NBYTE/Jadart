<h1 align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/logo/jadart-logo-dark.png"><img src="docs/logo/jadart-logo.png" alt="Jadart" width="600"></picture></h1>

[![licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)
[![python: 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](#install)
[![tests: 1405](https://img.shields.io/badge/tests-1405-brightgreen.svg)](#tests)

**A Flutter decompiler.** Point it at an APK and get back a class tree, method bodies as
pseudo-Dart, the string pool, embedded data tables, and the source names of virtual calls.

It is for reverse engineers, security reviewers, and anyone auditing a shipped Flutter app
who has a stripped `libapp.so` and needs more than ARM64 assembly.

Flutter compiles Dart ahead of time. There is no bytecode and no reflection metadata, so
teams ship banking, fintech, health and identity logic on the assumption that AOT hides it.
It does not: the snapshot still carries much of the structure of the program, and the rest
is in the compiled code.

**The rule that shapes everything here: Jadart never prints a confident guess.** An
instruction it does not model prints as assembly. A call argument it cannot reconstruct
prints `(...)`. A field whose name is not in the binary prints `field_0x8`. A Dart release
whose format is not registered raises a typed error instead of parsing with a grammar that
might be wrong. Gaps are visible on purpose, because a plausible wrong answer is worse than
a marked absence.

## Showcase

<table>
<tr><th>original Dart</th><th><code>jadart decompile libapp.so LicenseVault</code></th></tr>
<tr><td>

```dart
class LicenseVault {
  int balance = 1000;

  bool withdraw(int amount) {
    if (amount > balance) return false;
    balance -= amount;
    return true;
  }

  int checksum(List<int> data) {
    int acc = 0;
    for (int i = 0;
         i < data.length; i++) {
      acc = (acc * 31 + data[i])
            & 0xffffffff;
    }
    return acc;
  }

  String classify(int score) {
    if (score < 0) return 'invalid';
    if (score < 40) return 'weak';
    if (score < 80) return 'fair';
    return 'strong';
  }
}
```

</td><td>

```dart
class LicenseVault {

  withdraw() {
    if (this.field_0x8 < 0xfa) {
      return false;
    } else {
      this.field_0x8 -= 250;
      return true;
    }
  }
  checksum(a1) {
    var t0 = 0;
    var t1 = a1.field_0xc;
    var t3 = a1.field_0xc.field_0x8
             .toSigned(32) >> 1;
    var t4 = 0;
    while (true) {
      if (t4 >= t3) break;
      t0 = ((t0 * 31 & 0xffffffff)
            + (t1[t4] & 0xffffffff))
           .toUnsigned(32) & 0xffffffff;
      t4 += 1;
    }
    return t0;
  }
  classify(a1) {
    if ((a1 >> 63) & 1 != 0) {
      return "invalid";
    } else {
      if (a1 < 0x28) {
        return "weak";
      } else {
        if (a1 < 0x50) {
          return "fair";
        } else {
          return "strong";
        }
      }
    }
  }
}
```

</td></tr></table>

Each one shows a real property of the format:

- The string literals come back verbatim. `--obfuscate` does not encrypt them.
- `balance` renders as `this.field_0x8`, because THIS field's `Field` object did not
  survive: the string `balance` is not in the binary at all. Some fields do survive with
  their offsets and those are printed by name; see [Limits](#limits) for which and how many.
- `withdraw`'s parameter shows up as the constant `250`. The program's only call is
  `_vault.withdraw(250)`, so that is what the compiled code contains, and `withdraw()`
  lists no argument because the body never reads one. Jadart shows you the compiled
  program, not the source you wish it were.
- `score` is `a1`: the argument register it arrived in, x2, counted from the receiver's
  slot, which is also its position in a call's printed list. The body reads it before
  writing it, so it is an argument by the calling convention the call sites are already
  read with. Its Dart name and type are not in the binary, so neither is invented.
- The comparison flipped: `amount > balance` compiled to `balance < 250`, and Jadart
  prints what the branch actually tests.
- A `t` name is a value the lifter proved and an `a` name is an argument still holding
  what the function was entered with; a bare `x2` is one it could not prove, and 4.5% of
  the clean fixture's lifted lines still carry one. Nothing is spelled better than it is
  known.

## How it fits together

```mermaid
flowchart LR
  A["APK / IPA / .so"] --> B["container<br/>ELF · Mach-O"]
  B --> C["snapshot header<br/>version hash → format epoch"]
  C -->|unknown epoch| X["typed refusal"]
  C --> D["cluster walk<br/>alloc → fill"]
  D --> E["object graph<br/>classes · functions · strings · const data"]
  E --> F["Tier 0<br/>class tree"]
  E --> G["disassembly<br/>Tier 1"]
  G --> H["CFG → structure<br/>Tier 2"]
  H --> I["expression lifting<br/>Tier 3"]
  E --> J["dispatch table<br/>selector names"]
  I --> K["pseudo-Dart"]
  J --> K
```

New to the format? [docs/how-flutter-works.md](docs/how-flutter-works.md) explains what a
Flutter app actually is on disk, how Dart gets compiled into it, and why that makes it hard
to read. [HOW-IT-WORKS.md](HOW-IT-WORKS.md) then walks the whole pipeline above end to end.

## Install

```bash
git clone https://github.com/IR0NBYTE/Jadart.git
pip install './Jadart/framework[disasm]'   # capstone is optional; the snapshot layer works without it
```

Python 3.9 or newer. The snapshot layer has no dependencies at all; `[disasm]` pulls in
capstone for the instruction-level commands.

## Quickstart

```bash
jadart info app.apk                        # is this Flutter, and is the format supported?
jadart verify app.apk                      # byte-exact gates: did the parse really work?
jadart classes app.apk -f Vault            # Tier 0 class, method and field tree
jadart decompile app.apk LicenseVault      # a whole class, as pseudo-Dart
jadart lift app.apk withdraw               # one function
jadart strings app.apk -g password         # the identifier and literal pool
jadart constants app.apk                   # embedded data tables, elements and all
jadart constants app.apk @0xb9b0           # the one table a body names, whole
jadart xrefs app.apk "some literal"        # who references it
jadart export app.apk -o out/              # the whole browsable tree on disk
jadart export app.apk -o out/ --dart       # the same, spelled so that it parses as Dart
jadart symbols app.apk --format r2         # name every function in radare2 (also ida, ghidra)
jadart hook app.apk Vault.unlock           # a Frida script that logs that function's calls
jadart serve app.apk --socket ~/.jadart/s  # keep it loaded: later calls take a tenth
jadart diff old.apk new.apk                # what an update added, removed and changed
jadart behavior app.apk                    # sockets, crypto, files and who calls them
```

It takes an APK, a directory or a bare `libapp.so`. You do not unzip anything first, and
iOS builds work the same way (see [platform support](#platform-and-version-support)).

`-j` gives JSON on any command, errors included, so a caller never parses stderr.
It is one document on one line when stdout is a pipe or a file, which is how a script or
an agent reads it, and indented by two spaces only when stdout is a terminal. The value
is the same either way.
Exit code is `0` on success, `1` when nothing in the binary matched what you asked for
or an acceptance gate failed, `2` when the input will not parse or the command line is
wrong, `3` when jadart itself has a bug, which is never your file's fault, and `130`
when interrupted.

Full walkthroughs: [docs/usage.md](docs/usage.md). Per-command help: `jadart <cmd> --help`.

## What it recovers, tier by tier

| tier | what you get | honest fallback |
|------|--------------|-----------------|
| 0 | class / method / field skeleton with the resolved superclass hierarchy (`FluBenchApp extends StatelessWidget`). 2231 named classes, 6730 members, 9013 strings on the clean corpus | classes whose names were stripped keep their structure |
| 1 | per-function arm64, x86_64 or arm32 with direct call targets named and ObjectPool constants resolved to their string or function, including far pool loads (`add xD, x27, #hi; ldr [xD, #lo]`) | unresolved pool slots print their raw offset |
| 2 | `if`/`else` and loops reconstructed as pseudo-Dart from the CFG, using forward and post-dominators, plus a Cifuentes follow node for the 38.5% of conditionals whose arms each end in their own `return` and so post-dominate at the virtual exit | 423 of the clean fixture's 8,194 functions (5.2%) print at least one `goto`, and 201 (2.5%) hold a region that is genuinely irreducible, where no `goto`-free rendering exists at all. `tools/cfgcheck.py` reads the structured tree back as a program and checks, for every block in the image, that the rendering claims exactly the successors the CFG has |
| 3 | expressions, by abstract interpretation over the register file: field load/store, arithmetic, `bool`/`null`/int constants, element access, compound `-=`, `return <expr>`, and scalar floating point (including int-to-double and double-to-int conversions, and `math.max`) | any instruction the lifter doesn't model prints as the machine's own line |
| 3.1 | call arguments from the callee's register arity, read at the target address and so not dependent on the callee having a recovered name (`benchWithdraw(t9, (t4.toSigned(32) >> 1) ~/ 2)`). A call whose result is read gets that result named, so the value can be followed to its use. The function being lifted is read the same way: an argument register its body reads before writing is named by its slot, `a1`, and the signature lists them, `checksum(a1)`, which leaves 8,043 of the clean fixture's 177,590 lines carrying a bare register | the stack convention, an arguments descriptor, and a target outside the image print `(...)` rather than a guess, at the call and in the signature alike |
| 3.2 | VM runtime stubs rendered as source operations: `throw`, `throw NullCastError()`, `new List()`. A stub is identified by its index in the snapshot's object-store roots, so this works on a plain `--release` build, which keeps no symbol and no `Function` for one: 85 stubs named on the clean fixture. A `Class` owns exactly one kind of code, its own allocation stub, so the `bl` that allocated a value says which class it is: every one of the clean fixture's 7,308 `new` sites prints a class. A closure allocation prints the function it runs and the context it captured, `new Closure(sub_0x1eec70, t0)`, each where the rows prove it and `...` where they do not: all 946 on the clean fixture print the function and 919 the context. An `await` prints as one, `var t5 = await t4;`, and an async function's branch to its return stub as `return v;`. Through Dart 3.12 the roots stop short of the stubs behind those, and each takes its name from the vm snapshot's copy of the same code, on the releases whose stub list was checked on a real build: 40 awaits and 77 returns on the clean fixture, none left as an address. Pure machinery is stripped so it never reaches output: frame setup, the stack-overflow check, the write barrier, type tests, and the Smi box-or-tag idiom, which surfaces as a bogus `if (x != x)` if you leave it in | anything else stays a named `bl` |
| 3.3 | virtual and interface calls attributed to a receiver plus a stable selector offset, `x1.sel_0xb34(...)`. 3,325 of the clean fixture's 3,333 dispatch sites recover both (99.8%) | the rest print `sel_0x49df(args);   // virtual dispatch` with no receiver, or `dispatch(args)` where the offset was not read either |
| 3.4 | that offset resolved to a **source selector name**: `x2.toString()`, `x2.addListener(...)`. 136 selectors on the clean fixture, naming 1,744 of its 3,333 dispatch sites (52.3%) | names need two agreeing classes, an untied vote AND an offset no other function is known to be placed at, so the rest keep `sel_0x<off>` |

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


## Platform and version support

| target | container | pointers | status |
|---|---|---|---|
| Android arm64 | ELF64 | compressed | supported, every applicable Tier-A gate |
| x86_64 (emulator, desktop) | ELF64 | compressed | supported at every tier; `diff` and `hook` are arm64 only |
| iOS / macOS arm64 | Mach-O 64 | uncompressed | supported, every applicable Tier-A gate |
| Android arm32 (`armeabi-v7a`) | ELF32 | uncompressed | Tiers 1 and 2 decode; Tier 3 refuses |

**Twenty registered format epochs**, Dart 2.19 through 3.14.3, across sixteen
grammar families. Three were registered from beta builds, because Flutter's beta channel
pins a Dart release of its own and an app published from it carries that hash forever. An
unregistered release fails loud with the hash and the command that would identify it.

Dart 3.13 and 3.14 are the newest, and each is registered for 64-bit compressed
pointers only. That is the target of the one binary there was to gate each on, an
Android arm64 build; a 3.13 or 3.14 build for iOS or arm32 is refused by name until one
has been through `verify`.

Detail and reasoning: [docs/support.md](docs/support.md).

## How fast

Every command is a fresh process that parses the snapshot from scratch, so these are the
prices a script or an agent pays per call, not warm numbers. `jadart serve` is how not to
pay them twice on one binary: [many questions about one
binary](#many-questions-about-one-binary).

<!-- bench:start -->
| workload | what it does | median | peak RSS |
|---|---|---|---|
| `info` | header and epoch only | 0.05 s | 28 MB |
| `classes` | Tier 0 skeleton (snapshot layer only) | 0.13 s | 47 MB |
| `strings` | the identifier pool | 0.11 s | 42 MB |
| `functions` | the call graph over the whole image | 0.59 s | 78 MB |
| `xrefs` | who loads this string | 0.19 s | 57 MB |
| `export` | Tier 3 source tree for the whole binary | 4.72 s | 80 MB |
| `exportobf` | the same on an --obfuscate build | 4.25 s | 67 MB |
| `lift` | Tier 3 for every code range, digest included | 23.73 s | 113 MB |

Median of 7 fresh processes on the FluBench fixtures (clean 3.1 MB, obf 2.6 MB), Apple M4
Max, Python 3.14.7, jadart 1.5.0, taken 2026-12-15 with `tools/bench.py --baseline`.

`./check.sh --full` reruns these against the same file and fails when a median grows past
1.5x its baseline or peak RSS past 1.25x, so the table cannot go stale quietly. The medians
of `export` and `exportobf` are the exception: they run one process per core and follow the
machine's load, so `lift`, which does the same work in one process, stands for them, with a
test that the work is still spread.
<!-- bench:end -->

## How it is measured

`bench/` runs what Jadart prints and compares every store, call and return with the CPU.
It has two tracks. Track A plants 500 generated programs in a real library. Track B takes
575 real functions of 12 open source apps: 98.7% of 3,197 events are right, none is wrong,
and 42 are left unknown, which is what Jadart prints when it cannot tell.

Read those numbers with three things in mind. The benchmark is made by Jadart's authors.
Track A's programs come from the generator Jadart is fuzzed on, which favours it; track B
is there to remove that bias. And the default text does not parse as Dart; with `--dart`
every body does, and scores the same. The method, the rules and the gaps are in
[bench/RESULTS.md](bench/RESULTS.md). Speed is measured apart, in [How fast](#how-fast).

## Why "it parsed" is not evidence

A snapshot parser that guesses wrong does not crash. It produces a plausible, entirely
fictional object graph. So Jadart ships byte-exact acceptance gates: `jadart verify` walks
the clusters and checks each one ends exactly where the format says it must, cross-checks
recovered field offsets against the displacement the field's own implicit getter compiled
to, and refuses rather than reports when a check cannot be understood.

The gates run on the committed fixtures, alongside a determinism diff across two
`PYTHONHASHSEED` values and differential oracles that execute the printed pseudo-Dart
against an emulated CPU and compare it to the real one. `.github/workflows/tests.yml`
runs the gates, the determinism diff and the suite on every pull request and every push
to main. The oracles need unicorn, which it does not install, so run those yourself
before a release.

The full evaluation of Jadart, with the failure taxonomy that lists its gaps, is in
[EVAL.md](EVAL.md).

## Limits

Everything below is measured, not assumed. Jadart fails loud rather than filling gaps with
plausible output.

**Original source is unrecoverable.** AOT discards the AST. The realistic target is typed,
named pseudo-Dart, and that is what Jadart aims at.

**Most instance field names are gone, and a minority are not.** This page said "gone,
permanently" until it was measured properly, and that was wrong in a way worth spelling
out. What is true: the `offset_in_words_to_field` table is empty across all 2350 classes
in the corpus, only 420 of the program's several-thousand fields keep a `Field` object at
all, and `balance` is absent from the entire string pool, so `BenchAccount.balance` really
is unrecoverable and renders `this.field_0x8`.

What is false is the generalisation that followed. Of those 420 `Field` objects 245 are
INSTANCE fields, not statics, and each records its own byte offset (`Smi::New(
Field::TargetOffsetOf(field))`, app_snapshot.cc:2238). Across the 44 cached third-party
apps it is 36,555 instance fields of 59,160 (counted at 1.1.0). So Jadart prints the name
where the snapshot supplies one and the base's class is known, and the offset everywhere
else:

```
$ jadart classes libapp.so -f PointerEvent

...
class PointerEvent extends _MixinApplication0&Object&Diagnosticable@18353248 {
  ...
  distance;   // @0x58 unboxed
  distanceMax;   // @0x60 unboxed
  ...
  transform;   // @0xa4
  ...

```

A field keeps its `Field` object when something still points at it: 162 of the corpus's
245 are the `data` of a surviving implicit getter, implicit setter, or field initializer.
Everything the optimiser inlined away is gone, which is why the map reaches a minority of
the accesses and not all of them: 14.8% on the committed clean fixture, 1,739 of the
11,776 lines that would otherwise carry a `this.field_0x`.

Two further channels reach slots those `Field` objects do not, and both read a statement
the snapshot makes rather than inferring one. A `Class` owns exactly one kind of code, its
own allocation stub, so the `bl` that allocated a value says which class it is, which is
what gives a base other than `this` a class at all. And an implicit getter or setter, the
one the compiler makes for a field and names after it, still names that field's slot
where the `Field` survives but its own name is a string only the VM snapshot holds:
`Color`'s `r`, `g` and `b`. A hand-written setter is not read, because Dart forbids a
field and a setter of one name in one class, so `set capacity` stores into `_capacity`.
When they were added, the three together took the clean fixture's byte-offset field lines
from 55,089 to 53,463, the map 871 of them, the accessors 49 more and the allocation stubs
706 more. The map's share includes the methods a `PatchClass` owns, what a mixin
application takes from its mixin and what a patch file adds to a core class, whose
receiver class is the class the `PatchClass` wraps (`Function::Owner`): 397 functions and
103 lines on that fixture. One disagreement refuses a whole channel: on that fixture the
implicit accessors agree with the `Field` objects that name themselves 145 times out of
145, and the wrapped class agrees with the receiver type the function's own signature
declares 25 times out of 25.

A cast states a fourth base's class, on the edges after it. `x as C` calls C's
type-testing stub, which returns only if the value is assignable, and where no class
implements C every subtype extends it and keeps C's fields where C has them, so
`return t2.field_0x8.field_0x14;` in `childAfter` prints
`return t2.field_0x8.nextSibling;` after `parentData as FlexParentData`. The name is
printed only where every path to the access proves the class, and each piece of evidence
is checked against a second one: the implemented bit against the `interfaces` arrays,
and every specialised stub's own code against the class's subclasses. On the clean
fixture that named 96 accesses no other channel names when it was added, taking the
byte-offset field lines from 52,626 to 52,556, and 305 to 496 on each of the seven
app-sweep libraries (measured at 1.4.0).

**Twenty supported epochs today**, 2.19 through 3.14.3. This paragraph used to say
"one, and three more identified and refused"; that was true when it was written and stopped
being true without being updated, which is the failure mode a README has and a test does
not. Nothing is currently identified-but-refused (`versions._UNVALIDATED` is empty). One
hash found in the wild is still unplaced and is bracketed rather than guessed at: its
feature string dates it to a Dart 3.5.x-3.8.x dev build. Adding an epoch is a bounded task,
not an open question, because `verify` decides when it is right.

**Obfuscation removes the app's own names permanently.** `--obfuscate` removes about 43%
of snapshot objects, which are the identifier strings, so name recall from the binary
drops to roughly 2%. Jadart keeps 100% string-literal recall and 100%
disassembly coverage there, and selector naming degrades to one or two names because the
corroboration vote needs identifiers to count. `dwarf_stack_traces_mode` builds also yield
about 1 selector: the `.symtab` still has the real names, but only 245 of 2175 Functions
(counted at 1.1.0) keep the snapshot `Code` to owner-`Class` link the offset arithmetic
needs. Both degrade to the Tier 3.3 rendering, never to a guess. `--sigs` recovers the
*library* half of that loss from a reference build (see [Naming library
code](docs/usage.md#naming-library-code-that-was-obfuscated-away)); the app's own
functions stay anonymous, because no reference contains them.

**No UI.** Jadart is a CLI. A navigable viewer is on the roadmap, not in the box.

**Arguments and unmodelled instructions are marked, not invented.** A call whose arguments
could not be read prints `(...)`. An instruction the lifter doesn't model prints as the
machine's own line. With `--dart`, `export` and `lift` spell the same text so that it
parses as Dart, `f(unknownArgs)` and `asm("...")`, and every unknown is still a word to
count ([usage](docs/usage.md#text-the-dart-parser-takes---dart)). The whole annotate,
strip, CFG, structure, lift pipeline runs with **zero exceptions over 16,382 code
ranges**, the clean build's 8,194 and the obfuscated build's 8,188, and over a real
third-party app.


## Using it from a coding agent

Jadart is a CLI that prints text, so any agent that can run a shell command can drive it.
What an agent cannot do on its own is know when a gap in the output is deliberate, and
that is the failure worth preventing: shown `x1.sel_0xb34(...)`, the natural move is to
say what it "probably" does, which turns a careful analysis into a confident fabrication
carrying the authority of a byte-exact tool.

[`skills/flutter-reverse-engineering/`](skills/flutter-reverse-engineering/SKILL.md) is a
skill that teaches exactly that. It routes each question to the command that answers it,
and spends most of its length on how to read a gap.

**Claude Code.** Copy the directory into your skills folder and it loads on the next run:

```bash
cp -r skills/flutter-reverse-engineering ~/.claude/skills/     # every project
cp -r skills/flutter-reverse-engineering .claude/skills/       # just this one
```

Then ask for the work in your own words. "Audit this APK for hardcoded secrets" matches
the skill's description and it applies itself; `/flutter-reverse-engineering` invokes it
by name.

**Anything else.** The file is plain Markdown with a YAML header, and nothing in the body
is vendor-specific. Cursor, Copilot, Cline, OpenAI's Agents SDK and a hand-rolled tool loop
all take the same content, as a system prompt, a rule file, or whatever that runtime calls
its instructions. Point it at a binary and give the agent a shell.

The one thing to keep, whatever you paste it into, is the rule at the top: never fill in a
gap the tool deliberately left. Everything else is routing.

### Many questions about one binary

A command reads the binary from the start, and on a large app that is nearly all of the
call: `lift` of a 200 byte function out of a 26 MB `libapp.so` is 1.38 s, of which the
lift is 0.004 s. An agent asks hundreds of such questions. `jadart serve` holds the
binary in one process, and a command that names its socket prints what that process
answers:

```bash
mkdir -m 700 -p ~/.jadart                  # a directory only you can write
jadart serve app.apk --socket ~/.jadart/app.sock >/dev/null 2>&1 &
jadart --server ~/.jadart/app.sock lift app.apk Vault.unlock
jadart --server ~/.jadart/app.sock xrefs app.apk function Vault.unlock
```

`JADART_SERVER=~/.jadart/app.sock` in the environment does what `--server` does. The
output is byte for byte the output of the command on its own, exit code and stderr
included. The first command that needs a table builds it, and the ones after do not. On
FluffyChat
(88,618 code ranges), each row a fresh process, best of 3:

| command | on its own | through the server |
|---|---|---|
| `lift`, a 200 byte function | 1.38 s | 0.09 s |
| `lift`, a 28 KB function | 1.94 s | 0.35 s |
| `disasm`, a function | 0.81 s | 0.09 s |
| `decompile`, a class | 1.58 s | 0.16 s |
| `xrefs string` | 1.23 s | 0.07 s |
| `xrefs function` | 2.51 s | 0.10 s |
| `functions` | 5.54 s | 0.07 s |
| `functions -f` | 2.70 s | 0.08 s |
| `classes -f` | 0.69 s | 0.08 s |
| `strings -g` | 0.68 s | 0.16 s |
| `symbols -f` | 1.00 s | 0.27 s |
| `info` | 0.05 s | 0.07 s |

The first command through a new server takes what it takes on its own, with one
exception. `functions` and `xrefs function` read one call graph, and the server builds
the whole of it the first time either is asked, 5.5 s here, where a command on its own
that names one function builds a part of it. About 0.07 s of every served call is the
client starting and hashing the file, which is all `info` ever cost, so `info` gains
nothing.

What to know before relying on it:

- The server writes one thing, the socket, at the path you give: mode 0600, removed when
  it stops. What it keeps is in its memory (813 MB for that app after every command
  above) and is never written out or read back.
- The socket has to be in a directory only you can write, which `/tmp` is not: there,
  another user could leave a socket of their own, or a link, at the path you are about
  to use. jadart refuses to listen or to ask in such a directory, and does not follow a
  symbolic link at the socket's path.
- It stops after 30 minutes with no request (`--idle MINUTES`, 0 for never), on Ctrl-C,
  or on `kill`.
- A command is answered by the server only when it read the same bytes (it sends the
  SHA-256 of the file it was pointed at, so a renamed copy is served and a rebuilt file
  under the old name is not), is the same build of jadart as the server was when it
  started, under the same Python and capstone, and the socket belongs to the same
  user. Otherwise it says why in one line on stderr and answers by itself, so naming a
  server that is gone costs time and nothing else.
- A command waits 10 seconds for the server and then answers by itself, with the same
  line on stderr: `--server-wait SECONDS`, or `JADART_SERVER_WAIT`, changes that. The
  first `functions` on a very large app can take longer. The server finishes it and
  keeps the result, so the next call is answered.
- `export`, and any command given `--sigs`, always answer by themselves. Requests are
  answered one at a time. It needs unix sockets, so not Windows, and a socket path is
  limited to about 100 bytes.

## Documentation

| document | what is in it |
|---|---|
| [docs/how-flutter-works.md](docs/how-flutter-works.md) | how a Flutter app is built and what ships, with diagrams |
| [HOW-IT-WORKS.md](HOW-IT-WORKS.md) | the whole Jadart pipeline, end to end |
| [docs/usage.md](docs/usage.md) | command walkthroughs |
| [docs/support.md](docs/support.md) | platform and version support in detail |
| [docs/whats-coming.md](docs/whats-coming.md) | three Dart SDK changes that alter what a binary holds, and how to tell each from its bytes |
| [docs/x86_64-design.md](docs/x86_64-design.md) | reading x86_64 code: registers, patterns, the decoder, how tier 3 lifts it, and what checks it |
| [docs/lift-cost.md](docs/lift-cost.md) | why `lift` takes more than three times what it did on 1.1.0: each change that cost 3%, and what it bought |
| [DESIGN.md](DESIGN.md) | the annotated Dart AOT snapshot format, cited to dart-lang/sdk |
| [EVAL.md](EVAL.md) | how Jadart is evaluated and what it measures, and the failure taxonomy |
| [skills/](skills/flutter-reverse-engineering/SKILL.md) | a portable Flutter reverse-engineering skill for coding agents |
| [CHANGELOG.md](CHANGELOG.md) | what changed, and what the version number covers |
| [CONTRIBUTING.md](CONTRIBUTING.md) | how to add an epoch, a grammar or a gate |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | the licence of the code Jadart ports from elsewhere |

## Repository layout

```
framework/            jadart itself, plus its test suite
  jadart/             containers (elf, macho, container, source), the snapshot stream
                      (stream, versions, cids, cidtables, snapshot, clusters, fillwalk,
                      fill, fields, baseobjects, held, program, symbols), the stubs
                      (objstore, vmstubs), the decompiler (disasm, branches, cfg, expr,
                      x64lift, dispatch, callgraph, graph, signatures, ir, ssa, lower,
                      dartspell), the gates (verify), and the CLI (cli, console, export,
                      behavior, diff, hooks, interop, serve, keep, workers, errors)
  tools/              gen_cids, gen_epoch, gen_objstore, gen_thread_slots, sdk_source,
                      tagwatch, build_corpus, measure, cfgcheck, irfuzz, irfuzz_x64,
                      pbfuzz, appsweep, ctfbench, bench, quality, semdiff, fencecheck
  tests/test_core.py  validation against the FluBench corpus
flubench/             the controlled corpus: a labelled construct app and its harness
  app/                the Flutter app whose declared symbols are exact ground truth
  artifacts/          the arm64 and x86_64 fixtures, clean and --obfuscate
  corpus/             one build per distinct snapshot hash (regenerate, not committed)
bench/                the scored benchmark and its results
skills/               the skill for coding agents
docs/                 usage, support, the Flutter internals explainer, and the logo
```

## Tests

```bash
cd framework && python3 -m pytest tests -q     # 1405 tests
./check.sh                                     # the suite, the gates, the measured claims
./check.sh --full                              # adds the CFG edge check, determinism, the bench
```

Some tests need something this repository does not ship: a multi-version corpus, an
`--obfuscate` build of another app, `unicorn` for the differential oracles. Those skip
with the reason named, and pytest reports them as skips rather than passes. On a fresh
clone with capstone installed, expect about 1359 of the 1405 to run and the other 46 to
skip for one of those reasons.

The arm64 and x86_64 FluBench fixtures, clean and `--obfuscate`, are committed, so a fresh
clone runs the suite with no Flutter install. Tests whose fixture is missing skip and say
which one. Rebuilding, or extending to more Dart versions, needs Flutter on `PATH`:

```bash
bash flubench/build.sh                          # the arm64 clean + obfuscated fixtures
python3 framework/tools/build_corpus.py --plan  # the multi-version hash table
```

`build_corpus.py` drives `frontend_server_aot` and `gen_snapshot` directly instead of
`flutter build apk`. Both ship inside every SDK, so a corpus build needs no Android
toolchain, no pinned JDK and no AGP.

## Contributing

Bug reports, new format epochs and new acceptance gates are all welcome. Start with
[CONTRIBUTING.md](CONTRIBUTING.md); the rule that matters most is that a claim arrives with
the measurement behind it.

## Licence

MIT. See [LICENSE](LICENSE).

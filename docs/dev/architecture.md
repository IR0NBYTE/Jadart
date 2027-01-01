# Architecture

Where things are in the package, and the decisions a change has to respect. The format
itself is in [../snapshot-format.md](../snapshot-format.md). Adding a Dart release or a
target is in [new-dart-version.md](new-dart-version.md), the scripts in `tools/` are
listed in [tools.md](tools.md), and the optional native engine is in
[native.md](native.md).

## The pipeline

```
source.py, elf.py, macho.py   open an APK, IPA, directory or library; find the images
snapshot.py                   header: version hash, features, counts
versions.py                   (hash, features) -> Epoch and Arch, or a refusal
clusters.py                   alloc pass: one reader per class id
fillwalk.py, fill.py          fill pass: the object graph, the strings
program.py                    libraries, classes, functions; the tier 0 view
disasm.py                     the instructions table, code per function, pool names
cfg.py                        tier 2: blocks, dominators, if and loop structure
expr.py                       tier 3: expressions and statements
dartspell.py                  the --dart spelling of tier 3
export.py                     the source tree and the files beside it
```

## Modules

| module | holds |
|---|---|
| `elf.py`, `macho.py` | container readers: sections, symbols, address to file offset |
| `source.py` | opens an APK, IPA, directory or bare library without unpacking it |
| `container.py` | the asset bundle of an APK or IPA |
| `stream.py` | the varint decoders of `datastream.h` |
| `versions.py` | the registry of releases and targets |
| `cids.py`, `cidtables.py` | class id tables per release. Generated, do not edit |
| `engine.py`, `enginetable.py` | the Flutter release, by engine commit. Generated table |
| `snapshot.py` | header, features, cluster tags |
| `clusters.py` | the alloc pass |
| `fillwalk.py`, `fill.py` | the fill pass, and the String clusters |
| `baseobjects.py` | the isolate snapshot's base objects, from the VM snapshot |
| `program.py` | the `Program` model and the tier 0 output |
| `fields.py` | field names, offsets and types where they survive |
| `held.py` | what an object pool slot holds |
| `objstore.py`, `vmstubs.py` | names for the VM's stubs |
| `symbols.py` | names from the ELF symbol table and DWARF |
| `disasm.py` | the instructions image, code per function, pool annotation |
| `branches.py` | which instructions carry a code address |
| `callgraph.py`, `graph.py` | the function table, the call graph, graph output |
| `cfg.py` | tier 2 |
| `expr.py` | tier 3 |
| `x64lift.py` | x86_64 instructions as the rows `expr.py` reads |
| `dispatch.py` | the dispatch table and selector names |
| `ir.py`, `lower.py`, `ssa.py` | a value graph and SSA over the blocks |
| `dartspell.py` | the `--dart` spelling |
| `verify.py` | the gates of `jadart verify` |
| `context.py`, `outline.py` | one function with what is around it, and a long body in outline |
| `budget.py` | the part of an answer `--budget` and `--lines` ask for |
| `pattern.py` | how a search reads its text: as it is, else as a regular expression |
| `export.py`, `workers.py` | the whole-binary export, and its worker processes |
| `treeindex.py` | `index.txt`, a line for each function of an export |
| `native/` | the optional native engine: the lifter translated to C++ ([native.md](native.md)) |
| `signatures.py` | names for library code from reference builds |
| `identifiers.py` | identifiers of an obfuscated build, from the same references |
| `behavior.py`, `diff.py`, `hooks.py` | the commands of those names |
| `notes.py` | the names and comments a reader gives: their file, and where they print |
| `interop.py` | symbol files and scripts for other tools |
| `serve.py`, `keep.py` | the server, and what it keeps between commands |
| `mcp.py`, `mcptools.py` | the server for an agent, and the tools it offers |
| `mcpworker.py`, `mcpfiles.py` | its processes, one a file, and what they may open and write |
| `cache.py` | the same tables on disk, from one command to the next |
| `errors.py` | the exception types and their exit codes |
| `cli.py`, `console.py` | the command line and its formatting |

Nothing under `jadart/` imports from `tools/`, and the package has no required
dependency. `capstone` is needed from tier 1 up and imported only there.

## Decisions

**A release is a hash, and an unknown hash is refused.** `versions.py` maps a version
hash and features string to an `Epoch` (class id table, header layout, the grammars that
are tested) and an `Arch`. Nothing guesses from a nearby release. A registered epoch
with an empty `grammars` set is identified and still refused, so adding the table and
proving the grammar are separate steps.

**Readers are written per cluster and checked on real binaries.** A cluster reader
follows `app_snapshot.cc` field for field. A release enters the registry only after the
Tier A gates pass on binaries of it ([../correctness.md](../correctness.md)).

**Errors are typed.** Everything the parser raises derives from `JadartError`, and
`cli.py` maps the types to exit codes. Reading past the end of the stream raises
`TruncatedSnapshot`, not `IndexError`. A traceback is a bug.

**The lifter does not print what it cannot justify.** `expr.py` keeps, for each
register, the text of the value it holds. Where two paths disagree, or a call may have
changed the value, the text is dropped and the register or the instruction is printed.
A change that makes output more readable has to show it is still right: `tools/irfuzz.py`
and `tools/pbfuzz.py` evaluate the printed text against an emulated CPU.

**Targets share one lifter.** The register roles and frame forms of a target are in
`expr.Target`. x86_64 is not a second lifter: `x64lift.py` rewrites decoded x86_64
instructions into the rows `expr.py` already reads, so a fix in the lifter applies to
both. `LIFTABLE_ARCHS` lists the targets whose tier 3 output has been checked against
source. arm32 has its roles defined and is not in the set.

**Names carry their origin.** A name read from the snapshot or symbol table is printed
as is. A name matched by `signatures.py` from another build ends in `~`, and a name read
from the binary always wins over a matched one. A name a reader gave ends in `^`.

**What a reader gives goes on last.** No name or comment of `notes.py` enters a table that
the analysis reads. A command looks things up, lifts and searches by what the binary
says, and the given names go over the finished lines (`notes.Given.lines`). So text with
names given, each turned back, is the text without them byte for byte, which
`tests/test_notes.py` checks on whole exports. A command that prints a function, a field
or a slot asks `Given` what a reader calls it. In `-j` the name of the binary stays in
its field, and `given`, `note` and `line_notes` are beside it.

**Signatures use what the pool resolves to.** A function is hashed twice, once with
operands masked and once with each object pool operand replaced by what it refers to (a
string literal, a function). Literals survive `--obfuscate`, which makes them the
strongest signal on the builds that need matching. Callees separate functions with equal
bodies. Two kinds are never given a signature because they collide: the thunks that wrap
natives in `dart:core`, and the `dyn:` forwarders.

**`diff` proves "unchanged".** Two functions are paired by name, then by shape, then by
position, and only where a rule leaves one candidate. A pair is reported unchanged only
when the instruction words match with every relocatable operand removed and every such
operand is shown to refer to the same thing on both sides. Otherwise it is `differs` or
`unknown`.

**Output is deterministic.** The same input gives the same bytes under any
`PYTHONHASHSEED` and any `--jobs`. CI compares two runs.

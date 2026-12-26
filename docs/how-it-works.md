# How it works

What a Flutter release build contains, and what Jadart does with it. The examples are
output of the commands shown, on the test app in `tests/fixtures/`.
[snapshot-format.md](snapshot-format.md) has the format in detail, with references into
the Dart SDK.

## What ships in a Flutter app

```
app-release.apk
  classes.dex                  the Android shell that starts the engine, and plugins
  lib/arm64-v8a/libflutter.so  the Flutter engine, the same for every app
  lib/arm64-v8a/libapp.so      the app: all of its Dart, compiled
  assets/flutter_assets/       fonts, images, the asset manifest
```

A debug build ships the Dart program as a syntax tree with every name in it. A release
build does not: the Dart is compiled ahead of time to machine code by `gen_snapshot`, and
there is no bytecode and no reflection data. Two steps on the way remove most of what a
reader wants. Tree shaking drops everything `main()` cannot reach. Snapshotting then
writes the objects the VM needs at startup, not a description of the program.

`libapp.so` therefore holds two things, joined by offsets:

- a **data image**: the Dart heap, serialised. Classes, functions, strings, types and
  the object pool are objects in it.
- an **instructions image**: the machine code, which the data image refers to by offset.

Through Dart 3.12 there are two of each, one pair for the VM and one for the app. From
3.13 there is one pair.

Jadart finds the images by what the loader uses once the library is mapped: the
symbols of the dynamic table and the addresses of the loadable segments. It does not
follow the section headers to them, since a section header can point at bytes the
program never uses. Where the file leaves open which table or symbol a loader would
take, it is refused.

A Mach-O is read the same way. An address is found through the segments, which are
what dyld maps, and an image through the export trie, or through the external symbols
of the symbol table in a file with no trie. Of a universal file one slice is read,
arm64 before x86_64, and `info` says which. A binary still encrypted by the App Store
(FairPlay) is refused: its snapshot is ciphertext until a device has decrypted it.

## What survives

| in the binary | not in the binary |
|---|---|
| class names and their libraries | names of local variables and parameters |
| method names | most field names |
| string literals and constant data | generic type arguments at most uses |
| the class hierarchy | comments, formatting, the syntax tree |
| the call graph and the virtual dispatch table | |

Class and method names stay because the VM needs them for stack traces and `toString`.
A field keeps its name only when something still points at its `Field` object, usually a
compiler-made getter or setter.

`--obfuscate` renames identifiers, in the app and in the libraries it uses. It does not
change string literals, constant data, structure or the call graph.

A default release build also sets `dwarf_stack_traces_mode`, which moves function names
out of the snapshot and into the ELF symbol table. An unstripped library still has them.

## Why a disassembler alone is not enough

The data image is a stream written in two passes. The first pass gives every object a
number and writes only counts. The second writes each object's fields, referring to
other objects by number. There is no index: object 40,000 is reachable only by reading
everything before it with the right grammar for each kind of object. One wrong field
width shifts every byte after it. The parser does not fail on that: it returns an object
graph that looks reasonable and is false.

The grammar changes between Dart releases. The snapshot does not carry a version number.
It carries a 32-character hash of the VM source files that define the format.

The machine code does not follow the platform's conventions either. On arm64:

| register | role |
|---|---|
| `x15` | the Dart stack pointer; the hardware `SP` is not used for it |
| `x27` | the object pool: every constant is loaded through it |
| `x26` | the current thread |
| `x22` | `null`, with `true` at `+0x20` and `false` at `+0x30` |
| `x21` | the virtual dispatch table |

So a generic disassembler finds no stack frame, gets the arguments wrong, and sees no
link between a string and the code that uses it, because that link is a pool index:

```
$ jadart disasm libapp.so benchWithdraw
// benchWithdraw  @ 0x1eebac  (36 bytes)
  0x1eebac  ldur    x3, [x1, #7]
  0x1eebb0  cmp     x2, x3
  0x1eebb4  b.le    0x1eebc0
  0x1eebb8  add     x0, x22, #0x30
  0x1eebbc  ret
  0x1eebc0  sub     x4, x3, x2
  0x1eebc4  stur    x4, [x1, #7]
  0x1eebc8  add     x0, x22, #0x20
  0x1eebcc  ret
```

Here `add x0, x22, #0x30` is `return false`, and `[x1, #7]` is the field at offset 8 of
the receiver, less the tag bit every heap pointer carries.

## What Jadart does

```
libapp.so
  -> open the container (ELF, Mach-O, or an APK or IPA around one)
  -> read the header: version hash, target
  -> choose the grammar for that hash and target, or refuse
  -> pass 1: number the objects        pass 2: read their fields
  -> build the program: libraries, classes, functions, fields, the object pool
  -> find each function's code in the instructions image
  -> disassemble, naming calls and pool constants            (tier 1)
  -> recover if, else and loops from the control flow graph   (tier 2)
  -> recover expressions from the register contents          (tier 3)
```

**Identify the build, or refuse.** The hash and the target select a grammar. A hash that
is not registered stops the tool with a message that names the hash and the command that
identifies it. There is no fallback to a nearby release.

**Check the parse.** The snapshot states several things twice in places written by
different code: a string's length in both passes, an object's size in its cluster and in
its class, the end of the dispatch table and the end of the stream. `jadart verify`
compares them. A wrong grammar does not satisfy them by chance.

```
$ jadart verify libapp.so
libapp.so  objectheader-3.12  arm64/compressed-pointers
Tier A 11/11, Tier B 3/3, 66342 checks. Grammar consistent.
```

**Name what the code refers to.** With the object graph read, a pool load becomes the
string or function it loads, a call becomes the function it reaches, and each range of
code gets the function that owns it.

**Recover structure and expressions.** Tier 2 finds branches and loops with dominators.
Tier 3 follows what each register holds through the function and prints the result as
expressions:

```
$ jadart lift libapp.so benchWithdraw
// benchWithdraw(a1)  0x1eebac  (36 bytes)
  if (a1 > this.field_0x8) {
    return false;
  } else {
    this.field_0x8 -= a1;
    return true;
  }
```

Compiler boilerplate is removed on the way: the frame setup, the stack overflow check
and the write barrier.

**Name virtual calls.** A virtual call carries an offset into the dispatch table and no
name. The table is in the snapshot. A method defined in class C sits in C's own row, so
every class that defines a selector gives the same offset for it. Jadart names an offset
when at least two classes agree on the name and no other name claims it. On the test app
that names 136 selectors. For the others `selectors FILE sel_0x...` lists every function
the offset can reach.

**Name fields where the binary says which class.** A `Field` object that survived
records its offset. Jadart prints the name where the class of the object being read is
stated: the receiver, an object the function allocated, a value just cast. The offset is
checked against the size of the class and against the displacement in the field's own
getter.

## Where it stops

- An instruction the lifter does not model is printed as machine code.
- A call whose arguments cannot be read prints `name(...)`.
- A field with no surviving name, or on an object of unknown class, prints `field_0x8`.
- A selector offset with no agreed name prints `sel_0x...`.

Each could be replaced by a likely guess. It is not, because a reader cannot tell a
guessed argument from a recovered one. [output.md](output.md) lists every such spelling,
and [correctness.md](correctness.md) the checks behind the parts that are printed.

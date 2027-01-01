# Reading the output

What Jadart prints is pseudo-Dart: Dart syntax where the binary supports it, and a marked
spelling where it does not. This page lists the spellings.

## Tiers

`decompile -t N` and `export -t N` choose how far the pipeline runs. `lift` is tier 3.

| tier | what you get |
|---|---|
| 0 | classes, members and the superclass chain, from the snapshot alone (`classes`) |
| 1 | machine code per function, with call targets and pool constants named (`disasm`) |
| 2 | the same code inside recovered `if`, `else` and loops |
| 3 | expressions: field reads and writes, arithmetic, calls with arguments, returns |

Tier 3 is the default. arm32 stops at tier 2, and so do Dart 2.13 to 2.17 and Dart
2.18 on x86_64 ([support.md](support.md)).

## What a gap looks like

Jadart does not fill in what it could not read. Each kind of gap has one spelling, so it
can be searched for and counted.

| you see | it means |
|---|---|
| `this.field_0x8` | a field at byte offset 8 whose name is not in the binary |
| `f(...)` | a call whose argument list was not recovered |
| `f(...);   // x2 holds "id"` | the same, and a constant an argument register holds |
| `// also loads, shown on no line: "id"` | Strings the code loads, on no line |
| `?` | a value that was not recovered |
| `x1.sel_0xb34(...)` | a virtual call whose selector has no name in the binary |
| `sub_0x1eebac` | a function with no name, called by its address |
| `shared_0x1cecb4` | one body that several functions of different names run |
| `x4`, `d2` | a register whose value the lifter has no expression for |
| `x4_unknown`, `d0_unknown` | a register read after a call that may have changed it |
| `csel x2, x16, x2, ls` | an instruction the lifter does not model, printed as it is |
| `goto L_0x248;` | a jump that the structuring could not turn into a block |
| `break L_0x248;` | such a jump out of the statement labelled `L_0x248:`, as in Dart |
| `continue L_0x248;` | such a jump back to the top of the loop labelled `L_0x248:` |
| `runtime_0x470(...)` | a call into the VM runtime, named by its slot in the thread |
| `pool_0x9760` | an object pool entry that resolves to no name |
| `const Closure{function: &lerp}` | the closure of a function, from the pool: a tear-off |
| `const Type{"Map<String, int>?"}` | a Type the pool holds |
| `const TypeArguments{"int, String"}` | a vector of type arguments the pool holds |
| `f();  // no code` | a function the snapshot lists with no body in the binary |
| `TRUNCATED` | a function of more than 4,000 instructions, cut there by `export` and `decompile`; `lift` and `disasm` print all of it |
| `padLeft~(...)` | a name matched from a reference build with `--sigs`, not read here |
| `Widget~`, `child~: a2` | an identifier of an obfuscated build, from `--sigs` |
| `checkPin^`, `//^ compares a0` | a name and a comment a reader gave ([usage.md](usage.md#names-and-comments-of-your-own-rename-note-notes)), not read here |

`export --dart` and `lift --dart` respell these so the text parses as Dart
([usage.md](usage.md#text-that-parses-as-dart)).

## Names

A function name comes from one of five places. `functions` counts them in its first line
and `functions -j` gives the `origin` of each:

- `snapshot`: the name is stored in the binary.
- `shared`: the body belongs to several functions that do not have one name. The
  compiler keeps one copy of instructions that are the same, so the getter of one class
  and the getter of another can be one body. It is printed as `shared_0x1cecb4`, and
  the line under its header, `shared_by` in `-j`, lists the functions. Any of their
  names finds it. Where the functions have one name the body keeps it. It has a class,
  a library, a `this` and field names only where all of them agree. Inside `decompile`
  and `export` a class still lists the body as its own function, with its own field
  names, and the comment says `the code of 2 functions`.
- `symtab`: the name is in the ELF symbol table. A build with `dwarf_stack_traces_mode`
  moves names there, so they survive only in a library that was not stripped.
- `roots`: a VM stub, named by its position in the snapshot's root list.
- `signature`: matched against a reference build. It ends in `~` and is an inference.
- `identifier`: the name is stored in an obfuscated binary under its new name, and a
  `--sigs` file gave the old one for an identifier in it
  ([usage.md](usage.md#identifiers)). Each recovered identifier ends in `~`.

`t0`, `t1` are names the lifter gives a value it has to refer to later, the result of a
call for example. `this` is the receiver. `THR` is the current thread, `NULL` the null
object, `SP` and `FP` the Dart stack and frame pointers.

## Arguments

`a1` is the value the function was entered with in its second argument register. The
argument registers are x1, x2, x3, x5, x6 and x7 on arm64, counted from 0, so `a0` is
where an instance method's `this` arrives. That is a position among registers and no
more: a double is passed in a floating point register beside these, so `a1` is not
always the second Dart parameter, and the parameter's name and type are not in the
binary.

The signature lists the registers the body reads, without the receiver: `classify(a1)`.
`f()` reads none. `f(...)` is a function whose list was not read, because it takes its
arguments on the stack with an arguments descriptor, or takes a double.

An argument passed on the stack is named the same way when the snapshot states how many
parameters the function has. Otherwise the read stays a frame read,
`var t0 = FP.field_0x10;`.

A name is printed only while the register still holds the entry value on every path to
that line. After a write, a call or a join that disagrees, the register prints bare or
under a new name.

## Calls

- A direct call prints the callee's name and the arguments read from its argument
  registers. The name carries the callee's class where the snapshot states it:
  - `Uri.parse(t3)` is a static function or a constructor, as Dart writes it.
  - `Encrypter#decrypt(t1, t4)` is an instance function of `Encrypter`, called without
    dispatch. Its receiver is the first argument, `t1` here. Dart has no spelling for
    this, and `Encrypter.decrypt(...)` would read as a static call, so it is written
    with `#`; `--dart` spells it `Encrypter$h$decrypt`.
  - `jsonEncode(t10)` is a top-level function, which has no class.
  - `ui.Image#toByteData(...)` has its library in front because two classes are named
    `Image`. No other class gets one.
  A closure, a body shared by functions that do not agree, and any callee of a build
  where the static bit cannot be read keep the bare name.
- A call whose list was not read still says which pool constants the argument
  registers hold when it is made: `a1.sel_m0x1000(...);   // x2 holds "title"` is a map
  read with the key `"title"` in most code, and `t7.sel_m0x1000(...)` with `x2 holds
  WidgetState.hovered` is a `contains`. The line says only what is known. The register
  holds the constant at the call, and the code wrote it there since the call before
  with nothing reading it between. That the callee takes it as an argument is not
  known, which is why the list stays `(...)`. The constants are Strings, enum values
  and const objects; one of the last longer than 60 characters is left out. A line that
  opens a block always ends in its `{`, so the note of a call in an `if` is on the line
  above it, and that of an `else if` on the first line inside. On arm32, which passes
  every argument on the stack, there is no such note.
- `// also loads, shown on no line: "a", "b"` ends a body whose code loads Strings off
  the pool that no line above shows: handed to a call through the stack, or kept in a
  value the text does not print. Each is a String the function uses, so `grep` over an
  export finds every function that loads one.
- A virtual call prints `receiver.name(...)` when the dispatch table gives the selector a
  name, and `receiver.sel_0x<offset>(...)` when it does not. A name needs two classes that
  agree on it; an offset two different names claim gets none.
  `jadart selectors FILE sel_0xb34` lists the functions such a call can land on, and says
  how much of the dispatch table that list leaves out.
- A dynamic call prints the name it looks up, as the snapshot holds it beside the call:
  `this.end.dyn:-(t0)`, `a0.dyn:toJson()`. The receiver is the first word the call
  pushes. Where the list is not known, or begins with a type-argument vector, the name
  stands in front of it, `dyn:cast(t0, t1);   // dynamic call`. A call site with no such
  name keeps the pool slot of its entry, `pool_0x1dc8(t5, t6)`.
- A runtime stub prints as the operation it performs: `throw`, `new List()`,
  `throw NullCastError()`.
- A call the compiler put a trap right after never returns: its callee's result type
  is `Never`. It prints as `throw fail(...)`, so the line ends its path as a throw does.
- A stub that is called through its `Code` object in the pool prints by its name too,
  `DoubleToInteger(...)`. A slot whose stub the snapshot does not name keeps
  `pool_0x3c38.field_0x8(...)`, the entry point of the object in that slot.
- The stub that runs a late field's initializer prints the field it was handed:
  `InitLateStaticField(Zone._current@5048458)`, and for an instance field the
  instance first, `InitLateFinalInstanceField(t3, _State@15._paintOrder@15)`. `...`
  stands for the half the code does not show.
- A function that returns a record of two fields returns them in two registers. The call
  reads as one name with two fields, `t0.$1` and `t0.$2`, and the function prints
  `return (a, b);`.

## Catch entries

A `try` leaves two tables in the snapshot: where each handler starts, and which
places that can throw each try covers. Tier 3 prints the code of a handler as a
section under a line that says what the tables say:

```
  // catch entry of try 0; catches every exception; covers the 3 return addresses 0x139e40, 0x139e64, 0x139e90; the exception is e0 and its stack trace st0
  L_0x3414:
  _rootHandleError@5048458(e0, st0);
  return NULL;
```

- `e0` and `st0` are the exception and the stack trace of try 0, the two values the VM
  hands a handler. Every other register reads as itself there, `x19`, since it holds
  whatever the call that threw left in it. A local the handler uses is read from the
  frame, `(FP - 64).field_0x0`.
- `inside try 1` names the try around this one, whose handler runs if this one
  rethrows. The line of an outer try ends `and those of try 0`, the try directly
  inside it: it covers what that one covers too and does not list it again.
- `made by the compiler` is a handler with no `catch` in the source, a `finally` or
  the plumbing of an `async` function. It mostly ends in `rethrow;`.
- What a try covers is listed as the tables hold it, by return address: the address
  after a call in `disasm`, or the address a call into the VM's C code stores in its
  frame as one. An `await` is the call of a stub and is listed as that call, once.
  On x86_64 the address it resumes at, after the `ret` that follows the call, is
  listed too. The tables do not give the first and last instruction of the `try`,
  so no braces are drawn.
- Where the stack trace is not asked for, `st0` holds one only if the exception
  already had one.

A handler is printed this way only where the two tables agree with each other and
with the function, and no edge of the function's own code leads into it. Otherwise
the section keeps the line `reached by no edge in this graph`, or the function opens
with a line that says which catch entry was not printed as one.

## Fields and memory

`x1.field_0x8` is the field at offset 8 of the object `x1` points at. Heap pointers are
tagged, so the instruction reads at machine offset 7.

A field prints by name where the snapshot kept its `Field` object and the class of the
base is stated: `this`, an object the function allocated itself, or a value just cast to
a class. `x3.field_0x8` keeps its offset even when some class has a field there, because
nothing in the binary says what `x3` is.

The frame and the thread are not heap objects, so their offsets carry no tag:
`FP.field_0x10` is offset 0x10 exactly, and so is `THR.field_0x68`. `FP[n]` is a stack
argument read at an index worked out as the function runs, and `n` counts words of eight
bytes: `FP[2]` is the slot `FP.field_0x10`, and in
`FP[(x4.field_0x18.toSigned(32) >> 1) + 2]` the index comes from the arguments
descriptor, `x4`. That is how a function finds its optional arguments.

A static field prints as `Class.field`, and a field of a library as its bare name, where
the snapshot kept its `Field` object: `Zone._current@5048458 = t2;`. The code reads a
static as a word of a table the thread points at, and a word whose `Field` the compiler
dropped keeps that spelling, `THR.field_0x78.field_0x6a1`: the slot of the thread, then
the word's offset plus one. So does a static whose id two fields claim, one whose
name would read as a temporary or an argument, and one whose `Class.field` another
static spells too (two classes of one name in two libraries). On arm64 the offset of
the table is checked against the code of the binary itself, and a binary that reads
its statics elsewhere has none named. A class listing gives the word of each static
whose id it knows, `_current@5048458;   // static @0x6a0`.

A plain field read is eight bytes, or four for a compressed pointer. Other widths say so:
`.field2_0x0` is two bytes, `.field1_0x0` one, `.field16_0x0` sixteen. `x1.tags` is the
header word of the object `x1` points at.

A constant stored to a field prints as the word the machine stores, and a note gives
the integer it is if the slot holds a tagged Smi: `x1.field_0xc = 8;   // 4 if Smi`.
Under compressed pointers a tagged slot of an object is four bytes, so an eight-byte
store into one is an unboxed number and has no note: `x1.field_0x10 = 32;` is 32.

The note is one rule for the whole body: a line with `// N if Smi` holds an even number
that is N if it is a tagged Smi, and itself if it is not, and nothing read so far says
which. It stands behind a store, a `return` and a call, and on the line above an `if`.
A call with several gives them in order, `// 4, 10 if Smi`. A number without the note is
the number the program has, where one of these proves it:

- the code untags the same value, or compares it as a compressed pointer's slot: it is a
  Smi, and prints as the integer;
- the store is to an object the body made: every slot of a `new List()` is tagged;
- the function called untags the argument, or compares or divides all 64 bits of it,
  which is done to an unboxed int alone.

A build without compressed pointers (iOS) keeps the note on stores only, since a tagged
value and an unboxed int are the same eight bytes there. In that build a number in a
comparison, a `return` or a call may be a tagged one and the line does not say so.

## Constants

A value loaded from the object pool prints as what the snapshot says the slot holds:

- a String quoted, a const instance as `const Offset{field_0x8: 0.25, field_0x10: 0.0}`
  and an enum value as `Brightness.light`. A field the class keeps unboxed is a number
  where its declared type or a method of the class proves an int or a double. Where
  neither does, it is the word itself, `field_0x8: 0x1 /* raw */`: the bits of a double
  read as an int too. Every NaN is `double.nan`. `?` is a value Jadart does not know;
- a boxed double as the number, `20.0`. The register holds the box, and the line prints
  the Dart value, as it does for a Smi;
- a const closure as `const Closure{function: &highestSurface}`, the tear-off of that
  function;
- a Type as `const Type{"String?"}` or `const Type{"Map<String, int>"}`: the class
  the Type names, `?` where it is nullable, and its type arguments where each is such
  a Type;
- a vector of type arguments as `const TypeArguments{"int, String"}`, which is the
  `<int, String>` of a generic call or of a list or map literal.

Anything else stays `pool_0x<offset>`, and `jadart xrefs FILE pool 0x<offset>` says
what is known of it. So does a Type or a vector with a type parameter or a function
type in it, a closure whose function has no name, and a Type, a vector or a closure
whose text a second object in the pool would also print: two objects under one text
would read as one value where the code picks between them.

## Comparisons

`<`, `<=`, `>` and `>=` are signed, as in Dart. `u<`, `u<=`, `u>` and `u>=` compare the
same two words as unsigned numbers, which Dart has no operator for. A bounds check is
where the difference matters: `if (x1 u>= x2) { throw RangeError(); }` also throws for an
index of -1. A condition whose flags the lifter could not trace prints `?`.

Under compressed pointers a value read from a pointer slot and tested for equality
with a constant prints the Dart integer, `x0.field_0xc == 200`. The machine compares
the tagged word, `cmp w1, #0x190`. An ordering, an odd constant, and a build without
compressed pointers print the word as it is.

`isNaN(d)`, `isInfinite(d)` and `isFinite(d)` are the tests of a double that Dart
names. The last two are compiled as a mask and a compare of the double's 64 bits, and
print as the test on arm64. Any other move of those bits into an integer register
prints the raw row, `mov x0, v0.d[0]`, because the register then holds bits and not
the number.

## x86_64

The same tiers print the same way with that machine's names: a bare register is `rax` or
`xmm1`, and a raw instruction is an x86_64 one. Arguments arrive in rdi, rsi, rdx, rbx,
r8 and r9, so `a1` is what arrived in rsi. Three spellings are more common there:

- a shift by a register prints the masking the machine does, `x << (t1 & 63)`;
- a compare of doubles states the NaN test the code makes,
  `!(isNaN(a) || isNaN(b)) && a == b`;
- a 32-bit value prints `& 0xffffffff` or `.toUnsigned(32)` where a write cleared the
  upper half.

## Elements

`x1[x2]` is element `x2` of the data `x1` holds: the access is `x2` strides past the
first element, and a stride is the number of bytes the access moves. The index counts
elements whatever unit the machine register counts in. A register that holds a tagged
Smi prints the value it tags, `t0[t1.toSigned(32) >> 1]`. One that the code shifted
prints what it shifted.

Where the register's unit is not the element's, the index says so with exact
arithmetic and does not round. `x1[x2 / 8]` is an eight-byte access `x2` bytes into
the data, so it is element `x2 / 8` only where that is whole. Without compressed
pointers a tagged index prints this way, `x1[x2 / 2]`. `x1[x2 * 4]` is a one-byte
access at four times `x2`.

Under compressed pointers the compiler sign-extends an index register from 32 bits
exactly where it holds a tagged Smi, and the lifter takes that as proof of the tag.

The base is where element 0 is counted from. For an object it is the object, and the
header before the data is left out. A base in parentheses, `(t1 + 15)[t0]`, is an
address the code computed, and element 0 is at that address. The width of an element
is not printed.

`float32(d)` is `d` rounded to single precision and read back as a double. It prints
where the code narrows a double and then uses the result as a number. A four-byte
store of the narrowed value prints the double alone, since the field's width says
the rounding.

## Addresses

Every address Jadart prints is a virtual address: the value of the exported symbol
`_kDartIsolateSnapshotInstructions` plus the offset of the code in that image. It is the
address a disassembler or a debugger shows for the same instruction. From Dart 3.13 the
symbol is `_kDartSnapshotText`. `jadart info` prints the one the binary exports:

```
$ jadart info libapp.so | tail -4
[addresses]
  anchor          _kDartIsolateSnapshotInstructions
  anchor va       0x136a80  (file offset 0x136a80, 1833776 bytes)
  rule            the address jadart prints is this plus the pc_offset
```

For a universal Mach-O a `slice` line follows, naming the slice that was read. The
file offset is one in the file as given, not in the slice.

Any address Jadart printed can be given back to a command. These forms are accepted:

```
jadart disasm libapp.so 0x1eebac          # the virtual address, as printed
jadart disasm libapp.so isolate+0xb812c   # an offset into the instructions image
jadart disasm libapp.so .text+0xb812c     # the same offset, as old releases printed it
jadart disasm libapp.so va+0x1393dc       # force the address reading
```

In `-j` output every record with a `pc_offset` also has its `va`.

One thing is not an address: a block label in tiers 2 and 3, `L_0x<offset>`, is an offset
from the start of the instructions image. It names a place inside one function.

# Reading tier-3 output honestly

Tier 3 is pseudo-Dart: Dart syntax where the binary supports it, a marked spelling where
it does not. Your job is to translate it into a true sentence about the program, keeping
every gap a gap. `docs/output.md` in the repo is the exhaustive reference for each
spelling; this file teaches the reading, with examples that run on the test app.

```
F=tests/fixtures/clean/lib/arm64-v8a/libapp.so
```

## Tiers

| tier | what you get | command |
|---|---|---|
| 0 | classes, members, superclass chain | `classes` |
| 1 | machine code per function, calls and pool constants named | `disasm` |
| 2 | that code inside recovered `if`/`else`/loops | `decompile -t 2` |
| 3 | expressions: field reads/writes, arithmetic, calls, returns | `lift`, default |

`lift` is always tier 3. arm32 stops at tier 2; so do Dart 2.13-2.17 and Dart 2.18 on
x86_64. A refusal there is about the target, not the app.

## The placeholders you will see constantly

- `t0`, `t1` are names the lifter mints for a value it must refer to again (a call result,
  say). They are not in the binary.
- `a0`, `a1` are the values the function was entered with in its argument registers. `a0`
  is where an instance method's `this` arrives. This is a position among registers, not a
  Dart parameter: a double arrives in a float register beside these, and names and types
  are gone. `f(...)` in a signature means the argument list was not read (stack arguments
  or a double); `f()` reads no argument registers.
- `this`, `THR` (current thread), `NULL`, `SP`/`FP` (Dart stack and frame pointers) are
  fixed roles, not heap objects, so `FP.field_0x10` is offset 0x10 exactly, untagged.
- `field_0x8` is the field at byte offset 8; its name was not recovered. A field prints by
  name only where it survived **and** the class of the base is stated (`this`, an object
  the function allocated, a value just cast). Never guess a name from an offset.
- `(x >> 4) & 1 == 0` asks a bool whether it is `true`, and `!= 0` whether it is `false`:
  that bit is what tells the two apart. It is printed as `x` and `!x` only where `x` is
  proven to be a bool. Where it is not, see what `x` is: of an integer it is one bit.
- `checkPin^` and a line that begins with `//^ ` are what a reader wrote down with
  `jadart rename` or `jadart note`. The binary says neither. The name is worth what the
  note under it shows, so read that before you lean on it, and quote it as a reader's.

## Four worked readings

### Structure recovered, names missing (the tempting case)

```
$ jadart lift $F benchWithdraw
// benchWithdraw(a1)  0x1eebac  (36 bytes)
  if (a1 > this.field_0x8) {
    return false;
  } else {
    this.field_0x8 -= a1;
    return true;
  }
```

Honest reading: "takes one integer argument; if it is greater than the field at offset 8,
returns false; otherwise subtracts it from that field and returns true." The source is
`benchWithdraw(amount) { if (amount > balance) return false; balance -= amount; return
true; }`, so offset 8 is `balance` and `a1` is `amount`, but **the binary does not say
that**. Report the structure; say the names are not in the snapshot and `classes` confirms
the class declares no name for offset 8. This is the case where a plausible story is
easiest to invent and most dangerous to.

### Arithmetic, a loop, and tagged integers

```
$ jadart lift $F benchComputeChecksum
// benchComputeChecksum(a0)  0x1eecc0  (156 bytes)
  var t0 = 0;
  var t1 = 0;
  while (true) {
    if (t1 >= (a0.field_0xc.field_0x8.toSigned(32) >> 1)) break;
    t0 = ((t0 & 0xffffffff) * 31 + a0.field_0xc[t1]).toUnsigned(32);
    t1 += 1;
  }
  return t0;
```

The algorithm is fully recovered: accumulate `acc = (acc * 31 + element) & 0xffffffff`
over a list. Two spellings are machine detail, not the program:

- `>> 1` and `.toSigned(32)` untag a Dart `Smi`. A small integer is stored shifted left by
  one with the low bit as a tag, so the length field read as `.field_0x8.toSigned(32) >>
  1` is just the length. `a0.field_0xc[t1]` is element `t1` of the list `a0.field_0xc`.
- `.toUnsigned(32)` is the `& 0xffffffff` from the source. `(t0 & 0xffffffff) * 31` shows
  the mask applied before the multiply.

The multiplier 31, the 32-bit mask and the `* 31 + element` recurrence are all exact. That
is enough to reproduce the checksum offline without running the app.

### A computed secret: the key comes out in the open

```
$ jadart lift $F benchDecodeFlag
// benchDecodeFlag(a0)  0x1ee9f0  (272 bytes)
  var t0 = Base64Codec#decode(...);
  ...
      var t7 = t3[t6] ^ 66;
  ...
  return Utf8Codec#decode(const Utf8Codec{...}, t4);
```

Honest reading: "base64-decodes the argument, XORs each byte with 66 (0x42), and UTF-8
decodes the result." The XOR key `66` is recovered directly from the arithmetic. This is
the whole point of `constants` and tier 3 on a hardened target: the derivation is in the
binary even when the plaintext is not. `Base64Codec#decode(...)` is an instance call whose
argument list was not read (`#` means called on an object without a dispatch lookup; the
`(...)` is the gap). You can state the transform and reproduce it; you cannot state what
the caller passed unless a caller or a trace shows it.

### Stack arguments and a generic

```
$ jadart lift $F benchFirstOrDefault
// benchFirstOrDefault(...)  0x1eebdc  (80 bytes)
  var t0 = FP.field_0x18;
  var t3;
  if (t0.field_0xc.field_0x8 == 0) {
    var t1 = FP.field_0x10;
    t3 = t1;
  } else {
    var t2 = ListBase#get:first(t0);
    t3 = t2.toSigned(32) >> 1;
  }
  return t3;
```

The `(...)` signature means the arguments arrive on the stack (a generic function carries
a type-argument vector), so they are read as frame slots `FP.field_0x18` and
`FP.field_0x10` rather than as `a1`, `a2`. Honest reading: "if a length-like field of the
first argument is zero, return the second argument; otherwise return the first element of
the first." The source is `items.isEmpty ? fallback : items.first`. Do not name the slots
"items" and "fallback" in a finding; call them the first and second stack arguments.

## Calls, in one place

- **Direct**: `Uri.parse(t3)` (static or constructor), `Encrypter#decrypt(t1, t4)`
  (instance call without dispatch; `#` because Dart has no spelling and the receiver is
  the first argument), `jsonEncode(t10)` (top-level). The class is shown where the
  snapshot states it.
- **Virtual**: `receiver.name(...)` when the dispatch table names the selector,
  `receiver.sel_0x<off>(...)` when it does not. A named selector still may land on many
  functions; `selectors` lists them (see [investigation.md](investigation.md)).
- **Dynamic**: `a0.dyn:toJson()`, the looked-up name as the snapshot holds it beside the
  call.
- **Runtime / stub**: `runtime_0x470(...)` (a VM runtime entry, named by its thread slot),
  `new List()`, `throw`, `InitLateStaticField(...)`. A call that never returns prints as a
  throw.
- **Argument hints**: `t7.sel_m0x1000(...);   // x2 holds "title"` tells you a constant an
  argument register held at the call. The list stays `(...)` because it is not proven the
  callee takes it. `// also loads, shown on no line: "a", "b"` lists strings the body
  loads that no printed line shows.

## Control flow and the gaps in it

`if`/`else`/`while`/`for` are recovered from the control-flow graph. The residue:

- `goto L_0x1234;` is an edge the structurer could not nest; about one function in seven
  of the test app has one. Do not call it "a loop" without tracing the label.
- `break L;` / `continue L;` are such a jump that Dart does have a statement for.
- `// reached by no edge in this graph` marks code no shown branch leads to (often a
  monomorphic or catch entry). A section under it lists what it could be; the output says
  which only where the snapshot proves it.
- A `try` prints its handler as a catch entry section, with `e0` the exception and `st0`
  the stack trace, and a line naming what the try covers.
- `?` in a condition means the test was not read: do not pick an outcome.

## Closures, records, async in brief

- **Closure**: `return new Closure(sub_0x1eec70, t0);`: the captured variables go into a
  `Context` and the body is a separate function (`sub_0x...`). `context` prints it under
  the function that makes it, and `lift` of that address prints it alone.
- **Record**: `return (a0 << 1, a1);`: a record of two values; `a0 << 1` is the first,
  shown Smi-tagged. A returned record is read back at the call as `t.$1`, `t.$2`.
- **Async**: a body opens with `InitAsync(...)` and shows `await ...`; the string
  interpolation and markers survive (`"FLUBENCH{async_marker}:"`). The function was
  lowered to a state machine; the awaits and the data are recoverable, the suspend
  plumbing is not the program.

## Smis: when a number is real and when it is a tag

A constant stored to a field prints as the machine word with a note where it could be a
tagged Smi: `x1.field_0xc = 8;   // 4 if Smi`. The note is one rule for the whole line:
the value is N if it is a tagged Smi and itself otherwise, and nothing so far says which.
Where the code proves a Smi (it untags the value, or the store is into an object the body
made), the integer prints plain. `statusCode == 200` prints as `200`, not the tagged
`0x190`.

## Rebuilding readable Dart, with the gaps marked

To hand tier 3 to a Dart-aware editor or parser, `lift --dart` (and `export --dart`)
respell what Dart cannot say and print a short prelude defining each spelling:
`unknownArgs` for `(...)`, `unknown` for `?`, `ult(a, b)` for `a u< b`, `goto(#L)` for a
jump, `asm("...")` for an unmodelled instruction, `_x$123` for `_x@123`. The text means
the same and is **not a program**: names stay undeclared and every gap is still a word you
can count (`grep -c unknownArgs`). When you rebuild a function or class by hand for a
report, keep each `unknownArgs`, `?`, `field_0xN`, `sel_0x...` and `sub_0x...` visible and
say in prose which parts are recovered and which are placeholders. A reader must be able
to tell a recovered call from one you reconstructed.

```
$ jadart decompile $F BenchAccount
class BenchAccount {
  benchWithdraw(a1) {  // 0x1eebac, 36 bytes
    if (a1 > this.field_0x8) {
      return false;
    } else {
      this.field_0x8 -= a1;
      return true;
    }
  }
}
```

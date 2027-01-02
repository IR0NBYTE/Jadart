# Obfuscated builds

`--obfuscate` renames identifiers in the app and in the Dart and Flutter libraries it
uses. It does **not** encrypt strings, touch const data, or change structure or the call
graph. So on an obfuscated build you lose names and keep everything else. Stop searching
by name; search by shape, by string, and by call-graph position. The examples use the
obfuscated fixture:

```
G=tests/fixtures/obf/lib/arm64-v8a/libapp.so
```

## What is gone, and what is not

Names come back nearly empty:

```
$ jadart classes $G -f Bench
// jadart Tier 0 skeleton  (epoch objectheader-3.12, dart 3.12.2)
// 2179 named classes, 1834 members, 6048 strings recovered

$ jadart functions $G -f bench
// 0 match the filter
```

The clean build had `BenchAccount` and nine `bench*` functions; here the name filter finds
nothing, because the names were renamed to short tokens. But the strings are untouched:

```
$ jadart strings $G -g FLUBENCH
grep 'FLUBENCH': 2 hits
  FLUBENCH{async_marker}:
  FLUBENCH{str_literal_compare}
```

Both `FLUBENCH{str_literal_compare}` and the async marker survive obfuscation. Strings are
your main handle on an obfuscated build.

## Find a function by what it does: `functions --uses`

Since the error messages and channel names of Dart and Flutter survive, you can find a
function by a string or constant it loads, or a function it calls, even though its name is
gone:

```
$ jadart functions $G --uses "str_literal_compare"
// 1 match the filter
// what a call through the dispatch table or a register may reach is not followed ...
address           size  calls    in   vin  name
0x159098            76      1     1     -  sub_0x159098
    loads "FLUBENCH{str_literal_compare}"  pool_0x9798
```

`sub_0x159098` is the obfuscated build's `benchCheckSecret`, found not by name but by the
string it loads. `--uses` matches `strings -g` form, given twice asks for both texts, and
`--depth N` follows up to N direct calls so a function that reaches the text through a
helper is found too (the line then says the path). Virtual calls are not followed, so a
listed function has the code and an unlisted one may still reach the text another way.
Then `lift $G 0x159098` reads it.

You will meet that address again and again, so give it a name as soon as you have shown
what it does, and put what shows it beside it:

```
$ jadart rename $G 0x159098 checkSecret
// 0x159098 is checkSecret^ now
$ jadart note $G 0x159098 "true when a0 is the literal. Nothing else loads it (--uses)"
// 0x159098 has the note now
$ jadart lift $G checkSecret
// checkSecret^(a0)  0x159098  (76 bytes)
//^ true when a0 is the literal. Nothing else loads it (--uses)
  return a0.==("FLUBENCH{str_literal_compare}");
$ jadart xrefs $G function checkSecret
// checkSecret^  0x159098
  1 direct call site
```

Every body that calls it prints `checkSecret^(...)` from then on. The same works for a
selector (`sel_0x4def`), a static field (`THR.field_0x78.field_0xad1`) and a pool entry
(`pool_0xb18`) with no name of its own. What a class called `zv` is goes into a comment,
`jadart note $G "class zv" "..."`, which stands at its head in `decompile` and `export`.
Name what you have shown and nothing else: [SKILL.md](../SKILL.md) has the rules.

What calls a method through the dispatch table is mostly lost with the names. `vin` is `?`
then, and `xrefs` says `not known which virtual calls may land here`, with how many can at
the most. Neither means that nothing calls it.

Behaviour-level categories (`behavior`) are weak here, because most code has no library:
the report says how many functions it could not place. Lead with `strings`,
`functions --uses` and `constants` instead.

## Recover library names from a reference: `signatures` and `--sigs`

The library code is the same code every app of that Dart release ships, so its names can
come from a build where they survived. `info` on the obfuscated build prints the exact
recipe, including which Flutter release to build the reference with:

```
[names]
  this build is obfuscated. A reference build with names brings back the names
  of library code and the identifiers this app shares with it:
  1. build any app with one of Flutter 3.44.1 to 3.44.9 ...
       flutter create ref
       (cd ref && flutter build apk --release --target-platform android-arm64)
  2. jadart signatures ref/.../app-release.apk -o reference.sig
  3. jadart export APP -o out --sigs reference.sig
       jadart symbols APP --sigs reference.sig --identifiers
```

Build one or more reference apps of the same release, make a signature file, then pass
`--sigs` to any command:

```
jadart signatures ref1.apk ref2.apk ref3.apk -o dart312.sig
jadart lift $G 0x159098 --sigs dart312.sig
jadart symbols $G --sigs dart312.sig --identifiers
```

- A matched name **ends in `~`**: it was inferred from another binary, not read from this
  one, and a name read from this build always wins over a matched one. Several references
  are better than one: a shape two functions share names nothing, and references disagree
  rather than guess.
- On an obfuscated build the file also recovers **identifiers**: class and argument names
  the app shares with a reference, because the obfuscator gives each identifier one new
  name for the whole program. `symbols --identifiers` lists each with its witnesses and
  evidence; only identifiers two or more functions agree on and nothing contradicts are
  shown.
- A recovered name can be asked for as printed (`State~`), without the mark (`State`), or
  as the binary has it (`Xy`); all three find it.

## What cannot be recovered

The app's own code is in no reference, so a class or function only the app defines stays
unnamed: `signatures` names library code and shared identifiers, not the app's private
names. Virtual-dispatch selectors get almost no names on an obfuscated build, because
naming a selector needs class names to agree on it; `selectors` recovering few names there
is expected, not a malfunction. Say this plainly in a report: library code and shared
identifiers were recovered by reference; the app's own identifiers were not, and no static
method recovers them. If you must have them, that is a job for a dynamic trace
([dynamic.md](dynamic.md)), not for a guess.

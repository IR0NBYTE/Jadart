# The native engine

Jadart is pure Python and stays so: nothing on this page is needed to install or run
it. The native engine is an optional shared library that lifts the bodies of tier 3
faster than CPython does, from the same source and to the same text, byte for byte.
This page says what it is, how it is built and found, what holds it to Python's text,
and what a change of the lifter has to mind.

## What it is

`jadart/native/translate.py` and `codegen.py` turn the modules of the lifter
themselves (`expr.py`, `cfg.py`, `disasm.py`, `x64lift.py` and the others listed in
`jadart/native/build.py`) into one C++ file. `jadart/native/rt/` is a small runtime
under it, written for this and nothing else: integers in a tagged word and big ones
beside them, strings, lists, dicts and sets laid out and probed as CPython lays them
out, so that a set is walked in the same order, the regular expressions of the source
as C++ functions (`regexgen.py`), and the calls of the standard library the lifter
makes. Instructions are decoded by capstone's own `cs_disasm`, through the handle the
Python binding holds, with no Python between two of them.

There is one source. No rule of the lifter is written a second time: the Python
modules are what is translated, what is read, and what runs wherever there is no
engine.

| file | holds |
|---|---|
| `translate.py`, `codegen.py` | the translator: modules, classes and functions to C++ |
| `regexgen.py` | a matcher in C++ for each pattern the source hands to `re` |
| `gen_dispatch.py` | writes `rt/rt_dispatch.inc` and `avail.json` from the runtime's headers; run it after a change of `rt_lib.h` or `rt_names.h` |
| `rt/` | the runtime |
| `build.py` | `python -m jadart.native.build`: translate, compile, link, seal |
| `__init__.py`, `wire.py` | the loader, the seal, and the flat byte form values cross in |
| `check.py` | the running program held against what the engine was made from |
| `glue.py` | the one function `export` enters the engine at |
| `lifts.py` | the process the engine runs in, and what `export` asks of it |

## Exact or given up

The engine either does precisely what CPython does or gives the function up, and
Python lifts it. It gives a function up for:

- a construct or a call the translator does not follow (the build prints them, with
  the function and the line);
- a value it does not handle the way CPython does: a class it cannot name, an
  attribute the running Python has and the engine does not, a format it has no exact
  form for;
- an error it does not model: a `TypeError`, a `NameError`, an exception whose words
  it would have to write;
- a call deeper than a third of what Python's recursion limit leaves, less a margin,
  so that it never answers where Python would have stopped with `RecursionError` and
  printed the flat listing;
- a lift that takes more than `JADART_NATIVE_MEM_MB` megabytes (1536).

`export` asks the engine for each body the way it asks a worker process for a piece
(`workers.py`): an answer that does not come is `None`, and the caller does the work.
The engine never runs in the process that asks. `lifts.py` forks a process for it and
asks one function at a time over two pipes, so a crash of the engine takes neither
the export nor a worker down. That process is used until it has given one function
up, or has taken its share of memory, and the next question starts a fresh fork: the
engine frees nothing while it runs, and what a call that was given up left behind is
never read again. Each worker of `--jobs` has such a process of its own. A process
with threads starts none, as it starts no workers, and lifts in Python.

The share is 512 MB, or less where the processes of the run would come to more than a
quarter of the memory, which is what the workers may take; not less than 64 MB
(`lifts._room`). A fresh process has worked nothing out yet, so less room costs time: on
the clean fixture with 4 workers an export takes 17 s of CPU time and 2.1 GB of memory
at 512 MB, a quarter more time and 1.1 GB at 256, half as much again and 0.7 GB at 128,
nearly twice the time and 0.5 GB at 64. In Python it takes 55 s and 0.3 GB. A function
of 65 KB of code took 1.6 GB by itself. Where memory runs out all the same, the engine's
process is the first the system ends (`oom_score_adj`), and Python lifts what it was at.

The engine answers for the program it was made from and given. The source says what
a name of a module or of a class stands for, and the generated code relies on it; a
running program can say otherwise (a function bound again from elsewhere, a method
put in another's place, an attribute stored on a function, a limit or an entry of a
table changed after the engine took the program's state). `check.py` holds the
running program against the rows the translator wrote into the library:

- every name the source binds once and for certain, and every method, by the
  definition it is; what is stored on each function;
- every global, value of a class and default the engine was given: a number or a
  text by what it says, anything else by being the same object;
- the items of every table that nothing in the program changes in place (the
  translator reads that off every use of its name), and the tables inside it unless
  the program takes items out of it or hands it on.

It looks when the engine is loaded, and a program that is not what its source says
gets no engine. It looks again before the bodies of each image are asked for: one
difference and that image is lifted in Python, and the next image is asked again.
So what a test changes with `monkeypatch`, or a program that uses Jadart changes for
itself, an export sees, engine or none. Not found: a change inside a table the
lifter writes to itself (its caches), or inside a list or dict the lifter takes out
of a table.

The engine prints and reads numbers as C does whatever locale the process has
chosen, as Python's own `repr`, formats and `float()` do. The decoder is the
process's own and prints an operand under the process's locale, for Python and for
the engine alike.

The session of `jadart serve` and the cache on disk belong to the process that asks
(`keep._live`, `keep._disk`). The engine is given `None` for both, so a function
marked `kept` is, in the engine's process, the function itself. What it works out
there is the same value and is not written to the cache.

Nothing on the engine's side stops an export. A process of the engine that died is
replaced, and after four in a row that died without an answer the engine is left
alone for the rest of the run; so is one that has given up 32 functions and more
than it answered. One that has not answered after `JADART_NATIVE_WAIT_S` seconds
(60, and two more for each thousand bytes of the code) is ended. An answer that is
not what `glue.body` gives (five parts of the right kinds, the last a list of
texts), an error while asking, a word in the environment that is no number, a
package that came without `jadart/native`: each time Python lifts, and the text is
the same.

The engine's process holds nothing of the process that asks but the two pipes: it
closes every other descriptor it was born with and puts its standard ones on the
null device, so a worker that dies is seen to be dead at once and nothing of the
engine reaches the terminal. Where the asker itself is killed during a lift, the
engine's process ends by itself a second after the time the asker would have
waited.

## Building it

    python -m jadart.native.build        # writes jadart/native/libjadart_native.so

It needs Linux, a C++20 compiler (`g++` or `clang++`, or the one `CXX` names) and
nothing else. The generated file takes about two minutes and 1.5 GB. It is compiled at
`-O1` and the runtime at `-O2`: nearly all the time of a lift is spent in the runtime,
and `-O2` on the generated file takes twice as long for no gain that could be measured.
`-O N` sets one level for both, 0 to 3 or `s`; there is no `fast`, which would let the
compiler take floats for what Python's are not. Where there is no compiler nothing is
lost, and nothing builds by itself: an install stays pure Python until this command is
run. Two builds into one place at once each leave a whole library with its own seal, the
later one last. Two builds of one source by one compiler are the same bytes, whatever
folders they are made in.

`python -m` takes the package of the folder it is run in before the installed one. In
a checkout the command builds for the checkout, and says so where another copy is
installed: run it in another folder to build for that one.

Every comparison with Python was made on Linux on x86_64. For Linux on arm64 the
runtime compiles and nothing of it has been run: there, run the tests named below
before the engine is relied on. On macOS and Windows the build stops with one line and
Jadart lifts in Python.

The library is sealed. `libjadart_native.so.seal` holds a digest of the library and
of everything it was made with: the translator, the runtime, the loader. The library
itself carries a digest of each module it was translated from. `jadart.native.Engine`
refuses a library whose seal does not match what it finds, before any of it runs, and
one that ends before its own header says it does, whatever its seal: the system's
loader would take the process down with it. So an engine built from another version of
the source is never used: after a change under `jadart/`, build again, or Jadart lifts
in Python.

## Finding it and switching it off

| variable | does |
|---|---|
| `JADART_NATIVE=0` | no engine (`off`, `no` and `false` say the same) |
| `JADART_NATIVE_LIB` | the library to load, instead of the one beside the package |
| `JADART_NATIVE_RECYCLE_MB` | how much the engine's process takes before it is replaced (512, less with little memory) |
| `JADART_NATIVE_MEM_MB` | the most one lift may take before it is given up (1536) |
| `JADART_NATIVE_WAIT_S` | how long an answer is waited for before the function is Python's (60) |
| `JADART_NATIVE_HUGE=0` | do not ask the system for large pages |

A value that is no whole number above zero, in plain digits, is the default.
`JADART_NATIVE` is read before every image, the others when the engine is loaded.

Nothing in the output says whether the engine was used: the tree is the same. Where a
library is there and is not used, because it was built from other sources, say, `export`
says why in one line on stderr, once in a process and not under `-q`. In a program,
`jadart.native.lifts.last` holds what the engine answered and gave up in the process
that asked, by reason, and its `off` says why it was not used.

One library serves every CPython on a system and CPU, 3.9 to 3.15. PyPy and the builds
of CPython without a global lock lift in Python. It is loaded through `ctypes` with a
flat byte interface and is no CPython extension. At start the loader tells it what
differs between versions: the hash of `None`, the Unicode tables, which names each
builtin type has, how deep this Python recurses.

## What holds it to Python's text

- `tests/test_native.py` needs no engine. It exports through `lifts.py` with a
  stand-in that gives functions up, dies, is gone when asked, does not answer in
  time, answers what is no body and is replaced every few functions, alone and under
  workers, and each tree must be the tree Python writes by itself. The stand-in's
  process must hold nothing of its asker's and end by itself once the asker is
  killed. With an engine built here the same file exports with it: alone, with the
  cache on disk open, under workers, and not at all while a table of the lifter is
  changed.
- `tests/test_native_cases.py`, under `JADART_NATIVE_TESTS=1` and with a compiler,
  builds an engine from the small programs of `tests/native/jdt/` and calls each in
  Python and in the engine: about 16,000 calls that must give the same value, or be
  given up where the case allows it and never answered another way. It changes the
  running program in every way `check.py` knows, which must each be found and
  forgotten once undone, prints and reads floats under a locale with a decimal
  comma where the system has one, tries the seal on damaged copies, and the start
  on small stacks. A second build has to be the same bytes, and one at `-O0` has to
  answer the same: nothing may hold only because a compiler leaves something out.
- The `native` job of CI builds the engine, runs the whole suite with it in place,
  and exports three fixtures with it and without. `diff -r` must find nothing. A
  worker of pytest-xdist has a thread and so starts no engine: the tests that reach
  the engine there are the ones that run a process of their own.

A fault of the engine is a function it answers another way than Python. Add the
smallest program that shows it to `tests/native/jdt/` (a `t_` function where the
engine must answer, an `x_` function where it may give up) before the fix.

## When the lifter changes

Write Python as before. Where the translator does not follow a construct, the build
names the function and the reason, and that function is left to Python: slower,
never wrong. A small rewrite of the Python that keeps its text, its speed and its
readability is fine where the function matters; none was needed so far.

Three things to know:

- A class of the lifter is what its body says. `Cls.name = Cls.other` as a statement
  of the module itself is followed; any other store to an attribute of a class at
  that level, and the same store under an `if`, a loop or a `try`, leaves the whole
  class to Python. What a module stores on one of its functions (`fn.name = value`)
  is handed to the engine when it is loaded.
- A setting the lifter reads belongs in a name of its module, bound once. A module
  that binds a name of its own again from inside a function (`global`) gets no
  engine for the images lifted while the name holds another object than it did when
  the engine was loaded. A table of settings is one no function writes to: write to
  it from a function, and it counts as a cache of the lifter, which nothing watches.
  Pass it to a function, or take a table out of it, and only its own items are
  watched, not what the tables inside it hold.
- What the tables of an image work out once, at the first question, has to be worked
  out before they are handed to the engine, or every process of the engine works it
  out again. `glue.ready` asks those questions, as `first_use` in `export.py` does
  before the workers start; a new lazy table belongs in both. A class whose
  `__getstate__` leaves such tables out, since the cache on disk is not to hold them,
  has a `handed` beside it that says what the engine is given.

## Releases

The wheel stays `py3-none-any` and carries the sources of the engine, not a
library. A release can add prebuilt libraries, one per system and CPU since they do
not depend on the Python version: `libjadart_native.so` and its seal, built by the
`native` job from the tagged source, as assets of the release or as a companion
wheel that holds only those two files. `JADART_NATIVE_LIB` points at one wherever it
is. The seal makes a library of another release harmless: it is not loaded.

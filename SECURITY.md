# Security policy

Jadart is made to open binaries its user did not build and does not trust, so every
input is treated as hostile.

## What a crafted input must not do

- Execute code, or make Jadart load a file the user did not name.
- Write outside the directory given to `export -o` or `mcp --out`, the file given to
  `signatures -o` or the socket given to `serve --socket`.
- Use memory or disk without bound.
- Parse without an error and give a structurally wrong result.

## What is in place

- Every read of the stream is bounds checked. Truncated, empty and corrupted snapshots
  exit 2 with a message.
- A member of an APK or IPA is inflated under a size limit, and nothing is unpacked to
  disk.
- `export` removes `.` and `..` from every library URL before using it as a path. A path
  is limited to 16 directories, 120 bytes a component and about 400 bytes in all, and
  no file is written over another, also on a file system that ignores case.
- `mcp` opens the files on its command line and those under `--root`, as told by where a
  path leads once its links are followed. It writes new files under `--out`, and none
  without it.
- An ELF or Mach-O whose tables come to more bytes than the file holds exits 2.
- A stripped binary with more than two snapshot magics exits 2 before any is parsed.
- A features string longer than 4096 bytes exits 2.
- An unknown format version is refused. A snapshot read with the wrong grammar gives a
  believable object graph, and someone auditing an app would act on it.

## Reporting

Report privately with a GitHub security advisory on the repository. Include the input
if you can share it, or how to make one. There is no bounty. You are credited in the
release notes if you want to be.

In scope:

- anything in the first list above;
- path traversal, resource exhaustion, writes outside the output directory;
- a crafted input that passes every gate of `jadart verify` with a wrong parse.

Not in scope, and welcome as ordinary issues:

- a refusal of an unknown release, an unsupported target or a file that is not Flutter;
- an error with a message and exit code 1 or 2;
- exit code 3 or a Python traceback. Both are bugs in Jadart;
- findings in `capstone`, which belong upstream.

## Use

Whether you may analyse a given binary depends on where you are and on what you agreed
to when you got it. That is for you to establish.

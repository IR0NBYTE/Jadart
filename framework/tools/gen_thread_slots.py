#!/usr/bin/env python3
"""Generate vmstubs.THREAD_SLOTS, the Thread offsets a cut of expr.strip_boilerplate
reads, from each release's runtime/vm/compiler/runtime_offsets_extracted.h (#509), and
the entry of the CallToRuntime stub a call into the runtime goes through (#578).

The header gives every offset per target, per PRODUCT or not and per pointer model,
as `AOT_Thread_<slot>_offset` constants under preprocessor conditions. Its layout
changed over the releases: to 3.1 PRODUCT is an outer #if/#else around every target,
and from 3.2 on it sits inside each section's own condition. The parser tracks the
nesting, so it reads both, and takes the PRODUCT TARGET_ARCH_ARM64 rows.

    python3 tools/gen_thread_slots.py                  # every release versions.py has
    python3 tools/gen_thread_slots.py 3.12.2 3.13.0    # some releases

    python3 tools/gen_thread_slots.py --x64            # X64_THREAD, for x86_64

It prints the table to paste into jadart/vmstubs.py. The files are fetched through
tools/sdk_source.py, which caches them.

x86_64 has no register for null, true, false, the heap base or the dispatch table and
reads each off the thread, so its table is those offsets (X64_COLUMNS, #589). The slots
THREAD_SLOTS and THREAD_JUMPS list sit at the same offsets on both machines, below the
register save area whose size is the first thing to differ, and `--x64` fails where a
release says otherwise.
"""
from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from sdk_source import fetch, FetchError  # noqa: E402

HEADER = "compiler/runtime_offsets_extracted.h"
#: The constants read, by the column names of vmstubs.THREAD_SLOT_NAMES.
SLOTS = {"Thread_stack_overflow_shared_without_fpu_regs_entry_point_offset": "so_nofpu",
         "Thread_stack_overflow_shared_with_fpu_regs_entry_point_offset": "so_fpu",
         "Thread_stack_limit_offset": "stack_limit", "Thread_top_offset": "top",
         "Thread_end_offset": "end",
         "Thread_field_table_values_offset": "field_table",
         "Thread_object_null_offset": "objects",
         "Thread_write_barrier_entry_point_offset": "objects_end",
         "Thread_call_to_runtime_entry_point_offset": "call_to_runtime"}
COLUMNS = ("so_nofpu", "so_fpu", "stack_limit", "top", "end", "field_table", "objects",
           "objects_end", "call_to_runtime")
#: The same for x86_64, by the column names of vmstubs.X64_THREAD_NAMES.
X64_SLOTS = {"Thread_object_null_offset": "null", "Thread_bool_true_offset": "true",
             "Thread_bool_false_offset": "false", "Thread_heap_base_offset": "heap_base",
             "Thread_dispatch_table_array_offset": "dispatch_table",
             "Thread_write_barrier_mask_offset": "barrier_mask",
             "Thread_double_negate_address_offset": "double_negate",
             "Thread_double_abs_address_offset": "double_abs"}
X64_COLUMNS = tuple(X64_SLOTS.values())
#: vmstubs.THREAD_JUMP_STUBS' slots, which `--x64` holds to be arm64's.
JUMPS = {f"Thread_{n}_offset": n for n in (
    "slow_type_test_entry_point", "switchable_call_miss_entry",
    "allocate_object_entry_point", "allocate_object_slow_entry_point")}
_ROW = re.compile(r"\bAOT_(Thread_\w+_offset) = (0x[0-9a-fA-F]+|\d+);")


def _holds(stack, what):
    """Whether the conditions open in `stack` say `what` is defined (True), say it is
    not (False), or say nothing of it (None). Each entry is a condition and whether
    its #else arm is the one open."""
    ans = None
    for cond, neg in stack:
        for m in re.finditer(r"(!?)defined\((\w+)\)", cond):
            if m.group(2) == what:
                on = m.group(1) != "!"
                ans = (not on) if neg else on
    return ans


def parse(text: str, arch: str = "ARM64", slots=None, columns=COLUMNS) -> dict:
    """The PRODUCT offsets of `text`, a runtime_offsets_extracted.h, for `arch`, as
    {compressed: the offset of each of `columns`}, for each pointer model with all of
    them. A constant given twice for one model must agree."""
    slots = SLOTS if slots is None else slots
    text = re.sub(r"=\s*\n\s*", "= ", text.replace("\\\n", " "))
    stack, got = [], {}
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("#if"):
            stack.append((s, False))
        elif s.startswith("#elif"):
            stack[-1] = (s, False)
        elif s.startswith("#else"):
            stack[-1] = (stack[-1][0], True)
        elif s.startswith("#endif"):
            stack.pop()
        elif (m := _ROW.search(s)) and m.group(1) in slots:
            if not (_holds(stack, "TARGET_ARCH_" + arch) and _holds(stack, "PRODUCT")):
                continue
            key = (bool(_holds(stack, "DART_COMPRESSED_POINTERS")), slots[m.group(1)])
            off = int(m.group(2), 0)
            if got.setdefault(key, off) != off:
                raise ValueError(f"{key}: {got[key]:#x} and {off:#x}")
    if columns is X64_COLUMNS:
        # From 3.0 on the slot is in the Thread only where pointers are compressed.
        got.setdefault((False, "heap_base"), None)
    return {c: tuple(got[(c, n)] for n in columns)
            for c in (True, False) if all((c, n) in got for n in columns)}


def row(tag: str, rows: dict) -> str:
    """The line of the table for `tag`, compressed first."""
    def cols(c):
        return "(" + ", ".join("None" if v is None else f"{v:#x}" for v in rows[c]) + ")"
    return f"    '{tag}':\n        ({cols(True)},\n         {cols(False)}),"


def main(argv=None) -> int:
    tags = list(sys.argv[1:] if argv is None else argv)
    x64 = "--x64" in tags
    tags = [t for t in tags if t != "--x64"]
    if not tags:
        sys.path.insert(0, os.path.join(HERE, ".."))
        from jadart.versions import known_epochs
        tags = sorted({e.dart for e in known_epochs()},
                      key=lambda t: [int(x) for x in re.findall(r"\d+", t)])
    names = X64_COLUMNS if x64 else COLUMNS
    print(f"{'X64_THREAD' if x64 else 'THREAD_SLOTS'}: dict[str, tuple] = {{")
    print("    # (" + ", ".join(names[:6]) + ",")
    print("    #  " + ", ".join(names[6:]) + ")")
    for tag in tags:
        try:
            text = fetch(tag, HEADER).decode()
            rows = (parse(text, "X64", X64_SLOTS, X64_COLUMNS) if x64 else parse(text))
            for slots in (SLOTS, JUMPS) if x64 else ():
                cols = tuple(slots.values())
                if parse(text, "X64", slots, cols) != parse(text, "ARM64", slots, cols):
                    print(f"error: {tag}: x64 and arm64 differ in {cols}",
                          file=sys.stderr)
                    return 1
        except FetchError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        if set(rows) != {True, False}:
            print(f"error: {tag}: no PRODUCT rows for both pointer models",
                  file=sys.stderr)
            return 1
        print(row(tag, rows))
    print("}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

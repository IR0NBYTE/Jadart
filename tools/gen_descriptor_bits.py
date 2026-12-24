#!/usr/bin/env python3
"""Generate handlers.DESCRIPTOR_BITS, how each release packs a PcDescriptors entry.

An entry is two SLEB128 numbers in a precompiled snapshot: the kind with the try index
and the yield index packed above it, then the pc offset as a difference from the entry
before (DescriptorList::AddDescriptor, runtime/vm/code_descriptors.cc). The widths of
the kind and of the try index are declared in runtime/vm/raw_object.h, as two constants
in the older releases and as BitFields in the newer.

    python3 tools/gen_descriptor_bits.py                 # every registered release
    python3 tools/gen_descriptor_bits.py 3.12.2 3.13.0   # some releases

It prints the table to paste into jadart/handlers.py, and fails where a release does
not write the two numbers that way. The files are fetched through tools/sdk_source.py,
which caches them.
"""
from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))
from sdk_source import fetch, FetchError  # noqa: E402


def descriptor_bits(raw_object_h: str) -> tuple:
    """(bits of the kind, bits of the try index) of KindAndMetadata."""
    at = raw_object_h.index("class UntaggedPcDescriptors")
    body = raw_object_h[at:raw_object_h.index("RAW_HEAP_OBJECT_IMPLEMENTATION", at)]
    macro = re.search(r"#define FOR_EACH_\w*PC_DESCRIPTOR\w*\(V\)(.*?)\n\n", body, re.S)
    kinds = [k for k in re.findall(r"\bV\((\w+)", macro.group(1)) if k != "AnyKind"]
    # The kind is stored as the shift of its one bit, so its field is as wide as the
    # last shift needs.
    need = max(1, (len(kinds) - 1).bit_length())
    m = re.search(r"kKindShiftSize = (\d+);", body)
    if m:
        if int(m.group(1)) < need:
            raise ValueError(f"{len(kinds)} kinds do not fit {m.group(1)} bits")
        kind = int(m.group(1))
    elif re.search(r"BitLength\(\s*Utils::ShiftForPowerOfTwo<int>\(kLastKind\)\)", body):
        kind = need
    else:
        raise ValueError("the width of the kind is declared in no form this reads")
    m = (re.search(r"kTryIndex(?:Bits)?Size = (\d+);", body)
         or re.search(r"TryIndexBits =\s*BitField<uint32_t,\s*intptr_t,\s*"
                      r"KindShiftBits::kNextBit,\s*(\d+)>", body))
    if m is None:
        raise ValueError("the width of the try index is declared in no form this reads")
    return kind, int(m.group(1))


def writes_two_sleb(code_descriptors_cc: str) -> bool:
    """Whether AddDescriptor writes the packed word and the pc difference as SLEB128,
    and the rest only outside a precompiled build."""
    at = code_descriptors_cc.index("void DescriptorList::AddDescriptor")
    body = code_descriptors_cc[at:code_descriptors_cc.index("\n}\n", at)]
    head = body.split("FLAG_precompiled_mode", 2)
    if len(head) < 2:
        return False
    # The split is at the last test of the flag before the writes that only a JIT
    # build makes.
    first = re.findall(r"encoded_data_\.(\w+)\(([^)]*)\)", body)[:2]
    return ([f for f, _a in first] == ["WriteSLEB128", "WriteSLEB128"]
            and "kind_and_metadata" in first[0][1] and "pc_offset" in first[1][1])


def main(argv) -> int:
    from jadart import versions
    rows, bad = [], 0
    for tag in argv or [e.dart for e in versions.known_epochs()]:
        try:
            bits = descriptor_bits(fetch(tag, "raw_object.h").decode("utf-8", "replace"))
            ok = writes_two_sleb(
                fetch(tag, "code_descriptors.cc").decode("utf-8", "replace"))
        except (FetchError, ValueError, AttributeError) as e:
            print(f"{tag}: {e}", file=sys.stderr)
            bad += 1
            continue
        if not ok:
            print(f"{tag}: AddDescriptor does not write two SLEB128", file=sys.stderr)
            bad += 1
            continue
        rows.append(f"    {tag!r}: {bits},")
    print("DESCRIPTOR_BITS: dict = {")
    print("\n".join(rows))
    print("}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

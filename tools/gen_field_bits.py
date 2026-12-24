#!/usr/bin/env python3
"""Generate fields.SHARED_BIT, the position of Field::SharedBit in each release.

A Field's `kind_bits` are declared in runtime/vm/object.h, as an enum that counts from
`kConstBit = 0` in the older releases and as a chain of `BitField<..., Prev::kNextBit>`
in the newer. This reads either and prints the bit of `SharedBit`, or None where the
release has none.

    python3 tools/gen_field_bits.py                  # every release with a Thread layout
    python3 tools/gen_field_bits.py 3.12.2 3.13.0    # some releases

It prints the table to paste into jadart/fields.py, and fails where StaticBit is not
bit 1, which fields._STATIC_BIT holds for every release. The files are fetched through
tools/sdk_source.py, which caches them.
"""
from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))
from sdk_source import fetch, FetchError  # noqa: E402


def field_bits(text: str) -> dict:
    """name -> (position, width) for each bit field of Field::kind_bits."""
    at = text.index("class Field : public Object")
    body = text[at:text.index("\nclass ", at + 10)]
    m = re.search(r"enum \{\s*kConstBit = 0,(.*?)\};", body, re.S)
    if m:
        names = re.findall(r"\bk(\w+Bit)\b", re.sub(r"//.*", "", m.group(1)))
        return {name: (n, 1) for n, name in enumerate(["ConstBit"] + names)}
    out = {}
    for m in re.finditer(r"using (\w+) =\s*BitField<([^;]*?)>;", body, re.S):
        args = [a.strip() for a in m.group(2).split(",")]
        prev = re.match(r"(\w+)::kNextBit", args[2]) if len(args) > 2 else None
        pos = sum(out[prev.group(1)]) if prev else int(args[2]) if len(args) > 2 else 0
        out[m.group(1)] = (pos, int(args[3]) if len(args) > 3 else 1)
    return out


def main(argv) -> int:
    from jadart.vmstubs import THREAD_SLOTS
    rows, bad = [], 0
    for tag in argv or sorted(THREAD_SLOTS):
        try:
            bits = field_bits(fetch(tag, "object.h").decode("utf-8", "replace"))
        except (FetchError, ValueError, KeyError) as e:
            print(f"{tag}: {e}", file=sys.stderr)
            bad += 1
            continue
        if bits.get("StaticBit") != (1, 1):
            print(f"{tag}: StaticBit is {bits.get('StaticBit')}", file=sys.stderr)
            bad += 1
        shared = bits.get("SharedBit")
        rows.append(f"    {tag!r}: {shared[0] if shared else None},")
    print("SHARED_BIT: dict = {")
    print("\n".join(rows))
    print("}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

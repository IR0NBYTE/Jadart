#!/usr/bin/env python3
"""Generate a versions.py Epoch entry for a Dart release, from that release's own source.

No binary of that release needs to exist. Everything an Epoch carries is derivable from
source we can fetch by tag:

  hash                  MD5 over the 15 files in tools/make_version.py   (sdk_source.py)
  num_predefined_cids   the length of the expanded CLASS_ID_LIST         (gen_cids.py)
  td_int8_cid           cid of TypedDataInt8ArrayCid, the typed-data anchor
  td_byte_data_view_cid cid of ByteDataViewCid, where the typed-data range ends
  tag layout            the header fields of raw_object.h that ReadCluster decodes
  function_kinds        FOR_EACH_RAW_FUNCTION_KIND, where it is not the usual list

What it does not derive is the per-cluster read grammar. `grammars` is emitted empty, so a
generated epoch refuses to parse until someone has validated it. A profile that claimed
support on the strength of a cid table alone would be the silent mis-parse this project
exists to avoid. The loop is: generate, add to versions.py with grammars filled in from
the closest validated epoch, run `jadart --verify` on a real binary, then keep it only if
every Tier-A gate passes.

    python3 tools/gen_epoch.py --tag 3.11.5
"""
from __future__ import annotations

import argparse
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from sdk_source import (fetch, snapshot_files, snapshot_hash,   # noqa: E402
                        FetchError)
from gen_cids import cid_names_for_tag                    # noqa: E402


#: Widths the header names instead of writing (globals.h).
_WIDTHS = {"kBitsPerByte": 8, "kBitsPerInt8": 8, "kBitsPerInt16": 16,
           "kBitsPerInt32": 32, "kBitsPerInt64": 64}
_TYPE_BITS = {"bool": 1, "int8_t": 8, "uint8_t": 8, "int16_t": 16, "uint16_t": 16,
              "int32_t": 32, "uint32_t": 32}


def _plain(src: str) -> str:
    """`src` without its comments: a declaration may be split by one."""
    return re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", "", src, flags=re.S))


def _sum(expr: str, known: dict):
    """The value of `a + b + 3` over `known` names, or None where a term is not known."""
    total = 0
    for term in expr.split("+"):
        term = term.strip()
        if re.fullmatch(r"\d+", term):
            total += int(term)
        elif term in known:
            total += known[term]
        elif term in _WIDTHS:
            total += _WIDTHS[term]
        else:
            return None
    return total


def header_fields(src: str) -> dict:
    """{field: (position, size)} of the object header word, from a raw_object.h.

    The header declared its fields two ways. To Dart 3.8 an `enum TagBits` gives
    `kCanonicalBit = 1` and `kClassIdTagPos = kSizeTagPos + kSizeTagSize`. From 3.9 each
    field is `using ClassIdTag = BitField<decltype(tags_), T, SizeTagBits::kNextBit,
    20>`, the position of one being the end of another. Both are read, under the name
    without its `k`, `Pos` and `Size`: CanonicalBit, ClassIdTag."""
    src = _plain(src)
    out = {}
    m = re.search(r"enum TagBits\s*\{(.*?)\}", src, re.S)
    if m:
        value = {}
        for name, expr in re.findall(r"(k\w+)\s*=\s*([^,}]+)", m.group(1)):
            got = _sum(expr, value)
            if got is not None:
                value[name] = got
        for name, at in value.items():
            if name.endswith("Bit"):
                out[name[1:]] = (at, 1)
            elif name.endswith("Pos") and name[:-3] + "Size" in value:
                out[name[1:-3]] = (at, value[name[:-3] + "Size"])
    ends = {}
    for name, args in re.findall(
            r"using\s+(\w+)\s*=\s*BitField<\s*decltype\(tags_\)\s*,([^;]*?)>\s*;", src):
        parts = [a.strip() for a in args.split(",")]
        at = 0
        if len(parts) > 1:
            at = _sum(re.sub(r"(\w+)::kNextBit", r"\1", parts[1]), ends)
        if at is None:
            continue
        # BitField's default size: the bits of T, or what is left of the word
        size = (int(parts[2]) if len(parts) > 2 and parts[2].isdigit()
                else _TYPE_BITS.get(parts[0]))
        if size is None:
            continue
        out[name] = (at, min(size, 64 - at))
        ends[name] = at + out[name][1]
    return out


def cluster_tag(src: str):
    """(packing, fields) from the source that holds Deserializer::ReadCluster, or
    (None, None) where the read is not recognised. `fields` names the header fields
    the function decodes for the class id, the canonical flag and the immutable flag.

    To Dart 3.3 the cluster tag is a uint64, `cid << 1 | canonical`, and no header
    field is in it. From 3.4 it is the header word. The immutable flag is ImmutableBit
    there and DeeplyImmutableBit from 3.12, so the names are read and not assumed."""
    m = re.search(r"Deserializer::ReadCluster\(\)\s*\{(.*?)\n\}", _plain(src), re.S)
    if not m:
        return None, None
    body = m.group(1)
    if re.search(r"uint64_t\s+cid_and_canonical\s*=\s*Read<uint64_t>\(\)", body):
        return "cid_and_canonical", None
    if not re.search(r"uint32_t\s+tags\s*=\s*Read<uint32_t>\(\)", body):
        return None, None
    fields = []
    for var in ("cid", "is_canonical", r"is_\w*immutable"):
        m = re.search(rf"\b{var}\s*=\s*UntaggedObject::(\w+)::decode\(tags\)", body)
        if not m:
            return None, None
        fields.append(m.group(1))
    return "objectheader", tuple(fields)


def tag_layout(tag: str):
    """The TagLayout arguments of `tag` as text, or None where a part did not parse.

    Read it, don't assume it. The fields have moved before (the immutable flag is bit 6
    from 3.4 to 3.11 and bit 7 from 3.12), and a wrong shift decodes every cluster tag
    to the wrong cid."""
    reader = None
    for name in snapshot_files(tag):
        if name in ("app_snapshot.cc", "clustered_snapshot.cc"):
            reader = fetch(tag, name).decode("utf-8", "replace")
    packing, need = cluster_tag(reader or "")
    if packing == "cid_and_canonical":
        return 'packing="cid_and_canonical"'
    fields = header_fields(fetch(tag, "raw_object.h").decode("utf-8", "replace"))
    if packing is None or any(n not in fields for n in need):
        return None
    cid, canonical, immutable = (fields[n] for n in need)
    return (f"cid_shift={cid[0]}, cid_bits={cid[1]}, canonical_bit={canonical[0]}, "
            f"immutable_bit={immutable[0]}")


def function_kinds(src: str) -> tuple:
    """FOR_EACH_RAW_FUNCTION_KIND of a raw_object.h, in declaration order.

    Function.kind_tag carries the index, and the list is not part of anything a gate
    checks: Dart 3.15 removed IrregexpFunction and every gate still passed with the
    old numbers. So it is read for every release and compared."""
    m = re.search(r"#define FOR_EACH_RAW_FUNCTION_KIND\(V\)(.*?)\n\s*\n", src, re.S)
    if not m:
        return ()
    body = re.sub(r"/\*.*?\*/", "", m.group(1), flags=re.S)
    body = re.sub(r"//[^\n]*", "", body)
    return tuple(re.findall(r"\bV\((\w+)\)", body))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="generate a jadart Epoch from SDK source")
    ap.add_argument("--tag", required=True, help="Dart SDK tag, e.g. 3.11.5")
    args = ap.parse_args(argv)

    try:
        h = snapshot_hash(args.tag)
        names = cid_names_for_tag(args.tag)
    except FetchError as e:
        print(f"gen_epoch: {e}", file=sys.stderr)
        return 2

    by_name = {v: k for k, v in names.items()}
    td8 = by_name.get("TypedDataInt8ArrayCid")
    bdv = by_name.get("ByteDataViewCid")
    layout = tag_layout(args.tag)

    print(f'    # generated by tools/gen_epoch.py from the Dart {args.tag} sources')
    print(f'    "{h}": Epoch(')
    kind = "cidcanonical" if (layout or "").startswith("packing=") else "objectheader"
    print(f'        name="{kind}-{".".join(args.tag.split(".")[:2])}",')
    print(f'        dart="{args.tag}",')
    if layout is not None:
        print(f'        tag=TagLayout({layout}),')
    else:
        print(f'        # the tag layout did not parse out of raw_object.h and '
              f'ReadCluster; read it by hand')
    print(f'        num_predefined_cids={len(names)},')
    print(f'        td_int8_cid={td8}, td_byte_data_view_cid={bdv}, td_stride=4,')
    kinds = function_kinds(fetch(args.tag, "raw_object.h").decode("utf-8", "replace"))
    sys.path.insert(0, os.path.dirname(HERE))
    from jadart.versions import FUNCTION_KINDS
    if not kinds:
        print(f'        # FOR_EACH_RAW_FUNCTION_KIND did not parse; read it by hand')
    elif kinds != FUNCTION_KINDS:
        print(f'        # not versions.FUNCTION_KINDS: {len(kinds)} kinds, without '
              f'{sorted(set(FUNCTION_KINDS) - set(kinds))}, with '
              f'{sorted(set(kinds) - set(FUNCTION_KINDS))}')
        print(f'        function_kinds={kinds!r},')
    print(f'        # Empty on purpose. The cluster read grammar is not derivable from')
    print(f'        # source here, so this profile refuses every target until someone has')
    print(f'        # run `jadart --verify` on a real binary and seen the Tier-A gates pass.')
    print(f'        grammars=frozenset(),')
    print(f'        notes="generated from Dart {args.tag}; grammar UNVALIDATED",')
    print(f'    ),')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

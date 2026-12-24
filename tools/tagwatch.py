#!/usr/bin/env python3
"""Fail when a released Dart tag carries a snapshot hash jadart has not registered.

A new Dart release that changes the snapshot format arrives as a new version hash, and
until someone registers it every app built with it stops at UnknownEpoch. Nothing in the
suite notices that on its own: the suite only reads the binaries it already has. This
tool closes the gap. For every stable and beta tag from 2.14.0 up it reads the hash from
a recorded table, or computes it from the tag's own source with tools/sdk_source.py, and
exits 1 naming every tag whose hash versions.py does not know and that is not
acknowledged.

It reads Dart tags only, so a Flutter beta that pins a Dart build whose tag is not
published yet is not seen until the tag is: Flutter 3.52.0-0.1.pre came out three days
before Dart 3.15.0-235.1.beta was listed. The floor is the Dart of Flutter 2.5.0, the
oldest Flutter release read.

The recorded table, tagwatch_hashes.json beside this file, holds two maps. `hashes` maps
tag to hash; a tag is only hashed over the network when it is missing there, so a
routine run fetches the release list and nothing else, and `--update` writes newly
computed hashes back. `acknowledged` maps a tag that is knowingly unregistered to the
one line reason it is left so, such as a beta its registered stable release superseded.
A tag that is neither registered nor acknowledged fails the run.

DEV-TIME ONLY, like sdk_source.py: nothing under jadart/ imports this.

    python3 tools/tagwatch.py              # list tags online, hash the new ones
    python3 tools/tagwatch.py --offline    # check the recorded table only
    python3 tools/tagwatch.py --update     # also record what was computed

Exit status: 0 when every tag is registered or acknowledged, 1 when at least one tag is
neither (each is printed), 2 when a tag could not be hashed or the release list could not
be read.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
TABLE = os.path.join(HERE, "tagwatch_hashes.json")
FLOOR = "2.14.0"
CHANNELS = ("stable", "beta")
#: The release archive the SDK downloads come from. Listing a channel's release folder
#: gives every tag published on it, plus revision-number folders and `latest`, which
#: parse_tag() drops.
LISTING = ("https://storage.googleapis.com/storage/v1/b/dart-archive/o"
           "?prefix=channels/{channel}/release/&delimiter=/&maxResults=1000")

_TAG = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:-(\d+)\.(\d+)\.beta)?")


def parse_tag(tag: str):
    """Sort key for a stable or beta tag, or None for anything else.

    A beta sorts before the stable release it leads to, as Dart orders them:
    3.15.0-118.1.beta < 3.15.0."""
    m = _TAG.fullmatch(tag)
    if not m:
        return None
    major, minor, patch, pre_a, pre_b = m.groups()
    pre = (0, int(pre_a), int(pre_b)) if pre_a else (1, 0, 0)
    return (int(major), int(minor), int(patch)) + pre


def since(tags, floor: str = FLOOR) -> list:
    """The stable and beta tags at or after `floor`, oldest first."""
    lo = parse_tag(floor)
    keep = [t for t in tags if parse_tag(t) is not None and parse_tag(t) >= lo]
    return sorted(set(keep), key=parse_tag)


def list_tags(channels=CHANNELS, timeout: int = 30) -> list:
    """Every tag the release archive holds on `channels` (network)."""
    tags = []
    for channel in channels:
        url = LISTING.format(channel=channel)
        token = None
        while True:
            page = url + (f"&pageToken={token}" if token else "")
            with urllib.request.urlopen(page, timeout=timeout) as resp:
                data = json.load(resp)
            tags += [p.rstrip("/").rsplit("/", 1)[-1] for p in data.get("prefixes", [])]
            token = data.get("nextPageToken")
            if not token:
                break
    return tags


def _load(path: str) -> dict:
    if not os.path.exists(path):
        return {}
    with open(path) as fh:
        return json.load(fh)


def load_table(path: str = TABLE) -> dict:
    """The recorded tag -> hash map."""
    return dict(_load(path).get("hashes", {}))


def load_acknowledged(path: str = TABLE) -> dict:
    """Tags knowingly left unregistered, each with its reason."""
    return dict(_load(path).get("acknowledged", {}))


def _ordered(d: dict) -> dict:
    return {t: d[t] for t in sorted(d, key=lambda t: parse_tag(t) or (0,))}


def save_table(table: dict, path: str = TABLE, acknowledged: dict | None = None) -> None:
    """Write the hashes, keeping the acknowledged list already in the file."""
    if acknowledged is None:
        acknowledged = load_acknowledged(path)
    with open(path, "w") as fh:
        json.dump({"acknowledged": _ordered(acknowledged), "hashes": _ordered(table)},
                  fh, indent=1)
        fh.write("\n")


def registered_hashes() -> set:
    sys.path.insert(0, os.path.join(HERE, ".."))
    from jadart import versions
    return set(versions.known_hashes())


def check(tags, table: dict, registered, compute=None, acknowledged=()):
    """Place every tag against `registered`.

    Returns (unregistered, unhashed, computed): unregistered is [(tag, hash)] for the
    tags neither registered nor in `acknowledged`, unhashed is the tags with no recorded
    hash that `compute` was absent for or failed on, and computed is {tag: hash} for
    what `compute` produced."""
    unregistered, unhashed, computed = [], [], {}
    for tag in tags:
        h = table.get(tag)
        if h is None and compute is not None:
            try:
                h = computed[tag] = compute(tag)
            except Exception as e:      # one bad tag must not hide the rest
                print(f"tagwatch: {tag}: {e}", file=sys.stderr)
        if h is None:
            unhashed.append(tag)
        elif h not in registered and tag not in acknowledged:
            unregistered.append((tag, h))
    return unregistered, unhashed, computed


def main(argv=None, registered=None, tags=None, compute=None) -> int:
    ap = argparse.ArgumentParser(
        description="Name Dart tags whose hash is not registered")
    ap.add_argument("--table", default=TABLE, help="recorded tag -> hash table (JSON)")
    ap.add_argument("--offline", action="store_true",
                    help="check only the tags in the recorded table; no network")
    ap.add_argument("--update", action="store_true",
                    help="write newly computed hashes back to the table")
    ap.add_argument("--floor", default=FLOOR, help="oldest tag to check")
    ap.add_argument("--cache", default=None, help="sdk_source fetch cache")
    args = ap.parse_args(argv)

    table = load_table(args.table)
    acknowledged = load_acknowledged(args.table)
    if registered is None:
        registered = registered_hashes()
    if tags is None:
        if args.offline:
            tags = list(table)
        else:
            try:
                tags = list_tags()
            except Exception as e:
                print(f"tagwatch: cannot list releases: {e}", file=sys.stderr)
                return 2
    tags = since(tags, args.floor)
    if compute is None and not args.offline:
        sys.path.insert(0, HERE)
        import sdk_source
        cache = args.cache or sdk_source.CACHE
        compute = lambda tag: sdk_source.snapshot_hash(tag, cache)   # noqa: E731

    unregistered, unhashed, computed = check(tags, table, registered, compute,
                                             acknowledged)
    if args.update and computed:
        table.update(computed)
        save_table(table, args.table, acknowledged)
    for tag, h in unregistered:
        print(f"NOT REGISTERED  {tag:<22} {h}")
    for tag in unhashed:
        print(f"NOT HASHED      {tag}")
    known = sum(1 for t in tags if t in acknowledged)
    print(f"tagwatch: {len(tags)} tags from {args.floor}, {len(unregistered)} not "
          f"registered, {known} acknowledged, {len(unhashed)} not hashed")
    if unhashed:
        return 2
    return 1 if unregistered else 0


if __name__ == "__main__":
    raise SystemExit(main())

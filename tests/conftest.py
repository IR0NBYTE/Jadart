"""Session setup for the suite.

JADART_TEST_NO_CAPSTONE=1 runs it the way CI's install-without-capstone job does, with
capstone unimportable in every worker: a test that decodes instructions has to skip
there, not fail. Set here rather than in a test module, so it is in place before any of
jadart is imported and in each pytest-xdist worker. `check.sh` uses it; until it did, a
test that skipped nothing was first seen failing on CI (#277)."""
import os
import sys

if os.environ.get("JADART_TEST_NO_CAPSTONE"):
    sys.modules["capstone"] = None

# Each test answers for itself: a table another run left on disk would hide what this
# one builds. tests/test_cache.py turns the cache on, in a directory of its own.
os.environ["JADART_CACHE"] = "0"
# And each test reads the binary alone: a name some reader gave a fixture on this machine
# (jadart/notes.py) would be in what every test compares. tests/test_notes.py names its
# own files.
os.environ["JADART_NOTES"] = "0"

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from helpers import CLEAN


@pytest.fixture(scope="module")
def clean_loaded():
    from jadart.disasm import load_instructions
    return load_instructions(CLEAN)


@pytest.fixture
def xrefs_cli(monkeypatch, clean_loaded):
    from jadart import cli
    from jadart import disasm

    monkeypatch.setattr(
        disasm,
        "load_instructions",
        lambda _path: clean_loaded,
    )
    return cli

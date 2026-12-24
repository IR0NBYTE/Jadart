"""Dart snapshot data-stream decoders.

Byte-exact port of runtime/vm/datastream.h (dart-lang/sdk). Constants from that file:

  kDataBitsPerByte = 7
  kMaxUnsignedDataPerByte = 127
  kMaxDataPerByte = 63
  kEndByteMarker         = 255 - 63  = 192   (signed reads, Read<T>)
  kEndUnsignedByteMarker = 255 - 127 = 128   (unsigned reads, ReadUnsigned)

Encoding: little-endian 7-bit groups. A byte with the high bit set terminates the value
and carries (byte - marker) as its final group. For unsigned that is byte-128 (0..127).
For signed it is byte-192 (-64..63), which sign-extends.
"""
from __future__ import annotations

from .errors import JadartError

END_BYTE_MARKER = 192
END_UNSIGNED_BYTE_MARKER = 128
_MAX_UNSIGNED_PER_BYTE = 127
REF_ID_MAX_BYTES = 4      # datastream.h ReadRefId: four STAGE expansions, 28 bits
#: Reader::Read<T> is bounded by sizeof(T), and the widest value the format encodes is a
#: uint64: ten 7-bit groups. Without the bound a run of continuation bytes builds an
#: unbounded Python int in quadratic time, so a crafted file hangs the parse.
VARINT_MAX_BYTES = 10
_MAX_VALUE_BITS = 7 * (VARINT_MAX_BYTES - 1)


class TruncatedSnapshot(JadartError):
    """Raised when a read runs past the end of the snapshot blob: the input is
    truncated or malformed."""


class ReadStream:
    #: The canonical clusters at the head of the list, where the header counts them
    #: (Epoch.canonical_clusters_first).
    canonical_clusters = 0

    def __init__(self, data: bytes, pos: int = 0):
        self.data = data
        self.pos = pos

    def byte(self) -> int:
        if self.pos >= len(self.data):
            raise TruncatedSnapshot(
                f"read past end of snapshot at offset {self.pos} (len {len(self.data)})")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def read_bytes(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise TruncatedSnapshot(
                f"read of {n} bytes at offset {self.pos} runs past end (len {len(self.data)})")
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    # A snapshot parse spends most of its time in the decoders below. They index
    # `self.data` directly instead of calling byte(), and turn the IndexError of a read
    # past the end into the same TruncatedSnapshot with the same offset.

    def _varint(self, marker: int) -> int:
        # mirrors Reader::Read<T>(end_byte_marker) in datastream.h
        data = self.data
        pos = self.pos
        try:
            b = data[pos]
            pos += 1
            if b > _MAX_UNSIGNED_PER_BYTE:
                self.pos = pos
                return b - marker
            r = 0
            s = 0
            start = pos - 1
            while b <= _MAX_UNSIGNED_PER_BYTE:
                r |= b << s
                s += 7
                if s > _MAX_VALUE_BITS:
                    self.pos = pos
                    raise TruncatedSnapshot(
                        f"varint did not terminate within {VARINT_MAX_BYTES} bytes at "
                        f"offset {start}: the stream is desynced. The widest value the VM "
                        f"encodes is a uint64, which fits in {VARINT_MAX_BYTES} groups")
                b = data[pos]
                pos += 1
        except IndexError:
            self.pos = pos
            raise TruncatedSnapshot(
                f"read past end of snapshot at offset {pos} (len {len(data)})") from None
        self.pos = pos
        return r | ((b - marker) << s)

    def read_unsigned(self) -> int:
        # One byte covers most values, so that case skips the call to _varint.
        data = self.data
        pos = self.pos
        if pos < len(data):
            b = data[pos]
            if b > _MAX_UNSIGNED_PER_BYTE:
                self.pos = pos + 1
                return b - END_UNSIGNED_BYTE_MARKER
        return self._varint(END_UNSIGNED_BYTE_MARKER)

    def read_int(self) -> int:
        data = self.data
        pos = self.pos
        if pos < len(data):
            b = data[pos]
            if b > _MAX_UNSIGNED_PER_BYTE:
                self.pos = pos + 1
                return b - END_BYTE_MARKER
        return self._varint(END_BYTE_MARKER)

    def read_uint32_tag(self) -> int:
        # Read<uint32_t>() uses the signed marker but the value is a 32-bit tag.
        return self._varint(END_BYTE_MARKER) & 0xFFFFFFFF

    def read_uint64_tag(self) -> int:
        # Read<uint64_t>(), the cluster tag before Dart 3.4. Same varint, but it must not be
        # truncated to 32 bits: the value is cid<<1|is_canonical, so masking at 32 would
        # clip the top bit of a large cid.
        return self._varint(END_BYTE_MARKER) & 0xFFFFFFFFFFFFFFFF

    def read_ref_id(self) -> int:
        # ReadRefId: big-endian 7-bit groups, high bit (byte<0 as int8) terminates.
        # Bounded at 4 bytes / 28 bits: datastream.h expands its STAGE macro exactly four
        # times (0-7, 8-14, 15-21, 22-28) and then asserts the value terminated. Without
        # the bound a desynced stream would scan on to the next high-bit byte and raise
        # nothing.
        data = self.data
        pos = self.pos
        result = 0
        try:
            for _ in range(REF_ID_MAX_BYTES):
                b = data[pos]
                pos += 1
                result = (b & 0x7F) + (result << 7)
                if b & 0x80:
                    self.pos = pos
                    return result
        except IndexError:
            self.pos = pos
            raise TruncatedSnapshot(
                f"read past end of snapshot at offset {pos} (len {len(data)})") from None
        self.pos = pos
        raise TruncatedSnapshot(
            f"ref id did not terminate within {REF_ID_MAX_BYTES} bytes at offset "
            f"{self.pos - REF_ID_MAX_BYTES}: the stream is desynced. The VM encodes ref "
            f"ids in at most {REF_ID_MAX_BYTES} bytes / 28 bits)")

    def plain_refs(self) -> "ReadStream":
        """This stream, reading a ref as Dart 2.17 and earlier wrote one: an unsigned
        like any other (Deserializer::ReadRef, app_snapshot.h:676 at 2.17.7)."""
        self.read_ref_id = self.read_unsigned
        return self

    @classmethod
    def of(cls, epoch, data: bytes, pos: int = 0) -> "ReadStream":
        """A stream over a snapshot of `epoch`, reading a ref as that release wrote
        it."""
        st = cls(data, pos)
        return st if getattr(epoch, "ref_ids", True) else st.plain_refs()

    @classmethod
    def at_clusters(cls, epoch, blob: bytes) -> "ReadStream":
        """A stream over a snapshot of `epoch` at its first cluster: past the header,
        the features and the counts (Epoch.header_counts)."""
        st = cls.of(epoch, blob, 52)
        st.read_cstring()
        counts = [st.read_unsigned() for _ in range(epoch.header_counts)]
        if getattr(epoch, "canonical_clusters_first", False):
            # How many of the clusters ahead are canonical: the third count.
            st.canonical_clusters = counts[2]
        return st

    def read_cstring(self) -> str:
        end = self.data.find(b"\x00", self.pos)
        if end < 0:
            raise TruncatedSnapshot(
                f"unterminated C-string at offset {self.pos} (len {len(self.data)})")
        s = self.data[self.pos:end].decode("utf-8", "replace")
        self.pos = end + 1
        return s

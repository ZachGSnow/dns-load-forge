"""HTTP/2 (RFC 9113) and HPACK (RFC 7541), as much as DNS over HTTPS needs.

The standard library has no HTTP/2, and some DoH services speak nothing else:
Quad9 answers HTTP/1.1 with 505.  This module is the protocol without the
sockets.  A connection object takes the bytes that arrived and returns what
they meant (a response, a reset stream, a GOAWAY), and keeps the bytes it wants
sent in an outbox, so the asyncio connection pool, the blocking one-query
exchange and the mock appliance's threaded server all drive the same code.

What is here:

* the client side: POSTs on streams 1, 3, 5 and on, as many at once as the
  server's SETTINGS_MAX_CONCURRENT_STREAMS allows, each response matched to its
  request by stream;
* the server side, which the mock appliance uses to answer h2c;
* HPACK decoding in full (static and dynamic tables, Huffman), and an encoder
  that uses the static table and literals that are never added to the dynamic
  table, which is all a sender of the same few headers needs;
* flow control both ways, padding, CONTINUATION, PING, RST_STREAM and GOAWAY.

What is not: server push (refused with SETTINGS_ENABLE_PUSH 0), priorities
(ignored, as RFC 9113 lets a receiver do), and the HTTP/1.1 Upgrade to h2c,
which RFC 9113 dropped: cleartext HTTP/2 is spoken with prior knowledge.
"""

from __future__ import annotations

import struct
from collections import deque
from functools import lru_cache
from typing import Iterable, NamedTuple

__all__ = [
    "ClientConnection",
    "GoAway",
    "H2Error",
    "HpackDecoder",
    "HpackError",
    "PREFACE",
    "Request",
    "Response",
    "ServerConnection",
    "StreamEnded",
    "encode_headers",
    "error_name",
    "huffman_decode",
    "huffman_encode",
]

#: What a client sends first on every HTTP/2 connection.
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

# Frame types (RFC 9113 section 6).
DATA = 0x0
HEADERS = 0x1
PRIORITY = 0x2
RST_STREAM = 0x3
SETTINGS = 0x4
PUSH_PROMISE = 0x5
PING = 0x6
GOAWAY = 0x7
WINDOW_UPDATE = 0x8
CONTINUATION = 0x9

# Flags.
END_STREAM = 0x1
ACK = 0x1
END_HEADERS = 0x4
PADDED = 0x8
PRIORITY_FLAG = 0x20

# Settings.
HEADER_TABLE_SIZE = 0x1
ENABLE_PUSH = 0x2
MAX_CONCURRENT_STREAMS = 0x3
INITIAL_WINDOW_SIZE = 0x4
MAX_FRAME_SIZE = 0x5
MAX_HEADER_LIST_SIZE = 0x6

# Error codes (RFC 9113 section 7).
NO_ERROR = 0x0
PROTOCOL_ERROR = 0x1
INTERNAL_ERROR = 0x2
FLOW_CONTROL_ERROR = 0x3
SETTINGS_TIMEOUT = 0x4
STREAM_CLOSED = 0x5
FRAME_SIZE_ERROR = 0x6
REFUSED_STREAM = 0x7
CANCEL = 0x8
COMPRESSION_ERROR = 0x9
CONNECT_ERROR = 0xA
ENHANCE_YOUR_CALM = 0xB
INADEQUATE_SECURITY = 0xC
HTTP_1_1_REQUIRED = 0xD

_ERROR_NAMES = {
    NO_ERROR: "NO_ERROR",
    PROTOCOL_ERROR: "PROTOCOL_ERROR",
    INTERNAL_ERROR: "INTERNAL_ERROR",
    FLOW_CONTROL_ERROR: "FLOW_CONTROL_ERROR",
    SETTINGS_TIMEOUT: "SETTINGS_TIMEOUT",
    STREAM_CLOSED: "STREAM_CLOSED",
    FRAME_SIZE_ERROR: "FRAME_SIZE_ERROR",
    REFUSED_STREAM: "REFUSED_STREAM",
    CANCEL: "CANCEL",
    COMPRESSION_ERROR: "COMPRESSION_ERROR",
    CONNECT_ERROR: "CONNECT_ERROR",
    ENHANCE_YOUR_CALM: "ENHANCE_YOUR_CALM",
    INADEQUATE_SECURITY: "INADEQUATE_SECURITY",
    HTTP_1_1_REQUIRED: "HTTP_1_1_REQUIRED",
}

DEFAULT_WINDOW = 65535
MAX_WINDOW = (1 << 31) - 1
DEFAULT_FRAME_SIZE = 16384
LARGEST_FRAME_SIZE = (1 << 24) - 1
MAX_STREAM_ID = (1 << 31) - 1

#: Larger than any DNS message; an error page can be long, an answer cannot.
MAX_BODY = 1 << 20
#: What a client lets one response stream send before it has to say "more":
#: enough for any answer, so a stream never waits on a WINDOW_UPDATE.
STREAM_WINDOW = MAX_BODY
#: What a client lets a whole connection send before it tops the window up.
CONNECTION_WINDOW = 16 * MAX_BODY
#: Streams at once on one client connection when the server sets no limit.
MAX_STREAMS = 256
#: Bounds on what a peer can make us hold for one header block.
MAX_HEADER_BLOCK = 1 << 16
MAX_HEADER_LIST = 1 << 16

_MESSAGE = "application/dns-message"


def error_name(code: int) -> str:
    return _ERROR_NAMES.get(code, f"error 0x{code:x}")


class H2Error(Exception):
    """A connection error (RFC 9113 section 5.4.1): the connection cannot go on.
    ``events`` holds what the frames before the bad one meant."""

    def __init__(self, message: str, code: int = PROTOCOL_ERROR) -> None:
        super().__init__(message)
        self.code = code
        self.events: list = []


class HpackError(ValueError):
    """A header block that cannot be decoded: a COMPRESSION_ERROR."""


# ---------------------------------------------------------------------------
# HPACK: the static table and the Huffman code, from RFC 7541 appendices A and B
# ---------------------------------------------------------------------------

STATIC_TABLE: tuple[tuple[str, str], ...] = (
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
)

# Each symbol's code, aligned to the least significant bit, and its length in bits.
# Symbols 0 to 255 are octets; 256 is EOS, which must never appear in a string.
HUFFMAN_CODES: tuple[tuple[int, int], ...] = (
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28), (0xfffffe5, 28),
    (0xfffffe6, 28), (0xfffffe7, 28), (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
    (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28), (0xfffffed, 28), (0xfffffee, 28),
    (0xfffffef, 28), (0xffffff0, 28), (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28),
    (0xffffffa, 28), (0xffffffb, 28), (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
    (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11), (0x3fa, 10), (0x3fb, 10),
    (0xf9, 8), (0x7fb, 11), (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6),
    (0x1c, 6), (0x1d, 6), (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
    (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10), (0x1ffa, 13), (0x21, 6),
    (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7), (0x67, 7), (0x68, 7),
    (0x69, 7), (0x6a, 7), (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7),
    (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7), (0xfc, 8), (0x73, 7),
    (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5), (0x24, 6), (0x5, 5),
    (0x25, 6), (0x26, 6), (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
    (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5), (0x2b, 6), (0x76, 7),
    (0x2c, 6), (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11), (0x3ffd, 14),
    (0x1ffd, 13), (0xffffffc, 28), (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20),
    (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23), (0x3fffd6, 22), (0x7fffda, 23),
    (0x7fffdb, 23), (0x7fffdc, 23), (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23),
    (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23),
    (0x7fffe2, 23), (0x7fffe3, 23), (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23),
    (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24), (0x3fffda, 22), (0x1fffdd, 21),
    (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21),
    (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24), (0x1fffdf, 21), (0x3fffdf, 22),
    (0x7fffeb, 23), (0x7fffec, 23), (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21),
    (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23), (0xfffea, 20), (0x3fffe2, 22),
    (0x3fffe3, 22), (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
    (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19), (0x3fffe7, 22), (0x7ffff2, 23),
    (0x3fffe8, 22), (0x1ffffec, 25), (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27),
    (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25), (0x7fff2, 19), (0x1fffe3, 21),
    (0x3ffffe6, 26), (0x7ffffe0, 27), (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24),
    (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26), (0xffffffd, 28), (0x7ffffe3, 27),
    (0x7ffffe4, 27), (0x7ffffe5, 27), (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21),
    (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23), (0x3fffea, 22), (0x3fffeb, 22),
    (0x1ffffee, 25), (0x1ffffef, 25), (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27), (0x7ffffe8, 27),
    (0x7ffffe9, 27), (0x7ffffea, 27), (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27),
    (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26), (0x3fffffff, 30),
)

_STATIC_INDEX = {entry: index for index, entry in reversed(list(enumerate(STATIC_TABLE, 1)))}
_STATIC_NAMES = {name: index for index, (name, _value) in reversed(list(enumerate(STATIC_TABLE, 1)))}


def _build_huffman_decoder() -> tuple[tuple[tuple[int, int], ...], frozenset[int]]:
    """A table that decodes four bits at a time.

    The code's tree has 256 inner nodes; each is a state.  For every state and
    every nibble the table gives the state after those four bits and the symbol
    they completed (-1 for none, -2 for EOS).  No code is shorter than five bits,
    so a nibble completes one symbol at most.  A string may end only at the root
    or up to seven bits down the all-ones path (padding with EOS's first bits).
    """
    tree: list[list[int]] = [[0, 0]]
    filled: list[list[bool]] = [[False, False]]
    for symbol, (code, length) in enumerate(HUFFMAN_CODES):
        node = 0
        for shift in range(length - 1, -1, -1):
            bit = (code >> shift) & 1
            if shift == 0:
                if filled[node][bit]:
                    raise AssertionError("the Huffman table is not a prefix code")
                tree[node][bit] = -symbol - 1
                filled[node][bit] = True
            elif filled[node][bit]:
                node = tree[node][bit]
                if node < 0:
                    raise AssertionError("the Huffman table is not a prefix code")
            else:
                tree.append([0, 0])
                filled.append([False, False])
                tree[node][bit] = len(tree) - 1
                filled[node][bit] = True
                node = len(tree) - 1
    if not all(all(row) for row in filled):
        raise AssertionError("the Huffman table is not complete")
    accept = {0}
    node = 0
    for _ in range(7):
        node = tree[node][1]
        accept.add(node)
    table: list[tuple[int, int]] = []
    for state in range(len(tree)):
        for nibble in range(16):
            node, emitted = state, -1
            for shift in (3, 2, 1, 0):
                child = tree[node][(nibble >> shift) & 1]
                if child < 0:
                    emitted = -2 if child == -257 else -child - 1
                    node = 0
                    if emitted == -2:
                        break
                else:
                    node = child
            table.append((node, emitted))
    return tuple(table), frozenset(accept)


_HUFFMAN_TABLE, _HUFFMAN_ACCEPT = _build_huffman_decoder()


@lru_cache(maxsize=1024)
def huffman_decode(data: bytes) -> bytes:
    """A Huffman-coded string literal (RFC 7541 section 5.2) as its octets."""
    table = _HUFFMAN_TABLE
    state = 0
    out = bytearray()
    for byte in data:
        state, symbol = table[(state << 4) | (byte >> 4)]
        if symbol >= 0:
            out.append(symbol)
        elif symbol == -2:
            raise HpackError("a Huffman string contains EOS")
        state, symbol = table[(state << 4) | (byte & 0x0F)]
        if symbol >= 0:
            out.append(symbol)
        elif symbol == -2:
            raise HpackError("a Huffman string contains EOS")
    if state not in _HUFFMAN_ACCEPT:
        raise HpackError("a Huffman string has invalid padding")
    return bytes(out)


def huffman_encode(data: bytes) -> bytes:
    """Octets Huffman-coded, padded with the first bits of EOS."""
    bits = 0
    count = 0
    out = bytearray()
    for byte in data:
        code, length = HUFFMAN_CODES[byte]
        bits = (bits << length) | code
        count += length
        while count >= 8:
            count -= 8
            out.append((bits >> count) & 0xFF)
        bits &= (1 << count) - 1
    if count:
        out.append(((bits << (8 - count)) | ((1 << (8 - count)) - 1)) & 0xFF)
    return bytes(out)


def encode_integer(value: int, prefix: int, flags: int = 0) -> bytes:
    """An HPACK integer with a ``prefix``-bit prefix (RFC 7541 section 5.1)."""
    limit = (1 << prefix) - 1
    if value < limit:
        return bytes((flags | value,))
    out = bytearray((flags | limit,))
    value -= limit
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _decode_integer(data: bytes, pos: int, prefix: int) -> tuple[int, int]:
    limit = (1 << prefix) - 1
    value = data[pos] & limit
    pos += 1
    if value < limit:
        return value, pos
    shift = 0
    while True:
        if pos >= len(data):
            raise HpackError("a truncated integer")
        byte = data[pos]
        pos += 1
        value += (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
        if shift > 28:
            raise HpackError("an integer too large to be real")


def _decode_string(data: bytes, pos: int) -> tuple[bytes, int]:
    if pos >= len(data):
        raise HpackError("a truncated string")
    huffman = data[pos] & 0x80
    length, pos = _decode_integer(data, pos, 7)
    stop = pos + length
    if stop > len(data):
        raise HpackError("a truncated string")
    raw = bytes(data[pos:stop])
    return (huffman_decode(raw) if huffman else raw), stop


def _encode_string(text: str) -> bytes:
    raw = text.encode("latin-1")
    return encode_integer(len(raw), 7) + raw


def encode_headers(headers: Iterable[tuple[str, str]]) -> bytes:
    """A header block: a field in the static table by its index, any other as a
    literal that is never added to the dynamic table, so the encoder keeps no
    state.  No Huffman coding.  (A peer that makes its table smaller must still
    be told; the connection does that, see ``_Connection._send_headers``.)"""
    out = bytearray()
    for name, value in headers:
        index = _STATIC_INDEX.get((name, value))
        if index:
            out += encode_integer(index, 7, 0x80)
            continue
        name_index = _STATIC_NAMES.get(name, 0)
        out += encode_integer(name_index, 4)
        if not name_index:
            out += _encode_string(name)
        out += _encode_string(value)
    return bytes(out)


class HpackDecoder:
    """Header blocks to header lists (RFC 7541), the dynamic table kept from one
    block to the next as the encoder at the other end expects."""

    def __init__(self, max_table_size: int = 4096, max_list_size: int = MAX_HEADER_LIST) -> None:
        #: The most the encoder may ask for: our SETTINGS_HEADER_TABLE_SIZE.
        self.limit = max_table_size
        #: The size the encoder chose, up to ``limit``.
        self.max_size = max_table_size
        self.size = 0
        #: Newest first, as dynamic indices count.
        self.table: deque[tuple[str, str]] = deque()
        self.max_list_size = max_list_size

    def decode(self, block: bytes) -> list[tuple[str, str]]:
        headers: list[tuple[str, str]] = []
        pos = 0
        end = len(block)
        total = 0
        while pos < end:
            byte = block[pos]
            if byte & 0x80:  # indexed field
                index, pos = _decode_integer(block, pos, 7)
                name, value = self._entry(index)
            elif byte & 0x40:  # literal, added to the table
                index, pos = _decode_integer(block, pos, 6)
                name, value, pos = self._literal(block, pos, index)
                self._add(name, value)
            elif byte & 0x20:  # dynamic table size update
                if headers:
                    raise HpackError("a table size update after a header field")
                size, pos = _decode_integer(block, pos, 5)
                if size > self.limit:
                    raise HpackError(f"a table size of {size}, above the {self.limit} allowed")
                self.max_size = size
                self._evict(size)
                continue
            else:  # literal, not added (0000) or never to be added (0001)
                index, pos = _decode_integer(block, pos, 4)
                name, value, pos = self._literal(block, pos, index)
            total += len(name) + len(value) + 32
            if total > self.max_list_size:
                raise HpackError("the header list is too large")
            headers.append((name, value))
        return headers

    def _entry(self, index: int) -> tuple[str, str]:
        if index <= 0:
            raise HpackError("index 0")
        if index <= len(STATIC_TABLE):
            return STATIC_TABLE[index - 1]
        position = index - len(STATIC_TABLE) - 1
        if position >= len(self.table):
            raise HpackError(f"index {index} is past the end of the table")
        return self.table[position]

    def _literal(self, block: bytes, pos: int, index: int) -> tuple[str, str, int]:
        if index:
            name = self._entry(index)[0]
        else:
            raw, pos = _decode_string(block, pos)
            name = raw.decode("latin-1")
        raw, pos = _decode_string(block, pos)
        return name, raw.decode("latin-1"), pos

    def _add(self, name: str, value: str) -> None:
        size = len(name) + len(value) + 32
        self._evict(self.max_size - size)
        if size <= self.max_size:  # an entry larger than the table only empties it
            self.table.appendleft((name, value))
            self.size += size

    def _evict(self, room: int) -> None:
        while self.table and self.size > max(0, room):
            name, value = self.table.pop()
            self.size -= len(name) + len(value) + 32


# ---------------------------------------------------------------------------
# frames
# ---------------------------------------------------------------------------


def frame(kind: int, flags: int, stream_id: int, payload: bytes = b"") -> bytes:
    """One frame: a 24-bit length, type, flags, a 31-bit stream ID, the payload."""
    length = len(payload)
    return struct.pack("!BHBBL", length >> 16, length & 0xFFFF, kind, flags, stream_id) + payload


def _unpad(flags: int, payload: bytes) -> bytes:
    if not flags & PADDED:
        return payload
    if not payload:
        raise H2Error("a padded frame has no pad length")
    pad = payload[0]
    if pad >= len(payload):
        raise H2Error("a frame's padding is longer than the frame")
    return payload[1 : len(payload) - pad]


def _fields(headers: list[tuple[str, str]]) -> dict[str, str]:
    """A header list as a dict: names in lower case, repeats joined with ", "."""
    fields: dict[str, str] = {}
    for name, value in headers:
        key = name.lower()
        fields[key] = f"{fields[key]}, {value}" if key in fields else value
    return fields


# ---------------------------------------------------------------------------
# what a connection reports
# ---------------------------------------------------------------------------


class Response(NamedTuple):
    """A whole response on one of the client's streams."""

    stream_id: int
    status: int
    #: Names in lower case, repeats joined with ", "; ``:status`` included.
    headers: dict
    body: bytes


class Request(NamedTuple):
    """A whole request, on the server side."""

    stream_id: int
    #: Names in lower case, the pseudo-headers (``:method``, ``:path``) included.
    headers: dict
    body: bytes


class StreamEnded(NamedTuple):
    """A client stream that closed without a response."""

    stream_id: int
    code: int
    reason: str
    #: The server never acted on the request (REFUSED_STREAM, or a stream above
    #: a GOAWAY's last stream ID), so sending it again is safe (RFC 9113 8.7).
    unprocessed: bool


class GoAway(NamedTuple):
    """The peer is closing the connection: no new streams."""

    last_stream_id: int
    code: int
    debug: bytes


class _Stream:
    __slots__ = (
        "id",
        "send_window",
        "recv_window",
        "unacked",
        "outgoing",
        "end_after",
        "ended_local",
        "ended_remote",
        "status",
        "headers",
        "body",
    )

    def __init__(self, stream_id: int, send_window: int, recv_window: int) -> None:
        self.id = stream_id
        self.send_window = send_window
        self.recv_window = recv_window
        #: Received bytes not yet given back with a WINDOW_UPDATE.
        self.unacked = 0
        #: Body bytes waiting for flow-control window.
        self.outgoing = bytearray()
        #: END_STREAM goes out with the last of ``outgoing``.
        self.end_after = False
        self.ended_local = False
        self.ended_remote = False
        self.status = 0
        self.headers: dict | None = None
        self.body = bytearray()


# ---------------------------------------------------------------------------
# connections, without the sockets
# ---------------------------------------------------------------------------


class _Connection:
    """What both ends share: frames in and out, settings, flow control, HPACK."""

    client = True

    def __init__(self, *, connection_window: int, stream_window: int, max_streams: int) -> None:
        self.decoder = HpackDecoder()
        self.streams: dict[int, _Stream] = {}
        self._out = bytearray()
        self._buffer = bytearray()
        #: A header block being assembled: (stream ID, END_STREAM, the block so far).
        self._continuing: tuple[int, bool, bytearray] | None = None
        #: Streams with body bytes waiting for window, oldest first.
        self._blocked: dict[int, None] = {}
        # What the peer allows us.
        self.send_window = DEFAULT_WINDOW
        self.remote_initial_window = DEFAULT_WINDOW
        self.remote_max_frame = DEFAULT_FRAME_SIZE
        self.remote_max_streams: int | None = None
        # What we allow the peer.
        self.connection_window = max(DEFAULT_WINDOW, connection_window)
        self.stream_window = stream_window
        self.recv_window = DEFAULT_WINDOW
        self._unacked = 0
        self.max_streams = max_streams
        #: The dynamic table size the peer's decoder last heard of from our
        #: encoder: RFC 7541's 4,096 until we say otherwise.
        self._table_size = 4096
        #: A dynamic table size update is owed at the start of our next header block.
        self._resize = False
        #: The peer's SETTINGS arrived: the connection is speaking HTTP/2.
        self.ready = False
        #: A GOAWAY arrived: no new streams.
        self.going_away = False
        #: After a connection error or close(): nothing more is read or sent.
        self.closed = False
        self.goaway: GoAway | None = None
        self.pings = 0

    # -- the outbox -------------------------------------------------------

    def data_to_send(self) -> bytes:
        """The bytes to write to the socket now, in order."""
        data = bytes(self._out)
        self._out.clear()
        return data

    def _frame(self, kind: int, flags: int, stream_id: int, payload: bytes = b"") -> None:
        self._out += frame(kind, flags, stream_id, payload)

    def _settings(self, settings: dict[int, int]) -> None:
        self._frame(SETTINGS, 0, 0, b"".join(struct.pack("!HL", key, value) for key, value in settings.items()))
        if self.connection_window > DEFAULT_WINDOW:
            self._frame(WINDOW_UPDATE, 0, 0, struct.pack("!L", self.connection_window - DEFAULT_WINDOW))
            self.recv_window = self.connection_window

    def _send_headers(self, stream_id: int, block: bytes, end_stream: bool) -> None:
        if self._resize:
            # The peer made its table smaller (see _apply_settings): say so first,
            # with a dynamic table size update to 0.
            block = b"\x20" + block
            self._resize = False
        limit = self.remote_max_frame
        first, rest = block[:limit], block[limit:]
        flags = (END_STREAM if end_stream else 0) | (0 if rest else END_HEADERS)
        self._frame(HEADERS, flags, stream_id, first)
        while rest:
            chunk, rest = rest[:limit], rest[limit:]
            self._frame(CONTINUATION, 0 if rest else END_HEADERS, stream_id, chunk)

    def _send_body(self, stream: _Stream, body: bytes) -> None:
        stream.outgoing += body
        stream.end_after = True
        if self._flush_stream(stream):
            self._sent(stream)
        else:
            self._blocked[stream.id] = None

    def _flush_stream(self, stream: _Stream) -> bool:
        """Send what flow control allows of ``stream``'s body; True once all of it
        and END_STREAM are out."""
        while stream.outgoing:
            size = min(len(stream.outgoing), self.send_window, stream.send_window, self.remote_max_frame)
            if size <= 0:
                return False
            chunk = bytes(stream.outgoing[:size])
            del stream.outgoing[:size]
            self.send_window -= size
            stream.send_window -= size
            end = stream.end_after and not stream.outgoing
            self._frame(DATA, END_STREAM if end else 0, stream.id, chunk)
            if end:
                stream.ended_local = True
        if stream.end_after and not stream.ended_local:
            self._frame(DATA, END_STREAM, stream.id)
            stream.ended_local = True
        return True

    def _flush_blocked(self) -> None:
        for stream_id in list(self._blocked):
            stream = self.streams.get(stream_id)
            if stream is None:
                del self._blocked[stream_id]
            elif self._flush_stream(stream):
                del self._blocked[stream_id]
                self._sent(stream)
            elif self.send_window <= 0:
                return

    def _sent(self, stream: _Stream) -> None:
        """``stream``'s side of the exchange is all sent."""

    def _forget(self, stream_id: int) -> _Stream | None:
        self._blocked.pop(stream_id, None)
        return self.streams.pop(stream_id, None)

    def _reset(self, stream: _Stream, code: int, reason: str, events: list) -> None:
        """A stream error (RFC 9113 section 5.4.2): RST_STREAM, and the stream ends."""
        self._forget(stream.id)
        self._frame(RST_STREAM, 0, stream.id, struct.pack("!L", code))
        if self.client:
            self._tell(StreamEnded(stream.id, code, reason, False), events)

    def _tell(self, event, events: list) -> None:
        """Report how a stream ended."""
        events.append(event)

    def _goaway(self, last_stream_id: int, code: int, message: str = "") -> None:
        self._frame(GOAWAY, 0, 0, struct.pack("!LL", last_stream_id, code) + message.encode("ascii", "replace")[:200])

    # -- the inbox --------------------------------------------------------

    def receive(self, data: bytes) -> list:
        """Take bytes from the socket; return the events they complete.  Raises
        :class:`H2Error` on a connection error, with a GOAWAY in the outbox."""
        if self.closed:
            return []
        self._buffer += data
        events: list = []
        try:
            self._pump(events)
        except H2Error as exc:
            exc.events = events
            self._goaway(self._last_peer_stream(), exc.code, str(exc))
            self.closed = True
            raise
        return events

    def _last_peer_stream(self) -> int:
        return 0

    def _start(self, buffer: bytearray) -> bool:
        """Check what must come first; False to wait for more bytes."""
        return True

    def _pump(self, events: list) -> None:
        buffer = self._buffer
        if not self._start(buffer):
            return
        while len(buffer) >= 9:
            length = (buffer[0] << 16) | (buffer[1] << 8) | buffer[2]
            if length > DEFAULT_FRAME_SIZE:
                raise H2Error(f"a frame of {length} bytes, more than the {DEFAULT_FRAME_SIZE} allowed", FRAME_SIZE_ERROR)
            if len(buffer) < 9 + length:
                return
            kind = buffer[3]
            flags = buffer[4]
            stream_id = ((buffer[5] & 0x7F) << 24) | (buffer[6] << 16) | (buffer[7] << 8) | buffer[8]
            payload = bytes(buffer[9 : 9 + length])
            del buffer[: 9 + length]
            self._on_frame(kind, flags, stream_id, payload, events)
            if self.closed:
                return

    def _on_frame(self, kind: int, flags: int, stream_id: int, payload: bytes, events: list) -> None:
        if self._continuing is not None and kind != CONTINUATION:
            raise H2Error("a header block was interrupted by another frame")
        if not self.ready and (kind != SETTINGS or flags & ACK):
            raise H2Error("the peer did not begin with SETTINGS")
        if kind == DATA:
            if not stream_id:
                raise H2Error("DATA on stream 0")
            self._take_window(len(payload))
            self._on_data(stream_id, flags, _unpad(flags, payload), len(payload), events)
        elif kind == HEADERS:
            if not stream_id:
                raise H2Error("HEADERS on stream 0")
            block = _unpad(flags, payload)
            if flags & PRIORITY_FLAG:
                if len(block) < 5:
                    raise H2Error("HEADERS too short for its priority fields", FRAME_SIZE_ERROR)
                block = block[5:]
            if flags & END_HEADERS:
                self._header_block(stream_id, bool(flags & END_STREAM), block, events)
            else:
                self._continuing = (stream_id, bool(flags & END_STREAM), bytearray(block))
        elif kind == CONTINUATION:
            if self._continuing is None or self._continuing[0] != stream_id:
                raise H2Error("CONTINUATION without HEADERS before it")
            pending = self._continuing[2]
            pending += payload
            if len(pending) > MAX_HEADER_BLOCK:
                raise H2Error("a header block too large to accept", ENHANCE_YOUR_CALM)
            if flags & END_HEADERS:
                _, end_stream, block = self._continuing
                self._continuing = None
                self._header_block(stream_id, end_stream, bytes(block), events)
        elif kind == PRIORITY:
            if not stream_id:
                raise H2Error("PRIORITY on stream 0")
        elif kind == RST_STREAM:
            if not stream_id:
                raise H2Error("RST_STREAM on stream 0")
            if len(payload) != 4:
                raise H2Error("RST_STREAM of the wrong size", FRAME_SIZE_ERROR)
            self._on_reset(stream_id, int.from_bytes(payload, "big"), events)
        elif kind == SETTINGS:
            if stream_id:
                raise H2Error("SETTINGS on a stream")
            if flags & ACK:
                if payload:
                    raise H2Error("a SETTINGS acknowledgement with a payload", FRAME_SIZE_ERROR)
                return
            if len(payload) % 6:
                raise H2Error("SETTINGS of the wrong size", FRAME_SIZE_ERROR)
            self._apply_settings(payload)
            self._frame(SETTINGS, ACK, 0)
            self.ready = True
            self._flush_blocked()
        elif kind == PUSH_PROMISE:
            raise H2Error("PUSH_PROMISE, though push is turned off")
        elif kind == PING:
            if stream_id:
                raise H2Error("PING on a stream")
            if len(payload) != 8:
                raise H2Error("PING of the wrong size", FRAME_SIZE_ERROR)
            if not flags & ACK:
                self.pings += 1
                self._frame(PING, ACK, 0, payload)
        elif kind == GOAWAY:
            if stream_id:
                raise H2Error("GOAWAY on a stream")
            if len(payload) < 8:
                raise H2Error("GOAWAY too short", FRAME_SIZE_ERROR)
            last = int.from_bytes(payload[:4], "big") & MAX_STREAM_ID
            self._on_goaway(last, int.from_bytes(payload[4:8], "big"), payload[8:], events)
        elif kind == WINDOW_UPDATE:
            if len(payload) != 4:
                raise H2Error("WINDOW_UPDATE of the wrong size", FRAME_SIZE_ERROR)
            self._on_window_update(stream_id, int.from_bytes(payload, "big") & MAX_WINDOW, events)
        # Frames of unknown types are ignored (RFC 9113 section 4.1).

    def _take_window(self, size: int) -> None:
        """Count received DATA against the connection's window, and top it up
        once half of it is used."""
        self.recv_window -= size
        if self.recv_window < 0:
            raise H2Error("the peer sent more than the flow-control window allows", FLOW_CONTROL_ERROR)
        self._unacked += size
        if self._unacked >= self.connection_window // 2:
            self._frame(WINDOW_UPDATE, 0, 0, struct.pack("!L", self._unacked))
            self.recv_window += self._unacked
            self._unacked = 0

    def _take_stream_window(self, stream: _Stream, size: int, events: list) -> bool:
        stream.recv_window -= size
        if stream.recv_window < 0:
            self._reset(stream, FLOW_CONTROL_ERROR, "the server overran a stream's flow-control window", events)
            return False
        return True

    def _give_stream_window(self, stream: _Stream, size: int) -> None:
        stream.unacked += size
        if stream.unacked >= self.stream_window // 2:
            self._frame(WINDOW_UPDATE, 0, stream.id, struct.pack("!L", stream.unacked))
            stream.recv_window += stream.unacked
            stream.unacked = 0

    def _header_block(self, stream_id: int, end_stream: bool, block: bytes, events: list) -> None:
        # Decoded even for a stream already given up on: the dynamic table must
        # stay in step with the encoder's.
        try:
            headers = self.decoder.decode(block)
        except HpackError as exc:
            raise H2Error(f"a header block could not be decoded ({exc})", COMPRESSION_ERROR) from None
        self._on_headers(stream_id, headers, end_stream, events)

    def _apply_settings(self, payload: bytes) -> None:
        for offset in range(0, len(payload), 6):
            key, value = struct.unpack_from("!HL", payload, offset)
            if key == ENABLE_PUSH:
                if value > 1 or (self.client and value == 1):
                    raise H2Error("SETTINGS_ENABLE_PUSH out of range")
            elif key == MAX_CONCURRENT_STREAMS:
                self.remote_max_streams = value
            elif key == INITIAL_WINDOW_SIZE:
                if value > MAX_WINDOW:
                    raise H2Error("SETTINGS_INITIAL_WINDOW_SIZE above 2^31-1", FLOW_CONTROL_ERROR)
                delta = value - self.remote_initial_window
                self.remote_initial_window = value
                for stream in self.streams.values():
                    stream.send_window += delta
                    if stream.send_window > MAX_WINDOW:
                        raise H2Error("a stream's flow-control window overflowed", FLOW_CONTROL_ERROR)
            elif key == MAX_FRAME_SIZE:
                if not DEFAULT_FRAME_SIZE <= value <= LARGEST_FRAME_SIZE:
                    raise H2Error("SETTINGS_MAX_FRAME_SIZE out of range")
                self.remote_max_frame = value
            elif key == HEADER_TABLE_SIZE:
                # The encoder adds nothing to the dynamic table, but a peer that
                # makes the table smaller must still hear the new size at the start
                # of our next header block (RFC 7541 section 4.2), and nghttp2 ends
                # the connection with COMPRESSION_ERROR when it does not.  Zero
                # suits any size, and after it nothing more needs saying.
                if value < self._table_size:
                    self._table_size = 0
                    self._resize = True
            # MAX_HEADER_LIST_SIZE is advice, and these header lists are small.
            # Unknown settings are ignored.

    def _on_window_update(self, stream_id: int, increment: int, events: list) -> None:
        if not stream_id:
            if not increment:
                raise H2Error("a WINDOW_UPDATE of zero")
            self.send_window += increment
            if self.send_window > MAX_WINDOW:
                raise H2Error("the connection's flow-control window overflowed", FLOW_CONTROL_ERROR)
        else:
            stream = self.streams.get(stream_id)
            if stream is None:
                return  # a closed stream; one never opened is not worth a fight
            if not increment:
                self._reset(stream, PROTOCOL_ERROR, "the server sent a WINDOW_UPDATE of zero", events)
                return
            stream.send_window += increment
            if stream.send_window > MAX_WINDOW:
                self._reset(stream, FLOW_CONTROL_ERROR, "the server overflowed a stream's window", events)
                return
        self._flush_blocked()

    # -- what each side does with streams --------------------------------

    def _on_headers(self, stream_id: int, headers: list[tuple[str, str]], end_stream: bool, events: list) -> None:
        raise NotImplementedError

    def _on_data(self, stream_id: int, flags: int, data: bytes, size: int, events: list) -> None:
        raise NotImplementedError

    def _on_reset(self, stream_id: int, code: int, events: list) -> None:
        raise NotImplementedError

    def _on_goaway(self, last_stream_id: int, code: int, debug: bytes, events: list) -> None:
        self.going_away = True
        self.goaway = GoAway(last_stream_id, code, debug)
        events.append(self.goaway)


class ClientConnection(_Connection):
    """The client end: DoH POSTs out, responses in.

    ``initiate()``, then ``request(body)`` for each query (returns its stream
    ID; check ``capacity`` first), ``abandon(stream_id)`` for one that timed
    out, and feed every read to ``receive()``.  After each call, write
    ``data_to_send()`` to the socket.
    """

    client = True

    def __init__(
        self,
        authority: str,
        path: str = "/dns-query",
        *,
        scheme: str = "https",
        user_agent: str = "",
        connection_window: int = CONNECTION_WINDOW,
        stream_window: int = STREAM_WINDOW,
        max_streams: int = MAX_STREAMS,
    ) -> None:
        super().__init__(connection_window=connection_window, stream_window=stream_window, max_streams=max_streams)
        self.next_stream_id = 1
        #: Streams given up on (abandon()): open until the server ends them.
        self.abandoned: set[int] = set()
        #: Responses received in full, late ones to abandoned streams included.
        self.responses = 0
        fixed = [
            (":method", "POST"),
            (":scheme", scheme),
            (":authority", authority),
            (":path", path),
            ("accept", _MESSAGE),
            ("content-type", _MESSAGE),
        ]
        if user_agent:
            fixed.append(("user-agent", user_agent))
        #: Every request's header block up to its length, the only part that changes.
        self._head = encode_headers(fixed)
        self._length_name = encode_integer(_STATIC_NAMES["content-length"], 4)

    def initiate(self) -> None:
        """The connection preface: the magic string, then our SETTINGS."""
        self._out += PREFACE
        settings = {ENABLE_PUSH: 0}
        if self.stream_window != DEFAULT_WINDOW:
            settings[INITIAL_WINDOW_SIZE] = self.stream_window
        self._settings(settings)

    @property
    def exhausted(self) -> bool:
        """Every client stream ID has been used: a new connection must take over."""
        return self.next_stream_id > MAX_STREAM_ID

    @property
    def stream_limit(self) -> int:
        """How many streams may be open at once: the server's limit, or ours."""
        if self.remote_max_streams is None:
            return self.max_streams
        return min(self.max_streams, self.remote_max_streams)

    @property
    def capacity(self) -> int:
        """How many more requests can go out now."""
        if self.closed or self.going_away or not self.ready:
            return 0
        ids_left = (MAX_STREAM_ID - self.next_stream_id) // 2 + 1 if not self.exhausted else 0
        return max(0, min(self.stream_limit - len(self.streams), ids_left))

    def request(self, body: bytes) -> int:
        """Send a DoH POST of ``body`` on a new stream; returns the stream ID."""
        if self.closed or self.going_away or self.exhausted:
            raise RuntimeError("this connection takes no new requests")
        stream_id = self.next_stream_id
        self.next_stream_id += 2
        stream = _Stream(stream_id, self.remote_initial_window, self.stream_window)
        self.streams[stream_id] = stream
        self._send_headers(stream_id, self._head + self._length_name + _encode_string(str(len(body))), not body)
        if body:
            self._send_body(stream, body)
        else:
            stream.ended_local = True
        return stream_id

    def abandon(self, stream_id: int) -> None:
        """Stop waiting for a request (it timed out), without resetting its stream.

        HTTP/2 servers count resets.  nghttp2 -- under Apache, Node, nghttpx and
        the DoH servers in Unbound and Knot Resolver -- allows a burst of 1,000
        and then 33 a second before it ends the connection with GOAWAY, its
        defence against rapid reset (CVE-2023-44487).  An overloaded filter times
        out far more queries than that, and a reset for each would have the
        server cut the connections, which would be blamed on the filter.  So the
        stream stays open, keeping its place against the server's stream limit,
        until the server ends it, and how it ends is not reported."""
        if stream_id in self.streams:
            self.abandoned.add(stream_id)

    def close(self, code: int = NO_ERROR) -> None:
        """Say goodbye with GOAWAY; nothing more is sent or read."""
        if not self.closed:
            self.closed = True
            self._goaway(0, code)

    def _start(self, buffer: bytearray) -> bool:
        # An HTTP/2 server's first frame is SETTINGS.  Anything else is a server
        # that does not speak HTTP/2: say so, rather than what its bytes look like
        # as a frame (an HTTP/1.1 status line reads as a 5 MB frame).
        if self.ready:
            return True
        if len(buffer) < 9:
            return False
        if buffer[3] != SETTINGS:
            shown = (bytes(buffer[:60]).decode("latin-1").splitlines() or [""])[0]
            if buffer.startswith(b"HTTP/"):
                raise H2Error(f"the server answered in HTTP/1.x, not HTTP/2 ({shown!r})", HTTP_1_1_REQUIRED)
            raise H2Error(f"the server did not answer in HTTP/2 (it began {shown!r})", HTTP_1_1_REQUIRED)
        return True

    def _owned(self, stream_id: int) -> bool:
        """``stream_id`` is one of ours that has been opened (and maybe closed)."""
        return stream_id % 2 == 1 and stream_id < self.next_stream_id

    def _on_headers(self, stream_id: int, headers: list[tuple[str, str]], end_stream: bool, events: list) -> None:
        stream = self.streams.get(stream_id)
        if stream is None:
            if not self._owned(stream_id):
                raise H2Error(f"HEADERS on stream {stream_id}, which was never opened")
            return  # a stream already given up on
        if stream.headers is None:
            fields = _fields(headers)
            status = fields.get(":status", "")
            if len(status) != 3 or not status.isdigit():
                self._reset(stream, PROTOCOL_ERROR, "the server sent a response without a valid :status", events)
                return
            if status[0] == "1":
                if end_stream:
                    self._reset(stream, PROTOCOL_ERROR, "the server ended a stream on an interim response", events)
                return  # 1xx: the real response follows
            stream.status = int(status)
            stream.headers = fields
        elif not end_stream:
            self._reset(stream, PROTOCOL_ERROR, "the server sent trailers that did not end the stream", events)
            return
        if end_stream:
            self._complete(stream, events)

    def _on_data(self, stream_id: int, flags: int, data: bytes, size: int, events: list) -> None:
        stream = self.streams.get(stream_id)
        if stream is None:
            if not self._owned(stream_id):
                raise H2Error(f"DATA on stream {stream_id}, which was never opened")
            return  # a stream already given up on; its window was counted
        if stream.headers is None:
            self._reset(stream, PROTOCOL_ERROR, "the server sent DATA before its response headers", events)
            return
        if not self._take_stream_window(stream, size, events):
            return
        stream.body += data
        if len(stream.body) > MAX_BODY:
            self._reset(stream, CANCEL, "the server sent an oversized answer", events)
            return
        if flags & END_STREAM:
            self._complete(stream, events)
        else:
            self._give_stream_window(stream, size)

    def _tell(self, event, events: list) -> None:
        if event.stream_id in self.abandoned:
            self.abandoned.discard(event.stream_id)  # nobody is waiting for it
        else:
            events.append(event)

    def _complete(self, stream: _Stream, events: list) -> None:
        self._forget(stream.id)
        self.responses += 1
        if not stream.ended_local:
            # Answered before the whole request was sent: stop sending it.
            self._frame(RST_STREAM, 0, stream.id, struct.pack("!L", CANCEL))
        self._tell(Response(stream.id, stream.status, stream.headers or {}, bytes(stream.body)), events)

    def _on_reset(self, stream_id: int, code: int, events: list) -> None:
        stream = self._forget(stream_id)
        if stream is None:
            if not self._owned(stream_id):
                raise H2Error(f"RST_STREAM on stream {stream_id}, which was never opened")
            return
        if code == REFUSED_STREAM:
            self._tell(StreamEnded(stream_id, code, "the server refused the stream (REFUSED_STREAM)", True), events)
        else:
            self._tell(StreamEnded(stream_id, code, f"the server reset the stream ({error_name(code)})", False), events)

    def _on_goaway(self, last_stream_id: int, code: int, debug: bytes, events: list) -> None:
        for stream_id in sorted(s for s in self.streams if s > last_stream_id):
            self._forget(stream_id)
            self._tell(
                StreamEnded(
                    stream_id, code, "the server closed the connection before reading the request (GOAWAY)", True
                ),
                events,
            )
        super()._on_goaway(last_stream_id, code, debug, events)


class ServerConnection(_Connection):
    """The server end, for the mock appliance: requests in, responses out.

    ``initiate()``, feed every read to ``receive()``, answer each
    :class:`Request` with ``respond()``, and write ``data_to_send()`` after
    each call.  Not thread-safe: hold a lock around every call.
    """

    client = False

    def __init__(self, *, max_streams: int = 100, max_body: int = MAX_BODY) -> None:
        super().__init__(connection_window=DEFAULT_WINDOW, stream_window=DEFAULT_WINDOW, max_streams=max_streams)
        #: The longest request body kept: a stream that sends more is reset as
        #: soon as it does, rather than held until it ends.
        self.max_body = max_body
        self._preface = False
        #: The highest stream the client has opened.
        self.last_stream_id = 0

    def initiate(self) -> None:
        self._settings({MAX_CONCURRENT_STREAMS: self.max_streams})

    def respond(self, stream_id: int, status: int, headers: list[tuple[str, str]], body: bytes = b"") -> bool:
        """Send a response; False when the stream is gone (the client reset it)."""
        stream = self.streams.get(stream_id)
        if stream is None or self.closed or stream.ended_local:
            return False
        block = encode_headers([(":status", str(status)), *headers])
        self._send_headers(stream_id, block, not body)
        if body:
            self._send_body(stream, body)
        else:
            stream.ended_local = True
            self._sent(stream)
        return True

    def close(self, code: int = NO_ERROR) -> None:
        if not self.closed:
            self.closed = True
            self._goaway(self.last_stream_id, code)

    def _last_peer_stream(self) -> int:
        return self.last_stream_id

    def _start(self, buffer: bytearray) -> bool:
        if self._preface:
            return True
        if PREFACE[: len(buffer)] != bytes(buffer[: len(PREFACE)]):
            raise H2Error("the client did not send the HTTP/2 connection preface")
        if len(buffer) < len(PREFACE):
            return False
        del buffer[: len(PREFACE)]
        self._preface = True
        return True

    def _sent(self, stream: _Stream) -> None:
        if stream.ended_remote:
            self._forget(stream.id)

    def _on_headers(self, stream_id: int, headers: list[tuple[str, str]], end_stream: bool, events: list) -> None:
        stream = self.streams.get(stream_id)
        if stream is None:
            if stream_id % 2 == 0:
                raise H2Error(f"HEADERS on stream {stream_id}, which a client cannot open")
            if stream_id <= self.last_stream_id:
                return  # a stream already closed or refused
            self.last_stream_id = stream_id
            if len(self.streams) >= self.max_streams:
                self._frame(RST_STREAM, 0, stream_id, struct.pack("!L", REFUSED_STREAM))
                return
            stream = _Stream(stream_id, self.remote_initial_window, self.stream_window)
            stream.headers = _fields(headers)
            self.streams[stream_id] = stream
        elif stream.ended_remote or not end_stream:
            self._reset(stream, PROTOCOL_ERROR, "", events)
            return
        if end_stream:
            self._finish_request(stream, events)

    def _on_data(self, stream_id: int, flags: int, data: bytes, size: int, events: list) -> None:
        stream = self.streams.get(stream_id)
        if stream is None:
            if stream_id % 2 == 0 or stream_id > self.last_stream_id:
                raise H2Error(f"DATA on stream {stream_id}, which was never opened")
            return
        if stream.ended_remote:
            self._reset(stream, STREAM_CLOSED, "", events)
            return
        if not self._take_stream_window(stream, size, events):
            return
        stream.body += data
        if len(stream.body) > self.max_body:
            self._reset(stream, CANCEL, "", events)
            return
        if flags & END_STREAM:
            self._finish_request(stream, events)
        else:
            self._give_stream_window(stream, size)

    def _finish_request(self, stream: _Stream, events: list) -> None:
        stream.ended_remote = True
        events.append(Request(stream.id, stream.headers or {}, bytes(stream.body)))
        stream.body = bytearray()

    def _on_reset(self, stream_id: int, code: int, events: list) -> None:
        if self._forget(stream_id) is None and (stream_id % 2 == 0 or stream_id > self.last_stream_id):
            raise H2Error(f"RST_STREAM on stream {stream_id}, which was never opened")

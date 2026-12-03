"""HTTP/2 and HPACK, for DNS over HTTPS.

HPACK is pinned to RFC 7541's own examples (appendix C, with and without Huffman
coding, through evictions), and the client to frames real servers sent
(``tests/fixtures/http2_frames.json``: Quad9 and Google, 2026-12-03).  The
connection pool is tested against a small HTTP/2 server framed by hand here, so
the client is not only checked against this package's own server side: it answers
out of order, splits header blocks into CONTINUATION frames, pads, sends more than
the default 65,535-byte window, says GOAWAY, resets streams, pings, and holds the
stream limit low.  TLS needs a certificate the standard library cannot make, so
ALPN's choice of HTTP/2 was verified live against Quad9, Cloudflare, Google and
OpenDNS; what is tested here is the decision taken on what ALPN chose, and h2c
with prior knowledge carries everything else.
"""

from __future__ import annotations

import asyncio
import contextlib
import gc
import io
import json
import pathlib
import queue
import random
import socket
import struct
import sys
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from dnsloadforge import cli, http2  # noqa: E402
from dnsloadforge import packets as pk  # noqa: E402
from dnsloadforge.engine import DnsLoadEngine, _ignore_connection_resets  # noqa: E402
from dnsloadforge.mockappliance import MockAppliance, _DohHandler  # noqa: E402
from dnsloadforge.spec import RunConfig  # noqa: E402
from dnsloadforge.stats import StatsAggregator  # noqa: E402
from dnsloadforge.transports import (  # noqa: E402
    Endpoint,
    Http2Channel,
    HttpChannel,
    StreamChannel,
    TransportError,
    chosen_http_version,
    exchange,
    make_channel,
    negotiate_http_version,
    pool_size,
    probe,
)

from test_engine import block_heavy, synthetic_catalogue  # noqa: E402

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"

# The protocol's numbers again, written out here rather than imported, so the
# test server does not lean on the code it tests.
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, RST_STREAM, SETTINGS, PUSH_PROMISE, PING, GOAWAY, WINDOW_UPDATE, CONTINUATION = 0, 1, 3, 4, 5, 6, 7, 8, 9
END_STREAM, ACK, END_HEADERS, PADDED, PRIORITY_FLAG = 0x1, 0x1, 0x4, 0x8, 0x20
REFUSED_STREAM, INTERNAL_ERROR, CANCEL, COMPRESSION_ERROR, ENHANCE_YOUR_CALM = 0x7, 0x2, 0x8, 0x9, 0xB

# RFC 7541 appendix C.3 to C.6: name, the encoded block, the header list it
# decodes to, the dynamic table after it (newest first), and the table's size.
# Generated from the RFC's text, with each entry's size checked against its
# "s =" figure and each table total against "Table size".
RFC_EXAMPLES = (
    (
        "C.3.1",
        "828684410f7777772e6578616d706c652e636f6d",
        [
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "www.example.com"),
        ],
        [
            (":authority", "www.example.com"),
        ],
        57,
    ),
    (
        "C.3.2",
        "828684be58086e6f2d6361636865",
        [
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "www.example.com"),
            ("cache-control", "no-cache"),
        ],
        [
            ("cache-control", "no-cache"),
            (":authority", "www.example.com"),
        ],
        110,
    ),
    (
        "C.3.3",
        "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565",
        [
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/index.html"),
            (":authority", "www.example.com"),
            ("custom-key", "custom-value"),
        ],
        [
            ("custom-key", "custom-value"),
            ("cache-control", "no-cache"),
            (":authority", "www.example.com"),
        ],
        164,
    ),
    (
        "C.4.1",
        "828684418cf1e3c2e5f23a6ba0ab90f4ff",
        [
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "www.example.com"),
        ],
        [
            (":authority", "www.example.com"),
        ],
        57,
    ),
    (
        "C.4.2",
        "828684be5886a8eb10649cbf",
        [
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "www.example.com"),
            ("cache-control", "no-cache"),
        ],
        [
            ("cache-control", "no-cache"),
            (":authority", "www.example.com"),
        ],
        110,
    ),
    (
        "C.4.3",
        "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf",
        [
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/index.html"),
            (":authority", "www.example.com"),
            ("custom-key", "custom-value"),
        ],
        [
            ("custom-key", "custom-value"),
            ("cache-control", "no-cache"),
            (":authority", "www.example.com"),
        ],
        164,
    ),
    (
        "C.5.1",
        (
            "4803333032580770726976617465611d4d6f6e2c203231204f63742032303133"
            "2032303a31333a323120474d546e1768747470733a2f2f7777772e6578616d70"
            "6c652e636f6d"
        ),
        [
            (":status", "302"),
            ("cache-control", "private"),
            ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("location", "https://www.example.com"),
        ],
        [
            ("location", "https://www.example.com"),
            ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("cache-control", "private"),
            (":status", "302"),
        ],
        222,
    ),
    (
        "C.5.2",
        "4803333037c1c0bf",
        [
            (":status", "307"),
            ("cache-control", "private"),
            ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("location", "https://www.example.com"),
        ],
        [
            (":status", "307"),
            ("location", "https://www.example.com"),
            ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("cache-control", "private"),
        ],
        222,
    ),
    (
        "C.5.3",
        (
            "88c1611d4d6f6e2c203231204f637420323031332032303a31333a323220474d"
            "54c05a04677a69707738666f6f3d4153444a4b48514b425a584f5157454f5049"
            "5541585157454f49553b206d61782d6167653d333630303b2076657273696f6e"
            "3d31"
        ),
        [
            (":status", "200"),
            ("cache-control", "private"),
            ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
            ("location", "https://www.example.com"),
            ("content-encoding", "gzip"),
            ("set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"),
        ],
        [
            ("set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"),
            ("content-encoding", "gzip"),
            ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
        ],
        215,
    ),
    (
        "C.6.1",
        (
            "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a6"
            "2d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3"
        ),
        [
            (":status", "302"),
            ("cache-control", "private"),
            ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("location", "https://www.example.com"),
        ],
        [
            ("location", "https://www.example.com"),
            ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("cache-control", "private"),
            (":status", "302"),
        ],
        222,
    ),
    (
        "C.6.2",
        "4883640effc1c0bf",
        [
            (":status", "307"),
            ("cache-control", "private"),
            ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("location", "https://www.example.com"),
        ],
        [
            (":status", "307"),
            ("location", "https://www.example.com"),
            ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("cache-control", "private"),
        ],
        222,
    ),
    (
        "C.6.3",
        (
            "88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab"
            "77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f"
            "9587316065c003ed4ee5b1063d5007"
        ),
        [
            (":status", "200"),
            ("cache-control", "private"),
            ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
            ("location", "https://www.example.com"),
            ("content-encoding", "gzip"),
            ("set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"),
        ],
        [
            ("set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"),
            ("content-encoding", "gzip"),
            ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
        ],
        215,
    ),
)


def frame(kind: int, flags: int, stream_id: int, payload: bytes = b"") -> bytes:
    return struct.pack("!I", len(payload))[1:] + struct.pack("!BBI", kind, flags, stream_id) + payload


def read_exact(sock: socket.socket, count: int) -> bytes:
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return bytes(data)


def read_frame(sock: socket.socket) -> tuple[int, int, int, bytes]:
    """The next frame off ``sock``: type, flags, stream ID and payload."""
    head = read_exact(sock, 9)
    payload = read_exact(sock, int.from_bytes(head[:3], "big"))
    return head[3], head[4], int.from_bytes(head[5:9], "big") & 0x7FFFFFFF, payload


async def until(condition, *, what: str, timeout: float = 5.0) -> None:
    """Wait for ``condition()`` to hold, letting the loop run meanwhile."""
    stop = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > stop:
            raise AssertionError(f"waited {timeout:g}s for {what}")
        await asyncio.sleep(0.01)


def read_responses(sock: socket.socket, count: int) -> dict[int, tuple[dict, bytes]]:
    """Frames off ``sock`` until ``count`` streams have ended: each stream's
    header fields and body."""
    decoder = http2.HpackDecoder()
    found: dict[int, list] = {}
    ended: set[int] = set()
    while len(ended) < count:
        head = read_exact(sock, 9)
        payload = read_exact(sock, int.from_bytes(head[:3], "big"))
        kind, flags, stream_id = head[3], head[4], int.from_bytes(head[5:9], "big") & 0x7FFFFFFF
        if kind == HEADERS:
            found.setdefault(stream_id, [{}, b""])[0] = dict(decoder.decode(payload))
        elif kind == DATA:
            found.setdefault(stream_id, [{}, b""])[1] += payload
        if kind in (HEADERS, DATA) and flags & END_STREAM:
            ended.add(stream_id)
    return {stream_id: (fields, body) for stream_id, (fields, body) in found.items()}


def dns_query(name: str = "example.com", qid: int | None = None) -> bytes:
    return pk.encode_query(name, "A", qid)[0]


def dns_answer(query: bytes, qid: int | None = None) -> bytes:
    answer = bytearray(pk.encode_response(pk.decode_message(query), rcode=0))
    if qid is not None:
        answer[0], answer[1] = qid >> 8, qid & 0xFF
    return bytes(answer)


def settings_frame(**values: int) -> bytes:
    ids = {"max_streams": 3, "initial_window": 4, "max_frame": 5, "push": 2}
    return frame(SETTINGS, 0, 0, b"".join(struct.pack("!HI", ids[k], v) for k, v in values.items()))


def response_frames(stream_id: int, body: bytes, status: int = 200, end: bool = True) -> bytes:
    block = http2.encode_headers([(":status", str(status)), ("content-type", "application/dns-message")])
    return frame(HEADERS, END_HEADERS, stream_id, block) + frame(DATA, END_STREAM if end else 0, stream_id, body)


def ready_client(**kwargs) -> http2.ClientConnection:
    """A client that has sent its preface and taken the server's SETTINGS."""
    client = http2.ClientConnection("dns.example", **kwargs)
    client.initiate()
    client.data_to_send()
    client.receive(settings_frame(max_streams=100))
    client.data_to_send()
    return client


#: A DoH POST's header block, for requests written by hand.
POST = http2.encode_headers(
    [(":method", "POST"), (":scheme", "http"), (":authority", "mock"), (":path", "/dns-query"),
     ("content-type", "application/dns-message")]
)


def frames_in(data: bytes) -> list[tuple[int, int, int, bytes]]:
    found = []
    while data:
        length = int.from_bytes(data[:3], "big")
        found.append((data[3], data[4], int.from_bytes(data[5:9], "big") & 0x7FFFFFFF, data[9 : 9 + length]))
        data = data[9 + length :]
    return found


# ---------------------------------------------------------------------------
# HPACK
# ---------------------------------------------------------------------------


class TestHpack(unittest.TestCase):
    def test_the_rfc_examples_decode_with_the_table_kept_between_blocks(self) -> None:
        decoders: dict[str, http2.HpackDecoder] = {}
        for name, data, headers, table, size in RFC_EXAMPLES:
            series = name[:3]
            # C.5 and C.6 run with a 256-octet table, so entries are evicted.
            decoder = decoders.setdefault(series, http2.HpackDecoder(256 if series in ("C.5", "C.6") else 4096))
            with self.subTest(example=name):
                self.assertEqual(decoder.decode(bytes.fromhex(data)), headers)
                self.assertEqual(list(decoder.table), table)
                self.assertEqual(decoder.size, size)

    def test_the_rfc_integer_examples(self) -> None:
        # C.1: 10 and 1337 with a 5-bit prefix, 42 on an octet boundary.
        self.assertEqual(http2.encode_integer(10, 5), b"\x0a")
        self.assertEqual(http2.encode_integer(1337, 5), b"\x1f\x9a\x0a")
        self.assertEqual(http2.encode_integer(42, 8), b"\x2a")
        self.assertEqual(http2._decode_integer(b"\x1f\x9a\x0a", 0, 5), (1337, 3))
        for value in (0, 30, 31, 127, 128, 255, 16383, 1 << 20):
            for prefix in (4, 5, 6, 7, 8):
                with self.subTest(value=value, prefix=prefix):
                    self.assertEqual(http2._decode_integer(http2.encode_integer(value, prefix), 0, prefix)[0], value)

    def test_what_the_encoder_writes_decodes_back_and_leaves_no_table(self) -> None:
        headers = [
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "dns.example:8443"),
            (":path", "/dns-query"),
            ("accept", "application/dns-message"),
            ("content-length", "33"),
            ("x-unlisted", "value"),
        ]
        block = http2.encode_headers(headers)
        self.assertEqual(block[:2], b"\x83\x87", "fields in the static table go by their index")
        decoder = http2.HpackDecoder()
        self.assertEqual(decoder.decode(block), headers)
        self.assertEqual(decoder.size, 0, "literals that are never indexed leave the peer's table alone")

    def test_a_table_size_update_evicts_and_must_come_first(self) -> None:
        decoder = http2.HpackDecoder()
        decoder.decode(bytes.fromhex("400a637573746f6d2d6b65790d637573746f6d2d686561646572"))  # C.2.1
        self.assertEqual(decoder.size, 55)
        self.assertEqual(decoder.decode(b"\x20"), [])  # resize to 0: everything goes
        self.assertEqual((decoder.size, len(decoder.table)), (0, 0))
        with self.assertRaises(http2.HpackError):
            decoder.decode(b"\x82\x20")  # an update after a field
        with self.assertRaises(http2.HpackError):
            decoder.decode(b"\x3f\xe2\x1f")  # 4097, above the 4096 allowed

    def test_bad_blocks_are_compression_errors(self) -> None:
        for block in (b"\x80", b"\xbe", b"\x0f", b"\x04\x85abc", b"\xff\xff\xff\xff\xff\xff\xff"):
            with self.subTest(block=block.hex()):
                with self.assertRaises(http2.HpackError):
                    http2.HpackDecoder().decode(block)

    def test_a_huge_header_list_is_refused(self) -> None:
        block = b"".join(http2.encode_headers([("x-filler", "y" * 1000)]) for _ in range(80))
        with self.assertRaises(http2.HpackError):
            http2.HpackDecoder().decode(block)


class TestHuffman(unittest.TestCase):
    def test_every_octet_round_trips(self) -> None:
        self.assertEqual(http2.huffman_decode(http2.huffman_encode(bytes(range(256)))), bytes(range(256)))
        rng = random.Random(7)
        for length in range(64):
            data = bytes(rng.randrange(256) for _ in range(length))
            self.assertEqual(http2.huffman_decode(http2.huffman_encode(data)), data)

    def test_the_rfc_strings(self) -> None:
        self.assertEqual(http2.huffman_decode(bytes.fromhex("f1e3c2e5f23a6ba0ab90f4ff")), b"www.example.com")
        self.assertEqual(http2.huffman_encode(b"no-cache"), bytes.fromhex("a8eb10649cbf"))
        self.assertEqual(http2.huffman_decode(bytes.fromhex("6402")), b"302")  # C.6.1
        self.assertEqual(http2.huffman_decode(bytes.fromhex("640eff")), b"307")  # C.6.2

    def test_bad_padding_and_eos_are_refused(self) -> None:
        good = http2.huffman_encode(b"a")  # 00011, padded with 111
        self.assertEqual(good, b"\x1f")
        for bad in (
            b"\x18",  # padded with zeros
            good + b"\xff",  # eight or more bits of padding
            b"\xff\xff\xff\xfc",  # EOS (30 ones) inside the string
        ):
            with self.subTest(data=bad.hex()):
                with self.assertRaises(http2.HpackError):
                    http2.huffman_decode(bad)


# ---------------------------------------------------------------------------
# frames and the client connection, without sockets
# ---------------------------------------------------------------------------


class TestClientConnection(unittest.TestCase):
    def test_the_preface_settings_and_window(self) -> None:
        client = http2.ClientConnection("dns.example")
        client.initiate()
        sent = client.data_to_send()
        self.assertTrue(sent.startswith(PREFACE))
        (kind, flags, stream, payload), (kind2, _, stream2, increment) = frames_in(sent[len(PREFACE) :])
        self.assertEqual((kind, flags, stream), (SETTINGS, 0, 0))
        settings = dict(struct.unpack_from("!HI", payload, i) for i in range(0, len(payload), 6))
        self.assertEqual(settings[2], 0, "server push is turned off")
        self.assertEqual(settings[4], http2.STREAM_WINDOW)
        self.assertEqual((kind2, stream2), (WINDOW_UPDATE, 0))
        self.assertEqual(int.from_bytes(increment, "big"), http2.CONNECTION_WINDOW - 65535)

    def test_settings_and_pings_are_acknowledged(self) -> None:
        client = http2.ClientConnection("dns.example")
        client.initiate()
        client.data_to_send()
        self.assertFalse(client.ready)
        self.assertEqual(client.receive(settings_frame(max_streams=7)), [])
        self.assertTrue(client.ready)
        self.assertEqual(client.capacity, 7)
        self.assertEqual(frames_in(client.data_to_send()), [(SETTINGS, ACK, 0, b"")])
        client.receive(frame(PING, 0, 0, b"pingpong") + frame(PING, ACK, 0, b"ignored!"))
        self.assertEqual(frames_in(client.data_to_send()), [(PING, ACK, 0, b"pingpong")])

    def test_a_request_and_its_response(self) -> None:
        client = ready_client()
        query = dns_query()
        stream_id = client.request(query)
        self.assertEqual(stream_id, 1)
        (kind, flags, stream, block), (kind2, flags2, _, body) = frames_in(client.data_to_send())
        self.assertEqual((kind, flags & END_HEADERS, stream), (HEADERS, END_HEADERS, 1))
        fields = dict(http2.HpackDecoder().decode(block))
        self.assertEqual(fields[":method"], "POST")
        self.assertEqual(fields[":path"], "/dns-query")
        self.assertEqual(fields["content-type"], "application/dns-message")
        self.assertEqual(fields["content-length"], str(len(query)))
        self.assertEqual((kind2, flags2, body), (DATA, END_STREAM, query))
        [response] = client.receive(response_frames(1, b"answer"))
        self.assertEqual((response.stream_id, response.status, response.body), (1, 200, b"answer"))
        self.assertEqual(client.streams, {})

    def test_any_split_of_the_bytes_gives_the_same_events(self) -> None:
        stream = settings_frame(max_streams=10) + response_frames(1, b"x" * 40) + response_frames(3, b"y" * 3)
        for size in (1, 2, 5, 9, 10, 17, len(stream)):
            client = http2.ClientConnection("dns.example")
            client.initiate()
            client.request(b"q1")
            client.request(b"q2")
            events = []
            for start in range(0, len(stream), size):
                events += client.receive(stream[start : start + size])
            with self.subTest(size=size):
                self.assertEqual([(e.stream_id, e.body) for e in events], [(1, b"x" * 40), (3, b"y" * 3)])

    def test_padding_priority_continuation_interim_and_trailers(self) -> None:
        client = ready_client()
        client.request(b"query")
        block = http2.encode_headers([(":status", "200"), ("content-type", "application/dns-message"), ("x-a", "b" * 30)])
        early = http2.encode_headers([(":status", "103")])
        trailers = http2.encode_headers([("x-trailer", "yes")])
        stream = (
            frame(HEADERS, END_HEADERS, 1, early)
            + frame(HEADERS, PADDED | PRIORITY_FLAG, 1, b"\x03" + b"\x00\x00\x00\x00\x10" + block[:5] + b"\x00" * 3)
            + frame(CONTINUATION, 0, 1, block[5:20])
            + frame(CONTINUATION, END_HEADERS, 1, block[20:])
            + frame(DATA, PADDED, 1, b"\x02" + b"ans" + b"\x00\x00")
            + frame(DATA, 0, 1, b"wer")
            + frame(HEADERS, END_HEADERS | END_STREAM, 1, trailers)
        )
        [response] = client.receive(stream)
        self.assertEqual((response.status, response.body), (200, b"answer"))
        self.assertEqual(response.headers["x-a"], "b" * 30)

    def test_protocol_violations_end_the_connection_with_goaway(self) -> None:
        cases = {
            "a frame larger than allowed": frame(DATA, 0, 1, b"x" * 16385),
            "padding longer than the frame": frame(DATA, PADDED, 1, b"\x05abc"),
            "DATA on stream 0": frame(DATA, 0, 0, b"x"),
            "a stream never opened": frame(HEADERS, END_HEADERS, 9, b"\x88"),
            "a server push": frame(PUSH_PROMISE, END_HEADERS, 1, b"\x00\x00\x00\x02\x88"),
            "a header block interrupted": frame(HEADERS, 0, 1, b"\x88") + frame(PING, 0, 0, b"12345678"),
            "a bad header block": frame(HEADERS, END_HEADERS, 1, b"\xbe"),
            "SETTINGS of the wrong size": frame(SETTINGS, 0, 0, b"\x00\x03\x00"),
            "a window overflowed": frame(WINDOW_UPDATE, 0, 0, struct.pack("!I", 0x7FFFFFFF)),
        }
        for label, data in cases.items():
            with self.subTest(case=label):
                client = ready_client()
                client.request(b"query")
                client.data_to_send()
                with self.assertRaises(http2.H2Error):
                    client.receive(data)
                self.assertTrue(client.closed)
                self.assertEqual([f[0] for f in frames_in(client.data_to_send())], [GOAWAY])

    def test_a_server_that_is_not_speaking_http2_is_named_as_such(self) -> None:
        client = http2.ClientConnection("dns.example")
        client.initiate()
        with self.assertRaises(http2.H2Error) as caught:
            client.receive(b"HTTP/1.1 505 HTTP Version Not Supported\r\n\r\n")
        self.assertIn("HTTP/1.x, not HTTP/2 ('HTTP/1.1 505 HTTP Version Not Supported')", str(caught.exception))
        # Python's http.server reads the preface as HTTP/0.9 and sends a bare error page.
        client = http2.ClientConnection("dns.example")
        client.initiate()
        with self.assertRaises(http2.H2Error) as caught:
            client.receive(b'<!DOCTYPE HTML>\n<html lang="en">')
        self.assertIn("did not answer in HTTP/2 (it began '<!DOCTYPE HTML>')", str(caught.exception))

    def test_resets_and_goaway_say_which_requests_were_never_read(self) -> None:
        client = ready_client()
        for _ in range(5):
            client.request(b"query")
        events = client.receive(
            frame(RST_STREAM, 0, 1, struct.pack("!I", REFUSED_STREAM))
            + frame(RST_STREAM, 0, 3, struct.pack("!I", INTERNAL_ERROR))
            + frame(GOAWAY, 0, 0, struct.pack("!II", 5, 0) + b"bye")
        )
        refused, failed, *unread, goaway = events
        self.assertEqual((refused.stream_id, refused.unprocessed), (1, True))
        self.assertEqual((failed.stream_id, failed.unprocessed), (3, False))
        self.assertIn("INTERNAL_ERROR", failed.reason)
        self.assertEqual([(e.stream_id, e.unprocessed) for e in unread], [(7, True), (9, True)])
        self.assertEqual((goaway.last_stream_id, goaway.debug), (5, b"bye"))
        self.assertEqual(client.capacity, 0, "no new streams after GOAWAY")
        [response] = client.receive(response_frames(5, b"still answered"))
        self.assertEqual(response.stream_id, 5)

    def test_capacity_follows_the_stream_limit_and_the_ids_left(self) -> None:
        client = ready_client()
        client.receive(settings_frame(max_streams=2))
        self.assertEqual(client.capacity, 2)
        client.request(b"a")
        client.request(b"b")
        self.assertEqual(client.capacity, 0)
        client.receive(response_frames(1, b"x"))
        self.assertEqual(client.capacity, 1)
        client.next_stream_id = http2.MAX_STREAM_ID - 2
        self.assertEqual(client.capacity, 1)
        client.request(b"c")
        client.receive(response_frames(3, b"y"))
        self.assertEqual(client.capacity, 1)
        client.request(b"d")  # stream 2^31-1, the last
        self.assertTrue(client.exhausted)
        self.assertEqual(client.capacity, 0)

    def test_a_request_waits_for_window_and_goes_when_it_opens(self) -> None:
        client = http2.ClientConnection("dns.example")
        client.initiate()
        client.receive(settings_frame(initial_window=4))
        client.data_to_send()
        client.request(b"0123456789")
        sent = frames_in(client.data_to_send())
        self.assertEqual([(f[0], f[3]) for f in sent[1:]], [(DATA, b"0123")])
        client.receive(frame(WINDOW_UPDATE, 0, 1, struct.pack("!I", 3)))
        self.assertEqual([(f[0], f[1], f[3]) for f in frames_in(client.data_to_send())], [(DATA, 0, b"456")])
        client.receive(settings_frame(initial_window=100))  # raises the open stream's window too
        self.assertEqual(
            [(f[0], f[1], f[3]) for f in frames_in(client.data_to_send())],
            [(SETTINGS, ACK, b""), (DATA, END_STREAM, b"789")],
        )

    def test_received_data_is_given_back_with_window_updates(self) -> None:
        client = ready_client(connection_window=65535, stream_window=65535)
        client.request(b"query")
        client.data_to_send()
        client.receive(frame(HEADERS, END_HEADERS, 1, b"\x88"))
        updates = []
        for _ in range(8):
            client.receive(frame(DATA, PADDED, 1, b"\xff" + b"x" * 16000 + b"\x00" * 255))
            updates += [f for f in frames_in(client.data_to_send()) if f[0] == WINDOW_UPDATE]
        self.assertTrue(any(f[2] == 0 for f in updates), "the connection's window is topped up")
        self.assertTrue(any(f[2] == 1 for f in updates), "and the stream's")
        total = sum(int.from_bytes(f[3], "big") for f in updates if f[2] == 0)
        self.assertGreater(total, 65535)
        [response] = client.receive(frame(DATA, END_STREAM, 1, b"!"))
        self.assertEqual(len(response.body), 8 * 16000 + 1)

    def test_more_than_the_window_is_a_flow_control_error(self) -> None:
        client = ready_client(connection_window=65535, stream_window=65535)
        client.request(b"query")
        client.receive(frame(HEADERS, END_HEADERS, 1, b"\x88"))
        with self.assertRaises(http2.H2Error) as caught:
            for _ in range(5):
                client.receive(frame(DATA, 0, 1, b"x" * 16384))  # never given back: no data_to_send
                client._unacked = 0
        self.assertEqual(caught.exception.code, http2.FLOW_CONTROL_ERROR)

    def test_a_request_given_up_on_is_left_open_not_reset(self) -> None:
        # nghttp2 (under Apache, Node, nghttpx and the DoH servers in Unbound and Knot
        # Resolver) ends a connection whose client resets more than 1,000 streams, then
        # 33 a second: its defence against rapid reset.  An overloaded filter times out
        # more queries than that.
        client = ready_client()
        for body in (b"a", b"b", b"c", b"d"):
            client.request(body)  # streams 1, 3, 5 and 7
        client.data_to_send()
        for stream_id in (1, 5, 7):
            client.abandon(stream_id)
        self.assertEqual(client.data_to_send(), b"", "no RST_STREAM")
        self.assertEqual((client.capacity, client.abandoned), (96, {1, 5, 7}), "each still counts against the limit")
        indexed = b"\x88" + b"\x40\x06x-seen" + b"\x03yes"  # adds x-seen to the dynamic table
        events = client.receive(frame(HEADERS, END_HEADERS | END_STREAM, 1, indexed))
        self.assertEqual(events, [], "a late answer is dropped")
        [response] = client.receive(frame(HEADERS, END_HEADERS | END_STREAM, 3, b"\x88\xbe"))
        self.assertEqual(response.headers["x-seen"], "yes", "but its header block still updated the table")
        self.assertEqual(client.receive(frame(RST_STREAM, 0, 5, struct.pack("!I", INTERNAL_ERROR))), [],
                         "a reset ends one as quietly")
        [goaway] = client.receive(frame(GOAWAY, 0, 0, struct.pack("!II", 3, 0)))
        self.assertIsInstance(goaway, http2.GoAway, "and so does a GOAWAY that says the server never read it")
        self.assertEqual((client.abandoned, client.streams), (set(), {}))
        self.assertEqual(client.responses, 2, "the late answer counts as one the server gave")

    def test_a_smaller_header_table_is_signalled_at_the_start_of_the_next_block(self) -> None:
        # RFC 7541 section 4.2, even for an encoder that never indexes: nghttp2 ends the
        # connection with COMPRESSION_ERROR without it.  A request sent before the
        # server's SETTINGS took effect (the one-query probe's) needs none.
        for size, signalled in ((0, True), (256, True), (4095, True), (4096, False), (65536, False)):
            with self.subTest(size=size):
                client = http2.ClientConnection("dns.example")
                client.initiate()
                client.data_to_send()
                client.request(b"before")
                client.receive(frame(SETTINGS, 0, 0, struct.pack("!HI", 1, size)))
                client.request(b"after")
                client.request(b"again")
                sent = frames_in(client.data_to_send())
                self.assertEqual([kind for kind, *_ in sent], [HEADERS, DATA, SETTINGS, HEADERS, DATA, HEADERS, DATA])
                blocks = [payload for kind, _, _, payload in sent if kind == HEADERS]
                self.assertEqual([block[:1] == b"\x20" for block in blocks], [False, signalled, False])
                decoder = http2.HpackDecoder()
                self.assertEqual([dict(decoder.decode(block))[":method"] for block in blocks], ["POST"] * 3)


class TestRealServerFrames(unittest.TestCase):
    """What Quad9 and Google sent for two queries on one connection: Huffman
    literals, the dynamic table used across responses, an empty DATA frame
    carrying END_STREAM, a PING nobody asked for."""

    def test_the_captured_frames_give_the_recorded_responses(self) -> None:
        captures = json.loads((FIXTURES / "http2_frames.json").read_text(encoding="utf-8"))["captures"]
        self.assertEqual({c["label"] for c in captures}, {"quad9", "google"})
        for capture in captures:
            with self.subTest(server=capture["server"]):
                client = http2.ClientConnection(capture["server"])
                client.initiate()
                for _ in capture["responses"]:
                    client.request(dns_query())
                events = []
                for hex_frame in capture["frames"]:
                    events += client.receive(bytes.fromhex(hex_frame))
                responses = [e for e in events if isinstance(e, http2.Response)]
                self.assertEqual(len(responses), len(capture["responses"]))
                for response, recorded in zip(responses, capture["responses"]):
                    self.assertEqual(response.stream_id, recorded["stream"])
                    self.assertEqual(response.status, recorded["status"])
                    self.assertEqual(response.headers, recorded["headers"])
                    self.assertEqual(int(response.headers["content-length"]), len(response.body))
                    message = pk.decode_message(response.body)
                    self.assertEqual(message.qname, recorded["qname"])
                    self.assertEqual(message.rcode_name, "NOERROR")
                self.assertGreater(client.decoder.size, 0, "the server indexed headers, and the second response used them")


class TestServerConnection(unittest.TestCase):
    def test_a_client_and_a_server_talk(self) -> None:
        client = http2.ClientConnection("dns.example", scheme="http")
        server = http2.ServerConnection(max_streams=3)
        client.initiate()
        server.initiate()
        ids = [client.request(b"q" * n) for n in (1, 2, 3)]
        requests = server.receive(client.data_to_send())
        client.receive(server.data_to_send())
        self.assertEqual([r.body for r in requests], [b"q", b"qq", b"qqq"])
        self.assertEqual(requests[0].headers[":scheme"], "http")
        for request in reversed(requests):
            self.assertTrue(server.respond(request.stream_id, 200, [("content-type", "text/plain")], request.body * 2))
        responses = client.receive(server.data_to_send())
        self.assertEqual([(r.stream_id, r.body) for r in responses], [(5, b"q" * 6), (3, b"q" * 4), (1, b"qq")])
        self.assertEqual(ids, [1, 3, 5])
        self.assertEqual(server.streams, {}, "answered streams are closed")
        self.assertFalse(server.respond(1, 200, [], b"again"))

    def test_the_server_refuses_streams_over_its_limit(self) -> None:
        server = http2.ServerConnection(max_streams=1)
        server.initiate()
        client = http2.ClientConnection("dns.example")
        client.initiate()
        client.request(b"a")
        client.request(b"b")  # sent before the server's limit was known
        server.receive(client.data_to_send())
        events = client.receive(server.data_to_send())
        self.assertEqual([(e.stream_id, e.unprocessed) for e in events], [(3, True)])

    def test_a_client_without_the_preface_is_turned_away(self) -> None:
        server = http2.ServerConnection()
        with self.assertRaises(http2.H2Error):
            server.receive(b"POST /dns-query HTTP/1.1\r\n")

    def test_the_server_signals_a_smaller_header_table_too(self) -> None:
        server = http2.ServerConnection()
        server.initiate()
        get = http2.encode_headers([(":method", "GET"), (":scheme", "http"), (":authority", "mock"), (":path", "/x")])
        [request] = server.receive(
            PREFACE + frame(SETTINGS, 0, 0, struct.pack("!HI", 1, 0)) + frame(HEADERS, END_HEADERS | END_STREAM, 1, get)
        )
        server.data_to_send()
        self.assertTrue(server.respond(request.stream_id, 200, [("content-type", "text/plain")], b"ok"))
        [block] = [payload for kind, _, _, payload in frames_in(server.data_to_send()) if kind == HEADERS]
        self.assertEqual(block[:1], b"\x20")
        self.assertEqual(dict(http2.HpackDecoder(max_table_size=0).decode(block))[":status"], "200")

    def test_a_request_body_over_the_limit_is_reset_as_it_arrives(self) -> None:
        server = http2.ServerConnection(max_body=100)
        server.initiate()
        events = server.receive(PREFACE + frame(SETTINGS, 0, 0) + frame(HEADERS, END_HEADERS, 1, POST)
                                + frame(DATA, 0, 1, b"x" * 100))
        self.assertEqual((events, list(server.streams)), ([], [1]), "100 bytes are within the limit")
        server.data_to_send()
        self.assertEqual(server.receive(frame(DATA, 0, 1, b"x")), [])
        self.assertEqual([(kind, stream_id) for kind, _, stream_id, _ in frames_in(server.data_to_send())],
                         [(RST_STREAM, 1)], "one byte more is reset at once")
        self.assertEqual(server.streams, {}, "and none of it is kept")
        self.assertEqual(server.receive(frame(DATA, END_STREAM, 1, b"x" * 50)), [], "what follows is ignored")


# ---------------------------------------------------------------------------
# a hand-framed HTTP/2 server, and the connection pool against it
# ---------------------------------------------------------------------------


class Session:
    """One connection to :class:`H2cServer`.  The reader thread hands each whole
    request to the server's script; what the script asks for is done, in order,
    by a writer thread that waits for flow-control window as a server must."""

    def __init__(self, server: "H2cServer", conn: socket.socket, index: int) -> None:
        self.server = server
        self.conn = conn
        self.index = index
        self.decoder = http2.HpackDecoder()
        self.write_lock = threading.Lock()
        #: False once GOAWAY has ended our side (see goaway()).
        self.writing = True
        self.cv = threading.Condition()
        self.window = 65535
        self.initial = 65535
        self.windows: dict[int, int] = {}
        self.actions: queue.Queue = queue.Queue()
        self.blocks: dict[int, bytearray] = {}
        self.bodies: dict[int, bytearray] = {}
        self.headers: dict[int, dict] = {}
        self.open: set[int] = set()
        self.max_open = 0
        self.requests: list[tuple[int, bytes]] = []
        self.resets: list[tuple[int, int]] = []
        self.ping_acks: list[bytes] = []
        self.window_updates = 0
        self.goaways: list[bytes] = []
        self.sent_data = 0
        self.held: list[tuple[int, bytes]] = []
        self.flags: set[str] = set()
        #: The client owes a table size update at the start of its next header block.
        self.resize_owed = False

    # -- what a script asks for ---------------------------------------------

    def reply(self, stream_id: int, body: bytes, *, status: int = 200, extra=(), pad: int = 0, fragment: int = 0,
              pieces: int = 1, delay: float = 0.0) -> None:
        self.actions.put(lambda: self._reply(stream_id, body, status, extra, pad, fragment, pieces, delay))

    def reset(self, stream_id: int, code: int) -> None:
        def act() -> None:
            with self.cv:
                self.open.discard(stream_id)
            self._send(frame(RST_STREAM, 0, stream_id, struct.pack("!I", code)))

        self.actions.put(act)

    def ping(self, payload: bytes) -> None:
        self.actions.put(lambda: self._send(frame(PING, 0, 0, payload)))

    def goaway(self, last_stream_id: int, code: int = 0, *, close: bool = True) -> None:
        """GOAWAY, then end our side of the connection (the client closes its own).
        With ``close`` false the connection stays up, so the streams up to
        ``last_stream_id`` can still be answered."""

        def act() -> None:
            with self.write_lock:
                self.conn.sendall(frame(GOAWAY, 0, 0, struct.pack("!II", last_stream_id, code)))
                if close:
                    self.conn.shutdown(socket.SHUT_WR)
                    self.writing = False

        self.actions.put(act)

    # -- the machinery -------------------------------------------------------

    def _send(self, data: bytes) -> None:
        with self.write_lock:
            # After our GOAWAY and half-close the reader still answers what it reads
            # (a SETTINGS ACK, say).  Failing there would close the socket with the
            # client's frames unread, which is a reset, and on Windows a reset throws
            # away what the client had not read yet: the GOAWAY itself.
            if self.writing:
                self.conn.sendall(data)

    def _take_window(self, stream_id: int, size: int) -> bool:
        deadline = time.monotonic() + 10.0
        with self.cv:
            while self.window < size or self.windows.get(stream_id, 0) < size:
                if self.server.stopping.is_set() or time.monotonic() > deadline:
                    return False
                self.cv.wait(0.05)
            self.window -= size
            self.windows[stream_id] -= size
        return True

    def _reply(self, stream_id, body, status, extra, pad, fragment, pieces, delay) -> None:
        if delay:
            time.sleep(delay)
        block = http2.encode_headers(
            [(":status", str(status)), ("content-type", "application/dns-message"), ("content-length", str(len(body))), *extra]
        )
        parts = [block[i : i + fragment] for i in range(0, len(block), fragment)] if fragment else [block]
        first = parts[0]
        flags = END_HEADERS if len(parts) == 1 else 0
        if pad:
            first, flags = bytes([pad]) + first + b"\x00" * pad, flags | PADDED
        head = frame(HEADERS, flags, stream_id, first)
        for i, part in enumerate(parts[1:], 2):
            head += frame(CONTINUATION, END_HEADERS if i == len(parts) else 0, stream_id, part)
        self._send(head)  # one write: nothing may come between HEADERS and its CONTINUATIONs
        size = max(1, -(-len(body) // pieces))
        chunks = [body[i : i + size] for i in range(0, len(body), size)] or [b""]
        for i, chunk in enumerate(chunks):
            last = i == len(chunks) - 1
            payload = bytes([pad]) + chunk + b"\x00" * pad if pad else chunk
            if not self._take_window(stream_id, len(payload)):
                return
            if last:
                with self.cv:
                    self.open.discard(stream_id)  # before the client can see END_STREAM
            self._send(frame(DATA, (END_STREAM if last else 0) | (PADDED if pad else 0), stream_id, payload))
            self.sent_data += len(payload)

    def run(self) -> None:
        threading.Thread(target=self._writer, daemon=True).start()
        server = self.server
        if self.index < len(server.settings_delays):
            time.sleep(server.settings_delays[self.index])  # a server slow to take this connection on
        settings = {3: server.max_streams}
        if server.header_table_size is not None:
            settings[1] = server.header_table_size
        self._send(frame(SETTINGS, 0, 0, b"".join(struct.pack("!HI", k, v) for k, v in settings.items())))
        if server.on_connect is not None:
            server.on_connect(self)
        try:
            while True:
                head = read_exact(self.conn, 9)
                length = int.from_bytes(head[:3], "big")
                stream_id = int.from_bytes(head[5:9], "big") & 0x7FFFFFFF
                self._frame(head[3], head[4], stream_id, read_exact(self.conn, length))
        except (OSError, EOFError):
            pass
        finally:
            with self.cv:
                self.cv.notify_all()
            self.actions.put(None)

    def _writer(self) -> None:
        while True:
            action = self.actions.get()
            if action is None:
                return
            try:
                action()
            except OSError:
                return

    def _frame(self, kind: int, flags: int, stream_id: int, payload: bytes) -> None:
        if kind == SETTINGS:
            if flags & ACK:
                # Our SETTINGS are in force.  A header table made smaller than
                # 4,096 must be acknowledged at the start of the client's next
                # header block (RFC 7541 section 4.2), and nghttp2 insists.
                size = self.server.header_table_size
                self.resize_owed = size is not None and size < 4096
                return
            for offset in range(0, len(payload), 6):
                key, value = struct.unpack_from("!HI", payload, offset)
                if key == 4:
                    with self.cv:
                        for sid in self.windows:
                            self.windows[sid] += value - self.initial
                        self.initial = value
                        self.cv.notify_all()
            self._send(frame(SETTINGS, ACK, 0))
        elif kind == WINDOW_UPDATE:
            increment = int.from_bytes(payload, "big") & 0x7FFFFFFF
            with self.cv:
                if stream_id:
                    self.windows[stream_id] = self.windows.get(stream_id, 0) + increment
                else:
                    self.window += increment
                self.window_updates += 1
                self.cv.notify_all()
        elif kind == HEADERS:
            if self.resize_owed:
                self.resize_owed = False
                if not payload or payload[0] & 0xE0 != 0x20:
                    self.flags.add("compression error")
                    self._send(frame(GOAWAY, 0, 0, struct.pack("!II", 0, COMPRESSION_ERROR)))
                    self.conn.shutdown(socket.SHUT_RDWR)
                    return
            with self.cv:
                self.windows[stream_id] = self.initial
                self.open.add(stream_id)
                self.max_open = max(self.max_open, len(self.open))
            self.blocks[stream_id] = bytearray(payload)
            if flags & END_HEADERS:
                self.headers[stream_id] = dict(self.decoder.decode(bytes(self.blocks.pop(stream_id))))
        elif kind == CONTINUATION:
            self.blocks[stream_id] += payload
            if flags & END_HEADERS:
                self.headers[stream_id] = dict(self.decoder.decode(bytes(self.blocks.pop(stream_id))))
        elif kind == DATA:
            self.bodies.setdefault(stream_id, bytearray()).extend(payload)
            if payload:
                self._send(frame(WINDOW_UPDATE, 0, 0, struct.pack("!I", len(payload))))
            if flags & END_STREAM:
                body = bytes(self.bodies.pop(stream_id))
                self.requests.append((stream_id, body))
                self.server.script(self, stream_id, body)
        elif kind == RST_STREAM:
            self.resets.append((stream_id, int.from_bytes(payload, "big")))
            with self.cv:
                self.open.discard(stream_id)
        elif kind == PING:
            if flags & ACK:
                self.ping_acks.append(payload)
            else:
                self._send(frame(PING, ACK, 0, payload))
        elif kind == GOAWAY:
            self.goaways.append(payload)


def close_politely(conn: socket.socket, last_words: bytes) -> None:
    """Send ``last_words``, end our side, and read until the client closes: a
    close with unread data is a reset, which can overtake the reply."""
    try:
        conn.sendall(last_words)
        conn.shutdown(socket.SHUT_WR)
        while conn.recv(65535):
            pass
    except OSError:
        pass


class Http1OnlyServer:
    """A server that has never heard of HTTP/2: whatever arrives gets an
    HTTP/1.1 400."""

    def __init__(self) -> None:
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.stopping = threading.Event()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while not self.stopping.is_set():
            try:
                conn, _ = self.listener.accept()
            except OSError:
                continue
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(5.0)
            try:
                conn.recv(65535)
            except OSError:
                return
            close_politely(conn, b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

    def close(self) -> None:
        self.stopping.set()
        self.listener.close()


def answer_at_once(session: Session, stream_id: int, body: bytes) -> None:
    session.reply(stream_id, dns_answer(body))


class H2cServer:
    """HTTP/2 over cleartext, framed by hand, doing what ``script`` says with
    each request.  An HTTP/1.1 request is answered 505, as Quad9 does."""

    def __init__(
        self,
        script=answer_at_once,
        *,
        max_streams: int = 100,
        header_table_size: int | None = None,
        settings_delays: tuple[float, ...] = (),
        on_connect=None,
    ) -> None:
        """``settings_delays`` holds back each connection's SETTINGS, by the
        connection's index; ``on_connect(session)`` runs once they are sent."""
        self.script = script
        self.max_streams = max_streams
        self.header_table_size = header_table_size
        self.settings_delays = settings_delays
        self.on_connect = on_connect
        self.sessions: list[Session] = []
        self.http1_requests = 0
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(32)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while not self.stopping.is_set():
            try:
                conn, _ = self.listener.accept()
            except OSError:
                continue
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        conn.settimeout(10.0)
        with conn:
            try:
                start = read_exact(conn, len(PREFACE))
            except (OSError, EOFError):
                return
            if start != PREFACE:
                with self.lock:
                    self.http1_requests += 1
                close_politely(conn, b"HTTP/1.1 505 HTTP Version Not Supported\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            with self.lock:
                session = Session(self, conn, len(self.sessions))
                self.sessions.append(session)
            session.run()

    @property
    def requests(self) -> list[tuple[int, bytes]]:
        return [r for s in self.sessions for r in s.requests]

    def close(self) -> None:
        self.stopping.set()
        self.listener.close()
        for session in self.sessions:
            try:
                session.conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class FakeEngine:
    """What a channel needs of the engine: statistics, and somewhere for answers
    and failures to go."""

    def __init__(self) -> None:
        self.stats = StatsAggregator()
        self.answers: dict[int, bytes] = {}
        self.failed: list[int] = []

    def _handle_response(self, channel, data: bytes) -> None:
        qid = (data[0] << 8) | data[1]
        if channel.pending.pop(qid, None) is not None:
            self.answers[qid] = data

    def _fail_queries(self, channel, qids) -> None:
        for qid in qids:
            if channel.pending.pop(qid, None) is not None:
                self.failed.append(qid)


class SmallWindows(Http2Channel):
    """The default windows, so the server has to wait for WINDOW_UPDATEs."""

    CONNECTION_WINDOW = 65535
    STREAM_WINDOW = 65535


class ChannelCase(unittest.TestCase):
    def server(self, script=answer_at_once, **kwargs) -> H2cServer:
        server = H2cServer(script, **kwargs)
        self.addCleanup(server.close)
        return server

    def carry(self, server: H2cServer, packets: list[bytes], *, kind=Http2Channel, size: int = 1, grow_to: int = 0,
              timeout: float = 2.0, after_open=None, deadline: float = 15.0, linger: float = 0.0):
        """Open a pool to ``server``, send each packet as soon as there is room,
        and wait until each is answered or failed."""
        engine = FakeEngine()
        rooms: list[int] = []

        async def go():
            endpoint = Endpoint("127.0.0.1", server.port, "http", http_version="2")
            channel = kind(engine, endpoint, 0, size=size, grow_to=grow_to or size, timeout=timeout)
            await channel.open()
            if after_open is not None:
                after_open(channel)
            try:
                stop = time.monotonic() + deadline
                for packet in packets:
                    while channel.room() <= 0:
                        self.assertLess(time.monotonic(), stop, "the pool never had room")
                        await asyncio.sleep(0.002)
                    rooms.append(channel.room())
                    channel.pending[(packet[0] << 8) | packet[1]] = True
                    channel.sendto(packet)
                while channel.pending:
                    self.assertLess(time.monotonic(), stop, f"{len(channel.pending)} queries never came back")
                    await asyncio.sleep(0.005)
                await asyncio.sleep(linger)
            finally:
                channel.close()
                await channel.wait_closed()
            return channel

        channel = asyncio.run(go())
        return engine, channel, rooms

    def queries(self, count: int, prefix: str = "q") -> list[bytes]:
        return [dns_query(f"{prefix}{i}.example", qid=i + 1) for i in range(count)]

    def assert_each_answers_its_own(self, engine: FakeEngine, packets: list[bytes]) -> None:
        self.assertEqual(engine.failed, [])
        self.assertEqual(len(engine.answers), len(packets))
        for packet in packets:
            qid = (packet[0] << 8) | packet[1]
            self.assertEqual(pk.decode_message(engine.answers[qid]).qname, pk.decode_message(packet).qname)


class TestHttp2Channel(ChannelCase):
    def test_answers_out_of_order_find_their_queries_by_stream(self) -> None:
        def script(session: Session, stream_id: int, body: bytes) -> None:
            session.held.append((stream_id, body))
            if len(session.held) == 8:
                for held_id, held_body in reversed(session.held):
                    # ID 0 in every answer: only the stream says whose it is.
                    session.reply(held_id, dns_answer(held_body, qid=0))
                session.held.clear()

        packets = self.queries(32)
        server = self.server(script)
        engine, channel, _ = self.carry(server, packets)
        self.assert_each_answers_its_own(engine, packets)
        snapshot = engine.stats.snapshot()["connections"]
        self.assertEqual((snapshot["opened"], snapshot["protocol"]), (1, "HTTP/2"))
        # RFC 8484's POST, with the User-Agent that tells an appliance's logs what this is.
        [session] = server.sessions
        sent = session.headers[1]
        self.assertEqual(
            (sent[":method"], sent[":scheme"], sent[":path"], sent["content-type"], sent["accept"]),
            ("POST", "http", "/dns-query", "application/dns-message", "application/dns-message"),
        )
        self.assertTrue(sent["user-agent"].startswith("DNS-Load-Forge/"), sent)

    def test_continuation_and_padding(self) -> None:
        def script(session: Session, stream_id: int, body: bytes) -> None:
            session.reply(stream_id, dns_answer(body), pad=33, fragment=7, pieces=3, extra=[("x-filler", "f" * 300)])

        packets = self.queries(10)
        engine, _, _ = self.carry(self.server(script), packets)
        self.assert_each_answers_its_own(engine, packets)

    def test_more_than_the_default_window_is_received(self) -> None:
        def script(session: Session, stream_id: int, body: bytes) -> None:
            session.reply(stream_id, dns_answer(body), pad=255, pieces=8)  # about 2 KB of window each

        for kind in (Http2Channel, SmallWindows):
            with self.subTest(windows=kind.__name__):
                server = self.server(script)
                packets = self.queries(60)
                engine, _, _ = self.carry(server, packets, kind=kind)
                self.assert_each_answers_its_own(engine, packets)
                [session] = server.sessions
                self.assertGreater(session.sent_data, 65535 * 1.5)
                if kind is SmallWindows:
                    self.assertGreater(session.window_updates, 1, "the client gave the window back as it read")

    def test_goaway_queries_the_server_never_read_go_again_on_a_new_connection(self) -> None:
        def script(session: Session, stream_id: int, body: bytes) -> None:
            if session.index:
                session.reply(stream_id, dns_answer(body))
                return
            session.held.append((stream_id, body))
            if len(session.held) == 6:
                kept = session.held[:3]
                for held_id, held_body in kept:
                    session.reply(held_id, dns_answer(held_body))
                session.goaway(last_stream_id=kept[-1][0])

        server = self.server(script)
        packets = self.queries(6)
        engine, _, _ = self.carry(server, packets)
        self.assert_each_answers_its_own(engine, packets)
        self.assertEqual(len(server.sessions), 2)
        self.assertEqual(len(server.sessions[1].requests), 3, "the three never read went again")
        connections = engine.stats.snapshot()["connections"]
        self.assertEqual((connections["retried"], connections["lost"], connections["opened"]), (3, 0, 2))

    def test_a_refused_stream_is_sent_again_and_a_reset_one_fails(self) -> None:
        refused: set[bytes] = set()

        def script(session: Session, stream_id: int, body: bytes) -> None:
            name = pk.decode_message(body).qname
            if name.startswith("refuse") and body[:2] not in refused:
                refused.add(body[:2])
                session.reset(stream_id, REFUSED_STREAM)
            elif name.startswith("fail"):
                session.reset(stream_id, INTERNAL_ERROR)
            else:
                session.reply(stream_id, dns_answer(body))

        packets = [dns_query("refuse.example", 1), dns_query("fail.example", 2), dns_query("fine.example", 3)]
        engine, _, _ = self.carry(self.server(script), packets)
        self.assertEqual(sorted(engine.answers), [1, 3])
        self.assertEqual(engine.failed, [2])
        connections = engine.stats.snapshot()["connections"]
        self.assertEqual(connections["retried"], 1)
        self.assertIn("INTERNAL_ERROR", connections["last_error"])

    def test_the_server_pings_and_is_answered(self) -> None:
        def script(session: Session, stream_id: int, body: bytes) -> None:
            if "pinged" not in session.flags:
                session.flags.add("pinged")
                session.ping(b"\x01\x02\x03\x04\x05\x06\x07\x08")
            session.reply(stream_id, dns_answer(body), delay=0.01)

        server = self.server(script)
        engine, _, _ = self.carry(server, self.queries(5))
        self.assertEqual(len(engine.answers), 5)
        self.assertEqual(server.sessions[0].ping_acks, [b"\x01\x02\x03\x04\x05\x06\x07\x08"])

    def test_a_low_stream_limit_is_kept(self) -> None:
        def script(session: Session, stream_id: int, body: bytes) -> None:
            session.reply(stream_id, dns_answer(body), delay=0.005)

        server = self.server(script, max_streams=2)
        packets = self.queries(20)
        engine, _, rooms = self.carry(server, packets)
        self.assert_each_answers_its_own(engine, packets)
        self.assertEqual(rooms[0], 2, "room is the server's limit")
        self.assertLessEqual(server.sessions[0].max_open, 2)
        self.assertEqual(server.sessions[0].resets, [])

    def test_running_out_of_stream_ids_moves_to_a_new_connection(self) -> None:
        def near_the_end(channel: Http2Channel) -> None:
            channel.connections[0].h2.next_stream_id = http2.MAX_STREAM_ID - 4  # three IDs left

        server = self.server()
        packets = self.queries(8)
        engine, _, _ = self.carry(server, packets, after_open=near_the_end)
        self.assert_each_answers_its_own(engine, packets)
        self.assertEqual([len(s.requests) for s in server.sessions], [3, 5])
        self.assertEqual(engine.stats.snapshot()["connections"]["lost"], 0)

    def test_a_query_the_engine_timed_out_is_given_up_without_a_reset(self) -> None:
        def script(session: Session, stream_id: int, body: bytes) -> None:
            if pk.decode_message(body).qname.startswith("slow"):
                session.held.append((stream_id, body))  # answered late, below
                return
            session.reply(stream_id, dns_answer(body))

        server = self.server(script)

        def time_out_the_slow_one(channel: Http2Channel) -> None:
            async def later():
                await asyncio.sleep(0.2)
                channel.pending.pop(1, None)  # what the engine's sweeper does on a timeout
                await asyncio.sleep(2 * Http2Channel.TICK_S)  # the pool has given its stream up
                [(stream_id, body)] = server.sessions[0].held
                server.sessions[0].reply(stream_id, dns_answer(body))

            asyncio.get_running_loop().create_task(later())

        engine, _, _ = self.carry(server, [dns_query("slow.example", 1), dns_query("fast.example", 2)],
                                  after_open=time_out_the_slow_one, linger=0.2 + 4 * Http2Channel.TICK_S)
        self.assertEqual(sorted(engine.answers), [2], "the late answer is taken for nothing")
        [session] = server.sessions
        self.assertEqual(session.resets, [], "no RST_STREAM: the stream was left to the server")
        self.assertEqual(session.open, set(), "which finished it")
        self.assertEqual(engine.stats.snapshot()["connections"]["lost"], 0)

    def test_a_connection_with_half_its_streams_given_up_is_replaced(self) -> None:
        # A stream given up on keeps its place against the server's limit until the
        # server ends it, so a connection with too many of them would run dry.
        def script(session: Session, stream_id: int, body: bytes) -> None:
            if not pk.decode_message(body).qname.startswith("lost"):
                session.reply(stream_id, dns_answer(body))  # the lost ones are never answered

        server = self.server(script, max_streams=10)
        engine = FakeEngine()
        lost = [dns_query(f"lost{i}.example", i + 1) for i in range(5)]
        found = [dns_query(f"found{i}.example", i + 100) for i in range(5)]

        def send(channel: Http2Channel, packets: list[bytes]) -> None:
            for packet in packets:
                channel.pending[(packet[0] << 8) | packet[1]] = True
                channel.sendto(packet)

        async def go() -> None:
            channel = Http2Channel(engine, Endpoint("127.0.0.1", server.port, "http", http_version="2"), 0, timeout=0.5)
            await channel.open()
            try:
                send(channel, [found[0], *lost])
                await until(lambda: len(server.requests) == 6, what="the requests")
                for packet in lost:
                    del channel.pending[(packet[0] << 8) | packet[1]]  # the engine times them out
                await until(lambda: len(server.sessions) == 2, what="a second connection")
                send(channel, found[1:])
                await until(lambda: not channel.pending, what="the answers")
            finally:
                channel.close()
                await channel.wait_closed()

        asyncio.run(go())
        first, second = server.sessions
        self.assertEqual(first.resets, [], "none of the five was reset")
        self.assertEqual(len(first.goaways), 1, "five of the server's ten streams given up: the client retired it")
        self.assertEqual(len(second.requests), 4)
        self.assertEqual(sorted(engine.answers), [100, 101, 102, 103, 104])
        connections = engine.stats.snapshot()["connections"]
        self.assertEqual((connections["opened"], connections["lost"]), (2, 0))

    def test_a_fixed_pool_that_runs_out_of_room_replaces_its_most_given_up_connection(self) -> None:
        # --connections fixes the pool, so it cannot grow when it runs short.  A
        # quarter of a connection's limit given up on is then reason enough to
        # replace it: at 2,000 qps with a fifth of the streams never answered, a
        # pool of four dropped 6,504 queries for want of room without this, 709 with it.
        def script(session: Session, stream_id: int, body: bytes) -> None:
            if pk.decode_message(body).qname.startswith("found"):
                session.reply(stream_id, dns_answer(body))  # the rest are held, unanswered

        server = self.server(script, max_streams=8)
        engine = FakeEngine()

        def send(channel: Http2Channel, names: list[str], first_qid: int) -> list[int]:
            qids = list(range(first_qid, first_qid + len(names)))
            for qid, name in zip(qids, names):
                channel.pending[qid] = True
                channel.sendto(dns_query(name, qid))
            return qids

        async def go() -> None:
            channel = Http2Channel(engine, Endpoint("127.0.0.1", server.port, "http", http_version="2"), 0,
                                   size=1, grow_to=1, timeout=0.5)
            await channel.open()
            try:
                send(channel, ["found0.example"], 100)
                lost = send(channel, ["lost0.example", "lost1.example"], 1)
                await until(lambda: len(server.requests) == 3 and 100 in engine.answers, what="the requests")
                for qid in lost:
                    del channel.pending[qid]  # timed out: 2 of 8 given up, too few to retire it alone
                await until(lambda: len(channel.connections[0].h2.abandoned) == 2, what="the pool to give them up")
                held = send(channel, [f"held{i}.example" for i in range(6)], 10)
                self.assertEqual(channel.room(), 0)
                channel.saturated(1)  # what the engine does when it drops a query for want of room
                # At once: not the replacement of a connection that stopped answering, 2 s on.
                await until(lambda: len(server.sessions) == 2 and channel.room() > 0, what="a replacement", timeout=1.0)
                send(channel, ["found1.example"], 101)
                await until(lambda: 101 in engine.answers, what="an answer on the replacement")
                for qid in held:
                    del channel.pending[qid]
                await until(lambda: server.sessions[0].goaways, what="the first connection to close")
            finally:
                channel.close()
                await channel.wait_closed()

        asyncio.run(go())
        first, second = server.sessions
        self.assertEqual(first.resets, [])
        self.assertEqual([pk.decode_message(body).qname for _, body in second.requests], ["found1.example"])
        self.assertEqual(engine.stats.snapshot()["connections"]["lost"], 0)

    def test_a_server_that_turns_every_connection_away_is_not_hammered(self) -> None:
        # A server at its connection limit, shedding load or restarting answers a new
        # connection's SETTINGS with GOAWAY.  The pool used to replace it at once, and
        # opened connections as fast as the handshakes went (2,778 in two seconds).
        for code in (0, ENHANCE_YOUR_CALM):
            with self.subTest(code=code):

                def turn_away(session: Session, code: int = code) -> None:
                    if session.index:  # the first is sent away once the run is under way
                        session.goaway(0, code)

                server = self.server(on_connect=turn_away)
                engine = FakeEngine()

                async def go() -> None:
                    # As in a run: a reset met while closing one of these is not printed.
                    asyncio.get_running_loop().set_exception_handler(_ignore_connection_resets)
                    endpoint = Endpoint("127.0.0.1", server.port, "http", http_version="2")
                    channel = Http2Channel(engine, endpoint, 0)
                    await channel.open()
                    server.sessions[0].goaway(0, code)
                    try:
                        await asyncio.sleep(2.0)
                    finally:
                        channel.close()
                        await channel.wait_closed()

                asyncio.run(go())
                self.assertGreaterEqual(len(server.sessions), 2, "it kept trying")
                self.assertLessEqual(len(server.sessions), 8, "but waited, longer each time")
                if not code:
                    # A plain GOAWAY, then our own close of an empty connection: nothing lost.
                    self.assertEqual(engine.stats.snapshot()["connections"]["lost"], 0)

    def test_a_server_that_turns_away_the_first_connection_too_does_not_stop_the_run(self) -> None:
        # It spoke HTTP/2 (its SETTINGS came first), so the run starts.  Whether the
        # pool still had the connection when it looked was a race; losing it ended the
        # run before it began with "no connection could be opened", which was untrue.
        server = self.server(on_connect=lambda session: session.goaway(0))
        engine = FakeEngine()

        async def go() -> None:
            asyncio.get_running_loop().set_exception_handler(_ignore_connection_resets)
            channel = Http2Channel(engine, Endpoint("127.0.0.1", server.port, "http", http_version="2"), 0)
            await channel.open()
            try:
                await until(lambda: channel._turned_away, what="the connection to be sent away")
                self.assertEqual(channel.last_error, "the server sent a new connection away before it answered anything")
                await until(lambda: not channel.connections and not channel._connecting, what="a moment with none")
                with self.assertRaises(TransportError) as caught:
                    channel.sendto(dns_query("example.org", 1))
                # The reason is the latest: a turn-away, or a reopening this server cut short.
                self.assertRegex(str(caught.exception), rf"^no open connection to http://127\.0\.0\.1:{server.port}/dns-query: .")
            finally:
                channel.close()
                await channel.wait_closed()

        asyncio.run(go())

    def test_a_reset_met_closing_a_connection_the_server_sent_away_is_not_a_loss(self) -> None:
        # After the server's GOAWAY the client says GOAWAY back and closes.  A server
        # that has already closed answers that write with a reset, and the transport
        # reports the abort as the connection ends.  Nothing was on the connection, so
        # nothing was lost: it was counted lost, with the abort as the reason.
        engine = FakeEngine()

        class AbortingTransport:
            """Ends as a proactor transport does when its last write meets a reset."""

            def __init__(self, protocol) -> None:
                self.protocol, self.closing = protocol, False

            def get_extra_info(self, name, default=None):
                return default

            def write(self, data: bytes) -> None:
                pass

            def is_closing(self) -> bool:
                return self.closing

            def close(self) -> None:
                self.closing = True
                abort = ConnectionAbortedError(10053, "An established connection was aborted")
                asyncio.get_running_loop().call_soon(self.protocol.connection_lost, abort)

            abort = close

        async def go() -> None:
            channel = Http2Channel(engine, Endpoint("127.0.0.1", 9, "http", http_version="2"), 0)
            connection = channel._new_connection()
            connection.connection_made(AbortingTransport(connection))
            connection.data_received(frame(SETTINGS, 0, 0))
            connection.data_received(frame(GOAWAY, 0, 0, struct.pack("!II", 0, 0)))
            try:
                await until(lambda: not channel.connections, what="the connection to end")
                self.assertEqual(engine.stats.snapshot()["connections"]["lost"], 0)
                self.assertEqual(channel.last_error, "the server sent a new connection away before it answered anything")
            finally:
                channel.close()
                await channel.wait_closed()

        asyncio.run(go())

    def test_a_reused_id_is_not_given_its_old_querys_late_answer(self) -> None:
        # The engine reuses a transaction ID once its query has timed out.  When the
        # reuse came while the only connection was going away and its replacement was
        # still opening, the new query waited with the old one's stream still on
        # record, took the old query's late answer, and was never sent.
        def script(session: Session, stream_id: int, body: bytes) -> None:
            if pk.decode_message(body).qname.startswith("old"):
                session.held.append((stream_id, body))
            else:
                session.reply(stream_id, dns_answer(body))

        server = self.server(script, settings_delays=(0.0, 1.0))  # the replacement is slow to start
        engine = FakeEngine()

        class Unattended(Http2Channel):
            TICK_S = 60.0  # no upkeep between the steps below

        async def go() -> None:
            channel = Unattended(engine, Endpoint("127.0.0.1", server.port, "http", http_version="2"), 0)
            await channel.open()
            try:
                for packet in (dns_query("warm.example", 4), dns_query("old-query-a.example", 5)):
                    channel.pending[(packet[0] << 8) | packet[1]] = True
                    channel.sendto(packet)
                await until(lambda: 4 in engine.answers and server.sessions[0].held, what="the first answer")
                del channel.pending[5]  # the engine times the old query out
                server.sessions[0].goaway(3, close=False)  # graceful: stream 3 will still be answered
                await until(lambda: channel._connecting, what="the replacement to start opening")
                channel.pending[5] = True
                channel.sendto(dns_query("new-query-b.example", 5))  # waits for the replacement
                [(stream_id, body)] = server.sessions[0].held
                server.sessions[0].reply(stream_id, dns_answer(body))  # the old query's late answer
                await until(lambda: 5 not in channel.pending, what="an answer for the new query")
            finally:
                channel.close()
                await channel.wait_closed()

        asyncio.run(go())
        self.assertEqual(pk.decode_message(engine.answers[5]).qname, "new-query-b.example")
        self.assertEqual([pk.decode_message(body).qname for _, body in server.sessions[1].requests],
                         ["new-query-b.example"])

    def test_a_header_table_the_server_shrinks_is_signalled(self) -> None:
        # The server here insists on the size update, as nghttp2 does.  Without it every
        # request after the SETTINGS acknowledgement met GOAWAY (COMPRESSION_ERROR): a
        # run got nothing back, though the one-query probe, sent before it, passed.
        for size in (0, 256):
            with self.subTest(size=size):
                server = self.server(header_table_size=size)
                packets = self.queries(20)
                engine, _, _ = self.carry(server, packets, deadline=5.0)
                self.assert_each_answers_its_own(engine, packets)
                self.assertEqual(len(server.sessions), 1)
                self.assertNotIn("compression error", server.sessions[0].flags)

    def test_a_connection_that_ends_before_http2_begins_leaves_no_unretrieved_error(self) -> None:
        # A reconnect cancelled inside create_connection as a run ends: the protocol
        # exists, and nobody is waiting on it when the connection drops.  asyncio
        # printed "Future exception was never retrieved", with a traceback.
        async def go() -> list[str]:
            reported: list[str] = []
            asyncio.get_running_loop().set_exception_handler(lambda _loop, context: reported.append(context["message"]))
            channel = Http2Channel(FakeEngine(), Endpoint("127.0.0.1", 9, "http", http_version="2"), 0)
            connection = channel._new_connection()
            connection.connection_lost(ConnectionResetError("reset while opening"))
            del connection
            gc.collect()
            await asyncio.sleep(0)
            return reported

        self.assertEqual(asyncio.run(go()), [])

    def test_a_server_that_only_speaks_http1_is_named(self) -> None:
        server = Http1OnlyServer()
        self.addCleanup(server.close)
        endpoint = Endpoint("127.0.0.1", server.port, "http", http_version="2")
        engine = FakeEngine()

        async def go() -> TransportError:
            channel = Http2Channel(engine, endpoint, 0)
            try:
                with self.assertRaises(TransportError) as caught:
                    await channel.open()
            finally:
                channel.close()
                await channel.wait_closed()
            return caught.exception

        self.assertIn("answered in HTTP/1.x, not HTTP/2 ('HTTP/1.1 400 Bad Request')", str(asyncio.run(go())))
        self.assertEqual(engine.stats.snapshot()["connections"]["failed"], 1)
        with self.assertRaises(TransportError) as caught:
            exchange(endpoint, dns_query())
        self.assertIn("not HTTP/2", str(caught.exception))


class TestQuad9LikeServer(ChannelCase):
    """Quad9's DoH answers HTTP/1.1 with 505 and speaks only HTTP/2.  Before this
    tool spoke HTTP/2 such a service could not be tested over DoH at all."""

    def test_one_query_reaches_it_over_http2(self) -> None:
        server = self.server()
        query = dns_query("example.org", 77)
        answer = exchange(Endpoint("127.0.0.1", server.port, "http", http_version="2"), query)
        self.assertEqual(pk.decode_message(answer).qid, 77)
        self.assertEqual(probe(Endpoint("127.0.0.1", server.port, "http", http_version="2")), (True, ""))

    def test_http1_is_refused_and_the_hint_names_the_fix(self) -> None:
        server = self.server()
        ok, why = probe(Endpoint("127.0.0.1", server.port, "http", http_version="1.1"), attempts=1)
        self.assertFalse(ok)
        self.assertIn("505", why)
        self.assertIn("--http-version", why)
        self.assertEqual(server.http1_requests, 1)
        # The preflight says the server answered, not that nothing did.
        args = cli.build_parser().parse_args(
            ["run", "--doh-url", f"http://127.0.0.1:{server.port}/dns-query", "--http-version", "1.1"]
        )
        problems = cli.preflight(cli.build_config(args), synthetic_catalogue(), args)
        [refused] = [p for p in problems if "505" in p]
        self.assertTrue(refused.startswith(f"http://127.0.0.1:{server.port}/dns-query answered a DNS probe with HTTP 505"))
        self.assertNotIn("listening", refused)

    def test_a_run_reaches_it_over_http2(self) -> None:
        server = self.server()
        catalogue = synthetic_catalogue()
        config = RunConfig(
            server="127.0.0.1",
            port=server.port,
            transport="http",
            http_version="2",
            personas=100,
            target_qps=200.0,
            duration_s=1.0,
            timeout_s=0.5,
            seed=3,
        )
        stats = StatsAggregator()
        result = asyncio.run(DnsLoadEngine(config, catalogue, stats=stats, model=block_heavy(catalogue)).run())
        self.assertGreater(result.received, 100)
        self.assertEqual(result.errors + result.timeouts, 0)
        connections = stats.snapshot()["connections"]
        self.assertEqual(connections["protocol"], "HTTP/2")
        self.assertLessEqual(connections["opened"], 4, "a few connections carry it all")
        self.assertEqual(server.http1_requests, 0)


# ---------------------------------------------------------------------------
# the mock appliance's h2c, and how the version is chosen
# ---------------------------------------------------------------------------


class TestMockHttp2(unittest.TestCase):
    def setUp(self) -> None:
        self.catalogue = synthetic_catalogue()
        self.mock = MockAppliance(
            scenario="good", blocklist=self.catalogue.blocked_domains(), latency_ms=2.0, jitter_ms=2.0, port=0, doh_port=0
        )
        self.mock.start()
        self.addCleanup(self.mock.stop)

    def endpoint(self, version: str, **extra) -> Endpoint:
        return Endpoint(self.mock.host, self.mock.doh_port, "http", http_version=version, **extra)

    def test_both_versions_on_one_port(self) -> None:
        query, qid = pk.encode_query("example.org", "A")
        for version in ("2", "1.1", "auto"):
            with self.subTest(version=version):
                self.assertEqual(pk.decode_message(exchange(self.endpoint(version), query)).qid, qid)

    def test_get_and_errors_over_http2(self) -> None:
        import base64

        with socket.create_connection((self.mock.host, self.mock.doh_port), timeout=3) as sock:
            encoded = base64.urlsafe_b64encode(dns_query("example.org", 5)).rstrip(b"=").decode()
            # A GET, and a POST to the wrong path, written by hand (the client only POSTs).
            get = http2.encode_headers([(":method", "GET"), (":scheme", "http"), (":authority", "mock"),
                                        (":path", f"/dns-query?dns={encoded}")])
            wrong = http2.encode_headers([(":method", "POST"), (":scheme", "http"), (":authority", "mock"),
                                          (":path", "/nope"), ("content-type", "application/dns-message")])
            sock.sendall(PREFACE + frame(SETTINGS, 0, 0) + frame(HEADERS, END_HEADERS | END_STREAM, 1, get)
                         + frame(HEADERS, END_HEADERS, 3, wrong) + frame(DATA, END_STREAM, 3, b"x"))
            responses = read_responses(sock, 2)
        self.assertEqual(responses[1][0][":status"], "200")
        self.assertEqual(pk.decode_message(responses[1][1]).qid, 5)
        self.assertEqual(responses[3][0][":status"], "404")
        self.assertEqual(responses[3][0]["content-type"], "text/plain")

    def test_a_run_over_http2_reaches_the_same_verdict(self) -> None:
        config = RunConfig(
            server=self.mock.host,
            port=self.mock.doh_port,
            transport="http",
            http_version="2",
            personas=200,
            target_qps=300.0,
            duration_s=1.5,
            timeout_s=0.5,
            seed=5,
        )
        stats = StatsAggregator()
        result = asyncio.run(DnsLoadEngine(config, self.catalogue, stats=stats, model=block_heavy(self.catalogue)).run())
        snapshot = stats.snapshot()
        self.assertGreater(result.sent, 200)
        self.assertEqual(result.timeouts + result.errors, 0)
        self.assertEqual(snapshot["verdict"]["status"], "filtering")
        self.assertEqual(snapshot["outcomes"]["false_negative"], 0)
        connections = snapshot["connections"]
        self.assertEqual(connections["protocol"], "HTTP/2")
        self.assertEqual(connections["open"], 0, "every connection is closed at the end")
        self.assertLessEqual(connections["opened"], 4)

    def test_dropped_queries_are_503s_not_timeouts(self) -> None:
        lossy = MockAppliance(scenario="lossy", drop_rate=0.3, latency_ms=0.0, jitter_ms=0.0, port=0, doh_port=0)
        lossy.start()
        self.addCleanup(lossy.stop)
        config = RunConfig(server=lossy.host, port=lossy.doh_port, transport="http", http_version="2", personas=200,
                           target_qps=300.0, duration_s=1.0, timeout_s=0.5, seed=5)
        stats = StatsAggregator()
        result = asyncio.run(DnsLoadEngine(config, self.catalogue, stats=stats, model=block_heavy(self.catalogue)).run())
        self.assertGreater(result.errors, 0)
        self.assertEqual(result.timeouts, 0)
        self.assertIn("503", stats.snapshot()["connections"]["last_error"])

    def test_a_client_that_stops_reading_does_not_stall_the_mock(self) -> None:
        # Answers are written from the mock's pool of reply threads.  One h2c client
        # that sent requests and stopped reading left a thread blocked in a write,
        # holding its connection's lock, and the other reply threads waiting for that
        # lock: the whole mock, UDP included, stopped answering for good.
        mock = MockAppliance(scenario="good", latency_ms=5.0, jitter_ms=0.0, workers=4, port=0, doh_port=0)
        setup = _DohHandler.setup

        def small_buffer(handler: _DohHandler) -> None:
            handler.request.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)  # a few hundred answers fill it
            setup(handler)

        with patch.object(_DohHandler, "setup", small_buffer):
            mock.start()
            self.addCleanup(mock.stop)
            client = socket.socket()
            self.addCleanup(client.close)
            client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            client.connect((mock.host, mock.doh_port))
            client.settimeout(0.5)
            query = dns_query("example.org")
            try:
                client.sendall(PREFACE + frame(SETTINGS, 0, 0))
                for first in range(1, 8000, 100):  # 4,000 requests, and not a byte read back
                    client.sendall(b"".join(frame(HEADERS, END_HEADERS, stream_id, POST)
                                            + frame(DATA, END_STREAM, stream_id, query)
                                            for stream_id in range(first, first + 100, 2)))
            except OSError:
                pass  # the mock stopped reading: its writes are stuck
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.addCleanup(udp.close)
            udp.settimeout(4.0)
            probe, qid = pk.encode_query("probe.example", "A")
            udp.sendto(probe, (mock.host, mock.port))
            try:
                answer, _ = udp.recvfrom(4096)
            except TimeoutError:
                self.fail("the mock stopped answering UDP")
            self.assertEqual(pk.decode_message(answer).qid, qid)

    def test_an_unfinished_request_does_not_hold_a_connection_open(self) -> None:
        # The idle timeout waited for every stream to close, so a request whose body
        # never came kept its connection, and a thread, for good.
        with patch.object(_DohHandler, "timeout", 0.5):
            with socket.create_connection((self.mock.host, self.mock.doh_port), timeout=5.0) as sock:
                sock.sendall(PREFACE + frame(SETTINGS, 0, 0) + frame(HEADERS, END_HEADERS, 1, POST))  # no body, ever
                started = time.monotonic()
                try:
                    while sock.recv(65535):
                        pass
                except TimeoutError:
                    self.fail("the mock kept the connection open")
                except ConnectionResetError:
                    pass
                self.assertLess(time.monotonic() - started, 3.0)

    def test_an_oversized_request_body_is_reset_as_it_arrives(self) -> None:
        # A DNS message is at most 65,535 bytes.  The mock read up to 1 MiB of a body,
        # giving the window back as it went, before it looked: 100 streams held 100 MB.
        with socket.create_connection((self.mock.host, self.mock.doh_port), timeout=3.0) as sock:
            body = b"".join(frame(DATA, 0, 1, b"\0" * 16384) for _ in range(3)) + frame(DATA, 0, 1, b"\0" * 16383)
            sock.sendall(PREFACE + frame(SETTINGS, 0, 0) + frame(HEADERS, END_HEADERS, 1, POST) + body)
            given = {0: 0, 1: 0}  # 65,535 bytes: the whole window, and as long as a DNS message can be
            while not (given[0] and given[1]):
                kind, _, stream_id, payload = read_frame(sock)
                if kind == WINDOW_UPDATE:
                    given[stream_id] += int.from_bytes(payload, "big")
            sock.sendall(frame(DATA, 0, 1, b"\0"))  # one byte more
            kind = None
            while kind != RST_STREAM:
                kind, _, stream_id, payload = read_frame(sock)
            self.assertEqual(stream_id, 1)

    def test_an_answer_the_client_gave_up_on_is_not_counted(self) -> None:
        slow = MockAppliance(scenario="good", latency_ms=300.0, jitter_ms=0.0, port=0, doh_port=0)
        slow.start()
        self.addCleanup(slow.stop)
        with socket.create_connection((slow.host, slow.doh_port), timeout=3.0) as sock:
            sock.sendall(PREFACE + frame(SETTINGS, 0, 0) + frame(HEADERS, END_HEADERS, 1, POST)
                         + frame(DATA, END_STREAM, 1, dns_query("example.org"))
                         + frame(RST_STREAM, 0, 1, struct.pack("!I", CANCEL)))  # gave up before the answer
            time.sleep(0.8)  # past the 300 ms the answer takes
        stats = slow.stats
        self.assertEqual((stats["received"], stats["answered"]), (1, 0))


class TestChoosingTheVersion(unittest.TestCase):
    def test_the_command_line_option(self) -> None:
        def parse(*argv: str):
            return cli.build_parser().parse_args(list(argv))

        self.assertEqual(cli.build_config(parse("run", "--server", "10.0.0.5")).http_version, "auto")
        doh = ("--doh-url", "https://doh.lab.example/dns-query", "--server", "10.0.0.5")
        forced = cli.build_config(parse("run", *doh, "--http-version", "2"))
        self.assertEqual((forced.transport, forced.http_version), ("https", "2"))
        self.assertEqual(Endpoint.from_config(forced).alpn_protocols(), ["h2"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parse("run", "--http-version", "3")
        for command in ("serve", "bench", "doctor", "checks"):
            with self.subTest(command=command):
                self.assertEqual(parse(command, "--http-version", "1.1").http_version, "1.1")
        # A named target says where to go; the HTTP version stays the run's.
        args = parse("run", "--target", "quad9 doh", "--http-version", "1.1")
        _, [target] = cli.resolve_targets(args)
        aimed = target.apply(cli.build_config(args))
        self.assertEqual((aimed.transport, aimed.tls_name, aimed.http_version), ("https", "dns.quad9.net", "1.1"))

    def test_the_summary_says_which_version_the_connections_spoke(self) -> None:
        pool = {"opened": 3, "lost": 0, "retried": 2, "protocol": "HTTP/2"}
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            cli.print_summary({"snapshot": {"connections": pool}})
        self.assertIn("3 opened over HTTP/2, 0 lost, 2 re-sent", printed.getvalue())

    def test_what_alpn_offers(self) -> None:
        self.assertEqual(Endpoint("dns.example", 443, "https").alpn_protocols(), ["h2", "http/1.1"])
        self.assertEqual(Endpoint("dns.example", 443, "https", http_version="1.1").alpn_protocols(), ["http/1.1"])
        self.assertEqual(Endpoint("dns.example", 443, "https", http_version="2").alpn_protocols(), ["h2"])
        with self.assertRaises(ValueError):
            Endpoint("dns.example", 443, "https", http_version="3")

    def test_what_the_handshake_chose_decides(self) -> None:
        auto = Endpoint("dns.example", 443, "https")
        self.assertEqual(chosen_http_version(auto, "h2", tls=True), "2")
        self.assertEqual(chosen_http_version(auto, "http/1.1", tls=True), "1.1")
        self.assertEqual(chosen_http_version(auto, None, tls=True), "1.1", "a server without ALPN speaks HTTP/1.1")
        forced = Endpoint("dns.example", 443, "https", http_version="2")
        with self.assertRaises(TransportError) as caught:
            chosen_http_version(forced, "http/1.1", tls=True)
        self.assertIn("did not agree to HTTP/2", str(caught.exception))
        plain = Endpoint("127.0.0.1", 8053, "http")
        self.assertEqual(chosen_http_version(plain, None, tls=False), "1.1", "plain HTTP stays on HTTP/1.1")
        self.assertEqual(chosen_http_version(Endpoint("127.0.0.1", 8053, "http", http_version="2"), None, tls=False), "2")

    def test_negotiation_without_a_handshake(self) -> None:
        async def ask(endpoint: Endpoint) -> str:
            return await negotiate_http_version(endpoint, timeout=2.0)

        self.assertEqual(asyncio.run(ask(Endpoint("192.0.2.1", 443, "https", http_version="2"))), "2")
        self.assertEqual(asyncio.run(ask(Endpoint("192.0.2.1", 443, "https", http_version="1.1"))), "1.1")
        self.assertEqual(asyncio.run(ask(Endpoint("127.0.0.1", 8053, "http"))), "1.1")

    def test_a_failed_handshake_is_explained(self) -> None:
        server = H2cServer()  # speaks no TLS
        self.addCleanup(server.close)
        with self.assertRaises(TransportError) as caught:
            asyncio.run(negotiate_http_version(Endpoint("127.0.0.1", server.port, "https", tls_name="dns.example"), timeout=2.0))
        self.assertIn("127.0.0.1", str(caught.exception))

    def test_the_pool_fits_the_version(self) -> None:
        class Engine:
            stats = StatsAggregator()

        async def build(version: str, transport: str = "http", **extra):
            config = RunConfig(transport=transport, port=8053, target_qps=500.0, **extra)
            return make_channel(Engine(), config, 0, http_version=version)

        h2 = asyncio.run(build("2"))
        self.assertIsInstance(h2, Http2Channel)
        self.assertEqual(h2.endpoint.http_version, "2")
        self.assertEqual((h2.size, h2.grow_to), (4, 32))
        self.assertIsInstance(asyncio.run(build("1.1")), HttpChannel)
        self.assertIsInstance(asyncio.run(build("", http_version="2")), Http2Channel, "a forced version needs no asking")
        self.assertIsInstance(asyncio.run(build("2", transport="tls")), StreamChannel)
        self.assertEqual(pool_size(RunConfig(transport="https"), channels=8, http2=True), (1, 4))
        self.assertEqual(pool_size(RunConfig(transport="https", connections=2), http2=True), (2, 2))


if __name__ == "__main__":
    unittest.main()

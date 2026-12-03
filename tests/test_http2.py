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

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from dnsloadforge import cli, http2  # noqa: E402
from dnsloadforge import packets as pk  # noqa: E402
from dnsloadforge.engine import DnsLoadEngine  # noqa: E402
from dnsloadforge.mockappliance import MockAppliance  # noqa: E402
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
REFUSED_STREAM, INTERNAL_ERROR = 0x7, 0x2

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

    def test_a_stream_given_up_on_keeps_the_table_in_step(self) -> None:
        client = ready_client()
        client.request(b"a")
        client.request(b"b")
        client.cancel(1)
        self.assertEqual([f[:3] for f in frames_in(client.data_to_send()) if f[0] == RST_STREAM], [(RST_STREAM, 0, 1)])
        indexed = b"\x88" + b"\x40\x06x-seen" + b"\x03yes"  # adds x-seen to the dynamic table
        events = client.receive(frame(HEADERS, END_HEADERS | END_STREAM, 1, indexed))
        self.assertEqual(events, [], "the cancelled stream's answer is dropped")
        [response] = client.receive(frame(HEADERS, END_HEADERS | END_STREAM, 3, b"\x88\xbe"))
        self.assertEqual(response.headers["x-seen"], "yes", "but its header block still updated the table")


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

    def goaway(self, last_stream_id: int, code: int = 0) -> None:
        """GOAWAY, then end our side of the connection (the client closes its own)."""

        def act() -> None:
            self._send(frame(GOAWAY, 0, 0, struct.pack("!II", last_stream_id, code)))
            self.conn.shutdown(socket.SHUT_WR)

        self.actions.put(act)

    # -- the machinery -------------------------------------------------------

    def _send(self, data: bytes) -> None:
        with self.write_lock:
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
        settings = {3: self.server.max_streams, **self.server.settings}
        self._send(frame(SETTINGS, 0, 0, b"".join(struct.pack("!HI", k, v) for k, v in settings.items())))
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

    def __init__(self, script=answer_at_once, *, max_streams: int = 100, **settings: int) -> None:
        self.script = script
        self.max_streams = max_streams
        self.settings = settings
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

    def test_a_query_the_engine_timed_out_has_its_stream_cancelled(self) -> None:
        def script(session: Session, stream_id: int, body: bytes) -> None:
            if pk.decode_message(body).qname.startswith("slow"):
                return  # never answered
            session.reply(stream_id, dns_answer(body))

        server = self.server(script)

        def forget_the_slow_one(channel: Http2Channel) -> None:
            async def later():
                await asyncio.sleep(0.2)
                channel.pending.pop(1, None)  # what the engine's sweeper does on a timeout

            asyncio.get_running_loop().create_task(later())

        engine, _, _ = self.carry(server, [dns_query("slow.example", 1), dns_query("fast.example", 2)],
                                  after_open=forget_the_slow_one, linger=3 * Http2Channel.TICK_S)
        self.assertEqual(sorted(engine.answers), [2])
        self.assertIn((1, 0x8), server.sessions[0].resets, "RST_STREAM CANCEL for the abandoned query")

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

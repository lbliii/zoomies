---
title: "Parse a QUIC header in Python with Zoomies"
description: "Read the version and destination connection ID from a sample packet, then encode and decode an HTTP/3 header list."
weight: 20
nav_title: "Quickstart"
---

You can read the version and destination connection ID without opening a socket. This sample uses a dummy payload, so stop at the header. For a full request, [run two peers in memory](../../tutorials/client-server/).

## Parse a QUIC header

```python
from zoomies.encoding import Buffer
from zoomies.packet import pull_quic_header

# A sample Initial header with two eight-byte connection IDs and a dummy payload.
raw_bytes = bytes.fromhex("c0 00000001 08") + b"destcid8"
raw_bytes += bytes.fromhex("08") + b"srccid08" + bytes.fromhex("00 04") + bytes(4)
buf = Buffer(data=raw_bytes)
header = pull_quic_header(buf, host_cid_length=None)
print(f"Version: {header.version:#x}, CID: {header.destination_cid}")
```

The version is `0x1` and the destination ID is `b'destcid8'`. This example only parses the header.

## QPACK encode/decode

```python
from zoomies.h3 import Header, decode_headers, encode_headers

headers = [
    Header(name=":method", value="GET"),
    Header(name=":path", value="/api/users"),
    Header(name=":scheme", value="https"),
]
encoded = encode_headers(headers)
assert decode_headers(encoded) == headers
```

## Sans-I/O connection

Your event loop supplies the socket, the datagram and its sender. Create one connection per peer with your certificate and private key, then call this function for each datagram on that connection. See [HTTP/3 client and server](/docs/tutorials/client-server/) for a complete exchange.

```python
from time import monotonic
from zoomies import QuicConnection
from zoomies.events import HandshakeComplete


def receive(conn: QuicConnection, sock, datagram, addr):
    events = conn.datagram_received(datagram, addr, now=monotonic())
    for event in events:
        if isinstance(event, HandshakeComplete):
            print("Handshake done!")

    for dg in conn.send_datagrams(now=monotonic()):
        sock.sendto(dg, addr)
    return conn.get_timer()
```

## Next steps

- [Concepts: Sans-I/O pattern](/docs/concepts/sans-io/) — understand the design
- [Concepts: Connection lifecycle](/docs/concepts/connection-lifecycle/) — handshake through close
- [Reference: Events](/docs/reference/events/) — all event types

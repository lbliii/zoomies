---
title: "Run a Python HTTP/3 client and server in memory with Zoomies"
nav_title: "HTTP/3 Client & Server"
description: "Run a Python HTTP/3 client with asyncio and Zoomies. Trace QUIC datagrams to distinguish a handshake timeout from a missing HTTP response."
weight: 20
---

## What you'll build

Run a client and server in the same Python process. If you have a
Zoomies checkout, start at the repository root. This example uses the test
certificates in `tests/fixtures/` and exchanges datagrams in memory.

```bash
uv run python -m examples.client_server
```

Look for these three lines in order.

```text
Server received: GET /hello
Client received: HTTP/3 200
Client received body: Hello from Zoomies!
```

If you see the GET but no status, [trace the response](#trace-a-missing-packet).
If the handshake never completes, [check the in-memory peer](#diagnose-an-http3-handshake-timeout-with-asyncio).

[Read the example source](https://github.com/lbliii/zoomies/blob/main/examples/client_server.py)
or build the same exchange below with a local test certificate. Both peers
use `H3Connection` for HTTP/3 framing on top of `QuicConnection`. Zoomies is in alpha. If you want a server to
manage sockets, see [HTTP/3 in Pounce](https://lbliii.github.io/pounce/docs/protocols/http3/).

## Prerequisites

- Python 3.14+
- Zoomies installed (`pip install bengal-zoomies`)
- A TLS certificate and key (self-signed is fine for testing)

## Generate test certificates

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout key.pem -out cert.pem -days 365 -nodes \
  -subj "/CN=localhost"
```

## The code

```python
from time import monotonic
from zoomies import QuicConfiguration, QuicConnection
from zoomies.events import H3DataReceived, H3HeadersReceived
from zoomies.h3 import H3Connection

ADDR = ("127.0.0.1", 4433)

# Load certs
with open("cert.pem", "rb") as f:
    cert = f.read()
with open("key.pem", "rb") as f:
    key = f.read()


def transfer(sender: QuicConnection, receiver: QuicConnection) -> list:
    """Move datagrams from sender to receiver, return events."""
    events = []
    for dg in sender.send_datagrams(now=monotonic()):
        events.extend(receiver.datagram_received(dg, ADDR, now=monotonic()))
    return events


def h3_events(quic_events: list, h3: H3Connection) -> list:
    """Feed QUIC events into H3, return H3 events."""
    out = []
    for evt in quic_events:
        out.extend(h3.handle_event(evt))
    return out


# --- Create connections ---

server_quic = QuicConnection(QuicConfiguration(certificate=cert, private_key=key))
client_quic = QuicConnection(
    QuicConfiguration(is_client=True, ca_certs=cert, server_name="localhost")
)

h3_client = H3Connection(sender=client_quic)
h3_server = H3Connection(sender=server_quic)

# --- QUIC handshake ---

client_quic.connect()
transfer(client_quic, server_quic)
transfer(server_quic, client_quic)
transfer(client_quic, server_quic)
transfer(server_quic, client_quic)
print("Handshake complete")

# --- Client sends GET /hello ---

h3_client.send_headers(
    stream_id=0,
    headers=[
        (b":method", b"GET"),
        (b":path", b"/hello"),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
    ],
    end_stream=True,
)

# --- Server receives and responds ---

server_events = h3_events(transfer(client_quic, server_quic), h3_server)
for evt in server_events:
    if isinstance(evt, H3HeadersReceived):
        headers = dict(evt.headers)
        print(f"Server received: {headers[b':method'].decode()} {headers[b':path'].decode()}")

h3_server.send_headers(
    stream_id=0,
    headers=[(b":status", b"200"), (b"content-type", b"text/plain")],
    end_stream=False,
)
h3_server.send_data(stream_id=0, data=b"Hello from Zoomies!", end_stream=True)

# --- Client receives response ---

client_events = h3_events(transfer(server_quic, client_quic), h3_client)
for evt in client_events:
    if isinstance(evt, H3HeadersReceived):
        status = dict(evt.headers)[b":status"].decode()
        print(f"Client received: HTTP/3 {status}")
    elif isinstance(evt, H3DataReceived):
        print(f"Body: {evt.data.decode()}")

# --- Close ---

client_quic.close(error_code=0, reason="done")
transfer(client_quic, server_quic)
print("Done.")
```

## What you should see

```text
Handshake complete
Server received: GET /hello
Client received: HTTP/3 200
Body: Hello from Zoomies!
Done.
```

## What's happening

1. **Two QuicConnections** — One client, one server. They exchange datagrams in memory via the `transfer()` helper (in production you'd use real UDP sockets).
2. **connect()** — The client initiates the TLS 1.3 handshake. Four `transfer()` calls complete the round-trips.
3. **H3Connection** — Sits on top of QUIC, handling HTTP/3 framing, QPACK header encoding, and stream management.
4. **send_headers / send_data** — HTTP/3 request and response, each carried on QUIC stream 0.

## Trace a missing packet

### Why the HTTP/3 client gets no response

Suppose you see `Server received: GET /hello` but the client never
prints `200`. The request made it across. Follow the response in the
opposite direction. Which part of the trip did the server finish?

```text
server                                            client
send_headers + send_data
        │
send_datagrams  ──── bytes held by your code ───→ datagram_received
                                                        │
                                                 H3Connection.handle_event
                                                        │
                                                 status 200 + body
```

In a copy of the script, replace just the line starting with
`client_events =`. Leave the loop that prints the status and body in place.

```python
pending = list(server_quic.send_datagrams(now=monotonic()))
print("Server has a reply:", bool(pending))

client_events = []
for packet in pending:
    events = client_quic.datagram_received(packet, ADDR, now=monotonic())
    client_events.extend(h3_events(events, h3_client))
```

Run it once. You’ll see `Server has a reply: True`, then the original
status and body. Now change just the loop header to read the queue again.

```python
for packet in server_quic.send_datagrams(now=monotonic()):
```

The first read still reports `True`, but the client prints neither the
status nor the body. The first call took the reply out of the queue.
The second found nothing left to deliver. This can happen when a debug
logger reads the queue before the transport does.

Restore `for packet in pending:`. Read the queue once, then log and
deliver the same packets.

If your server reports `False`, start at the response calls and confirm
you’re draining the same connection. If the bytes arrive but no HTTP
status appears, check that you feed the QUIC events to the client’s
`H3Connection`. The [aioquic HTTP/3 API](https://aioquic.readthedocs.io/en/latest/h3.html)
makes the same distinction. With its low-level API the caller drains
`datagrams_to_send()` after queuing the response.

This experiment holds a reply in memory. Actual packet loss also
involves [timer callbacks](../../concepts/sans-io/#timer-callbacks).
An expired timer alone does not deliver bytes to the peer.

[Replay the in-memory request](https://lbliii.github.io/lbliii/http3-request-visualizer/). Stop at the GET and advance one transfer. Notice when the status first becomes visible to the client. The downloadable Python example logs the datagrams on both sides.

### Test a slow reply without sleeping

A live client can tell you that a timeout expired. It takes more work
to stop the exchange at the exact moment after the server has replied
and before the client has seen a byte of that reply.

With Zoomies, your test owns that handoff. Use the `pending` list above
as a pause button. No socket, packet filter or timed sleep is needed.

| Test step | What the test holds | What the client has observed |
|---|---|---|
| Read the server queue once | Reply datagrams | No response status yet |
| Deliver those same bytes | Nothing left to deliver from that batch | HTTP/3 200 |

[Hold and release the reply](https://lbliii.github.io/lbliii/http3-request-visualizer/#compare).
The download generates a temporary test identity with OpenSSL, runs the
exchange in memory and checks for a 200 after delivery. Try stopping
the script at the “Reply held” line. You already know the server handled
the request because it printed `GET /hello`.

This isolates delivery order. Keep a live client test for the parts
outside the protocol, such as a blocked UDP port or a slow event loop.

## Diagnose an HTTP/3 handshake timeout with asyncio

What if you never reach the GET? Start a fresh copy of the example
above. Keep everything through the two `H3Connection` constructors.
Replace the rest, beginning with `client_quic.connect()`, with this
asyncio client and a tiny in-memory peer.

```text
client.connect() → drain packets → server
client           ← asyncio.Queue ← server reply
HandshakeComplete → GET /hello   → HTTP/3 200
```

```python
import asyncio
from zoomies.events import HandshakeComplete


async def request(drop_reply=False):
    replies = asyncio.Queue()

    async def exchange():
        incoming = transfer(client_quic, server_quic)
        for event in h3_events(incoming, h3_server):
            if isinstance(event, H3HeadersReceived):
                h3_server.send_headers(
                    stream_id=event.stream_id,
                    headers=[(b":status", b"200")],
                    end_stream=True,
                )
        for packet in server_quic.send_datagrams(now=monotonic()):
            if not drop_reply:
                replies.put_nowait(packet)
        packet = await replies.get()
        return client_quic.datagram_received(packet, ADDR, now=monotonic())

    client_quic.connect()
    phase = "handshake"
    try:
        async with asyncio.timeout(2):
            while True:
                for event in await exchange():
                    if isinstance(event, HandshakeComplete):
                        print("Handshake complete")
                        phase = "response"
                        h3_client.send_headers(
                            stream_id=0,
                            end_stream=True,
                            headers=[
                                (b":method", b"GET"),
                                (b":path", b"/hello"),
                                (b":scheme", b"https"),
                                (b":authority", b"localhost"),
                            ],
                        )
                    for result in h3_client.handle_event(event):
                        if isinstance(result, H3HeadersReceived):
                            print("HTTP/3", dict(result.headers)[b":status"].decode())
                            return
    except TimeoutError:
        print("Timed out waiting for", phase)


asyncio.run(request())
```

Save the combined file as `hello.py` beside the local certificate
and key. Run `python hello.py`. Expect `Handshake complete` followed
by `HTTP/3 200`. Change the last line to `asyncio.run(request(True))`
and start a new process. The peer now discards its replies. You get
`Timed out waiting for handshake` before a request can leave.

On a network, log the last successful handoff. No outbound datagram
after `connect()` points to your send loop. Outbound traffic with
silence on the return path calls for a check of the listener, UDP port
and route. If the handshake completed, inspect HTTP/3 events instead.
Keep certificate verification enabled and surface explicit TLS errors.

The queue isolates delivery. The two-second deadline bounds the demo.
A real UDP transport also needs [QUIC timer callbacks](../../concepts/sans-io/#timer-callbacks)
and must drain new packets after timer expiry.

## Next steps

- [0-RTT early data](../../concepts/connection-lifecycle/#0-rtt-early-data) — send data before the handshake completes
- [QPACK dynamic table](../../concepts/http3/#dynamic-table) — how repeated headers get compressed
- [Events reference](../../reference/events/) — all event types your application can handle

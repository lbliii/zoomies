---
title: "How a sans-I/O QUIC loop sends and receives packets"
description: "Connect Zoomies to your transport by passing in datagrams, draining outbound packets and scheduling timers."
weight: 10
nav_title: "Sans-I/O Pattern"
---

## What is sans-I/O?

Sans-I/O means the protocol library never touches sockets, files, or any I/O primitives. It consumes bytes and produces bytes. The caller owns I/O.

```
datagram in → QuicConnection.datagram_received() → [QuicEvent, ...]
                                                  → QuicConnection.send_datagrams() → [bytes, ...]
```

## Why?

- **Testable** — Feed bytes in, assert on events out. No mocks needed.
- **Portable** — Works with asyncio, threading, bare sockets, or any event loop.
- **Composable** — Pounce (ASGI server) wraps Zoomies with its own I/O layer. You can too.

## The contract

Every Zoomies API follows the same pattern:

1. **Input**: Call a method with raw bytes or protocol data
2. **Process**: Internal state machine advances
3. **Output**: Get events (what happened) and datagrams (what to send)

```python
from time import monotonic

# You own the socket
events = conn.datagram_received(datagram, addr, now=monotonic())

# React to events
for event in events:
    match event:
        case HandshakeComplete():
            ...
        case StreamDataReceived(stream_id=sid, data=data):
            ...

# Send what the connection produced
for dg in conn.send_datagrams(now=monotonic()):
    sock.sendto(dg, addr)
```

If the server handles a GET but the client never sees the status,
[hold the response between the two connections](/docs/tutorials/client-server/#why-the-http3-client-gets-no-response)
and trace the events before and after delivery.

## Port an aioquic send loop

If your adapter uses [aioquic’s `datagrams_to_send`](https://aioquic.readthedocs.io/en/latest/quic.html),
it gets a payload and a destination together. In Zoomies, `send_datagrams`
gives you payloads. Your adapter supplies the peer address. Try the change
without a socket first.

In the [in-memory client and server](/docs/tutorials/client-server/),
replace just `transfer` with this function. Keep the example’s `ADDR`
and `monotonic` import.

```python
def transfer(sender, receiver):
    events = []
    for payload in sender.send_datagrams(now=monotonic()):
        assert isinstance(payload, bytes)
        events.extend(receiver.datagram_received(payload, ADDR, now=monotonic()))
    return events
```

Run the script. Look for `Hello from Zoomies!` in the response. A single
address works here because the example has one simulated peer per side.
On a real socket, route each outgoing payload to the correct peer and pass
the source address of each incoming datagram to the receiver.

If the server saw the GET but the client is still waiting, [trace the
return datagrams](https://lbliii.github.io/zoomies/docs/tutorials/client-server/#why-the-http3-client-gets-no-response). If the body arrived but the page is
wrong, [continue at the application layer](https://lbliii.github.io/lbliii/python-web-troubleshooting/).

## Timer callbacks

Loss recovery requires timers (PTO, idle timeout). Zoomies exposes a `get_timer()` method. You call it, schedule a wakeup, and call `handle_timer()` when it fires.

```python
timeout = conn.get_timer()
if timeout is not None:
    # schedule a wakeup at `timeout` (absolute time)
    ...

# When the timer fires:
events = conn.handle_timer(monotonic())
for dg in conn.send_datagrams(now=monotonic()):
    sock.sendto(dg, addr)
```

## See also

- [sans-I/O manifesto](https://sans-io.readthedocs.io/) — the original proposal
- [Architecture](/docs/about/architecture/) — how Zoomies layers compose

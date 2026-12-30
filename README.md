# [![Zoomies — QUIC and HTTP/3 for Python](https://raw.githubusercontent.com/lbliii/zoomies/main/site/brand/assets/readme.webp)](https://lbliii.github.io/zoomies/)

[![PyPI version](https://img.shields.io/pypi/v/bengal-zoomies.svg)](https://pypi.org/project/bengal-zoomies/)
[![Build Status](https://github.com/lbliii/zoomies/actions/workflows/tests.yml/badge.svg)](https://github.com/lbliii/zoomies/actions/workflows/tests.yml)
[![Python 3.14+](https://img.shields.io/badge/python-3.14+-blue.svg)](https://pypi.org/project/bengal-zoomies/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Status: Alpha](https://img.shields.io/badge/status-alpha-orange.svg)](https://pypi.org/project/bengal-zoomies/)

**Run an HTTP/3 exchange entirely in memory, then put the same protocol code behind a UDP socket.**

Zoomies implements QUIC and HTTP/3 in Python. Give it a datagram and a
timestamp and it returns events such as a completed handshake or new stream
data. Your code decides when to send packets, which event loop to use and
how to schedule the next timeout. This separation is called **sans-I/O**.

[How sans-I/O works](https://lbliii.github.io/zoomies/docs/concepts/sans-io/) · [Connection lifecycle](https://lbliii.github.io/zoomies/docs/concepts/connection-lifecycle/) · [Examples](examples/README.md)

[Trace a QUIC exchange without a socket](https://lbliii.github.io/zoomies/docs/tutorials/client-server/)

## Is Zoomies the right layer?

- **Serving a Python web app?** [Pounce](https://github.com/lbliii/pounce) uses
  Zoomies in its [optional HTTP/3 worker](https://github.com/lbliii/pounce/blob/main/src/pounce/h3_worker.py).
  Start there if you want the server to own the sockets.
- **Building a transport or testing packet loss?** Use Zoomies directly.
  Deliver packets in a different order, drop one or advance a test clock.
  You can exercise recovery without waiting for a network timeout.
- **Already using aioquic?** Compare one exchange before porting. Zoomies
  returns events from `datagram_received()` and gives you outbound bytes
  separately. Start by adapting the event loop and stream handlers.

Zoomies is in alpha for Python 3.14+. The protocol code is pure Python.
Its only runtime dependency is `cryptography`.

## Try HTTP/3 header compression

```sh
python -m pip install bengal-zoomies
```

```python
from zoomies.h3 import Header, decode_headers, encode_headers

headers = [Header(name=":method", value="GET"), Header(name=":path", value="/hello")]
encoded = encode_headers(headers)
assert decode_headers(encoded) == headers
print(encoded.hex())
```

That round trip exercises QPACK. To see a full request and response, run the
[client and server example](examples/client_server.py) from a source checkout.

```sh
uv run python -m examples.client_server
```

The two connections exchange bytes in memory using the repository’s test
certificates. The client requests `/hello` and receives HTTP status `200` and
the body `Hello from Zoomies!`.

## Connect your event loop

| When | What your code does |
| --- | --- |
| A client starts | Create a `QuicConnection` with a client configuration and call `connect()`. |
| A UDP packet arrives | Pass bytes, peer address and monotonic time to `conn.datagram_received(data, addr, now=now)`. Handle the returned events. |
| A stream receives data | For HTTP/3, pass QUIC events to `H3Connection.handle_event()` to get headers and body events. |
| The connection has work to send | Drain `conn.send_datagrams(now=now)` and send each datagram to the peer. |
| A deadline expires | Call `conn.handle_timer(now)`, handle the events and drain outbound datagrams again. |

Use `time.monotonic()` for live connections. Recheck `conn.get_timer()`
after each change and schedule a wakeup if it returns a deadline. A loop
that only wakes for incoming packets can miss retransmissions and idle
timeouts.

[Port the send loop from aioquic](https://lbliii.github.io/zoomies/docs/concepts/sans-io/#port-an-aioquic-send-loop).
If [the HTTP/3 client gets no response](https://lbliii.github.io/zoomies/docs/tutorials/client-server/#why-the-http3-client-gets-no-response), follow the datagrams back from the server.
[Trace a problem above the transport layer](https://lbliii.github.io/lbliii/python-web-troubleshooting/).

[Step through an HTTP/3 request](https://lbliii.github.io/lbliii/http3-request-visualizer/) · [Download the Python example](https://lbliii.github.io/lbliii/assets/labs/zoomies.zip)

## Explore the examples

- [Drive a server with select](examples/realistic_server.py)
- [Follow a stream through loss recovery](examples/stream_echo.py)
- [Handle HTTP/3 events](examples/h3_server_loop.py)
- [Explore session resumption](examples/zero_rtt_resumption.py)

## Development

Use a free-threaded Python 3.14 build for the test suite.

```sh
uv sync --python 3.14t --group dev
PYTHON_GIL=0 uv run pytest
```

[Architecture](docs/architecture-guide.md) · [API reference](https://lbliii.github.io/zoomies/docs/reference/) · [MIT license](LICENSE)

## Preview the documentation theme

Run `./studio.sh` with uv to build a temporary Pages site and open Plume
Studio. Pass a staged Pages directory to reuse an export. Click an element
to trace its styles, then use **Compare live** to try edits across the home
page and reader at phone or desktop widths. The shared Vanilla theme
is preview-only. Make permanent changes upstream.
Stop with Ctrl-C.

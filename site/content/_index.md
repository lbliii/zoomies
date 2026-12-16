---
title: Zoomies | QUIC and HTTP/3 for Python
description: Zoomies handles QUIC and HTTP/3 in Python. Your event loop delivers datagrams, drives timers and sends the resulting packets.
layout: home
---

**Alpha · Python 3.14+**

```bash
pip install bengal-zoomies
```

```python
from zoomies.h3 import Header, decode_headers, encode_headers

headers = [Header(name=":method", value="GET")]
print(decode_headers(encode_headers(headers)))
```

The decoded headers contain the original method. A real connection also
requires your event loop to deliver datagrams and schedule the next timer.
[Follow a connection](/docs/concepts/connection-lifecycle/).

## Continue

- [Install Zoomies](/docs/get-started/)
- [Understand sans-I/O](/docs/concepts/sans-io/)
- [Browse the documentation](/docs/)
- [API reference](/docs/reference/)
- [Release notes](/releases/)
- [Documentation exports](/develop/)
- [How Zoomies works](https://github.com/lbliii/zoomies/blob/main/docs/architecture-guide.md)

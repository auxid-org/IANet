# IANet

IANet is a C++20 networking library in five parts. The [README](https://github.com/auxid-org/ianet#readme) says how to
use it, what it needs and how to build it. This is the reference of its functions.

| Module | Contents |
| --- | --- |
| `ianet.net` | TCP, UDP, addresses, and waiting for many sockets |
| `ianet.http` | HTTP/1.x for servers and clients, without any socket |
| `ianet.crypto` | Hashes, encryption, signatures and random numbers |
| `ianet.tls` | TLS 1.2 and 1.3 for servers and clients, without any socket |
| `ianet.web` | A web server and a web client, for HTTP and HTTPS |

`ianet/ianet.h` is the same for C, and `ianet/ianet.hpp` wraps that for C++17 with any compiler.

## Build this reference

You need Doxygen 1.9.8 or newer and Python.

```bash
pip install -r docs/requirements.txt
cmake --build out/build/ianet-x64-linux --target ianet-docs
```

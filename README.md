<div align="center">
  <img src="logo.png" alt="IANet Logo" width="190" style="padding-bottom: 8px;"/>
  <br/>

  <img src="https://img.shields.io/badge/license-Apache_2.0-darkblue.svg" alt="License"/>
  <img src="https://img.shields.io/badge/standard-C%2B%2B20-darkred.svg" alt="C++ Standard"/>
  <img src="https://img.shields.io/badge/compiler-Clang-darkgreen.svg" alt="Compiler"/>
  <img src="https://img.shields.io/badge/platforms-Linux | Windows | macOS-darkslateblue.svg" alt="Platforms"/>

  <p style="padding-top: 0.2rem;">
    <b>IANet: Cross-Platform Networking Library for C++</b>
  </p>
</div>

IANet is a C++20 networking library in five parts: TCP and UDP, HTTP/1.x, TLS, cryptography, and a web server and client that put them together. Take only the parts you need. Calls that can fail return an [Auxid](https://github.com/auxid-org/libauxid) `Result<T>`, and nothing throws. Programs in C, or in C++ with another compiler, can use its [C API](#c-and-other-compilers).

It passes as Strict with the [Auxid validator](https://github.com/auxid-org/auxid-cli), which looks for wrong memory use and data races before the program runs. The calls to the operating system and to AWS-LC are in a few small files that are marked as trusted and say why they are right.

## Use of AI in IANet

IANet is built on [Auxid](https://github.com/auxid-org/libauxid), IASoft's effort to build a platform that lets AI agents write safer and more stable code. **Human engineers make the design and architectural decisions and direct the agents that write the actual code.** As our [AI-Human Map](AI-Human-Map.md) shows, **most of IANet was written this way: by agents, led by IASoft engineers.**

We're watching with curiosity how AI is shaping our industry. It's already a core part of software engineering, and we seem to be heading towards a future where agents write most production code.

## Status

IANet has no stable API yet, so pin a commit. These are its limits today:

- HTTP/1.0 and HTTP/1.1 only. There is no HTTP/2 and no WebSocket, but a connection can switch to another protocol.
- The web server and the web client hold a whole body in memory. `ianet.http` can take and send one in pieces.
- The web client does not follow redirects, and opens a new connection for each request.
- TLS has no session resumption and no early data.

macOS is tested by hand and not in CI.

## Quick start

You need CMake 3.28 or newer, Ninja, and Clang 21 or newer (22 on Windows). Other compilers can use the [C API](#c-and-other-compilers). On Windows, `ianet-crypto`, `ianet-tls` and `ianet-web` also need [NASM](https://www.nasm.us).

```cmake
cmake_minimum_required(VERSION 3.28)
project(my_app CXX)

include(FetchContent)

FetchContent_Declare(
  IANet
  GIT_REPOSITORY https://github.com/auxid-org/ianet.git
  GIT_TAG        main  # pin a commit
)
FetchContent_MakeAvailable(IANet)

auxid_setup_project()

add_executable(my_app main.cpp)
set_target_properties(my_app PROPERTIES CXX_SCAN_FOR_MODULES ON)
target_link_libraries(my_app PRIVATE ianet-web)
```

`main.cpp`, which starts a web server and asks it for a page:

```cpp
#include <auxid/macros.hpp>

import auxid;
import ianet.web;

using namespace au;

// Every thread of the server gets a handler of its own.
auto create_handler() -> ianet::WebHandler
{
  return [](ianet::WebRequest request) -> ianet::WebResponse {
    if (request.head.target == "/hello")
      return ianet::WebResponse::from_text(200, "Hello!");
    return ianet::WebResponse::from_text(404, "Nothing here");
  };
}

auto say_hello() -> Result<String>
{
  const auto server = AU_TRY(ianet::WebServer::listen({}, create_handler)); // At a free port of 127.0.0.1.
  const auto client = AU_TRY(ianet::WebClient::create());
  const String url = String::format("http://{}/hello", server.get_local_endpoint().to_string());
  return AU_TRY(client.get(url)).to_text();
}

auto main() -> int
{
  auxid::MainThreadGuard guard;

  const auto text = say_hello();
  if (text.is_err())
  {
    auxid::get_thread_logger().error("{}", text.unwrap_err().describe());
    return 1;
  }
  auxid::get_thread_logger().info("{}", text.unwrap());
  return 0;
}
```

The server only takes connections from this computer until you set `at` in its options. With `tls` in its options it speaks HTTPS.

An error has a number for the program and a text for people: `error.status()` is an `au::Status`, such as `Timeout`, `Closed`, `NotFound` for a name without an address, or `ValidationFailed` for a certificate that is not right.

IANet and everything linked into it use Auxid's compile flags: no exceptions and no RTTI. They must also share one C++ standard. The default is C++20, so set `CMAKE_CXX_STANDARD` before `FetchContent_MakeAvailable` if you want a newer one. `auxid_setup_project()` turns CMake's module scanning off, which is why the target turns it back on.

## What's in it

| Target and module | Contents | Needs |
| --- | --- | --- |
| `ianet-net`, [`ianet.net`](net/src/modules/ianet.net.cppm) | `Connection` and `Listener` for TCP, `UdpSocket`, IPv4 and IPv6 addresses, `resolve` for names, and `Poller` to wait for many sockets in one thread | |
| `ianet-http`, [`ianet.http`](http/src/modules/ianet.http.cppm) | `HttpServerConnection` and `HttpClientConnection`: HTTP/1.x without any socket, with chunked bodies | |
| `ianet-crypto`, [`ianet.crypto`](crypto/src/modules/ianet.crypto.cppm) | Hashes, HMAC, HKDF, AES-GCM and ChaCha20-Poly1305, signatures, and random numbers | AWS-LC |
| `ianet-tls`, [`ianet.tls`](tls/src/modules/ianet.tls.cppm) | `TlsSession` for servers and clients: TLS 1.2 and 1.3 without any socket | AWS-LC |
| `ianet-web`, [`ianet.web`](web/src/modules/ianet.web.cppm) | `WebServer` and `WebClient`, for HTTP and HTTPS | all of the above except `ianet-crypto` |

`ianet.http` and `ianet.tls` never touch the network. You give them the bytes that came and send the ones they made, over a socket, a pipe or anything else. `wants()` says what they wait for. [`web/src`](web/src) shows how they go together.

If you need only some parts, set `IANET_PARTS` before `FetchContent_MakeAvailable`, such as `set(IANET_PARTS net http)`. Without `crypto` and `tls`, AWS-LC is not downloaded.

Calls that wait take a timeout in milliseconds, and 0 waits for ever. Each has a form beginning with `try_` that never waits.

### TLS

The TLS code runs on [AWS-LC](https://github.com/aws/aws-lc), whose types never appear in the public API. A session takes TLS 1.2 and 1.3, or only 1.3 if you set `oldest_version`. The key exchange prefers the post-quantum hybrid X25519MLKEM768.

A client checks the certificate and the name of the server, against the roots that the computer trusts or your own. Names are matched against the subject alternative names only. Servers can ask clients for a certificate too.

The API reference is at [docs.iasoft.dev/ianet](https://docs.iasoft.dev/ianet).

## C and other compilers

[ianet.h](include/ianet/ianet.h) is the same API for C99, with all five parts in one shared library that works with every C and C++ compiler. [ianet.hpp](include/ianet/ianet.hpp) wraps it for C++17, header-only, with the names and classes from above.

```bash
cmake --install out/build/ianet-x64-linux --config Release --component ianet --prefix <somewhere>
```

```cmake
find_package(ianet 0.2 REQUIRED)
target_link_libraries(my_app PRIVATE ianet::ianet)
```

```cpp
#include <ianet/ianet.hpp>

#include <cstdio>

int main()
{
  auto client = ianet::WebClient::create();
  if (!client)
    return 1;
  auto page = std::move(client).unwrap().get("https://example.com/");
  if (!page)
    std::puts(page.unwrap_err().describe().c_str()); // Such as "timeout: the server did not answer in time"
  else
    std::puts(std::move(page).unwrap().to_text().c_str());
}
```

AWS-LC is inside the library. Building IANet still takes Clang.

## Building and testing

```bash
git clone --recursive https://github.com/auxid-org/ianet.git
cd ianet
cmake --preset ianet-x64-linux
cmake --build --preset ianet-x64-linux --config Release
ctest --preset ianet-x64-linux --output-on-failure
```

[CI](.github/workflows/ci.yaml) runs on every push and pull request to `main`. It builds and tests with Clang on Linux x64 and Windows x64, both at C++20 and C++23, runs the tests under ASan, UBSan and TSan on Linux, uses the C API with GCC and with Microsoft's compiler, and checks the code with `auxid validate`. [CMakePresets.json](CMakePresets.json) has presets for more targets that CI doesn't cover.

After changing code, commit it and run `python3 tools/authorship_map.py` to update the [AI-Human Map](AI-Human-Map.md). CI checks that it is up to date.

## Dependencies

- [Auxid](https://github.com/auxid-org/libauxid), as a git submodule
- [AWS-LC](https://github.com/aws/aws-lc), downloaded at configure time. It has [its own license](https://github.com/aws/aws-lc/blob/main/LICENSE)

The tests of `ianet-http` also use a vendored [picohttpparser](https://github.com/h2o/picohttpparser), to compare results with another parser. It keeps its own license, recorded in its source files. The certificates and keys in `tls/tests/fixtures` exist only for the tests.

## License

Copyright © 2026 IASoft (PVT) LTD. Licensed under the [Apache License, Version 2.0](LICENSE).

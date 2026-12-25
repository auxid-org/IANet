<div align="center">
  <img src="logo.png" alt="IANet Logo" width="190" style="padding-bottom: 8px;"/>
  <br/>

  <img src="https://img.shields.io/badge/license-Apache_2.0-darkblue.svg" alt="License"/>
  <img src="https://img.shields.io/badge/standard-C%2B%2B20-darkred.svg" alt="C++ Standard"/>
  <img src="https://img.shields.io/badge/compiler-Clang-darkgreen.svg" alt="Compiler"/>
  <img src="https://img.shields.io/badge/platforms-Linux | Windows-darkslateblue.svg" alt="Platforms"/>

  <p style="padding-top: 0.2rem;">
    <b>IANet: Cross-Platform Networking Library for C++</b>
  </p>
</div>

IANet is a C++20 networking library with TCP and UDP sockets, HTTP/1.x and TLS 1.3. It has no headers to include; you `import ianet;` and the modules you need. Calls that can fail return an [Auxid](https://github.com/auxid-org/libauxid) `Result<T>`, and nothing throws.

All of its code passes the Strict rules of the [Auxid validator](https://github.com/auxid-org/auxid-cli), which looks for wrong memory use and data races before the program runs. The calls to the operating system are in [one file](src/cpp/socket.cpp), and those to AWS-LC in [another](src/modules/ianet.crypto.ssl.cppm). Each says why it is right. Vendored code is not checked.

## Use of AI in IANet

IANet is built on [Auxid](https://github.com/auxid-org/libauxid), IASoft's effort to build a platform that lets AI agents write safer and more stable code. **Human engineers make the design and architectural decisions and direct the agents that write the actual code.** As our [AI-Human Map](AI-Human-Map.md) shows, **most of IANet was written this way: by agents, led by IASoft engineers.**

We're watching with curiosity how AI is shaping our industry. It's already a core part of software engineering, and we seem to be heading towards a future where agents write most production code.

## Status

IANet has no stable API yet, so pin a commit. These are its limits today:

- Addresses are IPv4 strings. There is no DNS lookup.
- HTTP headers can take up to 64 KiB. `Transfer-Encoding`, such as chunked bodies, is refused.
- Servers listen on all interfaces.
- Sockets block. `connection_wait_readable` and `connection_wait_writable` take a timeout, and so does one overload of `socket_client_connect`.

## Quick start

You need CMake 3.28 or newer and Clang 20 or newer.

In a project made with `auxid new`, one command is enough: `auxid add package ianet`. In any other:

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
target_link_libraries(my_app PRIVATE IANET)
```

`main.cpp`, which sends five bytes to a local server and waits for a reply:

```cpp
#include <auxid/macros.hpp>

#include <utility>

import ianet;

using namespace au;

auto say_hello() -> Result<usize>
{
  AU_TRY_VAR(ctx, ianet::create_context());
  AU_TRY_VAR(client, ianet::create_socket_client(ctx, ianet::EProtocolType::TCP));
  AU_TRY_VAR(conn, ianet::socket_client_connect(client, String("127.0.0.1"), 8080));

  const u8 msg[] = {'h', 'e', 'l', 'l', 'o'};
  AU_TRY_DISCARD(ianet::connection_send(conn, Span<const u8>(msg)));

  AU_TRY_VAR(reply, ianet::connection_receive(conn, 1024));
  return reply.size();
}

auto main() -> int
{
  auxid::MainThreadGuard guard;
  Logger &log = auxid::get_thread_logger();

  auto received = say_hello();
  if (received.is_err())
  {
    log.error("{}", received.unwrap_err().describe());
    return 1;
  }
  log.info("received {} bytes", received.unwrap());
  return 0;
}
```

IANet and everything linked into it use Auxid's compile flags: no exceptions and no RTTI. They must also share one C++ standard. The default is C++20, so set `CMAKE_CXX_STANDARD` before `FetchContent_MakeAvailable` if you want a newer one. `auxid_setup_project()` turns CMake's module scanning off, which is why the target turns it back on.

## What's in it

| Module | Contents |
| --- | --- |
| [`ianet`](src/modules/ianet.cppm) | TCP and UDP sockets. Also exports `auxid` |
| [`ianet.http`](src/modules/ianet.http.cppm) | HTTP/1.x client and server |
| [`ianet.tls`](src/modules/ianet.tls.cppm) | TLS over a socket |
| [`ianet.https`](src/modules/ianet.https.cppm) | HTTP over TLS |
| [`ianet.crypto`](src/modules/ianet.crypto.cppm) | TLS without a socket: you move the ciphertext yourself |

A TLS connection is the same `Connection` type as a plain one, so `connection_send` and `connection_receive` work on both.

### TLS

The TLS code runs on [AWS-LC](https://github.com/aws/aws-lc), whose types never appear in the public API. Only TLS 1.3 is accepted, with `TLS_CHACHA20_POLY1305_SHA256`. The key exchange prefers the post-quantum hybrid X25519MLKEM768 and falls back to X25519 or P-256.

Clients check the server's certificate and name unless you turn verification off. Names are matched against the subject alternative names only, and wildcards are off until you set `allow_wildcard_peer_names`. Session resumption and early data are disabled.

The API reference is at [docs.iasoft.dev/ianet](https://docs.iasoft.dev/ianet).

## Building and testing

```bash
git clone --recursive https://github.com/auxid-org/ianet.git
cd ianet
cmake --preset IANet-x64-linux
cmake --build --preset IANet-x64-linux --config Release
ctest --preset IANet-x64-linux --output-on-failure
```

[CI](.github/workflows/ci.yaml) runs on every push and pull request to `main`. It builds and tests with Clang on Linux x64 and Windows x64, both at C++20 and C++23, and runs the tests under ASan, UBSan and TSan on Linux. [CMakePresets.json](CMakePresets.json) has presets for more targets that CI doesn't cover.

After changing code, commit it and run `python3 tools/authorship_map.py` to update the [AI-Human Map](AI-Human-Map.md). CI checks that it is up to date.

## Dependencies

- [Auxid](https://github.com/auxid-org/libauxid), as a git submodule
- [picohttpparser](https://github.com/h2o/picohttpparser), vendored. It keeps its own license, recorded in its source files
- [AWS-LC](https://github.com/aws/aws-lc), downloaded at configure time. It has [its own license](https://github.com/aws/aws-lc/blob/main/LICENSE)

The certificates and keys in `tests/fixtures` exist only for the tests.

## License

Copyright © 2026 IASoft (PVT) LTD. Licensed under the [Apache License, Version 2.0](LICENSE).

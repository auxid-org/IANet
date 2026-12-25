// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

module;

#include <auxid/macros.hpp>

#include <utility>

module ianet;

namespace ianet
{
  namespace
  {
    // How often a waiting accept looks whether the server was closed. Linux wakes it at once, other systems do not.
    constexpr u32 LOOK_AGAIN_MS = 100;
  } // namespace

  auto create_socket_server(Context &ctx, EProtocolType protocol, u16 port) -> Result<SocketServer>
  {
    if (!ctx)
      return fail("the networking context is empty");
    auto server = make_box<SocketServer_T>();
    server->sock = AU_TRY(Socket::open(protocol));
    server->protocol = protocol;
    server->port = port;
    AU_TRY_DISCARD(server->sock.bind(protocol, port));
    if (protocol == EProtocolType::TCP)
    {
      AU_TRY_DISCARD(server->sock.listen());
      // Somebody who connects and leaves at once must not make accept wait for the next one.
      AU_TRY_DISCARD(server->sock.set_blocking(false));
    }
    return server;
  }

  auto socket_server_accept(SocketServer &server) -> Result<Connection>
  {
    if (!server)
      return fail("the socket server is empty");
    if (server->protocol == EProtocolType::UDP)
      return fail("accept is not supported for UDP servers");
    // The handle stays open until the server is destroyed. If closing gave it back, the system could already use the
    // same number for something else while another thread still accepts on it.
    while (!server->closed.load())
    {
      AU_TRY_VAR(ready, server->sock.wait_readable(LOOK_AGAIN_MS));
      if (!ready || server->closed.load())
        continue;
      auto accepted = AU_TRY(server->sock.accept());
      if (!accepted.has_value())
        continue;
      auto connection = make_box<Connection_T>();
      connection->sock = std::move(*accepted);
      return connection;
    }
    return fail("accept failed: server is closed");
  }

  auto socket_server_close(SocketServer &server) -> Result<void>
  {
    if (!server)
      return fail("socket server is not initialized");
    if (!server->closed.exchange(true))
      server->sock.shutdown();
    return {};
  }
} // namespace ianet

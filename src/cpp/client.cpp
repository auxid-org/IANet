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
  auto create_socket_client(Context &ctx, EProtocolType protocol) -> Result<SocketClient>
  {
    if (!ctx)
      return fail("the networking context is empty");
    auto client = make_box<SocketClient_T>();
    client->protocol = protocol;
    return client;
  }

  auto socket_client_connect(SocketClient &client, const String &address, u16 port) -> Result<Connection>
  {
    if (!client)
      return fail("the socket client is empty");
    auto connection = make_box<Connection_T>();
    connection->sock = AU_TRY(Socket::open(client->protocol));
    AU_TRY_DISCARD(connection->sock.connect(address, port));
    return connection;
  }

  auto socket_client_connect(SocketClient &client, const String &address, u16 port, u32 timeout_ms)
      -> Result<Connection>
  {
    if (!client)
      return fail("the socket client is empty");
    auto connection = make_box<Connection_T>();
    connection->sock = AU_TRY(Socket::open(client->protocol));
    AU_TRY_DISCARD(connection->sock.connect(address, port, timeout_ms));
    return connection;
  }
} // namespace ianet

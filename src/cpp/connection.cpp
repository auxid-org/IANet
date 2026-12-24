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

module ianet;

namespace ianet
{
  Connection_T::~Connection_T()
  {
    if (layer)
      layer->close(sock);
  }

  auto connection_send(Connection &connection, Span<const u8> data) -> Result<void>
  {
    if (!connection)
      return fail("the connection is empty");
    Connection_T &c = *connection;
    if (c.layer)
      return c.layer->send(c.sock, data);
    return c.sock.send(data);
  }

  auto connection_receive(Connection &connection, usize size) -> Result<Vec<u8>>
  {
    if (!connection)
      return fail("the connection is empty");
    Connection_T &c = *connection;
    if (c.layer)
      return c.layer->receive(c.sock, size);
    Vec<u8> data;
    data.resize(size);
    AU_TRY_VAR(received, c.sock.receive(data));
    data.resize(received);
    return data;
  }

  auto connection_wait_readable(Connection &connection, u32 timeout_ms) -> Result<bool>
  {
    if (!connection)
      return fail("the connection is empty");
    return connection->sock.wait_readable(timeout_ms);
  }

  auto connection_wait_writable(Connection &connection, u32 timeout_ms) -> Result<bool>
  {
    if (!connection)
      return fail("the connection is empty");
    return connection->sock.wait_writable(timeout_ms);
  }
} // namespace ianet

// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

// Shared by the tests. Include it after `import auxid;`, `import auxid.test;` and `import ianet;`.
//
// A test is a function that returns Result<void>. The error says what went wrong.

#pragma once

namespace helpers
{
  using namespace au;
  using namespace ianet;

  inline auto expect(bool right, StringView what) -> Result<void>
  {
    if (!right)
      return fail("{}", what);
    return {};
  }

  // Whether something failed, and with this in its message.
  template<typename T> auto expect_error(Result<T> result, StringView text) -> Result<void>
  {
    if (result.is_ok())
      return fail("this should have failed: {}", text);
    const String message = result.unwrap_err().describe();
    if (message.find(text) == String::npos)
      return fail("expected an error with '{}', and got '{}'", text, message);
    return {};
  }

  inline auto finish(test::Block &block, const Result<void> &result) -> bool
  {
    return block.check_eq(result.is_ok() ? String() : result.unwrap_err().describe(), String(), "the test went well");
  }

  inline auto to_text(Span<const u8> bytes) -> String
  {
    String text;
    for (const u8 b : bytes)
      text.push_back(static_cast<char>(b));
    return text;
  }

  inline auto send_text(Connection &connection, StringView text) -> Result<void>
  {
    const String copy(text);
    return connection_send(connection, copy.as_bytes());
  }

  // Receives until there is this much, and checks it.
  inline auto expect_text(Connection &connection, StringView text) -> Result<void>
  {
    String got;
    while (got.size() < text.size())
    {
      AU_TRY_VAR(chunk, connection_receive(connection, text.size() - got.size()));
      if (chunk.empty())
        return fail("the connection ended after '{}'", got);
      got.append(to_text(chunk));
    }
    if (got != text)
      return fail("expected '{}', and got '{}'", text, got);
    return {};
  }

  struct Listening
  {
    SocketServer server;
    u16 port{};
  };

  // Another program may use some of the ports.
  constexpr u16 FIRST_PORT = 38120;
  constexpr u16 PORTS = 400;

  inline auto listen_anywhere(Context &ctx, EProtocolType protocol = EProtocolType::TCP) -> Result<Listening>
  {
    for (u16 i = 0; i < PORTS; ++i)
    {
      const u16 port = static_cast<u16>(FIRST_PORT + i);
      auto server = create_socket_server(ctx, protocol, port);
      if (server.is_ok())
        return Listening{std::move(server.unwrap()), port};
    }
    return fail("no port is free");
  }

  struct Pair
  {
    Connection client;
    Connection server;
  };

  // The system finishes a connection before anybody accepts it, so one thread is enough.
  inline auto connect_pair(Context &ctx) -> Result<Pair>
  {
    AU_TRY_VAR(listening, listen_anywhere(ctx));
    AU_TRY_VAR(client, create_socket_client(ctx, EProtocolType::TCP));
    Pair pair;
    pair.client = AU_TRY(socket_client_connect(client, "127.0.0.1", listening.port));
    pair.server = AU_TRY(socket_server_accept(listening.server));
    return pair;
  }
} // namespace helpers

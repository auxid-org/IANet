// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

#include <auxid/macros.hpp>

#include <atomic>
#include <utility>

import auxid;
import auxid.test;
import ianet;

#include "helpers.hpp"

using namespace au;
using namespace ianet;
using namespace helpers;

namespace
{
  auto tcp_echo() -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(pair, connect_pair(ctx));
    AU_TRY_DISCARD(send_text(pair.client, "ping"));
    AU_TRY_DISCARD(expect_text(pair.server, "ping"));
    AU_TRY_DISCARD(send_text(pair.server, "pong"));
    return expect_text(pair.client, "pong");
  }

  auto rejects_bad_address() -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(client, create_socket_client(ctx, EProtocolType::TCP));
    AU_TRY_DISCARD(expect_error(socket_client_connect(client, "not-an-address", FIRST_PORT), "invalid IPv4"));
    return expect_error(socket_client_connect(client, "not-an-address", FIRST_PORT, 100), "invalid IPv4");
  }

  auto empty_handles_are_errors() -> Result<void>
  {
    Context ctx;
    SocketClient client;
    SocketServer server;
    Connection connection;
    AU_TRY_DISCARD(expect_error(create_socket_client(ctx, EProtocolType::TCP), "empty"));
    AU_TRY_DISCARD(expect_error(socket_client_connect(client, "127.0.0.1", 1), "empty"));
    AU_TRY_DISCARD(expect_error(socket_server_accept(server), "empty"));
    AU_TRY_DISCARD(expect_error(connection_receive(connection, 1), "empty"));
    return expect_error(send_text(connection, "x"), "empty");
  }

  auto receive_zero_is_empty() -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(pair, connect_pair(ctx));
    AU_TRY_VAR(data, connection_receive(pair.client, 0));
    return expect(data.empty(), "receiving nothing gives nothing");
  }

  auto end_of_stream_is_empty() -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(pair, connect_pair(ctx));
    pair.server.reset();
    AU_TRY_VAR(data, connection_receive(pair.client, 16));
    return expect(data.empty(), "the end of the stream gives nothing");
  }

  auto waits_for_data() -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(pair, connect_pair(ctx));
    AU_TRY_VAR(early, connection_wait_readable(pair.client, 20));
    AU_TRY_DISCARD(expect(!early, "nothing to read yet"));
    AU_TRY_VAR(writable, connection_wait_writable(pair.client, 1000));
    AU_TRY_DISCARD(expect(writable, "there is room to write"));
    AU_TRY_DISCARD(send_text(pair.server, "x"));
    AU_TRY_VAR(late, connection_wait_readable(pair.client, 1000));
    return expect(late, "something to read");
  }

  auto connects_within_time() -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(listening, listen_anywhere(ctx));
    AU_TRY_VAR(client, create_socket_client(ctx, EProtocolType::TCP));
    AU_TRY_VAR(a, socket_client_connect(client, "127.0.0.1", listening.port, 1000));
    AU_TRY_VAR(b, socket_server_accept(listening.server));
    AU_TRY_DISCARD(send_text(a, "ping"));
    return expect_text(b, "ping");
  }

  // Without care, the system ends a program that sends to somebody who is gone.
  auto sending_to_nobody_is_an_error() -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(pair, connect_pair(ctx));
    pair.server.reset();
    constexpr int TRIES = 100; // The system only notices after a while.
    for (int i = 0; i < TRIES; ++i)
    {
      if (send_text(pair.client, "x").is_err())
        return {};
      AU_TRY_DISCARD(connection_wait_readable(pair.client, 10));
    }
    return fail("sending never failed");
  }

  auto accept_after_close_fails() -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(listening, listen_anywhere(ctx));
    AU_TRY_DISCARD(socket_server_close(listening.server));
    AU_TRY_DISCARD(socket_server_close(listening.server));
    return expect_error(socket_server_accept(listening.server), "closed");
  }

  // One thread waits for a connection, and another one closes the server.
  auto close_wakes_accept() -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(listening, listen_anywhere(ctx));
    SocketServer &server = listening.server;
    std::atomic<bool> failed{false};
    // SAFETY: the thread is joined before what it uses is gone. The two calls may run at the same time: closing only
    // sets an atomic flag, and shuts a handle down that stays open.
    AU_UNSAFE
    {
      auto accepting = AU_TRY(Thread::create([&server, &failed] { failed = socket_server_accept(server).is_err(); }));
      const auto waited = server->sock.wait_readable(50);
      const auto closed = socket_server_close(server);
      accepting.join();
      if (waited.is_err() || closed.is_err())
        return fail("closing failed");
    }
    return expect(failed.load(), "accept fails once the server is closed");
  }

  auto udp_servers_do_not_accept() -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(listening, listen_anywhere(ctx, EProtocolType::UDP));
    return expect_error(socket_server_accept(listening.server), "not supported for UDP");
  }

  // Also for UDP, and on Windows, where the usual options would let both have it.
  auto a_port_has_one_server(EProtocolType protocol) -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(first, listen_anywhere(ctx, protocol));
    AU_TRY_DISCARD(expect_error(create_socket_server(ctx, protocol, first.port), "bind failed"));
    first.server.reset();
    AU_TRY_DISCARD(create_socket_server(ctx, protocol, first.port));
    return {};
  }

  auto udp_echo() -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(a, listen_anywhere(ctx, EProtocolType::UDP));
    AU_TRY_VAR(b, listen_anywhere(ctx, EProtocolType::UDP));
    if (!a.server || !b.server)
      return fail("no servers");
    const Socket &left = a.server->sock;
    const Socket &right = b.server->sock;
    AU_TRY_DISCARD(left.connect("127.0.0.1", b.port));
    AU_TRY_DISCARD(right.connect("127.0.0.1", a.port));
    const String ping("ping");
    AU_TRY_DISCARD(left.send(ping.as_bytes()));
    Vec<u8> got;
    got.resize(16);
    AU_TRY_VAR(arrived, right.wait_readable(1000));
    AU_TRY_DISCARD(expect(arrived, "the datagram arrives in time"));
    AU_TRY_VAR(size, right.receive(got));
    got.resize(size);
    return expect(to_text(got) == "ping", "the datagram arrives");
  }

  struct SocketBlock final : test::Block
  {
    [[nodiscard]] auto get_name() const -> const char * override
    {
      return "ianet::sockets";
    }

    auto declare_tests() -> void override
    {
      add_test("tcp_echo", [this]() -> bool { return finish(*this, tcp_echo()); });
      add_test("rejects_bad_address", [this]() -> bool { return finish(*this, rejects_bad_address()); });
      add_test("empty_handles_are_errors", [this]() -> bool { return finish(*this, empty_handles_are_errors()); });
      add_test("receive_zero_is_empty", [this]() -> bool { return finish(*this, receive_zero_is_empty()); });
      add_test("end_of_stream_is_empty", [this]() -> bool { return finish(*this, end_of_stream_is_empty()); });
      add_test("waits_for_data", [this]() -> bool { return finish(*this, waits_for_data()); });
      add_test("connects_within_time", [this]() -> bool { return finish(*this, connects_within_time()); });
      add_test("sending_to_nobody_is_an_error",
               [this]() -> bool { return finish(*this, sending_to_nobody_is_an_error()); });
      add_test("accept_after_close_fails", [this]() -> bool { return finish(*this, accept_after_close_fails()); });
      add_test("close_wakes_accept", [this]() -> bool { return finish(*this, close_wakes_accept()); });
      add_test("udp_servers_do_not_accept", [this]() -> bool { return finish(*this, udp_servers_do_not_accept()); });
      add_test("a_port_has_one_tcp_server",
               [this]() -> bool { return finish(*this, a_port_has_one_server(EProtocolType::TCP)); });
      add_test("a_port_has_one_udp_server",
               [this]() -> bool { return finish(*this, a_port_has_one_server(EProtocolType::UDP)); });
      add_test("udp_echo", [this]() -> bool { return finish(*this, udp_echo()); });
    }
  };

  // SAFETY: only adds to a list that is made when it is first used, so the order of globals does not matter.
  AU_UNSAFE const test::AutoRegister<SocketBlock> _registered;
} // namespace

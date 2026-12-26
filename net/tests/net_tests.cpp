// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

#include <array>
#include <chrono>
#include <utility>

#include <auxid/macros.hpp>

import auxid;
import auxid.thread;
import ianet.net;

using namespace au;
using namespace ianet;

namespace
{
  // A test is a function that returns Result<void>. The error says what went wrong.

  auto expect(bool right, StringView what) -> Result<void>
  {
    if (!right)
      return fail("{}", what);
    return {};
  }

  template<typename T> auto expect_status(const Result<T> &result, Status status, StringView what) -> Result<void>
  {
    if (result.is_ok())
      return fail("this should have failed: {}", what);
    if (result.unwrap_err().status() != status)
      return fail("{}: expected {}, and got '{}'", what, au::status_name(status), result.unwrap_err().describe());
    return {};
  }

  auto bytes_of(const String &text) -> Span<const u8>
  {
    return text.as_bytes();
  }

  auto text_of(Span<const u8> bytes) -> String
  {
    String text;
    for (const u8 b : bytes)
      text.push_back(static_cast<char>(b));
    return text;
  }

  auto here(AddressFamily family = AddressFamily::V4) -> Endpoint
  {
    return Endpoint{IpAddress::loopback(family), 0};
  }

  auto elapsed_ms(std::chrono::steady_clock::time_point since) -> i64
  {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - since).count();
  }

  struct Pair
  {
    Connection client;
    Connection server;
  };

  auto connect_pair(AddressFamily family = AddressFamily::V4) -> Result<Pair>
  {
    const Listener listener = AU_TRY(Listener::listen(here(family)));
    Connection client = AU_TRY(Connection::connect(AU_TRY(listener.get_local_endpoint()), {.timeout_ms = 5000}));
    Connection server = AU_TRY(listener.accept(5000));
    return Pair{std::move(client), std::move(server)};
  }

  // ---- Addresses

  auto addresses_keep_their_text() -> Result<void>
  {
    for (const StringView text : std::array<StringView, 12>{"0.0.0.0", "127.0.0.1", "255.255.255.255", "::", "::1",
                                                            "1::", "fe80::1%2", "2001:db8::1", "2001:db8:0:1:1:1:1:1",
                                                            "2001:0:0:1::1", "::ffff:1.2.3.4", "1:2:3:4:5:6:7:8"})
    {
      const auto address = IpAddress::parse(text);
      if (address.is_err())
        return fail("{}: {}", text, address.unwrap_err().describe());
      if (address->to_string() != text)
        return fail("'{}' became '{}'", text, address->to_string());
    }
    return {};
  }

  auto addresses_get_the_short_form() -> Result<void>
  {
    const std::array<std::pair<StringView, StringView>, 6> cases{{
        {"2001:DB8:0:0:0:0:0:1", "2001:db8::1"},
        {"0:0:0:0:0:0:0:0", "::"},
        {"1:0:0:2:0:0:0:3", "1:0:0:2::3"},
        {"1:0:0:2:3:0:0:4", "1::2:3:0:0:4"},
        {"0001:0002::", "1:2::"},
        {"::FFFF:0102:0304", "::ffff:1.2.3.4"},
    }};
    for (const auto &[from, to] : cases)
    {
      const IpAddress address = AU_TRY(IpAddress::parse(from));
      if (address.to_string() != to)
        return fail("'{}' became '{}'", from, address.to_string());
    }
    return {};
  }

  auto bad_addresses_are_refused() -> Result<void>
  {
    for (const StringView text : std::array<StringView, 28>{"",
                                                            " ",
                                                            "localhost",
                                                            "1.2.3",
                                                            "1.2.3.4.5",
                                                            "1.2.3.256",
                                                            "01.2.3.4",
                                                            "1.2.3.4 ",
                                                            "1..2.3",
                                                            "0x7f.0.0.1",
                                                            "-1.2.3.4",
                                                            ":",
                                                            ":::",
                                                            "1:",
                                                            ":1",
                                                            "1::2::3",
                                                            "12345::",
                                                            "g::",
                                                            "1:2:3:4:5:6:7",
                                                            "1:2:3:4:5:6:7:8:9",
                                                            "1:2:3:4:5:6:7::8",
                                                            "::1%",
                                                            "::1%0",
                                                            "::1%+1",
                                                            "::1%a",
                                                            "::1.2.3",
                                                            "1:2:3:4:5:6:7:1.2.3.4",
                                                            "[::1]"})
      AU_TRY(expect_status(IpAddress::parse(text), Status::ParseError, text));
    return {};
  }

  auto endpoints() -> Result<void>
  {
    for (const StringView text : std::array<StringView, 4>{"127.0.0.1:80", "[::1]:65535", "[fe80::1%3]:1", "0.0.0.0:0"})
    {
      const Endpoint endpoint = AU_TRY(Endpoint::parse(text));
      if (endpoint.to_string() != text)
        return fail("'{}' became '{}'", text, endpoint.to_string());
    }
    for (const StringView text :
         std::array<StringView, 14>{"", ":", ":80", "127.0.0.1", "127.0.0.1:", "127.0.0.1:65536", "127.0.0.1:+1",
                                    "127.0.0.1:080", "::1:80", "[::1]", "[::1]80", "[127.0.0.1]:80", "[]:80", "a:80"})
      AU_TRY(expect_status(Endpoint::parse(text), Status::ParseError, text));
    return {};
  }

  auto loopback_is_known() -> Result<void>
  {
    AU_TRY(expect(IpAddress::loopback(AddressFamily::V4).to_string() == "127.0.0.1", "loopback of IPv4"));
    AU_TRY(expect(IpAddress::loopback(AddressFamily::V6).to_string() == "::1", "loopback of IPv6"));
    AU_TRY(expect(AU_TRY(IpAddress::parse("127.9.9.9")).is_loopback(), "all of 127/8"));
    AU_TRY(expect(AU_TRY(IpAddress::parse("::ffff:127.0.0.1")).is_loopback(), "IPv4 in IPv6"));
    AU_TRY(expect(!AU_TRY(IpAddress::parse("::ffff:1.0.0.1")).is_loopback(), "another one in IPv6"));
    return expect(!IpAddress::any(AddressFamily::V4).is_loopback(), "0.0.0.0");
  }

  auto names() -> Result<void>
  {
    const Vec<Endpoint> found = AU_TRY(resolve("localhost", 81));
    for (const Endpoint &endpoint : found)
    {
      AU_TRY(expect(endpoint.address.is_loopback(), "localhost is this computer"));
      AU_TRY(expect(endpoint.port == 81, "the port is kept"));
    }
    AU_TRY(expect(AU_TRY(resolve("::1", 5)).size() == 1, "an address needs no question"));
    AU_TRY(expect_status(resolve("", 1), Status::InvalidArgument, "no name"));
    String with_zero("a");
    with_zero.push_back('\0');
    return expect_status(resolve(with_zero, 1), Status::InvalidArgument, "a zero in the name");
  }

  // ---- TCP

  auto echo(AddressFamily family) -> Result<void>
  {
    const Pair pair = AU_TRY(connect_pair(family));
    AU_TRY(pair.client.write(bytes_of("ping"), 5000));
    AU_TRY(expect(text_of(AU_TRY(pair.server.read(100, 5000))) == "ping", "the server got it"));
    AU_TRY(pair.server.write(bytes_of("pong"), 5000));
    AU_TRY(expect(text_of(AU_TRY(pair.client.read(2, 5000))) == "po", "no more than was asked for"));
    AU_TRY(expect(text_of(AU_TRY(pair.client.read(100, 5000))) == "ng", "the rest is still there"));
    const Endpoint seen = AU_TRY(pair.server.get_remote_endpoint());
    AU_TRY(expect(seen == AU_TRY(pair.client.get_local_endpoint()), "both sides agree on the client"));
    return expect(seen.address.is_loopback() && seen.port != 0, "the address of the client");
  }

  auto echo_v4() -> Result<void>
  {
    return echo(AddressFamily::V4);
  }

  auto echo_v6() -> Result<void>
  {
    // Some computers have no IPv6.
    if (Listener::listen(here(AddressFamily::V6)).is_err())
      return {};
    return echo(AddressFamily::V6);
  }

  auto v6_with_v4() -> Result<void>
  {
    const auto listener = Listener::listen(Endpoint{IpAddress::any(AddressFamily::V6), 0}, {.with_ipv4 = true});
    if (listener.is_err())
      return {};
    const u16 port = AU_TRY(listener->get_local_endpoint()).port;
    const Connection client =
        AU_TRY(Connection::connect(Endpoint{IpAddress::loopback(AddressFamily::V4), port}, {.timeout_ms = 5000}));
    const Connection server = AU_TRY(listener->accept(5000));
    return expect(AU_TRY(server.get_remote_endpoint()).address.to_string() == "::ffff:127.0.0.1", "IPv4 in IPv6");
  }

  auto connects_by_name() -> Result<void>
  {
    const Listener listener = AU_TRY(Listener::listen(here()));
    const u16 port = AU_TRY(listener.get_local_endpoint()).port;
    // "localhost" can be ::1 first, where nobody listens. Then it has to try the next one.
    const Connection client = AU_TRY(Connection::connect("localhost", port, {.timeout_ms = 5000}));
    const Connection server = AU_TRY(listener.accept(5000));
    return server.write(bytes_of("x"), 5000);
  }

  auto time_limits() -> Result<void>
  {
    const auto start = std::chrono::steady_clock::now();
    const Listener listener = AU_TRY(Listener::listen(here()));
    AU_TRY(expect_status(listener.accept(50), Status::Timeout, "accept"));
    const Pair pair = AU_TRY(connect_pair());
    AU_TRY(expect_status(pair.client.read(1, 50), Status::Timeout, "read"));
    const i64 took = elapsed_ms(start);
    return expect(took >= 100 && took < 5000, "it waits as long as it should");
  }

  auto write_has_a_time_limit() -> Result<void>
  {
    const Pair pair = AU_TRY(connect_pair());
    Vec<u8> much;
    much.resize(usize{64} * 1024 * 1024);
    return expect_status(pair.client.write(much, 100), Status::Timeout, "nobody reads");
  }

  auto nothing_waits_with_try() -> Result<void>
  {
    const Listener listener = AU_TRY(Listener::listen(here()));
    AU_TRY(expect(!AU_TRY(listener.try_accept()).has_value(), "nobody is there"));
    const Pair pair = AU_TRY(connect_pair());
    std::array<u8, 8> buffer{};
    AU_TRY(expect(!AU_TRY(pair.client.try_read_into(buffer)).has_value(), "nothing came"));
    AU_TRY(expect(AU_TRY(pair.client.try_write({})).value_or(1) == 0, "nothing to send"));
    AU_TRY(expect_status(pair.client.try_read_into({}), Status::InvalidArgument, "no room"));
    // Until there is no more room.
    Vec<u8> piece;
    piece.resize(65536);
    for (usize i = 0; i < 100000; ++i)
    {
      if (!AU_TRY(pair.client.try_write(piece)).has_value())
        return {};
    }
    return fail("the room never ends");
  }

  auto end_of_a_connection() -> Result<void>
  {
    const Pair pair = AU_TRY(connect_pair());
    AU_TRY(pair.client.write(bytes_of("last"), 5000));
    AU_TRY(pair.client.finish_writing());
    AU_TRY(expect(text_of(AU_TRY(pair.server.read(100, 5000))) == "last", "what came before the end"));
    AU_TRY(expect(AU_TRY(pair.server.read(100, 5000)).empty(), "the end"));
    AU_TRY(pair.server.write(bytes_of("answer"), 5000));
    return expect(text_of(AU_TRY(pair.client.read(100, 5000))) == "answer", "the other direction still works");
  }

  auto writing_to_nobody_is_an_error() -> Result<void>
  {
    Pair pair = AU_TRY(connect_pair());
    {
      const Connection gone = std::move(pair.server);
    }
    // The first ones may still go out. The process must live on.
    for (int i = 0; i < 200; ++i)
    {
      const auto sent = pair.client.write(bytes_of("x"), 1000);
      if (sent.is_err())
        return expect_status(sent, Status::Closed, "nobody is there");
      AU_TRY(expect_status(AU_TRY(Listener::listen(here())).accept(5), Status::Timeout, "a short pause"));
    }
    return fail("nobody said that the other side is gone");
  }

  auto nobody_listens() -> Result<void>
  {
    Endpoint free;
    {
      free = AU_TRY(AU_TRY(Listener::listen(here())).get_local_endpoint());
    }
    return expect(Connection::connect(free, {.timeout_ms = 10000}).is_err(), "nobody listens there");
  }

  // 192.0.2.1 is only for examples (RFC 5737), so nobody answers. Windows once said that it is connected after 100 ms.
  auto slow_connections_are_not_ready() -> Result<void>
  {
    const u64 begin = time::monotonic_ns();
    const auto made = Connection::connect(Endpoint{AU_TRY(IpAddress::parse("192.0.2.1")), 9}, {.timeout_ms = 400});
    if (made.is_ok())
      return fail("nobody is there");
    // Without a network, the system knows it at once.
    const u64 taken_ms = (time::monotonic_ns() - begin) / 1000000;
    if (made.unwrap_err().status() == Status::Timeout)
      return expect(taken_ms >= 390 && taken_ms < 5000, "not when asked");
    return expect(made.unwrap_err().status() != Status::InvalidArgument, "a wrong reason");
  }

  auto one_port_one_listener() -> Result<void>
  {
    const Listener first = AU_TRY(Listener::listen(here()));
    return expect_status(Listener::listen(AU_TRY(first.get_local_endpoint())), Status::AlreadyExists, "a used port");
  }

  auto much_data() -> Result<void>
  {
    constexpr usize SIZE = usize{8} * 1024 * 1024;
    Pair pair = AU_TRY(connect_pair());
    Vec<u8> data;
    data.resize(SIZE);
    for (usize i = 0; i < SIZE; ++i)
      data[i] = static_cast<u8>((i * 31 + (i >> 11)) & 0xFF);
    const auto is_sent = make_arc<Mutex<bool>>(false);
    Vec<u8> got;
    {
      const JThread sender =
          AU_TRY(JThread::create([](const Connection &to, const Vec<u8> &all,
                                    const Arc<Mutex<bool>> &done) { *done->lock() = to.write(all, 20000).is_ok(); },
                                 std::move(pair.client), data, is_sent));
      while (got.size() < SIZE)
      {
        const Vec<u8> chunk = AU_TRY(pair.server.read(100000, 20000));
        if (chunk.empty())
          return fail("the connection ended after {} bytes", got.size());
        got.insert(got.end(), chunk.begin(), chunk.end());
      }
    }
    return expect(*is_sent->lock() && got == data, "everything came, in its order");
  }

  auto shutdown_wakes_a_reader() -> Result<void>
  {
    Pair pair = AU_TRY(connect_pair());
    const auto client = make_arc<const Connection>(std::move(pair.client));
    const auto answer = make_arc<Mutex<String>>();
    {
      const JThread reader = AU_TRY(JThread::create(
          [](const Arc<const Connection> &from, const Arc<Mutex<String>> &told) {
            const auto got = from->read(1, 10000);
            *told->lock() = got.is_err() ? got.unwrap_err().describe() : String(got->empty() ? "the end" : "data");
          },
          client, answer));
      AU_TRY(expect_status(pair.server.read(1, 50), Status::Timeout, "a short pause"));
      client->shutdown();
    }
    const String told = *answer->lock();
    if (told != "the end")
      return fail("the reader got: {}", told);
    return {};
  }

  // ---- UDP

  auto udp() -> Result<void>
  {
    const UdpSocket a = AU_TRY(UdpSocket::open(here()));
    const UdpSocket b = AU_TRY(UdpSocket::open(here()));
    const Endpoint to_b = AU_TRY(b.get_local_endpoint());
    std::array<u8, 4> buffer{};
    AU_TRY(expect(!AU_TRY(b.try_receive_into(buffer)).has_value(), "nothing came"));
    AU_TRY(expect_status(b.receive_into(buffer, 30), Status::Timeout, "nothing comes"));

    AU_TRY(a.send_to(bytes_of("abcd"), to_b, 1000));
    Datagram got = AU_TRY(b.receive_into(buffer, 5000));
    AU_TRY(expect(got.size == 4 && !got.is_cut && text_of(buffer) == "abcd", "a message that just fits"));
    AU_TRY(expect(got.sender == AU_TRY(a.get_local_endpoint()), "who sent it"));

    AU_TRY(a.send_to(bytes_of("abcdef"), to_b, 1000));
    got = AU_TRY(b.receive_into(buffer, 5000));
    AU_TRY(expect(got.size == 4 && got.is_cut, "a message that is too large"));

    AU_TRY(a.send_to({}, to_b, 1000));
    got = AU_TRY(b.receive_into(buffer, 5000));
    AU_TRY(expect(got.size == 0 && !got.is_cut, "an empty message"));

    Vec<u8> huge;
    huge.resize(70000);
    AU_TRY(expect_status(a.send_to(huge, to_b, 1000), Status::LimitExceeded, "more than a message can have"));
    return expect_status(UdpSocket::open(to_b), Status::AlreadyExists, "a used port");
  }

  // ---- Poller

  auto poller_says_what_can_be_done() -> Result<void>
  {
    Poller poller = AU_TRY(Poller::create());
    const Listener listener = AU_TRY(Listener::listen(here()));
    std::array<Event, 8> events{};
    AU_TRY(poller.watch(listener, 1, Interest::Read));
    AU_TRY(expect(AU_TRY(poller.try_wait_into(events)) == 0, "nobody is there"));
    const Connection client = AU_TRY(Connection::connect(AU_TRY(listener.get_local_endpoint()), {.timeout_ms = 5000}));
    AU_TRY(expect(AU_TRY(poller.wait_into(events, 5000)) == 1 && events[0].key == 1 && events[0].can_read,
                  "somebody is there"));
    const Connection server = AU_TRY(listener.accept(5000));

    AU_TRY(poller.watch(server, 2, Interest::Read));
    AU_TRY(expect(AU_TRY(poller.wait_into(events, 30)) == 0, "nothing came"));
    AU_TRY(client.write(bytes_of("x"), 5000));
    for (int i = 0; i < 2; ++i)
      AU_TRY(expect(AU_TRY(poller.wait_into(events, 5000)) == 1 && events[0].key == 2 && events[0].can_read &&
                        !events[0].can_write,
                    "it says so until it was read"));
    AU_TRY(server.read(10, 5000));
    AU_TRY(expect(AU_TRY(poller.try_wait_into(events)) == 0, "it was read"));

    AU_TRY(poller.watch(server, 3, Interest::Write));
    AU_TRY(client.write(bytes_of("y"), 5000));
    AU_TRY(expect(AU_TRY(poller.wait_into(events, 5000)) == 1 && events[0].key == 3 && events[0].can_write &&
                      !events[0].can_read,
                  "only what was asked for"));
    AU_TRY(poller.unwatch(server));
    AU_TRY(expect(AU_TRY(poller.try_wait_into(events)) == 0, "it is gone"));

    AU_TRY(poller.watch(server, 4, Interest::ReadAndWrite));
    bool can_read = false;
    bool can_write = false;
    for (int i = 0; i < 100 && !(can_read && can_write); ++i)
    {
      const usize count = AU_TRY(poller.wait_into(events, 1000));
      for (usize e = 0; e < count; ++e)
      {
        can_read = can_read || events[e].can_read;
        can_write = can_write || events[e].can_write;
      }
    }
    return expect(can_read && can_write, "both");
  }

  auto poller_sees_the_end() -> Result<void>
  {
    Poller poller = AU_TRY(Poller::create());
    Pair pair = AU_TRY(connect_pair());
    AU_TRY(poller.watch(pair.client, 7, Interest::Read));
    {
      const Connection gone = std::move(pair.server);
    }
    std::array<Event, 2> events{};
    AU_TRY(expect(AU_TRY(poller.wait_into(events, 5000)) == 1 && events[0].can_read, "the end can be read"));
    return expect(AU_TRY(pair.client.read(1, 5000)).empty(), "and it is the end");
  }

  auto poller_with_little_room() -> Result<void>
  {
    Poller poller = AU_TRY(Poller::create());
    Vec<UdpSocket> sockets;
    for (u64 i = 0; i < 5; ++i)
    {
      UdpSocket socket = AU_TRY(UdpSocket::open(here()));
      sockets.push_back(std::move(socket));
      AU_TRY(poller.watch(sockets.back(), i, Interest::Read));
      const Endpoint itself = AU_TRY(sockets.back().get_local_endpoint());
      AU_TRY(sockets.back().send_to(bytes_of("x"), itself, 1000));
    }
    std::array<Event, 1> events{};
    std::array<bool, 5> seen{};
    std::array<u8, 4> buffer{};
    for (int i = 0; i < 5; ++i)
    {
      AU_TRY(expect(AU_TRY(poller.wait_into(events, 5000)) == 1, "one at a time"));
      const usize key = static_cast<usize>(events[0].key);
      AU_TRY(expect(key < seen.size() && !seen[key], "each one once"));
      seen[key] = true;
      AU_TRY(sockets[key].receive_into(buffer, 1000));
    }
    AU_TRY(expect(AU_TRY(poller.try_wait_into(events)) == 0, "all are done"));
    return expect_status(poller.try_wait_into({}), Status::InvalidArgument, "no room");
  }

  auto poller_mistakes() -> Result<void>
  {
    Poller poller = AU_TRY(Poller::create());
    const UdpSocket socket = AU_TRY(UdpSocket::open(here()));
    AU_TRY(expect_status(poller.watch(socket, ~u64{0}, Interest::Read), Status::InvalidArgument, "the largest key"));
    AU_TRY(expect_status(poller.unwatch(socket), Status::NotFound, "it was never there"));
    AU_TRY(poller.watch(socket, 1, Interest::Write));
    AU_TRY(poller.unwatch(socket));
    return expect_status(poller.unwatch(socket), Status::NotFound, "it is gone already");
  }

  auto waker() -> Result<void>
  {
    Poller poller = AU_TRY(Poller::create());
    Waker waker = poller.create_waker();
    std::array<Event, 1> events{};
    // Before the wait, and more than once.
    for (int i = 0; i < 200; ++i)
      waker.wake();
    AU_TRY(expect(AU_TRY(poller.wait_into(events, 0)) == 0, "it was woken before"));
    auto start = std::chrono::steady_clock::now();
    AU_TRY(expect(AU_TRY(poller.wait_into(events, 40)) == 0 && elapsed_ms(start) >= 40, "only once"));
    start = std::chrono::steady_clock::now();
    {
      const JThread other = AU_TRY(JThread::create(
          [](const Waker &mine) {
            // A short pause, so that the poller waits already.
            if (const auto quiet = UdpSocket::open(here()); quiet.is_ok())
            {
              std::array<u8, 1> buffer{};
              (void) quiet->receive_into(buffer, 50);
            }
            mine.wake();
          },
          std::move(waker)));
      AU_TRY(expect(AU_TRY(poller.wait_into(events, 20000)) == 0, "another thread wakes it"));
    }
    return expect(elapsed_ms(start) < 10000, "at once");
  }

  auto waker_outlives_its_poller() -> Result<void>
  {
    Option<Waker> waker;
    {
      const Poller poller = AU_TRY(Poller::create());
      waker = poller.create_waker();
    }
    waker->wake();
    return {};
  }

  struct Test
  {
    StringView AU_IN(static) name;
    auto (*run)() -> Result<void>;
  };

  constexpr std::array TESTS{
      Test{"addresses keep their text", addresses_keep_their_text},
      Test{"addresses get the short form", addresses_get_the_short_form},
      Test{"slow connections are not ready", slow_connections_are_not_ready},
      Test{"bad addresses are refused", bad_addresses_are_refused},
      Test{"endpoints", endpoints},
      Test{"loopback is known", loopback_is_known},
      Test{"names", names},
      Test{"echo with IPv4", echo_v4},
      Test{"echo with IPv6", echo_v6},
      Test{"IPv6 with IPv4", v6_with_v4},
      Test{"connects by name", connects_by_name},
      Test{"time limits", time_limits},
      Test{"write has a time limit", write_has_a_time_limit},
      Test{"nothing waits with try", nothing_waits_with_try},
      Test{"end of a connection", end_of_a_connection},
      Test{"writing to nobody is an error", writing_to_nobody_is_an_error},
      Test{"nobody listens", nobody_listens},
      Test{"one port, one listener", one_port_one_listener},
      Test{"much data", much_data},
      Test{"shutdown wakes a reader", shutdown_wakes_a_reader},
      Test{"UDP", udp},
      Test{"poller says what can be done", poller_says_what_can_be_done},
      Test{"poller sees the end", poller_sees_the_end},
      Test{"poller with little room", poller_with_little_room},
      Test{"poller mistakes", poller_mistakes},
      Test{"waker", waker},
      Test{"waker outlives its poller", waker_outlives_its_poller},
  };
} // namespace

auto main() -> int
{
  // SAFETY: the first thing that the main thread does, and it lives until the end.
  AU_UNSAFE auxid::MainThreadGuard _main_thread_guard;
  int failed = 0;
  for (const Test &one : TESTS)
  {
    if (one.run == nullptr)
      continue;
    const auto result = one.run();
    if (result.is_ok())
      continue;
    ++failed;
    auxid::get_thread_logger().error("{}: {}", one.name, result.unwrap_err().describe());
  }
  auxid::get_thread_logger().info("{} tests, {} failed", TESTS.size(), failed);
  return failed == 0 ? 0 : 1;
}

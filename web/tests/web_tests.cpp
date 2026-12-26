// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

#include <array>
#include <utility>

#include <auxid/macros.hpp>

import auxid;
import ianet.web;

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

  auto bytes_of(StringView text) -> Vec<u8>
  {
    Vec<u8> out;
    for (const char c : text)
      out.push_back(static_cast<u8>(c));
    return out;
  }

  auto text_of(const Vec<u8> &bytes) -> String
  {
    String out;
    for (const u8 b : bytes)
      out.push_back(static_cast<char>(b));
    return out;
  }

  auto fixture(StringView name) -> Result<String>
  {
    return filesystem::read_file(String::format("{}{}", FIXTURES, name));
  }

  // ---- The server of the tests

  auto handle(const WebRequest &request, u32 count) -> WebResponse
  {
    const StringView target = request.head.target;
    if (target == "/hello")
      return WebResponse::from_text(200, "hello");
    if (target == "/echo")
    {
      WebResponse out;
      out.body = request.body;
      return out;
    }
    if (target == "/who")
      return WebResponse::from_text(200, String::format("{} {} {}", request.is_encrypted ? "tls" : "plain",
                                                        request.sender.address.to_string(), request.client_name));
    if (target == "/head")
      return WebResponse::from_text(
          200, String::format("{} {}", request.head.method, request.head.find_header("X-Test").value_or("none")));
    if (target == "/count")
      return WebResponse::from_text(200, String::format("{}", count));
    if (target == "/large")
    {
      WebResponse out;
      out.body.resize(3000000, 'x');
      return out;
    }
    if (target == "/slow")
    {
      time::sleep_ms(300);
      return WebResponse::from_text(200, "slow");
    }
    if (target == "/split")
    {
      WebResponse out = WebResponse::from_text(200, "x");
      out.head.headers.push_back(HttpHeader{String("X-Bad"), String("a\r\nSet-Cookie: b")});
      return out;
    }
    return WebResponse::from_text(404, "nothing here");
  }

  auto create_handler() -> WebHandler
  {
    u32 count = 0;
    return [count](WebRequest request) mutable -> WebResponse { return handle(request, ++count); };
  }

  auto start(const WebServerOptions &options = {}) -> Result<WebServer>
  {
    return WebServer::listen(options, create_handler);
  }

  auto address_of(const WebServer &server, StringView path, StringView scheme = "http") -> String
  {
    return String::format("{}://{}{}", scheme, server.get_local_endpoint().to_string(), path);
  }

  auto create_client() -> Result<WebClient>
  {
    WebClientOptions options;
    options.timeout_ms = 10000;
    options.tls.roots_pem = AU_TRY(fixture("ca.crt"));
    return WebClient::create(options);
  }

  auto tls_options() -> Result<TlsServerOptions>
  {
    TlsServerOptions out;
    out.certificate.chain_pem = AU_TRY(fixture("server.crt"));
    out.certificate.key_pem = AU_TRY(fixture("server.key"));
    return out;
  }

  auto connect_to(const WebServer &server) -> Result<Connection>
  {
    return Connection::connect(server.get_local_endpoint());
  }

  // All until the server ends the connection.
  auto read_all(const Connection &connection, u32 timeout_ms = 5000) -> Result<String>
  {
    String out;
    while (true)
    {
      const Vec<u8> piece = AU_TRY(connection.read(65536, timeout_ms));
      if (piece.empty())
        return out;
      out += text_of(piece);
    }
  }

  auto count_of(StringView text, StringView what) -> usize
  {
    usize count = 0;
    for (usize at = text.find(what); at != StringView::npos; at = text.find(what, at + what.size()))
      ++count;
    return count;
  }

  // ---- Client and server together

  auto simple_requests() -> Result<void>
  {
    const WebServer server = AU_TRY(start());
    const WebClient client = AU_TRY(create_client());
    const WebResponse hello = AU_TRY(client.get(address_of(server, "/hello")));
    AU_TRY(expect(hello.head.status == 200 && hello.to_text() == "hello", "hello"));
    const WebResponse missing = AU_TRY(client.get(address_of(server, "/other?a=b#c")));
    AU_TRY(expect(missing.head.status == 404, "a 404 is no error"));
    const WebResponse echo = AU_TRY(client.post(address_of(server, "/echo"), "text/plain", bytes_of("ping")));
    AU_TRY(expect(echo.to_text() == "ping", "the body comes back"));

    Vec<HttpHeader> headers;
    headers.push_back(HttpHeader{String("x-test"), String("yes")});
    const WebResponse head = AU_TRY(client.send("DELETE", address_of(server, "/head"), headers));
    AU_TRY(expect(head.to_text() == "DELETE yes", "method and header"));
    const WebResponse who = AU_TRY(client.get(address_of(server, "/who")));
    AU_TRY(expect(who.to_text() == "plain 127.0.0.1 ", "who asks"));
    const WebResponse only_head = AU_TRY(client.send("HEAD", address_of(server, "/hello")));
    return expect(only_head.head.status == 200 && only_head.body.empty(), "HEAD has no body");
  }

  auto encrypted_requests() -> Result<void>
  {
    WebServerOptions options;
    options.tls = AU_TRY(tls_options());
    const WebServer server = AU_TRY(start(options));
    const WebClient client = AU_TRY(create_client());
    const WebResponse who = AU_TRY(client.get(address_of(server, "/who", "https")));
    AU_TRY(expect(who.to_text() == "tls 127.0.0.1 ", "it is encrypted"));
    const WebResponse large = AU_TRY(client.get(address_of(server, "/large", "https")));
    AU_TRY(expect(large.body.size() == 3000000, "a large answer"));
    const WebResponse echo = AU_TRY(client.post(address_of(server, "/echo", "https"), "a/b", large.body));
    AU_TRY(expect(echo.body == large.body, "a large request"));

    // The wrong protocol, and somebody that nobody knows.
    AU_TRY(expect(client.get(address_of(server, "/who")).is_err(), "HTTP to HTTPS"));
    const WebClient stranger = AU_TRY(WebClient::create());
    return expect_status(stranger.get(address_of(server, "/who", "https")), Status::ValidationFailed, "unknown root");
  }

  // Without a goodbye, a client cannot know that nothing is missing.
  auto encrypted_goodbye() -> Result<void>
  {
    WebServerOptions options;
    options.tls = AU_TRY(tls_options());
    const WebServer server = AU_TRY(start(options));
    TlsClientOptions for_client;
    for_client.roots_pem = AU_TRY(fixture("ca.crt"));
    const TlsClientContext context = AU_TRY(TlsClientContext::create(for_client));
    TlsSession session = AU_TRY(context.create_session("127.0.0.1"));
    const Connection connection = AU_TRY(connect_to(server));
    String all;
    bool has_asked = false;
    while (true)
    {
      std::array<u8, 4096> buffer{};
      const Option<usize> got = AU_TRY(session.read_into(buffer));
      if (got.has_value() && *got == 0)
        break; // The goodbye. A connection that is only cut would be an error.
      for (usize i = 0; i < got.value_or(0); ++i)
        all.push_back(static_cast<char>(buffer[i]));
      if (session.is_ready() && !has_asked)
      {
        has_asked = true;
        AU_TRY(session.write(bytes_of("GET /hello HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")));
      }
      if (session.wants().write)
      {
        AU_TRY(connection.write(session.get_output()));
        session.drop_output(session.get_output().size());
      }
      if (got.has_value())
        continue;
      const usize raw = AU_TRY(connection.read_into(buffer, 5000));
      if (raw == 0)
        session.feed_end();
      AU_TRY(session.feed(Span<const u8>(buffer).first(raw)));
    }
    return expect(all.ends_with("hello"), "the answer");
  }

  auto clients_with_names() -> Result<void>
  {
    WebServerOptions options;
    options.tls = AU_TRY(tls_options());
    options.tls->client_roots_pem = AU_TRY(fixture("ca.crt"));
    options.tls->client_names.push_back(String("127.0.0.1"));
    const WebServer server = AU_TRY(start(options));
    WebClientOptions for_client;
    for_client.tls.roots_pem = AU_TRY(fixture("ca.crt"));
    const WebClient without = AU_TRY(WebClient::create(for_client));
    AU_TRY(expect(without.get(address_of(server, "/who", "https")).is_err(), "no certificate"));
    for_client.tls.certificate = options.tls->certificate;
    const WebClient with = AU_TRY(WebClient::create(for_client));
    const WebResponse who = AU_TRY(with.get(address_of(server, "/who", "https")));
    return expect(who.to_text() == "tls 127.0.0.1 127.0.0.1", "the handler knows the name");
  }

  auto large_bodies() -> Result<void>
  {
    const WebServer server = AU_TRY(start());
    const WebClient client = AU_TRY(create_client());
    Vec<u8> body;
    for (usize i = 0; i < 5000000; ++i)
      body.push_back(static_cast<u8>(i * 31 + i / 253));
    const WebResponse echo = AU_TRY(client.post(address_of(server, "/echo"), "a/b", body));
    AU_TRY(expect(echo.body == body, "both directions"));
    body.resize(9000000);
    // The server says no before it has everything, and the client has to see that answer.
    const WebResponse refused = AU_TRY(client.post(address_of(server, "/echo"), "a/b", body));
    return expect(refused.head.status == 413, "too large");
  }

  auto wrong_addresses() -> Result<void>
  {
    const WebClient client = AU_TRY(create_client());
    for (const StringView url : {StringView("example.com"), StringView("http://"), StringView("http:///a"),
                                 StringView("http://a:0/"), StringView("http://a:/"), StringView("http://a:65536/"),
                                 StringView("http://a:-1/"), StringView("http://[::1"), StringView("http://[::1]x/"),
                                 StringView("http://a b/"), StringView("http://bank.example@evil.example/"),
                                 StringView("http://a/\r\nX: y"), StringView("http://[127.0.0.1]/")})
    {
      const auto result = client.get(url);
      if (result.is_ok() || (result.unwrap_err().status() != Status::InvalidArgument &&
                             result.unwrap_err().status() != Status::ParseError))
        return fail("'{}' is no address", url);
    }
    AU_TRY(expect_status(client.get("ftp://a/"), Status::Unsupported, "another protocol"));
    Vec<HttpHeader> headers;
    headers.push_back(HttpHeader{String("hOST"), String("other")});
    return expect_status(client.send("GET", "http://127.0.0.1/", headers), Status::InvalidArgument, "a second Host");
  }

  auto slow_server() -> Result<void>
  {
    const WebServer server = AU_TRY(start());
    WebClientOptions options;
    options.timeout_ms = 100;
    const WebClient client = AU_TRY(WebClient::create(options));
    AU_TRY(expect_status(client.get(address_of(server, "/slow")), Status::Timeout, "too slow"));

    // It accepts, and says nothing. Then it goes.
    const Listener listener = AU_TRY(Listener::listen(Endpoint{IpAddress::loopback(AddressFamily::V4), 0}));
    const Endpoint at = AU_TRY(listener.get_local_endpoint());
    AU_TRY(expect_status(client.get(String::format("http://{}/", at.to_string())), Status::Timeout, "silence"));
    return {};
  }

  auto lost_answer() -> Result<void>
  {
    for (const StringView answer : {StringView(""), StringView("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf")})
    {
      Listener listener = AU_TRY(Listener::listen(Endpoint{IpAddress::loopback(AddressFamily::V4), 0}));
      const Endpoint at = AU_TRY(listener.get_local_endpoint());
      const JThread cutting = AU_TRY(JThread::create(
          [](Listener from, String text) {
            const auto connection = from.accept(5000);
            if (connection.is_err())
              return;
            AU_UNUSED(connection->read(1000, 5000));
            AU_UNUSED(connection->write(bytes_of(text)));
          },
          std::move(listener), String(answer)));
      const WebClient client = AU_TRY(create_client());
      const auto result = client.get(String::format("http://{}/", at.to_string()));
      AU_TRY(expect(result.is_err() && result.unwrap_err().status() != Status::Timeout, "half an answer is an error"));
    }
    return {};
  }

  // ---- The server alone

  auto one_connection() -> Result<void>
  {
    const WebServer server = AU_TRY(start());
    const Connection connection = AU_TRY(connect_to(server));
    // Three at once. The answers have to come in the same order.
    AU_TRY(connection.write(bytes_of("GET /slow HTTP/1.1\r\nHost: a\r\n\r\n"
                                     "POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\n\r\nsecond"
                                     "GET /hello HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")));
    const String all = AU_TRY(read_all(connection));
    const usize first = all.find("slow");
    const usize second = all.find("second");
    const usize third = all.find("hello");
    AU_TRY(expect(count_of(all, "HTTP/1.1 200 OK\r\n") == 3, "three answers"));
    return expect(first < second && second < third && third != String::npos, "in their order");
  }

  auto bad_requests() -> Result<void>
  {
    const WebServer server = AU_TRY(start());
    const Connection connection = AU_TRY(connect_to(server));
    AU_TRY(connection.write(bytes_of("GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n")));
    const u64 begin = time::monotonic_ns();
    const String all = AU_TRY(read_all(connection));
    AU_TRY(expect(time::monotonic_ns() - begin < u64{1000} * 1000000, "and the end at once"));
    AU_TRY(expect(all.starts_with("HTTP/1.1 400 "), "a 400"));
    AU_TRY(expect(count_of(all, "HTTP/1.1") == 1, "only one"));

    // A handler that would let somebody write headers.
    const WebClient client = AU_TRY(create_client());
    const WebResponse split = AU_TRY(client.get(address_of(server, "/split")));
    AU_TRY(expect(split.head.status == 500 && !split.head.find_header("Set-Cookie").has_value(), "a 500"));
    return expect(AU_TRY(client.get(address_of(server, "/hello"))).head.status == 200, "the server goes on");
  }

  auto waiting_for_permission() -> Result<void>
  {
    const WebServer server = AU_TRY(start());
    const Connection connection = AU_TRY(connect_to(server));
    AU_TRY(connection.write(bytes_of("POST /echo HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 4\r\n"
                                     "Expect: 100-continue\r\n\r\n")));
    const String permission = text_of(AU_TRY(connection.read(1000, 5000)));
    AU_TRY(expect(permission.starts_with("HTTP/1.1 100 "), "it may go on"));
    AU_TRY(connection.write(bytes_of("body")));
    return expect(AU_TRY(read_all(connection)).ends_with("\r\n\r\nbody"), "and gets its answer");
  }

  auto half_closed_client() -> Result<void>
  {
    const WebServer server = AU_TRY(start());
    const Connection connection = AU_TRY(connect_to(server));
    AU_TRY(connection.write(bytes_of("GET /slow HTTP/1.1\r\nHost: a\r\n\r\n")));
    AU_TRY(connection.finish_writing());
    return expect(AU_TRY(read_all(connection)).ends_with("slow"), "it still gets its answer");
  }

  auto time_limits() -> Result<void>
  {
    WebServerOptions options;
    options.request_timeout_ms = 300;
    options.idle_timeout_ms = 300;
    const WebServer server = AU_TRY(start(options));
    // One that says nothing, one that is very slow, and one that is done but stays.
    const Connection silent = AU_TRY(connect_to(server));
    const Connection slow = AU_TRY(connect_to(server));
    const Connection done = AU_TRY(connect_to(server));
    AU_TRY(done.write(bytes_of("GET /hello HTTP/1.1\r\nHost: a\r\n\r\n")));
    const u64 begin = time::monotonic_ns();
    bool is_closed = false;
    for (int i = 0; i < 40 && !is_closed; ++i)
    {
      is_closed = slow.write(bytes_of("G")).is_err();
      std::array<u8, 100> buffer{};
      const auto got = slow.try_read_into(buffer);
      is_closed = is_closed || got.is_err() || (got->has_value() && **got == 0);
      time::sleep_ms(50);
    }
    AU_TRY(expect(is_closed, "single bytes do not help"));
    AU_TRY(expect(AU_TRY(read_all(silent)).empty(), "silence ends"));
    AU_TRY(expect(AU_TRY(read_all(done)).ends_with("hello"), "waiting ends"));
    return expect(time::monotonic_ns() - begin < u64{2500} * 1000000, "soon");
  }

  auto slow_reader() -> Result<void>
  {
    WebServerOptions options;
    options.request_timeout_ms = 200;
    options.threads = 1;
    const WebServer server = AU_TRY(start(options));
    // It asks for much and reads nothing. Others must not have to wait for it.
    const Connection lazy = AU_TRY(connect_to(server));
    AU_TRY(lazy.write(bytes_of("GET /large HTTP/1.1\r\nHost: a\r\n\r\n")));
    time::sleep_ms(50);
    const WebClient client = AU_TRY(create_client());
    const u64 begin = time::monotonic_ns();
    for (int i = 0; i < 10; ++i)
      AU_TRY(client.get(address_of(server, "/hello")));
    return expect(time::monotonic_ns() - begin < u64{1000} * 1000000, "others are served");
  }

  auto full_server() -> Result<void>
  {
    WebServerOptions options;
    options.max_connections = 2;
    options.idle_timeout_ms = 300;
    options.request_timeout_ms = 300;
    const WebServer server = AU_TRY(start(options));
    const u64 begin = time::monotonic_ns();
    const Connection one = AU_TRY(connect_to(server));
    const Connection two = AU_TRY(connect_to(server));
    time::sleep_ms(50);
    const WebClient client = AU_TRY(create_client());
    AU_TRY(expect(AU_TRY(client.get(address_of(server, "/hello"))).to_text() == "hello", "its turn comes"));
    return expect(time::monotonic_ns() - begin >= u64{290} * 1000000, "but it had to wait");
  }

  auto many_clients() -> Result<void>
  {
    WebServerOptions options;
    options.tls = AU_TRY(tls_options());
    const WebServer server = AU_TRY(start(options));
    auto wrong = make_arc<Mutex<u32>>(0U);
    {
      Vec<JThread> threads;
      for (int i = 0; i < 8; ++i)
        threads.push_back(AU_TRY(JThread::create(
            [](Arc<Mutex<u32>> bad, String url) {
              const auto client = create_client();
              for (int k = 0; k < 20; ++k)
              {
                const String text = String::format("{} of many", k);
                const auto got = client.is_ok() ? client->post(url, "a/b", bytes_of(text)) : fail("no client");
                if (got.is_ok() && got->to_text() == text)
                  continue;
                *bad->lock() += 1;
                auxid::get_thread_logger().error("{}", got.is_ok() ? got->to_text() : got.unwrap_err().describe());
              }
            },
            wrong, address_of(server, "/echo", "https"))));
    }
    const u32 count = *wrong->lock();
    return expect(count == 0, "each gets its own answer");
  }

  auto own_handlers() -> Result<void>
  {
    WebServerOptions options;
    options.threads = 1;
    const WebServer server = AU_TRY(start(options));
    const WebClient client = AU_TRY(create_client());
    AU_TRY(client.get(address_of(server, "/count")));
    AU_TRY(expect(AU_TRY(client.get(address_of(server, "/count"))).to_text() == "2", "a handler keeps its state"));
    options.threads = 0;
    return expect_status(start(options), Status::InvalidArgument, "nobody who works");
  }

  auto clean_stop() -> Result<void>
  {
    WebServer server = AU_TRY(start());
    const Connection busy = AU_TRY(connect_to(server));
    const Connection idle = AU_TRY(connect_to(server));
    AU_TRY(busy.write(bytes_of("GET /slow HTTP/1.1\r\nHost: a\r\n\r\n")));
    time::sleep_ms(100);
    const u64 begin = time::monotonic_ns();
    const Endpoint at = server.get_local_endpoint();
    server.stop(5000);
    AU_TRY(expect(AU_TRY(read_all(busy)).ends_with("slow"), "the last answer arrives"));
    AU_TRY(expect(AU_TRY(read_all(idle)).empty(), "the others are closed"));
    AU_TRY(expect(time::monotonic_ns() - begin < u64{4000} * 1000000, "it does not wait longer than it has to"));
    ConnectOptions options;
    options.timeout_ms = 500;
    AU_TRY(expect(Connection::connect(at, options).is_err(), "nobody listens"));
    server.stop(0); // Twice is fine.

    // Its end is a stop too, and a move takes the server along.
    WebServer first = AU_TRY(start());
    const WebServer second = std::move(first);
    const WebClient client = AU_TRY(create_client());
    return expect(AU_TRY(client.get(address_of(second, "/hello"))).head.status == 200, "moved");
  }

  struct Test
  {
    StringView AU_IN(static) name;
    auto (*run)() -> Result<void>;
  };

  constexpr std::array TESTS{
      Test{"simple requests", simple_requests},
      Test{"encrypted requests", encrypted_requests},
      Test{"encrypted goodbye", encrypted_goodbye},
      Test{"clients with names", clients_with_names},
      Test{"large bodies", large_bodies},
      Test{"wrong addresses", wrong_addresses},
      Test{"slow server", slow_server},
      Test{"lost answer", lost_answer},
      Test{"one connection", one_connection},
      Test{"bad requests", bad_requests},
      Test{"waiting for permission", waiting_for_permission},
      Test{"half-closed client", half_closed_client},
      Test{"time limits", time_limits},
      Test{"slow reader", slow_reader},
      Test{"full server", full_server},
      Test{"many clients", many_clients},
      Test{"own handlers", own_handlers},
      Test{"clean stop", clean_stop},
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
    const u64 begin = time::monotonic_ns();
    const auto result = one.run();
    auxid::get_thread_logger().info("{} ({} ms)", one.name, (time::monotonic_ns() - begin) / 1000000);
    if (result.is_ok())
      continue;
    ++failed;
    auxid::get_thread_logger().error("{}: {}", one.name, result.unwrap_err().describe());
  }
  auxid::get_thread_logger().info("{} tests, {} failed", TESTS.size(), failed);
  return failed == 0 ? 0 : 1;
}

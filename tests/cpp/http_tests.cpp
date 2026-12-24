// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

#include <auxid/macros.hpp>

#include <array>
#include <utility>

import auxid;
import auxid.test;
import ianet;
import ianet.http;

#include "helpers.hpp"

using namespace au;
using namespace ianet;
using namespace helpers;

namespace
{
  struct HttpPair
  {
    HttpConnection client;
    HttpConnection server;
  };

  auto connect_http(Context &ctx) -> Result<HttpPair>
  {
    AU_TRY_VAR(pair, connect_pair(ctx));
    HttpPair http;
    http.client = make_box<HttpConnection_T>();
    http.client->conn = std::move(pair.client);
    http.server = make_box<HttpConnection_T>();
    http.server->conn = std::move(pair.server);
    return http;
  }

  auto send_raw(HttpConnection &from, StringView text) -> Result<void>
  {
    if (!from)
      return fail("no connection");
    return send_text(from->conn, text);
  }

  // What the server makes of this text, which ends there.
  auto request_from(StringView text) -> Result<HttpRequest>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(pair, connect_http(ctx));
    AU_TRY_DISCARD(send_raw(pair.client, text));
    pair.client.reset();
    return http_connection_receive_request(pair.server);
  }

  auto response_from(StringView text) -> Result<HttpResponse>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(pair, connect_http(ctx));
    AU_TRY_DISCARD(send_raw(pair.server, text));
    pair.server.reset();
    return http_connection_receive_response(pair.client);
  }

  auto post(StringView path, StringView body) -> HttpRequest
  {
    HttpRequest req;
    req.method = "POST";
    req.path = String(path);
    req.headers.push_back({"Content-Type", "text/plain"});
    for (const char c : body)
      req.body.push_back(static_cast<u8>(c));
    return req;
  }

  auto ping_pong() -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    HttpServer server;
    u16 port = FIRST_PORT;
    for (; !server && port < FIRST_PORT + PORTS; ++port)
      if (auto made = create_http_server(ctx, port); made.is_ok())
        server = std::move(made.unwrap());
    AU_TRY_VAR(client, create_http_client(ctx));
    AU_TRY_VAR(a, http_client_connect(client, "127.0.0.1", static_cast<u16>(port - 1)));
    AU_TRY_VAR(b, http_server_accept(server));

    AU_TRY_DISCARD(http_connection_send_request(a, post("/ping", "ping")));
    AU_TRY_VAR(req, http_connection_receive_request(b));
    AU_TRY_DISCARD(expect(req.method == "POST" && req.path == "/ping" && req.minor_version == 1, "the first line"));
    AU_TRY_DISCARD(expect(to_text(req.body) == "ping", "the body of the request"));

    HttpResponse res;
    res.status_message = "OK";
    res.body = std::move(req.body);
    AU_TRY_DISCARD(http_connection_send_response(b, res));
    AU_TRY_VAR(got, http_connection_receive_response(a));
    AU_TRY_DISCARD(expect(got.status_code == 200 && got.status_message == "OK", "the status"));
    return expect(to_text(got.body) == "ping", "the body of the response");
  }

  auto content_length_is_checked() -> Result<void>
  {
    constexpr std::array<StringView, 9> bad = {"Content-Length:\r\n",
                                               "Content-Length: abc\r\n",
                                               "Content-Length: 4abc\r\n",
                                               "Content-Length: -1\r\n",
                                               "Content-Length: +4\r\n",
                                               "Content-Length: 0x4\r\n",
                                               "Content-Length: 4, 4\r\n",
                                               "content-length: 99999999999999999999999999\r\n",
                                               "Content-Length: 4\r\nContent-Length: 5\r\n"};
    for (const StringView headers : bad)
    {
      AU_TRY_DISCARD(
          expect_error(request_from(String::format("POST /ping HTTP/1.1\r\n{}\r\nping", headers)), "Content-Length"));
      AU_TRY_DISCARD(
          expect_error(response_from(String::format("HTTP/1.1 200 OK\r\n{}\r\npong", headers)), "Content-Length"));
    }
    constexpr std::array<StringView, 3> good = {"Content-Length: 4\r\n", "CONTENT-LENGTH:  0004 \t\r\n",
                                                "Content-Length: 4\r\nContent-Length: 4\r\n"};
    for (const StringView headers : good)
    {
      AU_TRY_VAR(req, request_from(String::format("POST /ping HTTP/1.1\r\n{}\r\nping", headers)));
      AU_TRY_DISCARD(expect(to_text(req.body) == "ping", headers));
      AU_TRY_VAR(res, response_from(String::format("HTTP/1.1 200 OK\r\n{}\r\npong", headers)));
      AU_TRY_DISCARD(expect(to_text(res.body) == "pong", headers));
    }
    // More than any memory could hold.
    return expect_error(request_from("POST / HTTP/1.1\r\nContent-Length: 18446744073709551615\r\n\r\nping"),
                        "closed by peer");
  }

  auto large_body() -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(pair, connect_http(ctx));
    constexpr usize SIZE = 300'001;
    HttpRequest req = post("/upload", "");
    for (usize i = 0; i < SIZE; ++i)
      req.body.push_back(static_cast<u8>(i % 251));
    // It does not fit into the buffers of the system, so somebody else has to send it.
    AU_TRY_VAR(sender,
               Thread::create([](HttpConnection to,
                                 const HttpRequest &what) { AU_UNUSED(http_connection_send_request(to, what)); },
                              std::move(pair.client), std::move(req)));
    const auto got = http_connection_receive_request(pair.server);
    sender.join();
    if (got.is_err())
      return fail("{}", got.unwrap_err().describe());
    const Vec<u8> &body = got.unwrap().body;
    bool same = body.size() == SIZE;
    for (usize i = 0; same && i < SIZE; ++i)
      same = body[i] == static_cast<u8>(i % 251);
    return expect(same, "the body arrives unchanged");
  }

  // The second one comes together with the first, and must not get lost or end up in its body.
  auto requests_in_a_row() -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(pair, connect_http(ctx));
    AU_TRY_DISCARD(send_raw(pair.client, "POST /a HTTP/1.1\r\nContent-Length: 3\r\n\r\noneGET /b HTTP/1.1\r\n\r\n"
                                         "POST /c HTTP/1.1\r\nContent-Length: 5\r\n\r\nth"));
    AU_TRY_VAR(a, http_connection_receive_request(pair.server));
    AU_TRY_DISCARD(expect(a.path == "/a" && to_text(a.body) == "one", "the first request"));
    AU_TRY_VAR(b, http_connection_receive_request(pair.server));
    AU_TRY_DISCARD(expect(b.path == "/b" && b.body.empty(), "the second request"));
    AU_TRY_DISCARD(send_raw(pair.client, "ree"));
    AU_TRY_VAR(c, http_connection_receive_request(pair.server));
    return expect(c.path == "/c" && to_text(c.body) == "three", "the third request");
  }

  auto headers_have_a_limit() -> Result<void>
  {
    String text("GET / HTTP/1.1\r\nX: ");
    constexpr usize TOO_LARGE = 70'000;
    for (usize i = 0; i < TOO_LARGE; ++i)
      text.push_back('x');
    return expect_error(request_from(text), "too large");
  }

  auto refuses_unclear_messages() -> Result<void>
  {
    AU_TRY_DISCARD(
        expect_error(request_from("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nping\r\n0\r\n\r\n"),
                     "Transfer-Encoding"));
    AU_TRY_DISCARD(expect_error(request_from("GET / HTTP/1.1\r\nA: b\r\n c\r\n\r\n"), "several lines"));
    AU_TRY_DISCARD(expect_error(request_from("nonsense\r\n\r\n"), "failed to parse"));
    return expect_error(response_from("HTTP/1.1 200"), "closed by peer");
  }

  // Text from a user must not become a header, or a request of its own.
  auto refuses_line_breaks() -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(pair, connect_http(ctx));
    AU_TRY_DISCARD(expect_error(http_connection_send_request(pair.client, post("/a\r\nX: y", "")), "not allowed"));
    AU_TRY_DISCARD(expect_error(http_connection_send_request(pair.client, post("/a b", "")), "not allowed"));
    HttpRequest req = post("/", "");
    req.headers.push_back({"X", "a\r\nY: b"});
    AU_TRY_DISCARD(expect_error(http_connection_send_request(pair.client, req), "not allowed"));
    HttpRequest named = post("/", "");
    named.headers.push_back({"X: a\r\nY", "b"});
    AU_TRY_DISCARD(expect_error(http_connection_send_request(pair.client, named), "not allowed"));
    HttpResponse res;
    res.status_message = "OK\r\nX: y";
    return expect_error(http_connection_send_response(pair.server, res), "not allowed");
  }

  struct HttpBlock final : test::Block
  {
    [[nodiscard]] auto get_name() const -> const char * override
    {
      return "ianet::http";
    }

    auto declare_tests() -> void override
    {
      add_test("ping_pong", [this]() -> bool { return finish(*this, ping_pong()); });
      add_test("content_length_is_checked", [this]() -> bool { return finish(*this, content_length_is_checked()); });
      add_test("large_body", [this]() -> bool { return finish(*this, large_body()); });
      add_test("requests_in_a_row", [this]() -> bool { return finish(*this, requests_in_a_row()); });
      add_test("headers_have_a_limit", [this]() -> bool { return finish(*this, headers_have_a_limit()); });
      add_test("refuses_unclear_messages", [this]() -> bool { return finish(*this, refuses_unclear_messages()); });
      add_test("refuses_line_breaks", [this]() -> bool { return finish(*this, refuses_line_breaks()); });
    }
  };

  // SAFETY: only adds to a list that is made when it is first used, so the order of globals does not matter.
  AU_UNSAFE const test::AutoRegister<HttpBlock> _registered;
} // namespace

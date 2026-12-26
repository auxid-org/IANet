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
import ianet.http;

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

  auto expect_text(StringView got, StringView expected, StringView what) -> Result<void>
  {
    if (got != expected)
      return fail("{}: expected '{}', and got '{}'", what, expected, got);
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

  auto to_bytes(StringView text) -> Vec<u8>
  {
    Vec<u8> out;
    for (const char c : text)
      out.push_back(static_cast<u8>(c));
    return out;
  }

  auto to_text(Span<const u8> bytes) -> String
  {
    String text;
    for (const u8 b : bytes)
      text.push_back(static_cast<char>(b));
    return text;
  }

  template<typename C> auto take_output(C &connection) -> String
  {
    String text = to_text(connection.get_output());
    connection.drop_output(text.size());
    return text;
  }

  template<typename C> auto feed(C &connection, StringView text) -> void
  {
    connection.feed(to_bytes(text));
  }

  template<typename C> auto skip_events(C &connection, int count) -> Result<void>
  {
    for (int i = 0; i < count; ++i)
    {
      const auto event = AU_TRY(connection.next());
      AU_TRY(expect(event.has_value(), "something came"));
    }
    return {};
  }

  // What came, as a text that is easy to compare. Pieces of a body are put together.
  auto put_headers(String &out, Span<const HttpHeader> headers) -> void
  {
    for (const HttpHeader &header : headers)
      out += String::format(" [{}={}]", header.name, header.value);
  }

  struct Heard
  {
    String text;
    String body;

    auto put(const HttpRequestEvent &event) -> void
    {
      if (event.kind == HttpRequestEventKind::Head)
      {
        text += String::format("{} {} 1.{}", event.request.method, event.request.target, event.request.minor_version);
        put_headers(text, event.request.headers);
        if (event.expects_continue)
          text += " expects";
      }
      put_rest(event.kind == HttpRequestEventKind::End, event.body, event.trailers);
    }

    auto put(const HttpResponseEvent &event) -> void
    {
      if (event.kind == HttpResponseEventKind::Head || event.kind == HttpResponseEventKind::Interim)
      {
        text +=
            String::format("{} '{}' 1.{}", event.response.status, event.response.reason, event.response.minor_version);
        put_headers(text, event.response.headers);
        if (event.kind == HttpResponseEventKind::Interim)
          text += ";";
      }
      put_rest(event.kind == HttpResponseEventKind::End, event.body, event.trailers);
    }

private:
    auto put_rest(bool is_end, Span<const u8> piece, Span<const HttpHeader> trailers) -> void
    {
      body += to_text(piece);
      if (!is_end)
        return;
      text += String::format(" '{}'", body);
      put_headers(text, trailers);
      text += ";";
      body = String();
    }
  };

  // Gives a server all of the text, or one byte after the other, and answers each request. A refusal ends in "!400".
  auto hear(StringView text, bool in_bytes, const HttpLimits &limits = {}) -> String
  {
    HttpServerConnection server(limits);
    Heard heard;
    const Vec<u8> bytes = to_bytes(text);
    const usize step = in_bytes ? 1 : (bytes.empty() ? 1 : bytes.size());
    for (usize at = 0; at < bytes.size(); at += step)
    {
      server.feed(Span<const u8>(bytes).subspan(at, step));
      while (true)
      {
        const auto event = server.next();
        if (event.is_err())
          return String::format("{}!{}", heard.text, server.get_refusal_status());
        if (!event->has_value())
          break;
        heard.put(**event);
        if ((*event)->kind == HttpRequestEventKind::End && server.respond({}).is_err())
          return "the server could not answer";
      }
    }
    return heard.text;
  }

  struct Case
  {
    StringView AU_IN(static) sent;
    StringView AU_IN(static) heard;
  };

  // ---- Requests

  constexpr std::array REQUESTS{
      Case{"GET / HTTP/1.1\r\nHost: a\r\n\r\n", "GET / 1.1 [Host=a] '';"},
      Case{"GET /a?b=%20c HTTP/1.1\r\nhOST:a\r\nX:  \t b c \t \r\nY:\r\n\r\n",
           "GET /a?b=%20c 1.1 [hOST=a] [X=b c] [Y=] '';"},
      Case{"\r\nGET / HTTP/1.0\r\n\r\n", "GET / 1.0 '';"},
      Case{"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc",
           "POST / 1.1 [Host=a] [Content-Length=3] 'abc';"},
      Case{"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n", "POST / 1.1 [Host=a] [Content-Length=0] '';"},
      Case{"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: "
           "Chunked\r\n\r\n3\r\nabc\r\nA;x=\"y\"\r\n0123456789\r\n0\r\n\r\n",
           "POST / 1.1 [Host=a] [Transfer-Encoding=Chunked] 'abc0123456789';"},
      Case{"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nT: 1\r\n\r\n",
           "POST / 1.1 [Host=a] [Transfer-Encoding=chunked] '' [T=1];"},
      Case{"GET /1 HTTP/1.1\r\nHost: a\r\n\r\nGET /2 HTTP/1.1\r\nHost: a\r\n\r\n",
           "GET /1 1.1 [Host=a] '';GET /2 1.1 [Host=a] '';"},
      Case{"POST /1 HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nxyGET /2 HTTP/1.1\r\nHost: a\r\n\r\n",
           "POST /1 1.1 [Host=a] [Content-Length=2] 'xy';GET /2 1.1 [Host=a] '';"},
      Case{"GET /1 HTTP/1.1\r\nHost: a\r\nConnection: x, Close\r\n\r\nGET /2 HTTP/1.1\r\nHost: a\r\n\r\n",
           "GET /1 1.1 [Host=a] [Connection=x, Close] '';"},
      Case{"GET /1 HTTP/1.0\r\n\r\nGET /2 HTTP/1.0\r\n\r\n", "GET /1 1.0 '';"},
      Case{"PUT / HTTP/1.1\r\nHost: a\r\nExpect: 100-Continue\r\nContent-Length: 1\r\n\r\nx",
           "PUT / 1.1 [Host=a] [Expect=100-Continue] [Content-Length=1] expects 'x';"},
      Case{"GET / HTTP/1.1\r\nHost: a\r\nX: \xC3\xA4\r\n\r\n", "GET / 1.1 [Host=a] [X=\xC3\xA4] '';"},
  };

  constexpr std::array REFUSED{
      // The first line
      Case{"GET /\r\n\r\n", "!400"},
      Case{"GET / HTTP/1.1 \r\nHost: a\r\n\r\n", "!400"},
      Case{"GET  / HTTP/1.1\r\nHost: a\r\n\r\n", "!400"},
      Case{" GET / HTTP/1.1\r\nHost: a\r\n\r\n", "!400"},
      Case{"G(T / HTTP/1.1\r\nHost: a\r\n\r\n", "!400"},
      Case{"GET /\t HTTP/1.1\r\nHost: a\r\n\r\n", "!400"},
      Case{"GET /\xC3\xA4 HTTP/1.1\r\nHost: a\r\n\r\n", "!400"},
      Case{"GET / HTTP/2.0\r\nHost: a\r\n\r\n", "!505"},
      Case{"GET / HTTP/1.10\r\nHost: a\r\n\r\n", "!505"},
      Case{"GET / http/1.1\r\nHost: a\r\n\r\n", "!400"},
      Case{"\r\n\r\n\r\nGET / HTTP/1.0\r\n\r\n", "!400"},
      Case{"\x16\x03\x01\x02\n", "!400"},
      // Ends of lines
      Case{"GET / HTTP/1.1\nHost: a\n\n", "!400"},
      Case{"GET / HTTP/1.1\r\nHost: a\nX: b\r\n\r\n", "!400"},
      Case{"GET / HTTP/1.1\r\nHost: a\rX: b\r\n\r\n", "!400"},
      // Headers
      Case{"GET / HTTP/1.1\r\nHost : a\r\n\r\n", "!400"},
      Case{"GET / HTTP/1.1\r\nHost: a\r\n X: b\r\n\r\n", "!400"},
      Case{"GET / HTTP/1.1\r\nHost: a\r\n: b\r\n\r\n", "!400"},
      Case{"GET / HTTP/1.1\r\nHost: a\r\nX\r\n\r\n", "!400"},
      Case{"GET / HTTP/1.1\r\nHost: a\r\nX: a\x01\r\n\r\n", "!400"},
      Case{"GET / HTTP/1.1\r\nHost: a\r\nX: a\x7F\r\n\r\n", "!400"},
      Case{"GET / HTTP/1.1\r\n\r\n", "!400"},
      Case{"GET / HTTP/1.1\r\nHost: a\r\nHost: a\r\n\r\n", "!400"},
      Case{"GET / HTTP/1.1\r\nHost: a\r\nExpect: tea\r\n\r\n", "!417"},
      // Two ways to read the length
      Case{"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab", "!400"},
      Case{"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na", "!400"},
      Case{"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1, 1\r\n\r\na", "!400"},
      Case{"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +1\r\n\r\na", "!400"},
      Case{"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\na", "!400"},
      Case{"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0x1\r\n\r\na", "!400"},
      Case{"POST / HTTP/1.1\r\nHost: a\r\nContent-Length:\r\n\r\na", "!400"},
      Case{"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 18446744073709551617\r\n\r\na", "!400"},
      Case{"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "!400"},
      Case{"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "!400"},
      Case{"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", "!501"},
      Case{"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
           "!501"},
      Case{"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n", "!501"},
      Case{"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding:\r\n\r\n0\r\n\r\n", "!501"},
  };

  constexpr std::array BAD_CHUNKS{
      StringView("\r\n"),
      StringView("x\r\n"),
      StringView("-1\r\n"),
      StringView("+1\r\n"),
      StringView("0x1\r\n"),
      StringView(" 1\r\n"),
      StringView("1\na\r\n"),
      StringView("1\r\nab\r\n"),
      StringView("1\r\na\n\n"),
      StringView("1 1\r\na\r\n"),
      StringView(";x\r\n"),
      StringView("10000000000000000\r\n"),
      StringView("1;\x01\r\na\r\n"),
      StringView("0\r\nT : 1\r\n\r\n"),
  };

  auto requests() -> Result<void>
  {
    for (const Case &one : REQUESTS)
    {
      AU_TRY(expect_text(hear(one.sent, false), one.heard, "at once"));
      AU_TRY(expect_text(hear(one.sent, true), one.heard, "byte by byte"));
    }
    return {};
  }

  auto refused_requests() -> Result<void>
  {
    for (const Case &one : REFUSED)
    {
      AU_TRY(expect_text(hear(one.sent, false), one.heard, one.sent));
      AU_TRY(expect_text(hear(one.sent, true), one.heard, one.sent));
    }
    return {};
  }

  auto refused_chunks() -> Result<void>
  {
    for (const StringView chunk : BAD_CHUNKS)
    {
      String text("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n");
      text += chunk;
      for (const bool in_bytes : {false, true})
      {
        const String heard = hear(text, in_bytes);
        if (!heard.ends_with("!400"))
          return fail("'{}' gave '{}'", chunk, heard);
      }
    }
    return {};
  }

  auto repeat(StringView text, usize times) -> String
  {
    String out;
    for (usize i = 0; i < times; ++i)
      out += text;
    return out;
  }

  auto limits_hold() -> Result<void>
  {
    HttpLimits limits;
    limits.max_head_size = 200;
    limits.max_headers = 3;
    limits.max_body_size = 10;
    const String head("POST / HTTP/1.1\r\nHost: a\r\n");
    for (const bool in_bytes : {false, true})
    {
      // A line without an end, many lines, and many headers.
      AU_TRY(expect_text(hear(repeat("a", 300), in_bytes, limits), "!431", "the first line"));
      AU_TRY(expect_text(hear(head + "X: " + repeat("a", 200), in_bytes, limits), "!431", "one header"));
      AU_TRY(expect_text(hear(head + repeat("X: 1\r\n", 3) + "\r\n", in_bytes, limits), "!431", "many headers"));
      AU_TRY(expect_text(hear(head + repeat("X: " + repeat("a", 90) + "\r\n", 2), in_bytes, limits), "!431",
                         "all headers together"));
      AU_TRY(expect_text(hear(head + "Content-Length: 11\r\n\r\n", in_bytes, limits), "!413", "the length"));
      const String chunked = head + "Transfer-Encoding: chunked\r\n\r\n";
      AU_TRY(expect(hear(chunked + "a\r\n0123456789\r\n0\r\n\r\n", in_bytes, limits).ends_with("'0123456789';"),
                    "a body that just fits"));
      AU_TRY(expect(hear(chunked + "b\r\n", in_bytes, limits).ends_with("!413"), "one chunk"));
      AU_TRY(expect(hear(chunked + "a\r\n0123456789\r\n1\r\n", in_bytes, limits).ends_with("!413"), "two chunks"));
      AU_TRY(expect(hear(chunked + "ffffffffffffffff\r\n", in_bytes, limits).ends_with("!413"), "the largest chunk"));
      AU_TRY(expect(hear(chunked + "1;" + repeat("a", 300), in_bytes, limits).ends_with("!400"), "an extension"));
      AU_TRY(expect(hear(chunked + "0\r\n" + repeat("X: 1\r\n", 4), in_bytes, limits).ends_with("!431"), "trailers"));
    }
    return {};
  }

  auto many_small_pieces_cost_little() -> Result<void>
  {
    // A large body in small chunks, all at once: the reader must not move all of it for each of them.
    String text("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n");
    constexpr usize CHUNKS = 200000;
    text += repeat("2\r\nab\r\n", CHUNKS);
    text += "0\r\n\r\n";
    return expect(hear(text, false).size() > CHUNKS * 2, "all of it came");
  }

  // ---- The server's answers

  constexpr StringView GET{"GET / HTTP/1.1\r\nHost: a\r\n\r\n"};

  // The server has heard all of this request.
  auto server_after(StringView text) -> Result<HttpServerConnection>
  {
    HttpServerConnection server;
    feed(server, text);
    while (AU_TRY(server.next()).has_value())
    {
    }
    return server;
  }

  auto answers() -> Result<void>
  {
    HttpServerConnection server = AU_TRY(server_after(GET));
    HttpResponse response;
    response.headers.push_back(HttpHeader{String("X"), String("1")});
    AU_TRY(server.respond(response, to_bytes("hi")));
    AU_TRY(expect_text(take_output(server), "HTTP/1.1 200 OK\r\nX: 1\r\nContent-Length: 2\r\n\r\nhi", "a whole one"));
    AU_TRY(expect(server.wants().read && !server.wants().write && !server.wants().close, "it goes on"));

    feed(server, GET);
    AU_TRY(expect(AU_TRY(server.next()).has_value(), "the next request"));
    response.status = 404;
    response.headers.clear();
    AU_TRY(server.send_head(response, {}));
    AU_TRY(server.send_body(to_bytes("abc")));
    AU_TRY(server.send_body({}));
    AU_TRY(server.send_body(to_bytes("0123456789abcdef")));
    AU_TRY(server.finish_body());
    return expect_text(take_output(server),
                       "HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n10\r\n0123456789abcdef"
                       "\r\n0\r\n\r\n",
                       "chunks");
  }

  auto answers_without_a_body() -> Result<void>
  {
    HttpServerConnection head = AU_TRY(server_after("HEAD / HTTP/1.1\r\nHost: a\r\n\r\n"));
    AU_TRY(head.respond({}, to_bytes("hello")));
    AU_TRY(expect_text(take_output(head), "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", "HEAD"));
    AU_TRY(expect(head.wants().read, "it goes on after a HEAD"));

    HttpResponse response;
    response.status = 204;
    HttpServerConnection empty = AU_TRY(server_after(GET));
    AU_TRY(expect_status(empty.respond(response, to_bytes("x")), Status::InvalidArgument, "204 with a body"));
    AU_TRY(empty.respond(response));
    return expect_text(take_output(empty), "HTTP/1.1 204 No Content\r\n\r\n", "204");
  }

  auto answers_to_old_clients() -> Result<void>
  {
    HttpServerConnection server = AU_TRY(server_after("GET / HTTP/1.0\r\n\r\n"));
    AU_TRY(server.send_head({}, {}));
    AU_TRY(server.send_body(to_bytes("abc")));
    AU_TRY(expect(!server.wants().close, "not yet"));
    AU_TRY(server.finish_body());
    AU_TRY(expect(server.wants().write && !server.wants().close && !server.wants().read, "first the output"));
    AU_TRY(expect_text(take_output(server), "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabc", "until the end"));
    return expect(server.wants().close, "the end of the connection is the end of the body");
  }

  auto wrong_answers() -> Result<void>
  {
    HttpServerConnection server;
    AU_TRY(expect_status(server.respond({}), Status::InvalidState, "nobody asked"));
    server = AU_TRY(server_after(GET));
    AU_TRY(expect_status(server.send_body({}), Status::InvalidState, "a body without a head"));
    HttpResponse response;
    response.status = 99;
    AU_TRY(expect_status(server.respond(response), Status::InvalidArgument, "no status"));
    response.status = 101;
    AU_TRY(expect_status(server.respond(response), Status::InvalidState, "nobody asked for another protocol"));
    response.status = 200;
    response.reason = String("a\r\nX: 1");
    AU_TRY(expect_status(server.respond(response), Status::InvalidArgument, "a line break in the reason"));
    response.reason = String();
    response.headers.push_back(HttpHeader{String("X"), String("a\r\nY: 1")});
    AU_TRY(expect_status(server.respond(response), Status::InvalidArgument, "a line break in a header"));
    response.headers[0] = HttpHeader{String("X:"), String("a")};
    AU_TRY(expect_status(server.respond(response), Status::InvalidArgument, "a colon in a name"));
    response.headers[0] = HttpHeader{String("content-LENGTH"), String("1")};
    AU_TRY(expect_status(server.respond(response), Status::InvalidArgument, "a length of its own"));
    AU_TRY(expect(server.get_output().empty(), "nothing of that went out"));

    AU_TRY(server.send_head({}, Option<u64>(u64{3})));
    AU_TRY(expect_status(server.respond({}), Status::InvalidState, "a second answer"));
    AU_TRY(expect_status(server.send_body(to_bytes("abcd")), Status::InvalidArgument, "too long"));
    AU_TRY(server.send_body(to_bytes("ab")));
    AU_TRY(expect_status(server.finish_body(), Status::InvalidState, "too short"));
    AU_TRY(server.send_body(to_bytes("c")));
    return server.finish_body();
  }

  auto refusals_get_an_answer() -> Result<void>
  {
    HttpServerConnection server;
    feed(server, "nonsense\r\n");
    AU_TRY(expect_status(server.next(), Status::ParseError, "nonsense"));
    AU_TRY(expect_status(server.next(), Status::ParseError, "the same again"));
    HttpResponse response;
    response.status = server.get_refusal_status();
    AU_TRY(server.respond(response));
    AU_TRY(expect(!server.wants().read && server.wants().write, "only the answer is left"));
    AU_TRY(expect_text(take_output(server),
                       "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", "the answer"));
    AU_TRY(expect(server.wants().close, "the end"));
    return expect_status(server.respond(response), Status::InvalidState, "a second answer");
  }

  auto early_answer_ends_the_connection() -> Result<void>
  {
    HttpServerConnection server;
    feed(server, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1000\r\n\r\nabc");
    AU_TRY(expect(AU_TRY(server.next()).has_value(), "the head"));
    AU_TRY(server.respond({}));
    AU_TRY(expect(!AU_TRY(server.next()).has_value(), "nothing more is read"));
    (void) take_output(server);
    // Otherwise the rest of the body would be read as a request.
    return expect(server.wants().close && !server.wants().read, "the connection ends");
  }

  auto answer_before_the_end_event() -> Result<void>
  {
    HttpServerConnection server;
    feed(server, GET);
    AU_TRY(expect(AU_TRY(server.next()).has_value(), "the head"));
    AU_TRY(server.respond({}));
    AU_TRY(expect(!server.wants().close, "a request without a body is complete"));
    const auto event = AU_TRY(server.next());
    AU_TRY(expect(event.has_value() && event->kind == HttpRequestEventKind::End, "the End still comes"));
    feed(server, GET);
    return expect(AU_TRY(server.next()).has_value(), "the next request");
  }

  auto continue_is_sent_once() -> Result<void>
  {
    HttpServerConnection server;
    feed(server, "PUT / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n");
    const auto event = AU_TRY(server.next());
    AU_TRY(expect(event.has_value() && event->expects_continue, "the client waits"));
    AU_TRY(server.send_continue());
    AU_TRY(expect_text(take_output(server), "HTTP/1.1 100 Continue\r\n\r\n", "go on"));
    AU_TRY(expect_status(server.send_continue(), Status::InvalidState, "only once"));
    feed(server, "x");
    AU_TRY(expect(AU_TRY(server.next()).has_value(), "the body"));
    AU_TRY(server.respond({}));

    HttpServerConnection empty;
    feed(empty, "GET / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n\r\n");
    const auto head = AU_TRY(empty.next());
    return expect(head.has_value() && !head->expects_continue, "without a body, nobody waits");
  }

  auto clean_stop() -> Result<void>
  {
    HttpServerConnection idle;
    idle.finish();
    AU_TRY(expect(idle.wants().close, "nothing to do"));

    HttpServerConnection busy = AU_TRY(server_after(GET));
    feed(busy, GET);
    busy.finish();
    AU_TRY(expect(!busy.wants().close, "the answer is missing"));
    AU_TRY(busy.respond({}));
    AU_TRY(expect_text(take_output(busy), "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                       "the client hears it"));
    AU_TRY(expect(!AU_TRY(busy.next()).has_value(), "no new request"));
    return expect(busy.wants().close, "the end");
  }

  auto stop_during_an_answer() -> Result<void>
  {
    HttpServerConnection server = AU_TRY(server_after(GET));
    AU_TRY(server.send_head({}, Option<u64>(u64{0})));
    server.finish();
    AU_TRY(server.finish_body());
    (void) take_output(server);
    return expect(server.wants().close && !server.wants().read, "the end after this answer");
  }

  auto refusal_after_a_head_request() -> Result<void>
  {
    // The answer to nonsense has a body, also if the request before it was a HEAD.
    HttpServerConnection server = AU_TRY(server_after("HEAD / HTTP/1.1\r\nHost: a\r\n\r\n"));
    AU_TRY(server.respond({}));
    (void) take_output(server);
    feed(server, "nonsense\r\n");
    AU_TRY(expect_status(server.next(), Status::ParseError, "nonsense"));
    HttpResponse response;
    response.status = 400;
    AU_TRY(server.respond(response, to_bytes("why")));
    return expect(take_output(server).ends_with("\r\n\r\nwhy"), "the body went out");
  }

  auto end_of_the_input() -> Result<void>
  {
    HttpServerConnection quiet;
    quiet.feed_end();
    AU_TRY(expect(!AU_TRY(quiet.next()).has_value(), "no request is no error"));
    AU_TRY(expect(quiet.wants().close, "the end"));

    HttpServerConnection cut;
    feed(cut, "GET / HT");
    cut.feed_end();
    AU_TRY(expect_status(cut.next(), Status::Closed, "half a request"));

    // The client has sent all, and still listens.
    HttpServerConnection half = AU_TRY(server_after(GET));
    half.feed_end();
    AU_TRY(expect(!half.wants().close && !half.wants().read, "the answer is missing"));
    AU_TRY(half.respond({}));
    (void) take_output(half);
    AU_TRY(expect(!AU_TRY(half.next()).has_value(), "nothing more"));
    return expect(half.wants().close, "the end after the answer");
  }

  auto slow_readers() -> Result<void>
  {
    HttpLimits limits;
    limits.max_output_size = 100;
    HttpServerConnection server(limits);
    feed(server, GET);
    AU_TRY(expect(AU_TRY(server.next()).has_value(), "the head"));
    AU_TRY(server.send_head({}, {}));
    AU_TRY(expect(server.has_room(), "there is room"));
    AU_TRY(server.send_body(to_bytes(repeat("a", 200))));
    AU_TRY(expect(!server.has_room() && !server.wants().read && server.wants().write, "it is full"));
    server.drop_output(server.get_output().size() - 10);
    AU_TRY(expect(server.has_room() && server.get_output().size() == 10, "there is room again"));
    server.drop_output(1000);
    return expect(server.get_output().empty(), "more than there is");
  }

  auto tunnels() -> Result<void>
  {
    HttpServerConnection server =
        AU_TRY(server_after("GET / HTTP/1.1\r\nHost: a\r\nConnection: keep-alive, Upgrade\r\nUpgrade: x\r\n\r\nraw"));
    HttpClientConnection client;
    HttpRequest request;
    request.headers.push_back(HttpHeader{String("Host"), String("a")});
    request.headers.push_back(HttpHeader{String("Connection"), String("Upgrade")});
    request.headers.push_back(HttpHeader{String("Upgrade"), String("x")});
    AU_TRY(client.request(request));

    HttpResponse response;
    response.status = 101;
    AU_TRY(server.respond(response));
    AU_TRY(expect(server.is_tunnel() && to_text(server.take_unread()) == "raw", "the server's side"));
    client.feed(server.get_output());
    feed(client, "more");
    const auto event = AU_TRY(client.next());
    AU_TRY(expect(event.has_value() && event->response.status == 101, "the client hears it"));
    AU_TRY(expect(client.is_tunnel() && to_text(client.take_unread()) == "more", "the client's side"));

    // What belongs to the request must not end up in the tunnel.
    HttpServerConnection early;
    feed(early, "POST / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: x\r\nContent-Length: 1\r\n\r\n");
    AU_TRY(expect(AU_TRY(early.next()).has_value(), "the head"));
    AU_TRY(expect_status(early.respond(response), Status::InvalidState, "the body is missing"));

    HttpServerConnection connect = AU_TRY(server_after("CONNECT a:1 HTTP/1.1\r\nHost: a:1\r\n\r\n"));
    AU_TRY(connect.respond({}));
    AU_TRY(expect_text(take_output(connect), "HTTP/1.1 200 OK\r\n\r\n", "CONNECT"));
    return expect(connect.is_tunnel(), "CONNECT makes a tunnel");
  }

  // ---- The client

  auto request_to(StringView method, StringView target) -> HttpRequest
  {
    HttpRequest request;
    request.method = String(method);
    request.target = String(target);
    request.headers.push_back(HttpHeader{String("Host"), String("a")});
    return request;
  }

  // What a client hears after a request with this method. "." at the end says that the connection can go on.
  auto hear_response(StringView method, StringView text, bool in_bytes, bool with_end) -> String
  {
    HttpClientConnection client;
    if (client.request(request_to(method, "/")).is_err())
      return "the request failed";
    (void) take_output(client);
    Heard heard;
    const Vec<u8> bytes = to_bytes(text);
    const usize step = in_bytes ? 1 : bytes.size();
    for (usize at = 0; at <= bytes.size(); at += step)
    {
      if (at < bytes.size())
        client.feed(Span<const u8>(bytes).subspan(at, step));
      else if (with_end)
        client.feed_end();
      while (true)
      {
        const auto event = client.next();
        if (event.is_err())
          return String::format("{}!", heard.text);
        if (!event->has_value())
          break;
        heard.put(**event);
      }
    }
    return client.can_send_request() ? heard.text + "." : heard.text;
  }

  constexpr std::array RESPONSES{
      Case{"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi", "200 'OK' 1.1 [Content-Length=2] 'hi';."},
      Case{"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n", "200 '' 1.1 [Content-Length=0] '';."},
      Case{"HTTP/1.1 200 \r\nContent-Length: 0\r\n\r\n", "200 '' 1.1 [Content-Length=0] '';."},
      Case{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n",
           "200 'OK' 1.1 [Transfer-Encoding=chunked] 'a';."},
      Case{"HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n", "304 'Not Modified' 1.1 [Content-Length=9] '';."},
      Case{"HTTP/1.1 103 Early\r\nA: b\r\n\r\nHTTP/1.1 204 No\r\n\r\n", "103 'Early' 1.1 [A=b];204 'No' 1.1 '';."},
      Case{"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 1\r\n\r\nx",
           "200 'OK' 1.1 [Connection=close] [Content-Length=1] 'x';"},
      Case{"HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\nx", "200 'OK' 1.0 [Content-Length=1] 'x';"},
      Case{"HTTP/1.1 101 X\r\n\r\n", "!"},
      Case{"HTTP/1.1 20 X\r\n\r\n", "!"},
      Case{"HTTP/1.1 2000 X\r\n\r\n", "!"},
      Case{"HTTP/1.1 099 X\r\n\r\n", "!"},
      Case{"HTTP/2 200 X\r\n\r\n", "!"},
      Case{"\r\nHTTP/1.1 200 X\r\n\r\n", "!"},
      Case{"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n", "!"},
      Case{"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n", "!"},
  };

  auto responses() -> Result<void>
  {
    for (const Case &one : RESPONSES)
    {
      AU_TRY(expect_text(hear_response("GET", one.sent, false, false), one.heard, one.sent));
      AU_TRY(expect_text(hear_response("GET", one.sent, true, false), one.heard, one.sent));
    }
    const StringView open("HTTP/1.1 200 OK\r\n\r\nabc");
    AU_TRY(expect_text(hear_response("GET", open, true, true), "200 'OK' 1.1 'abc';", "until the end"));
    AU_TRY(expect_text(hear_response("GET", open, true, false), "200 'OK' 1.1", "the end is not there yet"));
    AU_TRY(expect_text(hear_response("GET", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab", false, true),
                       "200 'OK' 1.1 [Content-Length=3]!", "a body that is cut"));
    AU_TRY(expect_text(
        hear_response("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n", false, true),
        "200 'OK' 1.1 [Transfer-Encoding=chunked]!", "chunks without the last one"));
    return expect_text(hear_response("HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n", true, false),
                       "200 'OK' 1.1 [Content-Length=3] '';.", "HEAD");
  }

  auto client_requests() -> Result<void>
  {
    HttpClientConnection client;
    AU_TRY(client.request(request_to("GET", "/x")));
    AU_TRY(expect_text(take_output(client), "GET /x HTTP/1.1\r\nHost: a\r\n\r\n", "GET"));
    AU_TRY(expect_status(client.request(request_to("GET", "/")), Status::InvalidState, "one at a time"));

    HttpClientConnection post;
    AU_TRY(post.request(request_to("POST", "/")));
    AU_TRY(expect_text(take_output(post), "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n", "an empty POST"));

    HttpClientConnection chunks;
    AU_TRY(chunks.send_head(request_to("PUT", "/"), {}));
    AU_TRY(chunks.send_body(to_bytes("ab")));
    AU_TRY(chunks.finish_body());
    AU_TRY(expect_text(take_output(chunks),
                       "PUT / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n",
                       "chunks"));

    HttpRequest last = request_to("GET", "/");
    last.headers.push_back(HttpHeader{String("Connection"), String("close")});
    HttpClientConnection closing;
    AU_TRY(closing.request(last));
    feed(closing, "HTTP/1.1 204 No\r\n\r\n");
    AU_TRY(skip_events(closing, 2));
    AU_TRY(expect(!closing.can_send_request() && closing.wants().close, "it said that this was the last one"));

    HttpClientConnection wrong;
    AU_TRY(expect_status(wrong.request(HttpRequest{}), Status::InvalidArgument, "no Host"));
    AU_TRY(expect_status(wrong.request(request_to("GET", "/a b")), Status::InvalidArgument, "a space in the target"));
    AU_TRY(expect_status(wrong.request(request_to("GET", "/\r\nX: 1")), Status::InvalidArgument, "a line break"));
    AU_TRY(expect_status(wrong.request(request_to("GE T", "/")), Status::InvalidArgument, "a space in the method"));
    AU_TRY(expect_status(wrong.request(request_to("CONNECT", "a:1"), to_bytes("x")), Status::InvalidArgument,
                         "CONNECT with a body"));
    return expect(wrong.get_output().empty(), "nothing of that went out");
  }

  auto answers_to_nothing() -> Result<void>
  {
    // A second response must not become the answer to the next request.
    HttpClientConnection client;
    AU_TRY(client.request(request_to("GET", "/")));
    feed(client, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil");
    AU_TRY(skip_events(client, 2));
    AU_TRY(expect(!client.can_send_request(), "no request now"));
    AU_TRY(expect_status(client.next(), Status::ParseError, "nobody asked for it"));
    AU_TRY(expect(client.wants().close, "the end"));

    HttpClientConnection early;
    feed(early, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    AU_TRY(expect_status(early.request(request_to("GET", "/")), Status::InvalidState, "it was there before"));
    HttpClientConnection gone;
    AU_TRY(gone.request(request_to("GET", "/")));
    gone.feed_end();
    return expect_status(gone.next(), Status::Closed, "no response at all");
  }

  auto early_response() -> Result<void>
  {
    HttpClientConnection client;
    AU_TRY(client.send_head(request_to("POST", "/"), Option<u64>(u64{1000})));
    AU_TRY(client.send_body(to_bytes("abc")));
    feed(client, "HTTP/1.1 413 Large\r\nContent-Length: 0\r\n\r\n");
    AU_TRY(skip_events(client, 2));
    return expect(client.wants().close && !client.wants().write && !client.can_send_request(), "it cannot go on");
  }

  // Both sides together, with pieces of all sizes.
  auto both_sides() -> Result<void>
  {
    for (usize step = 1; step < 60; step += 7)
    {
      HttpClientConnection client;
      HttpServerConnection server;
      for (int round = 0; round < 3; ++round)
      {
        const String body = repeat("0123456789", static_cast<usize>(round) * 50);
        AU_TRY(client.send_head(request_to("POST", "/x"), round == 1 ? Option<u64>() : Option<u64>(body.size())));
        AU_TRY(client.send_body(to_bytes(body)));
        AU_TRY(client.finish_body());
        Heard at_server;
        Heard at_client;
        for (int i = 0; i < 5000 && !at_client.text.ends_with(";"); ++i)
        {
          const Span<const u8> up = client.get_output();
          const usize up_size = up.size() < step ? up.size() : step;
          server.feed(up.first(up_size));
          client.drop_output(up_size);
          while (true)
          {
            const auto event = AU_TRY(server.next());
            if (!event.has_value())
              break;
            at_server.put(*event);
            if (event->kind == HttpRequestEventKind::End)
              AU_TRY(server.respond({}, to_bytes(at_server.text)));
          }
          const Span<const u8> down = server.get_output();
          const usize down_size = down.size() < step ? down.size() : step;
          client.feed(down.first(down_size));
          server.drop_output(down_size);
          while (true)
          {
            const auto event = AU_TRY(client.next());
            if (!event.has_value())
              break;
            at_client.put(*event);
          }
        }
        AU_TRY(expect(at_server.text.contains(body), "the server got the body"));
        AU_TRY(expect(at_client.text.contains(at_server.text), "the client got it back"));
      }
    }
    return {};
  }

  struct Test
  {
    StringView AU_IN(static) name;
    auto (*run)() -> Result<void>;
  };

  constexpr std::array TESTS{
      Test{"requests", requests},
      Test{"refused requests", refused_requests},
      Test{"refused chunks", refused_chunks},
      Test{"limits hold", limits_hold},
      Test{"many small pieces cost little", many_small_pieces_cost_little},
      Test{"answers", answers},
      Test{"answers without a body", answers_without_a_body},
      Test{"answers to old clients", answers_to_old_clients},
      Test{"wrong answers", wrong_answers},
      Test{"refusals get an answer", refusals_get_an_answer},
      Test{"an early answer ends the connection", early_answer_ends_the_connection},
      Test{"an answer before the End", answer_before_the_end_event},
      Test{"100 Continue is sent once", continue_is_sent_once},
      Test{"clean stop", clean_stop},
      Test{"stop during an answer", stop_during_an_answer},
      Test{"a refusal after a HEAD", refusal_after_a_head_request},
      Test{"the end of the input", end_of_the_input},
      Test{"slow readers", slow_readers},
      Test{"tunnels", tunnels},
      Test{"responses", responses},
      Test{"the client's requests", client_requests},
      Test{"answers to nothing", answers_to_nothing},
      Test{"an early response", early_response},
      Test{"both sides", both_sides},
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

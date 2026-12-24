// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

module;

#include <algorithm>
#include <array>
#include <utility>

#include <auxid/macros.hpp>
#include <vendor/picohttpparser/picohttpparser.h>

module ianet.http;

namespace ianet
{
  using namespace au;

  namespace
  {
    // Bodies are read in pieces of at most this size, so memory use follows what the peer actually sends and not the
    // length it claims.
    constexpr usize MAX_BODY_CHUNK = 64 * 1024;
    // The first line and the headers together. Without a limit, a peer could send headers forever.
    constexpr usize MAX_HEAD_SIZE = 64 * 1024;
    constexpr usize MAX_HEADERS = 100;

    using Headers = Vec<Pair<String, String>>;

    // The first line and the headers of a message.
    struct Head
    {
      String method; // Of a request,
      String path;
      int status{}; // and of a response.
      String message;
      int minor_version{};
      Headers headers;
      usize size{}; // Up to the body.
    };

    enum class Kind
    {
      request,
      response,
    };

    // Nothing if the end of the headers is not there yet. `seen` is how much of the text was looked at before.
    AU_TRUSTED("the parser only reads the text, and what it points to is copied while the text is still there")

    auto parse_head(Kind kind, Span<const u8> text, usize seen) -> Result<Option<Head>>
    {
      const char *data = reinterpret_cast<const char *>(text.data());
      std::array<phr_header, MAX_HEADERS> headers{};
      size_t count = headers.size();
      const char *first = nullptr;
      const char *second = nullptr;
      size_t first_size = 0;
      size_t second_size = 0;
      Head head;
      const int parsed = kind == Kind::request
                             ? phr_parse_request(data, text.size(), &first, &first_size, &second, &second_size,
                                                 &head.minor_version, headers.data(), &count, seen)
                             : phr_parse_response(data, text.size(), &head.minor_version, &head.status, &first,
                                                  &first_size, headers.data(), &count, seen);
      if (parsed == -2)
        return Option<Head>{};
      if (parsed <= 0)
        return fail(kind == Kind::request ? "failed to parse http request" : "failed to parse http response");
      if (kind == Kind::request)
      {
        head.method = String(first, first_size);
        head.path = String(second, second_size);
      }
      else
        head.message = String(first, first_size);
      for (size_t i = 0; i < count; ++i)
      {
        // A header that goes on in the next line has no name there. The standard says to refuse those.
        if (headers[i].name == nullptr)
          return fail("a header spans several lines");
        head.headers.push_back(
            {String(headers[i].name, headers[i].name_len), String(headers[i].value, headers[i].value_len)});
      }
      head.size = static_cast<usize>(parsed);
      return Option<Head>(std::move(head));
    }

    auto lower(char c) -> char
    {
      return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
    }

    auto is_header(StringView name, StringView lower_case) -> bool
    {
      if (name.size() != lower_case.size())
        return false;
      for (usize i = 0; i < lower_case.size(); ++i)
        if (lower(name[i]) != lower_case[i])
          return false;
      return true;
    }

    // Returns the body length given by the headers, or nothing when they don't give one. The value has to be digits
    // only, and repeated headers have to agree.
    auto content_length(const Headers &headers) -> Result<Option<usize>>
    {
      Option<usize> length;
      for (const auto &header : headers)
      {
        // Reading such a body as it is would mix its parts up with the data.
        if (is_header(header.first, "transfer-encoding"))
          return fail("Transfer-Encoding is not supported");
        if (!is_header(header.first, "content-length"))
          continue;
        usize value = 0;
        const String &text = header.second;
        if (text.empty())
          return fail("invalid Content-Length header");
        for (const char c : text)
        {
          if (c < '0' || c > '9')
            return fail("invalid Content-Length header");
          const usize digit = static_cast<usize>(c - '0');
          if (value > (~usize{0} - digit) / 10)
            return fail("invalid Content-Length header");
          value = value * 10 + digit;
        }
        if (length.has_value() && value != *length)
          return fail("conflicting Content-Length headers");
        length = value;
      }
      return length;
    }

    struct Message
    {
      Head head;
      Vec<u8> body;
    };

    auto receive_message(HttpConnection_T &conn, Kind kind) -> Result<Message>
    {
      // It may start with what came together with the message before it.
      Vec<u8> data = std::move(conn.rest);
      conn.rest = Vec<u8>{};
      Message message;
      usize seen = 0;
      while (true)
      {
        if (!data.empty())
        {
          auto parsed = AU_TRY(parse_head(kind, data, seen));
          if (parsed.has_value())
          {
            message.head = std::move(*parsed);
            break;
          }
        }
        seen = data.size();
        if (seen >= MAX_HEAD_SIZE)
          return fail("the http headers are too large");
        auto received = connection_receive(conn.conn, 4096);
        if (received.is_err())
          return fail(std::move(received.unwrap_err()).ctx("failed to receive"));
        const Vec<u8> chunk = std::move(received.unwrap());
        if (chunk.empty())
          return fail("connection closed by peer");
        data.insert(data.end(), chunk.begin(), chunk.end());
      }

      AU_TRY_VAR(length, content_length(message.head.headers));
      const Span<const u8> after = Span<const u8>(data).subspan(message.head.size);
      // A request without a length has no body. A response without one ends with the connection, and its reader gets
      // what is there.
      const usize wanted = length.has_value() ? *length : kind == Kind::request ? 0 : after.size();
      const usize here = std::min(wanted, after.size());
      for (const u8 b : after.first(here))
        message.body.push_back(b);
      for (const u8 b : after.subspan(here))
        conn.rest.push_back(b);

      while (message.body.size() < wanted)
      {
        auto received = connection_receive(conn.conn, std::min(wanted - message.body.size(), MAX_BODY_CHUNK));
        if (received.is_err())
          return fail(std::move(received.unwrap_err()).ctx("failed to receive body"));
        const Vec<u8> chunk = std::move(received.unwrap());
        if (chunk.empty())
          return fail("connection closed by peer while reading body");
        message.body.insert(message.body.end(), chunk.begin(), chunk.end());
      }
      return message;
    }

    // Whoever controls a line break in one of these could add headers, or a whole message.
    auto is_one_line(StringView text) -> bool
    {
      for (const char c : text)
        if (c == '\r' || c == '\n' || c == '\0')
          return false;
      return true;
    }

    auto is_token(StringView text) -> bool
    {
      for (const char c : text)
        if (static_cast<u8>(c) <= 0x20 || static_cast<u8>(c) == 0x7F || c == ':')
          return false;
      return !text.empty();
    }

    auto send_message(HttpConnection_T &conn, String head, const Headers &headers, const Vec<u8> &body) -> Result<void>
    {
      bool has_length = false;
      for (const auto &header : headers)
      {
        if (!is_token(header.first) || !is_one_line(header.second))
          return fail("a header has a character that is not allowed");
        has_length = has_length || is_header(header.first, "content-length");
        head.append(header.first);
        head.append(": ");
        head.append(header.second);
        head.append("\r\n");
      }
      if (!body.empty() && !has_length)
        head.append(String::format("Content-Length: {}\r\n", body.size()));
      head.append("\r\n");
      AU_TRY_DISCARD(connection_send(conn.conn, head.as_bytes()));
      if (!body.empty())
        AU_TRY_DISCARD(connection_send(conn.conn, body));
      return {};
    }
  } // namespace

  auto create_http_client(Context &ctx) -> Result<HttpClient>
  {
    if (!ctx)
      return fail("the networking context is empty");
    return make_box<HttpClient_T>();
  }

  auto http_client_connect(HttpClient &client, const String &address, u16 port) -> Result<HttpConnection>
  {
    if (!client)
      return fail("the http client is empty");
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(socket, create_socket_client(ctx, EProtocolType::TCP));
    auto connected = socket_client_connect(socket, address, port);
    if (connected.is_err())
      return fail(std::move(connected.unwrap_err()).ctx("failed to connect"));
    auto conn = make_box<HttpConnection_T>();
    conn->conn = std::move(connected.unwrap());
    return conn;
  }

  auto create_http_server(Context &ctx, u16 port) -> Result<HttpServer>
  {
    auto created = create_socket_server(ctx, EProtocolType::TCP, port);
    if (created.is_err())
      return fail(std::move(created.unwrap_err()).ctx("failed to create socket server"));
    auto server = make_box<HttpServer_T>();
    server->sock_server = std::move(created.unwrap());
    return server;
  }

  auto http_server_accept(HttpServer &server) -> Result<HttpConnection>
  {
    if (!server)
      return fail("the http server is empty");
    auto accepted = socket_server_accept(server->sock_server);
    if (accepted.is_err())
      return fail(std::move(accepted.unwrap_err()).ctx("failed to accept connection"));
    auto conn = make_box<HttpConnection_T>();
    conn->conn = std::move(accepted.unwrap());
    return conn;
  }

  auto http_connection_send_request(HttpConnection &conn, const HttpRequest &req) -> Result<void>
  {
    if (!conn)
      return fail("the http connection is empty");
    if (!is_token(req.method) || !is_one_line(req.path) || req.path.empty() || req.path.find(' ') != String::npos)
      return fail("the method or the path has a character that is not allowed");
    return send_message(*conn, String::format("{} {} HTTP/1.{}\r\n", req.method, req.path, req.minor_version),
                        req.headers, req.body);
  }

  auto http_connection_send_response(HttpConnection &conn, const HttpResponse &res) -> Result<void>
  {
    if (!conn)
      return fail("the http connection is empty");
    if (!is_one_line(res.status_message))
      return fail("the status message has a character that is not allowed");
    return send_message(*conn,
                        String::format("HTTP/1.{} {} {}\r\n", res.minor_version, res.status_code, res.status_message),
                        res.headers, res.body);
  }

  auto http_connection_receive_response(HttpConnection &conn) -> Result<HttpResponse>
  {
    if (!conn)
      return fail("the http connection is empty");
    AU_TRY_VAR(message, receive_message(*conn, Kind::response));
    HttpResponse res;
    res.minor_version = message.head.minor_version;
    res.status_code = static_cast<u16>(message.head.status);
    res.status_message = std::move(message.head.message);
    res.headers = std::move(message.head.headers);
    res.body = std::move(message.body);
    return res;
  }

  auto http_connection_receive_request(HttpConnection &conn) -> Result<HttpRequest>
  {
    if (!conn)
      return fail("the http connection is empty");
    AU_TRY_VAR(message, receive_message(*conn, Kind::request));
    HttpRequest req;
    req.method = std::move(message.head.method);
    req.path = std::move(message.head.path);
    req.minor_version = message.head.minor_version;
    req.headers = std::move(message.head.headers);
    req.body = std::move(message.body);
    return req;
  }
} // namespace ianet

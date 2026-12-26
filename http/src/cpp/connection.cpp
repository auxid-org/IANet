// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

module;

#include <utility>

#include <auxid/macros.hpp>

module ianet.http;

namespace ianet
{
  using namespace internal;

  namespace
  {
    // More than this does not have to wait here before somebody reads it with next().
    constexpr usize MAX_UNREAD = usize{64} * 1024;

    // Requests of these methods usually have no body, so nobody expects to hear that it is empty.
    auto is_without_body(StringView method) -> bool
    {
      for (const StringView one : {StringView("GET"), StringView("HEAD"), StringView("DELETE"), StringView("OPTIONS"),
                                   StringView("CONNECT"), StringView("TRACE")})
      {
        if (method == one)
          return true;
      }
      return false;
    }

    auto put_framing(Writer &writer, Framing framing, u64 size) -> void
    {
      if (framing == Framing::Fixed)
        writer.put_text(String::format("Content-Length: {}\r\n", size));
      else if (framing == Framing::Chunked)
        writer.put_text("Transfer-Encoding: chunked\r\n");
      writer.start_body(framing, size);
    }
  } // namespace

  // -------------------------------------------------------------------------------------------------------------------
  // The side of the server

  HttpServerConnection::HttpServerConnection(const HttpLimits &limits)
      : m_reader(true, limits), m_writer(limits), m_limits(limits)
  {
  }

  auto HttpServerConnection::feed(Span<const u8> bytes) -> void
  {
    m_reader.feed(bytes);
  }

  auto HttpServerConnection::feed_end() -> void
  {
    m_reader.feed_end();
  }

  // Nothing more will be read or answered.
  auto HttpServerConnection::is_over() const -> bool
  {
    if (m_answer == Answer::Started)
      return false;
    if (m_reader.is_failed() || (m_answer == Answer::Done && m_closes))
      return true;
    const bool is_between = m_answer == Answer::NotAsked && m_reader.is_idle();
    return is_between && (m_is_finishing || m_reader.has_ended());
  }

  auto HttpServerConnection::next() -> Result<Option<HttpRequestEvent>>
  {
    if (m_is_tunnel || (m_answer == Answer::Done && m_closes))
      return Option<HttpRequestEvent>();
    if (m_answer == Answer::Done && m_reader.is_done())
    {
      m_reader.start_next();
      m_answer = Answer::NotAsked;
      m_is_head = false;
    }
    if (is_over() && !m_reader.is_failed())
      return Option<HttpRequestEvent>();

    Option<Part> part = AU_TRY(m_reader.next());
    if (!part.has_value())
      return Option<HttpRequestEvent>();
    HttpRequestEvent event;
    if (part->kind == PartKind::Body)
    {
      event.kind = HttpRequestEventKind::Body;
      event.body = std::move(part->body);
      m_expects_continue = false; // It did not wait.
      return Option<HttpRequestEvent>(std::move(event));
    }
    if (part->kind == PartKind::End)
    {
      event.kind = HttpRequestEventKind::End;
      event.trailers = std::move(part->trailers);
      m_expects_continue = false;
      return Option<HttpRequestEvent>(std::move(event));
    }

    event.request = std::move(part->request);
    const HttpRequest &request = event.request;
    m_is_old = request.minor_version == 0;
    m_expects_continue = false;
    if (const Option<StringView> expected = request.find_header("expect"); expected.has_value() && !m_is_old)
    {
      if (!ascii::equal_ignore_case(*expected, "100-continue"))
        return fail(m_reader.refuse(417, Status::Unsupported, "the request expects something unknown"));
      m_expects_continue = !m_reader.is_complete();
    }
    event.expects_continue = m_expects_continue;
    m_is_head = request.method == "HEAD";
    m_is_connect = request.method == "CONNECT";
    m_wants_upgrade =
        !m_is_old && request.find_header("upgrade").has_value() && has_word(request.headers, "connection", "upgrade");
    m_closes = !m_reader.keeps_open();
    m_answer = Answer::Due;
    return Option<HttpRequestEvent>(std::move(event));
  }

  auto HttpServerConnection::get_refusal_status() const -> u16
  {
    return m_reader.get_refusal_status();
  }

  auto HttpServerConnection::send_continue() -> Result<void>
  {
    if (m_answer != Answer::Due || !m_expects_continue)
      return fail(Status::InvalidState, "nobody waits for this");
    m_expects_continue = false;
    m_writer.put_text("HTTP/1.1 100 Continue\r\n\r\n");
    return {};
  }

  auto HttpServerConnection::send_head(const HttpResponse &response, Option<u64> body_size) -> Result<void>
  {
    // A request that cannot be read gets an answer as well.
    const bool is_refusal = m_reader.is_failed() && m_answer == Answer::NotAsked;
    if (m_is_tunnel || (m_answer != Answer::Due && !is_refusal))
      return fail(Status::InvalidState, "there is no request that waits for an answer");
    const u16 status = response.status;
    if (status != 101 && (status < 200 || status > 599))
      return fail(Status::InvalidArgument, "{} is no status for an answer", status);
    if (!is_field_text(response.reason))
      return fail(Status::InvalidArgument, "the reason has a character that is not allowed");
    AU_TRY(check_headers(response.headers));

    const bool becomes_tunnel = status == 101 || (m_is_connect && !is_refusal && status < 300);
    if (status == 101 && (is_refusal || !m_wants_upgrade))
      return fail(Status::InvalidState, "the client did not ask for another protocol");
    if (becomes_tunnel && !m_reader.is_complete())
      return fail(Status::InvalidState, "read the body of the request first");

    const bool has_no_body = becomes_tunnel || status == 204 || status == 304;
    if (has_no_body && body_size.value_or(0) != 0)
      return fail(Status::InvalidArgument, "an answer with the status {} has no body", status);

    Framing framing = Framing::None;
    if (!has_no_body)
    {
      if (body_size.has_value())
        framing = Framing::Fixed;
      else
        framing = m_is_old && !is_refusal ? Framing::UntilEnd : Framing::Chunked;
    }
    const bool says_close = has_word(response.headers, "connection", "close");
    if (m_is_finishing || m_reader.is_failed() || says_close || framing == Framing::UntilEnd)
      m_closes = true;

    m_writer.put_text(String::format("HTTP/1.1 {} ", status));
    m_writer.put_text(response.reason.empty() ? get_reason(status) : StringView(response.reason));
    m_writer.put_text("\r\n");
    m_writer.put_headers(response.headers);
    if (m_closes && !says_close && !becomes_tunnel)
      m_writer.put_text("Connection: close\r\n");
    put_framing(m_writer, framing, body_size.value_or(0));
    m_writer.put_text("\r\n");
    if (m_is_head)
      m_writer.start_body(Framing::None, 0);
    m_expects_continue = false;
    m_answer = Answer::Started;
    if (becomes_tunnel)
    {
      m_answer = Answer::Done;
      m_is_tunnel = true;
    }
    return {};
  }

  auto HttpServerConnection::send_body(Span<const u8> bytes) -> Result<void>
  {
    if (m_answer != Answer::Started)
      return fail(Status::InvalidState, "there is no answer that could have a body");
    if (m_is_head)
      return {}; // So the same code can answer a GET and a HEAD.
    return m_writer.put_body(bytes);
  }

  auto HttpServerConnection::finish_body() -> Result<void>
  {
    if (m_is_tunnel)
      return {};
    if (m_answer != Answer::Started)
      return fail(Status::InvalidState, "there is no answer that could end");
    AU_TRY(m_writer.finish_body());
    m_answer = Answer::Done;
    // Nobody wants the rest of the request, and the next one is behind it.
    if (!m_reader.is_complete() || m_is_finishing)
      m_closes = true;
    return {};
  }

  auto HttpServerConnection::respond(const HttpResponse &response, Span<const u8> body) -> Result<void>
  {
    AU_TRY(send_head(response, Option<u64>(static_cast<u64>(body.size()))));
    if (!body.empty())
      AU_TRY(send_body(body));
    return finish_body();
  }

  auto HttpServerConnection::get_output() const -> Span<const u8>
  {
    return m_writer.get_output();
  }

  auto HttpServerConnection::drop_output(usize size) -> void
  {
    m_writer.drop_output(size);
  }

  auto HttpServerConnection::has_room() const -> bool
  {
    return m_writer.has_room();
  }

  auto HttpServerConnection::wants() const -> HttpWants
  {
    HttpWants out;
    out.write = !m_writer.get_output().empty();
    if (m_is_tunnel)
      return out;
    out.close = is_over() && !out.write;
    out.read = !is_over() && !(m_answer == Answer::Done && m_closes) && !m_reader.has_ended() &&
               !m_reader.is_failed() && m_writer.has_room() && m_reader.get_unread_size() < MAX_UNREAD;
    return out;
  }

  auto HttpServerConnection::finish() -> void
  {
    m_is_finishing = true;
  }

  auto HttpServerConnection::is_tunnel() const -> bool
  {
    return m_is_tunnel;
  }

  auto HttpServerConnection::take_unread() -> Vec<u8>
  {
    return m_reader.take_unread();
  }

  // -------------------------------------------------------------------------------------------------------------------
  // The side of the client

  HttpClientConnection::HttpClientConnection(const HttpLimits &limits)
      : m_reader(false, limits), m_writer(limits), m_limits(limits)
  {
  }

  auto HttpClientConnection::can_send_request() const -> bool
  {
    return !m_is_waiting && m_is_sent && !m_closes && !m_is_tunnel && !m_reader.is_failed() && !m_reader.has_ended() &&
           m_reader.get_unread_size() == 0;
  }

  auto HttpClientConnection::send_head(const HttpRequest &request, Option<u64> body_size) -> Result<void>
  {
    if (!can_send_request())
      return fail(Status::InvalidState, "this connection cannot take a request now");
    if (!is_token(request.method) || !is_target(request.target))
      return fail(Status::InvalidArgument, "the method or the target has a character that is not allowed");
    AU_TRY(check_headers(request.headers));
    if (count_headers(request.headers, "host") != 1)
      return fail(Status::InvalidArgument, "a request needs one Host header");
    const bool is_connect = request.method == "CONNECT";
    if (is_connect && body_size.value_or(1) != 0)
      return fail(Status::InvalidArgument, "CONNECT has no body");

    Framing framing = Framing::Chunked;
    if (body_size.has_value())
      framing = *body_size == 0 && is_without_body(request.method) ? Framing::None : Framing::Fixed;

    m_writer.put_text(request.method);
    m_writer.put_text(" ");
    m_writer.put_text(request.target);
    m_writer.put_text(" HTTP/1.1\r\n");
    m_writer.put_headers(request.headers);
    put_framing(m_writer, framing, body_size.value_or(0));
    m_writer.put_text("\r\n");

    if (m_reader.is_done())
      m_reader.start_next();
    m_reader.expect_response(request.method == "HEAD", is_connect);
    m_is_connect = is_connect;
    m_wants_upgrade = request.find_header("upgrade").has_value() && has_word(request.headers, "connection", "upgrade");
    m_closes = has_word(request.headers, "connection", "close");
    m_is_waiting = true;
    m_is_sent = false;
    return {};
  }

  auto HttpClientConnection::send_body(Span<const u8> bytes) -> Result<void>
  {
    if (m_is_sent)
      return fail(Status::InvalidState, "there is no request that could have a body");
    return m_writer.put_body(bytes);
  }

  auto HttpClientConnection::finish_body() -> Result<void>
  {
    if (m_is_sent)
      return fail(Status::InvalidState, "there is no request that could end");
    AU_TRY(m_writer.finish_body());
    m_is_sent = true;
    return {};
  }

  auto HttpClientConnection::request(const HttpRequest &request, Span<const u8> body) -> Result<void>
  {
    AU_TRY(send_head(request, Option<u64>(static_cast<u64>(body.size()))));
    if (!body.empty())
      AU_TRY(send_body(body));
    return finish_body();
  }

  auto HttpClientConnection::feed(Span<const u8> bytes) -> void
  {
    m_reader.feed(bytes);
  }

  auto HttpClientConnection::feed_end() -> void
  {
    m_reader.feed_end();
  }

  auto HttpClientConnection::next() -> Result<Option<HttpResponseEvent>>
  {
    if (m_is_tunnel)
      return Option<HttpResponseEvent>();
    if (!m_is_waiting && !m_reader.is_failed())
    {
      // An answer to nothing must never become the answer to the next request.
      if (m_reader.get_unread_size() > 0 && !m_closes)
        return fail(m_reader.refuse(0, Status::ParseError, "the server sent something that nobody asked for"));
      return Option<HttpResponseEvent>();
    }
    if (m_reader.has_ended() && m_reader.is_idle())
      return fail(m_reader.refuse(0, Status::Closed, "the connection ended before the response"));

    Option<Part> part = AU_TRY(m_reader.next());
    if (!part.has_value())
      return Option<HttpResponseEvent>();
    HttpResponseEvent event;
    switch (part->kind)
    {
    case PartKind::Interim:
      event.kind = HttpResponseEventKind::Interim;
      event.response = std::move(part->response);
      break;
    case PartKind::Head: {
      event.kind = HttpResponseEventKind::Head;
      event.response = std::move(part->response);
      const u16 status = event.response.status;
      if (status == 101 && (!m_wants_upgrade || !m_is_sent))
        return fail(m_reader.refuse(0, Status::ParseError, "the server changed the protocol, but nobody asked for it"));
      if (status == 101 || (m_is_connect && status < 300))
      {
        m_is_tunnel = true;
        m_is_waiting = false;
      }
      else if (!m_reader.keeps_open())
        m_closes = true;
      break;
    }
    case PartKind::Body:
      event.kind = HttpResponseEventKind::Body;
      event.body = std::move(part->body);
      break;
    case PartKind::End:
      event.kind = HttpResponseEventKind::End;
      event.trailers = std::move(part->trailers);
      m_is_waiting = false;
      // The server did not wait for the whole request, so it does not know where the next one starts.
      if (!m_is_sent)
      {
        m_closes = true;
        m_is_sent = true;
      }
      break;
    }
    return Option<HttpResponseEvent>(std::move(event));
  }

  auto HttpClientConnection::get_output() const -> Span<const u8>
  {
    return m_writer.get_output();
  }

  auto HttpClientConnection::drop_output(usize size) -> void
  {
    m_writer.drop_output(size);
  }

  auto HttpClientConnection::has_room() const -> bool
  {
    return m_writer.has_room();
  }

  auto HttpClientConnection::wants() const -> HttpWants
  {
    HttpWants out;
    out.write = !m_writer.get_output().empty();
    if (m_is_tunnel)
      return out;
    out.close = m_reader.is_failed() || (!m_is_waiting && (m_closes || m_reader.has_ended()));
    if (out.close)
      out.write = false;
    out.read = !out.close && !m_reader.has_ended() && m_reader.get_unread_size() < MAX_UNREAD;
    return out;
  }

  auto HttpClientConnection::is_tunnel() const -> bool
  {
    return m_is_tunnel;
  }

  auto HttpClientConnection::take_unread() -> Vec<u8>
  {
    return m_reader.take_unread();
  }
} // namespace ianet

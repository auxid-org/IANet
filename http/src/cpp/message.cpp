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
#include <cstring>
#include <utility>

#include <auxid/macros.hpp>

module ianet.http;

namespace ianet
{
  using namespace internal;

  namespace
  {
    // One chunk can have an extension, which nobody uses. Without a limit, small chunks could hide a lot of work.
    constexpr usize MAX_CHUNK_LINE = 256;
    // A body is given out in pieces of at most this size.
    constexpr usize MAX_PIECE = usize{64} * 1024;
    // Some old clients send an empty line after a body.
    constexpr usize MAX_EMPTY_LINES = 2;

    auto find_index(Span<const HttpHeader> headers, StringView name) -> Option<usize>
    {
      for (usize i = 0; i < headers.size(); ++i)
      {
        if (ascii::equal_ignore_case(headers[i].name, name))
          return Option<usize>(i);
      }
      return {};
    }

    // One copy, however long it is.
    AU_TRUSTED("the new end of the list has room for exactly the bytes of the span")

    auto append(Vec<u8> &to, Span<const u8> bytes) -> void
    {
      if (bytes.empty())
        return;
      const usize size = to.size();
      to.resize(size + bytes.size());
      std::memmove(to.data() + size, bytes.data(), bytes.size());
    }

    // The characters of a name, such as a method or that of a header (RFC 9110, 5.6.2).
    constexpr auto is_token_char(char c) -> bool
    {
      AU_EXAMPLE(is_token_char('a'));
      AU_EXAMPLE(is_token_char('Z'));
      AU_EXAMPLE(is_token_char('9'));
      AU_EXAMPLE(is_token_char('~'));
      AU_EXAMPLE(!is_token_char(' '));
      AU_EXAMPLE(!is_token_char(':'));
      AU_EXAMPLE(!is_token_char('('));
      AU_EXAMPLE(!is_token_char('\x7F'));
      if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
        return true;
      switch (c)
      {
      case '!':
      case '#':
      case '$':
      case '%':
      case '&':
      case '\'':
      case '*':
      case '+':
      case '-':
      case '.':
      case '^':
      case '_':
      case '`':
      case '|':
      case '~':
        return true;
      default:
        return false;
      }
    }

    // Digits only, so "+5", "0x5" and "5, 5" are nothing.
    auto parse_length(StringView text) -> Option<u64>
    {
      AU_EXAMPLE(parse_length("0").value_or(1) == 0);
      AU_EXAMPLE(parse_length("18446744073709551615").value_or(0) == ~u64{0});
      AU_EXAMPLE(!parse_length("18446744073709551616").has_value());
      AU_EXAMPLE(!parse_length("").has_value());
      AU_EXAMPLE(!parse_length("+5").has_value());
      AU_EXAMPLE(!parse_length("5 ").has_value());
      if (text.empty())
        return {};
      u64 value = 0;
      for (const char c : text)
      {
        if (c < '0' || c > '9')
          return {};
        const u64 digit = static_cast<u64>(c - '0');
        if (value > (~u64{0} - digit) / 10)
          return {};
        value = value * 10 + digit;
      }
      return value;
    }

    // "HTTP/1.1" is 1. Another first number is another protocol.
    auto parse_version(StringView text) -> Option<u8>
    {
      AU_EXAMPLE(parse_version("HTTP/1.0").value_or(9) == 0);
      AU_EXAMPLE(parse_version("HTTP/1.1").value_or(9) == 1);
      AU_EXAMPLE(!parse_version("HTTP/2.0").has_value());
      AU_EXAMPLE(!parse_version("http/1.1").has_value());
      AU_EXAMPLE(!parse_version("HTTP/1.10").has_value());
      if (text.size() != 8 || !text.starts_with("HTTP/1.") || text[7] < '0' || text[7] > '9')
        return {};
      return static_cast<u8>(text[7] - '0');
    }
  } // namespace

  auto HttpRequest::find_header(StringView name) const -> Option<StringView>
  {
    const Option<usize> index = find_index(headers, name);
    if (!index.has_value())
      return {};
    return Option<StringView>(StringView(headers[*index].value));
  }

  auto HttpResponse::find_header(StringView name) const -> Option<StringView>
  {
    const Option<usize> index = find_index(headers, name);
    if (!index.has_value())
      return {};
    return Option<StringView>(StringView(headers[*index].value));
  }

  auto get_reason(u16 status) -> StringView
  {
    switch (status)
    {
    case 100:
      return "Continue";
    case 101:
      return "Switching Protocols";
    case 200:
      return "OK";
    case 201:
      return "Created";
    case 202:
      return "Accepted";
    case 204:
      return "No Content";
    case 206:
      return "Partial Content";
    case 301:
      return "Moved Permanently";
    case 302:
      return "Found";
    case 303:
      return "See Other";
    case 304:
      return "Not Modified";
    case 307:
      return "Temporary Redirect";
    case 308:
      return "Permanent Redirect";
    case 400:
      return "Bad Request";
    case 401:
      return "Unauthorized";
    case 403:
      return "Forbidden";
    case 404:
      return "Not Found";
    case 405:
      return "Method Not Allowed";
    case 406:
      return "Not Acceptable";
    case 408:
      return "Request Timeout";
    case 409:
      return "Conflict";
    case 410:
      return "Gone";
    case 411:
      return "Length Required";
    case 412:
      return "Precondition Failed";
    case 413:
      return "Content Too Large";
    case 414:
      return "URI Too Long";
    case 415:
      return "Unsupported Media Type";
    case 416:
      return "Range Not Satisfiable";
    case 417:
      return "Expectation Failed";
    case 422:
      return "Unprocessable Content";
    case 426:
      return "Upgrade Required";
    case 429:
      return "Too Many Requests";
    case 431:
      return "Request Header Fields Too Large";
    case 500:
      return "Internal Server Error";
    case 501:
      return "Not Implemented";
    case 502:
      return "Bad Gateway";
    case 503:
      return "Service Unavailable";
    case 504:
      return "Gateway Timeout";
    case 505:
      return "HTTP Version Not Supported";
    default:
      return "";
    }
  }

  namespace internal
  {
    // -----------------------------------------------------------------------------------------------------------------
    // Rules for texts

    auto is_token(StringView text) -> bool
    {
      for (const char c : text)
      {
        if (!is_token_char(c))
          return false;
      }
      return !text.empty();
    }

    auto is_field_text(StringView text) -> bool
    {
      for (const char c : text)
      {
        const u8 byte = static_cast<u8>(c);
        if ((byte < 0x20 && c != '\t') || byte == 0x7F)
          return false;
      }
      return true;
    }

    auto is_target(StringView text) -> bool
    {
      for (const char c : text)
      {
        if (static_cast<u8>(c) <= 0x20 || static_cast<u8>(c) >= 0x7F)
          return false;
      }
      return !text.empty();
    }

    auto count_headers(Span<const HttpHeader> headers, StringView name) -> usize
    {
      usize count = 0;
      for (const HttpHeader &header : headers)
      {
        if (ascii::equal_ignore_case(header.name, name))
          ++count;
      }
      return count;
    }

    auto has_word(Span<const HttpHeader> headers, StringView name, StringView word) -> bool
    {
      for (const HttpHeader &header : headers)
      {
        if (!ascii::equal_ignore_case(header.name, name))
          continue;
        const StringView value(header.value);
        usize at = 0;
        while (at <= value.size())
        {
          const usize comma = value.find(',', at);
          const usize end = comma == StringView::npos ? value.size() : comma;
          if (ascii::equal_ignore_case(value.substr(at, end - at).trim(" \t"), word))
            return true;
          at = end + 1;
        }
      }
      return false;
    }

    auto check_headers(Span<const HttpHeader> headers) -> Result<void>
    {
      for (const HttpHeader &header : headers)
      {
        // Whoever controls a line break in one of these could add headers, or a whole message.
        if (!is_token(header.name) || !is_field_text(header.value))
          return fail(Status::InvalidArgument, "a header has a character that is not allowed");
        if (ascii::equal_ignore_case(header.name, "content-length") ||
            ascii::equal_ignore_case(header.name, "transfer-encoding"))
          return fail(Status::InvalidArgument, "'{}' is written by the library: give the size of the body",
                      header.name);
      }
      return {};
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Reader

    Reader::Reader(bool is_server, const HttpLimits &limits) : m_is_server(is_server), m_limits(limits)
    {
    }

    auto Reader::feed(Span<const u8> bytes) -> void
    {
      if (m_state != State::Failed)
        append(m_input, bytes);
    }

    auto Reader::feed_end() -> void
    {
      m_has_ended = true;
    }

    auto Reader::expect_response(bool to_head, bool to_connect) -> void
    {
      m_answers_head = to_head;
      m_answers_connect = to_connect;
    }

    auto Reader::is_failed() const -> bool
    {
      return m_state == State::Failed;
    }

    auto Reader::get_refusal_status() const -> u16
    {
      return m_refusal.http_status;
    }

    auto Reader::is_done() const -> bool
    {
      return m_state == State::Done;
    }

    auto Reader::is_complete() const -> bool
    {
      return m_state == State::Done || m_state == State::EndIsDue;
    }

    auto Reader::is_idle() const -> bool
    {
      return m_state == State::FirstLine && get_unread_size() == 0;
    }

    auto Reader::has_ended() const -> bool
    {
      return m_has_ended;
    }

    auto Reader::keeps_open() const -> bool
    {
      return m_keeps_open;
    }

    auto Reader::get_unread_size() const -> usize
    {
      return m_input.size() - m_start;
    }

    auto Reader::take_unread() -> Vec<u8>
    {
      Vec<u8> out;
      append(out, Span<const u8>(m_input).subspan(m_start));
      m_input.clear();
      m_start = 0;
      m_scanned = 0;
      return out;
    }

    auto Reader::start_next() -> void
    {
      m_state = State::FirstLine;
      m_head = Part{};
      m_trailers.clear();
      m_framing = Framing::None;
      m_left = 0;
      m_body_size = 0;
      m_line_bytes = 0;
      m_empty_lines = 0;
    }

    auto Reader::refuse(u16 http_status, Status status, StringView text) -> Error
    {
      if (m_state != State::Failed)
      {
        m_state = State::Failed;
        m_refusal = Refusal{http_status, status, String(text)};
        m_keeps_open = false;
      }
      return Error::with_status(m_refusal.status, m_refusal.text);
    }

    auto Reader::fail_with(u16 http_status, Status status, StringView text) -> Result<Option<Part>>
    {
      return fail(refuse(http_status, status, text));
    }

    // Reading moves m_start. The bytes before it go away when they are at least half of all, so each byte moves only a
    // few times.
    auto Reader::drop_read_bytes() -> void
    {
      if (m_start == m_input.size())
      {
        m_input.clear();
        m_start = 0;
        m_scanned = 0;
        return;
      }
      if (m_start < MAX_PIECE || m_start < m_input.size() / 2)
        return;
      const usize scanned = m_scanned > m_start ? m_scanned - m_start : 0;
      Vec<u8> rest = take_unread();
      m_input = std::move(rest);
      m_scanned = scanned;
    }

    // The next line without its end. It counts to the size of the head.
    auto Reader::take_line(usize max_size) -> Result<Option<String>>
    {
      if (m_scanned < m_start)
        m_scanned = m_start;
      while (m_scanned < m_input.size() && m_input[m_scanned] != '\n' && m_scanned - m_start < max_size)
        ++m_scanned;
      const usize size = m_scanned - m_start;
      if (m_line_bytes + size >= max_size)
        return fail(m_state == State::ChunkSize
                        ? refuse(400, Status::LimitExceeded, "the line with the size of a chunk is too long")
                        : refuse(431, Status::LimitExceeded, "the head of the message is too large"));
      if (m_scanned == m_input.size())
        return Option<String>();
      if (size == 0 || m_input[m_scanned - 1] != '\r')
        return fail(refuse(400, Status::ParseError, "a line does not end with a carriage return and a line feed"));
      String line;
      line.reserve(size - 1);
      for (usize i = m_start; i < m_scanned - 1; ++i)
        line.push_back(static_cast<char>(m_input[i]));
      ++m_scanned;
      m_start = m_scanned;
      m_line_bytes += size + 1;
      return Option<String>(std::move(line));
    }

    auto Reader::take_body(u64 most) -> Vec<u8>
    {
      const usize here = std::min(get_unread_size(), MAX_PIECE);
      const usize size = most < here ? static_cast<usize>(most) : here;
      Vec<u8> out;
      append(out, Span<const u8>(m_input).subspan(m_start, size));
      m_start += size;
      drop_read_bytes();
      return out;
    }

    auto Reader::parse_first_line(StringView line) -> Result<void>
    {
      const usize first = line.find(' ');
      if (first == StringView::npos)
        return fail(refuse(400, Status::ParseError, "the first line is not of HTTP"));
      if (m_is_server)
      {
        const usize second = line.find(' ', first + 1);
        if (second == StringView::npos)
          return fail(refuse(400, Status::ParseError, "the first line is not of HTTP/1"));
        const StringView method = line.substr(0, first);
        const StringView target = line.substr(first + 1, second - first - 1);
        const StringView version = line.substr(second + 1);
        if (!is_token(method) || !is_target(target))
          return fail(refuse(400, Status::ParseError, "the first line of the request is wrong"));
        const Option<u8> minor = parse_version(version);
        if (!minor.has_value())
        {
          if (version.starts_with("HTTP/") && is_target(version))
            return fail(refuse(505, Status::Unsupported, "this version of HTTP is not supported"));
          return fail(refuse(400, Status::ParseError, "the first line of the request is wrong"));
        }
        m_head.request.method = String(method);
        m_head.request.target = String(target);
        m_head.request.minor_version = *minor;
        m_keeps_open = *minor > 0;
        return {};
      }
      const Option<u8> minor = parse_version(line.substr(0, first));
      // Three digits, and then the reason or nothing.
      const StringView rest = line.substr(first + 1);
      const Option<u64> status = parse_length(rest.substr(0, 3));
      if (!minor.has_value() || rest.size() < 3 || !status.has_value() || *status < 100 ||
          (rest.size() > 3 && rest[3] != ' ') || !is_field_text(rest))
        return fail(refuse(0, Status::ParseError, "the first line of the response is wrong"));
      m_head.response.status = static_cast<u16>(*status);
      if (rest.size() > 4)
        m_head.response.reason = String(rest.substr(4));
      m_head.response.minor_version = *minor;
      m_keeps_open = *minor > 0;
      return {};
    }

    auto Reader::parse_header(StringView line, bool is_trailer) -> Result<void>
    {
      Vec<HttpHeader> &headers = m_is_server ? m_head.request.headers : m_head.response.headers;
      Vec<HttpHeader> &into = is_trailer ? m_trailers : headers;
      if (into.size() >= m_limits.max_headers)
        return fail(refuse(431, Status::LimitExceeded, "there are too many headers"));
      const usize colon = line.find(':');
      // A space before the colon, or at the start of the line, is not in a name. So this also refuses folded headers.
      if (colon == StringView::npos || !is_token(line.substr(0, colon)))
        return fail(refuse(400, Status::ParseError, "a header has no right name"));
      const StringView value = line.substr(colon + 1).trim(" \t");
      if (!is_field_text(value))
        return fail(refuse(400, Status::ParseError, "a header has a character that is not allowed"));
      into.push_back(HttpHeader{String(line.substr(0, colon)), String(value)});
      return {};
    }

    auto Reader::parse_chunk_size(StringView line) -> Result<u64>
    {
      const usize semicolon = line.find(';');
      const StringView digits = (semicolon == StringView::npos ? line : line.substr(0, semicolon)).trim(" \t");
      u64 size = 0;
      bool is_right =
          !digits.empty() && digits.size() <= 16 && is_field_text(line) && line[0] != ' ' && line[0] != '\t';
      for (const char c : digits)
      {
        const char low = ascii::to_lower(c);
        u64 digit = 16;
        if (low >= '0' && low <= '9')
          digit = static_cast<u64>(low - '0');
        else if (low >= 'a' && low <= 'f')
          digit = static_cast<u64>(low - 'a') + 10;
        if (digit == 16 || !is_right)
        {
          is_right = false;
          break;
        }
        size = (size << 4) | digit;
      }
      if (!is_right)
        return fail(refuse(400, Status::ParseError, "a chunk has no right size"));
      if (size > m_limits.max_body_size - m_body_size)
        return fail(refuse(413, Status::LimitExceeded, "the body is too large"));
      return size;
    }

    // How long the body is (RFC 9112, 6.3). Everything that somebody else may read in another way is refused.
    auto Reader::find_framing() -> Result<void>
    {
      const Span<const HttpHeader> headers = m_is_server ? Span<const HttpHeader>(m_head.request.headers)
                                                         : Span<const HttpHeader>(m_head.response.headers);
      const u8 minor = m_is_server ? m_head.request.minor_version : m_head.response.minor_version;
      const usize lengths = count_headers(headers, "content-length");
      const usize codings = count_headers(headers, "transfer-encoding");
      if (lengths > 1 || (codings > 0 && (lengths > 0 || minor == 0)))
        return fail(refuse(400, Status::ParseError, "the headers give more than one length of the body"));
      Option<u64> length;
      for (const HttpHeader &header : headers)
      {
        if (ascii::equal_ignore_case(header.name, "transfer-encoding") &&
            (codings > 1 || !ascii::equal_ignore_case(header.value, "chunked")))
          return fail(refuse(501, Status::Unsupported, "a transfer coding other than chunked is not supported"));
        if (ascii::equal_ignore_case(header.name, "content-length"))
        {
          length = parse_length(header.value);
          if (!length.has_value())
            return fail(refuse(400, Status::ParseError, "Content-Length is no number"));
        }
      }

      if (!m_is_server)
      {
        const u16 status = m_head.response.status;
        if (m_answers_head || status < 200 || status == 204 || status == 304 || (m_answers_connect && status < 300))
        {
          m_framing = Framing::None;
          return {};
        }
      }
      if (codings > 0)
        m_framing = Framing::Chunked;
      else if (length.has_value())
        m_framing = Framing::Fixed;
      else
        m_framing = m_is_server ? Framing::None : Framing::UntilEnd;
      m_left = length.value_or(0);
      if (m_left > m_limits.max_body_size)
        return fail(refuse(413, Status::LimitExceeded, "the body is too large"));
      return {};
    }

    auto Reader::finish_head() -> Result<Part>
    {
      AU_TRY(find_framing());
      m_line_bytes = 0;
      const Vec<HttpHeader> &headers = m_is_server ? m_head.request.headers : m_head.response.headers;
      if (has_word(headers, "connection", "close") || m_framing == Framing::UntilEnd)
        m_keeps_open = false;
      if (m_is_server && m_head.request.minor_version > 0 && count_headers(headers, "host") != 1)
        return fail(refuse(400, Status::ParseError, "the request needs one Host header"));

      m_head.kind = PartKind::Head;
      switch (m_framing)
      {
      case Framing::None:
        m_state = State::EndIsDue;
        break;
      case Framing::Fixed:
        m_state = m_left == 0 ? State::EndIsDue : State::FixedBody;
        break;
      case Framing::Chunked:
        m_state = State::ChunkSize;
        break;
      case Framing::UntilEnd:
        m_state = State::BodyUntilEnd;
        break;
      }
      const u16 status = m_head.response.status;
      const bool is_interim = !m_is_server && status < 200 && status != 101;
      Part part = std::move(m_head);
      m_head = Part{};
      if (is_interim)
      {
        part.kind = PartKind::Interim;
        start_next();
      }
      return part;
    }

    auto Reader::next() -> Result<Option<Part>>
    {
      while (true)
      {
        const usize before = m_start;
        switch (m_state)
        {
        case State::FirstLine: {
          const Option<String> line = AU_TRY(take_line(m_limits.max_head_size));
          if (!line.has_value())
            break;
          if (line->empty())
          {
            ++m_empty_lines;
            if (!m_is_server || m_empty_lines > MAX_EMPTY_LINES)
              return fail_with(400, Status::ParseError, "there is an empty line where a message should start");
            continue;
          }
          AU_TRY(parse_first_line(*line));
          m_state = State::Headers;
          continue;
        }
        case State::Headers: {
          const Option<String> line = AU_TRY(take_line(m_limits.max_head_size));
          if (!line.has_value())
            break;
          if (line->empty())
          {
            Part part = AU_TRY(finish_head());
            drop_read_bytes();
            return Option<Part>(std::move(part));
          }
          AU_TRY(parse_header(*line, false));
          continue;
        }
        case State::FixedBody:
        case State::ChunkData:
        case State::BodyUntilEnd: {
          if (get_unread_size() == 0)
          {
            if (m_state != State::BodyUntilEnd || !m_has_ended)
              break;
            m_state = State::EndIsDue;
            continue;
          }
          const bool is_counted = m_state != State::BodyUntilEnd;
          Part part;
          part.kind = PartKind::Body;
          part.body = take_body(is_counted ? m_left : ~u64{0});
          if (is_counted)
          {
            m_left -= part.body.size();
            if (m_left == 0)
              m_state = m_state == State::ChunkData ? State::ChunkEnd : State::EndIsDue;
          }
          else if (part.body.size() > m_limits.max_body_size - m_body_size)
            return fail_with(413, Status::LimitExceeded, "the body is too large");
          m_body_size += part.body.size();
          return Option<Part>(std::move(part));
        }
        case State::ChunkSize: {
          const Option<String> line = AU_TRY(take_line(MAX_CHUNK_LINE));
          if (!line.has_value())
            break;
          m_line_bytes = 0;
          m_left = AU_TRY(parse_chunk_size(*line));
          m_state = m_left == 0 ? State::Trailers : State::ChunkData;
          continue;
        }
        case State::ChunkEnd: {
          if (get_unread_size() < 2)
            break;
          if (m_input[m_start] != '\r' || m_input[m_start + 1] != '\n')
            return fail_with(400, Status::ParseError, "a chunk does not end where it should");
          m_start += 2;
          m_state = State::ChunkSize;
          continue;
        }
        case State::Trailers: {
          const Option<String> line = AU_TRY(take_line(m_limits.max_head_size));
          if (!line.has_value())
            break;
          if (line->empty())
            m_state = State::EndIsDue;
          else
            AU_TRY(parse_header(*line, true));
          continue;
        }
        case State::EndIsDue: {
          Part part;
          part.kind = PartKind::End;
          part.trailers = std::move(m_trailers);
          m_trailers = Vec<HttpHeader>();
          m_state = State::Done;
          return Option<Part>(std::move(part));
        }
        case State::Done:
          return Option<Part>();
        case State::Failed:
          return fail(refuse(0, Status::InvalidState, ""));
        }

        // There is not enough. That is an error if nothing more comes, but not between two messages.
        if (m_has_ended && !(m_state == State::FirstLine && get_unread_size() == 0))
          return fail_with(400, Status::Closed, "the connection ended in the middle of a message");
        if (before != m_start)
          drop_read_bytes();
        return Option<Part>();
      }
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Writer

    Writer::Writer(const HttpLimits &limits) : m_limits(limits)
    {
    }

    auto Writer::get_output() const -> Span<const u8>
    {
      return Span<const u8>(m_output).subspan(m_sent);
    }

    auto Writer::drop_output(usize size) -> void
    {
      m_sent += std::min(size, m_output.size() - m_sent);
      if (m_sent == m_output.size())
      {
        m_output.clear();
        m_sent = 0;
      }
      else if (m_sent >= MAX_PIECE && m_sent >= m_output.size() / 2)
      {
        Vec<u8> rest;
        append(rest, get_output());
        m_output = std::move(rest);
        m_sent = 0;
      }
    }

    auto Writer::has_room() const -> bool
    {
      return m_output.size() - m_sent < m_limits.max_output_size;
    }

    auto Writer::put_bytes(Span<const u8> bytes) -> void
    {
      append(m_output, bytes);
    }

    auto Writer::put_text(StringView text) -> void
    {
      for (const char c : text)
        m_output.push_back(static_cast<u8>(c));
    }

    auto Writer::put_headers(Span<const HttpHeader> headers) -> void
    {
      for (const HttpHeader &header : headers)
      {
        put_text(header.name);
        put_text(": ");
        put_text(header.value);
        put_text("\r\n");
      }
    }

    auto Writer::start_body(Framing framing, u64 size) -> void
    {
      m_framing = framing;
      m_left = size;
    }

    auto Writer::put_body(Span<const u8> bytes) -> Result<void>
    {
      switch (m_framing)
      {
      case Framing::None:
        if (!bytes.empty())
          return fail(Status::InvalidState, "this message has no body");
        return {};
      case Framing::Fixed:
        if (bytes.size() > m_left)
          return fail(Status::InvalidArgument, "the body is longer than the size that was given");
        m_left -= bytes.size();
        break;
      case Framing::Chunked:
        // An empty chunk is the end.
        if (bytes.empty())
          return {};
        put_text(String::format("{:x}\r\n", bytes.size()));
        put_bytes(bytes);
        put_text("\r\n");
        return {};
      case Framing::UntilEnd:
        break;
      }
      put_bytes(bytes);
      return {};
    }

    auto Writer::finish_body() -> Result<void>
    {
      if (m_framing == Framing::Fixed && m_left != 0)
        return fail(Status::InvalidState, "the body is {} bytes shorter than the size that was given", m_left);
      if (m_framing == Framing::Chunked)
        put_text("0\r\n\r\n");
      m_framing = Framing::None;
      m_left = 0;
      return {};
    }
  } // namespace internal
} // namespace ianet

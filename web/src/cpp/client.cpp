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

module ianet.web;

import :wire;

namespace ianet
{
  using internal::Wire;

  namespace
  {
    /** @brief The parts of an address such as "https://example.com:8443/a?b=c#d". */
    struct Address
    {
      bool is_encrypted{false};
      String host;      // Without the brackets of IPv6.
      String authority; // As in the Host header.
      String target;
      u16 port{0};
    };

    auto parse_address(StringView url) -> Result<Address>
    {
      for (const char c : url)
      {
        if (static_cast<u8>(c) <= 0x20 || static_cast<u8>(c) >= 0x7F)
          return fail(Status::InvalidArgument, "an address has only visible ASCII, and the rest as %XX");
      }
      const usize scheme_end = url.find("://");
      if (scheme_end == StringView::npos)
        return fail(Status::InvalidArgument, "an address starts with http:// or https://");
      Address out;
      const StringView scheme = url.substr(0, scheme_end);
      if (ascii::equal_ignore_case(scheme, "https"))
        out.is_encrypted = true;
      else if (!ascii::equal_ignore_case(scheme, "http"))
        return fail(Status::Unsupported, "only http:// and https:// are supported");
      out.port = out.is_encrypted ? 443 : 80;

      StringView rest = url.substr(scheme_end + 3);
      rest = rest.substr(0, std::min(rest.find('#'), rest.size()));
      const usize authority_end = std::min(std::min(rest.find('/'), rest.find('?')), rest.size());
      const StringView authority = rest.substr(0, authority_end);
      const StringView path = rest.substr(authority_end);
      // "http://bank.example@evil.example/" only looks like the bank.
      if (authority.find('@') != StringView::npos)
        return fail(Status::InvalidArgument, "an address with a user name is not supported");

      StringView port;
      if (authority.starts_with("["))
      {
        const usize bracket = authority.find(']');
        if (bracket == StringView::npos)
          return fail(Status::InvalidArgument, "the address of IPv6 does not end");
        out.host = String(authority.substr(1, bracket - 1));
        const IpAddress address = AU_TRY(IpAddress::parse(out.host));
        if (address.family != AddressFamily::V6)
          return fail(Status::InvalidArgument, "only addresses of IPv6 have brackets");
        port = authority.substr(bracket + 1);
      }
      else
      {
        const usize colon = std::min(authority.find(':'), authority.size());
        out.host = String(authority.substr(0, colon));
        port = authority.substr(colon);
      }
      if (out.host.empty())
        return fail(Status::InvalidArgument, "the address has no host");
      if (!port.empty())
      {
        if (!port.starts_with(":") || port.size() < 2)
          return fail(Status::InvalidArgument, "the port of the address is wrong");
        const auto number = parse_digits<u16>(port.substr(1));
        if (number.is_err() || *number == 0)
          return fail(Status::InvalidArgument, "the port of the address is wrong");
        out.port = *number;
      }
      out.authority = String(authority);
      if (!path.starts_with("/"))
        out.target.push_back('/');
      out.target += path;
      return out;
    }

    // What is left until then, but never 0, because that means no limit.
    auto get_time_left(u64 deadline_ns) -> Result<u32>
    {
      const u64 now = time::monotonic_ns();
      if (now >= deadline_ns)
        return fail(Status::Timeout, "the server did not answer in time");
      return static_cast<u32>(std::min<u64>((deadline_ns - now) / 1000000 + 1, 0x7FFFFFFF));
    }

    // Everything of the response that is here. True when it is complete.
    auto take_events(HttpClientConnection &http, WebResponse &response) -> Result<bool>
    {
      while (true)
      {
        Option<HttpResponseEvent> event = AU_TRY(http.next());
        if (!event.has_value())
          return false;
        switch (event->kind)
        {
        case HttpResponseEventKind::Interim:
          break;
        case HttpResponseEventKind::Head:
          response.head = std::move(event->response);
          if (http.is_tunnel())
            return fail(Status::Unsupported, "the server changed to another protocol");
          break;
        case HttpResponseEventKind::Body:
          for (const u8 b : event->body)
            response.body.push_back(b);
          break;
        case HttpResponseEventKind::End:
          return true;
        }
      }
    }

    auto exchange(Wire &wire, HttpClientConnection &http, u64 deadline_ns) -> Result<WebResponse>
    {
      WebResponse response;
      Vec<u8> buffer;
      buffer.resize(usize{32} * 1024);
      Poller poller = AU_TRY(Poller::create());
      bool can_write = true;
      while (true)
      {
        bool has_moved = false;
        if (can_write)
        {
          // A server can answer and close before it has read everything. Then its answer is still there.
          const auto sent = internal::carry_out(wire, http);
          can_write = sent.is_ok();
          has_moved = sent.is_ok() && !sent->is_nothing();
        }
        const auto came = internal::carry_in(wire, http, buffer, true);
        if (came.is_err())
        {
          AU_UNUSED(internal::carry_out(wire, http)); // TLS tells the other side what is wrong.
          return fail(came.unwrap_err());
        }
        if (AU_TRY(take_events(http, response)))
          return response;
        const u32 left = AU_TRY(get_time_left(deadline_ns));
        if (has_moved || !came->is_nothing())
          continue;
        if (wire.has_ended)
          return fail(Status::Closed, "the connection ended before the response");
        const bool waits_for_room = can_write && internal::has_output(wire, http);
        AU_TRY(poller.watch(wire.socket, 1, waits_for_room ? Interest::ReadAndWrite : Interest::Read));
        std::array<Event, 2> events{};
        AU_TRY_DISCARD(poller.wait_into(events, left));
      }
    }
  } // namespace

  struct WebClient::State
  {
    WebClientOptions options;
    Option<TlsClientContext> tls;
    String tls_failure; // Why there is none. That only matters for https.
  };

  WebClient::WebClient(State state) : m_state(make_box<State>(std::move(state)))
  {
  }

  WebClient::WebClient(WebClient &&other) noexcept = default;
  auto WebClient::operator=(WebClient &&other) noexcept -> WebClient & = default;
  WebClient::~WebClient() = default;

  auto WebClient::create(const WebClientOptions &options) -> Result<WebClient>
  {
    State state;
    state.options = options;
    if (state.options.tls.protocols.empty())
      state.options.tls.protocols.push_back(String("http/1.1"));
    auto tls = TlsClientContext::create(state.options.tls);
    if (tls.is_ok())
      state.tls = std::move(tls).unwrap();
    else if (tls.unwrap_err().status() == Status::NotFound) // A small computer without a list of roots.
      state.tls_failure = tls.unwrap_err().describe();
    else
      return fail(std::move(tls).unwrap_err());
    return WebClient(std::move(state));
  }

  auto WebClient::get(StringView url) const -> Result<WebResponse>
  {
    return send("GET", url);
  }

  auto WebClient::post(StringView url, StringView content_type, Span<const u8> body) const -> Result<WebResponse>
  {
    Vec<HttpHeader> headers;
    headers.push_back(HttpHeader{String("Content-Type"), String(content_type)});
    return send("POST", url, headers, body);
  }

  auto WebClient::send(StringView method, StringView url, const Vec<HttpHeader> &headers, Span<const u8> body) const
      -> Result<WebResponse>
  {
    const Address address = AU_TRY(parse_address(url));
    if (address.is_encrypted && !m_state->tls.has_value())
      return fail(Status::NotFound, "https is not possible here: {}", m_state->tls_failure);

    HttpRequest head;
    head.method = String(method);
    head.target = address.target;
    head.headers.push_back(HttpHeader{String("Host"), address.authority});
    head.headers.push_back(HttpHeader{String("Connection"), String("close")});
    for (const HttpHeader &header : headers)
    {
      if (ascii::equal_ignore_case(header.name, "Host") || ascii::equal_ignore_case(header.name, "Connection"))
        return fail(Status::InvalidArgument, "the client writes the header {} itself", header.name);
      head.headers.push_back(header);
    }
    HttpClientConnection http(m_state->options.limits);
    AU_TRY(http.request(head, body)); // Before there is a connection, because it checks the headers.

    ConnectOptions connect;
    connect.timeout_ms = m_state->options.connect_timeout_ms;
    Option<TlsSession> session;
    if (const Option<TlsClientContext> &tls = m_state->tls; address.is_encrypted && tls.has_value())
      session = AU_TRY(tls->create_session(address.host));
    Connection socket = AU_TRY(Connection::connect(address.host, address.port, connect));
    Wire wire{std::move(socket), std::move(session), false};

    const u32 timeout_ms = m_state->options.timeout_ms;
    const u64 deadline_ns = timeout_ms == 0 ? static_cast<u64>(-1) : time::monotonic_ns() + u64{timeout_ms} * 1000000;
    return exchange(wire, http, deadline_ns);
  }
} // namespace ianet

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
#include <utility>

#include <auxid/macros.hpp>

module ianet.tls;

import :native;

namespace ianet
{
  using native::Step;

  namespace internal
  {
    // What all sessions of a context share. It never changes.
    struct TlsShared
    {
      native::Context context;
      bool is_server{false};
      bool checks_peer{false};
      bool allows_wildcards{false};
      TlsVersion oldest_version{TlsVersion::V12};
      String groups;
      Vec<String> protocols;
      Vec<u8> protocol_list; // The same in the form of the message. A server's context points to it.
      Vec<String> peer_names;
    };
  } // namespace internal

  namespace
  {
    using internal::TlsShared;

    // A record has at most 16 KiB, so this is enough to go on at any time.
    constexpr usize MAX_UNREAD = usize{256} * 1024;
    constexpr usize MAX_OUTPUT = usize{256} * 1024;
    // A handshake has a few certificates. More than this is an attack.
    constexpr usize MAX_HANDSHAKE = usize{1024} * 1024;

    auto is_name(StringView name) -> bool
    {
      AU_EXAMPLE(is_name("example.com"));
      AU_EXAMPLE(is_name("::1"));
      AU_EXAMPLE(!is_name(""));
      AU_EXAMPLE(!is_name("*.example.com"));
      constexpr usize LONGEST = 253;
      if (name.empty() || name.size() > LONGEST)
        return false;
      for (const char c : name)
      {
        if (static_cast<u8>(c) <= 0x20 || static_cast<u8>(c) >= 0x7F || c == '*')
          return false;
      }
      return true;
    }

    // Each protocol with its length in front.
    auto to_protocol_list(const Vec<String> &protocols) -> Result<Vec<u8>>
    {
      Vec<u8> out;
      for (const String &protocol : protocols)
      {
        if (protocol.empty() || protocol.size() > 255)
          return fail(Status::InvalidArgument, "the name of a protocol has 1 to 255 bytes");
        out.push_back(static_cast<u8>(protocol.size()));
        for (const char c : protocol)
          out.push_back(static_cast<u8>(c));
      }
      if (out.size() > 0xFFFF)
        return fail(Status::LimitExceeded, "there are too many protocols");
      return out;
    }

    auto is_in_list(StringView list, StringView one) -> bool
    {
      AU_EXAMPLE(is_in_list("a:b:c", "c"));
      AU_EXAMPLE(!is_in_list("a:bc", "b"));
      AU_EXAMPLE(!is_in_list("a:b", ""));
      if (one.empty())
        return false;
      usize start = 0;
      while (start <= list.size())
      {
        const usize colon = list.find(':', start);
        const usize end = colon == StringView::npos ? list.size() : colon;
        if (list.substr(start, end - start) == one)
          return true;
        start = end + 1;
      }
      return false;
    }
  } // namespace

  // -------------------------------------------------------------------------------------------------------------------
  // Contexts

  TlsServerContext::TlsServerContext(Arc<const TlsShared> shared) : m_shared(std::move(shared))
  {
  }

  TlsServerContext::TlsServerContext(TlsServerContext &&other) noexcept = default;
  auto TlsServerContext::operator=(TlsServerContext &&other) noexcept -> TlsServerContext & = default;
  TlsServerContext::~TlsServerContext() = default;

  auto TlsServerContext::create(const TlsServerOptions &options) -> Result<TlsServerContext>
  {
    for (const String &name : options.client_names)
    {
      if (!is_name(name))
        return fail(Status::InvalidArgument, "'{}' cannot be the name of a client", name);
    }
    if (!options.client_names.empty() && options.client_roots_pem.empty())
      return fail(Status::InvalidArgument, "names of clients need a root that vouches for them");

    TlsShared shared;
    shared.context = AU_TRY(native::create_context(options.oldest_version == TlsVersion::V13, options.groups));
    AU_TRY(native::use_certificate(shared.context, options.certificate.chain_pem, options.certificate.key_pem));
    if (!options.client_roots_pem.empty())
    {
      if (AU_TRY(native::trust(shared.context, options.client_roots_pem)) == 0)
        return fail(Status::ParseError, "there is no certificate in the roots for clients");
      native::require_peer_certificate(shared.context, true);
      shared.checks_peer = true;
    }
    shared.is_server = true;
    shared.oldest_version = options.oldest_version;
    shared.groups = options.groups;
    shared.protocols = options.protocols;
    shared.protocol_list = AU_TRY(to_protocol_list(options.protocols));
    shared.peer_names = options.client_names;

    auto owned = make_arc<const TlsShared>(std::move(shared));
    if (!owned->protocol_list.empty())
    {
      // SAFETY: every session holds this Arc, and what it points to is constant.
      AU_UNSAFE native::choose_protocol(owned->context, owned->protocol_list);
    }
    return TlsServerContext(std::move(owned));
  }

  TlsClientContext::TlsClientContext(Arc<const TlsShared> shared) : m_shared(std::move(shared))
  {
  }

  TlsClientContext::TlsClientContext(TlsClientContext &&other) noexcept = default;
  auto TlsClientContext::operator=(TlsClientContext &&other) noexcept -> TlsClientContext & = default;
  TlsClientContext::~TlsClientContext() = default;

  auto TlsClientContext::create(const TlsClientOptions &options) -> Result<TlsClientContext>
  {
    TlsShared shared;
    shared.context = AU_TRY(native::create_context(options.oldest_version == TlsVersion::V13, options.groups));
    if (!options.certificate.chain_pem.empty() || !options.certificate.key_pem.empty())
      AU_TRY(native::use_certificate(shared.context, options.certificate.chain_pem, options.certificate.key_pem));
    if (options.checks_server)
    {
      if (options.roots_pem.empty())
        AU_TRY(native::trust_system(shared.context));
      else if (AU_TRY(native::trust(shared.context, options.roots_pem)) == 0)
        return fail(Status::ParseError, "there is no certificate in the trusted roots");
      native::require_peer_certificate(shared.context, false);
      shared.checks_peer = true;
    }
    shared.protocol_list = AU_TRY(to_protocol_list(options.protocols));
    if (!shared.protocol_list.empty())
      AU_TRY(native::offer_protocols(shared.context, shared.protocol_list));
    shared.oldest_version = options.oldest_version;
    shared.groups = options.groups;
    shared.protocols = options.protocols;
    shared.allows_wildcards = options.allows_wildcards;
    return TlsClientContext(make_arc<const TlsShared>(std::move(shared)));
  }

  // -------------------------------------------------------------------------------------------------------------------
  // TlsSession

  struct TlsSession::State
  {
    Arc<const TlsShared> shared;
    native::Session session; // Goes before the context.
    Vec<String> peer_names;  // The certificate of the other side needs one of them, if there are some.

    Vec<u8> output;
    usize sent{0};
    usize handshake_bytes{0};

    bool is_ready{false};
    bool has_ended{false};     // Nothing more comes, says who calls.
    bool heard_goodbye{false}; // Nothing more comes, says the other side.
    bool said_goodbye{false};
    Option<Status> failure;
    String failure_text;
    TlsInfo info;
  };

  TlsSession::TlsSession(State state) : m_state(make_box<State>(std::move(state)))
  {
  }

  TlsSession::TlsSession(TlsSession &&other) noexcept = default;
  auto TlsSession::operator=(TlsSession &&other) noexcept -> TlsSession & = default;
  TlsSession::~TlsSession() = default;

  auto TlsServerContext::create_session() const -> Result<TlsSession>
  {
    TlsSession::State state;
    state.shared = m_shared;
    state.session = AU_TRY(native::create_session(m_shared->context, true));
    state.peer_names = m_shared->peer_names;
    return TlsSession(std::move(state));
  }

  auto TlsClientContext::create_session(StringView server_name) const -> Result<TlsSession>
  {
    if (!is_name(server_name))
      return fail(Status::InvalidArgument, "'{}' cannot be the name of a server", server_name.substr(0, 100));
    const String name(server_name);
    TlsSession::State state;
    state.shared = m_shared;
    state.session = AU_TRY(native::create_session(m_shared->context, false));
    AU_TRY(native::set_server_name(state.session, name, m_shared->checks_peer, m_shared->allows_wildcards));
    if (m_shared->checks_peer)
      state.peer_names.push_back(name);
    return TlsSession(std::move(state));
  }

  auto TlsSession::fail_with(Error error) -> Error
  {
    if (!m_state->failure.has_value())
    {
      m_state->failure = error.status();
      m_state->failure_text = error.message.value_or(String());
    }
    collect_output(); // It says to the other side what is wrong.
    return get_failure();
  }

  auto TlsSession::get_failure() const -> Error
  {
    return Error::with_status(m_state->failure.value_or(Status::Internal), m_state->failure_text);
  }

  auto TlsSession::collect_output() -> void
  {
    Vec<u8> output = std::exchange(m_state->output, Vec<u8>());
    native::take_output(m_state->session, output);
    m_state->output = std::move(output);
  }

  auto TlsSession::feed(Span<const u8> bytes) -> Result<void>
  {
    if (m_state->failure.has_value() || m_state->heard_goodbye)
      return {}; // Nobody will read it.
    if (native::get_pending_input(m_state->session) > MAX_UNREAD)
      return fail(Status::LimitExceeded, "read what is here before there is more");
    if (!m_state->is_ready)
    {
      m_state->handshake_bytes += bytes.size();
      if (m_state->handshake_bytes > MAX_HANDSHAKE)
        return fail(fail_with(Error::with_status(Status::LimitExceeded, String("the handshake is too large"))));
    }
    if (!native::give_input(m_state->session, bytes))
      return fail(fail_with(Error::with_status(Status::OutOfMemory, String("there is no memory for what came"))));
    return {};
  }

  auto TlsSession::feed_end() -> void
  {
    m_state->has_ended = true;
  }

  // The library checks nearly all of this too. But then a wrong setting would be enough to lose it.
  auto TlsSession::check_peer() -> Result<void>
  {
    const Arc<const TlsShared> owner = m_state->shared;
    const TlsShared &shared = *owner;
    native::Agreed agreed = native::get_agreed(m_state->session);
    if (!agreed.is_finished)
      return fail(Status::InvalidState, "the handshake is not finished");
    if (agreed.version != 13 && (agreed.version != 12 || shared.oldest_version == TlsVersion::V13))
      return fail(Status::ValidationFailed, "this version of TLS is not allowed");
    if (!is_in_list(shared.groups, agreed.group) || agreed.cipher.empty())
      return fail(Status::ValidationFailed, "both agreed on something that is not allowed");
    if (agreed.is_resumed || agreed.has_early_data)
      return fail(Status::ValidationFailed, "resumption and early data are not allowed");
    if (shared.checks_peer && !agreed.is_verified)
      return fail(Status::ValidationFailed, "nobody who is trusted vouches for the other side");
    if (!agreed.protocol.empty())
    {
      bool is_known = false;
      for (const String &protocol : shared.protocols)
        is_known = is_known || protocol == agreed.protocol;
      if (!is_known)
        return fail(Status::ValidationFailed, "the other side chose a protocol that nobody offered");
    }

    TlsInfo info;
    if (shared.checks_peer && !m_state->peer_names.empty())
    {
      for (const String &name : m_state->peer_names)
      {
        if (native::has_peer_name(m_state->session, name, shared.allows_wildcards))
        {
          info.peer_name = name;
          break;
        }
      }
      if (info.peer_name.empty())
        return fail(Status::ValidationFailed, "the certificate of the other side has another name");
    }
    info.version = agreed.version == 13 ? TlsVersion::V13 : TlsVersion::V12;
    info.cipher = std::move(agreed.cipher);
    info.group = std::move(agreed.group);
    info.protocol = std::move(agreed.protocol);
    info.server_name = std::move(agreed.server_name);
    m_state->info = std::move(info);
    return {};
  }

  auto TlsSession::advance() -> Result<bool>
  {
    if (m_state->failure.has_value())
      return fail(get_failure());
    if (m_state->is_ready)
      return true;
    const Step step = native::handshake(m_state->session);
    if (step == Step::Done)
    {
      auto checked = check_peer();
      if (checked.is_err())
        return fail(fail_with(std::move(checked).unwrap_err()));
      m_state->is_ready = true;
      collect_output();
      return true;
    }
    if (step == Step::NeedsInput)
    {
      collect_output();
      if (m_state->has_ended)
        return fail(fail_with(Error::with_status(Status::Closed, String("the connection ended in the handshake"))));
      return false;
    }
    return fail(fail_with(native::to_error(Status::ValidationFailed, "the handshake failed")));
  }

  auto TlsSession::shake_hands() -> Result<bool>
  {
    return advance();
  }

  auto TlsSession::is_ready() const -> bool
  {
    return m_state->is_ready;
  }

  auto TlsSession::read_into(Span<u8> buffer) -> Result<Option<usize>>
  {
    if (buffer.empty())
      return fail(Status::InvalidArgument, "there is no room to read into");
    if (m_state->heard_goodbye)
      return Option<usize>(usize{0});
    if (!AU_TRY(advance()))
      return Option<usize>();

    const native::StepResult got = native::read(m_state->session, buffer);
    if (got.step == Step::Failed)
      return fail(fail_with(native::to_error(Status::ValidationFailed, "what came is wrong")));
    // If the other side asked for new keys, they go out now and not with the next data, which may never come.
    if (!m_state->said_goodbye && native::is_key_update_waiting(m_state->session) &&
        !native::send_key_update(m_state->session))
      return fail(fail_with(Error::with_status(Status::Internal, String("the keys cannot be changed"))));
    collect_output();
    if (got.step == Step::Closed)
    {
      m_state->heard_goodbye = true;
      return Option<usize>(usize{0});
    }
    if (got.step == Step::NeedsInput)
    {
      // Without a goodbye, somebody in between may have cut it.
      if (m_state->has_ended)
        return fail(fail_with(Error::with_status(
            Status::Closed, String("the connection ended without a goodbye, so something can be missing"))));
      return Option<usize>();
    }
    return Option<usize>(got.size);
  }

  auto TlsSession::write(Span<const u8> data) -> Result<void>
  {
    if (m_state->failure.has_value())
      return fail(get_failure());
    if (!m_state->is_ready || m_state->said_goodbye)
      return fail(Status::InvalidState, "a session can only be written to between the handshake and its end");
    usize done = 0;
    while (done < data.size())
    {
      const native::StepResult put = native::write(m_state->session, data.subspan(done));
      if (put.step != Step::Done)
        return fail(fail_with(native::to_error(Status::Internal, "cannot encrypt")));
      done += put.size;
    }
    collect_output();
    return {};
  }

  auto TlsSession::finish() -> void
  {
    if (m_state->said_goodbye || m_state->failure.has_value())
      return;
    if (!m_state->is_ready)
    {
      fail_with(Error::with_status(Status::Closed, String("the session ended before its handshake was done")));
      return;
    }
    m_state->said_goodbye = true;
    native::say_goodbye(m_state->session);
    collect_output();
  }

  auto TlsSession::get_output() const -> Span<const u8>
  {
    return Span<const u8>(m_state->output).subspan(m_state->sent);
  }

  auto TlsSession::drop_output(usize size) -> void
  {
    m_state->sent += std::min(size, m_state->output.size() - m_state->sent);
    if (m_state->sent == m_state->output.size())
    {
      m_state->output.clear();
      m_state->sent = 0;
    }
  }

  auto TlsSession::has_room() const -> bool
  {
    return get_output().size() < MAX_OUTPUT;
  }

  auto TlsSession::wants() const -> TlsWants
  {
    TlsWants out;
    out.write = !get_output().empty();
    const bool nothing_comes = m_state->has_ended || m_state->heard_goodbye;
    out.close = !out.write && (m_state->failure.has_value() || (m_state->said_goodbye && nothing_comes));
    out.read = !m_state->failure.has_value() && !nothing_comes && has_room() &&
               native::get_pending_input(m_state->session) <= MAX_UNREAD;
    return out;
  }

  auto TlsSession::get_info() const -> Result<TlsInfo>
  {
    if (!m_state->is_ready)
      return fail(Status::InvalidState, "the handshake is not finished");
    return m_state->info;
  }

  auto TlsSession::export_key(StringView label, usize size) const -> Result<Vec<u8>>
  {
    if (!m_state->is_ready)
      return fail(Status::InvalidState, "the handshake is not finished");
    if (label.empty() || size == 0)
      return fail(Status::InvalidArgument, "a key needs a label and a size");
    Vec<u8> out;
    out.resize(size);
    if (!native::export_key(m_state->session, label, out))
      return fail(native::to_error(Status::InvalidArgument, "the key cannot be made"));
    return out;
  }

  auto TlsSession::update_keys() -> Result<void>
  {
    if (!m_state->is_ready || m_state->said_goodbye || m_state->failure.has_value())
      return fail(Status::InvalidState, "the session is not in use");
    if (m_state->info.version != TlsVersion::V13)
      return fail(Status::Unsupported, "only TLS 1.3 can change its keys");
    if (!native::start_key_update(m_state->session) || !native::send_key_update(m_state->session))
      return fail(fail_with(Error::with_status(Status::Internal, String("the keys cannot be changed"))));
    collect_output();
    return {};
  }
} // namespace ianet

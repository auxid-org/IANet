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
#include <memory>
#include <utility>

#include <auxid/macros.hpp>

module ianet.crypto;

import :ssl;
import :state;

namespace ianet::crypto
{
  namespace
  {
    auto has_nul(const String &text) -> bool
    {
      return text.find('\0') != String::npos;
    }

    auto is_text(const String &text) -> bool
    {
      return !text.empty() && !has_nul(text);
    }

    auto is_peer_name(const String &name) -> bool
    {
      constexpr usize LONGEST_NAME = 253;
      return is_text(name) && name.size() <= LONGEST_NAME && name.find('*') == String::npos;
    }

    // What is wrong with the settings, or an empty text.
    auto wrong_settings(const TlsContextConfig &config) -> StringView AU_IN(static)
    {
      const TlsCredentials &files = config.credentials;
      if (has_nul(files.certificate_file) || has_nul(files.private_key_file) || has_nul(files.trust_store_file))
        return "TLS credential paths must not contain NUL bytes";
      if (files.certificate_file.empty() != files.private_key_file.empty())
        return "TLS certificate and private key must be configured together";
      if (config.role == TlsRole::server && files.certificate_file.empty())
        return "server TLS configuration requires a certificate and private key";
      if (config.peer_verification != TlsPeerVerification::none && files.trust_store_file.empty())
        return "verified TLS configuration requires a trust store";
      if (!is_text(config.profile.key_exchange_group) || !is_text(config.profile.cipher_suite))
        return "TLS profile group and cipher must be non-empty";
      if (config.role == TlsRole::client && !config.allowed_peer_names.empty())
        return "client peer identity is configured per TLS session";
      if (config.role == TlsRole::server && config.peer_verification == TlsPeerVerification::certificate_and_identity)
      {
        if (config.allowed_peer_names.empty())
          return "server TLS configuration requires at least one allowed client name";
        for (const String &name : config.allowed_peer_names)
          if (!is_peer_name(name))
            return "server TLS configuration contains an invalid client name";
      }
      return "";
    }

    // The key-exchange group of the settings is a list with colons, the preferred one first. The one that was
    // negotiated has to be in it, so that nobody can talk both sides into a group that was never offered.
    auto is_in_list(StringView list, StringView group) -> bool
    {
      if (group.empty())
        return false;
      usize start = 0;
      for (usize i = 0; i <= list.size(); ++i)
        if (i == list.size() || list[i] == ':')
        {
          if (list.substr(start, i - start) == group)
            return true;
          start = i + 1;
        }
      return false;
    }

    // After the handshake: whether this is the connection that was asked for.
    auto validate(SessionState &session) -> Result<void>
    {
      const detail::Negotiated n = detail::negotiated(session.native);
      if (!n.finished)
        return fail("TLS handshake is not complete");
      if (!n.is_tls13)
        return fail("TLS peer negotiated a disallowed protocol version");
      if (!is_in_list(session.profile.key_exchange_group, n.group))
        return fail("TLS peer negotiated a disallowed key-exchange group");
      if (n.cipher.empty() || session.profile.cipher_suite != n.cipher)
        return fail("TLS peer negotiated a disallowed cipher suite");
      if (session.peer_verification != TlsPeerVerification::none && !n.verified)
        return fail("TLS peer certificate verification failed");
      if (n.reused)
        return fail("TLS session resumption is disabled");
      if (n.early_data)
        return fail("TLS early data is disabled");
      if (session.peer_verification == TlsPeerVerification::none)
        return {};

      const detail::CertificatePtr certificate = detail::peer_certificate(session.native);
      if (!certificate)
        return fail("TLS peer did not provide a certificate");
      if (session.peer_verification == TlsPeerVerification::certificate)
        return {};
      for (const String &name : session.expected_peer_names)
        if (detail::matches(certificate, name, session.identity_matching))
        {
          session.peer_identity = name;
          return {};
        }
      return fail("authenticated peer certificate does not match an allowed identity");
    }

    auto to_io_result(detail::StepResult result, StringView operation) -> Result<TlsIoResult>
    {
      switch (result.step)
      {
      case detail::Step::done:
        return TlsIoResult{TlsIoState::complete, result.size};
      case detail::Step::needs_input:
        return TlsIoResult{TlsIoState::needs_input, 0};
      case detail::Step::needs_output:
        return TlsIoResult{TlsIoState::needs_output, 0};
      case detail::Step::closed:
        return TlsIoResult{TlsIoState::closed, 0};
      case detail::Step::failed:
        break;
      }
      return fail("{}", detail::error_of(operation));
    }

    // If the peer asked for new keys, they go out now and not with the next data, which may never come.
    auto answer_key_update(const SessionState &session) -> Result<void>
    {
      if (!detail::is_key_update_waiting(session.native))
        return {};
      if (!detail::send_key_update(session.native))
        return fail("{}", detail::error_of("emit TLS 1.3 key-update response"));
      if (detail::is_key_update_waiting(session.native))
        return fail("TLS provider did not emit the key-update response");
      return {};
    }
  } // namespace

  TlsContext_T::TlsContext_T() : state(std::make_unique<ContextState>())
  {
  }

  TlsContext_T::~TlsContext_T() = default;

  TlsSession_T::TlsSession_T() : state(std::make_unique<SessionState>())
  {
  }

  TlsSession_T::~TlsSession_T() = default;

  auto create_tls_context(const TlsContextConfig &config) -> Result<TlsContext>
  {
    if (const StringView wrong = wrong_settings(config); !wrong.empty())
      return fail("create crypto TLS context failed: {}", wrong);
    detail::ContextSettings settings;
    settings.verify = config.peer_verification != TlsPeerVerification::none;
    settings.needs_peer_certificate = config.role == TlsRole::server;
    settings.credentials = config.credentials;
    settings.profile = config.profile;
    auto native = detail::make_context(settings);
    if (native.is_err())
      return fail(std::move(native.unwrap_err()).ctx("create crypto TLS context failed"));

    auto context = make_box<TlsContext_T>();
    ContextState &state = *context->state;
    state.native = std::move(native.unwrap());
    state.role = config.role;
    state.peer_verification = config.peer_verification;
    state.profile = config.profile;
    state.allowed_peer_names = config.allowed_peer_names;
    state.identity_matching = config.identity_matching;
    return context;
  }

  auto share_tls_context(const TlsContext &context) -> Result<TlsContext>
  {
    if (!context)
      return fail("crypto TLS context is not initialized");
    auto shared = make_box<TlsContext_T>();
    ContextState &state = *shared->state;
    state.native = detail::share(context->state->native);
    if (!state.native)
      return fail("crypto TLS context cannot be shared");
    state.role = context->state->role;
    state.peer_verification = context->state->peer_verification;
    state.profile = context->state->profile;
    state.allowed_peer_names = context->state->allowed_peer_names;
    state.identity_matching = context->state->identity_matching;
    return shared;
  }

  auto create_tls_session(TlsContext &context, const String &expected_peer_name) -> Result<TlsSession>
  {
    if (!context)
      return fail("crypto TLS context is not initialized");
    const ContextState &from = *context->state;
    const bool verify = from.peer_verification == TlsPeerVerification::certificate_and_identity;
    if (from.role == TlsRole::server && !expected_peer_name.empty())
      return fail("server peer identities must be configured on the TLS context");
    if (from.role == TlsRole::client && (verify || !expected_peer_name.empty()) && !is_peer_name(expected_peer_name))
      return fail("client TLS session requires a valid expected server name");

    auto native = detail::make_session(from.native, from.role);
    if (native.is_err())
      return fail(std::move(native.unwrap_err()).ctx("create crypto TLS session failed"));
    auto session = make_box<TlsSession_T>();
    SessionState &state = *session->state;
    state.native = std::move(native.unwrap());
    state.peer_verification = from.peer_verification;
    state.profile = from.profile;
    state.identity_matching = from.identity_matching;
    if (from.role == TlsRole::server)
      state.expected_peer_names = from.allowed_peer_names;
    else if (!expected_peer_name.empty())
    {
      AU_TRY_DISCARD(detail::set_server_name(state.native, expected_peer_name, verify, from.identity_matching));
      state.expected_peer_names.push_back(expected_peer_name);
    }
    return session;
  }

  auto tls_handshake_step(TlsSession &session) -> Result<TlsHandshakeState>
  {
    if (!session)
      return fail("crypto TLS session is not initialized");
    if (session->state->authenticated)
      return TlsHandshakeState::complete;
    switch (detail::handshake(session->state->native))
    {
    case detail::Step::done:
      AU_TRY_DISCARD(validate(*session->state));
      session->state->authenticated = true;
      return TlsHandshakeState::complete;
    case detail::Step::needs_input:
      return TlsHandshakeState::needs_input;
    case detail::Step::needs_output:
      return TlsHandshakeState::needs_output;
    case detail::Step::closed:
    case detail::Step::failed:
      break;
    }
    return fail("{}", detail::error_of("TLS handshake failed"));
  }

  auto tls_negotiated_profile(TlsSession &session) -> Result<TlsNegotiatedProfile>
  {
    if (!session || !session->state->authenticated)
      return fail("crypto TLS session is not authenticated");
    detail::Negotiated n = detail::negotiated(session->state->native);
    if (n.group.empty() || n.cipher.empty())
      return fail("crypto TLS negotiated profile is unavailable");
    TlsNegotiatedProfile profile;
    profile.protocol_version = std::move(n.version);
    profile.key_exchange_group = std::move(n.group);
    profile.cipher_suite = std::move(n.cipher);
    profile.peer_verified = session->state->peer_verification != TlsPeerVerification::none && n.verified;
    profile.session_reused = n.reused;
    profile.early_data_accepted = n.early_data;
    return profile;
  }

  auto tls_authenticated_peer_identity(const TlsSession &session) -> Result<String>
  {
    if (!session || !session->state->authenticated)
      return fail("crypto TLS session is not authenticated");
    if (session->state->peer_identity.empty())
      return fail("authenticated TLS session has no verified peer identity");
    return session->state->peer_identity;
  }

  auto tls_write_step(TlsSession &session, Span<const u8> plaintext) -> Result<TlsIoResult>
  {
    if (!session)
      return fail("crypto TLS session is not initialized");
    if (!session->state->authenticated)
      return fail("cannot write before TLS authentication completes");
    if (plaintext.empty())
      return TlsIoResult{TlsIoState::complete, 0};
    return to_io_result(detail::write(session->state->native, plaintext), "TLS write failed");
  }

  auto tls_read_step(TlsSession &session, Span<u8> plaintext) -> Result<TlsIoResult>
  {
    if (!session)
      return fail("crypto TLS session is not initialized");
    if (!session->state->authenticated)
      return fail("cannot read before TLS authentication completes");
    if (plaintext.empty())
      return TlsIoResult{TlsIoState::complete, 0};
    const detail::StepResult result = detail::read(session->state->native, plaintext);
    // Its errors are read first, because the key update has some of its own.
    auto io = to_io_result(result, "TLS read failed");
    if (io.is_ok())
      AU_TRY_DISCARD(answer_key_update(*session->state));
    return io;
  }

  auto tls_shutdown_step(TlsSession &session) -> Result<TlsShutdownState>
  {
    if (!session)
      return fail("crypto TLS session is not initialized");
    if (!session->state->authenticated)
      return fail("cannot shut down an unauthenticated TLS session");
    switch (detail::shutdown(session->state->native))
    {
    case detail::Step::done:
      return TlsShutdownState::complete;
    case detail::Step::needs_input:
      return TlsShutdownState::needs_input;
    case detail::Step::needs_output:
      return TlsShutdownState::needs_output;
    case detail::Step::closed:
    case detail::Step::failed:
      break;
    }
    return fail("{}", detail::error_of("TLS shutdown failed"));
  }

  auto tls_key_update_step(TlsSession &session, TlsKeyUpdateRequest request) -> Result<void>
  {
    if (!session)
      return fail("crypto TLS session is not initialized");
    if (!session->state->authenticated)
      return fail("TLS key update failed: cannot update TLS keys before authentication completes");
    const detail::SslPtr &ssl = session->state->native;
    if (!detail::start_key_update(ssl, request == TlsKeyUpdateRequest::request_peer))
      return fail("TLS key update failed: {}", detail::error_of("schedule TLS 1.3 key update"));
    if (!detail::send_key_update(ssl))
      return fail("TLS key update failed: {}", detail::error_of("emit TLS 1.3 key update"));
    if (detail::is_key_update_waiting(ssl))
      return fail("TLS key update failed: TLS provider did not emit the queued key update");
    return {};
  }

  auto pending_tls_ciphertext(const TlsSession &session) -> usize
  {
    return session ? detail::pending_output(session->state->native) : 0;
  }

  auto take_tls_ciphertext(TlsSession &session) -> Result<Vec<u8>>
  {
    if (!session)
      return fail("crypto TLS session is not initialized");
    Vec<u8> ciphertext;
    const usize pending = detail::pending_output(session->state->native);
    if (pending == 0)
      return ciphertext;
    ciphertext.resize(std::min(pending, MAX_TLS_CIPHERTEXT_CHUNK_SIZE));
    const usize taken = detail::take_output(session->state->native, ciphertext);
    if (taken == 0)
      return fail("{}", detail::error_of("drain TLS output BIO"));
    ciphertext.resize(taken);
    return ciphertext;
  }

  auto provide_tls_ciphertext(TlsSession &session, Span<const u8> ciphertext) -> Result<void>
  {
    if (!session)
      return fail("crypto TLS session is not initialized");
    if (ciphertext.empty())
      return {};
    if (ciphertext.size() > MAX_TLS_CIPHERTEXT_CHUNK_SIZE)
      return fail("TLS ciphertext input exceeds the per-call limit");
    if (detail::pending_input(session->state->native) > MAX_TLS_BUFFERED_CIPHERTEXT_SIZE - ciphertext.size())
      return fail("TLS ciphertext input exceeds the buffered limit");
    if (!detail::give_input(session->state->native, ciphertext))
      return fail("{}", detail::error_of("feed TLS input BIO"));
    return {};
  }
} // namespace ianet::crypto

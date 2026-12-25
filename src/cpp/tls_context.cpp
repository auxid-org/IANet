// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

module;

#include <memory>
#include <utility>

#include <auxid/macros.hpp>

module ianet.tls;

import ianet.crypto;

namespace ianet
{
  namespace
  {
    namespace tls = ianet::crypto;

    constexpr usize MAX_PUMP_STEPS = 512;
    constexpr usize MAX_HANDSHAKE_CIPHERTEXT = 4 * 1024 * 1024;
    // The post-quantum hybrid group comes first, and is preferred. X25519 and P-256 are for peers without ML-KEM, such
    // as nginx with OpenSSL 3.0, which would otherwise say "no suitable key share". The names are those of AWS-LC.
    constexpr StringView DEFAULT_GROUP = "X25519MLKEM768:X25519:P-256";
    constexpr StringView DEFAULT_CIPHER = "TLS_CHACHA20_POLY1305_SHA256";

    // TLS between a connection and its socket. The provider only sees memory, and this moves the bytes.
    class TlsLayer final : public Layer
    {
  public:
      explicit TlsLayer(tls::TlsSession session) : m_session(std::move(session))
      {
      }

      auto shake_hands(const Socket &socket) -> Result<void>
      {
        usize received = 0;
        for (usize step = 0; step < MAX_PUMP_STEPS; ++step)
        {
          AU_TRY_VAR(state, tls::tls_handshake_step(m_session));
          AU_TRY_VAR(flushed, flush(socket));
          if (state == tls::TlsHandshakeState::complete)
            return {};
          if (state == tls::TlsHandshakeState::needs_output)
          {
            if (flushed == 0)
              return fail("TLS handshake requested output without producing ciphertext");
            continue;
          }
          received += AU_TRY(fill(socket));
          if (received > MAX_HANDSHAKE_CIPHERTEXT)
            return fail("TLS handshake exceeded ciphertext limit");
        }
        return fail("TLS handshake exceeded progress limit");
      }

      auto send(const Socket &socket, Span<const u8> data) -> Result<void> override
      {
        usize done = 0;
        usize stalled = 0;
        while (done < data.size())
        {
          AU_TRY_VAR(io, tls::tls_write_step(m_session, data.subspan(done)));
          done += io.size;
          AU_TRY_VAR(flushed, flush(socket));
          if (io.state == tls::TlsIoState::closed)
            return fail("TLS send failed: TLS peer closed during write");
          if (io.state == tls::TlsIoState::needs_input)
            AU_TRY_DISCARD(fill(socket));
          else if (io.state == tls::TlsIoState::needs_output && flushed == 0)
            return fail("TLS write requested output without producing ciphertext");
          stalled = io.size != 0 || flushed != 0 ? 0 : stalled + 1;
          if (stalled > MAX_PUMP_STEPS)
            return fail("TLS write exceeded progress limit");
        }
        return {};
      }

      auto receive(const Socket &socket, usize size) -> Result<Vec<u8>> override
      {
        Vec<u8> data;
        if (size == 0)
          return data;
        data.resize(size);
        while (true)
        {
          AU_TRY_VAR(io, tls::tls_read_step(m_session, data));
          AU_TRY_VAR(flushed, flush(socket));
          if (io.state == tls::TlsIoState::complete || io.state == tls::TlsIoState::closed)
          {
            data.resize(io.size);
            return data;
          }
          if (io.state == tls::TlsIoState::needs_input)
            AU_TRY_DISCARD(fill(socket));
          else if (flushed == 0)
            return fail("TLS read requested output without producing ciphertext");
        }
      }

      auto close(const Socket &socket) -> void override
      {
        // The peer may be gone already, and then nobody needs a goodbye.
        if (tls::tls_shutdown_step(m_session).is_ok())
          AU_UNUSED(flush(socket));
      }

  private:
      // Sends what is waiting, and returns how much that was.
      auto flush(const Socket &socket) -> Result<usize>
      {
        usize total = 0;
        while (tls::pending_tls_ciphertext(m_session) != 0)
        {
          AU_TRY_VAR(ciphertext, tls::take_tls_ciphertext(m_session));
          if (ciphertext.empty())
            return fail("TLS output reported pending ciphertext but returned none");
          auto sent = socket.send(ciphertext);
          if (sent.is_err())
            return fail(std::move(sent.unwrap_err()).ctx("TLS socket"));
          total += ciphertext.size();
        }
        return total;
      }

      // Waits for more from the peer, and returns how much came.
      auto fill(const Socket &socket) -> Result<usize>
      {
        // Not on the stack: on macOS a frame may not be larger than its guard page.
        Vec<u8> buffer;
        buffer.resize(16 * 1024);
        auto received = socket.receive(buffer);
        if (received.is_err())
          return fail(std::move(received.unwrap_err()).ctx("TLS socket"));
        const usize size = received.unwrap();
        if (size == 0)
          return fail("TLS socket closed without close_notify");
        AU_TRY_DISCARD(tls::provide_tls_ciphertext(m_session, Span<const u8>(buffer).first(size)));
        return size;
      }

      tls::TlsSession m_session;
    };

    auto settings_of(const TlsConfig &config, tls::TlsRole role) -> tls::TlsContextConfig
    {
      tls::TlsContextConfig settings;
      settings.role = role;
      settings.credentials.certificate_file = config.cert_file;
      settings.credentials.private_key_file = config.key_file;
      settings.credentials.trust_store_file = config.ca_file;
      settings.profile.key_exchange_group = String(DEFAULT_GROUP);
      settings.profile.cipher_suite = String(DEFAULT_CIPHER);
      return settings;
    }

    auto secure(Connection connection, TlsContext_T &tls_context, const String &peer_name) -> Result<Connection>
    {
      if (!connection)
        return fail("the connection is empty");
      AU_TRY_VAR(session, tls::create_tls_session(tls_context.context, peer_name));
      auto layer = std::make_unique<TlsLayer>(std::move(session));
      AU_TRY_DISCARD(layer->shake_hands(connection->sock));
      connection->layer = std::move(layer);
      return connection;
    }
  } // namespace

  auto create_tls_server_context(const TlsConfig &config) -> Result<TlsContext>
  {
    tls::TlsContextConfig settings = settings_of(config, tls::TlsRole::server);
    settings.peer_verification = config.verify_mode == ETlsVerifyMode::Required && !config.ca_file.empty()
                                     ? tls::TlsPeerVerification::certificate
                                     : tls::TlsPeerVerification::none;
    auto context = make_box<TlsContext_T>();
    context->context = AU_TRY(tls::create_tls_context(settings));
    context->is_server = true;
    return context;
  }

  auto create_tls_client_context(const TlsConfig &config) -> Result<TlsContext>
  {
    tls::TlsContextConfig settings = settings_of(config, tls::TlsRole::client);
    settings.peer_verification = config.verify_mode == ETlsVerifyMode::Required
                                     ? tls::TlsPeerVerification::certificate_and_identity
                                     : tls::TlsPeerVerification::none;
    settings.identity_matching =
        config.allow_wildcard_peer_names ? tls::TlsIdentityMatching::wildcard : tls::TlsIdentityMatching::exact;
    auto context = make_box<TlsContext_T>();
    context->context = AU_TRY(tls::create_tls_context(settings));
    context->expected_peer_name = config.expected_peer_name;
    return context;
  }

  auto share_tls_context(const TlsContext &tls_context) -> Result<TlsContext>
  {
    if (!tls_context)
      return fail("the TLS context is empty");
    auto shared = make_box<TlsContext_T>();
    shared->context = AU_TRY(tls::share_tls_context(tls_context->context));
    shared->is_server = tls_context->is_server;
    shared->expected_peer_name = tls_context->expected_peer_name;
    return shared;
  }

  auto tls_client_connect(SocketClient &client, const String &address, u16 port, TlsContext &tls_context)
      -> Result<Connection>
  {
    if (!tls_context)
      return fail("the TLS context is empty");
    if (tls_context->is_server)
      return fail("TLS context is configured for server use");
    auto connected = socket_client_connect(client, address, port);
    if (connected.is_err())
      return fail(std::move(connected.unwrap_err()).ctx("failed to connect"));
    const String wanted = tls_context->expected_peer_name;
    return secure(std::move(connected.unwrap()), *tls_context, wanted.empty() ? address : wanted);
  }

  auto tls_server_accept(SocketServer &server, TlsContext &tls_context) -> Result<Connection>
  {
    if (!tls_context)
      return fail("the TLS context is empty");
    if (!tls_context->is_server)
      return fail("TLS context is configured for client use");
    auto accepted = socket_server_accept(server);
    if (accepted.is_err())
      return fail(std::move(accepted.unwrap_err()).ctx("failed to accept connection"));
    return secure(std::move(accepted.unwrap()), *tls_context, String{});
  }
} // namespace ianet

// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

#include <auxid/macros.hpp>

#include <utility>

import auxid;
import auxid.test;
import ianet;
import ianet.crypto;
import ianet.http;
import ianet.https;
import ianet.tls;

#include "helpers.hpp"

using namespace au;
using namespace ianet;
using namespace helpers;

namespace
{
  auto server_config(StringView name) -> TlsConfig
  {
    TlsConfig config;
    config.cert_file = String::format("tests/fixtures/{}.crt", name);
    config.key_file = String::format("tests/fixtures/{}.key", name);
    return config;
  }

  auto client_config(StringView trusted) -> TlsConfig
  {
    TlsConfig config;
    config.verify_mode = ETlsVerifyMode::Required;
    config.ca_file = String::format("tests/fixtures/{}.crt", trusted);
    return config;
  }

  // Accepts one connection, and sends back what it gets.
  auto echo_once(SocketServer &server, TlsContext &tls) -> Result<void>
  {
    AU_TRY_VAR(connection, tls_server_accept(server, tls));
    AU_TRY_VAR(data, connection_receive(connection, 1024));
    return connection_send(connection, data);
  }

  // The client side of one connection to such a server.
  auto talk(const TlsConfig &for_server, const TlsConfig &for_client) -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(listening, listen_anywhere(ctx));
    AU_TRY_VAR(server_tls, create_tls_server_context(for_server));
    AU_TRY_VAR(client_tls, create_tls_client_context(for_client));
    AU_TRY_VAR(client, create_socket_client(ctx, EProtocolType::TCP));
    const u16 port = listening.port;
    // It ends with the connection, also if that fails.
    AU_TRY_VAR(serving, JThread::create([](SocketServer server, TlsContext tls) { AU_UNUSED(echo_once(server, tls)); },
                                        std::move(listening.server), std::move(server_tls)));
    AU_TRY_VAR(connection, tls_client_connect(client, "127.0.0.1", port, client_tls));
    AU_TRY_DISCARD(send_text(connection, "ping"));
    return expect_text(connection, "ping");
  }

  auto echo() -> Result<void>
  {
    return talk(server_config("server"), client_config("ca"));
  }

  auto unknown_authority_is_refused() -> Result<void>
  {
    return expect_error(talk(server_config("wildcard"), client_config("ca")), "TLS handshake failed");
  }

  // The certificate is for `*.example.test`.
  auto talk_to_wildcard(StringView name, bool allowed) -> Result<void>
  {
    TlsConfig config = client_config("wildcard");
    config.expected_peer_name = String(name);
    config.allow_wildcard_peer_names = allowed;
    return talk(server_config("wildcard"), config);
  }

  auto wildcards_are_off() -> Result<void>
  {
    return expect_error(talk_to_wildcard("api.example.test", false), "TLS");
  }

  auto wildcards_can_be_allowed() -> Result<void>
  {
    return talk_to_wildcard("api.example.test", true);
  }

  auto wildcards_cover_one_label() -> Result<void>
  {
    return expect_error(talk_to_wildcard("a.b.example.test", true), "TLS");
  }

  auto contexts_have_a_side() -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(listening, listen_anywhere(ctx));
    AU_TRY_VAR(client, create_socket_client(ctx, EProtocolType::TCP));
    AU_TRY_VAR(for_client, create_tls_client_context(client_config("ca")));
    AU_TRY_VAR(for_server, create_tls_server_context(server_config("server")));
    AU_TRY_DISCARD(expect_error(tls_server_accept(listening.server, for_client), "client use"));
    return expect_error(tls_client_connect(client, "127.0.0.1", listening.port, for_server), "server use");
  }

  auto https_ping_pong() -> Result<void>
  {
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(client_tls, create_tls_client_context(client_config("ca")));
    AU_TRY_VAR(client, create_http_client(ctx));
    HttpsServer server;
    u16 port = FIRST_PORT;
    {
      AU_TRY_VAR(tls, create_tls_server_context(server_config("server")));
      for (; !server && port < FIRST_PORT + PORTS; ++port)
        if (auto made = create_https_server(ctx, port, tls); made.is_ok())
          server = std::move(made.unwrap());
    } // The server has its own share of the context.
    AU_TRY_VAR(serving, JThread::create(
                            [](HttpsServer from) {
                              auto connection = https_server_accept(from);
                              if (connection.is_err())
                                return;
                              auto req = http_connection_receive_request(connection.unwrap());
                              HttpResponse res;
                              res.status_message = "OK";
                              if (req.is_ok())
                                res.body = std::move(req.unwrap().body);
                              AU_UNUSED(http_connection_send_response(connection.unwrap(), res));
                            },
                            std::move(server)));
    AU_TRY_VAR(connection, https_client_connect(client, "127.0.0.1", static_cast<u16>(port - 1), client_tls));
    HttpRequest req;
    req.method = "POST";
    req.path = "/ping";
    for (const char c : StringView("ping"))
      req.body.push_back(static_cast<u8>(c));
    AU_TRY_DISCARD(http_connection_send_request(connection, req));
    AU_TRY_VAR(res, http_connection_receive_response(connection));
    return expect(res.status_code == 200 && to_text(res.body) == "ping", "the response");
  }

  // ---- Without sockets

  struct Sessions
  {
    crypto::TlsSession client;
    crypto::TlsSession server;
  };

  auto make_context(crypto::TlsRole role, StringView groups) -> Result<crypto::TlsContext>
  {
    crypto::TlsContextConfig config;
    config.role = role;
    config.peer_verification = crypto::TlsPeerVerification::none;
    config.profile.key_exchange_group = String(groups);
    config.profile.cipher_suite = "TLS_CHACHA20_POLY1305_SHA256";
    if (role == crypto::TlsRole::server)
    {
      config.credentials.certificate_file = "tests/fixtures/server.crt";
      config.credentials.private_key_file = "tests/fixtures/server.key";
    }
    return crypto::create_tls_context(config);
  }

  auto carry(crypto::TlsSession &from, crypto::TlsSession &to) -> Result<void>
  {
    while (crypto::pending_tls_ciphertext(from) != 0)
    {
      AU_TRY_VAR(record, crypto::take_tls_ciphertext(from));
      AU_TRY_DISCARD(crypto::provide_tls_ciphertext(to, record));
    }
    return {};
  }

  auto connect_sessions(StringView server_groups) -> Result<Sessions>
  {
    AU_TRY_VAR(for_client, make_context(crypto::TlsRole::client, "X25519MLKEM768:X25519:P-256"));
    AU_TRY_VAR(for_server, make_context(crypto::TlsRole::server, server_groups));
    Sessions s;
    s.client = AU_TRY(crypto::create_tls_session(for_client, "localhost"));
    s.server = AU_TRY(crypto::create_tls_session(for_server));
    constexpr int MOST_STEPS = 64;
    for (int i = 0; i < MOST_STEPS; ++i)
    {
      AU_TRY_VAR(client_state, crypto::tls_handshake_step(s.client));
      AU_TRY_DISCARD(carry(s.client, s.server));
      AU_TRY_VAR(server_state, crypto::tls_handshake_step(s.server));
      AU_TRY_DISCARD(carry(s.server, s.client));
      if (client_state == crypto::TlsHandshakeState::complete && server_state == crypto::TlsHandshakeState::complete)
        return s;
    }
    return fail("the handshake does not end");
  }

  auto negotiates(StringView group) -> Result<void>
  {
    AU_TRY_VAR(s, connect_sessions(group));
    AU_TRY_VAR(profile, crypto::tls_negotiated_profile(s.client));
    return expect(profile.key_exchange_group == group, "the group of the server");
  }

  // What one side writes, as the other one reads it.
  auto expect_message(crypto::TlsSession &from, crypto::TlsSession &to, StringView text) -> Result<void>
  {
    const String copy(text);
    AU_TRY_VAR(written, crypto::tls_write_step(from, copy.as_bytes()));
    AU_TRY_DISCARD(expect(written.size == text.size(), "everything is written"));
    AU_TRY_DISCARD(carry(from, to));
    Vec<u8> got;
    got.resize(64);
    AU_TRY_VAR(read, crypto::tls_read_step(to, got));
    got.resize(read.size);
    return expect(to_text(got) == text, "the message arrives");
  }

  auto key_update() -> Result<void>
  {
    AU_TRY_VAR(s, connect_sessions("X25519"));
    AU_TRY_DISCARD(expect_message(s.client, s.server, "before"));
    AU_TRY_DISCARD(crypto::tls_key_update_step(s.client, crypto::TlsKeyUpdateRequest::request_peer));
    AU_TRY_DISCARD(expect_message(s.client, s.server, "after"));
    AU_TRY_DISCARD(expect(crypto::pending_tls_ciphertext(s.server) != 0, "the peer answers with new keys"));
    return expect_message(s.server, s.client, "back");
  }

  auto nothing_before_the_handshake() -> Result<void>
  {
    AU_TRY_VAR(context, make_context(crypto::TlsRole::client, "X25519"));
    AU_TRY_VAR(session, crypto::create_tls_session(context, "localhost"));
    const String text("secret");
    AU_TRY_DISCARD(expect_error(crypto::tls_write_step(session, text.as_bytes()), "before TLS authentication"));
    Vec<u8> psk;
    psk.resize(crypto::INNER_PSK_SIZE);
    return expect_error(crypto::create_inner_sealer(session, psk, crypto::InnerDirection::client_to_server),
                        "authenticated TLS session");
  }

  auto settings_are_checked() -> Result<void>
  {
    crypto::TlsContextConfig config;
    config.role = crypto::TlsRole::server;
    AU_TRY_DISCARD(expect_error(crypto::create_tls_context(config), "requires a certificate"));
    config.credentials.certificate_file = "tests/fixtures/server.crt";
    AU_TRY_DISCARD(expect_error(crypto::create_tls_context(config), "configured together"));
    config.credentials.private_key_file = "tests/fixtures/wildcard.key";
    config.peer_verification = crypto::TlsPeerVerification::none;
    config.profile.key_exchange_group = "X25519";
    config.profile.cipher_suite = "TLS_CHACHA20_POLY1305_SHA256";
    return expect_error(crypto::create_tls_context(config), "private key");
  }

  auto inner_sealer() -> Result<void>
  {
    AU_TRY_VAR(s, connect_sessions("X25519"));
    Vec<u8> psk;
    psk.resize(crypto::INNER_PSK_SIZE);
    psk[0] = 7;
    AU_TRY_VAR(client, crypto::create_inner_sealer(s.client, psk, crypto::InnerDirection::client_to_server));
    AU_TRY_VAR(server, crypto::create_inner_sealer(s.server, psk, crypto::InnerDirection::server_to_client));
    const String aad("header");
    const String text("message");
    AU_TRY_VAR(sealed, crypto::inner_seal(client, 1, aad.as_bytes(), text.as_bytes()));
    AU_TRY_VAR(opened, crypto::inner_open(server, 1, aad.as_bytes(), sealed));
    AU_TRY_DISCARD(expect(to_text(opened) == text, "the message is the same"));

    AU_TRY_DISCARD(expect_error(crypto::inner_open(server, 2, aad.as_bytes(), sealed), "PSK authentication"));
    AU_TRY_DISCARD(expect_error(crypto::inner_open(server, 1, text.as_bytes(), sealed), "PSK authentication"));
    AU_TRY_DISCARD(expect_error(crypto::inner_open(client, 1, aad.as_bytes(), sealed), "PSK authentication"));
    psk[0] = 8;
    AU_TRY_VAR(other, crypto::create_inner_sealer(s.server, psk, crypto::InnerDirection::server_to_client));
    AU_TRY_DISCARD(expect_error(crypto::inner_open(other, 1, aad.as_bytes(), sealed), "PSK authentication"));
    sealed[0] = static_cast<u8>(sealed[0] ^ 1);
    AU_TRY_DISCARD(expect_error(crypto::inner_open(server, 1, aad.as_bytes(), sealed), "PSK authentication"));
    return expect_error(crypto::inner_open(server, 1, aad.as_bytes(), aad.as_bytes()), "PSK authentication");
  }

  struct TlsBlock final : test::Block
  {
    [[nodiscard]] auto get_name() const -> const char * override
    {
      return "ianet::tls";
    }

    auto declare_tests() -> void override
    {
      add_test("echo", [this]() -> bool { return finish(*this, echo()); });
      add_test("unknown_authority_is_refused",
               [this]() -> bool { return finish(*this, unknown_authority_is_refused()); });
      add_test("wildcards_are_off", [this]() -> bool { return finish(*this, wildcards_are_off()); });
      add_test("wildcards_can_be_allowed", [this]() -> bool { return finish(*this, wildcards_can_be_allowed()); });
      add_test("wildcards_cover_one_label", [this]() -> bool { return finish(*this, wildcards_cover_one_label()); });
      add_test("contexts_have_a_side", [this]() -> bool { return finish(*this, contexts_have_a_side()); });
      add_test("https_ping_pong", [this]() -> bool { return finish(*this, https_ping_pong()); });
      add_test("negotiates_x25519", [this]() -> bool { return finish(*this, negotiates("X25519")); });
      add_test("negotiates_p256", [this]() -> bool { return finish(*this, negotiates("P-256")); });
      add_test("negotiates_ml_kem", [this]() -> bool { return finish(*this, negotiates("X25519MLKEM768")); });
      add_test("key_update", [this]() -> bool { return finish(*this, key_update()); });
      add_test("nothing_before_the_handshake",
               [this]() -> bool { return finish(*this, nothing_before_the_handshake()); });
      add_test("settings_are_checked", [this]() -> bool { return finish(*this, settings_are_checked()); });
      add_test("inner_sealer", [this]() -> bool { return finish(*this, inner_sealer()); });
    }
  };

  // SAFETY: only adds to a list that is made when it is first used, so the order of globals does not matter.
  AU_UNSAFE const test::AutoRegister<TlsBlock> _registered;
} // namespace

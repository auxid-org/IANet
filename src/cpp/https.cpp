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

module ianet.https;

namespace ianet
{
  auto create_https_server(Context &ctx, u16 port, TlsContext &tls) -> Result<HttpsServer>
  {
    auto created = create_socket_server(ctx, EProtocolType::TCP, port);
    if (created.is_err())
      return fail(std::move(created.unwrap_err()).ctx("failed to create socket server"));
    auto server = make_box<HttpsServer_T>();
    server->sock_server = std::move(created.unwrap());
    server->tls = AU_TRY(share_tls_context(tls));
    return server;
  }

  auto https_server_accept(HttpsServer &server) -> Result<HttpConnection>
  {
    if (!server)
      return fail("the https server is empty");
    HttpsServer_T &s = *server;
    auto accepted = tls_server_accept(s.sock_server, s.tls);
    if (accepted.is_err())
      return fail(std::move(accepted.unwrap_err()).ctx("failed to accept TLS connection"));
    auto conn = make_box<HttpConnection_T>();
    conn->conn = std::move(accepted.unwrap());
    return conn;
  }

  auto https_client_connect(HttpClient &client, const String &address, u16 port, TlsContext &tls)
      -> Result<HttpConnection>
  {
    if (!client)
      return fail("the http client is empty");
    AU_TRY_VAR(ctx, create_context());
    AU_TRY_VAR(socket, create_socket_client(ctx, EProtocolType::TCP));
    auto connected = tls_client_connect(socket, address, port, tls);
    if (connected.is_err())
      return fail(std::move(connected.unwrap_err()).ctx("failed to connect"));
    auto conn = make_box<HttpConnection_T>();
    conn->conn = std::move(connected.unwrap());
    return conn;
  }
} // namespace ianet

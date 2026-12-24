// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

module;

#include <auxid/macros.hpp>
#include <utility>

/**
 * @file ianet.https.cppm
 * @brief HTTPS convenience helpers combining HTTP and TLS modules.
 *
 * Wraps @ref ianet.http and @ref ianet.tls for common server/client setup patterns.
 */

export module ianet.https;
export import ianet.http;
export import ianet.tls;

export namespace ianet
{
  using namespace au;

  /// @cond INTERNAL
  struct HttpsServer_T
  {
    Box<SocketServer_T> sock_server;
    TlsContext tls;
  };

  /// @endcond

  /** @brief Opaque HTTPS server (TCP listener and TLS context). */
  using HttpsServer = Box<HttpsServer_T>;

  /**
   * @brief Creates an HTTPS server listening on @p port.
   * @param ctx   Active networking context.
   * @param port  Local TCP port.
   * @param tls   Server TLS context. The server keeps a share of it.
   */
  auto create_https_server(Context &ctx, u16 port, TlsContext &tls) -> Result<HttpsServer>;

  /**
   * @brief Accepts an incoming HTTPS connection and completes the TLS handshake.
   * @param server  HTTPS server from @ref create_https_server.
   * @return An @ref HttpConnection ready for HTTP request/response I/O.
   */
  auto https_server_accept(HttpsServer &server) -> Result<HttpConnection>;

  /**
   * @brief Connects to a remote HTTPS host and completes the TLS handshake.
   * @param client   HTTP client (currently unused; a transient client is created).
   * @param address  IPv4 address string.
   * @param port     Remote port.
   * @param tls      Client TLS context.
   */
  auto https_client_connect(HttpClient &client, const String &address, u16 port, TlsContext &tls)
      -> Result<HttpConnection>;
} // namespace ianet

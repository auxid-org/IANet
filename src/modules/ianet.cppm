// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

module;

#include <atomic>
#include <memory>

#include <auxid/macros.hpp>

/**
 * @file ianet.cppm
 * @brief Core IANet module — cross-platform sockets and connections.
 *
 * Provides context lifecycle, TCP/UDP clients and servers, and byte-stream I/O.
 * Re-exports the Auxid platform library (`export import auxid`).
 */

export module ianet;

export import auxid;
export import :socket;

export namespace ianet
{
  using namespace au;

  /// @cond INTERNAL
  // What stands between a connection and its socket, such as TLS.
  class AU_SEND("a layer must not depend on the thread that made it") Layer
  {
public:
    Layer() = default;
    Layer(const Layer &) = delete;
    auto operator=(const Layer &) -> Layer & = delete;
    virtual ~Layer() = default;

    virtual auto send(const Socket &socket, Span<const u8> data) -> Result<void> = 0;
    virtual auto receive(const Socket &socket, usize size) -> Result<Vec<u8>> = 0;
    // Says goodbye to the peer. Nothing follows it.
    virtual auto close(const Socket &socket) -> void = 0;
  };

  struct Context_T
  {
    Context_T() = default;
    Context_T(const Context_T &) = delete;
    auto operator=(const Context_T &) -> Context_T & = delete;
    ~Context_T();

    bool started{}; // Whether Winsock has to be cleaned up.
  };

  struct SocketClient_T
  {
    EProtocolType protocol{};
  };

  struct SocketServer_T
  {
    Socket sock;
    std::atomic<bool> closed{false};
    EProtocolType protocol{};
    u16 port{};
  };

  struct Connection_T
  {
    Connection_T() = default;
    Connection_T(const Connection_T &) = delete;
    auto operator=(const Connection_T &) -> Connection_T & = delete;
    ~Connection_T();

    Socket sock;
    std::unique_ptr<Layer> layer; // Empty for a plain connection.
  };

  /// @endcond

  /** @brief Opaque networking context (initializes Winsock on Windows). */
  using Context = Box<Context_T>;
  /** @brief Opaque socket client handle. */
  using SocketClient = Box<SocketClient_T>;
  /** @brief Opaque listening socket server handle. */
  using SocketServer = Box<SocketServer_T>;
  /** @brief Opaque connected socket (plain or TLS-wrapped). */
  using Connection = Box<Connection_T>;

  /**
   * @brief Creates a networking context.
   *
   * On Windows, initializes Winsock; cleanup runs when the context is destroyed.
   *
   * @return A new context on success.
   */
  auto create_context() -> Result<Context>;

  /**
   * @brief Creates a socket client for the given protocol.
   * @param ctx   Active networking context.
   * @param protocol  TCP or UDP.
   * @return A new client handle on success.
   */
  auto create_socket_client(Context &ctx, EProtocolType protocol) -> Result<SocketClient>;

  /**
   * @brief Creates and binds a listening socket server.
   * @param ctx   Active networking context.
   * @param protocol  TCP or UDP.
   * @param port  Local port to bind (IPv4, all interfaces).
   * @return A new server handle on success.
   */
  auto create_socket_server(Context &ctx, EProtocolType protocol, u16 port) -> Result<SocketServer>;

  /**
   * @brief Connects a client to a remote IPv4 host.
   * @param client  Client created with @ref create_socket_client.
   * @param address IPv4 address string (e.g. `"127.0.0.1"`).
   * @param port    Remote port.
   * @return A connected @ref Connection on success.
   */
  auto socket_client_connect(SocketClient &client, const String &address, u16 port) -> Result<Connection>;

  /**
   * @brief Connects a client to a remote IPv4 host, failing if the TCP
   *        connection is not established within the timeout.
   *
   * Uses a non-blocking connect internally; the returned connection is in
   * ordinary blocking mode.
   *
   * @param client     Client created with @ref create_socket_client.
   * @param address    IPv4 address string (e.g. `"127.0.0.1"`).
   * @param port       Remote port.
   * @param timeout_ms Maximum time to wait for connection establishment.
   * @return A connected @ref Connection on success.
   */
  auto socket_client_connect(SocketClient &client, const String &address, u16 port, u32 timeout_ms)
      -> Result<Connection>;

  /**
   * @brief Accepts an incoming connection on a TCP server.
   * @param server  TCP server created with @ref create_socket_server.
   * @return A new @ref Connection for the accepted peer.
   */
  auto socket_server_accept(SocketServer &server) -> Result<Connection>;

  /**
   * @brief Closes a listening server and unblocks a pending accept, which may be in another thread.
   *
   * The port is free again at the latest when the server is destroyed.
   */
  auto socket_server_close(SocketServer &server) -> Result<void>;

  /**
   * @brief Sends bytes on a connection (plain socket or TLS session).
   * @param connection  Active connection.
   * @param data        Bytes to send.
   */
  auto connection_send(Connection &connection, Span<const u8> data) -> Result<void>;

  /**
   * @brief Receives up to @p size bytes from a connection.
   * @param connection  Active connection.
   * @param size        Maximum number of bytes to read.
   * @return Received bytes (may be fewer than @p size).
   */
  auto connection_receive(Connection &connection, usize size) -> Result<Vec<u8>>;

  /**
   * @brief Waits until the connection's socket is readable or the timeout
   *        elapses.
   *
   * Readability includes EOF and socket errors so a following receive can
   * surface the exact condition. This waits on the raw socket only; it does
   * not observe data buffered inside an attached TLS session, so callers
   * that bridge TLS through memory BIOs must drain session-buffered data
   * before waiting.
   *
   * @param connection  Active connection.
   * @param timeout_ms  Maximum time to wait, in milliseconds.
   * @return `true` when the socket is readable, `false` on timeout.
   */
  auto connection_wait_readable(Connection &connection, u32 timeout_ms) -> Result<bool>;

  /**
   * @brief Waits until the connection's socket is writable or the timeout
   *        elapses.
   *
   * Writability includes socket errors so a following send can surface the
   * exact condition.
   *
   * @param connection  Active connection.
   * @param timeout_ms  Maximum time to wait, in milliseconds.
   * @return `true` when the socket is writable, `false` on timeout.
   */
  auto connection_wait_writable(Connection &connection, u32 timeout_ms) -> Result<bool>;
} // namespace ianet

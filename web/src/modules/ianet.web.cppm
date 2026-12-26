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

/**
 * @file ianet.web.cppm
 * @brief A web server and a web client, with and without TLS.
 *
 * @module ianet.web
 *
 * This joins ianet.net, ianet.tls and ianet.http. Requests and responses are here in one piece, so for bodies that are
 * too large for that, or for protocols that begin as HTTP, use those three directly.
 */

export module ianet.web;

export import auxid;
export import ianet.http;
export import ianet.net;
export import ianet.tls;

export namespace ianet
{
  using namespace au;

  /** @brief A request that came to a server, with all of its body. */
  struct WebRequest
  {
    HttpRequest head;
    Vec<u8> body;
    Endpoint sender;
    bool is_encrypted{false};
    String client_name; ///< The checked name in the certificate of the client, if the server asks for one.
  };

  /** @brief A response, with all of its body. */
  struct WebResponse
  {
    HttpResponse head;
    Vec<u8> body;

    /** @brief A response with plain text in UTF-8. */
    [[nodiscard]] static auto from_text(u16 status, StringView text) -> WebResponse;
    /** @brief The body as text. It is not checked for being UTF-8. */
    [[nodiscard]] auto to_text() const -> String;
  };

  // -------------------------------------------------------------------------------------------------------------------
  // Server

  /** @brief Answers requests. If the answer is not allowed in HTTP, the client gets a 500. */
  using WebHandler = SendFunction<auto(WebRequest)->WebResponse>;
  /** @brief Makes the handler of one thread. So a handler can have things of its own, such as a database connection. */
  using WebHandlerFactory = Function<auto()->WebHandler>;

  struct WebServerOptions
  {
    /** Port 0 takes one that is free: see WebServer::get_local_endpoint(). */
    Endpoint at{IpAddress::loopback(AddressFamily::V4), 0};
    ListenOptions listen;
    /** With this it speaks HTTPS only. */
    Option<TlsServerOptions> tls;
    /** How many handlers run at the same time. */
    u32 threads{4};
    /** More of them have to wait until others end. */
    u32 max_connections{1024};
    /** A request has to come in this time, and an answer has to go. Large ones get more: a second for each 16 KB. */
    u32 request_timeout_ms{30000};
    /** How long a connection may wait for its next request. */
    u32 idle_timeout_ms{60000};
    HttpLimits limits;
  };

  /**
   * @brief A web server on threads of its own.
   *
   * One thread moves the bytes of all connections, so slow clients cost no thread. The others only run handlers.
   */
  class AU_SEND("its threads only share what is made for that") WebServer
  {
public:
    /** @param create_handler Is called for each thread, before this returns. */
    [[nodiscard]] static auto listen(const WebServerOptions &options, WebHandlerFactory create_handler)
        -> Result<WebServer>;

    WebServer(const WebServer &) = delete;
    auto operator=(const WebServer &) -> WebServer & = delete;
    WebServer(WebServer &&other) noexcept;
    auto operator=(WebServer &&other) noexcept -> WebServer &;
    /** @brief As stop() with a second. */
    ~WebServer();

    [[nodiscard]] auto get_local_endpoint() const -> Endpoint;

    /**
     * @brief Takes no new connections and requests, and waits until those that are here have their answer.
     *
     * After @p timeout_ms it closes the others. But it always waits for the handlers that run.
     */
    auto stop(u32 timeout_ms) -> void;

private:
    struct State;
    explicit WebServer(State state);

    Box<State> m_state; // Null after a move.
  };

  // -------------------------------------------------------------------------------------------------------------------
  // Client

  struct WebClientOptions
  {
    /** For addresses with "https:". */
    TlsClientOptions tls;
    u32 connect_timeout_ms{10000};
    /** For everything after that. */
    u32 timeout_ms{30000};
    HttpLimits limits;
  };

  /**
   * @brief Asks web servers. Several threads can use one.
   *
   * Each request has its own connection. It does not follow redirects: those are responses like all others.
   */
  class AU_SEND("its state never changes") AU_SYNC("its state never changes") WebClient
  {
public:
    [[nodiscard]] static auto create(const WebClientOptions &options = {}) -> Result<WebClient>;

    WebClient(const WebClient &) = delete;
    auto operator=(const WebClient &) -> WebClient & = delete;
    WebClient(WebClient &&other) noexcept;
    auto operator=(WebClient &&other) noexcept -> WebClient &;
    ~WebClient();

    /** @brief Asks for an address, such as "https://example.com/a?b=c". A 404 is a response, and no error. */
    [[nodiscard]] auto get(StringView url) const -> Result<WebResponse>;
    [[nodiscard]] auto post(StringView url, StringView content_type, Span<const u8> body) const -> Result<WebResponse>;
    /** @param headers Without Host, Connection and Content-Length: those are written here. */
    [[nodiscard]] auto send(StringView method, StringView url, const Vec<HttpHeader> &headers = {},
                            Span<const u8> body = {}) const -> Result<WebResponse>;

private:
    struct State;
    explicit WebClient(State state);

    Box<State> m_state;
    AU_INVARIANT(m_state != nullptr);
  };
} // namespace ianet

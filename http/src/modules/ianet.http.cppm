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
 * @file ianet.http.cppm
 * @brief HTTP/1.0 and HTTP/1.1 for both sides, without any socket.
 *
 * @module ianet.http
 *
 * A connection here is only a state. Give it the bytes that come with feed(), ask it with next() what they mean, and
 * send the bytes of get_output(). wants() says what to do next. So it works with sockets that wait, with a Poller, with
 * TLS in between, and with bytes from a file in a test. Nothing here waits or looks at the time.
 *
 * It refuses every message that two programs could read in different ways. Those are how requests get smuggled past a
 * proxy: two lengths, a length together with chunks, lines that end without a carriage return, folded headers.
 */

export module ianet.http;

export import auxid;
export import :message;

export namespace ianet
{
  using namespace au;

  // -------------------------------------------------------------------------------------------------------------------
  // The side of the server

  enum class HttpRequestEventKind
  {
    Head, ///< `request` is there. The body follows, if it has one.
    Body, ///< The next piece of the body.
    End,  ///< The request is complete.
  };

  struct HttpRequestEvent
  {
    HttpRequestEventKind kind{HttpRequestEventKind::Head};
    HttpRequest request;
    /** The client waits for send_continue() before it sends the body. An answer without it is fine too. */
    bool expects_continue{false};
    Vec<u8> body;
    Vec<HttpHeader> trailers; ///< At the End. They come after a body, so never trust them like headers.
  };

  /**
   * @brief One connection of a server. For one thread at a time.
   *
   * It gives out one request after the other. The next one only comes when the last one has its answer.
   */
  class HttpServerConnection
  {
public:
    explicit HttpServerConnection(const HttpLimits &limits = {});

    /** @brief Takes bytes that came from the client. */
    auto feed(Span<const u8> bytes) -> void;
    /** @brief The client sends nothing more. */
    auto feed_end() -> void;

    /**
     * @brief What came next. Empty if it needs more bytes, or an answer first.
     *
     * After an error nothing more can be read. If no answer has begun, one can be sent: see get_refusal_status().
     */
    [[nodiscard]] auto next() -> Result<Option<HttpRequestEvent>>;
    /** @brief The status to answer with after next() failed, such as 400. Otherwise 0. */
    [[nodiscard]] auto get_refusal_status() const -> u16;

    /** @brief Tells a client that waits for it to send the body: "100 Continue". */
    [[nodiscard]] auto send_continue() -> Result<void>;
    /**
     * @brief Starts the answer.
     *
     * @param response Without Content-Length and Transfer-Encoding: those are written here.
     * @param body_size How much send_body() will get. Empty if nobody knows yet. After a HEAD it is what a GET would
     * get, and no body goes out.
     */
    [[nodiscard]] auto send_head(const HttpResponse &response, Option<u64> body_size) -> Result<void>;
    /** @brief The next piece of the body. It takes all of it: has_room() says when to wait. */
    [[nodiscard]] auto send_body(Span<const u8> bytes) -> Result<void>;
    /** @brief Ends the answer. If the request is not complete yet, the connection ends too. */
    [[nodiscard]] auto finish_body() -> Result<void>;
    /** @brief A whole answer at once. */
    [[nodiscard]] auto respond(const HttpResponse &response, Span<const u8> body = {}) -> Result<void>;

    /** @brief What has to go out. Call drop_output() with how much of it went. */
    [[nodiscard]] auto get_output() const -> Span<const u8> AU_IN(self);
    auto drop_output(usize size) -> void;
    [[nodiscard]] auto has_room() const -> bool;

    [[nodiscard]] auto wants() const -> HttpWants;
    /** @brief Takes no new request, and ends after the answer to this one. */
    auto finish() -> void;

    /**
     * @brief The connection belongs to another protocol now: after an answer with 101, or with 2xx to CONNECT.
     *
     * When the output is gone, take the bytes of take_unread() and go on without this object.
     */
    [[nodiscard]] auto is_tunnel() const -> bool;
    [[nodiscard]] auto take_unread() -> Vec<u8>;

private:
    enum class Answer
    {
      NotAsked, // There is no request.
      Due,
      Started,
      Done,
    };

    [[nodiscard]] auto is_over() const -> bool;

    internal::Reader m_reader;
    internal::Writer m_writer;
    HttpLimits m_limits;
    Answer m_answer{Answer::NotAsked};
    bool m_is_head{false};
    bool m_is_connect{false};
    bool m_wants_upgrade{false};
    bool m_expects_continue{false};
    bool m_is_old{false}; // HTTP/1.0
    bool m_closes{false};
    bool m_is_finishing{false};
    bool m_is_tunnel{false};
  };

  // -------------------------------------------------------------------------------------------------------------------
  // The side of the client

  enum class HttpResponseEventKind
  {
    Interim, ///< A `response` with a status below 200, such as 100 or 103. The real one follows.
    Head,    ///< `response` is there. The body follows, if it has one.
    Body,    ///< The next piece of the body.
    End,     ///< The response is complete.
  };

  struct HttpResponseEvent
  {
    HttpResponseEventKind kind{HttpResponseEventKind::Head};
    HttpResponse response;
    Vec<u8> body;
    Vec<HttpHeader> trailers; ///< At the End. They come after a body, so never trust them like headers.
  };

  /** @brief One connection of a client. For one thread at a time. */
  class HttpClientConnection
  {
public:
    explicit HttpClientConnection(const HttpLimits &limits = {});

    /** @brief Whether a request can start now. Before that, the last one needs its response. */
    [[nodiscard]] auto can_send_request() const -> bool;
    /**
     * @brief Starts a request.
     *
     * @param request Needs a Host header, and may not have Content-Length or Transfer-Encoding: those are written here.
     * @param body_size How much send_body() will get. Empty if nobody knows yet, but then an old server refuses it.
     */
    [[nodiscard]] auto send_head(const HttpRequest &request, Option<u64> body_size) -> Result<void>;
    /** @brief The next piece of the body. It takes all of it: has_room() says when to wait. */
    [[nodiscard]] auto send_body(Span<const u8> bytes) -> Result<void>;
    [[nodiscard]] auto finish_body() -> Result<void>;
    /** @brief A whole request at once. */
    [[nodiscard]] auto request(const HttpRequest &request, Span<const u8> body = {}) -> Result<void>;

    /** @brief Takes bytes that came from the server. */
    auto feed(Span<const u8> bytes) -> void;
    /** @brief The server sends nothing more. The body of some responses only ends there. */
    auto feed_end() -> void;
    /** @brief What came next. Empty if it needs more bytes. After an error nothing more can be read. */
    [[nodiscard]] auto next() -> Result<Option<HttpResponseEvent>>;

    /** @brief What has to go out. Call drop_output() with how much of it went. */
    [[nodiscard]] auto get_output() const -> Span<const u8> AU_IN(self);
    auto drop_output(usize size) -> void;
    [[nodiscard]] auto has_room() const -> bool;

    [[nodiscard]] auto wants() const -> HttpWants;

    /** @brief The connection belongs to another protocol now. See HttpServerConnection::is_tunnel(). */
    [[nodiscard]] auto is_tunnel() const -> bool;
    [[nodiscard]] auto take_unread() -> Vec<u8>;

private:
    internal::Reader m_reader;
    internal::Writer m_writer;
    HttpLimits m_limits;
    bool m_is_waiting{false}; // For a response.
    bool m_is_sent{true};     // The whole request.
    bool m_is_connect{false};
    bool m_wants_upgrade{false};
    bool m_closes{false};
    bool m_is_tunnel{false};
  };
} // namespace ianet

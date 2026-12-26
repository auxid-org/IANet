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
 * @file ianet.http.message.cppm
 * @brief The messages of HTTP/1.x, and the two parts that read and write them. Part of ianet.http.
 */

export module ianet.http:message;

import auxid;

namespace ianet
{
  using namespace au;

  export {
    struct HttpHeader
    {
      String name;
      String value;
    };

    /** @brief The first line and the headers of a request. */
    struct HttpRequest
    {
      String method{"GET"};
      String target{"/"}; ///< The path with the query, as it is in the message: nothing decodes it.
      u8 minor_version{1};
      Vec<HttpHeader> headers;

      /** @brief The value of the first header with this name. Upper and lower case are the same. */
      [[nodiscard]] auto find_header(StringView name) const -> Option<StringView> AU_IN(self);
    };

    /** @brief The first line and the headers of a response. */
    struct HttpResponse
    {
      u16 status{200};
      String reason; ///< Such as "Not Found". If it is empty, the usual one for the status is sent.
      u8 minor_version{1};
      Vec<HttpHeader> headers;

      /** @brief The value of the first header with this name. Upper and lower case are the same. */
      [[nodiscard]] auto find_header(StringView name) const -> Option<StringView> AU_IN(self);
    };

    /** @brief How much the other side may send, and how much waits to go out. */
    struct HttpLimits
    {
      /** The first line and all headers together. Also for the trailers after a chunked body. */
      usize max_head_size{usize{16} * 1024};
      usize max_headers{100};
      u64 max_body_size{u64{8} * 1024 * 1024};
      /** When more than this waits to go out, wants() no longer says "read", and has_room() is false. */
      usize max_output_size{usize{256} * 1024};
    };

    /** @brief What a connection waits for. */
    struct HttpWants
    {
      bool read{false};  ///< More bytes from the other side.
      bool write{false}; ///< That the bytes of get_output() go out.
      bool close{false}; ///< Its end. Nothing more comes or goes.
    };

    /** @brief The usual text for a status, such as "Not Found" for 404. Empty if there is none. */
    [[nodiscard]] auto get_reason(u16 status) -> StringView AU_IN(static);
  }

  namespace internal
  {
    /** @brief How the end of a body is known. */
    enum class Framing
    {
      None,
      Fixed,
      Chunked,
      UntilEnd, // The end of the connection is the end of the body.
    };

    enum class PartKind
    {
      Interim, // A response with a status below 200. Another one follows.
      Head,
      Body,
      End,
    };

    /** @brief The next piece of a message. */
    struct Part
    {
      PartKind kind{PartKind::Head};
      HttpRequest request;
      HttpResponse response;
      Vec<u8> body;
      Vec<HttpHeader> trailers;
    };

    /** @brief What refuses a message, and the status that a server answers with. */
    struct Refusal
    {
      u16 http_status{0};
      Status status{Status::Ok};
      String text;
    };

    /** @brief Reads one message after the other from bytes that come in any pieces. */
    class Reader
    {
  public:
      Reader(bool is_server, const HttpLimits &limits);

      auto feed(Span<const u8> bytes) -> void;
      auto feed_end() -> void;

      /** @brief Only for responses: the request asked with HEAD or CONNECT, so what follows has another meaning. */
      auto expect_response(bool to_head, bool to_connect) -> void;
      /** @brief The next piece of this message. Empty if there are not enough bytes, or the message is over. */
      [[nodiscard]] auto next() -> Result<Option<Part>>;
      /** @brief Goes on with the next message. Only after the End of this one. */
      auto start_next() -> void;

      /** @brief Refuses the message for a reason that is not known here. */
      auto refuse(u16 http_status, Status status, StringView text) -> Error;

      [[nodiscard]] auto is_failed() const -> bool;
      [[nodiscard]] auto get_refusal_status() const -> u16;
      /** @brief The End was given out. */
      [[nodiscard]] auto is_done() const -> bool;
      /** @brief All bytes of the message are here, but the End may not be given out yet. */
      [[nodiscard]] auto is_complete() const -> bool;
      /** @brief Nothing of a message has come yet. */
      [[nodiscard]] auto is_idle() const -> bool;
      [[nodiscard]] auto has_ended() const -> bool;
      /** @brief The other side takes another message after this one. */
      [[nodiscard]] auto keeps_open() const -> bool;
      [[nodiscard]] auto get_unread_size() const -> usize;
      [[nodiscard]] auto take_unread() -> Vec<u8>;

  private:
      enum class State
      {
        FirstLine,
        Headers,
        FixedBody,
        BodyUntilEnd,
        ChunkSize,
        ChunkData,
        ChunkEnd,
        Trailers,
        EndIsDue,
        Done,
        Failed,
      };

      [[nodiscard]] auto fail_with(u16 http_status, Status status, StringView text) -> Result<Option<Part>>;
      [[nodiscard]] auto take_line(usize max_size) -> Result<Option<String>>;
      [[nodiscard]] auto take_body(u64 most) -> Vec<u8>;
      [[nodiscard]] auto parse_first_line(StringView line) -> Result<void>;
      [[nodiscard]] auto parse_header(StringView line, bool is_trailer) -> Result<void>;
      [[nodiscard]] auto parse_chunk_size(StringView line) -> Result<u64>;
      [[nodiscard]] auto find_framing() -> Result<void>;
      [[nodiscard]] auto finish_head() -> Result<Part>;
      auto drop_read_bytes() -> void;

      bool m_is_server;
      HttpLimits m_limits;
      Vec<u8> m_input;
      usize m_start{0};   // Everything before was read.
      usize m_scanned{0}; // Up to here there is no end of a line.
      usize m_line_bytes{0};
      bool m_has_ended{false};

      State m_state{State::FirstLine};
      Part m_head;
      Vec<HttpHeader> m_trailers;
      Framing m_framing{Framing::None};
      u64 m_left{0}; // Of the body or the chunk.
      u64 m_body_size{0};
      usize m_empty_lines{0};
      bool m_keeps_open{true};
      bool m_answers_head{false};
      bool m_answers_connect{false};
      Refusal m_refusal;
    };

    /** @brief Writes messages, and keeps what waits to go out. */
    class Writer
    {
  public:
      explicit Writer(const HttpLimits &limits);

      [[nodiscard]] auto get_output() const -> Span<const u8> AU_IN(self);
      auto drop_output(usize size) -> void;
      [[nodiscard]] auto has_room() const -> bool;

      auto put_text(StringView text) -> void;
      auto put_headers(Span<const HttpHeader> headers) -> void;
      auto start_body(Framing framing, u64 size) -> void;
      [[nodiscard]] auto put_body(Span<const u8> bytes) -> Result<void>;
      [[nodiscard]] auto finish_body() -> Result<void>;

  private:
      auto put_bytes(Span<const u8> bytes) -> void;

      HttpLimits m_limits;
      Vec<u8> m_output;
      usize m_sent{0};
      Framing m_framing{Framing::None};
      u64 m_left{0};
    };

    /** @brief Whether a list, such as the value of Connection, has this word. */
    [[nodiscard]] auto has_word(Span<const HttpHeader> headers, StringView name, StringView word) -> bool;
    [[nodiscard]] auto count_headers(Span<const HttpHeader> headers, StringView name) -> usize;
    [[nodiscard]] auto is_token(StringView text) -> bool;
    /** @brief What may be in a header or after the status: no control characters but the tab. */
    [[nodiscard]] auto is_field_text(StringView text) -> bool;
    [[nodiscard]] auto is_target(StringView text) -> bool;
    /** @brief Headers to send. The two that say where the body ends are refused, because this library writes them. */
    [[nodiscard]] auto check_headers(Span<const HttpHeader> headers) -> Result<void>;
  } // namespace internal
} // namespace ianet

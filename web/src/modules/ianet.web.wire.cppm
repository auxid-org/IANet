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

#include <auxid/macros.hpp>

module ianet.web:wire;

import ianet.net;
import ianet.tls;

namespace ianet::internal
{
  using namespace au;

  /** @brief A connection with or without TLS. */
  struct Wire
  {
    Connection socket;
    Option<TlsSession> tls;
    bool has_ended{false}; // The other side sends nothing more.
  };

  /** @brief What went from one place to another. */
  struct Moved
  {
    usize plain{0};
    usize raw{0};

    [[nodiscard]] auto is_nothing() const -> bool
    {
      return plain == 0 && raw == 0;
    }
  };

  /** @brief Whether bytes wait for room in the socket. */
  template<typename HTTP> [[nodiscard]] auto has_output(const Wire &wire, const HTTP &http) -> bool
  {
    if (wire.tls.has_value())
      return wire.tls->wants().write;
    return http.wants().write;
  }

  /** @brief Sends what there is room for. */
  template<typename HTTP> [[nodiscard]] auto carry_out(Wire &wire, HTTP &http) -> Result<Moved>
  {
    constexpr usize RECORD = 16384;
    Moved moved;
    if (!wire.tls.has_value())
    {
      while (http.wants().write)
      {
        const Option<usize> sent = AU_TRY(wire.socket.try_write(http.get_output()));
        if (!sent.has_value())
          break;
        http.drop_output(*sent);
        moved.raw += *sent;
      }
      return moved;
    }
    TlsSession &tls = *wire.tls;
    while (tls.is_ready() && tls.has_room() && http.wants().write)
    {
      const usize size = std::min(http.get_output().size(), RECORD);
      AU_TRY(tls.write(http.get_output().first(size)));
      http.drop_output(size);
      moved.plain += size;
    }
    while (tls.wants().write)
    {
      const Option<usize> sent = AU_TRY(wire.socket.try_write(tls.get_output()));
      if (!sent.has_value())
        break;
      tls.drop_output(*sent);
      moved.raw += *sent;
    }
    return moved;
  }

  /**
   * @brief Takes the next piece that is here, but only one.
   * @param may_read Without this, only what the TLS session still has.
   */
  template<typename HTTP>
  [[nodiscard]] auto carry_in(Wire &wire, HTTP &http, Span<u8> buffer, bool may_read) -> Result<Moved>
  {
    Moved moved;
    if (!http.wants().read)
      return moved;
    if (wire.tls.has_value())
    {
      const Option<usize> plain = AU_TRY(wire.tls->read_into(buffer));
      if (plain.has_value())
      {
        if (*plain == 0)
        {
          wire.has_ended = true;
          http.feed_end();
          return moved;
        }
        http.feed(buffer.first(*plain));
        moved.plain = *plain;
        return moved;
      }
    }
    if (!may_read || wire.has_ended)
      return moved;
    const Option<usize> raw = AU_TRY(wire.socket.try_read_into(buffer));
    if (!raw.has_value())
      return moved;
    if (*raw == 0)
    {
      wire.has_ended = true;
      if (!wire.tls.has_value())
      {
        http.feed_end();
        return moved;
      }
      wire.tls->feed_end();
      moved.raw = 1; // Not a byte, but the session has something new to say.
      return moved;
    }
    moved.raw = *raw;
    if (wire.tls.has_value())
    {
      AU_TRY(wire.tls->feed(buffer.first(*raw)));
      return moved;
    }
    http.feed(buffer.first(*raw));
    moved.plain = *raw;
    return moved;
  }
} // namespace ianet::internal

// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

// The calls to the sockets of the system. Each function is trusted, does one thing, and says what the system answered.
// Everything that uses them is Strict.

module;

#include <auxid/macros.hpp>

module ianet.net:system;

import auxid;
import :address;

namespace ianet::system
{
  using namespace au;

  /** @brief What a call returned, or the number of the error. */
  struct Answer
  {
    i64 value{0};
    int error{0};
  };

  enum class Kind
  {
    Tcp,
    Udp,
  };

  // ---- Errors

  /** @brief The call would have to wait. */
  [[nodiscard]] auto would_block(int error) -> bool;
  /** @brief A signal came in between, so the call has to be made again. */
  [[nodiscard]] auto is_interrupted(int error) -> bool;
  /** @brief connect() goes on in the background. */
  [[nodiscard]] auto is_in_progress(int error) -> bool;
  /** @brief The connection was gone before accept() could take it. */
  [[nodiscard]] auto was_gone_already(int error) -> bool;
  /** @brief The error with its status, and the text that the system has for it. */
  [[nodiscard]] auto to_error(int error, StringView what) -> Error;

  // ---- Sockets. All that these make never block, and programs that this one starts do not get them.

  [[nodiscard]] auto open(AddressFamily family, Kind kind) -> Result<internal::Handle>;
  AU_NEEDS_TRUSTED("nothing else owns this handle") auto close(NativeSocket socket) -> void;
  [[nodiscard]] auto set_non_blocking(NativeSocket socket) -> Answer;
  [[nodiscard]] auto set_no_delay(NativeSocket socket) -> Answer;
  /** @brief Whether a socket of IPv6 takes IPv4 as well. */
  [[nodiscard]] auto set_with_ipv4(NativeSocket socket, bool on) -> Answer;
  [[nodiscard]] auto bind(NativeSocket socket, Kind kind, const Endpoint &at) -> Answer;
  [[nodiscard]] auto listen(NativeSocket socket, u32 backlog) -> Answer;
  [[nodiscard]] auto connect(NativeSocket socket, const Endpoint &to) -> Answer;
  /** @brief How a connect() in the background ended. */
  [[nodiscard]] auto take_pending_error(NativeSocket socket) -> Answer;
  /** @brief If there is no error, @p made owns the new socket. */
  [[nodiscard]] auto accept(NativeSocket socket, internal::Handle &made) -> Answer;
  [[nodiscard]] auto send(NativeSocket socket, Span<const u8> data) -> Answer;
  [[nodiscard]] auto receive(NativeSocket socket, Span<u8> into) -> Answer;
  [[nodiscard]] auto send_to(NativeSocket socket, Span<const u8> data, const Endpoint &to) -> Answer;
  [[nodiscard]] auto receive_from(NativeSocket socket, Span<u8> into, Endpoint &sender, bool &is_cut) -> Answer;
  /** @brief Only the writing direction, or both. */
  auto shutdown(NativeSocket socket, bool only_writing) -> Answer;
  [[nodiscard]] auto get_endpoint(NativeSocket socket, bool remote, Endpoint &out) -> Answer;
  /** @brief Waits for one socket. The value is 0 if the time is over, and a negative time is for ever. */
  [[nodiscard]] auto poll(NativeSocket socket, bool for_writing, int wait_ms) -> Answer;
  [[nodiscard]] auto resolve(const String &host, u16 port) -> Result<Vec<Endpoint>>;
} // namespace ianet::system

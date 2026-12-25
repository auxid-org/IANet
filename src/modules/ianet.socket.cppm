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
 * @file ianet.socket.cppm
 * @brief A socket that closes itself. Every call to the operating system is in socket.cpp.
 */

export module ianet:socket;

import auxid;

export namespace ianet
{
  using namespace au;

#if AU_PLATFORM_WINDOWS
  /** @brief Platform-native socket handle (`SOCKET` on Windows). */
  using NativeSocket = usize;
  inline constexpr NativeSocket INVALID_NATIVE_SOCKET = ~NativeSocket{0};
#else
  /** @brief Platform-native socket handle (file descriptor on Linux and macOS). */
  using NativeSocket = int;
  inline constexpr NativeSocket INVALID_NATIVE_SOCKET = -1;
#endif

  /** @brief Returns whether @p s is a usable socket handle. */
  [[nodiscard]] constexpr auto native_socket_valid(NativeSocket s) -> bool
  {
#if AU_PLATFORM_WINDOWS
    return s != INVALID_NATIVE_SOCKET;
#else
    return s >= 0;
#endif
  }

  /** @brief Closes @p s if it is valid. */
  AU_NEEDS_TRUSTED("nothing else owns or uses this handle") auto native_socket_close(NativeSocket s) -> void;

  /** @brief Transport protocol for socket clients and servers. */
  enum class EProtocolType
  {
    TCP = 0, ///< Connection-oriented stream sockets.
    UDP = 1, ///< Datagram sockets (accept is not supported on UDP servers).
  };

  /** @brief Owns one native socket. Without one, every operation returns an error. */
  class AU_SEND("a handle belongs to the process and not to a thread")
      AU_SYNC("const functions only read the handle, and the system takes calls from several threads") Socket
  {
public:
    Socket() = default;
    Socket(const Socket &) = delete;
    auto operator=(const Socket &) -> Socket & = delete;
    Socket(Socket &&other) noexcept;
    auto operator=(Socket &&other) noexcept -> Socket &;
    ~Socket();

    [[nodiscard]] static auto open(EProtocolType protocol) -> Result<Socket>;
    /** @brief Takes over a handle from somewhere else. */
    AU_NEEDS_TRUSTED("nothing else owns this handle") [[nodiscard]] static auto adopt(NativeSocket native) -> Socket;

    [[nodiscard]] auto is_open() const -> bool;
    /** @brief The handle, for calls that this library does not have. The socket still owns it. */
    [[nodiscard]] auto native() const -> NativeSocket;

    [[nodiscard]] auto connect(const String &address, u16 port) const -> Result<void>;
    [[nodiscard]] auto connect(const String &address, u16 port, u32 timeout_ms) const -> Result<void>;
    /** @brief Binds to all interfaces. */
    [[nodiscard]] auto bind(EProtocolType protocol, u16 port) const -> Result<void>;
    [[nodiscard]] auto listen() const -> Result<void>;
    /** @brief The next connection, or nothing if there is none right now. */
    [[nodiscard]] auto accept() const -> Result<Option<Socket>>;
    [[nodiscard]] auto set_blocking(bool blocking) const -> Result<void>;

    /** @brief Sends everything. */
    [[nodiscard]] auto send(Span<const u8> data) const -> Result<void>;
    /** @brief Returns how much was received. Zero is the end of a stream. */
    [[nodiscard]] auto receive(Span<u8> into) const -> Result<usize>;

    /** @brief Whether something can be read (or an error or the end), or false after the time. */
    [[nodiscard]] auto wait_readable(u32 timeout_ms) const -> Result<bool>;
    [[nodiscard]] auto wait_writable(u32 timeout_ms) const -> Result<bool>;
    /** @brief Ends both directions. The handle stays until the socket is destroyed. */
    auto shutdown() const -> void;

private:
    NativeSocket m_native{INVALID_NATIVE_SOCKET};
  };
} // namespace ianet

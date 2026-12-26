// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

module;

#include <array>

#include <auxid/macros.hpp>

/**
 * @file ianet.net.address.cppm
 * @brief Addresses, and what owns a socket of the system. Part of ianet.net.
 */

export module ianet.net:address;

import auxid;

namespace ianet
{
  using namespace au;

  export {
#if AU_PLATFORM_WINDOWS
    /** @brief A socket of the system: a `SOCKET`. */
    using NativeSocket = usize;
#else
    /** @brief A socket of the system: a file descriptor. */
    using NativeSocket = int;
#endif
  }

  namespace internal
  {
    /** @brief Owns one socket of the system, which never blocks. */
    class AU_SEND("a handle belongs to the process and not to a thread") AU_SYNC("const functions only read the handle")
        Handle
    {
  public:
      Handle() = default;
      /** @brief Nothing else owns @p native. */
      AU_NEEDS_TRUSTED("nothing else owns this handle") explicit Handle(NativeSocket native);
      Handle(const Handle &) = delete;
      auto operator=(const Handle &) -> Handle & = delete;
      Handle(Handle &&other) noexcept;
      auto operator=(Handle &&other) noexcept -> Handle &;
      ~Handle();

      [[nodiscard]] auto native() const -> NativeSocket;

  private:
      static constexpr NativeSocket NONE = static_cast<NativeSocket>(-1);
      NativeSocket m_native{NONE};
    };
  } // namespace internal

  export {
    // -----------------------------------------------------------------------------------------------------------------
    // Addresses

    enum class AddressFamily
    {
      V4,
      V6,
    };

    /** @brief An address of IPv4 or IPv6. The default is 0.0.0.0, which means all addresses of this computer. */
    struct IpAddress
    {
      AddressFamily family{AddressFamily::V4};
      std::array<u8, 16> bytes{}; ///< In the order of the network. IPv4 uses the first 4, and the others are 0.
      u32 scope_id{0};            ///< The network card that a link-local address of IPv6 is for. 0 if none.

      /** @brief All addresses of this computer. */
      [[nodiscard]] static auto any(AddressFamily family) -> IpAddress;
      /** @brief This computer, which others cannot reach at this address: 127.0.0.1 or ::1. */
      [[nodiscard]] static auto loopback(AddressFamily family) -> IpAddress;
      /**
       * @brief Reads an address, such as "192.168.1.1" or "fe80::1%2". Names are for resolve().
       *
       * Refuses what programs read in different ways, such as numbers with a leading 0.
       */
      [[nodiscard]] static auto parse(StringView text) -> Result<IpAddress>;

      /** @brief The usual short form, such as "::1" (RFC 5952). */
      [[nodiscard]] auto to_string() const -> String;
      [[nodiscard]] auto is_loopback() const -> bool;

      [[nodiscard]] auto operator==(const IpAddress &) const -> bool = default;
    };

    /** @brief An address and a port. */
    struct Endpoint
    {
      IpAddress address{};
      u16 port{0};

      /** @brief Reads "127.0.0.1:80" or "[::1]:80". */
      [[nodiscard]] static auto parse(StringView text) -> Result<Endpoint>;
      [[nodiscard]] auto to_string() const -> String;

      [[nodiscard]] auto operator==(const Endpoint &) const -> bool = default;
    };
  }
} // namespace ianet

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
 * @file ianet.net.cppm
 * @brief Addresses, TCP connections, UDP, and waiting for many sockets at once.
 *
 * @module ianet.net
 *
 * Nothing here waits for longer than it is told. A `timeout_ms` of 0 waits for ever, and functions that start with
 * `try_` never wait. IPv4 and IPv6 work in the same way.
 *
 * Every error has a number that means the same in all packages of auxid-org: see au::Status and Error::status(). When
 * the time is over it is Status::Timeout, and when the other side is gone Status::Closed.
 */

export module ianet.net;

export import auxid;
export import :address;

namespace ianet
{
  using namespace au;

  export {
    /**
     * @brief Asks the system for the addresses of a name, such as "example.com". Also takes an address.
     *
     * It waits for as long as the system wants, which can be many seconds. Never empty: the error is Status::NotFound.
     */
    [[nodiscard]] auto resolve(StringView host, u16 port) -> Result<Vec<Endpoint>>;

    // -----------------------------------------------------------------------------------------------------------------
    // TCP

    struct ConnectOptions
    {
      u32 timeout_ms{0};
      /** Small pieces go out at once, and do not wait for more. */
      bool send_at_once{true};
    };

    /**
     * @brief A TCP connection. Its end closes it.
     *
     * One thread can read while another one writes. If several threads write at once, their data gets mixed up.
     */
    class AU_SEND("a handle belongs to the process and not to a thread")
        AU_SYNC("const functions only read the handle, and the system takes calls from several threads") Connection
    {
  public:
      [[nodiscard]] static auto connect(const Endpoint &to, const ConnectOptions &options = {}) -> Result<Connection>;

      /**
       * @brief Finds the addresses of a name and connects to the first one that answers.
       *
       * The time limit is for all addresses together, but finding them does not count: see resolve().
       */
      [[nodiscard]] static auto connect(StringView host, u16 port, const ConnectOptions &options = {})
          -> Result<Connection>;

      /** @brief Takes over a connected socket from somewhere else, and makes it non-blocking. */
      AU_NEEDS_TRUSTED("nothing else owns this socket")
      [[nodiscard]] static auto adopt_native(NativeSocket native) -> Result<Connection>;

      Connection(const Connection &) = delete;
      auto operator=(const Connection &) -> Connection & = delete;
      Connection(Connection &&other) noexcept = default;
      auto operator=(Connection &&other) noexcept -> Connection & = default;
      ~Connection() = default;

      /**
       * @brief Sends all of @p data. After an error, nobody knows how much of it was sent.
       */
      [[nodiscard]] auto write(Span<const u8> data, u32 timeout_ms = 0) const -> Result<void>;
      /** @brief Sends as much as there is room for now. Empty if there is none. */
      [[nodiscard]] auto try_write(Span<const u8> data) const -> Result<Option<usize>>;

      /** @brief Waits for data, and returns up to @p max_size bytes of it. Empty at the end of the connection. */
      [[nodiscard]] auto read(usize max_size, u32 timeout_ms = 0) const -> Result<Vec<u8>>;
      /** @brief As read(), into memory that is there already. Returns how many bytes came, and 0 at the end. */
      [[nodiscard]] auto read_into(Span<u8> buffer, u32 timeout_ms = 0) const -> Result<usize>;
      /** @brief As read_into(), but an empty Option if nothing has come yet. */
      [[nodiscard]] auto try_read_into(Span<u8> buffer) const -> Result<Option<usize>>;

      /** @brief Tells the other side that nothing more comes. This side can still read. */
      [[nodiscard]] auto finish_writing() const -> Result<void>;
      /**
       * @brief Ends both directions. A thread that waits in read() or write() wakes up, on Windows after 100 ms.
       *
       * A Poller on Windows does not notice it: use a Waker.
       */
      auto shutdown() const -> void;

      [[nodiscard]] auto get_local_endpoint() const -> Result<Endpoint>;
      [[nodiscard]] auto get_remote_endpoint() const -> Result<Endpoint>;

      /** @brief For calls that this library does not have. The connection still owns it, and it must not block. */
      [[nodiscard]] auto native() const -> NativeSocket;

  private:
      friend class Listener;
      explicit Connection(internal::Handle handle);

      internal::Handle m_handle;
    };

    struct ListenOptions
    {
      /** How many connections may wait for accept(). 0 is the most that the system allows. */
      u32 backlog{0};
      /** For IPv6: take connections of IPv4 as well. */
      bool with_ipv4{false};
    };

    /** @brief Takes TCP connections. Several threads can accept from one listener. */
    class AU_SEND("a handle belongs to the process and not to a thread")
        AU_SYNC("const functions only read the handle, and the system takes calls from several threads") Listener
    {
  public:
      /**
       * @brief Listens at an address of this computer.
       * @param at Port 0 takes one that is free: see get_local_endpoint().
       */
      [[nodiscard]] static auto listen(const Endpoint &at, const ListenOptions &options = {}) -> Result<Listener>;

      Listener(const Listener &) = delete;
      auto operator=(const Listener &) -> Listener & = delete;
      Listener(Listener &&other) noexcept = default;
      auto operator=(Listener &&other) noexcept -> Listener & = default;
      ~Listener() = default;

      /** @brief Waits for the next connection. */
      [[nodiscard]] auto accept(u32 timeout_ms = 0) const -> Result<Connection>;
      /** @brief The next connection, if there is one now. */
      [[nodiscard]] auto try_accept() const -> Result<Option<Connection>>;

      [[nodiscard]] auto get_local_endpoint() const -> Result<Endpoint>;
      [[nodiscard]] auto native() const -> NativeSocket;

  private:
      explicit Listener(internal::Handle handle);

      internal::Handle m_handle;
    };

    // -----------------------------------------------------------------------------------------------------------------
    // UDP

    /** @brief A message that came. */
    struct Datagram
    {
      usize size{0}; ///< How many bytes of it are in the buffer.
      Endpoint sender{};
      bool is_cut{false}; ///< It was larger than the buffer, and the rest is lost.
    };

    /** @brief Sends and receives single messages, which can get lost. Several threads can use one. */
    class AU_SEND("a handle belongs to the process and not to a thread")
        AU_SYNC("const functions only read the handle, and the system takes calls from several threads") UdpSocket
    {
  public:
      /** @param at Where others send to. Port 0 takes one that is free. */
      [[nodiscard]] static auto open(const Endpoint &at) -> Result<UdpSocket>;

      UdpSocket(const UdpSocket &) = delete;
      auto operator=(const UdpSocket &) -> UdpSocket & = delete;
      UdpSocket(UdpSocket &&other) noexcept = default;
      auto operator=(UdpSocket &&other) noexcept -> UdpSocket & = default;
      ~UdpSocket() = default;

      /** @brief Sends one message. Nobody says whether it arrives. */
      [[nodiscard]] auto send_to(Span<const u8> message, const Endpoint &to, u32 timeout_ms = 0) const -> Result<void>;
      /** @brief Waits for the next message. */
      [[nodiscard]] auto receive_into(Span<u8> buffer, u32 timeout_ms = 0) const -> Result<Datagram>;
      /** @brief The next message, if there is one now. */
      [[nodiscard]] auto try_receive_into(Span<u8> buffer) const -> Result<Option<Datagram>>;

      [[nodiscard]] auto get_local_endpoint() const -> Result<Endpoint>;
      [[nodiscard]] auto native() const -> NativeSocket;

  private:
      explicit UdpSocket(internal::Handle handle);

      internal::Handle m_handle;
    };

    // -----------------------------------------------------------------------------------------------------------------
    // Many sockets at once

    /** @brief What to wait for. */
    enum class Interest
    {
      Read,
      Write,
      ReadAndWrite,
    };

    /** @brief A socket that something can be done with. */
    struct Event
    {
      u64 key{0}; ///< What the socket was watched with.
      /** Reading does not have to wait. Also at the end of a connection and after an error, which reading then says. */
      bool can_read{false};
      bool can_write{false};
    };

    /** @brief Any socket of this library. */
    class SocketRef
    {
  public:
      SocketRef(const Connection &connection);
      SocketRef(const Listener &listener);
      SocketRef(const UdpSocket &socket);

      [[nodiscard]] auto native() const -> NativeSocket;

  private:
      NativeSocket m_native;
    };

    /** @brief Ends the waiting of a Poller, from any thread. */
    class AU_SEND("only has a shared handle, which the system lets every thread use")
        AU_SYNC("wake() is one call of the system") Waker
    {
  public:
      Waker(const Waker &) = delete;
      auto operator=(const Waker &) -> Waker & = delete;
      Waker(Waker &&other) noexcept;
      auto operator=(Waker &&other) noexcept -> Waker &;
      ~Waker();

      /** @brief The poller stops waiting now, or the next time that it would wait. */
      auto wake() const -> void;

  private:
      friend class Poller;
      struct State;
      explicit Waker(State state);

      Box<State> m_state;
      AU_INVARIANT(m_state != nullptr);
    };

    /**
     * @brief Waits for many sockets at once, in one thread.
     *
     * It says what can be done now, again and again until it was done. Call unwatch() before a socket ends:
     * otherwise its key can come up for another socket.
     */
    class AU_SEND("its state only has handles, which belong to the process") Poller
    {
  public:
      [[nodiscard]] static auto create() -> Result<Poller>;

      Poller(const Poller &) = delete;
      auto operator=(const Poller &) -> Poller & = delete;
      Poller(Poller &&other) noexcept;
      auto operator=(Poller &&other) noexcept -> Poller &;
      ~Poller();

      /**
       * @brief Waits for this socket from now on. If it is there already, it gets the new key and interest.
       * @param key Any number that says which socket it is, but not the largest one. The events have it.
       */
      [[nodiscard]] auto watch(SocketRef socket, u64 key, Interest interest) -> Result<void>;
      /** @brief The error is Status::NotFound if the socket is not there. */
      [[nodiscard]] auto unwatch(SocketRef socket) -> Result<void>;

      /**
       * @brief Waits until something can be done, a Waker is used, or the time is over.
       *
       * @param events Must have room for at least one. What does not fit comes the next time.
       * @return How many events there are. 0 if the time is over or a Waker was used. A socket that can be read and
       * written may have an event for each.
       */
      [[nodiscard]] auto wait_into(Span<Event> events, u32 timeout_ms = 0) -> Result<usize>;
      /** @brief As wait_into(), but without waiting. */
      [[nodiscard]] auto try_wait_into(Span<Event> events) -> Result<usize>;

      [[nodiscard]] auto create_waker() const -> Waker;

  private:
      struct State;
      explicit Poller(State state);

      Box<State> m_state;
      AU_INVARIANT(m_state != nullptr);
    };
  }
} // namespace ianet

// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

/**
 * @file ianet.hpp
 * @brief The C++ wrapper of ianet.h, for compilers that cannot `import ianet.net;`. Header-only, C++17.
 *
 * It has the names and the shape of the C++ API, and adds nothing: the comments of ianet.h say what each function does.
 * One file must use either this header or the modules.
 */

#pragma once

#include <ianet/ianet.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace ianet
{
  /** @brief Numbers that mean the same in all libraries of auxid-org. New ones may come. */
  enum class Status : std::int32_t
  {
    Ok = IANET_STATUS_OK,
    InvalidArgument = IANET_STATUS_INVALID_ARGUMENT,
    OutOfMemory = IANET_STATUS_OUT_OF_MEMORY,
    IoError = IANET_STATUS_IO_ERROR,
    Unsupported = IANET_STATUS_UNSUPPORTED,
    ParseError = IANET_STATUS_PARSE_ERROR,
    LimitExceeded = IANET_STATUS_LIMIT_EXCEEDED,
    ValidationFailed = IANET_STATUS_VALIDATION_FAILED,
    Cancelled = IANET_STATUS_CANCELLED,
    Internal = IANET_STATUS_INTERNAL,
    NotFound = IANET_STATUS_NOT_FOUND,
    Timeout = IANET_STATUS_TIMEOUT,
    Closed = IANET_STATUS_CLOSED,
    PermissionDenied = IANET_STATUS_PERMISSION_DENIED,
    AlreadyExists = IANET_STATUS_ALREADY_EXISTS,
    InvalidState = IANET_STATUS_INVALID_STATE,
    Failed = IANET_STATUS_FAILED,
  };

  /** @brief What went wrong. */
  class Error
  {
public:
    Error(Status status, std::string message) : m_status(status), m_message(std::move(message))
    {
    }

    [[nodiscard]] auto status() const noexcept -> Status
    {
      return m_status;
    }

    /** @brief Such as "not_found: there is no host example.invalid". */
    [[nodiscard]] auto describe() const -> std::string
    {
      return std::string(ianet_status_name(static_cast<IanetStatus>(m_status))) + ": " + m_message;
    }

private:
    Status m_status;
    std::string m_message;
  };

  /** @brief A value or an error, with the names of au::Result. Taking what is not there ends the program. */
  template<typename T> class [[nodiscard]] Result
  {
    using Value = std::conditional_t<std::is_void_v<T>, std::monostate, T>;

public:
    Result(Value value) : m_state(std::in_place_index<0>, std::move(value))
    {
    }

    Result(Error error) : m_state(std::in_place_index<1>, std::move(error))
    {
    }

    [[nodiscard]] auto is_ok() const noexcept -> bool
    {
      return m_state.index() == 0;
    }

    [[nodiscard]] auto is_err() const noexcept -> bool
    {
      return m_state.index() != 0;
    }

    explicit operator bool() const noexcept
    {
      return is_ok();
    }

    /** @brief Moves the value out. */
    auto unwrap() && -> Value
    {
      if (is_err())
        stop("unwrap() of an error");
      return std::move(*std::get_if<0>(&m_state));
    }

    [[nodiscard]] auto unwrap_err() const & -> const Error &
    {
      if (is_ok())
        stop("unwrap_err() of a value");
      return *std::get_if<1>(&m_state);
    }

private:
    [[noreturn]] static auto stop(const char *why) -> void
    {
      std::fprintf(stderr, "ianet: %s\n", why);
      std::abort();
    }

    std::variant<Value, Error> m_state;
  };

  namespace detail
  {
    template<auto Free> struct Destroy
    {
      template<typename T> auto operator()(T *handle) const noexcept -> void
      {
        Free(handle);
      }
    };

    template<typename T, auto Free> using Handle = std::unique_ptr<T, Destroy<Free>>;

    inline auto to_string(IanetText text) -> std::string
    {
      return std::string(text.data, static_cast<std::size_t>(text.size));
    }

    inline auto to_vector(IanetBytes bytes) -> std::vector<std::uint8_t>
    {
      return bytes.size == 0 ? std::vector<std::uint8_t>()
                             : std::vector<std::uint8_t>(bytes.data, bytes.data + bytes.size);
    }

    inline auto take(IanetStatus status, IanetError *error) -> Error
    {
      const Handle<IanetError, ianet_error_destroy> owner(error);
      return Error(static_cast<Status>(status), to_string(ianet_error_get_message(error)));
    }

    /** @brief Calls a function that only gets a place for its error. */
    template<typename Call> auto check(Call call) -> Result<void>
    {
      IanetError *error = nullptr;
      if (const IanetStatus status = call(&error); status != IANET_STATUS_OK)
        return take(status, error);
      return std::monostate{};
    }

    /** @brief Calls a function that also gets a place for one thing that it makes. */
    template<typename T, typename Call> auto make(Call call) -> Result<T>
    {
      T made{};
      IanetError *error = nullptr;
      if (const IanetStatus status = call(&made, &error); status != IANET_STATUS_OK)
        return take(status, error);
      return made;
    }

    /** @brief The same, for a handle that a class of the wrapper owns. */
    template<typename Class, typename Handle, typename Call> auto create(Call call) -> Result<Class>
    {
      auto made = make<Handle *>(call);
      if (made.is_err())
        return made.unwrap_err();
      return Class(std::move(made).unwrap());
    }

    /** @brief The same, for a buffer. */
    template<typename Call> auto make_bytes(Call call) -> Result<std::vector<std::uint8_t>>
    {
      auto made = make<IanetBuffer *>(call);
      if (made.is_err())
        return made.unwrap_err();
      const Handle<IanetBuffer, ianet_buffer_destroy> buffer(std::move(made).unwrap());
      return to_vector(ianet_buffer_get_bytes(buffer.get()));
    }

    template<typename Call> auto make_text(Call call) -> Result<std::string>
    {
      auto made = make<IanetBuffer *>(call);
      if (made.is_err())
        return made.unwrap_err();
      const Handle<IanetBuffer, ianet_buffer_destroy> buffer(std::move(made).unwrap());
      const IanetBytes bytes = ianet_buffer_get_bytes(buffer.get());
      return std::string(reinterpret_cast<const char *>(bytes.data), bytes.size);
    }

    inline auto fits(std::size_t size) -> bool
    {
      return size <= UINT32_MAX;
    }

    inline auto too_large() -> Error
    {
      return Error(Status::LimitExceeded, "one call takes at most 4 GB");
    }

    inline auto to_count(std::size_t size) -> std::uint32_t
    {
      return static_cast<std::uint32_t>(size);
    }

    /** @brief NULL for an empty text, which means the default there. */
    inline auto or_null(const std::string &text) -> const char *
    {
      return text.empty() ? nullptr : text.c_str();
    }

    inline auto to_pointers(const std::vector<std::string> &texts) -> std::vector<const char *>
    {
      std::vector<const char *> out;
      out.reserve(texts.size());
      for (const std::string &text : texts)
        out.push_back(text.c_str());
      return out;
    }

    inline auto is_equal_ignoring_case(std::string_view a, std::string_view b) -> bool
    {
      if (a.size() != b.size())
        return false;
      const auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; };
      for (std::size_t i = 0; i < a.size(); ++i)
        if (lower(a[i]) != lower(b[i]))
          return false;
      return true;
    }

    /** @brief Bytes that wait to go out. */
    struct Bytes
    {
      const std::uint8_t *data;
      std::size_t size;
    };
  } // namespace detail

  /** @brief Bytes that belong to somebody else. */
  using Bytes = detail::Bytes;

  // -------------------------------------------------------------------------------------------------------------------
  // Addresses

  enum class AddressFamily : std::int32_t
  {
    V4 = IANET_ADDRESS_FAMILY_V4,
    V6 = IANET_ADDRESS_FAMILY_V6,
  };

  struct IpAddress
  {
    AddressFamily family{AddressFamily::V4};
    std::array<std::uint8_t, 16> bytes{};
    std::uint32_t scope_id{0};

    [[nodiscard]] static auto from_c(const IanetIpAddress &in) -> IpAddress
    {
      IpAddress out;
      out.family = static_cast<AddressFamily>(in.family);
      std::memcpy(out.bytes.data(), in.bytes, sizeof(in.bytes));
      out.scope_id = in.scope_id;
      return out;
    }

    [[nodiscard]] auto to_c() const -> IanetIpAddress
    {
      IanetIpAddress out{};
      out.family = static_cast<IanetAddressFamily>(family);
      std::memcpy(out.bytes, bytes.data(), sizeof(out.bytes));
      out.scope_id = scope_id;
      return out;
    }

    [[nodiscard]] static auto any(AddressFamily family) -> IpAddress
    {
      return from_c(ianet_ip_address_any(static_cast<IanetAddressFamily>(family)));
    }

    [[nodiscard]] static auto loopback(AddressFamily family) -> IpAddress
    {
      return from_c(ianet_ip_address_loopback(static_cast<IanetAddressFamily>(family)));
    }

    [[nodiscard]] static auto parse(const std::string &text) -> Result<IpAddress>
    {
      auto made = detail::make<IanetIpAddress>(
          [&](auto *out, auto **error) { return ianet_ip_address_parse(text.c_str(), out, error); });
      if (made.is_err())
        return made.unwrap_err();
      return from_c(std::move(made).unwrap());
    }

    [[nodiscard]] auto to_string() const -> std::string
    {
      std::array<char, IANET_ENDPOINT_TEXT_SIZE> buffer{};
      const IanetIpAddress address = to_c();
      (void) ianet_ip_address_to_text(&address, buffer.data(), IANET_ENDPOINT_TEXT_SIZE, nullptr);
      return buffer.data();
    }

    [[nodiscard]] auto is_loopback() const -> bool
    {
      const IanetIpAddress address = to_c();
      return ianet_ip_address_is_loopback(&address) != 0;
    }

    [[nodiscard]] friend auto operator==(const IpAddress &a, const IpAddress &b) -> bool
    {
      return a.family == b.family && a.bytes == b.bytes && a.scope_id == b.scope_id;
    }

    [[nodiscard]] friend auto operator!=(const IpAddress &a, const IpAddress &b) -> bool
    {
      return !(a == b);
    }
  };

  struct Endpoint
  {
    IpAddress address{};
    std::uint16_t port{0};

    [[nodiscard]] static auto from_c(const IanetEndpoint &in) -> Endpoint
    {
      Endpoint out;
      out.address = IpAddress::from_c(in.address);
      out.port = in.port;
      return out;
    }

    [[nodiscard]] auto to_c() const -> IanetEndpoint
    {
      IanetEndpoint out{};
      out.address = address.to_c();
      out.port = port;
      return out;
    }

    [[nodiscard]] static auto parse(const std::string &text) -> Result<Endpoint>
    {
      auto made = detail::make<IanetEndpoint>(
          [&](auto *out, auto **error) { return ianet_endpoint_parse(text.c_str(), out, error); });
      if (made.is_err())
        return made.unwrap_err();
      return from_c(std::move(made).unwrap());
    }

    [[nodiscard]] auto to_string() const -> std::string
    {
      std::array<char, IANET_ENDPOINT_TEXT_SIZE> buffer{};
      const IanetEndpoint endpoint = to_c();
      (void) ianet_endpoint_to_text(&endpoint, buffer.data(), IANET_ENDPOINT_TEXT_SIZE, nullptr);
      return buffer.data();
    }

    [[nodiscard]] friend auto operator==(const Endpoint &a, const Endpoint &b) -> bool
    {
      return a.address == b.address && a.port == b.port;
    }

    [[nodiscard]] friend auto operator!=(const Endpoint &a, const Endpoint &b) -> bool
    {
      return !(a == b);
    }
  };

  [[nodiscard]] inline auto resolve(const std::string &host, std::uint16_t port) -> Result<std::vector<Endpoint>>
  {
    auto made = detail::make<IanetEndpointList *>(
        [&](auto **out, auto **error) { return ianet_resolve(host.c_str(), port, out, error); });
    if (made.is_err())
      return made.unwrap_err();
    const detail::Handle<IanetEndpointList, ianet_endpoint_list_destroy> list(std::move(made).unwrap());
    std::vector<Endpoint> out;
    for (std::uint32_t i = 0; i < ianet_endpoint_list_get_count(list.get()); ++i)
      out.push_back(Endpoint::from_c(ianet_endpoint_list_get_endpoint(list.get(), i)));
    return out;
  }

  namespace detail
  {
    template<typename Call> auto make_endpoint(Call call) -> Result<Endpoint>
    {
      auto made = make<IanetEndpoint>(call);
      if (made.is_err())
        return made.unwrap_err();
      return Endpoint::from_c(std::move(made).unwrap());
    }
  } // namespace detail

  // -------------------------------------------------------------------------------------------------------------------
  // TCP

  struct ConnectOptions
  {
    std::uint32_t timeout_ms{0};
    bool send_at_once{true};

    [[nodiscard]] auto to_c() const -> IanetConnectOptions
    {
      IanetConnectOptions out = ianet_connect_options_init();
      out.timeout_ms = timeout_ms;
      out.collects_writes = !send_at_once;
      return out;
    }
  };

  /** @brief A TCP connection. One thread can read while another one writes. */
  class Connection
  {
public:
    [[nodiscard]] static auto connect(const Endpoint &to, const ConnectOptions &options = {}) -> Result<Connection>
    {
      const IanetEndpoint endpoint = to.to_c();
      const IanetConnectOptions settings = options.to_c();
      return detail::create<Connection, IanetConnection>(
          [&](auto **out, auto **error) { return ianet_connection_connect(&endpoint, &settings, out, error); });
    }

    [[nodiscard]] static auto connect(const std::string &host, std::uint16_t port, const ConnectOptions &options = {})
        -> Result<Connection>
    {
      const IanetConnectOptions settings = options.to_c();
      return detail::create<Connection, IanetConnection>([&](auto **out, auto **error) {
        return ianet_connection_connect_to_host(host.c_str(), port, &settings, out, error);
      });
    }

    [[nodiscard]] static auto adopt_native(std::uint64_t native) -> Result<Connection>
    {
      return detail::create<Connection, IanetConnection>(
          [&](auto **out, auto **error) { return ianet_connection_adopt_native(native, out, error); });
    }

    /** @brief Takes over a handle of the C API. */
    explicit Connection(IanetConnection *handle) : m_handle(handle)
    {
    }

    [[nodiscard]] auto write(const void *data, std::size_t size, std::uint32_t timeout_ms = 0) const -> Result<void>
    {
      if (!detail::fits(size))
        return detail::too_large();
      return detail::check([&](auto **error) {
        return ianet_connection_write(handle(), data, detail::to_count(size), timeout_ms, error);
      });
    }

    /** @brief How much was sent. 0 if there is no room. */
    [[nodiscard]] auto try_write(const void *data, std::size_t size) const -> Result<std::size_t>
    {
      if (!detail::fits(size))
        return detail::too_large();
      auto sent = detail::make<std::uint32_t>([&](auto *out, auto **error) {
        return ianet_connection_try_write(handle(), data, detail::to_count(size), out, error);
      });
      if (sent.is_err())
        return sent.unwrap_err();
      return static_cast<std::size_t>(std::move(sent).unwrap());
    }

    [[nodiscard]] auto read(std::uint32_t max_size, std::uint32_t timeout_ms = 0) const
        -> Result<std::vector<std::uint8_t>>
    {
      std::vector<std::uint8_t> data(max_size);
      auto size = read_into(data.data(), data.size(), timeout_ms);
      if (size.is_err())
        return size.unwrap_err();
      data.resize(std::move(size).unwrap());
      return data;
    }

    [[nodiscard]] auto read_into(void *buffer, std::size_t size, std::uint32_t timeout_ms = 0) const
        -> Result<std::size_t>
    {
      if (!detail::fits(size))
        return detail::too_large();
      auto got = detail::make<std::uint32_t>([&](auto *out, auto **error) {
        return ianet_connection_read(handle(), buffer, detail::to_count(size), timeout_ms, out, error);
      });
      if (got.is_err())
        return got.unwrap_err();
      return static_cast<std::size_t>(std::move(got).unwrap());
    }

    [[nodiscard]] auto try_read_into(void *buffer, std::size_t size) const -> Result<std::optional<std::size_t>>
    {
      if (!detail::fits(size))
        return detail::too_large();
      std::int32_t has_come = 0;
      auto got = detail::make<std::uint32_t>([&](auto *out, auto **error) {
        return ianet_connection_try_read(handle(), buffer, detail::to_count(size), out, &has_come, error);
      });
      if (got.is_err())
        return got.unwrap_err();
      return has_come != 0 ? std::optional<std::size_t>(std::move(got).unwrap()) : std::nullopt;
    }

    [[nodiscard]] auto finish_writing() const -> Result<void>
    {
      return detail::check([&](auto **error) { return ianet_connection_finish_writing(handle(), error); });
    }

    auto shutdown() const -> void
    {
      ianet_connection_shutdown(handle());
    }

    [[nodiscard]] auto get_local_endpoint() const -> Result<Endpoint>
    {
      return detail::make_endpoint(
          [&](auto *out, auto **error) { return ianet_connection_get_local_endpoint(handle(), out, error); });
    }

    [[nodiscard]] auto get_remote_endpoint() const -> Result<Endpoint>
    {
      return detail::make_endpoint(
          [&](auto *out, auto **error) { return ianet_connection_get_remote_endpoint(handle(), out, error); });
    }

    [[nodiscard]] auto native() const -> std::uint64_t
    {
      return ianet_connection_get_native(handle());
    }

    [[nodiscard]] auto handle() const noexcept -> IanetConnection *
    {
      return m_handle.get();
    }

private:
    detail::Handle<IanetConnection, ianet_connection_destroy> m_handle;
  };

  struct ListenOptions
  {
    std::uint32_t backlog{0};
    bool with_ipv4{false};

    [[nodiscard]] auto to_c() const -> IanetListenOptions
    {
      IanetListenOptions out = ianet_listen_options_init();
      out.backlog = backlog;
      out.with_ipv4 = with_ipv4;
      return out;
    }
  };

  /** @brief Takes TCP connections. Several threads can accept from one listener. */
  class Listener
  {
public:
    [[nodiscard]] static auto listen(const Endpoint &at, const ListenOptions &options = {}) -> Result<Listener>
    {
      const IanetEndpoint endpoint = at.to_c();
      const IanetListenOptions settings = options.to_c();
      return detail::create<Listener, IanetListener>(
          [&](auto **out, auto **error) { return ianet_listener_listen(&endpoint, &settings, out, error); });
    }

    /** @brief Takes over a handle of the C API. */
    explicit Listener(IanetListener *handle) : m_handle(handle)
    {
    }

    [[nodiscard]] auto accept(std::uint32_t timeout_ms = 0) const -> Result<Connection>
    {
      return detail::create<Connection, IanetConnection>(
          [&](auto **out, auto **error) { return ianet_listener_accept(handle(), timeout_ms, out, error); });
    }

    [[nodiscard]] auto try_accept() const -> Result<std::optional<Connection>>
    {
      auto next = detail::make<IanetConnection *>(
          [&](auto **out, auto **error) { return ianet_listener_try_accept(handle(), out, error); });
      if (next.is_err())
        return next.unwrap_err();
      IanetConnection *const made = std::move(next).unwrap();
      return made != nullptr ? std::optional<Connection>(Connection(made)) : std::nullopt;
    }

    [[nodiscard]] auto get_local_endpoint() const -> Result<Endpoint>
    {
      return detail::make_endpoint(
          [&](auto *out, auto **error) { return ianet_listener_get_local_endpoint(handle(), out, error); });
    }

    [[nodiscard]] auto native() const -> std::uint64_t
    {
      return ianet_listener_get_native(handle());
    }

    [[nodiscard]] auto handle() const noexcept -> IanetListener *
    {
      return m_handle.get();
    }

private:
    detail::Handle<IanetListener, ianet_listener_destroy> m_handle;
  };

  // -------------------------------------------------------------------------------------------------------------------
  // UDP

  struct Datagram
  {
    std::size_t size{0};
    Endpoint sender{};
    bool is_cut{false};
  };

  /** @brief Sends and receives single messages, which can get lost. Several threads can use one. */
  class UdpSocket
  {
public:
    [[nodiscard]] static auto open(const Endpoint &at) -> Result<UdpSocket>
    {
      const IanetEndpoint endpoint = at.to_c();
      return detail::create<UdpSocket, IanetUdpSocket>(
          [&](auto **out, auto **error) { return ianet_udp_socket_open(&endpoint, out, error); });
    }

    /** @brief Takes over a handle of the C API. */
    explicit UdpSocket(IanetUdpSocket *handle) : m_handle(handle)
    {
    }

    [[nodiscard]] auto send_to(const void *message, std::size_t size, const Endpoint &to,
                               std::uint32_t timeout_ms = 0) const -> Result<void>
    {
      if (!detail::fits(size))
        return detail::too_large();
      const IanetEndpoint endpoint = to.to_c();
      return detail::check([&](auto **error) {
        return ianet_udp_socket_send_to(handle(), message, detail::to_count(size), &endpoint, timeout_ms, error);
      });
    }

    [[nodiscard]] auto receive_into(void *buffer, std::size_t size, std::uint32_t timeout_ms = 0) const
        -> Result<Datagram>
    {
      if (!detail::fits(size))
        return detail::too_large();
      auto got = detail::make<IanetDatagram>([&](auto *out, auto **error) {
        return ianet_udp_socket_receive(handle(), buffer, detail::to_count(size), timeout_ms, out, error);
      });
      if (got.is_err())
        return got.unwrap_err();
      return to_datagram(std::move(got).unwrap());
    }

    [[nodiscard]] auto try_receive_into(void *buffer, std::size_t size) const -> Result<std::optional<Datagram>>
    {
      if (!detail::fits(size))
        return detail::too_large();
      std::int32_t has_come = 0;
      auto got = detail::make<IanetDatagram>([&](auto *out, auto **error) {
        return ianet_udp_socket_try_receive(handle(), buffer, detail::to_count(size), out, &has_come, error);
      });
      if (got.is_err())
        return got.unwrap_err();
      return has_come != 0 ? std::optional<Datagram>(to_datagram(std::move(got).unwrap())) : std::nullopt;
    }

    [[nodiscard]] auto get_local_endpoint() const -> Result<Endpoint>
    {
      return detail::make_endpoint(
          [&](auto *out, auto **error) { return ianet_udp_socket_get_local_endpoint(handle(), out, error); });
    }

    [[nodiscard]] auto native() const -> std::uint64_t
    {
      return ianet_udp_socket_get_native(handle());
    }

    [[nodiscard]] auto handle() const noexcept -> IanetUdpSocket *
    {
      return m_handle.get();
    }

private:
    [[nodiscard]] static auto to_datagram(const IanetDatagram &in) -> Datagram
    {
      Datagram out;
      out.size = in.size;
      out.sender = Endpoint::from_c(in.sender);
      out.is_cut = in.is_cut != 0;
      return out;
    }

    detail::Handle<IanetUdpSocket, ianet_udp_socket_destroy> m_handle;
  };

  // -------------------------------------------------------------------------------------------------------------------
  // Many sockets at once

  enum class Interest : std::int32_t
  {
    Read = IANET_INTEREST_READ,
    Write = IANET_INTEREST_WRITE,
    ReadAndWrite = IANET_INTEREST_READ_AND_WRITE,
  };

  struct Event
  {
    std::uint64_t key{0};
    bool can_read{false};
    bool can_write{false};
  };

  /** @brief Ends the waiting of a Poller, from any thread. */
  class Waker
  {
public:
    /** @brief Takes over a handle of the C API. */
    explicit Waker(IanetWaker *handle) : m_handle(handle)
    {
    }

    auto wake() const -> void
    {
      ianet_waker_wake(m_handle.get());
    }

private:
    detail::Handle<IanetWaker, ianet_waker_destroy> m_handle;
  };

  /** @brief Waits for many sockets at once, in one thread. */
  class Poller
  {
public:
    [[nodiscard]] static auto create() -> Result<Poller>
    {
      return detail::create<Poller, IanetPoller>(
          [](auto **out, auto **error) { return ianet_poller_create(out, error); });
    }

    /** @brief Takes over a handle of the C API. */
    explicit Poller(IanetPoller *handle) : m_handle(handle)
    {
    }

    [[nodiscard]] auto watch(const Connection &socket, std::uint64_t key, Interest interest) -> Result<void>
    {
      return detail::check([&](auto **error) {
        return ianet_poller_watch_connection(m_handle.get(), socket.handle(), key, static_cast<IanetInterest>(interest),
                                             error);
      });
    }

    [[nodiscard]] auto watch(const Listener &socket, std::uint64_t key, Interest interest) -> Result<void>
    {
      return detail::check([&](auto **error) {
        return ianet_poller_watch_listener(m_handle.get(), socket.handle(), key, static_cast<IanetInterest>(interest),
                                           error);
      });
    }

    [[nodiscard]] auto watch(const UdpSocket &socket, std::uint64_t key, Interest interest) -> Result<void>
    {
      return detail::check([&](auto **error) {
        return ianet_poller_watch_udp_socket(m_handle.get(), socket.handle(), key, static_cast<IanetInterest>(interest),
                                             error);
      });
    }

    [[nodiscard]] auto unwatch(const Connection &socket) -> Result<void>
    {
      return detail::check(
          [&](auto **error) { return ianet_poller_unwatch_connection(m_handle.get(), socket.handle(), error); });
    }

    [[nodiscard]] auto unwatch(const Listener &socket) -> Result<void>
    {
      return detail::check(
          [&](auto **error) { return ianet_poller_unwatch_listener(m_handle.get(), socket.handle(), error); });
    }

    [[nodiscard]] auto unwatch(const UdpSocket &socket) -> Result<void>
    {
      return detail::check(
          [&](auto **error) { return ianet_poller_unwatch_udp_socket(m_handle.get(), socket.handle(), error); });
    }

    /** @brief Up to @p max_events. None if the time is over or a Waker was used. */
    [[nodiscard]] auto wait(std::uint32_t max_events, std::uint32_t timeout_ms = 0) -> Result<std::vector<Event>>
    {
      return collect(max_events, [&](IanetEvent *events, auto *out, auto **error) {
        return ianet_poller_wait(m_handle.get(), events, max_events, timeout_ms, out, error);
      });
    }

    [[nodiscard]] auto try_wait(std::uint32_t max_events) -> Result<std::vector<Event>>
    {
      return collect(max_events, [&](IanetEvent *events, auto *out, auto **error) {
        return ianet_poller_try_wait(m_handle.get(), events, max_events, out, error);
      });
    }

    [[nodiscard]] auto create_waker() const -> Waker
    {
      IanetWaker *made = nullptr;
      (void) ianet_poller_create_waker(m_handle.get(), &made, nullptr);
      return Waker(made);
    }

private:
    template<typename Call> auto collect(std::uint32_t max_events, Call call) -> Result<std::vector<Event>>
    {
      std::vector<IanetEvent> events(std::size_t{max_events} + 1); // So that there is a pointer for 0 as well.
      auto count =
          detail::make<std::uint32_t>([&](auto *out, auto **error) { return call(events.data(), out, error); });
      if (count.is_err())
        return count.unwrap_err();
      std::vector<Event> out(std::move(count).unwrap());
      for (std::size_t i = 0; i < out.size(); ++i)
        out[i] = Event{events[i].key, events[i].can_read != 0, events[i].can_write != 0};
      return out;
    }

    detail::Handle<IanetPoller, ianet_poller_destroy> m_handle;
  };

  // -------------------------------------------------------------------------------------------------------------------
  // HTTP/1.x without any socket

  struct HttpHeader
  {
    std::string name;
    std::string value;
  };

  namespace detail
  {
    inline auto find_header(const std::vector<HttpHeader> &headers, std::string_view name)
        -> std::optional<std::string_view>
    {
      for (const HttpHeader &header : headers)
        if (is_equal_ignoring_case(header.name, name))
          return std::string_view(header.value);
      return std::nullopt;
    }

    inline auto to_c(const std::vector<HttpHeader> &headers) -> std::vector<IanetHttpHeader>
    {
      std::vector<IanetHttpHeader> out;
      out.reserve(headers.size());
      for (const HttpHeader &header : headers)
        out.push_back(IanetHttpHeader{header.name.c_str(), header.value.c_str()});
      return out;
    }

    inline auto get_headers(const IanetHttpHead *head) -> std::vector<HttpHeader>
    {
      std::vector<HttpHeader> out;
      for (std::uint32_t i = 0; i < ianet_http_head_get_header_count(head); ++i)
      {
        const IanetHttpHeaderView view = ianet_http_head_get_header(head, i);
        out.push_back(HttpHeader{to_string(view.name), to_string(view.value)});
      }
      return out;
    }
  } // namespace detail

  struct HttpRequest
  {
    std::string method{"GET"};
    std::string target{"/"};
    std::uint8_t minor_version{1}; ///< Only of a request that came.
    std::vector<HttpHeader> headers;

    /** @brief The value of the first header with this name, in upper or lower case. */
    [[nodiscard]] auto find_header(std::string_view name) const -> std::optional<std::string_view>
    {
      return detail::find_header(headers, name);
    }
  };

  struct HttpResponse
  {
    std::uint16_t status{200};
    std::string reason;
    std::uint8_t minor_version{1}; ///< Only of a response that came.
    std::vector<HttpHeader> headers;

    /** @brief The value of the first header with this name, in upper or lower case. */
    [[nodiscard]] auto find_header(std::string_view name) const -> std::optional<std::string_view>
    {
      return detail::find_header(headers, name);
    }
  };

  /** @brief 0 is the default of ianet.h. */
  struct HttpLimits
  {
    std::uint32_t max_head_size{0};
    std::uint32_t max_headers{0};
    std::uint64_t max_body_size{0};
    std::uint32_t max_output_size{0};

    [[nodiscard]] auto to_c() const -> IanetHttpLimits
    {
      IanetHttpLimits out = ianet_http_limits_init();
      out.max_head_size = max_head_size;
      out.max_headers = max_headers;
      out.max_body_size = max_body_size;
      out.max_output_size = max_output_size;
      return out;
    }
  };

  /** @brief What an HTTP connection or a TLS session waits for. */
  struct Wants
  {
    bool read{false};
    bool write{false};
    bool close{false};
  };

  [[nodiscard]] inline auto get_reason(std::uint16_t status) -> std::string_view
  {
    return ianet_http_get_reason(status);
  }

  namespace detail
  {
    inline auto to_wants(const IanetWants &in) -> Wants
    {
      return Wants{in.read != 0, in.write != 0, in.close != 0};
    }

    inline auto to_request(const IanetHttpHead *head) -> HttpRequest
    {
      HttpRequest out;
      out.method = to_string(ianet_http_head_get_method(head));
      out.target = to_string(ianet_http_head_get_target(head));
      out.minor_version = ianet_http_head_get_minor_version(head);
      out.headers = get_headers(head);
      return out;
    }

    inline auto to_response(const IanetHttpHead *head) -> HttpResponse
    {
      HttpResponse out;
      out.status = ianet_http_head_get_status(head);
      out.reason = to_string(ianet_http_head_get_reason(head));
      out.minor_version = ianet_http_head_get_minor_version(head);
      out.headers = get_headers(head);
      return out;
    }

    /** @brief The C struct, with the list that it points to. */
    struct CRequest
    {
      explicit CRequest(const HttpRequest &in) : headers(to_c(in.headers)), value(ianet_http_request_init())
      {
        value.method = in.method.c_str();
        value.target = in.target.c_str();
        value.headers = headers.data();
        value.header_count = to_count(headers.size());
      }

      CRequest(const CRequest &) = delete;
      auto operator=(const CRequest &) -> CRequest & = delete;

      std::vector<IanetHttpHeader> headers;
      IanetHttpRequest value;
    };

    struct CResponse
    {
      explicit CResponse(const HttpResponse &in) : headers(to_c(in.headers)), value(ianet_http_response_init())
      {
        value.status = in.status;
        value.reason = or_null(in.reason);
        value.headers = headers.data();
        value.header_count = to_count(headers.size());
      }

      CResponse(const CResponse &) = delete;
      auto operator=(const CResponse &) -> CResponse & = delete;

      std::vector<IanetHttpHeader> headers;
      IanetHttpResponse value;
    };

    inline auto get_trailers(const IanetHttpEvent *event) -> std::vector<HttpHeader>
    {
      std::vector<HttpHeader> out;
      for (std::uint32_t i = 0; i < ianet_http_event_get_trailer_count(event); ++i)
      {
        const IanetHttpHeaderView view = ianet_http_event_get_trailer(event, i);
        out.push_back(HttpHeader{to_string(view.name), to_string(view.value)});
      }
      return out;
    }

    /** @brief Without limits that are wrong, only a lack of memory could stop this, and that ends the program. */
    template<typename T, typename Call> auto must_make(Call call) -> T *
    {
      T *made = nullptr;
      if (call(&made) != IANET_STATUS_OK)
        std::abort();
      return made;
    }
  } // namespace detail

  enum class HttpRequestEventKind : std::int32_t
  {
    Head = IANET_HTTP_EVENT_KIND_HEAD,
    Body = IANET_HTTP_EVENT_KIND_BODY,
    End = IANET_HTTP_EVENT_KIND_END,
  };

  struct HttpRequestEvent
  {
    HttpRequestEventKind kind{HttpRequestEventKind::Head};
    HttpRequest request;
    bool expects_continue{false};
    std::vector<std::uint8_t> body;
    std::vector<HttpHeader> trailers;
  };

  /** @brief One connection of a server. For one thread at a time. */
  class HttpServerConnection
  {
public:
    explicit HttpServerConnection(const HttpLimits &limits = {})
        : m_handle(detail::must_make<IanetHttpServerConnection>([&](auto **out) {
            const IanetHttpLimits settings = limits.to_c();
            return ianet_http_server_connection_create(&settings, out, nullptr);
          }))
    {
    }

    auto feed(const void *data, std::size_t size) -> void
    {
      // More than one call can take goes in pieces.
      const char *bytes = static_cast<const char *>(data);
      for (; !detail::fits(size); bytes += UINT32_MAX, size -= UINT32_MAX)
        ianet_http_server_connection_feed(m_handle.get(), bytes, UINT32_MAX);
      ianet_http_server_connection_feed(m_handle.get(), bytes, detail::to_count(size));
    }

    auto feed_end() -> void
    {
      ianet_http_server_connection_feed_end(m_handle.get());
    }

    [[nodiscard]] auto next() -> Result<std::optional<HttpRequestEvent>>
    {
      auto made = detail::make<IanetHttpEvent *>(
          [&](auto **out, auto **error) { return ianet_http_server_connection_next(m_handle.get(), out, error); });
      if (made.is_err())
        return made.unwrap_err();
      const detail::Handle<IanetHttpEvent, ianet_http_event_destroy> event(std::move(made).unwrap());
      if (event == nullptr)
        return std::optional<HttpRequestEvent>();
      HttpRequestEvent out;
      out.kind = static_cast<HttpRequestEventKind>(ianet_http_event_get_kind(event.get()));
      out.request = detail::to_request(ianet_http_event_get_head(event.get()));
      out.expects_continue = ianet_http_event_expects_continue(event.get()) != 0;
      out.body = detail::to_vector(ianet_http_event_get_body(event.get()));
      out.trailers = detail::get_trailers(event.get());
      return std::optional<HttpRequestEvent>(std::move(out));
    }

    [[nodiscard]] auto get_refusal_status() const -> std::uint16_t
    {
      return ianet_http_server_connection_get_refusal_status(m_handle.get());
    }

    [[nodiscard]] auto send_continue() -> Result<void>
    {
      return detail::check(
          [&](auto **error) { return ianet_http_server_connection_send_continue(m_handle.get(), error); });
    }

    /** @param body_size Empty if nobody knows yet. */
    [[nodiscard]] auto send_head(const HttpResponse &response, std::optional<std::uint64_t> body_size) -> Result<void>
    {
      const detail::CResponse head(response);
      return detail::check([&](auto **error) {
        return ianet_http_server_connection_send_head(m_handle.get(), &head.value,
                                                      body_size.value_or(IANET_HTTP_UNKNOWN_SIZE), error);
      });
    }

    [[nodiscard]] auto send_body(const void *data, std::size_t size) -> Result<void>
    {
      if (!detail::fits(size))
        return detail::too_large();
      return detail::check([&](auto **error) {
        return ianet_http_server_connection_send_body(m_handle.get(), data, detail::to_count(size), error);
      });
    }

    [[nodiscard]] auto finish_body() -> Result<void>
    {
      return detail::check(
          [&](auto **error) { return ianet_http_server_connection_finish_body(m_handle.get(), error); });
    }

    [[nodiscard]] auto respond(const HttpResponse &response, const void *body = nullptr, std::size_t size = 0)
        -> Result<void>
    {
      if (!detail::fits(size))
        return detail::too_large();
      const detail::CResponse head(response);
      return detail::check([&](auto **error) {
        return ianet_http_server_connection_respond(m_handle.get(), &head.value, body, detail::to_count(size), error);
      });
    }

    [[nodiscard]] auto get_output() const -> Bytes
    {
      const IanetBytes bytes = ianet_http_server_connection_get_output(m_handle.get());
      return Bytes{bytes.data, bytes.size};
    }

    auto drop_output(std::size_t size) -> void
    {
      ianet_http_server_connection_drop_output(m_handle.get(), detail::to_count(size));
    }

    [[nodiscard]] auto has_room() const -> bool
    {
      return ianet_http_server_connection_has_room(m_handle.get()) != 0;
    }

    [[nodiscard]] auto wants() const -> Wants
    {
      return detail::to_wants(ianet_http_server_connection_wants(m_handle.get()));
    }

    auto finish() -> void
    {
      ianet_http_server_connection_finish(m_handle.get());
    }

    [[nodiscard]] auto is_tunnel() const -> bool
    {
      return ianet_http_server_connection_is_tunnel(m_handle.get()) != 0;
    }

    [[nodiscard]] auto take_unread() -> std::vector<std::uint8_t>
    {
      const detail::Handle<IanetBuffer, ianet_buffer_destroy> bytes(detail::must_make<IanetBuffer>(
          [&](auto **out) { return ianet_http_server_connection_take_unread(m_handle.get(), out, nullptr); }));
      return detail::to_vector(ianet_buffer_get_bytes(bytes.get()));
    }

private:
    detail::Handle<IanetHttpServerConnection, ianet_http_server_connection_destroy> m_handle;
  };

  enum class HttpResponseEventKind : std::int32_t
  {
    Interim = IANET_HTTP_EVENT_KIND_INTERIM,
    Head = IANET_HTTP_EVENT_KIND_HEAD,
    Body = IANET_HTTP_EVENT_KIND_BODY,
    End = IANET_HTTP_EVENT_KIND_END,
  };

  struct HttpResponseEvent
  {
    HttpResponseEventKind kind{HttpResponseEventKind::Head};
    HttpResponse response;
    std::vector<std::uint8_t> body;
    std::vector<HttpHeader> trailers;
  };

  /** @brief One connection of a client. For one thread at a time. */
  class HttpClientConnection
  {
public:
    explicit HttpClientConnection(const HttpLimits &limits = {})
        : m_handle(detail::must_make<IanetHttpClientConnection>([&](auto **out) {
            const IanetHttpLimits settings = limits.to_c();
            return ianet_http_client_connection_create(&settings, out, nullptr);
          }))
    {
    }

    [[nodiscard]] auto can_send_request() const -> bool
    {
      return ianet_http_client_connection_can_send_request(m_handle.get()) != 0;
    }

    /** @param body_size Empty if nobody knows yet. */
    [[nodiscard]] auto send_head(const HttpRequest &request, std::optional<std::uint64_t> body_size) -> Result<void>
    {
      const detail::CRequest head(request);
      return detail::check([&](auto **error) {
        return ianet_http_client_connection_send_head(m_handle.get(), &head.value,
                                                      body_size.value_or(IANET_HTTP_UNKNOWN_SIZE), error);
      });
    }

    [[nodiscard]] auto send_body(const void *data, std::size_t size) -> Result<void>
    {
      if (!detail::fits(size))
        return detail::too_large();
      return detail::check([&](auto **error) {
        return ianet_http_client_connection_send_body(m_handle.get(), data, detail::to_count(size), error);
      });
    }

    [[nodiscard]] auto finish_body() -> Result<void>
    {
      return detail::check(
          [&](auto **error) { return ianet_http_client_connection_finish_body(m_handle.get(), error); });
    }

    [[nodiscard]] auto request(const HttpRequest &request, const void *body = nullptr, std::size_t size = 0)
        -> Result<void>
    {
      if (!detail::fits(size))
        return detail::too_large();
      const detail::CRequest head(request);
      return detail::check([&](auto **error) {
        return ianet_http_client_connection_request(m_handle.get(), &head.value, body, detail::to_count(size), error);
      });
    }

    auto feed(const void *data, std::size_t size) -> void
    {
      const char *bytes = static_cast<const char *>(data);
      for (; !detail::fits(size); bytes += UINT32_MAX, size -= UINT32_MAX)
        ianet_http_client_connection_feed(m_handle.get(), bytes, UINT32_MAX);
      ianet_http_client_connection_feed(m_handle.get(), bytes, detail::to_count(size));
    }

    auto feed_end() -> void
    {
      ianet_http_client_connection_feed_end(m_handle.get());
    }

    [[nodiscard]] auto next() -> Result<std::optional<HttpResponseEvent>>
    {
      auto made = detail::make<IanetHttpEvent *>(
          [&](auto **out, auto **error) { return ianet_http_client_connection_next(m_handle.get(), out, error); });
      if (made.is_err())
        return made.unwrap_err();
      const detail::Handle<IanetHttpEvent, ianet_http_event_destroy> event(std::move(made).unwrap());
      if (event == nullptr)
        return std::optional<HttpResponseEvent>();
      HttpResponseEvent out;
      out.kind = static_cast<HttpResponseEventKind>(ianet_http_event_get_kind(event.get()));
      out.response = detail::to_response(ianet_http_event_get_head(event.get()));
      out.body = detail::to_vector(ianet_http_event_get_body(event.get()));
      out.trailers = detail::get_trailers(event.get());
      return std::optional<HttpResponseEvent>(std::move(out));
    }

    [[nodiscard]] auto get_output() const -> Bytes
    {
      const IanetBytes bytes = ianet_http_client_connection_get_output(m_handle.get());
      return Bytes{bytes.data, bytes.size};
    }

    auto drop_output(std::size_t size) -> void
    {
      ianet_http_client_connection_drop_output(m_handle.get(), detail::to_count(size));
    }

    [[nodiscard]] auto has_room() const -> bool
    {
      return ianet_http_client_connection_has_room(m_handle.get()) != 0;
    }

    [[nodiscard]] auto wants() const -> Wants
    {
      return detail::to_wants(ianet_http_client_connection_wants(m_handle.get()));
    }

    [[nodiscard]] auto is_tunnel() const -> bool
    {
      return ianet_http_client_connection_is_tunnel(m_handle.get()) != 0;
    }

    [[nodiscard]] auto take_unread() -> std::vector<std::uint8_t>
    {
      const detail::Handle<IanetBuffer, ianet_buffer_destroy> bytes(detail::must_make<IanetBuffer>(
          [&](auto **out) { return ianet_http_client_connection_take_unread(m_handle.get(), out, nullptr); }));
      return detail::to_vector(ianet_buffer_get_bytes(bytes.get()));
    }

private:
    detail::Handle<IanetHttpClientConnection, ianet_http_client_connection_destroy> m_handle;
  };

  // -------------------------------------------------------------------------------------------------------------------
  // Cryptography

  inline auto secure_erase(void *data, std::size_t size) -> void
  {
    char *bytes = static_cast<char *>(data);
    for (; !detail::fits(size); bytes += UINT32_MAX, size -= UINT32_MAX)
      ianet_secure_erase(bytes, UINT32_MAX);
    ianet_secure_erase(bytes, detail::to_count(size));
  }

  [[nodiscard]] inline auto is_equal_in_constant_time(const std::vector<std::uint8_t> &a,
                                                      const std::vector<std::uint8_t> &b) -> bool
  {
    return detail::fits(a.size()) && detail::fits(b.size()) &&
           ianet_is_equal_in_constant_time(a.data(), detail::to_count(a.size()), b.data(),
                                           detail::to_count(b.size())) != 0;
  }

  [[nodiscard]] inline auto create_random_bytes(std::uint32_t size) -> std::vector<std::uint8_t>
  {
    std::vector<std::uint8_t> out(size);
    if (ianet_fill_with_random(out.data(), size, nullptr) != IANET_STATUS_OK)
      std::abort(); // Never use bytes that are not random.
    return out;
  }

  enum class HashAlgorithm : std::int32_t
  {
    Sha256 = IANET_HASH_ALGORITHM_SHA256,
    Sha384 = IANET_HASH_ALGORITHM_SHA384,
    Sha512 = IANET_HASH_ALGORITHM_SHA512,
  };

  namespace detail
  {
    template<typename Call> auto make_hash(Call call) -> Result<std::vector<std::uint8_t>>
    {
      std::vector<std::uint8_t> out(IANET_MAX_HASH_SIZE);
      auto size = make<std::uint32_t>(
          [&](auto *out_size, auto **error) { return call(out.data(), IANET_MAX_HASH_SIZE, out_size, error); });
      if (size.is_err())
        return size.unwrap_err();
      out.resize(std::move(size).unwrap());
      return out;
    }
  } // namespace detail

  [[nodiscard]] inline auto get_hash_size(HashAlgorithm algorithm) -> std::size_t
  {
    return ianet_get_hash_size(static_cast<IanetHashAlgorithm>(algorithm));
  }

  [[nodiscard]] inline auto hash(HashAlgorithm algorithm, const void *data, std::size_t size)
      -> Result<std::vector<std::uint8_t>>
  {
    if (!detail::fits(size))
      return detail::too_large();
    return detail::make_hash([&](void *buffer, std::uint32_t room, auto *out_size, auto **error) {
      return ianet_hash(static_cast<IanetHashAlgorithm>(algorithm), data, detail::to_count(size), buffer, room,
                        out_size, error);
    });
  }

  [[nodiscard]] inline auto authenticate(HashAlgorithm algorithm, const std::vector<std::uint8_t> &key,
                                         const void *data, std::size_t size) -> Result<std::vector<std::uint8_t>>
  {
    if (!detail::fits(size) || !detail::fits(key.size()))
      return detail::too_large();
    return detail::make_hash([&](void *buffer, std::uint32_t room, auto *out_size, auto **error) {
      return ianet_authenticate(static_cast<IanetHashAlgorithm>(algorithm), key.data(), detail::to_count(key.size()),
                                data, detail::to_count(size), buffer, room, out_size, error);
    });
  }

  [[nodiscard]] inline auto derive_key(HashAlgorithm algorithm, const std::vector<std::uint8_t> &secret,
                                       const std::vector<std::uint8_t> &salt, const std::string &info,
                                       std::uint32_t size) -> Result<std::vector<std::uint8_t>>
  {
    if (!detail::fits(secret.size()) || !detail::fits(salt.size()))
      return detail::too_large();
    std::vector<std::uint8_t> out(std::size_t{size} + 1); // So that there is a pointer for 0 as well.
    const auto done = detail::check([&](auto **error) {
      return ianet_derive_key(static_cast<IanetHashAlgorithm>(algorithm), secret.data(),
                              detail::to_count(secret.size()), salt.data(), detail::to_count(salt.size()), info.c_str(),
                              out.data(), size, error);
    });
    if (done.is_err())
      return done.unwrap_err();
    out.resize(size);
    return out;
  }

  /** @brief A hash of data that comes in pieces. */
  class Hasher
  {
public:
    [[nodiscard]] static auto create(HashAlgorithm algorithm) -> Result<Hasher>
    {
      return detail::create<Hasher, IanetHasher>([&](auto **out, auto **error) {
        return ianet_hasher_create(static_cast<IanetHashAlgorithm>(algorithm), out, error);
      });
    }

    /** @brief Takes over a handle of the C API. */
    explicit Hasher(IanetHasher *handle) : m_handle(handle)
    {
    }

    auto update(const void *data, std::size_t size) -> void
    {
      const char *bytes = static_cast<const char *>(data);
      for (; !detail::fits(size); bytes += UINT32_MAX, size -= UINT32_MAX)
        ianet_hasher_update(m_handle.get(), bytes, UINT32_MAX);
      ianet_hasher_update(m_handle.get(), bytes, detail::to_count(size));
    }

    [[nodiscard]] auto get_hash() const -> Result<std::vector<std::uint8_t>>
    {
      return detail::make_hash([&](void *buffer, std::uint32_t room, auto *out_size, auto **error) {
        return ianet_hasher_get_hash(m_handle.get(), buffer, room, out_size, error);
      });
    }

private:
    detail::Handle<IanetHasher, ianet_hasher_destroy> m_handle;
  };

  enum class CipherAlgorithm : std::int32_t
  {
    Aes128Gcm = IANET_CIPHER_ALGORITHM_AES_128_GCM,
    Aes256Gcm = IANET_CIPHER_ALGORITHM_AES_256_GCM,
    ChaCha20Poly1305 = IANET_CIPHER_ALGORITHM_CHACHA20_POLY1305,
  };

  inline constexpr std::size_t NONCE_SIZE = IANET_NONCE_SIZE;
  inline constexpr std::size_t SEAL_OVERHEAD = IANET_SEAL_OVERHEAD;
  using Nonce = std::array<std::uint8_t, NONCE_SIZE>;

  /** @brief A key that encrypts, and notices every change (AEAD). Never use a nonce twice with the same key. */
  class CipherKey
  {
public:
    [[nodiscard]] static auto create(CipherAlgorithm algorithm, const std::vector<std::uint8_t> &key)
        -> Result<CipherKey>
    {
      if (!detail::fits(key.size()))
        return detail::too_large();
      return detail::create<CipherKey, IanetCipherKey>([&](auto **out, auto **error) {
        return ianet_cipher_key_create(static_cast<IanetCipherAlgorithm>(algorithm), key.data(),
                                       detail::to_count(key.size()), out, error);
      });
    }

    /** @brief Takes over a handle of the C API. */
    explicit CipherKey(IanetCipherKey *handle) : m_handle(handle)
    {
    }

    [[nodiscard]] auto seal(const Nonce &nonce, const std::vector<std::uint8_t> &plaintext,
                            const std::vector<std::uint8_t> &extra = {}) const -> Result<std::vector<std::uint8_t>>
    {
      if (!detail::fits(plaintext.size()) || !detail::fits(extra.size()))
        return detail::too_large();
      return detail::make_bytes([&](auto **out, auto **error) {
        return ianet_cipher_key_seal(m_handle.get(), nonce.data(), plaintext.data(), detail::to_count(plaintext.size()),
                                     extra.data(), detail::to_count(extra.size()), out, error);
      });
    }

    [[nodiscard]] auto open(const Nonce &nonce, const std::vector<std::uint8_t> &sealed,
                            const std::vector<std::uint8_t> &extra = {}) const -> Result<std::vector<std::uint8_t>>
    {
      if (!detail::fits(sealed.size()) || !detail::fits(extra.size()))
        return detail::too_large();
      return detail::make_bytes([&](auto **out, auto **error) {
        return ianet_cipher_key_open(m_handle.get(), nonce.data(), sealed.data(), detail::to_count(sealed.size()),
                                     extra.data(), detail::to_count(extra.size()), out, error);
      });
    }

private:
    detail::Handle<IanetCipherKey, ianet_cipher_key_destroy> m_handle;
  };

  enum class KeyKind : std::int32_t
  {
    Ed25519 = IANET_KEY_KIND_ED25519,
    EcdsaP256 = IANET_KEY_KIND_ECDSA_P256,
    Rsa = IANET_KEY_KIND_RSA,
  };

  /** @brief Checks signatures. */
  class PublicKey
  {
public:
    [[nodiscard]] static auto parse_pem(const std::string &text) -> Result<PublicKey>
    {
      return detail::create<PublicKey, IanetPublicKey>(
          [&](auto **out, auto **error) { return ianet_public_key_parse_pem(text.c_str(), out, error); });
    }

    [[nodiscard]] static auto parse_der(const std::vector<std::uint8_t> &bytes) -> Result<PublicKey>
    {
      if (!detail::fits(bytes.size()))
        return detail::too_large();
      return detail::create<PublicKey, IanetPublicKey>([&](auto **out, auto **error) {
        return ianet_public_key_parse_der(bytes.data(), detail::to_count(bytes.size()), out, error);
      });
    }

    [[nodiscard]] static auto parse_ed25519(const std::array<std::uint8_t, 32> &bytes) -> Result<PublicKey>
    {
      return detail::create<PublicKey, IanetPublicKey>([&](auto **out, auto **error) {
        return ianet_public_key_parse_ed25519(bytes.data(), detail::to_count(bytes.size()), out, error);
      });
    }

    /** @brief Takes over a handle of the C API. */
    explicit PublicKey(IanetPublicKey *handle) : m_handle(handle)
    {
    }

    [[nodiscard]] auto get_kind() const -> KeyKind
    {
      return static_cast<KeyKind>(ianet_public_key_get_kind(m_handle.get()));
    }

    [[nodiscard]] auto get_bits() const -> std::uint32_t
    {
      return ianet_public_key_get_bits(m_handle.get());
    }

    [[nodiscard]] auto to_pem() const -> Result<std::string>
    {
      return detail::make_text(
          [&](auto **out, auto **error) { return ianet_public_key_to_pem(m_handle.get(), out, error); });
    }

    [[nodiscard]] auto is_signed(const void *data, std::size_t size, const std::vector<std::uint8_t> &signature) const
        -> bool
    {
      return detail::fits(size) && detail::fits(signature.size()) &&
             ianet_public_key_is_signed(m_handle.get(), data, detail::to_count(size), signature.data(),
                                        detail::to_count(signature.size())) != 0;
    }

private:
    detail::Handle<IanetPublicKey, ianet_public_key_destroy> m_handle;
  };

  /** @brief Signs. */
  class PrivateKey
  {
public:
    [[nodiscard]] static auto create(KeyKind kind) -> Result<PrivateKey>
    {
      return detail::create<PrivateKey, IanetPrivateKey>([&](auto **out, auto **error) {
        return ianet_private_key_create(static_cast<IanetKeyKind>(kind), out, error);
      });
    }

    [[nodiscard]] static auto parse_pem(const std::string &text) -> Result<PrivateKey>
    {
      return detail::create<PrivateKey, IanetPrivateKey>(
          [&](auto **out, auto **error) { return ianet_private_key_parse_pem(text.c_str(), out, error); });
    }

    /** @brief Takes over a handle of the C API. */
    explicit PrivateKey(IanetPrivateKey *handle) : m_handle(handle)
    {
    }

    [[nodiscard]] auto get_kind() const -> KeyKind
    {
      return static_cast<KeyKind>(ianet_private_key_get_kind(m_handle.get()));
    }

    [[nodiscard]] auto get_public_key() const -> Result<PublicKey>
    {
      return detail::create<PublicKey, IanetPublicKey>(
          [&](auto **out, auto **error) { return ianet_private_key_get_public_key(m_handle.get(), out, error); });
    }

    [[nodiscard]] auto to_pem() const -> Result<std::string>
    {
      return detail::make_text(
          [&](auto **out, auto **error) { return ianet_private_key_to_pem(m_handle.get(), out, error); });
    }

    [[nodiscard]] auto sign(const void *data, std::size_t size) const -> Result<std::vector<std::uint8_t>>
    {
      if (!detail::fits(size))
        return detail::too_large();
      return detail::make_bytes([&](auto **out, auto **error) {
        return ianet_private_key_sign(m_handle.get(), data, detail::to_count(size), out, error);
      });
    }

private:
    detail::Handle<IanetPrivateKey, ianet_private_key_destroy> m_handle;
  };

  // -------------------------------------------------------------------------------------------------------------------
  // TLS without any socket

  enum class TlsVersion : std::int32_t
  {
    V12 = IANET_TLS_VERSION_1_2,
    V13 = IANET_TLS_VERSION_1_3,
  };

  struct TlsCertificate
  {
    std::string chain_pem;
    std::string key_pem;
  };

  struct TlsServerOptions
  {
    TlsCertificate certificate;
    TlsVersion oldest_version{TlsVersion::V12};
    std::vector<std::string> protocols;
    std::string client_roots_pem;
    std::vector<std::string> client_names;
    std::string groups; ///< Empty is the default of ianet.h.
  };

  struct TlsClientOptions
  {
    std::string roots_pem;
    TlsVersion oldest_version{TlsVersion::V12};
    std::vector<std::string> protocols;
    TlsCertificate certificate;
    bool allows_wildcards{true};
    bool checks_server{true}; ///< Without it, anybody in between can read and change everything.
    std::string groups;       ///< Empty is the default of ianet.h.
  };

  namespace detail
  {
    /** @brief The C struct, with the lists that it points to. */
    struct CTlsServerOptions
    {
      explicit CTlsServerOptions(const TlsServerOptions &in)
          : protocols(to_pointers(in.protocols)), client_names(to_pointers(in.client_names)),
            value(ianet_tls_server_options_init())
      {
        value.oldest_version = static_cast<IanetTlsVersion>(in.oldest_version);
        value.certificate_chain_pem = in.certificate.chain_pem.c_str();
        value.certificate_key_pem = in.certificate.key_pem.c_str();
        value.protocols = protocols.data();
        value.protocol_count = to_count(protocols.size());
        value.client_roots_pem = or_null(in.client_roots_pem);
        value.client_names = client_names.data();
        value.client_name_count = to_count(client_names.size());
        value.groups = or_null(in.groups);
      }

      CTlsServerOptions(const CTlsServerOptions &) = delete;
      auto operator=(const CTlsServerOptions &) -> CTlsServerOptions & = delete;

      std::vector<const char *> protocols;
      std::vector<const char *> client_names;
      IanetTlsServerOptions value;
    };

    struct CTlsClientOptions
    {
      explicit CTlsClientOptions(const TlsClientOptions &in)
          : protocols(to_pointers(in.protocols)), value(ianet_tls_client_options_init())
      {
        value.oldest_version = static_cast<IanetTlsVersion>(in.oldest_version);
        value.roots_pem = or_null(in.roots_pem);
        value.certificate_chain_pem = or_null(in.certificate.chain_pem);
        value.certificate_key_pem = or_null(in.certificate.key_pem);
        value.protocols = protocols.data();
        value.protocol_count = to_count(protocols.size());
        value.refuses_wildcards = !in.allows_wildcards;
        value.skips_server_check = !in.checks_server;
        value.groups = or_null(in.groups);
      }

      CTlsClientOptions(const CTlsClientOptions &) = delete;
      auto operator=(const CTlsClientOptions &) -> CTlsClientOptions & = delete;

      std::vector<const char *> protocols;
      IanetTlsClientOptions value;
    };
  } // namespace detail

  struct TlsInfo
  {
    TlsVersion version{TlsVersion::V13};
    std::string cipher;
    std::string group;
    std::string protocol;
    std::string server_name;
    std::string peer_name;
  };

  /** @brief One connection. For one thread at a time. */
  class TlsSession
  {
public:
    /** @brief Takes over a handle of the C API. */
    explicit TlsSession(IanetTlsSession *handle) : m_handle(handle)
    {
    }

    [[nodiscard]] auto feed(const void *data, std::size_t size) -> Result<void>
    {
      if (!detail::fits(size))
        return detail::too_large();
      return detail::check(
          [&](auto **error) { return ianet_tls_session_feed(m_handle.get(), data, detail::to_count(size), error); });
    }

    auto feed_end() -> void
    {
      ianet_tls_session_feed_end(m_handle.get());
    }

    [[nodiscard]] auto shake_hands() -> Result<bool>
    {
      auto is_ready = detail::make<std::int32_t>(
          [&](auto *out, auto **error) { return ianet_tls_session_shake_hands(m_handle.get(), out, error); });
      if (is_ready.is_err())
        return is_ready.unwrap_err();
      return std::move(is_ready).unwrap() != 0;
    }

    [[nodiscard]] auto is_ready() const -> bool
    {
      return ianet_tls_session_is_ready(m_handle.get()) != 0;
    }

    /** @brief Empty if it needs more bytes, and 0 at the end. */
    [[nodiscard]] auto read_into(void *buffer, std::size_t size) -> Result<std::optional<std::size_t>>
    {
      if (!detail::fits(size))
        return detail::too_large();
      std::int32_t has_come = 0;
      auto got = detail::make<std::uint32_t>([&](auto *out, auto **error) {
        return ianet_tls_session_read(m_handle.get(), buffer, detail::to_count(size), out, &has_come, error);
      });
      if (got.is_err())
        return got.unwrap_err();
      return has_come != 0 ? std::optional<std::size_t>(std::move(got).unwrap()) : std::nullopt;
    }

    [[nodiscard]] auto write(const void *data, std::size_t size) -> Result<void>
    {
      if (!detail::fits(size))
        return detail::too_large();
      return detail::check(
          [&](auto **error) { return ianet_tls_session_write(m_handle.get(), data, detail::to_count(size), error); });
    }

    auto finish() -> void
    {
      ianet_tls_session_finish(m_handle.get());
    }

    [[nodiscard]] auto get_output() const -> Bytes
    {
      const IanetBytes bytes = ianet_tls_session_get_output(m_handle.get());
      return Bytes{bytes.data, bytes.size};
    }

    auto drop_output(std::size_t size) -> void
    {
      ianet_tls_session_drop_output(m_handle.get(), detail::to_count(size));
    }

    [[nodiscard]] auto has_room() const -> bool
    {
      return ianet_tls_session_has_room(m_handle.get()) != 0;
    }

    [[nodiscard]] auto wants() const -> Wants
    {
      return detail::to_wants(ianet_tls_session_wants(m_handle.get()));
    }

    [[nodiscard]] auto get_info() const -> Result<TlsInfo>
    {
      auto made = detail::make<IanetTlsInfo *>(
          [&](auto **out, auto **error) { return ianet_tls_session_get_info(m_handle.get(), out, error); });
      if (made.is_err())
        return made.unwrap_err();
      const detail::Handle<IanetTlsInfo, ianet_tls_info_destroy> info(std::move(made).unwrap());
      TlsInfo out;
      out.version = static_cast<TlsVersion>(ianet_tls_info_get_version(info.get()));
      out.cipher = detail::to_string(ianet_tls_info_get_cipher(info.get()));
      out.group = detail::to_string(ianet_tls_info_get_group(info.get()));
      out.protocol = detail::to_string(ianet_tls_info_get_protocol(info.get()));
      out.server_name = detail::to_string(ianet_tls_info_get_server_name(info.get()));
      out.peer_name = detail::to_string(ianet_tls_info_get_peer_name(info.get()));
      return out;
    }

    [[nodiscard]] auto export_key(const std::string &label, std::uint32_t size) const
        -> Result<std::vector<std::uint8_t>>
    {
      std::vector<std::uint8_t> out(std::size_t{size} + 1); // So that there is a pointer for 0 as well.
      const auto done = detail::check([&](auto **error) {
        return ianet_tls_session_export_key(m_handle.get(), label.c_str(), out.data(), size, error);
      });
      if (done.is_err())
        return done.unwrap_err();
      out.resize(size);
      return out;
    }

    [[nodiscard]] auto update_keys() -> Result<void>
    {
      return detail::check([&](auto **error) { return ianet_tls_session_update_keys(m_handle.get(), error); });
    }

private:
    detail::Handle<IanetTlsSession, ianet_tls_session_destroy> m_handle;
  };

  /** @brief Certificate and settings of a server, for all its sessions. */
  class TlsServerContext
  {
public:
    [[nodiscard]] static auto create(const TlsServerOptions &options) -> Result<TlsServerContext>
    {
      const detail::CTlsServerOptions settings(options);
      return detail::create<TlsServerContext, IanetTlsServerContext>(
          [&](auto **out, auto **error) { return ianet_tls_server_context_create(&settings.value, out, error); });
    }

    /** @brief Takes over a handle of the C API. */
    explicit TlsServerContext(IanetTlsServerContext *handle) : m_handle(handle)
    {
    }

    [[nodiscard]] auto create_session() const -> Result<TlsSession>
    {
      return detail::create<TlsSession, IanetTlsSession>([&](auto **out, auto **error) {
        return ianet_tls_server_context_create_session(m_handle.get(), out, error);
      });
    }

private:
    detail::Handle<IanetTlsServerContext, ianet_tls_server_context_destroy> m_handle;
  };

  /** @brief Trusted roots and settings of a client, for all its sessions. */
  class TlsClientContext
  {
public:
    [[nodiscard]] static auto create(const TlsClientOptions &options = {}) -> Result<TlsClientContext>
    {
      const detail::CTlsClientOptions settings(options);
      return detail::create<TlsClientContext, IanetTlsClientContext>(
          [&](auto **out, auto **error) { return ianet_tls_client_context_create(&settings.value, out, error); });
    }

    /** @brief Takes over a handle of the C API. */
    explicit TlsClientContext(IanetTlsClientContext *handle) : m_handle(handle)
    {
    }

    [[nodiscard]] auto create_session(const std::string &server_name) const -> Result<TlsSession>
    {
      return detail::create<TlsSession, IanetTlsSession>([&](auto **out, auto **error) {
        return ianet_tls_client_context_create_session(m_handle.get(), server_name.c_str(), out, error);
      });
    }

private:
    detail::Handle<IanetTlsClientContext, ianet_tls_client_context_destroy> m_handle;
  };

  // -------------------------------------------------------------------------------------------------------------------
  // A web server and a web client

  struct WebRequest
  {
    HttpRequest head;
    std::vector<std::uint8_t> body;
    Endpoint sender;
    bool is_encrypted{false};
    std::string client_name;
  };

  struct WebResponse
  {
    HttpResponse head;
    std::vector<std::uint8_t> body;

    [[nodiscard]] static auto from_text(std::uint16_t status, std::string_view text) -> WebResponse
    {
      WebResponse out;
      out.head.status = status;
      out.head.headers.push_back(HttpHeader{"Content-Type", "text/plain; charset=utf-8"});
      out.body.assign(text.begin(), text.end());
      return out;
    }

    [[nodiscard]] auto to_text() const -> std::string
    {
      return std::string(body.begin(), body.end());
    }
  };

  /** @brief Answers requests. All threads of the server call the same one, several at once. It must not throw. */
  using WebHandler = std::function<WebResponse(WebRequest)>;

  /** @brief A number that is 0 is the default of ianet.h. */
  struct WebServerOptions
  {
    Endpoint at{IpAddress::loopback(AddressFamily::V4), 0};
    ListenOptions listen;
    std::optional<TlsServerOptions> tls;
    std::uint32_t threads{0};
    std::uint32_t max_connections{0};
    std::uint32_t request_timeout_ms{0};
    std::uint32_t idle_timeout_ms{0};
    HttpLimits limits;
  };

  /** @brief A web server on threads of its own. */
  class WebServer
  {
public:
    [[nodiscard]] static auto listen(const WebServerOptions &options, WebHandler handler) -> Result<WebServer>
    {
      const IanetEndpoint at = options.at.to_c();
      const IanetListenOptions listen_options = options.listen.to_c();
      const IanetHttpLimits limits = options.limits.to_c();
      std::optional<detail::CTlsServerOptions> tls;
      if (options.tls.has_value())
        tls.emplace(*options.tls);
      IanetWebServerOptions settings = ianet_web_server_options_init();
      settings.at = &at;
      settings.listen = &listen_options;
      settings.limits = &limits;
      settings.tls = tls.has_value() ? &tls->value : nullptr;
      settings.threads = options.threads;
      settings.max_connections = options.max_connections;
      settings.request_timeout_ms = options.request_timeout_ms;
      settings.idle_timeout_ms = options.idle_timeout_ms;
      auto kept = std::make_unique<WebHandler>(std::move(handler));
      auto made = detail::make<IanetWebServer *>(
          [&](auto **out, auto **error) { return ianet_web_server_listen(&settings, answer, kept.get(), out, error); });
      if (made.is_err())
        return made.unwrap_err();
      return WebServer(std::move(kept), std::move(made).unwrap());
    }

    WebServer(const WebServer &) = delete;
    auto operator=(const WebServer &) -> WebServer & = delete;
    WebServer(WebServer &&other) noexcept = default;

    auto operator=(WebServer &&other) noexcept -> WebServer &
    {
      // The other one ends this server, and with it the use of the handler.
      std::swap(m_handler, other.m_handler);
      std::swap(m_handle, other.m_handle);
      return *this;
    }

    ~WebServer() = default;

    [[nodiscard]] auto get_local_endpoint() const -> Endpoint
    {
      return Endpoint::from_c(ianet_web_server_get_local_endpoint(m_handle.get()));
    }

    auto stop(std::uint32_t timeout_ms) -> void
    {
      ianet_web_server_stop(m_handle.get(), timeout_ms);
    }

private:
    WebServer(std::unique_ptr<WebHandler> handler, IanetWebServer *handle)
        : m_handler(std::move(handler)), m_handle(handle)
    {
    }

    static auto answer(void *user_data, const IanetWebRequest *in, IanetWebResponse *out) noexcept -> void
    {
      WebRequest request;
      request.head = detail::to_request(ianet_web_request_get_head(in));
      request.body = detail::to_vector(ianet_web_request_get_body(in));
      request.sender = Endpoint::from_c(ianet_web_request_get_sender(in));
      request.is_encrypted = ianet_web_request_is_encrypted(in) != 0;
      request.client_name = detail::to_string(ianet_web_request_get_client_name(in));
      const WebResponse response = (*static_cast<const WebHandler *>(user_data))(std::move(request));
      const detail::CResponse head(response.head);
      if (detail::fits(response.body.size())) // Otherwise the client gets a 500.
        (void) ianet_web_response_set(out, &head.value, response.body.data(), detail::to_count(response.body.size()),
                                      nullptr);
    }

    std::unique_ptr<WebHandler> m_handler; // The server uses it, so it has to end after it.
    detail::Handle<IanetWebServer, ianet_web_server_destroy> m_handle;
  };

  /** @brief A number that is 0 is the default of ianet.h. */
  struct WebClientOptions
  {
    TlsClientOptions tls;
    std::uint32_t connect_timeout_ms{0};
    std::uint32_t timeout_ms{0};
    HttpLimits limits;
  };

  /** @brief Asks web servers. Several threads can use one. */
  class WebClient
  {
public:
    [[nodiscard]] static auto create(const WebClientOptions &options = {}) -> Result<WebClient>
    {
      const detail::CTlsClientOptions tls(options.tls);
      const IanetHttpLimits limits = options.limits.to_c();
      IanetWebClientOptions settings = ianet_web_client_options_init();
      settings.tls = &tls.value;
      settings.limits = &limits;
      settings.connect_timeout_ms = options.connect_timeout_ms;
      settings.timeout_ms = options.timeout_ms;
      return detail::create<WebClient, IanetWebClient>(
          [&](auto **out, auto **error) { return ianet_web_client_create(&settings, out, error); });
    }

    /** @brief Takes over a handle of the C API. */
    explicit WebClient(IanetWebClient *handle) : m_handle(handle)
    {
    }

    [[nodiscard]] auto get(const std::string &url) const -> Result<WebResponse>
    {
      return collect(
          [&](auto **out, auto **error) { return ianet_web_client_get(m_handle.get(), url.c_str(), out, error); });
    }

    [[nodiscard]] auto post(const std::string &url, const std::string &content_type, const void *body,
                            std::size_t size) const -> Result<WebResponse>
    {
      if (!detail::fits(size))
        return detail::too_large();
      return collect([&](auto **out, auto **error) {
        return ianet_web_client_post(m_handle.get(), url.c_str(), content_type.c_str(), body, detail::to_count(size),
                                     out, error);
      });
    }

    [[nodiscard]] auto send(const std::string &method, const std::string &url,
                            const std::vector<HttpHeader> &headers = {}, const void *body = nullptr,
                            std::size_t size = 0) const -> Result<WebResponse>
    {
      if (!detail::fits(size))
        return detail::too_large();
      const std::vector<IanetHttpHeader> list = detail::to_c(headers);
      return collect([&](auto **out, auto **error) {
        return ianet_web_client_send(m_handle.get(), method.c_str(), url.c_str(), list.data(),
                                     detail::to_count(list.size()), body, detail::to_count(size), out, error);
      });
    }

private:
    template<typename Call> static auto collect(Call call) -> Result<WebResponse>
    {
      auto made = detail::make<IanetWebResponse *>(call);
      if (made.is_err())
        return made.unwrap_err();
      const detail::Handle<IanetWebResponse, ianet_web_response_destroy> response(std::move(made).unwrap());
      WebResponse out;
      out.head = detail::to_response(ianet_web_response_get_head(response.get()));
      out.body = detail::to_vector(ianet_web_response_get_body(response.get()));
      return out;
    }

    detail::Handle<IanetWebClient, ianet_web_client_destroy> m_handle;
  };
} // namespace ianet

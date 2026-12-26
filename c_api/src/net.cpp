// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

// Addresses, TCP, UDP and the poller.

#include "common.hpp"

AU_PROFILE(trusted, "the border to C, see common.hpp");

using namespace ianet::c_api;

struct IanetEndpointList
{
  au::Vec<ianet::Endpoint> endpoints;
};

struct IanetListener
{
  ianet::Listener value;
};

struct IanetUdpSocket
{
  ianet::UdpSocket value;
};

struct IanetPoller
{
  ianet::Poller value;
};

struct IanetWaker
{
  ianet::Waker value;
};

namespace ianet::c_api
{
  auto to_cpp(const IanetIpAddress &address) -> Result<IpAddress>
  {
    if (address.family != IANET_ADDRESS_FAMILY_V4 && address.family != IANET_ADDRESS_FAMILY_V6)
      return fail(Status::InvalidArgument, "there is no address family {}", address.family);
    IpAddress out;
    out.family = address.family == IANET_ADDRESS_FAMILY_V6 ? AddressFamily::V6 : AddressFamily::V4;
    std::memcpy(out.bytes.data(), address.bytes, sizeof(address.bytes));
    out.scope_id = address.scope_id;
    return out;
  }

  auto to_c(const IpAddress &address) -> IanetIpAddress
  {
    IanetIpAddress out{};
    out.family = address.family == AddressFamily::V6 ? IANET_ADDRESS_FAMILY_V6 : IANET_ADDRESS_FAMILY_V4;
    std::memcpy(out.bytes, address.bytes.data(), sizeof(out.bytes));
    out.scope_id = address.scope_id;
    return out;
  }

  auto to_cpp(const IanetEndpoint &endpoint) -> Result<Endpoint>
  {
    return Endpoint{AU_TRY(to_cpp(endpoint.address)), endpoint.port};
  }

  auto to_c(const Endpoint &endpoint) -> IanetEndpoint
  {
    return IanetEndpoint{to_c(endpoint.address), endpoint.port};
  }

  auto to_cpp(const IanetListenOptions *options) -> Result<ListenOptions>
  {
    const IanetListenOptions in = AU_TRY(read_options(options));
    return ListenOptions{.backlog = in.backlog, .with_ipv4 = in.with_ipv4 != 0};
  }
} // namespace ianet::c_api

namespace
{
  using namespace au;

  auto to_cpp_options(const IanetConnectOptions *options) -> Result<ianet::ConnectOptions>
  {
    const IanetConnectOptions in = AU_TRY(read_options(options));
    return ianet::ConnectOptions{.timeout_ms = in.timeout_ms, .send_at_once = in.collects_writes == 0};
  }

  auto put_text(const String &text, char *buffer, u32 size, IanetError **out_error) -> IanetStatus
  {
    if (text.size() >= size)
      return report(Error::with_status(Status::LimitExceeded, String("the buffer is too small for the text")),
                    out_error);
    std::memcpy(buffer, text.c_str(), text.size() + 1);
    return IANET_STATUS_OK;
  }

  template<typename C, typename Cpp> auto put(const Result<Cpp> &result, C *out, IanetError **out_error) -> IanetStatus
  {
    if (result.is_err())
      return report(result.unwrap_err(), out_error);
    *out = to_c(result.unwrap());
    return IANET_STATUS_OK;
  }

  auto put_size(const Result<usize> &result, uint32_t *out_size, IanetError **out_error) -> IanetStatus
  {
    if (result.is_err())
      return report(result.unwrap_err(), out_error);
    *out_size = capi::to_count(result.unwrap());
    return IANET_STATUS_OK;
  }

  template<typename Socket>
  auto watch(IanetPoller *poller, const Socket *socket, uint64_t key, IanetInterest interest, IanetError **out_error)
      -> IanetStatus
  {
    clear(out_error);
    if (poller == nullptr)
      return null_argument("poller", out_error);
    if (socket == nullptr)
      return null_argument("the socket", out_error);
    if (interest < IANET_INTEREST_READ || interest > IANET_INTEREST_READ_AND_WRITE)
      return refuse("there is no such interest", out_error);
    static_assert(static_cast<i32>(ianet::Interest::Read) == IANET_INTEREST_READ);
    static_assert(static_cast<i32>(ianet::Interest::Write) == IANET_INTEREST_WRITE);
    static_assert(static_cast<i32>(ianet::Interest::ReadAndWrite) == IANET_INTEREST_READ_AND_WRITE);
    return finish(poller->value.watch(socket->value, key, static_cast<ianet::Interest>(interest)), out_error);
  }

  template<typename Socket>
  auto unwatch(IanetPoller *poller, const Socket *socket, IanetError **out_error) -> IanetStatus
  {
    clear(out_error);
    if (poller == nullptr)
      return null_argument("poller", out_error);
    if (socket == nullptr)
      return null_argument("the socket", out_error);
    return finish(poller->value.unwatch(socket->value), out_error);
  }

  auto wait(IanetPoller *poller, IanetEvent *events, u32 capacity, Option<u32> timeout_ms, uint32_t *out_count,
            IanetError **out_error) -> IanetStatus
  {
    clear(out_count);
    clear(out_error);
    if (poller == nullptr)
      return null_argument("poller", out_error);
    if (events == nullptr)
      return null_argument("events", out_error);
    if (out_count == nullptr)
      return null_argument("out_count", out_error);
    Vec<ianet::Event> found;
    found.resize(capacity);
    const auto count =
        timeout_ms.has_value() ? poller->value.wait_into(found, *timeout_ms) : poller->value.try_wait_into(found);
    if (count.is_err())
      return report(count.unwrap_err(), out_error);
    for (usize i = 0; i < count.unwrap(); ++i)
      events[i] = IanetEvent{found[i].key, found[i].can_read, found[i].can_write};
    *out_count = capi::to_count(count.unwrap());
    return IANET_STATUS_OK;
  }

  template<typename Socket> auto native_of(const Socket *socket) -> uint64_t
  {
    return socket == nullptr ? UINT64_MAX : static_cast<uint64_t>(socket->value.native());
  }

  template<typename Socket>
  auto get_local_endpoint(const Socket *socket, IanetEndpoint *out_endpoint, IanetError **out_error) -> IanetStatus
  {
    clear(out_endpoint);
    clear(out_error);
    if (socket == nullptr)
      return null_argument("the socket", out_error);
    if (out_endpoint == nullptr)
      return null_argument("out_endpoint", out_error);
    return put(socket->value.get_local_endpoint(), out_endpoint, out_error);
  }
} // namespace

// ---------------------------------------------------------------------------------------------------------------------
// Addresses

IanetIpAddress ianet_ip_address_any(IanetAddressFamily family)
{
  return to_c(
      ianet::IpAddress::any(family == IANET_ADDRESS_FAMILY_V6 ? ianet::AddressFamily::V6 : ianet::AddressFamily::V4));
}

IanetIpAddress ianet_ip_address_loopback(IanetAddressFamily family)
{
  return to_c(ianet::IpAddress::loopback(family == IANET_ADDRESS_FAMILY_V6 ? ianet::AddressFamily::V6
                                                                           : ianet::AddressFamily::V4));
}

IanetStatus ianet_ip_address_parse(const char *text, IanetIpAddress *out_address, IanetError **out_error)
{
  clear(out_address);
  clear(out_error);
  if (text == nullptr)
    return null_argument("text", out_error);
  if (out_address == nullptr)
    return null_argument("out_address", out_error);
  return put(ianet::IpAddress::parse(text), out_address, out_error);
}

AU_NEEDS_TRUSTED("the buffer is as large as its size says")

IanetStatus ianet_ip_address_to_text(const IanetIpAddress *address, char *buffer, uint32_t size, IanetError **out_error)
{
  clear(out_error);
  if (buffer == nullptr)
    return null_argument("buffer", out_error);
  if (size > 0)
    buffer[0] = 0;
  if (address == nullptr)
    return null_argument("address", out_error);
  const auto value = to_cpp(*address);
  return value.is_err() ? report(value.unwrap_err(), out_error)
                        : put_text(value.unwrap().to_string(), buffer, size, out_error);
}

int32_t ianet_ip_address_is_loopback(const IanetIpAddress *address)
{
  if (address == nullptr)
    return 0;
  const auto value = to_cpp(*address);
  return value.is_ok() && value.unwrap().is_loopback();
}

IanetStatus ianet_endpoint_parse(const char *text, IanetEndpoint *out_endpoint, IanetError **out_error)
{
  clear(out_endpoint);
  clear(out_error);
  if (text == nullptr)
    return null_argument("text", out_error);
  if (out_endpoint == nullptr)
    return null_argument("out_endpoint", out_error);
  return put(ianet::Endpoint::parse(text), out_endpoint, out_error);
}

AU_NEEDS_TRUSTED("the buffer is as large as its size says")

IanetStatus ianet_endpoint_to_text(const IanetEndpoint *endpoint, char *buffer, uint32_t size, IanetError **out_error)
{
  clear(out_error);
  if (buffer == nullptr)
    return null_argument("buffer", out_error);
  if (size > 0)
    buffer[0] = 0;
  if (endpoint == nullptr)
    return null_argument("endpoint", out_error);
  const auto value = to_cpp(*endpoint);
  return value.is_err() ? report(value.unwrap_err(), out_error)
                        : put_text(value.unwrap().to_string(), buffer, size, out_error);
}

IanetStatus ianet_resolve(const char *host, uint16_t port, IanetEndpointList **out_list, IanetError **out_error)
{
  clear(out_list);
  clear(out_error);
  if (host == nullptr)
    return null_argument("host", out_error);
  if (out_list == nullptr)
    return null_argument("out_list", out_error);
  return hand_over(ianet::resolve(host, port), out_list, out_error);
}

uint32_t ianet_endpoint_list_get_count(const IanetEndpointList *list)
{
  return list == nullptr ? 0 : capi::to_count(list->endpoints.size());
}

IanetEndpoint ianet_endpoint_list_get_endpoint(const IanetEndpointList *list, uint32_t index)
{
  return list == nullptr || index >= list->endpoints.size() ? IanetEndpoint{} : to_c(list->endpoints[index]);
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_endpoint_list_destroy(IanetEndpointList *list)
{
  capi::destroy_handle(list);
}

// ---------------------------------------------------------------------------------------------------------------------
// TCP

IanetStatus ianet_connection_connect(const IanetEndpoint *to, const IanetConnectOptions *options,
                                     IanetConnection **out_connection, IanetError **out_error)
{
  clear(out_connection);
  clear(out_error);
  if (to == nullptr)
    return null_argument("to", out_error);
  if (out_connection == nullptr)
    return null_argument("out_connection", out_error);
  const auto made = [&]() -> Result<ianet::Connection> {
    const ianet::Endpoint endpoint = AU_TRY(to_cpp(*to));
    const ianet::ConnectOptions settings = AU_TRY(to_cpp_options(options));
    return ianet::Connection::connect(endpoint, settings);
  };
  return hand_over(made(), out_connection, out_error);
}

IanetStatus ianet_connection_connect_to_host(const char *host, uint16_t port, const IanetConnectOptions *options,
                                             IanetConnection **out_connection, IanetError **out_error)
{
  clear(out_connection);
  clear(out_error);
  if (host == nullptr)
    return null_argument("host", out_error);
  if (out_connection == nullptr)
    return null_argument("out_connection", out_error);
  const auto settings = to_cpp_options(options);
  if (settings.is_err())
    return report(settings.unwrap_err(), out_error);
  return hand_over(ianet::Connection::connect(host, port, settings.unwrap()), out_connection, out_error);
}

IanetStatus ianet_connection_adopt_native(uint64_t native, IanetConnection **out_connection, IanetError **out_error)
{
  clear(out_connection);
  clear(out_error);
  if (out_connection == nullptr)
    return null_argument("out_connection", out_error);
  const auto socket = static_cast<ianet::NativeSocket>(native);
  if (native == UINT64_MAX || static_cast<uint64_t>(socket) != native)
    return refuse("this is no socket", out_error);
  return hand_over(ianet::Connection::adopt_native(socket), out_connection, out_error);
}

IanetStatus ianet_connection_write(const IanetConnection *connection, const void *data, uint32_t size,
                                   uint32_t timeout_ms, IanetError **out_error)
{
  clear(out_error);
  if (connection == nullptr)
    return null_argument("connection", out_error);
  if (data == nullptr && size != 0)
    return null_argument("data", out_error);
  return finish(connection->value.write(bytes_of(data, size), timeout_ms), out_error);
}

IanetStatus ianet_connection_try_write(const IanetConnection *connection, const void *data, uint32_t size,
                                       uint32_t *out_size, IanetError **out_error)
{
  clear(out_size);
  clear(out_error);
  if (connection == nullptr)
    return null_argument("connection", out_error);
  if (data == nullptr && size != 0)
    return null_argument("data", out_error);
  if (out_size == nullptr)
    return null_argument("out_size", out_error);
  const auto sent = connection->value.try_write(bytes_of(data, size));
  if (sent.is_err())
    return report(sent.unwrap_err(), out_error);
  *out_size = capi::to_count(sent.unwrap().value_or(0));
  return IANET_STATUS_OK;
}

IanetStatus ianet_connection_read(const IanetConnection *connection, void *buffer, uint32_t size, uint32_t timeout_ms,
                                  uint32_t *out_size, IanetError **out_error)
{
  clear(out_size);
  clear(out_error);
  if (connection == nullptr)
    return null_argument("connection", out_error);
  if (buffer == nullptr && size != 0)
    return null_argument("buffer", out_error);
  if (out_size == nullptr)
    return null_argument("out_size", out_error);
  return put_size(connection->value.read_into(room_of(buffer, size), timeout_ms), out_size, out_error);
}

IanetStatus ianet_connection_try_read(const IanetConnection *connection, void *buffer, uint32_t size,
                                      uint32_t *out_size, int32_t *out_has_come, IanetError **out_error)
{
  clear(out_size, out_has_come);
  clear(out_error);
  if (connection == nullptr)
    return null_argument("connection", out_error);
  if (buffer == nullptr && size != 0)
    return null_argument("buffer", out_error);
  if (out_size == nullptr)
    return null_argument("out_size", out_error);
  if (out_has_come == nullptr)
    return null_argument("out_has_come", out_error);
  const auto got = connection->value.try_read_into(room_of(buffer, size));
  if (got.is_err())
    return report(got.unwrap_err(), out_error);
  *out_has_come = got.unwrap().has_value();
  *out_size = capi::to_count(got.unwrap().value_or(0));
  return IANET_STATUS_OK;
}

IanetStatus ianet_connection_finish_writing(const IanetConnection *connection, IanetError **out_error)
{
  clear(out_error);
  if (connection == nullptr)
    return null_argument("connection", out_error);
  return finish(connection->value.finish_writing(), out_error);
}

void ianet_connection_shutdown(const IanetConnection *connection)
{
  if (connection != nullptr)
    connection->value.shutdown();
}

IanetStatus ianet_connection_get_local_endpoint(const IanetConnection *connection, IanetEndpoint *out_endpoint,
                                                IanetError **out_error)
{
  return get_local_endpoint(connection, out_endpoint, out_error);
}

IanetStatus ianet_connection_get_remote_endpoint(const IanetConnection *connection, IanetEndpoint *out_endpoint,
                                                 IanetError **out_error)
{
  clear(out_endpoint);
  clear(out_error);
  if (connection == nullptr)
    return null_argument("connection", out_error);
  if (out_endpoint == nullptr)
    return null_argument("out_endpoint", out_error);
  return put(connection->value.get_remote_endpoint(), out_endpoint, out_error);
}

uint64_t ianet_connection_get_native(const IanetConnection *connection)
{
  return native_of(connection);
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_connection_destroy(IanetConnection *connection)
{
  capi::destroy_handle(connection);
}

IanetStatus ianet_listener_listen(const IanetEndpoint *at, const IanetListenOptions *options,
                                  IanetListener **out_listener, IanetError **out_error)
{
  clear(out_listener);
  clear(out_error);
  if (at == nullptr)
    return null_argument("at", out_error);
  if (out_listener == nullptr)
    return null_argument("out_listener", out_error);
  const auto made = [&]() -> Result<ianet::Listener> {
    const ianet::Endpoint endpoint = AU_TRY(to_cpp(*at));
    const ianet::ListenOptions settings = AU_TRY(to_cpp(options));
    return ianet::Listener::listen(endpoint, settings);
  };
  return hand_over(made(), out_listener, out_error);
}

IanetStatus ianet_listener_accept(const IanetListener *listener, uint32_t timeout_ms, IanetConnection **out_connection,
                                  IanetError **out_error)
{
  clear(out_connection);
  clear(out_error);
  if (listener == nullptr)
    return null_argument("listener", out_error);
  if (out_connection == nullptr)
    return null_argument("out_connection", out_error);
  return hand_over(listener->value.accept(timeout_ms), out_connection, out_error);
}

IanetStatus ianet_listener_try_accept(const IanetListener *listener, IanetConnection **out_connection,
                                      IanetError **out_error)
{
  clear(out_connection);
  clear(out_error);
  if (listener == nullptr)
    return null_argument("listener", out_error);
  if (out_connection == nullptr)
    return null_argument("out_connection", out_error);
  auto next = listener->value.try_accept();
  if (next.is_err())
    return report(next.unwrap_err(), out_error);
  if (next.unwrap().has_value())
    *out_connection = capi::make_handle<IanetConnection>(std::move(*next.unwrap()));
  return IANET_STATUS_OK;
}

IanetStatus ianet_listener_get_local_endpoint(const IanetListener *listener, IanetEndpoint *out_endpoint,
                                              IanetError **out_error)
{
  return get_local_endpoint(listener, out_endpoint, out_error);
}

uint64_t ianet_listener_get_native(const IanetListener *listener)
{
  return native_of(listener);
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_listener_destroy(IanetListener *listener)
{
  capi::destroy_handle(listener);
}

// ---------------------------------------------------------------------------------------------------------------------
// UDP

IanetStatus ianet_udp_socket_open(const IanetEndpoint *at, IanetUdpSocket **out_socket, IanetError **out_error)
{
  clear(out_socket);
  clear(out_error);
  if (at == nullptr)
    return null_argument("at", out_error);
  if (out_socket == nullptr)
    return null_argument("out_socket", out_error);
  const auto endpoint = to_cpp(*at);
  if (endpoint.is_err())
    return report(endpoint.unwrap_err(), out_error);
  return hand_over(ianet::UdpSocket::open(endpoint.unwrap()), out_socket, out_error);
}

IanetStatus ianet_udp_socket_send_to(const IanetUdpSocket *socket, const void *message, uint32_t size,
                                     const IanetEndpoint *to, uint32_t timeout_ms, IanetError **out_error)
{
  clear(out_error);
  if (socket == nullptr)
    return null_argument("socket", out_error);
  if (message == nullptr && size != 0)
    return null_argument("message", out_error);
  if (to == nullptr)
    return null_argument("to", out_error);
  const auto endpoint = to_cpp(*to);
  if (endpoint.is_err())
    return report(endpoint.unwrap_err(), out_error);
  return finish(socket->value.send_to(bytes_of(message, size), endpoint.unwrap(), timeout_ms), out_error);
}

IanetStatus ianet_udp_socket_receive(const IanetUdpSocket *socket, void *buffer, uint32_t size, uint32_t timeout_ms,
                                     IanetDatagram *out_datagram, IanetError **out_error)
{
  clear(out_datagram);
  clear(out_error);
  if (socket == nullptr)
    return null_argument("socket", out_error);
  if (buffer == nullptr && size != 0)
    return null_argument("buffer", out_error);
  if (out_datagram == nullptr)
    return null_argument("out_datagram", out_error);
  const auto got = socket->value.receive_into(room_of(buffer, size), timeout_ms);
  if (got.is_err())
    return report(got.unwrap_err(), out_error);
  *out_datagram = IanetDatagram{to_c(got->sender), capi::to_count(got->size), got->is_cut};
  return IANET_STATUS_OK;
}

IanetStatus ianet_udp_socket_try_receive(const IanetUdpSocket *socket, void *buffer, uint32_t size,
                                         IanetDatagram *out_datagram, int32_t *out_has_come, IanetError **out_error)
{
  clear(out_datagram);
  clear(out_has_come);
  clear(out_error);
  if (socket == nullptr)
    return null_argument("socket", out_error);
  if (buffer == nullptr && size != 0)
    return null_argument("buffer", out_error);
  if (out_datagram == nullptr)
    return null_argument("out_datagram", out_error);
  if (out_has_come == nullptr)
    return null_argument("out_has_come", out_error);
  const auto got = socket->value.try_receive_into(room_of(buffer, size));
  if (got.is_err())
    return report(got.unwrap_err(), out_error);
  if (const auto &message = got.unwrap(); message.has_value())
  {
    *out_datagram = IanetDatagram{to_c(message->sender), capi::to_count(message->size), message->is_cut};
    *out_has_come = 1;
  }
  return IANET_STATUS_OK;
}

IanetStatus ianet_udp_socket_get_local_endpoint(const IanetUdpSocket *socket, IanetEndpoint *out_endpoint,
                                                IanetError **out_error)
{
  return get_local_endpoint(socket, out_endpoint, out_error);
}

uint64_t ianet_udp_socket_get_native(const IanetUdpSocket *socket)
{
  return native_of(socket);
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_udp_socket_destroy(IanetUdpSocket *socket)
{
  capi::destroy_handle(socket);
}

// ---------------------------------------------------------------------------------------------------------------------
// Many sockets at once

IanetStatus ianet_poller_create(IanetPoller **out_poller, IanetError **out_error)
{
  clear(out_poller);
  clear(out_error);
  if (out_poller == nullptr)
    return null_argument("out_poller", out_error);
  return hand_over(ianet::Poller::create(), out_poller, out_error);
}

IanetStatus ianet_poller_watch_connection(IanetPoller *poller, const IanetConnection *connection, uint64_t key,
                                          IanetInterest interest, IanetError **out_error)
{
  return watch(poller, connection, key, interest, out_error);
}

IanetStatus ianet_poller_watch_listener(IanetPoller *poller, const IanetListener *listener, uint64_t key,
                                        IanetInterest interest, IanetError **out_error)
{
  return watch(poller, listener, key, interest, out_error);
}

IanetStatus ianet_poller_watch_udp_socket(IanetPoller *poller, const IanetUdpSocket *socket, uint64_t key,
                                          IanetInterest interest, IanetError **out_error)
{
  return watch(poller, socket, key, interest, out_error);
}

IanetStatus ianet_poller_unwatch_connection(IanetPoller *poller, const IanetConnection *connection,
                                            IanetError **out_error)
{
  return unwatch(poller, connection, out_error);
}

IanetStatus ianet_poller_unwatch_listener(IanetPoller *poller, const IanetListener *listener, IanetError **out_error)
{
  return unwatch(poller, listener, out_error);
}

IanetStatus ianet_poller_unwatch_udp_socket(IanetPoller *poller, const IanetUdpSocket *socket, IanetError **out_error)
{
  return unwatch(poller, socket, out_error);
}

IanetStatus ianet_poller_wait(IanetPoller *poller, IanetEvent *events, uint32_t capacity, uint32_t timeout_ms,
                              uint32_t *out_count, IanetError **out_error)
{
  return wait(poller, events, capacity, Option<u32>(timeout_ms), out_count, out_error);
}

IanetStatus ianet_poller_try_wait(IanetPoller *poller, IanetEvent *events, uint32_t capacity, uint32_t *out_count,
                                  IanetError **out_error)
{
  return wait(poller, events, capacity, {}, out_count, out_error);
}

IanetStatus ianet_poller_create_waker(const IanetPoller *poller, IanetWaker **out_waker, IanetError **out_error)
{
  clear(out_waker);
  clear(out_error);
  if (poller == nullptr)
    return null_argument("poller", out_error);
  if (out_waker == nullptr)
    return null_argument("out_waker", out_error);
  *out_waker = capi::make_handle<IanetWaker>(poller->value.create_waker());
  return IANET_STATUS_OK;
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_poller_destroy(IanetPoller *poller)
{
  capi::destroy_handle(poller);
}

void ianet_waker_wake(const IanetWaker *waker)
{
  if (waker != nullptr)
    waker->value.wake();
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_waker_destroy(IanetWaker *waker)
{
  capi::destroy_handle(waker);
}

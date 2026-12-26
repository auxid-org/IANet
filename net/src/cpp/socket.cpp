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
#include <chrono>
#include <climits>
#include <utility>

#include <auxid/macros.hpp>

module ianet.net;

import :system;

namespace ianet
{
  using internal::Handle;
  using system::Answer;

  namespace
  {
    /** @brief When the time of an operation is over. */
    class Deadline
    {
  public:
      explicit Deadline(u32 timeout_ms) : m_is_set(timeout_ms != 0), m_timeout_ms(timeout_ms)
      {
        if (m_is_set)
          m_end = Clock::now() + std::chrono::milliseconds(timeout_ms);
      }

      /** @brief The rest in the form of poll(): negative is for ever, and 0 is over. */
      [[nodiscard]] auto get_rest_ms() const -> int
      {
        if (!m_is_set)
          return -1;
        const i64 rest = std::chrono::ceil<std::chrono::milliseconds>(m_end - Clock::now()).count();
        return static_cast<int>(std::clamp<i64>(rest, 0, INT_MAX));
      }

      [[nodiscard]] auto to_error(StringView what) const -> Error
      {
        return Error::with_status(Status::Timeout, String::format("{}: not done after {} ms", what, m_timeout_ms));
      }

  private:
      using Clock = std::chrono::steady_clock;
      bool m_is_set;
      u32 m_timeout_ms;
      Clock::time_point m_end{};
    };

    // Windows does not wake up who waits for a connection that another thread shuts down. So look again now and then.
    constexpr int LONGEST_WAIT_MS = AU_PLATFORM_WINDOWS ? 100 : INT_MAX;

    /**
     * @brief Waits until the next try makes sense. An error or the end counts too, because the next call says it.
     * @return Whether the socket is ready. False only means that it is time to look again.
     */
    auto wait_for(NativeSocket socket, bool for_writing, const Deadline &deadline, StringView what) -> Result<bool>
    {
      while (true)
      {
        const int rest = deadline.get_rest_ms();
        const bool is_cut = rest < 0 ? AU_PLATFORM_WINDOWS != 0 : rest > LONGEST_WAIT_MS;
        const Answer ready = system::poll(socket, for_writing, is_cut ? LONGEST_WAIT_MS : rest);
        if (ready.error != 0 && !system::is_interrupted(ready.error))
          return fail(system::to_error(ready.error, what));
        if (ready.error == 0 && (ready.value > 0 || is_cut))
          return ready.value > 0;
        if (rest == 0 || (ready.error == 0 && deadline.get_rest_ms() == 0))
          return fail(deadline.to_error(what));
      }
    }

    auto check(const Answer &answer, StringView what) -> Result<void>
    {
      if (answer.error != 0)
        return fail(system::to_error(answer.error, what));
      return {};
    }

    /** @brief The value of a call, or an empty Option if it would have to wait. */
    template<typename Call> auto try_call(Call call, StringView what) -> Result<Option<usize>>
    {
      Answer answer = call();
      while (system::is_interrupted(answer.error))
        answer = call();
      if (system::would_block(answer.error))
        return Option<usize>();
      if (answer.error != 0)
        return fail(system::to_error(answer.error, what));
      return Option<usize>(static_cast<usize>(answer.value));
    }

    auto endpoint_of(NativeSocket socket, bool remote) -> Result<Endpoint>
    {
      Endpoint out;
      AU_TRY(check(system::get_endpoint(socket, remote, out), "cannot get the address of a socket"));
      return out;
    }

    auto connect_until(const Endpoint &to, const Deadline &deadline, bool send_at_once) -> Result<Handle>
    {
      const String what = String::format("cannot connect to {}", to.to_string());
      Handle handle = AU_TRY(system::open(to.address.family, system::Kind::Tcp));
      const Answer started = system::connect(handle.native(), to);
      if (started.error != 0)
      {
        if (!system::is_in_progress(started.error))
          return fail(system::to_error(started.error, what));
        bool is_ready = false;
        while (!is_ready)
        {
          is_ready = AU_TRY(wait_for(handle.native(), true, deadline, what));
          AU_TRY(check(system::take_pending_error(handle.native()), what));
        }
      }
      if (send_at_once)
        AU_TRY(check(system::set_no_delay(handle.native()), what));
      return handle;
    }
  } // namespace

  // -------------------------------------------------------------------------------------------------------------------
  // Handle

  Handle::Handle(NativeSocket native) : m_native(native)
  {
  }

  Handle::Handle(Handle &&other) noexcept : m_native(std::exchange(other.m_native, NONE))
  {
  }

  auto Handle::operator=(Handle &&other) noexcept -> Handle &
  {
    std::swap(m_native, other.m_native);
    return *this;
  }

  Handle::~Handle()
  {
    if (m_native != NONE)
    {
      // SAFETY: this object owns the socket, and it ends here.
      AU_UNSAFE system::close(m_native);
    }
  }

  auto Handle::native() const -> NativeSocket
  {
    return m_native;
  }

  // -------------------------------------------------------------------------------------------------------------------
  // Connection

  Connection::Connection(Handle handle) : m_handle(std::move(handle))
  {
  }

  auto Connection::connect(const Endpoint &to, const ConnectOptions &options) -> Result<Connection>
  {
    return Connection(AU_TRY(connect_until(to, Deadline(options.timeout_ms), options.send_at_once)));
  }

  auto Connection::connect(StringView host, u16 port, const ConnectOptions &options) -> Result<Connection>
  {
    const Vec<Endpoint> found = AU_TRY(resolve(host, port));
    const Deadline deadline(options.timeout_ms);
    Option<Error> first;
    for (const Endpoint &to : found)
    {
      auto connected = connect_until(to, deadline, options.send_at_once);
      if (connected.is_ok())
        return Connection(std::move(connected.unwrap()));
      if (!first.has_value())
        first = std::move(connected.unwrap_err());
      if (deadline.get_rest_ms() == 0)
        break;
    }
    if (!first.has_value())
      return fail(Status::NotFound, "'{}' has no address", host);
    return fail(std::move(*first));
  }

  auto Connection::adopt_native(NativeSocket native) -> Result<Connection>
  {
    // SAFETY: the caller promises that nothing else owns it.
    AU_UNSAFE Handle handle(native);
    AU_TRY(check(system::set_non_blocking(handle.native()), "cannot take over a socket"));
    return Connection(std::move(handle));
  }

  auto Connection::try_write(Span<const u8> data) const -> Result<Option<usize>>
  {
    if (data.empty())
      return Option<usize>(usize{0});
    return try_call([&] { return system::send(m_handle.native(), data); }, "cannot send");
  }

  auto Connection::write(Span<const u8> data, u32 timeout_ms) const -> Result<void>
  {
    const Deadline deadline(timeout_ms);
    usize done = 0;
    while (done < data.size())
    {
      const Option<usize> sent = AU_TRY(try_write(data.subspan(done)));
      if (sent.has_value())
        done += *sent;
      else
        AU_TRY_DISCARD(wait_for(m_handle.native(), true, deadline, "cannot send"));
    }
    return {};
  }

  auto Connection::try_read_into(Span<u8> buffer) const -> Result<Option<usize>>
  {
    if (buffer.empty())
      return fail(Status::InvalidArgument, "there is no room to read into");
    return try_call([&] { return system::receive(m_handle.native(), buffer); }, "cannot receive");
  }

  auto Connection::read_into(Span<u8> buffer, u32 timeout_ms) const -> Result<usize>
  {
    const Deadline deadline(timeout_ms);
    while (true)
    {
      const Option<usize> got = AU_TRY(try_read_into(buffer));
      if (got.has_value())
        return *got;
      AU_TRY_DISCARD(wait_for(m_handle.native(), false, deadline, "cannot receive"));
    }
  }

  auto Connection::read(usize max_size, u32 timeout_ms) const -> Result<Vec<u8>>
  {
    Vec<u8> data;
    data.resize(max_size);
    data.resize(AU_TRY(read_into(data, timeout_ms)));
    return data;
  }

  auto Connection::finish_writing() const -> Result<void>
  {
    return check(system::shutdown(m_handle.native(), true), "cannot end a connection");
  }

  auto Connection::shutdown() const -> void
  {
    // It fails if the other side was faster, and then there is nothing to do.
    (void) system::shutdown(m_handle.native(), false);
  }

  auto Connection::get_local_endpoint() const -> Result<Endpoint>
  {
    return endpoint_of(m_handle.native(), false);
  }

  auto Connection::get_remote_endpoint() const -> Result<Endpoint>
  {
    return endpoint_of(m_handle.native(), true);
  }

  auto Connection::native() const -> NativeSocket
  {
    return m_handle.native();
  }

  // -------------------------------------------------------------------------------------------------------------------
  // Listener

  Listener::Listener(Handle handle) : m_handle(std::move(handle))
  {
  }

  auto Listener::listen(const Endpoint &at, const ListenOptions &options) -> Result<Listener>
  {
    const String what = String::format("cannot listen at {}", at.to_string());
    Handle handle = AU_TRY(system::open(at.address.family, system::Kind::Tcp));
    // The systems do not agree on what they do if nobody says it.
    if (at.address.family == AddressFamily::V6)
      AU_TRY(check(system::set_with_ipv4(handle.native(), options.with_ipv4), what));
    AU_TRY(check(system::bind(handle.native(), system::Kind::Tcp, at), what));
    AU_TRY(check(system::listen(handle.native(), options.backlog), what));
    return Listener(std::move(handle));
  }

  auto Listener::try_accept() const -> Result<Option<Connection>>
  {
    while (true)
    {
      Handle made;
      const Answer accepted = system::accept(m_handle.native(), made);
      if (accepted.error == 0)
        return Option<Connection>(Connection(std::move(made)));
      if (system::would_block(accepted.error))
        return Option<Connection>();
      if (!system::is_interrupted(accepted.error) && !system::was_gone_already(accepted.error))
        return fail(system::to_error(accepted.error, "cannot accept a connection"));
    }
  }

  auto Listener::accept(u32 timeout_ms) const -> Result<Connection>
  {
    const Deadline deadline(timeout_ms);
    while (true)
    {
      Option<Connection> accepted = AU_TRY(try_accept());
      if (accepted.has_value())
        return std::move(*accepted);
      AU_TRY_DISCARD(wait_for(m_handle.native(), false, deadline, "cannot accept a connection"));
    }
  }

  auto Listener::get_local_endpoint() const -> Result<Endpoint>
  {
    return endpoint_of(m_handle.native(), false);
  }

  auto Listener::native() const -> NativeSocket
  {
    return m_handle.native();
  }

  // -------------------------------------------------------------------------------------------------------------------
  // UdpSocket

  UdpSocket::UdpSocket(Handle handle) : m_handle(std::move(handle))
  {
  }

  auto UdpSocket::open(const Endpoint &at) -> Result<UdpSocket>
  {
    const String what = String::format("cannot use {} for UDP", at.to_string());
    Handle handle = AU_TRY(system::open(at.address.family, system::Kind::Udp));
    if (at.address.family == AddressFamily::V6)
      AU_TRY(check(system::set_with_ipv4(handle.native(), false), what));
    AU_TRY(check(system::bind(handle.native(), system::Kind::Udp, at), what));
    return UdpSocket(std::move(handle));
  }

  auto UdpSocket::send_to(Span<const u8> message, const Endpoint &to, u32 timeout_ms) const -> Result<void>
  {
    const String what = String::format("cannot send to {}", to.to_string());
    const Deadline deadline(timeout_ms);
    while (true)
    {
      const Option<usize> sent =
          AU_TRY(try_call([&] { return system::send_to(m_handle.native(), message, to); }, what));
      if (sent.has_value())
      {
        if (*sent != message.size())
          return fail(Status::IoError, "{}: only {} of {} bytes went out", what, *sent, message.size());
        return {};
      }
      AU_TRY_DISCARD(wait_for(m_handle.native(), true, deadline, what));
    }
  }

  auto UdpSocket::try_receive_into(Span<u8> buffer) const -> Result<Option<Datagram>>
  {
    Datagram out;
    const Option<usize> got = AU_TRY(try_call(
        [&] { return system::receive_from(m_handle.native(), buffer, out.sender, out.is_cut); }, "cannot receive"));
    if (!got.has_value())
      return Option<Datagram>();
    out.size = *got;
    return Option<Datagram>(out);
  }

  auto UdpSocket::receive_into(Span<u8> buffer, u32 timeout_ms) const -> Result<Datagram>
  {
    const Deadline deadline(timeout_ms);
    while (true)
    {
      const Option<Datagram> got = AU_TRY(try_receive_into(buffer));
      if (got.has_value())
        return *got;
      AU_TRY_DISCARD(wait_for(m_handle.native(), false, deadline, "cannot receive"));
    }
  }

  auto UdpSocket::get_local_endpoint() const -> Result<Endpoint>
  {
    return endpoint_of(m_handle.native(), false);
  }

  auto UdpSocket::native() const -> NativeSocket
  {
    return m_handle.native();
  }

  // -------------------------------------------------------------------------------------------------------------------
  // Names

  auto resolve(StringView host, u16 port) -> Result<Vec<Endpoint>>
  {
    // An address needs no question.
    if (const auto address = IpAddress::parse(host); address.is_ok())
    {
      Vec<Endpoint> out;
      out.push_back(Endpoint{*address, port});
      return out;
    }
    if (host.empty() || host.find('\0') != StringView::npos)
      return fail(Status::InvalidArgument, "'{}' is no name of a computer", host.substr(0, 100));
    return system::resolve(String(host), port);
  }
} // namespace ianet

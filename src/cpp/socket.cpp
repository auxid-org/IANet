// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

// Every call to the sockets of the operating system. The small functions at the top are trusted, and check what the
// system says. Everything below them, and the rest of the library, is Strict.

module;

#include <auxid/macros.hpp>

#if AU_PLATFORM_WINDOWS
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  define WIN32_LEAN_AND_MEAN
#  include <winsock2.h>
#  include <ws2tcpip.h>
#else
#  include <arpa/inet.h>
#  include <cerrno>
#  include <fcntl.h>
#  include <netinet/in.h>
#  include <poll.h>
#  include <sys/socket.h>
#  include <unistd.h>
#endif

#include <algorithm>
#include <chrono>
#include <climits>
#include <utility>

module ianet;

namespace ianet
{
  namespace
  {
    // What a call returned, or what the system said is wrong.
    struct Answer
    {
      i64 value{};
      int error{};
    };

#if AU_PLATFORM_WINDOWS
    constexpr int INTERRUPTED = WSAEINTR;
    constexpr int WOULD_BLOCK = WSAEWOULDBLOCK;
    constexpr int IN_PROGRESS = WSAEWOULDBLOCK;
    constexpr int GONE_ALREADY = WSAECONNRESET;

    AU_TRUSTED("reads the last error of this thread") auto answer(i64 value) -> Answer
    {
      return value < 0 ? Answer{value, WSAGetLastError()} : Answer{value, 0};
    }
#else
    constexpr int INTERRUPTED = EINTR;
    constexpr int WOULD_BLOCK = EAGAIN;
    constexpr int IN_PROGRESS = EINPROGRESS;
    constexpr int GONE_ALREADY = ECONNABORTED;

    AU_TRUSTED("reads the last error of this thread") auto answer(i64 value) -> Answer
    {
      return value < 0 ? Answer{value, errno} : Answer{value, 0};
    }
#endif

    // The amount that one call can take.
    auto at_most(usize size) -> int
    {
      return size > static_cast<usize>(INT_MAX) ? INT_MAX : static_cast<int>(size);
    }

    AU_TRUSTED("passes only numbers, and the option is a value of its own")

    auto system_open(bool stream, NativeSocket &made) -> Answer
    {
#if AU_PLATFORM_WINDOWS
      made = ::socket(AF_INET, stream ? SOCK_STREAM : SOCK_DGRAM, stream ? IPPROTO_TCP : IPPROTO_UDP);
      return answer(made == INVALID_SOCKET ? -1 : 0);
#else
      made = ::socket(AF_INET, stream ? SOCK_STREAM : SOCK_DGRAM, 0);
      const Answer opened = answer(made);
      if (opened.error != 0)
        return opened;
      // Programs that this one starts do not get it.
      (void) ::fcntl(made, F_SETFD, FD_CLOEXEC);
#  if defined(SO_NOSIGPIPE)
      // Without this, sending to a peer that is gone ends the whole process on macOS.
      const int on = 1;
      (void) ::setsockopt(made, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#  endif
      return opened;
#endif
    }

    AU_TRUSTED(
        "inet_pton gets a null-terminated text and room for the address, and the length is the one of the address")

    auto system_connect(NativeSocket s, const String &address, u16 port, bool &valid) -> Answer
    {
      sockaddr_in to{};
      to.sin_family = AF_INET;
      to.sin_port = htons(port);
      valid = ::inet_pton(AF_INET, address.c_str(), &to.sin_addr) == 1;
      if (!valid)
        return {};
      return answer(::connect(s, reinterpret_cast<const sockaddr *>(&to), static_cast<socklen_t>(sizeof(to))));
    }

    // No two sockets may get the same port, or one takes what is meant for the other. SO_REUSEADDR allows that on
    // Windows, and for UDP elsewhere too. For TCP, it only takes over a port whose last connections are ending.
    AU_TRUSTED("the option and the address are values of their own, with their sizes")

    auto system_bind(NativeSocket s, bool stream, u16 port) -> Answer
    {
      const int on = 1;
#if AU_PLATFORM_WINDOWS
      static_cast<void>(stream);
      const Answer set =
          answer(::setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char *>(&on), sizeof(on)));
#else
      const Answer set = stream ? answer(::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on))) : Answer{};
#endif
      if (set.error != 0)
        return set;
      sockaddr_in to{};
      to.sin_family = AF_INET;
      to.sin_addr.s_addr = htonl(INADDR_ANY);
      to.sin_port = htons(port);
      return answer(::bind(s, reinterpret_cast<const sockaddr *>(&to), static_cast<socklen_t>(sizeof(to))));
    }

    AU_TRUSTED("passes only numbers") auto system_listen(NativeSocket s) -> Answer
    {
      return answer(::listen(s, SOMAXCONN));
    }

    AU_TRUSTED("asks for no address, so nothing is written")

    auto system_accept(NativeSocket s, NativeSocket &made) -> Answer
    {
      made = ::accept(s, nullptr, nullptr);
#if AU_PLATFORM_WINDOWS
      return answer(made == INVALID_SOCKET ? -1 : 0);
#else
      const Answer accepted = answer(made);
      if (accepted.error != 0)
        return accepted;
      (void) ::fcntl(made, F_SETFD, FD_CLOEXEC);
#  if defined(SO_NOSIGPIPE)
      const int on = 1;
      (void) ::setsockopt(made, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#  endif
      return accepted;
#endif
    }

    AU_TRUSTED("the pointer and the size are those of one span")

    auto system_send(NativeSocket s, Span<const u8> data) -> Answer
    {
#if defined(MSG_NOSIGNAL)
      constexpr int flags = MSG_NOSIGNAL;
#else
      constexpr int flags = 0;
#endif
      return answer(::send(s, reinterpret_cast<const char *>(data.data()), at_most(data.size()), flags));
    }

    AU_TRUSTED("the pointer and the size are those of one span")

    auto system_receive(NativeSocket s, Span<u8> into) -> Answer
    {
      return answer(::recv(s, reinterpret_cast<char *>(into.data()), at_most(into.size()), 0));
    }

    AU_TRUSTED("passes one descriptor, and says so") auto system_poll(NativeSocket s, bool write, int wait_ms) -> Answer
    {
#if AU_PLATFORM_WINDOWS
      WSAPOLLFD descriptor{};
#else
      pollfd descriptor{};
#endif
      descriptor.fd = s;
      descriptor.events = write ? POLLOUT : POLLIN;
#if AU_PLATFORM_WINDOWS
      return answer(::WSAPoll(&descriptor, 1U, wait_ms));
#else
      return answer(::poll(&descriptor, 1U, wait_ms));
#endif
    }

    AU_TRUSTED("passes only numbers") auto system_set_blocking(NativeSocket s, bool blocking) -> Answer
    {
#if AU_PLATFORM_WINDOWS
      u_long off = blocking ? 0 : 1;
      return answer(::ioctlsocket(s, FIONBIO, &off));
#else
      const int flags = ::fcntl(s, F_GETFL, 0);
      if (flags < 0)
        return answer(flags);
      return answer(::fcntl(s, F_SETFL, blocking ? flags & ~O_NONBLOCK : flags | O_NONBLOCK));
#endif
    }

    // The error of a connect that went on in the background.
    AU_TRUSTED("the option is a value of its own, with its size") auto system_pending_error(NativeSocket s) -> Answer
    {
      int error = 0;
      socklen_t size = sizeof(error);
      const Answer asked = answer(::getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&error), &size));
      return asked.error != 0 ? asked : Answer{0, error};
    }

    AU_TRUSTED("passes only numbers") auto system_shutdown(NativeSocket s) -> void
    {
#if AU_PLATFORM_WINDOWS
      (void) ::shutdown(s, SD_BOTH);
#else
      (void) ::shutdown(s, SHUT_RDWR);
#endif
    }

    auto wait_for(NativeSocket s, bool write, u32 timeout_ms) -> Result<bool>
    {
      using Clock = std::chrono::steady_clock;
      const Clock::time_point deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
      while (true)
      {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
        const int wait_ms = remaining <= 0 ? 0 : static_cast<int>(std::min<i64>(remaining, INT_MAX));
        const Answer ready = system_poll(s, write, wait_ms);
        if (ready.error != 0 && ready.error != INTERRUPTED)
          return fail("poll failed: {}", ready.error);
        // Errors and the end count as ready, so that the next call says exactly what happened.
        if (ready.value > 0)
          return true;
        if (Clock::now() >= deadline)
          return false;
      }
    }
  } // namespace

  AU_TRUSTED("the caller says that nothing else uses it") auto native_socket_close(NativeSocket s) -> void
  {
    if (!native_socket_valid(s))
      return;
#if AU_PLATFORM_WINDOWS
    (void) ::closesocket(s);
#else
    (void) ::close(s);
#endif
  }

  Socket::Socket(Socket &&other) noexcept : m_native(std::exchange(other.m_native, INVALID_NATIVE_SOCKET))
  {
  }

  auto Socket::operator=(Socket &&other) noexcept -> Socket &
  {
    std::swap(m_native, other.m_native);
    return *this;
  }

  Socket::~Socket()
  {
    // SAFETY: this object owns the handle, and it ends here.
    AU_UNSAFE native_socket_close(m_native);
  }

  auto Socket::open(EProtocolType protocol) -> Result<Socket>
  {
    Socket made;
    const Answer opened = system_open(protocol == EProtocolType::TCP, made.m_native);
    if (opened.error != 0)
      return fail("socket failed: {}", opened.error);
    return made;
  }

  auto Socket::adopt(NativeSocket native) -> Socket
  {
    Socket made;
    made.m_native = native;
    return made;
  }

  auto Socket::is_open() const -> bool
  {
    return native_socket_valid(m_native);
  }

  auto Socket::native() const -> NativeSocket
  {
    return m_native;
  }

  auto Socket::connect(const String &address, u16 port) const -> Result<void>
  {
    bool valid = false;
    const Answer connected = system_connect(m_native, address, port, valid);
    if (!valid)
      return fail("invalid IPv4 address string");
    if (connected.error != 0)
      return fail("connect failed: {}", connected.error);
    return {};
  }

  auto Socket::connect(const String &address, u16 port, u32 timeout_ms) const -> Result<void>
  {
    AU_TRY_DISCARD(set_blocking(false));
    bool valid = false;
    const Answer started = system_connect(m_native, address, port, valid);
    if (!valid)
      return fail("invalid IPv4 address string");
    if (started.error != 0 && started.error != IN_PROGRESS)
      return fail("connect failed: {}", started.error);
    AU_TRY_VAR(ready, wait_writable(timeout_ms));
    if (!ready)
      return fail("connect timed out after {} ms", timeout_ms);
    const Answer connected = system_pending_error(m_native);
    if (connected.error != 0)
      return fail("connect failed: {}", connected.error);
    return set_blocking(true);
  }

  auto Socket::bind(EProtocolType protocol, u16 port) const -> Result<void>
  {
    const Answer bound = system_bind(m_native, protocol == EProtocolType::TCP, port);
    if (bound.error != 0)
      return fail("bind failed: {}", bound.error);
    return {};
  }

  auto Socket::listen() const -> Result<void>
  {
    const Answer listening = system_listen(m_native);
    if (listening.error != 0)
      return fail("listen failed: {}", listening.error);
    return {};
  }

  auto Socket::accept() const -> Result<Option<Socket>>
  {
    Socket made;
    const Answer accepted = system_accept(m_native, made.m_native);
    if (accepted.error == WOULD_BLOCK || accepted.error == INTERRUPTED || accepted.error == GONE_ALREADY)
      return Option<Socket>{};
    if (accepted.error != 0)
      return fail("accept failed: {}", accepted.error);
    // On some systems, a connection has the mode of the socket that accepted it.
    AU_TRY_DISCARD(made.set_blocking(true));
    return Option<Socket>(std::move(made));
  }

  auto Socket::set_blocking(bool blocking) const -> Result<void>
  {
    const Answer set = system_set_blocking(m_native, blocking);
    if (set.error != 0)
      return fail("changing the blocking mode failed: {}", set.error);
    return {};
  }

  auto Socket::send(Span<const u8> data) const -> Result<void>
  {
    usize done = 0;
    while (done < data.size())
    {
      const Answer sent = system_send(m_native, data.subspan(done));
      if (sent.error == INTERRUPTED)
        continue;
      if (sent.error != 0)
        return fail("send failed: {}", sent.error);
      if (sent.value == 0)
        return fail("send returned 0");
      done += static_cast<usize>(sent.value);
    }
    return {};
  }

  auto Socket::receive(Span<u8> into) const -> Result<usize>
  {
    if (into.empty())
      return usize{0};
    while (true)
    {
      const Answer received = system_receive(m_native, into);
      if (received.error == INTERRUPTED)
        continue;
      if (received.error != 0)
        return fail("recv failed: {}", received.error);
      return static_cast<usize>(received.value);
    }
  }

  auto Socket::wait_readable(u32 timeout_ms) const -> Result<bool>
  {
    return wait_for(m_native, false, timeout_ms);
  }

  auto Socket::wait_writable(u32 timeout_ms) const -> Result<bool>
  {
    return wait_for(m_native, true, timeout_ms);
  }

  auto Socket::shutdown() const -> void
  {
    if (is_open())
      system_shutdown(m_native);
  }
} // namespace ianet

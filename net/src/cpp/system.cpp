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

#if AU_PLATFORM_WINDOWS
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  define WIN32_LEAN_AND_MEAN
#  define NOGDI // It has a function Arc().
#  include <winsock2.h>
#  include <ws2tcpip.h>
#else
#  include <cerrno>
#  include <fcntl.h>
#  include <netdb.h>
#  include <netinet/in.h>
#  include <netinet/tcp.h>
#  include <poll.h>
#  include <sys/socket.h>
#  include <unistd.h>
#endif

#include <algorithm>
#include <climits>
#include <cstring>
#include <string>
#include <system_error>

module ianet.net;

import :system;

AU_PROFILE(trusted, "every function is one call of the system, with pointers and sizes of values that are here");

namespace ianet::system
{
  namespace
  {
#if AU_PLATFORM_WINDOWS
    using Native = SOCKET;
    using Length = int;

    auto last_error() -> int
    {
      return ::WSAGetLastError();
    }

    // Windows wants to hear once that a program uses sockets. It cleans up at the end of the program by itself.
    auto start() -> int
    {
      static const int result = [] {
        WSADATA data{};
        return ::WSAStartup(MAKEWORD(2, 2), &data);
      }();
      return result;
    }
#else
    using Native = int;
    using Length = socklen_t;

    auto last_error() -> int
    {
      return errno;
    }

    auto start() -> int
    {
      return 0;
    }
#endif

    auto answer(i64 value) -> Answer
    {
      return value < 0 ? Answer{value, last_error()} : Answer{value, 0};
    }

    auto set_option(NativeSocket socket, int level, int name, int value) -> Answer
    {
      return answer(::setsockopt(static_cast<Native>(socket), level, name, reinterpret_cast<const char *>(&value),
                                 static_cast<Length>(sizeof(value))));
    }

    /** @brief The amount that one call can take. */
    auto at_most(usize size) -> int
    {
      return size > static_cast<usize>(INT_MAX) ? INT_MAX : static_cast<int>(size);
    }

    /** @brief An address in the form of the system. */
    struct Address
    {
      sockaddr_storage storage{};
      Length size{sizeof(sockaddr_storage)};

      auto get() -> sockaddr *
      {
        return reinterpret_cast<sockaddr *>(&storage);
      }
    };

    auto to_native(const Endpoint &from) -> Address
    {
      Address out;
      if (from.address.family == AddressFamily::V4)
      {
        sockaddr_in to{};
        to.sin_family = AF_INET;
        to.sin_port = htons(from.port);
        std::memcpy(&to.sin_addr, from.address.bytes.data(), sizeof(to.sin_addr));
        std::memcpy(&out.storage, &to, sizeof(to));
        out.size = static_cast<Length>(sizeof(to));
        return out;
      }
      sockaddr_in6 to{};
      to.sin6_family = AF_INET6;
      to.sin6_port = htons(from.port);
      to.sin6_scope_id = from.address.scope_id;
      std::memcpy(&to.sin6_addr, from.address.bytes.data(), sizeof(to.sin6_addr));
      std::memcpy(&out.storage, &to, sizeof(to));
      out.size = static_cast<Length>(sizeof(to));
      return out;
    }

    auto from_native(const Address &from) -> Endpoint
    {
      Endpoint out;
      if (from.storage.ss_family == AF_INET6)
      {
        sockaddr_in6 address{};
        std::memcpy(&address, &from.storage, sizeof(address));
        out.address.family = AddressFamily::V6;
        out.address.scope_id = address.sin6_scope_id;
        std::memcpy(out.address.bytes.data(), &address.sin6_addr, sizeof(address.sin6_addr));
        out.port = ntohs(address.sin6_port);
      }
      else if (from.storage.ss_family == AF_INET)
      {
        sockaddr_in address{};
        std::memcpy(&address, &from.storage, sizeof(address));
        std::memcpy(out.address.bytes.data(), &address.sin_addr, sizeof(address.sin_addr));
        out.port = ntohs(address.sin_port);
      }
      return out;
    }

    /** @brief What every new socket gets. */
    auto prepare(NativeSocket socket) -> Answer
    {
#if !AU_PLATFORM_WINDOWS
      if (const Answer set = answer(::fcntl(socket, F_SETFD, FD_CLOEXEC)); set.error != 0)
        return set;
#endif
#if defined(SO_NOSIGPIPE)
      // Without this, sending to somebody who is gone ends the whole process on macOS.
      if (const Answer set = set_option(socket, SOL_SOCKET, SO_NOSIGPIPE, 1); set.error != 0)
        return set;
#endif
      return set_non_blocking(socket);
    }

    auto status_of(int error) -> Status
    {
      switch (error)
      {
#if AU_PLATFORM_WINDOWS
      case WSAETIMEDOUT:
        return Status::Timeout;
      case WSAECONNRESET:
      case WSAECONNABORTED:
      case WSAENOTCONN:
      case WSAESHUTDOWN:
        return Status::Closed;
      case WSAEACCES:
        return Status::PermissionDenied;
      case WSAEADDRINUSE:
        return Status::AlreadyExists;
      case WSAEADDRNOTAVAIL:
      case WSAHOST_NOT_FOUND:
      case WSANO_DATA:
        return Status::NotFound;
      case WSAENOBUFS:
        return Status::OutOfMemory;
      case WSAEMFILE:
      case WSAEMSGSIZE:
        return Status::LimitExceeded;
      case WSAEAFNOSUPPORT:
      case WSAEPROTONOSUPPORT:
        return Status::Unsupported;
      case WSAENOTSOCK:
        return Status::InvalidState;
      case WSAEINVAL:
        return Status::InvalidArgument;
#else
      case ETIMEDOUT:
        return Status::Timeout;
      case ECONNRESET:
      case ECONNABORTED:
      case ENOTCONN:
      case EPIPE:
        return Status::Closed;
      case EACCES:
      case EPERM:
        return Status::PermissionDenied;
      case EADDRINUSE:
        return Status::AlreadyExists;
      case EADDRNOTAVAIL:
      case ENOENT:
        return Status::NotFound;
      case ENOMEM:
      case ENOBUFS:
        return Status::OutOfMemory;
      case EMFILE:
      case ENFILE:
      case EMSGSIZE:
        return Status::LimitExceeded;
      case EAFNOSUPPORT:
      case EPROTONOSUPPORT:
        return Status::Unsupported;
      case EBADF:
      case ENOTSOCK:
        return Status::InvalidState;
      case EINVAL:
        return Status::InvalidArgument;
#endif
      default:
        return Status::IoError;
      }
    }
  } // namespace

  auto would_block(int error) -> bool
  {
#if AU_PLATFORM_WINDOWS
    return error == WSAEWOULDBLOCK;
#else
    return error == EAGAIN || error == EWOULDBLOCK;
#endif
  }

  auto is_interrupted(int error) -> bool
  {
#if AU_PLATFORM_WINDOWS
    return error == WSAEINTR;
#else
    return error == EINTR;
#endif
  }

  auto is_in_progress(int error) -> bool
  {
#if AU_PLATFORM_WINDOWS
    return error == WSAEWOULDBLOCK;
#else
    // After a signal, connect() goes on in the background too.
    return error == EINPROGRESS || error == EINTR;
#endif
  }

  auto was_gone_already(int error) -> bool
  {
#if AU_PLATFORM_WINDOWS
    return error == WSAECONNRESET;
#else
    return error == ECONNABORTED
#  if defined(EPROTO)
           || error == EPROTO
#  endif
        ;
#endif
  }

  auto to_error(int error, StringView what) -> Error
  {
    const std::string text = std::system_category().message(error);
    return Error::with_status(status_of(error),
                              String::format("{}: {} ({})", what, StringView(text.data(), text.size()), error));
  }

  auto open(AddressFamily family, Kind kind) -> Result<internal::Handle>
  {
    if (const int error = start(); error != 0)
      return fail(to_error(error, "cannot use sockets"));
    const Native made =
        ::socket(family == AddressFamily::V4 ? AF_INET : AF_INET6, kind == Kind::Tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
#if AU_PLATFORM_WINDOWS
    if (made == INVALID_SOCKET)
#else
    if (made < 0)
#endif
      return fail(to_error(last_error(), "cannot make a socket"));
    internal::Handle handle(static_cast<NativeSocket>(made));
    if (const Answer prepared = prepare(handle.native()); prepared.error != 0)
      return fail(to_error(prepared.error, "cannot make a socket"));
#if AU_PLATFORM_WINDOWS
    // Otherwise, a message to somebody who is gone makes the next receive fail.
    if (kind == Kind::Udp)
    {
      BOOL off = FALSE;
      DWORD unused = 0;
      (void) ::WSAIoctl(made, _WSAIOW(IOC_VENDOR, 12), &off, sizeof(off), nullptr, 0, &unused, nullptr, nullptr);
    }
#endif
    return handle;
  }

  auto close(NativeSocket socket) -> void
  {
#if AU_PLATFORM_WINDOWS
    (void) ::closesocket(static_cast<Native>(socket));
#else
    (void) ::close(socket);
#endif
  }

  auto set_non_blocking(NativeSocket socket) -> Answer
  {
#if AU_PLATFORM_WINDOWS
    u_long on = 1;
    return answer(::ioctlsocket(static_cast<Native>(socket), FIONBIO, &on));
#else
    const int flags = ::fcntl(socket, F_GETFL, 0);
    return flags < 0 ? answer(flags) : answer(::fcntl(socket, F_SETFL, flags | O_NONBLOCK));
#endif
  }

  auto set_no_delay(NativeSocket socket) -> Answer
  {
    return set_option(socket, IPPROTO_TCP, TCP_NODELAY, 1);
  }

  auto set_with_ipv4(NativeSocket socket, bool on) -> Answer
  {
    return set_option(socket, IPPROTO_IPV6, IPV6_V6ONLY, on ? 0 : 1);
  }

  auto bind(NativeSocket socket, Kind kind, const Endpoint &at) -> Answer
  {
    // No two sockets may get the same port, or one takes what is meant for the other. SO_REUSEADDR allows that on
    // Windows, and for UDP elsewhere too. For TCP, it only takes over a port whose last connections are ending.
#if AU_PLATFORM_WINDOWS
    static_cast<void>(kind);
    const Answer set = set_option(socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1);
#else
    const Answer set = kind == Kind::Tcp ? set_option(socket, SOL_SOCKET, SO_REUSEADDR, 1) : Answer{};
#endif
    if (set.error != 0)
      return set;
    Address address = to_native(at);
    return answer(::bind(static_cast<Native>(socket), address.get(), address.size));
  }

  auto listen(NativeSocket socket, u32 backlog) -> Answer
  {
    const int size = backlog == 0 || backlog > static_cast<u32>(SOMAXCONN) ? SOMAXCONN : static_cast<int>(backlog);
    return answer(::listen(static_cast<Native>(socket), size));
  }

  auto connect(NativeSocket socket, const Endpoint &to) -> Answer
  {
    Address address = to_native(to);
    return answer(::connect(static_cast<Native>(socket), address.get(), address.size));
  }

  auto take_pending_error(NativeSocket socket) -> Answer
  {
    int error = 0;
    Length size = sizeof(error);
    const Answer asked = answer(
        ::getsockopt(static_cast<Native>(socket), SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&error), &size));
    return asked.error != 0 ? asked : Answer{0, error};
  }

  auto accept(NativeSocket socket, internal::Handle &made) -> Answer
  {
    const Native accepted = ::accept(static_cast<Native>(socket), nullptr, nullptr);
#if AU_PLATFORM_WINDOWS
    if (accepted == INVALID_SOCKET)
#else
    if (accepted < 0)
#endif
      return Answer{-1, last_error()};
    made = internal::Handle(static_cast<NativeSocket>(accepted));
    const Answer prepared = prepare(made.native());
#if AU_PLATFORM_APPLE
    // The other side has closed it already, and then macOS refuses every option.
    if (prepared.error == EINVAL)
      return Answer{-1, ECONNABORTED};
#endif
    return prepared;
  }

  namespace
  {
#if defined(MSG_NOSIGNAL)
    constexpr int SEND_FLAGS = MSG_NOSIGNAL;
#else
    constexpr int SEND_FLAGS = 0;
#endif
  } // namespace

  auto send(NativeSocket socket, Span<const u8> data) -> Answer
  {
    // Windows takes all of it at once, however much it is. Then it has a copy of everything, and no time limit works.
    constexpr usize MOST = usize{1024} * 1024;
    return answer(::send(static_cast<Native>(socket), reinterpret_cast<const char *>(data.data()),
                         at_most(data.size() < MOST ? data.size() : MOST), SEND_FLAGS));
  }

  auto receive(NativeSocket socket, Span<u8> into) -> Answer
  {
    const Answer got =
        answer(::recv(static_cast<Native>(socket), reinterpret_cast<char *>(into.data()), at_most(into.size()), 0));
#if AU_PLATFORM_WINDOWS
    // After shutdown() here, the other systems say that it is the end.
    if (got.error == WSAESHUTDOWN)
      return Answer{};
#endif
    return got;
  }

  auto send_to(NativeSocket socket, Span<const u8> data, const Endpoint &to) -> Answer
  {
    Address address = to_native(to);
    return answer(::sendto(static_cast<Native>(socket), reinterpret_cast<const char *>(data.data()),
                           at_most(data.size()), SEND_FLAGS, address.get(), address.size));
  }

  auto receive_from(NativeSocket socket, Span<u8> into, Endpoint &sender, bool &is_cut) -> Answer
  {
    Address address;
#if AU_PLATFORM_WINDOWS
    Answer got = answer(::recvfrom(static_cast<Native>(socket), reinterpret_cast<char *>(into.data()),
                                   at_most(into.size()), 0, address.get(), &address.size));
    is_cut = got.error == WSAEMSGSIZE;
    if (is_cut)
      got = Answer{at_most(into.size()), 0};
#else
    iovec part{};
    part.iov_base = into.data();
    part.iov_len = into.size();
    msghdr message{};
    message.msg_name = address.get();
    message.msg_namelen = address.size;
    message.msg_iov = &part;
    message.msg_iovlen = 1;
    const Answer got = answer(::recvmsg(socket, &message, 0));
    is_cut = got.error == 0 && (message.msg_flags & MSG_TRUNC) != 0;
#endif
    if (got.error == 0)
      sender = from_native(address);
    return got;
  }

  auto shutdown(NativeSocket socket, bool only_writing) -> Answer
  {
#if AU_PLATFORM_WINDOWS
    return answer(::shutdown(static_cast<Native>(socket), only_writing ? SD_SEND : SD_BOTH));
#else
    return answer(::shutdown(socket, only_writing ? SHUT_WR : SHUT_RDWR));
#endif
  }

  auto get_endpoint(NativeSocket socket, bool remote, Endpoint &out) -> Answer
  {
    Address address;
    const Answer got = answer(remote ? ::getpeername(static_cast<Native>(socket), address.get(), &address.size)
                                     : ::getsockname(static_cast<Native>(socket), address.get(), &address.size));
    if (got.error == 0)
      out = from_native(address);
    return got;
  }

  auto poll(NativeSocket socket, bool for_writing, int wait_ms) -> Answer
  {
#if AU_PLATFORM_WINDOWS
    WSAPOLLFD entry{};
    entry.fd = static_cast<Native>(socket);
    entry.events = for_writing ? POLLOUT : POLLIN;
    return answer(::WSAPoll(&entry, 1U, wait_ms));
#else
    pollfd entry{};
    entry.fd = socket;
    entry.events = for_writing ? POLLOUT : POLLIN;
    return answer(::poll(&entry, 1U, wait_ms));
#endif
  }

  auto resolve(const String &host, u16 port) -> Result<Vec<Endpoint>>
  {
    if (const int error = start(); error != 0)
      return fail(to_error(error, "cannot use sockets"));
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo *found = nullptr;
    const int error = ::getaddrinfo(host.c_str(), nullptr, &hints, &found);
    if (error != 0)
    {
#if AU_PLATFORM_WINDOWS
      return fail(to_error(error, String::format("cannot find '{}'", host)));
#else
      if (error == EAI_SYSTEM)
        return fail(to_error(last_error(), String::format("cannot find '{}'", host)));
      const Status status = error == EAI_AGAIN    ? Status::IoError
                            : error == EAI_MEMORY ? Status::OutOfMemory
                                                  : Status::NotFound;
      return fail(status, "cannot find '{}': {}", host, StringView(::gai_strerror(error)));
#endif
    }
    Vec<Endpoint> out;
    for (const addrinfo *item = found; item != nullptr; item = item->ai_next)
    {
      if ((item->ai_family != AF_INET && item->ai_family != AF_INET6) || item->ai_addrlen > sizeof(sockaddr_storage))
        continue;
      Address address;
      std::memcpy(&address.storage, item->ai_addr, item->ai_addrlen);
      Endpoint endpoint = from_native(address);
      endpoint.port = port;
      if (std::find(out.begin(), out.end(), endpoint) == out.end())
        out.push_back(endpoint);
    }
    ::freeaddrinfo(found);
    if (out.empty())
      return fail(Status::NotFound, "'{}' has no address", host);
    return out;
  }
} // namespace ianet::system

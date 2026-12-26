// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

// Waiting for many sockets: epoll on Linux, kqueue on macOS, and poll() everywhere else.

module;

#include <auxid/macros.hpp>

#if AU_PLATFORM_WINDOWS
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  define WIN32_LEAN_AND_MEAN
#  define NOGDI // It has a function Arc().
#  include <winsock2.h>
#else
#  include <cerrno>
#  include <fcntl.h>
#  include <poll.h>
#  include <unistd.h>
#  if AU_PLATFORM_LINUX
#    include <sys/epoll.h>
#  elif AU_PLATFORM_APPLE
#    include <sys/event.h>
#  endif
#endif

#include <algorithm>
#include <array>
#include <chrono>
#include <climits>
#include <utility>

module ianet.net;

import :system;

#if AU_PLATFORM_LINUX || AU_PLATFORM_APPLE
#  define IANET_POLLS_IN_THE_SYSTEM 1
#else
#  define IANET_POLLS_IN_THE_SYSTEM 0
#endif

namespace ianet
{
  using internal::Handle;
  using system::Answer;

  namespace
  {
    // Only for the Waker. No socket of a program may use it.
    constexpr u64 WAKE_KEY = ~u64{0};

    /** @brief Two ends. What goes into one of them wakes who waits for the other one. */
    struct WakePair
    {
      Handle inside;
      Handle outside;
    };

#if AU_PLATFORM_WINDOWS
    // Windows can only wait for sockets, so this is a pair of them.
    auto create_wake_pair() -> Result<WakePair>
    {
      const Endpoint here{IpAddress::loopback(AddressFamily::V4), 0};
      Handle first = AU_TRY(system::open(AddressFamily::V4, system::Kind::Udp));
      Handle second = AU_TRY(system::open(AddressFamily::V4, system::Kind::Udp));
      WakePair out{std::move(first), std::move(second)};
      Endpoint inside;
      Endpoint outside;
      for (const Answer &answer :
           {system::bind(out.inside.native(), system::Kind::Udp, here),
            system::bind(out.outside.native(), system::Kind::Udp, here),
            system::get_endpoint(out.inside.native(), false, inside),
            system::get_endpoint(out.outside.native(), false, outside), system::connect(out.outside.native(), inside),
            system::connect(out.inside.native(), outside)})
      {
        if (answer.error != 0)
          return fail(system::to_error(answer.error, "cannot make a poller"));
      }
      return out;
    }

    auto put_byte(NativeSocket into) -> void
    {
      const u8 byte = 1;
      // If it is full, the other side has enough to wake up.
      (void) system::send(into, Span<const u8>(&byte, 1));
    }

    auto take_bytes(NativeSocket from, Span<u8> into) -> Answer
    {
      return system::receive(from, into);
    }
#else
    AU_TRUSTED("the two numbers are written by pipe(), and then have an owner")

    auto create_wake_pair() -> Result<WakePair>
    {
      int ends[2] = {-1, -1};
      if (::pipe(ends) != 0)
        return fail(system::to_error(errno, "cannot make a poller"));
      WakePair out{Handle(ends[0]), Handle(ends[1])};
      for (const int end : ends)
      {
        if (::fcntl(end, F_SETFD, FD_CLOEXEC) < 0 || ::fcntl(end, F_SETFL, O_NONBLOCK) < 0)
          return fail(system::to_error(errno, "cannot make a poller"));
      }
      return out;
    }

    AU_TRUSTED("writes one byte that is here") auto put_byte(NativeSocket into) -> void
    {
      const char byte = 1;
      // If it is full, the other side has enough to wake up.
      while (::write(into, &byte, 1) < 0 && errno == EINTR)
      {
      }
    }

    AU_TRUSTED("the pointer and the size are those of one span")

    auto take_bytes(NativeSocket from, Span<u8> into) -> Answer
    {
      const auto got = ::read(from, into.data(), into.size());
      return Answer{got, got < 0 ? errno : 0};
    }
#endif

    auto empty_pipe(NativeSocket from) -> void
    {
      std::array<u8, 64> bytes{};
      while (true)
      {
        const Answer got = take_bytes(from, bytes);
        if (got.value <= 0 && !system::is_interrupted(got.error))
          return;
      }
    }

    auto wants_read(Interest interest) -> bool
    {
      return interest != Interest::Write;
    }

    auto wants_write(Interest interest) -> bool
    {
      return interest != Interest::Read;
    }

#if AU_PLATFORM_LINUX
    // ---- epoll

    AU_TRUSTED("the new handle has no other owner") auto create_queue() -> Result<Handle>
    {
      const int made = ::epoll_create1(EPOLL_CLOEXEC);
      if (made < 0)
        return fail(system::to_error(errno, "cannot make a poller"));
      return Handle(made);
    }

    AU_TRUSTED("the event is a value of its own")

    auto control(NativeSocket queue, int what, NativeSocket socket, u64 key, Interest interest) -> Answer
    {
      epoll_event event{};
      event.events = (wants_read(interest) ? EPOLLIN | EPOLLRDHUP : 0U) | (wants_write(interest) ? EPOLLOUT : 0U);
      event.data.u64 = key;
      const int result = ::epoll_ctl(queue, what, socket, &event);
      return Answer{result, result < 0 ? errno : 0};
    }

    auto queue_watch(NativeSocket queue, NativeSocket socket, u64 key, Interest interest) -> Answer
    {
      const Answer changed = control(queue, EPOLL_CTL_MOD, socket, key, interest);
      return changed.error == ENOENT ? control(queue, EPOLL_CTL_ADD, socket, key, interest) : changed;
    }

    auto queue_unwatch(NativeSocket queue, NativeSocket socket) -> Answer
    {
      return control(queue, EPOLL_CTL_DEL, socket, 0, Interest::Read);
    }

    constexpr usize BATCH = 256;

    AU_TRUSTED("epoll_wait() gets an array and its size, and says how much of it it wrote")

    auto queue_wait(NativeSocket queue, Span<Event> out, int wait_ms) -> Answer
    {
      std::array<epoll_event, BATCH> events{};
      const int room = static_cast<int>(std::min(out.size(), events.size()));
      const int count = ::epoll_wait(queue, events.data(), room, wait_ms);
      if (count < 0)
        return Answer{-1, errno};
      for (usize i = 0; i < static_cast<usize>(count); ++i)
      {
        const u32 flags = events[i].events;
        const bool is_over = (flags & (EPOLLERR | EPOLLHUP)) != 0;
        out[i] = Event{events[i].data.u64, is_over || (flags & (EPOLLIN | EPOLLRDHUP)) != 0,
                       is_over || (flags & EPOLLOUT) != 0};
      }
      return Answer{count, 0};
    }
#elif AU_PLATFORM_APPLE
    // ---- kqueue

    AU_TRUSTED("the new handle has no other owner") auto create_queue() -> Result<Handle>
    {
      const int made = ::kqueue();
      if (made < 0)
        return fail(system::to_error(errno, "cannot make a poller"));
      Handle out(made);
      (void) ::fcntl(made, F_SETFD, FD_CLOEXEC);
      return out;
    }

    // Reading and writing are two entries there.
    AU_TRUSTED("the entry is a value of its own, and a key is only carried in the pointer")

    auto set_entry(NativeSocket queue, NativeSocket socket, i16 filter, u16 flags, u64 key) -> Answer
    {
      struct kevent entry{};
      EV_SET(&entry, static_cast<uintptr_t>(socket), filter, flags, 0, 0,
             reinterpret_cast<void *>(static_cast<uintptr_t>(key)));
      const int result = ::kevent(queue, &entry, 1, nullptr, 0, nullptr);
      return Answer{result, result < 0 ? errno : 0};
    }

    // Each entry that is wanted is there afterwards, and no other.
    auto queue_watch(NativeSocket queue, NativeSocket socket, u64 key, Interest interest) -> Answer
    {
      for (const bool is_read : {true, false})
      {
        const bool is_wanted = is_read ? wants_read(interest) : wants_write(interest);
        const Answer set = set_entry(queue, socket, is_read ? EVFILT_READ : EVFILT_WRITE,
                                     is_wanted ? EV_ADD | EV_ENABLE : EV_DELETE, key);
        // One that was not there does not have to go.
        if (set.error != 0 && (is_wanted || set.error != ENOENT))
          return set;
      }
      return Answer{};
    }

    auto queue_unwatch(NativeSocket queue, NativeSocket socket) -> Answer
    {
      const Answer read = set_entry(queue, socket, EVFILT_READ, EV_DELETE, 0);
      const Answer write = set_entry(queue, socket, EVFILT_WRITE, EV_DELETE, 0);
      return read.error == 0 ? Answer{} : write;
    }

    constexpr usize BATCH = 256;

    AU_TRUSTED("kevent() gets an array and its size, and says how much of it it wrote")

    auto queue_wait(NativeSocket queue, Span<Event> out, int wait_ms) -> Answer
    {
      std::array<struct kevent, BATCH> events{};
      const int room = static_cast<int>(std::min(out.size(), events.size()));
      timespec time{};
      time.tv_sec = wait_ms / 1000;
      time.tv_nsec = static_cast<long>(wait_ms % 1000) * 1'000'000;
      const int count = ::kevent(queue, nullptr, 0, events.data(), room, wait_ms < 0 ? nullptr : &time);
      if (count < 0)
        return Answer{-1, errno};
      for (usize i = 0; i < static_cast<usize>(count); ++i)
      {
        const u64 key = static_cast<u64>(reinterpret_cast<uintptr_t>(events[i].udata));
        out[i] = Event{key, events[i].filter == EVFILT_READ, events[i].filter == EVFILT_WRITE};
      }
      return Answer{count, 0};
    }
#else
    // ---- poll()

#  if AU_PLATFORM_WINDOWS
    using PollEntry = WSAPOLLFD;
#  else
    using PollEntry = pollfd;
#  endif

    auto poll_events(Interest interest) -> i16
    {
      return static_cast<i16>((wants_read(interest) ? POLLIN : 0) | (wants_write(interest) ? POLLOUT : 0));
    }

    AU_TRUSTED("the pointer and the size are those of one list")

    auto poll_all(Vec<PollEntry> &entries, int wait_ms) -> Answer
    {
#  if AU_PLATFORM_WINDOWS
      const int count = ::WSAPoll(entries.data(), static_cast<ULONG>(entries.size()), wait_ms);
      return Answer{count, count < 0 ? ::WSAGetLastError() : 0};
#  else
      const int count = ::poll(entries.data(), static_cast<nfds_t>(entries.size()), wait_ms);
      return Answer{count, count < 0 ? errno : 0};
#  endif
    }
#endif

    auto check(const Answer &answer, StringView what) -> Result<void>
    {
      if (answer.error != 0)
        return fail(system::to_error(answer.error, what));
      return {};
    }
  } // namespace

  // -------------------------------------------------------------------------------------------------------------------
  // SocketRef

  SocketRef::SocketRef(const Connection &connection) : m_native(connection.native())
  {
  }

  SocketRef::SocketRef(const Listener &listener) : m_native(listener.native())
  {
  }

  SocketRef::SocketRef(const UdpSocket &socket) : m_native(socket.native())
  {
  }

  auto SocketRef::native() const -> NativeSocket
  {
    return m_native;
  }

  // -------------------------------------------------------------------------------------------------------------------
  // Waker

  struct Waker::State
  {
    Arc<const WakePair> pair;
  };

  Waker::Waker(State state) : m_state(make_box<State>(std::move(state)))
  {
  }

  Waker::Waker(Waker &&other) noexcept = default;
  auto Waker::operator=(Waker &&other) noexcept -> Waker & = default;
  Waker::~Waker() = default;

  auto Waker::wake() const -> void
  {
    put_byte(m_state->pair->outside.native());
  }

  // -------------------------------------------------------------------------------------------------------------------
  // Poller

  struct Poller::State
  {
    Arc<const WakePair> pair;
#if IANET_POLLS_IN_THE_SYSTEM
    Handle queue;
#else
    // The first one is for the Waker. Both lists have the same order.
    Vec<PollEntry> entries;
    Vec<u64> keys;
    usize next{0}; // Where to begin the next time, so that every socket gets its turn.
#endif

    auto wait(Span<Event> events, int wait_ms) -> Result<usize>;
  };

  Poller::Poller(State state) : m_state(make_box<State>(std::move(state)))
  {
  }

  Poller::Poller(Poller &&other) noexcept = default;
  auto Poller::operator=(Poller &&other) noexcept -> Poller & = default;
  Poller::~Poller() = default;

  auto Poller::create_waker() const -> Waker
  {
    return Waker(Waker::State{m_state->pair});
  }

#if IANET_POLLS_IN_THE_SYSTEM
  auto Poller::create() -> Result<Poller>
  {
    WakePair pair = AU_TRY(create_wake_pair());
    Handle queue = AU_TRY(create_queue());
    State state{make_arc<const WakePair>(std::move(pair)), std::move(queue)};
    const Answer watched = queue_watch(state.queue.native(), state.pair->inside.native(), WAKE_KEY, Interest::Read);
    AU_TRY(check(watched, "cannot make a poller"));
    return Poller(std::move(state));
  }

  auto Poller::watch(SocketRef socket, u64 key, Interest interest) -> Result<void>
  {
    if (key == WAKE_KEY)
      return fail(Status::InvalidArgument, "the largest key is not for sockets");
    return check(queue_watch(m_state->queue.native(), socket.native(), key, interest), "cannot wait for a socket");
  }

  auto Poller::unwatch(SocketRef socket) -> Result<void>
  {
    return check(queue_unwatch(m_state->queue.native(), socket.native()), "the poller cannot forget a socket");
  }

  auto Poller::State::wait(Span<Event> events, int wait_ms) -> Result<usize>
  {
    const Answer ready = queue_wait(queue.native(), events, wait_ms);
    if (system::is_interrupted(ready.error))
      return usize{0};
    AU_TRY(check(ready, "cannot wait for sockets"));
    return static_cast<usize>(ready.value);
  }
#else
  auto Poller::create() -> Result<Poller>
  {
    WakePair pair = AU_TRY(create_wake_pair());
    State state{make_arc<const WakePair>(std::move(pair)), {}, {}};
    PollEntry entry{};
    entry.fd = state.pair->inside.native();
    entry.events = poll_events(Interest::Read);
    state.entries.push_back(entry);
    state.keys.push_back(WAKE_KEY);
    return Poller(std::move(state));
  }

  auto Poller::watch(SocketRef socket, u64 key, Interest interest) -> Result<void>
  {
    if (key == WAKE_KEY)
      return fail(Status::InvalidArgument, "the largest key is not for sockets");
    for (usize i = 1; i < m_state->entries.size(); ++i)
    {
      if (m_state->entries[i].fd != socket.native())
        continue;
      m_state->entries[i].events = poll_events(interest);
      m_state->keys[i] = key;
      return {};
    }
    PollEntry entry{};
    entry.fd = socket.native();
    entry.events = poll_events(interest);
    m_state->entries.push_back(entry);
    m_state->keys.push_back(key);
    return {};
  }

  auto Poller::unwatch(SocketRef socket) -> Result<void>
  {
    for (usize i = 1; i < m_state->entries.size(); ++i)
    {
      if (m_state->entries[i].fd != socket.native())
        continue;
      m_state->entries[i] = m_state->entries.back();
      m_state->keys[i] = m_state->keys.back();
      m_state->entries.pop_back();
      m_state->keys.pop_back();
      return {};
    }
    return fail(Status::NotFound, "the poller does not have this socket");
  }

  auto Poller::State::wait(Span<Event> events, int wait_ms) -> Result<usize>
  {
    const Answer ready = poll_all(entries, wait_ms);
    if (system::is_interrupted(ready.error))
      return usize{0};
    AU_TRY(check(ready, "cannot wait for sockets"));
    usize count = 0;
    const usize start = next;
    for (usize i = 0; i < entries.size() && count < events.size(); ++i)
    {
      const usize at = (start + i) % entries.size();
      const int flags = entries[at].revents;
      if (flags == 0)
        continue;
      const bool is_over = (flags & (POLLERR | POLLHUP | POLLNVAL)) != 0;
      events[count] = Event{keys[at], is_over || (flags & POLLIN) != 0, is_over || (flags & POLLOUT) != 0};
      ++count;
      next = at + 1;
    }
    return count;
  }
#endif

  auto Poller::try_wait_into(Span<Event> events) -> Result<usize>
  {
    if (events.empty())
      return fail(Status::InvalidArgument, "there is no room for events");
    const usize count = AU_TRY(m_state->wait(events, 0));
    // The Waker has no event of its own.
    usize kept = 0;
    for (usize i = 0; i < count; ++i)
    {
      if (events[i].key == WAKE_KEY)
      {
        empty_pipe(m_state->pair->inside.native());
        continue;
      }
      events[kept] = events[i];
      ++kept;
    }
    return kept;
  }

  auto Poller::wait_into(Span<Event> events, u32 timeout_ms) -> Result<usize>
  {
    if (events.empty())
      return fail(Status::InvalidArgument, "there is no room for events");
    using Clock = std::chrono::steady_clock;
    const Clock::time_point end = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (true)
    {
      int rest = -1;
      if (timeout_ms != 0)
        rest = static_cast<int>(
            std::clamp<i64>(std::chrono::ceil<std::chrono::milliseconds>(end - Clock::now()).count(), 0, INT_MAX));
      const usize count = AU_TRY(m_state->wait(events, rest));
      bool was_woken = false;
      usize kept = 0;
      for (usize i = 0; i < count; ++i)
      {
        if (events[i].key == WAKE_KEY)
        {
          empty_pipe(m_state->pair->inside.native());
          was_woken = true;
          continue;
        }
        events[kept] = events[i];
        ++kept;
      }
      // A signal of the system also ends the wait, but nobody asked for that.
      if (kept > 0 || was_woken || rest == 0)
        return kept;
    }
  }
} // namespace ianet

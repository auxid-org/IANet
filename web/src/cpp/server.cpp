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
#include <array>
#include <utility>

#include <auxid/macros.hpp>

module ianet.web;

import :wire;

namespace ianet
{
  using internal::Wire;

  auto WebResponse::from_text(u16 status, StringView text) -> WebResponse
  {
    WebResponse out;
    out.head.status = status;
    out.head.headers.push_back(HttpHeader{String("Content-Type"), String("text/plain; charset=utf-8")});
    out.body.reserve(text.size());
    for (const char c : text)
      out.body.push_back(static_cast<u8>(c));
    return out;
  }

  auto WebResponse::to_text() const -> String
  {
    String out;
    out.reserve(body.size());
    for (const u8 b : body)
      out.push_back(static_cast<char>(b));
    return out;
  }

  namespace
  {
    using Links = containers::SlotMap<struct Link>;

    constexpr u64 NEVER = static_cast<u64>(-1);
    constexpr u64 LISTENER_KEY = static_cast<u64>(-2);
    constexpr u64 NS_PER_MS = 1000000;
    constexpr u64 SLOWEST_BYTES_PER_MS = 16;
    // How long a client gets to notice that the server is done. Without it, the last answer could get lost.
    constexpr u32 GOODBYE_MS = 2000;
    // How often the time limits are looked at.
    constexpr u32 TICK_MS = 100;
    // More for one connection at a time would make the others wait.
    constexpr int MOST_READS = 8;

    // -----------------------------------------------------------------------------------------------------------------
    // What the threads share

    struct Job
    {
      u64 key{0};
      WebRequest request;
    };

    struct Answer
    {
      u64 key{0};
      WebResponse response;
    };

    struct Jobs
    {
      Vec<Option<Job>> waiting;
      usize first{0}; // Those before are gone.
      bool is_closed{false};
    };

    struct Shared
    {
      explicit Shared(Waker given) : waker(std::move(given))
      {
      }

      Mutex<Jobs> jobs;
      ConditionVariable has_changed; // The jobs.
      Mutex<Vec<Answer>> answers;
      Mutex<Option<u32>> stop_timeout_ms; // Is there once the server has to stop.
      Waker waker;                        // For the thread that moves bytes.
    };

    auto put_job(const Shared &shared, Job job) -> void
    {
      {
        auto guard = shared.jobs.lock();
        Jobs &jobs = *guard;
        // Every connection has at most one job here, so this does not grow without an end.
        if (jobs.first > 64 && jobs.first * 2 > jobs.waiting.size())
        {
          Vec<Option<Job>> rest;
          for (usize i = jobs.first; i < jobs.waiting.size(); ++i)
            rest.push_back(std::exchange(jobs.waiting[i], Option<Job>()));
          jobs.waiting = std::move(rest);
          jobs.first = 0;
        }
        jobs.waiting.push_back(Option<Job>(std::move(job)));
      }
      shared.has_changed.notify_one();
    }

    // Waits for the next one. Empty when there are none left and the server stops.
    auto take_job(const Shared &shared) -> Option<Job>
    {
      auto guard = shared.jobs.lock();
      shared.has_changed.wait(guard, [](const Jobs &now) { return now.is_closed || now.first < now.waiting.size(); });
      Jobs &jobs = *guard;
      if (jobs.first >= jobs.waiting.size())
        return {};
      const usize next = jobs.first;
      jobs.first = next + 1;
      return std::exchange(jobs.waiting[next], Option<Job>());
    }

    struct Worker
    {
      Arc<const Shared> shared;
      WebHandler handler;
    };

    // One of the threads that run handlers.
    auto answer_requests(Worker worker) -> void
    {
      const Shared &shared = *worker.shared;
      while (true)
      {
        Option<Job> job = take_job(shared);
        if (!job.has_value())
          return;
        const u64 key = job->key;
        Answer answer{key, worker.handler(std::move(job->request))};
        shared.answers.lock()->push_back(std::move(answer));
        shared.waker.wake();
      }
    }

    // -----------------------------------------------------------------------------------------------------------------
    // One connection

    enum class Phase
    {
      Idle,    // Between two requests.
      Asking,  // A request comes, or the handshake of TLS.
      Working, // A handler has it.
      Answering,
      Leaving, // Everything was sent, and now the client has to close.
    };

    struct Link
    {
      Wire wire;
      HttpServerConnection http;
      Endpoint sender;
      WebRequest request;
      Phase phase{Phase::Asking};
      u64 deadline_ns{NEVER};
      bool is_refused{false}; // It got an answer that says what was wrong.
      bool is_broken{false};  // There is nothing more to say.
      Option<Interest> watched;
    };

    auto deadline_after(u64 now_ns, u32 timeout_ms, u64 bytes) -> u64
    {
      AU_EXAMPLE(deadline_after(5, 1, 0) == 1000005);
      AU_EXAMPLE(deadline_after(0, 1, 32) == 3000000);
      AU_EXAMPLE(deadline_after(7, 0, 32) == static_cast<u64>(-1));
      if (timeout_ms == 0)
        return NEVER;
      return now_ns + (u64{timeout_ms} + bytes / SLOWEST_BYTES_PER_MS) * NS_PER_MS;
    }

    // Reads the request. True when a handler can have it.
    auto take_events(Link &link) -> bool
    {
      while (!link.is_refused && (link.phase == Phase::Idle || link.phase == Phase::Asking))
      {
        auto next = link.http.next();
        if (next.is_err())
        {
          const u16 status = link.http.get_refusal_status();
          link.is_refused = true;
          link.is_broken = status == 0 || link.http.respond(WebResponse::from_text(status, "").head).is_err();
          return false;
        }
        Option<HttpRequestEvent> event = std::move(next).unwrap();
        if (!event.has_value())
          return false;
        switch (event->kind)
        {
        case HttpRequestEventKind::Head:
          if (event->expects_continue && link.http.send_continue().is_err())
            link.is_broken = true;
          link.request = WebRequest();
          link.request.head = std::move(event->request);
          link.request.sender = link.sender;
          if (link.wire.tls.has_value())
          {
            link.request.is_encrypted = true;
            if (const auto info = link.wire.tls->get_info(); info.is_ok())
              link.request.client_name = info->peer_name;
          }
          break;
        case HttpRequestEventKind::Body:
          for (const u8 b : event->body)
            link.request.body.push_back(b);
          break;
        case HttpRequestEventKind::End:
          link.phase = Phase::Working;
          link.deadline_ns = NEVER;
          return true;
        }
      }
      return false;
    }

    auto put_answer(Link &link, const WebResponse &response, u64 now_ns, u32 timeout_ms) -> void
    {
      // A header with a line break, for example. The client must not see half of that.
      if (link.http.respond(response.head, response.body).is_err() &&
          link.http.respond(WebResponse::from_text(500, "").head).is_err())
        link.is_broken = true;
      link.phase = Phase::Answering;
      link.deadline_ns = deadline_after(now_ns, timeout_ms, response.body.size());
    }

    // The client gets a moment to read the last answer. If the server just closed while something still came, the
    // system would throw that answer away.
    auto start_leaving(Link &link, u64 now_ns) -> void
    {
      if (link.wire.tls.has_value())
      {
        link.wire.tls->finish();
        AU_UNUSED(internal::carry_out(link.wire, link.http));
      }
      AU_UNUSED(link.wire.socket.finish_writing());
      link.phase = Phase::Leaving;
      link.deadline_ns = deadline_after(now_ns, GOODBYE_MS, 0);
    }

    // Does all that is possible without waiting. True when the connection is over.
    auto advance(Link &link, Span<u8> buffer, u64 now_ns, const WebServerOptions &options, Option<WebRequest> &ready)
        -> bool
    {
      int reads = 0;
      while (link.phase != Phase::Leaving)
      {
        if (take_events(link))
          ready = Option<WebRequest>(std::exchange(link.request, WebRequest()));
        const auto sent = internal::carry_out(link.wire, link.http);
        if (sent.is_err())
          return true; // The client is gone.
        if (link.phase == Phase::Answering && !internal::has_output(link.wire, link.http) && !link.http.wants().write)
        {
          link.phase = Phase::Idle;
          link.deadline_ns = deadline_after(now_ns, options.idle_timeout_ms, 0);
          if (!link.http.wants().close)
            continue; // The next request can be here already.
        }
        if ((link.is_broken || link.http.wants().close) && !internal::has_output(link.wire, link.http))
        {
          start_leaving(link, now_ns);
          break;
        }

        const auto came = internal::carry_in(link.wire, link.http, buffer, reads < MOST_READS);
        if (came.is_err())
        {
          // TLS has a message for the other side that says what is wrong.
          AU_UNUSED(internal::carry_out(link.wire, link.http));
          start_leaving(link, now_ns);
          break;
        }
        if (came->raw > 0)
          ++reads;
        if (came->plain > 0 && link.phase == Phase::Idle)
        {
          link.phase = Phase::Asking;
          link.deadline_ns = deadline_after(now_ns, options.request_timeout_ms, 0);
        }
        if (came->plain > 0 && link.phase == Phase::Asking && link.deadline_ns != NEVER)
          link.deadline_ns += came->plain * NS_PER_MS / SLOWEST_BYTES_PER_MS;
        if (came->is_nothing() && sent->is_nothing() && !link.wire.has_ended)
          return false;
        if (link.wire.has_ended && came->is_nothing() && sent->is_nothing())
        {
          // Nothing more comes. What is here can still be answered.
          if (!take_events(link))
            return link.phase == Phase::Idle || link.phase == Phase::Asking;
          ready = Option<WebRequest>(std::exchange(link.request, WebRequest()));
          return false;
        }
      }

      while (reads < MOST_READS && !link.wire.has_ended)
      {
        const auto rest = link.wire.socket.try_read_into(buffer);
        if (rest.is_err())
          return true;
        if (!rest->has_value())
          return false;
        if (**rest == 0)
          return true;
        ++reads;
      }
      return link.wire.has_ended;
    }

    // What to wait for now.
    auto get_interest(const Link &link) -> Option<Interest>
    {
      const bool can_come = !link.wire.has_ended;
      const bool reads = can_come && (link.phase == Phase::Leaving || link.http.wants().read);
      const bool writes = link.phase != Phase::Leaving && internal::has_output(link.wire, link.http);
      if (reads && writes)
        return Interest::ReadAndWrite;
      if (reads)
        return Interest::Read;
      if (writes)
        return Interest::Write;
      return {};
    }

    auto to_number(Links::Key key) -> u64
    {
      return (u64{key.gen} << 32U) | key.idx;
    }

    auto to_key(u64 number) -> Links::Key
    {
      return Links::Key{static_cast<u32>(number & 0xFFFFFFFFU), static_cast<u32>(number >> 32U)};
    }

    // -----------------------------------------------------------------------------------------------------------------
    // The thread that moves bytes

    struct Hub
    {
      WebServerOptions options;
      Arc<const Shared> shared;
      Poller poller;
      Option<Listener> listener;
      Option<TlsServerContext> tls;
      Links links;
      Vec<u64> keys; // Of all links.
      Vec<u8> buffer;
      bool is_accepting{false};
    };

    auto close_link(Hub &hub, u64 key) -> void
    {
      if (const auto link = hub.links.get(to_key(key)); link.has_value() && link->get().watched.has_value())
        AU_UNUSED(hub.poller.unwatch(link->get().wire.socket));
      hub.links.erase(to_key(key));
      for (usize i = 0; i < hub.keys.size(); ++i)
      {
        if (hub.keys[i] != key)
          continue;
        hub.keys[i] = hub.keys[hub.keys.size() - 1];
        hub.keys.pop_back();
        break;
      }
    }

    // Waits for what the connection needs now. False if that is not possible.
    auto watch_link(Poller &poller, Link &link, u64 key) -> bool
    {
      const Option<Interest> interest = get_interest(link);
      if (!interest.has_value())
      {
        if (link.watched.has_value())
          AU_UNUSED(poller.unwatch(link.wire.socket));
        link.watched = {};
        return true;
      }
      if (link.watched.has_value() && *link.watched == *interest)
        return true;
      if (poller.watch(link.wire.socket, key, *interest).is_err())
        return false;
      link.watched = interest;
      return true;
    }

    // Goes on with one connection, and with whatever comes out of that.
    auto serve_link(Hub &hub, u64 key, u64 now_ns) -> void
    {
      Option<WebRequest> ready;
      bool is_over = true;
      if (auto found = hub.links.get_mut(to_key(key)); found.has_value())
      {
        Link &link = found->get();
        is_over = advance(link, hub.buffer, now_ns, hub.options, ready) || !watch_link(hub.poller, link, key);
      }
      if (is_over)
        close_link(hub, key);
      else if (ready.has_value())
        put_job(*hub.shared, Job{key, std::move(*ready)});
    }

    auto take_connection(Hub &hub, Connection socket, u64 now_ns) -> void
    {
      auto sender = socket.get_remote_endpoint();
      if (sender.is_err())
        return; // It is gone already.
      Link link{Wire{std::move(socket), {}, false},
                HttpServerConnection(hub.options.limits),
                *sender,
                {},
                Phase::Asking,
                deadline_after(now_ns, hub.options.request_timeout_ms, 0),
                false,
                false,
                {}};
      if (hub.tls.has_value())
      {
        auto session = hub.tls->create_session();
        if (session.is_err())
          return;
        link.wire.tls = std::move(session).unwrap();
      }
      const u64 key = to_number(hub.links.insert(std::move(link)));
      hub.keys.push_back(key);
      serve_link(hub, key, now_ns);
    }

    auto accept_connections(Hub &hub, u64 now_ns) -> void
    {
      while (hub.listener.has_value() && hub.keys.size() < hub.options.max_connections)
      {
        auto next = hub.listener->try_accept();
        if (next.is_err())
        {
          // Such as too many open files. The next tick tries again, and not at once a thousand times.
          AU_UNUSED(hub.poller.unwatch(*hub.listener));
          hub.is_accepting = false;
          return;
        }
        if (!next->has_value())
          return;
        take_connection(hub, std::move(**next), now_ns);
      }
    }

    // Only waits for new connections while there is room for them.
    auto watch_listener(Hub &hub) -> void
    {
      if (!hub.listener.has_value())
        return;
      const bool has_room = hub.keys.size() < hub.options.max_connections;
      if (has_room && !hub.is_accepting)
        hub.is_accepting = hub.poller.watch(*hub.listener, LISTENER_KEY, Interest::Read).is_ok();
      else if (!has_room && hub.is_accepting)
      {
        AU_UNUSED(hub.poller.unwatch(*hub.listener));
        hub.is_accepting = false;
      }
    }

    auto take_answers(Hub &hub, u64 now_ns) -> void
    {
      const Vec<Answer> answers = std::exchange(*hub.shared->answers.lock(), Vec<Answer>());
      for (const Answer &answer : answers)
      {
        auto link = hub.links.get_mut(to_key(answer.key));
        if (!link.has_value() || link->get().phase != Phase::Working)
          continue; // The client did not wait.
        put_answer(link->get(), answer.response, now_ns, hub.options.request_timeout_ms);
        serve_link(hub, answer.key, now_ns);
      }
    }

    auto close_late_links(Hub &hub, u64 now_ns) -> void
    {
      const Vec<u64> keys = hub.keys;
      for (const u64 key : keys)
      {
        const auto link = hub.links.get(to_key(key));
        const bool is_late = link.has_value() && now_ns >= link->get().deadline_ns;
        if (is_late)
          close_link(hub, key);
      }
    }

    auto start_stopping(Hub &hub, u64 now_ns) -> void
    {
      if (hub.listener.has_value() && hub.is_accepting)
        AU_UNUSED(hub.poller.unwatch(*hub.listener));
      hub.listener = {};
      hub.is_accepting = false;
      const Vec<u64> keys = hub.keys;
      for (const u64 key : keys)
      {
        if (auto link = hub.links.get_mut(to_key(key)); link.has_value())
          link->get().http.finish();
        serve_link(hub, key, now_ns);
      }
    }

    auto move_bytes(Hub hub) -> void
    {
      std::array<Event, 64> events{};
      u64 next_tick_ns = 0;
      u64 stop_at_ns = NEVER;
      while (true)
      {
        watch_listener(hub);
        const auto count = hub.poller.wait_into(events, TICK_MS);
        const u64 now_ns = time::monotonic_ns();
        if (count.is_err())
          time::sleep_ms(TICK_MS); // It should not happen. But if it does, not a thousand times each second.
        const usize ready = count.is_ok() ? *count : 0;
        for (usize i = 0; i < ready; ++i)
        {
          const u64 key = events[i].key;
          if (key == LISTENER_KEY)
            accept_connections(hub, now_ns);
          else if (hub.links.contains(to_key(key)))
            serve_link(hub, key, now_ns);
        }
        take_answers(hub, now_ns);
        if (now_ns >= next_tick_ns)
        {
          close_late_links(hub, now_ns);
          next_tick_ns = now_ns + TICK_MS * NS_PER_MS;
        }
        if (stop_at_ns == NEVER)
        {
          const Option<u32> timeout_ms = *hub.shared->stop_timeout_ms.lock();
          if (timeout_ms.has_value())
          {
            stop_at_ns = now_ns + u64{*timeout_ms} * NS_PER_MS;
            start_stopping(hub, now_ns);
          }
        }
        if (stop_at_ns != NEVER && (hub.keys.empty() || now_ns >= stop_at_ns))
          return;
      }
    }
  } // namespace

  // -------------------------------------------------------------------------------------------------------------------
  // WebServer

  struct WebServer::State
  {
    Endpoint at;
    Arc<const Shared> shared;
    Vec<JThread> workers;
    JThread hub;
  };

  WebServer::WebServer(State state) : m_state(make_box<State>(std::move(state)))
  {
  }

  WebServer::WebServer(WebServer &&other) noexcept = default;

  auto WebServer::operator=(WebServer &&other) noexcept -> WebServer &
  {
    std::swap(m_state, other.m_state);
    return *this;
  }

  WebServer::~WebServer()
  {
    stop(1000);
  }

  auto WebServer::listen(const WebServerOptions &options, WebHandlerFactory create_handler) -> Result<WebServer>
  {
    if (options.threads == 0 || options.max_connections == 0)
      return fail(Status::InvalidArgument, "a server needs at least one thread and one connection");

    Option<TlsServerContext> tls;
    if (options.tls.has_value())
    {
      TlsServerOptions for_tls = *options.tls;
      if (for_tls.protocols.empty())
        for_tls.protocols.push_back(String("http/1.1"));
      tls = AU_TRY(TlsServerContext::create(for_tls));
    }
    Listener listener = AU_TRY(Listener::listen(options.at, options.listen));
    const Endpoint at = AU_TRY(listener.get_local_endpoint());
    Poller poller = AU_TRY(Poller::create());
    auto shared = make_arc<const Shared>(poller.create_waker());

    // From here on, the end of this object stops the threads, also if the next one cannot start.
    WebServer server(State{at, shared, {}, {}});
    if (server.m_state == nullptr)
      return fail(Status::Internal, "the server has no state");
    for (u32 i = 0; i < options.threads; ++i)
    {
      JThread worker = AU_TRY(JThread::create(answer_requests, Worker{shared, create_handler()}));
      server.m_state->workers.push_back(std::move(worker));
    }
    Vec<u8> buffer;
    buffer.resize(usize{32} * 1024);
    Hub hub{options,           shared, std::move(poller), Option<Listener>(std::move(listener)), std::move(tls), {}, {},
            std::move(buffer), false};
    server.m_state->hub = AU_TRY(JThread::create(move_bytes, std::move(hub)));
    return server;
  }

  auto WebServer::get_local_endpoint() const -> Endpoint
  {
    return m_state == nullptr ? Endpoint() : m_state->at;
  }

  auto WebServer::stop(u32 timeout_ms) -> void
  {
    if (m_state == nullptr)
      return;
    {
      auto timeout = m_state->shared->stop_timeout_ms.lock();
      if (!timeout->has_value())
        *timeout = timeout_ms;
    }
    m_state->shared->waker.wake();
    m_state->hub.join();
    // Only now, because the connections that are left needed their answers.
    m_state->shared->jobs.lock()->is_closed = true;
    m_state->shared->has_changed.notify_all();
    for (JThread &worker : m_state->workers)
      worker.join();
  }
} // namespace ianet

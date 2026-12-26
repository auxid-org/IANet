// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

// Compares our parser with picohttpparser, which many servers use. Whatever ours accepts, both have to read in the same
// way: a proxy that reads a request in another way than the server behind it is how requests get smuggled.
//
// ours is stricter, so what only picohttpparser accepts is fine.

#include <array>
#include <cstdlib>

#include <auxid/macros.hpp>

#include <vendor/picohttpparser/picohttpparser.h>

import auxid;
import ianet.http;

using namespace au;
using namespace ianet;

AU_PROFILE(trusted, "gives a C library the text and arrays that are here, and only reads what it found in them");

namespace
{
  // The same numbers on every computer, so a failure can be repeated.
  class Random
  {
public:
    explicit Random(u64 seed) : m_state(seed)
    {
    }

    auto below(usize end) -> usize
    {
      m_state += 0x9E3779B97F4A7C15ULL;
      u64 z = m_state;
      z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
      z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
      return static_cast<usize>((z ^ (z >> 31)) % end);
    }

private:
    u64 m_state;
  };

  constexpr std::array STARTS{
      StringView("GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
      StringView("GET /a?b=c HTTP/1.0\r\nX-Y: b c\r\nA:\r\n\r\n"),
      StringView("POST /x HTTP/1.1\r\nHost: a.b:80\r\nContent-Length: 0\r\nAccept: */*;q=0.5\r\n\r\n"),
      StringView("OPTIONS * HTTP/1.1\r\nHost:\ta \t\r\nCookie: a=b; c=\"d\"\r\n\r\n"),
  };
  constexpr StringView PIECES[] = {"\r\n", "\n", "\r",       " ",  "\t",    ":",           "\0", "\x7F",
                                   "\x80", "a",  "HTTP/1.1", ", ", "\r\n ", "Host: b\r\n", "/"};

  auto change(String text, Random &random) -> String
  {
    const usize count = 1 + random.below(3);
    for (usize i = 0; i < count; ++i)
    {
      const usize at = random.below(text.size() + 1);
      const StringView before = StringView(text).substr(0, at);
      const StringView after = StringView(text).substr(at);
      String next(before);
      switch (random.below(4))
      {
      case 0:
        next += PIECES[random.below(sizeof(PIECES) / sizeof(PIECES[0]))];
        next += after;
        break;
      case 1:
        if (!after.empty())
          next += after.substr(1);
        break;
      case 2:
        next.push_back(static_cast<char>(random.below(256)));
        if (!after.empty())
          next += after.substr(1);
        break;
      default:
        next += StringView(text).substr(random.below(text.size() + 1), random.below(20));
        next += after;
        break;
      }
      if (next.empty())
        next = String("G");
      text = std::move(next);
    }
    return text;
  }

  auto is_same(const char *text, size_t size, const String &ours) -> bool
  {
    return StringView(text, size) == StringView(ours);
  }

  // 0: both read it, and the same. 1: ours refuses it or needs more. 2: a difference.
  auto compare(const String &text) -> int
  {
    HttpServerConnection server;
    server.feed(text.as_bytes());
    const auto event = server.next();
    if (event.is_err() || !event->has_value())
      return 1;
    const HttpRequest &request = (*event)->request;

    std::array<phr_header, 100> headers{};
    size_t count = headers.size();
    const char *method = nullptr;
    const char *target = nullptr;
    size_t method_size = 0;
    size_t target_size = 0;
    int minor = 0;
    // picohttpparser takes only one empty line before the request, and ours two.
    StringView rest(text);
    while (rest.starts_with("\r\n"))
      rest = rest.substr(2);
    const int size = phr_parse_request(rest.data(), rest.size(), &method, &method_size, &target, &target_size, &minor,
                                       headers.data(), &count, 0);
    if (size <= 0 || minor != request.minor_version || count != request.headers.size() ||
        !is_same(method, method_size, request.method) || !is_same(target, target_size, request.target))
      return 2;
    for (size_t i = 0; i < count; ++i)
    {
      if (headers[i].name == nullptr || !is_same(headers[i].name, headers[i].name_len, request.headers[i].name) ||
          !is_same(headers[i].value, headers[i].value_len, request.headers[i].value))
        return 2;
    }
    return 0;
  }
} // namespace

auto main(int argc, char **argv) -> int
{
  auxid::MainThreadGuard _main_thread_guard;
  const u64 seed = argc > 1 ? std::strtoull(argv[1], nullptr, 10) : 1;
  const u64 rounds = argc > 2 ? std::strtoull(argv[2], nullptr, 10) : 200000;
  Random random(seed);
  usize same = 0;
  for (u64 i = 0; i < rounds; ++i)
  {
    const String text = change(String(STARTS[random.below(STARTS.size())]), random);
    const int result = compare(text);
    if (result == 2)
    {
      auxid::get_thread_logger().error("both read this in different ways (round {}): '{}'", i, text);
      return 1;
    }
    same += result == 0 ? 1U : 0U;
  }
  auxid::get_thread_logger().info("{} requests, and both read {} of them in the same way", rounds, same);
  // Otherwise nearly everything was refused, and this compared nothing.
  return same * 20 > rounds ? 0 : 1;
}

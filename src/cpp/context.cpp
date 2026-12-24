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
#  include <winsock2.h>
#endif

module ianet;

namespace ianet
{
  namespace
  {
    // Zero, or what the system says is wrong. Only Windows has to start its sockets.
    AU_TRUSTED("the data is a value of its own") auto system_start() -> int
    {
#if AU_PLATFORM_WINDOWS
      WSAData data{};
      return ::WSAStartup(MAKEWORD(2, 2), &data);
#else
      return 0;
#endif
    }

    AU_TRUSTED("the context that started it stops it once") auto system_stop() -> void
    {
#if AU_PLATFORM_WINDOWS
      (void) ::WSACleanup();
#endif
    }
  } // namespace

  Context_T::~Context_T()
  {
    if (started)
      system_stop();
  }

  auto create_context() -> Result<Context>
  {
    if (const int error = system_start(); error != 0)
      return fail("failed to initialize WSA: {}", error);
    auto context = make_box<Context_T>();
    context->started = true;
    return context;
  }
} // namespace ianet

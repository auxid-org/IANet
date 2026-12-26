// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

// What all files of the C API share: the handles, and how arguments and results are converted.

#pragma once

#include <ianet/ianet.h>

#include <auxid/macros.hpp>

#include <cstring>
#include <utility>

import auxid;
import auxid.capi;
import ianet.crypto;
import ianet.http;
import ianet.net;
import ianet.tls;
import ianet.web;

AU_PROFILE(trusted, "the border to C: it checks every pointer for null, and believes what ianet.h asks of the caller, "
                    "such as that a buffer has as many bytes as its size says");

struct IanetError
{
  au::Status status;
  au::String message;
};

struct IanetBuffer
{
  au::Vec<au::u8> bytes; // One more than the caller sees, which is 0.
};

struct IanetConnection
{
  ianet::Connection value;
};

struct IanetHttpHead
{
  bool is_request{false};
  ianet::HttpRequest request;
  ianet::HttpResponse response;
};

struct IanetHttpServerConnection
{
  ianet::HttpServerConnection value;
};

struct IanetHttpClientConnection
{
  ianet::HttpClientConnection value;
};

struct IanetTlsServerContext
{
  ianet::TlsServerContext value;
};

struct IanetTlsClientContext
{
  ianet::TlsClientContext value;
};

struct IanetTlsSession
{
  ianet::TlsSession value;
};

namespace ianet::c_api
{
  namespace capi = au::capi;
  using namespace au;

  auto report(const Error &error, IanetError **out_error) -> IanetStatus;
  auto refuse(StringView text, IanetError **out_error) -> IanetStatus;
  auto null_argument(StringView name, IanetError **out_error) -> IanetStatus;

  // Every function starts with this, so that nobody reads what was there before.
  template<typename... T> auto clear(T *...out) -> void
  {
    ((out != nullptr ? void(*out = T{}) : void()), ...);
  }

  // Ends a function that returns nothing but whether it worked.
  template<typename T> auto finish(const Result<T> &result, IanetError **out_error) -> IanetStatus
  {
    return result.is_ok() ? IANET_STATUS_OK : report(result.unwrap_err(), out_error);
  }

  // Gives the value to the caller in a handle, or reports the error.
  template<typename Handle, typename Value>
  auto hand_over(Result<Value> &&result, Handle **out, IanetError **out_error) -> IanetStatus
  {
    if (result.is_err())
      return report(result.unwrap_err(), out_error);
    *out = capi::make_handle<Handle>(std::move(result).unwrap());
    return IANET_STATUS_OK;
  }

  inline auto bytes_of(const void *data, u32 size) -> Span<const u8>
  {
    return {static_cast<const u8 *>(data), size};
  }

  inline auto room_of(void *data, u32 size) -> Span<u8>
  {
    return {static_cast<u8 *>(data), size};
  }

  inline auto text_of(const char *text) -> StringView
  {
    return text == nullptr ? StringView() : StringView(text);
  }

  inline auto show(const String &text) -> IanetText
  {
    return IanetText{text.c_str(), capi::to_count(text.size())};
  }

  inline auto show(Span<const u8> bytes) -> IanetBytes
  {
    return IanetBytes{bytes.data(), capi::to_count(bytes.size())};
  }

  constexpr IanetText NO_TEXT{"", 0};

  // Copies the bytes with a 0 behind them, and wipes the ones it got.
  auto make_buffer(Vec<u8> bytes) -> IanetBuffer *;
  auto make_buffer(String text) -> IanetBuffer *;

  auto to_cpp(const IanetEndpoint &endpoint) -> Result<Endpoint>;
  auto to_c(const Endpoint &endpoint) -> IanetEndpoint;
  auto to_cpp(const IanetIpAddress &address) -> Result<IpAddress>;
  auto to_c(const IpAddress &address) -> IanetIpAddress;
  auto to_cpp(const IanetListenOptions *options) -> Result<ListenOptions>;
  auto to_cpp(const IanetHttpLimits *limits) -> Result<HttpLimits>;
  auto to_cpp(const IanetHttpResponse *response) -> Result<HttpResponse>;
  auto to_cpp(const IanetHttpHeader *headers, u32 count) -> Result<Vec<HttpHeader>>;
  auto to_cpp(const IanetTlsServerOptions *options) -> Result<TlsServerOptions>;
  auto to_cpp(const IanetTlsClientOptions *options) -> Result<TlsClientOptions>;

  auto to_head(HttpRequest request) -> IanetHttpHead;
  auto to_head(HttpResponse response) -> IanetHttpHead;

  template<typename Wants> auto to_wants(const Wants &wants) -> IanetWants
  {
    return IanetWants{wants.read, wants.write, wants.close};
  }

  // Copies the caller's struct, as far as its struct_size says. Null means all defaults.
  template<typename T> auto read_options(const T *options) -> Result<T>
  {
    T out{};
    if (!capi::read_struct(options, out))
      return fail(Status::InvalidArgument, "struct_size is not set: get the struct from its _init function");
    return out;
  }
} // namespace ianet::c_api

// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

// HTTP/1.x without any socket.

#include "common.hpp"

AU_PROFILE(trusted, "the border to C, see common.hpp");

using namespace ianet::c_api;

struct IanetHttpEvent
{
  IanetHttpEventKind kind{};
  IanetHttpHead head;
  au::Vec<au::u8> body;
  au::Vec<ianet::HttpHeader> trailers;
  bool expects_continue{false};
};

namespace ianet::c_api
{
  auto to_cpp(const IanetHttpLimits *limits) -> Result<HttpLimits>
  {
    const IanetHttpLimits in = AU_TRY(read_options(limits));
    HttpLimits out;
    if (in.max_head_size != 0)
      out.max_head_size = in.max_head_size;
    if (in.max_headers != 0)
      out.max_headers = in.max_headers;
    if (in.max_body_size != 0)
      out.max_body_size = in.max_body_size;
    if (in.max_output_size != 0)
      out.max_output_size = in.max_output_size;
    return out;
  }

  auto to_cpp(const IanetHttpHeader *headers, u32 count) -> Result<Vec<HttpHeader>>
  {
    if (headers == nullptr && count != 0)
      return fail(Status::InvalidArgument, "headers is NULL");
    Vec<HttpHeader> out;
    for (u32 i = 0; i < count; ++i)
    {
      if (headers[i].name == nullptr || headers[i].value == nullptr)
        return fail(Status::InvalidArgument, "header {} has a NULL", i);
      out.push_back(HttpHeader{String(headers[i].name), String(headers[i].value)});
    }
    return out;
  }

  auto to_cpp(const IanetHttpResponse *response) -> Result<HttpResponse>
  {
    const IanetHttpResponse in = AU_TRY(read_options(response));
    HttpResponse out;
    if (in.status != 0)
      out.status = in.status;
    out.reason = String(text_of(in.reason));
    out.headers = AU_TRY(to_cpp(in.headers, in.header_count));
    return out;
  }

  auto to_head(HttpRequest request) -> IanetHttpHead
  {
    return IanetHttpHead{true, std::move(request), {}};
  }

  auto to_head(HttpResponse response) -> IanetHttpHead
  {
    return IanetHttpHead{false, {}, std::move(response)};
  }
} // namespace ianet::c_api

namespace
{
  using namespace au;

  auto to_cpp_request(const IanetHttpRequest *request) -> Result<ianet::HttpRequest>
  {
    const IanetHttpRequest in = AU_TRY(read_options(request));
    ianet::HttpRequest out;
    if (in.method != nullptr)
      out.method = String(in.method);
    if (in.target != nullptr)
      out.target = String(in.target);
    out.headers = AU_TRY(to_cpp(in.headers, in.header_count));
    return out;
  }

  auto headers_of(const IanetHttpHead &head) -> const Vec<ianet::HttpHeader> &
  {
    return head.is_request ? head.request.headers : head.response.headers;
  }

  auto show_header(const Vec<ianet::HttpHeader> &headers, u32 index) -> IanetHttpHeaderView
  {
    if (index >= headers.size())
      return IanetHttpHeaderView{NO_TEXT, NO_TEXT};
    return IanetHttpHeaderView{show(headers[index].name), show(headers[index].value)};
  }

  auto size_of_body(uint64_t size) -> Option<u64>
  {
    return size == IANET_HTTP_UNKNOWN_SIZE ? Option<u64>() : Option<u64>(size);
  }

  auto to_event(ianet::HttpRequestEvent event) -> IanetHttpEvent
  {
    const IanetHttpEventKind kind = event.kind == ianet::HttpRequestEventKind::Head   ? IANET_HTTP_EVENT_KIND_HEAD
                                    : event.kind == ianet::HttpRequestEventKind::Body ? IANET_HTTP_EVENT_KIND_BODY
                                                                                      : IANET_HTTP_EVENT_KIND_END;
    return IanetHttpEvent{kind, to_head(std::move(event.request)), std::move(event.body), std::move(event.trailers),
                          event.expects_continue};
  }

  auto to_event(ianet::HttpResponseEvent event) -> IanetHttpEvent
  {
    static_assert(static_cast<i32>(ianet::HttpResponseEventKind::Interim) == IANET_HTTP_EVENT_KIND_INTERIM);
    static_assert(static_cast<i32>(ianet::HttpResponseEventKind::Head) == IANET_HTTP_EVENT_KIND_HEAD);
    static_assert(static_cast<i32>(ianet::HttpResponseEventKind::Body) == IANET_HTTP_EVENT_KIND_BODY);
    static_assert(static_cast<i32>(ianet::HttpResponseEventKind::End) == IANET_HTTP_EVENT_KIND_END);
    return IanetHttpEvent{static_cast<IanetHttpEventKind>(event.kind), to_head(std::move(event.response)),
                          std::move(event.body), std::move(event.trailers), false};
  }

  // Both sides have the same functions, so each is written once.

  template<typename Connection>
  auto create(const IanetHttpLimits *limits, Connection **out_connection, IanetError **out_error) -> IanetStatus
  {
    clear(out_connection);
    clear(out_error);
    if (out_connection == nullptr)
      return null_argument("out_connection", out_error);
    const auto settings = to_cpp(limits);
    if (settings.is_err())
      return report(settings.unwrap_err(), out_error);
    *out_connection = capi::make_handle<Connection>(decltype(Connection::value)(settings.unwrap()));
    return IANET_STATUS_OK;
  }

  template<typename Connection> auto feed(Connection *connection, const void *data, uint32_t size) -> void
  {
    if (connection != nullptr && data != nullptr)
      connection->value.feed(bytes_of(data, size));
  }

  template<typename Connection>
  auto next(Connection *connection, IanetHttpEvent **out_event, IanetError **out_error) -> IanetStatus
  {
    clear(out_event);
    clear(out_error);
    if (connection == nullptr)
      return null_argument("connection", out_error);
    if (out_event == nullptr)
      return null_argument("out_event", out_error);
    auto event = connection->value.next();
    if (event.is_err())
      return report(event.unwrap_err(), out_error);
    if (event.unwrap().has_value())
      *out_event = capi::make_handle<IanetHttpEvent>(to_event(std::move(*event.unwrap())));
    return IANET_STATUS_OK;
  }

  template<typename Connection>
  auto send_body(Connection *connection, const void *data, uint32_t size, IanetError **out_error) -> IanetStatus
  {
    clear(out_error);
    if (connection == nullptr)
      return null_argument("connection", out_error);
    if (data == nullptr && size != 0)
      return null_argument("data", out_error);
    return finish(connection->value.send_body(bytes_of(data, size)), out_error);
  }

  template<typename Connection> auto finish_body(Connection *connection, IanetError **out_error) -> IanetStatus
  {
    clear(out_error);
    if (connection == nullptr)
      return null_argument("connection", out_error);
    return finish(connection->value.finish_body(), out_error);
  }

  template<typename Connection> auto get_output(const Connection *connection) -> IanetBytes
  {
    return connection == nullptr ? IanetBytes{nullptr, 0} : show(connection->value.get_output());
  }

  template<typename Connection> auto drop_output(Connection *connection, uint32_t size) -> void
  {
    if (connection != nullptr)
      connection->value.drop_output(size);
  }

  template<typename Connection> auto wants(const Connection *connection) -> IanetWants
  {
    return connection == nullptr ? IanetWants{} : to_wants(connection->value.wants());
  }

  template<typename Connection>
  auto take_unread(Connection *connection, IanetBuffer **out_bytes, IanetError **out_error) -> IanetStatus
  {
    clear(out_bytes);
    clear(out_error);
    if (connection == nullptr)
      return null_argument("connection", out_error);
    if (out_bytes == nullptr)
      return null_argument("out_bytes", out_error);
    *out_bytes = make_buffer(connection->value.take_unread());
    return IANET_STATUS_OK;
  }
} // namespace

const char *ianet_http_get_reason(uint16_t status)
{
  const StringView reason = ianet::get_reason(status); // Always a whole literal, so it ends in NUL.
  return reason.empty() ? "" : reason.data();
}

// ---------------------------------------------------------------------------------------------------------------------
// What came

IanetText ianet_http_head_get_method(const IanetHttpHead *head)
{
  return head == nullptr || !head->is_request ? NO_TEXT : show(head->request.method);
}

IanetText ianet_http_head_get_target(const IanetHttpHead *head)
{
  return head == nullptr || !head->is_request ? NO_TEXT : show(head->request.target);
}

uint16_t ianet_http_head_get_status(const IanetHttpHead *head)
{
  return head == nullptr || head->is_request ? 0 : head->response.status;
}

IanetText ianet_http_head_get_reason(const IanetHttpHead *head)
{
  return head == nullptr || head->is_request ? NO_TEXT : show(head->response.reason);
}

uint8_t ianet_http_head_get_minor_version(const IanetHttpHead *head)
{
  if (head == nullptr)
    return 0;
  return head->is_request ? head->request.minor_version : head->response.minor_version;
}

uint32_t ianet_http_head_get_header_count(const IanetHttpHead *head)
{
  return head == nullptr ? 0 : capi::to_count(headers_of(*head).size());
}

IanetHttpHeaderView ianet_http_head_get_header(const IanetHttpHead *head, uint32_t index)
{
  return head == nullptr ? IanetHttpHeaderView{NO_TEXT, NO_TEXT} : show_header(headers_of(*head), index);
}

IanetText ianet_http_head_find_header(const IanetHttpHead *head, const char *name)
{
  if (head == nullptr || name == nullptr)
    return IanetText{nullptr, 0};
  for (const ianet::HttpHeader &header : headers_of(*head))
    if (ascii::equal_ignore_case(header.name, name))
      return show(header.value);
  return IanetText{nullptr, 0};
}

IanetHttpEventKind ianet_http_event_get_kind(const IanetHttpEvent *event)
{
  return event == nullptr ? IANET_HTTP_EVENT_KIND_END : event->kind;
}

const IanetHttpHead *ianet_http_event_get_head(const IanetHttpEvent *event)
{
  return event == nullptr ? nullptr : &event->head;
}

IanetBytes ianet_http_event_get_body(const IanetHttpEvent *event)
{
  return event == nullptr ? IanetBytes{nullptr, 0} : show(event->body);
}

int32_t ianet_http_event_expects_continue(const IanetHttpEvent *event)
{
  return event != nullptr && event->expects_continue;
}

uint32_t ianet_http_event_get_trailer_count(const IanetHttpEvent *event)
{
  return event == nullptr ? 0 : capi::to_count(event->trailers.size());
}

IanetHttpHeaderView ianet_http_event_get_trailer(const IanetHttpEvent *event, uint32_t index)
{
  return event == nullptr ? IanetHttpHeaderView{NO_TEXT, NO_TEXT} : show_header(event->trailers, index);
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_http_event_destroy(IanetHttpEvent *event)
{
  capi::destroy_handle(event);
}

// ---------------------------------------------------------------------------------------------------------------------
// The side of the server

IanetStatus ianet_http_server_connection_create(const IanetHttpLimits *limits,
                                                IanetHttpServerConnection **out_connection, IanetError **out_error)
{
  return create(limits, out_connection, out_error);
}

void ianet_http_server_connection_feed(IanetHttpServerConnection *connection, const void *data, uint32_t size)
{
  feed(connection, data, size);
}

void ianet_http_server_connection_feed_end(IanetHttpServerConnection *connection)
{
  if (connection != nullptr)
    connection->value.feed_end();
}

IanetStatus ianet_http_server_connection_next(IanetHttpServerConnection *connection, IanetHttpEvent **out_event,
                                              IanetError **out_error)
{
  return next(connection, out_event, out_error);
}

IanetStatus ianet_http_server_connection_send_body(IanetHttpServerConnection *connection, const void *data,
                                                   uint32_t size, IanetError **out_error)
{
  return send_body(connection, data, size, out_error);
}

IanetStatus ianet_http_server_connection_finish_body(IanetHttpServerConnection *connection, IanetError **out_error)
{
  return finish_body(connection, out_error);
}

IanetBytes ianet_http_server_connection_get_output(const IanetHttpServerConnection *connection)
{
  return get_output(connection);
}

void ianet_http_server_connection_drop_output(IanetHttpServerConnection *connection, uint32_t size)
{
  drop_output(connection, size);
}

int32_t ianet_http_server_connection_has_room(const IanetHttpServerConnection *connection)
{
  return connection != nullptr && connection->value.has_room();
}

IanetWants ianet_http_server_connection_wants(const IanetHttpServerConnection *connection)
{
  return wants(connection);
}

int32_t ianet_http_server_connection_is_tunnel(const IanetHttpServerConnection *connection)
{
  return connection != nullptr && connection->value.is_tunnel();
}

IanetStatus ianet_http_server_connection_take_unread(IanetHttpServerConnection *connection, IanetBuffer **out_bytes,
                                                     IanetError **out_error)
{
  return take_unread(connection, out_bytes, out_error);
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_http_server_connection_destroy(IanetHttpServerConnection *connection)
{
  capi::destroy_handle(connection);
}

uint16_t ianet_http_server_connection_get_refusal_status(const IanetHttpServerConnection *connection)
{
  return connection == nullptr ? 0 : connection->value.get_refusal_status();
}

IanetStatus ianet_http_server_connection_send_continue(IanetHttpServerConnection *connection, IanetError **out_error)
{
  clear(out_error);
  if (connection == nullptr)
    return null_argument("connection", out_error);
  return finish(connection->value.send_continue(), out_error);
}

IanetStatus ianet_http_server_connection_send_head(IanetHttpServerConnection *connection,
                                                   const IanetHttpResponse *response, uint64_t body_size,
                                                   IanetError **out_error)
{
  clear(out_error);
  if (connection == nullptr)
    return null_argument("connection", out_error);
  const auto head = to_cpp(response);
  if (head.is_err())
    return report(head.unwrap_err(), out_error);
  return finish(connection->value.send_head(head.unwrap(), size_of_body(body_size)), out_error);
}

IanetStatus ianet_http_server_connection_respond(IanetHttpServerConnection *connection,
                                                 const IanetHttpResponse *response, const void *body, uint32_t size,
                                                 IanetError **out_error)
{
  clear(out_error);
  if (connection == nullptr)
    return null_argument("connection", out_error);
  if (body == nullptr && size != 0)
    return null_argument("body", out_error);
  const auto head = to_cpp(response);
  if (head.is_err())
    return report(head.unwrap_err(), out_error);
  return finish(connection->value.respond(head.unwrap(), bytes_of(body, size)), out_error);
}

void ianet_http_server_connection_finish(IanetHttpServerConnection *connection)
{
  if (connection != nullptr)
    connection->value.finish();
}

// ---------------------------------------------------------------------------------------------------------------------
// The side of the client

IanetStatus ianet_http_client_connection_create(const IanetHttpLimits *limits,
                                                IanetHttpClientConnection **out_connection, IanetError **out_error)
{
  return create(limits, out_connection, out_error);
}

void ianet_http_client_connection_feed(IanetHttpClientConnection *connection, const void *data, uint32_t size)
{
  feed(connection, data, size);
}

void ianet_http_client_connection_feed_end(IanetHttpClientConnection *connection)
{
  if (connection != nullptr)
    connection->value.feed_end();
}

IanetStatus ianet_http_client_connection_next(IanetHttpClientConnection *connection, IanetHttpEvent **out_event,
                                              IanetError **out_error)
{
  return next(connection, out_event, out_error);
}

IanetStatus ianet_http_client_connection_send_body(IanetHttpClientConnection *connection, const void *data,
                                                   uint32_t size, IanetError **out_error)
{
  return send_body(connection, data, size, out_error);
}

IanetStatus ianet_http_client_connection_finish_body(IanetHttpClientConnection *connection, IanetError **out_error)
{
  return finish_body(connection, out_error);
}

IanetBytes ianet_http_client_connection_get_output(const IanetHttpClientConnection *connection)
{
  return get_output(connection);
}

void ianet_http_client_connection_drop_output(IanetHttpClientConnection *connection, uint32_t size)
{
  drop_output(connection, size);
}

int32_t ianet_http_client_connection_has_room(const IanetHttpClientConnection *connection)
{
  return connection != nullptr && connection->value.has_room();
}

IanetWants ianet_http_client_connection_wants(const IanetHttpClientConnection *connection)
{
  return wants(connection);
}

int32_t ianet_http_client_connection_is_tunnel(const IanetHttpClientConnection *connection)
{
  return connection != nullptr && connection->value.is_tunnel();
}

IanetStatus ianet_http_client_connection_take_unread(IanetHttpClientConnection *connection, IanetBuffer **out_bytes,
                                                     IanetError **out_error)
{
  return take_unread(connection, out_bytes, out_error);
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_http_client_connection_destroy(IanetHttpClientConnection *connection)
{
  capi::destroy_handle(connection);
}

int32_t ianet_http_client_connection_can_send_request(const IanetHttpClientConnection *connection)
{
  return connection != nullptr && connection->value.can_send_request();
}

IanetStatus ianet_http_client_connection_send_head(IanetHttpClientConnection *connection,
                                                   const IanetHttpRequest *request, uint64_t body_size,
                                                   IanetError **out_error)
{
  clear(out_error);
  if (connection == nullptr)
    return null_argument("connection", out_error);
  const auto head = to_cpp_request(request);
  if (head.is_err())
    return report(head.unwrap_err(), out_error);
  return finish(connection->value.send_head(head.unwrap(), size_of_body(body_size)), out_error);
}

IanetStatus ianet_http_client_connection_request(IanetHttpClientConnection *connection, const IanetHttpRequest *request,
                                                 const void *body, uint32_t size, IanetError **out_error)
{
  clear(out_error);
  if (connection == nullptr)
    return null_argument("connection", out_error);
  if (body == nullptr && size != 0)
    return null_argument("body", out_error);
  const auto head = to_cpp_request(request);
  if (head.is_err())
    return report(head.unwrap_err(), out_error);
  return finish(connection->value.request(head.unwrap(), bytes_of(body, size)), out_error);
}

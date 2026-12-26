// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

// The web server and the web client.

#include "common.hpp"

AU_PROFILE(trusted, "the border to C, see common.hpp");

using namespace ianet::c_api;

struct IanetWebRequest
{
  IanetHttpHead head;
  au::Vec<au::u8> body;
  ianet::Endpoint sender;
  bool is_encrypted{false};
  au::String client_name;
};

struct IanetWebResponse
{
  IanetHttpHead head;
  au::Vec<au::u8> body;
};

struct IanetWebServer
{
  ianet::WebServer value;
};

struct IanetWebClient
{
  ianet::WebClient value;
};

namespace
{
  using namespace au;

  struct AU_SEND("ianet.h says that several threads call the function with this pointer")
      AU_TRUSTED("ianet.h says that what the pointer means outlives the server") Callback
  {
    IanetWebHandler function;
    void *user_data;

    auto answer(ianet::WebRequest request) const -> ianet::WebResponse
    {
      const IanetWebRequest in{to_head(std::move(request.head)), std::move(request.body), request.sender,
                               request.is_encrypted, std::move(request.client_name)};
      IanetWebResponse out{to_head(ianet::HttpResponse{.status = 500, .reason = {}, .headers = {}}), {}};
      function(user_data, &in, &out);
      return ianet::WebResponse{std::move(out.head.response), std::move(out.body)};
    }
  };

  auto to_cpp_options(const IanetWebServerOptions *options) -> Result<ianet::WebServerOptions>
  {
    const IanetWebServerOptions in = AU_TRY(read_options(options));
    ianet::WebServerOptions out;
    if (in.at != nullptr)
      out.at = AU_TRY(to_cpp(*in.at));
    out.listen = AU_TRY(to_cpp(in.listen));
    if (in.tls != nullptr)
      out.tls = AU_TRY(to_cpp(in.tls));
    if (in.threads != 0)
      out.threads = in.threads;
    if (in.max_connections != 0)
      out.max_connections = in.max_connections;
    if (in.request_timeout_ms != 0)
      out.request_timeout_ms = in.request_timeout_ms;
    if (in.idle_timeout_ms != 0)
      out.idle_timeout_ms = in.idle_timeout_ms;
    out.limits = AU_TRY(to_cpp(in.limits));
    return out;
  }

  auto to_cpp_options(const IanetWebClientOptions *options) -> Result<ianet::WebClientOptions>
  {
    const IanetWebClientOptions in = AU_TRY(read_options(options));
    ianet::WebClientOptions out;
    out.tls = AU_TRY(to_cpp(in.tls));
    if (in.connect_timeout_ms != 0)
      out.connect_timeout_ms = in.connect_timeout_ms;
    if (in.timeout_ms != 0)
      out.timeout_ms = in.timeout_ms;
    out.limits = AU_TRY(to_cpp(in.limits));
    return out;
  }

  auto put(Result<ianet::WebResponse> &&result, IanetWebResponse **out, IanetError **out_error) -> IanetStatus
  {
    if (result.is_err())
      return report(result.unwrap_err(), out_error);
    ianet::WebResponse response = std::move(result).unwrap();
    *out = capi::make_handle<IanetWebResponse>(
        IanetWebResponse{to_head(std::move(response.head)), std::move(response.body)});
    return IANET_STATUS_OK;
  }

  auto copy(Span<const u8> bytes) -> Vec<u8>
  {
    Vec<u8> out;
    out.resize(bytes.size());
    if (!bytes.empty())
      std::memcpy(out.data(), bytes.data(), bytes.size());
    return out;
  }
} // namespace

// ---------------------------------------------------------------------------------------------------------------------
// Requests and responses

const IanetHttpHead *ianet_web_request_get_head(const IanetWebRequest *request)
{
  return request == nullptr ? nullptr : &request->head;
}

IanetBytes ianet_web_request_get_body(const IanetWebRequest *request)
{
  return request == nullptr ? IanetBytes{nullptr, 0} : show(request->body);
}

IanetEndpoint ianet_web_request_get_sender(const IanetWebRequest *request)
{
  return request == nullptr ? IanetEndpoint{} : to_c(request->sender);
}

int32_t ianet_web_request_is_encrypted(const IanetWebRequest *request)
{
  return request != nullptr && request->is_encrypted;
}

IanetText ianet_web_request_get_client_name(const IanetWebRequest *request)
{
  return request == nullptr ? NO_TEXT : show(request->client_name);
}

const IanetHttpHead *ianet_web_response_get_head(const IanetWebResponse *response)
{
  return response == nullptr ? nullptr : &response->head;
}

IanetBytes ianet_web_response_get_body(const IanetWebResponse *response)
{
  return response == nullptr ? IanetBytes{nullptr, 0} : show(response->body);
}

IanetStatus ianet_web_response_set(IanetWebResponse *response, const IanetHttpResponse *head, const void *body,
                                   uint32_t size, IanetError **out_error)
{
  clear(out_error);
  if (response == nullptr)
    return null_argument("response", out_error);
  if (body == nullptr && size != 0)
    return null_argument("body", out_error);
  auto converted = to_cpp(head);
  if (converted.is_err())
    return report(converted.unwrap_err(), out_error);
  response->head = to_head(std::move(converted).unwrap());
  response->body = copy(bytes_of(body, size));
  return IANET_STATUS_OK;
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_web_response_destroy(IanetWebResponse *response)
{
  capi::destroy_handle(response);
}

// ---------------------------------------------------------------------------------------------------------------------
// Server

IanetStatus ianet_web_server_listen(const IanetWebServerOptions *options, IanetWebHandler handler, void *user_data,
                                    IanetWebServer **out_server, IanetError **out_error)
{
  clear(out_server);
  clear(out_error);
  if (handler == nullptr)
    return null_argument("handler", out_error);
  if (out_server == nullptr)
    return null_argument("out_server", out_error);
  const auto settings = to_cpp_options(options);
  if (settings.is_err())
    return report(settings.unwrap_err(), out_error);
  const Callback callback{handler, user_data};
  auto create_handler = [callback]() -> ianet::WebHandler {
    return [callback](ianet::WebRequest request) -> ianet::WebResponse { return callback.answer(std::move(request)); };
  };
  return hand_over(ianet::WebServer::listen(settings.unwrap(), std::move(create_handler)), out_server, out_error);
}

IanetEndpoint ianet_web_server_get_local_endpoint(const IanetWebServer *server)
{
  return server == nullptr ? IanetEndpoint{} : to_c(server->value.get_local_endpoint());
}

void ianet_web_server_stop(IanetWebServer *server, uint32_t timeout_ms)
{
  if (server != nullptr)
    server->value.stop(timeout_ms);
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_web_server_destroy(IanetWebServer *server)
{
  capi::destroy_handle(server);
}

// ---------------------------------------------------------------------------------------------------------------------
// Client

IanetStatus ianet_web_client_create(const IanetWebClientOptions *options, IanetWebClient **out_client,
                                    IanetError **out_error)
{
  clear(out_client);
  clear(out_error);
  if (out_client == nullptr)
    return null_argument("out_client", out_error);
  const auto settings = to_cpp_options(options);
  if (settings.is_err())
    return report(settings.unwrap_err(), out_error);
  return hand_over(ianet::WebClient::create(settings.unwrap()), out_client, out_error);
}

IanetStatus ianet_web_client_get(const IanetWebClient *client, const char *url, IanetWebResponse **out_response,
                                 IanetError **out_error)
{
  clear(out_response);
  clear(out_error);
  if (client == nullptr)
    return null_argument("client", out_error);
  if (url == nullptr)
    return null_argument("url", out_error);
  if (out_response == nullptr)
    return null_argument("out_response", out_error);
  return put(client->value.get(url), out_response, out_error);
}

IanetStatus ianet_web_client_post(const IanetWebClient *client, const char *url, const char *content_type,
                                  const void *body, uint32_t size, IanetWebResponse **out_response,
                                  IanetError **out_error)
{
  clear(out_response);
  clear(out_error);
  if (client == nullptr)
    return null_argument("client", out_error);
  if (url == nullptr)
    return null_argument("url", out_error);
  if (content_type == nullptr)
    return null_argument("content_type", out_error);
  if (body == nullptr && size != 0)
    return null_argument("body", out_error);
  if (out_response == nullptr)
    return null_argument("out_response", out_error);
  return put(client->value.post(url, content_type, bytes_of(body, size)), out_response, out_error);
}

IanetStatus ianet_web_client_send(const IanetWebClient *client, const char *method, const char *url,
                                  const IanetHttpHeader *headers, uint32_t header_count, const void *body,
                                  uint32_t size, IanetWebResponse **out_response, IanetError **out_error)
{
  clear(out_response);
  clear(out_error);
  if (client == nullptr)
    return null_argument("client", out_error);
  if (method == nullptr)
    return null_argument("method", out_error);
  if (url == nullptr)
    return null_argument("url", out_error);
  if (body == nullptr && size != 0)
    return null_argument("body", out_error);
  if (out_response == nullptr)
    return null_argument("out_response", out_error);
  const auto converted = to_cpp(headers, header_count);
  if (converted.is_err())
    return report(converted.unwrap_err(), out_error);
  return put(client->value.send(method, url, converted.unwrap(), bytes_of(body, size)), out_response, out_error);
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_web_client_destroy(IanetWebClient *client)
{
  capi::destroy_handle(client);
}

// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

// TLS without any socket.

#include "common.hpp"

AU_PROFILE(trusted, "the border to C, see common.hpp");

using namespace ianet::c_api;

struct IanetTlsInfo
{
  ianet::TlsInfo value;
};

namespace ianet::c_api
{
  static_assert(static_cast<i32>(TlsVersion::V12) == IANET_TLS_VERSION_1_2);
  static_assert(static_cast<i32>(TlsVersion::V13) == IANET_TLS_VERSION_1_3);

  namespace
  {
    auto to_list(const char *const *texts, u32 count, StringView name) -> Result<Vec<String>>
    {
      if (texts == nullptr && count != 0)
        return fail(Status::InvalidArgument, "{} is NULL", name);
      Vec<String> out;
      for (u32 i = 0; i < count; ++i)
      {
        if (texts[i] == nullptr)
          return fail(Status::InvalidArgument, "{} has a NULL", name);
        out.push_back(String(texts[i]));
      }
      return out;
    }

    auto to_version(IanetTlsVersion version) -> Result<TlsVersion>
    {
      if (version != IANET_TLS_VERSION_1_2 && version != IANET_TLS_VERSION_1_3)
        return fail(Status::InvalidArgument, "there is no such version of TLS");
      return static_cast<TlsVersion>(version);
    }
  } // namespace

  auto to_cpp(const IanetTlsServerOptions *options) -> Result<TlsServerOptions>
  {
    const IanetTlsServerOptions in = AU_TRY(read_options(options));
    TlsServerOptions out;
    out.certificate.chain_pem = String(text_of(in.certificate_chain_pem));
    out.certificate.key_pem = String(text_of(in.certificate_key_pem));
    out.oldest_version = AU_TRY(to_version(in.oldest_version));
    out.protocols = AU_TRY(to_list(in.protocols, in.protocol_count, "protocols"));
    out.client_roots_pem = String(text_of(in.client_roots_pem));
    out.client_names = AU_TRY(to_list(in.client_names, in.client_name_count, "client_names"));
    if (in.groups != nullptr)
      out.groups = String(in.groups);
    return out;
  }

  auto to_cpp(const IanetTlsClientOptions *options) -> Result<TlsClientOptions>
  {
    const IanetTlsClientOptions in = AU_TRY(read_options(options));
    TlsClientOptions out;
    out.roots_pem = String(text_of(in.roots_pem));
    out.oldest_version = AU_TRY(to_version(in.oldest_version));
    out.protocols = AU_TRY(to_list(in.protocols, in.protocol_count, "protocols"));
    out.certificate.chain_pem = String(text_of(in.certificate_chain_pem));
    out.certificate.key_pem = String(text_of(in.certificate_key_pem));
    out.allows_wildcards = in.refuses_wildcards == 0;
    out.checks_server = in.skips_server_check == 0;
    if (in.groups != nullptr)
      out.groups = String(in.groups);
    return out;
  }
} // namespace ianet::c_api

namespace
{
  using namespace au;

  template<typename Context, typename Options, typename Handle>
  auto create_context(const Options *options, Handle **out_context, IanetError **out_error) -> IanetStatus
  {
    clear(out_context);
    clear(out_error);
    if (out_context == nullptr)
      return null_argument("out_context", out_error);
    const auto settings = to_cpp(options);
    if (settings.is_err())
      return report(settings.unwrap_err(), out_error);
    return hand_over(Context::create(settings.unwrap()), out_context, out_error);
  }

  auto show_info(const IanetTlsInfo *info, String ianet::TlsInfo::*member) -> IanetText
  {
    return info == nullptr ? NO_TEXT : show(info->value.*member);
  }
} // namespace

// ---------------------------------------------------------------------------------------------------------------------
// Contexts

IanetStatus ianet_tls_server_context_create(const IanetTlsServerOptions *options, IanetTlsServerContext **out_context,
                                            IanetError **out_error)
{
  return create_context<ianet::TlsServerContext>(options, out_context, out_error);
}

IanetStatus ianet_tls_server_context_create_session(const IanetTlsServerContext *context, IanetTlsSession **out_session,
                                                    IanetError **out_error)
{
  clear(out_session);
  clear(out_error);
  if (context == nullptr)
    return null_argument("context", out_error);
  if (out_session == nullptr)
    return null_argument("out_session", out_error);
  return hand_over(context->value.create_session(), out_session, out_error);
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_tls_server_context_destroy(IanetTlsServerContext *context)
{
  capi::destroy_handle(context);
}

IanetStatus ianet_tls_client_context_create(const IanetTlsClientOptions *options, IanetTlsClientContext **out_context,
                                            IanetError **out_error)
{
  return create_context<ianet::TlsClientContext>(options, out_context, out_error);
}

IanetStatus ianet_tls_client_context_create_session(const IanetTlsClientContext *context, const char *server_name,
                                                    IanetTlsSession **out_session, IanetError **out_error)
{
  clear(out_session);
  clear(out_error);
  if (context == nullptr)
    return null_argument("context", out_error);
  if (server_name == nullptr)
    return null_argument("server_name", out_error);
  if (out_session == nullptr)
    return null_argument("out_session", out_error);
  return hand_over(context->value.create_session(server_name), out_session, out_error);
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_tls_client_context_destroy(IanetTlsClientContext *context)
{
  capi::destroy_handle(context);
}

// ---------------------------------------------------------------------------------------------------------------------
// Sessions

IanetStatus ianet_tls_session_feed(IanetTlsSession *session, const void *data, uint32_t size, IanetError **out_error)
{
  clear(out_error);
  if (session == nullptr)
    return null_argument("session", out_error);
  if (data == nullptr && size != 0)
    return null_argument("data", out_error);
  return finish(session->value.feed(bytes_of(data, size)), out_error);
}

void ianet_tls_session_feed_end(IanetTlsSession *session)
{
  if (session != nullptr)
    session->value.feed_end();
}

IanetStatus ianet_tls_session_shake_hands(IanetTlsSession *session, int32_t *out_is_ready, IanetError **out_error)
{
  clear(out_is_ready);
  clear(out_error);
  if (session == nullptr)
    return null_argument("session", out_error);
  if (out_is_ready == nullptr)
    return null_argument("out_is_ready", out_error);
  const auto is_ready = session->value.shake_hands();
  if (is_ready.is_err())
    return report(is_ready.unwrap_err(), out_error);
  *out_is_ready = is_ready.unwrap();
  return IANET_STATUS_OK;
}

int32_t ianet_tls_session_is_ready(const IanetTlsSession *session)
{
  return session != nullptr && session->value.is_ready();
}

IanetStatus ianet_tls_session_read(IanetTlsSession *session, void *buffer, uint32_t size, uint32_t *out_size,
                                   int32_t *out_has_come, IanetError **out_error)
{
  clear(out_size);
  clear(out_has_come);
  clear(out_error);
  if (session == nullptr)
    return null_argument("session", out_error);
  if (buffer == nullptr && size != 0)
    return null_argument("buffer", out_error);
  if (out_size == nullptr)
    return null_argument("out_size", out_error);
  if (out_has_come == nullptr)
    return null_argument("out_has_come", out_error);
  const auto got = session->value.read_into(room_of(buffer, size));
  if (got.is_err())
    return report(got.unwrap_err(), out_error);
  *out_has_come = got.unwrap().has_value();
  *out_size = capi::to_count(got.unwrap().value_or(0));
  return IANET_STATUS_OK;
}

IanetStatus ianet_tls_session_write(IanetTlsSession *session, const void *data, uint32_t size, IanetError **out_error)
{
  clear(out_error);
  if (session == nullptr)
    return null_argument("session", out_error);
  if (data == nullptr && size != 0)
    return null_argument("data", out_error);
  return finish(session->value.write(bytes_of(data, size)), out_error);
}

void ianet_tls_session_finish(IanetTlsSession *session)
{
  if (session != nullptr)
    session->value.finish();
}

IanetBytes ianet_tls_session_get_output(const IanetTlsSession *session)
{
  return session == nullptr ? IanetBytes{nullptr, 0} : show(session->value.get_output());
}

void ianet_tls_session_drop_output(IanetTlsSession *session, uint32_t size)
{
  if (session != nullptr)
    session->value.drop_output(size);
}

int32_t ianet_tls_session_has_room(const IanetTlsSession *session)
{
  return session != nullptr && session->value.has_room();
}

IanetWants ianet_tls_session_wants(const IanetTlsSession *session)
{
  return session == nullptr ? IanetWants{} : to_wants(session->value.wants());
}

IanetStatus ianet_tls_session_get_info(const IanetTlsSession *session, IanetTlsInfo **out_info, IanetError **out_error)
{
  clear(out_info);
  clear(out_error);
  if (session == nullptr)
    return null_argument("session", out_error);
  if (out_info == nullptr)
    return null_argument("out_info", out_error);
  return hand_over(session->value.get_info(), out_info, out_error);
}

AU_NEEDS_TRUSTED("the buffer is as large as its size says")

IanetStatus ianet_tls_session_export_key(const IanetTlsSession *session, const char *label, void *buffer, uint32_t size,
                                         IanetError **out_error)
{
  clear(out_error);
  if (session == nullptr)
    return null_argument("session", out_error);
  if (label == nullptr)
    return null_argument("label", out_error);
  if (buffer == nullptr)
    return null_argument("buffer", out_error);
  auto key = session->value.export_key(label, size);
  if (key.is_err())
    return report(key.unwrap_err(), out_error);
  if (!key.unwrap().empty())
    std::memcpy(buffer, key.unwrap().data(), key.unwrap().size());
  ianet::secure_erase(key.unwrap());
  return IANET_STATUS_OK;
}

IanetStatus ianet_tls_session_update_keys(IanetTlsSession *session, IanetError **out_error)
{
  clear(out_error);
  if (session == nullptr)
    return null_argument("session", out_error);
  return finish(session->value.update_keys(), out_error);
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_tls_session_destroy(IanetTlsSession *session)
{
  capi::destroy_handle(session);
}

// ---------------------------------------------------------------------------------------------------------------------
// What both sides agreed on

IanetTlsVersion ianet_tls_info_get_version(const IanetTlsInfo *info)
{
  return info == nullptr ? IANET_TLS_VERSION_1_2 : static_cast<IanetTlsVersion>(info->value.version);
}

IanetText ianet_tls_info_get_cipher(const IanetTlsInfo *info)
{
  return show_info(info, &ianet::TlsInfo::cipher);
}

IanetText ianet_tls_info_get_group(const IanetTlsInfo *info)
{
  return show_info(info, &ianet::TlsInfo::group);
}

IanetText ianet_tls_info_get_protocol(const IanetTlsInfo *info)
{
  return show_info(info, &ianet::TlsInfo::protocol);
}

IanetText ianet_tls_info_get_server_name(const IanetTlsInfo *info)
{
  return show_info(info, &ianet::TlsInfo::server_name);
}

IanetText ianet_tls_info_get_peer_name(const IanetTlsInfo *info)
{
  return show_info(info, &ianet::TlsInfo::peer_name);
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_tls_info_destroy(IanetTlsInfo *info)
{
  capi::destroy_handle(info);
}

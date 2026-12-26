// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

// Status, errors and buffers.

#include "common.hpp"

AU_PROFILE(trusted, "the border to C, see common.hpp");

namespace
{
  using au::Status;
  static_assert(static_cast<au::i32>(Status::Ok) == IANET_STATUS_OK);
  static_assert(static_cast<au::i32>(Status::InvalidArgument) == IANET_STATUS_INVALID_ARGUMENT);
  static_assert(static_cast<au::i32>(Status::OutOfMemory) == IANET_STATUS_OUT_OF_MEMORY);
  static_assert(static_cast<au::i32>(Status::IoError) == IANET_STATUS_IO_ERROR);
  static_assert(static_cast<au::i32>(Status::Unsupported) == IANET_STATUS_UNSUPPORTED);
  static_assert(static_cast<au::i32>(Status::ParseError) == IANET_STATUS_PARSE_ERROR);
  static_assert(static_cast<au::i32>(Status::LimitExceeded) == IANET_STATUS_LIMIT_EXCEEDED);
  static_assert(static_cast<au::i32>(Status::ValidationFailed) == IANET_STATUS_VALIDATION_FAILED);
  static_assert(static_cast<au::i32>(Status::Cancelled) == IANET_STATUS_CANCELLED);
  static_assert(static_cast<au::i32>(Status::Internal) == IANET_STATUS_INTERNAL);
  static_assert(static_cast<au::i32>(Status::NotFound) == IANET_STATUS_NOT_FOUND);
  static_assert(static_cast<au::i32>(Status::Timeout) == IANET_STATUS_TIMEOUT);
  static_assert(static_cast<au::i32>(Status::Closed) == IANET_STATUS_CLOSED);
  static_assert(static_cast<au::i32>(Status::PermissionDenied) == IANET_STATUS_PERMISSION_DENIED);
  static_assert(static_cast<au::i32>(Status::AlreadyExists) == IANET_STATUS_ALREADY_EXISTS);
  static_assert(static_cast<au::i32>(Status::InvalidState) == IANET_STATUS_INVALID_STATE);
  static_assert(static_cast<au::i32>(Status::Failed) == IANET_STATUS_FAILED);
} // namespace

namespace ianet::c_api
{
  auto report(const Error &error, IanetError **out_error) -> IanetStatus
  {
    const Status status = error.status();
    if (out_error != nullptr)
      *out_error = capi::make_handle<IanetError>(
          IanetError{status, error.message.has_value() ? error.message->clone() : error.describe()});
    return static_cast<IanetStatus>(status);
  }

  auto refuse(StringView text, IanetError **out_error) -> IanetStatus
  {
    return report(Error::with_status(Status::InvalidArgument, String(text)), out_error);
  }

  auto null_argument(StringView name, IanetError **out_error) -> IanetStatus
  {
    return report(Error::with_status(Status::InvalidArgument, String::format("{} is NULL", name)), out_error);
  }

  auto make_buffer(Vec<u8> bytes) -> IanetBuffer *
  {
    Vec<u8> copy;
    copy.resize(bytes.size() + 1);
    if (!bytes.empty())
      std::memcpy(copy.data(), bytes.data(), bytes.size());
    secure_erase(bytes);
    return capi::make_handle<IanetBuffer>(std::move(copy));
  }

  auto make_buffer(String text) -> IanetBuffer *
  {
    Vec<u8> copy;
    copy.resize(text.size() + 1);
    std::memcpy(copy.data(), text.data(), text.size());
    secure_erase(Span<u8>(reinterpret_cast<u8 *>(text.data()), text.size()));
    return capi::make_handle<IanetBuffer>(std::move(copy));
  }
} // namespace ianet::c_api

using namespace ianet::c_api;

uint32_t ianet_version(void)
{
  return IANET_HEADER_VERSION;
}

IanetStatus ianet_check_version(uint32_t header_version)
{
  return capi::is_compatible(header_version, IANET_HEADER_VERSION) ? IANET_STATUS_OK : IANET_STATUS_UNSUPPORTED;
}

const char *ianet_status_name(IanetStatus status)
{
  return au::status_name(static_cast<Status>(status));
}

IanetStatus ianet_error_get_status(const IanetError *error)
{
  return error == nullptr ? IANET_STATUS_OK : static_cast<IanetStatus>(error->status);
}

IanetText ianet_error_get_message(const IanetError *error)
{
  return error == nullptr ? NO_TEXT : show(error->message);
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_error_destroy(IanetError *error)
{
  capi::destroy_handle(error);
}

IanetBytes ianet_buffer_get_bytes(const IanetBuffer *buffer)
{
  if (buffer == nullptr)
    return IanetBytes{nullptr, 0};
  return show(au::Span<const au::u8>(buffer->bytes).first(buffer->bytes.size() - 1));
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_buffer_destroy(IanetBuffer *buffer)
{
  if (buffer != nullptr)
    ianet::secure_erase(buffer->bytes);
  capi::destroy_handle(buffer);
}

void ianet_set_panic_hook(IanetPanicHook hook)
{
  au::set_panic_hook(hook);
}

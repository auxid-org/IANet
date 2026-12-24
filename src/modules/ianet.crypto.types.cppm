// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

/**
 * @file ianet.crypto.types.cppm
 * @brief The settings and results of @ref ianet.crypto.
 */

export module ianet.crypto:types;

import ianet;

export namespace ianet::crypto
{
  using namespace au;

  inline constexpr usize MAX_TLS_ERROR_MESSAGE_SIZE = 1024U;
  inline constexpr usize MAX_TLS_CIPHERTEXT_CHUNK_SIZE = 64U * 1024U;
  inline constexpr usize MAX_TLS_BUFFERED_CIPHERTEXT_SIZE = 1024U * 1024U;

  enum class TlsRole
  {
    client,
    server,
  };

  /** @brief Peer-authentication policy applied by the TLS context. */
  enum class TlsPeerVerification
  {
    none,
    certificate,
    certificate_and_identity,
  };

  enum class TlsHandshakeState
  {
    needs_input,
    needs_output,
    complete,
  };

  enum class TlsIoState
  {
    complete,
    needs_input,
    needs_output,
    closed,
  };

  enum class TlsShutdownState
  {
    complete,
    needs_input,
    needs_output,
  };

  /** @brief Whether a local TLS 1.3 key update also asks the peer to update. */
  enum class TlsKeyUpdateRequest
  {
    local_only,
    request_peer,
  };

  struct TlsIoResult
  {
    TlsIoState state{};
    usize size{};
  };

  struct TlsCredentials
  {
    String certificate_file;
    String private_key_file;
    String trust_store_file;
  };

  /** @brief Exact TLS 1.3 group and cipher accepted by a context. */
  struct TlsProfile
  {
    String key_exchange_group;
    String cipher_suite;
  };

  /** @brief How a client matches the server certificate against the expected DNS name.
   *  `exact` accepts only an exact subjectAltName dNSName (the default; keep it for
   *  private PKIs such as IATunnel). `wildcard` additionally accepts a single-label
   *  RFC 6125 wildcard (`*.example.com` for `api.example.com`), which public CAs
   *  issue routinely; partial-label wildcards stay rejected and the Subject CN is
   *  never consulted in either mode. */
  enum class TlsIdentityMatching
  {
    exact,
    wildcard,
  };

  struct TlsContextConfig
  {
    TlsRole role{};
    TlsPeerVerification peer_verification{TlsPeerVerification::certificate_and_identity};
    TlsCredentials credentials;
    TlsProfile profile;
    Vec<String> allowed_peer_names;
    TlsIdentityMatching identity_matching{TlsIdentityMatching::exact};
  };

  struct TlsNegotiatedProfile
  {
    String protocol_version;
    String key_exchange_group;
    String cipher_suite;
    bool peer_verified{};
    bool session_reused{};
    bool early_data_accepted{};
  };
} // namespace ianet::crypto

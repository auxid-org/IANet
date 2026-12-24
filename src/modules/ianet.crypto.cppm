// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

module;

#include <memory>

#include <auxid/macros.hpp>

/**
 * @file ianet.crypto.cppm
 * @brief Provider-neutral, memory-BIO TLS primitives backed by AWS-LC.
 *
 * This API exposes cryptographic transport operations without exposing
 * AWS-LC headers or native handles. Callers own the network transport and
 * feed/drain TLS ciphertext explicitly.
 */

export module ianet.crypto;

export import ianet;
export import :types;

// Only the implementation knows these, because they are made of parts of AWS-LC.
namespace ianet::crypto
{
  struct ContextState;
  struct SessionState;
  struct SealerState;
} // namespace ianet::crypto

export namespace ianet::crypto
{
  using namespace au;

  /// @cond INTERNAL
  struct AU_SEND("its state only has values, and an SSL_CTX, which has a lock") TlsContext_T
  {
    TlsContext_T();
    TlsContext_T(const TlsContext_T &) = delete;
    auto operator=(const TlsContext_T &) -> TlsContext_T & = delete;
    ~TlsContext_T();
    std::unique_ptr<ContextState> state;
    AU_INVARIANT(state != nullptr);
  };

  struct AU_SEND("its state only has values, and an SSL, which one thread at a time may use") TlsSession_T
  {
    TlsSession_T();
    TlsSession_T(const TlsSession_T &) = delete;
    auto operator=(const TlsSession_T &) -> TlsSession_T & = delete;
    ~TlsSession_T();
    std::unique_ptr<SessionState> state;
    AU_INVARIANT(state != nullptr);
  };

  /// @endcond

  using TlsContext = Box<TlsContext_T>;
  using TlsSession = Box<TlsSession_T>;

  [[nodiscard]] auto create_tls_context(const TlsContextConfig &config) -> Result<TlsContext>;
  /** @brief Another handle to the same context, for a second owner. */
  [[nodiscard]] auto share_tls_context(const TlsContext &context) -> Result<TlsContext>;
  [[nodiscard]] auto create_tls_session(TlsContext &context, const String &expected_peer_name = {})
      -> Result<TlsSession>;

  [[nodiscard]] auto tls_handshake_step(TlsSession &session) -> Result<TlsHandshakeState>;
  [[nodiscard]] auto tls_negotiated_profile(TlsSession &session) -> Result<TlsNegotiatedProfile>;
  /** @brief Returns the configured peer identity that matched the authenticated certificate. */
  [[nodiscard]] auto tls_authenticated_peer_identity(const TlsSession &session) -> Result<String>;
  [[nodiscard]] auto tls_write_step(TlsSession &session, Span<const u8> plaintext) -> Result<TlsIoResult>;
  [[nodiscard]] auto tls_read_step(TlsSession &session, Span<u8> plaintext) -> Result<TlsIoResult>;
  [[nodiscard]] auto tls_shutdown_step(TlsSession &session) -> Result<TlsShutdownState>;
  [[nodiscard]] auto tls_key_update_step(TlsSession &session, TlsKeyUpdateRequest request) -> Result<void>;

  [[nodiscard]] auto pending_tls_ciphertext(const TlsSession &session) -> usize;
  [[nodiscard]] auto take_tls_ciphertext(TlsSession &session) -> Result<Vec<u8>>;
  [[nodiscard]] auto provide_tls_ciphertext(TlsSession &session, Span<const u8> ciphertext) -> Result<void>;

  // --- Inner-PSK defense-in-depth layer (iatunnel-v1-inner-psk profile) ------
  //
  // An authenticated-encryption layer applied to packets above a completed,
  // authenticated TLS session. Keys are derived once per connection from
  // HKDF-SHA-256(PSK, TLS-exporter) and are never static; see
  // docs/PROTOCOL.md "Inner-PSK defense-in-depth profile". These primitives
  // hold no sequence state — the caller supplies a per-direction sequence
  // number it owns and serializes.

  /** @brief Required pre-shared-key length in bytes (256-bit). */
  inline constexpr usize INNER_PSK_SIZE = 32U;

  /** @brief AEAD tag bytes added to each sealed message (ChaCha20-Poly1305). */
  inline constexpr usize INNER_SEAL_OVERHEAD_SIZE = 16U;

  /** @brief The direction an endpoint seals in; the other direction is opened. */
  enum class InnerDirection
  {
    client_to_server,
    server_to_client,
  };

  /// @cond INTERNAL
  struct AU_SEND("its state only has keys of its own") InnerSealer_T
  {
    InnerSealer_T();
    InnerSealer_T(const InnerSealer_T &) = delete;
    auto operator=(const InnerSealer_T &) -> InnerSealer_T & = delete;
    ~InnerSealer_T();
    std::unique_ptr<SealerState> state;
    AU_INVARIANT(state != nullptr);
  };

  /// @endcond

  using InnerSealer = Box<InnerSealer_T>;

  /**
   * @brief Derives per-direction ChaCha20-Poly1305 keys from the TLS exporter
   *        and the PSK, returning a sealer bound to this connection.
   * @param session A session whose handshake has completed.
   * @param psk Exactly @ref INNER_PSK_SIZE bytes of high-entropy key material.
   * @param seal_direction The direction this endpoint sends (seals) in.
   * @return A sealer, or an error if the handshake is incomplete, the PSK size
   *         is wrong, or key derivation fails. PSK-derived material never
   *         leaves IANET and is wiped on sealer destruction.
   */
  [[nodiscard]] auto create_inner_sealer(TlsSession &session, Span<const u8> psk, InnerDirection seal_direction)
      -> Result<InnerSealer>;

  /**
   * @brief Seals plaintext with the send key at @p sequence.
   * @return Ciphertext||tag, of size `plaintext.size() + INNER_SEAL_OVERHEAD_SIZE`.
   */
  [[nodiscard]] auto inner_seal(InnerSealer &sealer, u64 sequence, Span<const u8> aad, Span<const u8> plaintext)
      -> Result<Vec<u8>>;

  /**
   * @brief Opens ciphertext||tag with the receive key at @p sequence.
   * @return The recovered plaintext, or a single fixed authentication error
   *         that distinguishes no failure cause and carries no secret data.
   */
  [[nodiscard]] auto inner_open(InnerSealer &sealer, u64 sequence, Span<const u8> aad, Span<const u8> sealed)
      -> Result<Vec<u8>>;

  /** @brief Guaranteed memory wipe (not elided by the optimizer). */
  auto secure_erase(Span<u8> bytes) -> void;
} // namespace ianet::crypto

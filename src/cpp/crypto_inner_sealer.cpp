// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

module;

#include <array>
#include <memory>
#include <ranges>
#include <utility>

#include <auxid/macros.hpp>

module ianet.crypto;

import :ssl;
import :state;

namespace ianet::crypto
{
  namespace
  {
    // ChaCha20-Poly1305: 12-byte nonce, 16-byte tag, 32-byte key.
    constexpr usize NONCE_SIZE = 12;
    constexpr usize KEY_SIZE = 32;
    constexpr usize EXPORTER_SIZE = 64; // The salt of HKDF-Extract.

    // The exporter label is fixed for this profile. Both peers must agree on it, and on the empty context.
    constexpr StringView EXPORTER_LABEL = "EXPORTER-iatunnel-inner-v1";
    constexpr StringView INFO_C2S = "iatunnel inner c2s";
    constexpr StringView INFO_S2C = "iatunnel inner s2c";

    // nonce = 0x00000000 || sequence (big-endian): the high 4 bytes are always zero.
    auto build_nonce(u64 sequence) -> std::array<u8, NONCE_SIZE>
    {
      std::array<u8, NONCE_SIZE> nonce{};
      for (u8 &b : std::views::reverse(nonce))
      {
        b = static_cast<u8>(sequence & 0xFF);
        sequence >>= 8;
      }
      return nonce;
    }
  } // namespace

  InnerSealer_T::InnerSealer_T() : state(std::make_unique<SealerState>())
  {
  }

  InnerSealer_T::~InnerSealer_T() = default;

  auto create_inner_sealer(TlsSession &session, Span<const u8> psk, InnerDirection seal_direction)
      -> Result<InnerSealer>
  {
    if (!session || !session->state->authenticated)
      return fail("inner sealer requires a completed, authenticated TLS session");
    if (psk.size() != INNER_PSK_SIZE)
      return fail("inner PSK must be exactly {} bytes", INNER_PSK_SIZE);

    // Secret material lives only in here and in the AEAD contexts, and is wiped on every way out.
    detail::Secret<EXPORTER_SIZE> exporter;
    detail::Secret<KEY_SIZE> prk;
    detail::Secret<KEY_SIZE> key_c2s;
    detail::Secret<KEY_SIZE> key_s2c;
    if (!detail::export_key(session->state->native, EXPORTER_LABEL, exporter.bytes()))
      return fail("inner sealer key export failed");
    if (!detail::extract_key(psk, exporter.bytes(), prk.bytes()) ||
        !detail::expand_key(prk.bytes(), INFO_C2S, key_c2s.bytes()) ||
        !detail::expand_key(prk.bytes(), INFO_S2C, key_s2c.bytes()))
      return fail("inner sealer key derivation failed");

    const bool client = seal_direction == InnerDirection::client_to_server;
    auto sealer = make_box<InnerSealer_T>();
    SealerState &state = *sealer->state;
    state.seal_key = detail::make_aead(client ? key_c2s.bytes() : key_s2c.bytes());
    state.open_key = detail::make_aead(client ? key_s2c.bytes() : key_c2s.bytes());
    if (!state.seal_key || !state.open_key)
      return fail("inner sealer cipher initialization failed");
    return sealer;
  }

  auto inner_seal(InnerSealer &sealer, u64 sequence, Span<const u8> aad, Span<const u8> plaintext) -> Result<Vec<u8>>
  {
    if (!sealer)
      return fail("inner sealer is not initialized");
    if (plaintext.size() > ~usize{0} - INNER_SEAL_OVERHEAD_SIZE)
      return fail("inner seal plaintext is too large");
    Vec<u8> sealed;
    sealed.resize(plaintext.size() + INNER_SEAL_OVERHEAD_SIZE);
    const auto size = detail::seal(sealer->state->seal_key, build_nonce(sequence), aad, plaintext, sealed);
    if (!size.has_value())
      return fail("inner seal failed");
    sealed.resize(*size);
    return sealed;
  }

  auto inner_open(InnerSealer &sealer, u64 sequence, Span<const u8> aad, Span<const u8> sealed) -> Result<Vec<u8>>
  {
    if (!sealer)
      return fail("inner sealer is not initialized");
    Vec<u8> plaintext;
    if (sealed.size() >= INNER_SEAL_OVERHEAD_SIZE)
    {
      plaintext.resize(sealed.size() - INNER_SEAL_OVERHEAD_SIZE);
      const auto size = detail::open(sealer->state->open_key, build_nonce(sequence), aad, sealed, plaintext);
      if (size.has_value())
      {
        plaintext.resize(*size);
        return plaintext;
      }
      secure_erase(plaintext); // Nothing of it gets out.
    }
    // One fixed error, which never says whether it was tampering, a lost message or another PSK.
    return fail("inner PSK authentication failed");
  }

  auto secure_erase(Span<u8> bytes) -> void
  {
    detail::wipe(bytes);
  }
} // namespace ianet::crypto

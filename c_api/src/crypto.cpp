// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

// Hashes, encryption, signatures and random numbers.

#include "common.hpp"

AU_PROFILE(trusted, "the border to C, see common.hpp");

using namespace ianet::c_api;

struct IanetHasher
{
  ianet::Hasher value;
};

struct IanetCipherKey
{
  ianet::CipherKey value;
};

struct IanetPublicKey
{
  ianet::PublicKey value;
};

struct IanetPrivateKey
{
  ianet::PrivateKey value;
};

namespace
{
  using namespace au;

  static_assert(static_cast<i32>(ianet::HashAlgorithm::Sha256) == IANET_HASH_ALGORITHM_SHA256);
  static_assert(static_cast<i32>(ianet::HashAlgorithm::Sha384) == IANET_HASH_ALGORITHM_SHA384);
  static_assert(static_cast<i32>(ianet::HashAlgorithm::Sha512) == IANET_HASH_ALGORITHM_SHA512);
  static_assert(static_cast<i32>(ianet::CipherAlgorithm::Aes128Gcm) == IANET_CIPHER_ALGORITHM_AES_128_GCM);
  static_assert(static_cast<i32>(ianet::CipherAlgorithm::Aes256Gcm) == IANET_CIPHER_ALGORITHM_AES_256_GCM);
  static_assert(static_cast<i32>(ianet::CipherAlgorithm::ChaCha20Poly1305) == IANET_CIPHER_ALGORITHM_CHACHA20_POLY1305);
  static_assert(static_cast<i32>(ianet::KeyKind::Ed25519) == IANET_KEY_KIND_ED25519);
  static_assert(static_cast<i32>(ianet::KeyKind::EcdsaP256) == IANET_KEY_KIND_ECDSA_P256);
  static_assert(static_cast<i32>(ianet::KeyKind::Rsa) == IANET_KEY_KIND_RSA);
  static_assert(ianet::NONCE_SIZE == IANET_NONCE_SIZE && ianet::SEAL_OVERHEAD == IANET_SEAL_OVERHEAD);

  auto is_hash(IanetHashAlgorithm algorithm) -> bool
  {
    return algorithm >= IANET_HASH_ALGORITHM_SHA256 && algorithm <= IANET_HASH_ALGORITHM_SHA512;
  }

  auto put_hash(const Vec<u8> &hash, void *buffer, uint32_t size, uint32_t *out_size, IanetError **out_error)
      -> IanetStatus
  {
    if (hash.size() > size)
      return report(Error::with_status(Status::LimitExceeded, String("the buffer is too small for the hash")),
                    out_error);
    std::memcpy(buffer, hash.data(), hash.size());
    *out_size = capi::to_count(hash.size());
    return IANET_STATUS_OK;
  }

  // Wipes what it copied, because it is a secret.
  auto put_key(Result<Vec<u8>> &&key, void *buffer, IanetError **out_error) -> IanetStatus
  {
    if (key.is_err())
      return report(key.unwrap_err(), out_error);
    if (!key.unwrap().empty())
      std::memcpy(buffer, key.unwrap().data(), key.unwrap().size());
    ianet::secure_erase(key.unwrap());
    return IANET_STATUS_OK;
  }

  template<typename T> auto put_buffer(Result<T> &&made, IanetBuffer **out, IanetError **out_error) -> IanetStatus
  {
    if (made.is_err())
      return report(made.unwrap_err(), out_error);
    *out = make_buffer(std::move(made).unwrap());
    return IANET_STATUS_OK;
  }
} // namespace

void ianet_secure_erase(void *data, uint32_t size)
{
  if (data != nullptr)
    ianet::secure_erase(room_of(data, size));
}

int32_t ianet_is_equal_in_constant_time(const void *a, uint32_t a_size, const void *b, uint32_t b_size)
{
  if ((a == nullptr && a_size != 0) || (b == nullptr && b_size != 0))
    return 0;
  return ianet::is_equal_in_constant_time(bytes_of(a, a_size), bytes_of(b, b_size));
}

IanetStatus ianet_fill_with_random(void *buffer, uint32_t size, IanetError **out_error)
{
  clear(out_error);
  if (buffer == nullptr && size != 0)
    return null_argument("buffer", out_error);
  ianet::fill_with_random(room_of(buffer, size));
  return IANET_STATUS_OK;
}

// ---------------------------------------------------------------------------------------------------------------------
// Hashes

uint32_t ianet_get_hash_size(IanetHashAlgorithm algorithm)
{
  return is_hash(algorithm) ? capi::to_count(ianet::get_hash_size(static_cast<ianet::HashAlgorithm>(algorithm))) : 0;
}

IanetStatus ianet_hash(IanetHashAlgorithm algorithm, const void *data, uint32_t data_size, void *buffer, uint32_t size,
                       uint32_t *out_size, IanetError **out_error)
{
  clear(out_size);
  clear(out_error);
  if (!is_hash(algorithm))
    return refuse("there is no such hash", out_error);
  if (data == nullptr && data_size != 0)
    return null_argument("data", out_error);
  if (buffer == nullptr)
    return null_argument("buffer", out_error);
  if (out_size == nullptr)
    return null_argument("out_size", out_error);
  return put_hash(ianet::hash(static_cast<ianet::HashAlgorithm>(algorithm), bytes_of(data, data_size)), buffer, size,
                  out_size, out_error);
}

IanetStatus ianet_authenticate(IanetHashAlgorithm algorithm, const void *key, uint32_t key_size, const void *data,
                               uint32_t data_size, void *buffer, uint32_t size, uint32_t *out_size,
                               IanetError **out_error)
{
  clear(out_size);
  clear(out_error);
  if (!is_hash(algorithm))
    return refuse("there is no such hash", out_error);
  if (key == nullptr && key_size != 0)
    return null_argument("key", out_error);
  if (data == nullptr && data_size != 0)
    return null_argument("data", out_error);
  if (buffer == nullptr)
    return null_argument("buffer", out_error);
  if (out_size == nullptr)
    return null_argument("out_size", out_error);
  return put_hash(ianet::authenticate(static_cast<ianet::HashAlgorithm>(algorithm), bytes_of(key, key_size),
                                      bytes_of(data, data_size)),
                  buffer, size, out_size, out_error);
}

IanetStatus ianet_derive_key(IanetHashAlgorithm algorithm, const void *secret, uint32_t secret_size, const void *salt,
                             uint32_t salt_size, const char *info, void *buffer, uint32_t size, IanetError **out_error)
{
  clear(out_error);
  if (!is_hash(algorithm))
    return refuse("there is no such hash", out_error);
  if (secret == nullptr && secret_size != 0)
    return null_argument("secret", out_error);
  if (salt == nullptr && salt_size != 0)
    return null_argument("salt", out_error);
  if (buffer == nullptr)
    return null_argument("buffer", out_error);
  return put_key(ianet::derive_key(static_cast<ianet::HashAlgorithm>(algorithm), bytes_of(secret, secret_size),
                                   bytes_of(salt, salt_size), text_of(info), size),
                 buffer, out_error);
}

IanetStatus ianet_hasher_create(IanetHashAlgorithm algorithm, IanetHasher **out_hasher, IanetError **out_error)
{
  clear(out_hasher);
  clear(out_error);
  if (!is_hash(algorithm))
    return refuse("there is no such hash", out_error);
  if (out_hasher == nullptr)
    return null_argument("out_hasher", out_error);
  return hand_over(ianet::Hasher::create(static_cast<ianet::HashAlgorithm>(algorithm)), out_hasher, out_error);
}

void ianet_hasher_update(IanetHasher *hasher, const void *data, uint32_t size)
{
  if (hasher != nullptr && data != nullptr)
    hasher->value.update(bytes_of(data, size));
}

IanetStatus ianet_hasher_get_hash(const IanetHasher *hasher, void *buffer, uint32_t size, uint32_t *out_size,
                                  IanetError **out_error)
{
  clear(out_size);
  clear(out_error);
  if (hasher == nullptr)
    return null_argument("hasher", out_error);
  if (buffer == nullptr)
    return null_argument("buffer", out_error);
  if (out_size == nullptr)
    return null_argument("out_size", out_error);
  const auto hash = hasher->value.get_hash();
  return hash.is_err() ? report(hash.unwrap_err(), out_error)
                       : put_hash(hash.unwrap(), buffer, size, out_size, out_error);
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_hasher_destroy(IanetHasher *hasher)
{
  capi::destroy_handle(hasher);
}

// ---------------------------------------------------------------------------------------------------------------------
// Encryption

IanetStatus ianet_cipher_key_create(IanetCipherAlgorithm algorithm, const void *key, uint32_t key_size,
                                    IanetCipherKey **out_key, IanetError **out_error)
{
  clear(out_key);
  clear(out_error);
  if (algorithm < IANET_CIPHER_ALGORITHM_AES_128_GCM || algorithm > IANET_CIPHER_ALGORITHM_CHACHA20_POLY1305)
    return refuse("there is no such cipher", out_error);
  if (key == nullptr)
    return null_argument("key", out_error);
  if (out_key == nullptr)
    return null_argument("out_key", out_error);
  return hand_over(ianet::CipherKey::create(static_cast<ianet::CipherAlgorithm>(algorithm), bytes_of(key, key_size)),
                   out_key, out_error);
}

IanetStatus ianet_cipher_key_seal(const IanetCipherKey *key, const void *nonce, const void *plaintext,
                                  uint32_t plaintext_size, const void *extra, uint32_t extra_size,
                                  IanetBuffer **out_sealed, IanetError **out_error)
{
  clear(out_sealed);
  clear(out_error);
  if (key == nullptr)
    return null_argument("key", out_error);
  if (nonce == nullptr)
    return null_argument("nonce", out_error);
  if (plaintext == nullptr && plaintext_size != 0)
    return null_argument("plaintext", out_error);
  if (extra == nullptr && extra_size != 0)
    return null_argument("extra", out_error);
  if (out_sealed == nullptr)
    return null_argument("out_sealed", out_error);
  return put_buffer(key->value.seal(bytes_of(nonce, IANET_NONCE_SIZE), bytes_of(plaintext, plaintext_size),
                                    bytes_of(extra, extra_size)),
                    out_sealed, out_error);
}

IanetStatus ianet_cipher_key_open(const IanetCipherKey *key, const void *nonce, const void *sealed,
                                  uint32_t sealed_size, const void *extra, uint32_t extra_size,
                                  IanetBuffer **out_plaintext, IanetError **out_error)
{
  clear(out_plaintext);
  clear(out_error);
  if (key == nullptr)
    return null_argument("key", out_error);
  if (nonce == nullptr)
    return null_argument("nonce", out_error);
  if (sealed == nullptr && sealed_size != 0)
    return null_argument("sealed", out_error);
  if (extra == nullptr && extra_size != 0)
    return null_argument("extra", out_error);
  if (out_plaintext == nullptr)
    return null_argument("out_plaintext", out_error);
  return put_buffer(
      key->value.open(bytes_of(nonce, IANET_NONCE_SIZE), bytes_of(sealed, sealed_size), bytes_of(extra, extra_size)),
      out_plaintext, out_error);
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_cipher_key_destroy(IanetCipherKey *key)
{
  capi::destroy_handle(key);
}

// ---------------------------------------------------------------------------------------------------------------------
// Signatures

IanetStatus ianet_public_key_parse_pem(const char *text, IanetPublicKey **out_key, IanetError **out_error)
{
  clear(out_key);
  clear(out_error);
  if (text == nullptr)
    return null_argument("text", out_error);
  if (out_key == nullptr)
    return null_argument("out_key", out_error);
  return hand_over(ianet::PublicKey::parse_pem(text), out_key, out_error);
}

IanetStatus ianet_public_key_parse_der(const void *data, uint32_t size, IanetPublicKey **out_key,
                                       IanetError **out_error)
{
  clear(out_key);
  clear(out_error);
  if (data == nullptr)
    return null_argument("data", out_error);
  if (out_key == nullptr)
    return null_argument("out_key", out_error);
  return hand_over(ianet::PublicKey::parse_der(bytes_of(data, size)), out_key, out_error);
}

IanetStatus ianet_public_key_parse_ed25519(const void *data, uint32_t size, IanetPublicKey **out_key,
                                           IanetError **out_error)
{
  clear(out_key);
  clear(out_error);
  if (data == nullptr)
    return null_argument("data", out_error);
  if (out_key == nullptr)
    return null_argument("out_key", out_error);
  return hand_over(ianet::PublicKey::parse_ed25519(bytes_of(data, size)), out_key, out_error);
}

IanetKeyKind ianet_public_key_get_kind(const IanetPublicKey *key)
{
  return key == nullptr ? IANET_KEY_KIND_ED25519 : static_cast<IanetKeyKind>(key->value.get_kind());
}

uint32_t ianet_public_key_get_bits(const IanetPublicKey *key)
{
  return key == nullptr ? 0 : key->value.get_bits();
}

IanetStatus ianet_public_key_to_pem(const IanetPublicKey *key, IanetBuffer **out_pem, IanetError **out_error)
{
  clear(out_pem);
  clear(out_error);
  if (key == nullptr)
    return null_argument("key", out_error);
  if (out_pem == nullptr)
    return null_argument("out_pem", out_error);
  return put_buffer(key->value.to_pem(), out_pem, out_error);
}

int32_t ianet_public_key_is_signed(const IanetPublicKey *key, const void *data, uint32_t data_size,
                                   const void *signature, uint32_t signature_size)
{
  if (key == nullptr || (data == nullptr && data_size != 0) || signature == nullptr)
    return 0;
  return key->value.is_signed(bytes_of(data, data_size), bytes_of(signature, signature_size));
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_public_key_destroy(IanetPublicKey *key)
{
  capi::destroy_handle(key);
}

IanetStatus ianet_private_key_create(IanetKeyKind kind, IanetPrivateKey **out_key, IanetError **out_error)
{
  clear(out_key);
  clear(out_error);
  if (kind < IANET_KEY_KIND_ED25519 || kind > IANET_KEY_KIND_RSA)
    return refuse("there is no such kind of key", out_error);
  if (out_key == nullptr)
    return null_argument("out_key", out_error);
  return hand_over(ianet::PrivateKey::create(static_cast<ianet::KeyKind>(kind)), out_key, out_error);
}

IanetStatus ianet_private_key_parse_pem(const char *text, IanetPrivateKey **out_key, IanetError **out_error)
{
  clear(out_key);
  clear(out_error);
  if (text == nullptr)
    return null_argument("text", out_error);
  if (out_key == nullptr)
    return null_argument("out_key", out_error);
  return hand_over(ianet::PrivateKey::parse_pem(text), out_key, out_error);
}

IanetKeyKind ianet_private_key_get_kind(const IanetPrivateKey *key)
{
  return key == nullptr ? IANET_KEY_KIND_ED25519 : static_cast<IanetKeyKind>(key->value.get_kind());
}

IanetStatus ianet_private_key_get_public_key(const IanetPrivateKey *key, IanetPublicKey **out_key,
                                             IanetError **out_error)
{
  clear(out_key);
  clear(out_error);
  if (key == nullptr)
    return null_argument("key", out_error);
  if (out_key == nullptr)
    return null_argument("out_key", out_error);
  return hand_over(key->value.get_public_key(), out_key, out_error);
}

IanetStatus ianet_private_key_to_pem(const IanetPrivateKey *key, IanetBuffer **out_pem, IanetError **out_error)
{
  clear(out_pem);
  clear(out_error);
  if (key == nullptr)
    return null_argument("key", out_error);
  if (out_pem == nullptr)
    return null_argument("out_pem", out_error);
  return put_buffer(key->value.to_pem(), out_pem, out_error);
}

IanetStatus ianet_private_key_sign(const IanetPrivateKey *key, const void *data, uint32_t size,
                                   IanetBuffer **out_signature, IanetError **out_error)
{
  clear(out_signature);
  clear(out_error);
  if (key == nullptr)
    return null_argument("key", out_error);
  if (data == nullptr && size != 0)
    return null_argument("data", out_error);
  if (out_signature == nullptr)
    return null_argument("out_signature", out_error);
  return put_buffer(key->value.sign(bytes_of(data, size)), out_signature, out_error);
}

AU_NEEDS_TRUSTED("the handle is null, or came from this library and is not used again")

void ianet_private_key_destroy(IanetPrivateKey *key)
{
  capi::destroy_handle(key);
}

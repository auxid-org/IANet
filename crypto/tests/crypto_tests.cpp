// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

#include <array>

#include <auxid/macros.hpp>

import auxid;
import ianet.crypto;

using namespace au;
using namespace ianet;

namespace
{
  // A test is a function that returns Result<void>. The error says what went wrong.

  auto expect(bool right, StringView what) -> Result<void>
  {
    if (!right)
      return fail("{}", what);
    return {};
  }

  template<typename T> auto expect_status(const Result<T> &result, Status status, StringView what) -> Result<void>
  {
    if (result.is_ok())
      return fail("this should have failed: {}", what);
    if (result.unwrap_err().status() != status)
      return fail("{}: expected {}, and got '{}'", what, au::status_name(status), result.unwrap_err().describe());
    return {};
  }

  auto bytes_of(StringView text) -> Vec<u8>
  {
    Vec<u8> out;
    for (const char c : text)
      out.push_back(static_cast<u8>(c));
    return out;
  }

  auto hex(Span<const u8> bytes) -> String
  {
    String out;
    for (const u8 b : bytes)
      out += String::format("{:02x}", b);
    return out;
  }

  auto from_hex(StringView text) -> Vec<u8>
  {
    Vec<u8> out;
    for (usize i = 0; i + 1 < text.size(); i += 2)
    {
      const auto byte = parse_int<u8>(text.substr(i, 2), 16);
      out.push_back(byte.is_ok() ? *byte : u8{0});
    }
    return out;
  }

  auto expect_hex(Span<const u8> got, StringView expected, StringView what) -> Result<void>
  {
    if (hex(got) != expected)
      return fail("{}: got {}", what, hex(got));
    return {};
  }

  auto repeat(u8 byte, usize count) -> Vec<u8>
  {
    Vec<u8> out;
    out.resize(count, byte);
    return out;
  }

  // ---- Hashes, with the values of FIPS 180-4, RFC 4231 and RFC 5869

  auto hashes() -> Result<void>
  {
    const Vec<u8> abc = bytes_of("abc");
    AU_TRY(expect_hex(hash(HashAlgorithm::Sha256, abc),
                      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256"));
    AU_TRY(expect_hex(hash(HashAlgorithm::Sha384, abc),
                      "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
                      "8086072ba1e7cc2358baeca134c825a7",
                      "SHA-384"));
    AU_TRY(expect_hex(hash(HashAlgorithm::Sha512, abc),
                      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                      "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                      "SHA-512"));
    return expect_hex(hash(HashAlgorithm::Sha256, {}),
                      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "nothing");
  }

  auto hash_in_pieces() -> Result<void>
  {
    Hasher hasher = AU_TRY(Hasher::create(HashAlgorithm::Sha256));
    hasher.update(bytes_of("a"));
    const Vec<u8> first = AU_TRY(hasher.get_hash());
    AU_TRY(expect(first == hash(HashAlgorithm::Sha256, bytes_of("a")), "until now"));
    hasher.update({});
    hasher.update(bytes_of("bc"));
    const Vec<u8> second = AU_TRY(hasher.get_hash());
    return expect(second == hash(HashAlgorithm::Sha256, bytes_of("abc")), "all of it");
  }

  auto authentication() -> Result<void>
  {
    AU_TRY(expect_hex(authenticate(HashAlgorithm::Sha256, bytes_of("Jefe"), bytes_of("what do ya want for nothing?")),
                      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", "HMAC"));
    return expect_hex(authenticate(HashAlgorithm::Sha256, {}, {}),
                      "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad", "HMAC of nothing");
  }

  auto derived_keys() -> Result<void>
  {
    String info;
    for (int i = 0xF0; i <= 0xF9; ++i)
      info.push_back(static_cast<char>(static_cast<u8>(i)));
    const Vec<u8> salt = from_hex("000102030405060708090a0b0c");
    AU_TRY(expect_hex(AU_TRY(derive_key(HashAlgorithm::Sha256, repeat(0x0B, 22), salt, info, 42)),
                      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", "HKDF"));
    AU_TRY(expect_status(derive_key(HashAlgorithm::Sha256, {}, salt, info, 32), Status::InvalidArgument, "no secret"));
    return expect_status(derive_key(HashAlgorithm::Sha256, salt, {}, info, 255 * 32 + 1), Status::LimitExceeded,
                         "too much");
  }

  auto comparing() -> Result<void>
  {
    AU_TRY(expect(is_equal_in_constant_time(bytes_of("abc"), bytes_of("abc")), "the same"));
    AU_TRY(expect(!is_equal_in_constant_time(bytes_of("abc"), bytes_of("abd")), "another end"));
    AU_TRY(expect(!is_equal_in_constant_time(bytes_of("abc"), bytes_of("ab")), "another size"));
    return expect(is_equal_in_constant_time({}, {}), "nothing");
  }

  auto random_and_erase() -> Result<void>
  {
    Vec<u8> bytes = create_random_bytes(32);
    AU_TRY(expect(bytes.size() == 32 && bytes != create_random_bytes(32), "never the same"));
    secure_erase(bytes);
    return expect(bytes == repeat(0, 32), "erased");
  }

  // ---- Encryption, with the values of the GCM specification

  auto ciphers() -> Result<void>
  {
    const Vec<u8> nonce = repeat(0, NONCE_SIZE);
    const Vec<u8> zeros = repeat(0, 16);
    const CipherKey small = AU_TRY(CipherKey::create(CipherAlgorithm::Aes128Gcm, repeat(0, 16)));
    AU_TRY(expect_hex(AU_TRY(small.seal(nonce, zeros)),
                      "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf", "AES-128"));
    const CipherKey large = AU_TRY(CipherKey::create(CipherAlgorithm::Aes256Gcm, repeat(0, 32)));
    return expect_hex(AU_TRY(large.seal(nonce, zeros)),
                      "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919", "AES-256");
  }

  auto sealed_data_cannot_change() -> Result<void>
  {
    for (const CipherAlgorithm algorithm : {CipherAlgorithm::Aes256Gcm, CipherAlgorithm::ChaCha20Poly1305})
    {
      const CipherKey key = AU_TRY(CipherKey::create(algorithm, create_random_bytes(32)));
      const Vec<u8> nonce = create_random_bytes(NONCE_SIZE);
      const Vec<u8> text = bytes_of("attack at dawn");
      const Vec<u8> extra = bytes_of("to: all");
      const Vec<u8> sealed = AU_TRY(key.seal(nonce, text, extra));
      AU_TRY(expect(sealed.size() == text.size() + SEAL_OVERHEAD, "the size"));
      AU_TRY(expect(AU_TRY(key.open(nonce, sealed, extra)) == text, "it opens"));
      for (usize i = 0; i < sealed.size(); ++i)
      {
        Vec<u8> changed = sealed;
        changed[i] = static_cast<u8>(changed[i] ^ 1U);
        AU_TRY(expect_status(key.open(nonce, changed, extra), Status::ValidationFailed, "a changed byte"));
      }
      AU_TRY(expect_status(key.open(nonce, sealed), Status::ValidationFailed, "without the extra data"));
      AU_TRY(expect_status(key.open(create_random_bytes(NONCE_SIZE), sealed, extra), Status::ValidationFailed,
                           "another nonce"));
      AU_TRY(expect_status(key.open(nonce, bytes_of("short"), extra), Status::ValidationFailed, "too short"));
      AU_TRY(expect_status(key.seal(bytes_of("short"), text), Status::InvalidArgument, "a wrong nonce"));
      AU_TRY(expect(AU_TRY(key.open(nonce, AU_TRY(key.seal(nonce, {})))).empty(), "nothing"));
    }
    AU_TRY(expect_status(CipherKey::create(CipherAlgorithm::Aes256Gcm, repeat(0, 16)), Status::InvalidArgument,
                         "a key that is too short"));
    return expect_status(CipherKey::create(CipherAlgorithm::Aes256Gcm, {}), Status::InvalidArgument, "no key");
  }

  // ---- Signatures

  auto known_signature() -> Result<void>
  {
    // The second test of RFC 8032, 7.1.
    const PublicKey key =
        AU_TRY(PublicKey::parse_ed25519(from_hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")));
    const Vec<u8> signature = from_hex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                                       "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    AU_TRY(expect(key.is_signed(from_hex("72"), signature), "the right one"));
    AU_TRY(expect(!key.is_signed(from_hex("73"), signature), "another text"));
    return expect_status(PublicKey::parse_ed25519(from_hex("3d40")), Status::ParseError, "too short");
  }

  auto signatures() -> Result<void>
  {
    const Vec<u8> text = bytes_of("a letter");
    for (const KeyKind kind : {KeyKind::Ed25519, KeyKind::EcdsaP256, KeyKind::Rsa})
    {
      const PrivateKey key = AU_TRY(PrivateKey::create(kind));
      const PublicKey open = AU_TRY(key.get_public_key());
      AU_TRY(expect(key.get_kind() == kind && open.get_kind() == kind, "the kind"));
      const Vec<u8> signature = AU_TRY(key.sign(text));
      AU_TRY(expect(open.is_signed(text, signature), "it is signed"));
      AU_TRY(expect(!open.is_signed(bytes_of("a lettes"), signature), "another text"));
      AU_TRY(expect(!open.is_signed(text, {}) && !open.is_signed(text, repeat(0, signature.size())), "no signature"));
      AU_TRY(
          expect(!AU_TRY(AU_TRY(PrivateKey::create(kind)).get_public_key()).is_signed(text, signature), "another key"));

      // Through text and back.
      const PrivateKey again = AU_TRY(PrivateKey::parse_pem(AU_TRY(key.to_pem())));
      const PublicKey open_again = AU_TRY(PublicKey::parse_pem(AU_TRY(open.to_pem())));
      AU_TRY(expect(open_again.is_signed(text, AU_TRY(again.sign(text))), "the same key"));
    }
    return expect(AU_TRY(AU_TRY(PrivateKey::create(KeyKind::Rsa)).get_public_key()).get_bits() == 2048, "2048 bits");
  }

  auto keys_that_are_none() -> Result<void>
  {
    const PrivateKey key = AU_TRY(PrivateKey::create(KeyKind::Ed25519));
    const String secret = AU_TRY(key.to_pem());
    const PublicKey open = AU_TRY(key.get_public_key());
    const String text = AU_TRY(open.to_pem());
    AU_TRY(expect_status(PrivateKey::parse_pem(text), Status::ParseError, "a public key is no private one"));
    AU_TRY(expect_status(PublicKey::parse_pem(secret), Status::ParseError, "a private key is no public one"));
    AU_TRY(expect_status(PrivateKey::parse_pem(""), Status::ParseError, "nothing"));
    AU_TRY(expect_status(PrivateKey::parse_pem("hello"), Status::ParseError, "no key"));
    AU_TRY(expect_status(PublicKey::parse_der({}), Status::ParseError, "no bytes"));
    AU_TRY(expect_status(PublicKey::parse_der(bytes_of("hello")), Status::ParseError, "other bytes"));
    // It must not ask for the password on the terminal.
    return expect_status(PrivateKey::parse_pem("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
                                               "MIGbMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAcBAgAAAAAAAAAAAICCAAw\n"
                                               "-----END ENCRYPTED PRIVATE KEY-----\n"),
                         Status::ParseError, "a password");
  }

  struct Test
  {
    StringView AU_IN(static) name;
    auto (*run)() -> Result<void>;
  };

  constexpr std::array TESTS{
      Test{"hashes", hashes},
      Test{"a hash in pieces", hash_in_pieces},
      Test{"authentication", authentication},
      Test{"derived keys", derived_keys},
      Test{"comparing", comparing},
      Test{"random and erase", random_and_erase},
      Test{"ciphers", ciphers},
      Test{"sealed data cannot change", sealed_data_cannot_change},
      Test{"a known signature", known_signature},
      Test{"signatures", signatures},
      Test{"keys that are none", keys_that_are_none},
  };
} // namespace

auto main() -> int
{
  // SAFETY: the first thing that the main thread does, and it lives until the end.
  AU_UNSAFE auxid::MainThreadGuard _main_thread_guard;
  int failed = 0;
  for (const Test &one : TESTS)
  {
    if (one.run == nullptr)
      continue;
    const auto result = one.run();
    if (result.is_ok())
      continue;
    ++failed;
    auxid::get_thread_logger().error("{}: {}", one.name, result.unwrap_err().describe());
  }
  auxid::get_thread_logger().info("{} tests, {} failed", TESTS.size(), failed);
  return failed == 0 ? 0 : 1;
}

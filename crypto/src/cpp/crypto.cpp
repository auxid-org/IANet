// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

module;

#include <auxid/macros.hpp>

#include <openssl/aead.h>
#include <openssl/bio.h>
#include <openssl/bytestring.h>
#include <openssl/digest.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>
#include <openssl/hmac.h>
#include <openssl/mem.h>
#include <openssl/nid.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#include <climits>
#include <utility>

module ianet.crypto;

AU_PROFILE(trusted,
           "each function is a few calls of AWS-LC, with pointers that go with their sizes, and one owner each");

namespace ianet
{
  namespace
  {
    /** @brief Owns something that AWS-LC made, and frees it once. */
    template<typename T, void (*FREE)(T *)>
    class AU_TRUSTED("the pointer is null, or this object is its only owner") Owned
    {
  public:
      Owned() = default;

      explicit Owned(T *owned) : m_owned(owned)
      {
      }

      Owned(const Owned &) = delete;
      auto operator=(const Owned &) -> Owned & = delete;

      Owned(Owned &&other) noexcept : m_owned(std::exchange(other.m_owned, nullptr))
      {
      }

      auto operator=(Owned &&other) noexcept -> Owned &
      {
        std::swap(m_owned, other.m_owned);
        return *this;
      }

      ~Owned()
      {
        if (m_owned != nullptr)
          FREE(m_owned);
      }

      [[nodiscard]] auto get() const -> T *
      {
        return m_owned;
      }

  private:
      T *m_owned{nullptr};
    };

    auto free_bio(BIO *bio) -> void
    {
      BIO_free(bio);
    }

    using HashContext = Owned<EVP_MD_CTX, EVP_MD_CTX_free>;
    using CipherContext = Owned<EVP_AEAD_CTX, EVP_AEAD_CTX_free>;
    using Key = Owned<EVP_PKEY, EVP_PKEY_free>;
    using KeyContext = Owned<EVP_PKEY_CTX, EVP_PKEY_CTX_free>;
    using Memory = Owned<BIO, free_bio>;

    // Smaller keys can be broken today. DKIM still has some of this size.
    constexpr u32 FEWEST_RSA_BITS = 1024;

    /** @brief The error, without what the library says about it. That goes away, so that nobody finds it later. */
    auto refuse(Status status, StringView text) -> Error
    {
      ERR_clear_error();
      return Error::with_status(status, String(text));
    }

    auto digest_of(HashAlgorithm algorithm) -> const EVP_MD *
    {
      switch (algorithm)
      {
      case HashAlgorithm::Sha384:
        return EVP_sha384();
      case HashAlgorithm::Sha512:
        return EVP_sha512();
      case HashAlgorithm::Sha256:
        break;
      }
      return EVP_sha256();
    }

    auto cipher_of(CipherAlgorithm algorithm) -> const EVP_AEAD *
    {
      switch (algorithm)
      {
      case CipherAlgorithm::Aes128Gcm:
        return EVP_aead_aes_128_gcm();
      case CipherAlgorithm::Aes256Gcm:
        return EVP_aead_aes_256_gcm();
      case CipherAlgorithm::ChaCha20Poly1305:
        break;
      }
      return EVP_aead_chacha20_poly1305();
    }

    /** @brief What kind of key it is. Empty for all that this module does not know, or that is too weak. */
    auto kind_of(const Key &key) -> Option<KeyKind>
    {
      switch (EVP_PKEY_id(key.get()))
      {
      case EVP_PKEY_ED25519:
        return KeyKind::Ed25519;
      case EVP_PKEY_EC: {
        const EC_KEY *curve = EVP_PKEY_get0_EC_KEY(key.get());
        if (curve != nullptr && EC_GROUP_get_curve_name(EC_KEY_get0_group(curve)) == NID_X9_62_prime256v1)
          return KeyKind::EcdsaP256;
        return {};
      }
      case EVP_PKEY_RSA:
        if (EVP_PKEY_bits(key.get()) >= static_cast<int>(FEWEST_RSA_BITS))
          return KeyKind::Rsa;
        return {};
      default:
        return {};
      }
    }

    /** @brief Ed25519 hashes by itself. */
    auto signs_with(KeyKind kind) -> const EVP_MD *
    {
      return kind == KeyKind::Ed25519 ? nullptr : EVP_sha256();
    }

    auto read_only(StringView text) -> Memory
    {
      if (text.empty() || text.size() > static_cast<usize>(INT_MAX))
        return {};
      return Memory(BIO_new_mem_buf(text.data(), static_cast<ossl_ssize_t>(text.size())));
    }

    auto take_text(const Memory &memory) -> String
    {
      const uint8_t *data = nullptr;
      size_t size = 0;
      if (BIO_mem_contents(memory.get(), &data, &size) != 1)
        return String();
      return String(reinterpret_cast<const char *>(data), size);
    }

    // Without this, the library would ask for a password on the terminal.
    auto no_password(char *, int, int, void *) -> int
    {
      return -1;
    }
  } // namespace

  // -------------------------------------------------------------------------------------------------------------------
  // Bytes

  auto secure_erase(Span<u8> bytes) -> void
  {
    if (!bytes.empty())
      OPENSSL_cleanse(bytes.data(), bytes.size());
  }

  auto is_equal_in_constant_time(Span<const u8> a, Span<const u8> b) -> bool
  {
    return a.size() == b.size() && (a.empty() || CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0);
  }

  auto fill_with_random(Span<u8> bytes) -> void
  {
    // AWS-LC ends the program if it has no random numbers. That is better than a key that others can guess.
    if (!bytes.empty() && RAND_bytes(bytes.data(), bytes.size()) != 1)
      panic("there are no random numbers");
  }

  auto create_random_bytes(usize size) -> Vec<u8>
  {
    Vec<u8> out;
    out.resize(size);
    fill_with_random(out);
    return out;
  }

  // -------------------------------------------------------------------------------------------------------------------
  // Hashes

  auto get_hash_size(HashAlgorithm algorithm) -> usize
  {
    return EVP_MD_size(digest_of(algorithm));
  }

  auto hash(HashAlgorithm algorithm, Span<const u8> data) -> Vec<u8>
  {
    Vec<u8> out;
    out.resize(get_hash_size(algorithm));
    unsigned size = 0;
    if (EVP_Digest(data.data(), data.size(), out.data(), &size, digest_of(algorithm), nullptr) != 1 ||
        size != out.size())
      panic("a hash cannot be made"); // Only without memory.
    return out;
  }

  auto authenticate(HashAlgorithm algorithm, Span<const u8> key, Span<const u8> data) -> Vec<u8>
  {
    Vec<u8> out;
    out.resize(get_hash_size(algorithm));
    unsigned size = 0;
    // A null pointer would mean the key of the last time.
    static constexpr u8 NOTHING = 0;
    if (HMAC(digest_of(algorithm), key.empty() ? &NOTHING : key.data(), key.size(), data.data(), data.size(),
             out.data(), &size) == nullptr ||
        size != out.size())
      panic("a hash cannot be made");
    return out;
  }

  auto derive_key(HashAlgorithm algorithm, Span<const u8> secret, Span<const u8> salt, StringView info, usize size)
      -> Result<Vec<u8>>
  {
    if (secret.empty() || size == 0)
      return fail(Status::InvalidArgument, "a key needs a secret and a size");
    if (size > 255 * get_hash_size(algorithm))
      return fail(Status::LimitExceeded, "HKDF cannot make {} bytes with this hash", size);
    Vec<u8> out;
    out.resize(size);
    if (HKDF(out.data(), out.size(), digest_of(algorithm), secret.data(), secret.size(), salt.data(), salt.size(),
             reinterpret_cast<const uint8_t *>(info.data()), info.size()) != 1)
      return fail(refuse(Status::Internal, "a key cannot be derived"));
    return out;
  }

  struct Hasher::State
  {
    HashContext context;
    HashAlgorithm algorithm{};
  };

  Hasher::Hasher(State state) : m_state(make_box<State>(std::move(state)))
  {
  }

  Hasher::Hasher(Hasher &&other) noexcept = default;
  auto Hasher::operator=(Hasher &&other) noexcept -> Hasher & = default;
  Hasher::~Hasher() = default;

  auto Hasher::create(HashAlgorithm algorithm) -> Result<Hasher>
  {
    State state{HashContext(EVP_MD_CTX_new()), algorithm};
    if (state.context.get() == nullptr || EVP_DigestInit_ex(state.context.get(), digest_of(algorithm), nullptr) != 1)
      return fail(refuse(Status::OutOfMemory, "a hash cannot be started"));
    return Hasher(std::move(state));
  }

  auto Hasher::update(Span<const u8> data) -> void
  {
    if (!data.empty() && EVP_DigestUpdate(m_state->context.get(), data.data(), data.size()) != 1)
      panic("a hash cannot go on");
  }

  auto Hasher::get_hash() const -> Result<Vec<u8>>
  {
    // The end changes the state, so it is that of a copy.
    const HashContext copy(EVP_MD_CTX_new());
    Vec<u8> out;
    out.resize(get_hash_size(m_state->algorithm));
    unsigned size = 0;
    if (copy.get() == nullptr || EVP_MD_CTX_copy_ex(copy.get(), m_state->context.get()) != 1 ||
        EVP_DigestFinal_ex(copy.get(), out.data(), &size) != 1 || size != out.size())
      return fail(refuse(Status::OutOfMemory, "a hash cannot be finished"));
    return out;
  }

  // -------------------------------------------------------------------------------------------------------------------
  // Encryption

  struct CipherKey::State
  {
    CipherContext context;
  };

  CipherKey::CipherKey(State state) : m_state(make_box<State>(std::move(state)))
  {
  }

  CipherKey::CipherKey(CipherKey &&other) noexcept = default;
  auto CipherKey::operator=(CipherKey &&other) noexcept -> CipherKey & = default;
  CipherKey::~CipherKey() = default;

  auto CipherKey::create(CipherAlgorithm algorithm, Span<const u8> key) -> Result<CipherKey>
  {
    const EVP_AEAD *cipher = cipher_of(algorithm);
    if (key.size() != EVP_AEAD_key_length(cipher))
      return fail(Status::InvalidArgument, "this cipher needs a key of {} bytes, and not {}",
                  EVP_AEAD_key_length(cipher), key.size());
    State state{CipherContext(EVP_AEAD_CTX_new(cipher, key.data(), key.size(), SEAL_OVERHEAD))};
    if (state.context.get() == nullptr)
      return fail(refuse(Status::OutOfMemory, "a key cannot be made"));
    return CipherKey(std::move(state));
  }

  auto CipherKey::seal(Span<const u8> nonce, Span<const u8> plaintext, Span<const u8> extra) const -> Result<Vec<u8>>
  {
    if (nonce.size() != NONCE_SIZE)
      return fail(Status::InvalidArgument, "a nonce has {} bytes, and not {}", NONCE_SIZE, nonce.size());
    Vec<u8> out;
    out.resize(plaintext.size() + SEAL_OVERHEAD);
    size_t size = 0;
    if (EVP_AEAD_CTX_seal(m_state->context.get(), out.data(), &size, out.size(), nonce.data(), nonce.size(),
                          plaintext.data(), plaintext.size(), extra.data(), extra.size()) != 1)
      return fail(refuse(Status::LimitExceeded, "this is too much for one message"));
    out.resize(size);
    return out;
  }

  auto CipherKey::open(Span<const u8> nonce, Span<const u8> sealed, Span<const u8> extra) const -> Result<Vec<u8>>
  {
    if (nonce.size() != NONCE_SIZE)
      return fail(Status::InvalidArgument, "a nonce has {} bytes, and not {}", NONCE_SIZE, nonce.size());
    if (sealed.size() < SEAL_OVERHEAD)
      return fail(Status::ValidationFailed, "this was not sealed with this key, or somebody changed it");
    Vec<u8> out;
    out.resize(sealed.size());
    size_t size = 0;
    if (EVP_AEAD_CTX_open(m_state->context.get(), out.data(), &size, out.size(), nonce.data(), nonce.size(),
                          sealed.data(), sealed.size(), extra.data(), extra.size()) != 1)
      return fail(refuse(Status::ValidationFailed, "this was not sealed with this key, or somebody changed it"));
    out.resize(size);
    return out;
  }

  // -------------------------------------------------------------------------------------------------------------------
  // Signatures

  struct PublicKey::State
  {
    Key key;
    KeyKind kind{};
  };

  struct PrivateKey::State
  {
    Key key;
    KeyKind kind{};
  };

  PublicKey::PublicKey(State state) : m_state(make_box<State>(std::move(state)))
  {
  }

  PublicKey::PublicKey(PublicKey &&other) noexcept = default;
  auto PublicKey::operator=(PublicKey &&other) noexcept -> PublicKey & = default;
  PublicKey::~PublicKey() = default;

  auto PublicKey::parse_pem(StringView text) -> Result<PublicKey>
  {
    const Memory memory = read_only(text);
    Key key(memory.get() == nullptr ? nullptr : PEM_read_bio_PUBKEY(memory.get(), nullptr, no_password, nullptr));
    if (key.get() == nullptr)
      return fail(refuse(Status::ParseError, "this is no public key"));
    const Option<KeyKind> kind = kind_of(key);
    if (!kind.has_value())
      return fail(refuse(Status::Unsupported, "this kind of key is not supported"));
    return PublicKey(State{std::move(key), *kind});
  }

  auto PublicKey::parse_der(Span<const u8> bytes) -> Result<PublicKey>
  {
    CBS input;
    CBS_init(&input, bytes.data(), bytes.size());
    Key key(bytes.empty() ? nullptr : EVP_parse_public_key(&input));
    if (key.get() == nullptr || CBS_len(&input) != 0)
      return fail(refuse(Status::ParseError, "this is no public key"));
    const Option<KeyKind> kind = kind_of(key);
    if (!kind.has_value())
      return fail(refuse(Status::Unsupported, "this kind of key is not supported"));
    return PublicKey(State{std::move(key), *kind});
  }

  auto PublicKey::parse_ed25519(Span<const u8> bytes) -> Result<PublicKey>
  {
    constexpr usize SIZE = 32;
    if (bytes.size() != SIZE)
      return fail(Status::ParseError, "a key for Ed25519 has {} bytes, and not {}", SIZE, bytes.size());
    Key key(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, bytes.data(), bytes.size()));
    if (key.get() == nullptr)
      return fail(refuse(Status::ParseError, "this is no public key"));
    return PublicKey(State{std::move(key), KeyKind::Ed25519});
  }

  auto PublicKey::get_kind() const -> KeyKind
  {
    return m_state->kind;
  }

  auto PublicKey::get_bits() const -> u32
  {
    return static_cast<u32>(EVP_PKEY_bits(m_state->key.get()));
  }

  auto PublicKey::to_pem() const -> Result<String>
  {
    const Memory memory(BIO_new(BIO_s_mem()));
    if (memory.get() == nullptr || PEM_write_bio_PUBKEY(memory.get(), m_state->key.get()) != 1)
      return fail(refuse(Status::Internal, "a key cannot be written"));
    return take_text(memory);
  }

  auto PublicKey::is_signed(Span<const u8> data, Span<const u8> signature) const -> bool
  {
    const HashContext context(EVP_MD_CTX_new());
    const bool is_right =
        context.get() != nullptr && !signature.empty() &&
        EVP_DigestVerifyInit(context.get(), nullptr, signs_with(m_state->kind), nullptr, m_state->key.get()) == 1 &&
        EVP_DigestVerify(context.get(), signature.data(), signature.size(), data.data(), data.size()) == 1;
    ERR_clear_error();
    return is_right;
  }

  PrivateKey::PrivateKey(State state) : m_state(make_box<State>(std::move(state)))
  {
  }

  PrivateKey::PrivateKey(PrivateKey &&other) noexcept = default;
  auto PrivateKey::operator=(PrivateKey &&other) noexcept -> PrivateKey & = default;
  PrivateKey::~PrivateKey() = default;

  auto PrivateKey::create(KeyKind kind) -> Result<PrivateKey>
  {
    constexpr int NEW_RSA_BITS = 2048;
    const int id = kind == KeyKind::Ed25519 ? EVP_PKEY_ED25519 : kind == KeyKind::Rsa ? EVP_PKEY_RSA : EVP_PKEY_EC;
    const KeyContext context(EVP_PKEY_CTX_new_id(id, nullptr));
    EVP_PKEY *made = nullptr;
    const bool is_ready =
        context.get() != nullptr && EVP_PKEY_keygen_init(context.get()) == 1 &&
        (kind != KeyKind::Rsa || EVP_PKEY_CTX_set_rsa_keygen_bits(context.get(), NEW_RSA_BITS) == 1) &&
        (kind != KeyKind::EcdsaP256 ||
         EVP_PKEY_CTX_set_ec_paramgen_curve_nid(context.get(), NID_X9_62_prime256v1) == 1) &&
        EVP_PKEY_keygen(context.get(), &made) == 1;
    Key key(made);
    if (!is_ready || key.get() == nullptr)
      return fail(refuse(Status::Internal, "a key cannot be made"));
    return PrivateKey(State{std::move(key), kind});
  }

  auto PrivateKey::parse_pem(StringView text) -> Result<PrivateKey>
  {
    const Memory memory = read_only(text);
    Key key(memory.get() == nullptr ? nullptr : PEM_read_bio_PrivateKey(memory.get(), nullptr, no_password, nullptr));
    if (key.get() == nullptr)
      return fail(refuse(Status::ParseError, "this is no private key, or it has a password"));
    const Option<KeyKind> kind = kind_of(key);
    if (!kind.has_value())
      return fail(refuse(Status::Unsupported, "this kind of key is not supported"));
    return PrivateKey(State{std::move(key), *kind});
  }

  auto PrivateKey::get_kind() const -> KeyKind
  {
    return m_state->kind;
  }

  auto PrivateKey::get_public_key() const -> Result<PublicKey>
  {
    // Over its bytes, so that the new key does not hold the private part.
    uint8_t *bytes = nullptr;
    size_t size = 0;
    CBB writer;
    const bool is_written = CBB_init(&writer, 0) == 1 && EVP_marshal_public_key(&writer, m_state->key.get()) == 1 &&
                            CBB_finish(&writer, &bytes, &size) == 1;
    if (!is_written)
    {
      CBB_cleanup(&writer);
      return fail(refuse(Status::Internal, "the public key cannot be made"));
    }
    auto key = PublicKey::parse_der(Span<const u8>(bytes, size));
    OPENSSL_free(bytes);
    return key;
  }

  auto PrivateKey::to_pem() const -> Result<String>
  {
    const Memory memory(BIO_new(BIO_s_mem()));
    if (memory.get() == nullptr ||
        PEM_write_bio_PKCS8PrivateKey(memory.get(), m_state->key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1)
      return fail(refuse(Status::Internal, "a key cannot be written"));
    return take_text(memory);
  }

  auto PrivateKey::sign(Span<const u8> data) const -> Result<Vec<u8>>
  {
    const HashContext context(EVP_MD_CTX_new());
    size_t size = 0;
    Vec<u8> out;
    if (context.get() == nullptr ||
        EVP_DigestSignInit(context.get(), nullptr, signs_with(m_state->kind), nullptr, m_state->key.get()) != 1 ||
        EVP_DigestSign(context.get(), nullptr, &size, data.data(), data.size()) != 1)
      return fail(refuse(Status::Internal, "this cannot be signed"));
    out.resize(size);
    if (EVP_DigestSign(context.get(), out.data(), &size, data.data(), data.size()) != 1)
      return fail(refuse(Status::Internal, "this cannot be signed"));
    out.resize(size);
    return out;
  }
} // namespace ianet

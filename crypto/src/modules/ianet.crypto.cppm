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

/**
 * @file ianet.crypto.cppm
 * @brief Hashes, message authentication, encryption, signatures and random numbers, all from AWS-LC.
 *
 * @module ianet.crypto
 *
 * Whatever holds a key wipes it at its end. A key that you give or get as bytes is yours to wipe: see secure_erase().
 * No error says why something could not be opened, because that can help an attacker.
 */

export module ianet.crypto;

export import auxid;

export namespace ianet
{
  using namespace au;

  // -------------------------------------------------------------------------------------------------------------------
  // Bytes

  /** @brief Overwrites secrets. The compiler does not leave it out. */
  auto secure_erase(Span<u8> bytes) -> void;
  /** @brief Compares without telling, by the time it takes, where the first difference is. */
  [[nodiscard]] auto is_equal_in_constant_time(Span<const u8> a, Span<const u8> b) -> bool;
  /** @brief Random numbers that nobody can guess, so also fine for keys. */
  auto fill_with_random(Span<u8> bytes) -> void;
  [[nodiscard]] auto create_random_bytes(usize size) -> Vec<u8>;

  // -------------------------------------------------------------------------------------------------------------------
  // Hashes

  enum class HashAlgorithm
  {
    Sha256,
    Sha384,
    Sha512,
  };

  /** @brief The size of a hash in bytes. */
  [[nodiscard]] auto get_hash_size(HashAlgorithm algorithm) -> usize;
  [[nodiscard]] auto hash(HashAlgorithm algorithm, Span<const u8> data) -> Vec<u8>;
  /** @brief HMAC: a hash that only somebody with the key can make. Compare it with is_equal_in_constant_time(). */
  [[nodiscard]] auto authenticate(HashAlgorithm algorithm, Span<const u8> key, Span<const u8> data) -> Vec<u8>;
  /**
   * @brief HKDF: makes keys out of a secret that has enough randomness. Not for passwords.
   * @param info What the key is for. Another text gives another key.
   */
  [[nodiscard]] auto derive_key(HashAlgorithm algorithm, Span<const u8> secret, Span<const u8> salt, StringView info,
                                usize size) -> Result<Vec<u8>>;

  /** @brief A hash of data that comes in pieces. For one thread at a time. */
  class AU_SEND("its state is only memory") Hasher
  {
public:
    [[nodiscard]] static auto create(HashAlgorithm algorithm) -> Result<Hasher>;

    Hasher(const Hasher &) = delete;
    auto operator=(const Hasher &) -> Hasher & = delete;
    Hasher(Hasher &&other) noexcept;
    auto operator=(Hasher &&other) noexcept -> Hasher &;
    ~Hasher();

    auto update(Span<const u8> data) -> void;
    /** @brief The hash of everything until now. More can follow. */
    [[nodiscard]] auto get_hash() const -> Result<Vec<u8>>;

private:
    struct State;
    explicit Hasher(State state);

    Box<State> m_state;
    AU_INVARIANT(m_state != nullptr);
  };

  // -------------------------------------------------------------------------------------------------------------------
  // Encryption

  enum class CipherAlgorithm
  {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
  };

  /** @brief The size of a nonce, for every algorithm here. */
  inline constexpr usize NONCE_SIZE = 12;
  /** @brief How much longer the encrypted data is. */
  inline constexpr usize SEAL_OVERHEAD = 16;

  /**
   * @brief A key that encrypts, and notices every change (AEAD).
   *
   * Never use a nonce twice with the same key: then others can read the data and make their own. A counter is fine.
   */
  class AU_SEND("its state is only memory")
      AU_SYNC("sealing and opening only read the key, and AWS-LC lets several threads do that") CipherKey
  {
public:
    /** @param key 16 bytes for Aes128Gcm, and 32 for the others. */
    [[nodiscard]] static auto create(CipherAlgorithm algorithm, Span<const u8> key) -> Result<CipherKey>;

    CipherKey(const CipherKey &) = delete;
    auto operator=(const CipherKey &) -> CipherKey & = delete;
    CipherKey(CipherKey &&other) noexcept;
    auto operator=(CipherKey &&other) noexcept -> CipherKey &;
    ~CipherKey();

    /**
     * @brief Encrypts.
     * @param extra Goes over the line in the open, but opening fails if somebody changed it.
     */
    [[nodiscard]] auto seal(Span<const u8> nonce, Span<const u8> plaintext, Span<const u8> extra = {}) const
        -> Result<Vec<u8>>;
    /** @brief Decrypts. The error is Status::ValidationFailed if anything is not as it was sealed. */
    [[nodiscard]] auto open(Span<const u8> nonce, Span<const u8> sealed, Span<const u8> extra = {}) const
        -> Result<Vec<u8>>;

private:
    struct State;
    explicit CipherKey(State state);

    Box<State> m_state;
    AU_INVARIANT(m_state != nullptr);
  };

  // -------------------------------------------------------------------------------------------------------------------
  // Signatures

  enum class KeyKind
  {
    Ed25519,
    EcdsaP256, ///< Signs a SHA-256. The signature is in DER.
    Rsa,       ///< Signs a SHA-256 with the padding of PKCS #1 v1.5, as DKIM and many others do.
  };

  /** @brief Checks signatures. */
  class AU_SEND("its state is only memory")
      AU_SYNC("checking only reads the key, and AWS-LC lets several threads do that") PublicKey
  {
public:
    /** @brief Reads "-----BEGIN PUBLIC KEY-----". */
    [[nodiscard]] static auto parse_pem(StringView text) -> Result<PublicKey>;
    /** @brief Reads the same without the text around it (SubjectPublicKeyInfo), as in the DNS entries of DKIM. */
    [[nodiscard]] static auto parse_der(Span<const u8> bytes) -> Result<PublicKey>;
    /** @brief Reads the 32 bytes of a key for Ed25519. */
    [[nodiscard]] static auto parse_ed25519(Span<const u8> bytes) -> Result<PublicKey>;

    PublicKey(const PublicKey &) = delete;
    auto operator=(const PublicKey &) -> PublicKey & = delete;
    PublicKey(PublicKey &&other) noexcept;
    auto operator=(PublicKey &&other) noexcept -> PublicKey &;
    ~PublicKey();

    [[nodiscard]] auto get_kind() const -> KeyKind;
    /** @brief Its strength in bits. Refuse RSA keys below 2048, if you can choose. */
    [[nodiscard]] auto get_bits() const -> u32;
    [[nodiscard]] auto to_pem() const -> Result<String>;
    /** @brief Whether the owner of the private key signed this. */
    [[nodiscard]] auto is_signed(Span<const u8> data, Span<const u8> signature) const -> bool;

private:
    friend class PrivateKey;
    struct State;
    explicit PublicKey(State state);

    Box<State> m_state;
    AU_INVARIANT(m_state != nullptr);
  };

  /** @brief Signs. */
  class AU_SEND("its state is only memory")
      AU_SYNC("signing only reads the key, and AWS-LC lets several threads do that") PrivateKey
  {
public:
    /** @brief A new key. RSA gets 2048 bits. */
    [[nodiscard]] static auto create(KeyKind kind) -> Result<PrivateKey>;
    /** @brief Reads "-----BEGIN PRIVATE KEY-----", or the older forms. A key with a password is refused. */
    [[nodiscard]] static auto parse_pem(StringView text) -> Result<PrivateKey>;

    PrivateKey(const PrivateKey &) = delete;
    auto operator=(const PrivateKey &) -> PrivateKey & = delete;
    PrivateKey(PrivateKey &&other) noexcept;
    auto operator=(PrivateKey &&other) noexcept -> PrivateKey &;
    ~PrivateKey();

    [[nodiscard]] auto get_kind() const -> KeyKind;
    [[nodiscard]] auto get_public_key() const -> Result<PublicKey>;
    /** @brief The key as text, without a password. It is a secret. */
    [[nodiscard]] auto to_pem() const -> Result<String>;
    [[nodiscard]] auto sign(Span<const u8> data) const -> Result<Vec<u8>>;

private:
    struct State;
    explicit PrivateKey(State state);

    Box<State> m_state;
    AU_INVARIANT(m_state != nullptr);
  };
} // namespace ianet

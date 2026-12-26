// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

// Every call to AWS-LC. These functions are trusted: they pass whole spans and texts that end with a zero, own what the
// library makes, and turn its answers into values. What to do with the answers is decided in Strict code.

module;

#include <auxid/macros.hpp>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <utility>

module ianet.tls:native;

import auxid;

AU_PROFILE(trusted, "every function here is a small wrapper of one step of AWS-LC, and says why it is right");

namespace ianet::native
{
  using namespace au;

  /**
   * @brief Owns something that the library made, and frees it once.
   *
   * KIND says what, so that code that uses one never names a type of the library.
   */
  template<typename KIND>
  class AU_TRUSTED("the pointer is null, or this object is its only owner")
      AU_SEND("AWS-LC lets any thread use an object, if only one does at a time") Owned
  {
public:
    using Native = typename KIND::Native;

    Owned() = default;
    Owned(const Owned &) = delete;
    auto operator=(const Owned &) -> Owned & = delete;

    AU_NEEDS_TRUSTED("nothing else owns it") explicit Owned(Native *owned) noexcept : m_owned(owned)
    {
    }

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
        KIND::free(m_owned);
    }

    [[nodiscard]] auto is_there() const noexcept -> bool
    {
      return m_owned != nullptr;
    }

    [[nodiscard]] auto get() const noexcept -> Native *
    {
      return m_owned;
    }

private:
    Native *m_owned{};
  };

  struct ContextKind
  {
    using Native = SSL_CTX;

    AU_NEEDS_TRUSTED("the caller owns it") static auto free(Native *owned) noexcept -> void
    {
      SSL_CTX_free(owned);
    }
  };

  struct SessionKind
  {
    using Native = SSL;

    AU_NEEDS_TRUSTED("the caller owns it") static auto free(Native *owned) noexcept -> void
    {
      SSL_free(owned);
    }
  };

  struct CertificateKind
  {
    using Native = X509;

    AU_NEEDS_TRUSTED("the caller owns it") static auto free(Native *owned) noexcept -> void
    {
      X509_free(owned);
    }
  };

  struct KeyKind
  {
    using Native = EVP_PKEY;

    AU_NEEDS_TRUSTED("the caller owns it") static auto free(Native *owned) noexcept -> void
    {
      EVP_PKEY_free(owned);
    }
  };

  struct MemoryKind
  {
    using Native = BIO;

    AU_NEEDS_TRUSTED("the caller owns it") static auto free(Native *owned) noexcept -> void
    {
      BIO_free(owned);
    }
  };

  using Context = Owned<ContextKind>;
  using Session = Owned<SessionKind>;
  using Certificate = Owned<CertificateKind>;
  using Key = Owned<KeyKind>;
  using Memory = Owned<MemoryKind>;

  enum class Step
  {
    Done,
    NeedsInput,
    Closed,
    Failed,
  };

  struct StepResult
  {
    Step step{Step::Failed};
    usize size{0};
  };

  /** @brief What was tried, with the errors that the library kept about it. That empties its list. */
  [[nodiscard]] auto to_error(Status status, StringView what) -> Error;

  // ---- Contexts

  /** @brief Without tickets, resumption and early data. */
  [[nodiscard]] auto create_context(bool only_v13, const String &groups) -> Result<Context>;
  [[nodiscard]] auto use_certificate(const Context &context, StringView chain_pem, StringView key_pem) -> Result<void>;
  /** @brief How many roots there were. */
  [[nodiscard]] auto trust(const Context &context, StringView roots_pem) -> Result<usize>;
  [[nodiscard]] auto trust_system(const Context &context) -> Result<void>;
  auto require_peer_certificate(const Context &context, bool is_server) -> void;
  /** @brief @p protocols are in the form of the message: each with its length in front. */
  [[nodiscard]] auto offer_protocols(const Context &context, Span<const u8> protocols) -> Result<void>;
  AU_NEEDS_TRUSTED("the list lives as long as every session of the context, and never changes")
  auto choose_protocol(const Context &context, const Vec<u8> &protocols) -> void;

  // ---- Names

  [[nodiscard]] auto is_ip_address(const String &name) -> bool;

  // ---- Sessions

  [[nodiscard]] auto create_session(const Context &context, bool is_server) -> Result<Session>;
  /** @brief Tells the server which name is wanted, and with @p checks, refuses certificates of others. */
  [[nodiscard]] auto set_server_name(const Session &session, const String &name, bool checks, bool allows_wildcards)
      -> Result<void>;
  [[nodiscard]] auto handshake(const Session &session) -> Step;
  /** @brief Why handshake() failed. Says what is wrong with a certificate, such as that it has expired. */
  [[nodiscard]] auto get_handshake_error(const Session &session) -> Error;
  [[nodiscard]] auto write(const Session &session, Span<const u8> data) -> StepResult;
  [[nodiscard]] auto read(const Session &session, Span<u8> into) -> StepResult;
  auto say_goodbye(const Session &session) -> void;

  [[nodiscard]] auto is_key_update_waiting(const Session &session) -> bool;
  [[nodiscard]] auto start_key_update(const Session &session) -> bool;
  [[nodiscard]] auto send_key_update(const Session &session) -> bool;

  struct Agreed
  {
    bool is_finished{false};
    int version{0}; // 12 or 13, and otherwise 0.
    String cipher;
    String group;
    String protocol;
    String server_name;
    bool is_verified{false};
    bool has_certificate{false};
    bool is_resumed{false};
    bool has_early_data{false};
  };

  [[nodiscard]] auto get_agreed(const Session &session) -> Agreed;
  [[nodiscard]] auto has_peer_name(const Session &session, const String &name, bool allows_wildcards) -> bool;
  [[nodiscard]] auto export_key(const Session &session, StringView label, Span<u8> into) -> bool;

  // ---- The encrypted bytes

  [[nodiscard]] auto get_pending_input(const Session &session) -> usize;
  [[nodiscard]] auto give_input(const Session &session, Span<const u8> data) -> bool;
  /** @brief Moves all that waits to go out to the end of @p into. */
  auto take_output(const Session &session, Vec<u8> &into) -> void;
} // namespace ianet::native

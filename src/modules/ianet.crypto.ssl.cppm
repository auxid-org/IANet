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

#include <openssl/aead.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/hkdf.h>
#include <openssl/mem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#if AU_PLATFORM_WINDOWS
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  define WIN32_LEAN_AND_MEAN
#  include <winsock2.h>
#  include <ws2tcpip.h>
#else
#  include <arpa/inet.h>
#endif

#include <algorithm>
#include <array>
#include <climits>
#include <memory>
#include <utility>

module ianet.crypto:ssl;

import ianet;
import :types;

AU_PROFILE(trusted, "every function here is a small wrapper of one step of AWS-LC, and says why it is right");

namespace ianet::crypto::detail
{
  using namespace au;

  // Owns something that the library made, and frees it once. `Kind` says what, so that the code that uses a handle
  // never names a type of the library.
  template<typename Kind>
  class AU_TRUSTED("the pointer is null, or this object is its only owner")
      AU_SEND("AWS-LC lets any thread use an object, if only one does at a time") Handle
  {
public:
    using Native = typename Kind::Native;

    Handle() = default;
    Handle(const Handle &) = delete;
    auto operator=(const Handle &) -> Handle & = delete;

    AU_NEEDS_TRUSTED("nothing else owns it") explicit Handle(Native *owned) noexcept : m_owned(owned)
    {
    }

    Handle(Handle &&other) noexcept : m_owned(std::exchange(other.m_owned, nullptr))
    {
    }

    auto operator=(Handle &&other) noexcept -> Handle &
    {
      std::swap(m_owned, other.m_owned);
      return *this;
    }

    ~Handle()
    {
      Kind::free(m_owned);
    }

    [[nodiscard]] explicit operator bool() const noexcept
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

    AU_NEEDS_TRUSTED("the caller owns p, or it is null") static auto free(Native *p) noexcept -> void
    {
      SSL_CTX_free(p);
    }
  };

  struct SessionKind
  {
    using Native = SSL;

    AU_NEEDS_TRUSTED("the caller owns p, or it is null") static auto free(Native *p) noexcept -> void
    {
      SSL_free(p);
    }
  };

  struct CertificateKind
  {
    using Native = X509;

    AU_NEEDS_TRUSTED("the caller owns p, or it is null") static auto free(Native *p) noexcept -> void
    {
      X509_free(p);
    }
  };

  struct AeadKind
  {
    using Native = EVP_AEAD_CTX;

    AU_NEEDS_TRUSTED("the caller owns p, or it is null") static auto free(Native *p) noexcept -> void
    {
      EVP_AEAD_CTX_free(p);
    }
  };

  using SslContextPtr = Handle<ContextKind>;
  using SslPtr = Handle<SessionKind>;
  using CertificatePtr = Handle<CertificateKind>;
  using AeadPtr = Handle<AeadKind>;

  enum class Step
  {
    done,
    needs_input,
    needs_output,
    closed,
    failed,
  };

  struct StepResult
  {
    Step step{};
    usize size{};
  };

  // ---- Errors

  AU_TRUSTED("changes only the errors of this thread") inline auto clear_errors() -> void
  {
    ERR_clear_error();
  }

  // What was tried, and the errors that the library kept about it. That empties its list.
  AU_TRUSTED("the buffer goes with its size, and the library ends the text with a zero")

  inline auto error_of(StringView operation) -> String
  {
    constexpr usize MOST_ERRORS = 4;
    String message(operation);
    bool any = false;
    for (usize i = 0; i < MOST_ERRORS; ++i)
    {
      const u32 error = ERR_get_error();
      if (error == 0)
        break;
      std::array<char, 256> text{};
      ERR_error_string_n(error, text.data(), text.size());
      message.append(any ? " | " : ": ");
      message.append(StringView(text.data()));
      any = true;
    }
    ERR_clear_error();
    if (!any)
      message.append(": crypto provider rejected the operation");
    if (message.size() > MAX_TLS_ERROR_MESSAGE_SIZE)
      message = String(message.data(), MAX_TLS_ERROR_MESSAGE_SIZE);
    return message;
  }

  // ---- Contexts

  struct ContextSettings
  {
    bool verify{};
    bool needs_peer_certificate{};
    TlsCredentials credentials;
    TlsProfile profile;
  };

  // TLS 1.3 only, without tickets, resumption and early data.
  AU_TRUSTED("every pointer is the context that is made here, or a text that ends with a zero")

  inline auto make_context(const ContextSettings &settings) -> Result<SslContextPtr>
  {
    constexpr int DEEPEST_CHAIN = 4;
    clear_errors();
    SslContextPtr context(SSL_CTX_new(TLS_method()));
    if (!context)
      return fail("{}", error_of("create TLS context"));
    if (SSL_CTX_set_min_proto_version(context.get(), TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(context.get(), TLS1_3_VERSION) != 1)
      return fail("{}", error_of("enforce TLS 1.3"));
    if (SSL_CTX_set1_groups_list(context.get(), settings.profile.key_exchange_group.c_str()) != 1)
      return fail("{}", error_of("configure TLS key-exchange group"));
    if (SSL_CTX_set_ciphersuites(context.get(), settings.profile.cipher_suite.c_str()) != 1)
      return fail("{}", error_of("configure TLS 1.3 cipher suite"));

    SSL_CTX_set_options(context.get(), SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(context.get(), SSL_SESS_CACHE_OFF);
    SSL_CTX_set_early_data_enabled(context.get(), 0);
    SSL_CTX_set_verify_depth(context.get(), DEEPEST_CHAIN);
    const int required = settings.needs_peer_certificate ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0;
    SSL_CTX_set_verify(context.get(), settings.verify ? SSL_VERIFY_PEER | required : SSL_VERIFY_NONE, nullptr);

    if (!settings.credentials.certificate_file.empty())
    {
      if (SSL_CTX_use_certificate_chain_file(context.get(), settings.credentials.certificate_file.c_str()) != 1)
        return fail("{}", error_of("load local certificate chain"));
      if (SSL_CTX_use_PrivateKey_file(context.get(), settings.credentials.private_key_file.c_str(), SSL_FILETYPE_PEM) !=
          1)
        return fail("{}", error_of("load local private key"));
      if (SSL_CTX_check_private_key(context.get()) != 1)
        return fail("{}", error_of("validate local certificate and private key"));
    }
    if (settings.verify &&
        SSL_CTX_load_verify_locations(context.get(), settings.credentials.trust_store_file.c_str(), nullptr) != 1)
      return fail("{}", error_of("load TLS trust store"));
    clear_errors();
    return context;
  }

  // The same context for another owner. The library counts them, also across threads.
  AU_TRUSTED("the count goes up by one for the new owner, who gives it back once")

  inline auto share(const SslContextPtr &context) -> SslContextPtr
  {
    if (!context || SSL_CTX_up_ref(context.get()) != 1)
      return {};
    return SslContextPtr(context.get());
  }

  // ---- Names

  AU_TRUSTED("the text ends with a zero, and the buffer has room for the longest address")

  inline auto is_ip_address(const String &name) -> bool
  {
    std::array<unsigned char, 16> address{};
    return inet_pton(AF_INET, name.c_str(), address.data()) == 1 ||
           inet_pton(AF_INET6, name.c_str(), address.data()) == 1;
  }

  // Exact matching: subjectAltName only, no wildcards at all. Wildcard matching: subjectAltName only, single-label `*.`
  // wildcards per RFC 6125 (what browsers and curl accept). Partial ones such as `f*o.example.com` stay rejected.
  inline auto name_flags(TlsIdentityMatching matching) -> unsigned
  {
    if (matching == TlsIdentityMatching::wildcard)
      return X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS;
    return X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_WILDCARDS;
  }

  // ---- Sessions

  // It reads and writes memory, never a socket: `provide` and `take` move the encrypted bytes.
  AU_TRUSTED("the session owns both buffers from the moment it gets them, and the context keeps its own count")

  inline auto make_session(const SslContextPtr &context, TlsRole role) -> Result<SslPtr>
  {
    clear_errors();
    SslPtr ssl(context ? SSL_new(context.get()) : nullptr);
    if (!ssl)
      return fail("{}", error_of("create TLS session"));
    BIO *inbound = BIO_new(BIO_s_mem());
    BIO *outbound = BIO_new(BIO_s_mem());
    if (inbound == nullptr || outbound == nullptr || BIO_set_mem_eof_return(inbound, -1) != 1)
    {
      BIO_free(inbound);
      BIO_free(outbound);
      return fail("{}", error_of("create TLS memory BIOs"));
    }
    SSL_set_bio(ssl.get(), inbound, outbound);
    if (role == TlsRole::client)
      SSL_set_connect_state(ssl.get());
    else
      SSL_set_accept_state(ssl.get());
    return ssl;
  }

  // Tells the server which name is wanted, and with `verify`, refuses certificates of others.
  AU_TRUSTED("checks that there is a session, and the text ends with a zero")

  inline auto set_server_name(const SslPtr &ssl, const String &name, bool verify, TlsIdentityMatching matching)
      -> Result<void>
  {
    if (!ssl)
      return fail("the TLS session is empty");
    if (is_ip_address(name))
    {
      if (verify && X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl.get()), name.c_str()) != 1)
        return fail("{}", error_of("configure expected server IP identity"));
      return {};
    }
    if (verify)
    {
      SSL_set_hostflags(ssl.get(), name_flags(matching));
      if (SSL_set1_host(ssl.get(), name.c_str()) != 1)
        return fail("{}", error_of("configure expected server DNS identity"));
    }
    if (SSL_set_tlsext_host_name(ssl.get(), name.c_str()) != 1)
      return fail("{}", error_of("configure TLS server name indication"));
    return {};
  }

  AU_TRUSTED("the caller asks right after the call that it is about")
  AU_NEEDS_TRUSTED("ssl is a session")

  inline auto step_of(const SSL *ssl, int result) -> Step
  {
    switch (SSL_get_error(ssl, result))
    {
    case SSL_ERROR_WANT_READ:
      return Step::needs_input;
    case SSL_ERROR_WANT_WRITE:
      return Step::needs_output;
    case SSL_ERROR_ZERO_RETURN:
      return Step::closed;
    default:
      return Step::failed;
    }
  }

  AU_TRUSTED("checks that there is a session") inline auto handshake(const SslPtr &ssl) -> Step
  {
    if (!ssl)
      return Step::failed;
    clear_errors();
    const int result = SSL_do_handshake(ssl.get());
    return result == 1 ? Step::done : step_of(ssl.get(), result);
  }

  AU_TRUSTED("checks that there is a session, and passes a pointer with the size that belongs to it")

  inline auto write(const SslPtr &ssl, Span<const u8> data) -> StepResult
  {
    if (!ssl)
      return {Step::failed, 0};
    clear_errors();
    const int size = static_cast<int>(std::min<usize>(data.size(), INT_MAX));
    const int result = SSL_write(ssl.get(), data.data(), size);
    return result > 0 ? StepResult{Step::done, static_cast<usize>(result)} : StepResult{step_of(ssl.get(), result), 0};
  }

  AU_TRUSTED("checks that there is a session, and passes a pointer with the size that belongs to it")

  inline auto read(const SslPtr &ssl, Span<u8> into) -> StepResult
  {
    if (!ssl)
      return {Step::failed, 0};
    clear_errors();
    const int size = static_cast<int>(std::min<usize>(into.size(), INT_MAX));
    const int result = SSL_read(ssl.get(), into.data(), size);
    return result > 0 ? StepResult{Step::done, static_cast<usize>(result)} : StepResult{step_of(ssl.get(), result), 0};
  }

  // Done if the peer has said goodbye too, and otherwise that is what it needs.
  AU_TRUSTED("checks that there is a session") inline auto shutdown(const SslPtr &ssl) -> Step
  {
    if (!ssl)
      return Step::failed;
    clear_errors();
    const int result = SSL_shutdown(ssl.get());
    return result == 1 ? Step::done : result == 0 ? Step::needs_input : step_of(ssl.get(), result);
  }

  AU_TRUSTED("checks that there is a session") inline auto is_key_update_waiting(const SslPtr &ssl) -> bool
  {
    return ssl && SSL_get_key_update_type(ssl.get()) != SSL_KEY_UPDATE_NONE;
  }

  AU_TRUSTED("checks that there is a session")

  inline auto start_key_update(const SslPtr &ssl, bool request_peer) -> bool
  {
    clear_errors();
    return ssl &&
           SSL_key_update(ssl.get(), request_peer ? SSL_KEY_UPDATE_REQUESTED : SSL_KEY_UPDATE_NOT_REQUESTED) == 1;
  }

  // Writing nothing makes the library send a key update that waits.
  AU_TRUSTED("checks that there is a session, and a null pointer is fine for no data")

  inline auto send_key_update(const SslPtr &ssl) -> bool
  {
    return ssl && SSL_write(ssl.get(), nullptr, 0) == 0;
  }

  struct Negotiated
  {
    bool finished{};
    bool is_tls13{};
    String version;
    String group;  // Empty if there is none.
    String cipher; // The same.
    bool verified{};
    bool reused{};
    bool early_data{};
  };

  AU_TRUSTED("the names are texts that the library keeps forever, and they are copied")

  inline auto negotiated(const SslPtr &ssl) -> Negotiated
  {
    Negotiated n;
    if (!ssl)
      return n;
    n.finished = SSL_is_init_finished(ssl.get()) != 0;
    n.is_tls13 = SSL_version(ssl.get()) == TLS1_3_VERSION;
    n.version = String(SSL_get_version(ssl.get()));
    if (const char *group = SSL_get_group_name(SSL_get_group_id(ssl.get())); group != nullptr)
      n.group = String(group);
    if (const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl.get()); cipher != nullptr)
      n.cipher = String(SSL_CIPHER_get_name(cipher));
    n.verified = SSL_get_verify_result(ssl.get()) == X509_V_OK;
    n.reused = SSL_session_reused(ssl.get()) != 0;
    n.early_data = SSL_early_data_accepted(ssl.get()) != 0;
    return n;
  }

  AU_TRUSTED("the result is an owner of its own, or empty")

  inline auto peer_certificate(const SslPtr &ssl) -> CertificatePtr
  {
    return CertificatePtr(ssl ? SSL_get_peer_certificate(ssl.get()) : nullptr);
  }

  AU_TRUSTED("checks that there is a certificate, and the text ends with a zero")

  inline auto matches(const CertificatePtr &certificate, const String &name, TlsIdentityMatching matching) -> bool
  {
    if (!certificate)
      return false;
    if (is_ip_address(name))
      return X509_check_ip_asc(certificate.get(), name.c_str(), 0) == 1;
    return X509_check_host(certificate.get(), name.c_str(), name.size(), name_flags(matching), nullptr) == 1;
  }

  // ---- The encrypted bytes

  AU_TRUSTED("checks that there is a session, which has a buffer")

  inline auto pending_output(const SslPtr &ssl) -> usize
  {
    return ssl ? BIO_ctrl_pending(SSL_get_wbio(ssl.get())) : 0;
  }

  AU_TRUSTED("checks that there is a session, which has a buffer") inline auto pending_input(const SslPtr &ssl) -> usize
  {
    return ssl ? BIO_ctrl_pending(SSL_get_rbio(ssl.get())) : 0;
  }

  // How much it took out. Zero is a failure.
  AU_TRUSTED("passes a pointer with the size that belongs to it")

  inline auto take_output(const SslPtr &ssl, Span<u8> into) -> usize
  {
    if (!ssl)
      return 0;
    const int taken =
        BIO_read(SSL_get_wbio(ssl.get()), into.data(), static_cast<int>(std::min<usize>(into.size(), INT_MAX)));
    return taken > 0 ? static_cast<usize>(taken) : 0;
  }

  AU_TRUSTED("passes a pointer with the size that belongs to it")

  inline auto give_input(const SslPtr &ssl, Span<const u8> data) -> bool
  {
    clear_errors();
    return ssl && BIO_write_all(SSL_get_rbio(ssl.get()), data.data(), data.size()) == 1;
  }

  // ---- Keys and sealing

  AU_TRUSTED("the compiler may not leave this out, and the pointer goes with its size")

  inline auto wipe(Span<u8> bytes) -> void
  {
    if (!bytes.empty())
      OPENSSL_cleanse(bytes.data(), bytes.size());
  }

  // Key material, which does not stay in memory.
  template<usize N> class Secret
  {
public:
    Secret() = default;
    Secret(const Secret &) = delete;
    auto operator=(const Secret &) -> Secret & = delete;

    ~Secret()
    {
      wipe(m_bytes);
    }

    [[nodiscard]] auto bytes() AU_IN(self) -> Span<u8>
    {
      return m_bytes;
    }

    [[nodiscard]] auto bytes() const AU_IN(self) -> Span<const u8>
    {
      return m_bytes;
    }

private:
    std::array<u8, N> m_bytes{};
  };

  // RFC 8446 s7.5 exporter, with an empty context.
  AU_TRUSTED("checks that there is a session, and passes pointers with the sizes that belong to them")

  inline auto export_key(const SslPtr &ssl, StringView label, Span<u8> into) -> bool
  {
    return ssl && SSL_export_keying_material(ssl.get(), into.data(), into.size(), label.data(), label.size(), nullptr,
                                             0, 1) == 1;
  }

  // HKDF-SHA-256. `into` has to have the size of its result, which is checked.
  AU_TRUSTED("the library writes at most the 32 bytes that are checked for, and pointers go with their sizes")

  inline auto extract_key(Span<const u8> secret, Span<const u8> salt, Span<u8> into) -> bool
  {
    constexpr usize SHA256_SIZE = 32;
    if (into.size() != SHA256_SIZE)
      return false;
    size_t size = into.size();
    return HKDF_extract(into.data(), &size, EVP_sha256(), secret.data(), secret.size(), salt.data(), salt.size()) ==
               1 &&
           size == into.size();
  }

  AU_TRUSTED("pointers go with the sizes that belong to them")

  inline auto expand_key(Span<const u8> key, StringView info, Span<u8> into) -> bool
  {
    return HKDF_expand(into.data(), into.size(), EVP_sha256(), key.data(), key.size(),
                       reinterpret_cast<const u8 *>(info.data()), info.size()) == 1;
  }

  // ChaCha20-Poly1305. Empty if the key has the wrong size.
  AU_TRUSTED("the pointer goes with its size, and the result is an owner of its own")

  inline auto make_aead(Span<const u8> key) -> AeadPtr
  {
    return AeadPtr(EVP_AEAD_CTX_new(EVP_aead_chacha20_poly1305(), key.data(), key.size(), EVP_AEAD_DEFAULT_TAG_LENGTH));
  }

  // The size of the result, or nothing. The library checks that it fits.
  AU_TRUSTED("checks that there is a key, and pointers go with the sizes that belong to them")

  inline auto seal(const AeadPtr &key, Span<const u8> nonce, Span<const u8> aad, Span<const u8> plaintext,
                   Span<u8> into) -> Option<usize>
  {
    size_t size = 0;
    if (!key || EVP_AEAD_CTX_seal(key.get(), into.data(), &size, into.size(), nonce.data(), nonce.size(),
                                  plaintext.data(), plaintext.size(), aad.data(), aad.size()) != 1)
      return {};
    return usize{size};
  }

  AU_TRUSTED("checks that there is a key, and pointers go with the sizes that belong to them")

  inline auto open(const AeadPtr &key, Span<const u8> nonce, Span<const u8> aad, Span<const u8> sealed, Span<u8> into)
      -> Option<usize>
  {
    size_t size = 0;
    if (!key || EVP_AEAD_CTX_open(key.get(), into.data(), &size, into.size(), nonce.data(), nonce.size(), sealed.data(),
                                  sealed.size(), aad.data(), aad.size()) != 1)
      return {};
    return usize{size};
  }
} // namespace ianet::crypto::detail

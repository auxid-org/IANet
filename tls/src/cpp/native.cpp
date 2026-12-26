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

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#if AU_PLATFORM_WINDOWS
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  define WIN32_LEAN_AND_MEAN
#  define NOGDI
#  define NOCRYPT // Its names of certificates are those of AWS-LC. What is needed of it is declared below.
#  include <winsock2.h>
#  include <ws2tcpip.h>
#else
#  include <arpa/inet.h>
#  include <cstdio>
#endif

#if AU_PLATFORM_APPLE
#  include <Security/SecCertificate.h>
#  include <Security/SecTrust.h>
#endif

#include <algorithm>
#include <array>
#include <climits>
#include <utility>

#if AU_PLATFORM_WINDOWS
// From wincrypt.h.
extern "C"
{
  struct IanetCertContext
  {
    DWORD encoding;
    const BYTE *bytes;
    DWORD size;
    void *info;
    void *store;
  };

  __declspec(dllimport) void *__stdcall CertOpenSystemStoreW(ULONG_PTR provider, const wchar_t *name);
  __declspec(dllimport) const IanetCertContext *__stdcall CertEnumCertificatesInStore(void *store,
                                                                                      const IanetCertContext *previous);
  __declspec(dllimport) BOOL __stdcall CertCloseStore(void *store, DWORD flags);
}
#endif

module ianet.tls;

import :native;

AU_PROFILE(trusted, "every function here is a small wrapper of one step of AWS-LC, and says why it is right");

namespace ianet::native
{
  namespace
  {
    // Only forward secrecy with authenticated encryption. TLS 1.3 has nothing else anyway.
    constexpr const char *V12_CIPHERS = "ECDHE+CHACHA20:ECDHE+AESGCM";
    constexpr int DEEPEST_CHAIN = 6;

    auto no_password(char *, int, int, void *) -> int
    {
      return -1; // Otherwise the library asks on the terminal.
    }

    auto read_only(StringView text) -> Memory
    {
      if (text.empty() || text.size() > static_cast<usize>(INT_MAX))
        return {};
      return Memory(BIO_new_mem_buf(text.data(), static_cast<ossl_ssize_t>(text.size())));
    }

    auto name_flags(bool allows_wildcards) -> unsigned
    {
      // Such as f*o.example.com, which nobody should have.
      constexpr unsigned ALWAYS = X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS;
      return allows_wildcards ? ALWAYS : ALWAYS | X509_CHECK_FLAG_NO_WILDCARDS;
    }

    auto step_of(const Session &session, int result) -> Step
    {
      switch (SSL_get_error(session.get(), result))
      {
      case SSL_ERROR_WANT_READ:
        return Step::NeedsInput;
      case SSL_ERROR_ZERO_RETURN:
        return Step::Closed;
      default:
        return Step::Failed;
      }
    }

    auto to_text(const char *text) -> String
    {
      return text == nullptr ? String() : String(text);
    }

    // The client's list and ours are both in the form of the message.
    auto select_protocol(SSL *, const u8 **out, u8 *out_size, const u8 *offered, unsigned offered_size, void *known)
        -> int
    {
      const auto &ours = *static_cast<const Vec<u8> *>(known);
      u8 *chosen = nullptr;
      if (SSL_select_next_proto(&chosen, out_size, ours.data(), static_cast<unsigned>(ours.size()), offered,
                                offered_size) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
      *out = chosen;
      return SSL_TLSEXT_ERR_OK;
    }
  } // namespace

  auto to_error(Status status, StringView what) -> Error
  {
    constexpr int MOST_ERRORS = 4;
    String message(what);
    for (int i = 0; i < MOST_ERRORS; ++i)
    {
      const u32 error = ERR_get_error();
      if (error == 0)
        break;
      const char *reason = ERR_reason_error_string(error);
      message += i == 0 ? ": " : ", ";
      message += reason == nullptr ? "unknown" : reason;
    }
    ERR_clear_error();
    return Error::with_status(status, std::move(message));
  }

  // -------------------------------------------------------------------------------------------------------------------
  // Contexts

  auto create_context(bool only_v13, const String &groups) -> Result<Context>
  {
    ERR_clear_error();
    Context context(SSL_CTX_new(TLS_method()));
    if (!context.is_there())
      return fail(to_error(Status::OutOfMemory, "cannot make a TLS context"));
    if (SSL_CTX_set_min_proto_version(context.get(), only_v13 ? TLS1_3_VERSION : TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(context.get(), TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_strict_cipher_list(context.get(), V12_CIPHERS) != 1)
      return fail(to_error(Status::Internal, "cannot set the versions and ciphers of TLS"));
    if (groups.empty() || groups.find('\0') != String::npos ||
        SSL_CTX_set1_groups_list(context.get(), groups.c_str()) != 1)
      return fail(to_error(Status::InvalidArgument, "the groups of TLS are wrong"));
    SSL_CTX_set_options(context.get(), SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(context.get(), SSL_SESS_CACHE_OFF);
    SSL_CTX_set_early_data_enabled(context.get(), 0);
    SSL_CTX_set_verify_depth(context.get(), DEEPEST_CHAIN);
    SSL_CTX_set_verify(context.get(), SSL_VERIFY_NONE, nullptr);
    return context;
  }

  auto use_certificate(const Context &context, StringView chain_pem, StringView key_pem) -> Result<void>
  {
    ERR_clear_error();
    const Memory chain = read_only(chain_pem);
    const Certificate first(chain.is_there() ? PEM_read_bio_X509_AUX(chain.get(), nullptr, no_password, nullptr)
                                             : nullptr);
    if (!first.is_there() || SSL_CTX_use_certificate(context.get(), first.get()) != 1)
      return fail(to_error(Status::ParseError, "this is no certificate"));
    while (true)
    {
      const Certificate next(PEM_read_bio_X509(chain.get(), nullptr, no_password, nullptr));
      if (!next.is_there())
      {
        const u32 error = ERR_peek_last_error();
        if (error != 0 && (ERR_GET_LIB(error) != ERR_LIB_PEM || ERR_GET_REASON(error) != PEM_R_NO_START_LINE))
          return fail(to_error(Status::ParseError, "a certificate of the chain cannot be read"));
        ERR_clear_error();
        break;
      }
      if (SSL_CTX_add1_chain_cert(context.get(), next.get()) != 1)
        return fail(to_error(Status::ParseError, "a certificate of the chain cannot be used"));
    }
    const Memory key_text = read_only(key_pem);
    const Key key(key_text.is_there() ? PEM_read_bio_PrivateKey(key_text.get(), nullptr, no_password, nullptr)
                                      : nullptr);
    if (!key.is_there())
      return fail(to_error(Status::ParseError, "this is no private key, or it has a password"));
    if (SSL_CTX_use_PrivateKey(context.get(), key.get()) != 1 || SSL_CTX_check_private_key(context.get()) != 1)
      return fail(to_error(Status::InvalidArgument, "the private key does not belong to the certificate"));
    return {};
  }

  auto trust(const Context &context, StringView roots_pem) -> Result<usize>
  {
    ERR_clear_error();
    const Memory memory = read_only(roots_pem);
    usize count = 0;
    while (memory.is_there())
    {
      const Certificate root(PEM_read_bio_X509(memory.get(), nullptr, no_password, nullptr));
      if (!root.is_there())
      {
        const u32 error = ERR_peek_last_error();
        if (error != 0 && (ERR_GET_LIB(error) != ERR_LIB_PEM || ERR_GET_REASON(error) != PEM_R_NO_START_LINE))
          return fail(to_error(Status::ParseError, "a trusted root cannot be read"));
        break;
      }
      if (X509_STORE_add_cert(SSL_CTX_get_cert_store(context.get()), root.get()) != 1)
        return fail(to_error(Status::ParseError, "a trusted root cannot be used"));
      ++count;
    }
    ERR_clear_error();
    return count;
  }

  auto trust_system(const Context &context) -> Result<void>
  {
    usize count = 0;
#if AU_PLATFORM_WINDOWS
    void *store = CertOpenSystemStoreW(0, L"ROOT");
    if (store != nullptr)
    {
      const IanetCertContext *item = nullptr;
      while ((item = CertEnumCertificatesInStore(store, item)) != nullptr)
      {
        const BYTE *bytes = item->bytes;
        const Certificate root(d2i_X509(nullptr, &bytes, static_cast<long>(item->size)));
        // Windows has some that nobody else can read. They are not needed for others.
        if (root.is_there() && X509_STORE_add_cert(SSL_CTX_get_cert_store(context.get()), root.get()) == 1)
          ++count;
      }
      (void) CertCloseStore(store, 0);
    }
    ERR_clear_error();
#elif AU_PLATFORM_APPLE
    // Those that come with macOS. It also has a file with roots, but that one lacks the newer ones.
    CFArrayRef anchors = nullptr;
    if (SecTrustCopyAnchorCertificates(&anchors) == errSecSuccess && anchors != nullptr)
    {
      for (CFIndex i = 0; i < CFArrayGetCount(anchors); ++i)
      {
        auto *const item = static_cast<SecCertificateRef>(const_cast<void *>(CFArrayGetValueAtIndex(anchors, i)));
        const CFDataRef data = SecCertificateCopyData(item);
        if (data == nullptr)
          continue;
        const u8 *bytes = CFDataGetBytePtr(data);
        const Certificate root(d2i_X509(nullptr, &bytes, CFDataGetLength(data)));
        if (root.is_there() && X509_STORE_add_cert(SSL_CTX_get_cert_store(context.get()), root.get()) == 1)
          ++count;
        CFRelease(data);
      }
      CFRelease(anchors);
    }
    ERR_clear_error();
#else
    // Where Debian, Fedora, openSUSE, and then Alpine and the BSDs have them. All in one file.
    for (const char *path : {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                             "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem"})
    {
      std::FILE *file = std::fopen(path, "rb");
      if (file == nullptr)
        continue;
      String text;
      std::array<char, 4096> piece{};
      for (usize got = 1; got > 0;)
      {
        got = std::fread(piece.data(), 1, piece.size(), file);
        text += StringView(piece.data(), got);
      }
      (void) std::fclose(file);
      count = AU_TRY(trust(context, text));
      if (count > 0)
        break;
    }
#endif
    if (count == 0)
      return fail(Status::NotFound, "this computer has no list of trusted roots in a known place");
    return {};
  }

  auto require_peer_certificate(const Context &context, bool is_server) -> void
  {
    // A server always sends one, so this only means something there.
    SSL_CTX_set_verify(context.get(), SSL_VERIFY_PEER | (is_server ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0), nullptr);
  }

  auto offer_protocols(const Context &context, Span<const u8> protocols) -> Result<void>
  {
    // This is the one function that returns 0 if it went well.
    if (SSL_CTX_set_alpn_protos(context.get(), protocols.data(), protocols.size()) != 0)
      return fail(to_error(Status::InvalidArgument, "the protocols cannot be offered"));
    return {};
  }

  auto choose_protocol(const Context &context, const Vec<u8> &protocols) -> void
  {
    SSL_CTX_set_alpn_select_cb(context.get(), select_protocol, const_cast<Vec<u8> *>(&protocols));
  }

  // -------------------------------------------------------------------------------------------------------------------
  // Names

  auto is_ip_address(const String &name) -> bool
  {
    std::array<unsigned char, 16> address{};
    return inet_pton(AF_INET, name.c_str(), address.data()) == 1 ||
           inet_pton(AF_INET6, name.c_str(), address.data()) == 1;
  }

  // -------------------------------------------------------------------------------------------------------------------
  // Sessions

  auto create_session(const Context &context, bool is_server) -> Result<Session>
  {
    ERR_clear_error();
    Session session(context.is_there() ? SSL_new(context.get()) : nullptr);
    Memory inside(BIO_new(BIO_s_mem()));
    Memory outside(BIO_new(BIO_s_mem()));
    if (!session.is_there() || !inside.is_there() || !outside.is_there() ||
        BIO_set_mem_eof_return(inside.get(), -1) != 1)
      return fail(to_error(Status::OutOfMemory, "cannot make a TLS session"));
    // The session gets both, with one count for each.
    BIO_up_ref(inside.get());
    BIO_up_ref(outside.get());
    SSL_set_bio(session.get(), inside.get(), outside.get());
    if (is_server)
      SSL_set_accept_state(session.get());
    else
      SSL_set_connect_state(session.get());
    return session;
  }

  auto set_server_name(const Session &session, const String &name, bool checks, bool allows_wildcards) -> Result<void>
  {
    ERR_clear_error();
    if (is_ip_address(name))
    {
      if (checks && X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(session.get()), name.c_str()) != 1)
        return fail(to_error(Status::InvalidArgument, "this address cannot be checked"));
      return {};
    }
    if (checks)
    {
      SSL_set_hostflags(session.get(), name_flags(allows_wildcards));
      if (SSL_set1_host(session.get(), name.c_str()) != 1)
        return fail(to_error(Status::InvalidArgument, "this name cannot be checked"));
    }
    if (SSL_set_tlsext_host_name(session.get(), name.c_str()) != 1)
      return fail(to_error(Status::InvalidArgument, "this name cannot be asked for"));
    return {};
  }

  auto handshake(const Session &session) -> Step
  {
    ERR_clear_error();
    const int result = SSL_do_handshake(session.get());
    return result == 1 ? Step::Done : step_of(session, result);
  }

  auto get_handshake_error(const Session &session) -> Error
  {
    const long verdict = SSL_get_verify_result(session.get());
    if (verdict == X509_V_OK)
      return to_error(Status::ValidationFailed, "the handshake failed");
    ERR_clear_error();
    const char *reason = X509_verify_cert_error_string(verdict); // Never null.
    return Error::with_status(Status::ValidationFailed,
                              String::format("the certificate of the other side is refused: {}", reason));
  }

  auto write(const Session &session, Span<const u8> data) -> StepResult
  {
    ERR_clear_error();
    const int size = static_cast<int>(std::min<usize>(data.size(), INT_MAX));
    const int result = SSL_write(session.get(), data.data(), size);
    return result > 0 ? StepResult{Step::Done, static_cast<usize>(result)} : StepResult{step_of(session, result), 0};
  }

  auto read(const Session &session, Span<u8> into) -> StepResult
  {
    ERR_clear_error();
    const int size = static_cast<int>(std::min<usize>(into.size(), INT_MAX));
    const int result = SSL_read(session.get(), into.data(), size);
    return result > 0 ? StepResult{Step::Done, static_cast<usize>(result)} : StepResult{step_of(session, result), 0};
  }

  auto say_goodbye(const Session &session) -> void
  {
    ERR_clear_error();
    (void) SSL_shutdown(session.get());
    ERR_clear_error();
  }

  auto is_key_update_waiting(const Session &session) -> bool
  {
    return SSL_version(session.get()) == TLS1_3_VERSION &&
           SSL_get_key_update_type(session.get()) != SSL_KEY_UPDATE_NONE;
  }

  auto start_key_update(const Session &session) -> bool
  {
    ERR_clear_error();
    return SSL_key_update(session.get(), SSL_KEY_UPDATE_REQUESTED) == 1;
  }

  auto send_key_update(const Session &session) -> bool
  {
    // Writing nothing makes the library send the one that waits.
    return SSL_write(session.get(), nullptr, 0) == 0;
  }

  auto get_agreed(const Session &session) -> Agreed
  {
    const SSL *ssl = session.get();
    Agreed out;
    out.is_finished = SSL_is_init_finished(ssl) != 0;
    out.version = SSL_version(ssl) == TLS1_3_VERSION ? 13 : SSL_version(ssl) == TLS1_2_VERSION ? 12 : 0;
    out.group = to_text(SSL_get_group_name(SSL_get_group_id(ssl)));
    if (const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl); cipher != nullptr)
      out.cipher = to_text(SSL_CIPHER_get_name(cipher));
    const u8 *protocol = nullptr;
    unsigned protocol_size = 0;
    SSL_get0_alpn_selected(ssl, &protocol, &protocol_size);
    out.protocol = String(reinterpret_cast<const char *>(protocol), protocol_size);
    out.server_name = to_text(SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name));
    out.has_certificate = Certificate(SSL_get_peer_certificate(ssl)).is_there();
    out.is_verified = out.has_certificate && SSL_get_verify_result(ssl) == X509_V_OK;
    out.is_resumed = SSL_session_reused(ssl) != 0;
    out.has_early_data = SSL_early_data_accepted(ssl) != 0;
    return out;
  }

  auto has_peer_name(const Session &session, const String &name, bool allows_wildcards) -> bool
  {
    const Certificate certificate(SSL_get_peer_certificate(session.get()));
    if (!certificate.is_there())
      return false;
    if (is_ip_address(name))
      return X509_check_ip_asc(certificate.get(), name.c_str(), 0) == 1;
    return X509_check_host(certificate.get(), name.c_str(), name.size(), name_flags(allows_wildcards), nullptr) == 1;
  }

  auto export_key(const Session &session, StringView label, Span<u8> into) -> bool
  {
    ERR_clear_error();
    return SSL_export_keying_material(session.get(), into.data(), into.size(), label.data(), label.size(), nullptr, 0,
                                      0) == 1;
  }

  // -------------------------------------------------------------------------------------------------------------------
  // The encrypted bytes

  auto get_pending_input(const Session &session) -> usize
  {
    return BIO_ctrl_pending(SSL_get_rbio(session.get()));
  }

  auto give_input(const Session &session, Span<const u8> data) -> bool
  {
    ERR_clear_error();
    return data.empty() || BIO_write_all(SSL_get_rbio(session.get()), data.data(), data.size()) == 1;
  }

  auto take_output(const Session &session, Vec<u8> &into) -> void
  {
    BIO *output = SSL_get_wbio(session.get());
    while (true)
    {
      const usize pending = std::min<usize>(BIO_ctrl_pending(output), INT_MAX);
      if (pending == 0)
        return;
      const usize before = into.size();
      into.resize(before + pending);
      const int taken = BIO_read(output, into.data() + before, static_cast<int>(pending));
      into.resize(before + (taken > 0 ? static_cast<usize>(taken) : 0));
      if (taken <= 0)
        return;
    }
  }
} // namespace ianet::native

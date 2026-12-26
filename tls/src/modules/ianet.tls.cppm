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
 * @file ianet.tls.cppm
 * @brief TLS 1.2 and 1.3 for both sides, without any socket.
 *
 * @module ianet.tls
 *
 * A session here is only a state between two streams of bytes. Give it the encrypted bytes that come with feed(), and
 * read_into() gives the plain ones. Give it plain ones with write(), and send the encrypted bytes of get_output(). The
 * handshake runs by itself while you read. So it works with every kind of socket, and STARTTLS needs nothing special:
 * a connection starts to go through a session at some point.
 *
 * Old and weak things are not there: no version below 1.2, no cipher without forward secrecy, no resumption and no
 * early data. Names are only looked for in the subjectAltName of a certificate.
 */

export module ianet.tls;

export import auxid;

namespace ianet
{
  using namespace au;

  namespace internal
  {
    struct TlsShared;
  }

  export {
    enum class TlsVersion
    {
      V12,
      V13,
    };

    /** @brief A certificate with its private key, both as PEM text. */
    struct TlsCertificate
    {
      String chain_pem; ///< The certificate first, and then those between it and a root.
      String key_pem;
    };

    /** @brief The ways to agree on keys, the best first. The first one also holds against a quantum computer. */
    inline constexpr StringView DEFAULT_TLS_GROUPS = "X25519MLKEM768:X25519:P-256";

    struct TlsServerOptions
    {
      TlsCertificate certificate;
      TlsVersion oldest_version{TlsVersion::V12};
      /** What is spoken inside, such as "http/1.1", the best first (ALPN). If the client knows none of them, it fails.
       */
      Vec<String> protocols;
      /** If there are some, clients need a certificate from one of these roots. PEM text. */
      String client_roots_pem;
      /** If there are some, that certificate needs one of these names. */
      Vec<String> client_names;
      String groups{DEFAULT_TLS_GROUPS};
    };

    struct TlsClientOptions
    {
      /** Who can vouch for a server, as PEM text. Without any, it is whoever this computer trusts. */
      String roots_pem;
      TlsVersion oldest_version{TlsVersion::V12};
      /** What is spoken inside, such as "http/1.1", the best first (ALPN). */
      Vec<String> protocols;
      /** For servers that want to know who asks. */
      TlsCertificate certificate;
      /** A certificate for *.example.com is fine for api.example.com. */
      bool allows_wildcards{true};
      /**
       * Without this check, anybody in between can read and change everything. It is only for mail servers that would
       * otherwise send without any encryption.
       */
      bool checks_server{true};
      String groups{DEFAULT_TLS_GROUPS};
    };

    /** @brief What both sides agreed on. */
    struct TlsInfo
    {
      TlsVersion version{TlsVersion::V13};
      String cipher;
      String group;
      String protocol;    ///< The one of `protocols`, or empty.
      String server_name; ///< The name that the client asked for. Empty for an address.
      String peer_name;   ///< The name that was checked in the certificate of the other side, or empty.
    };

    /** @brief What a session waits for. */
    struct TlsWants
    {
      bool read{false};  ///< More bytes from the other side.
      bool write{false}; ///< That the bytes of get_output() go out.
      bool close{
          false}; ///< Its end: nothing more comes or goes. After finish() you can also close when the output is out.
    };

    /** @brief One connection. For one thread at a time. */
    class AU_SEND("its state is only memory, and AWS-LC lets any thread use a session, one at a time") TlsSession
    {
  public:
      TlsSession(const TlsSession &) = delete;
      auto operator=(const TlsSession &) -> TlsSession & = delete;
      TlsSession(TlsSession &&other) noexcept;
      auto operator=(TlsSession &&other) noexcept -> TlsSession &;
      ~TlsSession();

      /**
       * @brief Takes encrypted bytes from the other side.
       *
       * The error is Status::LimitExceeded if there is too much that nobody read. That does not happen to who asks
       * wants() first.
       */
      [[nodiscard]] auto feed(Span<const u8> bytes) -> Result<void>;
      /** @brief The other side sends nothing more. If it did not say goodbye before, reading says Status::Closed. */
      auto feed_end() -> void;

      /**
       * @brief Goes on with the handshake. True when it is done, and false if it needs more bytes.
       *
       * An error means that this is not who it should be, or that both know no common way. Send the output all the
       * same: it tells the other side why.
       */
      [[nodiscard]] auto shake_hands() -> Result<bool>;
      [[nodiscard]] auto is_ready() const -> bool;

      /** @brief Plain bytes that came. Empty if it needs more, and 0 at the end. Goes on with the handshake first. */
      [[nodiscard]] auto read_into(Span<u8> buffer) -> Result<Option<usize>>;
      /** @brief Encrypts all of @p data. Only after the handshake. has_room() says when to wait. */
      [[nodiscard]] auto write(Span<const u8> data) -> Result<void>;
      /**
       * @brief Says goodbye, so that the other side knows that nothing is missing.
       *
       * Nothing can be written after it, but what the other side still sends can be read.
       */
      auto finish() -> void;

      /** @brief The encrypted bytes that have to go out. Call drop_output() with how much of them went. */
      [[nodiscard]] auto get_output() const -> Span<const u8> AU_IN(self);
      auto drop_output(usize size) -> void;
      [[nodiscard]] auto has_room() const -> bool;

      [[nodiscard]] auto wants() const -> TlsWants;

      /** @brief Only after the handshake. */
      [[nodiscard]] auto get_info() const -> Result<TlsInfo>;
      /**
       * @brief A key that only both ends of this session know (RFC 8446, 7.5), for a protocol inside. Wipe it after
       * use.
       * @param label Says what it is for. Another one gives another key.
       */
      [[nodiscard]] auto export_key(StringView label, usize size) const -> Result<Vec<u8>>;
      /** @brief Changes the keys, for sessions that live long. Only with TLS 1.3. */
      [[nodiscard]] auto update_keys() -> Result<void>;

  private:
      friend class TlsServerContext;
      friend class TlsClientContext;
      struct State;
      explicit TlsSession(State state);

      [[nodiscard]] auto advance() -> Result<bool>;
      [[nodiscard]] auto check_peer() -> Result<void>;
      auto fail_with(Error error) -> Error;
      [[nodiscard]] auto get_failure() const -> Error;
      auto collect_output() -> void;

      Box<State> m_state;
      AU_INVARIANT(m_state != nullptr);
    };

    /** @brief Certificate and settings of a server, for all its sessions. A new certificate needs a new context. */
    class AU_SEND("its state never changes, and AWS-LC counts its owners across threads")
        AU_SYNC("its state never changes, and AWS-LC has locks for what it keeps") TlsServerContext
    {
  public:
      [[nodiscard]] static auto create(const TlsServerOptions &options) -> Result<TlsServerContext>;

      TlsServerContext(const TlsServerContext &) = delete;
      auto operator=(const TlsServerContext &) -> TlsServerContext & = delete;
      TlsServerContext(TlsServerContext &&other) noexcept;
      auto operator=(TlsServerContext &&other) noexcept -> TlsServerContext &;
      ~TlsServerContext();

      /** @brief For one new connection. The session can outlive this context. */
      [[nodiscard]] auto create_session() const -> Result<TlsSession>;

  private:
      explicit TlsServerContext(Arc<const internal::TlsShared> shared);

      Arc<const internal::TlsShared> m_shared;
    };

    /** @brief Trusted roots and settings of a client, for all its sessions. */
    class AU_SEND("its state never changes, and AWS-LC counts its owners across threads")
        AU_SYNC("its state never changes, and AWS-LC has locks for what it keeps") TlsClientContext
    {
  public:
      [[nodiscard]] static auto create(const TlsClientOptions &options = {}) -> Result<TlsClientContext>;

      TlsClientContext(const TlsClientContext &) = delete;
      auto operator=(const TlsClientContext &) -> TlsClientContext & = delete;
      TlsClientContext(TlsClientContext &&other) noexcept;
      auto operator=(TlsClientContext &&other) noexcept -> TlsClientContext &;
      ~TlsClientContext();

      /** @param server_name The name or address that the certificate of the server has to have. */
      [[nodiscard]] auto create_session(StringView server_name) const -> Result<TlsSession>;

  private:
      explicit TlsClientContext(Arc<const internal::TlsShared> shared);

      Arc<const internal::TlsShared> m_shared;
    };
  }
} // namespace ianet

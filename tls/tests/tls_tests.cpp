// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

#include <algorithm>
#include <array>

#include <auxid/macros.hpp>

import auxid;
import ianet.tls;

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

  auto fixture(StringView name) -> Result<String>
  {
    return filesystem::read_file(String::format("{}{}", FIXTURES, name));
  }

  auto certificate(StringView name) -> Result<TlsCertificate>
  {
    TlsCertificate out;
    out.chain_pem = AU_TRY(fixture(String::format("{}.crt", name)));
    out.key_pem = AU_TRY(fixture(String::format("{}.key", name)));
    return out;
  }

  auto server_options(StringView name = "server") -> Result<TlsServerOptions>
  {
    TlsServerOptions out;
    out.certificate = AU_TRY(certificate(name));
    return out;
  }

  auto client_options(StringView root = "ca") -> Result<TlsClientOptions>
  {
    TlsClientOptions out;
    out.roots_pem = AU_TRY(fixture(String::format("{}.crt", root)));
    return out;
  }

  auto bytes_of(StringView text) -> Vec<u8>
  {
    Vec<u8> out;
    for (const char c : text)
      out.push_back(static_cast<u8>(c));
    return out;
  }

  // ---- Two sessions, and the line between them

  struct Pair
  {
    TlsSession client;
    TlsSession server;
  };

  auto create_pair(const TlsServerOptions &for_server, const TlsClientOptions &for_client,
                   StringView name = "127.0.0.1") -> Result<Pair>
  {
    // The contexts end here. The sessions have to live on without them.
    const TlsServerContext server = AU_TRY(TlsServerContext::create(for_server));
    const TlsClientContext client = AU_TRY(TlsClientContext::create(for_client));
    TlsSession one = AU_TRY(client.create_session(name));
    TlsSession other = AU_TRY(server.create_session());
    return Pair{std::move(one), std::move(other)};
  }

  auto create_default_pair() -> Result<Pair>
  {
    const TlsServerOptions for_server = AU_TRY(server_options());
    const TlsClientOptions for_client = AU_TRY(client_options());
    return create_pair(for_server, for_client);
  }

  auto carry(TlsSession &from, TlsSession &to, usize step = 100000) -> Result<usize>
  {
    usize moved = 0;
    while (from.wants().write)
    {
      const Span<const u8> output = from.get_output();
      const usize size = std::min(step, output.size());
      AU_TRY(to.feed(output.first(size)));
      from.drop_output(size);
      moved += size;
    }
    return moved;
  }

  // Both sides until they are done. The error is that of the client, if both have one.
  auto shake_hands(Pair &pair, usize step = 100000) -> Result<void>
  {
    for (int i = 0; i < 20; ++i)
    {
      const bool client = AU_TRY(pair.client.shake_hands());
      AU_TRY(carry(pair.client, pair.server, step));
      const auto server = pair.server.shake_hands();
      AU_TRY(carry(pair.server, pair.client, step));
      if (server.is_err())
      {
        AU_TRY(pair.client.shake_hands());
        return fail(server.unwrap_err());
      }
      if (client && *server)
        return {};
    }
    return fail("the handshake does not end");
  }

  auto create_ready_pair() -> Result<Pair>
  {
    Pair pair = AU_TRY(create_default_pair());
    AU_TRY(shake_hands(pair));
    return pair;
  }

  // All that can be read now.
  auto read_all(TlsSession &from) -> Result<Vec<u8>>
  {
    Vec<u8> out;
    std::array<u8, 1000> piece{};
    while (true)
    {
      const Option<usize> got = AU_TRY(from.read_into(piece));
      if (!got.has_value() || *got == 0)
        return out;
      for (usize i = 0; i < *got; ++i)
        out.push_back(piece[i]);
    }
  }

  auto say(TlsSession &from, TlsSession &to, StringView text) -> Result<void>
  {
    AU_TRY(from.write(bytes_of(text)));
    AU_TRY(carry(from, to));
    const Vec<u8> got = AU_TRY(read_all(to));
    return expect(got == bytes_of(text), "what was said arrives");
  }

  // ---- Handshakes

  auto conversation() -> Result<void>
  {
    Pair pair = AU_TRY(create_default_pair());
    AU_TRY(expect(!pair.client.is_ready(), "not ready yet"));
    AU_TRY(expect_status(pair.client.write(bytes_of("early")), Status::InvalidState, "writing too early"));
    AU_TRY(expect_status(pair.client.get_info(), Status::InvalidState, "asking too early"));
    AU_TRY(expect_status(pair.client.export_key("x", 32), Status::InvalidState, "a key too early"));
    AU_TRY(shake_hands(pair));
    AU_TRY(expect(pair.client.is_ready() && pair.server.is_ready(), "ready"));
    AU_TRY(say(pair.client, pair.server, "ping"));
    AU_TRY(say(pair.server, pair.client, "pong"));

    const TlsInfo info = AU_TRY(pair.client.get_info());
    AU_TRY(expect(info.version == TlsVersion::V13, "the version"));
    AU_TRY(expect(info.group == "X25519MLKEM768", "the group"));
    AU_TRY(expect(info.peer_name == "127.0.0.1", "who it is"));
    AU_TRY(expect(!info.cipher.empty() && info.protocol.empty(), "the rest"));
    return expect(AU_TRY(pair.server.get_info()).server_name.empty(), "an address is no name to ask for");
  }

  auto byte_by_byte() -> Result<void>
  {
    Pair pair = AU_TRY(create_default_pair());
    AU_TRY(shake_hands(pair, 1));
    AU_TRY(pair.client.write(bytes_of("slow")));
    AU_TRY(carry(pair.client, pair.server, 1));
    const Vec<u8> got = AU_TRY(read_all(pair.server));
    return expect(got == bytes_of("slow"), "it arrives");
  }

  auto much_data() -> Result<void>
  {
    Pair pair = AU_TRY(create_ready_pair());
    Vec<u8> sent;
    for (usize i = 0; i < 1000000; ++i)
      sent.push_back(static_cast<u8>(i * 7 + i / 251));
    AU_TRY(pair.client.write(sent));
    AU_TRY(expect(!pair.client.has_room(), "it says that it is full"));

    Vec<u8> got;
    while (pair.client.wants().write)
    {
      while (pair.client.wants().write && pair.server.wants().read)
      {
        const Span<const u8> output = pair.client.get_output();
        const usize size = std::min<usize>(50000, output.size());
        AU_TRY(pair.server.feed(output.first(size)));
        pair.client.drop_output(size);
      }
      const Vec<u8> piece = AU_TRY(read_all(pair.server));
      AU_TRY(expect(!piece.empty(), "it goes on"));
      for (const u8 b : piece)
        got.push_back(b);
    }
    return expect(got == sent, "all of it arrives");
  }

  auto unread_data_has_a_limit() -> Result<void>
  {
    Pair pair = AU_TRY(create_ready_pair());
    const Vec<u8> zeros = [] {
      Vec<u8> out;
      out.resize(100000);
      return out;
    }();
    for (int i = 0; i < 3; ++i)
    {
      AU_TRY(pair.client.write(zeros));
      AU_TRY(expect(pair.server.wants().read, "there is room"));
      AU_TRY(carry(pair.client, pair.server, 200000));
    }
    AU_TRY(expect(!pair.server.wants().read, "it is full"));
    AU_TRY(expect_status(pair.server.feed(zeros), Status::LimitExceeded, "more"));
    // It was not taken, so nothing is broken.
    return expect(AU_TRY(read_all(pair.server)).size() == 300000, "all of it is there");
  }

  // ---- Who it is

  auto unknown_authority() -> Result<void>
  {
    const TlsServerOptions for_server = AU_TRY(server_options("wildcard"));
    const TlsClientOptions for_client = AU_TRY(client_options("ca"));
    Pair pair = AU_TRY(create_pair(for_server, for_client));
    const auto refused = shake_hands(pair);
    AU_TRY(expect_status(refused, Status::ValidationFailed, "nobody knows it"));
    AU_TRY(
        expect(refused.unwrap_err().describe().find("is refused: ") != String::npos, refused.unwrap_err().describe()));
    // It says so to the server, and then it wants to go.
    AU_TRY(expect(AU_TRY(carry(pair.client, pair.server)) > 0, "it says why"));
    AU_TRY(expect(pair.client.wants().close, "it wants to close"));
    AU_TRY(expect_status(pair.client.write(bytes_of("secret")), Status::ValidationFailed, "nothing goes out"));
    AU_TRY(expect(pair.client.get_output().empty(), "nothing at all"));
    return expect_status(pair.server.shake_hands(), Status::ValidationFailed, "the server hears it");
  }

  auto other_names() -> Result<void>
  {
    const TlsServerOptions for_server = AU_TRY(server_options());
    const TlsClientOptions for_client = AU_TRY(client_options());
    for (const StringView name : {StringView("127.0.0.2"), StringView("localhost"), StringView("::1")})
    {
      Pair pair = AU_TRY(create_pair(for_server, for_client, name));
      const auto refused = shake_hands(pair);
      AU_TRY(expect_status(refused, Status::ValidationFailed, name));
      AU_TRY(expect(refused.unwrap_err().describe().find("mismatch") != String::npos, "it is the name"));
    }
    const TlsClientContext context = AU_TRY(TlsClientContext::create(for_client));
    for (const StringView name : {StringView(""), StringView("a b"), StringView("*.example.test")})
      AU_TRY(expect_status(context.create_session(name), Status::InvalidArgument, "no name"));
    String with_zero("a");
    with_zero.push_back('\0');
    with_zero.push_back('b');
    return expect_status(context.create_session(with_zero), Status::InvalidArgument, "a zero");
  }

  auto wildcard(StringView name, bool allowed) -> Result<TlsInfo>
  {
    TlsClientOptions options = AU_TRY(client_options("wildcard"));
    options.allows_wildcards = allowed;
    Pair pair = AU_TRY(create_pair(AU_TRY(server_options("wildcard")), options, name));
    AU_TRY(shake_hands(pair));
    return pair.server.get_info();
  }

  auto wildcards() -> Result<void>
  {
    AU_TRY(expect(AU_TRY(wildcard("api.example.test", true)).server_name == "api.example.test", "the server knows"));
    AU_TRY(expect_status(wildcard("api.example.test", false), Status::ValidationFailed, "not allowed"));
    AU_TRY(expect_status(wildcard("a.b.example.test", true), Status::ValidationFailed, "two labels"));
    return expect_status(wildcard("example.test", true), Status::ValidationFailed, "no label");
  }

  auto unchecked_server() -> Result<void>
  {
    TlsClientOptions options;
    options.checks_server = false;
    Pair pair = AU_TRY(create_pair(AU_TRY(server_options("wildcard")), options, "mail.other.test"));
    AU_TRY(shake_hands(pair));
    AU_TRY(say(pair.client, pair.server, "hello"));
    return expect(AU_TRY(pair.client.get_info()).peer_name.empty(), "it does not claim to know who it is");
  }

  auto clients_with_certificates() -> Result<void>
  {
    TlsServerOptions for_server = AU_TRY(server_options());
    for_server.client_roots_pem = AU_TRY(fixture("wildcard.crt"));
    TlsClientOptions with = AU_TRY(client_options());
    with.certificate = AU_TRY(certificate("wildcard"));

    Pair good = AU_TRY(create_pair(for_server, with));
    AU_TRY(shake_hands(good));
    AU_TRY(say(good.client, good.server, "it is me"));

    Pair without = AU_TRY(create_pair(for_server, AU_TRY(client_options())));
    AU_TRY(expect_status(shake_hands(without), Status::ValidationFailed, "no certificate"));

    TlsClientOptions other = AU_TRY(client_options());
    other.certificate = AU_TRY(certificate("server"));
    Pair unknown = AU_TRY(create_pair(for_server, other));
    AU_TRY(expect_status(shake_hands(unknown), Status::ValidationFailed, "from nobody known"));

    for_server.client_names.push_back(String("somebody.test"));
    Pair stranger = AU_TRY(create_pair(for_server, with));
    AU_TRY(expect_status(shake_hands(stranger), Status::ValidationFailed, "another name"));
    AU_TRY(expect(!stranger.server.is_ready(), "the server does not go on"));

    for_server.client_roots_pem = AU_TRY(fixture("ca.crt"));
    for_server.client_names.push_back(String("127.0.0.1"));
    Pair known = AU_TRY(create_pair(for_server, other));
    AU_TRY(shake_hands(known));
    return expect(AU_TRY(known.server.get_info()).peer_name == "127.0.0.1", "the server knows who it is");
  }

  // ---- What both agree on

  auto protocols() -> Result<void>
  {
    TlsServerOptions for_server = AU_TRY(server_options());
    for_server.protocols.push_back(String("h2"));
    for_server.protocols.push_back(String("http/1.1"));
    TlsClientOptions for_client = AU_TRY(client_options());

    Pair silent = AU_TRY(create_pair(for_server, for_client));
    AU_TRY(shake_hands(silent));
    AU_TRY(expect(AU_TRY(silent.server.get_info()).protocol.empty(), "the client asked for none"));

    for_client.protocols.push_back(String("http/1.1"));
    Pair same = AU_TRY(create_pair(for_server, for_client));
    AU_TRY(shake_hands(same));
    AU_TRY(expect(AU_TRY(same.client.get_info()).protocol == "http/1.1", "the client knows"));
    AU_TRY(expect(AU_TRY(same.server.get_info()).protocol == "http/1.1", "the server knows"));

    for_client.protocols.push_back(String("h2"));
    Pair both = AU_TRY(create_pair(for_server, for_client));
    AU_TRY(shake_hands(both));
    AU_TRY(expect(AU_TRY(both.client.get_info()).protocol == "h2", "the server decides"));

    for_client.protocols.clear();
    for_client.protocols.push_back(String("smtp"));
    Pair none = AU_TRY(create_pair(for_server, for_client));
    AU_TRY(expect_status(shake_hands(none), Status::ValidationFailed, "nothing in common"));

    for_client.protocols.push_back(String());
    return expect_status(TlsClientContext::create(for_client), Status::InvalidArgument, "an empty name");
  }

  auto groups() -> Result<void>
  {
    TlsServerOptions for_server = AU_TRY(server_options());
    TlsClientOptions for_client = AU_TRY(client_options());
    for_server.groups = String("P-256");
    // The client guesses another group first, so this needs one more round.
    Pair older = AU_TRY(create_pair(for_server, for_client));
    AU_TRY(shake_hands(older));
    AU_TRY(expect(AU_TRY(older.client.get_info()).group == "P-256", "what the server can do"));

    for_client.groups = String("X25519");
    Pair none = AU_TRY(create_pair(for_server, for_client));
    AU_TRY(expect_status(shake_hands(none), Status::ValidationFailed, "nothing in common"));

    for_client.groups = String("X25519:nonsense");
    return expect_status(TlsClientContext::create(for_client), Status::InvalidArgument, "no such group");
  }

  // ---- The end

  auto goodbye() -> Result<void>
  {
    Pair pair = AU_TRY(create_ready_pair());
    std::array<u8, 100> buffer{};
    AU_TRY(pair.client.write(bytes_of("last words")));
    pair.client.finish();
    AU_TRY(expect_status(pair.client.write(bytes_of("more")), Status::InvalidState, "after the end"));
    AU_TRY(carry(pair.client, pair.server));
    pair.server.feed_end();
    AU_TRY(expect(AU_TRY(pair.server.read_into(buffer)).value_or(0) == 10, "the last words"));
    AU_TRY(expect(AU_TRY(pair.server.read_into(buffer)).value_or(99) == 0, "and the end"));
    AU_TRY(expect(AU_TRY(pair.server.read_into(buffer)).value_or(99) == 0, "again"));

    // The other direction still works.
    AU_TRY(expect(!pair.client.wants().close && pair.client.wants().read, "the client still listens"));
    AU_TRY(say(pair.server, pair.client, "answer"));
    pair.server.finish();
    AU_TRY(carry(pair.server, pair.client));
    AU_TRY(expect(AU_TRY(pair.client.read_into(buffer)).value_or(99) == 0, "the end here too"));
    return expect(pair.client.wants().close && pair.server.wants().close, "both can close");
  }

  auto cut_connection() -> Result<void>
  {
    Pair pair = AU_TRY(create_ready_pair());
    std::array<u8, 100> buffer{};
    AU_TRY(pair.client.write(bytes_of("half of")));
    AU_TRY(carry(pair.client, pair.server));
    pair.server.feed_end();
    AU_TRY(expect(AU_TRY(pair.server.read_into(buffer)).value_or(0) == 7, "what came is there"));
    AU_TRY(expect_status(pair.server.read_into(buffer), Status::Closed, "but no goodbye"));

    Pair early = AU_TRY(create_default_pair());
    AU_TRY(expect(!AU_TRY(early.client.shake_hands()), "it waits"));
    early.client.feed_end();
    AU_TRY(expect_status(early.client.shake_hands(), Status::Closed, "cut in the handshake"));
    early.server.finish();
    return expect(early.server.wants().close, "ended before it began");
  }

  // ---- Attacks

  auto changed_bytes() -> Result<void>
  {
    Pair pair = AU_TRY(create_ready_pair());
    AU_TRY(pair.client.write(bytes_of("pay 10")));
    Vec<u8> record;
    for (const u8 b : pair.client.get_output())
      record.push_back(b);
    record.back() = static_cast<u8>(record.back() ^ 1U);
    AU_TRY(pair.server.feed(record));
    AU_TRY(expect_status(read_all(pair.server), Status::ValidationFailed, "a changed byte"));
    AU_TRY(expect_status(read_all(pair.server), Status::ValidationFailed, "it stays broken"));
    return expect(pair.server.wants().write, "it says so");
  }

  auto repeated_record() -> Result<void>
  {
    Pair pair = AU_TRY(create_ready_pair());
    AU_TRY(pair.client.write(bytes_of("pay 10")));
    AU_TRY(pair.server.feed(pair.client.get_output()));
    AU_TRY(expect(AU_TRY(read_all(pair.server)).size() == 6, "once"));
    AU_TRY(pair.server.feed(pair.client.get_output()));
    return expect_status(read_all(pair.server), Status::ValidationFailed, "twice");
  }

  auto other_protocols() -> Result<void>
  {
    Pair pair = AU_TRY(create_default_pair());
    AU_TRY(pair.server.feed(bytes_of("GET / HTTP/1.1\r\nHost: a\r\n\r\n")));
    AU_TRY(expect_status(pair.server.shake_hands(), Status::ValidationFailed, "HTTP is no TLS"));
    AU_TRY(pair.client.feed(bytes_of("220 mail.example.test ESMTP ready\r\n")));
    return expect_status(pair.client.shake_hands(), Status::ValidationFailed, "neither is SMTP");
  }

  // ---- Keys

  auto new_keys() -> Result<void>
  {
    Pair pair = AU_TRY(create_ready_pair());
    AU_TRY(pair.client.update_keys());
    AU_TRY(expect(AU_TRY(carry(pair.client, pair.server)) > 0, "the client says so"));
    AU_TRY(expect(AU_TRY(read_all(pair.server)).empty(), "it is no data"));
    // The answer must not wait for data, which may never come.
    AU_TRY(expect(AU_TRY(carry(pair.server, pair.client)) > 0, "the server answers"));
    AU_TRY(say(pair.client, pair.server, "with new keys"));
    return say(pair.server, pair.client, "here too");
  }

  auto exported_keys() -> Result<void>
  {
    Pair pair = AU_TRY(create_ready_pair());
    const Vec<u8> key = AU_TRY(pair.client.export_key("EXPERIMENTAL test", 32));
    AU_TRY(expect(key.size() == 32 && key == AU_TRY(pair.server.export_key("EXPERIMENTAL test", 32)), "the same"));
    AU_TRY(expect(key != AU_TRY(pair.client.export_key("EXPERIMENTAL other", 32)), "another label"));
    Pair other = AU_TRY(create_ready_pair());
    AU_TRY(expect(key != AU_TRY(other.client.export_key("EXPERIMENTAL test", 32)), "another session"));
    return expect_status(pair.client.export_key("", 32), Status::InvalidArgument, "no label");
  }

  // ---- Settings

  auto wrong_settings() -> Result<void>
  {
    AU_TRY(expect_status(TlsServerContext::create({}), Status::ParseError, "no certificate"));
    TlsServerOptions options = AU_TRY(server_options());
    options.certificate.key_pem = String();
    AU_TRY(expect_status(TlsServerContext::create(options), Status::ParseError, "no key"));
    options.certificate.key_pem = AU_TRY(fixture("wildcard.key"));
    AU_TRY(expect_status(TlsServerContext::create(options), Status::InvalidArgument, "another key"));
    options = AU_TRY(server_options());
    options.client_names.push_back(String("somebody.test"));
    AU_TRY(expect_status(TlsServerContext::create(options), Status::InvalidArgument, "names without roots"));
    options.client_names.clear();
    options.client_roots_pem = String("hello");
    AU_TRY(expect_status(TlsServerContext::create(options), Status::ParseError, "roots that are none"));
    TlsClientOptions client;
    client.roots_pem = String("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    AU_TRY(expect_status(TlsClientContext::create(client), Status::ParseError, "a root that is none"));
    // A chain that ends with something broken is an error too, and not a shorter chain.
    options = AU_TRY(server_options());
    options.certificate.chain_pem += client.roots_pem;
    return expect_status(TlsServerContext::create(options), Status::ParseError, "a broken chain");
  }

  auto system_roots() -> Result<void>
  {
    const TlsServerOptions for_server = AU_TRY(server_options());
    Pair pair = AU_TRY(create_pair(for_server, {}));
    return expect_status(shake_hands(pair), Status::ValidationFailed, "this computer does not know our root");
  }

  struct Test
  {
    StringView AU_IN(static) name;
    auto (*run)() -> Result<void>;
  };

  constexpr std::array TESTS{
      Test{"a conversation", conversation},
      Test{"byte by byte", byte_by_byte},
      Test{"much data", much_data},
      Test{"unread data has a limit", unread_data_has_a_limit},
      Test{"unknown authority", unknown_authority},
      Test{"other names", other_names},
      Test{"wildcards", wildcards},
      Test{"unchecked server", unchecked_server},
      Test{"clients with certificates", clients_with_certificates},
      Test{"protocols", protocols},
      Test{"groups", groups},
      Test{"goodbye", goodbye},
      Test{"cut connection", cut_connection},
      Test{"changed bytes", changed_bytes},
      Test{"repeated record", repeated_record},
      Test{"other protocols", other_protocols},
      Test{"new keys", new_keys},
      Test{"exported keys", exported_keys},
      Test{"wrong settings", wrong_settings},
      Test{"system roots", system_roots},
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

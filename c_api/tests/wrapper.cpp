// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

// The C++17 wrapper, with any compiler. The network is this computer talking to itself.

#include <ianet/ianet.hpp>

#include <atomic>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <type_traits>

namespace
{
  std::atomic<int> g_failures{0};

  auto expect(bool ok, const char *what) -> void
  {
    if (ok)
      return;
    std::printf("FAILED: %s\n", what);
    ++g_failures;
  }

  // The value, or the end of the program with the reason.
  template<typename T> auto must(ianet::Result<T> result, const char *what) -> T
  {
    if (result.is_err())
    {
      std::printf("FAILED: %s: %s\n", what, result.unwrap_err().describe().c_str());
      std::exit(1);
    }
    return std::move(result).unwrap();
  }

  auto must(const ianet::Result<void> &result, const char *what) -> void
  {
    if (result.is_ok())
      return;
    std::printf("FAILED: %s: %s\n", what, result.unwrap_err().describe().c_str());
    std::exit(1);
  }

  auto read_file(const char *name) -> std::string
  {
    std::ifstream file(std::string(FIXTURES) + name, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
  }

  auto bytes_of(std::string_view text) -> std::vector<std::uint8_t>
  {
    return std::vector<std::uint8_t>(text.begin(), text.end());
  }

  template<typename T>
  inline constexpr bool IS_HANDLE = !std::is_default_constructible_v<T> && !std::is_copy_constructible_v<T> &&
                                    std::is_nothrow_move_constructible_v<T>;
  static_assert(IS_HANDLE<ianet::Connection> && IS_HANDLE<ianet::Listener> && IS_HANDLE<ianet::UdpSocket>);
  static_assert(IS_HANDLE<ianet::Poller> && IS_HANDLE<ianet::Waker> && IS_HANDLE<ianet::Hasher>);
  static_assert(IS_HANDLE<ianet::CipherKey> && IS_HANDLE<ianet::PublicKey> && IS_HANDLE<ianet::PrivateKey>);
  static_assert(IS_HANDLE<ianet::TlsServerContext> && IS_HANDLE<ianet::TlsClientContext>);
  static_assert(IS_HANDLE<ianet::TlsSession> && IS_HANDLE<ianet::WebServer> && IS_HANDLE<ianet::WebClient>);

  constexpr std::uint32_t WAIT_MS = 10000;

  auto check_net() -> void
  {
    const auto wrong = ianet::Endpoint::parse("nothing");
    expect(wrong.is_err() && wrong.unwrap_err().status() == ianet::Status::ParseError, "no endpoint");
    expect(wrong.is_err() && wrong.unwrap_err().describe().rfind("parse_error: ", 0) == 0, "the text");
    expect(must(ianet::Endpoint::parse("[::1]:80"), "parse").to_string() == "[::1]:80", "an endpoint");
    expect(must(ianet::IpAddress::parse("::1"), "parse") == ianet::IpAddress::loopback(ianet::AddressFamily::V6),
           "the same address");
    expect(!ianet::IpAddress::any(ianet::AddressFamily::V4).is_loopback(), "any");
    expect(must(ianet::resolve("127.0.0.1", 5), "resolve").front().to_string() == "127.0.0.1:5", "resolve");

    const ianet::Endpoint here{ianet::IpAddress::loopback(ianet::AddressFamily::V4), 0};
    const ianet::Listener listener = must(ianet::Listener::listen(here), "listen");
    expect(!must(listener.try_accept(), "try accept").has_value(), "nobody there");
    ianet::Poller poller = must(ianet::Poller::create(), "a poller");
    must(poller.watch(listener, 5, ianet::Interest::Read), "watch");
    expect(must(poller.try_wait(4), "try wait").empty(), "no events");
    const ianet::Connection client =
        must(ianet::Connection::connect(must(listener.get_local_endpoint(), "where")), "connect");
    const auto events = must(poller.wait(4, WAIT_MS), "wait");
    expect(events.size() == 1 && events[0].key == 5 && events[0].can_read, "somebody comes");
    must(poller.unwatch(listener), "unwatch");
    const ianet::Connection server = must(listener.accept(WAIT_MS), "accept");
    expect(must(client.get_local_endpoint(), "one") == must(server.get_remote_endpoint(), "two"), "both ends");
    std::array<char, 4> buffer{};
    expect(!must(server.try_read_into(buffer.data(), buffer.size()), "try read").has_value(), "nothing yet");
    must(client.write("abc", 3, WAIT_MS), "write");
    expect(must(server.read(16, WAIT_MS), "read") == bytes_of("abc"), "the bytes");
    expect(must(server.try_write("d", 1), "try write") == 1, "a byte");
    must(server.finish_writing(), "finish");
    expect(must(client.read(16, WAIT_MS), "read") == bytes_of("d"), "the answer");
    expect(must(client.read(16, WAIT_MS), "read").empty(), "the end");
    client.shutdown();
    const ianet::Waker waker = poller.create_waker();
    waker.wake();
    expect(must(poller.wait(4), "wait").empty(), "it wakes up");

    const ianet::UdpSocket udp = must(ianet::UdpSocket::open(here), "open");
    const ianet::Endpoint own = must(udp.get_local_endpoint(), "where");
    must(udp.send_to("hello", 5, own, WAIT_MS), "send");
    const ianet::Datagram message = must(udp.receive_into(buffer.data(), buffer.size(), WAIT_MS), "receive");
    expect(message.size == 4 && message.is_cut && message.sender == own, "a message");
    expect(!must(udp.try_receive_into(buffer.data(), buffer.size()), "try receive").has_value(), "only one");
  }

  auto check_http() -> void
  {
    ianet::HttpServerConnection server;
    ianet::HttpClientConnection client(ianet::HttpLimits{});
    expect(ianet::get_reason(404) == "Not Found", "a reason");
    ianet::HttpRequest request;
    request.method = "PUT";
    request.target = "/x";
    request.headers.push_back({"Host", "example.com"});
    must(client.request(request, "body", 4), "ask");
    expect(client.wants().write, "it wants to write");
    const ianet::Bytes out = client.get_output();
    server.feed(out.data, out.size);
    client.drop_output(out.size);
    const auto head = must(server.next(), "next");
    expect(head.has_value() && head->kind == ianet::HttpRequestEventKind::Head && head->request.method == "PUT",
           "a head");
    expect(head.has_value() && head->request.find_header("HOST") == std::string_view("example.com"), "a header");
    expect(head.has_value() && !head->request.find_header("nothing").has_value(), "no header");
    const auto body = must(server.next(), "next");
    expect(body.has_value() && body->body == bytes_of("body"), "a body");
    const auto end = must(server.next(), "next");
    expect(end.has_value() && end->kind == ianet::HttpRequestEventKind::End, "the end");
    expect(!must(server.next(), "next").has_value(), "nothing more");
    ianet::HttpResponse response;
    response.status = 204;
    must(server.respond(response), "answer");
    const ianet::Bytes back = server.get_output();
    client.feed(back.data, back.size);
    server.drop_output(back.size);
    const auto answer = must(client.next(), "next");
    expect(answer.has_value() && answer->response.status == 204 && answer->response.reason == "No Content", "204");
    server.feed("what?\r\n\r\n", 9);
    expect(server.next().is_err() && server.get_refusal_status() == 400, "no HTTP");
    expect(client.take_unread().empty() && !client.is_tunnel(), "no tunnel");
  }

  auto check_crypto() -> void
  {
    const auto abc = must(ianet::hash(ianet::HashAlgorithm::Sha512, "abc", 3), "hash");
    expect(abc.size() == ianet::get_hash_size(ianet::HashAlgorithm::Sha512) && abc[0] == 0xDD, "SHA-512");
    ianet::Hasher hasher = must(ianet::Hasher::create(ianet::HashAlgorithm::Sha512), "a hasher");
    hasher.update("ab", 2);
    hasher.update("c", 1);
    expect(ianet::is_equal_in_constant_time(must(hasher.get_hash(), "hash"), abc), "in pieces");
    const auto secret = ianet::create_random_bytes(32);
    expect(must(ianet::authenticate(ianet::HashAlgorithm::Sha256, secret, "a", 1), "HMAC").size() == 32, "HMAC");
    const auto key = must(ianet::derive_key(ianet::HashAlgorithm::Sha256, secret, {}, "a test", 16), "derive");
    const auto cipher = must(ianet::CipherKey::create(ianet::CipherAlgorithm::Aes128Gcm, key), "a cipher");
    auto sealed = must(cipher.seal(ianet::Nonce{}, bytes_of("text"), bytes_of("extra")), "seal");
    expect(sealed.size() == 4 + ianet::SEAL_OVERHEAD, "its size");
    expect(must(cipher.open(ianet::Nonce{}, sealed, bytes_of("extra")), "open") == bytes_of("text"), "the text");
    sealed[0] ^= 1;
    expect(cipher.open(ianet::Nonce{}, sealed, bytes_of("extra")).is_err(), "changed");

    const auto private_key = must(ianet::PrivateKey::create(ianet::KeyKind::EcdsaP256), "a key");
    const auto same = must(ianet::PrivateKey::parse_pem(must(private_key.to_pem(), "PEM")), "and back");
    const auto signature = must(same.sign("abc", 3), "sign");
    const auto public_key = must(private_key.get_public_key(), "its public key");
    expect(public_key.get_kind() == ianet::KeyKind::EcdsaP256 && public_key.get_bits() == 256, "its kind");
    expect(public_key.is_signed("abc", 3, signature) && !public_key.is_signed("abd", 3, signature), "signed");
    expect(must(ianet::PublicKey::parse_pem(must(public_key.to_pem(), "PEM")), "back").is_signed("abc", 3, signature),
           "the same key");
  }

  auto check_tls() -> void
  {
    ianet::TlsServerOptions server_options;
    server_options.certificate = {read_file("server.crt"), read_file("server.key")};
    server_options.protocols = {"test"};
    ianet::TlsClientOptions client_options;
    client_options.roots_pem = read_file("ca.crt");
    client_options.protocols = {"other", "test"};
    ianet::TlsSession server =
        must(must(ianet::TlsServerContext::create(server_options), "a server").create_session(), "its session");
    ianet::TlsSession client =
        must(must(ianet::TlsClientContext::create(client_options), "a client").create_session("127.0.0.1"), "one");
    const auto move_bytes = [](ianet::TlsSession &from, ianet::TlsSession &to) {
      const ianet::Bytes bytes = from.get_output();
      if (bytes.size != 0)
        must(to.feed(bytes.data, bytes.size), "feed");
      from.drop_output(bytes.size);
    };
    for (int i = 0; i < 10 && !(client.is_ready() && server.is_ready()); ++i)
    {
      (void) must(client.shake_hands(), "shake hands");
      move_bytes(client, server);
      (void) must(server.shake_hands(), "shake hands");
      move_bytes(server, client);
    }
    const ianet::TlsInfo info = must(client.get_info(), "what they agreed on");
    expect(info.version == ianet::TlsVersion::V13 && info.protocol == "test" && info.peer_name == "127.0.0.1", "it");
    expect(must(client.export_key("x", 16), "a key") == must(server.export_key("x", 16), "a key"), "the same key");
    must(client.write("hello", 5), "write");
    client.finish();
    move_bytes(client, server);
    std::array<char, 16> buffer{};
    expect(must(server.read_into(buffer.data(), 16), "read") == std::optional<std::size_t>(5), "five bytes");
    expect(must(server.read_into(buffer.data(), 16), "read") == std::optional<std::size_t>(0), "the end");
    client_options.certificate.chain_pem = "nothing";
    expect(ianet::TlsClientContext::create(client_options).is_err(), "no certificate");
  }

  auto check_web() -> void
  {
    ianet::WebServerOptions options;
    options.tls.emplace();
    options.tls->certificate = {read_file("server.crt"), read_file("server.key")};
    int calls = 0;
    options.threads = 1;
    ianet::WebServer first =
        must(ianet::WebServer::listen(options,
                                      [&calls](ianet::WebRequest request) {
                                        ++calls;
                                        ianet::WebResponse out = ianet::WebResponse::from_text(
                                            201, request.head.method + " " + request.head.target);
                                        out.body.insert(out.body.end(), request.body.begin(), request.body.end());
                                        return out;
                                      }),
             "a server");
    ianet::WebServer server = std::move(first); // The handler moves with it.
    ianet::WebClientOptions client_options;
    client_options.timeout_ms = WAIT_MS;
    client_options.tls.roots_pem = read_file("ca.crt");
    const ianet::WebClient client = must(ianet::WebClient::create(client_options), "a client");
    const std::string url = "https://" + server.get_local_endpoint().to_string();
    const ianet::WebResponse got = must(client.get(url + "/a"), "get");
    expect(got.head.status == 201 && got.to_text() == "GET /a", "get");
    expect(got.head.find_header("content-type") == std::string_view("text/plain; charset=utf-8"), "a header");
    expect(must(client.post(url + "/b", "a/b", "!", 1), "post").to_text() == "POST /b!", "post");
    expect(must(client.send("DELETE", url + "/c", {{"x", "y"}}), "send").to_text() == "DELETE /c", "send");

    // The server that was there ends, and the new one works.
    ianet::WebServer other =
        must(ianet::WebServer::listen(
                 {}, [](const ianet::WebRequest &) { return ianet::WebResponse::from_text(200, "other"); }),
             "another server");
    server = std::move(other);
    expect(must(client.get("http://" + server.get_local_endpoint().to_string()), "get").to_text() == "other", "other");
    server.stop(1000);
    expect(calls == 3, "three calls");
  }
} // namespace

auto main() -> int
{
  check_net();
  check_http();
  check_crypto();
  check_tls();
  check_web();
  std::printf("%s\n", g_failures == 0 ? "ok" : "not ok");
  return g_failures != 0;
}

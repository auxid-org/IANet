/*
 * IANet: Cross-Platform Networking Library for C++
 *
 * Copyright (C) 2026 I-A-S (ias@iasoft.dev)
 * Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
 *
 * This source code is licensed under the Apache License, Version 2.0.
 * A copy of this license is included in the LICENSE file at the root of this project,
 * and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.
 */

/* Uses every function of ianet.h, right and wrong. The network is this computer talking to itself. */

#include <ianet/ianet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WAIT_MS 10000

static int failures = 0;

static void expect(int ok, const char *what)
{
  if (!ok)
  {
    printf("FAILED: %s\n", what);
    ++failures;
  }
}

/* For a call that has to work. Says why it did not. */
static void expect_ok(IanetStatus status, IanetError **error, const char *what)
{
  if (status != IANET_STATUS_OK)
    printf("%s: %s\n", ianet_status_name(status), ianet_error_get_message(*error).data);
  expect(status == IANET_STATUS_OK && *error == NULL, what);
  ianet_error_destroy(*error);
  *error = NULL;
}

/* The status, the number in the error and its text belong together. Takes the address of the error, because a compiler
 * may read the arguments before the call that sets it. */
static void expect_error(IanetStatus status, IanetStatus wanted, IanetError **error, const char *what)
{
  const IanetText text = ianet_error_get_message(*error);
  expect(status == wanted, what);
  expect(ianet_error_get_status(*error) == wanted, what);
  expect(text.size > 0 && text.size == strlen(text.data), what);
  ianet_error_destroy(*error);
  *error = NULL;
}

/* A call that is refused because of a NULL. The text of the call is what a failure prints. */
#define REFUSED(call) expect_error(call, IANET_STATUS_INVALID_ARGUMENT, &error, #call)

static int is_text(IanetText text, const char *wanted)
{
  return text.data != NULL && text.size == strlen(wanted) && strcmp(text.data, wanted) == 0;
}

static int is_bytes(IanetBytes bytes, const char *wanted)
{
  return bytes.size == strlen(wanted) && (bytes.size == 0 || memcmp(bytes.data, wanted, bytes.size) == 0);
}

static char *read_file(const char *name)
{
  char path[1024];
  char *text;
  FILE *file;
  size_t size;
  if (strlen(FIXTURES) + strlen(name) >= sizeof(path))
    exit(1);
  strcpy(path, FIXTURES);
  strcat(path, name);
  file = fopen(path, "rb");
  text = (char *) malloc(16384);
  if (file == NULL || text == NULL)
  {
    printf("FAILED: cannot read %s\n", path);
    exit(1);
  }
  size = fread(text, 1, 16383, file);
  text[size] = 0;
  fclose(file);
  return text;
}

/* ------------------------------------------------------------------------------------------------------------------ */

static void check_basics(void)
{
  expect(ianet_check_version(IANET_HEADER_VERSION) == IANET_STATUS_OK, "the header fits the library");
  expect(ianet_version() == IANET_HEADER_VERSION, "the same version");
  expect(ianet_check_version(IANET_MAKE_VERSION(1, 0, 0)) == IANET_STATUS_UNSUPPORTED, "another version");
  expect(strcmp(ianet_status_name(IANET_STATUS_NOT_FOUND), "not_found") == 0, "a name");
  expect(strcmp(ianet_status_name(12345), "unknown") == 0, "no name");
  ianet_set_panic_hook(NULL);
  expect(ianet_error_get_status(NULL) == IANET_STATUS_OK && ianet_error_get_message(NULL).size == 0, "no error");
  expect(ianet_buffer_get_bytes(NULL).size == 0, "no buffer");
  ianet_error_destroy(NULL);
  ianet_buffer_destroy(NULL);
}

static void check_addresses(void)
{
  IanetError *error = NULL;
  IanetEndpointList *list = NULL;
  IanetIpAddress address = ianet_ip_address_any(IANET_ADDRESS_FAMILY_V4);
  IanetEndpoint endpoint;
  char text[IANET_ENDPOINT_TEXT_SIZE];

  expect(ianet_ip_address_is_loopback(&address) == 0, "any is not loopback");
  address = ianet_ip_address_loopback(IANET_ADDRESS_FAMILY_V6);
  expect(ianet_ip_address_is_loopback(&address) == 1 && address.bytes[15] == 1, "::1");
  expect_ok(ianet_ip_address_parse("2001:db8::7", &address, &error), &error, "an address");
  expect_ok(ianet_ip_address_to_text(&address, text, sizeof(text), &error), &error, "its text");
  expect(strcmp(text, "2001:db8::7") == 0, "the same text");
  expect_error(ianet_ip_address_to_text(&address, text, 11, &error), IANET_STATUS_LIMIT_EXCEEDED, &error,
               "no room for the NUL");
  expect(text[0] == 0, "nothing in the buffer");
  expect_error(ianet_ip_address_parse("1.2.3", &address, &error), IANET_STATUS_PARSE_ERROR, &error, "no address");
  expect(address.bytes[0] == 0, "a failure clears out_address");
  expect_ok(ianet_endpoint_parse("127.0.0.1:80", &endpoint, &error), &error, "an endpoint");
  expect(endpoint.port == 80 && endpoint.address.bytes[0] == 127, "its parts");
  expect_ok(ianet_endpoint_to_text(&endpoint, text, sizeof(text), &error), &error, "its text");
  expect(strcmp(text, "127.0.0.1:80") == 0, "the same text");
  endpoint.address.family = 7;
  REFUSED(ianet_endpoint_to_text(&endpoint, text, sizeof(text), &error));
  expect(ianet_ip_address_is_loopback(&endpoint.address) == 0, "no such family");

  expect_ok(ianet_resolve("127.0.0.1", 81, &list, &error), &error, "an address as a name");
  expect(ianet_endpoint_list_get_count(list) == 1, "one address");
  expect(ianet_endpoint_list_get_endpoint(list, 0).port == 81, "with the port");
  expect(ianet_endpoint_list_get_endpoint(list, 1).port == 0, "nothing after the last one");
  ianet_endpoint_list_destroy(list);

  REFUSED(ianet_ip_address_parse(NULL, &address, &error));
  REFUSED(ianet_ip_address_parse("::1", NULL, &error));
  REFUSED(ianet_ip_address_to_text(NULL, text, sizeof(text), &error));
  REFUSED(ianet_ip_address_to_text(&address, NULL, 0, &error));
  REFUSED(ianet_endpoint_parse(NULL, &endpoint, &error));
  REFUSED(ianet_endpoint_parse("[::1]:1", NULL, &error));
  REFUSED(ianet_endpoint_to_text(NULL, text, sizeof(text), &error));
  REFUSED(ianet_endpoint_to_text(&endpoint, NULL, 0, &error));
  REFUSED(ianet_resolve(NULL, 1, &list, &error));
  REFUSED(ianet_resolve("::1", 1, NULL, &error));
  expect(ianet_resolve("::1", 1, NULL, NULL) == IANET_STATUS_INVALID_ARGUMENT, "no place for the error");
  expect(ianet_ip_address_is_loopback(NULL) == 0, "no address");
  expect(ianet_endpoint_list_get_count(NULL) == 0 && ianet_endpoint_list_get_endpoint(NULL, 0).port == 0, "no list");
  ianet_endpoint_list_destroy(NULL);
}

static void check_tcp(void)
{
  IanetError *error = NULL;
  IanetEndpoint at = {0};
  IanetEndpoint there;
  IanetListener *listener = NULL;
  IanetConnection *client = NULL;
  IanetConnection *server = NULL;
  IanetConnectOptions options = ianet_connect_options_init();
  IanetListenOptions listen_options = ianet_listen_options_init();
  IanetPoller *poller = NULL;
  IanetWaker *waker = NULL;
  IanetEvent events[4];
  char buffer[16];
  uint32_t size = 7;
  int32_t has_come = 7;

  at.address = ianet_ip_address_loopback(IANET_ADDRESS_FAMILY_V4);
  listen_options.backlog = 4;
  expect_ok(ianet_listener_listen(&at, &listen_options, &listener, &error), &error, "listen");
  expect(ianet_listener_get_native(listener) != UINT64_MAX, "a socket");
  expect_ok(ianet_listener_try_accept(listener, &server, &error), &error, "nobody there is no error");
  expect(server == NULL, "nobody there");
  expect_ok(ianet_listener_get_local_endpoint(listener, &at, &error), &error, "where it listens");
  expect_ok(ianet_poller_create(&poller, &error), &error, "a poller");
  expect_ok(ianet_poller_watch_listener(poller, listener, 5, IANET_INTEREST_READ, &error), &error, "watch");
  expect_ok(ianet_poller_try_wait(poller, events, 4, &size, &error), &error, "nothing yet");
  expect(size == 0, "no events");

  options.timeout_ms = WAIT_MS;
  expect_ok(ianet_connection_connect(&at, &options, &client, &error), &error, "connect");
  expect_ok(ianet_poller_wait(poller, events, 4, WAIT_MS, &size, &error), &error, "somebody comes");
  expect(size == 1 && events[0].key == 5 && events[0].can_read == 1, "at the listener");
  expect_ok(ianet_poller_unwatch_listener(poller, listener, &error), &error, "unwatch");
  expect_error(ianet_poller_unwatch_listener(poller, listener, &error), IANET_STATUS_NOT_FOUND, &error, "twice");
  expect_ok(ianet_listener_accept(listener, WAIT_MS, &server, &error), &error, "accept");
  expect_ok(ianet_connection_get_local_endpoint(client, &at, &error), &error, "this side");
  expect_ok(ianet_connection_get_remote_endpoint(server, &there, &error), &error, "the other side");
  expect(at.port == there.port && at.port != 0, "the same connection");

  expect_ok(ianet_connection_try_read(server, buffer, sizeof(buffer), &size, &has_come, &error), &error, "no data");
  expect(size == 0 && has_come == 0, "nothing there yet");
  expect_ok(ianet_connection_write(client, "hello", 5, WAIT_MS, &error), &error, "write");
  expect_ok(ianet_poller_watch_connection(poller, server, 6, IANET_INTEREST_READ_AND_WRITE, &error), &error, "watch");
  expect_ok(ianet_connection_read(server, buffer, sizeof(buffer), WAIT_MS, &size, &error), &error, "read");
  expect(size == 5 && memcmp(buffer, "hello", 5) == 0, "the bytes");
  expect_ok(ianet_poller_unwatch_connection(poller, server, &error), &error, "unwatch");
  expect_ok(ianet_connection_try_write(server, "bye", 3, &size, &error), &error, "write what fits");
  expect(size == 3, "all of it");
  expect_ok(ianet_connection_finish_writing(server, &error), &error, "nothing more");
  expect_ok(ianet_connection_read(client, buffer, sizeof(buffer), WAIT_MS, &size, &error), &error, "read");
  expect(size == 3, "the answer");
  expect_ok(ianet_connection_read(client, buffer, sizeof(buffer), WAIT_MS, &size, &error), &error, "read the end");
  expect(size == 0, "the end");
  expect_ok(ianet_connection_try_read(client, buffer, sizeof(buffer), &size, &has_come, &error), &error, "again");
  expect(size == 0 && has_come == 1, "the end has come");
  expect_error(ianet_connection_read(server, buffer, sizeof(buffer), 1, &size, &error), IANET_STATUS_TIMEOUT, &error,
               "the time is over");
  ianet_connection_shutdown(client);

  expect_ok(ianet_poller_create_waker(poller, &waker, &error), &error, "a waker");
  ianet_waker_wake(waker);
  expect_ok(ianet_poller_wait(poller, events, 4, 0, &size, &error), &error, "it wakes up");
  expect(size == 0, "without an event");
  ianet_poller_destroy(poller);
  ianet_waker_wake(waker); /* It can outlive the poller. */
  ianet_waker_destroy(waker);
  ianet_connection_destroy(client);
  ianet_connection_destroy(server);

  expect_ok(ianet_listener_get_local_endpoint(listener, &at, &error), &error, "where it listens");
  expect_ok(ianet_connection_connect_to_host("127.0.0.1", at.port, NULL, &client, &error), &error, "by name");
  expect(ianet_connection_get_native(client) != UINT64_MAX, "a socket");
  ianet_connection_destroy(client);
  ianet_listener_destroy(listener);

  options.struct_size = 0;
  REFUSED(ianet_connection_connect(&at, &options, &client, &error));
  client = (IanetConnection *) &error; /* Has to be NULL afterwards. */
  REFUSED(ianet_connection_adopt_native(UINT64_MAX, &client, &error));
  expect(client == NULL, "a failure clears out_connection");
}

static void check_tcp_nulls(void)
{
  IanetError *error = NULL;
  IanetEndpoint at = {0};
  IanetListener *listener = NULL;
  IanetConnection *connection = NULL;
  IanetPoller *poller = NULL;
  IanetWaker *waker = NULL;
  IanetEvent event;
  char byte = 0;
  uint32_t size = 7;
  int32_t has_come = 7;

  REFUSED(ianet_connection_connect(NULL, NULL, &connection, &error));
  REFUSED(ianet_connection_connect(&at, NULL, NULL, &error));
  REFUSED(ianet_connection_connect_to_host(NULL, 1, NULL, &connection, &error));
  REFUSED(ianet_connection_connect_to_host("::1", 1, NULL, NULL, &error));
  REFUSED(ianet_connection_adopt_native(1, NULL, &error));
  REFUSED(ianet_connection_write(NULL, &byte, 1, 1, &error));
  REFUSED(ianet_connection_try_write(NULL, &byte, 1, &size, &error));
  expect(size == 0, "a failure clears out_size");
  REFUSED(ianet_connection_read(NULL, &byte, 1, 1, &size, &error));
  REFUSED(ianet_connection_try_read(NULL, &byte, 1, &size, &has_come, &error));
  expect(has_come == 0, "a failure clears out_has_come");
  REFUSED(ianet_connection_finish_writing(NULL, &error));
  REFUSED(ianet_connection_get_local_endpoint(NULL, &at, &error));
  REFUSED(ianet_connection_get_remote_endpoint(NULL, &at, &error));
  ianet_connection_shutdown(NULL);
  expect(ianet_connection_get_native(NULL) == UINT64_MAX, "no connection");
  ianet_connection_destroy(NULL);

  REFUSED(ianet_listener_listen(NULL, NULL, &listener, &error));
  REFUSED(ianet_listener_listen(&at, NULL, NULL, &error));
  REFUSED(ianet_listener_accept(NULL, 1, &connection, &error));
  REFUSED(ianet_listener_try_accept(NULL, &connection, &error));
  REFUSED(ianet_listener_get_local_endpoint(NULL, &at, &error));
  expect(ianet_listener_get_native(NULL) == UINT64_MAX, "no listener");
  ianet_listener_destroy(NULL);

  REFUSED(ianet_poller_create(NULL, &error));
  REFUSED(ianet_poller_watch_connection(NULL, NULL, 1, IANET_INTEREST_READ, &error));
  REFUSED(ianet_poller_watch_listener(NULL, NULL, 1, IANET_INTEREST_READ, &error));
  REFUSED(ianet_poller_watch_udp_socket(NULL, NULL, 1, IANET_INTEREST_READ, &error));
  REFUSED(ianet_poller_unwatch_connection(NULL, NULL, &error));
  REFUSED(ianet_poller_unwatch_listener(NULL, NULL, &error));
  REFUSED(ianet_poller_unwatch_udp_socket(NULL, NULL, &error));
  REFUSED(ianet_poller_wait(NULL, &event, 1, 1, &size, &error));
  REFUSED(ianet_poller_try_wait(NULL, &event, 1, &size, &error));
  REFUSED(ianet_poller_create_waker(NULL, &waker, &error));
  expect_ok(ianet_poller_create(&poller, &error), &error, "a poller");
  REFUSED(ianet_poller_watch_connection(poller, NULL, 1, IANET_INTEREST_READ, &error));
  REFUSED(ianet_poller_unwatch_listener(poller, NULL, &error));
  REFUSED(ianet_poller_wait(poller, NULL, 1, 1, &size, &error));
  REFUSED(ianet_poller_wait(poller, &event, 1, 1, NULL, &error));
  REFUSED(ianet_poller_create_waker(poller, NULL, &error));
  ianet_poller_destroy(poller);
  ianet_poller_destroy(NULL);
  ianet_waker_wake(NULL);
  ianet_waker_destroy(NULL);
}

static void check_udp(void)
{
  IanetError *error = NULL;
  IanetEndpoint at = {0};
  IanetUdpSocket *socket = NULL;
  IanetPoller *poller = NULL;
  IanetEvent event;
  IanetDatagram message;
  char buffer[4];
  uint32_t size = 0;
  int32_t has_come = 7;

  at.address = ianet_ip_address_loopback(IANET_ADDRESS_FAMILY_V4);
  expect_ok(ianet_udp_socket_open(&at, &socket, &error), &error, "open");
  expect_ok(ianet_udp_socket_get_local_endpoint(socket, &at, &error), &error, "where it is");
  expect(ianet_udp_socket_get_native(socket) != UINT64_MAX, "a socket");
  expect_ok(ianet_udp_socket_try_receive(socket, buffer, 4, &message, &has_come, &error), &error, "nothing yet");
  expect(has_come == 0, "nothing there");
  expect_ok(ianet_poller_create(&poller, &error), &error, "a poller");
  expect_ok(ianet_poller_watch_udp_socket(poller, socket, 9, IANET_INTEREST_READ, &error), &error, "watch");
  REFUSED(ianet_poller_watch_udp_socket(poller, socket, 9, 3, &error));
  expect_ok(ianet_udp_socket_send_to(socket, "hello", 5, &at, WAIT_MS, &error), &error, "to itself");
  expect_ok(ianet_poller_wait(poller, &event, 1, WAIT_MS, &size, &error), &error, "it comes");
  expect(size == 1 && event.key == 9, "for the socket");
  expect_ok(ianet_udp_socket_try_receive(socket, buffer, 4, &message, &has_come, &error), &error, "receive");
  expect(has_come == 1 && message.size == 4 && message.is_cut == 1 && message.sender.port == at.port, "too long");
  expect_ok(ianet_poller_unwatch_udp_socket(poller, socket, &error), &error, "unwatch");
  ianet_poller_destroy(poller);
  expect_ok(ianet_udp_socket_send_to(socket, "abc", 3, &at, WAIT_MS, &error), &error, "again");
  expect_ok(ianet_udp_socket_receive(socket, buffer, 4, WAIT_MS, &message, &error), &error, "receive");
  expect(message.size == 3 && message.is_cut == 0 && memcmp(buffer, "abc", 3) == 0, "whole");

  ianet_udp_socket_destroy(socket);
  REFUSED(ianet_udp_socket_open(NULL, &socket, &error));
  REFUSED(ianet_udp_socket_open(&at, NULL, &error));
  REFUSED(ianet_udp_socket_send_to(NULL, "a", 1, &at, 1, &error));
  REFUSED(ianet_udp_socket_receive(NULL, buffer, 4, 1, &message, &error));
  REFUSED(ianet_udp_socket_try_receive(NULL, buffer, 4, &message, &has_come, &error));
  REFUSED(ianet_udp_socket_get_local_endpoint(NULL, &at, &error));
  expect(ianet_udp_socket_get_native(NULL) == UINT64_MAX, "no socket");
  ianet_udp_socket_destroy(NULL);
}

/* ------------------------------------------------------------------------------------------------------------------ */

static void to_server(IanetHttpClientConnection *client, IanetHttpServerConnection *server)
{
  const IanetBytes bytes = ianet_http_client_connection_get_output(client);
  ianet_http_server_connection_feed(server, bytes.data, bytes.size);
  ianet_http_client_connection_drop_output(client, bytes.size);
}

static void to_client(IanetHttpServerConnection *server, IanetHttpClientConnection *client)
{
  const IanetBytes bytes = ianet_http_server_connection_get_output(server);
  ianet_http_client_connection_feed(client, bytes.data, bytes.size);
  ianet_http_server_connection_drop_output(server, bytes.size);
}

static IanetHttpEvent *next_request(IanetHttpServerConnection *server, IanetHttpEventKind kind)
{
  IanetError *error = NULL;
  IanetHttpEvent *event = NULL;
  expect_ok(ianet_http_server_connection_next(server, &event, &error), &error, "the next event of the server");
  expect(event != NULL && ianet_http_event_get_kind(event) == kind, "its kind");
  return event;
}

static IanetHttpEvent *next_response(IanetHttpClientConnection *client, IanetHttpEventKind kind)
{
  IanetError *error = NULL;
  IanetHttpEvent *event = NULL;
  expect_ok(ianet_http_client_connection_next(client, &event, &error), &error, "the next event of the client");
  expect(event != NULL && ianet_http_event_get_kind(event) == kind, "its kind");
  return event;
}

static void check_http(void)
{
  IanetError *error = NULL;
  IanetHttpServerConnection *server = NULL;
  IanetHttpClientConnection *client = NULL;
  IanetHttpEvent *event = NULL;
  IanetBuffer *bytes = NULL;
  const IanetHttpHead *head;
  IanetHttpHeader headers[2];
  IanetHttpRequest request = ianet_http_request_init();
  IanetHttpResponse response = ianet_http_response_init();
  IanetHttpLimits limits = ianet_http_limits_init();
  IanetWants wants;

  expect(strcmp(ianet_http_get_reason(404), "Not Found") == 0, "a reason");
  expect(strcmp(ianet_http_get_reason(299), "") == 0, "no reason");
  limits.max_headers = 3;
  expect_ok(ianet_http_server_connection_create(&limits, &server, &error), &error, "a server");
  expect_ok(ianet_http_client_connection_create(NULL, &client, &error), &error, "a client");
  expect(ianet_http_client_connection_can_send_request(client) == 1, "it can ask");

  /* A request with a body of unknown size, that waits for the server. */
  headers[0].name = "Host";
  headers[0].value = "example.com";
  headers[1].name = "Expect";
  headers[1].value = "100-continue";
  request.method = "POST";
  request.target = "/a?b";
  request.headers = headers;
  request.header_count = 2;
  expect_ok(ianet_http_client_connection_send_head(client, &request, IANET_HTTP_UNKNOWN_SIZE, &error), &error, "ask");
  wants = ianet_http_client_connection_wants(client);
  expect(wants.write == 1 && wants.close == 0, "it wants to write");
  expect(ianet_http_client_connection_has_room(client) == 1, "there is room");
  to_server(client, server);
  event = next_request(server, IANET_HTTP_EVENT_KIND_HEAD);
  head = ianet_http_event_get_head(event);
  expect(is_text(ianet_http_head_get_method(head), "POST"), "the method");
  expect(is_text(ianet_http_head_get_target(head), "/a?b"), "the target");
  expect(ianet_http_head_get_minor_version(head) == 1, "HTTP/1.1");
  expect(is_text(ianet_http_head_find_header(head, "HOST"), "example.com"), "a header");
  expect(ianet_http_head_find_header(head, "Cookie").data == NULL, "no such header");
  expect(ianet_http_head_get_header_count(head) >= 2, "all headers");
  expect(is_text(ianet_http_head_get_header(head, 0).name, "Host"), "the first header");
  expect(ianet_http_head_get_header(head, 99).name.size == 0, "nothing after the last one");
  expect(ianet_http_head_get_status(head) == 0 && ianet_http_head_get_reason(head).size == 0, "it is no response");
  expect(ianet_http_event_expects_continue(event) == 1, "the client waits");
  ianet_http_event_destroy(event);
  expect_ok(ianet_http_server_connection_send_continue(server, &error), &error, "go on");
  to_client(server, client);
  event = next_response(client, IANET_HTTP_EVENT_KIND_INTERIM);
  expect(ianet_http_head_get_status(ianet_http_event_get_head(event)) == 100, "100");
  ianet_http_event_destroy(event);
  expect_ok(ianet_http_client_connection_send_body(client, "body", 4, &error), &error, "the body");
  expect_ok(ianet_http_client_connection_finish_body(client, &error), &error, "its end");
  to_server(client, server);
  event = next_request(server, IANET_HTTP_EVENT_KIND_BODY);
  expect(is_bytes(ianet_http_event_get_body(event), "body"), "the bytes");
  ianet_http_event_destroy(event);
  event = next_request(server, IANET_HTTP_EVENT_KIND_END);
  expect(ianet_http_event_get_trailer_count(event) == 0, "no trailers");
  expect(ianet_http_event_get_trailer(event, 0).name.size == 0, "no first one");
  ianet_http_event_destroy(event);

  response.status = 201;
  expect_ok(ianet_http_server_connection_send_head(server, &response, 2, &error), &error, "answer");
  expect_ok(ianet_http_server_connection_send_body(server, "ok", 2, &error), &error, "its body");
  expect_ok(ianet_http_server_connection_finish_body(server, &error), &error, "its end");
  expect(ianet_http_server_connection_has_room(server) == 1, "there is room");
  to_client(server, client);
  event = next_response(client, IANET_HTTP_EVENT_KIND_HEAD);
  head = ianet_http_event_get_head(event);
  expect(ianet_http_head_get_status(head) == 201, "the status");
  expect(is_text(ianet_http_head_get_reason(head), "Created"), "the usual reason");
  expect(ianet_http_head_get_method(head).size == 0 && ianet_http_head_get_target(head).size == 0, "no request");
  ianet_http_event_destroy(event);
  ianet_http_event_destroy(next_response(client, IANET_HTTP_EVENT_KIND_BODY));
  ianet_http_event_destroy(next_response(client, IANET_HTTP_EVENT_KIND_END));
  expect_ok(ianet_http_client_connection_next(client, &event, &error), &error, "nothing more is no error");
  expect(event == NULL, "nothing more");

  /* Everything in one call, on the same connection. */
  request.header_count = 1;
  request.method = NULL;
  expect_ok(ianet_http_client_connection_request(client, &request, NULL, 0, &error), &error, "ask again");
  to_server(client, server);
  event = next_request(server, IANET_HTTP_EVENT_KIND_HEAD);
  expect(is_text(ianet_http_head_get_method(ianet_http_event_get_head(event)), "GET"), "GET is the default");
  ianet_http_event_destroy(event);
  ianet_http_event_destroy(next_request(server, IANET_HTTP_EVENT_KIND_END));
  ianet_http_server_connection_finish(server);
  expect_ok(ianet_http_server_connection_respond(server, NULL, "bye", 3, &error), &error, "200 is the default");
  to_client(server, client);
  event = next_response(client, IANET_HTTP_EVENT_KIND_HEAD);
  expect(ianet_http_head_get_status(ianet_http_event_get_head(event)) == 200, "200");
  ianet_http_event_destroy(event);
  expect(ianet_http_server_connection_wants(server).close == 1, "the last one");
  expect(ianet_http_server_connection_is_tunnel(server) == 0 && ianet_http_client_connection_is_tunnel(client) == 0,
         "no tunnel");
  ianet_http_server_connection_feed_end(server);
  ianet_http_client_connection_feed_end(client);
  ianet_http_server_connection_destroy(server);
  ianet_http_client_connection_destroy(client);

  /* What is no HTTP. */
  expect_ok(ianet_http_server_connection_create(NULL, &server, &error), &error, "a server");
  ianet_http_server_connection_feed(server, "what?\r\n\r\n", 9);
  expect_error(ianet_http_server_connection_next(server, &event, &error), IANET_STATUS_PARSE_ERROR, &error, "no HTTP");
  expect(ianet_http_server_connection_get_refusal_status(server) == 400, "400");
  headers[0].name = "Bad\r\nName";
  response.headers = headers;
  response.header_count = 1;
  expect(ianet_http_server_connection_respond(server, &response, NULL, 0, &error) != IANET_STATUS_OK, "a bad header");
  ianet_error_destroy(error);
  error = NULL;
  headers[0].name = NULL;
  REFUSED(ianet_http_server_connection_respond(server, &response, NULL, 0, &error));
  ianet_http_server_connection_destroy(server);

  /* The bytes after a switch to another protocol. */
  expect_ok(ianet_http_client_connection_create(NULL, &client, &error), &error, "a client");
  headers[0].name = "Host";
  request.method = "CONNECT";
  request.target = "example.com:443";
  expect_ok(ianet_http_client_connection_request(client, &request, NULL, 0, &error), &error, "a tunnel");
  ianet_http_client_connection_feed(client, "HTTP/1.1 200 OK\r\n\r\nraw", 22);
  ianet_http_event_destroy(next_response(client, IANET_HTTP_EVENT_KIND_HEAD));
  while (ianet_http_client_connection_next(client, &event, NULL) == IANET_STATUS_OK && event != NULL)
    ianet_http_event_destroy(event);
  expect(ianet_http_client_connection_is_tunnel(client) == 1, "it is a tunnel");
  expect_ok(ianet_http_client_connection_take_unread(client, &bytes, &error), &error, "what came after it");
  expect(is_bytes(ianet_buffer_get_bytes(bytes), "raw"), "the raw bytes");
  expect(ianet_buffer_get_bytes(bytes).data[3] == 0, "and a NUL");
  ianet_buffer_destroy(bytes);
  ianet_http_client_connection_destroy(client);
}

static void check_http_nulls(void)
{
  IanetError *error = NULL;
  IanetHttpEvent *event = NULL;
  IanetBuffer *bytes = NULL;
  IanetHttpServerConnection *server = NULL;

  REFUSED(ianet_http_server_connection_create(NULL, NULL, &error));
  REFUSED(ianet_http_client_connection_create(NULL, NULL, &error));
  REFUSED(ianet_http_server_connection_next(NULL, &event, &error));
  REFUSED(ianet_http_client_connection_next(NULL, &event, &error));
  REFUSED(ianet_http_server_connection_send_continue(NULL, &error));
  REFUSED(ianet_http_server_connection_send_head(NULL, NULL, 0, &error));
  REFUSED(ianet_http_client_connection_send_head(NULL, NULL, 0, &error));
  REFUSED(ianet_http_server_connection_send_body(NULL, "a", 1, &error));
  REFUSED(ianet_http_client_connection_send_body(NULL, "a", 1, &error));
  REFUSED(ianet_http_server_connection_finish_body(NULL, &error));
  REFUSED(ianet_http_client_connection_finish_body(NULL, &error));
  REFUSED(ianet_http_server_connection_respond(NULL, NULL, NULL, 0, &error));
  REFUSED(ianet_http_client_connection_request(NULL, NULL, NULL, 0, &error));
  REFUSED(ianet_http_server_connection_take_unread(NULL, &bytes, &error));
  REFUSED(ianet_http_client_connection_take_unread(NULL, &bytes, &error));
  expect_ok(ianet_http_server_connection_create(NULL, &server, &error), &error, "a server");
  REFUSED(ianet_http_server_connection_next(server, NULL, &error));
  REFUSED(ianet_http_server_connection_send_body(server, NULL, 1, &error));
  REFUSED(ianet_http_server_connection_respond(server, NULL, NULL, 1, &error));
  REFUSED(ianet_http_server_connection_take_unread(server, NULL, &error));
  ianet_http_server_connection_feed(server, NULL, 5);
  ianet_http_server_connection_destroy(server);
  ianet_http_server_connection_feed(NULL, "a", 1);
  ianet_http_client_connection_feed(NULL, "a", 1);
  ianet_http_server_connection_feed_end(NULL);
  ianet_http_client_connection_feed_end(NULL);
  ianet_http_server_connection_drop_output(NULL, 1);
  ianet_http_client_connection_drop_output(NULL, 1);
  ianet_http_server_connection_finish(NULL);
  expect(ianet_http_server_connection_get_output(NULL).size == 0, "no server");
  expect(ianet_http_client_connection_get_output(NULL).size == 0, "no client");
  expect(ianet_http_server_connection_get_refusal_status(NULL) == 0, "no server");
  expect(ianet_http_server_connection_has_room(NULL) == 0 && ianet_http_client_connection_has_room(NULL) == 0, "none");
  expect(ianet_http_server_connection_is_tunnel(NULL) == 0 && ianet_http_client_connection_is_tunnel(NULL) == 0,
         "none");
  expect(ianet_http_server_connection_wants(NULL).read == 0 && ianet_http_client_connection_wants(NULL).read == 0,
         "none");
  expect(ianet_http_client_connection_can_send_request(NULL) == 0, "no client");
  ianet_http_server_connection_destroy(NULL);
  ianet_http_client_connection_destroy(NULL);

  expect(ianet_http_event_get_kind(NULL) == IANET_HTTP_EVENT_KIND_END && ianet_http_event_get_head(NULL) == NULL,
         "no event");
  expect(ianet_http_event_get_body(NULL).size == 0 && ianet_http_event_expects_continue(NULL) == 0, "no event");
  expect(ianet_http_event_get_trailer_count(NULL) == 0 && ianet_http_event_get_trailer(NULL, 0).value.size == 0,
         "no event");
  ianet_http_event_destroy(NULL);
  expect(is_text(ianet_http_head_get_method(NULL), "") && is_text(ianet_http_head_get_target(NULL), ""), "no head");
  expect(is_text(ianet_http_head_get_reason(NULL), "") && ianet_http_head_get_status(NULL) == 0, "no head");
  expect(ianet_http_head_get_minor_version(NULL) == 0 && ianet_http_head_get_header_count(NULL) == 0, "no head");
  expect(is_text(ianet_http_head_get_header(NULL, 0).value, ""), "no head");
  expect(ianet_http_head_find_header(NULL, "a").data == NULL, "no head");
}

/* ------------------------------------------------------------------------------------------------------------------ */

static void check_crypto(void)
{
  /* SHA-256 of "abc", from FIPS 180-4. */
  static const uint8_t ABC[32] = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
                                  0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
                                  0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
  IanetError *error = NULL;
  IanetHasher *hasher = NULL;
  IanetHasher *no_hasher = NULL;
  IanetCipherKey *cipher = NULL;
  IanetCipherKey *no_cipher = NULL;
  IanetPrivateKey *private_key = NULL;
  IanetPrivateKey *same_private_key = NULL;
  IanetPublicKey *public_key = NULL;
  IanetPublicKey *same_public_key = NULL;
  IanetBuffer *sealed = NULL;
  IanetBuffer *opened = NULL;
  IanetBuffer *pem = NULL;
  IanetBuffer *signature = NULL;
  uint8_t hash[IANET_MAX_HASH_SIZE];
  uint8_t key[32] = {0};
  uint8_t other_key[32] = {0};
  uint8_t nonce[IANET_NONCE_SIZE] = {0};
  uint32_t size = 0;
  IanetBytes bytes;

  expect(ianet_get_hash_size(IANET_HASH_ALGORITHM_SHA512) == 64 && ianet_get_hash_size(9) == 0, "sizes");
  expect_ok(ianet_hash(IANET_HASH_ALGORITHM_SHA256, "abc", 3, hash, sizeof(hash), &size, &error), &error, "a hash");
  expect(size == 32 && ianet_is_equal_in_constant_time(hash, size, ABC, 32) == 1, "the right one");
  hash[0] ^= 1;
  expect(ianet_is_equal_in_constant_time(hash, size, ABC, 32) == 0, "another one");
  expect_error(ianet_hash(IANET_HASH_ALGORITHM_SHA256, "abc", 3, hash, 31, &size, &error), IANET_STATUS_LIMIT_EXCEEDED,
               &error, "no room");
  expect_ok(ianet_hasher_create(IANET_HASH_ALGORITHM_SHA256, &hasher, &error), &error, "a hasher");
  ianet_hasher_update(hasher, "a", 1);
  ianet_hasher_update(hasher, "bc", 2);
  expect_ok(ianet_hasher_get_hash(hasher, hash, sizeof(hash), &size, &error), &error, "in pieces");
  expect(size == 32 && memcmp(hash, ABC, 32) == 0, "the same hash");
  expect_ok(ianet_authenticate(IANET_HASH_ALGORITHM_SHA256, "key", 3, "abc", 3, hash, sizeof(hash), &size, &error),
            &error, "HMAC");
  expect(size == 32 && memcmp(hash, ABC, 32) != 0, "another one than the hash");

  expect_ok(ianet_fill_with_random(key, sizeof(key), &error), &error, "random bytes");
  expect(memcmp(key, other_key, sizeof(key)) != 0, "they are not all zero");
  expect_ok(ianet_derive_key(IANET_HASH_ALGORITHM_SHA256, key, 32, NULL, 0, "one", key, 32, &error), &error, "derive");
  expect_ok(ianet_derive_key(IANET_HASH_ALGORITHM_SHA256, key, 32, "salt", 4, NULL, other_key, 32, &error), &error,
            "derive without info");
  expect(memcmp(key, other_key, sizeof(key)) != 0, "another key");
  ianet_secure_erase(other_key, sizeof(other_key));
  expect(other_key[0] == 0 && other_key[31] == 0, "erased");

  expect_ok(ianet_cipher_key_create(IANET_CIPHER_ALGORITHM_CHACHA20_POLY1305, key, 32, &cipher, &error), &error,
            "a cipher");
  expect_ok(ianet_cipher_key_seal(cipher, nonce, "secret", 6, "x", 1, &sealed, &error), &error, "seal");
  bytes = ianet_buffer_get_bytes(sealed);
  expect(bytes.size == 6 + IANET_SEAL_OVERHEAD, "its size");
  expect_ok(ianet_cipher_key_open(cipher, nonce, bytes.data, bytes.size, "x", 1, &opened, &error), &error, "open");
  expect(is_bytes(ianet_buffer_get_bytes(opened), "secret"), "the text");
  ianet_buffer_destroy(opened);
  expect_error(ianet_cipher_key_open(cipher, nonce, bytes.data, bytes.size, "y", 1, &opened, &error),
               IANET_STATUS_VALIDATION_FAILED, &error, "changed");
  expect(opened == NULL, "nothing opened");

  expect_ok(ianet_private_key_create(IANET_KEY_KIND_ED25519, &private_key, &error), &error, "a private key");
  expect(ianet_private_key_get_kind(private_key) == IANET_KEY_KIND_ED25519, "its kind");
  expect_ok(ianet_private_key_get_public_key(private_key, &public_key, &error), &error, "its public key");
  expect(ianet_public_key_get_kind(public_key) == IANET_KEY_KIND_ED25519, "its kind");
  expect(ianet_public_key_get_bits(public_key) > 200, "its size");
  expect_ok(ianet_private_key_sign(private_key, "abc", 3, &signature, &error), &error, "sign");
  bytes = ianet_buffer_get_bytes(signature);
  expect(ianet_public_key_is_signed(public_key, "abc", 3, bytes.data, bytes.size) == 1, "signed");
  expect(ianet_public_key_is_signed(public_key, "abd", 3, bytes.data, bytes.size) == 0, "not signed");
  expect_ok(ianet_public_key_to_pem(public_key, &pem, &error), &error, "as text");
  expect_ok(ianet_public_key_parse_pem((const char *) ianet_buffer_get_bytes(pem).data, &same_public_key, &error),
            &error, "and back");
  expect(ianet_public_key_is_signed(same_public_key, "abc", 3, bytes.data, bytes.size) == 1, "the same key");
  ianet_public_key_destroy(same_public_key);
  ianet_buffer_destroy(pem);
  expect_ok(ianet_private_key_to_pem(private_key, &pem, &error), &error, "as text");
  expect_ok(ianet_private_key_parse_pem((const char *) ianet_buffer_get_bytes(pem).data, &same_private_key, &error),
            &error, "and back");
  ianet_private_key_destroy(same_private_key);
  expect_error(ianet_public_key_parse_pem("no key", &same_public_key, &error), IANET_STATUS_PARSE_ERROR, &error,
               "no key");
  expect_error(ianet_public_key_parse_der("no key", 6, &same_public_key, &error), IANET_STATUS_PARSE_ERROR, &error,
               "no key");
  expect(ianet_public_key_parse_ed25519(ABC, 5, &same_public_key, &error) != IANET_STATUS_OK, "too short");
  ianet_error_destroy(error);
  error = NULL;
  ianet_buffer_destroy(pem);
  ianet_buffer_destroy(sealed);
  ianet_buffer_destroy(signature);

  REFUSED(ianet_fill_with_random(NULL, 1, &error));
  REFUSED(ianet_hash(9, "a", 1, hash, sizeof(hash), &size, &error));
  REFUSED(ianet_hash(IANET_HASH_ALGORITHM_SHA256, NULL, 1, hash, sizeof(hash), &size, &error));
  REFUSED(ianet_hash(IANET_HASH_ALGORITHM_SHA256, "a", 1, NULL, 0, &size, &error));
  REFUSED(ianet_authenticate(IANET_HASH_ALGORITHM_SHA256, NULL, 1, "a", 1, hash, sizeof(hash), &size, &error));
  REFUSED(ianet_derive_key(IANET_HASH_ALGORITHM_SHA256, NULL, 1, NULL, 0, "a", key, 32, &error));
  REFUSED(ianet_derive_key(IANET_HASH_ALGORITHM_SHA256, key, 32, NULL, 0, "a", NULL, 32, &error));
  REFUSED(ianet_hasher_create(9, &no_hasher, &error));
  REFUSED(ianet_hasher_create(IANET_HASH_ALGORITHM_SHA256, NULL, &error));
  REFUSED(ianet_hasher_get_hash(NULL, hash, sizeof(hash), &size, &error));
  REFUSED(ianet_cipher_key_create(9, key, 32, &no_cipher, &error));
  REFUSED(ianet_cipher_key_create(IANET_CIPHER_ALGORITHM_AES_256_GCM, NULL, 32, &no_cipher, &error));
  REFUSED(ianet_cipher_key_create(IANET_CIPHER_ALGORITHM_AES_256_GCM, key, 32, NULL, &error));
  REFUSED(ianet_cipher_key_seal(NULL, nonce, "a", 1, NULL, 0, &sealed, &error));
  REFUSED(ianet_cipher_key_open(NULL, nonce, "a", 1, NULL, 0, &opened, &error));
  REFUSED(ianet_public_key_parse_pem(NULL, &same_public_key, &error));
  REFUSED(ianet_public_key_parse_der(NULL, 1, &same_public_key, &error));
  REFUSED(ianet_public_key_parse_ed25519(NULL, 32, &same_public_key, &error));
  REFUSED(ianet_public_key_to_pem(NULL, &pem, &error));
  REFUSED(ianet_private_key_create(9, &same_private_key, &error));
  REFUSED(ianet_private_key_parse_pem(NULL, &same_private_key, &error));
  REFUSED(ianet_private_key_get_public_key(NULL, &same_public_key, &error));
  REFUSED(ianet_private_key_to_pem(NULL, &pem, &error));
  REFUSED(ianet_private_key_sign(NULL, "a", 1, &signature, &error));
  expect(ianet_public_key_is_signed(NULL, "a", 1, "a", 1) == 0 && ianet_public_key_get_bits(NULL) == 0, "no key");
  expect(ianet_public_key_is_signed(public_key, "a", 1, NULL, 0) == 0, "no signature");
  expect(ianet_public_key_get_kind(NULL) == 0 && ianet_private_key_get_kind(NULL) == 0, "no key");
  expect(ianet_is_equal_in_constant_time(NULL, 1, "a", 1) == 0, "nothing to compare");
  ianet_secure_erase(NULL, 5);
  ianet_hasher_update(NULL, "a", 1);
  ianet_hasher_destroy(hasher);
  ianet_cipher_key_destroy(cipher);
  ianet_public_key_destroy(public_key);
  ianet_private_key_destroy(private_key);
  ianet_hasher_destroy(NULL);
  ianet_cipher_key_destroy(NULL);
  ianet_public_key_destroy(NULL);
  ianet_private_key_destroy(NULL);
}

/* ------------------------------------------------------------------------------------------------------------------ */

static void move_bytes(IanetTlsSession *from, IanetTlsSession *to)
{
  IanetError *error = NULL;
  const IanetBytes bytes = ianet_tls_session_get_output(from);
  if (bytes.size == 0)
    return;
  expect_ok(ianet_tls_session_feed(to, bytes.data, bytes.size, &error), &error, "feed");
  ianet_tls_session_drop_output(from, bytes.size);
}

static void check_tls(char *roots, char *certificate, char *key)
{
  static const char *const PROTOCOLS[2] = {"h2", "http/1.1"};
  IanetError *error = NULL;
  IanetTlsServerOptions server_options = ianet_tls_server_options_init();
  IanetTlsClientOptions client_options = ianet_tls_client_options_init();
  IanetTlsServerContext *server_context = NULL;
  IanetTlsClientContext *client_context = NULL;
  IanetTlsSession *server = NULL;
  IanetTlsSession *client = NULL;
  IanetTlsInfo *info = NULL;
  uint8_t one[32];
  uint8_t two[32];
  char buffer[16];
  uint32_t size = 0;
  int32_t is_ready = 0;
  int32_t has_come = 0;
  int i;

  server_options.certificate_chain_pem = certificate;
  server_options.certificate_key_pem = key;
  server_options.protocols = PROTOCOLS + 1;
  server_options.protocol_count = 1;
  client_options.roots_pem = roots;
  client_options.protocols = PROTOCOLS;
  client_options.protocol_count = 2;
  expect_ok(ianet_tls_server_context_create(&server_options, &server_context, &error), &error, "a server");
  expect_ok(ianet_tls_client_context_create(&client_options, &client_context, &error), &error, "a client");
  expect_ok(ianet_tls_server_context_create_session(server_context, &server, &error), &error, "its session");
  expect_ok(ianet_tls_client_context_create_session(client_context, "127.0.0.1", &client, &error), &error,
            "its session");
  ianet_tls_server_context_destroy(server_context); /* The sessions can outlive them. */
  ianet_tls_client_context_destroy(client_context);
  expect_error(ianet_tls_session_write(client, "a", 1, &error), IANET_STATUS_INVALID_STATE, &error, "too early");
  for (i = 0; i < 10 && !(ianet_tls_session_is_ready(client) && ianet_tls_session_is_ready(server)); ++i)
  {
    expect_ok(ianet_tls_session_shake_hands(client, &is_ready, &error), &error, "shake hands");
    move_bytes(client, server);
    expect_ok(ianet_tls_session_shake_hands(server, &is_ready, &error), &error, "shake hands");
    move_bytes(server, client);
  }
  expect(is_ready == 1 && ianet_tls_session_is_ready(client) == 1, "both are ready");

  expect_ok(ianet_tls_session_get_info(client, &info, &error), &error, "what they agreed on");
  expect(ianet_tls_info_get_version(info) == IANET_TLS_VERSION_1_3, "TLS 1.3");
  expect(is_text(ianet_tls_info_get_protocol(info), "http/1.1"), "the protocol");
  expect(is_text(ianet_tls_info_get_peer_name(info), "127.0.0.1"), "the checked name");
  expect(ianet_tls_info_get_server_name(info).size == 0, "an address is no name to ask for");
  expect(ianet_tls_info_get_cipher(info).size > 0 && ianet_tls_info_get_group(info).size > 0, "cipher and group");
  ianet_tls_info_destroy(info);
  expect_ok(ianet_tls_session_export_key(client, "for a test", one, 32, &error), &error, "a key");
  expect_ok(ianet_tls_session_export_key(server, "for a test", two, 32, &error), &error, "a key");
  expect(memcmp(one, two, 32) == 0, "both have the same");

  expect_ok(ianet_tls_session_read(server, buffer, 16, &size, &has_come, &error), &error, "nothing yet");
  expect(has_come == 0 && ianet_tls_session_wants(server).read == 1, "it wants more");
  expect_ok(ianet_tls_session_update_keys(client, &error), &error, "new keys");
  expect_ok(ianet_tls_session_write(client, "hello", 5, &error), &error, "write");
  expect(ianet_tls_session_has_room(client) == 1, "there is room");
  move_bytes(client, server);
  expect_ok(ianet_tls_session_read(server, buffer, 16, &size, &has_come, &error), &error, "read");
  expect(has_come == 1 && size == 5 && memcmp(buffer, "hello", 5) == 0, "the text");
  ianet_tls_session_finish(client);
  move_bytes(client, server);
  ianet_tls_session_feed_end(server);
  expect_ok(ianet_tls_session_read(server, buffer, 16, &size, &has_come, &error), &error, "the goodbye");
  expect(has_come == 1 && size == 0, "the end");
  ianet_tls_session_destroy(server);
  ianet_tls_session_destroy(client);

  /* A text that is no certificate, a number that is no version, and a list with a hole. */
  server_options.certificate_chain_pem = "no certificate";
  expect(ianet_tls_server_context_create(&server_options, &server_context, &error) != IANET_STATUS_OK, "refused");
  expect(server_context == NULL, "a failure clears out_context");
  ianet_error_destroy(error);
  error = NULL;
  client_options.oldest_version = 7;
  REFUSED(ianet_tls_client_context_create(&client_options, &client_context, &error));
  client_options.oldest_version = IANET_TLS_VERSION_1_3;
  client_options.protocols = NULL;
  REFUSED(ianet_tls_client_context_create(&client_options, &client_context, &error));

  REFUSED(ianet_tls_server_context_create(&server_options, NULL, &error));
  REFUSED(ianet_tls_server_context_create_session(NULL, &server, &error));
  REFUSED(ianet_tls_client_context_create(&client_options, NULL, &error));
  REFUSED(ianet_tls_client_context_create_session(NULL, "a", &client, &error));
  REFUSED(ianet_tls_session_feed(NULL, "a", 1, &error));
  REFUSED(ianet_tls_session_shake_hands(NULL, &is_ready, &error));
  REFUSED(ianet_tls_session_read(NULL, buffer, 16, &size, &has_come, &error));
  REFUSED(ianet_tls_session_write(NULL, "a", 1, &error));
  REFUSED(ianet_tls_session_get_info(NULL, &info, &error));
  REFUSED(ianet_tls_session_export_key(NULL, "a", one, 32, &error));
  REFUSED(ianet_tls_session_update_keys(NULL, &error));
  ianet_tls_session_feed_end(NULL);
  ianet_tls_session_finish(NULL);
  ianet_tls_session_drop_output(NULL, 1);
  expect(ianet_tls_session_get_output(NULL).size == 0 && ianet_tls_session_is_ready(NULL) == 0, "no session");
  expect(ianet_tls_session_has_room(NULL) == 0 && ianet_tls_session_wants(NULL).read == 0, "no session");
  expect(ianet_tls_info_get_version(NULL) == 0 && ianet_tls_info_get_cipher(NULL).size == 0, "no info");
  expect(ianet_tls_info_get_group(NULL).size == 0 && ianet_tls_info_get_protocol(NULL).size == 0, "no info");
  expect(ianet_tls_info_get_server_name(NULL).size == 0 && ianet_tls_info_get_peer_name(NULL).size == 0, "no info");
  ianet_tls_info_destroy(NULL);
  ianet_tls_session_destroy(NULL);
  ianet_tls_server_context_destroy(NULL);
  ianet_tls_client_context_destroy(NULL);
}

/* ------------------------------------------------------------------------------------------------------------------ */

/* Sends the body back. The user data is a text for a header. */
static void answer(void *user_data, const IanetWebRequest *request, IanetWebResponse *response)
{
  const IanetHttpHead *head = ianet_web_request_get_head(request);
  const IanetBytes body = ianet_web_request_get_body(request);
  const IanetEndpoint sender = ianet_web_request_get_sender(request);
  IanetHttpHeader header;
  IanetHttpResponse out = ianet_http_response_init();
  if (is_text(ianet_http_head_get_target(head), "/nothing"))
    return;
  header.name = "x-test";
  header.value = (const char *) user_data;
  out.headers = &header;
  out.header_count = 1;
  if (ianet_web_request_is_encrypted(request) && ianet_web_request_get_client_name(request).size == 0 &&
      ianet_ip_address_is_loopback(&sender.address))
    out.status = 202;
  (void) ianet_web_response_set(response, &out, body.data, body.size, NULL);
}

static void check_web(char *roots, char *certificate, char *key)
{
  IanetError *error = NULL;
  IanetWebServerOptions server_options = ianet_web_server_options_init();
  IanetWebClientOptions client_options = ianet_web_client_options_init();
  IanetTlsServerOptions server_tls = ianet_tls_server_options_init();
  IanetTlsClientOptions client_tls = ianet_tls_client_options_init();
  IanetWebServer *server = NULL;
  IanetWebClient *client = NULL;
  IanetWebResponse *response = NULL;
  IanetHttpHeader header;
  char text[] = "yes";
  char url[64];

  server_tls.certificate_chain_pem = certificate;
  server_tls.certificate_key_pem = key;
  server_options.tls = &server_tls;
  server_options.threads = 2;
  client_tls.roots_pem = roots;
  client_options.tls = &client_tls;
  client_options.timeout_ms = WAIT_MS;
  expect_ok(ianet_web_server_listen(&server_options, answer, text, &server, &error), &error, "a server");
  expect_ok(ianet_web_client_create(&client_options, &client, &error), &error, "a client");
  sprintf(url, "https://127.0.0.1:%u/", (unsigned) ianet_web_server_get_local_endpoint(server).port);
  expect_ok(ianet_web_client_post(client, url, "text/plain", "ping", 4, &response, &error), &error, "post");
  expect(ianet_http_head_get_status(ianet_web_response_get_head(response)) == 202, "the status");
  expect(is_text(ianet_http_head_find_header(ianet_web_response_get_head(response), "X-Test"), "yes"), "the header");
  expect(is_bytes(ianet_web_response_get_body(response), "ping"), "the body");
  ianet_web_response_destroy(response);
  header.name = "a";
  header.value = "b";
  expect_ok(ianet_web_client_send(client, "DELETE", url, &header, 1, NULL, 0, &response, &error), &error, "send");
  ianet_web_response_destroy(response);
  strcat(url, "nothing");
  expect_ok(ianet_web_client_get(client, url, &response, &error), &error, "get");
  expect(ianet_http_head_get_status(ianet_web_response_get_head(response)) == 500, "no answer is a 500");
  ianet_web_response_destroy(response);
  ianet_web_server_stop(server, WAIT_MS);
  expect(ianet_web_client_get(client, url, &response, &error) != IANET_STATUS_OK && response == NULL, "it is gone");
  ianet_error_destroy(error);
  error = NULL;
  ianet_web_server_destroy(server);

  REFUSED(ianet_web_server_listen(NULL, NULL, NULL, &server, &error));
  REFUSED(ianet_web_server_listen(NULL, answer, NULL, NULL, &error));
  REFUSED(ianet_web_client_create(NULL, NULL, &error));
  REFUSED(ianet_web_client_get(NULL, url, &response, &error));
  REFUSED(ianet_web_client_get(client, NULL, &response, &error));
  REFUSED(ianet_web_client_get(client, url, NULL, &error));
  REFUSED(ianet_web_client_post(NULL, url, "a/b", "a", 1, &response, &error));
  REFUSED(ianet_web_client_post(client, url, NULL, "a", 1, &response, &error));
  REFUSED(ianet_web_client_send(NULL, "GET", url, NULL, 0, NULL, 0, &response, &error));
  REFUSED(ianet_web_client_send(client, NULL, url, NULL, 0, NULL, 0, &response, &error));
  REFUSED(ianet_web_client_send(client, "GET", url, NULL, 1, NULL, 0, &response, &error));
  REFUSED(ianet_web_response_set(NULL, NULL, NULL, 0, &error));
  expect(ianet_web_request_get_head(NULL) == NULL && ianet_web_request_get_body(NULL).size == 0, "no request");
  expect(ianet_web_request_get_sender(NULL).port == 0 && ianet_web_request_is_encrypted(NULL) == 0, "no request");
  expect(ianet_web_request_get_client_name(NULL).size == 0, "no request");
  expect(ianet_web_response_get_head(NULL) == NULL && ianet_web_response_get_body(NULL).size == 0, "no response");
  expect(ianet_web_server_get_local_endpoint(NULL).port == 0, "no server");
  ianet_web_server_stop(NULL, 1);
  ianet_web_server_destroy(NULL);
  ianet_web_client_destroy(NULL);
  ianet_web_response_destroy(NULL);
  ianet_web_client_destroy(client);
}

int main(void)
{
  char *roots = read_file("ca.crt");
  char *certificate = read_file("server.crt");
  char *key = read_file("server.key");
  check_basics();
  check_addresses();
  check_tcp();
  check_tcp_nulls();
  check_udp();
  check_http();
  check_http_nulls();
  check_crypto();
  check_tls(roots, certificate, key);
  check_web(roots, certificate, key);
  free(roots);
  free(certificate);
  free(key);
  printf("%s\n", failures == 0 ? "ok" : "not ok");
  return failures != 0;
}

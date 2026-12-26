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

/**
 * @file ianet.h
 * @brief The IANet C API (C99): sockets, HTTP/1.x, cryptography, TLS, and a web server and client.
 *
 * Conventions, the same in all C libraries of auxid-org:
 * - Functions that can fail return an IanetStatus. 0 (IANET_STATUS_OK) is success. The numbers mean the same in every
 *   library, and new ones may come: accept those that you do not know.
 * - Their last parameter is an optional `IanetError **out_error`. After a failure it has the text, and you free it with
 *   ianet_error_destroy(). After a success it is NULL. Pass NULL if you do not need it.
 * - After a failure, every other out_ parameter is NULL or 0.
 * - What you get as an `out_` pointer to a handle is yours. Free it with its _destroy function, which takes NULL too.
 *   What a _get_ function returns belongs to the handle that you asked.
 * - Text is UTF-8. Text that you pass ends in NUL. Text that you get does as well, and lives as long as its handle.
 * - An options struct starts with `uint32_t struct_size`. Get one from its function, such as
 * ianet_connect_options_init(), which sets it. A field that is 0 or NULL means the default. NULL instead of the struct
 * means all defaults.
 * - Yes and no are an int32_t: 0 is no.
 * - A `timeout_ms` of 0 waits for ever. Functions with _try_ never wait.
 * - Different handles can be used on different threads at the same time. One handle is for one thread at a time, unless
 *   its comment says more.
 * - A handle of this library must not be given to another copy of it.
 */

#ifndef IANET_IANET_H
#define IANET_IANET_H

#include <stdint.h>

#if defined(IANET_SHARED_BUILD)
#  if defined(_WIN32) || defined(__CYGWIN__)
#    if defined(IANET_BUILDING_LIBRARY)
#      define IANET_API __declspec(dllexport)
#    else
#      define IANET_API __declspec(dllimport)
#    endif
#  elif defined(IANET_BUILDING_LIBRARY)
#    define IANET_API __attribute__((visibility("default")))
#  else
#    define IANET_API
#  endif
#else
#  define IANET_API
#endif

/* Defines a function that returns a struct with its struct_size set, and with zeros in everything else. */
#ifdef __cplusplus
#  define IANET_DEFINE_INIT(type, name)                                                                                \
    static inline type name(void)                                                                                      \
    {                                                                                                                  \
      type value = {};                                                                                                 \
      value.struct_size = (uint32_t) sizeof(type);                                                                     \
      return value;                                                                                                    \
    }
#else
#  define IANET_DEFINE_INIT(type, name)                                                                                \
    static inline type name(void)                                                                                      \
    {                                                                                                                  \
      type value = {0};                                                                                                \
      value.struct_size = (uint32_t) sizeof(type);                                                                     \
      return value;                                                                                                    \
    }
#endif

#ifdef __cplusplus
extern "C"
{
#endif

  /* ================================================================================================================ */
  /* Version, status and errors */

#define IANET_VERSION_MAJOR 0
#define IANET_VERSION_MINOR 2
#define IANET_VERSION_PATCH 0

/** @brief Packs a version as (major << 22) | (minor << 12) | patch. */
#define IANET_MAKE_VERSION(major, minor, patch)                                                                        \
  ((((uint32_t) (major)) << 22) | (((uint32_t) (minor)) << 12) | ((uint32_t) (patch)))

/** @brief The version of this header. */
#define IANET_HEADER_VERSION IANET_MAKE_VERSION(IANET_VERSION_MAJOR, IANET_VERSION_MINOR, IANET_VERSION_PATCH)

  /** @brief The version of the linked library, packed like IANET_MAKE_VERSION. */
  IANET_API uint32_t ianet_version(void);

  typedef int32_t IanetStatus;
#define IANET_STATUS_OK 0                 /**< No error. */
#define IANET_STATUS_INVALID_ARGUMENT 1   /**< The caller passed something wrong. */
#define IANET_STATUS_OUT_OF_MEMORY 2      /**< There is not enough memory. */
#define IANET_STATUS_IO_ERROR 3           /**< The network or the system failed. */
#define IANET_STATUS_UNSUPPORTED 4        /**< The system or the other side cannot do this. */
#define IANET_STATUS_PARSE_ERROR 5        /**< The input is malformed. */
#define IANET_STATUS_LIMIT_EXCEEDED 6     /**< More than a limit allows. */
#define IANET_STATUS_VALIDATION_FAILED 7  /**< It can be read, but is not right, such as a certificate. */
#define IANET_STATUS_CANCELLED 8          /**< The caller asked to stop. */
#define IANET_STATUS_INTERNAL 9           /**< A bug in IANet. */
#define IANET_STATUS_NOT_FOUND 10         /**< There is no such name or thing. */
#define IANET_STATUS_TIMEOUT 11           /**< The time was over. */
#define IANET_STATUS_CLOSED 12            /**< The other side is gone. */
#define IANET_STATUS_PERMISSION_DENIED 13 /**< This program may not do that. */
#define IANET_STATUS_ALREADY_EXISTS 14    /**< It is there already, such as a listener at this port. */
#define IANET_STATUS_INVALID_STATE 15     /**< Not now, such as writing before the handshake. */
#define IANET_STATUS_FAILED 16            /**< Something else. The text says what. */

  /** @brief A stable name for a status, such as "not_found". "unknown" for other numbers. */
  IANET_API const char *ianet_status_name(IanetStatus status);

  /** @brief IANET_STATUS_OK if the linked library fits this header: pass IANET_HEADER_VERSION. */
  IANET_API IanetStatus ianet_check_version(uint32_t header_version);

  /** @brief Text with its size in bytes. It also ends in NUL. */
  typedef struct IanetText
  {
    const char *data;
    uint32_t size;
  } IanetText;

  typedef struct IanetBytes
  {
    const uint8_t *data;
    uint32_t size;
  } IanetBytes;

  /** @brief What went wrong in one call. */
  typedef struct IanetError IanetError;
  IANET_API IanetStatus ianet_error_get_status(const IanetError *error);
  IANET_API IanetText ianet_error_get_message(const IanetError *error);
  IANET_API void ianet_error_destroy(IanetError *error);

  /** @brief Bytes that a function made. If they are text, such as PEM, they also end in NUL. */
  typedef struct IanetBuffer IanetBuffer;
  IANET_API IanetBytes ianet_buffer_get_bytes(const IanetBuffer *buffer);
  /** @brief Also overwrites the bytes, because they can be secrets. */
  IANET_API void ianet_buffer_destroy(IanetBuffer *buffer);

  /** @brief Gets the message of a bug in IANet, and where it was found. */
  typedef void (*IanetPanicHook)(const char *message, const char *file, uint32_t line);

  /**
   * @brief Sets what is called before a bug that IANet finds in itself ends the program, for example to log it.
   *
   * The program ends in any case. NULL removes the hook. A bad network never leads here: that gives a status.
   */
  IANET_API void ianet_set_panic_hook(IanetPanicHook hook);

  /* ================================================================================================================ */
  /* Addresses */

  typedef int32_t IanetAddressFamily;
#define IANET_ADDRESS_FAMILY_V4 0
#define IANET_ADDRESS_FAMILY_V6 1

  /** @brief An address of IPv4 or IPv6. All zeros is 0.0.0.0, which means all addresses of this computer. */
  typedef struct IanetIpAddress
  {
    IanetAddressFamily family;
    uint8_t bytes[16]; /**< In the order of the network. IPv4 uses the first 4, and the others are 0. */
    uint32_t scope_id; /**< The network card that a link-local address of IPv6 is for. 0 if none. */
  } IanetIpAddress;

  /** @brief An address and a port. */
  typedef struct IanetEndpoint
  {
    IanetIpAddress address;
    uint16_t port;
  } IanetEndpoint;

/** @brief Room for every address or endpoint as text, with the NUL. */
#define IANET_ENDPOINT_TEXT_SIZE 80

  /** @brief All addresses of this computer. */
  IANET_API IanetIpAddress ianet_ip_address_any(IanetAddressFamily family);
  /** @brief This computer, which others cannot reach at this address: 127.0.0.1 or ::1. */
  IANET_API IanetIpAddress ianet_ip_address_loopback(IanetAddressFamily family);
  /** @brief Reads an address, such as "192.168.1.1" or "fe80::1%2". Names are for ianet_resolve(). */
  IANET_API IanetStatus ianet_ip_address_parse(const char *text, IanetIpAddress *out_address, IanetError **out_error);
  /** @brief The usual short form, such as "::1". Ends in NUL. IANET_STATUS_LIMIT_EXCEEDED if it does not fit. */
  IANET_API IanetStatus ianet_ip_address_to_text(const IanetIpAddress *address, char *buffer, uint32_t size,
                                                 IanetError **out_error);
  IANET_API int32_t ianet_ip_address_is_loopback(const IanetIpAddress *address);
  /** @brief Reads "127.0.0.1:80" or "[::1]:80". */
  IANET_API IanetStatus ianet_endpoint_parse(const char *text, IanetEndpoint *out_endpoint, IanetError **out_error);
  IANET_API IanetStatus ianet_endpoint_to_text(const IanetEndpoint *endpoint, char *buffer, uint32_t size,
                                               IanetError **out_error);

  typedef struct IanetEndpointList IanetEndpointList;

  /**
   * @brief Asks the system for the addresses of a name, such as "example.com". Also takes an address.
   *
   * It waits for as long as the system wants, which can be many seconds. IANET_STATUS_NOT_FOUND if there are none.
   */
  IANET_API IanetStatus ianet_resolve(const char *host, uint16_t port, IanetEndpointList **out_list,
                                      IanetError **out_error);
  IANET_API uint32_t ianet_endpoint_list_get_count(const IanetEndpointList *list);
  /** @brief All zeros if there is none with this index. */
  IANET_API IanetEndpoint ianet_endpoint_list_get_endpoint(const IanetEndpointList *list, uint32_t index);
  IANET_API void ianet_endpoint_list_destroy(IanetEndpointList *list);

  /* ================================================================================================================ */
  /* TCP */

  /** @brief A TCP connection. One thread can read while another one writes. */
  typedef struct IanetConnection IanetConnection;
  /** @brief Takes TCP connections. Several threads can accept from one listener. */
  typedef struct IanetListener IanetListener;

  typedef struct IanetConnectOptions
  {
    uint32_t struct_size;
    uint32_t timeout_ms;     /**< 0 waits for ever. */
    int32_t collects_writes; /**< Small pieces wait for more, which makes fewer packets. */
  } IanetConnectOptions;
  IANET_DEFINE_INIT(IanetConnectOptions, ianet_connect_options_init)

  IANET_API IanetStatus ianet_connection_connect(const IanetEndpoint *to, const IanetConnectOptions *options,
                                                 IanetConnection **out_connection, IanetError **out_error);
  /**
   * @brief Finds the addresses of a name and connects to the first one that answers.
   *
   * The time limit is for all addresses together, but finding them does not count: see ianet_resolve().
   */
  IANET_API IanetStatus ianet_connection_connect_to_host(const char *host, uint16_t port,
                                                         const IanetConnectOptions *options,
                                                         IanetConnection **out_connection, IanetError **out_error);
  /**
   * @brief Takes over a connected socket from somewhere else, and makes it non-blocking.
   * @param native A file descriptor, or a SOCKET on Windows. Nothing else may own it.
   */
  IANET_API IanetStatus ianet_connection_adopt_native(uint64_t native, IanetConnection **out_connection,
                                                      IanetError **out_error);

  /** @brief Sends all of data. After an error, nobody knows how much of it was sent. */
  IANET_API IanetStatus ianet_connection_write(const IanetConnection *connection, const void *data, uint32_t size,
                                               uint32_t timeout_ms, IanetError **out_error);
  /** @brief Sends as much as there is room for now. out_size is 0 if there is none. */
  IANET_API IanetStatus ianet_connection_try_write(const IanetConnection *connection, const void *data, uint32_t size,
                                                   uint32_t *out_size, IanetError **out_error);
  /** @brief Waits for data. out_size is how many bytes came, and 0 at the end of the connection. */
  IANET_API IanetStatus ianet_connection_read(const IanetConnection *connection, void *buffer, uint32_t size,
                                              uint32_t timeout_ms, uint32_t *out_size, IanetError **out_error);
  /** @brief As ianet_connection_read(), but out_has_come is 0 if there is nothing yet. */
  IANET_API IanetStatus ianet_connection_try_read(const IanetConnection *connection, void *buffer, uint32_t size,
                                                  uint32_t *out_size, int32_t *out_has_come, IanetError **out_error);
  /** @brief Tells the other side that nothing more comes. This side can still read. */
  IANET_API IanetStatus ianet_connection_finish_writing(const IanetConnection *connection, IanetError **out_error);
  /**
   * @brief Ends both directions. A thread that waits in this connection wakes up, on Windows after 100 ms.
   *
   * A poller on Windows does not notice it: use a waker.
   */
  IANET_API void ianet_connection_shutdown(const IanetConnection *connection);
  IANET_API IanetStatus ianet_connection_get_local_endpoint(const IanetConnection *connection,
                                                            IanetEndpoint *out_endpoint, IanetError **out_error);
  IANET_API IanetStatus ianet_connection_get_remote_endpoint(const IanetConnection *connection,
                                                             IanetEndpoint *out_endpoint, IanetError **out_error);
  /** @brief The file descriptor or SOCKET, which the connection still owns. UINT64_MAX for NULL. */
  IANET_API uint64_t ianet_connection_get_native(const IanetConnection *connection);
  /** @brief Closes it. */
  IANET_API void ianet_connection_destroy(IanetConnection *connection);

  typedef struct IanetListenOptions
  {
    uint32_t struct_size;
    uint32_t backlog;  /**< How many connections may wait to be accepted. 0 is the most that the system allows. */
    int32_t with_ipv4; /**< For IPv6: take connections of IPv4 as well. */
  } IanetListenOptions;
  IANET_DEFINE_INIT(IanetListenOptions, ianet_listen_options_init)

  /** @param at An address of this computer. Port 0 takes one that is free. */
  IANET_API IanetStatus ianet_listener_listen(const IanetEndpoint *at, const IanetListenOptions *options,
                                              IanetListener **out_listener, IanetError **out_error);
  IANET_API IanetStatus ianet_listener_accept(const IanetListener *listener, uint32_t timeout_ms,
                                              IanetConnection **out_connection, IanetError **out_error);
  /** @brief The next connection, or a success with NULL if there is none now. */
  IANET_API IanetStatus ianet_listener_try_accept(const IanetListener *listener, IanetConnection **out_connection,
                                                  IanetError **out_error);
  IANET_API IanetStatus ianet_listener_get_local_endpoint(const IanetListener *listener, IanetEndpoint *out_endpoint,
                                                          IanetError **out_error);
  IANET_API uint64_t ianet_listener_get_native(const IanetListener *listener);
  IANET_API void ianet_listener_destroy(IanetListener *listener);

  /* ================================================================================================================ */
  /* UDP */

  /** @brief Sends and receives single messages, which can get lost. Several threads can use one. */
  typedef struct IanetUdpSocket IanetUdpSocket;

  /** @brief A message that came. */
  typedef struct IanetDatagram
  {
    IanetEndpoint sender;
    uint32_t size;  /**< How many bytes of it are in the buffer. */
    int32_t is_cut; /**< It was larger than the buffer, and the rest is lost. */
  } IanetDatagram;

  IANET_API IanetStatus ianet_udp_socket_open(const IanetEndpoint *at, IanetUdpSocket **out_socket,
                                              IanetError **out_error);
  /** @brief Sends one message. Nobody says whether it arrives. */
  IANET_API IanetStatus ianet_udp_socket_send_to(const IanetUdpSocket *socket, const void *message, uint32_t size,
                                                 const IanetEndpoint *to, uint32_t timeout_ms, IanetError **out_error);
  IANET_API IanetStatus ianet_udp_socket_receive(const IanetUdpSocket *socket, void *buffer, uint32_t size,
                                                 uint32_t timeout_ms, IanetDatagram *out_datagram,
                                                 IanetError **out_error);
  /** @brief As ianet_udp_socket_receive(), but out_has_come is 0 if there is nothing yet. */
  IANET_API IanetStatus ianet_udp_socket_try_receive(const IanetUdpSocket *socket, void *buffer, uint32_t size,
                                                     IanetDatagram *out_datagram, int32_t *out_has_come,
                                                     IanetError **out_error);
  IANET_API IanetStatus ianet_udp_socket_get_local_endpoint(const IanetUdpSocket *socket, IanetEndpoint *out_endpoint,
                                                            IanetError **out_error);
  IANET_API uint64_t ianet_udp_socket_get_native(const IanetUdpSocket *socket);
  IANET_API void ianet_udp_socket_destroy(IanetUdpSocket *socket);

  /* ================================================================================================================ */
  /* Many sockets at once */

  /** @brief Waits for many sockets at once, in one thread. */
  typedef struct IanetPoller IanetPoller;
  /** @brief Ends the waiting of a poller, from any thread. It can outlive the poller. */
  typedef struct IanetWaker IanetWaker;

  typedef int32_t IanetInterest;
#define IANET_INTEREST_READ 0
#define IANET_INTEREST_WRITE 1
#define IANET_INTEREST_READ_AND_WRITE 2

  /** @brief A socket that something can be done with. */
  typedef struct IanetEvent
  {
    uint64_t key;     /**< What the socket was watched with. */
    int32_t can_read; /**< Also at the end of a connection and after an error, which reading then says. */
    int32_t can_write;
  } IanetEvent;

  IANET_API IanetStatus ianet_poller_create(IanetPoller **out_poller, IanetError **out_error);
  /**
   * @brief Waits for this socket from now on. If it is there already, it gets the new key and interest.
   *
   * Unwatch it before you destroy it: otherwise its key can come up for another socket.
   *
   * @param key Any number that says which socket it is, but not UINT64_MAX.
   */
  IANET_API IanetStatus ianet_poller_watch_connection(IanetPoller *poller, const IanetConnection *connection,
                                                      uint64_t key, IanetInterest interest, IanetError **out_error);
  IANET_API IanetStatus ianet_poller_watch_listener(IanetPoller *poller, const IanetListener *listener, uint64_t key,
                                                    IanetInterest interest, IanetError **out_error);
  IANET_API IanetStatus ianet_poller_watch_udp_socket(IanetPoller *poller, const IanetUdpSocket *socket, uint64_t key,
                                                      IanetInterest interest, IanetError **out_error);
  /** @brief IANET_STATUS_NOT_FOUND if it is not watched. */
  IANET_API IanetStatus ianet_poller_unwatch_connection(IanetPoller *poller, const IanetConnection *connection,
                                                        IanetError **out_error);
  IANET_API IanetStatus ianet_poller_unwatch_listener(IanetPoller *poller, const IanetListener *listener,
                                                      IanetError **out_error);
  IANET_API IanetStatus ianet_poller_unwatch_udp_socket(IanetPoller *poller, const IanetUdpSocket *socket,
                                                        IanetError **out_error);
  /**
   * @brief Waits until something can be done, a waker is used, or the time is over.
   *
   * @param capacity For how many events there is room, at least 1. What does not fit comes the next time.
   * @param out_count How many came. 0 if the time is over or a waker was used. That is a success too.
   */
  IANET_API IanetStatus ianet_poller_wait(IanetPoller *poller, IanetEvent *events, uint32_t capacity,
                                          uint32_t timeout_ms, uint32_t *out_count, IanetError **out_error);
  IANET_API IanetStatus ianet_poller_try_wait(IanetPoller *poller, IanetEvent *events, uint32_t capacity,
                                              uint32_t *out_count, IanetError **out_error);
  IANET_API IanetStatus ianet_poller_create_waker(const IanetPoller *poller, IanetWaker **out_waker,
                                                  IanetError **out_error);
  IANET_API void ianet_poller_destroy(IanetPoller *poller);

  /** @brief The poller stops waiting now, or the next time that it would wait. Any thread can call it. */
  IANET_API void ianet_waker_wake(const IanetWaker *waker);
  IANET_API void ianet_waker_destroy(IanetWaker *waker);

  /* ================================================================================================================ */
  /* HTTP/1.x without any socket
   *
   * A connection here is only a state. Give it the bytes that come with _feed(), ask it with _next() what they mean,
   * and send the bytes of _get_output(). _wants() says what to do next. */

  typedef struct IanetHttpHeader
  {
    const char *name;
    const char *value;
  } IanetHttpHeader;

  typedef struct IanetHttpHeaderView
  {
    IanetText name;
    IanetText value;
  } IanetHttpHeaderView;

  /** @brief The first line and the headers of a request that you send. */
  typedef struct IanetHttpRequest
  {
    uint32_t struct_size;
    uint32_t header_count;
    const char *method; /**< NULL is GET. */
    const char *target; /**< The path with the query. NULL is "/". */
    const IanetHttpHeader *headers;
  } IanetHttpRequest;
  IANET_DEFINE_INIT(IanetHttpRequest, ianet_http_request_init)

  /** @brief The first line and the headers of a response that you send. */
  typedef struct IanetHttpResponse
  {
    uint32_t struct_size;
    uint32_t header_count;
    const char *reason; /**< Such as "Not Found". NULL is the usual one for the status. */
    const IanetHttpHeader *headers;
    uint16_t status; /**< 0 is 200. */
  } IanetHttpResponse;
  IANET_DEFINE_INIT(IanetHttpResponse, ianet_http_response_init)

  /** @brief How much the other side may send, and how much waits to go out. */
  typedef struct IanetHttpLimits
  {
    uint32_t struct_size;
    uint32_t max_head_size;   /**< The first line and all headers together. 0 is 16 KB. */
    uint32_t max_headers;     /**< 0 is 100. */
    uint32_t max_output_size; /**< When more than this waits to go out, reading should wait too. 0 is 256 KB. */
    uint64_t max_body_size;   /**< 0 is 8 MB. */
  } IanetHttpLimits;
  IANET_DEFINE_INIT(IanetHttpLimits, ianet_http_limits_init)

/** @brief For a body whose size nobody knows yet. */
#define IANET_HTTP_UNKNOWN_SIZE UINT64_MAX

  /** @brief What an HTTP connection or a TLS session waits for. */
  typedef struct IanetWants
  {
    int32_t read;  /**< More bytes from the other side. */
    int32_t write; /**< That the bytes of _get_output() go out. */
    int32_t close; /**< Its end. Nothing more comes or goes. */
  } IanetWants;

  /** @brief The usual text for a status, such as "Not Found" for 404. Empty if there is none. */
  IANET_API const char *ianet_http_get_reason(uint16_t status);

  /** @brief The first line and the headers of a message that came. It belongs to the event, request or response. */
  typedef struct IanetHttpHead IanetHttpHead;
  IANET_API IanetText ianet_http_head_get_method(const IanetHttpHead *head); /**< Empty for a response. */
  IANET_API IanetText ianet_http_head_get_target(const IanetHttpHead *head); /**< Empty for a response. */
  IANET_API uint16_t ianet_http_head_get_status(const IanetHttpHead *head);  /**< 0 for a request. */
  IANET_API IanetText ianet_http_head_get_reason(const IanetHttpHead *head); /**< Empty for a request. */
  /** @brief 0 for HTTP/1.0 and 1 for HTTP/1.1. */
  IANET_API uint8_t ianet_http_head_get_minor_version(const IanetHttpHead *head);
  IANET_API uint32_t ianet_http_head_get_header_count(const IanetHttpHead *head);
  /** @brief Two empty texts if there is none with this index. */
  IANET_API IanetHttpHeaderView ianet_http_head_get_header(const IanetHttpHead *head, uint32_t index);
  /** @brief The value of the first header with this name, in upper or lower case. Its data is NULL if there is none. */
  IANET_API IanetText ianet_http_head_find_header(const IanetHttpHead *head, const char *name);

  typedef int32_t IanetHttpEventKind;
#define IANET_HTTP_EVENT_KIND_INTERIM                                                                                  \
  0                                  /**< Only for clients: a response with a status below 200. The real one follows. */
#define IANET_HTTP_EVENT_KIND_HEAD 1 /**< The head is there. The body follows, if there is one. */
#define IANET_HTTP_EVENT_KIND_BODY 2 /**< The next piece of the body. */
#define IANET_HTTP_EVENT_KIND_END 3  /**< The message is complete. */

  /** @brief The next piece of a message. */
  typedef struct IanetHttpEvent IanetHttpEvent;
  IANET_API IanetHttpEventKind ianet_http_event_get_kind(const IanetHttpEvent *event);
  /** @brief Only for INTERIM and HEAD. Otherwise it is empty. */
  IANET_API const IanetHttpHead *ianet_http_event_get_head(const IanetHttpEvent *event);
  IANET_API IanetBytes ianet_http_event_get_body(const IanetHttpEvent *event);
  /** @brief The client waits for ianet_http_server_connection_send_continue() before it sends the body. */
  IANET_API int32_t ianet_http_event_expects_continue(const IanetHttpEvent *event);
  /** @brief Headers at the END. They come after a body, so never trust them like the others. */
  IANET_API uint32_t ianet_http_event_get_trailer_count(const IanetHttpEvent *event);
  IANET_API IanetHttpHeaderView ianet_http_event_get_trailer(const IanetHttpEvent *event, uint32_t index);
  IANET_API void ianet_http_event_destroy(IanetHttpEvent *event);

  /** @brief One connection of a server. It gives out one request after the other, once the last one has its answer. */
  typedef struct IanetHttpServerConnection IanetHttpServerConnection;
  IANET_API IanetStatus ianet_http_server_connection_create(const IanetHttpLimits *limits,
                                                            IanetHttpServerConnection **out_connection,
                                                            IanetError **out_error);
  IANET_API void ianet_http_server_connection_feed(IanetHttpServerConnection *connection, const void *data,
                                                   uint32_t size);
  /** @brief The client sends nothing more. */
  IANET_API void ianet_http_server_connection_feed_end(IanetHttpServerConnection *connection);
  /**
   * @brief What came next. A success with NULL if it needs more bytes, or an answer first.
   *
   * After an error nothing more can be read. If no answer has begun, one can be sent: see _get_refusal_status().
   */
  IANET_API IanetStatus ianet_http_server_connection_next(IanetHttpServerConnection *connection,
                                                          IanetHttpEvent **out_event, IanetError **out_error);
  /** @brief The status to answer with after _next() failed, such as 400. Otherwise 0. */
  IANET_API uint16_t ianet_http_server_connection_get_refusal_status(const IanetHttpServerConnection *connection);
  /** @brief Tells a client that waits for it to send the body. */
  IANET_API IanetStatus ianet_http_server_connection_send_continue(IanetHttpServerConnection *connection,
                                                                   IanetError **out_error);
  /**
   * @brief Starts the answer.
   *
   * @param response Without Content-Length and Transfer-Encoding: those are written here.
   * @param body_size How much _send_body() will get, or IANET_HTTP_UNKNOWN_SIZE.
   */
  IANET_API IanetStatus ianet_http_server_connection_send_head(IanetHttpServerConnection *connection,
                                                               const IanetHttpResponse *response, uint64_t body_size,
                                                               IanetError **out_error);
  /** @brief The next piece of the body. It takes all of it: _has_room() says when to wait. */
  IANET_API IanetStatus ianet_http_server_connection_send_body(IanetHttpServerConnection *connection, const void *data,
                                                               uint32_t size, IanetError **out_error);
  /** @brief Ends the answer. If the request is not complete yet, the connection ends too. */
  IANET_API IanetStatus ianet_http_server_connection_finish_body(IanetHttpServerConnection *connection,
                                                                 IanetError **out_error);
  /** @brief A whole answer at once. */
  IANET_API IanetStatus ianet_http_server_connection_respond(IanetHttpServerConnection *connection,
                                                             const IanetHttpResponse *response, const void *body,
                                                             uint32_t size, IanetError **out_error);
  /** @brief What has to go out. It is valid until the next call for this connection. */
  IANET_API IanetBytes ianet_http_server_connection_get_output(const IanetHttpServerConnection *connection);
  /** @brief How much of the output went out. */
  IANET_API void ianet_http_server_connection_drop_output(IanetHttpServerConnection *connection, uint32_t size);
  IANET_API int32_t ianet_http_server_connection_has_room(const IanetHttpServerConnection *connection);
  IANET_API IanetWants ianet_http_server_connection_wants(const IanetHttpServerConnection *connection);
  /** @brief Takes no new request, and ends after the answer to this one. */
  IANET_API void ianet_http_server_connection_finish(IanetHttpServerConnection *connection);
  /**
   * @brief The connection belongs to another protocol now: after an answer with 101, or with 2xx to CONNECT.
   *
   * When the output is gone, take the bytes of _take_unread() and go on without this handle.
   */
  IANET_API int32_t ianet_http_server_connection_is_tunnel(const IanetHttpServerConnection *connection);
  IANET_API IanetStatus ianet_http_server_connection_take_unread(IanetHttpServerConnection *connection,
                                                                 IanetBuffer **out_bytes, IanetError **out_error);
  IANET_API void ianet_http_server_connection_destroy(IanetHttpServerConnection *connection);

  /** @brief One connection of a client. */
  typedef struct IanetHttpClientConnection IanetHttpClientConnection;
  IANET_API IanetStatus ianet_http_client_connection_create(const IanetHttpLimits *limits,
                                                            IanetHttpClientConnection **out_connection,
                                                            IanetError **out_error);
  /** @brief Whether a request can start now. Before that, the last one needs its response. */
  IANET_API int32_t ianet_http_client_connection_can_send_request(const IanetHttpClientConnection *connection);
  /**
   * @brief Starts a request.
   *
   * @param request Needs a Host header, and may not have Content-Length or Transfer-Encoding: those are written here.
   * @param body_size How much _send_body() will get, or IANET_HTTP_UNKNOWN_SIZE, but then an old server refuses it.
   */
  IANET_API IanetStatus ianet_http_client_connection_send_head(IanetHttpClientConnection *connection,
                                                               const IanetHttpRequest *request, uint64_t body_size,
                                                               IanetError **out_error);
  IANET_API IanetStatus ianet_http_client_connection_send_body(IanetHttpClientConnection *connection, const void *data,
                                                               uint32_t size, IanetError **out_error);
  IANET_API IanetStatus ianet_http_client_connection_finish_body(IanetHttpClientConnection *connection,
                                                                 IanetError **out_error);
  /** @brief A whole request at once. */
  IANET_API IanetStatus ianet_http_client_connection_request(IanetHttpClientConnection *connection,
                                                             const IanetHttpRequest *request, const void *body,
                                                             uint32_t size, IanetError **out_error);
  IANET_API void ianet_http_client_connection_feed(IanetHttpClientConnection *connection, const void *data,
                                                   uint32_t size);
  /** @brief The server sends nothing more. The body of some responses only ends there. */
  IANET_API void ianet_http_client_connection_feed_end(IanetHttpClientConnection *connection);
  /** @brief What came next. A success with NULL if it needs more bytes. After an error nothing more can be read. */
  IANET_API IanetStatus ianet_http_client_connection_next(IanetHttpClientConnection *connection,
                                                          IanetHttpEvent **out_event, IanetError **out_error);
  /** @brief What has to go out. It is valid until the next call for this connection. */
  IANET_API IanetBytes ianet_http_client_connection_get_output(const IanetHttpClientConnection *connection);
  IANET_API void ianet_http_client_connection_drop_output(IanetHttpClientConnection *connection, uint32_t size);
  IANET_API int32_t ianet_http_client_connection_has_room(const IanetHttpClientConnection *connection);
  IANET_API IanetWants ianet_http_client_connection_wants(const IanetHttpClientConnection *connection);
  IANET_API int32_t ianet_http_client_connection_is_tunnel(const IanetHttpClientConnection *connection);
  IANET_API IanetStatus ianet_http_client_connection_take_unread(IanetHttpClientConnection *connection,
                                                                 IanetBuffer **out_bytes, IanetError **out_error);
  IANET_API void ianet_http_client_connection_destroy(IanetHttpClientConnection *connection);

  /* ================================================================================================================ */
  /* Cryptography
   *
   * Every handle with a key wipes it at its end. Keys in your own memory are yours to wipe. */

  /** @brief Overwrites secrets. The compiler does not leave it out. */
  IANET_API void ianet_secure_erase(void *data, uint32_t size);
  /** @brief Compares without telling, by the time it takes, where the first difference is. */
  IANET_API int32_t ianet_is_equal_in_constant_time(const void *a, uint32_t a_size, const void *b, uint32_t b_size);
  /** @brief Random numbers that nobody can guess, so also fine for keys. IANET_STATUS_INVALID_ARGUMENT for NULL. */
  IANET_API IanetStatus ianet_fill_with_random(void *buffer, uint32_t size, IanetError **out_error);

  typedef int32_t IanetHashAlgorithm;
#define IANET_HASH_ALGORITHM_SHA256 0
#define IANET_HASH_ALGORITHM_SHA384 1
#define IANET_HASH_ALGORITHM_SHA512 2

/** @brief Room for every hash. */
#define IANET_MAX_HASH_SIZE 64

  /** @brief The size of a hash in bytes. 0 for an unknown algorithm. */
  IANET_API uint32_t ianet_get_hash_size(IanetHashAlgorithm algorithm);
  /** @param size The room in buffer. It needs ianet_get_hash_size() bytes, and out_size says how many were written. */
  IANET_API IanetStatus ianet_hash(IanetHashAlgorithm algorithm, const void *data, uint32_t data_size, void *buffer,
                                   uint32_t size, uint32_t *out_size, IanetError **out_error);
  /** @brief HMAC: a hash that only somebody with the key can make. Compare it in constant time. */
  IANET_API IanetStatus ianet_authenticate(IanetHashAlgorithm algorithm, const void *key, uint32_t key_size,
                                           const void *data, uint32_t data_size, void *buffer, uint32_t size,
                                           uint32_t *out_size, IanetError **out_error);
  /**
   * @brief HKDF: makes keys out of a secret that has enough randomness. Not for passwords.
   * @param info What the key is for. Another text gives another key.
   * @param size How long the key shall be. All of buffer is filled.
   */
  IANET_API IanetStatus ianet_derive_key(IanetHashAlgorithm algorithm, const void *secret, uint32_t secret_size,
                                         const void *salt, uint32_t salt_size, const char *info, void *buffer,
                                         uint32_t size, IanetError **out_error);

  /** @brief A hash of data that comes in pieces. */
  typedef struct IanetHasher IanetHasher;
  IANET_API IanetStatus ianet_hasher_create(IanetHashAlgorithm algorithm, IanetHasher **out_hasher,
                                            IanetError **out_error);
  IANET_API void ianet_hasher_update(IanetHasher *hasher, const void *data, uint32_t size);
  /** @brief The hash of everything until now. More can follow. */
  IANET_API IanetStatus ianet_hasher_get_hash(const IanetHasher *hasher, void *buffer, uint32_t size,
                                              uint32_t *out_size, IanetError **out_error);
  IANET_API void ianet_hasher_destroy(IanetHasher *hasher);

  typedef int32_t IanetCipherAlgorithm;
#define IANET_CIPHER_ALGORITHM_AES_128_GCM 0
#define IANET_CIPHER_ALGORITHM_AES_256_GCM 1
#define IANET_CIPHER_ALGORITHM_CHACHA20_POLY1305 2

/** @brief The size of a nonce, for every algorithm here. */
#define IANET_NONCE_SIZE 12
/** @brief How much longer the encrypted data is. */
#define IANET_SEAL_OVERHEAD 16

  /**
   * @brief A key that encrypts, and notices every change (AEAD). Several threads can use one.
   *
   * Never use a nonce twice with the same key: then others can read the data and make their own. A counter is fine.
   */
  typedef struct IanetCipherKey IanetCipherKey;
  /** @param key 16 bytes for AES_128_GCM, and 32 for the others. */
  IANET_API IanetStatus ianet_cipher_key_create(IanetCipherAlgorithm algorithm, const void *key, uint32_t key_size,
                                                IanetCipherKey **out_key, IanetError **out_error);
  /**
   * @brief Encrypts.
   * @param nonce IANET_NONCE_SIZE bytes.
   * @param extra Goes over the line in the open, but opening fails if somebody changed it. Can be NULL.
   */
  IANET_API IanetStatus ianet_cipher_key_seal(const IanetCipherKey *key, const void *nonce, const void *plaintext,
                                              uint32_t plaintext_size, const void *extra, uint32_t extra_size,
                                              IanetBuffer **out_sealed, IanetError **out_error);
  /** @brief Decrypts. IANET_STATUS_VALIDATION_FAILED if anything is not as it was sealed. */
  IANET_API IanetStatus ianet_cipher_key_open(const IanetCipherKey *key, const void *nonce, const void *sealed,
                                              uint32_t sealed_size, const void *extra, uint32_t extra_size,
                                              IanetBuffer **out_plaintext, IanetError **out_error);
  IANET_API void ianet_cipher_key_destroy(IanetCipherKey *key);

  typedef int32_t IanetKeyKind;
#define IANET_KEY_KIND_ED25519 0
#define IANET_KEY_KIND_ECDSA_P256 1 /**< Signs a SHA-256. The signature is in DER. */
#define IANET_KEY_KIND_RSA 2        /**< Signs a SHA-256 with the padding of PKCS #1 v1.5. */

  /** @brief Checks signatures. Several threads can use one. */
  typedef struct IanetPublicKey IanetPublicKey;
  /** @brief Reads "-----BEGIN PUBLIC KEY-----". */
  IANET_API IanetStatus ianet_public_key_parse_pem(const char *text, IanetPublicKey **out_key, IanetError **out_error);
  /** @brief Reads the same without the text around it (SubjectPublicKeyInfo). */
  IANET_API IanetStatus ianet_public_key_parse_der(const void *data, uint32_t size, IanetPublicKey **out_key,
                                                   IanetError **out_error);
  /** @brief Reads the 32 bytes of a key for Ed25519. */
  IANET_API IanetStatus ianet_public_key_parse_ed25519(const void *data, uint32_t size, IanetPublicKey **out_key,
                                                       IanetError **out_error);
  IANET_API IanetKeyKind ianet_public_key_get_kind(const IanetPublicKey *key);
  /** @brief Its strength in bits. Refuse RSA keys below 2048, if you can choose. */
  IANET_API uint32_t ianet_public_key_get_bits(const IanetPublicKey *key);
  IANET_API IanetStatus ianet_public_key_to_pem(const IanetPublicKey *key, IanetBuffer **out_pem,
                                                IanetError **out_error);
  /** @brief Whether the owner of the private key signed this. 0 for NULL too. */
  IANET_API int32_t ianet_public_key_is_signed(const IanetPublicKey *key, const void *data, uint32_t data_size,
                                               const void *signature, uint32_t signature_size);
  IANET_API void ianet_public_key_destroy(IanetPublicKey *key);

  /** @brief Signs. Several threads can use one. */
  typedef struct IanetPrivateKey IanetPrivateKey;
  /** @brief A new key. RSA gets 2048 bits. */
  IANET_API IanetStatus ianet_private_key_create(IanetKeyKind kind, IanetPrivateKey **out_key, IanetError **out_error);
  /** @brief Reads "-----BEGIN PRIVATE KEY-----", or the older forms. A key with a password is refused. */
  IANET_API IanetStatus ianet_private_key_parse_pem(const char *text, IanetPrivateKey **out_key,
                                                    IanetError **out_error);
  IANET_API IanetKeyKind ianet_private_key_get_kind(const IanetPrivateKey *key);
  IANET_API IanetStatus ianet_private_key_get_public_key(const IanetPrivateKey *key, IanetPublicKey **out_key,
                                                         IanetError **out_error);
  /** @brief The key as text, without a password. It is a secret. */
  IANET_API IanetStatus ianet_private_key_to_pem(const IanetPrivateKey *key, IanetBuffer **out_pem,
                                                 IanetError **out_error);
  IANET_API IanetStatus ianet_private_key_sign(const IanetPrivateKey *key, const void *data, uint32_t size,
                                               IanetBuffer **out_signature, IanetError **out_error);
  IANET_API void ianet_private_key_destroy(IanetPrivateKey *key);

  /* ================================================================================================================ */
  /* TLS without any socket
   *
   * A session is a state between two streams of bytes. Give it the encrypted bytes that come with _feed(), and _read()
   * gives the plain ones. Give it plain ones with _write(), and send the encrypted bytes of _get_output(). */

  typedef int32_t IanetTlsVersion;
#define IANET_TLS_VERSION_1_2 0
#define IANET_TLS_VERSION_1_3 1

  typedef struct IanetTlsServerOptions
  {
    uint32_t struct_size;
    IanetTlsVersion oldest_version;
    const char *certificate_chain_pem; /**< The certificate first, and then those between it and a root. */
    const char *certificate_key_pem;
    const char *const *protocols;    /**< What is spoken inside, such as "http/1.1", the best first (ALPN). */
    const char *client_roots_pem;    /**< With this, clients need a certificate from one of these roots. */
    const char *const *client_names; /**< With this, that certificate needs one of these names. */
    const char *groups;              /**< The ways to agree on keys, the best first. */
    uint32_t protocol_count;
    uint32_t client_name_count;
  } IanetTlsServerOptions;
  IANET_DEFINE_INIT(IanetTlsServerOptions, ianet_tls_server_options_init)

  typedef struct IanetTlsClientOptions
  {
    uint32_t struct_size;
    IanetTlsVersion oldest_version;
    const char *roots_pem;             /**< Who can vouch for a server. NULL is whoever this computer trusts. */
    const char *certificate_chain_pem; /**< For servers that want to know who asks. */
    const char *certificate_key_pem;
    const char *const *protocols; /**< What is spoken inside, such as "http/1.1", the best first (ALPN). */
    const char *groups;           /**< The ways to agree on keys, the best first. */
    uint32_t protocol_count;
    int32_t refuses_wildcards; /**< A certificate for *.example.com is not enough for api.example.com. */
    /**
     * Without this check, anybody in between can read and change everything. It is only for mail servers that would
     * otherwise send without any encryption.
     */
    int32_t skips_server_check;
  } IanetTlsClientOptions;
  IANET_DEFINE_INIT(IanetTlsClientOptions, ianet_tls_client_options_init)

  /** @brief Certificate and settings of a server, for all its sessions. Several threads can use one. */
  typedef struct IanetTlsServerContext IanetTlsServerContext;
  /** @brief Trusted roots and settings of a client, for all its sessions. Several threads can use one. */
  typedef struct IanetTlsClientContext IanetTlsClientContext;
  /** @brief One connection. It can outlive its context. */
  typedef struct IanetTlsSession IanetTlsSession;

  IANET_API IanetStatus ianet_tls_server_context_create(const IanetTlsServerOptions *options,
                                                        IanetTlsServerContext **out_context, IanetError **out_error);
  IANET_API IanetStatus ianet_tls_server_context_create_session(const IanetTlsServerContext *context,
                                                                IanetTlsSession **out_session, IanetError **out_error);
  IANET_API void ianet_tls_server_context_destroy(IanetTlsServerContext *context);

  IANET_API IanetStatus ianet_tls_client_context_create(const IanetTlsClientOptions *options,
                                                        IanetTlsClientContext **out_context, IanetError **out_error);
  /** @param server_name The name or address that the certificate of the server has to have. */
  IANET_API IanetStatus ianet_tls_client_context_create_session(const IanetTlsClientContext *context,
                                                                const char *server_name, IanetTlsSession **out_session,
                                                                IanetError **out_error);
  IANET_API void ianet_tls_client_context_destroy(IanetTlsClientContext *context);

  /** @brief Takes encrypted bytes. IANET_STATUS_LIMIT_EXCEEDED if too much waits to be read: ask _wants() first. */
  IANET_API IanetStatus ianet_tls_session_feed(IanetTlsSession *session, const void *data, uint32_t size,
                                               IanetError **out_error);
  /** @brief The other side sends nothing more. If it did not say goodbye, reading says IANET_STATUS_CLOSED. */
  IANET_API void ianet_tls_session_feed_end(IanetTlsSession *session);
  /**
   * @brief Goes on with the handshake. out_is_ready is 0 if it needs more bytes.
   *
   * An error means that this is not who it should be, or that both know no common way. Send the output all the same: it
   * tells the other side why.
   */
  IANET_API IanetStatus ianet_tls_session_shake_hands(IanetTlsSession *session, int32_t *out_is_ready,
                                                      IanetError **out_error);
  IANET_API int32_t ianet_tls_session_is_ready(const IanetTlsSession *session);
  /**
   * @brief Plain bytes that came. Goes on with the handshake first.
   * @param out_has_come 0 if it needs more bytes. If it is 1 and out_size is 0, that is the end.
   */
  IANET_API IanetStatus ianet_tls_session_read(IanetTlsSession *session, void *buffer, uint32_t size,
                                               uint32_t *out_size, int32_t *out_has_come, IanetError **out_error);
  /** @brief Encrypts all of data. Only after the handshake. _has_room() says when to wait. */
  IANET_API IanetStatus ianet_tls_session_write(IanetTlsSession *session, const void *data, uint32_t size,
                                                IanetError **out_error);
  /** @brief Says goodbye, so that the other side knows that nothing is missing. What still comes can be read. */
  IANET_API void ianet_tls_session_finish(IanetTlsSession *session);
  /** @brief The encrypted bytes that have to go out. They are valid until the next call for this session. */
  IANET_API IanetBytes ianet_tls_session_get_output(const IanetTlsSession *session);
  IANET_API void ianet_tls_session_drop_output(IanetTlsSession *session, uint32_t size);
  IANET_API int32_t ianet_tls_session_has_room(const IanetTlsSession *session);
  IANET_API IanetWants ianet_tls_session_wants(const IanetTlsSession *session);

  /** @brief What both sides agreed on. */
  typedef struct IanetTlsInfo IanetTlsInfo;
  /** @brief Only after the handshake. */
  IANET_API IanetStatus ianet_tls_session_get_info(const IanetTlsSession *session, IanetTlsInfo **out_info,
                                                   IanetError **out_error);
  IANET_API IanetTlsVersion ianet_tls_info_get_version(const IanetTlsInfo *info);
  IANET_API IanetText ianet_tls_info_get_cipher(const IanetTlsInfo *info);
  IANET_API IanetText ianet_tls_info_get_group(const IanetTlsInfo *info);
  IANET_API IanetText ianet_tls_info_get_protocol(const IanetTlsInfo *info);
  /** @brief The name that the client asked for. Empty for an address. */
  IANET_API IanetText ianet_tls_info_get_server_name(const IanetTlsInfo *info);
  /** @brief The name that was checked in the certificate of the other side, or empty. */
  IANET_API IanetText ianet_tls_info_get_peer_name(const IanetTlsInfo *info);
  IANET_API void ianet_tls_info_destroy(IanetTlsInfo *info);

  /**
   * @brief A key that only both ends of this session know, for a protocol inside. All of buffer is filled.
   * @param label Says what it is for. Another one gives another key.
   */
  IANET_API IanetStatus ianet_tls_session_export_key(const IanetTlsSession *session, const char *label, void *buffer,
                                                     uint32_t size, IanetError **out_error);
  /** @brief Changes the keys, for sessions that live long. Only with TLS 1.3. */
  IANET_API IanetStatus ianet_tls_session_update_keys(IanetTlsSession *session, IanetError **out_error);
  IANET_API void ianet_tls_session_destroy(IanetTlsSession *session);

  /* ================================================================================================================ */
  /* A web server and a web client */

  /** @brief A request that came to a server, with all of its body. It only lives as long as the call of the handler. */
  typedef struct IanetWebRequest IanetWebRequest;
  IANET_API const IanetHttpHead *ianet_web_request_get_head(const IanetWebRequest *request);
  IANET_API IanetBytes ianet_web_request_get_body(const IanetWebRequest *request);
  IANET_API IanetEndpoint ianet_web_request_get_sender(const IanetWebRequest *request);
  IANET_API int32_t ianet_web_request_is_encrypted(const IanetWebRequest *request);
  /** @brief The checked name in the certificate of the client, if the server asks for one. */
  IANET_API IanetText ianet_web_request_get_client_name(const IanetWebRequest *request);

  /** @brief A response, with all of its body. */
  typedef struct IanetWebResponse IanetWebResponse;
  IANET_API const IanetHttpHead *ianet_web_response_get_head(const IanetWebResponse *response);
  IANET_API IanetBytes ianet_web_response_get_body(const IanetWebResponse *response);
  /** @brief Only for a handler: says what the client gets. Everything is copied. */
  IANET_API IanetStatus ianet_web_response_set(IanetWebResponse *response, const IanetHttpResponse *head,
                                               const void *body, uint32_t size, IanetError **out_error);
  /** @brief Only for a response that a client got, and not in a handler. */
  IANET_API void ianet_web_response_destroy(IanetWebResponse *response);

  /**
   * @brief Answers one request with ianet_web_response_set(). If it does not, the client gets a 500.
   *
   * It is called on the threads of the server, by several at the same time.
   */
  typedef void (*IanetWebHandler)(void *user_data, const IanetWebRequest *request, IanetWebResponse *response);

  typedef struct IanetWebServerOptions
  {
    uint32_t struct_size;
    uint32_t threads;        /**< How many handlers run at the same time. 0 is 4. */
    const IanetEndpoint *at; /**< NULL is a free port of 127.0.0.1. */
    const IanetListenOptions *listen;
    const IanetTlsServerOptions *tls; /**< With this it speaks HTTPS only. */
    const IanetHttpLimits *limits;
    uint32_t max_connections; /**< More of them have to wait until others end. 0 is 1024. */
    /** A request has to come in this time, and an answer has to go. Large ones get more. 0 is 30 seconds. */
    uint32_t request_timeout_ms;
    uint32_t idle_timeout_ms; /**< How long a connection may wait for its next request. 0 is a minute. */
  } IanetWebServerOptions;
  IANET_DEFINE_INIT(IanetWebServerOptions, ianet_web_server_options_init)

  /** @brief A web server on threads of its own. */
  typedef struct IanetWebServer IanetWebServer;
  /** @param user_data Goes to every call of the handler. It has to live until the server is destroyed. */
  IANET_API IanetStatus ianet_web_server_listen(const IanetWebServerOptions *options, IanetWebHandler handler,
                                                void *user_data, IanetWebServer **out_server, IanetError **out_error);
  IANET_API IanetEndpoint ianet_web_server_get_local_endpoint(const IanetWebServer *server);
  /**
   * @brief Takes no new connections and requests, and waits until those that are here have their answer.
   *
   * After timeout_ms it closes the others. But it always waits for the handlers that run.
   */
  IANET_API void ianet_web_server_stop(IanetWebServer *server, uint32_t timeout_ms);
  /** @brief Stops it first, with a second. */
  IANET_API void ianet_web_server_destroy(IanetWebServer *server);

  typedef struct IanetWebClientOptions
  {
    uint32_t struct_size;
    uint32_t connect_timeout_ms;      /**< 0 is 10 seconds. */
    const IanetTlsClientOptions *tls; /**< For addresses with "https:". */
    const IanetHttpLimits *limits;
    uint32_t timeout_ms; /**< For everything after connecting. 0 is 30 seconds. */
  } IanetWebClientOptions;
  IANET_DEFINE_INIT(IanetWebClientOptions, ianet_web_client_options_init)

  /** @brief Asks web servers. Several threads can use one. It does not follow redirects. */
  typedef struct IanetWebClient IanetWebClient;
  IANET_API IanetStatus ianet_web_client_create(const IanetWebClientOptions *options, IanetWebClient **out_client,
                                                IanetError **out_error);
  /** @brief Asks for an address, such as "https://example.com/a?b=c". A 404 is a response, and no error. */
  IANET_API IanetStatus ianet_web_client_get(const IanetWebClient *client, const char *url,
                                             IanetWebResponse **out_response, IanetError **out_error);
  IANET_API IanetStatus ianet_web_client_post(const IanetWebClient *client, const char *url, const char *content_type,
                                              const void *body, uint32_t size, IanetWebResponse **out_response,
                                              IanetError **out_error);
  /** @param headers Without Host, Connection and Content-Length: those are written here. */
  IANET_API IanetStatus ianet_web_client_send(const IanetWebClient *client, const char *method, const char *url,
                                              const IanetHttpHeader *headers, uint32_t header_count, const void *body,
                                              uint32_t size, IanetWebResponse **out_response, IanetError **out_error);
  IANET_API void ianet_web_client_destroy(IanetWebClient *client);

#ifdef __cplusplus
}
#endif

#endif /* IANET_IANET_H */

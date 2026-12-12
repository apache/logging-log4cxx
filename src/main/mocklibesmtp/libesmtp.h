#ifndef MOCK_LIBESMTP_H
#define MOCK_LIBESMTP_H

#include <stddef.h>
#include <stdarg.h>

#if defined(_WIN32)
#  if defined(MOCK_LIBESMTP_EXPORTS)
#    define MOCK_ESMTP_API __declspec(dllexport)
#  else
#    define MOCK_ESMTP_API __declspec(dllimport)
#  endif
#else
#  define MOCK_ESMTP_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct mock_smtp_session* smtp_session_t;
typedef struct mock_smtp_message* smtp_message_t;
typedef struct mock_smtp_recipient* smtp_recipient_t;
typedef struct mock_auth_context* auth_context_t_fwd;

/* Event numbers (values match the real libesmtp) */
#define SMTP_EV_CONNECT                    0
#define SMTP_EV_MAILSTATUS                 1
#define SMTP_EV_RCPTSTATUS                 2
#define SMTP_EV_MESSAGEDATA                3
#define SMTP_EV_MESSAGESENT                4
#define SMTP_EV_DISCONNECT                 5
#define SMTP_EV_ETRNSTATUS                 6
#define SMTP_EV_EXTNA_DSN                  7
#define SMTP_EV_EXTNA_8BITMIME             8
#define SMTP_EV_EXTNA_STARTTLS             9
#define SMTP_EV_EXTNA_ETRN                 10
#define SMTP_EV_EXTNA_CHUNKING             11
#define SMTP_EV_EXTNA_BINARYMIME           12
#define SMTP_EV_DELIVERBY_EXPIRED          13
#define SMTP_EV_WEAK_CIPHER                14
#define SMTP_EV_STARTTLS_OK                15
#define SMTP_EV_INVALID_PEER_CERTIFICATE   16
#define SMTP_EV_NO_PEER_CERTIFICATE        17
#define SMTP_EV_WRONG_PEER_CERTIFICATE     18
#define SMTP_EV_NO_CLIENT_CERTIFICATE      19
#define SMTP_EV_UNUSABLE_CLIENT_CERTIFICATE 20
#define SMTP_EV_UNUSABLE_CA_LIST           21

enum starttls_option { Starttls_DISABLED, Starttls_ENABLED, Starttls_REQUIRED };

typedef void (*smtp_eventcb_t)(smtp_session_t session, int event_no, void* arg, ...);
typedef void (*smtp_monitorcb_t)(const char* buf, int buflen, int writing, void* arg);
typedef const char* (*smtp_messagecb_t)(void** ctx, int* len, void* arg);

/* ---- Library API used by SMTPAppender ---- */
MOCK_ESMTP_API smtp_session_t smtp_create_session(void);
MOCK_ESMTP_API int  smtp_destroy_session(smtp_session_t session);
MOCK_ESMTP_API int  smtp_set_server(smtp_session_t session, const char* hostport);
MOCK_ESMTP_API int  smtp_set_monitorcb(smtp_session_t session, smtp_monitorcb_t cb, void* arg, int headers);
MOCK_ESMTP_API int  smtp_set_eventcb(smtp_session_t session, smtp_eventcb_t cb, void* arg);
MOCK_ESMTP_API int  smtp_starttls_enable(smtp_session_t session, enum starttls_option how);
MOCK_ESMTP_API smtp_message_t smtp_add_message(smtp_session_t session);
MOCK_ESMTP_API int  smtp_set_reverse_path(smtp_message_t message, const char* mailbox);
MOCK_ESMTP_API smtp_recipient_t smtp_add_recipient(smtp_message_t message, const char* mailbox);
MOCK_ESMTP_API int  smtp_set_header(smtp_message_t message, const char* header, ...);
MOCK_ESMTP_API int  smtp_set_messagecb(smtp_message_t message, smtp_messagecb_t cb, void* arg);
MOCK_ESMTP_API int  smtp_start_session(smtp_session_t session);
MOCK_ESMTP_API int  smtp_errno(void);
MOCK_ESMTP_API char* smtp_strerror(int error, char buf[], size_t buflen);

#define SMTP_ERR_INVAL 5
#define SMTP_ERR_HOSTNAME_TOO_LONG 1
#define SMTP_ERR_CONNECT_FAILED 100

/* ---- Test control API (not part of real libesmtp) ---- */
typedef struct
{
	int  created_sessions;
	int  destroyed_sessions;
	int  start_session_calls;
	int  starttls_calls;
	int  auth_attempts;
	int  messages_sent;
} mock_smtp_counters;

typedef struct
{
	const char* server;
	int   starttls;          /* enum starttls_option */
	int   auth_context_set;
	int   message_count;
	const char* reverse_path;
	int   recipient_count;
	const char* recipient[32];
	int   header_count;
	const char* header_name[32];
	const char* header_value[32];
	const char* body;        /* all data returned by the message callback */
	size_t body_len;
	const char* auth_user;   /* values supplied to the interact callback */
	const char* auth_pass;
	int   tls_started_event_sent;
} mock_smtp_capture;

/* Behaviour of the next smtp_start_session() */
typedef enum
{
	MOCK_SMTP_OK,
	MOCK_SMTP_SUCCESS = MOCK_SMTP_OK,
	MOCK_SMTP_CONNECT_FAIL,   /* smtp_start_session returns 0 */
	MOCK_SMTP_AUTH_FAIL,      /* server replies 535 */
	MOCK_SMTP_RELAY_DENIED,   /* server replies 550 */
	MOCK_SMTP_BAD_CERT,       /* SMTP_EV_INVALID_PEER_CERTIFICATE (code 18) */
	MOCK_SMTP_BAD_CERTIFICATE = MOCK_SMTP_BAD_CERT,
	MOCK_SMTP_WEAK_CIPHER
} mock_smtp_behaviour;

MOCK_ESMTP_API void mock_smtp_reset(void);
MOCK_ESMTP_API void mock_smtp_set_behaviour(mock_smtp_behaviour b);
MOCK_ESMTP_API void mock_smtp_set_mode(mock_smtp_behaviour b);
MOCK_ESMTP_API void mock_smtp_set_starttls_available(int available); /* default 1 */
MOCK_ESMTP_API void mock_smtp_get_counters(mock_smtp_counters* out);
/* Snapshot of the most recent session that called smtp_start_session. Returns 0 if none. */
MOCK_ESMTP_API int  mock_smtp_get_capture(mock_smtp_capture* out);
/* Returns the value of the first header with the given name, or NULL */
MOCK_ESMTP_API const char* mock_smtp_find_header(const mock_smtp_capture* c, const char* name);

#ifdef __cplusplus
}
#endif
#endif
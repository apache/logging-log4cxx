#ifndef MOCK_AUTH_CLIENT_H
#define MOCK_AUTH_CLIENT_H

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

typedef struct mock_auth_context* auth_context_t;

typedef struct auth_client_request
{
	const char* name;
	unsigned flags;
	const char* prompt;
	unsigned size;
} *auth_client_request_t;

#define AUTH_USER      0x0001
#define AUTH_REALM     0x0002
#define AUTH_PASS      0x0004
#define AUTH_CLEARTEXT 0x0100
#define AUTH_PLUGIN_PLAIN 0x0002

typedef int (*auth_interact_t)(auth_client_request_t request, char** result, int fields, void* arg);

MOCK_ESMTP_API int  auth_client_init(void);
MOCK_ESMTP_API void auth_client_exit(void);
MOCK_ESMTP_API auth_context_t auth_create_context(void);
MOCK_ESMTP_API int  auth_destroy_context(auth_context_t context);
MOCK_ESMTP_API int  auth_set_mechanism_flags(auth_context_t context, unsigned set, unsigned clear);
MOCK_ESMTP_API int  auth_set_interact_cb(auth_context_t context, auth_interact_t interact, void* arg);

/* declared in libesmtp.h in the real library */
MOCK_ESMTP_API struct mock_smtp_session;
MOCK_ESMTP_API int  smtp_auth_set_context(struct mock_smtp_session* session, auth_context_t context);

#ifdef __cplusplus
}
#endif
#endif

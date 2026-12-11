#ifndef MOCK_AUTH_CLIENT_H
#define MOCK_AUTH_CLIENT_H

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

int  auth_client_init(void);
void auth_client_exit(void);
auth_context_t auth_create_context(void);
int  auth_destroy_context(auth_context_t context);
int  auth_set_mechanism_flags(auth_context_t context, unsigned set, unsigned clear);
int  auth_set_interact_cb(auth_context_t context, auth_interact_t interact, void* arg);

/* declared in libesmtp.h in the real library */
struct mock_smtp_session;
int  smtp_auth_set_context(struct mock_smtp_session* session, auth_context_t context);

#ifdef __cplusplus
}
#endif
#endif

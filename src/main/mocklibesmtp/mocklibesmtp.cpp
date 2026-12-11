#include "libesmtp.h"
#include "auth-client.h"

#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <cstdarg>
#include <string>
#include <vector>
#include <mutex>

struct mock_auth_context
{
	auth_interact_t interact{nullptr};
	void* interactArg{nullptr};
	unsigned mechFlags{0};
};

struct mock_smtp_message
{
	std::string reversePath;
	std::vector<std::string> recipients;
	std::vector<std::pair<std::string, std::string> > headers;
	smtp_messagecb_t cb{nullptr};
	void* cbArg{nullptr};
	std::string body;
};

struct mock_smtp_session
{
	std::string server;
	smtp_monitorcb_t monitorCb{nullptr};
	void* monitorArg{nullptr};
	smtp_eventcb_t eventCb{nullptr};
	void* eventArg{nullptr};
	int starttls{Starttls_DISABLED};
	mock_auth_context* auth{nullptr};
	std::vector<mock_smtp_message*> messages;
	~mock_smtp_session() { for (auto m : messages) delete m; }
};

namespace
{
std::mutex g_mutex;
mock_smtp_counters g_counters{};
mock_smtp_behaviour g_behaviour = MOCK_SMTP_OK;
bool g_starttlsAvailable = true;
int g_errno = 0;

struct CaptureStore
{
	bool valid{false};
	std::string server, reversePath, body, user, pass;
	int starttls{0};
	bool authSet{false};
	bool tlsEvent{false};
	int messageCount{0};
	std::vector<std::string> recipients;
	std::vector<std::pair<std::string, std::string> > headers;
} g_capture;

void monitorRecv(mock_smtp_session* s, const char* line)
{
	if (s->monitorCb)
		s->monitorCb(line, (int) strlen(line), 0, s->monitorArg);
}

void monitorSend(mock_smtp_session* s, const char* line)
{
	if (s->monitorCb)
		s->monitorCb(line, (int) strlen(line), 1, s->monitorArg);
}

void event(mock_smtp_session* s, int no)
{
	if (s->eventCb)
		s->eventCb(s, no, s->eventArg);
}

void readBody(mock_smtp_message* m)
{
	m->body.clear();
	if (!m->cb)
		return;
	void* ctx = nullptr;
	m->cb(&ctx, nullptr, m->cbArg);                /* rewind */
	int len = 0;
	const char* hdr = m->cb(&ctx, &len, m->cbArg); /* header request */
	if (hdr && len > 0)
		m->body.append(hdr, (size_t) len);
	for (;;)
	{
		len = 0;
		const char* p = m->cb(&ctx, &len, m->cbArg);
		if (!p || len <= 0)
			break;
		m->body.append(p, (size_t) len);
	}
}
}

extern "C" {

int auth_client_init(void) { return 1; }
void auth_client_exit(void) {}

auth_context_t auth_create_context(void) { return new mock_auth_context(); }

int auth_destroy_context(auth_context_t context)
{
	delete context;
	return 1;
}

int auth_set_mechanism_flags(auth_context_t context, unsigned set, unsigned)
{
	if (!context) return 0;
	context->mechFlags |= set;
	return 1;
}

int auth_set_interact_cb(auth_context_t context, auth_interact_t interact, void* arg)
{
	if (!context) return 0;
	context->interact = interact;
	context->interactArg = arg;
	return 1;
}

int smtp_auth_set_context(mock_smtp_session* session, auth_context_t context)
{
	if (!session) return 0;
	session->auth = context;
	return 1;
}

smtp_session_t smtp_create_session(void)
{
	std::lock_guard<std::mutex> lock(g_mutex);
	++g_counters.created_sessions;
	return new mock_smtp_session();
}

int smtp_destroy_session(smtp_session_t session)
{
	std::lock_guard<std::mutex> lock(g_mutex);
	++g_counters.destroyed_sessions;
	delete session;
	return 1;
}

int smtp_set_server(smtp_session_t session, const char* hostport)
{
	if (!session || !hostport) return 0;
	session->server = hostport;
	return 1;
}

int smtp_set_messagecb(smtp_message_t message,	smtp_messagecb_t cb, void* arg)
{
	if (!message)
	{
		return 0;
	}
 
	message->cb    = cb;
	message->cbArg = arg;
	return 1;
}
int smtp_set_monitorcb(smtp_session_t session, smtp_monitorcb_t cb, void* arg, int)
{
	if (!session) return 0;
	session->monitorCb = cb;
	session->monitorArg = arg;
	return 1;
}

int smtp_set_eventcb(smtp_session_t session, smtp_eventcb_t cb, void* arg)
{
	if (!session) return 0;
	session->eventCb = cb;
	session->eventArg = arg;
	return 1;
}

int smtp_starttls_enable(smtp_session_t session, enum starttls_option how)
{
	if (!session) return 0;
	if (how != Starttls_DISABLED && !g_starttlsAvailable)
		return 0;
	session->starttls = how;
	return 1;
}

smtp_message_t smtp_add_message(smtp_session_t session)
{
	if (!session) return nullptr;
	auto m = new mock_smtp_message();
	session->messages.push_back(m);
	return m;
}

int smtp_set_reverse_path(smtp_message_t message, const char* mailbox)
{
	if (!message) return 0;
	message->reversePath = mailbox ? mailbox : "";
	return 1;
}

smtp_recipient_t smtp_add_recipient(smtp_message_t message, const char* mailbox)
{
	if (!message || !mailbox) return nullptr;
	message->recipients.push_back(mailbox);
	return (smtp_recipient_t) message;
}

int smtp_set_header(smtp_message_t message, const char* header, ...)
{
	if (!message || !header) return 0;
	va_list ap;
	va_start(ap, header);
	std::string value;
	if (!strcmp(header, "To") || !strcmp(header, "Cc") || !strcmp(header, "Bcc")
		|| !strcmp(header, "Reply-To"))
	{
		const char* phrase = va_arg(ap, const char*);
		const char* mailbox = va_arg(ap, const char*);
		if (phrase && *phrase)
			value = std::string(phrase) + " <" + (mailbox ? mailbox : "") + ">";
		else
			value = mailbox ? mailbox : "";
	}
	else
	{
		const char* v = va_arg(ap, const char*);
		value = v ? v : "";
	}
	va_end(ap);
	message->headers.emplace_back(header, value);
	return 1;
}

int smtp_start_session(smtp_session_t s)
{
	std::lock_guard<std::mutex> lock(g_mutex);
	++g_counters.start_session_calls;
	g_errno = 0;

	g_capture = CaptureStore();
	g_capture.valid = true;
	g_capture.server = s->server;
	g_capture.starttls = s->starttls;
	g_capture.authSet = (s->auth != nullptr);

	if (g_behaviour == MOCK_SMTP_CONNECT_FAIL)
	{
		g_errno = SMTP_ERR_CONNECT_FAILED;
		return 0;
	}

	event(s, SMTP_EV_CONNECT);
	monitorRecv(s, "220 mock.smtp.invalid ESMTP ready\r\n");
	monitorSend(s, "EHLO localhost\r\n");
	monitorRecv(s, "250-mock.smtp.invalid\r\n");


	if (s->starttls != Starttls_DISABLED)
	{
		++g_counters.starttls_calls;
		monitorSend(s, "STARTTLS\r\n");
		monitorRecv(s, "220 Ready to start TLS\r\n");
		if (g_behaviour == MOCK_SMTP_BAD_CERT)
		{
			int ok = 0;
			if (s->eventCb)
				s->eventCb(s, SMTP_EV_INVALID_PEER_CERTIFICATE, s->eventArg, 18L, &ok);
			if (!ok)
			{
				event(s, SMTP_EV_DISCONNECT);
				return 0;
			}
		}
		else if (g_behaviour == MOCK_SMTP_WEAK_CIPHER)
		{
			int ok = 0;
			if (s->eventCb)
				s->eventCb(s, SMTP_EV_WEAK_CIPHER, s->eventArg, 40L, &ok);
			if (!ok)
			{
				event(s, SMTP_EV_DISCONNECT);
				return 0;
			}
		}
		event(s, SMTP_EV_STARTTLS_OK);
		g_capture.tlsEvent = true;
	}

	if (s->auth && s->auth->interact)
	{
		++g_counters.auth_attempts;
		struct auth_client_request req[2];
		memset(req, 0, sizeof req);
		req[0].name = "user"; req[0].flags = AUTH_USER;
		req[1].name = "pass"; req[1].flags = AUTH_PASS | AUTH_CLEARTEXT;
		char* result[2] = {nullptr, nullptr};
		s->auth->interact(req, result, 2, s->auth->interactArg);
		g_capture.user = result[0] ? result[0] : "";
		g_capture.pass = result[1] ? result[1] : "";
		monitorSend(s, "AUTH PLAIN\r\n");
		if (g_behaviour == MOCK_SMTP_AUTH_FAIL)
		{
			monitorRecv(s, "535 5.7.8 Authentication credentials invalid\r\n");
			event(s, SMTP_EV_DISCONNECT);
			return 1; /* session ran; failure is conveyed via the reply */
		}
		monitorRecv(s, "235 Authentication successful\r\n");
	}
	if (s->auth && s->auth->interact)
	{
		struct auth_client_request req[2];
		memset(req, 0, sizeof req);
		req[0].name = "user"; req[0].flags = AUTH_USER;
		req[1].name = "pass"; req[1].flags = AUTH_PASS | AUTH_CLEARTEXT;
		char* result[2] = {nullptr, nullptr};
		s->auth->interact(req, result, 2, s->auth->interactArg);
		g_capture.user = result[0] ? result[0] : "";
		g_capture.pass = result[1] ? result[1] : "";
		monitorSend(s, "AUTH PLAIN\r\n");
		if (g_behaviour == MOCK_SMTP_AUTH_FAIL)
		{
			monitorRecv(s, "535 5.7.8 Authentication credentials invalid\r\n");
			event(s, SMTP_EV_DISCONNECT);
			return 1; /* session ran; failure is conveyed via the reply */
		}
		monitorRecv(s, "235 Authentication successful\r\n");
	}

	for (auto m : s->messages)
	{
		monitorSend(s, "MAIL FROM\r\n");
		event(s, SMTP_EV_MAILSTATUS);
		monitorRecv(s, "250 OK\r\n");

		if (g_behaviour == MOCK_SMTP_RELAY_DENIED)
		{
			monitorSend(s, "RCPT TO\r\n");
			event(s, SMTP_EV_RCPTSTATUS);
			monitorRecv(s, "550 5.7.1 Relaying denied\r\n");
			event(s, SMTP_EV_DISCONNECT);
			return 1;
		}

		for (size_t i = 0; i < m->recipients.size(); ++i)
		{
			monitorSend(s, "RCPT TO\r\n");
			event(s, SMTP_EV_RCPTSTATUS);
			monitorRecv(s, "250 OK\r\n");
		}

		monitorSend(s, "DATA\r\n");
		monitorRecv(s, "354 End data with <CR><LF>.<CR><LF>\r\n");
		event(s, SMTP_EV_MESSAGEDATA);
		readBody(m);
		monitorSend(s, "<message data>\r\n");
		monitorRecv(s, "250 OK queued\r\n");
		event(s, SMTP_EV_MESSAGESENT);

		g_capture.reversePath = m->reversePath;
		g_capture.recipients = m->recipients;
		g_capture.headers = m->headers;
		g_capture.body = m->body;
		++g_capture.messageCount;
		++g_counters.messages_sent;
	}

	monitorSend(s, "QUIT\r\n");
	monitorRecv(s, "221 Bye\r\n");
	event(s, SMTP_EV_DISCONNECT);
	return 1;
}
int smtp_errno(void)
{
	return g_errno;
}

char* smtp_strerror(int error, char buf[], size_t buflen)
{
	const char* text;
	switch (error)
	{
	case 0:                        text = "No error"; break;
	case SMTP_ERR_CONNECT_FAILED:  text = "Mock connection failure"; break;
	case SMTP_ERR_INVAL:           text = "Invalid argument"; break;
	default:                       text = "Unknown mock error"; break;
	}
	snprintf(buf, buflen, "%s", text);
	return buf;
}

/* ------------------------------ test control ------------------------------ */

void mock_smtp_reset(void)
{
	std::lock_guard<std::mutex> lock(g_mutex);
	g_counters = mock_smtp_counters();
	g_behaviour = MOCK_SMTP_OK;
	g_starttlsAvailable = true;
	g_errno = 0;
	g_capture = CaptureStore();
}

void mock_smtp_set_behaviour(mock_smtp_behaviour b)
{
	std::lock_guard<std::mutex> lock(g_mutex);
	g_behaviour = b;
}

void mock_smtp_set_starttls_available(int available)
{
	std::lock_guard<std::mutex> lock(g_mutex);
	g_starttlsAvailable = (available != 0);
}

void mock_smtp_get_counters(mock_smtp_counters* out)
{
	std::lock_guard<std::mutex> lock(g_mutex);
	*out = g_counters;
}

int mock_smtp_get_capture(mock_smtp_capture* out)
{
	std::lock_guard<std::mutex> lock(g_mutex);
	if (!g_capture.valid)
		return 0;
	memset(out, 0, sizeof *out);
	out->server = g_capture.server.c_str();
	out->starttls = g_capture.starttls;
	out->auth_context_set = g_capture.authSet ? 1 : 0;
	out->message_count = g_capture.messageCount;
	out->reverse_path = g_capture.reversePath.c_str();
	out->recipient_count = (int) g_capture.recipients.size();
	for (size_t i = 0; i < g_capture.recipients.size() && i < 32; ++i)
		out->recipient[i] = g_capture.recipients[i].c_str();
	out->header_count = (int) g_capture.headers.size();
	for (size_t i = 0; i < g_capture.headers.size() && i < 32; ++i)
	{
		out->header_name[i] = g_capture.headers[i].first.c_str();
		out->header_value[i] = g_capture.headers[i].second.c_str();
	}
	out->body = g_capture.body.c_str();
	out->body_len = g_capture.body.size();
	out->auth_user = g_capture.user.c_str();
	out->auth_pass = g_capture.pass.c_str();
	out->tls_started_event_sent = g_capture.tlsEvent ? 1 : 0;
	return 1;
}

const char* mock_smtp_find_header(const mock_smtp_capture* c, const char* name)
{
	for (int i = 0; i < c->header_count && i < 32; ++i)
		if (!strcmp(c->header_name[i], name))
			return c->header_value[i];
	return NULL;
}

void mock_smtp_set_mode(mock_smtp_behaviour b)
{
	mock_smtp_set_behaviour(b);
}
} /* extern "C" */
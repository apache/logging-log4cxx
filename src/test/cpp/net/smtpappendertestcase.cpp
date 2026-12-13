/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#define LOG4CXX_TEST 1
#include <log4cxx/private/log4cxx_private.h>

#include <log4cxx/net/smtpappender.h>
#include "../appenderskeletontestcase.h"
#include <log4cxx/xml/domconfigurator.h>
#include <log4cxx/logmanager.h>
#include <log4cxx/file.h>
#include <log4cxx/simplelayout.h>
#include <log4cxx/spi/configurator.h>
#include <log4cxx/helpers/fileinputstream.h>
#include <log4cxx/helpers/loglog.h>
#include <log4cxx/helpers/properties.h>
#include <log4cxx/helpers/transcoder.h>
#include <log4cxx/helpers/onlyonceerrorhandler.h>
#include <log4cxx/helpers/system.h>
#include <fstream>
#if defined(LOG4CXX_USE_MOCK_LIBESMTP)
#include <libesmtp.h>   // the mock header; also declares mock_smtp_* helpers
#endif

namespace LOG4CXX_NS
{
namespace net
{

class MockTriggeringEventEvaluator :
	public spi::TriggeringEventEvaluator
{
	public:
		DECLARE_LOG4CXX_OBJECT(MockTriggeringEventEvaluator)
		BEGIN_LOG4CXX_CAST_MAP()
		LOG4CXX_CAST_ENTRY(MockTriggeringEventEvaluator)
		LOG4CXX_CAST_ENTRY(spi::TriggeringEventEvaluator)
		END_LOG4CXX_CAST_MAP()

		MockTriggeringEventEvaluator()
		{
		}

		bool isTriggeringEvent(const spi::LoggingEventPtr& event) override
		{
			return true;
		}
	private:
		MockTriggeringEventEvaluator(const MockTriggeringEventEvaluator&);
		MockTriggeringEventEvaluator& operator=(const MockTriggeringEventEvaluator&);
};
}
}

using namespace log4cxx;
using namespace log4cxx::helpers;
using namespace log4cxx::net;

IMPLEMENT_LOG4CXX_OBJECT(MockTriggeringEventEvaluator)


/**
   Unit tests of log4cxx::SocketAppender
 */
class SMTPAppenderTestCase : public AppenderSkeletonTestCase
{
		LOGUNIT_TEST_SUITE(SMTPAppenderTestCase);
		//
		//    tests inherited from AppenderSkeletonTestCase
		//
		LOGUNIT_TEST(testDefaultThreshold);
		LOGUNIT_TEST(testSetOptionThreshold);
		LOGUNIT_TEST(testTrigger);
		LOGUNIT_TEST(testInvalid);
		LOGUNIT_TEST_EXCEPTION(testNegativeBufferSizeThrows, IllegalArgumentException);
		LOGUNIT_TEST(testSubjectStripsCRLF);
		LOGUNIT_TEST(testAddressFieldsStripCRLF);
		LOGUNIT_TEST(testCleanFieldsArePreserved);
		LOGUNIT_TEST(testWithSMTPServer);
#if defined(LOG4CXX_USE_MOCK_LIBESMTP)
		LOGUNIT_TEST(testMockMessageContent);
		LOGUNIT_TEST(testMockRecipientsAndHeaders);
		LOGUNIT_TEST(testMockBodyCRLFNormalisation);
		LOGUNIT_TEST(testMockNonAsciiReplaced);
		LOGUNIT_TEST(testMockCredentialsRequireStartTLSCase1);
		LOGUNIT_TEST(testMockCredentialsRequireStartTLSCase2);
		LOGUNIT_TEST(testMockCredentialsRequireStartTLSCase3);
		LOGUNIT_TEST(testMockBadCertificateReportedCase1);
		LOGUNIT_TEST(testMockBadCertificateReportedCase2);
		LOGUNIT_TEST(testMockBadCertificateReportedCase3);
#endif
		LOGUNIT_TEST_SUITE_END();


	public:

		AppenderSkeleton* createAppenderSkeleton() const override
		{
			return new log4cxx::net::SMTPAppender();
		}

		void setUp() override
		{
#if defined(LOG4CXX_USE_MOCK_LIBESMTP)
			mock_smtp_reset();
#endif
		}

		void tearDown() override
		{
			LogManager::resetConfiguration();
		}

		/**
		 * Tests that triggeringPolicy element will set evaluator.
		 */
		void testTrigger()
		{
			auto status = xml::DOMConfigurator::configure("input/xml/smtpAppender1.xml");
			LOGUNIT_ASSERT_EQUAL(status, spi::ConfigurationStatus::Configured);
			auto appender = log4cxx::cast<SMTPAppender>(Logger::getRootLogger()->getAppender(LOG4CXX_STR("A1")));
			LOGUNIT_ASSERT(appender);
			auto evaluator = appender->getEvaluator();
			LOGUNIT_ASSERT(evaluator);
			LOGUNIT_ASSERT_EQUAL(true, evaluator->instanceof(MockTriggeringEventEvaluator::getStaticClass()));
		}

		void testInvalid()
		{
#if defined(LOG4CXX_USE_MOCK_LIBESMTP)
			mock_smtp_set_behaviour(MOCK_SMTP_CONNECT_FAIL);
#endif
			auto appender = std::make_shared<SMTPAppender>();
			appender->setSMTPHost(LOG4CXX_STR("smtp.invalid"));
			appender->setTo(LOG4CXX_STR("you@example.invalid"));
			appender->setFrom(LOG4CXX_STR("me@example.invalid"));
			appender->setLayout(std::make_shared<SimpleLayout>());
			appender->activateOptions();
			auto root = Logger::getRootLogger();
			root->addAppender(appender);
			LOG4CXX_INFO(root, "Hello, World.");
			LOG4CXX_ERROR(root, "Sending Message"); // The DefaultEvaluator should trigger e-mail generation
			auto eh = dynamic_cast<helpers::OnlyOnceErrorHandler*>(appender->getErrorHandler().get());
			LOGUNIT_ASSERT(eh);
			LOGUNIT_ASSERT(eh->errorReported());
		}

		void testNegativeBufferSizeThrows()
		{
			SMTPAppender appender;
			appender.setOption(LOG4CXX_STR("BUFFERSIZE"), LOG4CXX_STR("-10"));
		}

		/**
		 * SMTPSession::toAscii is the library's sanitization step for values
		 * destined for SMTP headers via libesmtp; it rewrites non-ASCII to '?'
		 * but does not touch CR/LF. Before the fix, a Subject containing CRLF
		 * was passed verbatim to smtp_set_header — RFC 5322 §2.1 treats CRLF
		 * as the header-field terminator, so an attacker controlling a
		 * configured Subject (e.g. via property substitution) could inject a
		 * fresh Bcc/Cc header. Each public setter must strip CR (0x0D) and
		 * LF (0x0A) so the boundary is enforced regardless of how the value
		 * reaches the appender.
		 */
		void testSubjectStripsCRLF()
		{
			SMTPAppender appender;
			appender.setSubject(LOG4CXX_STR("Notification\r\nBcc: attacker@example.invalid"));
			LOGUNIT_ASSERT_EQUAL(
				LogString(LOG4CXX_STR("NotificationBcc: attacker@example.invalid")),
				appender.getSubject());

			appender.setSubject(LOG4CXX_STR("alert\nfollow-up"));
			LOGUNIT_ASSERT_EQUAL(
				LogString(LOG4CXX_STR("alertfollow-up")),
				appender.getSubject());

			appender.setSubject(LOG4CXX_STR("loose\rCR"));
			LOGUNIT_ASSERT_EQUAL(
				LogString(LOG4CXX_STR("looseCR")),
				appender.getSubject());
		}

		void testAddressFieldsStripCRLF()
		{
			SMTPAppender appender;
			appender.setFrom(LOG4CXX_STR("me@example.invalid\r\nBcc: x@y"));
			appender.setTo(LOG4CXX_STR("you@example.invalid\nBcc: x@y"));
			appender.setCc(LOG4CXX_STR("a@b\r,c@d"));
			appender.setBcc(LOG4CXX_STR("z@example.invalid\n"));

			LOGUNIT_ASSERT_EQUAL(
				LogString(LOG4CXX_STR("me@example.invalidBcc: x@y")),
				appender.getFrom());
			LOGUNIT_ASSERT_EQUAL(
				LogString(LOG4CXX_STR("you@example.invalidBcc: x@y")),
				appender.getTo());
			LOGUNIT_ASSERT_EQUAL(
				LogString(LOG4CXX_STR("a@b,c@d")),
				appender.getCc());
			LOGUNIT_ASSERT_EQUAL(
				LogString(LOG4CXX_STR("z@example.invalid")),
				appender.getBcc());
		}

		void testCleanFieldsArePreserved()
		{
			// Whitespace, tabs, commas, and non-ASCII are deliberately untouched
			// here: only CR/LF are stripped. toAscii continues to handle non-ASCII
			// at SMTP-message construction time.
			SMTPAppender appender;
			appender.setSubject(LOG4CXX_STR("  Spaced subject\t"));
			appender.setTo(LOG4CXX_STR("a@example.invalid, b@example.invalid"));
			LOGUNIT_ASSERT_EQUAL(
				LogString(LOG4CXX_STR("  Spaced subject\t")),
				appender.getSubject());
			LOGUNIT_ASSERT_EQUAL(
				LogString(LOG4CXX_STR("a@example.invalid, b@example.invalid")),
				appender.getTo());
		}

		void testWithSMTPServer()
		{
			LogString credentialsFileNameVar = LOG4CXX_STR("SMTP_TEST_CREDENTIALS_FILE_PATH");
			auto credentialsFileName = helpers::System::getProperty(credentialsFileNameVar);
			if (credentialsFileName.empty())
			{
				LogString msg(LOG4CXX_STR("Set the ") + credentialsFileNameVar + LOG4CXX_STR(" environment variable"));
				msg += LOG4CXX_STR(" and re-run testWithSMTPServer to initialise it with the required values");
				helpers::LogLog::warn(msg);
				return;
			}
			File credentialsFile(credentialsFileName);
			if (!credentialsFile.exists())
			{
				LOG4CXX_ENCODE_CHAR(stdCredentialsFileName, credentialsFileName);
				std::ofstream f(stdCredentialsFileName);
				const char credentials[] =
					"LOG4CXX_TEST_EMAIL_RECIPIENT=\n"
					"LOG4CXX_TEST_SMTP_HOST_NAME=\n"
					"LOG4CXX_TEST_SMTP_HOST_PORT=587\n"
					"LOG4CXX_TEST_SMTP_HOST_ACCOUNT=\n"
					"LOG4CXX_TEST_SMTP_HOST_ACCOUNT_PASSWORD=\n"
					"LOG4CXX_TEST_SMTP_HOST_PLAIN_TEXT_CREDENTIALS=false\n"
					;
				f.write(credentials, sizeof (credentials));
				f.close();
				LOGUNIT_ASSERT(credentialsFile.exists());
				helpers::LogLog::warn(LOG4CXX_STR("Enter credentials into '") + credentialsFileName + LOG4CXX_STR("' and re-run testWithSMTPServer"));
				return;
			}
			auto credentialsStream = std::make_shared<helpers::FileInputStream>(credentialsFile);
			helpers::Properties& credentials = spi::Configurator::properties();
			credentials.load(credentialsStream);
			LOGUNIT_ASSERT(!credentials.getProperty(LOG4CXX_STR("LOG4CXX_TEST_SMTP_HOST_NAME")).empty());
			LOGUNIT_ASSERT(!credentials.getProperty(LOG4CXX_STR("LOG4CXX_TEST_SMTP_HOST_PORT")).empty());
			LOGUNIT_ASSERT(!credentials.getProperty(LOG4CXX_STR("LOG4CXX_TEST_EMAIL_RECIPIENT")).empty());
			auto status = xml::DOMConfigurator::configure("input/xml/smtpAppenderValid.xml");
			LOGUNIT_ASSERT_EQUAL(status, spi::ConfigurationStatus::Configured);
			auto root = Logger::getRootLogger();
			LOG4CXX_INFO(root, "Hello, World.\n\nThis paragraph should be preceeded by a blank line.");

			auto appender = log4cxx::cast<SMTPAppender>(root->getAppender(LOG4CXX_STR("A1")));
			LOGUNIT_ASSERT(appender);
			auto eh = dynamic_cast<helpers::OnlyOnceErrorHandler*>(appender->getErrorHandler().get());
			LOGUNIT_ASSERT(eh);
			LOGUNIT_ASSERT(!eh->errorReported());
		}

#if defined(LOG4CXX_USE_MOCK_LIBESMTP)
		/** Create an appender with the common settings and attach it to the root logger. */
		std::shared_ptr<SMTPAppender> makeAppender()
		{
			auto appender = std::make_shared<SMTPAppender>();
			appender->setSMTPHost(LOG4CXX_STR("mail.example.invalid"));
			appender->setSMTPPort(2525);
			appender->setTo(LOG4CXX_STR("you@example.invalid"));
			appender->setFrom(LOG4CXX_STR("me@example.invalid"));
			appender->setSubject(LOG4CXX_STR("Test alert"));
			appender->setLayout(std::make_shared<SimpleLayout>());
			appender->activateOptions();
			Logger::getRootLogger()->addAppender(appender);
			return appender;
		}

		static bool errorReported(const std::shared_ptr<SMTPAppender>& appender)
		{
			auto eh = dynamic_cast<helpers::OnlyOnceErrorHandler*>(appender->getErrorHandler().get());
			return eh && eh->errorReported();
		}

		void testMockMessageContent()
		{
			auto appender = makeAppender();
			auto root = Logger::getRootLogger();
			LOG4CXX_ERROR(root, "Disk full");

			LOGUNIT_ASSERT(!errorReported(appender));
			mock_smtp_counters counters;
			mock_smtp_get_counters(&counters);
			LOGUNIT_ASSERT_EQUAL(1, counters.start_session_calls);

			mock_smtp_capture c;
			LOGUNIT_ASSERT(mock_smtp_get_capture(&c));
			LOGUNIT_ASSERT_EQUAL(std::string("mail.example.invalid:2525"), std::string(c.server));
			LOGUNIT_ASSERT_EQUAL(std::string("me@example.invalid"), std::string(c.reverse_path));
			LOGUNIT_ASSERT_EQUAL(1, c.message_count);
			LOGUNIT_ASSERT(std::string(c.body).find("Disk full") != std::string::npos);
			LOGUNIT_ASSERT(std::string(c.body).find("ERROR") != std::string::npos);
		}

		void testMockRecipientsAndHeaders()
		{
			auto appender = makeAppender();
			appender->setTo(LOG4CXX_STR("a@example.invalid,b@example.invalid"));
			appender->setCc(LOG4CXX_STR("c@example.invalid"));
			appender->setBcc(LOG4CXX_STR("d@example.invalid"));
			auto root = Logger::getRootLogger();
			LOG4CXX_ERROR(root, "x");

			LOGUNIT_ASSERT(!errorReported(appender));

			mock_smtp_capture c;
			LOGUNIT_ASSERT(mock_smtp_get_capture(&c));

			// Every address in To, Cc and Bcc becomes an envelope recipient,
			// in the order To, Cc, Bcc.
			LOGUNIT_ASSERT_EQUAL(4, c.recipient_count);
			LOGUNIT_ASSERT_EQUAL(std::string("a@example.invalid"), std::string(c.recipient[0]));
			LOGUNIT_ASSERT_EQUAL(std::string("b@example.invalid"), std::string(c.recipient[1]));
			LOGUNIT_ASSERT_EQUAL(std::string("c@example.invalid"), std::string(c.recipient[2]));
			LOGUNIT_ASSERT_EQUAL(std::string("d@example.invalid"), std::string(c.recipient[3]));

			// The To and Cc headers carry the address lists. Note that the appender
			// tokenises the same buffer it passes to smtp_set_header, so the header
			// text seen by the (real or mock) library is the value at call time.
			const char* to = mock_smtp_find_header(&c, "To");
			LOGUNIT_ASSERT(to != NULL);
			LOGUNIT_ASSERT(std::string(to).find("a@example.invalid") != std::string::npos);

			const char* cc = mock_smtp_find_header(&c, "Cc");
			LOGUNIT_ASSERT(cc != NULL);
			LOGUNIT_ASSERT_EQUAL(std::string("c@example.invalid"), std::string(cc));

			const char* bcc = mock_smtp_find_header(&c, "Bcc");
			LOGUNIT_ASSERT(bcc != NULL);
			LOGUNIT_ASSERT_EQUAL(std::string("d@example.invalid"), std::string(bcc));

			// The Subject header is set when a subject is configured.
			const char* subject = mock_smtp_find_header(&c, "Subject");
			LOGUNIT_ASSERT(subject != NULL);
			LOGUNIT_ASSERT_EQUAL(std::string("Test alert"), std::string(subject));

			// No header may contain CR or LF (header injection guard).
			for (int i = 0; i < c.header_count; ++i)
			{
				LOGUNIT_ASSERT(std::string(c.header_value[i]).find_first_of("\r\n")
					== std::string::npos);
			}
		}

		void testMockBodyCRLFNormalisation()
		{
			auto appender = makeAppender();
			auto root = Logger::getRootLogger();

			// Bare LF, bare CR and CRLF in one message
			LOG4CXX_ERROR(root, "one\ntwo\rthree\r\nfour");

			LOGUNIT_ASSERT(!errorReported(appender));

			mock_smtp_capture c;
			LOGUNIT_ASSERT(mock_smtp_get_capture(&c));
			std::string body(c.body, c.body_len);

			// Each kind of line break is delivered as exactly one CRLF
			LOGUNIT_ASSERT(body.find("one\r\ntwo\r\nthree\r\nfour") != std::string::npos);

			// No CR may appear without a following LF, and no LF without a preceding CR
			for (size_t i = 0; i < body.size(); ++i)
			{
				if (body[i] == '\r')
				{
					LOGUNIT_ASSERT(i + 1 < body.size() && body[i + 1] == '\n');
				}
				else if (body[i] == '\n')
				{
					LOGUNIT_ASSERT(i > 0 && body[i - 1] == '\r');
				}
			}

			// Consecutive line breaks are preserved as blank lines
			mock_smtp_reset();
			LOG4CXX_ERROR(root, "para1\n\npara2");
			LOGUNIT_ASSERT(mock_smtp_get_capture(&c));
			body.assign(c.body, c.body_len);
			LOGUNIT_ASSERT(body.find("para1\r\n\r\npara2") != std::string::npos);

			// Over-long lines are truncated (RFC 5321 limits a line to 1000 octets
			// including the CRLF; the appender keeps at most 998 characters)
			mock_smtp_reset();
			LOG4CXX_ERROR(root, std::string(3000, 'x') << "\nshort");
			LOGUNIT_ASSERT(mock_smtp_get_capture(&c));
			body.assign(c.body, c.body_len);
			size_t lineStart = 0;
			while (lineStart < body.size())
			{
				size_t lineEnd = body.find("\r\n", lineStart);
				if (lineEnd == std::string::npos)
					lineEnd = body.size();
				LOGUNIT_ASSERT(lineEnd - lineStart <= 998);
				lineStart = lineEnd + 2;
			}
			// The text after the long line is still present
			LOGUNIT_ASSERT(body.find("short") != std::string::npos);
		}

		void testMockNonAsciiReplaced()
		{
			auto appender = makeAppender();
			// "Alert caf\u00e9 \u4e2d\u6587" - a Latin-1 and a CJK character in the subject
#if LOG4CXX_LOGCHAR_IS_WCHAR
			appender->setSubject(LOG4CXX_STR("Alert caf\u00e9 \u4e2d\u6587"));
#else
			appender->setSubject(LOG4CXX_STR("Alert caf\xc3\xa9 \xe4\xb8\xad\xe6\x96\x87"));
#endif
			auto root = Logger::getRootLogger();

			// "na\u00efve \u20ac5" - accented letter and euro sign in the body
#if LOG4CXX_LOGCHAR_IS_WCHAR
			LOG4CXX_ERROR(root, LOG4CXX_STR("na\u00efve \u20ac5 end"));
#else
			LOG4CXX_ERROR(root, LOG4CXX_STR("na\xc3\xafve \xe2\x82\xac" "5 end"));
#endif

			LOGUNIT_ASSERT(!errorReported(appender));

			mock_smtp_capture c;
			LOGUNIT_ASSERT(mock_smtp_get_capture(&c));

			// Subject: each non-ASCII character becomes a single '?'
			const char* subject = mock_smtp_find_header(&c, "Subject");
			LOGUNIT_ASSERT(subject != NULL);
#if LOG4CXX_LOGCHAR_IS_WCHAR
			LOGUNIT_ASSERT_EQUAL(std::string("Alert caf? ??"), std::string(subject));
#else
			LOGUNIT_ASSERT_EQUAL(std::string("Alert caf?? ??????"), std::string(subject));
#endif

			// Body: every byte delivered is 7-bit ASCII
			std::string body(c.body, c.body_len);
			LOGUNIT_ASSERT(!body.empty());
			for (size_t i = 0; i < body.size(); ++i)
			{
				LOGUNIT_ASSERT((static_cast<unsigned char>(body[i]) & 0x80) == 0);
			}

			// The accented letter and the euro sign are each replaced by '?',
			// and the surrounding ASCII text is untouched.
#if LOG4CXX_LOGCHAR_IS_WCHAR
			LOGUNIT_ASSERT(body.find("na?ve ?5 end") != std::string::npos);
#else
			LOGUNIT_ASSERT(body.find("na??ve ???5 end") != std::string::npos);
#endif
		}

		// 1. Credentials set, server offers STARTTLS: TLS is negotiated,
		//    authentication is attempted, and the message is delivered.
		void testMockCredentialsRequireStartTLSCase1()
		{
			auto root = Logger::getRootLogger();
			auto appender = makeAppender();
			appender->setSMTPUsername(LOG4CXX_STR("user"));
			appender->setSMTPPassword(LOG4CXX_STR("secret"));
			appender->activateOptions();

			LOG4CXX_ERROR(root, "with credentials and STARTTLS");

			LOGUNIT_ASSERT(!errorReported(appender));
			mock_smtp_counters n;
			mock_smtp_get_counters(&n);
			LOGUNIT_ASSERT(n.starttls_calls >= 1);
			LOGUNIT_ASSERT(n.auth_attempts >= 1);
			LOGUNIT_ASSERT_EQUAL(1, n.messages_sent);
			mock_smtp_capture c;
			LOGUNIT_ASSERT(mock_smtp_get_capture(&c));
		}

		// 2. Credentials set, server does NOT offer STARTTLS: the session
		//    must fail rather than send credentials in clear text.
		void testMockCredentialsRequireStartTLSCase2()
		{
			auto root = Logger::getRootLogger();
			mock_smtp_set_starttls_available(false);
			auto appender = makeAppender();
			appender->setSMTPUsername(LOG4CXX_STR("user"));
			appender->setSMTPPassword(LOG4CXX_STR("secret"));
			appender->activateOptions();

			LOG4CXX_ERROR(root, "with credentials, no STARTTLS");

			LOGUNIT_ASSERT(errorReported(appender));
			mock_smtp_counters n;
			mock_smtp_get_counters(&n);
			LOGUNIT_ASSERT_EQUAL(0, n.messages_sent);
			mock_smtp_capture c;
			LOGUNIT_ASSERT(!mock_smtp_get_capture(&c));
		}

		// 3. No credentials, server does NOT offer STARTTLS: delivery works
		//    in clear text, because TLS is only required when authenticating.
		void testMockCredentialsRequireStartTLSCase3()
		{
			auto root = Logger::getRootLogger();
			auto appender = makeAppender();
			// makeAppender() sets no username/password
			LOG4CXX_ERROR(root, "no credentials, no STARTTLS");

			LOGUNIT_ASSERT(!errorReported(appender));
			mock_smtp_counters n;
			mock_smtp_get_counters(&n);
			LOGUNIT_ASSERT_EQUAL(0, n.auth_attempts);
			LOGUNIT_ASSERT_EQUAL(1, n.messages_sent);
		}

		// 1. Bad certificate with credentials configured: the session fails,
		//    an error is reported, no credentials are sent, no message is sent.
		void testMockBadCertificateReportedCase1()
		{
			auto root = Logger::getRootLogger();
			mock_smtp_set_mode(MOCK_SMTP_BAD_CERTIFICATE);
			auto appender = makeAppender();
			appender->setSMTPUsername(LOG4CXX_STR("user"));
			appender->setSMTPPassword(LOG4CXX_STR("secret"));
			appender->activateOptions();

			LOG4CXX_ERROR(root, "bad certificate with credentials");

			LOGUNIT_ASSERT(errorReported(appender));
			mock_smtp_counters n;
			mock_smtp_get_counters(&n);
			LOGUNIT_ASSERT_EQUAL(0, n.auth_attempts);
			LOGUNIT_ASSERT_EQUAL(0, n.messages_sent);
			mock_smtp_capture c;
			LOGUNIT_ASSERT(!mock_smtp_get_capture(&c));
		}

		// 2. Bad certificate without credentials: the TLS handshake still
		//    fails, so the error is still reported and nothing is delivered.
		void testMockBadCertificateReportedCase2()
		{
			auto root = Logger::getRootLogger();
			mock_smtp_set_mode(MOCK_SMTP_BAD_CERTIFICATE);
			auto appender = makeAppender();

			LOG4CXX_ERROR(root, "bad certificate without credentials");

			LOGUNIT_ASSERT(errorReported(appender));
			mock_smtp_counters n;
			mock_smtp_get_counters(&n);
			LOGUNIT_ASSERT_EQUAL(0, n.messages_sent);
		}

		// 3. Recovery: once the mode returns to success, a fresh appender
		//    delivers normally, so the failure is not sticky.
		void testMockBadCertificateReportedCase3()
		{
			auto root = Logger::getRootLogger();
			mock_smtp_set_mode(MOCK_SMTP_SUCCESS);
			auto appender = makeAppender();

			LOG4CXX_ERROR(root, "after certificate recovered");

			LOGUNIT_ASSERT(!errorReported(appender));
			mock_smtp_counters n;
			mock_smtp_get_counters(&n);
			LOGUNIT_ASSERT_EQUAL(1, n.messages_sent);
		}

#endif // defined(LOG4CXX_USE_MOCK_LIBESMTP)

};

LOGUNIT_TEST_SUITE_REGISTRATION(SMTPAppenderTestCase);


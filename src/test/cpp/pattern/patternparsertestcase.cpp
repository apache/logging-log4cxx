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

#include <log4cxx/logger.h>
#include <log4cxx/spi/loggingevent.h>
#include <log4cxx/helpers/system.h>
#include <log4cxx/level.h>

#include "num343patternconverter.h"
#include "../testchar.h"
#include "../insertwide.h"
#include "../logunit.h"
#include <log4cxx/spi/loggerrepository.h>
#include <log4cxx/pattern/patternparser.h>
#include <log4cxx/pattern/patternconverter.h>
#include <log4cxx/pattern/formattinginfo.h>
#include <log4cxx/helpers/relativetimedateformat.h>
#include <log4cxx/helpers/simpledateformat.h>
#include <log4cxx/helpers/transcoder.h>
#include <log4cxx/helpers/stringhelper.h>
#include <log4cxx/helpers/date.h>


#include <log4cxx/pattern/loggerpatternconverter.h>
#include <log4cxx/pattern/literalpatternconverter.h>
#include <log4cxx/helpers/loglog.h>
#include <log4cxx/pattern/classnamepatternconverter.h>
#include <log4cxx/pattern/datepatternconverter.h>
#include <log4cxx/pattern/encodingpatternconverter.h>
#include <log4cxx/pattern/filedatepatternconverter.h>
#include <log4cxx/pattern/filelocationpatternconverter.h>
#include <log4cxx/pattern/fulllocationpatternconverter.h>
#include <log4cxx/pattern/integerpatternconverter.h>
#include <log4cxx/pattern/linelocationpatternconverter.h>
#include <log4cxx/pattern/messagepatternconverter.h>
#include <log4cxx/pattern/lineseparatorpatternconverter.h>
#include <log4cxx/pattern/methodlocationpatternconverter.h>
#include <log4cxx/pattern/levelpatternconverter.h>
#include <log4cxx/pattern/relativetimepatternconverter.h>
#include <log4cxx/pattern/threadpatternconverter.h>
#include <log4cxx/pattern/ndcpatternconverter.h>
#include <log4cxx/pattern/propertiespatternconverter.h>
#include <log4cxx/pattern/throwableinformationpatternconverter.h>
#include <log4cxx/pattern/threadusernamepatternconverter.h>

#define LOG4CXX_TEST 1
#include <log4cxx/private/log4cxx_private.h>
#include <thread>
#ifdef _WIN32
#include <windows.h>
#endif

using namespace log4cxx;
using namespace log4cxx::helpers;
using namespace log4cxx::spi;
using namespace log4cxx::pattern;

#define RULES_PUT(spec, cls) \
	map.insert(PatternMap::value_type(LOG4CXX_STR(spec), (PatternConstructor) cls ::newInstance))


LOGUNIT_CLASS(PatternParserTestCase)
{
	LOGUNIT_TEST_SUITE(PatternParserTestCase);
	LOGUNIT_TEST(testNewWord);
	LOGUNIT_TEST(testNewWord2);
	LOGUNIT_TEST(testBogusWord1);
	LOGUNIT_TEST(testBogusWord2);
	LOGUNIT_TEST(testBasic1);
	LOGUNIT_TEST(testBasic2);
	LOGUNIT_TEST(testMultiOption);
	LOGUNIT_TEST(testNestedOptions);
	LOGUNIT_TEST(testEncodeHandlesThrowable);
	LOGUNIT_TEST(testUnixTime);
	LOGUNIT_TEST(testThreadUsername);
	LOGUNIT_TEST(testInvalidPatterns);
	LOGUNIT_TEST(testTruncateFromEnd);
	LOGUNIT_TEST(testFormattingInfoUsesSizeTypeFieldStart);
	LOGUNIT_TEST(testFormattingInfoTruncateFromEnd);
	LOGUNIT_TEST_SUITE_END();

	LoggingEventPtr event;

public:
	void setUp()
	{
		LogString threadName = LOG4CXX_STR("log4cxx-thr");

#if defined(_WIN32)
	LOG4CXX_ENCODE_WCHAR(wthreadName, threadName);
	HRESULT hr = SetThreadDescription(GetCurrentThread(), wthreadName.c_str());
	if(FAILED(hr)){
		LOGLOG_ERROR( LOG4CXX_STR("unable to set thread name") );
	}
#elif LOG4CXX_HAS_PTHREAD_SETNAME
	LOG4CXX_ENCODE_CHAR(sthreadName, threadName);
	if( pthread_setname_np( pthread_self(), sthreadName.c_str() ) < 0 ){
		LOGLOG_ERROR( LOG4CXX_STR("unable to set thread name") );
	}
#else
		threadName = LOG4CXX_STR("(noname)");
#endif

		event = LoggingEventPtr(new LoggingEvent(
					LOG4CXX_STR("org.foobar"), Level::getInfo(), LOG4CXX_STR("msg 1"), LOG4CXX_LOCATION));
	}

	void tearDown()
	{
	}


	PatternMap getFormatSpecifiers()
	{
		PatternMap map;
		RULES_PUT("c", LoggerPatternConverter);
		RULES_PUT("logger", LoggerPatternConverter);

		RULES_PUT("C", ClassNamePatternConverter);
		RULES_PUT("class", ClassNamePatternConverter);

		RULES_PUT("d", DatePatternConverter);
		RULES_PUT("date", DatePatternConverter);

		RULES_PUT("F", FileLocationPatternConverter);
		RULES_PUT("file", FileLocationPatternConverter);

		RULES_PUT("l", FullLocationPatternConverter);

		RULES_PUT("L", LineLocationPatternConverter);
		RULES_PUT("line", LineLocationPatternConverter);

		RULES_PUT("m", MessagePatternConverter);
		RULES_PUT("message", MessagePatternConverter);

		RULES_PUT("n", LineSeparatorPatternConverter);

		RULES_PUT("M", MethodLocationPatternConverter);
		RULES_PUT("method", MethodLocationPatternConverter);

		RULES_PUT("p", LevelPatternConverter);
		RULES_PUT("level", LevelPatternConverter);

		RULES_PUT("r", RelativeTimePatternConverter);
		RULES_PUT("relative", RelativeTimePatternConverter);

		RULES_PUT("t", ThreadPatternConverter);
		RULES_PUT("thread", ThreadPatternConverter);

		RULES_PUT("T", ThreadUsernamePatternConverter);
		RULES_PUT("threadname", ThreadUsernamePatternConverter);

		RULES_PUT("x", NDCPatternConverter);
		RULES_PUT("ndc", NDCPatternConverter);

		RULES_PUT("X", PropertiesPatternConverter);
		RULES_PUT("properties", PropertiesPatternConverter);

		RULES_PUT("throwable", ThrowableInformationPatternConverter);

		return map;

	}

	void assertFormattedEquals(const LogString & pattern,
		const PatternMap & patternMap,
		const LogString & expected)
	{
		auto converters = PatternParser::parse(pattern, patternMap);
		LogString actual;

		for (auto item : converters)
		{
			auto fieldStart = actual.length();
			item->format(event, actual);
			item->getFormattingInfo().adjustField(fieldStart, actual);
		}

		LOGUNIT_ASSERT_EQUAL(expected, actual);
	}


	void testNewWord()
	{
		PatternMap testRules(getFormatSpecifiers());
		testRules.insert(
			PatternMap::value_type(LOG4CXX_STR("z343"),
				(PatternConstructor) Num343PatternConverter::newInstance));
		assertFormattedEquals(LOG4CXX_STR("%z343"), testRules, LOG4CXX_STR("343"));
	}


	/* Test whether words starting with the letter 'n' are treated differently,
	 * which was previously the case by mistake.
	 */
	void testNewWord2()
	{
		PatternMap testRules(getFormatSpecifiers());
		testRules.insert(
			PatternMap::value_type(LOG4CXX_STR("n343"),
				(PatternConstructor) Num343PatternConverter::newInstance));
		assertFormattedEquals(LOG4CXX_STR("%n343"), testRules, LOG4CXX_STR("343"));
	}

	void testBogusWord1()
	{
		assertFormattedEquals(LOG4CXX_STR("%, foobar"),
			getFormatSpecifiers(),
			LOG4CXX_STR("%, foobar"));
	}

	void testBogusWord2()
	{
		assertFormattedEquals(LOG4CXX_STR("xyz %, foobar"),
			getFormatSpecifiers(),
			LOG4CXX_STR("xyz %, foobar"));
	}

	void testBasic1()
	{
		assertFormattedEquals(LOG4CXX_STR("hello %-5level - %m%n"),
			getFormatSpecifiers(),
			LogString(LOG4CXX_STR("hello INFO  - msg 1")) + LOG4CXX_EOL);
	}

	void testBasic2()
	{
		RelativeTimeDateFormat relativeFormat;
		LogString expected;
		relativeFormat.format(expected, event->getTimeStamp());

		expected.append(LOG4CXX_STR(" INFO  ["));
		expected.append(event->getThreadName());
		expected.append(LOG4CXX_STR("] org.foobar - msg 1"));
		expected.append(LOG4CXX_EOL);

		assertFormattedEquals(LOG4CXX_STR("%relative %-5level [%thread] %logger - %m%n"),
			getFormatSpecifiers(),
			expected);
	}

	void testMultiOption()
	{
		SimpleDateFormat dateFormat(LOG4CXX_STR("HH:mm:ss"));
		LogString localTime;
		dateFormat.format(localTime, event->getTimeStamp());

		dateFormat.setTimeZone(TimeZone::getGMT());
		LogString utcTime;
		dateFormat.format(utcTime, event->getTimeStamp());

		LogString expected(utcTime);
		expected.append(1, LOG4CXX_STR(' '));
		expected.append(localTime);
		expected.append(LOG4CXX_STR(" org.foobar  - msg 1"));


		assertFormattedEquals(LOG4CXX_STR("%d{HH:mm:ss}{GMT} %d{HH:mm:ss} %c  - %m"),
			getFormatSpecifiers(),
			expected);
		// Check an invalid timezone is equivalent to an unspecified timezone
		assertFormattedEquals(LOG4CXX_STR("%d{HH:mm:ss}{GMT} %d{HH:mm:ss}{GMT-X} %c  - %m"),
			getFormatSpecifiers(),
			expected);
		assertFormattedEquals(LOG4CXX_STR("%d{HH:mm:ss}{GMT} %d{HH:mm:ss}{GMT-1:62222222} %c  - %m"),
			getFormatSpecifiers(),
			expected);
	}

	/**
	 * An option can contain balanced braces, for example, a nested conversion pattern.
	 */
	void testNestedOptions()
	{
		std::vector<OptionsList> extracted;
		PatternMap rules;
		rules.insert(PatternMap::value_type(LOG4CXX_STR("x"),
			[&extracted](const OptionsList& options) -> PatternConverterPtr
			{
				extracted.push_back(options);
				return LiteralPatternConverter::newInstance(LOG4CXX_STR("x"));
			}));

		assertFormattedEquals(LOG4CXX_STR("%x{%d{HH:mm} {%m}}{CRLF} %x{a{b}c"), rules, LOG4CXX_STR("x xc"));
		LOGUNIT_ASSERT_EQUAL(size_t(2), extracted.size());
		LOGUNIT_ASSERT_EQUAL(size_t(2), extracted[0].size());
		LOGUNIT_ASSERT_EQUAL(LogString(LOG4CXX_STR("%d{HH:mm} {%m}")), extracted[0][0]);
		LOGUNIT_ASSERT_EQUAL(LogString(LOG4CXX_STR("CRLF")), extracted[0][1]);
		// Without a matching closing brace, the option ends at the first closing brace
		LOGUNIT_ASSERT_EQUAL(size_t(1), extracted[1].size());
		LOGUNIT_ASSERT_EQUAL(LogString(LOG4CXX_STR("a{b")), extracted[1][0]);
	}

	/**
	 * An enc converter handles throwable information when its nested pattern does.
	 */
	void testEncodeHandlesThrowable()
	{
		auto withThrowable = LOG4CXX_NS::cast<LoggingEventPatternConverter>(EncodingPatternConverter::newInstance
			( { LOG4CXX_STR("%m %throwable"), LOG4CXX_STR("CRLF") }
			, getFormatSpecifiers()
			));
		LOGUNIT_ASSERT(withThrowable);
		LOGUNIT_ASSERT(withThrowable->handlesThrowable());

		auto withoutThrowable = LOG4CXX_NS::cast<LoggingEventPatternConverter>(EncodingPatternConverter::newInstance
			( { LOG4CXX_STR("%m") }
			, getFormatSpecifiers()
			));
		LOGUNIT_ASSERT(withoutThrowable);
		LOGUNIT_ASSERT(!withoutThrowable->handlesThrowable());
	}

	void testUnixTime()
	{
		auto converters = PatternParser::parse(LOG4CXX_STR("%d{UNIX} %d{unix_millis} %d{UNIX}{GMT+10}"), getFormatSpecifiers());

		auto date = std::make_shared<Date>(1700000000123456); // 2023-11-14T22:13:20.123456Z
		LogString actual;
		for (auto item : converters)
		{
			item->format(date, actual);
		}
		LOGUNIT_ASSERT_EQUAL(LOG4CXX_STR("1700000000 1700000000123 1700000000"), actual);

		auto timeStamp = event->getTimeStamp(); // microseconds since the epoch
		LogString expected;
		StringHelper::toString(static_cast<int64_t>(timeStamp / 1000000), expected);
		expected.append(1, LOG4CXX_STR(' '));
		StringHelper::toString(static_cast<int64_t>(timeStamp / 1000), expected);
		assertFormattedEquals(LOG4CXX_STR("%d{unix} %d{UNIX_MILLIS}"),
			getFormatSpecifiers(),
			expected);
	}

	void testThreadUsername()
	{
		RelativeTimeDateFormat relativeFormat;
		LogString expected;
		relativeFormat.format(expected, event->getTimeStamp());

		expected.append(LOG4CXX_STR(" INFO  ["));
		expected.append(event->getThreadUserName());
		expected.append(LOG4CXX_STR("] org.foobar - msg 1"));
		expected.append(LOG4CXX_EOL);

		assertFormattedEquals(LOG4CXX_STR("%relative %-5level [%threadname] %logger - %m%n"),
			getFormatSpecifiers(),
			expected);
	}

	void testInvalidPatterns()
	{
		assertFormattedEquals(LOG4CXX_STR("%6666c"),
			getFormatSpecifiers(),
			LOG4CXX_STR("%6666c"));
		assertFormattedEquals(LOG4CXX_STR("%6.6666c"),
			getFormatSpecifiers(),
			LOG4CXX_STR("%6.6666c"));
		assertFormattedEquals(LOG4CXX_STR("%6.-6666c"),
			getFormatSpecifiers(),
			LOG4CXX_STR("%6.-6666c"));
		assertFormattedEquals(LOG4CXX_STR("%.--3c"),
			getFormatSpecifiers(),
			LOG4CXX_STR("%.--3c"));
		assertFormattedEquals(LOG4CXX_STR("%.-c"),
			getFormatSpecifiers(),
			LOG4CXX_STR("%.-c"));
	}

	void testTruncateFromEnd()
	{
		// By default, characters are removed from the beginning
		assertFormattedEquals(LOG4CXX_STR("[%.6c] [%.1p] [%.3m]"),
			getFormatSpecifiers(),
			LOG4CXX_STR("[foobar] [O] [g 1]"));
		// A minus sign after the period removes characters from the end
		assertFormattedEquals(LOG4CXX_STR("[%.-6c] [%.-1p] [%.-3m]"),
			getFormatSpecifiers(),
			LOG4CXX_STR("[org.fo] [I] [msg]"));
		// A value no longer than the maximum width is unchanged and still padded
		assertFormattedEquals(LOG4CXX_STR("[%.-10c] [%-6.-10p] [%6.-10p] [%.-100m]"),
			getFormatSpecifiers(),
			LOG4CXX_STR("[org.foobar] [INFO  ] [  INFO] [msg 1]"));
		assertFormattedEquals(LOG4CXX_STR("[%2.-3logger] [%-2.-3level]"),
			getFormatSpecifiers(),
			LOG4CXX_STR("[org] [INF]"));
	}

	void testFormattingInfoUsesSizeTypeFieldStart()
	{
		LogString actual(LOG4CXX_STR("prefix"));
		auto fieldStart = actual.length();
		actual.append(LOG4CXX_STR("abcdef"));

		FormattingInfo(false, 0, 3).adjustField(fieldStart, actual);

		LOGUNIT_ASSERT_EQUAL(LOG4CXX_STR("prefixdef"), actual);
	}

	void testFormattingInfoTruncateFromEnd()
	{
		LOGUNIT_ASSERT(FormattingInfo::getDefault()->isLeftTruncated());
		LOGUNIT_ASSERT(FormattingInfo(false, 0, 3).isLeftTruncated());

		LogString actual(LOG4CXX_STR("prefix"));
		auto fieldStart = actual.length();
		actual.append(LOG4CXX_STR("abcdef"));

		FormattingInfo info(false, 0, 3, false);
		LOGUNIT_ASSERT(!info.isLeftTruncated());
		info.adjustField(fieldStart, actual);

		LOGUNIT_ASSERT_EQUAL(LOG4CXX_STR("prefixabc"), actual);
	}

};

//
//   See bug LOGCXX-204
//
#if !defined(_MSC_VER) || _MSC_VER > 1200
	LOGUNIT_TEST_SUITE_REGISTRATION(PatternParserTestCase);
#endif

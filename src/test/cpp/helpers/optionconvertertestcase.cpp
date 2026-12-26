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

#include <log4cxx/helpers/optionconverter.h>
#include <log4cxx/helpers/properties.h>
#include <log4cxx/helpers/system.h>
#include <log4cxx/helpers/transcoder.h>
#include <log4cxx/helpers/pool.h>
#include <log4cxx/helpers/loglog.h>
#include <log4cxx/helpers/stringhelper.h>
#include <log4cxx/file.h>
#include <log4cxx/hierarchy.h>
#include "../testchar.h"
#include "../insertwide.h"
#include "../logunit.h"
#include <stdlib.h>
#include <apr_pools.h>
#include <apr_file_io.h>
#include <apr_user.h>
#include <apr_env.h>
#include <limits>


using namespace log4cxx;
using namespace log4cxx::helpers;
using namespace log4cxx::spi;

#define MAX 1000

LOGUNIT_CLASS(OptionConverterTestCase)
{
	LOGUNIT_TEST_SUITE(OptionConverterTestCase);
	LOGUNIT_TEST(varSubstTest1);
	LOGUNIT_TEST(varSubstTest2);
	LOGUNIT_TEST(varSubstTest3);
	LOGUNIT_TEST(varSubstTest4);
	LOGUNIT_TEST(varSubstTest5);
	LOGUNIT_TEST(varSubstRecursiveReferenceTest);
	LOGUNIT_TEST(testAdversarialProperties);
	LOGUNIT_TEST(testAdversarialVariableDefinitionDepth);
	LOGUNIT_TEST(toIntReturnsDefaultOnOverflow);
	LOGUNIT_TEST(toIntReturnsDefaultOnMalformedInput);
	LOGUNIT_TEST(toFileSizeAcceptsValidValues);
	LOGUNIT_TEST(toFileSizeAcceptsWhitespaceSeparatedValues);
	LOGUNIT_TEST(toFileSizeAcceptsLowercaseSuffixes);
	LOGUNIT_TEST(toFileSizeReturnsDefaultOnMalformedInput);
	LOGUNIT_TEST(toFileSizeReturnsDefaultOnOverflow);
	LOGUNIT_TEST(toFileSizeBoundaryValues);
	LOGUNIT_TEST(selectAndConfigureWithUnknownConfiguratorClass);
	LOGUNIT_TEST(testTmpDir);
#if APR_HAS_USER
	LOGUNIT_TEST(testUserHome);
	LOGUNIT_TEST(testUserName);
#endif
	LOGUNIT_TEST(testUserDir);
	LOGUNIT_TEST_SUITE_END();

	Properties props;
	Properties nullProperties;

public:
	void setUp()
	{
	}

	void tearDown()
	{
	}

	/**
	* Checks that environment variables were properly set
	* before invoking tests.  ::putenv not reliable.
	*/
	void envCheck()
	{
		Pool p;
		char* toto;
		apr_status_t stat = apr_env_get(&toto, "TOTO",
				p.getAPRPool());
		LOGUNIT_ASSERT_EQUAL(APR_SUCCESS, stat);
		LOGUNIT_ASSERT_EQUAL("wonderful", toto);
		char* key1;
		stat = apr_env_get(&key1, "key1",
				p.getAPRPool());
		LOGUNIT_ASSERT_EQUAL(APR_SUCCESS, stat);
		LOGUNIT_ASSERT_EQUAL("value1", key1);
		char* key2;
		stat = apr_env_get(&key2, "key2",
				p.getAPRPool());
		LOGUNIT_ASSERT_EQUAL(APR_SUCCESS, stat);
		LOGUNIT_ASSERT_EQUAL("value2", key2);
	}

	void varSubstTest1()
	{
		envCheck();
		LogString r(OptionConverter::substVars(LOG4CXX_STR("hello world."), nullProperties));
		LOGUNIT_ASSERT_EQUAL((LogString) LOG4CXX_STR("hello world."), r);

		r = OptionConverter::substVars(LOG4CXX_STR("hello ${TOTO} world."), nullProperties);

		LOGUNIT_ASSERT_EQUAL((LogString) LOG4CXX_STR("hello wonderful world."), r);
	}


	void varSubstTest2()
	{
		envCheck();
		LogString r(OptionConverter::substVars(LOG4CXX_STR("Test2 ${key1} mid ${key2} end."),
				nullProperties));
		LOGUNIT_ASSERT_EQUAL((LogString) LOG4CXX_STR("Test2 value1 mid value2 end."), r);
	}


	void varSubstTest3()
	{
		envCheck();
		LogString r(OptionConverter::substVars(
				LOG4CXX_STR("Test3 ${unset} mid ${key1} end."), nullProperties));
		LOGUNIT_ASSERT_EQUAL((LogString) LOG4CXX_STR("Test3  mid value1 end."), r);
	}


	void varSubstTest4()
	{
		LogString res;
		LogString val(LOG4CXX_STR("Test4 ${incomplete "));

		try
		{
			res = OptionConverter::substVars(val, nullProperties);
		}
		catch (const IllegalArgumentException& e)
		{
			std::string witness("\"Test4 ${incomplete \" has no closing brace. Opening brace at position 6.");
			LOGUNIT_ASSERT_EQUAL(witness, (std::string) e.what());
		}
	}


	void varSubstTest5()
	{
		Properties props1;
		props1.setProperty(LOG4CXX_STR("p1"), LOG4CXX_STR("x1"));
		props1.setProperty(LOG4CXX_STR("p2"), LOG4CXX_STR("${p1}"));
		LogString res = OptionConverter::substVars(LOG4CXX_STR("${p2}"), props1);
		LOGUNIT_ASSERT_EQUAL((LogString) LOG4CXX_STR("x1"), res);
	}

	void varSubstRecursiveReferenceTest()
	{
		Properties props;
		props.setProperty(LOG4CXX_STR("p1"), LOG4CXX_STR("${p2}"));
		props.setProperty(LOG4CXX_STR("p2"), LOG4CXX_STR("${p1}"));
		try
		{
			OptionConverter::substVars(LOG4CXX_STR("${p1}"), props);
			LOGUNIT_ASSERT(false);
		}
		catch (const IllegalArgumentException& ex)
		{
			LOG4CXX_DECODE_CHAR(lsMsg, ex.what());
			LogLog::debug(lsMsg);
		}
	}

	void testAdversarialProperties()
	{
		auto nextVarName = [](const LogString& varName) -> LogString
		{
			LogString result = varName;
			auto& item = result.back();
			if (item != 'z')
			{
				++item;
				return result;
			}
			if (result.size() < 2)
			{
				result[0] = 'a';
				result.push_back('a');
			}
			else
				result.clear();
			return result;
		};
		Properties props;
		for (LogString varName = LOG4CXX_STR("a"); !varName.empty(); varName = nextVarName(varName))
		{
			// A value that includes all subsequent variables
			LogString varValue;
			for (LogString varNameRef = nextVarName(varName); !varNameRef.empty(); varNameRef = nextVarName(varNameRef))
				varValue += LOG4CXX_STR("${") + varNameRef + LOG4CXX_STR("}");
			if (varValue.empty())
				varValue = LOG4CXX_STR("a variable value");
			props.setProperty(varName, varValue);
		}
		try
		{
			OptionConverter::substVars(LOG4CXX_STR("${a}"), props);
			LOGUNIT_ASSERT(false);
		}
		catch (const IllegalArgumentException& ex)
		{
			LOG4CXX_DECODE_CHAR(lsMsg, ex.what());
			LogLog::debug(lsMsg);
		}
	}

	void testAdversarialVariableDefinitionDepth()
	{
		auto nextVarName = [](const LogString& varName) -> LogString
		{
			LogString result = varName;
			auto& item = result.back();
			if (item != 'z')
			{
				++item;
				return result;
			}
			if (result.size() < 2)
			{
				result[0] = 'a';
				result.push_back('a');
			}
			else if (result[0] != 'z')
			{
				++result[0];
				result[1] = 'a';
			}
			else
				result.clear();
			return result;
		};
		Properties props;
		for (LogString varName = LOG4CXX_STR("a"); !varName.empty(); varName = nextVarName(varName))
		{
			// A value that includes all subsequent variables
			LogString varValue;
			for (LogString varNameRef = nextVarName(varName); !varNameRef.empty(); varNameRef = nextVarName(varNameRef))
				varValue += LOG4CXX_STR("${") + varNameRef + LOG4CXX_STR("}");
			if (varValue.empty())
				varValue = LOG4CXX_STR("a variable value");
			props.setProperty(varName, varValue);
		}
		try
		{
			OptionConverter::substVars(LOG4CXX_STR("${a}"), props);
			LOGUNIT_ASSERT(false);
		}
		catch (const IllegalArgumentException& ex)
		{
			LOG4CXX_DECODE_CHAR(lsMsg, ex.what());
			LogLog::debug(lsMsg);
		}
	}

	void toIntReturnsDefaultOnOverflow()
	{
		const int defaultValue = 7;
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toInt(LOG4CXX_STR("9999999999999999999999"), defaultValue));
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toInt(LOG4CXX_STR("-9999999999999999999999"), defaultValue));
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toInt(LOG4CXX_STR("2147483648"), defaultValue));
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toInt(LOG4CXX_STR("-2147483649"), defaultValue));
	}

	void toIntReturnsDefaultOnMalformedInput()
	{
		const int defaultValue = 7;
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toInt(LOG4CXX_STR("not-a-number"), defaultValue));
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toInt(LOG4CXX_STR("123abc"), defaultValue));
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toInt(LOG4CXX_STR("42xyz"), defaultValue));
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toInt(LOG4CXX_STR(""), defaultValue));
		LOGUNIT_ASSERT_EQUAL((std::numeric_limits<int>::max)(), OptionConverter::toInt(LOG4CXX_STR("2147483647"), defaultValue));
		LOGUNIT_ASSERT_EQUAL((std::numeric_limits<int>::min)(), OptionConverter::toInt(LOG4CXX_STR("-2147483648"), defaultValue));
	}

	void toFileSizeAcceptsValidValues()
	{
		const size_t tenBytesExpected = 10LL;
		const size_t tenKBExpected = 10LL * 1024LL;
		const size_t tenMBExpected = 10LL * 1024LL * 1024LL;
		LOGUNIT_ASSERT_EQUAL(tenBytesExpected, OptionConverter::toFileSize(LOG4CXX_STR("10"), 7));
		LOGUNIT_ASSERT_EQUAL(tenBytesExpected, OptionConverter::toFileSize(LOG4CXX_STR("10B"), 7));
		LOGUNIT_ASSERT_EQUAL(tenKBExpected, OptionConverter::toFileSize(LOG4CXX_STR("10 KB"), 7));
		LOGUNIT_ASSERT_EQUAL(tenMBExpected, OptionConverter::toFileSize(LOG4CXX_STR("10MB"), 7));
	}

	void toFileSizeAcceptsWhitespaceSeparatedValues()
	{
		const size_t tenBytesExpected = 10LL;
		LOGUNIT_ASSERT_EQUAL(tenBytesExpected, OptionConverter::toFileSize(LOG4CXX_STR("10 B"), 7));
		const size_t tenKBExpected = 10LL * 1024LL;
		LOGUNIT_ASSERT_EQUAL(tenKBExpected, OptionConverter::toFileSize(LOG4CXX_STR("10 KB"), 7));
		const size_t tenMBExpected = 10LL * 1024LL * 1024LL;
		LOGUNIT_ASSERT_EQUAL(tenMBExpected, OptionConverter::toFileSize(LOG4CXX_STR("10   MB"), 7));
		const size_t tenGBExpected = 10LL * 1024LL * 1024LL * 1024LL;
		LOGUNIT_ASSERT_EQUAL(tenGBExpected, OptionConverter::toFileSize(LOG4CXX_STR("10GB   "), 7));
	}

	void toFileSizeAcceptsLowercaseSuffixes()
	{
		const size_t tenKBExpected = 10LL * 1024LL;
		LOGUNIT_ASSERT_EQUAL(tenKBExpected, OptionConverter::toFileSize(LOG4CXX_STR("10kb"), 7));
		const size_t tenMBExpected = 10LL * 1024LL * 1024LL;
		LOGUNIT_ASSERT_EQUAL(tenMBExpected, OptionConverter::toFileSize(LOG4CXX_STR("10mb"), 7));
		const size_t tenGBExpected = 10LL * 1024LL * 1024LL * 1024LL;
		LOGUNIT_ASSERT_EQUAL(tenGBExpected, OptionConverter::toFileSize(LOG4CXX_STR("10gb"), 7));
	}

	void toFileSizeReturnsDefaultOnMalformedInput()
	{
		const size_t defaultValue = 7;
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toFileSize(LOG4CXX_STR("not-a-size"), defaultValue));
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toFileSize(LOG4CXX_STR("123abc"), defaultValue));
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toFileSize(LOG4CXX_STR("10XB"), defaultValue));
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toFileSize(LOG4CXX_STR("10QB"), defaultValue));
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toFileSize(LOG4CXX_STR("10K"), defaultValue));
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toFileSize(LOG4CXX_STR("10MBjunk"), defaultValue));
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toFileSize(LOG4CXX_STR("10 B junk"), defaultValue));
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toFileSize(LOG4CXX_STR("-1MB"), defaultValue));
	}

	void toFileSizeReturnsDefaultOnOverflow()
	{
		const size_t defaultValue = 7;
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toFileSize(LOG4CXX_STR("9999999999999999999999"), defaultValue));
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toFileSize(LOG4CXX_STR("9999999999999999999999GB"), defaultValue));
	}

	void toFileSizeBoundaryValues()
	{
		const size_t defaultValue = 7;
		auto maxLongString = std::to_string((std::numeric_limits<long>::max)());
		LOG4CXX_DECODE_CHAR(lsMaxLong, maxLongString);
		const size_t expectedValue = (std::numeric_limits<long>::max)();
		LOGUNIT_ASSERT_EQUAL(expectedValue, OptionConverter::toFileSize(lsMaxLong, defaultValue));

		const size_t onePastMaxInt = static_cast<size_t>((std::numeric_limits<int>::max)()) + 1;
		LogString lsOnePastMaxInt;
		StringHelper::toString(onePastMaxInt, lsOnePastMaxInt);
		LOGUNIT_ASSERT_EQUAL(onePastMaxInt, OptionConverter::toFileSize(lsOnePastMaxInt, defaultValue));

		const size_t overflowBase = static_cast<size_t>((std::numeric_limits<size_t>::max)() / (1024LL * 1024LL * 1024LL)) + 1ULL;
		auto overflowSizeString = std::to_string(overflowBase) + "GB";
		LOG4CXX_DECODE_CHAR(lsOverflowAfterMultiply, overflowSizeString);
		LOGUNIT_ASSERT_EQUAL(defaultValue, OptionConverter::toFileSize(lsOverflowAfterMultiply, defaultValue));
	}

	/**
	 * An unknown configurator class name must not throw
	 * and must leave the repository unconfigured.
	 */
	void selectAndConfigureWithUnknownConfiguratorClass()
	{
		auto repository = Hierarchy::create();
		auto status = OptionConverter::selectAndConfigure
			( File(LOG4CXX_STR("input/hierarchyThreshold1.properties"))
			, LOG4CXX_STR("org.example.NoSuchConfigurator")
			, repository
			, 0
			);
		LOGUNIT_ASSERT_EQUAL(status, ConfigurationStatus::NotConfigured);
		LOGUNIT_ASSERT(repository->getRootLogger()->getAllAppenders().empty());
	}

	void testTmpDir()
	{
		LogString actual(OptionConverter::substVars(
				LOG4CXX_STR("${java.io.tmpdir}"), nullProperties));
		Pool p;
		const char* tmpdir = NULL;
		apr_status_t stat = apr_temp_dir_get(&tmpdir, p.getAPRPool());
		LOGUNIT_ASSERT_EQUAL(APR_SUCCESS, stat);
		LogString expected;
		Transcoder::decode(tmpdir, expected);

		LOGUNIT_ASSERT_EQUAL(expected, actual);
	}

#if APR_HAS_USER
	void testUserHome()
	{
		LogString actual(OptionConverter::substVars(
				LOG4CXX_STR("${user.home}"), nullProperties));
		Pool p;

		apr_uid_t userid;
		apr_gid_t groupid;
		apr_status_t stat = apr_uid_current(&userid, &groupid, p.getAPRPool());

		if (stat == APR_SUCCESS)
		{
			char* username = NULL;
			stat = apr_uid_name_get(&username, userid, p.getAPRPool());

			if (stat == APR_SUCCESS)
			{
				char* dirname = NULL;
				stat = apr_uid_homepath_get(&dirname, username, p.getAPRPool());

				if (stat == APR_SUCCESS)
				{
					LogString expected;
					Transcoder::decode(dirname, expected);
					LOGUNIT_ASSERT_EQUAL(expected, actual);
				}
			}
		}

	}

	void testUserName()
	{
		LogString actual(OptionConverter::substVars(
				LOG4CXX_STR("${user.name}"), nullProperties));
		Pool p;
		apr_uid_t userid;
		apr_gid_t groupid;
		apr_status_t stat = apr_uid_current(&userid, &groupid, p.getAPRPool());

		if (stat == APR_SUCCESS)
		{
			char* username = NULL;
			stat = apr_uid_name_get(&username, userid, p.getAPRPool());

			if (stat == APR_SUCCESS)
			{
				LogString expected;
				Transcoder::decode(username, expected);
				LOGUNIT_ASSERT_EQUAL(expected, actual);
			}
		}
	}
#endif

	void testUserDir()
	{
		LogString actual(OptionConverter::substVars(
				LOG4CXX_STR("${user.dir}"), nullProperties));
		Pool p;

		char* dirname = NULL;
		apr_status_t stat = apr_filepath_get(&dirname, APR_FILEPATH_NATIVE, p.getAPRPool());
		LOGUNIT_ASSERT_EQUAL(APR_SUCCESS, stat);

		LogString expected;
		Transcoder::decode(dirname, expected);

		LOGUNIT_ASSERT_EQUAL(expected, actual);
	}
};

LOGUNIT_TEST_SUITE_REGISTRATION(OptionConverterTestCase);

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

#include <log4cxx/logmanager.h>
#include <log4cxx/fileappender.h>
#include <log4cxx/file.h>
#include <log4cxx/simplelayout.h>
#include <log4cxx/helpers/optionconverter.h>
#include <log4cxx/helpers/transcoder.h>
#include <log4cxx/helpers/filesystempath.h>
#include <log4cxx/spi/configurator.h>
#include "logunit.h"
#include "vectorappender.h"
#include <fstream>

namespace LOG4CXX_NS
{

LOGUNIT_CLASS(LoggerEventTest)
{
	LOGUNIT_TEST_SUITE(LoggerEventTest);
	LOGUNIT_TEST(testLoggingRequestWhileReconfiguring);
	LOGUNIT_TEST(testBufferedOutputWhileReconfiguring);
	LOGUNIT_TEST_SUITE_END();

	LogString logFile;

public:
	void setUp() override
	{
#if !LOG4CXX_HAS_FILESYSTEM_PATH
		spi::Configurator::properties().setProperty(LOG4CXX_STR("PROGRAM_FILE_PATH.PARENT_PATH"), LOG4CXX_STR("output"));
		spi::Configurator::properties().setProperty(LOG4CXX_STR("PROGRAM_FILE_PATH.STEM"), LOG4CXX_STR("loggereventtests"));
#endif
		logFile = helpers::OptionConverter::substVars
			( LOG4CXX_STR("${PROGRAM_FILE_PATH.PARENT_PATH}/${PROGRAM_FILE_PATH.STEM}.log")
			, spi::Configurator::properties()
			);
		LOG4CXX_ENCODE_CHAR(stdLogFile, logFile);
		std::remove(stdLogFile.c_str());
	}

	void tearDown() override
	{
		LogManager::shutdown();
	}

	/// Simulates logging requests while reconfiguring appenders
	void testLoggingRequestWhileReconfiguring()
	{
		auto a1 = std::make_shared<VectorAppender>();
		a1->setName(LOG4CXX_STR("A1"));
		auto logger1 = Logger::getLogger(LOG4CXX_STR("logger1"));
		logger1->addAppender(a1);
		auto logger2 = Logger::getLogger(LOG4CXX_STR("logger2"));
		logger2->addAppender(a1);

		logger1->info(LOG4CXX_STR("message1"));
		logger2->info(LOG4CXX_STR("message2"));
		LOGUNIT_ASSERT_EQUAL(a1->getEventCount(), 2);

		// Simulate reconfiguration
		auto newA1 = std::make_shared<VectorAppender>();
		newA1->setName(LOG4CXX_STR("newA1"));
		logger1->replaceAppenders({newA1});
		logger1->info(LOG4CXX_STR("message3"));
		logger2->info(LOG4CXX_STR("message4"));
		logger2->replaceAppenders({newA1});
		logger1->info(LOG4CXX_STR("message5"));
		logger2->info(LOG4CXX_STR("message6"));

		// Check for event loss
		LOGUNIT_ASSERT_EQUAL(a1->getEventCount() + newA1->getEventCount(), 6);
	}

	/// Check buffered output is flushed when logging requests while reconfiguring appenders
	void testBufferedOutputWhileReconfiguring()
	{
		bool appendToExistingFile = true;
		bool useBufferedOutput = true;
		auto a1 = std::make_shared<FileAppender>
			( std::make_shared<SimpleLayout>()
			, logFile
			, appendToExistingFile
			, useBufferedOutput
			);
		a1->setName(LOG4CXX_STR("A1"));
		LOGUNIT_ASSERT(a1->activateOptions());
		auto logger1 = Logger::getLogger(LOG4CXX_STR("logger1"));
		logger1->addAppender(a1);
		auto logger2 = Logger::getLogger(LOG4CXX_STR("logger2"));
		logger2->addAppender(a1);
		a1.reset(); // Ensure the appender is only referenced by the loggers

		logger1->info(LOG4CXX_STR("message1"));
		logger2->info(LOG4CXX_STR("message2"));

		// Simulate reconfiguration
		auto newA1 = std::make_shared<FileAppender>
			( std::make_shared<SimpleLayout>()
			, logFile
			, appendToExistingFile
			, useBufferedOutput
			);
		newA1->setName(LOG4CXX_STR("newA1"));
		LOGUNIT_ASSERT(newA1->activateOptions());
		logger1->replaceAppenders({newA1});
		logger1->info(LOG4CXX_STR("message3"));
		logger2->info(LOG4CXX_STR("message4"));
		logger2->replaceAppenders({newA1});
		newA1.reset(); // Ensure the appender is only referenced by the loggers
		logger1->info(LOG4CXX_STR("message5"));
		logger2->info(LOG4CXX_STR("message6"));

		// Check for event loss
		LogManager::shutdown();
		int lineCount = 0;
		LOG4CXX_ENCODE_CHAR(stdLogFile, logFile);
		std::ifstream in(stdLogFile);
		for (std::string line; std::getline(in, line); )
			++lineCount;
		LOGUNIT_ASSERT_EQUAL(lineCount, 6);
	}
};

LOGUNIT_TEST_SUITE_REGISTRATION(LoggerEventTest);

} // namespace LOG4CXX_NS


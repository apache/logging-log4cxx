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
#include "logunit.h"
#include "vectorappender.h"

namespace LOG4CXX_NS
{

LOGUNIT_CLASS(LoggerEventTest)
{
	LOGUNIT_TEST_SUITE(LoggerEventTest);
	LOGUNIT_TEST(testLoggingRequestWhileReconfiguring);
	LOGUNIT_TEST_SUITE_END();

public:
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
		logger2->info(LOG4CXX_STR("message3"));
		logger2->replaceAppenders({newA1});
		logger2->info(LOG4CXX_STR("message4"));

		// Check for event loss
		LOGUNIT_ASSERT_EQUAL(a1->getEventCount() + newA1->getEventCount(), 4);
	}
};

LOGUNIT_TEST_SUITE_REGISTRATION(LoggerEventTest);

} // namespace LOG4CXX_NS


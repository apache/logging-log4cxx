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
#include <log4cxx/logstring.h>
#include <log4cxx/defaultconfigurator.h>
#include <log4cxx/logmanager.h>
#include <log4cxx/spi/loggerrepository.h>
#include <log4cxx/file.h>
#include <log4cxx/helpers/loglog.h>
#include <log4cxx/helpers/optionconverter.h>
#include <log4cxx/helpers/stringhelper.h>
#include <log4cxx/helpers/system.h>
#include <log4cxx/xml/domconfigurator.h>
#include <log4cxx/propertyconfigurator.h>
#if !defined(LOG4CXX)
	#define LOG4CXX 1
#endif
#include <log4cxx/private/log4cxx_private.h>
#include <algorithm>
#include <limits>

using namespace LOG4CXX_NS;
using namespace spi;
using namespace helpers;

namespace
{
const int MillisecondsPerSecond = 1000;

LogString getConfiguratorClass()
{
	auto& props = Configurator::properties();
	LogString result = props.getProperty(LOG4CXX_STR("LOG4CXX_CONFIGURATOR_CLASS"));
	if (result.empty())
		result = System::getProperty(LOG4CXX_STR("LOG4CXX_CONFIGURATOR_CLASS"));
	return result;
}


LogString getConfigurationFileName()
{
	auto& props = Configurator::properties();
	LogString configurationFileName = props.getProperty(LOG4CXX_STR("LOG4CXX_CONFIGURATION"));
	bool isEnvVar = false;
	if (configurationFileName.empty())
	{
		configurationFileName = System::getProperty(LOG4CXX_STR("LOG4CXX_CONFIGURATION"));
		isEnvVar = true;
	}
#if !LOG4CXX_EXPAND_CONFIG_ENV_VAR
	if (isEnvVar)
		return configurationFileName;
#else
	(void)isEnvVar;
#endif
	try
	{
		return OptionConverter::substVars(configurationFileName, props);
	}
	catch (const IllegalArgumentException& e)
	{
		LogLog::warn(LOG4CXX_STR("Could not perform variable substitution."), e);
		return configurationFileName;
	}
}

int getConfigurationWatchSeconds()
{
	LogString optionStr = Configurator::properties().getProperty(LOG4CXX_STR("LOG4CXX_CONFIGURATION_WATCH_SECONDS"));
	if (optionStr.empty())
		optionStr = System::getProperty(LOG4CXX_STR("LOG4CXX_CONFIGURATION_WATCH_SECONDS"));
	int seconds = OptionConverter::toInt(optionStr, 0);
	if (seconds <= 0 || (std::numeric_limits<int>::max)() / MillisecondsPerSecond < seconds)
		return 0;
	return seconds;
}

} // namespace

LogString DefaultConfigurator::setConfiguratorClass(const LogString& className)
{
	LogString oldValue = getConfiguratorClass();
	Configurator::properties().setProperty(LOG4CXX_STR("LOG4CXX_CONFIGURATOR_CLASS"), className);
	return oldValue;
}

LogString DefaultConfigurator::setConfigurationFileName(const LogString& path)
{
	LogString oldValue = getConfigurationFileName();
	Configurator::properties().setProperty(LOG4CXX_STR("LOG4CXX_CONFIGURATION"), path);
	return oldValue;
}

int DefaultConfigurator::setConfigurationWatchSeconds(int seconds)
{
	int oldValue = getConfigurationWatchSeconds();
	LogString strSeconds;
	StringHelper::toString(seconds, strSeconds);
	Configurator::properties().setProperty(LOG4CXX_STR("LOG4CXX_CONFIGURATION_WATCH_SECONDS"), strSeconds);
	return oldValue;
}

ConfigurationStatus DefaultConfigurator::configure(const LoggerRepositoryPtr& repository)
{
	LogString configurationFileName = getConfigurationFileName();
	File configuration;

	if (configurationFileName.empty())
	{
		LogString names[4] =
			{ LOG4CXX_STR("log4cxx.xml")
			, LOG4CXX_STR("log4cxx.properties")
			, LOG4CXX_STR("log4j.xml")
			, LOG4CXX_STR("log4j.properties")
			};

		for (int i = 0; i < 4; i++)
		{
			File candidate(names[i]);

			if (LogLog::isDebugEnabled())
			{
				LogString debugMsg = LOG4CXX_STR("Checking file ");
				debugMsg.append(names[i]);
				LogLog::debug(debugMsg);
			}
			if (candidate.exists())
			{
				configuration = candidate;
				break;
			}
		}
	}
	else
	{
		configuration.setPath(configurationFileName);
	}

	auto result = ConfigurationStatus::NotConfigured;
	if (configuration.exists())
	{
		if (LogLog::isDebugEnabled())
		{
			LogString msg(LOG4CXX_STR("Using configuration file ["));
			msg += configuration.getPath();
			msg += LOG4CXX_STR("] for automatic log4cxx configuration");
			LogLog::debug(msg);
		}

		result = OptionConverter::selectAndConfigure
			( configuration
			, getConfiguratorClass()
			, repository
			, getConfigurationWatchSeconds() * MillisecondsPerSecond
			);
	}
	else if (LogLog::isDebugEnabled())
	{
		if (configurationFileName.empty())
		{
			LogLog::debug(LOG4CXX_STR("Could not find default configuration file."));
		}
		else
		{
			LogString msg(LOG4CXX_STR("Could not find configuration file: ["));
			msg += configurationFileName;
			msg += LOG4CXX_STR("].");
			LogLog::debug(msg);
		}
	}
	return result;
}

std::tuple<ConfigurationStatus,LogString>
DefaultConfigurator::configureFromFile(const std::vector<LogString>& directories, const std::vector<LogString>& filenames)
{
	auto result = std::tuple<ConfigurationStatus, LogString>
		{ ConfigurationStatus::NotConfigured, LogString() };
	auto r = LogManager::getLoggerRepository();

	for (auto& dir : directories )
	{
		for (auto& fname : filenames )
		{
			setConfigurationFileName(dir + LOG4CXX_STR("/") + fname);
			auto candidate_str = getConfigurationFileName();
			File candidate(candidate_str);

			if (LogLog::isDebugEnabled())
				LogLog::debug(LOG4CXX_STR("Checking file ") + candidate_str);
			if (candidate.exists())
			{
				std::get<1>(result) = candidate_str;
				configure(r);
				if (r->isConfigured())
				{
					std::get<0>(result) = ConfigurationStatus::Configured;
					return result;
				}
			}
		}
	}
	return result;
}

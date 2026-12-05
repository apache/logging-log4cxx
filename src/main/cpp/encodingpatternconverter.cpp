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
#include <log4cxx/pattern/encodingpatternconverter.h>
#include <log4cxx/helpers/loglog.h>
#include <log4cxx/helpers/stringhelper.h>
#include <log4cxx/helpers/transform.h>
#include <log4cxx/jsonlayout.h>
#include <log4cxx/private/patternconverter_priv.h>

using namespace LOG4CXX_NS;
using namespace LOG4CXX_NS::pattern;
using namespace LOG4CXX_NS::helpers;

struct EncodingPatternConverter::EncodingPatternConverterPrivate : public PatternConverterPrivate
{
	enum class Encoding { HTML, XML, JSON, CRLF };

	EncodingPatternConverterPrivate(const OptionsList& options, const PatternMap& rules)
		: PatternConverterPrivate(LOG4CXX_STR("Encode"), LOG4CXX_STR("encode"))
		, encoding(getEncoding(options))
	{
		if (options.empty())
		{
			LogLog::warn(LOG4CXX_STR("The enc conversion specifier requires a pattern in braces"));
		}
		else
		{
			for (auto const& item : PatternParser::parse(options[0], rules))
			{
				if (auto eventConverter = LOG4CXX_NS::cast<LoggingEventPatternConverter>(item))
				{
					converters.push_back(eventConverter);
				}
			}
		}
	}

	static Encoding getEncoding(const OptionsList& options)
	{
		auto result = Encoding::HTML;

		if (2 <= options.size())
		{
			auto name = StringHelper::trim(options[1]);

			if (StringHelper::equalsIgnoreCase(name, LOG4CXX_STR("XML"), LOG4CXX_STR("xml")))
			{
				result = Encoding::XML;
			}
			else if (StringHelper::equalsIgnoreCase(name, LOG4CXX_STR("JSON"), LOG4CXX_STR("json")))
			{
				result = Encoding::JSON;
			}
			else if (StringHelper::equalsIgnoreCase(name, LOG4CXX_STR("CRLF"), LOG4CXX_STR("crlf")))
			{
				result = Encoding::CRLF;
			}
			else if (!StringHelper::equalsIgnoreCase(name, LOG4CXX_STR("HTML"), LOG4CXX_STR("html")))
			{
				LogLog::warn(LOG4CXX_STR("Unknown enc conversion specifier format [") + options[1] + LOG4CXX_STR("], using HTML"));
			}
		}

		return result;
	}

	/**
	 * The converters of the nested pattern.
	 */
	std::vector<LoggingEventPatternConverterPtr> converters;

	/**
	 * Selects the characters that are replaced.
	 */
	const Encoding encoding;
};

#define priv static_cast<EncodingPatternConverterPrivate*>(m_priv.get())

namespace
{

// Replace the characters that the HTML encoding of the Log4j 2 PatternLayout replaces
void appendEscapingHTML(LogString& buf, const LogString& input)
{
	auto specialChars = LOG4CXX_STR("\r\n&<>\"'/");
	LogString::size_type start = 0;

	for (auto pos = input.find_first_of(specialChars); LogString::npos != pos; pos = input.find_first_of(specialChars, start))
	{
		buf.append(input, start, pos - start);
		start = pos + 1;

		switch (input[pos])
		{
			case 0x0D: // carriage return
				buf.append(LOG4CXX_STR("\\r"));
				break;

			case 0x0A: // line feed
				buf.append(LOG4CXX_STR("\\n"));
				break;

			case 0x26: // ampersand
				buf.append(LOG4CXX_STR("&amp;"));
				break;

			case 0x3C: // less than
				buf.append(LOG4CXX_STR("&lt;"));
				break;

			case 0x3E: // greater than
				buf.append(LOG4CXX_STR("&gt;"));
				break;

			case 0x22: // double quote
				buf.append(LOG4CXX_STR("&quot;"));
				break;

			case 0x27: // single quote
				buf.append(LOG4CXX_STR("&apos;"));
				break;

			case 0x2F: // forward slash
				buf.append(LOG4CXX_STR("&#x2F;"));
				break;
		}
	}

	buf.append(input, start, LogString::npos);
}

void appendEscapingCRLF(LogString& buf, const LogString& input)
{
	auto specialChars = LOG4CXX_STR("\r\n");
	LogString::size_type start = 0;

	for (auto pos = input.find_first_of(specialChars); LogString::npos != pos; pos = input.find_first_of(specialChars, start))
	{
		buf.append(input, start, pos - start);
		start = pos + 1;
		buf.append(0x0D == input[pos] ? LOG4CXX_STR("\\r") : LOG4CXX_STR("\\n"));
	}

	buf.append(input, start, LogString::npos);
}

void appendEscapingJSON(LogString& buf, const LogString& input)
{
	LogString quoted;
	JSONLayout::appendItem(input, quoted);
	buf.append(quoted, 1, quoted.size() - 2); // without the enclosing double quotes
}

} // namespace

IMPLEMENT_LOG4CXX_OBJECT(EncodingPatternConverter)

EncodingPatternConverter::EncodingPatternConverter(const OptionsList& options, const PatternMap& rules)
	: LoggingEventPatternConverter(std::make_unique<EncodingPatternConverterPrivate>(options, rules))
{
}

EncodingPatternConverter::~EncodingPatternConverter() {}

PatternConverterPtr EncodingPatternConverter::newInstance(const OptionsList& options, const PatternMap& rules)
{
	return std::make_shared<EncodingPatternConverter>(options, rules);
}

void EncodingPatternConverter::format(const spi::LoggingEventPtr& event, LogString& toAppendTo) const
{
	LogString text;

	for (auto const& item : priv->converters)
	{
		auto startField = text.length();
		item->format(event, text);
		item->getFormattingInfo().adjustField(startField, text);
	}

	switch (priv->encoding)
	{
		case EncodingPatternConverterPrivate::Encoding::XML:
			Transform::appendEscapingAttribute(toAppendTo, text);
			break;

		case EncodingPatternConverterPrivate::Encoding::JSON:
			appendEscapingJSON(toAppendTo, text);
			break;

		case EncodingPatternConverterPrivate::Encoding::CRLF:
			appendEscapingCRLF(toAppendTo, text);
			break;

		case EncodingPatternConverterPrivate::Encoding::HTML:
			appendEscapingHTML(toAppendTo, text);
			break;
	}
}

bool EncodingPatternConverter::handlesThrowable() const
{
	for (auto const& item : priv->converters)
	{
		if (item->handlesThrowable())
		{
			return true;
		}
	}

	return false;
}

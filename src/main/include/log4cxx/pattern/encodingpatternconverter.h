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

#ifndef _LOG4CXX_PATTERN_ENCODING_PATTERN_CONVERTER
#define _LOG4CXX_PATTERN_ENCODING_PATTERN_CONVERTER

#include <log4cxx/pattern/loggingeventpatternconverter.h>
#include <log4cxx/pattern/patternparser.h>

namespace LOG4CXX_NS
{
namespace pattern
{


/**
 * Formats the output of a nested conversion pattern,
 * replacing the characters that have a special meaning in the selected format.
 *
 * This allows, for example, a message containing line breaks to be output on a single line
 * or a value to be embedded in a JSON string.
 */
class LOG4CXX_EXPORT EncodingPatternConverter : public LoggingEventPatternConverter
{
		struct EncodingPatternConverterPrivate;
	public:
		DECLARE_LOG4CXX_PATTERN(EncodingPatternConverter)
		BEGIN_LOG4CXX_CAST_MAP()
		LOG4CXX_CAST_ENTRY(EncodingPatternConverter)
		LOG4CXX_CAST_ENTRY_CHAIN(LoggingEventPatternConverter)
		END_LOG4CXX_CAST_MAP()

		/**
		 * An object that formats the conversion pattern in the first element of \c options,
		 * which may use any conversion word in \c rules,
		 * and replaces the characters that are special in the format
		 * named by the second element of \c options:
		 * - "HTML" (the default) replaces carriage return and line feed characters
		 *   with the two character sequences <code>\\r</code> and <code>\\n</code>
		 *   and the characters <code>&amp;&lt;&gt;"'/</code> with HTML character entity references.
		 * - "XML" replaces the characters <code>&amp;&lt;&gt;"'</code>,
		 *   tab, carriage return and line feed with XML entity or character references.
		 * - "JSON" replaces the characters that are not allowed in a JSON string
		 *   with the escape sequences used by JSONLayout.
		 * - "CRLF" replaces carriage return and line feed characters
		 *   with the two character sequences <code>\\r</code> and <code>\\n</code>.
		 *
		 * The format name is not case sensitive.
		 * An unknown format name is reported in the internal debugging output and HTML is used.
		 */
		EncodingPatternConverter(const OptionsList& options, const PatternMap& rules);
		~EncodingPatternConverter();

		/**
		 * \copydoc #EncodingPatternConverter::EncodingPatternConverter()
		 */
		static PatternConverterPtr newInstance(const OptionsList& options, const PatternMap& rules);

		using LoggingEventPatternConverter::format;

		void format( const spi::LoggingEventPtr& event, LogString& toAppendTo ) const override;

		/**
		 * Does the nested conversion pattern output throwable information?
		 */
		bool handlesThrowable() const override;
};

LOG4CXX_PTR_DEF(EncodingPatternConverter);

}
}
#endif

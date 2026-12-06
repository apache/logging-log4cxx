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

#ifndef _LOG4CXX_PATTERN_LAYOUT_H
#define _LOG4CXX_PATTERN_LAYOUT_H

#include <log4cxx/layout.h>
#include <log4cxx/pattern/loggingeventpatternconverter.h>
#include <log4cxx/pattern/formattinginfo.h>
#include <log4cxx/pattern/patternparser.h>

namespace LOG4CXX_NS
{
LOG4CXX_LIST_DEF(LoggingEventPatternConverterList, LOG4CXX_NS::pattern::LoggingEventPatternConverterPtr);
LOG4CXX_LIST_DEF(FormattingInfoList, LOG4CXX_NS::pattern::FormattingInfoPtr);

/**
 * A flexible layout configurable with pattern string.
 *
 * <p>
 *  The goal of this class is to format a {@link spi::LoggingEvent LoggingEvent} and
 *  return the results as a string. The results depend on the <em>conversion pattern</em>.
 * </p>
 *
 * <p>
 *  The conversion pattern is closely related to the conversion pattern of the printf
 *  function in C. A conversion pattern is composed of literal text and format control
 *  expressions called <em>conversion specifiers</em>.
 * </p>
 *
 * <p>
 *  <i>You are free to insert any literal text within the conversion pattern.</i>
 * </p>
 *
 * <p>
 *  Each conversion specifier starts with a percent sign (%) and is followed by optional
 *  <em>format modifiers</em> and a <em>conversion character</em>. The conversion character
 *  specifies the type of data, e.g. logger, level, date, thread name. The format modifiers
 *  control such things as field width, padding, left and right justification. The
 *  following is a simple example.
 * </p>
 *
 * <p>
 *  Let the conversion pattern be <strong>"%-5p [%t]: %m%n"</strong> and assume that the log4cxx
 *  environment was set to use a PatternLayout. Then the statements
 *
 * ~~~{.cpp}
 *      auto root = Logger::getRootLogger();
 *      root->debug("Message 1");
 *      root->warn("Message 2");
 * ~~~
 *
 *  would yield the output
 *  <pre>
 *      DEBUG [main]: Message 1
 *      WARN  [main]: Message 2</pre>
 * </p>
 *
 * <p>
 *  Note that there is no explicit separator between text and conversion specifiers. The
 *  pattern parser knows when it has reached the end of a conversion specifier when it
 *  reads a conversion character. In the example above the conversion specifier <strong>%-5p</strong>
 *  means the level of the logging event should be left justified to a width of five
 *  characters.
 * </p>
 *
 * <p>The recognized conversion characters are:</p>
 *
 * <table border="1" cellpadding="8">
 *  <tr>
 *      <th align="center"><strong>Conversion Character</strong></th>
 *      <th align="center"><strong>Effect</strong></th>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>c</strong><p><strong>logger</strong></p></td>
 *      <td>
 *          Used to output the name of the logger generating the logging event. The <strong>c</strong> conversion specifier
 *          can be optionally followed by <em>precision specifier</em>, that is a decimal
 *          constant in brackets.
 *          <p>
 *              If a precision specifier is given, then only the corresponding number of
 *              right most components of the logger name will be printed. By default the
 *              logger name is printed in full.
 *              A negative precision specifier instead removes the corresponding number of
 *              left most components, unless the logger name does not have more components than that.
 *          </p>
 *          <p>
 *              For example, for the logger name "a.b.c" the pattern <strong>%c{2}</strong> will
 *              output "b.c" and the pattern <strong>%c{-2}</strong> will output "c".
 *          </p>
 *          <p>
 *              The brackets can instead contain an <em>abbreviation pattern</em>, a dot separated list
 *              holding the number of characters to output from each component (<code>*</code> for all of them),
 *              optionally followed by a character to output in place of the removed characters.
 *              The last list item applies to the remaining components.
 *              The last component of the logger name is always output in full.
 *          </p>
 *          <p>
 *              For example, for the logger name "org.apache.logging.Foo" the pattern <strong>%c{1.}</strong> will
 *              output "o.a.l.Foo" and the pattern <strong>%c{1.3~}</strong> will output "o.apa~.log~.Foo".
 *          </p>
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center">
 *          <p><strong>C</strong></p>
 *          <p><strong>class</strong></p>
 *      </td>
 *      <td>
 *          Used to output the class of the issuer of the logging event if the compiler
 *          used supports a macro to retrieve the method of the currently compiled line and
 *          if the LOG4CXX_TRACE-like macros are used to issue a logging request. In this
 *          case the macro LOG4CXX_* is expanded at compile time to generate location info
 *          of the logging event and adds the method name, besides file and line, if
 *          available. In most cases the provided method contains the classname and can
 *          therefore be retrieved form the location info as needed.
 *          <p>
 *              Currently supported compilers are those from Microsoft, GNU-C and Borland.
 *          </p>
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>d</strong><p><strong>date</strong></p></td>
 *      <td>
 *          Used to output the date of the logging event. The date conversion specifier may
 *          be followed by a set of braces containing a date and time pattern string
 *          compatible with java.text.SimpleDateFormat, <em>ABSOLUTE</em>, <em>DATE</em>,
 *          <em>ISO8601</em>, <em>UNIX</em> or <em>UNIX_MILLIS</em>. For example, <strong>%%d{HH:mm:ss,SSS}</strong>,
 *          <strong>%%d{dd&nbsp;MMM&nbsp;yyyy&nbsp;HH:mm:ss,SSS}</strong> or <strong>%%d{DATE}</strong>. If no
 *          date format specifier is given then ISO8601 format is assumed.
 *          <p>
 *              A date format specifier that contains a <strong>%</strong> character is passed to
 *              <a href="https://en.cppreference.com/w/cpp/chrono/c/strftime">strftime</a>,
 *              for example, <strong>%%d{%%Y-%%m-%%d %%H:%%M:%%S}</strong>.
 *          </p>
 *          <p>
 *              The date is output in the local time zone unless the date format specifier is followed by
 *              a second set of braces containing a time zone, either <em>GMT</em> or an offset from GMT
 *              such as <em>GMT+10</em> or <em>GMT-05:30</em>.
 *              For example, <strong>%%d{ISO8601}{GMT}</strong> outputs the date and time in UTC.
 *          </p>
 *          <p>
 *              <strong>%%d{UNIX}</strong> outputs the number of seconds and <strong>%%d{UNIX_MILLIS}</strong>
 *              the number of milliseconds elapsed since 1970-01-01T00:00:00Z (the Unix epoch).
 *          </p>
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>enc</strong><p><strong>encode</strong></p></td>
 *      <td>
 *          Used to output the result of a nested conversion pattern
 *          after replacing the characters that have a special meaning in a selected format.
 *          The <strong>enc</strong> conversion specifier must be followed by a set of braces
 *          containing the nested conversion pattern and can be followed by a second set of braces
 *          containing the format name:
 *          - <code>HTML</code> (the default) replaces carriage return and line feed characters
 *            with <code>\\r</code> and <code>\\n</code>
 *            and the characters <code>&amp;&lt;&gt;"'/</code> with HTML character entity references.
 *          - <code>XML</code> replaces the characters <code>&amp;&lt;&gt;"'</code>,
 *            tab, carriage return and line feed with XML entity or character references.
 *          - <code>JSON</code> replaces the characters that are not allowed in a JSON string
 *            with the escape sequences used by JSONLayout.
 *          - <code>CRLF</code> replaces carriage return and line feed characters
 *            with <code>\\r</code> and <code>\\n</code>.
 *
 *          <p>
 *              For example, <strong>%%enc{%%m}{CRLF}</strong> outputs a message that contains line breaks on a single line,
 *              <strong>%%enc{[%%t] %%c %%x %%m}{CRLF}</strong> also does that for the thread name, logger name and NDC,
 *              and <strong>{"message":"%%enc{%%m}{JSON}"}</strong> outputs a valid JSON document.
 *          </p>
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>f</strong></td>
 *      <td>
 *          Used to output the short file name where the logging request was issued.
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>F</strong></td>
 *      <td>
 *          Used to output the file name where the logging request was issued.
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>l</strong></td>
 *      <td>
 *          Used to output location information of the caller which generated the logging
 *          event.
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>L</strong></td>
 *      <td>
 *          Used to output the line number from where the logging request was issued.
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>m</strong></td>
 *      <td>
 *          Used to output the application supplied message associated with the logging event.
 *          To output in a quoted context, add set of braces containing the quote character.
 *          Any quote character in the message is augmented with a second quote character.
 *          For example, use %m{'} in an SQL insert statement.
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center">
 *          <strong>M</strong>
 *          <p><strong>method</strong></p>
 *      </td>
 *      <td>
 *          Used to output the method of the issuer of the logging event if the compiler
 *          used supports a macro to retrieve the method of the currently compiled line
 *          and if the LOG4CXX_TRACE-like macros are used to issue a logging request. In
 *          this case the macro LOG4CXX_* is expanded at compile time to generate location
 *          info of the logging event and adds the method name, besides file and line, if
 *          available. In most cases the provided method contains the classname which is
 *          ignored in every attempt to retrieve the method from the location info.
 *          <p>
 *              Currently supported compilers are those from Microsoft, GNU-C and Borland.
 *          </p>
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>n</strong></td>
 *      <td>
 *          Outputs the platform dependent line separator character or characters.
 *          <p>
 *              This conversion character offers practically the same performance as using
 *              non-portable line separator strings such as "\n", or "\r\n". Thus, it is the
 *              preferred way of specifying a line separator.
 *          </p>
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>p</strong><p><strong>level</strong></p></td>
 *      <td>
 *          Used to output the level of the logging event.
 *          The <strong>p</strong> conversion specifier can be optionally followed by a set of braces
 *          containing a comma separated list of <em>name</em>=<em>value</em> options:
 *          - <code>length=</code><em>n</em> outputs at most the first <em>n</em> characters of the level name.
 *          - <code>lowerCase=true</code> outputs the level name in lower case.
 *          - <em>LEVEL</em>=<em>label</em> outputs <em>label</em> instead of the name of the
 *            <em>LEVEL</em> level (TRACE, DEBUG, INFO, WARN, ERROR or FATAL).
 *            The <code>length</code> and <code>lowerCase</code> options do not change a label.
 *
 *          <p>
 *              For example, <strong>%%p{WARN=Warning, length=1}</strong> outputs "Warning" for a WARN event,
 *              "E" for an ERROR event and "I" for an INFO event,
 *              while <strong>%%p{lowerCase=true}</strong> outputs "warn", "error" and "info".
 *          </p>
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>pid</strong><p><strong>processId</strong></p></td>
 *      <td>
 *          Used to output the identifier of the operating system process
 *          in which the logging event is formatted.
 *          This is useful to distinguish the output of each process
 *          when multiple processes write to the same log file.
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>r</strong></td>
 *      <td>
 *          Used to output the number of milliseconds elapsed since the start of the
 *          application until the creation of the logging event.
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>t</strong><p><strong>thread</strong></p></td>
 *      <td>Used to output the ID of the thread that generated the logging event.</td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>T</strong><p><strong>threadname</strong></p></td>
 *      <td>Used to output the name of the thread that generated the logging event.  May not be available on all platforms.</td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>x</strong></td>
 *      <td>
 *          Used to output the NDC (nested diagnostic context) associated with the thread that
 *          generated the logging event.
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>X</strong></td>
 *      <td>
 *          Used to output the MDC (mapped diagnostic context) associated with the thread that
 *          generated the logging event. All key/value pairs are output, each inside <strong>{}</strong> unless
 *          the <strong>X</strong> is followed by a key placed between braces, as in <strong>%X{clientNumber}</strong>
 *          where <code>clientNumber</code> is the key. In this case the value in the MDC corresponding to
 *          the key will be output.
 *          <p>See MDC class for more details.</p>
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>J</strong></td>
 *      <td>
 *          Used to output JSON key/value pairs of all MDC (mapped diagnostic context)
 *          entries associated with the thread that generated the logging event.
 *          To output in a quoted context, add set of braces containing the quote character.
 *          Any quote character in the message is augmented with a second quote character.
 *          For example, use %J{'} in an SQL insert statement.
 *          <p>See MDC class for more details.</p>
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>y</strong></td>
 *      <td>
 *          Used to wrap log with color. The <strong>y</strong> is the end of a color block.<br>
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>Y</strong></td>
 *      <td>
 *          Used to wrap log with color. The <strong>Y</strong> is the start of a color block.
 *          Color will be taken from the log level.  The default colors are:
 *          - `TRACE` - blue
 *          - `DEBUG` - cyan
 *          - `INFO` - green
 *          - `WARN` - yellow
 *          - `ERROR` - red
 *          - `FATAL` - magenta
 *
 *			These colors are all customizable.
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center"><strong>%</strong></td>
 *      <td>The sequence %% outputs a single percent sign.</td>
 *  </tr>
 * </table>
 *
 * <p>
 *  The text in a set of braces following a conversion character can contain braces
 *  when each opening brace has a matching closing brace,
 *  as in <strong>%%enc{%%d{HH:mm:ss} %%m}{CRLF}</strong>.
 * </p>
 *
 * <p>
 *  By default the relevant information is output as is. However, with the aid of format
 *  modifiers it is possible to change the minimum field width, the maximum field width,
 *  justification and the end from which an oversized value is truncated.
 * </p>
 *
 * <p>
 *  The optional format modifier is placed between the percent sign and the conversion
 *  character.
 * </p>
 *
 * <p>
 *  The first optional format modifier is the <em>left justification flag</em> which is
 *  just the minus (-) character. Then comes the optional <em>minimum field width</em>
 *  modifier. This is a 1 to 3 decimal digit constant that represents the minimum number of characters
 *  to output. If the data item requires fewer characters, it is padded on either the left
 *  or the right until the minimum width is reached. The default is to pad on the left
 *  (right justify) but you can specify right padding with the left justification flag. The
 *  padding character is space. If the data item is larger than the minimum field width,
 *  the field is expanded to accommodate the data. The value is never truncated.
 * </p>
 *
 * <p>
 *  This behavior can be changed using the <em>maximum field width</em> modifier which is
 *  designated by a period followed by a 1 to 3 decimal digit constant. If the data item is longer than
 *  the maximum field, then the extra characters are removed from the <em>beginning</em> of
 *  the data item and not from the end. For example, it the maximum field width is eight
 *  and the data item is ten characters long, then the first two characters of the data
 *  item are dropped. This behavior deviates from the printf function in C where truncation
 *  is done from the end.
 * </p>
 *
 * <p>
 *  Truncation from the end is possible by appending a minus character right after the period.
 *  In that case, if the maximum field width is eight and the data item is ten characters long,
 *  then the last two characters of the data item are dropped.
 *  For example, <strong>%.-1p</strong> outputs only the first character of the level name
 *  and <strong>%.-200m</strong> outputs at most the first 200 characters of the message.
 * </p>
 *
 * <p>Below are various format modifier examples for the logger conversion specifier.</p>
 *
 * <table border="1" cellpadding="8">
 *  <tr>
 *      <th align="center"><strong>Format modifier</strong></th>
 *      <th align="center"><strong>left justify</strong></th>
 *      <th align="center"><strong>minimum width</strong></th>
 *      <th align="center"><strong>maximum width</strong></th>
 *      <th align="center"><strong>comment</strong></th>
 *  </tr>
 *  <tr>
 *      <td align="center">%20c</td>
 *      <td align="center">false</td>
 *      <td align="center">20</td>
 *      <td align="center">none</td>
 *      <td>Left pad with spaces if the logger name is less than 20 characters long.</td>
 *  </tr>
 *  <tr>
 *      <td align="center">%-20c</td>
 *      <td align="center">true</td>
 *      <td align="center">20</td>
 *      <td align="center">none</td>
 *      <td>Right pad with spaces if the logger name is less than 20 characters long.</td>
 *  </tr>
 *  <tr>
 *      <td align="center">%.30c</td>
 *      <td align="center">NA</td>
 *      <td align="center">none</td>
 *      <td align="center">30</td>
 *      <td>Truncate from the beginning if the logger name is longer than 30 characters.</td>
 *  </tr>
 *  <tr>
 *      <td align="center">%20.30c</td>
 *      <td align="center">false</td>
 *      <td align="center">20</td>
 *      <td align="center">30</td>
 *      <td>
 *          Left pad with spaces if the logger name is shorter than 20 characters. However, if
 *          logger name is longer than 30 characters, then truncate from the beginning.
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center">%-20.30c</td>
 *      <td align="center">true</td>
 *      <td align="center">20</td>
 *      <td align="center">30</td>
 *      <td>
 *          Right pad with spaces if the logger name is shorter than 20 characters. However, if
 *          logger name is longer than 30 characters, then truncate from the beginning.
 *      </td>
 *  </tr>
 *  <tr>
 *      <td align="center">%.-30c</td>
 *      <td align="center">NA</td>
 *      <td align="center">none</td>
 *      <td align="center">30</td>
 *      <td>Truncate from the end if the logger name is longer than 30 characters.</td>
 *  </tr>
 *  <tr>
 *      <td align="center">%-20.-30c</td>
 *      <td align="center">true</td>
 *      <td align="center">20</td>
 *      <td align="center">30</td>
 *      <td>
 *          Right pad with spaces if the logger name is shorter than 20 characters. However, if
 *          logger name is longer than 30 characters, then truncate from the end.
 *      </td>
 *  </tr>
 * </table>
 *
 * <p>Below are some examples of conversion patterns.</p>
 *
 * <p><strong>%%r [%%t] %-5p %%c %%x - %%m\n</strong></p>
 * <p>This is essentially the TTCC layout.</p>
 *
 * <p><strong>%-6r [%15.15t] %-5p %30.30c %%x - %%m\n</strong></p>
 *
 * <p>
 *  Similar to the TTCC layout except that the relative time is right padded if less than 6
 *  digits, thread name is right padded if less than 15 characters and truncated if longer
 *  and the logger name is left padded if shorter than 30 characters and truncated if
 *  longer.
 * </p>
 *
 * <p>
 *  The above text is largely inspired from Peter A. Darnell and Philip E. Margolis' highly
 *  recommended book "C -- a Software Engineering Approach", ISBN 0-387-97389-3.
 * </p>
 *
 * <h2>Colorizing log output</h2>
 *
 * In order to customize the colors for the %Y specifier, options have been added to the
 * PatternLayout in order to let users define their own colors.  Foreground/background colors
 * can be set, as well as other text effects.  A user can also set the ANSI escape pattern
 * directly if they want.
 *
 * Each level can be set individually.  The configuration options for the levels are as follows:
 * <ul>
 * <li>FatalColor</li>
 * <li>ErrorColor</li>
 * <li>WarnColor</li>
 * <li>InfoColor</li>
 * <li>DebugColor</li>
 * <li>ErrorColor</li>
 * </ul>
 *
 * Foreground colors may be set by using fg(), background colors may be set by using bg(), and
 * other options(such as bold) may be set as well.
 *
 * Available colors:
 * <ul>
 * <li>Black</li>
 * <li>Red</li>
 * <li>Green</li>
 * <li>Yellow</li>
 * <li>Blue</li>
 * <li>Magenta</li>
 * <li>Cyan</li>
 * <li>White</li>
 * </ul>
 *
 * Available graphics modes:
 * <ul>
 * <li>Bold</li>
 * <li>Dim</li>
 * <li>Italic</li>
 * <li>Underline</li>
 * <li>Blinking</li>
 * <li>Inverse</li>
 * <li>Strikethrough</li>
 * </ul>
 *
 * Combining these together, we can configure our colors as we want, shown here in XML:
 *
 * Set the background color to red, make text blinking and bold:
 * <pre>
 * &lt;param name="FatalColor" value="bg(red)|blinking|bold"/&gt;
 * </pre>
 *
 * Set the foreground color to blue:
 * <pre>
 * &lt;param name="FatalColor" value="fg(blue)"/&gt;
 * </pre>
 *
 * Set the foreground color to white and the background color to black:
 * <pre>
 * &lt;param name="FatalColor" value="fg(white)|bg(black)"/&gt;
 * </pre>
 *
 * Clear the formatting for the specified level(no formatting will be applied):
 * <pre>
 * &lt;param name="FatalColor" value="none"/&gt;
 * </pre>
 *
 * Set a color based off on an ANSI escape sequence(equivalent to setting fg(red)):
 * <pre>
 * &lt;param name="FatalColor" value="\x1b[31m"/&gt;
 * </pre>
 */
class LOG4CXX_EXPORT PatternLayout : public Layout
{
		LOG4CXX_DECLARE_PRIVATE_MEMBER_PTR(PatternLayoutPrivate, m_priv)

	public:
		DECLARE_LOG4CXX_OBJECT(PatternLayout)
		BEGIN_LOG4CXX_CAST_MAP()
		LOG4CXX_CAST_ENTRY(PatternLayout)
		LOG4CXX_CAST_ENTRY_CHAIN(Layout)
		END_LOG4CXX_CAST_MAP()

		/**
		 * Does nothing
		 */
		PatternLayout();

		/**
		 * Constructs a PatternLayout using the supplied conversion pattern.
		 */
		PatternLayout(const LogString& pattern);

		~PatternLayout();

		/**
		 * Use \c conversionPattern as to control formatting.
		 *
		 * The pattern can be a mix of literal content and
		 * conversion specifiers.
		 */
		void setConversionPattern(const LogString& conversionPattern);

		/**
		 * Returns the value of the <strong>ConversionPattern</strong> option.
		 */
		LogString getConversionPattern() const;

		using Layout::activateOptions;
		/**
		\copybrief spi::OptionHandler::activateOptions()

		Calls createPatternParser
		 */
		bool activateOptions() override;

		/**
		\copybrief spi::OptionHandler::setOption()

		Supported options | Supported values | Default value |
		-------------- | ---------------- | --------------- |
		ConversionPattern | {any} | \%m\%n |
		FatalColor | (\ref validColors "1") | magenta |
		ErrorColor | (\ref validColors "1") | red |
		WarnColor | (\ref validColors "1") | yellow |
		InfoColor | (\ref validColors "1") | green |
		DebugColor | (\ref validColors "1") | cyan |
		TraceColor | (\ref validColors "1") | blue |

		\anchor validColors (1) The word <code>None</code> or
		<a href="https://en.wikipedia.org/wiki/ANSI_escape_code">valid ANSI escape sequence</a>.
		A prefix of <code>\\x1b</code> will be replaced with the <code>ESC</code> character.
		The character prefix <code>ESC</code> and suffix <code>m</code> will be added
		to the value if it does not begin with <code>\\x1b</code>.
		Color names can be combined with graphic modes using a <code>|</code> separator.
		Enclose the color name in <code>bg()</code> to set the background.
		Enclose the color name in <code>fg()</code> to set the foreground.

		\sa setConversionPattern
		 */
		void setOption(const LogString& option, const LogString& value) override;

		/**
		 * The PatternLayout does not handle the throwable contained within
		 * {@link spi::LoggingEvent LoggingEvents}. Thus, it returns
		 * <code>true</code>.
		 */
		bool ignoresThrowable() const override
		{
			return true;
		}

		using Layout::format;
		/**
		 * Produces a formatted string as specified by the conversion pattern.
		 */
		void format( LogString& output, const spi::LoggingEventPtr& event ) const override;

	protected:
		virtual LOG4CXX_NS::pattern::PatternMap getFormatSpecifiers();

	private:
		pattern::PatternConverterPtr createColorStartPatternConverter(const std::vector<LogString>& options);
};

LOG4CXX_PTR_DEF(PatternLayout);
} // namespace log4cxx

#endif //_LOG4CXX_PATTERN_LAYOUT_H

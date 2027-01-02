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

#ifndef _LOG4CXX_HELPERS_FILEOUTPUTSTREAM_H
#define _LOG4CXX_HELPERS_FILEOUTPUTSTREAM_H

#include <log4cxx/helpers/outputstream.h>
#include <log4cxx/file.h>


namespace LOG4CXX_NS
{

namespace helpers
{

/**
*   OutputStream implemented on top of APR file IO.
*
*   This class assumes a single active thread: the file is opened lazily
*   without synchronization.  The guarantee is provided by the mutex
*   held in AppenderSkeleton::doAppend.
*/
class LOG4CXX_EXPORT FileOutputStream : public OutputStream
{
	private:
		LOG4CXX_DECLARE_PRIVATE_MEMBER_PTR(FileOutputStreamPrivate, m_priv)

	public:
		DECLARE_ABSTRACT_LOG4CXX_OBJECT(FileOutputStream)
		BEGIN_LOG4CXX_CAST_MAP()
		LOG4CXX_CAST_ENTRY(FileOutputStream)
		LOG4CXX_CAST_ENTRY_CHAIN(OutputStream)
		END_LOG4CXX_CAST_MAP()

		/**
		Open \c filename unless \c lazyOpen is true,
		in which case the file is opened on first write
		(or when #getFilePtr is called)
		and an existing file is truncated immediately if \c append is false.
		*/
		FileOutputStream(const LogString& filename, bool append = false, bool lazyOpen = false);

		/**
		As above, and give the file \c permissions (for example <code>rw-r-----</code>) when it is opened.
		The process umask determines the permissions of a new file when \c permissions is empty.

		\sa FileAppender::setFilePermissions()

		@throws IllegalArgumentException if \c permissions is not empty and not in the form <code>rwxrwxrwx</code>.
		*/
		FileOutputStream(const LogString& filename, bool append, bool lazyOpen, const LogString& permissions);
		virtual ~FileOutputStream();

		using OutputStream::close;
		void close(  ) override;
		using OutputStream::flush;
		void flush(  ) override;
		using OutputStream::write;
		void write( ByteBuffer& buf ) override;

		apr_file_t* getFilePtr() const;

	private:
		FileOutputStream(const FileOutputStream&) = delete;
		FileOutputStream(FileOutputStream&&) = delete;
		FileOutputStream& operator=(const FileOutputStream&) = delete;
};

LOG4CXX_PTR_DEF(FileOutputStream);
} // namespace helpers

}  //namespace log4cxx

#endif //_LOG4CXX_HELPERS_FILEOUTPUTSTREAM_H

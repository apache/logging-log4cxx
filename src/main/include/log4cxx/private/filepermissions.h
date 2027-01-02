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

#ifndef _LOG4CXX_FILEPERMISSIONS_H
#define _LOG4CXX_FILEPERMISSIONS_H

#include <log4cxx/logstring.h>
#include <apr_file_info.h>

namespace LOG4CXX_NS
{
namespace helpers
{

/**
The read, write and execute permissions of a file.

APR does not support changing these on Windows.
*/
struct FilePermissions
{
	/**
	Convert \c text in the form <code>rwxrwxrwx</code>, where <code>-</code> is a permission that is not granted.
	@return false if \c text is not in that form, in which case \c result is not changed.
	*/
	static bool parse(const LogString& text, apr_fileperms_t& result);

	/**
	The permissions of the file \c path, or APR_OS_DEFAULT if they are not available.
	*/
	static apr_fileperms_t get(const char* path, apr_pool_t* pool);

	/**
	Give the file \c path exactly \c newValue, irrespective of the process umask.
	Nothing is done if \c newValue is APR_OS_DEFAULT or \c path is not a regular file (for example, /dev/null).
	*/
	static apr_status_t set(const char* path, apr_fileperms_t newValue, apr_pool_t* pool);
};

} // namespace helpers
} // namespace log4cxx

#endif // _LOG4CXX_FILEPERMISSIONS_H

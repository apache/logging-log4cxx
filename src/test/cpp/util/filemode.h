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

#ifndef _LOG4CXX_TESTS_UTIL_FILE_MODE_H
#define _LOG4CXX_TESTS_UTIL_FILE_MODE_H

#ifndef _WIN32
#include <string>
#include <sys/stat.h>

/**
 * The permission bits of the file \c path or -1 if it does not exist.
 */
inline int getFileMode(const std::string& path)
{
	struct stat info;
	return 0 == stat(path.c_str(), &info) ? static_cast<int>(info.st_mode & 07777) : -1;
}

/**
 * Use a known umask in the current scope.
 */
class UmaskSetter
{
		mode_t savedValue;
	public:
		UmaskSetter(mode_t newValue) : savedValue(umask(newValue)) {}
		~UmaskSetter() { umask(savedValue); }
};
#endif

#endif // _LOG4CXX_TESTS_UTIL_FILE_MODE_H

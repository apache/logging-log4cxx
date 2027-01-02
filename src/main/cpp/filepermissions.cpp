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

#include <log4cxx/private/filepermissions.h>
#include <apr_file_io.h>

using namespace LOG4CXX_NS;
using namespace LOG4CXX_NS::helpers;

namespace
{
const apr_fileperms_t permissionBits[] =
	{ APR_FPROT_UREAD, APR_FPROT_UWRITE, APR_FPROT_UEXECUTE
	, APR_FPROT_GREAD, APR_FPROT_GWRITE, APR_FPROT_GEXECUTE
	, APR_FPROT_WREAD, APR_FPROT_WWRITE, APR_FPROT_WEXECUTE
	};
const size_t permissionCount = sizeof (permissionBits) / sizeof (permissionBits[0]);

// Exclude the setuid, setgid and sticky bits
apr_fileperms_t withoutSpecialBits(apr_fileperms_t value)
{
	apr_fileperms_t result = 0;
	for (auto bit : permissionBits)
		result |= (value & bit);
	return result;
}
}

bool FilePermissions::parse(const LogString& text, apr_fileperms_t& result)
{
	const logchar letters[] = { 0x72 /* 'r' */, 0x77 /* 'w' */, 0x78 /* 'x' */ };
	if (text.length() != permissionCount)
		return false;
	apr_fileperms_t value = 0;
	for (size_t i = 0; i < permissionCount; ++i)
	{
		if (text[i] == letters[i % 3])
			value |= permissionBits[i];
		else if (text[i] != 0x2D /* '-' */)
			return false;
	}
	result = value;
	return true;
}

apr_fileperms_t FilePermissions::get(const char* path, apr_pool_t* pool)
{
	apr_finfo_t info;
	apr_status_t stat = apr_stat(&info, path, APR_FINFO_PROT, pool);
	if ((stat != APR_SUCCESS && stat != APR_INCOMPLETE) || !(info.valid & APR_FINFO_PROT))
		return APR_OS_DEFAULT;
	return withoutSpecialBits(info.protection);
}

apr_status_t FilePermissions::set(const char* path, apr_fileperms_t newValue, apr_pool_t* pool)
{
	if (newValue == APR_OS_DEFAULT)
		return APR_SUCCESS;
	apr_finfo_t info;
	apr_status_t stat = apr_stat(&info, path, APR_FINFO_TYPE | APR_FINFO_PROT, pool);
	if (stat != APR_SUCCESS && stat != APR_INCOMPLETE)
		return stat;
	if ((info.valid & APR_FINFO_TYPE) && info.filetype != APR_REG)
		return APR_SUCCESS;
	if ((info.valid & APR_FINFO_PROT) && withoutSpecialBits(info.protection) == newValue)
		return APR_SUCCESS;
	return apr_file_perms_set(path, newValue);
}

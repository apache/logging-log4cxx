/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <log4cxx/rolling/zipcompressaction.h>
#include <apr_thread_proc.h>
#include <apr_strings.h>
#include <log4cxx/helpers/exception.h>
#include <log4cxx/helpers/pool.h>
#include <log4cxx/helpers/transcoder.h>
#include <log4cxx/private/action_priv.h>
#include <log4cxx/private/filepermissions.h>
#include <log4cxx/helpers/loglog.h>

using namespace LOG4CXX_NS;
using namespace LOG4CXX_NS::rolling;
using namespace LOG4CXX_NS::helpers;

#define priv static_cast<ZipCompressActionPrivate*>(m_priv.get())

struct ZipCompressAction::ZipCompressActionPrivate : public ActionPrivate
{
	ZipCompressActionPrivate
		( const File& toRename
		, const File& renameTo
		, bool deleteSource
		)
		: ActionPrivate{ LOG4CXX_STR("zip") }
		, source(toRename)
		, destination(renameTo)
		, deleteSource(deleteSource)
		{}

	const File source;
	const File destination;
	bool deleteSource;
	bool throwIOExceptionOnForkFailure = true;
};

IMPLEMENT_LOG4CXX_OBJECT(ZipCompressAction)

ZipCompressAction::ZipCompressAction(const File& src,
	const File& dest,
	bool del)
	: Action(std::make_unique<ZipCompressActionPrivate>(
			  src, dest, del))
{
}

bool ZipCompressAction::execute(  ) const
{
	if (!priv->source.exists())
	{
		return false;
	}
	helpers::Pool tempPool;
	apr_pool_t* aprpool = tempPool.getAPRPool();
	apr_procattr_t* attr;
	apr_status_t stat = apr_procattr_create(&attr, aprpool);

	if (stat != APR_SUCCESS)
	{
		throw IOException(stat);
	}

	stat = apr_procattr_io_set(attr, APR_NO_PIPE, APR_NO_PIPE, APR_FULL_BLOCK);

	if (stat != APR_SUCCESS)
	{
		throw IOException(stat);
	}

	stat = apr_procattr_cmdtype_set(attr, APR_PROGRAM_PATH);

	if (stat != APR_SUCCESS)
	{
		throw IOException(stat);
	}

	//
	// redirect the child's error stream to this processes' error stream
	//
	apr_file_t* child_err;
	stat = apr_file_open_stderr(&child_err, aprpool);

	if (stat == APR_SUCCESS)
	{
		stat =  apr_procattr_child_err_set(attr, child_err, NULL);

		if (stat != APR_SUCCESS)
		{
			throw IOException(stat);
		}
	}

	const char* args[5];
	int i = 0;

	args[i++] = "zip";
	args[i++] = "-q";
	args[i++] = priv->destination.getAPRPath();
	args[i++] = priv->source.getAPRPath();
	args[i++] = NULL;

	if (priv->destination.exists())
	{
		priv->destination.deleteFile();
	}

	apr_proc_t pid;
	stat = apr_proc_create(&pid, "zip", args, NULL, attr, aprpool);

	if (stat != APR_SUCCESS)
	{
		LogLog::warn(LOG4CXX_STR("Failed to fork zip during log rotation; leaving log file uncompressed"));
		if (priv->throwIOExceptionOnForkFailure)
			throw IOException(LOG4CXX_STR("zip"), stat);
		/* If we fail here (to create the zip child process),
		 * skip the compression and consider the rotation to be
		 * otherwise successful. The caller has already rotated
		 * the log file (`source` here refers to the
		 * uncompressed, rotated path, and `destination` the
		 * same path with `.zip` appended). Remove the empty
		 * destination file and leave source as-is.
		 */
		return true;
	}

	int exitCode;
	apr_exit_why_e reason;
	apr_proc_wait(&pid, &exitCode, &reason, APR_WAIT);

	if (exitCode != 0)
	{
		throw SubProcessFailure(LOG4CXX_STR("zip"), exitCode, reason);
	}

	//
	//   zip creates the archive using the process umask,
	//   so the permissions of the source file can only be applied now
	//
	stat = FilePermissions::set(priv->destination.getAPRPath()
		, FilePermissions::get(priv->source.getAPRPath(), aprpool)
		, aprpool
		);

	if (stat != APR_SUCCESS && !APR_STATUS_IS_ENOTIMPL(stat))
	{
		LogLog::warn(Exception::makeMessage(LOG4CXX_STR("Unable to set the permissions of ") + priv->destination.getPath(), stat));
	}

	if (priv->deleteSource)
	{
		priv->source.deleteFile();
	}

	return true;
}

void ZipCompressAction::setThrowIOExceptionOnForkFailure(bool throwIO){
	priv->throwIOExceptionOnForkFailure = throwIO;
}

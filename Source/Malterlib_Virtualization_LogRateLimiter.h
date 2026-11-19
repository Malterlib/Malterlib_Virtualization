// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#pragma once

#include <Mib/Core/Core>

namespace NMib::NVirtualization::NPrivate
{
	struct CLogRateLimiter
	{
		bool f_ShouldLog(fp64 _Now, uint32 &o_nSuppressed);

		static constexpr fp64 mc_IntervalSeconds = 10.0;

	private:
		NThread::CLowLevelLock mp_Lock;
		fp64 mp_LastLogged = 0.0;
		uint32 mp_nSuppressed = 0;
		bool mp_bLogged = false;
	};
}

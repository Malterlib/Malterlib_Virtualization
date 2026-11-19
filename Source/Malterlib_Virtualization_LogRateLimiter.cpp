// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "Malterlib_Virtualization_LogRateLimiter.h"

namespace NMib::NVirtualization::NPrivate
{
	// Thread-safe rate limiter for messages a guest can trigger. Pass monotonic seconds as _Now. A true result reports the number of messages
	// suppressed since the last allowed message in o_nSuppressed.
	bool CLogRateLimiter::f_ShouldLog(fp64 _Now, uint32 &o_nSuppressed)
	{
		DMibLock(mp_Lock);

		if (mp_bLogged && _Now - mp_LastLogged < mc_IntervalSeconds)
		{
			++mp_nSuppressed;
			return false;
		}

		mp_bLogged = true;
		mp_LastLogged = _Now;
		o_nSuppressed = mp_nSuppressed;
		mp_nSuppressed = 0;

		return true;
	}
}

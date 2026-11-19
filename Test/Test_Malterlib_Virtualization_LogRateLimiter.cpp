// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "../Source/Malterlib_Virtualization_LogRateLimiter.h"

using namespace NMib;
using namespace NMib::NVirtualization::NPrivate;

struct CVirtualization_LogRateLimiter_Tests : public NMib::NTest::CTest
{
	void f_DoTests();
};

void CVirtualization_LogRateLimiter_Tests::f_DoTests()
{
	DMibTestSuite("Log Rate Limiter")
	{
		constexpr fp64 c_Start = 100.0;
		constexpr fp64 c_Interval = CLogRateLimiter::mc_IntervalSeconds;

		CLogRateLimiter Limiter;
		uint32 nSuppressed = 1000;

		{
			DMibTestPath("First");
			DMibExpectTrue(Limiter.f_ShouldLog(c_Start, nSuppressed));
			DMibExpect(nSuppressed, ==, 0u);
		}

		{
			DMibTestPath("Within Interval");
			bool bAnyLogged = false;
			for (umint iMessage = 0; iMessage < 1000; ++iMessage)
				bAnyLogged = Limiter.f_ShouldLog(c_Start + fp64(iMessage) * fp64(0.009), nSuppressed) || bAnyLogged;

			DMibExpectFalse(bAnyLogged);
		}

		{
			DMibTestPath("After Interval");
			nSuppressed = 0;
			DMibExpectTrue(Limiter.f_ShouldLog(c_Start + c_Interval, nSuppressed));
			DMibExpect(nSuppressed, ==, 1000u);

			DMibExpectFalse(Limiter.f_ShouldLog(c_Start + fp64(1.5) * c_Interval, nSuppressed));
			DMibExpectTrue(Limiter.f_ShouldLog(c_Start + fp64(3.0) * c_Interval, nSuppressed));
			DMibExpect(nSuppressed, ==, 1u);
		}
	};
}

DMibTestRegister(CVirtualization_LogRateLimiter_Tests, Malterlib::Virtualization);

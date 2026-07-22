// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include <Mib/Virtualization/VirtualMachine>
#include <Mib/Concurrency/AsyncDestroy>
#include <Mib/File/File>

#ifdef DPlatformFamily_macOS
#	include <sys/sysctl.h>
#endif

using namespace NMib;
using namespace NMib::NConcurrency;
using namespace NMib::NFile;
using namespace NMib::NStr;
using namespace NMib::NVirtualization;

namespace NTestVirtualizationVM
{
	fp64 g_Timeout = 60.0 * NMib::NTest::gc_TimeoutMultiplier;

	// Returns an empty string on success or the start error on failure.
	TCFuture<CStr> fg_StartError(CVirtualMachineConfig _Config)
	{
		TCActor<CVirtualMachineActor> Machine = fg_CreateVirtualMachine(EVirtualizationBackend_Default, fg_Move(_Config));
		auto AsyncDestroy = co_await fg_AsyncDestroy(Machine);

		auto Result = co_await Machine(&CVirtualMachineActor::f_Start).f_Timeout(g_Timeout, "Timed out starting the machine").f_Wrap();
		if (Result)
			co_return {};

		co_return Result.f_GetExceptionStr();
	}

#ifdef DPlatformFamily_macOS
	// The guest backend requires macOS 12 or later and hypervisor support. A guest without nested virtualization lacks that support.
	bool fg_HostSupportsVirtualization()
	{
		int Major = 0;
		int Minor = 0;
		int Fix = 0;
		EOperatingSystemArch Arch = EOperatingSystemArch_Unknown;
		if (!NSys::fg_System_GetOperatingSystemVersion(Major, Minor, Fix, Arch) || Major < 12)
			return false;

		int bHypervisorSupport = 0;
		size_t DataSize = sizeof(bHypervisorSupport);
		if (sysctlbyname("kern.hv_support", &bHypervisorSupport, &DataSize, nullptr, 0) != 0)
			return false;

		return bHypervisorSupport != 0;
	}
#endif
}

using namespace NTestVirtualizationVM;

struct CVirtualization_VirtualMachine_Tests : public NMib::NTest::CTest
{
	void f_DoTests();
};

void CVirtualization_VirtualMachine_Tests::f_DoTests()
{
	DMibTestSuite("Availability") -> TCFuture<void>
	{
		bool bAvailable = fg_IsVirtualizationBackendAvailable(EVirtualizationBackend_Default);

		DMibExpect(fg_IsVirtualizationBackendAvailable(EVirtualizationBackend_MacOSVirtualization), ==, bAvailable);

#if defined(DPlatformFamily_macOS) && (defined(DArchitecture_arm64) || defined(DArchitecture_arm64e))
		DMibExpect(bAvailable, ==, fg_HostSupportsVirtualization());
#else
		DMibExpectFalse(bAvailable);
#endif

		co_return {};
	};

	DMibTestSuite("Invalid Bundle") -> TCFuture<void>
	{
		if (!fg_IsVirtualizationBackendAvailable(EVirtualizationBackend_Default))
			co_return {};

		CVirtualMachineConfig Config;
		Config.m_BundleDirectory = CFile::fs_GetProgramDirectory() / "TestVirtualization_InvalidBundle";
		if (CFile::fs_FileExists(Config.m_BundleDirectory, EFileAttrib_Directory))
			CFile::fs_DeleteDirectoryRecursive(Config.m_BundleDirectory, true);

		TCActor<CVirtualMachineActor> Machine = fg_CreateVirtualMachine(EVirtualizationBackend_Default, fg_Move(Config));
		auto AsyncDestroy = co_await fg_AsyncDestroy(Machine);

		{
			DMibTestPath("Initial State");

			auto State = co_await Machine(&CVirtualMachineActor::f_GetState).f_Timeout(g_Timeout, "Timed out getting the machine state");
			DMibExpect(State, ==, EVirtualMachineState_Stopped);
		}

		{
			DMibTestPath("Capabilities");

			auto Capabilities = co_await Machine(&CVirtualMachineActor::f_GetCapabilities).f_Timeout(g_Timeout, "Timed out getting the machine capabilities");
			DMibExpectTrue((Capabilities & EVirtualMachineCapability_SharedFolders) != 0);
		}

		{
			DMibTestPath("Start Fails");

			auto Result = co_await Machine(&CVirtualMachineActor::f_Start).f_Timeout(g_Timeout, "Timed out starting the machine").f_Wrap();
			DMibExpectFalse((bool)Result);
		}

		{
			DMibTestPath("Failed State");

			auto State = co_await Machine(&CVirtualMachineActor::f_GetState).f_Timeout(g_Timeout, "Timed out getting the machine state");
			DMibExpect(State, ==, EVirtualMachineState_Failed);
		}

		{
			DMibTestPath("Stop After Failure");

			auto Result = co_await Machine(&CVirtualMachineActor::f_Stop).f_Timeout(g_Timeout, "Timed out stopping the machine").f_Wrap();
			DMibExpectTrue((bool)Result);

			auto State = co_await Machine(&CVirtualMachineActor::f_GetState).f_Timeout(g_Timeout, "Timed out getting the machine state");
			DMibExpect(State, ==, EVirtualMachineState_Stopped);
		}

		CStr BundleDirectory = CFile::fs_GetProgramDirectory() / "TestVirtualization_InvalidIdentityBundle";
		if (CFile::fs_FileExists(BundleDirectory, EFileAttrib_Directory))
			CFile::fs_DeleteDirectoryRecursive(BundleDirectory, true);

		NTest::fg_TestAddCleanupPath(BundleDirectory);

		{
			DMibTestPath("Missing Identity File");

			CVirtualMachineConfig MissingConfig;
			MissingConfig.m_BundleDirectory = BundleDirectory;

			CStr Error = co_await fg_StartError(fg_Move(MissingConfig));
			DMibExpect(Error.f_Find("Failed to read"), >=, 0);
			DMibExpect(Error.f_Find(BundleDirectory / "HardwareModel"), >=, 0);
		}

		{
			DMibTestPath("Invalid Identity File");

			CFile::fs_CreateDirectory(BundleDirectory);
			CFile::fs_WriteStringToFile(BundleDirectory / "HardwareModel", "Invalid", false);
			CFile::fs_WriteStringToFile(BundleDirectory / "MachineIdentifier", "Invalid", false);

			CVirtualMachineConfig InvalidConfig;
			InvalidConfig.m_BundleDirectory = BundleDirectory;

			CStr Error = co_await fg_StartError(fg_Move(InvalidConfig));
			DMibExpect(Error.f_Find("does not hold a valid hardware model"), >=, 0);
		}

		{
			DMibTestPath("Malformed UTF-8 Bundle Directory");

			CVirtualMachineConfig MalformedConfig;
			MalformedConfig.m_BundleDirectory = CFile::fs_GetProgramDirectory() / "TestVirtualization_\xff";

			CStr Error = co_await fg_StartError(fg_Move(MalformedConfig));
			DMibExpect(Error.f_Find("is not valid UTF-8"), >=, 0);
		}

		{
			DMibTestPath("Oversized Memory");

			CVirtualMachineConfig OversizedConfig;
			OversizedConfig.m_BundleDirectory = BundleDirectory;
			OversizedConfig.m_MemoryMB = (uint64(1) << 44) + 4096; // Wraps to 4096 MB when multiplied to bytes

			CStr Error = co_await fg_StartError(fg_Move(OversizedConfig));
			DMibExpect(Error.f_Find("is too large"), >=, 0);
		}

		co_return {};
	};
}

DMibTestRegister(CVirtualization_VirtualMachine_Tests, Malterlib::Virtualization);

// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include <Mib/Virtualization/VirtualMachine>
#include <Mib/Atomic/Atomic>
#include <Mib/Concurrency/AsyncDestroy>
#include <Mib/File/File>

#ifdef DPlatformFamily_macOS
#	include <sys/sysctl.h>
#endif

using namespace NMib;
using namespace NMib::NConcurrency;
using namespace NMib::NFile;
using namespace NMib::NStorage;
using namespace NMib::NStr;
using namespace NMib::NVirtualization;

namespace NTestVirtualizationVM
{
	fp64 g_Timeout = 60.0 * NMib::NTest::gc_TimeoutMultiplier;
	fp64 g_InstallTimeout = 1200.0 * NMib::NTest::gc_TimeoutMultiplier; // Allow time for a full macOS installation.

	// An empty string means the machine started successfully.
	TCFuture<CStr> fg_StartError(CVirtualMachineConfig _Config)
	{
		TCActor<CVirtualMachineActor> Machine = fg_CreateVirtualMachine(EVirtualizationBackend_Default, fg_Move(_Config));
		auto AsyncDestroy = co_await fg_AsyncDestroy(Machine);

		auto Result = co_await Machine(&CVirtualMachineActor::f_Start).f_Timeout(g_Timeout, "Timed out starting the machine").f_Wrap();
		if (Result)
			co_return {};

		co_return Result.f_GetExceptionStr();
	}

	// Check the deadline after each unsuccessful attempt. An attempt can run past the deadline and still succeed.
	template <typename tf_FAttempt>
	TCFuture<bool> fg_PollUntil(tf_FAttempt _fAttempt, fp64 _Timeout)
	{
		NTime::CStopwatch Stopwatch(true);
		while (true)
		{
			if (co_await _fAttempt())
				co_return true;

			if (Stopwatch.f_GetTime() >= _Timeout)
				co_return false;

			co_await fg_Timeout(0.25);
		}
	}

	// Store the latest result in _pResult. Retry only when the error mentions auxiliary storage.
	TCFuture<bool> fg_StartUnlessAuxiliaryStorageLocked(TCActor<CVirtualMachineActor> _Machine, fp64 _Timeout, TCSharedPointer<TCAsyncResult<void>> _pResult)
	{
		*_pResult = co_await _Machine(&CVirtualMachineActor::f_Start).f_Timeout(_Timeout, "Timed out starting the guest").f_Wrap();

		co_return *_pResult || _pResult->f_GetExceptionStr().f_Find("auxiliary storage") < 0;
	}

	// The installer can still hold the auxiliary storage lock when the first start runs.
	TCFuture<void> fg_StartRetryingAuxiliaryStorageLock(TCActor<CVirtualMachineActor> _Machine, fp64 _Timeout)
	{
		TCSharedPointer<TCAsyncResult<void>> pResult = fg_Construct();
		co_await fg_PollUntil
			(
				[=]
				{
					return fg_StartUnlessAuxiliaryStorageLocked(_Machine, _Timeout, pResult);
				}
				, 60.0 * NMib::NTest::gc_TimeoutMultiplier
			)
		;

		if (!*pResult)
			co_return pResult->f_GetException();

		co_return {};
	}

#ifdef DPlatformFamily_macOS
	// Check the OS version and hypervisor support independently of the backend's availability check.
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
			DMibExpect(Error.f_Find("contains an invalid hardware model"), >=, 0);
		}

		{
			DMibTestPath("Identity Through Link And Dot Dot");

			CStr LinkRoot = CFile::fs_GetProgramDirectory() / "TestVirtualization_InvalidBundleLink";
			if (CFile::fs_FileExists(LinkRoot, EFileAttrib_Directory))
				CFile::fs_DeleteDirectoryRecursive(LinkRoot, true);

			NTest::fg_TestAddCleanupPath(LinkRoot);

			// Startup must resolve .. before following the link, as image creation does, so the bundle it reads is in LinkRoot / "Bundle"
			CFile::fs_CreateDirectory(LinkRoot / "Target/Deep");
			CFile::fs_CreateDirectory(LinkRoot / "Bundle");
			CFile::fs_WriteStringToFile(LinkRoot / "Bundle/HardwareModel", "Invalid", false);
			CFile::fs_WriteStringToFile(LinkRoot / "Bundle/MachineIdentifier", "Invalid", false);
			CFile::fs_CreateSymbolicLink("Target/Deep", LinkRoot / "Link", EFileAttrib_Directory, ESymbolicLinkFlag_Relative);

			CVirtualMachineConfig LinkConfig;
			LinkConfig.m_BundleDirectory = LinkRoot / "Link/../Bundle";

			CStr Error = co_await fg_StartError(fg_Move(LinkConfig));
			DMibExpect(Error.f_Find("contains an invalid hardware model"), >=, 0);
			DMibExpect(Error.f_Find(LinkRoot / "Bundle/HardwareModel"), >=, 0);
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
			OversizedConfig.m_MemoryMB = (uint64(1) << 44) + 4096; // Unchecked conversion to bytes would wrap to 4096 MiB.

			CStr Error = co_await fg_StartError(fg_Move(OversizedConfig));
			DMibExpect(Error.f_Find("is too large"), >=, 0);
		}

		{
			DMibTestPath("Invalid Resource Minimums");

			CFile::fs_WriteStringToFile(BundleDirectory / "ResourceMinimums", "Invalid", false);

			CVirtualMachineConfig InvalidConfig;
			InvalidConfig.m_BundleDirectory = BundleDirectory;

			CStr Error = co_await fg_StartError(fg_Move(InvalidConfig));
			DMibExpect(Error.f_Find("contains invalid CPU or memory requirements"), >=, 0);
		}

		co_return {};
	};

	DMibTestSuite("Create Image Errors") -> TCFuture<void>
	{
		CStr BundleDirectory = CFile::fs_GetProgramDirectory() / "TestVirtualization_CreateImageErrors";
		if (CFile::fs_FileExists(BundleDirectory, EFileAttrib_Directory))
			CFile::fs_DeleteDirectoryRecursive(BundleDirectory, true);

		NTest::fg_TestAddCleanupPath(BundleDirectory);

		{
			DMibTestPath("Missing Restore Image Leaves No Bundle");

			CMacOSVMImageCreateParams Params;
			Params.m_BundleDirectory = BundleDirectory;
			Params.m_RestoreImagePath = BundleDirectory / "Missing.ipsw";

			auto Result = co_await fg_CreateMacOSVMImage(fg_Move(Params)).f_Timeout(g_Timeout, "Timed out creating the image").f_Wrap();
			DMibExpectFalse((bool)Result);
			DMibExpectFalse(CFile::fs_FileExists(BundleDirectory, EFileAttrib_Directory));
		}

		{
			DMibTestPath("Empty Restore Image");

			CMacOSVMImageCreateParams EmptyParams;
			EmptyParams.m_BundleDirectory = BundleDirectory;

			auto EmptyResult = co_await fg_CreateMacOSVMImage(fg_Move(EmptyParams)).f_Timeout(g_Timeout, "Timed out creating the image").f_Wrap();
			DMibExpectFalse((bool)EmptyResult);
		}

		// The parameter errors are only reported once virtualization is known to be available
		if (!fg_IsVirtualizationBackendAvailable(EVirtualizationBackend_MacOSVirtualization))
			co_return {};

		{
			DMibTestPath("Malformed UTF-8 Restore Image Path");

			CMacOSVMImageCreateParams Params;
			Params.m_BundleDirectory = BundleDirectory;
			Params.m_RestoreImagePath = BundleDirectory / "Missing\xff.ipsw";

			auto Result = co_await fg_CreateMacOSVMImage(fg_Move(Params)).f_Timeout(g_Timeout, "Timed out creating the image").f_Wrap();
			DMibExpect(Result.f_GetExceptionStr().f_Find("is not valid UTF-8"), >=, 0);
		}

		{
			DMibTestPath("Oversized Memory");

			CMacOSVMImageCreateParams Params;
			Params.m_BundleDirectory = BundleDirectory;
			Params.m_RestoreImagePath = BundleDirectory / "Missing.ipsw";
			Params.m_MemoryMB = (uint64(1) << 44) + 8192; // Unchecked conversion to bytes would wrap to 8192 MiB.

			auto Result = co_await fg_CreateMacOSVMImage(fg_Move(Params)).f_Timeout(g_Timeout, "Timed out creating the image").f_Wrap();
			DMibExpect(Result.f_GetExceptionStr().f_Find("is too large"), >=, 0);
		}

		{
			DMibTestPath("Oversized Disk");

			CMacOSVMImageCreateParams Params;
			Params.m_BundleDirectory = BundleDirectory;
			Params.m_RestoreImagePath = BundleDirectory / "Missing.ipsw";
			Params.m_DiskSizeGB = (uint64(1) << 33) + 64; // The byte count exceeds the range of off_t.

			auto Result = co_await fg_CreateMacOSVMImage(fg_Move(Params)).f_Timeout(g_Timeout, "Timed out creating the image").f_Wrap();
			DMibExpect(Result.f_GetExceptionStr().f_Find("is too large"), >=, 0);
		}

		// Use a real restore image so creation reaches the bundle checks.
		CStr RestoreImage = fg_GetSys()->f_GetEnvironmentVariable("MalterlibTestMacOSProvisioningRestoreImage");
		if (RestoreImage.f_IsEmpty())
			co_return {};

		{
			DMibTestPath("Interrupted Creation Is Reported");

			// Simulate an interruption after the installer claims the bundle but before it writes HardwareModel.
			CFile::fs_CreateDirectory(BundleDirectory);
			CFile::fs_WriteStringToFile(BundleDirectory / "MachineIdentifier", "Interrupted", false);

			CMacOSVMImageCreateParams Params;
			Params.m_BundleDirectory = BundleDirectory;
			Params.m_RestoreImagePath = RestoreImage;

			auto Result = co_await fg_CreateMacOSVMImage(fg_Move(Params)).f_Timeout(g_Timeout, "Timed out creating the image").f_Wrap();
			DMibExpect(Result.f_GetExceptionStr().f_Find("Installation may be incomplete"), >=, 0);
			DMibExpect(CFile::fs_ReadStringFromFile(BundleDirectory / "MachineIdentifier"), ==, "Interrupted");
		}

		co_return {};
	};

	DMibTestSuite("Create Guest Image") -> TCFuture<void>
	{
		// Require an opt-in because a complete guest install takes several minutes.
		CStr RestoreImage = fg_GetSys()->f_GetEnvironmentVariable("MalterlibTestMacOSRestoreImage");
		if (RestoreImage.f_IsEmpty())
			co_return {};

		if (!fg_IsVirtualizationBackendAvailable(EVirtualizationBackend_MacOSVirtualization))
			co_return {};

		CStr BundleDirectory = CFile::fs_GetProgramDirectory() / "TestVirtualization_GuestImage";
		{
			// An interrupted run can leave a complete guest disk.
			auto BlockingActorCheckout = fg_BlockingActor();

			co_await
				(
					g_Dispatch(BlockingActorCheckout) / [BundleDirectory]()
					{
						if (CFile::fs_FileExists(BundleDirectory, EFileAttrib_Directory))
							CFile::fs_DeleteDirectoryRecursive(BundleDirectory, true);
					}
				)
			;
		}

		NTest::fg_TestAddCleanupPath(BundleDirectory);

		{
			DMibTestPath("Failed Creation Removes Bundle");

			CMacOSVMImageCreateParams Params;
			Params.m_BundleDirectory = BundleDirectory;
			Params.m_RestoreImagePath = RestoreImage;
			Params.m_CPUCount = 100000; // Exceed the host CPU limit to make validation fail after creation writes the bundle files.

			auto Result = co_await fg_CreateMacOSVMImage(fg_Move(Params)).f_Timeout(g_Timeout, "Timed out creating the image").f_Wrap();
			DMibExpect(Result.f_GetExceptionStr().f_Find("Invalid install configuration"), >=, 0);
			DMibExpectFalse(CFile::fs_FileExists(BundleDirectory, EFileAttrib_Directory));
		}

		{
			DMibTestPath("Failed Creation Through Link And Dot Dot Removes Bundle");

			CStr LinkRoot = CFile::fs_GetProgramDirectory() / "TestVirtualization_GuestImageLink";
			if (CFile::fs_FileExists(LinkRoot, EFileAttrib_Directory))
				CFile::fs_DeleteDirectoryRecursive(LinkRoot, true);

			NTest::fg_TestAddCleanupPath(LinkRoot);

			CFile::fs_CreateDirectory(LinkRoot / "Target/Deep");
			CFile::fs_CreateSymbolicLink("Target/Deep", LinkRoot / "Link", EFileAttrib_Directory, ESymbolicLinkFlag_Relative);

			CMacOSVMImageCreateParams Params;
			Params.m_BundleDirectory = LinkRoot / "Link/../Bundle";
			Params.m_RestoreImagePath = RestoreImage;
			Params.m_CPUCount = 100000; // Exceed the host CPU limit to make validation fail after creation writes the bundle files.

			auto Result = co_await fg_CreateMacOSVMImage(fg_Move(Params)).f_Timeout(g_Timeout, "Timed out creating the image").f_Wrap();
			DMibExpect(Result.f_GetExceptionStr().f_Find("Invalid install configuration"), >=, 0);
			DMibExpectFalse(CFile::fs_FileExists(LinkRoot / "Bundle", EFileAttrib_Directory));
			DMibExpectFalse(CFile::fs_FileExists(LinkRoot / "Target/Bundle", EFileAttrib_Directory));
		}

		{
			DMibTestPath("Install");

			CMacOSVMImageCreateParams Params;
			Params.m_BundleDirectory = BundleDirectory;
			Params.m_RestoreImagePath = RestoreImage;
			Params.m_DiskSizeGB = 48;

			TCSharedPointer<NAtomic::TCAtomic<fp64>> pProgress = fg_Construct(0.0);

			// A timeout can leave the installer running while test cleanup removes the bundle.
			co_await fg_CreateMacOSVMImage
				(
					fg_Move(Params)
					, [pProgress](fp64 _Progress)
					{
						*pProgress = _Progress;
					}
				)
				.f_Timeout(g_InstallTimeout, "Timed out installing the guest")
			;

			DMibExpectTrue(fp64(*pProgress) > 0.0);
			DMibExpectTrue(CFile::fs_FileExists(BundleDirectory / "HardwareModel"));
			DMibExpectTrue(CFile::fs_FileExists(BundleDirectory / "MachineIdentifier"));
			DMibExpectTrue(CFile::fs_FileExists(BundleDirectory / "AuxiliaryStorage"));
			DMibExpectTrue(CFile::fs_FileExists(BundleDirectory / "Disk.img"));
			DMibExpectTrue(CFile::fs_FileExists(BundleDirectory / "ResourceMinimums"));
		}

		{
			DMibTestPath("Oversized Data Disk");

			CStr DataDiskPath = BundleDirectory / "OversizedData.img";

			CVirtualMachineConfig Config;
			Config.m_BundleDirectory = BundleDirectory;
			auto &DataDisk = Config.m_DataDisks.f_Insert();
			DataDisk.m_ImagePath = DataDiskPath;
			DataDisk.m_SizeGB = (uint64(1) << 34) + 1; // Unchecked conversion to bytes would wrap to 1 GiB.

			TCActor<CVirtualMachineActor> Machine = fg_CreateVirtualMachine(EVirtualizationBackend_MacOSVirtualization, fg_Move(Config));
			auto AsyncDestroy = co_await fg_AsyncDestroy(Machine);

			auto Result = co_await Machine(&CVirtualMachineActor::f_Start).f_Timeout(g_Timeout, "Timed out starting the machine").f_Wrap();
			DMibExpectFalse((bool)Result);
			DMibExpectFalse(CFile::fs_FileExists(DataDiskPath));
		}

		{
			DMibTestPath("Oversized Later Data Disk Creates No Image");

			CStr FirstDataDiskPath = BundleDirectory / "ValidBeforeOversizedData.img";
			CStr SecondDataDiskPath = BundleDirectory / "OversizedAfterValidData.img";

			CVirtualMachineConfig Config;
			Config.m_BundleDirectory = BundleDirectory;
			{
				auto &DataDisk = Config.m_DataDisks.f_Insert();
				DataDisk.m_ImagePath = FirstDataDiskPath;
				DataDisk.m_SizeGB = 1;
			}
			{
				auto &DataDisk = Config.m_DataDisks.f_Insert();
				DataDisk.m_ImagePath = SecondDataDiskPath;
				DataDisk.m_SizeGB = (uint64(1) << 34) + 1;
			}

			TCActor<CVirtualMachineActor> Machine = fg_CreateVirtualMachine(EVirtualizationBackend_MacOSVirtualization, fg_Move(Config));
			auto AsyncDestroy = co_await fg_AsyncDestroy(Machine);

			auto Result = co_await Machine(&CVirtualMachineActor::f_Start).f_Timeout(g_Timeout, "Timed out starting the machine").f_Wrap();
			DMibExpect(Result.f_GetExceptionStr().f_Find("is too large"), >=, 0);
			DMibExpectFalse(CFile::fs_FileExists(FirstDataDiskPath));
			DMibExpectFalse(CFile::fs_FileExists(SecondDataDiskPath));
		}

		{
			DMibTestPath("Rejected Configuration Removes Created Image");

			CStr DataDiskPath = BundleDirectory / "RejectedConfigurationData.img";
			CStr ExistingDataDiskPath = BundleDirectory / "ExistingData.img";
			{
				CFile ExistingDataDisk;
				ExistingDataDisk.f_Open(ExistingDataDiskPath, EFileOpen_Write | EFileOpen_ShareAll);
				ExistingDataDisk.f_SetLength(1024 * 1024 * 1024);
			}

			CVirtualMachineConfig Config;
			Config.m_BundleDirectory = BundleDirectory;
			Config.m_MACAddress = "Invalid";
			Config.m_DataDisks.f_Insert().m_ImagePath = ExistingDataDiskPath;
			{
				auto &DataDisk = Config.m_DataDisks.f_Insert();
				DataDisk.m_ImagePath = DataDiskPath;
				DataDisk.m_SizeGB = 1;
			}

			TCActor<CVirtualMachineActor> Machine = fg_CreateVirtualMachine(EVirtualizationBackend_MacOSVirtualization, fg_Move(Config));
			auto AsyncDestroy = co_await fg_AsyncDestroy(Machine);

			auto Result = co_await Machine(&CVirtualMachineActor::f_Start).f_Timeout(g_Timeout, "Timed out starting the machine").f_Wrap();
			DMibExpect(Result.f_GetExceptionStr().f_Find("Invalid MAC address"), >=, 0);
			DMibExpectFalse(CFile::fs_FileExists(DataDiskPath));
			DMibExpectTrue(CFile::fs_FileExists(ExistingDataDiskPath));
		}

		{
			DMibTestPath("Invalid Device Identifier Creates No Image");

			CStr DataDiskPath = BundleDirectory / "InvalidIdentifierData.img";

			CVirtualMachineConfig Config;
			Config.m_BundleDirectory = BundleDirectory;
			auto &DataDisk = Config.m_DataDisks.f_Insert();
			DataDisk.m_ImagePath = DataDiskPath;
			DataDisk.m_SizeGB = 1;
			DataDisk.m_DeviceIdentifier = "LongerThanTwentyBytesIdentifier";

			TCActor<CVirtualMachineActor> Machine = fg_CreateVirtualMachine(EVirtualizationBackend_MacOSVirtualization, fg_Move(Config));
			auto AsyncDestroy = co_await fg_AsyncDestroy(Machine);

			auto Result = co_await Machine(&CVirtualMachineActor::f_Start).f_Timeout(g_Timeout, "Timed out starting the machine").f_Wrap();
			DMibExpectFalse((bool)Result);
			DMibExpectFalse(CFile::fs_FileExists(DataDiskPath));
		}

		{
			DMibTestPath("Boot");

			CVirtualMachineConfig Config;
			Config.m_BundleDirectory = BundleDirectory;

			TCActor<CVirtualMachineActor> Machine = fg_CreateVirtualMachine(EVirtualizationBackend_MacOSVirtualization, fg_Move(Config));
			auto AsyncDestroy = co_await fg_AsyncDestroy(Machine);

			co_await fg_StartRetryingAuxiliaryStorageLock(Machine, 300.0 * NMib::NTest::gc_TimeoutMultiplier);

			auto State = co_await Machine(&CVirtualMachineActor::f_GetState).f_Timeout(g_Timeout, "Timed out getting the guest state");
			DMibExpect(State, ==, EVirtualMachineState_Running);

			// The framework can report a running machine before the guest can respond to shutdown. Allow time for the grace period and a forced stop.
			co_await Machine(&CVirtualMachineActor::f_Stop).f_Timeout(120.0 * NMib::NTest::gc_TimeoutMultiplier, "Timed out stopping the guest");

			State = co_await Machine(&CVirtualMachineActor::f_GetState).f_Timeout(g_Timeout, "Timed out getting the guest state");
			DMibExpect(State, ==, EVirtualMachineState_Stopped);
		}

		co_return {};
	};
}

DMibTestRegister(CVirtualization_VirtualMachine_Tests, Malterlib::Virtualization);

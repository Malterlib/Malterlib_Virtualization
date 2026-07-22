// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include <Mib/Virtualization/VirtualMachine>
#include <Mib/Atomic/Atomic>
#include <Mib/Concurrency/AsyncDestroy>
#include <Mib/Concurrency/LogError>
#include <Mib/File/File>
#include <Mib/Process/Platform>
#include <Mib/Process/ProcessLaunchActor>

#ifdef DPlatformFamily_macOS
#	include <sys/sysctl.h>
#	include <sys/stat.h>
#	include <fcntl.h>
#	include <unistd.h>
#endif

using namespace NMib;
using namespace NMib::NConcurrency;
using namespace NMib::NContainer;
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

	// Accepts one or two hex digits per octet, since the DHCP leases file omits leading zeros
	bool fg_ParseMACOctets(ch8 const *_pStr, umint _Len, uint8 (&o_Octets)[6])
	{
		umint iOctet = 0;
		umint iChar = 0;
		while (iOctet < 6)
		{
			uint32 Value = 0;
			umint nDigits = 0;
			for (; iChar < _Len && nDigits < 2; ++iChar, ++nDigits)
			{
				ch8 Char = _pStr[iChar];
				if (Char >= '0' && Char <= '9')
					Value = Value * 16 + umint(Char - '0');
				else if (Char >= 'a' && Char <= 'f')
					Value = Value * 16 + umint(Char - 'a' + 10);
				else if (Char >= 'A' && Char <= 'F')
					Value = Value * 16 + umint(Char - 'A' + 10);
				else
					break;
			}

			if (!nDigits)
				return false;

			o_Octets[iOctet++] = uint8(Value);

			if (iOctet < 6)
			{
				if (iChar >= _Len || _pStr[iChar] != ':')
					return false;
				++iChar;
			}
		}

		return iOctet == 6 && iChar == _Len;
	}

	CStr fg_FindDHCPLease(CStr const &_MACAddress)
	{
		uint8 TargetOctets[6];
		if (!fg_ParseMACOctets(_MACAddress.f_GetStr(), _MACAddress.f_GetLen(), TargetOctets))
			return {};

		CStr const LeasesPath = "/var/db/dhcpd_leases";
		if (!CFile::fs_FileExists(LeasesPath))
			return {};

		CStr Contents = CFile::fs_ReadStringFromFile(LeasesPath);

		ch8 const *pContents = Contents.f_GetStr();
		umint Len = Contents.f_GetLen();

		CStr EntryIP;
		umint iLineStart = 0;
		for (umint iChar = 0; iChar <= Len; ++iChar)
		{
			if (iChar < Len && pContents[iChar] != '\n')
				continue;

			umint iStart = iLineStart;
			umint iEnd = iChar;
			iLineStart = iChar + 1;

			while (iStart < iEnd && (pContents[iStart] == ' ' || pContents[iStart] == '\t'))
				++iStart;
			while (iEnd > iStart && (pContents[iEnd - 1] == ' ' || pContents[iEnd - 1] == '\r'))
				--iEnd;

			CStr Line = Contents.f_Extract(iStart, iEnd - iStart);

			if (Line == "{")
			{
				EntryIP = {};
				continue;
			}

			if (Line.f_StartsWith("ip_address="))
			{
				EntryIP = Line.f_Extract(11, Line.f_GetLen() - 11);
				continue;
			}

			if (Line.f_StartsWith("hw_address=1,"))
			{
				CStr EntryMAC = Line.f_Extract(13, Line.f_GetLen() - 13);

				uint8 EntryOctets[6];
				if (!fg_ParseMACOctets(EntryMAC.f_GetStr(), EntryMAC.f_GetLen(), EntryOctets))
					continue;

				bool bMatch = true;
				for (umint iOctet = 0; iOctet < 6; ++iOctet)
				{
					if (EntryOctets[iOctet] != TargetOctets[iOctet])
						bMatch = false;
				}

				if (bMatch && !EntryIP.f_IsEmpty())
					return EntryIP;
			}
		}

		return {};
	}

	// The guest controls the final path component. Refuse symlinks and read at most 4096 bytes from a regular file. Return an error
	// description if the read fails.
	CStr fg_ReadGuestWrittenFile(CStr const &_Path)
	{
#ifdef DPlatformFamily_macOS
		int File = open(_Path.f_GetStr(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
		if (File < 0)
			return "<failed to open: {}>"_f << strerror(errno);

		auto CloseFile = g_OnScopeExit / [&]
			{
				if (close(File) != 0)
					DMibConErrOut("Failed to close {}: {}\n", _Path, strerror(errno));
			}
		;

		struct stat FileStat = {};
		if (fstat(File, &FileStat) != 0)
			return "<failed to stat: {}>"_f << strerror(errno);

		if (!S_ISREG(FileStat.st_mode))
			return "<not a regular file>";

		ch8 Buffer[4096];
		ssize_t nRead = read(File, Buffer, sizeof(Buffer));
		if (nRead < 0)
			return "<failed to read: {}>"_f << strerror(errno);

		return CStr(Buffer, umint(nRead));
#else
		return "<not supported on this platform>";
#endif
	}

	struct CGuestSSHOutputCaptureActor : public NProcess::CProcessLaunchActor
	{
		struct CState
		{
			static constexpr umint mc_MaxOutputSize = 1024 * 1024; // The guest controls how much output SSH produces.

			NThread::CMutual m_Lock;
			CStr m_Output;
		};

		CGuestSSHOutputCaptureActor(NStorage::TCSharedPointer<CState> const &_pState);

	protected:
		bool fp_WillFilterOutput() override;
		void fp_FilterOutput(NProcess::EProcessLaunchOutputType _OutputType, CStr &o_Output) override;

	private:
		NStorage::TCSharedPointer<CState> mp_pState;
	};

	CGuestSSHOutputCaptureActor::CGuestSSHOutputCaptureActor(NStorage::TCSharedPointer<CState> const &_pState)
		: mp_pState(_pState)
	{
	}

	bool CGuestSSHOutputCaptureActor::fp_WillFilterOutput()
	{
		return true;
	}

	void CGuestSSHOutputCaptureActor::fp_FilterOutput(NProcess::EProcessLaunchOutputType _OutputType, CStr &o_Output)
	{
		{
			DMibLock(mp_pState->m_Lock);
			umint OutputLength = mp_pState->m_Output.f_GetLen();
			if (OutputLength < CState::mc_MaxOutputSize)
				mp_pState->m_Output += o_Output.f_Extract(0, fg_Min(o_Output.f_GetLen(), CState::mc_MaxOutputSize - OutputLength));
		}

		o_Output.f_Clear();
	}

	struct CGuestSSHResult
	{
		uint32 m_ExitCode = 0;
		CStr m_Output;
	};

	struct CGuestSSHCallbackActor : public CActor
	{
	};

	constinit NAtomic::TCAtomic<umint> g_AskPassWriteSequence{0};

	TCFuture<CGuestSSHResult> fg_RunGuestSSH(TCActor<CActor> _CallbackActor, CStr _Target, CStr _Password, CStr _RemoteCommand, CStrIO _StdInData, fp64 _Timeout)
	{
		CStr AskPassPath = CFile::fs_GetProgramDirectory() / "TestVirtualization_AskPass.sh";
		{
			// Concurrent SSH commands share the helper. Replace it atomically so a command cannot read a partially written script.
			CStr TempAskPassPath = "{}.{}.{}.tmp"_f << AskPassPath << NProcess::NPlatform::fg_Process_GetCurrentUID() << g_AskPassWriteSequence.f_FetchAdd(1);
			auto BlockingActorCheckout = fg_BlockingActor();

			co_await
				(
					g_Dispatch(BlockingActorCheckout)
					/ [AskPassPath, TempAskPassPath]()
					{
						CFile::fs_WriteStringToFile
							(
								TempAskPassPath
								, "#!/bin/sh\n"
								"printf '%s\\n' \"$MALTERLIB_TEST_SSH_PASSWORD\"\n"
								, false
								, EFileAttrib_Executable
							)
						;
						CFile::fs_AtomicReplaceFile(TempAskPassPath, AskPassPath);
					}
					% "Failed to write the SSH ask pass helper"
				)
			;
			NTest::fg_TestAddCleanupPath(AskPassPath);
		}

		TCVector<CStr> Arguments = fg_CreateVector<CStr>
			(
				"-o"
				, "StrictHostKeyChecking=no"
				, "-o"
				, "UserKnownHostsFile=/dev/null"
				, "-o"
				, "GlobalKnownHostsFile=/dev/null"
				, "-o"
				, "ConnectTimeout=10"
				, "-o"
				, "NumberOfPasswordPrompts=1"
				, "-o"
				, "LogLevel=ERROR"
				// Disable forwarding requests from this invocation. Existing forwards can remain active on a reused SSH connection.
				, "-o"
				, "ForwardAgent=no"
				, "-o"
				, "ForwardX11=no"
				, "-o"
				, "ClearAllForwardings=yes"
				, _Target
				, _RemoteCommand
			)
		;

		NStorage::TCSharedPointer<CGuestSSHOutputCaptureActor::CState> pOutputState = fg_Construct();

		TCPromiseFuturePair<void> LaunchedPromise;
		TCPromiseFuturePair<uint32> ExitPromise;

		NProcess::CProcessLaunchActor::CLaunch Launch = NProcess::CProcessLaunchParams::fs_LaunchExecutable
			(
				"/usr/bin/ssh"
				, Arguments
				, CFile::fs_GetProgramDirectory()
				, [Launched = LaunchedPromise.m_Promise, Exited = ExitPromise.m_Promise](NProcess::CProcessLaunchStateChangeVariant const &_State, fp64 _TimeSinceStart)
				{
					switch (_State.f_GetTypeID())
					{
					case NProcess::EProcessLaunchState_Launched:
						if (!Launched.f_IsSet())
							Launched.f_SetResult();
						break;
					case NProcess::EProcessLaunchState_LaunchFailed:
						{
							auto &LaunchError = _State.f_Get<NProcess::EProcessLaunchState_LaunchFailed>();

							auto pException = DMibErrorInstance("Failed to launch SSH: {}"_f << LaunchError).f_ExceptionPointer();
							if (!Launched.f_IsSet())
								Launched.f_SetException(pException);
							if (!Exited.f_IsSet())
								Exited.f_SetException(pException);
						}
						break;
					case NProcess::EProcessLaunchState_Exited:
						{
							uint32 ExitCode = _State.f_Get<NProcess::EProcessLaunchState_Exited>();

							if (!Launched.f_IsSet())
								Launched.f_SetResult();
							if (!Exited.f_IsSet())
								Exited.f_SetResult(ExitCode);
						}
						break;
					}
				}
			)
		;

		// Line buffering can retain an arbitrarily long unterminated guest line before the capture limit is applied.
		Launch.m_bWholeLineOutput = false;

		auto &LaunchParams = Launch.m_Params;
		LaunchParams.m_Environment["SSH_ASKPASS"] = AskPassPath;
		LaunchParams.m_Environment["SSH_ASKPASS_REQUIRE"] = "force";
		LaunchParams.m_Environment["DISPLAY"] = ":0";
		LaunchParams.m_Environment["MALTERLIB_TEST_SSH_PASSWORD"] = _Password;
		LaunchParams.m_bMergeEnvironment = true;

		TCActor<NProcess::CProcessLaunchActor> LaunchActor = fg_ConstructActor<CGuestSSHOutputCaptureActor>(pOutputState);

		auto LaunchSubscription = co_await fg_TempCopy(LaunchActor)(&NProcess::CProcessLaunchActor::f_Launch, Launch, _CallbackActor).f_Wrap();
		if (!LaunchSubscription)
		{
			co_await fg_Move(LaunchActor).f_Destroy().f_Wrap() > fg_LogWarning("Malterlib/Virtualization", "Failed to destroy the SSH launch actor");
			co_return LaunchSubscription.f_GetException();
		}

		// Wait for the launcher to create the child's stdin pipe before sending input.
		auto LaunchedResult = co_await fg_Move(LaunchedPromise.m_Future).f_Timeout(30.0, "Timed out waiting for SSH to launch").f_Wrap();

		if (LaunchedResult && !_StdInData.f_IsEmpty())
		{
			co_await fg_TempCopy(LaunchActor)(&NProcess::CProcessLaunchActor::f_SendStdIn, fg_Move(_StdInData)).f_Wrap()
				> fg_LogWarning("Malterlib/Virtualization", "Failed to send SSH input")
			;
		}
		if (LaunchedResult)
			co_await fg_TempCopy(LaunchActor)(&NProcess::CProcessLaunchActor::f_CloseStdIn).f_Wrap() > fg_LogWarning("Malterlib/Virtualization", "Failed to close SSH input");

		auto ExitResult = co_await fg_Move(ExitPromise.m_Future).f_Timeout(_Timeout, "Timed out waiting for the SSH command").f_Wrap();

		co_await fg_Move(LaunchActor).f_Destroy().f_Wrap() > fg_LogWarning("Malterlib/Virtualization", "Failed to destroy the SSH launch actor");

		if (!LaunchedResult)
			co_return LaunchedResult.f_GetException();

		if (!ExitResult)
			co_return ExitResult.f_GetException();

		CGuestSSHResult Result;
		Result.m_ExitCode = *ExitResult;

		{
			DMibLock(pOutputState->m_Lock);
			Result.m_Output = fg_Move(pOutputState->m_Output);
		}

		co_return Result;
	}

	// Require both a successful exit and the marker in the command's output.
	TCFuture<bool> fg_GuestSSHPrints(TCActor<CActor> _CallbackActor, CStr _Target, CStr _Password, CStr _Command, CStr _Marker)
	{
		auto Result = co_await fg_RunGuestSSH(fg_Move(_CallbackActor), fg_Move(_Target), fg_Move(_Password), fg_Move(_Command), {}, 30.0).f_Wrap();

		co_return Result && Result->m_ExitCode == 0 && Result->m_Output.f_Find(_Marker) >= 0;
	}

	// Keep the output even when SSH exits with a nonzero status. If the launch or wait fails, log the error and return an empty string.
	TCFuture<CStr> fg_RunOwnershipExperiment(TCActor<CActor> _CallbackActor, CStr _Target, CStr _Password, bool _bAsRoot, CStr _Description, CStr _Command)
	{
		CStrIO PasswordInput;
		CStr RemoteCommand = _Command;

		if (_bAsRoot)
		{
			PasswordInput += _Password;
			PasswordInput += "\n";
			RemoteCommand = fg_Format("sudo -S -p '' sh -c '{}'", _Command);
		}

		auto Result = co_await fg_RunGuestSSH(fg_Move(_CallbackActor), fg_Move(_Target), fg_Move(_Password), fg_Move(RemoteCommand), fg_Move(PasswordInput), 60.0).f_Wrap();

		if (!Result)
		{
			DMibConOut("SharedFolderOwnership [{}] failed: {}\n", _Description, Result.f_GetExceptionStr());
			co_return {};
		}

		DMibConOut("SharedFolderOwnership [{}] exit {}: {}\n", _Description, Result->m_ExitCode, CStr(Result->m_Output.f_Trim()));

		co_return Result->m_Output;
	}

	// Skip the probe if mounting failed. Otherwise the command would read or write the guest's local directory at the mount point.
	TCFuture<CStr> fg_RunShareOwnershipExperiment(TCActor<CActor> _CallbackActor, CStr _Target, CStr _Password, bool _bShareMounted, bool _bAsRoot, CStr _Description, CStr _Command)
	{
		if (!_bShareMounted)
		{
			DMibConOut("SharedFolderOwnership [{}] skipped: the share is not mounted\n", _Description);
			co_return {};
		}

		co_return co_await fg_RunOwnershipExperiment(fg_Move(_CallbackActor), fg_Move(_Target), fg_Move(_Password), _bAsRoot, fg_Move(_Description), fg_Move(_Command));
	}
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

	DMibTestSuite("Shared Folder Ownership") -> TCFuture<void>
	{
		// Provisioning needs macOS 27 on the host and the guest, while the install suite's restore image can be older
		CStr RestoreImage = fg_GetSys()->f_GetEnvironmentVariable("MalterlibTestMacOSProvisioningRestoreImage");
		if (RestoreImage.f_IsEmpty())
			co_return {};

		if (!fg_IsVirtualizationBackendAvailable(EVirtualizationBackend_MacOSVirtualization))
			co_return {};

		CStr const User = "mibtest";
		CStr const Password = "mibtestpw1";
		CStr const MACAddress = "0a:6d:69:62:74:01";

		CStr BundleDirectory = CFile::fs_GetProgramDirectory() / "TestVirtualization_SharedFolderGuest";

		// An install cut short by the process exiting can leave a full size disk image, so only this marker shows that the install completed.
		// It names the restore image the guest was installed from, so that selecting another image installs that one
		CStr InstalledMarker = BundleDirectory / "TestInstallComplete";

		struct CCachedGuest
		{
			CStr m_RestoreImageIdentity;
			bool m_bInstalled = false;
		};

		CCachedGuest CachedGuest;
		{
			auto BlockingActorCheckout = fg_BlockingActor();

			CachedGuest = co_await
				(
					g_Dispatch(BlockingActorCheckout) / [BundleDirectory, InstalledMarker, RestoreImage]() -> CCachedGuest
					{
						CCachedGuest Result;
						Result.m_RestoreImageIdentity
							= "{}\n{}\n{}"_f
							<< CFile::fs_GetExpandedPath(RestoreImage)
							<< CFile::fs_GetFileSize(RestoreImage)
							<< NTime::CTimeConvert(CFile::fs_GetWriteTime(RestoreImage)).f_UnixSeconds()
						;
						Result.m_bInstalled = CFile::fs_FileExists(InstalledMarker) && CFile::fs_ReadStringFromFile(InstalledMarker, true) == Result.m_RestoreImageIdentity;

						if (!Result.m_bInstalled && CFile::fs_FileExists(BundleDirectory, EFileAttrib_Directory))
							CFile::fs_DeleteDirectoryRecursive(BundleDirectory, true);

						return Result;
					}
				)
			;
		}

		if (!CachedGuest.m_bInstalled)
		{
			DMibTestPath("Install");

			CMacOSVMImageCreateParams Params;
			Params.m_BundleDirectory = BundleDirectory;
			Params.m_RestoreImagePath = RestoreImage;
			Params.m_DiskSizeGB = 48;

			co_await fg_CreateMacOSVMImage(fg_Move(Params)).f_Timeout(g_InstallTimeout, "Timed out installing the guest");

			auto BlockingActorCheckout = fg_BlockingActor();

			co_await
				(
					g_Dispatch(BlockingActorCheckout) / [InstalledMarker, RestoreImageIdentity = CachedGuest.m_RestoreImageIdentity]()
					{
						CFile::fs_WriteStringToFile(InstalledMarker, RestoreImageIdentity, false);
					}
				)
			;
		}

		CStr ShareA = CFile::fs_GetProgramDirectory() / "TestVirtualization_ShareA";
		CStr ShareB = CFile::fs_GetProgramDirectory() / "TestVirtualization_ShareB";
		{
			auto BlockingActorCheckout = fg_BlockingActor();

			co_await
				(
					g_Dispatch(BlockingActorCheckout) / [ShareA, ShareB]()
					{
						// Remove files left by earlier runs so a stale file cannot satisfy a read check.
						for (auto &Share : {ShareA, ShareB})
						{
							if (CFile::fs_FileExists(Share, EFileAttrib_Directory))
								CFile::fs_DeleteDirectoryRecursive(Share);
						}

						CFile::fs_CreateDirectory(ShareA);
						CFile::fs_CreateDirectory(ShareB);
						CFile::fs_WriteStringToFile(ShareA / "marker.txt", "share-a", false);
						CFile::fs_WriteStringToFile(ShareB / "marker.txt", "share-b", false);
					}
				)
			;
			NTest::fg_TestAddCleanupPath(ShareA);
			NTest::fg_TestAddCleanupPath(ShareB);
		}

		CVirtualMachineConfig Config;
		Config.m_BundleDirectory = BundleDirectory;
		Config.m_MACAddress = MACAddress;
		Config.m_SharedFolders["MibShareA"] = ShareA;
		Config.m_SharedFolders["MibShareB"] = ShareB;

		Config.m_bGraphics = true;

		Config.m_Provisioning.m_Username = User;
		Config.m_Provisioning.m_Password = Password;
		Config.m_Provisioning.m_bAutoLogin = true;
		Config.m_Provisioning.m_bEnableRemoteLogin = true;

		TCActor<CVirtualMachineActor> Machine = fg_CreateVirtualMachine(EVirtualizationBackend_MacOSVirtualization, fg_Move(Config));
		auto MachineDestroy = co_await fg_AsyncDestroy(Machine);

		TCActor<CActor> CallbackActor = fg_ConstructActor<CGuestSSHCallbackActor>();
		auto CallbackDestroy = co_await fg_AsyncDestroy(CallbackActor);

		{
			DMibTestPath("Boot");

			co_await fg_StartRetryingAuxiliaryStorageLock(Machine, 600.0 * NMib::NTest::gc_TimeoutMultiplier);
		}

		CStr Target;

		{
			DMibTestPath("Reach Guest");

			// The first boot provisions the guest before SSH accepts connections
			bool bReady = false;
			for (umint Attempt = 0; Attempt < 240 && !bReady; ++Attempt)
			{
				if (Attempt)
					co_await fg_Timeout(5.0);

				CStr GuestIP;
				{
					auto BlockingActorCheckout = fg_BlockingActor();

					GuestIP = co_await
						(
							g_Dispatch(BlockingActorCheckout) / [MACAddress]()
							{
								return fg_FindDHCPLease(MACAddress);
							}
						)
					;
				}

				if (GuestIP.f_IsEmpty())
					continue;

				Target = fg_Format("{}@{}", User, GuestIP);

				auto Result = co_await fg_RunGuestSSH(CallbackActor, Target, Password, "echo MibReady", {}, 30.0).f_Wrap();
				if (Result && Result->m_ExitCode == 0 && Result->m_Output.f_Find("MibReady") >= 0)
					bReady = true;
			}

			DMibExpectTrue(bReady);
			if (!bReady)
				co_return {};
		}

		{
			DMibTestPath("Console Login");

			// SSH can accept connections before automatic login assigns the provisioned user to the console.
			CStr ConsoleUserCommand = "[ \"$(stat -f %Su /dev/console)\" = {} ] && echo MibConsoleUser"_f << User;
			bool bConsoleUser = co_await fg_PollUntil
				(
					[=]
					{
						return fg_GuestSSHPrints(CallbackActor, Target, Password, ConsoleUserCommand, "MibConsoleUser");
					}
					, 600.0 * NMib::NTest::gc_TimeoutMultiplier
				)
			;

			DMibExpectTrue(bConsoleUser);
			if (!bConsoleUser)
				co_return {};
		}

		{
			DMibTestPath("Ownership Matrix");

			// Check both mounts and verify that root reads the marker on share A. On the host, verify the file the second user writes to share B. Log the
			// remaining probes without assuming which users have access.
			CStr MountAOutput = co_await fg_RunOwnershipExperiment
				(
					CallbackActor
					, Target
					, Password
					, true
					, "root mounts share A"
					, "umount /opt/mibta 2>/dev/null; mkdir -p /opt/mibta; /sbin/mount_virtiofs MibShareA /opt/mibta; echo MOUNT_ROOT=$?"
				)
			;
			bool bShareAMounted = MountAOutput.f_Find("MOUNT_ROOT=0") >= 0;
			DMibExpectTrue(bShareAMounted);

			CStr RootReadAOutput = co_await fg_RunShareOwnershipExperiment
				(
					CallbackActor
					, Target
					, Password
					, bShareAMounted
					, true
					, "root access to root mount"
					, "ls /opt/mibta >/dev/null 2>&1; echo ROOT_LS=$?; cat /opt/mibta/marker.txt 2>/dev/null; echo ROOT_READ=$?"
				)
			;
			DMibExpect(RootReadAOutput.f_Find("share-a"), >=, 0);
			DMibExpect(RootReadAOutput.f_Find("ROOT_READ=0"), >=, 0);

			co_await fg_RunShareOwnershipExperiment
				(
					CallbackActor
					, Target
					, Password
					, bShareAMounted
					, false
					, "console user access to root mount"
					, "ls /opt/mibta >/dev/null 2>&1; echo CONSOLE_LS=$?; cat /opt/mibta/marker.txt 2>/dev/null; echo CONSOLE_READ=$?"
				)
			;
			co_await fg_RunOwnershipExperiment
				(
					CallbackActor
					, Target
					, Password
					, true
					, "create second user"
					, "sysadminctl -addUser mibuser2 -password mibpw2 >/dev/null 2>&1; echo ADDUSER=$?; id mibuser2; echo ID=$?"
				)
			;
			CStr MountBOutput = co_await fg_RunOwnershipExperiment
				(
					CallbackActor
					, Target
					, Password
					, true
					, "second user without a console session mounts share B"
					, "umount /opt/mibtb 2>/dev/null; mkdir -p /opt/mibtb; chown mibuser2 /opt/mibtb; sudo -u mibuser2 /sbin/mount_virtiofs MibShareB /opt/mibtb; echo MOUNT_USER=$?"
				)
			;
			bool bShareBMounted = MountBOutput.f_Find("MOUNT_USER=0") >= 0;
			DMibExpectTrue(bShareBMounted);

			co_await fg_RunShareOwnershipExperiment
				(
					CallbackActor
					, Target
					, Password
					, bShareBMounted
					, true
					, "second user access to own mount"
					, "sudo -u mibuser2 ls /opt/mibtb >/dev/null 2>&1; echo OWNER_LS=$?; sudo -u mibuser2 cat /opt/mibtb/marker.txt 2>/dev/null; echo OWNER_READ=$?"
				)
			;
			co_await fg_RunShareOwnershipExperiment
				(
					CallbackActor
					, Target
					, Password
					, bShareBMounted
					, false
					, "console user access to second user mount"
					, "ls /opt/mibtb >/dev/null 2>&1; echo CONSOLE_B_LS=$?"
				)
			;
			co_await fg_RunShareOwnershipExperiment
				(
					CallbackActor
					, Target
					, Password
					, bShareBMounted
					, true
					, "root access to second user mount"
					, "ls /opt/mibtb >/dev/null 2>&1; echo ROOT_B_LS=$?"
				)
			;
			co_await fg_RunShareOwnershipExperiment
				(
					CallbackActor
					, Target
					, Password
					, bShareBMounted
					, true
					, "second user write to own mount"
					, "sudo -u mibuser2 sh -c \"echo from-mibuser2 > /opt/mibtb/write-test.txt\"; echo OWNER_WRITE=$?"
				)
			;
			co_await fg_RunShareOwnershipExperiment
				(
					CallbackActor
					, Target
					, Password
					, bShareAMounted
					, true
					, "root write to root mount"
					, "mkdir /opt/mibta/root-dir 2>/dev/null; echo ROOT_MKDIR=$?; echo from-root > /opt/mibta/root-write.txt 2>/dev/null; echo ROOT_WRITE=$?"
				)
			;
			co_await fg_RunShareOwnershipExperiment
				(
					CallbackActor
					, Target
					, Password
					, bShareAMounted
					, false
					, "console user write to root mount"
					, "mkdir /opt/mibta/console-dir 2>/dev/null; echo CONSOLE_MKDIR=$?; echo from-console > /opt/mibta/console-write.txt 2>/dev/null; echo CONSOLE_WRITE=$?"
				)
			;
			co_await fg_RunShareOwnershipExperiment
				(
					CallbackActor
					, Target
					, Password
					, bShareBMounted
					, true
					, "root write to second user mount"
					, "mkdir /opt/mibtb/root-dir 2>/dev/null; echo ROOT_B_MKDIR=$?; echo from-root > /opt/mibtb/root-write.txt 2>/dev/null; echo ROOT_B_WRITE=$?"
				)
			;
			co_await fg_RunShareOwnershipExperiment
				(
					CallbackActor
					, Target
					, Password
					, bShareBMounted
					, false
					, "console user write to second user mount"
					, "mkdir /opt/mibtb/console-dir 2>/dev/null; echo CONSOLE_B_MKDIR=$?; echo from-console > /opt/mibtb/console-write.txt 2>/dev/null; echo CONSOLE_B_WRITE=$?"
				)
			;
			co_await fg_RunShareOwnershipExperiment
				(
					CallbackActor
					, Target
					, Password
					, bShareBMounted
					, true
					, "second user mkdir in own mount"
					, "sudo -u mibuser2 mkdir /opt/mibtb/owner-dir 2>/dev/null; echo OWNER_MKDIR=$?"
				)
			;
		}

		{
			DMibTestPath("Host Side Written File");

			CStr WriteTest;
			{
				auto BlockingActorCheckout = fg_BlockingActor();

				WriteTest = co_await
					(
						g_Dispatch(BlockingActorCheckout) / [ShareB]() -> CStr
						{
							return fg_ReadGuestWrittenFile(ShareB / "write-test.txt");
						}
					)
				;
			}

			DMibExpect(CStr(WriteTest.f_Trim()), ==, "from-mibuser2");
		}

		{
			DMibTestPath("Stop");

			co_await Machine(&CVirtualMachineActor::f_Stop).f_Timeout(120.0 * NMib::NTest::gc_TimeoutMultiplier, "Timed out stopping the guest");
		}

		co_return {};
	};
}

DMibTestRegister(CVirtualization_VirtualMachine_Tests, Malterlib::Virtualization);

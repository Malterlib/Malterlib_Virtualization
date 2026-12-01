// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include <Mib/Virtualization/VirtualMachine>
#include <Mib/Atomic/Atomic>
#include <Mib/Concurrency/AsyncDestroy>
#include <Mib/Concurrency/LogError>
#include <Mib/File/File>
#include <Mib/Process/ProcessLaunchActor>

#ifdef DPlatformFamily_macOS
#	include <sys/sysctl.h>
#	include <sys/socket.h>
#	include <sys/stat.h>
#	include <sys/un.h>
#	include <arpa/inet.h>
#	include <net/if.h>
#	include <netinet/in.h>
#	include <fcntl.h>
#	include <ifaddrs.h>
#	include <poll.h>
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
	fp64 g_InstallTimeout = 1200.0 * NMib::NTest::gc_TimeoutMultiplier; // A full install takes several minutes. The test timeout multiplier scales the installation deadline.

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

	// Virtualization.framework can hold the auxiliary storage lock for a few seconds after installation.
	TCFuture<void> fg_StartRetryingAuxiliaryStorageLock(TCActor<CVirtualMachineActor> _Machine, fp64 _Timeout)
	{
		for (umint iAttempt = 0;; ++iAttempt)
		{
			auto Result = co_await _Machine(&CVirtualMachineActor::f_Start).f_Timeout(_Timeout, "Timed out starting the guest").f_Wrap();
			if (Result)
				co_return {};

			if (iAttempt == 11 || Result.f_GetExceptionStr().f_Find("auxiliary storage") < 0)
				co_return Result.f_GetException();

			co_await fg_Timeout(5.0);
		}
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

	// The guest controls the final path component. Open it without following a symlink and read only a bounded prefix of a regular file.
	// On failure, return a description in place of the file contents.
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
			static constexpr umint mc_MaxOutputSize = 1024 * 1024; // Caps the guest-controlled SSH output accumulated in m_Output.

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

	TCFuture<CGuestSSHResult> fg_RunGuestSSH(TCActor<CActor> _CallbackActor, CStr _Target, CStr _Password, CStr _RemoteCommand, CStrIO _StdInData, fp64 _Timeout)
	{
		CStr AskPassPath = CFile::fs_GetProgramDirectory() / "TestVirtualization_AskPass.sh";
		{
			auto BlockingActorCheckout = fg_BlockingActor();

			co_await
				(
					g_Dispatch(BlockingActorCheckout)
					/ [AskPassPath]()
					{
						CFile::fs_WriteStringToFile
							(
								AskPassPath
								, "#!/bin/sh\n"
								"printf '%s\\n' \"$MALTERLIB_TEST_SSH_PASSWORD\"\n"
								, false
								, EFileAttrib_Executable
							)
						;
					}
					% "Failed to write the SSH ask pass helper"
				)
			;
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
				// SSH must forbid agent and display forwarding even if the user's SSH configuration enables them.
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

		// The POSIX launcher drops input sent before it creates the child’s stdin pipe.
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

	// Returns SSH output even for a nonzero exit status. Returns an empty string if fg_RunGuestSSH fails.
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

	// Without a successful mount, the probe would operate on the guest’s local mount-point directory.
	TCFuture<void> fg_RunShareOwnershipExperiment(TCActor<CActor> _CallbackActor, CStr _Target, CStr _Password, bool _bShareMounted, bool _bAsRoot, CStr _Description, CStr _Command)
	{
		if (!_bShareMounted)
		{
			DMibConOut("SharedFolderOwnership [{}] skipped: the share is not mounted\n", _Description);
			co_return {};
		}

		co_await fg_RunOwnershipExperiment(fg_Move(_CallbackActor), fg_Move(_Target), fg_Move(_Password), _bAsRoot, fg_Move(_Description), fg_Move(_Command));

		co_return {};
	}

	CStr fg_CachedGuestMarker(CStr const &_BundleDirectory)
	{
		return _BundleDirectory / "TestInstallComplete";
	}

	CStr fg_RestoreImageIdentity(CStr const &_RestoreImage)
	{
		return "{}\n"
			"{}\n"
			"{}"_f
			<< CFile::fs_GetExpandedPath(_RestoreImage)
			<< CFile::fs_GetFileSize(_RestoreImage)
			<< NTime::CTimeConvert(CFile::fs_GetWriteTime(_RestoreImage)).f_UnixSeconds()
		;
	}

	// Returns whether the install marker matches the recorded identity of _RestoreImage. Deletes an existing bundle directory if the marker is missing or differs.
	TCFuture<bool> fg_IsCachedGuestInstalled(CStr _BundleDirectory, CStr _RestoreImage)
	{
		auto BlockingActorCheckout = fg_BlockingActor();

		co_return co_await
			(
				g_Dispatch(BlockingActorCheckout) / [_BundleDirectory, _RestoreImage]() -> bool
				{
					CStr InstalledMarker = fg_CachedGuestMarker(_BundleDirectory);
					bool bInstalled = CFile::fs_FileExists(InstalledMarker) && CFile::fs_ReadStringFromFile(InstalledMarker, true) == fg_RestoreImageIdentity(_RestoreImage);

					if (!bInstalled && CFile::fs_FileExists(_BundleDirectory, EFileAttrib_Directory))
						CFile::fs_DeleteDirectoryRecursive(_BundleDirectory, true);

					return bInstalled;
				}
			)
		;
	}

	TCFuture<void> fg_InstallCachedGuest(CStr _BundleDirectory, CStr _RestoreImage)
	{
		CMacOSVMImageCreateParams Params;
		Params.m_BundleDirectory = _BundleDirectory;
		Params.m_RestoreImagePath = _RestoreImage;
		Params.m_DiskSizeGB = 48;

		co_await fg_CreateMacOSVMImage(fg_Move(Params)).f_Timeout(g_InstallTimeout, "Timed out installing the guest");

		auto BlockingActorCheckout = fg_BlockingActor();

		co_await
			(
				g_Dispatch(BlockingActorCheckout) / [_BundleDirectory, _RestoreImage]()
				{
					// An interrupted install can leave a full-size disk image. Write the marker only after installation succeeds.
					// Record the restore image’s expanded path, size and modification time in whole Unix seconds.
					// A change in the recorded values invalidates the cached bundle.
					CFile::fs_WriteStringToFile(fg_CachedGuestMarker(_BundleDirectory), fg_RestoreImageIdentity(_RestoreImage), false);
				}
			)
		;

		co_return {};
	}

	// A successful probe confirms that the target account can run a command over SSH.
	TCFuture<bool> fg_WaitForGuestSSH(TCActor<CActor> _CallbackActor, CStr _Target, CStr _Password)
	{
		for (umint Attempt = 0; Attempt < 240; ++Attempt)
		{
			if (Attempt)
				co_await fg_Timeout(5.0);

			auto Result = co_await fg_RunGuestSSH(_CallbackActor, _Target, _Password, "echo MibReady", {}, 30.0).f_Wrap();
			if (Result && Result->m_ExitCode == 0 && Result->m_Output.f_Find("MibReady") >= 0)
				co_return true;
		}

		co_return false;
	}

#ifdef DPlatformFamily_macOS
	struct CTestListenSocket
	{
		CTestListenSocket() = default;
		CTestListenSocket(CTestListenSocket const &_Other) = delete;
		~CTestListenSocket();

		CTestListenSocket &operator = (CTestListenSocket const &_Other) = delete;

		CStr m_UnixPath; // The destructor unlinks this path when it closes the listener.
		int m_File = -1;
		uint16 m_Port = 0;
	};

	CTestListenSocket::~CTestListenSocket()
	{
		if (m_File >= 0 && close(m_File) != 0)
			DMibConErrOut("Failed to close a test listen socket: {}\n", strerror(errno));

		if (!m_UnixPath.f_IsEmpty() && unlink(m_UnixPath.f_GetStr()) != 0)
			DMibConErrOut("Failed to remove the test socket {}: {}\n", m_UnixPath, strerror(errno));
	}

	// Bind the IPv4 wildcard address to listen on all host IPv4 addresses, including the host end of each VM network.
	void fg_ListenOnAllInterfaces(CTestListenSocket &o_Socket)
	{
		o_Socket.m_File = socket(AF_INET, SOCK_STREAM, 0);
		if (o_Socket.m_File < 0)
			DMibError("Failed to create a TCP socket: {}"_f << strerror(errno));

		sockaddr_in Address = {};
		Address.sin_len = sizeof(Address);
		Address.sin_family = AF_INET;
		Address.sin_addr.s_addr = htonl(INADDR_ANY);

		socklen_t AddressSize = sizeof(Address);
		if
		(
			bind(o_Socket.m_File, (sockaddr const *)&Address, sizeof(Address)) != 0
			|| listen(o_Socket.m_File, 16) != 0
			|| getsockname(o_Socket.m_File, (sockaddr *)&Address, &AddressSize) != 0
		)
		{
			DMibError("Failed to listen on the wildcard address: {}"_f << strerror(errno));
		}

		o_Socket.m_Port = ntohs(Address.sin_port);
	}

	void fg_ListenOnUnixSocket(CTestListenSocket &o_Socket, CStr const &_Path)
	{
		sockaddr_un Address = {};
		if (_Path.f_GetLen() >= sizeof(Address.sun_path))
			DMibError("Socket path '{}' is too long"_f << _Path);

		Address.sun_len = sizeof(Address);
		Address.sun_family = AF_UNIX;
		memcpy(Address.sun_path, _Path.f_GetStr(), _Path.f_GetLen());

		if (CFile::fs_FileExists(_Path, EFileAttrib_File | EFileAttrib_Link))
			CFile::fs_DeleteFile(_Path);

		o_Socket.m_File = socket(AF_UNIX, SOCK_STREAM, 0);
		if (o_Socket.m_File < 0)
			DMibError("Failed to create a unix socket: {}"_f << strerror(errno));

		if (bind(o_Socket.m_File, (sockaddr const *)&Address, sizeof(Address)) != 0)
			DMibError("Failed to bind '{}': {}"_f << _Path << strerror(errno));

		o_Socket.m_UnixPath = _Path;

		if (listen(o_Socket.m_File, 16) != 0)
			DMibError("Failed to listen on '{}': {}"_f << _Path << strerror(errno));
	}

	// Polls the listener for readiness for up to _TimeoutMilliseconds and polls for read readiness for up to 30 seconds before the first read.
	// Adds the prefix "pong:" to the received data when replying.
	// Returns the received data or a description of the failure.
	CStr fg_AnswerOneConnection(int _ListenFile, int _TimeoutMilliseconds)
	{
		pollfd ListenPoll = {_ListenFile, POLLIN, 0};
		if (poll(&ListenPoll, 1, _TimeoutMilliseconds) <= 0)
			return "<no connection>";

		int File = accept(_ListenFile, nullptr, nullptr);
		if (File < 0)
			return "<failed to accept: {}>"_f << strerror(errno);

		auto CloseFile = g_OnScopeExit / [&]
			{
				if (close(File) != 0)
					DMibConErrOut("Failed to close a test connection: {}\n", strerror(errno));
			}
		;

		pollfd ReadPoll = {File, POLLIN, 0};
		if (poll(&ReadPoll, 1, 30000) <= 0)
			return "<no data>";

		ch8 Buffer[256];
		ssize_t nRead = read(File, Buffer, sizeof(Buffer));
		if (nRead <= 0)
			return "<failed to read>";

		CStr Received(Buffer, umint(nRead));
		CStr Reply = "pong:" + Received;
		if (write(File, Reply.f_GetStr(), Reply.f_GetLen()) != ssize_t(Reply.f_GetLen()))
			return "<failed to answer: {}>"_f << strerror(errno);

		return Received;
	}

	// Accepts up to _nConnections, polling for readiness for up to _TimeoutMilliseconds before each blocking accept.
	// The caller closes the returned descriptors.
	TCVector<int> fg_AcceptConnections(int _ListenFile, umint _nConnections, int _TimeoutMilliseconds)
	{
		TCVector<int> Files;
		while (Files.f_GetLen() < _nConnections)
		{
			pollfd ListenPoll = {_ListenFile, POLLIN, 0};
			if (poll(&ListenPoll, 1, _TimeoutMilliseconds) <= 0)
				break;

			int File = accept(_ListenFile, nullptr, nullptr);
			if (File < 0)
				break;

			Files.f_Insert(File);
		}

		return Files;
	}

	// Polls the listener for readiness for up to _TimeoutMilliseconds before accepting. Polls for read readiness for up to 30 seconds
	// at a time until the peer ends its writes.
	// The caller closes the returned descriptor. Returns -1 on failure.
	int fg_AcceptUntilPeerEnds(int _ListenFile, int _TimeoutMilliseconds)
	{
		pollfd ListenPoll = {_ListenFile, POLLIN, 0};
		if (poll(&ListenPoll, 1, _TimeoutMilliseconds) <= 0)
			return -1;

		int File = accept(_ListenFile, nullptr, nullptr);
		if (File < 0)
			return -1;

		for (;;)
		{
			ch8 Buffer[256];
			pollfd ReadPoll = {File, POLLIN, 0};
			ssize_t nRead = poll(&ReadPoll, 1, 30000) > 0 ? read(File, Buffer, sizeof(Buffer)) : -1;
			if (nRead == 0)
				return File;

			if (nRead < 0)
			{
				if (close(File) != 0)
					DMibConErrOut("Failed to close a test connection: {}\n", strerror(errno));

				return -1;
			}
		}
	}

	// Checks for a hangup before each 100 ms sleep until accumulated nominal sleep time reaches _TimeoutMilliseconds.
	// Write-only polling reports a hangup after the peer closes the connection. A write shutdown alone leaves the peer open.
	bool fg_WaitForPeerClose(int _File, int _TimeoutMilliseconds)
	{
		for (int Waited = 0; Waited < _TimeoutMilliseconds; Waited += 100)
		{
			pollfd WritePoll = {_File, POLLOUT, 0};
			if (poll(&WritePoll, 1, 0) > 0 && (WritePoll.revents & POLLHUP))
				return true;

			usleep(100000);
		}

		return false;
	}

	struct CThroughput
	{
		CStr f_Format() const;

		CStr m_Error; // An empty string indicates a complete transfer.
		uint64 m_nBytes = 0;
		fp64 m_Seconds = 0.0;
	};

	CStr CThroughput::f_Format() const
	{
		CStr Result = "{} MiB in {fe2} s, {fe1} MiB/s"_f << (m_nBytes / (1024 * 1024)) << m_Seconds << (m_Seconds > 0.0 ? fp64(m_nBytes) / (1024.0 * 1024.0) / m_Seconds : 0.0);

		if (!m_Error.f_IsEmpty())
			Result += " ({})"_f << m_Error;

		return Result;
	}

	// Writes _nBytes. The 30-second timeout bounds each readiness poll. A blocking write can extend the wait.
	// Returns false if polling fails or times out, or if a write fails without retry.
	bool fg_WriteBytes(int _File, uint64 _nBytes)
	{
		TCVector<uint8> Buffer;
		Buffer.f_SetLen(1024 * 1024);
		NMemory::fg_MemClear(Buffer.f_GetArray(), Buffer.f_GetLen());

		for (uint64 nWritten = 0; nWritten < _nBytes;)
		{
			pollfd WritePoll = {_File, POLLOUT, 0};
			if (poll(&WritePoll, 1, 30000) <= 0)
				return false;

			ssize_t nSent = write(_File, Buffer.f_GetArray(), umint(fg_Min(_nBytes - nWritten, uint64(Buffer.f_GetLen()))));
			if (nSent < 0)
			{
				if (errno == EINTR || errno == EAGAIN)
					continue;

				return false;
			}

			nWritten += uint64(nSent);
		}

		return true;
	}

	// Reads until EOF or _nMaxBytes, with a 30-second timeout for each readiness poll. Returns the bytes read even on failure.
	// Starts o_Stopwatch on the first byte if it has not started. Sets o_Error if a poll fails or times out, or a read fails without retry.
	uint64 fg_ReadUntilEnd(int _File, uint64 _nMaxBytes, NTime::CStopwatch &o_Stopwatch, CStr &o_Error)
	{
		TCVector<uint8> Buffer;
		Buffer.f_SetLen(1024 * 1024);

		uint64 nRead = 0;
		while (nRead < _nMaxBytes)
		{
			pollfd ReadPoll = {_File, POLLIN, 0};
			if (poll(&ReadPoll, 1, 30000) <= 0)
			{
				o_Error = "timed out reading";
				break;
			}

			ssize_t nReceived = read(_File, Buffer.f_GetArray(), umint(fg_Min(_nMaxBytes - nRead, uint64(Buffer.f_GetLen()))));
			if (nReceived < 0)
			{
				if (errno == EINTR || errno == EAGAIN)
					continue;

				o_Error = "failed to read: {}"_f << strerror(errno);
				break;
			}

			if (nReceived == 0)
				break;

			if (!o_Stopwatch.f_IsValid())
				o_Stopwatch.f_Start();

			nRead += uint64(nReceived);
		}

		return nRead;
	}

	// Polls the listener for readiness for up to _TimeoutMilliseconds before a blocking accept. A successful transfer ends at EOF after
	// exactly _nBytes. Timing starts at the first positive read. An empty transfer reports zero seconds.
	// Reading one extra byte detects excess data without waiting for EOF.
	CThroughput fg_MeasureReceiveFromAccepted(int _ListenFile, uint64 _nBytes, int _TimeoutMilliseconds)
	{
		CThroughput Result;

		pollfd ListenPoll = {_ListenFile, POLLIN, 0};
		if (poll(&ListenPoll, 1, _TimeoutMilliseconds) <= 0)
		{
			Result.m_Error = "no connection";
			return Result;
		}

		int File = accept(_ListenFile, nullptr, nullptr);
		if (File < 0)
		{
			Result.m_Error = "failed to accept: {}"_f << strerror(errno);
			return Result;
		}

		auto CloseFile = g_OnScopeExit / [&]
			{
				if (close(File) != 0)
					DMibConErrOut("Failed to close a test connection: {}\n", strerror(errno));
			}
		;

		NTime::CStopwatch Stopwatch;
		Result.m_nBytes = fg_ReadUntilEnd(File, _nBytes + 1, Stopwatch, Result.m_Error);
		Result.m_Seconds = Stopwatch.f_IsValid() ? Stopwatch.f_GetTime() : 0.0;

		if (Result.m_Error.f_IsEmpty() && Result.m_nBytes != _nBytes)
			Result.m_Error = "received {} bytes"_f << Result.m_nBytes;

		return Result;
	}

	// Polls for listener readiness for up to _TimeoutMilliseconds before accepting a connection and writing _nBytes. Expects DONE= followed by _nBytes.
	// The reply read can end at EOF, a read error or the reply buffer limit.
	// Measures from just after accept until the reply read finishes.
	CThroughput fg_MeasureSendToAccepted(int _ListenFile, uint64 _nBytes, int _TimeoutMilliseconds)
	{
		CThroughput Result;

		pollfd ListenPoll = {_ListenFile, POLLIN, 0};
		if (poll(&ListenPoll, 1, _TimeoutMilliseconds) <= 0)
		{
			Result.m_Error = "no connection";
			return Result;
		}

		int File = accept(_ListenFile, nullptr, nullptr);
		if (File < 0)
		{
			Result.m_Error = "failed to accept: {}"_f << strerror(errno);
			return Result;
		}

		auto CloseFile = g_OnScopeExit / [&]
			{
				if (close(File) != 0)
					DMibConErrOut("Failed to close a test connection: {}\n", strerror(errno));
			}
		;

		NTime::CStopwatch Stopwatch(true);

		if (!fg_WriteBytes(File, _nBytes))
		{
			Result.m_Error = "failed to write: {}"_f << strerror(errno);
			return Result;
		}

		Result.m_nBytes = _nBytes;

		ch8 Reply[64];
		umint nReply = 0;
		for (;;)
		{
			pollfd ReadPoll = {File, POLLIN, 0};
			if (poll(&ReadPoll, 1, 30000) <= 0)
			{
				Result.m_Error = "timed out waiting for the answer";
				return Result;
			}

			ssize_t nReceived = read(File, Reply + nReply, sizeof(Reply) - 1 - nReply);
			if (nReceived <= 0)
				break;

			nReply += umint(nReceived);
			if (nReply == sizeof(Reply) - 1)
				break;
		}

		Result.m_Seconds = Stopwatch.f_GetTime();

		CStr Answer(Reply, nReply);
		if (Answer != CStr("DONE={}"_f << _nBytes))
			Result.m_Error = "answered '{}'"_f << Answer;

		return Result;
	}

	// Retries failed connects to allow the guest listener to start. The 30-second budget covers sleeps only and blocking connects can
	// extend the wait. The caller closes the returned descriptor. Returns -1 on failure.
	int fg_ConnectTCP(CStr const &_Address, uint16 _Port)
	{
		sockaddr_in Address = {};
		Address.sin_len = sizeof(Address);
		Address.sin_family = AF_INET;
		Address.sin_port = htons(_Port);
		if (inet_pton(AF_INET, _Address.f_GetStr(), &Address.sin_addr) != 1)
			return -1;

		for (umint iAttempt = 0; iAttempt < 300; ++iAttempt)
		{
			int File = socket(AF_INET, SOCK_STREAM, 0);
			if (File < 0)
				return -1;

			if (connect(File, (sockaddr const *)&Address, sizeof(Address)) == 0)
				return File;

			if (close(File) != 0)
				DMibConErrOut("Failed to close a test connection: {}\n", strerror(errno));

			usleep(100000);
		}

		return -1;
	}

	// Times from a successful connect through the write and the reply read. Success requires writing _nBytes, shutting down the local
	// write side and receiving EOF without reply data.
	CThroughput fg_MeasureSendToGuest(CStr const &_Address, uint16 _Port, uint64 _nBytes)
	{
		CThroughput Result;

		int File = fg_ConnectTCP(_Address, _Port);
		if (File < 0)
		{
			Result.m_Error = "failed to connect";
			return Result;
		}

		auto CloseFile = g_OnScopeExit / [&]
			{
				if (close(File) != 0)
					DMibConErrOut("Failed to close a test connection: {}\n", strerror(errno));
			}
		;

		NTime::CStopwatch Stopwatch(true);

		if (!fg_WriteBytes(File, _nBytes) || shutdown(File, SHUT_WR) != 0)
		{
			Result.m_Error = "failed to write: {}"_f << strerror(errno);
			return Result;
		}

		Result.m_nBytes = _nBytes;

		NTime::CStopwatch ReadStopwatch;
		if (fg_ReadUntilEnd(File, 1, ReadStopwatch, Result.m_Error) != 0)
			Result.m_Error = "the guest answered";

		Result.m_Seconds = Stopwatch.f_GetTime();

		return Result;
	}

	// The guest must send exactly _nBytes and then end its writes. A nonempty successful receive is timed from the first positive read to EOF.
	// An empty transfer reports zero seconds. Reading one extra byte detects excess data without waiting for EOF.
	CThroughput fg_MeasureReceiveFromGuest(CStr const &_Address, uint16 _Port, uint64 _nBytes)
	{
		CThroughput Result;

		int File = fg_ConnectTCP(_Address, _Port);
		if (File < 0)
		{
			Result.m_Error = "failed to connect";
			return Result;
		}

		auto CloseFile = g_OnScopeExit / [&]
			{
				if (close(File) != 0)
					DMibConErrOut("Failed to close a test connection: {}\n", strerror(errno));
			}
		;

		NTime::CStopwatch Stopwatch;
		Result.m_nBytes = fg_ReadUntilEnd(File, _nBytes + 1, Stopwatch, Result.m_Error);
		Result.m_Seconds = Stopwatch.f_IsValid() ? Stopwatch.f_GetTime() : 0.0;

		if (Result.m_Error.f_IsEmpty() && Result.m_nBytes != _nBytes)
			Result.m_Error = "received {} bytes"_f << Result.m_nBytes;

		return Result;
	}

	// Returns a non-loopback host IPv4 address outside the guest network, or an empty string if there is none.
	CStr fg_GetOtherHostAddress(CStr const &_GuestAddress)
	{
		CStr GuestPrefix = _GuestAddress.f_Left(_GuestAddress.f_FindCharReverse('.') + 1);

		ifaddrs *pAddresses = nullptr;
		if (getifaddrs(&pAddresses) != 0)
			return {};

		CStr Result;
		for (ifaddrs *pAddress = pAddresses; pAddress && Result.f_IsEmpty(); pAddress = pAddress->ifa_next)
		{
			if (!pAddress->ifa_addr || pAddress->ifa_addr->sa_family != AF_INET || (pAddress->ifa_flags & IFF_LOOPBACK))
				continue;

			ch8 Buffer[INET_ADDRSTRLEN];
			if (!inet_ntop(AF_INET, &((sockaddr_in const *)pAddress->ifa_addr)->sin_addr, Buffer, sizeof(Buffer)))
				continue;

			CStr Address(Buffer);
			if (!Address.f_StartsWith(GuestPrefix))
				Result = Address;
		}

		freeifaddrs(pAddresses);
		return Result;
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
			DMibTestPath("Identity Through Link And Dot Dot");

			CStr LinkRoot = CFile::fs_GetProgramDirectory() / "TestVirtualization_InvalidBundleLink";
			if (CFile::fs_FileExists(LinkRoot, EFileAttrib_Directory))
				CFile::fs_DeleteDirectoryRecursive(LinkRoot, true);

			NTest::fg_TestAddCleanupPath(LinkRoot);

			CFile::fs_CreateDirectory(LinkRoot / "Target/Deep");
			CFile::fs_CreateDirectory(LinkRoot / "Bundle");
			CFile::fs_WriteStringToFile(LinkRoot / "Bundle/HardwareModel", "Invalid", false);
			CFile::fs_WriteStringToFile(LinkRoot / "Bundle/MachineIdentifier", "Invalid", false);
			CFile::fs_CreateSymbolicLink("Target/Deep", LinkRoot / "Link", EFileAttrib_Directory, ESymbolicLinkFlag_Relative);

			CVirtualMachineConfig LinkConfig;
			LinkConfig.m_BundleDirectory = LinkRoot / "Link/../Bundle";

			CStr Error = co_await fg_StartError(fg_Move(LinkConfig));
			DMibExpect(Error.f_Find("does not hold a valid hardware model"), >=, 0);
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
			OversizedConfig.m_MemoryMB = (uint64(1) << 44) + 4096; // Wraps to 4096 MB when multiplied to bytes

			CStr Error = co_await fg_StartError(fg_Move(OversizedConfig));
			DMibExpect(Error.f_Find("is too large"), >=, 0);
		}

		{
			DMibTestPath("Invalid Resource Minimums");

			CFile::fs_WriteStringToFile(BundleDirectory / "ResourceMinimums", "Invalid", false);

			CVirtualMachineConfig InvalidConfig;
			InvalidConfig.m_BundleDirectory = BundleDirectory;

			CStr Error = co_await fg_StartError(fg_Move(InvalidConfig));
			DMibExpect(Error.f_Find("does not hold valid resource minimums"), >=, 0);
		}

		co_return {};
	};

#ifdef DPlatformFamily_macOS
	DMibTestSuite("Guest Host Socket Forwarder") -> TCFuture<void>
	{
		// The build directory can exceed sun_path. Use a short temporary path and include a deployment hash to keep sockets distinct.
		CStr ProgramDirectory = CFile::fs_GetProgramDirectory();
		CStr Directory = CFile::fs_GetRawTemporaryDirectory() / ("TestVirtFwd_{}"_f << fg_StrHash(ProgramDirectory.f_GetStr(), umint(ProgramDirectory.f_GetLen())));
		if (CFile::fs_FileExists(Directory, EFileAttrib_Directory))
			CFile::fs_DeleteDirectoryRecursive(Directory, true);

		NTest::fg_TestAddCleanupPath(Directory);
		CFile::fs_CreateDirectory(Directory);

		CStr SocketPath = Directory / "Forward.sock";

		TCActor<CGuestHostSocketForwarder> Replacement;

		{
			DMibTestPath("Replaced Forwarder Keeps The Replacement Socket");

			TCActor<CGuestHostSocketForwarder> Replaced = CGuestHostSocketForwarder::fs_Start(SocketPath, 1);
			Replacement = CGuestHostSocketForwarder::fs_Start(SocketPath, 1);

			struct stat ReplacementStat = {};
			DMibAssert(lstat(SocketPath.f_GetStr(), &ReplacementStat), ==, 0);

			co_await fg_Move(Replaced).f_Destroy();

			struct stat AfterStat = {};
			DMibAssert(lstat(SocketPath.f_GetStr(), &AfterStat), ==, 0);
			DMibExpect(AfterStat.st_ino, ==, ReplacementStat.st_ino);
		}

		{
			DMibTestPath("Socket Mode");

			struct stat SocketStat = {};
			DMibAssert(lstat(SocketPath.f_GetStr(), &SocketStat), ==, 0);
			DMibExpectTrue(S_ISSOCK(SocketStat.st_mode));
			DMibExpect(SocketStat.st_mode & 0777, ==, mode_t(0666));
		}

		{
			DMibTestPath("Unreachable Host Port Closes The Connection");

			// The local client connects to the forwarder, which closes that connection when it cannot connect to the host virtio port.
			int File = socket(AF_UNIX, SOCK_STREAM, 0);
			DMibAssert(File, >=, 0);

			auto CloseFile = g_OnScopeExit / [&]
				{
					if (close(File) != 0)
						DMibConErrOut("Failed to close a test connection: {}\n", strerror(errno));
				}
			;

			sockaddr_un Address = {};
			Address.sun_len = sizeof(Address);
			Address.sun_family = AF_UNIX;
			memcpy(Address.sun_path, SocketPath.f_GetStr(), SocketPath.f_GetLen());
			DMibAssert(connect(File, (sockaddr const *)&Address, sizeof(Address)), ==, 0);

			auto BlockingActorCheckout = fg_BlockingActor();
			bool bClosed = co_await
				(
					g_Dispatch(BlockingActorCheckout) / [File]() -> bool
					{
						return fg_WaitForPeerClose(File, 30000);
					}
				)
			;
			DMibExpectTrue(bClosed);
		}

		{
			DMibTestPath("Stopped Forwarder Removes Its Socket");

			co_await fg_Move(Replacement).f_Destroy();

			struct stat AfterStat = {};
			DMibExpect(lstat(SocketPath.f_GetStr(), &AfterStat), !=, 0);
		}

		{
			DMibTestPath("Path That Is Not A Socket");

			CStr FilePath = Directory / "NotASocket";
			CFile::fs_WriteStringToFile(FilePath, "data", false);

			CStr Error;
			try
			{
				CGuestHostSocketForwarder::fs_Start(FilePath, 1);
			}
			catch (NException::CException const &_Exception)
			{
				Error = _Exception.f_GetErrorStr();
			}

			DMibExpect(Error, ==, CStr("'{}' exists and is not a socket"_f << FilePath));
			DMibExpect(CFile::fs_ReadStringFromFile(FilePath, false), ==, "data");
		}

		co_return {};
	};

	// Run this helper in the macOS guest with the forwarding environment variables. A file named by appending .stop to the socket path
	// signals the helper to exit.
	DMibTestSuite("Guest Forwarder Helper") -> TCFuture<void>
	{
		CStr SocketPath = fg_GetSys()->f_GetEnvironmentVariable("MalterlibTestGuestForwarderSocket");
		if (SocketPath.f_IsEmpty())
			co_return {};

		uint32 HostPort = fg_GetSys()->f_GetEnvironmentVariable("MalterlibTestGuestForwarderPort").f_ToInt(uint32(0));
		TCActor<CGuestHostSocketForwarder> Forwarder = CGuestHostSocketForwarder::fs_Start(SocketPath, HostPort);
		auto ForwarderDestroy = co_await fg_AsyncDestroy(Forwarder);

		for (umint iWait = 0; iWait < 6000 && !CFile::fs_FileExists(SocketPath + ".stop"); ++iWait)
			co_await fg_Timeout(0.1);

		co_return {};
	};
#endif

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

		// Image creation reports availability errors before validating parameters.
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
			Params.m_MemoryMB = (uint64(1) << 44) + 8192; // Wraps to 8192 MB when multiplied to bytes

			auto Result = co_await fg_CreateMacOSVMImage(fg_Move(Params)).f_Timeout(g_Timeout, "Timed out creating the image").f_Wrap();
			DMibExpect(Result.f_GetExceptionStr().f_Find("is too large"), >=, 0);
		}

		{
			DMibTestPath("Oversized Disk");

			CMacOSVMImageCreateParams Params;
			Params.m_BundleDirectory = BundleDirectory;
			Params.m_RestoreImagePath = BundleDirectory / "Missing.ipsw";
			Params.m_DiskSizeGB = (uint64(1) << 33) + 64; // Exceeds the off_t range when multiplied to bytes

			auto Result = co_await fg_CreateMacOSVMImage(fg_Move(Params)).f_Timeout(g_Timeout, "Timed out creating the image").f_Wrap();
			DMibExpect(Result.f_GetExceptionStr().f_Find("is too large"), >=, 0);
		}

		// The bundle checks run after the restore image loads, which needs a real restore image.
		CStr RestoreImage = fg_GetSys()->f_GetEnvironmentVariable("MalterlibTestMacOSProvisioningRestoreImage");
		if (RestoreImage.f_IsEmpty())
			co_return {};

		{
			DMibTestPath("Interrupted Creation Is Reported");

			// Image creation writes HardwareModel last, so an interrupted creation leaves the other files without it.
			CFile::fs_CreateDirectory(BundleDirectory);
			CFile::fs_WriteStringToFile(BundleDirectory / "MachineIdentifier", "Interrupted", false);

			CMacOSVMImageCreateParams Params;
			Params.m_BundleDirectory = BundleDirectory;
			Params.m_RestoreImagePath = RestoreImage;

			auto Result = co_await fg_CreateMacOSVMImage(fg_Move(Params)).f_Timeout(g_Timeout, "Timed out creating the image").f_Wrap();
			DMibExpect(Result.f_GetExceptionStr().f_Find("of an image creation that is running or didn't finish"), >=, 0);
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
			DataDisk.m_SizeGB = (uint64(1) << 34) + 1; // Wraps to 1 GB when multiplied to bytes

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

			// Virtualization.framework can report Running before the guest can respond to a shutdown request.
			co_await fg_Timeout(10.0);

			co_await Machine(&CVirtualMachineActor::f_Stop).f_Timeout(120.0 * NMib::NTest::gc_TimeoutMultiplier, "Timed out stopping the guest");

			State = co_await Machine(&CVirtualMachineActor::f_GetState).f_Timeout(g_Timeout, "Timed out getting the guest state");
			DMibExpect(State, ==, EVirtualMachineState_Stopped);
		}

		co_return {};
	};

	// A host can run at most two macOS guests. Share one provisioned guest so a parallel install can use the other slot.
	DMibTestSuite("Provisioned Guest") -> TCFuture<void>
	{
		// Provisioning requires macOS 27 on the host and guest, above the macOS 26 host requirement for isolated networking.
		// A separate restore image lets the Create Guest Image suite boot an older guest without provisioning.
		CStr RestoreImage = fg_GetSys()->f_GetEnvironmentVariable("MalterlibTestMacOSProvisioningRestoreImage");
		if (RestoreImage.f_IsEmpty())
			co_return {};

		if (!fg_IsVirtualizationBackendAvailable(EVirtualizationBackend_MacOSVirtualization))
			co_return {};

#ifdef DPlatformFamily_macOS
		CStr const User = "mibtest";
		CStr const Password = "mibtestpw1";
		CStr const MACAddress = "0a:6d:69:62:74:01";
		constexpr uint32 c_ForwardedPort = 5000;
		constexpr uint32 c_MaxForwardConnections = 3;
		constexpr uint64 c_nMiB = 512;
		constexpr uint64 c_nBytes = c_nMiB * 1024 * 1024;

		CStr BundleDirectory = CFile::fs_GetProgramDirectory() / "TestVirtualization_SharedFolderGuest";

		if (!co_await fg_IsCachedGuestInstalled(BundleDirectory, RestoreImage))
		{
			DMibTestPath("Install");

			co_await fg_InstallCachedGuest(BundleDirectory, RestoreImage);
		}

		CStr ShareA = CFile::fs_GetProgramDirectory() / "TestVirtualization_ShareA";
		CStr ShareB = CFile::fs_GetProgramDirectory() / "TestVirtualization_ShareB";
		{
			auto BlockingActorCheckout = fg_BlockingActor();

			co_await
				(
					g_Dispatch(BlockingActorCheckout) / [ShareA, ShareB]()
					{
						// Clear guest-created entries between runs so stale files cannot determine the probe results. Leave write protection alone because
						// changing it on a guest-controlled symlink can affect the target.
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
		}

		// The build directory can exceed the 104-byte sun_path, which includes the terminating NUL. Use a temporary path with a deployment
		// hash to keep sockets from different builds distinct.
		CStr ProgramDirectory = CFile::fs_GetProgramDirectory();
		CStr ForwardSocketPath
			= CFile::fs_GetRawTemporaryDirectory() / ("TestVirtualization_Forward_{}.socket"_f << fg_StrHash(ProgramDirectory.f_GetStr(), umint(ProgramDirectory.f_GetLen())))
		;

		CTestListenSocket HostListen;
		fg_ListenOnAllInterfaces(HostListen);

		CTestListenSocket ForwardListen;
		fg_ListenOnUnixSocket(ForwardListen, ForwardSocketPath);

		CVirtualMachineConfig Config;
		Config.m_BundleDirectory = BundleDirectory;
		Config.m_MACAddress = MACAddress;
		Config.m_SharedFolders["MibShareA"] = ShareA;
		Config.m_SharedFolders["MibShareB"] = ShareB;
		Config.m_Network = EVirtualMachineNetwork_Isolated;
		Config.m_HostSocketForwards.f_Insert({.m_Port = c_ForwardedPort, .m_SocketPath = ForwardSocketPath});
		Config.m_MaxHostSocketForwardConnections = c_MaxForwardConnections;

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

		CStr GuestAddress = co_await Machine(&CVirtualMachineActor::f_GetGuestAddress).f_Timeout(g_Timeout, "Timed out getting the guest address");
		DMibAssertFalse(GuestAddress.f_IsEmpty());

		CStr GatewayAddress = GuestAddress.f_Left(GuestAddress.f_FindCharReverse('.')) + ".1";
		CStr Target = fg_Format("{}@{}", User, GuestAddress);

		{
			DMibTestPath("Host Reaches Guest");

			bool bReady = co_await fg_WaitForGuestSSH(CallbackActor, Target, Password);
			DMibExpectTrue(bReady);
			if (!bReady)
				co_return {};
		}

		{
			DMibTestPath("Console Login");

			// SSH can accept connections before automatic login assigns the provisioned user to the console.
			bool bConsoleUser = false;
			for (umint Attempt = 0; Attempt < 120 && !bConsoleUser; ++Attempt)
			{
				if (Attempt)
					co_await fg_Timeout(5.0);

				auto Result = co_await fg_RunGuestSSH(CallbackActor, Target, Password, "stat -f %Su /dev/console", {}, 30.0).f_Wrap();
				if (Result && Result->m_ExitCode == 0 && CStr(Result->m_Output.f_Trim()) == User)
					bConsoleUser = true;
			}

			DMibExpectTrue(bConsoleUser);
			if (!bConsoleUser)
				co_return {};
		}

		{
			DMibTestPath("Ownership Matrix");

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

			co_await fg_RunShareOwnershipExperiment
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

			DMibConOut("SharedFolderOwnership [host sees write-test.txt]: '{}'\n", CStr(WriteTest.f_Trim()));
		}

		auto fConnectScript = [](uint32 _Port) -> CStr
			{
				return "/usr/bin/perl -e 'use Socket; socket(my $S, 40, SOCK_STREAM, 0) or die \"socket: $!\\n\";"
					" connect($S, pack(\"CCSLL\", 12, 40, 0, {}, 2)) or die \"connect: $!\\n\";"
					" syswrite($S, \"ping\"); my $R = \"\"; my $B; $R .= $B while sysread($S, $B, 100); print \"REPLY=$R\\n\";'"_f
					<< _Port
				;
			}
		;

		{
			DMibTestPath("Virtio Socket Forward");

			auto BlockingActorCheckout = fg_BlockingActor();
			TCFuture<CStr> AnswerFuture =
				(
					g_Dispatch(BlockingActorCheckout) / [ListenFile = ForwardListen.m_File]() -> CStr
					{
						return fg_AnswerOneConnection(ListenFile, 120000);
					}
				)
				.f_Call()
			;

			// Forwarding must work when the provisioned account connects without sudo.
			auto Result = co_await fg_RunGuestSSH(CallbackActor, Target, Password, fConnectScript(c_ForwardedPort), {}, 60.0).f_Wrap();
			CStr Received = co_await fg_Move(AnswerFuture);

			DMibExpect(Received, ==, "ping");
			DMibAssert(Result ? CStr() : Result.f_GetExceptionStr(), ==, "");
			DMibExpect(CStr(Result->m_Output.f_Trim()), ==, "REPLY=pong:ping");
		}

		{
			DMibTestPath("Throughput");

			constexpr uint16 c_ToGuestPort = 5101;
			constexpr uint16 c_FromGuestPort = 5102;

			auto BlockingActorCheckout = fg_BlockingActor();

			CStr ConnectVirtio
				= "use Socket; socket(my $S, 40, SOCK_STREAM, 0) or die \"socket: $!\\n\"; connect($S, pack(\"CCSLL\", 12, 40, 0, {}, 2)) or die \"connect: $!\\n\";"_f << c_ForwardedPort
			;

			{
				DMibTestPath("Forwarded Socket From Guest");

				TCFuture<CThroughput> MeasureFuture =
					(
						g_Dispatch(BlockingActorCheckout) / [ListenFile = ForwardListen.m_File]() -> CThroughput
						{
							return fg_MeasureReceiveFromAccepted(ListenFile, c_nBytes, 60000);
						}
					)
					.f_Call()
				;

				CStr Script = "/usr/bin/perl -e '{} my $B = \"x\" x 1048576; print $S $B for 1..{}; close($S) or die \"close: $!\\n\"; print \"SENT\\n\";'"_f << ConnectVirtio << c_nMiB;
				auto Result = co_await fg_RunGuestSSH(CallbackActor, Target, Password, Script, {}, 120.0).f_Wrap();
				CThroughput Throughput = co_await fg_Move(MeasureFuture);

				DMibConOut("Throughput [forwarded socket, guest to host]: {}\n", Throughput.f_Format());
				DMibAssert(Result ? CStr() : Result.f_GetExceptionStr(), ==, "");
				DMibExpect(CStr(Result->m_Output.f_Trim()), ==, "SENT");
				DMibExpect(Throughput.m_Error, ==, "");
			}

			{
				DMibTestPath("Forwarded Socket To Guest");

				TCFuture<CThroughput> MeasureFuture =
					(
						g_Dispatch(BlockingActorCheckout) / [ListenFile = ForwardListen.m_File]() -> CThroughput
						{
							return fg_MeasureSendToAccepted(ListenFile, c_nBytes, 60000);
						}
					)
					.f_Call()
				;

				CStr Script
					= "/usr/bin/perl -e '{} my $N = 0; my $R; $N += length($R) while $N < {} && sysread($S, $R, 1048576); syswrite($S, \"DONE=$N\"); close($S); print \"READ=$N\\n\";'"_f
					<< ConnectVirtio
					<< c_nBytes
				;
				auto Result = co_await fg_RunGuestSSH(CallbackActor, Target, Password, Script, {}, 120.0).f_Wrap();
				CThroughput Throughput = co_await fg_Move(MeasureFuture);

				DMibConOut("Throughput [forwarded socket, host to guest]: {}\n", Throughput.f_Format());
				DMibAssert(Result ? CStr() : Result.f_GetExceptionStr(), ==, "");
				DMibExpect(CStr(Result->m_Output.f_Trim()), ==, CStr("READ={}"_f << c_nBytes));
				DMibExpect(Throughput.m_Error, ==, "");
			}

			{
				DMibTestPath("Isolated Network");

				CStr Listen = "use Socket; socket(my $L, PF_INET, SOCK_STREAM, 0) or die; setsockopt($L, SOL_SOCKET, SO_REUSEADDR, 1); bind($L, sockaddr_in({}, INADDR_ANY)) or die;"
					" listen($L, 1) or die; accept(my $C, $L) or die;"
				;
				CStr Command = "nohup /usr/bin/perl -e '{} my $R; 1 while sysread($C, $R, 1048576); close($C);' >/dev/null 2>&1 &"
					" nohup /usr/bin/perl -e '{} my $B = \"x\" x 1048576; print $C $B for 1..{}; close($C);' >/dev/null 2>&1 &"
					" echo MibListening"_f
					<< CStr(Listen.f_Replace("{}", CStr::fs_ToStr(c_ToGuestPort)))
					<< CStr(Listen.f_Replace("{}", CStr::fs_ToStr(c_FromGuestPort)))
					<< c_nMiB
				;

				auto Result = co_await fg_RunGuestSSH(CallbackActor, Target, Password, Command, {}, 60.0).f_Wrap();
				DMibAssert(Result ? CStr() : Result.f_GetExceptionStr(), ==, "");
				DMibExpect(CStr(Result->m_Output.f_Trim()), ==, "MibListening");

				CThroughput ToGuest = co_await
					(
						g_Dispatch(BlockingActorCheckout) / [GuestAddress]() -> CThroughput
						{
							return fg_MeasureSendToGuest(GuestAddress, c_ToGuestPort, c_nBytes);
						}
					)
				;
				DMibConOut("Throughput [isolated network, host to guest]: {}\n", ToGuest.f_Format());
				DMibExpect(ToGuest.m_Error, ==, "");

				CThroughput FromGuest = co_await
					(
						g_Dispatch(BlockingActorCheckout) / [GuestAddress]() -> CThroughput
						{
							return fg_MeasureReceiveFromGuest(GuestAddress, c_FromGuestPort, c_nBytes);
						}
					)
				;
				DMibConOut("Throughput [isolated network, guest to host]: {}\n", FromGuest.f_Format());
				DMibExpect(FromGuest.m_Error, ==, "");
			}
		}

		{
			DMibTestPath("Guest Forwarder");

			auto BlockingActorCheckout = fg_BlockingActor();
			co_await
				(
					g_Dispatch(BlockingActorCheckout) / [ShareA]()
					{
						CFile::fs_CopyFile(CFile::fs_GetProgramPath(), ShareA / "GuestForwarder");
					}
				)
			;

			CStr CopyCommand = "mount | grep -q \" on /opt/mibta \" || (mkdir -p /opt/mibta && /sbin/mount_virtiofs MibShareA /opt/mibta);"
				" rm -rf /tmp/mibfwd && mkdir /tmp/mibfwd && cp /opt/mibta/GuestForwarder /tmp/mibfwd/ && chown -R {} /tmp/mibfwd && echo MibCopied"_f
				<< User
			;
			CStrIO PasswordInput;
			PasswordInput += Password + "\n";
			auto CopyResult = co_await fg_RunGuestSSH(CallbackActor, Target, Password, "sudo -S -p '' sh -c '{}'"_f << CopyCommand, fg_Move(PasswordInput), 60.0).f_Wrap();
			DMibAssert(CopyResult ? CStr(CopyResult->m_Output.f_Trim()) : CopyResult.f_GetExceptionStr(), ==, "MibCopied");

			CStr StartCommand = "cd /tmp/mibfwd && MalterlibTestGuestForwarderSocket=/tmp/mibfwd/Forward.sock MalterlibTestGuestForwarderPort={} nohup ./GuestForwarder"
				" --test --paths '[\"Malterlib/Virtualization/Virtualization/VirtualMachine/Guest Forwarder Helper\"]' >Helper.log 2>&1 &"
				" for i in $(seq 300); do [ -S /tmp/mibfwd/Forward.sock ] && break; sleep 0.1; done; [ -S /tmp/mibfwd/Forward.sock ] && echo MibForwarding"_f
				<< c_ForwardedPort
			;
			auto StartResult = co_await fg_RunGuestSSH(CallbackActor, Target, Password, StartCommand, {}, 60.0).f_Wrap();
			DMibAssert(StartResult ? CStr(StartResult->m_Output.f_Trim()) : StartResult.f_GetExceptionStr(), ==, "MibForwarding");

			CStr ConnectUnix
				= "use Socket; socket(my $S, PF_UNIX, SOCK_STREAM, 0) or die \"socket: $!\\n\"; connect($S, sockaddr_un(\"/tmp/mibfwd/Forward.sock\")) or die \"connect: $!\\n\";"
			;

			{
				DMibTestPath("From Guest");

				TCFuture<CThroughput> MeasureFuture =
					(
						g_Dispatch(BlockingActorCheckout) / [ListenFile = ForwardListen.m_File]() -> CThroughput
						{
							return fg_MeasureReceiveFromAccepted(ListenFile, c_nBytes, 60000);
						}
					)
					.f_Call()
				;

				CStr Script = "/usr/bin/perl -e '{} my $B = \"x\" x 1048576; print $S $B for 1..{}; close($S) or die \"close: $!\\n\"; print \"SENT\\n\";'"_f << ConnectUnix << c_nMiB;
				auto Result = co_await fg_RunGuestSSH(CallbackActor, Target, Password, Script, {}, 120.0).f_Wrap();
				CThroughput Throughput = co_await fg_Move(MeasureFuture);

				DMibConOut("Throughput [guest forwarder, guest to host]: {}\n", Throughput.f_Format());
				DMibExpect(Result ? CStr(Result->m_Output.f_Trim()) : Result.f_GetExceptionStr(), ==, "SENT");
				DMibExpect(Throughput.m_Error, ==, "");
			}

			{
				DMibTestPath("To Guest");

				TCFuture<CThroughput> MeasureFuture =
					(
						g_Dispatch(BlockingActorCheckout) / [ListenFile = ForwardListen.m_File]() -> CThroughput
						{
							return fg_MeasureSendToAccepted(ListenFile, c_nBytes, 60000);
						}
					)
					.f_Call()
				;

				CStr Script
					= "/usr/bin/perl -e '{} my $N = 0; my $R; $N += length($R) while $N < {} && sysread($S, $R, 1048576); syswrite($S, \"DONE=$N\"); close($S); print \"READ=$N\\n\";'"_f
					<< ConnectUnix
					<< c_nBytes
				;
				auto Result = co_await fg_RunGuestSSH(CallbackActor, Target, Password, Script, {}, 120.0).f_Wrap();
				CThroughput Throughput = co_await fg_Move(MeasureFuture);

				DMibConOut("Throughput [guest forwarder, host to guest]: {}\n", Throughput.f_Format());
				DMibExpect(Result ? CStr(Result->m_Output.f_Trim()) : Result.f_GetExceptionStr(), ==, CStr("READ={}"_f << c_nBytes));
				DMibExpect(Throughput.m_Error, ==, "");
			}

			{
				DMibTestPath("Guest Close Closes The Host End");

				TCFuture<int> EndedFuture =
					(
						g_Dispatch(BlockingActorCheckout) / [ListenFile = ForwardListen.m_File]() -> int
						{
							int File = fg_AcceptUntilPeerEnds(ListenFile, 60000);
							if (File < 0)
								return -1;

							bool bClosed = fg_WaitForPeerClose(File, 30000);
							if (close(File) != 0)
								DMibConErrOut("Failed to close a test connection: {}\n", strerror(errno));

							return bClosed ? 1 : 0;
						}
					)
					.f_Call()
				;

				CStr Script = "/usr/bin/perl -e '{} syswrite($S, \"end\"); close($S); print \"SENT\\n\";'"_f << ConnectUnix;
				auto Result = co_await fg_RunGuestSSH(CallbackActor, Target, Password, Script, {}, 60.0).f_Wrap();

				DMibExpect(Result ? CStr(Result->m_Output.f_Trim()) : Result.f_GetExceptionStr(), ==, "SENT");
				DMibExpect(co_await fg_Move(EndedFuture), ==, 1);
			}

			{
				DMibTestPath("Host Close Closes The Guest End");

				TCFuture<umint> AcceptFuture =
					(
						g_Dispatch(BlockingActorCheckout) / [ListenFile = ForwardListen.m_File]() -> umint
						{
							TCVector<int> Files = fg_AcceptConnections(ListenFile, 1, 60000);
							for (int File : Files)
							{
								if (close(File) != 0)
									DMibConErrOut("Failed to close a test connection: {}\n", strerror(errno));
							}

							return Files.f_GetLen();
						}
					)
					.f_Call()
				;

				CStr Script = "/usr/bin/perl -e '{} my $B; 1 while sysread($S, $B, 100); print \"ENDED\\n\";'"_f << ConnectUnix;
				auto Result = co_await fg_RunGuestSSH(CallbackActor, Target, Password, Script, {}, 60.0).f_Wrap();

				DMibExpect(co_await fg_Move(AcceptFuture), ==, 1u);
				DMibExpect(Result ? CStr(Result->m_Output.f_Trim()) : Result.f_GetExceptionStr(), ==, "ENDED");
			}

			auto StopResult = co_await fg_RunGuestSSH(CallbackActor, Target, Password, "touch /tmp/mibfwd/Forward.sock.stop", {}, 60.0).f_Wrap();
			DMibExpect(StopResult ? CStr() : StopResult.f_GetExceptionStr(), ==, "");
		}

		{
			DMibTestPath("Unforwarded Port");

			auto Result = co_await fg_RunGuestSSH(CallbackActor, Target, Password, fConnectScript(c_ForwardedPort + 1), {}, 60.0).f_Wrap();
			DMibAssert(Result ? CStr() : Result.f_GetExceptionStr(), ==, "");
			DMibExpect(Result->m_ExitCode, !=, 0u);
			DMibExpect(Result->m_Output.f_Find("REPLY="), <, 0);
		}

		{
			DMibTestPath("Virtio Socket Forward Connection Limit");

			auto BlockingActorCheckout = fg_BlockingActor();
			TCFuture<TCVector<int>> AcceptFuture =
				(
					g_Dispatch(BlockingActorCheckout) / [ListenFile = ForwardListen.m_File]() -> TCVector<int>
					{
						return fg_AcceptConnections(ListenFile, c_MaxForwardConnections + 1, 15000);
					}
				)
				.f_Call()
			;

			// Keep the Perl loop braces in literal strings so the format parser leaves them alone.
			CStr Command
				= CStr("/usr/bin/perl -e 'use Socket; my @Sockets; for my $Index (1..")
				+ CStr("{}) "_f << (c_MaxForwardConnections + 2))
				+ "{ socket(my $S, 40, SOCK_STREAM, 0) or die \"socket: $!\\n\";"
				+ CStr(" push @Sockets, $S if connect($S, pack(\"CCSLL\", 12, 40, 0, {}, 2)); "_f << c_ForwardedPort)
				+ "} print \"CONNECTED=\" . scalar(@Sockets) . \"\\n\";'"
			;

			auto Result = co_await fg_RunGuestSSH(CallbackActor, Target, Password, Command, {}, 60.0).f_Wrap();
			TCVector<int> Accepted = co_await fg_Move(AcceptFuture);
			for (int File : Accepted)
			{
				if (close(File) != 0)
					DMibConErrOut("Failed to close a test connection: {}\n", strerror(errno));
			}

			DMibAssert(Result ? CStr() : Result.f_GetExceptionStr(), ==, "");
			DMibExpect(CStr(Result->m_Output.f_Trim()), ==, CStr("CONNECTED={}"_f << c_MaxForwardConnections));
			DMibExpect(Accepted.f_GetLen(), ==, umint(c_MaxForwardConnections));

			// Make up to ten ping attempts to give a forwarding slot time to become available. Only ping when the expected number of connections was
			// accepted, because a queued excess connection could be accepted ahead of the ping.
			CStr Reply;
			for (umint Attempt = 0; Attempt < 10 && Reply != "REPLY=pong:ping" && Accepted.f_GetLen() == c_MaxForwardConnections; ++Attempt)
			{
				if (Attempt)
					co_await fg_Timeout(1.0);

				TCFuture<CStr> AnswerFuture =
					(
						g_Dispatch(BlockingActorCheckout) / [ListenFile = ForwardListen.m_File]() -> CStr
						{
							return fg_AnswerOneConnection(ListenFile, 10000);
						}
					)
					.f_Call()
				;

				auto ConnectResult = co_await fg_RunGuestSSH(CallbackActor, Target, Password, fConnectScript(c_ForwardedPort), {}, 60.0).f_Wrap();
				co_await fg_Move(AnswerFuture);
				if (ConnectResult)
					Reply = ConnectResult->m_Output.f_Trim();
			}

			DMibExpect(Reply, ==, "REPLY=pong:ping");
		}

		{
			DMibTestPath("Guest Does Not Reach Host");

			CStr Command = "nc -z -G 5 -w 5 {} {}; echo MibConnect=$?"_f << GatewayAddress << HostListen.m_Port;
			CStr OtherHostAddress = fg_GetOtherHostAddress(GuestAddress);
			if (!OtherHostAddress.f_IsEmpty())
				Command += "; nc -z -G 5 -w 5 {} {}; echo MibConnectOther=$?"_f << OtherHostAddress << HostListen.m_Port;

			auto Result = co_await fg_RunGuestSSH(CallbackActor, Target, Password, Command, {}, 60.0).f_Wrap();
			DMibAssert(Result ? CStr() : Result.f_GetExceptionStr(), ==, "");

			DMibExpect(Result->m_Output.f_Find("MibConnect="), >=, 0);
			DMibExpect(Result->m_Output.f_Find("MibConnect=0"), <, 0);
			if (!OtherHostAddress.f_IsEmpty())
			{
				DMibExpect(Result->m_Output.f_Find("MibConnectOther="), >=, 0);
				DMibExpect(Result->m_Output.f_Find("MibConnectOther=0"), <, 0);
			}
		}

		{
			DMibTestPath("Guest Reaches Internet");

			auto Result = co_await fg_RunGuestSSH
				(
					CallbackActor
					, Target
					, Password
					, "dscacheutil -q host -a name www.apple.com | grep -c ip_address; curl -sS -m 30 -o /dev/null -w 'MibHTTP=%{http_code}\\n' https://www.apple.com"
					, {}
					, 90.0
				)
				.f_Wrap()
			;
			DMibAssert(Result ? CStr() : Result.f_GetExceptionStr(), ==, "");

			CStr Output = Result->m_Output;
			CStr ResolvedCount = Output.f_Left(Output.f_FindChar('\n'));
			DMibExpect(ResolvedCount.f_ToInt(int32(0)), >, 0);
			DMibExpectTrue(Output.f_Find("MibHTTP=2") >= 0 || Output.f_Find("MibHTTP=3") >= 0);
		}

		{
			DMibTestPath("Guest Close Closes The Host End");

			auto BlockingActorCheckout = fg_BlockingActor();
			TCFuture<int> EndedFuture =
				(
					g_Dispatch(BlockingActorCheckout) / [ListenFile = ForwardListen.m_File]() -> int
					{
						return fg_AcceptUntilPeerEnds(ListenFile, 60000);
					}
				)
				.f_Call()
			;

			CStr EndScript = "/usr/bin/perl -e 'use Socket; socket(my $S, 40, SOCK_STREAM, 0) or die \"socket: $!\\n\";"
				" connect($S, pack(\"CCSLL\", 12, 40, 0, {}, 2)) or die \"connect: $!\\n\";"
				" syswrite($S, \"end\"); close($S); print \"SENT\\n\";'"_f
				<< c_ForwardedPort
			;

			auto SendResult = co_await fg_RunGuestSSH(CallbackActor, Target, Password, EndScript, {}, 60.0).f_Wrap();
			int EndedFile = co_await fg_Move(EndedFuture);
			auto CloseEndedFile = g_OnScopeExit / [&]
				{
					if (EndedFile >= 0 && close(EndedFile) != 0)
						DMibConErrOut("Failed to close a test connection: {}\n", strerror(errno));
				}
			;

			DMibAssert(SendResult ? CStr() : SendResult.f_GetExceptionStr(), ==, "");
			DMibExpect(CStr(SendResult->m_Output.f_Trim()), ==, "SENT");
			DMibAssert(EndedFile, >=, 0);

			bool bEndedClosed = co_await
				(
					g_Dispatch(BlockingActorCheckout) / [EndedFile]() -> bool
					{
						return fg_WaitForPeerClose(EndedFile, 30000);
					}
				)
			;
			DMibExpectTrue(bEndedClosed);
		}

		{
			DMibTestPath("Guest Shutdown");

			// Keep the connection open into guest shutdown to check that the host end closes without an explicit disconnect from the guest process.
			auto BlockingActorCheckout = fg_BlockingActor();
			TCFuture<TCVector<int>> HeldFuture =
				(
					g_Dispatch(BlockingActorCheckout) / [ListenFile = ForwardListen.m_File]() -> TCVector<int>
					{
						return fg_AcceptConnections(ListenFile, 1, 60000);
					}
				)
				.f_Call()
			;

			CStr HoldScript = "nohup /usr/bin/perl -e 'use Socket; socket(my $S, 40, SOCK_STREAM, 0) or die; connect($S, pack(\"CCSLL\", 12, 40, 0, {}, 2)) or die;"
				" syswrite($S, \"hold\"); sleep 600;' >/dev/null 2>&1 & echo MibHolding"_f
				<< c_ForwardedPort
			;

			auto SendResult = co_await fg_RunGuestSSH(CallbackActor, Target, Password, HoldScript, {}, 60.0).f_Wrap();
			TCVector<int> HeldFiles = co_await fg_Move(HeldFuture);
			int HeldFile = HeldFiles.f_IsEmpty() ? -1 : HeldFiles[0];
			auto CloseHeldFile = g_OnScopeExit / [&]
				{
					if (HeldFile >= 0 && close(HeldFile) != 0)
						DMibConErrOut("Failed to close a test connection: {}\n", strerror(errno));
				}
			;

			DMibAssert(SendResult ? CStr() : SendResult.f_GetExceptionStr(), ==, "");
			DMibExpect(CStr(SendResult->m_Output.f_Trim()), ==, "MibHolding");
			DMibAssert(HeldFile, >=, 0);

			CStrIO PasswordInput;
			PasswordInput += Password;
			PasswordInput += "\n";

			auto ShutdownResult = co_await fg_RunGuestSSH
				(
					CallbackActor
					, Target
					, Password
					, "sudo -S -p '' sh -c '(sleep 2; shutdown -h now) </dev/null >/dev/null 2>&1 &'; echo MibShutdown=$?"
					, fg_Move(PasswordInput)
					, 60.0
				)
				.f_Wrap()
			;
			DMibAssert(ShutdownResult ? CStr() : ShutdownResult.f_GetExceptionStr(), ==, "");
			DMibExpect(CStr(ShutdownResult->m_Output.f_Trim()), ==, "MibShutdown=0");

			// Guest shutdown clears the reported address as soon as an address call observes it. Network and socket teardown can still be in progress.
			bool bAddressCleared = false;
			for (fp64 Waited = 0.0; Waited < 180.0 * NMib::NTest::gc_TimeoutMultiplier; Waited += 0.5)
			{
				CStr StoppedGuestAddress = co_await Machine(&CVirtualMachineActor::f_GetGuestAddress).f_Timeout(g_Timeout, "Timed out getting the guest address");
				bAddressCleared = StoppedGuestAddress.f_IsEmpty();
				if (bAddressCleared)
					break;

				co_await fg_Timeout(0.5);
			}
			DMibAssertTrue(bAddressCleared);

			bool bStopped = co_await Machine(&CVirtualMachineActor::f_WaitForStop, 0.0).f_Timeout(g_Timeout, "Timed out waiting for the guest to shut down");
			DMibAssertTrue(bStopped);

			bool bHeldClosed = co_await
				(
					g_Dispatch(BlockingActorCheckout) / [HeldFile]() -> bool
					{
						return fg_WaitForPeerClose(HeldFile, 30000);
					}
				)
			;
			DMibExpectTrue(bHeldClosed);
		}
#endif

		co_return {};
	};
}

DMibTestRegister(CVirtualization_VirtualMachine_Tests, Malterlib::Virtualization);

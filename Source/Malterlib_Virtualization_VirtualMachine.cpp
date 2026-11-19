// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "Malterlib_Virtualization_VirtualMachine.h"

namespace NMib::NVirtualization
{
#ifdef DPlatformFamily_macOS
	bool fg_IsVirtualizationAvailable_MacOS();
	bool fg_HasGraphicalSession_MacOS();
	NConcurrency::TCActor<CVirtualMachineActor> fg_CreateVirtualMachine_MacOS(CVirtualMachineConfig &&_Config);
	auto fg_RunVirtualMachineWindow_MacOS
		(
			CVirtualMachineConfig &&_Config
			, NStr::CStr const &_Title
			, EVirtualMachineWindowFlag _Flags
			, NFunction::TCFunction<void (NStr::CStr const &_GuestAddress)> const &_fOnRunning
		)
		-> NStr::CStr
	;
	NConcurrency::TCFuture<void> fg_CreateMacOSVMImage_MacOS(CMacOSVMImageCreateParams _Params, NFunction::TCFunction<void (fp64 _Progress)> _fOnProgress);
#endif

	namespace
	{
		EVirtualizationBackend fg_ResolveBackend(EVirtualizationBackend _Backend)
		{
			if (_Backend != EVirtualizationBackend_Default)
				return _Backend;

#ifdef DPlatformFamily_macOS
			return EVirtualizationBackend_MacOSVirtualization;
#else
			return EVirtualizationBackend_Default;
#endif
		}
	}

	CMacOSGuestProvisioning::operator bool () const
	{
		return !m_Username.f_IsEmpty();
	}

	bool fg_IsVirtualizationBackendAvailable(EVirtualizationBackend _Backend)
	{
		switch (fg_ResolveBackend(_Backend))
		{
		case EVirtualizationBackend_MacOSVirtualization:
#ifdef DPlatformFamily_macOS
			return fg_IsVirtualizationAvailable_MacOS();
#else
			return false;
#endif
		case EVirtualizationBackend_Default: break;
		}

		return false;
	}

	// Check fg_IsVirtualizationBackendAvailable(_Backend) first. Backends assume their platform APIs are available.
	NConcurrency::TCActor<CVirtualMachineActor> fg_CreateVirtualMachine(EVirtualizationBackend _Backend, CVirtualMachineConfig &&_Config)
	{
		switch (fg_ResolveBackend(_Backend))
		{
		case EVirtualizationBackend_MacOSVirtualization:
#ifdef DPlatformFamily_macOS
			return fg_CreateVirtualMachine_MacOS(fg_Move(_Config));
#else
			break;
#endif
		case EVirtualizationBackend_Default: break;
		}

		DMibError("No virtualization backend available on this host");
		return nullptr;
	}

	// Returns whether the process has a Quartz graphical session. Returns false outside macOS.
	bool fg_HasGraphicalSession()
	{
#ifdef DPlatformFamily_macOS
		return fg_HasGraphicalSession_MacOS();
#else
		return false;
#endif
	}

	// Call this on the process main thread. The call blocks until the guest stops. _fOnRunning runs once the machine
	// has started. It receives the isolated-network guest address or an empty string and must not throw.
	// Returns an empty string on success or an error description on failure. Expanding a relative bundle path throws if the current directory is gone.
	// Closing an ordinary window or quitting the app requests guest shutdown. If the guest is still running, the window attempts a forced stop
	// when a graceful request is unavailable, fails or is repeated.
	// In hosted mode (EVirtualMachineWindowFlag_Host), closing the window hides it and SIGTERM and SIGINT request shutdown.
	// The hosted session attempts a forced stop if the guest is still running 30 seconds after the framework accepts the request.
	auto fg_RunVirtualMachineWindow
		(
			EVirtualizationBackend _Backend
			, CVirtualMachineConfig &&_Config
			, NStr::CStr const &_Title
			, EVirtualMachineWindowFlag _Flags
			, NFunction::TCFunction<void (NStr::CStr const &_GuestAddress)> const &_fOnRunning
		)
		-> NStr::CStr
	{
		switch (fg_ResolveBackend(_Backend))
		{
		case EVirtualizationBackend_MacOSVirtualization:
#ifdef DPlatformFamily_macOS
			return fg_RunVirtualMachineWindow_MacOS(fg_Move(_Config), _Title, _Flags, _fOnRunning);
#else
			break;
#endif
		case EVirtualizationBackend_Default: break;
		}

		return "No virtualization backend with window support is available on this host";
	}

#ifndef DPlatformFamily_macOS
	struct CGuestHostSocketForwarder::CInternal
	{
	};

	CGuestHostSocketForwarder::CGuestHostSocketForwarder(NStr::CStr const &_SocketPath, uint32 _HostPort)
	{
	}

	CGuestHostSocketForwarder::~CGuestHostSocketForwarder() = default;

	auto CGuestHostSocketForwarder::fs_Start(NStr::CStr const &_SocketPath, uint32 _HostPort) -> NConcurrency::TCActor<CGuestHostSocketForwarder>
	{
		DMibError("Forwarding to virtio sockets of the host is only supported in macOS guests");
	}

	NConcurrency::TCFuture<void> CGuestHostSocketForwarder::fp_Destroy()
	{
		co_return {};
	}
#endif

	// Requires the macOS backend on Apple silicon. The installation queue serializes _fOnProgress calls with sampled progress fractions.
	// The callback runs outside the caller's actor and must not throw. The last call returns before any result except an abort.
	// On failure or abort before installation completes, cleanup tries to remove the recorded files and the bundle directory if it was
	// absent at the initial existence check.
	// Cleanup logs removal failures. Virtualization.framework can hold the auxiliary storage lock for a few seconds after installation,
	// so retry a start that fails to lock auxiliary storage.
	NConcurrency::TCFuture<void> fg_CreateMacOSVMImage(CMacOSVMImageCreateParams _Params, NFunction::TCFunction<void (fp64 _Progress)> _fOnProgress)
	{
#ifdef DPlatformFamily_macOS
		return fg_CreateMacOSVMImage_MacOS(fg_Move(_Params), fg_Move(_fOnProgress));
#else
		NConcurrency::TCPromiseFuturePair<void> Promise;
		Promise.m_Promise.f_SetException(DMibErrorInstance("Creating macOS VM images is only supported on macOS").f_ExceptionPointer());
		return fg_Move(Promise.m_Future);
#endif
	}
}

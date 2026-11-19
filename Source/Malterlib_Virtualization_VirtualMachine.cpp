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

	// Call fg_IsVirtualizationBackendAvailable(_Backend) first. Creating an actor does not check the host's support for virtualization.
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

	// The process has a graphical session if Quartz returns a session dictionary. Other platforms return false.
	bool fg_HasGraphicalSession()
	{
#ifdef DPlatformFamily_macOS
		return fg_HasGraphicalSession_MacOS();
#else
		return false;
#endif
	}

	// Run this function on the main thread. After startup, the call blocks until the guest stops. On a successful start, _fOnRunning receives the reserved IPv4
	// address on an isolated network or an empty string on shared NAT. The callback must not throw.
	// The function returns an empty string on success or an error description on failure. Expanding a relative bundle or disk path can throw if the current
	// directory is unavailable.
	// Closing an ordinary window or quitting the application requests shutdown. The controller defers requests received during startup until startup succeeds.
	// For a running guest, the controller tries a forced stop if a graceful request is unavailable, fails or is repeated.
	// With EVirtualMachineWindowFlag_Host, closing the window only hides it. SIGTERM and SIGINT request shutdown. The controller tries a forced stop if
	// the guest is still running 30 seconds after the framework accepts a graceful request. A repeated signal can trigger a forced stop sooner.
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
		DMibError("Forwarding to host virtio sockets requires a macOS guest");
	}

	NConcurrency::TCFuture<void> CGuestHostSocketForwarder::fp_Destroy()
	{
		co_return {};
	}
#endif

	// Keep the IPSW file in place until installation finishes. The installation queue calls _fOnProgress serially with the fraction completed.
	// The callback runs outside the caller's actor and must not throw. An abort can reach the caller while a callback is still running.
	// If installation fails or is cancelled, cleanup tries to remove the recorded files. It ignores files that are already gone.
	// Cleanup also tries to remove the bundle directory if the initial check found no directory.
	// If an immediate start fails to lock auxiliary storage, retry after the installer releases the lock.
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

// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "Malterlib_Virtualization_VirtualMachine.h"

namespace NMib::NVirtualization
{
#ifdef DPlatformFamily_macOS
	bool fg_IsVirtualizationAvailable_MacOS();
	bool fg_HasGraphicalSession_MacOS();
	NConcurrency::TCActor<CVirtualMachineActor> fg_CreateVirtualMachine_MacOS(CVirtualMachineConfig &&_Config);
	auto fg_RunVirtualMachineWindow_MacOS(CVirtualMachineConfig &&_Config, NStr::CStr const &_Title, EVirtualMachineWindowFlag _Flags, NFunction::TCFunction<void ()> const &_fOnRunning)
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

	// Call this on the process main thread. The call blocks until the guest stops. _fOnRunning runs once the machine
	// has started, and must not throw. Returns an empty string on success, otherwise the error.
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
			, NFunction::TCFunction<void ()> const &_fOnRunning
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
